use rayon::prelude::*;
use rustc_hash::FxHashMap;

use memory::{FieldBackend, FieldElement};

use super::{solve_cluster_linear, CLUSTER_FALLBACK_THRESHOLD};
use crate::r1cs::{Constraint, LinearCombination, Variable};
use crate::r1cs_optimize::flatten::SubKeyFilter;
use crate::r1cs_optimize::linear::optimize_linear_with_protected_set_cluster;
use crate::r1cs_optimize::linear_combine::linear_constraint_combined;
use crate::r1cs_optimize::predicates::{is_linear, VarFreq};
use crate::r1cs_optimize::substitution::{
    apply_substitution_to_constraint_in_place_filtered, solve_for_variable_simplified, InvCache,
};
use crate::r1cs_optimize::types::{SubstitutionMap, WireSet};

const PARALLEL_SIGNAL_THRESHOLD: usize = 512;
const PARALLEL_SUBSTITUTION_THRESHOLD: usize = 512;

/// Input to one cluster solve. ~98% of clusters in bit-heavy circuits are
/// size-1 singletons; storing them inline avoids allocating millions of
/// 1-element `Vec<Constraint<F>>` buffers.
pub(in crate::r1cs_optimize) enum ClusterInput<F: FieldBackend> {
    Single(Constraint<F>),
    Multi(Vec<Constraint<F>>),
}

/// Substitutions produced by one cluster solve. Avoids allocating a
/// `SubstitutionMap` (`FxHashMap`) for every size-1 singleton cluster.
pub(in crate::r1cs_optimize) enum ClusterSubs<F: FieldBackend> {
    Empty,
    Single(usize, LinearCombination<F>),
    Map(SubstitutionMap<F>),
}

impl<F: FieldBackend> ClusterSubs<F> {
    #[inline]
    pub(in crate::r1cs_optimize) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(_, _) => 1,
            Self::Map(m) => m.len(),
        }
    }

    pub(in crate::r1cs_optimize) fn insert_into(self, dst: &mut SubstitutionMap<F>) {
        match self {
            Self::Empty => {}
            Self::Single(k, v) => {
                dst.insert(k, v);
            }
            Self::Map(m) => {
                for (k, v) in m {
                    dst.insert(k, v);
                }
            }
        }
    }
}

pub(in crate::r1cs_optimize) struct SolvedCluster<F: FieldBackend> {
    pub(in crate::r1cs_optimize) subs: ClusterSubs<F>,
    pub(in crate::r1cs_optimize) residual: Vec<Constraint<F>>,
    /// The cluster's pristine input rows, returned ONLY when the
    /// cluster yielded no substitutions. An all-empty (final) round
    /// restores them into the constraint set untouched; rounds that
    /// solved anything free them inside the solve instead.
    pub(in crate::r1cs_optimize) unsolved_rows: Option<ClusterInput<F>>,
    /// True when a giant fallback cluster yielded zero substitutions and
    /// moved its untouched input rows into `unsolved_rows` instead of cloning
    /// them into `residual`. If another cluster in the same round did make
    /// progress, the driver cleans and emits `unsolved_rows` as `residual`.
    pub(in crate::r1cs_optimize) fallback_unsolved_reuses_rows: bool,
    pub(in crate::r1cs_optimize) fallback_len: usize,
    pub(in crate::r1cs_optimize) fallback_rounds: usize,
}

pub(super) fn apply_substitutions_to_all_constraints<F: FieldBackend>(
    constraints: &mut [Constraint<F>],
    subs: &SubstitutionMap<F>,
    filter: &SubKeyFilter,
) {
    if subs.is_empty() {
        return;
    }
    if constraints.len() < PARALLEL_SUBSTITUTION_THRESHOLD || rayon::current_num_threads() <= 1 {
        for constraint in constraints.iter_mut() {
            apply_substitution_to_constraint_in_place_filtered(constraint, subs, filter);
        }
        return;
    }

    constraints.par_iter_mut().for_each(|constraint| {
        apply_substitution_to_constraint_in_place_filtered(constraint, subs, filter);
    });
}

const PARALLEL_SIGNAL_CHUNK: usize = 2048;

/// Flat CSR chunk of unprotected signal indices per linear constraint,
/// eliminating millions of per-row heap `Vec<usize>` allocations.
pub(super) struct SignalChunk {
    /// `(row_idx, start_in_signals, len)`
    pub(super) rows: Vec<(usize, u32, u32)>,
    pub(super) signals: Vec<usize>,
    pub(super) max_sig: usize,
}

impl SignalChunk {
    #[inline]
    pub(super) fn iter_rows(&self) -> impl Iterator<Item = (usize, &[usize])> + '_ {
        self.rows.iter().map(|&(row_idx, start, len)| {
            let s = start as usize;
            (row_idx, &self.signals[s..s + len as usize])
        })
    }
}

pub(super) fn linear_signal_chunks_ordered<F: FieldBackend, P: WireSet>(
    constraints: &[Constraint<F>],
    protected: &P,
) -> Vec<SignalChunk> {
    if constraints.len() < PARALLEL_SIGNAL_THRESHOLD || rayon::current_num_threads() <= 1 {
        return vec![signal_chunk_sequential(0, constraints, protected)];
    }

    constraints
        .par_chunks(PARALLEL_SIGNAL_CHUNK)
        .enumerate()
        .map(|(chunk_idx, chunk)| {
            let base = chunk_idx * PARALLEL_SIGNAL_CHUNK;
            signal_chunk_sequential(base, chunk, protected)
        })
        .collect()
}

fn collect_unprotected_signals<F: FieldBackend, P: WireSet>(
    lc: &LinearCombination<F>,
    protected: &P,
    signals: &mut Vec<usize>,
    row_start: usize,
    max_sig: &mut usize,
) {
    let push_terms = |terms: &[(Variable, memory::FieldElement<F>)],
                      signals: &mut Vec<usize>,
                      max_sig: &mut usize| {
        for (var, _) in terms {
            let sig = var.index();
            if sig == Variable::ONE.index()
                || protected.contains_wire(sig)
                || signals[row_start..].contains(&sig)
            {
                continue;
            }
            if sig > *max_sig {
                *max_sig = sig;
            }
            signals.push(sig);
        }
    };
    if lc.is_simplified() {
        push_terms(lc.terms(), signals, max_sig);
    } else {
        let simplified = lc.simplify();
        push_terms(simplified.terms(), signals, max_sig);
    }
}

fn signal_chunk_sequential<F: FieldBackend, P: WireSet>(
    base: usize,
    constraints: &[Constraint<F>],
    protected: &P,
) -> SignalChunk {
    let mut rows = Vec::with_capacity(constraints.len());
    let mut signals = Vec::with_capacity(constraints.len().saturating_mul(2));
    let mut max_sig = 0usize;
    for (offset, constraint) in constraints.iter().enumerate() {
        let row_start = signals.len();
        if let Some(k) = constraint.a.constant_value() {
            if !k.is_zero() {
                collect_unprotected_signals(
                    &constraint.b,
                    protected,
                    &mut signals,
                    row_start,
                    &mut max_sig,
                );
                collect_unprotected_signals(
                    &constraint.c,
                    protected,
                    &mut signals,
                    row_start,
                    &mut max_sig,
                );
            } else {
                collect_unprotected_signals(
                    &constraint.c,
                    protected,
                    &mut signals,
                    row_start,
                    &mut max_sig,
                );
            }
        } else if let Some(k) = constraint.b.constant_value() {
            if !k.is_zero() {
                collect_unprotected_signals(
                    &constraint.a,
                    protected,
                    &mut signals,
                    row_start,
                    &mut max_sig,
                );
                collect_unprotected_signals(
                    &constraint.c,
                    protected,
                    &mut signals,
                    row_start,
                    &mut max_sig,
                );
            } else {
                collect_unprotected_signals(
                    &constraint.c,
                    protected,
                    &mut signals,
                    row_start,
                    &mut max_sig,
                );
            }
        } else {
            let Some((_k, other_lc, c_lc)) = is_linear(constraint) else {
                continue;
            };
            collect_unprotected_signals(
                &other_lc,
                protected,
                &mut signals,
                row_start,
                &mut max_sig,
            );
            collect_unprotected_signals(&c_lc, protected, &mut signals, row_start, &mut max_sig);
        }
        let len = signals.len() - row_start;
        if len > 0 {
            rows.push((base + offset, row_start as u32, len as u32));
        }
    }
    SignalChunk {
        rows,
        signals,
        max_sig,
    }
}

pub(in crate::r1cs_optimize) fn solve_clusters_ordered<F: FieldBackend, P: WireSet>(
    cluster_inputs: Vec<ClusterInput<F>>,
    round_protected: &P,
    var_freq: &VarFreq,
) -> Vec<SolvedCluster<F>> {
    if cluster_inputs.len() <= 1 || rayon::current_num_threads() <= 1 {
        let mut inv_cache: InvCache<F> = FxHashMap::default();
        return cluster_inputs
            .into_iter()
            .map(|rows| solve_one_cluster(rows, round_protected, var_freq, &mut inv_cache))
            .collect();
    }

    // Separate giant clusters (`>= 16_384` rows, e.g. the 696k-row fallback
    // cluster on ECDSAVerify) from small/medium clusters so:
    // 1. All small/medium clusters solve in parallel and free their input rows
    //    first, instead of overlapping in memory with the giant cluster's
    //    ~350 MiB internal working set; and
    // 2. Each giant cluster runs with full Rayon parallelism across all cores
    //    without contending against small-cluster workers.
    // Results are placed back in exact original `cluster_idx` order.
    const GIANT_CLUSTER_THRESHOLD: usize = 16_384;
    let total = cluster_inputs.len();
    let has_giant = cluster_inputs
        .iter()
        .any(|c| matches!(c, ClusterInput::Multi(v) if v.len() >= GIANT_CLUSTER_THRESHOLD));
    if !has_giant {
        return cluster_inputs
            .into_par_iter()
            .map_init(FxHashMap::default, |inv_cache, rows| {
                solve_one_cluster(rows, round_protected, var_freq, inv_cache)
            })
            .collect();
    }

    let mut small: Vec<(usize, ClusterInput<F>)> = Vec::with_capacity(total);
    let mut giant: Vec<(usize, ClusterInput<F>)> = Vec::new();
    for (idx, ci) in cluster_inputs.into_iter().enumerate() {
        if matches!(&ci, ClusterInput::Multi(v) if v.len() >= GIANT_CLUSTER_THRESHOLD) {
            giant.push((idx, ci));
        } else {
            small.push((idx, ci));
        }
    }

    let mut out: Vec<Option<SolvedCluster<F>>> = (0..total).map(|_| None).collect();
    let small_solved: Vec<(usize, SolvedCluster<F>)> = small
        .into_par_iter()
        .map_init(FxHashMap::default, |inv_cache, (idx, rows)| {
            (
                idx,
                solve_one_cluster(rows, round_protected, var_freq, inv_cache),
            )
        })
        .collect();
    for (idx, solved) in small_solved {
        out[idx] = Some(solved);
    }

    let mut inv_cache: InvCache<F> = FxHashMap::default();
    for (idx, rows) in giant {
        out[idx] = Some(solve_one_cluster(
            rows,
            round_protected,
            var_freq,
            &mut inv_cache,
        ));
    }

    out.into_iter()
        .map(|s| s.expect("every cluster solved"))
        .collect()
}

fn solve_singleton_cluster<F: FieldBackend, P: WireSet>(
    row: Constraint<F>,
    round_protected: &P,
    var_freq: &VarFreq,
    inv_cache: &mut InvCache<F>,
) -> SolvedCluster<F> {
    // Fast path for size-1 linear clusters (Picker::MaxFrequency, no local
    // protected set, no Gauss elimination loop, no HashSet/FxHashMap alloc).
    if let Some(combined) = linear_constraint_combined(&row) {
        if let Some((var, expr)) =
            solve_for_variable_simplified(&combined, round_protected, var_freq, inv_cache)
        {
            return SolvedCluster {
                subs: ClusterSubs::Single(var.index(), expr),
                residual: Vec::new(),
                unsolved_rows: None,
                fallback_unsolved_reuses_rows: false,
                fallback_len: 0,
                fallback_rounds: 0,
            };
        }
        let residual = if combined.terms().is_empty() {
            Vec::new()
        } else {
            vec![Constraint {
                a: LinearCombination::from_constant(FieldElement::one()),
                b: combined,
                c: LinearCombination::zero(),
            }]
        };
        return SolvedCluster {
            subs: ClusterSubs::Empty,
            residual,
            unsolved_rows: Some(ClusterInput::Single(row)),
            fallback_unsolved_reuses_rows: false,
            fallback_len: 0,
            fallback_rounds: 0,
        };
    }

    // Non-linear or `0 * B = 0` tautology: matches `solve_cluster_linear`.
    let residual = if is_linear(&row).is_some() {
        Vec::new()
    } else {
        vec![row.clone()]
    };
    SolvedCluster {
        subs: ClusterSubs::Empty,
        residual,
        unsolved_rows: Some(ClusterInput::Single(row)),
        fallback_unsolved_reuses_rows: false,
        fallback_len: 0,
        fallback_rounds: 0,
    }
}

fn solve_one_cluster<F: FieldBackend, P: WireSet>(
    input: ClusterInput<F>,
    round_protected: &P,
    var_freq: &VarFreq,
    inv_cache: &mut InvCache<F>,
) -> SolvedCluster<F> {
    let rows = match input {
        ClusterInput::Single(row) => {
            return solve_singleton_cluster(row, round_protected, var_freq, inv_cache);
        }
        ClusterInput::Multi(rows) => rows,
    };

    if rows.len() > CLUSTER_FALLBACK_THRESHOLD {
        // Run the greedy eliminator in place without cloning `rows`:
        // `optimize_linear_with_protected_set_cluster` skips post-loop
        // dedup/trivial cleanup when `subs.is_empty()`, leaving `subset`
        // byte-for-byte pristine for an all-empty-round restore.
        let mut subset = rows;
        let input_len = subset.len();
        let (subs, stats) =
            optimize_linear_with_protected_set_cluster(&mut subset, 0, round_protected);
        if subs.is_empty() {
            return SolvedCluster {
                subs: ClusterSubs::Empty,
                residual: Vec::new(),
                unsolved_rows: Some(ClusterInput::Multi(subset)),
                fallback_unsolved_reuses_rows: true,
                fallback_len: input_len,
                fallback_rounds: stats.rounds,
            };
        }
        return SolvedCluster {
            subs: ClusterSubs::Map(subs),
            residual: subset,
            unsolved_rows: None,
            fallback_unsolved_reuses_rows: false,
            fallback_len: input_len,
            fallback_rounds: stats.rounds,
        };
    }

    let (subs, residual) = solve_cluster_linear(&rows, round_protected, var_freq, inv_cache);
    let unsolved_rows = if subs.is_empty() {
        Some(ClusterInput::Multi(rows))
    } else {
        None
    };
    let subs = if subs.is_empty() {
        ClusterSubs::Empty
    } else {
        ClusterSubs::Map(subs)
    };
    SolvedCluster {
        subs,
        residual,
        unsolved_rows,
        fallback_unsolved_reuses_rows: false,
        fallback_len: 0,
        fallback_rounds: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::ConstraintSystem;
    use crate::r1cs_optimize::linear_cluster::build_clusters_by_signal;
    use crate::r1cs_optimize::predicates::compute_variable_frequency;
    use crate::r1cs_optimize::tests::make_lc_var;
    use memory::Bn254Fr;
    use std::collections::HashSet;

    #[test]
    fn solve_clusters_preserves_cluster_order() {
        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        let a = cs.alloc_witness();
        let b = cs.alloc_witness();
        let c = cs.alloc_witness();
        let d = cs.alloc_witness();

        cs.enforce_equal(make_lc_var(a), make_lc_var(b));
        cs.enforce_equal(make_lc_var(c), make_lc_var(d));

        let constraints = cs.constraints().to_vec();
        let protected: HashSet<usize> = (0..=cs.num_pub_inputs()).collect();
        let clusters = build_clusters_by_signal(&constraints, &protected);
        let var_freq = compute_variable_frequency(&constraints);

        let cluster_inputs: Vec<ClusterInput<_>> = clusters
            .iter()
            .map(|cluster| {
                if cluster.len() == 1 {
                    ClusterInput::Single(constraints[cluster[0]].clone())
                } else {
                    ClusterInput::Multi(cluster.iter().map(|&i| constraints[i].clone()).collect())
                }
            })
            .collect();
        let solved = solve_clusters_ordered(cluster_inputs, &protected, &var_freq);

        assert_eq!(clusters.len(), 2);
        assert_eq!(solved.len(), 2);
        let mut s0 = SubstitutionMap::default();
        let mut s1 = SubstitutionMap::default();
        let mut it = solved.into_iter();
        it.next().unwrap().subs.insert_into(&mut s0);
        it.next().unwrap().subs.insert_into(&mut s1);
        assert!(s0.keys().all(|k| *k == a.index() || *k == b.index()));
        assert!(s1.keys().all(|k| *k == c.index() || *k == d.index()));
    }

    #[test]
    fn signal_entries_keep_constraint_order() {
        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        let public = cs.alloc_input();
        let mut vars = Vec::new();
        for _ in 0..(PARALLEL_SIGNAL_THRESHOLD + 3) {
            vars.push(cs.alloc_witness());
        }
        for window in vars.windows(2) {
            cs.enforce_equal(make_lc_var(window[0]), make_lc_var(window[1]));
        }
        cs.enforce_equal(make_lc_var(public), make_lc_var(vars[0]));

        let protected: HashSet<usize> = (0..=cs.num_pub_inputs()).collect();
        let chunks = linear_signal_chunks_ordered(cs.constraints(), &protected);
        let entries: Vec<(usize, Vec<usize>)> = chunks
            .iter()
            .flat_map(|c| c.iter_rows().map(|(row, sigs)| (row, sigs.to_vec())))
            .collect();

        assert!(entries.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(entries[0].0, 0);
        assert!(!entries.last().expect("entries").1.contains(&public.index()));
    }

    #[test]
    fn apply_substitutions_rewrites_every_constraint() {
        use crate::r1cs::LinearCombination;
        use memory::FieldElement;

        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        let x = cs.alloc_witness();
        let y = cs.alloc_witness();
        let z = cs.alloc_witness();
        cs.enforce_equal(make_lc_var(x), make_lc_var(y));
        cs.enforce_equal(make_lc_var(y), make_lc_var(z));

        let mut constraints = cs.constraints().to_vec();
        let mut subs = SubstitutionMap::<Bn254Fr>::default();
        subs.insert(
            y.index(),
            LinearCombination::from_constant(FieldElement::from_u64(7)),
        );

        let filter = SubKeyFilter::from_subs(&subs);
        apply_substitutions_to_all_constraints(&mut constraints, &subs, &filter);

        for constraint in &constraints {
            assert!(
                constraint
                    .a
                    .terms()
                    .iter()
                    .chain(constraint.b.terms().iter())
                    .chain(constraint.c.terms().iter())
                    .all(|(var, _)| *var != y),
                "every reference to the substituted wire must be rewritten"
            );
        }
    }

    #[test]
    fn apply_substitutions_skips_untouched_constraints() {
        use crate::r1cs::LinearCombination;
        use memory::FieldElement;

        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        let x = cs.alloc_witness();
        let y = cs.alloc_witness();
        let z = cs.alloc_witness();
        let untouched = cs.alloc_witness();
        cs.enforce_equal(make_lc_var(x), make_lc_var(y));
        cs.enforce_equal(make_lc_var(untouched), make_lc_var(z));

        let mut constraints = cs.constraints().to_vec();
        let before_untouched = constraints[1].clone();
        let mut subs = SubstitutionMap::<Bn254Fr>::default();
        subs.insert(
            y.index(),
            LinearCombination::from_constant(FieldElement::from_u64(7)),
        );

        let filter = SubKeyFilter::from_subs(&subs);
        apply_substitutions_to_all_constraints(&mut constraints, &subs, &filter);

        let touched_has_constant = constraints[0]
            .a
            .terms()
            .iter()
            .chain(constraints[0].b.terms().iter())
            .chain(constraints[0].c.terms().iter())
            .any(|(var, _)| *var == Variable::ONE);
        assert!(
            touched_has_constant,
            "touched constraint should receive the substitution"
        );
        assert_eq!(constraints[1].a.terms(), before_untouched.a.terms());
        assert_eq!(constraints[1].b.terms(), before_untouched.b.terms());
        assert_eq!(constraints[1].c.terms(), before_untouched.c.terms());
    }
}
