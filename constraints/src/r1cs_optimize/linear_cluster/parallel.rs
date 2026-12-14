use rayon::prelude::*;
use rustc_hash::FxHashMap;

use memory::{FieldBackend, FieldElement};

use super::{solve_cluster_linear, CLUSTER_FALLBACK_THRESHOLD};
use crate::r1cs::{Constraint, LinearCombination, Variable};
use crate::r1cs_optimize::flatten::SubKeyFilter;
use crate::r1cs_optimize::linear::optimize_linear_with_protected_set;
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
pub(super) enum ClusterInput<F: FieldBackend> {
    Single(Constraint<F>),
    Multi(Vec<Constraint<F>>),
}

/// Substitutions produced by one cluster solve. Avoids allocating a
/// `SubstitutionMap` (`FxHashMap`) for every size-1 singleton cluster.
pub(super) enum ClusterSubs<F: FieldBackend> {
    Empty,
    Single(usize, LinearCombination<F>),
    Map(SubstitutionMap<F>),
}

impl<F: FieldBackend> ClusterSubs<F> {
    #[inline]
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(_, _) => 1,
            Self::Map(m) => m.len(),
        }
    }

    pub(super) fn insert_into(self, dst: &mut SubstitutionMap<F>) {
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

pub(super) struct SolvedCluster<F: FieldBackend> {
    pub(super) subs: ClusterSubs<F>,
    pub(super) residual: Vec<Constraint<F>>,
    /// The cluster's pristine input rows, returned ONLY when the
    /// cluster yielded no substitutions. An all-empty (final) round
    /// restores them into the constraint set untouched; rounds that
    /// solved anything free them inside the solve instead.
    pub(super) unsolved_rows: Option<ClusterInput<F>>,
    pub(super) fallback_len: usize,
    pub(super) fallback_rounds: usize,
}

pub(super) fn apply_substitutions_to_all_constraints<F: FieldBackend>(
    constraints: &mut [Constraint<F>],
    subs: &SubstitutionMap<F>,
    filter: &SubKeyFilter,
) {
    if subs.is_empty() {
        return;
    }
    if constraints.len() < PARALLEL_SUBSTITUTION_THRESHOLD {
        for constraint in constraints.iter_mut() {
            apply_substitution_to_constraint_in_place_filtered(constraint, subs, filter);
        }
        return;
    }

    constraints.par_iter_mut().for_each(|constraint| {
        apply_substitution_to_constraint_in_place_filtered(constraint, subs, filter);
    });
}

pub(super) fn linear_signal_entries_ordered<F: FieldBackend, P: WireSet>(
    constraints: &[Constraint<F>],
    protected: &P,
) -> Vec<(usize, Vec<usize>)> {
    if constraints.len() < PARALLEL_SIGNAL_THRESHOLD {
        return signal_entries_sequential(0, constraints, protected);
    }

    constraints
        .par_chunks(PARALLEL_SIGNAL_THRESHOLD)
        .enumerate()
        .map(|(chunk_idx, chunk)| {
            let base = chunk_idx * PARALLEL_SIGNAL_THRESHOLD;
            signal_entries_sequential(base, chunk, protected)
        })
        .collect::<Vec<_>>()
        .into_iter()
        .flatten()
        .collect()
}

fn collect_unprotected_signals<F: FieldBackend, P: WireSet>(
    lc: &LinearCombination<F>,
    protected: &P,
    signals: &mut Vec<usize>,
) {
    let push_terms = |terms: &[(Variable, memory::FieldElement<F>)], signals: &mut Vec<usize>| {
        for (var, _) in terms {
            let sig = var.index();
            if sig == Variable::ONE.index()
                || protected.contains_wire(sig)
                || signals.contains(&sig)
            {
                continue;
            }
            signals.push(sig);
        }
    };
    if lc.is_simplified() {
        push_terms(lc.terms(), signals);
    } else {
        let simplified = lc.simplify();
        push_terms(simplified.terms(), signals);
    }
}

fn signal_entries_sequential<F: FieldBackend, P: WireSet>(
    base: usize,
    constraints: &[Constraint<F>],
    protected: &P,
) -> Vec<(usize, Vec<usize>)> {
    let mut entries = Vec::with_capacity(constraints.len());
    for (offset, constraint) in constraints.iter().enumerate() {
        let mut signals = Vec::new();
        if let Some(k) = constraint.a.constant_value() {
            if !k.is_zero() {
                collect_unprotected_signals(&constraint.b, protected, &mut signals);
                collect_unprotected_signals(&constraint.c, protected, &mut signals);
            } else {
                collect_unprotected_signals(&constraint.c, protected, &mut signals);
            }
        } else if let Some(k) = constraint.b.constant_value() {
            if !k.is_zero() {
                collect_unprotected_signals(&constraint.a, protected, &mut signals);
                collect_unprotected_signals(&constraint.c, protected, &mut signals);
            } else {
                collect_unprotected_signals(&constraint.c, protected, &mut signals);
            }
        } else {
            let Some((_k, other_lc, c_lc)) = is_linear(constraint) else {
                continue;
            };
            collect_unprotected_signals(&other_lc, protected, &mut signals);
            collect_unprotected_signals(&c_lc, protected, &mut signals);
        }
        if !signals.is_empty() {
            entries.push((base + offset, signals));
        }
    }
    entries
}

pub(super) fn solve_clusters_ordered<F: FieldBackend, P: WireSet>(
    cluster_inputs: Vec<ClusterInput<F>>,
    round_protected: &P,
    var_freq: &VarFreq,
) -> Vec<SolvedCluster<F>> {
    if cluster_inputs.len() <= 1 {
        let mut inv_cache: InvCache<F> = FxHashMap::default();
        return cluster_inputs
            .into_iter()
            .map(|rows| solve_one_cluster(rows, round_protected, var_freq, &mut inv_cache))
            .collect();
    }

    cluster_inputs
        .into_par_iter()
        .map_init(FxHashMap::default, |inv_cache, rows| {
            solve_one_cluster(rows, round_protected, var_freq, inv_cache)
        })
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
        // The greedy eliminator mutates its input into residual form,
        // so it runs on a copy; the pristine rows are kept only when
        // nothing was solved (the all-empty-round restore needs them)
        // and freed right here otherwise.
        let mut subset = rows.clone();
        let input_len = subset.len();
        let (subs, stats) = optimize_linear_with_protected_set(&mut subset, 0, round_protected);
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
        return SolvedCluster {
            subs,
            residual: subset,
            unsolved_rows,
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
        let entries = linear_signal_entries_ordered(cs.constraints(), &protected);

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
