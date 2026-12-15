//! O1 pass — linear constraint elimination + constraint deduplication.
//!
//! `optimize_linear` is the public entry; it runs to fixpoint,
//! per-round:
//!
//! 1. Compute variable-frequency heuristic.
//! 2. For each still-linear constraint, solve for the best
//!    non-protected variable and record the substitution.
//! 3. Drop solved constraints, apply substitutions to the rest,
//!    sweep trivially-satisfied constraints.
//! 4. Compose new substitutions into previously-recorded ones.
//!
//! After the fixpoint converges, two clean-up phases run once:
//! `deduplicate_constraints` (commutative A×B=C hash) and a final
//! trivial-satisfaction sweep.
//!
//! `optimize_linear_with_protected` is the internal variant that
//! accepts an extra set of variable indices to protect — used by
//! the O2 pass to shield decomposition wires during DEDUCE
//! processing.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};

use memory::FieldBackend;

use super::flatten::{resolve_cycles, SubKeyFilter};
use super::linear_combine::{
    linear_constraint_combined, linear_constraint_combined_profiled, CombineProfile,
};
use super::predicates::{
    compute_variable_frequency_sparse, count_nonlinear_constraints, retain_nontrivial_constraints,
};
use super::substitution::{
    apply_substitution_in_place_filtered, apply_substitution_to_constraint_in_place_filtered,
    solve_for_variable_simplified_profiled, solve_for_variable_simplified_with_extra, InvCache,
    SolveProfile,
};
use super::timing::O1Timings;
use super::types::{ProtectedSet, R1CSOptimizeResult, SubstitutionMap, WireSet};
use crate::r1cs::{Constraint, LinearCombination};

const PARALLEL_DEDUP_THRESHOLD: usize = 512;
const PARALLEL_GREEDY_SUBSTITUTION_THRESHOLD: usize = 512;

#[derive(Default)]
struct GreedyScanStats {
    rows_seen: usize,
    linear_candidates: usize,
    solved: usize,
    raw_combined_terms: usize,
    combined_terms: usize,
    max_combined_terms: usize,
    solve_candidate_terms: usize,
    solve_result_terms: usize,
    max_solve_result_terms: usize,
    pivot_coeff_one: usize,
    pivot_coeff_neg_one: usize,
    pivot_coeff_other: usize,
    combine_c_only: usize,
    combine_sorted_inputs: usize,
    combine_sorted_path_eligible: usize,
    combine_sorted_disjoint: usize,
    combine_small_sorted_disjoint: usize,
    combine_cross_overlaps: usize,
    combine_max_cross_overlaps: usize,
}

impl GreedyScanStats {
    fn record_round_rows(&mut self, rows: usize) {
        self.rows_seen += rows;
    }

    fn record_linear_candidate<F: FieldBackend>(
        &mut self,
        profile: CombineProfile,
        combined: &LinearCombination<F>,
    ) {
        let terms = combined.terms().len();
        self.linear_candidates += 1;
        self.raw_combined_terms += profile.raw_terms;
        self.combined_terms += terms;
        self.max_combined_terms = self.max_combined_terms.max(terms);
        if profile.c_only {
            self.combine_c_only += 1;
        }
        if profile.sorted_inputs {
            self.combine_sorted_inputs += 1;
        }
        if profile.sorted_path_eligible {
            self.combine_sorted_path_eligible += 1;
        }
        if profile.sorted_disjoint {
            self.combine_sorted_disjoint += 1;
        }
        if profile.small_sorted_disjoint {
            self.combine_small_sorted_disjoint += 1;
        }
        self.combine_cross_overlaps += profile.cross_overlaps;
        self.combine_max_cross_overlaps =
            self.combine_max_cross_overlaps.max(profile.cross_overlaps);
    }

    fn record_solved(&mut self) {
        self.solved += 1;
    }

    fn record_solved_profile(&mut self, profile: SolveProfile) {
        self.record_solved();
        self.solve_candidate_terms += profile.candidate_terms;
        self.solve_result_terms += profile.result_terms;
        self.max_solve_result_terms = self.max_solve_result_terms.max(profile.result_terms);
        if profile.pivot_coeff_one {
            self.pivot_coeff_one += 1;
        } else if profile.pivot_coeff_neg_one {
            self.pivot_coeff_neg_one += 1;
        } else {
            self.pivot_coeff_other += 1;
        }
    }

    fn print(&self) {
        let avg_combined_terms = if self.linear_candidates == 0 {
            0.0
        } else {
            self.combined_terms as f64 / self.linear_candidates as f64
        };
        let avg_raw_terms = if self.linear_candidates == 0 {
            0.0
        } else {
            self.raw_combined_terms as f64 / self.linear_candidates as f64
        };
        let simplified_ratio = if self.raw_combined_terms == 0 {
            0.0
        } else {
            self.combined_terms as f64 / self.raw_combined_terms as f64
        };
        let avg_solve_candidate_terms = if self.solved == 0 {
            0.0
        } else {
            self.solve_candidate_terms as f64 / self.solved as f64
        };
        let avg_solve_result_terms = if self.solved == 0 {
            0.0
        } else {
            self.solve_result_terms as f64 / self.solved as f64
        };
        eprintln!(
            "[O1-fallback] scan stats rows={} linear={} solved={} raw_combined_terms={} combined_terms={} avg_raw_terms={:.2} avg_combined_terms={:.2} simplified_ratio={:.3} max_combined_terms={} avg_solve_candidate_terms={:.2} avg_solve_result_terms={:.2} max_solve_result_terms={} pivot_coeff_one={} pivot_coeff_neg_one={} pivot_coeff_other={} combine_c_only={} combine_sorted_inputs={} combine_sorted_path_eligible={} combine_sorted_disjoint={} combine_small_sorted_disjoint={} combine_cross_overlaps={} combine_max_cross_overlaps={}",
            self.rows_seen,
            self.linear_candidates,
            self.solved,
            self.raw_combined_terms,
            self.combined_terms,
            avg_raw_terms,
            avg_combined_terms,
            simplified_ratio,
            self.max_combined_terms,
            avg_solve_candidate_terms,
            avg_solve_result_terms,
            self.max_solve_result_terms,
            self.pivot_coeff_one,
            self.pivot_coeff_neg_one,
            self.pivot_coeff_other,
            self.combine_c_only,
            self.combine_sorted_inputs,
            self.combine_sorted_path_eligible,
            self.combine_sorted_disjoint,
            self.combine_small_sorted_disjoint,
            self.combine_cross_overlaps,
            self.combine_max_cross_overlaps,
        );
    }
}

/// Run greedy iterative linear constraint elimination to fixpoint.
///
/// Protected variables (ONE + public inputs, indices `0..=num_pub_inputs`)
/// are never substituted away.
///
/// Not the public O1 driver -- `r1cs_optimize::optimize_linear` is
/// an alias for `linear_cluster::optimize_linear_clustered`. This
/// function is preserved as a `pub(super)` helper because:
///   1. `linear_cluster::optimize_linear_clustered_with_protected`
///      uses it as the per-cluster fallback for clusters whose size
///      exceeds `CLUSTER_FALLBACK_THRESHOLD` (greedy reaches the same
///      linear fixpoint as Gauss but in batched rounds, scaling
///      linearly per round in cluster size).
///   2. A handful of internal tests still exercise the greedy
///      heuristic explicitly (e.g. `test_frequency_heuristic_greedy`).
#[allow(dead_code)] // wrapper retained for tests exercising greedy directly
pub(super) fn optimize_linear_greedy<F: FieldBackend>(
    constraints: &mut Vec<Constraint<F>>,
    num_pub_inputs: usize,
) -> (SubstitutionMap<F>, R1CSOptimizeResult) {
    optimize_linear_with_protected(constraints, num_pub_inputs, &HashSet::new())
}

/// Like `optimize_linear_greedy`, but also protects additional variable
/// indices from substitution. Used by:
/// - `linear_cluster::optimize_linear_clustered_with_protected` as the
///   per-cluster fallback for clusters above
///   `CLUSTER_FALLBACK_THRESHOLD`.
/// - `deduce::optimize_o2_with_deducer` historically; the current
///   call sites use the clustered variant.
pub(super) fn optimize_linear_with_protected<F: FieldBackend>(
    constraints: &mut Vec<Constraint<F>>,
    num_pub_inputs: usize,
    extra_protected: &HashSet<usize>,
) -> (SubstitutionMap<F>, R1CSOptimizeResult) {
    let base = ProtectedSet::new(num_pub_inputs, extra_protected);
    optimize_linear_with_protected_set(constraints, num_pub_inputs, &base)
}

/// Zero-clone inner driver for [`optimize_linear_with_protected`] that borrows
/// the caller's outer [`WireSet`] by reference and tracks only wires eliminated
/// within this call in a local `FxHashSet`.
pub(super) fn optimize_linear_with_protected_set<F: FieldBackend, P: WireSet>(
    constraints: &mut Vec<Constraint<F>>,
    num_pub_inputs: usize,
    base_protected: &P,
) -> (SubstitutionMap<F>, R1CSOptimizeResult) {
    optimize_linear_with_protected_set_inner(constraints, num_pub_inputs, base_protected, false)
}

/// Variant for giant-cluster fallback in `linear_cluster`: when no linear
/// variable can be solved at all (`all_subs.is_empty()`), returns early
/// WITHOUT mutating `constraints` (skipping dedup/trivial cleanup), so the
/// caller can avoid cloning the giant cluster's input rows just to preserve
/// them for an all-empty-round restore.
pub(super) fn optimize_linear_with_protected_set_cluster<F: FieldBackend, P: WireSet>(
    constraints: &mut Vec<Constraint<F>>,
    num_pub_inputs: usize,
    base_protected: &P,
) -> (SubstitutionMap<F>, R1CSOptimizeResult) {
    optimize_linear_with_protected_set_inner(constraints, num_pub_inputs, base_protected, true)
}

fn optimize_linear_with_protected_set_inner<F: FieldBackend, P: WireSet>(
    constraints: &mut Vec<Constraint<F>>,
    num_pub_inputs: usize,
    base_protected: &P,
    skip_cleanup_if_empty: bool,
) -> (SubstitutionMap<F>, R1CSOptimizeResult) {
    let constraints_before = constraints.len();

    // Local claimed set: public inputs (when `num_pub_inputs > 0` and caller
    // didn't already put them in `base_protected`) plus every wire eliminated
    // in any round of THIS call. `base_protected` is queried by immutable ref
    // with zero cloning.
    let mut claimed: FxHashSet<usize> = (0..=num_pub_inputs).collect();

    let mut all_subs: SubstitutionMap<F> = FxHashMap::default();
    let mut rounds = 0usize;
    let mut round_details: Vec<(usize, usize)> = Vec::new();
    let mut total_trivial_removed = 0usize;
    let mut timings = O1Timings::from_env();
    let mut scan_stats = if timings.enabled() {
        Some(GreedyScanStats::default())
    } else {
        None
    };
    // Memoize pivot inversions across all rounds. With ≥93 % duplicate-rate
    // observed on every workload measured (99.98 % on SHA-256 message-block
    // bit operations), the working set stays in the low hundreds and the
    // map dominates the saved Fermat-LT `pow(p-2)` cost.
    let mut inv_cache: InvCache<F> = FxHashMap::default();

    loop {
        rounds += 1;

        // Compute variable frequency for this round's heuristic
        let var_freq = timings.time(0, || compute_variable_frequency_sparse(constraints));

        let mut round_subs: SubstitutionMap<F> = FxHashMap::default();
        let mut remove_mask = vec![false; constraints.len()];
        let mut linear_eliminated = 0usize;

        // Count non-linear constraints before this round (for instrumentation)
        let nonlinear_before = timings.time(1, || count_nonlinear_constraints(constraints));

        // `claimed` is mutated in place as new substitutions are claimed: once
        // a variable is chosen in any round, no later constraint may solve for
        // it again.
        timings.time(2, || {
            if let Some(stats) = scan_stats.as_mut() {
                stats.record_round_rows(constraints.len());
                for (idx, constraint) in constraints.iter().enumerate() {
                    if let Some(candidate) = linear_constraint_combined_profiled(constraint) {
                        stats.record_linear_candidate(candidate.profile, &candidate.combined);
                        if let Some((var, expr, profile)) = solve_for_variable_simplified_profiled(
                            &candidate.combined,
                            base_protected,
                            Some(&claimed),
                            &var_freq,
                            &mut inv_cache,
                        ) {
                            stats.record_solved_profile(profile);
                            claimed.insert(var.index());
                            round_subs.insert(var.index(), expr);
                            remove_mask[idx] = true;
                            linear_eliminated += 1;
                        }
                    }
                }
            } else {
                for (idx, constraint) in constraints.iter().enumerate() {
                    if let Some(combined) = linear_constraint_combined(constraint) {
                        if let Some((var, expr)) = solve_for_variable_simplified_with_extra(
                            &combined,
                            base_protected,
                            Some(&claimed),
                            &var_freq,
                            &mut inv_cache,
                        ) {
                            claimed.insert(var.index());
                            round_subs.insert(var.index(), expr);
                            remove_mask[idx] = true;
                            linear_eliminated += 1;
                        }
                    }
                }
            }
        });

        if round_subs.is_empty() {
            rounds -= 1; // Don't count empty round
            break;
        }

        // Drop eliminated constraints + apply substitutions in place to
        // the survivors. Two-cursor compaction over the existing Vec so
        // we avoid allocating a fresh Vec<Constraint> per round.
        let n = constraints.len();
        let use_parallel =
            n >= PARALLEL_GREEDY_SUBSTITUTION_THRESHOLD && rayon::current_num_threads() > 1;
        let round_filter = SubKeyFilter::from_subs(&round_subs);
        if use_parallel {
            timings.time(3, || {
                constraints
                    .par_iter_mut()
                    .zip(remove_mask.par_iter())
                    .for_each(|(constraint, remove)| {
                        if !*remove {
                            apply_substitution_to_constraint_in_place_filtered(
                                constraint,
                                &round_subs,
                                &round_filter,
                            );
                        }
                    });
            });
        }

        timings.time(4, || {
            let mut write = 0usize;
            for (read, remove) in remove_mask.into_iter().enumerate() {
                if remove {
                    continue;
                }
                if write != read {
                    constraints.swap(write, read);
                }
                if !use_parallel {
                    apply_substitution_to_constraint_in_place_filtered(
                        &mut constraints[write],
                        &round_subs,
                        &round_filter,
                    );
                }
                write += 1;
            }
            constraints.truncate(write);
        });

        // Remove trivially-satisfied constraints (0*B=0, k1*k2=k3)
        let trivial_this_round = timings.time(5, || retain_nontrivial_constraints(constraints));
        total_trivial_removed += trivial_this_round;

        // Count how many non-linear constraints became linear after substitution
        let nonlinear_after = timings.time(6, || count_nonlinear_constraints(constraints));
        let newly_linear = nonlinear_before.saturating_sub(nonlinear_after + linear_eliminated);

        round_details.push((linear_eliminated, newly_linear));

        // Compose with previous substitutions: apply new subs to old
        // expressions in place. Avoids the prior allocation of a fresh
        // LC per substitution-map entry per round.
        timings.time(7, || {
            if all_subs.is_empty() {
                all_subs = round_subs;
            } else {
                if all_subs.len() >= 4096 && rayon::current_num_threads() > 1 {
                    all_subs.par_iter_mut().for_each(|(_, expr)| {
                        apply_substitution_in_place_filtered(expr, &round_subs, &round_filter);
                    });
                } else {
                    for expr in all_subs.values_mut() {
                        apply_substitution_in_place_filtered(expr, &round_subs, &round_filter);
                    }
                }
                all_subs.reserve(round_subs.len());
                all_subs.extend(round_subs);
            }
        });
    }

    if skip_cleanup_if_empty && all_subs.is_empty() {
        let result = R1CSOptimizeResult {
            constraints_before,
            constraints_after: constraints.len(),
            variables_eliminated: 0,
            duplicates_removed: 0,
            trivial_removed: total_trivial_removed,
            rounds,
            round_details,
        };
        return (all_subs, result);
    }

    // The batch solves every pivot from the original rows, so the
    // accumulated map can cycle a wire to another eliminated the same round
    // (`subs[a]` references `b`, `subs[b]` references `a`). Break those
    // cycles here, on this pass's own map, before the caller composes it
    // into a larger map (composition rewrites values one-pass and would
    // hide a cycle's edges from the resolver). A rank-deficient cycle
    // re-emits the rows its deficiency exposes. The caller rewrites the
    // survivors against the now-acyclic map (see
    // `flatten::canonicalize_against_constraints`).
    let leftover_rows = timings.time(10, || resolve_cycles(&mut all_subs));
    constraints.extend(leftover_rows);

    // Step 2: Remove duplicate non-linear constraints.
    // After variable substitution, constraints from different template instances
    // (wired via AssertEq) can become identical. Deduplicate by hashing.
    let before_dedup = constraints.len();
    timings.time(8, || deduplicate_constraints(constraints));
    let duplicates_removed = before_dedup - constraints.len();

    // Step 3: Final trivial constraint removal (post-dedup may expose more).
    total_trivial_removed += timings.time(9, || retain_nontrivial_constraints(constraints));

    let result = R1CSOptimizeResult {
        constraints_before,
        constraints_after: constraints.len(),
        variables_eliminated: all_subs.len(),
        duplicates_removed,
        trivial_removed: total_trivial_removed,
        rounds,
        round_details,
    };

    if timings.enabled() {
        eprintln!(
            "[O1-fallback] constraints={} -> {} rounds={} eliminated={} dedup={} trivial={}",
            result.constraints_before,
            result.constraints_after,
            result.rounds,
            result.variables_eliminated,
            result.duplicates_removed,
            result.trivial_removed,
        );
        if let Some(stats) = scan_stats {
            stats.print();
        }
    }
    timings.print(
        "O1-fallback",
        &[
            "frequency",
            "count before",
            "scan solve",
            "parallel subst",
            "compact subst",
            "trivial",
            "count after",
            "compose subs",
            "dedup",
            "final trivial",
            "canonicalize",
        ],
    );

    (all_subs, result)
}

/// Remove duplicate constraints (same A, B, C after simplification), preserving
/// deterministic first-seen order. Also removes commuted duplicates
/// (`A*B=C == B*A=C`).
///
/// Uses canonical 64-bit hashes over internal canonical field representations
/// (avoiding millions of Montgomery reductions and per-constraint `Vec<u8>`
/// allocations), followed by exact canonical term equality checks on hash
/// matches so hash collisions can never drop distinct constraints.
pub(super) fn deduplicate_constraints<F: FieldBackend>(constraints: &mut Vec<Constraint<F>>) {
    let n = constraints.len();
    if n <= 1 {
        return;
    }

    if n < PARALLEL_DEDUP_THRESHOLD || rayon::current_num_threads() <= 1 {
        let mut first_by_hash: FxHashMap<u64, usize> =
            FxHashMap::with_capacity_and_hasher(n, Default::default());
        let mut overflow: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
        let mut keep = vec![true; n];
        for idx in 0..n {
            let h = constraint_hash64(&constraints[idx]);
            if let Some(&first) = first_by_hash.get(&h) {
                if constraints_canon_eq(&constraints[first], &constraints[idx]) {
                    keep[idx] = false;
                    continue;
                }
                let extras = overflow.entry(h).or_default();
                if extras
                    .iter()
                    .any(|&prev| constraints_canon_eq(&constraints[prev], &constraints[idx]))
                {
                    keep[idx] = false;
                } else {
                    extras.push(idx);
                }
            } else {
                first_by_hash.insert(h, idx);
            }
        }
        compact_by_keep(constraints, &keep);
        return;
    }

    const NUM_SHARDS: usize = 64;
    let hashes: Vec<u64> = constraints.par_iter().map(constraint_hash64).collect();

    // Bucket indices in ascending order so each shard keeps the earliest index
    // of every equivalence class, matching sequential first-seen order exactly.
    let mut shards: Vec<Vec<(u64, usize)>> = (0..NUM_SHARDS)
        .map(|_| Vec::with_capacity(n / NUM_SHARDS + 16))
        .collect();
    for (idx, &h) in hashes.iter().enumerate() {
        let shard = ((h >> 32) as usize) & (NUM_SHARDS - 1);
        shards[shard].push((h, idx));
    }
    drop(hashes);

    let constraints_ref: &[Constraint<F>] = constraints;
    let dup_indices: Vec<usize> = shards
        .into_par_iter()
        .map(|shard| {
            let mut dups = Vec::new();
            let mut first_by_hash: FxHashMap<u64, usize> =
                FxHashMap::with_capacity_and_hasher(shard.len(), Default::default());
            let mut overflow: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
            for (h, idx) in shard {
                if let Some(&first) = first_by_hash.get(&h) {
                    if constraints_canon_eq(&constraints_ref[first], &constraints_ref[idx]) {
                        dups.push(idx);
                        continue;
                    }
                    let extras = overflow.entry(h).or_default();
                    if extras.iter().any(|&prev| {
                        constraints_canon_eq(&constraints_ref[prev], &constraints_ref[idx])
                    }) {
                        dups.push(idx);
                    } else {
                        extras.push(idx);
                    }
                } else {
                    first_by_hash.insert(h, idx);
                }
            }
            dups
        })
        .collect::<Vec<_>>()
        .into_iter()
        .flatten()
        .collect();

    if dup_indices.is_empty() {
        return;
    }

    let mut keep = vec![true; n];
    for idx in dup_indices {
        keep[idx] = false;
    }
    compact_by_keep(constraints, &keep);
}

fn compact_by_keep<F: FieldBackend>(constraints: &mut Vec<Constraint<F>>, keep: &[bool]) {
    let mut write = 0usize;
    for (read, &kept) in keep.iter().enumerate().take(constraints.len()) {
        if !kept {
            continue;
        }
        if write != read {
            constraints.swap(write, read);
        }
        write += 1;
    }
    constraints.truncate(write);
}

#[inline]
fn lc_hash64<F: FieldBackend>(lc: &LinearCombination<F>) -> u64 {
    let mut hasher = FxHasher::default();
    if lc.is_simplified() {
        let terms = lc.terms();
        terms.len().hash(&mut hasher);
        for (var, coeff) in terms {
            var.index().hash(&mut hasher);
            coeff.hash(&mut hasher);
        }
    } else {
        let simplified = lc.simplify();
        let terms = simplified.terms();
        terms.len().hash(&mut hasher);
        for (var, coeff) in terms {
            var.index().hash(&mut hasher);
            coeff.hash(&mut hasher);
        }
    }
    hasher.finish()
}

#[inline]
pub(super) fn constraint_hash64<F: FieldBackend>(c: &Constraint<F>) -> u64 {
    let ha = lc_hash64(&c.a);
    let hb = lc_hash64(&c.b);
    let hc = lc_hash64(&c.c);
    let (h1, h2) = if ha <= hb { (ha, hb) } else { (hb, ha) };
    let mut hasher = FxHasher::default();
    h1.hash(&mut hasher);
    h2.hash(&mut hasher);
    hc.hash(&mut hasher);
    hasher.finish()
}

#[inline]
fn lc_canon_eq<F: FieldBackend>(a: &LinearCombination<F>, b: &LinearCombination<F>) -> bool {
    match (a.is_simplified(), b.is_simplified()) {
        (true, true) => a.terms() == b.terms(),
        (true, false) => a.terms() == b.simplify().terms(),
        (false, true) => a.simplify().terms() == b.terms(),
        (false, false) => a.simplify().terms() == b.simplify().terms(),
    }
}

#[inline]
pub(super) fn constraints_canon_eq<F: FieldBackend>(
    c1: &Constraint<F>,
    c2: &Constraint<F>,
) -> bool {
    if !lc_canon_eq(&c1.c, &c2.c) {
        return false;
    }
    (lc_canon_eq(&c1.a, &c2.a) && lc_canon_eq(&c1.b, &c2.b))
        || (lc_canon_eq(&c1.a, &c2.b) && lc_canon_eq(&c1.b, &c2.a))
}
