//! Pool-native O1 cluster linear eliminator (`optimize_linear_pool_drop_subs`).
//!
//! Operates directly on the linear/non-linear split [`ConstraintPool`]s:
//! 1. Computes variable frequencies and builds connected linear clusters
//!    directly over `linear_pool` + `nonlinear_pool` (zero `Vec<Constraint>`
//!    copy of the full pre-O1 constraint system).
//! 2. Drops `linear_pool` BEFORE `solve_clusters_ordered` finishes and BEFORE
//!    substitution/flattening expands `nonlinear_pool`.
//! 3. Reuses the exact same `solve_clusters_ordered`, `resolve_cycles`,
//!    `ReachableDag::flatten_all_streaming`, `REVERT_ACTIVATION_MASS`, and
//!    dedup semantics as `optimize_linear_clustered_drop_subs`, guaranteeing
//!    bit-identical surviving constraints.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};

use memory::FieldBackend;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::r1cs::{Constraint, ConstraintPool};

use super::eliminated_log::EliminatedLinearLog;
use super::flatten::{canonicalize_against_pool_dropping_subs, SubKeyFilter};
use super::linear::{constraint_hash64, constraints_canon_eq, deduplicate_constraints};
use super::linear_cluster::parallel::{solve_clusters_ordered, ClusterInput};
use super::predicates::{is_trivially_satisfied, retain_nontrivial_constraints, VarFreq};
use super::substitution::{
    apply_substitution_in_place_filtered, apply_substitution_to_constraint_in_place_filtered,
};
use super::timing::O1Timings;
use super::types::{ProtectedSet, R1CSOptimizeResult, SubstitutionMap, WireSet};
use super::union_find::UnionFind;

const PARALLEL_THRESHOLD: usize = 4096;
const SUPER_BATCH: usize = 16_384;
const CHUNK: usize = 1024;

/// Run O1 cluster elimination directly on split `(nonlinear, linear)` pools,
/// dropping `all_subs` early before flattening and deduplicating in-pool.
///
/// When `log` is given, every round's solved equations are appended to it.
///
/// On return, `linear` is empty and `nonlinear` contains the exact post-O1
/// deduplicated, non-trivial survivors ready for `compact_referenced_in_place`.
pub(crate) fn optimize_linear_pool_drop_subs<F: FieldBackend>(
    nonlinear: &mut ConstraintPool<F>,
    linear: &mut ConstraintPool<F>,
    num_pub_inputs: usize,
    mut log: Option<&mut EliminatedLinearLog<F>>,
) -> R1CSOptimizeResult {
    let constraints_before = nonlinear.len() + linear.len();
    let extra_protected = HashSet::new();
    let mut round_protected = ProtectedSet::new(num_pub_inputs, &extra_protected);

    let mut all_subs: SubstitutionMap<F> = FxHashMap::default();
    let mut rounds = 0usize;
    let mut round_details: Vec<(usize, usize)> = Vec::new();
    let mut total_trivial_removed = 0usize;
    let mut timings = O1Timings::from_env();

    loop {
        rounds += 1;

        // On rounds >= 2, `linear` is empty: scan `nonlinear` to peel off any
        // newly exposed linear rows (e.g. residuals or substituted rows).
        if linear.is_empty() && rounds > 1 {
            let any_linear = timings.time(1, || split_exposed_linears(nonlinear, linear));
            if !any_linear {
                rounds -= 1;
                break;
            }
        } else if linear.is_empty() {
            rounds -= 1;
            break;
        }

        let var_freq = timings.time(0, || compute_var_freq_pools(nonlinear, linear));
        let nonlinear_before = nonlinear.len();
        let linear_total = linear.len();

        let clusters = timings.time(2, || {
            build_clusters_by_signal_pool(linear, &round_protected)
        });

        // Materialize cluster inputs directly from `linear`, then drop the
        // entire `linear` pool BEFORE `solve_clusters_ordered` runs.
        let cluster_inputs: Vec<ClusterInput<F>> = {
            let linear_ref: &ConstraintPool<F> = linear;
            clusters
                .iter()
                .map(|cluster| {
                    if cluster.len() == 1 {
                        ClusterInput::Single(linear_ref.row_to_constraint(cluster[0]))
                    } else {
                        ClusterInput::Multi(
                            cluster
                                .iter()
                                .map(|&i| linear_ref.row_to_constraint(i))
                                .collect(),
                        )
                    }
                })
                .collect()
        };
        *linear = ConstraintPool::new();

        let solved_clusters = timings.time(3, || {
            solve_clusters_ordered(cluster_inputs, &round_protected, &var_freq)
        });

        let mut round_subs: SubstitutionMap<F> = FxHashMap::default();
        let mut residuals: Vec<Constraint<F>> = Vec::new();
        let total_round_subs: usize = solved_clusters.iter().map(|s| s.subs.len()).sum();
        round_subs.reserve(total_round_subs);
        let mut unsolved_rows: Vec<(usize, ClusterInput<F>)> = Vec::new();
        for (cluster_idx, solved) in solved_clusters.into_iter().enumerate() {
            // Record this cluster's raw solved equations before they are
            // merged, composed into `all_subs` and dropped. Write-only:
            // survivors are unaffected.
            if let Some(log) = log.as_deref_mut() {
                log.record_cluster(&solved.subs);
            }
            solved.subs.insert_into(&mut round_subs);
            if total_round_subs == 0 {
                if let Some(rows) = solved.unsolved_rows {
                    unsolved_rows.push((cluster_idx, rows));
                }
            } else if solved.fallback_unsolved_reuses_rows {
                if let Some(ClusterInput::Multi(mut rows)) = solved.unsolved_rows {
                    deduplicate_constraints(&mut rows);
                    retain_nontrivial_constraints(&mut rows);
                    residuals.extend(rows);
                }
            } else {
                residuals.extend(solved.residual);
            }
        }

        if round_subs.is_empty() {
            // Probe round made no progress: restore the untouched linear rows
            // into `nonlinear` in ascending original index order and stop.
            let mut restored: Vec<Option<Constraint<F>>> =
                (0..linear_total).map(|_| None).collect();
            for (cluster_idx, rows) in unsolved_rows {
                match rows {
                    ClusterInput::Single(row) => {
                        restored[clusters[cluster_idx][0]] = Some(row);
                    }
                    ClusterInput::Multi(rows) => {
                        for (j, row) in rows.into_iter().enumerate() {
                            restored[clusters[cluster_idx][j]] = Some(row);
                        }
                    }
                }
            }
            for row in restored.into_iter().flatten() {
                nonlinear.push_constraint(&row.a, &row.b, &row.c);
            }
            rounds -= 1;
            break;
        }

        let linear_eliminated = linear_total - residuals.len();
        drop(unsolved_rows);
        drop(var_freq);
        drop(clusters);

        let round_filter = SubKeyFilter::from_subs(&round_subs);

        // Apply `round_subs` to `nonlinear` in bounded parallel chunks,
        // dropping trivially-satisfied rows on the fly and separating newly
        // exposed linear rows directly into `linear` for the next round!
        let (trivial_nl, newly_linear_count) = timings.time(4, || {
            substitute_pool_streaming(nonlinear, linear, &round_subs, &round_filter)
        });
        total_trivial_removed += trivial_nl;

        // Substitute residuals and route each surviving residual to `linear`
        // or `nonlinear`.
        timings.time(5, || {
            if residuals.len() >= 512 && rayon::current_num_threads() > 1 {
                residuals.par_iter_mut().for_each(|r| {
                    apply_substitution_to_constraint_in_place_filtered(
                        r,
                        &round_subs,
                        &round_filter,
                    );
                });
            } else {
                for r in &mut residuals {
                    apply_substitution_to_constraint_in_place_filtered(
                        r,
                        &round_subs,
                        &round_filter,
                    );
                }
            }
            for r in residuals {
                if is_trivially_satisfied(&r) {
                    total_trivial_removed += 1;
                } else if r.a.is_constant() || r.b.is_constant() {
                    linear.push_constraint(&r.a, &r.b, &r.c);
                } else {
                    nonlinear.push_constraint(&r.a, &r.b, &r.c);
                }
            }
        });

        let _ = nonlinear_before;
        round_details.push((linear_eliminated, newly_linear_count));
        round_protected.extend_keys(&round_subs);

        timings.time(8, || {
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

    // Any residual unsolvable linear rows belong with `nonlinear` before
    // canonicalize + dedup.
    if !linear.is_empty() {
        for idx in 0..linear.len() {
            let c = linear.row_to_constraint(idx);
            nonlinear.push_constraint(&c.a, &c.b, &c.c);
        }
        *linear = ConstraintPool::new();
    }

    let variables_eliminated = canonicalize_against_pool_dropping_subs(all_subs, nonlinear);

    let before_dedup = nonlinear.len();
    let final_trivial = timings.time(9, || deduplicate_and_sweep_pool(nonlinear));
    let after_dedup = nonlinear.len();
    let duplicates_removed = before_dedup.saturating_sub(after_dedup + final_trivial);
    total_trivial_removed += final_trivial;

    nonlinear.shrink_to_fit();

    timings.print(
        "O1-pool",
        &[
            "frequency",
            "classify",
            "cluster",
            "solve",
            "substitute",
            "residuals",
            "trivial",
            "count nonlinear",
            "compose subs",
            "dedup+trivial",
            "final",
        ],
    );

    R1CSOptimizeResult {
        constraints_before,
        constraints_after: nonlinear.len(),
        variables_eliminated,
        duplicates_removed,
        trivial_removed: total_trivial_removed,
        rounds,
        round_details,
    }
}

fn split_exposed_linears<F: FieldBackend>(
    nonlinear: &mut ConstraintPool<F>,
    linear: &mut ConstraintPool<F>,
) -> bool {
    let n = nonlinear.len();
    let mut linear_count = 0usize;
    for idx in 0..n {
        if nonlinear.is_row_linear(idx) {
            linear_count += 1;
        }
    }
    if linear_count == 0 {
        return false;
    }
    let old = std::mem::take(nonlinear);
    let mut new_nl = ConstraintPool::new();
    for idx in 0..old.len() {
        let c = old.row_to_constraint(idx);
        if c.a.is_constant() || c.b.is_constant() {
            linear.push_constraint(&c.a, &c.b, &c.c);
        } else {
            new_nl.push_constraint(&c.a, &c.b, &c.c);
        }
    }
    *nonlinear = new_nl;
    true
}

fn compute_var_freq_pools<F: FieldBackend>(
    nonlinear: &ConstraintPool<F>,
    linear: &ConstraintPool<F>,
) -> VarFreq {
    let total = nonlinear.len() + linear.len();
    if total >= PARALLEL_THRESHOLD && rayon::current_num_threads() > 1 {
        let max_pool = |pool: &ConstraintPool<F>| -> usize {
            let n = pool.len();
            if n == 0 {
                return 0;
            }
            let num_chunks = n.div_ceil(CHUNK);
            (0..num_chunks)
                .into_par_iter()
                .map(|ci| {
                    let s = ci * CHUNK;
                    let e = (s + CHUNK).min(n);
                    let mut m = 0usize;
                    for idx in s..e {
                        let [a, b, c] = pool.row_arms(idx);
                        for arm in [a, b, c] {
                            pool.for_each_arm_var(arm, |v| {
                                if v > m {
                                    m = v;
                                }
                            });
                        }
                    }
                    m
                })
                .reduce(|| 0, usize::max)
        };
        let max_idx = max_pool(nonlinear).max(max_pool(linear));
        let counts: Vec<AtomicU32> = (0..=max_idx).map(|_| AtomicU32::new(0)).collect();
        let tally_pool = |pool: &ConstraintPool<F>| {
            let n = pool.len();
            if n == 0 {
                return;
            }
            let num_chunks = n.div_ceil(CHUNK);
            (0..num_chunks).into_par_iter().for_each(|ci| {
                let s = ci * CHUNK;
                let e = (s + CHUNK).min(n);
                let mut vars = Vec::with_capacity(16);
                for idx in s..e {
                    vars.clear();
                    let [a, b, c] = pool.row_arms(idx);
                    for arm in [a, b, c] {
                        pool.for_each_arm_var(arm, |v| {
                            if v > 0 {
                                vars.push(v);
                            }
                        });
                    }
                    vars.sort_unstable();
                    vars.dedup();
                    for &v in &vars {
                        counts[v].fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        };
        tally_pool(nonlinear);
        tally_pool(linear);
        return VarFreq::Dense(counts.into_iter().map(AtomicU32::into_inner).collect());
    }

    let mut counts: Vec<u32> = Vec::new();
    let mut vars = Vec::with_capacity(16);
    for pool in [nonlinear, linear] {
        for idx in 0..pool.len() {
            vars.clear();
            let [a, b, c] = pool.row_arms(idx);
            for arm in [a, b, c] {
                pool.for_each_arm_var(arm, |v| {
                    if v > 0 {
                        vars.push(v);
                    }
                });
            }
            vars.sort_unstable();
            vars.dedup();
            for &v in &vars {
                if v >= counts.len() {
                    counts.resize(v + 1, 0);
                }
                counts[v] += 1;
            }
        }
    }
    VarFreq::Dense(counts)
}

fn build_clusters_by_signal_pool<F: FieldBackend, P: WireSet>(
    linear: &ConstraintPool<F>,
    protected: &P,
) -> Vec<Vec<usize>> {
    let n = linear.len();
    if n == 0 {
        return Vec::new();
    }

    struct SignalChunk {
        base: usize,
        signals: Vec<usize>,
        offsets: Vec<u32>,
        max_sig: usize,
    }

    let chunks: Vec<SignalChunk> = if n >= 512 && rayon::current_num_threads() > 1 {
        let num_chunks = n.div_ceil(CHUNK);
        (0..num_chunks)
            .into_par_iter()
            .map(|ci| {
                let s = ci * CHUNK;
                let e = (s + CHUNK).min(n);
                let mut signals = Vec::with_capacity((e - s) * 3);
                let mut offsets = Vec::with_capacity(e - s + 1);
                let mut max_sig = 0usize;
                offsets.push(0);
                for idx in s..e {
                    let [a, b, c] = linear.row_arms(idx);
                    for arm in [a, b, c] {
                        linear.for_each_arm_var(arm, |v| {
                            if !protected.contains_wire(v) {
                                signals.push(v);
                                if v > max_sig {
                                    max_sig = v;
                                }
                            }
                        });
                    }
                    offsets.push(signals.len() as u32);
                }
                SignalChunk {
                    base: s,
                    signals,
                    offsets,
                    max_sig,
                }
            })
            .collect()
    } else {
        let mut signals = Vec::with_capacity(n * 3);
        let mut offsets = Vec::with_capacity(n + 1);
        let mut max_sig = 0usize;
        offsets.push(0);
        for idx in 0..n {
            let [a, b, c] = linear.row_arms(idx);
            for arm in [a, b, c] {
                linear.for_each_arm_var(arm, |v| {
                    if !protected.contains_wire(v) {
                        signals.push(v);
                        if v > max_sig {
                            max_sig = v;
                        }
                    }
                });
            }
            offsets.push(signals.len() as u32);
        }
        vec![SignalChunk {
            base: 0,
            signals,
            offsets,
            max_sig,
        }]
    };

    let mut uf = UnionFind::new(n);
    let max_sig = chunks.iter().map(|c| c.max_sig).max().unwrap_or(0);
    if max_sig <= n.saturating_mul(8).max(4096) && n < u32::MAX as usize {
        let mut first_owner: Vec<u32> = vec![u32::MAX; max_sig + 1];
        for chunk in &chunks {
            for r in 0..(chunk.offsets.len() - 1) {
                let idx = chunk.base + r;
                let idx_u32 = idx as u32;
                let s = chunk.offsets[r] as usize;
                let e = chunk.offsets[r + 1] as usize;
                for &sig in &chunk.signals[s..e] {
                    let slot = &mut first_owner[sig];
                    if *slot == u32::MAX {
                        *slot = idx_u32;
                    } else {
                        uf.union(idx, *slot as usize);
                    }
                }
            }
        }
    } else {
        let mut first_owner: FxHashMap<usize, usize> = FxHashMap::default();
        for chunk in &chunks {
            for r in 0..(chunk.offsets.len() - 1) {
                let idx = chunk.base + r;
                let s = chunk.offsets[r] as usize;
                let e = chunk.offsets[r + 1] as usize;
                for &sig in &chunk.signals[s..e] {
                    match first_owner.get(&sig) {
                        Some(&owner) => uf.union(idx, owner),
                        None => {
                            first_owner.insert(sig, idx);
                        }
                    }
                }
            }
        }
    }
    drop(chunks);

    let mut root_to_cluster: Vec<u32> = vec![u32::MAX; n];
    let mut clusters: Vec<Vec<usize>> = Vec::new();
    for idx in 0..n {
        let root = uf.find(idx);
        let slot = &mut root_to_cluster[root];
        if *slot == u32::MAX {
            *slot = clusters.len() as u32;
            clusters.push(vec![idx]);
        } else {
            clusters[*slot as usize].push(idx);
        }
    }
    clusters
}

fn substitute_pool_streaming<F: FieldBackend>(
    nonlinear: &mut ConstraintPool<F>,
    linear: &mut ConstraintPool<F>,
    subs: &SubstitutionMap<F>,
    filter: &SubKeyFilter,
) -> (usize, usize) {
    let old = std::mem::take(nonlinear);
    let n = old.len();
    let mut next_nl = ConstraintPool::<F>::new();
    let mut trivial = 0usize;
    let mut newly_linear = 0usize;

    if n < 512 || rayon::current_num_threads() <= 1 {
        for idx in 0..n {
            let mut c = old.row_to_constraint(idx);
            apply_substitution_to_constraint_in_place_filtered(&mut c, subs, filter);
            if is_trivially_satisfied(&c) {
                trivial += 1;
            } else if c.a.is_constant() || c.b.is_constant() {
                newly_linear += 1;
                linear.push_constraint(&c.a, &c.b, &c.c);
            } else {
                next_nl.push_constraint(&c.a, &c.b, &c.c);
            }
        }
    } else {
        let mut bs = 0usize;
        while bs < n {
            let be = (bs + SUPER_BATCH).min(n);
            let num_chunks = (be - bs).div_ceil(CHUNK);
            let chunks: Vec<(Vec<Constraint<F>>, usize)> = (0..num_chunks)
                .into_par_iter()
                .map(|ci| {
                    let s = bs + ci * CHUNK;
                    let e = (s + CHUNK).min(be);
                    let mut out = Vec::with_capacity(e - s);
                    let mut t = 0usize;
                    for idx in s..e {
                        let mut c = old.row_to_constraint(idx);
                        apply_substitution_to_constraint_in_place_filtered(&mut c, subs, filter);
                        if is_trivially_satisfied(&c) {
                            t += 1;
                        } else {
                            out.push(c);
                        }
                    }
                    (out, t)
                })
                .collect();
            for (chunk, t) in chunks {
                trivial += t;
                for c in chunk {
                    if c.a.is_constant() || c.b.is_constant() {
                        newly_linear += 1;
                        linear.push_constraint(&c.a, &c.b, &c.c);
                    } else {
                        next_nl.push_constraint(&c.a, &c.b, &c.c);
                    }
                }
            }
            bs = be;
        }
    }

    *nonlinear = next_nl;
    (trivial, newly_linear)
}

/// Deduplicate and sweep trivially-satisfied rows in `pool`, returning the
/// count of trivial rows removed. Preserves exact first-seen surviving order.
fn deduplicate_and_sweep_pool<F: FieldBackend>(pool: &mut ConstraintPool<F>) -> usize {
    let n = pool.len();
    if n == 0 {
        return 0;
    }

    let pool_ref: &ConstraintPool<F> = pool;
    let mut keep = vec![true; n];
    let mut trivial_removed = 0usize;

    if n < PARALLEL_THRESHOLD || rayon::current_num_threads() <= 1 {
        let mut first_by_hash: FxHashMap<u64, usize> =
            FxHashMap::with_capacity_and_hasher(n, Default::default());
        let mut overflow: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
        for (idx, keep_slot) in keep.iter_mut().enumerate().take(n) {
            let c = pool_ref.row_to_constraint(idx);
            if is_trivially_satisfied(&c) {
                *keep_slot = false;
                trivial_removed += 1;
                continue;
            }
            let h = constraint_hash64(&c);
            if let Some(&first) = first_by_hash.get(&h) {
                let cf = pool_ref.row_to_constraint(first);
                if constraints_canon_eq(&cf, &c) {
                    *keep_slot = false;
                    continue;
                }
                let extras = overflow.entry(h).or_default();
                if extras
                    .iter()
                    .any(|&prev| constraints_canon_eq(&pool_ref.row_to_constraint(prev), &c))
                {
                    *keep_slot = false;
                } else {
                    extras.push(idx);
                }
            } else {
                first_by_hash.insert(h, idx);
            }
        }
    } else {
        const NUM_SHARDS: usize = 64;
        // Compute (hash, is_trivial) in parallel.
        let meta: Vec<(u64, bool)> = (0..n)
            .into_par_iter()
            .map(|idx| {
                let c = pool_ref.row_to_constraint(idx);
                if is_trivially_satisfied(&c) {
                    (0, true)
                } else {
                    (constraint_hash64(&c), false)
                }
            })
            .collect();

        let mut shards: Vec<Vec<(u64, usize)>> = (0..NUM_SHARDS)
            .map(|_| Vec::with_capacity(n / NUM_SHARDS + 16))
            .collect();
        for (idx, &(h, is_triv)) in meta.iter().enumerate() {
            if is_triv {
                keep[idx] = false;
                trivial_removed += 1;
            } else {
                let shard = ((h >> 32) as usize) & (NUM_SHARDS - 1);
                shards[shard].push((h, idx));
            }
        }
        drop(meta);

        let dup_indices: Vec<usize> = shards
            .into_par_iter()
            .map(|shard| {
                let mut dups = Vec::new();
                let mut first_by_hash: FxHashMap<u64, usize> =
                    FxHashMap::with_capacity_and_hasher(shard.len(), Default::default());
                let mut overflow: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
                for (h, idx) in shard {
                    let c = pool_ref.row_to_constraint(idx);
                    if let Some(&first) = first_by_hash.get(&h) {
                        if constraints_canon_eq(&pool_ref.row_to_constraint(first), &c) {
                            dups.push(idx);
                            continue;
                        }
                        let extras = overflow.entry(h).or_default();
                        if extras.iter().any(|&prev| {
                            constraints_canon_eq(&pool_ref.row_to_constraint(prev), &c)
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
            .flatten()
            .collect();

        for idx in dup_indices {
            keep[idx] = false;
        }
    }

    if keep.iter().all(|&k| k) {
        return 0;
    }

    let old = std::mem::take(pool);
    let mut new_pool = ConstraintPool::new();
    for (idx, &k) in keep.iter().enumerate() {
        if k {
            let c = old.row_to_constraint(idx);
            new_pool.push_constraint(&c.a, &c.b, &c.c);
        }
    }
    *pool = new_pool;
    trivial_removed
}
