//! Make surviving constraints reference no eliminated wire.
//!
//! The greedy eliminator (`linear::optimize_linear_with_protected`) picks
//! every pivot of a round from the original rows in one batch, so a value
//! `subs[k]` may reference another wire `j` eliminated the same round.
//! Applied one-pass, that leaves surviving constraints referencing
//! eliminated wires -- a dangling reference the verifier does not enforce,
//! which is forgeable (see `incremental.rs`). The Gauss path
//! (`linear_cluster::solve_cluster_linear`) avoids this by substituting
//! eagerly; the greedy batch does not.
//!
//! [`canonicalize_against_constraints`] closes it at the end of a driver:
//!
//! 1. **Break cycles.** A round's pivot order can chain wires into a cycle
//!    (`subs[a]` references `b`, `subs[b]` references `a`). The underlying
//!    rows are an ordinary coupled linear system `M x = b`; reduced-row-
//!    echelon over the field resolves each strongly connected component --
//!    pivot wires stay eliminated (expressed over the free wires + the rest
//!    of their row), free wires are reverted to survivors (a rank-deficient
//!    component genuinely does not determine them), and an all-zero row
//!    with a non-zero right-hand side is a constraint the deficiency
//!    exposes and is re-emitted. After this the substitution map is acyclic
//!    (its key-dependency graph is a DAG). See [`cycles`].
//!
//! 2. **Clean the survivors.** Only wires a surviving constraint actually
//!    references need a survivor-only definition. Those keys (and the
//!    acyclic closure they pull in) are flattened with memoization into a
//!    map local to the pass, then one pass over the constraints removes
//!    every eliminated wire. The substitution map itself keeps its chained
//!    definitions throughout: every consumer evaluates it in arbitrary
//!    order over a witness the op replay already filled with honest
//!    values, so a chained entry reconstructs the same value as a
//!    flattened one, and the flattened closure's term heap (multi-gigabyte
//!    at scale, roughly tripling the map) never outlives the apply pass.
//!
//! 3. **Budget the density.** Expanding a wide pivot copies its flattened
//!    form into every referencing survivor and into every flatten that
//!    consumes it, multiplying the surviving system's term count (and with
//!    it prover and keygen cost, which scale with matrix non-zeros). When
//!    the flatten's injected mass is large enough to matter, pivots whose
//!    expansion volume crosses a threshold are reverted to survivors
//!    instead: their defining row is re-emitted as an ordinary constraint
//!    (one copy of the form) and the wire leaves the substitution map.
//!    This trades a bounded number of extra constraints for a much
//!    sparser system; it cannot dangle anything (the wire becomes a
//!    survivor like any other, and its row is enforced by the verifier).

use std::sync::atomic::{AtomicU32, Ordering};

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use memory::{FieldBackend, FieldElement};

use super::types::SubstitutionMap;
use crate::r1cs::{Constraint, LinearCombination, Variable};

mod cycles;

pub(super) use cycles::{resolve_cycles, SubKeyFilter};

const PARALLEL_CLEAN_THRESHOLD: usize = 512;

/// Revert a pivot to a survivor when its expansion volume
/// `(uses - 1) * flattened_size` reaches this many terms. `uses` counts
/// every copy site (term occurrences in surviving constraints plus
/// consumptions by other flatten builds); the `- 1` discounts the one
/// copy the re-emitted row itself carries, so a single-use pivot never
/// reverts (its expansion appears once either way and a revert would
/// only add a row). The score is a deliberately rough upper bound:
/// term cancellation shrinks realized expansion, and a consumption is
/// counted once per consuming build regardless of that build's own
/// fan-out. Only optimality is affected -- any revert set is sound.
const REVERT_SCORE_THRESHOLD: usize = 512;

/// The revert policy only engages when the flatten's total injected
/// mass (sum of `uses * flattened_size` over all flattened keys)
/// reaches this many terms. Below the floor the achievable savings are
/// small while the constraint-count cost is the same, and small and
/// mid-size circuits keep their exact constraint counts.
const REVERT_ACTIVATION_MASS: usize = 2_000_000;

/// Resolve cycles in `all_subs`, append any rows a rank-deficient cycle
/// exposes to `constraints`, rewrite `constraints` so none references an
/// eliminated wire, and re-emit the defining rows of pivots whose
/// expansion would blow up the surviving system's density. `all_subs`
/// stays a valid (acyclic) reconstruction map for the witness.
pub(super) fn canonicalize_against_constraints<F: FieldBackend>(
    all_subs: &mut SubstitutionMap<F>,
    constraints: &mut Vec<Constraint<F>>,
) {
    let _ = canonicalize_against_constraints_inner(all_subs, constraints, false);
}

/// Same as [`canonicalize_against_constraints`], but consumes and drops
/// `all_subs` BEFORE the apply pass expands `constraints` — saving ~350–450 MiB
/// at peak RSS when the caller immediately compacts wires and has no use for
/// the eliminated-wire substitution map (`dom(all_subs) ∩ gather = ∅`).
pub(super) fn canonicalize_against_constraints_dropping_subs<F: FieldBackend>(
    mut all_subs: SubstitutionMap<F>,
    constraints: &mut Vec<Constraint<F>>,
) -> usize {
    canonicalize_against_constraints_inner(&mut all_subs, constraints, true)
}

fn canonicalize_against_constraints_inner<F: FieldBackend>(
    all_subs: &mut SubstitutionMap<F>,
    constraints: &mut Vec<Constraint<F>>,
    drop_subs_before_apply: bool,
) -> usize {
    let prof = super::timing::O1Timings::from_env().enabled();
    let t0 = prof.then(std::time::Instant::now);
    let leftovers = resolve_cycles(all_subs);
    let dt_cycles = t0.map(|t| t.elapsed());
    constraints.extend(leftovers);
    let t1 = prof.then(std::time::Instant::now);
    let subs_before = all_subs.len();
    let surviving_subs = clean_constraints_inner(all_subs, constraints, drop_subs_before_apply);
    if prof {
        eprintln!(
            "[O1] canonicalize detail: resolve_cycles={:.3}s clean_constraints={:.3}s (subs={} constraints={})",
            dt_cycles.unwrap_or_default().as_secs_f64(),
            t1.map(|t| t.elapsed()).unwrap_or_default().as_secs_f64(),
            subs_before,
            constraints.len(),
        );
    }

    if !drop_subs_before_apply {
        debug_assert!(
            constraints
                .iter()
                .all(|c| !constraint_references_key(c, all_subs)),
            "no surviving constraint may reference an eliminated wire"
        );
    }
    surviving_subs
}

fn constraint_references_key<F: FieldBackend>(
    constraint: &Constraint<F>,
    subs: &SubstitutionMap<F>,
) -> bool {
    [&constraint.a, &constraint.b, &constraint.c]
        .iter()
        .any(|lc| {
            lc.terms()
                .iter()
                .any(|(v, _)| subs.contains_key(&v.index()))
        })
}

/// Rewrite every constraint so it references only survivors. Flattens just
/// the keys constraints reach (memoized over the acyclic map) into a local
/// map and applies that once; `all_subs` itself is not rewritten. Pivots
/// the density budget reverts get their defining row appended and leave
/// the map.
fn clean_constraints_inner<F: FieldBackend>(
    all_subs: &mut SubstitutionMap<F>,
    constraints: &mut Vec<Constraint<F>>,
    drop_subs_before_apply: bool,
) -> usize {
    let subs_after_cycles = all_subs.len();
    if all_subs.is_empty() || constraints.is_empty() {
        return subs_after_cycles;
    }
    let prof = super::timing::O1Timings::from_env().enabled();
    let t_uses = prof.then(std::time::Instant::now);
    let key_filter = SubKeyFilter::from_subs(all_subs);

    // Count how many times each eliminated key appears in surviving constraints.
    // On compact wire ranges (all real circuits), use a single dense counter
    // slice instead of reducing dozens of per-chunk `FxHashMap`s in parallel.
    const DENSE_USE_LIMIT: usize = 32_000_000;
    let (referenced_keys, direct_counts): (Vec<usize>, Vec<usize>) = if let Some((min_key, span)) =
        key_filter
            .dense_range()
            .filter(|&(_, s)| s <= DENSE_USE_LIMIT)
    {
        if constraints.len() >= PARALLEL_CLEAN_THRESHOLD && rayon::current_num_threads() > 1 {
            let atomic_uses: Vec<AtomicU32> = (0..span).map(|_| AtomicU32::new(0)).collect();
            constraints.par_iter().for_each(|c| {
                for lc in [&c.a, &c.b, &c.c] {
                    for (var, _) in lc.terms() {
                        let idx = var.index();
                        if key_filter.contains(all_subs, idx) {
                            atomic_uses[idx - min_key].fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
            let mut keys = Vec::new();
            let mut counts = Vec::new();
            for (rel, atom) in atomic_uses.into_iter().enumerate() {
                let count = atom.into_inner();
                if count > 0 {
                    keys.push(min_key + rel);
                    counts.push(count as usize);
                }
            }
            (keys, counts)
        } else {
            let mut dense_uses = vec![0u32; span];
            for c in constraints.iter() {
                for lc in [&c.a, &c.b, &c.c] {
                    for (var, _) in lc.terms() {
                        let idx = var.index();
                        if key_filter.contains(all_subs, idx) {
                            dense_uses[idx - min_key] += 1;
                        }
                    }
                }
            }
            let mut keys = Vec::new();
            let mut counts = Vec::new();
            for (rel, count) in dense_uses.into_iter().enumerate() {
                if count > 0 {
                    keys.push(min_key + rel);
                    counts.push(count as usize);
                }
            }
            (keys, counts)
        }
    } else {
        let mut map: FxHashMap<usize, usize> = FxHashMap::default();
        for c in constraints.iter() {
            for lc in [&c.a, &c.b, &c.c] {
                for (var, _) in lc.terms() {
                    let idx = var.index();
                    if key_filter.contains(all_subs, idx) {
                        *map.entry(idx).or_insert(0) += 1;
                    }
                }
            }
        }
        let mut pairs: Vec<(usize, usize)> = map.into_iter().collect();
        pairs.sort_unstable_by_key(|&(k, _)| k);
        let mut keys = Vec::with_capacity(pairs.len());
        let mut counts = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            keys.push(k);
            counts.push(v);
        }
        (keys, counts)
    };
    let dt_uses = t_uses.map(|t| t.elapsed());
    if referenced_keys.is_empty() {
        return all_subs.len();
    }

    let t_flat1 = prof.then(std::time::Instant::now);
    let dag = ReachableDag::build(&referenced_keys, all_subs, &key_filter);
    drop(key_filter);
    let num_nodes = dag.id_to_key.len();

    // When the caller discards `all_subs` anyway, extract ONLY the reachable
    // DAG nodes (~49% of `all_subs` on ECDSAVerify) into a dense Vec indexed
    // by DAG node ID and immediately drop the entire `all_subs` map (~280–320
    // MiB of dead entries + hash table) BEFORE Pass 1 allocates `flat`.
    let mut raw_subs = if drop_subs_before_apply {
        let mut dense = Vec::with_capacity(num_nodes);
        for &k in &dag.id_to_key {
            dense.push(all_subs.remove(&k).unwrap_or_else(LinearCombination::zero));
        }
        drop(std::mem::take(all_subs));
        RawSubs::Dense(dense)
    } else {
        RawSubs::Map(all_subs)
    };

    // Dense per-node metadata indexed by compact DAG node ID (zero hashing).
    let mut is_referenced = vec![false; num_nodes];
    let mut node_uses = dag.consumed.clone();
    for (&k, &direct) in referenced_keys.iter().zip(direct_counts.iter()) {
        if let Some(id) = dag.get_id(k) {
            is_referenced[id] = true;
            node_uses[id] += direct;
        }
    }
    let referenced_count = referenced_keys.len();
    drop(referenced_keys);
    drop(direct_counts);

    // Stream Pass 1 layer-by-layer: record every node's exact flattened term
    // length (`flat_lens`), and free every non-referenced internal node's LC
    // the moment its last DAG parent has been built so Pass 1 never retains
    // ~1.4M dead internal LCs (~700+ MiB on ECDSAVerify) simultaneously.
    let (mut flat, flat_lens) = dag.flatten_all_streaming(&raw_subs, &is_referenced);
    let dt_flat1 = t_flat1.map(|t| t.elapsed());

    // The flattened forms serve ONLY the apply pass and stay local.
    let mass: usize = (0..num_nodes)
        .map(|id| node_uses[id] * (flat_lens[id] as usize))
        .sum();
    let mut revert: Vec<usize> = if mass >= REVERT_ACTIVATION_MASS {
        (0..num_nodes)
            .filter_map(|id| {
                let u = node_uses[id];
                (u > 1 && (u - 1) * (flat_lens[id] as usize) >= REVERT_SCORE_THRESHOLD)
                    .then_some(dag.id_to_key[id])
            })
            .collect()
    } else {
        Vec::new()
    };
    drop(node_uses);
    drop(flat_lens);

    let t_flat2 = prof.then(std::time::Instant::now);
    let mut is_terminal = vec![false; num_nodes];
    if !revert.is_empty() {
        // Re-flatten ONLY the needed cone (reverted pivots + dirty referenced
        // nodes and any freed non-leaf descendants they depend on).
        for &k in &revert {
            let id = dag.get_id(k).expect("reverted pivot is in reachable DAG");
            is_terminal[id] = true;
        }
        let dirty_count =
            dag.rebuild_for_revert(&raw_subs, &is_terminal, &is_referenced, &mut flat);

        // Deterministic emission order; the rows reference only
        // survivors (and other reverted pivots, survivors themselves).
        revert.sort_unstable();
        for &k in &revert {
            let id = dag.get_id(k).expect("reverted pivot is in reachable DAG");
            let removed = raw_subs.take_entry(id, k);
            let value = flat[id]
                .take()
                .or(removed)
                .unwrap_or_else(LinearCombination::zero);
            let mut row = LinearCombination::zero();
            row.terms.reserve(value.terms().len() + 1);
            row.add_term(Variable(k), FieldElement::<F>::one());
            for (var, coeff) in value.terms() {
                row.add_term(*var, coeff.neg());
            }
            row.simplify_in_place();
            constraints.push(Constraint {
                a: LinearCombination::from_constant(FieldElement::<F>::one()),
                b: row,
                c: LinearCombination::zero(),
            });
        }
        if prof {
            eprintln!(
                "[O1] clean detail: nodes={} dirty={} reverted={} referenced={}",
                num_nodes,
                dirty_count,
                revert.len(),
                referenced_count,
            );
        }
    }
    let reverted_count = revert.len();
    drop(revert);

    // Every non-referenced internal DAG node (~90% of `flat` on ECDSAVerify)
    // is dead once Pass 2 completes. Free their expanded term Vecs BEFORE the
    // apply pass expands `constraints`, and apply directly through `dag.get_id`
    // + `flat` (zero `apply_map` HashMap and zero leaf cloning from `all_subs`).
    for id in 0..num_nodes {
        if !is_referenced[id] || is_terminal[id] {
            flat[id] = None;
        }
    }
    let dt_flat2 = t_flat2.map(|t| t.elapsed());
    let t_apply = prof.then(std::time::Instant::now);
    match raw_subs {
        RawSubs::Dense(mut dense) => {
            // Move the small set of still-needed referenced leaf entries out
            // of `dense` into `flat` and free the remaining reachable raw
            // entries AND dead DAG topology arrays BEFORE `apply` expands
            // `constraints`.
            for id in 0..num_nodes {
                if is_referenced[id] && !is_terminal[id] && flat[id].is_none() {
                    flat[id] = Some(std::mem::take(&mut dense[id]));
                }
            }
            drop(dense);
            drop(is_referenced);
            // Only `key_to_id` is needed during `apply`; drop `id_to_key`,
            // `child_span`, `child_ids`, `consumed`, and `layers` now (~50 MiB).
            let ReachableDag { key_to_id, .. } = dag;
            if constraints.len() < PARALLEL_CLEAN_THRESHOLD || rayon::current_num_threads() <= 1 {
                for c in constraints.iter_mut() {
                    apply_flat_only_to_constraint(c, &key_to_id, &flat, &is_terminal);
                }
            } else {
                constraints.par_iter_mut().for_each(|c| {
                    apply_flat_only_to_constraint(c, &key_to_id, &flat, &is_terminal);
                });
            }
        }
        RawSubs::Map(subs_mut) => {
            drop(is_referenced);
            let subs_ro: &SubstitutionMap<F> = subs_mut;
            if constraints.len() < PARALLEL_CLEAN_THRESHOLD || rayon::current_num_threads() <= 1 {
                for c in constraints.iter_mut() {
                    apply_dag_to_constraint(c, &dag, &flat, subs_ro, &is_terminal);
                }
            } else {
                constraints.par_iter_mut().for_each(|c| {
                    apply_dag_to_constraint(c, &dag, &flat, subs_ro, &is_terminal);
                });
            }
        }
    }
    if prof {
        eprintln!(
            "[O1] clean timings: uses={:.3}s flat1={:.3}s flat2={:.3}s apply={:.3}s",
            dt_uses.unwrap_or_default().as_secs_f64(),
            dt_flat1.unwrap_or_default().as_secs_f64(),
            dt_flat2.unwrap_or_default().as_secs_f64(),
            t_apply
                .map(|t| t.elapsed())
                .unwrap_or_default()
                .as_secs_f64(),
        );
    }
    subs_after_cycles.saturating_sub(reverted_count)
}

#[inline]
fn apply_dag_to_lc<F: FieldBackend>(
    lc: &mut LinearCombination<F>,
    dag: &ReachableDag,
    flat: &[Option<LinearCombination<F>>],
    all_subs: &SubstitutionMap<F>,
    is_terminal: &[bool],
) {
    let mut needs_sub = false;
    let mut extra_terms = 0usize;
    for &(var, _) in lc.terms() {
        if let Some(id) = dag.get_id(var.index()) {
            if !is_terminal[id] {
                needs_sub = true;
                extra_terms += dag.flat_terms(id, flat, all_subs).len();
            } else {
                extra_terms += 1;
            }
        } else {
            extra_terms += 1;
        }
    }
    if !needs_sub {
        return;
    }

    let one = FieldElement::<F>::one();
    let neg_one = one.neg();
    let mut new_terms = Vec::with_capacity(extra_terms);
    for &(var, coeff) in lc.terms() {
        if let Some(id) = dag.get_id(var.index()) {
            if !is_terminal[id] {
                let replacement = dag.flat_terms(id, flat, all_subs);
                if coeff == one {
                    new_terms.extend_from_slice(replacement);
                } else if coeff == neg_one {
                    for &(rv, rc) in replacement {
                        new_terms.push((rv, rc.neg()));
                    }
                } else {
                    for &(rv, rc) in replacement {
                        new_terms.push((rv, coeff.mul(&rc)));
                    }
                }
                continue;
            }
        }
        new_terms.push((var, coeff));
    }
    lc.terms = new_terms;
    lc.simplify_in_place();
}

#[inline]
fn apply_dag_to_constraint<F: FieldBackend>(
    c: &mut Constraint<F>,
    dag: &ReachableDag,
    flat: &[Option<LinearCombination<F>>],
    all_subs: &SubstitutionMap<F>,
    is_terminal: &[bool],
) {
    apply_dag_to_lc(&mut c.a, dag, flat, all_subs, is_terminal);
    apply_dag_to_lc(&mut c.b, dag, flat, all_subs, is_terminal);
    apply_dag_to_lc(&mut c.c, dag, flat, all_subs, is_terminal);
}

#[inline]
fn apply_flat_only_to_lc<F: FieldBackend>(
    lc: &mut LinearCombination<F>,
    key_to_id: &KeyToId,
    flat: &[Option<LinearCombination<F>>],
    is_terminal: &[bool],
) {
    let mut needs_sub = false;
    let mut extra_terms = 0usize;
    for &(var, _) in lc.terms() {
        if let Some(id) = key_to_id.get(var.index()) {
            if !is_terminal[id] {
                needs_sub = true;
                extra_terms += flat[id].as_ref().map_or(0, |l| l.terms().len());
            } else {
                extra_terms += 1;
            }
        } else {
            extra_terms += 1;
        }
    }
    if !needs_sub {
        return;
    }

    let one = FieldElement::<F>::one();
    let neg_one = one.neg();
    let mut new_terms = Vec::with_capacity(extra_terms);
    for &(var, coeff) in lc.terms() {
        if let Some(id) = key_to_id.get(var.index()) {
            if !is_terminal[id] {
                let replacement = flat[id].as_ref().map_or(&[][..], LinearCombination::terms);
                if coeff == one {
                    new_terms.extend_from_slice(replacement);
                } else if coeff == neg_one {
                    for &(rv, rc) in replacement {
                        new_terms.push((rv, rc.neg()));
                    }
                } else {
                    for &(rv, rc) in replacement {
                        new_terms.push((rv, coeff.mul(&rc)));
                    }
                }
                continue;
            }
        }
        new_terms.push((var, coeff));
    }
    lc.terms = new_terms;
    lc.simplify_in_place();
}

#[inline]
fn apply_flat_only_to_constraint<F: FieldBackend>(
    c: &mut Constraint<F>,
    key_to_id: &KeyToId,
    flat: &[Option<LinearCombination<F>>],
    is_terminal: &[bool],
) {
    apply_flat_only_to_lc(&mut c.a, key_to_id, flat, is_terminal);
    apply_flat_only_to_lc(&mut c.b, key_to_id, flat, is_terminal);
    apply_flat_only_to_lc(&mut c.c, key_to_id, flat, is_terminal);
}

const PARALLEL_FLATTEN_LAYER_THRESHOLD: usize = 64;
const NO_NODE_ID: u32 = u32::MAX;

/// Key -> compact node ID map: dense `Vec<u32>` when wire indices are compact
/// (zero hashing during DAG build & parallel flatten), falling back to
/// `FxHashMap` for synthetic sparse wire indices.
enum KeyToId {
    Dense(Vec<u32>),
    Sparse(FxHashMap<usize, u32>),
}

impl KeyToId {
    fn new<F: FieldBackend>(all_subs: &SubstitutionMap<F>, est_nodes: usize) -> Self {
        let max_key = all_subs.keys().copied().max().unwrap_or(0);
        if max_key <= all_subs.len().saturating_mul(16).max(65_536)
            && all_subs.len() < (NO_NODE_ID as usize)
        {
            Self::Dense(vec![NO_NODE_ID; max_key + 1])
        } else {
            Self::Sparse(FxHashMap::with_capacity_and_hasher(
                est_nodes,
                Default::default(),
            ))
        }
    }

    #[inline]
    fn get(&self, key: usize) -> Option<usize> {
        match self {
            Self::Dense(v) => v
                .get(key)
                .copied()
                .filter(|&id| id != NO_NODE_ID)
                .map(|id| id as usize),
            Self::Sparse(m) => m.get(&key).map(|&id| id as usize),
        }
    }

    #[inline]
    fn insert(&mut self, key: usize, id: u32) {
        match self {
            Self::Dense(v) => v[key] = id,
            Self::Sparse(m) => {
                m.insert(key, id);
            }
        }
    }
}

/// Compact CSR + topological-layer representation of the acyclic substitution
/// closure reachable from `seeds`.
struct ReachableDag {
    id_to_key: Vec<usize>,
    key_to_id: KeyToId,
    /// Per-node slice `(start, len)` into `child_ids` (flat CSR avoids
    /// allocating millions of tiny `Vec<usize>` buffers).
    child_span: Vec<(u32, u32)>,
    child_ids: Vec<u32>,
    consumed: Vec<usize>,
    layers: Vec<Vec<u32>>,
}

impl ReachableDag {
    #[inline]
    fn get_id(&self, key: usize) -> Option<usize> {
        self.key_to_id.get(key)
    }

    fn build<F: FieldBackend>(
        seeds: &[usize],
        all_subs: &SubstitutionMap<F>,
        key_filter: &SubKeyFilter,
    ) -> Self {
        let cap = seeds.len();
        let mut key_to_id = KeyToId::new(all_subs, cap);
        let mut id_to_key: Vec<usize> = Vec::with_capacity(cap);
        let mut child_span: Vec<(u32, u32)> = Vec::with_capacity(cap);
        let mut child_ids: Vec<u32> = Vec::with_capacity(cap * 2);
        let mut level: Vec<u32> = Vec::with_capacity(cap);
        let mut state: Vec<u8> = Vec::with_capacity(cap); // 0=unvisited, 1=expanded, 2=done

        let intern = |k: usize,
                      key_to_id: &mut KeyToId,
                      id_to_key: &mut Vec<usize>,
                      child_span: &mut Vec<(u32, u32)>,
                      level: &mut Vec<u32>,
                      state: &mut Vec<u8>|
         -> u32 {
            if let Some(id) = key_to_id.get(k) {
                return id as u32;
            }
            let id = id_to_key.len() as u32;
            key_to_id.insert(k, id);
            id_to_key.push(k);
            child_span.push((0, 0));
            level.push(0);
            state.push(0);
            id
        };

        let mut work: Vec<u32> = Vec::with_capacity(cap);
        for &k in seeds {
            let id = intern(
                k,
                &mut key_to_id,
                &mut id_to_key,
                &mut child_span,
                &mut level,
                &mut state,
            );
            work.push(id);
        }

        while let Some(&u_u32) = work.last() {
            let u = u_u32 as usize;
            match state[u] {
                2 => {
                    work.pop();
                }
                0 => {
                    state[u] = 1;
                    let k = id_to_key[u];
                    if let Some(raw) = all_subs.get(&k) {
                        let start = child_ids.len() as u32;
                        for (var, _) in raw.terms() {
                            let j = var.index();
                            if key_filter.contains(all_subs, j) {
                                let cid = intern(
                                    j,
                                    &mut key_to_id,
                                    &mut id_to_key,
                                    &mut child_span,
                                    &mut level,
                                    &mut state,
                                );
                                child_ids.push(cid);
                                if state[cid as usize] == 0 {
                                    work.push(cid);
                                }
                            }
                        }
                        let len = (child_ids.len() as u32) - start;
                        child_span[u] = (start, len);
                    }
                }
                _ => {
                    work.pop();
                    let (start, len) = child_span[u];
                    let s = start as usize;
                    let e = s + len as usize;
                    let mut lv = 0u32;
                    for &cid in &child_ids[s..e] {
                        let next = level[cid as usize] + 1;
                        if next > lv {
                            lv = next;
                        }
                    }
                    level[u] = lv;
                    state[u] = 2;
                }
            }
        }

        let num_nodes = id_to_key.len();
        let mut consumed = vec![0usize; num_nodes];
        let mut max_level = 0usize;
        for &lv in &level {
            if (lv as usize) > max_level {
                max_level = lv as usize;
            }
        }
        for &cid in &child_ids {
            consumed[cid as usize] += 1;
        }

        let mut layer_counts = vec![0usize; max_level + 1];
        for &lv in &level {
            layer_counts[lv as usize] += 1;
        }
        let mut layers: Vec<Vec<u32>> = layer_counts.into_iter().map(Vec::with_capacity).collect();
        for (u, &lv) in level.iter().enumerate() {
            layers[lv as usize].push(u as u32);
        }

        Self {
            id_to_key,
            key_to_id,
            child_span,
            child_ids,
            consumed,
            layers,
        }
    }

    #[inline]
    fn flat_terms<'a, F: FieldBackend>(
        &self,
        u: usize,
        flat: &'a [Option<LinearCombination<F>>],
        all_subs: &'a SubstitutionMap<F>,
    ) -> &'a [(Variable, FieldElement<F>)] {
        match &flat[u] {
            Some(lc) => lc.terms(),
            None => all_subs
                .get(&self.id_to_key[u])
                .map_or(&[], LinearCombination::terms),
        }
    }

    #[inline]
    fn flat_terms_raw<'a, F: FieldBackend>(
        &self,
        u: usize,
        flat: &'a [Option<LinearCombination<F>>],
        raw_subs: &'a RawSubs<'_, F>,
    ) -> &'a [(Variable, FieldElement<F>)] {
        match &flat[u] {
            Some(lc) => lc.terms(),
            None => raw_subs
                .get(u, &self.id_to_key)
                .map_or(&[], LinearCombination::terms),
        }
    }

    #[inline]
    fn flat_len_raw<F: FieldBackend>(
        &self,
        u: usize,
        flat: &[Option<LinearCombination<F>>],
        raw_subs: &RawSubs<'_, F>,
    ) -> usize {
        self.flat_terms_raw(u, flat, raw_subs).len()
    }

    /// Build the flattened LC for DAG node `u`. Returns `None` when the
    /// flattened form equals `&raw_subs[u]` verbatim (already simplified leaf
    /// or all-terminal children), avoiding ~1M redundant `LinearCombination`
    /// clones and hundreds of MiB of transient heap.
    fn build_one<F: FieldBackend>(
        &self,
        u: usize,
        raw_subs: &RawSubs<'_, F>,
        is_terminal: Option<&[bool]>,
        flat_read: &[Option<LinearCombination<F>>],
    ) -> Option<LinearCombination<F>> {
        let Some(raw) = raw_subs.get(u, &self.id_to_key) else {
            return Some(LinearCombination::zero());
        };
        // Fast path for DAG leaves: zero expandable children by construction,
        // so borrow directly from `raw_subs` when already simplified.
        if self.child_span[u].1 == 0 {
            if raw.is_simplified() {
                return None;
            }
            let mut out = raw.clone();
            out.simplify_in_place();
            return Some(out);
        }
        let raw_terms = raw.terms();

        // Every term of `raw` that belongs to `all_subs` was interned into
        // `self.key_to_id` during `ReachableDag::build`, so `key_to_id.get`
        // is exact without touching `all_subs` or `key_filter`.
        let is_expandable = |idx: usize| -> Option<usize> {
            let cid = self.key_to_id.get(idx)?;
            if is_terminal.is_some_and(|t| t[cid]) {
                return None;
            }
            Some(cid)
        };

        let mut cap = 0usize;
        let mut has_child = false;
        for (var, _) in raw_terms {
            if let Some(cid) = is_expandable(var.index()) {
                cap += self.flat_len_raw(cid, flat_read, raw_subs);
                has_child = true;
            } else {
                cap += 1;
            }
        }
        if !has_child {
            if raw.is_simplified() {
                return None;
            }
            let mut out = raw.clone();
            out.simplify_in_place();
            return Some(out);
        }

        let one = FieldElement::<F>::one();
        let neg_one = one.neg();

        // Fast path: single-term LC referencing one already-simplified non-terminal child
        // (`raw = coeff * child`) preserves sortedness and non-zero terms.
        if raw_terms.len() == 1 {
            let (var, coeff) = raw_terms[0];
            if !coeff.is_zero() {
                if let Some(cid) = is_expandable(var.index()) {
                    let child_terms = self.flat_terms_raw(cid, flat_read, raw_subs);
                    if coeff == one {
                        return Some(LinearCombination {
                            terms: child_terms.to_vec(),
                        });
                    }
                    let mut terms = Vec::with_capacity(child_terms.len());
                    if coeff == neg_one {
                        for &(sv, sc) in child_terms {
                            terms.push((sv, sc.neg()));
                        }
                    } else {
                        for &(sv, sc) in child_terms {
                            terms.push((sv, coeff.mul(&sc)));
                        }
                    }
                    return Some(LinearCombination { terms });
                }
            }
        }

        let mut terms = Vec::with_capacity(cap);
        for &(var, coeff) in raw_terms {
            if let Some(cid) = is_expandable(var.index()) {
                let child_terms = self.flat_terms_raw(cid, flat_read, raw_subs);
                if coeff == one {
                    terms.extend_from_slice(child_terms);
                } else if coeff == neg_one {
                    for &(sv, sc) in child_terms {
                        terms.push((sv, sc.neg()));
                    }
                } else {
                    for &(sv, sc) in child_terms {
                        terms.push((sv, coeff.mul(&sc)));
                    }
                }
                continue;
            }
            terms.push((var, coeff));
        }
        let mut out = LinearCombination { terms };
        out.simplify_in_place();
        Some(out)
    }

    fn flatten_all_streaming<F: FieldBackend>(
        &self,
        raw_subs: &RawSubs<'_, F>,
        is_referenced: &[bool],
    ) -> (Vec<Option<LinearCombination<F>>>, Vec<u32>) {
        let num_nodes = self.id_to_key.len();
        let mut flat: Vec<Option<LinearCombination<F>>> = vec![None; num_nodes];
        let mut flat_lens: Vec<u32> = vec![0; num_nodes];
        let mut rem_parents: Vec<usize> = self.consumed.clone();

        let use_parallel = rayon::current_num_threads() > 1;
        const LAYER_BATCH: usize = 16_384;
        for layer in &self.layers {
            if use_parallel && layer.len() >= PARALLEL_FLATTEN_LAYER_THRESHOLD {
                for chunk in layer.chunks(LAYER_BATCH) {
                    let built: Vec<(usize, Option<LinearCombination<F>>)> = chunk
                        .par_iter()
                        .map(|&u| {
                            let uid = u as usize;
                            (uid, self.build_one(uid, raw_subs, None, &flat))
                        })
                        .collect();
                    for (uid, lc) in built {
                        flat[uid] = lc;
                        flat_lens[uid] = self.flat_len_raw(uid, &flat, raw_subs) as u32;
                    }
                }
            } else {
                for &u in layer {
                    let uid = u as usize;
                    flat[uid] = self.build_one(uid, raw_subs, None, &flat);
                    flat_lens[uid] = self.flat_len_raw(uid, &flat, raw_subs) as u32;
                }
            }

            // Release every non-referenced child whose final DAG parent was
            // built in this layer; no later layer can read it in Pass 1.
            for &u in layer {
                let (start, len) = self.child_span[u as usize];
                let s = start as usize;
                let e = s + len as usize;
                for &cid_u32 in &self.child_ids[s..e] {
                    let cid = cid_u32 as usize;
                    rem_parents[cid] -= 1;
                    if rem_parents[cid] == 0 && !is_referenced[cid] {
                        flat[cid] = None;
                    }
                }
            }
        }
        (flat, flat_lens)
    }

    /// Incrementally re-flatten ONLY the cone needed after pivot reversion:
    /// reverted pivots themselves (to emit their defining rows), dirty
    /// referenced nodes (those with a terminal strict descendant), and any
    /// freed non-leaf descendants they read. Frees intermediate non-referenced,
    /// non-terminal nodes as each Pass-2 layer finishes.
    fn rebuild_for_revert<F: FieldBackend>(
        &self,
        raw_subs: &RawSubs<'_, F>,
        is_terminal: &[bool],
        is_referenced: &[bool],
        flat: &mut [Option<LinearCombination<F>>],
    ) -> usize {
        let num_nodes = self.id_to_key.len();
        let mut dirty = vec![false; num_nodes];

        // 1. Bottom-up dirty mark: `u` is dirty iff some strict descendant is terminal.
        for layer in &self.layers {
            for &u_u32 in layer {
                let u = u_u32 as usize;
                let (start, len) = self.child_span[u];
                let s = start as usize;
                let e = s + len as usize;
                if self.child_ids[s..e]
                    .iter()
                    .any(|&cid| is_terminal[cid as usize] || dirty[cid as usize])
                {
                    dirty[u] = true;
                }
            }
        }

        // 2. Top-down demand propagation: mark reverted pivots and dirty
        //    referenced nodes, plus any non-terminal non-leaf child whose
        //    current `flat[cid]` is stale (`dirty`) or was freed in Pass 1.
        let mut need = vec![false; num_nodes];
        for u in 0..num_nodes {
            if (is_terminal[u] && (dirty[u] || (self.child_span[u].1 > 0 && flat[u].is_none())))
                || (is_referenced[u] && dirty[u])
            {
                need[u] = true;
            }
        }
        let mut p2_rem_parents = vec![0u32; num_nodes];
        for layer in self.layers.iter().rev() {
            for &u_u32 in layer {
                let u = u_u32 as usize;
                if !need[u] {
                    continue;
                }
                let (start, len) = self.child_span[u];
                let s = start as usize;
                let e = s + len as usize;
                for &cid_u32 in &self.child_ids[s..e] {
                    let cid = cid_u32 as usize;
                    if is_terminal[cid] {
                        continue;
                    }
                    p2_rem_parents[cid] += 1;
                    if self.child_span[cid].1 > 0 && (dirty[cid] || flat[cid].is_none()) {
                        need[cid] = true;
                    }
                }
            }
        }

        // 3. Bottom-up rebuild of ONLY `need` nodes, freeing non-referenced,
        //    non-terminal intermediates as soon as their last Pass-2 parent finishes.
        let mut rebuilt_total = 0usize;
        for layer in &self.layers {
            let need_in_layer: Vec<usize> = layer
                .iter()
                .map(|&u| u as usize)
                .filter(|&u| need[u])
                .collect();
            if need_in_layer.is_empty() {
                continue;
            }
            rebuilt_total += need_in_layer.len();
            if need_in_layer.len() >= PARALLEL_FLATTEN_LAYER_THRESHOLD
                && rayon::current_num_threads() > 1
            {
                let flat_read: &[Option<LinearCombination<F>>] = flat;
                let built: Vec<(usize, Option<LinearCombination<F>>)> = need_in_layer
                    .par_iter()
                    .map(|&uid| {
                        (
                            uid,
                            self.build_one(uid, raw_subs, Some(is_terminal), flat_read),
                        )
                    })
                    .collect();
                for (uid, lc) in built {
                    flat[uid] = lc;
                }
            } else {
                for &uid in &need_in_layer {
                    flat[uid] = self.build_one(uid, raw_subs, Some(is_terminal), flat);
                }
            }

            for &uid in &need_in_layer {
                let (start, len) = self.child_span[uid];
                let s = start as usize;
                let e = s + len as usize;
                for &cid_u32 in &self.child_ids[s..e] {
                    let cid = cid_u32 as usize;
                    if is_terminal[cid] {
                        continue;
                    }
                    p2_rem_parents[cid] -= 1;
                    if p2_rem_parents[cid] == 0 && !is_referenced[cid] {
                        flat[cid] = None;
                    }
                }
            }
        }
        rebuilt_total
    }
}

enum RawSubs<'a, F: FieldBackend> {
    Map(&'a mut SubstitutionMap<F>),
    Dense(Vec<LinearCombination<F>>),
}

impl<F: FieldBackend> RawSubs<'_, F> {
    #[inline]
    fn get(&self, u: usize, id_to_key: &[usize]) -> Option<&LinearCombination<F>> {
        match self {
            Self::Map(m) => m.get(&id_to_key[u]),
            Self::Dense(v) => v.get(u),
        }
    }

    #[inline]
    fn take_entry(&mut self, u: usize, key: usize) -> Option<LinearCombination<F>> {
        match self {
            Self::Map(m) => m.remove(&key),
            Self::Dense(v) => Some(std::mem::take(&mut v[u])),
        }
    }
}

/// Pool-native counterpart of [`canonicalize_against_constraints_dropping_subs`].
///
/// Consumes and drops `all_subs` before Pass 1 allocates `flat`, then streams
/// the apply pass over `pool` in bounded parallel chunks (writing directly into
/// a fresh compact `ConstraintPool`) so no full `Vec<Constraint<F>>` ever
/// materializes. Produces the exact same constraints and revert set as the
/// `Vec<Constraint<F>>` path.
pub(super) fn canonicalize_against_pool_dropping_subs<F: FieldBackend>(
    mut all_subs: SubstitutionMap<F>,
    pool: &mut crate::r1cs::ConstraintPool<F>,
) -> usize {
    let prof = super::timing::O1Timings::from_env().enabled();
    let t0 = prof.then(std::time::Instant::now);
    let leftovers = resolve_cycles(&mut all_subs);
    let dt_cycles = t0.map(|t| t.elapsed());
    for c in leftovers {
        pool.push_constraint(&c.a, &c.b, &c.c);
    }

    let subs_after_cycles = all_subs.len();
    if all_subs.is_empty() || pool.is_empty() {
        return subs_after_cycles;
    }

    let t1 = prof.then(std::time::Instant::now);
    let subs_before = subs_after_cycles;
    let key_filter = SubKeyFilter::from_subs(&all_subs);

    // Count direct references to substitution keys across the pool with zero
    // LC allocations, guarding dense counter allocation with `DENSE_USE_LIMIT`
    // and sorting sparse fallback keys so 1-core and N-thread DAGs match.
    const DENSE_USE_LIMIT: usize = 32_000_000;
    let n = pool.len();
    let (referenced_keys, direct_counts): (Vec<usize>, Vec<usize>) = if let Some((min_key, span)) =
        key_filter
            .dense_range()
            .filter(|&(_, s)| s <= DENSE_USE_LIMIT)
    {
        if n >= PARALLEL_CLEAN_THRESHOLD && rayon::current_num_threads() > 1 {
            let counts: Vec<AtomicU32> = (0..span).map(|_| AtomicU32::new(0)).collect();
            let pool_ref: &crate::r1cs::ConstraintPool<F> = pool;
            const CHUNK: usize = 2048;
            let num_chunks = n.div_ceil(CHUNK);
            (0..num_chunks).into_par_iter().for_each(|ci| {
                let s = ci * CHUNK;
                let e = (s + CHUNK).min(n);
                for idx in s..e {
                    let [a, b, c] = pool_ref.row_arms(idx);
                    for arm in [a, b, c] {
                        pool_ref.for_each_arm_var(arm, |v| {
                            if key_filter.contains(&all_subs, v) {
                                counts[v - min_key].fetch_add(1, Ordering::Relaxed);
                            }
                        });
                    }
                }
            });
            let mut keys = Vec::new();
            let mut cnts = Vec::new();
            for (rel, c) in counts.into_iter().enumerate() {
                let count = c.into_inner() as usize;
                if count > 0 {
                    keys.push(min_key + rel);
                    cnts.push(count);
                }
            }
            (keys, cnts)
        } else {
            let mut counts = vec![0u32; span];
            for idx in 0..n {
                let [a, b, c] = pool.row_arms(idx);
                for arm in [a, b, c] {
                    pool.for_each_arm_var(arm, |v| {
                        if key_filter.contains(&all_subs, v) {
                            counts[v - min_key] += 1;
                        }
                    });
                }
            }
            let mut keys = Vec::new();
            let mut cnts = Vec::new();
            for (rel, count) in counts.into_iter().enumerate() {
                if count > 0 {
                    keys.push(min_key + rel);
                    cnts.push(count as usize);
                }
            }
            (keys, cnts)
        }
    } else {
        let mut map: FxHashMap<usize, usize> = FxHashMap::default();
        for idx in 0..n {
            let [a, b, c] = pool.row_arms(idx);
            for arm in [a, b, c] {
                pool.for_each_arm_var(arm, |v| {
                    if key_filter.contains(&all_subs, v) {
                        *map.entry(v).or_insert(0) += 1;
                    }
                });
            }
        }
        let mut pairs: Vec<(usize, usize)> = map.into_iter().collect();
        pairs.sort_unstable_by_key(|&(k, _)| k);
        let mut keys = Vec::with_capacity(pairs.len());
        let mut cnts = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            keys.push(k);
            cnts.push(v);
        }
        (keys, cnts)
    };

    if referenced_keys.is_empty() {
        return subs_after_cycles;
    }

    let dag = ReachableDag::build(&referenced_keys, &all_subs, &key_filter);
    drop(key_filter);
    let num_nodes = dag.id_to_key.len();

    let mut dense = Vec::with_capacity(num_nodes);
    for &k in &dag.id_to_key {
        dense.push(all_subs.remove(&k).unwrap_or_else(LinearCombination::zero));
    }
    drop(all_subs);
    let mut raw_subs = RawSubs::Dense(dense);

    let mut is_referenced = vec![false; num_nodes];
    let mut node_uses = dag.consumed.clone();
    for (&k, &direct) in referenced_keys.iter().zip(direct_counts.iter()) {
        if let Some(id) = dag.get_id(k) {
            is_referenced[id] = true;
            node_uses[id] += direct;
        }
    }
    drop(referenced_keys);
    drop(direct_counts);

    let (mut flat, flat_lens) = dag.flatten_all_streaming(&raw_subs, &is_referenced);

    let mass: usize = (0..num_nodes)
        .map(|id| node_uses[id] * (flat_lens[id] as usize))
        .sum();
    let mut revert: Vec<usize> = if mass >= REVERT_ACTIVATION_MASS {
        (0..num_nodes)
            .filter_map(|id| {
                let u = node_uses[id];
                (u > 1 && (u - 1) * (flat_lens[id] as usize) >= REVERT_SCORE_THRESHOLD)
                    .then_some(dag.id_to_key[id])
            })
            .collect()
    } else {
        Vec::new()
    };
    drop(node_uses);
    drop(flat_lens);

    let mut is_terminal = vec![false; num_nodes];
    let mut reverted_rows: Vec<Constraint<F>> = Vec::new();
    if !revert.is_empty() {
        for &k in &revert {
            let id = dag.get_id(k).expect("reverted pivot is in reachable DAG");
            is_terminal[id] = true;
        }
        let _ = dag.rebuild_for_revert(&raw_subs, &is_terminal, &is_referenced, &mut flat);

        revert.sort_unstable();
        reverted_rows.reserve(revert.len());
        for &k in &revert {
            let id = dag.get_id(k).expect("reverted pivot is in reachable DAG");
            let removed = raw_subs.take_entry(id, k);
            let value = flat[id]
                .take()
                .or(removed)
                .unwrap_or_else(LinearCombination::zero);
            let mut row = LinearCombination::zero();
            row.terms.reserve(value.terms().len() + 1);
            row.add_term(Variable(k), FieldElement::<F>::one());
            for (var, coeff) in value.terms() {
                row.add_term(*var, coeff.neg());
            }
            row.simplify_in_place();
            reverted_rows.push(Constraint {
                a: LinearCombination::from_constant(FieldElement::<F>::one()),
                b: row,
                c: LinearCombination::zero(),
            });
        }
    }
    let reverted_count = revert.len();
    drop(revert);

    for id in 0..num_nodes {
        if !is_referenced[id] || is_terminal[id] {
            flat[id] = None;
        }
    }
    let RawSubs::Dense(mut dense) = raw_subs else {
        unreachable!()
    };
    for id in 0..num_nodes {
        if is_referenced[id] && !is_terminal[id] && flat[id].is_none() {
            flat[id] = Some(std::mem::take(&mut dense[id]));
        }
    }
    drop(dense);
    drop(is_referenced);
    let ReachableDag { key_to_id, .. } = dag;

    // Stream apply in bounded super-batches from the old pool into a fresh
    // compact pool, then drop the old pool immediately.
    let old_pool = std::mem::take(pool);
    let mut new_pool = crate::r1cs::ConstraintPool::<F>::new();
    let old_n = old_pool.len();
    const APPLY_SUPER_BATCH: usize = 16_384;
    const APPLY_CHUNK: usize = 1024;

    if old_n < PARALLEL_CLEAN_THRESHOLD || rayon::current_num_threads() <= 1 {
        for idx in 0..old_n {
            let mut c = old_pool.row_to_constraint(idx);
            apply_flat_only_to_constraint(&mut c, &key_to_id, &flat, &is_terminal);
            new_pool.push_constraint(&c.a, &c.b, &c.c);
        }
    } else {
        let mut bs = 0usize;
        while bs < old_n {
            let be = (bs + APPLY_SUPER_BATCH).min(old_n);
            let num_chunks = (be - bs).div_ceil(APPLY_CHUNK);
            let chunks: Vec<Vec<Constraint<F>>> = (0..num_chunks)
                .into_par_iter()
                .map(|ci| {
                    let s = bs + ci * APPLY_CHUNK;
                    let e = (s + APPLY_CHUNK).min(be);
                    let mut out = Vec::with_capacity(e - s);
                    for idx in s..e {
                        let mut c = old_pool.row_to_constraint(idx);
                        apply_flat_only_to_constraint(&mut c, &key_to_id, &flat, &is_terminal);
                        out.push(c);
                    }
                    out
                })
                .collect();
            for chunk in chunks {
                for c in chunk {
                    new_pool.push_constraint(&c.a, &c.b, &c.c);
                }
            }
            bs = be;
        }
    }
    drop(old_pool);

    for mut c in reverted_rows {
        apply_flat_only_to_constraint(&mut c, &key_to_id, &flat, &is_terminal);
        new_pool.push_constraint(&c.a, &c.b, &c.c);
    }

    *pool = new_pool;
    if prof {
        eprintln!(
            "[O1] canonicalize_pool detail: resolve_cycles={:.3}s clean={:.3}s (subs={} constraints={})",
            dt_cycles.unwrap_or_default().as_secs_f64(),
            t1.map(|t| t.elapsed()).unwrap_or_default().as_secs_f64(),
            subs_before,
            pool.len(),
        );
    }
    subs_after_cycles.saturating_sub(reverted_count)
}
