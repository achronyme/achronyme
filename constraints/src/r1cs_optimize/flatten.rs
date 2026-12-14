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

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use memory::{FieldBackend, FieldElement};

use super::substitution::apply_substitution_to_constraint_in_place_filtered;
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
    let prof = super::timing::O1Timings::from_env().enabled();
    let t0 = prof.then(std::time::Instant::now);
    let leftovers = resolve_cycles(all_subs);
    let dt_cycles = t0.map(|t| t.elapsed());
    constraints.extend(leftovers);
    let t1 = prof.then(std::time::Instant::now);
    clean_constraints(all_subs, constraints);
    if prof {
        eprintln!(
            "[O1] canonicalize detail: resolve_cycles={:.3}s clean_constraints={:.3}s (subs={} constraints={})",
            dt_cycles.unwrap_or_default().as_secs_f64(),
            t1.map(|t| t.elapsed()).unwrap_or_default().as_secs_f64(),
            all_subs.len(),
            constraints.len(),
        );
    }

    debug_assert!(
        constraints
            .iter()
            .all(|c| !constraint_references_key(c, all_subs)),
        "no surviving constraint may reference an eliminated wire"
    );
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
fn clean_constraints<F: FieldBackend>(
    all_subs: &mut SubstitutionMap<F>,
    constraints: &mut Vec<Constraint<F>>,
) {
    if all_subs.is_empty() || constraints.is_empty() {
        return;
    }
    let prof = super::timing::O1Timings::from_env().enabled();
    let t_uses = prof.then(std::time::Instant::now);
    let key_filter = SubKeyFilter::from_subs(all_subs);
    let mut uses: FxHashMap<usize, usize> =
        if constraints.len() >= PARALLEL_CLEAN_THRESHOLD && rayon::current_num_threads() > 1 {
            constraints
                .par_chunks(2048)
                .map(|chunk| {
                    let mut local: FxHashMap<usize, usize> = FxHashMap::default();
                    for c in chunk {
                        for lc in [&c.a, &c.b, &c.c] {
                            for (var, _) in lc.terms() {
                                let idx = var.index();
                                if key_filter.contains(all_subs, idx) {
                                    *local.entry(idx).or_insert(0) += 1;
                                }
                            }
                        }
                    }
                    local
                })
                .reduce(FxHashMap::default, |mut a, b| {
                    if a.len() < b.len() {
                        let mut b = b;
                        for (k, v) in a {
                            *b.entry(k).or_insert(0) += v;
                        }
                        b
                    } else {
                        for (k, v) in b {
                            *a.entry(k).or_insert(0) += v;
                        }
                        a
                    }
                })
        } else {
            let mut local: FxHashMap<usize, usize> = FxHashMap::default();
            for c in constraints.iter() {
                for lc in [&c.a, &c.b, &c.c] {
                    for (var, _) in lc.terms() {
                        let idx = var.index();
                        if key_filter.contains(all_subs, idx) {
                            *local.entry(idx).or_insert(0) += 1;
                        }
                    }
                }
            }
            local
        };
    let dt_uses = t_uses.map(|t| t.elapsed());
    if uses.is_empty() {
        return;
    }
    let referenced: FxHashSet<usize> = uses.keys().copied().collect();

    let t_flat1 = prof.then(std::time::Instant::now);
    let dag = ReachableDag::build(&referenced, all_subs, &key_filter);
    let mut flat = dag.flatten_all(all_subs, &key_filter, None);
    let dt_flat1 = t_flat1.map(|t| t.elapsed());
    for (id, &n) in dag.consumed.iter().enumerate() {
        if n > 0 {
            *uses.entry(dag.id_to_key[id]).or_insert(0) += n;
        }
    }

    // The flattened forms serve ONLY the apply pass and stay local.
    // Merging them into `all_subs` would triple the map's term heap
    // (the closure's flattened values dominate) for no consumer:
    // witness fixup evaluates the map in arbitrary order over a
    // witness the op replay already filled with honest values, so a
    // chained (unflattened) entry reconstructs the same value.
    let mass: usize = dag
        .id_to_key
        .iter()
        .enumerate()
        .map(|(id, k)| uses.get(k).copied().unwrap_or(0) * dag.flat_len(id, &flat, all_subs))
        .sum();
    let mut revert: Vec<usize> = if mass >= REVERT_ACTIVATION_MASS {
        dag.id_to_key
            .iter()
            .enumerate()
            .filter_map(|(id, k)| {
                let u = uses.get(k).copied().unwrap_or(0);
                (u > 1 && (u - 1) * dag.flat_len(id, &flat, all_subs) >= REVERT_SCORE_THRESHOLD)
                    .then_some(*k)
            })
            .collect()
    } else {
        Vec::new()
    };

    let t_flat2 = prof.then(std::time::Instant::now);
    let apply_map: FxHashMap<usize, LinearCombination<F>> = if revert.is_empty() {
        let mut map = FxHashMap::with_capacity_and_hasher(referenced.len(), Default::default());
        for &k in &referenced {
            if let Some(id) = dag.get_id(k) {
                let lc = flat[id].take().unwrap_or_else(|| all_subs[&k].clone());
                map.insert(k, lc);
            }
        }
        map
    } else {
        // Re-flatten ONLY the dirty cone above reverted pivots: every node
        // with no terminal strict descendant already holds its exact final
        // flattened LC in `flat` (or borrows directly from `all_subs` when
        // `None`). Reverted pivots become terminals so consumers keep them
        // as single survivor terms, while each reverted pivot's own entry in
        // `flat` holds its flattened defining row.
        let num_nodes = dag.id_to_key.len();
        let mut is_terminal = vec![false; num_nodes];
        for &k in &revert {
            let id = dag.get_id(k).expect("reverted pivot is in reachable DAG");
            is_terminal[id] = true;
        }
        let dirty_count = dag.reflattened_dirty(all_subs, &key_filter, &is_terminal, &mut flat);

        // Deterministic emission order; the rows reference only
        // survivors (and other reverted pivots, survivors themselves).
        revert.sort_unstable();
        for &k in &revert {
            let id = dag.get_id(k).expect("reverted pivot is in reachable DAG");
            let removed = all_subs.remove(&k);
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
        let mut map = FxHashMap::with_capacity_and_hasher(referenced.len(), Default::default());
        for &k in &referenced {
            if let Some(id) = dag.get_id(k) {
                if !is_terminal[id] {
                    let lc = flat[id].take().unwrap_or_else(|| all_subs[&k].clone());
                    map.insert(k, lc);
                }
            }
        }
        if prof {
            eprintln!(
                "[O1] clean detail: nodes={} dirty={} reverted={} referenced={}",
                num_nodes,
                dirty_count,
                revert.len(),
                referenced.len(),
            );
        }
        map
    };
    let dt_flat2 = t_flat2.map(|t| t.elapsed());

    let t_apply = prof.then(std::time::Instant::now);
    let apply_filter = SubKeyFilter::from_subs(&apply_map);
    if constraints.len() < PARALLEL_CLEAN_THRESHOLD || rayon::current_num_threads() <= 1 {
        for c in constraints.iter_mut() {
            apply_substitution_to_constraint_in_place_filtered(c, &apply_map, &apply_filter);
        }
    } else {
        constraints.par_iter_mut().for_each(|c| {
            apply_substitution_to_constraint_in_place_filtered(c, &apply_map, &apply_filter);
        });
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
        seeds: &FxHashSet<usize>,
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
    fn flat_len<F: FieldBackend>(
        &self,
        u: usize,
        flat: &[Option<LinearCombination<F>>],
        all_subs: &SubstitutionMap<F>,
    ) -> usize {
        self.flat_terms(u, flat, all_subs).len()
    }

    /// Build the flattened LC for DAG node `u`. Returns `None` when the
    /// flattened form equals `&all_subs[&id_to_key[u]]` verbatim (already
    /// simplified leaf or all-terminal children), avoiding ~1M redundant
    /// `LinearCombination` clones and hundreds of MiB of transient heap.
    fn build_one<F: FieldBackend>(
        &self,
        u: usize,
        all_subs: &SubstitutionMap<F>,
        key_filter: &SubKeyFilter,
        is_terminal: Option<&[bool]>,
        flat_read: &[Option<LinearCombination<F>>],
    ) -> Option<LinearCombination<F>> {
        let k = self.id_to_key[u];
        let Some(raw) = all_subs.get(&k) else {
            return Some(LinearCombination::zero());
        };
        // Fast path for DAG leaves: zero expandable children by construction,
        // so borrow directly from `all_subs` when already simplified.
        if self.child_span[u].1 == 0 {
            if raw.is_simplified() {
                return None;
            }
            let mut out = raw.clone();
            out.simplify_in_place();
            return Some(out);
        }
        let raw_terms = raw.terms();

        let is_expandable = |idx: usize| -> Option<usize> {
            if !key_filter.contains(all_subs, idx) {
                return None;
            }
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
                cap += self.flat_len(cid, flat_read, all_subs);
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
                    let child_terms = self.flat_terms(cid, flat_read, all_subs);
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
                let child_terms = self.flat_terms(cid, flat_read, all_subs);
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

    fn flatten_all<F: FieldBackend>(
        &self,
        all_subs: &SubstitutionMap<F>,
        key_filter: &SubKeyFilter,
        is_terminal: Option<&[bool]>,
    ) -> Vec<Option<LinearCombination<F>>> {
        let mut flat: Vec<Option<LinearCombination<F>>> = vec![None; self.id_to_key.len()];

        let use_parallel = rayon::current_num_threads() > 1;
        for layer in &self.layers {
            if use_parallel && layer.len() >= PARALLEL_FLATTEN_LAYER_THRESHOLD {
                let built: Vec<(usize, Option<LinearCombination<F>>)> = layer
                    .par_iter()
                    .map(|&u| {
                        let uid = u as usize;
                        (
                            uid,
                            self.build_one(uid, all_subs, key_filter, is_terminal, &flat),
                        )
                    })
                    .collect();
                for (uid, lc) in built {
                    flat[uid] = lc;
                }
            } else {
                for &u in layer {
                    let uid = u as usize;
                    flat[uid] = self.build_one(uid, all_subs, key_filter, is_terminal, &flat);
                }
            }
        }
        flat
    }

    /// Incrementally re-flatten ONLY nodes that have at least one terminal
    /// strict descendant, preserving all untouched nodes from Pass 1 in place.
    fn reflattened_dirty<F: FieldBackend>(
        &self,
        all_subs: &SubstitutionMap<F>,
        key_filter: &SubKeyFilter,
        is_terminal: &[bool],
        flat: &mut [Option<LinearCombination<F>>],
    ) -> usize {
        let num_nodes = self.id_to_key.len();
        let mut dirty = vec![false; num_nodes];
        let mut dirty_total = 0usize;

        for layer in &self.layers {
            let mut dirty_in_layer: Vec<usize> = Vec::new();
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
                    dirty_in_layer.push(u);
                }
            }
            if dirty_in_layer.is_empty() {
                continue;
            }
            dirty_total += dirty_in_layer.len();
            if dirty_in_layer.len() >= PARALLEL_FLATTEN_LAYER_THRESHOLD
                && rayon::current_num_threads() > 1
            {
                let flat_read: &[Option<LinearCombination<F>>] = flat;
                let built: Vec<(usize, Option<LinearCombination<F>>)> = dirty_in_layer
                    .par_iter()
                    .map(|&uid| {
                        (
                            uid,
                            self.build_one(uid, all_subs, key_filter, Some(is_terminal), flat_read),
                        )
                    })
                    .collect();
                for (uid, lc) in built {
                    flat[uid] = lc;
                }
            } else {
                for uid in dirty_in_layer {
                    flat[uid] = self.build_one(uid, all_subs, key_filter, Some(is_terminal), flat);
                }
            }
        }
        dirty_total
    }
}
