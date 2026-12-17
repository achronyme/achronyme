//! Zero-string slotted witness-hint replay backed by [`ir::SlotCatalog`].
//!
//! Eliminates the multi-million-entry `String`-keyed `SlotEnv` byte arena and
//! per-signal formatting/hashing on large Circom circuits (`ECDSAVerify(64,4)`):
//! - Internal signals registered in `SlotCatalog` read and write directly into
//!   a flat `Vec<FieldElement<F>>` (`~48 MiB` for `1.515M` slots) via cached
//!   per-frame `SlotId` / contiguous `SlotRun` descriptors.
//! - Non-slotted locals (loop counters, temporary `var`s, and `Let`-bound
//!   component I/O at any inlined dot-depth) live in compact frame-local
//!   `FxHashMap<u64, FieldElement<F>>` tables keyed by packed
//!   `(local_sym_id, elem_idx)` — recycled across component calls via a
//!   free-list, with grandchild maps reclaimed as soon as each child returns.
//! - Root-level named signals (`public_inputs`, `witness_inputs`, `captures`,
//!   and root outputs) are mirrored into `SlottedWitnessEnv::named` (~20–500
//!   entries).
//!
//! Semantics are bit-exact identical to [`super::replay::compute_via_templates_env`].

use std::collections::HashMap;

use ir::slot_catalog::{split_leaf_index, RunLookup, ROOT_COMP, SCALAR_IDX};
use ir::{SlotCatalog, SlotId};
use ir_forge::types::{CircuitBinOp, CircuitBoolOp, CircuitCmpOp, CircuitUnaryOp, ProveIR};
use memory::{FieldBackend, FieldElement};
use rustc_hash::FxHashMap;

use super::error::{
    artik_call_error, fault_error, DeferredIf, HintFault, HintResult, Speculation, WitnessError,
};
use super::limbs::{
    bit_mask_limbs, int_div_rem_limbs, shift_left_limbs, shift_right_limbs, signed_cmp,
};
use super::profile;
use super::replay::{compute_via_templates_env, push_underscore_u64, SubBinding};
use super::template::{compile_body, ExprId, HintTemplate, NameId, TExpr, TOp, TRange};

const EMPTY_SYM: u32 = u32::MAX;
const SLOT_UNRESOLVED: u32 = u32::MAX;
const SLOT_NOT_SLOTTED: u32 = u32::MAX - 1;
const RUN_UNRESOLVED: u32 = u32::MAX;
const RUN_NOT_SLOTTED: u32 = u32::MAX - 1;
const RUN_MULTI: u32 = u32::MAX - 2;

/// Dense slot-indexed witness-hint output environment.
///
/// Holds all `SlotCatalog`-addressed internal signals in a flat `Vec` plus a
/// tiny `FxHashMap` for root-level named inputs/outputs/captures.
pub struct SlottedWitnessEnv<F: FieldBackend> {
    values: Vec<FieldElement<F>>,
    present: Vec<u64>,
    named: FxHashMap<String, FieldElement<F>>,
}

impl<F: FieldBackend> SlottedWitnessEnv<F> {
    pub fn new(num_slots: usize) -> Self {
        Self {
            values: vec![FieldElement::<F>::zero(); num_slots],
            present: vec![0u64; num_slots.div_ceil(64)],
            named: FxHashMap::default(),
        }
    }

    #[inline]
    pub fn num_slots(&self) -> usize {
        self.values.len()
    }

    #[inline]
    pub fn get_slot(&self, slot: SlotId) -> Option<FieldElement<F>> {
        let idx = slot.0 as usize;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.present[word] & bit) != 0 {
            Some(self.values[idx])
        } else {
            None
        }
    }

    #[inline]
    pub fn set_slot(&mut self, slot: SlotId, val: FieldElement<F>) {
        let idx = slot.0 as usize;
        self.values[idx] = val;
        self.present[idx >> 6] |= 1u64 << (idx & 63);
    }

    #[inline]
    pub fn get_name(&self, name: &str) -> Option<FieldElement<F>> {
        self.named.get(name).copied()
    }

    #[inline]
    fn set_named_str(&mut self, name: &str, val: FieldElement<F>) {
        if let Some(entry) = self.named.get_mut(name) {
            *entry = val;
        } else {
            self.named.insert(name.to_string(), val);
        }
    }
}

#[inline]
fn pack_key(sym: u32, elem_idx: u32) -> u64 {
    (u64::from(sym) << 32) | u64::from(elem_idx)
}

/// Pre-parsed metadata for a [`NameId`] inside a [`HintTemplate`].
#[derive(Clone, Copy)]
struct ParsedName {
    /// Start index into [`SlottedTemplate::segs_pool`] for dot-separated
    /// component segments before the leaf (empty when `segs_len == 0`).
    segs_start: u32,
    segs_len: u16,
    /// Base leaf symbol after [`split_leaf_index`] (for scalar / `arr_0` use).
    scalar_leaf_sym: u32,
    /// `SCALAR_IDX` for scalar leaves, or parsed index for `arr_0` leaves.
    scalar_elem_idx: u32,
    /// Unsplit leaf symbol (for `arr[i]` array-indexed use and `ComponentCall` tail).
    array_leaf_sym: u32,
}

struct SlottedTemplate {
    inner: HintTemplate,
    parsed: Vec<ParsedName>,
    segs_pool: Vec<u32>,
}

impl SlottedTemplate {
    #[inline]
    fn segs(&self, pn: &ParsedName) -> &[u32] {
        let start = pn.segs_start as usize;
        let end = start + pn.segs_len as usize;
        &self.segs_pool[start..end]
    }
}

/// Interner for body-local identifier tokens (~800 entries on ECDSAVerify).
struct LocalSymInterner {
    map: FxHashMap<String, u32>,
    local_to_cat: Vec<u32>,
}

impl LocalSymInterner {
    fn new() -> Self {
        Self {
            map: FxHashMap::default(),
            local_to_cat: Vec::with_capacity(256),
        }
    }

    fn intern(&mut self, s: &str, catalog: &SlotCatalog) -> u32 {
        if let Some(&id) = self.map.get(s) {
            return id;
        }
        let id = self.local_to_cat.len() as u32;
        let cat_sym = catalog.find_sym(s).unwrap_or(EMPTY_SYM);
        self.local_to_cat.push(cat_sym);
        self.map.insert(s.to_string(), id);
        id
    }
}

fn compile_slotted_template(
    inner: HintTemplate,
    interner: &mut LocalSymInterner,
    catalog: &SlotCatalog,
) -> SlottedTemplate {
    let mut parsed = Vec::with_capacity(inner.names.len());
    let mut segs_pool = Vec::new();
    for raw in &inner.names {
        let segs_start = segs_pool.len() as u32;
        let leaf_raw = match raw.rfind('.') {
            None => raw.as_str(),
            Some(dot) => {
                for part in raw[..dot].split('.') {
                    if !part.is_empty() {
                        segs_pool.push(interner.intern(part, catalog));
                    }
                }
                &raw[dot + 1..]
            }
        };
        let segs_len = (segs_pool.len() as u32 - segs_start) as u16;
        let (base, idx) = split_leaf_index(leaf_raw);
        let scalar_leaf_sym = interner.intern(base, catalog);
        let array_leaf_sym = interner.intern(leaf_raw, catalog);
        parsed.push(ParsedName {
            segs_start,
            segs_len,
            scalar_leaf_sym,
            scalar_elem_idx: idx.unwrap_or(SCALAR_IDX),
            array_leaf_sym,
        });
    }
    SlottedTemplate {
        inner,
        parsed,
        segs_pool,
    }
}

/// Tree node storing non-slotted locals for a nested child component scope.
struct SubNode<F: FieldBackend> {
    locals: FxHashMap<u64, FieldElement<F>>,
    children: FxHashMap<u32, SubNode<F>>,
}

/// Shared replay state across all component calls.
struct Cx<'t, 'm, F: FieldBackend> {
    env: SlottedWitnessEnv<F>,
    catalog: &'t SlotCatalog,
    local_to_cat: &'t [u32],
    captures: &'t HashMap<String, u64>,
    has_dotted_captures: bool,
    templates: &'t FxHashMap<&'t str, SlottedTemplate>,
    memo: Option<&'m mut artik::ArtikMemo<F>>,
    scratch: String,
    signal_scratch: Vec<FieldElement<F>>,
    slot_scratch: Vec<FieldElement<F>>,
    /// Free-lists to avoid per-ComponentCall heap allocations across 30k+ calls.
    map_pool: Vec<FxHashMap<u64, FieldElement<F>>>,
    children_pool: Vec<FxHashMap<u32, SubNode<F>>>,
    scalar_cache_pool: Vec<Vec<u32>>,
    run_cache_pool: Vec<Vec<(u32, u32, u32)>>,
    /// Fault policy for both-branch `If` walks.
    spec: Speculation,
    /// Stack of both-branch `If`s awaiting settlement, shared by every
    /// `replay_ops` frame (each owns the tail above its entry mark).
    deferred: Vec<DeferredIf<ExprId>>,
}

impl<F: FieldBackend> Cx<'_, '_, F> {
    #[inline]
    fn take_map(&mut self) -> FxHashMap<u64, FieldElement<F>> {
        self.map_pool.pop().unwrap_or_default()
    }

    #[inline]
    fn return_map(&mut self, mut m: FxHashMap<u64, FieldElement<F>>) {
        m.clear();
        if m.capacity() <= 4096 && self.map_pool.len() < 128 {
            self.map_pool.push(m);
        }
    }

    #[inline]
    fn take_children(&mut self) -> FxHashMap<u32, SubNode<F>> {
        self.children_pool.pop().unwrap_or_default()
    }

    #[inline]
    fn take_sub_node(&mut self) -> SubNode<F> {
        SubNode {
            locals: self.take_map(),
            children: self.take_children(),
        }
    }

    fn return_children(&mut self, mut c: FxHashMap<u32, SubNode<F>>) {
        for (_, node) in c.drain() {
            self.return_map(node.locals);
            self.return_children(node.children);
        }
        if c.capacity() <= 512 && self.children_pool.len() < 64 {
            self.children_pool.push(c);
        }
    }

    #[inline]
    fn take_scalar_cache(&mut self, len: usize) -> Vec<u32> {
        let mut v = self.scalar_cache_pool.pop().unwrap_or_default();
        v.clear();
        v.resize(len, SLOT_UNRESOLVED);
        v
    }

    #[inline]
    fn return_scalar_cache(&mut self, v: Vec<u32>) {
        if v.capacity() <= 8192 && self.scalar_cache_pool.len() < 32 {
            self.scalar_cache_pool.push(v);
        }
    }

    #[inline]
    fn take_run_cache(&mut self, len: usize) -> Vec<(u32, u32, u32)> {
        let mut v = self.run_cache_pool.pop().unwrap_or_default();
        v.clear();
        v.resize(len, (RUN_UNRESOLVED, 0, 0));
        v
    }

    #[inline]
    fn return_run_cache(&mut self, v: Vec<(u32, u32, u32)>) {
        if v.capacity() <= 8192 && self.run_cache_pool.len() < 32 {
            self.run_cache_pool.push(v);
        }
    }
}

/// Immutable parent-chain scope for template parameter substitutions and
/// compile-time range evaluation.
struct SubScope<'t, 'p, F: FieldBackend> {
    template: &'t SlottedTemplate,
    subs: Vec<(&'t str, SubBinding<F>)>,
    parent: Option<&'p SubScope<'t, 'p, F>>,
    /// Only populated when `cx.has_dotted_captures` is true (always empty on
    /// standard Circom circuits).
    prefix: String,
}

impl<'t, F: FieldBackend> SubScope<'t, '_, F> {
    /// Template-local name of a hint target, for error messages.
    fn display_name(&self, nid: NameId) -> String {
        self.template.inner.names[nid as usize].clone()
    }

    #[inline]
    fn lookup_sub(&self, name: &str) -> Option<&SubBinding<F>> {
        self.subs
            .iter()
            .rev()
            .find_map(|(k, v)| (*k == name).then_some(v))
    }
}

/// Mutable per-instance execution frame.
struct Frame<F: FieldBackend> {
    comp_id: Option<u32>,
    is_root: bool,
    scalar_slot_cache: Vec<u32>,
    array_run_cache: Vec<(u32, u32, u32)>,
    locals: FxHashMap<u64, FieldElement<F>>,
    children: FxHashMap<u32, SubNode<F>>,
}

/// Compute witness hints directly into a [`SlottedWitnessEnv<F>`] using the
/// run-coalesced [`SlotCatalog`] produced during slotted Lysis instantiation.
pub fn compute_witness_hints_slotted<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    memo: Option<&mut artik::ArtikMemo<F>>,
    catalog: &SlotCatalog,
) -> Result<SlottedWitnessEnv<F>, WitnessError> {
    // Rare guard for synthetic ProveIR with dotted root public/witness inputs
    // (never occurs in Circom circuits).
    let has_dotted_root_io = prove_ir
        .public_inputs
        .iter()
        .chain(prove_ir.witness_inputs.iter())
        .any(|i| i.name.contains('.'));
    if has_dotted_root_io {
        let slot_env = compute_via_templates_env(prove_ir, inputs, captures, memo)?;
        return Ok(slotted_env_from_slot_env(&slot_env, catalog));
    }

    let mut interner = LocalSymInterner::new();
    let top = compile_slotted_template(compile_body(&prove_ir.body), &mut interner, catalog);
    let mut templates: FxHashMap<&str, SlottedTemplate> =
        FxHashMap::with_capacity_and_hasher(prove_ir.component_bodies.len(), Default::default());
    for (key, body) in &prove_ir.component_bodies {
        let tmpl = compile_slotted_template(compile_body(body), &mut interner, catalog);
        templates.insert(key.as_str(), tmpl);
    }

    let mut env = SlottedWitnessEnv::new(catalog.num_slots());
    let mut root_locals: FxHashMap<u64, FieldElement<F>> = FxHashMap::default();
    let mut root_children: FxHashMap<u32, SubNode<F>> = FxHashMap::default();

    // Seed inputs, then captures (without overwriting an input of the same name),
    // mirroring `compute_via_templates_env`.
    for (name, &val) in inputs {
        env.named.insert(name.clone(), val);
        if let Some(slot) = catalog.lookup_local(ROOT_COMP, name) {
            env.set_slot(slot, val);
        } else {
            seed_root_local(
                name,
                val,
                &mut interner,
                catalog,
                &mut root_locals,
                &mut root_children,
            );
        }
    }
    for (name, &val_u64) in captures {
        if !env.named.contains_key(name.as_str()) {
            let fe = FieldElement::<F>::from_u64(val_u64);
            env.named.insert(name.clone(), fe);
            if let Some(slot) = catalog.lookup_local(ROOT_COMP, name) {
                env.set_slot(slot, fe);
            } else {
                seed_root_local(
                    name,
                    fe,
                    &mut interner,
                    catalog,
                    &mut root_locals,
                    &mut root_children,
                );
            }
        }
    }

    let has_dotted_captures = captures.keys().any(|k| k.contains('.'));
    let local_to_cat = interner.local_to_cat;
    let mut cx = Cx {
        env,
        catalog,
        local_to_cat: &local_to_cat,
        captures,
        has_dotted_captures,
        templates: &templates,
        memo,
        scratch: String::new(),
        signal_scratch: Vec::new(),
        slot_scratch: Vec::new(),
        map_pool: Vec::new(),
        children_pool: Vec::new(),
        scalar_cache_pool: Vec::new(),
        run_cache_pool: Vec::new(),
        spec: Speculation::default(),
        deferred: Vec::new(),
    };

    let top_scope = SubScope {
        template: &top,
        subs: Vec::new(),
        parent: None,
        prefix: String::new(),
    };
    let mut top_frame = Frame {
        comp_id: Some(ROOT_COMP),
        is_root: true,
        scalar_slot_cache: vec![SLOT_UNRESOLVED; top.inner.names.len()],
        array_run_cache: vec![(RUN_UNRESOLVED, 0, 0); top.inner.names.len()],
        locals: root_locals,
        children: root_children,
    };

    replay_ops(&top.inner.ops, &mut top_frame, &top_scope, &mut cx)?;
    Ok(cx.env)
}

fn seed_root_local<F: FieldBackend>(
    name: &str,
    val: FieldElement<F>,
    interner: &mut LocalSymInterner,
    catalog: &SlotCatalog,
    root_locals: &mut FxHashMap<u64, FieldElement<F>>,
    root_children: &mut FxHashMap<u32, SubNode<F>>,
) {
    match name.rfind('.') {
        None => {
            let (base, idx) = split_leaf_index(name);
            let sym = interner.intern(base, catalog);
            root_locals.insert(pack_key(sym, idx.unwrap_or(SCALAR_IDX)), val);
        }
        Some(dot) => {
            let mut cur_children = root_children;
            let mut parts = name[..dot].split('.').filter(|p| !p.is_empty()).peekable();
            let Some(first) = parts.next() else {
                let (base, idx) = split_leaf_index(&name[dot + 1..]);
                let sym = interner.intern(base, catalog);
                root_locals.insert(pack_key(sym, idx.unwrap_or(SCALAR_IDX)), val);
                return;
            };
            let first_sym = interner.intern(first, catalog);
            let mut node = cur_children.entry(first_sym).or_insert_with(|| SubNode {
                locals: FxHashMap::default(),
                children: FxHashMap::default(),
            });
            for part in parts {
                let seg_sym = interner.intern(part, catalog);
                cur_children = &mut node.children;
                node = cur_children.entry(seg_sym).or_insert_with(|| SubNode {
                    locals: FxHashMap::default(),
                    children: FxHashMap::default(),
                });
            }
            let (base, idx) = split_leaf_index(&name[dot + 1..]);
            let sym = interner.intern(base, catalog);
            node.locals
                .insert(pack_key(sym, idx.unwrap_or(SCALAR_IDX)), val);
        }
    }
}

fn slotted_env_from_slot_env<F: FieldBackend>(
    slot_env: &super::slot_env::SlotEnv<F>,
    catalog: &SlotCatalog,
) -> SlottedWitnessEnv<F> {
    let mut out = SlottedWitnessEnv::new(catalog.num_slots());
    for s in 0..catalog.num_slots() as u32 {
        let slot = SlotId(s);
        let name = catalog.format_name(slot);
        if let Some(v) = slot_env.lookup(&name) {
            out.set_slot(slot, v);
        }
    }
    for (name, val) in slot_env.iter() {
        out.named.insert(name.to_string(), val);
    }
    out
}

#[inline]
fn resolve_target_comp(
    frame_comp: Option<u32>,
    segs: &[u32],
    cx: &Cx<'_, '_, impl FieldBackend>,
) -> Option<u32> {
    let mut cid = frame_comp?;
    for &seg in segs {
        let cat_seg = cx.local_to_cat[seg as usize];
        if cat_seg == EMPTY_SYM {
            return None;
        }
        cid = cx.catalog.find_child_sym(cid, cat_seg)?;
    }
    Some(cid)
}

#[inline]
fn read_sub_map<F: FieldBackend>(
    children: &FxHashMap<u32, SubNode<F>>,
    segs: &[u32],
    key: u64,
) -> Option<FieldElement<F>> {
    let mut node = children.get(&segs[0])?;
    for &seg in &segs[1..] {
        node = node.children.get(&seg)?;
    }
    node.locals.get(&key).copied()
}

#[inline]
fn write_sub_map<F: FieldBackend>(
    children: &mut FxHashMap<u32, SubNode<F>>,
    segs: &[u32],
    key: u64,
    val: FieldElement<F>,
    cx: &mut Cx<'_, '_, F>,
) {
    let mut node = if children.contains_key(&segs[0]) {
        children.get_mut(&segs[0]).unwrap()
    } else {
        let fresh = cx.take_sub_node();
        children.entry(segs[0]).or_insert(fresh)
    };
    for &seg in &segs[1..] {
        node = if node.children.contains_key(&seg) {
            node.children.get_mut(&seg).unwrap()
        } else {
            let fresh = cx.take_sub_node();
            node.children.entry(seg).or_insert(fresh)
        };
    }
    node.locals.insert(key, val);
}

fn detach_sub_node<F: FieldBackend>(
    children: &mut FxHashMap<u32, SubNode<F>>,
    prefix_segs: &[u32],
    tail_seg: u32,
) -> Option<SubNode<F>> {
    if prefix_segs.is_empty() {
        return children.remove(&tail_seg);
    }
    let mut node = children.get_mut(&prefix_segs[0])?;
    for &seg in &prefix_segs[1..] {
        node = node.children.get_mut(&seg)?;
    }
    node.children.remove(&tail_seg)
}

fn attach_sub_node<F: FieldBackend>(
    children: &mut FxHashMap<u32, SubNode<F>>,
    prefix_segs: &[u32],
    tail_seg: u32,
    sub_node: SubNode<F>,
    cx: &mut Cx<'_, '_, F>,
) {
    if prefix_segs.is_empty() {
        children.insert(tail_seg, sub_node);
        return;
    }
    let mut node = if children.contains_key(&prefix_segs[0]) {
        children.get_mut(&prefix_segs[0]).unwrap()
    } else {
        let fresh = cx.take_sub_node();
        children.entry(prefix_segs[0]).or_insert(fresh)
    };
    for &seg in &prefix_segs[1..] {
        node = if node.children.contains_key(&seg) {
            node.children.get_mut(&seg).unwrap()
        } else {
            let fresh = cx.take_sub_node();
            node.children.entry(seg).or_insert(fresh)
        };
    }
    node.children.insert(tail_seg, sub_node);
}

#[inline]
fn resolve_scalar_slot<F: FieldBackend>(
    nid: NameId,
    frame: &mut Frame<F>,
    scope: &SubScope<'_, '_, F>,
    cx: &Cx<'_, '_, F>,
) -> u32 {
    let idx = nid as usize;
    let cached = frame.scalar_slot_cache[idx];
    if cached != SLOT_UNRESOLVED {
        return cached;
    }
    let pn = &scope.template.parsed[idx];
    let cat_leaf = cx.local_to_cat[pn.scalar_leaf_sym as usize];
    let res = if cat_leaf == EMPTY_SYM {
        SLOT_NOT_SLOTTED
    } else if let Some(tc) = resolve_target_comp(frame.comp_id, scope.template.segs(pn), cx) {
        cx.catalog
            .lookup_by_parts(tc, cat_leaf, pn.scalar_elem_idx)
            .map_or(SLOT_NOT_SLOTTED, |s| s.0)
    } else {
        SLOT_NOT_SLOTTED
    };
    frame.scalar_slot_cache[idx] = res;
    res
}

#[inline]
fn resolve_array_slot<F: FieldBackend>(
    nid: NameId,
    elem_idx: u64,
    frame: &mut Frame<F>,
    scope: &SubScope<'_, '_, F>,
    cx: &Cx<'_, '_, F>,
) -> Option<SlotId> {
    if elem_idx >= SCALAR_IDX as u64 {
        return None;
    }
    let idx32 = elem_idx as u32;
    let nidx = nid as usize;
    let cached = frame.array_run_cache[nidx];
    match cached.0 {
        RUN_NOT_SLOTTED => None,
        RUN_MULTI => cx.catalog.lookup_by_parts(cached.1, cached.2, idx32),
        RUN_UNRESOLVED => {
            let pn = &scope.template.parsed[nidx];
            let cat_leaf = cx.local_to_cat[pn.array_leaf_sym as usize];
            if cat_leaf == EMPTY_SYM {
                frame.array_run_cache[nidx] = (RUN_NOT_SLOTTED, 0, 0);
                return None;
            }
            let Some(tc) = resolve_target_comp(frame.comp_id, scope.template.segs(pn), cx) else {
                frame.array_run_cache[nidx] = (RUN_NOT_SLOTTED, 0, 0);
                return None;
            };
            match cx.catalog.lookup_run(tc, cat_leaf) {
                RunLookup::Missing => {
                    frame.array_run_cache[nidx] = (RUN_NOT_SLOTTED, 0, 0);
                    None
                }
                RunLookup::Single {
                    base_slot,
                    start_idx,
                    len,
                } => {
                    frame.array_run_cache[nidx] = (base_slot, start_idx, len);
                    if start_idx != SCALAR_IDX && idx32 >= start_idx && idx32 - start_idx < len {
                        Some(SlotId(base_slot + (idx32 - start_idx)))
                    } else {
                        None
                    }
                }
                RunLookup::Multi => {
                    frame.array_run_cache[nidx] = (RUN_MULTI, tc, cat_leaf);
                    cx.catalog.lookup_by_parts(tc, cat_leaf, idx32)
                }
            }
        }
        base_slot => {
            let (_, start_idx, len) = cached;
            if start_idx != SCALAR_IDX && idx32 >= start_idx && idx32 - start_idx < len {
                Some(SlotId(base_slot + (idx32 - start_idx)))
            } else {
                None
            }
        }
    }
}

#[inline]
fn read_scalar<F: FieldBackend>(
    nid: NameId,
    frame: &mut Frame<F>,
    scope: &SubScope<'_, '_, F>,
    cx: &Cx<'_, '_, F>,
) -> Option<FieldElement<F>> {
    let slot = resolve_scalar_slot(nid, frame, scope, cx);
    if slot < SLOT_NOT_SLOTTED {
        return cx.env.get_slot(SlotId(slot));
    }
    let pn = &scope.template.parsed[nid as usize];
    let key = pack_key(pn.scalar_leaf_sym, pn.scalar_elem_idx);
    if pn.segs_len == 0 {
        frame.locals.get(&key).copied()
    } else {
        read_sub_map(&frame.children, scope.template.segs(pn), key)
    }
}

#[inline]
fn write_scalar<F: FieldBackend>(
    nid: NameId,
    val: FieldElement<F>,
    frame: &mut Frame<F>,
    scope: &SubScope<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) {
    let slot = resolve_scalar_slot(nid, frame, scope, cx);
    let pn = &scope.template.parsed[nid as usize];
    if slot < SLOT_NOT_SLOTTED {
        cx.env.set_slot(SlotId(slot), val);
    } else {
        let key = pack_key(pn.scalar_leaf_sym, pn.scalar_elem_idx);
        if pn.segs_len == 0 {
            frame.locals.insert(key, val);
        } else {
            write_sub_map(&mut frame.children, scope.template.segs(pn), key, val, cx);
        }
    }
    if frame.is_root && pn.segs_len == 0 {
        cx.env
            .set_named_str(&scope.template.inner.names[nid as usize], val);
    }
}

#[inline]
fn read_elem<F: FieldBackend>(
    array_nid: NameId,
    elem_idx: u64,
    frame: &mut Frame<F>,
    scope: &SubScope<'_, '_, F>,
    cx: &Cx<'_, '_, F>,
) -> Option<FieldElement<F>> {
    if let Some(slot) = resolve_array_slot(array_nid, elem_idx, frame, scope, cx) {
        return cx.env.get_slot(slot);
    }
    if elem_idx >= SCALAR_IDX as u64 {
        return None;
    }
    let pn = &scope.template.parsed[array_nid as usize];
    let key = pack_key(pn.array_leaf_sym, elem_idx as u32);
    if pn.segs_len == 0 {
        frame.locals.get(&key).copied()
    } else {
        read_sub_map(&frame.children, scope.template.segs(pn), key)
    }
}

#[inline]
fn write_elem<F: FieldBackend>(
    array_nid: NameId,
    elem_idx: u64,
    val: FieldElement<F>,
    frame: &mut Frame<F>,
    scope: &SubScope<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) {
    if let Some(slot) = resolve_array_slot(array_nid, elem_idx, frame, scope, cx) {
        cx.env.set_slot(slot, val);
    } else if elem_idx < SCALAR_IDX as u64 {
        let pn = &scope.template.parsed[array_nid as usize];
        let key = pack_key(pn.array_leaf_sym, elem_idx as u32);
        if pn.segs_len == 0 {
            frame.locals.insert(key, val);
        } else {
            write_sub_map(&mut frame.children, scope.template.segs(pn), key, val, cx);
        }
    }
    if frame.is_root && scope.template.parsed[array_nid as usize].segs_len == 0 {
        cx.scratch.clear();
        cx.scratch
            .push_str(&scope.template.inner.names[array_nid as usize]);
        push_underscore_u64(&mut cx.scratch, elem_idx);
        cx.env.set_named_str(&cx.scratch, val);
    }
}

fn replay_ops<'t, F: FieldBackend>(
    ops: &'t [TOp],
    frame: &mut Frame<F>,
    scope: &SubScope<'t, '_, F>,
    cx: &mut Cx<'t, '_, F>,
) -> Result<(), WitnessError> {
    // `If`s walked on both branches that parked a fault are pushed on
    // the shared `cx.deferred` stack and settled once this body has been
    // walked (see `Speculation`). This frame owns `deferred_mark..`;
    // nested walks drain their own tail before returning, so a plain
    // length mark (no per-frame `Vec`, no drop glue) delimits it.
    let deferred_mark = cx.deferred.len();
    for op in ops {
        match op {
            TOp::Let { name, value } => {
                if let Ok(val) = eval(*value, frame, scope, cx) {
                    write_scalar(*name, val, frame, scope, cx);
                }
            }
            TOp::WitnessHint { name, hint } => {
                let res = eval(*hint, frame, scope, cx);
                if let Some(val) = cx.spec.hint_value(res, || scope.display_name(*name))? {
                    write_scalar(*name, val, frame, scope, cx);
                }
            }
            TOp::LetIndexed {
                array,
                index,
                value,
            } => {
                if let (Ok(idx), Ok(val)) = (
                    eval_u64(*index, frame, scope, cx),
                    eval(*value, frame, scope, cx),
                ) {
                    write_elem(*array, idx, val, frame, scope, cx);
                }
            }
            TOp::WitnessHintIndexed { array, index, hint } => {
                let idx = eval_u64(*index, frame, scope, cx);
                let idx = cx.spec.hint_value(idx, || scope.display_name(*array))?;
                let val = eval(*hint, frame, scope, cx);
                let val = cx.spec.hint_value(val, || scope.display_name(*array))?;
                if let (Some(idx), Some(val)) = (idx, val) {
                    write_elem(*array, idx, val, frame, scope, cx);
                }
            }
            TOp::LetArray { name, elements } => {
                for (i, elem) in elements.iter().enumerate() {
                    if let Ok(val) = eval(*elem, frame, scope, cx) {
                        write_elem(*name, i as u64, val, frame, scope, cx);
                    }
                }
            }
            TOp::For { var, range, body } => {
                let (start, end) = resolve_range(range, scope, cx);
                if let (Some(start), Some(end)) = (start, end) {
                    for i in start..end {
                        write_scalar(*var, FieldElement::<F>::from_u64(i), frame, scope, cx);
                        replay_ops(body, frame, scope, cx)?;
                    }
                } else {
                    replay_ops(body, frame, scope, cx)?;
                }
            }
            TOp::If {
                cond,
                then_body,
                else_body,
            } => match eval(*cond, frame, scope, cx) {
                Ok(val) => {
                    if val != FieldElement::<F>::zero() {
                        replay_ops(then_body, frame, scope, cx)?;
                    } else {
                        replay_ops(else_body, frame, scope, cx)?;
                    }
                }
                Err(HintFault::Unevaluable) => {
                    // Unknown condition: walk both branches, parking
                    // any hard fault until the condition is known.
                    let outer = cx.spec.begin();
                    replay_ops(then_body, frame, scope, cx)?;
                    let then_fault = cx.spec.take_branch_fault();
                    replay_ops(else_body, frame, scope, cx)?;
                    let else_fault = cx.spec.take_branch_fault();
                    cx.spec.end(outer);
                    cx.deferred
                        .extend(DeferredIf::new(*cond, then_fault, else_fault));
                }
                // The condition itself faulted with every operand
                // known: neither branch can be chosen.
                Err(fault) => cx.spec.raise(fault_error(fault, "`if` condition"))?,
            },
            TOp::Assert { expr, message } => {
                if let Ok(val) = eval(*expr, frame, scope, cx) {
                    if val == FieldElement::<F>::zero() {
                        let msg = message
                            .as_deref()
                            .unwrap_or("circom assert() failed during witness computation");
                        return Err(WitnessError {
                            message: msg.to_string(),
                        });
                    }
                }
            }
            TOp::WitnessCall {
                output_bindings,
                input_signals,
                program_bytes,
            } => {
                cx.signal_scratch.clear();
                let mut all_resolved = true;
                for expr in input_signals {
                    match eval(*expr, frame, scope, cx) {
                        Ok(v) => cx.signal_scratch.push(v),
                        Err(HintFault::Unevaluable) => {
                            all_resolved = false;
                            break;
                        }
                        // An argument that faulted with every operand
                        // known is a failed hint, not a missing input.
                        Err(fault) => {
                            let target = output_bindings
                                .first()
                                .map_or_else(|| "<call>".to_string(), |n| scope.display_name(*n));
                            cx.spec.raise(fault_error(
                                fault,
                                &format!("witness hint for `{target}`"),
                            ))?;
                            all_resolved = false;
                            break;
                        }
                    }
                }
                if !all_resolved {
                    continue;
                }

                cx.slot_scratch.clear();
                cx.slot_scratch
                    .resize(output_bindings.len(), FieldElement::<F>::zero());
                let ran = match cx.memo.as_deref_mut() {
                    Some(m) => m.run(program_bytes, &cx.signal_scratch, &mut cx.slot_scratch),
                    None => {
                        artik::execute_into(program_bytes, &cx.signal_scratch, &mut cx.slot_scratch)
                    }
                };
                if let Err(e) = ran {
                    // A fault while executing the call is a failed
                    // hint like a faulting argument: abort, or park it
                    // when speculating and leave the outputs unbound.
                    cx.spec.raise(artik_call_error(&e))?;
                    continue;
                }

                for (i, name) in output_bindings.iter().enumerate() {
                    let val = cx.slot_scratch[i];
                    write_scalar(*name, val, frame, scope, cx);
                }
            }
            TOp::ComponentCall {
                body_key,
                comp_name,
                param_subs,
            } => {
                let child_template =
                    cx.templates
                        .get(body_key.as_str())
                        .ok_or_else(|| WitnessError {
                            message: format!(
                                "ComponentCall references unknown body key `{body_key}`"
                            ),
                        })?;

                let mut subs: Vec<(&'t str, SubBinding<F>)> = Vec::with_capacity(param_subs.len());
                for (param, expr) in param_subs {
                    let value = eval(*expr, frame, scope, cx).ok();
                    subs.push((param.as_str(), SubBinding { expr: *expr, value }));
                }

                let pn = &scope.template.parsed[*comp_name as usize];
                let prefix_segs = scope.template.segs(pn);
                let tail_seg = pn.array_leaf_sym;
                let child_comp_id =
                    resolve_target_comp(frame.comp_id, prefix_segs, cx).and_then(|cid| {
                        let cat_tail = cx.local_to_cat[tail_seg as usize];
                        if cat_tail == EMPTY_SYM {
                            None
                        } else {
                            cx.catalog.find_child_sym(cid, cat_tail)
                        }
                    });

                let child_prefix = if cx.has_dotted_captures {
                    let cname = &scope.template.inner.names[*comp_name as usize];
                    if scope.prefix.is_empty() {
                        cname.clone()
                    } else {
                        let mut s = String::with_capacity(scope.prefix.len() + 1 + cname.len());
                        s.push_str(&scope.prefix);
                        s.push('.');
                        s.push_str(cname);
                        s
                    }
                } else {
                    String::new()
                };

                let child_scope = SubScope {
                    template: child_template,
                    subs,
                    parent: Some(scope),
                    prefix: child_prefix,
                };

                let n_names = child_template.inner.names.len();
                let detached = detach_sub_node(&mut frame.children, prefix_segs, tail_seg);
                let (child_locals, child_children) = match detached {
                    Some(node) => (node.locals, node.children),
                    None => (cx.take_map(), cx.take_children()),
                };
                let mut child_frame = Frame {
                    comp_id: child_comp_id,
                    is_root: false,
                    scalar_slot_cache: cx.take_scalar_cache(n_names),
                    array_run_cache: cx.take_run_cache(n_names),
                    locals: child_locals,
                    children: child_children,
                };

                let res = replay_ops(
                    &child_template.inner.ops,
                    &mut child_frame,
                    &child_scope,
                    cx,
                );

                // Always recycle scratch tables; grandchildren (`child_frame.children`)
                // are reclaimed immediately, while `child_frame.locals` is re-attached
                // under the child path so parent `comp.out` reads see child writes.
                cx.return_scalar_cache(child_frame.scalar_slot_cache);
                cx.return_run_cache(child_frame.array_run_cache);
                cx.return_children(child_frame.children);
                if !child_frame.locals.is_empty() {
                    let sub_node = SubNode {
                        locals: child_frame.locals,
                        children: cx.take_children(),
                    };
                    attach_sub_node(&mut frame.children, prefix_segs, tail_seg, sub_node, cx);
                } else {
                    cx.return_map(child_frame.locals);
                }
                res?;
            }
        }
    }
    if cx.deferred.len() > deferred_mark {
        settle_deferred_from(deferred_mark, frame, scope, cx)?;
    }
    Ok(())
}

/// Settle the `If`s this body deferred (`cx.deferred[deferred_mark..]`),
/// in walk order, now that the whole body has been replayed. The tail is
/// detached up front, so `cx.deferred` is back at `deferred_mark` on
/// every exit path. Out of line: only bodies that parked a fault in a
/// both-branch `If` ever get here.
#[cold]
#[inline(never)]
fn settle_deferred_from<'t, F: FieldBackend>(
    deferred_mark: usize,
    frame: &mut Frame<F>,
    scope: &SubScope<'t, '_, F>,
    cx: &mut Cx<'t, '_, F>,
) -> Result<(), WitnessError> {
    let pending_ifs = cx.deferred.split_off(deferred_mark);
    for pending in pending_ifs {
        let taken = eval(pending.cond, frame, scope, cx).map(|v| v != FieldElement::<F>::zero());
        if let Some(err) = pending.settle(taken) {
            cx.spec.raise(err)?;
        }
    }
    Ok(())
}

fn eval_u64<F: FieldBackend>(
    eid: ExprId,
    frame: &mut Frame<F>,
    scope: &SubScope<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) -> HintResult<u64> {
    let val = eval(eid, frame, scope, cx)?;
    let limbs = val.to_canonical();
    if limbs[1] == 0 && limbs[2] == 0 && limbs[3] == 0 {
        Ok(limbs[0])
    } else {
        Err(HintFault::Unevaluable)
    }
}

fn eval<F: FieldBackend>(
    eid: ExprId,
    frame: &mut Frame<F>,
    scope: &SubScope<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) -> HintResult<FieldElement<F>> {
    match &scope.template.inner.exprs[eid as usize] {
        TExpr::Const(fc) => fc.to_field::<F>().ok_or(HintFault::Unevaluable),
        TExpr::Name(nid) => read_scalar(*nid, frame, scope, cx).ok_or(HintFault::Unevaluable),
        TExpr::Capture(nid) => {
            let name = &scope.template.inner.names[*nid as usize];
            match scope.lookup_sub(name.as_str()) {
                Some(binding) => binding.value.ok_or(HintFault::Unevaluable),
                None => read_scalar(*nid, frame, scope, cx).ok_or(HintFault::Unevaluable),
            }
        }
        TExpr::BinOp { op, lhs, rhs } => {
            let l = eval(*lhs, frame, scope, cx)?;
            let r = eval(*rhs, frame, scope, cx)?;
            match op {
                CircuitBinOp::Add => Ok(l.add(&r)),
                CircuitBinOp::Sub => Ok(l.sub(&r)),
                CircuitBinOp::Mul => Ok(l.mul(&r)),
                CircuitBinOp::Div => {
                    profile::record_hint_div(r.is_zero());
                    Ok(l.div(&r).unwrap_or_else(FieldElement::<F>::zero))
                }
            }
        }
        TExpr::UnaryOp { op, operand } => {
            let v = eval(*operand, frame, scope, cx)?;
            Ok(match op {
                CircuitUnaryOp::Neg => v.neg(),
                CircuitUnaryOp::Not => {
                    if v == FieldElement::<F>::zero() {
                        FieldElement::<F>::one()
                    } else {
                        FieldElement::<F>::zero()
                    }
                }
            })
        }
        TExpr::Mux {
            cond,
            if_true,
            if_false,
        } => {
            let c = eval(*cond, frame, scope, cx)?;
            if c != FieldElement::<F>::zero() {
                eval(*if_true, frame, scope, cx)
            } else {
                eval(*if_false, frame, scope, cx)
            }
        }
        TExpr::BitAnd { lhs, rhs } => {
            let l = eval(*lhs, frame, scope, cx)?.to_canonical();
            let r = eval(*rhs, frame, scope, cx)?.to_canonical();
            Ok(FieldElement::<F>::from_canonical([
                l[0] & r[0],
                l[1] & r[1],
                l[2] & r[2],
                l[3] & r[3],
            ]))
        }
        TExpr::BitOr { lhs, rhs } => {
            let l = eval(*lhs, frame, scope, cx)?.to_canonical();
            let r = eval(*rhs, frame, scope, cx)?.to_canonical();
            Ok(FieldElement::<F>::from_canonical([
                l[0] | r[0],
                l[1] | r[1],
                l[2] | r[2],
                l[3] | r[3],
            ]))
        }
        TExpr::BitXor { lhs, rhs } => {
            let l = eval(*lhs, frame, scope, cx)?.to_canonical();
            let r = eval(*rhs, frame, scope, cx)?.to_canonical();
            Ok(FieldElement::<F>::from_canonical([
                l[0] ^ r[0],
                l[1] ^ r[1],
                l[2] ^ r[2],
                l[3] ^ r[3],
            ]))
        }
        TExpr::BitNot { operand, num_bits } => {
            let limbs = eval(*operand, frame, scope, cx)?.to_canonical();
            let mask = bit_mask_limbs(*num_bits);
            Ok(FieldElement::<F>::from_canonical([
                limbs[0] ^ mask[0],
                limbs[1] ^ mask[1],
                limbs[2] ^ mask[2],
                limbs[3] ^ mask[3],
            ]))
        }
        TExpr::ShiftR { operand, shift } => {
            let v = eval(*operand, frame, scope, cx)?;
            let s = eval(*shift, frame, scope, cx)?;
            let shift_val = s.to_canonical()[0] as u32;
            Ok(FieldElement::<F>::from_canonical(shift_right_limbs(
                v.to_canonical(),
                shift_val,
            )))
        }
        TExpr::ShiftL { operand, shift } => {
            let v = eval(*operand, frame, scope, cx)?;
            let s = eval(*shift, frame, scope, cx)?;
            let shift_val = s.to_canonical()[0] as u32;
            Ok(FieldElement::<F>::from_canonical(shift_left_limbs(
                v.to_canonical(),
                shift_val,
            )))
        }
        TExpr::Comparison { op, lhs, rhs } => {
            let l = eval(*lhs, frame, scope, cx)?;
            let r = eval(*rhs, frame, scope, cx)?;
            let result = match op {
                CircuitCmpOp::Eq => l == r,
                CircuitCmpOp::Neq => l != r,
                // Circom orders the signed values `val(x)` (see `signed_cmp`).
                CircuitCmpOp::Lt => signed_cmp(&l, &r).is_lt(),
                CircuitCmpOp::Le => signed_cmp(&l, &r).is_le(),
                CircuitCmpOp::Gt => signed_cmp(&l, &r).is_gt(),
                CircuitCmpOp::Ge => signed_cmp(&l, &r).is_ge(),
            };
            Ok(if result {
                FieldElement::<F>::one()
            } else {
                FieldElement::<F>::zero()
            })
        }
        TExpr::BoolOp { op, lhs, rhs } => {
            let l = eval(*lhs, frame, scope, cx)?;
            let r = eval(*rhs, frame, scope, cx)?;
            let l_bool = l != FieldElement::<F>::zero();
            let r_bool = r != FieldElement::<F>::zero();
            let result = match op {
                CircuitBoolOp::And => l_bool && r_bool,
                CircuitBoolOp::Or => l_bool || r_bool,
            };
            Ok(if result {
                FieldElement::<F>::one()
            } else {
                FieldElement::<F>::zero()
            })
        }
        TExpr::Pow { base, exp } => {
            let b = eval(*base, frame, scope, cx)?;
            let mut result = FieldElement::<F>::one();
            for _ in 0..*exp {
                result = result.mul(&b);
            }
            Ok(result)
        }
        TExpr::IntDiv { lhs, rhs } => {
            let l = eval(*lhs, frame, scope, cx)?.to_canonical();
            let r = eval(*rhs, frame, scope, cx)?.to_canonical();
            // Unsigned integer quotient on the canonical representatives,
            // at full field width; a zero divisor is a hard fault.
            let qr = int_div_rem_limbs(l, r).ok_or(HintFault::IntDivByZero)?;
            Ok(FieldElement::<F>::from_canonical(qr.0))
        }
        TExpr::IntMod { lhs, rhs } => {
            let l = eval(*lhs, frame, scope, cx)?.to_canonical();
            let r = eval(*rhs, frame, scope, cx)?.to_canonical();
            // Unsigned integer remainder on the canonical representatives,
            // at full field width; a zero divisor is a hard fault.
            let qr = int_div_rem_limbs(l, r).ok_or(HintFault::IntDivByZero)?;
            Ok(FieldElement::<F>::from_canonical(qr.1))
        }
        TExpr::ArrayIndex { array, index } => {
            let idx = eval_u64(*index, frame, scope, cx)?;
            read_elem(*array, idx, frame, scope, cx).ok_or(HintFault::Unevaluable)
        }
        TExpr::Unevaluable => Err(HintFault::Unevaluable),
    }
}

fn resolve_range<F: FieldBackend>(
    range: &TRange,
    scope: &SubScope<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) -> (Option<u64>, Option<u64>) {
    match range {
        TRange::Literal { start, end } => (Some(*start), Some(*end)),
        TRange::WithCapture { start, cap } => {
            let cap_name = &scope.template.inner.names[*cap as usize];
            let end = match (scope.lookup_sub(cap_name.as_str()), scope.parent) {
                (Some(binding), Some(parent)) => {
                    match &parent.template.inner.exprs[binding.expr as usize] {
                        TExpr::Const(fc) => match fc.to_u64() {
                            Some(end) => Some(end),
                            None => captures_lookup(scope, cap_name, cx),
                        },
                        _ => const_eval(binding.expr, parent, cx),
                    }
                }
                _ => captures_lookup(scope, cap_name, cx),
            };
            (Some(*start), end)
        }
        TRange::WithExpr { start, expr } => (Some(*start), const_eval(*expr, scope, cx)),
        TRange::Array => (None, None),
    }
}

fn captures_lookup<F: FieldBackend>(
    scope: &SubScope<'_, '_, F>,
    cap_name: &str,
    cx: &mut Cx<'_, '_, F>,
) -> Option<u64> {
    if cx.captures.is_empty() {
        return None;
    }
    if scope.parent.is_none() {
        return cx.captures.get(cap_name).copied();
    }
    if !cx.has_dotted_captures {
        return None;
    }
    cx.scratch.clear();
    if !scope.prefix.is_empty() {
        cx.scratch.push_str(&scope.prefix);
        cx.scratch.push('.');
    }
    cx.scratch.push_str(cap_name);
    cx.captures.get(cx.scratch.as_str()).copied()
}

fn const_eval<F: FieldBackend>(
    eid: ExprId,
    scope: &SubScope<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) -> Option<u64> {
    match &scope.template.inner.exprs[eid as usize] {
        TExpr::Const(fc) => fc.to_u64(),
        TExpr::Capture(nid) => {
            let name = &scope.template.inner.names[*nid as usize];
            match (scope.lookup_sub(name.as_str()), scope.parent) {
                (Some(binding), Some(parent)) => const_eval(binding.expr, parent, cx),
                _ => captures_lookup(scope, name, cx),
            }
        }
        TExpr::BinOp { op, lhs, rhs } => {
            let l = const_eval(*lhs, scope, cx)?;
            let r = const_eval(*rhs, scope, cx)?;
            match op {
                CircuitBinOp::Add => Some(l.wrapping_add(r)),
                CircuitBinOp::Sub => Some(l.wrapping_sub(r)),
                CircuitBinOp::Mul => Some(l.wrapping_mul(r)),
                CircuitBinOp::Div => l.checked_div(r),
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::compute_witness_hints_with_captures_memo_env;
    use memory::Bn254Fr;

    #[test]
    fn slotted_witness_env_matches_slot_env_on_circom_eddsa_circuit() {
        let circom_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../test/circomlib/eddsaposeidon_test.circom");
        assert!(circom_path.exists(), "missing {}", circom_path.display());
        let lib_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../test/circomlib");
        let compiled =
            crate::compile_file(&circom_path, &[lib_dir]).expect("compile EdDSAPoseidon");

        let fe_captures: HashMap<String, FieldElement<Bn254Fr>> = compiled
            .capture_values
            .iter()
            .map(|(k, v)| (k.clone(), FieldElement::<Bn254Fr>::from_u64(*v)))
            .collect();
        let bundle = compiled
            .prove_ir
            .instantiate_sink(&fe_captures, Some(&compiled.output_names), true)
            .expect("slotted instantiate");
        let catalog = bundle
            .slot_catalog
            .as_ref()
            .expect("EdDSAPoseidon must produce a SlotCatalog");
        assert!(catalog.num_slots() > 1000);

        let mut inputs: HashMap<String, FieldElement<Bn254Fr>> = HashMap::new();
        inputs.insert("enabled".into(), FieldElement::from_u64(0));
        inputs.insert("Ax".into(), FieldElement::from_u64(1));
        inputs.insert("Ay".into(), FieldElement::from_u64(2));
        inputs.insert("S".into(), FieldElement::from_u64(1));
        inputs.insert("R8x".into(), FieldElement::from_u64(1));
        inputs.insert("R8y".into(), FieldElement::from_u64(2));
        inputs.insert("M".into(), FieldElement::from_u64(42));

        let mut memo_ref = artik::ArtikMemo::<Bn254Fr>::new();
        let ref_env = compute_witness_hints_with_captures_memo_env(
            &compiled.prove_ir,
            &inputs,
            &compiled.capture_values,
            &mut memo_ref,
        )
        .expect("reference SlotEnv walk");

        let mut memo_slot = artik::ArtikMemo::<Bn254Fr>::new();
        let slotted_env = compute_witness_hints_slotted(
            &compiled.prove_ir,
            &inputs,
            &compiled.capture_values,
            Some(&mut memo_slot),
            catalog,
        )
        .expect("slotted walk");

        // Every single SlotId value must match SlotEnv identically.
        for s in 0..catalog.num_slots() as u32 {
            let slot = SlotId(s);
            let name = catalog.format_name(slot);
            assert_eq!(
                slotted_env.get_slot(slot),
                ref_env.lookup(&name),
                "mismatch at slot {s} (`{name}`)"
            );
        }
        // Every root public/witness input must also match.
        for inp in compiled
            .prove_ir
            .public_inputs
            .iter()
            .chain(compiled.prove_ir.witness_inputs.iter())
        {
            assert_eq!(
                slotted_env.get_name(&inp.name),
                ref_env.lookup(&inp.name),
                "mismatch at root signal `{}`",
                inp.name
            );
        }
    }

    /// `o <-- <expr>` over `a = 29`, `b = 6` through the slotted walk
    /// (the CLI's witness path).
    fn slotted_hint(expr: &str) -> Result<FieldElement<Bn254Fr>, WitnessError> {
        let source = format!(
            "pragma circom 2.0.0;\n\
             template T() {{ signal input a; signal input b; signal output o; \
                 o <-- {expr}; o * 0 === 0; }}\n\
             component main = T();\n"
        );
        let compiled = crate::compile_to_prove_ir(&source).expect("compile");
        let fe_captures: HashMap<String, FieldElement<Bn254Fr>> = compiled
            .capture_values
            .iter()
            .map(|(k, v)| (k.clone(), FieldElement::<Bn254Fr>::from_u64(*v)))
            .collect();
        let bundle = compiled
            .prove_ir
            .instantiate_sink(&fe_captures, Some(&compiled.output_names), true)
            .expect("slotted instantiate");
        let catalog = bundle.slot_catalog.as_ref().expect("slot catalog");
        let mut inputs: HashMap<String, FieldElement<Bn254Fr>> = HashMap::new();
        inputs.insert("a".into(), FieldElement::from_u64(29));
        inputs.insert("b".into(), FieldElement::from_u64(6));
        let env = compute_witness_hints_slotted(
            &compiled.prove_ir,
            &inputs,
            &compiled.capture_values,
            None,
            catalog,
        )?;
        Ok(env.get_name("o").expect("hint value for `o`"))
    }

    #[test]
    fn slotted_walk_uses_circom_hint_semantics() {
        let fe = FieldElement::<Bn254Fr>::from_u64;
        let neg29 = FieldElement::<Bn254Fr>::zero().sub(&fe(29));
        // Relational operators compare signed values: -29 < 6.
        for (expr, want) in [
            ("(0 - a) < b", 1),
            ("(0 - a) <= b", 1),
            ("(0 - a) > b", 0),
            ("(0 - a) >= b", 0),
            ("b > (0 - a)", 1),
            ("a < b", 0),
            ("a >= b", 1),
        ] {
            assert_eq!(slotted_hint(expr).unwrap(), fe(want), "{expr}");
        }
        // `\` and `%` act on the full canonical representative.
        assert_eq!(slotted_hint("(0 - a) \\ 2").unwrap().mul(&fe(2)), neg29);
        assert_eq!(slotted_hint("(0 - a) % 7").unwrap(), fe(5));
        assert_eq!(
            slotted_hint("-a \\ b").unwrap().mul(&fe(6)).add(&fe(2)),
            neg29
        );
        assert_eq!(slotted_hint("a \\ b").unwrap(), fe(4));
        assert_eq!(slotted_hint("a % b").unwrap(), fe(5));
    }

    #[test]
    fn slotted_walk_reports_a_failed_hint() {
        for expr in ["a \\ 0", "a % (b - 6)", "(0 - a) \\ (b - 6)"] {
            let err = slotted_hint(expr).expect_err("division by zero must fail the hint");
            assert!(
                err.message.contains("`o`") && err.message.contains("division by zero"),
                "{expr}: {}",
                err.message
            );
        }
        // A lazily skipped branch and field division keep working.
        let fe = FieldElement::<Bn254Fr>::from_u64;
        assert_eq!(slotted_hint("b == 6 ? 9 : a \\ 0").unwrap(), fe(9));
        assert_eq!(slotted_hint("a / (b - 6)").unwrap(), fe(0));
    }
}
