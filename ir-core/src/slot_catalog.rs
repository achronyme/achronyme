//! Run-coalesced hierarchical `SlotCatalog` for synthetic internal signals.
//!
//! On large Circom circuits (`ECDSAVerify(64,4)`), 99.9986% of emitted `Input`
//! nodes (`1,515,032` of `1,515,053`) are internal component signals/hints
//! averaging 73.9 UTF-8 bytes each (`~120 MiB` per copy in jemalloc).
//! Structurally, all `1.515M` names compress losslessly into:
//! - ~748 unique short symbol tokens (`< 10 KiB`),
//! - ~31,046 component tree nodes (`CompNode`), and
//! - ~38,974 contiguous `SlotRun`s (`~2.1–2.5 MiB` total).
//!
//! Because slots are keyed structurally by `(CompId, LeafSymId, ElemIdx)`
//! rather than a monotonic walk counter, duplicate declarations (`sinv_0..3`),
//! `WitnessArrayDecl` + `<==` writes (`paddedIn_0..511`), runtime `If` branch
//! divergence between `Instantiator` and `walk_hints`, and `arr[0]` vs
//! `"arr_0"` textual equivalence all resolve to the exact same `SlotId(u32)`.

/// Compact 32-bit handle for a synthetic internal signal/hint slot registered
/// in a `SlotCatalog` (eliminating millions of heap-allocated 70-90 byte
/// mangled component `String`s across the interner, Fused IR, R1CSCompiler, and
/// witness hint replay).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(transparent)]
pub struct SlotId(pub u32);

impl SlotId {
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Root component ID (`main`, empty prefix).
pub const ROOT_COMP: u32 = u32::MAX;
/// Sentinel element index for scalar (non-indexed) signals.
pub const SCALAR_IDX: u32 = u32::MAX;
const EMPTY_SLOT: u32 = u32::MAX;

#[inline]
fn fx_hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[inline]
fn fx_hash_pair(a: u32, b: u32) -> usize {
    let x = (u64::from(a) << 32) | u64::from(b);
    let h = x.wrapping_mul(0x517cc1b727220a95);
    (h ^ (h >> 32)) as usize
}

/// Compact contiguous string interner (~750 short tokens on ECDSAVerify).
#[derive(Debug, Clone)]
struct SymbolInterner {
    bytes: Vec<u8>,
    ends: Vec<u32>,
    /// Open-addressed hash table storing `sym_id` (`EMPTY_SLOT` = empty).
    table: Vec<u32>,
    mask: usize,
}

impl SymbolInterner {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(4096),
            ends: Vec::with_capacity(256),
            table: vec![EMPTY_SLOT; 512],
            mask: 511,
        }
    }

    #[inline]
    fn get_str(&self, sym: u32) -> &str {
        let idx = sym as usize;
        let start = if idx == 0 {
            0
        } else {
            self.ends[idx - 1] as usize
        };
        let end = self.ends[idx] as usize;
        // Safety: only valid UTF-8 `&str` slices are ever pushed into `self.bytes`.
        std::str::from_utf8(&self.bytes[start..end]).expect("interned symbol is valid UTF-8")
    }

    #[inline]
    fn lookup(&self, s: &str) -> Option<u32> {
        let target = s.as_bytes();
        let mut slot = (fx_hash_bytes(target) as usize) & self.mask;
        loop {
            let entry = self.table[slot];
            if entry == EMPTY_SLOT {
                return None;
            }
            if self.get_str(entry).as_bytes() == target {
                return Some(entry);
            }
            slot = (slot + 1) & self.mask;
        }
    }

    fn intern(&mut self, s: &str) -> u32 {
        let target = s.as_bytes();
        let mut slot = (fx_hash_bytes(target) as usize) & self.mask;
        loop {
            let entry = self.table[slot];
            if entry == EMPTY_SLOT {
                break;
            }
            if self.get_str(entry).as_bytes() == target {
                return entry;
            }
            slot = (slot + 1) & self.mask;
        }
        let id = self.ends.len() as u32;
        self.bytes.extend_from_slice(target);
        self.ends.push(self.bytes.len() as u32);
        self.table[slot] = id;
        if self.ends.len() * 10 >= self.table.len() * 7 {
            self.grow();
        }
        id
    }

    fn grow(&mut self) {
        let new_len = self.table.len() * 2;
        let new_mask = new_len - 1;
        let mut new_table = vec![EMPTY_SLOT; new_len];
        for id in 0..self.ends.len() as u32 {
            let h = fx_hash_bytes(self.get_str(id).as_bytes()) as usize;
            let mut slot = h & new_mask;
            while new_table[slot] != EMPTY_SLOT {
                slot = (slot + 1) & new_mask;
            }
            new_table[slot] = id;
        }
        self.table = new_table;
        self.mask = new_mask;
    }
}

/// Compact open-addressed `(u32, u32) -> u32` map (`12 B/bucket`, zero SipHash).
#[derive(Debug, Clone)]
struct PairMap {
    /// `(key_a, key_b, val)` where `val == EMPTY_SLOT` marks an empty bucket.
    buckets: Vec<(u32, u32, u32)>,
    mask: usize,
    len: usize,
}

impl PairMap {
    fn with_capacity_pow2(cap: usize) -> Self {
        let cap = cap.next_power_of_two().max(64);
        Self {
            buckets: vec![(0, 0, EMPTY_SLOT); cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    fn get(&self, a: u32, b: u32) -> Option<u32> {
        let mut slot = fx_hash_pair(a, b) & self.mask;
        loop {
            let (ka, kb, v) = self.buckets[slot];
            if v == EMPTY_SLOT {
                return None;
            }
            if ka == a && kb == b {
                return Some(v);
            }
            slot = (slot + 1) & self.mask;
        }
    }

    #[inline]
    fn insert(&mut self, a: u32, b: u32, val: u32) {
        debug_assert_ne!(val, EMPTY_SLOT);
        if (self.len + 1) * 10 >= self.buckets.len() * 7 {
            self.grow();
        }
        let mut slot = fx_hash_pair(a, b) & self.mask;
        loop {
            let (ka, kb, v) = self.buckets[slot];
            if v == EMPTY_SLOT {
                self.buckets[slot] = (a, b, val);
                self.len += 1;
                return;
            }
            if ka == a && kb == b {
                self.buckets[slot].2 = val;
                return;
            }
            slot = (slot + 1) & self.mask;
        }
    }

    fn grow(&mut self) {
        let new_len = self.buckets.len() * 2;
        let new_mask = new_len - 1;
        let mut new_buckets = vec![(0, 0, EMPTY_SLOT); new_len];
        for &(ka, kb, v) in &self.buckets {
            if v != EMPTY_SLOT {
                let mut slot = fx_hash_pair(ka, kb) & new_mask;
                while new_buckets[slot].2 != EMPTY_SLOT {
                    slot = (slot + 1) & new_mask;
                }
                new_buckets[slot] = (ka, kb, v);
            }
        }
        self.buckets = new_buckets;
        self.mask = new_mask;
    }
}

/// One component node in the instantiated component hierarchy.
#[derive(Debug, Clone, Copy)]
struct CompNode {
    parent: u32,
    seg_sym: u32,
}

/// One contiguous run of `SlotId`s for `(comp_id, leaf_sym)`.
#[derive(Debug, Clone, Copy)]
struct SlotRun {
    comp_id: u32,
    leaf_sym: u32,
    /// `SCALAR_IDX` for scalar signals, or first element index for array runs.
    start_idx: u32,
    /// Number of contiguous slots (`1` for scalar, `>= 1` for array run).
    len: u32,
    /// First `SlotId.0` in this run (strictly ascending across `runs`).
    base_slot: u32,
    /// Intrusive linked list of additional runs for the same `(comp_id, leaf_sym)`.
    next_run: u32,
}

/// Split `"foo_107"` → `("foo", Some(107))` iff the suffix after the last `'_'`
/// is a canonical base-10 `u32` (`"0"` or `[1-9][0-9]*`, `< SCALAR_IDX`).
/// Otherwise returns `(name, None)`.
#[inline]
pub fn split_leaf_index(name: &str) -> (&str, Option<u32>) {
    let Some(pos) = name.rfind('_') else {
        return (name, None);
    };
    let base = &name[..pos];
    let suffix = &name[pos + 1..];
    if base.is_empty() || suffix.is_empty() {
        return (name, None);
    }
    let bytes = suffix.as_bytes();
    if bytes.len() > 1 && bytes[0] == b'0' {
        return (name, None);
    }
    if !bytes.iter().all(|b| b.is_ascii_digit()) {
        return (name, None);
    }
    match suffix.parse::<u32>() {
        Ok(idx) if idx < SCALAR_IDX => (base, Some(idx)),
        _ => (name, None),
    }
}

/// Run-coalesced hierarchical catalog mapping `(CompId, LeafSymId, ElemIdx)` ↔
/// dense `SlotId(u32)`.
#[derive(Debug, Clone)]
pub struct SlotCatalog {
    syms: SymbolInterner,
    comps: Vec<CompNode>,
    /// `(parent_comp, seg_sym) -> child_comp_id`
    child_map: PairMap,
    /// Sorted monotonically by `base_slot`.
    runs: Vec<SlotRun>,
    /// `(comp_id, leaf_sym) -> head run index in `runs``
    run_index: PairMap,
    next_slot: u32,
}

impl Default for SlotCatalog {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of querying `(comp_id, leaf_sym)` runs in [`SlotCatalog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunLookup {
    /// No slots exist for `(comp_id, leaf_sym)`.
    Missing,
    /// Exactly one contiguous run exists (`>99.9%` of arrays and scalars).
    Single {
        base_slot: u32,
        start_idx: u32,
        len: u32,
    },
    /// Multiple disjoint runs exist; fall back to [`SlotCatalog::lookup_by_parts`].
    Multi,
}

impl SlotCatalog {
    pub fn new() -> Self {
        Self {
            syms: SymbolInterner::new(),
            comps: Vec::with_capacity(256),
            child_map: PairMap::with_capacity_pow2(256),
            runs: Vec::with_capacity(256),
            run_index: PairMap::with_capacity_pow2(512),
            next_slot: 0,
        }
    }

    #[inline]
    pub fn num_slots(&self) -> usize {
        self.next_slot as usize
    }

    #[inline]
    pub fn num_components(&self) -> usize {
        self.comps.len()
    }

    #[inline]
    pub fn num_runs(&self) -> usize {
        self.runs.len()
    }

    /// Intern a symbol string and return its `SymId`.
    #[inline]
    pub fn intern_sym(&mut self, s: &str) -> u32 {
        self.syms.intern(s)
    }

    /// Look up an already-interned symbol string without mutating the catalog.
    #[inline]
    pub fn find_sym(&self, s: &str) -> Option<u32> {
        self.syms.lookup(s)
    }

    /// Get or create a direct child component node under `parent` for `seg`
    /// (which may itself contain `.` segments, walked left-to-right).
    pub fn get_or_create_child(&mut self, mut parent: u32, seg: &str) -> u32 {
        debug_assert!(
            parent == ROOT_COMP || (parent as usize) < self.comps.len(),
            "invalid parent component id {parent} (pass ROOT_COMP for root)"
        );
        for part in seg.split('.') {
            if part.is_empty() {
                continue;
            }
            let sym = self.syms.intern(part);
            if let Some(existing) = self.child_map.get(parent, sym) {
                parent = existing;
            } else {
                let id = self.comps.len() as u32;
                self.comps.push(CompNode {
                    parent,
                    seg_sym: sym,
                });
                self.child_map.insert(parent, sym, id);
                parent = id;
            }
        }
        parent
    }

    /// Look up a direct child component node by pre-interned segment symbol.
    #[inline]
    pub fn find_child_sym(&self, parent: u32, seg_sym: u32) -> Option<u32> {
        self.child_map.get(parent, seg_sym)
    }

    /// Look up a child component path (possibly containing `.`).
    pub fn find_child_path(&self, mut parent: u32, path: &str) -> Option<u32> {
        for part in path.split('.') {
            if part.is_empty() {
                continue;
            }
            let sym = self.syms.lookup(part)?;
            parent = self.child_map.get(parent, sym)?;
        }
        Some(parent)
    }

    /// Resolve a potentially dot-qualified local signal name into
    /// `(comp_id, leaf_sym, elem_idx_or_scalar)`, creating missing component
    /// nodes and interned symbols.
    #[inline]
    fn resolve_or_create(&mut self, comp_id: u32, raw_name: &str) -> (u32, u32, u32) {
        let (target_comp, leaf_raw) = match raw_name.rfind('.') {
            Some(dot) => (
                self.get_or_create_child(comp_id, &raw_name[..dot]),
                &raw_name[dot + 1..],
            ),
            None => (comp_id, raw_name),
        };
        let (base, idx) = split_leaf_index(leaf_raw);
        let sym = self.syms.intern(base);
        (target_comp, sym, idx.unwrap_or(SCALAR_IDX))
    }

    /// Allocate or return the existing `SlotId` for a scalar or `_idx`-suffixed
    /// local signal inside `comp_id`.
    pub fn alloc_local(&mut self, comp_id: u32, raw_name: &str) -> SlotId {
        let (c, leaf_sym, elem_idx) = self.resolve_or_create(comp_id, raw_name);
        self.alloc_by_parts(c, leaf_sym, elem_idx)
    }

    /// Allocate or return the existing `SlotId` for array element `array_name[idx]`.
    pub fn alloc_elem(&mut self, comp_id: u32, array_name: &str, idx: u32) -> SlotId {
        debug_assert!(idx < SCALAR_IDX);
        let (target_comp, leaf_raw) = match array_name.rfind('.') {
            Some(dot) => (
                self.get_or_create_child(comp_id, &array_name[..dot]),
                &array_name[dot + 1..],
            ),
            None => (comp_id, array_name),
        };
        let sym = self.syms.intern(leaf_raw);
        self.alloc_by_parts(target_comp, sym, idx)
    }

    /// Allocate a contiguous array range `array_name[0..size]`.
    ///
    /// Returns `Some(base_slot)` when all `size` slots were freshly allocated
    /// as a single contiguous run (the 99.99% fast path); if any slot already
    /// existed, fills `out_fallback` per-element and returns `None`.
    pub fn alloc_array_range(
        &mut self,
        comp_id: u32,
        array_name: &str,
        size: u32,
        out_fallback: &mut Vec<SlotId>,
    ) -> Option<u32> {
        if size == 0 {
            return Some(self.next_slot);
        }
        let (target_comp, leaf_raw) = match array_name.rfind('.') {
            Some(dot) => (
                self.get_or_create_child(comp_id, &array_name[..dot]),
                &array_name[dot + 1..],
            ),
            None => (comp_id, array_name),
        };
        let leaf_sym = self.syms.intern(leaf_raw);
        if self.run_index.get(target_comp, leaf_sym).is_none() {
            let base = self.next_slot;
            self.next_slot = self
                .next_slot
                .checked_add(size)
                .expect("SlotCatalog exceeded u32::MAX slots");
            let run_idx = self.runs.len() as u32;
            self.runs.push(SlotRun {
                comp_id: target_comp,
                leaf_sym,
                start_idx: 0,
                len: size,
                base_slot: base,
                next_run: EMPTY_SLOT,
            });
            self.run_index.insert(target_comp, leaf_sym, run_idx);
            return Some(base);
        }
        out_fallback.clear();
        out_fallback.reserve(size as usize);
        for i in 0..size {
            out_fallback.push(self.alloc_by_parts(target_comp, leaf_sym, i));
        }
        None
    }

    #[inline]
    fn alloc_by_parts(&mut self, comp_id: u32, leaf_sym: u32, elem_idx: u32) -> SlotId {
        let head = self.run_index.get(comp_id, leaf_sym);
        if let Some(h) = head {
            // Walk existing runs for deduplication.
            let mut cur = h;
            while cur != EMPTY_SLOT {
                let run = self.runs[cur as usize];
                if elem_idx == SCALAR_IDX {
                    if run.start_idx == SCALAR_IDX {
                        return SlotId(run.base_slot);
                    }
                } else if run.start_idx != SCALAR_IDX
                    && elem_idx >= run.start_idx
                    && elem_idx - run.start_idx < run.len
                {
                    return SlotId(run.base_slot + (elem_idx - run.start_idx));
                }
                cur = run.next_run;
            }
            // Coalesce with the head run if it is the trailing run in `runs`
            // and `elem_idx` extends it by +1.
            let h_usize = h as usize;
            if h_usize + 1 == self.runs.len() && elem_idx != SCALAR_IDX {
                let run = &mut self.runs[h_usize];
                if run.start_idx != SCALAR_IDX
                    && run.start_idx + run.len == elem_idx
                    && run.base_slot + run.len == self.next_slot
                {
                    let slot = SlotId(self.next_slot);
                    run.len += 1;
                    self.next_slot += 1;
                    return slot;
                }
            }
        }
        let base = self.next_slot;
        self.next_slot = self
            .next_slot
            .checked_add(1)
            .expect("SlotCatalog exceeded u32::MAX slots");
        let run_idx = self.runs.len() as u32;
        self.runs.push(SlotRun {
            comp_id,
            leaf_sym,
            start_idx: elem_idx,
            len: 1,
            base_slot: base,
            next_run: head.unwrap_or(EMPTY_SLOT),
        });
        self.run_index.insert(comp_id, leaf_sym, run_idx);
        SlotId(base)
    }

    /// Look up the run descriptor for `(comp_id, leaf_sym)`, distinguishing
    /// missing entries from single-run fast paths and multi-run fallbacks.
    #[inline]
    pub fn lookup_run(&self, comp_id: u32, leaf_sym: u32) -> RunLookup {
        let Some(h) = self.run_index.get(comp_id, leaf_sym) else {
            return RunLookup::Missing;
        };
        let run = self.runs[h as usize];
        if run.next_run == EMPTY_SLOT {
            RunLookup::Single {
                base_slot: run.base_slot,
                start_idx: run.start_idx,
                len: run.len,
            }
        } else {
            RunLookup::Multi
        }
    }

    /// Look up a single-run fast descriptor `(base_slot, start_idx, len)` for
    /// `(comp_id, leaf_sym)` when there is exactly one run (covers >99.9% of
    /// arrays and scalars).
    #[inline]
    pub fn lookup_single_run(&self, comp_id: u32, leaf_sym: u32) -> Option<(u32, u32, u32)> {
        match self.lookup_run(comp_id, leaf_sym) {
            RunLookup::Single {
                base_slot,
                start_idx,
                len,
            } => Some((base_slot, start_idx, len)),
            RunLookup::Missing | RunLookup::Multi => None,
        }
    }

    /// Look up an exact `(comp_id, leaf_sym, elem_idx)` slot.
    #[inline]
    pub fn lookup_by_parts(&self, comp_id: u32, leaf_sym: u32, elem_idx: u32) -> Option<SlotId> {
        let mut cur = self.run_index.get(comp_id, leaf_sym)?;
        while cur != EMPTY_SLOT {
            let run = self.runs[cur as usize];
            if elem_idx == SCALAR_IDX {
                if run.start_idx == SCALAR_IDX {
                    return Some(SlotId(run.base_slot));
                }
            } else if run.start_idx != SCALAR_IDX
                && elem_idx >= run.start_idx
                && elem_idx - run.start_idx < run.len
            {
                return Some(SlotId(run.base_slot + (elem_idx - run.start_idx)));
            }
            cur = run.next_run;
        }
        None
    }

    /// Look up a potentially dot-qualified local name inside `comp_id`.
    #[inline]
    pub fn lookup_local(&self, comp_id: u32, raw_name: &str) -> Option<SlotId> {
        let (target_comp, leaf_raw) = match raw_name.rfind('.') {
            Some(dot) => (
                self.find_child_path(comp_id, &raw_name[..dot])?,
                &raw_name[dot + 1..],
            ),
            None => (comp_id, raw_name),
        };
        let (base, idx) = split_leaf_index(leaf_raw);
        let sym = self.syms.lookup(base)?;
        self.lookup_by_parts(target_comp, sym, idx.unwrap_or(SCALAR_IDX))
    }

    /// Reconstruct the exact mangled Circom signal name for `slot` on demand
    /// (used only for rare taint warnings, error diagnostics, or materializing
    /// fallback streams).
    pub fn format_name(&self, slot: SlotId) -> String {
        let s = slot.0;
        let idx = self
            .runs
            .partition_point(|r| r.base_slot <= s)
            .checked_sub(1)
            .expect("invalid SlotId in SlotCatalog::format_name");
        let run = self.runs[idx];
        debug_assert!(s < run.base_slot + run.len);

        // Collect component segments from leaf up to ROOT_COMP.
        let mut segs: Vec<u32> = Vec::new();
        let mut cur = run.comp_id;
        while cur != ROOT_COMP {
            let node = self.comps[cur as usize];
            segs.push(node.seg_sym);
            cur = node.parent;
        }

        let mut out = String::new();
        for &sym in segs.iter().rev() {
            out.push_str(self.syms.get_str(sym));
            out.push('.');
        }
        out.push_str(self.syms.get_str(run.leaf_sym));
        if run.start_idx != SCALAR_IDX {
            let elem_idx = run.start_idx + (s - run.base_slot);
            out.push('_');
            out.push_str(&elem_idx.to_string());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_catalog_coalesces_dedups_and_formats_exact() {
        let mut cat = SlotCatalog::new();
        let c1 = cat.get_or_create_child(ROOT_COMP, "pubkey_mult");
        let c2 = cat.get_or_create_child(c1, "doublers_201");

        // Contiguous WitnessArrayDecl range
        let mut fb = Vec::new();
        let base = cat.alloc_array_range(c2, "out", 4, &mut fb).unwrap();
        assert_eq!(base, 0);
        assert_eq!(cat.num_runs(), 1);
        assert_eq!(cat.num_slots(), 4);

        // Duplicate allocation (sinv_0..3 pattern) returns existing slots!
        for i in 0..4 {
            assert_eq!(cat.alloc_elem(c2, "out", i), SlotId(base + i));
            assert_eq!(cat.alloc_local(c2, &format!("out_{i}")), SlotId(base + i));
        }
        assert_eq!(cat.num_slots(), 4);

        // Sequential WitnessHintIndexed coalesces into 1 run!
        for i in 0..8 {
            assert_eq!(cat.alloc_elem(c2, "bits", i), SlotId(4 + i));
        }
        assert_eq!(cat.num_runs(), 2);

        // Scalar + dot-qualified lookup
        let s = cat.alloc_local(c2, "flag");
        assert_eq!(s, SlotId(12));
        assert_eq!(
            cat.lookup_local(ROOT_COMP, "pubkey_mult.doublers_201.flag"),
            Some(s)
        );
        assert_eq!(
            cat.lookup_local(ROOT_COMP, "pubkey_mult.doublers_201.out_3"),
            Some(SlotId(3))
        );

        assert_eq!(cat.format_name(SlotId(0)), "pubkey_mult.doublers_201.out_0");
        assert_eq!(cat.format_name(SlotId(3)), "pubkey_mult.doublers_201.out_3");
        assert_eq!(
            cat.format_name(SlotId(11)),
            "pubkey_mult.doublers_201.bits_7"
        );
        assert_eq!(cat.format_name(SlotId(12)), "pubkey_mult.doublers_201.flag");
    }
}
