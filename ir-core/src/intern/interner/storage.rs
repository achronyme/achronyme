//! Compact, chunked-drain backing storage for [`NodeInterner`].
//!
//! Replaces monolithic doubling buffers (`Vec<Emission>`, `IndexMap`, `Vec<SideEffect>`)
//! with three cache-friendly structures that release their memory incrementally as
//! `IntoEmissionEvents` streams into `R1CSCompiler::compile_instructions`:
//!
//! 1. [`CompactTimeline`]: 1-bit-per-event bitmap (`0` = Pure, `1` = Effect) plus a
//!    `u32` block prefix per 64 events (`~1.95 MiB` for 10.5M events vs `161 MiB` for
//!    `Vec<Emission>`), supporting `O(1)` random access via `popcnt` and `O(1)`
//!    streaming iteration.
//! 2. [`ChunkedEffects`]: fixed-size 262,144-slot chunks (`Vec<Vec<SideEffect>>`),
//!    eliminating global realloc doubling and freeing each chunk's backing buffer
//!    (plus its `String` and `WitnessCallBody` payloads) the instant it is consumed.
//! 3. [`ChunkedNodeMap`]: `hashbrown::HashTable<u32>` (`4 B/slot` vs `8 B` in
//!    `IndexMap`, dropped up front when consuming) over 262,144-slot chunks of
//!    `(NodeKey<F>, NodeMeta)` (`48 B/node`, dropping `Bucket.hash`'s `8 B` overhead
//!    and freeing each 12 MiB chunk as `compile_instructions` advances).

use std::hash::BuildHasher;

use hashbrown::hash_table::Entry as HashTableEntry;
use hashbrown::HashTable;
use memory::field::FieldBackend;
use rustc_hash::FxBuildHasher;

use super::{Emission, NodeMeta};
use crate::intern::effect::SideEffect;
use crate::intern::key::NodeKey;
use crate::intern::NodeId;

const CHUNK_SHIFT: usize = 18; // 262,144 elements per chunk
const CHUNK_LEN: usize = 1usize << CHUNK_SHIFT;
const CHUNK_MASK: usize = CHUNK_LEN - 1;

// ============================================================================
// CompactTimeline (1 bit/event + 1 u32 prefix per 64 events)
// ============================================================================

#[derive(Debug, Clone, Default)]
pub(crate) struct CompactTimeline {
    /// Bit `i`: `0` = `Emission::Pure`, `1` = `Emission::Effect`.
    bits: Vec<u64>,
    /// Number of `Pure` events strictly before word `w` (`w * 64`).
    pure_prefix: Vec<u32>,
    len: usize,
    pure_total: u32,
}

impl CompactTimeline {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn push_pure(&mut self) {
        let bit = self.len & 63;
        if bit == 0 {
            self.bits.push(0);
            self.pure_prefix.push(self.pure_total);
        }
        self.len += 1;
        self.pure_total += 1;
    }

    #[inline]
    pub(crate) fn push_effect(&mut self) {
        let bit = self.len & 63;
        if bit == 0 {
            self.bits.push(0);
            self.pure_prefix.push(self.pure_total);
        }
        let word = self.len >> 6;
        self.bits[word] |= 1u64 << bit;
        self.len += 1;
    }

    #[inline]
    pub(crate) fn get(&self, idx: usize) -> Option<Emission> {
        if idx >= self.len {
            return None;
        }
        let word_idx = idx >> 6;
        let bit = idx & 63;
        let word = self.bits[word_idx];
        let low_mask = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
        let eff_before_in_word = (word & low_mask).count_ones() as usize;
        let pure_before = (self.pure_prefix[word_idx] as usize) + (bit - eff_before_in_word);
        if ((word >> bit) & 1) == 0 {
            Some(Emission::Pure(pure_before))
        } else {
            Some(Emission::Effect(idx - pure_before))
        }
    }

    pub(crate) fn iter(&self) -> CompactTimelineIter<'_> {
        CompactTimelineIter {
            bits: &self.bits,
            idx: 0,
            len: self.len,
            pure_cursor: 0,
            eff_cursor: 0,
        }
    }

    /// Consuming iterator yielding `true` for `Effect` and `false` for `Pure`.
    /// Drops `pure_prefix` immediately.
    pub(crate) fn into_bit_iter(self) -> CompactTimelineBitIter {
        CompactTimelineBitIter {
            bits: self.bits,
            idx: 0,
            len: self.len,
        }
    }
}

pub(crate) struct CompactTimelineIter<'a> {
    bits: &'a [u64],
    idx: usize,
    len: usize,
    pure_cursor: usize,
    eff_cursor: usize,
}

impl Iterator for CompactTimelineIter<'_> {
    type Item = Emission;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.len {
            return None;
        }
        let word = self.bits[self.idx >> 6];
        let is_eff = ((word >> (self.idx & 63)) & 1) != 0;
        self.idx += 1;
        if is_eff {
            let e = self.eff_cursor;
            self.eff_cursor += 1;
            Some(Emission::Effect(e))
        } else {
            let p = self.pure_cursor;
            self.pure_cursor += 1;
            Some(Emission::Pure(p))
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.len - self.idx;
        (rem, Some(rem))
    }
}

pub(crate) struct CompactTimelineBitIter {
    bits: Vec<u64>,
    idx: usize,
    len: usize,
}

impl Iterator for CompactTimelineBitIter {
    type Item = bool;

    #[inline]
    fn next(&mut self) -> Option<bool> {
        if self.idx >= self.len {
            return None;
        }
        let word = self.bits[self.idx >> 6];
        let is_eff = ((word >> (self.idx & 63)) & 1) != 0;
        self.idx += 1;
        Some(is_eff)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.len - self.idx;
        (rem, Some(rem))
    }
}

// ============================================================================
// ChunkedEffects (frees each 262K chunk immediately when drained)
// ============================================================================

#[derive(Debug, Clone, Default)]
pub(crate) struct ChunkedEffects {
    chunks: Vec<Vec<SideEffect>>,
    len: usize,
}

impl ChunkedEffects {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn push(&mut self, effect: SideEffect) {
        let chunk_idx = self.len >> CHUNK_SHIFT;
        if chunk_idx == self.chunks.len() {
            // Start small on the first chunk so tiny circuits don't reserve 262K slots.
            let initial_cap = if chunk_idx == 0 { 0 } else { CHUNK_LEN };
            self.chunks.push(Vec::with_capacity(initial_cap));
        }
        self.chunks[chunk_idx].push(effect);
        self.len += 1;
    }

    #[inline]
    pub(crate) fn get(&self, idx: usize) -> Option<&SideEffect> {
        self.chunks
            .get(idx >> CHUNK_SHIFT)
            .and_then(|c| c.get(idx & CHUNK_MASK))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &SideEffect> {
        self.chunks.iter().flat_map(|c| c.iter())
    }

    pub(crate) fn into_chunked_iter(self) -> ChunkedDrain<SideEffect> {
        ChunkedDrain::new(self.chunks, self.len)
    }
}

// ============================================================================
// ChunkedNodeMap<F> (HashTable<u32> + 262K-slot chunks, drops table up front)
// ============================================================================

#[inline]
fn hash_key<F: FieldBackend>(key: &NodeKey<F>) -> u64 {
    FxBuildHasher.hash_one(key)
}

#[derive(Debug, Clone)]
pub(crate) struct ChunkedNodeMap<F: FieldBackend> {
    chunks: Vec<Vec<(NodeKey<F>, NodeMeta)>>,
    table: HashTable<u32>,
    len: usize,
}

impl<F: FieldBackend> Default for ChunkedNodeMap<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: FieldBackend> ChunkedNodeMap<F> {
    pub(crate) fn new() -> Self {
        Self {
            chunks: Vec::new(),
            table: HashTable::new(),
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn get_index(&self, idx: usize) -> Option<(&NodeKey<F>, &NodeMeta)> {
        self.chunks
            .get(idx >> CHUNK_SHIFT)
            .and_then(|c| c.get(idx & CHUNK_MASK))
            .map(|(k, m)| (k, m))
    }

    #[inline]
    fn get_index_unchecked(&self, idx: usize) -> &(NodeKey<F>, NodeMeta) {
        &self.chunks[idx >> CHUNK_SHIFT][idx & CHUNK_MASK]
    }

    #[inline]
    pub(crate) fn get_full(&self, key: &NodeKey<F>) -> Option<(usize, &NodeKey<F>, &NodeMeta)> {
        let h = hash_key(key);
        let &idx_u32 = self
            .table
            .find(h, |&i| self.get_index_unchecked(i as usize).0 == *key)?;
        let idx = idx_u32 as usize;
        let (k, m) = self.get_index_unchecked(idx);
        Some((idx, k, m))
    }

    /// Single-probe lookup-or-insert for the eager interner fast path.
    /// Returns `(insertion_idx, id, was_inserted)`.
    #[inline]
    pub(crate) fn intern_or_get(&mut self, key: NodeKey<F>, next_id: u64) -> (usize, NodeId, bool) {
        let h = hash_key(&key);
        let chunks = &self.chunks;
        match self.table.entry(
            h,
            |&i| chunks[(i as usize) >> CHUNK_SHIFT][(i as usize) & CHUNK_MASK].0 == key,
            |&i| hash_key(&chunks[(i as usize) >> CHUNK_SHIFT][(i as usize) & CHUNK_MASK].0),
        ) {
            HashTableEntry::Occupied(occ) => {
                let idx = *occ.get() as usize;
                let id = self.chunks[idx >> CHUNK_SHIFT][idx & CHUNK_MASK].1.id;
                (idx, id, false)
            }
            HashTableEntry::Vacant(vac) => {
                let idx = self.len;
                let idx_u32 = u32::try_from(idx).expect("NodeInterner exceeded 2^32 pure nodes");
                let id = NodeId::from_zero_based(next_id as usize);
                vac.insert(idx_u32);
                let chunk_idx = idx >> CHUNK_SHIFT;
                if chunk_idx == self.chunks.len() {
                    let initial_cap = if chunk_idx == 0 { 0 } else { CHUNK_LEN };
                    self.chunks.push(Vec::with_capacity(initial_cap));
                }
                self.chunks[chunk_idx].push((key, NodeMeta { id }));
                self.len += 1;
                (idx, id, true)
            }
        }
    }

    /// Insert or replace `meta` for `key` (streaming path).
    pub(crate) fn insert(&mut self, key: NodeKey<F>, meta: NodeMeta) {
        let h = hash_key(&key);
        let chunks = &self.chunks;
        match self.table.entry(
            h,
            |&i| chunks[(i as usize) >> CHUNK_SHIFT][(i as usize) & CHUNK_MASK].0 == key,
            |&i| hash_key(&chunks[(i as usize) >> CHUNK_SHIFT][(i as usize) & CHUNK_MASK].0),
        ) {
            HashTableEntry::Occupied(occ) => {
                let idx = *occ.get() as usize;
                self.chunks[idx >> CHUNK_SHIFT][idx & CHUNK_MASK].1 = meta;
            }
            HashTableEntry::Vacant(vac) => {
                let idx = self.len;
                let idx_u32 = u32::try_from(idx).expect("NodeInterner exceeded 2^32 pure nodes");
                vac.insert(idx_u32);
                let chunk_idx = idx >> CHUNK_SHIFT;
                if chunk_idx == self.chunks.len() {
                    let initial_cap = if chunk_idx == 0 { 0 } else { CHUNK_LEN };
                    self.chunks.push(Vec::with_capacity(initial_cap));
                }
                self.chunks[chunk_idx].push((key, meta));
                self.len += 1;
            }
        }
    }

    /// O(1) swap-remove by key (streaming FIFO eviction).
    pub(crate) fn swap_remove(&mut self, key: &NodeKey<F>) -> Option<NodeMeta> {
        let h = hash_key(key);
        let chunks = &self.chunks;
        let occ = self
            .table
            .find_entry(h, |&i| {
                chunks[(i as usize) >> CHUNK_SHIFT][(i as usize) & CHUNK_MASK].0 == *key
            })
            .ok()?;
        let (removed_idx_u32, _) = occ.remove();
        let removed_idx = removed_idx_u32 as usize;
        let last_idx = self.len - 1;
        let last_chunk_idx = last_idx >> CHUNK_SHIFT;
        let last_entry = self.chunks[last_chunk_idx]
            .pop()
            .expect("non-empty chunk on swap_remove");
        if self.chunks[last_chunk_idx].is_empty() && last_chunk_idx + 1 == self.chunks.len() {
            self.chunks.pop();
        }
        self.len = last_idx;

        if removed_idx == last_idx {
            return Some(last_entry.1);
        }

        // Move `last_entry` into `removed_idx` and update its table slot.
        let moved_hash = hash_key(&last_entry.0);
        let slot_ref = self
            .table
            .find_mut(moved_hash, |&i| i as usize == last_idx)
            .expect("last entry must exist in HashTable");
        *slot_ref = removed_idx_u32;

        let dst = &mut self.chunks[removed_idx >> CHUNK_SHIFT][removed_idx & CHUNK_MASK];
        let old = std::mem::replace(dst, last_entry);
        Some(old.1)
    }

    /// Binary-search the key whose node id is `id`. Sound only while
    /// entries sit in ascending-id insertion order — i.e. on a map that
    /// has never seen `swap_remove` (the eager interner).
    pub(crate) fn key_by_ascending_id(&self, id: NodeId) -> Option<&NodeKey<F>> {
        let (mut lo, mut hi) = (0usize, self.len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (key, meta) = self.get_index_unchecked(mid);
            match meta.id.raw().cmp(&id.raw()) {
                std::cmp::Ordering::Equal => return Some(key),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&NodeKey<F>, &NodeMeta)> {
        self.chunks
            .iter()
            .flat_map(|c| c.iter().map(|(k, m)| (k, m)))
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &NodeMeta> {
        self.chunks.iter().flat_map(|c| c.iter().map(|(_, m)| m))
    }

    /// Consume the map: drops the `HashTable<u32>` IMMEDIATELY, then drains
    /// each 262K chunk in insertion order, freeing each chunk's backing buffer
    /// as soon as it is exhausted.
    pub(crate) fn into_chunked_iter(self) -> ChunkedDrain<(NodeKey<F>, NodeMeta)> {
        let Self { chunks, table, len } = self;
        drop(table);
        ChunkedDrain::new(chunks, len)
    }
}

// ============================================================================
// ChunkedDrain<T>: drops each consumed chunk immediately
// ============================================================================

pub(crate) struct ChunkedDrain<T> {
    chunks: std::vec::IntoIter<Vec<T>>,
    current: std::vec::IntoIter<T>,
    remaining: usize,
}

impl<T> ChunkedDrain<T> {
    fn new(chunks: Vec<Vec<T>>, len: usize) -> Self {
        Self {
            chunks: chunks.into_iter(),
            current: Vec::new().into_iter(),
            remaining: len,
        }
    }
}

impl<T> Iterator for ChunkedDrain<T> {
    type Item = T;

    #[inline]
    fn next(&mut self) -> Option<T> {
        loop {
            if let Some(item) = self.current.next() {
                self.remaining -= 1;
                return Some(item);
            }
            // Old `self.current` (its 12–15 MiB backing Vec!) drops right here
            // as we replace it with the next chunk.
            let next_chunk = self.chunks.next()?;
            self.current = next_chunk.into_iter();
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
