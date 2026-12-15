//! Slot-addressed value store for the witness-hints replay.
//!
//! The replay resolves a qualified signal name to a `u32` slot once
//! and then reads/writes a dense `Vec` — the signal name is hashed
//! only at resolution (and at most once more when the final map is
//! materialized), instead of on every access.
//!
//! Memory layout (crucial on multi-million-signal circuits such as
//! `ECDSAVerify(64,4)`):
//! - `names: Vec<u8>` stores every interned signal name contiguously in a
//!   single UTF-8 byte arena (zero per-name heap allocations or allocator bin
//!   padding).
//! - `name_ends: Vec<u32>` records the end byte offset of each slot's name
//!   (`4 B/slot`); slot `s` spans `[start..end]` where `start = name_ends[s-1]`
//!   (or `0` for `s == 0`).
//! - `table: Vec<u32>` is an open-addressed power-of-two linear-probing hash
//!   table storing `slot + 1` (`0` = empty) at `<= 0.65` load (`~6-8 B/slot`
//!   vs `~93 B/slot` for `FxHashMap<String, u32>`).
//! - `values: Vec<FieldElement<F>>` (`32 B/slot`) paired with a 1-bit
//!   `present: Vec<u64>` bitset (`0.125 B/slot`) replaces
//!   `Vec<Option<FieldElement<F>>>` (`40 B/slot`).

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};

use memory::{FieldBackend, FieldElement};
use rustc_hash::{FxBuildHasher, FxHashMap};

/// Slot-addressed witness environment produced by the off-circuit hint walk.
///
/// Consumers that only need name lookups (such as `R1CSCompiler::fill_witness_with`)
/// can query [`Self::lookup`] directly without paying to re-hash millions of
/// intermediate names into a second `HashMap`.
pub struct SlotEnv<F: FieldBackend> {
    names: Vec<u8>,
    name_ends: Vec<u32>,
    /// Open-addressed hash table storing `slot + 1` (`0` = empty).
    table: Vec<u32>,
    values: Vec<FieldElement<F>>,
    present: Vec<u64>,
}

impl<F: FieldBackend> Default for SlotEnv<F> {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = FxBuildHasher.build_hasher();
    h.write(bytes);
    h.finish()
}

impl<F: FieldBackend> SlotEnv<F> {
    pub fn new() -> Self {
        Self {
            names: Vec::new(),
            name_ends: Vec::new(),
            table: Vec::new(),
            values: Vec::new(),
            present: Vec::new(),
        }
    }

    #[inline]
    fn name_bytes(&self, slot: usize) -> &[u8] {
        let start = if slot == 0 {
            0
        } else {
            self.name_ends[slot - 1] as usize
        };
        let end = self.name_ends[slot] as usize;
        &self.names[start..end]
    }

    #[inline]
    fn is_present(&self, slot: usize) -> bool {
        let word = slot >> 6;
        word < self.present.len() && (self.present[word] & (1u64 << (slot & 63))) != 0
    }

    #[inline]
    fn set_present(&mut self, slot: usize) {
        let word = slot >> 6;
        if word >= self.present.len() {
            self.present.resize(word + 1, 0);
        }
        self.present[word] |= 1u64 << (slot & 63);
    }

    fn grow_table(&mut self) {
        let new_cap = if self.table.is_empty() {
            64
        } else {
            self.table.len() * 2
        };
        let mask = new_cap - 1;
        let mut new_table = vec![0u32; new_cap];
        for slot in 0..self.name_ends.len() {
            let h = hash_bytes(self.name_bytes(slot));
            let mut idx = (h as usize) & mask;
            while new_table[idx] != 0 {
                idx = (idx + 1) & mask;
            }
            new_table[idx] = (slot as u32) + 1;
        }
        self.table = new_table;
    }

    /// Slot for `name`, interned on first sight.
    pub fn slot(&mut self, name: &str) -> u32 {
        let key = name.as_bytes();
        // Maintain load factor <= ~0.625 (5/8) for short probe sequences.
        if self.table.is_empty() || (self.name_ends.len() + 1) * 8 > self.table.len() * 5 {
            self.grow_table();
        }
        let mask = self.table.len() - 1;
        let mut idx = (hash_bytes(key) as usize) & mask;
        loop {
            let entry = self.table[idx];
            if entry == 0 {
                let slot = self.values.len() as u32;
                self.names.extend_from_slice(key);
                let end = u32::try_from(self.names.len())
                    .expect("SlotEnv signal-name arena exceeded 4 GiB");
                self.name_ends.push(end);
                self.values.push(FieldElement::<F>::zero());
                self.table[idx] = slot + 1;
                return slot;
            }
            let slot = (entry - 1) as usize;
            if self.name_bytes(slot) == key {
                return slot as u32;
            }
            idx = (idx + 1) & mask;
        }
    }

    /// Read-only lookup: the value under `name`, without interning.
    /// Mirrors a plain `HashMap::get` on the reference env — a miss
    /// leaves no trace.
    pub fn lookup(&self, name: &str) -> Option<FieldElement<F>> {
        if self.table.is_empty() {
            return None;
        }
        let key = name.as_bytes();
        let mask = self.table.len() - 1;
        let mut idx = (hash_bytes(key) as usize) & mask;
        loop {
            let entry = self.table[idx];
            if entry == 0 {
                return None;
            }
            let slot = (entry - 1) as usize;
            if self.name_bytes(slot) == key {
                return self.is_present(slot).then(|| self.values[slot]);
            }
            idx = (idx + 1) & mask;
        }
    }

    #[inline]
    pub fn get(&self, slot: u32) -> Option<FieldElement<F>> {
        let s = slot as usize;
        self.is_present(s).then(|| self.values[s])
    }

    #[inline]
    pub fn set(&mut self, slot: u32, val: FieldElement<F>) {
        let s = slot as usize;
        self.values[s] = val;
        self.set_present(s);
    }

    /// Write `val` under `name`, interning if needed.
    pub fn write(&mut self, name: &str, val: FieldElement<F>) {
        let s = self.slot(name);
        self.set(s, val);
    }

    /// Iterate over all populated `(name, value)` pairs without allocating.
    pub fn iter(&self) -> impl Iterator<Item = (&str, FieldElement<F>)> {
        self.name_ends
            .iter()
            .enumerate()
            .filter_map(move |(slot, &end_u32)| {
                if !self.is_present(slot) {
                    return None;
                }
                let start = if slot == 0 {
                    0
                } else {
                    self.name_ends[slot - 1] as usize
                };
                let end = end_u32 as usize;
                let name = std::str::from_utf8(&self.names[start..end])
                    .expect("SlotEnv names are valid UTF-8");
                Some((name, self.values[slot]))
            })
    }

    /// Flatten into the walk's public result shape. Interned names
    /// that never received a value (reads of absent signals, loops
    /// that ran zero iterations) are dropped — the reference env never
    /// contained them either.
    pub fn materialize(self) -> HashMap<String, FieldElement<F>> {
        let mut out = HashMap::with_capacity(self.values.len());
        let mut start = 0usize;
        for (slot, &end_u32) in self.name_ends.iter().enumerate() {
            let end = end_u32 as usize;
            if self.is_present(slot) {
                let name = std::str::from_utf8(&self.names[start..end])
                    .expect("SlotEnv names are valid UTF-8")
                    .to_string();
                out.insert(name, self.values[slot]);
            }
            start = end;
        }
        out
    }

    /// Fast `FxHashMap` counterpart of [`Self::materialize`] for internal
    /// callers (`cli` R1CS witness fill) that do not need SipHash DoS
    /// protection on multi-million-entry compiler-generated signal maps.
    pub fn materialize_fx(self) -> FxHashMap<String, FieldElement<F>> {
        let mut out = FxHashMap::with_capacity_and_hasher(self.values.len(), Default::default());
        let mut start = 0usize;
        for (slot, &end_u32) in self.name_ends.iter().enumerate() {
            let end = end_u32 as usize;
            if self.is_present(slot) {
                let name = std::str::from_utf8(&self.names[start..end])
                    .expect("SlotEnv names are valid UTF-8")
                    .to_string();
                out.insert(name, self.values[slot]);
            }
            start = end;
        }
        out
    }
}
