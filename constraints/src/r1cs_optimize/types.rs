//! Public result + substitution-map types shared by both optimizer
//! passes (O1 linear elimination and O2 DEDUCE).
//!
//! These are the only names re-exported from `r1cs_optimize` — the
//! rest of the submodules expose their helpers as `pub(super)` to
//! keep the surface area small. Consumers (the compiler's R1CS
//! backend, the witness generator) only ever see
//! `R1CSOptimizeResult` and `SubstitutionMap<F>`.

use std::collections::HashSet;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::r1cs::LinearCombination;

/// Statistics from linear constraint elimination.
#[derive(Debug, Clone)]
pub struct R1CSOptimizeResult {
    /// Number of constraints before optimization.
    pub constraints_before: usize,
    /// Number of constraints after optimization.
    pub constraints_after: usize,
    /// Number of variables substituted away.
    pub variables_eliminated: usize,
    /// Number of duplicate non-linear constraints removed.
    pub duplicates_removed: usize,
    /// Number of trivially-satisfied constraints removed (0*B=0, k1*k2=k3).
    pub trivial_removed: usize,
    /// Number of fixpoint rounds executed.
    pub rounds: usize,
    /// Per-round breakdown: (linear_eliminated, newly_linear_from_nonlinear).
    pub round_details: Vec<(usize, usize)>,
}

/// Maps a variable index to the LC that replaces it.
///
/// Keyed by `var.index()` (a small dense `usize`). Uses
/// `rustc_hash::FxHashMap` because:
///   - the keys are compiler-internal indices, not user-facing
///     strings, so HashDoS resistance from the default SipHash-13
///     is unneeded;
///   - `apply_substitution_in_place` probes this map per-term per-LC
///     per-round; for SMTVerifier(10) the SipHash leaf samples
///     summed to ~23 % of total pipeline wall time before this
///     change.
pub type SubstitutionMap<F> = FxHashMap<usize, LinearCombination<F>>;

/// Read-only membership query over protected wire indices.
///
/// Implemented for [`ProtectedSet`] (dense L3-resident bitset used by the hot
/// O1 drivers) as well as `HashSet<usize>` / `FxHashSet<usize>` so existing
/// tests and small cluster-local sets compose without conversions.
pub(super) trait WireSet: Sync {
    fn contains_wire(&self, idx: usize) -> bool;
}

impl WireSet for HashSet<usize> {
    #[inline]
    fn contains_wire(&self, idx: usize) -> bool {
        self.contains(&idx)
    }
}

impl WireSet for FxHashSet<usize> {
    #[inline]
    fn contains_wire(&self, idx: usize) -> bool {
        self.contains(&idx)
    }
}

/// Dense bitset + sparse overflow set for protected wire indices
/// (`0..=num_pub_inputs`, extra protected wires, and previously substituted
/// wires).
///
/// Replaces `std::collections::HashSet<usize>` in the O1 outer loop so
/// multi-million-wire circuits maintain a single ~650 KB L3-resident bitset
/// incrementally instead of cloning and SipHashing millions of keys each round.
#[derive(Clone, Default)]
pub(super) struct ProtectedSet {
    /// Every wire `idx <= prefix_end` is protected (`0..=num_pub_inputs`).
    prefix_end: usize,
    words: Vec<u64>,
    overflow: FxHashSet<usize>,
}

impl ProtectedSet {
    /// Maximum wire index stored in the dense bitset (64M wires = 8 MiB).
    const DENSE_LIMIT: usize = 64 * 1024 * 1024;

    pub(super) fn new(num_pub_inputs: usize, extra: &HashSet<usize>) -> Self {
        let mut set = Self {
            prefix_end: num_pub_inputs,
            words: Vec::new(),
            overflow: FxHashSet::default(),
        };
        for &idx in extra {
            set.insert(idx);
        }
        set
    }

    #[inline]
    pub(super) fn insert(&mut self, idx: usize) {
        if idx <= self.prefix_end {
            return;
        }
        if idx < Self::DENSE_LIMIT {
            let word = idx >> 6;
            if word >= self.words.len() {
                self.words.resize(word + 1, 0);
            }
            self.words[word] |= 1u64 << (idx & 63);
        } else {
            self.overflow.insert(idx);
        }
    }

    pub(super) fn extend_keys<V>(&mut self, map: &FxHashMap<usize, V>) {
        if map.is_empty() {
            return;
        }
        let mut max_dense = 0usize;
        for &k in map.keys() {
            if k > self.prefix_end && k < Self::DENSE_LIMIT && k > max_dense {
                max_dense = k;
            }
        }
        if max_dense > 0 {
            let needed = (max_dense >> 6) + 1;
            if needed > self.words.len() {
                self.words.resize(needed, 0);
            }
        }
        for &k in map.keys() {
            self.insert(k);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        let dense_count: usize = self.words.iter().map(|w| w.count_ones() as usize).sum();
        (self.prefix_end + 1) + dense_count + self.overflow.len()
    }
}

impl WireSet for ProtectedSet {
    #[inline]
    fn contains_wire(&self, idx: usize) -> bool {
        if idx <= self.prefix_end {
            return true;
        }
        let word = idx >> 6;
        if word < self.words.len() {
            (self.words[word] & (1u64 << (idx & 63))) != 0
        } else if !self.overflow.is_empty() {
            self.overflow.contains(&idx)
        } else {
            false
        }
    }
}
