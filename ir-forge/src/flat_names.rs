//! Flattened-name collision detection.
//!
//! Array elements are flattened to scalar names as
//! `format!("{base}_{index}")`: `vals[0]` becomes `vals_0`. Identifiers
//! may themselves contain `_` and digits, so that flattening is **not
//! injective** — the element `vals[0]` and a separately declared scalar
//! `vals_0` are two distinct, legal symbols that map to one name. When
//! both exist, whichever binding lands second silently replaces the
//! first: one of the two signals / inputs is left unconstrained.
//!
//! [`FlatNameRegistry`] is the single place that decides whether two
//! declarations collide. Every frontend that flattens (the `.ach`
//! input declarations, the ProveIR instantiator, the Circom lowering)
//! registers its declarations here and fails closed on a collision.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

/// Split `name` as the flattened element `<base>_<index>`, i.e. the
/// exact inverse of `format!("{base}_{index}")`.
///
/// The suffix after the **last** `_` must be a canonical decimal
/// `usize` — digits only, no leading zero unless it is `"0"` itself —
/// because that is the only spelling `usize`'s `Display` produces.
/// `foo_01`, `foo_`, `_3` (empty base) and `foo_1a` are not element
/// names.
pub fn split_flat_element_name(name: &str) -> Option<(&str, usize)> {
    let (base, suffix) = name.rsplit_once('_')?;
    if base.is_empty() || suffix.is_empty() {
        return None;
    }
    if !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if suffix.len() > 1 && suffix.starts_with('0') {
        return None;
    }
    let index = suffix.parse::<usize>().ok()?;
    Some((base, index))
}

/// Two declarations whose flattened names coincide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlatNameCollision {
    /// `name` is spelled exactly like element `index` of the array
    /// `array` (`a_1` vs `a[2]`). `name` may itself be a scalar or the
    /// base name of another array.
    ElementAlias {
        name: String,
        array: String,
        len: usize,
        index: usize,
    },
    /// `name` is declared both as a scalar and as an array.
    KindMismatch { name: String },
}

impl FlatNameCollision {
    /// The declared name that collides with an array element (or with
    /// a declaration of the other kind).
    pub fn name(&self) -> &str {
        match self {
            Self::ElementAlias { name, .. } | Self::KindMismatch { name } => name,
        }
    }
}

impl fmt::Display for FlatNameCollision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ElementAlias {
                name,
                array,
                len,
                index,
            } => {
                let size = if *len == UNKNOWN_ARRAY_LEN {
                    "size not known at this point".to_string()
                } else {
                    format!("size {len}")
                };
                write!(
                    f,
                    "`{name}` collides with element `{array}[{index}]` of array `{array}` \
                     ({size}): both flatten to the name `{name}`, so one of the two \
                     would silently replace the other; rename `{name}` or `{array}`"
                )
            }
            Self::KindMismatch { name } => write!(
                f,
                "`{name}` is declared both as a scalar and as an array; \
                 the two declarations would share the name `{name}`"
            ),
        }
    }
}

/// Size of a declared array in the flattened namespace.
///
/// `usize::MAX` stands for "size not known at declaration time": every
/// `base_<i>` name is then treated as a potential element (fail closed).
pub const UNKNOWN_ARRAY_LEN: usize = usize::MAX;

/// Declared scalars and arrays of one flat namespace (one circuit's
/// inputs, one Circom template scope).
///
/// Redeclaring a name with the **same** kind is not a collision here —
/// callers that forbid plain duplicates (`.ach` inputs) check that
/// themselves; Circom legitimately redeclares a `var` on every unrolled
/// loop iteration. An array redeclared with a different size keeps the
/// larger one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlatNameRegistry {
    /// Array base name → flattened element count.
    arrays: HashMap<String, usize>,
    /// Scalar names that do not parse as `<base>_<index>`.
    plain_scalars: std::collections::HashSet<String>,
    /// Every declared name (scalar, or array base) that parses as
    /// `<base>_<index>`, keyed by `<base>`. This is what a later
    /// `base[len]` declaration has to be checked against, in O(log n)
    /// rather than by probing all `len` element names.
    suffixed: HashMap<String, BTreeSet<usize>>,
    /// Scalar names that parse as `<base>_<index>` (the scalar subset
    /// of `suffixed`).
    suffixed_scalars: std::collections::HashSet<String>,
}

impl FlatNameRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` if `name` was declared as a scalar.
    pub fn contains_scalar(&self, name: &str) -> bool {
        self.plain_scalars.contains(name) || self.suffixed_scalars.contains(name)
    }

    /// Declared element count of array `base`, if any.
    pub fn array_len(&self, base: &str) -> Option<usize> {
        self.arrays.get(base).copied()
    }

    /// The collision `name` would cause as a flattened element of an
    /// already declared array, if any.
    fn element_alias(&self, name: &str) -> Option<FlatNameCollision> {
        let (base, index) = split_flat_element_name(name)?;
        let len = *self.arrays.get(base)?;
        (index < len).then(|| FlatNameCollision::ElementAlias {
            name: name.to_string(),
            array: base.to_string(),
            len,
            index,
        })
    }

    /// The already declared name, if any, that is spelled like one of
    /// the elements `base_0 .. base_{len-1}`.
    fn aliased_element(&self, base: &str, len: usize) -> Option<FlatNameCollision> {
        let index = *self.suffixed.get(base)?.range(..len).next()?;
        Some(FlatNameCollision::ElementAlias {
            name: format!("{base}_{index}"),
            array: base.to_string(),
            len,
            index,
        })
    }

    /// Check a scalar declaration without recording it.
    pub fn check_scalar(&self, name: &str) -> Result<(), FlatNameCollision> {
        if self.arrays.contains_key(name) {
            return Err(FlatNameCollision::KindMismatch {
                name: name.to_string(),
            });
        }
        match self.element_alias(name) {
            Some(collision) => Err(collision),
            None => Ok(()),
        }
    }

    /// Check an array declaration (`base` with `len` flattened
    /// elements) without recording it.
    pub fn check_array(&self, base: &str, len: usize) -> Result<(), FlatNameCollision> {
        if self.contains_scalar(base) {
            return Err(FlatNameCollision::KindMismatch {
                name: base.to_string(),
            });
        }
        // The array's own base name is a binding too: `a_1[2]` next to
        // `a[2]` puts an array under the name of `a[1]`.
        if let Some(collision) = self.element_alias(base) {
            return Err(collision);
        }
        match self.aliased_element(base, len) {
            Some(collision) => Err(collision),
            None => Ok(()),
        }
    }

    /// Declare the scalar `name`.
    pub fn declare_scalar(&mut self, name: &str) -> Result<(), FlatNameCollision> {
        self.check_scalar(name)?;
        match split_flat_element_name(name) {
            Some((base, index)) => {
                if self.suffixed_scalars.insert(name.to_string()) {
                    self.suffixed
                        .entry(base.to_string())
                        .or_default()
                        .insert(index);
                }
            }
            None => {
                self.plain_scalars.insert(name.to_string());
            }
        }
        Ok(())
    }

    /// Declare the array `base` with `len` flattened elements
    /// (`base_0 .. base_{len-1}`). Pass [`UNKNOWN_ARRAY_LEN`] when the
    /// size is not known yet.
    pub fn declare_array(&mut self, base: &str, len: usize) -> Result<(), FlatNameCollision> {
        self.check_array(base, len)?;
        self.record_array(base, len);
        Ok(())
    }

    /// Declare an array whose elements are named with one `_<index>`
    /// segment **per dimension** (`base_i`, `base_i_j`, …) rather than
    /// by a single row-major index — Circom component arrays.
    ///
    /// `dims[k]` is `None` when that dimension is not known. Every
    /// prefix `base_i…` of a known leading shape is itself registered
    /// as an array of the next dimension, so both `base_1` and
    /// `base_1_2` are recognised as taken. Past an unknown dimension,
    /// or beyond [`MAX_SEGMENTED_PREFIXES`] prefixes, the remaining
    /// levels are covered only through their first segment.
    ///
    /// Atomic: every level is validated before anything is recorded,
    /// so an `Err` leaves the registry exactly as it was.
    pub fn declare_segmented_array(
        &mut self,
        base: &str,
        dims: &[Option<usize>],
    ) -> Result<(), FlatNameCollision> {
        if dims.is_empty() {
            return self.declare_scalar(base);
        }
        let levels = segmented_array_levels(base, dims);
        // Validate. The first level is `base` itself (a full array
        // declaration); each further one is an element of its parent
        // by construction, so what must not exist is a declaration
        // spelled like one of *its* elements.
        for (i, (name, len)) in levels.iter().enumerate() {
            if i == 0 {
                self.check_array(name, *len)?;
            } else if let Some(collision) = self.aliased_element(name, *len) {
                return Err(collision);
            }
        }
        // Commit.
        for (i, (name, len)) in levels.into_iter().enumerate() {
            if i == 0 {
                self.record_array(&name, len);
            } else {
                let slot = self.arrays.entry(name).or_insert(len);
                *slot = (*slot).max(len);
            }
        }
        Ok(())
    }

    /// Record a validated array declaration.
    fn record_array(&mut self, base: &str, len: usize) {
        match self.arrays.get_mut(base) {
            Some(existing) => *existing = (*existing).max(len),
            None => {
                self.arrays.insert(base.to_string(), len);
                if let Some((outer, index)) = split_flat_element_name(base) {
                    self.suffixed
                        .entry(outer.to_string())
                        .or_default()
                        .insert(index);
                }
            }
        }
    }

    /// Add every declaration of `other` to `self`, with the same
    /// collision checks as declaring them one by one.
    ///
    /// Used to join the namespaces of scopes that were lowered against
    /// separate copies of one registry (the two branches of a runtime
    /// `if`): a name declared in either is taken afterwards, and a
    /// scalar of one that aliases an array element of the other is a
    /// collision. Two declarations of the same name and kind are not.
    ///
    /// Atomic: on `Err`, `self` is unchanged.
    pub fn merge(&mut self, other: &FlatNameRegistry) -> Result<(), FlatNameCollision> {
        let mut merged = self.clone();
        // Sorted so that the collision reported for a given pair of
        // registries does not depend on hash order.
        let mut arrays: Vec<(&String, &usize)> = other.arrays.iter().collect();
        arrays.sort();
        for (base, len) in arrays {
            let other_is_segmented_row = other.element_alias(base).is_some();
            let merged_is_segmented_row = merged.element_alias(base).is_some();
            // Only skip an already-covered entry when `other` does not
            // declare `base` at top level over a segmented row in `merged`
            // (e.g. `component d[2][3]` in branch 1 vs `var d_0[2]` in
            // branch 2 must collide regardless of branch order).
            if merged.arrays.get(base).is_some_and(|have| have >= len)
                && (!merged_is_segmented_row || other_is_segmented_row)
            {
                continue;
            }
            if other_is_segmented_row {
                // A row of a segmented array (`c_0` of `c[2][3]`): an
                // element of its parent by construction, never a
                // declaration of its own. Same rule as
                // `declare_segmented_array`.
                if let Some(collision) = merged.aliased_element(base, *len) {
                    return Err(collision);
                }
                let slot = merged.arrays.entry(base.clone()).or_insert(*len);
                *slot = (*slot).max(*len);
            } else {
                merged.declare_array(base, *len)?;
            }
        }
        let mut scalars: Vec<&String> = other
            .plain_scalars
            .iter()
            .chain(&other.suffixed_scalars)
            .collect();
        scalars.sort();
        for name in scalars {
            if !merged.contains_scalar(name) {
                merged.declare_scalar(name)?;
            }
        }
        *self = merged;
        Ok(())
    }
}

/// Every array a segmented declaration `base` with `dims` puts in the
/// flat namespace, as `(name, element count)`: `base` itself first,
/// then each registered prefix `base_i…` level by level — the exact
/// set [`FlatNameRegistry::declare_segmented_array`] validates and
/// records. Callers that keep names outside the registry (Circom
/// `var`s) check them against the same list.
///
/// Empty when `dims` is empty (a scalar).
pub fn segmented_array_levels(base: &str, dims: &[Option<usize>]) -> Vec<(String, usize)> {
    let Some((first, rest)) = dims.split_first() else {
        return Vec::new();
    };
    let mut levels = vec![(base.to_string(), first.unwrap_or(UNKNOWN_ARRAY_LEN))];
    let mut prefixes: Vec<String> = vec![base.to_string()];
    let mut outer = *first;
    for dim in rest {
        let Some(outer_len) = outer else { break };
        if prefixes.len().saturating_mul(outer_len) > MAX_SEGMENTED_PREFIXES {
            break;
        }
        let len = dim.unwrap_or(UNKNOWN_ARRAY_LEN);
        let mut next = Vec::with_capacity(prefixes.len() * outer_len);
        for prefix in &prefixes {
            for i in 0..outer_len {
                let sub = format!("{prefix}_{i}");
                levels.push((sub.clone(), len));
                next.push(sub);
            }
        }
        prefixes = next;
        outer = *dim;
    }
    levels
}

/// Most `base_i…` prefixes [`FlatNameRegistry::declare_segmented_array`]
/// registers for one declaration.
pub const MAX_SEGMENTED_PREFIXES: usize = 1 << 16;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segmented_arrays_cover_every_prefix() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_segmented_array("c", &[Some(2), Some(3)])
            .unwrap();
        // `c_1` is a row, `c_1_2` an element.
        assert!(reg.check_scalar("c_1").is_err());
        assert!(reg.check_scalar("c_1_2").is_err());
        assert!(reg.check_array("c_0", 4).is_err());
        // Outside the shape.
        assert!(reg.check_scalar("c_2").is_ok());
        assert!(reg.check_scalar("c_1_3").is_ok());
        // Redeclaring the same shape is not a collision.
        reg.declare_segmented_array("c", &[Some(2), Some(3)])
            .unwrap();

        // An element name declared first is found by the later array.
        let mut reg = FlatNameRegistry::new();
        reg.declare_scalar("d_1_2").unwrap();
        assert!(reg
            .declare_segmented_array("d", &[Some(2), Some(3)])
            .is_err());

        // Unknown leading dimension: every `e_<i>` is taken.
        let mut reg = FlatNameRegistry::new();
        reg.declare_segmented_array("e", &[None, Some(3)]).unwrap();
        assert!(reg.check_scalar("e_7").is_err());
    }

    /// A failed segmented declaration must not leave half of its
    /// levels behind: the collision is found on a *row* (`d_0`), after
    /// the base `d` itself passed its own check.
    #[test]
    fn failed_segmented_declaration_leaves_the_registry_untouched() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_scalar("d_0_1").unwrap();
        reg.declare_array("other", 4).unwrap();
        let before = reg.clone();

        assert_eq!(
            reg.declare_segmented_array("d", &[Some(2), Some(3)]),
            Err(FlatNameCollision::ElementAlias {
                name: "d_0_1".into(),
                array: "d_0".into(),
                len: 3,
                index: 1,
            })
        );
        assert_eq!(reg, before, "a rejected declaration must record nothing");
        assert_eq!(reg.array_len("d"), None);
        assert_eq!(reg.array_len("d_0"), None);
        assert_eq!(reg.array_len("d_1"), None);
        // In particular `d_1` is still a free scalar name, and a
        // non-colliding shape of `d` can still be declared.
        reg.check_scalar("d_1").unwrap();
        reg.declare_segmented_array("d", &[Some(2), Some(1)])
            .unwrap();

        // Three levels, collision on the innermost one.
        let mut reg = FlatNameRegistry::new();
        reg.declare_scalar("e_1_0_2").unwrap();
        let before = reg.clone();
        assert!(reg
            .declare_segmented_array("e", &[Some(2), Some(2), Some(3)])
            .is_err());
        assert_eq!(reg, before);
    }

    #[test]
    fn segmented_levels_list_every_registered_prefix() {
        assert!(segmented_array_levels("s", &[]).is_empty());
        assert_eq!(
            segmented_array_levels("c", &[Some(2), Some(3)]),
            vec![
                ("c".to_string(), 2),
                ("c_0".to_string(), 3),
                ("c_1".to_string(), 3)
            ]
        );
        let three = segmented_array_levels("c", &[Some(2), Some(2), Some(5)]);
        assert_eq!(three.len(), 1 + 2 + 4);
        assert!(three.contains(&("c_1_0".to_string(), 5)));
        // Nothing is enumerated past an unknown dimension.
        assert_eq!(
            segmented_array_levels("c", &[None, Some(3)]),
            vec![("c".to_string(), UNKNOWN_ARRAY_LEN)]
        );
    }

    #[test]
    fn merge_joins_two_scopes_and_checks_them_against_each_other() {
        let mut base = FlatNameRegistry::new();
        base.declare_scalar("x").unwrap();

        // Same declarations on both sides: not a collision.
        let mut then_side = base.clone();
        then_side.declare_array("s", 2).unwrap();
        then_side
            .declare_segmented_array("c", &[Some(2), Some(3)])
            .unwrap();
        let mut else_side = base.clone();
        else_side.declare_array("s", 2).unwrap();
        else_side
            .declare_segmented_array("c", &[Some(2), Some(3)])
            .unwrap();
        let mut joined = base.clone();
        joined.merge(&then_side).unwrap();
        joined.merge(&else_side).unwrap();
        assert_eq!(joined, then_side);
        // What either side declared is taken afterwards.
        assert!(joined.check_scalar("s_1").is_err());
        assert!(joined.check_scalar("c_1_2").is_err());
        assert!(joined.check_array("x", 1).is_err());

        // A scalar of one side aliasing an array element of the other.
        let mut then_side = base.clone();
        then_side.declare_scalar("a_1").unwrap();
        let mut else_side = base.clone();
        else_side.declare_array("a", 2).unwrap();
        for (first, second) in [(&then_side, &else_side), (&else_side, &then_side)] {
            let mut joined = base.clone();
            joined.merge(first).unwrap();
            let before = joined.clone();
            assert!(matches!(
                joined.merge(second),
                Err(FlatNameCollision::ElementAlias { ref name, .. }) if name == "a_1"
            ));
            assert_eq!(joined, before, "a failed merge must record nothing");
        }

        // Scalar on one side, array on the other.
        let mut then_side = base.clone();
        then_side.declare_scalar("k").unwrap();
        let mut else_side = base.clone();
        else_side.declare_array("k", 2).unwrap();
        let mut joined = base.clone();
        joined.merge(&then_side).unwrap();
        assert_eq!(
            joined.merge(&else_side),
            Err(FlatNameCollision::KindMismatch { name: "k".into() })
        );
    }

    #[test]
    fn split_matches_the_format_macro_exactly() {
        assert_eq!(split_flat_element_name("a_1"), Some(("a", 1)));
        assert_eq!(split_flat_element_name("a_0"), Some(("a", 0)));
        assert_eq!(split_flat_element_name("a_b_12"), Some(("a_b", 12)));
        assert_eq!(split_flat_element_name("a_1_2"), Some(("a_1", 2)));
        assert_eq!(split_flat_element_name("c.out_3"), Some(("c.out", 3)));
        // Not canonical `usize` spellings / not element names.
        for name in [
            "a", "a_", "_1", "a_01", "a_00", "a_1a", "a_-1", "a_+1", "a1",
        ] {
            assert_eq!(split_flat_element_name(name), None, "{name}");
        }
        // Overflowing suffix cannot be an index.
        assert_eq!(
            split_flat_element_name("a_99999999999999999999999999999999"),
            None
        );
        // Round trip.
        for (base, index) in [("x", 0usize), ("x_y", 7), ("x_3", 10)] {
            let name = format!("{base}_{index}");
            assert_eq!(split_flat_element_name(&name), Some((base, index)));
        }
    }

    #[test]
    fn scalar_after_array_collides_only_inside_the_range() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_array("a", 2).unwrap();
        assert_eq!(
            reg.declare_scalar("a_1"),
            Err(FlatNameCollision::ElementAlias {
                name: "a_1".into(),
                array: "a".into(),
                len: 2,
                index: 1,
            })
        );
        assert!(reg.declare_scalar("a_0").is_err());
        // Outside the range, a different base, non-canonical suffix.
        reg.declare_scalar("a_2").unwrap();
        reg.declare_scalar("b_0").unwrap();
        reg.declare_scalar("a_01").unwrap();
        reg.declare_scalar("a_x").unwrap();
    }

    #[test]
    fn array_after_scalar_collides_only_inside_the_range() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_scalar("a_5").unwrap();
        reg.declare_scalar("foo_0").unwrap();
        // No array `foo` exists: `foo_0` alone is fine.
        reg.declare_array("a", 5).unwrap();
        assert_eq!(
            reg.declare_array("a", 6),
            Err(FlatNameCollision::ElementAlias {
                name: "a_5".into(),
                array: "a".into(),
                len: 6,
                index: 5,
            })
        );
        assert!(reg.declare_array("foo", 1).is_err());
        reg.declare_array("bar", 1000).unwrap();
    }

    #[test]
    fn array_base_name_is_checked_against_other_arrays_elements() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_array("a", 2).unwrap();
        // `a_1[..]` would put an array under the name of `a[1]`.
        assert!(reg.declare_array("a_1", 3).is_err());
        reg.declare_array("a_2", 3).unwrap();
        // ...and the other way around.
        let mut reg = FlatNameRegistry::new();
        reg.declare_array("a_1", 3).unwrap();
        assert!(reg.declare_array("a", 2).is_err());
        reg.declare_array("a", 1).unwrap();
    }

    #[test]
    fn same_kind_redeclaration_is_not_a_collision() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_scalar("x").unwrap();
        reg.declare_scalar("x").unwrap();
        reg.declare_scalar("x_1").unwrap();
        reg.declare_scalar("x_1").unwrap();
        reg.declare_array("t", 2).unwrap();
        reg.declare_array("t", 4).unwrap();
        assert_eq!(reg.array_len("t"), Some(4));
        reg.declare_array("t", 2).unwrap();
        assert_eq!(reg.array_len("t"), Some(4));
        // The widened range is what later scalars are checked against.
        assert!(reg.declare_scalar("t_3").is_err());
    }

    #[test]
    fn scalar_and_array_of_the_same_name_are_a_kind_mismatch() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_scalar("x").unwrap();
        assert_eq!(
            reg.declare_array("x", 2),
            Err(FlatNameCollision::KindMismatch { name: "x".into() })
        );
        reg.declare_array("y", 2).unwrap();
        assert_eq!(
            reg.declare_scalar("y"),
            Err(FlatNameCollision::KindMismatch { name: "y".into() })
        );
    }

    #[test]
    fn unknown_length_arrays_fail_closed() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_array("a", UNKNOWN_ARRAY_LEN).unwrap();
        assert!(reg.declare_scalar("a_123456").is_err());
        reg.declare_scalar("b_0").unwrap();
        assert!(reg.declare_array("b", UNKNOWN_ARRAY_LEN).is_err());
    }

    #[test]
    fn zero_length_arrays_have_no_elements() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_array("a", 0).unwrap();
        reg.declare_scalar("a_0").unwrap();
    }

    #[test]
    fn failed_declarations_are_not_recorded() {
        let mut reg = FlatNameRegistry::new();
        reg.declare_array("a", 2).unwrap();
        assert!(reg.declare_scalar("a_1").is_err());
        assert!(!reg.contains_scalar("a_1"));
        // Still a collision on retry, and `a_1[..]` stays rejected.
        assert!(reg.declare_scalar("a_1").is_err());
    }

    #[test]
    fn merge_segmented_array_and_top_level_row_array_collides_in_both_orders() {
        let mut seg = FlatNameRegistry::new();
        seg.declare_segmented_array("d", &[Some(2), Some(3)])
            .unwrap();
        let mut top = FlatNameRegistry::new();
        top.declare_array("d_0", 2).unwrap();

        let mut a = seg.clone();
        assert_eq!(
            a.merge(&top),
            Err(FlatNameCollision::ElementAlias {
                name: "d_0".into(),
                array: "d".into(),
                len: 2,
                index: 0,
            })
        );
        // Atomic on Err.
        assert_eq!(a, seg);

        let mut b = top.clone();
        assert!(b.merge(&seg).is_err());
        assert_eq!(b, top);

        // Two branches declaring the exact same segmented array still merge cleanly.
        let mut c = seg.clone();
        c.merge(&seg).unwrap();
        assert_eq!(c, seg);
    }
}
