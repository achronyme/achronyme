use super::BigVal;
use std::cmp::Ordering;

// ---------------------------------------------------------------------------
// Comparisons
// ---------------------------------------------------------------------------

impl BigVal {
    /// Unsigned comparison.
    pub fn cmp_unsigned(self, rhs: Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&rhs.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    /// Signed comparison (two's complement).
    pub fn cmp_signed(self, rhs: Self) -> Ordering {
        let a_neg = self.is_negative();
        let b_neg = rhs.is_negative();
        match (a_neg, b_neg) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => self.cmp_unsigned(rhs), // same sign -> unsigned order works
        }
    }

    /// Field-signed comparison: values in (p/2, p) are treated as
    /// negative, values in [0, p/2] as non-negative. This matches
    /// circom's semantics for `<`, `>`, `<=`, `>=` on `var` values.
    pub fn cmp_field_signed(self, rhs: Self) -> Ordering {
        let a = self.to_field_canonical();
        let b = rhs.to_field_canonical();
        let a_neg = a.is_field_negative();
        let b_neg = b.is_field_negative();
        match (a_neg, b_neg) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => a.cmp_unsigned(b),
        }
    }

    /// True iff this value, interpreted as an element of the active
    /// field (`const_fold::active_prime()`), lies in the "negative"
    /// half: `(p/2, p)`. Assumes the value is already canonicalized to
    /// `[0, p)`.
    pub fn is_field_negative(self) -> bool {
        self.cmp_unsigned(Self::active_half_order()) == Ordering::Greater
    }
}
