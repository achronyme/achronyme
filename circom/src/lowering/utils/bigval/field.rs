use super::BigVal;
use ir_forge::types::FieldConst;
use memory::field::PrimeId;
use memory::{FieldBackend, FieldElement};

// ------------------------------------------------------------------
// Field-aware arithmetic (active scalar field)
//
// Circom's `var` semantics are field arithmetic modulo the scalar
// field order, not signed 256-bit integer arithmetic. For patterns
// like Edwards-curve `pointAdd` (`(x1*y2 + y1*x2) / (1 + d*x1*...)`)
// the integer path wraps around and produces garbage; the field
// path produces the actual curve coordinate. Callers route `+ - * /`
// on values that may exceed u64 through these -- index arithmetic
// and loop bounds continue to use the plain integer variants.
//
// The modulus is the one of the prime the surrounding lowering runs
// under: `const_fold::active_prime()`, set by `with_active_prime` at
// every Circom lowering entry point (BN254 by default). Folding
// `var half = 1 / 2` or `var k = -1` modulo BN254 while compiling for
// BLS12-381 bakes a BN254 residue into a BLS12-381 circuit.
// ------------------------------------------------------------------

/// Dispatch a generic-over-`F` body on the active prime.
macro_rules! in_active_field {
    (|$f:ident| $body:expr) => {
        match crate::lowering::const_fold::active_prime() {
            PrimeId::Bls12_381 => {
                type $f = memory::Bls12_381Fr;
                $body
            }
            PrimeId::Goldilocks => {
                type $f = memory::GoldilocksFr;
                $body
            }
            // BN254 is the Circom default; every other prime id falls
            // back to it, as `const_fold` does for unsupported fields.
            _ => {
                type $f = memory::Bn254Fr;
                $body
            }
        }
    };
}

impl BigVal {
    /// Reduce the integer representation to an element of `F`.
    ///
    /// A BigVal with its top bit set is interpreted as a two's
    /// complement negative (so `from_i64(-3)` is `-3`, not
    /// `2^256 - 3`). Negatives canonicalize to `p - |v|`, matching
    /// circom's semantics for `-3` stored in a `var`. Non-negative
    /// values get the straight mod-p reduction via Horner over the
    /// four u64 limbs so values up to `2^256 - 1` flow through.
    fn to_field_in<F: FieldBackend>(self) -> FieldElement<F> {
        if self.is_negative() {
            let abs = self.abs();
            return abs.to_field_unsigned_in::<F>().neg();
        }
        self.to_field_unsigned_in::<F>()
    }

    fn to_field_unsigned_in<F: FieldBackend>(self) -> FieldElement<F> {
        let fc = self.to_field_const();
        if let Some(fe) = fc.to_field::<F>() {
            return fe;
        }
        let limbs = self.0;
        // 2^64 as a field element, used as the Horner base. Built
        // via `(1 << 32) * (1 << 32)` since FieldElement lacks a
        // direct `from_u128` constructor. (For a 64-bit field such as
        // Goldilocks the product is already reduced: `2^64 mod p`.)
        let base = {
            let shift32 = FieldElement::<F>::from_u64(1u64 << 32);
            shift32.mul(&shift32)
        };
        let mut acc = FieldElement::<F>::zero();
        for &limb in limbs.iter().rev() {
            acc = acc.mul(&base);
            acc = acc.add(&FieldElement::<F>::from_u64(limb));
        }
        acc
    }

    fn from_field_in<F: FieldBackend>(fe: FieldElement<F>) -> Self {
        let fc = FieldConst::from_field::<F>(fe);
        Self::from_field_const(fc)
    }

    /// `(p - 1) / 2` for `F`. Values strictly greater than this half
    /// are negative under circom's `var` comparison semantics.
    fn half_order_in<F: FieldBackend>() -> Self {
        let p = Self::from_field_const(FieldConst::from_le_bytes(F::modulus_le_bytes()));
        p.sub(Self::ONE).shr(1)
    }

    /// `(p - 1) / 2` of the active prime, cached per prime.
    pub(super) fn active_half_order() -> Self {
        use std::sync::OnceLock;
        static BN254: OnceLock<BigVal> = OnceLock::new();
        static BLS12_381: OnceLock<BigVal> = OnceLock::new();
        static GOLDILOCKS: OnceLock<BigVal> = OnceLock::new();
        match crate::lowering::const_fold::active_prime() {
            PrimeId::Bls12_381 => {
                *BLS12_381.get_or_init(Self::half_order_in::<memory::Bls12_381Fr>)
            }
            PrimeId::Goldilocks => {
                *GOLDILOCKS.get_or_init(Self::half_order_in::<memory::GoldilocksFr>)
            }
            _ => *BN254.get_or_init(Self::half_order_in::<memory::Bn254Fr>),
        }
    }

    /// Field-modular addition.
    pub fn field_add(self, rhs: Self) -> Self {
        in_active_field!(|F| Self::from_field_in::<F>(
            self.to_field_in::<F>().add(&rhs.to_field_in::<F>())
        ))
    }

    pub fn field_sub(self, rhs: Self) -> Self {
        in_active_field!(|F| Self::from_field_in::<F>(
            self.to_field_in::<F>().sub(&rhs.to_field_in::<F>())
        ))
    }

    pub fn field_mul(self, rhs: Self) -> Self {
        in_active_field!(|F| Self::from_field_in::<F>(
            self.to_field_in::<F>().mul(&rhs.to_field_in::<F>())
        ))
    }

    /// Field-modular division (multiplication by modular inverse).
    /// Returns `None` if the divisor is zero in the field.
    pub fn field_div(self, rhs: Self) -> Option<Self> {
        in_active_field!(|F| {
            let a = self.to_field_in::<F>();
            let b = rhs.to_field_in::<F>();
            Some(Self::from_field_in::<F>(a.div(&b)?))
        })
    }

    pub fn field_neg(self) -> Self {
        in_active_field!(|F| Self::from_field_in::<F>(self.to_field_in::<F>().neg()))
    }

    /// Canonicalize to the active field's representation. Negative
    /// two's complement values map to `p - |v|`; out-of-range
    /// positive values reduce modulo p. Used when an externally-
    /// constructed BigVal (e.g. `from_i64(-3)`) enters the
    /// evaluator and needs to be interpreted as a field element.
    pub fn to_field_canonical(self) -> Self {
        in_active_field!(|F| Self::from_field_in::<F>(self.to_field_in::<F>()))
    }

    /// Circom's signed reading of the value as an element of the
    /// active field.
    ///
    /// The value is first reduced into `[0, p)` — whatever its
    /// representation (two's complement `-1`, `p - 1` out of
    /// `field_sub`, an unreduced `p`, `1 << 255`). A residue in
    /// `(p/2, p)` is negative with magnitude `p - residue`, which is
    /// always in `[1, (p-1)/2]`; anything else is non-negative. Both
    /// payloads are therefore valid `FieldConst`s of the active field.
    pub fn field_signed(self) -> FieldSigned {
        let reduced = self.to_field_canonical();
        if reduced.is_field_negative() {
            FieldSigned::Negative(reduced.field_neg().to_field_const())
        } else {
            FieldSigned::NonNegative(reduced.to_field_const())
        }
    }
}

/// See [`BigVal::field_signed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldSigned {
    /// The value itself, in `[0, (p-1)/2]`.
    NonNegative(FieldConst),
    /// The magnitude `|v|` of a negative value, in `[1, (p-1)/2]`.
    Negative(FieldConst),
}
