use super::*;
use std::cmp::Ordering;

#[test]
fn basic_add_sub() {
    let a = BigVal::from_i64(10);
    let b = BigVal::from_i64(20);
    assert_eq!(a.add(b).to_i64(), Some(30));
    assert_eq!(b.sub(a).to_i64(), Some(10));
    assert_eq!(a.sub(b).to_i64(), Some(-10));
}

#[test]
fn neg_and_abs() {
    let a = BigVal::from_i64(-5);
    assert!(a.is_negative());
    assert_eq!(a.neg().to_i64(), Some(5));
    assert_eq!(a.abs().to_i64(), Some(5));
}

#[test]
fn mul_basic() {
    let a = BigVal::from_i64(12345);
    let b = BigVal::from_i64(67890);
    assert_eq!(a.mul(b).to_i64(), Some(12345 * 67890));
}

#[test]
fn mul_signed() {
    let a = BigVal::from_i64(-3);
    let b = BigVal::from_i64(7);
    assert_eq!(a.mul(b).to_i64(), Some(-21));
}

#[test]
fn shift_left_128() {
    // The critical test case: 1 << 128
    let one = BigVal::ONE;
    let shifted = one.shl(128);
    assert_eq!(shifted.0, [0, 0, 1, 0]);
    assert!(!shifted.is_negative());
    assert!(shifted.to_u64().is_none()); // doesn't fit in u64

    // (1 << 128) - 1 = 2^128 - 1
    let result = shifted.sub(BigVal::ONE);
    assert_eq!(result.0, [u64::MAX, u64::MAX, 0, 0]);
}

#[test]
fn shift_right_extracts_bits() {
    // CompConstant: (ct >> i) & 1
    let val = BigVal([0xFF00, 0, 0, 0]);
    assert_eq!(val.shr(8).bitand(BigVal::ONE).to_i64(), Some(1));
    assert_eq!(val.shr(7).bitand(BigVal::ONE).to_i64(), Some(0));
}

#[test]
fn shift_right_large() {
    let val = BigVal([0, 0, 1, 0]); // 2^128
    let shifted = val.shr(64);
    assert_eq!(shifted.0, [0, 1, 0, 0]); // 2^64
}

#[test]
fn signed_comparison() {
    let pos = BigVal::from_i64(5);
    let neg = BigVal::from_i64(-1);
    let zero = BigVal::ZERO;

    assert_eq!(pos.cmp_signed(neg), Ordering::Greater);
    assert_eq!(neg.cmp_signed(pos), Ordering::Less);
    assert_eq!(neg.cmp_signed(zero), Ordering::Less);
    assert_eq!(zero.cmp_signed(neg), Ordering::Greater);
}

#[test]
fn div_and_rem() {
    let a = BigVal::from_i64(17);
    let b = BigVal::from_i64(5);
    assert_eq!(a.div(b), Some(BigVal::from_i64(3)));
    assert_eq!(a.rem(b), Some(BigVal::from_i64(2)));

    let c = BigVal::from_i64(-17);
    assert_eq!(c.div(b), Some(BigVal::from_i64(-3)));
    assert_eq!(c.rem(b), Some(BigVal::from_i64(-2)));
}

#[test]
fn div_by_zero() {
    assert_eq!(BigVal::ONE.div(BigVal::ZERO), None);
}

#[test]
fn pow_basic() {
    let base = BigVal::from_i64(2);
    assert_eq!(base.pow(10).to_i64(), Some(1024));
    assert_eq!(BigVal::from_i64(3).pow(0).to_i64(), Some(1));
}

#[test]
fn bitwise_ops() {
    let a = BigVal::from_u64(0xFF);
    let b = BigVal::from_u64(0x0F);
    assert_eq!(a.bitand(b).to_u64(), Some(0x0F));
    assert_eq!(a.bitor(b).to_u64(), Some(0xFF));
    assert_eq!(a.bitxor(b).to_u64(), Some(0xF0));
}

#[test]
fn field_const_roundtrip() {
    let val = BigVal::ONE.shl(128).sub(BigVal::ONE); // 2^128 - 1
    let fc = val.to_field_const();
    let back = BigVal::from_field_const(fc);
    assert_eq!(val, back);
}

#[test]
fn to_i64_boundary() {
    assert_eq!(BigVal::from_i64(i64::MAX).to_i64(), Some(i64::MAX));
    assert_eq!(BigVal::from_i64(i64::MIN).to_i64(), Some(i64::MIN));
    assert_eq!(BigVal::from_i64(0).to_i64(), Some(0));
    assert_eq!(BigVal::from_i64(-1).to_i64(), Some(-1));
}

#[test]
fn loop_variable_goes_negative() {
    // Simulate: for (var i = 2; i >= 0; i--)
    let mut i = BigVal::from_i64(2);
    let zero = BigVal::ZERO;
    let mut iterations = 0;
    while i.cmp_signed(zero) != Ordering::Less {
        iterations += 1;
        i = i.sub(BigVal::ONE);
    }
    assert_eq!(iterations, 3); // i=2, i=1, i=0
    assert_eq!(i.to_i64(), Some(-1));
}

#[test]
fn compconstant_simulation() {
    // Simulate the CompConstant var computation:
    // var b = (1 << 128) - 1;
    // var a = 1; var e = 1;
    // for i in 0..127: b = b - e; a = a + e; e = e * 2;
    let mut b = BigVal::ONE.shl(128).sub(BigVal::ONE);
    let mut a = BigVal::ONE;
    let mut e = BigVal::ONE;

    let initial_b = b;
    assert_eq!(initial_b.0, [u64::MAX, u64::MAX, 0, 0]); // 2^128 - 1

    for _ in 0..127 {
        b = b.sub(e);
        a = a.add(e);
        e = e.mul(BigVal::from_i64(2));
    }

    // After 127 iterations: e = 2^127
    // sum of e values = 1+2+4+...+2^126 = 2^127 - 1
    // b = (2^128-1) - (2^127-1) = 2^127
    // a = 1 + (2^127-1) = 2^127
    assert_eq!(e.0, [0, 1 << 63, 0, 0]); // 2^127
    assert_eq!(b.0, [0, 1 << 63, 0, 0]); // 2^127
    assert_eq!(a.0, [0, 1 << 63, 0, 0]); // 2^127
}

// ---------------------------------------------------------------------------
// Prime-aware field arithmetic (`const_fold::active_prime()`)
// ---------------------------------------------------------------------------

mod active_prime {
    use super::*;
    use crate::lowering::const_fold::with_active_prime;
    use ir_forge::types::FieldConst;
    use memory::field::PrimeId;
    use memory::{Bls12_381Fr, Bn254Fr, FieldBackend, FieldElement, GoldilocksFr};

    fn modulus<F: FieldBackend>() -> BigVal {
        BigVal::from_field_const(FieldConst::from_le_bytes(F::modulus_le_bytes()))
    }

    fn p_minus_one<F: FieldBackend>() -> BigVal {
        modulus::<F>().sub(BigVal::ONE)
    }

    fn fe<F: FieldBackend>(v: BigVal) -> FieldElement<F> {
        v.to_field_const()
            .to_field::<F>()
            .expect("canonical element of the field")
    }

    #[test]
    fn the_three_moduli_are_distinct() {
        assert_ne!(modulus::<Bn254Fr>(), modulus::<Bls12_381Fr>());
        assert_ne!(modulus::<Bn254Fr>(), modulus::<GoldilocksFr>());
    }

    /// `var half = 1 / 2` — the modular inverse of 2 in the active
    /// field, so `2 * half == 1` there (and `6 * half == 3`).
    #[test]
    fn one_half_is_the_inverse_of_two_in_the_active_field() {
        fn check<F: FieldBackend>(prime: PrimeId) {
            with_active_prime(prime, || {
                let half = BigVal::ONE.field_div(BigVal::from_u64(2)).unwrap();
                let two = FieldElement::<F>::from_u64(2);
                assert_eq!(fe::<F>(half).mul(&two), FieldElement::<F>::one());
                assert_eq!(BigVal::from_u64(6).field_mul(half), BigVal::from_u64(3));
                // (p + 1) / 2
                assert_eq!(half, modulus::<F>().add(BigVal::ONE).shr(1));
            });
        }
        check::<Bn254Fr>(PrimeId::Bn254);
        check::<Bls12_381Fr>(PrimeId::Bls12_381);
        check::<GoldilocksFr>(PrimeId::Goldilocks);

        // The BLS12-381 half is not the BN254 half.
        let bn = with_active_prime(PrimeId::Bn254, || {
            BigVal::ONE.field_div(BigVal::from_u64(2)).unwrap()
        });
        let bls = with_active_prime(PrimeId::Bls12_381, || {
            BigVal::ONE.field_div(BigVal::from_u64(2)).unwrap()
        });
        assert_ne!(bn, bls);
    }

    /// `var k = -1` and `var c = 0 - 1` are `p - 1` of the active field.
    #[test]
    fn minus_one_is_p_minus_one_in_the_active_field() {
        fn check<F: FieldBackend>(prime: PrimeId) {
            with_active_prime(prime, || {
                let expected = p_minus_one::<F>();
                assert_eq!(BigVal::ONE.field_neg(), expected, "-1");
                assert_eq!(BigVal::ZERO.field_sub(BigVal::ONE), expected, "0 - 1");
                assert_eq!(BigVal::from_i64(-1).to_field_canonical(), expected);
                assert_eq!(expected.field_add(BigVal::ONE), BigVal::ZERO);
                assert_eq!(expected.field_mul(expected), BigVal::ONE);
            });
        }
        check::<Bn254Fr>(PrimeId::Bn254);
        check::<Bls12_381Fr>(PrimeId::Bls12_381);
        check::<GoldilocksFr>(PrimeId::Goldilocks);
    }

    /// The default (no `with_active_prime`) stays BN254.
    #[test]
    fn default_active_prime_is_bn254() {
        assert_eq!(BigVal::ONE.field_neg(), p_minus_one::<Bn254Fr>());
        // ...and is restored after a scoped override.
        with_active_prime(PrimeId::Bls12_381, || {
            assert_eq!(BigVal::ONE.field_neg(), p_minus_one::<Bls12_381Fr>());
        });
        assert_eq!(BigVal::ONE.field_neg(), p_minus_one::<Bn254Fr>());
    }

    /// Signed comparison splits at the active field's `(p - 1) / 2`.
    #[test]
    fn cmp_field_signed_uses_the_active_half_order() {
        fn check<F: FieldBackend>(prime: PrimeId) {
            with_active_prime(prime, || {
                let minus_one = BigVal::ONE.field_neg();
                let minus_two = BigVal::from_u64(2).field_neg();
                assert!(minus_one.is_field_negative());
                assert_eq!(minus_one.cmp_field_signed(BigVal::ZERO), Ordering::Less);
                assert_eq!(BigVal::ZERO.cmp_field_signed(minus_one), Ordering::Greater);
                assert_eq!(minus_two.cmp_field_signed(minus_one), Ordering::Less);
                assert_eq!(
                    BigVal::from_i64(-1).cmp_field_signed(minus_one),
                    Ordering::Equal
                );

                // (p - 1) / 2 is the largest non-negative value; one
                // past it is the most negative one.
                let half = p_minus_one::<F>().shr(1);
                assert!(!half.is_field_negative());
                assert!(half.add(BigVal::ONE).is_field_negative());
                assert_eq!(half.add(BigVal::ONE).cmp_field_signed(half), Ordering::Less);
            });
        }
        check::<Bn254Fr>(PrimeId::Bn254);
        check::<Bls12_381Fr>(PrimeId::Bls12_381);
        check::<GoldilocksFr>(PrimeId::Goldilocks);
    }

    /// A value between the two half orders is negative in BN254 but
    /// non-negative in BLS12-381 (whose modulus is larger).
    #[test]
    fn sign_of_a_value_depends_on_the_active_prime() {
        let bn_minus_one = p_minus_one::<Bn254Fr>();
        with_active_prime(PrimeId::Bn254, || {
            assert!(bn_minus_one.is_field_negative());
            assert_eq!(bn_minus_one.cmp_field_signed(BigVal::ZERO), Ordering::Less);
            assert_eq!(
                bn_minus_one.field_signed(),
                FieldSigned::Negative(FieldConst::from_u64(1))
            );
        });
        with_active_prime(PrimeId::Bls12_381, || {
            assert!(!bn_minus_one.is_field_negative());
            assert_eq!(
                bn_minus_one.cmp_field_signed(BigVal::ZERO),
                Ordering::Greater
            );
            assert_eq!(
                bn_minus_one.field_signed(),
                FieldSigned::NonNegative(bn_minus_one.to_field_const())
            );
            // BLS12-381's own -1 is negative with magnitude 1.
            assert_eq!(
                BigVal::ONE.field_neg().field_signed(),
                FieldSigned::Negative(FieldConst::from_u64(1))
            );
        });
    }

    /// Unreduced inputs (up to `2^256 - 1`) reduce through the Horner
    /// path in every field, including 64-bit Goldilocks.
    #[test]
    fn unreduced_values_reduce_modulo_the_active_prime() {
        fn check<F: FieldBackend>(prime: PrimeId) {
            with_active_prime(prime, || {
                let p = modulus::<F>();
                assert_eq!(p.to_field_canonical(), BigVal::ZERO, "p == 0");
                assert_eq!(
                    p.add(BigVal::from_u64(5)).to_field_canonical().to_u64(),
                    Some(5)
                );
                // 2^200 * 2^-200 == 1
                let big = BigVal::ONE.shl(200);
                let inv = BigVal::ONE.field_div(big).unwrap();
                assert_eq!(big.field_mul(inv), BigVal::ONE);
                // 2^64 reduces like FieldElement's own arithmetic.
                let two_64 = BigVal::ONE.shl(64).to_field_canonical();
                let shift32 = FieldElement::<F>::from_u64(1u64 << 32);
                assert_eq!(fe::<F>(two_64), shift32.mul(&shift32));
            });
        }
        check::<Bn254Fr>(PrimeId::Bn254);
        check::<Bls12_381Fr>(PrimeId::Bls12_381);
        check::<GoldilocksFr>(PrimeId::Goldilocks);
    }
}
