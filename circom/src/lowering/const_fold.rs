//! BN254 field-aware constant folding for `CircuitExpr`.
//!
//! Evaluates a `CircuitExpr` tree to a single `FieldConst` when every
//! leaf is `Const`.  Arithmetic uses exact BN254 modular operations
//! (via `memory::FieldElement<Bn254Fr>`), so the result matches what
//! the R1CS backend produces at instantiation time.
//!
//! This is the compile-time analogue of the witness evaluator: if all
//! inputs to a sub-circuit are known constants, the entire sub-circuit
//! collapses to a constant — zero constraints.

use std::cell::Cell;

use ir_forge::types::{CircuitBinOp, CircuitExpr, CircuitUnaryOp, FieldConst};
use memory::field::PrimeId;
use memory::{Bls12_381Fr, Bn254Fr, FieldBackend, FieldElement, GoldilocksFr};

thread_local! {
    static ACTIVE_PRIME: Cell<PrimeId> = const { Cell::new(PrimeId::Bn254) };
}

/// Active prime field for Circom lowering (`const_fold`, `bit_width`,
/// `artik_lift`). Defaults to `PrimeId::Bn254`.
#[inline]
pub fn active_prime() -> PrimeId {
    ACTIVE_PRIME.with(Cell::get)
}

/// Active field bit width (`254` for BN254, `255` for BLS12-381, `64` for Goldilocks).
#[inline]
pub fn active_field_bits() -> u32 {
    active_prime().modulus_bit_size()
}

/// Run `f` with `ACTIVE_PRIME` set to `prime_id`, restoring the previous value
/// unconditionally on exit (including panics).
pub fn with_active_prime<R>(prime_id: PrimeId, f: impl FnOnce() -> R) -> R {
    struct Reset(PrimeId);
    impl Drop for Reset {
        fn drop(&mut self) {
            ACTIVE_PRIME.with(|c| c.set(self.0));
        }
    }
    let prev = ACTIVE_PRIME.with(|c| c.replace(prime_id));
    let _guard = Reset(prev);
    f()
}

/// Try to fold a `CircuitExpr` to a `FieldConst` in the active prime field.
pub fn try_fold_const(expr: &CircuitExpr) -> Option<FieldConst> {
    match active_prime() {
        PrimeId::Bn254 => try_fold_const_in::<Bn254Fr>(expr),
        PrimeId::Bls12_381 => try_fold_const_in::<Bls12_381Fr>(expr),
        PrimeId::Goldilocks => try_fold_const_in::<GoldilocksFr>(expr),
        _ => None,
    }
}

fn try_fold_const_in<F: FieldBackend>(expr: &CircuitExpr) -> Option<FieldConst> {
    match expr {
        CircuitExpr::Const(fc) => Some(*fc),

        CircuitExpr::BinOp { op, lhs, rhs } => {
            let l = try_fold_const_in::<F>(lhs)?.to_field::<F>()?;
            let r = try_fold_const_in::<F>(rhs)?.to_field::<F>()?;
            let result = match op {
                CircuitBinOp::Add => l.add(&r),
                CircuitBinOp::Sub => l.sub(&r),
                CircuitBinOp::Mul => l.mul(&r),
                CircuitBinOp::Div => l.div(&r)?,
            };
            Some(FieldConst::from_field(result))
        }

        CircuitExpr::UnaryOp { op, operand } => {
            let val = try_fold_const_in::<F>(operand)?.to_field::<F>()?;
            match op {
                CircuitUnaryOp::Neg => Some(FieldConst::from_field(val.neg())),
                CircuitUnaryOp::Not => {
                    // Boolean NOT: 1 - val, valid ONLY for val ∈ {0, 1}.
                    let one = FieldElement::<F>::one();
                    if val.is_zero() || val == one {
                        Some(FieldConst::from_field(one.sub(&val)))
                    } else {
                        None
                    }
                }
            }
        }

        CircuitExpr::Pow { base, exp } => {
            let b = try_fold_const_in::<F>(base)?.to_field::<F>()?;
            let e = [*exp, 0, 0, 0];
            Some(FieldConst::from_field(b.pow(&e)))
        }

        CircuitExpr::ShiftL { operand, shift, .. } => {
            let base = try_fold_const_in::<F>(operand)?.to_field::<F>()?;
            let shift_amt = try_fold_const_in::<F>(shift)?.to_u64()?;
            let two = FieldElement::<F>::from_u64(2);
            let e = [shift_amt, 0, 0, 0];
            let two_to_s = two.pow(&e);
            Some(FieldConst::from_field(base.mul(&two_to_s)))
        }

        CircuitExpr::ShiftR { operand, shift, .. } => {
            let base_u64 = try_fold_const_in::<F>(operand)?.to_u64()?;
            let shift_amt = try_fold_const_in::<F>(shift)?.to_u64()?;
            let shifted = if shift_amt >= 64 {
                0
            } else {
                base_u64 >> shift_amt
            };
            Some(FieldConst::from_u64(shifted))
        }

        CircuitExpr::IntDiv { lhs, rhs, .. } => {
            let l = try_fold_const_in::<F>(lhs)?.to_u64()?;
            let r = try_fold_const_in::<F>(rhs)?.to_u64()?;
            if r == 0 {
                return None;
            }
            Some(FieldConst::from_u64(l / r))
        }
        CircuitExpr::IntMod { lhs, rhs, .. } => {
            let l = try_fold_const_in::<F>(lhs)?.to_u64()?;
            let r = try_fold_const_in::<F>(rhs)?.to_u64()?;
            if r == 0 {
                return None;
            }
            Some(FieldConst::from_u64(l % r))
        }

        CircuitExpr::Mux {
            cond,
            if_true,
            if_false,
        } => {
            let c = try_fold_const_in::<F>(cond)?.to_field::<F>()?;
            if c == FieldElement::<F>::one() {
                try_fold_const_in::<F>(if_true)
            } else if c.is_zero() {
                try_fold_const_in::<F>(if_false)
            } else {
                None
            }
        }

        CircuitExpr::LoopVar(_) => None,

        _ => None,
    }
}

/// Soundly extract a proven constant binding `var == val` from an emitted
/// equality constraint `lhs === rhs` in the active prime field.
pub fn try_extract_linear_const_eq(
    lhs: &CircuitExpr,
    rhs: &CircuitExpr,
) -> Option<(String, FieldConst)> {
    match active_prime() {
        PrimeId::Bn254 => try_extract_linear_const_eq_in::<Bn254Fr>(lhs, rhs),
        PrimeId::Bls12_381 => try_extract_linear_const_eq_in::<Bls12_381Fr>(lhs, rhs),
        PrimeId::Goldilocks => try_extract_linear_const_eq_in::<GoldilocksFr>(lhs, rhs),
        _ => None,
    }
}

fn try_extract_linear_const_eq_in<F: FieldBackend>(
    lhs: &CircuitExpr,
    rhs: &CircuitExpr,
) -> Option<(String, FieldConst)> {
    extract_linear_one_way::<F>(lhs, rhs).or_else(|| extract_linear_one_way::<F>(rhs, lhs))
}

fn extract_linear_one_way<F: FieldBackend>(
    expr_side: &CircuitExpr,
    const_side: &CircuitExpr,
) -> Option<(String, FieldConst)> {
    let b = try_fold_const_in::<F>(const_side)?.to_field::<F>()?;
    match expr_side {
        CircuitExpr::Var(name) => Some((name.clone(), FieldConst::from_field(b))),
        CircuitExpr::UnaryOp {
            op: CircuitUnaryOp::Neg,
            operand,
        } => {
            if let CircuitExpr::Var(name) = operand.as_ref() {
                Some((name.clone(), FieldConst::from_field(b.neg())))
            } else {
                None
            }
        }
        CircuitExpr::BinOp { op, lhs, rhs } => match op {
            CircuitBinOp::Mul => {
                if let CircuitExpr::Var(name) = lhs.as_ref() {
                    let k = try_fold_const_in::<F>(rhs)?.to_field::<F>()?;
                    let val = b.div(&k)?; // fails (None) if k == 0
                    Some((name.clone(), FieldConst::from_field(val)))
                } else if let CircuitExpr::Var(name) = rhs.as_ref() {
                    let k = try_fold_const_in::<F>(lhs)?.to_field::<F>()?;
                    let val = b.div(&k)?; // fails (None) if k == 0
                    Some((name.clone(), FieldConst::from_field(val)))
                } else {
                    None
                }
            }
            CircuitBinOp::Add => {
                if let CircuitExpr::Var(name) = lhs.as_ref() {
                    let k = try_fold_const_in::<F>(rhs)?.to_field::<F>()?;
                    Some((name.clone(), FieldConst::from_field(b.sub(&k))))
                } else if let CircuitExpr::Var(name) = rhs.as_ref() {
                    let k = try_fold_const_in::<F>(lhs)?.to_field::<F>()?;
                    Some((name.clone(), FieldConst::from_field(b.sub(&k))))
                } else {
                    None
                }
            }
            CircuitBinOp::Sub => {
                if let CircuitExpr::Var(name) = lhs.as_ref() {
                    let k = try_fold_const_in::<F>(rhs)?.to_field::<F>()?;
                    Some((name.clone(), FieldConst::from_field(b.add(&k))))
                } else if let CircuitExpr::Var(name) = rhs.as_ref() {
                    let k = try_fold_const_in::<F>(lhs)?.to_field::<F>()?;
                    Some((name.clone(), FieldConst::from_field(k.sub(&b))))
                } else {
                    None
                }
            }
            CircuitBinOp::Div => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_fe(fc: FieldConst) -> Option<FieldElement<Bn254Fr>> {
        fc.to_field::<Bn254Fr>()
    }

    #[test]
    fn bls12_381_const_fold_uses_bls12_381_modulus_not_bn254() {
        let neg_one = CircuitExpr::BinOp {
            op: CircuitBinOp::Sub,
            lhs: Box::new(c(0)),
            rhs: Box::new(c(1)),
        };
        let folded_bn = with_active_prime(PrimeId::Bn254, || try_fold_const(&neg_one)).unwrap();
        let folded_bls =
            with_active_prime(PrimeId::Bls12_381, || try_fold_const(&neg_one)).unwrap();
        assert_ne!(
            folded_bn, folded_bls,
            "0 - 1 must fold differently under BN254 vs BLS12-381"
        );
        let bls_fe = folded_bls.to_field::<Bls12_381Fr>().unwrap();
        assert_eq!(
            bls_fe.add(&FieldElement::<Bls12_381Fr>::one()),
            FieldElement::<Bls12_381Fr>::zero(),
            "BLS12-381 folded -1 must satisfy (-1) + 1 == 0 mod p_BLS12_381"
        );

        // `2 * y === 1` linear const extraction must invert 2 mod p_BLS12_381.
        let lhs = CircuitExpr::BinOp {
            op: CircuitBinOp::Mul,
            lhs: Box::new(c(2)),
            rhs: Box::new(CircuitExpr::Var("y".into())),
        };
        let (_, inv2_bls) = with_active_prime(PrimeId::Bls12_381, || {
            try_extract_linear_const_eq(&lhs, &c(1))
        })
        .unwrap();
        let inv2_fe = inv2_bls.to_field::<Bls12_381Fr>().unwrap();
        assert_eq!(
            inv2_fe.mul(&FieldElement::<Bls12_381Fr>::from_u64(2)),
            FieldElement::<Bls12_381Fr>::one(),
        );
    }

    fn c(v: u64) -> CircuitExpr {
        CircuitExpr::Const(FieldConst::from_u64(v))
    }

    fn fc(v: u64) -> FieldConst {
        FieldConst::from_u64(v)
    }

    #[test]
    fn fold_const_leaf() {
        assert_eq!(try_fold_const(&c(42)), Some(fc(42)));
    }

    #[test]
    fn fold_add() {
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Add,
            lhs: Box::new(c(10)),
            rhs: Box::new(c(20)),
        };
        assert_eq!(try_fold_const(&expr), Some(fc(30)));
    }

    #[test]
    fn fold_sub() {
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Sub,
            lhs: Box::new(c(50)),
            rhs: Box::new(c(30)),
        };
        assert_eq!(try_fold_const(&expr), Some(fc(20)));
    }

    #[test]
    fn fold_mul() {
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Mul,
            lhs: Box::new(c(7)),
            rhs: Box::new(c(6)),
        };
        assert_eq!(try_fold_const(&expr), Some(fc(42)));
    }

    #[test]
    fn fold_div() {
        // 42 / 6 = 7 in the field
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Div,
            lhs: Box::new(c(42)),
            rhs: Box::new(c(6)),
        };
        assert_eq!(try_fold_const(&expr), Some(fc(7)));
    }

    #[test]
    fn fold_div_by_zero_is_none() {
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Div,
            lhs: Box::new(c(42)),
            rhs: Box::new(c(0)),
        };
        assert_eq!(try_fold_const(&expr), None);
    }

    #[test]
    fn fold_neg() {
        // -1 in BN254 = p - 1
        let expr = CircuitExpr::UnaryOp {
            op: CircuitUnaryOp::Neg,
            operand: Box::new(c(1)),
        };
        let result = try_fold_const(&expr).unwrap();
        assert!(!result.is_zero());
        // Verify: neg(1) + 1 = 0
        let fe = to_fe(result).unwrap();
        let one = FieldElement::<Bn254Fr>::one();
        assert!(fe.add(&one).is_zero());
    }

    #[test]
    fn fold_pow() {
        // 2^10 = 1024
        let expr = CircuitExpr::Pow {
            base: Box::new(c(2)),
            exp: 10,
        };
        assert_eq!(try_fold_const(&expr), Some(fc(1024)));
    }

    #[test]
    fn fold_nested() {
        // (10 + 20) * 3 = 90
        let add = CircuitExpr::BinOp {
            op: CircuitBinOp::Add,
            lhs: Box::new(c(10)),
            rhs: Box::new(c(20)),
        };
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Mul,
            lhs: Box::new(add),
            rhs: Box::new(c(3)),
        };
        assert_eq!(try_fold_const(&expr), Some(fc(90)));
    }

    #[test]
    fn fold_fails_with_var() {
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Add,
            lhs: Box::new(c(10)),
            rhs: Box::new(CircuitExpr::Var("x".to_string())),
        };
        assert_eq!(try_fold_const(&expr), None);
    }

    #[test]
    fn fold_mux_const_true() {
        let expr = CircuitExpr::Mux {
            cond: Box::new(c(1)),
            if_true: Box::new(c(42)),
            if_false: Box::new(c(99)),
        };
        assert_eq!(try_fold_const(&expr), Some(fc(42)));
    }

    #[test]
    fn fold_mux_const_false() {
        let expr = CircuitExpr::Mux {
            cond: Box::new(c(0)),
            if_true: Box::new(c(42)),
            if_false: Box::new(c(99)),
        };
        assert_eq!(try_fold_const(&expr), Some(fc(99)));
    }

    #[test]
    fn fold_field_div_roundtrip() {
        // a / b * b should = a (in BN254 field)
        let a = FieldElement::<Bn254Fr>::from_u64(12345);
        let b = FieldElement::<Bn254Fr>::from_u64(67890);
        let fc_a = FieldConst::from_field(a);
        let fc_b = FieldConst::from_field(b);

        // a / b
        let div_expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Div,
            lhs: Box::new(CircuitExpr::Const(fc_a)),
            rhs: Box::new(CircuitExpr::Const(fc_b)),
        };
        let quot = try_fold_const(&div_expr).unwrap();

        // (a / b) * b
        let mul_expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Mul,
            lhs: Box::new(CircuitExpr::Const(quot)),
            rhs: Box::new(CircuitExpr::Const(fc_b)),
        };
        assert_eq!(try_fold_const(&mul_expr), Some(fc_a));
    }

    #[test]
    fn fold_sub_wraps_in_field() {
        // 3 - 5 = p - 2 in BN254 (not negative, wraps around)
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Sub,
            lhs: Box::new(c(3)),
            rhs: Box::new(c(5)),
        };
        let result = try_fold_const(&expr).unwrap();
        assert!(!result.is_zero());
        // Verify: (3 - 5) + 5 = 3
        let fe = to_fe(result).unwrap();
        let five = FieldElement::<Bn254Fr>::from_u64(5);
        let three = FieldElement::<Bn254Fr>::from_u64(3);
        assert_eq!(fe.add(&five), three);
    }

    #[test]
    fn loop_var_does_not_fold() {
        // R1″ contract: CircuitExpr::LoopVar(token) must propagate
        // unchanged through const-fold. Folding it would mean iter-N
        // substitution has nothing to rewrite, and every memoized
        // iteration would emit iter-0 values.
        let placeholder = CircuitExpr::LoopVar(7);
        assert_eq!(try_fold_const(&placeholder), None);

        // LoopVar inside an arithmetic expression also fails to fold —
        // the whole tree has to survive substitution.
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Add,
            lhs: Box::new(c(10)),
            rhs: Box::new(CircuitExpr::LoopVar(7)),
        };
        assert_eq!(try_fold_const(&expr), None);

        // Nested: const_fold on a sub-tree without the placeholder
        // should still succeed.
        let foldable_subtree = CircuitExpr::BinOp {
            op: CircuitBinOp::Mul,
            lhs: Box::new(c(3)),
            rhs: Box::new(c(4)),
        };
        assert_eq!(try_fold_const(&foldable_subtree), Some(fc(12)));
    }

    #[test]
    fn fold_large_mul_in_field() {
        // Multiply two large values — result must be mod p, not overflow
        let big = FieldConst::from_decimal_str(
            "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        )
        .unwrap();
        let expr = CircuitExpr::BinOp {
            op: CircuitBinOp::Mul,
            lhs: Box::new(CircuitExpr::Const(big)),
            rhs: Box::new(c(2)),
        };
        let result = try_fold_const(&expr).unwrap();
        // p-1 * 2 = 2p - 2 ≡ -2 mod p, and -2 + 2 = 0
        let fe = to_fe(result).unwrap();
        let two = FieldElement::<Bn254Fr>::from_u64(2);
        assert!(fe.add(&two).is_zero());
    }

    #[test]
    fn fold_rejects_non_boolean_not_and_mux() {
        let not_two = CircuitExpr::UnaryOp {
            op: CircuitUnaryOp::Not,
            operand: Box::new(c(2)),
        };
        assert_eq!(
            try_fold_const(&not_two),
            None,
            "Not(2) must not fold — operand is not boolean"
        );

        let mux_two = CircuitExpr::Mux {
            cond: Box::new(c(2)),
            if_true: Box::new(c(10)),
            if_false: Box::new(c(20)),
        };
        assert_eq!(
            try_fold_const(&mux_two),
            None,
            "Mux(2, 10, 20) must not fold — condition is not boolean"
        );
    }

    #[test]
    fn circom_signal_assign_hint_does_not_leak_const_and_mismatched_const_eq_stays_unsat() {
        // 1. `1 === 0` must NOT be dropped as "both const" — it must emit AssertEq(1, 0).
        let src_unsat = r#"
            pragma circom 2.0.0;
            template Bad() {
                signal input x;
                signal output out;
                out <== x;
                1 === 0;
            }
            component main = Bad();
        "#;
        let compiled = crate::compile_to_prove_ir(src_unsat).expect("compile");
        let has_assert = compiled
            .prove_ir
            .body
            .iter()
            .any(|n| matches!(n, ir_forge::types::CircuitNode::AssertEq { .. }));
        assert!(
            has_assert,
            "mismatched constant constraint `1 === 0` must not be dropped"
        );

        // 2. Unconstrained `t <-- 5` must NOT fold `out <== t` into `Const(5)`.
        let src_hint = r#"
            pragma circom 2.0.0;
            template HintOnly() {
                signal input x;
                signal t;
                signal output out;
                t <-- 5;
                t * 0 === 0;
                out <== t + x;
            }
            component main = HintOnly();
        "#;
        let compiled_hint = crate::compile_to_prove_ir(src_hint).expect("compile");
        let out_let = compiled_hint.prove_ir.body.iter().find_map(|n| match n {
            ir_forge::types::CircuitNode::Let { name, value, .. } if name == "out" => Some(value),
            _ => None,
        });
        match out_let {
            Some(CircuitExpr::BinOp { lhs, .. }) => {
                assert!(
                    matches!(lhs.as_ref(), CircuitExpr::Var(v) if v == "t"),
                    "unconstrained `<--` hint must stay Var(\"t\"), not fold to Const(5); got {lhs:?}"
                );
            }
            other => panic!("expected BinOp for `out <== t + x`, got {other:?}"),
        }
    }
}
