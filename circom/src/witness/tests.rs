use std::collections::HashMap;

use ir_forge::types::{CircuitExpr, FieldConst};
use memory::{Bn254Fr, FieldElement};

use ir_forge::types::CircuitCmpOp;

use super::error::HintFault;
use super::eval::eval_hint;
use super::limbs::{bit_mask_limbs, cmp_limbs, int_div_rem_limbs, shift_right_limbs, signed_cmp};

type Fe = FieldElement<Bn254Fr>;

fn fe(v: u64) -> Fe {
    Fe::from_u64(v)
}

fn make_env(pairs: &[(&str, u64)]) -> HashMap<String, Fe> {
    pairs.iter().map(|(k, v)| (k.to_string(), fe(*v))).collect()
}

#[test]
fn eval_const() {
    let env: HashMap<String, Fe> = HashMap::new();
    let expr = CircuitExpr::Const(FieldConst::from_u64(42));
    assert_eq!(eval_hint(&expr, &env), Ok(fe(42)));
}

#[test]
fn eval_input() {
    let env = make_env(&[("x", 10)]);
    let expr = CircuitExpr::Input("x".to_string());
    assert_eq!(eval_hint(&expr, &env), Ok(fe(10)));
}

#[test]
fn eval_shift_right() {
    let env = make_env(&[("x", 13)]);
    // x >> 1 = 6 (13 = 1101, >> 1 = 110 = 6)
    let expr = CircuitExpr::ShiftR {
        operand: Box::new(CircuitExpr::Input("x".to_string())),
        shift: Box::new(CircuitExpr::Const(FieldConst::from_u64(1))),
        num_bits: 254,
    };
    assert_eq!(eval_hint(&expr, &env), Ok(fe(6)));
}

#[test]
fn eval_bit_and() {
    let env = make_env(&[("x", 13)]);
    // 13 & 1 = 1
    let expr = CircuitExpr::BitAnd {
        lhs: Box::new(CircuitExpr::Input("x".to_string())),
        rhs: Box::new(CircuitExpr::Const(FieldConst::from_u64(1))),
        num_bits: 254,
    };
    assert_eq!(eval_hint(&expr, &env), Ok(fe(1)));
}

#[test]
fn eval_shift_and_mask() {
    let env = make_env(&[("in", 13)]);
    // (in >> 3) & 1 = bit 3 of 13 (1101) = 1
    let expr = CircuitExpr::BitAnd {
        lhs: Box::new(CircuitExpr::ShiftR {
            operand: Box::new(CircuitExpr::Input("in".to_string())),
            shift: Box::new(CircuitExpr::Const(FieldConst::from_u64(3))),
            num_bits: 254,
        }),
        rhs: Box::new(CircuitExpr::Const(FieldConst::from_u64(1))),
        num_bits: 254,
    };
    assert_eq!(eval_hint(&expr, &env), Ok(fe(1)));

    // (in >> 1) & 1 = bit 1 of 13 (1101) = 0
    let expr2 = CircuitExpr::BitAnd {
        lhs: Box::new(CircuitExpr::ShiftR {
            operand: Box::new(CircuitExpr::Input("in".to_string())),
            shift: Box::new(CircuitExpr::Const(FieldConst::from_u64(1))),
            num_bits: 254,
        }),
        rhs: Box::new(CircuitExpr::Const(FieldConst::from_u64(1))),
        num_bits: 254,
    };
    assert_eq!(eval_hint(&expr2, &env), Ok(fe(0)));
}

#[test]
fn eval_arithmetic() {
    let env = make_env(&[("a", 3), ("b", 7)]);
    let expr = CircuitExpr::BinOp {
        op: ir_forge::types::CircuitBinOp::Mul,
        lhs: Box::new(CircuitExpr::Input("a".to_string())),
        rhs: Box::new(CircuitExpr::Input("b".to_string())),
    };
    assert_eq!(eval_hint(&expr, &env), Ok(fe(21)));
}

#[test]
fn shift_right_limbs_basic() {
    assert_eq!(shift_right_limbs([13, 0, 0, 0], 1), [6, 0, 0, 0]);
    assert_eq!(shift_right_limbs([13, 0, 0, 0], 3), [1, 0, 0, 0]);
    assert_eq!(shift_right_limbs([0, 1, 0, 0], 64), [1, 0, 0, 0]);
}

#[test]
fn bit_mask_limbs_basic() {
    assert_eq!(bit_mask_limbs(8), [0xFF, 0, 0, 0]);
    assert_eq!(bit_mask_limbs(64), [u64::MAX, 0, 0, 0]);
    assert_eq!(bit_mask_limbs(1), [1, 0, 0, 0]);
}

// ── Circom `<--` semantics: signed ordering, full-width `\` / `%` ───

fn input(name: &str) -> Box<CircuitExpr> {
    Box::new(CircuitExpr::Input(name.to_string()))
}

fn cmp(op: CircuitCmpOp, lhs: &str, rhs: &str) -> CircuitExpr {
    CircuitExpr::Comparison {
        op,
        lhs: input(lhs),
        rhs: input(rhs),
    }
}

/// `neg29 = p - 29`, `b = 6`, `big = 2^64` (second limb only).
fn signed_env() -> HashMap<String, Fe> {
    let mut env = make_env(&[("b", 6), ("zero", 0), ("five", 5)]);
    env.insert("neg29".into(), Fe::zero().sub(&fe(29)));
    env.insert("neg6".into(), Fe::zero().sub(&fe(6)));
    env.insert("big".into(), Fe::from_canonical([0, 1, 0, 0]));
    env
}

#[test]
fn relational_operators_compare_signed_values() {
    let env = signed_env();
    use CircuitCmpOp::{Ge, Gt, Le, Lt};
    // (lhs, op, rhs, expected): `p - 29` is `-29`.
    let cases = [
        ("neg29", Lt, "b", 1),
        ("neg29", Le, "b", 1),
        ("neg29", Gt, "b", 0),
        ("neg29", Ge, "b", 0),
        ("b", Gt, "neg29", 1),
        ("b", Ge, "neg29", 1),
        ("b", Lt, "neg29", 0),
        ("b", Le, "neg29", 0),
        // Both negative: -29 < -6.
        ("neg29", Lt, "neg6", 1),
        ("neg6", Lt, "neg29", 0),
        ("neg6", Ge, "neg29", 1),
        // Zero is non-negative.
        ("neg29", Lt, "zero", 1),
        ("zero", Le, "zero", 1),
        ("zero", Lt, "zero", 0),
        // Multi-limb magnitudes order by the HIGH limb: 2^64 > 5.
        ("big", Gt, "five", 1),
        ("big", Lt, "five", 0),
        ("five", Lt, "big", 1),
    ];
    for (lhs, op, rhs, want) in cases {
        assert_eq!(
            eval_hint(&cmp(op, lhs, rhs), &env),
            Ok(fe(want)),
            "{lhs} {op:?} {rhs}"
        );
    }
}

#[test]
fn signed_cmp_splits_the_field_at_half() {
    // half = (p - 1) / 2 is the largest non-negative value.
    let half = Fe::zero().sub(&fe(1)).div(&fe(2)).unwrap();
    let above = half.add(&fe(1));
    assert!(signed_cmp(&fe(0), &half).is_lt());
    assert!(
        signed_cmp(&above, &fe(0)).is_lt(),
        "half + 1 is the most negative value"
    );
    assert!(signed_cmp(&above, &half).is_lt());
    assert!(signed_cmp(&half, &half).is_eq());
    assert!(cmp_limbs(&[0, 1, 0, 0], &[5, 0, 0, 0]).is_gt());
}

#[test]
fn int_div_and_mod_cover_the_whole_field() {
    let env = signed_env();
    let div = |l: &str, r: &str| CircuitExpr::IntDiv {
        lhs: input(l),
        rhs: input(r),
        max_bits: 254,
    };
    let rem = |l: &str, r: &str| CircuitExpr::IntMod {
        lhs: input(l),
        rhs: input(r),
        max_bits: 254,
    };
    let neg29 = env["neg29"];
    // (p - 29) = 6 * q + 2 on BN254.
    let q = eval_hint(&div("neg29", "b"), &env).expect("multi-limb quotient");
    let r = eval_hint(&rem("neg29", "b"), &env).expect("multi-limb remainder");
    assert_eq!(r, fe(2));
    assert_eq!(q.mul(&fe(6)).add(&r), neg29);
    // Divisor above the dividend, both multi-limb.
    assert_eq!(eval_hint(&div("big", "neg29"), &env), Ok(fe(0)));
    assert_eq!(eval_hint(&rem("big", "neg29"), &env), Ok(env["big"]));
    // (p - 6) / (p - 29) = 1 remainder 23.
    assert_eq!(eval_hint(&div("neg6", "neg29"), &env), Ok(fe(1)));
    assert_eq!(eval_hint(&rem("neg6", "neg29"), &env), Ok(fe(23)));
    // Small operands keep the exact u64 result.
    assert_eq!(eval_hint(&div("b", "five"), &env), Ok(fe(1)));
    assert_eq!(eval_hint(&rem("b", "five"), &env), Ok(fe(1)));
}

#[test]
fn int_div_by_zero_is_a_hard_fault_not_a_skip() {
    let env = signed_env();
    for expr in [
        CircuitExpr::IntDiv {
            lhs: input("b"),
            rhs: input("zero"),
            max_bits: 254,
        },
        CircuitExpr::IntMod {
            lhs: input("neg29"),
            rhs: input("zero"),
            max_bits: 254,
        },
    ] {
        assert_eq!(eval_hint(&expr, &env), Err(HintFault::IntDivByZero));
    }
    assert_eq!(int_div_rem_limbs([7, 0, 0, 0], [0; 4]), None);
    // An unknown operand is still merely unevaluable.
    let missing = CircuitExpr::IntDiv {
        lhs: input("nope"),
        rhs: input("zero"),
        max_bits: 254,
    };
    assert_eq!(eval_hint(&missing, &env), Err(HintFault::Unevaluable));
    // A lazily skipped branch does not fault.
    let guarded = CircuitExpr::Mux {
        cond: input("zero"),
        if_true: Box::new(CircuitExpr::IntDiv {
            lhs: input("b"),
            rhs: input("zero"),
            max_bits: 254,
        }),
        if_false: input("five"),
    };
    assert_eq!(eval_hint(&guarded, &env), Ok(fe(5)));
}
