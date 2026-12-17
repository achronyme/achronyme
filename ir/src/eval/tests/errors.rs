use std::collections::HashMap;

use super::fe;
use crate::eval::{evaluate, EvalError};
use crate::types::{Instruction, IrProgram, Visibility};
use memory::FieldElement;

// ================================================================
// Educational error message tests
// ================================================================

#[test]
fn error_div_by_zero_shows_variable_names() {
    let mut p = IrProgram::new();
    let x = p.fresh_var();
    p.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: Visibility::Public,
    });
    p.set_name(x, "x".into());
    let y = p.fresh_var();
    p.push(Instruction::Input {
        result: y,
        name: "y".into(),
        visibility: Visibility::Witness,
    });
    p.set_name(y, "y".into());
    let r = p.fresh_var();
    p.push(Instruction::Div {
        result: r,
        lhs: x,
        rhs: y,
    });

    let mut inputs = HashMap::new();
    inputs.insert("x".into(), fe(42));
    inputs.insert("y".into(), FieldElement::ZERO);

    let err = evaluate(&p, &inputs).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("'x'"), "should mention dividend name: {msg}");
    assert!(msg.contains("'y'"), "should mention divisor name: {msg}");
    assert!(msg.contains("which is 0"), "should explain zero: {msg}");
}

#[test]
fn error_assert_eq_shows_names_and_values() {
    let mut p = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: Visibility::Public,
    });
    p.set_name(a, "a".into());
    let b = p.fresh_var();
    p.push(Instruction::Input {
        result: b,
        name: "b".into(),
        visibility: Visibility::Witness,
    });
    p.set_name(b, "b".into());
    let r = p.fresh_var();
    p.push(Instruction::AssertEq {
        result: r,
        lhs: a,
        rhs: b,
        message: None,
    });

    let mut inputs = HashMap::new();
    inputs.insert("a".into(), fe(42));
    inputs.insert("b".into(), fe(99));

    let err = evaluate(&p, &inputs).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("'a'"), "should mention lhs name: {msg}");
    assert!(msg.contains("'b'"), "should mention rhs name: {msg}");
    assert!(msg.contains("42"), "should show lhs value: {msg}");
    assert!(msg.contains("99"), "should show rhs value: {msg}");
}

#[test]
fn error_range_check_shows_name_value_max() {
    let mut p = IrProgram::new();
    let x = p.fresh_var();
    p.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: Visibility::Public,
    });
    p.set_name(x, "x".into());
    let r = p.fresh_var();
    p.push(Instruction::RangeCheck {
        result: r,
        operand: x,
        bits: 8,
    });

    let mut inputs = HashMap::new();
    inputs.insert("x".into(), fe(300));

    let err = evaluate(&p, &inputs).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("'x'"), "should mention variable name: {msg}");
    assert!(msg.contains("300"), "should show the value: {msg}");
    assert!(msg.contains("255"), "should show max value: {msg}");
}

#[test]
fn error_mux_non_boolean_shows_name_and_value() {
    let mut p = IrProgram::new();
    let cond = p.fresh_var();
    p.push(Instruction::Input {
        result: cond,
        name: "cond".into(),
        visibility: Visibility::Witness,
    });
    p.set_name(cond, "cond".into());
    let t = p.fresh_var();
    p.push(Instruction::Const {
        result: t,
        value: fe(10),
    });
    let f = p.fresh_var();
    p.push(Instruction::Const {
        result: f,
        value: fe(20),
    });
    let r = p.fresh_var();
    p.push(Instruction::Mux {
        result: r,
        cond,
        if_true: t,
        if_false: f,
    });

    let mut inputs = HashMap::new();
    inputs.insert("cond".into(), fe(5));

    let err = evaluate(&p, &inputs).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("'cond'"),
        "should mention condition name: {msg}"
    );
    assert!(msg.contains("5"), "should show the value: {msg}");
    assert!(msg.contains("boolean"), "should mention boolean: {msg}");
}

// ================================================================
// int_div / int_mod: same verdict as the constraint systems
// ================================================================

/// `op(a, b, max_bits)` over two witness inputs.
fn divmod_program(int_div: bool, max_bits: u32) -> (IrProgram, crate::types::SsaVar) {
    let mut p = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: Visibility::Witness,
    });
    p.set_name(a, "a".into());
    let b = p.fresh_var();
    p.push(Instruction::Input {
        result: b,
        name: "b".into(),
        visibility: Visibility::Witness,
    });
    p.set_name(b, "b".into());
    let r = p.fresh_var();
    p.push(if int_div {
        Instruction::IntDiv {
            result: r,
            lhs: a,
            rhs: b,
            max_bits,
        }
    } else {
        Instruction::IntMod {
            result: r,
            lhs: a,
            rhs: b,
            max_bits,
        }
    });
    (p, r)
}

fn eval_divmod(
    int_div: bool,
    a: FieldElement,
    b: FieldElement,
    max_bits: u32,
) -> Result<FieldElement, Box<EvalError>> {
    let (p, r) = divmod_program(int_div, max_bits);
    let mut inputs = HashMap::new();
    inputs.insert("a".to_string(), a);
    inputs.insert("b".to_string(), b);
    evaluate(&p, &inputs).map(|values| values[&r])
}

#[test]
fn int_divmod_by_zero_is_a_division_by_zero() {
    for int_div in [true, false] {
        let err = eval_divmod(int_div, fe(10), fe(0), 8).unwrap_err();
        assert!(
            matches!(*err, EvalError::DivisionByZero { .. }),
            "got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "division by zero when dividing 'a' by 'b' (which is 0)"
        );
        // 0 / 0 is no exception.
        let err = eval_divmod(int_div, fe(0), fe(0), 8).unwrap_err();
        assert!(matches!(*err, EvalError::DivisionByZero { .. }));
    }
}

#[test]
fn int_divmod_within_bounds() {
    assert_eq!(eval_divmod(true, fe(10), fe(3), 4).unwrap(), fe(3));
    assert_eq!(eval_divmod(false, fe(10), fe(3), 4).unwrap(), fe(1));
    assert_eq!(eval_divmod(true, fe(0), fe(3), 4).unwrap(), fe(0));
    // Largest quotient and remainder that fit in 4 bits.
    assert_eq!(eval_divmod(true, fe(15), fe(1), 4).unwrap(), fe(15));
    assert_eq!(eval_divmod(false, fe(31), fe(16), 4).unwrap(), fe(15));
}

/// The dividend is not range-checked: it is pinned by `b * q + r = a`.
#[test]
fn int_divmod_accepts_a_wide_dividend() {
    // 200 = 15 * 13 + 5, with 200 >= 2^4.
    assert_eq!(eval_divmod(true, fe(200), fe(15), 4).unwrap(), fe(13));
    assert_eq!(eval_divmod(false, fe(200), fe(15), 4).unwrap(), fe(5));
}

#[test]
fn int_divmod_rejects_an_oversized_quotient() {
    for int_div in [true, false] {
        // 48 / 3 = 16 does not fit in 4 bits.
        let err = eval_divmod(int_div, fe(48), fe(3), 4).unwrap_err();
        assert!(
            matches!(
                *err,
                EvalError::IntDivModOutOfRange {
                    what: "quotient",
                    max_bits: 4,
                    value,
                    ..
                } if value == fe(16)
            ),
            "got {err:?}"
        );
        let op = if int_div { "int_div" } else { "int_mod" };
        assert_eq!(
            err.to_string(),
            format!("{op} failed: quotient (value 16) does not fit in 4 bits")
        );
    }
}

#[test]
fn int_divmod_rejects_an_oversized_remainder() {
    for int_div in [true, false] {
        // 20 = 33 * 0 + 20: the remainder does not fit in 4 bits.
        let err = eval_divmod(int_div, fe(20), fe(33), 4).unwrap_err();
        assert!(
            matches!(
                *err,
                EvalError::IntDivModOutOfRange {
                    what: "remainder",
                    value,
                    ..
                } if value == fe(20)
            ),
            "got {err:?}"
        );
    }
}

/// The constraint systems bound the divisor through `b - r - 1`, which
/// must fit in `max_bits` bits.
#[test]
fn int_divmod_rejects_an_oversized_divisor() {
    for int_div in [true, false] {
        // 3 = 40 * 0 + 3, and 40 - 3 - 1 = 36 does not fit in 4 bits.
        let err = eval_divmod(int_div, fe(3), fe(40), 4).unwrap_err();
        assert!(
            matches!(
                *err,
                EvalError::IntDivModOutOfRange {
                    what: "divisor",
                    value,
                    ..
                } if value == fe(40)
            ),
            "got {err:?}"
        );
        let op = if int_div { "int_div" } else { "int_mod" };
        assert_eq!(
            err.to_string(),
            format!("{op} failed: divisor 'b' (value 40) is too large for max_bits = 4")
        );
        // A divisor of 2^max_bits and above is accepted when
        // `b - r - 1` still fits: 10 = 16 * 0 + 10, 16 - 10 - 1 = 5.
        let expected = if int_div { fe(0) } else { fe(10) };
        assert_eq!(eval_divmod(int_div, fe(10), fe(16), 4).unwrap(), expected);
    }
}
