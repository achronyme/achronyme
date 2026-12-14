use ir::passes::const_fold;
use ir::types::{Instruction, IrProgram};
use memory::FieldElement;

#[test]
fn const_fold_not_zero() {
    let mut p: IrProgram = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Const {
        result: a,
        value: FieldElement::ZERO,
    });
    let b = p.fresh_var();
    p.push(Instruction::Not {
        result: b,
        operand: a,
    });

    const_fold::constant_fold(&mut p);

    if let Instruction::Const { value, .. } = &p.instructions()[1] {
        assert_eq!(*value, FieldElement::ONE, "!0 should be 1");
    } else {
        panic!("expected Const after folding Not(0)");
    }
}

#[test]
fn const_fold_not_one() {
    let mut p: IrProgram = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Const {
        result: a,
        value: FieldElement::ONE,
    });
    let b = p.fresh_var();
    p.push(Instruction::Not {
        result: b,
        operand: a,
    });

    const_fold::constant_fold(&mut p);

    if let Instruction::Const { value, .. } = &p.instructions()[1] {
        assert!(value.is_zero(), "!1 should be 0");
    } else {
        panic!("expected Const after folding Not(1)");
    }
}

#[test]
fn const_fold_and_short_circuit_requires_boolean_other_operand() {
    let mut p: IrProgram = IrProgram::new();
    let zero = p.fresh_var();
    p.push(Instruction::Const {
        result: zero,
        value: FieldElement::ZERO,
    });
    let two = p.fresh_var();
    p.push(Instruction::Const {
        result: two,
        value: FieldElement::from_u64(2),
    });
    let x = p.fresh_var();
    p.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: ir::Visibility::Witness,
    });
    let y = p.fresh_var();
    p.push(Instruction::Input {
        result: y,
        name: "y".into(),
        visibility: ir::Visibility::Witness,
    });
    let cmp = p.fresh_var();
    p.push(Instruction::IsEq {
        result: cmp,
        lhs: x,
        rhs: y,
    });
    // 0 && witness must NOT fold (would drop `x * (1 - x) = 0`)
    let and_witness = p.fresh_var();
    p.push(Instruction::And {
        result: and_witness,
        lhs: zero,
        rhs: x,
    });
    // 0 && Const(2) must NOT fold (Const(2) is non-boolean -> UNSAT in R1CS)
    let and_nonbool_const = p.fresh_var();
    p.push(Instruction::And {
        result: and_nonbool_const,
        lhs: zero,
        rhs: two,
    });
    // 0 && IsEq(x, y) safely folds to 0 because IsEq is unconditionally boolean
    let and_bool = p.fresh_var();
    p.push(Instruction::And {
        result: and_bool,
        lhs: zero,
        rhs: cmp,
    });

    const_fold::constant_fold(&mut p);

    assert!(
        matches!(&p.instructions()[5], Instruction::And { .. }),
        "0 && raw_witness must NOT fold"
    );
    assert!(
        matches!(&p.instructions()[6], Instruction::And { .. }),
        "0 && Const(2) must NOT fold"
    );
    assert!(
        matches!(&p.instructions()[7], Instruction::Const { value, .. } if value.is_zero()),
        "0 && IsEq(x, y) should fold to Const(0)"
    );
}

#[test]
fn const_fold_or_short_circuit_requires_boolean_other_operand() {
    let mut p: IrProgram = IrProgram::new();
    let one = p.fresh_var();
    p.push(Instruction::Const {
        result: one,
        value: FieldElement::ONE,
    });
    let two = p.fresh_var();
    p.push(Instruction::Const {
        result: two,
        value: FieldElement::from_u64(2),
    });
    let x = p.fresh_var();
    p.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: ir::Visibility::Witness,
    });
    let y = p.fresh_var();
    p.push(Instruction::Input {
        result: y,
        name: "y".into(),
        visibility: ir::Visibility::Witness,
    });
    let cmp = p.fresh_var();
    p.push(Instruction::IsEq {
        result: cmp,
        lhs: x,
        rhs: y,
    });
    let or_witness = p.fresh_var();
    p.push(Instruction::Or {
        result: or_witness,
        lhs: one,
        rhs: x,
    });
    let or_nonbool_const = p.fresh_var();
    p.push(Instruction::Or {
        result: or_nonbool_const,
        lhs: one,
        rhs: two,
    });
    let or_bool = p.fresh_var();
    p.push(Instruction::Or {
        result: or_bool,
        lhs: one,
        rhs: cmp,
    });

    const_fold::constant_fold(&mut p);

    assert!(
        matches!(&p.instructions()[5], Instruction::Or { .. }),
        "1 || raw_witness must NOT fold"
    );
    assert!(
        matches!(&p.instructions()[6], Instruction::Or { .. }),
        "1 || Const(2) must NOT fold"
    );
    assert!(
        matches!(&p.instructions()[7], Instruction::Const { value, .. } if *value == FieldElement::ONE),
        "1 || IsEq(x, y) should fold to Const(1)"
    );
}

#[test]
fn const_fold_bounded_cmp_rejects_out_of_range_constants() {
    let mut p: IrProgram = IrProgram::new();
    let big = p.fresh_var();
    p.push(Instruction::Const {
        result: big,
        value: FieldElement::from_u64(300),
    });
    let small = p.fresh_var();
    p.push(Instruction::Const {
        result: small,
        value: FieldElement::from_u64(10),
    });
    // 300 >= 2^8 -> out of range for 8-bit bounded comparison, must NOT fold
    let bad_lt = p.fresh_var();
    p.push(Instruction::IsLtBounded {
        result: bad_lt,
        lhs: big,
        rhs: small,
        bitwidth: 8,
    });
    // bitwidth 253 > BN254 safe cap 252 -> must NOT fold
    let bad_width = p.fresh_var();
    p.push(Instruction::IsLeBounded {
        result: bad_width,
        lhs: small,
        rhs: small,
        bitwidth: 253,
    });
    // In-range 10 < 300 with bitwidth 16 -> safely folds to 1
    let ok_lt = p.fresh_var();
    p.push(Instruction::IsLtBounded {
        result: ok_lt,
        lhs: small,
        rhs: big,
        bitwidth: 16,
    });

    const_fold::constant_fold(&mut p);

    assert!(
        matches!(&p.instructions()[2], Instruction::IsLtBounded { .. }),
        "IsLtBounded(300, 10, 8) must NOT fold"
    );
    assert!(
        matches!(&p.instructions()[3], Instruction::IsLeBounded { .. }),
        "IsLeBounded with bitwidth 253 must NOT fold on BN254"
    );
    assert!(
        matches!(&p.instructions()[4], Instruction::Const { value, .. } if *value == FieldElement::ONE),
        "in-range IsLtBounded(10, 300, 16) should fold to 1"
    );
}

#[test]
fn const_fold_is_eq_same() {
    let mut p: IrProgram = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Const {
        result: a,
        value: FieldElement::from_u64(42),
    });
    let b = p.fresh_var();
    p.push(Instruction::Const {
        result: b,
        value: FieldElement::from_u64(42),
    });
    let c = p.fresh_var();
    p.push(Instruction::IsEq {
        result: c,
        lhs: a,
        rhs: b,
    });

    const_fold::constant_fold(&mut p);

    if let Instruction::Const { value, .. } = &p.instructions()[2] {
        assert_eq!(*value, FieldElement::ONE, "42 == 42 should be 1");
    } else {
        panic!("expected Const(1) for 42 == 42");
    }
}

#[test]
fn const_fold_is_eq_different() {
    let mut p: IrProgram = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Const {
        result: a,
        value: FieldElement::from_u64(42),
    });
    let b = p.fresh_var();
    p.push(Instruction::Const {
        result: b,
        value: FieldElement::from_u64(99),
    });
    let c = p.fresh_var();
    p.push(Instruction::IsEq {
        result: c,
        lhs: a,
        rhs: b,
    });

    const_fold::constant_fold(&mut p);

    if let Instruction::Const { value, .. } = &p.instructions()[2] {
        assert!(value.is_zero(), "42 == 99 should be 0");
    } else {
        panic!("expected Const(0) for 42 == 99");
    }
}

#[test]
fn const_fold_is_neq() {
    let mut p: IrProgram = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Const {
        result: a,
        value: FieldElement::from_u64(5),
    });
    let b = p.fresh_var();
    p.push(Instruction::Const {
        result: b,
        value: FieldElement::from_u64(10),
    });
    let c = p.fresh_var();
    p.push(Instruction::IsNeq {
        result: c,
        lhs: a,
        rhs: b,
    });

    const_fold::constant_fold(&mut p);

    if let Instruction::Const { value, .. } = &p.instructions()[2] {
        assert_eq!(*value, FieldElement::ONE, "5 != 10 should be 1");
    } else {
        panic!("expected Const(1) for 5 != 10");
    }
}

#[test]
fn const_fold_and_both_true() {
    let mut p: IrProgram = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Const {
        result: a,
        value: FieldElement::ONE,
    });
    let b = p.fresh_var();
    p.push(Instruction::Const {
        result: b,
        value: FieldElement::ONE,
    });
    let c = p.fresh_var();
    p.push(Instruction::And {
        result: c,
        lhs: a,
        rhs: b,
    });

    const_fold::constant_fold(&mut p);

    if let Instruction::Const { value, .. } = &p.instructions()[2] {
        assert_eq!(*value, FieldElement::ONE, "1 && 1 should be 1");
    } else {
        panic!("expected Const(1) for 1 && 1");
    }
}

#[test]
fn const_fold_or_both_false() {
    let mut p: IrProgram = IrProgram::new();
    let a = p.fresh_var();
    p.push(Instruction::Const {
        result: a,
        value: FieldElement::ZERO,
    });
    let b = p.fresh_var();
    p.push(Instruction::Const {
        result: b,
        value: FieldElement::ZERO,
    });
    let c = p.fresh_var();
    p.push(Instruction::Or {
        result: c,
        lhs: a,
        rhs: b,
    });

    const_fold::constant_fold(&mut p);

    if let Instruction::Const { value, .. } = &p.instructions()[2] {
        assert!(value.is_zero(), "0 || 0 should be 0");
    } else {
        panic!("expected Const(0) for 0 || 0");
    }
}

// ============================================================================
// DCE — New operators (conservative)
// ============================================================================
