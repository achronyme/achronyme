use std::collections::HashMap;

use ir::passes::bool_prop::compute_proven_boolean;
use ir::types::{Instruction, IrProgram, Visibility};
use memory::{Bn254Fr, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;
use zkc::witness::WitnessGenerator;

// ============================================================================
// Unit tests for compute_proven_boolean
// ============================================================================

#[test]
fn bool_prop_const_0_1_are_boolean() {
    let mut p = IrProgram::<Bn254Fr>::new();
    let c0 = p.fresh_var();
    p.push(Instruction::Const {
        result: c0,
        value: FieldElement::ZERO,
    });
    let c1 = p.fresh_var();
    p.push(Instruction::Const {
        result: c1,
        value: FieldElement::ONE,
    });
    let c42 = p.fresh_var();
    p.push(Instruction::Const {
        result: c42,
        value: FieldElement::from_u64(42),
    });

    let set = compute_proven_boolean(&p);
    assert!(set.contains(&c0));
    assert!(set.contains(&c1));
    assert!(!set.contains(&c42));
}

#[test]
fn bool_prop_is_eq_result_boolean() {
    let mut p = IrProgram::<Bn254Fr>::new();
    let a = p.fresh_var();
    p.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: Visibility::Witness,
    });
    let b = p.fresh_var();
    p.push(Instruction::Input {
        result: b,
        name: "b".into(),
        visibility: Visibility::Witness,
    });
    let eq = p.fresh_var();
    p.push(Instruction::IsEq {
        result: eq,
        lhs: a,
        rhs: b,
    });

    let set = compute_proven_boolean(&p);
    assert!(set.contains(&eq));
    assert!(!set.contains(&a));
    assert!(!set.contains(&b));
}

#[test]
fn bool_prop_not_of_boolean() {
    let mut p = IrProgram::<Bn254Fr>::new();
    let a = p.fresh_var();
    p.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: Visibility::Witness,
    });
    let b = p.fresh_var();
    p.push(Instruction::Input {
        result: b,
        name: "b".into(),
        visibility: Visibility::Witness,
    });
    let eq = p.fresh_var();
    p.push(Instruction::IsEq {
        result: eq,
        lhs: a,
        rhs: b,
    });
    // Not(boolean) → boolean
    let not_eq = p.fresh_var();
    p.push(Instruction::Not {
        result: not_eq,
        operand: eq,
    });

    let set = compute_proven_boolean(&p);
    assert!(set.contains(&not_eq));

    // Not(witness) → NOT boolean
    let not_a = p.fresh_var();
    p.push(Instruction::Not {
        result: not_a,
        operand: a,
    });
    let set2 = compute_proven_boolean(&p);
    assert!(!set2.contains(&not_a));
}

#[test]
fn bool_prop_and_of_booleans() {
    let mut p = IrProgram::<Bn254Fr>::new();
    let a = p.fresh_var();
    p.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: Visibility::Witness,
    });
    let b = p.fresh_var();
    p.push(Instruction::Input {
        result: b,
        name: "b".into(),
        visibility: Visibility::Witness,
    });
    let c = p.fresh_var();
    p.push(Instruction::Input {
        result: c,
        name: "c".into(),
        visibility: Visibility::Witness,
    });
    let eq = p.fresh_var();
    p.push(Instruction::IsEq {
        result: eq,
        lhs: a,
        rhs: b,
    });
    let lt = p.fresh_var();
    p.push(Instruction::IsLt {
        result: lt,
        lhs: a,
        rhs: c,
    });

    // And(boolean, boolean) → boolean
    let and_bool = p.fresh_var();
    p.push(Instruction::And {
        result: and_bool,
        lhs: eq,
        rhs: lt,
    });
    let set = compute_proven_boolean(&p);
    assert!(set.contains(&and_bool));

    // And(boolean, witness) → NOT boolean
    let and_mixed = p.fresh_var();
    p.push(Instruction::And {
        result: and_mixed,
        lhs: eq,
        rhs: a,
    });
    let set2 = compute_proven_boolean(&p);
    assert!(!set2.contains(&and_mixed));
}

// ============================================================================
// Integration: constraint count reduction
// ============================================================================

/// Builder for the hand-written IR the reduction tests feed the backends.
///
/// ProveIR desugars source-level `!` / `&&` before the IR reaches the
/// backends (and skips operand checks it can already type as Bool), so the
/// `Not` / `And` / `Assert` instructions whose boolean-enforcement cost
/// `bool_prop` removes are built directly here.
struct BoolProg(IrProgram<Bn254Fr>);

impl BoolProg {
    fn new() -> Self {
        Self(IrProgram::new())
    }

    fn witness(&mut self, name: &str) -> ir::SsaVar {
        let v = self.0.fresh_var();
        self.0.push(Instruction::Input {
            result: v,
            name: name.into(),
            visibility: Visibility::Witness,
        });
        v
    }

    fn is_eq(&mut self, lhs: ir::SsaVar, rhs: ir::SsaVar) -> ir::SsaVar {
        let result = self.0.fresh_var();
        self.0.push(Instruction::IsEq { result, lhs, rhs });
        result
    }

    fn not(&mut self, operand: ir::SsaVar) -> ir::SsaVar {
        let result = self.0.fresh_var();
        self.0.push(Instruction::Not { result, operand });
        result
    }

    fn and(&mut self, lhs: ir::SsaVar, rhs: ir::SsaVar) -> ir::SsaVar {
        let result = self.0.fresh_var();
        self.0.push(Instruction::And { result, lhs, rhs });
        result
    }

    fn assert(&mut self, operand: ir::SsaVar) {
        let result = self.0.fresh_var();
        self.0.push(Instruction::Assert {
            result,
            operand,
            message: None,
        });
    }
}

/// `let eq = x == y; let neg = !eq; assert(neg)`
fn not_of_is_eq_program() -> IrProgram<Bn254Fr> {
    let mut p = BoolProg::new();
    let x = p.witness("x");
    let y = p.witness("y");
    let eq = p.is_eq(x, y);
    let neg = p.not(eq);
    p.assert(neg);
    p.0
}

/// Helper: compile IR with and without bool_prop, return constraint counts.
fn constraint_counts_with_without(
    program: &IrProgram<Bn254Fr>,
    inputs: &[(&str, u64)],
) -> (usize, usize) {
    // Without bool_prop
    let mut compiler_no = R1CSCompiler::<Bn254Fr>::new();
    compiler_no.compile_ir(program).unwrap();
    let count_without = compiler_no.cs.num_constraints();

    // With bool_prop
    let proven = compute_proven_boolean(program);
    let mut compiler_yes = R1CSCompiler::<Bn254Fr>::new();
    compiler_yes.set_proven_boolean(proven);
    compiler_yes.compile_ir(program).unwrap();
    let count_with = compiler_yes.cs.num_constraints();

    // Verify the optimized circuit still passes
    let input_map: HashMap<String, FieldElement> = inputs
        .iter()
        .map(|(n, v)| (n.to_string(), FieldElement::from_u64(*v)))
        .collect();
    let wg = WitnessGenerator::from_compiler(&compiler_yes);
    let witness = wg.generate(&input_map).unwrap();
    compiler_yes.cs.verify(&witness).unwrap();

    (count_without, count_with)
}

#[test]
fn bool_prop_reduces_not_constraints() {
    // assert(!(x == y)): without bool_prop = 2 (IsEq) + 1 (Not bool) + 2 (Assert) = 5
    // with bool_prop: IsEq result is proven boolean, Not skips check = 4
    let (without, with) =
        constraint_counts_with_without(&not_of_is_eq_program(), &[("x", 3), ("y", 5)]);
    assert!(
        with < without,
        "bool_prop should reduce constraints: without={without}, with={with}"
    );
    // Without bool_prop: 2 (IsEq) + 1 (Not bool) + 1 (Assert eq1; neg already bool_enforced) = 4
    // With bool_prop: IsEq result is proven boolean, Not skips its check = 3
    assert_eq!(without - with, 1, "expected 1 fewer constraint");
    assert_eq!(with, 3, "expected 3 constraints with bool_prop");
}

#[test]
fn bool_prop_reduces_and_constraints() {
    // assert((x == y) && (a == b)):
    // Without: 2 (IsEq) + 2 (IsEq) + 2 (And bool checks) + 1 (And mul) + 2 (Assert) = 9
    // With: both operands of And are proven boolean → skip 2 checks = 7
    // Also Assert operand is proven boolean → skip 1 more = 6? No, And result is also
    // proven boolean since both inputs are, so Assert skips its check = saved 3
    let mut p = BoolProg::new();
    let (x, y, a, b) = (
        p.witness("x"),
        p.witness("y"),
        p.witness("a"),
        p.witness("b"),
    );
    let eq1 = p.is_eq(x, y);
    let eq2 = p.is_eq(a, b);
    let both = p.and(eq1, eq2);
    p.assert(both);
    let (without, with) =
        constraint_counts_with_without(&p.0, &[("x", 3), ("y", 3), ("a", 7), ("b", 7)]);
    assert!(
        with < without,
        "bool_prop should reduce constraints: without={without}, with={with}"
    );
    // Without bool_prop: 2 (IsEq) + 2 (IsEq) + 2 (And bool) + 1 (And mul) + 1 (Assert; both bool_enforced) = 8
    // With bool_prop: And skips 2 bool checks = 6
    assert_eq!(without - with, 2, "expected 2 fewer constraints");
    assert_eq!(with, 6, "expected 6 constraints with bool_prop");
}

#[test]
fn bool_prop_plonkish_reduces_rows() {
    use zkc::plonkish_backend::{PlonkishCompiler, PlonkishWitnessGenerator};

    let program = not_of_is_eq_program();

    // Without bool_prop
    let mut compiler_no = PlonkishCompiler::<Bn254Fr>::new();
    compiler_no.compile_ir(&program).unwrap();
    let rows_without = compiler_no.num_circuit_rows();

    // With bool_prop
    let proven = compute_proven_boolean(&program);
    let mut compiler_yes = PlonkishCompiler::<Bn254Fr>::new();
    compiler_yes.set_proven_boolean(proven);
    compiler_yes.compile_ir(&program).unwrap();
    let rows_with = compiler_yes.num_circuit_rows();

    assert!(
        rows_with < rows_without,
        "bool_prop should reduce plonkish rows: without={rows_without}, with={rows_with}"
    );

    // Verify optimized circuit still passes
    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::from_u64(3));
    inputs.insert("y".to_string(), FieldElement::from_u64(5));
    let wg = PlonkishWitnessGenerator::from_compiler(&compiler_yes);
    wg.generate(&inputs, &mut compiler_yes.system.assignments)
        .unwrap();
    compiler_yes.system.verify().unwrap();
}

// ============================================================================
// bool_prop: RangeCheck(x, 1) and Assert recognition
// ============================================================================

#[test]
fn bool_prop_range_check_1_bit_is_boolean() {
    let mut p = IrProgram::<Bn254Fr>::new();
    let a = p.fresh_var();
    p.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: Visibility::Witness,
    });
    let rc = p.fresh_var();
    p.push(Instruction::RangeCheck {
        result: rc,
        operand: a,
        bits: 1,
    });

    let set = compute_proven_boolean(&p);
    assert!(
        set.contains(&rc),
        "RangeCheck(x, 1) result should be proven boolean"
    );
    assert!(
        set.contains(&a),
        "RangeCheck(x, 1) unconditionally constrains its operand to {{0, 1}}"
    );

    // RangeCheck with bits > 1 on an independent input should NOT be boolean
    let b = p.fresh_var();
    p.push(Instruction::Input {
        result: b,
        name: "b".into(),
        visibility: Visibility::Witness,
    });
    let rc8 = p.fresh_var();
    p.push(Instruction::RangeCheck {
        result: rc8,
        operand: b,
        bits: 8,
    });
    let set2 = compute_proven_boolean(&p);
    assert!(
        !set2.contains(&rc8),
        "RangeCheck(x, 8) should NOT be boolean"
    );
    assert!(
        !set2.contains(&b),
        "RangeCheck(x, 8) operand should NOT be boolean"
    );
}

#[test]
fn bool_prop_assert_marks_operand_boolean() {
    let mut p = IrProgram::<Bn254Fr>::new();
    let a = p.fresh_var();
    p.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: Visibility::Witness,
    });
    let assert_r = p.fresh_var();
    p.push(Instruction::Assert {
        result: assert_r,
        operand: a,
        message: None,
    });

    let set = compute_proven_boolean(&p);
    assert!(set.contains(&a), "Assert operand should be proven boolean");
    assert!(
        set.contains(&assert_r),
        "Assert result should be proven boolean"
    );
}

#[test]
fn bool_prop_ignores_untrusted_var_types_metadata() {
    // Regression: setting IrType::Bool in `program.var_types` without an
    // enforcing IR instruction (RangeCheck(1), Assert, v*(v-1)=0) must NEVER
    // mark an arbitrary witness wire as proven_boolean.
    let mut p = IrProgram::<Bn254Fr>::new();
    let x = p.fresh_var();
    p.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: Visibility::Witness,
    });
    p.set_type(x, ir::IrType::Bool);

    let set = compute_proven_boolean(&p);
    assert!(
        !set.contains(&x),
        "unverified var_types annotation must not seed proven_boolean"
    );
}

#[test]
fn ir_forge_not_and_or_double_not_reject_non_boolean_witnesses() {
    // Regression: ir-forge previously lowered Not/And/Or to unchecked field
    // Sub/Mul/Add and stripped `!!x` → `x`, allowing non-boolean witnesses
    // (like x = 2, y = 2^-1) to forge `x && y == 1` or `!!x == 2`.
    let cases: &[(&str, Vec<(&str, FieldElement<Bn254Fr>)>)] = &[
        (
            "circuit c(out: Public, x: Witness) { assert_eq(!!x, out) }",
            vec![
                ("x", FieldElement::from_u64(2)),
                ("out", FieldElement::from_u64(2)),
            ],
        ),
        (
            "circuit c(out: Public, x: Witness, y: Witness) { assert_eq(x && y, out) }",
            vec![
                ("x", FieldElement::from_u64(2)),
                (
                    "y",
                    FieldElement::ONE.div(&FieldElement::from_u64(2)).unwrap(),
                ),
                ("out", FieldElement::ONE),
            ],
        ),
        (
            "circuit c(out: Public, x: Witness) { assert_eq(!x, out) }",
            vec![
                ("x", FieldElement::from_u64(2)),
                ("out", FieldElement::ONE.sub(&FieldElement::from_u64(2))),
            ],
        ),
        (
            "circuit c(out: Public) { assert_eq(!2, out) }",
            vec![("out", FieldElement::ZERO)],
        ),
    ];

    for (src, inputs) in cases {
        let prove_ir = ir_forge::ProveIrCompiler::<Bn254Fr>::compile_circuit(src, None).unwrap();
        let mut prog = prove_ir
            .instantiate_lysis::<Bn254Fr>(&HashMap::new())
            .unwrap();
        ir::passes::optimize(&mut prog);
        let proven = compute_proven_boolean(&prog);
        let mut compiler = R1CSCompiler::<Bn254Fr>::new();
        compiler.set_proven_boolean(proven);
        compiler.compile_ir(&prog).unwrap();
        let wg = WitnessGenerator::from_compiler(&compiler);
        let input_map: HashMap<String, FieldElement<Bn254Fr>> =
            inputs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect();
        let verified = wg
            .generate(&input_map)
            .ok()
            .and_then(|w| compiler.cs.verify(&w).ok());
        assert!(
            verified.is_none(),
            "non-boolean witness must be rejected for circuit: {src}"
        );
    }
}

#[path = "bool_prop_test/soundness.rs"]
mod soundness;
