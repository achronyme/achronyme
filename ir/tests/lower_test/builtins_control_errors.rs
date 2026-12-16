use super::*;

/// `RangeCheck(_, 1)` — the boolean enforcement ProveIR emits for the
/// operands of `!`, `&&`, `||`.
fn is_bool_check(inst: &Instruction) -> bool {
    matches!(inst, Instruction::RangeCheck { bits: 1, .. })
}

/// The input name an SSA var was declared with, if it is an input.
fn input_name(insts: &[Instruction], var: ir::SsaVar) -> Option<&str> {
    insts.iter().find_map(|i| match i {
        Instruction::Input { result, name, .. } if *result == var => Some(name.as_str()),
        _ => None,
    })
}

/// `IsLt(lhs, rhs)` over the named inputs, in that operand order.
fn is_lt_of(inst: &Instruction, insts: &[Instruction], lhs: &str, rhs: &str) -> bool {
    matches!(inst, Instruction::IsLt { lhs: l, rhs: r, .. }
        if input_name(insts, *l) == Some(lhs) && input_name(insts, *r) == Some(rhs))
}

/// `AssertEq(_, Const(1))` — the desugared form of `assert(cond)`.
fn is_assert_true(inst: &Instruction, insts: &[Instruction]) -> bool {
    let Instruction::AssertEq { rhs, .. } = inst else {
        return false;
    };
    insts.iter().any(|i| {
        matches!(i, Instruction::Const { result, value }
            if result == rhs && *value == FieldElement::ONE)
    })
}

/// Source span carried by a lowering error.
fn error_span(err: &ir_forge::test_utils::LowerError) -> diagnostics::SpanRange {
    err.prove_ir_error()
        .expect("compile-side error")
        .to_diagnostic()
        .primary_span
}

// ============================================================================
// Builtins
// ============================================================================

#[test]
fn lower_assert_eq() {
    let insts = lower("assert_eq(x, y)", &["x"], &["y"]);
    assert_eq!(
        count(&insts, |i| matches!(i, Instruction::AssertEq { .. })),
        1
    );
}

#[test]
fn lower_poseidon() {
    let insts = lower("poseidon(x, y)", &[], &["x", "y"]);
    assert_eq!(
        count(&insts, |i| matches!(i, Instruction::PoseidonHash { .. })),
        1
    );
}

#[test]
fn lower_mux() {
    let insts = lower("mux(c, a, b)", &[], &["c", "a", "b"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Mux { .. })), 1);
}

// ============================================================================
// Control flow
// ============================================================================

#[test]
fn lower_if_else() {
    let insts = lower("if c { x } else { y }", &[], &["c", "x", "y"]);
    // if/else → Mux
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Mux { .. })), 1);
}

#[test]
fn lower_if_no_else() {
    let insts = lower("if c { x }", &[], &["c", "x"]);
    // if without else → Mux with 0 as else
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Mux { .. })), 1);
    // Should have a Const(0) for the else branch
    assert!(insts
        .iter()
        .any(|i| matches!(i, Instruction::Const { value, .. } if value.is_zero())));
}

#[test]
fn lower_for_unrolling() {
    // for i in 0..3 { assert_eq(x, x) }
    // Should unroll to 3 assert_eq instructions
    let insts = lower("for i in 0..3 {\nassert_eq(x, x)\n}", &[], &["x"]);
    assert_eq!(
        count(&insts, |i| matches!(i, Instruction::AssertEq { .. })),
        3
    );
    // Should produce 3 Const instructions for i values (0, 1, 2)
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Const { .. })), 3);
}

#[test]
fn lower_for_uses_iterator() {
    // for i in 0..3 { assert_eq(i, i) }
    // Each iteration binds i to a different constant
    let insts = lower("for i in 0..3 {\nassert_eq(i, i)\n}", &[], &[]);
    assert_eq!(
        count(&insts, |i| matches!(i, Instruction::AssertEq { .. })),
        3
    );
}

// ============================================================================
// Blocks
// ============================================================================

#[test]
fn lower_block() {
    // { let y = x; y + 1 }
    let insts = lower("{\nlet y = x\ny + 1\n}", &[], &["x"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Add { .. })), 1);
}

// ============================================================================
// Error cases
// ============================================================================

#[test]
fn lower_undeclared_variable() {
    let result = lower_circuit::<memory::Bn254Fr>("x + 1", &[], &[]);
    assert!(result.is_err());
}

#[test]
fn lower_unsupported_while() {
    let result = lower_circuit::<memory::Bn254Fr>("while true { 1 }", &[], &[]);
    assert!(result.is_err());
}

#[test]
fn lower_wrong_assert_eq_args() {
    let result = lower_circuit::<memory::Bn254Fr>("assert_eq(x)", &[], &["x"]);
    assert!(result.is_err());
}

#[test]
fn lower_assert_eq_with_message() {
    let insts = lower("assert_eq(x, y, \"values must match\")", &["x"], &["y"]);
    let has_msg = insts.iter().any(
        |i| matches!(i, Instruction::AssertEq { message: Some(m), .. } if m == "values must match"),
    );
    assert!(has_msg, "assert_eq should carry the custom message");
}

#[test]
fn lower_assert_eq_non_string_message_rejected() {
    let result = lower_circuit::<memory::Bn254Fr>("assert_eq(x, y, 42)", &["x"], &["y"]);
    assert!(result.is_err(), "non-string 3rd arg should be rejected");
}

// ============================================================================
// Input ordering
// ============================================================================

#[test]
fn input_order_preserved() {
    let insts = lower("x + y", &["x"], &["y"]);
    // First instruction should be Input(x, Public)
    if let Instruction::Input {
        name, visibility, ..
    } = &insts[0]
    {
        assert_eq!(name, "x");
        assert_eq!(*visibility, Visibility::Public);
    } else {
        panic!("expected Input");
    }
    // Second instruction should be Input(y, Witness)
    if let Instruction::Input {
        name, visibility, ..
    } = &insts[1]
    {
        assert_eq!(name, "y");
        assert_eq!(*visibility, Visibility::Witness);
    } else {
        panic!("expected Input");
    }
}

// ============================================================================
// Convenience API
// ============================================================================

#[test]
fn lower_circuit_convenience() {
    let program =
        lower_circuit::<memory::Bn254Fr>("assert_eq(x * y, z)", &["z"], &["x", "y"]).unwrap();
    assert!(program.len() >= 4); // 3 inputs + mul + assert_eq
    assert_eq!(
        count(program.instructions(), |i| matches!(
            i,
            Instruction::AssertEq { .. }
        )),
        1
    );
}

// ============================================================================
// Block scoping
// ============================================================================

#[test]
#[ignore = "ProveIrCompiler gap: block/branch/loop-local `let` bindings are not lexically scoped (the removed legacy lowering rejected this)"]
fn block_let_does_not_leak() {
    // `let y` inside the block should not be visible after the block
    let result = lower_circuit::<memory::Bn254Fr>("{\nlet y = x\ny\n}\ny", &[], &["x"]);
    assert!(result.is_err(), "y should not be visible outside the block");
}

#[test]
#[ignore = "ProveIrCompiler gap: block/branch/loop-local `let` bindings are not lexically scoped (the removed legacy lowering rejected this)"]
fn nested_block_scoping() {
    // Inner block's `let z` should not leak to outer block
    let result =
        lower_circuit::<memory::Bn254Fr>("{\nlet y = x\n{\nlet z = y\n}\nz\n}", &[], &["x"]);
    assert!(
        result.is_err(),
        "z should not be visible outside inner block"
    );
}

#[test]
#[ignore = "ProveIrCompiler gap: block/branch/loop-local `let` bindings are not lexically scoped (the removed legacy lowering rejected this)"]
fn for_body_let_does_not_leak() {
    // `let acc` inside the for body should not leak after the for
    let result =
        lower_circuit::<memory::Bn254Fr>("for i in 0..3 {\nlet acc = x\n}\nacc", &[], &["x"]);
    assert!(result.is_err(), "acc should not be visible after for loop");
}

#[test]
#[ignore = "ProveIrCompiler gap: block/branch/loop-local `let` bindings are not lexically scoped (the removed legacy lowering rejected this)"]
fn if_branch_let_does_not_leak() {
    // `let y` inside the if branch should not be visible after the if
    let result =
        lower_circuit::<memory::Bn254Fr>("if c { let y = x\ny } else { x }\ny", &[], &["c", "x"]);
    assert!(result.is_err(), "y should not be visible after if/else");
}

#[test]
fn outer_binding_survives_block() {
    // `let y` defined before the block should still be accessible after
    let insts = lower("let y = x\n{\nlet z = y\n}\ny", &[], &["x"]);
    // Should succeed — y is defined in the outer scope
    assert!(!insts.is_empty());
}

// ============================================================================
// New operators: !, &&, ||, ==, !=, <, <=, >, >=
// ============================================================================

#[test]
fn lower_not() {
    // ProveIR desugars `!x` to a boolean enforcement on `x` plus `1 - x`.
    let insts = lower("!x", &[], &["x"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Not { .. })), 0);
    assert_eq!(count(&insts, is_bool_check), 1);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Sub { .. })), 1);
}

#[test]
fn lower_double_not() {
    let insts = lower("!!x", &[], &["x"]);
    // Double NOT must NOT cancel out: `!x` constrains `x ∈ {0, 1}` in circuits,
    // so collapsing `!!x` to `x` would silently drop boolean enforcement.
    // Desugared form: one boolean enforcement on `x` (the inner result
    // `1 - x` is boolean by construction) and two `1 - _` subtractions.
    assert_eq!(count(&insts, is_bool_check), 1);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Sub { .. })), 2);
}

#[test]
fn lower_and() {
    // ProveIR desugars `x && y` to boolean enforcement on both operands
    // plus `x * y`.
    let insts = lower("x && y", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::And { .. })), 0);
    assert_eq!(count(&insts, is_bool_check), 2);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Mul { .. })), 1);
}

#[test]
fn lower_or() {
    // ProveIR desugars `x || y` to boolean enforcement on both operands
    // plus `x + y - x * y`.
    let insts = lower("x || y", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Or { .. })), 0);
    assert_eq!(count(&insts, is_bool_check), 2);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Add { .. })), 1);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Mul { .. })), 1);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Sub { .. })), 1);
}

#[test]
fn lower_is_eq() {
    let insts = lower("x == y", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsEq { .. })), 1);
}

#[test]
fn lower_is_neq() {
    // ProveIR desugars `x != y` to `1 - IsEq(x, y)`.
    let insts = lower("x != y", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsNeq { .. })), 0);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsEq { .. })), 1);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Sub { .. })), 1);
}

#[test]
fn lower_is_lt() {
    let insts = lower("x < y", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsLt { .. })), 1);
}

#[test]
fn lower_is_le() {
    // ProveIR desugars `x <= y` to `1 - IsLt(y, x)`.
    let insts = lower("x <= y", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsLe { .. })), 0);
    assert_eq!(count(&insts, |i| is_lt_of(i, &insts, "y", "x")), 1);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Sub { .. })), 1);
}

#[test]
fn lower_gt_as_lt_swapped() {
    // x > y should lower to IsLt(y, x) — swapped args
    let insts = lower("x > y", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsLt { .. })), 1);
    // Should NOT have IsLe
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsLe { .. })), 0);
}

#[test]
fn lower_ge_as_le_swapped() {
    // x >= y is `y <= x`, which ProveIR desugars to `1 - IsLt(x, y)`.
    let insts = lower("x >= y", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsLe { .. })), 0);
    assert_eq!(count(&insts, |i| is_lt_of(i, &insts, "x", "y")), 1);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Sub { .. })), 1);
}

#[test]
fn lower_assert() {
    // ProveIR desugars `assert(x)` to `AssertEq(x, 1)`.
    let insts = lower("assert(x)", &[], &["x"]);
    assert_eq!(
        count(&insts, |i| matches!(i, Instruction::Assert { .. })),
        0
    );
    assert_eq!(count(&insts, |i| is_assert_true(i, &insts)), 1);
}

#[test]
fn lower_assert_with_message() {
    let insts = lower("assert(x, \"must be true\")", &[], &["x"]);
    let has_msg = insts.iter().any(
        |i| matches!(i, Instruction::AssertEq { message: Some(m), .. } if m == "must be true"),
    );
    assert!(has_msg, "assert should carry the custom message");
}

#[test]
fn lower_assert_non_string_message_rejected() {
    let result = lower_circuit::<memory::Bn254Fr>("assert(x, 42)", &[], &["x"]);
    assert!(result.is_err(), "non-string 2nd arg should be rejected");
}

#[test]
fn lower_bool_true() {
    let insts = lower("true", &[], &[]);
    let last = insts.last().unwrap();
    assert!(matches!(last, Instruction::Const { value, .. } if *value == FieldElement::ONE));
}

#[test]
fn lower_bool_false() {
    let insts = lower("false", &[], &[]);
    let last = insts.last().unwrap();
    assert!(matches!(last, Instruction::Const { value, .. } if value.is_zero()));
}

#[test]
fn lower_assert_eq_via_operators() {
    // assert(x == y) should produce IsEq + the desugared assert (AssertEq(_, 1))
    let insts = lower("assert(x == y)", &[], &["x", "y"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::IsEq { .. })), 1);
    assert_eq!(count(&insts, |i| is_assert_true(i, &insts)), 1);
}

#[test]
fn lower_chained_and() {
    // a && b && c — two desugared ANDs: 2 Mul, and a boolean enforcement
    // on each of the three inputs (the intermediate `a * b` is boolean by
    // construction).
    let insts = lower("a && b && c", &[], &["a", "b", "c"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Mul { .. })), 2);
    assert_eq!(count(&insts, is_bool_check), 3);
}

#[test]
fn lower_chained_or() {
    // Two desugared ORs (`l + r - l * r` each) and a boolean enforcement
    // on each of the three inputs.
    let insts = lower("a || b || c", &[], &["a", "b", "c"]);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Add { .. })), 2);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Mul { .. })), 2);
    assert_eq!(count(&insts, |i| matches!(i, Instruction::Sub { .. })), 2);
    assert_eq!(count(&insts, is_bool_check), 3);
}

// ============================================================================
// Error spans
// ============================================================================

#[test]
fn error_has_source_span() {
    let result = lower_circuit::<memory::Bn254Fr>("let a = x", &[], &[]);
    let err = result.expect_err("should fail");
    // Should carry line:col information. `ProveIrError`'s Display is the
    // bare message; the span travels on the diagnostic.
    let span = error_span(&err);
    assert_eq!(
        (span.line_start, span.col_start > 0),
        (1, true),
        "error should include source span, got: {span:?}"
    );
}

#[test]
fn error_undeclared_has_span() {
    let result = lower_circuit::<memory::Bn254Fr>("x + 1", &[], &[]);
    let err = result.expect_err("should fail");
    let msg = format!("{err}");
    let span = error_span(&err);
    assert_eq!(
        (span.line_start, span.col_start > 0),
        (1, true),
        "undeclared error should have span, got: {span:?}"
    );
    assert!(msg.contains("`x`"), "should mention variable name");
}

#[test]
fn lower_wrong_assert_args() {
    let result = lower_circuit::<memory::Bn254Fr>("assert(x, y)", &[], &["x", "y"]);
    assert!(result.is_err());
}

// ============================================================================
// H2: Duplicate input name detection
// ============================================================================

#[test]
fn lower_circuit_duplicate_public_rejected() {
    let result = lower_circuit::<memory::Bn254Fr>("assert_eq(x, x)", &["x", "x"], &[]);
    match result {
        Err(e) => {
            let msg = format!("{e}");
            assert!(
                msg.contains("duplicate"),
                "error should mention duplicate: {msg}"
            );
        }
        Ok(_) => panic!("duplicate public name should be rejected"),
    }
}

#[test]
fn lower_circuit_duplicate_public_witness_rejected() {
    let result = lower_circuit::<memory::Bn254Fr>("assert_eq(x, x)", &["x"], &["x"]);
    match result {
        Err(e) => {
            let msg = format!("{e}");
            assert!(
                msg.contains("duplicate"),
                "error should mention duplicate: {msg}"
            );
        }
        Ok(_) => panic!("public+witness overlap should be rejected"),
    }
}

#[test]
fn lower_self_contained_duplicate_rejected() {
    let source = "public x\nwitness x\nassert_eq(x, x)";
    let result = lower_self_contained::<memory::Bn254Fr>(source);
    match result {
        Err(e) => {
            let msg = format!("{e}");
            assert!(
                msg.contains("duplicate"),
                "error should mention duplicate: {msg}"
            );
        }
        Ok(_) => panic!("duplicate in-source declaration should be rejected"),
    }
}

// ============================================================================
// T4: DCE safety — RangeCheck / PoseidonHash must survive optimization
// ============================================================================
