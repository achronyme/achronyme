use super::*;

// -----------------------------------------------------------------------
// Indexed array assignment: arr[i] = expr → LetIndexed
// -----------------------------------------------------------------------

#[test]
fn mut_array_decl() {
    let ir = compile_circuit("public out\nmut arr = [1, 2, 3]\nassert_eq(arr[0], out)").unwrap();
    // Should have a LetArray node
    assert!(
        ir.body
            .iter()
            .any(|n| matches!(n, CircuitNode::LetArray { name, .. } if name == "arr")),
        "expected LetArray for mut arr, body: {:#?}",
        ir.body
    );
}

#[test]
fn indexed_assignment_constant() {
    let ir =
        compile_circuit("public out\nmut arr = [0, 0, 0]\narr[1] = 42\nassert_eq(arr[1], out)")
            .unwrap();
    // Should have a LetIndexed node
    assert!(
        ir.body
            .iter()
            .any(|n| matches!(n, CircuitNode::LetIndexed { array, .. } if array == "arr")),
        "expected LetIndexed for arr[1] = 42, body: {:#?}",
        ir.body
    );
}

#[test]
fn indexed_assignment_in_loop() {
    let ir = compile_circuit(
        "public out\n\
         mut arr = [0, 0, 0]\n\
         for i in 0..3 {\n\
             arr[i] = i * 2\n\
         }\n\
         assert_eq(arr[2], out)",
    )
    .unwrap();
    // A loop that writes an outer `mut` array is unrolled at lower time
    // (one in-place write per iteration); a rolled `For` would reach the
    // instantiator as a symbolic write, which constrains the slot
    // instead of rebinding it.
    assert!(
        !ir.body.iter().any(|n| matches!(n, CircuitNode::For { .. })),
        "loop must be unrolled: {:#?}",
        ir.body
    );
    let writes = ir
        .body
        .iter()
        .filter(|n| matches!(n, CircuitNode::LetIndexed { array, .. } if array == "arr"))
        .count();
    assert_eq!(writes, 3, "{:#?}", ir.body);
}

#[test]
fn indexed_assignment_immutable_array_rejected() {
    let err =
        compile_circuit("public out\nlet arr = [1, 2, 3]\narr[0] = 99\nassert_eq(arr[0], out)")
            .unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("mut"), "error should mention mut, got: {msg}");
}

#[test]
fn indexed_assignment_scalar_rejected() {
    let err = compile_circuit("public out\nmut x = 5\nx[0] = 10\nassert_eq(x, out)").unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("array") || msg.contains("scalar"),
        "error should mention type mismatch, got: {msg}"
    );
}
