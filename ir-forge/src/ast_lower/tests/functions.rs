use super::*;

// =====================================================================
// Function inlining tests
// =====================================================================

#[test]
fn fn_simple_inline() {
    let ir =
        compile_circuit("public x\npublic out\nfn double(a) { a * 2 }\nassert_eq(double(x), out)")
            .unwrap();
    // double(x) should produce: Let(__double_a = Var(x)) then the inline result
    // The AssertEq should have the inlined expression
    assert!(ir
        .body
        .iter()
        .any(|n| matches!(n, CircuitNode::AssertEq { .. })));
}

#[test]
fn fn_inline_with_let() {
    let ir = compile_circuit(
        "public out\nwitness x\n\
         fn square(n) { let r = n * n; r }\n\
         assert_eq(square(x), out)",
    )
    .unwrap();
    // The inlined body should have emitted a Let for r
    assert!(ir.body.iter().any(
        |n| matches!(n, CircuitNode::Let { name, .. } if name.contains("__square_n")
                                                              || name == "r")
    ));
}

#[test]
fn fn_inline_nested_calls() {
    let ir = compile_circuit(
        "public out\nwitness x\n\
         fn square(n) { n * n }\n\
         fn sum_of_squares(a, b) { square(a) + square(b) }\n\
         assert_eq(sum_of_squares(x, x), out)",
    )
    .unwrap();
    assert!(ir
        .body
        .iter()
        .any(|n| matches!(n, CircuitNode::AssertEq { .. })));
}

#[test]
fn fn_with_return() {
    let ir = compile_circuit(
        "public out\nwitness x\n\
         fn check(n) { return n * 2 }\n\
         assert_eq(check(x), out)",
    )
    .unwrap();
    assert!(ir
        .body
        .iter()
        .any(|n| matches!(n, CircuitNode::AssertEq { .. })));
}

#[test]
fn fn_wrong_arity_errors() {
    let err = compile_circuit("public x\nfn f(a, b) { a + b }\nassert_eq(f(x), x)").unwrap_err();
    assert!(matches!(err, ProveIrError::WrongArgumentCount { .. }));
}

#[test]
fn fn_recursive_errors() {
    let err = compile_circuit("public x\nfn f(n) { f(n) }\nassert_eq(f(x), x)").unwrap_err();
    assert!(matches!(
        err,
        ProveIrError::RecursiveFunction { ref name } if name == "f"
    ));
}

#[test]
fn fn_undefined_errors() {
    let err = compile_circuit("public x\nassert_eq(unknown_fn(x), x)").unwrap_err();
    assert!(matches!(err, ProveIrError::UndeclaredVariable { .. }));
}

#[test]
fn fn_env_restored_after_inline() {
    // After inlining f(x), a reference to 'x' should still resolve to the outer x
    let ir = compile_circuit(
        "public x\npublic out\n\
         fn f(a) { a + 1 }\n\
         let y = f(x)\n\
         assert_eq(x + y, out)",
    )
    .unwrap();
    // The final assert_eq should reference outer x (not the param)
    assert!(ir
        .body
        .iter()
        .any(|n| matches!(n, CircuitNode::AssertEq { .. })));
}

#[test]
fn fn_hash_pair_circuit() {
    // Realistic circuit: fn hash_pair(a, b) { poseidon(a, b) }
    let ir = compile_circuit(
        "public out\nwitness a\nwitness b\n\
         fn hash_pair(x, y) { poseidon(x, y) }\n\
         assert_eq(hash_pair(a, b), out)",
    )
    .unwrap();
    assert_eq!(ir.public_inputs.len(), 1);
    assert_eq!(ir.witness_inputs.len(), 2);
    assert!(ir
        .body
        .iter()
        .any(|n| matches!(n, CircuitNode::AssertEq { .. })));
}

#[test]
fn fn_call_as_own_argument_is_not_recursion() {
    // `f(f(x))` inlines `f` twice in sequence. The inner call is compiled
    // in the caller's context, before the outer call's body is entered,
    // so the recursion guard must not fire.
    let ir = compile_circuit(
        "public out\nwitness a\nwitness b\nwitness c\n\
         fn hash_pair(x, y) { poseidon(x, y) }\n\
         fn hash_triple(x, y, z) { hash_pair(hash_pair(x, y), z) }\n\
         assert_eq(hash_triple(a, b, c), out)",
    )
    .unwrap();
    assert!(ir
        .body
        .iter()
        .any(|n| matches!(n, CircuitNode::AssertEq { .. })));

    // Genuine (mutual) recursion is still rejected.
    let err = compile_circuit("witness a\nfn f(x) { g(x) }\nfn g(x) { f(x) }\nassert_eq(f(a), a)")
        .unwrap_err();
    assert!(matches!(err, ProveIrError::RecursiveFunction { .. }));
}

// ----------------------------------------------------------------------
// Lexical scoping of inlined functions
// ----------------------------------------------------------------------

fn undeclared(source: &str) -> String {
    match compile_circuit(source) {
        Err(ProveIrError::UndeclaredVariable { name, .. }) => name,
        other => panic!("{source}: expected UndeclaredVariable, got {other:?}"),
    }
}

/// A free identifier of a function body resolves where the function was
/// declared. A name that only exists at the call site is not in scope.
#[test]
fn fn_does_not_see_call_site_bindings() {
    // declared after the function
    assert_eq!(
        undeclared("public out\nfn f() { y }\nlet y = 5\nassert_eq(f(), out)"),
        "y"
    );
    // a caller's parameter
    assert_eq!(
        undeclared("public out\nwitness v\nfn f() { k }\nfn g(k) { f() }\nassert_eq(g(v), out)"),
        "k"
    );
    // a caller's local
    assert_eq!(
        undeclared(
            "public out\nwitness v\nfn f() { t }\nfn g(x) { let t = x\n f() }\n\
             assert_eq(g(v), out)"
        ),
        "t"
    );
    // a block-local at the call site
    assert_eq!(
        undeclared("public out\nfn f() { t }\nif true { let t = 1\n assert_eq(f(), out) }"),
        "t"
    );
    // a loop variable at the call site
    assert_eq!(
        undeclared("public out\nfn f() { i }\nfor i in 0..2 { assert_eq(f(), out) }"),
        "i"
    );
    // array-returning functions go through the same scope
    assert_eq!(
        undeclared(
            "public out\nwitness v\nfn mk() -> Field[2] { [k, k + 1] }\n\
             fn g(k) { let a = mk()\n a[0] }\nassert_eq(g(v), out)"
        ),
        "k"
    );
}

/// A function declared outside the circuit sees none of its inputs.
#[test]
fn top_level_fn_does_not_see_circuit_inputs() {
    let err = ProveIrCompiler::<Bn254Fr>::compile_circuit(
        "fn top(a) { a + out }\ncircuit c(out: Public, v: Witness) { assert_eq(top(v), out) }",
        None,
    )
    .unwrap_err();
    assert!(
        matches!(err, ProveIrError::UndeclaredVariable { ref name, .. } if name == "out"),
        "got {err:?}"
    );
}

/// A caller's local `fn` does not replace the function a callee names.
#[test]
fn fn_does_not_see_call_site_functions() {
    let err = compile_circuit(
        "public out\nfn f() { h() }\nif true { fn h() { 2 }\n assert_eq(f(), out) }",
    )
    .unwrap_err();
    assert!(
        matches!(err, ProveIrError::UndeclaredVariable { ref name, .. } if name == "h"),
        "got {err:?}"
    );
}

/// The caller's bindings are intact after an inlined call, whether it
/// succeeded or failed to compile.
#[test]
fn caller_scope_survives_an_inlined_call() {
    compile_circuit(
        "public out\nwitness v\nlet k = 1\nfn f(a) { let k = a\n k }\n\
         mut m = v\nlet r = f(v)\nm = m + k\nassert_eq(m + r, out)",
    )
    .unwrap();
    // The failing call must not leave the callee's scope behind: `a`
    // is still undeclared afterwards.
    let (program, errors) = parse_program("fn f(a) { a + nope }\nlet r = f(1)\nlet s = a");
    assert!(errors.is_empty());
    let mut compiler = ProveIrCompiler::<Bn254Fr>::new();
    compiler.compile_stmt(&program.stmts[0]).unwrap();
    assert!(compiler.compile_stmt(&program.stmts[1]).is_err());
    assert!(compiler.env.is_empty(), "{:?}", compiler.env);
    assert!(compiler.suspended_envs.is_empty());
    assert!(compiler.scopes.is_empty());
    assert!(matches!(
        compiler.compile_stmt(&program.stmts[2]),
        Err(ProveIrError::UndeclaredVariable { ref name, .. }) if name == "a"
    ));
}
