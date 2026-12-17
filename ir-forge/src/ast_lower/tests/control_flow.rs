use super::*;

// =====================================================================
// Control flow tests
// =====================================================================

#[test]
fn if_expr_produces_mux() {
    let scope = [
        ("c", CompEnvValue::Scalar("c".into())),
        ("a", CompEnvValue::Scalar("a".into())),
        ("b", CompEnvValue::Scalar("b".into())),
    ];
    let expr = compile_expr_with_scope("if c { a } else { b }", &scope).unwrap();
    assert!(
        matches!(expr, CircuitExpr::Mux { .. }),
        "if/else should produce Mux, got {expr:?}"
    );
}

#[test]
fn if_without_else_mux_zero() {
    let scope = [
        ("c", CompEnvValue::Scalar("c".into())),
        ("a", CompEnvValue::Scalar("a".into())),
    ];
    let expr = compile_expr_with_scope("if c { a }", &scope).unwrap();
    if let CircuitExpr::Mux { if_false, .. } = &expr {
        assert_eq!(**if_false, CircuitExpr::Const(FieldConst::zero()));
    } else {
        panic!("expected Mux, got {expr:?}");
    }
}

#[test]
fn if_else_as_statement() {
    // if/else at statement level produces a cond temp, then a Mux expression
    let ir = compile_circuit(
        "public x\npublic out\nlet result = if x { 1 } else { 0 }\nassert_eq(result, out)",
    )
    .unwrap();
    // body[0]: Let { $condN = <cond> } (temporary for condition)
    assert!(
        matches!(&ir.body[0], CircuitNode::Let { name, .. } if name.starts_with("$cond")),
        "expected $cond temp, got {:?}",
        ir.body[0]
    );
    // body[1]: Let { result = Mux(Var($condN), ...) }
    if let CircuitNode::Let { value, .. } = &ir.body[1] {
        assert!(
            matches!(value, CircuitExpr::Mux { .. }),
            "expected Mux value, got {value:?}"
        );
    } else {
        panic!("expected Let, got {:?}", ir.body[1]);
    }
}

#[test]
fn for_range_literal_no_carry_stays_rolled() {
    // Loop without mut accumulator — body has no outer-scope writes,
    // so the rolled `CircuitNode::For` path is preserved (and the
    // instantiate-time unroller handles iteration).
    let ir = compile_circuit(
        "public out\n\
         let arr = [1, 2, 3]\n\
         for i in 0..3 {\n\
             assert_eq(arr[i], arr[i])\n\
         }\n\
         assert_eq(out, out)",
    )
    .unwrap();
    assert!(
        ir.body.iter().any(|n| matches!(
            n,
            CircuitNode::For {
                range: ForRange::Literal { start: 0, end: 3 },
                ..
            }
        )),
        "expected For node with Literal range when no carries; body: {:#?}",
        ir.body
    );
}

#[test]
fn for_range_literal_with_carry_eager_unrolls() {
    // Mut accumulator: predicate detects `acc` as outer-mut + body-write
    // and eager-unrolls at lower. No `CircuitNode::For` survives; the
    // body's SSA chain is materialised inline as N `Let` instances per
    // iteration.
    let ir = compile_circuit(
        "public out\n\
         mut acc = 0\n\
         for i in 0..3 {\n\
             acc = acc + i\n\
         }\n\
         assert_eq(acc, out)",
    )
    .unwrap();
    assert!(
        !ir.body.iter().any(|n| matches!(n, CircuitNode::For { .. })),
        "carry-set should eager-unroll — no For node should remain. body: {:#?}",
        ir.body
    );
    // Three iter-bound `i` Lets (const 0, 1, 2) plus three `acc$vK`
    // Lets — at minimum 6 Let nodes for the unrolled body.
    let let_count = ir
        .body
        .iter()
        .filter(|n| matches!(n, CircuitNode::Let { .. }))
        .count();
    assert!(
        let_count >= 6,
        "expected >= 6 Let nodes (3 loop-var binds + 3 acc rebinds), got {let_count}"
    );
}

#[test]
fn for_over_array_with_carry_eager_unrolls() {
    let ir = compile_circuit(
        "public out\n\
         let arr = [1, 2, 3]\n\
         mut acc = 0\n\
         for x in arr {\n\
             acc = acc + x\n\
         }\n\
         assert_eq(acc, out)",
    )
    .unwrap();
    assert!(
        !ir.body.iter().any(|n| matches!(n, CircuitNode::For { .. })),
        "carry-set over array should eager-unroll — no For node should remain. \
         body: {:#?}",
        ir.body
    );
}

#[test]
fn for_with_dynamic_bound_and_carry_rejected() {
    // Invariant: dynamic bound (`0..n`) combined with a mutable
    // accumulator can't be statically eager-unrolled at lower time,
    // so the predicate forces a clear diagnostic instead of the
    // silent miscompile that the rolled path would produce. Mirrors
    // Noir / Leo / Zokrates rejecting non-constant loop bounds.
    let err = compile_prove_block(
        "public out\n\
         mut acc = 0p0\n\
         for i in 0..n {\n\
             acc = acc + 0p1\n\
         }\n\
         assert_eq(acc, out)",
        &["n", "out"],
    )
    .unwrap_err();
    match err {
        ProveIrError::UnsupportedOperation { description, .. } => {
            assert!(
                description.contains("mutable accumulator")
                    && description.contains("statically-known"),
                "expected dynamic-bound carry diagnostic, got: {description}"
            );
        }
        other => panic!("expected UnsupportedOperation, got {other:?}"),
    }
}

#[test]
fn for_expr_not_array_errors() {
    let err = compile_circuit("public x\nfor i in x {\nassert_eq(i, i)\n}").unwrap_err();
    assert!(matches!(err, ProveIrError::UnsupportedOperation { .. }));
}

#[test]
fn index_constant_resolves() {
    let ir = compile_circuit("public out\nlet arr = [10, 20, 30]\nassert_eq(arr[1], out)").unwrap();
    // arr[1] with constant index should resolve to Var("arr_1")
    if let CircuitNode::AssertEq { lhs, .. } = &ir.body[1] {
        assert_eq!(*lhs, CircuitExpr::Var("arr_1".into()));
    } else {
        panic!("expected AssertEq, got {:?}", ir.body[1]);
    }
}

#[test]
fn index_out_of_bounds_errors() {
    let err = compile_circuit("let arr = [1, 2]\nassert_eq(arr[5], arr[0])").unwrap_err();
    assert!(matches!(err, ProveIrError::IndexOutOfBounds { .. }));
}

#[test]
fn block_expr() {
    let scope = [("x", CompEnvValue::Scalar("x".into()))];
    let expr = compile_expr_with_scope("{ x }", &scope).unwrap();
    assert_eq!(expr, CircuitExpr::Var("x".into()));
}

#[test]
fn for_with_accumulator_circuit() {
    // Realistic pattern: accumulate witness array values. The
    // carry-set predicate detects `sum` as an outer mut written in
    // the body and eager-unrolls — no `CircuitNode::For` should
    // survive. Each iter's `sum$vK` Let chains through env to the
    // prior iter's output, so the constraint multiset reflects a
    // real four-step accumulator (not the silent `sum$v1` collision
    // the rolled path would produce).
    let ir = compile_circuit(
        "public total\n\
         witness vals[4]\n\
         mut sum = Field::ZERO\n\
         for i in 0..4 {\n\
             sum = sum + vals[i]\n\
         }\n\
         assert_eq(sum, total)",
    )
    .unwrap();
    assert_eq!(ir.public_inputs.len(), 1);
    assert_eq!(ir.witness_inputs.len(), 1);
    assert_eq!(ir.witness_inputs[0].name, "vals");
    assert!(
        !ir.body.iter().any(|n| matches!(n, CircuitNode::For { .. })),
        "post-fix: carry-set body should eager-unroll, no For node should \
         survive. body: {:#?}",
        ir.body
    );
    assert!(ir
        .body
        .iter()
        .any(|n| matches!(n, CircuitNode::AssertEq { .. })));
}

// ----------------------------------------------------------------------------
// Trailing expressions of a `for` body are statements, not a discarded value
// ----------------------------------------------------------------------------

/// `true` when `node` is an expression statement whose expression
/// mentions `needle` in its debug form.
fn is_expr_stmt_with(node: &CircuitNode, needle: &str) -> bool {
    matches!(node, CircuitNode::Expr { expr, .. } if format!("{expr:?}").contains(needle))
}

fn for_bodies(ir: &ProveIR) -> Vec<&Vec<CircuitNode>> {
    ir.body
        .iter()
        .filter_map(|n| match n {
            CircuitNode::For { body, .. } => Some(body),
            _ => None,
        })
        .collect()
}

#[test]
fn rolled_for_keeps_trailing_range_check() {
    let ir = compile_circuit("witness arr[3]\nfor i in 0..3 { range_check(arr[i], 4) }").unwrap();
    let bodies = for_bodies(&ir);
    assert_eq!(bodies.len(), 1, "loop should stay rolled: {:#?}", ir.body);
    assert!(
        bodies[0].iter().any(|n| is_expr_stmt_with(n, "RangeCheck")),
        "trailing range_check dropped from the loop body: {:#?}",
        bodies[0]
    );
}

#[test]
fn rolled_for_over_array_keeps_trailing_range_check() {
    let ir = compile_circuit("witness arr[3]\nfor x in arr { range_check(x, 4) }").unwrap();
    let bodies = for_bodies(&ir);
    assert_eq!(bodies.len(), 1, "loop should stay rolled: {:#?}", ir.body);
    assert!(bodies[0].iter().any(|n| is_expr_stmt_with(n, "RangeCheck")));
}

#[test]
fn eager_unrolled_for_keeps_trailing_range_check_per_iteration() {
    for source in [
        "public out\nwitness arr[3]\nmut acc = 0\n\
         for i in 0..3 { acc = acc + arr[i]\n range_check(arr[i], 4) }\nassert_eq(acc, out)",
        "public out\nwitness arr[3]\nmut acc = 0\n\
         for x in arr { acc = acc + x\n range_check(x, 4) }\nassert_eq(acc, out)",
    ] {
        let ir = compile_circuit(source).unwrap();
        assert!(for_bodies(&ir).is_empty(), "carry loop should unroll");
        let checks = ir
            .body
            .iter()
            .filter(|n| is_expr_stmt_with(n, "RangeCheck"))
            .count();
        assert_eq!(checks, 3, "one range_check per iteration: {:#?}", ir.body);
    }
}

#[test]
fn rolled_for_keeps_trailing_constraint_carrying_expressions() {
    for (trailing, needle) in [
        ("1 / arr[i]", "Div"),
        ("!arr[i]", "Not"),
        ("arr[i] && arr[0]", "And"),
        ("arr[i] || arr[0]", "Or"),
        ("int_div(arr[i], 3, 8)", "IntDiv"),
        ("int_mod(arr[i], 3, 8)", "IntMod"),
        ("mux(arr[i], 1, 2)", "Mux"),
        ("{ let v = arr[i]\n range_check(v, 4) }", "RangeCheck"),
        ("if arr[0] { range_check(arr[i], 4) }", "RangeCheck"),
    ] {
        let source = format!("witness arr[3]\nfor i in 0..3 {{ {trailing} }}");
        let ir = compile_circuit(&source).unwrap_or_else(|e| panic!("`{trailing}`: {e:?}"));
        let bodies = for_bodies(&ir);
        assert_eq!(bodies.len(), 1, "`{trailing}`: loop should stay rolled");
        assert!(
            bodies[0].iter().any(|n| is_expr_stmt_with(n, needle)),
            "`{trailing}` dropped from the loop body: {:#?}",
            bodies[0]
        );
    }
}

#[test]
fn rolled_for_keeps_trailing_helper_call_and_merkle_verify() {
    let ir = compile_circuit(
        "witness arr[3]\nfn check(v) { range_check(v, 4) }\nfor i in 0..3 { check(arr[i]) }",
    )
    .unwrap();
    let bodies = for_bodies(&ir);
    assert!(bodies[0].iter().any(|n| is_expr_stmt_with(n, "RangeCheck")));

    let ir = compile_circuit(
        "public root\nwitness leaf\nwitness path[2]\nwitness dirs[2]\n\
         for i in 0..2 { merkle_verify(root, leaf, path, dirs) }",
    )
    .unwrap();
    let bodies = for_bodies(&ir);
    assert!(
        bodies[0]
            .iter()
            .any(|n| is_expr_stmt_with(n, "MerkleVerify")),
        "trailing merkle_verify dropped: {:#?}",
        bodies[0]
    );
}

#[test]
fn for_trailing_assert_still_emits_a_single_assert_node() {
    let ir = compile_circuit("witness arr[3]\nfor i in 0..3 { assert_eq(arr[i], i) }").unwrap();
    let bodies = for_bodies(&ir);
    assert_eq!(bodies[0].len(), 1, "body: {:#?}", bodies[0]);
    assert!(matches!(bodies[0][0], CircuitNode::AssertEq { .. }));
}

#[test]
fn for_body_locals_do_not_escape_the_loop() {
    // Rolled, eager-unrolled over a range, eager-unrolled over an array.
    for source in [
        "witness arr[3]\nfor i in 0..3 { let tmp = arr[i]\n range_check(tmp, 4) }\n\
         assert_eq(tmp, 0)",
        "witness arr[3]\nmut acc = 0\n\
         for i in 0..3 { let tmp = arr[i]\n acc = acc + tmp\n range_check(tmp, 4) }\n\
         assert_eq(tmp, 0)",
        "witness arr[3]\nmut acc = 0\n\
         for x in arr { let tmp = x\n acc = acc + tmp\n range_check(tmp, 4) }\n\
         assert_eq(tmp, 0)",
    ] {
        let err = compile_circuit(source).unwrap_err();
        assert!(
            matches!(err, ProveIrError::UndeclaredVariable { .. }),
            "body-local `tmp` leaked out of the loop: {err:?}"
        );
    }
}

#[test]
fn for_body_locals_are_fresh_each_iteration() {
    // `tmp` is declared once per iteration; a leaked binding from the
    // previous iteration would make the second declaration a duplicate
    // or let the outer `tmp` be overwritten.
    let ir = compile_circuit(
        "public out\nwitness arr[3]\nlet tmp = 5\nmut acc = 0\n\
         for i in 0..3 { let tmp = arr[i]\n acc = acc + tmp\n range_check(tmp, 4) }\n\
         assert_eq(acc + tmp, out)",
    )
    .unwrap();
    assert!(for_bodies(&ir).is_empty());
    assert_eq!(
        ir.body
            .iter()
            .filter(|n| is_expr_stmt_with(n, "RangeCheck"))
            .count(),
        3
    );
}

#[test]
fn return_inside_for_is_an_error() {
    for source in [
        "witness arr[3]\nfor i in 0..3 { return arr[i] }",
        "witness arr[3]\nfor i in 0..3 { let v = arr[i]\n return v }",
        "witness arr[3]\nmut acc = 0\nfor i in 0..3 { acc = acc + arr[i]\n return acc }",
        "witness arr[3]\nmut acc = 0\nfor x in arr { acc = acc + x\n return acc }",
        "witness arr[3]\nfn f(a) { for i in 0..3 { return a }\n a }\nassert_eq(f(arr[0]), arr[0])",
    ] {
        match compile_circuit(source).unwrap_err() {
            ProveIrError::UnsupportedOperation { description, .. } => assert!(
                description.contains("return is not supported"),
                "unexpected diagnostic: {description}"
            ),
            other => panic!("expected UnsupportedOperation, got {other:?}"),
        }
    }
}

/// A `return` can only leave the function when it is a direct statement
/// of the function body. Anywhere else it used to be taken as the value
/// of the enclosing block, so the function went on and returned its
/// trailing expression instead.
#[test]
fn return_outside_a_direct_fn_body_statement_is_an_error() {
    for source in [
        // inside an `if` branch of a function
        "public out\nwitness v\nfn f(x) { if x { return 1 } 2 }\nassert_eq(f(v), out)",
        "public out\nwitness v\nfn f(x) { if x { 1 } else { return 3 } }\nassert_eq(f(v), out)",
        "public out\nwitness v\n\
         fn f(x) { if x { 1 } else if x { return 3 } else { 2 } }\nassert_eq(f(v), out)",
        "public out\nwitness v\n\
         fn f(x) { if x { assert_eq(x, 1); return 1; assert_eq(x, 0) } 2 }\nassert_eq(f(v), out)",
        // as the function's trailing `if`
        "public out\nwitness v\nfn f(x) { if x { return 1 } else { return 2 } }\n\
         assert_eq(f(v), out)",
        // inside a nested block
        "public out\nwitness v\nfn f(x) { { return 1 } 2 }\nassert_eq(f(v), out)",
        "public out\nwitness v\nfn f(x) { let y = { return x }\n y }\nassert_eq(f(v), out)",
        // inside a `for`, directly or through a block / `if`
        "public out\nwitness a[3]\nfn f(a: Field[3]) { for i in 0..3 { { return a[i] } } 7 }\n\
         assert_eq(f(a), out)",
        "public out\nwitness a[3]\nwitness c\n\
         fn f(a: Field[3], c) { for i in 0..3 { if c { return a[i] } } 7 }\n\
         assert_eq(f(a, c), out)",
        // at the top level of a circuit
        "public out\nwitness v\nif v { return 5 }\nassert_eq(v, out)",
        "public out\nwitness v\n{ return 5 }\nassert_eq(v, out)",
        "public out\nwitness v\nreturn v",
        "public out\nfor i in 0..2 { return i }",
        "public out\nfor i in 0..2 { if i == 0 { return i } }",
        // array-returning functions
        "public out\nwitness v\n\
         fn g(x) -> Field[2] { let r = [x, x + 1]\n if x { return r }\n r }\n\
         let a = g(v)\nassert_eq(a[0], out)",
        "public out\nwitness v\n\
         fn g(x) -> Field[2] { let r = [x, x + 1]\n { return r }\n r }\n\
         let a = g(v)\nassert_eq(a[0], out)",
        "public out\nwitness v\n\
         fn g(x) -> Field[2] { let r = [x, x + 1]\n for i in 0..2 { return r }\n r }\n\
         let a = g(v)\nassert_eq(a[0], out)",
    ] {
        match compile_circuit(source) {
            Err(ProveIrError::UnsupportedOperation { description, .. }) => assert!(
                description.contains("return is not supported here"),
                "{source}: unexpected diagnostic: {description}"
            ),
            other => panic!("{source}: expected UnsupportedOperation, got {other:?}"),
        }
    }
}

#[test]
fn direct_return_in_a_fn_body_is_accepted() {
    for source in [
        "public out\nwitness v\nfn f(x) { return x + 1 }\nassert_eq(f(v), out)",
        // statements after a direct `return` are dead code
        "public out\nwitness v\nfn f(x) { return x + 1; assert_eq(x, 0) }\nassert_eq(f(v), out)",
        "public out\nwitness v\nfn f(x) { assert_eq(x, x); return }\nassert_eq(f(v), 0)",
        "public out\nwitness v\nfn g(x) -> Field[2] { let r = [x, x + 1]\n return r }\n\
         let a = g(v)\nassert_eq(a[0] + a[1], out)",
        "public out\nwitness v\nfn g(x) -> Field[2] { return [x, x + 1] }\n\
         let a = g(v)\nassert_eq(a[0] + a[1], out)",
        "public out\nwitness v\nfn g(x) -> Field[2] { [x, x + 1] }\n\
         let a = g(v)\nassert_eq(a[0] + a[1], out)",
        "public out\nwitness v\n\
         fn g(x) -> Field[2] { let r = [x, x + 1]\n return r\n assert_eq(x, 0) }\n\
         let a = g(v)\nassert_eq(a[0] + a[1], out)",
    ] {
        if let Err(e) = compile_circuit(source) {
            panic!("{source}: {e:?}");
        }
    }
}

#[test]
fn dead_code_after_a_direct_return_is_not_lowered() {
    let ir = compile_circuit(
        "public out\nwitness v\nfn f(x) { return x + 1; assert_eq(x, 0) }\nassert_eq(f(v), out)",
    )
    .unwrap();
    let asserts = ir
        .body
        .iter()
        .filter(|n| matches!(n, CircuitNode::AssertEq { .. }))
        .count();
    assert_eq!(asserts, 1, "{:#?}", ir.body);
}

/// Variables of the top-level `For` nodes, in order.
fn top_level_loop_vars(ir: &ProveIR) -> Vec<&str> {
    ir.body
        .iter()
        .filter_map(|n| match n {
            CircuitNode::For { var, .. } => Some(var.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn sequential_rolled_loops_share_the_loop_variable_name() {
    let ir = compile_prove_block(
        "public out\nfor i in 0..2 { assert_eq(i, i) }\nfor i in 0..3 { assert_eq(i, i) }",
        &[],
    )
    .unwrap();
    assert_eq!(top_level_loop_vars(&ir), ["i", "i"]);
}

#[test]
fn input_declared_after_a_loop_takes_its_name_back() {
    let ir = compile_prove_block(
        "public out\nfor i in 0..2 { assert_eq(i, i) }\nwitness i\n\
         for i in 0..3 { assert_eq(i, i) }\nfor i in 0..3 { assert_eq(i, i) }",
        &[],
    )
    .unwrap();
    let vars = top_level_loop_vars(&ir);
    assert_eq!(vars[0], "i");
    // Neither later loop may bind the witness's name.
    assert_eq!(vars.len(), 3);
    assert_ne!(vars[1], "i");
    assert_ne!(vars[2], "i");
}

#[test]
fn write_at_an_unrolled_index_leaves_the_enclosing_loop_rolled() {
    let ir = compile_prove_block(
        "public out\nwitness v\nwitness w\n\
         for i0 in 0..n { for i1 in 0..2 { mut t = [v, v]\n t[i1] = w\n\
         assert_eq(t[0] + t[1], out) } }",
        &["n"],
    )
    .unwrap();
    let loops: Vec<_> = ir
        .body
        .iter()
        .filter_map(|n| match n {
            CircuitNode::For { range, body, .. } => Some((range, body)),
            _ => None,
        })
        .collect();
    let [(range, body)] = loops.as_slice() else {
        panic!("expected one rolled loop, got {:#?}", ir.body);
    };
    assert!(matches!(range, ForRange::WithCapture { .. }), "{range:?}");
    // The inner loop is unrolled in place: two copies, no `For`.
    assert!(
        !body.iter().any(|n| matches!(n, CircuitNode::For { .. })),
        "{body:#?}"
    );
    let writes = body
        .iter()
        .filter(|n| matches!(n, CircuitNode::LetIndexed { .. }))
        .count();
    assert_eq!(writes, 2, "{body:#?}");
}

#[test]
fn scopes_leave_no_binding_state_behind() {
    // Shadowing in every flavour, a dropped rolled body, and an input
    // declared in it: once the block's scope is closed nothing is left.
    let source = "public out\nwitness v\nmut k = 1\nfn f() { k }\nk = k + v\nlet k = 9\n\
                  if v { mut k = 2\n k = k + 1 }\n\
                  for i in 0..2 { mut t = [v, v]\n t[i] = f()\n assert_eq(t[0], t[0]) }\n\
                  assert_eq(f() + k, out)";
    let (program, errors) = parse_program(source);
    assert!(errors.is_empty(), "parse errors: {errors:?}");
    let block = crate::ast_lower::helpers::program_to_block(source, program);
    let (_, compiler) = ProveIrCompiler::<Bn254Fr>::compile_into_instance(
        &block,
        &OuterScope::default(),
        None,
        None,
    )
    .unwrap();
    assert!(compiler.live_binding_values.is_empty());
    assert!(compiler.env.is_empty(), "{:?}", compiler.env);
    assert!(compiler.binding_ids.is_empty());
    assert!(compiler.const_loop_vars.is_empty());
    assert!(compiler.scopes.is_empty());
}

#[test]
fn dropped_rolled_body_does_not_declare_its_inputs() {
    // Zero iterations once unrolled: the declaration in the dropped
    // rolled body must not survive as an input of the circuit.
    let ir = compile_prove_block(
        "public out\nwitness v\n\
         for i in 0..0 { witness extra\n mut t = [v, v]\n t[i] = extra }\nassert_eq(v, out)",
        &[],
    )
    .unwrap();
    let names: Vec<&str> = ir.witness_inputs.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["v"]);
}
