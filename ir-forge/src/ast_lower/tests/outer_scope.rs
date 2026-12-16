use super::*;

// OuterScope function tests
// =====================================================================

#[test]
fn outer_scope_fn_in_prove_block() {
    // Parse a FnDecl to pass via OuterScope
    let (prog, _) = achronyme_parser::parse_program("fn double(x) { x * 2 }");
    let fn_stmt = prog.stmts[0].clone();

    let outer = OuterScope {
        values: [("val", OuterScopeEntry::Scalar)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        functions: vec![fn_stmt],
        ..Default::default()
    };
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public expected\nassert_eq(double(val), expected)",
        &outer,
    )
    .unwrap();
    assert_eq!(ir.public_inputs.len(), 1);
    assert_eq!(ir.captures.len(), 1);
    assert_eq!(ir.captures[0].name, "val");
}

#[test]
fn outer_scope_fn_in_circuit() {
    // Functions before circuit declaration should be available via OuterScope
    let source = "\
        fn double(x) { x * 2 }\n\
        circuit test(a: Public, out: Public) {\n\
            assert_eq(double(a), out)\n\
        }";
    let ir = ProveIrCompiler::<Bn254Fr>::compile_circuit(source, None).unwrap();
    assert_eq!(ir.public_inputs.len(), 2);
    // double(a) should have been inlined — no function calls remain
    assert!(ir
        .body
        .iter()
        .any(|n| matches!(n, CircuitNode::AssertEq { .. })));
}

#[test]
fn outer_scope_fn_overridden_by_local() {
    // A local fn with the same name should override the outer scope fn
    let (prog, _) = achronyme_parser::parse_program("fn double(x) { x * 2 }");
    let fn_stmt = prog.stmts[0].clone();

    let outer = OuterScope {
        values: [("val", OuterScopeEntry::Scalar)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        functions: vec![fn_stmt],
        ..Default::default()
    };
    // Local fn triple overrides nothing, but local double overrides outer double
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "fn double(x) { x * 3 }\npublic expected\nassert_eq(double(val), expected)",
        &outer,
    )
    .unwrap();
    // Should compile without error — the local double (x*3) is used
    assert_eq!(ir.public_inputs.len(), 1);
}

// ── Dynamic loop bounds ─────────────────────────────────────

#[test]
fn dynamic_loop_bound_capture() {
    // `for i in 0..n` where n is a capture from outer scope. Body has
    // no mut accumulator, so the rolled `WithCapture` path is preserved
    // (instantiation resolves n from captures). The carry-set
    // detection only diverts to eager-unroll when a carry-set is
    // present.
    let outer = OuterScope {
        values: [
            ("n", OuterScopeEntry::Scalar),
            ("a", OuterScopeEntry::Scalar),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
        functions: vec![],
        ..Default::default()
    };
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public result\nfor i in 0..n { assert_eq(a, a) }\nassert_eq(result, result)",
        &outer,
    )
    .unwrap();
    assert!(!ir.captures.is_empty(), "n should be a capture");
    assert!(
        ir.body.iter().any(|n| matches!(
            n,
            CircuitNode::For {
                range: ForRange::WithCapture { start: 0, .. },
                ..
            }
        )),
        "expected For with WithCapture range"
    );
}

#[test]
fn dynamic_loop_bound_expr() {
    // `for i in 0..n+1` where n is a capture. Body has no mut
    // accumulator — same rationale as `dynamic_loop_bound_capture`.
    let outer = OuterScope {
        values: [
            ("n", OuterScopeEntry::Scalar),
            ("a", OuterScopeEntry::Scalar),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
        functions: vec![],
        ..Default::default()
    };
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public result\nfor i in 0..n+1 { assert_eq(a, a) }\nassert_eq(result, result)",
        &outer,
    )
    .unwrap();
    assert!(
        ir.body.iter().any(|n| matches!(
            n,
            CircuitNode::For {
                range: ForRange::WithExpr { start: 0, .. },
                ..
            }
        )),
        "expected For with WithExpr range"
    );
}

#[test]
fn for_loop_eager_unroll_over_captured_array() {
    let outer = OuterScope {
        values: [("arr", OuterScopeEntry::Array(2))]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        functions: vec![],
        ..Default::default()
    };
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public out\nmut acc = 0\nfor x in arr { acc = acc + x }\nassert_eq(acc, out)",
        &outer,
    )
    .unwrap();
    let cap_names: Vec<&str> = ir.captures.iter().map(|c| c.name.as_str()).collect();
    assert!(
        cap_names.contains(&"arr_0") && cap_names.contains(&"arr_1"),
        "expected arr_0 and arr_1 in captures, got {cap_names:?}"
    );
}

#[test]
fn captured_array_shadowed_elem_still_captures() {
    let outer = OuterScope {
        values: [
            ("arr", OuterScopeEntry::Array(2)),
            ("root", OuterScopeEntry::Scalar),
            ("leaf", OuterScopeEntry::Scalar),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
        functions: vec![],
        ..Default::default()
    };
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public out\n\
         fn sum2(xs: Field[2]) { xs[0] + xs[1] }\n\
         let arr_0 = 999\n\
         assert_eq(sum2(arr), out)\n\
         assert_eq(arr_0, 999)\n\
         let dirs = [0, 0]\n\
         merkle_verify(root, leaf, arr, dirs)",
        &outer,
    )
    .unwrap();
    let cap_names: Vec<&str> = ir.captures.iter().map(|c| c.name.as_str()).collect();
    assert!(
        cap_names.contains(&"arr_0") && cap_names.contains(&"arr_1"),
        "expected arr_0 and arr_1 in captures despite shadowing `let arr_0`, got {cap_names:?}"
    );
}

#[test]
fn explicit_input_array_overrides_outer_scope_captures() {
    // Both a matching outer-scope array and a colliding outer-scope scalar
    // (`arr_0`) must be shadowed completely by an explicit `public`/`witness`
    // input declaration across fn passing/returning, eager `for` unroll, and
    // array-consuming builtins (`merkle_verify`).
    for outer in [
        OuterScope {
            values: [("arr", OuterScopeEntry::Array(2))]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
            ..Default::default()
        },
        OuterScope {
            values: [("arr_0", OuterScopeEntry::Scalar)]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
            ..Default::default()
        },
    ] {
        let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
            "public arr[2]\n\
             public bits[2]: Bool\n\
             public root\n\
             public leaf\n\
             fn sum2(xs: Field[2]) { xs[0] + xs[1] }\n\
             fn id2(xs: Field[2]) -> Field[2] { xs }\n\
             let copy = id2(arr)\n\
             mut s = 0\n\
             for x in arr { s = s + x }\n\
             assert_eq(sum2(copy), s)\n\
             merkle_verify(root, leaf, arr, bits)",
            &outer,
        )
        .unwrap();
        assert!(
            ir.captures.is_empty(),
            "explicit input array must not produce captures: {:?}",
            ir.captures
        );
        assert!(
            ir.capture_arrays.is_empty(),
            "explicit input array must not produce capture_arrays: {:?}",
            ir.capture_arrays
        );
        ir.instantiate::<Bn254Fr>(&HashMap::new(), None)
            .expect("explicit input array must instantiate with empty captures");
    }

    // Same for an explicit `witness arr: Bool[2]` overriding an outer array.
    let outer_bool = OuterScope {
        values: [("bits", OuterScopeEntry::Array(2))]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        ..Default::default()
    };
    let ir_bool = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public out\n\
         witness bits[2]: Bool\n\
         fn sum_b(xs: Bool[2]) { xs[0] + xs[1] }\n\
         assert_eq(sum_b(bits), out)",
        &outer_bool,
    )
    .unwrap();
    assert!(ir_bool.captures.is_empty());
    assert!(ir_bool.capture_arrays.is_empty());
    ir_bool
        .instantiate::<Bn254Fr>(&HashMap::new(), None)
        .unwrap();
}
