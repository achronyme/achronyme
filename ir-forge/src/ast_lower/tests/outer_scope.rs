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

// ── Constant index into a captured array ─────────────────────

fn outer_with_array(name: &str, len: usize) -> OuterScope {
    OuterScope {
        values: [(name.to_string(), OuterScopeEntry::Array(len))]
            .into_iter()
            .collect(),
        ..Default::default()
    }
}

fn first_assert_lhs(ir: &ProveIR) -> CircuitExpr {
    ir.body
        .iter()
        .find_map(|n| match n {
            CircuitNode::AssertEq { lhs, .. } => Some(lhs.clone()),
            _ => None,
        })
        .expect("AssertEq node")
}

#[test]
fn const_index_into_captured_array_reads_capture() {
    // `arr` is not redeclared, so `arr[1]` is the capture `arr_1` and
    // must be recorded as one — a plain `Var` would be unbound at
    // instantiation.
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public out\nassert_eq(arr[1], out)",
        &outer_with_array("arr", 3),
    )
    .unwrap();
    assert_eq!(first_assert_lhs(&ir), CircuitExpr::Capture("arr_1".into()));
    assert!(
        ir.captures.iter().any(|c| c.name == "arr_1"),
        "arr_1 must be a recorded capture: {:?}",
        ir.captures
    );

    // Only the element that is read becomes a capture, and it alone is
    // enough to instantiate.
    assert_eq!(ir.captures.len(), 1, "{:?}", ir.captures);
    assert!(ir.capture_arrays.is_empty(), "{:?}", ir.capture_arrays);
    let captures: HashMap<String, FieldElement> =
        [("arr_1".to_string(), FieldElement::from_u64(11))]
            .into_iter()
            .collect();
    ir.instantiate::<Bn254Fr>(&captures, None)
        .expect("captured element must resolve at instantiation");
}

#[test]
fn const_index_into_overriding_input_array_reads_input() {
    for decl in ["public arr[3]", "witness arr[3]"] {
        let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
            &format!("public out\n{decl}\nassert_eq(arr[1], out)"),
            &outer_with_array("arr", 3),
        )
        .unwrap();
        assert_eq!(
            first_assert_lhs(&ir),
            CircuitExpr::Var("arr_1".into()),
            "{decl}"
        );
        assert!(ir.captures.is_empty(), "{decl}: {:?}", ir.captures);
        ir.instantiate::<Bn254Fr>(&HashMap::new(), None)
            .unwrap_or_else(|e| panic!("{decl}: {e:?}"));
    }
}

// ── Whole-array operations on a captured array ───────────────

fn array_captures(name: &str, values: &[u64]) -> HashMap<String, FieldElement> {
    values
        .iter()
        .enumerate()
        .map(|(i, v)| (format!("{name}_{i}"), FieldElement::from_u64(*v)))
        .collect()
}

/// Compile `source` capturing `arr` (3 elements); it must list `arr` as
/// a captured array, capture all of its elements and instantiate.
fn assert_captures_whole_array(source: &str) {
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer_with_array("arr", 3))
        .unwrap_or_else(|e| panic!("{source}: {e:?}"));
    let mut names: Vec<&str> = ir.captures.iter().map(|c| c.name.as_str()).collect();
    names.sort();
    assert_eq!(names, ["arr_0", "arr_1", "arr_2"], "{source}");
    assert_eq!(ir.capture_arrays.len(), 1, "{source}");
    assert_eq!(ir.capture_arrays[0].name, "arr", "{source}");
    assert_eq!(ir.capture_arrays[0].size, 3, "{source}");
    ir.instantiate::<Bn254Fr>(&array_captures("arr", &[10, 20, 30]), None)
        .unwrap_or_else(|e| panic!("{source}: {e:?}"));
}

#[test]
fn const_and_loop_index_into_captured_array() {
    // The constant read alone captures only `arr_1`; the loop read
    // addresses the array by name and needs every element.
    assert_captures_whole_array(
        "public out\nassert_eq(arr[1], out)\n\
         for i in 0..3 { assert_eq(arr[i], arr[i]) }",
    );
    // Same when the loop read comes first.
    assert_captures_whole_array(
        "public out\nfor i in 0..3 { assert_eq(arr[i], arr[i]) }\nassert_eq(arr[1], out)",
    );
}

#[test]
fn len_of_captured_array() {
    assert_captures_whole_array("public out\nassert_eq(arr.len(), out)");
    assert_captures_whole_array("public out\nassert_eq(arr[1] + arr.len(), out)");
}

#[test]
fn rolled_for_over_captured_array() {
    let source = "public out\nfor x in arr { assert_eq(x, x) }\nassert_eq(arr[1], out)";
    assert_captures_whole_array(source);
    // No mutable carry: the loop stays rolled and names the array.
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer_with_array("arr", 3))
        .unwrap();
    assert!(ir.body.iter().any(|n| matches!(
        n,
        CircuitNode::For { range: ForRange::Array(name), .. } if name == "arr"
    )));
}

#[test]
fn whole_array_ops_on_local_shadow_capture_nothing() {
    // A local array shadowing the captured one is not a capture.
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public out\nwitness a\nlet arr = [a, a, a]\n\
         for i in 0..3 { assert_eq(arr[i], a) }\nassert_eq(arr.len(), out)",
        &outer_with_array("arr", 3),
    )
    .unwrap();
    assert!(ir.captures.is_empty(), "{:?}", ir.captures);
    assert!(ir.capture_arrays.is_empty(), "{:?}", ir.capture_arrays);
    ir.instantiate::<Bn254Fr>(&HashMap::new(), None).unwrap();
}

#[test]
fn capture_arrays_order_is_deterministic() {
    let names = ["zeta", "alpha", "mid", "beta", "omega", "gamma"];
    let source = format!(
        "public out\nassert_eq({}, out)",
        names
            .iter()
            .map(|n| format!("{n}.len()"))
            .collect::<Vec<_>>()
            .join(" + ")
    );
    let mut sorted = names.to_vec();
    sorted.sort();
    let mut first_bytes = None;
    // Each `OuterScope` hashes with its own random state.
    for _ in 0..16 {
        let outer = OuterScope {
            values: names
                .iter()
                .map(|n| (n.to_string(), OuterScopeEntry::Array(2)))
                .collect(),
            ..Default::default()
        };
        let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(&source, &outer).unwrap();
        let listed: Vec<&str> = ir.capture_arrays.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(listed, sorted);
        let bytes = ir.to_bytes(memory::PrimeId::Bn254).unwrap();
        assert_eq!(first_bytes.get_or_insert_with(|| bytes.clone()), &bytes);
    }
}

#[test]
fn outer_scalar_arr_0_does_not_collide_when_outer_array_arr_is_unused() {
    let outer = OuterScope {
        values: [
            ("arr", OuterScopeEntry::Array(2)),
            ("arr_0", OuterScopeEntry::Scalar),
            ("arr_1", OuterScopeEntry::Scalar),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
        ..Default::default()
    };
    let (block, errors) =
        achronyme_parser::parse_program("public out\nassert_eq(arr_0 + arr_1, out)");
    assert!(errors.is_empty());
    let block = achronyme_parser::ast::Block {
        stmts: block.stmts,
        span: achronyme_parser::ast::Span {
            byte_start: 0,
            byte_end: 0,
            line_start: 1,
            col_start: 1,
            line_end: 1,
            col_end: 1,
        },
    };
    let (ir, used_arrays) =
        ProveIrCompiler::<Bn254Fr>::compile_with_used_arrays(&block, &outer).unwrap();
    assert!(
        used_arrays.is_empty(),
        "unused outer array `arr` must not be marked used: {used_arrays:?}"
    );
    assert!(
        ir.capture_arrays.is_empty(),
        "independent scalars `arr_0`/`arr_1` must not synthesize CaptureArrayDef for unused `arr`: {:?}",
        ir.capture_arrays
    );
}

#[test]
fn outer_array_and_outer_scalar_arr_0_both_used_is_rejected() {
    let outer = OuterScope {
        values: [
            ("arr", OuterScopeEntry::Array(2)),
            ("arr_0", OuterScopeEntry::Scalar),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
        ..Default::default()
    };
    // Both `arr[1]` and outer scalar `arr_0` captured in the same block.
    let err = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public out\nassert_eq(arr_0 + arr[1], out)",
        &outer,
    )
    .unwrap_err();
    assert!(
        format!("{err}").contains("arr_0") && format!("{err}").contains("arr"),
        "expected flat-name collision error naming `arr_0` and `arr`, got: {err}"
    );

    // Public scalar `arr_0` combined with captured outer array `arr[1]`.
    let err = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public arr_0\npublic out\nassert_eq(arr_0 + arr[1], out)",
        &outer,
    )
    .unwrap_err();
    assert!(
        format!("{err}").contains("arr_0") && format!("{err}").contains("arr"),
        "expected flat-name collision error for public `arr_0` + `arr[1]`, got: {err}"
    );

    // Public scalar `arr_0` combined with `arr[0]` must NOT silently alias `arr[0]` to `arr_0`.
    let err = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public arr_0\nassert_eq(arr[0], 1)\nassert_eq(arr_0, 4)",
        &outer,
    )
    .unwrap_err();
    assert!(
        format!("{err}").contains("arr_0") && format!("{err}").contains("arr"),
        "expected flat-name collision error for public `arr_0` + `arr[0]`, got: {err}"
    );
}

#[test]
fn for_loop_var_named_arr_0_over_captured_arr_is_accepted() {
    let outer = OuterScope {
        values: [
            ("arr", OuterScopeEntry::Array(2)),
            ("arr_0", OuterScopeEntry::Scalar),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
        ..Default::default()
    };
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public out\nmut acc = 0\nfor arr_0 in arr { acc = acc + arr_0 }\nassert_eq(acc, out)",
        &outer,
    )
    .unwrap();
    assert_eq!(ir.capture_arrays.len(), 1);
    assert_eq!(ir.capture_arrays[0].name, "arr");
}

#[test]
fn public_array_input_does_not_alias_outer_scalar_arr_0() {
    // Both `arr` and `arr_0` in outer scope, plus `public arr[2]` in block:
    // reading bare `arr_0` must collide with `public arr[2]`, never silently
    // read `arr[0]`.
    let outer = OuterScope {
        values: [
            ("arr", OuterScopeEntry::Array(2)),
            ("arr_0", OuterScopeEntry::Scalar),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
        ..Default::default()
    };
    let err = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public arr[2]\nassert_eq(arr[0] + arr_0, 2)",
        &outer,
    )
    .unwrap_err();
    assert!(
        format!("{err}").contains("arr_0") && format!("{err}").contains("arr"),
        "expected collision error for `public arr[2]` + outer scalar `arr_0`, got: {err}"
    );

    // Same when ONLY outer scalar `arr_0` exists (no outer `arr`):
    let outer_only_scalar = OuterScope {
        values: [("arr_0", OuterScopeEntry::Scalar)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        ..Default::default()
    };
    let err = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public arr[2]\nassert_eq(arr_0, 1)",
        &outer_only_scalar,
    )
    .unwrap_err();
    assert!(
        format!("{err}").contains("arr_0") && format!("{err}").contains("arr"),
        "expected collision error for `public arr[2]` + bare outer `arr_0`, got: {err}"
    );

    // When outer `arr_0` is NOT referenced, `public arr[2]` still succeeds cleanly.
    let ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(
        "public arr[2]\nassert_eq(arr[0] + arr[1], 3)",
        &outer,
    )
    .unwrap();
    assert!(ir.captures.is_empty());
}
