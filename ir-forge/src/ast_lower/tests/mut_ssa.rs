use super::*;

// =====================================================================
// Mut-to-SSA desugaring tests
// =====================================================================

#[test]
fn mut_decl_basic() {
    let ir = compile_circuit("public x\nmut acc = x\nassert_eq(acc, x)").unwrap();
    // mut acc = x → Let { name: "acc", value: Var("x") }
    assert!(matches!(
        &ir.body[0],
        CircuitNode::Let { name, .. } if name == "acc"
    ));
}

#[test]
fn mut_reassignment_creates_ssa_version() {
    let ir = compile_circuit("public x\nmut acc = x\nacc = acc + 1\nassert_eq(acc, x)").unwrap();
    // body[0]: Let { name: "acc", value: Var("x") }
    // body[1]: Let { name: "acc$v1", value: BinOp(Add, Var("acc"), Const(1)) }
    // body[2]: AssertEq { Var("acc$v1"), Var("x") }
    assert!(matches!(
        &ir.body[0],
        CircuitNode::Let { name, .. } if name == "acc"
    ));
    assert!(matches!(
        &ir.body[1],
        CircuitNode::Let { name, .. } if name == "acc$v1"
    ));
    // AssertEq should reference the latest SSA name
    if let CircuitNode::AssertEq { lhs, .. } = &ir.body[2] {
        assert_eq!(*lhs, CircuitExpr::Var("acc$v1".into()));
    } else {
        panic!("expected AssertEq, got {:?}", ir.body[2]);
    }
}

#[test]
fn mut_multiple_reassignments() {
    let ir =
        compile_circuit("public x\nmut a = 0\na = a + 1\na = a + 2\na = a + 3\nassert_eq(a, x)")
            .unwrap();
    // Let("a"), Let("a$v1"), Let("a$v2"), Let("a$v3"), AssertEq(Var("a$v3"), ...)
    assert!(matches!(
        &ir.body[0],
        CircuitNode::Let { name, .. } if name == "a"
    ));
    assert!(matches!(
        &ir.body[1],
        CircuitNode::Let { name, .. } if name == "a$v1"
    ));
    assert!(matches!(
        &ir.body[2],
        CircuitNode::Let { name, .. } if name == "a$v2"
    ));
    assert!(matches!(
        &ir.body[3],
        CircuitNode::Let { name, .. } if name == "a$v3"
    ));
    // The final assert_eq should use a$v3
    if let CircuitNode::AssertEq { lhs, .. } = &ir.body[4] {
        assert_eq!(*lhs, CircuitExpr::Var("a$v3".into()));
    } else {
        panic!("expected AssertEq");
    }
}

#[test]
fn mut_reassignment_uses_previous_version() {
    // acc = acc + 1 should reference the PREVIOUS version of acc in the RHS
    let ir = compile_circuit("public x\nmut acc = x\nacc = acc + 1\nassert_eq(acc, x)").unwrap();
    // body[1]: Let { name: "acc$v1", value: BinOp(Add, Var("acc"), Const(1)) }
    if let CircuitNode::Let { value, .. } = &ir.body[1] {
        // The RHS should reference "acc" (v0), not "acc$v1"
        assert_eq!(
            *value,
            CircuitExpr::BinOp {
                op: CircuitBinOp::Add,
                lhs: Box::new(CircuitExpr::Var("acc".into())),
                rhs: Box::new(CircuitExpr::Const(FieldConst::one())),
            }
        );
    } else {
        panic!("expected Let node");
    }
}

#[test]
fn assign_to_immutable_errors() {
    let err = compile_circuit("public x\nlet a = x\na = 42\nassert_eq(a, x)").unwrap_err();
    assert!(
        matches!(err, ProveIrError::UnsupportedOperation { ref description, .. }
            if description.contains("not declared with `mut`")),
        "expected mut error, got {err}"
    );
}

#[test]
fn assign_to_undeclared_errors() {
    let err = compile_circuit("public x\nfoo = 42\nassert_eq(foo, x)").unwrap_err();
    assert!(matches!(err, ProveIrError::UnsupportedOperation { .. }));
}

#[test]
fn mut_in_accumulator_pattern() {
    // Common pattern: accumulate in a loop (simulated without for, just sequential)
    let ir = compile_circuit(
        "public total\n\
         witness a\n\
         witness b\n\
         witness c\n\
         mut acc = Field::ZERO\n\
         acc = acc + a\n\
         acc = acc + b\n\
         acc = acc + c\n\
         assert_eq(acc, total)",
    )
    .unwrap();
    assert_eq!(ir.public_inputs.len(), 1);
    assert_eq!(ir.witness_inputs.len(), 3);
    // acc, acc$v1, acc$v2, acc$v3, assert_eq
    assert_eq!(ir.body.len(), 5);
    // Last AssertEq should use acc$v3
    if let CircuitNode::AssertEq { lhs, .. } = &ir.body[4] {
        assert_eq!(*lhs, CircuitExpr::Var("acc$v3".into()));
    } else {
        panic!("expected AssertEq");
    }
}

// =====================================================================
// `mut` assignments inside `if` / `else`: branch isolation + Mux merge
// =====================================================================

/// `(name, then, else)` of every top-level `Let name = Mux(_, Var, Var)`.
fn merge_lets(ir: &ProveIR) -> Vec<(String, String, String)> {
    ir.body
        .iter()
        .filter_map(|n| match n {
            CircuitNode::Let {
                name,
                value:
                    CircuitExpr::Mux {
                        if_true, if_false, ..
                    },
                ..
            } => match (if_true.as_ref(), if_false.as_ref()) {
                (CircuitExpr::Var(t), CircuitExpr::Var(f)) => {
                    Some((name.clone(), t.clone(), f.clone()))
                }
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn contains_range_check(ir: &ProveIR) -> bool {
    format!("{:?}", ir.body).contains("RangeCheck")
}

#[test]
fn if_assignment_merges_with_pre_if_value() {
    let ir = compile_circuit(
        "public out\nwitness a\nwitness c\nmut acc = a\nif c { acc = acc + 10 }\nassert_eq(acc, out)",
    )
    .unwrap();
    assert_eq!(
        merge_lets(&ir),
        vec![(
            "acc$v2".to_string(),
            "acc$v1".to_string(),
            "acc".to_string()
        )]
    );
    // The merge shares the `if`'s condition temporary.
    let cond_of_if = ir.body.iter().find_map(|n| match n {
        CircuitNode::If { cond, .. } => Some(cond.clone()),
        _ => None,
    });
    let cond_of_merge = ir.body.iter().find_map(|n| match n {
        CircuitNode::Let {
            name,
            value: CircuitExpr::Mux { cond, .. },
            ..
        } if name == "acc$v2" => Some(cond.as_ref().clone()),
        _ => None,
    });
    assert!(cond_of_if.is_some());
    assert_eq!(cond_of_if, cond_of_merge);
    // Code after the `if` reads the merged value.
    assert!(matches!(
        ir.body.last(),
        Some(CircuitNode::AssertEq { lhs, .. }) if *lhs == CircuitExpr::Var("acc$v2".into())
    ));
}

#[test]
fn else_branch_reads_pre_if_value() {
    let ir = compile_circuit(
        "public out\nwitness a\nwitness c\nmut acc = a\n\
         if c { acc = 1 } else { acc = acc + 2 }\nassert_eq(acc, out)",
    )
    .unwrap();
    let else_body = ir
        .body
        .iter()
        .find_map(|n| match n {
            CircuitNode::If { else_body, .. } => Some(else_body),
            _ => None,
        })
        .expect("If node");
    // acc$v2 = acc + 2 — the pre-`if` `acc`, not the then branch's acc$v1.
    match &else_body[0] {
        CircuitNode::Let {
            name,
            value: CircuitExpr::BinOp { lhs, .. },
            ..
        } => {
            assert_eq!(name, "acc$v2");
            assert_eq!(**lhs, CircuitExpr::Var("acc".into()));
        }
        other => panic!("expected Let acc$v2, got {other:?}"),
    }
    assert_eq!(
        merge_lets(&ir),
        vec![(
            "acc$v3".to_string(),
            "acc$v1".to_string(),
            "acc$v2".to_string()
        )]
    );
}

#[test]
fn if_without_mut_writes_emits_no_merge() {
    let ir = compile_circuit(
        "public out\nwitness a\nwitness c\nmut acc = a\nmut other = a\n\
         if c { let t = acc + 1\n assert_eq(t, t) }\nassert_eq(acc + other, out)",
    )
    .unwrap();
    assert!(merge_lets(&ir).is_empty());
}

#[test]
fn shadowing_mut_in_branch_emits_no_merge_for_outer() {
    let ir = compile_circuit(
        "public out\nwitness a\nwitness c\nmut acc = a\n\
         if c { mut acc = 99\n acc = acc + 1 }\nassert_eq(acc, out)",
    )
    .unwrap();
    assert!(merge_lets(&ir).is_empty(), "{:#?}", ir.body);
    assert!(matches!(
        ir.body.last(),
        Some(CircuitNode::AssertEq { lhs, .. }) if *lhs == CircuitExpr::Var("acc".into())
    ));
}

#[test]
fn update_before_shadow_in_branch_is_merged() {
    let ir = compile_circuit(
        "public out\nwitness a\nwitness c\nmut acc = a\n\
         if c { acc = acc + 5\n let acc = 100\n assert_eq(acc, 100) }\nassert_eq(acc, out)",
    )
    .unwrap();
    assert_eq!(
        merge_lets(&ir),
        vec![(
            "acc$v2".to_string(),
            "acc$v1".to_string(),
            "acc".to_string()
        )]
    );
}

#[test]
fn multiple_mut_merges_are_deterministic_and_sorted() {
    let source = "public out\nwitness a\nwitness c\n\
                  mut zeta = a\nmut alpha = a\nmut mid = a\nmut same = a\n\
                  if c { zeta = zeta + 1\n mid = mid + 2\n alpha = alpha + 3 } else { mid = 0 }\n\
                  assert_eq(zeta + alpha + mid + same, out)";
    let first = compile_circuit(source).unwrap();
    let merged: Vec<String> = merge_lets(&first).into_iter().map(|(n, _, _)| n).collect();
    assert_eq!(merged, vec!["alpha$v2", "mid$v3", "zeta$v2"]);
    for _ in 0..16 {
        let again = compile_circuit(source).unwrap();
        assert_eq!(format!("{:?}", again.body), format!("{:?}", first.body));
    }
}

#[test]
fn merge_keeps_bool_only_when_both_branches_are_bool() {
    // Bool on both sides: binding the merged value as Bool needs no check.
    let typed = compile_circuit(
        "public out\nwitness c\nmut acc: Bool = false\nif c { acc = true }\n\
         let flag: Bool = acc\nassert_eq(flag, out)",
    )
    .unwrap();
    assert!(!contains_range_check(&typed), "{:#?}", typed.body);

    // Bool vs Field: the merged value is untyped, so a Bool annotation
    // must constrain it.
    let mixed = compile_circuit(
        "public out\nwitness c\nmut acc = false\nif c { acc = 42 }\n\
         let flag: Bool = acc\nassert_eq(flag, out)",
    )
    .unwrap();
    assert!(contains_range_check(&mixed), "{:#?}", mixed.body);
}

#[test]
fn error_in_either_branch_propagates() {
    for branches in [
        "if c { acc = missing } else { acc = acc + 1 }",
        "if c { acc = acc + 1 } else { acc = missing }",
        "if c { acc = acc + 1 } else if c { acc = missing }",
    ] {
        let source = format!(
            "public out\nwitness a\nwitness c\nmut acc = a\n{branches}\nassert_eq(acc, out)"
        );
        assert!(compile_circuit(&source).is_err(), "{branches}");
    }
}

// ── Arrays written inside branches ──────────────────────────

/// `(name, elements)` of every `LetArray` in `nodes`, in order.
fn let_arrays(nodes: &[CircuitNode]) -> Vec<(String, Vec<CircuitExpr>)> {
    nodes
        .iter()
        .filter_map(|n| match n {
            CircuitNode::LetArray { name, elements, .. } => Some((name.clone(), elements.clone())),
            _ => None,
        })
        .collect()
}

fn the_if(ir: &ProveIR) -> (&CircuitExpr, &[CircuitNode], &[CircuitNode]) {
    ir.body
        .iter()
        .find_map(|n| match n {
            CircuitNode::If {
                cond,
                then_body,
                else_body,
                ..
            } => Some((cond, then_body.as_slice(), else_body.as_slice())),
            _ => None,
        })
        .expect("If node")
}

fn var(name: &str) -> CircuitExpr {
    CircuitExpr::Var(name.into())
}

fn mux(cond: &CircuitExpr, t: &str, f: &str) -> CircuitExpr {
    CircuitExpr::Mux {
        cond: Box::new(cond.clone()),
        if_true: Box::new(var(t)),
        if_false: Box::new(var(f)),
    }
}

/// Number of `Mux` elements in the top-level `LetArray`s (array merges).
fn count_merge_muxes(ir: &ProveIR) -> usize {
    let_arrays(&ir.body)
        .iter()
        .flat_map(|(_, elements)| elements)
        .filter(|e| matches!(e, CircuitExpr::Mux { .. }))
        .count()
}

#[test]
fn array_write_in_branch_goes_to_a_private_copy() {
    let ir = compile_circuit(
        "public out\nwitness a\nwitness c\nmut arr = [a, 2]\n\
         if c { arr[0] = 10 } else { arr[0] = arr[0] + 5 }\nassert_eq(arr[0], out)",
    )
    .unwrap();
    let (cond, then_body, else_body) = the_if(&ir);
    let pre = vec![var("arr_0"), var("arr_1")];

    // then: arr$v1 = [arr_0, arr_1]; arr$v1[0] = 10
    assert_eq!(let_arrays(then_body), [("arr$v1".to_string(), pre.clone())]);
    match &then_body[1] {
        CircuitNode::LetIndexed { array, value, .. } => {
            assert_eq!(array, "arr$v1");
            assert_eq!(*value, CircuitExpr::Const(FieldConst::from_u64(10)));
        }
        other => panic!("expected LetIndexed, got {other:?}"),
    }
    // else: arr$v2 = [arr_0, arr_1]; arr$v2[0] = arr$v2_0 + 5 — the copy
    // is taken from the pre-`if` array, not from `then`'s.
    assert_eq!(let_arrays(else_body), [("arr$v2".to_string(), pre)]);
    match &else_body[1] {
        CircuitNode::LetIndexed { array, value, .. } => {
            assert_eq!(array, "arr$v2");
            assert!(
                matches!(value, CircuitExpr::BinOp { lhs, .. } if **lhs == var("arr$v2_0")),
                "{value:?}"
            );
        }
        other => panic!("expected LetIndexed, got {other:?}"),
    }

    // merge: arr$v3 = [Mux(c, arr$v1_i, arr$v2_i)], read by the assert.
    assert_eq!(
        let_arrays(&ir.body).last().unwrap(),
        &(
            "arr$v3".to_string(),
            vec![
                mux(cond, "arr$v1_0", "arr$v2_0"),
                mux(cond, "arr$v1_1", "arr$v2_1"),
            ]
        )
    );
    assert!(matches!(
        ir.body.last().unwrap(),
        CircuitNode::AssertEq { lhs, .. } if *lhs == var("arr$v3_0")
    ));
}

#[test]
fn array_written_in_one_branch_merges_with_pre_if_array() {
    let ir = compile_circuit(
        "public out\nwitness a\nwitness c\nmut arr = [a, 2]\n\
         if c { arr[0] = 10 } else { let b = arr[0]\n assert_eq(b, a) }\nassert_eq(arr[0], out)",
    )
    .unwrap();
    let (cond, then_body, else_body) = the_if(&ir);
    assert_eq!(let_arrays(then_body).len(), 1);
    // `else` does not write: no copy, and it reads the pre-`if` element.
    assert!(let_arrays(else_body).is_empty());
    assert!(matches!(
        &else_body[0],
        CircuitNode::Let { value, .. } if *value == var("arr_0")
    ));
    assert_eq!(
        let_arrays(&ir.body).last().unwrap().1,
        [
            mux(cond, "arr$v1_0", "arr_0"),
            mux(cond, "arr$v1_1", "arr_1")
        ]
    );
}

#[test]
fn array_shadowed_inside_branch_gets_no_copy_and_no_merge() {
    // The branch only writes its own `arr`.
    let ir = compile_circuit(
        "public out\nwitness c\nmut arr = [1, 2]\n\
         if c { mut arr = [9, 9]\n arr[0] = 8 }\nassert_eq(arr[0], out)",
    )
    .unwrap();
    let (_, then_body, _) = the_if(&ir);
    // Only the shadowing declaration itself.
    assert_eq!(let_arrays(then_body).len(), 1, "{then_body:#?}");
    assert_eq!(let_arrays(&ir.body).len(), 1, "{:#?}", ir.body);
    assert_eq!(count_merge_muxes(&ir), 0, "{:#?}", ir.body);
    assert!(matches!(
        ir.body.last().unwrap(),
        CircuitNode::AssertEq { lhs, .. } if *lhs == var("arr_0")
    ));
}

#[test]
fn array_update_before_shadow_in_branch_is_merged() {
    let ir = compile_circuit(
        "public out\nwitness c\nmut arr = [1, 2]\n\
         if c { arr[0] = 10\n mut arr = [9, 9]\n arr[0] = 8 }\nassert_eq(arr[0], out)",
    )
    .unwrap();
    let (cond, then_body, _) = the_if(&ir);
    // The outer write lands in the copy, the inner one in the shadow.
    let written: Vec<&str> = then_body
        .iter()
        .filter_map(|n| match n {
            CircuitNode::LetIndexed { array, .. } => Some(array.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(written.len(), 2);
    assert_eq!(written[0], "arr$v1");
    assert_ne!(written[1], "arr$v1");
    assert_eq!(
        let_arrays(&ir.body).last().unwrap().1,
        [
            mux(cond, "arr$v1_0", "arr_0"),
            mux(cond, "arr$v1_1", "arr_1")
        ]
    );
}

#[test]
fn array_write_outside_branch_or_to_branch_local_array_is_direct() {
    let ir = compile_circuit(
        "public out\nwitness a\nwitness c\nmut arr = [a, 2]\narr[0] = 7\n\
         if c { mut tmp = [a, 0]\n tmp[1] = 3 }\nassert_eq(arr[0], out)",
    )
    .unwrap();
    assert_eq!(count_merge_muxes(&ir), 0, "{:#?}", ir.body);
    assert!(matches!(
        &ir.body[1],
        CircuitNode::LetIndexed { array, .. } if array == "arr"
    ));
}

#[test]
fn bool_array_stays_bool_through_copy_and_merge() {
    // Reading the merged element into a `Bool` needs no range check.
    let ir = compile_circuit(
        "public out\nwitness c\nmut flags: Bool[2] = [true, false]\n\
         if c { flags[0] = false }\nlet b: Bool = flags[0]\nassert_eq(b, out)",
    )
    .unwrap();
    assert!(!contains_range_check(&ir), "{:#?}", ir.body);
}

#[test]
fn whole_assignment_to_mut_array_is_rejected() {
    let err = compile_circuit("public out\nmut arr = [1, 2]\narr = 5\nassert_eq(arr[0], out)")
        .unwrap_err();
    assert!(
        matches!(err, ProveIrError::TypeMismatch { .. }),
        "got {err:?}"
    );
}

#[test]
fn loop_writing_outer_array_is_unrolled() {
    for body in ["arr[i] = a + i", "arr[i] = arr[i] + 1", "arr[i] = 10"] {
        let ir = compile_circuit(&format!(
            "public out\nwitness a\nwitness c\nmut arr = [a, 2]\n\
             if c {{ for i in 0..2 {{ {body} }} }}\nassert_eq(arr[0], out)"
        ))
        .unwrap();
        let (_, then_body, _) = the_if(&ir);
        assert!(
            !then_body
                .iter()
                .any(|n| matches!(n, CircuitNode::For { .. })),
            "{body}: {then_body:#?}"
        );
        let writes = then_body
            .iter()
            .filter(|n| matches!(n, CircuitNode::LetIndexed { array, .. } if array == "arr$v1"))
            .count();
        assert_eq!(writes, 2, "{body}: {then_body:#?}");
    }
    // A loop that only writes an array of its own stays rolled.
    let ir = compile_circuit(
        "public out\nwitness a\nfor i in 0..2 { mut tmp = [a, 0]\n tmp[1] = i }\nassert_eq(a, out)",
    )
    .unwrap();
    assert!(ir.body.iter().any(|n| matches!(n, CircuitNode::For { .. })));
}
