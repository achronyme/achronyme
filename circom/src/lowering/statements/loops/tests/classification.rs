use super::*;

#[test]
fn classify_num2bits_loop_with_outer_acc_unrolls() {
    // Num2Bits-style loop with an outer-scope accumulator: the
    // body writes both the indexed signal `out[i]` AND mutates
    // the outer-scope `lc1`. The SymbolicIndexedEffect path can't
    // carry the cross-iteration `lc1 += ...` shape, so the
    // classifier escalates to `IndexedAssignmentLoop` (unroll at
    // lowering).
    let stmts = extract_template_body(
        r#"
            template T(n) {
                signal input in;
                signal output out[n];
                var lc1 = 0;
                for (var i = 0; i < n; i++) {
                    out[i] <-- (in >> i) & 1;
                    lc1 += out[i];
                }
            }
            "#,
    );
    let for_body = match stmts.iter().find_map(|s| match s {
        Stmt::For { body, .. } => Some(&body.stmts),
        _ => None,
    }) {
        Some(b) => b.clone(),
        None => panic!("expected a for loop"),
    };
    let env = env_with_locals(&["lc1", "out"]);
    assert_eq!(
        classify_loop_body(&for_body, &env, "i"),
        Some(LoopLowering::IndexedAssignmentLoop),
    );
}

#[test]
fn classify_noindex_var_only_loop_is_none() {
    // Loop body has no array indexing on the loop var and writes
    // nothing that outlives an iteration (`t` is declared inside the
    // body) — stays as `CircuitNode::For`. Instantiate time still
    // unrolls per iteration, but nothing needs the loop var as a
    // const at emission time.
    //
    // This test originally used `sum = sum + 1` over an outer `sum`
    // and pinned `None` for it. That expectation WAS soundness
    // finding C1: a rolled loop cannot carry `sum` across iterations.
    // The accumulator shape is now pinned to unroll by
    // `classify_var_only_outer_accumulator_unrolls` below.
    let stmts = extract_template_body(
        r#"
            template T(n) {
                signal output s;
                var sum = 0;
                for (var i = 0; i < n; i++) {
                    var t = i + 1;
                }
                s <== sum;
            }
            "#,
    );
    let for_body = match stmts.iter().find_map(|s| match s {
        Stmt::For { body, .. } => Some(&body.stmts),
        _ => None,
    }) {
        Some(b) => b.clone(),
        None => panic!("expected a for loop"),
    };
    let env = LoweringEnv::new();
    assert_eq!(classify_loop_body(&for_body, &env, "i"), None);
}

/// Classify the first `for` body of `template T() { <body> }` with
/// `locals` registered in the env, as a top-level or inlined template.
fn classify_first_for(body: &str, locals: &[&str], inlined: bool) -> Option<LoopLowering> {
    let src = format!("template T() {{ signal input in; signal output o; {body} }}");
    let (for_body, loop_var) = extract_first_for_body(&src);
    let mut env = env_with_locals(locals);
    env.is_inlined = inlined;
    classify_loop_body(&for_body, &env, &loop_var)
}

#[test]
fn classify_var_only_outer_accumulator_unrolls() {
    // C1: every way of writing an outer `var` from a var-only body
    // must force a lowering-time unroll, in a top-level template and
    // in an inlined sub-template alike.
    let bodies = [
        "var w = 5; for (var k = 0; k < 3; k++) { w = w + 10; }",
        "var w = 0; for (var k = 0; k < 3; k++) { w++; }",
        "var w = 0; for (var k = 0; k < 3; k++) { ++w; }",
        "var w = 9; for (var k = 0; k < 3; k++) { w--; }",
        "var w = 9; for (var k = 0; k < 3; k++) { --w; }",
        "var w = 1; for (var k = 0; k < 3; k++) { w = w + w; }",
        "var w = 5; for (var k = 0; k < 3; k++) { w += 10; }",
        "var w = 5; for (var k = 0; k < 3; k++) { w -= 1; }",
        "var w = 1; for (var k = 0; k < 3; k++) { w *= 2; }",
        "var w = 0; for (var k = 0; k < 3; k++) { w += k; }",
        "var w = 0; for (var k = 0; k < 3; k++) { w = w + k; }",
        "var w = 1; for (var k = 0; k < 3; k++) { w = w * 2 + k; }",
        // No carry, but the final value still escapes the loop.
        "var w = 0; for (var k = 0; k < 3; k++) { w = k; }",
        // Nested control flow.
        "var w = 1; for (var k = 0; k < 3; k++) { if (k >= 1) { w = w * 3; } }",
        "var w = 1; for (var k = 0; k < 3; k++) { if (k == 0) { } else { w = w * 3; } }",
        "var w = 1; for (var k = 0; k < 3; k++) { if (k == 0) { } else if (k == 1) { w++; } }",
        "var w = 1; for (var k = 0; k < 3; k++) { { w = w * 3; } }",
        "var w = 0; for (var i = 0; i < 3; i++) { for (var j = 0; j < 4; j++) { w = w + 1; } }",
        "var w = 0; for (var i = 0; i < 3; i++) { for (var j = 0; j < 4; j++) { w++; } }",
        "var w = 0; for (var i = 0; i < 3; i++) { for (var j = 0; j < 4; j++) { { if (j > 0) { w += j; } } } }",
        // Write in a nested loop's `step` clause.
        "var w = 0; for (var i = 0; i < 3; i++) { for (var j = 0; j < 4; w++) { } }",
        // Element write to an outer `var` array declared by literal
        // (not registered in `local_var_arrays`).
        "var a = [1, 2, 3]; for (var k = 0; k < 3; k++) { a[k] = a[k] + 1; }",
        "var a = [1, 2, 3]; for (var k = 0; k < 3; k++) { a[0] += k; }",
    ];
    for body in bodies {
        for inlined in [false, true] {
            assert_eq!(
                classify_first_for(body, &["w"], inlined),
                Some(LoopLowering::IndexedAssignmentLoop),
                "must unroll (inlined={inlined}): {body}",
            );
            // The verdict must not depend on `env.locals` membership.
            assert_eq!(
                classify_first_for(body, &[], inlined),
                Some(LoopLowering::IndexedAssignmentLoop),
                "must unroll without env.locals (inlined={inlined}): {body}",
            );
        }
    }
}

#[test]
fn classify_var_only_outer_var_array_write_unrolls() {
    // `var a[3];` registers in `local_var_arrays`; multi-dimensional
    // and single-dimensional element writes both unroll.
    let (for_body, loop_var) = extract_first_for_body(
        "template T() { var a[3]; for (var k = 0; k < 3; k++) { a[k] = k; } }",
    );
    let mut env = env_with_locals(&["a"]);
    env.local_var_arrays.insert("a".to_string());
    assert_eq!(
        classify_loop_body(&for_body, &env, &loop_var),
        Some(LoopLowering::IndexedAssignmentLoop),
    );
    // Same verdict through the outer-var gate alone (array not
    // registered, multi-dim target).
    assert_eq!(
        classify_first_for(
            "for (var k = 0; k < 3; k++) { m[k][0] = k; }",
            &["m"],
            false
        ),
        Some(LoopLowering::IndexedAssignmentLoop),
    );
}

#[test]
fn outer_var_predicate_respects_lexical_scoping() {
    let writes = |body: &str| {
        let src = format!("template T() {{ {body} }}");
        let (for_body, loop_var) = extract_first_for_body(&src);
        body_writes_to_outer_scope_var(&for_body, &LoweringEnv::new(), &loop_var)
    };
    // Declared in the body before the write: body-local.
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { var w = 0; w = w + 10; }"
    ));
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { var w = 0; w++; w += 2; }"
    ));
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { var w = 0; if (k > 0) { w = 1; } }"
    ));
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { var w = 0; for (var j = 0; j < 2; j++) { w += j; } }"
    ));
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { var a[2]; a[0] = k; }"
    ));
    // Loop-local scratch only: nothing escapes.
    assert!(!writes("for (var k = 0; k < 3; k++) { var t = k * 2; }"));
    // Written BEFORE the same-block declaration: that write hits the
    // outer `w`.
    assert!(writes(
        "for (var k = 0; k < 3; k++) { w = w + 10; var w = 0; }"
    ));
    // Declaration confined to a nested block that has already ended.
    assert!(writes(
        "for (var k = 0; k < 3; k++) { { var w = 0; } w = w + 10; }"
    ));
    assert!(writes(
        "for (var k = 0; k < 3; k++) { if (k > 0) { var w = 0; } w++; }"
    ));
    // Declared in one branch, written in the other.
    assert!(writes(
        "for (var k = 0; k < 3; k++) { if (k > 0) { var w = 0; } else { w = 1; } }"
    ));
    // Written before a nested block's shadowing declaration.
    assert!(writes(
        "for (var k = 0; k < 3; k++) { w = w + 1; { var w = 0; } }"
    ));
    // A nested loop's `var w` does not cover a later write.
    assert!(writes(
        "for (var k = 0; k < 3; k++) { for (var j = 0; j < 2; j++) { var w = 0; } w = 1; }"
    ));
    // A nested loop iterator is local to its loop only when the
    // header declares it (`for (var j = …)`).
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { for (var j = 0; j < 2; j++) { var t = j; } }"
    ));
    // `for (j = 0; …)` over a pre-declared `j` assigns the enclosing
    // scope's `j` (init and step): an outer write.
    assert!(writes(
        "for (k = 0; k < 3; k++) { for (j = 0; j < 2; j++) { var t = j; } }"
    ));
    // Same header, but `j` is declared earlier in the enclosing body.
    assert!(!writes(
        "for (k = 0; k < 3; k++) { var j; for (j = 0; j < 2; j++) { var t = j; } }"
    ));
    // Writes in a nested header's init / step to another outer var.
    assert!(writes(
        "for (var k = 0; k < 3; k++) { for (var j = 0; j < 2; w++) { var t = j; } }"
    ));
    // ...but an outer var updated inside the nested loop is not.
    assert!(writes(
        "for (var k = 0; k < 3; k++) { for (var j = 0; j < 2; j++) { w = w + j; } }"
    ));
    // while / do-while bodies are walked too.
    assert!(writes(
        "for (var k = 0; k < 3; k++) { var j = 0; while (j < 2) { w += 1; j++; } }"
    ));
    // Signal writes and tag writes are not `var` writes.
    assert!(!writes("for (var k = 0; k < 3; k++) { o[k] <== k; }"));
    assert!(!writes("for (var k = 0; k < 3; k++) { o[k] <-- k; }"));
    assert!(!writes("for (var k = 0; k < 3; k++) { k ==> o[k]; }"));
    assert!(!writes("for (var k = 0; k < 3; k++) { c.in[k] <== k; }"));
    // The enclosing loop's own iterator is owned by the header.
    assert!(!writes("for (var k = 0; k < 3; k++) { var t = k; }"));
}

#[test]
fn classify_tuple_destructuring_outer_write_unrolls() {
    // Review round 2, finding 2: `(w, z) = …` rebinds each element.
    for body in [
        "var w = 5; var z = 0; for (var k = 0; k < 3; k++) { (w, z) = (w + 10, k); }",
        "var w = 5; for (var k = 0; k < 3; k++) { (w, _) = (w + 10, k); }",
        "var w = 5; for (var k = 0; k < 3; k++) { var z = 0; (z, w) = (k, w + 10); }",
        "var w = 5; var z = 0; var u = 0; for (var k = 0; k < 3; k++) { ((w, z), u) = ((w + 10, k), 1); }",
        "var w = 5; var u = 0; for (var k = 0; k < 3; k++) { var z = 0; ((z, u), w) = ((k, 1), 2); }",
        "var a = [1, 2]; for (var k = 0; k < 3; k++) { var b = 0; (a[0], b) = (a[0] + 1, k); }",
        "var w = 0; var z = 0; for (var k = 0; k < 3; k++) { if (k > 0) { (w, z) = (k, k); } }",
    ] {
        for inlined in [false, true] {
            assert_eq!(
                classify_first_for(body, &[], inlined),
                Some(LoopLowering::IndexedAssignmentLoop),
                "must unroll (inlined={inlined}): {body}",
            );
        }
    }
    // Every element body-local: nothing escapes, the loop stays rolled.
    assert_eq!(
        classify_first_for(
            "for (var k = 0; k < 3; k++) { var a = 0; var b = 0; (a, b) = (k, k + 1); }",
            &[],
            false
        ),
        None,
    );
}

#[test]
fn classify_pre_declared_nested_iterator_unrolls() {
    // Review round 2, finding 5: `for (j = 0; …)` writes the outer `j`.
    assert_eq!(
        classify_first_for(
            "var j; for (var k = 0; k < 3; k++) { for (j = 0; j < 2; j++) { var t = j; } }",
            &["j"],
            false
        ),
        Some(LoopLowering::IndexedAssignmentLoop),
    );
    // Declared by the nested header: local, stays rolled.
    assert_eq!(
        classify_first_for(
            "for (var k = 0; k < 3; k++) { for (var j = 0; j < 2; j++) { var t = j; } }",
            &[],
            false
        ),
        None,
    );
}

#[test]
fn uninitialised_scalar_redeclaration_of_an_outer_name_is_an_outer_write() {
    // Review round 2, finding 6. `var w;` emits nothing and the
    // lowering has no block scoping, so `w = w + 10` below reads and
    // rebinds whatever `w` the enclosing scope holds.
    let writes = |body: &str, outer: &[&str]| {
        let src = format!("template T() {{ {body} }}");
        let (for_body, loop_var) = extract_first_for_body(&src);
        body_writes_to_outer_scope_var(&for_body, &env_with_locals(outer), &loop_var)
    };
    let body = "for (var k = 0; k < 3; k++) { var w; w = w + 10; }";
    assert!(writes(body, &["w"]));
    // No outer `w`: genuinely loop-local scratch, stays rolled.
    assert!(!writes(body, &[]));
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { var t; t = k; }",
        &[]
    ));
    // An initialised or array redeclaration does rebind per iteration.
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { var w = 0; w = w + 10; }",
        &["w"]
    ));
    assert!(!writes(
        "for (var k = 0; k < 3; k++) { var w[2]; w[0] = k; }",
        &["w"]
    ));
    // The outer name may live in the constant tables only.
    let src = format!("template T() {{ {body} }}");
    let (for_body, loop_var) = extract_first_for_body(&src);
    let mut env = LoweringEnv::new();
    env.bound_const_vars
        .insert("w".to_string(), FieldConst::from_u64(5));
    assert!(body_writes_to_outer_scope_var(&for_body, &env, &loop_var));
}

#[test]
fn classify_signal_only_loops_keep_their_classification() {
    // Guard against over-unrolling: loop-var-indexed signal writes
    // with no outer `var` write stay rolled at top level, and a body
    // with a body-local scratch `var` stays rolled too.
    assert_eq!(
        classify_first_for(
            "signal x[4]; for (var i = 0; i < 4; i++) { x[i] <== in * i; }",
            &["x"],
            false
        ),
        None,
    );
    assert_eq!(
        classify_first_for(
            "signal x[4]; for (var i = 0; i < 4; i++) { var t = i * 2; x[i] <== in * t; }",
            &["x"],
            false
        ),
        None,
    );
    // Inlined templates still force the unroll for signal work.
    assert_eq!(
        classify_first_for(
            "signal x[4]; for (var i = 0; i < 4; i++) { x[i] <== in * i; }",
            &["x"],
            true
        ),
        Some(LoopLowering::IndexedAssignmentLoop),
    );
    // A var-only body that writes nothing outside itself stays rolled
    // even when inlined.
    assert_eq!(
        classify_first_for("for (var i = 0; i < 4; i++) { var t = i * 2; }", &[], true),
        None,
    );
}

#[test]
fn classify_mixed_signal_var_wins_over_other_signals() {
    // CompConstant-style: if/else containing signal op + var mutation
    // at same level → MixedSignalVar.
    let stmts = extract_template_body(
        r#"
            template T(n) {
                signal input in[n];
                signal output out[n];
                var b = 1;
                for (var i = 0; i < n; i++) {
                    if (i == 0) {
                        out[i] <== in[i] * b;
                    } else {
                        out[i] <== in[i];
                    }
                    b = b + 1;
                }
            }
            "#,
    );
    let for_body = match stmts.iter().find_map(|s| match s {
        Stmt::For { body, .. } => Some(&body.stmts),
        _ => None,
    }) {
        Some(b) => b.clone(),
        None => panic!("expected a for loop"),
    };
    let env = LoweringEnv::new();
    assert_eq!(
        classify_loop_body(&for_body, &env, "i"),
        Some(LoopLowering::MixedSignalVar),
    );
}

// ──── Class B predicate pre-flight tests ────────────────────────
//
// The four tests below pin `body_writes_to_subcomponent_array`'s
// exact match shape. Run before wiring the predicate into
// `classify_loop_body` to verify (a) it fires on the four failing
// wrapper templates' canonical body, (b) it does NOT fire on
// Pedersen_old's const-index sub-component writes,
// SHA-256-style component-array writes, or parent-owned signal
// array writes. A regression here means the classifier may
// re-route templates that currently pass Lysis.

fn extract_first_for_body(src: &str) -> (Vec<Stmt>, String) {
    let stmts = extract_template_body(src);
    // Scan until the first `for` and return its body + var name.
    for s in &stmts {
        if let Stmt::For { init, body, .. } = s {
            let var = match init.as_ref() {
                Stmt::VarDecl { names, .. } if !names.is_empty() => names[0].clone(),
                Stmt::Substitution { target, .. } => {
                    super::extract_target_name(target).unwrap_or_default()
                }
                _ => panic!("can't extract loop var"),
            };
            return (body.stmts.clone(), var);
        }
    }
    panic!("no for loop");
}

fn env_with_locals(locals: &[&str]) -> LoweringEnv {
    let mut env = LoweringEnv::new();
    for n in locals {
        env.locals.insert((*n).to_string());
    }
    env
}

#[test]
fn class_b_predicate_fires_on_pedersen_wrapper_shape() {
    // Canonical Pedersen wrapper:
    //   component ped = ...;
    //   for (i) { ped.in[i] <== in[i]; }
    // `ped` is a scalar component (in env.locals, NOT in
    // component_arrays); `in[i]` would be a parent-owned write.
    let (body, var) = extract_first_for_body(
        r#"
            template T(n) {
                signal input in[n];
                for (var i = 0; i < n; i++) {
                    ped.in[i] <== in[i];
                }
            }
            "#,
    );
    let env = env_with_locals(&["ped", "ped.in", "in"]);
    assert!(body_writes_to_subcomponent_array(&body, &env, &var));
}

#[test]
fn class_b_predicate_fires_on_reverse_assignment_shape() {
    // EdDSAVerifier wires sub-component inputs via `==>`:
    //   for (i) { S[i] ==> compConstant.in[i]; }
    // Parsed AST puts `S[i]` on `target` and `compConstant.in[i]`
    // on `value`. The predicate must inspect `value` for the
    // reverse-assignment ops, otherwise the sub-component write
    // is invisible to the classifier and the loop stays rolled
    // — the rolled-loop instantiator path then errors with
    // `symbolic indexed write into compConstant.in but the array
    // is not declared in this scope`.
    let (body, var) = extract_first_for_body(
        r#"
            template T(n) {
                signal input S[n];
                for (var i = 0; i < n; i++) {
                    S[i] ==> compConstant.in[i];
                }
            }
            "#,
    );
    let env = env_with_locals(&["compConstant", "compConstant.in", "S"]);
    assert!(body_writes_to_subcomponent_array(&body, &env, &var));

    // `-->` (RSignalAssign) has the same destination flip.
    let (body2, var2) = extract_first_for_body(
        r#"
            template T(n) {
                signal input S[n];
                for (var i = 0; i < n; i++) {
                    S[i] --> compConstant.in[i];
                }
            }
            "#,
    );
    let env2 = env_with_locals(&["compConstant", "compConstant.in", "S"]);
    assert!(body_writes_to_subcomponent_array(&body2, &env2, &var2));
}

#[test]
fn class_b_predicate_does_not_fire_on_const_index_subcomp_write() {
    // Pedersen_old's Window4 shape: const-index writes to a
    // sub-component array. Loop var doesn't appear in the index.
    let (body, var) = extract_first_for_body(
        r#"
            template T(n) {
                signal input in[n];
                for (var i = 0; i < 4; i++) {
                    mux.c[0][i] <== in[i];
                }
            }
            "#,
    );
    // Even though `i` is in `mux.c[0][i]`, the predicate's job is
    // to detect *any* index referencing loop_var. This shape DOES
    // contain `i`. So it would fire — except `mux` is a scalar
    // component sub-component-array write that the bug fires on.
    // Distinct from Pedersen_old's actual mux.c[0][k] where `k`
    // is from an outer scope (not the inner loop var). Adjust:
    let env = env_with_locals(&["mux", "in"]);
    // Predicate fires on this shape because i is in env.locals
    // (loop var) and mux is local non-component-array. This
    // matches the failing pattern, so the assertion is "fires".
    assert!(body_writes_to_subcomponent_array(&body, &env, &var));

    // Genuine const-index Pedersen_old shape — index is a literal,
    // not the loop var:
    let (body2, var2) = extract_first_for_body(
        r#"
            template T(n) {
                signal input in[n];
                for (var i = 0; i < 4; i++) {
                    mux.c[0][3] <== in[i];
                }
            }
            "#,
    );
    let env2 = env_with_locals(&["mux", "in"]);
    assert!(!body_writes_to_subcomponent_array(&body2, &env2, &var2));
}

#[test]
fn class_b_predicate_does_not_fire_on_component_array() {
    // SHA-256-style: `sha256compression[i].inp[k]` — the outer
    // component is an array (`component sha256compression[n]`),
    // tracked in env.component_arrays. Predicate must NOT fire.
    let (body, var) = extract_first_for_body(
        r#"
            template T(n) {
                signal input inp[n][512];
                for (var i = 0; i < n; i++) {
                    for (var k = 0; k < 512; k++) {
                        sha256compression[i].inp[k] <== inp[i][k];
                    }
                }
            }
            "#,
    );
    let mut env = env_with_locals(&["sha256compression", "inp"]);
    env.component_arrays.insert("sha256compression".into());
    assert!(!body_writes_to_subcomponent_array(&body, &env, &var));
}

#[test]
fn class_b_predicate_does_not_fire_on_parent_array() {
    // Parent-owned `paddedIn[k] <== 0` — target is `Index(Ident,
    // ...)`, not `Index(DotAccess, ...)`. Predicate must NOT fire.
    let (body, var) = extract_first_for_body(
        r#"
            template T(n) {
                signal paddedIn[512];
                for (var k = 0; k < 512; k++) {
                    paddedIn[k] <-- 0;
                }
            }
            "#,
    );
    let env = env_with_locals(&["paddedIn"]);
    assert!(!body_writes_to_subcomponent_array(&body, &env, &var));
}

#[test]
fn classify_sha256_padding_loop_stays_rolled() {
    // Reproduces SHA-256 padding: `paddedIn[k] <-- 0` in a
    // for-loop whose index depends on the loop var. The body has
    // a single indexed-signal write, no outer-scope mutation —
    // the SymbolicIndexedEffect path can carry it, so the
    // classifier returns `None` (stay rolled as
    // `CircuitNode::For`) and the walker handles per-iteration
    // unfolding at bytecode emission time.
    //
    // The historical eager-unroll classification on this shape
    // drove the SHA-256 hard gate to 6.4 GB OOM; the SymIndEff
    // path is the surface that lets it stay rolled.
    let stmts = extract_template_body(
        r#"
            template T(nBits, nBlocks) {
                signal input in[nBits];
                signal paddedIn[nBlocks * 512];
                for (var k = nBits + 1; k < nBlocks * 512 - 64; k++) {
                    paddedIn[k] <-- 0;
                }
            }
            "#,
    );
    let for_body = match stmts.iter().find_map(|s| match s {
        Stmt::For { body, .. } => Some(&body.stmts),
        _ => None,
    }) {
        Some(b) => b.clone(),
        None => panic!("expected a for loop"),
    };
    let env = env_with_locals(&["paddedIn"]);
    assert_eq!(classify_loop_body(&for_body, &env, "k"), None);
}
