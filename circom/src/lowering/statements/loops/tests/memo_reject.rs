use super::*;

/// Soundness pin.
///
/// Num2Bits's body has two state-carrying mutations that memoization
/// CANNOT correctly replay: `lc1 += out[i] * e2` (an accumulator with
/// no in-body reset, so iter 0's final `lc1` would leak into iter 1)
/// and `e2 = e2 + e2` (a self-referential SubAssignIdent that doubles
/// across iters — iter N's value depends on iter (N-1)'s). Either
/// alone is sufficient to make the body unsafe.
///
/// `is_memoizable` MUST return `None` on this shape. The contract
/// holds today via the blanket `body_has_state_carrying_var_mutation`
/// rule. A future loosening (Follow-up D) refines that gate to admit
/// Mix's outer-i body (which DOES have an in-body reset of `lc`); the
/// refinement MUST continue to reject this Num2Bits shape — both the
/// CompoundAssign-without-reset and the self-referential SubAssign.
#[test]
fn is_memoizable_rejects_num2bits_state_carrying_body() {
    let stmts = extract_template_body(
        r#"
            template Num2Bits(n) {
                signal input in;
                signal output out[n];
                var lc1 = 0;
                var e2 = 1;
                for (var i = 0; i < n; i++) {
                    out[i] <-- (in >> i) & 1;
                    out[i] * (out[i] - 1) === 0;
                    lc1 += out[i] * e2;
                    e2 = e2 + e2;
                }
                lc1 === in;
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
    // n=8 — well above the iter_count gate (4); strategy chosen to
    // bypass the strategy gate so the rejection is attributable to
    // the state-carrying-var-mutation rule, not the strategy gate.
    assert!(
        is_memoizable(LoopLowering::IndexedAssignmentLoop, &for_body, "i", 0, 8).is_none(),
        "is_memoizable MUST reject Num2Bits's body. `lc1 += out[i] * e2` \
             is an accumulator without an in-body reset, AND `e2 = e2 + e2` \
             is a self-referential SubAssignIdent. Either makes the body \
             unsafe to memoize: iter-0's final lc1/e2 would leak into \
             iter 1's emission, breaking soundness. If this test fails, a \
             loosening of body_has_state_carrying_var_mutation regressed."
    );
}

/// Soundness pin.
///
/// Mix's inner-j body in isolation (`lc += M[j][i]*in[j]`) has a
/// CompoundAssign on `lc` with NO in-body reset. Memoizing it alone
/// would leak iter-(j-1)'s value of `lc` into iter j, accumulating
/// the wrong sum. The outer-i body has the reset (`lc = 0` before
/// the inner for), so when outer-i is memoized, the inner-j body
/// gets unrolled normally during iter-0 capture — but the inner-j
/// body alone, classified independently, MUST still reject.
///
/// This rejection ALSO prevents nested `memoize_loop` placeholder
/// collision: token=0 is shared, and a nested memoize would clobber
/// the outer's placeholder.
#[test]
fn is_memoizable_rejects_inner_j_compoundassign_without_reset() {
    let stmts = extract_template_body(
        r#"
            template T(t) {
                signal input in[t];
                signal output out[t];
                var lc = 0;
                for (var j = 0; j < t; j++) {
                    lc += in[j];
                }
                out[0] <== lc;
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
    assert!(
        is_memoizable(LoopLowering::IndexedAssignmentLoop, &for_body, "j", 0, 8).is_none(),
        "is_memoizable MUST reject a body that has CompoundAssign on \
             a var without an in-body reset of that var. The reset must \
             appear within the loop's own body — a template-scope reset \
             outside the loop does not count, because the accumulator \
             would still carry across this loop's iters."
    );
}

/// Soundness pin.
///
/// MixS's first loop (`for(i) lc += S[(t*2-1)*r+i]*in[i]`) is
/// structurally identical to inner-j: CompoundAssign without an
/// in-body reset. The reset (`var lc = 0`) lives at template scope,
/// outside this loop. MUST stay rejected.
/// Admit pin.
///
/// Mix's outer-i body has a CompoundAssign on `lc` inside a nested
/// for, BUT with a top-level `lc = 0` reset before that. The reset
/// makes each outer iter start fresh, so memoization is sound. The
/// loosened `body_has_state_carrying_var_mutation` rule must admit
/// this shape; before Follow-up D the blanket rule rejected it.
///
/// This test would have FAILED on the pre-loosening code (with a
/// `None` from is_memoizable), confirming the loosening is the
/// load-bearing change. See plan-D-results.md for the counter-
/// factual trace.
#[test]
fn is_memoizable_accepts_mix_outer_i_with_in_body_reset() {
    use crate::lowering::utils::bigval::BigVal;
    use crate::lowering::utils::EvalValue;

    let stmts = extract_template_body(
        r#"
            template Mix(t) {
                signal input in[t];
                signal output out[t];
                var lc;
                for (var i = 0; i < t; i++) {
                    lc = 0;
                    for (var j = 0; j < t; j++) {
                        lc += M[j][i] * in[j];
                    }
                    out[i] <== lc;
                }
            }
            "#,
    );
    // Pick the outer-i for loop (first For statement).
    let outer_for_body = match stmts.iter().find_map(|s| match s {
        Stmt::For { body, .. } => Some(&body.stmts),
        _ => None,
    }) {
        Some(b) => b.clone(),
        None => panic!("expected an outer for loop"),
    };

    // For Mix to classify as KnownArrayRefs (the strategy gate
    // requires this), `M` must be in env.known_array_values. The
    // POSEIDON_M is t×t; for t=6 it's a 6×6 uniform matrix.
    let mut env = LoweringEnv::new();
    let row: Vec<EvalValue> = (0..6)
        .map(|v| EvalValue::Scalar(BigVal::from_u64(v)))
        .collect();
    let m: Vec<EvalValue> = (0..6).map(|_| EvalValue::Array(row.clone())).collect();
    env.known_array_values
        .insert("M".to_string(), EvalValue::Array(m));

    let strategy = classify_loop_body(&outer_for_body, &env, "i");
    assert_eq!(
        strategy,
        Some(LoopLowering::KnownArrayRefs),
        "Mix's outer-i body must classify as KnownArrayRefs (M is \
             in env.known_array_values, no signals branched in if/else, \
             no component decls). A different classification means the \
             precondition for the admit assertion below is invalid."
    );

    assert!(
        is_memoizable(LoopLowering::KnownArrayRefs, &outer_for_body, "i", 0, 6).is_some(),
        "Follow-up D contract: is_memoizable MUST admit Mix's \
             outer-i body. The CompoundAssign on `lc` inside the nested \
             for is offset by the in-body reset `lc = 0` at the top of \
             the body, so each outer iter starts with `lc` cleared and \
             memoization replay is sound. A `None` here means the \
             loosening regressed or the reset-tracking logic missed \
             the top-level Substitution Assign on Ident lc with RHS 0."
    );
}

#[test]
fn is_memoizable_rejects_mixs_first_loop_compoundassign_without_reset() {
    let stmts = extract_template_body(
        r#"
            template MixS(t, r) {
                signal input in[t];
                signal output out[t];
                var lc = 0;
                for (var i = 0; i < t; i++) {
                    lc += in[i];
                }
                out[0] <== lc;
                for (var i = 1; i < t; i++) {
                    out[i] <== in[i];
                }
            }
            "#,
    );
    // Pick the FIRST For (the accumulator loop), not the second
    // (which is the already-memoizable signal-only loop).
    let for_body = match stmts.iter().find_map(|s| match s {
        Stmt::For { body, .. } => Some(&body.stmts),
        _ => None,
    }) {
        Some(b) => b.clone(),
        None => panic!("expected a for loop"),
    };
    assert!(
        is_memoizable(LoopLowering::IndexedAssignmentLoop, &for_body, "i", 0, 8).is_none(),
        "is_memoizable MUST reject MixS's first-pass accumulator \
             loop. Its single CompoundAssign on `lc` with no in-body \
             reset means iter (i-1)'s lc value leaks into iter i, \
             breaking the per-iter independence memoization needs."
    );
}

/// First `for` body of `template T() { <body> }`.
fn first_for_body(body: &str) -> Vec<Stmt> {
    let stmts = extract_template_body(&format!("template T() {{ {body} }}"));
    stmts
        .iter()
        .find_map(|s| match s {
            Stmt::For { body, .. } => Some(body.stmts.clone()),
            _ => None,
        })
        .expect("expected a for loop")
}

/// Soundness pin (audit finding C1 follow-through).
///
/// Since every outer-`var`-writing loop now unrolls at lowering, the
/// memoized unroll sees var-only bodies it never saw before. A carry
/// that is neither a compound assign nor a directly self-referential
/// assignment slipped past `body_has_state_carrying_var_mutation`;
/// memoizing it replays iteration 0's captured constants and freezes
/// the carried value (the Fibonacci swap below produced 2 instead of
/// 13). `body_has_loop_carried_read` must reject every such shape.
#[test]
fn is_memoizable_rejects_carries_threaded_through_other_names() {
    for body in [
        // Fibonacci swap: `b` is read (via `t`, `a`) before its write.
        "var a = 1; var b = 1; for (var k = 0; k < 8; k++) { var t = a + b; a = b; b = t; }",
        // Bare increment / decrement, prefix and postfix.
        "var w = 0; for (var k = 0; k < 8; k++) { w++; }",
        "var w = 0; for (var k = 0; k < 8; k++) { ++w; }",
        "var w = 9; for (var k = 0; k < 8; k++) { w--; }",
        // Read (by a signal op) before the in-iteration write.
        "signal o[8]; var acc = 0; for (var k = 0; k < 8; k++) { o[k] <== acc; acc = k; }",
        // Read in a condition before the write.
        "var w = 0; var f = 0; for (var k = 0; k < 8; k++) { if (f == 0) { w = k; } f = 1; }",
        // Reset only on one branch — may not execute.
        "var w = 0; for (var k = 0; k < 8; k++) { if (k > 3) { w = 0; } var t = w; w = t + 1; }",
        // Carry through a nested loop body.
        "var w = 0; var p = 0; for (var k = 0; k < 8; k++) { for (var j = 0; j < 2; j++) { p = w; } w = k; }",
        // Uninitialised in-body declaration does not reset.
        "var w = 0; for (var k = 0; k < 8; k++) { var t; t = w; w = t + 1; }",
    ] {
        let for_body = first_for_body(body);
        assert!(
            body_has_loop_carried_read(&for_body),
            "loop-carried read not detected: {body}",
        );
        assert!(
            is_memoizable(LoopLowering::IndexedAssignmentLoop, &for_body, "k", 0, 8).is_none(),
            "is_memoizable MUST reject a loop-carried body: {body}",
        );
    }
}

/// Positive pin: bodies whose written `var`s are reset before every
/// read stay memoizable, so the gate does not cost the Mix / Ark
/// fast path.
#[test]
fn loop_carried_read_gate_admits_reset_before_read_bodies() {
    for body in [
        // Mix's outer-i shape: reset, nested accumulate, read.
        "signal input in[8]; signal output out[8]; var lc; \
         for (var i = 0; i < 8; i++) { lc = 0; for (var j = 0; j < 8; j++) { lc += in[j]; } out[i] <== lc; }",
        // Pure overwrite from the iterator.
        "var w = 0; for (var k = 0; k < 8; k++) { w = k; }",
        // Initialised in-body scratch, then written and read.
        "signal o[8]; for (var k = 0; k < 8; k++) { var t = k; t = t + 1; o[k] <== t; }",
        // No var writes at all.
        "signal input in[8]; signal o[8]; for (var k = 0; k < 8; k++) { o[k] <== in[k]; }",
    ] {
        let for_body = first_for_body(body);
        assert!(
            !body_has_loop_carried_read(&for_body),
            "false loop-carried read: {body}",
        );
    }
}

/// Soundness pin (review round 2, finding 1).
///
/// The capture lowers the body with the loop variable as a
/// placeholder, so an `if` on it (or on a `var` the body writes)
/// cannot fold: both branches are lowered against throw-away copies
/// of the compile-time state and the taken branch's `var` values are
/// lost. The direct unroll folds the condition per iteration, so
/// these bodies must take that path.
#[test]
fn is_memoizable_rejects_branch_on_loop_var_or_body_written_var() {
    for body in [
        // Outer `w`, reset then conditionally overwritten.
        "signal input in; signal output o[8]; var w = 1; for (var k = 0; k < 8; k++) \
         { w = 5; if (k == 0) { w = 9; } var y = w; o[k] <== in * y; }",
        // Same over a loop-local `w`.
        "signal input in; signal output o[8]; for (var k = 0; k < 8; k++) \
         { var w = 5; if (k == 0) { w = 9; } var y = w; o[k] <== in * y; }",
        // Conditional write only read after the loop.
        "var w = 1; for (var k = 0; k < 8; k++) { if (k == 0) { w = 5; } }",
        // else-if chain, nested block, nested loop.
        "var w = 1; for (var k = 0; k < 8; k++) { if (1 == 2) { } else if (k == 3) { w = 5; } }",
        "var w = 1; for (var k = 0; k < 8; k++) { { if (k == 0) { w = 5; } } }",
        "var w = 1; for (var k = 0; k < 8; k++) { for (var j = 0; j < 2; j++) { if (k == j) { w = 5; } } }",
        // Branch on a `var` derived from the loop variable.
        "signal input in; signal output o[8]; for (var k = 0; k < 8; k++) \
         { var w = 0; var y = 1; w = k; if (w == 2) { y = 4; } o[k] <== in * y; }",
        // Branch on the loop variable with signal work only.
        "signal input in; signal output o[8]; for (var k = 0; k < 8; k++) \
         { var c = 1; if (k > 3) { c = 2; } o[k] <== in * c; }",
    ] {
        let for_body = first_for_body(body);
        assert!(
            body_branches_on_loop_state(&for_body, "k"),
            "branch on loop state not detected: {body}",
        );
        assert!(
            is_memoizable(LoopLowering::IndexedAssignmentLoop, &for_body, "k", 0, 8).is_none(),
            "is_memoizable MUST reject: {body}",
        );
    }
    // A condition over loop-invariant names does not disqualify.
    for body in [
        "signal input in; signal output o[8]; var n = 3; for (var k = 0; k < 8; k++) \
         { var c = 1; if (n == 3) { c = 2; } o[k] <== in * c; }",
        "signal input in; signal output o[8]; for (var k = 0; k < 8; k++) { o[k] <== in * (k + 1); }",
    ] {
        let for_body = first_for_body(body);
        assert!(
            !body_branches_on_loop_state(&for_body, "k"),
            "false positive: {body}",
        );
    }
}

/// `w = k` followed by a post-loop update (review round 2, finding 1,
/// first counterexample) stays memoizable — the fix is in
/// `memoize_loop`, which re-applies the capture's compile-time `var`
/// state after resetting the env. Pin that state directly.
#[test]
fn memoized_overwrite_leaves_no_stale_constant_behind() {
    use crate::lowering::context::LoweringContext;
    use crate::lowering::statements::lower_stmts;

    let prog = parse_program(
        "template T() { var w = 1; var u = 2; \
         for (var k = 0; k < 8; k++) { w = k; u = 6; var t = 4; t = k; } }",
    );
    let Definition::Template(t) = &prog.definitions[0] else {
        panic!("expected a template");
    };
    let for_body = first_for_body(
        "var w = 1; var u = 2; for (var k = 0; k < 8; k++) { w = k; u = 6; var t = 4; t = k; }",
    );
    assert!(
        is_memoizable(LoopLowering::IndexedAssignmentLoop, &for_body, "k", 0, 8).is_some(),
        "shape must reach the memoized path for this test to mean anything",
    );
    let mut env = LoweringEnv::new();
    let mut ctx = LoweringContext::from_program(&prog);
    lower_stmts(&t.body.stmts, &mut env, &mut ctx).expect("lowering");
    // `w` and `t` end the loop bound to a per-iteration value: no
    // compile-time constant may survive for them in any table.
    for name in ["w", "t"] {
        assert_eq!(
            env.bound_const_vars.get(name),
            None,
            "bound_const_vars[{name}]"
        );
        assert_eq!(
            env.known_constants.get(name),
            None,
            "known_constants[{name}]"
        );
        assert_eq!(ctx.param_values.get(name), None, "param_values[{name}]");
    }
    // `u` is overwritten with a constant: the loop's value, not the
    // pre-loop one.
    assert_eq!(
        env.bound_const_vars.get("u"),
        Some(&FieldConst::from_u64(6)),
    );
    assert_eq!(ctx.param_values.get("u"), Some(&FieldConst::from_u64(6)));
}

/// Review round 2, finding 2: tuple destructuring lowers to one
/// rebinding per element and must be visible to every carry rule.
#[test]
fn is_memoizable_rejects_tuple_destructuring_carries() {
    for body in [
        "var w = 5; var z = 0; for (var k = 0; k < 8; k++) { (w, z) = (w + 10, k); }",
        // Carry between elements, either evaluation order.
        "var a = 1; var b = 1; for (var k = 0; k < 8; k++) { (a, b) = (b, a + b); }",
        "var a = 1; var b = 1; for (var k = 0; k < 8; k++) { (a, b) = (b + 1, 7); }",
        // Nested tuple.
        "var w = 5; var z = 0; var u = 0; for (var k = 0; k < 8; k++) { ((w, z), u) = ((w + 10, k), 1); }",
        // Read by a signal op before the tuple write.
        "signal input in; signal o[8]; var a = 1; var b = 2; \
         for (var k = 0; k < 8; k++) { o[k] <== in * a; (a, b) = (k, k); }",
        // Indexed element: a partial write, never a reset of `a`.
        "var a = [1, 2]; var b = 0; for (var k = 0; k < 8; k++) { (a[0], b) = (k, k); var t = a[1]; }",
    ] {
        let for_body = first_for_body(body);
        assert!(
            body_has_loop_carried_read(&for_body),
            "tuple carry not detected: {body}",
        );
        assert!(
            is_memoizable(LoopLowering::IndexedAssignmentLoop, &for_body, "k", 0, 8).is_none(),
            "is_memoizable MUST reject a tuple carry: {body}",
        );
    }
    // The self-referential rule sees through tuples on its own.
    assert!(body_has_state_carrying_var_mutation(&first_for_body(
        "var w = 5; var z = 0; for (var k = 0; k < 8; k++) { (w, z) = (w + 10, k); }"
    )));
    assert!(body_has_state_carrying_var_mutation(&first_for_body(
        "var a = 1; var b = 1; for (var k = 0; k < 8; k++) { (a, b) = (b, a + b); }"
    )));
    // A tuple that overwrites every element before any read is not a
    // carry...
    let fresh = first_for_body(
        "signal input in; signal o[8]; var a = 1; var b = 2; \
         for (var k = 0; k < 8; k++) { (a, b) = (k, 3); o[k] <== in * b; }",
    );
    assert!(!body_has_loop_carried_read(&fresh));
    // ...but an indexed write never resets its array, tuple or not.
    for body in [
        "signal input in; signal o[8]; var a = [1, 2]; \
         for (var k = 0; k < 8; k++) { a[0] = 0; o[k] <== in * a[1]; }",
        "signal input in; signal o[8]; var a = [1, 2]; var b = 0; \
         for (var k = 0; k < 8; k++) { (a[0], b) = (0, 0); o[k] <== in * a[1]; }",
    ] {
        assert!(
            body_has_loop_carried_read(&first_for_body(body)),
            "indexed write treated as a full reset: {body}",
        );
    }
}

/// Review round 3, finding 2: iteration dependence reaches a branch
/// condition, a `var` initialiser or a nested bound through a chain of
/// `var`s, not only through the loop variable's own name.
#[test]
fn is_memoizable_rejects_transitively_loop_dependent_vars() {
    for body in [
        // `y` is declared from `t`, which the body assigns from `k`.
        "var t; for (var k = 0; k < 8; k++) { t = k; var y = t; var c = 1; \
         if (y == 2) { c = 3; } for (var j = 0; j < c; j++) {} }",
        "signal input in; signal output o[8]; var t; for (var k = 0; k < 8; k++) \
         { t = k; var y = t; var c = 1; if (y == 2) { var c = 9; } var z = c; o[k] <== in * z; }",
        // Two declaration hops.
        "signal input in; signal output o[8]; for (var k = 0; k < 8; k++) \
         { var a = k + 1; var b = a * 2; var c = 1; if (b == 4) { c = 3; } o[k] <== in * c; }",
    ] {
        let for_body = first_for_body(body);
        assert!(
            body_branches_on_loop_state(&for_body, "k"),
            "transitive branch on loop state not detected: {body}",
        );
        assert!(
            is_memoizable(LoopLowering::IndexedAssignmentLoop, &for_body, "k", 0, 8).is_none(),
            "is_memoizable MUST reject: {body}",
        );
    }

    // `var y = t` after `t = k`: a loop-dependent declaration.
    let for_body = first_for_body(
        "signal input in; signal output o[8]; var t; for (var k = 0; k < 8; k++) \
         { t = k; var y = t; o[k] <== in * y; }",
    );
    assert!(body_has_loop_var_dependent_var_decl(&for_body, "k"));
    // Array dimension, and a nested header initialiser.
    let for_body = first_for_body("var t; for (var k = 0; k < 8; k++) { t = k + 1; var a[t]; }");
    assert!(body_has_loop_var_dependent_var_decl(&for_body, "k"));
    let for_body = first_for_body(
        "var t; for (var k = 0; k < 8; k++) { t = k; for (var j = t; j < 9; j++) {} }",
    );
    assert!(body_has_loop_var_dependent_var_decl(&for_body, "k"));
    assert!(body_has_nested_loop_with_loop_var_bound(&for_body, "k"));

    // Nested bound through an assigned `var`, and through a `var`
    // written under a loop-dependent branch.
    for body in [
        "var c; for (var k = 0; k < 8; k++) { c = k; for (var j = 0; j < c; j++) {} }",
        "var c; for (var k = 0; k < 8; k++) { c = 1; if (k == 2) { c = 3; } \
         for (var j = 0; j < c; j++) {} }",
        "var c; for (var k = 0; k < 8; k++) { c = k; var d = c; var j = 0; while (j < d) { j++; } }",
    ] {
        let for_body = first_for_body(body);
        assert!(
            body_has_nested_loop_with_loop_var_bound(&for_body, "k"),
            "transitive nested bound not detected: {body}",
        );
    }

    // Not loop-dependent: a nested loop's own iterator, a `var`
    // derived from it, an accumulator reset every iteration, and a
    // loop-invariant chain. None of these may trip the two
    // loop-variable gates (Mix's outer-`i` body has this shape).
    for body in [
        "signal input in[4]; signal output o[8]; var lc; for (var k = 0; k < 8; k++) \
         { lc = 0; for (var j = 0; j < 4; j++) { var q = j * 2; lc += in[j] * q; } o[k] <== lc; }",
        "signal input in; signal output o[8]; var n = 3; for (var k = 0; k < 8; k++) \
         { var a = n + 1; var b = a; for (var j = 0; j < b; j++) {} o[k] <== in * b; }",
    ] {
        let for_body = first_for_body(body);
        assert!(
            !body_has_loop_var_dependent_var_decl(&for_body, "k"),
            "false positive (var decl): {body}",
        );
        assert!(
            !body_has_nested_loop_with_loop_var_bound(&for_body, "k"),
            "false positive (nested bound): {body}",
        );
    }
}

/// Review round 3, finding 5: an anonymous component is an
/// instantiation and must trip the call gate on its own, not only
/// when one of its arguments holds a call.
#[test]
fn is_memoizable_rejects_anonymous_component_in_body() {
    let for_body = first_for_body(
        "signal input in; signal output o[8]; var w; var z; for (var k = 0; k < 8; k++) \
         { (w, z) = Inv()(in + k); }",
    );
    assert!(body_has_witness_call(&for_body));
    assert!(body_has_component_or_call(&for_body));
    for strategy in [
        LoopLowering::IndexedAssignmentLoop,
        LoopLowering::KnownArrayRefs,
    ] {
        assert!(is_memoizable(strategy, &for_body, "k", 0, 8).is_none());
    }
}

/// An anonymous component is found wherever an expression can sit:
/// in a compound-assignment target's index and in a `log` argument,
/// not only in values and conditions.
#[test]
fn anon_component_is_found_in_compound_targets_and_log_args() {
    for body in [
        "signal input in; var w[8]; for (var k = 0; k < 8; k++) { w[Inv()(in + k)] += 1; }",
        "signal input in; for (var k = 0; k < 8; k++) { log(Inv()(in + k)); }",
        "signal input in; for (var k = 0; k < 8; k++) { log(\"v\", 1 + Inv()(in + k)); }",
    ] {
        assert!(
            body_has_anon_component(&first_for_body(body)),
            "missed: {body}"
        );
    }
    for body in [
        "signal input in; var w[8]; for (var k = 0; k < 8; k++) { w[k] += 1; }",
        "signal input in; for (var k = 0; k < 8; k++) { log(\"v\", in + k); }",
    ] {
        assert!(
            !body_has_anon_component(&first_for_body(body)),
            "false positive: {body}"
        );
    }
}

/// Review round 3, finding 3: `for (j = …)` over a pre-declared `j`
/// must not leave a pre-loop `known_constants[j]` behind — neither
/// while the body is lowered nor once the loop is done.
#[test]
fn pre_declared_iterator_drops_a_stale_known_constant() {
    use crate::lowering::context::LoweringContext;
    use crate::lowering::statements::lower_stmts;

    let stale = FieldConst::from_u64(99);
    for (header, exit) in [
        // Direct unroll, memoized unroll, zero iterations.
        ("for (j = 0; j < 2; j++)", Some(2u64)),
        ("for (j = 0; j < 8; j++)", Some(8)),
        ("for (j = 3; j < 3; j++)", Some(3)),
        // Descending through 0 exits at -1: no `FieldConst` spelling.
        ("for (j = 2; j != -1; j--)", None),
    ] {
        let src = format!(
            "template T() {{ signal input in; signal t[8]; var j; \
             {header} {{ t[j] <== in * (j + 1); }} }}"
        );
        let prog = parse_program(&src);
        let Definition::Template(t) = &prog.definitions[0] else {
            panic!("expected a template");
        };
        let mut env = LoweringEnv::new();
        let mut ctx = LoweringContext::from_program(&prog);
        // What a mixed signal/var unroll writes back for `j = 99;`.
        env.known_constants.insert("j".into(), stale);
        ctx.param_values.insert("j".into(), stale);
        env.bound_const_vars.insert("j".into(), stale);
        let nodes = lower_stmts(&t.body.stmts, &mut env, &mut ctx).expect("lowering");

        let exit = exit.map(FieldConst::from_u64);
        assert_ne!(env.known_constants.get("j"), Some(&stale), "{header}");
        if let Some(known) = env.known_constants.get("j") {
            assert_eq!(Some(*known), exit, "known_constants[j] after {header}");
        }
        assert_eq!(ctx.param_values.get("j").copied(), exit, "{header}");
        assert_eq!(env.bound_const_vars.get("j").copied(), exit, "{header}");
        // The body saw the iterator, not the stale constant: no node
        // mentions slot 99 (`t_99`) or the folded `99 + 1`.
        let dump = format!("{nodes:?}");
        assert!(!dump.contains("t_99"), "{header}: stale index in {dump}");
        assert!(
            !dump.contains("FieldConst(100)"),
            "{header}: stale coefficient in {dump}",
        );
    }
}
