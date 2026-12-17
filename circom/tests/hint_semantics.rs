//! Circom `<--` witness-hint semantics (soundness audit finding M3)
//! and the constant-folding of `~` it shares a value with.
//!
//! A `<--` right-hand side is evaluated by one of two engines:
//!
//! - a plain expression goes through the hint evaluator in
//!   `circom::witness`;
//! - a call to a Circom function with runtime arguments is lifted to
//!   Artik bytecode.
//!
//! Both must follow Circom 2.x: `<`, `<=`, `>`, `>=` compare the signed
//! value `val(x)` (`x` up to `(p - 1) / 2`, `x - p` above it), `\` and
//! `%` are the unsigned quotient / remainder of the canonical
//! representative at full field width, and a hint that cannot be
//! computed is an error naming the failure — not a silently missing
//! value.

use std::collections::HashMap;

use memory::{Bn254Fr, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;

type Fe = FieldElement<Bn254Fr>;

const A: u64 = 29;
const B: u64 = 6;

fn fe(v: u64) -> Fe {
    Fe::from_u64(v)
}

/// `p - v`.
fn neg(v: u64) -> Fe {
    Fe::zero().sub(&fe(v))
}

/// Compile → witness hints → instantiate → R1CS → verify, returning
/// the witness value of `wire`.
fn run(source: &str, inputs: &[(&str, u64)], wire: &str) -> Result<Fe, String> {
    let compiled = circom::compile_to_prove_ir(source).map_err(|e| format!("compile: {e}"))?;
    let prove_ir = &compiled.prove_ir;
    let fe_captures: HashMap<String, Fe> = compiled
        .capture_values
        .iter()
        .map(|(k, v)| (k.clone(), fe(*v)))
        .collect();
    let program = prove_ir
        .instantiate(&fe_captures, Some(&compiled.output_names))
        .map_err(|e| format!("instantiate: {e}"))?;
    let fe_inputs: HashMap<String, Fe> = inputs
        .iter()
        .map(|(k, v)| (k.to_string(), fe(*v)))
        .collect();
    let mut signals = circom::witness::compute_witness_hints_with_captures(
        prove_ir,
        &fe_inputs,
        &compiled.capture_values,
    )
    .map_err(|e| format!("witness hints: {e}"))?;
    for (name, value) in &fe_captures {
        signals.entry(name.clone()).or_insert(*value);
    }
    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    let witness = compiler
        .compile_ir_with_witness(&program, &signals)
        .map_err(|e| format!("r1cs compile: {e}"))?;
    compiler
        .cs
        .verify(&witness)
        .map_err(|e| format!("r1cs verify: {e:?}"))?;
    let var = compiler
        .bindings
        .get(wire)
        .copied()
        .ok_or_else(|| format!("no wire `{wire}`"))?;
    Ok(witness[var.index()])
}

/// `o <-- <expr>;` evaluated inline by the hint evaluator.
fn inline_hint(expr: &str) -> Result<Fe, String> {
    let source = format!(
        "pragma circom 2.0.0;\n\
         template T() {{ signal input a; signal input b; signal output o; \
             o <-- {expr}; o * 0 === 0; }}\n\
         component main = T();\n"
    );
    run(&source, &[("a", A), ("b", B)], "o")
}

/// `o <-- f(a, b);` with `f` returning `<expr>` from inside a runtime
/// `while`, so the call cannot be inlined and is lifted to Artik.
fn lifted_hint(expr: &str) -> Result<Fe, String> {
    let source = format!(
        "pragma circom 2.0.0;\n\
         function f(a, b) {{ var r = 0; var i = 0; \
             while (i < 1) {{ r = {expr}; i++; }} return r; }}\n\
         template T() {{ signal input a; signal input b; signal output o; \
             o <-- f(a, b); o * 0 === 0; }}\n\
         component main = T();\n"
    );
    run(&source, &[("a", A), ("b", B)], "o")
}

fn both(expr: &str) -> [(&'static str, Result<Fe, String>); 2] {
    [("inline", inline_hint(expr)), ("lifted", lifted_hint(expr))]
}

#[test]
fn relational_operators_are_signed() {
    // `0 - a` is `-29`.
    let cases = [
        ("(0 - a) < b", 1),
        ("(0 - a) <= b", 1),
        ("(0 - a) > b", 0),
        ("(0 - a) >= b", 0),
        ("b < (0 - a)", 0),
        ("b <= (0 - a)", 0),
        ("b > (0 - a)", 1),
        ("b >= (0 - a)", 1),
        // Both negative: -29 < -6.
        ("(0 - a) < (0 - b)", 1),
        ("(0 - b) < (0 - a)", 0),
        ("(0 - a) >= (0 - b)", 0),
        ("-a < 0", 1),
        ("0 <= -a", 0),
        // Non-negative operands are unaffected.
        ("a < b", 0),
        ("a <= b", 0),
        ("a > b", 1),
        ("a >= b", 1),
        ("a < a", 0),
        ("a <= a", 1),
    ];
    for (expr, want) in cases {
        // The lift wants an explicit 0 / 1 for a comparison result.
        for (path, got) in [
            ("inline", inline_hint(expr)),
            ("lifted", lifted_hint(&format!("({expr}) ? 1 : 0"))),
        ] {
            assert_eq!(got, Ok(fe(want)), "{path}: {expr}");
        }
    }
}

#[test]
fn int_div_and_mod_work_on_the_full_field() {
    // (p - 29) is even, ≡ 5 (mod 7) and ≡ 2 (mod 6) on BN254.
    for (path, got) in both("(0 - a) \\ 2") {
        assert_eq!(got.map(|q| q.mul(&fe(2))), Ok(neg(A)), "{path}");
    }
    for (path, got) in both("(0 - a) % 7") {
        assert_eq!(got, Ok(fe(5)), "{path}");
    }
    for (path, got) in both("-a \\ b") {
        assert_eq!(got.map(|q| q.mul(&fe(B)).add(&fe(2))), Ok(neg(A)), "{path}");
    }
    for (path, got) in both("(0 - a) % b") {
        assert_eq!(got, Ok(fe(2)), "{path}");
    }
    // A divisor above the dividend, both beyond 64 bits.
    for (path, got) in both("(0 - a) \\ (0 - b)") {
        assert_eq!(got, Ok(fe(0)), "{path}");
    }
    for (path, got) in both("(0 - b) % (0 - a)") {
        assert_eq!(got, Ok(fe(A - B)), "{path}");
    }
    // Small operands are unchanged.
    for (path, got) in both("a \\ b") {
        assert_eq!(got, Ok(fe(4)), "{path}");
    }
    for (path, got) in both("a % b") {
        assert_eq!(got, Ok(fe(5)), "{path}");
    }
}

#[test]
fn a_failed_hint_is_reported_as_a_hint_error() {
    for expr in ["a \\ 0", "a % 0", "(0 - a) \\ (b - 6)", "a % (b - 6)"] {
        let err = inline_hint(expr).expect_err("division by zero must fail");
        assert!(
            err.contains("witness hints")
                && err.contains("`o`")
                && err.contains("division by zero"),
            "{expr}: {err}"
        );
        assert!(!err.contains("missing input"), "{expr}: {err}");
    }
    for expr in ["a \\ (b - 6)", "a % (b - 6)", "a / (b - 6)"] {
        let err = lifted_hint(expr).expect_err("division by zero must fail");
        assert!(
            err.contains("witness hints") && err.contains("Artik witness call failed"),
            "{expr}: {err}"
        );
        assert!(!err.contains("missing input"), "{expr}: {err}");
    }
}

/// What must NOT become an error: a branch that is not taken, and
/// inline field division by zero (Circom's witness calculator yields
/// 0, and circomlib relies on it).
#[test]
fn guarded_and_field_division_by_zero_still_evaluate() {
    assert_eq!(inline_hint("b == 6 ? 9 : a \\ 0"), Ok(fe(9)));
    assert_eq!(inline_hint("b != 6 ? a % 0 : 11"), Ok(fe(11)));
    assert_eq!(inline_hint("a / (b - 6)"), Ok(fe(0)));
}

/// `if (r < 0) { r = -r; }` — the sign normalisation at the end of
/// circomlib's `sqrt` — is a live branch: the lift used to fold
/// `x < 0` to "never", so `sqrt(4)` came back as `p - 2`.
#[test]
fn lifted_negative_test_against_zero_is_a_live_branch() {
    let lifted = |body: &str, a: u64| {
        let source = format!(
            "pragma circom 2.0.0;\n\
             function f(a, b) {{ var r = a - b; var i = 0; while (i < 1) {{ i++; }} \
                 {body} return r; }}\n\
             template T() {{ signal input a; signal input b; signal output o; \
                 o <-- f(a, b); o * 0 === 0; }}\n\
             component main = T();\n"
        );
        run(&source, &[("a", a), ("b", B)], "o")
    };
    // r = a - 6: negative for a = 2, positive for a = 29.
    for (body, small, large) in [
        ("if (r < 0) { r = -r; }", fe(4), fe(23)),
        ("if (0 > r) { r = -r; }", fe(4), fe(23)),
        (
            "if (r < 0) { r = 100; } else { r = r + 1; }",
            fe(100),
            fe(24),
        ),
        (
            "if (r >= 0) { r = r + 1; } else { r = 100; }",
            fe(100),
            fe(24),
        ),
        ("if (r < 0) { return 7; }", fe(7), fe(23)),
    ] {
        assert_eq!(lifted(body, 2), Ok(small), "a = 2: {body}");
        assert_eq!(lifted(body, A), Ok(large), "a = 29: {body}");
    }
}

/// The constant side of `~x` flips all 254 bits like the witness side
/// (finding 6): folding it with a 64-bit mask made `in * (~0)` reject
/// its own honest witness.
#[test]
fn constant_bitnot_matches_the_witness_evaluator() {
    // 2^254 - 1, reduced mod p.
    let all_ones = fe(2).pow(&[254, 0, 0, 0]).sub(&fe(1));
    for k in [0u64, 1, 5] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             template T() {{ signal input in; signal output o; signal h; \
                 h <-- ~{k}; o <== in * (~{k}); h === ~{k}; }}\n\
             component main {{public [in]}} = T();\n"
        );
        let want = all_ones.sub(&fe(k));
        assert_eq!(
            run(&source, &[("in", 7)], "o"),
            Ok(want.mul(&fe(7))),
            "~{k}"
        );
        assert_eq!(run(&source, &[("in", 7)], "h"), Ok(want), "hint ~{k}");
    }
}

// ── Faults under an `if` whose condition is not yet known ───────────

/// The three hint walks over `source` — the named replay (production
/// default), the reference interpreter and the slot-addressed walk
/// (the CLI's path) — each returning the value of the root signal
/// `wire`, or the walk's error.
fn walks(
    source: &str,
    inputs: &[(&str, u64)],
    wire: &str,
) -> [(&'static str, Result<Option<Fe>, String>); 3] {
    let compiled = circom::compile_to_prove_ir(source).expect("compile");
    let prove_ir = &compiled.prove_ir;
    let fe_inputs: HashMap<String, Fe> = inputs
        .iter()
        .map(|(k, v)| (k.to_string(), fe(*v)))
        .collect();
    let named = circom::witness::compute_witness_hints_with_captures(
        prove_ir,
        &fe_inputs,
        &compiled.capture_values,
    )
    .map(|env| env.get(wire).copied())
    .map_err(|e| e.to_string());
    let reference = circom::witness::compute_witness_hints_reference(
        prove_ir,
        &fe_inputs,
        &compiled.capture_values,
    )
    .map(|env| env.get(wire).copied())
    .map_err(|e| e.to_string());
    let fe_captures: HashMap<String, Fe> = compiled
        .capture_values
        .iter()
        .map(|(k, v)| (k.clone(), fe(*v)))
        .collect();
    let bundle = prove_ir
        .instantiate_sink(&fe_captures, Some(&compiled.output_names), true)
        .expect("slotted instantiate");
    let catalog = bundle.slot_catalog.as_ref().expect("slot catalog");
    let slotted = circom::witness::compute_witness_hints_slotted(
        prove_ir,
        &fe_inputs,
        &compiled.capture_values,
        None,
        catalog,
    )
    .map(|env| env.get_name(wire))
    .map_err(|e| e.to_string());
    [
        ("named", named),
        ("reference", reference),
        ("slotted", slotted),
    ]
}

fn assert_walks_yield(source: &str, inputs: &[(&str, u64)], wire: &str, want: Fe) {
    for (path, got) in walks(source, inputs, wire) {
        assert_eq!(got, Ok(Some(want)), "{path}: `{wire}`");
    }
}

/// Every walk must fail with an integer-division fault, never with a
/// bare missing value.
fn assert_walks_report_int_div_by_zero(source: &str, inputs: &[(&str, u64)], names: &str) {
    for (path, got) in walks(source, inputs, "o") {
        let err = got.expect_err(&format!("{path}: division by zero must fail the walk"));
        assert!(
            err.contains("integer division by zero") && err.contains(names),
            "{path}: {err}"
        );
        assert!(!err.contains("missing input"), "{path}: {err}");
    }
}

fn template(signals: &str, body: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         template T() {{ signal input a; signal output o; {signals} {body} o * 0 === 0; }}\n\
         component main = T();\n"
    )
}

/// `c` is assigned after the `if` that tests it, so the walk reaches
/// the `if` with an unknown condition and walks both branches. A fault
/// in the branch that turns out not to be taken must not abort.
#[test]
fn fault_in_the_untaken_branch_of_an_unresolved_if_is_not_an_error() {
    let source = template(
        "signal c;",
        "if (c != 0) { o <-- 10 \\ (a - 5); } else { o <-- 0; } c <== a - 5;",
    );
    // a == 5: c == 0, the else branch is the real one.
    assert_walks_yield(&source, &[("a", 5)], "o", fe(0));
    // a == 7: c == 2, the then branch is taken and does not fault;
    // the walk keeps its last-write-wins value for a both-branch `if`.
    for (path, got) in walks(&source, &[("a", 7)], "o") {
        assert!(matches!(got, Ok(Some(_))), "{path}: {got:?}");
    }

    // The mirrored shape: the fault sits in the else branch.
    let mirrored = template(
        "signal c;",
        "if (c == 0) { o <-- 3; } else { o <-- 10 % (a - 5); } c <== a - 5;",
    );
    for (path, got) in walks(&mirrored, &[("a", 5)], "o") {
        assert!(matches!(got, Ok(Some(_))), "{path}: {got:?}");
    }
}

/// …while a fault in the branch the condition does select is still
/// reported, as a division by zero.
#[test]
fn fault_in_the_taken_branch_of_an_unresolved_if_is_reported() {
    assert_walks_report_int_div_by_zero(
        &template(
            "signal c;",
            "if (c != 0) { o <-- 10 \\ 0; } else { o <-- 0; } c <== 1;",
        ),
        &[("a", 5)],
        "`o`",
    );
    assert_walks_report_int_div_by_zero(
        &template(
            "signal c;",
            "if (c != 0) { o <-- 10 \\ (a - 5); } else { o <-- 0; } c <== a - 4;",
        ),
        &[("a", 5)],
        "`o`",
    );
    // Else branch selected and faulting.
    assert_walks_report_int_div_by_zero(
        &template(
            "signal c;",
            "if (c != 0) { o <-- 1; } else { o <-- a % (a - 5); } c <== a - 5;",
        ),
        &[("a", 5)],
        "`o`",
    );
    // Nested, with the inner condition known by the end of its body.
    assert_walks_report_int_div_by_zero(
        &template(
            "signal c; signal d;",
            "if (c != 0) { if (d != 0) { o <-- 10 \\ 0; } else { o <-- 1; } d <== 2; } \
             else { o <-- 0; } c <== 1;",
        ),
        &[("a", 5)],
        "`o`",
    );
    // Inside a loop: settled per iteration, where `i` is still bound.
    assert_walks_report_int_div_by_zero(
        "pragma circom 2.0.0;\n\
         template T() { signal input a; signal output o; signal c[3]; signal h[3]; \
             for (var i = 0; i < 3; i++) { \
                 if (c[i] != 0) { h[i] <-- 10 \\ (i - 1); } else { h[i] <-- 0; } \
                 c[i] <== a - 5 + i; h[i] * 0 === 0; } \
             o <== a; }\n\
         component main = T();\n",
        &[("a", 5)],
        "`h`",
    );
}

/// Nested speculation where an outer condition rules the fault out.
#[test]
fn fault_under_an_untaken_outer_branch_is_not_an_error() {
    let source = template(
        "signal c; signal d;",
        "if (c != 0) { if (d != 0) { o <-- 10 \\ 0; } else { o <-- 1; } } else { o <-- 4; } \
         c <== 0; d <== 2;",
    );
    assert_walks_yield(&source, &[("a", 5)], "o", fe(4));
}

/// A condition that itself divides by zero has no branch to take.
#[test]
fn fault_in_an_if_condition_is_reported() {
    assert_walks_report_int_div_by_zero(
        &template("", "if (a \\ 0) { o <-- 1; } else { o <-- 2; }"),
        &[("a", 5)],
        "`if` condition",
    );
    assert_walks_report_int_div_by_zero(
        &template("", "if (a % (a - 5) == 0) { o <-- 1; } else { o <-- 2; }"),
        &[("a", 5)],
        "`if` condition",
    );
}

/// An argument of a lifted (Artik) call that divides by zero is a
/// failed hint; it used to be treated as a not-yet-computed input and
/// resurfaced as "missing input".
#[test]
fn fault_in_a_witness_call_argument_is_reported() {
    let source = "pragma circom 2.0.0;\n\
         function f(x) { var i = 0; while (i < 1) { i++; } return x; }\n\
         template T() { signal input a; signal output o; o <-- f(a \\ 0); o * 0 === 0; }\n\
         component main = T();\n";
    assert_walks_report_int_div_by_zero(source, &[("a", 5)], "witness hint for");
    let err = run(source, &[("a", 5)], "o").expect_err("must fail");
    assert!(
        err.contains("integer division by zero") && !err.contains("missing input"),
        "{err}"
    );
    // The same call with a sound argument still runs.
    let ok = source.replace("f(a \\ 0)", "f(a \\ 2)");
    assert_walks_yield(&ok, &[("a", 5)], "o", fe(2));
}

/// A lifted (Artik) call whose *execution* faults — here `10 \ x` with
/// `x == 0` inside the function body — is a hard hint fault like any
/// other. Under an `if` whose condition is not yet known it used to
/// bypass the speculation policy and abort the walk even when the call
/// sat on the branch that turns out not to be taken.
#[test]
fn fault_inside_a_witness_call_under_an_unresolved_if_follows_the_branch() {
    let source = |cond: &str| {
        format!(
            "pragma circom 2.0.0;\n\
             function f(x) {{ var r = 0; var i = 0; while (i < 1) {{ r = 10 \\ x; i++; }} return r; }}\n\
             template T() {{\n\
                 signal input a; signal output o; signal c;\n\
                 if ({cond}) {{ o <-- f(a - 5); }} else {{ o <-- 0; }}\n\
                 c <== a - 5;\n\
                 o * 0 === 0;\n\
             }}\n\
             component main = T();\n"
        )
    };

    // `c == 0`: the faulting call is on the untaken branch. The fault
    // is parked, then discarded once the condition settles.
    let untaken = source("c != 0");
    assert_walks_yield(&untaken, &[("a", 5)], "o", fe(0));
    // A sound divisor faults in neither branch; the walk keeps its
    // last-write-wins value for a both-branch `if`.
    for (path, got) in walks(&untaken, &[("a", 7)], "o") {
        assert!(matches!(got, Ok(Some(_))), "{path}: {got:?}");
    }

    // `c == 0` selects the faulting call: the walk must fail with the
    // call's division fault, not with a downstream "missing input".
    let taken = source("c == 0");
    for (path, got) in walks(&taken, &[("a", 5)], "o") {
        let err = got.expect_err(&format!(
            "{path}: the taken faulting call must fail the walk"
        ));
        assert!(
            err.contains("Artik witness call failed") && err.contains("DivByZero"),
            "{path}: {err}"
        );
        assert!(!err.contains("missing input"), "{path}: {err}");
    }
    let err = run(&taken, &[("a", 5)], "o").expect_err("must fail");
    assert!(
        err.contains("DivByZero") && !err.contains("missing input"),
        "{err}"
    );
    for (path, got) in walks(&taken, &[("a", 7)], "o") {
        assert!(matches!(got, Ok(Some(_))), "{path}: {got:?}");
    }

    // Outside any `if` the fault still aborts at once.
    let bare = "pragma circom 2.0.0;\n\
         function f(x) { var r = 0; var i = 0; while (i < 1) { r = 10 \\ x; i++; } return r; }\n\
         template T() { signal input a; signal output o; o <-- f(a - 5); o * 0 === 0; }\n\
         component main = T();\n";
    for (path, got) in walks(bare, &[("a", 5)], "o") {
        let err = got.expect_err(&format!("{path}: must fail"));
        assert!(err.contains("DivByZero"), "{path}: {err}");
    }
}
