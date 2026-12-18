//! Regression tests for the `for`-loop schedule findings.
//!
//! * **H-A1** — the unroller assumed a `for` loop runs
//!   `(bound - start) / step` times. A body that advances the iterator
//!   itself (`i++`, `i = 6`) or moves the bound (`n--`, `n = 4`) was
//!   still unrolled on the header's schedule, so the constraints
//!   covered iterations Circom never executes (and missed ones it
//!   does).
//! * **M-A2** — a loop bound read from a `var` that is reassigned
//!   *after* the loop used the later value.
//!
//! Each shape is compiled end to end, optimized and unoptimized, with
//! every input public so that no constraint can be eliminated: the
//! outputs must carry the value Circom computes, and a witness forged
//! to the header-schedule value (what the bug produced) is rejected.

mod common;

use common::pipeline::{array_inputs, as_refs, build, compile_error, Built};
use memory::{Bn254Fr, FieldElement};

type Fe = FieldElement<Bn254Fr>;

const IN: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// `signal input in[8]; signal output out[8];` followed by `body`.
fn source(body: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         template Main() {{\n\
             signal input in[8]; signal output out[8];\n\
             {body}\n\
         }}\n\
         component main {{public [in]}} = Main();\n"
    )
}

/// Broadcast `acc` to every output so a single wire shows the total.
const BROADCAST: &str = "for (var k = 0; k < 8; k++) { out[k] <== acc; }";

fn in_both_modes(what: &str, body: &str, check: impl Fn(&str, &Built<Bn254Fr>)) {
    let source = source(body);
    for optimize in [false, true] {
        let cfg = format!("{what} [optimize={optimize}]");
        let built = build(&source, &as_refs(&array_inputs("in", &IN)), optimize)
            .unwrap_or_else(|e| panic!("{cfg}: honest witness must be accepted, got: {e}"));
        assert_eq!(built.num_public(), 16, "{cfg}: 8 outputs + 8 public inputs");
        check(&cfg, &built);
    }
}

/// The loop accumulates into `acc`; every output must equal
/// `expected`, and `stale` (the sum over the header's schedule) must be
/// rejected.
fn check_acc(what: &str, loop_body: &str, expected: u64, stale: u64) {
    assert_ne!(expected, stale);
    in_both_modes(what, &format!("{loop_body}\n{BROADCAST}"), |cfg, built| {
        for k in 0..8 {
            let wire = format!("out_{k}");
            assert_eq!(
                built.value(&wire),
                Fe::from_u64(expected),
                "{cfg}: `{wire}`"
            );
            assert!(
                built.rejects_forged(&wire, Fe::from_u64(stale)),
                "{cfg}: `{wire}` forged to the header-schedule value {stale} must be rejected",
            );
        }
    });
}

fn check_outputs(what: &str, body: &str, expected: [u64; 8]) {
    in_both_modes(what, body, |cfg, built| {
        for (k, want) in expected.iter().enumerate() {
            let wire = format!("out_{k}");
            assert_eq!(built.value(&wire), Fe::from_u64(*want), "{cfg}: `{wire}`");
            assert!(
                built.rejects_forged(&wire, Fe::from_u64(want + 1)),
                "{cfg}: forged `{wire}` must be rejected",
            );
        }
    });
}

// ── H-A1: the body controls the schedule ────────────────────────────

/// `i++` in the body: i = 0, 2, 4, 6 → 1 + 3 + 5 + 7.
#[test]
fn body_increments_the_iterator() {
    check_acc(
        "body i++",
        "var acc = 0; for (var i = 0; i < 8; i++) { acc += in[i]; i++; }",
        16,
        36,
    );
}

/// `n--` in the body: the bound meets the iterator at 4 → 1 + 2 + 3 + 4.
#[test]
fn body_decrements_the_bound() {
    check_acc(
        "body n--",
        "var n = 8; var acc = 0; for (var i = 0; i < n; i++) { acc += in[i]; n--; }",
        10,
        36,
    );
}

/// `if (i == 1) n = 4`: the bound grows from 2 to 4 mid-loop.
#[test]
fn body_raises_the_bound_conditionally() {
    check_acc(
        "body n = 4",
        "var n = 2; var acc = 0; for (var i = 0; i < n; i++) { acc += in[i]; if (i == 1) { n = 4; } }",
        10,
        3,
    );
}

/// `if (i == 2) i = 6`: i = 0, 1, 2, 7 → 1 + 2 + 3 + 8.
#[test]
fn body_jumps_the_iterator_conditionally() {
    check_acc(
        "body i = 6",
        "var acc = 0; for (var i = 0; i < 8; i++) { acc += in[i]; if (i == 2) { i = 6; } }",
        14,
        36,
    );
}

/// The iterator moves between two constraints of the same iteration.
#[test]
fn body_increments_the_iterator_between_constraints() {
    check_outputs(
        "i++ between constraints",
        "for (var i = 0; i < 6; i++) { out[i] <== in[i]; i++; out[i] <== in[i] * 10; }\n\
         out[6] <== in[6]; out[7] <== in[7];",
        [1, 20, 3, 40, 5, 60, 7, 8],
    );
}

/// A pre-declared iterator advanced by the body keeps its final value
/// after the loop: i = 0, 3, 6 then exits at 9 → acc = 1 + 4 + 7.
#[test]
fn pre_declared_iterator_advanced_by_the_body_escapes_the_loop() {
    check_acc(
        "pre-declared i += 2",
        "var i = 0; var s = 0; for (i = 0; i < 8; i++) { s += in[i]; i += 2; } var acc = s + i;",
        12 + 9,
        36 + 8,
    );
}

/// A schedule that depends on a signal is not a compile-time schedule:
/// it must be rejected with a clear error, not unrolled on a guess.
#[test]
fn schedule_depending_on_a_signal_is_rejected() {
    let step = compile_error(&source(&format!(
        "var acc = 0; for (var i = 0; i < 8; i++) {{ acc += in[i]; if (in[i] == 0) {{ i++; }} }}\n{BROADCAST}"
    )));
    assert!(
        step.contains("for loop step is not a compile-time constant") && step.contains("`i`"),
        "unexpected error: {step}",
    );

    let bound = compile_error(&source(&format!(
        "var n = 8; var acc = 0; for (var i = 0; i < n; i++) {{ acc += in[i]; if (in[i] == 0) {{ n = 4; }} }}\n{BROADCAST}"
    )));
    assert!(
        bound.contains("for loop condition is not a compile-time constant"),
        "unexpected error: {bound}",
    );
}

// ── M-A2: the bound is read when the loop runs ──────────────────────

const SQUARES: [u64; 8] = [1, 4, 9, 16, 25, 36, 49, 64];

/// `n = 3` after the loop must not shorten it to three iterations.
#[test]
fn bound_var_overwritten_after_the_loop() {
    check_outputs(
        "n = 3 after the loop",
        "var n = 8; for (var i = 0; i < n; i++) { out[i] <== in[i] * in[i]; } n = 3;",
        SQUARES,
    );
}

/// `n = n + 1` after the loop must not lengthen it past the array.
#[test]
fn bound_var_incremented_after_the_loop() {
    check_outputs(
        "n = n + 1 after the loop",
        "var n = 8; for (var i = 0; i < n; i++) { out[i] <== in[i] * in[i]; } n = n + 1;",
        SQUARES,
    );
}

/// The bound is reassigned before the loop and again between two loops.
#[test]
fn bound_var_reassigned_around_loops() {
    check_outputs(
        "n reassigned before the loop",
        "var n = 2; n = 8; for (var i = 0; i < n; i++) { out[i] <== in[i] * in[i]; }",
        SQUARES,
    );
    check_outputs(
        "n reassigned between loops",
        "var n = 4; for (var i = 0; i < n; i++) { out[i] <== in[i] * in[i]; }\n\
         n = 8; for (var i = 4; i < n; i++) { out[i] <== in[i] * 2; }",
        [1, 4, 9, 16, 10, 12, 14, 16],
    );
}
