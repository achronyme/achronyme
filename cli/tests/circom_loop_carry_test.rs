//! `ach circom` end-to-end regression for soundness audit finding C1:
//! a Circom `var` updated in a var-only `for` loop lost its loop
//! carry, so the emitted constraints used the single-iteration
//! constant.
//!
//! These run the real binary, i.e. the streaming
//! `instantiate_sink` → fused optimizer → R1CS pipeline that
//! `ach circom` uses by default, plus `--no-optimize true`.

use std::path::Path;
use std::process::{Command, Output};

/// 3-bit split `q = x >> 3`, with the weight `w = 8` computed by a
/// var-only loop. Pre-fix the constraint was `x === hi * 2 + lo`.
const SPLIT3: &str = r#"pragma circom 2.0.0;
template Split3() {
    signal input x; signal input hi; signal input lo; signal input b[3];
    signal output q;
    var w = 1;
    for (var k = 0; k < 3; k++) { w = w * 2; }
    var lc = 0; var e = 1;
    for (var i = 0; i < 3; i++) { b[i] * (b[i] - 1) === 0; lc += b[i] * e; e = e + e; }
    lc === lo;
    x === hi * w + lo;
    q <== hi;
}
component main {public [x]} = Split3();
"#;

/// `o <== in * w` after `body`, with `in` public so the constraint
/// cannot be linearly eliminated.
fn coeff_circuit(body: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         template T() {{\n\
             signal input in;\n\
             signal input expect;\n\
             signal output o;\n\
             {body}\n\
             o <== in * w;\n\
             o === expect;\n\
         }}\n\
         component main {{public [in, expect]}} = T();\n"
    )
}

fn run(dir: &Path, source: &str, inputs: &str, no_optimize: bool) -> Output {
    let src = dir.join("circuit.circom");
    std::fs::write(&src, source).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_ach"));
    command.args(["--no-config", "circom", src.to_str().unwrap()]);
    command.args(["--inputs", inputs]);
    command.args(["--r1cs", dir.join("circuit.r1cs").to_str().unwrap()]);
    command.args(["--wtns", dir.join("witness.wtns").to_str().unwrap()]);
    if no_optimize {
        command.args(["--no-optimize", "true"]);
    }
    command.output().unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_accepted(what: &str, output: &Output) {
    let text = text(output);
    assert!(
        output.status.success() && text.contains("verified OK"),
        "{what}: honest witness must be accepted.\n{text}"
    );
}

fn assert_rejected(what: &str, output: &Output) {
    let text = text(output);
    assert!(
        !output.status.success() && !text.contains("verified OK"),
        "{what}: forged witness must be rejected.\n{text}"
    );
}

#[test]
fn split3_honest_accepted_and_forged_rejected() {
    for no_optimize in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = format!("Split3 [no_optimize={no_optimize}]");
        assert_accepted(
            &cfg,
            &run(
                dir.path(),
                SPLIT3,
                "x=13,hi=1,lo=5,b_0=1,b_1=0,b_2=1",
                no_optimize,
            ),
        );
        // 13 = 4 * 2 + 5 and 13 = 6 * 2 + 1: both satisfied the
        // pre-fix constraint and yielded a verifying proof.
        for forged in [
            "x=13,hi=4,lo=5,b_0=1,b_1=0,b_2=1",
            "x=13,hi=6,lo=1,b_0=1,b_1=0,b_2=0",
        ] {
            assert_rejected(
                &format!("{cfg} {forged}"),
                &run(dir.path(), SPLIT3, forged, no_optimize),
            );
        }
    }
}

#[test]
fn var_only_loop_carries_reach_the_constraints() {
    // (body, fully-iterated value of w, pre-fix single-iteration value)
    let shapes = [
        (
            "var w = 5; for (var k = 0; k < 3; k++) { w = w + 10; }",
            35,
            15,
        ),
        ("var w = 0; for (var k = 0; k < 3; k++) { w++; }", 3, 0),
        (
            "var w = 1; for (var k = 0; k < 3; k++) { w = w + w; }",
            8,
            2,
        ),
        (
            "var w = 5; for (var k = 0; k < 3; k++) { w += 10; }",
            35,
            15,
        ),
        ("var w = 1; for (var k = 0; k < 3; k++) { w *= 2; }", 8, 2),
        ("var w = 0; for (var k = 0; k < 3; k++) { w += k; }", 3, 2),
        (
            "var w = 1; for (var k = 0; k < 3; k++) { w = w * 2 + k; }",
            12,
            4,
        ),
        (
            "var w = 1; for (var k = 0; k < 3; k++) { if (k >= 1) { w = w * 3; } }",
            9,
            3,
        ),
        (
            "var w = 0; for (var i = 0; i < 3; i++) { for (var j = 0; j < 4; j++) { w = w + 1; } }",
            12,
            1,
        ),
        (
            "var w = 5; for (var k = 0; k < 0; k++) { w = w + 10; }",
            5,
            15,
        ),
        (
            "var w = 5; for (var k = 0; k < 8; k++) { w = w + 10; }",
            85,
            15,
        ),
    ];
    for (body, expected, stale) in shapes {
        let source = coeff_circuit(body);
        for no_optimize in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let cfg = format!("`{body}` [no_optimize={no_optimize}]");
            // in = 3: the public `expect` pins o = 3 * w.
            assert_accepted(
                &cfg,
                &run(
                    dir.path(),
                    &source,
                    &format!("in=3,expect={}", 3 * expected),
                    no_optimize,
                ),
            );
            assert_rejected(
                &cfg,
                &run(
                    dir.path(),
                    &source,
                    &format!("in=3,expect={}", 3 * stale),
                    no_optimize,
                ),
            );
        }
    }
}
