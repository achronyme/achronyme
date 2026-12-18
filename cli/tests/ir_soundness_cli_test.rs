//! `ach circom` / `ach circuit` end-to-end regressions for the
//! Circom-lowering and IR soundness findings fixed together:
//!
//! * **C-A1** — signal dimensions use the live value of a `var`.
//! * **C-A2 / L-A1** — parent and sub-template agree on signal shapes.
//! * **C-A3** — flattened-name collisions (`a[2]` vs `a_1`) are rejected.
//! * **H-A1** — a `for` body that moves its own iterator or bound.
//! * **M-A1** — long `Add` chains do not overflow the optimizer's stack.
//! * **M-A2** — a loop bound overwritten after the loop.
//!
//! These run the real binary, i.e. the streaming `instantiate_sink` →
//! fused optimizer → R1CS pipeline the CLI uses by default, plus
//! `--no-optimize true`. Every expected value is a *public* input tied
//! to the outputs with `===`, so "verified OK" means the constraint
//! system pins exactly that value.

use std::path::Path;
use std::process::{Command, Output};

fn ach(
    dir: &Path,
    subcommand: &str,
    file: &str,
    source: &str,
    inputs: Option<&str>,
    no_optimize: bool,
) -> Output {
    let src = dir.join(file);
    std::fs::write(&src, source).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_ach"));
    command.args(["--no-config", subcommand, src.to_str().unwrap()]);
    command.args(["--r1cs", dir.join("circuit.r1cs").to_str().unwrap()]);
    if let Some(inputs) = inputs {
        command.args(["--inputs", inputs]);
        command.args(["--wtns", dir.join("witness.wtns").to_str().unwrap()]);
    }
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
        "{what}: must be rejected.\n{text}"
    );
}

/// `name_0=v0,name_1=v1,…`
fn array(name: &str, values: &[u64]) -> String {
    values
        .iter()
        .enumerate()
        .map(|(i, v)| format!("{name}_{i}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Run a Circom circuit in both optimization modes: `honest` inputs
/// must verify and report `public` public wires; each `forged` input
/// set must be rejected.
fn check_circom(what: &str, source: &str, honest: &str, public: usize, forged: &[String]) {
    let dir = tempfile::tempdir().unwrap();
    for no_optimize in [false, true] {
        let cfg = format!("{what} [no_optimize={no_optimize}]");
        let output = ach(
            dir.path(),
            "circom",
            "circuit.circom",
            source,
            Some(honest),
            no_optimize,
        );
        assert_accepted(&cfg, &output);
        let text = text(&output);
        assert!(
            text.lines()
                .any(|l| l.trim() == format!("Public inputs:  {public}")),
            "{cfg}: expected {public} public wires.\n{text}"
        );
        for inputs in forged {
            let output = ach(
                dir.path(),
                "circom",
                "circuit.circom",
                source,
                Some(inputs),
                no_optimize,
            );
            assert_rejected(&format!("{cfg} forged `{inputs}`"), &output);
        }
    }
}

fn circom_compile_error(source: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let output = ach(dir.path(), "circom", "circuit.circom", source, None, false);
    let text = text(&output);
    assert!(
        !output.status.success(),
        "must not compile:\n{source}\n{text}"
    );
    assert!(
        !dir.path().join("circuit.r1cs").exists(),
        "no R1CS may be written"
    );
    text
}

// ── C-A1 ────────────────────────────────────────────────────────────

#[test]
fn circom_dimension_from_a_reassigned_var() {
    let source = "pragma circom 2.0.0;\n\
        template Main() {\n\
            var m = 2; m = m + 1;\n\
            signal input in[m]; signal output out[m];\n\
            for (var i = 0; i < m; i++) { out[i] <== in[i] * in[i]; }\n\
        }\n\
        component main {public [in]} = Main();\n";
    check_circom(
        "in[m], m reassigned",
        source,
        &array("in", &[2, 3, 4]),
        6,
        &[],
    );

    // Pre-fix `in[2]` did not exist: it is now a required input.
    let dir = tempfile::tempdir().unwrap();
    let output = ach(
        dir.path(),
        "circom",
        "circuit.circom",
        source,
        Some("in_0=2,in_1=3"),
        false,
    );
    assert_rejected("missing in_2", &output);
    assert!(text(&output).contains("in_2"), "{}", text(&output));
}

#[test]
fn circom_dimension_computed_by_a_while_loop() {
    let source = "pragma circom 2.0.0;\n\
        template Main(n) {\n\
            var nb = 0; while ((1 << nb) < n) { nb++; }\n\
            signal input in; signal input e[3]; signal output out[nb];\n\
            var lc = 0;\n\
            for (var i = 0; i < nb; i++) {\n\
                out[i] <-- (in >> i) & 1; out[i] * (out[i] - 1) === 0; lc += out[i] * (1 << i);\n\
            }\n\
            lc === in;\n\
            for (var i = 0; i < 3; i++) { out[i] === e[i]; }\n\
        }\n\
        component main {public [in, e]} = Main(8);\n";
    check_circom(
        "out[nb], while-computed nb",
        source,
        "in=5,e_0=1,e_1=0,e_2=1",
        // 3 output bits (pre-fix: 0) + in + e[3].
        7,
        &["in=5,e_0=1,e_1=1,e_2=1".to_string()],
    );
}

#[test]
fn circom_two_dimensional_input_with_a_computed_width() {
    let rows = "signal input in[2][w]; signal output out[2];\n\
        for (var r = 0; r < 2; r++) {\n\
            var s = 0; for (var i = 0; i < w; i++) { s += in[r][i] * (1 << i); }\n\
            out[r] <== s;\n\
        }\n";
    // Top level.
    let top = format!(
        "pragma circom 2.0.0;\n\
         template Main(n) {{\n\
             var w = 1; while ((1 << w) < n) {{ w++; }}\n\
             signal input e[2];\n\
             {rows}\
             out[0] === e[0]; out[1] === e[1];\n\
         }}\n\
         component main {{public [in, e]}} = Main(8);\n"
    );
    let bits = array("in", &[1, 0, 1, 0, 1, 1]);
    check_circom(
        "top-level in[2][w]",
        &top,
        &format!("{bits},e_0=5,e_1=6"),
        10,
        &[format!("{bits},e_0=5,e_1=3"), format!("{bits},e_0=6,e_1=5")],
    );

    // Inlined component, written by the parent.
    let inlined = format!(
        "pragma circom 2.0.0;\n\
         template Sub(n) {{\n\
             var w = 1; while ((1 << w) < n) {{ w++; }}\n\
             {rows}\
         }}\n\
         template Main() {{\n\
             signal input x[6]; signal input e[2]; signal output o[2];\n\
             component b = Sub(8);\n\
             for (var r = 0; r < 2; r++) {{ for (var i = 0; i < 3; i++) {{ b.in[r][i] <== x[r * 3 + i]; }} }}\n\
             for (var r = 0; r < 2; r++) {{ o[r] <== b.out[r]; o[r] === e[r]; }}\n\
         }}\n\
         component main {{public [x, e]}} = Main();\n"
    );
    let bits = array("x", &[1, 0, 1, 0, 1, 1]);
    check_circom(
        "component in[2][w]",
        &inlined,
        &format!("{bits},e_0=5,e_1=6"),
        10,
        &[format!("{bits},e_0=5,e_1=3"), format!("{bits},e_0=6,e_1=5")],
    );
}

// ── C-A2 / L-A1 ─────────────────────────────────────────────────────

#[test]
fn circom_parent_reads_a_two_dimensional_component_output() {
    let nbits =
        "function nbits(a) { var n = 1; var r = 0; while (n - 1 < a) { r++; n *= 2; } return r; }";
    let subs = [
        // `var nb = nbits(n); signal output out[2][nb]`
        "template Tab(n) {\n\
            var nb = nbits(n); signal input in; signal output out[2][nb];\n\
            for (var r = 0; r < 2; r++) { for (var i = 0; i < nb; i++) { out[r][i] <== in * (10 * r + i + 1); } }\n\
        }",
        // `signal output out[2][nbits(n)]` + `i < nbits(n)`
        "template Tab(n) {\n\
            signal input in; signal output out[2][nbits(n)];\n\
            for (var r = 0; r < 2; r++) { for (var i = 0; i < nbits(n); i++) { out[r][i] <== in * (10 * r + i + 1); } }\n\
        }",
    ];
    for sub in subs {
        let source = format!(
            "pragma circom 2.0.0;\n\
             {nbits}\n\
             {sub}\n\
             template Main() {{\n\
                 signal input x; signal input e[6]; signal output o[6];\n\
                 component b = Tab(7); b.in <== x;\n\
                 for (var r = 0; r < 2; r++) {{ for (var i = 0; i < 3; i++) {{ o[r * 3 + i] <== b.out[r][i]; }} }}\n\
                 for (var k = 0; k < 6; k++) {{ o[k] === e[k]; }}\n\
             }}\n\
             component main {{public [x, e]}} = Main();\n"
        );
        check_circom(
            "parent reads out[2][nbits]",
            &source,
            &format!("x=1,{}", array("e", &[1, 2, 3, 11, 12, 13])),
            13,
            // Row 1 read with the wrong stride.
            &[format!("x=1,{}", array("e", &[1, 2, 3, 3, 11, 12]))],
        );
    }
}

#[test]
fn circom_parent_writes_a_two_dimensional_component_input() {
    let source = "pragma circom 2.0.0;\n\
        template Sub(n) {\n\
            var w = n + 1;\n\
            signal input in[2][w]; signal output out[2];\n\
            for (var r = 0; r < 2; r++) {\n\
                var s = 0; for (var i = 0; i < w; i++) { s += in[r][i] * (1 << i); }\n\
                out[r] <== s;\n\
            }\n\
        }\n\
        template Main() {\n\
            signal input x[6]; signal input e[2]; signal output o[2];\n\
            component b = Sub(2);\n\
            for (var r = 0; r < 2; r++) { for (var i = 0; i < 3; i++) { b.in[r][i] <== x[r * 3 + i]; } }\n\
            for (var r = 0; r < 2; r++) { o[r] <== b.out[r]; o[r] === e[r]; }\n\
        }\n\
        component main {public [x, e]} = Main();\n";
    let bits = array("x", &[1, 0, 1, 0, 1, 1]);
    check_circom(
        "parent writes in[2][n + 1]",
        source,
        &format!("{bits},e_0=5,e_1=6"),
        10,
        &[format!("{bits},e_0=5,e_1=3"), format!("{bits},e_0=1,e_1=2")],
    );
}

// ── C-A3 ────────────────────────────────────────────────────────────

#[test]
fn circom_flattened_name_collisions_are_rejected() {
    let cases = [
        (
            "template Main() { signal input a[2]; signal input a_1; signal output o;\n\
               o <== a[0] * a[1] + a_1; }\n\
             component main {public [a]} = Main();",
            "`a_1` collides with element `a[1]`",
        ),
        (
            "template Main() { signal input x; signal input y; signal output o;\n\
               signal t[2]; signal t_1;\n\
               t[0] <== x * x; t[1] <== t[0] * x; t_1 <== y * y;\n\
               o <== t[1] + t_1; }\n\
             component main = Main();",
            "`t_1` collides with element `t[1]`",
        ),
        (
            "template Sq() { signal input in; signal output out; out <== in * in; }\n\
             template Main() { signal input x; signal input y; signal output o; signal output p;\n\
               component c[2]; component c_0;\n\
               c[0] = Sq(); c[1] = Sq(); c_0 = Sq();\n\
               c[0].in <== x; c[1].in <== x; c_0.in <== y;\n\
               o <== c[0].out + c[1].out; p <== c_0.out; }\n\
             component main = Main();",
            "`c_0` collides with element `c[0]`",
        ),
    ];
    for (body, expected) in cases {
        let err = circom_compile_error(&format!("pragma circom 2.0.0;\n{body}\n"));
        assert!(
            err.contains("name collision") && err.contains(expected),
            "expected `{expected}`, got:\n{err}"
        );
    }
}

#[test]
fn ach_circuit_input_name_collisions_are_rejected() {
    let body = "{\n    assert_eq(vals[0] * vals_0 + vals[1], out)\n}\n";
    for params in [
        // Array first, then the aliasing scalar (the audit reproducer).
        "out: Public, vals: Witness Field[2], vals_0: Witness",
        // Scalar first, then the array covering it.
        "out: Public, vals_0: Witness, vals: Witness Field[2]",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let source = format!("circuit a1({params}) {body}");
        let output = ach(dir.path(), "circuit", "a1.ach", &source, None, false);
        let text = text(&output);
        assert!(
            !output.status.success()
                && text.contains("input name collision")
                && text.contains("`vals_0` collides with element `vals[0]`"),
            "({params}) must be rejected with a collision error.\n{text}"
        );
        assert!(
            !dir.path().join("circuit.r1cs").exists(),
            "no R1CS may be written"
        );
    }
}

// ── H-A1 / M-A2 ─────────────────────────────────────────────────────

/// `in[8]` public, `expect` public, `acc === expect` after `body`.
fn acc_circuit(body: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         template Main() {{\n\
             signal input in[8]; signal input expect; signal output o;\n\
             {body}\n\
             o <== acc; o === expect;\n\
         }}\n\
         component main {{public [in, expect]}} = Main();\n"
    )
}

#[test]
fn circom_for_body_controls_its_own_schedule() {
    let ins = array("in", &[1, 2, 3, 4, 5, 6, 7, 8]);
    // (what, loop, value Circom computes, value of the header schedule)
    let cases = [
        (
            "body i++",
            "var acc = 0; for (var i = 0; i < 8; i++) { acc += in[i]; i++; }",
            16,
            36,
        ),
        (
            "body n--",
            "var n = 8; var acc = 0; for (var i = 0; i < n; i++) { acc += in[i]; n--; }",
            10,
            36,
        ),
        (
            "body n = 4",
            "var n = 2; var acc = 0; for (var i = 0; i < n; i++) { acc += in[i]; if (i == 1) { n = 4; } }",
            10,
            3,
        ),
        (
            "body i = 6",
            "var acc = 0; for (var i = 0; i < 8; i++) { acc += in[i]; if (i == 2) { i = 6; } }",
            14,
            36,
        ),
    ];
    for (what, body, expected, stale) in cases {
        check_circom(
            what,
            &acc_circuit(body),
            &format!("{ins},expect={expected}"),
            10,
            &[format!("{ins},expect={stale}")],
        );
    }
}

#[test]
fn circom_signal_dependent_for_schedule_is_rejected() {
    let err = circom_compile_error(&acc_circuit(
        "var acc = 0; for (var i = 0; i < 8; i++) { acc += in[i]; if (in[i] == 0) { i++; } }",
    ));
    assert!(
        err.contains("for loop step is not a compile-time constant"),
        "unexpected error:\n{err}"
    );
}

#[test]
fn circom_loop_bound_overwritten_after_the_loop() {
    let ins = array("in", &[1, 2, 3, 4, 5, 6, 7, 8]);
    let squares = array("e", &[1, 4, 9, 16, 25, 36, 49, 64]);
    // Pre-fix only the first three squares were constrained.
    let forged = array("e", &[1, 4, 9, 16, 25, 36, 49, 65]);
    for tail in ["n = 3;", "n = n + 1;"] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             template Main() {{\n\
                 signal input in[8]; signal input e[8]; signal output out[8];\n\
                 var n = 8; for (var i = 0; i < n; i++) {{ out[i] <== in[i] * in[i]; }} {tail}\n\
                 for (var k = 0; k < 8; k++) {{ out[k] === e[k]; }}\n\
             }}\n\
             component main {{public [in, e]}} = Main();\n"
        );
        check_circom(
            tail,
            &source,
            &format!("{ins},{squares}"),
            24,
            &[format!("{ins},{forged}")],
        );
    }
}

// ── M-A1 ────────────────────────────────────────────────────────────

/// A 20,000-step accumulator is one 20,000-deep `Add` chain in the IR.
/// The 200,000-node chains that actually exhaust an 8 MiB stack are
/// covered at the IR level (`bit_pattern` and `fused` unit tests);
/// this pins the same shape through the default CLI pipeline at a size
/// whose single linear cluster stays small.
#[test]
fn ach_circuit_long_add_chain_compiles_and_verifies() {
    const N: u64 = 20_000;
    let source = format!(
        "circuit chain(out: Public, x: Witness) {{\n\
             mut acc = x\n\
             for i in 0..{N} {{ acc = acc + x }}\n\
             assert_eq(acc, out)\n\
         }}\n"
    );
    let dir = tempfile::tempdir().unwrap();
    for no_optimize in [false, true] {
        let cfg = format!("add chain [no_optimize={no_optimize}]");
        let honest = format!("out={},x=3", 3 * (N + 1));
        let output = ach(
            dir.path(),
            "circuit",
            "chain.ach",
            &source,
            Some(&honest),
            no_optimize,
        );
        assert_accepted(&cfg, &output);
        let forged = format!("out={},x=3", 3 * N);
        let output = ach(
            dir.path(),
            "circuit",
            "chain.ach",
            &source,
            Some(&forged),
            no_optimize,
        );
        assert_rejected(&cfg, &output);
    }
}
