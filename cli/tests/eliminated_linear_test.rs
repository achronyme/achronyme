//! End-to-end regressions for soundness audit finding H3: `prove {}`
//! blocks and `ach circom` accepted witnesses that violate a linear
//! constraint removed by O1 linear elimination.
//!
//! The reduced R1CS never mentions an eliminated wire, so `cs.verify` on it
//! cannot notice a wrong value there. `prove {}` used to overwrite such
//! wires from the substitution map, and `ach circom` dropped the map
//! outright. Both now check every eliminated equation against the prover's
//! own values. These tests drive the real binary.

use std::path::Path;
use std::process::{Command, Output};

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

// ---------------------------------------------------------------------------
// `prove {}` blocks
// ---------------------------------------------------------------------------

fn run_prove(source: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("main.ach");
    std::fs::write(&src, source).unwrap();
    Command::new(env!("CARGO_BIN_EXE_ach"))
        // Keep the development proving-key cache inside the test directory.
        .env("HOME", dir.path())
        .args(["--no-config", "--insecure-dev-setup", "run"])
        .arg(&src)
        .args(["--engine", "interpreter"])
        .output()
        .unwrap()
}

fn assert_proves(what: &str, source: &str, marker: &str) {
    let output = run_prove(source);
    let text = text(&output);
    assert!(
        output.status.success() && text.contains(marker),
        "{what}: a satisfied prove block must prove.\n{text}"
    );
}

fn assert_prove_fails(what: &str, source: &str, marker: &str) {
    let output = run_prove(source);
    let text = text(&output);
    assert!(
        !output.status.success(),
        "{what}: a violated prove block must fail.\n{text}"
    );
    assert!(
        !text.contains(marker),
        "{what}: execution continued past the failed prove block.\n{text}"
    );
    assert!(
        text.contains("prove block failed") && text.contains("eliminated linear constraint"),
        "{what}: expected an eliminated-linear-constraint verification error.\n{text}"
    );
}

fn sum_program(out: u64) -> String {
    format!(
        "let out = 0p{out}\nlet a = 0p2\nlet b = 0p3\n\
         prove p(out: Public) {{ assert_eq(a + b, out) }}\n\
         print(\"PROVED SUM\")\n"
    )
}

/// The audit reproducer: `2 + 3 == 7` used to prove with 0 constraints.
#[test]
fn prove_block_rejects_violated_linear_assert_eq() {
    assert_prove_fails("2 + 3 == 7", &sum_program(7), "PROVED SUM");
    assert_proves("2 + 3 == 5", &sum_program(5), "PROVED SUM");
}

#[test]
fn prove_block_rejects_violated_chained_linear_elimination() {
    let program = |out: u64| {
        format!(
            "let out = 0p{out}\nlet a = 0p2\nlet b = 0p3\n\
             prove p(out: Public) {{ let t = a + b; assert_eq(t + 1, out) }}\n\
             print(\"PROVED CHAIN\")\n"
        )
    };
    assert_prove_fails("(2 + 3) + 1 == 7", &program(7), "PROVED CHAIN");
    assert_proves("(2 + 3) + 1 == 6", &program(6), "PROVED CHAIN");
}

/// The violated equation involves only private wires; the public input is
/// fine. Nothing in the reduced system (or the public inputs) betrays it.
#[test]
fn prove_block_rejects_purely_private_linear_violation() {
    let program = |b: u64| {
        format!(
            "let out = 0p1\nlet a = 0p2\nlet b = 0p{b}\n\
             prove p(out: Public) {{ assert_eq(a, b); assert_eq(out, 1) }}\n\
             print(\"PROVED PRIVATE\")\n"
        )
    };
    assert_prove_fails("private 2 == 3", &program(3), "PROVED PRIVATE");
    assert_proves("private 2 == 2", &program(2), "PROVED PRIVATE");
}

// ---------------------------------------------------------------------------
// `ach circom`
// ---------------------------------------------------------------------------

/// `c === a + b` is linear and eliminated by O1; `o <== d * d` survives.
fn sum_circuit(public: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         template T() {{\n\
             signal input a; signal input b; signal input c; signal input d;\n\
             signal output o;\n\
             c === a + b;\n\
             o <== d * d;\n\
         }}\n\
         component main {{public [{public}]}} = T();\n"
    )
}

/// Each linear row is solved in turn; a wrong `w` only shows up once the
/// earlier eliminations are chained.
const CHAIN: &str = "pragma circom 2.0.0;\n\
    template T() {\n\
        signal input x; signal input z; signal input y; signal input w; signal input d;\n\
        signal output o;\n\
        z === x;\n\
        y === z + 1;\n\
        w === y + 1;\n\
        o <== d * d;\n\
    }\n\
    component main {public [w]} = T();\n";

/// `c === k * (a + b)` is quadratic until round 1 pins `k = 1`; it turns
/// linear and is eliminated in round 2.
const CASCADE: &str = "pragma circom 2.0.0;\n\
    template T() {\n\
        signal input a; signal input b; signal input c; signal input k; signal input d;\n\
        signal output o;\n\
        k === 1;\n\
        c === k * (a + b);\n\
        o <== d * d;\n\
    }\n\
    component main {public [c]} = T();\n";

/// A `<--` hint that contradicts its own `===` constraint.
const CONFLICTING_HINT: &str = "pragma circom 2.0.0;\n\
    template T() {\n\
        signal input a; signal input d;\n\
        signal t;\n\
        signal output o;\n\
        t <-- a + 1;\n\
        t === a;\n\
        o <== d * d;\n\
    }\n\
    component main {public [d]} = T();\n";

fn circom_command(dir: &Path, source: &str) -> Command {
    let src = dir.join("circuit.circom");
    std::fs::write(&src, source).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_ach"));
    command.args(["--no-config", "circom", src.to_str().unwrap()]);
    command.args(["--r1cs", dir.join("circuit.r1cs").to_str().unwrap()]);
    command.args(["--wtns", dir.join("witness.wtns").to_str().unwrap()]);
    command
}

fn run_circom(dir: &Path, source: &str, inputs: &str, no_optimize: bool) -> Output {
    let mut command = circom_command(dir, source);
    command.args(["--inputs", inputs]);
    if no_optimize {
        command.args(["--no-optimize", "true"]);
    }
    command.output().unwrap()
}

fn assert_circom_accepts(what: &str, source: &str, inputs: &str) {
    for no_optimize in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let output = run_circom(dir.path(), source, inputs, no_optimize);
        let text = text(&output);
        assert!(
            output.status.success() && text.contains("verified OK"),
            "{what} (no_optimize={no_optimize}): honest witness must be accepted.\n{text}"
        );
    }
}

fn assert_circom_rejects(what: &str, source: &str, inputs: &str) {
    for no_optimize in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let output = run_circom(dir.path(), source, inputs, no_optimize);
        let text = text(&output);
        assert!(
            !output.status.success() && !text.contains("verified OK"),
            "{what} (no_optimize={no_optimize}): violating witness must be rejected.\n{text}"
        );
        assert!(
            text.contains("witness verification failed"),
            "{what} (no_optimize={no_optimize}): expected a verification failure.\n{text}"
        );
        assert!(
            !dir.path().join("witness.wtns").exists(),
            "{what} (no_optimize={no_optimize}): no witness may be written for a rejected input"
        );
        if !no_optimize {
            assert!(
                text.contains("eliminated linear constraint"),
                "{what}: the optimized path must name the eliminated constraint.\n{text}"
            );
        }
    }
}

/// The audit reproducer, with the violated signal public.
#[test]
fn circom_rejects_violated_eliminated_constraint_on_public_signal() {
    let source = sum_circuit("c");
    assert_circom_rejects("c=7 != 2+3", &source, "a=2,b=3,c=7,d=1");
    assert_circom_accepts("c=5 == 2+3", &source, "a=2,b=3,c=5,d=1");
}

#[test]
fn circom_rejects_violated_eliminated_constraint_on_private_signals() {
    let source = sum_circuit("d");
    assert_circom_rejects("private c=7 != 2+3", &source, "a=2,b=3,c=7,d=1");
    assert_circom_accepts("private c=5 == 2+3", &source, "a=2,b=3,c=5,d=1");
}

#[test]
fn circom_rejects_violation_through_chained_eliminations() {
    assert_circom_rejects("w=7 != x+2", CHAIN, "x=4,z=4,y=5,w=7,d=1");
    assert_circom_rejects("y=6 != z+1", CHAIN, "x=4,z=4,y=6,w=7,d=1");
    assert_circom_accepts("w=6 == x+2", CHAIN, "x=4,z=4,y=5,w=6,d=1");
}

#[test]
fn circom_rejects_violation_exposed_by_a_later_elimination_round() {
    assert_circom_rejects("c=7 != 1*(2+3)", CASCADE, "a=2,b=3,c=7,k=1,d=1");
    assert_circom_rejects("k=2 != 1", CASCADE, "a=2,b=3,c=10,k=2,d=1");
    assert_circom_accepts("c=5 == 1*(2+3)", CASCADE, "a=2,b=3,c=5,k=1,d=1");
}

#[test]
fn circom_rejects_hint_that_contradicts_its_constraint() {
    assert_circom_rejects("t <-- a+1; t === a", CONFLICTING_HINT, "a=2,d=1");
}

/// The optimized and unoptimized pipelines must still agree on an honest
/// witness: same public/output values, and a stable optimized artifact.
#[test]
fn circom_honest_witness_is_unchanged_by_the_check() {
    let source = sum_circuit("c");
    let run = |no_optimize: bool| {
        let dir = tempfile::tempdir().unwrap();
        let output = run_circom(dir.path(), &source, "a=2,b=3,c=5,d=1", no_optimize);
        assert!(output.status.success(), "{}", text(&output));
        (
            std::fs::read(dir.path().join("circuit.r1cs")).unwrap(),
            std::fs::read(dir.path().join("witness.wtns")).unwrap(),
        )
    };
    let (r1cs_a, wtns_a) = run(false);
    let (r1cs_b, wtns_b) = run(false);
    assert_eq!(r1cs_a, r1cs_b, "optimized .r1cs must be deterministic");
    assert_eq!(wtns_a, wtns_b, "optimized .wtns must be deterministic");
    // Optimized wires: ONE, o = 1, c = 5, d = 1 (one surviving constraint
    // `d * d = o`); the 4 little-endian 32-byte values end the `.wtns` file.
    let mut values: Vec<u8> = wtns_a[wtns_a.len() - 4 * 32..]
        .chunks(32)
        .map(|v| {
            assert!(v[1..].iter().all(|&b| b == 0));
            v[0]
        })
        .collect();
    values.sort_unstable();
    assert_eq!(values, [1, 1, 1, 5]);
    let (_, wtns_full) = run(true);
    assert!(wtns_full.len() > wtns_a.len());
}

/// More than one `--input-file` switches to the compile-once reusable
/// prover: later inputs go through `WitnessGenerator`, which shares the
/// eliminated-equation log with the compiler.
#[test]
fn circom_batch_mode_rejects_violating_input_file() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.toml");
    let bad = dir.path().join("bad.toml");
    let good2 = dir.path().join("good2.toml");
    std::fs::write(&good, "a = \"2\"\nb = \"3\"\nc = \"5\"\nd = \"1\"\n").unwrap();
    std::fs::write(&bad, "a = \"2\"\nb = \"3\"\nc = \"7\"\nd = \"1\"\n").unwrap();
    std::fs::write(&good2, "a = \"4\"\nb = \"5\"\nc = \"9\"\nd = \"3\"\n").unwrap();
    let source = sum_circuit("c");

    // good + good2: both accepted, the second by re-verifying the shared log.
    let mut command = circom_command(dir.path(), &source);
    command.args(["--input-file", good.to_str().unwrap()]);
    command.args(["--input-file", good2.to_str().unwrap()]);
    let output = command.output().unwrap();
    let out = text(&output);
    assert!(
        output.status.success() && out.contains("Reused circuit for `good2`"),
        "honest batch must be accepted.\n{out}"
    );

    // good + bad: the second input violates the eliminated `c === a + b`.
    let dir2 = tempfile::tempdir().unwrap();
    let mut command = circom_command(dir2.path(), &source);
    command.args(["--input-file", good.to_str().unwrap()]);
    command.args(["--input-file", bad.to_str().unwrap()]);
    let output = command.output().unwrap();
    let out = text(&output);
    assert!(
        !output.status.success(),
        "batch with a violating input must fail.\n{out}"
    );
    assert!(
        out.contains("witness verification failed for `bad`")
            && out.contains("eliminated linear constraint"),
        "expected `bad` to be rejected on the eliminated constraint.\n{out}"
    );
    assert!(
        !out.contains("Reused circuit for `bad`"),
        "`bad` must not be reported as verified.\n{out}"
    );
    assert!(!dir2.path().join("witness.bad.wtns").exists());

    // bad first: rejected by the main pipeline before any reuse.
    let dir3 = tempfile::tempdir().unwrap();
    let mut command = circom_command(dir3.path(), &source);
    command.args(["--input-file", bad.to_str().unwrap()]);
    command.args(["--input-file", good.to_str().unwrap()]);
    let output = command.output().unwrap();
    let out = text(&output);
    assert!(
        !output.status.success() && out.contains("eliminated linear constraint"),
        "a violating first input must fail.\n{out}"
    );
}

// ---------------------------------------------------------------------------
// `ach circuit`
// ---------------------------------------------------------------------------

fn run_circuit(dir: &Path, source: &str, inputs: &str, no_optimize: bool) -> Output {
    let src = dir.join("circuit.ach");
    std::fs::write(&src, source).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_ach"));
    command.args(["--no-config", "circuit", src.to_str().unwrap()]);
    command.args(["--inputs", inputs]);
    command.args(["--r1cs", dir.join("circuit.r1cs").to_str().unwrap()]);
    command.args(["--wtns", dir.join("witness.wtns").to_str().unwrap()]);
    if no_optimize {
        // The only R1CS flow that keeps the materialized program
        // (`Some(program)` in `run_r1cs_pipeline`).
        command.args(["--no-optimize", "true"]);
    }
    command.output().unwrap()
}

/// Both `ach circuit` witness branches (streaming, and the materialized
/// program kept by `--no-optimize`) reject a violated linear constraint
/// instead of rewriting the offending wire.
#[test]
fn circuit_rejects_violated_linear_constraints_on_both_branches() {
    let sum = "circuit c(out: Public, a: Witness, b: Witness) {\n    assert_eq(a + b, out)\n}\n";
    // `int_div` by zero: the lenient evaluator does not flag it, so only the
    // constraint checks stand between this witness and acceptance.
    let div =
        "circuit c(out: Public, a: Witness, b: Witness) {\n    assert_eq(int_div(a, b, 8), out)\n}\n";
    for no_optimize in [false, true] {
        for (what, source, inputs) in [
            ("2 + 3 == 7", sum, "out=7,a=2,b=3"),
            ("int_div(10, 0, 8) == 0", div, "out=0,a=10,b=0"),
            ("int_div(10, 3, 8) == 4", div, "out=4,a=10,b=3"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let wtns_path = dir.path().join("witness.wtns");
            let output = run_circuit(dir.path(), source, inputs, no_optimize);
            let text = text(&output);
            assert!(
                !output.status.success() && !text.contains("verified OK"),
                "{what} (no_optimize={no_optimize}) must be rejected.\n{text}"
            );
            assert!(
                !wtns_path.exists(),
                "{what} (no_optimize={no_optimize}): no witness may be written for a rejected input"
            );
        }
        for (what, source, inputs) in [
            ("2 + 3 == 5", sum, "out=5,a=2,b=3"),
            ("int_div(10, 3, 8) == 3", div, "out=3,a=10,b=3"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let output = run_circuit(dir.path(), source, inputs, no_optimize);
            let text = text(&output);
            assert!(
                output.status.success() && text.contains("verified OK"),
                "{what} (no_optimize={no_optimize}) must be accepted.\n{text}"
            );
            // Guards the rejection assertion above against a wrong path.
            assert!(
                dir.path().join("witness.wtns").exists(),
                "{what} (no_optimize={no_optimize}): an accepted input must write its witness"
            );
        }
    }
}
