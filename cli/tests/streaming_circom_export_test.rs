//! `ach circom` optimized R1CS export.
//!
//! Streaming is the only pipeline for optimized R1CS: there is no opt-in
//! flag, and diagnostics flags such as `--circuit-stats` read the same
//! stream instead of switching to a different (materialized) pipeline.

use std::path::Path;
use std::process::{Command, Output};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

/// Export `multiplier.circom` into `output_dir` with one `--input-file`
/// per entry of `input_files`, plus `extra` flags.
fn export_with_inputs(output_dir: &Path, input_files: &[&Path], extra: &[&str]) -> Output {
    let source = repo_root().join("test/circom/multiplier.circom");
    let r1cs = output_dir.join("circuit.r1cs");
    let wtns = output_dir.join("witness.wtns");
    let mut command = Command::new(env!("CARGO_BIN_EXE_ach"));
    command.args(["--no-config", "circom", source.to_str().unwrap()]);
    for input_file in input_files {
        command.args(["--input-file", input_file.to_str().unwrap()]);
    }
    command.args([
        "--r1cs",
        r1cs.to_str().unwrap(),
        "--wtns",
        wtns.to_str().unwrap(),
    ]);
    command.args(extra).output().unwrap()
}

fn export(output_dir: &Path, extra: &[&str]) -> Output {
    let inputs = repo_root().join("test/proving/multiplier.inputs.toml");
    export_with_inputs(output_dir, &[&inputs], extra)
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn circuit_stats_does_not_change_the_exported_r1cs_or_witness() {
    let root = tempfile::tempdir().unwrap();
    let default = root.path().join("default");
    let with_stats = root.path().join("with-stats");
    std::fs::create_dir(&default).unwrap();
    std::fs::create_dir(&with_stats).unwrap();

    assert_success(&export(&default, &[]));
    let stats_output = export(&with_stats, &["--circuit-stats"]);
    assert_success(&stats_output);
    assert!(
        String::from_utf8_lossy(&stats_output.stderr).contains("constraints"),
        "--circuit-stats must still print its report; stderr: {}",
        String::from_utf8_lossy(&stats_output.stderr)
    );

    for artifact in ["circuit.r1cs", "witness.wtns"] {
        assert_eq!(
            std::fs::read(default.join(artifact)).unwrap(),
            std::fs::read(with_stats.join(artifact)).unwrap(),
            "{artifact} must be byte-identical with and without --circuit-stats"
        );
    }
}

#[test]
fn multiple_input_files_reuse_the_compiled_circuit() {
    let root = tempfile::tempdir().unwrap();
    let single = root.path().join("single");
    let multi = root.path().join("multi");
    std::fs::create_dir(&single).unwrap();
    std::fs::create_dir(&multi).unwrap();

    let first = repo_root().join("test/proving/multiplier.inputs.toml");
    // Same circuit, different witness: a second input set next to the first.
    let second = root.path().join("second.inputs.toml");
    std::fs::write(&second, "a = 5\nb = 9\nc = 45\n").unwrap();

    assert_success(&export_with_inputs(&single, &[&first], &[]));
    let output = export_with_inputs(&multi, &[&first, &second], &[]);
    assert_success(&output);

    // The reusable (unslotted) walk must produce the same circuit as the
    // single-shot (slotted) walk, and the first input set the same witness.
    assert_eq!(
        std::fs::read(single.join("circuit.r1cs")).unwrap(),
        std::fs::read(multi.join("circuit.r1cs")).unwrap(),
        "multi-input export must emit the same R1CS as the single-input export"
    );
    assert_eq!(
        std::fs::read(single.join("witness.wtns")).unwrap(),
        std::fs::read(multi.join("witness.wtns")).unwrap(),
        "the first input set must produce the same witness in both modes"
    );

    // The second input set gets its own witness, distinct from the first.
    let extra_witnesses: Vec<_> = std::fs::read_dir(&multi)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "wtns")
                && path.file_name().unwrap() != "witness.wtns"
        })
        .collect();
    assert_eq!(
        extra_witnesses.len(),
        1,
        "expected one extra witness for the second input set, found {extra_witnesses:?}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_ne!(
        std::fs::read(&extra_witnesses[0]).unwrap(),
        std::fs::read(multi.join("witness.wtns")).unwrap(),
        "a different input set must produce a different witness"
    );
}

#[test]
fn retired_low_memory_flag_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let output = export(root.path(), &["--low-memory"]);

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unexpected argument '--low-memory'"),
        "stderr: {stderr}"
    );
    assert!(
        !root.path().join("circuit.r1cs").exists(),
        "a rejected invocation must not export anything"
    );
}
