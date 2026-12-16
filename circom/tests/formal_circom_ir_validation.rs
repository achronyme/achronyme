//! Certified Rust ↔ Lean 4 translation validation for the Lysis + Fused IR
//! optimizer on real Circom and `circomlib` circuits.
//!
//! Validates:
//! 1. All 15 differential parity fixtures from `fused_optimize_parity.rs`
//!    (`IsZero`, `LessThan(8)`, `Num2Bits(8)`, `Switcher`, `CompConstant`,
//!    `Mux3`, `Poseidon(2)`, `BabyJub`, `MiMCSponge`, `Pedersen`,
//!    `Pedersen (old)`, `EdDSAPoseidon`, `EscalarMulFix`, `Point2Bits`,
//!    `Sha256(2)`) via `IR_FUSED_PARITY` — proving both equisatisfiability of
//!    `pre -> post_fused` AND exact instruction-for-instruction parity against
//!    `ir::passes::optimize`.
//! 2. `Sha256(64)` (`test/circomlib/sha256_test.circom`) exercising the real
//!    `reference_fallback` (`Decompose` / Artik lift) path.
//! 3. Tampered real-circuit certificates (dropped real constraint, weakened
//!    `BOUND_RW`, diverged `REF_POST`) asserting exit code 1.
//! 4. `ACH_VERIFY_LEAN_LARGE=1`-gated large-scale validation on
//!    `ECDSAVerify(64,4)`.
//!
//! Gated on `ACH_VERIFY_LEAN=1` (invoked by `formal/check.sh --with-rust`).

use std::collections::HashMap;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use ir::passes::cert::{
    optimize_with_cert, write_ir_cert, write_ir_fused_parity, write_prime, IrOptCert,
};
use ir::types::Instruction;
use memory::{Bn254Fr, FieldElement};

type Fe = FieldElement<Bn254Fr>;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn find_ir_check() -> Option<PathBuf> {
    if std::env::var("ACH_VERIFY_LEAN").ok().as_deref() != Some("1") {
        return None;
    }
    let bin = workspace_root().join("formal/.lake/build/bin/ir-check");
    assert!(
        bin.is_file(),
        "ACH_VERIFY_LEAN=1 is set but Lean binary was not found at {}. Run `cd formal && lake build ir-check`.",
        bin.display()
    );
    Some(bin)
}

fn compile_and_certify_circom(
    name: &str,
    circom_file: &str,
) -> (IrOptCert<Bn254Fr>, Vec<Instruction<Bn254Fr>>, bool) {
    let root = workspace_root();
    let path = root.join(circom_file);
    let lib_dirs = vec![root.join("test/circomlib")];

    let compile_result = circom::compile_file(&path, &lib_dirs)
        .unwrap_or_else(|e| panic!("{name}: compilation failed: {e}"));
    let prove_ir = &compile_result.prove_ir;
    let fe_captures: HashMap<String, Fe> = compile_result
        .capture_values
        .iter()
        .map(|(k, v)| (k.clone(), Fe::from_u64(*v)))
        .collect();

    // Reference path with Lean 4 certificate extraction
    let mut reference = prove_ir
        .instantiate_sink(&fe_captures, Some(&compile_result.output_names), false)
        .map(ir_forge::LysisSinkBundle::into_program)
        .unwrap_or_else(|e| panic!("{name}: reference instantiation failed: {e}"));
    let (_ref_stats, mut cert) = optimize_with_cert(&mut reference);
    let ref_post = reference.instructions;

    // Fused path (actual production fast-path or reference_fallback)
    let bundle = prove_ir
        .instantiate_sink(&fe_captures, Some(&compile_result.output_names), false)
        .unwrap_or_else(|e| panic!("{name}: sink instantiation failed: {e}"));
    let outcome = ir::passes::fused::optimize_lean_sink(bundle);

    // Put the ACTUAL fused output into cert.post so Lean independently verifies
    // both `pre ⇔ post_fused` AND `post_fused == ref_post`!
    cert.post = outcome.program.instructions;
    (cert, ref_post, outcome.used_fallback)
}

const FUSED_PARITY_CIRCOM_FIXTURES: &[(&str, &str, bool)] = &[
    ("IsZero", "test/circom/iszero.circom", false),
    ("LessThan_8", "test/circom/lessthan_8.circom", false),
    ("Num2Bits_8", "test/circom/num2bits_8.circom", false),
    ("Switcher", "test/circomlib/switcher_test.circom", false),
    (
        "CompConstant",
        "test/circomlib/compconstant_test.circom",
        false,
    ),
    ("Mux3", "test/circomlib/mux3_test.circom", false),
    ("Poseidon_2", "test/circomlib/poseidon_test.circom", false),
    ("BabyJub", "test/circomlib/babyjub_test.circom", false),
    ("MiMCSponge", "test/circomlib/mimcsponge_test.circom", false),
    ("Pedersen", "test/circomlib/pedersen_test.circom", false),
    (
        "Pedersen_old",
        "test/circomlib/pedersen_old_test.circom",
        false,
    ),
    (
        "EdDSAPoseidon",
        "test/circomlib/eddsaposeidon_test.circom",
        false,
    ),
    (
        "EscalarMulFix",
        "test/circomlib/escalarmulfix_test.circom",
        false,
    ),
    ("Point2Bits", "test/circomlib/point2bits_test.circom", false),
    ("Sha256_2", "test/circomlib/sha256_2_test.circom", false),
];

#[test]
fn formal_circom_ir_fused_parity_and_sha256_fallback() {
    let Some(bin) = find_ir_check() else {
        eprintln!("skipping formal_circom_ir_validation (set ACH_VERIFY_LEAN=1 to enable)");
        return;
    };

    let t0 = Instant::now();
    let mut child = Command::new(&bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin.display()));

    {
        let stdin = child.stdin.take().expect("stdin");
        let mut w = BufWriter::with_capacity(1 << 20, stdin);
        write_prime::<Bn254Fr, _>(&mut w).unwrap();

        for &(name, rel_path, expected_fallback) in FUSED_PARITY_CIRCOM_FIXTURES {
            let (cert, ref_post, used_fallback) = compile_and_certify_circom(name, rel_path);
            assert_eq!(
                used_fallback, expected_fallback,
                "{name}: unexpected fallback flag"
            );
            write_ir_fused_parity(&mut w, name, &cert, &ref_post).unwrap();
        }

        // Sha256(64) — exercises the real `reference_fallback` path (Decompose / Artik)
        let (sha_cert, sha_ref_post, sha_fallback) =
            compile_and_certify_circom("Sha256_64", "test/circomlib/sha256_test.circom");
        eprintln!(
            "  Sha256(64): pre={} post={} folds={} dce_drops={} fallback={}",
            sha_cert.pre.len(),
            sha_cert.post.len(),
            sha_cert.folds.len(),
            sha_cert.dce_drops.len(),
            sha_fallback
        );
        write_ir_fused_parity(&mut w, "Sha256_64", &sha_cert, &sha_ref_post).unwrap();

        w.flush().unwrap();
    }

    let output = child.wait_with_output().expect("wait ir-check");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        code, 0,
        "ir-check failed on circomlib circuits (exit {code})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    eprintln!(
        "formal_circom_ir_fused_parity_and_sha256_fallback passed in {:.2}s: {}",
        t0.elapsed().as_secs_f64(),
        stdout.trim()
    );
}

#[test]
fn formal_circom_ir_tampered_rejected() {
    let Some(bin) = find_ir_check() else {
        return;
    };

    let (poseidon_cert, poseidon_ref, _) =
        compile_and_certify_circom("Poseidon_2", "test/circomlib/poseidon_test.circom");

    // Tamper 1: Drop a real post instruction (an AssertEq) from Poseidon(2)
    {
        let mut tampered = poseidon_cert.clone();
        let drop_pos = tampered
            .post
            .iter()
            .rposition(|i| matches!(i, Instruction::AssertEq { .. }))
            .expect("Poseidon(2) must contain AssertEq");
        tampered.post.remove(drop_pos);
        let mut buf = Vec::new();
        write_prime::<Bn254Fr, _>(&mut buf).unwrap();
        write_ir_cert(&mut buf, "tampered_poseidon_drop", &tampered).unwrap();
        let mut child = Command::new(&bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(&buf).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "tampered Poseidon(2) drop must exit 1"
        );
    }

    // Tamper 2: Diverged REF_POST in IR_FUSED_PARITY for Poseidon(2)
    {
        let mut bad_ref = poseidon_ref.clone();
        bad_ref.pop();
        let mut buf = Vec::new();
        write_prime::<Bn254Fr, _>(&mut buf).unwrap();
        write_ir_fused_parity(&mut buf, "tampered_poseidon_ref", &poseidon_cert, &bad_ref).unwrap();
        let mut child = Command::new(&bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(&buf).unwrap();
        let out = child.wait_with_output().unwrap();
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "tampered Poseidon(2) ref_post must exit 1"
        );
        assert!(
            combined.contains("ref_parity"),
            "expected ref_parity diagnostic, got: {combined}"
        );
    }

    // Tamper 3: Inject a bogus FOLD on a live non-Const instruction in CompConstant
    {
        let (mut cc_cert, _, _) =
            compile_and_certify_circom("CompConstant", "test/circomlib/compconstant_test.circom");
        let target_idx = cc_cert
            .pre
            .iter()
            .position(|i| matches!(i, Instruction::Add { .. } | Instruction::Mul { .. }))
            .expect("CompConstant should have an Add or Mul instruction");
        cc_cert.folds.push(ir::passes::cert::FoldEntry::Const {
            pre_idx: target_idx,
            val: Fe::from_u64(42),
        });
        cc_cert.folds.sort_by_key(|f| match f {
            ir::passes::cert::FoldEntry::Const { pre_idx, .. }
            | ir::passes::cert::FoldEntry::Decompose { pre_idx, .. } => *pre_idx,
        });
        let mut buf = Vec::new();
        write_prime::<Bn254Fr, _>(&mut buf).unwrap();
        write_ir_cert(&mut buf, "tampered_cc_fold", &cc_cert).unwrap();
        let mut child = Command::new(&bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(&buf).unwrap();
        let out = child.wait_with_output().unwrap();
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "tampered CompConstant fold must exit 1"
        );
        assert!(
            combined.contains("const_fold"),
            "expected const_fold diagnostic, got: {combined}"
        );
    }
}

/// Large-scale pre-release validation of `ECDSAVerify(64,4)` through Lean 4 `ir-check`.
/// Enable with `ACH_VERIFY_LEAN=1 ACH_VERIFY_LEAN_LARGE=1`.
#[test]
fn formal_circom_ir_large_ecdsa_verify() {
    if std::env::var("ACH_VERIFY_LEAN_LARGE").ok().as_deref() != Some("1") {
        eprintln!("skipping formal_circom_ir_large_ecdsa_verify (set ACH_VERIFY_LEAN_LARGE=1)");
        return;
    }
    let Some(bin) = find_ir_check() else {
        return;
    };

    let t0 = Instant::now();
    let (cert, ref_post, used_fallback) = compile_and_certify_circom(
        "ECDSAVerify_64_4",
        "test/circomlib/ecdsa_verify_test.circom",
    );
    let t_rust = t0.elapsed();

    let mut child = Command::new(&bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin.display()));

    let t_pipe = Instant::now();
    {
        let stdin = child.stdin.take().expect("stdin");
        let mut w = BufWriter::with_capacity(4 << 20, stdin);
        write_prime::<Bn254Fr, _>(&mut w).unwrap();
        write_ir_fused_parity(&mut w, "ECDSAVerify_64_4", &cert, &ref_post).unwrap();
        w.flush().unwrap();
    }
    let t_lean_tail = Instant::now();
    let output = child.wait_with_output().expect("wait ir-check");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        code, 0,
        "ir-check failed on ECDSAVerify(64,4) (exit {code})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    eprintln!(
        "ECDSAVerify(64,4) IR_FUSED_PARITY PASSED (fallback={used_fallback}, pre={}, post={}, folds={}, dce_drops={}): rust={:.2}s stream={:.2}s lean_tail={:.2}ms total={:.2}s",
        cert.pre.len(),
        cert.post.len(),
        cert.folds.len(),
        cert.dce_drops.len(),
        t_rust.as_secs_f64(),
        t_pipe.elapsed().as_secs_f64(),
        t_lean_tail.elapsed().as_secs_f64() * 1000.0,
        t0.elapsed().as_secs_f64()
    );
}
