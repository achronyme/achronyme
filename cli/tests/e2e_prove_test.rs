//! End-to-end proof generation tests.
//!
//! These tests exercise the full pipeline: source → IR → compile → witness → proof → verify
//! for both Groth16 (ark-groth16) and Plonkish (halo2 KZG) backends.

use std::collections::HashMap;

use akron::ProveResult;
use memory::FieldElement;
use zkc::plonkish_backend::PlonkishCompiler;
use zkc::r1cs_backend::R1CSCompiler;

fn fe(n: u64) -> FieldElement {
    FieldElement::from_u64(n)
}

fn generate_groth16(
    cs: &constraints::r1cs::ConstraintSystem,
    witness: &[FieldElement],
    cache_dir: &std::path::Path,
) -> Result<ProveResult, String> {
    proving::groth16_bn254::generate_proof(
        cs,
        witness,
        cache_dir,
        &proving::groth16::ProvingKeySource::InsecureLocal,
    )
}

/// Lower self-contained source → optimize → bool_prop → R1CS compile with witness.
/// Returns the compiler (with constraint system) and the witness vector.
fn lower_and_compile_r1cs(
    source: &str,
    inputs: &[(&str, u64)],
) -> (R1CSCompiler, Vec<FieldElement>) {
    let input_map: HashMap<String, FieldElement> = inputs
        .iter()
        .map(|(k, v)| (k.to_string(), fe(*v)))
        .collect();
    lower_and_compile_r1cs_fe(source, input_map)
}

/// Same as `lower_and_compile_r1cs` but accepts FieldElement inputs directly.
fn lower_and_compile_r1cs_fe(
    source: &str,
    input_map: HashMap<String, FieldElement>,
) -> (R1CSCompiler, Vec<FieldElement>) {
    let (_, _, mut program) =
        ir_forge::test_utils::lower_self_contained(source).expect("lower_self_contained failed");
    ir::passes::optimize(&mut program);
    let proven = ir::passes::bool_prop::compute_proven_boolean(&program);

    let mut compiler = R1CSCompiler::new();
    compiler.set_proven_boolean(proven);
    let witness = compiler
        .compile_ir_with_witness(&program, &input_map)
        .expect("compile_ir_with_witness failed");

    // Sanity: verify constraints before handing off to proof gen
    compiler
        .cs
        .verify(&witness)
        .expect("R1CS constraint verification failed");

    (compiler, witness)
}

/// Lower self-contained source → optimize → bool_prop → Plonkish compile with witness.
/// Returns the compiler ready for proof generation.
fn lower_and_compile_plonkish(source: &str, inputs: &[(&str, u64)]) -> PlonkishCompiler {
    let (_, _, mut program) =
        ir_forge::test_utils::lower_self_contained(source).expect("lower_self_contained failed");
    ir::passes::optimize(&mut program);
    let proven = ir::passes::bool_prop::compute_proven_boolean(&program);

    let input_map: HashMap<String, FieldElement> = inputs
        .iter()
        .map(|(k, v)| (k.to_string(), fe(*v)))
        .collect();

    let mut compiler = PlonkishCompiler::new();
    compiler.set_proven_boolean(proven);
    compiler
        .compile_ir_with_witness(&program, &input_map)
        .expect("plonkish compile_ir_with_witness failed");

    // Sanity: verify Plonkish constraints
    compiler
        .system
        .verify()
        .expect("Plonkish constraint verification failed");

    compiler
}

// ============================================================================
// Groth16 tests
// ============================================================================

#[test]
fn e2e_groth16_simple_multiply() {
    let source = r#"
witness a
witness b
public c
assert_eq(a * b, c)
"#;
    let (compiler, witness) = lower_and_compile_r1cs(source, &[("a", 6), ("b", 7), ("c", 42)]);

    let cache_dir = tempfile::tempdir().unwrap();
    let result =
        generate_groth16(&compiler.cs, &witness, cache_dir.path()).expect("generate_proof failed");

    match result {
        ProveResult::Proof {
            proof_json,
            public_json,
            vkey_json,
        } => {
            let proof: serde_json::Value =
                serde_json::from_str(&proof_json).expect("proof_json is not valid JSON");
            assert_eq!(proof["protocol"], "groth16");
            assert_eq!(proof["curve"], "bn128");
            assert!(proof["pi_a"].is_array(), "missing pi_a");
            assert!(proof["pi_b"].is_array(), "missing pi_b");
            assert!(proof["pi_c"].is_array(), "missing pi_c");

            let public: Vec<String> =
                serde_json::from_str(&public_json).expect("public_json is not valid JSON");
            assert_eq!(public.len(), 1, "expected 1 public input");
            assert_eq!(public[0], "42", "public input should be 42");

            let vkey: serde_json::Value =
                serde_json::from_str(&vkey_json).expect("vkey_json is not valid JSON");
            assert_eq!(vkey["protocol"], "groth16");
            assert_eq!(vkey["curve"], "bn128");
            assert_eq!(vkey["nPublic"], 1);
            assert!(vkey["vk_alpha_1"].is_array(), "missing vk_alpha_1");
            assert!(vkey["IC"].is_array(), "missing IC");
        }
        ProveResult::VerifiedOnly => panic!("expected Proof, got VerifiedOnly"),
    }
}

#[test]
fn e2e_groth16_poseidon_hash() {
    let source = r#"
witness a
witness b
public h
assert_eq(poseidon(a, b), h)
"#;
    // Compute poseidon(1, 2) offline to use as public input h
    let params = constraints::poseidon::PoseidonParams::bn254_t3();
    let hash = constraints::poseidon::poseidon_hash(&params, fe(1), fe(2));

    let mut input_map = HashMap::new();
    input_map.insert("a".to_string(), fe(1));
    input_map.insert("b".to_string(), fe(2));
    input_map.insert("h".to_string(), hash);

    let (compiler, witness) = lower_and_compile_r1cs_fe(source, input_map);

    // Should have 361+ constraints from Poseidon
    assert!(
        compiler.cs.num_constraints() >= 361,
        "expected >= 361 constraints for poseidon, got {}",
        compiler.cs.num_constraints()
    );

    let cache_dir = tempfile::tempdir().unwrap();
    let result =
        generate_groth16(&compiler.cs, &witness, cache_dir.path()).expect("generate_proof failed");

    match result {
        ProveResult::Proof {
            proof_json,
            public_json,
            ..
        } => {
            let proof: serde_json::Value = serde_json::from_str(&proof_json).unwrap();
            assert_eq!(proof["protocol"], "groth16");

            let public: Vec<String> = serde_json::from_str(&public_json).unwrap();
            assert_eq!(public.len(), 1);
            assert_eq!(public[0], hash.to_decimal_string());
        }
        ProveResult::VerifiedOnly => panic!("expected Proof"),
    }
}

#[test]
fn e2e_groth16_boolean_logic() {
    // Circuit using range_check, assert, and mux — exercises bool_prop path
    let source = r#"
witness flag
witness a
witness b
public r
range_check(flag, 1)
assert_eq(mux(flag, a, b), r)
"#;
    // flag=1 → selects a=10 → r=10
    let (compiler, witness) =
        lower_and_compile_r1cs(source, &[("flag", 1), ("a", 10), ("b", 20), ("r", 10)]);

    let cache_dir = tempfile::tempdir().unwrap();
    let result =
        generate_groth16(&compiler.cs, &witness, cache_dir.path()).expect("generate_proof failed");

    match result {
        ProveResult::Proof { proof_json, .. } => {
            let proof: serde_json::Value = serde_json::from_str(&proof_json).unwrap();
            assert_eq!(proof["protocol"], "groth16");
        }
        ProveResult::VerifiedOnly => panic!("expected Proof"),
    }
}

#[test]
fn e2e_groth16_wrong_witness_fails() {
    let source = r#"
witness a
witness b
public c
assert_eq(a * b, c)
"#;
    // a=6, b=7 but c=99 (should be 42)
    let (_, _, mut program) =
        ir_forge::test_utils::lower_self_contained(source).expect("lower failed");
    ir::passes::optimize(&mut program);
    let proven = ir::passes::bool_prop::compute_proven_boolean(&program);

    let mut input_map = HashMap::new();
    input_map.insert("a".to_string(), fe(6));
    input_map.insert("b".to_string(), fe(7));
    input_map.insert("c".to_string(), fe(99));

    let mut compiler = R1CSCompiler::new();
    compiler.set_proven_boolean(proven);
    // Should fail at IR evaluation (assert_eq mismatch) or constraint verification
    let result = compiler.compile_ir_with_witness(&program, &input_map);
    assert!(result.is_err(), "expected error for wrong witness, got Ok");
}

// ============================================================================
// Plonkish / KZG tests
// ============================================================================

#[path = "e2e_prove_test/plonkish.rs"]
mod plonkish;

// ============================================================================
// Proof verification roundtrip test
// ============================================================================

#[test]
fn e2e_verify_proof_roundtrip() {
    let source = r#"
witness a
witness b
public c
assert_eq(a * b, c)
"#;
    let (compiler, witness) = lower_and_compile_r1cs(source, &[("a", 6), ("b", 7), ("c", 42)]);

    let cache_dir = tempfile::tempdir().unwrap();
    let result =
        generate_groth16(&compiler.cs, &witness, cache_dir.path()).expect("generate_proof failed");

    match result {
        ProveResult::Proof {
            proof_json,
            public_json,
            vkey_json,
        } => {
            // Verify the proof using the deserialization + verify roundtrip
            let valid = proving::groth16_bn254::verify_proof_from_json(
                &proof_json,
                &public_json,
                &vkey_json,
            )
            .expect("verify_proof_from_json failed");
            assert!(valid, "proof should verify successfully");

            // Tamper with public input and verify it fails
            let tampered_public = serde_json::to_string(&vec!["99"]).unwrap();
            let tampered_result = proving::groth16_bn254::verify_proof_from_json(
                &proof_json,
                &tampered_public,
                &vkey_json,
            );
            match tampered_result {
                Ok(false) => {} // expected
                Ok(true) => panic!("tampered proof should not verify"),
                Err(_) => {} // also acceptable (verification error)
            }
        }
        ProveResult::VerifiedOnly => panic!("expected Proof"),
    }
}

// ============================================================================
// Optimized-R1CS proving roundtrip
// ============================================================================

/// The prove path finalizes the R1CS (linear-constraint elimination) before
/// generating the proof, so the proof is produced over the *optimized* system,
/// not the raw emitted one. This circuit exercises both risk surfaces:
///   - `s` is a **public input in a linear constraint** (`a + b = s`), where
///     elimination could substitute it away — `optimize_r1cs` must pin it so
///     the public value survives;
///   - the multi-term multiply `(a + b) * b` materializes a linear constraint
///     that `optimize_r1cs` *does* eliminate, re-deriving its witness wire.
///
/// Proving over the result must verify AND preserve the public values — a
/// proof that verifies but with a corrupted public value would still report
/// `valid`, so the public outputs are asserted explicitly.
#[test]
fn e2e_groth16_optimized_r1cs_roundtrip_verifies() {
    let source = r#"
witness a
witness b
public s
public out
assert_eq(a + b, s)
assert_eq((a + b) * b, out)
"#;
    // a=3, b=4 → s=7, out=(3+4)*4=28
    let input_map: HashMap<String, FieldElement> = [("a", 3u64), ("b", 4), ("s", 7), ("out", 28)]
        .iter()
        .map(|(k, v)| (k.to_string(), fe(*v)))
        .collect();

    let (_, _, mut program) =
        ir_forge::test_utils::lower_self_contained(source).expect("lower_self_contained failed");
    ir::passes::optimize(&mut program);
    let proven = ir::passes::bool_prop::compute_proven_boolean(&program);

    let mut compiler = R1CSCompiler::new();
    compiler.set_proven_boolean(proven);
    let mut witness = compiler
        .compile_ir_with_witness(&program, &input_map)
        .expect("compile_ir_with_witness failed");
    let before = compiler.cs.num_constraints();

    // Finalize exactly as the prove path does: optimize, then re-derive the
    // substituted-away witness wires before verifying the optimized system.
    let _ = compiler.optimize_r1cs();
    if let Some(subs) = &compiler.substitution_map {
        for (var_idx, lc) in subs {
            witness[*var_idx] = lc.evaluate(&witness).expect("witness fixup");
        }
    }
    let after = compiler.cs.num_constraints();
    assert!(
        after < before,
        "optimize_r1cs should eliminate linear constraints: {before} -> {after}"
    );
    compiler
        .cs
        .verify(&witness)
        .expect("optimized witness must verify");

    let cache_dir = tempfile::tempdir().unwrap();
    let result = generate_groth16(&compiler.cs, &witness, cache_dir.path())
        .expect("generate_proof over optimized system failed");
    match result {
        ProveResult::Proof {
            proof_json,
            public_json,
            vkey_json,
        } => {
            let valid = proving::groth16_bn254::verify_proof_from_json(
                &proof_json,
                &public_json,
                &vkey_json,
            )
            .expect("verify_proof_from_json failed");
            assert!(valid, "proof over the optimized system must verify");

            // The public inputs must survive optimization with correct values:
            // `s` (in a linear constraint) must not be eliminated.
            let public: Vec<String> =
                serde_json::from_str(&public_json).expect("public_json is not valid JSON");
            assert_eq!(
                public.len(),
                2,
                "both public inputs must be present: {public:?}"
            );
            assert!(
                public.contains(&"7".to_string()),
                "public `s` must survive as 7: {public:?}"
            );
            assert!(
                public.contains(&"28".to_string()),
                "public `out` must survive as 28: {public:?}"
            );
        }
        ProveResult::VerifiedOnly => panic!("expected Proof"),
    }
}

// ============================================================================
// Cache reuse test
// ============================================================================

#[test]
fn e2e_groth16_cache_reuse() {
    let source = r#"
witness a
witness b
public c
assert_eq(a * b, c)
"#;
    let cache_dir = tempfile::tempdir().unwrap();

    // First run: a=3, b=5, c=15
    let (compiler1, witness1) = lower_and_compile_r1cs(source, &[("a", 3), ("b", 5), ("c", 15)]);
    let result1 = generate_groth16(&compiler1.cs, &witness1, cache_dir.path())
        .expect("first generate_proof failed");
    assert!(matches!(result1, ProveResult::Proof { .. }));

    // Cache directory should now contain key files
    let entries: Vec<_> = std::fs::read_dir(cache_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        !entries.is_empty(),
        "cache dir should contain cached keys after first run"
    );
    let cache_subdir = entries[0].path();
    assert!(
        cache_subdir.join("proving_key.bin").exists(),
        "proving_key.bin should be cached"
    );
    assert!(
        cache_subdir.join("verifying_key.bin").exists(),
        "verifying_key.bin should be cached"
    );

    // Second run: same circuit structure, different witness (a=2, b=9, c=18)
    let (compiler2, witness2) = lower_and_compile_r1cs(source, &[("a", 2), ("b", 9), ("c", 18)]);
    let result2 = generate_groth16(&compiler2.cs, &witness2, cache_dir.path())
        .expect("second generate_proof failed (should use cache)");

    match result2 {
        ProveResult::Proof { public_json, .. } => {
            let public: Vec<String> = serde_json::from_str(&public_json).unwrap();
            assert_eq!(public[0], "18", "second proof should have c=18");
        }
        ProveResult::VerifiedOnly => panic!("expected Proof"),
    }

    // Cache dir should still have exactly one subdirectory (same circuit → same key)
    let entries_after: Vec<_> = std::fs::read_dir(cache_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(
        entries_after.len(),
        1,
        "same circuit should reuse same cache entry"
    );
}
