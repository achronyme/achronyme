//! BLS12-381-specific Groth16 proof generation and JSON serialization.
//!
//! Delegates proof generation to the generic `groth16` module, then applies
//! BLS12-381-specific JSON serialization. No Solidity support (EVM precompiles
//! are BN254-only).

use std::path::Path;

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::pairing::Pairing;

use akron::ProveResult;
use constraints::r1cs::ConstraintSystem;
use memory::{FieldBackend, FieldElement};

use crate::groth16;

// ============================================================================
// Public API (BLS12-381-specialized wrappers)
// ============================================================================

fn ensure_bls12_381<B: FieldBackend>() -> Result<(), String> {
    if B::PRIME_ID != memory::field::PrimeId::Bls12_381 {
        return Err(format!(
            "BLS12-381 Groth16 prover requires a bls12-381 ConstraintSystem, got `{}`",
            B::PRIME_ID.name()
        ));
    }
    Ok(())
}

/// Run trusted setup (or load cached keys) for BLS12-381 Groth16.
pub fn setup_keys<B: FieldBackend>(
    cs: &ConstraintSystem<B>,
    cache_dir: &Path,
    key_source: &groth16::ProvingKeySource,
) -> Result<
    (
        ark_groth16::ProvingKey<Bls12_381>,
        ark_groth16::VerifyingKey<Bls12_381>,
    ),
    String,
> {
    ensure_bls12_381::<B>()?;
    groth16::setup_keys::<_, Bls12_381>(cs, cache_dir, "bls12-381", key_source)
}

/// Run trusted setup and return only the verifying key (BLS12-381).
pub fn setup_vk_only<B: FieldBackend>(
    cs: &ConstraintSystem<B>,
    cache_dir: &Path,
    key_source: &groth16::ProvingKeySource,
) -> Result<ark_groth16::VerifyingKey<Bls12_381>, String> {
    ensure_bls12_381::<B>()?;
    groth16::setup_vk_only::<_, Bls12_381>(cs, cache_dir, "bls12-381", key_source)
}

/// Generate a BLS12-381 Groth16 proof with JSON output.
pub fn generate_proof<B: FieldBackend>(
    cs: &ConstraintSystem<B>,
    witness: &[FieldElement<B>],
    cache_dir: &Path,
    key_source: &groth16::ProvingKeySource,
) -> Result<ProveResult, String> {
    ensure_bls12_381::<B>()?;
    let (proof, vk, public_inputs) = groth16::generate_proof_raw::<_, Bls12_381>(
        cs,
        witness,
        cache_dir,
        "bls12-381",
        key_source,
    )?;

    let proof_json = serialize_proof_json(&proof);
    let public_json = serialize_public_json(&public_inputs);
    let vkey_json = serialize_vkey_json(&vk, cs.num_pub_inputs());

    Ok(ProveResult::Proof {
        proof_json,
        public_json,
        vkey_json,
    })
}

// ============================================================================
// JSON serialization (BLS12-381)
// ============================================================================

fn g1_to_json(p: &<Bls12_381 as Pairing>::G1Affine) -> serde_json::Value {
    use ark_ec::AffineRepr;
    if p.is_zero() {
        return serde_json::json!(["0", "1", "0"]);
    }
    let x = p.x().expect("non-zero point has x");
    let y = p.y().expect("non-zero point has y");
    serde_json::json!([groth16::fr_to_decimal(&x), groth16::fr_to_decimal(&y), "1"])
}

fn g2_to_json(p: &<Bls12_381 as Pairing>::G2Affine) -> serde_json::Value {
    use ark_ec::AffineRepr;
    if p.is_zero() {
        return serde_json::json!([["0", "0"], ["1", "0"], ["0", "0"]]);
    }
    let x = p.x().expect("non-zero point has x");
    let y = p.y().expect("non-zero point has y");
    serde_json::json!([
        [groth16::fr_to_decimal(&x.c0), groth16::fr_to_decimal(&x.c1)],
        [groth16::fr_to_decimal(&y.c0), groth16::fr_to_decimal(&y.c1)],
        ["1", "0"]
    ])
}

fn serialize_proof_json(proof: &ark_groth16::Proof<Bls12_381>) -> String {
    let obj = serde_json::json!({
        "pi_a": g1_to_json(&proof.a),
        "pi_b": g2_to_json(&proof.b),
        "pi_c": g1_to_json(&proof.c),
        "protocol": "groth16",
        "curve": "bls12-381"
    });
    serde_json::to_string_pretty(&obj).unwrap()
}

fn serialize_public_json(inputs: &[Fr]) -> String {
    let arr: Vec<String> = inputs.iter().map(groth16::fr_to_decimal).collect();
    serde_json::to_string_pretty(&arr).unwrap()
}

fn serialize_vkey_json(vk: &ark_groth16::VerifyingKey<Bls12_381>, num_pub: usize) -> String {
    let mut ic: Vec<serde_json::Value> = Vec::new();
    for p in &vk.gamma_abc_g1 {
        ic.push(g1_to_json(p));
    }
    let obj = serde_json::json!({
        "protocol": "groth16",
        "curve": "bls12-381",
        "nPublic": num_pub,
        "vk_alpha_1": g1_to_json(&vk.alpha_g1),
        "vk_beta_2": g2_to_json(&vk.beta_g2),
        "vk_gamma_2": g2_to_json(&vk.gamma_g2),
        "vk_delta_2": g2_to_json(&vk.delta_g2),
        "IC": ic
    });
    serde_json::to_string_pretty(&obj).unwrap()
}

// ============================================================================
// JSON deserialization (for verify_proof, BLS12-381)
// ============================================================================

fn decimal_to_fr(s: &str) -> Result<Fr, String> {
    use std::str::FromStr;
    Fr::from_str(s).map_err(|_| format!("invalid field element: {s}"))
}

fn decimal_to_fq(s: &str) -> Result<Fq, String> {
    use std::str::FromStr;
    Fq::from_str(s).map_err(|_| format!("invalid base field element: {s}"))
}

fn json_to_g1(val: &serde_json::Value) -> Result<G1Affine, String> {
    let arr = val.as_array().ok_or("expected array for G1 point")?;
    if arr.len() != 3 {
        return Err("G1 point must have 3 elements".into());
    }
    let x_str = arr[0].as_str().ok_or("G1 x must be string")?;
    let y_str = arr[1].as_str().ok_or("G1 y must be string")?;
    let z_str = arr[2].as_str().ok_or("G1 z must be string")?;

    if z_str == "0" {
        use ark_ec::AffineRepr;
        return Ok(G1Affine::zero());
    }
    if z_str != "1" {
        return Err("G1 z must be 0 or 1".to_string());
    }

    let x = decimal_to_fq(x_str)?;
    let y = decimal_to_fq(y_str)?;
    let point = G1Affine::new_unchecked(x, y);
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G1 point is not in the BLS12-381 prime-order subgroup".to_string());
    }
    Ok(point)
}

fn json_to_g2(val: &serde_json::Value) -> Result<G2Affine, String> {
    let arr = val.as_array().ok_or("expected array for G2 point")?;
    if arr.len() != 3 {
        return Err("G2 point must have 3 elements".into());
    }

    let x_arr = arr[0].as_array().ok_or("G2 x must be array")?;
    let y_arr = arr[1].as_array().ok_or("G2 y must be array")?;
    let z_arr = arr[2].as_array().ok_or("G2 z must be array")?;

    if x_arr.len() != 2 {
        return Err("G2 x must have 2 elements".to_string());
    }
    if y_arr.len() != 2 {
        return Err("G2 y must have 2 elements".to_string());
    }
    if z_arr.len() != 2 {
        return Err("G2 z must have 2 elements".to_string());
    }

    let z0 = z_arr[0].as_str().ok_or("G2 z.c0 must be string")?;
    let z1 = z_arr[1].as_str().ok_or("G2 z.c1 must be string")?;
    if z0 == "0" && z1 == "0" {
        use ark_ec::AffineRepr;
        return Ok(G2Affine::zero());
    }
    if z0 != "1" || z1 != "0" {
        return Err("G2 z must be [\"0\",\"0\"] or [\"1\",\"0\"]".to_string());
    }

    let x_c0 = decimal_to_fq(x_arr[0].as_str().ok_or("x.c0 must be string")?)?;
    let x_c1 = decimal_to_fq(x_arr[1].as_str().ok_or("x.c1 must be string")?)?;
    let y_c0 = decimal_to_fq(y_arr[0].as_str().ok_or("y.c0 must be string")?)?;
    let y_c1 = decimal_to_fq(y_arr[1].as_str().ok_or("y.c1 must be string")?)?;

    let x = Fq2::new(x_c0, x_c1);
    let y = Fq2::new(y_c0, y_c1);
    let point = G2Affine::new_unchecked(x, y);
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G2 point is not in the BLS12-381 prime-order subgroup".to_string());
    }
    Ok(point)
}

/// Deserialize a proof JSON string into an ark Proof (BLS12-381).
pub fn deserialize_proof_json(json_str: &str) -> Result<ark_groth16::Proof<Bls12_381>, String> {
    let obj: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("invalid proof JSON: {e}"))?;
    crate::json_artifact::validate_groth16_metadata(&obj, "proof", &["bls12-381"])?;
    let a = json_to_g1(&obj["pi_a"])?;
    let b = json_to_g2(&obj["pi_b"])?;
    let c = json_to_g1(&obj["pi_c"])?;
    Ok(ark_groth16::Proof { a, b, c })
}

/// Deserialize a public inputs JSON string into ark Fr values (BLS12-381).
pub fn deserialize_public_json(json_str: &str) -> Result<Vec<Fr>, String> {
    let arr: Vec<String> =
        serde_json::from_str(json_str).map_err(|e| format!("invalid public JSON: {e}"))?;
    arr.iter().map(|s| decimal_to_fr(s)).collect()
}

/// Deserialize a verifying key JSON string into an ark VerifyingKey (BLS12-381).
pub fn deserialize_vkey_json(
    json_str: &str,
) -> Result<ark_groth16::VerifyingKey<Bls12_381>, String> {
    let obj: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("invalid vkey JSON: {e}"))?;
    crate::json_artifact::validate_groth16_metadata(&obj, "vkey", &["bls12-381"])?;

    let alpha_g1 = json_to_g1(&obj["vk_alpha_1"])?;
    let beta_g2 = json_to_g2(&obj["vk_beta_2"])?;
    let gamma_g2 = json_to_g2(&obj["vk_gamma_2"])?;
    let delta_g2 = json_to_g2(&obj["vk_delta_2"])?;

    let ic_arr = obj["IC"].as_array().ok_or("vkey IC must be an array")?;
    let declared_public = crate::json_artifact::declared_public_inputs(&obj)?;
    if ic_arr.len() != declared_public + 1 {
        return Err("vkey nPublic does not match IC length".to_string());
    }
    let mut gamma_abc_g1 = Vec::with_capacity(ic_arr.len());
    for ic in ic_arr {
        gamma_abc_g1.push(json_to_g1(ic)?);
    }

    Ok(ark_groth16::VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    })
}

/// Verify a proof using deserialized JSON components (BLS12-381).
pub fn verify_proof_from_json(
    proof_json: &str,
    public_json: &str,
    vkey_json: &str,
) -> Result<bool, String> {
    use ark_groth16::Groth16;
    use ark_snark::SNARK;
    let proof = deserialize_proof_json(proof_json)?;
    let public_inputs = deserialize_public_json(public_json)?;
    let vk = deserialize_vkey_json(vkey_json)?;
    if vk.gamma_abc_g1.len() != public_inputs.len() + 1 {
        return Err("verification key public-input count does not match public.json".to_string());
    }
    Groth16::<Bls12_381>::verify(&vk, &public_inputs, &proof)
        .map_err(|e| format!("verification error: {e}"))
}
