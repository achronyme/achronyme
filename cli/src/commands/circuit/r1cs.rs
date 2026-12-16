use std::collections::HashMap;
use std::fs;

use anyhow::{Context, Result};
use constraints::PoseidonParamsProvider;
use constraints::{write_r1cs, write_wtns};
use memory::field::PrimeId;
use memory::{FieldBackend, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;

use super::bn254::Bn254Ops;
use crate::commands::r1cs_proof::Groth16Field;
use crate::style::{format_number, Styler};

#[allow(clippy::too_many_arguments)]
pub(super) fn run_r1cs_pipeline<
    F: FieldBackend + PoseidonParamsProvider + Bn254Ops + Groth16Field,
>(
    program: &ir::IrProgram<F>,
    r1cs_path: &str,
    wtns_path: &str,
    inputs: Option<&HashMap<String, FieldElement<F>>>,
    prime_id: PrimeId,
    prove: bool,
    solidity_path: Option<&str>,
    style: &Styler,
    verbose: bool,
    no_optimize: bool,
    proven: &std::collections::HashSet<ir::SsaVar>,
    key_source: &proving::groth16::ProvingKeySource,
) -> Result<usize> {
    let mut compiler = R1CSCompiler::<F>::new();
    compiler.prime_id = prime_id;
    compiler.set_proven_boolean(proven.clone());

    // Count public/witness inputs from IR
    let n_public = program
        .iter()
        .filter(|i| {
            matches!(
                i,
                ir::Instruction::Input {
                    visibility: ir::Visibility::Public,
                    ..
                }
            )
        })
        .count();
    let n_witness = program
        .iter()
        .filter(|i| {
            matches!(
                i,
                ir::Instruction::Input {
                    visibility: ir::Visibility::Witness,
                    ..
                }
            )
        })
        .count();

    if let Some(input_map) = inputs {
        // Compile the circuit shape before any witness-dependent work. This
        // lets a trusted key be bound and parsed before input evaluation or
        // witness generation begins.
        compiler
            .compile_ir(program)
            .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?;

        // R1CS linear constraint elimination
        if !no_optimize {
            let r1cs_stats = compiler.optimize_r1cs();
            if verbose && r1cs_stats.variables_eliminated > 0 {
                eprintln!(
                    "    {}: {} → {} constraints ({} linear eliminated)",
                    style.cyan("R1CS opt"),
                    r1cs_stats.constraints_before,
                    r1cs_stats.constraints_after,
                    r1cs_stats.variables_eliminated,
                );
            }
        }

        let prepared_key = if prove {
            F::prepare_groth16_key(&compiler.cs, key_source)
                .map_err(|error| anyhow::anyhow!("trusted-key preflight failed: {error}"))?
        } else {
            None
        };

        ir::eval::evaluate(program, input_map).map_err(|error| {
            anyhow::anyhow!("R1CS compilation error: evaluation error: {error}")
        })?;
        let mut witness_vec = compiler
            .fill_witness(input_map)
            .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?;
        if let Some(subs) = &compiler.substitution_map {
            for (var_idx, lc) in subs {
                witness_vec[*var_idx] = lc
                    .evaluate(&witness_vec)
                    .map_err(|e| anyhow::anyhow!("witness fixup failed: {e}"))?;
            }
        }

        if let Err(e) = compiler.cs.verify(&witness_vec) {
            return Err(anyhow::anyhow!(
                "{}",
                crate::commands::r1cs_proof::witness_verification_failure(
                    &compiler.cs,
                    &e,
                    no_optimize,
                )
            ));
        }

        let r1cs_data = write_r1cs(&compiler.cs, prime_id);
        fs::write(r1cs_path, &r1cs_data).with_context(|| format!("cannot write {r1cs_path}"))?;

        let wtns_data = write_wtns(&witness_vec, prime_id);
        fs::write(wtns_path, &wtns_data).with_context(|| format!("cannot write {wtns_path}"))?;

        if verbose {
            eprintln!();
            eprintln!("{}:", style.success("R1CS generated"));
            let nc = compiler.cs.num_constraints();
            eprintln!("    Constraints:    {}", style.bold(&format_number(nc)));
            // Show Poseidon efficiency note if circuit uses Poseidon
            let has_poseidon = program
                .iter()
                .any(|i| matches!(i, ir::Instruction::PoseidonHash { .. }));
            if has_poseidon {
                eprintln!(
                    "    {}",
                    style.dim("Poseidon: 362 constraints (Circom: 517 — 30% more efficient)")
                );
            }
            eprintln!("    Public inputs:  {}", n_public);
            eprintln!("    Private inputs: {}", n_witness);
            eprintln!(
                "    Wrote {} ({} bytes)",
                style.bold(r1cs_path),
                format_number(r1cs_data.len())
            );
            eprintln!(
                "    Wrote {} ({} bytes) {} {}",
                style.bold(wtns_path),
                format_number(wtns_data.len()),
                style.dim("—"),
                style.green("verified OK")
            );
        } else {
            eprintln!(
                "wrote {} ({} constraints, {} wires, {} bytes)",
                r1cs_path,
                compiler.cs.num_constraints(),
                compiler.cs.num_variables(),
                r1cs_data.len(),
            );
            eprintln!(
                "wrote {} ({} values, {} bytes) — verified OK",
                wtns_path,
                witness_vec.len(),
                wtns_data.len(),
            );
        }

        if prove {
            let cache_dir = crate::cache_dir();
            let result = F::generate_groth16_proof(
                &compiler.cs,
                &witness_vec,
                &cache_dir,
                key_source,
                prepared_key.as_ref(),
            )
            .map_err(|error| anyhow::anyhow!("proof generation failed: {error}"))?;
            let akron::ProveResult::Proof {
                proof_json,
                public_json,
                vkey_json,
            } = result
            else {
                return Err(anyhow::anyhow!("R1CS backend returned a non-Groth16 proof"));
            };
            let output_dir = std::path::Path::new(r1cs_path)
                .parent()
                .unwrap_or(std::path::Path::new("."));
            let proof_path = output_dir.join("proof.json");
            let public_path = output_dir.join("public.json");
            let vkey_path = output_dir.join("vkey.json");
            fs::write(&proof_path, proof_json)?;
            fs::write(&public_path, public_json)?;
            fs::write(&vkey_path, vkey_json)?;

            if verbose {
                eprintln!();
                eprintln!(
                    "{} {}",
                    style.success("Proof generated"),
                    style.dim("(Groth16)")
                );
                for path in [&proof_path, &public_path, &vkey_path] {
                    eprintln!("    Wrote {}", style.bold(&path.display().to_string()));
                }
            } else {
                eprintln!(
                    "wrote {}, {}, {}",
                    proof_path.display(),
                    public_path.display(),
                    vkey_path.display()
                );
            }
        }
    } else {
        // No inputs: compile constraints only
        compiler
            .compile_ir(program)
            .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?;

        // R1CS linear constraint elimination
        if !no_optimize {
            let r1cs_stats = compiler.optimize_r1cs();
            if verbose && r1cs_stats.variables_eliminated > 0 {
                eprintln!(
                    "    {}: {} → {} constraints ({} linear eliminated)",
                    style.cyan("R1CS opt"),
                    r1cs_stats.constraints_before,
                    r1cs_stats.constraints_after,
                    r1cs_stats.variables_eliminated,
                );
            }
        }

        let r1cs_data = write_r1cs(&compiler.cs, prime_id);
        fs::write(r1cs_path, &r1cs_data).with_context(|| format!("cannot write {r1cs_path}"))?;

        if verbose {
            eprintln!();
            eprintln!("{}:", style.success("R1CS generated"));
            eprintln!(
                "    Constraints:    {}",
                style.bold(&format_number(compiler.cs.num_constraints()))
            );
            eprintln!("    Public inputs:  {}", n_public);
            eprintln!("    Private inputs: {}", n_witness);
            eprintln!(
                "    Wrote {} ({} bytes)",
                style.bold(r1cs_path),
                format_number(r1cs_data.len())
            );
        } else {
            eprintln!(
                "wrote {} ({} constraints, {} wires, {} bytes)",
                r1cs_path,
                compiler.cs.num_constraints(),
                compiler.cs.num_variables(),
                r1cs_data.len(),
            );
        }
    }

    // Generate Solidity verifier if requested (BN254-only, validated by caller)
    if let Some(sol_path) = solidity_path {
        let cache_dir = crate::cache_dir();

        let sol_source = F::solidity_from_cs(&compiler.cs, &cache_dir, key_source)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        fs::write(sol_path, &sol_source).with_context(|| format!("cannot write {sol_path}"))?;

        if verbose {
            eprintln!(
                "    Wrote {} {}",
                style.bold(sol_path),
                style.dim("(Solidity Groth16 verifier)")
            );
        } else {
            eprintln!("wrote {} (Solidity Groth16 verifier)", sol_path);
        }
    }

    Ok(compiler.cs.num_constraints())
}
