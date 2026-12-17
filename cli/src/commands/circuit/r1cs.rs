use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use constraints::r1cs_optimize::verify_substitution_map;
use constraints::PoseidonParamsProvider;
use constraints::{write_r1cs_to_file, write_wtns_to_file};
use ir::passes::dense::DenseVarSet;
use ir::passes::fused::FusedInstructionStream;
use memory::field::PrimeId;
use memory::{FieldBackend, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;

use super::bn254::Bn254Ops;
use crate::commands::r1cs_proof::Groth16Field;
use crate::style::{format_number, Styler};

/// What the R1CS backend compiles from.
pub(super) enum R1csSource<'a, F: FieldBackend> {
    /// Materialized program — `--no-optimize` only.
    Program(&'a ir::IrProgram<F>),
    /// Post-optimize fused stream (the default for optimized R1CS), plus
    /// the `SlotCatalog` when the instantiate walk was slotted.
    Stream(Box<FusedInstructionStream<F>>, Option<Arc<ir::SlotCatalog>>),
}

/// Rich diagnosis for a witness that failed to fill or verify on the
/// streaming path. That path never evaluates the IR on the happy path;
/// on failure, re-instantiate the materialized program and evaluate it
/// so the user sees the precise evaluation error (missing input, failed
/// `assert_eq(.., "msg")`, range violation, ...) instead of a raw
/// constraint index. `None` when evaluation itself succeeds — the caller
/// then reports its original error.
fn diagnose_witness_failure<F: FieldBackend + PoseidonParamsProvider>(
    prove_ir: &ir_forge::ProveIR,
    input_map: &HashMap<String, FieldElement<F>>,
) -> Option<anyhow::Error> {
    let mut program = prove_ir.instantiate::<F>(&HashMap::new(), None).ok()?;
    ir::passes::optimize(&mut program);
    ir::eval::evaluate(&program, input_map)
        .err()
        .map(|error| anyhow::anyhow!("R1CS compilation error: evaluation error: {error}"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_r1cs_pipeline<
    F: FieldBackend + PoseidonParamsProvider + Bn254Ops + Groth16Field,
>(
    source: R1csSource<'_, F>,
    prove_ir: &ir_forge::ProveIR,
    r1cs_path: &str,
    wtns_path: &str,
    inputs: Option<&HashMap<String, FieldElement<F>>>,
    prime_id: PrimeId,
    prove: bool,
    solidity_path: Option<&str>,
    style: &Styler,
    verbose: bool,
    no_optimize: bool,
    proven: DenseVarSet,
    key_source: &proving::groth16::ProvingKeySource,
) -> Result<usize> {
    let mut compiler = R1CSCompiler::<F>::new();
    compiler.prime_id = prime_id;
    compiler.set_proven_boolean_dense(proven);

    // Compile the circuit shape before any witness-dependent work. This
    // lets a trusted key be bound and parsed before input evaluation or
    // witness generation begins.
    //
    // `program` stays `Some` only on the materialized (`--no-optimize`)
    // path; the streaming path consumes its source during emission.
    let (program, slot_catalog, has_poseidon, n_public, n_witness) = match source {
        R1csSource::Program(program) => {
            compiler
                .compile_ir(program)
                .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?;
            let count_inputs = |wanted: ir::Visibility| {
                program
                    .iter()
                    .filter(|i| {
                        matches!(i, ir::Instruction::Input { visibility, .. } if *visibility == wanted)
                    })
                    .count()
            };
            let has_poseidon = program
                .iter()
                .any(|i| matches!(i, ir::Instruction::PoseidonHash { .. }));
            (
                Some(program),
                None,
                has_poseidon,
                count_inputs(ir::Visibility::Public),
                count_inputs(ir::Visibility::Witness),
            )
        }
        R1csSource::Stream(stream, slot_catalog) => {
            let stream = *stream;
            compiler.enable_compact_input_bindings();
            compiler.cs.enable_compact_pool();
            let has_poseidon = stream.has_poseidon();
            compiler
                .compile_fused_stream(stream, slot_catalog.clone())
                .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?;
            let (n_public, n_witness) = compiler.input_counts();
            compiler.release_emission_state();
            (None, slot_catalog, has_poseidon, n_public, n_witness)
        }
    };
    // R1CS linear constraint elimination. Unlike `ach circom` (which calls
    // `optimize_r1cs_and_compact()` and discards `substitution_map`), `ach
    // circuit` keeps `optimize_r1cs()` so it:
    //   1. preserves the uncompacted wire count and exact `.r1cs` SHA-256
    //      contract shared with `prove-engine` and existing trusted-setup
    //      `.zkey` artifacts (e.g. `trusted_basic_arithmetic.zkey.b64`), and
    //   2. retains `substitution_map` so every eliminated linear equation can
    //      be verified against the user's honest supplied inputs below.
    let full_num_vars = compiler.cs.num_variables();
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

    if let Some(input_map) = inputs {
        let prepared_key = if prove {
            F::prepare_groth16_key(&compiler.cs, key_source)
                .map_err(|error| anyhow::anyhow!("trusted-key preflight failed: {error}"))?
        } else {
            None
        };

        let witness_vec =
            match program {
                Some(program) => {
                    ir::eval::evaluate(program, input_map).map_err(|error| {
                        anyhow::anyhow!("R1CS compilation error: evaluation error: {error}")
                    })?;
                    // `ir::eval::evaluate` is lenient on some instructions, so it
                    // is not a substitute for checking the eliminated linear
                    // equations: take the map so the fill keeps every wire at its
                    // honest value, then verify (never overwrite) each one.
                    let subs = compiler.substitution_map.take();
                    let witness_vec = compiler
                        .fill_witness(input_map)
                        .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?;
                    if let Some(ref subs) = subs {
                        verify_substitution_map(subs, &witness_vec)
                            .map_err(|e| anyhow::anyhow!("witness verification failed: {e}"))?;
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
                    witness_vec
                }
                None => {
                    // Temporarily take `substitution_map` so `fill_witness_*` leaves
                    // every wire at its honest seeded/replayed value instead of
                    // overwriting user-supplied witnesses on eliminated linear
                    // constraints. Verify every eliminated linear equation before
                    // `cs.verify`; on any failure, lazily re-evaluate the
                    // materialized IR so the user sees the exact `EvalError` /
                    // custom `assert_eq(..., "msg")` message.
                    let subs = compiler.substitution_map.take();
                    let filled = match slot_catalog.as_deref() {
                        Some(catalog) => compiler.fill_witness_slotted_and_compacted(
                            full_num_vars,
                            None,
                            true,
                            |name| input_map.get(name).copied(),
                            |slot| input_map.get(&catalog.format_name(slot)).copied(),
                            || {},
                        ),
                        None => compiler.fill_witness_seeded_and_compacted(
                            full_num_vars,
                            None,
                            true,
                            |name| input_map.get(name).copied(),
                            || {},
                        ),
                    };
                    let witness_vec = match filled {
                        Ok(witness_vec) => witness_vec,
                        Err(fill_error) => {
                            return Err(diagnose_witness_failure(prove_ir, input_map)
                                .unwrap_or_else(|| {
                                    anyhow::anyhow!("R1CS compilation error: {fill_error}")
                                }));
                        }
                    };
                    if let Some(ref subs) = subs {
                        if let Err(e) = verify_substitution_map(subs, &witness_vec) {
                            return Err(diagnose_witness_failure(prove_ir, input_map)
                                .unwrap_or_else(|| {
                                    anyhow::anyhow!("witness verification failed: {e}")
                                }));
                        }
                    }
                    if let Err(e) = compiler.cs.verify(&witness_vec) {
                        return Err(
                            diagnose_witness_failure(prove_ir, input_map).unwrap_or_else(|| {
                                anyhow::anyhow!(
                                    "{}",
                                    crate::commands::r1cs_proof::witness_verification_failure(
                                        &compiler.cs,
                                        &e,
                                        no_optimize,
                                    )
                                )
                            }),
                        );
                    }
                    witness_vec
                }
            };

        let r1cs_bytes = write_r1cs_to_file(&compiler.cs, prime_id, Path::new(r1cs_path))
            .with_context(|| format!("cannot write {r1cs_path}"))?
            as usize;
        let wtns_bytes = write_wtns_to_file(&witness_vec, prime_id, Path::new(wtns_path))
            .with_context(|| format!("cannot write {wtns_path}"))?
            as usize;

        if verbose {
            eprintln!();
            eprintln!("{}:", style.success("R1CS generated"));
            let nc = compiler.cs.num_constraints();
            eprintln!("    Constraints:    {}", style.bold(&format_number(nc)));
            // Show Poseidon efficiency note if circuit uses Poseidon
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
                format_number(r1cs_bytes)
            );
            eprintln!(
                "    Wrote {} ({} bytes) {} {}",
                style.bold(wtns_path),
                format_number(wtns_bytes),
                style.dim("—"),
                style.green("verified OK")
            );
        } else {
            eprintln!(
                "wrote {} ({} constraints, {} wires, {} bytes)",
                r1cs_path,
                compiler.cs.num_constraints(),
                compiler.cs.num_variables(),
                r1cs_bytes,
            );
            eprintln!(
                "wrote {} ({} values, {} bytes) — verified OK",
                wtns_path,
                witness_vec.len(),
                wtns_bytes,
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
        // No inputs: constraints only.
        let r1cs_bytes = write_r1cs_to_file(&compiler.cs, prime_id, Path::new(r1cs_path))
            .with_context(|| format!("cannot write {r1cs_path}"))?
            as usize;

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
                format_number(r1cs_bytes)
            );
        } else {
            eprintln!(
                "wrote {} ({} constraints, {} wires, {} bytes)",
                r1cs_path,
                compiler.cs.num_constraints(),
                compiler.cs.num_variables(),
                r1cs_bytes,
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
