//! `ach circom` — compile a `.circom` file and optionally generate a proof.
//!
//! Runs the Circom frontend pipeline:
//! 1. Parse `.circom` source → Circom AST
//! 2. Constraint analysis (E100: under-constrained signals)
//! 3. Lower main template → ProveIR
//! 4. Instantiate ProveIR with input values → SSA IR
//! 5. Optimize → R1CS/Plonkish → proof
//!
//! Reuses the same backend pipeline as `ach circuit`.

use std::collections::HashMap;

use anyhow::Result;

use constraints::PoseidonParamsProvider;
use memory::field::PrimeId;
use memory::{FieldBackend, FieldElement};

use super::ErrorFormat;
use crate::style::Styler;

mod input;
mod plonkish;
mod r1cs;
mod repeat;

use crate::commands::r1cs_proof::Groth16Field;
use input::{parse_inputs, parse_inputs_toml};
use plonkish::run_plonkish_pipeline;
use r1cs::{run_r1cs_pipeline, R1csSource};
use repeat::run_r1cs_repeat;

// ---------------------------------------------------------------------------
// Command entry point
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn circom_command(
    path: &str,
    r1cs_path: &str,
    wtns_path: &str,
    inputs: Option<&str>,
    input_files: &[String],
    no_optimize: bool,
    backend: &str,
    prime_id: PrimeId,
    prove: bool,
    low_memory: bool,
    solidity_path: Option<&str>,
    plonkish_json_path: Option<&str>,
    dump_ir: bool,
    circuit_stats: bool,
    lib_dirs: &[String],
    error_format: ErrorFormat,
) -> Result<()> {
    circom_command_with_key_source(
        path,
        r1cs_path,
        wtns_path,
        inputs,
        input_files,
        no_optimize,
        backend,
        prime_id,
        prove,
        low_memory,
        solidity_path,
        plonkish_json_path,
        dump_ir,
        circuit_stats,
        lib_dirs,
        error_format,
        &proving::groth16::ProvingKeySource::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn circom_command_with_key_source(
    path: &str,
    r1cs_path: &str,
    wtns_path: &str,
    inputs: Option<&str>,
    input_files: &[String],
    no_optimize: bool,
    backend: &str,
    prime_id: PrimeId,
    prove: bool,
    low_memory: bool,
    solidity_path: Option<&str>,
    plonkish_json_path: Option<&str>,
    dump_ir: bool,
    circuit_stats: bool,
    lib_dirs: &[String],
    error_format: ErrorFormat,
    key_source: &proving::groth16::ProvingKeySource,
) -> Result<()> {
    // Validate flag combinations early
    if solidity_path.is_some() && backend != "r1cs" {
        return Err(anyhow::anyhow!(
            "--solidity is only supported with the r1cs backend"
        ));
    }

    if solidity_path.is_some() && prime_id != PrimeId::Bn254 {
        return Err(anyhow::anyhow!(
            "--solidity is only supported with BN254 (EVM precompiles require alt_bn128)"
        ));
    }

    if plonkish_json_path.is_some() && backend != "plonkish" {
        return Err(anyhow::anyhow!(
            "--plonkish-json is only supported with the plonkish backend"
        ));
    }

    if !matches!(backend, "r1cs" | "plonkish") {
        return Err(anyhow::anyhow!(
            "unknown backend `{backend}` (use \"r1cs\" or \"plonkish\")"
        ));
    }

    if low_memory && (backend != "r1cs" || no_optimize || dump_ir || circuit_stats) {
        return Err(anyhow::anyhow!(
            "--low-memory requires an optimized r1cs export without --dump-ir or --circuit-stats"
        ));
    }

    if inputs.is_some() && !input_files.is_empty() {
        return Err(anyhow::anyhow!(
            "--inputs and --input-file are mutually exclusive"
        ));
    }

    if input_files.len() > 1 {
        if backend != "r1cs" {
            return Err(anyhow::anyhow!(
                "multiple --input-file values are only supported with the r1cs backend"
            ));
        }
        if dump_ir {
            return Err(anyhow::anyhow!(
                "--dump-ir cannot be combined with multiple --input-file values"
            ));
        }
    }

    match prime_id {
        PrimeId::Bn254 => circom_command_inner::<memory::Bn254Fr>(
            path,
            r1cs_path,
            wtns_path,
            inputs,
            input_files,
            no_optimize,
            backend,
            prime_id,
            prove,
            low_memory,
            solidity_path,
            plonkish_json_path,
            dump_ir,
            circuit_stats,
            lib_dirs,
            error_format,
            key_source,
        ),
        PrimeId::Bls12_381 => circom_command_inner::<memory::Bls12_381Fr>(
            path,
            r1cs_path,
            wtns_path,
            inputs,
            input_files,
            no_optimize,
            backend,
            prime_id,
            prove,
            low_memory,
            solidity_path,
            plonkish_json_path,
            dump_ir,
            circuit_stats,
            lib_dirs,
            error_format,
            key_source,
        ),
        other => Err(anyhow::anyhow!(
            "prime `{}` is not supported for Circom compilation (use bn254 or bls12-381)",
            other.name()
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn circom_command_inner<
    F: FieldBackend + PoseidonParamsProvider + Groth16Field + super::circuit::bn254::Bn254Ops,
>(
    path: &str,
    r1cs_path: &str,
    wtns_path: &str,
    inputs: Option<&str>,
    input_files: &[String],
    no_optimize: bool,
    backend: &str,
    prime_id: PrimeId,
    prove: bool,
    low_memory: bool,
    solidity_path: Option<&str>,
    plonkish_json_path: Option<&str>,
    dump_ir: bool,
    circuit_stats: bool,
    lib_dirs: &[String],
    error_format: ErrorFormat,
    key_source: &proving::groth16::ProvingKeySource,
) -> Result<()> {
    let mut resolved_inputs: Option<HashMap<String, FieldElement<F>>> = if let Some(raw) = inputs {
        Some(parse_inputs::<F>(raw)?)
    } else if let Some(toml_path) = input_files.first() {
        Some(parse_inputs_toml::<F>(toml_path)?)
    } else {
        None
    };

    let style = Styler::from_env(&error_format);
    let verbose = style.is_verbose(&error_format);

    let file_path = std::path::Path::new(path);
    let file_name = file_path
        .file_name()
        .unwrap_or(std::ffi::OsStr::new(path))
        .to_string_lossy();

    if verbose {
        eprintln!(
            "{} {} {}",
            style.success("Compiling"),
            style.bold(&format!("{file_name}")),
            style.dim("(Circom frontend)")
        );
    }

    // `ACH_STAGE_PROFILE` is a debug-build-only hook; release builds
    // never read the environment.
    #[cfg(debug_assertions)]
    let stage_prof = std::env::var("ACH_STAGE_PROFILE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    #[cfg(not(debug_assertions))]
    let stage_prof = false;
    let t_stage = std::time::Instant::now();
    // 1. Compile .circom to ProveIR via Circom frontend (with include resolution).
    let lib_paths: Vec<std::path::PathBuf> =
        lib_dirs.iter().map(std::path::PathBuf::from).collect();
    // Read source for diagnostic rendering (best-effort; needed for both errors and warnings)
    let source = std::fs::read_to_string(file_path).unwrap_or_default();
    let compile_result =
        circom::compile_file_with_prime(file_path, &lib_paths, prime_id).map_err(|e| {
            let diags = e.to_diagnostics();
            for diag in &diags {
                super::emit_diagnostic(diag, &source, error_format);
            }
            anyhow::anyhow!("circom compilation failed with {} error(s)", diags.len())
        })?;
    if stage_prof {
        eprintln!(
            "[STAGE] circom::compile_file: {:.3}s",
            t_stage.elapsed().as_secs_f64()
        );
    }

    // Render warnings with the same diagnostic renderer used for the rest of Achronyme
    for warning in &compile_result.warnings {
        super::emit_diagnostic(warning, &source, error_format);
    }

    let mut prove_ir = Some(compile_result.prove_ir);
    let output_names = compile_result.output_names;
    let capture_values = compile_result.capture_values;

    if verbose {
        let ir_ref = prove_ir.as_ref().unwrap();
        let n_pub = ir_ref.public_inputs.len();
        let n_wit = ir_ref.witness_inputs.len();
        let n_body = ir_ref.body.len();
        eprintln!(
            "    {}: {} public, {} witness, {} nodes",
            style.cyan("ProveIR"),
            n_pub,
            n_wit,
            n_body
        );
    }

    // 2. Witness-hint walk (off-circuit evaluation of `<--` expressions).
    // Deferred until after constraint emission & O1 optimization on R1CS so
    // the multi-million-entry hint env never coexists with the materialized
    // IR plus the emission working set.
    let user_inputs: HashMap<String, FieldElement<F>> = resolved_inputs.take().unwrap_or_default();

    // Instantiate ProveIR → SSA IR with captures from main component args
    // (Lysis path). Prove-bound runs and explicit low-memory exports drop
    // the program after optimized constraint emission and read none of its
    // metadata maps, so they take the lean instantiate. On large circuits
    // those maps are a dominant share of the materialized program's heap.
    // Flows that keep the program for diagnostics (dump, stats, or
    // verify-failure spans) stay on the full instantiate.
    let fe_captures: HashMap<String, FieldElement<F>> = capture_values
        .iter()
        .map(|(k, v)| (k.clone(), FieldElement::<F>::from_u64(*v)))
        .collect();
    let lean_r1cs =
        backend == "r1cs" && (prove || low_memory) && !no_optimize && !dump_ir && !circuit_stats;
    let want_reusable = input_files.len() > 1;
    let use_slotted_r1cs = lean_r1cs && !want_reusable;
    let t_inst = std::time::Instant::now();
    let (mut program, mut fused_stream, mut fused_slot_catalog, fused_stats, fused_proven_dense) =
        if lean_r1cs {
            // Streaming fused pipeline: the pass pipeline runs against the
            // interner's emission events and streams directly into R1CS
            // emission — neither the unoptimized nor the post-optimize
            // `Vec<Instruction<F>>` is ever allocated on the fast path.
            // Single-shot runs additionally use run-coalesced `SlotCatalog`
            // IDs (`InputSlot(SlotId)`) so internal component signals never
            // allocate heap `String`s across Instantiator, Lysis, R1CSCompiler,
            // or `walk_hints`.
            let bundle = if use_slotted_r1cs {
                prove_ir
                    .as_ref()
                    .unwrap()
                    .instantiate_lysis_lean_sink_slotted_with_outputs(&fe_captures, &output_names)
            } else {
                prove_ir
                    .as_ref()
                    .unwrap()
                    .instantiate_lysis_lean_sink_with_outputs(&fe_captures, &output_names)
            }
            .map_err(|e| anyhow::anyhow!("ProveIR Lysis instantiation error: {e}"))?;
            if stage_prof {
                eprintln!(
                    "[STAGE] instantiate_lysis_lean: {:.3}s",
                    t_inst.elapsed().as_secs_f64()
                );
            }
            let t_fused = std::time::Instant::now();
            let outcome = ir::passes::fused::optimize_lean_sink_streaming(bundle);
            if stage_prof {
                eprintln!(
                    "[STAGE] fused::optimize_lean_sink: {:.3}s",
                    t_fused.elapsed().as_secs_f64()
                );
            }
            (
                None,
                Some(outcome.stream),
                outcome.slot_catalog,
                Some(outcome.stats),
                outcome.proven_booleans,
            )
        } else {
            let program = prove_ir
                .as_ref()
                .unwrap()
                .instantiate_lysis_with_outputs(&fe_captures, &output_names)
                .map_err(|e| anyhow::anyhow!("ProveIR Lysis instantiation error: {e}"))?;
            (Some(program), None, None, None, None)
        };

    if verbose {
        let ir_len = fused_stats.as_ref().map_or_else(
            || program.as_ref().map_or(0, |p| p.len()),
            |s| s.total_before,
        );
        eprintln!("    {}: {} instructions", style.cyan("IR"), ir_len);
    }

    // 3. Optimize
    if !no_optimize {
        let stats = match fused_stats {
            Some(stats) => stats,
            None => ir::passes::optimize(
                program
                    .as_mut()
                    .expect("program present when not using streaming fused path"),
            ),
        };
        let eliminated = stats.const_fold_converted
            + stats.dce_eliminated
            + stats.tautological_asserts_eliminated;
        if verbose && eliminated > 0 {
            let mut parts = Vec::new();
            if stats.const_fold_converted > 0 {
                parts.push("constant folding");
            }
            if stats.dce_eliminated > 0 {
                parts.push("DCE");
            }
            let taut_msg;
            if stats.tautological_asserts_eliminated > 0 {
                taut_msg = format!(
                    "{} tautological asserts",
                    stats.tautological_asserts_eliminated
                );
                parts.push(&taut_msg);
            }
            eprintln!(
                "    {}: {} eliminated ({})",
                style.cyan("Optimized"),
                eliminated,
                parts.join(" + ")
            );
        }

        // W003: warn about unbounded comparisons (~761 constraints each)
        if !stats.bound_inference.unbounded.is_empty() {
            for &(_, lhs, rhs) in &stats.bound_inference.unbounded {
                let lhs_name = fused_stream
                    .as_ref()
                    .and_then(|s| s.get_name(lhs))
                    .or_else(|| program.as_ref().and_then(|p| p.get_name(lhs)))
                    .unwrap_or("%?");
                let rhs_name = fused_stream
                    .as_ref()
                    .and_then(|s| s.get_name(rhs))
                    .or_else(|| program.as_ref().and_then(|p| p.get_name(rhs)))
                    .unwrap_or("%?");
                eprintln!(
                    "{}: unbounded comparison between `{}` and `{}` uses ~761 constraints",
                    style.warning("warning[W003]"),
                    lhs_name,
                    rhs_name,
                );
                eprintln!(
                    "  {} add range_check({}, 64) and range_check({}, 64) to reduce to ~67",
                    style.cyan("help:"),
                    lhs_name,
                    rhs_name,
                );
            }
        }

        // Show bit-pattern detection info
        if verbose && stats.bit_pattern_bounds > 0 {
            eprintln!(
                "    {}: {} bound(s) inferred from bit patterns ({} boolean vars detected)",
                style.cyan("BitPattern"),
                stats.bit_pattern_bounds,
                stats.bit_pattern_booleans,
            );
        }

        // Show bound inference optimization info
        if verbose && stats.bound_inference.rewritten > 0 {
            eprintln!(
                "    {}: {} comparison(s) optimized via IsLtBounded",
                style.cyan("Bounds"),
                stats.bound_inference.rewritten,
            );
        }
    }

    // 4. If --dump-ir, print the IR and exit
    if dump_ir {
        let program = program
            .as_ref()
            .expect("dump_ir disables streaming fused path");
        println!("== Circuit IR for {} ==\n", path);
        print!("{program}");
        let n = program.len();
        let n_inputs = program
            .iter()
            .filter(|i| matches!(i, ir::Instruction::Input { .. }))
            .count();
        let n_constraints = program
            .iter()
            .filter(|i| i.has_side_effects() && !matches!(i, ir::Instruction::Input { .. }))
            .count();
        eprintln!("{n} instructions, {n_inputs} inputs, {n_constraints} constraints");
        return Ok(());
    }

    // 5. Analyze for under-constrained inputs
    let t_taint = std::time::Instant::now();
    let warnings = if let Some(stream) = fused_stream.as_ref() {
        stream.taint_warnings()
    } else {
        ir::passes::analyze(
            program
                .as_ref()
                .expect("program present when not using streaming fused path"),
        )
    };
    if stage_prof {
        eprintln!(
            "[STAGE] ir::passes::analyze: {:.3}s",
            t_taint.elapsed().as_secs_f64()
        );
    }
    for w in &warnings {
        let span = w
            .span()
            .cloned()
            .unwrap_or_else(|| diagnostics::SpanRange::point(0, 0, 0));
        let diag = diagnostics::Diagnostic::warning(w.to_string(), span);
        super::emit_diagnostic(&diag, &source, error_format);
    }

    // Bool propagation (dense bitset avoids inflating a multi-million-entry
    // HashSet<SsaVar> on large circuits; only materialize the HashSet when
    // `--circuit-stats` or the Plonkish backend needs it). When the fused
    // optimizer already computed the exact post-DCE proven-boolean bitset,
    // reuse it directly instead of rebuilding DefIndex + ConstIndex over the
    // full materialized IR.
    let proven_dense = fused_proven_dense.unwrap_or_else(|| {
        if let Some(stream) = fused_stream.as_ref() {
            stream.compute_proven_boolean_dense()
        } else {
            ir::passes::bool_prop::compute_proven_boolean_dense(
                program
                    .as_ref()
                    .expect("program present when not using streaming fused path"),
            )
        }
    });
    if verbose && !proven_dense.is_empty() {
        eprintln!(
            "    {}: {} proven",
            style.cyan("Boolean propagation"),
            proven_dense.len()
        );
    }

    // Build the backend-independent IR estimate now. The R1CS branch attaches
    // the exact finalized constraint count after backend optimization.
    let circuit_stats = if circuit_stats {
        let proven_set: std::collections::HashSet<ir::SsaVar> = proven_dense.iter().collect();
        super::circuit_stats::collect(
            true,
            path,
            program
                .as_ref()
                .expect("circuit_stats disables streaming fused path"),
            &proven_set,
        )
    } else {
        None
    };

    // 6. Backend compilation
    let source_dir = file_path
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_path_buf();

    match backend {
        "r1cs" => {
            let slot_catalog = fused_slot_catalog.take();
            let r1cs_source = if let Some(stream) = fused_stream.take() {
                R1csSource::Stream(stream, slot_catalog.clone())
            } else {
                R1csSource::Program(
                    program
                        .take()
                        .expect("program present when not using streaming fused path"),
                )
            };
            let mut single_shot_prove_ir = (!want_reusable).then(|| prove_ir.take().unwrap());
            let mut walk_slot_catalog = slot_catalog;
            let prove_ir_ref = prove_ir.as_ref();
            let walk_hints_env = |memo: &mut artik::ArtikMemo<F>| -> Result<r1cs::HintOutput<F>> {
                let res = {
                    let ir_ref = single_shot_prove_ir
                        .as_ref()
                        .or(prove_ir_ref)
                        .expect("ProveIR present for hint walk");
                    if let Some(ref catalog) = walk_slot_catalog {
                        circom::witness::compute_witness_hints_slotted::<F>(
                            ir_ref,
                            &user_inputs,
                            &capture_values,
                            Some(memo),
                            catalog,
                        )
                        .map(r1cs::HintOutput::Slotted)
                        .map_err(|e| anyhow::anyhow!("witness computation failed: {e}"))
                    } else {
                        circom::witness::compute_witness_hints_with_captures_memo_env::<F>(
                            ir_ref,
                            &user_inputs,
                            &capture_values,
                            memo,
                        )
                        .map(r1cs::HintOutput::Named)
                        .map_err(|e| anyhow::anyhow!("witness computation failed: {e}"))
                    }
                };
                // On single-input runs `ProveIR` and `SlotCatalog` are dead as
                // soon as `walk_hints` finishes.
                drop(single_shot_prove_ir.take());
                drop(walk_slot_catalog.take());
                res
            };
            let (prover, final_constraints) = run_r1cs_pipeline(
                r1cs_source,
                r1cs_path,
                wtns_path,
                walk_hints_env,
                prime_id,
                prove,
                solidity_path,
                &style,
                verbose,
                no_optimize,
                proven_dense,
                want_reusable,
                lean_r1cs,
                key_source,
            )?;
            super::circuit_stats::print(circuit_stats, Some(final_constraints));

            // Extra input files reuse the compiled circuit: only the
            // per-input work runs (hint walk, witness replay, verify,
            // proof) — no recompilation.
            if let Some(prover) = prover {
                let ir_ref = prove_ir.as_ref().expect("ProveIR kept for reusable prover");
                for toml_path in &input_files[1..] {
                    let label = std::path::Path::new(toml_path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("input")
                        .to_string();
                    let user_inputs = parse_inputs_toml::<F>(toml_path)?;
                    let mut memo = artik::ArtikMemo::<F>::new();
                    let all_inputs = circom::witness::compute_witness_hints_with_captures_memo(
                        ir_ref,
                        &user_inputs,
                        &capture_values,
                        &mut memo,
                    )
                    .map_err(|e| {
                        anyhow::anyhow!("witness computation failed for `{label}`: {e}")
                    })?;
                    run_r1cs_repeat(
                        &prover,
                        &all_inputs,
                        &mut memo,
                        &label,
                        r1cs_path,
                        wtns_path,
                        prove,
                        key_source,
                        &style,
                        verbose,
                    )?;
                }
            }
            Ok(())
        }
        "plonkish" => {
            super::circuit_stats::print(circuit_stats, None);
            let mut memo = artik::ArtikMemo::<F>::new();
            let all_inputs = circom::witness::compute_witness_hints_with_captures_memo::<F>(
                prove_ir.as_ref().expect("ProveIR present for Plonkish"),
                &user_inputs,
                &capture_values,
                &mut memo,
            )
            .map_err(|e| anyhow::anyhow!("witness computation failed: {e}"))?;
            drop(prove_ir);
            let proven_set: std::collections::HashSet<ir::SsaVar> = proven_dense.iter().collect();
            let program = program
                .as_ref()
                .expect("plonkish backend disables streaming fused path");
            run_plonkish_pipeline(
                program,
                Some(&all_inputs),
                prove,
                plonkish_json_path,
                &source_dir,
                &style,
                verbose,
                &proven_set,
                key_source,
            )
        }
        _ => unreachable!(),
    }
}
