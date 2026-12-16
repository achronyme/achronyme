use std::collections::HashMap;
use std::fs;

use anyhow::{Context, Result};
use constraints::PoseidonParamsProvider;
use ir_forge::ProveIrCompiler;
use memory::field::PrimeId;
use memory::{FieldBackend, FieldElement};

use super::super::ErrorFormat;
use super::bn254::Bn254Ops;
use super::inputs::{parse_inputs, parse_inputs_toml};
use super::plonkish::run_plonkish_pipeline;
use super::r1cs::{run_r1cs_pipeline, R1csSource};
use crate::commands::r1cs_proof::Groth16Field;
use crate::style::Styler;

#[allow(clippy::too_many_arguments)]
pub fn circuit_command(
    path: &str,
    r1cs_path: &str,
    wtns_path: &str,
    inputs: Option<&str>,
    input_file: Option<&str>,
    no_optimize: bool,
    backend: &str,
    prime_id: PrimeId,
    prove: bool,
    solidity_path: Option<&str>,
    plonkish_json_path: Option<&str>,
    dump_ir: bool,
    circuit_stats: bool,
    error_format: ErrorFormat,
) -> Result<()> {
    circuit_command_with_key_source(
        path,
        r1cs_path,
        wtns_path,
        inputs,
        input_file,
        no_optimize,
        backend,
        prime_id,
        prove,
        solidity_path,
        plonkish_json_path,
        dump_ir,
        circuit_stats,
        error_format,
        &proving::groth16::ProvingKeySource::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn circuit_command_with_key_source(
    path: &str,
    r1cs_path: &str,
    wtns_path: &str,
    inputs: Option<&str>,
    input_file: Option<&str>,
    no_optimize: bool,
    backend: &str,
    prime_id: PrimeId,
    prove: bool,
    solidity_path: Option<&str>,
    plonkish_json_path: Option<&str>,
    dump_ir: bool,
    circuit_stats: bool,
    error_format: ErrorFormat,
    key_source: &proving::groth16::ProvingKeySource,
) -> Result<()> {
    // 0. Validate flag combinations early (before expensive IR lowering)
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

    if inputs.is_some() && input_file.is_some() {
        return Err(anyhow::anyhow!(
            "--inputs and --input-file are mutually exclusive"
        ));
    }

    if prove && inputs.is_none() && input_file.is_none() {
        return Err(anyhow::anyhow!("--prove requires --inputs or --input-file"));
    }

    // Dispatch on prime_id: one match at the CLI boundary, generics carry
    // the concrete field type through the rest of the pipeline.
    match prime_id {
        PrimeId::Bn254 => circuit_command_inner::<memory::Bn254Fr>(
            path,
            r1cs_path,
            wtns_path,
            inputs,
            input_file,
            no_optimize,
            backend,
            prime_id,
            prove,
            solidity_path,
            plonkish_json_path,
            dump_ir,
            circuit_stats,
            error_format,
            key_source,
        ),
        PrimeId::Bls12_381 => circuit_command_inner::<memory::Bls12_381Fr>(
            path,
            r1cs_path,
            wtns_path,
            inputs,
            input_file,
            no_optimize,
            backend,
            prime_id,
            prove,
            solidity_path,
            plonkish_json_path,
            dump_ir,
            circuit_stats,
            error_format,
            key_source,
        ),
        PrimeId::Goldilocks => circuit_command_inner::<memory::GoldilocksFr>(
            path,
            r1cs_path,
            wtns_path,
            inputs,
            input_file,
            no_optimize,
            backend,
            prime_id,
            prove,
            solidity_path,
            plonkish_json_path,
            dump_ir,
            circuit_stats,
            error_format,
            key_source,
        ),
        other => Err(anyhow::anyhow!(
            "prime `{}` is not supported for circuit compilation",
            other.name()
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn circuit_command_inner<F: FieldBackend + PoseidonParamsProvider + Bn254Ops + Groth16Field>(
    path: &str,
    r1cs_path: &str,
    wtns_path: &str,
    inputs: Option<&str>,
    input_file: Option<&str>,
    no_optimize: bool,
    backend: &str,
    prime_id: PrimeId,
    prove: bool,
    solidity_path: Option<&str>,
    plonkish_json_path: Option<&str>,
    dump_ir: bool,
    circuit_stats: bool,
    error_format: ErrorFormat,
    key_source: &proving::groth16::ProvingKeySource,
) -> Result<()> {
    // Resolve inputs from either --inputs or --input-file into a unified map.
    let resolved_inputs: Option<HashMap<String, FieldElement<F>>> = if let Some(raw) = inputs {
        Some(parse_inputs::<F>(raw)?)
    } else if let Some(toml_path) = input_file {
        Some(parse_inputs_toml::<F>(toml_path)?)
    } else {
        None
    };

    let style = Styler::from_env(&error_format);
    let verbose = style.is_verbose(&error_format);

    let source =
        fs::read_to_string(path).with_context(|| format!("cannot read source file: {path}"))?;

    let source_dir = std::path::Path::new(path)
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_path_buf();

    let render_prove_ir_error = |e: ir_forge::ProveIrError| -> anyhow::Error {
        let diag = e.to_diagnostic();
        let rendered = super::super::render_diagnostic(&diag, &source, error_format);
        anyhow::anyhow!("{rendered}")
    };

    let render_lysis_instantiate_error = |e: ir_forge::LysisInstantiateError| -> anyhow::Error {
        match e {
            ir_forge::LysisInstantiateError::Instantiate(inner) => render_prove_ir_error(inner),
            other => anyhow::anyhow!("{other}"),
        }
    };

    let file_name = std::path::Path::new(path)
        .file_name()
        .unwrap_or(std::ffi::OsStr::new(path))
        .to_string_lossy();

    if verbose {
        eprintln!(
            "{} {}",
            style.success("Compiling"),
            style.bold(&format!("{file_name}..."))
        );
    }

    // 1. Compile to ProveIR and instantiate to IR SSA via Lysis.
    //
    // Optimized R1CS always takes the streaming pipeline: the slotted
    // direct walk interns straight into the Lysis sink, the fused pass
    // pipeline runs over the interner's emission events, and the result
    // streams into R1CS emission — no `Vec<Instruction<F>>` is ever
    // materialized. `--circuit-stats` reads the same stream and never
    // changes the pipeline. The materialized program is kept only for
    // flows that need to print or walk it: `--no-optimize`, `--dump-ir`,
    // and the Plonkish backend.
    let source_path = std::path::Path::new(path);
    let prove_ir = ProveIrCompiler::<F>::compile_circuit(&source, Some(source_path))
        .map_err(render_prove_ir_error)?;
    let no_captures = HashMap::new();
    let streaming_r1cs = backend == "r1cs" && !no_optimize && !dump_ir;
    let (mut program, fused_stream, fused_slot_catalog, fused_stats, fused_proven_dense) =
        if streaming_r1cs {
            let bundle = prove_ir
                .instantiate_sink::<F>(&no_captures, None, true)
                .map_err(render_lysis_instantiate_error)?;
            let outcome = ir::passes::fused::optimize_lean_sink_streaming(bundle);
            (
                None,
                Some(outcome.stream),
                outcome.slot_catalog,
                Some(outcome.stats),
                outcome.proven_booleans,
            )
        } else {
            let program = prove_ir
                .instantiate(&no_captures, None)
                .map_err(render_lysis_instantiate_error)?;
            (Some(program), None, None, None, None)
        };

    if verbose {
        let ir_len = fused_stats.as_ref().map_or_else(
            || program.as_ref().map_or(0, |p| p.len()),
            |s| s.total_before,
        );
        eprintln!("    {}: {} instructions", style.cyan("IR"), ir_len);
    }

    // 2. Optimize (unless --no-optimize)
    if !no_optimize {
        let stats = match fused_stats {
            Some(stats) => stats,
            None => ir::passes::optimize(
                program
                    .as_mut()
                    .expect("program present when not using the streaming path"),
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
            // The streaming sink carries no variable names. W003 is rare
            // and `.ach` circuits are small, so recover the name table by
            // materializing once, only when the warning actually fires.
            let name_table = if program.is_none() {
                prove_ir.instantiate::<F>(&no_captures, None).ok()
            } else {
                None
            };
            let names = program.as_ref().or(name_table.as_ref());
            for &(_, lhs, rhs) in &stats.bound_inference.unbounded {
                let lhs_name = names.and_then(|p| p.get_name(lhs)).unwrap_or("%?");
                let rhs_name = names.and_then(|p| p.get_name(rhs)).unwrap_or("%?");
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

    // 3. If --dump-ir, print the IR and exit
    if dump_ir {
        let program = program
            .as_ref()
            .expect("--dump-ir disables the streaming path");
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

    // 4. Analyze for under-constrained inputs
    let warnings = match (fused_stream.as_ref(), program.as_ref()) {
        (Some(stream), _) => stream.taint_warnings(),
        (None, Some(program)) => ir::passes::analyze(program),
        (None, None) => unreachable!("either the stream or the program is present"),
    };
    for w in &warnings {
        let span = w
            .span()
            .cloned()
            .unwrap_or_else(|| diagnostics::SpanRange::point(0, 0, 0));
        let diag = diagnostics::Diagnostic::warning(w.to_string(), span);
        super::super::emit_diagnostic(&diag, &source, error_format);
    }

    // Bool propagation. The fused optimizer already computed the exact
    // post-DCE proven-boolean bitset on its fast path; reuse it.
    let proven_dense =
        fused_proven_dense.unwrap_or_else(|| match (fused_stream.as_ref(), program.as_ref()) {
            (Some(stream), _) => stream.compute_proven_boolean_dense(),
            (None, Some(program)) => ir::passes::bool_prop::compute_proven_boolean_dense(program),
            (None, None) => unreachable!("either the stream or the program is present"),
        });
    if verbose && !proven_dense.is_empty() {
        eprintln!(
            "    {}: {} proven",
            style.cyan("Boolean propagation"),
            proven_dense.len()
        );
    }

    // Build the backend-independent IR estimate now. The R1CS branch attaches
    // the exact finalized constraint count after backend optimization. On the
    // streaming path the estimate is read off the stream by reference —
    // `--circuit-stats` never forces the materialized pipeline.
    let circuit_stats = match (fused_stream.as_ref(), program.as_ref()) {
        (Some(stream), _) => super::super::circuit_stats::collect_from_stream(
            circuit_stats,
            path,
            stream,
            &proven_dense,
        ),
        (None, Some(program)) => {
            super::super::circuit_stats::collect(circuit_stats, path, program, &proven_dense)
        }
        (None, None) => unreachable!("either the stream or the program is present"),
    };

    match backend {
        "r1cs" => {
            let r1cs_source = match (fused_stream, program.as_ref()) {
                (Some(stream), _) => R1csSource::Stream(Box::new(stream), fused_slot_catalog),
                (None, Some(program)) => R1csSource::Program(program),
                (None, None) => unreachable!("either the stream or the program is present"),
            };
            let final_constraints = run_r1cs_pipeline(
                r1cs_source,
                &prove_ir,
                r1cs_path,
                wtns_path,
                resolved_inputs.as_ref(),
                prime_id,
                prove,
                solidity_path,
                &style,
                verbose,
                no_optimize,
                proven_dense,
                key_source,
            )?;
            super::super::circuit_stats::print(circuit_stats, Some(final_constraints));
            Ok(())
        }
        "plonkish" => {
            super::super::circuit_stats::print(circuit_stats, None);
            let proven: std::collections::HashSet<ir::SsaVar> = proven_dense.iter().collect();
            run_plonkish_pipeline(
                program
                    .as_ref()
                    .expect("the Plonkish backend disables the streaming path"),
                resolved_inputs.as_ref(),
                prove,
                plonkish_json_path,
                &source_dir,
                &style,
                verbose,
                &proven,
                key_source,
            )
        }
        // Unreachable: backend validated at the top of this function
        _ => unreachable!(),
    }
}
