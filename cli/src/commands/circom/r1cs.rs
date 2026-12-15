use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use constraints::PoseidonParamsProvider;
use constraints::{write_r1cs_to_file, write_wtns_to_file};
use ir::passes::dense::DenseVarSet;
use memory::field::PrimeId;
use memory::FieldBackend;
use zkc::r1cs_backend::R1CSCompiler;
use zkc::witness::WitnessGenerator;

use super::repeat::ReusableProver;
use crate::commands::r1cs_proof::Groth16Field;
use crate::style::{format_number, Styler};

pub(super) enum R1csSource<F: FieldBackend> {
    Program(ir::IrProgram<F>),
    Stream(
        ir::passes::fused::FusedInstructionStream<F>,
        Option<std::sync::Arc<ir::SlotCatalog>>,
    ),
}

pub(super) enum HintOutput<F: FieldBackend> {
    Named(circom::witness::SlotEnv<F>),
    Slotted(circom::witness::SlottedWitnessEnv<F>),
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_r1cs_pipeline<F, H>(
    source: R1csSource<F>,
    r1cs_path: &str,
    wtns_path: &str,
    walk_hints: H,
    prime_id: PrimeId,
    prove: bool,
    solidity_path: Option<&str>,
    style: &Styler,
    verbose: bool,
    no_optimize: bool,
    proven: DenseVarSet,
    want_reusable: bool,
    release_optimized_program: bool,
    key_source: &proving::groth16::ProvingKeySource,
) -> Result<(Option<ReusableProver<F>>, usize)>
where
    F: FieldBackend + PoseidonParamsProvider + Groth16Field,
    H: FnOnce(&mut artik::ArtikMemo<F>) -> Result<HintOutput<F>>,
{
    // When R1CS optimization runs, `optimize_r1cs()` unconditionally clears
    // `constraint_origins`; skip populating that parallel Vec during emission.
    let mut compiler = if !no_optimize {
        let mut c = R1CSCompiler::<F>::new_prover();
        c.enable_compact_input_bindings();
        c.cs.enable_compact_pool();
        c
    } else {
        R1CSCompiler::<F>::new()
    };
    compiler.prime_id = prime_id;
    compiler.set_proven_boolean_dense(proven);
    // The explicit `cs.verify` below validates the witness (with
    // constraint-origin diagnostics), so the costly up-front IR
    // evaluation inside the witness fill is redundant.
    compiler.set_skip_eval_validation(true);

    // Emit constraints, then shed everything later stages do not read.
    // The IR program is multi-GB on large circuits and is dead after
    // emission; on the lean fused path we stream directly out of the
    // consumed `NodeInterner` so `Vec<Instruction<F>>` never exists at all.
    let stage_prof = std::env::var("ACH_STAGE_PROFILE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let t_emit = std::time::Instant::now();
    let mut program: Option<ir::IrProgram<F>> = match source {
        R1csSource::Program(prog) => {
            compiler
                .compile_ir(&prog)
                .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?;
            if release_optimized_program && !no_optimize {
                None
            } else {
                Some(prog)
            }
        }
        R1csSource::Stream(stream, slot_catalog) => {
            compiler
                .compile_fused_stream(stream, slot_catalog)
                .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?;
            None
        }
    };
    let (n_public, n_witness) = compiler.input_counts();
    compiler.release_emission_state();
    // Ensure diagnostic-only program is dropped if not needed.
    if release_optimized_program && !no_optimize {
        program = None;
        trim_allocator_if_large(compiler.cs.num_constraints());
    }
    if stage_prof {
        eprintln!(
            "[STAGE] compile_ir+drop_ir: {:.3}s ({})",
            t_emit.elapsed().as_secs_f64(),
            stage_mem_str()
        );
    }

    // Bind and parse trusted key material against the optimized circuit
    // before hint evaluation or witness generation.
    let mut full_num_vars = compiler.cs.num_variables();
    let mut wire_gather: Option<Vec<usize>> = None;
    if !no_optimize {
        let t_opt = std::time::Instant::now();
        full_num_vars = compiler.cs.num_variables();
        // Run O1 and compact referenced wires in place, dropping the
        // eliminated-wire `substitution_map` BEFORE the flattening apply pass
        // expands surviving constraints (~350–450 MiB peak RSS cut).
        let (gather, r1cs_stats) = compiler.optimize_r1cs_and_compact();
        wire_gather = Some(gather);
        if release_optimized_program {
            trim_allocator_if_large(r1cs_stats.constraints_before);
        }
        if stage_prof {
            eprintln!(
                "[STAGE] optimize_r1cs: {:.3}s ({})",
                t_opt.elapsed().as_secs_f64(),
                stage_mem_str()
            );
        }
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

    // The hint walk runs after emission, so the multi-million-entry
    // input/hint env never coexists with the materialized IR and the
    // emission working set. The Artik executions it performs are handed
    // to the fill, which re-runs the same big-integer programs.
    let t_hints = std::time::Instant::now();
    let mut artik_memo = artik::ArtikMemo::<F>::new();
    let mut input_map = Some(walk_hints(&mut artik_memo)?);
    if stage_prof {
        eprintln!(
            "[STAGE] walk_hints: {:.3}s ({})",
            t_hints.elapsed().as_secs_f64(),
            stage_mem_str()
        );
    }
    compiler.set_artik_memo(artik_memo);

    let (witness_vec, generator) = {
        let t_fill = std::time::Instant::now();
        let release_bindings = !want_reusable;
        let trim_after_inputs = release_optimized_program && !no_optimize;
        let large_hint = full_num_vars;
        let witness_vec = match input_map.take().expect("hint output present") {
            HintOutput::Named(env) => {
                let map_slot = std::cell::RefCell::new(Some(env));
                compiler
                    .fill_witness_seeded_and_compacted(
                        full_num_vars,
                        wire_gather.as_deref(),
                        release_bindings,
                        |name| map_slot.borrow().as_ref().and_then(|m| m.lookup(name)),
                        || {
                            // Drop `SlotEnv` right after Step 3a (before Step 3b replay)
                            // so its byte arena never stacks with peak replay/export RAM.
                            let _ = map_slot.borrow_mut().take();
                            if trim_after_inputs {
                                trim_allocator_if_large(large_hint);
                            }
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?
            }
            HintOutput::Slotted(env) => {
                let env_slot = std::cell::RefCell::new(Some(env));
                compiler
                    .fill_witness_slotted_and_compacted(
                        full_num_vars,
                        wire_gather.as_deref(),
                        release_bindings,
                        |name| env_slot.borrow().as_ref().and_then(|m| m.get_name(name)),
                        |slot| env_slot.borrow().as_ref().and_then(|m| m.get_slot(slot)),
                        || {
                            // Drop `SlottedWitnessEnv` right after Step 3a (before Step 3b replay).
                            let _ = env_slot.borrow_mut().take();
                            if trim_after_inputs {
                                trim_allocator_if_large(large_hint);
                            }
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("R1CS compilation error: {e}"))?
            }
        };
        if stage_prof {
            eprintln!(
                "[STAGE] fill_witness: {:.3}s ({})",
                t_fill.elapsed().as_secs_f64(),
                stage_mem_str()
            );
        }

        // A single-shot run never replays the witness-op trace after the
        // fill; shed it (and the Artik cache) immediately.
        if !want_reusable {
            compiler.witness_ops = Default::default();
            let _ = compiler.take_artik_memo();
        }

        let t_ver = std::time::Instant::now();
        if let Err(e) = compiler.cs.verify(&witness_vec) {
            let mut msg = format!("witness verification failed: {e}");
            if let constraints::r1cs::ConstraintError::ConstraintUnsatisfied(idx) = &e {
                if let (Some(origin), Some(program)) =
                    (compiler.constraint_origins.get(*idx), program.as_ref())
                {
                    let inst = &program.instructions()[origin.ir_index];
                    msg = format!("constraint {idx} unsatisfied in: {inst}");
                    if let Some(name) = program.get_name(origin.result_var) {
                        msg.push_str(&format!("  (variable: {name})"));
                    }
                    if let Some(span) = program.get_span(origin.result_var) {
                        let file = span
                            .file
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default();
                        msg.push_str(&format!(
                            "\n    --> {}:{}:{}",
                            file, span.line_start, span.col_start
                        ));
                    }
                    match inst {
                        ir::Instruction::AssertEq {
                            message: Some(m), ..
                        }
                        | ir::Instruction::Assert {
                            message: Some(m), ..
                        } => {
                            msg.push_str(&format!("\n    message: {m}"));
                        }
                        _ => {}
                    }
                }
            }
            return Err(anyhow::anyhow!("{msg}"));
        }
        if stage_prof {
            eprintln!("[STAGE] cs.verify: {:.3}s", t_ver.elapsed().as_secs_f64());
        }

        // The witness-op trace stays pristine through optimize_r1cs, so the
        // generator captured here replays correctly for any further input set.
        let generator = want_reusable.then(|| {
            WitnessGenerator::from_compiler_compacted(&compiler, full_num_vars, wire_gather.take())
        });
        (witness_vec, generator)
    };

    // Proof generation and file output need only the constraint system and
    // the witness; the compiler's remaining working set (witness-op trace,
    // Artik caches, substitution map, name tables) is shed here, before the
    // memory-heavy SNARK setup.
    drop(program);
    let cs = compiler.into_constraint_system();

    // Stream `.r1cs` and `.wtns` directly to disk via buffered writers so
    // hundreds of MB of serialized buffers never coexist with `cs` and `witness`.
    let t_exp = std::time::Instant::now();
    let r1cs_bytes = write_r1cs_to_file(&cs, prime_id, Path::new(r1cs_path))
        .with_context(|| format!("cannot write {r1cs_path}"))? as usize;
    if stage_prof {
        eprintln!(
            "[STAGE] write_r1cs_to_file: {:.3}s",
            t_exp.elapsed().as_secs_f64()
        );
    }

    {
        let witness_vec = &witness_vec;
        let t_wtns = std::time::Instant::now();
        let wtns_bytes = write_wtns_to_file(witness_vec, prime_id, Path::new(wtns_path))
            .with_context(|| format!("cannot write {wtns_path}"))?
            as usize;
        if stage_prof {
            eprintln!(
                "[STAGE] write_wtns_to_file: {:.3}s",
                t_wtns.elapsed().as_secs_f64()
            );
        }

        if verbose {
            let nc = cs.num_constraints();
            eprintln!();
            eprintln!("{}:", style.success("R1CS generated"));
            eprintln!("    Constraints:    {}", style.bold(&format_number(nc)));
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
                cs.num_constraints(),
                cs.num_variables(),
                r1cs_bytes,
            );
            eprintln!(
                "wrote {} ({} values, {} bytes) — verified OK",
                wtns_path,
                witness_vec.len(),
                wtns_bytes,
            );
        }

        // Generate a curve-matched Groth16 proof if requested.
        if prove {
            let cache_dir = crate::cache_dir();
            let result = F::generate_groth16_proof(
                &cs,
                witness_vec,
                &cache_dir,
                key_source,
                prepared_key.as_ref(),
            )
            .map_err(|e| anyhow::anyhow!("proof generation failed: {e}"))?;

            if let akron::ProveResult::Proof {
                proof_json,
                public_json,
                vkey_json,
            } = result
            {
                let out_dir = path_stem(r1cs_path);
                let proof_path = out_dir.join("proof.json");
                let public_path = out_dir.join("public.json");
                let vkey_path = out_dir.join("vkey.json");
                fs::write(&proof_path, &proof_json)?;
                fs::write(&public_path, &public_json)?;
                fs::write(&vkey_path, &vkey_json)?;

                if verbose {
                    eprintln!(
                        "\n{} {}",
                        style.success("Proof generated"),
                        style.dim("(Groth16)")
                    );
                    eprintln!(
                        "    Wrote {}",
                        style.bold(&proof_path.display().to_string())
                    );
                    eprintln!(
                        "    Wrote {}",
                        style.bold(&public_path.display().to_string())
                    );
                    eprintln!("    Wrote {}", style.bold(&vkey_path.display().to_string()));
                } else {
                    eprintln!(
                        "wrote {}, {}, {}",
                        proof_path.display(),
                        public_path.display(),
                        vkey_path.display()
                    );
                }
            }
        }
    }

    // Solidity verifier (BN254-only, same cast pattern as proof generation)
    if let Some(sol_path) = solidity_path {
        if F::PRIME_ID != PrimeId::Bn254 {
            return Err(anyhow::anyhow!("--solidity is only supported with BN254"));
        }
        let cache_dir = crate::cache_dir();
        let cs_bn254 = unsafe {
            &*(&cs as *const constraints::r1cs::ConstraintSystem<F>
                as *const constraints::r1cs::ConstraintSystem<memory::Bn254Fr>)
        };
        let vk = proving::groth16_bn254::setup_vk_only(cs_bn254, &cache_dir, key_source)
            .map_err(|e| anyhow::anyhow!("Groth16 setup failed: {e}"))?;
        let sol_source = proving::solidity::generate_solidity_verifier(&vk);
        fs::write(sol_path, &sol_source).with_context(|| format!("cannot write {sol_path}"))?;
        if verbose {
            eprintln!(
                "    Wrote {} {}",
                style.bold(sol_path),
                style.dim("(Solidity Groth16 verifier)")
            );
        }
    }

    let final_constraints = cs.num_constraints();
    Ok((
        generator.map(|generator| ReusableProver::new(cs, prime_id, generator, prepared_key)),
        final_constraints,
    ))
}

fn stage_mem_str() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = fs::read_to_string("/proc/self/status") {
            let mut rss = 0u64;
            let mut hwm = 0u64;
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    rss = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                    hwm = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                }
            }
            return format!(
                "rss={:.1} MiB hwm={:.1} MiB",
                rss as f64 / 1024.0,
                hwm as f64 / 1024.0
            );
        }
    }
    String::new()
}

fn path_stem(path: &str) -> &std::path::Path {
    std::path::Path::new(path)
        .parent()
        .unwrap_or(std::path::Path::new("."))
}

/// Return freed allocator pages to the OS between memory-heavy pipeline phases
/// (after dropping the Lysis interner + `lc_map`, after dropping O1's cluster
/// and `substitution_map` working set, and after dropping `SlotEnv`).
///
/// The `ach` binary installs `tikv_jemallocator::Jemalloc` (`_rjem_` symbol
/// prefix) on non-MSVC targets; calling glibc `malloc_trim(0)` was a no-op
/// under jemalloc, leaving hundreds of MiB of dirty extents and per-thread
/// Rayon `tcache` slabs resident across stages. Here we flush every Rayon
/// worker `tcache`, flush the main thread's `tcache`, and purge all jemalloc
/// arenas (`MALLCTL_ARENAS_ALL = 4096`), plus tighten dirty/muzzy decay to
/// 500 ms once on large circuits (`>= 100k` constraints/wires).
fn trim_allocator_if_large(scale_hint: usize) {
    if scale_hint < 100_000 {
        return;
    }
    #[cfg(not(target_env = "msvc"))]
    {
        use std::ffi::c_char;
        use std::sync::Once;

        unsafe extern "C" {
            fn _rjem_mallctl(
                name: *const c_char,
                oldp: *mut std::ffi::c_void,
                oldlenp: *mut usize,
                newp: *mut std::ffi::c_void,
                newlen: usize,
            ) -> i32;
        }

        static TUNE_DECAY: Once = Once::new();
        TUNE_DECAY.call_once(|| {
            let mut decay_ms: isize = 500;
            let len = std::mem::size_of::<isize>();
            unsafe {
                let _ = _rjem_mallctl(
                    c"arenas.dirty_decay_ms".as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    (&raw mut decay_ms).cast(),
                    len,
                );
                let _ = _rjem_mallctl(
                    c"arenas.muzzy_decay_ms".as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    (&raw mut decay_ms).cast(),
                    len,
                );
            }
        });

        let flush_tcache = || unsafe {
            let _ = _rjem_mallctl(
                c"thread.tcache.flush".as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            );
        };

        if rayon::current_num_threads() > 1 {
            rayon::broadcast(|_| flush_tcache());
        }
        flush_tcache();

        // `arena.4096.purge` = `MALLCTL_ARENAS_ALL`: purge all dirty pages across
        // every jemalloc arena back to the OS immediately.
        unsafe {
            let _ = _rjem_mallctl(
                c"arena.4096.purge".as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            );
        }
    }
}
