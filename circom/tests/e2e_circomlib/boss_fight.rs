use super::*;

/// secp256k1 ECDSA signature verification — boss-fight constraint
/// measurement against `0xPARC/circom-ecdsa`.
///
/// Tree-of-bigint emulation that does **not** route through
/// Num2Bits → CompConstant chains; the `proven_boolean`
/// cross-template lever that drives the Pointbits-derived advantage
/// in EdDSAVerifier should not fire here. This gate measures
/// whether achronyme reaches parity (or beats) circom on a circuit
/// shape the existing benchmark templates don't exercise: bigint
/// register arithmetic over secp256k1's 256-bit field emulated via
/// 4 × u64 limbs (n=64 bits/register, k=4 registers).
///
/// circom 2.2.3 baseline:
///   --O1: 1,640,623 constraints (~25 s on a modern desktop)
///   --O2: 1,508,904 constraints (~78 s) — DEDUCE only saves 8 %
///         because most constraints are bigint quadratic.
///
/// Heavy enough that `#[ignore]` — run with
/// `cargo test --release ecdsa_verify_boss_fight -- --ignored
/// --nocapture` to capture wall-clock + constraint shape.
#[test]
#[ignore = "ECDSAVerify(64, 4) is the heaviest probe in this file (>1.5M post-O1 constraints, multi-GB peak RSS). It drives the canonical streaming R1CS pipeline — slotted `instantiate_sink` -> `fused::optimize_lean_sink_streaming` -> `R1CSCompiler::compile_fused_stream` over the compact constraint pool -> `optimize_r1cs_and_compact` — the same path `ach circom` takes by default. Run with --ignored only."]
fn ecdsa_verify_boss_fight() {
    use std::time::Instant;

    fn boss_mem_kib() -> Option<(u64, u64)> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let mut rss = None;
        let mut vmsize = None;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = rest.split_whitespace().next()?.parse::<u64>().ok();
            } else if let Some(rest) = line.strip_prefix("VmSize:") {
                vmsize = rest.split_whitespace().next()?.parse::<u64>().ok();
            }
        }
        Some((rss?, vmsize?))
    }

    /// Per-stage memory / R1CS shape trace, enabled with
    /// `ACH_BOSS_TRACE_STAGES=1`.
    fn boss_trace(stage: &str, rc: Option<&R1CSCompiler<Bn254Fr>>) {
        if std::env::var("ACH_BOSS_TRACE_STAGES").as_deref() != Ok("1") {
            return;
        }
        let (rss_kib, vmsize_kib) = boss_mem_kib().unwrap_or((0, 0));
        match rc {
            Some(rc) => eprintln!(
                "[ECDSAVerify] [stage {stage:<12}] rss_kib={rss_kib:<10} vmsize_kib={vmsize_kib:<10} constraints={} vars={} witness_ops={}",
                rc.cs.num_constraints(),
                rc.cs.num_variables(),
                rc.witness_ops.len(),
            ),
            None => eprintln!(
                "[ECDSAVerify] [stage {stage:<12}] rss_kib={rss_kib:<10} vmsize_kib={vmsize_kib:<10}"
            ),
        }
    }

    fn boss_trace_r1cs_kind_profile() {
        if !zkc::r1cs_backend::r1cs_kind_profile_enabled() {
            return;
        }
        let snapshot = zkc::r1cs_backend::snapshot_r1cs_kind_profile();
        for (label, entry) in snapshot.labels.iter().zip(snapshot.entries.iter()) {
            if entry.instructions == 0 && entry.constraints == 0 {
                continue;
            }
            let per_inst = if entry.instructions == 0 {
                0.0
            } else {
                entry.constraints as f64 / entry.instructions as f64
            };
            eprintln!(
                "[ECDSAVerify] [r1cs-kind] {label:<12} instructions={} constraints={} per_inst={per_inst:.3}",
                entry.instructions,
                entry.constraints,
            );
        }
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let path = manifest_dir.join("test/circomlib/ecdsa_verify_test.circom");
    let lib_dirs = vec![manifest_dir.join("test/circomlib")];

    let total = Instant::now();

    let t0 = Instant::now();
    let result = circom::compile_file(&path, &lib_dirs)
        .unwrap_or_else(|e| panic!("ECDSAVerify compile failed: {e}"));
    eprintln!("[ECDSAVerify] [compile]      {:?}", t0.elapsed());

    let fe_captures: HashMap<String, FieldElement<Bn254Fr>> = result
        .capture_values
        .iter()
        .map(|(k, v)| (k.clone(), FieldElement::<Bn254Fr>::from_u64(*v)))
        .collect();

    // Canonical streaming pipeline — the one `ach circom` runs by
    // default for optimized R1CS:
    //
    // 1. `instantiate_sink(.., slotted = true)`: the all-Plain walk
    //    interns directly, and internal component signals are compact
    //    `SlotId`s backed by a run-coalesced `SlotCatalog` instead of
    //    one heap `String` each.
    // 2. `optimize_lean_sink_streaming`: the pass pipeline runs against
    //    the interner's emission events; neither the unoptimized nor the
    //    post-optimize `Vec<Instruction<F>>` is ever allocated.
    // 3. `compile_fused_stream`: the stream drains straight into the
    //    R1CS backend (compact input bindings + compact constraint
    //    pool), then O1 runs with in-place wire compaction.
    let t1 = Instant::now();
    let bundle = result
        .prove_ir
        .instantiate_sink(&fe_captures, Some(&result.output_names), true)
        .unwrap_or_else(|e| panic!("ECDSAVerify instantiate_sink failed: {e}"));
    assert!(
        bundle.slot_catalog.is_some(),
        "ECDSAVerify is an all-Plain walk: the slotted direct path must serve it"
    );
    eprintln!("[ECDSAVerify] [instantiate_sink] {:?}", t1.elapsed());
    boss_trace("instantiate", None);

    let t2 = Instant::now();
    let outcome = ir::passes::fused::optimize_lean_sink_streaming(bundle);
    eprintln!(
        "[ECDSAVerify] [fused optimize] {:?}  ir_before={} ir_after={} fallback={}",
        t2.elapsed(),
        outcome.stats.total_before,
        outcome.stats.total_after,
        outcome.used_fallback,
    );
    boss_trace("optimize", None);
    let stream = outcome.stream;
    let slot_catalog = outcome.slot_catalog;
    let proven_dense = outcome
        .proven_booleans
        .unwrap_or_else(|| stream.compute_proven_boolean_dense());

    // `ACH_BOSS_COUNT_ONLY=1`: report the post-optimize IR shape straight
    // off the stream (no materialization, no R1CS emission) and stop.
    let count_only_on = std::env::var("ACH_BOSS_COUNT_ONLY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if count_only_on {
        let stats =
            ir::stats::CircuitStats::from_fused_stream(&stream, &proven_dense, Some("ECDSAVerify"));
        eprintln!("[ECDSAVerify] [count-only]\n{stats}");
        eprintln!("[ECDSAVerify] [total]        {:?}", total.elapsed());
        return;
    }

    if zkc::r1cs_backend::r1cs_kind_profile_enabled() {
        zkc::r1cs_backend::reset_r1cs_kind_profile();
    }
    let t3 = Instant::now();
    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.enable_compact_input_bindings();
    rc.cs.enable_compact_pool();
    rc.set_proven_boolean_dense(proven_dense);
    rc.compile_fused_stream(stream, slot_catalog)
        .unwrap_or_else(|e| panic!("ECDSAVerify R1CS compile: {e}"));
    rc.release_emission_state();
    let pre_o1 = rc.cs.num_constraints();
    eprintln!(
        "[ECDSAVerify] [r1cs build done] {:?}  constraints={pre_o1}",
        t3.elapsed(),
    );
    boss_trace("r1cs", Some(&rc));
    boss_trace_r1cs_kind_profile();

    let t4 = Instant::now();
    let (_wire_gather, stats) = rc.optimize_r1cs_and_compact();
    let post_o1 = rc.cs.num_constraints();
    eprintln!(
        "[ECDSAVerify] [r1cs O1]      {:?}  constraints={post_o1}  vars_eliminated={}  rounds={}",
        t4.elapsed(),
        stats.variables_eliminated,
        stats.rounds,
    );
    boss_trace("o1", Some(&rc));

    eprintln!("[ECDSAVerify] [total]        {:?}", total.elapsed());
    eprintln!("[ECDSAVerify] [circom 2.2.3 baseline]  --O1 1,640,623, --O2 1,508,904");
    eprintln!(
        "[ECDSAVerify] [Δ vs circom O2]  {:+} constraints ({:+.2}%)",
        post_o1 as i64 - 1_508_904,
        (post_o1 as f64 / 1_508_904.0 - 1.0) * 100.0
    );
}
