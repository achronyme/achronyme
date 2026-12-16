use std::collections::HashMap;

use lysis::{execute, expected_family, InterningSink, LysisConfig};
use memory::FieldBackend;

use ir_core::IrProgram;

use crate::extended_program::ExtendedIrProgram;
use crate::lysis_lift::Walker;
use crate::lysis_roundtrip::RoundTripError;

use super::bundles::LysisSinkBundle;
use super::errors::LysisInstantiateError;
#[cfg(debug_assertions)]
use super::profile::trace_lysis_program_profile;

/// Parse a positive `usize` from an optional env-var value, falling
/// back to `default` when it is missing, zero, or not a number.
#[cfg(any(debug_assertions, test))]
pub(super) fn positive_usize_or_default(value: Option<&str>, default: usize) -> usize {
    value
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

/// Drive a populated [`ExtendedIrProgram<F>`] through Walker →
/// encode → decode → executor and return the still-populated
/// [`InterningSink<F>`] together with (optionally) the metadata maps.
/// The `IrProgram` reassembly path ([`lower_extended_through_lysis`])
/// is one consumer; a streaming-to-backend path that never
/// materializes `Vec<Instruction<F>>` is the other.
///
/// `keep_metadata` controls the fate of the four metadata maps that
/// arrived inside `extended`. The reassembly path passes `true` —
/// those maps then ride alongside the sink into the reassembled
/// `IrProgram`. The streaming path passes `false` — the maps drop
/// immediately on entry, before the Walker runs, so the
/// multi-hundred-megabyte hash tables they hold do not coexist with
/// the bytecode + sink + executor working set during the dominant
/// pre-execute window. The returned bundle still carries empty
/// `HashMap`s in the dropped slots so the field shape is stable for
/// callers that hold the bundle by value.
pub(crate) fn lower_extended_to_sink<F: FieldBackend>(
    extended: ExtendedIrProgram<F>,
    keep_metadata: bool,
) -> Result<LysisSinkBundle<F>, LysisInstantiateError> {
    let ExtendedIrProgram {
        body,
        next_var,
        var_names,
        var_types,
        input_spans,
    } = extended;
    let (var_names, var_types, input_spans) = if keep_metadata {
        // Post-Lysis SSA vars are renumbered by the interner, so pre-interner
        // `var_types` keys never match post-interner `SsaVar` IDs. Always drop
        // `var_types` at the Lysis boundary to prevent stale type tags from
        // colliding with unrelated post-interner wires.
        drop(var_types);
        (var_names, HashMap::new(), input_spans)
    } else {
        drop(var_names);
        drop(var_types);
        drop(input_spans);
        (HashMap::new(), HashMap::new(), HashMap::new())
    };
    let walker = Walker::<F>::new(expected_family::<F>());
    let bytecode = walker.lower(body).map_err(RoundTripError::Walk)?;

    // The wire-format encode → decode round-trip is a serialization-
    // correctness probe on the trusted internal-replay path,
    // structurally an identity on the walker's `Program<F>` output.
    // Skipping it releases the encoded `Vec<u8>` and the re-parsed
    // `Program<F>` — both alive alongside the walker output until
    // execute begins.
    // Release builds (`not(debug_assertions)`) always skip the
    // round-trip and the bytecode validator and never read the
    // environment. Debug/test builds keep the probe active unless
    // `LYSIS_SKIP_ROUNDTRIP=1` is set.
    #[cfg(debug_assertions)]
    let decoded = if std::env::var("LYSIS_SKIP_ROUNDTRIP").as_deref() == Ok("1") {
        bytecode
    } else {
        let bytes = lysis::encode(&bytecode);
        let decoded = lysis::decode::<F>(&bytes).map_err(RoundTripError::Lysis)?;
        lysis::bytecode::validate(&decoded, &LysisConfig::default())
            .map_err(RoundTripError::Lysis)?;
        decoded
    };
    #[cfg(not(debug_assertions))]
    let decoded = bytecode;

    #[cfg(debug_assertions)]
    if std::env::var("ACH_LYSIS_PROFILE").as_deref() == Ok("1") {
        trace_lysis_program_profile(&decoded);
    }

    // The materialized stream's only consumer here is
    // `materialize_interning_sink`, which discards the interner's
    // span channels — span accumulation is skipped to avoid one
    // `SpanList` per interned node on fully-unrolled circuits.
    //
    // In debug builds, `LYSIS_STREAMING_WINDOW` selects between two
    // storage strategies for the interner (release builds always use
    // the eager strategy and never read the environment). Unset (or "0") uses the eager strategy: the
    // pure-node table grows unbounded, full hash-consing applies, and
    // `materialize` replays an emission timeline at end. Set to a
    // positive integer N (e.g. 131072), the interner caps the pure
    // table at N entries with FIFO eviction, eternal `Const`-value
    // and `Mul(Const, Const)` tiers preserve long-range dedup for
    // those variant classes, and the materialized Vec is built
    // incrementally. The streaming strategy trades a small inflation
    // of the pre-`ir::passes::optimize` instruction count for the
    // elimination of the pure-node table, side-effect Vec, and
    // emission-timeline accumulators; post-O1 constraint count is
    // preserved exactly because `optimize` collapses the duplicate
    // instructions back to canonical form. Document new values
    // alongside `R1PP_ENABLED` in the workspace `CLAUDE.md`.
    #[cfg(debug_assertions)]
    let mut sink =
        match positive_usize_or_default(std::env::var("LYSIS_STREAMING_WINDOW").ok().as_deref(), 0)
        {
            0 => InterningSink::<F>::without_span_tracking(),
            window => {
                // `LYSIS_CHUNKED_OUTPUT=1` selects a per-chunk emission
                // buffer instead of a single doubling Vec. Same dedup
                // contract; the worst-case single allocation drops from
                // the next Vec doubling target (multi-gigabyte at the
                // boss-fight) to one chunk.
                if std::env::var("LYSIS_CHUNKED_OUTPUT").as_deref() == Ok("1") {
                    InterningSink::<F>::with_streaming_window_chunked(window)
                } else {
                    InterningSink::<F>::with_streaming_window(window)
                }
            }
        };
    #[cfg(not(debug_assertions))]
    let mut sink = InterningSink::<F>::without_span_tracking();
    execute(
        &decoded,
        &[],
        &LysisConfig::for_internal_replay(),
        &mut sink,
    )
    .map_err(RoundTripError::Lysis)?;

    Ok(LysisSinkBundle {
        sink,
        next_var,
        var_names,
        var_types,
        input_spans,
        slot_catalog: None,
    })
}

/// Reassembly path behind [`ProveIR::instantiate`]: lower through
/// Lysis keeping `var_names` / `input_spans`, then materialize. SSA
/// renumbering by the interner means the metadata maps may reference
/// vars that no longer appear in the output — downstream passes treat
/// missing entries gracefully (`Option<T>` returns).
///
/// [`ProveIR::instantiate`]: crate::ProveIR::instantiate
pub(super) fn lower_extended_through_lysis<F: FieldBackend>(
    extended: ExtendedIrProgram<F>,
) -> Result<IrProgram<F>, LysisInstantiateError> {
    let bundle = lower_extended_to_sink(extended, true)?;
    Ok(bundle.into_program())
}

/// Highest result-var index across `insts` plus 1. Mirrors the
/// helper in `lysis_roundtrip.rs`; copied to avoid making the
/// internal helper public.
pub(super) fn ssa_watermark<F: FieldBackend>(insts: &[ir_core::Instruction<F>]) -> u64 {
    let mut max: Option<u64> = None;
    let mut bump = |v: u64| match max {
        Some(m) if v <= m => {}
        _ => max = Some(v),
    };
    for inst in insts {
        bump(inst.result_var().0);
        for extra in inst.extra_result_vars() {
            bump(extra.0);
        }
    }
    max.map(|m| m + 1).unwrap_or(0)
}
