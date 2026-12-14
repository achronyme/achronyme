use constraints::r1cs::Variable;
use memory::{FieldBackend, FieldElement};

use super::WitnessError;

// ============================================================================
// Artik dispatch
// ============================================================================

/// Decode + execute an Artik program, reading `inputs` from the
/// witness vector and writing one field element per `outputs` slot, reusing
/// caller-owned `signal_buf` and `slot_buf` across calls to avoid per-invocation
/// heap churn.
///
/// When `memo` is provided, an identical `(program, inputs)` already seen
/// in the same proof — e.g. by the off-circuit hint walk that runs before
/// the R1CS witness fill — is served from the cache instead of being
/// re-executed. The written values are identical either way: a cache hit
/// only occurs on a bit-identical `(program, inputs)`, so the cached
/// outputs match a fresh execution.
pub(crate) fn dispatch_artik_call_with_scratch<F: FieldBackend>(
    outputs: &[Variable],
    inputs: &[Variable],
    program_bytes: &[u8],
    witness: &mut [FieldElement<F>],
    memo: Option<&mut artik::ArtikMemo<F>>,
    signal_buf: &mut Vec<FieldElement<F>>,
    slot_buf: &mut Vec<FieldElement<F>>,
) -> Result<(), WitnessError> {
    let primary = outputs.first().map(|v| v.index()).unwrap_or(0);

    signal_buf.clear();
    signal_buf.extend(inputs.iter().map(|v| witness[v.index()]));
    slot_buf.clear();
    slot_buf.resize(outputs.len(), FieldElement::<F>::zero());

    match memo {
        Some(m) => m.run(program_bytes, signal_buf, slot_buf),
        None => artik::execute_into(program_bytes, signal_buf, slot_buf),
    }
    .map_err(|e| WitnessError::ArtikCallFailed {
        primary_output: primary,
        reason: format!("{e:?}"),
    })?;

    for (v, val) in outputs.iter().zip(slot_buf.iter()) {
        witness[v.index()] = *val;
    }
    Ok(())
}
