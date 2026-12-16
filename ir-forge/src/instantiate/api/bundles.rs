use std::collections::HashMap;

use memory::FieldBackend;

use ir_core::intern::{materialize_interner_with_catalog, InterningSink};
use ir_core::{Instruction, IrProgram, SlotCatalog, SsaVar};

/// A populated [`InterningSink<F>`] plus the side-data of the
/// instantiate walk that filled it.
///
/// `var_names` / `input_spans` are populated only on the materialized
/// path behind [`ProveIR::instantiate`]. The streaming entry point
/// ([`ProveIR::instantiate_sink`]) leaves them empty — the streaming
/// consumer drains the sink into a constraint backend that does not
/// consume semantic metadata, so building the maps would waste peak
/// resident footprint on multi-million-variable circuits. `var_types`
/// is empty on both paths: the interner renumbers SSA vars, so the
/// walk's type tags never apply to the output.
///
/// [`ProveIR::instantiate`]: crate::ProveIR::instantiate
/// [`ProveIR::instantiate_sink`]: crate::ProveIR::instantiate_sink
pub struct SinkBundle<F: FieldBackend> {
    pub sink: InterningSink<F>,
    pub next_var: u64,
    pub var_names: HashMap<SsaVar, String>,
    pub var_types: HashMap<SsaVar, ir_core::IrType>,
    pub input_spans: HashMap<String, diagnostics::SpanRange>,
    /// Populated on slotted proving paths
    /// (`instantiate_sink(.., slotted = true)`) to
    /// resolve `SideEffect::InputSlot(SlotId)` back to component signal
    /// names on demand and drive zero-string `SlottedWitnessEnv` hint
    /// replay.
    pub slot_catalog: Option<SlotCatalog>,
}

impl<F: FieldBackend> SinkBundle<F> {
    /// Materialize the bundle into a flat [`IrProgram<F>`]: the
    /// unoptimized instruction stream plus the
    /// `ssa_watermark(..).max(next_var)` watermark. `var_names` /
    /// `input_spans` carry over (empty on the streaming path);
    /// `var_types` is left empty — the interner renumbers SSA vars, so
    /// pre-interner type tags never apply to the output.
    ///
    /// Slotted bundles are resolved through their [`SlotCatalog`]:
    /// typed `InstructionKind::InputSlot` entries are formatted to their
    /// real signal name while literal root `Input` names (even ones like
    /// `__slot_0`) stay verbatim.
    pub fn into_program(self) -> IrProgram<F> {
        let instructions = materialize_interner_with_catalog(
            self.sink.into_interner(),
            self.slot_catalog.as_ref(),
        );
        let next_var = ssa_watermark(&instructions).max(self.next_var);
        let mut out = IrProgram::<F>::new();
        out.set_instructions(instructions);
        out.set_next_var(next_var);
        out.var_names = self.var_names;
        out.input_spans = self.input_spans;
        out
    }
}

/// Highest result-var index across `insts` plus 1.
pub(super) fn ssa_watermark<F: FieldBackend>(insts: &[Instruction<F>]) -> u64 {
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
