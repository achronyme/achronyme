use std::collections::HashMap;

use lysis::InterningSink;
use memory::FieldBackend;

use ir_core::{IrProgram, SlotCatalog, SsaVar};

use crate::lysis_materialize::materialize_interner_with_catalog;

use super::lowering::ssa_watermark;

/// Side-data carried alongside a populated [`InterningSink<F>`] when
/// the lifter splits the pipeline at the post-execute boundary.
///
/// The metadata maps (`var_names`, `var_types`, `input_spans`) are
/// populated only on the internal reassembly path behind
/// [`ProveIR::instantiate`]. The streaming entry point
/// ([`ProveIR::instantiate_sink`]) leaves them empty — the streaming
/// consumer drains the sink into a constraint backend that does not
/// consume semantic metadata, so keeping the maps alive across the
/// executor run would waste peak resident footprint on multi-million-
/// variable circuits.
///
/// [`ProveIR::instantiate`]: crate::ProveIR::instantiate
/// [`ProveIR::instantiate_sink`]: crate::ProveIR::instantiate_sink
pub struct LysisSinkBundle<F: FieldBackend> {
    pub sink: InterningSink<F>,
    pub next_var: u64,
    pub var_names: HashMap<SsaVar, String>,
    pub var_types: HashMap<SsaVar, ir_core::IrType>,
    pub input_spans: HashMap<String, diagnostics::SpanRange>,
    /// Populated on slotted proving paths
    /// (`instantiate_sink(.., slotted = true)` on an all-Plain walk) to
    /// resolve `SideEffect::InputSlot(SlotId)` back to component signal
    /// names on demand and drive zero-string `SlottedWitnessEnv` hint
    /// replay.
    pub slot_catalog: Option<SlotCatalog>,
}

impl<F: FieldBackend> LysisSinkBundle<F> {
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
