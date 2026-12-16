//! Public entry points for ProveIR instantiation.
//!
//! One pipeline, two canonical entry points:
//!
//! **Streaming** — [`ProveIR::instantiate_sink`] returns a
//! [`LysisSinkBundle<F>`]: the populated interning sink, ready for
//! `ir::passes::fused::optimize_lean_sink{,_streaming}` and the R1CS
//! backend, without ever materializing a `Vec<Instruction<F>>`. All-
//! Plain walks intern directly (see [`direct_sink`]); a walk that emits
//! symbolic nodes (rolled loops, dynamic shifts, indexed effects)
//! re-runs through the extended-body cable (`ExtendedSink` → Walker →
//! bytecode → executor). The bundle carries no name / span metadata.
//!
//! **Materialized** — [`ProveIR::instantiate`] returns a flat
//! [`IrProgram<F>`] with `var_names` / `input_spans` preserved, for
//! consumers that inspect or print the program (`--dump-ir`,
//! `disassemble`, Plonkish, error diagnostics, tests).
//!
//! Both take an optional `output_names` set: for every public input
//! whose name appears in it, the element-level SSA vars are recorded in
//! [`Instantiator::output_pub_vars`] so that downstream `WitnessHint` /
//! `Let` nodes reuse the public wire instead of creating a duplicate
//! witness wire. This is exclusively for the Circom frontend, where
//! `signal output` signals must appear on the public R1CS boundary.
//! `None` and an empty set are equivalent.
//!
//! [`Instantiator::output_pub_vars`]: super::Instantiator

mod bundles;
mod direct_core;
#[cfg(test)]
mod direct_plain;
mod direct_sink;
mod errors;
mod lowering;
#[cfg(debug_assertions)]
mod profile;
mod walk;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_direct;

use std::collections::{HashMap, HashSet};

use memory::{FieldBackend, FieldElement};

use super::ExtendedSink;
use crate::error::ProveIrError;
use crate::extended::ExtendedInstruction;
use crate::extended_program::ExtendedIrProgram;
use crate::types::ProveIR;
use ir_core::IrProgram;

pub use bundles::LysisSinkBundle;
pub use errors::LysisInstantiateError;

use direct_sink::instantiate_direct_sink;
use lowering::{lower_extended_through_lysis, lower_extended_to_sink};
use walk::{assemble_extended, run_walk};

/// `Some(empty)` and `None` select the same walk: no public-output
/// projection.
fn normalize_outputs(output_names: Option<&HashSet<String>>) -> Option<&HashSet<String>> {
    output_names.filter(|names| !names.is_empty())
}

impl ProveIR {
    /// Run the instantiate walk into an [`ExtendedSink`] and assemble
    /// the [`ExtendedIrProgram<F>`] the Lysis lifter consumes.
    /// Compile-time-known loops emit a single
    /// `ExtendedInstruction::LoopUnroll` carrying the body once with
    /// `iter_var` bound symbolically; the Walker replays the body
    /// per-iteration.
    ///
    /// `lean == true` skips the name / input-span side-channels (the
    /// returned program's metadata maps are empty); type propagation
    /// still works during emission because the lean sink keeps a dense
    /// transient type table behind `set_type` / `get_type` and drops it
    /// at the boundary. The streaming path uses it so three multi-
    /// million-entry maps that would only be freed are never built.
    pub(crate) fn instantiate_extended_inner<F: FieldBackend>(
        &self,
        captures: &HashMap<String, FieldElement<F>>,
        output_names: Option<&HashSet<String>>,
        lean: bool,
    ) -> Result<ExtendedIrProgram<F>, ProveIrError> {
        let mut body: Vec<ExtendedInstruction<F>> = Vec::new();
        let mut metadata = IrProgram::<F>::new();
        let sink = if lean {
            ExtendedSink::new_lean(&mut body, &mut metadata)
        } else {
            ExtendedSink::new(&mut body, &mut metadata)
        };
        run_walk(
            self,
            captures,
            Box::new(sink),
            normalize_outputs(output_names),
        )?;
        Ok(assemble_extended(body, metadata))
    }

    /// **Streaming entry point.** Instantiate this template into a
    /// populated [`LysisSinkBundle<F>`] without materializing an
    /// `IrProgram`.
    ///
    /// All-Plain walks (every circom-frontend body) intern directly,
    /// skipping the extended-body Vec and the Walker → bytecode →
    /// executor cable. With `slotted == true` that direct walk emits
    /// compact `SlotId(u32)` handles backed by a run-coalesced
    /// [`ir_core::SlotCatalog`] (returned in `slot_catalog`) instead of
    /// allocating one mangled component-signal `String` per input.
    ///
    /// A walk that emits symbolic nodes falls back to the extended-body
    /// cable; the fallback bundle always has `slot_catalog: None`, so
    /// callers must handle both shapes regardless of `slotted`.
    ///
    /// The bundle's metadata maps are empty and its `next_var` is the
    /// walk counter — materializing consumers must apply the
    /// `ssa_watermark(..).max(next_var)` reassembly formula
    /// ([`LysisSinkBundle::into_program`] does).
    ///
    /// `output_names`: `None` and `Some(empty)` are equivalent.
    pub fn instantiate_sink<F: FieldBackend>(
        &self,
        captures: &HashMap<String, FieldElement<F>>,
        output_names: Option<&HashSet<String>>,
        slotted: bool,
    ) -> Result<LysisSinkBundle<F>, LysisInstantiateError> {
        let output_names = normalize_outputs(output_names);
        if let Some((sink, next_var, slot_catalog)) =
            instantiate_direct_sink::<F>(self, captures, output_names, slotted)?
        {
            return Ok(LysisSinkBundle {
                sink,
                next_var,
                var_names: HashMap::new(),
                var_types: HashMap::new(),
                input_spans: HashMap::new(),
                slot_catalog,
            });
        }
        let extended = self.instantiate_extended_inner::<F>(captures, output_names, true)?;
        lower_extended_to_sink(extended, false)
    }

    /// **Materialized entry point.** Instantiate this template through
    /// the `ExtendedInstruction` schema, then lower through Lysis
    /// (Walker → InterningSink → materialize) to a flat
    /// [`IrProgram<F>`].
    ///
    /// `var_names` and `input_spans` are preserved for diagnostics and
    /// printing; `var_types` is dropped at the Lysis boundary (the
    /// interner renumbers SSA vars, so pre-interner type tags would be
    /// stale). The instruction stream is identical to materializing
    /// [`Self::instantiate_sink`]'s bundle.
    ///
    /// `output_names`: `None` and `Some(empty)` are equivalent.
    pub fn instantiate<F: FieldBackend>(
        &self,
        captures: &HashMap<String, FieldElement<F>>,
        output_names: Option<&HashSet<String>>,
    ) -> Result<IrProgram<F>, LysisInstantiateError> {
        let extended = self.instantiate_extended_inner::<F>(captures, output_names, false)?;
        lower_extended_through_lysis(extended)
    }
}
