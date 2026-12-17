//! Public entry points for ProveIR instantiation.
//!
//! One pipeline, two canonical entry points, both a single walk that
//! interns directly (see [`direct_sink`]): Plain emissions go straight
//! to the interner, and symbolic loops (with their dynamic shifts /
//! indexed reads and effects) are buffered and replayed per iteration.
//!
//! **Streaming** — [`ProveIR::instantiate_sink`] returns a
//! [`SinkBundle<F>`]: the populated interning sink, ready for
//! `ir::passes::fused::optimize_lean_sink{,_streaming}` and the R1CS
//! backend, without ever materializing a `Vec<Instruction<F>>`. The
//! bundle carries no name / span metadata.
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
mod direct_sink;
mod direct_symbolic;
mod errors;
mod walk;

#[cfg(test)]
mod golden;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_direct;
#[cfg(test)]
mod tests_loop_carry;
#[cfg(test)]
mod tests_symbolic;

use std::collections::{HashMap, HashSet};

use memory::{FieldBackend, FieldElement};

use crate::types::ProveIR;
use ir_core::IrProgram;

pub use bundles::SinkBundle;
pub use errors::{DirectLowerError, InstantiateError};

use direct_sink::instantiate_direct_sink;

/// `Some(empty)` and `None` select the same walk: no public-output
/// projection.
fn normalize_outputs(output_names: Option<&HashSet<String>>) -> Option<&HashSet<String>> {
    output_names.filter(|names| !names.is_empty())
}

impl ProveIR {
    /// Run the instantiate walk into an `ExtendedSink` and assemble
    /// the rolled [`ExtendedIrProgram<F>`]: compile-time-known loops
    /// appear as a single `ExtendedInstruction::LoopUnroll` carrying
    /// the body once with `iter_var` bound symbolically. Test-support
    /// window onto the walk's pre-interner shape (and its `var_types`);
    /// production entry points intern directly.
    ///
    /// `lean == true` skips the name / input-span side-channels (the
    /// returned program's metadata maps are empty); type propagation
    /// still works during emission because the lean sink keeps a dense
    /// transient type table behind `set_type` / `get_type`.
    ///
    /// [`ExtendedIrProgram<F>`]: crate::extended_program::ExtendedIrProgram
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn instantiate_extended_inner<F: FieldBackend>(
        &self,
        captures: &HashMap<String, FieldElement<F>>,
        output_names: Option<&HashSet<String>>,
        lean: bool,
    ) -> Result<crate::extended_program::ExtendedIrProgram<F>, crate::error::ProveIrError> {
        use super::ExtendedSink;
        use crate::extended::ExtendedInstruction;

        let mut body: Vec<ExtendedInstruction<F>> = Vec::new();
        let mut metadata = IrProgram::<F>::new();
        let sink = if lean {
            ExtendedSink::new_lean(&mut body, &mut metadata)
        } else {
            ExtendedSink::new(&mut body, &mut metadata)
        };
        walk::run_walk(
            self,
            captures,
            Box::new(sink),
            normalize_outputs(output_names),
            false,
        )?;
        Ok(walk::assemble_extended(body, metadata))
    }

    /// **Streaming entry point.** Instantiate this template into a
    /// populated [`SinkBundle<F>`] without materializing an
    /// `IrProgram`.
    ///
    /// Symbolic loops are replayed per iteration inside the same pass.
    /// With `slotted == true` the walk emits compact `SlotId(u32)`
    /// handles backed by a run-coalesced [`ir_core::SlotCatalog`]
    /// instead of allocating one mangled component-signal `String` per
    /// input, and `slot_catalog` is `Some` exactly when `slotted` is.
    ///
    /// The bundle's metadata maps are empty and its `next_var` is the
    /// walk counter — materializing consumers must apply the
    /// `ssa_watermark(..).max(next_var)` reassembly formula
    /// ([`SinkBundle::into_program`] does).
    ///
    /// `output_names`: `None` and `Some(empty)` are equivalent.
    pub fn instantiate_sink<F: FieldBackend>(
        &self,
        captures: &HashMap<String, FieldElement<F>>,
        output_names: Option<&HashSet<String>>,
        slotted: bool,
    ) -> Result<SinkBundle<F>, InstantiateError> {
        instantiate_direct_sink::<F>(
            self,
            captures,
            normalize_outputs(output_names),
            slotted,
            false,
        )
    }

    /// **Materialized entry point.** Instantiate this template into a
    /// flat [`IrProgram<F>`].
    ///
    /// `var_names` and `input_spans` are preserved for diagnostics and
    /// printing; `var_types` is never attached (the interner renumbers
    /// SSA vars, so the walk's type tags would be stale). The
    /// instruction stream is identical to materializing
    /// [`Self::instantiate_sink`]'s bundle.
    ///
    /// `output_names`: `None` and `Some(empty)` are equivalent.
    pub fn instantiate<F: FieldBackend>(
        &self,
        captures: &HashMap<String, FieldElement<F>>,
        output_names: Option<&HashSet<String>>,
    ) -> Result<IrProgram<F>, InstantiateError> {
        Ok(instantiate_direct_sink::<F>(
            self,
            captures,
            normalize_outputs(output_names),
            false,
            true,
        )?
        .into_program())
    }
}
