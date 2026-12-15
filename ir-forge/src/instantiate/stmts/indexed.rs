use std::borrow::Cow;

use memory::FieldBackend;

use super::super::{InstEnvValue, Instantiator};
use crate::error::ProveIrError;
use crate::extended::IndexedEffectKind;
use crate::types::*;
use ir_core::{Instruction, SsaVar, Visibility};

impl<'a, F: FieldBackend> Instantiator<'a, F> {
    /// Const-index `LetIndexed` handler. Mirrors the pre-Gap 1
    /// behaviour byte-for-byte: outputs go through AssertEq against
    /// the public wire; non-outputs lazily allocate the slot and
    /// shadow the env entry.
    pub(super) fn emit_let_indexed_const(
        &mut self,
        array: &str,
        idx: usize,
        value: &CircuitExpr,
    ) -> Result<(), ProveIrError> {
        let elem_name = super::super::utils::join_indexed(array, idx);

        if let Some(pub_var) = self.output_pub_var(&elem_name) {
            let v = self.emit_expr(value)?;
            let result = self.fresh_var();
            self.push_inst(Instruction::AssertEq {
                result,
                lhs: pub_var,
                rhs: v,
                message: None,
            });
        } else {
            let v = self.emit_expr(value)?;
            if self.keeps_metadata() {
                let full = self.qualify_full_name(&elem_name);
                self.set_name(v, full);
            }
            self.env_insert_local(Cow::Owned(elem_name), InstEnvValue::Scalar(v));
            self.ensure_array_slot(array, idx, v);
        }
        Ok(())
    }

    /// Const-index `WitnessHintIndexed` handler.
    pub(super) fn emit_witness_hint_indexed_const(
        &mut self,
        array: &str,
        idx: usize,
    ) -> Result<(), ProveIrError> {
        let elem_name = super::super::utils::join_indexed(array, idx);
        if self.output_pub_var(&elem_name).is_some() {
            // env already has the public wire — nothing to do.
        } else {
            let v = self.fresh_var();
            let comp_id = self.active_comp_id();
            if let Some(catalog) = self.slot_catalog.as_mut() {
                let slot = catalog.alloc_elem(comp_id, array, idx as u32);
                self.sink.push_input_slot(v, slot, Visibility::Witness);
            } else {
                let full = self.qualify_full_name(&elem_name);
                if self.keeps_metadata() {
                    self.set_name(v, full.clone());
                }
                self.push_inst(Instruction::Input {
                    result: v,
                    name: full,
                    visibility: Visibility::Witness,
                });
            }
            self.env_insert_local(Cow::Owned(elem_name), InstEnvValue::Scalar(v));
            self.ensure_array_slot(array, idx, v);
        }
        Ok(())
    }

    /// Symbolic-index `LetIndexed` — emits one
    /// [`ExtendedInstruction::SymbolicIndexedEffect`] carrying the
    /// resolved `array_slots` snapshot for the walker. Requires the
    /// surrounding `array` to be declared (so its slots are
    /// pre-allocated in env); errors if the array doesn't exist or
    /// is a scalar.
    pub(super) fn emit_let_indexed_symbolic(
        &mut self,
        array: &str,
        index_var: SsaVar,
        value: &CircuitExpr,
    ) -> Result<(), ProveIrError> {
        let array_slots = self.snapshot_array_slots(array)?;
        let value_var = self.emit_expr(value)?;
        let span = self.current_span.clone();
        self.sink.push_symbolic_indexed_effect(
            IndexedEffectKind::Let,
            array_slots,
            index_var,
            Some(value_var),
            span,
        );
        Ok(())
    }

    /// Symbolic-index `WitnessHintIndexed`. Same shape as
    /// [`emit_let_indexed_symbolic`] but with no value side.
    pub(super) fn emit_witness_hint_indexed_symbolic(
        &mut self,
        array: &str,
        index_var: SsaVar,
    ) -> Result<(), ProveIrError> {
        let array_slots = self.snapshot_array_slots(array)?;
        let span = self.current_span.clone();
        self.sink.push_symbolic_indexed_effect(
            IndexedEffectKind::WitnessHint,
            array_slots,
            index_var,
            None,
            span,
        );
        Ok(())
    }

    /// Snapshot the `Vec<SsaVar>` of slot wires for a declared array.
    /// Returns an error if `array` is missing or bound to a scalar.
    pub(in crate::instantiate) fn snapshot_array_slots(
        &self,
        array: &str,
    ) -> Result<Vec<SsaVar>, ProveIrError> {
        match self.env_get(array) {
            Some(InstEnvValue::Array(elems)) => Ok(elems.clone()),
            Some(InstEnvValue::Scalar(_)) => Err(ProveIrError::UnsupportedOperation {
                description: format!(
                    "symbolic indexed write into `{array}` but `{array}` is a scalar"
                ),
                span: None,
            }),
            None => Err(ProveIrError::UnsupportedOperation {
                description: format!(
                    "symbolic indexed write into `{array}` but the array is not declared in this scope"
                ),
                span: None,
            }),
        }
    }
}
