//! The [`InstrSink`] adapter and entry point for the direct interning
//! path. The per-instruction mirror lives in [`super::direct_core`]
//! and the symbolic replay in [`super::direct_symbolic`]; this module
//! owns the walk-facing surface: the sink that feeds top-level
//! emissions straight into the interner and buffers symbolic loop
//! bodies for replay, and the entry `ProveIR::instantiate_sink` calls.

use std::collections::{HashMap, HashSet};

use diagnostics::SpanRange;
use lysis::InterningSink;
use memory::{FieldBackend, FieldElement};

use ir_core::{Instruction, IrType, SlotCatalog, SlotId, SsaVar, Visibility};

use crate::extended::{IndexedEffectKind, ShiftDirection};
use crate::lysis_roundtrip::RoundTripError;
use crate::types::ProveIR;

use super::super::InstrSink;
use super::direct_core::DirectInternState;
use super::direct_symbolic::DirectOp;
use super::errors::LysisInstantiateError;
use super::walk::run_walk_with_catalog;

/// [`InstrSink`] that feeds the instantiate walk straight into an
/// interner. Borrows entry-owned state (the `ExtendedSink` pattern)
/// so the entry function inspects the error after `run_walk` consumed
/// the box.
pub(super) struct InterningDirectSink<'a, F: FieldBackend> {
    state: &'a mut DirectInternState,
    interner: &'a mut InterningSink<F>,
    next_var: &'a mut u64,
    /// One buffer per open symbolic loop, innermost last. Empty on the
    /// top-level walk, where every emission interns immediately.
    loop_frames: Vec<Vec<DirectOp<F>>>,
    /// Dense transient type table — same lean behavior as
    /// `ExtendedSink::new_lean`, so the ternary type-propagation in
    /// the emitters reads identical answers and the walk emits the
    /// identical instruction stream.
    lean_types: Vec<Option<IrType>>,
}

impl<'a, F: FieldBackend> InterningDirectSink<'a, F> {
    pub(super) fn new(
        state: &'a mut DirectInternState,
        interner: &'a mut InterningSink<F>,
        next_var: &'a mut u64,
    ) -> Self {
        Self {
            state,
            interner,
            next_var,
            loop_frames: Vec::new(),
            lean_types: Vec::new(),
        }
    }
}

impl<'a, F: FieldBackend> InstrSink<F> for InterningDirectSink<'a, F> {
    fn fresh_var(&mut self) -> SsaVar {
        let v = SsaVar(*self.next_var);
        *self.next_var += 1;
        v
    }

    fn push_inst(&mut self, inst: Instruction<F>, _span: Option<&SpanRange>) -> SsaVar {
        let var = inst.result_var();
        match self.loop_frames.last_mut() {
            Some(frame) => frame.push(DirectOp::Plain(inst)),
            None => self.state.feed_plain(self.interner, inst),
        }
        var
    }

    fn push_input_slot(&mut self, result: SsaVar, slot: SlotId, visibility: Visibility) -> SsaVar {
        match self.loop_frames.last_mut() {
            Some(frame) => frame.push(DirectOp::InputSlot {
                result,
                slot,
                visibility,
            }),
            None => self
                .state
                .feed_input_slot(self.interner, result, slot, visibility),
        }
        result
    }

    fn set_name(&mut self, _var: SsaVar, _name: String) {}

    fn keeps_metadata(&self) -> bool {
        false
    }

    fn set_type(&mut self, var: SsaVar, ty: IrType) {
        let idx = var.0 as usize;
        if idx >= self.lean_types.len() {
            self.lean_types.resize(idx + 1, None);
        }
        self.lean_types[idx] = Some(ty);
    }

    fn get_type(&self, var: SsaVar) -> Option<IrType> {
        self.lean_types.get(var.0 as usize).copied().flatten()
    }

    fn set_input_span(&mut self, _name: String, _span: SpanRange) {}

    fn next_var(&self) -> u64 {
        *self.next_var
    }

    fn begin_symbolic_loop(&mut self) {
        self.loop_frames.push(Vec::new());
    }

    fn finish_symbolic_loop(&mut self, iter_var: SsaVar, start: i64, end: i64) {
        let body = self
            .loop_frames
            .pop()
            .expect("finish_symbolic_loop without matching begin_symbolic_loop");
        match self.loop_frames.last_mut() {
            Some(outer) => outer.push(DirectOp::LoopUnroll {
                iter_var,
                start,
                end,
                body,
            }),
            // Outermost loop closed: replay it now. A walk that already
            // failed has nothing left to intern.
            None => {
                if !self.state.has_error() {
                    self.state
                        .feed_loop_unroll(self.interner, iter_var, start, end, &body);
                }
            }
        }
    }

    fn push_symbolic_indexed_effect(
        &mut self,
        kind: IndexedEffectKind,
        array_slots: Vec<SsaVar>,
        index_var: SsaVar,
        value_var: Option<SsaVar>,
        _span: Option<SpanRange>,
    ) {
        match self.loop_frames.last_mut() {
            Some(frame) => frame.push(DirectOp::SymbolicIndexedEffect {
                kind,
                array_slots,
                index_var,
                value_var,
            }),
            None => self.state.feed_symbolic_indexed_effect(
                self.interner,
                kind,
                &array_slots,
                index_var,
                value_var,
            ),
        }
    }

    fn push_symbolic_array_read(
        &mut self,
        result_var: SsaVar,
        array_slots: Vec<SsaVar>,
        index_var: SsaVar,
        _span: Option<SpanRange>,
    ) {
        match self.loop_frames.last_mut() {
            Some(frame) => frame.push(DirectOp::SymbolicArrayRead {
                result_var,
                array_slots,
                index_var,
            }),
            None => self.state.feed_symbolic_array_read(
                self.interner,
                result_var,
                &array_slots,
                index_var,
            ),
        }
    }

    fn push_symbolic_shift(
        &mut self,
        result_var: SsaVar,
        operand_var: SsaVar,
        shift_var: SsaVar,
        num_bits: u32,
        direction: ShiftDirection,
        _span: Option<SpanRange>,
    ) {
        match self.loop_frames.last_mut() {
            Some(frame) => frame.push(DirectOp::SymbolicShift {
                result_var,
                operand_var,
                shift_var,
                num_bits,
                direction,
            }),
            None => self.state.feed_symbolic_shift(
                self.interner,
                result_var,
                operand_var,
                shift_var,
                num_bits,
                direction,
            ),
        }
    }
}

/// Run the instantiate walk straight into an eager interner and hand
/// back the still-populated sink plus the walk's SSA counter. Symbolic
/// loops are buffered and replayed per iteration, so the walk always
/// completes in a single pass.
///
/// With `use_slot_catalog == true` the walk allocates compact
/// `SlotId(u32)` handles in a run-coalesced [`SlotCatalog`] instead of
/// formatting one mangled component `String` per input, and the
/// catalog is returned as the third tuple element (`None` otherwise).
///
/// The returned counter is the *walk* watermark, not the final
/// `next_var`: consumers that materialize must still take
/// `ssa_watermark(instructions).max(counter)`, exactly like the
/// extended cable's reassembly does with its bundle counter.
pub(super) fn instantiate_direct_sink<F: FieldBackend>(
    prove_ir: &ProveIR,
    captures: &HashMap<String, FieldElement<F>>,
    output_names: Option<&HashSet<String>>,
    use_slot_catalog: bool,
) -> Result<DirectSinkOutput<F>, LysisInstantiateError> {
    let mut interner = InterningSink::<F>::without_span_tracking();
    let mut state = DirectInternState::new();
    let mut next_var = 0u64;
    let catalog = {
        let sink = InterningDirectSink::new(&mut state, &mut interner, &mut next_var);
        run_walk_with_catalog::<F>(
            prove_ir,
            captures,
            Box::new(sink),
            output_names,
            use_slot_catalog,
        )?
    };
    if let Some(err) = state.take_error() {
        return Err(LysisInstantiateError::from(RoundTripError::Walk(err)));
    }
    debug_assert_eq!(
        catalog.is_some(),
        use_slot_catalog,
        "the walk returns a SlotCatalog exactly when one was requested"
    );
    Ok((interner, next_var, catalog))
}

/// `(sink, walk counter, slot catalog)` — see [`instantiate_direct_sink`].
pub(super) type DirectSinkOutput<F> = (InterningSink<F>, u64, Option<SlotCatalog>);
