//! Direct interning of the four symbolic constructs — rolled loops,
//! symbolic array reads, symbolic indexed effects and symbolic shifts.
//!
//! [`super::direct_sink::InterningDirectSink`] buffers a symbolic
//! loop's body as [`DirectOp`]s and hands the outermost loop to
//! [`DirectInternState::feed_loop_unroll`], which replays the body
//! once per iteration with `iter_var` bound to a literal. The order of
//! `intern_pure` / `fresh_id` / `emit_effect` calls is load-bearing:
//! it fixes the `NodeId` numbering of the materialized stream.
//!
//! Symbolic indices / shift amounts resolve through an `i64`
//! const-prop table that is live **only during a replay**. Vars
//! defined before the loop resolve structurally through the interner
//! (`Const` / `Add` / `Sub` / `Mul` / `Neg` node keys), so an
//! all-Plain walk never pays for the table.

use memory::{FieldBackend, FieldElement};
use rustc_hash::FxHashSet;

use ir_core::intern::{InstructionKind, InterningSink, IrSink, NodeId, NodeKey};
use ir_core::{Instruction, SlotId, SsaVar, Visibility};

use crate::extended::{IndexedEffectKind, ShiftDirection};

use super::errors::DirectLowerError;

use super::direct_core::DirectInternState;

/// Width cap inherited from the retired bytecode VM's 255-register
/// frame: a loop body whose estimated cost (`reg_cost_of_op`) reaches
/// it counts as "too wide". The only remaining observable effect is
/// *when* `Const(1)` interns around an empty loop (see
/// [`DirectInternState::feed_loop_unroll`]); it is kept so the
/// `NodeId` numbering — and every pinned stream — stays bit-identical.
const FRAME_CAP: u32 = 255;
const FRAME_MARGIN: u32 = 0;
/// Threshold above which a `WitnessCall`'s outputs contribute no
/// cost to the width estimate above.
const MAX_WITNESS_OUTPUTS_INLINE: usize = 200;

/// Interner target of the direct path. Adds a read-only structural
/// probe on top of [`IrSink`] so pre-loop constants can be recovered
/// from the nodes they interned to.
pub(super) trait DirectTarget<F: FieldBackend>: IrSink<F> {
    /// Key of the pure node `id`, or `None` for opaque ids and for
    /// targets that cannot answer.
    fn pure_key(&self, _id: NodeId) -> Option<&NodeKey<F>> {
        None
    }
}

impl<F: FieldBackend> DirectTarget<F> for InterningSink<F> {
    fn pure_key(&self, id: NodeId) -> Option<&NodeKey<F>> {
        self.interner().pure_key_of(id)
    }
}

/// One buffered emission inside a symbolic loop body.
pub(super) enum DirectOp<F: FieldBackend> {
    Plain(Instruction<F>),
    InputSlot {
        result: SsaVar,
        slot: SlotId,
        visibility: Visibility,
    },
    LoopUnroll {
        iter_var: SsaVar,
        start: i64,
        end: i64,
        body: Vec<DirectOp<F>>,
    },
    SymbolicArrayRead {
        result_var: SsaVar,
        array_slots: Vec<SsaVar>,
        index_var: SsaVar,
    },
    SymbolicIndexedEffect {
        kind: IndexedEffectKind,
        array_slots: Vec<SsaVar>,
        index_var: SsaVar,
        value_var: Option<SsaVar>,
    },
    SymbolicShift {
        result_var: SsaVar,
        operand_var: SsaVar,
        shift_var: SsaVar,
        num_bits: u32,
        direction: ShiftDirection,
    },
}

/// Best-effort `FieldElement → i64`: `Some` only when the canonical
/// value fits a non-negative `i64`. Deliberately conservative.
pub(super) fn field_to_i64<F: FieldBackend>(value: &FieldElement<F>) -> Option<i64> {
    let limbs = value.to_canonical();
    if limbs[1] != 0 || limbs[2] != 0 || limbs[3] != 0 {
        return None;
    }
    i64::try_from(limbs[0]).ok()
}

fn body_has_symbolic_op<F: FieldBackend>(body: &[DirectOp<F>]) -> bool {
    body.iter().any(|op| match op {
        DirectOp::SymbolicIndexedEffect { .. }
        | DirectOp::SymbolicArrayRead { .. }
        | DirectOp::SymbolicShift { .. } => true,
        DirectOp::LoopUnroll { body, .. } => body_has_symbolic_op(body),
        DirectOp::Plain(_) | DirectOp::InputSlot { .. } => false,
    })
}

fn instruction_needs_one<F: FieldBackend>(inst: &Instruction<F>) -> bool {
    matches!(
        inst,
        Instruction::Not { .. }
            | Instruction::Assert { .. }
            | Instruction::IsNeq { .. }
            | Instruction::IsLe { .. }
            | Instruction::IsLeBounded { .. }
    )
}

fn body_needs_one_const<F: FieldBackend>(body: &[DirectOp<F>]) -> bool {
    body.iter().any(|op| match op {
        DirectOp::Plain(inst) => instruction_needs_one(inst),
        DirectOp::LoopUnroll { body, .. } => body_needs_one_const(body),
        DirectOp::InputSlot { .. }
        | DirectOp::SymbolicArrayRead { .. }
        | DirectOp::SymbolicIndexedEffect { .. }
        | DirectOp::SymbolicShift { .. } => false,
    })
}

fn reg_cost_of_instruction<F: FieldBackend>(inst: &Instruction<F>) -> u32 {
    match inst {
        Instruction::AssertEq { .. }
        | Instruction::Assert { .. }
        | Instruction::RangeCheck { .. } => 0,

        Instruction::Const { .. }
        | Instruction::Input { .. }
        | Instruction::Add { .. }
        | Instruction::Sub { .. }
        | Instruction::Mul { .. }
        | Instruction::Div { .. }
        | Instruction::Neg { .. }
        | Instruction::Not { .. }
        | Instruction::And { .. }
        | Instruction::Mux { .. }
        | Instruction::IsEq { .. }
        | Instruction::IsLt { .. }
        | Instruction::IsLtBounded { .. }
        | Instruction::PoseidonHash { .. }
        | Instruction::IntDiv { .. }
        | Instruction::IntMod { .. } => 1,

        Instruction::Or { .. } => 3,
        Instruction::IsNeq { .. } | Instruction::IsLe { .. } | Instruction::IsLeBounded { .. } => 2,

        Instruction::Decompose { num_bits, .. } => *num_bits,
        Instruction::WitnessCall(call) => {
            if call.outputs.len() > MAX_WITNESS_OUTPUTS_INLINE {
                0
            } else {
                call.outputs.len() as u32
            }
        }
    }
}

fn reg_cost_of_op<F: FieldBackend>(op: &DirectOp<F>) -> u32 {
    match op {
        DirectOp::Plain(inst) => reg_cost_of_instruction(inst),
        // The unslotted walk emits a `Plain(Input)` here.
        DirectOp::InputSlot { .. } => 1,
        DirectOp::LoopUnroll { body, .. } => body.iter().fold(1u32, |total, nested| {
            total.saturating_add(reg_cost_of_op(nested))
        }),
        DirectOp::SymbolicIndexedEffect { .. } => 2,
        DirectOp::SymbolicArrayRead { .. } => 0,
        DirectOp::SymbolicShift { num_bits, .. } => num_bits.saturating_mul(4).saturating_add(2),
    }
}

fn body_too_wide_for_rolled<F: FieldBackend>(body: &[DirectOp<F>]) -> bool {
    let mut total: u32 = 0;
    for op in body {
        total = total.saturating_add(reg_cost_of_op(op));
        if total.saturating_add(FRAME_MARGIN) >= FRAME_CAP {
            return true;
        }
    }
    false
}

/// Every SSA var `body` binds (recursively), nested loop iteration
/// vars included. Lazily synthesized `array_slots` targets are
/// deliberately absent: they must outlive the iteration that minted
/// them.
fn collect_defined<F: FieldBackend>(body: &[DirectOp<F>], out: &mut Vec<SsaVar>) {
    for op in body {
        match op {
            DirectOp::Plain(inst) => {
                out.push(inst.result_var());
                out.extend_from_slice(inst.extra_result_vars());
            }
            DirectOp::InputSlot { result, .. } => out.push(*result),
            DirectOp::LoopUnroll { iter_var, body, .. } => {
                out.push(*iter_var);
                collect_defined(body, out);
            }
            DirectOp::SymbolicArrayRead { result_var, .. }
            | DirectOp::SymbolicShift { result_var, .. } => out.push(*result_var),
            DirectOp::SymbolicIndexedEffect { .. } => {}
        }
    }
}

/// Slot a const-folded symbolic index selects, or `None` when it is
/// negative or past the end. The index is converted with `try_from`,
/// never `as`: on a 32-bit target a cast would truncate `1 << 32` to
/// slot 0 and slip past the bounds check.
fn slot_at(array_slots: &[SsaVar], idx: i64) -> Option<&SsaVar> {
    array_slots.get(usize::try_from(idx).ok()?)
}

impl DirectInternState {
    fn lookup(&self, var: SsaVar) -> Option<NodeId> {
        self.map.get(var.0 as usize).copied().flatten()
    }

    fn set_binding(&mut self, var: SsaVar, id: Option<NodeId>) {
        match id {
            Some(id) => self.bind(var, id),
            None => {
                if let Some(slot) = self.map.get_mut(var.0 as usize) {
                    *slot = None;
                }
            }
        }
    }

    /// `i64` value of `var` if it is a foldable constant.
    ///
    /// Inside a replay the const table is authoritative for every var
    /// the replayed body defines. Anything else was bound before the
    /// loop and resolves structurally through the node it interned to.
    fn const_of<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &S,
        var: SsaVar,
    ) -> Option<i64> {
        if let Some(&v) = self.replay_const.get(&var) {
            return Some(v);
        }
        if self.replay_defined.contains(&var) {
            return None;
        }
        let id = self.lookup(var)?;
        self.node_const(sink, id)
    }

    /// Fold the pure node `root` to an `i64` over `Const` / `Add` /
    /// `Sub` / `Mul` / `Neg` with checked arithmetic. Iterative (deep
    /// accumulator chains must not recurse) and memoized per node, so
    /// each node is visited once per walk.
    fn node_const<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &S,
        root: NodeId,
    ) -> Option<i64> {
        enum Shape {
            Leaf(Option<i64>),
            Bin(NodeId, NodeId, fn(i64, i64) -> Option<i64>),
            Neg(NodeId),
        }
        if let Some(&known) = self.node_const_memo.get(&root) {
            return known;
        }
        let mut stack = vec![root];
        while let Some(&id) = stack.last() {
            if self.node_const_memo.contains_key(&id) {
                stack.pop();
                continue;
            }
            let shape = match sink.pure_key(id) {
                Some(NodeKey::Const(value)) => Shape::Leaf(field_to_i64(value)),
                Some(NodeKey::Add(a, b)) => Shape::Bin(*a, *b, i64::checked_add),
                Some(NodeKey::Sub(a, b)) => Shape::Bin(*a, *b, i64::checked_sub),
                Some(NodeKey::Mul(a, b)) => Shape::Bin(*a, *b, i64::checked_mul),
                Some(NodeKey::Neg(a)) => Shape::Neg(*a),
                _ => Shape::Leaf(None),
            };
            let value = match shape {
                Shape::Leaf(value) => value,
                Shape::Bin(a, b, op) => match self.node_const_memo.get(&a).copied() {
                    None => {
                        stack.push(a);
                        continue;
                    }
                    Some(None) => None,
                    Some(Some(x)) => match self.node_const_memo.get(&b).copied() {
                        None => {
                            stack.push(b);
                            continue;
                        }
                        Some(None) => None,
                        Some(Some(y)) => op(x, y),
                    },
                },
                Shape::Neg(a) => match self.node_const_memo.get(&a).copied() {
                    None => {
                        stack.push(a);
                        continue;
                    }
                    Some(None) => None,
                    Some(Some(x)) => x.checked_neg(),
                },
            };
            self.node_const_memo.insert(id, value);
            stack.pop();
        }
        self.node_const_memo.get(&root).copied().flatten()
    }

    /// Replay-only const-prop on Plain
    /// instructions: `Const` and checked `Add` / `Sub` / `Mul` / `Neg`
    /// over known constants. Any other definition clears the entry.
    #[cold]
    #[inline(never)]
    pub(super) fn track_const<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &S,
        inst: &Instruction<F>,
    ) {
        let value = match inst {
            Instruction::Const { value, .. } => field_to_i64(value),
            Instruction::Add { lhs, rhs, .. } => self.const_bin(sink, *lhs, *rhs, i64::checked_add),
            Instruction::Sub { lhs, rhs, .. } => self.const_bin(sink, *lhs, *rhs, i64::checked_sub),
            Instruction::Mul { lhs, rhs, .. } => self.const_bin(sink, *lhs, *rhs, i64::checked_mul),
            Instruction::Neg { operand, .. } => {
                self.const_of(sink, *operand).and_then(i64::checked_neg)
            }
            _ => None,
        };
        match value {
            Some(v) => {
                self.replay_const.insert(inst.result_var(), v);
            }
            None => {
                self.replay_const.remove(&inst.result_var());
            }
        }
        for extra in inst.extra_result_vars() {
            self.replay_const.remove(extra);
        }
    }

    fn const_bin<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &S,
        lhs: SsaVar,
        rhs: SsaVar,
        op: fn(i64, i64) -> Option<i64>,
    ) -> Option<i64> {
        let a = self.const_of(sink, lhs)?;
        let b = self.const_of(sink, rhs)?;
        op(a, b)
    }

    fn forget_const(&mut self, var: SsaVar) {
        if self.replay_depth > 0 {
            self.replay_const.remove(&var);
        }
    }

    fn feed_op<F: FieldBackend, S: DirectTarget<F>>(&mut self, sink: &mut S, op: &DirectOp<F>) {
        match op {
            DirectOp::Plain(inst) => self.feed_plain(sink, inst.clone()),
            DirectOp::InputSlot {
                result,
                slot,
                visibility,
            } => self.feed_input_slot(sink, *result, *slot, *visibility),
            DirectOp::LoopUnroll {
                iter_var,
                start,
                end,
                body,
            } => self.feed_loop_unroll(sink, *iter_var, *start, *end, body),
            DirectOp::SymbolicArrayRead {
                result_var,
                array_slots,
                index_var,
            } => self.feed_symbolic_array_read(sink, *result_var, array_slots, *index_var),
            DirectOp::SymbolicIndexedEffect {
                kind,
                array_slots,
                index_var,
                value_var,
            } => {
                self.feed_symbolic_indexed_effect(sink, *kind, array_slots, *index_var, *value_var)
            }
            DirectOp::SymbolicShift {
                result_var,
                operand_var,
                shift_var,
                num_bits,
                direction,
            } => self.feed_symbolic_shift(
                sink,
                *result_var,
                *operand_var,
                *shift_var,
                *num_bits,
                *direction,
            ),
        }
    }

    /// Replay `body` once per `i in start..end` with `iter_var` bound
    /// to `Const(i)`.
    ///
    /// Before each iteration every var the body defines is reset to
    /// its pre-loop binding (and const-table entry), so nothing leaks
    /// between iterations — except lazily synthesized
    /// `__lysis_sym_slot_*` wires, which are not body-defined and stay
    /// bound for the rest of the walk. After the loop the bindings of
    /// the final iteration remain visible.
    pub(super) fn feed_loop_unroll<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &mut S,
        iter_var: SsaVar,
        start: i64,
        end: i64,
        body: &[DirectOp<F>],
    ) {
        if self.error.is_some() {
            return;
        }
        if start < 0 || end < 0 {
            self.error = Some(DirectLowerError::NegativeLoopBound { start, end });
            return;
        }
        let empty = start >= end;
        // Pinned interning order: `one` is interned ahead of a loop
        // even when its range is empty, unless the body is symbolic or
        // too wide — those return on an empty range first.
        if empty && (body_has_symbolic_op(body) || body_too_wide_for_rolled(body)) {
            return;
        }
        if self.one.is_none() && body_needs_one_const(body) {
            self.one_id(sink);
        }
        if empty {
            return;
        }

        let mut defined = vec![iter_var];
        collect_defined(body, &mut defined);
        defined.sort_unstable_by_key(|v| v.0);
        defined.dedup();
        let saved_bindings: Vec<Option<NodeId>> = defined.iter().map(|v| self.lookup(*v)).collect();
        // `iter_var`'s own entry is rewritten per iteration and never
        // restored.
        let saved_consts: Vec<(SsaVar, i64)> = defined
            .iter()
            .filter(|v| **v != iter_var)
            .filter_map(|v| self.replay_const.get(v).map(|c| (*v, *c)))
            .collect();

        if self.replay_depth == 0 {
            self.replay_defined = defined.iter().copied().collect::<FxHashSet<_>>();
        }
        self.replay_depth += 1;

        'iterations: for i in start..end {
            for (var, prior) in defined.iter().zip(&saved_bindings) {
                self.set_binding(*var, *prior);
                self.replay_const.remove(var);
            }
            for (var, value) in &saved_consts {
                self.replay_const.insert(*var, *value);
            }
            self.replay_const.insert(iter_var, i);
            let id = sink.intern_pure(InstructionKind::Const {
                result: NodeId::PLACEHOLDER,
                value: FieldElement::<F>::from_u64(i as u64),
            });
            self.bind(iter_var, id);

            for op in body {
                self.feed_op(sink, op);
                if self.error.is_some() {
                    break 'iterations;
                }
            }
        }

        self.replay_const.remove(&iter_var);
        self.replay_depth -= 1;
        if self.replay_depth == 0 {
            // Later reads of this loop's vars resolve structurally, so
            // the table carries nothing past the outermost loop.
            self.replay_const = Default::default();
            self.replay_defined = Default::default();
        }
    }

    /// Node bound to an array slot, minting a named witness wire on
    /// first touch for slots no `Input` ever backed (internal signal
    /// arrays). The binding is permanent, so later iterations and
    /// const-indexed writes reuse the same wire.
    fn resolve_or_synth_slot<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &mut S,
        slot_var: SsaVar,
    ) -> NodeId {
        if let Some(id) = self.lookup(slot_var) {
            return id;
        }
        let id = sink.fresh_id();
        sink.emit_effect(InstructionKind::Input {
            result: id,
            name: format!("__lysis_sym_slot_{}", slot_var.0),
            visibility: Visibility::Witness,
        });
        self.bind(slot_var, id);
        id
    }

    pub(super) fn feed_symbolic_array_read<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &mut S,
        result_var: SsaVar,
        array_slots: &[SsaVar],
        index_var: SsaVar,
    ) {
        if self.error.is_some() {
            return;
        }
        let Some(idx) = self.const_of(sink, index_var) else {
            self.error = Some(DirectLowerError::SymbolicArrayReadNotEmittable);
            return;
        };
        let Some(&slot_var) = slot_at(array_slots, idx) else {
            self.error = Some(DirectLowerError::SymbolicArrayReadIndexOutOfRange {
                idx,
                len: array_slots.len(),
            });
            return;
        };
        let slot_id = self.resolve_or_synth_slot(sink, slot_var);
        self.bind(result_var, slot_id);
        self.forget_const(result_var);
    }

    pub(super) fn feed_symbolic_indexed_effect<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &mut S,
        kind: IndexedEffectKind,
        array_slots: &[SsaVar],
        index_var: SsaVar,
        value_var: Option<SsaVar>,
    ) {
        if self.error.is_some() {
            return;
        }
        let Some(idx) = self.const_of(sink, index_var) else {
            self.error = Some(DirectLowerError::SymbolicIndexedEffectNotEmittable);
            return;
        };
        let Some(&slot_var) = slot_at(array_slots, idx) else {
            self.error = Some(DirectLowerError::SymbolicIndexedEffectIndexOutOfRange {
                idx,
                len: array_slots.len(),
            });
            return;
        };
        let target_id = self.resolve_or_synth_slot(sink, slot_var);
        match kind {
            IndexedEffectKind::Let => {
                let Some(value) = value_var else {
                    self.error = Some(DirectLowerError::SymbolicIndexedEffectMissingValue);
                    return;
                };
                let Some(value_id) = self.resolve(value) else {
                    return;
                };
                let id = sink.fresh_id();
                sink.emit_effect(InstructionKind::AssertEq {
                    result: id,
                    lhs: target_id,
                    rhs: value_id,
                    message: None,
                });
            }
            // The slot wire is bound (or was just synthesized); a
            // witness hint adds no constraint.
            IndexedEffectKind::WitnessHint => {}
        }
    }

    pub(super) fn feed_symbolic_shift<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &mut S,
        result_var: SsaVar,
        operand_var: SsaVar,
        shift_var: SsaVar,
        num_bits: u32,
        direction: ShiftDirection,
    ) {
        if self.error.is_some() {
            return;
        }
        let Some(shift_signed) = self.const_of(sink, shift_var) else {
            self.error = Some(DirectLowerError::SymbolicShiftNotEmittable);
            return;
        };
        if shift_signed < 0 {
            self.error = Some(DirectLowerError::SymbolicShiftNegativeAmount {
                shift: shift_signed,
            });
            return;
        }
        // An amount past `u32::MAX` shifts everything out, like any
        // other `shift >= num_bits`.
        let shift = u32::try_from(shift_signed).unwrap_or(u32::MAX);
        self.forget_const(result_var);

        if shift >= num_bits {
            // Every bit is shifted out, so the result is 0 — provided
            // the operand fits in `num_bits`, which every other shift
            // amount enforces through its `Decompose`. Enforce it here
            // with a `RangeCheck` (`num_bits == 0` pins the operand to
            // 0); a width at or above the modulus bit size bounds
            // nothing and is skipped. Mirrors
            // `Instantiator::emit_shifted_out`.
            if num_bits < F::MODULUS_BIT_SIZE {
                let Some(op_id) = self.resolve(operand_var) else {
                    return;
                };
                let checked = sink.fresh_id();
                sink.emit_effect(InstructionKind::RangeCheck {
                    result: checked,
                    operand: op_id,
                    bits: num_bits,
                });
            }
            let zero = sink.intern_pure(InstructionKind::Const {
                result: NodeId::PLACEHOLDER,
                value: FieldElement::<F>::zero(),
            });
            self.bind(result_var, zero);
            return;
        }
        if !self.guard_bits("SymbolicShift.num_bits", num_bits) {
            return;
        }
        let Some(op_id) = self.resolve(operand_var) else {
            return;
        };
        let bits: Vec<NodeId> = (0..num_bits).map(|_| sink.fresh_id()).collect();
        sink.emit_effect(InstructionKind::Decompose {
            result: op_id,
            bit_results: bits.clone(),
            operand: op_id,
            num_bits,
        });

        //   Right: result = sum_j bits[shift + j] * 2^j
        //   Left:  result = sum_j bits[j] * 2^(j + shift)
        // over the `num_bits - shift` kept bits. A unit coefficient
        // takes the bit directly.
        let n_kept = num_bits - shift;
        let mut current_power = FieldElement::<F>::one();
        if matches!(direction, ShiftDirection::Left) {
            for _ in 0..shift {
                current_power = current_power.add(&current_power);
            }
        }
        let mut acc: Option<NodeId> = None;
        for j in 0..n_kept {
            let bit = match direction {
                ShiftDirection::Right => bits[(shift + j) as usize],
                ShiftDirection::Left => bits[j as usize],
            };
            let term = if current_power == FieldElement::<F>::one() {
                bit
            } else {
                let power = sink.intern_pure(InstructionKind::Const {
                    result: NodeId::PLACEHOLDER,
                    value: current_power,
                });
                sink.intern_pure(InstructionKind::Mul {
                    result: NodeId::PLACEHOLDER,
                    lhs: bit,
                    rhs: power,
                })
            };
            acc = Some(match acc {
                None => term,
                Some(prev) => sink.intern_pure(InstructionKind::Add {
                    result: NodeId::PLACEHOLDER,
                    lhs: prev,
                    rhs: term,
                }),
            });
            current_power = current_power.add(&current_power);
        }
        let result = acc.expect("shift < num_bits keeps at least one bit");
        self.bind(result_var, result);
    }
}
