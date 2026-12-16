//! Direct interning of a Plain instruction stream.
//!
//! [`DirectInternState::feed_plain`] maps each `Instruction<F>` of the
//! instantiate walk onto the interner's `intern_pure` / `fresh_id` /
//! `emit_effect` surface, keeping the dense `SsaVar → NodeId` binding
//! table. The Instantiator pre-desugars boolean / comparison sugar at
//! emission, but the mirror still handles the sugared forms (`Not`,
//! `And`, `Or`, `IsNeq`, `IsLe`, `IsLeBounded`, `Assert`) and the u8
//! bit-width guards, surfacing failures as [`DirectLowerError`]s.
//!
//! The exact call sequence per form is load-bearing: it fixes the
//! `NodeId` numbering, and with it the materialized instruction
//! stream that downstream constraint counts are pinned against.
//!
//! The walk-facing sink lives in [`super::direct_sink`]; the symbolic
//! constructs (rolled loops, symbolic reads / writes / shifts) replay
//! through [`super::direct_symbolic`].

use memory::{FieldBackend, FieldElement};
use rustc_hash::{FxHashMap, FxHashSet};

use ir_core::intern::{InstructionKind, NodeId, WitnessCallBody as InternWitnessCallBody};
use ir_core::{Instruction, SsaVar, Visibility};

use super::direct_symbolic::DirectTarget;
use super::errors::DirectLowerError;

const BIT_LIMIT: u32 = u8::MAX as u32;

/// SSA → interner-id state shared by the per-instruction arms.
pub(super) struct DirectInternState {
    /// Dense `SsaVar.0` → `NodeId` map (the walk numbers vars
    /// sequentially, so a Vec beats a hash map at circuit scale).
    pub(super) map: Vec<Option<NodeId>>,
    /// Memoized `Const(1)` for the desugared forms. Interner dedup makes the memo an
    /// optimization only: a body-level `Const(1)` interns to it.
    pub(super) one: Option<NodeId>,
    /// First error, surfaced after the walk. Sticky.
    pub(super) error: Option<DirectLowerError>,
    /// Nesting depth of the symbolic-loop replay in progress; `0` on
    /// the top-level walk, where none of the fields below are touched.
    pub(super) replay_depth: usize,
    /// `i64` const-prop over the vars the replayed body
    /// defines. Empty outside a replay.
    pub(super) replay_const: FxHashMap<SsaVar, i64>,
    /// Vars defined by the outermost replayed body (nested bodies and
    /// iteration vars included): `replay_const` is authoritative for
    /// these. Empty outside a replay.
    pub(super) replay_defined: FxHashSet<SsaVar>,
    /// Structural const-fold memo for nodes interned outside a replay.
    /// Only populated when a symbolic construct asks.
    pub(super) node_const_memo: FxHashMap<NodeId, Option<i64>>,
}

impl DirectInternState {
    pub(super) fn new() -> Self {
        Self {
            map: Vec::new(),
            one: None,
            error: None,
            replay_depth: 0,
            replay_const: FxHashMap::default(),
            replay_defined: FxHashSet::default(),
            node_const_memo: FxHashMap::default(),
        }
    }

    pub(super) fn take_error(&mut self) -> Option<DirectLowerError> {
        self.error.take()
    }

    pub(super) fn has_error(&self) -> bool {
        self.error.is_some()
    }

    pub(super) fn bind(&mut self, var: SsaVar, id: NodeId) {
        let idx = var.0 as usize;
        if idx >= self.map.len() {
            self.map.resize(idx + 1, None);
        }
        self.map[idx] = Some(id);
    }

    pub(super) fn resolve(&mut self, var: SsaVar) -> Option<NodeId> {
        let found = self.map.get(var.0 as usize).copied().flatten();
        if found.is_none() {
            self.error
                .get_or_insert(DirectLowerError::UndefinedSsaVar(var));
        }
        found
    }

    pub(super) fn guard_bits(&mut self, kind: &'static str, got: u32) -> bool {
        if got > BIT_LIMIT {
            self.error
                .get_or_insert(DirectLowerError::OperandOutOfRange {
                    kind,
                    limit: BIT_LIMIT,
                    got,
                });
            return false;
        }
        true
    }

    pub(super) fn one_id<F: FieldBackend, S: DirectTarget<F>>(&mut self, sink: &mut S) -> NodeId {
        if let Some(id) = self.one {
            return id;
        }
        let id = sink.intern_pure(InstructionKind::Const {
            result: NodeId::PLACEHOLDER,
            value: FieldElement::<F>::one(),
        });
        self.one = Some(id);
        id
    }

    fn pure_bin<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &mut S,
        result: SsaVar,
        lhs: SsaVar,
        rhs: SsaVar,
        make: impl FnOnce(NodeId, NodeId) -> InstructionKind<F>,
    ) {
        let (Some(l), Some(r)) = (self.resolve(lhs), self.resolve(rhs)) else {
            return;
        };
        let id = sink.intern_pure(make(l, r));
        self.bind(result, id);
    }

    /// Emit a slotted internal input (`InputSlot`) directly into `sink` without
    /// constructing a mangled `String`.
    pub(super) fn feed_input_slot<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &mut S,
        result: SsaVar,
        slot: ir_core::SlotId,
        visibility: Visibility,
    ) {
        if self.error.is_some() {
            return;
        }
        let id = sink.fresh_id();
        sink.emit_effect(InstructionKind::InputSlot {
            result: id,
            slot,
            visibility,
        });
        self.bind(result, id);
        if self.replay_depth > 0 {
            self.replay_const.remove(&result);
        }
    }

    /// Feed one Plain instruction. The sink-call sequence per form is
    /// pinned (see the module docs).
    ///
    /// Force-inlined: the top-level walk funnels every emission through
    /// `InterningDirectSink::push_inst`, and with the replay as a
    /// second caller the optimizer otherwise outlines this body,
    /// costing a call plus an `Instruction<F>` move per emission.
    #[inline(always)]
    pub(super) fn feed_plain<F: FieldBackend, S: DirectTarget<F>>(
        &mut self,
        sink: &mut S,
        inst: Instruction<F>,
    ) {
        if self.error.is_some() {
            return;
        }
        if self.replay_depth > 0 {
            self.track_const(sink, &inst);
        }
        match inst {
            Instruction::Const { result, value } => {
                let id = sink.intern_pure(InstructionKind::Const {
                    result: NodeId::PLACEHOLDER,
                    value,
                });
                self.bind(result, id);
            }
            Instruction::Input {
                result,
                name,
                visibility,
            } => {
                let id = sink.fresh_id();
                sink.emit_effect(InstructionKind::Input {
                    result: id,
                    name,
                    visibility,
                });
                self.bind(result, id);
            }
            Instruction::Add { result, lhs, rhs } => {
                self.pure_bin(sink, result, lhs, rhs, |l, r| InstructionKind::Add {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
            }
            Instruction::Sub { result, lhs, rhs } => {
                self.pure_bin(sink, result, lhs, rhs, |l, r| InstructionKind::Sub {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
            }
            Instruction::Mul { result, lhs, rhs } => {
                self.pure_bin(sink, result, lhs, rhs, |l, r| InstructionKind::Mul {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
            }
            Instruction::Div { result, lhs, rhs } => {
                self.pure_bin(sink, result, lhs, rhs, |l, r| InstructionKind::Div {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
            }
            Instruction::Neg { result, operand } => {
                let Some(op) = self.resolve(operand) else {
                    return;
                };
                let id = sink.intern_pure(InstructionKind::Neg {
                    result: NodeId::PLACEHOLDER,
                    operand: op,
                });
                self.bind(result, id);
            }
            // Desugar: Not(x) = RangeCheck(x, 1); Sub(one, x); `one` interns first.
            Instruction::Not { result, operand } => {
                let one = self.one_id(sink);
                let Some(x) = self.resolve(operand) else {
                    return;
                };
                let rc = sink.fresh_id();
                sink.emit_effect(InstructionKind::RangeCheck {
                    result: rc,
                    operand: x,
                    bits: 1,
                });
                let id = sink.intern_pure(InstructionKind::Sub {
                    result: NodeId::PLACEHOLDER,
                    lhs: one,
                    rhs: x,
                });
                self.bind(result, id);
            }
            // Desugar: And(x, y) = RangeCheck(x, 1); RangeCheck(y, 1); Mul(x, y).
            Instruction::And { result, lhs, rhs } => {
                let (Some(l), Some(r)) = (self.resolve(lhs), self.resolve(rhs)) else {
                    return;
                };
                let rc_l = sink.fresh_id();
                sink.emit_effect(InstructionKind::RangeCheck {
                    result: rc_l,
                    operand: l,
                    bits: 1,
                });
                let rc_r = sink.fresh_id();
                sink.emit_effect(InstructionKind::RangeCheck {
                    result: rc_r,
                    operand: r,
                    bits: 1,
                });
                let id = sink.intern_pure(InstructionKind::Mul {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
                self.bind(result, id);
            }
            // Desugar: Or(x, y) = RangeCheck(x, 1); RangeCheck(y, 1); x + y - x*y.
            Instruction::Or { result, lhs, rhs } => {
                let (Some(l), Some(r)) = (self.resolve(lhs), self.resolve(rhs)) else {
                    return;
                };
                let rc_l = sink.fresh_id();
                sink.emit_effect(InstructionKind::RangeCheck {
                    result: rc_l,
                    operand: l,
                    bits: 1,
                });
                let rc_r = sink.fresh_id();
                sink.emit_effect(InstructionKind::RangeCheck {
                    result: rc_r,
                    operand: r,
                    bits: 1,
                });
                let sum = sink.intern_pure(InstructionKind::Add {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
                let prod = sink.intern_pure(InstructionKind::Mul {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
                let id = sink.intern_pure(InstructionKind::Sub {
                    result: NodeId::PLACEHOLDER,
                    lhs: sum,
                    rhs: prod,
                });
                self.bind(result, id);
            }
            Instruction::Mux {
                result,
                cond,
                if_true,
                if_false,
            } => {
                let (Some(c), Some(t), Some(e)) = (
                    self.resolve(cond),
                    self.resolve(if_true),
                    self.resolve(if_false),
                ) else {
                    return;
                };
                let id = sink.intern_pure(InstructionKind::Mux {
                    result: NodeId::PLACEHOLDER,
                    cond: c,
                    if_true: t,
                    if_false: e,
                });
                self.bind(result, id);
            }
            Instruction::IsEq { result, lhs, rhs } => {
                self.pure_bin(sink, result, lhs, rhs, |l, r| InstructionKind::IsEq {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
            }
            Instruction::IsLt { result, lhs, rhs } => {
                self.pure_bin(sink, result, lhs, rhs, |l, r| InstructionKind::IsLt {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
            }
            // Desugar: IsNeq(x, y) = Sub(one, IsEq(x, y)); `one`
            // interns before the IsEq.
            Instruction::IsNeq { result, lhs, rhs } => {
                let one = self.one_id(sink);
                let (Some(l), Some(r)) = (self.resolve(lhs), self.resolve(rhs)) else {
                    return;
                };
                let eq = sink.intern_pure(InstructionKind::IsEq {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                });
                let id = sink.intern_pure(InstructionKind::Sub {
                    result: NodeId::PLACEHOLDER,
                    lhs: one,
                    rhs: eq,
                });
                self.bind(result, id);
            }
            // Desugar: IsLe(x, y) = Sub(one, IsLt(y, x)).
            Instruction::IsLe { result, lhs, rhs } => {
                let one = self.one_id(sink);
                let (Some(l), Some(r)) = (self.resolve(lhs), self.resolve(rhs)) else {
                    return;
                };
                let lt = sink.intern_pure(InstructionKind::IsLt {
                    result: NodeId::PLACEHOLDER,
                    lhs: r,
                    rhs: l,
                });
                let id = sink.intern_pure(InstructionKind::Sub {
                    result: NodeId::PLACEHOLDER,
                    lhs: one,
                    rhs: lt,
                });
                self.bind(result, id);
            }
            Instruction::IsLtBounded {
                result,
                lhs,
                rhs,
                bitwidth,
            } => {
                if !self.guard_bits("IsLtBounded.bitwidth", bitwidth) {
                    return;
                }
                self.pure_bin(sink, result, lhs, rhs, |l, r| {
                    InstructionKind::IsLtBounded {
                        result: NodeId::PLACEHOLDER,
                        lhs: l,
                        rhs: r,
                        bitwidth,
                    }
                });
            }
            // Desugar: IsLeBounded(x, y, w) = Sub(one, IsLtBounded(y, x, w)).
            Instruction::IsLeBounded {
                result,
                lhs,
                rhs,
                bitwidth,
            } => {
                if !self.guard_bits("IsLeBounded.bitwidth", bitwidth) {
                    return;
                }
                let one = self.one_id(sink);
                let (Some(l), Some(r)) = (self.resolve(lhs), self.resolve(rhs)) else {
                    return;
                };
                let lt = sink.intern_pure(InstructionKind::IsLtBounded {
                    result: NodeId::PLACEHOLDER,
                    lhs: r,
                    rhs: l,
                    bitwidth,
                });
                let id = sink.intern_pure(InstructionKind::Sub {
                    result: NodeId::PLACEHOLDER,
                    lhs: one,
                    rhs: lt,
                });
                self.bind(result, id);
            }
            Instruction::PoseidonHash {
                result,
                left,
                right,
            } => {
                let (Some(l), Some(r)) = (self.resolve(left), self.resolve(right)) else {
                    return;
                };
                let id = sink.intern_pure(InstructionKind::PoseidonHash {
                    result: NodeId::PLACEHOLDER,
                    left: l,
                    right: r,
                });
                self.bind(result, id);
            }
            // An AssertEq result is never bound, so a (nonsensical)
            // downstream read fails as an undefined var.
            Instruction::AssertEq {
                result: _,
                lhs,
                rhs,
                message,
            } => {
                let (Some(l), Some(r)) = (self.resolve(lhs), self.resolve(rhs)) else {
                    return;
                };
                let id = sink.fresh_id();
                sink.emit_effect(InstructionKind::AssertEq {
                    result: id,
                    lhs: l,
                    rhs: r,
                    message,
                });
            }
            // Desugar: Assert(x) = AssertEq(x, one).
            Instruction::Assert {
                result: _,
                operand,
                message,
            } => {
                let one = self.one_id(sink);
                let Some(op) = self.resolve(operand) else {
                    return;
                };
                let id = sink.fresh_id();
                sink.emit_effect(InstructionKind::AssertEq {
                    result: id,
                    lhs: op,
                    rhs: one,
                    message,
                });
            }
            Instruction::RangeCheck {
                result,
                operand,
                bits,
            } => {
                if !self.guard_bits("RangeCheck.bits", bits) {
                    return;
                }
                let Some(op) = self.resolve(operand) else {
                    return;
                };
                let id = sink.fresh_id();
                sink.emit_effect(InstructionKind::RangeCheck {
                    result: id,
                    operand: op,
                    bits,
                });
                // Result aliases the operand once the bit-width
                // constraint is enforced — the fresh effect id is never
                // bound.
                self.bind(result, op);
            }
            Instruction::Decompose {
                result,
                bit_results,
                operand,
                num_bits,
            } => {
                if !self.guard_bits("Decompose.num_bits", num_bits) {
                    return;
                }
                let Some(op) = self.resolve(operand) else {
                    return;
                };
                let bits: Vec<NodeId> = (0..num_bits).map(|_| sink.fresh_id()).collect();
                sink.emit_effect(InstructionKind::Decompose {
                    result: op,
                    bit_results: bits.clone(),
                    operand: op,
                    num_bits,
                });
                // Result aliases operand, mirroring RangeCheck.
                self.bind(result, op);
                for (ssa, id) in bit_results.into_iter().zip(bits) {
                    self.bind(ssa, id);
                }
            }
            Instruction::IntDiv {
                result,
                lhs,
                rhs,
                max_bits,
            } => {
                if !self.guard_bits("IntDiv.max_bits", max_bits) {
                    return;
                }
                self.pure_bin(sink, result, lhs, rhs, |l, r| InstructionKind::IntDiv {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                    max_bits,
                });
            }
            Instruction::IntMod {
                result,
                lhs,
                rhs,
                max_bits,
            } => {
                if !self.guard_bits("IntMod.max_bits", max_bits) {
                    return;
                }
                self.pure_bin(sink, result, lhs, rhs, |l, r| InstructionKind::IntMod {
                    result: NodeId::PLACEHOLDER,
                    lhs: l,
                    rhs: r,
                    max_bits,
                });
            }
            Instruction::WitnessCall(call) => {
                let mut inputs = Vec::with_capacity(call.inputs.len());
                for var in &call.inputs {
                    let Some(id) = self.resolve(*var) else {
                        return;
                    };
                    inputs.push(id);
                }
                let outputs: Vec<NodeId> =
                    (0..call.outputs.len()).map(|_| sink.fresh_id()).collect();
                sink.emit_effect(InstructionKind::WitnessCall(Box::new(
                    InternWitnessCallBody {
                        outputs: outputs.clone(),
                        inputs,
                        program_bytes: call.program_bytes,
                    },
                )));
                for (ssa, id) in call.outputs.into_iter().zip(outputs) {
                    self.bind(ssa, id);
                }
            }
        }
    }
}
