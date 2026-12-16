//! Fused optimizer over an eager lysis interner.
//!
//! The lean prove path used to materialize the interner into a
//! `Vec<Instruction<F>>` and then run [`crate::passes::optimize`]
//! over it — a second full materialization plus several rewriting
//! re-traversals of a multi-million-instruction Vec. This module
//! computes the same pass pipeline as dense overlays against the
//! interner's own emission events and writes the **post-optimize**
//! instruction Vec exactly once.
//!
//! Output contract: [`optimize_lean_sink`]'s program + stats equal
//! `materialize → optimize()` byte-for-byte (per-instruction Debug
//! equality, `next_var`, and every stats field). The reference
//! pipeline stays the semantic spec; the fused parity tests gate the
//! equality on the template corpus.
//!
//! Streams the reference handles via degenerate-input fallbacks
//! (duplicate definitions — which every `Decompose` produces, since
//! its result aliases its operand) and the windowed interner modes
//! take [`reference_fallback`]: materialize + `optimize()` verbatim.
//! `cse` needs no fused counterpart: hash-consing guarantees no two
//! pure instructions share `(kind, operands)`, and constant folding
//! never rewrites operands, so CSE is structurally zero on interner
//! output (the parity tests pin `cse_eliminated == 0`).

mod dce;
mod facts;
mod scan;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::Arc;

use diagnostics::SpanRange;
use ir_forge::instantiate::LysisSinkBundle;
use ir_forge::lysis_bridge::{instruction_from_kind_owned, ssa_var_from_node_id};
use ir_forge::lysis_materialize::materialize_interner_with_catalog;
use lysis::intern::{
    EmissionEvent, EmissionEventRef, IntoEmissionEvents, NodeInterner, NodeKey, SideEffect,
};
use memory::{FieldBackend, FieldElement};
use rustc_hash::FxHashMap;

use crate::passes::dense::DenseVarSet;
use crate::passes::taint::TaintWarning;
use crate::passes::OptimizeStats;
use crate::types::{Instruction, IrProgram, SsaVar, Visibility};

/// Result of the fused pipeline (materialized `IrProgram<F>`).
pub struct FusedOutcome<F: FieldBackend> {
    /// The optimized program (post const-fold / bound-inference /
    /// taut-filter / DCE), metadata maps carried over from the bundle.
    pub program: IrProgram<F>,
    /// Same shape `optimize()` returns on the materialized program.
    pub stats: OptimizeStats,
    /// `true` when the stream took the materialize + `optimize()`
    /// reference path (windowed interner, duplicate definitions,
    /// `Decompose`-bearing streams).
    pub used_fallback: bool,
    /// Proven-boolean dense set matching `compute_proven_boolean_dense(&program)`
    /// exactly when the fused fast path ran (`None` on `used_fallback`).
    pub proven_booleans: Option<DenseVarSet>,
}

/// Streaming result of the fused pipeline: avoids allocating the
/// post-optimize `Vec<Instruction<F>>` (~588 MiB on large circuits) by
/// yielding instructions directly out of the consumed [`NodeInterner<F>`]
/// into downstream consumers such as `R1CSCompiler::compile_instructions`.
pub struct FusedStreamOutcome<F: FieldBackend> {
    pub stream: FusedInstructionStream<F>,
    pub stats: OptimizeStats,
    pub used_fallback: bool,
    pub proven_booleans: Option<DenseVarSet>,
    /// Optional run-coalesced [`ir_core::SlotCatalog`] produced on slotted
    /// direct-sink proving paths; shared with `R1CSCompiler` and `walk_hints`.
    pub slot_catalog: Option<Arc<ir_core::SlotCatalog>>,
}

/// Post-optimize instruction stream backed either by the live eager
/// [`NodeInterner<F>`] plus compact pass overlays (fused fast path) or by a
/// materialized [`IrProgram<F>`] (reference fallback path).
pub enum FusedInstructionStream<F: FieldBackend> {
    Fused {
        interner: Box<NodeInterner<F>>,
        dead: Vec<bool>,
        taut: Vec<bool>,
        folded: FxHashMap<u32, FieldElement<F>>,
        rewrites: FxHashMap<u32, u32>,
        event_count: usize,
        total_after: usize,
        watermark: u64,
        next_var: u64,
        var_names: HashMap<SsaVar, String>,
        input_spans: HashMap<String, SpanRange>,
        slot_catalog: Option<Arc<ir_core::SlotCatalog>>,
    },
    Fallback(IrProgram<F>),
}

/// Owned single-pass iterator over the post-optimize instruction stream.
pub enum FusedInstructionIter<F: FieldBackend> {
    Fused {
        events: Box<std::iter::Enumerate<IntoEmissionEvents<F>>>,
        dead: Vec<bool>,
        taut: Vec<bool>,
        folded: FxHashMap<u32, FieldElement<F>>,
        rewrites: FxHashMap<u32, u32>,
    },
    Fallback(std::vec::IntoIter<Instruction<F>>),
}

impl<F: FieldBackend> Iterator for FusedInstructionIter<F> {
    type Item = Instruction<F>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Fallback(iter) => iter.next(),
            Self::Fused {
                events,
                dead,
                taut,
                folded,
                rewrites,
            } => {
                for (e, event) in events.by_ref() {
                    if dead[e] || taut[e] {
                        continue;
                    }
                    let e32 = e as u32;
                    return Some(match event {
                        EmissionEvent::Pure { id, key } => {
                            let result = ssa_var_from_node_id(id);
                            if let Some(&value) = folded.get(&e32) {
                                Instruction::Const { result, value }
                            } else if let Some(&bitwidth) = rewrites.get(&e32) {
                                match key {
                                    NodeKey::IsLt(lhs, rhs) => Instruction::IsLtBounded {
                                        result,
                                        lhs: ssa_var_from_node_id(lhs),
                                        rhs: ssa_var_from_node_id(rhs),
                                        bitwidth,
                                    },
                                    NodeKey::IsLe(lhs, rhs) => Instruction::IsLeBounded {
                                        result,
                                        lhs: ssa_var_from_node_id(lhs),
                                        rhs: ssa_var_from_node_id(rhs),
                                        bitwidth,
                                    },
                                    _ => instruction_from_kind_owned(key.into_instruction(id)),
                                }
                            } else {
                                instruction_from_kind_owned(key.into_instruction(id))
                            }
                        }
                        EmissionEvent::Effect(eff) => {
                            instruction_from_kind_owned(eff.into_instruction::<F>())
                        }
                    });
                }
                None
            }
        }
    }
}

/// One item yielded by [`FusedInstructionStream::for_each_stream_item`].
pub enum FusedStreamItem<F: FieldBackend> {
    Inst(Instruction<F>),
    InputSlot {
        result: SsaVar,
        slot: ir_core::SlotId,
        visibility: Visibility,
    },
}

impl<F: FieldBackend> FusedInstructionStream<F> {
    /// Look up an SSA variable name if metadata was retained.
    pub fn get_name(&self, var: SsaVar) -> Option<&str> {
        match self {
            Self::Fused { var_names, .. } => var_names.get(&var).map(String::as_str),
            Self::Fallback(program) => program.get_name(var),
        }
    }

    /// Compute the proven-boolean dense bitset when `FusedStreamOutcome::proven_booleans`
    /// is `None` (i.e. on the fallback path).
    pub fn compute_proven_boolean_dense(&self) -> DenseVarSet {
        match self {
            Self::Fallback(program) => {
                crate::passes::bool_prop::compute_proven_boolean_dense(program)
            }
            Self::Fused { .. } => unreachable!(
                "FusedInstructionStream::Fused always populates FusedStreamOutcome::proven_booleans"
            ),
        }
    }

    /// `true` when the post-optimize stream contains a live
    /// `PoseidonHash`. Borrowing scan over the emission events — nothing
    /// is materialized or allocated.
    pub fn has_poseidon(&self) -> bool {
        match self {
            Self::Fallback(program) => program
                .iter()
                .any(|inst| matches!(inst, Instruction::PoseidonHash { .. })),
            Self::Fused {
                interner,
                dead,
                taut,
                folded,
                ..
            } => interner
                .emission_events()
                .expect("FusedInstructionStream::Fused always holds an eager interner")
                .enumerate()
                .any(|(e, event)| {
                    !(dead[e] || taut[e] || folded.contains_key(&(e as u32)))
                        && matches!(
                            event,
                            EmissionEventRef::Pure {
                                key: NodeKey::PoseidonHash { .. },
                                ..
                            }
                        )
                }),
        }
    }

    /// Run under-constrained / unused input analysis directly on the stream
    /// without materializing `Vec<Instruction<F>>`. Produces the exact same
    /// `Vec<TaintWarning>` in the same order as `crate::passes::analyze`.
    pub fn taint_warnings(&self) -> Vec<TaintWarning> {
        match self {
            Self::Fallback(program) => crate::passes::analyze(program),
            Self::Fused {
                interner,
                dead,
                taut,
                folded,
                event_count,
                watermark,
                next_var,
                input_spans,
                slot_catalog,
                ..
            } => {
                #[derive(Clone, Copy)]
                enum InputLabel {
                    Named(u32),
                    Slot(ir_core::SlotId),
                }

                let cap = (*watermark).max(*next_var) as usize;
                let mut named_strs: Vec<&str> = Vec::new();
                let mut inputs: Vec<(SsaVar, InputLabel, Visibility)> = Vec::new();
                let mut used_vars = DenseVarSet::with_capacity(cap);
                let mut constrained_vars = DenseVarSet::with_capacity(cap);

                let events = interner
                    .emission_events()
                    .expect("FusedInstructionStream::Fused always holds an eager interner");
                for (e, event) in events.enumerate() {
                    if dead[e] || taut[e] {
                        continue;
                    }
                    let e32 = e as u32;
                    match event {
                        EmissionEventRef::Pure { key, .. } => {
                            if folded.contains_key(&e32) {
                                continue;
                            }
                            scan::for_each_key_operand(key, |v| {
                                used_vars.insert(SsaVar(v));
                            });
                        }
                        EmissionEventRef::Effect(eff) => match eff {
                            SideEffect::Input {
                                output,
                                name,
                                visibility,
                            } => {
                                let vis = match visibility {
                                    lysis::intern::Visibility::Public => Visibility::Public,
                                    lysis::intern::Visibility::Witness => Visibility::Witness,
                                };
                                let idx = named_strs.len() as u32;
                                named_strs.push(name.as_str());
                                inputs.push((
                                    ssa_var_from_node_id(*output),
                                    InputLabel::Named(idx),
                                    vis,
                                ));
                            }
                            SideEffect::InputSlot {
                                output,
                                slot,
                                visibility,
                            } => {
                                let vis = match visibility {
                                    lysis::intern::Visibility::Public => Visibility::Public,
                                    lysis::intern::Visibility::Witness => Visibility::Witness,
                                };
                                inputs.push((
                                    ssa_var_from_node_id(*output),
                                    InputLabel::Slot(*slot),
                                    vis,
                                ));
                            }
                            SideEffect::AssertEq { lhs, rhs, .. } => {
                                let l = ssa_var_from_node_id(*lhs);
                                let r = ssa_var_from_node_id(*rhs);
                                used_vars.insert(l);
                                used_vars.insert(r);
                                constrained_vars.insert(l);
                                constrained_vars.insert(r);
                            }
                            SideEffect::RangeCheck { operand, .. }
                            | SideEffect::Assert { operand, .. }
                            | SideEffect::Decompose { operand, .. } => {
                                let op = ssa_var_from_node_id(*operand);
                                used_vars.insert(op);
                                constrained_vars.insert(op);
                            }
                            SideEffect::WitnessCall(call) => {
                                for &inp in &call.inputs {
                                    used_vars.insert(ssa_var_from_node_id(inp));
                                }
                            }
                        },
                    }
                }

                // Backwards fixpoint propagation matching `taint::propagate_constrained`.
                loop {
                    let mut changed = false;
                    for e in (0..*event_count).rev() {
                        if dead[e] || taut[e] {
                            continue;
                        }
                        let e32 = e as u32;
                        let Some(ev) = interner.emission_event_at(e) else {
                            continue;
                        };
                        match ev {
                            EmissionEventRef::Pure { id, key } => {
                                if folded.contains_key(&e32) {
                                    continue;
                                }
                                if constrained_vars.contains(ssa_var_from_node_id(id)) {
                                    scan::for_each_key_operand(key, |op| {
                                        if constrained_vars.insert(SsaVar(op)) {
                                            changed = true;
                                        }
                                    });
                                }
                            }
                            EmissionEventRef::Effect(eff) => match eff {
                                SideEffect::Input { .. } | SideEffect::InputSlot { .. } => {}
                                SideEffect::AssertEq {
                                    result, lhs, rhs, ..
                                } => {
                                    if constrained_vars.contains(ssa_var_from_node_id(*result)) {
                                        if constrained_vars.insert(ssa_var_from_node_id(*lhs)) {
                                            changed = true;
                                        }
                                        if constrained_vars.insert(ssa_var_from_node_id(*rhs)) {
                                            changed = true;
                                        }
                                    }
                                }
                                SideEffect::RangeCheck {
                                    result, operand, ..
                                }
                                | SideEffect::Assert {
                                    result, operand, ..
                                }
                                | SideEffect::Decompose {
                                    result, operand, ..
                                } => {
                                    if constrained_vars.contains(ssa_var_from_node_id(*result))
                                        && constrained_vars.insert(ssa_var_from_node_id(*operand))
                                    {
                                        changed = true;
                                    }
                                }
                                SideEffect::WitnessCall(call) => {
                                    if let Some(&first_out) = call.outputs.first() {
                                        if constrained_vars
                                            .contains(ssa_var_from_node_id(first_out))
                                        {
                                            for &inp in &call.inputs {
                                                if constrained_vars
                                                    .insert(ssa_var_from_node_id(inp))
                                                {
                                                    changed = true;
                                                }
                                            }
                                        }
                                    }
                                }
                            },
                        }
                    }
                    if !changed {
                        break;
                    }
                    // Monotonicity shortcut: `taint_warnings` only inspects
                    // `inputs`. Once every used input is already constrained,
                    // no subsequent pass can change any warning.
                    if inputs
                        .iter()
                        .all(|(v, ..)| !used_vars.contains(*v) || constrained_vars.contains(*v))
                    {
                        break;
                    }
                }

                let mut warnings = Vec::new();
                for (var, label, visibility) in inputs {
                    let is_unused = !used_vars.contains(var);
                    let is_unconstrained = !is_unused && !constrained_vars.contains(var);
                    if !is_unused && !is_unconstrained {
                        continue;
                    }
                    let name = match label {
                        InputLabel::Named(idx) => named_strs[idx as usize].to_string(),
                        InputLabel::Slot(slot) => match slot_catalog.as_deref() {
                            Some(cat) => cat.format_name(slot),
                            None => format!("__slot_{}", slot.0),
                        },
                    };
                    let span = input_spans.get(&name).cloned();
                    if is_unused {
                        warnings.push(TaintWarning::UnusedInput {
                            name,
                            var,
                            visibility,
                            span,
                        });
                    } else {
                        warnings.push(TaintWarning::UnderConstrained {
                            name,
                            var,
                            visibility,
                            span,
                        });
                    }
                }
                warnings
            }
        }
    }

    /// Consume the stream, routing slotted internal inputs (`SideEffect::InputSlot`)
    /// directly via [`FusedStreamItem::InputSlot`] with zero `String` allocations
    /// and all other instructions via [`FusedStreamItem::Inst`].
    pub fn for_each_stream_item<E>(
        self,
        mut on_item: impl FnMut(FusedStreamItem<F>) -> Result<(), E>,
    ) -> Result<(), E> {
        match self {
            Self::Fallback(program) => {
                for inst in program.instructions {
                    on_item(FusedStreamItem::Inst(inst))?;
                }
                Ok(())
            }
            Self::Fused {
                interner,
                dead,
                taut,
                folded,
                rewrites,
                ..
            } => {
                let events = interner
                    .into_emission_events()
                    .unwrap_or_else(|_| unreachable!("eager-mode checked above"));
                for (e, event) in events.enumerate() {
                    if dead[e] || taut[e] {
                        continue;
                    }
                    let e32 = e as u32;
                    match event {
                        EmissionEvent::Pure { id, key } => {
                            let result = ssa_var_from_node_id(id);
                            let inst = if let Some(&value) = folded.get(&e32) {
                                Instruction::Const { result, value }
                            } else if let Some(&bitwidth) = rewrites.get(&e32) {
                                match key {
                                    NodeKey::IsLt(lhs, rhs) => Instruction::IsLtBounded {
                                        result,
                                        lhs: ssa_var_from_node_id(lhs),
                                        rhs: ssa_var_from_node_id(rhs),
                                        bitwidth,
                                    },
                                    NodeKey::IsLe(lhs, rhs) => Instruction::IsLeBounded {
                                        result,
                                        lhs: ssa_var_from_node_id(lhs),
                                        rhs: ssa_var_from_node_id(rhs),
                                        bitwidth,
                                    },
                                    _ => instruction_from_kind_owned(key.into_instruction(id)),
                                }
                            } else {
                                instruction_from_kind_owned(key.into_instruction(id))
                            };
                            on_item(FusedStreamItem::Inst(inst))?;
                        }
                        EmissionEvent::Effect(SideEffect::InputSlot {
                            output,
                            slot,
                            visibility,
                        }) => {
                            let visibility = match visibility {
                                lysis::intern::Visibility::Public => Visibility::Public,
                                lysis::intern::Visibility::Witness => Visibility::Witness,
                            };
                            on_item(FusedStreamItem::InputSlot {
                                result: ssa_var_from_node_id(output),
                                slot,
                                visibility,
                            })?;
                        }
                        EmissionEvent::Effect(eff) => {
                            on_item(FusedStreamItem::Inst(instruction_from_kind_owned(
                                eff.into_instruction::<F>(),
                            )))?;
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Consume the stream into a single-pass owned instruction iterator.
    /// On the fused path, `interner.into_emission_events()` immediately drops
    /// the hash-consing lookup table before iteration begins.
    pub fn into_instructions(self) -> FusedInstructionIter<F> {
        match self {
            Self::Fallback(program) => {
                FusedInstructionIter::Fallback(program.instructions.into_iter())
            }
            Self::Fused {
                interner,
                dead,
                taut,
                folded,
                rewrites,
                ..
            } => {
                let events = Box::new(
                    interner
                        .into_emission_events()
                        .unwrap_or_else(|_| unreachable!("eager-mode checked above"))
                        .enumerate(),
                );
                FusedInstructionIter::Fused {
                    events,
                    dead,
                    taut,
                    folded,
                    rewrites,
                }
            }
        }
    }

    /// Materialize the stream into an [`IrProgram<F>`].
    pub fn into_program(self) -> IrProgram<F> {
        match self {
            Self::Fallback(program) => program,
            Self::Fused {
                interner,
                dead,
                taut,
                folded,
                rewrites,
                total_after,
                watermark,
                next_var,
                var_names,
                input_spans,
                slot_catalog,
                event_count,
            } => {
                let mut instructions: Vec<Instruction<F>> = Vec::with_capacity(total_after);
                let final_next_var = watermark.max(next_var);
                let stream = Self::Fused {
                    interner,
                    dead,
                    taut,
                    folded,
                    rewrites,
                    event_count,
                    total_after,
                    watermark,
                    next_var,
                    var_names: HashMap::new(),
                    input_spans: HashMap::new(),
                    slot_catalog: None,
                };
                let _ = stream.for_each_stream_item::<std::convert::Infallible>(|item| {
                    match item {
                        FusedStreamItem::Inst(inst) => instructions.push(inst),
                        FusedStreamItem::InputSlot {
                            result,
                            slot,
                            visibility,
                        } => {
                            let name = match slot_catalog.as_deref() {
                                Some(cat) => cat.format_name(slot),
                                None => format!("__slot_{}", slot.0),
                            };
                            instructions.push(Instruction::Input {
                                result,
                                name,
                                visibility,
                            });
                        }
                    }
                    Ok(())
                });
                let mut program = IrProgram::<F>::new();
                program.set_instructions(instructions);
                program.set_next_var(final_next_var);
                program.var_names = var_names;
                program.input_spans = input_spans;
                program
            }
        }
    }
}

/// Optimize a lean instantiate sink without materializing the
/// unoptimized instruction Vec. See the module docs for the output
/// contract; `bundle.next_var` must be the walk counter (the entry
/// applies the `ssa_watermark(..).max(next_var)` reassembly formula
/// internally, mirroring the materializing entries).
pub fn optimize_lean_sink<F: FieldBackend>(bundle: LysisSinkBundle<F>) -> FusedOutcome<F> {
    let FusedStreamOutcome {
        stream,
        stats,
        used_fallback,
        proven_booleans,
        slot_catalog: _,
    } = optimize_lean_sink_streaming(bundle);
    FusedOutcome {
        program: stream.into_program(),
        stats,
        used_fallback,
        proven_booleans,
    }
}

/// Streaming variant of [`optimize_lean_sink`] that never materializes the
/// post-optimize `Vec<Instruction<F>>` on the fused fast path.
pub fn optimize_lean_sink_streaming<F: FieldBackend>(
    bundle: LysisSinkBundle<F>,
) -> FusedStreamOutcome<F> {
    let LysisSinkBundle {
        sink,
        next_var,
        var_names,
        var_types,
        input_spans,
        slot_catalog,
    } = bundle;
    let slot_catalog = slot_catalog.map(Arc::new);
    let interner = sink.into_interner();
    if !interner.is_eager() {
        return reference_fallback_stream(
            interner,
            next_var,
            (var_names, var_types, input_spans),
            slot_catalog.as_deref(),
        );
    }
    let mut scan = match scan::scan(&interner) {
        Ok(scan) => scan,
        Err(_) => {
            return reference_fallback_stream(
                interner,
                next_var,
                (var_names, var_types, input_spans),
                slot_catalog.as_deref(),
            )
        }
    };
    let facts = facts::analyze(&interner, &scan);

    // A bound rewrite that lands on a pre-existing bounded compare's
    // key (same kind, operands and bitwidth) makes the reference
    // pipeline CSE the duplicate after bound inference — the only
    // post-fold key collision the hash-consed stream can produce.
    // No current frontend emits that shape; hand it to the reference.
    let rewrite_collides = scan.cmps.iter().any(|site| {
        facts.rewrites.get(&site.event).is_some_and(|&w| {
            scan.bounded_keys
                .contains(&(site.is_le, site.lhs, site.rhs, w))
        })
    });
    if rewrite_collides {
        return reference_fallback_stream(
            interner,
            next_var,
            (var_names, var_types, input_spans),
            slot_catalog.as_deref(),
        );
    }

    let (dead, dead_count) = dce::liveness(&interner, &mut scan);

    // Release scan buffers no longer read downstream immediately so dead
    // analysis tables never coexist with backend emission.
    let total_before = scan.event_count;
    let taut_count = scan.taut_count;
    let watermark = scan.watermark;
    let folded = scan.folded;
    let taut = scan.taut;
    drop(scan.def_event);
    drop(scan.counts);
    drop(scan.range_bounds);
    drop(scan.cmps);
    drop(scan.bounded_keys);
    drop(scan.post_fold_zero);
    drop(scan.post_fold_one);
    drop(scan.asserteq_pairs);

    // Mirror post-DCE proven-boolean pruning (dead pure nodes are absent from
    // the post-optimize program, so `compute_proven_boolean_dense` won't see
    // them).
    let mut proven_booleans = facts.booleans;
    if dead_count > 0 {
        for (e, &is_dead) in dead.iter().enumerate() {
            if is_dead {
                if let Some(EmissionEventRef::Pure { id, .. }) = interner.emission_event_at(e) {
                    proven_booleans.remove(ssa_var_from_node_id(id));
                }
            }
        }
    }

    // Post-Lysis SSA vars are renumbered by the interner; never attach
    // pre-interner `var_types` onto the renumbered stream/program.
    let _ = var_types;

    let total_after = total_before - taut_count - dead_count;
    let stats = OptimizeStats {
        total_before,
        const_fold_converted: folded.len(),
        cse_eliminated: 0,
        dce_eliminated: dead_count,
        tautological_asserts_eliminated: taut_count,
        total_after,
        bound_inference: facts.bound_inference,
        bit_pattern_bounds: facts.bit_bounds,
        bit_pattern_booleans: facts.booleans_detected,
    };
    FusedStreamOutcome {
        stream: FusedInstructionStream::Fused {
            interner: Box::new(interner),
            dead,
            taut,
            folded,
            rewrites: facts.rewrites,
            event_count: total_before,
            total_after,
            watermark,
            next_var,
            var_names,
            input_spans,
            slot_catalog: slot_catalog.clone(),
        },
        stats,
        used_fallback: false,
        proven_booleans: Some(proven_booleans),
        slot_catalog,
    }
}

type MetadataMaps = (
    std::collections::HashMap<ir_core::SsaVar, String>,
    std::collections::HashMap<ir_core::SsaVar, ir_core::IrType>,
    std::collections::HashMap<String, diagnostics::SpanRange>,
);

/// The reference path: materialize the interner and run the standard
/// pass pipeline. Used for streams the fused fast path refuses; its
/// output IS the spec, so equality is by construction.
fn reference_fallback_stream<F: FieldBackend>(
    interner: NodeInterner<F>,
    next_var: u64,
    (var_names, var_types, input_spans): MetadataMaps,
    slot_catalog: Option<&ir_core::SlotCatalog>,
) -> FusedStreamOutcome<F> {
    let instructions = materialize_interner_with_catalog(interner, slot_catalog);
    // Mirror of the reassembly watermark formula used by the
    // materializing instantiate entries.
    let mut watermark: u64 = 0;
    for inst in &instructions {
        watermark = watermark.max(inst.result_var().0 + 1);
        for extra in inst.extra_result_vars() {
            watermark = watermark.max(extra.0 + 1);
        }
    }
    let mut program = IrProgram::<F>::new();
    program.set_instructions(instructions);
    program.set_next_var(watermark.max(next_var));
    program.var_names = var_names;
    // Post-Lysis SSA vars are renumbered by the interner; never attach
    // pre-interner `var_types` onto the renumbered `IrProgram`.
    let _ = var_types;
    program.input_spans = input_spans;
    let stats = crate::passes::optimize(&mut program);
    FusedStreamOutcome {
        stream: FusedInstructionStream::Fallback(program),
        stats,
        used_fallback: true,
        proven_booleans: None,
        slot_catalog: None,
    }
}
