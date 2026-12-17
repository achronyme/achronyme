//! Instance replay of compiled [`HintTemplate`]s.
//!
//! Where the reference interpreter expands every `ComponentCall` into
//! a freshly mangled body clone, the replay walks the SHARED compiled
//! template under a per-instance prefix: each body-local [`NameId`]
//! resolves to a global value slot at most once per instance, and all
//! further accesses are dense-vector reads/writes.
//!
//! Semantics are an exact mirror of the reference walk, including its
//! edges: an unevaluable hint is silently and permanently skipped, an
//! `If` whose condition cannot be evaluated walks BOTH branches, loop
//! variables persist in the env after the loop, later writes overwrite
//! earlier values, and indexed element names share the flat textual
//! namespace with scalars. `compute_witness_hints_reference` in
//! [`super::compute`] pins this equivalence in tests.

use std::cell::Cell;
use std::collections::HashMap;

use ir_forge::types::{CircuitBinOp, ProveIR};
use memory::{FieldBackend, FieldElement};
use rustc_hash::FxHashMap;

use super::error::{
    artik_call_error, fault_error, DeferredIf, HintFault, Speculation, WitnessError,
};
use super::replay_eval::{eval, eval_u64};
use super::slot_env::SlotEnv;
use super::template::{compile_body, ExprId, HintTemplate, NameId, TExpr, TOp, TRange};

/// Shared replay state: the slot env, the global captures map, the
/// compiled component bodies, the Artik memo, and a scratch buffer
/// for building qualified names without per-access allocation.
pub(super) struct Cx<'t, 'm, F: FieldBackend> {
    pub env: SlotEnv<F>,
    pub captures: &'t HashMap<String, u64>,
    pub templates: &'t FxHashMap<&'t str, HintTemplate>,
    pub memo: Option<&'m mut artik::ArtikMemo<F>>,
    pub scratch: String,
    pub signal_scratch: Vec<FieldElement<F>>,
    pub slot_scratch: Vec<FieldElement<F>>,
    /// Fault policy for both-branch `If` walks.
    pub spec: Speculation,
    /// Stack of both-branch `If`s awaiting settlement, shared by every
    /// `replay_ops` frame (each owns the tail above its entry mark).
    pub deferred: Vec<DeferredIf<ExprId>>,
}

/// One component instance: a template walked under a prefix.
///
/// `subs` carries the instance's template-parameter substitutions:
/// the argument expression (an id into the PARENT's template arena,
/// for the const-only range evaluator) plus its value, evaluated once
/// at instance creation. Pre-evaluation is exact because every write
/// during the child walk is confined to the child's dotted prefix
/// subtree, so the parent-visible env is frozen while the child runs,
/// and expression evaluation is pure. (The reference interpreter
/// instead re-evaluates the substituted expression at each use site —
/// same values, but `ACH_WITNESS_PROFILE` div counters may tally a
/// different number of evaluations.)
const UNRESOLVED_SLOT: u32 = u32::MAX;

/// Append `_<idx>` in decimal without `core::fmt` overhead.
#[inline]
pub(super) fn push_underscore_u64(buf: &mut String, mut idx: u64) {
    buf.push('_');
    if idx < 10 {
        buf.push((b'0' + idx as u8) as char);
        return;
    }
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    while idx > 0 {
        pos -= 1;
        digits[pos] = b'0' + (idx % 10) as u8;
        idx /= 10;
    }
    // SAFETY: `digits[pos..]` contains only ASCII `'0'..='9'`.
    let s = unsafe { std::str::from_utf8_unchecked(&digits[pos..]) };
    buf.push_str(s);
}

pub(super) struct Instance<'t, 'p, F: FieldBackend> {
    pub prefix: String,
    pub template: &'t HintTemplate,
    /// NameId -> global slot, resolved lazily, at most once per name.
    /// `UNRESOLVED_SLOT` (`u32::MAX`) marks unresolved slots in 4 bytes/entry
    /// without `RefCell` dynamic borrow checks.
    pub resolve: Vec<Cell<u32>>,
    /// Parameter substitutions in call order; lookups scan in reverse so
    /// duplicate parameter names preserve last-write-wins semantics without
    /// allocating a per-call `FxHashMap` or cloning parameter name `String`s.
    pub subs: Vec<(&'t str, SubBinding<F>)>,
    pub parent: Option<&'p Instance<'t, 'p, F>>,
}

pub(super) struct SubBinding<F: FieldBackend> {
    /// The argument expression, in the parent instance's arena.
    pub expr: ExprId,
    /// Its value in the parent context at instance creation.
    pub value: Option<FieldElement<F>>,
}

impl<'t, 'p, F: FieldBackend> Instance<'t, 'p, F> {
    /// Qualified name of a hint target, for error messages.
    pub(super) fn display_name(&self, nid: NameId) -> String {
        let name = &self.template.names[nid as usize];
        if self.prefix.is_empty() {
            name.clone()
        } else {
            format!("{}.{name}", self.prefix)
        }
    }

    fn new(
        prefix: String,
        template: &'t HintTemplate,
        subs: Vec<(&'t str, SubBinding<F>)>,
        parent: Option<&'p Instance<'t, 'p, F>>,
    ) -> Self {
        Self {
            prefix,
            template,
            resolve: vec![Cell::new(UNRESOLVED_SLOT); template.names.len()],
            subs,
            parent,
        }
    }

    #[inline]
    pub(super) fn lookup_sub(&self, name: &str) -> Option<&SubBinding<F>> {
        self.subs
            .iter()
            .rev()
            .find_map(|(k, v)| (*k == name).then_some(v))
    }
}

/// Build `prefix.name` (or `name` for the unmangled top level) into
/// the scratch buffer.
fn qualify_into(scratch: &mut String, prefix: &str, name: &str) {
    scratch.clear();
    if !prefix.is_empty() {
        scratch.push_str(prefix);
        scratch.push('.');
    }
    scratch.push_str(name);
}

/// Global slot for `inst`-qualified `nid`, resolved through the
/// instance cache.
pub(super) fn resolve<F: FieldBackend>(
    nid: NameId,
    inst: &Instance<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) -> u32 {
    let cached = inst.resolve[nid as usize].get();
    if cached != UNRESOLVED_SLOT {
        return cached;
    }
    qualify_into(
        &mut cx.scratch,
        &inst.prefix,
        &inst.template.names[nid as usize],
    );
    let s = cx.env.slot(&cx.scratch);
    inst.resolve[nid as usize].set(s);
    s
}

/// Entry point: compile every body once, replay the top body as the
/// degenerate instance (empty prefix, no substitutions), flatten.
pub(super) fn compute_via_templates<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    memo: Option<&mut artik::ArtikMemo<F>>,
) -> Result<HashMap<String, FieldElement<F>>, WitnessError> {
    compute_via_templates_env(prove_ir, inputs, captures, memo).map(SlotEnv::materialize)
}

/// Fast `FxHashMap` counterpart of [`compute_via_templates`].
pub(super) fn compute_via_templates_fx<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    memo: Option<&mut artik::ArtikMemo<F>>,
) -> Result<FxHashMap<String, FieldElement<F>>, WitnessError> {
    compute_via_templates_env(prove_ir, inputs, captures, memo).map(SlotEnv::materialize_fx)
}

pub(super) fn compute_via_templates_env<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    memo: Option<&mut artik::ArtikMemo<F>>,
) -> Result<SlotEnv<F>, WitnessError> {
    let top = compile_body(&prove_ir.body);
    let templates: FxHashMap<&str, HintTemplate> = prove_ir
        .component_bodies
        .iter()
        .map(|(key, body)| (key.as_str(), compile_body(body)))
        .collect();

    // Seed exactly as the reference walk does: all inputs, then
    // captures without overwriting an input of the same name.
    let mut env = SlotEnv::new();
    for (name, val) in inputs {
        env.write(name, *val);
    }
    for (name, val) in captures {
        let slot = env.slot(name);
        if env.get(slot).is_none() {
            env.set(slot, FieldElement::<F>::from_u64(*val));
        }
    }

    let mut cx = Cx {
        env,
        captures,
        templates: &templates,
        memo,
        scratch: String::new(),
        signal_scratch: Vec::new(),
        slot_scratch: Vec::new(),
        spec: Speculation::default(),
        deferred: Vec::new(),
    };
    let top_inst = Instance::new(String::new(), &top, Vec::new(), None);
    replay_ops(&top.ops, &top_inst, &mut cx)?;
    Ok(cx.env)
}

pub(super) fn replay_ops<'t, F: FieldBackend>(
    ops: &'t [TOp],
    inst: &Instance<'t, '_, F>,
    cx: &mut Cx<'t, '_, F>,
) -> Result<(), WitnessError> {
    // `If`s walked on both branches that parked a fault are pushed on
    // the shared `cx.deferred` stack and settled once this body has been
    // walked (see `Speculation`). This frame owns `deferred_mark..`;
    // nested walks drain their own tail before returning, so a plain
    // length mark (no per-frame `Vec`, no drop glue) delimits it.
    let deferred_mark = cx.deferred.len();
    for op in ops {
        match op {
            TOp::Let { name, value } => {
                if let Ok(val) = eval(*value, inst, cx) {
                    let slot = resolve(*name, inst, cx);
                    cx.env.set(slot, val);
                }
            }
            TOp::WitnessHint { name, hint } => {
                let res = eval(*hint, inst, cx);
                if let Some(val) = cx.spec.hint_value(res, || inst.display_name(*name))? {
                    let slot = resolve(*name, inst, cx);
                    cx.env.set(slot, val);
                }
            }
            TOp::LetIndexed {
                array,
                index,
                value,
            }
            | TOp::WitnessHintIndexed {
                array,
                index,
                hint: value,
            } => {
                let (idx, val) = (eval_u64(*index, inst, cx), eval(*value, inst, cx));
                let (idx, val) = if matches!(op, TOp::WitnessHintIndexed { .. }) {
                    (
                        cx.spec.hint_value(idx, || inst.display_name(*array))?,
                        cx.spec.hint_value(val, || inst.display_name(*array))?,
                    )
                } else {
                    (idx.ok(), val.ok())
                };
                if let (Some(idx), Some(val)) = (idx, val) {
                    qualify_into(
                        &mut cx.scratch,
                        &inst.prefix,
                        &inst.template.names[*array as usize],
                    );
                    push_underscore_u64(&mut cx.scratch, idx);
                    let slot = cx.env.slot(&cx.scratch);
                    cx.env.set(slot, val);
                }
            }
            TOp::LetArray { name, elements } => {
                for (i, elem) in elements.iter().enumerate() {
                    if let Ok(val) = eval(*elem, inst, cx) {
                        qualify_into(
                            &mut cx.scratch,
                            &inst.prefix,
                            &inst.template.names[*name as usize],
                        );
                        push_underscore_u64(&mut cx.scratch, i as u64);
                        let slot = cx.env.slot(&cx.scratch);
                        cx.env.set(slot, val);
                    }
                }
            }
            TOp::For { var, range, body } => {
                let (start, end) = resolve_range(range, inst, cx);
                if let (Some(start), Some(end)) = (start, end) {
                    let var_slot = resolve(*var, inst, cx);
                    for i in start..end {
                        cx.env.set(var_slot, FieldElement::<F>::from_u64(i));
                        replay_ops(body, inst, cx)?;
                    }
                } else {
                    replay_ops(body, inst, cx)?;
                }
            }
            TOp::If {
                cond,
                then_body,
                else_body,
            } => match eval(*cond, inst, cx) {
                Ok(val) => {
                    if val != FieldElement::<F>::zero() {
                        replay_ops(then_body, inst, cx)?;
                    } else {
                        replay_ops(else_body, inst, cx)?;
                    }
                }
                Err(HintFault::Unevaluable) => {
                    // Unknown condition: walk both branches, parking
                    // any hard fault until the condition is known.
                    let outer = cx.spec.begin();
                    replay_ops(then_body, inst, cx)?;
                    let then_fault = cx.spec.take_branch_fault();
                    replay_ops(else_body, inst, cx)?;
                    let else_fault = cx.spec.take_branch_fault();
                    cx.spec.end(outer);
                    cx.deferred
                        .extend(DeferredIf::new(*cond, then_fault, else_fault));
                }
                // The condition itself faulted with every operand
                // known: neither branch can be chosen.
                Err(fault) => cx.spec.raise(fault_error(fault, "`if` condition"))?,
            },
            TOp::Assert { expr, message } => {
                if let Ok(val) = eval(*expr, inst, cx) {
                    if val == FieldElement::<F>::zero() {
                        let msg = message
                            .as_deref()
                            .unwrap_or("circom assert() failed during witness computation");
                        return Err(WitnessError {
                            message: msg.to_string(),
                        });
                    }
                }
            }
            TOp::WitnessCall {
                output_bindings,
                input_signals,
                program_bytes,
            } => {
                // Resolve input signals in order; if any is not yet
                // computed, skip this call permanently — exactly the
                // reference walk's behavior.
                cx.signal_scratch.clear();
                let mut all_resolved = true;
                for expr in input_signals {
                    match eval(*expr, inst, cx) {
                        Ok(v) => cx.signal_scratch.push(v),
                        Err(HintFault::Unevaluable) => {
                            all_resolved = false;
                            break;
                        }
                        // An argument that faulted with every operand
                        // known is a failed hint, not a missing input.
                        Err(fault) => {
                            let target = output_bindings
                                .first()
                                .map_or_else(|| "<call>".to_string(), |n| inst.display_name(*n));
                            cx.spec.raise(fault_error(
                                fault,
                                &format!("witness hint for `{target}`"),
                            ))?;
                            all_resolved = false;
                            break;
                        }
                    }
                }
                if !all_resolved {
                    continue;
                }

                cx.slot_scratch.clear();
                cx.slot_scratch
                    .resize(output_bindings.len(), FieldElement::<F>::zero());
                let ran = match cx.memo.as_deref_mut() {
                    Some(m) => m.run(program_bytes, &cx.signal_scratch, &mut cx.slot_scratch),
                    None => {
                        artik::execute_into(program_bytes, &cx.signal_scratch, &mut cx.slot_scratch)
                    }
                };
                if let Err(e) = ran {
                    // A fault while executing the call is a failed
                    // hint like a faulting argument: abort, or park it
                    // when speculating and leave the outputs unbound.
                    cx.spec.raise(artik_call_error(&e))?;
                    continue;
                }

                for (i, name) in output_bindings.iter().enumerate() {
                    let val = cx.slot_scratch[i];
                    let slot = resolve(*name, inst, cx);
                    cx.env.set(slot, val);
                }
            }
            TOp::ComponentCall {
                body_key,
                comp_name,
                param_subs,
            } => {
                let template = cx
                    .templates
                    .get(body_key.as_str())
                    .ok_or_else(|| WitnessError {
                        message: format!("ComponentCall references unknown body key `{body_key}`"),
                    })?;
                qualify_into(
                    &mut cx.scratch,
                    &inst.prefix,
                    &inst.template.names[*comp_name as usize],
                );
                let child_prefix = cx.scratch.clone();
                let mut subs: Vec<(&'t str, SubBinding<F>)> = Vec::with_capacity(param_subs.len());
                for (param, expr) in param_subs {
                    let value = eval(*expr, inst, cx).ok();
                    subs.push((param.as_str(), SubBinding { expr: *expr, value }));
                }
                let child = Instance::new(child_prefix, template, subs, Some(inst));
                replay_ops(&template.ops, &child, cx)?;
            }
        }
    }
    if cx.deferred.len() > deferred_mark {
        settle_deferred_from(deferred_mark, inst, cx)?;
    }
    Ok(())
}

/// Settle the `If`s this body deferred (`cx.deferred[deferred_mark..]`),
/// in walk order, now that the whole body has been replayed. The tail is
/// detached up front, so `cx.deferred` is back at `deferred_mark` on
/// every exit path. Out of line: only bodies that parked a fault in a
/// both-branch `If` ever get here.
#[cold]
#[inline(never)]
fn settle_deferred_from<'t, F: FieldBackend>(
    deferred_mark: usize,
    inst: &Instance<'t, '_, F>,
    cx: &mut Cx<'t, '_, F>,
) -> Result<(), WitnessError> {
    let pending_ifs = cx.deferred.split_off(deferred_mark);
    for pending in pending_ifs {
        let taken = eval(pending.cond, inst, cx).map(|v| v != FieldElement::<F>::zero());
        if let Some(err) = pending.settle(taken) {
            cx.spec.raise(err)?;
        }
    }
    Ok(())
}

/// Resolve a for-range to `(start, end)` bounds, mirroring the
/// composition of `mangle_range` (which substitutes the instance's
/// params into the range) with the reference walk's range arm.
fn resolve_range<F: FieldBackend>(
    range: &TRange,
    inst: &Instance<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) -> (Option<u64>, Option<u64>) {
    match range {
        TRange::Literal { start, end } => (Some(*start), Some(*end)),
        TRange::WithCapture { start, cap } => {
            let cap_name = &inst.template.names[*cap as usize];
            let end = match (inst.lookup_sub(cap_name.as_str()), inst.parent) {
                (Some(binding), Some(parent)) => {
                    match &parent.template.exprs[binding.expr as usize] {
                        // A constant argument folds the range to a
                        // literal bound; a constant that does not fit
                        // u64 leaves the capture name to be looked up
                        // (and in practice missed) in the captures map.
                        TExpr::Const(fc) => match fc.to_u64() {
                            Some(end) => Some(end),
                            None => captures_lookup(inst, cap_name, cx),
                        },
                        // A non-constant argument becomes a computed
                        // bound over the substituted expression. A
                        // capture CHAIN whose head is a non-u64
                        // constant resolves to None here without the
                        // captures-map fallback the collapsed textual
                        // substitution would take; capture values are
                        // u64, so the lowering cannot produce a
                        // qualified entry that case could hit.
                        _ => const_eval(binding.expr, parent, cx),
                    }
                }
                _ => captures_lookup(inst, cap_name, cx),
            };
            (Some(*start), end)
        }
        TRange::WithExpr { start, expr } => (Some(*start), const_eval(*expr, inst, cx)),
        TRange::Array => (None, None),
    }
}

/// `captures.get` under the instance-qualified capture name.
fn captures_lookup<F: FieldBackend>(
    inst: &Instance<'_, '_, F>,
    cap_name: &str,
    cx: &mut Cx<'_, '_, F>,
) -> Option<u64> {
    qualify_into(&mut cx.scratch, &inst.prefix, cap_name);
    cx.captures.get(cx.scratch.as_str()).copied()
}

/// Const-only u64 evaluator for loop bounds. Mirrors the reference
/// `eval_const_expr_u64`: constants, captures (resolved through the
/// substitution chain), and the four arithmetic operators; everything
/// else — including plain variables — is not a constant bound.
pub(super) fn const_eval<F: FieldBackend>(
    eid: ExprId,
    inst: &Instance<'_, '_, F>,
    cx: &mut Cx<'_, '_, F>,
) -> Option<u64> {
    match &inst.template.exprs[eid as usize] {
        TExpr::Const(fc) => fc.to_u64(),
        TExpr::Capture(nid) => {
            let name = &inst.template.names[*nid as usize];
            match (inst.lookup_sub(name.as_str()), inst.parent) {
                (Some(binding), Some(parent)) => const_eval(binding.expr, parent, cx),
                _ => captures_lookup(inst, name, cx),
            }
        }
        TExpr::BinOp { op, lhs, rhs } => {
            let l = const_eval(*lhs, inst, cx)?;
            let r = const_eval(*rhs, inst, cx)?;
            match op {
                CircuitBinOp::Add => Some(l.wrapping_add(r)),
                CircuitBinOp::Sub => Some(l.wrapping_sub(r)),
                CircuitBinOp::Mul => Some(l.wrapping_mul(r)),
                CircuitBinOp::Div => l.checked_div(r),
            }
        }
        _ => None,
    }
}
