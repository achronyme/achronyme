use std::collections::HashMap;

use ir_forge::types::mangle::mangle_nodes;
use ir_forge::types::{CircuitExpr, CircuitNode, ForRange, ProveIR};
use memory::{FieldBackend, FieldElement};

use super::error::{
    artik_call_error, fault_error, DeferredIf, HintFault, Speculation, WitnessError,
};
use super::eval::{eval_const_expr_u64, eval_hint, eval_hint_u64};
use super::replay::{compute_via_templates, compute_via_templates_env, compute_via_templates_fx};
use super::slot_env::SlotEnv;

/// Compute all witness hint values from a ProveIR body.
///
/// Takes user-provided inputs and evaluates `WitnessHint` expressions
/// in order, building up a map of signal_name → FieldElement.
/// Later hints can reference earlier-computed values.
///
/// Runs the slot-addressed template replay (see [`super::replay`]);
/// [`compute_witness_hints_reference`] is the equivalent reference
/// interpreter the replay is pinned against.
///
/// Returns `Err` if a Circom `assert()` fails during witness computation.
pub fn compute_witness_hints<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
) -> Result<HashMap<String, FieldElement<F>>, WitnessError> {
    compute_via_templates(prove_ir, inputs, &HashMap::new(), None)
}

/// Compute witness hints with capture values (template parameters).
///
/// Captures are needed to resolve For loop bounds like `for i < n`
/// where `n` is a template parameter.
///
/// Returns `Err` if a Circom `assert()` fails during witness computation.
pub fn compute_witness_hints_with_captures<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
) -> Result<HashMap<String, FieldElement<F>>, WitnessError> {
    compute_via_templates(prove_ir, inputs, captures, None)
}

/// Same as [`compute_witness_hints_with_captures`], but routes every Artik
/// `WitnessCall` through `memo`.
///
/// A circom big-integer `<--` hint is lifted into an Artik program that is
/// also re-executed by the R1CS witness fill of the same proof. Running
/// this hint walk first with a shared `memo` turns each of the fill's
/// identical executions into a cache hit. The returned env — and every
/// hint value in it — is identical to the non-memoized path.
pub fn compute_witness_hints_with_captures_memo<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    memo: &mut artik::ArtikMemo<F>,
) -> Result<HashMap<String, FieldElement<F>>, WitnessError> {
    compute_via_templates(prove_ir, inputs, captures, Some(memo))
}

/// Fast `FxHashMap` counterpart of [`compute_witness_hints_with_captures_memo`].
///
/// The returned map already contains all entries from `inputs` (seeded first)
/// plus every computed hint value, so callers do not need to re-hash the map
/// into a second `HashMap`.
pub fn compute_witness_hints_with_captures_memo_fx<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    memo: &mut artik::ArtikMemo<F>,
) -> Result<rustc_hash::FxHashMap<String, FieldElement<F>>, WitnessError> {
    compute_via_templates_fx(prove_ir, inputs, captures, Some(memo))
}

/// Zero-rehash counterpart of [`compute_witness_hints_with_captures_memo_fx`]:
/// returns the replay's [`SlotEnv`] directly so callers (`R1CSCompiler::fill_witness_with`)
/// can query declared signal names without materializing a second multi-million-entry
/// `HashMap`.
pub fn compute_witness_hints_with_captures_memo_env<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    memo: &mut artik::ArtikMemo<F>,
) -> Result<SlotEnv<F>, WitnessError> {
    compute_via_templates_env(prove_ir, inputs, captures, Some(memo))
}

/// Reference interpreter for the hints walk: the recursive,
/// mangle-and-clone evaluator over `CircuitNode` bodies that defines
/// the walk's semantics (skip-on-unevaluable, both-branch `If` on an
/// unknown condition, flat textual namespace, overwrite-on-rewrite).
///
/// The production entry points run the slot-addressed template replay
/// instead; differential tests assert both produce equal maps. Public
/// so external test suites and probes can compare against it.
pub fn compute_witness_hints_reference<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
) -> Result<HashMap<String, FieldElement<F>>, WitnessError> {
    compute_witness_hints_inner(prove_ir, inputs, captures, None)
}

fn compute_witness_hints_inner<F: FieldBackend>(
    prove_ir: &ProveIR,
    inputs: &HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    memo: Option<&mut artik::ArtikMemo<F>>,
) -> Result<HashMap<String, FieldElement<F>>, WitnessError> {
    let mut env: HashMap<String, FieldElement<F>> = inputs.clone();
    // Seed env with capture values so expressions like `1 << n` can
    // evaluate when `n` is a template parameter / capture.
    for (name, val) in captures {
        env.entry(name.clone())
            .or_insert_with(|| FieldElement::<F>::from_u64(*val));
    }
    collect_hints_recursive(
        &prove_ir.body,
        &mut env,
        captures,
        &prove_ir.component_bodies,
        memo,
        &mut Speculation::default(),
    )?;
    Ok(env)
}

fn collect_hints_recursive<F: FieldBackend>(
    nodes: &[CircuitNode],
    env: &mut HashMap<String, FieldElement<F>>,
    captures: &HashMap<String, u64>,
    comp_bodies: &HashMap<String, Vec<CircuitNode>>,
    mut memo: Option<&mut artik::ArtikMemo<F>>,
    spec: &mut Speculation,
) -> Result<(), WitnessError> {
    // `If`s walked on both branches that parked a fault; settled once
    // this body has been walked (see `Speculation`).
    let mut deferred: Vec<DeferredIf<&CircuitExpr>> = Vec::new();
    for node in nodes {
        match node {
            CircuitNode::WitnessHint { name, hint, .. } => {
                if let Some(val) = spec.hint_value(eval_hint(hint, env), || name.clone())? {
                    env.insert(name.clone(), val);
                }
            }
            CircuitNode::WitnessHintIndexed {
                array, index, hint, ..
            } => {
                let idx = spec.hint_value(eval_hint_u64(index, env), || array.clone())?;
                let val = spec.hint_value(eval_hint(hint, env), || array.clone())?;
                if let (Some(idx), Some(val)) = (idx, val) {
                    let elem_name = format!("{array}_{idx}");
                    env.insert(elem_name, val);
                }
            }
            CircuitNode::Let { name, value, .. } => {
                if let Ok(val) = eval_hint(value, env) {
                    env.insert(name.clone(), val);
                }
            }
            CircuitNode::LetIndexed {
                array,
                index,
                value,
                ..
            } => {
                if let (Ok(idx), Ok(val)) = (eval_hint_u64(index, env), eval_hint(value, env)) {
                    let elem_name = format!("{array}_{idx}");
                    env.insert(elem_name, val);
                }
            }
            CircuitNode::For {
                var, range, body, ..
            } => {
                let (start, end) = match range {
                    ForRange::Literal { start, end } => (Some(*start), Some(*end)),
                    ForRange::WithCapture { start, end_capture } => {
                        (Some(*start), captures.get(end_capture).copied())
                    }
                    ForRange::WithExpr { start, end_expr } => {
                        let end_val = eval_const_expr_u64(end_expr, captures);
                        (Some(*start), end_val)
                    }
                    ForRange::Array(_) => (None, None),
                };
                if let (Some(start), Some(end)) = (start, end) {
                    for i in start..end {
                        env.insert(var.clone(), FieldElement::<F>::from_u64(i));
                        collect_hints_recursive(
                            body,
                            env,
                            captures,
                            comp_bodies,
                            memo.as_deref_mut(),
                            spec,
                        )?;
                    }
                } else {
                    collect_hints_recursive(
                        body,
                        env,
                        captures,
                        comp_bodies,
                        memo.as_deref_mut(),
                        spec,
                    )?;
                }
            }
            CircuitNode::If {
                cond,
                then_body,
                else_body,
                ..
            } => match eval_hint(cond, env) {
                Ok(val) => {
                    let taken = if val != FieldElement::<F>::zero() {
                        then_body
                    } else {
                        else_body
                    };
                    collect_hints_recursive(
                        taken,
                        env,
                        captures,
                        comp_bodies,
                        memo.as_deref_mut(),
                        spec,
                    )?;
                }
                Err(HintFault::Unevaluable) => {
                    // Unknown condition: walk both branches, parking
                    // any hard fault until the condition is known.
                    let outer = spec.begin();
                    collect_hints_recursive(
                        then_body,
                        env,
                        captures,
                        comp_bodies,
                        memo.as_deref_mut(),
                        spec,
                    )?;
                    let then_fault = spec.take_branch_fault();
                    collect_hints_recursive(
                        else_body,
                        env,
                        captures,
                        comp_bodies,
                        memo.as_deref_mut(),
                        spec,
                    )?;
                    let else_fault = spec.take_branch_fault();
                    spec.end(outer);
                    deferred.extend(DeferredIf::new(cond, then_fault, else_fault));
                }
                // The condition itself faulted with every operand
                // known: neither branch can be chosen.
                Err(fault) => spec.raise(fault_error(fault, "`if` condition"))?,
            },
            CircuitNode::Assert { expr, message, .. } => {
                if let Ok(val) = eval_hint(expr, env) {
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
            CircuitNode::WitnessCall {
                output_bindings,
                input_signals,
                program_bytes,
                ..
            } => {
                // Resolve input signals from env. If any aren't yet
                // computed, skip this call (later passes may fill them
                // in). For the main SHA-256 lift this is unreachable in
                // practice — the lift's input_signals are sub-template
                // outputs that always precede the call in the body.
                let mut signal_vec: Vec<FieldElement<F>> = Vec::with_capacity(input_signals.len());
                let mut all_resolved = true;
                for expr in input_signals {
                    match eval_hint(expr, env) {
                        Ok(v) => signal_vec.push(v),
                        Err(HintFault::Unevaluable) => {
                            all_resolved = false;
                            break;
                        }
                        // An argument that faulted with every operand
                        // known is a failed hint, not a missing input.
                        Err(fault) => {
                            let target = output_bindings.first().map_or("<call>", String::as_str);
                            spec.raise(fault_error(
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

                let mut slot_vec: Vec<FieldElement<F>> =
                    vec![FieldElement::<F>::zero(); output_bindings.len()];
                let ran = match memo.as_deref_mut() {
                    Some(m) => m.run(program_bytes, &signal_vec, &mut slot_vec),
                    None => artik::execute_into(program_bytes, &signal_vec, &mut slot_vec),
                };
                if let Err(e) = ran {
                    // A fault while executing the call is a failed
                    // hint like a faulting argument: abort, or park it
                    // when speculating and leave the outputs unbound.
                    spec.raise(artik_call_error(&e))?;
                    continue;
                }

                for (name, val) in output_bindings.iter().zip(slot_vec.iter()) {
                    env.insert(name.clone(), *val);
                }
            }
            CircuitNode::LetArray { name, elements, .. } => {
                // Compile-time array alias (e.g. `var outCalc[256] = sha256compression(...)`).
                // The lift emits `LetArray { name, elements: [Var(artik_out_0), ...] }` so
                // later `ArrayIndex { array: name, index: i }` references can resolve through
                // to the underlying outputs. Without this, alias arrays produced by Artik
                // (or any compile-time array binding) never materialize in env, breaking
                // hint propagation through templates that wrap their outputs in a `var`.
                for (i, elem) in elements.iter().enumerate() {
                    if let Ok(val) = eval_hint(elem, env) {
                        env.insert(format!("{name}_{i}"), val);
                    }
                }
            }
            CircuitNode::ComponentCall {
                body_key,
                comp_name,
                param_subs,
                ..
            } => {
                // A deferred component instance. Its internal hint
                // nodes live in the shared body, not here; expand it
                // with the same canonical mangle the instantiator
                // uses so the witness values are identical to an
                // inlined copy. Transient — one mangled body resident
                // per call.
                let body = comp_bodies.get(body_key).ok_or_else(|| WitnessError {
                    message: format!("ComponentCall references unknown body key `{body_key}`"),
                })?;
                let subs: HashMap<String, CircuitExpr> = param_subs.iter().cloned().collect();
                let mangled = mangle_nodes(body, comp_name, &subs);
                collect_hints_recursive(
                    &mangled,
                    env,
                    captures,
                    comp_bodies,
                    memo.as_deref_mut(),
                    spec,
                )?;
            }
            // No witness hints to collect — these emit constraints
            // only, declare slots, or are evaluated structurally.
            CircuitNode::AssertEq { .. }
            | CircuitNode::Expr { .. }
            | CircuitNode::Decompose { .. }
            | CircuitNode::WitnessArrayDecl { .. } => {}
        }
    }
    for pending in deferred {
        let taken = eval_hint(pending.cond, env).map(|v| v != FieldElement::<F>::zero());
        if let Some(err) = pending.settle(taken) {
            spec.raise(err)?;
        }
    }
    Ok(())
}
