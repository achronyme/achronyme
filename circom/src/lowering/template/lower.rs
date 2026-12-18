//! Library-mode entry point for template lowering.
//!
//! [`lower_template_with_captures`] runs the full lowering pipeline
//! against a caller-supplied captures map and public-signal list — the
//! [`super::lower_template`] wrapper above just turns a `MainComponent`
//! into those two arguments before delegating here.

use std::collections::{HashMap, HashSet};

use ir_forge::types::{FieldConst, ProveIR};

use super::captures::classify_captures;
use super::LowerTemplateResult;
use crate::ast::{CircomProgram, TemplateDef};
use crate::lowering::context::LoweringContext;
use crate::lowering::env::LoweringEnv;
use crate::lowering::error::LoweringError;
use crate::lowering::statements::lower_stmts;
use crate::lowering::utils::EvalValue;
use crate::lowering::{signals, utils};

/// Library-mode entry point: lower a template directly against a
/// caller-supplied captures map and public-signals list, without
/// requiring a synthetic [`crate::ast::MainComponent`].
///
/// This is what the off-circuit witness evaluator uses when
/// an `.ach` file calls an imported Circom template in VM mode —
/// there's no `component main` in sight and synthesizing a fake
/// AST just to thread captures through the old entry point would
/// fabricate spans and truncate non-`u64` values. Passing captures
/// directly keeps everything honest.
pub fn lower_template_with_captures(
    template: &TemplateDef,
    captures: &HashMap<String, FieldConst>,
    public_signals: &[String],
    program: &CircomProgram,
) -> Result<LowerTemplateResult, LoweringError> {
    let mut ctx = LoweringContext::from_program(program);
    lower_template_with_ctx(
        template,
        captures,
        &HashMap::new(),
        public_signals,
        &mut ctx,
    )
}

/// Same as [`lower_template_with_captures`] but accepts an additional
/// `array_captures` map for template parameters that the caller
/// supplied as compile-time array literals (e.g.
/// `component main = EscalarMul(8, [Gx, Gy])`). The values are
/// injected into the template's `env.known_array_values` so function
/// calls inside the body that take the array param as an argument
/// (`EscalarMulW4Table(base, k)`) can resolve it at compile time.
pub fn lower_template_with_captures_and_arrays(
    template: &TemplateDef,
    captures: &HashMap<String, FieldConst>,
    array_captures: &HashMap<String, EvalValue>,
    public_signals: &[String],
    program: &CircomProgram,
) -> Result<LowerTemplateResult, LoweringError> {
    let mut ctx = LoweringContext::from_program(program);
    lower_template_with_ctx(template, captures, array_captures, public_signals, &mut ctx)
}

/// Lower a template against a caller-provided [`LoweringContext`].
///
/// Used by the public `lower_template_*` entry points (which build
/// a fresh ctx) and by tests that need to enable the
/// [`crate::lowering::context::FlushTracker`] before lowering and
/// inspect the recorded ranges afterwards. Mutating `ctx` lets the
/// caller observe both the input configuration (e.g.
/// `flush_tracker.enable()`) and the output side-effects
/// (`flush_tracker.take()`).
pub(crate) fn lower_template_with_ctx<'a>(
    template: &'a TemplateDef,
    captures: &HashMap<String, FieldConst>,
    array_captures: &HashMap<String, EvalValue>,
    public_signals: &[String],
    ctx: &mut LoweringContext<'a>,
) -> Result<LowerTemplateResult, LoweringError> {
    for (name, &val) in captures {
        ctx.param_values.insert(name.clone(), val);
    }

    // Pre-evaluate compile-time var declarations in a single pass.
    // Scalars (e.g., `var nout = nbits(...)`) and arrays (e.g., `var C[n] = POSEIDON_C(t)`)
    // are computed together so that later vars can reference earlier ones
    // (e.g., `var nRoundsP = N_ROUNDS_P[t - 2]`).
    let precomputed =
        utils::precompute_all(&template.body.stmts, &ctx.param_values, &ctx.functions);

    // 1. Signal shapes, then the layout derived from them. The shapes
    //    are evaluated by walking the body in order, so a dimension
    //    sees the value its `var`s hold *at the `signal` statement*
    //    (`var m = 2; m = m + 1; signal input in[m];` is 3 wide), not
    //    the initial-value snapshot `precompute_all` takes. Everything
    //    below — the public interface, `env.arrays`, strides and the
    //    body's own `SignalDecl` lowering — is sized from these.
    let shapes = signals::compute_signal_shapes(
        &template.body.stmts,
        &template.params,
        &ctx.param_values,
        array_captures,
        &ctx.functions,
    );
    let layout =
        signals::extract_signal_layout_with_captures(template, captures, public_signals, &shapes)?;

    // Add pre-computed vars to param_values so they're available during body lowering.
    // Also inject into env.known_constants so that `Expr::Ident` lowering folds
    // them to `CircuitExpr::Const` — except for vars that are reassigned later
    // in the body (accumulators like `lc1 += ...`), which would produce wrong
    // values if folded. Template params and `var X; X = <const>;` patterns both
    // flow through here; the latter is needed for circomlib SHA256's
    // `var nBlocks; ...; nBlocks = (nBits+64)\512+1; paddedIn[nBlocks*512-k-1]`.
    // The same walk also finds the nested array literals written
    // element-wise, consumed when the env is built below.
    let (reassigned, written_nested_literals) =
        super::super::components::scan_template_var_writes(&template.body.stmts);
    for (name, val) in &precomputed.scalars {
        ctx.param_values.insert(name.clone(), *val);
    }

    // 2. Build lowering environment
    let mut env = LoweringEnv::new();
    env.written_nested_literals = written_nested_literals;

    // Input signals → env.inputs. Array-valued inputs (e.g.
    // `signal input hin[256]`) additionally register their length
    // in `env.arrays` so call-site shape inference (Artik lift) and
    // `env.resolve_array_element(name, i)` can find them.
    for input in &layout.public_inputs {
        env.inputs.insert(input.name.clone());
        if let Some(ir_forge::types::ArraySize::Literal(len)) = &input.array_size {
            env.register_array(input.name.clone(), *len);
        }
    }
    for input in &layout.witness_inputs {
        env.inputs.insert(input.name.clone());
        if let Some(ir_forge::types::ArraySize::Literal(len)) = &input.array_size {
            env.register_array(input.name.clone(), *len);
        }
    }

    // Output signals → env.locals (they'll be assigned in the body)
    for out in &layout.outputs {
        env.locals.insert(out.name.clone());
    }

    // Intermediate signals → env.locals
    for inter in &layout.intermediates {
        env.locals.insert(inter.name.clone());
    }

    // Template parameters → env.captures.
    // Skip params that arrived as array literals — they're resolved via
    // `env.known_array_values` (loaded below from `array_captures`); leaving
    // them in `captures` would emit `CircuitExpr::Capture(name)` for indexed
    // accesses that the instantiator cannot satisfy with a scalar value.
    for param in &template.params {
        if !array_captures.contains_key(param) {
            env.captures.insert(param.clone());
        }
    }

    // Inject pre-computed scalar vars into `known_constants` for identifier
    // folding. Skip reassigned vars (accumulators) to preserve correctness.
    for (name, val) in &precomputed.scalars {
        if !reassigned.contains(name) {
            env.known_constants.insert(name.clone(), *val);
        }
    }

    // Inject pre-computed array vars into the environment
    for (name, val) in precomputed.arrays {
        env.known_array_values.insert(name, val);
    }

    // Inject array template captures supplied by the caller (e.g. main
    // component instantiated with an array literal as a template arg).
    // Loaded after `precomputed.arrays` so a template-body `var X = ...`
    // does not shadow the caller-supplied param value.
    for (name, val) in array_captures {
        env.known_array_values
            .entry(name.clone())
            .or_insert_with(|| val.clone());
    }

    // Register signal-array sizes and multi-dimensional strides so
    // that indexed accesses like `pubkey[1][idx]` linearise as
    // `row * cols + idx`. A signal whose inner dimensions are not known
    // in this lowering gets no strides, and any multi-dimensional
    // access to it is rejected rather than linearised with stride 1.
    for shape in shapes.decls() {
        if let Some(total) = shape.total() {
            env.signal_sizes.insert(shape.name.clone(), total);
        }
        if let Some(strides) = shape.strides() {
            env.strides.insert(shape.name.clone(), strides);
        }
    }

    // Remove reassigned vars from `ctx.param_values` before body lowering so
    // accumulators / mutated vars never read their initial precomputed value
    // as a compile-time constant after being updated (signal shapes above
    // were evaluated against the exact value at each declaration).
    for name in &reassigned {
        if !captures.contains_key(name) {
            ctx.param_values.remove(name);
        }
    }

    // 3. Lower body statements
    let body = lower_stmts(&template.body.stmts, &mut env, ctx)?;

    // Invariant: the body registered every input array with exactly the
    // size the interface declares. A disagreement would mean the body's
    // constraints address elements the declared inputs do not have (or
    // leave declared inputs unconstrained).
    for input in layout.public_inputs.iter().chain(&layout.witness_inputs) {
        if let Some(ir_forge::types::ArraySize::Literal(declared)) = &input.array_size {
            let registered = env.arrays.get(&input.name).copied();
            if registered != Some(*declared) {
                return Err(LoweringError::new(
                    format!(
                        "internal: input signal array `{}` is declared with {declared} \
                         element(s) but the template body registered {}",
                        input.name,
                        registered.map_or_else(|| "none".to_string(), |n| n.to_string()),
                    ),
                    &template.span,
                ));
            }
        }
    }

    // 4. Classify captures.
    // Pass the array-capture param names so they are excluded from the
    // ProveIR captures list — they were resolved at lowering time via
    // `env.known_array_values` and have no scalar value the instantiator
    // could supply.
    let array_skip: HashSet<String> = array_captures.keys().cloned().collect();
    let captures = classify_captures(&template.params, &body, &array_skip);

    // 5. Convert output signals to public input declarations and collect names.
    //    In Circom, all `signal output` are public wires in the R1CS.
    let output_names: HashSet<String> = layout.outputs.iter().map(|o| o.name.clone()).collect();
    let mut all_public = layout.public_inputs;
    for out in &layout.outputs {
        all_public.push(out.to_input_decl());
    }

    // 6. Assemble ProveIR
    Ok(LowerTemplateResult {
        prove_ir: ProveIR {
            name: Some(template.name.clone()),
            public_inputs: all_public,
            witness_inputs: layout.witness_inputs,
            captures,
            body,
            capture_arrays: Vec::new(),
            // Shared bodies promoted out of `body` during lowering;
            // referenced by `CircuitNode::ComponentCall` instances.
            component_bodies: ctx.component_bodies.clone(),
        },
        output_names,
    })
}
