//! Component instantiation: inline Circom template bodies.
//!
//! When a Circom template instantiates a component:
//! ```circom
//! component c = Multiplier();
//! c.a <== x;
//! c.b <== y;
//! out <== c.out;
//! ```
//!
//! We inline the template body at the point where all input signals are wired,
//! mangling signal/variable names with the component prefix (`c_a`, `c_b`, `c_c`).
//!
//! The mangling format matches the existing `DotAccess` lowering in `expressions.rs`:
//! `component_field` (single underscore separator).

use std::collections::HashMap;
use std::rc::Rc;

use ir_forge::types::mangle::mangle_nodes;
use ir_forge::types::{CircuitBinOp, CircuitExpr, CircuitNode, FieldConst};

use crate::ast::TemplateDef;

use super::context::LoweringContext;
use super::env::LoweringEnv;
use super::error::LoweringError;
use super::signals::{collect_signal_names, compute_signal_shapes, SignalShapes};
use super::statements::lower_stmts;
use super::utils::EvalValue;

mod reassignments;

pub(super) use reassignments::scan_template_var_writes;

/// Inline a component's template body with mangled names.
///
/// Returns a list of `CircuitNode`s from the template body, with all
/// variable names prefixed by `comp_name_` and template parameter
/// captures substituted with argument expressions.
///
/// The caller is responsible for emitting the signal wirings (Let bindings)
/// before these nodes.
pub fn inline_component_body<'a>(
    comp_name: &str,
    template: &'a TemplateDef,
    template_args: &[CircuitExpr],
    parent_env: &LoweringEnv,
    ctx: &mut LoweringContext<'a>,
    span: &diagnostics::Span,
) -> Result<Vec<CircuitNode>, LoweringError> {
    inline_component_body_with_arrays(
        comp_name,
        template,
        template_args,
        &HashMap::new(),
        parent_env,
        ctx,
        span,
    )
}

/// Inline a component body, passing both scalar and array template arguments.
///
/// `array_args` maps parameter names to their compile-time array values
/// (e.g. `"C" → POSEIDON_C(t)` result).  These are injected into the
/// sub-template's `known_array_values` so that `C[expr]` resolves.
///
/// `const_inputs` maps signal input names (unmangled) to their constant
/// values.  These are injected into `known_constants` so the lowerer
/// emits `Const` instead of `Input` for those signals, enabling full
/// constant propagation through the sub-template body.
pub fn inline_component_body_with_arrays<'a>(
    comp_name: &str,
    template: &'a TemplateDef,
    template_args: &[CircuitExpr],
    array_args: &HashMap<String, EvalValue>,
    parent_env: &LoweringEnv,
    ctx: &mut LoweringContext<'a>,
    span: &diagnostics::Span,
) -> Result<Vec<CircuitNode>, LoweringError> {
    inline_component_body_impl(
        comp_name,
        template,
        template_args,
        array_args,
        &HashMap::new(),
        parent_env,
        ctx,
        span,
    )
}

/// Inline with constant signal input propagation.
#[allow(clippy::too_many_arguments)]
pub fn inline_component_body_with_const_inputs<'a>(
    comp_name: &str,
    template: &'a TemplateDef,
    template_args: &[CircuitExpr],
    array_args: &HashMap<String, EvalValue>,
    const_inputs: &HashMap<String, FieldConst>,
    parent_env: &LoweringEnv,
    ctx: &mut LoweringContext<'a>,
    span: &diagnostics::Span,
) -> Result<Vec<CircuitNode>, LoweringError> {
    inline_component_body_impl(
        comp_name,
        template,
        template_args,
        array_args,
        const_inputs,
        parent_env,
        ctx,
        span,
    )
}

#[allow(clippy::too_many_arguments)]
fn inline_component_body_impl<'a>(
    comp_name: &str,
    template: &'a TemplateDef,
    template_args: &[CircuitExpr],
    array_args: &HashMap<String, EvalValue>,
    const_inputs: &HashMap<String, FieldConst>,
    parent_env: &LoweringEnv,
    ctx: &mut LoweringContext<'a>,
    span: &diagnostics::Span,
) -> Result<Vec<CircuitNode>, LoweringError> {
    // Custom templates generate Plonk custom gates, not R1CS constraints.
    if template.modifiers.custom {
        return Err(LoweringError::with_code(
            format!(
                "template `{}` is declared as `custom` which generates Plonk custom gates; \
                 custom templates are not supported in R1CS mode — use a standard template instead",
                template.name
            ),
            "E205",
            span,
        ));
    }

    // Check recursion depth
    if ctx.inline_depth >= super::context::MAX_INLINE_DEPTH {
        return Err(LoweringError::new(
            format!(
                "component inlining depth limit ({}) exceeded — \
                 possible recursion via `{}`",
                super::context::MAX_INLINE_DEPTH,
                template.name,
            ),
            span,
        ));
    }
    ctx.inline_depth += 1;

    // Build parameter substitution map: param_name → arg_expr
    let mut param_subs: HashMap<String, CircuitExpr> = HashMap::new();
    for (i, param) in template.params.iter().enumerate() {
        if let Some(arg) = template_args.get(i) {
            param_subs.insert(param.clone(), arg.clone());
        }
    }

    // Param values from the template args (cache key + signal shapes),
    // resolved by the same helper the parent used when it registered
    // this component.
    let param_values = resolve_template_param_values(template, template_args, parent_env, ctx);

    // Signal shapes of this instance — the single source of truth for
    // its array sizes and strides. The parent registered `comp.sig`
    // from the shapes it saw at the declaration; the two views must be
    // identical, or the parent would wire / read flat slots the body
    // does not define. Checked before the cache lookup so a deferred
    // `ComponentCall` is covered too.
    let shapes = component_signal_shapes(template, &param_values, array_args, ctx);
    if let Err(e) = check_parent_agrees(comp_name, template, &shapes, parent_env, span) {
        ctx.inline_depth -= 1;
        return Err(e);
    }

    // Check body cache: only cache when const_inputs and array_args are empty,
    // since those guarantee identical lowered output for the same (template, params).
    let cacheable = const_inputs.is_empty() && array_args.is_empty();
    if cacheable {
        let cache_key = build_cache_key(&template.name, &param_values);
        if ctx.body_cache.contains_key(&cache_key) {
            // This `(template, params)` body was already lowered. Instead
            // of materializing a fresh name-mangled copy into the parent
            // body for every instance, promote the shared unmangled body
            // once and emit a single `ComponentCall` referencing it. The
            // instantiator re-runs the same canonical mangle when it
            // expands the call, so emitted constraints are byte-identical
            // to inlining — only the materialization is deferred, keeping
            // the parent body proportional to instance count rather than
            // instance count × body size.
            if !ctx.component_bodies.contains_key(&cache_key) {
                if let Some(body) = ctx.body_cache.get(&cache_key).cloned() {
                    ctx.component_bodies.insert(cache_key.clone(), body);
                }
            }
            ctx.inline_depth -= 1;
            return Ok(vec![CircuitNode::ComponentCall {
                body_key: cache_key,
                comp_name: comp_name.to_string(),
                param_subs: param_subs
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                span: None,
            }]);
        }
    }

    // Cache miss — full lowering

    // Build env for the sub-template (original signal names). Mark
    // it as inlined so the loop classifier knows the parent's
    // signal-array declarations and component bindings aren't in
    // scope here, and forces unroll for any indexed-assignment loop
    // (the SymbolicIndexedEffect path can't see across the inline
    // boundary).
    let mut env = LoweringEnv::new();
    env.is_inlined = true;
    // One walk of the body for both write scans: vars reassigned after
    // their declaration (consumed below, once the compile-time vars
    // are precomputed) and nested array literals written element-wise.
    let (reassigned, written_nested_literals) = scan_template_var_writes(&template.body.stmts);
    env.written_nested_literals = written_nested_literals;

    let signals = collect_signal_names(&template.body.stmts);
    for (name, sig_type) in &signals {
        match sig_type {
            crate::ast::SignalType::Input => {
                env.inputs.insert(name.clone());
            }
            crate::ast::SignalType::Output | crate::ast::SignalType::Intermediate => {
                env.locals.insert(name.clone());
            }
        }
    }
    for param in &template.params {
        // Don't add array params as captures — they're resolved via known_array_values
        if !array_args.contains_key(param) {
            env.captures.insert(param.clone());
        }
    }

    // Inject array args into the sub-template's known_array_values
    for (name, val) in array_args {
        env.known_array_values.insert(name.clone(), val.clone());
    }

    // Inject constant signal inputs so the lowerer emits `Const` instead
    // of `Input` for these signals. This enables constant propagation
    // through sub-template bodies (e.g., Montgomery operations with known
    // base points collapse to zero constraints).
    for (name, &val) in const_inputs {
        env.known_constants.insert(name.clone(), val);
    }

    // Save parent param_values and inject sub-template values
    let saved_params = ctx.param_values.clone();
    ctx.param_values = param_values.clone();

    // Inject template param values into known_constants so expressions like
    // `nWindows` resolve to Const during body lowering.
    for (name, &val) in &param_values {
        env.known_constants.insert(name.clone(), val);
    }

    // Pre-evaluate compile-time var declarations (single pass, arrays + scalars)
    let precomputed =
        super::utils::precompute_all(&template.body.stmts, &ctx.param_values, &ctx.functions);
    // Vars that are reassigned after their declaration (e.g., `lc1 += ...`,
    // `e2 = e2 + e2`; scanned above) must NOT be injected into
    // known_constants because they change value during the body lowering.
    for (name, val) in &precomputed.scalars {
        ctx.param_values.insert(name.clone(), *val);
        // Only inject into known_constants if the var is never reassigned.
        // This enables constant folding for true constants like `var A = ...`
        // in MontgomeryDouble, without breaking accumulators like `lc1`.
        if !reassigned.contains(name) {
            env.known_constants.insert(name.clone(), *val);
        }
    }
    for (name, val) in precomputed.arrays {
        env.known_array_values.insert(name, val);
    }

    // Register signal array sizes (so that `resolve_array_element`
    // works: `xL[i-1]` resolves to `xL_4` during loop unrolling) and
    // multi-dimensional strides, from the shapes. A signal with an
    // inner dimension that is not known here gets no strides; any
    // multi-dimensional access to it is rejected.
    for shape in shapes.decls() {
        if let Some(total_size) = shape.total() {
            env.signal_sizes.insert(shape.name.clone(), total_size);
            env.arrays.insert(shape.name.clone(), total_size);
            for i in 0..total_size {
                env.locals.insert(format!("{}_{i}", shape.name));
            }
        }
        if let Some(strides) = shape.strides() {
            env.strides.insert(shape.name.clone(), strides);
        }
    }

    // Remove reassigned vars from `ctx.param_values` before body lowering so
    // accumulators / mutated vars never read a stale precomputed constant
    // (signal shapes above were evaluated against the exact value at
    // each declaration).
    for name in &reassigned {
        if !param_values.contains_key(name) {
            ctx.param_values.remove(name);
        }
    }

    // Lower template body with original names
    let nodes = lower_stmts(&template.body.stmts, &mut env, ctx)?;

    // Restore parent param_values
    ctx.param_values = saved_params;

    // Cache the unmangled body for future instances. The eager inline
    // path runs `propagate_const_nodes` over the *mangled* body,
    // lifting that instance's constant outputs into the parent env
    // under prefixed names. A deferred `ComponentCall` skips that scan,
    // so the constant outputs are captured here, once, in body-walk
    // order with unmangled names: every later HIT replays them with
    // the instance's mangle prefix (`wiring::inline_into`), which
    // reproduces exactly the names and values the eager scan inserts
    // (`mangle_name` is a uniform prefix, and constant folding is
    // structural ⇒ the lifted set is instance-invariant modulo that
    // prefix). A body with no constant outputs gets an empty signature
    // and its hits behave exactly as before. (`const_inputs`/
    // `array_args` emptiness — the `cacheable` predicate — still gates
    // *inputs*, guaranteeing the lowered body is identical across
    // instances modulo the prefix.)
    if cacheable {
        let cache_key = build_cache_key(&template.name, &param_values);
        let const_outputs = super::statements::wiring::collect_const_lifts(&nodes);
        ctx.body_const_outputs
            .insert(cache_key.clone(), const_outputs);
        ctx.body_cache.insert(cache_key, nodes.clone());
    }

    // Mangle all names and substitute captures
    let mangled = mangle_nodes(&nodes, comp_name, &param_subs);

    ctx.inline_depth -= 1;
    Ok(mangled)
}

/// Register a component's signals in the parent environment (with
/// mangled names): locals, array sizes, per-element names and
/// multi-dimensional strides.
///
/// Sizes and strides come from [`component_signal_shapes`] — the very
/// shapes `inline_component_body_*` sizes the sub-template body with —
/// so `c.out[r][i]` in the parent addresses the flat slot the body
/// defines. A signal whose dimensions are not compile-time constants
/// even though every template argument is known is an error; one whose
/// dimensions depend on an argument with no known value here is left
/// without size/strides (multi-dimensional accesses to it are then
/// rejected instead of being linearised with a made-up stride).
pub fn register_component_locals(
    comp_name: &str,
    template: &TemplateDef,
    template_args: &[CircuitExpr],
    array_args: &HashMap<String, EvalValue>,
    parent_env: &mut LoweringEnv,
    ctx: &mut LoweringContext<'_>,
) -> Result<(), LoweringError> {
    let param_values = resolve_template_param_values(template, template_args, parent_env, ctx);
    let shapes = component_signal_shapes(template, &param_values, array_args, ctx);

    for shape in shapes.decls() {
        for (pos, dim) in shape.dims.iter().enumerate() {
            if *dim == super::signals::DimShape::Unresolved {
                return Err(super::signals::unresolved_dimension_error(shape, pos));
            }
        }
    }

    let signals = collect_signal_names(&template.body.stmts);
    for (name, _) in &signals {
        parent_env.locals.insert(format!("{comp_name}.{name}"));
    }

    for shape in shapes.decls() {
        let mangled_array = format!("{comp_name}.{}", shape.name);
        if let Some(strides) = shape.strides() {
            parent_env.strides.insert(mangled_array.clone(), strides);
        }
        if let Some(total_size) = shape.total() {
            parent_env.arrays.insert(mangled_array.clone(), total_size);
            // Register individual elements as locals: mux.out_0, mux.out_1, ...
            for i in 0..total_size {
                parent_env.locals.insert(format!("{mangled_array}_{i}"));
            }
        }
    }
    Ok(())
}

/// Values of a template's parameters, from the lowered argument
/// expressions of one instantiation.
///
/// The one resolver for both sides of a component boundary (the
/// parent's registration and the body's inlining): a constant, a name
/// with a known compile-time value, or arithmetic over those. A
/// parameter whose argument does not resolve is simply absent.
///
/// A name is looked up in the parent's `bound_const_vars` first — the
/// live value of a `var` at this point of the body, including one
/// declared inside a taken `if` branch (`if (n > 1) { var w = 3; c =
/// T(w); }`), which the up-front precompute never sees — then in
/// `ctx.param_values`.
fn resolve_template_param_values(
    template: &TemplateDef,
    template_args: &[CircuitExpr],
    parent_env: &LoweringEnv,
    ctx: &LoweringContext<'_>,
) -> HashMap<String, FieldConst> {
    let lookup = |name: &str| {
        parent_env
            .bound_const_vars
            .get(name)
            .or_else(|| ctx.param_values.get(name))
            .copied()
    };
    let mut param_values: HashMap<String, FieldConst> = HashMap::new();
    for (i, param) in template.params.iter().enumerate() {
        if let Some(arg) = template_args.get(i) {
            if let Some(val) = try_eval_circuit_expr_fc(arg, &lookup) {
                param_values.insert(param.clone(), val);
            }
        }
    }
    param_values
}

/// Signal shapes of `template` instantiated with `param_values` /
/// `array_args` — see [`compute_signal_shapes`]. Cached per
/// `(template, params, array arguments)`, so the parent's registration
/// of a component and the inlining of its body share one evaluation
/// (and are, by construction, the same shapes).
fn component_signal_shapes(
    template: &TemplateDef,
    param_values: &HashMap<String, FieldConst>,
    array_args: &HashMap<String, EvalValue>,
    ctx: &mut LoweringContext<'_>,
) -> Rc<SignalShapes> {
    let mut cache_key = build_cache_key(&template.name, param_values);
    if !array_args.is_empty() {
        // Array arguments are part of the instance's identity: spell
        // them out (sorted by parameter name) after a separator no
        // scalar key contains.
        use std::fmt::Write;
        let mut arrays: Vec<_> = array_args.iter().collect();
        arrays.sort_by_key(|(name, _)| name.as_str());
        for (name, value) in arrays {
            let _ = write!(cache_key, "|{name}={value:?}");
        }
    }
    if let Some(shapes) = ctx.signal_shape_cache.get(&cache_key) {
        return Rc::clone(shapes);
    }
    let shapes = Rc::new(compute_signal_shapes(
        &template.body.stmts,
        &template.params,
        param_values,
        array_args,
        &ctx.functions,
    ));
    ctx.signal_shape_cache.insert(cache_key, Rc::clone(&shapes));
    shapes
}

/// Verify that the parent's registered view of `comp_name`'s signal
/// arrays (sizes and strides under `comp.sig`) is the one the body is
/// about to be lowered with.
fn check_parent_agrees(
    comp_name: &str,
    template: &TemplateDef,
    shapes: &SignalShapes,
    parent_env: &LoweringEnv,
    span: &diagnostics::Span,
) -> Result<(), LoweringError> {
    for shape in shapes.decls() {
        let mangled = format!("{comp_name}.{}", shape.name);
        // The parent registered nothing where the body has a size /
        // strides (`(None, Some(_))`) is a disagreement too: the
        // parent would address `comp.sig[i][j]` without the layout the
        // body defines its slots with. The converse (`(Some(_),
        // None)`) cannot be told apart from a parent-side array of
        // another origin and is caught when the body declares the
        // signal.
        let size_differs = match (parent_env.arrays.get(&mangled), shape.total()) {
            (Some(parent), Some(child)) => *parent != child,
            (None, Some(_)) => true,
            _ => false,
        };
        let strides_differ = match (parent_env.strides.get(&mangled), shape.strides()) {
            (Some(parent), Some(child)) => *parent != child,
            (None, Some(_)) => true,
            _ => false,
        };
        if size_differs || strides_differ {
            return Err(LoweringError::with_code(
                format!(
                    "component `{comp_name}` (template `{}`): signal `{}` has a different \
                     shape at its instantiation than at the point its inputs were \
                     wired; the template arguments must be the same compile-time \
                     constants at both points",
                    template.name, shape.name
                ),
                "E214",
                span,
            ));
        }
    }
    Ok(())
}

/// Try to evaluate a `CircuitExpr` to a `FieldConst` using a context of known values.
///
/// Handles `Const`, `Var`/`Capture` lookups, and basic arithmetic (`Add`, `Sub`, `Mul`, `Div`).
/// Used to resolve expression-valued template args like `(r+1)*t`.
fn try_eval_circuit_expr_fc(
    expr: &CircuitExpr,
    context: &dyn Fn(&str) -> Option<FieldConst>,
) -> Option<FieldConst> {
    use super::utils::BigVal;
    match expr {
        CircuitExpr::Const(fc) => Some(*fc),
        CircuitExpr::Var(name) | CircuitExpr::Capture(name) => context(name),
        CircuitExpr::BinOp { op, lhs, rhs } => {
            let l = BigVal::from_field_const(try_eval_circuit_expr_fc(lhs, context)?);
            let r = BigVal::from_field_const(try_eval_circuit_expr_fc(rhs, context)?);
            let result = match op {
                CircuitBinOp::Add => l.add(r),
                CircuitBinOp::Sub => l.sub(r),
                CircuitBinOp::Mul => l.mul(r),
                _ => return None,
            };
            Some(result.to_field_const())
        }
        CircuitExpr::IntDiv { lhs, rhs, .. } => {
            let l = BigVal::from_field_const(try_eval_circuit_expr_fc(lhs, context)?);
            let r = BigVal::from_field_const(try_eval_circuit_expr_fc(rhs, context)?);
            Some(l.div(r)?.to_field_const())
        }
        CircuitExpr::IntMod { lhs, rhs, .. } => {
            let l = BigVal::from_field_const(try_eval_circuit_expr_fc(lhs, context)?);
            let r = BigVal::from_field_const(try_eval_circuit_expr_fc(rhs, context)?);
            Some(l.rem(r)?.to_field_const())
        }
        _ => None,
    }
}

/// Build a cache key for the body cache from template name and param values.
///
/// The key uniquely identifies the lowered body for a (template, params)
/// combination. Templates with the same name and same param values produce
/// identical lowered bodies (before mangling), so the cached result can be
/// reused by just re-mangling with a different component prefix.
fn build_cache_key(template_name: &str, params: &HashMap<String, FieldConst>) -> String {
    if params.is_empty() {
        return template_name.to_string();
    }
    let mut pairs: Vec<_> = params.iter().collect();
    pairs.sort_by_key(|(k, _)| k.as_str());
    let mut key = template_name.to_string();
    for (name, val) in pairs {
        use std::fmt::Write;
        // Use u64 for small values, Debug repr for large ones
        if let Some(v) = val.to_u64() {
            let _ = write!(key, ":{name}={v}");
        } else {
            let _ = write!(key, ":{name}={val:?}");
        }
    }
    key
}
