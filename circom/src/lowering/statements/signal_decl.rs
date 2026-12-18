use super::super::context::LoweringContext;
use super::super::env::LoweringEnv;
use super::super::error::LoweringError;
use super::super::utils::{const_eval_ctx, const_eval_ctx_with_functions};
use crate::ast::SignalName;

/// Flattened element count of a signal array declaration, or `None`
/// when it is not known in this lowering (a dimension over a template
/// parameter that has no value yet).
///
/// The authoritative size is the one [`compute_signal_shapes`]
/// evaluated for this declaration (`env.signal_sizes`): the template's
/// interface and the parent's view of the component were sized from
/// it, so the body must register exactly the same number of elements.
/// As a declaration-time invariant the dimensions are also evaluated
/// against the *live* lowering state; if both resolve and disagree, the
/// lowering stops — carrying on would give the body a different array
/// than the one the interface declares (a second, unconstrained family
/// of wires for an input).
///
/// [`compute_signal_shapes`]: crate::lowering::signals::compute_signal_shapes
fn signal_array_total(
    decl: &SignalName,
    span: &diagnostics::Span,
    env: &LoweringEnv,
    ctx: &LoweringContext,
) -> Result<Option<usize>, LoweringError> {
    let live = live_total_dim_size(&decl.dimensions, env, ctx);
    match (env.signal_sizes.get(&decl.name).copied(), live) {
        (Some(declared), Some(live)) if declared != live => Err(LoweringError::with_code(
            format!(
                "signal array `{}` is declared with {declared} element(s) in the \
                 template's interface but its dimensions evaluate to {live} at the \
                 `signal` statement",
                decl.name
            ),
            "E214",
            span,
        )),
        (Some(declared), _) => Ok(Some(declared)),
        (None, live) => Ok(live),
    }
}

/// `prod(dims)` against the live lowering state (`param_values`,
/// `known_constants`, `bound_const_vars`, user functions).
fn live_total_dim_size(
    dims: &[crate::ast::Expr],
    env: &LoweringEnv,
    ctx: &LoweringContext,
) -> Option<usize> {
    let mut total: usize = 1;
    for d in dims {
        let val = const_eval_ctx(d, ctx, env)
            .or_else(|| const_eval_ctx_with_functions(d, ctx, env))?
            .to_u64()?;
        total = total.checked_mul(usize::try_from(val).ok()?)?;
    }
    Some(total)
}

/// Register a signal declaration in the template's flattened namespace
/// (rejecting a name that aliases an array element, or an array one of
/// whose elements aliases an existing name) and return its flattened
/// size — `None` for a scalar or an array of unknown size.
pub(super) fn declare_signal_name(
    decl: &SignalName,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    ctx: &LoweringContext,
) -> Result<Option<usize>, LoweringError> {
    if decl.dimensions.is_empty() {
        env.declare_flat_scalar(&decl.name, span)?;
        return Ok(None);
    }
    let total = signal_array_total(decl, span, env, ctx)?;
    env.declare_flat_array(&decl.name, total, span)?;
    Ok(total)
}
