//! Shared lowering utilities.
//!
//! Helper functions used across multiple lowering modules (signals,
//! expressions, statements). These operate on the Circom AST and
//! don't depend on ProveIR types.

pub mod bigval;
mod eval;
pub mod eval_value;
mod precompute;

use std::collections::HashMap;

use ir_forge::types::FieldConst;

use crate::ast::Expr;

// Re-export public API — some are used by sibling lowering modules, some by lib.rs/template.rs
#[allow(unused_imports)]
pub use bigval::{BigVal, FieldSigned};
#[allow(unused_imports)]
pub use eval::{eval_expr, eval_function, eval_function_to_value, VarLookup};
#[allow(unused_imports)]
pub use eval_value::{EvalValue, PrecomputeResult};
#[allow(unused_imports)]
pub use precompute::{
    const_eval_with_arrays, const_eval_with_functions, fc_map_to_bigval, precompute_all,
    precompute_array_vars, precompute_vars, try_eval_expr, try_eval_function_call,
    try_eval_function_call_to_value, try_eval_stmt_in_place, try_eval_stmt_with_arrays,
};

/// Extract a simple identifier name from an expression.
///
/// Returns `Some("x")` for `Expr::Ident { name: "x" }`, `None` for
/// anything more complex (index, dot access, etc.).
pub fn extract_ident_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Ident { name, .. } => Some(name.clone()),
        _ => None,
    }
}

/// Visit every leaf write target of an assignment left-hand side.
///
/// A plain target (`w`, `a[i]`, `c.in[i]`) is its own single leaf.
/// Tuple destructuring — `(w, z) = …`, nested `((w, z), u) = …` — is
/// flattened to its element targets, because
/// `lower_tuple_substitution` lowers it to one rebinding per element.
/// `_` placeholders bind nothing and are skipped.
///
/// Every analysis that asks "which names does this statement write?"
/// must go through this walk (or [`write_target_base`] on its leaves);
/// matching `Expr::Ident` / `Expr::Index` directly silently misses
/// tuple writes.
pub fn for_each_write_target<'e>(target: &'e Expr, f: &mut dyn FnMut(&'e Expr)) {
    match target {
        Expr::Tuple { elements, .. } => {
            for element in elements {
                for_each_write_target(element, f);
            }
        }
        Expr::Underscore { .. } => {}
        leaf => f(leaf),
    }
}

/// `true` if any leaf write target of `target` satisfies `pred`.
pub fn any_write_target(target: &Expr, pred: &mut dyn FnMut(&Expr) -> bool) -> bool {
    let mut hit = false;
    for_each_write_target(target, &mut |leaf| hit = hit || pred(leaf));
    hit
}

/// Base variable name of one leaf write target: `w` for `w`, `a` for
/// `a[i][j]`. `None` for anything reached through a `DotAccess`
/// (`c.in[i]`, `sig.tag`) — those are not `var` writes.
pub fn write_target_base(leaf: &Expr) -> Option<&str> {
    let mut cursor = leaf;
    while let Expr::Index { object, .. } = cursor {
        cursor = object;
    }
    match cursor {
        Expr::Ident { name, .. } => Some(name.as_str()),
        _ => None,
    }
}

/// Try to evaluate a Circom AST expression as a constant u64.
///
/// Used for array dimensions, loop bounds, and power exponents that must
/// be compile-time constants.
pub fn const_eval_u64(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Number { value, .. } => value.parse().ok(),
        Expr::HexNumber { value, .. } => {
            let hex = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
                .unwrap_or(value);
            u64::from_str_radix(hex, 16).ok()
        }
        _ => None,
    }
}

/// Try to evaluate a Circom AST expression as a signed `i64` constant.
///
/// Recognises plain decimal literals plus a leading unary negation
/// (`-N`). Used for loop conditions like `i != -1` where the
/// canonical descending bound is the literal -1.
pub fn const_eval_signed(expr: &Expr) -> Option<i64> {
    match expr {
        Expr::Number { value, .. } => value.parse().ok(),
        Expr::UnaryOp {
            op: crate::ast::UnaryOp::Neg,
            operand,
            ..
        } => {
            let v: i64 = const_eval_u64(operand)?.try_into().ok()?;
            Some(-v)
        }
        _ => None,
    }
}

/// Evaluate a Circom expression as FieldConst by substituting known parameter values.
///
/// Like `const_eval_u64` but also resolves identifiers from the param map
/// and handles binary/unary operations, ternaries, and function calls.
///
/// Allocates a fresh `HashMap<String, BigVal>` from `params` on every call.
/// Hot lowering paths that already maintain the BigVal form should call
/// [`const_eval_with_bigvals`] instead and skip the per-call conversion.
pub fn const_eval_with_params(
    expr: &Expr,
    params: &HashMap<String, FieldConst>,
) -> Option<FieldConst> {
    let vars = precompute::fc_map_to_bigval(params);
    let empty_fns = HashMap::new();
    let empty_arrays: HashMap<String, eval_value::EvalValue> = HashMap::new();
    eval::eval_expr(expr, &vars, &empty_arrays, &empty_fns, 0).map(|v| v.to_field_const())
}

/// Evaluate a Circom expression as `FieldConst` using a pre-built
/// `HashMap<String, BigVal>` of known variables.
///
/// Sister of [`const_eval_with_params`] for callers that already hold
/// a merged BigVal map. Hot statement-lowering paths should prefer
/// [`const_eval_ctx`] instead, which avoids materialising the merge.
pub fn const_eval_with_bigvals(expr: &Expr, vars: &HashMap<String, BigVal>) -> Option<FieldConst> {
    let empty_fns = HashMap::new();
    let empty_arrays: HashMap<String, eval_value::EvalValue> = HashMap::new();
    eval::eval_expr(expr, vars, &empty_arrays, &empty_fns, 0).map(|v| v.to_field_const())
}

/// Lookup adaptor that queries `LoweringContext::param_values`,
/// `LoweringEnv::known_constants`, and `LoweringEnv::bound_const_vars`
/// in that order without merging them into a temporary HashMap.
///
/// Hot lowering paths (`eval_index_expr`, ternary fold, loop bounds,
/// indexed substitution lhs) build one of these per evaluation and
/// hand it to [`eval_expr`] / [`const_eval_ctx`]. Each Ident lookup
/// walks the three source maps in precedence order:
/// `param_values` shadows `known_constants`, which shadows
/// `bound_const_vars`.
pub struct CtxEnvLookup<'a, 'ctx> {
    ctx: &'a super::context::LoweringContext<'ctx>,
    env: &'a super::env::LoweringEnv,
}

impl<'a, 'ctx> CtxEnvLookup<'a, 'ctx> {
    #[inline]
    pub fn new(
        ctx: &'a super::context::LoweringContext<'ctx>,
        env: &'a super::env::LoweringEnv,
    ) -> Self {
        Self { ctx, env }
    }
}

impl<'a, 'ctx> VarLookup for CtxEnvLookup<'a, 'ctx> {
    #[inline]
    fn get_var(&self, name: &str) -> Option<BigVal> {
        if let Some(&fc) = self.ctx.param_values.get(name) {
            return Some(BigVal::from_field_const(fc));
        }
        if let Some(&fc) = self.env.known_constants.get(name) {
            return Some(BigVal::from_field_const(fc));
        }
        if let Some(&fc) = self.env.bound_const_vars.get(name) {
            return Some(BigVal::from_field_const(fc));
        }
        None
    }
}

/// Evaluate a Circom expression as `FieldConst` against a
/// [`LoweringContext`] + [`LoweringEnv`] without materialising a
/// merged variable map.
///
/// The hot statement-lowering entry point. Each `Ident` resolution
/// walks `param_values`, `known_constants`, and `bound_const_vars` in
/// precedence order; expressions with few identifiers pay only the
/// per-name lookup cost rather than rebuilding a HashMap of every
/// constant in scope.
pub fn const_eval_ctx(
    expr: &Expr,
    ctx: &super::context::LoweringContext<'_>,
    env: &super::env::LoweringEnv,
) -> Option<FieldConst> {
    let lookup = CtxEnvLookup::new(ctx, env);
    let empty_fns = HashMap::new();
    let empty_arrays: HashMap<String, eval_value::EvalValue> = HashMap::new();
    eval::eval_expr(expr, &lookup, &empty_arrays, &empty_fns, 0).map(|v| v.to_field_const())
}

/// [`const_eval_ctx`] with user-defined function calls enabled.
///
/// Same identifier resolution (`param_values`, `known_constants`,
/// `bound_const_vars`), but `nbits(n)`-style calls are evaluated
/// through `ctx.functions`. Used where Circom requires a compile-time
/// constant and a function call is a perfectly ordinary way to spell
/// one: signal dimensions (`signal output out[nbits(n)]`) and loop
/// bounds (`for (var i = 0; i < nbits(n); i++)`).
///
/// Kept separate from [`const_eval_ctx`] on purpose: that one also
/// decides whether a `var` initialiser folds to a literal or is lowered
/// through the function-inlining / witness-lift path, and widening it
/// would change the IR emitted for existing circuits.
pub fn const_eval_ctx_with_functions(
    expr: &Expr,
    ctx: &super::context::LoweringContext<'_>,
    env: &super::env::LoweringEnv,
) -> Option<FieldConst> {
    let lookup = CtxEnvLookup::new(ctx, env);
    let empty_arrays: HashMap<String, eval_value::EvalValue> = HashMap::new();
    eval::eval_expr(expr, &lookup, &empty_arrays, &ctx.functions, 0).map(|v| v.to_field_const())
}

/// [`const_eval_ctx`] with user-defined function calls **and**
/// indexing into the compile-time arrays of `env.known_array_values`
/// (at any depth of the expression: `tbl[0] + 1`, `f(tbl[i])`).
///
/// The same evaluator the signal-shape walk uses, against the live
/// lowering state. `None` whenever the expression reads anything that
/// is not a compile-time value (a signal, a `var` bound to a circuit
/// expression, an array that is no longer a known table).
pub fn const_eval_ctx_full(
    expr: &Expr,
    ctx: &super::context::LoweringContext<'_>,
    env: &super::env::LoweringEnv,
) -> Option<FieldConst> {
    let lookup = CtxEnvLookup::new(ctx, env);
    eval::eval_expr(expr, &lookup, &env.known_array_values, &ctx.functions, 0)
        .map(|v| v.to_field_const())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
