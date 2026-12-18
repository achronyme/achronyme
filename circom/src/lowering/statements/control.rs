use std::collections::HashMap;

use diagnostics::SpanRange;
use ir_forge::types::CircuitNode;

use crate::ast::{self, ElseBranch, Expr};

use super::super::context::LoweringContext;
use super::super::env::LoweringEnv;
use super::super::error::LoweringError;
use super::super::expressions::lower_expr;
use super::wiring::PendingComponent;
use super::{lower_stmt, lower_stmts};

/// Lower an if/else statement.
#[allow(clippy::too_many_arguments)]
/// Scope semantics:
///
/// - **Compile-time-known condition**: the taken branch lowers into the
///   parent `nodes` Vec with the parent's `pending` HashMap, exactly as
///   if the branch's statements were inlined at the if-site. No scope
///   boundary — the branch becomes parent flow.
/// - **Runtime condition**: each branch lowers via `lower_stmts` (a
///   fresh `pending` HashMap, drained at exit), then both bodies are
///   wrapped as `CircuitNode::If`. The fresh pending is the scope
///   boundary — components declared inside a branch don't escape, and
///   demand-driven flushes from outer-scope components fire in the
///   parent before the If is emitted (the read site is the *condition
///   expression* in the parent statement, scanned by the demand-driven
///   walker before this function runs).
///
/// The runtime path doesn't replicate at instantiate (an `If` resolves
/// to a single Mux, not a body-N-times unroll), so no flush hoist is
/// needed — unlike `emit_for_node`, where the body Vec is replicated.
pub(super) fn lower_if_else<'a>(
    condition: &Expr,
    then_body: &'a ast::Block,
    else_body: Option<&'a ElseBranch>,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'a>,
    pending: &mut HashMap<String, PendingComponent<'a>>,
) -> Result<(), LoweringError> {
    // Try compile-time branch selection: if the condition resolves
    // to a known constant, only lower the taken branch.
    //
    // Evaluated with user functions and known compile-time arrays, like
    // the signal-shape walk (`signals::shapes`): `if (is_wide(n)) { m =
    // 3; }` or `if (tbl[0]) { m = 3; }` are compile-time branches
    // there, and must be here too — taking them as runtime `If`s would
    // evict `m` and disagree with the shape `signal input in[m]` was
    // sized with. Anything touching a signal still evaluates to `None`.
    if let Some(cond_val) = super::super::utils::const_eval_ctx_full(condition, ctx, env) {
        if !cond_val.is_zero() {
            for stmt in &then_body.stmts {
                lower_stmt(stmt, env, nodes, ctx, pending)?;
            }
        } else {
            match else_body {
                Some(ElseBranch::Block(block)) => {
                    for stmt in &block.stmts {
                        lower_stmt(stmt, env, nodes, ctx, pending)?;
                    }
                }
                Some(ElseBranch::IfElse(if_stmt)) => {
                    lower_stmt(if_stmt, env, nodes, ctx, pending)?;
                }
                None => {}
            }
        }
    } else {
        // Condition not resolvable — lower both branches as CircuitNode::If
        // with isolated compile-time state so mutations in one branch cannot
        // leak into the sibling branch or past the `if`.
        let cond = lower_expr(condition, env, ctx)?;
        let saved_env = env.clone();
        let saved_params = ctx.param_values.clone();
        let mut then_env = saved_env.clone();
        let then_nodes = lower_stmts(&then_body.stmts, &mut then_env, ctx)?;
        ctx.param_values = saved_params.clone();
        let mut else_env = saved_env;
        let else_nodes = match else_body {
            Some(ElseBranch::Block(block)) => lower_stmts(&block.stmts, &mut else_env, ctx)?,
            Some(ElseBranch::IfElse(if_stmt)) => {
                lower_stmts(std::slice::from_ref(if_stmt.as_ref()), &mut else_env, ctx)?
            }
            None => Vec::new(),
        };
        ctx.param_values = saved_params;
        for (k, v) in &then_env.known_constants {
            if else_env.known_constants.get(k) != Some(v) {
                env.known_constants.remove(k);
                ctx.param_values.remove(k);
            }
        }
        for k in else_env.known_constants.keys() {
            if !then_env.known_constants.contains_key(k) {
                env.known_constants.remove(k);
                ctx.param_values.remove(k);
            }
        }
        // Both branches were lowered against isolated copies of the
        // compile-time state, so `env` / `ctx.param_values` still hold
        // the PRE-`if` value of every `var` a branch assigns. Which
        // branch runs is not known here: evict those names from all
        // three constant tables so later reads go through the SSA
        // binding the `If` node produces instead of folding to the
        // stale pre-`if` constant (`w = 5; if (c) { w = 9; } var y = w;`
        // must not fold `y` to 5).
        //
        // A `var c = 9;` inside a branch rebinds an outer `c` the same
        // way an assignment does, so declared names are evicted too —
        // as is any name whose `bound_const_vars` entry a branch left
        // different from the pre-`if` one.
        let mut branch_written = super::loops::body_written_var_names(&then_body.stmts);
        branch_written.extend(super::loops::body_declared_var_names(&then_body.stmts));
        let else_stmts: &[ast::Stmt] = match else_body {
            Some(ElseBranch::Block(block)) => &block.stmts,
            Some(ElseBranch::IfElse(if_stmt)) => std::slice::from_ref(if_stmt.as_ref()),
            None => &[],
        };
        branch_written.extend(super::loops::body_written_var_names(else_stmts));
        branch_written.extend(super::loops::body_declared_var_names(else_stmts));
        for branch in [&then_env, &else_env] {
            for (k, v) in &branch.bound_const_vars {
                if env.bound_const_vars.get(k) != Some(v) {
                    branch_written.insert(k.clone());
                }
            }
            for k in env.bound_const_vars.keys() {
                if !branch.bound_const_vars.contains_key(k) {
                    branch_written.insert(k.clone());
                }
            }
        }
        // The same holds for a compile-time array: an element write in
        // a branch (`if (c) { a[0] = 99; }`) patched only that branch's
        // copy of `known_array_values`, and `env` would keep folding
        // `a[0]` to the pre-`if` element. Dropping the entry sends
        // reads to the per-element SSA slots the `If` node rebinds.
        for name in &branch_written {
            ctx.param_values.remove(name);
            env.known_constants.remove(name);
            env.bound_const_vars.remove(name);
            env.known_array_values.remove(name);
        }
        // The flattened namespace is not branch-local either: both
        // bodies land in the template's one flat scope, so a `var a_1`
        // or `signal a_1` declared in a branch must still be seen by a
        // later `signal input a[2]` (and vice versa).
        env.merge_branch_flat_names([&then_env, &else_env], span)?;
        nodes.push(CircuitNode::If {
            cond,
            then_body: then_nodes,
            else_body: else_nodes,
            span: Some(SpanRange::from_span(span)),
        });
    }
    Ok(())
}
