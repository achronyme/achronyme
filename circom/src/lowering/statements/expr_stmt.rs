use diagnostics::SpanRange;
use ir_forge::types::{CircuitBinOp, CircuitExpr, CircuitNode, FieldConst};

use crate::ast::{self, Expr};

use super::super::context::LoweringContext;
use super::super::env::LoweringEnv;
use super::super::error::LoweringError;
use super::super::utils::extract_ident_name;

/// Lower a bare expression statement (i++, i--, etc).
///
/// `w++` / `++w` / `w--` / `--w` rebind `w` exactly like `w = w + 1`
/// / `w = w - 1`, so the compile-time constant tables have to follow
/// the mutation the same way `lower_var_assign` keeps them in sync.
/// Leaving the pre-increment value in `param_values` /
/// `bound_const_vars` made every later read of `w` fold to the stale
/// constant (`var w = 0; w++; o <== in * w` multiplied by 0).
pub(super) fn lower_expr_stmt(
    expr: &Expr,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'_>,
) -> Result<(), LoweringError> {
    let (op, operand, what) = match expr {
        Expr::PostfixOp {
            op: ast::PostfixOp::Increment,
            operand,
            ..
        }
        | Expr::PrefixOp {
            op: ast::PostfixOp::Increment,
            operand,
            ..
        } => (CircuitBinOp::Add, operand, "increment"),
        Expr::PostfixOp {
            op: ast::PostfixOp::Decrement,
            operand,
            ..
        }
        | Expr::PrefixOp {
            op: ast::PostfixOp::Decrement,
            operand,
            ..
        } => (CircuitBinOp::Sub, operand, "decrement"),
        _ => {
            // Other bare expressions are no-ops in circuit context.
            return Ok(());
        }
    };
    let name = extract_ident_name(operand)
        .ok_or_else(|| LoweringError::new(format!("{what} target must be an identifier"), span))?;

    // Current compile-time value of `name`, in the same precedence
    // order `const_eval_ctx` resolves identifiers.
    let current = ctx
        .param_values
        .get(&name)
        .or_else(|| env.known_constants.get(&name))
        .or_else(|| env.bound_const_vars.get(&name))
        .copied();
    // With a known compile-time value the step is emitted over that
    // constant (`Const(v) ± Const(1)`, folded at instantiate time) and
    // the tables advance to the stepped value; otherwise it stays a
    // runtime `Var(name) ± 1` and every stale entry is evicted so
    // later reads go through the SSA binding emitted below.
    let step_from = |lhs: CircuitExpr| CircuitExpr::BinOp {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(CircuitExpr::Const(FieldConst::one())),
    };
    let folded = current.and_then(|fc| {
        let stepped = step_from(CircuitExpr::Const(fc));
        crate::lowering::const_fold::try_fold_const(&stepped).map(|val| (stepped, val))
    });
    let value = match folded {
        Some((stepped, val)) => {
            ctx.param_values.insert(name.clone(), val);
            env.bound_const_vars.insert(name.clone(), val);
            // `known_constants` drives `Ident` folding in `lower_expr`;
            // only refresh an entry that already exists so a var that
            // was never folded there stays a plain `Var` read.
            if let Some(slot) = env.known_constants.get_mut(&name) {
                *slot = val;
            }
            stepped
        }
        None => {
            ctx.param_values.remove(&name);
            env.known_constants.remove(&name);
            env.bound_const_vars.remove(&name);
            step_from(CircuitExpr::Var(name.clone()))
        }
    };
    nodes.push(CircuitNode::Let {
        name,
        value,
        span: Some(SpanRange::from_span(span)),
    });
    Ok(())
}
