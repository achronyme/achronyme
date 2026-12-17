use super::*;

/// Check if a list of statements only touches variables (no signals, components,
/// or constraint operations). Used to determine if a while loop can be evaluated
/// at compile time.
pub(in crate::lowering::statements) fn stmts_are_var_only(stmts: &[Stmt]) -> bool {
    stmts.iter().all(stmt_is_var_only)
}

pub(super) fn stmt_is_var_only(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::VarDecl { .. } => true,
        Stmt::CompoundAssign { .. } => true,
        Stmt::Expr { .. } => true,
        Stmt::Substitution {
            op: AssignOp::Assign,
            ..
        } => true,
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            stmts_are_var_only(&then_body.stmts)
                && match else_body {
                    Some(ElseBranch::Block(b)) => stmts_are_var_only(&b.stmts),
                    Some(ElseBranch::IfElse(s)) => stmt_is_var_only(s),
                    None => true,
                }
        }
        Stmt::For { body, .. } => stmts_are_var_only(&body.stmts),
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => stmts_are_var_only(&body.stmts),
        Stmt::Block(b) => stmts_are_var_only(&b.stmts),
        Stmt::Return { .. } => true,
        Stmt::Assert { .. } => true,
        Stmt::Log { .. } => true,
        Stmt::Error { .. } => false,
        // Signal ops, component decls, constraint ops → not var-only
        Stmt::SignalDecl { .. } | Stmt::ComponentDecl { .. } | Stmt::ConstraintEq { .. } => false,
        Stmt::Substitution { .. } => false, // <==, <--, ==>, --> ops
    }
}

/// Evaluate a while or do-while loop at compile time.
///
/// The loop runs against a snapshot of every compile-time scalar in
/// scope — `env.bound_const_vars`, `env.known_constants` and
/// `ctx.param_values`, merged in the precedence order of
/// [`const_eval_ctx`](crate::lowering::utils::const_eval_ctx). Each
/// pre-existing variable the loop changed is then rebound exactly as
/// a plain `name = <value>;` after the loop would be: see
/// [`write_back_loop_var`].
pub(in crate::lowering::statements) fn eval_while_compile_time(
    condition: &Expr,
    body_stmts: &[Stmt],
    do_while: bool,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext,
    span: &diagnostics::Span,
) -> Result<(), LoweringError> {
    // Later inserts win: `param_values` shadows `known_constants`,
    // which shadows `bound_const_vars`.
    let mut vars: HashMap<String, BigVal> = HashMap::new();
    for table in [
        &env.bound_const_vars,
        &env.known_constants,
        &ctx.param_values,
    ] {
        for (k, v) in table {
            vars.insert(k.clone(), BigVal::from_field_const(*v));
        }
    }
    let before = vars.clone();

    let kind = if do_while { "do-while" } else { "while" };
    {
        let functions: HashMap<&str, &ast::FunctionDef> =
            ctx.functions.iter().map(|(k, v)| (*k, *v)).collect();
        run_while_compile_time(condition, body_stmts, do_while, &mut vars, &functions).map_err(
            |failure| {
                let message = match failure {
                    WhileEvalFailure::Body => format!(
                        "{kind} loop body could not be evaluated at compile time; \
                         all variables must be known constants"
                    ),
                    WhileEvalFailure::Condition => {
                        format!("{kind} loop condition could not be evaluated at compile time")
                    }
                    WhileEvalFailure::NoTermination => format!(
                        "while loop did not terminate within {MAX_WHILE_ITERS} iterations \
                         during compile-time evaluation"
                    ),
                };
                LoweringError::with_code(message, "E209", span)
            },
        )?;
    }

    // Only names that were in scope before the loop: a `var` declared
    // in the body is scoped to it and must not leak out (nor shadow an
    // outer binding the tables do not track). Sorted so the emitted
    // `Let`s are deterministic.
    let mut changed: Vec<(String, BigVal)> = vars
        .into_iter()
        .filter(|(k, v)| before.get(k).is_some_and(|prev| prev != v))
        .collect();
    changed.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, value) in changed {
        write_back_loop_var(name, value, span, env, nodes, ctx);
    }
    Ok(())
}

const MAX_WHILE_ITERS: usize = 10_000;

enum WhileEvalFailure {
    Body,
    Condition,
    NoTermination,
}

fn run_while_compile_time(
    condition: &Expr,
    body_stmts: &[Stmt],
    do_while: bool,
    vars: &mut HashMap<String, BigVal>,
    functions: &HashMap<&str, &ast::FunctionDef>,
) -> Result<(), WhileEvalFailure> {
    let mut check_first = !do_while;
    for _ in 0..MAX_WHILE_ITERS {
        if check_first {
            let cond = crate::lowering::utils::try_eval_expr(condition, vars, functions)
                .ok_or(WhileEvalFailure::Condition)?;
            if cond.is_zero() {
                return Ok(());
            }
        }
        check_first = true;
        for stmt in body_stmts {
            crate::lowering::utils::try_eval_stmt_in_place(stmt, vars, functions)
                .ok_or(WhileEvalFailure::Body)?;
        }
    }
    Err(WhileEvalFailure::NoTermination)
}

/// Rebind `name` to the value a compile-time loop left in it.
///
/// The value is read through [`BigVal::field_signed`]: reduced into
/// `[0, p)` first, then split on circom's signed convention, so the
/// outcome never depends on how the evaluator happened to represent
/// it (`k--` and `k -= 1` must agree, and an unreduced `p` is `0`).
///
/// A non-negative value follows the `lower_var_assign` convention for
/// a constant right-hand side: refresh `ctx.param_values` and
/// `env.bound_const_vars`, keep an existing `env.known_constants`
/// entry in step (never create one — that would turn `Ident` folding
/// on for a var that may be reassigned later), and emit
/// `Let name = Const(value)` for the instantiator and the witness
/// replay.
///
/// A negative value (`var k = 1; while (k >= 0) { k--; }` leaves
/// `k == -1`) has no field-independent `FieldConst` spelling, so the
/// name is evicted from all three tables — leaving the pre-loop
/// constant behind would silently fold later reads to it — and bound
/// to `0 - |value|`, which the instantiator folds to `p - |value|` in
/// the target field.
pub(super) fn write_back_loop_var(
    name: String,
    value: BigVal,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext,
) {
    let lowered = match value.field_signed() {
        FieldSigned::Negative(magnitude) => {
            ctx.param_values.remove(&name);
            env.bound_const_vars.remove(&name);
            env.known_constants.remove(&name);
            negative_const_expr(magnitude)
        }
        FieldSigned::NonNegative(fc) => {
            ctx.param_values.insert(name.clone(), fc);
            env.bound_const_vars.insert(name.clone(), fc);
            if let Some(slot) = env.known_constants.get_mut(&name) {
                *slot = fc;
            }
            CircuitExpr::Const(fc)
        }
    };
    env.locals.insert(name.clone());
    nodes.push(CircuitNode::Let {
        name,
        value: lowered,
        span: Some(SpanRange::from_span(span)),
    });
}

/// `0 - magnitude`: the field-polymorphic spelling of a negative
/// constant.
fn negative_const_expr(magnitude: FieldConst) -> CircuitExpr {
    CircuitExpr::BinOp {
        op: CircuitBinOp::Sub,
        lhs: Box::new(CircuitExpr::Const(FieldConst::zero())),
        rhs: Box::new(CircuitExpr::Const(magnitude)),
    }
}
