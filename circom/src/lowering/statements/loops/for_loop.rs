use super::*;

/// Lower a C-style for loop to a ProveIR `For` node.
///
/// Circom for loops must have deterministic bounds for circuit compilation.
/// We try to extract `for (var i = start; i < end; i++)` patterns.
///
/// `for (j = 0; …)` over a pre-declared `var j` additionally leaves
/// `j` bound to its exit value once the loop is done — see
/// [`bind_predeclared_iterator_exit`].
#[allow(clippy::too_many_arguments)]
pub(in crate::lowering::statements) fn lower_for_loop<'a>(
    init: &Stmt,
    condition: &Expr,
    step: &'a Stmt,
    body: &'a ast::Block,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'a>,
    pending: &mut HashMap<String, PendingComponent<'a>>,
) -> Result<(), LoweringError> {
    let predeclared = match init {
        Stmt::Substitution { target, .. } => extract_target_name(target),
        _ => None,
    };
    if let Some(name) = &predeclared {
        // The header re-initialises `j`: whatever compile-time value
        // it held before the loop is dead from here on. Inside the
        // body the iterator resolves through `known_constants` (direct
        // unroll), the memoization placeholder, or the instantiator's
        // loop binding — never through the stale pre-loop entries,
        // which `const_eval_ctx` and `lower_expr` would otherwise
        // consult. The direct unroll seeds its own `known_constants`
        // entry per iteration and restores this (absent) one after.
        ctx.param_values.remove(name);
        env.bound_const_vars.remove(name);
        env.known_constants.remove(name);
    }
    // `for (var i = …)` declares a loop-scoped iterator: an outer
    // `var i` is shadowed inside the loop only and holds its own value
    // again afterwards — the signal-shape walk (`signals::shapes`)
    // scopes it the same way. Its compile-time entries are set aside
    // for the duration of the loop (the body must resolve `i` to the
    // iterator, never to the outer constant) and put back whatever
    // strategy lowers the loop, and however it ends.
    let shadowed = match init {
        Stmt::VarDecl { names, .. } if names.len() == 1 => {
            let rebinds = body_controls_its_own_schedule(&body.stmts, condition, &names[0]);
            Some(ShadowedOuterVar::set_aside(
                &names[0], rebinds, span, env, nodes, ctx,
            ))
        }
        _ => None,
    };
    let result = lower_for_loop_body(init, condition, step, body, span, env, nodes, ctx, pending);
    if let Some(shadowed) = shadowed {
        shadowed.restore(span, env, nodes, ctx);
    }
    let exit = result?;
    if let Some(name) = predeclared {
        bind_predeclared_iterator_exit(name, exit, span, env, nodes, ctx);
    }
    Ok(())
}

/// The outer `var`, if any, hidden by a `for (var <same name> = …)`
/// header.
struct ShadowedOuterVar {
    name: String,
    tables: TableEntries,
    /// Whether a binding of this name was in scope before the loop.
    existed: bool,
    /// Whether the loop rebinds the name in the node stream. Only a
    /// dynamically scheduled loop does (its `i++` is lowered as a
    /// statement, emitting `Let i = …`); every other strategy keeps the
    /// iterator out of the SSA bindings.
    rebinds: bool,
    /// Fresh name the outer binding was copied to ahead of the loop,
    /// when its value is not a compile-time constant.
    saved_as: Option<String>,
}

impl ShadowedOuterVar {
    fn set_aside(
        name: &str,
        rebinds: bool,
        span: &diagnostics::Span,
        env: &mut LoweringEnv,
        nodes: &mut Vec<CircuitNode>,
        ctx: &mut LoweringContext<'_>,
    ) -> Self {
        let existed = env.locals.contains(name);
        let tables = TableEntries::take(name, env, ctx);
        let saved_as = (existed && rebinds && tables.constant().is_none()).then(|| {
            let saved = format!("__for_outer{}__{name}", ctx.next_anon_id());
            nodes.push(CircuitNode::Let {
                name: saved.clone(),
                value: CircuitExpr::Var(name.to_string()),
                span: Some(SpanRange::from_span(span)),
            });
            env.locals.insert(saved.clone());
            saved
        });
        Self {
            name: name.to_string(),
            tables,
            existed,
            rebinds,
            saved_as,
        }
    }

    fn restore(
        self,
        span: &diagnostics::Span,
        env: &mut LoweringEnv,
        nodes: &mut Vec<CircuitNode>,
        ctx: &mut LoweringContext<'_>,
    ) {
        if !self.existed {
            // No outer `var`: the iterator simply goes out of scope.
            // (Leaving it in `locals` would make the next loop over
            // the same name look like it shadows something.)
            env.locals.remove(&self.name);
        } else if self.rebinds {
            // The SSA binding has to follow the tables: `Var(name)`
            // now reads the iterator's last value.
            let value = match (self.tables.constant(), self.saved_as) {
                (Some(value), _) => Some(CircuitExpr::Const(value)),
                (None, Some(saved)) => Some(CircuitExpr::Var(saved)),
                (None, None) => None,
            };
            if let Some(value) = value {
                nodes.push(CircuitNode::Let {
                    name: self.name.clone(),
                    value,
                    span: Some(SpanRange::from_span(span)),
                });
            }
        }
        self.tables.restore(&self.name, env, ctx);
    }
}

/// Rebind a pre-declared loop iterator to the value it holds when the
/// loop exits.
///
/// `var j; for (j = 0; j < 4; j++) { … }` leaves `j == 4` in Circom —
/// the iterator outlives the loop, unlike `for (var j = 0; …)`. Every
/// lowering strategy scopes the iterator to the loop (the unroll
/// drops its `known_constants` entry, the instantiator restores the
/// pre-loop binding of a rolled loop's variable), so without this
/// trailing `Let` a later read of `j` saw the pre-loop value, or no
/// binding at all. The witness replay follows the same `Let`.
///
/// `exit` is `None` when the bound is not known at lowering time (a
/// rolled loop over an unresolved capture); the compile-time tables
/// are then left without an entry for `j` rather than a wrong one.
fn bind_predeclared_iterator_exit(
    name: String,
    exit: Option<IteratorExit>,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'_>,
) {
    let value = match exit {
        Some(IteratorExit::Value(value)) => {
            ctx.param_values.insert(name.clone(), value);
            env.bound_const_vars.insert(name.clone(), value);
            // Keep an existing `known_constants` entry in step; never
            // create one (it would turn `Ident` folding on for `j`).
            if let Some(slot) = env.known_constants.get_mut(&name) {
                *slot = value;
            }
            CircuitExpr::Const(value)
        }
        // `-1` has no field-independent `FieldConst` spelling; emit it
        // as `0 - 1` for the instantiator to fold in the target field
        // and keep it out of the lowering-time constant tables.
        Some(IteratorExit::MinusOne) => {
            env.known_constants.remove(&name);
            CircuitExpr::BinOp {
                op: CircuitBinOp::Sub,
                lhs: Box::new(CircuitExpr::Const(FieldConst::zero())),
                rhs: Box::new(CircuitExpr::Const(FieldConst::one())),
            }
        }
        None => {
            env.known_constants.remove(&name);
            return;
        }
    };
    nodes.push(CircuitNode::Let {
        name,
        value,
        span: Some(SpanRange::from_span(span)),
    });
}

/// Value of a loop iterator once the loop condition first fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IteratorExit {
    Value(FieldConst),
    /// A descending loop that ran down through 0 (`i != -1`, `i >= 0`).
    MinusOne,
}

fn iterator_exit_value(start: u64, end: u64, is_descending: bool) -> IteratorExit {
    if is_descending {
        // Runs `start, start - 1, …, end`, then stops at `end - 1`.
        if start < end {
            IteratorExit::Value(FieldConst::from_u64(start))
        } else if end == 0 {
            IteratorExit::MinusOne
        } else {
            IteratorExit::Value(FieldConst::from_u64(end - 1))
        }
    } else {
        IteratorExit::Value(FieldConst::from_u64(end.max(start)))
    }
}

/// [`lower_for_loop`] proper. Returns the iterator's exit value when
/// it is known at lowering time.
#[allow(clippy::too_many_arguments)]
fn lower_for_loop_body<'a>(
    init: &Stmt,
    condition: &Expr,
    step: &'a Stmt,
    body: &'a ast::Block,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'a>,
    pending: &mut HashMap<String, PendingComponent<'a>>,
) -> Result<Option<IteratorExit>, LoweringError> {
    // Extract loop variable and start value from init
    let (var_name, start) = match init {
        Stmt::VarDecl {
            names,
            init: Some(init_expr),
            ..
        } if names.len() == 1 => {
            // Fall back to param-aware evaluation for the common pattern
            // `for (var k = nBits+1; ...)` where `nBits` is a template
            // parameter — circomlib SHA256 uses this in padding loops.
            let start = const_eval_u64(init_expr)
                .or_else(|| crate::lowering::utils::const_eval_ctx(init_expr, ctx, env)?.to_u64())
                .ok_or_else(|| {
                    LoweringError::with_code(
                        "for loop init must be a compile-time constant",
                        "E208",
                        span,
                    )
                })?;
            (names[0].clone(), start)
        }
        // `for (i = 0; ...)` where `i` is already declared via `var i;`
        Stmt::Substitution {
            target,
            op: AssignOp::Assign,
            value,
            ..
        } => {
            let name = extract_target_name(target).ok_or_else(|| {
                LoweringError::with_code(
                    "for loop init must assign to a simple variable",
                    "E208",
                    span,
                )
            })?;
            let start = const_eval_u64(value)
                .or_else(|| crate::lowering::utils::const_eval_ctx(value, ctx, env)?.to_u64())
                .ok_or_else(|| {
                    LoweringError::with_code(
                        "for loop init must be a compile-time constant",
                        "E208",
                        span,
                    )
                })?;
            (name, start)
        }
        _ => {
            return Err(LoweringError::with_code(
                "for loop must use `var i = <const>` or `i = <const>` initialization",
                "E208",
                span,
            ));
        }
    };

    // Every strategy below fixes the iteration schedule from the header
    // alone: `start`, the bound resolved once, a unit step. That is
    // only the loop Circom runs when the body leaves the iterator and
    // everything the condition reads untouched. `for (...; i < n; i++)
    // { ...; i++; }`, `n--`, `if (i == 1) { n = 4; }` or `i = 6` in the
    // body change the schedule, so such a loop is unrolled by actually
    // running its header against the live compile-time state.
    if body_controls_its_own_schedule(&body.stmts, condition, &var_name) {
        return lower_for_loop_dynamic(
            &var_name, start, condition, step, body, span, env, nodes, ctx, pending,
        );
    }

    // Extract end bound + direction from condition.
    // Ascending: `i < N` / `i <= N`. Descending: `i != -1`.
    let parsed = extract_loop_bound(condition, &var_name, env).ok_or_else(|| {
        LoweringError::with_code(
            "for loop condition must be `i < <bound>`, `i <= <bound>`, or \
             `i != -1` where <bound> is a constant or template parameter",
            "E208",
            span,
        )
    })?;
    let bound = parsed.bound;
    let is_descending = parsed.is_descending;

    // Validate step direction matches the condition direction.
    let step_is_descending = validate_loop_step(step, &var_name, span)?;
    if step_is_descending != is_descending {
        return Err(LoweringError::with_code(
            "for loop step direction does not match condition: ascending \
             condition (`i <`/`i <=`) requires `++`/`+= 1`; descending \
             condition (`i != -1`) requires `--`/`-= 1`",
            "E208",
            span,
        ));
    }

    // Register loop variable
    env.locals.insert(var_name.clone());

    // Classify the body to decide whether to unroll at lowering time
    // and — if so — which strategy governs the unroll.
    //
    // Each lowering path has its own scope semantics for sub-component
    // flushing:
    //
    // - **direct unroll** (this fn, after `classify_loop_body` succeeds
    //   below): each iter's body lowers sequentially into the parent
    //   `nodes` Vec. Demand-driven flushes from `lower_stmt` land in
    //   the parent at iter 0 and remove the component from `pending`,
    //   so subsequent iters are no-ops. No replication, no special
    //   handling required.
    //
    // - **memoize** (`memoize_loop` below): iter `start` is captured
    //   as a body slice and replayed for the rest. `flush_tracker`
    //   records flush ranges so the replay can subtract them from the
    //   captured slice, preventing flushed component bodies from
    //   being cloned per replay iter.
    //
    // - **structural For** (`emit_for_node` below): the body is
    //   lowered once into a *local* Vec that becomes `For { body }`,
    //   then replicated by the instantiate-time unroll. Demand-driven
    //   flushes land in that local Vec, so outer-scope component
    //   bodies would be replicated N times. `emit_for_node` hoists
    //   outer-scope reads to the parent `nodes` BEFORE the For node
    //   to break the replication — see its body for the discriminator
    //   that excludes components also wired by the body.
    let Some(strategy) = classify_loop_body(&body.stmts, env, &var_name) else {
        let exit = resolve_bound_to_u64(&bound, env, ctx, span)
            .ok()
            .map(|end| iterator_exit_value(start, end, is_descending));
        emit_for_node(var_name, bound, start, body, span, env, nodes, ctx, pending)?;
        return Ok(exit);
    };

    let is_mixed = strategy == LoopLowering::MixedSignalVar;
    let end = resolve_bound_to_u64(&bound, env, ctx, span)?;
    let exit = Some(iterator_exit_value(start, end, is_descending));

    // Memoized unroll. Capture iter `start` with the loop variable
    // held as a `LoopVar(token)` placeholder; replay each remaining
    // iter by cloning the captured node slice and
    // `substitute_loop_var`-rewriting the placeholder to the iter
    // value. Saves the dominant `lower_stmt` cost on heavy bodies
    // (SHA-256 round body in particular) without changing any
    // constraint downstream — the substituted slice is structurally
    // identical to what the direct unroll would have emitted for
    // that iter. Set `R1PP_ENABLED=0` (debug builds only) to opt out
    // and exercise the direct unroll path. Memoization assumes an ascending range;
    // descending loops fall through to the direct unroll below.
    if !is_descending && r1pp_enabled() {
        if let Some(plan) = is_memoizable(strategy, &body.stmts, &var_name, start, end) {
            memoize_loop(
                &var_name, start, end, body, span, env, nodes, ctx, pending, plan,
            )?;
            return Ok(exit);
        }
    }

    // Unroll: for each iteration, set loop var as known constant, lower body.
    // For mixed signal+var loops (e.g. CompConstant), evaluate var-only
    // statements at compile time so vars like `b`, `a`, `e` become concrete
    // constants usable as coefficients in signal expressions.
    //
    // `CompileTimeEnv` is the single source of truth for the compile-time
    // var snapshot. For non-mixed strategies it stays empty — that path
    // drives `env.known_constants` directly and never consults `cte`.
    let mut cte = if is_mixed {
        let mut env_cte = CompileTimeEnv::from_constants(&ctx.param_values, &env.known_constants);
        for (k, &fc) in &env.bound_const_vars {
            if !env_cte.contains(k) {
                env_cte.insert(k.clone(), BigVal::from_field_const(fc));
            }
        }
        env_cte
    } else {
        CompileTimeEnv::new()
    };
    // Vars currently bound to a negative value by the mixed write-back
    // below, with the value last emitted for them.
    let mut negative_bound: HashMap<String, BigVal> = HashMap::new();
    // Per body statement, the vars it can write or declare (any depth,
    // tuples and `++`/`--` included). Consulted when the statement
    // falls through to `lower_stmt` in a mixed unroll: whatever it
    // binds those vars to supersedes the compile-time snapshot.
    let stmt_writes: Vec<Vec<String>> = if is_mixed {
        body.stmts
            .iter()
            .map(|stmt| {
                let one = std::slice::from_ref(stmt);
                let mut names = body_written_var_names(one);
                names.extend(body_declared_var_names(one));
                names.remove(&var_name);
                let mut names: Vec<String> = names.into_iter().collect();
                names.sort();
                names
            })
            .collect()
    } else {
        Vec::new()
    };
    // Vars dropped from `cte` by a runtime fallthrough write; still
    // covered by the post-loop `known_constants` cleanup.
    let mut evicted: Vec<String> = Vec::new();
    // Build the iter value sequence. Ascending: `start..end` (end
    // exclusive). Descending: `(end..=start).rev()` (end is the
    // lower-inclusive bound, e.g. 0 for `i != -1`).
    let iter_values: Vec<u64> = if is_descending {
        (end..=start).rev().collect()
    } else {
        (start..end).collect()
    };
    for i in iter_values {
        env.known_constants
            .insert(var_name.clone(), FieldConst::from_u64(i));
        if is_mixed {
            cte.insert(var_name.clone(), BigVal::from_u64(i));
        }
        for (stmt_idx, stmt) in body.stmts.iter().enumerate() {
            if is_mixed && stmt_is_var_only(stmt) && try_eval_at_compile_time(stmt, &mut cte, ctx) {
                // Write back evaluated vars to param_values AND
                // known_constants so lower_expr emits Const(val)
                // instead of Var(name) for compile-time vars.
                //
                // Do NOT write back the loop variable itself — it is
                // managed by env.known_constants at the top of each
                // iteration. Writing it to ctx.param_values would
                // pollute the persistent map with the iteration-0 value,
                // which then shadows the correct iteration value (via
                // `or_insert` in `all_constants`) for all later iterations.
                //
                // A var that came back from a negative value (see
                // below) is also rebound with a `Let`, so the SSA
                // binding never lags behind the tables.
                let mut rebound: Vec<(String, BigVal)> = Vec::new();
                for (k, fc) in cte.field_const_iter() {
                    if k == &var_name {
                        continue;
                    }
                    ctx.param_values.insert(k.clone(), fc);
                    env.known_constants.insert(k.clone(), fc);
                    if negative_bound.remove(k).is_some() {
                        rebound.push((k.clone(), BigVal::from_field_const(fc)));
                    }
                }
                // A negative value (`j--` below zero, `j -= 1` past
                // it, a descending inner loop that exits at -1) has no
                // `FieldConst` spelling, so `field_const_iter` skips
                // it. Leaving the tables alone would keep the
                // *previous* constant alive and fold later reads to it
                // (`in * (j + 2)` became `in * 101` for a stale
                // `j == 99`). Evict the name and bind it to `0 - |v|`
                // instead, once per value.
                //
                // Sign is read off the reduced field value, so a large
                // constant that was merely in scope (a MiMC round
                // constant above `p/2`, a template parameter) also
                // shows up here. It is told apart by the tables still
                // holding exactly that value: nothing wrote it, so it
                // keeps its literal `Const` spelling.
                for (k, v) in cte.negative_iter() {
                    if k == &var_name {
                        continue;
                    }
                    let fc = v.to_field_const();
                    if !negative_bound.contains_key(k)
                        && (ctx.param_values.get(k) == Some(&fc)
                            || env.known_constants.get(k) == Some(&fc))
                    {
                        ctx.param_values.insert(k.clone(), fc);
                        env.known_constants.insert(k.clone(), fc);
                        continue;
                    }
                    if negative_bound.get(k) != Some(&v) {
                        negative_bound.insert(k.clone(), v);
                        rebound.push((k.clone(), v));
                    }
                }
                rebound.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, value) in rebound {
                    super::compile_time::write_back_loop_var(name, value, span, env, nodes, ctx);
                }
                continue;
            }
            // Fallthrough: lower the stmt normally. After emission, if
            // we're in the mixed-signal-var eval path (e.g., MiMC7's
            // var `t`) AND the stmt was a plain `Ident = expr`
            // Substitution that fell through here (because its RHS
            // referenced an intermediate signal array element like
            // `t7[i-1]` that wasn't visible to `cte`), keep
            // `env.known_constants` in sync with the newly pushed
            // `Let { name, value }` so subsequent stmts in the same
            // unrolled iteration fold against the up-to-date value
            // instead of the stale one written back by the previous
            // iteration's var-only eval.
            //
            // Gated on MixedSignalVar because that is the only regime
            // where iteration N's var-only eval may seed
            // `env.known_constants` with a stale value that iteration
            // N+1's fallthrough needs to overwrite. Other unroll
            // regimes (ComponentArrayOps / KnownArrayRefs — e.g.
            // Poseidon's `Mix` template) run CompoundAssign loops that
            // bind a var name to a non-const circuit expression;
            // touching `env.known_constants` there would fold the var
            // to its initial literal and silently zero out the
            // accumulator.
            let pre_len = nodes.len();
            super::super::lower_stmt(stmt, env, nodes, ctx, pending)?;
            if is_mixed {
                // The statement rebound its vars at runtime, so the
                // negative write-back above no longer describes them:
                // forgetting to drop the entry made the next
                // iteration's identical `j = 0 - 1` look already
                // emitted, and reads kept resolving to the runtime
                // binding (`j = in`) instead of -1. Unless the new
                // binding folded to a constant, `cte` must forget the
                // var too — otherwise the next var-only statement
                // writes its stale value back into the tables.
                let folded = sync_post_emission(stmt, nodes, pre_len, &mut cte, env);
                for name in &stmt_writes[stmt_idx] {
                    negative_bound.remove(name);
                    if !folded && cte.remove(name).is_some() {
                        evicted.push(name.clone());
                    }
                }
            }
            // Splice any Artik `WitnessCall` (or other expression) side
            // effects this statement queued in `ctx.pending_nodes` ahead
            // of the statement's own node(s) — the same per-statement
            // discipline `lower_stmts_with_pending` applies. Without it,
            // an unrolled `var t = witness_fn(arr[i-1]); arr[i] = t;`
            // body accumulates every iteration's WitnessCall and the
            // outer drain splices them as one batch *before* the whole
            // loop's `Let arr[i] = ...` bindings, so iteration i+1's call
            // reads `arr[i]`'s loop-entry value instead of the value the
            // previous iteration wrote. Drained per statement so the
            // outer drain is a no-op for this loop. Spliced after
            // `sync_post_emission`, which reads `nodes[pre_len..]`.
            if !ctx.pending_nodes.is_empty() {
                let pending_nodes: Vec<_> = ctx.pending_nodes.drain(..).collect();
                nodes.splice(pre_len..pre_len, pending_nodes);
            }
        }
    }
    env.known_constants.remove(&var_name);
    // Clean up vars injected during mixed-loop unrolling
    if is_mixed {
        for name in cte.var_names().chain(&evicted) {
            if name != &var_name {
                env.known_constants.remove(name);
            }
        }
    }

    Ok(exit)
}

/// Most iterations a dynamically scheduled `for` loop may run before
/// the lowering gives up on it terminating.
const MAX_DYNAMIC_FOR_ITERS: usize = 1 << 20;

/// `true` if the body can change how many times the loop runs: it
/// writes the iterator, or a variable the condition reads.
fn body_controls_its_own_schedule(body: &[Stmt], condition: &Expr, var_name: &str) -> bool {
    let written = schedule_written_names(body);
    if written.is_empty() {
        return false;
    }
    written.contains(var_name)
        || written
            .iter()
            .any(|name| expr_references_ident(condition, name))
}

/// Every name the body can rebind as far as the loop schedule is
/// concerned: assignments, compound assignments, `++` / `--`, **and
/// `var` declarations**. A Circom `var` is template-scoped here, so
/// `var n = 2;` inside the body of `for (…; i < n; …)` rewrites the
/// very `n` the condition reads, exactly like `n = 2;` (the
/// signal-shape walk treats it the same way).
///
/// Kept apart from [`body_written_var_names`], whose other callers
/// (the memoization carry analysis) rely on a declaration being a
/// *reset*, not a carried write.
fn schedule_written_names(body: &[Stmt]) -> HashSet<String> {
    let mut written = body_written_var_names(body);
    written.extend(body_schedule_declared_names(body));
    written
}

/// `var` names declared in `stmts` at any depth, except the iterator a
/// nested `for (var j = …)` header declares: that one is scoped to the
/// nested loop and restored when it ends, so it never changes a value
/// the enclosing loop's schedule reads.
fn body_schedule_declared_names(stmts: &[Stmt]) -> HashSet<String> {
    fn walk(stmt: &Stmt, acc: &mut HashSet<String>) {
        match stmt {
            Stmt::VarDecl { names, .. } => acc.extend(names.iter().cloned()),
            Stmt::IfElse {
                then_body,
                else_body,
                ..
            } => {
                then_body.stmts.iter().for_each(|s| walk(s, acc));
                match else_body {
                    Some(ElseBranch::Block(b)) => b.stmts.iter().for_each(|s| walk(s, acc)),
                    Some(ElseBranch::IfElse(s)) => walk(s, acc),
                    None => {}
                }
            }
            Stmt::Block(b) => b.stmts.iter().for_each(|s| walk(s, acc)),
            Stmt::For { init, body, .. } => {
                if !matches!(init.as_ref(), Stmt::VarDecl { .. }) {
                    walk(init, acc);
                }
                body.stmts.iter().for_each(|s| walk(s, acc));
            }
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
                body.stmts.iter().for_each(|s| walk(s, acc))
            }
            _ => {}
        }
    }
    let mut declared = HashSet::new();
    stmts.iter().for_each(|s| walk(s, &mut declared));
    declared
}

/// The three compile-time tables' entries for one name.
struct TableEntries {
    param: Option<FieldConst>,
    known: Option<FieldConst>,
    bound: Option<FieldConst>,
}

impl TableEntries {
    /// The compile-time value these entries resolve to, in lookup
    /// precedence order.
    fn constant(&self) -> Option<FieldConst> {
        self.param.or(self.known).or(self.bound)
    }

    fn take(name: &str, env: &mut LoweringEnv, ctx: &mut LoweringContext<'_>) -> Self {
        Self {
            param: ctx.param_values.remove(name),
            known: env.known_constants.remove(name),
            bound: env.bound_const_vars.remove(name),
        }
    }

    fn restore(self, name: &str, env: &mut LoweringEnv, ctx: &mut LoweringContext<'_>) {
        fn put(table: &mut HashMap<String, FieldConst>, name: &str, value: Option<FieldConst>) {
            match value {
                Some(v) => {
                    table.insert(name.to_string(), v);
                }
                None => {
                    table.remove(name);
                }
            }
        }
        put(&mut ctx.param_values, name, self.param);
        put(&mut env.known_constants, name, self.known);
        put(&mut env.bound_const_vars, name, self.bound);
    }
}

/// Unroll a `for` loop whose body writes its iterator or a variable of
/// its condition, by executing the header for real:
///
/// 1. the iterator is seeded with `start` in the compile-time tables;
/// 2. the condition is evaluated against the **live** tables — the
///    loop ends the first time it is 0;
/// 3. the body is lowered statement by statement (its `i++`, `n--`,
///    `i = 6`, `n = 4` update the tables as they go);
/// 4. the header step is lowered as an ordinary statement, on top of
///    whatever value the body left in the iterator.
///
/// The iterator and the condition's variables therefore have to stay
/// compile-time constants throughout; if the body makes one of them
/// depend on a signal, the condition (or the step) stops being
/// evaluable and the loop is rejected with `E208` — a circuit's shape
/// cannot depend on a witness value.
///
/// Returns the iterator's exit value (for a pre-declared iterator,
/// which outlives the loop).
#[allow(clippy::too_many_arguments)]
fn lower_for_loop_dynamic<'a>(
    var_name: &str,
    start: u64,
    condition: &Expr,
    step: &'a Stmt,
    body: &'a ast::Block,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'a>,
    pending: &mut HashMap<String, PendingComponent<'a>>,
) -> Result<Option<IteratorExit>, LoweringError> {
    let not_constant = |what: &str| {
        LoweringError::with_code(
            format!(
                "for loop {what} is not a compile-time constant: the loop body \
                 assigns the iterator `{var_name}` or a variable of the loop \
                 condition, and the value it assigns is not known at compile time"
            ),
            "E208",
            span,
        )
    };
    let eval_const = |expr: &Expr, env: &LoweringEnv, ctx: &LoweringContext<'a>| {
        crate::lowering::utils::const_eval_ctx(expr, ctx, env)
            .or_else(|| crate::lowering::utils::const_eval_ctx_with_functions(expr, ctx, env))
    };

    env.locals.insert(var_name.to_string());
    let outer = TableEntries::take(var_name, env, ctx);
    let start = FieldConst::from_u64(start);
    ctx.param_values.insert(var_name.to_string(), start);
    env.known_constants.insert(var_name.to_string(), start);
    env.bound_const_vars.insert(var_name.to_string(), start);

    // Names whose compound assignments must stay compile-time for the
    // schedule to remain decidable (see the `CompoundAssign` lowering).
    let mut control: Vec<String> = vec![var_name.to_string()];
    for name in schedule_written_names(&body.stmts) {
        if name != var_name && expr_references_ident(condition, &name) {
            control.push(name);
        }
    }
    let added: Vec<String> = control
        .into_iter()
        .filter(|name| ctx.schedule_vars.insert(name.clone()))
        .collect();

    let mut run = || -> Result<(), LoweringError> {
        let mut iterations = 0usize;
        loop {
            let cond = eval_const(condition, env, ctx).ok_or_else(|| not_constant("condition"))?;
            if cond.is_zero() {
                return Ok(());
            }
            if iterations == MAX_DYNAMIC_FOR_ITERS {
                return Err(LoweringError::with_code(
                    format!(
                        "for loop did not terminate within {MAX_DYNAMIC_FOR_ITERS} \
                         iterations during compile-time unrolling"
                    ),
                    "E208",
                    span,
                ));
            }
            iterations += 1;
            for stmt in body.stmts.iter().chain(std::iter::once(step)) {
                let pre_len = nodes.len();
                super::super::lower_stmt(stmt, env, nodes, ctx, pending)?;
                // Same per-statement splice as the direct unroll.
                if !ctx.pending_nodes.is_empty() {
                    let pending_nodes: Vec<_> = ctx.pending_nodes.drain(..).collect();
                    nodes.splice(pre_len..pre_len, pending_nodes);
                }
            }
            // The step must have left the iterator a known constant.
            if eval_const(
                &Expr::Ident {
                    name: var_name.to_string(),
                    span: span.clone(),
                },
                env,
                ctx,
            )
            .is_none()
            {
                return Err(not_constant("step"));
            }
        }
    };
    let result = run();

    for name in &added {
        ctx.schedule_vars.remove(name);
    }
    let exit = ctx
        .param_values
        .get(var_name)
        .copied()
        .map(IteratorExit::Value);
    outer.restore(var_name, env, ctx);
    result?;
    Ok(exit)
}
