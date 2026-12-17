use super::*;

/// `true` if the body writes a `var` that is declared outside the
/// loop body — the loop-carried shape a rolled `CircuitNode::For`
/// cannot represent.
///
/// A rolled loop lowers its body exactly once. Any outer `var` the
/// body writes then goes wrong in up to three ways:
///
/// - lowering-time constant tracking (`bound_const_vars`,
///   `param_values`) records the first iteration's value only
///   (`w = w + 10` from 5 folds to `Const(15)`);
/// - the instantiator's symbolic replay resets every body-defined
///   SSA var to its pre-loop binding before each iteration, so the
///   carry is dropped (`w++` three times yields 1, not 3);
/// - when the update RHS reads a `SymbolicArrayRead`, peephole
///   simplification (`0 + x*1 → x`) can leave the outer `var` bound
///   to a body-local SsaVar that the walker rejects as undefined once
///   the `LoopUnroll` scope closes.
///
/// Forcing a lowering-time unroll lowers each iteration in sequence,
/// which keeps both the compile-time value and the SSA chain exact.
///
/// Recognised write forms, at any nesting depth (`if` / `else`,
/// bare block, nested `for` / `while` / `do-while`, including a
/// nested loop's `step` clause):
///
/// - `w = expr` (`Substitution` with `AssignOp::Assign`),
/// - `w += expr` and every other `CompoundAssign`,
/// - `w++`, `w--`, `++w`, `--w` (bare `Stmt::Expr`),
/// - the same forms through an index chain (`a[i] = …`,
///   `a[i][j] += …`) — element writes to an outer `var` array,
/// - the same forms through tuple destructuring, nested or not
///   (`(w, z) = (w + 10, k)`, `((w, z), u) = …`), which lowers to one
///   rebinding per element.
///
/// Signal writes (`<==`, `<--`, `==>`, `-->`) are skipped: they do
/// not rebind a name. A target reached through a `DotAccess`
/// (`sig.tag = …`, `comp.in[i] = …`) is not a `var` write either.
///
/// Scoping is lexical and flow-sensitive. A name only counts as
/// body-local from its `var` (or `component`) declaration onward and
/// only inside the block that declares it:
///
/// ```circom
/// for (...) { var w = 0; w = w + 1; }        // local  → no outer write
/// for (...) { w = w + 1; var w = 0; }        // outer  → write precedes decl
/// for (...) { { var w = 0; } w = w + 1; }    // outer  → decl's block ended
/// for (...) { for (var j...) { w += j; } }   // outer  → `j` is local, `w` is not
/// for (...) { for (j = 0; ...) { ... } }     // outer  → `j` is pre-declared
/// ```
///
/// A nested `for (j = 0; …)` over a pre-declared `j` writes the outer
/// `j` in its `init` and `step` clauses; only `for (var j = 0; …)`
/// makes the iterator body-local.
///
/// The enclosing loop's own iterator (`loop_var`) is excluded — the
/// loop header owns it. No membership test against `env.locals` is
/// applied to write targets: a write to a name the body did not
/// declare is by construction a write to an enclosing scope, whatever
/// table that name happens to live in.
///
/// `env` is consulted for one case only — an uninitialised scalar
/// redeclaration (`var w;`) of a name the enclosing scope already
/// binds. See the `VarDecl` arm of `stmt_writes_to_outer_var`.
pub(super) fn body_writes_to_outer_scope_var(
    stmts: &[Stmt],
    env: &LoweringEnv,
    loop_var: &str,
) -> bool {
    let mut scopes: Vec<HashSet<String>> = vec![HashSet::new()];
    block_writes_to_outer_var(stmts, &mut scopes, env, loop_var)
}

/// Walk one block's statements in order inside a fresh lexical scope
/// already pushed by the caller.
fn block_writes_to_outer_var(
    stmts: &[Stmt],
    scopes: &mut Vec<HashSet<String>>,
    env: &LoweringEnv,
    loop_var: &str,
) -> bool {
    stmts
        .iter()
        .any(|s| stmt_writes_to_outer_var(s, scopes, env, loop_var))
}

/// Run `f` with a fresh innermost scope, popping it afterwards.
fn in_new_scope(
    scopes: &mut Vec<HashSet<String>>,
    f: impl FnOnce(&mut Vec<HashSet<String>>) -> bool,
) -> bool {
    scopes.push(HashSet::new());
    let hit = f(scopes);
    scopes.pop();
    hit
}

fn declare_in_scope(scopes: &mut [HashSet<String>], name: &str) {
    if let Some(top) = scopes.last_mut() {
        top.insert(name.to_string());
    }
}

/// `true` if writing through `target` rebinds a name that no
/// enclosing in-body scope has declared yet. Tuple targets are
/// flattened: one outer element is enough.
fn target_is_outer_var(target: &Expr, scopes: &[HashSet<String>], loop_var: &str) -> bool {
    any_write_target(target, &mut |leaf| match write_target_base(leaf) {
        Some(name) => name != loop_var && !scopes.iter().any(|scope| scope.contains(name)),
        None => false,
    })
}

/// `true` if the enclosing scope already binds `name` in any of the
/// tables a `var` can live in.
fn env_binds_name(env: &LoweringEnv, name: &str) -> bool {
    env.locals.contains(name)
        || env.inputs.contains(name)
        || env.captures.contains(name)
        || env.bound_const_vars.contains_key(name)
        || env.known_constants.contains_key(name)
}

fn stmt_writes_to_outer_var(
    stmt: &Stmt,
    scopes: &mut Vec<HashSet<String>>,
    env: &LoweringEnv,
    loop_var: &str,
) -> bool {
    match stmt {
        Stmt::VarDecl {
            names,
            dimensions,
            init,
            ..
        } => {
            for n in names {
                // `var w;` (scalar, no initialiser) over a name the
                // enclosing scope already binds does NOT open a fresh
                // body-local `w`: lowering has no Circom block scoping
                // and `lower_var_decl` emits nothing for it (no
                // zero-init `Let`), so a following `w = w + 10` reads
                // and rebinds the outer binding. Leave such a name
                // undeclared here so its writes count as outer writes
                // and the loop unrolls. Initialised declarations
                // (`var w = 0;`) and array declarations (`var w[N];`,
                // zero-filled per element) do rebind per iteration, and
                // a name the enclosing scope has never seen is
                // genuinely loop-local scratch (`var t; t = i;`).
                let aliases_outer =
                    init.is_none() && dimensions.is_empty() && env_binds_name(env, n);
                if !aliases_outer {
                    declare_in_scope(scopes, n);
                }
            }
            false
        }
        // `component c;` followed by `c = T();` in the same body is a
        // deferred instantiation of a body-local component, not a
        // `var` write.
        Stmt::ComponentDecl { names, .. } => {
            for n in names {
                declare_in_scope(scopes, &n.name);
            }
            false
        }
        Stmt::CompoundAssign { target, .. } => target_is_outer_var(target, scopes, loop_var),
        Stmt::Substitution {
            target,
            op: AssignOp::Assign,
            ..
        } => target_is_outer_var(target, scopes, loop_var),
        Stmt::Expr {
            expr: Expr::PostfixOp { operand, .. } | Expr::PrefixOp { operand, .. },
            ..
        } => target_is_outer_var(operand, scopes, loop_var),
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            in_new_scope(scopes, |sc| {
                block_writes_to_outer_var(&then_body.stmts, sc, env, loop_var)
            }) || match else_body {
                Some(ElseBranch::Block(b)) => in_new_scope(scopes, |sc| {
                    block_writes_to_outer_var(&b.stmts, sc, env, loop_var)
                }),
                Some(ElseBranch::IfElse(s)) => stmt_writes_to_outer_var(s, scopes, env, loop_var),
                None => false,
            }
        }
        Stmt::Block(b) => in_new_scope(scopes, |sc| {
            block_writes_to_outer_var(&b.stmts, sc, env, loop_var)
        }),
        // The nested loop's header gets its own scope. `init` and
        // `step` are checked like body statements: `for (var j = 0; …)`
        // declares `j` in the header scope, so its `j++` is local,
        // while `for (j = 0; …)` over a pre-declared `j` assigns the
        // enclosing scope's `j` — an outer write (its value after the
        // nested loop is visible to the rest of the enclosing body and
        // past it). So is any other write in `init` / `step`
        // (`for (…; …; w++)`).
        Stmt::For {
            init, step, body, ..
        } => in_new_scope(scopes, |sc| {
            stmt_writes_to_outer_var(init, sc, env, loop_var)
                || in_new_scope(sc, |inner| {
                    block_writes_to_outer_var(&body.stmts, inner, env, loop_var)
                })
                || stmt_writes_to_outer_var(step, sc, env, loop_var)
        }),
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => in_new_scope(scopes, |sc| {
            block_writes_to_outer_var(&body.stmts, sc, env, loop_var)
        }),
        _ => false,
    }
}

pub(super) fn simple_ident_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Ident { name, .. } => Some(name.clone()),
        _ => None,
    }
}

/// `true` if the body contains a signal/var write whose target is
/// `<comp>.<arr>[<idx>]...` (one or more `Index`-wrappings around a
/// `DotAccess`) where `<comp>` is bound in `env.locals` as a *scalar*
/// component (not in `env.component_arrays`) AND any index in the
/// chain references `loop_var`.
///
/// **Bug Class B trigger.** The instantiator's
/// `LoopUnrollMode::Symbolic` path emits a `SymbolicIndexedEffect`
/// for `comp.arr[i] <== ...` and immediately calls
/// `snapshot_array_slots("comp.arr")`, which fails because no
/// `WitnessArrayDecl` was emitted for sub-component input arrays at
/// component-decl lowering time (`statements/mod.rs::lower_component_decl`
/// only registers the names in `env.locals` / `env.arrays`, not in
/// the IR stream). Forcing eager unroll for these bodies routes the
/// writes through the const-index `LetIndexed` path, which lazily
/// allocates slots via `ensure_array_slot` and works fine.
///
/// Classifier-ordering invariant: this predicate must run AFTER
/// `body_has_component_array_ops` (line 1566) and
/// `body_references_known_arrays` (line 1569). SHA-256's nested
/// sub-component wirings (`sha256compression_0.hin[k] <== ...`)
/// match the syntactic shape post-unroll, but the post-unroll only
/// happens because the outer `for(i)` already eager-unrolled via
/// `ComponentArrayOps`. By the time this predicate could run on
/// SHA-256's inner loop, control has already taken a different
/// branch. Empirically verified by `bug_class_b_discriminate.rs`:
/// SHA-256(64) shows 3 SymIndEff total, all over `paddedIn` (parent-
/// owned), zero over sub-component arrays. Do not reorder this
/// predicate ahead of the higher-priority strategies.
pub(super) fn body_writes_to_subcomponent_array(
    stmts: &[Stmt],
    env: &LoweringEnv,
    loop_var: &str,
) -> bool {
    stmts
        .iter()
        .any(|s| stmt_writes_subcomp_array(s, env, loop_var))
}

pub(super) fn stmt_writes_subcomp_array(stmt: &Stmt, env: &LoweringEnv, loop_var: &str) -> bool {
    match stmt {
        // `<==`, `<--`, `=`: the syntactic LHS is the write destination.
        Stmt::Substitution {
            target,
            op: AssignOp::ConstraintAssign | AssignOp::SignalAssign | AssignOp::Assign,
            ..
        } => any_subcomp_array_target(target, env, loop_var),
        // `==>`, `-->`: the destination is on the RHS — `value` —
        // because lowering desugars `src ==> dest` to `dest <== src`.
        // The classifier runs before that swap, so the predicate must
        // mirror it here or sub-component writes through the reverse
        // form (e.g. `S[i] ==> compConstant.in[i]`) slip past the gate
        // and the loop stays rolled, hitting the symbolic-write path
        // at instantiate time with no array decl in scope.
        Stmt::Substitution {
            value,
            op: AssignOp::RConstraintAssign | AssignOp::RSignalAssign,
            ..
        } => any_subcomp_array_target(value, env, loop_var),
        Stmt::CompoundAssign { target, .. } => any_subcomp_array_target(target, env, loop_var),
        Stmt::ConstraintEq { lhs, rhs, .. } => {
            target_is_subcomp_array_with_loop_idx(lhs, env, loop_var)
                || target_is_subcomp_array_with_loop_idx(rhs, env, loop_var)
        }
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            then_body
                .stmts
                .iter()
                .any(|s| stmt_writes_subcomp_array(s, env, loop_var))
                || match else_body {
                    Some(ElseBranch::Block(b)) => b
                        .stmts
                        .iter()
                        .any(|s| stmt_writes_subcomp_array(s, env, loop_var)),
                    Some(ElseBranch::IfElse(s)) => stmt_writes_subcomp_array(s, env, loop_var),
                    None => false,
                }
        }
        Stmt::Block(b) => b
            .stmts
            .iter()
            .any(|s| stmt_writes_subcomp_array(s, env, loop_var)),
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => body
            .stmts
            .iter()
            .any(|s| stmt_writes_subcomp_array(s, env, loop_var)),
        _ => false,
    }
}

/// [`target_is_subcomp_array_with_loop_idx`] over every leaf of a
/// (possibly tuple) write destination: `(c.in[i], x) <== (a, b)`
/// writes `c.in[i]` just like the plain form.
fn any_subcomp_array_target(dest: &Expr, env: &LoweringEnv, loop_var: &str) -> bool {
    any_write_target(dest, &mut |leaf| {
        target_is_subcomp_array_with_loop_idx(leaf, env, loop_var)
    })
}

/// `true` if `expr` matches `<chain of Index>(DotAccess { Ident(c), f })`
/// where `c` is a scalar component (in `env.locals`, NOT in
/// `env.component_arrays`) and any of the indices along the chain
/// references `loop_var`.
pub(super) fn target_is_subcomp_array_with_loop_idx(
    expr: &Expr,
    env: &LoweringEnv,
    loop_var: &str,
) -> bool {
    let mut indices_have_loop_var = false;
    let mut cur = expr;
    loop {
        match cur {
            Expr::Index { object, index, .. } => {
                if expr_references_ident(index, loop_var) {
                    indices_have_loop_var = true;
                }
                cur = object;
            }
            Expr::DotAccess { object, .. } => match object.as_ref() {
                Expr::Ident { name, .. } => {
                    return indices_have_loop_var
                        && env.locals.contains(name)
                        && !env.component_arrays.contains(name);
                }
                _ => return false,
            },
            _ => return false,
        }
    }
}

/// `true` if the body contains any signal-level statement —
/// constraint/signal assignment, constraint-eq, signal-decl init,
/// or component-decl init. Walks into `IfElse`, nested `Block`, and
/// nested loop bodies (those loops get their own classification
/// when lowered, but a signal op *somewhere* in the tree means we
/// cannot leave the current loop rolled for Lysis Symbolic v1).
pub(super) fn body_has_any_signal_ops(stmts: &[Stmt]) -> bool {
    stmts.iter().any(stmt_has_any_signal_op)
}

pub(super) fn stmt_has_any_signal_op(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Substitution {
            op:
                AssignOp::ConstraintAssign
                | AssignOp::SignalAssign
                | AssignOp::RConstraintAssign
                | AssignOp::RSignalAssign,
            ..
        } => true,
        Stmt::ConstraintEq { .. } => true,
        Stmt::SignalDecl {
            init: Some((AssignOp::ConstraintAssign | AssignOp::SignalAssign, _)),
            ..
        } => true,
        Stmt::ComponentDecl { init: Some(_), .. } => true,
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            then_body.stmts.iter().any(stmt_has_any_signal_op)
                || match else_body {
                    Some(ElseBranch::Block(b)) => b.stmts.iter().any(stmt_has_any_signal_op),
                    Some(ElseBranch::IfElse(s)) => stmt_has_any_signal_op(s),
                    None => false,
                }
        }
        Stmt::Block(b) => b.stmts.iter().any(stmt_has_any_signal_op),
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
            body.stmts.iter().any(stmt_has_any_signal_op)
        }
        _ => false,
    }
}

/// `true` if the body contains any `arr[idx]` expression — as an
/// assignment target or anywhere inside an expression — whose
/// `idx` references `loop_var`. Covers reads (`in[i]`,
/// `comp.x[i]`), writes (`out[i] <== ...`), and mixed uses
/// (`sum += in[i] * K[i]`).
///
/// Walks into `IfElse`, nested `Block`, `CompoundAssign` and
/// `Substitution` RHS expressions. Does not descend into nested
/// `For` loops — those are classified separately when they are
/// lowered.
pub(super) fn body_has_loop_var_indexed_assignments(stmts: &[Stmt], loop_var: &str) -> bool {
    stmts
        .iter()
        .any(|s| stmt_has_loop_var_dependent_index(s, loop_var))
}

pub(super) fn stmt_has_loop_var_dependent_index(stmt: &Stmt, loop_var: &str) -> bool {
    match stmt {
        Stmt::Substitution { target, value, .. } => {
            expr_has_loop_var_indexed(target, loop_var)
                || expr_has_loop_var_indexed(value, loop_var)
        }
        Stmt::CompoundAssign { target, value, .. } => {
            expr_has_loop_var_indexed(target, loop_var)
                || expr_has_loop_var_indexed(value, loop_var)
        }
        Stmt::ConstraintEq { lhs, rhs, .. } => {
            expr_has_loop_var_indexed(lhs, loop_var) || expr_has_loop_var_indexed(rhs, loop_var)
        }
        Stmt::VarDecl { init, .. } => init
            .as_ref()
            .is_some_and(|v| expr_has_loop_var_indexed(v, loop_var)),
        Stmt::IfElse {
            condition,
            then_body,
            else_body,
            ..
        } => {
            expr_has_loop_var_indexed(condition, loop_var)
                || then_body
                    .stmts
                    .iter()
                    .any(|s| stmt_has_loop_var_dependent_index(s, loop_var))
                || match else_body {
                    Some(ElseBranch::Block(b)) => b
                        .stmts
                        .iter()
                        .any(|s| stmt_has_loop_var_dependent_index(s, loop_var)),
                    Some(ElseBranch::IfElse(s)) => stmt_has_loop_var_dependent_index(s, loop_var),
                    None => false,
                }
        }
        Stmt::Block(b) => b
            .stmts
            .iter()
            .any(|s| stmt_has_loop_var_dependent_index(s, loop_var)),
        // Descend into nested `for` / `while` / `do-while` bodies
        // keeping the same target `loop_var`. A nested loop's own
        // iterator is a different name, so references to the outer
        // `loop_var` inside the inner body are exactly what we need
        // to detect (e.g., BinSum's
        // `for (k) { for (j) { lin += in[j][k] * e2 } }`).
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => body
            .stmts
            .iter()
            .any(|s| stmt_has_loop_var_dependent_index(s, loop_var)),
        _ => false,
    }
}

/// `true` if `expr` contains an `Expr::Index { index }` anywhere in
/// its subtree whose `index` references `loop_var`.
pub(super) fn expr_has_loop_var_indexed(expr: &Expr, loop_var: &str) -> bool {
    match expr {
        Expr::Index { object, index, .. } => {
            expr_references_ident(index, loop_var) || expr_has_loop_var_indexed(object, loop_var)
        }
        Expr::BinOp { lhs, rhs, .. } => {
            expr_has_loop_var_indexed(lhs, loop_var) || expr_has_loop_var_indexed(rhs, loop_var)
        }
        Expr::UnaryOp { operand, .. }
        | Expr::PostfixOp { operand, .. }
        | Expr::PrefixOp { operand, .. }
        | Expr::ParallelOp { operand, .. } => expr_has_loop_var_indexed(operand, loop_var),
        Expr::Ternary {
            condition,
            if_true,
            if_false,
            ..
        } => {
            expr_has_loop_var_indexed(condition, loop_var)
                || expr_has_loop_var_indexed(if_true, loop_var)
                || expr_has_loop_var_indexed(if_false, loop_var)
        }
        Expr::Call { args, .. } => args.iter().any(|a| expr_has_loop_var_indexed(a, loop_var)),
        Expr::DotAccess { object, .. } => expr_has_loop_var_indexed(object, loop_var),
        Expr::ArrayLit { elements, .. } | Expr::Tuple { elements, .. } => elements
            .iter()
            .any(|e| expr_has_loop_var_indexed(e, loop_var)),
        Expr::AnonComponent {
            template_args,
            signal_args,
            ..
        } => {
            template_args
                .iter()
                .any(|a| expr_has_loop_var_indexed(a, loop_var))
                || signal_args
                    .iter()
                    .any(|a| expr_has_loop_var_indexed(&a.value, loop_var))
        }
        Expr::Number { .. }
        | Expr::HexNumber { .. }
        | Expr::Ident { .. }
        | Expr::Underscore { .. }
        | Expr::Error { .. } => false,
    }
}

pub(super) fn expr_references_ident(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::Ident { name: n, .. } => n == name,
        Expr::BinOp { lhs, rhs, .. } => {
            expr_references_ident(lhs, name) || expr_references_ident(rhs, name)
        }
        Expr::UnaryOp { operand, .. }
        | Expr::PostfixOp { operand, .. }
        | Expr::PrefixOp { operand, .. }
        | Expr::ParallelOp { operand, .. } => expr_references_ident(operand, name),
        Expr::Ternary {
            condition,
            if_true,
            if_false,
            ..
        } => {
            expr_references_ident(condition, name)
                || expr_references_ident(if_true, name)
                || expr_references_ident(if_false, name)
        }
        Expr::Call { args, .. } => args.iter().any(|a| expr_references_ident(a, name)),
        Expr::Index { object, index, .. } => {
            expr_references_ident(object, name) || expr_references_ident(index, name)
        }
        Expr::DotAccess { object, .. } => expr_references_ident(object, name),
        Expr::ArrayLit { elements, .. } | Expr::Tuple { elements, .. } => {
            elements.iter().any(|e| expr_references_ident(e, name))
        }
        Expr::AnonComponent {
            template_args,
            signal_args,
            ..
        } => {
            template_args.iter().any(|a| expr_references_ident(a, name))
                || signal_args
                    .iter()
                    .any(|a| expr_references_ident(&a.value, name))
        }
        Expr::Number { .. }
        | Expr::HexNumber { .. }
        | Expr::Underscore { .. }
        | Expr::Error { .. } => false,
    }
}

/// `true` if the body instantiates an anonymous component
/// (`T(params)(inputs)`) anywhere — as a substitution / tuple value, a
/// declaration initialiser, a constraint operand, or inside a nested
/// block, branch or loop.
///
/// Every evaluation of such an expression is a fresh instance with its
/// own `_anon_<id>` signals. A rolled `CircuitNode::For` lowers the
/// body once, so all iterations would share one instance: its input
/// would be wired to a different value per iteration and the honest
/// witness rejected.
pub(super) fn body_has_anon_component(stmts: &[Stmt]) -> bool {
    stmts.iter().any(stmt_has_anon_component)
}

fn stmt_has_anon_component(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Substitution { target, value, .. } => {
            expr_has_anon_component(target) || expr_has_anon_component(value)
        }
        Stmt::CompoundAssign { target, value, .. } => {
            expr_has_anon_component(target) || expr_has_anon_component(value)
        }
        Stmt::ConstraintEq { lhs, rhs, .. } => {
            expr_has_anon_component(lhs) || expr_has_anon_component(rhs)
        }
        Stmt::VarDecl { init, .. } => init.as_ref().is_some_and(expr_has_anon_component),
        Stmt::SignalDecl { init, .. } => init
            .as_ref()
            .is_some_and(|(_, value)| expr_has_anon_component(value)),
        Stmt::ComponentDecl { init, .. } => init.as_ref().is_some_and(expr_has_anon_component),
        Stmt::IfElse {
            condition,
            then_body,
            else_body,
            ..
        } => {
            expr_has_anon_component(condition)
                || body_has_anon_component(&then_body.stmts)
                || match else_body {
                    Some(ElseBranch::Block(b)) => body_has_anon_component(&b.stmts),
                    Some(ElseBranch::IfElse(s)) => stmt_has_anon_component(s),
                    None => false,
                }
        }
        Stmt::For {
            init,
            condition,
            step,
            body,
            ..
        } => {
            stmt_has_anon_component(init)
                || expr_has_anon_component(condition)
                || stmt_has_anon_component(step)
                || body_has_anon_component(&body.stmts)
        }
        Stmt::While {
            condition, body, ..
        }
        | Stmt::DoWhile {
            condition, body, ..
        } => expr_has_anon_component(condition) || body_has_anon_component(&body.stmts),
        Stmt::Block(b) => body_has_anon_component(&b.stmts),
        Stmt::Expr { expr, .. } => expr_has_anon_component(expr),
        Stmt::Return { value, .. } => expr_has_anon_component(value),
        Stmt::Assert { arg, .. } => expr_has_anon_component(arg),
        Stmt::Log { args, .. } => args.iter().any(|arg| match arg {
            ast::LogArg::Expr(expr) => expr_has_anon_component(expr),
            ast::LogArg::String(..) => false,
        }),
        Stmt::Error { .. } => false,
    }
}

fn expr_has_anon_component(expr: &Expr) -> bool {
    match expr {
        Expr::AnonComponent { .. } => true,
        Expr::BinOp { lhs, rhs, .. } => {
            expr_has_anon_component(lhs) || expr_has_anon_component(rhs)
        }
        Expr::UnaryOp { operand, .. }
        | Expr::PrefixOp { operand, .. }
        | Expr::PostfixOp { operand, .. }
        | Expr::ParallelOp { operand, .. } => expr_has_anon_component(operand),
        Expr::Ternary {
            condition,
            if_true,
            if_false,
            ..
        } => {
            expr_has_anon_component(condition)
                || expr_has_anon_component(if_true)
                || expr_has_anon_component(if_false)
        }
        Expr::Call { callee, args, .. } => {
            expr_has_anon_component(callee) || args.iter().any(expr_has_anon_component)
        }
        Expr::Index { object, index, .. } => {
            expr_has_anon_component(object) || expr_has_anon_component(index)
        }
        Expr::DotAccess { object, .. } => expr_has_anon_component(object),
        Expr::ArrayLit { elements, .. } | Expr::Tuple { elements, .. } => {
            elements.iter().any(expr_has_anon_component)
        }
        _ => false,
    }
}
