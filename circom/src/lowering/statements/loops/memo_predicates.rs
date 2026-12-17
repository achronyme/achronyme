use super::*;

pub(super) fn body_has_dot_access(stmts: &[Stmt]) -> bool {
    stmts.iter().any(stmt_has_dot_access)
}

pub(super) fn stmt_has_dot_access(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Substitution { target, value, .. } => {
            expr_has_dot_access(target) || expr_has_dot_access(value)
        }
        Stmt::CompoundAssign { target, value, .. } => {
            expr_has_dot_access(target) || expr_has_dot_access(value)
        }
        Stmt::ConstraintEq { lhs, rhs, .. } => expr_has_dot_access(lhs) || expr_has_dot_access(rhs),
        Stmt::IfElse {
            condition,
            then_body,
            else_body,
            ..
        } => {
            expr_has_dot_access(condition)
                || then_body.stmts.iter().any(stmt_has_dot_access)
                || match else_body {
                    Some(ElseBranch::Block(b)) => b.stmts.iter().any(stmt_has_dot_access),
                    Some(ElseBranch::IfElse(s)) => stmt_has_dot_access(s),
                    None => false,
                }
        }
        Stmt::Block(b) => b.stmts.iter().any(stmt_has_dot_access),
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
            body.stmts.iter().any(stmt_has_dot_access)
        }
        _ => false,
    }
}

pub(super) fn expr_has_dot_access(expr: &Expr) -> bool {
    match expr {
        Expr::DotAccess { .. } => true,
        Expr::Index { object, index, .. } => {
            expr_has_dot_access(object) || expr_has_dot_access(index)
        }
        Expr::BinOp { lhs, rhs, .. } => expr_has_dot_access(lhs) || expr_has_dot_access(rhs),
        Expr::UnaryOp { operand, .. }
        | Expr::PrefixOp { operand, .. }
        | Expr::PostfixOp { operand, .. }
        | Expr::ParallelOp { operand, .. } => expr_has_dot_access(operand),
        Expr::Ternary {
            condition,
            if_true,
            if_false,
            ..
        } => {
            expr_has_dot_access(condition)
                || expr_has_dot_access(if_true)
                || expr_has_dot_access(if_false)
        }
        Expr::Call { args, .. } => args.iter().any(expr_has_dot_access),
        Expr::ArrayLit { elements, .. } | Expr::Tuple { elements, .. } => {
            elements.iter().any(expr_has_dot_access)
        }
        _ => false,
    }
}

pub(super) fn body_has_component_or_call(stmts: &[Stmt]) -> bool {
    stmts.iter().any(stmt_has_component_or_call)
}

pub(super) fn stmt_has_component_or_call(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::ComponentDecl { .. } => true,
        Stmt::Substitution { value, target, .. } => {
            // `comp[i] = T()` is parsed as Substitution; reject any
            // Substitution whose value is a Call (template instantiation
            // or function call).
            expr_contains_call(value) || expr_contains_call(target)
        }
        Stmt::CompoundAssign { value, .. } => expr_contains_call(value),
        Stmt::ConstraintEq { lhs, rhs, .. } => expr_contains_call(lhs) || expr_contains_call(rhs),
        Stmt::VarDecl { init, .. } => init.as_ref().is_some_and(expr_contains_call),
        Stmt::IfElse {
            condition,
            then_body,
            else_body,
            ..
        } => {
            expr_contains_call(condition)
                || then_body.stmts.iter().any(stmt_has_component_or_call)
                || match else_body {
                    Some(ElseBranch::Block(b)) => b.stmts.iter().any(stmt_has_component_or_call),
                    Some(ElseBranch::IfElse(s)) => stmt_has_component_or_call(s),
                    None => false,
                }
        }
        Stmt::Block(b) => b.stmts.iter().any(stmt_has_component_or_call),
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
            body.stmts.iter().any(stmt_has_component_or_call)
        }
        _ => false,
    }
}

pub(super) fn expr_contains_call(expr: &Expr) -> bool {
    expr_has_call(expr)
}

/// `true` iff the body has a state-carrying var mutation that is NOT
/// offset by an in-body reset of the same name.
///
/// A mutation is **state-carrying** when iter-N's value of a compile-
/// time `var` depends on iter-(N-1)'s value, which the memoization
/// replay model can't reconstruct (the captured iter-`start` body would
/// emit a snapshot of iter-`start`'s var values; replay just clones +
/// substitutes the placeholder, no per-iter recomputation). Examples:
///   - **Num2Bits's `lc1 += out[i] * e2`** — `lc1` accumulates without
///     a fresh reset in the body, so iter 0's final `lc1` value would
///     leak into iter 1.
///   - **Num2Bits's `e2 = e2 + e2`** — self-referential SubAssignIdent;
///     iter N's value is `2^N * iter_start_e2`, depends on prior iter.
///   - **MixS first-loop `lc += S[r*5+i]*in[i]`** — same shape as
///     Num2Bits's lc1: CompoundAssign with no in-body reset.
///
/// A mutation is **offset (safe)** when the same name has an earlier
/// non-self-referential `Substitution { Assign, Ident(name) }` in the
/// **same body**. Each iter starts fresh: the IR-level SSA shadowing
/// chain begins anew with the reset's `Let { name, value: <iter-
/// independent> }`, and subsequent CompoundAssigns build on top of
/// that reset rather than the prior iter's accumulator.
///
/// Mix's outer-i body is the canonical safe case:
/// ```text
///   lc = 0;                          // RESET (non-self-ref Subst on Ident)
///   for (j) { lc += M[j][i] * in[j]; }  // CompoundAssign in nested for
///   out[i] <== lc;                   // signal substitution (not flagged)
/// ```
/// `lc` has a CompoundAssign in the nested for, but `lc = 0` resets it
/// at the start of every outer iter, so the accumulator doesn't carry
/// across outer iters.
///
/// **Recursion semantics:**
///   - `IfElse` / `Block`: each branch starts with the current
///     `reset_names`. Resets inside a branch are scoped to that branch
///     and do NOT propagate to siblings (conservative — a reset only in
///     the `then` branch leaves `name` unsafe in the `else` branch).
///   - `For` / `While` / `DoWhile`: the nested body inherits the OUTER
///     reset_names. Resets inside the nested body apply only to that
///     body's own iters and do NOT propagate up.
///   - `CompoundAssign` whose target is not a bare `Ident` is rejected
///     uniformly (conservative; no current circuit hits this).
///   - Tuple destructuring `(w, z) = (e1, e2)` is state-carrying when
///     any element target is read anywhere in the RHS, and never
///     counts as a reset (conservative: fewer resets, more rejections).
///
/// **Self-referential SubAssignIdent always state-carrying.**
/// `e2 = e2 + e2` is rejected even if `e2` is in `reset_names` from an
/// earlier reset in the same body. This is the conservative call:
/// loosening to "first SubAssignIdent counts as reset, subsequent
/// self-referential ones are safe under SSA shadowing" requires per-
/// stmt SSA tracking that's not worth the complexity for the MVP. No
/// real circuit hits the loosened pattern. If a future widening needs
/// it, the rule is local (this function) and the pattern is `lc = 0;
/// lc = lc + 1; …` — easy to extend.
///
/// **Signal substitutions excluded.** `out[i] <== …` / `out[i] <-- …`
/// target indexed signals (`Expr::Index`), not bare identifiers, and
/// route through `LetIndexed` / `WitnessHintIndexed` whose
/// `index: LoopVar(token)` substitutes uniformly.
///
/// Unit tests pinning the contract:
///   - `is_memoizable_rejects_num2bits_state_carrying_body` — Num2Bits
///     stays rejected (no in-body reset for lc1; e2 self-referential).
///   - `is_memoizable_rejects_inner_j_compoundassign_without_reset` —
///     Mix's inner-j body alone (CompoundAssign, no in-body reset).
///   - `is_memoizable_rejects_mixs_first_loop_compoundassign_without_reset`
///     — MixS's first-pass loop, structurally identical to inner-j.
///   - `is_memoizable_accepts_mix_outer_i_with_in_body_reset` —
///     positive pin for Mix's outer-i body (admit when reset is in
///     the same body).
pub(super) fn body_has_state_carrying_var_mutation(stmts: &[Stmt]) -> bool {
    let mut reset_names: HashSet<String> = HashSet::new();
    body_has_state_carrying_var_mutation_with_resets(stmts, &mut reset_names)
}

/// Recursive worker. `reset_names` is mutated in place to track names
/// reset by non-self-referential `Substitution { Assign, Ident, … }`
/// stmts seen so far in the current body's stmt sequence. Nested
/// scopes (IfElse branches, Block, For/While/DoWhile bodies) clone
/// `reset_names` so resets inside them don't propagate out.
pub(super) fn body_has_state_carrying_var_mutation_with_resets(
    stmts: &[Stmt],
    reset_names: &mut HashSet<String>,
) -> bool {
    for stmt in stmts {
        if stmt_carries_state(stmt, reset_names) {
            return true;
        }
        // Track non-self-referential SubAssignIdent as a reset for the
        // remainder of THIS body's stmt sequence.
        if let Stmt::Substitution {
            op: AssignOp::Assign,
            target: Expr::Ident { name, .. },
            value,
            ..
        } = stmt
        {
            if !expr_references_ident(value, name) {
                reset_names.insert(name.clone());
            }
        }
    }
    false
}

pub(super) fn stmt_carries_state(stmt: &Stmt, reset_names: &HashSet<String>) -> bool {
    match stmt {
        Stmt::CompoundAssign { target, .. } => match target {
            Expr::Ident { name, .. } => !reset_names.contains(name),
            _ => true,
        },
        // Tuple destructuring `(w, z) = (e1, e2)` lowers to one
        // rebinding per element. It is state-carrying when ANY element
        // target is read ANYWHERE in the right-hand side — the whole
        // RHS, not just the matching element, so `(a, b) = (b, a + b)`
        // is caught whatever order the elements are lowered in. A
        // tuple never registers a reset (see the caller).
        Stmt::Substitution {
            op: AssignOp::Assign,
            target: target @ Expr::Tuple { .. },
            value,
            ..
        } => any_write_target(target, &mut |leaf| match write_target_base(leaf) {
            Some(name) => expr_references_ident(value, name),
            None => false,
        }),
        Stmt::Substitution {
            op: AssignOp::Assign,
            target: Expr::Ident { name, .. },
            value,
            ..
        } => expr_references_ident(value, name),
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            let mut then_resets = reset_names.clone();
            if body_has_state_carrying_var_mutation_with_resets(&then_body.stmts, &mut then_resets)
            {
                return true;
            }
            match else_body {
                Some(ElseBranch::Block(b)) => {
                    let mut else_resets = reset_names.clone();
                    body_has_state_carrying_var_mutation_with_resets(&b.stmts, &mut else_resets)
                }
                Some(ElseBranch::IfElse(s)) => stmt_carries_state(s, reset_names),
                None => false,
            }
        }
        Stmt::Block(b) => {
            let mut block_resets = reset_names.clone();
            body_has_state_carrying_var_mutation_with_resets(&b.stmts, &mut block_resets)
        }
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
            let mut body_resets = reset_names.clone();
            body_has_state_carrying_var_mutation_with_resets(&body.stmts, &mut body_resets)
        }
        _ => false,
    }
}

/// `true` if the body reads a `var` it also writes *before* an
/// unconditional reset in the same iteration — i.e. the value read is
/// the one the previous iteration left behind.
///
/// [`body_has_state_carrying_var_mutation`] only recognises carries
/// spelled as a compound assign or a directly self-referential
/// `x = f(x)`. A carry can also be threaded through other names:
///
/// ```circom
/// for (...) { var t = a + b; a = b; b = t; }   // Fibonacci swap
/// for (...) { w++; }                           // bare increment
/// for (...) { out[i] <== acc; acc = in[i]; }   // read, then write
/// ```
///
/// None of these has a compound assign or a self-referential RHS, yet
/// every iteration depends on the previous one. Memoization captures
/// iteration `start` once — with compile-time `var`s already folded to
/// that iteration's constants — and replays the captured nodes, so a
/// carried read would replay iteration `start`'s value forever.
///
/// The rule: collect every name the body writes (`=`, compound
/// assign, `++` / `--`, at any depth, including nested loop headers);
/// then walk the statements in order and flag any read of a written
/// name that is not preceded, on the same straight-line path, by a
/// reset (`x = <expr not reading a carried name>` or `var x = …`).
/// Tuple destructuring resets its bare-identifier elements only after
/// the whole right-hand side has been checked; an indexed write
/// (`a[0] = …`) never resets the array `a`.
/// Resets made inside a nested block, branch, or loop body do not
/// propagate outward (they may not execute), mirroring the
/// `reset_names` cloning in
/// [`body_has_state_carrying_var_mutation_with_resets`]. A nested
/// loop's own iterator is reset by its `init` clause.
pub(super) fn body_has_loop_carried_read(stmts: &[Stmt]) -> bool {
    let written = body_written_var_names(stmts);
    if written.is_empty() {
        return false;
    }
    let mut reset: HashSet<String> = HashSet::new();
    seq_has_carried_read(stmts, &written, &mut reset)
}

/// Insert the base name of every leaf write target (tuple
/// destructuring flattened) into `acc`.
fn insert_written_bases(target: &Expr, acc: &mut HashSet<String>) {
    for_each_write_target(target, &mut |leaf| {
        if let Some(name) = write_target_base(leaf) {
            acc.insert(name.to_string());
        }
    });
}

/// Every `var` name the body can rebind: `=`, compound assign,
/// `++` / `--`, tuple destructuring — at any depth, including nested
/// loop headers. Signal writes are not included.
pub(in crate::lowering::statements) fn body_written_var_names(stmts: &[Stmt]) -> HashSet<String> {
    let mut written = HashSet::new();
    for s in stmts {
        collect_written_names(s, &mut written);
    }
    written
}

fn collect_written_names(stmt: &Stmt, acc: &mut HashSet<String>) {
    match stmt {
        Stmt::Substitution {
            target,
            op: AssignOp::Assign,
            ..
        }
        | Stmt::CompoundAssign { target, .. } => insert_written_bases(target, acc),
        Stmt::Expr {
            expr: Expr::PostfixOp { operand, .. } | Expr::PrefixOp { operand, .. },
            ..
        } => insert_written_bases(operand, acc),
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            for s in &then_body.stmts {
                collect_written_names(s, acc);
            }
            match else_body {
                Some(ElseBranch::Block(b)) => {
                    for s in &b.stmts {
                        collect_written_names(s, acc);
                    }
                }
                Some(ElseBranch::IfElse(s)) => collect_written_names(s, acc),
                None => {}
            }
        }
        Stmt::Block(b) => {
            for s in &b.stmts {
                collect_written_names(s, acc);
            }
        }
        Stmt::For {
            init, step, body, ..
        } => {
            collect_written_names(init, acc);
            collect_written_names(step, acc);
            for s in &body.stmts {
                collect_written_names(s, acc);
            }
        }
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
            for s in &body.stmts {
                collect_written_names(s, acc);
            }
        }
        _ => {}
    }
}

/// `true` if `expr` reads a written name that has not been reset yet.
fn expr_reads_carried(expr: &Expr, written: &HashSet<String>, reset: &HashSet<String>) -> bool {
    written
        .iter()
        .any(|name| !reset.contains(name) && expr_references_ident(expr, name))
}

fn seq_has_carried_read(
    stmts: &[Stmt],
    written: &HashSet<String>,
    reset: &mut HashSet<String>,
) -> bool {
    stmts
        .iter()
        .any(|s| stmt_has_carried_read(s, written, reset))
}

fn stmt_has_carried_read(
    stmt: &Stmt,
    written: &HashSet<String>,
    reset: &mut HashSet<String>,
) -> bool {
    let reads = |e: &Expr, reset: &HashSet<String>| expr_reads_carried(e, written, reset);
    match stmt {
        Stmt::VarDecl {
            names,
            dimensions,
            init,
            ..
        } => {
            if dimensions.iter().any(|d| reads(d, reset))
                || init.as_ref().is_some_and(|e| reads(e, reset))
            {
                return true;
            }
            // Only an initialised declaration gives the name a fresh
            // per-iteration value.
            if init.is_some() {
                reset.extend(names.iter().cloned());
            }
            false
        }
        // `x = e` and tuple destructuring `(x, a[i], _) = (e1, e2, e3)`.
        // The ENTIRE right-hand side is checked for carried reads
        // before any target is marked reset, so `(a, b) = (b, a + b)`
        // is a carry whichever order its elements are lowered in.
        // Only a bare-identifier leaf is a full reset; an indexed leaf
        // (`a[0] = …`, alone or inside a tuple) overwrites one element
        // and still depends on the rest of the array, so it counts as
        // a read of `a` and never resets it.
        Stmt::Substitution {
            target,
            op: AssignOp::Assign,
            value,
            ..
        } => {
            if reads(value, reset) {
                return true;
            }
            let mut fresh: Vec<&str> = Vec::new();
            let mut partial_read = false;
            for_each_write_target(target, &mut |leaf| match leaf {
                Expr::Ident { name, .. } => fresh.push(name.as_str()),
                other => partial_read = partial_read || reads(other, reset),
            });
            if partial_read {
                return true;
            }
            reset.extend(fresh.into_iter().map(str::to_string));
            false
        }
        Stmt::Substitution { target, value, .. } | Stmt::CompoundAssign { target, value, .. } => {
            reads(target, reset) || reads(value, reset)
        }
        Stmt::ConstraintEq { lhs, rhs, .. } => reads(lhs, reset) || reads(rhs, reset),
        Stmt::SignalDecl {
            declarations, init, ..
        } => {
            declarations
                .iter()
                .any(|d| d.dimensions.iter().any(|e| reads(e, reset)))
                || init.as_ref().is_some_and(|(_, e)| reads(e, reset))
        }
        Stmt::ComponentDecl { names, init, .. } => {
            names
                .iter()
                .any(|d| d.dimensions.iter().any(|e| reads(e, reset)))
                || init.as_ref().is_some_and(|e| reads(e, reset))
        }
        Stmt::Return { value, .. } => reads(value, reset),
        Stmt::Assert { arg, .. } => reads(arg, reset),
        Stmt::Log { args, .. } => args.iter().any(|a| match a {
            ast::LogArg::Expr(e) => reads(e, reset),
            ast::LogArg::String(..) => false,
        }),
        Stmt::Expr { expr, .. } => reads(expr, reset),
        Stmt::IfElse {
            condition,
            then_body,
            else_body,
            ..
        } => {
            if reads(condition, reset) {
                return true;
            }
            let mut then_reset = reset.clone();
            if seq_has_carried_read(&then_body.stmts, written, &mut then_reset) {
                return true;
            }
            match else_body {
                Some(ElseBranch::Block(b)) => {
                    let mut else_reset = reset.clone();
                    seq_has_carried_read(&b.stmts, written, &mut else_reset)
                }
                Some(ElseBranch::IfElse(s)) => {
                    let mut else_reset = reset.clone();
                    stmt_has_carried_read(s, written, &mut else_reset)
                }
                None => false,
            }
        }
        Stmt::Block(b) => {
            let mut inner = reset.clone();
            seq_has_carried_read(&b.stmts, written, &mut inner)
        }
        Stmt::For {
            init,
            condition,
            step,
            body,
            ..
        } => {
            // `init` runs unconditionally on entry, so it resets the
            // nested iterator for the header, body and step.
            let mut header = reset.clone();
            if stmt_has_carried_read(init, written, &mut header) || reads(condition, &header) {
                return true;
            }
            let mut inner = header.clone();
            seq_has_carried_read(&body.stmts, written, &mut inner)
                || stmt_has_carried_read(step, written, &mut header)
        }
        Stmt::While {
            condition, body, ..
        }
        | Stmt::DoWhile {
            body, condition, ..
        } => {
            if reads(condition, reset) {
                return true;
            }
            let mut inner = reset.clone();
            seq_has_carried_read(&body.stmts, written, &mut inner)
        }
        Stmt::Error { .. } => false,
    }
}

/// `true` if the body branches (`if` condition, at any depth) on the
/// loop variable or on a `var` the body itself writes.
///
/// The memoized capture lowers the body once with the loop variable
/// held as a `LoopVar` placeholder, which no compile-time evaluator
/// can fold. Two things then diverge from the per-iteration unroll:
///
/// - `if (k == 0) { … }` cannot select a branch at lowering time, so
///   it takes the runtime-`If` path: both branches are lowered against
///   isolated copies of the compile-time state and the result is
///   discarded. Per-iteration lowering would instead fold the
///   condition and lower exactly the taken branch, keeping the
///   compile-time value of every `var` it assigns
///   (`w = 5; if (k == 0) { w = 9; } var y = w;` must see `y == 9` in
///   iteration 0 and `y == 5` afterwards).
/// - a condition over a `var` the body writes (`w = k; if (w == 0)`)
///   has the same problem one step removed: the written value depends
///   on the iteration, the capture sees only a placeholder.
///
/// A condition over anything else (template parameters, loop-invariant
/// `var`s, signals) lowers identically for every iteration, so it does
/// not disqualify the loop. Ternary expressions are not statements and
/// carry no compile-time `var` state; they are unaffected.
///
/// "A `var` the body writes" is taken transitively: `var y = t;`
/// after `t = k;` makes `y` just as iteration-dependent as `t`, so the
/// name set is closed under [`close_over_dependent_writes`] before the
/// conditions are inspected.
pub(super) fn body_branches_on_loop_state(stmts: &[Stmt], loop_var: &str) -> bool {
    let mut names = body_written_var_names(stmts);
    names.insert(loop_var.to_string());
    close_over_dependent_writes(stmts, &mut names);
    stmts.iter().any(|s| stmt_branches_on(s, &names))
}

/// Every name whose value can differ between iterations because it is
/// derived — through any chain of declarations and assignments — from
/// the loop variable.
///
/// Unlike the seed [`body_branches_on_loop_state`] uses, this starts
/// from the loop variable alone: a nested loop's own iterator
/// (`for (var j = 0; j < 4; j++)`) is written by the body yet takes
/// the same values in every outer iteration, and must not disqualify
/// its own bound.
fn loop_var_dependent_names(stmts: &[Stmt], loop_var: &str) -> HashSet<String> {
    let mut names = HashSet::from([loop_var.to_string()]);
    close_over_dependent_writes(stmts, &mut names);
    names
}

/// Grow `names` to its fixed point under "a `var` written from, or
/// under the control of, a name in the set joins the set":
///
/// - `var y = <reads a member>` / `var a[<reads a member>]`;
/// - `x = <reads a member>`, `x op= <reads a member>`, and a write
///   through an index that reads a member (`a[t] = 0`);
/// - any declaration or write (including `x++`) nested in an `if`
///   whose condition reads a member, or in a `for` / `while` whose
///   condition reads one — whether the write happens, or how often,
///   then depends on the iteration.
fn close_over_dependent_writes(stmts: &[Stmt], names: &mut HashSet<String>) {
    loop {
        let before = names.len();
        for s in stmts {
            add_dependent_writes(s, false, names);
        }
        if names.len() == before {
            return;
        }
    }
}

fn expr_reads_any(expr: &Expr, names: &HashSet<String>) -> bool {
    names.iter().any(|n| expr_references_ident(expr, n))
}

fn add_dependent_writes(stmt: &Stmt, controlled: bool, names: &mut HashSet<String>) {
    match stmt {
        Stmt::VarDecl {
            names: declared,
            dimensions,
            init,
            ..
        } => {
            if controlled
                || dimensions.iter().any(|d| expr_reads_any(d, names))
                || init.as_ref().is_some_and(|e| expr_reads_any(e, names))
            {
                names.extend(declared.iter().cloned());
            }
        }
        Stmt::Substitution {
            target,
            op: AssignOp::Assign,
            value,
            ..
        }
        | Stmt::CompoundAssign { target, value, .. } => {
            // `target` covers index expressions (`a[t] = 0`); a bare
            // identifier target only "reads" itself, which adds
            // nothing unless it is already a member.
            if controlled || expr_reads_any(value, names) || expr_reads_any(target, names) {
                insert_written_bases(target, names);
            }
        }
        Stmt::Expr {
            expr: Expr::PostfixOp { operand, .. } | Expr::PrefixOp { operand, .. },
            ..
        } => {
            if controlled || expr_reads_any(operand, names) {
                insert_written_bases(operand, names);
            }
        }
        Stmt::IfElse {
            condition,
            then_body,
            else_body,
            ..
        } => {
            let controlled = controlled || expr_reads_any(condition, names);
            for s in &then_body.stmts {
                add_dependent_writes(s, controlled, names);
            }
            match else_body {
                Some(ElseBranch::Block(b)) => {
                    for s in &b.stmts {
                        add_dependent_writes(s, controlled, names);
                    }
                }
                Some(ElseBranch::IfElse(s)) => add_dependent_writes(s, controlled, names),
                None => {}
            }
        }
        Stmt::Block(b) => {
            for s in &b.stmts {
                add_dependent_writes(s, controlled, names);
            }
        }
        Stmt::For {
            init,
            condition,
            step,
            body,
            ..
        } => {
            add_dependent_writes(init, controlled, names);
            let controlled = controlled || expr_reads_any(condition, names);
            add_dependent_writes(step, controlled, names);
            for s in &body.stmts {
                add_dependent_writes(s, controlled, names);
            }
        }
        Stmt::While {
            condition, body, ..
        }
        | Stmt::DoWhile {
            condition, body, ..
        } => {
            let controlled = controlled || expr_reads_any(condition, names);
            for s in &body.stmts {
                add_dependent_writes(s, controlled, names);
            }
        }
        _ => {}
    }
}

fn stmt_branches_on(stmt: &Stmt, names: &HashSet<String>) -> bool {
    let any = |stmts: &[Stmt]| stmts.iter().any(|s| stmt_branches_on(s, names));
    match stmt {
        Stmt::IfElse {
            condition,
            then_body,
            else_body,
            ..
        } => {
            names.iter().any(|n| expr_references_ident(condition, n))
                || any(&then_body.stmts)
                || match else_body {
                    Some(ElseBranch::Block(b)) => any(&b.stmts),
                    Some(ElseBranch::IfElse(s)) => stmt_branches_on(s, names),
                    None => false,
                }
        }
        Stmt::Block(b) => any(&b.stmts),
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
            any(&body.stmts)
        }
        _ => false,
    }
}

/// Every name the body declares with `var` (at any depth, including a
/// nested `for (var j = …)` header).
pub(in crate::lowering::statements) fn body_declared_var_names(stmts: &[Stmt]) -> HashSet<String> {
    fn all(stmts: &[Stmt], acc: &mut HashSet<String>) {
        for s in stmts {
            walk(s, acc);
        }
    }
    fn walk(stmt: &Stmt, acc: &mut HashSet<String>) {
        match stmt {
            Stmt::VarDecl { names, .. } => acc.extend(names.iter().cloned()),
            Stmt::IfElse {
                then_body,
                else_body,
                ..
            } => {
                all(&then_body.stmts, acc);
                match else_body {
                    Some(ElseBranch::Block(b)) => all(&b.stmts, acc),
                    Some(ElseBranch::IfElse(s)) => walk(s, acc),
                    None => {}
                }
            }
            Stmt::Block(b) => all(&b.stmts, acc),
            Stmt::For { init, body, .. } => {
                walk(init, acc);
                all(&body.stmts, acc);
            }
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => all(&body.stmts, acc),
            _ => {}
        }
    }
    let mut declared = HashSet::new();
    all(stmts, &mut declared);
    declared
}

// `expr_references_ident` is defined later in this module (originally
// added by `body_has_loop_var_dependent_var_decl`). It walks the AST
// exhaustively for occurrences of an `Expr::Ident { name }`, which is
// exactly the predicate Follow-up D needs to detect self-referential
// `Substitution { Assign, Ident(name), value: <contains Ident(name)> }`
// shapes (Num2Bits's `e2 = e2 + e2`).

/// Walk the body looking for `Expr::Call` patterns that lift to
/// Artik witness bytecode. We don't have a typed marker on the AST for
/// these (the lift happens during lowering, not parsing), so the
/// conservative rule is: any function call whose callee is a
/// recognised function name might lift. Until the lift pass exposes
/// a "this would emit a `WitnessCall`" predicate, refuse to memoize
/// any loop that contains a call whose name matches the witness-lift
/// shape (`__artik_*`), or — more conservatively — any function call
/// that doesn't trivially const-fold. SHA-256's round body has no
/// witness-lifted calls, so this gate is a no-op for the perf target.
///
/// **MVP**: we use the loosest practical check — any explicit
/// `Call`. Tightening (recognise pure compile-time calls and exempt
/// them) is a follow-up if it's needed to widen the memoizable set.
pub(super) fn body_has_witness_call(stmts: &[Stmt]) -> bool {
    stmts.iter().any(stmt_has_call)
}

pub(super) fn stmt_has_call(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Substitution { value, .. } => expr_has_call(value),
        Stmt::CompoundAssign { value, .. } => expr_has_call(value),
        Stmt::ConstraintEq { lhs, rhs, .. } => expr_has_call(lhs) || expr_has_call(rhs),
        Stmt::VarDecl { init, .. } => init.as_ref().is_some_and(expr_has_call),
        Stmt::IfElse {
            condition,
            then_body,
            else_body,
            ..
        } => {
            expr_has_call(condition)
                || then_body.stmts.iter().any(stmt_has_call)
                || match else_body {
                    Some(ElseBranch::Block(b)) => b.stmts.iter().any(stmt_has_call),
                    Some(ElseBranch::IfElse(s)) => stmt_has_call(s),
                    None => false,
                }
        }
        Stmt::Block(b) => b.stmts.iter().any(stmt_has_call),
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
            body.stmts.iter().any(stmt_has_call)
        }
        _ => false,
    }
}

pub(super) fn expr_has_call(expr: &Expr) -> bool {
    match expr {
        Expr::Call { .. } => true,
        Expr::BinOp { lhs, rhs, .. } => expr_has_call(lhs) || expr_has_call(rhs),
        Expr::UnaryOp { operand, .. }
        | Expr::PrefixOp { operand, .. }
        | Expr::PostfixOp { operand, .. }
        | Expr::ParallelOp { operand, .. } => expr_has_call(operand),
        Expr::Ternary {
            condition,
            if_true,
            if_false,
            ..
        } => expr_has_call(condition) || expr_has_call(if_true) || expr_has_call(if_false),
        Expr::Index { object, index, .. } => expr_has_call(object) || expr_has_call(index),
        Expr::DotAccess { object, .. } => expr_has_call(object),
        Expr::ArrayLit { elements, .. } | Expr::Tuple { elements, .. } => {
            elements.iter().any(expr_has_call)
        }
        // An anonymous component is an instantiation: each iteration
        // needs its own `_anon_<id>` instance, which a replayed
        // capture would share.
        Expr::AnonComponent { .. } => true,
        _ => false,
    }
}

/// `true` iff the body declares a compile-time `var` whose initializer
/// (or array dimension) depends on the loop variable — directly, or
/// through any chain of `var`s derived from it (`t = k; var y = t;`,
/// see [`loop_var_dependent_names`]). Replaying such a `var` from a
/// memoized iter-0 footprint would seed every replay iter with iter-0's
/// computed value, masking the per-iter recomputation.
pub(super) fn body_has_loop_var_dependent_var_decl(stmts: &[Stmt], loop_var: &str) -> bool {
    let dependent = loop_var_dependent_names(stmts, loop_var);
    stmts
        .iter()
        .any(|s| stmt_has_dependent_var_decl(s, &dependent))
}

fn stmt_has_dependent_var_decl(stmt: &Stmt, dependent: &HashSet<String>) -> bool {
    let any = |stmts: &[Stmt]| {
        stmts
            .iter()
            .any(|s| stmt_has_dependent_var_decl(s, dependent))
    };
    match stmt {
        Stmt::VarDecl {
            dimensions, init, ..
        } => {
            dimensions.iter().any(|d| expr_reads_any(d, dependent))
                || init.as_ref().is_some_and(|v| expr_reads_any(v, dependent))
        }
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            any(&then_body.stmts)
                || match else_body {
                    Some(ElseBranch::Block(b)) => any(&b.stmts),
                    Some(ElseBranch::IfElse(s)) => stmt_has_dependent_var_decl(s, dependent),
                    None => false,
                }
        }
        Stmt::Block(b) => any(&b.stmts),
        // A nested header's `var j = <dependent>` counts as well.
        Stmt::For { init, body, .. } => {
            stmt_has_dependent_var_decl(init, dependent) || any(&body.stmts)
        }
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => any(&body.stmts),
        _ => false,
    }
}

/// `true` iff the body contains a nested for/while/do-while whose
/// bound or condition depends on the outer loop var — directly, or
/// through a `var` derived from it (`c = k; for (j = 0; j < c; j++)`,
/// see [`loop_var_dependent_names`]).
pub(super) fn body_has_nested_loop_with_loop_var_bound(stmts: &[Stmt], loop_var: &str) -> bool {
    let dependent = loop_var_dependent_names(stmts, loop_var);
    stmts
        .iter()
        .any(|s| stmt_has_nested_loop_with_dependent_bound(s, &dependent))
}

fn stmt_has_nested_loop_with_dependent_bound(stmt: &Stmt, dependent: &HashSet<String>) -> bool {
    let any = |stmts: &[Stmt]| {
        stmts
            .iter()
            .any(|s| stmt_has_nested_loop_with_dependent_bound(s, dependent))
    };
    match stmt {
        Stmt::For {
            condition, body, ..
        }
        | Stmt::While {
            condition, body, ..
        }
        | Stmt::DoWhile {
            condition, body, ..
        } => expr_reads_any(condition, dependent) || any(&body.stmts),
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            any(&then_body.stmts)
                || match else_body {
                    Some(ElseBranch::Block(b)) => any(&b.stmts),
                    Some(ElseBranch::IfElse(s)) => {
                        stmt_has_nested_loop_with_dependent_bound(s, dependent)
                    }
                    None => false,
                }
        }
        Stmt::Block(b) => any(&b.stmts),
        _ => false,
    }
}
