use std::collections::{BTreeSet, HashMap, HashSet};

use achronyme_parser::ast::{Block, ElseBranch, Expr, ForIterable, Stmt};

// ---------------------------------------------------------------------------
// Carry-set detection for `for` loops with mutable accumulators.
//
// Returns the deterministically-sorted list of mutable variable names
// declared *outside* the body that the body re-assigns. An empty result
// means the body is safe for the rolled-loop path; a non-empty result
// means `compile_for_expr` must eager-unroll at lower (literal range) or
// reject (dynamic range).
//
// The walk is a single-pass, lexically scoped traversal over the AST:
//
//   - Each block maintains the set of names shadowed *from that point on*
//     within the block, restoring them on block exit so a shadow in a
//     nested block (`{ let acc = 10 }; acc = acc + 1`) or declared *after*
//     an assignment (`acc = acc + 1; let acc = 10`) never masks a write
//     to the outer binding.
//   - An assignment whose target is an identifier `name` — or an
//     element `name[..]` of it — where (a) `name != loop_var`, (b) `name`
//     is in the outer `ssa_versions` map (declared with `mut` outside),
//     and (c) `name` is not currently shadowed, is recorded as a carry.
//     Element writes count because a loop body is lowered once on the
//     rolled path: `arr[i] = v` would then reach the instantiator as a
//     symbolic indexed effect, which wires the slot to `v` with an
//     equality constraint instead of rebinding it.
//   - Function bodies (`FnDecl`, `FnExpr`) are skipped because `scoped_fn`
//     isolates caller `mut` state during inlining, so a callee cannot
//     mutate an enclosing loop's `mut` variable.
//
// The walk stays purely structural - no type-checking, no constant
// folding. An identifier-target lookup against `ssa_versions` is the
// authoritative "declared with mut in outer scope" predicate because
// `mark_mutable` (called from `compile_mut_decl`) is the only path that
// inserts into `ssa_versions`.
// ---------------------------------------------------------------------------

pub(super) fn body_writes_to_outer_mut_var(
    body: &Block,
    ssa_versions: &HashMap<String, u32>,
    loop_var: &str,
) -> Vec<String> {
    let mut shadowed: HashSet<String> = HashSet::new();
    let mut out: BTreeSet<String> = BTreeSet::new();
    walk_block_writes(body, ssa_versions, loop_var, &mut shadowed, &mut out);
    out.into_iter().collect()
}

/// No loop variable: identifiers are never empty, so nothing is excluded.
const NO_LOOP_VAR: &str = "";

/// Sorted names of the outer `mut` variables `block` assigns, whole
/// (`x = ..`) or by element (`x[..] = ..`). Same walk as
/// [`body_writes_to_outer_mut_var`], for a block that is not a loop body.
pub(in crate::ast_lower) fn block_writes_to_outer_mut_var(
    block: &Block,
    ssa_versions: &HashMap<String, u32>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    walk_block_writes(
        block,
        ssa_versions,
        NO_LOOP_VAR,
        &mut HashSet::new(),
        &mut out,
    );
    out
}

/// [`block_writes_to_outer_mut_var`] for a bare expression (an
/// `else if` arm).
pub(in crate::ast_lower) fn expr_writes_to_outer_mut_var(
    expr: &Expr,
    ssa_versions: &HashMap<String, u32>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    walk_expr_writes(
        expr,
        ssa_versions,
        NO_LOOP_VAR,
        &mut HashSet::new(),
        &mut out,
    );
    out
}

pub(super) fn format_carry_list(carries: &[String]) -> String {
    let quoted: Vec<String> = carries.iter().map(|n| format!("`{n}`")).collect();
    quoted.join(", ")
}

fn walk_block_writes(
    block: &Block,
    ssa_versions: &HashMap<String, u32>,
    loop_var: &str,
    shadowed: &mut HashSet<String>,
    out: &mut BTreeSet<String>,
) {
    let mut added: Vec<String> = Vec::new();
    for stmt in &block.stmts {
        walk_stmt_writes(stmt, ssa_versions, loop_var, shadowed, &mut added, out);
    }
    for name in added {
        shadowed.remove(&name);
    }
}

fn walk_stmt_writes(
    stmt: &Stmt,
    ssa_versions: &HashMap<String, u32>,
    loop_var: &str,
    shadowed: &mut HashSet<String>,
    added: &mut Vec<String>,
    out: &mut BTreeSet<String>,
) {
    match stmt {
        Stmt::LetDecl { name, value, .. } | Stmt::MutDecl { name, value, .. } => {
            // The initializer evaluates before `name` shadows any outer binding.
            walk_expr_writes(value, ssa_versions, loop_var, shadowed, out);
            if shadowed.insert(name.clone()) {
                added.push(name.clone());
            }
        }
        Stmt::Assignment { target, value, .. } => {
            walk_expr_writes(value, ssa_versions, loop_var, shadowed, out);
            // `x = ...` writes `x`; `arr[i] = ...` writes `arr` (and its
            // index may itself hold a block expression that writes).
            let written = match target {
                Expr::Ident { name, .. } => Some(name),
                Expr::Index { object, index, .. } => {
                    walk_expr_writes(index, ssa_versions, loop_var, shadowed, out);
                    match object.as_ref() {
                        Expr::Ident { name, .. } => Some(name),
                        other => {
                            walk_expr_writes(other, ssa_versions, loop_var, shadowed, out);
                            None
                        }
                    }
                }
                other => {
                    walk_expr_writes(other, ssa_versions, loop_var, shadowed, out);
                    None
                }
            };
            if let Some(name) = written {
                if name != loop_var && ssa_versions.contains_key(name) && !shadowed.contains(name) {
                    out.insert(name.clone());
                }
            }
        }
        Stmt::Expr(e) => walk_expr_writes(e, ssa_versions, loop_var, shadowed, out),
        Stmt::Print { value, .. } => walk_expr_writes(value, ssa_versions, loop_var, shadowed, out),
        Stmt::Return { value: Some(v), .. } => {
            walk_expr_writes(v, ssa_versions, loop_var, shadowed, out)
        }
        Stmt::Export { inner, .. } => {
            walk_stmt_writes(inner, ssa_versions, loop_var, shadowed, added, out)
        }
        // `fn_table` is distinct from value bindings, and `scoped_fn`
        // prevents inlined functions from mutating caller `mut` state.
        Stmt::FnDecl { .. } => {}
        Stmt::PublicDecl { .. }
        | Stmt::WitnessDecl { .. }
        | Stmt::Return { value: None, .. }
        | Stmt::Break { .. }
        | Stmt::Continue { .. }
        | Stmt::Import { .. }
        | Stmt::SelectiveImport { .. }
        | Stmt::ExportList { .. }
        | Stmt::CircuitDecl { .. }
        | Stmt::ImportCircuit { .. }
        | Stmt::Error { .. } => {}
    }
}

fn walk_expr_writes(
    expr: &Expr,
    ssa_versions: &HashMap<String, u32>,
    loop_var: &str,
    shadowed: &mut HashSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::BinOp { lhs, rhs, .. } => {
            walk_expr_writes(lhs, ssa_versions, loop_var, shadowed, out);
            walk_expr_writes(rhs, ssa_versions, loop_var, shadowed, out);
        }
        Expr::UnaryOp { operand, .. } => {
            walk_expr_writes(operand, ssa_versions, loop_var, shadowed, out);
        }
        Expr::Call { callee, args, .. } => {
            walk_expr_writes(callee, ssa_versions, loop_var, shadowed, out);
            for arg in args {
                walk_expr_writes(&arg.value, ssa_versions, loop_var, shadowed, out);
            }
        }
        Expr::Index { object, index, .. } => {
            walk_expr_writes(object, ssa_versions, loop_var, shadowed, out);
            walk_expr_writes(index, ssa_versions, loop_var, shadowed, out);
        }
        Expr::DotAccess { object, .. } => {
            walk_expr_writes(object, ssa_versions, loop_var, shadowed, out);
        }
        Expr::Array { elements, .. } => {
            for elem in elements {
                walk_expr_writes(elem, ssa_versions, loop_var, shadowed, out);
            }
        }
        Expr::Map { pairs, .. } => {
            for (_, val) in pairs {
                walk_expr_writes(val, ssa_versions, loop_var, shadowed, out);
            }
        }
        Expr::If {
            condition,
            then_block,
            else_branch,
            ..
        } => {
            walk_expr_writes(condition, ssa_versions, loop_var, shadowed, out);
            walk_block_writes(then_block, ssa_versions, loop_var, shadowed, out);
            match else_branch {
                Some(ElseBranch::Block(b)) => {
                    walk_block_writes(b, ssa_versions, loop_var, shadowed, out)
                }
                Some(ElseBranch::If(e)) => {
                    walk_expr_writes(e, ssa_versions, loop_var, shadowed, out)
                }
                None => {}
            }
        }
        Expr::For {
            var,
            iterable,
            body,
            ..
        } => {
            match iterable {
                ForIterable::Range { .. } => {}
                ForIterable::ExprRange { end, .. } => {
                    walk_expr_writes(end, ssa_versions, loop_var, shadowed, out);
                }
                ForIterable::Expr(e) => {
                    walk_expr_writes(e, ssa_versions, loop_var, shadowed, out);
                }
            }
            let inserted = shadowed.insert(var.clone());
            walk_block_writes(body, ssa_versions, loop_var, shadowed, out);
            if inserted {
                shadowed.remove(var);
            }
        }
        Expr::While {
            condition, body, ..
        } => {
            walk_expr_writes(condition, ssa_versions, loop_var, shadowed, out);
            walk_block_writes(body, ssa_versions, loop_var, shadowed, out);
        }
        Expr::Forever { body, .. } | Expr::Block { block: body, .. } => {
            walk_block_writes(body, ssa_versions, loop_var, shadowed, out);
        }
        Expr::FnExpr { .. }
        | Expr::Prove { .. }
        | Expr::Number { .. }
        | Expr::FieldLit { .. }
        | Expr::BigIntLit { .. }
        | Expr::Bool { .. }
        | Expr::StringLit { .. }
        | Expr::Nil { .. }
        | Expr::Ident { .. }
        | Expr::StaticAccess { .. }
        | Expr::Error { .. } => {}
    }
}
