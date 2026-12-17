use std::collections::HashSet;

use crate::ast::{AssignOp, ElseBranch, Expr, Stmt};

use super::super::utils::{extract_ident_name, for_each_write_target};

/// Find variables that are reassigned after their initial declaration.
///
/// Scans statements recursively for every form that rebinds a scalar
/// `var` after its declaration:
///
/// - `x = expr` (`Substitution` with `AssignOp::Assign`),
/// - `x += expr` and every other `CompoundAssign`,
/// - `x++`, `x--`, `++x`, `--x` (bare `Stmt::Expr`),
/// - any of the above through tuple destructuring
///   (`(x, y) = (e1, e2)`), which lowers to one rebinding per element.
///
/// Returns the set of var names that are targets of such
/// reassignment. These vars must NOT be injected into
/// `known_constants` because their value changes during lowering.
pub(in crate::lowering) fn find_reassigned_vars(stmts: &[Stmt]) -> HashSet<String> {
    let mut reassigned = HashSet::new();
    let mut declared = HashSet::new();
    // Vars declared via `var X;` (no initializer) are treated as a
    // deferred init — the first top-level `X = expr;` is the logical
    // initializer, not a reassignment. This matches circomlib's SHA256
    // idiom (`var nBlocks; ...; nBlocks = (nBits+64)\512 + 1;`) and
    // lines up with `precompute_all`, which captures exactly that
    // first assignment as the var's compile-time value.
    let mut uninitialized = HashSet::new();
    scan_reassignments(stmts, &mut declared, &mut uninitialized, &mut reassigned);
    reassigned
}

fn scan_reassignments(
    stmts: &[Stmt],
    declared: &mut HashSet<String>,
    uninitialized: &mut HashSet<String>,
    reassigned: &mut HashSet<String>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::VarDecl { names, init, .. } => {
                for name in names {
                    declared.insert(name.clone());
                    if init.is_none() {
                        uninitialized.insert(name.clone());
                    }
                }
            }
            Stmt::Substitution {
                target,
                op: AssignOp::Assign,
                ..
            } => {
                for_each_write_target(target, &mut |leaf| {
                    if let Some(name) = extract_ident_name(leaf) {
                        if uninitialized.remove(&name) {
                            // First assignment to a `var X;` — treat as init.
                            return;
                        }
                        if declared.contains(&name) {
                            reassigned.insert(name);
                        }
                    }
                });
            }
            Stmt::CompoundAssign { target, .. } => {
                for_each_write_target(target, &mut |leaf| {
                    if let Some(name) = extract_ident_name(leaf) {
                        reassigned.insert(name);
                    }
                });
            }
            // `x++` / `--x` rebind `x` exactly like `x += 1`.
            Stmt::Expr {
                expr: Expr::PostfixOp { operand, .. } | Expr::PrefixOp { operand, .. },
                ..
            } => {
                if let Some(name) = extract_ident_name(operand) {
                    reassigned.insert(name);
                }
            }
            Stmt::For {
                init, body, step, ..
            } => {
                scan_reassignments(
                    std::slice::from_ref(init.as_ref()),
                    declared,
                    uninitialized,
                    reassigned,
                );
                scan_reassignments(&body.stmts, declared, uninitialized, reassigned);
                scan_reassignments(
                    std::slice::from_ref(step.as_ref()),
                    declared,
                    uninitialized,
                    reassigned,
                );
            }
            Stmt::IfElse {
                then_body,
                else_body,
                ..
            } => {
                scan_reassignments(&then_body.stmts, declared, uninitialized, reassigned);
                if let Some(ElseBranch::Block(block)) = else_body {
                    scan_reassignments(&block.stmts, declared, uninitialized, reassigned);
                } else if let Some(ElseBranch::IfElse(inner)) = else_body {
                    scan_reassignments(
                        std::slice::from_ref(inner.as_ref()),
                        declared,
                        uninitialized,
                        reassigned,
                    );
                }
            }
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
                scan_reassignments(&body.stmts, declared, uninitialized, reassigned);
            }
            Stmt::Block(block) => {
                scan_reassignments(&block.stmts, declared, uninitialized, reassigned);
            }
            _ => {}
        }
    }
}
