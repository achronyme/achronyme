use std::collections::HashSet;

use crate::ast::{AssignOp, ElseBranch, Expr, Stmt};

use super::super::utils::{extract_ident_name, for_each_write_target, write_target_base};

/// Both pre-lowering write scans of a template body, in one walk:
/// `(reassigned, written_nested_literals)`.
///
/// **`reassigned`** — variables that are reassigned after their
/// initial declaration. Every form that rebinds a scalar `var` counts:
///
/// - `x = expr` (`Substitution` with `AssignOp::Assign`),
/// - `x += expr` and every other `CompoundAssign`,
/// - `x++`, `x--`, `++x`, `--x` (bare `Stmt::Expr`),
/// - any of the above through tuple destructuring
///   (`(x, y) = (e1, e2)`), which lowers to one rebinding per element.
///
/// These vars must NOT be injected into `known_constants` because
/// their value changes during lowering.
///
/// **`written_nested_literals`** — see
/// [`find_written_nested_literal_vars`], whose result this matches
/// exactly. Nearly every template declares no nested array literal,
/// so nothing is recorded (or allocated) for it until one is seen.
pub(in crate::lowering) fn scan_template_var_writes(
    stmts: &[Stmt],
) -> (HashSet<String>, HashSet<String>) {
    let mut scan = WriteScan::default();
    scan.walk(stmts);
    let WriteScan {
        reassigned,
        nested,
        mut indexed_written,
        indexed_write_before_nested,
        ..
    } = scan;
    let written_nested = if nested.is_empty() {
        HashSet::new()
    } else if indexed_write_before_nested {
        // An element write preceded the first nested literal (a
        // forward reference, or a write to some unrelated array) and
        // was not recorded: redo this half with the dedicated scan.
        find_written_nested_literal_vars(stmts)
    } else {
        indexed_written.retain(|name| nested.contains(name));
        indexed_written
    };
    (reassigned, written_nested)
}

#[derive(Default)]
struct WriteScan {
    reassigned: HashSet<String>,
    declared: HashSet<String>,
    // Vars declared via `var X;` (no initializer) are treated as a
    // deferred init — the first top-level `X = expr;` is the logical
    // initializer, not a reassignment. This matches circomlib's SHA256
    // idiom (`var nBlocks; ...; nBlocks = (nBits+64)\512 + 1;`) and
    // lines up with `precompute_all`, which captures exactly that
    // first assignment as the var's compile-time value.
    uninitialized: HashSet<String>,
    /// Vars declared with a nested (2D+) array literal.
    nested: HashSet<String>,
    /// Bases of element writes seen once `nested` is non-empty.
    indexed_written: HashSet<String>,
    /// An element write was seen while `nested` was still empty.
    indexed_write_before_nested: bool,
}

impl WriteScan {
    /// Record an element write (`a[i]… = …`) for the nested-literal
    /// half of the scan.
    fn note_indexed(&mut self, leaf: &Expr) {
        if !matches!(leaf, Expr::Index { .. }) {
            return;
        }
        if self.nested.is_empty() {
            self.indexed_write_before_nested = true;
        } else if let Some(base) = write_target_base(leaf) {
            if !self.indexed_written.contains(base) {
                self.indexed_written.insert(base.to_string());
            }
        }
    }

    fn walk(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            match stmt {
                Stmt::VarDecl { names, init, .. } => {
                    for name in names {
                        self.declared.insert(name.clone());
                        if init.is_none() {
                            self.uninitialized.insert(name.clone());
                        }
                    }
                    if let Some(Expr::ArrayLit { elements, .. }) = init {
                        if names.len() == 1
                            && elements.iter().any(|e| matches!(e, Expr::ArrayLit { .. }))
                        {
                            self.nested.insert(names[0].clone());
                        }
                    }
                }
                Stmt::Substitution {
                    target,
                    op: AssignOp::Assign,
                    ..
                } => {
                    for_each_write_target(target, &mut |leaf| {
                        self.note_indexed(leaf);
                        if let Some(name) = extract_ident_name(leaf) {
                            if self.uninitialized.remove(&name) {
                                // First assignment to a `var X;` — treat as init.
                                return;
                            }
                            if self.declared.contains(&name) {
                                self.reassigned.insert(name);
                            }
                        }
                    });
                }
                Stmt::CompoundAssign { target, .. } => {
                    for_each_write_target(target, &mut |leaf| {
                        self.note_indexed(leaf);
                        if let Some(name) = extract_ident_name(leaf) {
                            self.reassigned.insert(name);
                        }
                    });
                }
                // `x++` / `--x` rebind `x` exactly like `x += 1`.
                Stmt::Expr {
                    expr: Expr::PostfixOp { operand, .. } | Expr::PrefixOp { operand, .. },
                    ..
                } => {
                    for_each_write_target(operand, &mut |leaf| self.note_indexed(leaf));
                    if let Some(name) = extract_ident_name(operand) {
                        self.reassigned.insert(name);
                    }
                }
                Stmt::For {
                    init, body, step, ..
                } => {
                    self.walk(std::slice::from_ref(init.as_ref()));
                    self.walk(&body.stmts);
                    self.walk(std::slice::from_ref(step.as_ref()));
                }
                Stmt::IfElse {
                    then_body,
                    else_body,
                    ..
                } => {
                    self.walk(&then_body.stmts);
                    match else_body {
                        Some(ElseBranch::Block(block)) => self.walk(&block.stmts),
                        Some(ElseBranch::IfElse(inner)) => {
                            self.walk(std::slice::from_ref(inner.as_ref()));
                        }
                        None => {}
                    }
                }
                Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => self.walk(&body.stmts),
                Stmt::Block(block) => self.walk(&block.stmts),
                _ => {}
            }
        }
    }
}

/// Names of `var`s declared with a nested (2D+) array literal that
/// the body also writes element-wise (`a[0][1] = 9`, `a[i][j] += 1`,
/// a tuple target, `a[0][1]++`).
///
/// A read-only nested literal is never materialised — its reads fold
/// through `env.known_array_values` — so only the written ones need
/// per-element SSA slots for the writes to land in. The result seeds
/// [`LoweringEnv::written_nested_literals`](crate::lowering::env::LoweringEnv).
///
/// Order-independent reference scan. Lowering goes through
/// [`scan_template_var_writes`], which only falls back to this when an
/// element write precedes the first nested literal.
fn find_written_nested_literal_vars(stmts: &[Stmt]) -> HashSet<String> {
    let mut nested = HashSet::new();
    let mut written = HashSet::new();
    scan_nested_literal_writes(stmts, &mut nested, &mut written);
    written.retain(|name| nested.contains(name));
    written
}

fn scan_nested_literal_writes(
    stmts: &[Stmt],
    nested: &mut HashSet<String>,
    written: &mut HashSet<String>,
) {
    let note_target = |target: &Expr, written: &mut HashSet<String>| {
        for_each_write_target(target, &mut |leaf| {
            if matches!(leaf, Expr::Index { .. }) {
                if let Some(base) = write_target_base(leaf) {
                    written.insert(base.to_string());
                }
            }
        });
    };
    for stmt in stmts {
        match stmt {
            Stmt::VarDecl {
                names,
                init: Some(Expr::ArrayLit { elements, .. }),
                ..
            } if names.len() == 1
                && elements.iter().any(|e| matches!(e, Expr::ArrayLit { .. })) =>
            {
                nested.insert(names[0].clone());
            }
            Stmt::Substitution {
                target,
                op: AssignOp::Assign,
                ..
            }
            | Stmt::CompoundAssign { target, .. } => note_target(target, written),
            Stmt::Expr {
                expr: Expr::PostfixOp { operand, .. } | Expr::PrefixOp { operand, .. },
                ..
            } => note_target(operand, written),
            Stmt::For {
                init, body, step, ..
            } => {
                scan_nested_literal_writes(std::slice::from_ref(init.as_ref()), nested, written);
                scan_nested_literal_writes(&body.stmts, nested, written);
                scan_nested_literal_writes(std::slice::from_ref(step.as_ref()), nested, written);
            }
            Stmt::IfElse {
                then_body,
                else_body,
                ..
            } => {
                scan_nested_literal_writes(&then_body.stmts, nested, written);
                match else_body {
                    Some(ElseBranch::Block(block)) => {
                        scan_nested_literal_writes(&block.stmts, nested, written);
                    }
                    Some(ElseBranch::IfElse(inner)) => scan_nested_literal_writes(
                        std::slice::from_ref(inner.as_ref()),
                        nested,
                        written,
                    ),
                    None => {}
                }
            }
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
                scan_nested_literal_writes(&body.stmts, nested, written);
            }
            Stmt::Block(block) => scan_nested_literal_writes(&block.stmts, nested, written),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_circom;

    fn scan(body: &str) -> (Vec<String>, Vec<String>) {
        let src = format!("template T() {{ {body} }}\n");
        let (prog, errors) = parse_circom(&src).expect("parse failed");
        assert!(errors.is_empty(), "parse errors: {errors:?}");
        let crate::ast::Definition::Template(t) = &prog.definitions[0] else {
            panic!("expected template");
        };
        let (reassigned, written) = scan_template_var_writes(&t.body.stmts);
        // The merged walk must match the dedicated, order-independent
        // nested-literal scan on every body.
        assert_eq!(
            written,
            find_written_nested_literal_vars(&t.body.stmts),
            "{body}"
        );
        let sorted = |set: HashSet<String>| {
            let mut v: Vec<String> = set.into_iter().collect();
            v.sort();
            v
        };
        (sorted(reassigned), sorted(written))
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn reassigned_vars_cover_every_rebinding_form() {
        let (reassigned, written) = scan(
            "var a = 1; var b; var c = 0; var d = 0; var e = 0; var f = 0; var g = 0; var h = 1; \
             b = 2; a = 3; c += 1; d++; --e; (f, g) = (1, 2); \
             for (var i = 0; i < 2; i++) { if (i == 0) { h = h + 1; } else { h = 2; } }",
        );
        assert_eq!(reassigned, names(&["a", "c", "d", "e", "f", "g", "h", "i"]));
        assert!(written.is_empty());
    }

    #[test]
    fn deferred_init_is_not_a_reassignment_but_a_second_write_is() {
        let (reassigned, _) = scan("var n; var m; n = 4; m = 1; m = 2;");
        assert_eq!(reassigned, names(&["m"]));
    }

    #[test]
    fn written_nested_literals_only_lists_written_nested_ones() {
        let (reassigned, written) = scan(
            "var a = [[1, 2], [3, 4]]; var ro = [[1], [2]]; var flat = [1, 2]; var x = 0; \
             a[0][1] = 9; flat[0] = 3; x = ro[0][0];",
        );
        assert_eq!(written, names(&["a"]));
        assert_eq!(reassigned, names(&["x"]));
    }

    #[test]
    fn nested_literal_written_through_every_target_form() {
        for write in [
            "a[0][1] = 9;",
            "a[0][1] += 1;",
            "a[0][1]++;",
            "--a[0][1];",
            "var z = 0; (a[0][1], z) = (9, 1);",
            "for (var i = 0; i < 2; i++) { if (i == 0) { a[i][0] = 1; } else { a[i][1] = 2; } }",
            "var i = 0; while (i < 1) { a[0][i] = 5; i++; }",
        ] {
            let (_, written) = scan(&format!("var a = [[1, 2], [3, 4]]; {write}"));
            assert_eq!(written, names(&["a"]), "{write}");
        }
    }

    /// An element write seen before the first nested literal is not
    /// recorded by the merged walk; the fallback keeps the result
    /// identical to the order-independent scan.
    #[test]
    fn element_write_before_the_nested_literal_declaration() {
        // Unrelated flat array written first.
        let (_, written) = scan("var f[2]; f[0] = 1; var a = [[1, 2], [3, 4]]; a[1][0] = 7;");
        assert_eq!(written, names(&["a"]));
        // Unrelated write first, nested literal never written.
        let (_, written) = scan("var f[2]; f[0] = 1; var a = [[1, 2], [3, 4]];");
        assert!(written.is_empty());
        // The nested literal declared in a later scope than its write.
        let (_, written) = scan(
            "for (var i = 0; i < 2; i++) { if (i == 1) { a[0][0] = 1; } \
             if (i == 0) { var a = [[1, 2], [3, 4]]; } }",
        );
        assert_eq!(written, names(&["a"]));
    }
}
