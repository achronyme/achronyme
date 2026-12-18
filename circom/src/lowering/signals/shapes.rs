//! Signal shapes: the dimensions of every signal a template declares,
//! evaluated against the compile-time state **at the declaration**.
//!
//! Circom sizes a signal array from whatever its dimension expressions
//! evaluate to when control reaches the `signal` statement:
//!
//! ```circom
//! var m = 2; m = m + 1;
//! signal input in[m];              // 3 elements, not 2
//!
//! var nb = 0; while ((1 << nb) < n) { nb++; }
//! signal output out[nb];           // sized by the loop's exit value
//! ```
//!
//! [`compute_signal_shapes`] reproduces that with one sequential walk
//! of the template body: `var` declarations, assignments, compound
//! assignments, `++` / `--`, `if` / `while` / `do-while` / `for`,
//! blocks and function calls are all executed, in order, up to each
//! `signal` declaration.
//!
//! The result is the **single source of truth** for signal sizes and
//! multi-dimensional strides. Three consumers derive from it and must
//! never recompute a size from anything else:
//!
//! - the top-level template's public interface
//!   (`ProveIR.public_inputs` / `witness_inputs` / outputs),
//! - the *parent's* view of a component's signals
//!   (`register_component_locals`: `c.out[r][i]` linearisation),
//! - the *sub-template body's* own view of the same signals
//!   (`inline_component_body_impl`).
//!
//! Sizing the interface from an earlier or poorer snapshot than the
//! body uses (the initial value of a reassigned `var`, an inner
//! dimension silently treated as 1) detaches public inputs from the
//! constraints or aliases distinct wires.

use std::collections::{HashMap, HashSet};

use ir_forge::types::FieldConst;

use crate::ast::{AssignOp, ElseBranch, Expr, FunctionDef, SignalType, Stmt};
use crate::lowering::utils::{
    eval_expr, fc_map_to_bigval, try_eval_stmt_with_arrays, BigVal, EvalValue,
};

/// One dimension of a declared signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DimShape {
    /// Resolved to a compile-time constant at the declaration.
    Known(u64),
    /// Not resolvable because at least one template parameter has no
    /// value in this lowering (library-mode lowering against symbolic
    /// captures). The size is supplied later, at instantiation.
    Deferred,
    /// Every template parameter is known, yet the expression does not
    /// evaluate to a compile-time `u64` at the declaration. Circom
    /// rejects such a program; so must we — there is no sound size to
    /// fall back to.
    Unresolved,
}

/// The shape of one `signal` declaration.
#[derive(Debug, Clone)]
pub struct SignalShape {
    pub name: String,
    pub signal_type: SignalType,
    /// One entry per declared dimension (empty for a scalar signal).
    pub dims: Vec<DimShape>,
    /// The dimension expressions, as written.
    pub dim_exprs: Vec<Expr>,
    pub span: diagnostics::Span,
}

impl SignalShape {
    pub fn is_array(&self) -> bool {
        !self.dims.is_empty()
    }

    /// All dimensions, when every one is [`DimShape::Known`].
    pub fn known_dims(&self) -> Option<Vec<u64>> {
        self.dims
            .iter()
            .map(|d| match d {
                DimShape::Known(n) => Some(*n),
                _ => None,
            })
            .collect()
    }

    /// `true` if some dimension is [`DimShape::Unresolved`].
    pub fn has_unresolved_dim(&self) -> bool {
        self.dims.contains(&DimShape::Unresolved)
    }

    /// Source location of dimension `pos`: its expression when there
    /// is one, the declaration otherwise. `dims` and `dim_exprs` are
    /// kept the same length, but a diagnostic must never panic (or
    /// vanish) if they are not.
    pub fn dim_span(&self, pos: usize) -> &diagnostics::Span {
        self.dim_exprs.get(pos).map_or(&self.span, |e| e.span())
    }

    /// Flattened element count (`prod(dims)`), when every dimension is
    /// known and the product fits `usize`. `None` for scalars.
    pub fn total(&self) -> Option<usize> {
        if self.dims.is_empty() {
            return None;
        }
        let mut total: usize = 1;
        for dim in self.known_dims()? {
            total = total.checked_mul(usize::try_from(dim).ok()?)?;
        }
        Some(total)
    }

    /// Row-major strides of a 2+-dimensional signal: for dims
    /// `[d0, d1, d2]` the strides are `[d1 * d2, d2]` (the last
    /// dimension has the implicit stride 1).
    ///
    /// `None` when the signal has fewer than two dimensions **or any
    /// dimension is not known** — a missing dimension is never treated
    /// as 1.
    pub fn strides(&self) -> Option<Vec<usize>> {
        if self.dims.len() < 2 {
            return None;
        }
        let dims = self.known_dims()?;
        let mut strides = Vec::with_capacity(dims.len() - 1);
        for i in 0..dims.len() - 1 {
            let mut product: usize = 1;
            for &d in &dims[i + 1..] {
                product = product.checked_mul(usize::try_from(d).ok()?)?;
            }
            strides.push(product);
        }
        Some(strides)
    }
}

/// Shapes of every signal declaration control can reach in a template
/// body, in declaration order.
#[derive(Debug, Clone, Default)]
pub struct SignalShapes {
    decls: Vec<SignalShape>,
    by_name: HashMap<String, usize>,
}

impl SignalShapes {
    /// Reachable declarations, in the order control reaches them.
    pub fn decls(&self) -> &[SignalShape] {
        &self.decls
    }

    pub fn get(&self, name: &str) -> Option<&SignalShape> {
        self.by_name.get(name).map(|&i| &self.decls[i])
    }

    fn record(&mut self, shape: SignalShape) {
        match self.by_name.get(&shape.name) {
            Some(&i) => {
                // The same name reached twice (both branches of an `if`
                // whose condition is not a compile-time constant, a
                // declaration inside a loop). The declarations must
                // agree; where they do not, no single size is right.
                //
                // `dim_exprs` stays aligned with `dims` (one expression
                // per entry): a scalar `signal s;` meeting `signal
                // s[2];` takes the array declaration's expressions and
                // span, so every consumer can report the offending
                // dimension. Consumers still must not rely on it —
                // they index `dim_exprs` with `get` and fall back to
                // `span`.
                let existing = &mut self.decls[i];
                if existing.dims != shape.dims {
                    let n = existing.dims.len().max(shape.dims.len()).max(1);
                    existing.dims = vec![DimShape::Unresolved; n];
                    if shape.dim_exprs.len() > existing.dim_exprs.len() {
                        existing.dim_exprs = shape.dim_exprs;
                        existing.span = shape.span;
                    }
                    debug_assert_eq!(existing.dims.len(), existing.dim_exprs.len());
                }
            }
            None => {
                self.by_name.insert(shape.name.clone(), self.decls.len());
                self.decls.push(shape);
            }
        }
    }
}

/// Total loop iterations one shape walk may execute. A template whose
/// pre-declaration `var` computation exceeds it leaves the affected
/// variables unknown (and any signal sized by them is rejected), like
/// any other value that cannot be established at compile time.
const MAX_WALK_ITERATIONS: usize = 100_000;

/// Evaluate the shape of every signal `stmts` declares.
///
/// `template_params` are the template's parameter names; `params` the
/// values known for them in this lowering (all of them when the
/// template is instantiated with concrete arguments); `array_params`
/// the parameters bound to compile-time arrays.
pub fn compute_signal_shapes(
    stmts: &[Stmt],
    template_params: &[String],
    params: &HashMap<String, FieldConst>,
    array_params: &HashMap<String, EvalValue>,
    functions: &HashMap<&str, &FunctionDef>,
) -> SignalShapes {
    // Nothing after the last signal declaration can influence a shape.
    let Some(last) = stmts.iter().rposition(stmt_declares_signal) else {
        return SignalShapes::default();
    };

    let params_all_known = template_params
        .iter()
        .all(|p| params.contains_key(p) || array_params.contains_key(p));
    let mut walker = Walker {
        vars: fc_map_to_bigval(params),
        arrays: array_params.clone(),
        functions,
        shapes: SignalShapes::default(),
        params_all_known,
        budget: MAX_WALK_ITERATIONS,
    };
    walker.walk_stmts(&stmts[..=last]);
    walker.shapes
}

struct Walker<'f, 'a> {
    /// Compile-time scalars with a known exact value. A name that is
    /// absent is *unknown* — never "still holds its previous value".
    vars: HashMap<String, BigVal>,
    arrays: HashMap<String, EvalValue>,
    functions: &'f HashMap<&'a str, &'a FunctionDef>,
    shapes: SignalShapes,
    params_all_known: bool,
    budget: usize,
}

impl Walker<'_, '_> {
    fn walk_stmts(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            self.walk_stmt(stmt);
        }
    }

    fn walk_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::SignalDecl {
                signal_type,
                declarations,
                span,
                ..
            } => {
                for decl in declarations {
                    let dims = decl
                        .dimensions
                        .iter()
                        .map(|dim| self.eval_dim(dim))
                        .collect();
                    // A signal shadows any compile-time var of its name.
                    self.forget(&decl.name);
                    self.shapes.record(SignalShape {
                        name: decl.name.clone(),
                        signal_type: *signal_type,
                        dims,
                        dim_exprs: decl.dimensions.clone(),
                        span: span.clone(),
                    });
                }
            }
            Stmt::Block(block) => self.walk_stmts(&block.stmts),
            Stmt::IfElse {
                condition,
                then_body,
                else_body,
                ..
            } => match self.eval(condition) {
                Some(cond) if !cond.is_zero() => self.walk_stmts(&then_body.stmts),
                Some(_) => match else_body {
                    Some(ElseBranch::Block(block)) => self.walk_stmts(&block.stmts),
                    Some(ElseBranch::IfElse(nested)) => self.walk_stmt(nested),
                    None => {}
                },
                None => {
                    // Which branch runs is not known at compile time.
                    // Record the declarations of both (each against its
                    // own copy of the state), then drop everything
                    // either branch can write.
                    if stmt_declares_signal(stmt) {
                        self.walk_fork(&then_body.stmts);
                        match else_body {
                            Some(ElseBranch::Block(block)) => self.walk_fork(&block.stmts),
                            Some(ElseBranch::IfElse(nested)) => {
                                self.walk_fork(std::slice::from_ref(nested.as_ref()))
                            }
                            None => {}
                        }
                    }
                    self.forget_writes(stmt);
                }
            },
            Stmt::For {
                init,
                condition,
                step,
                body,
                ..
            } => {
                // `for (var i = …)` declares a loop-scoped iterator:
                // an outer `var i` is shadowed inside the loop only
                // and holds its own value again afterwards, exactly as
                // the body lowering does (`lower_for_loop`). A
                // pre-declared iterator (`for (i = …)`) is an ordinary
                // assignment and keeps its exit value.
                let shadowed: Vec<(String, Option<BigVal>, Option<EvalValue>)> = match init.as_ref()
                {
                    Stmt::VarDecl { names, .. } => names
                        .iter()
                        .map(|name| {
                            (
                                name.clone(),
                                self.vars.get(name).copied(),
                                self.arrays.get(name).cloned(),
                            )
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                self.walk_stmt(init);
                self.walk_loop(stmt, condition, &body.stmts, Some(step), false);
                for (name, var, array) in shadowed {
                    self.forget(&name);
                    if let Some(var) = var {
                        self.vars.insert(name.clone(), var);
                    }
                    if let Some(array) = array {
                        self.arrays.insert(name, array);
                    }
                }
            }
            Stmt::While {
                condition, body, ..
            } => self.walk_loop(stmt, condition, &body.stmts, None, false),
            Stmt::DoWhile {
                condition, body, ..
            } => self.walk_loop(stmt, condition, &body.stmts, None, true),
            // No effect on compile-time vars: signal assignments,
            // constraints, component declarations, asserts, logs.
            Stmt::Substitution { op, .. } if !matches!(op, AssignOp::Assign) => {}
            Stmt::ComponentDecl { .. }
            | Stmt::ConstraintEq { .. }
            | Stmt::Assert { .. }
            | Stmt::Log { .. }
            | Stmt::Return { .. }
            | Stmt::Error { .. } => {}
            // `var` declarations, `=` / compound assignments, `++` / `--`.
            leaf => {
                if try_eval_stmt_with_arrays(leaf, &mut self.vars, &mut self.arrays, self.functions)
                    .is_none()
                {
                    self.forget_writes(leaf);
                }
            }
        }
    }

    /// Run a loop, tolerating body statements that are not compile-time
    /// (their writes become unknown; everything else keeps its exact
    /// value). `stmt` is the whole loop statement, used to drop its
    /// writes when the loop itself cannot be followed.
    fn walk_loop(
        &mut self,
        stmt: &Stmt,
        condition: &Expr,
        body: &[Stmt],
        step: Option<&Stmt>,
        body_first: bool,
    ) {
        let mut check_condition = !body_first;
        loop {
            if check_condition {
                match self.eval(condition) {
                    Some(cond) if cond.is_zero() => return,
                    Some(_) => {}
                    None => break,
                }
            }
            check_condition = true;
            if self.budget == 0 {
                break;
            }
            self.budget -= 1;
            self.walk_stmts(body);
            if let Some(step) = step {
                self.walk_stmt(step);
            }
        }
        // The trip count is not a compile-time constant (or is beyond
        // the evaluation budget): nothing the loop writes is known
        // afterwards. Declarations inside the body are still recorded,
        // against that degraded state.
        self.forget_writes(stmt);
        if body.iter().any(stmt_declares_signal) {
            self.walk_fork(body);
            self.forget_writes(stmt);
        }
    }

    /// Walk `stmts` against a copy of the current state, keeping only
    /// the signal declarations it reaches.
    fn walk_fork(&mut self, stmts: &[Stmt]) {
        let saved_vars = self.vars.clone();
        let saved_arrays = self.arrays.clone();
        self.walk_stmts(stmts);
        self.vars = saved_vars;
        self.arrays = saved_arrays;
    }

    fn eval(&self, expr: &Expr) -> Option<BigVal> {
        eval_expr(expr, &self.vars, &self.arrays, self.functions, 0)
    }

    fn eval_dim(&self, dim: &Expr) -> DimShape {
        match self.eval(dim).and_then(|v| v.to_u64()) {
            Some(n) => DimShape::Known(n),
            None if self.params_all_known => DimShape::Unresolved,
            None => DimShape::Deferred,
        }
    }

    fn forget(&mut self, name: &str) {
        self.vars.remove(name);
        self.arrays.remove(name);
    }

    /// Drop every variable `stmt` can write or declare, at any depth.
    fn forget_writes(&mut self, stmt: &Stmt) {
        let one = std::slice::from_ref(stmt);
        let mut names: HashSet<String> = crate::lowering::statements::body_written_var_names(one);
        names.extend(crate::lowering::statements::body_declared_var_names(one));
        for name in names {
            self.forget(&name);
        }
    }
}

/// `true` if `stmt` is, or contains at any depth, a `signal` declaration.
pub(super) fn stmt_declares_signal(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::SignalDecl { .. } => true,
        Stmt::IfElse {
            then_body,
            else_body,
            ..
        } => {
            then_body.stmts.iter().any(stmt_declares_signal)
                || match else_body {
                    Some(ElseBranch::Block(block)) => block.stmts.iter().any(stmt_declares_signal),
                    Some(ElseBranch::IfElse(nested)) => stmt_declares_signal(nested),
                    None => false,
                }
        }
        Stmt::For { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
            body.stmts.iter().any(stmt_declares_signal)
        }
        Stmt::Block(block) => block.stmts.iter().any(stmt_declares_signal),
        _ => false,
    }
}
