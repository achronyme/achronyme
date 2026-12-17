//! Control-flow expression compilation.
//!
//! Three methods that lower branching, indexing, and block expressions:
//!
//! - `compile_if_expr` — emits a `CircuitNode::If` for branch bodies,
//!   a `Mux`-merged rebinding for every outer `mut` scalar or array the
//!   branches assign, and a `CircuitExpr::Mux` for the result value.
//! - `compile_index` — array element access; folds constant indices,
//!   defers dynamic ones to `CircuitExpr::ArrayIndex`.
//! - `compile_block_as_expr` — runs statement-level compilation over a
//!   block and returns its trailing expression as the result.

use achronyme_parser::ast::*;
use diagnostics::SpanRange;
use memory::FieldBackend;

use super::super::helpers::to_span;
use super::super::{CompEnvValue, ProveIrCompiler};
use super::for_loop::carry::{block_writes_to_outer_mut_var, expr_writes_to_outer_mut_var};
use crate::error::ProveIrError;
use crate::types::*;
use ir_core::IrType;

use super::super::typing::{unify_types, TypedExpr};

/// An outer `mut` array that a branch of the `if` under compilation
/// writes by element.
struct BranchArray {
    name: String,
    /// Element names the array is bound to just before the `if`.
    pre: Vec<String>,
    written_in_then: bool,
    written_in_else: bool,
}

/// Outer `mut` bindings as they stand just before an `if`.
struct PreIfBindings {
    /// `(source name, SSA name)` of every outer `mut` scalar, sorted.
    scalars: Vec<(String, String)>,
    /// The outer `mut` arrays a branch writes, sorted by name.
    arrays: Vec<BranchArray>,
}

/// Both branches of an `if`, compiled in isolation from each other.
struct IfBranches {
    then_result: CircuitExpr,
    then_ty: Option<IrType>,
    then_nodes: Vec<CircuitNode>,
    /// SSA name each outer `mut` scalar is bound to at the end of `then`.
    then_ssa: Vec<String>,
    /// Element names each written array is bound to at the end of `then`.
    then_arrays: Vec<Vec<String>>,
    else_result: CircuitExpr,
    else_ty: Option<IrType>,
    else_nodes: Vec<CircuitNode>,
    /// Same, at the end of `else` (the pre-`if` names without an `else`).
    else_ssa: Vec<String>,
    else_arrays: Vec<Vec<String>>,
}

impl<F: FieldBackend> ProveIrCompiler<F> {
    pub(super) fn compile_if_expr(
        &mut self,
        condition: &Expr,
        then_block: &Block,
        else_branch: Option<&ElseBranch>,
        span: &Span,
    ) -> Result<TypedExpr, ProveIrError> {
        let cond = self.compile_expr(condition)?;
        // Bind the condition to a temp so it is evaluated once and can be
        // referenced by both the If node and the result Mux without
        // duplicating instructions during instantiation.
        let cond_var = self.fresh_ssa_name("$cond", 0);
        self.body.push(CircuitNode::Let {
            name: cond_var.clone(),
            value: cond,
            span: Some(SpanRange::from(span)),
        });
        let cond_ref = CircuitExpr::Var(cond_var);

        // Outer `mut` state a branch may write. The instantiator emits
        // both branches of a runtime condition one after the other, so
        // neither may observe the other's writes: each branch starts from
        // the pre-`if` bindings and the two outcomes are merged with a
        // `Mux` afterwards. Scalars are rebound on assignment, so
        // snapshotting their names is enough; arrays are written in
        // place, so a branch that writes one gets a private copy first.
        let pre = self.snapshot_pre_if_bindings(then_block, else_branch);

        // Compile both branches into separate buffers. `ssa_versions` is
        // deliberately not rolled back in between: the branches must not
        // reuse version numbers.
        let saved_body = std::mem::take(&mut self.body);
        let branches = self.compile_if_branches(then_block, else_branch, &pre, span);
        let unmerged_body = std::mem::replace(&mut self.body, saved_body);
        let branches = match branches {
            Ok(b) => b,
            Err(e) => {
                // Leave the pre-`if` bindings behind, not one branch's view.
                self.rebind_pre_if(&pre);
                return Err(e);
            }
        };
        debug_assert!(unmerged_body.is_empty());
        let IfBranches {
            then_result,
            then_ty,
            then_nodes,
            then_ssa,
            then_arrays,
            else_result,
            else_ty,
            else_nodes,
            else_ssa,
            else_arrays,
        } = branches;

        // Branch side-effect nodes (Let, Assert, etc.) go into a
        // CircuitNode::If; the instantiator emits both bodies for a
        // runtime condition and only the taken one for a constant.
        if !then_nodes.is_empty() || !else_nodes.is_empty() {
            self.body.push(CircuitNode::If {
                cond: cond_ref.clone(),
                then_body: then_nodes,
                else_body: else_nodes,
                span: Some(SpanRange::from(span)),
            });
        }

        // Phi: every outer `mut` scalar the branches left bound to
        // different SSA values becomes `Mux(cond, then, else)`. Variables
        // untouched by both branches cost nothing.
        for (((name, _), then_ssa), else_ssa) in pre.scalars.iter().zip(then_ssa).zip(else_ssa) {
            if then_ssa == else_ssa {
                continue;
            }
            let new_version = self.next_ssa_version(name, span)?;
            let merged_ty = unify_types(
                self.var_types.get(&then_ssa).copied(),
                self.var_types.get(&else_ssa).copied(),
            );
            let merged_ssa = self.fresh_ssa_name(&format!("{name}$v{new_version}"), 0);
            self.body.push(CircuitNode::Let {
                name: merged_ssa.clone(),
                value: CircuitExpr::Mux {
                    cond: Box::new(cond_ref.clone()),
                    if_true: Box::new(CircuitExpr::Var(then_ssa)),
                    if_false: Box::new(CircuitExpr::Var(else_ssa)),
                },
                span: Some(SpanRange::from(span)),
            });
            self.set_var_type(&merged_ssa, merged_ty);
            self.rebind(name, CompEnvValue::Scalar(merged_ssa));
        }

        // Same for arrays, element by element: the merged array selects
        // each branch's final contents. An element neither branch wrote
        // muxes one value with itself.
        for ((array, then_elems), else_elems) in pre.arrays.iter().zip(then_arrays).zip(else_arrays)
        {
            if then_elems == else_elems {
                continue;
            }
            let elements = then_elems
                .iter()
                .zip(&else_elems)
                .map(|(t, e)| CircuitExpr::Mux {
                    cond: Box::new(cond_ref.clone()),
                    if_true: Box::new(CircuitExpr::Var(t.clone())),
                    if_false: Box::new(CircuitExpr::Var(e.clone())),
                })
                .collect();
            self.rebind_array_to_fresh_copy(&array.name, elements, span)?;
        }

        // The expression result is a Mux over the two branch results;
        // it is typed only when both branches agree.
        Ok((
            CircuitExpr::Mux {
                cond: Box::new(cond_ref),
                if_true: Box::new(then_result),
                if_false: Box::new(else_result),
            },
            unify_types(then_ty, else_ty),
        ))
    }

    /// Record the pre-`if` binding of every outer `mut` scalar, and of
    /// every outer `mut` array one of the branches writes by element.
    /// Both lists are sorted so the merge emits deterministically.
    fn snapshot_pre_if_bindings(
        &self,
        then_block: &Block,
        else_branch: Option<&ElseBranch>,
    ) -> PreIfBindings {
        let mut scalars: Vec<(String, String)> = self
            .ssa_versions
            .keys()
            .filter_map(|name| match self.env.get(name) {
                Some(CompEnvValue::Scalar(ssa)) => Some((name.clone(), ssa.clone())),
                _ => None,
            })
            .collect();
        scalars.sort();

        // The walk is shadowing-aware: an array redeclared inside a
        // branch before it is written is not an outer write.
        let then_writes = block_writes_to_outer_mut_var(then_block, &self.ssa_versions);
        let else_writes = match else_branch {
            Some(ElseBranch::Block(block)) => {
                block_writes_to_outer_mut_var(block, &self.ssa_versions)
            }
            Some(ElseBranch::If(if_expr)) => {
                expr_writes_to_outer_mut_var(if_expr, &self.ssa_versions)
            }
            None => Default::default(),
        };
        let arrays = then_writes
            .union(&else_writes)
            .filter_map(|name| match self.env.get(name) {
                // An empty array has no element to write.
                Some(CompEnvValue::Array(pre)) if !pre.is_empty() => Some(BranchArray {
                    name: name.clone(),
                    pre: pre.clone(),
                    written_in_then: then_writes.contains(name),
                    written_in_else: else_writes.contains(name),
                }),
                _ => None,
            })
            .collect();

        PreIfBindings { scalars, arrays }
    }

    /// Compile the two branches of an `if` in isolation: each starts from
    /// the pre-`if` binding of every outer `mut` variable in `pre` — a
    /// private copy of it for an array the branch writes — and records
    /// what it leaves that variable bound to. On success the bindings
    /// are back at their pre-`if` values.
    fn compile_if_branches(
        &mut self,
        then_block: &Block,
        else_branch: Option<&ElseBranch>,
        pre: &PreIfBindings,
        span: &Span,
    ) -> Result<IfBranches, ProveIrError> {
        // Then branch
        self.body = Vec::new();
        for array in pre.arrays.iter().filter(|a| a.written_in_then) {
            self.isolate_array(array, span)?;
        }
        let (then_result, then_ty) = self.compile_block_as_expr(then_block)?;
        let then_nodes = std::mem::take(&mut self.body);
        let then_ssa = self.current_scalars(&pre.scalars);
        let then_arrays = self.current_arrays(&pre.arrays);
        self.rebind_pre_if(pre);

        // Else branch
        for array in pre.arrays.iter().filter(|a| a.written_in_else) {
            self.isolate_array(array, span)?;
        }
        let (else_result, else_ty) = match else_branch {
            Some(ElseBranch::Block(block)) => self.compile_block_as_expr(block)?,
            Some(ElseBranch::If(if_expr)) => self.compile_expr_typed(if_expr)?,
            None => (CircuitExpr::Const(FieldConst::zero()), None),
        };
        let else_nodes = std::mem::take(&mut self.body);
        let else_ssa = self.current_scalars(&pre.scalars);
        let else_arrays = self.current_arrays(&pre.arrays);
        self.rebind_pre_if(pre);

        Ok(IfBranches {
            then_result,
            then_ty,
            then_nodes,
            then_ssa,
            then_arrays,
            else_result,
            else_ty,
            else_nodes,
            else_ssa,
            else_arrays,
        })
    }

    /// Give the branch being compiled its own copy of `array`, so its
    /// in-place element writes do not reach the pre-`if` array.
    fn isolate_array(&mut self, array: &BranchArray, span: &Span) -> Result<(), ProveIrError> {
        let elements = array
            .pre
            .iter()
            .map(|e| self.resolve_array_element(e))
            .collect();
        self.rebind_array_to_fresh_copy(&array.name, elements, span)
    }

    /// Emit `elements` as a new version of the `mut` array `name` and
    /// bind `name` to it. A declared `Bool[N]` keeps its element type:
    /// every write to such an array is forced to a boolean.
    fn rebind_array_to_fresh_copy(
        &mut self,
        name: &str,
        elements: Vec<CircuitExpr>,
        span: &Span,
    ) -> Result<(), ProveIrError> {
        let len = elements.len();
        let version = self.next_ssa_version(name, span)?;
        let ssa_name = self.fresh_ssa_name(&format!("{name}$v{version}"), len);
        self.body.push(CircuitNode::LetArray {
            name: ssa_name.clone(),
            elements,
            span: Some(SpanRange::from(span)),
        });
        let elem_names: Vec<String> = (0..len).map(|i| format!("{ssa_name}_{i}")).collect();
        if self.mut_declared_types.get(name) == Some(&IrType::Bool) {
            for elem in &elem_names {
                self.set_var_type(elem, Some(IrType::Bool));
            }
        }
        // A rebinding, not a declaration: it outlives the branch scope.
        self.rebind(name, CompEnvValue::Array(elem_names));
        Ok(())
    }

    /// Advance and return the SSA version of the `mut` variable `name`.
    fn next_ssa_version(&mut self, name: &str, span: &Span) -> Result<u32, ProveIrError> {
        let version = self.ssa_versions.get(name).copied().unwrap_or(0);
        let new_version =
            version
                .checked_add(1)
                .ok_or_else(|| ProveIrError::UnsupportedOperation {
                    description: format!(
                        "SSA version overflow for `{name}` — too many reassignments"
                    ),
                    span: to_span(span),
                })?;
        self.ssa_versions.insert(name.to_string(), new_version);
        Ok(new_version)
    }

    /// The SSA name each `(source name, _)` scalar is currently bound to.
    fn current_scalars(&self, vars: &[(String, String)]) -> Vec<String> {
        vars.iter()
            .map(|(name, ssa)| match self.env.get(name) {
                Some(CompEnvValue::Scalar(current)) => current.clone(),
                _ => ssa.clone(),
            })
            .collect()
    }

    /// The element names each array is currently bound to.
    fn current_arrays(&self, arrays: &[BranchArray]) -> Vec<Vec<String>> {
        arrays
            .iter()
            .map(|array| match self.env.get(&array.name) {
                Some(CompEnvValue::Array(current)) => current.clone(),
                _ => array.pre.clone(),
            })
            .collect()
    }

    /// Bind every outer `mut` variable in `pre` back to its pre-`if` value.
    fn rebind_pre_if(&mut self, pre: &PreIfBindings) {
        for (name, ssa) in &pre.scalars {
            self.rebind(name, CompEnvValue::Scalar(ssa.clone()));
        }
        for array in &pre.arrays {
            self.rebind(&array.name, CompEnvValue::Array(array.pre.clone()));
        }
    }

    pub(super) fn compile_index(
        &mut self,
        object: &Expr,
        index: &Expr,
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        let name = match object {
            Expr::Ident { name, .. } => name.clone(),
            _ => {
                return Err(ProveIrError::UnsupportedOperation {
                    description: "indexing is only supported on array identifiers in circuits"
                        .into(),
                    span: to_span(span),
                });
            }
        };

        // Check the array exists
        if !matches!(
            self.env.get(name.as_str()),
            Some(CompEnvValue::Array(_)) | Some(CompEnvValue::Capture(_))
        ) {
            return Err(ProveIrError::TypeMismatch {
                expected: "array".into(),
                got: "scalar".into(),
                span: to_span(span),
            });
        }

        // Try to resolve as a constant index → direct element access
        if let Expr::Number { value, .. } = index {
            if let Ok(idx) = value.parse::<usize>() {
                if let Some(CompEnvValue::Array(elems)) = self.env.get(name.as_str()) {
                    if idx >= elems.len() {
                        return Err(ProveIrError::IndexOutOfBounds {
                            name: name.clone(),
                            index: idx,
                            length: elems.len(),
                            span: to_span(span),
                        });
                    }
                    let elem = elems[idx].clone();
                    return Ok(self.resolve_array_element(&elem));
                }
            }
        }

        // Dynamic or capture-based index → ArrayIndex node, addressed by
        // the array's emitted name (which differs from the source name
        // for shadowing arrays and array parameters).
        let idx_expr = self.compile_expr(index)?;
        self.mark_array_elements_captured(&name);
        Ok(CircuitExpr::ArrayIndex {
            array: self.array_ssa_name(&name),
            index: Box::new(idx_expr),
        })
    }

    /// Compile a block of statements in its own lexical scope and return
    /// the result of the last expression together with its type.
    /// Intermediate statements (Let, AssertEq, etc.) are appended to self.body.
    /// The last expression statement becomes the block's value.
    /// If the block has no expression result, returns an untyped Const(ZERO).
    ///
    /// A `return` anywhere in the block is rejected: this is the entry
    /// for `if` / `else` branches and `{ ... }` expressions, where a
    /// `return` would have to leave the *enclosing function*, which the
    /// inliner cannot express. Function bodies go through
    /// [`Self::compile_fn_body_as_expr`].
    ///
    /// Bindings declared inside the block are dropped on exit (also on
    /// error); reassignments of outer `mut` variables survive.
    pub(in crate::ast_lower) fn compile_block_as_expr(
        &mut self,
        block: &Block,
    ) -> Result<TypedExpr, ProveIrError> {
        self.scoped(|this| this.compile_block_body(block, false))
    }

    /// [`Self::compile_block_as_expr`] for the body of an inlined
    /// function: a `return` that is a direct statement of the body ends
    /// it and supplies the function's value (later statements are dead
    /// code and are not compiled). A `return` nested in an `if`, a
    /// block or a `for` inside the body is still rejected.
    pub(in crate::ast_lower) fn compile_fn_body_as_expr(
        &mut self,
        block: &Block,
    ) -> Result<TypedExpr, ProveIrError> {
        self.scoped(|this| this.compile_block_body(block, true))
    }

    fn compile_block_body(
        &mut self,
        block: &Block,
        allow_return: bool,
    ) -> Result<TypedExpr, ProveIrError> {
        let unit = || (CircuitExpr::Const(FieldConst::zero()), None);
        let Some((last, init)) = block.stmts.split_last() else {
            return Ok(unit());
        };

        // Compile all but the last statement normally
        for stmt in init {
            // A direct `return` of a function body ends the body here.
            // Anywhere else it falls through to `compile_stmt`, which
            // rejects it.
            if let (true, Stmt::Return { value, .. }) = (allow_return, stmt) {
                return match value {
                    Some(expr) => self.compile_expr_typed(expr),
                    None => Ok(unit()),
                };
            }
            self.compile_stmt(stmt)?;
        }

        // The last statement: if it's an Expr, return its value; otherwise compile and return ZERO
        match last {
            Stmt::Expr(expr) => self.compile_expr_typed(expr),
            Stmt::Return {
                value: Some(expr), ..
            } if allow_return => self.compile_expr_typed(expr),
            Stmt::Return { value: None, .. } if allow_return => Ok(unit()),
            other => {
                self.compile_stmt(other)?;
                Ok(unit())
            }
        }
    }
}
