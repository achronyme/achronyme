use std::borrow::Cow;

use memory::{FieldBackend, FieldElement};

use super::super::utils::fe_to_u64;
use super::super::{InstEnvValue, Instantiator, MAX_INSTANTIATE_ITERATIONS};
use crate::error::ProveIrError;
use crate::types::*;

impl<'a, F: FieldBackend> Instantiator<'a, F> {
    pub(super) fn emit_for(
        &mut self,
        var: &'a str,
        range: &ForRange,
        body: &'a [CircuitNode],
    ) -> Result<(), ProveIrError> {
        match range {
            ForRange::Literal { start, end } => self.emit_range_loop(var, *start, *end, body),
            ForRange::WithCapture { start, end_capture } => {
                let end = if let Some((parent_depth, sub_expr)) =
                    self.lookup_param_sub_at(self.active_depth, end_capture)
                {
                    let fe = self.eval_const_expr_at(parent_depth, sub_expr)?;
                    fe_to_u64(&fe, end_capture)?
                } else {
                    let full = self.qualify_full_name(end_capture);
                    let end_fe = self
                        .captures
                        .get(&full)
                        .or_else(|| self.captures.get(end_capture))
                        .ok_or_else(|| ProveIrError::UnsupportedOperation {
                            description: format!(
                                "missing capture value for loop bound `{end_capture}`"
                            ),
                            span: None,
                        })?;
                    fe_to_u64(end_fe, end_capture)?
                };
                self.emit_range_loop(var, *start, end, body)
            }
            ForRange::WithExpr { start, end_expr } => {
                let end = self.eval_const_expr_u64(end_expr)?;
                self.emit_range_loop(var, *start, end, body)
            }
            ForRange::Array(arr_name) => {
                let elems = match self.env_get(arr_name) {
                    Some(InstEnvValue::Array(elems)) => elems.clone(),
                    _ => {
                        return Err(ProveIrError::UnsupportedOperation {
                            description: format!("for loop iterable `{arr_name}` is not an array"),
                            span: None,
                        });
                    }
                };

                self.with_saved_var(var, |this| {
                    for elem_var in &elems {
                        this.env_insert_local(Cow::Borrowed(var), InstEnvValue::Scalar(*elem_var));
                        for node in body {
                            this.emit_node(node)?;
                        }
                    }
                    Ok(())
                })
            }
        }
    }
    /// Unroll a numeric range loop: `for var in start..end { body }`.
    ///
    /// Two emission strategies:
    ///
    /// 1. **Eager unroll** — when [`Self::body_is_const_tractable`]
    ///    proves every expression in `body` would resolve via
    ///    [`Self::eval_const_expr`] under `var = Const(i)`, the loop
    ///    is fully unrolled at instantiate time. Each iteration binds
    ///    `var` to a fresh `Const(i)` SSA, so downstream fast paths
    ///    in `emit_shift_dispatch` / BitAnd-Or-Xor fold the entire
    ///    iteration body to constants without emitting Decompose /
    ///    SymbolicShift chains. This is the path that closes the
    ///    SHA-256 outer-wrapper +N c-per-input-bit residual.
    ///
    /// 2. **Symbolic loop** (fallback) — allocate one fresh SSA slot
    ///    for `var`, switch the sink to a sub-buffer via
    ///    [`InstrSink::begin_symbolic_loop`], emit body **once** with
    ///    `var` symbolically bound to that slot, then close with
    ///    [`InstrSink::finish_symbolic_loop`] which folds the
    ///    sub-buffer into a single
    ///    [`ExtendedInstruction::LoopUnroll`] in the outer scope.
    ///    The Lysis lifter's executor handles the per-iteration
    ///    value binding at run time — needed for bodies that read
    ///    signal arrays or contain non-const-foldable operations.
    fn emit_range_loop(
        &mut self,
        var: &'a str,
        start: u64,
        end: u64,
        body: &'a [CircuitNode],
    ) -> Result<(), ProveIrError> {
        let iterations = end.saturating_sub(start);
        if iterations > MAX_INSTANTIATE_ITERATIONS {
            return Err(ProveIrError::RangeTooLarge {
                iterations,
                max: MAX_INSTANTIATE_ITERATIONS,
                span: None,
            });
        }

        // Eager-unroll path: bind `var` to Const(i) per iteration so
        // every read inside the body resolves to a constant via
        // env + const_value_of, letting `eval_const_expr` fold the
        // entire iteration body without materialising Decompose /
        // SymbolicShift IR. Also mandatory whenever the body contains
        // `CircuitNode::If`, because a symbolic `iter_var` would fail
        // `eval_const_expr(cond)` and unsoundly emit BOTH branches.
        if self.body_is_const_tractable(body, var) || body_contains_if(body) {
            return self.with_saved_var(var, |this| {
                for i in start..end {
                    let const_v = this.emit_const(FieldElement::<F>::from_u64(i));
                    this.env_insert_local(Cow::Borrowed(var), InstEnvValue::Scalar(const_v));
                    for node in body {
                        this.emit_node(node)?;
                    }
                }
                Ok(())
            });
        }

        // Symbolic-loop fallback. Allocate iter_var BEFORE the body,
        // in the outer scope, so the LoopUnroll node refers to a slot
        // declared in the parent's namespace (the executor's loop
        // machinery binds it per iteration there).
        let iter_var = self.fresh_var();
        if self.keeps_metadata() {
            let full = self.qualify_full_name(var);
            self.set_name(iter_var, full);
        }
        self.sink.begin_symbolic_loop();
        let result = self.with_saved_var(var, |this| {
            this.env_insert_local(Cow::Borrowed(var), InstEnvValue::Scalar(iter_var));
            for node in body {
                this.emit_node(node)?;
            }
            Ok(())
        });
        match result {
            Ok(()) => self
                .sink
                .finish_symbolic_loop(iter_var, start as i64, end as i64),
            // A body that failed mid-emission is truncated: drop it
            // instead of folding (or replaying) the partial stream.
            Err(_) => self.sink.abort_symbolic_loop(),
        }
        result
    }

    /// True iff `body` would emit only constant SSAs / pure constraint
    /// statements when `iter_var` is bound to a `Const(i)` SSA in env.
    /// Bias is toward false negatives: the predicate may say "no" on a
    /// body that would in fact fold (missing an optimization) but must
    /// never say "yes" on a body that emits Decompose / SymbolicShift /
    /// witness Inputs (which would silently break the symbolic-loop
    /// invariant the walker relies on).
    pub(in crate::instantiate) fn body_is_const_tractable(
        &self,
        body: &[CircuitNode],
        iter_var: &str,
    ) -> bool {
        body.iter()
            .all(|n| self.node_is_const_tractable(n, iter_var))
    }

    fn node_is_const_tractable(&self, node: &CircuitNode, iter_var: &str) -> bool {
        match node {
            CircuitNode::AssertEq { lhs, rhs, .. } => {
                self.expr_is_const_tractable(lhs, iter_var)
                    && self.expr_is_const_tractable(rhs, iter_var)
            }
            CircuitNode::Assert { expr, .. } | CircuitNode::Expr { expr, .. } => {
                self.expr_is_const_tractable(expr, iter_var)
            }
            CircuitNode::LetIndexed { index, value, .. } => {
                self.expr_is_const_tractable(index, iter_var)
                    && self.expr_is_const_tractable(value, iter_var)
            }
            CircuitNode::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.expr_is_const_tractable(cond, iter_var)
                    && self.body_is_const_tractable(then_body, iter_var)
                    && self.body_is_const_tractable(else_body, iter_var)
            }
            // Conservative: nested loops, let-bindings, witness
            // declarations, decomposes, gadget calls — all introduce
            // SSA shapes that intra-iter forward-flow analysis would
            // need to track. Falling back to symbolic for these is
            // safe and covers the wrapper-loop case without the
            // analysis surface.
            CircuitNode::For { .. }
            | CircuitNode::Let { .. }
            | CircuitNode::LetArray { .. }
            | CircuitNode::Decompose { .. }
            | CircuitNode::WitnessHint { .. }
            | CircuitNode::WitnessArrayDecl { .. }
            | CircuitNode::WitnessHintIndexed { .. }
            | CircuitNode::WitnessCall { .. }
            | CircuitNode::ComponentCall { .. } => false,
        }
    }

    fn expr_is_const_tractable(&self, expr: &CircuitExpr, iter_var: &str) -> bool {
        self.expr_is_const_tractable_at(self.active_depth, expr, iter_var, self.active_depth)
    }

    fn expr_is_const_tractable_at(
        &self,
        depth: usize,
        expr: &CircuitExpr,
        iter_var: &str,
        iter_depth: usize,
    ) -> bool {
        match expr {
            CircuitExpr::Const(_) => true,
            CircuitExpr::Capture(name) => {
                if let Some((parent_depth, sub_expr)) = self.lookup_param_sub_at(depth, name) {
                    return self.expr_is_const_tractable_at(
                        parent_depth,
                        sub_expr,
                        iter_var,
                        iter_depth,
                    );
                }
                let full = self.qualify_full_name_at(depth, name);
                self.captures.contains_key(&full) || self.captures.contains_key(name)
            }
            CircuitExpr::Var(name) | CircuitExpr::Input(name) => {
                if depth == iter_depth && name == iter_var {
                    return true;
                }
                matches!(
                    self.env_get_at(depth, name),
                    Some(InstEnvValue::Scalar(ssa)) if self.const_value_of(*ssa).is_some()
                )
            }
            CircuitExpr::BinOp { lhs, rhs, .. }
            | CircuitExpr::IntDiv { lhs, rhs, .. }
            | CircuitExpr::IntMod { lhs, rhs, .. }
            | CircuitExpr::BitAnd { lhs, rhs, .. }
            | CircuitExpr::BitOr { lhs, rhs, .. }
            | CircuitExpr::BitXor { lhs, rhs, .. }
            | CircuitExpr::Comparison { lhs, rhs, .. }
            | CircuitExpr::BoolOp { lhs, rhs, .. } => {
                self.expr_is_const_tractable_at(depth, lhs, iter_var, iter_depth)
                    && self.expr_is_const_tractable_at(depth, rhs, iter_var, iter_depth)
            }
            CircuitExpr::ShiftR { operand, shift, .. }
            | CircuitExpr::ShiftL { operand, shift, .. } => {
                self.expr_is_const_tractable_at(depth, operand, iter_var, iter_depth)
                    && self.expr_is_const_tractable_at(depth, shift, iter_var, iter_depth)
            }
            CircuitExpr::UnaryOp { operand, .. } | CircuitExpr::BitNot { operand, .. } => {
                self.expr_is_const_tractable_at(depth, operand, iter_var, iter_depth)
            }
            CircuitExpr::Mux {
                cond,
                if_true,
                if_false,
            } => {
                self.expr_is_const_tractable_at(depth, cond, iter_var, iter_depth)
                    && self.expr_is_const_tractable_at(depth, if_true, iter_var, iter_depth)
                    && self.expr_is_const_tractable_at(depth, if_false, iter_var, iter_depth)
            }
            CircuitExpr::Pow { base, .. } => {
                self.expr_is_const_tractable_at(depth, base, iter_var, iter_depth)
            }
            CircuitExpr::ArrayLen(name) => {
                matches!(self.env_get_at(depth, name), Some(InstEnvValue::Array(_)))
            }
            CircuitExpr::ArrayIndex { array, index } => {
                if !self.expr_is_const_tractable_at(depth, index, iter_var, iter_depth) {
                    return false;
                }
                match self.env_get_at(depth, array) {
                    Some(InstEnvValue::Array(elems)) => {
                        elems.iter().all(|&ssa| self.const_value_of(ssa).is_some())
                    }
                    _ => false,
                }
            }
            CircuitExpr::PoseidonHash { .. }
            | CircuitExpr::PoseidonMany(_)
            | CircuitExpr::RangeCheck { .. }
            | CircuitExpr::MerkleVerify { .. }
            | CircuitExpr::LoopVar(_) => false,
        }
    }

    /// Save a variable's env binding in the active frame, run a closure, then restore it.
    fn with_saved_var<Func>(&mut self, var: &'a str, f: Func) -> Result<(), ProveIrError>
    where
        Func: FnOnce(&mut Self) -> Result<(), ProveIrError>,
    {
        let saved = self.env_get_local(var).cloned();
        let result = f(self);
        match saved {
            Some(v) => {
                self.env_insert_local(Cow::Borrowed(var), v);
            }
            None => {
                self.env_remove_local(var);
            }
        }
        result
    }
}

fn body_contains_if(body: &[CircuitNode]) -> bool {
    body.iter().any(|node| match node {
        CircuitNode::If { .. } => true,
        CircuitNode::For { body, .. } => body_contains_if(body),
        _ => false,
    })
}
