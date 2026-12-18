//! `for` expression compilation.
//!
//! `compile_for_expr` is the dispatch point: it analyses the loop body
//! for mutable accumulators carried across iterations, then chooses
//! between the rolled `CircuitNode::For` path and one of two eager
//! unroll paths (literal range or array iteration). The carry-set
//! helpers at the bottom of the file are the per-iter SSA-rebind
//! detector — purely structural walks over the AST that decide whether
//! the rolled path is safe.
//!
//! See the doc-comment on `compile_for_expr` for the rolled-vs-unrolled
//! decision tree and the SSA-rebind rationale.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use achronyme_parser::ast::*;
use diagnostics::SpanRange;
use memory::FieldBackend;

pub(in crate::ast_lower) mod carry;

use super::super::helpers::to_span;
use super::super::{CompEnvValue, ProveIrCompiler};
use crate::error::ProveIrError;
use crate::types::*;
use carry::{body_writes_to_outer_mut_var, format_carry_list};

/// Compiler state as it stood before a loop body was lowered for the
/// rolled path (see [`ProveIrCompiler::begin_rolled_attempt`]).
struct RolledAttempt {
    dynamic_indexed_assignments: u64,
    /// The outer sets, swapped out for the duration of the attempt.
    captured_names: HashSet<String>,
    captured_scalar_names: HashSet<String>,
    used_outer_arrays: HashSet<String>,
    overridden_outer_arrays: HashSet<String>,
    component_bodies: HashMap<String, Vec<CircuitNode>>,
    capture_elements: Arc<HashSet<String>>,
    /// Lengths to truncate back to.
    resolver_hits: usize,
    public_inputs: usize,
    witness_inputs: usize,
    /// Ids from here on were handed out by the attempt.
    next_binding_id: u64,
}

impl<F: FieldBackend> ProveIrCompiler<F> {
    pub(super) fn compile_for_expr(
        &mut self,
        var: &str,
        iterable: &ForIterable,
        body: &Block,
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        /// Maximum number of iterations allowed for literal ranges.
        const MAX_LOOP_ITERATIONS: u64 = 1_000_000;

        // Carry-set detection: if the body re-assigns any mutable variable
        // declared *outside* this loop (and not redeclared / shadowed
        // inside), we must eager-unroll at lower time so each iteration's
        // SSA chain references the previous iteration's output. The default
        // path captures the body once with frozen SSA names, which would
        // silently drop the carry across iterations.
        //
        // Mirror of `circom/src/lowering/statements/loops.rs:body_writes_to_outer_scope_var`
        // adapted to the achronyme prove-block AST. Industry-standard pattern
        // — Noir, Leo, and Zokrates apply per-iteration SSA re-versioning
        // before emit; the canonical SSA representation of this construct is
        // a loop-header phi (Cytron et al. 1991) whose β-reduction over a
        // bounded literal range is the eager-unroll form (formally
        // equivalent for static ranges with no early exits).
        let carries = body_writes_to_outer_mut_var(body, &self.ssa_versions, var);

        let range = match iterable {
            ForIterable::Range { start, end } => {
                let iterations = end.saturating_sub(*start);
                if iterations > MAX_LOOP_ITERATIONS {
                    return Err(ProveIrError::RangeTooLarge {
                        iterations,
                        max: MAX_LOOP_ITERATIONS,
                        span: to_span(span),
                    });
                }
                ForRange::Literal {
                    start: *start,
                    end: *end,
                }
            }
            ForIterable::ExprRange { start, end } => {
                // Dynamic end bound: compile to WithCapture or WithExpr.
                // Simple capture name → WithCapture; expression → WithExpr.
                if let Expr::Ident { name, .. } = end.as_ref() {
                    match self.env.get(name.as_str()).cloned() {
                        Some(CompEnvValue::Capture(cap_name)) => {
                            self.captured_names.insert(cap_name.clone());
                            self.captured_scalar_names.insert(cap_name.clone());
                            ForRange::WithCapture {
                                start: *start,
                                end_capture: cap_name,
                            }
                        }
                        Some(CompEnvValue::ArrayElemCapture { elem, array }) => {
                            self.captured_names.insert(elem.clone());
                            self.used_outer_arrays.insert(array);
                            ForRange::WithCapture {
                                start: *start,
                                end_capture: elem,
                            }
                        }
                        _ => {
                            return Err(ProveIrError::UnsupportedOperation {
                                description: format!(
                                    "dynamic loop bound `{name}` must be a captured variable \
                                     (from outer scope)"
                                ),
                                span: to_span(span),
                            });
                        }
                    }
                } else {
                    // Compile the end expression to a CircuitExpr
                    let end_circuit = self.compile_expr(end)?;
                    ForRange::WithExpr {
                        start: *start,
                        end_expr: Box::new(end_circuit),
                    }
                }
            }
            ForIterable::Expr(expr) => {
                // Must be an array identifier
                if let Expr::Ident { name, .. } = expr.as_ref() {
                    if matches!(self.env.get(name.as_str()), Some(CompEnvValue::Array(_))) {
                        self.mark_array_elements_captured(name);
                        ForRange::Array(self.array_ssa_name(name))
                    } else if matches!(self.env.get(name.as_str()), Some(CompEnvValue::Capture(_)))
                    {
                        // Capture used as iterable — could be an array, defer to instantiation
                        ForRange::Array(name.clone())
                    } else {
                        return Err(ProveIrError::UnsupportedOperation {
                            description: format!(
                                "for loop iterable `{name}` must be an array or range \
                                 in circuits"
                            ),
                            span: to_span(span),
                        });
                    }
                } else {
                    return Err(ProveIrError::UnsupportedOperation {
                        description: "for loops in circuits require a literal range \
                                      (e.g., 0..5), a dynamic range (0..n), or an array"
                            .into(),
                        span: to_span(span),
                    });
                }
            }
        };

        // Carry-set + eager-unroll path: lower the body N times in place,
        // letting `ssa_versions` and `env` advance naturally per iteration.
        // Supported when the bound is statically resolvable at lower time
        // (literal range or array iteration where element names are
        // already in env). Dynamic-capture / expression bounds are
        // rejected — the same restriction Noir / Leo / Zokrates impose on
        // non-constant bounds in compiled circuits.
        if !carries.is_empty() {
            let reason = format!("mutable accumulator(s) {}", format_carry_list(&carries));
            return self.compile_for_unrolled(var, iterable, &range, body, &reason, span);
        }

        // Save body, compile loop body into a separate buffer. The
        // rolled form is an attempt: it may have to be thrown away (see
        // below), so everything it can leave behind is snapshotted.
        let saved_body = std::mem::take(&mut self.body);
        let attempt = self.begin_rolled_attempt();

        // Bind the loop var in a scope of its own around the body. The
        // instantiator binds it by its emitted name for the duration of
        // the loop; that name is reserved, so a body-local `let` of the
        // same name gets a fresh one, and is the source name unless a
        // binding the body can still reach already uses it (see
        // `rolled_loop_var_name`). The loop var is an untyped constant.
        let var_ssa = self.rolled_loop_var_name(var);
        // Whatever type an earlier binding of that emitted name had is
        // not the loop variable's.
        let outer_var_type = self.var_types.remove(&var_ssa);
        self.active_loop_vars.push(var_ssa.clone());
        let body_result = self.scoped(|this| {
            this.declare(var, CompEnvValue::Scalar(var_ssa.clone()));
            // Statement-level compilation: a trailing expression is
            // emitted like any other statement, so the constraints it
            // carries (`range_check`, division, boolean ops, ...) are kept.
            this.scoped(|this| this.compile_block_stmts(body))
        });
        self.active_loop_vars.pop();
        self.set_var_type(&var_ssa, outer_var_type);
        let loop_body = std::mem::replace(&mut self.body, saved_body);
        if let Err(e) = body_result {
            self.keep_rolled_attempt(attempt);
            return Err(e);
        }

        // An element assignment `t[i] = v` to a `mut` array local to the
        // body — written there directly, or inside a function the body
        // inlines — is a rebinding of that slot. Unless the index is a
        // constant (see `is_static_index`), the rolled form cannot
        // express it: the body is emitted once with a symbolic loop
        // variable, where a write at a non-constant index means "wire
        // this slot to `v`" (an equality constraint) instead. Writes to
        // arrays declared outside the loop are carries and never get
        // here, so any such assignment lowered into `loop_body` is of
        // that kind: drop the rolled body, undo the attempt, and lower
        // the loop iteration by iteration, where this loop's variable
        // is a constant. A write indexed by it is then a plain
        // rebinding and is not counted again, so an enclosing loop
        // stays rolled; one indexed by the variable of an enclosing
        // rolled loop is counted again and unrolls that loop too.
        if self.dynamic_indexed_assignments != attempt.dynamic_indexed_assignments {
            drop(loop_body);
            self.discard_rolled_attempt(attempt);
            return self.compile_for_unrolled(
                var,
                iterable,
                &range,
                body,
                "an array element assignment at a non-literal index in its body",
                span,
            );
        }

        self.keep_rolled_attempt(attempt);

        // Emit the For node (preserved, unrolled during Phase B instantiation)
        self.body.push(CircuitNode::For {
            var: var_ssa,
            range,
            body: loop_body,
            span: Some(SpanRange::from(span)),
        });

        // For loops don't produce a useful expression value in circuit context
        Ok(CircuitExpr::Const(FieldConst::zero()))
    }

    /// Snapshot the state a rolled lowering of a loop body can leave
    /// behind. Grow-only collections are swapped for empty ones, so
    /// keeping the attempt costs a merge of what it added and
    /// discarding it nothing; the rest is a counter, a length or a
    /// shared pointer.
    ///
    /// Not listed because the body's own scopes already put them back
    /// (a body that rebinds an outer `mut` is a carry and never gets
    /// here): `env`, `binding_ids`, `ssa_versions`,
    /// `mut_declared_types`, `fn_table`. Not listed because they only
    /// keep emitted names unique, which a dropped body cannot break:
    /// `emitted_names`, `loop_var_names`, the name / inline / circom
    /// counters, and `var_types` entries of names never emitted again.
    fn begin_rolled_attempt(&mut self) -> RolledAttempt {
        RolledAttempt {
            dynamic_indexed_assignments: self.dynamic_indexed_assignments,
            captured_names: std::mem::take(&mut self.captured_names),
            captured_scalar_names: std::mem::take(&mut self.captured_scalar_names),
            used_outer_arrays: std::mem::take(&mut self.used_outer_arrays),
            overridden_outer_arrays: self.overridden_outer_arrays.clone(),
            capture_elements: self.capture_elements.clone(),
            component_bodies: std::mem::take(&mut self.component_bodies),
            resolver_hits: self.resolver_hits.len(),
            public_inputs: self.public_inputs.len(),
            witness_inputs: self.witness_inputs.len(),
            next_binding_id: self.next_binding_id,
        }
    }

    /// The rolled body stays (or lowering failed and the error is on
    /// its way out): fold what it added into the outer collections.
    fn keep_rolled_attempt(&mut self, attempt: RolledAttempt) {
        let added = std::mem::replace(&mut self.captured_names, attempt.captured_names);
        self.captured_names.extend(added);
        let added = std::mem::replace(
            &mut self.captured_scalar_names,
            attempt.captured_scalar_names,
        );
        self.captured_scalar_names.extend(added);
        let added = std::mem::replace(&mut self.used_outer_arrays, attempt.used_outer_arrays);
        self.used_outer_arrays.extend(added);
        let added = std::mem::replace(&mut self.component_bodies, attempt.component_bodies);
        self.component_bodies.extend(added);
    }

    /// The rolled body is dropped: put the compiler back where it was
    /// before the body was lowered, so the unrolled lowering starts
    /// clean — no capture, circom component, resolver hit, input or
    /// binding of the dropped body survives, and only the index writes
    /// that are still non-constant once unrolled get counted.
    fn discard_rolled_attempt(&mut self, attempt: RolledAttempt) {
        self.dynamic_indexed_assignments = attempt.dynamic_indexed_assignments;
        self.captured_names = attempt.captured_names;
        self.captured_scalar_names = attempt.captured_scalar_names;
        self.used_outer_arrays = attempt.used_outer_arrays;
        self.overridden_outer_arrays = attempt.overridden_outer_arrays;
        self.capture_elements = attempt.capture_elements;
        self.component_bodies = attempt.component_bodies;
        self.resolver_hits.truncate(attempt.resolver_hits);
        self.public_inputs.truncate(attempt.public_inputs);
        self.witness_inputs.truncate(attempt.witness_inputs);
        // The body's scopes dropped their own entries on exit; this
        // only states the invariant.
        let first_new = attempt.next_binding_id;
        self.live_binding_values.retain(|id, _| *id < first_new);
    }

    /// Lower a loop that cannot stay rolled (`reason` says why, for the
    /// error message) by unrolling it here. Supported when the bound is
    /// statically resolvable at lower time: a literal range, or an
    /// array iteration whose element names are already in `env`.
    fn compile_for_unrolled(
        &mut self,
        var: &str,
        iterable: &ForIterable,
        range: &ForRange,
        body: &Block,
        reason: &str,
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        match range {
            ForRange::Literal { start, end } => {
                self.compile_for_eager_unroll(var, *start, *end, body, span)
            }
            ForRange::Array(_) => {
                // Element names are looked up under the source name.
                let arr_name = match iterable {
                    ForIterable::Expr(e) => match e.as_ref() {
                        Expr::Ident { name, .. } => name.as_str(),
                        _ => "",
                    },
                    _ => "",
                };
                self.compile_for_eager_unroll_array(var, arr_name, body, span)
            }
            ForRange::WithCapture { .. } | ForRange::WithExpr { .. } => {
                Err(ProveIrError::UnsupportedOperation {
                    description: format!(
                        "for loop with {reason} requires a \
                         statically-known bound (literal range or array iteration); \
                         dynamic bounds (`0..n`) are not supported in this case. \
                         Use a literal bound or rewrite the loop without `mut` \
                         reassignment."
                    ),
                    span: to_span(span),
                })
            }
        }
    }

    /// Eager-unroll a `for` loop with literal bounds when the body
    /// carries mutable state across iterations. Lowers the body in place
    /// `end - start` times; each iteration calls `compile_block_stmts`
    /// fresh inside its own `scoped` frame, which advances `ssa_versions` and `env` so the next iter's
    /// `Var(name)` reads point at the previous iter's `Let("name$vK")`
    /// output. The natural SSA chain falls out of standard tree walking
    /// — the same shape the circom frontend uses to let var
    /// accumulators escape across iterations.
    fn compile_for_eager_unroll(
        &mut self,
        var: &str,
        start: u64,
        end: u64,
        body: &Block,
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        let iterations = end.saturating_sub(start);
        const MAX_LOOP_ITERATIONS: u64 = 1_000_000;
        if iterations > MAX_LOOP_ITERATIONS {
            return Err(ProveIrError::RangeTooLarge {
                iterations,
                max: MAX_LOOP_ITERATIONS,
                span: to_span(span),
            });
        }

        // One emitted name for the loop var across all iterations: it is
        // rebound in sequence, never live in two iterations at once.
        let var_ssa = self.fresh_ssa_name(var, 0);

        // The loop var lives in a scope around all iterations; each
        // iteration's body-local declarations are dropped by the body's
        // own scope, while `mut` carries declared outside keep advancing.
        // While the loop is being unrolled its variable is a known
        // constant: an element write indexed by it is a plain rebinding.
        let result = self.scoped(|this| {
            for i in start..end {
                this.const_loop_vars.insert(var_ssa.clone(), i);
                // Bind the loop var to the current const at lower time.
                // Each iteration emits its own Let so the inline body's
                // `Var(var)` reads resolve to a fresh const SSA at
                // instantiate.
                this.body.push(CircuitNode::Let {
                    name: var_ssa.clone(),
                    value: CircuitExpr::Const(FieldConst::from_u64(i)),
                    span: Some(SpanRange::from(span)),
                });
                this.declare(var, CompEnvValue::Scalar(var_ssa.clone()));

                // Re-walk the source AST. ssa_versions advances on every
                // assignment to a mut var, so iter k+1 sees iter k's
                // output through env.
                this.scoped(|this| this.compile_block_stmts(body))?;
            }
            Ok(())
        });
        self.const_loop_vars.remove(&var_ssa);
        result?;

        Ok(CircuitExpr::Const(FieldConst::zero()))
    }

    /// Eager-unroll counterpart of [`Self::compile_for_eager_unroll`] for
    /// array iteration (`for x in arr`). The element name list is
    /// already in env (populated by `compile_let` / `compile_mut_decl`
    /// when the array binding was lowered), so the iteration count is
    /// known statically here. Per iter, bind the loop var to one element
    /// name and re-walk the body.
    fn compile_for_eager_unroll_array(
        &mut self,
        var: &str,
        arr_name: &str,
        body: &Block,
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        let elem_names = match self.env.get(arr_name) {
            Some(CompEnvValue::Array(elems)) => elems.clone(),
            _ => {
                return Err(ProveIrError::UnsupportedOperation {
                    description: format!(
                        "for loop iterable `{arr_name}` must be an array \
                         (eager-unroll path)"
                    ),
                    span: to_span(span),
                });
            }
        };

        self.scoped(|this| {
            for elem_name in &elem_names {
                // Bind the loop var to the current element's scalar name.
                // No intermediate Let needed — the element is already
                // bound at instantiation by the array's lowering, so a
                // direct alias entry suffices for the body's `Var(var)`
                // reads.
                let binding = if this.capture_elements.contains(elem_name) {
                    match this.outer_array_elem_owner.get(elem_name) {
                        Some(owner) => CompEnvValue::ArrayElemCapture {
                            elem: elem_name.clone(),
                            array: owner.clone(),
                        },
                        None => CompEnvValue::Capture(elem_name.clone()),
                    }
                } else {
                    CompEnvValue::Scalar(elem_name.clone())
                };
                this.declare(var, binding);
                this.scoped(|this| this.compile_block_stmts(body))?;
            }
            Ok(())
        })?;

        Ok(CircuitExpr::Const(FieldConst::zero()))
    }
}
