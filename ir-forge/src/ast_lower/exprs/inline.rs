//! User function inlining.
//!
//! Two methods that lower an `Expr::Call` of a user-declared function
//! by pasting its body into the current circuit context:
//!
//! - `compile_user_fn_call` — arity check, recursion guard, env
//!   shadowing, parameter binding, body inlining, env restore.
//! - `prepare_fn_args` / `save_fn_param_env` / `restore_fn_param_env` —
//!   caller-context argument evaluation and deferred env binding (shared
//!   with array-returning calls in `stmts::lets`).

use achronyme_parser::ast::*;
use diagnostics::SpanRange;
use memory::FieldBackend;

use super::super::helpers::to_span;
use super::super::{CompEnvValue, ProveIrCompiler};
use crate::error::ProveIrError;
use crate::types::*;

impl<F: FieldBackend> ProveIrCompiler<F> {
    pub(in crate::ast_lower) fn compile_user_fn_call(
        &mut self,
        name: &str,
        args: &[&Expr],
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        let fn_def =
            self.fn_table
                .get(name)
                .cloned()
                .ok_or_else(|| ProveIrError::UndeclaredVariable {
                    name: name.into(),
                    span: to_span(span),
                    suggestion: None,
                })?;

        // Reject Vm-only functions inside prove/circuit blocks.
        if let Some(avail) = fn_def.availability {
            if !avail.includes_prove_ir() {
                return Err(ProveIrError::VmOnlyFunction {
                    name: name.into(),
                    span: to_span(span),
                });
            }
        }

        // Arity check
        if args.len() != fn_def.params.len() {
            return Err(ProveIrError::WrongArgumentCount {
                name: name.into(),
                expected: fn_def.params.len(),
                got: args.len(),
                span: to_span(span),
            });
        }

        // Recursion guard
        if self.call_stack.contains(name) {
            return Err(ProveIrError::RecursiveFunction { name: name.into() });
        }

        // Allocate this invocation's unique id *before* compiling arguments
        // so any nested call `f(f(x))` or `f(g(x))` receives a distinct id.
        let invoke_id = self.inline_counter;
        self.inline_counter = self.inline_counter.wrapping_add(1);

        // Compile and resolve every argument in the caller's exact context —
        // before mutating `self.env`, pushing `fn_def.owner_module` onto
        // `self.resolver_module_stack`, or inserting `name` into
        // `self.call_stack`. That guarantees:
        //   1. `f(a, x)` does not let parameter `x` shadow caller `x`.
        //   2. `b::middle(helper(x))` resolves `helper` against the caller's
        //      `ModuleId` (not `b`'s, whose `ExprId`s start at 1 independently).
        //   3. `f(f(x))` is compiled as two sequential inlinings, not recursion.
        let pending_bindings = self.prepare_fn_args(name, invoke_id, &fn_def.params, args, span)?;

        // Save caller bindings for every parameter name (plus declared array
        // element names) so they are restored after inlining, even on error.
        let saved = self.save_fn_param_env(&fn_def.params);
        for (key, val) in pending_bindings {
            self.env.insert(key, val);
        }

        // Push the definer's module onto the resolver module stack now that
        // all arguments have been compiled in the caller's module, so bare
        // identifiers inside the inlined body resolve against the definer's
        // scope. Both the annotation-driven dispatch path and the legacy
        // name-based path land here.
        let module_pushed = fn_def
            .owner_module
            .map(|module| {
                self.resolver_module_stack.push(module);
                true
            })
            .unwrap_or(false);

        self.call_stack.insert(name.to_string());

        // Compile the function body, then always restore env, module stack,
        // and call stack even if body compilation returns an error.
        let result = self.compile_block_as_expr(&fn_def.body);

        self.restore_fn_param_env(saved);
        if module_pushed {
            self.resolver_module_stack.pop();
        }
        self.call_stack.remove(name);
        result
    }

    /// Compile/resolve all call arguments left-to-right in the caller's
    /// environment and module context, emitting their `Let`/`LetArray` nodes
    /// under fresh `__{fn_name}${invoke_id}_{param}` names without inserting
    /// any parameter name into `self.env` yet.
    ///
    /// Callers must install the returned `(name, value)` bindings only after
    /// saving the caller's `self.env` via [`Self::save_fn_param_env`].
    pub(in crate::ast_lower) fn prepare_fn_args(
        &mut self,
        fn_name: &str,
        invoke_id: u32,
        params: &[TypedParam],
        args: &[&Expr],
        span: &Span,
    ) -> Result<Vec<(String, CompEnvValue)>, ProveIrError> {
        let mut pending = Vec::with_capacity(params.len());
        for (param, arg) in params.iter().zip(args.iter()) {
            let is_array_param = param
                .type_ann
                .as_ref()
                .and_then(|ta| ta.array_size)
                .is_some();

            if is_array_param {
                self.prepare_array_fn_param(
                    fn_name,
                    invoke_id,
                    &param.name,
                    arg,
                    span,
                    &mut pending,
                )?;
            } else {
                let compiled = self.compile_expr(arg)?;
                let param_ssa = format!("__{fn_name}${invoke_id}_{}", param.name);
                self.body.push(CircuitNode::Let {
                    name: param_ssa.clone(),
                    value: compiled,
                    span: Some(SpanRange::from(span)),
                });
                pending.push((param.name.clone(), CompEnvValue::Scalar(param_ssa)));
            }
        }
        Ok(pending)
    }

    /// Snapshot caller `self.env` entries that will be shadowed by `params`
    /// (and their declared element names `param_0 .. param_{N-1}`).
    pub(in crate::ast_lower) fn save_fn_param_env(
        &self,
        params: &[TypedParam],
    ) -> Vec<(String, Option<CompEnvValue>)> {
        let mut all_shadow_names: Vec<String> = params.iter().map(|p| p.name.clone()).collect();
        for param in params {
            if let Some(size) = param.type_ann.as_ref().and_then(|ta| ta.array_size) {
                for j in 0..size {
                    all_shadow_names.push(format!("{}_{j}", param.name));
                }
            }
        }
        all_shadow_names
            .into_iter()
            .map(|p| {
                let prev = self.env.get(&p).cloned();
                (p, prev)
            })
            .collect()
    }

    /// Restore `self.env` entries previously captured by [`Self::save_fn_param_env`].
    pub(in crate::ast_lower) fn restore_fn_param_env(
        &mut self,
        saved: Vec<(String, Option<CompEnvValue>)>,
    ) {
        for (p, old_val) in saved {
            match old_val {
                Some(v) => {
                    self.env.insert(p, v);
                }
                None => {
                    self.env.remove(&p);
                }
            }
        }
    }

    /// Resolve an array argument in the caller's environment, emit its
    /// SSA-renamed `LetArray` node, and append the pending element and array
    /// bindings to `pending` without mutating `self.env`.
    fn prepare_array_fn_param(
        &mut self,
        fn_name: &str,
        invoke_id: u32,
        param_name: &str,
        arg: &Expr,
        span: &Span,
        pending: &mut Vec<(String, CompEnvValue)>,
    ) -> Result<(), ProveIrError> {
        let arg_ident = match arg {
            Expr::Ident { name, .. } => name.as_str(),
            _ => {
                return Err(ProveIrError::UnsupportedOperation {
                    description: format!(
                        "array argument for parameter `{param_name}` must be a variable name, \
                         not an expression"
                    ),
                    span: to_span(span),
                });
            }
        };

        let src_elems = match self.env.get(arg_ident) {
            Some(CompEnvValue::Array(elems)) => elems.clone(),
            Some(CompEnvValue::Capture(_)) => {
                // Captured array from outer scope — look up the capture's
                // element names which follow the convention `name_0`, `name_1`, etc.
                // The outer scope must have provided an array-size entry.
                return Err(ProveIrError::UnsupportedOperation {
                    description: format!(
                        "captured array `{arg_ident}` cannot be passed directly as a parameter; \
                         bind it to a local array first: `let local = {arg_ident}`"
                    ),
                    span: to_span(span),
                });
            }
            _ => {
                return Err(ProveIrError::TypeMismatch {
                    expected: "array".into(),
                    got: "scalar".into(),
                    span: to_span(span),
                });
            }
        };

        let base_ssa = format!("__{fn_name}${invoke_id}_{param_name}");
        let new_elem_names: Vec<String> = (0..src_elems.len())
            .map(|j| format!("{base_ssa}_{j}"))
            .collect();

        // Emit LetArray node with references to the source elements.
        let elem_exprs: Vec<CircuitExpr> = src_elems
            .iter()
            .map(|e| match self.env.get(e) {
                Some(CompEnvValue::Scalar(s)) => CircuitExpr::Var(s.clone()),
                Some(CompEnvValue::Capture(c)) => {
                    self.captured_names.insert(c.clone());
                    CircuitExpr::Capture(c.clone())
                }
                _ => CircuitExpr::Var(e.clone()),
            })
            .collect();

        self.body.push(CircuitNode::LetArray {
            name: base_ssa.clone(),
            elements: elem_exprs,
            span: Some(SpanRange::from(span)),
        });

        // Queue each element as Scalar and the array for installation after
        // all call arguments finish compiling in the caller's context.
        for ename in &new_elem_names {
            pending.push((ename.clone(), CompEnvValue::Scalar(ename.clone())));
        }
        pending.push((param_name.to_string(), CompEnvValue::Array(new_elem_names)));

        Ok(())
    }
}
