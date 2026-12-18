//! User function inlining.
//!
//! Two methods that lower an `Expr::Call` of a user-declared function
//! by pasting its body into the current circuit context:
//!
//! - `compile_user_fn_call` — arity check, recursion guard, parameter
//!   binding in a fresh lexical scope, body inlining, return-type
//!   enforcement.
//! - `prepare_fn_args` — caller-context argument evaluation, parameter
//!   annotation enforcement, and deferred env binding (shared with
//!   array-returning calls in `stmts::lets`).

use achronyme_parser::ast::*;
use diagnostics::SpanRange;
use memory::FieldBackend;

use super::super::helpers::to_span;
use super::super::typing::{param_type, TypedExpr};
use super::super::{CompEnvValue, ProveIrCompiler};
use crate::error::ProveIrError;
use crate::types::*;
use ir_core::IrType;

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

        // Bind the parameters and compile the body inside the function's
        // definition-site scope: free identifiers resolve where the
        // function was declared, parameters and function-local
        // declarations never reach the caller, and the scope, module
        // stack, and call stack are restored even if body compilation
        // returns an error.
        let result = self.scoped_fn(&fn_def.scope, |this| {
            for (key, val) in pending_bindings {
                this.declare(&key, val);
            }
            let (value, ty) = this.compile_fn_body_as_expr(&fn_def.body)?;
            this.enforce_signature_scalar_annotation(
                &format!("{name}() return"),
                fn_def.return_type.as_ref(),
                value,
                ty,
                span,
            )
        });

        if module_pushed {
            self.resolver_module_stack.pop();
        }
        self.call_stack.remove(name);

        let (value, ty) = result?;
        self.result_type_override = Some(ty);
        Ok(value)
    }

    /// Compile/resolve all call arguments left-to-right in the caller's
    /// environment and module context, emitting their `Let`/`LetArray` nodes
    /// under fresh `__{fn_name}${invoke_id}_{param}` names without inserting
    /// any parameter name into `self.env` yet. Each argument is checked
    /// against its parameter's type annotation here, in the caller's
    /// context.
    ///
    /// Callers must install the returned `(name, value)` bindings with
    /// [`Self::declare`] inside the function's own lexical scope.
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
            let param_ssa = format!("__{fn_name}${invoke_id}_{}", param.name);
            match param.type_ann.as_ref().filter(|ta| ta.is_array()) {
                Some(array_ann) => self.prepare_array_fn_param(
                    &param_ssa,
                    &param.name,
                    array_ann,
                    arg,
                    span,
                    &mut pending,
                )?,
                None => {
                    let (compiled, inferred) = self.compile_expr_typed(arg)?;
                    let (compiled, ty) = self.enforce_signature_scalar_annotation(
                        &param.name,
                        param.type_ann.as_ref(),
                        compiled,
                        inferred,
                        span,
                    )?;
                    let ty = param_type(inferred, ty);
                    self.body.push(CircuitNode::Let {
                        name: param_ssa.clone(),
                        value: compiled,
                        span: Some(SpanRange::from(span)),
                    });
                    self.set_var_type(&param_ssa, ty);
                    pending.push((param.name.clone(), CompEnvValue::Scalar(param_ssa)));
                }
            }
        }
        Ok(pending)
    }

    /// Resolve an array argument in the caller's environment, emit its
    /// SSA-renamed `LetArray` node (validated against the parameter's array
    /// annotation), and append the pending element and array bindings to
    /// `pending` without mutating `self.env`.
    fn prepare_array_fn_param(
        &mut self,
        base_ssa: &str,
        param_name: &str,
        array_ann: &TypeAnnotation,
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

        // Resolve each source element, then check length and element
        // types against the parameter annotation.
        let elements: Vec<TypedExpr> = src_elems
            .iter()
            .map(|e| {
                let expr = self.resolve_array_element(e);
                let ty = self.infer_expr_type(&expr);
                (expr, ty)
            })
            .collect();
        let inferred: Vec<Option<IrType>> = elements.iter().map(|(_, ty)| *ty).collect();
        let elements: Vec<TypedExpr> = self
            .enforce_signature_array_annotation(param_name, Some(array_ann), elements, span)?
            .into_iter()
            .zip(inferred)
            .map(|((expr, ty), inferred)| (expr, param_type(inferred, ty)))
            .collect();

        let new_elem_names: Vec<String> = (0..elements.len())
            .map(|j| format!("{base_ssa}_{j}"))
            .collect();
        for (ename, (_, ty)) in new_elem_names.iter().zip(&elements) {
            self.set_var_type(ename, *ty);
        }

        self.body.push(CircuitNode::LetArray {
            name: base_ssa.to_string(),
            elements: elements.into_iter().map(|(expr, _)| expr).collect(),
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

    /// Expression reading one array element by its element name:
    /// captured elements read the capture, everything else its emitted
    /// SSA name.
    pub(in crate::ast_lower) fn resolve_array_element(&mut self, elem_name: &str) -> CircuitExpr {
        if self.capture_elements.contains(elem_name) {
            self.captured_names.insert(elem_name.to_string());
            if let Some(owner) = self.outer_array_elem_owner.get(elem_name) {
                self.used_outer_arrays.insert(owner.clone());
            }
            CircuitExpr::Capture(elem_name.to_string())
        } else {
            CircuitExpr::Var(elem_name.to_string())
        }
    }
}
