use achronyme_parser::ast::*;
use diagnostics::SpanRange;
use memory::FieldBackend;

use super::super::helpers::{annotation_to_ir_type, to_span};
use super::super::typing::TypedExpr;
use super::super::{CompEnvValue, ProveIrCompiler};
use crate::error::ProveIrError;
use crate::types::*;
use ir_core::IrType;

impl<F: FieldBackend> ProveIrCompiler<F> {
    pub(in crate::ast_lower) fn compile_let(
        &mut self,
        name: &str,
        type_ann: Option<&TypeAnnotation>,
        value: &Expr,
        span: &Span,
    ) -> Result<(), ProveIrError> {
        // Circom template call bound to a let: `let r = T(args)(inputs)`.
        // Must run before the scalar fall-through so multi-output and
        // array-output templates can bind per-output env entries that
        // compile_dot_access will later resolve as `r.out_name`.
        if self.compile_let_for_circom_call(name, value, span)? {
            return Ok(());
        }

        // decompose(value, bits) → Decompose node (creates array of bit vars)
        if let Expr::Call { callee, args, .. } = value {
            if let Expr::Ident { name: fn_name, .. } = callee.as_ref() {
                if fn_name == "decompose" {
                    let arg_vals: Vec<&Expr> = args.iter().map(|a| &a.value).collect();
                    self.check_arity("decompose", 2, arg_vals.len(), span)?;
                    let compiled_value = self.compile_expr(arg_vals[0])?;
                    let num_bits_u64 = self.extract_const_u64(arg_vals[1], span)?;
                    let num_bits = u32::try_from(num_bits_u64).map_err(|_| {
                        ProveIrError::UnsupportedOperation {
                            description: format!(
                                "decompose bit count {num_bits_u64} exceeds maximum ({})",
                                u32::MAX
                            ),
                            span: to_span(span),
                        }
                    })?;
                    self.check_array_shape(type_ann, num_bits as usize, span)?;

                    let ssa_name = self.fresh_ssa_name(name, num_bits as usize);
                    self.body.push(CircuitNode::Decompose {
                        name: ssa_name.clone(),
                        value: compiled_value,
                        num_bits,
                        span: Some(SpanRange::from(span)),
                    });
                    // Decompose constrains every output to a bit.
                    let elem_names = self.declare_array(name, &ssa_name, num_bits as usize);
                    for ename in &elem_names {
                        self.set_var_type(ename, Some(IrType::Bool));
                    }
                    return Ok(());
                }
            }
        }

        // Array literal → LetArray
        if let Expr::Array {
            elements,
            span: arr_span,
            ..
        } = value
        {
            let elements = self.compile_array_literal(elements, arr_span)?;
            let elements = self.enforce_array_annotation(name, type_ann, elements, span)?;
            self.bind_let_array(name, elements, span);
            return Ok(());
        }

        // Function call returning an array → inline the function and adopt
        // the resulting array under this binding's name.
        if let Some(elements) = self.try_compile_array_fn_call(type_ann, value, span)? {
            let elements = self.enforce_array_annotation(name, type_ann, elements, span)?;
            self.bind_let_array(name, elements, span);
            return Ok(());
        }

        // Scalar value → Let. The value is compiled before the binding
        // name is allocated, so `let x = x + 1` reads the outer `x`.
        let (compiled, inferred) = self.compile_expr_typed(value)?;
        let (compiled, ty) =
            self.enforce_scalar_annotation(name, type_ann, compiled, inferred, span)?;
        let ssa_name = self.fresh_ssa_name(name, 0);
        self.body.push(CircuitNode::Let {
            name: ssa_name.clone(),
            value: compiled,
            span: Some(SpanRange::from(span)),
        });
        self.set_var_type(&ssa_name, ty);
        self.declare(name, CompEnvValue::Scalar(ssa_name));
        Ok(())
    }

    /// Compile the elements of an array literal with their types.
    pub(in crate::ast_lower) fn compile_array_literal(
        &mut self,
        elements: &[Expr],
        arr_span: &Span,
    ) -> Result<Vec<TypedExpr>, ProveIrError> {
        if elements.is_empty() {
            return Err(ProveIrError::UnsupportedOperation {
                description: "empty arrays are not allowed in circuits".into(),
                span: to_span(arr_span),
            });
        }
        elements
            .iter()
            .map(|e| self.compile_expr_typed(e))
            .collect()
    }

    /// Emit a `LetArray` for `name` under a fresh SSA name, bind the
    /// source name to it in the current scope, and record element types.
    /// Returns the element names.
    pub(in crate::ast_lower) fn bind_let_array(
        &mut self,
        name: &str,
        elements: Vec<TypedExpr>,
        span: &Span,
    ) -> Vec<String> {
        let ssa_name = self.fresh_ssa_name(name, elements.len());
        let types: Vec<Option<IrType>> = elements.iter().map(|(_, ty)| *ty).collect();
        self.body.push(CircuitNode::LetArray {
            name: ssa_name.clone(),
            elements: elements.into_iter().map(|(expr, _)| expr).collect(),
            span: Some(SpanRange::from(span)),
        });
        let elem_names = self.declare_array(name, &ssa_name, types.len());
        for (ename, ty) in elem_names.iter().zip(types) {
            self.set_var_type(ename, ty);
        }
        elem_names
    }

    /// Validate an optional annotation against an array value of `len`
    /// elements whose element types need no further enforcement.
    fn check_array_shape(
        &self,
        type_ann: Option<&TypeAnnotation>,
        len: usize,
        span: &Span,
    ) -> Result<(), ProveIrError> {
        let Some(ann) = type_ann else {
            return Ok(());
        };
        let Some(expected) = ann.array_len() else {
            return Err(ProveIrError::TypeMismatch {
                expected: format!("{ann}[{len}]"),
                got: ann.to_string(),
                span: to_span(span),
            });
        };
        if expected != len {
            return Err(ProveIrError::ArrayLengthMismatch {
                expected,
                got: len,
                span: to_span(span),
            });
        }
        annotation_to_ir_type(ann, span).map(|_| ())
    }

    /// Try to compile a function call that returns an array.
    ///
    /// Returns `Some(elements)` — the returned array's element
    /// expressions and types, already checked against the function's
    /// declared return type — if the call was handled as an
    /// array-returning function, or `None` if it should be compiled as a
    /// normal scalar expression.
    ///
    /// The elements are resolved *inside* the function's lexical scope
    /// and handed back by value, so no function-local name reaches the
    /// caller's environment.
    pub(in crate::ast_lower) fn try_compile_array_fn_call(
        &mut self,
        type_ann: Option<&TypeAnnotation>,
        value: &Expr,
        span: &Span,
    ) -> Result<Option<Vec<TypedExpr>>, ProveIrError> {
        // Only handle direct named calls
        let (callee_name, args) = match value {
            Expr::Call { callee, args, .. } => {
                if let Expr::Ident { name, .. } = callee.as_ref() {
                    let arg_vals: Vec<&Expr> = args.iter().map(|a| &a.value).collect();
                    (name.as_str(), arg_vals)
                } else {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        };

        // Check if the function exists and has an array return type
        let fn_def = match self.fn_table.get(callee_name) {
            Some(fd) => fd.clone(),
            None => return Ok(None), // Not a user function (might be a builtin)
        };

        let has_array_return = fn_def
            .return_type
            .as_ref()
            .and_then(|ta| ta.array_size)
            .is_some();

        // Also check if the let-binding has an array type annotation
        let let_expects_array = type_ann.and_then(|ta| ta.array_size).is_some();

        if !has_array_return && !let_expects_array {
            return Ok(None);
        }

        // This is an array-returning function call. Inline it using the
        // same mechanism as compile_user_fn_call but capture the array result.

        // Arity check
        if args.len() != fn_def.params.len() {
            return Err(ProveIrError::WrongArgumentCount {
                name: callee_name.into(),
                expected: fn_def.params.len(),
                got: args.len(),
                span: to_span(span),
            });
        }

        // Recursion guard
        if self.call_stack.contains(callee_name) {
            return Err(ProveIrError::RecursiveFunction {
                name: callee_name.into(),
            });
        }

        let invoke_id = self.inline_counter;
        self.inline_counter = self.inline_counter.wrapping_add(1);

        // Compile arguments in the caller's context before touching `self.env`,
        // `self.resolver_module_stack`, or `self.call_stack` (matching
        // `compile_user_fn_call`).
        let pending_bindings =
            self.prepare_fn_args(callee_name, invoke_id, &fn_def.params, &args, span)?;

        let module_pushed = fn_def
            .owner_module
            .map(|module| {
                self.resolver_module_stack.push(module);
                true
            })
            .unwrap_or(false);

        self.call_stack.insert(callee_name.to_string());

        // Bind the parameters and compile the function body — all
        // statements except the last one (which is the array return
        // expression, not a real statement) — in the function's
        // definition-site scope. The returned array is resolved to
        // element expressions before that scope is popped; scope, module
        // stack, and call stack are restored on error too.
        let result = self.scoped_fn(&fn_def.scope, |this| {
            for (key, val) in pending_bindings {
                this.declare(&key, val);
            }
            // A direct `return` ends the body: statements after it are
            // dead code, exactly as in a scalar function. A `return`
            // nested in an `if`, a block or a `for` is rejected by
            // `compile_stmt` / `compile_block_as_expr`.
            let stmts = &fn_def.body.stmts;
            let live = stmts
                .iter()
                .position(|s| matches!(s, Stmt::Return { .. }))
                .map_or(stmts.len(), |i| i + 1);
            let stmts = &stmts[..live];
            if let Some((_, init)) = stmts.split_last() {
                for stmt in init {
                    this.compile_stmt(stmt)?;
                }
            }
            let elem_names = this.find_array_result(stmts, span)?;
            let elements: Vec<TypedExpr> = elem_names
                .iter()
                .map(|e| {
                    let expr = this.resolve_array_element(e);
                    let ty = this.infer_expr_type(&expr);
                    (expr, ty)
                })
                .collect();
            this.enforce_signature_array_annotation(
                &format!("{callee_name}() return"),
                fn_def.return_type.as_ref(),
                elements,
                span,
            )
        });

        if module_pushed {
            self.resolver_module_stack.pop();
        }
        self.call_stack.remove(callee_name);
        result.map(Some)
    }

    /// Find the array returned by the last statement of a function body
    /// (`stmts` ends at the body's first direct `return`, if it has one)
    /// and return its element names. The last statement is either:
    /// - a bare array variable, or `return` of one;
    /// - a bare array literal, or `return` of one — bound to a
    ///   function-local temporary first.
    pub(in crate::ast_lower) fn find_array_result(
        &mut self,
        stmts: &[Stmt],
        span: &Span,
    ) -> Result<Vec<String>, ProveIrError> {
        let last = stmts
            .last()
            .ok_or_else(|| ProveIrError::UnsupportedOperation {
                description: "array-returning function has an empty body".into(),
                span: to_span(span),
            })?;

        let not_an_array = || ProveIrError::UnsupportedOperation {
            description: "array-returning function must end with an array variable name \
                          or an array literal (e.g., `return arr`, `arr` or `[a, b]`)"
                .into(),
            span: to_span(span),
        };

        // Extract the array identifier from the last statement
        let ident = match last {
            Stmt::Expr(Expr::Ident { name, .. })
            | Stmt::Return {
                value: Some(Expr::Ident { name, .. }),
                ..
            } => name.clone(),
            Stmt::Expr(Expr::Array {
                elements,
                span: arr_span,
                ..
            })
            | Stmt::Return {
                value:
                    Some(Expr::Array {
                        elements,
                        span: arr_span,
                        ..
                    }),
                ..
            } => {
                let elements = self.compile_array_literal(elements, arr_span)?;
                return Ok(self.bind_let_array("$ret", elements, span));
            }
            // A direct `return` of anything else is not an array.
            Stmt::Return { .. } => return Err(not_an_array()),
            // If the last statement is something else (e.g. a let that creates
            // the array), compile it and then we can't determine the name.
            other => {
                self.compile_stmt(other)?;
                return Err(not_an_array());
            }
        };

        match self.env.get(ident.as_str()) {
            Some(CompEnvValue::Array(elems)) => Ok(elems.clone()),
            _ => Err(ProveIrError::TypeMismatch {
                expected: "array".into(),
                got: "scalar".into(),
                span: to_span(span),
            }),
        }
    }
}
