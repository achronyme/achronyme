use achronyme_parser::ast::*;
use diagnostics::SpanRange;
use memory::FieldBackend;

use super::super::helpers::{annotation_to_ir_type, to_span};
use super::super::{CompEnvValue, ProveIrCompiler};
use crate::error::ProveIrError;
use crate::types::*;
use ir_core::IrType;

impl<F: FieldBackend> ProveIrCompiler<F> {
    pub(in crate::ast_lower) fn compile_mut_decl(
        &mut self,
        name: &str,
        type_ann: Option<&TypeAnnotation>,
        value: &Expr,
        span: &Span,
    ) -> Result<(), ProveIrError> {
        // Array literal → mutable LetArray
        if let Expr::Array {
            elements,
            span: arr_span,
            ..
        } = value
        {
            let elements = self.compile_array_literal(elements, arr_span)?;
            let elements = self.enforce_array_annotation(name, type_ann, elements, span)?;
            let declared = type_ann
                .map(|ann| annotation_to_ir_type(ann, span))
                .transpose()?;
            let elem_names = self.bind_let_array(name, elements, span);
            // Elements of a mutable array are rewritten in place under
            // the same emitted names (also from loop bodies that are
            // compiled once), so a per-element type is only trustworthy
            // when every write is forced to it: a declared `Bool[N]`.
            // Everything else stays untyped.
            if declared != Some(IrType::Bool) {
                for ename in &elem_names {
                    self.set_var_type(ename, None);
                }
            }
            // Mark as mutable so arr[i] = expr is allowed
            self.mark_mutable(name, declared);
            return Ok(());
        }

        // Compile value and emit Let node (same as immutable let for v0)
        let (compiled, inferred) = self.compile_expr_typed(value)?;
        let (compiled, ty) =
            self.enforce_scalar_annotation(name, type_ann, compiled, inferred, span)?;
        let declared = type_ann
            .map(|ann| annotation_to_ir_type(ann, span))
            .transpose()?;
        let ssa_name = self.fresh_ssa_name(name, 0);
        self.body.push(CircuitNode::Let {
            name: ssa_name.clone(),
            value: compiled,
            span: Some(SpanRange::from(span)),
        });
        self.set_var_type(&ssa_name, ty);
        // Register in env and mark as mutable with version 0
        self.declare(name, CompEnvValue::Scalar(ssa_name));
        self.mark_mutable(name, declared);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Assignment (desugared to SSA rebinding)
    // -----------------------------------------------------------------------

    pub(in crate::ast_lower) fn compile_assignment(
        &mut self,
        target: &Expr,
        value: &Expr,
        span: &Span,
    ) -> Result<(), ProveIrError> {
        // Array element assignment: arr[i] = expr → LetIndexed
        if let Expr::Index {
            object,
            index,
            span: idx_span,
            ..
        } = target
        {
            return self.compile_indexed_assignment(object, index, value, idx_span);
        }

        // Simple ident assignment: x = expr
        let name = match target {
            Expr::Ident { name, .. } => name.clone(),
            _ => {
                return Err(ProveIrError::UnsupportedOperation {
                    description: "only simple variable or array element assignment \
                         is supported in circuits"
                        .into(),
                    span: to_span(span),
                });
            }
        };

        // Check that the variable was declared with mut
        let version = self.ssa_versions.get(&name).copied().ok_or_else(|| {
            ProveIrError::UnsupportedOperation {
                description: format!(
                    "cannot assign to `{name}` — it was not declared with `mut` \
                     (use `mut {name} = ...` to declare a mutable variable)"
                ),
                span: to_span(span),
            }
        })?;

        // A `mut` array is only written by element: there is no array
        // value on the right-hand side to rebind the whole name to.
        if matches!(self.env.get(&name), Some(CompEnvValue::Array(_))) {
            return Err(ProveIrError::TypeMismatch {
                expected: "scalar".into(),
                got: "array".into(),
                span: to_span(span),
            });
        }

        // Increment version (checked to avoid panic on theoretical overflow)
        let new_version =
            version
                .checked_add(1)
                .ok_or_else(|| ProveIrError::UnsupportedOperation {
                    description: format!(
                        "SSA version overflow for `{name}` — too many reassignments"
                    ),
                    span: to_span(span),
                })?;
        self.ssa_versions.insert(name.clone(), new_version);

        // Compile the new value and hold it to the variable's declared type.
        let (mut compiled, mut ty) = self.compile_expr_typed(value)?;
        if let Some(declared) = self.mut_declared_types.get(&name).copied() {
            (compiled, ty) = self.enforce_declared_type(&name, declared, compiled, ty, span)?;
        }

        // Generate SSA name using $ separator (not valid in user identifiers).
        // A shadowing `mut` of the same source name restarts at version 0,
        // so the versioned name still goes through the uniqueness check.
        let ssa_name = self.fresh_ssa_name(&format!("{name}$v{new_version}"), 0);
        self.body.push(CircuitNode::Let {
            name: ssa_name.clone(),
            value: compiled,
            span: Some(SpanRange::from(span)),
        });
        self.set_var_type(&ssa_name, ty);

        // Update env to point to the new SSA name. This rebinds the
        // variable where it was declared — it is not a declaration, so
        // the update outlives any inner scope it happens in.
        self.rebind(&name, CompEnvValue::Scalar(ssa_name));
        Ok(())
    }

    /// Compile `arr[i] = expr` → `LetIndexed { array, index, value }`.
    pub(in crate::ast_lower) fn compile_indexed_assignment(
        &mut self,
        object: &Expr,
        index: &Expr,
        value: &Expr,
        span: &Span,
    ) -> Result<(), ProveIrError> {
        let array_name = match object {
            Expr::Ident { name, .. } => name.clone(),
            _ => {
                return Err(ProveIrError::UnsupportedOperation {
                    description: "indexed assignment requires an array identifier \
                         (e.g., arr[i] = expr)"
                        .into(),
                    span: to_span(span),
                });
            }
        };

        // Check the array exists and is an array
        if !matches!(
            self.env.get(array_name.as_str()),
            Some(CompEnvValue::Array(_))
        ) {
            return Err(ProveIrError::TypeMismatch {
                expected: "mutable array".into(),
                got: "scalar or undeclared".into(),
                span: to_span(span),
            });
        }

        // Check the array was declared with mut
        if !self.ssa_versions.contains_key(&array_name) {
            return Err(ProveIrError::UnsupportedOperation {
                description: format!(
                    "cannot assign to `{array_name}[..]` — array was not declared with `mut` \
                     (use `mut {array_name} = [...]` to declare a mutable array)"
                ),
                span: to_span(span),
            });
        }

        let compiled_index = self.compile_expr(index)?;
        let (mut compiled_value, value_ty) = self.compile_expr_typed(value)?;
        if let Some(declared) = self.mut_declared_types.get(&array_name).copied() {
            (compiled_value, _) = self.enforce_declared_type(
                &format!("{array_name}[..]"),
                declared,
                compiled_value,
                value_ty,
                span,
            )?;
        }

        // Written in place under the array's current emitted name. Inside
        // an `if` / `else` branch that name is the branch's private copy
        // (see `compile_if_expr`), so the write stays invisible to the
        // other branch and is merged by condition after the `if`.
        // A constant index names one slot, and the write rebinds it. Any
        // other index is only a constant once the enclosing rolled loops
        // are unrolled, so those must not stay rolled.
        if !self.is_static_index(&compiled_index) {
            self.dynamic_indexed_assignments += 1;
        }
        self.body.push(CircuitNode::LetIndexed {
            array: self.array_ssa_name(&array_name),
            index: compiled_index,
            value: compiled_value,
            span: Some(SpanRange::from(span)),
        });

        Ok(())
    }

    /// True iff `index` is a constant at lower time, and therefore at
    /// instantiation whether or not the enclosing loops stay rolled: a
    /// literal, the variable of a literal-range loop being unrolled
    /// here (a `Let` bound to a constant in front of each copy of the
    /// body), or `+` / `-` / `*` over those. That is a subset of what
    /// the instantiator's constant evaluator folds, so such a write
    /// always takes its const-index path. Anything else — the variable
    /// of a rolled loop above all — may reach it as a symbolic index.
    fn is_static_index(&self, index: &CircuitExpr) -> bool {
        match index {
            CircuitExpr::Const(_) => true,
            CircuitExpr::Var(name) => self.const_loop_vars.contains_key(name),
            CircuitExpr::BinOp {
                op: CircuitBinOp::Add | CircuitBinOp::Sub | CircuitBinOp::Mul,
                lhs,
                rhs,
            } => self.is_static_index(lhs) && self.is_static_index(rhs),
            _ => false,
        }
    }
}
