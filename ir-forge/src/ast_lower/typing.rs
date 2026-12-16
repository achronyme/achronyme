//! Gradual typing on [`ProveIrCompiler`].
//!
//! Types are tracked per emitted SSA name in `var_types`; a missing
//! entry means *untyped*. The contract mirrors the removed legacy
//! lowering:
//!
//! - `Bool` is a subtype of `Field`.
//! - Annotating an explicitly `Field`-typed value as `Bool` is a
//!   compile error.
//! - Annotating an untyped value as `Bool` emits a 1-bit range check
//!   and the binding becomes `Bool`.
//! - A `Field` annotation never widens a `Bool`.

use achronyme_parser::ast::{Span, TypeAnnotation};
use memory::FieldBackend;

use super::helpers::{annotation_to_ir_type, to_span};
use super::ProveIrCompiler;
use crate::error::ProveIrError;
use crate::types::*;
use ir_core::IrType;

/// A compiled expression with its compile-time type (`None` = untyped).
pub(super) type TypedExpr = (CircuitExpr, Option<IrType>);

/// Type of a value selected from two alternatives: known only when
/// both sides agree.
pub(super) fn unify_types(a: Option<IrType>, b: Option<IrType>) -> Option<IrType> {
    match (a, b) {
        (Some(x), Some(y)) if x == y => Some(x),
        _ => None,
    }
}

/// Type a parameter binding gets from its argument's `inferred` type
/// and the `enforced` result of checking it against the annotation.
///
/// A parameter annotation is a contract on the argument, not a new
/// declaration: an untyped argument passed to a `Field` parameter stays
/// untyped inside the function. `fn f(x: Field) -> Bool { x }` therefore
/// range-checks an untyped argument (and rejects an explicitly `Field`
/// one) — the legacy lowering's behaviour.
pub(super) fn param_type(inferred: Option<IrType>, enforced: Option<IrType>) -> Option<IrType> {
    match (inferred, enforced) {
        (None, Some(IrType::Field)) => None,
        _ => enforced,
    }
}

impl<F: FieldBackend> ProveIrCompiler<F> {
    /// Record (or clear) the compile-time type of an emitted SSA name.
    pub(super) fn set_var_type(&mut self, ssa_name: &str, ty: Option<IrType>) {
        match ty {
            Some(t) => {
                self.var_types.insert(ssa_name.to_string(), t);
            }
            None => {
                self.var_types.remove(ssa_name);
            }
        }
    }

    /// Structural type of a compiled expression. `None` = untyped.
    ///
    /// Boolean literals compile to `Const(0|1)` and are typed by
    /// [`Self::compile_expr_typed`] before they reach this function, so
    /// a bare `Const` here is always a numeric literal.
    pub(super) fn infer_expr_type(&self, expr: &CircuitExpr) -> Option<IrType> {
        match expr {
            CircuitExpr::Var(name) | CircuitExpr::Input(name) => self.var_types.get(name).copied(),
            CircuitExpr::Const(_) => Some(IrType::Field),
            CircuitExpr::BinOp { .. }
            | CircuitExpr::IntDiv { .. }
            | CircuitExpr::IntMod { .. }
            | CircuitExpr::PoseidonHash { .. }
            | CircuitExpr::PoseidonMany(_) => Some(IrType::Field),
            CircuitExpr::UnaryOp { op, .. } => Some(match op {
                CircuitUnaryOp::Neg => IrType::Field,
                CircuitUnaryOp::Not => IrType::Bool,
            }),
            CircuitExpr::Comparison { .. } | CircuitExpr::BoolOp { .. } => Some(IrType::Bool),
            CircuitExpr::Mux {
                if_true, if_false, ..
            } => unify_types(
                self.infer_expr_type(if_true),
                self.infer_expr_type(if_false),
            ),
            // `x ^ 1` is `x` itself; every other power is a product.
            CircuitExpr::Pow { base, exp } => {
                if *exp == 1 {
                    self.infer_expr_type(base)
                } else {
                    Some(IrType::Field)
                }
            }
            CircuitExpr::RangeCheck { bits: 1, .. } => Some(IrType::Bool),
            CircuitExpr::Capture(_)
            | CircuitExpr::LoopVar(_)
            | CircuitExpr::RangeCheck { .. }
            | CircuitExpr::MerkleVerify { .. }
            | CircuitExpr::ArrayIndex { .. }
            | CircuitExpr::ArrayLen(_)
            | CircuitExpr::BitAnd { .. }
            | CircuitExpr::BitOr { .. }
            | CircuitExpr::BitXor { .. }
            | CircuitExpr::BitNot { .. }
            | CircuitExpr::ShiftR { .. }
            | CircuitExpr::ShiftL { .. } => None,
        }
    }

    /// Check `value` against a declared scalar type and return the
    /// expression to bind plus its resulting type.
    ///
    /// `what` names the annotated thing in the mismatch diagnostic.
    pub(super) fn enforce_declared_type(
        &self,
        what: &str,
        declared: IrType,
        value: CircuitExpr,
        inferred: Option<IrType>,
        span: &Span,
    ) -> Result<TypedExpr, ProveIrError> {
        match (declared, inferred) {
            (IrType::Bool, Some(IrType::Field)) => Err(ProveIrError::AnnotationMismatch {
                name: what.to_string(),
                declared: IrType::Bool.to_string(),
                inferred: IrType::Field.to_string(),
                span: to_span(span),
            }),
            // Untyped value declared Bool: constrain it to {0, 1}. The
            // range check evaluates to its operand, so binding the check
            // itself keeps the constraint attached to the value.
            (IrType::Bool, None) => Ok((
                CircuitExpr::RangeCheck {
                    value: Box::new(value),
                    bits: 1,
                },
                Some(IrType::Bool),
            )),
            (IrType::Bool, Some(IrType::Bool)) | (IrType::Field, Some(IrType::Bool)) => {
                Ok((value, Some(IrType::Bool)))
            }
            (IrType::Field, _) => Ok((value, Some(IrType::Field))),
        }
    }

    /// [`Self::enforce_declared_type`] driven by an optional scalar
    /// annotation; without one the value and its inferred type pass
    /// through. Rejects array annotations.
    pub(super) fn enforce_scalar_annotation(
        &self,
        what: &str,
        ann: Option<&TypeAnnotation>,
        value: CircuitExpr,
        inferred: Option<IrType>,
        span: &Span,
    ) -> Result<TypedExpr, ProveIrError> {
        let Some(ann) = ann else {
            return Ok((value, inferred));
        };
        if ann.is_array() {
            return Err(ProveIrError::TypeMismatch {
                expected: "scalar".into(),
                got: ann.to_string(),
                span: to_span(span),
            });
        }
        let declared = annotation_to_ir_type(ann, span)?;
        self.enforce_declared_type(what, declared, value, inferred, span)
    }

    /// [`Self::enforce_scalar_annotation`] for a function signature
    /// (parameter or return type). Functions are shared with VM code,
    /// where `Int` / `String` annotations are legitimate; those say
    /// nothing about a circuit value and are skipped rather than
    /// rejected.
    pub(super) fn enforce_signature_scalar_annotation(
        &self,
        what: &str,
        ann: Option<&TypeAnnotation>,
        value: CircuitExpr,
        inferred: Option<IrType>,
        span: &Span,
    ) -> Result<TypedExpr, ProveIrError> {
        let ann = ann.filter(|a| a.is_array() || a.base.is_circuit_type());
        self.enforce_scalar_annotation(what, ann, value, inferred, span)
    }

    /// Check an array value (`elements` with their inferred types)
    /// against an optional array annotation: shape, length, then each
    /// element. Returns the elements to bind and their types.
    pub(super) fn enforce_array_annotation(
        &self,
        what: &str,
        ann: Option<&TypeAnnotation>,
        elements: Vec<TypedExpr>,
        span: &Span,
    ) -> Result<Vec<TypedExpr>, ProveIrError> {
        let declared = ann.map(|a| annotation_to_ir_type(a, span)).transpose()?;
        self.enforce_array_shape(what, ann, declared, elements, span)
    }

    /// [`Self::enforce_array_annotation`] for a function signature: the
    /// shape and length are always checked, the element type only when
    /// it is a circuit type (see
    /// [`Self::enforce_signature_scalar_annotation`]).
    pub(super) fn enforce_signature_array_annotation(
        &self,
        what: &str,
        ann: Option<&TypeAnnotation>,
        elements: Vec<TypedExpr>,
        span: &Span,
    ) -> Result<Vec<TypedExpr>, ProveIrError> {
        let declared = ann
            .filter(|a| a.base.is_circuit_type())
            .map(|a| annotation_to_ir_type(a, span))
            .transpose()?;
        self.enforce_array_shape(what, ann, declared, elements, span)
    }

    fn enforce_array_shape(
        &self,
        what: &str,
        ann: Option<&TypeAnnotation>,
        declared: Option<IrType>,
        elements: Vec<TypedExpr>,
        span: &Span,
    ) -> Result<Vec<TypedExpr>, ProveIrError> {
        let Some(ann) = ann else {
            return Ok(elements);
        };
        let Some(expected) = ann.array_len() else {
            return Err(ProveIrError::TypeMismatch {
                expected: format!("{ann}[{}]", elements.len()),
                got: ann.to_string(),
                span: to_span(span),
            });
        };
        if elements.len() != expected {
            return Err(ProveIrError::ArrayLengthMismatch {
                expected,
                got: elements.len(),
                span: to_span(span),
            });
        }
        let Some(declared) = declared else {
            return Ok(elements);
        };
        elements
            .into_iter()
            .enumerate()
            .map(|(i, (value, inferred))| {
                self.enforce_declared_type(&format!("{what}[{i}]"), declared, value, inferred, span)
            })
            .collect()
    }
}
