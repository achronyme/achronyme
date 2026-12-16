//! Binary, unary, and constant-extraction helpers.
//!
//! - `compile_binop` — top-level dispatch on `BinOp` (arith,
//!   comparison, boolean, mod-rejection, pow).
//! - `compile_arith_binop` / `compile_comparison` / `compile_bool_binop`
//!   — per-category builders that compile both operands and wrap them
//!   in the matching `CircuitExpr` constructor.
//! - `compile_pow` — extracts the exponent as a constant `u64` and
//!   emits `CircuitExpr::Pow`.
//! - `extract_const_u64` — shared constant-folder used by exponents,
//!   range-check widths, etc.
//! - `compile_unary` — neg/not lowering with `--x`/`!!x` cancellation.

use achronyme_parser::ast::*;
use memory::FieldBackend;

use super::super::helpers::to_span;
use super::super::ProveIrCompiler;
use crate::error::ProveIrError;
use crate::types::*;
use ir_core::IrType;

impl<F: FieldBackend> ProveIrCompiler<F> {
    pub(super) fn compile_binop(
        &mut self,
        op: &BinOp,
        lhs: &Expr,
        rhs: &Expr,
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        match op {
            // Arithmetic → CircuitBinOp
            BinOp::Add => self.compile_arith_binop(CircuitBinOp::Add, lhs, rhs),
            BinOp::Sub => self.compile_arith_binop(CircuitBinOp::Sub, lhs, rhs),
            BinOp::Mul => self.compile_arith_binop(CircuitBinOp::Mul, lhs, rhs),
            BinOp::Div => self.compile_arith_binop(CircuitBinOp::Div, lhs, rhs),

            // Comparisons → CircuitCmpOp
            BinOp::Eq => self.compile_comparison(CircuitCmpOp::Eq, lhs, rhs),
            BinOp::Neq => self.compile_comparison(CircuitCmpOp::Neq, lhs, rhs),
            BinOp::Lt => self.compile_comparison(CircuitCmpOp::Lt, lhs, rhs),
            BinOp::Le => self.compile_comparison(CircuitCmpOp::Le, lhs, rhs),
            BinOp::Gt => self.compile_comparison(CircuitCmpOp::Gt, lhs, rhs),
            BinOp::Ge => self.compile_comparison(CircuitCmpOp::Ge, lhs, rhs),

            // Boolean → CircuitBoolOp
            BinOp::And => self.compile_bool_binop(CircuitBoolOp::And, lhs, rhs),
            BinOp::Or => self.compile_bool_binop(CircuitBoolOp::Or, lhs, rhs),

            // Mod → error
            BinOp::Mod => Err(ProveIrError::UnsupportedOperation {
                description: "modulo (%) is not supported in circuits \
                              (no efficient field arithmetic equivalent — use range_check)"
                    .into(),
                span: to_span(span),
            }),

            // Pow → CircuitExpr::Pow (exponent must be a constant)
            BinOp::Pow => self.compile_pow(lhs, rhs, span),
        }
    }

    pub(super) fn compile_arith_binop(
        &mut self,
        op: CircuitBinOp,
        lhs: &Expr,
        rhs: &Expr,
    ) -> Result<CircuitExpr, ProveIrError> {
        let l = self.compile_expr(lhs)?;
        let r = self.compile_expr(rhs)?;
        Ok(CircuitExpr::BinOp {
            op,
            lhs: Box::new(l),
            rhs: Box::new(r),
        })
    }

    pub(super) fn compile_comparison(
        &mut self,
        op: CircuitCmpOp,
        lhs: &Expr,
        rhs: &Expr,
    ) -> Result<CircuitExpr, ProveIrError> {
        let l = self.compile_expr(lhs)?;
        let r = self.compile_expr(rhs)?;
        Ok(CircuitExpr::Comparison {
            op,
            lhs: Box::new(l),
            rhs: Box::new(r),
        })
    }

    pub(super) fn compile_bool_binop(
        &mut self,
        op: CircuitBoolOp,
        lhs: &Expr,
        rhs: &Expr,
    ) -> Result<CircuitExpr, ProveIrError> {
        let l = self.compile_expr(lhs)?;
        let r = self.compile_expr(rhs)?;
        Ok(CircuitExpr::BoolOp {
            op,
            lhs: Box::new(l),
            rhs: Box::new(r),
        })
    }

    pub(super) fn compile_pow(
        &mut self,
        base_expr: &Expr,
        exp_expr: &Expr,
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        let base = self.compile_expr(base_expr)?;
        let exp = self.extract_const_u64(exp_expr, span)?;
        Ok(CircuitExpr::Pow {
            base: Box::new(base),
            exp,
        })
    }

    /// Try to extract a constant u64 from an expression (for exponents, range_check bits, etc.)
    pub(in crate::ast_lower) fn extract_const_u64(
        &self,
        expr: &Expr,
        span: &Span,
    ) -> Result<u64, ProveIrError> {
        match expr {
            Expr::Number { value, .. } => {
                let n: u64 = value
                    .parse()
                    .map_err(|_| ProveIrError::UnsupportedOperation {
                        description: format!(
                            "expected a non-negative integer constant, got `{value}`"
                        ),
                        span: to_span(span),
                    })?;
                Ok(n)
            }
            _ => Err(ProveIrError::UnsupportedOperation {
                description: "exponent must be a constant integer in circuits \
                     (x^n is unrolled to n multiplications at compile time)"
                    .into(),
                span: to_span(span),
            }),
        }
    }

    pub(super) fn compile_unary(
        &mut self,
        op: &UnaryOp,
        operand: &Expr,
        span: &Span,
    ) -> Result<CircuitExpr, ProveIrError> {
        // Double negation cancellation: --x → x.
        // Do NOT cancel !!x → x: `!x` constrains x ∈ {0, 1} in circuits,
        // so stripping `!!` would silently drop boolean enforcement on `x`.
        if matches!(op, UnaryOp::Neg) {
            if let Expr::UnaryOp {
                op: inner_op,
                operand: inner_operand,
                ..
            } = operand
            {
                if inner_op == op {
                    return self.compile_expr(inner_operand);
                }
            }
        }

        let (inner, inner_ty) = self.compile_expr_typed(operand)?;
        let circuit_op = match op {
            UnaryOp::Neg => CircuitUnaryOp::Neg,
            UnaryOp::Not => {
                // `!` is only defined on booleans. An untyped operand is
                // accepted (the instantiator constrains it); an operand
                // explicitly typed Field is a type error. A literal is
                // exempt: its value is known, so the instantiator accepts
                // or rejects it exactly (`!1` is fine, `!2` is
                // unsatisfiable).
                let is_literal = matches!(operand, Expr::Number { .. } | Expr::FieldLit { .. });
                if inner_ty == Some(IrType::Field) && !is_literal {
                    return Err(ProveIrError::AnnotationMismatch {
                        name: "!operand".into(),
                        declared: IrType::Bool.to_string(),
                        inferred: IrType::Field.to_string(),
                        span: to_span(span),
                    });
                }
                CircuitUnaryOp::Not
            }
        };
        Ok(CircuitExpr::UnaryOp {
            op: circuit_op,
            operand: Box::new(inner),
        })
    }
}
