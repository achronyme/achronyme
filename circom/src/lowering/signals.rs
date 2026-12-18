//! Signal lowering: Circom signal declarations → ProveIR input declarations.
//!
//! Maps Circom's signal system to ProveIR's public/witness input model:
//! - `signal input x`  → public or witness (determined by `component main {public [...]}`)
//! - `signal output x` → public output (represented as let-binding + assert)
//! - `signal x`        → intermediate (local let-binding, not an input)
//!
//! Array signals (`signal input x[N]`) map to `ProveInputDecl` with `ArraySize`.

use std::collections::{HashMap, HashSet};

use ir::types::IrType;
use ir_forge::types::{ArraySize, FieldConst, ProveInputDecl};

use crate::ast::{Expr, MainComponent, SignalType, Stmt, TemplateDef};

use super::error::LoweringError;
use super::utils::const_eval_u64;

pub mod shapes;

pub use shapes::{compute_signal_shapes, DimShape, SignalShape, SignalShapes};

/// Collected signal declarations from a template, categorized by role.
#[derive(Debug)]
pub struct SignalLayout {
    /// Signals declared as `signal input` that are in the main component's
    /// `{public [...]}` list → ProveIR public inputs.
    pub public_inputs: Vec<ProveInputDecl>,
    /// Signals declared as `signal input` that are NOT in the public list
    /// → ProveIR witness inputs.
    pub witness_inputs: Vec<ProveInputDecl>,
    /// Signals declared as `signal output` → will become let-bindings with
    /// public output semantics.
    pub outputs: Vec<OutputSignal>,
    /// Signals declared as `signal` (intermediate) → local let-bindings.
    pub intermediates: Vec<IntermediateSignal>,
}

/// An output signal to be lowered as a let-binding.
#[derive(Debug)]
pub struct OutputSignal {
    pub name: String,
    /// The dimensions that resolved to a literal at the declaration.
    pub dimensions: Vec<u64>,
    /// Flattened size of the public output wire family: `None` for a
    /// scalar, exactly like an input signal's `ProveInputDecl`.
    pub array_size: Option<ArraySize>,
}

impl OutputSignal {
    /// Convert to a `ProveInputDecl` for use as a public output wire.
    pub fn to_input_decl(&self) -> ProveInputDecl {
        ProveInputDecl {
            name: self.name.clone(),
            array_size: self.array_size.clone(),
            ir_type: IrType::Field,
        }
    }
}

/// An intermediate signal to be lowered as a local let-binding.
#[derive(Debug)]
pub struct IntermediateSignal {
    pub name: String,
    pub dimensions: Vec<u64>,
}

/// Extract signal layout from a template, using the main component's public
/// signal list to distinguish public vs witness inputs.
///
/// Thin wrapper over [`extract_signal_layout_with_captures`] that
/// derives captures and the public-signals list from the main
/// component's AST, and evaluates the signal shapes with `known_vars`
/// as additional known values. Test entry point; the lowering pipeline
/// computes the shapes once and uses the captures version directly.
pub fn extract_signal_layout(
    template: &TemplateDef,
    main: Option<&MainComponent>,
    known_vars: &HashMap<String, FieldConst>,
) -> Result<SignalLayout, LoweringError> {
    let captures: HashMap<String, FieldConst> = template
        .params
        .iter()
        .enumerate()
        .filter_map(|(i, param)| {
            main.and_then(|m| m.template_args.get(i))
                .and_then(const_eval_u64)
                .map(|val| (param.clone(), FieldConst::from_u64(val)))
        })
        .collect();
    let public_signals: Vec<String> = main.map(|m| m.public_signals.clone()).unwrap_or_default();
    let mut params = captures.clone();
    for (name, &val) in known_vars {
        params.insert(name.clone(), val);
    }
    let shapes = compute_signal_shapes(
        &template.body.stmts,
        &template.params,
        &params,
        &HashMap::new(),
        &HashMap::new(),
    );
    extract_signal_layout_with_captures(template, &captures, &public_signals, &shapes)
}

/// Build the signal layout of a template from its signal shapes.
///
/// `shapes` must come from [`compute_signal_shapes`] over this
/// template's body: every size here is the one the dimension
/// expressions evaluate to **at the `signal` statement**, which is the
/// same value the body lowering sees. `captures` are the template
/// parameter values known in this lowering — a dimension is only ever
/// left symbolic (`ArraySize::Capture`) for a parameter that has none.
///
/// This is the library-mode entry point used by
/// [`super::template::lower_template_with_captures`]. Callers pass
/// resolved `FieldConst` values directly so there's no need to
/// synthesize a fake AST just to thread captures through.
pub fn extract_signal_layout_with_captures(
    template: &TemplateDef,
    captures: &HashMap<String, FieldConst>,
    public_signals: &[String],
    shapes: &SignalShapes,
) -> Result<SignalLayout, LoweringError> {
    let public_set: HashSet<&str> = public_signals.iter().map(|s| s.as_str()).collect();

    let template_params: HashSet<String> = template.params.iter().cloned().collect();

    let mut layout = SignalLayout {
        public_inputs: Vec::new(),
        witness_inputs: Vec::new(),
        outputs: Vec::new(),
        intermediates: Vec::new(),
    };

    for shape in shapes.decls() {
        let dimensions = resolve_layout_dimensions(shape, &template_params, captures)?;
        let dim_literals: Vec<u64> = dimensions
            .iter()
            .filter_map(|d| match d {
                ResolvedDim::Literal(n) => Some(*n),
                ResolvedDim::Capture(_) => None,
            })
            .collect();

        match shape.signal_type {
            SignalType::Input => {
                let input_decl = make_input_decl(&shape.name, &dimensions);
                if public_set.contains(shape.name.as_str()) {
                    layout.public_inputs.push(input_decl);
                } else {
                    layout.witness_inputs.push(input_decl);
                }
            }
            SignalType::Output => {
                layout.outputs.push(OutputSignal {
                    name: shape.name.clone(),
                    dimensions: dim_literals,
                    array_size: dims_to_array_size(&dimensions),
                });
            }
            SignalType::Intermediate => {
                layout.intermediates.push(IntermediateSignal {
                    name: shape.name.clone(),
                    dimensions: dim_literals,
                });
            }
        }
    }

    Ok(layout)
}

/// A resolved dimension: either a literal or a template parameter name.
#[derive(Debug)]
enum ResolvedDim {
    Literal(u64),
    Capture(String),
}

/// Turn a signal's shape into layout dimensions.
///
/// - [`DimShape::Known`] → a literal.
/// - [`DimShape::Deferred`] (some template parameter has no value in
///   this lowering): an expression over template parameters is kept
///   symbolic as a capture; anything else is an error.
/// - [`DimShape::Unresolved`] → an error. Every parameter is known and
///   the dimension still is not a compile-time constant at the
///   declaration; there is no sound size to assume.
fn resolve_layout_dimensions(
    shape: &SignalShape,
    template_params: &HashSet<String>,
    captures: &HashMap<String, FieldConst>,
) -> Result<Vec<ResolvedDim>, LoweringError> {
    let mut result = Vec::with_capacity(shape.dims.len());
    // Driven by `dims` alone: zipping with `dim_exprs` would silently
    // drop every dimension past the shorter of the two and hand back a
    // *scalar* layout for a signal that has dimensions.
    for (pos, dim) in shape.dims.iter().enumerate() {
        match dim {
            DimShape::Known(n) => result.push(ResolvedDim::Literal(*n)),
            DimShape::Unresolved => return Err(unresolved_dimension_error(shape, pos)),
            DimShape::Deferred => {
                let Some(expr) = shape.dim_exprs.get(pos) else {
                    return Err(LoweringError::new(
                        "signal array dimension must be a compile-time constant or \
                         template parameter",
                        &shape.span,
                    ));
                };
                if let Expr::Ident { name, .. } = expr {
                    if template_params.contains(name) {
                        if captures.contains_key(name) {
                            // Value exists but did not evaluate to a
                            // `u64` — invalid for a dimension.
                            return Err(LoweringError::new(
                                format!("signal array dimension `{name}` value exceeds u64 range"),
                                &shape.span,
                            ));
                        }
                        result.push(ResolvedDim::Capture(name.clone()));
                        continue;
                    }
                    return Err(LoweringError::new(
                        format!(
                            "signal array dimension `{name}` is not a compile-time constant \
                             or template parameter"
                        ),
                        &shape.span,
                    ));
                }
                // Expression with unknown params — valid only if every
                // variable in it is a template parameter. Stored as the
                // first unknown param (best effort — works for simple
                // cases).
                let unknown_param = expr_uses_only_params(expr, template_params)
                    .then(|| find_first_param(expr, template_params))
                    .flatten();
                match unknown_param {
                    Some(name) => result.push(ResolvedDim::Capture(name)),
                    None => {
                        return Err(LoweringError::new(
                            "signal array dimension must be a compile-time constant or \
                             template parameter",
                            &shape.span,
                        ));
                    }
                }
            }
        }
    }
    // The flattened size is `prod(dims)`: reject a product that does
    // not fit `usize` here, once, so no consumer has to multiply
    // unchecked.
    let mut total: usize = 1;
    for dim in &result {
        if let ResolvedDim::Literal(n) = dim {
            total = usize::try_from(*n)
                .ok()
                .and_then(|n| total.checked_mul(n))
                .ok_or_else(|| {
                    LoweringError::with_code(
                        format!(
                            "signal array `{}` is too large: the product of its \
                             dimensions overflows the addressable size",
                            shape.name
                        ),
                        "E214",
                        &shape.span,
                    )
                })?;
        }
    }
    Ok(result)
}

/// The error for a signal dimension that is not a compile-time
/// constant at its declaration even though every template parameter is
/// known.
///
/// `pos` is the index of the offending dimension in `shape.dims`.
pub(super) fn unresolved_dimension_error(shape: &SignalShape, pos: usize) -> LoweringError {
    let what = match shape.dim_exprs.get(pos) {
        Some(Expr::Ident { name, .. }) => format!("`{name}`"),
        _ => "expression".to_string(),
    };
    LoweringError::with_code(
        format!(
            "dimension {what} of signal `{}` is not a compile-time constant at the \
             signal declaration; a signal array must be sized by constants, template \
             parameters, or `var`s whose value is known at compile time when the \
             `signal` statement is reached",
            shape.name
        ),
        "E214",
        shape.dim_span(pos),
    )
}

/// Check if an expression only references template parameters (no unknown vars).
fn expr_uses_only_params(expr: &Expr, params: &HashSet<String>) -> bool {
    match expr {
        Expr::Number { .. } | Expr::HexNumber { .. } => true,
        Expr::Ident { name, .. } => params.contains(name),
        Expr::BinOp { lhs, rhs, .. } => {
            expr_uses_only_params(lhs, params) && expr_uses_only_params(rhs, params)
        }
        Expr::UnaryOp { operand, .. } => expr_uses_only_params(operand, params),
        _ => false,
    }
}

/// Find the first template parameter referenced in an expression.
fn find_first_param(expr: &Expr, params: &HashSet<String>) -> Option<String> {
    match expr {
        Expr::Ident { name, .. } if params.contains(name) => Some(name.clone()),
        Expr::BinOp { lhs, rhs, .. } => {
            find_first_param(lhs, params).or_else(|| find_first_param(rhs, params))
        }
        Expr::UnaryOp { operand, .. } => find_first_param(operand, params),
        _ => None,
    }
}

/// Convert resolved dimensions to an `ArraySize`.
fn dims_to_array_size(dims: &[ResolvedDim]) -> Option<ArraySize> {
    match dims.len() {
        0 => None,
        1 => match &dims[0] {
            ResolvedDim::Literal(n) => Some(ArraySize::Literal(
                usize::try_from(*n).unwrap_or(usize::MAX),
            )),
            ResolvedDim::Capture(name) => Some(ArraySize::Capture(name.clone())),
        },
        _ => {
            // Multi-dimensional: flatten if all literal.
            // The product was already checked to fit `usize` when the
            // dimensions were resolved (`resolve_layout_dimensions`).
            let mut total: usize = 1;
            for d in dims {
                match d {
                    ResolvedDim::Literal(n) => {
                        total = total.saturating_mul(usize::try_from(*n).unwrap_or(usize::MAX));
                    }
                    ResolvedDim::Capture(name) => {
                        return Some(ArraySize::Capture(name.clone()));
                    }
                }
            }
            Some(ArraySize::Literal(total))
        }
    }
}

/// Create a `ProveInputDecl` from a signal name and resolved dimensions.
fn make_input_decl(name: &str, dims: &[ResolvedDim]) -> ProveInputDecl {
    ProveInputDecl {
        name: name.to_string(),
        array_size: dims_to_array_size(dims),
        ir_type: IrType::Field,
    }
}

/// Collect all signal names declared in a template body (non-recursive, top-level only).
pub fn collect_signal_names(stmts: &[Stmt]) -> Vec<(String, SignalType)> {
    let mut names = Vec::new();
    collect_signals_recursive(stmts, &mut names);
    names
}

fn collect_signals_recursive(stmts: &[Stmt], names: &mut Vec<(String, SignalType)>) {
    for stmt in stmts {
        match stmt {
            Stmt::SignalDecl {
                signal_type,
                declarations,
                ..
            } => {
                for decl in declarations {
                    names.push((decl.name.clone(), *signal_type));
                }
            }
            Stmt::IfElse {
                then_body,
                else_body,
                ..
            } => {
                collect_signals_recursive(&then_body.stmts, names);
                if let Some(else_branch) = else_body {
                    match else_branch {
                        crate::ast::ElseBranch::Block(block) => {
                            collect_signals_recursive(&block.stmts, names);
                        }
                        crate::ast::ElseBranch::IfElse(if_stmt) => {
                            collect_signals_recursive(&[*if_stmt.clone()], names);
                        }
                    }
                }
            }
            Stmt::For { body, .. } | Stmt::While { body, .. } => {
                collect_signals_recursive(&body.stmts, names);
            }
            Stmt::Block(block) => {
                collect_signals_recursive(&block.stmts, names);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
