use achronyme_parser::ast::*;
use memory::FieldBackend;

use super::super::helpers::{annotation_to_ir_type, to_span};
use super::super::{CompEnvValue, ProveIrCompiler};
use crate::error::ProveIrError;
use crate::types::*;
use ir_core::IrType;

impl<F: FieldBackend> ProveIrCompiler<F> {
    pub(in crate::ast_lower) fn compile_public_decl(
        &mut self,
        names: &[InputDecl],
        span: &Span,
    ) -> Result<(), ProveIrError> {
        self.compile_input_decl(names, span, true)
    }

    pub(in crate::ast_lower) fn compile_witness_decl(
        &mut self,
        names: &[InputDecl],
        span: &Span,
    ) -> Result<(), ProveIrError> {
        self.compile_input_decl(names, span, false)
    }

    /// Shared implementation for public/witness input declarations.
    pub(in crate::ast_lower) fn compile_input_decl(
        &mut self,
        names: &[InputDecl],
        span: &Span,
        is_public: bool,
    ) -> Result<(), ProveIrError> {
        for decl in names {
            // Check for duplicate declarations across both public and witness inputs.
            // We check the input lists directly (not self.env) because env also
            // contains captures from the outer scope, which are legitimately
            // "overridden" by an explicit public/witness declaration.
            let already_declared = self
                .public_inputs
                .iter()
                .chain(self.witness_inputs.iter())
                .any(|d| d.name == decl.name);
            if already_declared {
                return Err(ProveIrError::DuplicateInput {
                    name: decl.name.clone(),
                    span: to_span(span),
                });
            }

            // An array input `a[n]` is flattened to the element names
            // `a_0 .. a_{n-1}`. A scalar input that is itself named
            // `a_i` (or an array whose base name is) would share that
            // name: the later binding silently replaces the earlier
            // one and one of the two inputs is left unconstrained.
            // Reject the pair, whichever is declared first.
            let registered = match decl.array_size {
                Some(size) => self.input_flat_names.declare_array(&decl.name, size),
                None => self.input_flat_names.declare_scalar(&decl.name),
            };
            if let Err(collision) = registered {
                return Err(ProveIrError::InputNameCollision {
                    collision,
                    span: to_span(span),
                });
            }

            let ir_type = match decl.type_ann.as_ref() {
                Some(ann) => annotation_to_ir_type(ann, span)?,
                None => IrType::Field,
            };

            // Gradual typing: only a base type written in the source
            // (`: Field`, `: Bool`, `Public Field`) makes the input typed
            // at compile time. An unannotated input — including a circuit
            // parameter declared as bare `Public` / `Witness` — stays
            // untyped, even though its `ProveInputDecl` still says Field.
            let tracked_type = decl
                .type_ann
                .as_ref()
                .filter(|ann| ann.base_explicit)
                .map(|_| ir_type);

            let inputs = if is_public {
                &mut self.public_inputs
            } else {
                &mut self.witness_inputs
            };

            if let Some(size) = decl.array_size {
                inputs.push(ProveInputDecl {
                    name: decl.name.clone(),
                    array_size: Some(ArraySize::Literal(size)),
                    ir_type,
                });
                // Explicit public/witness array inputs override any outer-scope
                // array capture sharing the same ABI name: clear the array's
                // elements from `capture_elements` so readers don't still
                // resolve them as `Capture`.
                self.overridden_outer_arrays.insert(decl.name.clone());
                self.claim_input_name(&decl.name, true);
                let elem_names: Vec<String> =
                    (0..size).map(|i| format!("{}_{i}", decl.name)).collect();
                for ename in &elem_names {
                    self.claim_input_name(ename, true);
                    self.set_var_type(ename, tracked_type);
                    // Preserve any outer scalar capture `arr_0` in `self.env`
                    // instead of silently overwriting it with `Scalar("arr_0")`:
                    // `arr[0]` still resolves through `resolve_array_element` to
                    // `Var("arr_0")` (since `claim_input_name` cleared it from
                    // `capture_elements`), while a direct read of bare `arr_0`
                    // hits `CompEnvValue::Capture("arr_0")` and is caught by the
                    // flat-name collision check instead of aliasing `arr[0]`.
                    if !matches!(self.env.get(ename), Some(CompEnvValue::Capture(_))) {
                        self.declare(ename, CompEnvValue::Scalar(ename.clone()));
                    }
                }
                self.declare(&decl.name, CompEnvValue::Array(elem_names));
            } else {
                inputs.push(ProveInputDecl {
                    name: decl.name.clone(),
                    array_size: None,
                    ir_type,
                });
                // A scalar input like `public arr_0` must NOT silently strip
                // `arr_0` from `capture_elements`: if an outer array `arr` is
                // also captured in this block, `arr[0]` must still record the
                // array capture so the flat-name collision check rejects the
                // ambiguous block instead of aliasing `arr[0]` to `arr_0`.
                self.claim_input_name(&decl.name, false);
                self.set_var_type(&decl.name, tracked_type);
                self.declare(&decl.name, CompEnvValue::Scalar(decl.name.clone()));
            }
        }
        Ok(())
    }

    /// Take `name` for an input: the instantiator binds inputs by their
    /// own name, whatever was emitted under it before. Reserving it
    /// also stops a later rolled `for` loop from reusing it for its
    /// variable (see `rolled_loop_var_name`).
    fn claim_input_name(&mut self, name: &str, clear_array_capture_elem: bool) {
        self.reserve_name(name);
        if clear_array_capture_elem && self.capture_elements.contains(name) {
            std::sync::Arc::make_mut(&mut self.capture_elements).remove(name);
        }
    }
}
