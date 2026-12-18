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
                // Explicit public/witness inputs override any outer-scope
                // capture sharing the same ABI name (see note above):
                // `claim_input_name` clears `capture_elements` too, so
                // array element readers don't still resolve them as
                // `Capture`.
                self.claim_input_name(&decl.name);
                let elem_names = self.declare_array(&decl.name, &decl.name, size);
                for ename in &elem_names {
                    self.claim_input_name(ename);
                    self.set_var_type(ename, tracked_type);
                }
            } else {
                inputs.push(ProveInputDecl {
                    name: decl.name.clone(),
                    array_size: None,
                    ir_type,
                });
                self.claim_input_name(&decl.name);
                self.set_var_type(&decl.name, tracked_type);
                self.declare(&decl.name, CompEnvValue::Scalar(decl.name.clone()));
            }
        }
        Ok(())
    }

    /// Take `name` for an input: the instantiator binds inputs by their
    /// own name, whatever was emitted under it before. Reserving it
    /// also stops a later rolled `for` loop from reusing it for its
    /// variable (see `rolled_loop_var_name`), and the name no longer
    /// reads as an outer-scope capture.
    fn claim_input_name(&mut self, name: &str) {
        self.reserve_name(name);
        if self.capture_elements.contains(name) {
            std::sync::Arc::make_mut(&mut self.capture_elements).remove(name);
        }
    }
}
