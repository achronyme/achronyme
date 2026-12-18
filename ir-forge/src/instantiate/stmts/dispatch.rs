use std::borrow::Cow;

use memory::{FieldBackend, FieldElement};
use rustc_hash::FxHashMap;

use super::super::utils::fe_to_usize;
use super::super::{CompFrame, InstEnvValue, Instantiator};
use crate::error::ProveIrError;
use crate::types::*;
use ir_core::{Instruction, SsaVar, Visibility};

impl<'a, F: FieldBackend> Instantiator<'a, F> {
    pub(in crate::instantiate) fn emit_node(
        &mut self,
        node: &'a CircuitNode,
    ) -> Result<(), ProveIrError> {
        if self.keeps_metadata() {
            // Set span context: all instructions emitted while processing this node
            // inherit the node's source span for source mapping.
            let prev_span = self.current_span.take();
            if let Some(span) = node.span() {
                self.current_span = Some(span.clone());
            }

            self.emit_node_inner(node)?;

            self.current_span = prev_span;
            Ok(())
        } else {
            self.emit_node_inner(node)
        }
    }

    fn emit_node_inner(&mut self, node: &'a CircuitNode) -> Result<(), ProveIrError> {
        match node {
            CircuitNode::Let { name, value, .. } => {
                // Output signals: don't create a new SSA var. Instead, evaluate
                // the expression and constrain the public wire to equal it.
                if let Some(pub_var) = self.output_pub_var(name) {
                    let v = self.emit_expr(value)?;
                    let result = self.fresh_var();
                    self.push_inst(Instruction::AssertEq {
                        result,
                        lhs: pub_var,
                        rhs: v,
                        message: None,
                    });
                    // env keeps pointing to pub_var (not shadowed)
                } else {
                    let v = self.emit_expr(value)?;
                    if self.keeps_metadata() {
                        let full = self.qualify_full_name(name);
                        self.set_name(v, full);
                    }
                    self.env_insert_local(Cow::Borrowed(name.as_str()), InstEnvValue::Scalar(v));
                }
            }
            CircuitNode::LetArray { name, elements, .. } => {
                let mut elem_vars = Vec::with_capacity(elements.len());
                for (i, elem) in elements.iter().enumerate() {
                    let v = self.emit_expr(elem)?;
                    let elem_name = super::super::utils::join_indexed(name, i);
                    if self.keeps_metadata() {
                        let full = self.qualify_full_name(&elem_name);
                        self.set_name(v, full);
                    }
                    self.env_insert_local(Cow::Owned(elem_name), InstEnvValue::Scalar(v));
                    elem_vars.push(v);
                }
                self.env_insert_local(Cow::Borrowed(name.as_str()), InstEnvValue::Array(elem_vars));
            }
            CircuitNode::AssertEq {
                lhs, rhs, message, ..
            } => {
                let l = self.emit_expr(lhs)?;
                let r = self.emit_expr(rhs)?;
                let v = self.fresh_var();
                self.push_inst(Instruction::AssertEq {
                    result: v,
                    lhs: l,
                    rhs: r,
                    message: message.clone(),
                });
            }
            CircuitNode::Assert { expr, message, .. } => {
                let operand = self.emit_expr(expr)?;
                // Lower Assert(x) → AssertEq(x, 1), sharing the cached
                // `Const(1)`.
                let one = self.emit_const(FieldElement::<F>::one());
                let v = self.fresh_var();
                self.push_inst(Instruction::AssertEq {
                    result: v,
                    lhs: operand,
                    rhs: one,
                    message: message.clone(),
                });
            }
            CircuitNode::For {
                var, range, body, ..
            } => {
                self.emit_for(var, range, body)?;
            }
            CircuitNode::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                // Compile-time-known conditions select exactly one branch.
                // Circomlib patterns like `ShR`'s `if (i+r >= n) { out <== 0 }
                // else { out <== in[i+r] }` rely on this — the untaken branch
                // would access out-of-bounds signal slots. When cond depends
                // on a runtime signal, fall back to emitting both branches
                // (downstream Mux handles selection at the value level).
                match self.eval_const_expr(cond) {
                    Ok(c) => {
                        let taken = if c.is_zero() { else_body } else { then_body };
                        for n in taken {
                            self.emit_node(n)?;
                        }
                    }
                    Err(_) => {
                        for n in then_body {
                            self.emit_node(n)?;
                        }
                        for n in else_body {
                            self.emit_node(n)?;
                        }
                    }
                }
            }
            CircuitNode::Expr { expr, .. } => {
                self.emit_expr(expr)?;
            }
            CircuitNode::Decompose {
                name,
                value,
                num_bits,
                ..
            } => {
                let operand = self.emit_expr(value)?;
                let result = self.fresh_var();
                let mut bit_vars = Vec::with_capacity(*num_bits as usize);
                for i in 0..*num_bits {
                    let bit_v = self.fresh_var();
                    let elem_name = super::super::utils::join_indexed(name, i as usize);
                    if self.keeps_metadata() {
                        let full = self.qualify_full_name(&elem_name);
                        self.set_name(bit_v, full);
                    }
                    self.env_insert_local(Cow::Owned(elem_name), InstEnvValue::Scalar(bit_v));
                    bit_vars.push(bit_v);
                }
                self.push_inst(Instruction::Decompose {
                    result,
                    bit_results: bit_vars.clone(),
                    operand,
                    num_bits: *num_bits,
                });
                for &b in &bit_vars {
                    self.proven_bool.insert(b);
                }
                self.env_insert_local(Cow::Borrowed(name.as_str()), InstEnvValue::Array(bit_vars));
            }
            CircuitNode::WitnessHint { name, .. } => {
                // Output signals: the public wire already exists; skip creating
                // a duplicate witness wire. The prover provides the value as a
                // public input.
                if self.output_pub_var(name).is_some() {
                    // env already has the public wire — nothing to do.
                } else {
                    // Witness hint: register as a witness input variable.
                    // The hint expression is NOT compiled to constraints.
                    // The actual value is provided externally by the prover
                    // (computed from the hint expression off-circuit).
                    let v = self.fresh_var();
                    let comp_id = self.active_comp_id();
                    if let Some(catalog) = self.slot_catalog.as_mut() {
                        let slot = catalog.alloc_local(comp_id, name);
                        self.sink.push_input_slot(v, slot, Visibility::Witness);
                    } else {
                        let full = self.qualify_full_name(name);
                        if self.keeps_metadata() {
                            self.set_name(v, full.clone());
                        }
                        self.push_inst(Instruction::Input {
                            result: v,
                            name: full,
                            visibility: Visibility::Witness,
                        });
                    }
                    self.env_insert_local(Cow::Borrowed(name.as_str()), InstEnvValue::Scalar(v));
                }
            }
            CircuitNode::WitnessArrayDecl { name, size, .. } => {
                let size = self.resolve_array_size(size)?;

                // A declared input array is already bound to its public
                // / witness wires. Re-declaring it at the root with a
                // different size would mint a second, private wire
                // family under the same element names — the declared
                // inputs would then appear in no constraint at all.
                if self.active_depth == 0 {
                    if let Some(&declared) = self.input_array_lens.get(name.as_str()) {
                        if declared != size {
                            return Err(ProveIrError::UnsupportedOperation {
                                description: format!(
                                    "signal array `{name}` is declared as a circuit input \
                                     with {declared} element(s) but the circuit body \
                                     declares it with {size}; the two must agree"
                                ),
                                span: self.current_span.clone().map(Box::new),
                            });
                        }
                    }
                }

                if let Some(InstEnvValue::Array(existing)) = self.env_get(name) {
                    if existing.len() == size {
                        return Ok(());
                    }
                }

                let mut elem_vars = Vec::with_capacity(size);
                // Fast slotted path when no element in this scope can collide
                // with a top-level public output (true for 100% of internal
                // component arrays and any non-output array).
                let can_batch_slot = self.slot_catalog.is_some()
                    && (self.output_pub_vars.is_empty()
                        || (self.active_depth > 0 && !self.has_dotted_output_pub));
                if can_batch_slot {
                    let comp_id = self.active_comp_id();
                    let mut fallback = Vec::new();
                    let batch_base = self.slot_catalog.as_mut().unwrap().alloc_array_range(
                        comp_id,
                        name,
                        size as u32,
                        &mut fallback,
                    );
                    if let Some(base) = batch_base {
                        for i in 0..size {
                            let v = self.fresh_var();
                            self.sink.push_input_slot(
                                v,
                                ir_core::SlotId(base + i as u32),
                                Visibility::Witness,
                            );
                            let elem_name = super::super::utils::join_indexed(name, i);
                            self.env_insert_local(Cow::Owned(elem_name), InstEnvValue::Scalar(v));
                            elem_vars.push(v);
                        }
                    } else {
                        for (i, &slot) in fallback.iter().enumerate() {
                            let v = self.fresh_var();
                            self.sink.push_input_slot(v, slot, Visibility::Witness);
                            let elem_name = super::super::utils::join_indexed(name, i);
                            self.env_insert_local(Cow::Owned(elem_name), InstEnvValue::Scalar(v));
                            elem_vars.push(v);
                        }
                    }
                } else {
                    for i in 0..size {
                        let elem_name = super::super::utils::join_indexed(name, i);
                        if let Some(pub_var) = self.output_pub_var(&elem_name) {
                            elem_vars.push(pub_var);
                        } else {
                            let v = self.fresh_var();
                            let comp_id = self.active_comp_id();
                            if let Some(catalog) = self.slot_catalog.as_mut() {
                                let slot = catalog.alloc_elem(comp_id, name, i as u32);
                                self.sink.push_input_slot(v, slot, Visibility::Witness);
                            } else {
                                let full = self.qualify_full_name(&elem_name);
                                if self.keeps_metadata() {
                                    self.set_name(v, full.clone());
                                }
                                self.push_inst(Instruction::Input {
                                    result: v,
                                    name: full,
                                    visibility: Visibility::Witness,
                                });
                            }
                            self.env_insert_local(Cow::Owned(elem_name), InstEnvValue::Scalar(v));
                            elem_vars.push(v);
                        }
                    }
                }
                self.env_insert_local(Cow::Borrowed(name.as_str()), InstEnvValue::Array(elem_vars));
            }
            CircuitNode::LetIndexed {
                array,
                index,
                value,
                ..
            } => {
                // Const-index fast path: linearized indices like
                // `i*2+j` after loop unroll fold here, plus literal
                // `arr[3]`. Resolves before any IR emission so the
                // const-index handlers below stay byte-identical.
                if let Ok(fe) = self.eval_const_expr(index) {
                    let idx = fe_to_usize(&fe, array)?;
                    self.emit_let_indexed_const(array, idx, value)?;
                } else {
                    // Symbolic index: emit a SymbolicIndexedEffect
                    // carrying the resolved `array_slots` snapshot for
                    // the walker to materialise per iteration.
                    let idx_var = self.emit_expr(index)?;
                    self.emit_let_indexed_symbolic(array, idx_var, value)?;
                }
            }
            CircuitNode::WitnessHintIndexed { array, index, .. } => {
                if let Ok(fe) = self.eval_const_expr(index) {
                    let idx = fe_to_usize(&fe, array)?;
                    self.emit_witness_hint_indexed_const(array, idx)?;
                } else {
                    let idx_var = self.emit_expr(index)?;
                    self.emit_witness_hint_indexed_symbolic(array, idx_var)?;
                }
            }
            CircuitNode::WitnessCall {
                output_bindings,
                input_signals,
                program_bytes,
                ..
            } => {
                // Artik witness-calculator call. Emit an
                // `Instruction::WitnessCall` carrying the bytecode +
                // input SsaVars + output SsaVars. The prover's
                // witness generator decodes + runs the Artik program
                // at witness-gen time, filling each output wire with
                // the value its slot writes.
                //
                // Output signals take precedence over the default
                // witness wire (same rule as `WitnessHint`): if a
                // binding name is already a public output wire, it
                // was pre-allocated in `self.output_pub_vars`. The
                // instruction writes directly into that wire so the
                // public-output channel receives the Artik result.
                let mut inputs: Vec<SsaVar> = Vec::with_capacity(input_signals.len());
                for expr in input_signals {
                    inputs.push(self.emit_expr(expr)?);
                }
                let mut outputs: Vec<SsaVar> = Vec::with_capacity(output_bindings.len());
                for name in output_bindings {
                    let v = if let Some(existing) = self.output_pub_var(name) {
                        existing
                    } else {
                        let fresh = self.fresh_var();
                        if self.keeps_metadata() {
                            let full = self.qualify_full_name(name);
                            self.set_name(fresh, full);
                        }
                        self.env_insert_local(
                            Cow::Borrowed(name.as_str()),
                            InstEnvValue::Scalar(fresh),
                        );
                        fresh
                    };
                    outputs.push(v);
                }
                self.push_inst(Instruction::WitnessCall(Box::new(
                    ir_core::WitnessCallBody {
                        outputs,
                        inputs,
                        program_bytes: program_bytes.clone(),
                    },
                )));
            }
            CircuitNode::ComponentCall {
                body_key,
                comp_name,
                param_subs,
                ..
            } => {
                // Zero-clone scoped component traversal: walk the shared
                // `&'a [CircuitNode]` body directly by reference under a
                // pushed `CompFrame`, keeping local signals in a small L1-hot
                // frame map and discarding grandchild frames on return.
                let body = self.component_bodies.get(body_key).ok_or_else(|| {
                    ProveIrError::UnsupportedOperation {
                        description: format!(
                            "ComponentCall references unknown body key `{body_key}`"
                        ),
                        span: None,
                    }
                })?;
                let parent_id = self.active_comp_id();
                let (full_prefix, comp_id) = if let Some(catalog) = self.slot_catalog.as_mut() {
                    let cid = catalog.get_or_create_child(parent_id, comp_name);
                    let fp = if self.has_dotted_output_pub {
                        self.qualify_full_name(comp_name)
                    } else {
                        String::new()
                    };
                    (fp, cid)
                } else {
                    (
                        self.qualify_full_name(comp_name),
                        ir_core::slot_catalog::ROOT_COMP,
                    )
                };
                let prev_depth = self.active_depth;
                debug_assert_eq!(prev_depth, self.comp_stack.len());
                self.comp_stack.push(CompFrame {
                    comp_name: comp_name.as_str(),
                    full_prefix,
                    comp_id,
                    param_subs: param_subs.as_slice(),
                    locals: FxHashMap::default(),
                    children: FxHashMap::default(),
                });
                self.active_depth = self.comp_stack.len();

                let mut res = Ok(());
                for n in body {
                    if let Err(e) = self.emit_node(n) {
                        res = Err(e);
                        break;
                    }
                }

                let finished = self.comp_stack.pop().expect("pushed frame present");
                self.active_depth = prev_depth;
                // Drop `finished.children` (grandchild frames are unreachable
                // from the parent in Circom), and attach `finished.locals` to
                // the parent's direct-children table for `comp.out` reads.
                drop(finished.children);
                if !finished.locals.is_empty() {
                    let parent_children = if self.active_depth == 0 {
                        &mut self.root_children
                    } else {
                        &mut self.comp_stack[self.active_depth - 1].children
                    };
                    parent_children.insert(finished.comp_name, finished.locals);
                }
                res?;
            }
        }
        Ok(())
    }
}
