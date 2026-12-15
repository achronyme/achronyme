use super::counters::record_r1cs_kind_profile;
use super::*;
use crate::r1cs_gadgets::one_minus_var;

/// Returns `true` iff `lc` is canonically zero (`[]` or `[(_, 0)]`), the
/// zero-fill-in `Mul + AssertEq(m, 0)` case accounting for 98.45% of all
/// degree-1 rows while keeping post-O1 pivot counts and constraint density
/// identical to the uncollapsed system.
#[inline]
fn is_zero_rhs<F: FieldBackend>(lc: &LinearCombination<F>) -> bool {
    match lc.terms() {
        [] => true,
        [(_, coeff)] => coeff.is_zero(),
        _ => false,
    }
}

impl<F: FieldBackend> constraints::ConstraintBackend<F> for R1CSCompiler<F> {
    type Error = R1CSError;

    fn compile_instruction(
        &mut self,
        ir_idx: usize,
        inst: &IrInstruction<F>,
    ) -> Result<(), R1CSError>
    where
        F: PoseidonParamsProvider,
    {
        if self.pending_mul.is_some() && !matches!(inst, IrInstruction::AssertEq { .. }) {
            self.flush_pending_mul();
        }
        let constraints_before = self.cs.num_constraints();

        match inst {
            IrInstruction::Const { result, value } => {
                self.cache_lc(*result, LinearCombination::from_constant(*value));
            }
            IrInstruction::Input {
                result,
                name,
                visibility,
            } => {
                let var = match visibility {
                    IrVisibility::Public => {
                        let v = self.cs.alloc_input();
                        if self.track_input_metadata {
                            if self.compact_input_bindings {
                                self.compact_input_names.extend_from_slice(name.as_bytes());
                                let end = u32::try_from(self.compact_input_names.len())
                                    .expect("compact input-name arena exceeded 4 GiB");
                                let raw_var = u32::try_from(v.index())
                                    .expect("wire index exceeded 31-bit compact limit");
                                assert!(
                                    raw_var & (1u32 << 31) == 0,
                                    "wire index exceeded 31-bit compact limit"
                                );
                                self.compact_input_records
                                    .push((end, raw_var | (1u32 << 31)));
                                self.compact_pub_count += 1;
                            } else {
                                self.bindings.insert(name.clone(), v);
                                self.public_inputs.push(name.clone());
                            }
                        }
                        v
                    }
                    IrVisibility::Witness => {
                        let v = self.cs.alloc_witness();
                        if self.track_input_metadata {
                            if self.compact_input_bindings {
                                self.compact_input_names.extend_from_slice(name.as_bytes());
                                let end = u32::try_from(self.compact_input_names.len())
                                    .expect("compact input-name arena exceeded 4 GiB");
                                let raw_var = u32::try_from(v.index())
                                    .expect("wire index exceeded 31-bit compact limit");
                                assert!(
                                    raw_var & (1u32 << 31) == 0,
                                    "wire index exceeded 31-bit compact limit"
                                );
                                self.compact_input_records.push((end, raw_var));
                                self.compact_wit_count += 1;
                            } else {
                                self.bindings.insert(name.clone(), v);
                                self.witnesses.push(name.clone());
                            }
                        }
                        v
                    }
                };
                self.cache_lc(*result, LinearCombination::from_variable(var));
                if matches!(visibility, IrVisibility::Witness) && !self.track_input_metadata {
                    self.fresh_unconstrained_ssa.insert(*result);
                }
            }
            IrInstruction::Add { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let out = self.auto_materialize(a + b);
                self.cache_lc(*result, out);
            }
            IrInstruction::Sub { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let out = self.auto_materialize(a - b);
                self.cache_lc(*result, out);
            }
            IrInstruction::Neg { result, operand } => {
                let lc = self.lookup_lc(operand)?;
                self.cache_lc(*result, lc * FieldElement::<F>::one().neg());
            }
            IrInstruction::Mul { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                if self.peephole_mul_assert_eq
                    && !self.direct_linear_mul
                    && !self.track_constraint_origins
                {
                    self.multiply_lcs_deferred(*result, &a, &b);
                } else {
                    let out = self.multiply_lcs(&a, &b);
                    self.cache_lc(*result, out);
                }
            }
            IrInstruction::Div { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let out = self.divide_lcs(&a, &b)?;
                self.cache_lc(*result, out);
            }
            IrInstruction::Mux {
                result,
                cond,
                if_true,
                if_false,
            } => {
                let cond_lc = self.lookup_lc(cond)?;
                let then_lc = self.lookup_lc(if_true)?;
                let else_lc = self.lookup_lc(if_false)?;

                // Skip boolean enforcement if cond is proven boolean or already enforced
                if !self.proven_boolean.contains(*cond) && self.bool_enforced.insert(*cond) {
                    BC_MUX_COND.fetch_add(1, Ordering::Relaxed);
                    let one = LinearCombination::from_constant(FieldElement::<F>::one());
                    let one_minus_cond = one - cond_lc.clone();
                    self.cs
                        .enforce(cond_lc.clone(), one_minus_cond, LinearCombination::zero());
                }

                // MUX: result = cond * (then - else) + else
                let diff = then_lc - else_lc.clone();
                let selected = self.multiply_lcs(&cond_lc, &diff);
                self.cache_lc(*result, selected + else_lc);
            }
            IrInstruction::AssertEq {
                result, lhs, rhs, ..
            } => {
                // Zero-fill-in 1-instruction `Mul + AssertEq(m, deg1_rhs)` peephole
                // (proven equisatisfiable in `Achronyme/Optimize/MulAssertEqCollapse.lean`).
                if let Some(p_res) = self.pending_mul.as_ref().map(|p| p.result) {
                    let matched_other = if p_res == *lhs && *rhs != p_res {
                        Some(*rhs)
                    } else if p_res == *rhs && *lhs != p_res {
                        Some(*lhs)
                    } else {
                        None
                    };
                    if let Some(other_ssa) = matched_other {
                        let other_lc = self.lookup_lc_untracked(&other_ssa)?;
                        if is_zero_rhs(&other_lc) {
                            let pending = self.pending_mul.take().unwrap();
                            self.mark_ssa_used(*lhs);
                            self.mark_ssa_used(*rhs);
                            let rhs_canon = match other_lc.terms() {
                                [(_, c)] if c.is_zero() => LinearCombination::zero(),
                                _ => other_lc,
                            };
                            self.cs
                                .enforce(pending.a_mat, pending.b_mat, rhs_canon.clone());
                            // Downstream uses of `%m` (if any) resolve to `rhs_canon`
                            // (proven in `mulAssertEq_downstream_equisatisfiable`).
                            self.cache_lc(pending.result, rhs_canon.clone());
                            self.cache_lc(*result, rhs_canon);
                            // Early-return skips the fallback AssertEq path; note
                            // track_constraint_origins is always false when pending_mul is set.
                            let constraints_after = self.cs.num_constraints();
                            record_r1cs_kind_profile(inst, constraints_after - constraints_before);
                            return Ok(());
                        }
                    }
                    self.flush_pending_mul();
                }

                let lhs_was_used = self.is_ssa_used(*lhs);
                let lhs_is_fresh_private = self.fresh_unconstrained_ssa.remove(*lhs);
                let a = self.lookup_lc_untracked(lhs)?;
                let b = self.lookup_lc(rhs)?;
                if self.forward_assert_eq_collapse
                    && !lhs_was_used
                    && lhs_is_fresh_private
                    && a.as_single_variable()
                        .map(|var| var.index() > self.cs.num_pub_inputs())
                        .unwrap_or(false)
                {
                    self.mark_ssa_used(*lhs);
                    self.cache_lc(*lhs, b.clone());
                } else if self.peephole_mul_assert_eq
                    && a.constant_value().is_some()
                    && a.constant_value() == b.constant_value()
                {
                    // Trivial constant tautology `c == c` (`0 == 0`): 0 constraints.
                    self.mark_ssa_used(*lhs);
                } else {
                    self.mark_ssa_used(*lhs);
                    self.cs.enforce_equal(a, b.clone());
                }
                self.cache_lc(*result, b);
            }
            IrInstruction::RangeCheck {
                result,
                operand,
                bits,
            } => {
                let max_range_bits = self.prime_id.modulus_bit_size().saturating_sub(1);
                if *bits > max_range_bits {
                    return Err(R1CSError::UnsupportedOperation(
                        format!(
                            "RangeCheck bit width {} exceeds field safe maximum {} (2^n must be < p for {})",
                            bits, max_range_bits, self.prime_id
                        ),
                        None,
                    ));
                }
                let lc = self.lookup_lc(operand)?;
                // Boolean decomposition: x = sum(b_i * 2^i), each b_i boolean
                // Cost: bits boolean constraints + 1 sum equality = bits+1 total
                let mut sum = LinearCombination::zero();
                let two = FieldElement::<F>::from_u64(2);
                let mut coeff = FieldElement::<F>::one();
                for i in 0..*bits {
                    let bit_var = self.cs.alloc_witness();
                    // b_i * (1 - b_i) = 0  (enforces b_i ∈ {0, 1})
                    BC_RANGE_CHECK.fetch_add(1, Ordering::Relaxed);
                    self.cs.enforce(
                        LinearCombination::from_variable(bit_var),
                        one_minus_var(bit_var),
                        LinearCombination::zero(),
                    );
                    sum.add_term(bit_var, coeff);
                    coeff = coeff.mul(&two);
                    if let Some(src_var) = lc.as_single_variable() {
                        self.push_witness_op(WitnessOp::BitExtractVar {
                            target: bit_var,
                            source: src_var,
                            bit_index: i,
                        });
                    } else {
                        self.push_witness_op(WitnessOp::BitExtract(Box::new(
                            crate::witness::BitExtractOp {
                                target: bit_var,
                                source: lc.clone(),
                                bit_index: i,
                            },
                        )));
                    }
                }
                self.cs.enforce_equal(lc.clone(), sum);
                // Record tightest proven bound for IsLt/IsLe optimization
                self.range_bounds
                    .entry(*operand)
                    .and_modify(|e| *e = (*e).min(*bits))
                    .or_insert(*bits);
                self.cache_lc(*result, lc);
            }
            IrInstruction::Not { result, operand } => {
                let op_lc = self.lookup_lc(operand)?;
                let one = LinearCombination::from_constant(FieldElement::<F>::one());
                // Skip boolean enforcement if proven boolean or already enforced
                if !self.proven_boolean.contains(*operand) && self.bool_enforced.insert(*operand) {
                    BC_NOT.fetch_add(1, Ordering::Relaxed);
                    self.cs.enforce(
                        op_lc.clone(),
                        one.clone() - op_lc.clone(),
                        LinearCombination::zero(),
                    );
                }
                // result = 1 - op (guaranteed boolean since operand is boolean)
                self.bool_enforced.insert(*result);
                self.cache_lc(*result, one - op_lc);
            }
            IrInstruction::And { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let one = LinearCombination::from_constant(FieldElement::<F>::one());
                if !self.proven_boolean.contains(*lhs) && self.bool_enforced.insert(*lhs) {
                    BC_AND_LHS.fetch_add(1, Ordering::Relaxed);
                    self.cs.enforce(
                        a.clone(),
                        one.clone() - a.clone(),
                        LinearCombination::zero(),
                    );
                }
                if !self.proven_boolean.contains(*rhs) && self.bool_enforced.insert(*rhs) {
                    BC_AND_RHS.fetch_add(1, Ordering::Relaxed);
                    self.cs
                        .enforce(b.clone(), one - b.clone(), LinearCombination::zero());
                }
                // result = a * b (guaranteed boolean since operands are boolean)
                let out = self.multiply_lcs(&a, &b);
                self.bool_enforced.insert(*result);
                self.cache_lc(*result, out);
            }
            IrInstruction::Or { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let one = LinearCombination::from_constant(FieldElement::<F>::one());
                if !self.proven_boolean.contains(*lhs) && self.bool_enforced.insert(*lhs) {
                    BC_OR_LHS.fetch_add(1, Ordering::Relaxed);
                    self.cs.enforce(
                        a.clone(),
                        one.clone() - a.clone(),
                        LinearCombination::zero(),
                    );
                }
                if !self.proven_boolean.contains(*rhs) && self.bool_enforced.insert(*rhs) {
                    BC_OR_RHS.fetch_add(1, Ordering::Relaxed);
                    self.cs
                        .enforce(b.clone(), one - b.clone(), LinearCombination::zero());
                }
                // result = a + b - a*b (guaranteed boolean since operands are boolean)
                let product = self.multiply_lcs(&a, &b);
                self.bool_enforced.insert(*result);
                self.cache_lc(*result, a + b - product);
            }
            IrInstruction::IsEq { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let diff = a - b;
                // IsZero gadget: alloc inv + eq_result
                // enforce: diff * inv = 1 - eq_result
                // enforce: diff * eq_result = 0
                let inv_var = self.cs.alloc_witness();
                let eq_var = self.cs.alloc_witness();
                self.push_witness_op(WitnessOp::IsZero(Box::new(crate::witness::IsZeroOp {
                    diff: diff.clone(),
                    target_inv: inv_var,
                    target_result: eq_var,
                })));
                let inv_lc = LinearCombination::from_variable(inv_var);
                let eq_lc = LinearCombination::from_variable(eq_var);
                let one = LinearCombination::from_constant(FieldElement::<F>::one());
                self.cs.enforce(diff.clone(), inv_lc, one - eq_lc.clone());
                self.cs
                    .enforce(diff, eq_lc.clone(), LinearCombination::zero());
                self.cache_lc(*result, eq_lc);
            }
            IrInstruction::IsNeq { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let diff = a - b;
                // IsZero gadget then negate
                let inv_var = self.cs.alloc_witness();
                let eq_var = self.cs.alloc_witness();
                self.push_witness_op(WitnessOp::IsZero(Box::new(crate::witness::IsZeroOp {
                    diff: diff.clone(),
                    target_inv: inv_var,
                    target_result: eq_var,
                })));
                let inv_lc = LinearCombination::from_variable(inv_var);
                let eq_lc = LinearCombination::from_variable(eq_var);
                let one = LinearCombination::from_constant(FieldElement::<F>::one());
                self.cs
                    .enforce(diff.clone(), inv_lc, one.clone() - eq_lc.clone());
                self.cs
                    .enforce(diff, eq_lc.clone(), LinearCombination::zero());
                // neq = 1 - eq
                self.cache_lc(*result, one - eq_lc);
            }
            IrInstruction::IsLt { result, lhs, rhs } => {
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let bound_a = self.range_bounds.get(lhs).copied();
                let bound_b = self.range_bounds.get(rhs).copied();
                let default_bits = self.default_range_bits();

                let effective_bits = match (bound_a, bound_b) {
                    (Some(ba), Some(bb)) if ba <= default_bits && bb <= default_bits => ba.max(bb),
                    _ => {
                        if bound_a.is_none_or(|ba| ba > default_bits) {
                            self.enforce_default_range(&a);
                        }
                        if bound_b.is_none_or(|bb| bb > default_bits) {
                            self.enforce_default_range(&b);
                        }
                        default_bits
                    }
                };

                let offset =
                    power_of_two_generic::<F>(effective_bits).sub(&FieldElement::<F>::one());
                let diff = b - a + LinearCombination::from_constant(offset);
                let lt_lc = self.compile_is_lt_via_bits(&diff, effective_bits + 1);
                self.cache_lc(*result, lt_lc);
            }
            IrInstruction::IsLe { result, lhs, rhs } => {
                // a <= b  ≡  !(b < a)  ≡  1 - IsLt(b, a)
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let bound_a = self.range_bounds.get(lhs).copied();
                let bound_b = self.range_bounds.get(rhs).copied();
                let default_bits = self.default_range_bits();

                let effective_bits = match (bound_a, bound_b) {
                    (Some(ba), Some(bb)) if ba <= default_bits && bb <= default_bits => ba.max(bb),
                    _ => {
                        if bound_a.is_none_or(|ba| ba > default_bits) {
                            self.enforce_default_range(&a);
                        }
                        if bound_b.is_none_or(|bb| bb > default_bits) {
                            self.enforce_default_range(&b);
                        }
                        default_bits
                    }
                };

                let offset =
                    power_of_two_generic::<F>(effective_bits).sub(&FieldElement::<F>::one());
                let diff = a - b + LinearCombination::from_constant(offset);
                let lt_lc = self.compile_is_lt_via_bits(&diff, effective_bits + 1);
                let one = LinearCombination::from_constant(FieldElement::<F>::one());
                self.cache_lc(*result, one - lt_lc);
            }
            IrInstruction::IsLtBounded {
                result,
                lhs,
                rhs,
                bitwidth,
            } => {
                let max_cmp_bits = self.default_range_bits();
                if *bitwidth > max_cmp_bits {
                    return Err(R1CSError::UnsupportedOperation(
                        format!(
                            "IsLtBounded bitwidth {} exceeds field safe maximum {} (2^(n+1) must be <= p for {})",
                            bitwidth, max_cmp_bits, self.prime_id
                        ),
                        None,
                    ));
                }
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let offset = power_of_two_generic::<F>(*bitwidth).sub(&FieldElement::<F>::one());
                let diff = b - a + LinearCombination::from_constant(offset);
                let lt_lc = self.compile_is_lt_via_bits(&diff, *bitwidth + 1);
                self.cache_lc(*result, lt_lc);
            }
            IrInstruction::IsLeBounded {
                result,
                lhs,
                rhs,
                bitwidth,
            } => {
                let max_cmp_bits = self.default_range_bits();
                if *bitwidth > max_cmp_bits {
                    return Err(R1CSError::UnsupportedOperation(
                        format!(
                            "IsLeBounded bitwidth {} exceeds field safe maximum {} (2^(n+1) must be <= p for {})",
                            bitwidth, max_cmp_bits, self.prime_id
                        ),
                        None,
                    ));
                }
                let a = self.lookup_lc(lhs)?;
                let b = self.lookup_lc(rhs)?;
                let offset = power_of_two_generic::<F>(*bitwidth).sub(&FieldElement::<F>::one());
                let diff = a - b + LinearCombination::from_constant(offset);
                let lt_lc = self.compile_is_lt_via_bits(&diff, *bitwidth + 1);
                let one = LinearCombination::from_constant(FieldElement::<F>::one());
                self.cache_lc(*result, one - lt_lc);
            }
            IrInstruction::Assert {
                result, operand, ..
            } => {
                let op_lc = self.lookup_lc(operand)?;
                let one = LinearCombination::from_constant(FieldElement::<F>::one());
                // Skip boolean enforcement if proven boolean or already enforced
                if !self.proven_boolean.contains(*operand) && self.bool_enforced.insert(*operand) {
                    BC_ASSERT.fetch_add(1, Ordering::Relaxed);
                    self.cs.enforce(
                        op_lc.clone(),
                        one.clone() - op_lc.clone(),
                        LinearCombination::zero(),
                    );
                }
                // Enforce op == 1
                self.cs.enforce_equal(op_lc.clone(), one);
                self.cache_lc(*result, op_lc);
            }
            IrInstruction::PoseidonHash {
                result,
                left,
                right,
            } => {
                let left_lc = self.lookup_lc(left)?;
                let right_lc = self.lookup_lc(right)?;

                let left_var = self.materialize_lc(&left_lc);
                let right_var = self.materialize_lc(&right_lc);

                if self.poseidon_params.is_none() {
                    self.poseidon_params = Some(F::default_poseidon_t3());
                }
                let params = self.poseidon_params.as_ref().unwrap();

                let internal_start = self.cs.num_variables();
                let hash_var = constraints::poseidon::poseidon_hash_circuit(
                    &mut self.cs,
                    params,
                    left_var,
                    right_var,
                );
                let internal_count = self.cs.num_variables() - internal_start;

                self.push_witness_op(WitnessOp::PoseidonHash(Box::new(
                    crate::witness::PoseidonHashOp {
                        left: left_var,
                        right: right_var,
                        output: hash_var,
                        internal_start,
                        internal_count,
                    },
                )));

                self.cache_lc(*result, LinearCombination::from_variable(hash_var));
            }
            IrInstruction::Decompose {
                result,
                bit_results,
                operand,
                num_bits,
            } => {
                let max_range_bits = self.prime_id.modulus_bit_size().saturating_sub(1);
                if *num_bits > max_range_bits {
                    return Err(R1CSError::UnsupportedOperation(
                        format!(
                            "Decompose bit width {} exceeds field safe maximum {} (2^n must be < p for {})",
                            num_bits, max_range_bits, self.prime_id
                        ),
                        None,
                    ));
                }
                if bit_results.len() != *num_bits as usize {
                    return Err(R1CSError::UnsupportedOperation(
                        format!(
                            "Decompose bit_results length ({}) does not match num_bits ({})",
                            bit_results.len(),
                            num_bits
                        ),
                        None,
                    ));
                }
                let lc = self.lookup_lc(operand)?;
                // Materialize source to avoid cloning large LC num_bits times.
                let src_var = self.materialize_lc(&lc);
                let src_lc = LinearCombination::from_variable(src_var);

                // Same as RangeCheck but also registers each bit in self.lc_map.
                let mut sum = LinearCombination::zero();
                let two = FieldElement::<F>::from_u64(2);
                let mut coeff = FieldElement::<F>::one();
                for (i, bit_ssa) in bit_results.iter().enumerate() {
                    let bit_var = self.cs.alloc_witness();
                    // b_i * (1 - b_i) = 0
                    BC_DECOMPOSE.fetch_add(1, Ordering::Relaxed);
                    if *num_bits == 1 {
                        BC_DECOMPOSE_1BIT.fetch_add(1, Ordering::Relaxed);
                    }
                    self.cs.enforce(
                        LinearCombination::from_variable(bit_var),
                        one_minus_var(bit_var),
                        LinearCombination::zero(),
                    );
                    // Track as bool-enforced so Mux/And/Or won't emit duplicate enforcement
                    self.bool_enforced.insert(*bit_ssa);
                    sum.add_term(bit_var, coeff);
                    coeff = coeff.mul(&two);
                    self.push_witness_op(WitnessOp::BitExtractVar {
                        target: bit_var,
                        source: src_var,
                        bit_index: i as u32,
                    });
                    // Register each bit in lc_map so subsequent instructions can use it
                    self.cache_lc(*bit_ssa, LinearCombination::from_variable(bit_var));
                }
                self.cs.enforce_equal(src_lc, sum);
                self.range_bounds
                    .entry(*operand)
                    .and_modify(|e| *e = (*e).min(*num_bits))
                    .or_insert(*num_bits);
                self.cache_lc(*result, lc);
            }
            IrInstruction::IntDiv {
                result,
                lhs,
                rhs,
                max_bits,
            } => {
                self.compile_int_div(*result, *lhs, *rhs, *max_bits)?;
            }
            IrInstruction::IntMod {
                result,
                lhs,
                rhs,
                max_bits,
            } => {
                self.compile_int_mod(*result, *lhs, *rhs, *max_bits)?;
            }
            IrInstruction::WitnessCall(call) => {
                // Each output is a fresh witness wire — no
                // constraints are emitted here. The prover's
                // witness generator replays the Artik program
                // against `inputs` at witness-gen time to fill
                // the wires.
                let mut input_vars: Vec<Variable> = Vec::with_capacity(call.inputs.len());
                for v in &call.inputs {
                    let lc = self.lookup_lc(v)?;
                    input_vars.push(self.materialize_lc(&lc));
                }
                let mut output_vars: Vec<Variable> = Vec::with_capacity(call.outputs.len());
                for out_ssa in &call.outputs {
                    let out_var = self.cs.alloc_witness();
                    output_vars.push(out_var);
                    self.cache_lc(*out_ssa, LinearCombination::from_variable(out_var));
                    self.fresh_unconstrained_ssa.insert(*out_ssa);
                }
                let interned = self.intern_artik_program(&call.program_bytes);
                self.push_witness_op(WitnessOp::ArtikCall(Box::new(
                    crate::witness::ArtikCallOp {
                        outputs: output_vars,
                        inputs: input_vars,
                        program_bytes: interned,
                    },
                )));
            }
        }

        let constraints_after = self.cs.num_constraints();
        record_r1cs_kind_profile(inst, constraints_after - constraints_before);

        // Record which IR instruction generated each new constraint, when
        // the compiler was constructed in tracking mode.
        if self.track_constraint_origins {
            let result_var = inst.result_var();
            for _ in constraints_before..constraints_after {
                self.constraint_origins.push(ConstraintOrigin {
                    ir_index: ir_idx,
                    result_var,
                });
            }
        }

        Ok(())
    }
}
