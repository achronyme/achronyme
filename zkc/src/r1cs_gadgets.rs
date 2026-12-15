use constraints::r1cs::{LinearCombination, Variable};
use memory::{FieldBackend, FieldElement};

use crate::error::R1CSError;
use crate::r1cs_backend::R1CSCompiler;
use crate::witness::WitnessOp;

/// Compute 2^n as a field element for any backend.
///
/// O(n) via repeated doubling. For BN254, prefer [`compute_power_of_two`]
/// which uses a cached table — this function is for generic code paths.
pub(crate) fn power_of_two_generic<F: FieldBackend>(n: u32) -> FieldElement<F> {
    let mut result = FieldElement::<F>::one();
    let two = FieldElement::<F>::from_u64(2);
    for _ in 0..n {
        result = result.mul(&two);
    }
    result
}

/// Build `1 - bit_var` with an exact 2-element allocation (avoids `Vec`'s
/// cap-4 minimum doubling on `LinearCombination::zero() + add_term`).
#[inline]
pub(crate) fn one_minus_var<F: FieldBackend>(var: Variable) -> LinearCombination<F> {
    LinearCombination::from_terms(vec![
        (Variable::ONE, FieldElement::<F>::one()),
        (var, FieldElement::<F>::one().neg()),
    ])
}

/// R1CS gadget methods: reusable constraint-generation helpers.
impl<F: FieldBackend> R1CSCompiler<F> {
    /// Convert a `LinearCombination` to a `Variable`.
    ///
    /// If the LC is already a single variable with coefficient 1, returns it
    /// directly (0 constraints). Otherwise allocates a fresh witness variable
    /// and enforces equality (1 constraint).
    pub(crate) fn materialize_lc(&mut self, lc: &LinearCombination<F>) -> Variable {
        if let Some(var) = lc.as_single_variable() {
            return var;
        }
        if self.peephole_mul_assert_eq {
            if let Some(c) = lc.constant_value() {
                if let Some(&existing) = self.const_witness_wires.get(&c) {
                    return existing;
                }
                let var = self.cs.alloc_witness();
                let canon_lc = LinearCombination::from_constant(c);
                self.push_witness_op(WitnessOp::AssignLC {
                    target: var,
                    lc: canon_lc.clone(),
                });
                self.cs
                    .enforce_equal(canon_lc, LinearCombination::from_variable(var));
                self.const_witness_wires.insert(c, var);
                return var;
            }
        }
        let var = self.cs.alloc_witness();
        self.push_witness_op(WitnessOp::AssignLC {
            target: var,
            lc: lc.clone(),
        });
        self.cs
            .enforce_equal(lc.clone(), LinearCombination::from_variable(var));
        var
    }

    /// Flush any deferred `Mul` into its standard `mul_lc` + `WitnessOp` + `lc_map`
    /// entry. Called automatically before any non-matching instruction and at the
    /// end of compilation batches.
    #[inline]
    pub(crate) fn flush_pending_mul(&mut self) {
        if let Some(p) = self.pending_mul.take() {
            let out = self.cs.mul_lc(&p.a_mat, &p.b_mat);
            if let (Some(av), Some(bv)) =
                (p.a_mat.as_single_variable(), p.b_mat.as_single_variable())
            {
                self.push_witness_op(WitnessOp::MulVars {
                    target: out,
                    a: av,
                    b: bv,
                });
            } else {
                self.push_witness_op(WitnessOp::Multiply(Box::new(crate::witness::MultiplyOp {
                    target: out,
                    a: p.a_mat,
                    b: p.b_mat,
                })));
            }
            self.cache_lc(p.result, LinearCombination::from_variable(out));
        }
    }

    /// Prepare a `Mul` for the 1-instruction `Mul + AssertEq(m, deg1_rhs)` peephole.
    /// Constant products are folded immediately with 0 constraints; non-constant
    /// products materialize multi-term operands as usual and defer the `mul_lc`
    /// output wire until the next instruction is inspected.
    pub(crate) fn multiply_lcs_deferred(
        &mut self,
        result: ir::types::SsaVar,
        a: &LinearCombination<F>,
        b: &LinearCombination<F>,
    ) {
        if let Some(scalar) = a.constant_value() {
            self.cache_lc(result, b.clone() * scalar);
            return;
        }
        if let Some(scalar) = b.constant_value() {
            self.cache_lc(result, a.clone() * scalar);
            return;
        }
        let (a_mat, b_mat) = if a.terms().len() > 1 || b.terms().len() > 1 {
            let a_clean = if a.terms().len() > 1 {
                LinearCombination::from_variable(self.materialize_lc(a))
            } else {
                a.clone()
            };
            let b_clean = if b.terms().len() > 1 {
                LinearCombination::from_variable(self.materialize_lc(b))
            } else {
                b.clone()
            };
            (a_clean, b_clean)
        } else {
            (a.clone(), b.clone())
        };
        self.pending_mul = Some(crate::r1cs_backend::PendingMul {
            result,
            a_mat,
            b_mat,
        });
    }

    /// Multiply two LCs. If either operand is a constant, uses scalar
    /// multiplication (0 constraints). Otherwise allocates a witness
    /// variable (1 constraint).
    ///
    /// Note: WitnessOp::Multiply clones both LCs because witness generation
    /// needs to evaluate arbitrary linear combinations (not just single
    /// variables). This is unavoidable when LCs are multi-term (e.g. `3*x + 5*y`).
    pub(crate) fn multiply_lcs(
        &mut self,
        a: &LinearCombination<F>,
        b: &LinearCombination<F>,
    ) -> LinearCombination<F> {
        // Constant * anything → scalar mul (0 constraints)
        if let Some(scalar) = a.constant_value() {
            return b.clone() * scalar;
        }
        if let Some(scalar) = b.constant_value() {
            return a.clone() * scalar;
        }
        if self.direct_linear_mul {
            if !self.record_witness_ops {
                if let Some(out) = self.cs.try_count_only_non_linear_mul() {
                    return LinearCombination::from_variable(out);
                }
            }
            let out = self.cs.mul_lc(a, b);
            if let (Some(av), Some(bv)) = (a.as_single_variable(), b.as_single_variable()) {
                self.push_witness_op(WitnessOp::MulVars {
                    target: out,
                    a: av,
                    b: bv,
                });
            } else {
                self.push_witness_op(WitnessOp::Multiply(Box::new(crate::witness::MultiplyOp {
                    target: out,
                    a: a.clone(),
                    b: b.clone(),
                })));
            }
            return LinearCombination::from_variable(out);
        }

        // Materialize multi-term operands before multiplying.
        //
        // Without this, (n-term LC) × (m-term LC) produces n×m quadratic
        // monomials in the R1CS constraint, making O2/DEDUCE ineffective
        // (the monomial matrix becomes sparse with few shared entries).
        //
        // By materializing first, we get: w_a × w_b = w_out (1 monomial)
        // plus 1-2 linear constraints (w_a = LC_a, w_b = LC_b) that O1
        // can substitute or O2 can exploit for algebraic deduction.
        let (a_mat, b_mat) = if a.terms().len() > 1 || b.terms().len() > 1 {
            let a_clean = if a.terms().len() > 1 {
                LinearCombination::from_variable(self.materialize_lc(a))
            } else {
                a.clone()
            };
            let b_clean = if b.terms().len() > 1 {
                LinearCombination::from_variable(self.materialize_lc(b))
            } else {
                b.clone()
            };
            (a_clean, b_clean)
        } else {
            (a.clone(), b.clone())
        };

        // General case: allocate witness for product (1 constraint)
        let out = self.cs.mul_lc(&a_mat, &b_mat);
        if let (Some(av), Some(bv)) = (a_mat.as_single_variable(), b_mat.as_single_variable()) {
            self.push_witness_op(WitnessOp::MulVars {
                target: out,
                a: av,
                b: bv,
            });
        } else {
            self.push_witness_op(WitnessOp::Multiply(Box::new(crate::witness::MultiplyOp {
                target: out,
                a: a_mat,
                b: b_mat,
            })));
        }
        LinearCombination::from_variable(out)
    }

    /// Divide two LCs. If denominator is constant, uses scalar inverse
    /// multiplication (0 constraints). Otherwise allocates inverse +
    /// product witnesses (2 constraints).
    pub(crate) fn divide_lcs(
        &mut self,
        num: &LinearCombination<F>,
        den: &LinearCombination<F>,
    ) -> Result<LinearCombination<F>, R1CSError> {
        // Constant denominator → multiply by inverse (0 constraints)
        if let Some(scalar) = den.constant_value() {
            let inv = scalar
                .inv()
                .ok_or_else(|| R1CSError::UnsupportedOperation("division by zero".into(), None))?;
            return Ok(num.clone() * inv);
        }
        // General case: inv_lc (1 constraint) + mul_lc (1 constraint) = 2 constraints
        let den_inv = self.cs.inv_lc(den);
        self.push_witness_op(WitnessOp::Inverse {
            target: den_inv,
            operand: den.clone(),
        });
        let den_inv_lc = LinearCombination::from_variable(den_inv);
        let out = self.cs.mul_lc(num, &den_inv_lc);
        if let Some(nv) = num.as_single_variable() {
            self.push_witness_op(WitnessOp::MulVars {
                target: out,
                a: nv,
                b: den_inv,
            });
        } else {
            self.push_witness_op(WitnessOp::Multiply(Box::new(crate::witness::MultiplyOp {
                target: out,
                a: num.clone(),
                b: den_inv_lc,
            })));
        }
        Ok(LinearCombination::from_variable(out))
    }

    /// Enforce that `val` fits in `num_bits` bits: `val ∈ [0, 2^num_bits)`.
    /// Decomposes into `num_bits` boolean-enforced bits and checks sum == val.
    ///
    /// Materializes `val` first to avoid cloning a multi-term LC `num_bits` times
    /// into WitnessOp::BitExtract (e.g. 252 clones for BN254 range checks).
    pub(crate) fn enforce_n_range(&mut self, val: &LinearCombination<F>, num_bits: u32) {
        // Materialize to a single variable — avoids O(num_bits) clones of a large LC.
        // If val is already a single variable, materialize_lc returns it at zero cost.
        let src_var = self.materialize_lc(val);
        let src_lc = LinearCombination::from_variable(src_var);

        let mut sum = LinearCombination::zero();
        let two = FieldElement::<F>::from_u64(2);
        let mut coeff = FieldElement::<F>::one();
        for i in 0..num_bits {
            let bit_var = self.cs.alloc_witness();
            crate::r1cs_backend::BC_ENFORCE_N_RANGE
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.cs.enforce(
                LinearCombination::from_variable(bit_var),
                one_minus_var(bit_var),
                LinearCombination::zero(),
            );
            sum.add_term(bit_var, coeff);
            coeff = coeff.mul(&two);
            self.push_witness_op(WitnessOp::BitExtractVar {
                target: bit_var,
                source: src_var,
                bit_index: i,
            });
        }
        self.cs.enforce_equal(src_lc, sum);
    }

    /// Default range bit width: `modulus_bit_size - 2`.
    /// BN254 → 252, BLS12-381 → 253.
    pub(crate) fn default_range_bits(&self) -> u32 {
        self.prime_id.modulus_bit_size() - 2
    }

    /// Enforce that `val` fits in the default range for the active prime field.
    pub(crate) fn enforce_default_range(&mut self, val: &LinearCombination<F>) {
        let bits = self.default_range_bits();
        self.enforce_n_range(val, bits);
    }

    /// Compile an IsLt check via `num_bits`-bit decomposition.
    /// Input: an LC representing `diff = b - a + offset`.
    /// Returns an LC that is 1 if a < b, 0 otherwise (bit `num_bits - 1`).
    ///
    /// Materializes `diff` first to avoid cloning a multi-term LC `num_bits` times.
    pub(crate) fn compile_is_lt_via_bits(
        &mut self,
        diff: &LinearCombination<F>,
        num_bits: u32,
    ) -> LinearCombination<F> {
        let src_var = self.materialize_lc(diff);
        let src_lc = LinearCombination::from_variable(src_var);

        let mut sum = LinearCombination::zero();
        let mut top_bit_lc = LinearCombination::zero();
        let top_index = num_bits - 1;
        let two = FieldElement::<F>::from_u64(2);
        let mut coeff = FieldElement::<F>::one();

        for i in 0..num_bits {
            let bit_var = self.cs.alloc_witness();
            // b_i * (1 - b_i) = 0
            crate::r1cs_backend::BC_IS_LT_VIA_BITS
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.cs.enforce(
                LinearCombination::from_variable(bit_var),
                one_minus_var(bit_var),
                LinearCombination::zero(),
            );
            sum.add_term(bit_var, coeff);
            coeff = coeff.mul(&two);
            self.push_witness_op(WitnessOp::BitExtractVar {
                target: bit_var,
                source: src_var,
                bit_index: i,
            });
            if i == top_index {
                top_bit_lc = LinearCombination::from_variable(bit_var);
            }
        }
        self.cs.enforce_equal(src_lc, sum);
        top_bit_lc
    }
}
