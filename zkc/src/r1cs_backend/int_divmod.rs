use super::*;

impl<F: FieldBackend> R1CSCompiler<F> {
    /// Maximum `max_bits` for sound `IntDiv` / `IntMod` over the active prime field.
    ///
    /// The three `max_bits`-bit range checks (`q < 2^M`, `r < 2^M`, `b - r - 1 < 2^M`)
    /// guarantee `0 < b < 2^(M+1)` and `b * q + r < 2^(2M + 1)`. Preventing both
    /// division-by-zero forgery (`r + (b - r - 1) + 1 = p`) and modular wraparound
    /// (`b * q + r >= p`) requires `2^(2M + 1) <= p`, i.e., `2M + 1 < modulus_bit_size`,
    /// which holds iff `M <= (modulus_bit_size - 2) / 2` (126 on BN254 / BLS12-381,
    /// 31 on Goldilocks).
    fn max_divmod_bits(&self) -> u32 {
        self.prime_id.modulus_bit_size().saturating_sub(2) / 2
    }

    fn validate_divmod_bits(&self, op: &str, max_bits: u32) -> Result<(), R1CSError> {
        let cap = self.max_divmod_bits();
        if max_bits > cap {
            return Err(R1CSError::UnsupportedOperation(
                format!(
                    "{op} max_bits {max_bits} exceeds field safe maximum {cap} \
                     (requires 2^(2*max_bits + 1) <= p for {})",
                    self.prime_id
                ),
                None,
            ));
        }
        Ok(())
    }

    pub(super) fn compile_int_div(
        &mut self,
        result: SsaVar,
        lhs: SsaVar,
        rhs: SsaVar,
        max_bits: u32,
    ) -> Result<(), R1CSError> {
        self.validate_divmod_bits("IntDiv", max_bits)?;
        let cache_key = (lhs, rhs, max_bits);
        if let Some((cached_q, _)) = self.divmod_cache.get(&cache_key) {
            // Reuse cached quotient from a previous divmod on same operands
            self.cache_lc(result, cached_q.clone());
        } else {
            let a_lc = self.lookup_lc(&lhs)?;
            let b_lc = self.lookup_lc(&rhs)?;

            let q_var = self.cs.alloc_witness();
            let r_var = self.cs.alloc_witness();

            let lhs_var = self.materialize_lc(&a_lc);
            let rhs_var = self.materialize_lc(&b_lc);
            self.push_witness_op(WitnessOp::IntDivMod {
                q: q_var,
                r: r_var,
                lhs: lhs_var,
                rhs: rhs_var,
            });

            let q_lc = LinearCombination::from_variable(q_var);
            let r_lc = LinearCombination::from_variable(r_var);

            let bq = self.multiply_lcs(&b_lc, &q_lc);
            self.cs.enforce_equal(bq + r_lc.clone(), a_lc);

            self.enforce_n_range(&q_lc, max_bits);
            self.enforce_n_range(&r_lc, max_bits);

            let one = LinearCombination::from_constant(FieldElement::<F>::one());
            let b_minus_r_minus_1 = b_lc.clone() - r_lc.clone() - one;
            self.enforce_n_range(&b_minus_r_minus_1, max_bits);

            self.divmod_cache.insert(cache_key, (q_lc.clone(), r_lc));
            self.cache_lc(result, q_lc);
        }
        Ok(())
    }

    pub(super) fn compile_int_mod(
        &mut self,
        result: SsaVar,
        lhs: SsaVar,
        rhs: SsaVar,
        max_bits: u32,
    ) -> Result<(), R1CSError> {
        self.validate_divmod_bits("IntMod", max_bits)?;
        let cache_key = (lhs, rhs, max_bits);
        if let Some((_, cached_r)) = self.divmod_cache.get(&cache_key) {
            // Reuse cached remainder from a previous divmod on same operands
            self.cache_lc(result, cached_r.clone());
        } else {
            let a_lc = self.lookup_lc(&lhs)?;
            let b_lc = self.lookup_lc(&rhs)?;

            let q_var = self.cs.alloc_witness();
            let r_var = self.cs.alloc_witness();

            let lhs_var = self.materialize_lc(&a_lc);
            let rhs_var = self.materialize_lc(&b_lc);
            self.push_witness_op(WitnessOp::IntDivMod {
                q: q_var,
                r: r_var,
                lhs: lhs_var,
                rhs: rhs_var,
            });

            let q_lc = LinearCombination::from_variable(q_var);
            let r_lc = LinearCombination::from_variable(r_var);

            let bq = self.multiply_lcs(&b_lc, &q_lc);
            self.cs.enforce_equal(bq + r_lc.clone(), a_lc);

            self.enforce_n_range(&q_lc, max_bits);
            self.enforce_n_range(&r_lc, max_bits);

            let one = LinearCombination::from_constant(FieldElement::<F>::one());
            let b_minus_r_minus_1 = b_lc.clone() - r_lc.clone() - one;
            self.enforce_n_range(&b_minus_r_minus_1, max_bits);

            self.divmod_cache.insert(cache_key, (q_lc, r_lc.clone()));
            self.cache_lc(result, r_lc);
        }
        Ok(())
    }
}
