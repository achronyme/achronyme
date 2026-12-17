use memory::{FieldBackend, FieldElement};

use super::super::utils::{fe_to_u64, fe_to_usize};
use super::super::{InstEnvValue, Instantiator};
use crate::error::ProveIrError;
use crate::types::*;

impl<'a, F: FieldBackend> Instantiator<'a, F> {
    /// Evaluate a circuit expression to a u64 using capture values.
    ///
    /// Used for `ForRange::WithExpr` where the loop bound is a computed
    /// expression over captures (e.g., `n + 1` from `Num2Bits(n+1)`).
    pub(in crate::instantiate) fn eval_const_expr_u64(
        &self,
        expr: &CircuitExpr,
    ) -> Result<u64, ProveIrError> {
        self.eval_const_expr_u64_at(self.active_depth, expr)
    }

    fn eval_const_expr_u64_at(
        &self,
        depth: usize,
        expr: &CircuitExpr,
    ) -> Result<u64, ProveIrError> {
        let fe = self.eval_const_expr_at(depth, expr)?;
        fe_to_u64(&fe, "<expr>")
    }

    pub(in crate::instantiate) fn eval_const_expr(
        &self,
        expr: &CircuitExpr,
    ) -> Result<FieldElement<F>, ProveIrError> {
        self.eval_const_expr_at(self.active_depth, expr)
    }

    pub(in crate::instantiate) fn eval_const_expr_at(
        &self,
        depth: usize,
        expr: &CircuitExpr,
    ) -> Result<FieldElement<F>, ProveIrError> {
        match expr {
            CircuitExpr::LoopVar(token) => Err(ProveIrError::UnsupportedOperation {
                description: format!(
                    "internal: CircuitExpr::LoopVar({token}) reached eval_const_expr; \
                     R1″ placeholder must be substituted before instantiation"
                ),
                span: None,
            }),
            CircuitExpr::Const(fc) => {
                fc.to_field::<F>()
                    .ok_or_else(|| ProveIrError::UnsupportedOperation {
                        description: "constant out of field range".into(),
                        span: None,
                    })
            }
            CircuitExpr::Capture(name) => {
                if let Some((parent_depth, sub_expr)) = self.lookup_param_sub_at(depth, name) {
                    return self.eval_const_expr_at(parent_depth, sub_expr);
                }
                let full = self.qualify_full_name_at(depth, name);
                self.captures
                    .get(&full)
                    .or_else(|| self.captures.get(name))
                    .copied()
                    .ok_or_else(|| ProveIrError::UnsupportedOperation {
                        description: format!(
                            "missing capture value `{name}` in constant expression"
                        ),
                        span: None,
                    })
            }
            CircuitExpr::BinOp { op, lhs, rhs } => {
                let l = self.eval_const_expr_at(depth, lhs)?;
                let r = self.eval_const_expr_at(depth, rhs)?;
                match op {
                    CircuitBinOp::Add => Ok(l.add(&r)),
                    CircuitBinOp::Sub => Ok(l.sub(&r)),
                    CircuitBinOp::Mul => Ok(l.mul(&r)),
                    CircuitBinOp::Div => {
                        l.div(&r).ok_or_else(|| ProveIrError::UnsupportedOperation {
                            description: "division by zero in constant expression".into(),
                            span: None,
                        })
                    }
                }
            }
            CircuitExpr::UnaryOp { op, operand } => {
                let v = self.eval_const_expr_at(depth, operand)?;
                match op {
                    CircuitUnaryOp::Neg => Ok(v.neg()),
                    CircuitUnaryOp::Not => Ok(if v.is_zero() {
                        FieldElement::<F>::one()
                    } else {
                        FieldElement::<F>::zero()
                    }),
                }
            }
            CircuitExpr::Var(name) | CircuitExpr::Input(name) => {
                if let Some(InstEnvValue::Scalar(ssa)) = self.env_get_at(depth, name) {
                    if let Some(value) = self.const_value_of(*ssa) {
                        return Ok(value);
                    }
                }
                Err(ProveIrError::UnsupportedOperation {
                    description: format!(
                        "variable `{name}` is not a compile-time constant in this context"
                    ),
                    span: None,
                })
            }
            CircuitExpr::IntDiv { lhs, rhs, .. } => {
                let l = self.eval_const_expr_u64_at(depth, lhs)?;
                let r = self.eval_const_expr_u64_at(depth, rhs)?;
                if r == 0 {
                    return Err(ProveIrError::UnsupportedOperation {
                        description: "integer division by zero in constant expression".into(),
                        span: None,
                    });
                }
                Ok(FieldElement::<F>::from_u64(l / r))
            }
            CircuitExpr::IntMod { lhs, rhs, .. } => {
                let l = self.eval_const_expr_u64_at(depth, lhs)?;
                let r = self.eval_const_expr_u64_at(depth, rhs)?;
                if r == 0 {
                    return Err(ProveIrError::UnsupportedOperation {
                        description: "modulo by zero in constant expression".into(),
                        span: None,
                    });
                }
                Ok(FieldElement::<F>::from_u64(l % r))
            }
            CircuitExpr::BitAnd { lhs, rhs, .. } => {
                let l = self.eval_const_expr_u64_at(depth, lhs)?;
                let r = self.eval_const_expr_u64_at(depth, rhs)?;
                Ok(FieldElement::<F>::from_u64(l & r))
            }
            CircuitExpr::BitOr { lhs, rhs, .. } => {
                let l = self.eval_const_expr_u64_at(depth, lhs)?;
                let r = self.eval_const_expr_u64_at(depth, rhs)?;
                Ok(FieldElement::<F>::from_u64(l | r))
            }
            CircuitExpr::BitXor { lhs, rhs, .. } => {
                let l = self.eval_const_expr_u64_at(depth, lhs)?;
                let r = self.eval_const_expr_u64_at(depth, rhs)?;
                Ok(FieldElement::<F>::from_u64(l ^ r))
            }
            // `BitNot` / `ShiftL` / `ShiftR` fold to exactly what their
            // bit-level lowering (`emit_bitnot`, `emit_shift_left`,
            // `emit_shift_right`) computes, and only when that lowering
            // would accept the operand. Anything else is an `Err`, which
            // sends the caller down the bit-level path so its
            // `Decompose(operand, num_bits)` rejects the value.
            CircuitExpr::BitNot { operand, num_bits } => {
                let v = self.eval_const_expr_at(depth, operand)?;
                const_bitnot(&v, *num_bits).ok_or_else(|| bitwise_fold_error("~", *num_bits))
            }
            CircuitExpr::ShiftL {
                operand,
                shift,
                num_bits,
            } => {
                let op_val = self.eval_const_expr_at(depth, operand)?;
                let shift_val = self.eval_const_expr_u64_at(depth, shift)?;
                const_shift_left(&op_val, shift_val, *num_bits)
                    .ok_or_else(|| bitwise_fold_error("<<", *num_bits))
            }
            CircuitExpr::ShiftR {
                operand,
                shift,
                num_bits,
            } => {
                let op_val = self.eval_const_expr_at(depth, operand)?;
                let shift_val = self.eval_const_expr_u64_at(depth, shift)?;
                const_shift_right(&op_val, shift_val, *num_bits)
                    .ok_or_else(|| bitwise_fold_error(">>", *num_bits))
            }
            CircuitExpr::Pow { base, exp } => {
                let b = self.eval_const_expr_at(depth, base)?;
                Ok(b.pow(&[*exp, 0, 0, 0]))
            }
            CircuitExpr::ArrayLen(name) => match self.env_get_at(depth, name) {
                Some(InstEnvValue::Array(elems)) => {
                    Ok(FieldElement::<F>::from_u64(elems.len() as u64))
                }
                _ => Err(ProveIrError::UnsupportedOperation {
                    description: format!("`{name}` is not an array in const eval"),
                    span: None,
                }),
            },
            CircuitExpr::ArrayIndex { array, index } => {
                let idx = fe_to_usize(&self.eval_const_expr_at(depth, index)?, array)?;
                match self.env_get_at(depth, array) {
                    Some(InstEnvValue::Array(elems)) => {
                        let ssa = elems.get(idx).copied().ok_or_else(|| {
                            ProveIrError::IndexOutOfBounds {
                                name: array.clone(),
                                index: idx,
                                length: elems.len(),
                                span: None,
                            }
                        })?;
                        if let Some(value) = self.const_value_of(ssa) {
                            return Ok(value);
                        }
                        Err(ProveIrError::UnsupportedOperation {
                            description: format!("`{array}[{idx}]` is not a compile-time constant"),
                            span: None,
                        })
                    }
                    _ => Err(ProveIrError::UnsupportedOperation {
                        description: format!("`{array}` is not an array"),
                        span: None,
                    }),
                }
            }
            CircuitExpr::Comparison { op, lhs, rhs } => {
                let l = self.eval_const_expr_at(depth, lhs)?;
                let r = self.eval_const_expr_at(depth, rhs)?;
                let ok = match op {
                    CircuitCmpOp::Eq => l == r,
                    CircuitCmpOp::Neq => l != r,
                    CircuitCmpOp::Lt => fe_to_u64(&l, "<")? < fe_to_u64(&r, "<")?,
                    CircuitCmpOp::Le => fe_to_u64(&l, "<=")? <= fe_to_u64(&r, "<=")?,
                    CircuitCmpOp::Gt => fe_to_u64(&l, ">")? > fe_to_u64(&r, ">")?,
                    CircuitCmpOp::Ge => fe_to_u64(&l, ">=")? >= fe_to_u64(&r, ">=")?,
                };
                Ok(if ok {
                    FieldElement::<F>::one()
                } else {
                    FieldElement::<F>::zero()
                })
            }
            CircuitExpr::BoolOp { op, lhs, rhs } => {
                let l = self.eval_const_expr_at(depth, lhs)?;
                let r = self.eval_const_expr_at(depth, rhs)?;
                let lb = !l.is_zero();
                let rb = !r.is_zero();
                let out = match op {
                    CircuitBoolOp::And => lb && rb,
                    CircuitBoolOp::Or => lb || rb,
                };
                Ok(if out {
                    FieldElement::<F>::one()
                } else {
                    FieldElement::<F>::zero()
                })
            }
            CircuitExpr::Mux {
                cond,
                if_true,
                if_false,
            } => {
                let c = self.eval_const_expr_at(depth, cond)?;
                if !c.is_zero() {
                    self.eval_const_expr_at(depth, if_true)
                } else {
                    self.eval_const_expr_at(depth, if_false)
                }
            }
            CircuitExpr::PoseidonHash { .. }
            | CircuitExpr::PoseidonMany(_)
            | CircuitExpr::RangeCheck { .. }
            | CircuitExpr::MerkleVerify { .. } => Err(ProveIrError::UnsupportedOperation {
                description: "gadget expression not allowed in const eval".into(),
                span: None,
            }),
        }
    }
}

fn bitwise_fold_error(op: &str, num_bits: u32) -> ProveIrError {
    ProveIrError::UnsupportedOperation {
        description: format!(
            "constant `{op}` does not fold: the operand does not fit in {num_bits} bits \
             or the result is not a field element"
        ),
        span: None,
    }
}

/// Number of significant bits of a 256-bit little-endian integer.
fn bit_len(limbs: &[u64; 4]) -> u32 {
    for i in (0..4).rev() {
        if limbs[i] != 0 {
            return (i as u32) * 64 + (64 - limbs[i].leading_zeros());
        }
    }
    0
}

/// `value < 2^num_bits` — the range `Decompose(value, num_bits)`
/// enforces. Only zero fits in zero bits.
fn fits_in_bits(limbs: &[u64; 4], num_bits: u32) -> bool {
    bit_len(limbs) <= num_bits
}

/// Keep the low `bits` bits of a 256-bit integer.
fn low_bits(limbs: &[u64; 4], bits: u32) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, limb) in limbs.iter().enumerate() {
        let lo = (i as u32) * 64;
        out[i] = if bits >= lo + 64 {
            *limb
        } else if bits > lo {
            limb & ((1u64 << (bits - lo)) - 1)
        } else {
            0
        };
    }
    out
}

/// Exact `limbs << shift` for `shift < 256`; the caller guarantees no
/// set bit is shifted out.
fn shl_limbs(limbs: &[u64; 4], shift: u32) -> [u64; 4] {
    let (words, bits) = ((shift / 64) as usize, shift % 64);
    let mut out = [0u64; 4];
    for i in words..4 {
        out[i] = limbs[i - words] << bits;
        if bits > 0 && i > words {
            out[i] |= limbs[i - words - 1] >> (64 - bits);
        }
    }
    out
}

/// `limbs >> shift` for `shift < 256`.
fn shr_limbs(limbs: &[u64; 4], shift: u32) -> [u64; 4] {
    let (words, bits) = ((shift / 64) as usize, shift % 64);
    let mut out = [0u64; 4];
    for i in 0..4 - words {
        out[i] = limbs[i + words] >> bits;
        if bits > 0 && i + words + 1 < 4 {
            out[i] |= limbs[i + words + 1] << (64 - bits);
        }
    }
    out
}

/// A 256-bit integer as a field element, or `None` when it is not
/// below the modulus.
fn exact_to_field<F: FieldBackend>(limbs: &[u64; 4]) -> Option<FieldElement<F>> {
    let mut bytes = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    FieldElement::<F>::from_le_bytes(&bytes)
}

/// Constant `~operand` over `num_bits` bits, as `emit_bitnot` computes
/// it: `Σ (1 - bit_i) · 2^i = (2^num_bits - 1) - operand`, summed in
/// the field (so a complement at the full modulus width wraps exactly
/// like the recomposition does). `None` when the operand does not fit
/// in `num_bits` bits.
pub(in crate::instantiate) fn const_bitnot<F: FieldBackend>(
    operand: &FieldElement<F>,
    num_bits: u32,
) -> Option<FieldElement<F>> {
    if !fits_in_bits(&operand.to_canonical(), num_bits) {
        return None;
    }
    let all_ones = FieldElement::<F>::from_u64(2)
        .pow(&[u64::from(num_bits), 0, 0, 0])
        .sub(&FieldElement::<F>::one());
    Some(all_ones.sub(operand))
}

/// Constant `operand << shift` truncated to `num_bits` bits, as
/// `emit_shift_left` computes it: the low `num_bits - shift` bits of
/// the operand moved up by `shift`, i.e. the exact integer
/// `(operand << shift) mod 2^num_bits` — never a product reduced mod
/// `p` first. `None` when the operand does not fit in `num_bits` bits,
/// or when the exact result is not below the modulus (possible only
/// at `num_bits >= ` the modulus width, where the bit-level path has
/// no unique decomposition either).
pub(in crate::instantiate) fn const_shift_left<F: FieldBackend>(
    operand: &FieldElement<F>,
    shift: u64,
    num_bits: u32,
) -> Option<FieldElement<F>> {
    let limbs = operand.to_canonical();
    if !fits_in_bits(&limbs, num_bits) {
        return None;
    }
    if shift >= u64::from(num_bits) {
        return Some(FieldElement::<F>::zero());
    }
    let shift = shift as u32;
    let kept = low_bits(&limbs, (num_bits - shift).min(256));
    if kept == [0; 4] {
        return Some(FieldElement::<F>::zero());
    }
    // Only reachable with `num_bits > 256`: the result needs more than
    // 256 bits, so it cannot be a field element.
    if bit_len(&kept) + shift > 256 {
        return None;
    }
    exact_to_field::<F>(&shl_limbs(&kept, shift))
}

/// Constant `operand >> shift`, as `emit_shift_right` computes it.
/// `None` when the operand does not fit in `num_bits` bits.
pub(in crate::instantiate) fn const_shift_right<F: FieldBackend>(
    operand: &FieldElement<F>,
    shift: u64,
    num_bits: u32,
) -> Option<FieldElement<F>> {
    let limbs = operand.to_canonical();
    if !fits_in_bits(&limbs, num_bits) {
        return None;
    }
    if shift >= u64::from(num_bits) || shift >= 256 {
        return Some(FieldElement::<F>::zero());
    }
    // A right shift only shrinks the value, so it stays below `p`.
    exact_to_field::<F>(&shr_limbs(&limbs, shift as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory::{Bls12_381Fr, Bn254Fr, GoldilocksFr};

    fn fe<F: FieldBackend>(v: u64) -> FieldElement<F> {
        FieldElement::<F>::from_u64(v)
    }

    fn pow2<F: FieldBackend>(e: u64) -> FieldElement<F> {
        fe::<F>(2).pow(&[e, 0, 0, 0])
    }

    #[test]
    fn shift_left_truncates_to_num_bits() {
        // 1 << 10 over 8 bits: the bit falls off the top.
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 10, 8), Some(fe(0)));
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 8, 8), Some(fe(0)));
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 7, 8), Some(fe(128)));
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(0xff), 4, 8), Some(fe(0xf0)));
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(5), 0, 8), Some(fe(5)));
        // Not `2^254 mod p`: bit 254 is truncated before any reduction.
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(2), 253, 254), Some(fe(0)));
        assert_eq!(
            const_shift_left::<Bn254Fr>(&fe(3), 253, 254),
            Some(pow2(253))
        );
        assert_ne!(pow2::<Bn254Fr>(254), fe(0));
    }

    #[test]
    fn shift_left_truncates_in_every_field() {
        // Not `3 * 2^63 mod p_goldilocks`.
        assert_eq!(
            const_shift_left::<GoldilocksFr>(&fe(3), 63, 64),
            Some(pow2(63))
        );
        assert_eq!(
            const_shift_left::<GoldilocksFr>(&fe(3), 63, 64),
            Some(fe(1 << 63))
        );
        assert_eq!(
            const_shift_left::<GoldilocksFr>(&fe(2), 63, 64),
            Some(fe(0))
        );
        assert_eq!(
            const_shift_left::<Bls12_381Fr>(&fe(3), 254, 255),
            Some(pow2(254))
        );
        assert_eq!(const_shift_left::<Bls12_381Fr>(&fe(1), 10, 8), Some(fe(0)));
    }

    /// Circom's `1 << 64` carries the default 254-bit width: it still
    /// folds, to the exact power of two.
    #[test]
    fn shift_left_at_the_default_width_folds_exactly() {
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 64, 254), Some(pow2(64)));
        assert_eq!(
            const_shift_left::<Bn254Fr>(&fe(1), 128, 254),
            Some(pow2(128))
        );
        assert_eq!(
            const_shift_left::<Bn254Fr>(&fe(1), 253, 254),
            Some(pow2(253))
        );
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 254, 254), Some(fe(0)));
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 1000, 254), Some(fe(0)));
        assert_eq!(
            const_shift_left::<Bn254Fr>(&fe(1), u64::MAX, 254),
            Some(fe(0))
        );
        // A multi-limb operand keeps every limb.
        let wide = pow2::<Bn254Fr>(100).add(&fe(7));
        assert_eq!(
            const_shift_left::<Bn254Fr>(&wide, 64, 254),
            Some(pow2::<Bn254Fr>(164).add(&fe::<Bn254Fr>(7).mul(&pow2(64))))
        );
    }

    /// The truncated integer must itself be a field element: at the
    /// modulus width it can land in `[p, 2^num_bits)`.
    #[test]
    fn shift_left_result_must_be_below_the_modulus() {
        // p_bn254 < 7 * 2^251 < 2^254.
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(7), 251, 254), None);
        assert!(const_shift_left::<Bn254Fr>(&fe(3), 252, 254).is_some());
        // p_goldilocks <= 2^64 - 2.
        assert_eq!(
            const_shift_left::<GoldilocksFr>(&fe(u64::MAX >> 1), 1, 64),
            None
        );
        // Widths past 256 bits: exact when it fits, rejected when not.
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 64, 300), Some(pow2(64)));
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 280, 300), None);
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 300, 300), Some(fe(0)));
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(0), 280, 300), Some(fe(0)));
    }

    #[test]
    fn out_of_range_operands_do_not_fold() {
        assert_eq!(const_bitnot::<Bn254Fr>(&fe(5), 0), None);
        assert_eq!(const_bitnot::<Bn254Fr>(&fe(255), 4), None);
        assert_eq!(const_bitnot::<Bn254Fr>(&fe(16), 4), None);
        assert_eq!(const_shift_right::<Bn254Fr>(&fe(255), 1, 4), None);
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(255), 1, 4), None);
        // …even when the shift alone would zero the result.
        assert_eq!(const_shift_right::<Bn254Fr>(&fe(255), 9, 4), None);
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(255), 9, 4), None);
        assert_eq!(const_shift_left::<Bn254Fr>(&fe(1), 0, 0), None);
        assert_eq!(const_shift_right::<Bn254Fr>(&pow2(64), 1, 64), None);
    }

    #[test]
    fn bitnot_flips_exactly_num_bits() {
        assert_eq!(const_bitnot::<Bn254Fr>(&fe(0), 0), Some(fe(0)));
        assert_eq!(const_bitnot::<Bn254Fr>(&fe(5), 4), Some(fe(10)));
        assert_eq!(const_bitnot::<Bn254Fr>(&fe(15), 4), Some(fe(0)));
        assert_eq!(const_bitnot::<Bn254Fr>(&fe(0), 64), Some(fe(u64::MAX)));
        assert_eq!(
            const_bitnot::<Bn254Fr>(&fe(0), 100),
            Some(pow2::<Bn254Fr>(100).sub(&fe(1)))
        );
        // An operand above 64 bits is complemented limb for limb.
        assert_eq!(
            const_bitnot::<Bn254Fr>(&pow2(99), 100),
            Some(pow2::<Bn254Fr>(99).sub(&fe(1)))
        );
        // The full default width wraps like the recomposition sum.
        assert_eq!(
            const_bitnot::<Bn254Fr>(&fe(5), 254),
            Some(pow2::<Bn254Fr>(254).sub(&fe(6)))
        );
    }

    #[test]
    fn shift_right_matches_the_bit_level_lowering() {
        assert_eq!(const_shift_right::<Bn254Fr>(&fe(0xf0), 4, 8), Some(fe(0xf)));
        assert_eq!(const_shift_right::<Bn254Fr>(&fe(0xf0), 8, 8), Some(fe(0)));
        assert_eq!(const_shift_right::<Bn254Fr>(&fe(0xf0), 300, 8), Some(fe(0)));
        assert_eq!(const_shift_right::<Bn254Fr>(&fe(0), 3, 0), Some(fe(0)));
        assert_eq!(
            const_shift_right::<Bn254Fr>(&pow2(200), 136, 254),
            Some(pow2(64))
        );
        assert_eq!(
            const_shift_right::<Bn254Fr>(&pow2::<Bn254Fr>(200).add(&fe(9)), 3, 254),
            Some(pow2::<Bn254Fr>(197).add(&fe(1)))
        );
        assert_eq!(
            const_shift_right::<GoldilocksFr>(&fe(1 << 63), 63, 64),
            Some(fe(1))
        );
    }
}
