//! MIRROR CONTRACT: this pass is mirrored by the fused optimizer
//! (`crate::passes::fused`); any semantic change here must land in
//! the mirror too, plus a differential case in the fused parity
//! tests.

use std::collections::HashMap;

use memory::{FieldBackend, FieldElement};

use crate::passes::dense::DenseVarSet;
use crate::types::{Instruction, IrProgram, SsaVar};

/// Check whether a canonical field element strictly fits in `bits` bits (`val < 2^bits`).
///
/// Handles limb-boundary widths (`bits ∈ {0, 64, 128, 192, 256}`) without off-by-one.
pub(crate) fn fits_in_bits<F: FieldBackend>(val: &FieldElement<F>, bits: u32) -> bool {
    if bits >= 256 {
        return true;
    }
    let limbs = val.to_canonical();
    let full_limbs = (bits / 64) as usize;
    let rem_bits = bits % 64;
    if rem_bits == 0 {
        limbs[full_limbs..].iter().all(|&l| l == 0)
    } else {
        limbs[full_limbs] < (1u64 << rem_bits) && limbs[full_limbs + 1..].iter().all(|&l| l == 0)
    }
}

/// Constant folding pass.
///
/// Forward pass O(n). Tracks which SSA variables have known constant values.
/// If all operands of an arithmetic instruction are constants, replaces the
/// instruction with a `Const`.
pub fn constant_fold<F: FieldBackend>(program: &mut IrProgram<F>) {
    let mut constants: HashMap<SsaVar, FieldElement<F>> = HashMap::new();
    // Variables guaranteed to be in {0, 1} WITHOUT relying on any pure
    // instruction's operand precondition that DCE could later drop.
    let mut uncond_bool = DenseVarSet::new();
    let one = FieldElement::<F>::one();
    let is_bool_fe = |v: FieldElement<F>| v.is_zero() || v == one;
    let max_range_bits = F::PRIME_ID.modulus_bit_size().saturating_sub(1);
    let max_cmp_bits = F::PRIME_ID.modulus_bit_size().saturating_sub(2);
    // Decompose(Const(k), N) can't be replaced in-place (1 → N+1 instructions).
    // Collect them keyed by the *instruction index* so the expansion in
    // Loop 2 can re-match them positionally. Keying by `result_var` was
    // wrong: alias-style Decomposes (`Decompose { result, operand, .. }`
    // with `result == operand`) all share the same result var across
    // the program, so a result-keyed lookup ambiguously points at the
    // first entry only — every subsequent Decompose's bit_results are
    // dropped.
    let mut decompose_expansions: Vec<(usize, FieldElement<F>, Vec<SsaVar>)> = Vec::new();

    for (idx, inst) in program.instructions.iter_mut().enumerate() {
        match inst {
            Instruction::Const { result, value } => {
                constants.insert(*result, *value);
                if is_bool_fe(*value) {
                    uncond_bool.insert(*result);
                }
            }
            Instruction::Neg { result, operand } => {
                if let Some(v) = constants.get(operand) {
                    let folded = v.neg();
                    constants.insert(*result, folded);
                    if is_bool_fe(folded) {
                        uncond_bool.insert(*result);
                    }
                    *inst = Instruction::Const {
                        result: *result,
                        value: folded,
                    };
                }
            }
            Instruction::Add { result, lhs, rhs } => {
                let lhs_val = constants.get(lhs).copied();
                let rhs_val = constants.get(rhs).copied();
                // x + 0 → x, 0 + x → x
                if lhs_val.is_some_and(|v| v.is_zero()) {
                    if let Some(val) = rhs_val {
                        constants.insert(*result, val);
                        if is_bool_fe(val) {
                            uncond_bool.insert(*result);
                        }
                        *inst = Instruction::Const {
                            result: *result,
                            value: val,
                        };
                    }
                } else if rhs_val.is_some_and(|v| v.is_zero()) {
                    if let Some(val) = lhs_val {
                        constants.insert(*result, val);
                        if is_bool_fe(val) {
                            uncond_bool.insert(*result);
                        }
                        *inst = Instruction::Const {
                            result: *result,
                            value: val,
                        };
                    }
                } else if let (Some(a), Some(b)) = (lhs_val, rhs_val) {
                    let folded = a.add(&b);
                    constants.insert(*result, folded);
                    if is_bool_fe(folded) {
                        uncond_bool.insert(*result);
                    }
                    *inst = Instruction::Const {
                        result: *result,
                        value: folded,
                    };
                }
            }
            Instruction::Sub { result, lhs, rhs } => {
                if lhs == rhs {
                    // x - x → 0 regardless of whether x is constant
                    let r = *result;
                    constants.insert(r, FieldElement::<F>::zero());
                    uncond_bool.insert(r);
                    *inst = Instruction::Const {
                        result: r,
                        value: FieldElement::<F>::zero(),
                    };
                } else {
                    let lhs_val = constants.get(lhs).copied();
                    let rhs_val = constants.get(rhs).copied();
                    // x - 0 → x
                    if rhs_val.is_some_and(|v| v.is_zero()) {
                        if let Some(val) = lhs_val {
                            constants.insert(*result, val);
                            if is_bool_fe(val) {
                                uncond_bool.insert(*result);
                            }
                            *inst = Instruction::Const {
                                result: *result,
                                value: val,
                            };
                        }
                    } else if let (Some(a), Some(b)) = (lhs_val, rhs_val) {
                        let folded = a.sub(&b);
                        constants.insert(*result, folded);
                        if is_bool_fe(folded) {
                            uncond_bool.insert(*result);
                        }
                        *inst = Instruction::Const {
                            result: *result,
                            value: folded,
                        };
                    }
                }
            }
            Instruction::Mul { result, lhs, rhs } => {
                let lhs_val = constants.get(lhs).copied();
                let rhs_val = constants.get(rhs).copied();
                // x * 0 → 0, 0 * x → 0
                let lhs_zero = lhs_val.is_some_and(|v| v.is_zero());
                let rhs_zero = rhs_val.is_some_and(|v| v.is_zero());
                if lhs_zero || rhs_zero {
                    constants.insert(*result, FieldElement::<F>::zero());
                    uncond_bool.insert(*result);
                    *inst = Instruction::Const {
                        result: *result,
                        value: FieldElement::<F>::zero(),
                    };
                // x * 1 → x, 1 * x → x
                } else if lhs_val == Some(one) {
                    if let Some(val) = rhs_val {
                        constants.insert(*result, val);
                        if is_bool_fe(val) {
                            uncond_bool.insert(*result);
                        }
                        *inst = Instruction::Const {
                            result: *result,
                            value: val,
                        };
                    }
                } else if rhs_val == Some(one) {
                    if let Some(val) = lhs_val {
                        constants.insert(*result, val);
                        if is_bool_fe(val) {
                            uncond_bool.insert(*result);
                        }
                        *inst = Instruction::Const {
                            result: *result,
                            value: val,
                        };
                    }
                } else if let (Some(a), Some(b)) = (lhs_val, rhs_val) {
                    let folded = a.mul(&b);
                    constants.insert(*result, folded);
                    if is_bool_fe(folded) {
                        uncond_bool.insert(*result);
                    }
                    *inst = Instruction::Const {
                        result: *result,
                        value: folded,
                    };
                }
            }
            Instruction::Div { result, lhs, rhs } => {
                let r = *result;
                let l = *lhs;
                let rh = *rhs;
                // x / x → 1, and 0 / x → 0, ONLY when the denominator is a known
                // non-zero constant. If the denominator is a witness, R1CS emits
                // `rhs * rhs_inv = 1` enforcing `rhs != 0`, which folding would drop.
                let mut folded_self = false;
                if l == rh {
                    if let Some(val) = constants.get(&l).copied() {
                        if !val.is_zero() {
                            constants.insert(r, one);
                            uncond_bool.insert(r);
                            *inst = Instruction::Const {
                                result: r,
                                value: one,
                            };
                            folded_self = true;
                        }
                    }
                }
                if !folded_self {
                    let lhs_val = constants.get(&l).copied();
                    let rhs_val = constants.get(&rh).copied();
                    // 0 / c → 0 only when c is a known non-zero constant
                    if lhs_val.is_some_and(|v| v.is_zero()) && rhs_val.is_some_and(|v| !v.is_zero())
                    {
                        constants.insert(r, FieldElement::<F>::zero());
                        uncond_bool.insert(r);
                        *inst = Instruction::Const {
                            result: r,
                            value: FieldElement::<F>::zero(),
                        };
                    // x / 1 → x
                    } else if rhs_val == Some(one) {
                        if let Some(val) = lhs_val {
                            constants.insert(r, val);
                            if is_bool_fe(val) {
                                uncond_bool.insert(r);
                            }
                            *inst = Instruction::Const {
                                result: r,
                                value: val,
                            };
                        }
                    } else if let (Some(a), Some(b)) = (lhs_val, rhs_val) {
                        if let Some(inv) = b.inv() {
                            let folded = a.mul(&inv);
                            constants.insert(r, folded);
                            if is_bool_fe(folded) {
                                uncond_bool.insert(r);
                            }
                            *inst = Instruction::Const {
                                result: r,
                                value: folded,
                            };
                        }
                    }
                }
            }
            // Mux with boolean constant condition or equal branches with boolean cond
            Instruction::Mux {
                result,
                cond,
                if_true,
                if_false,
            } => {
                let cond_val = constants.get(cond).copied();
                let true_val = constants.get(if_true).copied();
                let false_val = constants.get(if_false).copied();
                // Equal branches: mux(c, k, k) → k ONLY when c is unconditionally boolean
                // (otherwise R1CS emits `c * (1 - c) = 0`, which folding would drop).
                if let (Some(t), Some(f)) = (true_val, false_val) {
                    if t == f && uncond_bool.contains(*cond) {
                        constants.insert(*result, t);
                        if is_bool_fe(t) {
                            uncond_bool.insert(*result);
                        }
                        *inst = Instruction::Const {
                            result: *result,
                            value: t,
                        };
                    } else if let Some(c) = cond_val {
                        // Only fold when c ∈ {0, 1}; non-boolean constants must keep the
                        // Mux so R1CS rejects them via `c * (1 - c) = 0`.
                        if is_bool_fe(c) {
                            let val = if c.is_zero() { f } else { t };
                            constants.insert(*result, val);
                            if is_bool_fe(val) {
                                uncond_bool.insert(*result);
                            }
                            *inst = Instruction::Const {
                                result: *result,
                                value: val,
                            };
                        }
                    }
                } else if let Some(c) = cond_val {
                    if c.is_zero() {
                        if let Some(val) = false_val {
                            constants.insert(*result, val);
                            if is_bool_fe(val) {
                                uncond_bool.insert(*result);
                            }
                            *inst = Instruction::Const {
                                result: *result,
                                value: val,
                            };
                        }
                    } else if c == one {
                        if let Some(val) = true_val {
                            constants.insert(*result, val);
                            if is_bool_fe(val) {
                                uncond_bool.insert(*result);
                            }
                            *inst = Instruction::Const {
                                result: *result,
                                value: val,
                            };
                        }
                    }
                }
            }
            // RangeCheck: if operand is constant and fits in bits, propagate constant
            Instruction::RangeCheck {
                result,
                operand,
                bits,
            } => {
                if *bits == 1 {
                    uncond_bool.insert(*operand);
                    uncond_bool.insert(*result);
                }
                if *bits <= max_range_bits {
                    if let Some(val) = constants.get(operand).copied() {
                        if fits_in_bits(&val, *bits) {
                            constants.insert(*result, val);
                            if is_bool_fe(val) {
                                uncond_bool.insert(*result);
                            }
                        }
                    }
                }
            }
            Instruction::Not { result, operand } => {
                if let Some(v) = constants.get(operand) {
                    // Only fold if operand is actually boolean (0 or 1).
                    // Non-boolean values must keep the instruction so the
                    // boolean enforcement constraint is emitted in the circuit.
                    if is_bool_fe(*v) {
                        let folded = if v.is_zero() {
                            one
                        } else {
                            FieldElement::<F>::zero()
                        };
                        constants.insert(*result, folded);
                        uncond_bool.insert(*result);
                        *inst = Instruction::Const {
                            result: *result,
                            value: folded,
                        };
                    }
                } else if uncond_bool.contains(*operand) {
                    uncond_bool.insert(*result);
                }
            }
            Instruction::And { result, lhs, rhs } => {
                let lhs_val = constants.get(lhs).copied();
                let rhs_val = constants.get(rhs).copied();
                let both_bool = uncond_bool.contains(*lhs) && uncond_bool.contains(*rhs);
                // Short-circuit 0 && x = 0 ONLY when the other operand is also
                // unconditionally boolean — otherwise R1CS enforces `x * (1 - x) = 0`,
                // which folding would drop.
                if both_bool
                    && (lhs_val.is_some_and(|v| v.is_zero())
                        || rhs_val.is_some_and(|v| v.is_zero()))
                {
                    constants.insert(*result, FieldElement::<F>::zero());
                    uncond_bool.insert(*result);
                    *inst = Instruction::Const {
                        result: *result,
                        value: FieldElement::<F>::zero(),
                    };
                } else if let (Some(a), Some(b)) = (lhs_val, rhs_val) {
                    // Only fold if both operands are actually boolean.
                    if is_bool_fe(a) && is_bool_fe(b) {
                        let folded = a.mul(&b);
                        constants.insert(*result, folded);
                        uncond_bool.insert(*result);
                        *inst = Instruction::Const {
                            result: *result,
                            value: folded,
                        };
                    }
                } else if both_bool {
                    uncond_bool.insert(*result);
                }
            }
            Instruction::Or { result, lhs, rhs } => {
                let lhs_val = constants.get(lhs).copied();
                let rhs_val = constants.get(rhs).copied();
                let both_bool = uncond_bool.contains(*lhs) && uncond_bool.contains(*rhs);
                // Short-circuit 1 || x = 1 ONLY when the other operand is also
                // unconditionally boolean — otherwise R1CS enforces `x * (1 - x) = 0`,
                // which folding would drop.
                if both_bool && (lhs_val == Some(one) || rhs_val == Some(one)) {
                    constants.insert(*result, one);
                    uncond_bool.insert(*result);
                    *inst = Instruction::Const {
                        result: *result,
                        value: one,
                    };
                } else if let (Some(a), Some(b)) = (lhs_val, rhs_val) {
                    // Only fold if both operands are actually boolean.
                    if is_bool_fe(a) && is_bool_fe(b) {
                        // a + b - a*b
                        let folded = a.add(&b).sub(&a.mul(&b));
                        constants.insert(*result, folded);
                        uncond_bool.insert(*result);
                        *inst = Instruction::Const {
                            result: *result,
                            value: folded,
                        };
                    }
                } else if both_bool {
                    uncond_bool.insert(*result);
                }
            }
            Instruction::IsEq { result, lhs, rhs } => {
                uncond_bool.insert(*result);
                if let (Some(a), Some(b)) = (constants.get(lhs), constants.get(rhs)) {
                    let folded = if a == b {
                        one
                    } else {
                        FieldElement::<F>::zero()
                    };
                    constants.insert(*result, folded);
                    *inst = Instruction::Const {
                        result: *result,
                        value: folded,
                    };
                }
            }
            Instruction::IsNeq { result, lhs, rhs } => {
                uncond_bool.insert(*result);
                if let (Some(a), Some(b)) = (constants.get(lhs), constants.get(rhs)) {
                    let folded = if a != b {
                        one
                    } else {
                        FieldElement::<F>::zero()
                    };
                    constants.insert(*result, folded);
                    *inst = Instruction::Const {
                        result: *result,
                        value: folded,
                    };
                }
            }
            Instruction::IsLt { result, lhs, rhs } => {
                if let (Some(a), Some(b)) = (constants.get(lhs), constants.get(rhs)) {
                    // Unbounded IsLt enforces default_range_bits on both operands in R1CS;
                    // only fold when both constants fit in that safe comparison range.
                    if fits_in_bits(a, max_cmp_bits) && fits_in_bits(b, max_cmp_bits) {
                        let la = a.to_canonical();
                        let lb = b.to_canonical();
                        let less = (la[3], la[2], la[1], la[0]) < (lb[3], lb[2], lb[1], lb[0]);
                        let folded = if less { one } else { FieldElement::<F>::zero() };
                        constants.insert(*result, folded);
                        uncond_bool.insert(*result);
                        *inst = Instruction::Const {
                            result: *result,
                            value: folded,
                        };
                    }
                }
            }
            Instruction::IsLtBounded {
                result,
                lhs,
                rhs,
                bitwidth,
            } => {
                if let (Some(a), Some(b)) = (constants.get(lhs), constants.get(rhs)) {
                    if *bitwidth <= max_cmp_bits
                        && fits_in_bits(a, *bitwidth)
                        && fits_in_bits(b, *bitwidth)
                    {
                        let la = a.to_canonical();
                        let lb = b.to_canonical();
                        let less = (la[3], la[2], la[1], la[0]) < (lb[3], lb[2], lb[1], lb[0]);
                        let folded = if less { one } else { FieldElement::<F>::zero() };
                        constants.insert(*result, folded);
                        uncond_bool.insert(*result);
                        *inst = Instruction::Const {
                            result: *result,
                            value: folded,
                        };
                    }
                }
            }
            Instruction::IsLe { result, lhs, rhs } => {
                if let (Some(a), Some(b)) = (constants.get(lhs), constants.get(rhs)) {
                    if fits_in_bits(a, max_cmp_bits) && fits_in_bits(b, max_cmp_bits) {
                        let la = a.to_canonical();
                        let lb = b.to_canonical();
                        let le = (la[3], la[2], la[1], la[0]) <= (lb[3], lb[2], lb[1], lb[0]);
                        let folded = if le { one } else { FieldElement::<F>::zero() };
                        constants.insert(*result, folded);
                        uncond_bool.insert(*result);
                        *inst = Instruction::Const {
                            result: *result,
                            value: folded,
                        };
                    }
                }
            }
            Instruction::IsLeBounded {
                result,
                lhs,
                rhs,
                bitwidth,
            } => {
                if let (Some(a), Some(b)) = (constants.get(lhs), constants.get(rhs)) {
                    if *bitwidth <= max_cmp_bits
                        && fits_in_bits(a, *bitwidth)
                        && fits_in_bits(b, *bitwidth)
                    {
                        let la = a.to_canonical();
                        let lb = b.to_canonical();
                        let le = (la[3], la[2], la[1], la[0]) <= (lb[3], lb[2], lb[1], lb[0]);
                        let folded = if le { one } else { FieldElement::<F>::zero() };
                        constants.insert(*result, folded);
                        uncond_bool.insert(*result);
                        *inst = Instruction::Const {
                            result: *result,
                            value: folded,
                        };
                    }
                }
            }
            Instruction::Assert {
                result, operand, ..
            } => {
                // Assert is side-effecting (never DCE'd) and enforces operand == 1.
                uncond_bool.insert(*operand);
                uncond_bool.insert(*result);
            }
            // Decompose(Const(k), N): fold to N constant bits ONLY when k < 2^N,
            // N <= modulus_bit_size - 1, and bit_results.len() == N. Otherwise
            // R1CS would reject the circuit as UNSAT or invalid.
            Instruction::Decompose {
                result,
                bit_results,
                operand,
                num_bits,
            } => {
                for bit_var in bit_results.iter() {
                    uncond_bool.insert(*bit_var);
                }
                if *num_bits <= max_range_bits && bit_results.len() == *num_bits as usize {
                    if let Some(val) = constants.get(operand).copied() {
                        if fits_in_bits(&val, *num_bits) {
                            let limbs = val.to_canonical();
                            for (i, bit_var) in bit_results.iter().enumerate() {
                                let limb_idx = i / 64;
                                let bit_idx = i % 64;
                                let bit = if limb_idx < 4 {
                                    (limbs[limb_idx] >> bit_idx) & 1
                                } else {
                                    0
                                };
                                let bit_val = if bit == 1 {
                                    one
                                } else {
                                    FieldElement::<F>::zero()
                                };
                                constants.insert(*bit_var, bit_val);
                            }
                            constants.insert(*result, val);
                            if is_bool_fe(val) {
                                uncond_bool.insert(*result);
                            }
                            let bits: Vec<SsaVar> = bit_results.clone();
                            *inst = Instruction::Const {
                                result: *result,
                                value: val,
                            };
                            decompose_expansions.push((idx, val, bits));
                        }
                    }
                }
            }
            // Input, AssertEq, PoseidonHash, IntDiv, IntMod, WitnessCall — no folding
            _ => {}
        }
    }

    // Expand constant Decompose: insert Const instructions for each bit
    // immediately after the Decompose's original position. The
    // decompose_expansions vec is naturally sorted by `idx` because we
    // pushed in walk order; we sweep it in lockstep with the drain.
    if !decompose_expansions.is_empty() {
        let total_extra: usize = decompose_expansions.iter().map(|(_, _, b)| b.len()).sum();
        let mut new_instructions = Vec::with_capacity(program.len() + total_extra);
        let mut next_exp = 0usize;

        for (idx, inst) in program.drain_instructions().enumerate() {
            new_instructions.push(inst);
            if next_exp < decompose_expansions.len() && decompose_expansions[next_exp].0 == idx {
                let (_, val, bits) = &decompose_expansions[next_exp];
                let limbs = val.to_canonical();
                for (i, bit_var) in bits.iter().enumerate() {
                    let limb_idx = i / 64;
                    let bit_idx = i % 64;
                    let bit = if limb_idx < 4 {
                        (limbs[limb_idx] >> bit_idx) & 1
                    } else {
                        0
                    };
                    let bit_val = if bit == 1 {
                        FieldElement::<F>::one()
                    } else {
                        FieldElement::<F>::zero()
                    };
                    new_instructions.push(Instruction::Const {
                        result: *bit_var,
                        value: bit_val,
                    });
                }
                next_exp += 1;
            }
        }
        program.instructions = new_instructions;
    }
}

#[cfg(test)]
mod tests;
