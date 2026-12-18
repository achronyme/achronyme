use std::collections::HashSet;

use memory::{FieldBackend, FieldElement};

use crate::passes::dense::{ConstIndex, DefIndex, DenseVarSet};
use crate::types::{Instruction, IrProgram, SsaVar};

/// Try to decompose a variable as a weighted sum of booleans with power-of-2 coefficients.
///
/// Returns `Some(n)` where n is the number of contiguous bits {0, 1, ..., n-1}.
pub(super) fn try_extract_weighted_sum<F: FieldBackend>(
    var: SsaVar,
    program: &IrProgram<F>,
    def_index: &DefIndex,
    const_index: &ConstIndex,
    booleans: &DenseVarSet,
) -> Option<u32> {
    let terms = decompose_sum(var, program, def_index, const_index, booleans)?;

    if terms.is_empty() {
        return None;
    }

    // Validate: all bit positions are distinct
    let mut positions: HashSet<u32> = HashSet::new();
    for &(_, pos) in &terms {
        if !positions.insert(pos) {
            return None; // duplicate position
        }
    }

    // Validate: positions form a contiguous range {0, 1, ..., n-1}
    let n = terms.len() as u32;
    let max_pos = positions.iter().copied().max().unwrap_or(0);
    if max_pos != n - 1 {
        return None; // gap in positions
    }
    // min must be 0
    let min_pos = positions.iter().copied().min().unwrap_or(1);
    if min_pos != 0 {
        return None;
    }

    Some(n)
}

/// Upper bound on the nodes a weighted-sum walk may visit before giving
/// up.
///
/// A valid weighted bit sum has pairwise-distinct power-of-two
/// coefficients, each below the modulus, so it has at most
/// `MODULUS_BIT_SIZE` bit terms. Its `Add` tree therefore has fewer
/// than `2 * MODULUS_BIT_SIZE` nodes, plus whatever zero constants an
/// accumulator seed (`lc = 0; lc += ...`) leaves behind. Four times the
/// bit size (never below 1024) leaves generous room for those while
/// making the walk O(1) on the shapes that are *not* bit sums — a
/// 200,000-step `acc += x` chain is abandoned after this many nodes
/// instead of being traversed (and, in the old recursive form,
/// overflowing the stack).
///
/// Shared with the streaming twin in `fused::facts` and the certificate
/// replay in `cert`, which must give up on exactly the same inputs.
pub(crate) const fn weighted_sum_visit_cap<F: FieldBackend>() -> usize {
    let scaled = F::MODULUS_BIT_SIZE as usize * 4;
    if scaled > 1024 {
        scaled
    } else {
        1024
    }
}

/// Decompose a variable into `(boolean_var, bit_position)` pairs.
///
/// - `Add(lhs, rhs)` → decompose both sides, concatenate
/// - `Mul(bool, const_pow2)` → `[(bool, log2(const))]`
/// - boolean variable directly → `[(var, 0)]` (implicit coefficient 1 = 2^0)
///
/// Iterative pre-order walk over an explicit work stack (`rhs` pushed
/// before `lhs`, so terms come out in the same left-to-right order the
/// recursive formulation produced). The walk visits at most
/// [`weighted_sum_visit_cap`] nodes and never collects more than
/// `MODULUS_BIT_SIZE` terms — beyond that two terms must share a bit
/// position, which `try_extract_weighted_sum` rejects anyway.
fn decompose_sum<F: FieldBackend>(
    var: SsaVar,
    program: &IrProgram<F>,
    def_index: &DefIndex,
    const_index: &ConstIndex,
    booleans: &DenseVarSet,
) -> Option<Vec<(SsaVar, u32)>> {
    let visit_cap = weighted_sum_visit_cap::<F>();
    let term_cap = F::MODULUS_BIT_SIZE as usize;
    let mut terms: Vec<(SsaVar, u32)> = Vec::new();
    let mut stack: Vec<SsaVar> = vec![var];
    let mut visited = 0usize;

    while let Some(var) = stack.pop() {
        visited += 1;
        if visited > visit_cap {
            return None;
        }
        let Some(inst) = def_index.get(program, var) else {
            // Not defined in this program — if it's boolean, treat as bit 0
            if !booleans.contains(var) {
                return None;
            }
            terms.push((var, 0));
            if terms.len() > term_cap {
                return None;
            }
            continue;
        };

        let term = match inst {
            Instruction::Add { lhs, rhs, .. } => {
                stack.push(*rhs);
                stack.push(*lhs);
                continue;
            }
            Instruction::Mul { lhs, rhs, .. } => {
                mul_bit_term(*lhs, *rhs, program, const_index, booleans)?
            }
            Instruction::Const { value, .. } => {
                // A constant in the sum tree — only valid if it's zero (no contribution)
                if !value.is_zero() {
                    return None;
                }
                continue;
            }
            _ => {
                // Leaf: if the variable itself is boolean, it contributes bit 0 (coeff = 1 = 2^0)
                if !booleans.contains(var) {
                    return None;
                }
                (var, 0)
            }
        };
        terms.push(term);
        if terms.len() > term_cap {
            return None;
        }
    }

    Some(terms)
}

/// `Mul(bool, const_pow2)` in either operand order → `(bool, log2(const))`.
fn mul_bit_term<F: FieldBackend>(
    lhs: SsaVar,
    rhs: SsaVar,
    program: &IrProgram<F>,
    const_index: &ConstIndex,
    booleans: &DenseVarSet,
) -> Option<(SsaVar, u32)> {
    // Case 1: lhs is boolean, rhs is const power-of-2
    if booleans.contains(lhs) {
        if let Some(val) = const_index.get(program, rhs) {
            if let Some(exp) = is_power_of_two(val) {
                return Some((lhs, exp));
            }
        }
    }
    // Case 2: rhs is boolean, lhs is const power-of-2
    if booleans.contains(rhs) {
        if let Some(val) = const_index.get(program, lhs) {
            if let Some(exp) = is_power_of_two(val) {
                return Some((rhs, exp));
            }
        }
    }
    None
}

/// Check if a field element is a power of 2, returning `Some(exponent)` if so.
///
/// Works generically over any `FieldBackend` using canonical limb representation.
pub(super) fn is_power_of_two<F: FieldBackend>(val: &FieldElement<F>) -> Option<u32> {
    if val.is_zero() {
        return None;
    }

    let limbs = val.to_canonical();

    for (limb_idx, &limb) in limbs.iter().enumerate() {
        if limb != 0 {
            // All subsequent limbs must be zero
            if limbs[limb_idx + 1..].iter().all(|&l| l == 0) && limb.is_power_of_two() {
                return Some(limb_idx as u32 * 64 + limb.trailing_zeros());
            }
            return None;
        }
    }

    None
}
