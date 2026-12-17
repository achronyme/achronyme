use std::cmp::Ordering;

use memory::{FieldBackend, FieldElement};
use num_bigint::BigUint;

// ---------------------------------------------------------------------------
// 256-bit integer helpers (4 × u64 limbs, little-endian)
// ---------------------------------------------------------------------------

/// Right-shift a 4-limb integer by `shift` bits.
#[allow(clippy::needless_range_loop)]
pub(super) fn shift_right_limbs(limbs: [u64; 4], shift: u32) -> [u64; 4] {
    if shift >= 256 {
        return [0; 4];
    }
    let word_shift = (shift / 64) as usize;
    let bit_shift = shift % 64;
    let mut result = [0u64; 4];
    for i in 0..4 {
        let src = i + word_shift;
        if src < 4 {
            result[i] = limbs[src] >> bit_shift;
            if bit_shift > 0 && src + 1 < 4 {
                result[i] |= limbs[src + 1] << (64 - bit_shift);
            }
        }
    }
    result
}

/// Left-shift a 4-limb integer by `shift` bits.
#[allow(clippy::needless_range_loop)]
pub(super) fn shift_left_limbs(limbs: [u64; 4], shift: u32) -> [u64; 4] {
    if shift >= 256 {
        return [0; 4];
    }
    let word_shift = (shift / 64) as usize;
    let bit_shift = shift % 64;
    let mut result = [0u64; 4];
    for i in 0..4 {
        if i >= word_shift {
            let src = i - word_shift;
            result[i] = limbs[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                result[i] |= limbs[src - 1] >> (64 - bit_shift);
            }
        }
    }
    result
}

/// Create a bitmask with `num_bits` set bits (as 4 limbs).
pub(super) fn bit_mask_limbs(num_bits: u32) -> [u64; 4] {
    let mut mask = [0u64; 4];
    for i in 0..4 {
        let bits_in_limb = num_bits.saturating_sub(i as u32 * 64).min(64);
        if bits_in_limb == 64 {
            mask[i as usize] = u64::MAX;
        } else if bits_in_limb > 0 {
            mask[i as usize] = (1u64 << bits_in_limb) - 1;
        }
    }
    mask
}

/// Compare two 4-limb little-endian integers (most significant limb
/// first — a plain `[u64; 4]` comparison would order by the *low* limb).
pub(super) fn cmp_limbs(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

/// Circom ordering of two field elements: `<`, `<=`, `>`, `>=` compare
/// `val(x)`, where `val(x) = x` for `x <= (p - 1) / 2` and `x - p`
/// above it.
///
/// `x` is in the negative half exactly when `x > p - x`, i.e. when its
/// canonical representative exceeds that of `-x`, so no modulus
/// constant is needed and the rule holds for every odd prime. Two
/// operands in the same half order like their canonical
/// representatives.
pub(super) fn signed_cmp<F: FieldBackend>(l: &FieldElement<F>, r: &FieldElement<F>) -> Ordering {
    let lc = l.to_canonical();
    let rc = r.to_canonical();
    let l_neg = cmp_limbs(&lc, &l.neg().to_canonical()) == Ordering::Greater;
    let r_neg = cmp_limbs(&rc, &r.neg().to_canonical()) == Ordering::Greater;
    match (l_neg, r_neg) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => cmp_limbs(&lc, &rc),
    }
}

/// Unsigned integer `(l / r, l % r)` on canonical representatives —
/// Circom's `\` and `%`. `None` when `r == 0`. Both results are `<= l`,
/// hence valid canonical representatives.
pub(super) fn int_div_rem_limbs(l: [u64; 4], r: [u64; 4]) -> Option<([u64; 4], [u64; 4])> {
    if r == [0; 4] {
        return None;
    }
    if l[1] == 0 && l[2] == 0 && l[3] == 0 && r[1] == 0 && r[2] == 0 && r[3] == 0 {
        return Some(([l[0] / r[0], 0, 0, 0], [l[0] % r[0], 0, 0, 0]));
    }
    let (lb, rb) = (limbs_to_big(l), limbs_to_big(r));
    let q = &lb / &rb;
    let rem = lb - &q * rb;
    Some((big_to_limbs(&q), big_to_limbs(&rem)))
}

fn limbs_to_big(limbs: [u64; 4]) -> BigUint {
    let mut bytes = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    BigUint::from_bytes_le(&bytes)
}

fn big_to_limbs(n: &BigUint) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (slot, digit) in out.iter_mut().zip(n.iter_u64_digits()) {
        *slot = digit;
    }
    out
}
