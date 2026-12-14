use std::collections::HashSet;

use ir_core::{Instruction, IrProgram, SsaVar, Visibility};
use memory::FieldElement;

use super::constant_fold;

/// Regression for issue #86: the SHA-256(64) Lysis pipeline emits
/// many "alias-style" Decomposes — `Decompose { result, operand,
/// .. }` with `result == operand` (RangeCheck-shaped, used to
/// constrain that an existing var fits in N bits while exposing
/// the bit_results as new SSA wires). The pre-fix expansion logic
/// keyed by `result_var()`; with hundreds of alias-Decomposes
/// all reporting `result_var == %390`, only the first entry's
/// bit_results were emitted, and every later Decompose's
/// bit_results dangled. This test materialises that pattern with
/// two alias-Decomposes sharing a result var and asserts both
/// bit_var-Consts come out alive.
#[test]
fn alias_decompose_with_shared_result_emits_all_bit_consts() {
    let mut p: IrProgram = IrProgram::new();
    let v_const = SsaVar(0);
    let bit_a = SsaVar(1);
    let bit_b = SsaVar(2);
    // %0 = Const(1) — the "alias" var that two Decomposes share as result.
    p.push(Instruction::Const {
        result: v_const,
        value: FieldElement::from_u64(1),
    });
    // First alias-Decompose: result == operand == %0, bit_results = [%1].
    p.push(Instruction::Decompose {
        result: v_const,
        bit_results: vec![bit_a],
        operand: v_const,
        num_bits: 1,
    });
    // Second alias-Decompose with the same result var. Pre-fix this
    // entry's bit_results were dropped because the first entry's
    // expansion shadowed it.
    p.push(Instruction::Decompose {
        result: v_const,
        bit_results: vec![bit_b],
        operand: v_const,
        num_bits: 1,
    });
    p.next_var = 3;

    constant_fold(&mut p);

    // Both bit_vars must end up defined as Const{1}.
    let const_results: HashSet<SsaVar> = p
        .iter()
        .filter_map(|i| match i {
            Instruction::Const { result, value } if *value == FieldElement::one() => Some(*result),
            _ => None,
        })
        .collect();
    assert!(
        const_results.contains(&bit_a),
        "bit_a (first alias Decompose) should be folded to Const(1)"
    );
    assert!(
        const_results.contains(&bit_b),
        "bit_b (second alias Decompose) should be folded to Const(1) — \
         pre-fix this was dropped because expansion was keyed by result_var",
    );
}

/// Three alias-Decomposes — exercise that expansion handles >2
/// entries with the same result var without offset drift.
#[test]
fn alias_decompose_chain_emits_each_bit_distinctly() {
    let mut p: IrProgram = IrProgram::new();
    let v = SsaVar(0);
    let bit_groups = [
        [SsaVar(1), SsaVar(2), SsaVar(3)],
        [SsaVar(4), SsaVar(5), SsaVar(6)],
        [SsaVar(7), SsaVar(8), SsaVar(9)],
    ];
    p.push(Instruction::Const {
        result: v,
        value: FieldElement::from_u64(5), // 0b101 — fits in 3 bits
    });
    for group in &bit_groups {
        p.push(Instruction::Decompose {
            result: v,
            bit_results: group.to_vec(),
            operand: v,
            num_bits: 3,
        });
    }
    p.next_var = 10;

    constant_fold(&mut p);

    let expected = [
        FieldElement::one(),
        FieldElement::zero(),
        FieldElement::one(),
    ];
    for group in &bit_groups {
        for (&b, &want) in group.iter().zip(expected.iter()) {
            let defined = p.iter().any(|i| {
                matches!(i, Instruction::Const { result, value }
                    if *result == b && *value == want)
            });
            assert!(defined, "{b} should be Const({want:?})");
        }
    }
}

/// Regression for Lean counterexample `constFold_decompose_overflow_unsound_counterexample`:
/// `Decompose(Const(5), num_bits = 1)` is UNSAT in R1CS because `5 >= 2^1`;
/// `constant_fold` must NOT fold it into a satisfiable `Const(1)` bit.
#[test]
fn decompose_overflow_constant_not_folded() {
    let mut p: IrProgram = IrProgram::new();
    let v = SsaVar(0);
    let b0 = SsaVar(1);
    p.push(Instruction::Const {
        result: v,
        value: FieldElement::from_u64(5),
    });
    p.push(Instruction::Decompose {
        result: v,
        bit_results: vec![b0],
        operand: v,
        num_bits: 1,
    });
    p.next_var = 2;

    constant_fold(&mut p);

    assert!(
        matches!(
            &p.instructions[1],
            Instruction::Decompose { num_bits: 1, .. }
        ),
        "Decompose(Const(5), 1) must NOT fold because 5 >= 2^1"
    );
}

/// Regression for `fits_in_bits` off-by-one at limb boundaries (`bits ∈ {64, 128, 192}`).
#[test]
fn fits_in_bits_limb_boundaries() {
    use super::fits_in_bits;
    use memory::Bn254Fr;

    let two = FieldElement::<Bn254Fr>::from_u64(2);
    let mut pow = FieldElement::<Bn254Fr>::one();
    for exp in 0u32..=192 {
        if matches!(exp, 0 | 1 | 63 | 64 | 65 | 127 | 128 | 129 | 191 | 192) {
            // 2^exp does NOT fit in `exp` bits, but `2^exp - 1` does (for exp > 0)
            assert!(
                !fits_in_bits(&pow, exp),
                "2^{exp} must NOT fit in {exp} bits"
            );
            if exp > 0 {
                let below = pow.sub(&FieldElement::one());
                assert!(
                    fits_in_bits(&below, exp),
                    "2^{exp} - 1 MUST fit in {exp} bits"
                );
            }
            assert!(
                fits_in_bits(&pow, exp + 1),
                "2^{exp} MUST fit in {} bits",
                exp + 1
            );
        }
        pow = pow.mul(&two);
    }
}

/// Sanity: a single non-alias Decompose still folds correctly
/// (the original happy path the pre-fix code handled).
#[test]
fn non_alias_decompose_still_folds() {
    let mut p: IrProgram = IrProgram::new();
    let v_in = SsaVar(0);
    let v_alias = SsaVar(1);
    let bit_0 = SsaVar(2);
    let bit_1 = SsaVar(3);
    p.push(Instruction::Const {
        result: v_in,
        value: FieldElement::from_u64(2), // binary 10
    });
    p.push(Instruction::Input {
        result: v_alias,
        name: "y".into(),
        visibility: Visibility::Witness,
    });
    // Non-alias Decompose: result != operand.
    p.push(Instruction::Decompose {
        result: v_alias,
        bit_results: vec![bit_0, bit_1],
        operand: v_in,
        num_bits: 2,
    });
    p.next_var = 4;

    constant_fold(&mut p);

    // bit_0 = LSB(2) = 0; bit_1 = next bit = 1
    let bit_0_val = p.iter().find_map(|i| match i {
        Instruction::Const { result, value } if *result == bit_0 => Some(*value),
        _ => None,
    });
    let bit_1_val = p.iter().find_map(|i| match i {
        Instruction::Const { result, value } if *result == bit_1 => Some(*value),
        _ => None,
    });
    assert_eq!(bit_0_val, Some(FieldElement::zero()));
    assert_eq!(bit_1_val, Some(FieldElement::one()));
}
