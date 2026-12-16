//! Num2Bits(4)-shaped emission through the interner and back out as
//! `Vec<Instruction<F>>`.
//!
//! Not a semantics test — no R1CS compilation, no witness solving. It
//! pins the "emit into `InterningSink` → `materialize_interning_sink`"
//! path on a realistic shape:
//!
//! ```text
//!   in       : Input (witness)
//!   bit[0..4]: Decompose(in, 4) — 4 fresh wires + the operand alias
//!   one      : Const(1)
//!   for i in 0..4:
//!     AssertEq(bit[i], bit[i] * bit[i])      // boolean constraint
//! ```

mod common;

use common::*;
use ir_core::intern::{materialize_interning_sink, InterningSink, Visibility};
use ir_core::{Instruction, SsaVar};

fn num2bits_4() -> Vec<Instruction<F>> {
    let mut sink = InterningSink::<F>::new();
    let operand = input(&mut sink, "in", Visibility::Witness);
    let bits = decompose(&mut sink, operand, 4);
    konst(&mut sink, 1);
    for bit in bits {
        let squared = mul(&mut sink, bit, bit);
        assert_eq_effect(&mut sink, bit, squared);
    }
    materialize_interning_sink(sink)
}

#[test]
fn num2bits_4_contains_expected_variants() {
    let instrs = num2bits_4();
    let count = |pred: fn(&Instruction<F>) -> bool| instrs.iter().filter(|i| pred(i)).count();

    // One Input wire (the operand).
    assert_eq!(count(|i| matches!(i, Instruction::Input { .. })), 1);
    // One Decompose (into 4 bits).
    assert_eq!(count(|i| matches!(i, Instruction::Decompose { .. })), 1);
    // One Const (the literal 1).
    assert_eq!(count(|i| matches!(i, Instruction::Const { .. })), 1);
    // Four Muls — bit_i * bit_i differs per i, so no dedup here.
    assert_eq!(count(|i| matches!(i, Instruction::Mul { .. })), 4);
    // Four AssertEqs — the side-effect channel never dedups.
    assert_eq!(count(|i| matches!(i, Instruction::AssertEq { .. })), 4);
    assert_eq!(instrs.len(), 11);
}

#[test]
fn num2bits_4_decompose_binds_four_bit_results() {
    let instrs = num2bits_4();
    let (bit_results, num_bits, result, operand) = instrs
        .iter()
        .find_map(|i| match i {
            Instruction::Decompose {
                bit_results,
                num_bits,
                result,
                operand,
            } => Some((bit_results.clone(), *num_bits, *result, *operand)),
            _ => None,
        })
        .expect("Decompose present");
    assert_eq!(bit_results.len(), 4, "expected 4 bit_results");
    assert_eq!(num_bits, 4, "num_bits should match");
    assert_eq!(result, operand, "Decompose.result aliases its operand");
}

#[test]
fn num2bits_4_topological_order_preserved() {
    // Every instruction's operands must have appeared as a prior
    // `result` — standard topological invariant.
    let instrs = num2bits_4();
    let mut defined: std::collections::HashSet<SsaVar> = std::collections::HashSet::new();
    for inst in &instrs {
        let operands: Vec<SsaVar> = match inst {
            Instruction::Const { .. } | Instruction::Input { .. } => vec![],
            Instruction::Mul { lhs, rhs, .. } | Instruction::AssertEq { lhs, rhs, .. } => {
                vec![*lhs, *rhs]
            }
            Instruction::Decompose { operand, .. } => vec![*operand],
            other => panic!("unexpected instruction in Num2Bits(4): {other:?}"),
        };
        for op in operands {
            assert!(
                defined.contains(&op),
                "operand {op:?} used before definition in\n{inst:?}"
            );
        }
        defined.insert(inst.result_var());
        for extra in inst.extra_result_vars() {
            defined.insert(*extra);
        }
    }
}

#[test]
fn num2bits_4_materialize_is_deterministic() {
    // Two independent runs must produce identical materialized Vecs.
    let (a, b) = (num2bits_4(), num2bits_4());
    assert_eq!(a.len(), b.len());
    for (x, y) in a.iter().zip(b.iter()) {
        assert_eq!(format!("{x:?}"), format!("{y:?}"));
    }
}
