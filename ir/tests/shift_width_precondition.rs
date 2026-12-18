//! A shift by `shift >= num_bits` shifts every bit of the `num_bits`-wide
//! operand out, so its value is `0` — but only if the operand really
//! fits in `num_bits`. Every other shift amount enforces that through
//! its `Decompose(operand, num_bits)`; the shifted-out branch used to
//! return `Const(0)` with no constraint on the operand at all. It now
//! emits `RangeCheck(operand, num_bits)`, so the width precondition
//! holds on every branch.

use std::collections::HashMap;

use ir::eval::{evaluate, EvalError};
use ir::{Instruction, IrProgram};
use ir_core::IrType;
use ir_forge::{CircuitExpr, CircuitNode, ProveIR, ProveInputDecl};
use memory::{Bn254Fr, FieldElement};

type Fe = FieldElement<Bn254Fr>;

fn witness(name: &str) -> ProveInputDecl {
    ProveInputDecl {
        name: name.to_string(),
        array_size: None,
        ir_type: IrType::Field,
    }
}

/// `assert_eq(x <shift> shift_amount, out)` with a `num_bits`-wide shift.
fn shift_program(left: bool, shift_amount: u64, num_bits: u32) -> IrProgram<Bn254Fr> {
    let operand = Box::new(CircuitExpr::Input("x".to_string()));
    let shift = Box::new(CircuitExpr::Const(ir_forge::FieldConst::from_u64(
        shift_amount,
    )));
    let shifted = if left {
        CircuitExpr::ShiftL {
            operand,
            shift,
            num_bits,
        }
    } else {
        CircuitExpr::ShiftR {
            operand,
            shift,
            num_bits,
        }
    };
    let prove_ir = ProveIR {
        name: None,
        public_inputs: vec![witness("out")],
        witness_inputs: vec![witness("x")],
        captures: Vec::new(),
        body: vec![CircuitNode::AssertEq {
            lhs: shifted,
            rhs: CircuitExpr::Input("out".to_string()),
            message: None,
            span: None,
        }],
        capture_arrays: Vec::new(),
        component_bodies: HashMap::new(),
    };
    prove_ir
        .instantiate::<Bn254Fr>(&HashMap::new(), None)
        .expect("instantiate")
}

fn inputs(x: u64, out: u64) -> HashMap<String, Fe> {
    HashMap::from([
        ("x".to_string(), Fe::from_u64(x)),
        ("out".to_string(), Fe::from_u64(out)),
    ])
}

fn range_checks(program: &IrProgram<Bn254Fr>) -> Vec<u32> {
    program
        .instructions
        .iter()
        .filter_map(|inst| match inst {
            Instruction::RangeCheck { bits, .. } => Some(*bits),
            _ => None,
        })
        .collect()
}

#[test]
fn shift_past_width_range_checks_the_operand() {
    for left in [false, true] {
        for shift_amount in [4u64, 5, 200] {
            let program = shift_program(left, shift_amount, 4);
            assert_eq!(
                range_checks(&program),
                vec![4],
                "left={left} shift={shift_amount}: operand must be range-checked to num_bits"
            );

            // In range (x < 2^4): the shift yields 0.
            evaluate(&program, &inputs(15, 0)).expect("in-range operand shifts out to 0");

            // Out of range (x >= 2^4): rejected, never silently 0.
            for x in [16u64, 17, 1 << 20] {
                let err = evaluate(&program, &inputs(x, 0))
                    .expect_err("out-of-range operand must be rejected");
                assert!(
                    matches!(*err, EvalError::RangeCheckFailed { bits: 4, .. }),
                    "left={left} shift={shift_amount} x={x}: unexpected error {err}"
                );
            }
        }
    }
}

#[test]
fn zero_width_shift_pins_the_operand_to_zero() {
    for left in [false, true] {
        let program = shift_program(left, 0, 0);
        assert_eq!(range_checks(&program), vec![0]);
        evaluate(&program, &inputs(0, 0)).expect("0 fits in 0 bits");
        let err = evaluate(&program, &inputs(1, 0)).expect_err("1 does not fit in 0 bits");
        assert!(matches!(*err, EvalError::RangeCheckFailed { bits: 0, .. }));
    }
}

#[test]
fn in_width_shifts_are_unchanged() {
    // shift < num_bits keeps going through `Decompose`, with no extra
    // `RangeCheck`.
    let right = shift_program(false, 1, 4);
    assert!(range_checks(&right).is_empty());
    evaluate(&right, &inputs(0b1011, 0b101)).expect("11 >> 1 == 5");
    let left = shift_program(true, 1, 4);
    assert!(range_checks(&left).is_empty());
    evaluate(&left, &inputs(0b0101, 0b1010)).expect("5 << 1 == 10");
}
