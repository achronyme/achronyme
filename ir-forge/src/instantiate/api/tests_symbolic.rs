//! Differential pins for the direct path's symbolic replay: each
//! body is driven through [`InterningDirectSink`] via the `InstrSink`
//! surface the Instantiator uses, and the materialized stream (or the
//! error) is compared against the Walker → bytecode → executor cable
//! on the same body.

use std::collections::HashMap;

use ir_core::{Instruction, IrProgram, SsaVar, Visibility};
use memory::{Bn254Fr, FieldElement};

use crate::extended::{ExtendedInstruction, IndexedEffectKind, ShiftDirection};
use crate::extended_program::ExtendedIrProgram;
use crate::lysis_lift::WalkError;
use crate::lysis_roundtrip::RoundTripError;
use crate::test_utils::compile_circuit;

use super::super::InstrSink;
use super::bundles::LysisSinkBundle;
use super::direct_core::DirectInternState;
use super::direct_sink::InterningDirectSink;
use super::errors::LysisInstantiateError;
use super::lowering::lower_extended_to_sink;

type F = Bn254Fr;
type Ext = ExtendedInstruction<F>;

const NEXT_VAR: u64 = 1_000;

fn v(n: u64) -> SsaVar {
    SsaVar(n)
}

fn p(inst: Instruction<F>) -> Ext {
    ExtendedInstruction::Plain(inst)
}

fn input(result: u64, name: &str) -> Ext {
    p(Instruction::Input {
        result: v(result),
        name: name.into(),
        visibility: Visibility::Witness,
    })
}

fn konst(result: u64, value: u64) -> Ext {
    p(Instruction::Const {
        result: v(result),
        value: FieldElement::<F>::from_u64(value),
    })
}

fn add(result: u64, lhs: u64, rhs: u64) -> Ext {
    p(Instruction::Add {
        result: v(result),
        lhs: v(lhs),
        rhs: v(rhs),
    })
}

fn sub(result: u64, lhs: u64, rhs: u64) -> Ext {
    p(Instruction::Sub {
        result: v(result),
        lhs: v(lhs),
        rhs: v(rhs),
    })
}

fn mul(result: u64, lhs: u64, rhs: u64) -> Ext {
    p(Instruction::Mul {
        result: v(result),
        lhs: v(lhs),
        rhs: v(rhs),
    })
}

fn neg(result: u64, operand: u64) -> Ext {
    p(Instruction::Neg {
        result: v(result),
        operand: v(operand),
    })
}

fn not(result: u64, operand: u64) -> Ext {
    p(Instruction::Not {
        result: v(result),
        operand: v(operand),
    })
}

fn is_neq(result: u64, lhs: u64, rhs: u64) -> Ext {
    p(Instruction::IsNeq {
        result: v(result),
        lhs: v(lhs),
        rhs: v(rhs),
    })
}

fn assert_eq_inst(result: u64, lhs: u64, rhs: u64) -> Ext {
    p(Instruction::AssertEq {
        result: v(result),
        lhs: v(lhs),
        rhs: v(rhs),
        message: None,
    })
}

fn decompose(result: u64, operand: u64, first_bit: u64, num_bits: u32) -> Ext {
    p(Instruction::Decompose {
        result: v(result),
        bit_results: (0..u64::from(num_bits)).map(|i| v(first_bit + i)).collect(),
        operand: v(operand),
        num_bits,
    })
}

fn loop_unroll(iter_var: u64, start: i64, end: i64, body: Vec<Ext>) -> Ext {
    ExtendedInstruction::LoopUnroll {
        iter_var: v(iter_var),
        start,
        end,
        body,
    }
}

fn slots(range: std::ops::Range<u64>) -> Vec<SsaVar> {
    range.map(v).collect()
}

fn read(result: u64, array_slots: Vec<SsaVar>, index: u64) -> Ext {
    ExtendedInstruction::SymbolicArrayRead {
        result_var: v(result),
        array_slots,
        index_var: v(index),
        span: None,
    }
}

fn effect(
    kind: IndexedEffectKind,
    array_slots: Vec<SsaVar>,
    index: u64,
    value: Option<u64>,
) -> Ext {
    ExtendedInstruction::SymbolicIndexedEffect {
        kind,
        array_slots,
        index_var: v(index),
        value_var: value.map(v),
        span: None,
    }
}

fn shift(result: u64, operand: u64, amount: u64, num_bits: u32, direction: ShiftDirection) -> Ext {
    ExtendedInstruction::SymbolicShift {
        result_var: v(result),
        operand_var: v(operand),
        shift_var: v(amount),
        num_bits,
        direction,
        span: None,
    }
}

/// Emit `body` through the `InstrSink` surface exactly as the
/// Instantiator would.
fn drive(sink: &mut dyn InstrSink<F>, body: &[Ext]) {
    for inst in body {
        match inst {
            ExtendedInstruction::Plain(i) => {
                sink.push_inst(i.clone(), None);
            }
            ExtendedInstruction::LoopUnroll {
                iter_var,
                start,
                end,
                body,
            } => {
                sink.begin_symbolic_loop();
                drive(sink, body);
                sink.finish_symbolic_loop(*iter_var, *start, *end);
            }
            ExtendedInstruction::SymbolicIndexedEffect {
                kind,
                array_slots,
                index_var,
                value_var,
                ..
            } => sink.push_symbolic_indexed_effect(
                *kind,
                array_slots.clone(),
                *index_var,
                *value_var,
                None,
            ),
            ExtendedInstruction::SymbolicArrayRead {
                result_var,
                array_slots,
                index_var,
                ..
            } => sink.push_symbolic_array_read(*result_var, array_slots.clone(), *index_var, None),
            ExtendedInstruction::SymbolicShift {
                result_var,
                operand_var,
                shift_var,
                num_bits,
                direction,
                ..
            } => sink.push_symbolic_shift(
                *result_var,
                *operand_var,
                *shift_var,
                *num_bits,
                *direction,
                None,
            ),
            ExtendedInstruction::TemplateBody { .. } | ExtendedInstruction::TemplateCall { .. } => {
                unreachable!("the instantiate walk never emits templates")
            }
        }
    }
}

fn direct(body: &[Ext]) -> Result<IrProgram<F>, WalkError> {
    let mut interner = lysis::InterningSink::<F>::without_span_tracking();
    let mut state = DirectInternState::new();
    let mut next_var = NEXT_VAR;
    {
        let mut sink = InterningDirectSink::new(&mut state, &mut interner, &mut next_var);
        drive(&mut sink, body);
    }
    if let Some(err) = state.take_error() {
        return Err(err);
    }
    Ok(LysisSinkBundle {
        sink: interner,
        next_var,
        var_names: HashMap::new(),
        var_types: HashMap::new(),
        input_spans: HashMap::new(),
        slot_catalog: None,
    }
    .into_program())
}

fn cable(body: &[Ext]) -> Result<IrProgram<F>, WalkError> {
    let lowered = lower_extended_to_sink::<F>(
        ExtendedIrProgram {
            body: body.to_vec(),
            next_var: NEXT_VAR,
            var_names: HashMap::new(),
            var_types: HashMap::new(),
            input_spans: HashMap::new(),
        },
        false,
    );
    match lowered {
        Ok(bundle) => Ok(bundle.into_program()),
        Err(LysisInstantiateError::Lysis(RoundTripError::Walk(err))) => Err(err),
        Err(other) => panic!("cable failed outside the walker: {other}"),
    }
}

fn stream(program: &IrProgram<F>) -> Vec<String> {
    program
        .instructions
        .iter()
        .map(|inst| format!("{inst:?}"))
        .collect()
}

/// Both paths succeed with the identical stream and watermark.
/// Returns the stream for shape assertions.
#[track_caller]
fn assert_parity(body: &[Ext]) -> Vec<String> {
    let reference = cable(body).expect("cable lowers the body");
    let subject = direct(body).expect("direct path lowers the body");
    let (subject_stream, reference_stream) = (stream(&subject), stream(&reference));
    assert_eq!(subject_stream, reference_stream);
    assert_eq!(subject.next_var, reference.next_var);
    subject_stream
}

/// Both paths fail with the identical `WalkError`.
#[track_caller]
fn assert_error_parity(body: &[Ext], expected: WalkError) {
    assert_eq!(cable(body).err(), Some(expected.clone()), "cable error");
    assert_eq!(direct(body).err(), Some(expected), "direct error");
}

fn count(stream: &[String], needle: &str) -> usize {
    stream.iter().filter(|line| line.contains(needle)).count()
}

// ---------------------------------------------------------------- loops

#[test]
fn plain_loop_matches_cable() {
    // No body var escapes, so the cable lifts the loop into a template.
    let sealed = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            4,
            vec![mul(2, 0, 1), add(3, 2, 0), assert_eq_inst(4, 3, 3)],
        ),
        add(5, 0, 0),
    ];
    assert_parity(&sealed);

    // A body var read after the loop keeps the final iteration's value.
    let escaping = vec![
        input(0, "a"),
        loop_unroll(1, 2, 5, vec![mul(2, 0, 1), add(3, 2, 0)]),
        add(4, 3, 0),
        assert_eq_inst(5, 4, 0),
    ];
    assert_parity(&escaping);
}

#[test]
fn loop_needing_one_const_matches_cable() {
    // `Const(1)` must intern ahead of the first iteration's `Const(i)`.
    let body = vec![
        input(0, "a"),
        konst(10, 7),
        loop_unroll(1, 0, 3, vec![mul(2, 0, 1), is_neq(3, 2, 0), not(4, 3)]),
        not(5, 0),
    ];
    assert_parity(&body);
}

#[test]
fn empty_loops_match_cable() {
    // Rolled shape: `Const(1)` is eagerized even though nothing runs.
    let rolled = vec![
        input(0, "a"),
        loop_unroll(1, 3, 3, vec![is_neq(2, 0, 1)]),
        konst(5, 9),
        not(6, 0),
    ];
    let out = assert_parity(&rolled);
    assert_eq!(count(&out, "Const"), 2);

    // No `one` user in the body: nothing interned at all.
    let inert = vec![
        input(0, "a"),
        loop_unroll(1, 5, 2, vec![mul(2, 0, 1)]),
        konst(5, 9),
    ];
    let out = assert_parity(&inert);
    assert_eq!(count(&out, "Const"), 1);

    // Symbolic body: the per-iteration unroll returns before `one`.
    let symbolic = vec![
        input(0, "a"),
        loop_unroll(1, 3, 3, vec![is_neq(2, 0, 1), read(3, slots(20..24), 1)]),
        konst(5, 9),
        not(6, 0),
    ];
    assert_parity(&symbolic);

    // Too wide for a rolled opcode: per-iteration as well.
    let wide = vec![
        input(0, "a"),
        loop_unroll(
            1,
            3,
            3,
            vec![
                is_neq(2, 0, 1),
                decompose(3, 0, 100, 200),
                decompose(4, 0, 400, 200),
            ],
        ),
        konst(5, 9),
        not(6, 0),
    ];
    assert_parity(&wide);
}

#[test]
fn nested_loops_match_cable() {
    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            3,
            vec![
                add(2, 0, 1),
                loop_unroll(
                    3,
                    1,
                    3,
                    vec![mul(4, 2, 3), add(5, 4, 1), assert_eq_inst(6, 5, 5)],
                ),
                mul(7, 2, 2),
            ],
        ),
        add(8, 0, 0),
    ];
    assert_parity(&body);

    // Inner symbolic index mixes both iteration vars.
    let symbolic = vec![
        input(0, "a"),
        input(20, "s0"),
        input(21, "s1"),
        loop_unroll(
            1,
            0,
            2,
            vec![loop_unroll(
                2,
                0,
                3,
                vec![
                    konst(3, 3),
                    mul(4, 1, 3),
                    add(5, 4, 2),
                    read(6, slots(20..26), 5),
                    assert_eq_inst(7, 6, 0),
                ],
            )],
        ),
        // Reading an inner-body var here keeps the cable from sealing
        // the inner loop in a template (see
        // `direct_path_lowers_bodies_the_cable_rejects`).
        assert_eq_inst(8, 6, 0),
    ];
    let out = assert_parity(&symbolic);
    assert_eq!(count(&out, "__lysis_sym_slot_"), 4);
}

#[test]
fn wide_loop_body_matches_cable() {
    // Each iteration overflows a walker frame, forcing mid-iteration
    // splits and heap spills on the cable; the lazily synthesized slot
    // must still be the same wire in every iteration.
    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            3,
            vec![
                konst(3, 0),
                decompose(2, 0, 100, 200),
                read(4, slots(40..42), 3),
                decompose(5, 4, 400, 200),
                add(6, 100, 400),
                effect(IndexedEffectKind::Let, slots(40..42), 3, Some(6)),
                shift(7, 0, 1, 8, ShiftDirection::Right),
                assert_eq_inst(8, 7, 6),
            ],
        ),
        assert_eq_inst(9, 40, 0),
    ];
    let out = assert_parity(&body);
    assert_eq!(count(&out, "__lysis_sym_slot_40"), 1);
}

// ------------------------------------------------- reads and effects

#[test]
fn symbolic_reads_and_effects_match_cable() {
    // slots 20..22 are input-backed; 22..25 are lazy. Each iteration
    // reads slot[i + 1] before the next iteration constrains it.
    let body = vec![
        input(0, "a"),
        input(20, "s0"),
        input(21, "s1"),
        loop_unroll(
            1,
            0,
            4,
            vec![
                konst(2, 1),
                add(3, 1, 2),
                read(4, slots(20..25), 3),
                mul(5, 4, 0),
                effect(IndexedEffectKind::Let, slots(20..25), 1, Some(5)),
                effect(IndexedEffectKind::WitnessHint, slots(30..34), 1, None),
                read(6, slots(30..34), 1),
                assert_eq_inst(7, 6, 4),
            ],
        ),
        // Const-indexed touches after the loop reuse the same wires.
        assert_eq_inst(8, 24, 0),
        assert_eq_inst(9, 33, 6),
    ];
    let out = assert_parity(&body);
    // slots 22, 23, 24 and 30..34: one witness wire each.
    assert_eq!(count(&out, "__lysis_sym_slot_"), 7);
    for slot in [22, 23, 24, 30, 31, 32, 33] {
        assert_eq!(count(&out, &format!("__lysis_sym_slot_{slot}\"")), 1);
    }
}

#[test]
fn lazy_slot_synthesized_by_a_write_matches_cable() {
    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            3,
            vec![
                effect(IndexedEffectKind::Let, slots(20..23), 1, Some(0)),
                read(2, slots(20..23), 1),
                assert_eq_inst(3, 2, 0),
            ],
        ),
        assert_eq_inst(4, 22, 0),
    ];
    let out = assert_parity(&body);
    assert_eq!(count(&out, "__lysis_sym_slot_"), 3);
}

// --------------------------------------------------------------- shifts

#[test]
fn symbolic_shifts_match_cable() {
    for direction in [ShiftDirection::Right, ShiftDirection::Left] {
        // shift = i over 0..7 with 4 bits: 0, in range, and >= num_bits.
        let body = vec![
            input(0, "a"),
            loop_unroll(
                1,
                0,
                7,
                vec![shift(2, 0, 1, 4, direction), assert_eq_inst(3, 2, 0)],
            ),
            add(4, 2, 0),
        ];
        let out = assert_parity(&body);
        assert_eq!(count(&out, "Decompose"), 4);
    }
}

#[test]
fn symbolic_shift_amount_folds_in_loop_arithmetic() {
    // shift = -(-(2 * i)) + 1 - 1, entirely inside the body.
    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            3,
            vec![
                konst(2, 2),
                mul(3, 2, 1),
                neg(4, 3),
                neg(5, 4),
                konst(6, 1),
                add(7, 5, 6),
                sub(8, 7, 6),
                shift(9, 0, 8, 6, ShiftDirection::Left),
                assert_eq_inst(10, 9, 0),
            ],
        ),
    ];
    assert_parity(&body);
}

#[test]
fn pre_loop_constants_resolve_inside_the_loop() {
    // `k = c + c` is built before the loop; the body derives both the
    // shift amount and the read index from it.
    let body = vec![
        input(0, "a"),
        konst(10, 1),
        add(11, 10, 10),
        input(20, "s0"),
        loop_unroll(
            1,
            0,
            3,
            vec![
                add(2, 1, 11),
                shift(3, 0, 2, 8, ShiftDirection::Right),
                read(4, slots(18..26), 2),
                assert_eq_inst(5, 3, 4),
                // Escapes, so the cable keeps the loop in the parent
                // frame where its const table still knows `k`.
                add(6, 3, 0),
            ],
        ),
        add(7, 6, 0),
    ];
    assert_parity(&body);
}

#[test]
fn symbolic_ops_outside_a_loop_match_cable() {
    let body = vec![
        input(0, "a"),
        input(20, "s0"),
        konst(1, 1),
        add(2, 1, 1),
        read(3, slots(20..24), 1),
        effect(IndexedEffectKind::Let, slots(20..24), 2, Some(0)),
        shift(4, 0, 2, 5, ShiftDirection::Right),
        assert_eq_inst(5, 4, 3),
    ];
    assert_parity(&body);
}

// ---------------------------------------------------------- direct only

#[test]
fn direct_path_lowers_bodies_the_cable_rejects() {
    // The cable lifts a loop whose vars never escape into a template
    // frame. That frame starts with an empty const table and takes
    // every referenced slot as a capture, so two shapes the direct
    // replay handles are walker errors there.

    // Inner index depends on the outer iteration var.
    let mixed_index = vec![
        input(0, "a"),
        input(20, "s0"),
        loop_unroll(
            1,
            0,
            2,
            vec![loop_unroll(
                2,
                0,
                2,
                vec![
                    konst(3, 2),
                    mul(4, 1, 3),
                    add(5, 4, 2),
                    read(6, slots(20..24), 5),
                    assert_eq_inst(7, 6, 0),
                ],
            )],
        ),
    ];
    assert_eq!(
        cable(&mixed_index).err(),
        Some(WalkError::SymbolicArrayReadNotEmittable)
    );
    let out = stream(&direct(&mixed_index).expect("direct path lowers the body"));
    assert_eq!(count(&out, "__lysis_sym_slot_"), 3);
    assert_eq!(count(&out, "AssertEq"), 4);

    // Lazy slots that nothing outside the loop ever names.
    let sealed_lazy_slots = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            3,
            vec![effect(IndexedEffectKind::Let, slots(20..23), 1, Some(0))],
        ),
    ];
    assert_eq!(
        cable(&sealed_lazy_slots).err(),
        Some(WalkError::UndefinedSsaVar(v(20)))
    );
    let out = stream(&direct(&sealed_lazy_slots).expect("direct path lowers the body"));
    assert_eq!(count(&out, "__lysis_sym_slot_"), 3);
    assert_eq!(count(&out, "AssertEq"), 3);
}

// --------------------------------------------------------------- errors

#[test]
fn negative_loop_bound_matches_cable() {
    let body = vec![input(0, "a"), loop_unroll(1, -1, 3, vec![mul(2, 0, 1)])];
    assert_error_parity(&body, WalkError::NegativeLoopBound { start: -1, end: 3 });
    let body = vec![input(0, "a"), loop_unroll(1, 0, -2, vec![mul(2, 0, 1)])];
    assert_error_parity(&body, WalkError::NegativeLoopBound { start: 0, end: -2 });
}

#[test]
fn out_of_range_symbolic_index_matches_cable() {
    let body = vec![
        input(0, "a"),
        loop_unroll(1, 0, 4, vec![read(2, slots(20..23), 1)]),
    ];
    assert_error_parity(
        &body,
        WalkError::SymbolicArrayReadIndexOutOfRange { idx: 3, len: 3 },
    );

    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            4,
            vec![effect(IndexedEffectKind::Let, slots(20..22), 1, Some(0))],
        ),
    ];
    assert_error_parity(
        &body,
        WalkError::SymbolicIndexedEffectIndexOutOfRange { idx: 2, len: 2 },
    );

    // A negative index is out of range, not "not emittable".
    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            2,
            vec![konst(2, 1), sub(3, 1, 2), read(4, slots(20..23), 3)],
        ),
    ];
    assert_error_parity(
        &body,
        WalkError::SymbolicArrayReadIndexOutOfRange { idx: -1, len: 3 },
    );
}

#[test]
fn negative_shift_amount_matches_cable() {
    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            2,
            vec![
                konst(2, 3),
                sub(3, 1, 2),
                shift(4, 0, 3, 8, ShiftDirection::Right),
            ],
        ),
    ];
    assert_error_parity(&body, WalkError::SymbolicShiftNegativeAmount { shift: -3 });
}

#[test]
fn non_constant_symbolic_operands_match_cable() {
    let body = vec![
        input(0, "a"),
        loop_unroll(1, 0, 2, vec![read(2, slots(20..23), 0)]),
    ];
    assert_error_parity(&body, WalkError::SymbolicArrayReadNotEmittable);

    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            2,
            vec![
                mul(2, 0, 1),
                effect(IndexedEffectKind::Let, slots(20..23), 2, Some(0)),
            ],
        ),
    ];
    assert_error_parity(&body, WalkError::SymbolicIndexedEffectNotEmittable);

    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            2,
            vec![add(2, 0, 1), shift(3, 0, 2, 8, ShiftDirection::Left)],
        ),
    ];
    assert_error_parity(&body, WalkError::SymbolicShiftNotEmittable);
}

#[test]
fn malformed_symbolic_ops_match_cable() {
    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            2,
            vec![effect(IndexedEffectKind::Let, slots(20..23), 1, None)],
        ),
    ];
    assert_error_parity(&body, WalkError::SymbolicIndexedEffectMissingValue);

    let body = vec![
        input(0, "a"),
        loop_unroll(1, 0, 2, vec![shift(2, 0, 1, 300, ShiftDirection::Right)]),
    ];
    assert_error_parity(
        &body,
        WalkError::OperandOutOfRange {
            kind: "SymbolicShift.num_bits",
            limit: 255,
            got: 300,
        },
    );

    let body = vec![
        input(0, "a"),
        loop_unroll(1, 0, 2, vec![shift(2, 99, 1, 8, ShiftDirection::Right)]),
    ];
    assert_error_parity(&body, WalkError::UndefinedSsaVar(v(99)));
}

// ------------------------------------------------------ source fixtures

#[test]
fn sink_entry_handles_symbolic_loops_slotted_and_unslotted() {
    let sources = [
        "public out\nwitness arr[4]\nfor i in 0..4 { assert_eq(arr[i], arr[i]) }\nassert(out == out)",
        "public out\nwitness arr[4]\nfor i in 0..2 { for j in 0..4 { assert_eq(arr[j], out) } }",
        "public out\nwitness arr[4]\nfor i in 0..0 { assert_eq(arr[i], out) }\nassert(out == out)",
    ];
    for source in sources {
        let prove_ir = compile_circuit(source).expect("compile_circuit");
        let extended = prove_ir
            .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
            .expect("instantiate_extended_inner");
        assert!(
            !extended.is_fully_plain(),
            "fixture precondition: the walk must emit a symbolic loop"
        );
        let full = prove_ir
            .instantiate::<F>(&HashMap::new(), None)
            .expect("instantiate");
        for slotted in [false, true] {
            let bundle = prove_ir
                .instantiate_sink::<F>(&HashMap::new(), None, slotted)
                .expect("instantiate_sink");
            assert_eq!(bundle.slot_catalog.is_some(), slotted);
            let lean = bundle.into_program();
            assert_eq!(stream(&lean), stream(&full));
            assert_eq!(lean.next_var, full.next_var);
        }
    }
}
