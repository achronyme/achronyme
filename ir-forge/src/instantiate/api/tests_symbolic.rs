//! Golden pins for the direct path's symbolic replay: each body is
//! driven through [`InterningDirectSink`] via the `InstrSink` surface
//! the Instantiator uses, and the materialized stream (or the error)
//! is asserted exactly. See [`super::golden`] for where the expected
//! streams come from.

use std::collections::HashMap;

use ir_core::{Instruction, IrProgram, SsaVar, Visibility};
use memory::{Bn254Fr, FieldElement};

use crate::extended::{ExtendedInstruction, IndexedEffectKind, ShiftDirection};
use crate::test_utils::compile_circuit;

use ir_core::intern::InterningSink;

use super::super::InstrSink;
use super::bundles::SinkBundle;
use super::direct_core::DirectInternState;
use super::direct_sink::InterningDirectSink;
use super::errors::DirectLowerError;
use super::golden::{assert_golden, golden};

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

fn direct(body: &[Ext]) -> Result<IrProgram<F>, DirectLowerError> {
    let mut interner = InterningSink::<F>::without_span_tracking();
    let mut state = DirectInternState::new();
    let mut next_var = NEXT_VAR;
    {
        let mut sink = InterningDirectSink::new(&mut state, &mut interner, &mut next_var, None);
        drive(&mut sink, body);
    }
    if let Some(err) = state.take_error() {
        return Err(err);
    }
    Ok(SinkBundle {
        sink: interner,
        next_var,
        var_names: HashMap::new(),
        var_types: HashMap::new(),
        input_spans: HashMap::new(),
        slot_catalog: None,
    }
    .into_program())
}

/// The direct path lowers `body` to exactly the golden stream and
/// watermark. Returns the stream for shape assertions.
#[track_caller]
fn assert_stream(body: &[Ext], golden: &str) -> Vec<String> {
    let program = direct(body).expect("direct path lowers the body");
    assert_golden(&program, golden)
}

/// The direct path rejects `body` with exactly `expected`.
#[track_caller]
fn assert_error(body: &[Ext], expected: DirectLowerError) {
    assert_eq!(direct(body).err(), Some(expected));
}

fn count(stream: &[String], needle: &str) -> usize {
    stream.iter().filter(|line| line.contains(needle)).count()
}

// ---------------------------------------------------------------- loops

#[test]
fn plain_loop_matches_golden() {
    // No body var escapes the loop.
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
    assert_stream(&sealed, golden!("plain_loop_sealed"));

    // A body var read after the loop keeps the final iteration's value.
    let escaping = vec![
        input(0, "a"),
        loop_unroll(1, 2, 5, vec![mul(2, 0, 1), add(3, 2, 0)]),
        add(4, 3, 0),
        assert_eq_inst(5, 4, 0),
    ];
    assert_stream(&escaping, golden!("plain_loop_escaping"));
}

#[test]
fn loop_needing_one_const_matches_golden() {
    // `Const(1)` must intern ahead of the first iteration's `Const(i)`.
    let body = vec![
        input(0, "a"),
        konst(10, 7),
        loop_unroll(1, 0, 3, vec![mul(2, 0, 1), is_neq(3, 2, 0), not(4, 3)]),
        not(5, 0),
    ];
    assert_stream(&body, golden!("loop_needing_one_const"));
}

#[test]
fn empty_loops_match_golden() {
    // Rolled shape: `Const(1)` is eagerized even though nothing runs.
    let rolled = vec![
        input(0, "a"),
        loop_unroll(1, 3, 3, vec![is_neq(2, 0, 1)]),
        konst(5, 9),
        not(6, 0),
    ];
    let out = assert_stream(&rolled, golden!("empty_loop_rolled"));
    assert_eq!(count(&out, "Const"), 2);

    // No `one` user in the body: nothing interned at all.
    let inert = vec![
        input(0, "a"),
        loop_unroll(1, 5, 2, vec![mul(2, 0, 1)]),
        konst(5, 9),
    ];
    let out = assert_stream(&inert, golden!("empty_loop_inert"));
    assert_eq!(count(&out, "Const"), 1);

    // Symbolic body: an empty range returns before `one` interns.
    let symbolic = vec![
        input(0, "a"),
        loop_unroll(1, 3, 3, vec![is_neq(2, 0, 1), read(3, slots(20..24), 1)]),
        konst(5, 9),
        not(6, 0),
    ];
    assert_stream(&symbolic, golden!("empty_loop_symbolic"));

    // Body past the width cap: same early return.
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
    assert_stream(&wide, golden!("empty_loop_wide"));
}

#[test]
fn nested_loops_match_golden() {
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
    assert_stream(&body, golden!("nested_loops_plain"));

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
        // An inner-body var read after both loops keeps the final
        // iteration's binding.
        assert_eq_inst(8, 6, 0),
    ];
    let out = assert_stream(&symbolic, golden!("nested_loops_symbolic"));
    assert_eq!(count(&out, "__lysis_sym_slot_"), 4);
}

#[test]
fn wide_loop_body_matches_golden() {
    // A body far wider than the 255-entry width cap; the lazily
    // synthesized slot must still be the same wire in every iteration.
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
    let out = assert_stream(&body, golden!("wide_loop_body"));
    assert_eq!(count(&out, "__lysis_sym_slot_40"), 1);
}

// ------------------------------------------------- reads and effects

#[test]
fn symbolic_reads_and_effects_match_golden() {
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
    let out = assert_stream(&body, golden!("symbolic_reads_and_effects"));
    // slots 22, 23, 24 and 30..34: one witness wire each.
    assert_eq!(count(&out, "__lysis_sym_slot_"), 7);
    for slot in [22, 23, 24, 30, 31, 32, 33] {
        assert_eq!(count(&out, &format!("__lysis_sym_slot_{slot}\"")), 1);
    }
}

#[test]
fn lazy_slot_synthesized_by_a_write_matches_golden() {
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
    let out = assert_stream(&body, golden!("lazy_slot_synthesized_by_write"));
    assert_eq!(count(&out, "__lysis_sym_slot_"), 3);
}

// --------------------------------------------------------------- shifts

#[test]
fn symbolic_shifts_match_golden() {
    for (direction, golden) in [
        (ShiftDirection::Right, golden!("symbolic_shift_right")),
        (ShiftDirection::Left, golden!("symbolic_shift_left")),
    ] {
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
        let out = assert_stream(&body, golden);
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
    assert_stream(&body, golden!("symbolic_shift_amount_folds"));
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
                // Escapes the loop.
                add(6, 3, 0),
            ],
        ),
        add(7, 6, 0),
    ];
    assert_stream(&body, golden!("pre_loop_constants"));
}

#[test]
fn symbolic_ops_outside_a_loop_match_golden() {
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
    assert_stream(&body, golden!("symbolic_ops_outside_loop"));
}

// ---------------------------------------------------------- direct only

#[test]
fn direct_path_lowers_bodies_the_cable_rejects() {
    // Two sealed-loop shapes (no body var escapes) that the retired
    // bytecode-VM pipeline rejected — it lifted such loops into a
    // template frame with an empty const table and capture-only slots —
    // and the direct replay lowers. Their goldens pin the direct
    // path's own output.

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
    let out = assert_stream(&mixed_index, golden!("direct_only_mixed_outer_inner_index"));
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
    let out = assert_stream(&sealed_lazy_slots, golden!("direct_only_sealed_lazy_slots"));
    assert_eq!(count(&out, "__lysis_sym_slot_"), 3);
    assert_eq!(count(&out, "AssertEq"), 3);
}

// --------------------------------------------------------------- errors

#[test]
fn negative_loop_bound_is_rejected() {
    let body = vec![input(0, "a"), loop_unroll(1, -1, 3, vec![mul(2, 0, 1)])];
    assert_error(
        &body,
        DirectLowerError::NegativeLoopBound { start: -1, end: 3 },
    );
    let body = vec![input(0, "a"), loop_unroll(1, 0, -2, vec![mul(2, 0, 1)])];
    assert_error(
        &body,
        DirectLowerError::NegativeLoopBound { start: 0, end: -2 },
    );
}

#[test]
fn out_of_range_symbolic_index_is_rejected() {
    let body = vec![
        input(0, "a"),
        loop_unroll(1, 0, 4, vec![read(2, slots(20..23), 1)]),
    ];
    assert_error(
        &body,
        DirectLowerError::SymbolicArrayReadIndexOutOfRange { idx: 3, len: 3 },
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
    assert_error(
        &body,
        DirectLowerError::SymbolicIndexedEffectIndexOutOfRange { idx: 2, len: 2 },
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
    assert_error(
        &body,
        DirectLowerError::SymbolicArrayReadIndexOutOfRange { idx: -1, len: 3 },
    );
}

#[test]
fn negative_shift_amount_is_rejected() {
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
    assert_error(
        &body,
        DirectLowerError::SymbolicShiftNegativeAmount { shift: -3 },
    );
}

#[test]
fn non_constant_symbolic_operands_are_rejected() {
    let body = vec![
        input(0, "a"),
        loop_unroll(1, 0, 2, vec![read(2, slots(20..23), 0)]),
    ];
    assert_error(&body, DirectLowerError::SymbolicArrayReadNotEmittable);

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
    assert_error(&body, DirectLowerError::SymbolicIndexedEffectNotEmittable);

    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            2,
            vec![add(2, 0, 1), shift(3, 0, 2, 8, ShiftDirection::Left)],
        ),
    ];
    assert_error(&body, DirectLowerError::SymbolicShiftNotEmittable);
}

#[test]
fn malformed_symbolic_ops_are_rejected() {
    let body = vec![
        input(0, "a"),
        loop_unroll(
            1,
            0,
            2,
            vec![effect(IndexedEffectKind::Let, slots(20..23), 1, None)],
        ),
    ];
    assert_error(&body, DirectLowerError::SymbolicIndexedEffectMissingValue);

    let body = vec![
        input(0, "a"),
        loop_unroll(1, 0, 2, vec![shift(2, 0, 1, 300, ShiftDirection::Right)]),
    ];
    assert_error(
        &body,
        DirectLowerError::OperandOutOfRange {
            kind: "SymbolicShift.num_bits",
            limit: 255,
            got: 300,
        },
    );

    let body = vec![
        input(0, "a"),
        loop_unroll(1, 0, 2, vec![shift(2, 99, 1, 8, ShiftDirection::Right)]),
    ];
    assert_error(&body, DirectLowerError::UndefinedSsaVar(v(99)));
}

/// Indices that only fit an `i64` must be rejected by value. On a
/// 32-bit target `idx as usize` would truncate `1 << 32` to slot 0 and
/// pass the bounds check, so the index is converted with `try_from`.
#[test]
fn huge_and_negative_symbolic_indices_are_out_of_range() {
    const LEN: usize = 3;
    for idx in [1i64 << 32, (1i64 << 32) + 1, i64::MAX] {
        // Outside a loop the index resolves structurally from its
        // `Const` node.
        let body = vec![
            input(0, "a"),
            konst(1, idx as u64),
            read(2, slots(20..23), 1),
        ];
        assert_error(
            &body,
            DirectLowerError::SymbolicArrayReadIndexOutOfRange { idx, len: LEN },
        );
        for kind in [IndexedEffectKind::Let, IndexedEffectKind::WitnessHint] {
            let body = vec![
                input(0, "a"),
                konst(1, idx as u64),
                effect(kind, slots(20..23), 1, Some(0)),
            ];
            assert_error(
                &body,
                DirectLowerError::SymbolicIndexedEffectIndexOutOfRange { idx, len: LEN },
            );
        }
        // Inside a loop it resolves through the replay const table.
        let body = vec![
            input(0, "a"),
            loop_unroll(
                1,
                0,
                1,
                vec![konst(2, idx as u64), read(3, slots(20..23), 2)],
            ),
        ];
        assert_error(
            &body,
            DirectLowerError::SymbolicArrayReadIndexOutOfRange { idx, len: LEN },
        );
    }

    // `-1` (0 - 1 over the iteration var) on both ops.
    let minus_one = |op: Ext| {
        vec![
            input(0, "a"),
            loop_unroll(1, 0, 1, vec![konst(2, 1), sub(3, 1, 2), op]),
        ]
    };
    assert_error(
        &minus_one(read(4, slots(20..23), 3)),
        DirectLowerError::SymbolicArrayReadIndexOutOfRange { idx: -1, len: LEN },
    );
    assert_error(
        &minus_one(effect(IndexedEffectKind::Let, slots(20..23), 3, Some(0))),
        DirectLowerError::SymbolicIndexedEffectIndexOutOfRange { idx: -1, len: LEN },
    );
}

/// A shift amount past `u32::MAX` shifts everything out (result is
/// `Const(0)`); it must not wrap to a small in-range shift, which
/// would emit a `Decompose`.
#[test]
fn huge_shift_amounts_shift_everything_out() {
    for amount in [1i64 << 32, (1i64 << 32) + 3, i64::MAX] {
        for direction in [ShiftDirection::Left, ShiftDirection::Right] {
            let body = vec![
                input(0, "a"),
                konst(1, amount as u64),
                shift(2, 0, 1, 8, direction),
                konst(3, 0),
                assert_eq_inst(4, 2, 3),
            ];
            let program = direct(&body).expect("an oversized shift lowers to zero");
            assert!(
                !program
                    .iter()
                    .any(|inst| matches!(inst, Instruction::Decompose { .. })),
                "shift by {amount} must not decompose the operand"
            );
            // The result is the very `Const(0)` node `konst(3, 0)`
            // interns to, so the assertion compares a var with itself.
            let zero = program
                .iter()
                .find_map(|inst| match inst {
                    Instruction::Const { result, value } if value.is_zero() => Some(*result),
                    _ => None,
                })
                .expect("Const(0) is emitted");
            assert!(program.iter().any(|inst| matches!(
                inst,
                Instruction::AssertEq { lhs, rhs, .. } if *lhs == zero && *rhs == zero
            )));
        }
    }
}

// ------------------------------------------------------- aborted loops

/// An aborted loop body is dropped without being replayed, and the
/// sink is back at the top level afterwards.
#[test]
fn aborted_loop_body_is_never_interned() {
    let mut interner = InterningSink::<F>::without_span_tracking();
    let mut state = DirectInternState::new();
    let mut next_var = NEXT_VAR;
    {
        let mut sink = InterningDirectSink::new(&mut state, &mut interner, &mut next_var, None);
        drive(&mut sink, &[input(0, "a")]);
        // Outer loop aborted with a nested loop already folded in.
        sink.begin_symbolic_loop();
        drive(
            &mut sink,
            &[mul(2, 0, 1), loop_unroll(3, 0, 2, vec![mul(4, 0, 3)])],
        );
        // References an undefined var: replaying it would poison the walk.
        drive(&mut sink, &[add(5, 0, 99)]);
        sink.abort_symbolic_loop();
        // Balanced again: this interns immediately instead of being
        // buffered into a frame nobody closes.
        drive(&mut sink, &[assert_eq_inst(6, 0, 0)]);
    }
    assert_eq!(state.take_error(), None);
    let program = SinkBundle {
        sink: interner,
        next_var,
        var_names: HashMap::new(),
        var_types: HashMap::new(),
        input_spans: HashMap::new(),
        slot_catalog: None,
    }
    .into_program();
    assert_eq!(program.len(), 2, "Input + AssertEq only: {program:?}");
    assert!(matches!(
        program.instructions()[0],
        Instruction::Input { .. }
    ));
    assert!(matches!(
        program.instructions()[1],
        Instruction::AssertEq { .. }
    ));
}

/// A walk whose symbolic loop body fails mid-emission surfaces the
/// original `ProveIrError`; the truncated body is neither folded into
/// a `LoopUnroll` nor replayed into the interner.
#[test]
fn mid_body_error_in_a_symbolic_loop_surfaces_the_walk_error() {
    use crate::error::ProveIrError;
    use crate::types::{CircuitNode, ForRange};

    use super::super::ExtendedSink;
    use super::walk::run_walk;

    const TOO_MANY: u64 = 2_000_000;

    let mut prove_ir = compile_circuit(
        "public out\nwitness arr[4]\nfor i in 0..4 { assert_eq(arr[i], out) }\nassert(out == out)",
    )
    .expect("compile_circuit");
    assert!(
        !prove_ir
            .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
            .expect("instantiate_extended_inner")
            .is_fully_plain(),
        "fixture precondition: the walk must emit a symbolic loop"
    );
    // Fail the loop body after its first node has been emitted: an
    // inner loop over the instantiate-time iteration cap.
    let loop_body = prove_ir
        .body
        .iter_mut()
        .find_map(|node| match node {
            CircuitNode::For { body, .. } => Some(body),
            _ => None,
        })
        .expect("fixture has a for loop");
    assert!(!loop_body.is_empty());
    loop_body.push(CircuitNode::For {
        var: "j".into(),
        range: ForRange::Literal {
            start: 0,
            end: TOO_MANY,
        },
        body: Vec::new(),
        span: None,
    });
    let is_original_error = |err: &ProveIrError| {
        matches!(
            err,
            ProveIrError::RangeTooLarge {
                iterations: TOO_MANY,
                ..
            }
        )
    };

    // Rolled sink: no `LoopUnroll` carrying the truncated body.
    let mut body: Vec<Ext> = Vec::new();
    let mut metadata = IrProgram::<F>::new();
    let err = run_walk::<F>(
        &prove_ir,
        &HashMap::new(),
        Box::new(ExtendedSink::new(&mut body, &mut metadata)),
        None,
        false,
    )
    .expect_err("the walk fails");
    assert!(is_original_error(&err), "unexpected error: {err}");
    assert!(
        body.iter().all(ExtendedInstruction::is_plain),
        "the failed loop must not be folded: {body:?}"
    );

    // Direct sink: nothing of the loop is replayed and no lowering
    // error shadows the walk's.
    let mut interner = InterningSink::<F>::without_span_tracking();
    let mut state = DirectInternState::new();
    let mut next_var = 0u64;
    let err = run_walk::<F>(
        &prove_ir,
        &HashMap::new(),
        Box::new(InterningDirectSink::new(
            &mut state,
            &mut interner,
            &mut next_var,
            None,
        )),
        None,
        false,
    )
    .expect_err("the walk fails");
    assert!(is_original_error(&err), "unexpected error: {err}");
    assert_eq!(state.take_error(), None);
    let program = SinkBundle {
        sink: interner,
        next_var,
        var_names: HashMap::new(),
        var_types: HashMap::new(),
        input_spans: HashMap::new(),
        slot_catalog: None,
    }
    .into_program();
    assert!(
        program
            .iter()
            .all(|inst| matches!(inst, Instruction::Input { .. })),
        "only the input declarations precede the failed loop: {program:?}"
    );

    // Both public entry points report the same error.
    for result in [
        prove_ir.instantiate::<F>(&HashMap::new(), None).map(|_| ()),
        prove_ir
            .instantiate_sink::<F>(&HashMap::new(), None, true)
            .map(|_| ()),
    ] {
        match result {
            Err(super::errors::InstantiateError::Instantiate(err)) => {
                assert!(is_original_error(&err), "unexpected error: {err}")
            }
            other => panic!("expected the walk error, got {other:?}"),
        }
    }
}

// ------------------------------------------------------ source fixtures

#[test]
fn both_entries_handle_symbolic_loops_slotted_and_unslotted() {
    let fixtures = [
        (
            "public out\nwitness arr[4]\nfor i in 0..4 { assert_eq(arr[i], arr[i]) }\nassert(out == out)",
            golden!("fixture_single_loop"),
        ),
        (
            "public out\nwitness arr[4]\nfor i in 0..2 { for j in 0..4 { assert_eq(arr[j], out) } }",
            golden!("fixture_nested_loops"),
        ),
        (
            "public out\nwitness arr[4]\nfor i in 0..0 { assert_eq(arr[i], out) }\nassert(out == out)",
            golden!("fixture_empty_loop"),
        ),
    ];
    for (source, golden) in fixtures {
        let prove_ir = compile_circuit(source).expect("compile_circuit");
        let extended = prove_ir
            .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
            .expect("instantiate_extended_inner");
        assert!(
            !extended.is_fully_plain(),
            "fixture precondition: the walk must emit a symbolic loop"
        );
        // Materialized entry: golden stream, metadata identical to what
        // the walk records (`var_types` never crosses the interner).
        let full = prove_ir
            .instantiate::<F>(&HashMap::new(), None)
            .expect("instantiate");
        assert_golden(&full, golden);
        assert_eq!(full.var_names, extended.var_names);
        assert_eq!(full.input_spans, extended.input_spans);
        assert!(!full.var_names.is_empty());
        assert!(full.var_types.is_empty());
        // Streaming entry: the same stream slotted and unslotted, no
        // metadata.
        for slotted in [false, true] {
            let bundle = prove_ir
                .instantiate_sink::<F>(&HashMap::new(), None, slotted)
                .expect("instantiate_sink");
            assert_eq!(bundle.slot_catalog.is_some(), slotted);
            assert!(bundle.var_names.is_empty());
            assert!(bundle.var_types.is_empty());
            assert!(bundle.input_spans.is_empty());
            assert_golden(&bundle.into_program(), golden);
        }
    }
}
