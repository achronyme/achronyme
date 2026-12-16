//! Golden pins for the direct interning core: synthetic all-Plain
//! bodies covering the sugared forms `feed_plain` desugars (unreachable
//! from real fixtures — the Instantiator pre-desugars them).
//! Symbolic-loop pins live in `tests_symbolic`.

use ir_core::intern::{materialize_interning_sink, InterningSink};
use ir_core::{Instruction, SsaVar, Visibility};
use memory::{Bn254Fr, FieldElement};

use super::bundles::ssa_watermark;
use super::direct_core::DirectInternState;
use super::errors::DirectLowerError;
use super::golden::{assert_golden_stream, golden};

type F = Bn254Fr;

/// Feed an all-Plain body through the direct core into an eager
/// interner and materialize it.
fn feed_all(body: Vec<Instruction<F>>) -> Result<Vec<Instruction<F>>, DirectLowerError> {
    let mut interner = InterningSink::<F>::without_span_tracking();
    let mut state = DirectInternState::new();
    for inst in body {
        state.feed_plain(&mut interner, inst);
    }
    match state.take_error() {
        Some(err) => Err(err),
        None => Ok(materialize_interning_sink(interner)),
    }
}

#[test]
fn direct_core_desugared_forms_match_golden() {
    // A synthetic all-Plain body that exercises every desugared form
    // (Not, And, Or, IsNeq, IsLe, IsLeBounded, Assert), a RangeCheck
    // whose result is consumed downstream (it aliases the operand,
    // not the effect id), Decompose bit consumption, and the u8-width
    // forms. These forms are unreachable from the instantiate walk
    // (the Instantiator pre-desugars them), so no source fixture can
    // cover the mirror arms — the body is built by hand and the
    // direct core's output is pinned against the golden stream.
    let p = |inst: Instruction<F>| inst;
    let v = SsaVar;
    let body = vec![
        p(Instruction::Input {
            result: v(0),
            name: "a".into(),
            visibility: ir_core::Visibility::Witness,
        }),
        p(Instruction::Input {
            result: v(1),
            name: "b".into(),
            visibility: ir_core::Visibility::Public,
        }),
        p(Instruction::Const {
            result: v(2),
            value: FieldElement::<F>::from_u64(7),
        }),
        p(Instruction::Not {
            result: v(3),
            operand: v(0),
        }),
        p(Instruction::And {
            result: v(4),
            lhs: v(0),
            rhs: v(1),
        }),
        p(Instruction::Or {
            result: v(5),
            lhs: v(3),
            rhs: v(4),
        }),
        p(Instruction::IsNeq {
            result: v(6),
            lhs: v(5),
            rhs: v(2),
        }),
        p(Instruction::IsLe {
            result: v(7),
            lhs: v(0),
            rhs: v(2),
        }),
        p(Instruction::IsLeBounded {
            result: v(8),
            lhs: v(1),
            rhs: v(2),
            bitwidth: 8,
        }),
        p(Instruction::RangeCheck {
            result: v(9),
            operand: v(4),
            bits: 8,
        }),
        p(Instruction::Mux {
            result: v(10),
            cond: v(6),
            if_true: v(9),
            if_false: v(7),
        }),
        p(Instruction::IsLtBounded {
            result: v(11),
            lhs: v(0),
            rhs: v(1),
            bitwidth: 16,
        }),
        p(Instruction::IntDiv {
            result: v(12),
            lhs: v(2),
            rhs: v(2),
            max_bits: 16,
        }),
        p(Instruction::IntMod {
            result: v(13),
            lhs: v(2),
            rhs: v(2),
            max_bits: 16,
        }),
        p(Instruction::Div {
            result: v(14),
            lhs: v(12),
            rhs: v(2),
        }),
        p(Instruction::Neg {
            result: v(15),
            operand: v(14),
        }),
        p(Instruction::IsEq {
            result: v(16),
            lhs: v(15),
            rhs: v(13),
        }),
        p(Instruction::IsLt {
            result: v(17),
            lhs: v(16),
            rhs: v(11),
        }),
        p(Instruction::PoseidonHash {
            result: v(18),
            left: v(0),
            right: v(1),
        }),
        p(Instruction::Sub {
            result: v(19),
            lhs: v(18),
            rhs: v(10),
        }),
        p(Instruction::Add {
            result: v(20),
            lhs: v(19),
            rhs: v(17),
        }),
        p(Instruction::Mul {
            result: v(21),
            lhs: v(20),
            rhs: v(3),
        }),
        p(Instruction::Assert {
            result: v(22),
            operand: v(16),
            message: Some("must hold".into()),
        }),
        p(Instruction::AssertEq {
            result: v(23),
            lhs: v(21),
            rhs: v(2),
            message: None,
        }),
        p(Instruction::Decompose {
            result: v(24),
            bit_results: vec![v(25), v(26), v(27), v(28)],
            operand: v(9),
            num_bits: 4,
        }),
        p(Instruction::Add {
            result: v(29),
            lhs: v(25),
            rhs: v(28),
        }),
        p(Instruction::AssertEq {
            result: v(30),
            lhs: v(29),
            rhs: v(9),
            message: Some("bits".into()),
        }),
    ];
    let next_var = 31;

    let instructions = feed_all(body).expect("direct core must not error");
    let direct_next_var = ssa_watermark(&instructions).max(next_var);
    assert_golden_stream(
        &instructions,
        direct_next_var,
        golden!("direct_core_desugared_forms"),
    );
}

#[test]
fn sugared_forms_and_effect_arms_match_golden() {
    // The desugar arms (`Not`/`And`/`Or`/`IsNeq`/`IsLe`/`IsLeBounded`/
    // `Assert`), the u8 bit-width guards, and the non-binding effect
    // arms (`AssertEq`/`RangeCheck`/`Decompose`) on a second, smaller
    // body.
    let v = SsaVar;
    let body = vec![
        Instruction::Input {
            result: v(0),
            name: "a".to_string(),
            visibility: Visibility::Witness,
        },
        Instruction::Input {
            result: v(1),
            name: "b".to_string(),
            visibility: Visibility::Witness,
        },
        Instruction::And {
            result: v(2),
            lhs: v(0),
            rhs: v(1),
        },
        Instruction::Or {
            result: v(3),
            lhs: v(0),
            rhs: v(1),
        },
        Instruction::Not {
            result: v(4),
            operand: v(0),
        },
        Instruction::IsNeq {
            result: v(5),
            lhs: v(0),
            rhs: v(1),
        },
        Instruction::IsLe {
            result: v(6),
            lhs: v(0),
            rhs: v(1),
        },
        Instruction::IsLeBounded {
            result: v(7),
            lhs: v(0),
            rhs: v(1),
            bitwidth: 16,
        },
        Instruction::RangeCheck {
            result: v(8),
            operand: v(0),
            bits: 16,
        },
        Instruction::Decompose {
            result: v(9),
            bit_results: vec![v(10), v(11), v(12), v(13)],
            operand: v(0),
            num_bits: 4,
        },
        Instruction::Assert {
            result: v(14),
            operand: v(2),
            message: None,
        },
        Instruction::AssertEq {
            result: v(15),
            lhs: v(0),
            rhs: v(1),
            message: None,
        },
    ];
    let instructions = feed_all(body).expect("direct core must not error");
    assert_golden_stream(&instructions, 0, golden!("plain_sugared_forms"));
}

#[test]
fn decompose_result_var_is_bound_and_readable_downstream() {
    // Regression: `Decompose.result` binds to the operand's node, so a
    // downstream instruction reading it resolves.
    let v = SsaVar;
    let body = vec![
        Instruction::Input {
            result: v(0),
            name: "x".into(),
            visibility: Visibility::Witness,
        },
        Instruction::Decompose {
            result: v(1),
            bit_results: vec![v(2), v(3)],
            operand: v(0),
            num_bits: 2,
        },
        Instruction::Add {
            result: v(4),
            lhs: v(1),
            rhs: v(2),
        },
        Instruction::AssertEq {
            result: v(5),
            lhs: v(4),
            rhs: v(0),
            message: None,
        },
    ];
    let instructions = feed_all(body).expect("direct core must bind Decompose.result");
    assert_golden_stream(&instructions, 0, golden!("plain_decompose_result_alias"));
}

#[test]
fn assert_messages_survive_interning() {
    // `AssertEq` keeps its message (or its absence); a sugared
    // `Assert` desugars to `AssertEq(operand, 1)` carrying the message.
    let v = SsaVar;
    let fe = FieldElement::<F>::from_u64;
    let body = vec![
        Instruction::Const {
            result: v(0),
            value: fe(1),
        },
        Instruction::Const {
            result: v(1),
            value: fe(2),
        },
        Instruction::AssertEq {
            result: v(2),
            lhs: v(0),
            rhs: v(1),
            message: Some("values must be equal".to_owned()),
        },
        Instruction::AssertEq {
            result: v(3),
            lhs: v(0),
            rhs: v(1),
            message: None,
        },
        Instruction::Assert {
            result: v(4),
            operand: v(1),
            message: Some("must be one".to_owned()),
        },
    ];
    let instructions = feed_all(body).expect("direct core must not error");
    let asserts: Vec<_> = instructions
        .iter()
        .filter_map(|inst| match inst {
            Instruction::AssertEq {
                lhs, rhs, message, ..
            } => Some((*lhs, *rhs, message.as_deref())),
            _ => None,
        })
        .collect();
    assert_eq!(
        asserts,
        vec![
            (v(0), v(1), Some("values must be equal")),
            (v(0), v(1), None),
            // Assert(x) = AssertEq(x, one); `one` is the interned Const(1).
            (v(1), v(0), Some("must be one")),
        ]
    );
}

#[test]
fn bit_width_guards_and_undefined_vars_surface_as_errors() {
    let v = SsaVar;
    let input = || Instruction::Input {
        result: v(0),
        name: "a".into(),
        visibility: Visibility::Witness,
    };
    let err = feed_all(vec![
        input(),
        Instruction::RangeCheck {
            result: v(1),
            operand: v(0),
            bits: 300,
        },
    ])
    .expect_err("300-bit range check exceeds the limit");
    assert!(matches!(
        err,
        DirectLowerError::OperandOutOfRange {
            limit: 255,
            got: 300,
            ..
        }
    ));

    let err = feed_all(vec![
        input(),
        Instruction::Add {
            result: v(1),
            lhs: v(0),
            rhs: v(7),
        },
    ])
    .expect_err("operand 7 was never defined");
    assert_eq!(err, DirectLowerError::UndefinedSsaVar(v(7)));
}
