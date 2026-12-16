//! `ProveIR::instantiate` preserves user-authored assertion messages.
//!
//! The R1CS evaluator surfaces `AssertEq.message` when a constraint
//! fails (`cli/tests/circuit_test.rs::circuit_assert_eq_message_shown_on_failure`
//! depends on it), so the message must survive the instantiate walk
//! and the interner round-trip: present stays present, absent stays
//! `None`, and `assert(expr, "msg")` — which desugars to
//! `AssertEq(expr, 1)` — carries its message onto the desugared
//! constraint.

use std::collections::HashMap;

use ir_core::{Instruction, IrType};
use ir_forge::{CircuitExpr, CircuitNode, ProveIR, ProveInputDecl};
use memory::Bn254Fr;

fn witness(name: &str) -> ProveInputDecl {
    ProveInputDecl {
        name: name.into(),
        array_size: None,
        ir_type: IrType::Field,
    }
}

fn var(name: &str) -> CircuitExpr {
    CircuitExpr::Var(name.into())
}

fn prove_ir(body: Vec<CircuitNode>) -> ProveIR {
    ProveIR {
        name: None,
        public_inputs: vec![],
        witness_inputs: vec![witness("a"), witness("b")],
        captures: vec![],
        body,
        capture_arrays: Vec::new(),
        component_bodies: HashMap::new(),
    }
}

/// `(lhs, rhs, message)` of every `AssertEq` in emission order, with
/// operands rendered through the instruction that defines them.
fn assert_eqs(body: Vec<CircuitNode>) -> Vec<(String, String, Option<String>)> {
    let program = prove_ir(body)
        .instantiate::<Bn254Fr>(&HashMap::new(), None)
        .expect("instantiate");
    let describe = |v: ir_core::SsaVar| {
        let def = program
            .instructions
            .iter()
            .find(|inst| inst.result_var() == v)
            .expect("operand is defined");
        match def {
            Instruction::Input { name, .. } => name.clone(),
            Instruction::Const { value, .. } => format!("{value:?}"),
            other => panic!("unexpected operand definition: {other:?}"),
        }
    };
    program
        .instructions
        .iter()
        .filter_map(|inst| match inst {
            Instruction::AssertEq {
                lhs, rhs, message, ..
            } => Some((describe(*lhs), describe(*rhs), message.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn assert_eq_message_is_preserved() {
    let got = assert_eqs(vec![CircuitNode::AssertEq {
        lhs: var("a"),
        rhs: var("b"),
        message: Some("values must be equal".to_owned()),
        span: None,
    }]);
    assert_eq!(
        got,
        vec![(
            "a".to_owned(),
            "b".to_owned(),
            Some("values must be equal".to_owned())
        )]
    );
}

#[test]
fn messageless_assert_eq_stays_messageless() {
    let got = assert_eqs(vec![CircuitNode::AssertEq {
        lhs: var("a"),
        rhs: var("b"),
        message: None,
        span: None,
    }]);
    assert_eq!(got, vec![("a".to_owned(), "b".to_owned(), None)]);
}

#[test]
fn desugared_assert_carries_its_message() {
    let got = assert_eqs(vec![CircuitNode::Assert {
        expr: var("a"),
        message: Some("must be one".to_owned()),
        span: None,
    }]);
    assert_eq!(
        got,
        vec![(
            "a".to_owned(),
            "Field(1)".to_owned(),
            Some("must be one".to_owned())
        )]
    );
}

#[test]
fn identical_asserts_keep_distinct_messages() {
    // Side effects never dedup: two textually identical constraints
    // with different messages both survive, in order, on both entry
    // points.
    let body = || {
        vec![
            CircuitNode::AssertEq {
                lhs: var("a"),
                rhs: var("b"),
                message: Some("first".to_owned()),
                span: None,
            },
            CircuitNode::AssertEq {
                lhs: var("a"),
                rhs: var("b"),
                message: None,
                span: None,
            },
            CircuitNode::AssertEq {
                lhs: var("a"),
                rhs: var("b"),
                message: Some("third".to_owned()),
                span: None,
            },
        ]
    };
    let messages: Vec<_> = assert_eqs(body()).into_iter().map(|(_, _, m)| m).collect();
    assert_eq!(
        messages,
        vec![Some("first".to_owned()), None, Some("third".to_owned())]
    );

    let streamed = prove_ir(body())
        .instantiate_sink::<Bn254Fr>(&HashMap::new(), None, false)
        .expect("instantiate_sink")
        .into_program();
    let streamed_messages: Vec<_> = streamed
        .instructions
        .iter()
        .filter_map(|inst| match inst {
            Instruction::AssertEq { message, .. } => Some(message.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(streamed_messages, messages);
}
