//! Shared emission helpers for the interner integration tests.
#![allow(dead_code)]

use ir_core::intern::{InstructionKind, IrSink, NodeId, Visibility};
use memory::field::{Bn254Fr, FieldElement};

pub type F = Bn254Fr;

pub fn fe(x: u64) -> FieldElement<F> {
    FieldElement::<F>::from_canonical([x, 0, 0, 0])
}

/// No-dedup baseline: records every emission in order. Relies on the
/// [`IrSink`] default `intern_pure` / `emit_effect`, which route
/// through `fresh_id` + `emit`.
#[derive(Default)]
pub struct PlainSink {
    next: usize,
    pub emitted: Vec<InstructionKind<F>>,
}

impl IrSink<F> for PlainSink {
    fn fresh_id(&mut self) -> NodeId {
        let id = NodeId::from_zero_based(self.next);
        self.next += 1;
        id
    }

    fn emit(&mut self, kind: InstructionKind<F>) {
        self.emitted.push(kind);
    }

    fn count(&self) -> usize {
        self.emitted.len()
    }
}

const P: NodeId = NodeId::PLACEHOLDER;

pub fn konst<S: IrSink<F>>(s: &mut S, value: u64) -> NodeId {
    s.intern_pure(InstructionKind::Const {
        result: P,
        value: fe(value),
    })
}

pub fn add<S: IrSink<F>>(s: &mut S, lhs: NodeId, rhs: NodeId) -> NodeId {
    s.intern_pure(InstructionKind::Add {
        result: P,
        lhs,
        rhs,
    })
}

pub fn sub<S: IrSink<F>>(s: &mut S, lhs: NodeId, rhs: NodeId) -> NodeId {
    s.intern_pure(InstructionKind::Sub {
        result: P,
        lhs,
        rhs,
    })
}

pub fn mul<S: IrSink<F>>(s: &mut S, lhs: NodeId, rhs: NodeId) -> NodeId {
    s.intern_pure(InstructionKind::Mul {
        result: P,
        lhs,
        rhs,
    })
}

pub fn neg<S: IrSink<F>>(s: &mut S, operand: NodeId) -> NodeId {
    s.intern_pure(InstructionKind::Neg { result: P, operand })
}

pub fn is_eq<S: IrSink<F>>(s: &mut S, lhs: NodeId, rhs: NodeId) -> NodeId {
    s.intern_pure(InstructionKind::IsEq {
        result: P,
        lhs,
        rhs,
    })
}

pub fn is_lt<S: IrSink<F>>(s: &mut S, lhs: NodeId, rhs: NodeId) -> NodeId {
    s.intern_pure(InstructionKind::IsLt {
        result: P,
        lhs,
        rhs,
    })
}

pub fn mux<S: IrSink<F>>(s: &mut S, cond: NodeId, if_true: NodeId, if_false: NodeId) -> NodeId {
    s.intern_pure(InstructionKind::Mux {
        result: P,
        cond,
        if_true,
        if_false,
    })
}

pub fn input<S: IrSink<F>>(s: &mut S, name: &str, visibility: Visibility) -> NodeId {
    let result = s.fresh_id();
    s.emit_effect(InstructionKind::Input {
        result,
        name: name.into(),
        visibility,
    });
    result
}

pub fn assert_eq_effect<S: IrSink<F>>(s: &mut S, lhs: NodeId, rhs: NodeId) {
    let result = s.fresh_id();
    s.emit_effect(InstructionKind::AssertEq {
        result,
        lhs,
        rhs,
        message: None,
    });
}

pub fn range_check<S: IrSink<F>>(s: &mut S, operand: NodeId, bits: u32) {
    let result = s.fresh_id();
    s.emit_effect(InstructionKind::RangeCheck {
        result,
        operand,
        bits,
    });
}

/// Decompose `operand` into `num_bits` fresh bit wires.
pub fn decompose<S: IrSink<F>>(s: &mut S, operand: NodeId, num_bits: u32) -> Vec<NodeId> {
    let bit_results: Vec<NodeId> = (0..num_bits).map(|_| s.fresh_id()).collect();
    s.emit_effect(InstructionKind::Decompose {
        result: operand,
        bit_results: bit_results.clone(),
        operand,
        num_bits,
    });
    bit_results
}
