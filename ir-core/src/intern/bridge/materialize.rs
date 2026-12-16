//! Materialize a [`NodeInterner`] / [`InterningSink`] into the
//! canonical `Vec<Instruction<F>>` the backends consume.
//!
//! The interner holds a deduplicated DAG of `InstructionKind<F>`; the
//! backends expect a flat `Vec<Instruction<F>>`. The interner is
//! consumed by value so its backing tables drop before we return, and
//! the intermediate `InstructionKind` values are converted one at a
//! time — peak-in-flight is O(1), not two parallel Vecs.

use memory::FieldBackend;

use crate::intern::{InstructionKind, InterningSink, NodeInterner};
use crate::{Instruction, SlotCatalog};

use super::{instruction_from_kind, instruction_from_kind_owned, ssa_var_from_node_id};

/// Consume a [`NodeInterner`] and produce a flat
/// `Vec<Instruction<F>>` ready for the R1CS backend.
pub fn materialize_interner<F: FieldBackend>(interner: NodeInterner<F>) -> Vec<Instruction<F>> {
    interner
        .materialize()
        .into_iter()
        .map(|kind| instruction_from_kind(&kind))
        .collect()
}

/// Consume a [`NodeInterner`] and resolve only typed
/// [`InstructionKind::InputSlot`] entries through `slot_catalog`.
///
/// Unlike rewriting `__slot_N` strings after flattening, matching on
/// `InstructionKind::InputSlot` preserves literal root inputs named
/// `__slot_0` verbatim instead of panicking or colliding with a component slot.
pub fn materialize_interner_with_catalog<F: FieldBackend>(
    interner: NodeInterner<F>,
    slot_catalog: Option<&SlotCatalog>,
) -> Vec<Instruction<F>> {
    let Some(catalog) = slot_catalog else {
        return materialize_interner(interner);
    };
    interner
        .into_instruction_stream()
        .map(|kind| match kind {
            InstructionKind::InputSlot {
                result,
                slot,
                visibility,
            } => Instruction::Input {
                result: ssa_var_from_node_id(result),
                name: catalog.format_name(slot),
                visibility,
            },
            other => instruction_from_kind_owned(other),
        })
        .collect()
}

/// Consume an [`InterningSink`] and produce the flat IR. A
/// one-liner around [`materialize_interner`] that saves the caller
/// the `.into_interner()` call.
pub fn materialize_interning_sink<F: FieldBackend>(sink: InterningSink<F>) -> Vec<Instruction<F>> {
    materialize_interner(sink.into_interner())
}

#[cfg(test)]
mod tests {
    use memory::{Bn254Fr, FieldElement};

    use crate::intern::{IrSink, NodeId, NodeKey, SpanRange, Visibility};
    use crate::slot_catalog::ROOT_COMP;
    use crate::SsaVar;

    use super::*;

    fn fe(n: u64) -> FieldElement<Bn254Fr> {
        FieldElement::from_canonical([n, 0, 0, 0])
    }

    fn konst(sink: &mut InterningSink<Bn254Fr>, n: u64) -> NodeId {
        sink.intern_pure(InstructionKind::Const {
            result: NodeId::PLACEHOLDER,
            value: fe(n),
        })
    }

    fn add(sink: &mut InterningSink<Bn254Fr>, lhs: NodeId, rhs: NodeId) -> NodeId {
        sink.intern_pure(InstructionKind::Add {
            result: NodeId::PLACEHOLDER,
            lhs,
            rhs,
        })
    }

    fn assert_eq_effect(sink: &mut InterningSink<Bn254Fr>, lhs: NodeId, rhs: NodeId) {
        let result = sink.fresh_id();
        sink.emit_effect(InstructionKind::AssertEq {
            result,
            lhs,
            rhs,
            message: None,
        });
    }

    #[test]
    fn materialize_flattens_const_add() {
        let mut sink = InterningSink::<Bn254Fr>::new();
        let a = konst(&mut sink, 1);
        let b = konst(&mut sink, 2);
        add(&mut sink, a, b);
        let instrs = materialize_interning_sink(sink);
        assert_eq!(instrs.len(), 3);
        assert!(matches!(instrs[0], Instruction::Const { .. }));
        assert!(matches!(instrs[1], Instruction::Const { .. }));
        assert!(matches!(instrs[2], Instruction::Add { .. }));
    }

    #[test]
    fn materialize_preserves_dedup_semantics() {
        // Emit Add(a, b) four times — dedup should collapse to one.
        let mut sink = InterningSink::<Bn254Fr>::new();
        let a = konst(&mut sink, 1);
        let b = konst(&mut sink, 2);
        for _ in 0..4 {
            add(&mut sink, a, b);
        }
        let instrs = materialize_interning_sink(sink);
        // 2 Consts + 1 Add (four dup collapsed)
        let add_count = instrs
            .iter()
            .filter(|i| matches!(i, Instruction::Add { .. }))
            .count();
        assert_eq!(add_count, 1);
        assert_eq!(instrs.len(), 3);
    }

    #[test]
    fn materialize_preserves_side_effect_ordering() {
        let mut sink = InterningSink::<Bn254Fr>::new();
        let a = konst(&mut sink, 1);
        let b = konst(&mut sink, 2);
        assert_eq_effect(&mut sink, a, b);
        assert_eq_effect(&mut sink, b, a);
        let instrs = materialize_interning_sink(sink);
        let asserts: Vec<_> = instrs
            .iter()
            .filter_map(|i| match i {
                Instruction::AssertEq { lhs, rhs, .. } => Some((*lhs, *rhs)),
                _ => None,
            })
            .collect();
        // Two distinct asserts, preserved in emission order.
        assert_eq!(
            asserts,
            vec![(SsaVar(0), SsaVar(1)), (SsaVar(1), SsaVar(0))]
        );
    }

    #[test]
    fn materialize_maps_ssa_vars_in_zero_based_order() {
        let mut sink = InterningSink::<Bn254Fr>::new();
        konst(&mut sink, 7);
        let instrs = materialize_interning_sink(sink);
        // The first (and only) node is Const(7) — SsaVar(0).
        assert_eq!(instrs.len(), 1);
        match &instrs[0] {
            Instruction::Const { result, value } => {
                assert_eq!(*result, SsaVar(0));
                assert_eq!(*value, fe(7));
            }
            _ => panic!("expected Const"),
        }
    }

    #[test]
    fn catalog_materialize_matches_plain_materialize_without_slots() {
        // Pin: the owned streaming conversion behind the catalog path
        // yields the same sequence as the eager by-ref path.
        let make_sink = || {
            let mut sink = InterningSink::<Bn254Fr>::new();
            let a = konst(&mut sink, 1);
            let b = konst(&mut sink, 2);
            let s = add(&mut sink, a, b);
            assert_eq_effect(&mut sink, s, b);
            add(&mut sink, a, b);
            sink
        };
        let eager = materialize_interning_sink(make_sink());
        let catalog = SlotCatalog::new();
        let streamed =
            materialize_interner_with_catalog(make_sink().into_interner(), Some(&catalog));
        assert_eq!(eager.len(), streamed.len());
        for (e, s) in eager.iter().zip(streamed.iter()) {
            assert_eq!(format!("{e:?}"), format!("{s:?}"));
        }
    }

    #[test]
    fn catalog_materialize_resolves_only_typed_input_slots() {
        let mut catalog = SlotCatalog::new();
        let slot = catalog.alloc_local(ROOT_COMP, "sub.sig");
        let mut sink = InterningSink::<Bn254Fr>::without_span_tracking();
        let literal = sink.fresh_id();
        sink.emit_effect(InstructionKind::Input {
            result: literal,
            name: "__slot_0".into(),
            visibility: Visibility::Public,
        });
        let slotted = sink.fresh_id();
        sink.emit_effect(InstructionKind::InputSlot {
            result: slotted,
            slot,
            visibility: Visibility::Witness,
        });
        let instrs = materialize_interner_with_catalog(sink.into_interner(), Some(&catalog));
        let names: Vec<&str> = instrs
            .iter()
            .filter_map(|inst| match inst {
                Instruction::Input { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(names, vec!["__slot_0", "sub.sig"]);
    }

    #[test]
    fn materialize_interner_direct_path() {
        // The lower-level API — operates on NodeInterner, not InterningSink.
        let mut interner = NodeInterner::<Bn254Fr>::new();
        let a = interner.intern_pure(NodeKey::Const(fe(1)), SpanRange::UNKNOWN);
        let b = interner.intern_pure(NodeKey::Const(fe(2)), SpanRange::UNKNOWN);
        let _s = interner.intern_pure(NodeKey::Add(a, b), SpanRange::UNKNOWN);
        let instrs = materialize_interner(interner);
        assert_eq!(instrs.len(), 3);
    }
}
