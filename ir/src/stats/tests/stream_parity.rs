//! `CircuitStats` single-source-of-truth pin: the streaming constructors
//! (`from_fused_stream`, `from_fused_outcome`) must report exactly what
//! `from_program` reports on the reference pipeline (materialize →
//! `optimize()` → `compute_proven_boolean`) for the same sink contents.
//!
//! Every fixture runs twice — on an eager interner (the fused fast path,
//! unless the stream itself forces the reference fallback) and on a
//! windowed interner (always the `Fallback` variant) — so both
//! `FusedInstructionStream` variants are covered, with and without a
//! `SlotCatalog`.

use std::collections::HashMap;

use ir_core::SlotCatalog;
use lysis::execute::IrSink;
use lysis::intern::{InstructionKind, NodeId, Visibility, WitnessCallBody};
use lysis::InterningSink;
use memory::{Bn254Fr, FieldElement};

use ir_forge::instantiate::LysisSinkBundle;
use ir_forge::lysis_materialize::materialize_interning_sink;

use super::super::{CircuitStats, ConstraintCategory};
use crate::passes::fused::{
    optimize_lean_sink, optimize_lean_sink_streaming, FusedInstructionStream,
};
use crate::types::{Instruction, IrProgram};

type F = Bn254Fr;
type Sink = InterningSink<F>;

const P: NodeId = NodeId::PLACEHOLDER;

fn bundle(sink: Sink, slot_catalog: Option<SlotCatalog>) -> LysisSinkBundle<F> {
    LysisSinkBundle {
        sink,
        next_var: 0,
        var_names: HashMap::new(),
        var_types: HashMap::new(),
        input_spans: HashMap::new(),
        slot_catalog,
    }
}

/// Reference pipeline: materialize, `optimize()`, hash-set proven
/// booleans, `CircuitStats::from_program`.
fn reference(sink: Sink) -> (IrProgram<F>, CircuitStats) {
    let instructions = materialize_interning_sink(sink);
    let mut watermark: u64 = 0;
    for inst in &instructions {
        watermark = watermark.max(inst.result_var().0 + 1);
        for extra in inst.extra_result_vars() {
            watermark = watermark.max(extra.0 + 1);
        }
    }
    let mut program = IrProgram::<F>::new();
    program.set_instructions(instructions);
    program.set_next_var(watermark);
    crate::passes::optimize(&mut program);
    let proven = crate::passes::bool_prop::compute_proven_boolean(&program);
    let stats = CircuitStats::from_program(&program, &proven, Some("fixture"));
    (program, stats)
}

fn assert_same_stats(label: &str, subject: &CircuitStats, reference: &CircuitStats) {
    assert_eq!(subject.name, reference.name, "{label}: name");
    assert_eq!(subject.n_public, reference.n_public, "{label}: n_public");
    assert_eq!(subject.n_witness, reference.n_witness, "{label}: n_witness");
    assert_eq!(
        subject.n_instructions, reference.n_instructions,
        "{label}: n_instructions"
    );
    assert_eq!(
        subject.total_constraints, reference.total_constraints,
        "{label}: total_constraints"
    );
    let rows = |s: &CircuitStats| -> Vec<(ConstraintCategory, usize, usize)> {
        s.categories
            .iter()
            .map(|c| (c.category, c.count, c.constraints))
            .collect()
    };
    assert_eq!(rows(subject), rows(reference), "{label}: categories");
    assert_eq!(
        subject.final_r1cs_constraints, None,
        "{label}: the IR estimate never sets the final R1CS count"
    );
}

/// What a fixture must exercise once optimized, so a fixture the
/// optimizer silently hollowed out fails loudly instead of vacuously
/// passing.
struct Expect {
    /// The eager run must take this `FusedInstructionStream` variant.
    eager_fallback: bool,
    categories: &'static [ConstraintCategory],
    /// Predicate over the reference program's surviving instructions.
    survives: &'static [(&'static str, fn(&Instruction<F>) -> bool)],
}

fn check(
    label: &str,
    feed: impl Fn(&mut Sink),
    slot_catalog: impl Fn() -> Option<SlotCatalog>,
    expect: Expect,
) {
    for windowed in [false, true] {
        let label = format!("{label} ({})", if windowed { "windowed" } else { "eager" });
        let mut sink = if windowed {
            Sink::with_streaming_window(1 << 16)
        } else {
            Sink::without_span_tracking()
        };
        feed(&mut sink);

        let (ref_program, ref_stats) = reference(sink.clone());
        for (what, predicate) in expect.survives {
            assert!(
                ref_program.iter().any(predicate),
                "{label}: fixture lost its `{what}` instruction"
            );
        }
        for category in expect.categories {
            assert!(
                ref_stats.categories.iter().any(|c| c.category == *category),
                "{label}: fixture lost its `{category}` category"
            );
        }

        // Streaming constructor, straight off the borrowed stream.
        let outcome = optimize_lean_sink_streaming(bundle(sink.clone(), slot_catalog()));
        let expect_fallback = windowed || expect.eager_fallback;
        assert_eq!(outcome.used_fallback, expect_fallback, "{label}: variant");
        assert_eq!(
            matches!(outcome.stream, FusedInstructionStream::Fallback(_)),
            expect_fallback,
            "{label}: stream variant"
        );
        let stream = outcome.stream;
        let proven = outcome
            .proven_booleans
            .unwrap_or_else(|| stream.compute_proven_boolean_dense());
        let stream_stats = CircuitStats::from_fused_stream(&stream, &proven, Some("fixture"));
        assert_same_stats(
            &format!("{label}: from_fused_stream"),
            &stream_stats,
            &ref_stats,
        );
        assert_eq!(
            stream.has_poseidon(),
            ref_program
                .iter()
                .any(|i| matches!(i, Instruction::PoseidonHash { .. })),
            "{label}: has_poseidon"
        );

        // The stream was only borrowed: it still materializes to the
        // reference program, and costing that program with the dense
        // set agrees too.
        let materialized = stream.into_program();
        assert_eq!(
            materialized.instructions.len(),
            ref_program.instructions.len(),
            "{label}: stream must stay intact after from_fused_stream"
        );
        assert_same_stats(
            &format!("{label}: from_program_dense"),
            &CircuitStats::from_program_dense(&materialized, &proven, Some("fixture")),
            &ref_stats,
        );

        // Materializing outcome (the prove-engine path).
        let outcome = optimize_lean_sink(bundle(sink, slot_catalog()));
        assert_eq!(outcome.used_fallback, expect_fallback, "{label}: variant");
        assert_same_stats(
            &format!("{label}: from_fused_outcome"),
            &CircuitStats::from_fused_outcome(&outcome, Some("fixture")),
            &ref_stats,
        );
    }
}

fn no_catalog() -> Option<SlotCatalog> {
    None
}

fn input(sink: &mut Sink, name: &str, visibility: Visibility) -> NodeId {
    let id = sink.fresh_id();
    sink.emit_effect(InstructionKind::Input {
        result: id,
        name: name.into(),
        visibility,
    });
    id
}

fn witness(sink: &mut Sink, name: &str) -> NodeId {
    input(sink, name, Visibility::Witness)
}

fn public(sink: &mut Sink, name: &str) -> NodeId {
    input(sink, name, Visibility::Public)
}

fn konst(sink: &mut Sink, n: u64) -> NodeId {
    sink.intern_pure(InstructionKind::Const {
        result: P,
        value: FieldElement::<F>::from_u64(n),
    })
}

fn assert_eq_effect(sink: &mut Sink, lhs: NodeId, rhs: NodeId) {
    let result = sink.fresh_id();
    sink.emit_effect(InstructionKind::AssertEq {
        result,
        lhs,
        rhs,
        message: None,
    });
}

fn assert_effect(sink: &mut Sink, operand: NodeId) {
    let result = sink.fresh_id();
    sink.emit_effect(InstructionKind::Assert {
        result,
        operand,
        message: Some("must hold".into()),
    });
}

fn range_check(sink: &mut Sink, operand: NodeId, bits: u32) {
    let result = sink.fresh_id();
    sink.emit_effect(InstructionKind::RangeCheck {
        result,
        operand,
        bits,
    });
}

#[test]
fn arithmetic_boolean_selection_hash_parity() {
    check(
        "arithmetic/boolean/mux/poseidon",
        |sink| {
            let out = public(sink, "out");
            let a = witness(sink, "a");
            let b = witness(sink, "b");
            let c = witness(sink, "c");

            // Free ops (Add/Sub/Neg) and constraint-bearing arithmetic.
            let sum = sink.intern_pure(InstructionKind::Add {
                result: P,
                lhs: a,
                rhs: b,
            });
            let diff = sink.intern_pure(InstructionKind::Sub {
                result: P,
                lhs: sum,
                rhs: c,
            });
            let neg = sink.intern_pure(InstructionKind::Neg {
                result: P,
                operand: diff,
            });
            let mul = sink.intern_pure(InstructionKind::Mul {
                result: P,
                lhs: a,
                rhs: b,
            });
            let div = sink.intern_pure(InstructionKind::Div {
                result: P,
                lhs: mul,
                rhs: neg,
            });
            let int_div = sink.intern_pure(InstructionKind::IntDiv {
                result: P,
                lhs: a,
                rhs: b,
                max_bits: 16,
            });
            let int_mod = sink.intern_pure(InstructionKind::IntMod {
                result: P,
                lhs: a,
                rhs: b,
                max_bits: 16,
            });
            assert_eq_effect(sink, int_div, int_mod);

            // Assert on a raw input pays boolean enforcement once; the
            // later Not / And / Or / Mux on the same operand reuse it.
            assert_effect(sink, c);
            let not = sink.intern_pure(InstructionKind::Not {
                result: P,
                operand: c,
            });
            let and = sink.intern_pure(InstructionKind::And {
                result: P,
                lhs: c,
                rhs: a,
            });
            let or = sink.intern_pure(InstructionKind::Or {
                result: P,
                lhs: not,
                rhs: b,
            });
            // Not on an operand nothing has enforced yet: costs 1.
            let not_b = sink.intern_pure(InstructionKind::Not {
                result: P,
                operand: out,
            });
            let mux = sink.intern_pure(InstructionKind::Mux {
                result: P,
                cond: c,
                if_true: mul,
                if_false: div,
            });
            let mux_unproven = sink.intern_pure(InstructionKind::Mux {
                result: P,
                cond: sum,
                if_true: and,
                if_false: or,
            });

            let is_eq = sink.intern_pure(InstructionKind::IsEq {
                result: P,
                lhs: mux,
                rhs: a,
            });
            let is_neq = sink.intern_pure(InstructionKind::IsNeq {
                result: P,
                lhs: mux_unproven,
                rhs: not_b,
            });
            // Assert on a proven-boolean operand: no enforcement cost.
            assert_effect(sink, is_eq);
            assert_eq_effect(sink, is_neq, out);

            // Poseidon with one non-single-variable input (the Mul) and
            // one plain wire.
            let hash = sink.intern_pure(InstructionKind::PoseidonHash {
                result: P,
                left: mul,
                right: a,
            });
            assert_eq_effect(sink, hash, out);

            // Overlay coverage on the fused path: a constant fold, a
            // dead pure node, and a tautological assert.
            let two = konst(sink, 2);
            let three = konst(sink, 3);
            let six = sink.intern_pure(InstructionKind::Mul {
                result: P,
                lhs: two,
                rhs: three,
            });
            assert_eq_effect(sink, six, out);
            let _dead = sink.intern_pure(InstructionKind::Mul {
                result: P,
                lhs: b,
                rhs: c,
            });
            assert_eq_effect(sink, a, a);
        },
        no_catalog,
        Expect {
            eager_fallback: false,
            categories: &[
                ConstraintCategory::Arithmetic,
                ConstraintCategory::Assertion,
                ConstraintCategory::Boolean,
                ConstraintCategory::Selection,
                ConstraintCategory::Comparison,
                ConstraintCategory::Hash,
            ],
            survives: &[
                ("Mul", |i| matches!(i, Instruction::Mul { .. })),
                ("Div", |i| matches!(i, Instruction::Div { .. })),
                ("IntDiv", |i| matches!(i, Instruction::IntDiv { .. })),
                ("IntMod", |i| matches!(i, Instruction::IntMod { .. })),
                ("Assert", |i| matches!(i, Instruction::Assert { .. })),
                ("AssertEq", |i| matches!(i, Instruction::AssertEq { .. })),
                ("Not", |i| matches!(i, Instruction::Not { .. })),
                ("And", |i| matches!(i, Instruction::And { .. })),
                ("Or", |i| matches!(i, Instruction::Or { .. })),
                ("Mux", |i| matches!(i, Instruction::Mux { .. })),
                ("IsEq", |i| matches!(i, Instruction::IsEq { .. })),
                ("IsNeq", |i| matches!(i, Instruction::IsNeq { .. })),
                ("PoseidonHash", |i| {
                    matches!(i, Instruction::PoseidonHash { .. })
                }),
            ],
        },
    );
}

#[test]
fn comparison_bounded_rewrite_and_unbounded_parity() {
    check(
        "comparisons",
        |sink| {
            let out = public(sink, "out");
            let a = witness(sink, "a");
            let b = witness(sink, "b");
            let c = witness(sink, "c");
            let d = witness(sink, "d");
            range_check(sink, a, 64);
            range_check(sink, b, 32);

            // Both operands range-checked: bound inference rewrites
            // these to IsLtBounded / IsLeBounded (max(64, 32) bits).
            let lt_rewritten = sink.intern_pure(InstructionKind::IsLt {
                result: P,
                lhs: a,
                rhs: b,
            });
            let le_rewritten = sink.intern_pure(InstructionKind::IsLe {
                result: P,
                lhs: b,
                rhs: a,
            });
            // One / no bounded operand: stays unbounded.
            let lt_unbounded = sink.intern_pure(InstructionKind::IsLt {
                result: P,
                lhs: a,
                rhs: c,
            });
            let le_unbounded = sink.intern_pure(InstructionKind::IsLe {
                result: P,
                lhs: c,
                rhs: d,
            });
            // Emitted already-bounded by the frontend.
            let lt_bounded = sink.intern_pure(InstructionKind::IsLtBounded {
                result: P,
                lhs: c,
                rhs: d,
                bitwidth: 8,
            });
            let le_bounded = sink.intern_pure(InstructionKind::IsLeBounded {
                result: P,
                lhs: d,
                rhs: c,
                bitwidth: 16,
            });
            for cmp in [
                lt_rewritten,
                le_rewritten,
                lt_unbounded,
                le_unbounded,
                lt_bounded,
                le_bounded,
            ] {
                assert_eq_effect(sink, cmp, out);
            }
        },
        no_catalog,
        Expect {
            eager_fallback: false,
            categories: &[
                ConstraintCategory::RangeCheck,
                ConstraintCategory::Comparison,
                ConstraintCategory::Assertion,
            ],
            survives: &[
                ("RangeCheck", |i| {
                    matches!(i, Instruction::RangeCheck { .. })
                }),
                ("IsLt (unbounded)", |i| {
                    matches!(i, Instruction::IsLt { .. })
                }),
                ("IsLe (unbounded)", |i| {
                    matches!(i, Instruction::IsLe { .. })
                }),
                ("IsLtBounded (rewritten, 64 bits)", |i| {
                    matches!(i, Instruction::IsLtBounded { bitwidth: 64, .. })
                }),
                ("IsLeBounded (rewritten, 64 bits)", |i| {
                    matches!(i, Instruction::IsLeBounded { bitwidth: 64, .. })
                }),
                ("IsLtBounded (frontend, 8 bits)", |i| {
                    matches!(i, Instruction::IsLtBounded { bitwidth: 8, .. })
                }),
                ("IsLeBounded (frontend, 16 bits)", |i| {
                    matches!(i, Instruction::IsLeBounded { bitwidth: 16, .. })
                }),
            ],
        },
    );
}

#[test]
fn decompose_parity_on_the_reference_fallback() {
    // `Decompose` aliases its operand as its result, which the fused
    // fast path refuses: even the eager run is a `Fallback` stream.
    check(
        "decompose",
        |sink| {
            let x = witness(sink, "x");
            let b0 = sink.fresh_id();
            let b1 = sink.fresh_id();
            let b2 = sink.fresh_id();
            sink.emit_effect(InstructionKind::Decompose {
                result: x,
                operand: x,
                num_bits: 3,
                bit_results: vec![b0, b1, b2],
            });
            let s = sink.intern_pure(InstructionKind::Add {
                result: P,
                lhs: b0,
                rhs: b1,
            });
            let m = sink.intern_pure(InstructionKind::Mul {
                result: P,
                lhs: s,
                rhs: b2,
            });
            assert_eq_effect(sink, m, x);
        },
        no_catalog,
        Expect {
            eager_fallback: true,
            categories: &[
                ConstraintCategory::RangeCheck,
                ConstraintCategory::Arithmetic,
            ],
            survives: &[("Decompose", |i| matches!(i, Instruction::Decompose { .. }))],
        },
    );
}

#[test]
fn witness_call_outputs_count_as_witnesses_parity() {
    check(
        "witness call",
        |sink| {
            let out = public(sink, "out");
            let x = witness(sink, "x");
            let o0 = sink.fresh_id();
            let o1 = sink.fresh_id();
            let o2 = sink.fresh_id();
            sink.emit_effect(InstructionKind::WitnessCall(Box::new(WitnessCallBody {
                outputs: vec![o0, o1, o2],
                inputs: vec![x],
                program_bytes: vec![1, 2, 3],
            })));
            let m = sink.intern_pure(InstructionKind::Mul {
                result: P,
                lhs: o0,
                rhs: o1,
            });
            let s = sink.intern_pure(InstructionKind::Add {
                result: P,
                lhs: m,
                rhs: o2,
            });
            assert_eq_effect(sink, s, out);
        },
        no_catalog,
        Expect {
            eager_fallback: false,
            categories: &[
                ConstraintCategory::Arithmetic,
                ConstraintCategory::Assertion,
            ],
            survives: &[("WitnessCall", |i| matches!(i, Instruction::WitnessCall(_)))],
        },
    );

    // Pin the witness tally itself: 1 declared witness + 3 call outputs.
    let mut sink = Sink::without_span_tracking();
    let x = witness(&mut sink, "x");
    let outputs: Vec<NodeId> = (0..3).map(|_| sink.fresh_id()).collect();
    sink.emit_effect(InstructionKind::WitnessCall(Box::new(WitnessCallBody {
        outputs: outputs.clone(),
        inputs: vec![x],
        program_bytes: vec![1, 2, 3],
    })));
    assert_eq_effect(&mut sink, outputs[0], x);
    let outcome = optimize_lean_sink_streaming(bundle(sink, None));
    let proven = outcome.proven_booleans.expect("fused fast path");
    let stats = CircuitStats::from_fused_stream(&outcome.stream, &proven, None);
    assert_eq!(stats.n_witness, 4);
    assert_eq!(stats.n_public, 0);
}

#[test]
fn slotted_inputs_parity_with_slot_catalog() {
    // Slotted internal inputs (`InputSlot`) carry no name at all; the
    // stream is costed without formatting one. Covers the `Fused`
    // variant with a catalog (eager) and the `Fallback` variant whose
    // slot names were resolved through the catalog (windowed).
    fn catalog() -> (SlotCatalog, [ir_core::SlotId; 3]) {
        let mut catalog = SlotCatalog::new();
        let comp = catalog.get_or_create_child(ir_core::slot_catalog::ROOT_COMP, "c");
        let slots = [
            catalog.alloc_local(comp, "x"),
            catalog.alloc_local(comp, "y"),
            catalog.alloc_elem(comp, "arr", 0),
        ];
        (catalog, slots)
    }

    check(
        "slotted inputs",
        |sink| {
            let (_, slots) = catalog();
            let out = public(sink, "out");
            let named = witness(sink, "w");
            let mut slot_vars = Vec::new();
            for (slot, visibility) in slots.into_iter().zip([
                Visibility::Witness,
                Visibility::Witness,
                Visibility::Public,
            ]) {
                let result = sink.fresh_id();
                sink.emit_effect(InstructionKind::InputSlot {
                    result,
                    slot,
                    visibility,
                });
                slot_vars.push(result);
            }
            let m = sink.intern_pure(InstructionKind::Mul {
                result: P,
                lhs: slot_vars[0],
                rhs: slot_vars[1],
            });
            let s = sink.intern_pure(InstructionKind::Add {
                result: P,
                lhs: m,
                rhs: named,
            });
            let hash = sink.intern_pure(InstructionKind::PoseidonHash {
                result: P,
                left: s,
                right: slot_vars[2],
            });
            assert_eq_effect(sink, hash, out);
        },
        || Some(catalog().0),
        Expect {
            eager_fallback: false,
            categories: &[
                ConstraintCategory::Arithmetic,
                ConstraintCategory::Hash,
                ConstraintCategory::Assertion,
            ],
            survives: &[("PoseidonHash", |i| {
                matches!(i, Instruction::PoseidonHash { .. })
            })],
        },
    );

    // Pin the input tally: 1 named + 2 slotted witnesses, 1 named + 1
    // slotted public.
    let (catalog, slots) = catalog();
    let mut sink = Sink::without_span_tracking();
    let out = public(&mut sink, "out");
    let mut last = out;
    for (slot, visibility) in
        slots
            .into_iter()
            .zip([Visibility::Witness, Visibility::Witness, Visibility::Public])
    {
        let result = sink.fresh_id();
        sink.emit_effect(InstructionKind::InputSlot {
            result,
            slot,
            visibility,
        });
        assert_eq_effect(&mut sink, result, last);
        last = result;
    }
    let named = witness(&mut sink, "w");
    assert_eq_effect(&mut sink, named, last);
    let outcome = optimize_lean_sink_streaming(bundle(sink, Some(catalog)));
    assert!(outcome.slot_catalog.is_some());
    let proven = outcome.proven_booleans.expect("fused fast path");
    let stats = CircuitStats::from_fused_stream(&outcome.stream, &proven, None);
    assert_eq!((stats.n_public, stats.n_witness), (2, 3));
}
