use std::collections::HashMap;

use ir_core::{Instruction, SsaVar, Visibility};
use memory::Bn254Fr;

use crate::extended::ExtendedInstruction;
use crate::extended_program::ExtendedIrProgram;
use crate::test_utils::compile_circuit;

use super::direct_plain::drain_plain_extended_chunks_interned;
use super::lowering::positive_usize_or_default;

type F = Bn254Fr;

/// Walker reference for the direct-plain pins: route `extended` through
/// the Walker → bytecode → executor cable into a chunk-draining
/// interner (same window / chunk capacity the direct-plain subject
/// uses) and hand every chunk to `chunk_consumer`.
fn walker_chunk_drain(
    extended: ExtendedIrProgram<F>,
    window: usize,
    chunk_capacity: usize,
    chunk_consumer: &mut dyn FnMut(Vec<lysis::InstructionKind<F>>),
) {
    use crate::lysis_lift::Walker;
    let program = Walker::<F>::new(lysis::expected_family::<F>())
        .lower(extended.body)
        .expect("walker lowers the body");
    lysis::bytecode::validate(&program, &lysis::LysisConfig::default())
        .expect("walker bytecode validates");
    let mut sink = lysis::ChunkDrainingSink::<F>::with_streaming_window_chunked_capacity(
        window,
        chunk_capacity,
        chunk_consumer,
    );
    lysis::execute(
        &program,
        &[],
        &lysis::LysisConfig::for_internal_replay(),
        &mut sink,
    )
    .expect("executor replays the walker bytecode");
    sink.finalize();
}

/// Assert two materialized programs carry the identical instruction
/// stream and watermark.
fn assert_same_stream(subject: &ir_core::IrProgram<F>, reference: &ir_core::IrProgram<F>) {
    assert_eq!(subject.instructions.len(), reference.instructions.len());
    for (s, r) in subject
        .instructions
        .iter()
        .zip(reference.instructions.iter())
    {
        assert_eq!(format!("{s:?}"), format!("{r:?}"));
    }
    assert_eq!(subject.next_var, reference.next_var);
}

#[test]
fn positive_usize_or_default_rejects_missing_zero_and_invalid_values() {
    assert_eq!(positive_usize_or_default(None, 17), 17);
    assert_eq!(positive_usize_or_default(Some("0"), 17), 17);
    assert_eq!(positive_usize_or_default(Some("nope"), 17), 17);
    assert_eq!(positive_usize_or_default(Some("42"), 17), 42);
}

#[test]
fn direct_plain_drain_chunks_plain_body_without_walker() {
    let body = vec![
        ExtendedInstruction::Plain(Instruction::Const {
            result: SsaVar(0),
            value: memory::FieldElement::<F>::from_u64(1),
        }),
        ExtendedInstruction::Plain(Instruction::Add {
            result: SsaVar(1),
            lhs: SsaVar(0),
            rhs: SsaVar(0),
        }),
        ExtendedInstruction::Plain(Instruction::Mul {
            result: SsaVar(2),
            lhs: SsaVar(1),
            rhs: SsaVar(0),
        }),
    ];
    let mut chunks = Vec::new();
    let total = drain_plain_extended_chunks_interned(body, 8, 2, &mut |chunk| chunks.push(chunk))
        .expect("all-plain body drains without error");

    assert_eq!(total, 3);
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].len(), 2);
    assert_eq!(chunks[1].len(), 1);
    assert!(matches!(chunks[0][0], lysis::InstructionKind::Const { .. }));
    assert!(matches!(chunks[0][1], lysis::InstructionKind::Add { .. }));
    assert!(matches!(chunks[1][0], lysis::InstructionKind::Mul { .. }));
}

#[test]
fn direct_plain_drain_matches_walker_on_desugared_forms() {
    // Contract pin for the shared interning core: the direct chunk-
    // drain path (driving `DirectInternState::feed_plain`) and the
    // Walker → bytecode → executor cable must materialize the
    // byte-identical instruction stream. This exercises the desugar
    // arms (`Not`/`And`/`Or`/`IsNeq`/`IsLe`/`IsLeBounded`/`Assert`),
    // the u8 bit-width guards, and the non-binding effect arms
    // (`AssertEq`/`RangeCheck`/`Decompose`) — none of which the
    // lean/streaming pins cover.
    fn sugar_body() -> Vec<ExtendedInstruction<F>> {
        vec![
            ExtendedInstruction::Plain(Instruction::Input {
                result: SsaVar(0),
                name: "a".to_string(),
                visibility: Visibility::Witness,
            }),
            ExtendedInstruction::Plain(Instruction::Input {
                result: SsaVar(1),
                name: "b".to_string(),
                visibility: Visibility::Witness,
            }),
            ExtendedInstruction::Plain(Instruction::And {
                result: SsaVar(2),
                lhs: SsaVar(0),
                rhs: SsaVar(1),
            }),
            ExtendedInstruction::Plain(Instruction::Or {
                result: SsaVar(3),
                lhs: SsaVar(0),
                rhs: SsaVar(1),
            }),
            ExtendedInstruction::Plain(Instruction::Not {
                result: SsaVar(4),
                operand: SsaVar(0),
            }),
            ExtendedInstruction::Plain(Instruction::IsNeq {
                result: SsaVar(5),
                lhs: SsaVar(0),
                rhs: SsaVar(1),
            }),
            ExtendedInstruction::Plain(Instruction::IsLe {
                result: SsaVar(6),
                lhs: SsaVar(0),
                rhs: SsaVar(1),
            }),
            ExtendedInstruction::Plain(Instruction::IsLeBounded {
                result: SsaVar(7),
                lhs: SsaVar(0),
                rhs: SsaVar(1),
                bitwidth: 16,
            }),
            ExtendedInstruction::Plain(Instruction::RangeCheck {
                result: SsaVar(8),
                operand: SsaVar(0),
                bits: 16,
            }),
            ExtendedInstruction::Plain(Instruction::Decompose {
                result: SsaVar(9),
                bit_results: vec![SsaVar(10), SsaVar(11), SsaVar(12), SsaVar(13)],
                operand: SsaVar(0),
                num_bits: 4,
            }),
            ExtendedInstruction::Plain(Instruction::Assert {
                result: SsaVar(14),
                operand: SsaVar(2),
                message: None,
            }),
            ExtendedInstruction::Plain(Instruction::AssertEq {
                result: SsaVar(15),
                lhs: SsaVar(0),
                rhs: SsaVar(1),
                message: None,
            }),
        ]
    }

    // Same window/capacity on both sides, so chunk boundaries line
    // up; we compare the flattened streams anyway.
    let window = 131_072;
    let chunk_capacity = 1_000_000;

    // Subject: the direct interning drain path.
    let mut direct_stream: Vec<lysis::InstructionKind<F>> = Vec::new();
    drain_plain_extended_chunks_interned(sugar_body(), window, chunk_capacity, &mut |chunk| {
        direct_stream.extend(chunk)
    })
    .expect("direct drain succeeds");

    // Reference: the same body routed through the Walker cable
    // (`Walker → execute`) into the same chunk-draining interner.
    let mut prog = ExtendedIrProgram::<F>::new();
    prog.body = sugar_body();
    prog.next_var = 16;
    let mut walker_stream: Vec<lysis::InstructionKind<F>> = Vec::new();
    walker_chunk_drain(prog, window, chunk_capacity, &mut |chunk| {
        walker_stream.extend(chunk)
    });

    assert_eq!(
        direct_stream.len(),
        walker_stream.len(),
        "direct drain and walker emit the same number of instructions"
    );
    for (i, (d, w)) in direct_stream.iter().zip(walker_stream.iter()).enumerate() {
        assert_eq!(
            format!("{d:?}"),
            format!("{w:?}"),
            "instruction {i} diverges between direct drain and walker"
        );
    }
}

#[test]
fn extended_emits_loop_unroll_for_for_loops() {
    // Loops emit a single LoopUnroll node containing the body,
    // instead of N inlined copies — the extended program is not
    // fully Plain.
    //
    // The body must NOT carry a mut accumulator, because
    // carry-set loops eager-unroll at lower time and never
    // produce a `CircuitNode::For` for the extended sink to lift.
    // A body that just emits one assertion per iteration over a
    // witness array is the canonical no-carry shape that still
    // exercises the symbolic LoopUnroll path.
    let source = "public out\nwitness arr[4]\nfor i in 0..4 { assert_eq(arr[i], arr[i]) }\nassert(out == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    let extended = prove_ir
        .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
        .expect("instantiate_extended_inner");
    assert!(
        !extended.is_fully_plain(),
        "post-2.5 the body must contain at least one LoopUnroll"
    );
    let loop_unroll_count = extended
        .body
        .iter()
        .filter(|i| matches!(i, ExtendedInstruction::LoopUnroll { .. }))
        .count();
    assert_eq!(
        loop_unroll_count, 1,
        "exactly one LoopUnroll for one for-loop"
    );
}

#[test]
fn metadata_propagates_through_extended_sink() {
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    let extended = prove_ir
        .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
        .expect("instantiate_extended_inner");
    // Inputs should appear in var_names and var_types.
    assert!(
        !extended.var_names.is_empty(),
        "var_names should track inputs"
    );
    assert!(
        !extended.var_types.is_empty(),
        "var_types should track Inputs/RangeChecks"
    );
}

#[test]
fn lean_instantiate_extended_skips_name_and_span_maps() {
    // Contract pin: the lean variant emits the same body as the
    // non-lean entry point but skips populating the three write-
    // only metadata channels at the sink boundary. `var_types`
    // also stays empty in the returned program; the lean sink uses
    // a transient dense table for type propagation during the walk.
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    let lean = prove_ir
        .instantiate_extended_inner::<F>(&HashMap::new(), None, true)
        .expect("instantiate_extended_inner (lean)");
    assert!(lean.var_names.is_empty(), "lean must skip var_names");
    assert!(lean.input_spans.is_empty(), "lean must skip input_spans");
    assert!(lean.var_types.is_empty(), "lean must skip var_types");

    // Same body shape as the non-lean entry point.
    let full = prove_ir
        .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
        .expect("instantiate_extended_inner");
    assert_eq!(
        lean.body.len(),
        full.body.len(),
        "lean and full variants emit the same body"
    );
    assert_eq!(lean.next_var, full.next_var, "next_var watermark matches");
}

#[test]
fn lean_instantiate_with_outputs_extended_skips_name_and_span_maps() {
    // Sibling pin for the public-output variant — the two share
    // dispatch through the lean sink constructor but pinning both
    // heads keeps the contract enforced if they ever diverge.
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    let outputs: std::collections::HashSet<String> = std::iter::once("out".to_string()).collect();
    let lean = prove_ir
        .instantiate_extended_inner::<F>(&HashMap::new(), Some(&outputs), true)
        .expect("instantiate_extended_inner (lean, outputs)");
    assert!(lean.var_names.is_empty(), "lean must skip var_names");
    assert!(lean.input_spans.is_empty(), "lean must skip input_spans");
    assert!(lean.var_types.is_empty(), "lean must skip var_types");
}

#[test]
fn streaming_sink_with_outputs_path_leaves_metadata_empty() {
    // Sibling of `streaming_sink_path_leaves_metadata_empty` with the
    // public-output projection, on both the unslotted and slotted
    // walks. They share dispatch, but pinning each head separately
    // keeps the contract enforced if they ever diverge.
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    let outputs: std::collections::HashSet<String> = std::iter::once("out".to_string()).collect();
    for slotted in [false, true] {
        let bundle = prove_ir
            .instantiate_sink::<F>(&HashMap::new(), Some(&outputs), slotted)
            .expect("instantiate_sink");
        assert!(bundle.var_names.is_empty(), "var_names must be empty");
        assert!(bundle.var_types.is_empty(), "var_types must be empty");
        assert!(bundle.input_spans.is_empty(), "input_spans must be empty");
        assert_eq!(
            bundle.slot_catalog.is_some(),
            slotted,
            "an all-Plain walk returns a SlotCatalog exactly when slotted"
        );
    }
}

#[test]
fn streaming_sink_path_leaves_metadata_empty() {
    // Contract pin: the streaming entry point (`instantiate_sink`)
    // never builds the metadata maps. The bundle's
    // metadata fields are exposed for type-shape compatibility with the
    // reassembly bundle and must be empty on this path — restoring them
    // would coexist with the executor working set on multi-million-
    // variable circuits and reintroduce the pre-execute peak.
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    // Same fixture as the sibling test: confirm the maps would have been
    // populated on the reassembly path before checking the streaming path
    // empties them.
    let extended = prove_ir
        .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
        .expect("instantiate_extended_inner");
    assert!(
        !extended.var_names.is_empty(),
        "fixture precondition: extended.var_names must be populated"
    );
    let bundle = prove_ir
        .instantiate_sink::<F>(&HashMap::new(), None, false)
        .expect("instantiate_sink");
    assert!(
        bundle.var_names.is_empty(),
        "streaming sink path must leave var_names empty"
    );
    assert!(
        bundle.var_types.is_empty(),
        "streaming sink path must leave var_types empty"
    );
    assert!(
        bundle.input_spans.is_empty(),
        "streaming sink path must leave input_spans empty"
    );
}

#[test]
fn sink_materialize_matches_full_instruction_stream() {
    // Contract pin for the streaming entry point: materializing its
    // bundle yields the identical instruction stream and watermark as
    // `instantiate`, with empty metadata maps. Prove-bound callers rely
    // on the stream identity for bit-identical constraint output across
    // the streaming and materialized instantiates.
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");

    let full = prove_ir
        .instantiate::<F>(&HashMap::new(), None)
        .expect("instantiate");
    assert!(
        !full.var_names.is_empty(),
        "materialized entry keeps var_names"
    );
    let lean = prove_ir
        .instantiate_sink::<F>(&HashMap::new(), None, false)
        .expect("instantiate_sink")
        .into_program();

    assert_same_stream(&lean, &full);
    assert!(lean.var_names.is_empty(), "sink must skip var_names");
    assert!(lean.var_types.is_empty(), "sink must skip var_types");
    assert!(lean.input_spans.is_empty(), "sink must skip input_spans");
}

#[test]
fn sink_materialize_with_outputs_matches_full_instruction_stream() {
    // Sibling pin for the public-output variant.
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    let outputs: std::collections::HashSet<String> = std::iter::once("out".to_string()).collect();

    let full = prove_ir
        .instantiate::<F>(&HashMap::new(), Some(&outputs))
        .expect("instantiate");
    let lean = prove_ir
        .instantiate_sink::<F>(&HashMap::new(), Some(&outputs), false)
        .expect("instantiate_sink")
        .into_program();

    assert_same_stream(&lean, &full);
    assert!(lean.var_names.is_empty(), "sink must skip var_names");
    assert!(lean.var_types.is_empty(), "sink must skip var_types");
    assert!(lean.input_spans.is_empty(), "sink must skip input_spans");
}

#[test]
fn slotted_sink_materializes_to_the_unslotted_stream() {
    // `into_program` resolves every `InputSlot` through the bundle's
    // SlotCatalog, while preserving literal root inputs even when their
    // name happens to start with `__slot_`.
    let source = "public out\nwitness __slot_0\nlet s = __slot_0 + __slot_0;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");

    let unslotted = prove_ir
        .instantiate_sink::<F>(&HashMap::new(), None, false)
        .expect("instantiate_sink")
        .into_program();
    let bundle = prove_ir
        .instantiate_sink::<F>(&HashMap::new(), None, true)
        .expect("instantiate_sink (slotted)");
    assert!(bundle.slot_catalog.is_some(), "all-Plain walk is slotted");
    let slotted = bundle.into_program();
    assert_same_stream(&slotted, &unslotted);

    // Exercise a real `InstructionKind::InputSlot` alongside a literal
    // `InstructionKind::Input { name: "__slot_0" }` and an out-of-range
    // literal `__slot_99` in the same bundle.
    use lysis::{InstructionKind, InterningSink, IrSink, Visibility};
    let mut catalog = ir_core::SlotCatalog::new();
    let slot = catalog.alloc_local(ir_core::slot_catalog::ROOT_COMP, "sub.sig");
    let mut sink = InterningSink::<F>::without_span_tracking();
    let id0 = sink.fresh_id();
    sink.emit_effect(InstructionKind::Input {
        result: id0,
        name: "__slot_0".into(),
        visibility: Visibility::Public,
    });
    let id1 = sink.fresh_id();
    sink.emit_effect(InstructionKind::InputSlot {
        result: id1,
        slot,
        visibility: Visibility::Witness,
    });
    let id2 = sink.fresh_id();
    sink.emit_effect(InstructionKind::Input {
        result: id2,
        name: "__slot_99".into(),
        visibility: Visibility::Witness,
    });
    let prog = crate::LysisSinkBundle {
        sink,
        next_var: 0,
        var_names: HashMap::new(),
        var_types: HashMap::new(),
        input_spans: HashMap::new(),
        slot_catalog: Some(catalog),
    }
    .into_program();
    let names: Vec<&str> = prog
        .instructions
        .iter()
        .filter_map(|inst| match inst {
            Instruction::Input { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(names, vec!["__slot_0", "sub.sig", "__slot_99"]);
}

#[test]
fn empty_output_set_is_equivalent_to_none() {
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    let empty = std::collections::HashSet::new();

    let none = prove_ir
        .instantiate::<F>(&HashMap::new(), None)
        .expect("instantiate");
    let some_empty = prove_ir
        .instantiate::<F>(&HashMap::new(), Some(&empty))
        .expect("instantiate");
    assert_same_stream(&some_empty, &none);

    let sink_none = prove_ir
        .instantiate_sink::<F>(&HashMap::new(), None, false)
        .expect("instantiate_sink")
        .into_program();
    let sink_some_empty = prove_ir
        .instantiate_sink::<F>(&HashMap::new(), Some(&empty), false)
        .expect("instantiate_sink")
        .into_program();
    assert_same_stream(&sink_some_empty, &sink_none);
}

#[test]
fn for_loop_with_if_eager_unrolls_without_emitting_both_branches() {
    use crate::types::{
        CircuitCmpOp, CircuitExpr, CircuitNode, FieldConst, ForRange, ProveIR, ProveInputDecl,
    };

    // Range loop whose body branches on the loop variable `i`:
    //   for i in 0..3 { if i == 1 { assert_eq(x, 10) } else { assert_eq(x, 20) } }
    // Must eager-unroll (emitting 3 AssertEqs), NOT roll into a symbolic
    // LoopUnroll that would emit both branches on every iteration (6 AssertEqs).
    let prove_ir = ProveIR {
        name: None,
        public_inputs: vec![],
        witness_inputs: vec![ProveInputDecl {
            name: "x".into(),
            array_size: None,
            ir_type: ir_core::IrType::Field,
        }],
        captures: vec![],
        body: vec![CircuitNode::For {
            var: "i".into(),
            range: ForRange::Literal { start: 0, end: 3 },
            body: vec![CircuitNode::If {
                cond: CircuitExpr::Comparison {
                    op: CircuitCmpOp::Eq,
                    lhs: Box::new(CircuitExpr::Var("i".into())),
                    rhs: Box::new(CircuitExpr::Const(FieldConst::from_u64(1))),
                },
                then_body: vec![CircuitNode::AssertEq {
                    lhs: CircuitExpr::Var("x".into()),
                    rhs: CircuitExpr::Const(FieldConst::from_u64(10)),
                    message: None,
                    span: None,
                }],
                else_body: vec![CircuitNode::AssertEq {
                    lhs: CircuitExpr::Var("x".into()),
                    rhs: CircuitExpr::Const(FieldConst::from_u64(20)),
                    message: None,
                    span: None,
                }],
                span: None,
            }],
            span: None,
        }],
        capture_arrays: Vec::new(),
        component_bodies: HashMap::new(),
    };

    let lysis = prove_ir
        .instantiate::<F>(&HashMap::new(), None)
        .expect("lysis instantiate");

    let assert_eqs = lysis
        .instructions
        .iter()
        .filter(|i| matches!(i, Instruction::AssertEq { .. }))
        .count();
    assert_eq!(
        assert_eqs, 3,
        "Lysis must eager-unroll For-with-If instead of emitting both branches (6)"
    );
}

#[test]
fn decompose_result_var_is_bound_and_readable_downstream_in_lysis() {
    // Regression: Walker and DirectInternState must bind `Decompose.result`
    // to the operand register/NodeId so downstream instructions reading
    // `Decompose.result` succeed on both the walker and direct-intern paths.
    let body = vec![
        ExtendedInstruction::Plain(Instruction::Input {
            result: SsaVar(0),
            name: "x".into(),
            visibility: Visibility::Witness,
        }),
        ExtendedInstruction::Plain(Instruction::Decompose {
            result: SsaVar(1),
            bit_results: vec![SsaVar(2), SsaVar(3)],
            operand: SsaVar(0),
            num_bits: 2,
        }),
        ExtendedInstruction::Plain(Instruction::Add {
            result: SsaVar(4),
            lhs: SsaVar(1),
            rhs: SsaVar(2),
        }),
        ExtendedInstruction::Plain(Instruction::AssertEq {
            result: SsaVar(5),
            lhs: SsaVar(4),
            rhs: SsaVar(0),
            message: None,
        }),
    ];

    // 1. Walker → bytecode → execute path
    let mut ext = ExtendedIrProgram::<F>::new();
    ext.body = body.clone();
    ext.next_var = 6;
    let mut walker_stream: Vec<lysis::InstructionKind<F>> = Vec::new();
    walker_chunk_drain(ext, 131_072, 1_000_000, &mut |chunk| {
        walker_stream.extend(chunk)
    });
    assert!(
        walker_stream
            .iter()
            .any(|i| matches!(i, lysis::InstructionKind::Add { .. })),
        "downstream Add reading Decompose.result must survive walker round-trip"
    );

    // 2. Direct plain drain path
    let mut direct_chunks = Vec::new();
    drain_plain_extended_chunks_interned(body, 64, 64, &mut |chunk| {
        direct_chunks.extend(chunk);
    })
    .expect("direct plain drain must bind Decompose.result");
    assert_eq!(direct_chunks.len(), walker_stream.len());
}
