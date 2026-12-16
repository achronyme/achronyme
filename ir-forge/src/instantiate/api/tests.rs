use std::collections::HashMap;

use ir_core::Instruction;
use memory::Bn254Fr;

use crate::extended::ExtendedInstruction;
use crate::test_utils::compile_circuit;

type F = Bn254Fr;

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
    // metadata fields are shared with the materialized path and must be
    // empty on this one — building them would cost peak RSS on
    // multi-million-variable circuits for data the streaming consumer
    // never reads.
    let source = "public out\nwitness x\nlet s = x + x;\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    // Same fixture as the sibling test: confirm the walk does record
    // names before checking the streaming path skips them.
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
    assert!(
        full.var_types.is_empty(),
        "var_types never crosses the interner"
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
    use ir_core::intern::{InstructionKind, InterningSink, IrSink, Visibility};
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
    let prog = crate::SinkBundle {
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

    let program = prove_ir
        .instantiate::<F>(&HashMap::new(), None)
        .expect("instantiate");

    let assert_eqs = program
        .instructions
        .iter()
        .filter(|i| matches!(i, Instruction::AssertEq { .. }))
        .count();
    assert_eq!(
        assert_eqs, 3,
        "instantiate must eager-unroll For-with-If instead of emitting both branches (6)"
    );
}

#[test]
fn materialized_entry_records_the_walk_metadata() {
    // `instantiate` attaches exactly the `var_names` / `input_spans`
    // the walk records (the same maps the extended test-support sink
    // collects), keyed by the walk's SSA numbering; `var_types` is
    // dropped at the interner boundary on both entry points. The
    // metadata flag must not change the instruction stream.
    let source = "public out\nwitness x\nwitness arr[2]\nlet s = x + arr[0];\nassert(s == out)";
    let prove_ir = compile_circuit(source).expect("compile_circuit");
    let outputs: std::collections::HashSet<String> = std::iter::once("out".to_string()).collect();
    for output_names in [None, Some(&outputs)] {
        let extended = prove_ir
            .instantiate_extended_inner::<F>(&HashMap::new(), output_names, false)
            .expect("instantiate_extended_inner");
        assert!(!extended.var_names.is_empty());
        assert!(!extended.var_types.is_empty());

        let full = prove_ir
            .instantiate::<F>(&HashMap::new(), output_names)
            .expect("instantiate");
        assert_eq!(full.var_names, extended.var_names);
        assert_eq!(full.input_spans, extended.input_spans);
        assert!(full.var_types.is_empty());
        for name in ["out", "x", "arr_0", "arr_1"] {
            assert!(
                full.var_names.values().any(|n| n == name),
                "input `{name}` must be named"
            );
        }

        let lean = prove_ir
            .instantiate_sink::<F>(&HashMap::new(), output_names, false)
            .expect("instantiate_sink")
            .into_program();
        assert_same_stream(&lean, &full);
        assert!(lean.var_names.is_empty());
        assert!(lean.input_spans.is_empty());
        assert!(lean.var_types.is_empty());
    }
}
