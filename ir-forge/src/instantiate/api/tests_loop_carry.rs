//! Loop-carried rebinding guard in `emit_range_loop`.
//!
//! A rolled `CircuitNode::For` is replayed with every body-defined SSA
//! var reset to its pre-loop binding before each iteration, so a body
//! that rebinds an outer binding it also reads (`Let w = w + 10`)
//! would compute `f(w₀)` instead of `fⁿ(w₀)` — soundness audit finding
//! C1. These tests build ProveIR directly (no frontend) and check that
//! both instantiate entry points produce the carried value, that the
//! stale single-iteration value is rejected, and that bodies without a
//! carry keep the symbolic path.

use std::collections::HashMap;

use ir_core::{Instruction, IrProgram, IrType, SsaVar};
use memory::{Bn254Fr, FieldElement};

use crate::extended::ExtendedInstruction;
use crate::types::{
    ArraySize, CircuitBinOp, CircuitCmpOp, CircuitExpr, CircuitNode, CircuitUnaryOp, FieldConst,
    ForRange, ProveIR, ProveInputDecl,
};

type F = Bn254Fr;

fn fe(n: u64) -> FieldElement<F> {
    FieldElement::<F>::from_u64(n)
}

fn c(n: u64) -> CircuitExpr {
    CircuitExpr::Const(FieldConst::from_u64(n))
}

fn var(name: &str) -> CircuitExpr {
    CircuitExpr::Var(name.into())
}

fn bin(op: CircuitBinOp, lhs: CircuitExpr, rhs: CircuitExpr) -> CircuitExpr {
    CircuitExpr::BinOp {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn add(lhs: CircuitExpr, rhs: CircuitExpr) -> CircuitExpr {
    bin(CircuitBinOp::Add, lhs, rhs)
}

fn mul(lhs: CircuitExpr, rhs: CircuitExpr) -> CircuitExpr {
    bin(CircuitBinOp::Mul, lhs, rhs)
}

fn idx(array: &str, index: CircuitExpr) -> CircuitExpr {
    CircuitExpr::ArrayIndex {
        array: array.into(),
        index: Box::new(index),
    }
}

fn let_(name: &str, value: CircuitExpr) -> CircuitNode {
    CircuitNode::Let {
        name: name.into(),
        value,
        span: None,
    }
}

fn for_(var: &str, start: u64, end: u64, body: Vec<CircuitNode>) -> CircuitNode {
    CircuitNode::For {
        var: var.into(),
        range: ForRange::Literal { start, end },
        body,
        span: None,
    }
}

fn assert_eq_(lhs: CircuitExpr, rhs: CircuitExpr) -> CircuitNode {
    CircuitNode::AssertEq {
        lhs,
        rhs,
        message: None,
        span: None,
    }
}

fn input(name: &str, array_size: Option<usize>) -> ProveInputDecl {
    ProveInputDecl {
        name: name.into(),
        array_size: array_size.map(ArraySize::Literal),
        ir_type: IrType::Field,
    }
}

/// `public out; witness x; witness arr[4]; <body>`.
fn prove_ir(body: Vec<CircuitNode>) -> ProveIR {
    ProveIR {
        name: None,
        public_inputs: vec![input("out", None)],
        witness_inputs: vec![input("x", None), input("arr", Some(4))],
        captures: vec![],
        body,
        capture_arrays: Vec::new(),
        component_bodies: HashMap::new(),
    }
}

/// Witness `x` used by every fixture.
const X: u64 = 7;

/// Evaluate the arithmetic subset these fixtures emit and report
/// whether every `AssertEq` holds for `out = out_value`.
fn satisfied(program: &IrProgram<F>, out_value: u64) -> bool {
    let mut values: HashMap<SsaVar, FieldElement<F>> = HashMap::new();
    let get = |values: &HashMap<SsaVar, FieldElement<F>>, v: &SsaVar| {
        *values
            .get(v)
            .unwrap_or_else(|| panic!("{v:?} read before definition"))
    };
    let mut ok = true;
    for inst in &program.instructions {
        match inst {
            Instruction::Const { result, value } => {
                values.insert(*result, *value);
            }
            Instruction::Input { result, name, .. } => {
                let value = match name.as_str() {
                    "out" => fe(out_value),
                    "x" => fe(X),
                    // arr[i] = 100 + i
                    other => {
                        let i: u64 = other
                            .strip_prefix("arr_")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| panic!("unexpected input `{other}`"));
                        fe(100 + i)
                    }
                };
                values.insert(*result, value);
            }
            Instruction::Add { result, lhs, rhs } => {
                let v = get(&values, lhs).add(&get(&values, rhs));
                values.insert(*result, v);
            }
            Instruction::Sub { result, lhs, rhs } => {
                let v = get(&values, lhs).sub(&get(&values, rhs));
                values.insert(*result, v);
            }
            Instruction::Mul { result, lhs, rhs } => {
                let v = get(&values, lhs).mul(&get(&values, rhs));
                values.insert(*result, v);
            }
            Instruction::Neg { result, operand } => {
                let v = get(&values, operand).neg();
                values.insert(*result, v);
            }
            Instruction::AssertEq { lhs, rhs, .. } => {
                if get(&values, lhs) != get(&values, rhs) {
                    ok = false;
                }
            }
            other => panic!("fixture emitted an instruction the mini-evaluator lacks: {other:?}"),
        }
    }
    ok
}

/// Every entry point: materialized, streaming unslotted, streaming
/// slotted.
fn all_entries(ir: &ProveIR) -> Vec<(&'static str, IrProgram<F>)> {
    let mut out = vec![(
        "instantiate",
        ir.instantiate::<F>(&HashMap::new(), None)
            .expect("instantiate"),
    )];
    for (label, slotted) in [
        ("instantiate_sink(unslotted)", false),
        ("instantiate_sink(slotted)", true),
    ] {
        out.push((
            label,
            ir.instantiate_sink::<F>(&HashMap::new(), None, slotted)
                .expect("instantiate_sink")
                .into_program(),
        ));
    }
    out
}

/// The circuit must accept `out = expected` and reject each `stale`
/// value, through every entry point.
fn assert_carried(what: &str, body: Vec<CircuitNode>, expected: u64, stale: &[u64]) {
    let ir = prove_ir(body);
    for (entry, program) in all_entries(&ir) {
        assert!(
            satisfied(&program, expected),
            "{what}: {entry} must accept out = {expected}",
        );
        for &bad in stale {
            assert_ne!(bad, expected, "{what}: stale value equals expected");
            assert!(
                !satisfied(&program, bad),
                "{what}: {entry} must reject the stale out = {bad}",
            );
        }
    }
}

/// Number of `LoopUnroll` nodes at the top level of the extended
/// stream — i.e. loops the walk left rolled.
fn rolled_loops(body: Vec<CircuitNode>) -> usize {
    prove_ir(body)
        .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
        .expect("instantiate_extended_inner")
        .body
        .iter()
        .filter(|inst| matches!(inst, ExtendedInstruction::LoopUnroll { .. }))
        .count()
}

// ------------------------------------------------------------ carries

#[test]
fn additive_carry_is_preserved() {
    // w = 5; for k in 0..3 { w = w + 10 }  →  35 (single iteration: 15)
    let body = vec![
        let_("w", c(5)),
        for_("k", 0, 3, vec![let_("w", add(var("w"), c(10)))]),
        assert_eq_(var("out"), var("w")),
    ];
    assert_eq!(rolled_loops(body.clone()), 0, "carry must be unrolled");
    assert_carried("w = w + 10", body, 35, &[15, 5, 25]);
}

#[test]
fn multiplicative_carry_is_preserved() {
    // w = 1; for k in 0..3 { w = w * 2 }  →  8 (single iteration: 2)
    let body = vec![
        let_("w", c(1)),
        for_("k", 0, 3, vec![let_("w", mul(var("w"), c(2)))]),
        assert_eq_(var("out"), var("w")),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("w = w * 2", body, 8, &[2, 1, 4]);
}

#[test]
fn self_doubling_carry_is_preserved() {
    // e = 1; for k in 0..3 { e = e + e }  →  8
    let body = vec![
        let_("e", c(1)),
        for_("k", 0, 3, vec![let_("e", add(var("e"), var("e")))]),
        assert_eq_(var("out"), var("e")),
    ];
    assert_carried("e = e + e", body, 8, &[2, 1]);
}

#[test]
fn carry_mixing_the_iteration_variable_is_preserved() {
    // w = 1; for k in 0..3 { w = w * 2 + k }  →  2, 5, 12
    let body = vec![
        let_("w", c(1)),
        for_(
            "k",
            0,
            3,
            vec![let_("w", add(mul(var("w"), c(2)), var("k")))],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_carried("w = w * 2 + k", body, 12, &[2, 4, 5]);
    // w = 0; for k in 0..3 { w = w + k }  →  3 (reset replay: 2)
    let body = vec![
        let_("w", c(0)),
        for_("k", 0, 3, vec![let_("w", add(var("w"), var("k")))]),
        assert_eq_(var("out"), var("w")),
    ];
    assert_carried("w = w + k", body, 3, &[2, 0]);
}

#[test]
fn witness_dependent_carry_is_preserved() {
    // acc = 0; for k in 0..3 { acc = acc + x }  →  3 * x
    let body = vec![
        let_("acc", c(0)),
        for_("k", 0, 3, vec![let_("acc", add(var("acc"), var("x")))]),
        assert_eq_(var("out"), var("acc")),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("acc = acc + x", body, 3 * X, &[X, 0, 2 * X]);
}

#[test]
fn carry_read_through_another_name_is_preserved() {
    // Read-before-write: `t` snapshots `w` ahead of the rebinding.
    // w = 0; for k in 0..3 { t = w; w = t + 1 }  →  3
    let body = vec![
        let_("w", c(0)),
        for_(
            "k",
            0,
            3,
            vec![let_("t", var("w")), let_("w", add(var("t"), c(1)))],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("t = w; w = t + 1", body, 3, &[1, 0]);
}

#[test]
fn carry_read_by_a_constraint_before_the_rebinding_is_preserved() {
    // for k in 0..3 { assert_eq(w, w); w = w + x }: the constraint
    // reads the carried value before the rebinding.
    let body = vec![
        let_("w", var("x")),
        for_(
            "k",
            0,
            3,
            vec![
                assert_eq_(var("w"), var("w")),
                let_("w", add(var("w"), var("x"))),
            ],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("assert(w); w = w + x", body, 4 * X, &[2 * X, X]);
}

#[test]
fn nested_loop_carry_is_preserved() {
    // w = 0; for i in 0..3 { for j in 0..4 { w = w + 1 } }  →  12
    let body = vec![
        let_("w", c(0)),
        for_(
            "i",
            0,
            3,
            vec![for_("j", 0, 4, vec![let_("w", add(var("w"), c(1)))])],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("nested w = w + 1", body, 12, &[1, 3, 4]);
    // The carry depends on both iteration variables.
    // w = 0; for i in 0..3 { for j in 0..4 { w = w + i + j } }  →  30
    let body = vec![
        let_("w", c(0)),
        for_(
            "i",
            0,
            3,
            vec![for_(
                "j",
                0,
                4,
                vec![let_("w", add(add(var("w"), var("i")), var("j")))],
            )],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_carried("nested w = w + i + j", body, 30, &[5, 0]);
}

#[test]
fn inner_carry_under_an_outer_reset_is_preserved() {
    // for i in 0..3 { w = x; for j in 0..4 { w = w + 1 }; assert w == x + 4 }
    // The outer body overwrites `w` before any read, so only the
    // inner loop carries; the per-iteration constraint and the final
    // value must both see four increments.
    let body = vec![
        let_("w", c(0)),
        for_(
            "i",
            0,
            3,
            vec![
                let_("w", var("x")),
                for_("j", 0, 4, vec![let_("w", add(var("w"), c(1)))]),
                assert_eq_(var("w"), add(var("x"), c(4))),
            ],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_carried("reset; inner carry", body, X + 4, &[X + 1, X, 4]);
}

#[test]
fn conditional_carry_is_preserved() {
    // w = 1; for k in 0..3 { if k >= 1 { w = w * 3 } }  →  9
    let body = vec![
        let_("w", c(1)),
        for_(
            "k",
            0,
            3,
            vec![CircuitNode::If {
                cond: CircuitExpr::Comparison {
                    op: CircuitCmpOp::Ge,
                    lhs: Box::new(var("k")),
                    rhs: Box::new(c(1)),
                },
                then_body: vec![let_("w", mul(var("w"), c(3)))],
                else_body: vec![],
                span: None,
            }],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_carried("if k >= 1 { w = w * 3 }", body, 9, &[3, 1, 27]);
}

#[test]
fn array_rebinding_carry_is_preserved() {
    // a = [1, 2]; for k in 0..3 { a = [a[1], a[0] + a[1]] }
    //   →  [2,3] → [3,5] → [5,8]
    let body = vec![
        CircuitNode::LetArray {
            name: "a".into(),
            elements: vec![c(1), c(2)],
            span: None,
        },
        for_(
            "k",
            0,
            3,
            vec![CircuitNode::LetArray {
                name: "a".into(),
                elements: vec![idx("a", c(1)), add(idx("a", c(0)), idx("a", c(1)))],
                span: None,
            }],
        ),
        assert_eq_(var("out"), idx("a", c(1))),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("a = [a[1], a[0] + a[1]]", body, 8, &[3, 2]);
}

// -------------------------------------------------------- empty loops

#[test]
fn empty_loop_leaves_the_outer_binding_untouched() {
    for (start, end) in [(0, 0), (3, 3)] {
        // Carried body.
        let body = vec![
            let_("w", c(5)),
            for_("k", start, end, vec![let_("w", add(var("w"), c(10)))]),
            assert_eq_(var("out"), var("w")),
        ];
        assert_carried("empty: w = w + 10", body, 5, &[15, 35]);
        // Plain overwrite: stays on the symbolic path, whose single
        // body emission must not leak its binding past the loop.
        let body = vec![
            let_("w", c(5)),
            for_("k", start, end, vec![let_("w", c(99))]),
            assert_eq_(var("out"), var("w")),
        ];
        assert_carried("empty: w = 99", body, 5, &[99]);
        // Witness-valued overwrite.
        let body = vec![
            let_("w", c(5)),
            for_("k", start, end, vec![let_("w", mul(var("x"), var("k")))]),
            assert_eq_(var("out"), var("w")),
        ];
        assert_carried("empty: w = x * k", body, 5, &[0, X]);
        // Array rebinding.
        let body = vec![
            CircuitNode::LetArray {
                name: "a".into(),
                elements: vec![c(1), c(2)],
                span: None,
            },
            for_(
                "k",
                start,
                end,
                vec![CircuitNode::LetArray {
                    name: "a".into(),
                    elements: vec![var("x"), var("x")],
                    span: None,
                }],
            ),
            assert_eq_(var("out"), idx("a", c(1))),
        ];
        assert_carried("empty: a = [x, x]", body, 2, &[X]);
    }
}

// ----------------------------------------- bodies that must stay rolled

#[test]
fn overwrite_before_read_stays_rolled_and_keeps_the_last_value() {
    // w = 5; for k in 0..3 { w = x * k; assert_eq(w, w) }: `w` is
    // rebound before it is read, so nothing is carried. The loop stays
    // symbolic and the final iteration's binding (x * 2) is visible
    // after it.
    let body = vec![
        let_("w", c(5)),
        for_(
            "k",
            0,
            3,
            vec![
                let_("w", mul(var("x"), var("k"))),
                assert_eq_(var("w"), var("w")),
            ],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_eq!(rolled_loops(body.clone()), 1, "no carry: must stay rolled");
    assert_carried("w = x * k", body, 2 * X, &[5, 0, X]);
}

#[test]
fn scratch_name_reused_by_sequential_loops_stays_rolled() {
    // Loop #1 leaks `tmp` into the env; loop #2 rebinds it before
    // reading it. Neither carries, so both keep the symbolic path —
    // the shape large circuits (ECDSA, SHA-256) rely on for speed.
    let scratch_loop = |k: &str| {
        for_(
            k,
            0,
            4,
            vec![
                let_("tmp", mul(idx("arr", var(k)), var("x"))),
                assert_eq_(var("tmp"), var("tmp")),
            ],
        )
    };
    let body = vec![
        scratch_loop("i"),
        scratch_loop("j"),
        assert_eq_(var("out"), var("tmp")),
    ];
    assert_eq!(
        rolled_loops(body.clone()),
        2,
        "scratch reuse must not unroll"
    );
    // Final `tmp` is arr[3] * x.
    assert_carried("sequential scratch", body, 103 * X, &[100 * X]);
}

#[test]
fn loop_local_binding_stays_rolled() {
    // `t` is first bound inside the body: loop-local, nothing carried.
    let body = vec![
        for_(
            "i",
            0,
            4,
            vec![
                let_("t", add(idx("arr", var("i")), var("x"))),
                assert_eq_(var("t"), add(var("x"), idx("arr", var("i")))),
            ],
        ),
        assert_eq_(var("out"), var("x")),
    ];
    assert_eq!(rolled_loops(body.clone()), 1);
    assert_carried("loop-local t", body, X, &[0]);
}

#[test]
fn indexed_signal_array_loop_stays_rolled() {
    // Loop-var-indexed constraint over a witness array with no `Let`
    // at all — the `arr[i] <== expr` shape that must never be forced
    // onto the eager path.
    let body = vec![
        let_("w", c(5)),
        for_(
            "i",
            0,
            4,
            vec![assert_eq_(idx("arr", var("i")), idx("arr", var("i")))],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_eq!(rolled_loops(body.clone()), 1);
    assert_carried("indexed array loop", body, 5, &[0]);
}

#[test]
fn outer_loop_stays_rolled_when_only_the_inner_loop_carries() {
    // for i in 0..2 { t = arr[i]; for j in 0..3 { t = t + x }; assert }
    // `t` is loop-local to the outer body (bound before any read), so
    // the outer loop keeps the symbolic path while the inner carry is
    // unrolled inside it.
    let body = vec![
        for_(
            "i",
            0,
            2,
            vec![
                let_("t", idx("arr", var("i"))),
                for_("j", 0, 3, vec![let_("t", add(var("t"), var("x")))]),
                assert_eq_(var("t"), add(idx("arr", var("i")), mul(c(3), var("x")))),
            ],
        ),
        assert_eq_(var("out"), var("x")),
    ];
    assert_eq!(rolled_loops(body.clone()), 1);
    assert_carried("outer rolled, inner carry", body, X, &[0]);
}

// ══════════════════════════════════════════════════════════════════
// Review round 2, finding 4
// ══════════════════════════════════════════════════════════════════

fn let_array(name: &str, elements: Vec<CircuitExpr>) -> CircuitNode {
    CircuitNode::LetArray {
        name: name.into(),
        elements,
        span: None,
    }
}

fn let_indexed(array: &str, index: CircuitExpr, value: CircuitExpr) -> CircuitNode {
    CircuitNode::LetIndexed {
        array: array.into(),
        index,
        value,
        span: None,
    }
}

fn witness_hint(name: &str, hint: CircuitExpr) -> CircuitNode {
    CircuitNode::WitnessHint {
        name: name.into(),
        hint,
        span: None,
    }
}

fn decompose(name: &str, value: CircuitExpr, num_bits: u32) -> CircuitNode {
    CircuitNode::Decompose {
        name: name.into(),
        value,
        num_bits,
        span: None,
    }
}

/// Materialized instruction stream of `ir` (any `ProveIR`).
fn instructions_of(ir: &ProveIR) -> Vec<String> {
    ir.instantiate::<F>(&HashMap::new(), None)
        .expect("instantiate")
        .instructions
        .iter()
        .map(|inst| format!("{inst:?}"))
        .collect()
}

/// Top-level `LoopUnroll` count for an arbitrary `ProveIR`.
fn rolled_loops_in(ir: &ProveIR) -> usize {
    ir.instantiate_extended_inner::<F>(&HashMap::new(), None, false)
        .expect("instantiate_extended_inner")
        .body
        .iter()
        .filter(|inst| matches!(inst, ExtendedInstruction::LoopUnroll { .. }))
        .count()
}

// -------------------------------------------------- zero iterations

/// A body that would touch every kind of binding if it ran once.
///
/// With `indexed` the const-index write makes the loop a carry, which
/// routes it through the eager path (zero iterations: nothing is
/// emitted). Without it nothing is read before being rebound, so the
/// loop takes the symbolic path, whose single body emission is the
/// one that used to leak.
fn clobbering_body(indexed: bool) -> Vec<CircuitNode> {
    let mut body = vec![
        let_("w", c(99)),
        let_array("a", vec![c(98), c(97)]),
        let_("a_0", c(96)),
        let_("c.o", c(94)),
        let_("c.in", c(93)),
        CircuitNode::ComponentCall {
            body_key: "C2".into(),
            comp_name: "c".into(),
            param_subs: vec![],
            span: None,
        },
        CircuitNode::ComponentCall {
            body_key: "C2".into(),
            comp_name: "d".into(),
            param_subs: vec![],
            span: None,
        },
        let_("fresh", mul(var("x"), var("k"))),
        witness_hint("h", var("x")),
        decompose("bits", var("x"), 4),
    ];
    if indexed {
        body.push(let_indexed("b", c(1), c(95)));
    }
    body
}

/// `c` is a component whose body binds `o = 7`; the parent frame holds
/// its output in the child table and its wiring (`c.in`) in its own
/// locals.
fn ir_with_component(body_after_setup: Vec<CircuitNode>) -> ProveIR {
    let mut body = vec![
        let_("w", c(5)),
        let_array("a", vec![c(1), c(2)]),
        let_array("b", vec![c(3), c(4)]),
        let_("c.in", c(6)),
        CircuitNode::ComponentCall {
            body_key: "C".into(),
            comp_name: "c".into(),
            param_subs: vec![],
            span: None,
        },
    ];
    body.extend(body_after_setup);
    let mut ir = prove_ir(body);
    ir.component_bodies
        .insert("C".into(), vec![let_("o", c(7))]);
    ir.component_bodies
        .insert("C2".into(), vec![let_("o", c(92))]);
    ir
}

#[test]
fn zero_iteration_loop_touches_no_binding() {
    for (start, end) in [(0, 0), (3, 3), (5, 3)] {
        for indexed in [false, true] {
            let cfg = format!("[{start}..{end}, eager={indexed}]");
            let looped = || for_("k", start, end, clobbering_body(indexed));
            // The symbolic path keeps its (empty) `LoopUnroll` node;
            // the eager path emits nothing at all.
            let probe = ir_with_component(vec![looped()]);
            assert_eq!(rolled_loops_in(&probe), usize::from(!indexed), "{cfg}");

            // Every observable binding, one at a time, after the loop.
            for (what, read, expected, stale) in [
                ("outer scalar", var("w"), 5u64, vec![99u64]),
                ("array element by index", idx("a", c(0)), 1, vec![98, 96]),
                ("array element by index (1)", idx("a", c(1)), 2, vec![97]),
                ("array element by name", var("a_0"), 1, vec![98, 96]),
                ("const-index slot", idx("b", c(1)), 4, vec![95]),
                ("const-index slot by name", var("b_1"), 4, vec![95]),
                ("child component output", var("c.o"), 7, vec![94, 92]),
                ("wiring in the parent frame", var("c.in"), 6, vec![93]),
            ] {
                let ir = ir_with_component(vec![looped(), assert_eq_(var("out"), read)]);
                for (entry, program) in all_entries(&ir) {
                    assert!(
                        satisfied(&program, expected),
                        "{what} {cfg}: {entry} must accept out = {expected}",
                    );
                    for &bad in &stale {
                        assert!(
                            !satisfied(&program, bad),
                            "{what} {cfg}: {entry} must reject out = {bad}",
                        );
                    }
                }
            }

            // The materialized constraints are exactly those of the
            // same program without the loop.
            let constraints = |ir: &ProveIR| {
                instructions_of(ir)
                    .into_iter()
                    .filter(|inst| !inst.starts_with("Const") && !inst.starts_with("Input"))
                    .count()
            };
            let tail = || assert_eq_(var("out"), var("w"));
            assert_eq!(
                constraints(&ir_with_component(vec![looped(), tail()])),
                constraints(&ir_with_component(vec![tail()])),
                "{cfg} an empty loop must not add constraints",
            );
            if indexed {
                assert_eq!(
                    instructions_of(&ir_with_component(vec![looped(), tail()])),
                    instructions_of(&ir_with_component(vec![tail()])),
                    "{cfg} an eagerly-skipped empty loop must not change the stream",
                );
            }

            // Names the body would have introduced stay unbound —
            // scalars, arrays, element names, a new child component.
            for name in ["fresh", "h", "bits_0", "d.o", "k"] {
                let ir = ir_with_component(vec![looped(), assert_eq_(var("out"), var(name))]);
                assert!(
                    ir.instantiate::<F>(&HashMap::new(), None).is_err(),
                    "{cfg} `{name}` must not leak out of an empty loop",
                );
            }
            let ir = ir_with_component(vec![looped(), assert_eq_(var("out"), idx("bits", c(0)))]);
            assert!(
                ir.instantiate::<F>(&HashMap::new(), None).is_err(),
                "{cfg} `bits` must not leak out of an empty loop",
            );
        }
    }
}

/// Same guarantee inside a component frame (`active_depth > 0`): the
/// frame's own locals and its children table are restored.
#[test]
fn zero_iteration_loop_inside_a_component_frame_touches_no_binding() {
    let call = |key: &str, name: &str| CircuitNode::ComponentCall {
        body_key: key.into(),
        comp_name: name.into(),
        param_subs: vec![],
        span: None,
    };
    for (start, end) in [(0, 0), (5, 3)] {
        for (what, read, expected) in [
            ("frame local", var("w"), 5u64),
            ("frame array element", var("a_1"), 2),
            ("grandchild output", var("g.o"), 7),
        ] {
            let mut ir = prove_ir(vec![call("Outer", "p"), assert_eq_(var("out"), var("p.r"))]);
            ir.component_bodies
                .insert("Inner".into(), vec![let_("o", c(7))]);
            ir.component_bodies
                .insert("Inner2".into(), vec![let_("o", c(92))]);
            ir.component_bodies.insert(
                "Outer".into(),
                vec![
                    let_("w", c(5)),
                    let_array("a", vec![c(1), c(2)]),
                    call("Inner", "g"),
                    for_(
                        "k",
                        start,
                        end,
                        vec![
                            let_("w", c(99)),
                            let_array("a", vec![c(98), c(97)]),
                            let_("g.o", c(94)),
                            call("Inner2", "g"),
                            let_("fresh", mul(var("w"), var("k"))),
                        ],
                    ),
                    let_("r", read),
                ],
            );
            for (entry, program) in all_entries(&ir) {
                assert!(
                    satisfied(&program, expected),
                    "{what} [{start}..{end}]: {entry} must accept out = {expected}",
                );
                for bad in [99, 97, 94, 92] {
                    assert!(
                        !satisfied(&program, bad),
                        "{what} [{start}..{end}]: {entry} must reject out = {bad}",
                    );
                }
            }
        }
    }
}

#[test]
fn zero_iteration_loop_with_a_nested_loop_and_branch_is_inert() {
    let body = vec![
        let_("w", c(5)),
        for_(
            "k",
            2,
            2,
            vec![
                for_("j", 0, 3, vec![let_("w", add(var("w"), c(1)))]),
                CircuitNode::If {
                    cond: CircuitExpr::Comparison {
                        op: CircuitCmpOp::Eq,
                        lhs: Box::new(var("k")),
                        rhs: Box::new(c(0)),
                    },
                    then_body: vec![let_("w", c(50))],
                    else_body: vec![let_("w", c(60))],
                    span: None,
                },
            ],
        ),
        assert_eq_(var("out"), var("w")),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("empty loop, nested loop + if", body, 5, &[8, 50, 60]);
}

// ------------------------------------ rebinding nodes other than Let

#[test]
fn witness_hint_rebinding_a_read_outer_binding_is_unrolled() {
    // w = 5; for k in 0..3 { assert(w == w); w <-- x }: `w` is read
    // before the hint rebinds it, so iteration i + 1 must see the wire
    // iteration i introduced.
    let carried = vec![
        let_("w", c(5)),
        for_(
            "k",
            0,
            3,
            vec![assert_eq_(var("w"), var("w")), witness_hint("w", var("x"))],
        ),
    ];
    assert_eq!(rolled_loops(carried), 0, "hint carry must unroll");
    // Read through another name first.
    let carried = vec![
        let_("w", c(5)),
        for_(
            "k",
            0,
            3,
            vec![let_("t", var("w")), witness_hint("w", var("t"))],
        ),
    ];
    assert_eq!(rolled_loops(carried), 0, "hint carry via `t` must unroll");
    // Rebound before any read: no carry, stays rolled.
    let fresh = vec![
        let_("w", c(5)),
        for_(
            "k",
            0,
            3,
            vec![witness_hint("w", var("x")), assert_eq_(var("w"), var("w"))],
        ),
    ];
    assert_eq!(rolled_loops(fresh), 1, "no carry: must stay rolled");
}

#[test]
fn decompose_rebinding_a_read_outer_binding_is_unrolled() {
    for read in [idx("bits", c(0)), var("bits_1"), var("bits")] {
        let carried = vec![
            decompose("bits", var("x"), 4),
            for_(
                "k",
                0,
                3,
                vec![
                    let_("t", read.clone()),
                    decompose("bits", add(var("t"), var("k")), 4),
                ],
            ),
        ];
        // `Var("bits")` (an array read as a scalar) is rejected by the
        // walk itself; the carry detection must still not panic.
        let ir = prove_ir(carried);
        if ir.instantiate::<F>(&HashMap::new(), None).is_ok() {
            assert_eq!(rolled_loops_in(&ir), 0, "decompose carry via {read:?}");
        }
    }
    // Decomposed afresh before any read: stays rolled.
    let fresh = vec![
        decompose("bits", var("x"), 4),
        for_(
            "k",
            0,
            3,
            vec![
                decompose("bits", var("x"), 4),
                assert_eq_(idx("bits", c(0)), var("bits_0")),
            ],
        ),
    ];
    assert_eq!(rolled_loops(fresh), 1, "no carry: must stay rolled");
}

#[test]
fn witness_call_rebinding_a_read_outer_binding_is_unrolled() {
    let call = |inputs: Vec<CircuitExpr>| CircuitNode::WitnessCall {
        output_bindings: vec!["w".into(), "v".into()],
        input_signals: inputs,
        program_bytes: vec![1, 2, 3],
        span: None,
    };
    // The call reads the `w` the previous iteration's call produced.
    let carried = vec![let_("w", c(5)), for_("k", 0, 3, vec![call(vec![var("w")])])];
    assert_eq!(rolled_loops(carried), 0, "witness-call carry must unroll");
    // Second output binding, read by a constraint ahead of the call.
    let carried = vec![
        let_("v", c(5)),
        for_(
            "k",
            0,
            3,
            vec![assert_eq_(var("v"), var("v")), call(vec![var("x")])],
        ),
    ];
    assert_eq!(rolled_loops(carried), 0, "second output carry must unroll");
    // Outputs rebound before any read.
    let fresh = vec![
        let_("w", c(5)),
        for_(
            "k",
            0,
            3,
            vec![call(vec![var("x")]), assert_eq_(var("w"), var("w"))],
        ),
    ];
    assert_eq!(rolled_loops(fresh), 1, "no carry: must stay rolled");
}

// ---------------------------------------------- const-index writes

#[test]
fn const_index_write_carry_is_preserved() {
    // a = [1, 2]; for k in 0..3 { a[0] = a[0] + 10 }  →  31
    let body = vec![
        let_array("a", vec![c(1), c(2)]),
        for_(
            "k",
            0,
            3,
            vec![let_indexed("a", c(0), add(idx("a", c(0)), c(10)))],
        ),
        assert_eq_(var("out"), idx("a", c(0))),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("a[0] = a[0] + 10", body, 31, &[11, 1]);

    // Same carry read back through the element name.
    let body = vec![
        let_array("a", vec![c(1), c(2)]),
        for_(
            "k",
            0,
            3,
            vec![let_indexed("a", c(0), add(var("a_0"), c(10)))],
        ),
        assert_eq_(var("out"), var("a_0")),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("a[0] = a_0 + 10", body, 31, &[11, 1]);

    // Witness-valued step over a witness array.
    let body = vec![
        for_(
            "k",
            0,
            3,
            vec![let_indexed("arr", c(2), add(idx("arr", c(2)), var("x")))],
        ),
        assert_eq_(var("out"), idx("arr", c(2))),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("arr[2] += x", body, 102 + 3 * X, &[102 + X, 102]);
}

#[test]
fn const_index_write_does_not_cover_the_rest_of_the_array() {
    // a = [5, 7]; for k in 0..3 { a[0] = 1; assert(a[1] == a[1]); a[1] = a[1] + 2 }
    // Writing a[0] is not a reset of `a`: the read of a[1] is carried.
    let body = vec![
        let_array("a", vec![c(5), c(7)]),
        for_(
            "k",
            0,
            3,
            vec![
                let_indexed("a", c(0), c(1)),
                assert_eq_(idx("a", c(1)), idx("a", c(1))),
                let_indexed("a", c(1), add(idx("a", c(1)), c(2))),
            ],
        ),
        assert_eq_(var("out"), add(idx("a", c(0)), idx("a", c(1)))),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    // a[0] = 1, a[1] = 7 + 6.
    assert_carried("a[0] = 1; use a[1]; a[1] += 2", body, 14, &[10, 12, 8]);
}

#[test]
fn const_index_write_in_a_nested_loop_is_carried_by_both_loops() {
    // a = [0, 0]; for i in 0..3 { for j in 0..2 { a[1] = a[1] + x } }
    let body = vec![
        let_array("a", vec![c(0), c(0)]),
        for_(
            "i",
            0,
            3,
            vec![for_(
                "j",
                0,
                2,
                vec![let_indexed("a", c(1), add(idx("a", c(1)), var("x")))],
            )],
        ),
        assert_eq_(var("out"), idx("a", c(1))),
    ];
    assert_eq!(rolled_loops(body.clone()), 0);
    assert_carried("a[1] += x under two loops", body, 6 * X, &[X, 2 * X, 0]);

    // The write's index depends only on the INNER variable: for the
    // outer loop it is the same set of slots every iteration, so the
    // outer loop must not stay rolled either.
    let body = vec![
        let_array("a", vec![c(0), c(0)]),
        for_(
            "i",
            0,
            3,
            vec![
                let_("t", idx("a", c(0))),
                for_("j", 0, 2, vec![let_indexed("a", var("j"), var("t"))]),
            ],
        ),
    ];
    let ir = prove_ir(body);
    let top_level_rolled = ir
        .instantiate_extended_inner::<F>(&HashMap::new(), None, false)
        .map(|p| {
            p.body
                .iter()
                .filter(|inst| {
                    matches!(
                        inst,
                        ExtendedInstruction::LoopUnroll {
                            start: 0,
                            end: 3,
                            ..
                        }
                    )
                })
                .count()
        })
        .unwrap_or(0);
    assert_eq!(top_level_rolled, 0, "outer loop must be unrolled");
}

#[test]
fn loop_var_indexed_write_stays_rolled() {
    // o[i] <== arr[i] * x — a fresh slot every iteration, the shape
    // every signal-array loop has. It must keep the symbolic path.
    let decl = CircuitNode::WitnessArrayDecl {
        name: "o".into(),
        size: ArraySize::Literal(4),
        span: None,
    };
    let body = vec![
        decl.clone(),
        for_(
            "i",
            0,
            4,
            vec![let_indexed(
                "o",
                var("i"),
                mul(idx("arr", var("i")), var("x")),
            )],
        ),
    ];
    assert_eq!(rolled_loops(body), 1, "o[i] <== expr must stay rolled");
    // Offset index, and a body-local scratch next to the write.
    let body = vec![
        decl,
        for_(
            "i",
            0,
            3,
            vec![
                let_("t", mul(idx("arr", var("i")), var("x"))),
                let_indexed("o", add(var("i"), c(1)), var("t")),
            ],
        ),
    ];
    assert_eq!(rolled_loops(body), 1, "o[i + 1] <== t must stay rolled");
}

// ══════════════════════════════════════════════════════════════════
// Review round 3
// ══════════════════════════════════════════════════════════════════

fn not(operand: CircuitExpr) -> CircuitExpr {
    CircuitExpr::UnaryOp {
        op: CircuitUnaryOp::Not,
        operand: Box::new(operand),
    }
}

// ----------------------------- zero iterations: walk-wide fact tables

/// A `Const` first emitted by a body that never runs must not stay in
/// the dedup cache: the post-loop `x + 777` would reference an SSA var
/// no instruction defines.
#[test]
fn zero_iteration_loop_does_not_leak_its_constants() {
    for (start, end) in [(0, 0), (3, 3), (5, 3)] {
        let body = vec![
            for_("k", start, end, vec![let_("t", add(var("x"), c(777)))]),
            assert_eq_(var("out"), add(var("x"), c(777))),
        ];
        assert_eq!(rolled_loops(body.clone()), 1, "fixture must stay rolled");
        // `satisfied` panics on a var read before its definition.
        assert_carried("const from an empty loop", body, X + 777, &[X, 777]);
    }
}

/// Same, with the empty loop nested in a loop that does run: the outer
/// body's single symbolic emission must not let the inner dead body
/// seed the cache either.
#[test]
fn zero_iteration_inner_loop_does_not_leak_its_constants() {
    let body = vec![
        for_(
            "i",
            0,
            3,
            vec![for_("k", 0, 0, vec![let_("t", add(var("x"), c(777)))])],
        ),
        assert_eq_(var("out"), add(var("x"), c(777))),
    ];
    assert_carried("const from an empty inner loop", body, X + 777, &[X]);
}

/// A loop that does run leaves its constants bound, so the cache entry
/// stays valid past it.
#[test]
fn executed_loop_constants_stay_usable_after_the_loop() {
    let body = vec![
        for_("k", 0, 3, vec![let_("t", add(var("x"), c(777)))]),
        assert_eq_(var("out"), add(var("x"), c(777))),
    ];
    assert_eq!(rolled_loops(body.clone()), 1, "fixture must stay rolled");
    assert_carried("const from an executed loop", body, X + 777, &[X]);
}

fn range_checks_on_input(program: &IrProgram<F>, input: &str) -> usize {
    let wire = program
        .instructions
        .iter()
        .find_map(|inst| match inst {
            Instruction::Input { result, name, .. } if name == input => Some(*result),
            _ => None,
        })
        .unwrap_or_else(|| panic!("input `{input}` not found"));
    program
        .instructions
        .iter()
        .filter(|inst| {
            matches!(inst, Instruction::RangeCheck { operand, bits: 1, .. } if *operand == wire)
        })
        .count()
}

/// Soundness: `!x` inside a body that never runs emits a
/// `RangeCheck(x, 1)` that is discarded with the body. The walk must
/// forget that `x` was proven boolean, or the post-loop `out == !x`
/// drops its own check and accepts `x = 2, out = p - 1`.
#[test]
fn zero_iteration_loop_does_not_leak_boolean_facts() {
    for (start, end) in [(0, 0), (3, 3), (5, 3)] {
        let ir = prove_ir(vec![
            for_("k", start, end, vec![let_("t", not(var("x")))]),
            assert_eq_(var("out"), not(var("x"))),
        ]);
        assert_eq!(rolled_loops_in(&ir), 1, "fixture must stay rolled");
        for (entry, program) in all_entries(&ir) {
            assert_eq!(
                range_checks_on_input(&program, "x"),
                1,
                "[{start}..{end}] {entry}: post-loop `!x` must range-check `x`",
            );
        }
    }
    // Control: a body that runs keeps the fact, and its check.
    let ir = prove_ir(vec![
        for_("k", 0, 2, vec![let_("t", not(var("x")))]),
        assert_eq_(var("out"), not(var("x"))),
    ]);
    for (entry, program) in all_entries(&ir) {
        assert!(
            range_checks_on_input(&program, "x") >= 1,
            "{entry}: executed loop must range-check `x`",
        );
    }
}

// ------------------------------------- component wiring bound as array

/// `c.in` is wired as a whole array before the loop; the body calls
/// `c` (reading that wiring) and only then rebinds it. Iteration 1
/// must see iteration 0's `c.in`, so the loop cannot stay rolled.
#[test]
fn component_reading_array_wiring_rebound_later_is_unrolled() {
    let call = || CircuitNode::ComponentCall {
        body_key: "First".into(),
        comp_name: "c".into(),
        param_subs: vec![],
        span: None,
    };
    let build = |carry: bool| {
        let mut loop_body = vec![call()];
        if carry {
            loop_body.push(let_array("c.in", vec![c(99), c(98)]));
        }
        let mut ir = prove_ir(vec![
            let_array("c.in", vec![c(1), c(2)]),
            for_("k", 0, 2, loop_body),
            assert_eq_(var("out"), var("c.out")),
        ]);
        ir.component_bodies
            .insert("First".into(), vec![let_("out", idx("in", c(0)))]);
        ir
    };
    let ir = build(true);
    assert_eq!(rolled_loops_in(&ir), 0, "array-wiring carry must unroll");
    for (entry, program) in all_entries(&ir) {
        assert!(satisfied(&program, 99), "{entry} must accept c.out = 99");
        assert!(!satisfied(&program, 1), "{entry} must reject the stale 1");
    }
    // Without the rebinding there is no carry and the loop stays rolled.
    let ir = build(false);
    assert_eq!(rolled_loops_in(&ir), 1, "no carry: must stay rolled");
    for (entry, program) in all_entries(&ir) {
        assert!(satisfied(&program, 1), "{entry} must accept c.out = 1");
    }
}
