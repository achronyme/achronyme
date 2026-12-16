//! Integration tests for the interner's structural invariants.
//!
//! 1. **Structural dedup**: emitting through an [`InterningSink`]
//!    collapses equivalent pure nodes; the materialized Vec is
//!    strictly smaller than the no-intern [`PlainSink`] baseline
//!    whenever the emission contains structural duplication.
//!    Side-effects survive count-intact.
//!
//! 2. **Determinism**: two independent runs of the same emission —
//!    each with its own fresh `InterningSink` — produce identical
//!    output (same NodeIds, same order, same cached hashes). This is
//!    what the fixed-key SipHash-2-4 buys us.
//!
//! 3. **Hard gate**: per-instruction hash-consing must shrink a
//!    SHA-256(64)-shaped skeleton by at least 10× on the pure channel.

mod common;

use common::*;
use ir_core::intern::{InstructionKind, InterningSink, IrSink, NodeId, Visibility};

/// Run the same emission script against the hash-consing sink and the
/// no-dedup baseline.
fn run_both(script: impl Fn(&mut dyn FnMut(Step))) -> (InterningSink<F>, PlainSink) {
    let mut intern = InterningSink::<F>::new();
    let mut plain = PlainSink::default();
    replay(&script, &mut intern);
    replay(&script, &mut plain);
    (intern, plain)
}

/// One emission of a register-style script: `dst`/operands index a
/// per-run register file, so the same script drives any sink.
#[derive(Clone, Copy)]
enum Step {
    Const(usize, u64),
    Input(usize, &'static str),
    Add(usize, usize, usize),
    Sub(usize, usize, usize),
    Mul(usize, usize, usize),
    Neg(usize, usize),
    IsEq(usize, usize, usize),
    IsLt(usize, usize, usize),
    Mux(usize, usize, usize, usize),
    AssertEq(usize, usize),
    RangeCheck(usize, u32),
}

fn replay<S: IrSink<F>>(script: &impl Fn(&mut dyn FnMut(Step)), sink: &mut S) {
    let mut regs: Vec<Option<NodeId>> = Vec::new();
    let mut apply = |step: Step| {
        let get = |regs: &Vec<Option<NodeId>>, r: usize| regs[r].expect("register defined");
        let (dst, id) = match step {
            Step::Const(d, v) => (Some(d), Some(konst(sink, v))),
            Step::Input(d, name) => (Some(d), Some(input(sink, name, Visibility::Witness))),
            Step::Add(d, a, b) => (Some(d), Some(add(sink, get(&regs, a), get(&regs, b)))),
            Step::Sub(d, a, b) => (Some(d), Some(sub(sink, get(&regs, a), get(&regs, b)))),
            Step::Mul(d, a, b) => (Some(d), Some(mul(sink, get(&regs, a), get(&regs, b)))),
            Step::Neg(d, a) => (Some(d), Some(neg(sink, get(&regs, a)))),
            Step::IsEq(d, a, b) => (Some(d), Some(is_eq(sink, get(&regs, a), get(&regs, b)))),
            Step::IsLt(d, a, b) => (Some(d), Some(is_lt(sink, get(&regs, a), get(&regs, b)))),
            Step::Mux(d, c, t, f) => (
                Some(d),
                Some(mux(sink, get(&regs, c), get(&regs, t), get(&regs, f))),
            ),
            Step::AssertEq(a, b) => {
                assert_eq_effect(sink, get(&regs, a), get(&regs, b));
                (None, None)
            }
            Step::RangeCheck(a, bits) => {
                range_check(sink, get(&regs, a), bits);
                (None, None)
            }
        };
        if let (Some(dst), Some(id)) = (dst, id) {
            if dst >= regs.len() {
                regs.resize(dst + 1, None);
            }
            regs[dst] = Some(id);
        }
    };
    script(&mut apply);
}

fn intern_only(script: impl Fn(&mut dyn FnMut(Step))) -> InterningSink<F> {
    let mut intern = InterningSink::<F>::new();
    replay(&script, &mut intern);
    intern
}

// ---------------------------------------------------------------------
// Structural dedup.
// ---------------------------------------------------------------------

#[test]
fn identical_emit_add_collapses_to_one_node() {
    // Emit the same (Add r0 r1) six times. The baseline records 6
    // Adds; InterningSink collapses to 1.
    let (intern, plain) = run_both(|emit| {
        emit(Step::Const(0, 1));
        emit(Step::Const(1, 2));
        for dst in 2..8 {
            emit(Step::Add(dst, 0, 1));
        }
    });
    // Baseline: 2 Consts + 6 Adds = 8 emissions.
    assert_eq!(plain.count(), 8);
    // Intern: 2 Consts + 1 Add (deduped).
    assert_eq!(intern.pure_len(), 3);
    assert_eq!(intern.effect_len(), 0);
}

#[test]
fn const_of_same_value_is_deduped() {
    let (intern, plain) = run_both(|emit| {
        emit(Step::Const(0, 7));
        emit(Step::Const(1, 7));
    });
    assert_eq!(plain.count(), 2);
    assert_eq!(intern.pure_len(), 1);
}

#[test]
fn side_effects_are_not_deduped_under_intern() {
    // Two identical AssertEqs: both sinks keep 2 (different
    // EffectIds, not interned).
    let (intern, plain) = run_both(|emit| {
        emit(Step::Const(0, 1));
        emit(Step::Const(1, 2));
        emit(Step::AssertEq(0, 1));
        emit(Step::AssertEq(0, 1));
    });
    assert_eq!(plain.count(), 4); // 2 Consts + 2 AssertEqs
    assert_eq!(intern.pure_len(), 2);
    assert_eq!(intern.effect_len(), 2);
}

#[test]
fn range_checks_stay_distinct_under_intern() {
    let (intern, plain) = run_both(|emit| {
        emit(Step::Input(0, "x"));
        emit(Step::RangeCheck(0, 8));
        emit(Step::RangeCheck(0, 8));
    });
    // Baseline: 1 Input + 2 RangeChecks.
    assert_eq!(plain.count(), 3);
    // Intern: all three live in the effect channel, none in pure.
    assert_eq!(intern.pure_len(), 0);
    assert_eq!(intern.effect_len(), 3);
}

// ---------------------------------------------------------------------
// Materialization round-trip.
// ---------------------------------------------------------------------

#[test]
fn materialize_preserves_operand_ordering() {
    let intern = intern_only(|emit| {
        emit(Step::Const(0, 1));
        emit(Step::Const(1, 2));
        emit(Step::Add(2, 0, 1));
        emit(Step::Mul(3, 2, 2));
    });
    let flat = intern.materialize();
    assert_eq!(flat.len(), 4);

    // Topological: for each instruction, every operand NodeId must
    // have appeared as a `result` in a prior instruction.
    let mut defined: std::collections::HashSet<NodeId> = std::collections::HashSet::new();
    for instr in &flat {
        for op in operands(instr) {
            assert!(
                defined.contains(&op),
                "operand {op:?} referenced before definition in materialized output"
            );
        }
        defined.insert(instr.result());
    }
}

fn operands(instr: &InstructionKind<F>) -> Vec<NodeId> {
    use InstructionKind as K;
    match instr {
        K::Const { .. } | K::Input { .. } | K::InputSlot { .. } => vec![],
        K::Add { lhs, rhs, .. }
        | K::Sub { lhs, rhs, .. }
        | K::Mul { lhs, rhs, .. }
        | K::Div { lhs, rhs, .. }
        | K::IsEq { lhs, rhs, .. }
        | K::IsNeq { lhs, rhs, .. }
        | K::IsLt { lhs, rhs, .. }
        | K::IsLe { lhs, rhs, .. }
        | K::And { lhs, rhs, .. }
        | K::Or { lhs, rhs, .. }
        | K::AssertEq { lhs, rhs, .. } => vec![*lhs, *rhs],
        K::Neg { operand, .. }
        | K::Not { operand, .. }
        | K::Assert { operand, .. }
        | K::RangeCheck { operand, .. }
        | K::Decompose { operand, .. } => vec![*operand],
        K::Mux {
            cond,
            if_true,
            if_false,
            ..
        } => vec![*cond, *if_true, *if_false],
        K::PoseidonHash { left, right, .. } => vec![*left, *right],
        K::IsLtBounded { lhs, rhs, .. } | K::IsLeBounded { lhs, rhs, .. } => vec![*lhs, *rhs],
        K::IntDiv { lhs, rhs, .. } | K::IntMod { lhs, rhs, .. } => vec![*lhs, *rhs],
        K::WitnessCall(call) => call.inputs.clone(),
    }
}

// ---------------------------------------------------------------------
// Determinism: two runs produce identical output.
// ---------------------------------------------------------------------

#[test]
fn two_runs_produce_identical_materialized_vec() {
    let script = |emit: &mut dyn FnMut(Step)| {
        emit(Step::Const(0, 1));
        emit(Step::Const(1, 2));
        emit(Step::Const(2, 3));
        emit(Step::Add(3, 0, 1));
        emit(Step::Mul(4, 3, 2));
        emit(Step::Add(5, 0, 1)); // dup of r3
    };
    let flat1 = intern_only(script).materialize();
    let flat2 = intern_only(script).materialize();

    assert_eq!(flat1.len(), 5);
    assert_eq!(flat1.len(), flat2.len());
    for (a, b) in flat1.iter().zip(flat2.iter()) {
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
    }
}

#[test]
fn two_runs_assign_identical_node_ids() {
    // Structural dedup means node identity is a function of
    // structural shape, not insertion happenstance. Two separate
    // runs should assign the same NodeIds to equivalent ops.
    let script = |emit: &mut dyn FnMut(Step)| {
        emit(Step::Const(0, 1));
        emit(Step::Add(1, 0, 0));
        emit(Step::Mul(2, 1, 1));
    };
    let intern1 = intern_only(script);
    let intern2 = intern_only(script);

    assert_eq!(intern1.pure_len(), intern2.pure_len());
    assert_eq!(intern1.effect_len(), intern2.effect_len());

    // The interner's insertion-order iteration yields identical (id, key)
    // pairs — ids are monotonic in insertion order, and structural dedup
    // makes insertion order deterministic.
    let list = |sink: &InterningSink<F>| -> Vec<(u64, String)> {
        sink.interner()
            .iter_pure()
            .map(|(id, key, _)| (id.raw(), format!("{key:?}")))
            .collect()
    };
    assert_eq!(list(&intern1), list(&intern2));
    assert_eq!(list(&intern1).len(), 3);
}

#[test]
fn cached_hashes_are_stable_across_runs() {
    // The NodeMeta.hash cached at insertion must agree between
    // independent runs — that's what lets two interner states be
    // compared by hash alone.
    let script = |emit: &mut dyn FnMut(Step)| {
        emit(Step::Const(0, 42));
        emit(Step::Neg(1, 0));
    };
    let hashes = |sink: &InterningSink<F>| -> Vec<u64> {
        sink.interner()
            .iter_pure()
            .map(|(id, _, _)| sink.interner().hash_of(id).expect("pure node hash"))
            .collect()
    };
    let (h1, h2) = (hashes(&intern_only(script)), hashes(&intern_only(script)));
    assert_eq!(h1.len(), 2);
    assert_eq!(h1, h2);
}

// ---------------------------------------------------------------------
// HARD GATE — SHA-256(64)-shaped skeleton.
//
// A structural shape, not a faithful SHA-256: 64 unrolled "round
// bodies" each emitting 20 pure arithmetic ops over a small shared
// operand pool, plus one side-effect per round. The only property
// exercised is per-instruction interning: when the same
// `(op, operand_ids)` shape is emitted N times, the interner must
// collapse it to one node.
// ---------------------------------------------------------------------

/// r0 — `state`, r1 — `k_pool` (both shared across rounds); r2..r21 —
/// 20 pure-op slots every round rewrites with the same shapes.
fn sha256_skeleton(rounds: usize) -> impl Fn(&mut dyn FnMut(Step)) {
    move |emit| {
        emit(Step::Const(0, 1));
        emit(Step::Const(1, 0x428a_2f98));
        for _ in 0..rounds {
            emit(Step::Add(2, 0, 1)); //  1
            emit(Step::Mul(3, 0, 1)); //  2
            emit(Step::Add(4, 2, 3)); //  3
            emit(Step::Mul(5, 4, 4)); //  4
            emit(Step::Add(6, 5, 0)); //  5
            emit(Step::Mul(7, 6, 1)); //  6
            emit(Step::Sub(8, 6, 7)); //  7
            emit(Step::Neg(9, 8)); //  8
            emit(Step::Mul(10, 9, 9)); //  9
            emit(Step::Add(11, 10, 5)); // 10
            emit(Step::Sub(12, 11, 3)); // 11
            emit(Step::IsEq(13, 0, 1)); // 12
            emit(Step::IsLt(14, 0, 1)); // 13
            emit(Step::Mux(15, 13, 11, 12)); // 14
            emit(Step::Add(16, 15, 10)); // 15
            emit(Step::Mul(17, 16, 16)); // 16
            emit(Step::Neg(18, 17)); // 17
            emit(Step::Add(19, 18, 4)); // 18
            emit(Step::Mul(20, 19, 19)); // 19
            emit(Step::Sub(21, 20, 0)); // 20
                                        // One side-effect per round, never deduped.
            emit(Step::AssertEq(0, 1));
        }
    }
}

/// `(pure, effects)` counts on the no-dedup baseline.
fn plain_counts(rounds: usize) -> (usize, usize) {
    let mut plain = PlainSink::default();
    replay(&sha256_skeleton(rounds), &mut plain);
    let effects = plain.emitted.iter().filter(|i| i.is_side_effect()).count();
    (plain.emitted.len() - effects, effects)
}

fn intern_counts(rounds: usize) -> (usize, usize) {
    let sink = intern_only(sha256_skeleton(rounds));
    (sink.pure_len(), sink.effect_len())
}

#[test]
fn hard_gate_pure_channel_reduction_at_least_10x() {
    const ROUNDS: usize = 64;
    const PURE_OPS_PER_ROUND: usize = 20;

    let (plain_pure, plain_effects) = plain_counts(ROUNDS);
    let (intern_pure, intern_effects) = intern_counts(ROUNDS);
    assert_eq!(plain_pure, 2 + ROUNDS * PURE_OPS_PER_ROUND);

    // Side-effect channel is never deduped — one AssertEq per round
    // survives in both sinks.
    assert_eq!(plain_effects, ROUNDS);
    assert_eq!(intern_effects, ROUNDS);

    let ratio = plain_pure as f64 / intern_pure as f64;
    assert!(
        ratio >= 10.0,
        "HARD GATE failed: pure reduction {ratio:.1}× < 10× required \
         (baseline {plain_pure}, interned {intern_pure})"
    );
}

#[test]
fn baseline_count_scales_linearly_with_rounds() {
    let (small, _) = plain_counts(8);
    let (large, _) = plain_counts(64);
    assert!(large > 7 * (small - 2)); // subtract the 2 const loads
}

#[test]
fn intern_count_is_flat_across_rounds() {
    // The same structural emission with 8 vs 64 rounds produces the
    // SAME pure count under hash-consing — that's the whole point.
    let (p8, _) = intern_counts(8);
    let (p64, _) = intern_counts(64);
    assert_eq!(
        p8, p64,
        "pure node count should be independent of round count under hash-consing"
    );
}

#[test]
fn materialized_output_shrinks_with_intern() {
    let mut plain = PlainSink::default();
    replay(&sha256_skeleton(64), &mut plain);
    let intern_flat = intern_only(sha256_skeleton(64)).materialize();

    // Pure dedup kills the multiplicative blowup; side-effects are
    // equal count.
    assert!(
        intern_flat.len() * 5 < plain.emitted.len(),
        "materialize should be >5× smaller; got baseline={} intern={}",
        plain.emitted.len(),
        intern_flat.len()
    );
}
