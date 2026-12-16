//! L1 incremental-collapse witness-reconstruction soundness.
//!
//! [`IncrementalCollapse`] folds linear-constraint elimination row by row
//! in emission order, then a batch finalize pass mops up the rest. Both
//! produce substitution maps; composing them
//! ([`compose_substitution_maps`]) lets a single witness fixup reconstruct
//! every eliminated wire — both those collapsed first and those the
//! finalize pass removed. The collapser is driven directly over the
//! constraints `R1CSCompiler::new()` emits
//! (`zkc::test_support::incremental_collapse`).
//!
//! Two witness-build flows exist; this file pins both.
//!
//! - **Flow A (production).** Generate the witness on the *un-optimized*
//!   system (`compile_ir_with_witness`, all witness ops intact), then
//!   optimize, then re-derive eliminated wires from the substitution map.
//!   This is what `cli` does. The full initial replay computes every wire
//!   — including direct-`Variable` op inputs — before any constraint is
//!   eliminated, so reconstruction is just a consistent re-derive. Pinned
//!   for both batch `optimize_r1cs` and collapse + finalize.
//!
//! - **Flow B (regenerate-after-optimize).** Build the witness *after*
//!   `optimize_r1cs` by replaying the recorded ops from scratch
//!   (`WitnessGenerator::generate`). This is the compile-once /
//!   prove-many flow. It is sound because `optimize_r1cs` leaves
//!   `witness_ops` pristine: ops whose inputs are raw `Variable`s
//!   (`IntDivMod`/`PoseidonHash`/`ArtikCall`) still find their producing
//!   ops present even when those wires were eliminated as R1CS
//!   variables, and the substitution fixup runs only after the full
//!   replay — the same order Flow A uses. The `l1_flow_b_*` probes pin
//!   that equivalence for batch `optimize_r1cs` and for a from-scratch
//!   replay checked against the collapse + finalize system.
//!
//! [`IncrementalCollapse`]: constraints::r1cs_optimize::IncrementalCollapse
//! [`compose_substitution_maps`]: constraints::r1cs_optimize::compose_substitution_maps

use std::collections::HashMap;

use constraints::poseidon::native::poseidon_hash;
use constraints::PoseidonParamsProvider;
use ir_forge::test_utils::lower_circuit;
use memory::{Bn254Fr, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;
use zkc::test_support::{apply_substitution_map, collapse_and_finalize, incremental_collapse};
use zkc::witness::WitnessGenerator;

type F = Bn254Fr;

fn fe(v: u64) -> FieldElement<F> {
    FieldElement::<F>::from_u64(v)
}

fn lower(source: &str, inputs: &[(&str, FieldElement<F>)]) -> ir::types::IrProgram<F> {
    let witness_names: Vec<&str> = inputs.iter().map(|(n, _)| *n).collect();
    let mut program = lower_circuit::<F>(source, &[], &witness_names).expect("circuit must lower");
    ir::passes::optimize(&mut program);
    program
}

fn input_map(inputs: &[(&str, FieldElement<F>)]) -> HashMap<String, FieldElement<F>> {
    inputs.iter().map(|(n, v)| ((*n).to_string(), *v)).collect()
}

/// Production flow: full witness on the un-optimized system → optimize →
/// re-fill eliminated wires from the substitution map → verify. Mirrors
/// `cli/src/commands/circom.rs`. With `incremental`, the optimize step is
/// `IncrementalCollapse` over the emitted rows followed by a batch
/// finalize, reconstructed through the composed map.
fn flow_a_verifies(
    incremental: bool,
    source: &str,
    inputs: &[(&str, FieldElement<F>)],
) -> (bool, usize) {
    let program = lower(source, inputs);
    let mut compiler = R1CSCompiler::<F>::new();
    let mut witness = compiler
        .compile_ir_with_witness(&program, &input_map(inputs))
        .expect("compile_ir_with_witness must succeed");
    if incremental {
        let (finalized, composed) = collapse_and_finalize(&compiler.cs);
        apply_substitution_map(&composed, &mut witness);
        return (
            finalized.verify(&witness).is_ok(),
            finalized.num_constraints(),
        );
    }
    compiler.optimize_r1cs();
    if let Some(subs) = &compiler.substitution_map {
        apply_substitution_map(subs, &mut witness);
    }
    (
        compiler.cs.verify(&witness).is_ok(),
        compiler.cs.num_constraints(),
    )
}

/// Regenerate-after-optimize flow: the witness is replayed from scratch
/// off the pristine op trace via `WitnessGenerator`, never seeing the
/// un-optimized system. Batch: optimize first, the captured substitution
/// map is applied as a final fixup inside `generate`. Incremental: the
/// same from-scratch replay is fixed up through the composed
/// collapse∘finalize map and checked against that finalized system.
fn flow_b_verifies(
    incremental: bool,
    source: &str,
    inputs: &[(&str, FieldElement<F>)],
) -> (bool, usize) {
    let program = lower(source, inputs);
    let mut compiler = R1CSCompiler::<F>::new();
    compiler
        .compile_ir(&program)
        .expect("compile_ir must succeed");
    if incremental {
        let (finalized, composed) = collapse_and_finalize(&compiler.cs);
        let mut witness = WitnessGenerator::from_compiler(&compiler)
            .generate(&input_map(inputs))
            .expect("witness generation must not error");
        apply_substitution_map(&composed, &mut witness);
        return (
            finalized.verify(&witness).is_ok(),
            finalized.num_constraints(),
        );
    }
    compiler.optimize_r1cs();
    let wg = WitnessGenerator::from_compiler(&compiler);
    let witness = wg
        .generate(&input_map(inputs))
        .expect("witness generation must not error");
    (
        compiler.cs.verify(&witness).is_ok(),
        compiler.cs.num_constraints(),
    )
}

/// Assert the production (Flow A) path verifies for both the batch and
/// the incremental-collapse optimize paths, and that the circuit is non-vacuous (DCE
/// could otherwise leave an empty system that verifies trivially).
fn assert_flow_a(source: &str, inputs: &[(&str, FieldElement<F>)]) {
    let (batch_ok, batch_n) = flow_a_verifies(false, source, inputs);
    assert!(batch_n > 0, "circuit `{source}` produced no constraints");
    assert!(
        batch_ok,
        "batch Flow-A must verify for `{source}` (n={batch_n})"
    );

    let (inc_ok, inc_n) = flow_a_verifies(true, source, inputs);
    assert!(inc_n > 0, "incremental `{source}` produced no constraints");
    assert!(
        inc_ok,
        "incremental collapse Flow-A must verify for `{source}` (n={inc_n})"
    );
}

// Native poseidon with a multi-term argument: `a + b` materializes into a
// fresh wire fed as a direct-`Variable` input to PoseidonHash.
fn poseidon_materialized() -> (String, Vec<(&'static str, FieldElement<F>)>) {
    let params = <F as PoseidonParamsProvider>::default_poseidon_t3();
    let (a, b, c, d) = (3u64, 5u64, 7u64, 11u64);
    let out = poseidon_hash(&params, fe(a).add(&fe(b)), fe(c).mul(&fe(d)));
    (
        "assert_eq(poseidon(a + b, c * d), out)".to_string(),
        vec![
            ("a", fe(a)),
            ("b", fe(b)),
            ("c", fe(c)),
            ("d", fe(d)),
            ("out", out),
        ],
    )
}

fn poseidon_shared() -> (String, Vec<(&'static str, FieldElement<F>)>) {
    let params = <F as PoseidonParamsProvider>::default_poseidon_t3();
    let (a, b, c) = (2u64, 9u64, 4u64);
    let ab = fe(a).add(&fe(b));
    let out = poseidon_hash(&params, ab, fe(c)).add(&poseidon_hash(&params, fe(c), ab));
    (
        "assert_eq(poseidon(a + b, c) + poseidon(c, a + b), out)".to_string(),
        vec![("a", fe(a)), ("b", fe(b)), ("c", fe(c)), ("out", out)],
    )
}

fn arithmetic_control() -> (String, Vec<(&'static str, FieldElement<F>)>) {
    let (a, b, c) = (6u64, 7u64, 8u64);
    let out = fe(a).mul(&fe(b)).add(&fe(c).mul(&fe(c))).add(&fe(a));
    (
        "assert_eq(a * b + c * c + a, out)".to_string(),
        vec![("a", fe(a)), ("b", fe(b)), ("c", fe(c)), ("out", out)],
    )
}

#[test]
fn l1_flow_a_poseidon_materialized_input() {
    let (src, inputs) = poseidon_materialized();
    assert_flow_a(&src, &inputs);
}

#[test]
fn l1_flow_a_poseidon_shared_materialized_input() {
    let (src, inputs) = poseidon_shared();
    assert_flow_a(&src, &inputs);
}

#[test]
fn l1_flow_a_arithmetic_control() {
    let (src, inputs) = arithmetic_control();
    assert_flow_a(&src, &inputs);
}

/// Collapse over the streaming (`compile_instructions_streaming`) path,
/// split over multiple batches. This is the chunk-drain shape used at
/// scale — every other L1 test drives the single-batch `compile_ir`.
/// `(a + b)` and `(c + d)` are materialized into fresh wires that collapse
/// eliminates; splitting the instruction stream exercises cross-batch
/// operand resolution, then collapse over the rows emitted across all
/// batches and the production Flow-A witness path (full witness on intact
/// ops → finalize → re-fill from the composed map).
#[test]
fn l1_streaming_collapse_multibatch_verifies() {
    let (a, b, c, d) = (3u64, 5u64, 7u64, 11u64);
    // out = (a + b) * (c + d) + a
    let out = fe(a).add(&fe(b)).mul(&fe(c).add(&fe(d))).add(&fe(a));
    let inputs = [
        ("a", fe(a)),
        ("b", fe(b)),
        ("c", fe(c)),
        ("d", fe(d)),
        ("out", out),
    ];

    let program = lower("assert_eq((a + b) * (c + d) + a, out)", &inputs);
    let instrs: Vec<_> = program.into_instructions();
    assert!(instrs.len() >= 3, "need enough instructions to split");
    let third = instrs.len() / 3;
    let b1 = instrs[..third].to_vec();
    let b2 = instrs[third..2 * third].to_vec();
    let b3 = instrs[2 * third..].to_vec();

    let mut rc = R1CSCompiler::<F>::new();
    rc.compile_instructions_streaming(b1)
        .expect("batch 1 must compile");
    rc.compile_instructions_streaming(b2)
        .expect("batch 2 must compile");
    rc.compile_instructions_streaming(b3)
        .expect("batch 3 must compile");

    // Flow A: build the full witness on the intact op trace before any
    // elimination.
    let imap = input_map(&inputs);
    let witness = WitnessGenerator::from_compiler(&rc)
        .generate(&imap)
        .expect("streaming witness generation must succeed");
    assert!(
        rc.cs.verify(&witness).is_ok(),
        "emitted system rejected the streaming witness"
    );

    // Collapse the rows emitted across all three batches. Non-vacuity:
    // collapse must actually fold something on this circuit, and the full
    // witness must satisfy the survivors.
    let (survivors, collapse_subs) = incremental_collapse(&rc.cs);
    assert!(
        !collapse_subs.is_empty(),
        "collapse made no progress on streaming path"
    );
    let survivors_pre = survivors.num_constraints();
    assert!(
        survivors_pre < rc.cs.num_constraints(),
        "collapse did not shrink the streaming system"
    );
    assert!(
        survivors.verify(&witness).is_ok(),
        "collapse survivors rejected the streaming witness"
    );

    // Finalize composes the collapse map with the batch map, then re-fill.
    let (finalized, composed) = collapse_and_finalize(&rc.cs);
    assert!(
        !composed.is_empty(),
        "streaming collapse + finalize must produce a substitution map"
    );
    let mut w_post = witness.clone();
    apply_substitution_map(&composed, &mut w_post);
    assert!(
        finalized.verify(&w_post).is_ok(),
        "streaming collapse + finalize rejected the reconstructed witness"
    );
    assert!(
        finalized.num_constraints() <= survivors_pre,
        "finalize must not grow the system"
    );
}

/// Flow B on a pure-arithmetic circuit: no direct-Variable op inputs,
/// the easy shape. Must verify on both optimize paths.
#[test]
fn l1_flow_b_arithmetic_control_holds() {
    let (src, inputs) = arithmetic_control();
    assert!(
        flow_b_verifies(false, &src, &inputs).0,
        "batch Flow-B arithmetic"
    );
    assert!(
        flow_b_verifies(true, &src, &inputs).0,
        "incremental Flow-B arithmetic"
    );
}

/// Flow B on the hard shape: `a + b` materializes into a fresh wire fed
/// to PoseidonHash as a direct `Variable` input, and both the batch
/// (max-frequency) and incremental (highest-index) pivot rules eliminate
/// that wire as an R1CS variable. Replay must still compute it — the op
/// trace is pristine and the substitution fixup runs after the replay —
/// so regenerate-after-optimize verifies on both optimize paths.
#[test]
fn l1_flow_b_poseidon_verifies_on_both_optimize_paths() {
    let (src, inputs) = poseidon_materialized();
    assert!(
        flow_b_verifies(false, &src, &inputs).0,
        "batch Flow-B must verify with a materialized direct-Variable op input"
    );
    assert!(
        flow_b_verifies(true, &src, &inputs).0,
        "incremental Flow-B must verify with a materialized direct-Variable op input"
    );
}
