use std::collections::HashMap;

use ir_forge::test_utils::lower_circuit;
use ir_forge::ProveIrError;
use memory::{Bn254Fr, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;
use zkc::witness::WitnessGenerator;

// ====================================================================
// Poseidon builtin tests
// ====================================================================

#[test]
fn test_poseidon_constraint_count() {
    // poseidon(a, b) with simple variables → 360 permutation + 1 capacity + 1 assert_eq = 362
    let mut program =
        lower_circuit::<Bn254Fr>("assert_eq(poseidon(a, b), out)", &["out"], &["a", "b"]).unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();
    assert_eq!(rc.cs.num_constraints(), 362);
}

#[test]
fn test_poseidon_chained() {
    // poseidon(poseidon(a, b), c) → 2 * 361 + 1 assert_eq = 723
    let mut program = lower_circuit::<Bn254Fr>(
        "assert_eq(poseidon(poseidon(a, b), c), out)",
        &["out"],
        &["a", "b", "c"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();
    assert_eq!(rc.cs.num_constraints(), 723);
}

#[test]
fn test_poseidon_in_loop() {
    // Two poseidon calls via loop, last result asserted → 2 * 361 + 1 assert_eq = 723
    let mut program = lower_circuit::<Bn254Fr>(
        "let h = poseidon(a, b)\nlet h = poseidon(h, b)\nassert_eq(h, out)",
        &["out"],
        &["a", "b"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();
    assert_eq!(rc.cs.num_constraints(), 723);
}

#[test]
fn test_poseidon_with_expression_args() {
    // poseidon(a + b, c * d) with assert_eq
    // a + b → LC (needs materialization: 1 constraint)
    // c * d → mul_lc returns LC::from_variable (no materialization needed)
    // poseidon: 361 constraints (360 permutation + 1 capacity)
    // assert_eq: 1 constraint
    // Total: 1 (materialize a+b) + 1 (c*d mul) + 361 + 1 = 364
    let mut program = lower_circuit::<Bn254Fr>(
        "assert_eq(poseidon(a + b, c * d), out)",
        &["out"],
        &["a", "b", "c", "d"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();
    assert_eq!(rc.cs.num_constraints(), 364);
}

#[test]
fn test_poseidon_constant_arg_materialization() {
    // poseidon(5, a) with assert_eq → constant 5 must be materialized (1 constraint) + 361 + 1
    let mut program =
        lower_circuit::<Bn254Fr>("assert_eq(poseidon(5, a), out)", &["out"], &["a"]).unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();
    assert_eq!(rc.cs.num_constraints(), 363);
}

#[test]
fn test_poseidon_wrong_arg_count_too_few() {
    let err = lower_circuit::<Bn254Fr>("poseidon(a)", &[], &["a"]).unwrap_err();
    match err.into_prove_ir_error() {
        Some(ProveIrError::WrongArgumentCount {
            name: builtin,
            expected,
            got,
            ..
        }) => {
            assert_eq!(builtin, "poseidon");
            assert_eq!(expected, 2);
            assert_eq!(got, 1);
        }
        other => panic!("expected WrongArgumentCount, got: {other:?}"),
    }
}

#[test]
fn test_poseidon_wrong_arg_count_too_many() {
    let err = lower_circuit::<Bn254Fr>("poseidon(a, b, c)", &[], &["a", "b", "c"]).unwrap_err();
    match err.into_prove_ir_error() {
        Some(ProveIrError::WrongArgumentCount {
            name: builtin,
            expected,
            got,
            ..
        }) => {
            assert_eq!(builtin, "poseidon");
            assert_eq!(expected, 2);
            assert_eq!(got, 3);
        }
        other => panic!("expected WrongArgumentCount, got: {other:?}"),
    }
}

// ====================================================================
// T7: Poseidon(0,0) through circuit pipeline
// ====================================================================

#[test]
fn test_poseidon_zero_zero_r1cs() {
    // T7: poseidon(0, 0) must produce the correct hash through the R1CS pipeline
    use constraints::poseidon::{poseidon_hash, PoseidonParams};

    let params = PoseidonParams::bn254_t3();
    let expected = poseidon_hash(&params, FieldElement::ZERO, FieldElement::ZERO);

    let mut program =
        lower_circuit::<Bn254Fr>("assert_eq(poseidon(a, b), out)", &["out"], &["a", "b"]).unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    let mut inputs = HashMap::new();
    inputs.insert("out".to_string(), expected);
    inputs.insert("a".to_string(), FieldElement::ZERO);
    inputs.insert("b".to_string(), FieldElement::ZERO);
    let witness = rc.compile_ir_with_witness(&program, &inputs).unwrap();

    assert!(
        rc.cs.verify(&witness).is_ok(),
        "poseidon(0, 0) should satisfy R1CS constraints"
    );
}

#[test]
fn test_poseidon_expression_evaluating_to_zero_r1cs() {
    // poseidon(a - a, b - b) should produce the same hash as poseidon(0, 0)
    use constraints::poseidon::{poseidon_hash, PoseidonParams};

    let params = PoseidonParams::bn254_t3();
    let expected = poseidon_hash(&params, FieldElement::ZERO, FieldElement::ZERO);

    let mut program = lower_circuit::<Bn254Fr>(
        "assert_eq(poseidon(a - a, b - b), out)",
        &["out"],
        &["a", "b"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    let mut inputs = HashMap::new();
    inputs.insert("out".to_string(), expected);
    inputs.insert("a".to_string(), FieldElement::from_u64(42));
    inputs.insert("b".to_string(), FieldElement::from_u64(99));
    let witness = rc.compile_ir_with_witness(&program, &inputs).unwrap();

    assert!(
        rc.cs.verify(&witness).is_ok(),
        "poseidon(a-a, b-b) should equal poseidon(0, 0)"
    );
}

// ====================================================================
// Mux builtin tests
// ====================================================================

#[test]
fn test_mux_constraint_count() {
    // mux(flag, a, b) with assert_eq → 1 boolean + 1 materialize(a-b) + 1 MUX mul + 1 assert_eq = 4
    let mut program = lower_circuit::<Bn254Fr>(
        "assert_eq(mux(flag, a, b), out)",
        &["out"],
        &["flag", "a", "b"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();
    assert_eq!(rc.cs.num_constraints(), 4);
}

#[test]
fn test_mux_selects_first_when_flag_one() {
    // mux(flag, a, b) with flag=1 → result = a = 42
    let mut program = lower_circuit::<Bn254Fr>(
        "assert_eq(mux(flag, a, b), out)",
        &["out"],
        &["flag", "a", "b"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    let mut inputs = HashMap::new();
    inputs.insert("out".to_string(), FieldElement::from_u64(42));
    inputs.insert("flag".to_string(), FieldElement::ONE);
    inputs.insert("a".to_string(), FieldElement::from_u64(42));
    inputs.insert("b".to_string(), FieldElement::from_u64(99));
    let witness = rc.compile_ir_with_witness(&program, &inputs).unwrap();

    // 1 bool + 1 materialize(a-b) + 1 mux mul + 1 assert_eq = 4
    assert_eq!(rc.cs.num_constraints(), 4);
    assert!(rc.cs.verify(&witness).is_ok());
}

#[test]
fn test_mux_selects_second_when_flag_zero() {
    // mux(flag, a, b) with flag=0 → result = b = 99
    let mut program = lower_circuit::<Bn254Fr>(
        "assert_eq(mux(flag, a, b), out)",
        &["out"],
        &["flag", "a", "b"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    let mut inputs = HashMap::new();
    inputs.insert("out".to_string(), FieldElement::from_u64(99));
    inputs.insert("flag".to_string(), FieldElement::ZERO);
    inputs.insert("a".to_string(), FieldElement::from_u64(42));
    inputs.insert("b".to_string(), FieldElement::from_u64(99));
    let witness = rc.compile_ir_with_witness(&program, &inputs).unwrap();

    assert!(rc.cs.verify(&witness).is_ok());
}

#[test]
fn test_mux_boolean_enforcement() {
    // mux with flag=2 should fail (boolean check: 2*(1-2) = -2 ≠ 0)
    //
    // We cannot use compile_ir_with_witness here because the IR evaluator
    // rejects non-boolean mux conditions. Instead, compile via compile_ir,
    // build a witness with WitnessGenerator using flag=2, and verify that
    // the R1CS constraint system rejects the witness.
    let mut program = lower_circuit::<Bn254Fr>(
        "assert_eq(mux(flag, a, b), out)",
        &["out"],
        &["flag", "a", "b"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();

    let wg = WitnessGenerator::from_compiler(&rc);

    let a_val = FieldElement::from_u64(42);
    let b_val = FieldElement::from_u64(99);
    let flag_val = FieldElement::from_u64(2);
    // mux(2, 42, 99) = 2*(42-99) + 99 = result
    let diff = a_val.sub(&b_val);
    let mux_prod = flag_val.mul(&diff);
    let result = mux_prod.add(&b_val);

    let mut inputs = HashMap::new();
    inputs.insert("out".to_string(), result);
    inputs.insert("flag".to_string(), flag_val);
    inputs.insert("a".to_string(), a_val);
    inputs.insert("b".to_string(), b_val);
    let witness = wg.generate(&inputs).unwrap();

    assert!(
        rc.cs.verify(&witness).is_err(),
        "flag=2 should fail boolean enforcement"
    );
}

#[test]
fn test_mux_with_complex_branches() {
    // mux(flag, a * b, c + d) with assert_eq → 1 mul + 1 bool + 1 materialize(diff) + 1 mux mul + 1 assert_eq = 5
    let mut program = lower_circuit::<Bn254Fr>(
        "assert_eq(mux(flag, a * b, c + d), out)",
        &["out"],
        &["flag", "a", "b", "c", "d"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();
    assert_eq!(rc.cs.num_constraints(), 5);
}

#[test]
fn test_mux_wrong_arg_count_too_few() {
    let err = lower_circuit::<Bn254Fr>("mux(a, b)", &[], &["a", "b"]).unwrap_err();
    match err.into_prove_ir_error() {
        Some(ProveIrError::WrongArgumentCount {
            name: builtin,
            expected,
            got,
            ..
        }) => {
            assert_eq!(builtin, "mux");
            assert_eq!(expected, 3);
            assert_eq!(got, 2);
        }
        other => panic!("expected WrongArgumentCount, got: {other:?}"),
    }
}

#[test]
fn test_mux_wrong_arg_count_too_many() {
    let err = lower_circuit::<Bn254Fr>("mux(a, b, c, d)", &[], &["a", "b", "c", "d"]).unwrap_err();
    match err.into_prove_ir_error() {
        Some(ProveIrError::WrongArgumentCount {
            name: builtin,
            expected,
            got,
            ..
        }) => {
            assert_eq!(builtin, "mux");
            assert_eq!(expected, 3);
            assert_eq!(got, 4);
        }
        other => panic!("expected WrongArgumentCount, got: {other:?}"),
    }
}

// ====================================================================
// assert_eq error migration test
// ====================================================================

#[test]
fn test_assert_eq_wrong_arg_count() {
    let err = lower_circuit::<Bn254Fr>("assert_eq(a)", &[], &["a"]).unwrap_err();
    // `assert_eq` takes an optional message, so ProveIrCompiler reports the
    // arity violation as a range ("2 or 3") instead of a fixed expected count.
    match err.into_prove_ir_error() {
        Some(ProveIrError::UnsupportedOperation { description, .. }) => {
            assert_eq!(description, "`assert_eq` expects 2 or 3 arguments, got 1");
        }
        other => panic!("expected an arity error, got: {other:?}"),
    }
}

// ====================================================================
// Composition test — Merkle-like pattern
// ====================================================================

#[test]
fn test_merkle_path_composition() {
    // Simulates a depth-1 Merkle path verification:
    // let left = mux(bit, sibling, leaf)       → 2 constraints
    // let right = mux(bit, leaf, sibling)      → 2 constraints
    // let root_hash = poseidon(left, right)     → 360 constraints
    // assert_eq(root_hash, expected_root)       → 1 constraint
    let mut program = lower_circuit::<Bn254Fr>(
        "let left = mux(bit, sibling, leaf); \
         let right = mux(bit, leaf, sibling); \
         let root_hash = poseidon(left, right); \
         assert_eq(root_hash, expected_root)",
        &["expected_root"],
        &["leaf", "sibling", "bit"],
    )
    .unwrap();
    ir::passes::optimize(&mut program);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&program).unwrap();

    // 1 (boolean enforcement, deduped across both muxes)
    // 2×(1 materialize(diff) + 1 mux mul) = 4 (left + right mux)
    // 2 (materialization of each mux result for poseidon inputs)
    // 361 (poseidon: 360 permutation + 1 capacity)
    // 1 (assert_eq)
    // Total: 369
    assert_eq!(rc.cs.num_constraints(), 369);
}
