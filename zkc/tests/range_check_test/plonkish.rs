use super::*;

// ============================================================================
// Plonkish range_check tests
// ============================================================================

#[test]
fn test_plonkish_range_check_valid_lookup() {
    let source = r#"
        range_check(x, 4)
    "#;
    let program = lower_circuit::<Bn254Fr>(source, &[], &["x"]).unwrap();

    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::from_u64(15)); // max 4-bit

    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    wg.generate(&inputs, &mut compiler.system.assignments)
        .unwrap();
    compiler.system.verify().unwrap();
}

#[test]
fn test_plonkish_range_check_invalid_lookup() {
    let source = r#"
        range_check(x, 4)
    "#;
    let program = lower_circuit::<Bn254Fr>(source, &[], &["x"]).unwrap();

    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::from_u64(16)); // 16 >= 2^4

    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    wg.generate(&inputs, &mut compiler.system.assignments)
        .unwrap();
    // Should fail lookup
    assert!(compiler.system.verify().is_err());
}

#[test]
fn test_plonkish_range_check_cost_one_row() {
    let source = r#"
        range_check(x, 8)
    "#;
    let program = lower_circuit::<Bn254Fr>(source, &[], &["x"]).unwrap();

    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    // Witness input uses 1 row, materialization of x cell + range check row
    // The key point: it should be much fewer rows than R1CS constraints
    let rows = compiler.num_circuit_rows();
    // Witness allocation (1 row) + materialization (1 row for cell copy) + range check (1 row)
    assert!(rows <= 3, "expected <= 3 rows, got {rows}");
}

// ============================================================================
// T8: Plonkish range_check edge cases
// ============================================================================

#[test]
fn test_plonkish_range_check_1bit_zero() {
    // bits=1: value=0 should pass
    let program = lower_circuit::<Bn254Fr>("range_check(x, 1)", &[], &["x"]).unwrap();
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::ZERO);
    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    wg.generate(&inputs, &mut compiler.system.assignments)
        .unwrap();
    compiler.system.verify().unwrap();
}

#[test]
fn test_plonkish_range_check_1bit_one() {
    // bits=1: value=1 should pass
    let program = lower_circuit::<Bn254Fr>("range_check(x, 1)", &[], &["x"]).unwrap();
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::ONE);
    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    wg.generate(&inputs, &mut compiler.system.assignments)
        .unwrap();
    compiler.system.verify().unwrap();
}

#[test]
fn test_plonkish_range_check_1bit_invalid() {
    // bits=1: value=2 should fail
    let program = lower_circuit::<Bn254Fr>("range_check(x, 1)", &[], &["x"]).unwrap();
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::from_u64(2));
    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    wg.generate(&inputs, &mut compiler.system.assignments)
        .unwrap();
    assert!(
        compiler.system.verify().is_err(),
        "value=2 should not fit in 1 bit (Plonkish)"
    );
}

#[test]
fn test_plonkish_range_check_boundary_exact_max() {
    // bits=8: value=255 (2^8 - 1) should pass
    let program = lower_circuit::<Bn254Fr>("range_check(x, 8)", &[], &["x"]).unwrap();
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::from_u64(255));
    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    wg.generate(&inputs, &mut compiler.system.assignments)
        .unwrap();
    compiler.system.verify().unwrap();
}

#[test]
fn test_plonkish_range_check_0bit_zero() {
    // bits=0: only value=0 should pass
    let program = lower_circuit::<Bn254Fr>("range_check(x, 0)", &[], &["x"]).unwrap();
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::ZERO);
    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    wg.generate(&inputs, &mut compiler.system.assignments)
        .unwrap();
    compiler.system.verify().unwrap();
}

#[test]
fn test_plonkish_range_check_0bit_invalid() {
    // bits=0: value=1 should fail
    let program = lower_circuit::<Bn254Fr>("range_check(x, 0)", &[], &["x"]).unwrap();
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();

    let mut inputs = HashMap::new();
    inputs.insert("x".to_string(), FieldElement::ONE);
    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    wg.generate(&inputs, &mut compiler.system.assignments)
        .unwrap();
    assert!(
        compiler.system.verify().is_err(),
        "value=1 should not fit in 0 bits"
    );
}

#[test]
fn test_plonkish_range_check_wide_bits_fallback() {
    // Bit widths > 16 fall back from lookup tables to bit-decomposition
    // (`enforce_n_range`), matching R1CS up to the field safe ceiling (253).
    for (bits, valid_max, overflow) in [
        (
            17u32,
            FieldElement::<Bn254Fr>::from_u64((1u64 << 17) - 1),
            FieldElement::<Bn254Fr>::from_u64(1u64 << 17),
        ),
        (
            32u32,
            FieldElement::<Bn254Fr>::from_u64(u32::MAX as u64),
            FieldElement::<Bn254Fr>::from_u64(1u64 << 32),
        ),
        (
            64u32,
            FieldElement::<Bn254Fr>::from_u64(u64::MAX),
            FieldElement::<Bn254Fr>::from_u64(1u64 << 32).mul(&FieldElement::from_u64(1u64 << 32)),
        ),
    ] {
        let src = format!("range_check(x, {bits})");
        let program = lower_circuit::<Bn254Fr>(&src, &[], &["x"]).unwrap();

        let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
        compiler.compile_ir(&program).unwrap();
        assert!(
            compiler.system.lookup_tables.is_empty(),
            "{bits}-bit range check must use bit-decomposition, not a 2^{bits} lookup table"
        );

        let mut inputs = HashMap::new();
        inputs.insert("x".to_string(), valid_max);
        let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
        wg.generate(&inputs, &mut compiler.system.assignments)
            .unwrap();
        compiler
            .system
            .verify()
            .unwrap_or_else(|e| panic!("{bits}-bit max should verify: {e:?}"));

        let mut bad_compiler = PlonkishCompiler::<Bn254Fr>::new();
        bad_compiler.compile_ir(&program).unwrap();
        let mut bad_inputs = HashMap::new();
        bad_inputs.insert("x".to_string(), overflow);
        let bad_wg = PlonkishWitnessGenerator::from_compiler(&bad_compiler);
        bad_wg
            .generate(&bad_inputs, &mut bad_compiler.system.assignments)
            .unwrap();
        assert!(
            bad_compiler.system.verify().is_err(),
            "2^{bits} must be rejected by {bits}-bit Plonkish range check"
        );
    }

    // 253-bit check (BN254 safe ceiling: 2^253 < p): valid max passes, 2^253 fails.
    let program = lower_circuit::<Bn254Fr>("range_check(x, 253)", &[], &["x"]).unwrap();
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();
    assert!(compiler.system.lookup_tables.is_empty());

    let two_to_253 = {
        let mut bytes = [0u8; 32];
        bytes[31] = 1 << 5; // bit 253 = byte 31, bit 5
        FieldElement::<Bn254Fr>::from_le_bytes(&bytes).unwrap()
    };
    let max_253 = two_to_253.sub(&FieldElement::ONE);

    let mut ok_inputs = HashMap::new();
    ok_inputs.insert("x".to_string(), max_253);
    PlonkishWitnessGenerator::from_compiler(&compiler)
        .generate(&ok_inputs, &mut compiler.system.assignments)
        .unwrap();
    compiler.system.verify().unwrap();

    let mut bad_compiler = PlonkishCompiler::<Bn254Fr>::new();
    bad_compiler.compile_ir(&program).unwrap();
    let mut bad_inputs = HashMap::new();
    bad_inputs.insert("x".to_string(), two_to_253);
    PlonkishWitnessGenerator::from_compiler(&bad_compiler)
        .generate(&bad_inputs, &mut bad_compiler.system.assignments)
        .unwrap();
    assert!(
        bad_compiler.system.verify().is_err(),
        "2^253 must be rejected by 253-bit Plonkish range check"
    );
}

#[test]
fn test_plonkish_range_check_254bit_rejected() {
    // 254 bits overflows BN254's safe ceiling (2^254 > p_BN254).
    let program = lower_circuit::<Bn254Fr>("range_check(x, 254)", &[], &["x"]).unwrap();
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    let result = compiler.compile_ir(&program);
    assert!(
        result.is_err(),
        "Plonkish must reject 254-bit range check on BN254"
    );
}

// ============================================================================
// Comparison tests: Plonkish O(1) vs R1CS O(bits)
// ============================================================================

#[test]
fn test_plonkish_vs_r1cs_8bit() {
    let source = r#"
        range_check(x, 8)
    "#;
    let program_r1cs = lower_circuit::<Bn254Fr>(source, &[], &["x"]).unwrap();
    let program_plonk = lower_circuit::<Bn254Fr>(source, &[], &["x"]).unwrap();

    let mut r1cs = R1CSCompiler::<Bn254Fr>::new();
    r1cs.compile_ir(&program_r1cs).unwrap();

    let mut plonk = PlonkishCompiler::<Bn254Fr>::new();
    plonk.compile_ir(&program_plonk).unwrap();

    let r1cs_cost = r1cs.cs.num_constraints(); // 9 (8 + 1)
    let plonk_rows = plonk.num_circuit_rows();

    assert_eq!(
        r1cs_cost, 9,
        "R1CS 8-bit range check should cost 9 constraints"
    );
    assert!(
        plonk_rows < r1cs_cost,
        "Plonkish should use fewer rows ({plonk_rows}) than R1CS constraints ({r1cs_cost})"
    );
}

#[test]
fn test_plonkish_vs_r1cs_16bit() {
    let source = r#"
        range_check(x, 16)
    "#;
    let program_r1cs = lower_circuit::<Bn254Fr>(source, &[], &["x"]).unwrap();
    let program_plonk = lower_circuit::<Bn254Fr>(source, &[], &["x"]).unwrap();

    let mut r1cs = R1CSCompiler::<Bn254Fr>::new();
    r1cs.compile_ir(&program_r1cs).unwrap();

    let mut plonk = PlonkishCompiler::<Bn254Fr>::new();
    plonk.compile_ir(&program_plonk).unwrap();

    let r1cs_cost = r1cs.cs.num_constraints(); // 17 (16 + 1)
    let plonk_rows = plonk.num_circuit_rows();

    assert_eq!(
        r1cs_cost, 17,
        "R1CS 16-bit range check should cost 17 constraints"
    );
    assert!(
        plonk_rows < r1cs_cost,
        "Plonkish should use fewer rows ({plonk_rows}) than R1CS constraints ({r1cs_cost})"
    );
}
