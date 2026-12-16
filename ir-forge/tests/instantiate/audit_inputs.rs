use super::helpers::*;

#[test]
fn audit_bool_input_gets_range_check() {
    let prove_ir = ProveIR {
        name: None,
        public_inputs: vec![ProveInputDecl {
            name: "flag".into(),
            array_size: None,
            ir_type: IrType::Bool,
        }],
        witness_inputs: vec![],
        captures: vec![],
        body: vec![],
        capture_arrays: vec![],
        component_bodies: Default::default(),
    };
    let ir = prove_ir
        .instantiate::<Bn254Fr>(&HashMap::new(), None)
        .unwrap();
    let range_checks = ir
        .instructions
        .iter()
        .filter(|i| matches!(i, Instruction::RangeCheck { bits: 1, .. }))
        .count();
    assert_eq!(
        range_checks, 1,
        "Bool input must have RangeCheck(1), got {range_checks}"
    );
}

#[test]
fn audit_bool_array_input_gets_range_checks() {
    let prove_ir = ProveIR {
        name: None,
        public_inputs: vec![ProveInputDecl {
            name: "flags".into(),
            array_size: Some(ArraySize::Literal(3)),
            ir_type: IrType::Bool,
        }],
        witness_inputs: vec![],
        captures: vec![],
        body: vec![],
        capture_arrays: vec![],
        component_bodies: Default::default(),
    };
    let ir = prove_ir
        .instantiate::<Bn254Fr>(&HashMap::new(), None)
        .unwrap();
    let range_checks = ir
        .instructions
        .iter()
        .filter(|i| matches!(i, Instruction::RangeCheck { bits: 1, .. }))
        .count();
    assert_eq!(range_checks, 3, "3 Bool array elements need 3 RangeChecks");
}

// E1: PoseidonMany with 2 args
#[test]
fn audit_type_propagation() {
    let prove_ir = ProveIrCompiler::<Bn254Fr>::compile_circuit(
        "circuit test(a: Public, b: Public) { let sum = a + b\nassert(a == b) }",
        None,
    )
    .unwrap();
    // The pre-interner ExtendedIrProgram carries accurate var_types in its own SSA space.
    let ext =
        ir_forge::test_utils::instantiate_extended::<Bn254Fr>(&prove_ir, &HashMap::new(), None)
            .unwrap();
    let has_field = ext.body.iter().any(|i| {
        matches!(
            i,
            ir_forge::ExtendedInstruction::Plain(Instruction::Add { result, .. })
                if ext.var_types.get(result) == Some(&IrType::Field)
        )
    });
    let has_bool = ext.body.iter().any(|i| {
        matches!(
            i,
            ir_forge::ExtendedInstruction::Plain(Instruction::IsEq { result, .. })
                if ext.var_types.get(result) == Some(&IrType::Bool)
        )
    });
    assert!(
        has_field,
        "Add result should have IrType::Field pre-interner"
    );
    assert!(
        has_bool,
        "IsEq result should have IrType::Bool pre-interner"
    );

    // The interned IrProgram has renumbered SSA vars, so stale pre-interner
    // var_types MUST NOT be attached.
    let ir = prove_ir
        .instantiate::<Bn254Fr>(&HashMap::new(), None)
        .unwrap();
    assert!(
        ir.var_types.is_empty(),
        "interned IrProgram must not carry unremapped var_types"
    );
}

// ===================================================================
// Phase D audit: hardening tests
// ===================================================================
