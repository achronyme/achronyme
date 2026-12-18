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

// ---------------------------------------------------------------------
// C-A3: flattened input names must be claimed exactly once, whichever
// frontend produced the ProveIR.
// ---------------------------------------------------------------------

fn field_input(name: &str, array_size: Option<usize>) -> ProveInputDecl {
    ProveInputDecl {
        name: name.into(),
        array_size: array_size.map(ArraySize::Literal),
        ir_type: IrType::Field,
    }
}

fn instantiate_inputs(
    public_inputs: Vec<ProveInputDecl>,
    witness_inputs: Vec<ProveInputDecl>,
) -> Result<IrProgram<Bn254Fr>, ProveIrError> {
    ProveIR {
        name: None,
        public_inputs,
        witness_inputs,
        captures: vec![],
        body: vec![],
        capture_arrays: vec![],
        component_bodies: Default::default(),
    }
    .instantiate::<Bn254Fr>(&HashMap::new(), None)
    .map_err(|e| match e {
        ir_forge::InstantiateError::Instantiate(e) => e,
        other => panic!("unexpected lowering-side error: {other}"),
    })
}

fn input_names(program: &IrProgram<Bn254Fr>) -> Vec<String> {
    program
        .instructions
        .iter()
        .filter_map(|inst| match inst {
            Instruction::Input { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn audit_instantiate_rejects_scalar_input_aliasing_array_element() {
    // Every ordering and visibility split of `a[2]` vs `a_1`.
    let cases: Vec<(Vec<ProveInputDecl>, Vec<ProveInputDecl>)> = vec![
        (
            vec![field_input("a", Some(2))],
            vec![field_input("a_1", None)],
        ),
        (
            vec![field_input("a_1", None)],
            vec![field_input("a", Some(2))],
        ),
        (
            vec![field_input("a", Some(2)), field_input("a_1", None)],
            vec![],
        ),
        (
            vec![],
            vec![field_input("a_1", None), field_input("a", Some(2))],
        ),
        // Array base named like another array's element.
        (
            vec![],
            vec![field_input("a", Some(2)), field_input("a_1", Some(2))],
        ),
    ];
    for (public_inputs, witness_inputs) in cases {
        let label = format!("{public_inputs:?} / {witness_inputs:?}");
        let err = instantiate_inputs(public_inputs, witness_inputs).unwrap_err();
        assert!(
            matches!(err, ProveIrError::InputNameCollision { .. }),
            "{label}: expected InputNameCollision, got {err:?}"
        );
        assert!(err.to_string().contains("a[1]"), "{err}");
    }
}

#[test]
fn audit_instantiate_rejects_duplicate_input_names() {
    for (public_inputs, witness_inputs) in [
        (vec![field_input("x", None)], vec![field_input("x", None)]),
        (
            vec![field_input("x", Some(2))],
            vec![field_input("x", Some(2))],
        ),
        (
            vec![],
            vec![field_input("x", Some(2)), field_input("x", Some(3))],
        ),
    ] {
        let err = instantiate_inputs(public_inputs, witness_inputs).unwrap_err();
        assert!(
            matches!(err, ProveIrError::DuplicateInput { ref name, .. } if name == "x"),
            "expected DuplicateInput(x), got {err:?}"
        );
    }
    let err = instantiate_inputs(
        vec![field_input("x", None)],
        vec![field_input("x", Some(2))],
    )
    .unwrap_err();
    assert!(
        matches!(err, ProveIrError::InputNameCollision { .. }),
        "{err:?}"
    );
}

#[test]
fn audit_instantiate_accepts_names_that_only_look_like_elements() {
    // `foo_0` with no array `foo`; `a_2` outside `a[2]`; `a_01` is not
    // a canonical index.
    let program = instantiate_inputs(
        vec![field_input("foo_0", None), field_input("a", Some(2))],
        vec![
            field_input("a_2", None),
            field_input("a_01", None),
            field_input("b_0", None),
        ],
    )
    .unwrap();
    assert_eq!(
        input_names(&program),
        ["foo_0", "a_0", "a_1", "a_2", "a_01", "b_0"]
    );
}
