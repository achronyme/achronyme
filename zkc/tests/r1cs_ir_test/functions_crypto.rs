use super::*;

// ============================================================================
// Functions
// ============================================================================

#[test]
fn ir_fn_basic_inline() {
    // fn double(x) { x + x }  assert_eq(double(a), a + a)
    ir_only_verify_fe(
        &[("out", FieldElement::from_u64(20))],
        &[("a", FieldElement::from_u64(10))],
        "fn double(x) { x + x }\nassert_eq(double(a), out)",
    );
}

#[test]
fn ir_fn_multi_param() {
    ir_only_verify_fe(
        &[("out", FieldElement::from_u64(30))],
        &[
            ("a", FieldElement::from_u64(10)),
            ("b", FieldElement::from_u64(20)),
        ],
        "fn add(x, y) { x + y }\nassert_eq(add(a, b), out)",
    );
}

#[test]
fn ir_fn_multiple_calls() {
    // Same fn called twice, independent inlines
    ir_only_verify_fe(
        &[
            ("out1", FieldElement::from_u64(20)),
            ("out2", FieldElement::from_u64(40)),
        ],
        &[
            ("a", FieldElement::from_u64(10)),
            ("b", FieldElement::from_u64(20)),
        ],
        "fn double(x) { x + x }\nassert_eq(double(a), out1)\nassert_eq(double(b), out2)",
    );
}

#[test]
fn ir_fn_wrong_arg_count() {
    let result = lower_circuit::<Bn254Fr>("fn double(x) { x + x }\ndouble(a, b)", &[], &["a", "b"]);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        format!("{err}").contains("expects 1 arguments, got 2"),
        "expected WrongArgumentCount, got: {err}"
    );
}

#[test]
fn ir_fn_recursive_rejected() {
    let result = lower_circuit::<Bn254Fr>("fn f(x) { f(x) }\nf(a)", &[], &["a"]);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        format!("{err}").contains("recursive"),
        "expected RecursiveFunction, got: {err}"
    );
}

#[test]
fn ir_fn_mutual_recursive_rejected() {
    let result = lower_circuit::<Bn254Fr>("fn f(x) { g(x) }\nfn g(x) { f(x) }\nf(a)", &[], &["a"]);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        format!("{err}").contains("recursive"),
        "expected RecursiveFunction, got: {err}"
    );
}

#[test]
fn ir_fn_with_for_loop() {
    // Function body contains a for loop
    ir_only_verify_fe(
        &[("out", FieldElement::from_u64(10))],
        &[("a", FieldElement::from_u64(1))],
        r#"fn sum10(x) {
    mut acc = 0
    for i in 0..10 {
        acc = acc + x
    }
    acc
}
assert_eq(sum10(a), out)"#,
    );
}

#[test]
fn ir_fn_with_builtins() {
    // Function body uses poseidon
    let program = lower_circuit::<Bn254Fr>(
        "fn hash_pair(a, b) { poseidon(a, b) }\nhash_pair(x, y)",
        &[],
        &["x", "y"],
    )
    .unwrap();
    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).unwrap();
    // Should produce same constraints as a direct poseidon call
    assert!(
        compiler.cs.num_constraints() >= 361,
        "expected ~361 constraints for poseidon, got {}",
        compiler.cs.num_constraints()
    );
}

#[test]
#[ignore = "ProveIrCompiler gap: function-local `let` bindings leak into the caller scope (the removed legacy lowering isolated them)"]
fn ir_fn_scope_isolation() {
    // Inner let doesn't leak to caller
    let result = lower_circuit::<Bn254Fr>(
        "fn f(x) { let inner = x + 1\n inner }\nf(a)\nassert_eq(inner, a)",
        &[],
        &["a"],
    );
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        format!("{err}").contains("undeclared") || format!("{err}").contains("inner"),
        "expected undeclared variable error for 'inner', got: {err}"
    );
}

#[test]
fn ir_fn_arg_does_not_shadow_later_caller_arg() {
    // Regression: binding param `x` must happen after all arguments finish
    // compiling in the caller's context, otherwise `sub(a, x)` reads the
    // newly bound `x = a` and produces `a - a = 0`.
    ir_only_verify_fe(
        &[("out", FieldElement::from_u64(7))],
        &[
            ("a", FieldElement::from_u64(10)),
            ("x", FieldElement::from_u64(3)),
        ],
        "fn sub(x, y) { x - y }\nassert_eq(sub(a, x), out)",
    );

    // Same regression on nested self-calls sharing parameter names:
    // mix(mix(3, 5), 3) = mix(11, 3) = 25 (NOT mix(11, 11) = 33).
    ir_only_verify_fe(
        &[("out", FieldElement::from_u64(25))],
        &[
            ("x", FieldElement::from_u64(3)),
            ("y", FieldElement::from_u64(5)),
        ],
        "fn mix(x, y) { x * 2 + y }\nassert_eq(mix(mix(x, y), x), out)",
    );
}

#[test]
fn ir_array_fn_arg_isolation_and_nested_self_call() {
    // Regression for `try_compile_array_fn_call`:
    // 1. Parameter `x` must not shadow caller `x` in the second argument.
    // 2. Calling `make_pair` inside an argument (via a scalar helper) must not
    //    falsely trigger the recursion guard before entering the callee body.
    ir_only_verify_fe(
        &[
            ("o0", FieldElement::from_u64(10)),
            ("o1", FieldElement::from_u64(3)),
        ],
        &[
            ("a", FieldElement::from_u64(10)),
            ("x", FieldElement::from_u64(3)),
        ],
        "fn make_pair(x, y) -> Field[2] { let res = [x, y]\n res }\n\
         let p: Field[2] = make_pair(a, x)\n\
         assert_eq(p[0], o0)\n\
         assert_eq(p[1], o1)",
    );

    ir_only_verify_fe(
        &[
            ("o0", FieldElement::from_u64(11)),
            ("o1", FieldElement::from_u64(22)),
        ],
        &[
            ("a", FieldElement::from_u64(11)),
            ("b", FieldElement::from_u64(99)),
            ("c", FieldElement::from_u64(22)),
        ],
        "fn make_pair(x, y) -> Field[2] { let res = [x, y]\n res }\n\
         fn first_of(u, v) { let tmp: Field[2] = make_pair(u, v)\n tmp[0] }\n\
         let q: Field[2] = make_pair(first_of(a, b), c)\n\
         assert_eq(q[0], o0)\n\
         assert_eq(q[1], o1)",
    );
}

#[test]
fn ir_fn_forward_reference_rejected() {
    // Call before definition → error
    let result = lower_circuit::<Bn254Fr>("f(a)\nfn f(x) { x + x }", &[], &["a"]);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        format!("{err}").contains("undeclared variable in circuit: `f`"),
        "expected function-not-defined error, got: {err}"
    );
}

// ============================================================================
// Crypto builtins
// ============================================================================

#[test]
fn ir_poseidon_many_single_rejected() {
    // ProveIrCompiler requires at least two arguments for `poseidon_many`;
    // the single-argument shorthand `poseidon_many(a) = poseidon(a, 0)` that
    // the removed legacy lowering accepted is rejected at compile time.
    let err = lower_circuit::<Bn254Fr>("poseidon_many(a)", &[], &["a"]).unwrap_err();
    assert!(
        format!("{err}").contains("`poseidon_many` requires at least 2 arguments, got 1"),
        "expected arity rejection, got: {err}"
    );
}

#[test]
fn ir_poseidon_many_pair_matches_poseidon() {
    // poseidon_many(a, 0) = poseidon(a, 0)
    let source_many = "poseidon_many(a, 0)";
    let source_direct = "poseidon(a, 0)";

    let prog_many = lower_circuit::<Bn254Fr>(source_many, &[], &["a"]).unwrap();
    let prog_direct = lower_circuit::<Bn254Fr>(source_direct, &[], &["a"]).unwrap();

    let mut comp_many = R1CSCompiler::<Bn254Fr>::new();
    comp_many.compile_ir(&prog_many).unwrap();
    let mut comp_direct = R1CSCompiler::<Bn254Fr>::new();
    comp_direct.compile_ir(&prog_direct).unwrap();

    assert_eq!(
        comp_many.cs.num_constraints(),
        comp_direct.cs.num_constraints(),
        "poseidon_many(a, 0) should have same constraints as poseidon(a, 0)"
    );

    // Verify with actual inputs
    let gen = WitnessGenerator::from_compiler(&comp_many);
    let mut inputs = HashMap::new();
    inputs.insert("a".into(), FieldElement::from_u64(42));
    let w = gen.generate(&inputs).unwrap();
    comp_many.cs.verify(&w).unwrap();
}

#[test]
fn ir_poseidon_many_two() {
    // poseidon_many(a, b) = poseidon(a, b)
    let prog_many = lower_circuit::<Bn254Fr>("poseidon_many(a, b)", &[], &["a", "b"]).unwrap();
    let prog_direct = lower_circuit::<Bn254Fr>("poseidon(a, b)", &[], &["a", "b"]).unwrap();

    let mut comp_many = R1CSCompiler::<Bn254Fr>::new();
    comp_many.compile_ir(&prog_many).unwrap();
    let mut comp_direct = R1CSCompiler::<Bn254Fr>::new();
    comp_direct.compile_ir(&prog_direct).unwrap();

    assert_eq!(
        comp_many.cs.num_constraints(),
        comp_direct.cs.num_constraints()
    );
}

#[test]
fn ir_poseidon_many_three() {
    // poseidon_many(a, b, c) = poseidon(poseidon(a, b), c)
    let source = "poseidon_many(a, b, c)";
    let prog = lower_circuit::<Bn254Fr>(source, &[], &["a", "b", "c"]).unwrap();
    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&prog).unwrap();

    // Should be ~722 constraints (2 poseidon hashes)
    assert!(
        compiler.cs.num_constraints() >= 722,
        "expected ~722 constraints for 2 poseidon hashes, got {}",
        compiler.cs.num_constraints()
    );

    let gen = WitnessGenerator::from_compiler(&compiler);
    let mut inputs = HashMap::new();
    inputs.insert("a".into(), FieldElement::from_u64(1));
    inputs.insert("b".into(), FieldElement::from_u64(2));
    inputs.insert("c".into(), FieldElement::from_u64(3));
    let w = gen.generate(&inputs).unwrap();
    compiler.cs.verify(&w).unwrap();
}

#[test]
fn ir_poseidon_many_empty_rejected() {
    let result = lower_circuit::<Bn254Fr>("poseidon_many()", &[], &[]);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        format!("{err}").contains("`poseidon_many` requires at least 2 arguments, got 0"),
        "expected WrongArgumentCount, got: {err}"
    );
}

#[test]
fn ir_merkle_verify_depth_1() {
    // Single sibling: merkle_verify(root, leaf, [sibling], [dir])
    let source = r#"
let path = [sibling]
let dirs = [dir]
merkle_verify(root, leaf, path, dirs)
"#;
    let prog = lower_circuit::<Bn254Fr>(source, &["root"], &["leaf", "sibling", "dir"]).unwrap();
    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&prog).unwrap();

    // At depth 1: 2 poseidon hashes + 1 mux + 1 assert_eq ≈ 725 constraints
    let gen = WitnessGenerator::from_compiler(&compiler);

    // Compute expected root: poseidon(leaf, sibling) when dir=0
    use constraints::poseidon::PoseidonParams;
    let params = PoseidonParams::bn254_t3();
    let leaf = FieldElement::from_u64(42);
    let sibling = FieldElement::from_u64(99);
    let hash = constraints::poseidon::poseidon_hash(&params, leaf, sibling);

    let mut inputs = HashMap::new();
    inputs.insert("root".into(), hash);
    inputs.insert("leaf".into(), leaf);
    inputs.insert("sibling".into(), sibling);
    inputs.insert("dir".into(), FieldElement::ZERO);

    let w = gen.generate(&inputs).unwrap();
    compiler.cs.verify(&w).unwrap();
}

#[test]
fn ir_merkle_verify_mismatched_lengths() {
    let source = r#"
let path = [s0, s1, s2]
let dirs = [d0, d1]
merkle_verify(root, leaf, path, dirs)
"#;
    let result =
        lower_circuit::<Bn254Fr>(source, &["root"], &["leaf", "s0", "s1", "s2", "d0", "d1"]);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        format!("{err}").contains("length mismatch"),
        "expected ArrayLengthMismatch, got: {err}"
    );
}

#[test]
fn ir_merkle_verify_wrong_root_fails() {
    let source = r#"
let path = [sibling]
let dirs = [dir]
merkle_verify(root, leaf, path, dirs)
"#;
    let prog = lower_circuit::<Bn254Fr>(source, &["root"], &["leaf", "sibling", "dir"]).unwrap();
    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&prog).unwrap();

    let gen = WitnessGenerator::from_compiler(&compiler);
    let mut inputs = HashMap::new();
    inputs.insert("root".into(), FieldElement::from_u64(999)); // WRONG root
    inputs.insert("leaf".into(), FieldElement::from_u64(42));
    inputs.insert("sibling".into(), FieldElement::from_u64(99));
    inputs.insert("dir".into(), FieldElement::ZERO);

    let w = gen.generate(&inputs).unwrap();
    assert!(
        compiler.cs.verify(&w).is_err(),
        "wrong root should fail verification"
    );
}
