//! Regression tests for `ProveIrCompiler` lexical scoping, SSA-name
//! hygiene, and type-annotation enforcement, checked end to end against
//! the R1CS: every case pairs an accepted witness with one that must be
//! rejected.

use super::*;

/// Lower + compile `source`, then report whether the given assignment
/// satisfies the constraint system. A witness the generator itself
/// refuses to build counts as rejected.
fn satisfies(public: &[(&str, u64)], witness: &[(&str, u64)], source: &str) -> bool {
    let pub_names: Vec<&str> = public.iter().map(|(n, _)| *n).collect();
    let wit_names: Vec<&str> = witness.iter().map(|(n, _)| *n).collect();
    let program =
        lower_circuit::<Bn254Fr>(source, &pub_names, &wit_names).expect("source should lower");

    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).expect("IR should compile");

    let gen = WitnessGenerator::from_compiler(&compiler);
    let inputs: HashMap<String, FieldElement> = public
        .iter()
        .chain(witness.iter())
        .map(|(n, v)| (n.to_string(), FieldElement::from_u64(*v)))
        .collect();
    match gen.generate(&inputs) {
        Ok(w) => compiler.cs.verify(&w).is_ok(),
        Err(_) => false,
    }
}

// ============================================================================
// Scoping + SSA-name hygiene
// ============================================================================

#[test]
fn fn_local_let_does_not_overwrite_caller_binding() {
    // `t` inside `f` is a different variable from the caller's `t`:
    // t + f(b) = a + b*b, not b*b + b*b.
    let source = "fn f(x) { let t = x * x\n t }\nlet t = a\nlet r = f(b)\nassert_eq(t + r, out)";
    assert!(satisfies(&[("out", 14)], &[("a", 5), ("b", 3)], source));
    assert!(!satisfies(&[("out", 18)], &[("a", 5), ("b", 3)], source));
}

#[test]
fn sibling_blocks_with_same_let_name_stay_distinct() {
    // { let y = a; y } + { let y = b; y } = a + b, not b + b.
    let source = "let l = { let y = a\n y }\nlet r = { let y = b\n y }\nassert_eq(l + r, out)";
    assert!(satisfies(&[("out", 16)], &[("a", 5), ("b", 11)], source));
    assert!(!satisfies(&[("out", 22)], &[("a", 5), ("b", 11)], source));

    // Same shape inline, as operands of one expression.
    let inline = "assert_eq({ let y = a\n y } + { let y = b\n y }, out)";
    assert!(satisfies(&[("out", 16)], &[("a", 5), ("b", 11)], inline));
    assert!(!satisfies(&[("out", 22)], &[("a", 5), ("b", 11)], inline));
}

#[test]
fn if_branches_with_same_let_name_stay_distinct() {
    // Each branch's `y` is its own variable; the mux must select
    // between a and b rather than between b and b.
    let source = "let r = if c { let y = a\n y } else { let y = b\n y }\nassert_eq(r, out)";
    let wit = |c| [("c", c), ("a", 5), ("b", 11)];
    assert!(satisfies(&[("out", 5)], &wit(1), source));
    assert!(!satisfies(&[("out", 11)], &wit(1), source));
    assert!(satisfies(&[("out", 11)], &wit(0), source));
    assert!(!satisfies(&[("out", 5)], &wit(0), source));
}

#[test]
fn block_shadow_restores_outer_binding() {
    // Inside the block `x` is b; after it `x` is a again.
    let source = "let x = a\n{ let x = b\nassert_eq(x, b) }\nassert_eq(x, a)\nassert_eq(x, out)";
    assert!(satisfies(&[("out", 5)], &[("a", 5), ("b", 11)], source));
    assert!(!satisfies(&[("out", 11)], &[("a", 5), ("b", 11)], source));
}

#[test]
fn loop_var_does_not_overwrite_outer_binding() {
    // The carried `acc` forces the eager-unroll path, whose per-iteration
    // loop-var `Let` must not clobber the caller's `i`.
    let source = "let i = a\nmut acc = 0\nfor i in 0..3 { acc = acc + i }\nassert_eq(i + acc, out)";
    assert!(satisfies(&[("out", 10)], &[("a", 7)], source));
    assert!(!satisfies(&[("out", 5)], &[("a", 7)], source));
}

#[test]
fn outer_mut_updated_in_block_survives_scope_exit() {
    // acc = a + 1 after the block; the block-local `tmp` is gone.
    let source = "mut acc = a\n{ let tmp = acc + 1\n acc = tmp }\nassert_eq(acc, out)";
    assert!(satisfies(&[("out", 6)], &[("a", 5)], source));
    assert!(!satisfies(&[("out", 5)], &[("a", 5)], source));

    let leaked = "mut acc = a\n{ let tmp = acc + 1\n acc = tmp }\nassert_eq(tmp, out)";
    assert!(
        lower_circuit::<Bn254Fr>(leaked, &["out"], &["a"]).is_err(),
        "block-local `tmp` must not be visible after the block"
    );
}

#[test]
fn outer_mut_updated_in_for_survives_scope_exit() {
    // acc = a + (0 + 1 + 2); the body-local `tmp` is gone after the loop.
    let source =
        "mut acc = a\nfor i in 0..3 { let tmp = acc + i\n acc = tmp }\nassert_eq(acc, out)";
    assert!(satisfies(&[("out", 8)], &[("a", 5)], source));
    assert!(!satisfies(&[("out", 5)], &[("a", 5)], source));

    let leaked =
        "mut acc = a\nfor i in 0..3 { let tmp = acc + i\n acc = tmp }\nassert_eq(tmp, out)";
    assert!(
        lower_circuit::<Bn254Fr>(leaked, &["out"], &["a"]).is_err(),
        "loop-local `tmp` must not be visible after the loop"
    );
}

#[test]
fn outer_mut_updated_in_if_survives_scope_exit() {
    let source = "mut acc = a\nif c { let tmp = acc + 10\n acc = tmp }\nassert_eq(acc, out)";
    assert!(satisfies(&[("out", 15)], &[("a", 5), ("c", 1)], source));
    assert!(!satisfies(&[("out", 5)], &[("a", 5), ("c", 1)], source));

    let leaked = "mut acc = a\nif c { let tmp = acc + 10\n acc = tmp }\nassert_eq(tmp, out)";
    assert!(
        lower_circuit::<Bn254Fr>(leaked, &["out"], &["a", "c"]).is_err(),
        "branch-local `tmp` must not be visible after the if"
    );
}

#[test]
fn inner_let_shadows_outer_mut_without_corrupting_it() {
    // The update before the shadowing `let acc` reaches the outer
    // variable; the inner `acc` is a separate, immutable binding that
    // disappears with the block; the outer one is still mutable after.
    let source = "mut acc = a\n\
                  { acc = acc + 1\n let acc = 100\n assert_eq(acc, 100) }\n\
                  acc = acc + 1\n\
                  assert_eq(acc, out)";
    assert!(satisfies(&[("out", 7)], &[("a", 5)], source));
    assert!(!satisfies(&[("out", 101)], &[("a", 5)], source));
    assert!(!satisfies(&[("out", 6)], &[("a", 5)], source));

    // Assigning to the immutable inner shadow is an error, not a write
    // through to the outer `mut`.
    let assign_shadow = "mut acc = a\n{ let acc = 100\n acc = acc + 1 }\nassert_eq(acc, out)";
    assert!(
        lower_circuit::<Bn254Fr>(assign_shadow, &["out"], &["a"]).is_err(),
        "an inner `let` shadow of a `mut` variable must be immutable"
    );
}

#[test]
fn inner_mut_shadow_keeps_its_own_ssa_chain() {
    // Both variables are reassigned once; their `acc$v1` versions must
    // not collide.
    let source = "mut acc = a\n\
                  acc = acc + 1\n\
                  let inner = { mut acc = b\n acc = acc * 2\n acc }\n\
                  assert_eq(acc + inner, out)";
    assert!(satisfies(&[("out", 28)], &[("a", 5), ("b", 11)], source));
    assert!(!satisfies(&[("out", 44)], &[("a", 5), ("b", 11)], source));
    assert!(!satisfies(&[("out", 12)], &[("a", 5), ("b", 11)], source));
}

#[test]
fn array_returning_fn_does_not_leak_or_clobber() {
    // `pair` inside the function and `pair` in the caller are distinct
    // arrays, and the function-local name is not visible afterwards.
    let source = "fn mk(x) -> Field[2] { let pair = [x, x * x]\n pair }\n\
                  let pair = [a, a]\n\
                  let r = mk(b)\n\
                  assert_eq(pair[0] + pair[1] + r[0] + r[1], out)";
    assert!(satisfies(&[("out", 22)], &[("a", 5), ("b", 3)], source));
    assert!(!satisfies(&[("out", 24)], &[("a", 5), ("b", 3)], source));

    let leaked = "fn mk(x) -> Field[2] { let pair = [x, x * x]\n pair }\n\
                  let r = mk(b)\n\
                  assert_eq(pair[0], out)";
    assert!(
        lower_circuit::<Bn254Fr>(leaked, &["out"], &["b"]).is_err(),
        "function-local array must not be visible in the caller"
    );
}

// ============================================================================
// Type-annotation enforcement
// ============================================================================

#[test]
fn let_bool_annotation_constrains_arithmetic_use() {
    // `b` is only ever used arithmetically; the annotation alone must
    // force x into {0, 1}.
    let source = "let b: Bool = x\nassert_eq(b * 1, out)";
    assert!(satisfies(&[("out", 1)], &[("x", 1)], source));
    assert!(satisfies(&[("out", 0)], &[("x", 0)], source));
    assert!(!satisfies(&[("out", 2)], &[("x", 2)], source));
}

#[test]
fn fn_bool_param_constrains_arithmetic_use() {
    let source = "fn f(b: Bool) { b + 1 }\nassert_eq(f(x), out)";
    assert!(satisfies(&[("out", 2)], &[("x", 1)], source));
    assert!(!satisfies(&[("out", 3)], &[("x", 2)], source));
}

#[test]
fn fn_bool_return_constrains_arithmetic_use() {
    let source = "fn f(v) -> Bool { v }\nassert_eq(f(x) + 1, out)";
    assert!(satisfies(&[("out", 2)], &[("x", 1)], source));
    assert!(!satisfies(&[("out", 3)], &[("x", 2)], source));
}

#[test]
fn bool_array_annotation_constrains_each_element() {
    let source = "let bits: Bool[2] = [x, y]\nassert_eq(bits[0] + bits[1], out)";
    assert!(satisfies(&[("out", 1)], &[("x", 1), ("y", 0)], source));
    assert!(!satisfies(&[("out", 3)], &[("x", 1), ("y", 2)], source));
    assert!(!satisfies(&[("out", 3)], &[("x", 2), ("y", 1)], source));
}

#[test]
fn mut_bool_annotation_constrains_reassignment() {
    // The annotation holds for every value the variable ever takes.
    let source = "mut flag: Bool = true\nflag = x\nassert_eq(flag + 1, out)";
    assert!(satisfies(&[("out", 2)], &[("x", 1)], source));
    assert!(!satisfies(&[("out", 3)], &[("x", 2)], source));
}

// ============================================================================
// Arrays addressed by emitted name
// ============================================================================

#[test]
fn array_param_supports_loop_indexing() {
    // `arr[i]` inside the function addresses the parameter's own array
    // binding, not a caller array that happens to share the name.
    let source = "fn sum(arr: Field[3]) { mut s = 0\n for i in 0..3 { s = s + arr[i] }\n s }\n\
                  let arr = [c, c, c]\n\
                  let xs = [a, b, c]\n\
                  assert_eq(sum(xs) + arr[0], out)";
    let wit = [("a", 2), ("b", 3), ("c", 5)];
    assert!(satisfies(&[("out", 15)], &wit, source));
    assert!(!satisfies(&[("out", 20)], &wit, source));
}

#[test]
fn shadowing_array_is_indexed_by_its_own_binding() {
    // The inner `arr` shadows the outer one for dynamic indexing and
    // `len()`, and the outer one is intact afterwards.
    let source = "let arr = [a, a]\n\
                  mut inner = 0\n\
                  { let arr = [b, b, b]\n for i in 0..3 { inner = inner + arr[i] } }\n\
                  mut outer = 0\n\
                  for i in 0..2 { outer = outer + arr[i] }\n\
                  assert_eq(inner + outer, out)";
    assert!(satisfies(&[("out", 43)], &[("a", 5), ("b", 11)], source));
    assert!(!satisfies(&[("out", 55)], &[("a", 5), ("b", 11)], source));
}

#[test]
fn array_param_length_is_checked() {
    let source = "fn first(arr: Field[3]) { arr[0] }\nlet xs = [a, b]\nassert_eq(first(xs), out)";
    let err = lower_circuit::<Bn254Fr>(source, &["out"], &["a", "b"])
        .expect_err("a 2-element array must not bind a Field[3] parameter");
    assert!(
        format!("{err}").contains("length mismatch"),
        "should report the length mismatch: {err}"
    );
}

#[test]
fn fn_cannot_mutate_caller_mut_var() {
    let direct =
        "fn bump() { acc = acc + 1\n 0 }\nmut acc = a\nlet _ = bump()\nassert_eq(acc, out)";
    assert!(
        lower_circuit::<Bn254Fr>(direct, &["out"], &["a"]).is_err(),
        "inlined function must not mutate caller `mut` binding"
    );

    let in_loop = "fn bump() { acc = acc + 1\n 0 }\nmut acc = a\nfor i in 0..3 { let _ = bump() }\nassert_eq(acc, out)";
    assert!(
        lower_circuit::<Bn254Fr>(in_loop, &["out"], &["a"]).is_err(),
        "inlined function must not mutate caller `mut` binding inside a loop"
    );
}

#[test]
fn array_passing_and_returning_ignores_shadowing_elem_name() {
    let source = "fn sum2(xs: Field[2]) { xs[0] + xs[1] }\n\
                  fn id2(xs: Field[2]) -> Field[2] { xs }\n\
                  let arr = [a, b]\n\
                  let arr_0 = 999\n\
                  let s = sum2(arr)\n\
                  let copy = id2(arr)\n\
                  assert_eq(s + copy[0] + arr_0, out)";
    let wit = [("a", 5), ("b", 11)];
    assert!(satisfies(&[("out", 5 + 11 + 5 + 999)], &wit, source));
    assert!(!satisfies(&[("out", 999 + 11 + 999 + 999)], &wit, source));
}

#[test]
fn for_loop_carry_survives_nested_block_shadow_and_post_write_shadow() {
    let nested_before = "mut acc = a\n\
                         for i in 0..3 { { let acc = 100\n assert_eq(acc, 100) }\n acc = acc + 1 }\n\
                         assert_eq(acc, out)";
    assert!(satisfies(&[("out", 8)], &[("a", 5)], nested_before));
    assert!(!satisfies(&[("out", 6)], &[("a", 5)], nested_before));

    let shadow_after = "mut acc = a\n\
                        for i in 0..3 { acc = acc + 1\n let acc = 100\n assert_eq(acc, 100) }\n\
                        assert_eq(acc, out)";
    assert!(satisfies(&[("out", 8)], &[("a", 5)], shadow_after));
    assert!(!satisfies(&[("out", 6)], &[("a", 5)], shadow_after));

    let shadow_in_init = "mut acc = a\n\
                          for i in 0..3 { let acc = { acc = acc + 1\n 100 }\n assert_eq(acc, 100) }\n\
                          assert_eq(acc, out)";
    assert!(satisfies(&[("out", 8)], &[("a", 5)], shadow_in_init));
    assert!(!satisfies(&[("out", 6)], &[("a", 5)], shadow_in_init));
}
