//! Lowering soundness, checked end to end: `return` placement, lexical
//! scoping of inlined functions, constant conditions, and element
//! writes to a `mut` array local to a `for` body. Every case pairs an
//! accepted witness with one that must be rejected, and each verdict is
//! the same from the IR evaluator, both R1CS pipelines and Plonkish.

use ir::types::Instruction;
use ir_forge::{OuterScope, OuterScopeEntry, ProveIrCompiler};
use memory::GoldilocksFr;

use super::conditional_mut::program_satisfied;
use super::*;

/// Lower a circuit body with `out` public and the given witnesses
/// (`"v"`, or `"arr[3]"` with values under `arr_0`, ...), then check
/// the assignment.
fn sat(out: u64, decls: &[&str], witness: &[(&str, u64)], source: &str) -> bool {
    let program = lower_circuit::<Bn254Fr>(source, &["out"], decls)
        .unwrap_or_else(|e| panic!("source should lower: {e:?}\n{source}"));
    let mut inputs = vec![("out", out)];
    inputs.extend_from_slice(witness);
    program_satisfied(program, &inputs)
}

/// [`sat`] over the scalar witnesses `v` and `w`.
fn sat_vw(out: u64, v: u64, w: u64, source: &str) -> bool {
    sat(out, &["v", "w"], &[("v", v), ("w", w)], source)
}

/// Check a complete source file (top-level `fn`s and a `circuit`).
fn sat_file(inputs: &[(&str, u64)], source: &str) -> bool {
    let (_, _, program) = lower_self_contained::<Bn254Fr>(source)
        .unwrap_or_else(|e| panic!("source should lower: {e:?}\n{source}"));
    program_satisfied(program, inputs)
}

fn lowers(source: &str) -> bool {
    lower_circuit::<Bn254Fr>(source, &["out"], &["v", "w"]).is_ok()
}

// ============================================================================
// H1: `return`
// ============================================================================

#[test]
fn direct_return_is_the_function_value() {
    let scalar = "fn f(x) { return x + 1 }\nassert_eq(f(v), out)";
    assert!(sat_vw(6, 5, 0, scalar));
    assert!(!sat_vw(5, 5, 0, scalar));

    // Statements after a direct `return` never run.
    let dead = "fn f(x) { return x + 1; assert_eq(x, 0) }\nassert_eq(f(v), out)";
    assert!(sat_vw(6, 5, 0, dead));
    assert!(!sat_vw(5, 5, 0, dead));

    for body in [
        "return [x, x + 1]",
        "[x, x + 1]",
        "let r = [x, x + 1]\n return r",
        "let r = [x, x + 1]\n return r\n assert_eq(x, 0)",
    ] {
        let array = format!(
            "fn g(x) -> Field[2] {{ {body} }}\nlet a = g(v)\nassert_eq(a[0] * 10 + a[1], out)"
        );
        assert!(sat_vw(56, 5, 0, &array), "{body}");
        assert!(!sat_vw(65, 5, 0, &array), "{body}");
    }
}

#[test]
fn nested_return_does_not_compile() {
    // Each of these used to lower with the `return` taken as the value
    // of its block, so `f` returned its trailing expression instead.
    for source in [
        "fn f(x) { if x { return 1 } 2 }\nassert_eq(f(v), out)",
        "fn f(x) { { return 1 } 2 }\nassert_eq(f(v), out)",
        "fn f(x) { for i in 0..3 { { return x } } 7 }\nassert_eq(f(v), out)",
        "fn f(x, c) { for i in 0..3 { if c { return x } } 7 }\nassert_eq(f(v, w), out)",
        "if v { return 5 }\nassert_eq(v, out)",
        "for i in 0..2 { return i }\nassert_eq(v, out)",
    ] {
        assert!(!lowers(source), "{source}");
    }
}

// ============================================================================
// H2: lexical scoping of inlined functions
// ============================================================================

#[test]
fn free_variable_ignores_a_caller_parameter() {
    let source = "let k = 1\nfn f(a) { a + k }\nfn g(k) { f(0) }\nassert_eq(g(v), out)";
    assert!(sat_vw(1, 5, 0, source));
    assert!(!sat_vw(5, 5, 0, source));
}

#[test]
fn free_variable_ignores_a_call_site_block_local() {
    let source = "let k = 1\nfn f(a) { a + k }\nmut r = 0\n\
                  if true { let k = 100\n r = f(v) }\nassert_eq(r, out)";
    assert!(sat_vw(8, 7, 0, source));
    assert!(!sat_vw(107, 7, 0, source));

    // Same through a runtime branch and through a block expression.
    let runtime = "let k = 1\nfn f(a) { a + k }\nmut r = 0\n\
                   if w { let k = 100\n r = f(v) }\nassert_eq(r, out)";
    assert!(sat_vw(8, 7, 1, runtime));
    assert!(sat_vw(0, 7, 0, runtime));
    assert!(!sat_vw(107, 7, 1, runtime));
    let block = "let k = 1\nfn f(a) { a + k }\nlet r = { let k = 100\n f(v) + k }\n\
                 assert_eq(r, out)";
    assert!(sat_vw(108, 7, 0, block));
    assert!(!sat_vw(207, 7, 0, block));
}

#[test]
fn free_variable_ignores_a_call_site_loop_variable() {
    let source = "let i = 10\nfn f(a) { a + i }\nmut acc = 0\n\
                  for i in 0..3 { acc = acc + f(v) }\nassert_eq(acc, out)";
    assert!(sat_vw(45, 5, 0, source));
    assert!(!sat_vw(18, 5, 0, source));
    // Rolled loop: no carry.
    let rolled = "let i = 10\nfn f(a) { a + i }\nfor i in 0..3 { assert_eq(f(v), out) }";
    assert!(sat_vw(15, 5, 0, rolled));
    assert!(!sat_vw(5, 5, 0, rolled));
    // The variable of an enclosing loop, hidden by an inner loop.
    let nested = "mut acc = 0\nfor i in 1..3 { fn f(a) { a * i }\n\
                  for i in 5..7 { acc = acc + f(v) + i } }\nassert_eq(acc, out)";
    // sum over i in {1, 2}, j in {5, 6} of v * i + j
    assert!(sat_vw(2 * (5 + 10) + 2 * 11, 5, 0, nested));
    assert!(!sat_vw(0, 5, 0, nested));
    let nested_rolled = "for i in 1..2 { fn f(a) { a * i }\n\
                         for i in 5..7 { assert_eq(f(v) + i - i, out) } }";
    assert!(sat_vw(5, 5, 0, nested_rolled));
    assert!(!sat_vw(25, 5, 0, nested_rolled));
}

#[test]
fn nested_function_reads_the_enclosing_parameter() {
    let source = "fn outer(k) { fn inner(a) { a + k }\n fn shadow(k) { inner(0) }\n shadow(99) }\n\
                  assert_eq(outer(v), out)";
    assert!(sat_vw(5, 5, 0, source));
    assert!(!sat_vw(99, 5, 0, source));
    // Each call of `outer` closes over its own argument.
    let twice = "fn outer(k) { fn inner(a) { a + k }\n inner(1) }\n\
                 assert_eq(outer(v) * 100 + outer(w), out)";
    assert!(sat_vw(609, 5, 8, twice));
    assert!(!sat_vw(606, 5, 8, twice));
}

#[test]
fn array_returning_function_is_lexically_scoped() {
    let source = "let k = 1\nfn mk() -> Field[2] { [k, k + 1] }\n\
                  fn g(k) { let a = mk()\n a[0] * 10 + a[1] + k }\nassert_eq(g(v), out)";
    assert!(sat_vw(17, 5, 0, source));
    assert!(!sat_vw(61, 5, 0, source));

    // A closed-over array is read where it was declared too.
    let array =
        "let t = [v, w]\nfn first() { t[0] }\nfn g(x) { let t = [x, x]\n first() + t[1] }\n\
                 assert_eq(g(100), out)";
    assert!(sat_vw(105, 5, 7, array));
    assert!(!sat_vw(200, 5, 7, array));
}

#[test]
fn closed_over_mut_is_read_at_call_time() {
    // The function sees the variable, not a copy of its value: same as
    // the VM, where `mut k = 1; fn f() { k }; k = 2; f()` is 2.
    let source = "mut k = 1\nfn f() { k }\nk = k + v\nassert_eq(f(), out)";
    assert!(sat_vw(6, 5, 0, source));
    assert!(!sat_vw(1, 5, 0, source));

    // ... also when the call site shadows the name,
    let shadowed = "mut k = 1\nfn f() { k }\nk = k + v\nfn g(k) { f() * 100 + k }\n\
                    assert_eq(g(w), out)";
    assert!(sat_vw(607, 5, 7, shadowed));
    assert!(!sat_vw(707, 5, 7, shadowed));
    assert!(!sat_vw(107, 5, 7, shadowed));

    // ... when it is reached through a function declared before it,
    let indirect = "fn g() { f() }\nmut k = 1\nfn f() { k }\nk = k + v\nassert_eq(g(), out)";
    assert!(sat_vw(6, 5, 0, indirect));
    assert!(!sat_vw(1, 5, 0, indirect));

    // ... and inside a branch that updated it.
    let branch = "mut k = 1\nfn f() { k }\nmut r = 0\nif w { k = k + v\n r = f() }\n\
                  assert_eq(r * 100 + f(), out)";
    assert!(sat_vw(606, 5, 1, branch));
    assert!(sat_vw(1, 5, 0, branch));
    assert!(!sat_vw(601, 5, 1, branch));

    // A later redeclaration is a different variable.
    let redeclared = "mut k = 1\nfn f() { k }\nlet k = v\nassert_eq(f() * 100 + k, out)";
    assert!(sat_vw(105, 5, 0, redeclared));
    assert!(!sat_vw(505, 5, 0, redeclared));

    // Element writes to a closed-over array are visible as well.
    let array = "mut t = [1, 2]\nfn f() { t[0] * 10 + t[1] }\nt[0] = v\n\
                 if w { t[1] = 9 }\nassert_eq(f(), out)";
    assert!(sat_vw(59, 5, 1, array));
    assert!(sat_vw(52, 5, 0, array));
    assert!(!sat_vw(12, 5, 0, array));
}

#[test]
fn function_names_are_lexically_scoped() {
    let source = "fn h() { 1 }\nfn f() { h() }\nmut r = 0\n\
                  if true { fn h() { 2 }\n r = f() * 10 + h() }\nassert_eq(r + v, out)";
    assert!(sat_vw(17, 5, 0, source));
    assert!(!sat_vw(27, 5, 0, source));

    // Inside another inlined body that declares its own `h`.
    let nested = "fn h() { 1 }\nfn f() { h() }\nfn g() { fn h() { 2 }\n f() * 10 + h() }\n\
                  assert_eq(g() + v, out)";
    assert!(sat_vw(17, 5, 0, nested));
    assert!(!sat_vw(27, 5, 0, nested));

    // Forward references between sibling functions keep working.
    let forward = "fn a() { b() }\nfn b() { 7 }\nassert_eq(a() + v, out)";
    assert!(sat_vw(12, 5, 0, forward));
    assert!(!sat_vw(5, 5, 0, forward));
}

#[test]
fn top_level_function_is_lexically_scoped() {
    let source = "fn f(a) { a + 1 }\nfn g(k) { f(k) * 2 }\n\
                  circuit c(out: Public, v: Witness) { let a = 50\n assert_eq(g(v) + a, out) }";
    assert!(sat_file(&[("out", 62), ("v", 5)], source));
    assert!(!sat_file(&[("out", 63), ("v", 5)], source));
}

/// A function that reads a host capture keeps reading it when a caller
/// shadows the name with a parameter.
#[test]
fn captured_variable_ignores_a_caller_parameter() {
    let source = "public out\nwitness v\nfn f(a) { a + k }\nfn g(k) { f(0) * 100 + k }\n\
                  assert_eq(g(v), out)";
    let outer = OuterScope {
        values: [("k".to_string(), OuterScopeEntry::Scalar)].into(),
        ..Default::default()
    };
    let prove_ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer)
        .expect("prove block should compile");
    let run = |out: u64| {
        let captures: HashMap<String, FieldElement> =
            [("k".to_string(), FieldElement::from_u64(3))].into();
        let program = prove_ir
            .instantiate::<Bn254Fr>(&captures, None)
            .expect("prove block should instantiate");
        program_satisfied(program, &[("out", out), ("v", 5), ("k", 3)])
    };
    assert!(run(305));
    assert!(!run(505));
}

// ============================================================================
// M1(a): constant conditions
// ============================================================================

fn sat_x(x: u64, source: &str) -> bool {
    sat(
        1,
        &["x"],
        &[("x", x)],
        &format!("{source}\nassert_eq(out, 1)"),
    )
}

#[test]
fn constant_false_condition_skips_its_branch() {
    for cond in [
        "false",
        "0 == 1",
        "1 != 1",
        "1 < 0",
        "1 <= 0",
        "0 > 1",
        "2 >= 5",
        "true && false",
        "false || false",
        "1 + 1 == 3",
        "!(0 == 0)",
        "(0 == 0) && (1 < 0)",
    ] {
        // 100 does not fit in 4 bits: the check must not be emitted.
        assert!(
            sat_x(100, &format!("if {cond} {{ range_check(x, 4) }}")),
            "{cond}"
        );
        assert!(
            sat_x(100, &format!("if {cond} {{ assert_eq(x, 1) }}")),
            "{cond}"
        );
        // An unsatisfiable check in the untaken branch is harmless.
        assert!(
            sat_x(100, &format!("if {cond} {{ range_check(2, 1) }}")),
            "{cond}"
        );
        assert!(
            sat_x(0, &format!("let r = if {cond} {{ 1 / x }} else {{ 0 }}")),
            "{cond}"
        );
    }
}

#[test]
fn constant_true_condition_keeps_its_branch() {
    for cond in [
        "true",
        "0 == 0",
        "0 != 1",
        "0 < 1",
        "1 <= 1",
        "1 > 0",
        "5 >= 2",
        "true && true",
        "false || true",
        "1 + 1 == 2",
    ] {
        let source = format!("if {cond} {{ range_check(x, 4) }}");
        assert!(sat_x(5, &source), "{cond}");
        assert!(!sat_x(100, &source), "{cond}");
        // ... and its `else` is the skipped one.
        let source = format!("if {cond} {{ }} else {{ range_check(x, 4) }}");
        assert!(sat_x(100, &source), "{cond}");
    }
}

#[test]
fn condition_on_a_loop_index_selects_per_iteration() {
    let sat_arr = |arr: [u64; 3], source: &str| {
        sat(
            1,
            &["arr[3]"],
            &[("arr_0", arr[0]), ("arr_1", arr[1]), ("arr_2", arr[2])],
            &format!("{source}\nassert_eq(out, 1)"),
        )
    };
    for source in [
        "for i in 0..3 { if i == 1 { range_check(arr[i], 4) } }",
        "for i in 0..3 { let hit = i == 1\n if hit { range_check(arr[i], 4) } }",
        "for i in 0..3 { if i != 1 { } else { range_check(arr[i], 4) } }",
        "for i in 0..3 { if i > 0 && i < 2 { range_check(arr[i], 4) } }",
        "for i in 0..3 { let _r = if i == 1 { range_check(arr[i], 4) } else { 0 } }",
        "for j in 0..1 { for i in 0..3 { if i == 1 { range_check(arr[i + j], 4) } } }",
        "fn chk(a, k) { if k == 1 { range_check(a, 4) } }\nfor i in 0..3 { chk(arr[i], i) }",
    ] {
        assert!(sat_arr([100, 5, 200], source), "{source}");
        assert!(!sat_arr([100, 99, 200], source), "{source}");
    }
}

#[test]
fn non_boolean_constants_are_still_rejected() {
    // Never satisfiable: the boolean check on `2` survives the folding.
    for source in [
        "let b = 2 && 0",
        "let b = 0 && 2",
        "let b = 2 || 1",
        "let b = 1 || 2",
        "let b = !2",
        "if 2 { assert_eq(x, 1) }",
        "if 2 { }",
        "let r = if 2 { 1 } else { 0 }",
        "if 1 + 1 { range_check(x, 4) }",
    ] {
        assert!(!sat_x(1, source), "{source}");
    }
}

/// `<` constrains both operands to `modulus_bits - 2` bits. A constant
/// outside that range must not be folded away: the comparison stays in
/// the program and the constraint system rejects it.
#[test]
fn out_of_range_constant_comparison_is_not_folded() {
    fn is_lt_count<F: memory::FieldBackend>(program: &ir::types::IrProgram<F>) -> usize {
        program
            .instructions
            .iter()
            .filter(|i| matches!(i, Instruction::IsLt { .. }))
            .count()
    }
    // `0 - 1` is `p - 1`.
    for source in [
        "if 0 - 1 < 0 { range_check(x, 4) }",
        "if 0 < 0 - 1 { range_check(x, 4) }",
        "if 0 - 1 >= 0 { range_check(x, 4) }",
        "if 0 - 1 <= 0 - 1 { range_check(x, 4) }",
    ] {
        let source = format!("{source}\nassert_eq(out, 1)");
        let bn = lower_circuit::<Bn254Fr>(&source, &["out"], &["x"]).unwrap();
        assert_eq!(is_lt_count(&bn), 1, "{source}");
        let gl = lower_circuit::<GoldilocksFr>(&source, &["out"], &["x"]).unwrap();
        assert_eq!(is_lt_count(&gl), 1, "{source}");

        // Rejected by the constraint system for every witness.
        for x in [5, 100] {
            let inputs: HashMap<String, FieldElement> = [
                ("out".to_string(), FieldElement::from_u64(1)),
                ("x".to_string(), FieldElement::from_u64(x)),
            ]
            .into();
            let mut compiler = R1CSCompiler::<Bn254Fr>::new();
            compiler.compile_ir(&bn).expect("R1CS compile");
            let accepted = match WitnessGenerator::from_compiler(&compiler).generate(&inputs) {
                Ok(w) => compiler.cs.verify(&w).is_ok(),
                Err(_) => false,
            };
            assert!(!accepted, "{source} with x = {x}");
        }
    }

    // In range on BN254 (252 bits) but not on Goldilocks (62 bits).
    let source = "if 4611686018427387904 < 0 { range_check(x, 4) }\nassert_eq(out, 1)";
    let bn = lower_circuit::<Bn254Fr>(source, &["out"], &["x"]).unwrap();
    assert_eq!(is_lt_count(&bn), 0);
    let gl = lower_circuit::<GoldilocksFr>(source, &["out"], &["x"]).unwrap();
    assert_eq!(is_lt_count(&gl), 1);
    // The largest in-range Goldilocks constant still folds.
    let source = "if 4611686018427387903 < 0 { range_check(x, 4) }\nassert_eq(out, 1)";
    let gl = lower_circuit::<GoldilocksFr>(source, &["out"], &["x"]).unwrap();
    assert_eq!(is_lt_count(&gl), 0);
}

// ============================================================================
// M2: element writes to a `mut` array local to a `for` body
// ============================================================================

#[test]
fn body_local_array_write_at_the_loop_index() {
    let source = "for i in 0..2 { mut t = [v, v]\n t[i] = w\n assert_eq(t[0] + t[1], out) }";
    assert!(sat_vw(12, 5, 7, source));
    assert!(!sat_vw(13, 5, 7, source));
    assert!(!sat_vw(10, 5, 7, source));
    // `v == w` was the only assignment the old lowering accepted.
    assert!(sat_vw(10, 5, 5, source));
}

#[test]
fn body_local_array_write_inside_an_inlined_function() {
    let source = "fn f(a, b, k) { mut t = [a, a]; t[k] = b; t[0] + t[1] }\n\
                  circuit c(out: Public, v: Witness, w: Witness) {\n\
                      for i in 0..2 { assert_eq(f(v, w, i), out) }\n\
                  }";
    assert!(sat_file(&[("out", 12), ("v", 5), ("w", 7)], source));
    assert!(!sat_file(&[("out", 13), ("v", 5), ("w", 7)], source));

    // A function declared in the loop body itself.
    let local = "for i in 0..2 { fn f(a, b, k) { mut t = [a, a]\n t[k] = b\n t[0] + t[1] }\n\
                 assert_eq(f(v, w, i), out) }";
    assert!(sat_vw(12, 5, 7, local));
    assert!(!sat_vw(13, 5, 7, local));

    // Position-dependent result: the write must land on slot `i`.
    let weighted =
        "fn f(a, b, k) { mut t = [a, a, a]\n t[k] = b\n t[0] + t[1] * 10 + t[2] * 100 }\n\
                    mut acc = 0\nfor i in 0..3 { acc = acc + f(v, w, i) }\nassert_eq(acc, out)";
    // 3 * 111 * v + (1 + 10 + 100) * (w - v)
    assert!(sat_vw(333 * 5 + 111 * 2, 5, 7, weighted));
    assert!(!sat_vw(333 * 5, 5, 7, weighted));
}

#[test]
fn body_local_bool_array_write() {
    let source = "for i in 0..2 { mut t: Bool[2] = [false, false]\n t[i] = v == w\n\
                  assert_eq(t[0] + t[1], out) }";
    assert!(sat_vw(1, 5, 5, source));
    assert!(sat_vw(0, 5, 7, source));
    assert!(!sat_vw(2, 5, 5, source));
    assert!(!sat_vw(1, 5, 7, source));
}

#[test]
fn body_local_array_write_in_nested_loops() {
    // Written at the inner index.
    let inner = "for i in 0..2 { mut t = [v, v]\n for j in 0..2 { t[j] = w + j }\n\
                 assert_eq(t[0] * 10 + t[1], out) }";
    assert!(sat_vw(78, 5, 7, inner));
    assert!(!sat_vw(55, 5, 7, inner));

    // Written at the outer index from inside the inner loop.
    let outer = "mut acc = 0\nfor i in 0..2 { mut t = [v, v]\n for j in 0..2 { t[i] = w + j }\n\
                 acc = acc + t[0] * 10 + t[1] }\nassert_eq(acc, out)";
    // i = 0: [w + 1, v] -> 85; i = 1: [v, w + 1] -> 58
    assert!(sat_vw(143, 5, 7, outer));
    assert!(!sat_vw(110, 5, 7, outer));

    // Declared in the inner body, written at either index.
    let both = "for i in 0..2 { for j in 0..2 { mut t = [v, v]\n t[i] = w\n t[j] = w\n\
                assert_eq(t[i] + t[j], out) } }";
    assert!(sat_vw(14, 5, 7, both));
    assert!(!sat_vw(12, 5, 7, both));
}

#[test]
fn body_local_array_write_at_a_literal_index() {
    let source =
        "for i in 0..2 { mut t = [v, v]\n t[0] = w + i\n assert_eq(t[1] + t[0] - i, out) }";
    assert!(sat_vw(12, 5, 7, source));
    assert!(!sat_vw(10, 5, 7, source));
}

#[test]
fn body_local_array_write_needs_a_static_bound() {
    let source = "public out\nwitness v\nwitness w\n\
                  for i in 0..n { mut t = [v, v]\n t[i] = w\n assert_eq(t[0] + t[1], out) }";
    let outer = OuterScope {
        values: [("n".to_string(), OuterScopeEntry::Scalar)].into(),
        ..Default::default()
    };
    let err = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer).unwrap_err();
    assert!(
        err.to_string()
            .contains("requires a statically-known bound"),
        "{err}"
    );
}

// ============================================================================
// L2: the IR evaluator rejects what the `int_div` / `int_mod` gadgets reject
// ============================================================================

#[test]
fn int_divmod_verdicts_agree_across_backends() {
    // (dividend, divisor, accepted) at max_bits = 4. `program_satisfied`
    // asserts the evaluator, both R1CS pipelines and Plonkish agree.
    let cases = [
        (10, 3, true),
        (200, 15, true), // wide dividend; q = 13, r = 5
        (10, 16, true),  // divisor of 2^4: 16 - 10 - 1 fits
        (10, 0, false),  // zero divisor
        (0, 0, false),
        (48, 3, false),  // quotient 16
        (20, 33, false), // remainder 20
        (3, 40, false),  // 40 - 3 - 1 = 36
    ];
    for builtin in ["int_div", "int_mod"] {
        let source = format!("let q = {builtin}(v, w, 4)\nassert_eq(out, 1)");
        for (a, b, accepted) in cases {
            assert_eq!(sat_vw(1, a, b, &source), accepted, "{builtin}({a}, {b}, 4)");
        }
    }
    let q = "assert_eq(int_div(v, w, 4), out)";
    assert!(sat_vw(13, 200, 15, q));
    assert!(!sat_vw(12, 200, 15, q));
    let r = "assert_eq(int_mod(v, w, 4), out)";
    assert!(sat_vw(5, 200, 15, r));
    assert!(!sat_vw(6, 200, 15, r));
}

// ============================================================================
// H2: a closed-over `mut` redeclared in its own scope
// ============================================================================

#[test]
fn closed_over_mut_survives_a_same_scope_redeclaration() {
    // The update made before `let k` is the one `f` reads: the new `k`
    // is a different variable, the old one keeps its last value.
    let top = "mut k = 1\nfn f() { k }\nk = k + v\nlet k = 99\nassert_eq(f() * 100 + k, out)";
    assert!(sat_vw(699, 5, 0, top));
    assert!(!sat_vw(199, 5, 0, top));
    assert!(!sat_vw(9999, 5, 0, top));

    // Same inside a function body.
    let inner =
        "fn outer(x) { mut k = 1\n fn f() { k }\n k = k + x\n let k = 99\n f() * 100 + k }\n\
                 assert_eq(outer(v), out)";
    assert!(sat_vw(699, 5, 0, inner));
    assert!(!sat_vw(199, 5, 0, inner));

    // Redeclared as `mut` and reassigned: `f` still reads the first one.
    let again = "mut k = 1\nfn f() { k }\nk = k + v\nmut k = 99\nk = 100\n\
                 assert_eq(f() * 1000 + k, out)";
    assert!(sat_vw(6100, 5, 0, again));
    assert!(!sat_vw(100_100, 5, 0, again));
    assert!(!sat_vw(1100, 5, 0, again));

    let again_inner = "fn outer(x) { mut k = 1\n fn f() { k }\n k = k + x\n mut k = 99\n k = 100\n\
                       f() * 1000 + k }\nassert_eq(outer(v), out)";
    assert!(sat_vw(6100, 5, 0, again_inner));
    assert!(!sat_vw(100_100, 5, 0, again_inner));
}

#[test]
fn closed_over_mut_array_survives_a_same_scope_redeclaration() {
    // The branch write is merged into a new version of `arr`; `f` must
    // read that version, not the one it was declared next to.
    let merged = "mut arr = [1, 2]\nfn f() { arr[0] }\nif w { arr[0] = 5 }\nlet arr = [9, 9]\n\
                  assert_eq(f() * 10 + arr[0] + v, out)";
    assert!(sat_vw(59, 0, 1, merged));
    assert!(sat_vw(19, 0, 0, merged));
    assert!(!sat_vw(19, 0, 1, merged));
    assert!(!sat_vw(59, 0, 0, merged));

    let inner = "fn outer(c) { mut arr = [1, 2]\n fn f() { arr[0] }\n if c { arr[0] = 5 }\n\
                 let arr = [9, 9]\n f() * 10 + arr[0] }\nassert_eq(outer(w) + v, out)";
    assert!(sat_vw(59, 0, 1, inner));
    assert!(sat_vw(19, 0, 0, inner));
    assert!(!sat_vw(19, 0, 1, inner));

    // Redeclared as `mut` and written again.
    let again = "mut arr = [1, 2]\nfn f() { arr[0] }\nif w { arr[0] = v }\nmut arr = [9, 9]\n\
                 arr[0] = 100\nassert_eq(f() * 1000 + arr[0], out)";
    assert!(sat_vw(5100, 5, 1, again));
    assert!(sat_vw(1100, 5, 0, again));
    assert!(!sat_vw(100_100, 5, 1, again));
    assert!(!sat_vw(1100, 5, 1, again));
}

#[test]
fn closed_over_mut_redeclared_inside_a_branch() {
    // Inside `then`, `f` reads the branch's update even after the
    // branch redeclares the name; `else` starts from the pre-`if`
    // value; after the `if`, `f` reads the merged one.
    let source = "mut k = 1\nfn f() { k }\n\
                  if w { k = 2\n let k = 99\n assert_eq(f(), 2) } else { assert_eq(f(), 1) }\n\
                  assert_eq(f() + v, out)";
    assert!(sat_vw(7, 5, 1, source));
    assert!(sat_vw(6, 5, 0, source));
    assert!(!sat_vw(6, 5, 1, source));
    assert!(!sat_vw(7, 5, 0, source));

    // An update made in a nested block outlives the block, and a later
    // redeclaration next to the function does not hide it.
    let nested = "mut k = 1\nfn f() { k }\nif w { k = k + v\n let k = 50 }\nlet k = 7\n\
                  assert_eq(f() * 100 + k, out)";
    assert!(sat_vw(607, 5, 1, nested));
    assert!(sat_vw(107, 5, 0, nested));
    assert!(!sat_vw(107, 5, 1, nested));
    assert!(!sat_vw(5007, 5, 1, nested));
}

// ============================================================================
// H2: a `fn` declared directly in a circuit / prove body
// ============================================================================

const SHADOWED_OUTER_FN: &str = "fn h() { 1 }\nfn f() { h() }\n\
     circuit c(out: Public, v: Witness) { fn h() { 2 }\n assert_eq(f() * 10 + h() + v, out) }";

#[test]
fn circuit_level_function_does_not_replace_an_outer_one() {
    // `f` was declared next to the outer `h` and keeps calling it; the
    // circuit's own `h` is what the circuit body calls.
    assert!(sat_file(&[("out", 17), ("v", 5)], SHADOWED_OUTER_FN));
    assert!(!sat_file(&[("out", 27), ("v", 5)], SHADOWED_OUTER_FN));
    assert!(!sat_file(&[("out", 16), ("v", 5)], SHADOWED_OUTER_FN));
}

#[test]
fn prove_level_function_does_not_replace_an_outer_one() {
    let (outer_fns, errors) = achronyme_parser::parse_program("fn h() { 1 }\nfn f() { h() }");
    assert!(errors.is_empty(), "{errors:?}");
    let outer = OuterScope {
        functions: outer_fns.stmts,
        ..Default::default()
    };
    let run = |out: u64, source: &str| {
        let prove_ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer)
            .expect("prove block should compile");
        let program = prove_ir
            .instantiate::<Bn254Fr>(&HashMap::new(), None)
            .expect("prove block should instantiate");
        program_satisfied(program, &[("out", out), ("v", 5)])
    };
    let source = "public out\nwitness v\nfn h() { 2 }\n\
                  assert_eq(f(), 1)\nassert_eq(h(), 2)\nassert_eq(f() * 10 + h() + v, out)";
    assert!(run(17, source));
    assert!(!run(27, source));

    // Declared after the first call: the outer one until then.
    let late = "public out\nwitness v\nlet before = h()\nfn h() { 2 }\n\
                assert_eq(before * 100 + f() * 10 + h() + v, out)";
    assert!(run(117, late));
    assert!(!run(217, late));
    assert!(!run(127, late));
}

// ============================================================================
// H2: block-local functions under annotation-driven dispatch
// ============================================================================

/// Lower a circuit file that imports `mod_b.ach` from its own directory
/// — the resolver state is built, so calls dispatch by annotation.
fn sat_with_module(module: &str, inputs: &[(&str, u64)], source: &str) -> bool {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("mod_b.ach"), module).expect("write module");
    let (_, _, program) = ir_forge::test_utils::lower_self_contained_with_base::<Bn254Fr>(
        source,
        dir.path().to_path_buf(),
    )
    .unwrap_or_else(|e| panic!("source should lower: {e:?}\n{source}"));
    program_satisfied(program, inputs)
}

const MOD_B: &str = "export fn h() { 1 }\n\
     export fn other() { h() }\n\
     export fn entry() { mut r = 0\n if true { fn h() { 2 }\n r = h() }\n r }\n\
     export fn entry_other() { mut r = 0\n if true { fn h() { 2 }\n r = other() * 10 + h() }\n r }\n\
     export fn nested() { fn h() { 3 }\n fn inner() { h() }\n mut r = 0\n\
         if true { fn h() { 4 }\n r = inner() * 10 + h() }\n r }";

#[test]
fn block_local_function_shadows_a_module_function_inside_the_module() {
    // `entry` declares its own `h` in a block and calls it there.
    let entry = "import \"./mod_b.ach\" as m\n\
                 circuit c(out: Public, v: Witness) { assert_eq(m::entry() + v, out) }";
    assert!(sat_with_module(MOD_B, &[("out", 7), ("v", 5)], entry));
    assert!(!sat_with_module(MOD_B, &[("out", 6), ("v", 5)], entry));

    // `other` was declared next to the module's `h`: a block-local `h`
    // at its call site is invisible to it.
    let other = "import \"./mod_b.ach\" as m\n\
                 circuit c(out: Public, v: Witness) {\n\
                     assert_eq(m::other() * 100 + m::entry_other() + v, out)\n\
                 }";
    assert!(sat_with_module(MOD_B, &[("out", 117), ("v", 5)], other));
    assert!(!sat_with_module(MOD_B, &[("out", 127), ("v", 5)], other));
    assert!(!sat_with_module(MOD_B, &[("out", 217), ("v", 5)], other));

    // A local function calls the `h` of its own scope, not a deeper one
    // declared at its call site — and neither is the module's.
    let nested = "import \"./mod_b.ach\" as m\n\
                  circuit c(out: Public, v: Witness) { assert_eq(m::nested() + v, out) }";
    assert!(sat_with_module(MOD_B, &[("out", 39), ("v", 5)], nested));
    assert!(!sat_with_module(MOD_B, &[("out", 49), ("v", 5)], nested));
    assert!(!sat_with_module(MOD_B, &[("out", 19), ("v", 5)], nested));
}

#[test]
fn block_local_function_shadows_an_imported_one_in_the_circuit() {
    // Selective + namespace import of the same module: the bare `h` in
    // the block is the block's, `m::h` and `m::other` stay the module's.
    let both = "import \"./mod_b.ach\" as m\nimport { h } from \"./mod_b.ach\"\n\
                circuit c(out: Public, v: Witness) {\n\
                    let before = h()\n\
                    if true { fn h() { 2 }\n\
                        assert_eq(before * 1000 + h() * 100 + m::h() * 10 + m::other() + v, out) }\n\
                    assert_eq(h(), 1)\n\
                }";
    assert!(sat_with_module(MOD_B, &[("out", 1216), ("v", 5)], both));
    assert!(!sat_with_module(MOD_B, &[("out", 1116), ("v", 5)], both));
    assert!(!sat_with_module(MOD_B, &[("out", 1226), ("v", 5)], both));
    assert!(!sat_with_module(MOD_B, &[("out", 1217), ("v", 5)], both));

    // Shadowed at circuit level and again one block deeper.
    let levels = "import \"./mod_b.ach\" as m\nimport { h } from \"./mod_b.ach\"\n\
                  circuit c(out: Public, v: Witness) {\n\
                      fn h() { 2 }\n\
                      mut r = 0\n\
                      if true { fn h() { 3 }\n r = h() }\n\
                      assert_eq(r * 100 + h() * 10 + m::other() + v, out)\n\
                  }";
    assert!(sat_with_module(MOD_B, &[("out", 326), ("v", 5)], levels));
    assert!(!sat_with_module(MOD_B, &[("out", 327), ("v", 5)], levels));
    assert!(!sat_with_module(MOD_B, &[("out", 316), ("v", 5)], levels));
    assert!(!sat_with_module(MOD_B, &[("out", 226), ("v", 5)], levels));

    // Namespace import alone: a bare local `h` next to qualified calls.
    let namespace = "import \"./mod_b.ach\" as m\n\
                     circuit c(out: Public, v: Witness) {\n\
                         if true { fn h() { 2 }\n assert_eq(h() * 10 + m::h() + v, out) }\n\
                     }";
    assert!(sat_with_module(MOD_B, &[("out", 26), ("v", 5)], namespace));
    assert!(!sat_with_module(MOD_B, &[("out", 16), ("v", 5)], namespace));
    assert!(!sat_with_module(MOD_B, &[("out", 27), ("v", 5)], namespace));
}

#[test]
fn root_function_is_not_replaced_by_a_circuit_level_one_with_resolver_state() {
    // Same file as the legacy-path test above, lowered with a source
    // path so the resolver state is active.
    assert!(sat_with_module(
        MOD_B,
        &[("out", 17), ("v", 5)],
        SHADOWED_OUTER_FN
    ));
    assert!(!sat_with_module(
        MOD_B,
        &[("out", 27), ("v", 5)],
        SHADOWED_OUTER_FN
    ));
}

// ============================================================================
// H2: an input declared after a loop that used its name
// ============================================================================

/// Lower a prove block (inputs declared in the source, in order) and
/// check the assignment. `None` when it does not lower or instantiate.
fn prove_sat(source: &str, captures: &[(&str, u64)], inputs: &[(&str, u64)]) -> Option<bool> {
    let outer = OuterScope {
        values: captures
            .iter()
            .map(|(n, _)| (n.to_string(), OuterScopeEntry::Scalar))
            .collect(),
        ..Default::default()
    };
    let prove_ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer).ok()?;
    let capture_values: HashMap<String, FieldElement> = captures
        .iter()
        .map(|(n, v)| (n.to_string(), FieldElement::from_u64(*v)))
        .collect();
    let program = prove_ir
        .instantiate::<Bn254Fr>(&capture_values, None)
        .ok()?;
    let mut all = inputs.to_vec();
    all.extend_from_slice(captures);
    Some(program_satisfied(program, &all))
}

#[test]
fn late_input_is_not_aliased_by_a_later_loop_variable() {
    // `f` reads the witness `i`, also when called from a loop whose
    // variable has the same name.
    let reads = "public out\nfor i in 0..2 { assert_eq(i, i) }\nwitness i: Bool\nfn f() { i }\n\
                 for i in 0..2 { let b: Bool = i\n assert_eq(f() * 10 + b, out + i) }";
    assert_eq!(prove_sat(reads, &[], &[("out", 10), ("i", 1)]), Some(true));
    assert_eq!(prove_sat(reads, &[], &[("out", 0), ("i", 0)]), Some(true));
    assert_eq!(prove_sat(reads, &[], &[("out", 0), ("i", 1)]), Some(false));
    assert_eq!(prove_sat(reads, &[], &[("out", 10), ("i", 0)]), Some(false));

    // The loop variable does not inherit the witness's `Bool`: at
    // `i == 2` the annotation on `b` cannot hold, whatever the inputs.
    let typed = "public out\nfor i in 0..2 { assert_eq(i, i) }\nwitness i: Bool\nfn f() { i }\n\
                 for i in 0..3 { let b: Bool = i\n assert_eq(f() + b, out + i) }";
    for (out, i) in [(0, 0), (1, 1), (0, 1), (1, 0), (2, 1)] {
        assert_ne!(
            prove_sat(typed, &[], &[("out", out), ("i", i)]),
            Some(true),
            "out = {out}, i = {i}"
        );
    }
    // ... while the same loop without the annotation is fine.
    let untyped = "public out\nfor i in 0..2 { assert_eq(i, i) }\nwitness i: Bool\nfn f() { i }\n\
                   for i in 0..3 { let b = i\n assert_eq(f() + b, out + i) }";
    assert_eq!(prove_sat(untyped, &[], &[("out", 1), ("i", 1)]), Some(true));
    assert_eq!(
        prove_sat(untyped, &[], &[("out", 0), ("i", 1)]),
        Some(false)
    );

    // Array inputs: the element names are taken back too.
    let array = "public out\nfor a_0 in 0..2 { assert_eq(a_0, a_0) }\nwitness a[2]\n\
                 fn f() { a[0] }\nfor a_0 in 0..2 { assert_eq(f() + a[1], out) }";
    assert_eq!(
        prove_sat(array, &[], &[("out", 12), ("a_0", 5), ("a_1", 7)]),
        Some(true)
    );
    assert_eq!(
        prove_sat(array, &[], &[("out", 8), ("a_0", 5), ("a_1", 7)]),
        Some(false)
    );
}

// ============================================================================
// M2: which element writes keep an enclosing loop from staying rolled
// ============================================================================

const NESTED_WRITE: &str = "public out\nwitness v\nwitness w\n\
     for i0 in 0..BOUND { for i1 in 0..2 { mut t = [v, v]\n t[INDEX] = w\n\
     assert_eq(t[0] * 10 + t[1], out + i0 - i0) } }";

fn nested_write(bound: &str, index: &str) -> String {
    NESTED_WRITE.replace("BOUND", bound).replace("INDEX", index)
}

#[test]
fn write_at_an_unrolled_inner_index_keeps_a_dynamic_outer_loop() {
    // Once the inner loop is unrolled `i1` is a constant: nothing asks
    // for the outer loop to be unrolled, so a dynamic bound is fine.
    let source = "public out\nwitness v\nwitness w\n\
                  for i0 in 0..n { for i1 in 0..2 { mut t = [v, v]\n t[i1] = w\n\
                  assert_eq(t[0] + t[1], out) } }";
    let inputs = |out| [("out", out), ("v", 5), ("w", 7)];
    assert_eq!(prove_sat(source, &[("n", 3)], &inputs(12)), Some(true));
    assert_eq!(prove_sat(source, &[("n", 3)], &inputs(10)), Some(false));
    assert_eq!(prove_sat(source, &[("n", 3)], &inputs(14)), Some(false));

    // Arithmetic over the unrolled index is a constant as well.
    let offset = "public out\nwitness v\nwitness w\n\
                  for i0 in 0..n { for i1 in 0..2 { mut t = [v, v, v]\n t[i1 + 1] = w\n\
                  assert_eq(t[0] + t[1] + t[2], out) } }";
    assert_eq!(prove_sat(offset, &[("n", 2)], &inputs(17)), Some(true));
    assert_eq!(prove_sat(offset, &[("n", 2)], &inputs(15)), Some(false));
}

#[test]
fn write_at_a_dynamic_outer_index_is_still_rejected() {
    let outer = OuterScope {
        values: [("n".to_string(), OuterScopeEntry::Scalar)].into(),
        ..Default::default()
    };
    for index in ["i0", "i0 + i1", "i1 * i0"] {
        let source = nested_write("n", index);
        let err = ProveIrCompiler::<Bn254Fr>::compile_prove_block(&source, &outer).unwrap_err();
        assert!(
            err.to_string()
                .contains("requires a statically-known bound"),
            "{index}: {err}"
        );
    }
}

#[test]
fn write_at_a_literal_outer_index_unrolls_and_lands_on_the_slot() {
    // out is the same in every iteration only if v == w; pick the
    // slot-dependent weights apart per index instead.
    let inputs = |out| [("out", out), ("v", 7), ("w", 7)];
    for index in ["i0", "i1", "i0 * i1", "1 - i0"] {
        let source = nested_write("2", index);
        assert_eq!(prove_sat(&source, &[], &inputs(77)), Some(true), "{index}");
        assert_eq!(prove_sat(&source, &[], &inputs(70)), Some(false), "{index}");
    }

    // Position-dependent: the write must land on slot `i0`.
    let weighted = "public out\nwitness v\nwitness w\nmut acc = 0\n\
                    for i0 in 0..2 { for i1 in 0..2 { mut t = [v, v]\n t[i0] = w\n\
                    acc = acc + t[0] * 10 + t[1] } }\nassert_eq(acc, out)";
    // i0 = 0: [w, v] -> 75, twice; i0 = 1: [v, w] -> 57, twice.
    let inputs = |out| [("out", out), ("v", 5), ("w", 7)];
    assert_eq!(prove_sat(weighted, &[], &inputs(264)), Some(true));
    assert_eq!(prove_sat(weighted, &[], &inputs(220)), Some(false));
    assert_eq!(prove_sat(weighted, &[], &inputs(300)), Some(false));

    // Same without a carry, so the outer loop is unrolled only because
    // of the write: each (i0, i1) pins its own `out` digit.
    let pinned = "public out\nwitness v\nwitness w\n\
                  for i0 in 0..2 { for i1 in 0..2 { mut t = [v, v]\n t[i0] = w\n\
                  assert_eq(t[i0] * 10 + t[1 - i0], out) } }";
    assert_eq!(prove_sat(pinned, &[], &inputs(75)), Some(true));
    assert_eq!(prove_sat(pinned, &[], &inputs(57)), Some(false));
}

#[test]
fn dropped_rolled_body_leaves_no_capture_behind() {
    // The body is lowered once for the rolled form, dropped because of
    // the write, and then unrolled zero times: `k` is never read.
    let source = "public out\nwitness v\n\
                  for i in 0..0 { mut t = [v, v]\n t[i] = k\n assert_eq(t[0], out) }\n\
                  assert_eq(v, out)";
    let outer = OuterScope {
        values: [("k".to_string(), OuterScopeEntry::Scalar)].into(),
        ..Default::default()
    };
    let prove_ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer)
        .expect("prove block should compile");
    assert!(
        prove_ir.captures.is_empty(),
        "dead capture: {:?}",
        prove_ir.captures
    );
    // No capture value is needed to instantiate it.
    let run = |out: u64| {
        let program = prove_ir
            .instantiate::<Bn254Fr>(&HashMap::new(), None)
            .expect("prove block should instantiate");
        program_satisfied(program, &[("out", out), ("v", 5)])
    };
    assert!(run(5));
    assert!(!run(6));

    // With iterations the capture is real and recorded once.
    let live = source.replace("0..0", "0..2");
    let prove_ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(&live, &outer)
        .expect("prove block should compile");
    let names: Vec<&str> = prove_ir.captures.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["k"]);
}
