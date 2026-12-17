//! Trailing expressions of a `for` body, checked end to end. The last
//! expression of a loop body is a statement like any other: the
//! constraints it carries (`range_check`, division, boolean operators,
//! an inlined helper) must reach the constraint system on every
//! lowering path — rolled, eager-unrolled (a `mut` carried across
//! iterations) and capture-bounded. Every case pairs an accepted
//! witness with one that must be rejected, and each verdict is the same
//! from the IR evaluator, both R1CS pipelines and Plonkish.

use ir::types::Instruction;
use ir_forge::{OuterScope, OuterScopeEntry, ProveIR, ProveIrCompiler};

use super::conditional_mut::program_satisfied;
use super::*;

/// Lower a circuit with `out` public and the witness array `arr`, then
/// check the assignment.
fn sat(arr: &[u64], out: u64, source: &str) -> bool {
    sat_named("arr", arr, out, source)
}

fn sat_named(array: &str, values: &[u64], out: u64, source: &str) -> bool {
    let decl = format!("{array}[{}]", values.len());
    let program =
        lower_circuit::<Bn254Fr>(source, &["out"], &[decl.as_str()]).expect("source should lower");
    let names: Vec<String> = (0..values.len()).map(|i| format!("{array}_{i}")).collect();
    let mut inputs: Vec<(&str, u64)> = vec![("out", out)];
    inputs.extend(names.iter().map(String::as_str).zip(values.iter().copied()));
    program_satisfied(program, &inputs)
}

/// Compile `source` as a prove block capturing the array `arr` and the
/// scalars `scalars` from its outer scope.
fn compile_block(arr_len: usize, scalars: &[(&str, u64)], source: &str) -> ProveIR {
    let mut values: HashMap<String, OuterScopeEntry> = scalars
        .iter()
        .map(|(n, _)| (n.to_string(), OuterScopeEntry::Scalar))
        .collect();
    values.insert("arr".to_string(), OuterScopeEntry::Array(arr_len));
    let outer = OuterScope {
        values,
        ..Default::default()
    };
    ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer)
        .expect("prove block should compile")
}

fn capture_values(arr: &[u64], scalars: &[(&str, u64)]) -> Vec<(String, u64)> {
    let mut all: Vec<(String, u64)> = arr
        .iter()
        .enumerate()
        .map(|(i, v)| (format!("arr_{i}"), *v))
        .collect();
    all.extend(scalars.iter().map(|(n, v)| (n.to_string(), *v)));
    all
}

/// Like [`sat`] for a prove block; `source` declares `out` itself.
fn sat_block(arr: &[u64], scalars: &[(&str, u64)], out: u64, source: &str) -> bool {
    let prove_ir = compile_block(arr.len(), scalars, source);
    let mut all = capture_values(arr, scalars);
    let captures: HashMap<String, FieldElement> = all
        .iter()
        .map(|(n, v)| (n.clone(), FieldElement::from_u64(*v)))
        .collect();
    let program = prove_ir
        .instantiate::<Bn254Fr>(&captures, None)
        .expect("prove block should instantiate");
    all.push(("out".to_string(), out));
    // Only the wires the block declares: a capture used structurally
    // (a loop bound) or not at all has no input.
    let declared: Vec<&str> = program
        .instructions
        .iter()
        .filter_map(|inst| match inst {
            Instruction::Input { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let inputs: Vec<(&str, u64)> = all
        .iter()
        .filter(|(n, _)| declared.contains(&n.as_str()))
        .map(|(n, v)| (n.as_str(), *v))
        .collect();
    program_satisfied(program, &inputs)
}

const SUM: &str = "assert_eq(arr[0] + arr[1] + arr[2], out)";

// ============================================================================
// range_check
// ============================================================================

#[test]
fn rolled_range_loop() {
    let source = format!("for i in 0..3 {{ range_check(arr[i], 4) }}\n{SUM}");
    assert!(sat(&[0, 7, 15], 22, &source));
    assert!(!sat(&[0, 7, 15], 21, &source));
    // 16 does not fit in 4 bits.
    assert!(!sat(&[0, 16, 0], 16, &source));
    assert!(!sat(&[16, 0, 0], 16, &source));
    assert!(!sat(&[0, 0, 16], 16, &source));
}

#[test]
fn rolled_array_loop() {
    let source = format!("for x in arr {{ range_check(x, 4) }}\n{SUM}");
    assert!(sat(&[0, 7, 15], 22, &source));
    assert!(!sat(&[0, 16, 0], 16, &source));
    assert!(!sat(&[0, 0, 16], 16, &source));
}

#[test]
fn rolled_array_loop_over_local_array() {
    let source = format!(
        "let local = [arr[0], arr[1] + 1, arr[2]]\n\
         for x in local {{ range_check(x, 4) }}\n{SUM}"
    );
    assert!(sat(&[0, 7, 15], 22, &source));
    assert!(sat(&[0, 14, 15], 29, &source));
    // arr[1] + 1 = 16.
    assert!(!sat(&[0, 15, 0], 15, &source));
}

#[test]
fn rolled_array_loop_over_captured_array() {
    let source = "public out\nfor x in arr { range_check(x, 4) }\nassert_eq(arr[2], out)";
    assert!(sat_block(&[0, 7, 15], &[], 15, source));
    assert!(!sat_block(&[0, 7, 15], &[], 7, source));
    assert!(!sat_block(&[0, 16, 0], &[], 0, source));
    assert!(!sat_block(&[0, 7, 16], &[], 16, source));
}

#[test]
fn rolled_range_loop_over_captured_array() {
    let source = "public out\nfor i in 0..3 { range_check(arr[i], 4) }\nassert_eq(arr[2], out)";
    assert!(sat_block(&[0, 7, 15], &[], 15, source));
    assert!(!sat_block(&[0, 16, 0], &[], 0, source));
}

#[test]
fn eager_unrolled_range_loop() {
    let source = "mut acc = 0\n\
                  for i in 0..3 { acc = acc + arr[i]\n range_check(arr[i], 4) }\n\
                  assert_eq(acc, out)";
    assert!(sat(&[0, 7, 15], 22, source));
    assert!(!sat(&[0, 7, 15], 21, source));
    assert!(!sat(&[0, 16, 0], 16, source));
    assert!(!sat(&[0, 0, 16], 16, source));
}

#[test]
fn eager_unrolled_array_loop() {
    let source = "mut acc = 0\n\
                  for x in arr { acc = acc + x\n range_check(x, 4) }\n\
                  assert_eq(acc, out)";
    assert!(sat(&[0, 7, 15], 22, source));
    assert!(!sat(&[0, 16, 0], 16, source));
    assert!(!sat(&[16, 0, 0], 16, source));
}

#[test]
fn eager_unrolled_array_loop_over_captured_array() {
    let source = "public out\nmut acc = 0\n\
                  for x in arr { acc = acc + x\n range_check(x, 4) }\n\
                  assert_eq(acc, out)";
    assert!(sat_block(&[0, 7, 15], &[], 22, source));
    assert!(!sat_block(&[0, 16, 0], &[], 16, source));
}

#[test]
fn capture_bounded_loop() {
    let source = "public out\nfor i in 0..n { range_check(arr[i], 4) }\nassert_eq(arr[2], out)";
    // n = 2 checks arr[0] and arr[1] only.
    assert!(sat_block(&[0, 15, 99], &[("n", 2)], 99, source));
    assert!(!sat_block(&[0, 15, 99], &[("n", 2)], 98, source));
    assert!(!sat_block(&[0, 16, 99], &[("n", 2)], 99, source));
    assert!(!sat_block(&[16, 0, 99], &[("n", 2)], 99, source));
    // n = 3 reaches arr[2] as well.
    assert!(sat_block(&[0, 15, 9], &[("n", 3)], 9, source));
    assert!(!sat_block(&[0, 15, 99], &[("n", 3)], 99, source));
}

// ============================================================================
// Other shapes of trailing expression
// ============================================================================

#[test]
fn helper_call() {
    let source = format!(
        "fn check(v) {{ range_check(v, 4) }}\n\
         for i in 0..3 {{ check(arr[i]) }}\n{SUM}"
    );
    assert!(sat(&[0, 7, 15], 22, &source));
    assert!(!sat(&[0, 16, 0], 16, &source));

    let unrolled = "fn check(v) { range_check(v, 4) }\nmut acc = 0\n\
                    for x in arr { acc = acc + x\n check(x) }\nassert_eq(acc, out)";
    assert!(sat(&[0, 7, 15], 22, unrolled));
    assert!(!sat(&[0, 16, 0], 16, unrolled));
}

#[test]
fn nested_block() {
    let source = "for i in 0..2 { { let v = arr[i]\n range_check(v, 4) } }\n\
                  assert_eq(arr[0] + arr[1], out)";
    assert!(sat(&[7, 15], 22, source));
    assert!(!sat(&[7, 16], 23, source));
    assert!(!sat(&[16, 7], 23, source));
}

#[test]
fn nested_loop() {
    let source = format!("for i in 0..1 {{ for j in 0..3 {{ range_check(arr[j], 4) }} }}\n{SUM}");
    assert!(sat(&[0, 7, 15], 22, &source));
    assert!(!sat(&[0, 16, 0], 16, &source));
}

#[test]
fn boolean_not() {
    let source = "for i in 0..2 { !flags[i] }\nassert_eq(flags[0] + flags[1], out)";
    assert!(sat_named("flags", &[1, 0], 1, source));
    assert!(sat_named("flags", &[1, 1], 2, source));
    // `!` enforces a boolean operand.
    assert!(!sat_named("flags", &[2, 0], 2, source));
    assert!(!sat_named("flags", &[0, 2], 2, source));
}

#[test]
fn boolean_and_or() {
    for op in ["&&", "||"] {
        let source = format!(
            "for i in 0..2 {{ flags[i] {op} flags[0] }}\nassert_eq(flags[0] + flags[1], out)"
        );
        assert!(sat_named("flags", &[1, 0], 1, &source), "{op}");
        assert!(!sat_named("flags", &[1, 2], 3, &source), "{op}");
    }
}

#[test]
fn division() {
    let source = "for i in 0..2 { 1 / arr[i] }\nassert_eq(arr[0] + arr[1], out)";
    assert!(sat(&[1, 2], 3, source));
    // Division enforces a non-zero divisor.
    assert!(!sat(&[1, 0], 1, source));
    assert!(!sat(&[0, 1], 1, source));

    // Same constraints as binding the quotient to an unused name.
    let bound = "for i in 0..2 { let _q = 1 / arr[i] }\nassert_eq(arr[0] + arr[1], out)";
    assert!(sat(&[1, 2], 3, bound));
    assert!(!sat(&[1, 0], 1, bound));
}

/// R1CS-only verdict on a circuit over the witness array `arr`.
fn r1cs_sat(arr: &[u64], out: u64, source: &str) -> bool {
    let decl = format!("arr[{}]", arr.len());
    let program =
        lower_circuit::<Bn254Fr>(source, &["out"], &[decl.as_str()]).expect("source should lower");
    let mut inputs: HashMap<String, FieldElement> = arr
        .iter()
        .enumerate()
        .map(|(i, v)| (format!("arr_{i}"), FieldElement::from_u64(*v)))
        .collect();
    inputs.insert("out".to_string(), FieldElement::from_u64(out));
    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&program).expect("R1CS compile");
    match WitnessGenerator::from_compiler(&compiler).generate(&inputs) {
        Ok(w) => compiler.cs.verify(&w).is_ok(),
        Err(_) => false,
    }
}

#[test]
fn integer_division() {
    for builtin in ["int_div", "int_mod"] {
        let source =
            format!("for i in 0..2 {{ {builtin}(arr[i], 3, 4) }}\nassert_eq(arr[0] + arr[1], out)");
        assert!(sat(&[7, 15], 22, &source), "{builtin}");
        let by_element =
            format!("for i in 0..2 {{ {builtin}(7, arr[i], 4) }}\nassert_eq(arr[0] + arr[1], out)");
        assert!(sat(&[3, 2], 5, &by_element), "{builtin}");

        // Rejections are checked on the constraint system alone: the
        // IR evaluator computes the quotient without enforcing the
        // `max_bits` bound or the non-zero divisor, at any position.
        // The quotient 48 / 3 = 16 does not fit in 4 bits.
        assert!(!r1cs_sat(&[7, 48], 55, &source), "{builtin}");
        assert!(!r1cs_sat(&[3, 0], 3, &by_element), "{builtin}");
    }
}

#[test]
fn body_locals_stay_per_iteration() {
    // The outer `tmp` is untouched by the body-local one, in every
    // iteration and after the loop.
    let source = "let tmp = 5\nmut acc = 0\n\
                  for i in 0..3 { let tmp = arr[i]\n acc = acc + tmp\n range_check(tmp, 4) }\n\
                  assert_eq(acc + tmp, out)";
    assert!(sat(&[0, 7, 15], 27, source));
    assert!(!sat(&[0, 7, 15], 22, source));
    assert!(!sat(&[0, 16, 0], 21, source));
}

// ============================================================================
// The check survives every instantiation and optimization pipeline
// ============================================================================

fn range_checks(program: &ir::types::IrProgram<Bn254Fr>) -> usize {
    program
        .instructions
        .iter()
        .filter(|inst| matches!(inst, Instruction::RangeCheck { .. }))
        .count()
}

/// A rolled loop is replayed symbolically by the instantiator; its
/// `RangeCheck`s are effects, so neither the reference optimizer nor
/// the fused one may drop them although their results are unused.
#[test]
fn rolled_loop_range_checks_survive_dce_on_every_pipeline() {
    for source in [
        "public out\nfor i in 0..3 { range_check(arr[i], 4) }\nassert_eq(arr[2], out)",
        "public out\nfor x in arr { range_check(x, 4) }\nassert_eq(arr[2], out)",
    ] {
        let prove_ir = compile_block(3, &[], source);
        let captures: HashMap<String, FieldElement> = capture_values(&[0, 7, 15], &[])
            .into_iter()
            .map(|(n, v)| (n, FieldElement::from_u64(v)))
            .collect();

        // Materialized entry point, reference optimizer.
        let mut program = prove_ir
            .instantiate::<Bn254Fr>(&captures, None)
            .expect("instantiate");
        assert_eq!(range_checks(&program), 3, "instantiate: {source}");
        ir::passes::optimize(&mut program);
        assert_eq!(range_checks(&program), 3, "optimize: {source}");

        // Streaming entry point, plain and slotted, fused optimizer.
        for slotted in [false, true] {
            let bundle = prove_ir
                .instantiate_sink::<Bn254Fr>(&captures, None, slotted)
                .expect("instantiate_sink");
            let unoptimized = prove_ir
                .instantiate_sink::<Bn254Fr>(&captures, None, slotted)
                .expect("instantiate_sink")
                .into_program();
            assert_eq!(
                range_checks(&unoptimized),
                3,
                "instantiate_sink(slotted = {slotted}): {source}"
            );
            let outcome = ir::passes::fused::optimize_lean_sink(bundle);
            assert_eq!(
                range_checks(&outcome.program),
                3,
                "fused optimizer (slotted = {slotted}): {source}"
            );
        }
    }
}
