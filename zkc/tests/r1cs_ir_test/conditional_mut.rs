//! `mut` state assigned inside `if` / `else`, checked end to end against
//! the constraint systems. A branch only takes effect when its condition
//! selects it, and neither branch observes the other's writes: scalars
//! are merged with a `Mux` after the `if`; an array a branch writes is
//! copied for that branch and merged element by element. Every case
//! pairs accepted witnesses with ones that must be rejected.

use ir::passes::bool_prop::compute_proven_boolean;
use ir_forge::{OuterScope, OuterScopeEntry, ProveIrCompiler};
use zkc::plonkish_backend::{PlonkishCompiler, PlonkishWitnessGenerator};

use super::*;

type Inputs = HashMap<String, FieldElement>;

/// R1CS verdict on the program as lowered.
fn r1cs_satisfied(program: &ir::types::IrProgram<Bn254Fr>, inputs: &Inputs) -> bool {
    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    if compiler.compile_ir(program).is_err() {
        return false;
    }
    let gen = WitnessGenerator::from_compiler(&compiler);
    match gen.generate(inputs) {
        Ok(w) => compiler.cs.verify(&w).is_ok(),
        Err(_) => false,
    }
}

/// R1CS verdict after the optimizer, with proven booleans installed.
fn optimized_r1cs_satisfied(program: &ir::types::IrProgram<Bn254Fr>, inputs: &Inputs) -> bool {
    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.set_proven_boolean(compute_proven_boolean(program));
    match compiler.compile_ir_with_witness(program, inputs) {
        Ok(w) => compiler.cs.verify(&w).is_ok(),
        Err(_) => false,
    }
}

/// Plonkish verdict after the optimizer, with proven booleans installed.
fn optimized_plonkish_satisfied(program: &ir::types::IrProgram<Bn254Fr>, inputs: &Inputs) -> bool {
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler.set_proven_boolean(compute_proven_boolean(program));
    if compiler.compile_ir(program).is_err() {
        return false;
    }
    let gen = PlonkishWitnessGenerator::from_compiler(&compiler);
    if gen
        .generate(inputs, &mut compiler.system.assignments)
        .is_err()
    {
        return false;
    }
    compiler.system.verify().is_ok()
}

/// Compile an already-lowered program and report whether `inputs`
/// satisfies it. A witness the generator refuses to build is rejected.
/// The verdict must be the same from the IR evaluator, the R1CS backend
/// (with and without the optimizer) and the Plonkish backend.
pub(super) fn program_satisfied(
    mut program: ir::types::IrProgram<Bn254Fr>,
    inputs: &[(&str, u64)],
) -> bool {
    let inputs: Inputs = inputs
        .iter()
        .map(|(n, v)| (n.to_string(), FieldElement::from_u64(*v)))
        .collect();
    let verdict = r1cs_satisfied(&program, &inputs);
    assert_eq!(
        ir::eval::evaluate(&program, &inputs).is_ok(),
        verdict,
        "IR evaluator disagrees with R1CS"
    );
    ir::passes::optimize(&mut program);
    assert_eq!(
        optimized_r1cs_satisfied(&program, &inputs),
        verdict,
        "optimized R1CS disagrees with unoptimized"
    );
    assert_eq!(
        optimized_plonkish_satisfied(&program, &inputs),
        verdict,
        "Plonkish disagrees with R1CS"
    );
    verdict
}

/// Lower `source` with `out` public and the given witnesses, then check
/// the assignment.
fn sat(out: u64, witness: &[(&str, u64)], source: &str) -> bool {
    let wit_names: Vec<&str> = witness.iter().map(|(n, _)| *n).collect();
    let program =
        lower_circuit::<Bn254Fr>(source, &["out"], &wit_names).expect("source should lower");
    let mut inputs = vec![("out", out)];
    inputs.extend_from_slice(witness);
    program_satisfied(program, &inputs)
}

/// Like [`sat`] for a prove block capturing the scalars `captures`
/// from its outer scope; `source` declares its own inputs. A capture
/// used as a value is a witness wire carrying the captured value.
fn sat_captured(captures: &[(&str, u64)], inputs: &[(&str, u64)], source: &str) -> bool {
    let outer = OuterScope {
        values: captures
            .iter()
            .map(|(n, _)| (n.to_string(), OuterScopeEntry::Scalar))
            .collect(),
        ..Default::default()
    };
    let prove_ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer)
        .expect("prove block should compile");
    let capture_values: HashMap<String, FieldElement> = captures
        .iter()
        .map(|(n, v)| (n.to_string(), FieldElement::from_u64(*v)))
        .collect();
    let program = prove_ir
        .instantiate::<Bn254Fr>(&capture_values, None)
        .expect("prove block should instantiate");
    let mut all = captures.to_vec();
    all.extend_from_slice(inputs);
    program_satisfied(program, &all)
}

// ============================================================================
// Scalars
// ============================================================================

#[test]
fn if_without_else_updates_only_when_taken() {
    let source = "mut acc = a\nif c { acc = acc + 10 }\nassert_eq(acc, out)";
    assert!(sat(15, &[("a", 5), ("c", 1)], source));
    assert!(sat(5, &[("a", 5), ("c", 0)], source));
    assert!(!sat(15, &[("a", 5), ("c", 0)], source));
    assert!(!sat(5, &[("a", 5), ("c", 1)], source));
}

#[test]
fn non_boolean_condition_is_rejected() {
    let source = "mut acc = a\nif c { acc = acc + 10 }\nassert_eq(acc, out)";
    // c = 2 would select `a + 2 * 10` through the mux arithmetic.
    for out in [5, 15, 25] {
        assert!(!sat(out, &[("a", 5), ("c", 2)], source), "out = {out}");
    }
}

#[test]
fn else_branch_starts_from_pre_if_value() {
    let source = "mut acc = a\nif c { acc = 1 } else { acc = acc + 2 }\nassert_eq(acc, out)";
    assert!(sat(1, &[("a", 5), ("c", 1)], source));
    assert!(sat(7, &[("a", 5), ("c", 0)], source));
    // The else branch must not see the then branch's `acc = 1`.
    assert!(!sat(3, &[("a", 5), ("c", 0)], source));
    assert!(!sat(7, &[("a", 5), ("c", 1)], source));
    assert!(!sat(1, &[("a", 5), ("c", 0)], source));
}

#[test]
fn else_if_chain_selects_one_path() {
    let source = "mut acc = a\n\
                  if c1 { acc = 10 } else if c2 { acc = 20 } else { acc = acc + 30 }\n\
                  assert_eq(acc, out)";
    let wit = |c1, c2| [("a", 5), ("c1", c1), ("c2", c2)];
    assert!(sat(10, &wit(1, 0), source));
    assert!(sat(10, &wit(1, 1), source));
    assert!(sat(20, &wit(0, 1), source));
    assert!(sat(35, &wit(0, 0), source));
    assert!(!sat(20, &wit(1, 1), source));
    assert!(!sat(10, &wit(0, 1), source));
    assert!(!sat(10, &wit(0, 0), source));
    assert!(!sat(50, &wit(0, 0), source));
    assert!(!sat(5, &wit(0, 0), source));
}

#[test]
fn nested_ifs_merge_at_each_level() {
    let source = "mut acc = a\n\
                  if c1 { acc = acc + 1\n if c2 { acc = acc * 10 } }\n\
                  assert_eq(acc, out)";
    let wit = |c1, c2| [("a", 5), ("c1", c1), ("c2", c2)];
    assert!(sat(60, &wit(1, 1), source));
    assert!(sat(6, &wit(1, 0), source));
    assert!(sat(5, &wit(0, 1), source));
    assert!(sat(5, &wit(0, 0), source));
    assert!(!sat(60, &wit(0, 1), source));
    assert!(!sat(50, &wit(0, 1), source));
    assert!(!sat(60, &wit(1, 0), source));
}

#[test]
fn if_expression_value_and_assignment_agree() {
    // The branch result reads the branch's own `acc`.
    let source = "mut acc = a\n\
                  let r = if c { acc = acc + 1\n acc } else { acc = acc + 2\n acc * 10 }\n\
                  assert_eq(r + acc, out)";
    assert!(sat(12, &[("a", 5), ("c", 1)], source));
    assert!(sat(77, &[("a", 5), ("c", 0)], source));
    assert!(!sat(12, &[("a", 5), ("c", 0)], source));
    assert!(!sat(77, &[("a", 5), ("c", 1)], source));
}

#[test]
fn literal_condition_takes_one_branch() {
    let taken = "mut acc = a\nif true { acc = acc + 10 }\nassert_eq(acc, out)";
    assert!(sat(15, &[("a", 5)], taken));
    assert!(!sat(5, &[("a", 5)], taken));

    let skipped = "mut acc = a\nif false { acc = acc + 10 }\nassert_eq(acc, out)";
    assert!(sat(5, &[("a", 5)], skipped));
    assert!(!sat(15, &[("a", 5)], skipped));

    // Branch-local bindings of the untaken branch are never emitted.
    let local = "mut acc = a\nif false { let t = acc + 10\n acc = t }\nassert_eq(acc, out)";
    assert!(sat(5, &[("a", 5)], local));
    assert!(!sat(15, &[("a", 5)], local));

    let both = "mut acc = a\n\
                if false { let t = acc + 10\n acc = t } else { let e = acc + 20\n acc = e }\n\
                assert_eq(acc, out)";
    assert!(sat(25, &[("a", 5)], both));
    assert!(!sat(15, &[("a", 5)], both));

    let value = "let r = if false { let t = a + 1\n t } else { let e = a + 2\n e }\n\
                 assert_eq(r, out)";
    assert!(sat(7, &[("a", 5)], value));
    assert!(!sat(6, &[("a", 5)], value));
}

#[test]
fn captured_condition_takes_one_branch() {
    let source = "public out\nwitness a\n\
                  mut acc = a\n\
                  if flag { let t = acc + 10\n acc = t }\n\
                  assert_eq(acc, out)";
    assert!(sat_captured(
        &[("flag", 1)],
        &[("out", 15), ("a", 5)],
        source
    ));
    assert!(!sat_captured(
        &[("flag", 1)],
        &[("out", 5), ("a", 5)],
        source
    ));
    assert!(sat_captured(
        &[("flag", 0)],
        &[("out", 5), ("a", 5)],
        source
    ));
    assert!(!sat_captured(
        &[("flag", 0)],
        &[("out", 15), ("a", 5)],
        source
    ));

    let with_else = "public out\nwitness a\n\
                     mut acc = a\n\
                     if flag { acc = 1 } else { acc = acc + 2 }\n\
                     assert_eq(acc, out)";
    assert!(sat_captured(
        &[("flag", 1)],
        &[("out", 1), ("a", 5)],
        with_else
    ));
    assert!(sat_captured(
        &[("flag", 0)],
        &[("out", 7), ("a", 5)],
        with_else
    ));
    assert!(!sat_captured(
        &[("flag", 0)],
        &[("out", 3), ("a", 5)],
        with_else
    ));
    assert!(!sat_captured(
        &[("flag", 1)],
        &[("out", 7), ("a", 5)],
        with_else
    ));
}

#[test]
fn captured_non_boolean_condition_is_rejected() {
    let source = "public out\nwitness a\n\
                  mut acc = a\n\
                  if flag { acc = acc + 10 }\n\
                  assert_eq(acc, out)";
    for out in [5, 15, 25] {
        assert!(
            !sat_captured(&[("flag", 2)], &[("out", out), ("a", 5)], source),
            "out = {out}"
        );
    }
}

#[test]
fn loop_index_condition_is_resolved_per_iteration() {
    // `i == 1` is a compile-time constant in each unrolled iteration.
    let source = "mut acc = a\n\
                  for i in 0..3 { if i == 1 { let t = acc + 10\n acc = t } else { acc = acc + 1 } }\n\
                  assert_eq(acc, out)";
    assert!(sat(17, &[("a", 5)], source));
    assert!(!sat(35, &[("a", 5)], source));
    assert!(!sat(8, &[("a", 5)], source));
}

#[test]
fn mut_shadowed_inside_branch_leaves_outer_untouched() {
    let source = "mut acc = a\nif c { mut acc = 99\n acc = acc + 1 }\nassert_eq(acc, out)";
    for c in [0, 1] {
        assert!(sat(5, &[("a", 5), ("c", c)], source));
        assert!(!sat(100, &[("a", 5), ("c", c)], source));
    }
}

#[test]
fn update_before_shadow_in_branch_still_merges() {
    let source = "mut acc = a\n\
                  let r = if c { acc = acc + 5\n let acc = 100\n acc } else { 7 }\n\
                  assert_eq(acc + r, out)";
    assert!(sat(110, &[("a", 5), ("c", 1)], source));
    assert!(sat(12, &[("a", 5), ("c", 0)], source));
    assert!(!sat(17, &[("a", 5), ("c", 0)], source));
    assert!(!sat(105, &[("a", 5), ("c", 1)], source));
}

#[test]
fn several_mut_variables_merge_independently() {
    let source = "mut x = a\nmut y = b\nmut z = a\n\
                  if c { y = y + 1\n x = x + 2 } else { z = z + 3 }\n\
                  assert_eq(x * 10000 + y * 100 + z, out)";
    let wit = |c| [("a", 5), ("b", 11), ("c", c)];
    assert!(sat(71205, &wit(1), source));
    assert!(sat(51108, &wit(0), source));
    assert!(!sat(71208, &wit(1), source));
    assert!(!sat(71208, &wit(0), source));
    assert!(!sat(51105, &wit(0), source));
}

#[test]
fn conditional_accumulation_in_for_loop() {
    // acc = sum of (i + 1) over the set bits.
    let source = "mut acc = 0\n\
                  for i in 0..4 { if bits[i] { acc = acc + (i + 1) } }\n\
                  assert_eq(acc, out)";
    let run = |out: u64, bits: [u64; 4]| {
        let program =
            lower_circuit::<Bn254Fr>(source, &["out"], &["bits[4]"]).expect("source should lower");
        program_satisfied(
            program,
            &[
                ("out", out),
                ("bits_0", bits[0]),
                ("bits_1", bits[1]),
                ("bits_2", bits[2]),
                ("bits_3", bits[3]),
            ],
        )
    };
    assert!(run(0, [0, 0, 0, 0]));
    assert!(run(10, [1, 1, 1, 1]));
    assert!(run(6, [0, 1, 0, 1]));
    assert!(run(4, [1, 0, 1, 0]));
    assert!(!run(10, [0, 1, 0, 1]));
    assert!(!run(0, [1, 0, 0, 0]));
    assert!(!run(7, [1, 1, 2, 0]));
}

#[test]
fn loop_inside_branch_is_conditional() {
    let source = "mut acc = a\n\
                  if c { for i in 0..3 { acc = acc + i } }\n\
                  assert_eq(acc, out)";
    assert!(sat(8, &[("a", 5), ("c", 1)], source));
    assert!(sat(5, &[("a", 5), ("c", 0)], source));
    assert!(!sat(8, &[("a", 5), ("c", 0)], source));
}

#[test]
fn branch_inside_fn_only_touches_fn_locals() {
    let source = "fn pick(c, x) { mut r = x\n if c { r = r * 2 }\n r }\n\
                  mut r = a\n\
                  if c { r = r + pick(c, a) }\n\
                  assert_eq(r + pick(d, a), out)";
    let wit = |c, d| [("a", 5), ("c", c), ("d", d)];
    assert!(sat(25, &wit(1, 1), source));
    assert!(sat(20, &wit(1, 0), source));
    assert!(sat(15, &wit(0, 1), source));
    assert!(sat(10, &wit(0, 0), source));
    assert!(!sat(25, &wit(0, 1), source));
}

#[test]
fn bool_annotation_survives_merge() {
    // `acc` stays Bool through the merge: binding it to a `Bool` name
    // needs no extra check and the circuit is satisfiable both ways.
    let source = "mut acc: Bool = false\nif c { acc = true }\n\
                  let flag: Bool = acc\nassert_eq(flag, out)";
    assert!(sat(1, &[("c", 1)], source));
    assert!(sat(0, &[("c", 0)], source));
    assert!(!sat(1, &[("c", 0)], source));
    assert!(!sat(0, &[("c", 1)], source));
}

#[test]
fn merge_of_bool_and_field_is_not_bool() {
    // Unannotated `acc` holds `false` or 42 after the `if`; a later Bool
    // annotation must range-check it rather than trust a stale type.
    let source = "mut acc = false\nif c { acc = 42 }\nassert_eq(acc, out)";
    assert!(sat(42, &[("c", 1)], source));
    assert!(sat(0, &[("c", 0)], source));

    let annotated = "mut acc = false\nif c { acc = 42 }\nlet b: Bool = acc\nassert_eq(b, out)";
    assert!(sat(0, &[("c", 0)], annotated));
    assert!(!sat(42, &[("c", 1)], annotated));
}

#[test]
fn non_boolean_literal_condition_is_unsatisfiable() {
    // A constant condition other than 0 / 1 instantiates (only the
    // `then` side is emitted, so no binding is left dangling) but can
    // never be satisfied.
    let assigned = "mut acc = a
if 2 { acc = 1 } else { acc = 2 }
assert_eq(acc, out)";
    let value = "let r = if 2 { let t = 1\n t } else { let e = 2\n e }
assert_eq(r, out)";
    let array = "mut arr = [a, 2]
if 2 { arr[0] = 1 } else { arr[0] = 2 }
assert_eq(arr[0], out)";
    for source in [assigned, value, array] {
        for out in [0, 1, 2, 3, 5] {
            assert!(!sat(out, &[("a", 5)], source), "{source}: out = {out}");
        }
    }
}

// ============================================================================
// Arrays (element writes)
// ============================================================================

#[test]
fn else_reads_pre_if_array_under_bool_annotation() {
    // `then`'s 42 must not reach the `Bool` range check in `else`.
    let source = "mut arr = [0, 2]
                  if c { arr[0] = 42 } else { let b: Bool = arr[0]\n arr[1] = b }
                  assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(4202, &[("c", 1)], source));
    assert!(sat(0, &[("c", 0)], source));
    assert!(!sat(4200, &[("c", 1)], source));
    assert!(!sat(2, &[("c", 0)], source));
    assert!(!sat(4202, &[("c", 0)], source));
}

#[test]
fn else_reads_pre_if_array_under_division() {
    // `then`'s 0 must not become the divisor in `else`.
    let source = "mut arr = [a, 2]
                  if c { arr[0] = 0 } else { let inv = 10 / arr[0]\n arr[1] = inv }
                  assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(2, &[("a", 5), ("c", 1)], source));
    assert!(sat(502, &[("a", 5), ("c", 0)], source));
    assert!(!sat(502, &[("a", 5), ("c", 1)], source));
    assert!(!sat(2, &[("a", 5), ("c", 0)], source));

    let constant = "mut arr = [5, 2]
                    if c { arr[0] = 0 } else { let inv = 10 / arr[0]\n arr[1] = inv }
                    assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(2, &[("c", 1)], constant));
    assert!(sat(502, &[("c", 0)], constant));
}

#[test]
fn else_reads_pre_if_array_under_assertion() {
    let source = "mut arr = [5, 2]
                  if c { arr[0] = 10 } else { assert_eq(arr[0], 5) }
                  assert_eq(arr[0], out)";
    assert!(sat(10, &[("c", 1)], source));
    assert!(sat(5, &[("c", 0)], source));
    assert!(!sat(5, &[("c", 1)], source));
    assert!(!sat(10, &[("c", 0)], source));
}

#[test]
fn else_reads_pre_if_array_as_index() {
    // `arr[arr[0]]` in `else` indexes with the pre-`if` 0, a constant.
    let source = "mut arr = [0, 2]
                  if c { arr[0] = 1 } else { arr[arr[0]] = 9 }
                  assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(102, &[("c", 1)], source));
    assert!(sat(902, &[("c", 0)], source));
    assert!(!sat(109, &[("c", 0)], source));
    assert!(!sat(902, &[("c", 1)], source));
}

#[test]
fn then_does_not_read_else_writes_either() {
    let source = "mut arr = [a, 2]
                  if c { arr[1] = arr[0] + 1 } else { arr[0] = 50 }
                  assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(506, &[("a", 5), ("c", 1)], source));
    assert!(sat(5002, &[("a", 5), ("c", 0)], source));
    assert!(!sat(551, &[("a", 5), ("c", 1)], source));
    assert!(!sat(5051, &[("a", 5), ("c", 0)], source));
}

#[test]
fn array_loop_writes_inside_branch() {
    let check = |body: &str, taken: u64, skipped: u64| {
        let source = format!(
            "mut arr = [a, 2]
if c {{ for i in 0..2 {{ {body} }} }}
             assert_eq(arr[0] * 100 + arr[1], out)"
        );
        assert!(sat(taken, &[("a", 5), ("c", 1)], &source), "{body}");
        assert!(sat(skipped, &[("a", 5), ("c", 0)], &source), "{body}");
        assert!(!sat(taken, &[("a", 5), ("c", 0)], &source), "{body}");
        assert!(!sat(skipped, &[("a", 5), ("c", 1)], &source), "{body}");
    };
    check("arr[i] = 10", 1010, 502);
    check("arr[i] = a + i", 506, 502);
    check("arr[i] = arr[i] + 1", 603, 502);
}

#[test]
fn array_loop_writes_outside_branch() {
    // A non-constant right-hand side rebinds the element; it must not
    // turn into an equality against the old contents.
    let source = "mut arr = [0, 0, 0]
for i in 0..3 { arr[i] = a + i }
                  for i in 0..3 { arr[i] = arr[i] * 2 }
                  assert_eq(arr[0] * 10000 + arr[1] * 100 + arr[2], out)";
    assert!(sat(101214, &[("a", 5)], source));
    assert!(!sat(0, &[("a", 5)], source));
    assert!(!sat(50607, &[("a", 5)], source));
}

#[test]
fn array_update_before_shadow_in_branch() {
    let source = "mut arr = [1, 2]
                  if c { arr[0] = 10\n mut arr = [9, 9]\n arr[0] = 8 }
                  assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(1002, &[("c", 1)], source));
    assert!(sat(102, &[("c", 0)], source));
    assert!(!sat(802, &[("c", 1)], source));
    assert!(!sat(1002, &[("c", 0)], source));
}

#[test]
fn array_shadowed_inside_branch_leaves_outer_untouched() {
    let source = "mut arr = [1, 2]
                  if c { mut arr = [9, 9]\n arr[0] = 8 }
                  assert_eq(arr[0] * 100 + arr[1], out)";
    for c in [0, 1] {
        assert!(sat(102, &[("c", c)], source));
        assert!(!sat(802, &[("c", c)], source));
        assert!(!sat(809, &[("c", c)], source));
    }
}

#[test]
fn bool_array_merges_as_bool() {
    let source = "mut flags: Bool[2] = [false, true]
                  if c { flags[0] = true } else { flags[1] = false }
                  let x: Bool = flags[0]\nlet y: Bool = flags[1]
                  assert_eq(x * 10 + y, out)";
    assert!(sat(11, &[("c", 1)], source));
    assert!(sat(0, &[("c", 0)], source));
    assert!(!sat(11, &[("c", 0)], source));
    assert!(!sat(10, &[("c", 1)], source));
}

#[test]
fn whole_assignment_to_mut_array_is_rejected() {
    let err = lower_circuit::<Bn254Fr>(
        "mut arr = [1, 2]
arr = 5
assert_eq(arr[0], out)",
        &["out"],
        &[],
    )
    .expect_err("assigning a scalar to an array must not lower");
    assert!(format!("{err:?}").contains("TypeMismatch"), "{err:?}");
}

#[test]
fn array_write_in_if_else() {
    let source = "mut arr = [a, 2]\n\
                  if c { arr[0] = 10 } else { arr[0] = arr[0] + 5 }\n\
                  assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(1002, &[("a", 1), ("c", 1)], source));
    assert!(sat(602, &[("a", 1), ("c", 0)], source));
    // The else branch must read the pre-`if` element, not `then`'s 10.
    assert!(!sat(1502, &[("a", 1), ("c", 0)], source));
    assert!(!sat(1502, &[("a", 1), ("c", 1)], source));
    assert!(!sat(602, &[("a", 1), ("c", 1)], source));
    assert!(!sat(1002, &[("a", 1), ("c", 0)], source));
    for out in [1002, 602, 1502, 102] {
        assert!(!sat(out, &[("a", 1), ("c", 2)], source), "out = {out}");
    }
}

#[test]
fn array_write_in_if_without_else() {
    let source = "mut arr = [a, 2]\nif c { arr[1] = arr[0] + arr[1] }\n\
                  assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(103, &[("a", 1), ("c", 1)], source));
    assert!(sat(102, &[("a", 1), ("c", 0)], source));
    assert!(!sat(103, &[("a", 1), ("c", 0)], source));
    assert!(!sat(102, &[("a", 1), ("c", 1)], source));
}

#[test]
fn array_write_in_nested_and_chained_branches() {
    let source = "mut arr = [a, 2]\n\
                  if c1 { arr[0] = 10\n if c2 { arr[1] = arr[0] + 1 } }\n\
                  else if c2 { arr[0] = 20 }\n\
                  else { arr[1] = arr[1] + 30 }\n\
                  assert_eq(arr[0] * 100 + arr[1], out)";
    let wit = |c1, c2| [("a", 1), ("c1", c1), ("c2", c2)];
    assert!(sat(1011, &wit(1, 1), source));
    assert!(sat(1002, &wit(1, 0), source));
    assert!(sat(2002, &wit(0, 1), source));
    assert!(sat(132, &wit(0, 0), source));
    assert!(!sat(1011, &wit(1, 0), source));
    assert!(!sat(2002, &wit(1, 1), source));
    assert!(!sat(2032, &wit(0, 1), source));
    assert!(!sat(102, &wit(0, 0), source));
}

#[test]
fn array_write_with_literal_and_captured_condition() {
    let taken = "mut arr = [a, 2]\nif true { arr[0] = 10 }\nassert_eq(arr[0], out)";
    assert!(sat(10, &[("a", 1)], taken));
    assert!(!sat(1, &[("a", 1)], taken));
    let skipped = "mut arr = [a, 2]\nif false { arr[0] = 10 } else { arr[1] = 7 }\n\
                   assert_eq(arr[0] * 100 + arr[1], out)";
    assert!(sat(107, &[("a", 1)], skipped));
    assert!(!sat(1007, &[("a", 1)], skipped));

    let captured = "public out\nwitness a\n\
                    mut arr = [a, 2]\n\
                    if flag { arr[0] = 10 } else { arr[0] = arr[0] + 5 }\n\
                    assert_eq(arr[0], out)";
    assert!(sat_captured(
        &[("flag", 1)],
        &[("out", 10), ("a", 1)],
        captured
    ));
    assert!(sat_captured(
        &[("flag", 0)],
        &[("out", 6), ("a", 1)],
        captured
    ));
    assert!(!sat_captured(
        &[("flag", 0)],
        &[("out", 15), ("a", 1)],
        captured
    ));
    assert!(!sat_captured(
        &[("flag", 1)],
        &[("out", 6), ("a", 1)],
        captured
    ));
}

#[test]
fn array_write_in_loop_under_condition() {
    // arr[i] doubles where bits[i] is set.
    let source = "mut arr = [a, a + 1, a + 2]\n\
                  for i in 0..3 { if bits[i] { arr[i] = arr[i] * 2 } }\n\
                  assert_eq(arr[0] * 10000 + arr[1] * 100 + arr[2], out)";
    let run = |out: u64, bits: [u64; 3]| {
        let program = lower_circuit::<Bn254Fr>(source, &["out"], &["a", "bits[3]"])
            .expect("source should lower");
        program_satisfied(
            program,
            &[
                ("out", out),
                ("a", 1),
                ("bits_0", bits[0]),
                ("bits_1", bits[1]),
                ("bits_2", bits[2]),
            ],
        )
    };
    assert!(run(10203, [0, 0, 0]));
    assert!(run(20406, [1, 1, 1]));
    assert!(run(10403, [0, 1, 0]));
    assert!(!run(20406, [0, 1, 0]));
    assert!(!run(10203, [0, 1, 0]));
}

#[test]
fn array_declared_inside_branch_is_written_directly() {
    let source = "let r = if c { mut tmp = [a, 0]\n tmp[1] = tmp[0] + 1\n tmp[1] } else { 0 }\n\
                  assert_eq(r, out)";
    assert!(sat(6, &[("a", 5), ("c", 1)], source));
    assert!(sat(0, &[("a", 5), ("c", 0)], source));
    assert!(!sat(6, &[("a", 5), ("c", 0)], source));
}
