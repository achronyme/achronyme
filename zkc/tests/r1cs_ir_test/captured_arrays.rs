//! Prove blocks reading an array captured from the outer scope, checked
//! end to end. Reads through a constant index capture single elements;
//! whole-array operations (`arr[i]` in a loop, `arr.len()`, `for x in
//! arr`) need the array rebuilt from all of its element captures.

use ir_forge::{OuterScope, OuterScopeEntry, ProveIrCompiler};

use super::conditional_mut::program_satisfied;
use super::*;

/// Compile `source` capturing `arr = values`, instantiate it and check
/// the assignment `out` (the block's only declared input).
fn sat_with_array(values: &[u64], out: u64, source: &str) -> bool {
    let outer = OuterScope {
        values: [("arr".to_string(), OuterScopeEntry::Array(values.len()))]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let prove_ir = ProveIrCompiler::<Bn254Fr>::compile_prove_block(source, &outer)
        .expect("prove block should compile");
    let names: Vec<String> = (0..values.len()).map(|i| format!("arr_{i}")).collect();
    // The caller supplies every element it has; the block uses a subset.
    let capture_values: HashMap<String, FieldElement> = names
        .iter()
        .zip(values)
        .map(|(n, v)| (n.clone(), FieldElement::from_u64(*v)))
        .collect();
    let program = prove_ir
        .instantiate::<Bn254Fr>(&capture_values, None)
        .expect("prove block should instantiate");
    let mut inputs: Vec<(&str, u64)> = prove_ir
        .captures
        .iter()
        .map(|c| {
            let i = names.iter().position(|n| *n == c.name).expect("element");
            (names[i].as_str(), values[i])
        })
        .collect();
    inputs.push(("out", out));
    program_satisfied(program, &inputs)
}

const ARR: [u64; 3] = [10, 20, 30];

#[test]
fn constant_index_alone() {
    let source = "public out\nassert_eq(arr[1], out)";
    assert!(sat_with_array(&ARR, 20, source));
    assert!(!sat_with_array(&ARR, 10, source));
}

#[test]
fn constant_index_with_loop_index() {
    let source = "public out\nassert_eq(arr[1], 20)\nmut s = 0\n\
                  for i in 0..3 { assert_eq(arr[i], (i + 1) * 10)\n s = s + arr[i] }\n\
                  assert_eq(s, out)";
    assert!(sat_with_array(&ARR, 60, source));
    assert!(!sat_with_array(&ARR, 50, source));
    assert!(!sat_with_array(&[10, 21, 30], 61, source));

    // Rolled loop: `arr[i]` reaches the instantiator as an array read.
    let rolled = "public out\nfor i in 0..3 { assert_eq(arr[i], (i + 1) * 10) }\n\
                  assert_eq(arr[1], out)";
    assert!(sat_with_array(&ARR, 20, rolled));
    assert!(!sat_with_array(&ARR, 30, rolled));
    assert!(!sat_with_array(&[10, 20, 31], 20, rolled));
}

#[test]
fn length() {
    let source = "public out\nassert_eq(arr.len() * 100 + arr[1], out)";
    assert!(sat_with_array(&ARR, 320, source));
    assert!(!sat_with_array(&ARR, 220, source));
}

#[test]
fn rolled_for_over_elements() {
    let source = "public out\nfor x in arr { let checked = range_check(x, 5) }\n\
                  assert_eq(arr[2], out)";
    assert!(sat_with_array(&ARR, 30, source));
    assert!(!sat_with_array(&ARR, 20, source));
    // 40 does not fit in 5 bits.
    assert!(!sat_with_array(&[10, 20, 40], 40, source));

    // The check as the body's trailing expression, with no `let`.
    let trailing = "public out\nfor x in arr { range_check(x, 5) }\n\
                    assert_eq(arr[2], out)";
    assert!(sat_with_array(&ARR, 30, trailing));
    assert!(!sat_with_array(&ARR, 20, trailing));
    assert!(!sat_with_array(&[10, 20, 40], 40, trailing));
    assert!(!sat_with_array(&[40, 20, 30], 30, trailing));
}
