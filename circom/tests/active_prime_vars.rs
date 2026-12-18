//! Regression tests for finding **C-B2**: Circom `var` arithmetic was
//! folded modulo BN254 regardless of the target field.
//!
//! `var half = 1 / 2` became the BN254 inverse of two and `var k = -1`
//! the BN254 residue `p_bn254 - 1`; emitted into a BLS12-381 circuit
//! those constants are simply different numbers, so the constraints
//! encoded the wrong relation. Compile-time constants must be folded
//! in the field the circuit is instantiated over.
//!
//! Each shape runs the whole pipeline (compile under the field's
//! prime → instantiate → R1CS → witness → verify), optimized and
//! unoptimized, in BN254, BLS12-381 and Goldilocks.

mod common;

use common::pipeline::build_in;
use memory::{Bls12_381Fr, Bn254Fr, FieldBackend, FieldElement, GoldilocksFr};

const P_BLS12_381_MINUS_ONE: &str =
    "52435875175126190479447740508185965837690552500527637822603658699938581184512";
const P_BN254_MINUS_ONE: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495616";

/// `signal input a; signal output b;` followed by `body`.
fn source(body: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         template T() {{\n\
             signal input a; signal output b;\n\
             {body}\n\
         }}\n\
         component main {{public [a]}} = T();\n"
    )
}

/// Value of output `b` for input `a`, checked identical in both
/// optimization modes, with a forged `b` rejected.
fn output<F>(body: &str, a: u64) -> FieldElement<F>
where
    F: FieldBackend + constraints::poseidon::PoseidonParamsProvider,
{
    let source = source(body);
    let mut values = Vec::new();
    for optimize in [false, true] {
        let built = build_in::<F>(&source, &[("a", a)], optimize)
            .unwrap_or_else(|e| panic!("{:?} [optimize={optimize}]: {e}\n{source}", F::PRIME_ID));
        let b = built.value("b");
        assert!(
            built.rejects_forged("b", b.add(&FieldElement::<F>::one())),
            "{:?} [optimize={optimize}]: forged `b` must be rejected",
            F::PRIME_ID,
        );
        values.push(b);
    }
    assert_eq!(values[0], values[1], "{:?}: modes disagree", F::PRIME_ID);
    values[0]
}

/// Run `check` in every supported field.
macro_rules! in_every_field {
    ($check:ident($($arg:expr),*)) => {
        $check::<Bn254Fr>($($arg),*);
        $check::<Bls12_381Fr>($($arg),*);
        $check::<GoldilocksFr>($($arg),*);
    };
}

fn fe<F: FieldBackend>(v: u64) -> FieldElement<F> {
    FieldElement::<F>::from_u64(v)
}

// ── `var half = 1 / 2` ──────────────────────────────────────────────

fn check_half<F>(a: u64)
where
    F: FieldBackend + constraints::poseidon::PoseidonParamsProvider,
{
    let b = output::<F>("var half = 1 / 2; b <== a * half;", a);
    // `half` is the inverse of two in *this* field: 2 * b == a.
    assert_eq!(b.add(&b), fe::<F>(a), "{:?}: 2 * (a / 2) != a", F::PRIME_ID);
    if a.is_multiple_of(2) {
        assert_eq!(b, fe::<F>(a / 2), "{:?}: a / 2", F::PRIME_ID);
    }
}

#[test]
fn one_half_is_the_inverse_of_two_in_the_target_field() {
    in_every_field!(check_half(6));
    in_every_field!(check_half(7));
    // The audit reproducer, spelled out: b = 3 for a = 6 on BLS12-381.
    assert_eq!(
        output::<Bls12_381Fr>("var half = 1 / 2; b <== a * half;", 6).to_decimal_string(),
        "3",
    );
}

// ── `var k = -1` and `var c = 0 - 1` ────────────────────────────────

fn check_minus_one<F>(decl: &str)
where
    F: FieldBackend + constraints::poseidon::PoseidonParamsProvider,
{
    let body = format!("{decl} b <== a * k;");
    assert_eq!(
        output::<F>(&body, 1),
        fe::<F>(1).neg(),
        "{:?}: {decl}",
        F::PRIME_ID
    );
    assert_eq!(
        output::<F>(&body, 6),
        fe::<F>(6).neg(),
        "{:?}: {decl}",
        F::PRIME_ID
    );
}

#[test]
fn minus_one_is_p_minus_one_in_the_target_field() {
    for decl in [
        "var k = -1;",
        "var k = 0 - 1;",
        "var k = 0; k -= 1;",
        "var k = 0; k--;",
        "var z = 1; var k = -z;",
    ] {
        in_every_field!(check_minus_one(decl));
        // Spelled out against the literal moduli.
        let body = format!("{decl} b <== a * k;");
        assert_eq!(
            output::<Bls12_381Fr>(&body, 1).to_decimal_string(),
            P_BLS12_381_MINUS_ONE,
            "BLS12-381: {decl}",
        );
        assert_eq!(
            output::<Bn254Fr>(&body, 1).to_decimal_string(),
            P_BN254_MINUS_ONE,
            "BN254: {decl}",
        );
    }
}

// ── A negative `var` mixed with signals ─────────────────────────────

fn check_mixed<F>(body: &str, a: u64, expected: i64)
where
    F: FieldBackend + constraints::poseidon::PoseidonParamsProvider,
{
    let want = if expected < 0 {
        fe::<F>(expected.unsigned_abs()).neg()
    } else {
        fe::<F>(expected as u64)
    };
    assert_eq!(output::<F>(body, a), want, "{:?}: {body}", F::PRIME_ID);
}

#[test]
fn negative_var_mixed_with_signals_uses_the_target_field() {
    // A `var` holding a signal expression scaled and offset by -1.
    let scaled = "var k = -1; var s = a; s = s * k; b <== s + k;";
    in_every_field!(check_mixed(scaled, 6, -7));

    // The negative constant survives a loop that mixes vars and signals.
    let looped = "var k = 0 - 1; var acc = 0;\n\
                  for (var i = 0; i < 3; i++) { acc += a * k; k = k - 1; }\n\
                  b <== acc + k;";
    // acc = a * (-1 - 2 - 3) = -6a, k = -4.
    in_every_field!(check_mixed(looped, 6, -40));

    // Division by a negative constant: a * (1 / -2) * -2 == a.
    let divided = "var d = 1 / (0 - 2); signal t; t <== a * d; b <== t * (0 - 2);";
    in_every_field!(check_mixed(divided, 6, 6));
}

// ── Constants folded inside an inlined sub-template ─────────────────

fn check_sub_template<F>(a: u64)
where
    F: FieldBackend + constraints::poseidon::PoseidonParamsProvider,
{
    let source = "pragma circom 2.0.0;\n\
        template Half() { signal input in; signal output out; var half = 1 / 2; out <== in * half; }\n\
        template Neg() { signal input in; signal output out; var k = -1; out <== in * k; }\n\
        template T() {\n\
            signal input a; signal output b; signal output c;\n\
            component h = Half(); h.in <== a; b <== h.out;\n\
            component n = Neg(); n.in <== a; c <== n.out;\n\
        }\n\
        component main {public [a]} = T();\n";
    for optimize in [false, true] {
        let built = build_in::<F>(source, &[("a", a)], optimize)
            .unwrap_or_else(|e| panic!("{:?} [optimize={optimize}]: {e}", F::PRIME_ID));
        let b = built.value("b");
        assert_eq!(b.add(&b), fe::<F>(a), "{:?}: Half", F::PRIME_ID);
        assert_eq!(built.value("c"), fe::<F>(a).neg(), "{:?}: Neg", F::PRIME_ID);
    }
}

#[test]
fn sub_template_constants_use_the_target_field() {
    in_every_field!(check_sub_template(6));
}
