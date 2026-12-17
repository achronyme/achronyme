//! Regression tests for soundness audit finding C1: a Circom `var`
//! updated inside a var-only `for` loop lost its loop carry.
//!
//! Before the fix, a loop whose body contained only `var` arithmetic
//! stayed rolled as a `CircuitNode::For`. The body was lowered once
//! (so compile-time folding froze the first iteration's value) and the
//! instantiator's symbolic replay reset the SSA binding before every
//! iteration. `var w = 5; for (3 iters) { w = w + 10; }` therefore
//! emitted the constant 15 instead of 35 into the constraint system:
//! the circuit rejected the honest witness and accepted forged ones.
//!
//! Every shape below is compiled end to end (Circom → ProveIR →
//! instantiate → R1CS → witness → `cs.verify`) in four configurations:
//! `in` public / private × optimized / unoptimized. Each configuration
//! checks that
//!
//! 1. the honest witness verifies,
//! 2. the constrained output carries the fully-iterated value — the
//!    constraint side and the witness side agree on it, and
//! 3. a witness forged to the stale single-iteration value (what the
//!    bug used to accept) is rejected.

use std::collections::HashMap;

use memory::{Bn254Fr, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;

type Fe = FieldElement<Bn254Fr>;

/// Value fed to the `in` signal of the coefficient circuits.
const IN: u64 = 3;

struct Built {
    compiler: R1CSCompiler<Bn254Fr>,
    witness: Vec<Fe>,
    /// Signal values produced by the Circom witness walker (hints).
    hints: HashMap<String, Fe>,
}

/// Full pipeline. `optimize` toggles both the IR passes and the R1CS
/// linear elimination (the CLI default vs `--no-optimize`). Returns
/// `Err` when any stage rejects the inputs — compilation, witness
/// generation, or final R1CS verification.
fn build(source: &str, inputs: &[(&str, u64)], optimize: bool) -> Result<Built, String> {
    let compiled = circom::compile_to_prove_ir(source).map_err(|e| format!("compile: {e}"))?;
    let prove_ir = &compiled.prove_ir;
    let fe_captures: HashMap<String, Fe> = compiled
        .capture_values
        .iter()
        .map(|(k, v)| (k.clone(), Fe::from_u64(*v)))
        .collect();

    let mut program = prove_ir
        .instantiate(&fe_captures, Some(&compiled.output_names))
        .map_err(|e| format!("instantiate: {e}"))?;
    if optimize {
        ir::passes::optimize(&mut program);
    }

    let fe_inputs: HashMap<String, Fe> = inputs
        .iter()
        .map(|(k, v)| (k.to_string(), Fe::from_u64(*v)))
        .collect();
    let mut all_signals = circom::witness::compute_witness_hints_with_captures(
        prove_ir,
        &fe_inputs,
        &compiled.capture_values,
    )
    .map_err(|e| format!("witness hints: {e}"))?;
    for (name, fe) in &fe_captures {
        all_signals.entry(name.clone()).or_insert(*fe);
    }

    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    let mut witness = compiler
        .compile_ir_with_witness(&program, &all_signals)
        .map_err(|e| format!("r1cs compile: {e}"))?;
    // The unoptimized system is the ground truth: check it before
    // linear elimination can re-derive (and so mask) a violated wire.
    compiler
        .cs
        .verify(&witness)
        .map_err(|e| format!("r1cs verify: {e:?}"))?;

    if optimize {
        compiler.optimize_r1cs();
        if let Some(subs) = &compiler.substitution_map {
            for (var_idx, lc) in subs {
                witness[*var_idx] = lc.evaluate(&witness).unwrap();
            }
        }
        compiler
            .cs
            .verify(&witness)
            .map_err(|e| format!("optimized r1cs verify: {e:?}"))?;
    }

    Ok(Built {
        compiler,
        witness,
        hints: all_signals,
    })
}

/// `o <== in * w` after `setup` (declarations + the loop under test).
fn coeff_source(setup: &str, public_in: bool) -> String {
    let main = if public_in {
        "component main {public [in]} = T();"
    } else {
        "component main = T();"
    };
    format!(
        "pragma circom 2.0.0;\n\
         template T() {{\n\
             signal input in;\n\
             signal output o;\n\
             {setup}\n\
             o <== in * w;\n\
         }}\n\
         {main}\n"
    )
}

/// Check one source in one configuration: the output wire `out_wire`
/// must equal `expected`, and forging it to any of `stale` must be
/// rejected whenever the constraint tying it down still exists as an
/// independent row.
#[allow(clippy::too_many_arguments)]
fn check_output(
    what: &str,
    source: &str,
    inputs: &[(&str, u64)],
    out_wire: &str,
    expected: u64,
    stale: &[u64],
    public_in: bool,
    optimize: bool,
) {
    let cfg = format!("{what} [public_in={public_in}, optimize={optimize}]");
    let Built {
        compiler,
        witness,
        hints,
    } = build(source, inputs, optimize)
        .unwrap_or_else(|e| panic!("{cfg}: honest witness must be accepted, got: {e}"));

    let wire = compiler
        .bindings
        .get(out_wire)
        .copied()
        .unwrap_or_else(|| panic!("{cfg}: no wire `{out_wire}`"));
    assert_eq!(
        witness[wire.index()],
        Fe::from_u64(expected),
        "{cfg}: R1CS witness value of `{out_wire}`",
    );
    // The Circom witness walker must agree with the constraint side.
    if let Some(hint) = hints.get(out_wire) {
        assert_eq!(
            *hint,
            Fe::from_u64(expected),
            "{cfg}: witness-walker value of `{out_wire}`",
        );
    }

    // With `in` private and the system optimized, `o = c * in` is a
    // linear relation over a free witness wire and is eliminated: any
    // `o` then has a preimage `in`, so there is nothing to forge.
    if !public_in && optimize {
        return;
    }
    for &bad in stale {
        assert_ne!(bad, expected, "{cfg}: stale value equals expected");
        let mut forged = witness.clone();
        forged[wire.index()] = Fe::from_u64(bad);
        assert!(
            compiler.cs.verify(&forged).is_err(),
            "{cfg}: forged `{out_wire}` = {bad} (the pre-fix single-iteration value) \
             must be rejected",
        );
    }
}

/// Run a coefficient shape through all four configurations.
/// `expected` / `stale` are the values of `w`; the wire carries
/// `w * IN`.
fn check_coeff(what: &str, setup: &str, expected: u64, stale: &[u64]) {
    let stale_out: Vec<u64> = stale.iter().map(|s| s * IN).collect();
    for public_in in [true, false] {
        let source = coeff_source(setup, public_in);
        for optimize in [true, false] {
            check_output(
                what,
                &source,
                &[("in", IN)],
                "o",
                expected * IN,
                &stale_out,
                public_in,
                optimize,
            );
        }
    }
}

// ── The C1 reproducer shapes ────────────────────────────────────────

#[test]
fn assign_add_carry() {
    // 5 → 15 → 25 → 35. Pre-fix constant: 15.
    check_coeff(
        "w = w + 10",
        "var w = 5; for (var k = 0; k < 3; k++) { w = w + 10; }",
        35,
        &[15, 5, 25],
    );
}

#[test]
fn postfix_and_prefix_increment_carry() {
    // Pre-fix: `(w2) * (1) = (0)` — the coefficient was 0.
    check_coeff(
        "w++",
        "var w = 0; for (var k = 0; k < 3; k++) { w++; }",
        3,
        &[0, 1],
    );
    check_coeff(
        "++w",
        "var w = 0; for (var k = 0; k < 3; k++) { ++w; }",
        3,
        &[0, 1],
    );
}

#[test]
fn postfix_and_prefix_decrement_carry() {
    check_coeff(
        "w--",
        "var w = 10; for (var k = 0; k < 3; k++) { w--; }",
        7,
        &[10, 9],
    );
    check_coeff(
        "--w",
        "var w = 10; for (var k = 0; k < 3; k++) { --w; }",
        7,
        &[10, 9],
    );
}

#[test]
fn increment_outside_a_loop_is_not_stale() {
    // The compile-time tables must follow `w++` on its own, too.
    check_coeff("w++; w++;", "var w = 0; w++; w++;", 2, &[0, 1]);
    check_coeff("w--;", "var w = 4; w--;", 3, &[4]);
}

#[test]
fn self_doubling_carry() {
    // e = e + e: 1 → 2 → 4 → 8. Pre-fix: 2.
    check_coeff(
        "e = e + e",
        "var e = 1; var w = 0; for (var k = 0; k < 3; k++) { e = e + e; } w = e;",
        8,
        &[2, 1],
    );
    check_coeff(
        "w = w + w",
        "var w = 1; for (var k = 0; k < 3; k++) { w = w + w; }",
        8,
        &[2, 1],
    );
}

#[test]
fn compound_add_carry() {
    // Pre-fix: IR had `Mul(in, Const(15))` while the witness side
    // computed 35 — the honest prover was rejected.
    check_coeff(
        "w += 10",
        "var w = 5; for (var k = 0; k < 3; k++) { w += 10; }",
        35,
        &[15, 5],
    );
    check_coeff(
        "w -= 2",
        "var w = 20; for (var k = 0; k < 3; k++) { w -= 2; }",
        14,
        &[18, 20],
    );
}

#[test]
fn compound_mul_carry() {
    check_coeff(
        "w *= 2",
        "var w = 1; for (var k = 0; k < 3; k++) { w *= 2; }",
        8,
        &[2, 1],
    );
}

#[test]
fn carry_using_the_loop_variable() {
    // 0 + 0 + 1 + 2 = 3. Pre-fix: 2 (last iteration over the reset).
    check_coeff(
        "w += k",
        "var w = 0; for (var k = 0; k < 3; k++) { w += k; }",
        3,
        &[2, 0],
    );
    check_coeff(
        "w = w + k",
        "var w = 0; for (var k = 0; k < 3; k++) { w = w + k; }",
        3,
        &[2, 0],
    );
    // 1 → 2 → 5 → 12. Pre-fix: 4.
    check_coeff(
        "w = w * 2 + k",
        "var w = 1; for (var k = 0; k < 3; k++) { w = w * 2 + k; }",
        12,
        &[4, 2, 5],
    );
}

#[test]
fn conditional_carry() {
    // 1 → 1 → 3 → 9. Pre-fix: 3.
    check_coeff(
        "if (k >= 1) { w = w * 3; }",
        "var w = 1; for (var k = 0; k < 3; k++) { if (k >= 1) { w = w * 3; } }",
        9,
        &[3, 1],
    );
    // 1 → 2 → 7 → 12. Pre-fix: 6.
    check_coeff(
        "if / else carry",
        "var w = 1; for (var k = 0; k < 3; k++) { if (k == 0) { w = w + 1; } else { w = w + 5; } }",
        12,
        &[6, 2],
    );
    check_coeff(
        "ternary carry",
        "var w = 1; for (var k = 0; k < 3; k++) { w = (k >= 1) ? w * 3 : w; }",
        9,
        &[3, 1],
    );
}

#[test]
fn nested_var_only_loops_updating_an_outer_var() {
    check_coeff(
        "nested w = w + 1",
        "var w = 0; for (var i = 0; i < 3; i++) { for (var j = 0; j < 4; j++) { w = w + 1; } }",
        12,
        &[1, 3, 4],
    );
    // Σ_{i<3} Σ_{j<4} (i + j) = 12 + 18 = 30.
    check_coeff(
        "nested w += i + j",
        "var w = 0; for (var i = 0; i < 3; i++) { for (var j = 0; j < 4; j++) { w += i + j; } }",
        30,
        &[5, 0],
    );
    // Writes at both nesting levels: 3 * (1 + 2 * 3) = 21.
    check_coeff(
        "nested, writes at both levels",
        "var w = 0; for (var i = 0; i < 3; i++) { w += 1; for (var j = 0; j < 2; j++) { w += 3; } }",
        21,
        &[4, 7],
    );
    // Inner iterator pre-declared at template scope (circomlib style).
    check_coeff(
        "nested, pre-declared iterators",
        "var i; var j; var w = 0; for (i = 0; i < 3; i++) { for (j = 0; j < 4; j++) { w++; } }",
        12,
        &[0, 1, 4],
    );
}

#[test]
fn empty_var_only_loop_leaves_the_var_untouched() {
    // Pre-fix this did not even instantiate: the single body emission
    // leaked a binding no iteration ever defined.
    check_coeff(
        "empty: w = w + 10",
        "var w = 5; for (var k = 0; k < 0; k++) { w = w + 10; }",
        5,
        &[15],
    );
    check_coeff(
        "empty: w = 99",
        "var w = 5; for (var k = 0; k < 0; k++) { w = 99; }",
        5,
        &[99],
    );
    check_coeff(
        "empty: w++",
        "var w = 5; for (var k = 3; k < 3; k++) { w++; }",
        5,
        &[6],
    );
}

#[test]
fn overwrite_without_carry_keeps_the_last_iteration() {
    // Not a carry, but the final value still escapes the loop.
    check_coeff(
        "w = k",
        "var w = 5; for (var k = 0; k < 3; k++) { w = k; }",
        2,
        &[5, 0],
    );
    check_coeff(
        "w = k (8 iters)",
        "var w = 5; for (var k = 0; k < 8; k++) { w = k; }",
        7,
        &[5, 0],
    );
}

#[test]
fn several_vars_carried_together() {
    // w: 5 + 1 + 2 + 4 = 12; e: 1 → 8.
    check_coeff(
        "w += e; e *= 2",
        "var w = 5; var e = 1; for (var k = 0; k < 3; k++) { w += e; e *= 2; }",
        12,
        &[6, 5],
    );
    // Fibonacci swap through a body-local temp: (1,1) → … → (8,13).
    // No compound assign and no self-referential RHS — the carry is
    // threaded through `t`.
    check_coeff(
        "fibonacci swap",
        "var a = 1; var b = 1; var w = 0; \
         for (var k = 0; k < 5; k++) { var t = a + b; a = b; b = t; } w = b;",
        13,
        &[2, 1],
    );
}

#[test]
fn uninitialised_var_assigned_before_the_loop() {
    check_coeff(
        "var w; w = 0; loop",
        "var w; w = 0; for (var k = 0; k < 3; k++) { w = w + 10; }",
        30,
        &[10, 0],
    );
}

#[test]
fn loop_bound_from_a_local_var_and_descending_loop() {
    check_coeff(
        "bound from var",
        "var n = 3; var w = 5; for (var k = 0; k < n; k++) { w = w + 10; }",
        35,
        &[15],
    );
    check_coeff(
        "inclusive bound",
        "var w = 5; for (var k = 0; k <= 2; k++) { w = w + 10; }",
        35,
        &[15],
    );
    // k = 2, 1, 0: 1 → 4 → 9 → 18.
    check_coeff(
        "descending",
        "var w = 1; for (var k = 2; k != -1; k--) { w = w * 2 + k; }",
        18,
        &[4, 2],
    );
}

/// Four or more iterations route an unrolled loop through the
/// memoized capture/replay path, which must not replay iteration 0's
/// folded constants for a carried body.
#[test]
fn carries_survive_the_memoized_unroll() {
    check_coeff(
        "w = w + 10 (8 iters)",
        "var w = 5; for (var k = 0; k < 8; k++) { w = w + 10; }",
        85,
        &[15, 5],
    );
    check_coeff(
        "w++ (8 iters)",
        "var w = 0; for (var k = 0; k < 8; k++) { w++; }",
        8,
        &[0, 1],
    );
    check_coeff(
        "w *= 2 (8 iters)",
        "var w = 1; for (var k = 0; k < 8; k++) { w *= 2; }",
        256,
        &[2, 1],
    );
    check_coeff(
        "w += k (8 iters)",
        "var w = 0; for (var k = 0; k < 8; k++) { w += k; }",
        28,
        &[7, 0],
    );
    // (1,1) → 8 swaps → b = 55.
    check_coeff(
        "fibonacci swap (8 iters)",
        "var a = 1; var b = 1; var w = 0; \
         for (var k = 0; k < 8; k++) { var t = a + b; a = b; b = t; } w = b;",
        55,
        &[2, 1],
    );
}

// ── Inlined sub-template ────────────────────────────────────────────

fn sub_template_source(public_in: bool) -> String {
    let main = if public_in {
        "component main {public [in]} = T();"
    } else {
        "component main = T();"
    };
    // `Sub` carries two local vars across var-only loops whose bound
    // is its template parameter; `T` also runs its own carry so both
    // the inlined and the top-level classification are exercised.
    format!(
        "pragma circom 2.0.0;\n\
         template Sub(n) {{\n\
             signal input a;\n\
             signal output b;\n\
             var w = 5;\n\
             for (var k = 0; k < n; k++) {{ w = w + 10; }}\n\
             var e = 1;\n\
             for (var k = 0; k < n; k++) {{ e *= 2; }}\n\
             var c = 0;\n\
             for (var k = 0; k < n; k++) {{ c++; }}\n\
             b <== a * (w + e + c);\n\
         }}\n\
         template T() {{\n\
             signal input in;\n\
             signal output o;\n\
             var m = 1;\n\
             for (var k = 0; k < 2; k++) {{ m = m * 3; }}\n\
             component s = Sub(3);\n\
             s.a <== in * m;\n\
             o <== s.b;\n\
         }}\n\
         {main}\n"
    )
}

#[test]
fn var_only_loop_inside_an_inlined_sub_template() {
    // Sub: w = 35, e = 8, c = 3 → 46. T: m = 9. o = in * 9 * 46.
    let expected = IN * 9 * 46;
    // Pre-fix values: w = 15, e = 2, c = 0 (→ 17), m = 3.
    let stale = [IN * 3 * 17, IN * 9 * 17, IN * 3 * 46];
    for public_in in [true, false] {
        let source = sub_template_source(public_in);
        for optimize in [true, false] {
            check_output(
                "inlined sub-template",
                &source,
                &[("in", IN)],
                "o",
                expected,
                &stale,
                public_in,
                optimize,
            );
        }
    }
}

// ── Split3: the forged-proof reproducer ─────────────────────────────

fn split3_source(public_x: bool) -> String {
    let main = if public_x {
        "component main {public [x]} = Split3();"
    } else {
        "component main = Split3();"
    };
    format!(
        "pragma circom 2.0.0;\n\
         template Split3() {{\n\
             signal input x; signal input hi; signal input lo; signal input b[3];\n\
             signal output q;\n\
             var w = 1;\n\
             for (var k = 0; k < 3; k++) {{ w = w * 2; }}\n\
             var lc = 0; var e = 1;\n\
             for (var i = 0; i < 3; i++) {{\n\
                 b[i] * (b[i] - 1) === 0;\n\
                 lc += b[i] * e;\n\
                 e = e + e;\n\
             }}\n\
             lc === lo;\n\
             x === hi * w + lo;\n\
             q <== hi;\n\
         }}\n\
         {main}\n"
    )
}

fn split3_inputs(x: u64, hi: u64, lo: u64, b: [u64; 3]) -> Vec<(&'static str, u64)> {
    vec![
        ("x", x),
        ("hi", hi),
        ("lo", lo),
        ("b_0", b[0]),
        ("b_1", b[1]),
        ("b_2", b[2]),
    ]
}

/// `q = x >> 3` with the weight `w = 8` computed in a var-only loop.
/// Pre-fix the constraint read `x === hi * 2 + lo`, so for `x = 13`
/// the honest `hi = 1` was rejected while `hi = 4` and `hi = 6` were
/// accepted — and a Groth16 proof with `q = 4` verified.
#[test]
fn split3_accepts_the_honest_witness_and_rejects_forged_ones() {
    for public_x in [true, false] {
        let source = split3_source(public_x);
        for optimize in [true, false] {
            let cfg = format!("Split3 [public_x={public_x}, optimize={optimize}]");

            let honest = build(&source, &split3_inputs(13, 1, 5, [1, 0, 1]), optimize)
                .unwrap_or_else(|e| panic!("{cfg}: honest witness rejected: {e}"));
            let q = honest.compiler.bindings["q"];
            assert_eq!(honest.witness[q.index()], Fe::from_u64(1), "{cfg}: q");

            // 13 = 4 * 2 + 5: satisfied the pre-fix constraint.
            let forged = build(&source, &split3_inputs(13, 4, 5, [1, 0, 1]), optimize);
            assert!(
                forged.is_err(),
                "{cfg}: forged hi=4, lo=5, b=[1,0,1] must be rejected",
            );
            // 13 = 6 * 2 + 1: satisfied the pre-fix constraint.
            let forged = build(&source, &split3_inputs(13, 6, 1, [1, 0, 0]), optimize);
            assert!(
                forged.is_err(),
                "{cfg}: forged hi=6, lo=1, b=[1,0,0] must be rejected",
            );

            // Other honest splits of the same circuit.
            for (x, hi, lo, b) in [
                (0u64, 0u64, 0u64, [0u64, 0, 0]),
                (7, 0, 7, [1, 1, 1]),
                (8, 1, 0, [0, 0, 0]),
                (63, 7, 7, [1, 1, 1]),
            ] {
                build(&source, &split3_inputs(x, hi, lo, b), optimize)
                    .unwrap_or_else(|e| panic!("{cfg}: honest x={x} rejected: {e}"));
            }
            // And dishonest ones: wrong quotient, non-canonical `lo`.
            for (x, hi, lo, b) in [(13u64, 2u64, 5u64, [1u64, 0, 1]), (13, 0, 13, [1, 0, 1])] {
                assert!(
                    build(&source, &split3_inputs(x, hi, lo, b), optimize).is_err(),
                    "{cfg}: x={x}, hi={hi}, lo={lo} must be rejected",
                );
            }
        }
    }
}

/// Mutating the honest Split3 witness: once `x` is public, no other
/// quotient wire value may satisfy the system.
#[test]
fn split3_forged_quotient_wire_is_rejected() {
    let source = split3_source(true);
    for optimize in [true, false] {
        let Built {
            compiler, witness, ..
        } = build(&source, &split3_inputs(13, 1, 5, [1, 0, 1]), optimize).expect("honest");
        for name in ["q", "hi"] {
            let Some(wire) = compiler.bindings.get(name).copied() else {
                continue;
            };
            // A wire the optimizer substituted away (`hi` becomes
            // `(x - lo) / 8`) no longer appears in any constraint, so
            // overwriting it is not a forgery; the public `q` always
            // survives.
            let eliminated = compiler
                .substitution_map
                .as_ref()
                .is_some_and(|subs| subs.iter().any(|(idx, _)| *idx == wire.index()));
            if eliminated {
                assert_ne!(name, "q", "the public output must not be eliminated");
                continue;
            }
            for bad in [4u64, 6, 0, 2] {
                let mut forged = witness.clone();
                forged[wire.index()] = Fe::from_u64(bad);
                assert!(
                    compiler.cs.verify(&forged).is_err(),
                    "Split3 [optimize={optimize}]: `{name}` = {bad} must be rejected",
                );
            }
        }
    }
}

// ── Scoping ─────────────────────────────────────────────────────────

/// A `var` declared inside the loop body is loop-local: updating it
/// is not a write to anything outside the loop.
#[test]
fn body_local_var_does_not_leak_into_the_carry() {
    // `t` is redeclared every iteration; `w` accumulates its value.
    // t = k + 1 → w = 1 + 2 + 3 = 6.
    check_coeff(
        "body-local scratch",
        "var w = 0; for (var k = 0; k < 3; k++) { var t = k; t = t + 1; w += t; }",
        6,
        &[3, 1],
    );
}

/// Circom scopes a `var` to its block, so a `var w` declared inside
/// the loop body shadows the outer `w` and must leave it untouched.
///
/// Ignored: the lowering has no block scoping for `var` — a
/// same-named declaration in a nested block rebinds the outer name
/// even with no loop involved (`if (c) { var w = 7; }` already
/// clobbers `w`). That is a separate, pre-existing gap outside the
/// loop-carry finding; the loop classifier itself already treats the
/// shadowed write as body-local (see
/// `outer_var_predicate_respects_lexical_scoping`).
#[test]
#[ignore = "pre-existing: Circom `var` block scoping is not implemented in the lowering (not C1)"]
fn shadowed_var_in_loop_body_does_not_clobber_the_outer_var() {
    check_coeff(
        "shadowed var w",
        "var w = 5; for (var k = 0; k < 3; k++) { var w = 0; w = w + 10; }",
        5,
        &[10, 30],
    );
}

// ════════════════════════════════════════════════════════════════════
// Round 2 — adversarial review findings
// ════════════════════════════════════════════════════════════════════

/// `o <== in * <coeff>` after `setup`, for shapes whose coefficient is
/// not named `w`.
fn coeff_source_of(setup: &str, coeff: &str, public_in: bool) -> String {
    coeff_source(setup, public_in).replace("o <== in * w;", &format!("o <== in * ({coeff});"))
}

/// [`check_coeff`] with an arbitrary coefficient expression.
fn check_coeff_of(what: &str, setup: &str, coeff: &str, expected: u64, stale: &[u64]) {
    let stale_out: Vec<u64> = stale.iter().map(|s| s * IN).collect();
    for public_in in [true, false] {
        let source = coeff_source_of(setup, coeff, public_in);
        assert!(source.contains(coeff), "coefficient not substituted");
        for optimize in [true, false] {
            check_output(
                what,
                &source,
                &[("in", IN)],
                "o",
                expected * IN,
                &stale_out,
                public_in,
                optimize,
            );
        }
    }
}

/// `signal output o[n]` filled by `body`; every `o[i]` must equal
/// `expected[i] * in`, and forging it to `stale[i] * in` must fail.
fn check_coeff_array(what: &str, body: &str, expected: &[u64], stale: &[u64]) {
    let n = expected.len();
    for public_in in [true, false] {
        let main = if public_in {
            "component main {public [in]} = T();"
        } else {
            "component main = T();"
        };
        let source = format!(
            "pragma circom 2.0.0;\n\
             template T() {{\n\
                 signal input in;\n\
                 signal output o[{n}];\n\
                 {body}\n\
             }}\n\
             {main}\n"
        );
        for optimize in [true, false] {
            for (i, &want) in expected.iter().enumerate() {
                let bad: Vec<u64> = stale
                    .iter()
                    .filter(|&&s| s != want)
                    .map(|s| s * IN)
                    .collect();
                check_output(
                    &format!("{what} (o[{i}])"),
                    &source,
                    &[("in", IN)],
                    &format!("o_{i}"),
                    want * IN,
                    &bad,
                    public_in,
                    optimize,
                );
            }
        }
    }
}

// ── Finding 1: memoized unroll vs compile-time `var` state ──────────

/// `w = k` evicts `w` from the constant tables during the capture;
/// the post-capture env reset must not resurrect the pre-loop value.
#[test]
fn memoized_overwrite_is_not_resurrected_after_the_loop() {
    // 7 + 10. Pre-fix: 1 + 10 (the pre-loop `w`).
    check_coeff(
        "w = k (8 iters); w = w + 10",
        "var w = 1; for (var k = 0; k < 8; k++) { w = k; } w = w + 10;",
        17,
        &[11, 10, 1],
    );
    check_coeff_of(
        "w = k (8 iters); var z = w + 10",
        "var w = 1; for (var k = 0; k < 8; k++) { w = k; } var z = w + 10;",
        "z",
        17,
        &[11, 10, 1],
    );
    // Constant overwrite: the loop's value replaces the pre-loop one.
    check_coeff(
        "w = 5 (8 iters); w = w + 10",
        "var w = 1; for (var k = 0; k < 8; k++) { w = 5; } w = w + 10;",
        15,
        &[11],
    );
    // A body-local declaration of the same name (no block scoping in
    // the lowering) must not leave the pre-loop constant behind
    // either: the value read after the loop is whatever the SSA
    // binding holds, and constraint side and witness side must agree.
    let source = coeff_source(
        "var w = 1; for (var k = 0; k < 8; k++) { var t = 2; t = k; } w = w + 10;",
        true,
    );
    for optimize in [true, false] {
        check_output(
            "unrelated local",
            &source,
            &[("in", IN)],
            "o",
            11 * IN,
            &[],
            true,
            optimize,
        );
    }
}

/// An `if` on the loop variable folds per iteration under the direct
/// unroll; the memoized capture must not treat it as a runtime branch
/// and drop the taken branch's compile-time value.
#[test]
fn memoized_branch_on_the_loop_variable_keeps_the_taken_branch() {
    // Outer `w`, reset every iteration, conditionally overwritten.
    check_coeff_array(
        "w = 5; if (k == 0) { w = 9; } var y = w",
        "var w = 1; for (var k = 0; k < 8; k++) { \
             w = 5; if (k == 0) { w = 9; } var y = w; o[k] <== in * y; }",
        &[9, 5, 5, 5, 5, 5, 5, 5],
        &[5, 9, 1],
    );
    // Same shape over a loop-local `var`.
    check_coeff_array(
        "var w = 5; if (k == 0) { w = 9; } var y = w",
        "for (var k = 0; k < 8; k++) { \
             var w = 5; if (k == 0) { w = 9; } var y = w; o[k] <== in * y; }",
        &[9, 5, 5, 5, 5, 5, 5, 5],
        &[5, 9],
    );
    // if / else, both branches assigning.
    check_coeff_array(
        "if (k < 3) { w = 2; } else { w = 7; }",
        "for (var k = 0; k < 8; k++) { \
             var w = 0; if (k < 3) { w = 2; } else { w = 7; } o[k] <== in * w; }",
        &[2, 2, 2, 7, 7, 7, 7, 7],
        &[0, 2, 7],
    );
    // Branch on a `var` the body derives from the loop variable.
    check_coeff_array(
        "w = k; if (w == 2) { y = 4; }",
        "for (var k = 0; k < 8; k++) { \
             var w = 0; var y = 1; w = k; if (w == 2) { y = 4; } o[k] <== in * y; }",
        &[1, 1, 4, 1, 1, 1, 1, 1],
        &[4, 1],
    );
}

/// Loop-local `var` rebound from the loop variable, read through a
/// second `var`.
#[test]
fn memoized_loop_local_var_assigned_from_the_loop_variable() {
    check_coeff_array(
        "var w = 5; w = k + 1; var y = w",
        "for (var k = 0; k < 8; k++) { var w = 5; w = k + 1; var y = w; o[k] <== in * y; }",
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[5, 1],
    );
}

/// A conditional write whose value is only read after the loop.
#[test]
fn memoized_conditional_write_read_after_the_loop() {
    // 5 + 1. Pre-fix: 1 + 1.
    check_coeff(
        "if (k == 0) { w = 5; } (8 iters); w++",
        "var w = 1; for (var k = 0; k < 8; k++) { if (k == 0) { w = 5; } } w++;",
        6,
        &[2, 1, 5],
    );
    check_coeff(
        "if (k == 7) { w = 5; } (8 iters); w = w + 10",
        "var w = 1; for (var k = 0; k < 8; k++) { if (k == 7) { w = 5; } } w = w + 10;",
        15,
        &[11],
    );
}

/// Serialises the tests that flip `R1PP_ENABLED` (read on every
/// `lower_for_loop` call in debug builds). Every other test in this
/// file must hold under either value, so they need no guard.
static R1PP_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Build `source` with the memoized unroll forced off / on and return
/// a fingerprint of the constraint system plus the full witness.
fn fingerprint_in_mode(source: &str, r1pp: &str, optimize: bool) -> (String, Vec<Fe>) {
    let _lock = R1PP_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let prior = std::env::var("R1PP_ENABLED").ok();
    // SAFETY: guarded by `R1PP_ENV_LOCK`; no other test in this binary
    // writes the variable.
    unsafe { std::env::set_var("R1PP_ENABLED", r1pp) };
    let built = build(source, &[("in", IN)], optimize);
    unsafe {
        match prior {
            Some(v) => std::env::set_var("R1PP_ENABLED", v),
            None => std::env::remove_var("R1PP_ENABLED"),
        }
    }
    let built = built.unwrap_or_else(|e| panic!("R1PP_ENABLED={r1pp}: {e}\n{source}"));
    let shape = format!(
        "vars={} pub={} {:?}",
        built.compiler.cs.num_variables(),
        built.compiler.cs.num_pub_inputs(),
        built.compiler.cs.constraints(),
    );
    (shape, built.witness)
}

/// The direct unroll (`R1PP_ENABLED=0`) and the memoized unroll
/// (`R1PP_ENABLED=1`) must emit the same R1CS and the same witness for
/// every `>= 4`-iteration shape in this file.
#[test]
fn direct_and_memoized_unroll_agree() {
    let scalar = |setup: &str| coeff_source(setup, true);
    let array = |body: &str| {
        format!(
            "pragma circom 2.0.0;\n\
             template T() {{ signal input in; signal output o[8]; {body} }}\n\
             component main {{public [in]}} = T();\n"
        )
    };
    let sources = [
        scalar("var w = 1; for (var k = 0; k < 8; k++) { w = k; } w = w + 10;"),
        scalar("var w = 1; for (var k = 0; k < 8; k++) { w = 5; } w = w + 10;"),
        scalar("var w = 1; for (var k = 0; k < 8; k++) { if (k == 0) { w = 5; } } w++;"),
        scalar("var w = 5; for (var k = 0; k < 8; k++) { w = w + 10; }"),
        scalar("var w = 0; for (var k = 0; k < 8; k++) { w++; }"),
        scalar("var w = 5; var z = 0; for (var k = 0; k < 8; k++) { (w, z) = (w + 10, k); }"),
        scalar("var a = 1; var b = 1; var w = 0; for (var k = 0; k < 8; k++) { (a, b) = (b + 1, 7); } w = a;"),
        scalar("var w = 0; var j; for (var k = 0; k < 8; k++) { for (j = 0; j < 2; j++) { w++; } }"),
        array("var w = 1; for (var k = 0; k < 8; k++) { w = 5; if (k == 0) { w = 9; } var y = w; o[k] <== in * y; }"),
        array("for (var k = 0; k < 8; k++) { var w = 5; if (k == 0) { w = 9; } var y = w; o[k] <== in * y; }"),
        array("for (var k = 0; k < 8; k++) { var w = 5; w = k + 1; var y = w; o[k] <== in * y; }"),
        array("for (var k = 0; k < 8; k++) { var w = 0; var y = 1; w = k; if (w == 2) { y = 4; } o[k] <== in * y; }"),
        array("var a = 1; var b = 2; for (var k = 0; k < 8; k++) { (a, b) = (b, a + b); o[k] <== in * a; }"),
        array("var w = 3; for (var k = 0; k < 8; k++) { w = 4; o[k] <== in * w; }"),
        array("for (var k = 0; k < 8; k++) { o[k] <== in * (k + 1); }"),
    ];
    for source in &sources {
        for optimize in [false, true] {
            let direct = fingerprint_in_mode(source, "0", optimize);
            let memoized = fingerprint_in_mode(source, "1", optimize);
            assert_eq!(
                direct.1, memoized.1,
                "witness differs between R1PP_ENABLED=0 and =1 (optimize={optimize}):\n{source}",
            );
            assert_eq!(
                direct.0, memoized.0,
                "R1CS differs between R1PP_ENABLED=0 and =1 (optimize={optimize}):\n{source}",
            );
        }
    }
}

// ── Finding 2: tuple destructuring ──────────────────────────────────

#[test]
fn tuple_destructuring_carry() {
    // 5 → 15 → 25 → 35. Pre-fix: 15 (loop left rolled).
    check_coeff(
        "(w, z) = (w + 10, k) after w = 0; w = 5",
        "var w = 0; w = 5; var z = 0; for (var k = 0; k < 3; k++) { (w, z) = (w + 10, k); }",
        35,
        &[15, 5],
    );
    check_coeff(
        "(w, z) = (w + 10, k)",
        "var w = 5; var z = 0; for (var k = 0; k < 3; k++) { (w, z) = (w + 10, k); }",
        35,
        &[15, 5],
    );
    // The non-carried element still escapes with its last value.
    check_coeff_of(
        "(w, z) = (w + 10, k): z",
        "var w = 5; var z = 9; for (var k = 0; k < 3; k++) { (w, z) = (w + 10, k); }",
        "z",
        2,
        &[9, 0],
    );
    check_coeff(
        "(w, z) = (w + 10, k) (8 iters, memoized range)",
        "var w = 5; var z = 0; for (var k = 0; k < 8; k++) { (w, z) = (w + 10, k); }",
        85,
        &[15, 5],
    );
    // `_` placeholder.
    check_coeff(
        "(w, _) = (w + 10, k)",
        "var w = 5; for (var k = 0; k < 3; k++) { (w, _) = (w + 10, k); }",
        35,
        &[15, 5],
    );
}

#[test]
fn nested_tuple_destructuring_carry() {
    check_coeff(
        "((w, z), u) = ((w + 10, k), 1)",
        "var w = 5; var z = 0; var u = 0; \
         for (var k = 0; k < 3; k++) { ((w, z), u) = ((w + 10, k), 1); }",
        35,
        &[15, 5],
    );
}

/// A carry threaded from one tuple element to another. The shape is
/// chosen so the result does not depend on whether the elements are
/// assigned in sequence or simultaneously: after the first iteration
/// `b` is 7, so `a` settles at 8.
#[test]
fn tuple_carry_between_elements() {
    for iters in [3, 8] {
        check_coeff(
            &format!("(a, b) = (b + 1, 7) ({iters} iters)"),
            &format!(
                "var a = 1; var b = 1; var w = 0; \
                 for (var k = 0; k < {iters}; k++) {{ (a, b) = (b + 1, 7); }} w = a;"
            ),
            8,
            &[2, 1],
        );
    }
}

/// Tuple swap inside a loop must behave exactly like the same
/// statements written out by hand, per iteration, including when the
/// carried value feeds a constraint in the body.
#[test]
fn tuple_swap_loop_matches_the_hand_unrolled_body() {
    let source = |body: &str| {
        format!(
            "pragma circom 2.0.0;\n\
             template T() {{ signal input in; signal output o[8]; var a = 1; var b = 2; {body} }}\n\
             component main {{public [in]}} = T();\n"
        )
    };
    let looped = source("for (var k = 0; k < 8; k++) { (a, b) = (b, a + b); o[k] <== in * a; }");
    let by_hand: String = (0..8)
        .map(|k| format!("(a, b) = (b, a + b); o[{k}] <== in * a; "))
        .collect();
    let by_hand = source(&by_hand);
    for optimize in [false, true] {
        let l = build(&looped, &[("in", IN)], optimize).expect("looped swap");
        let h = build(&by_hand, &[("in", IN)], optimize).expect("hand-unrolled swap");
        let mut distinct = std::collections::HashSet::new();
        for k in 0..8 {
            let name = format!("o_{k}");
            let lv = l.witness[l.compiler.bindings[&name].index()];
            let hv = h.witness[h.compiler.bindings[&name].index()];
            assert_eq!(lv, hv, "o[{k}] (optimize={optimize})");
            distinct.insert(format!("{lv:?}"));
        }
        // A frozen carry would repeat iteration 0's value 8 times.
        assert!(distinct.len() > 2, "swap did not carry: {distinct:?}");
    }
}

/// An indexed element inside a tuple is a partial write: it must not
/// count as a fresh per-iteration value for the whole array.
#[test]
fn tuple_with_an_indexed_element_carries() {
    for iters in [3, 8] {
        check_coeff_of(
            &format!("(a[0], b) = (a[0] + 1, k) ({iters} iters)"),
            &format!(
                "var a[2]; var b = 0; \
                 for (var k = 0; k < {iters}; k++) {{ (a[0], b) = (a[0] + 1, k); }}"
            ),
            "a[0]",
            iters,
            &[1, 0],
        );
    }
}

/// `(w, z) = Anon()(…)` rebinds `w` / `z` through the tuple path; the
/// loop must unroll (the names are outer) and stay sound for a
/// memoizable iteration count.
#[test]
fn tuple_from_an_anonymous_component_in_a_loop() {
    for iters in [3, 8] {
        for public_in in [true, false] {
            let main = if public_in {
                "component main {public [in]} = T();"
            } else {
                "component main = T();"
            };
            let source = format!(
                "pragma circom 2.0.0;\n\
                 template Two() {{ signal input a; signal output x; signal output y; \
                     x <== a + 1; y <== a + 2; }}\n\
                 template T() {{\n\
                     signal input in; signal output o;\n\
                     var w = 0; var z = 0;\n\
                     for (var k = 0; k < {iters}; k++) {{ (w, z) = Two()(in); }}\n\
                     o <== in * w;\n\
                 }}\n\
                 {main}\n"
            );
            for optimize in [true, false] {
                // w = in + 1 → o = in * (in + 1).
                check_output(
                    &format!("anon tuple ({iters} iters)"),
                    &source,
                    &[("in", IN)],
                    "o",
                    IN * (IN + 1),
                    &[0],
                    public_in,
                    optimize,
                );
            }
        }
    }
}

// ── Finding 3: `w++` and stale precomputed constants ────────────────

#[test]
fn later_var_declarations_see_the_updated_value() {
    // Pre-fix: `z` folded to the precomputed 0 at its use site.
    check_coeff_of(
        "w++; w++; var z = w",
        "var w = 0; w++; w++; var z = w;",
        "z",
        2,
        &[0, 1],
    );
    check_coeff_of(
        "loop of w++; var z = w",
        "var w = 0; for (var k = 0; k < 3; k++) { w++; } var z = w;",
        "z",
        3,
        &[0, 1],
    );
    check_coeff_of(
        "w = w + 10; var z = w * 2",
        "var w = 5; w = w + 10; var z = w * 2;",
        "z",
        30,
        &[10, 15],
    );
    check_coeff_of(
        "w += 10; var z = w * 2",
        "var w = 5; w += 10; var z = w * 2;",
        "z",
        30,
        &[10, 15],
    );
    // Deferred initialiser (`var z; z = …;`) goes through the same
    // precompute seeding.
    check_coeff_of(
        "w = w + 10; var z; z = w * 2",
        "var w = 5; w = w + 10; var z; z = w * 2;",
        "z",
        30,
        &[10, 15],
    );
    // Transitive: `y` is derived from the corrected `z`.
    check_coeff_of(
        "w--; var z = w; var y = z + 1",
        "var w = 5; w--; var z = w; var y = z + 1;",
        "y",
        5,
        &[6],
    );
    // Tuple-only reassignment.
    check_coeff_of(
        "(w, u) = (w + 10, 1); var z = w * 2",
        "var w = 5; var u = 0; (w, u) = (w + 10, 1); var z = w * 2;",
        "z",
        30,
        &[10, 15],
    );
}

// ── Finding 5: pre-declared nested loop iterator ────────────────────

#[test]
fn pre_declared_nested_iterator() {
    // `j` is declared at template scope and read after the nested
    // loop inside the enclosing body.
    check_coeff(
        "w += j after for (j = 0; j < 4; j++)",
        "var j; var w = 0; \
         for (var k = 0; k < 3; k++) { for (j = 0; j < 4; j++) { } w += j; }",
        12,
        &[0, 4, 9],
    );
    check_coeff(
        "nested pre-declared iterator, 8 outer iters",
        "var j; var w = 0; \
         for (var k = 0; k < 8; k++) { for (j = 0; j < 2; j++) { w++; } }",
        16,
        &[0, 2],
    );
}

/// After `for (j = 0; j < 4; j++)` over a pre-declared `j`, `j` holds
/// the exit value 4 — not its pre-loop value and not the last
/// iteration's 3.
#[test]
fn pre_declared_iterator_value_after_the_loop() {
    check_coeff_of(
        "j after for (j = 0; j < 4; j++) {}",
        "var j = 99; for (j = 0; j < 4; j++) { }",
        "j",
        4,
        &[99, 3, 0],
    );
    check_coeff_of(
        "j after a loop with signal work",
        "signal t[4]; var j = 99; for (j = 0; j < 4; j++) { t[j] <== in * (j + 1); }",
        "j",
        4,
        &[99, 3, 0],
    );
    check_coeff_of(
        "j after an 8-iteration loop",
        "signal t[8]; var j; for (j = 0; j < 8; j++) { t[j] <== in * (j + 1); }",
        "j",
        8,
        &[7, 0],
    );
    // Zero iterations: `j` keeps the init value.
    check_coeff_of(
        "j after an empty loop",
        "var j = 99; for (j = 2; j < 2; j++) { }",
        "j",
        2,
        &[99],
    );
    // Descending: `j` runs 2, 1, 0 and exits at -1, so `j + 2 == 1`.
    check_coeff_of(
        "j + 2 after a descending loop",
        "var j = 99; for (j = 2; j != -1; j--) { }",
        "j + 2",
        1,
        &[101, 2, 4],
    );
    // The stale pre-loop constant must not be visible inside the body.
    check_coeff_array(
        "pre-declared j read in the body",
        "var j; j = 99; for (j = 0; j < 4; j++) { var y = j + 1; o[j] <== in * y; }",
        &[1, 2, 3, 4],
        &[100],
    );
}

// ── Finding 6: uninitialised redeclaration ──────────────────────────

/// `var w;` inside the body over an existing outer `w` does not get a
/// fresh zero-initialised binding in the lowering, so the loop must
/// not be left rolled: constraint side and witness side have to agree
/// on one value.
#[test]
fn uninitialised_redeclaration_of_an_outer_var_stays_consistent() {
    let source = coeff_source(
        "var w = 5; for (var k = 0; k < 3; k++) { var w; w = w + 10; }",
        true,
    );
    for optimize in [true, false] {
        let built = build(&source, &[("in", IN)], optimize)
            .unwrap_or_else(|e| panic!("optimize={optimize}: {e}"));
        let wire = built.compiler.bindings["o"];
        let got = built.witness[wire.index()];
        assert_eq!(built.hints.get("o"), Some(&got), "witness walker disagrees");
        // 15 is the pre-fix rolled-loop value (first iteration only).
        assert_ne!(got, Fe::from_u64(15 * IN), "optimize={optimize}");
    }
}

// ════════════════════════════════════════════════════════════════════
// Round 3 — review findings
// ════════════════════════════════════════════════════════════════════

/// A full program: `templates` (helper templates), then `T` with
/// `signals` declarations and `body`, `in` public.
fn program(templates: &str, signals: &str, body: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         {templates}\n\
         template T() {{\n\
             {signals}\n\
             {body}\n\
         }}\n\
         component main {{public [in]}} = T();\n"
    )
}

/// Witness value of `wire` after a successful build.
fn wire_value(built: &Built, wire: &str) -> Fe {
    let var = built
        .compiler
        .bindings
        .get(wire)
        .copied()
        .unwrap_or_else(|| panic!("no wire `{wire}`"));
    built.witness[var.index()]
}

/// Direct and memoized unroll must produce the same R1CS and witness.
fn assert_modes_agree(source: &str) {
    for optimize in [false, true] {
        let direct = fingerprint_in_mode(source, "0", optimize);
        let memoized = fingerprint_in_mode(source, "1", optimize);
        assert_eq!(
            direct.1, memoized.1,
            "witness differs between R1PP_ENABLED=0 and =1 (optimize={optimize}):\n{source}",
        );
        assert_eq!(
            direct.0, memoized.0,
            "R1CS differs between R1PP_ENABLED=0 and =1 (optimize={optimize}):\n{source}",
        );
    }
}

// ── Finding 1: a loop that never runs leaves no fact behind ─────────

/// The body of `for (k = 0; k < 0; …)` is emitted once symbolically
/// and discarded. A constant it introduced must not be reused by the
/// code after the loop.
#[test]
fn empty_loop_does_not_leak_a_constant() {
    for bound in ["k < 0", "k < n"] {
        let source = program(
            "",
            "signal input in; signal output o;",
            &format!(
                "var n = 0; for (var k = 0; {bound}; k++) {{ var t = in + 777; }} o <== in + 777;"
            ),
        );
        for optimize in [true, false] {
            check_output(
                &format!("in + 777 after an empty loop ({bound})"),
                &source,
                &[("in", IN)],
                "o",
                IN + 777,
                &[IN, 777],
                true,
                optimize,
            );
        }
    }
}

/// Soundness: `!in` inside the dead body range-checks `in`, but that
/// check is discarded with the body. The `!in` after the loop must
/// enforce booleanity itself — `in = 2` (with `o = 1 - 2 = p - 1`)
/// has to be rejected.
#[test]
fn empty_loop_does_not_leak_a_boolean_fact() {
    let looped = program(
        "",
        "signal input in; signal output o;",
        "for (var k = 0; k < 0; k++) { var t = !in; } o <== !in;",
    );
    let plain = program("", "signal input in; signal output o;", "o <== !in;");
    for optimize in [true, false] {
        for (input, expected) in [(0u64, 1u64), (1, 0)] {
            for source in [&looped, &plain] {
                let built = build(source, &[("in", input)], optimize)
                    .unwrap_or_else(|e| panic!("in = {input} must be accepted: {e}"));
                assert_eq!(wire_value(&built, "o"), Fe::from_u64(expected));
            }
        }
        for source in [&looped, &plain] {
            assert!(
                build(source, &[("in", 2)], optimize).is_err(),
                "optimize={optimize}: non-boolean `in = 2` must be rejected:\n{source}",
            );
        }
        // Same constraint system with and without the dead loop.
        let shape = |source: &str| {
            let built = build(source, &[("in", 1)], optimize).unwrap();
            format!("{:?}", built.compiler.cs.constraints())
        };
        assert_eq!(shape(&looped), shape(&plain), "optimize={optimize}");
    }
}

// ── Finding 2: transitive loop dependence, `var` inside a runtime if ─

/// `y` depends on the loop variable through `t`; the nested bound
/// depends on it through `c`. Both unroll modes must compile this and
/// agree.
#[test]
fn nested_bound_depending_on_the_loop_variable_through_other_vars() {
    let source = program(
        "",
        "signal input in; signal output o[8];",
        "var t; for (var k = 0; k < 8; k++) { \
             t = k; var y = t; var c = 1; if (y == 2) { c = 3; } \
             var acc = 0; for (var j = 0; j < c; j++) { acc += 1; } \
             o[k] <== in * acc; }",
    );
    assert_modes_agree(&source);
    for optimize in [true, false] {
        let built = build(&source, &[("in", IN)], optimize).unwrap();
        for k in 0..8u64 {
            let want = if k == 2 { 3 } else { 1 };
            assert_eq!(
                wire_value(&built, &format!("o_{k}")),
                Fe::from_u64(IN * want),
                "o[{k}] (optimize={optimize})",
            );
        }
    }
    // Carbon's literal shape: empty nested body.
    assert_modes_agree(&program(
        "",
        "signal input in; signal output o[8];",
        "var t; for (var k = 0; k < 8; k++) { \
             t = k; var y = t; var c = 1; if (y == 2) { c = 3; } \
             for (var j = 0; j < c; j++) {} o[k] <== in * c; }",
    ));
}

/// A branch on a transitively loop-dependent `var` that redeclares an
/// outer-in-body `var`: iteration 2 takes the branch.
#[test]
fn branch_on_a_var_derived_from_the_loop_variable_redeclaring_a_var() {
    let body = "var t; for (var k = 0; k < 8; k++) { \
                    t = k; var y = t; var c = 1; if (y == 2) { var c = 9; } \
                    var z = c; o[k] <== in * z; }";
    check_coeff_array(
        "t = k; var y = t; if (y == 2) { var c = 9; } var z = c",
        body,
        &[1, 1, 9, 1, 1, 1, 1, 1],
        &[1, 9],
    );
    assert_modes_agree(&program("", "signal input in; signal output o[8];", body));
}

/// A runtime `if` whose branch *declares* `c` again: the pre-`if`
/// constant of `c` is dead afterwards, for `z` and for `c` alike.
#[test]
fn var_declared_inside_a_runtime_if_evicts_the_outer_constant() {
    let source = program(
        "",
        "signal input s; signal input in; signal output o;",
        "var c = 1; if (s == 0) { var c = 9; } var z = c; o <== in * (z - c);",
    );
    for optimize in [true, false] {
        for s in [0u64, 1] {
            // `z` and `c` are the same value whichever branch ran.
            // Pre-fix: `z` folded to the stale 1 → `in * (1 - c)`.
            let built = build(&source, &[("s", s), ("in", IN)], optimize)
                .unwrap_or_else(|e| panic!("s = {s}, optimize={optimize}: {e}"));
            assert_eq!(
                wire_value(&built, "o"),
                Fe::from_u64(0),
                "s = {s}, optimize={optimize}",
            );
            assert_eq!(built.hints.get("o"), Some(&Fe::from_u64(0)), "s = {s}");
        }
    }
    // The value itself, taken branch: `o <== in * z` with `z == 9`.
    let source = program(
        "",
        "signal input s; signal input in; signal output o;",
        "var c = 1; if (s == 0) { var c = 9; } var z = c; o <== in * z;",
    );
    for optimize in [true, false] {
        let built = build(&source, &[("s", 0), ("in", IN)], optimize)
            .unwrap_or_else(|e| panic!("s = 0, optimize={optimize}: {e}"));
        assert_eq!(
            wire_value(&built, "o"),
            Fe::from_u64(IN * 9),
            "optimize={optimize}",
        );
    }
}

// ── Finding 3: pre-declared iterator vs `known_constants` ───────────

/// The outer loop branches over signal work next to `var` updates
/// (the mixed signal / var unroll), so `j = 99` is evaluated at
/// compile time and written back to `known_constants`. The nested
/// `for (j = 0; …)` must drop that entry: inside its body `j` is the
/// iterator (pre-fix every `t[k * 4 + j]` folded to one stale slot
/// and the rest of `t` was never assigned), and after it `j` is the
/// exit value.
#[test]
fn pre_declared_iterator_with_a_seeded_constant_inside_a_mixed_loop() {
    let mixed = |iters: u64, tail: &str| {
        format!(
            "signal t[{total}]; signal u[2]; var j; var acc = 0; \
             for (var k = 0; k < 2; k++) {{ \
                 j = 99; acc += k; \
                 if (k == 0) {{ u[k] <== in; }} else {{ u[k] <== in * 2; }} \
                 for (j = 0; j < {iters}; j++) {{ t[k * {iters} + j] <== in * (j + 1); }} \
                 {tail} }}",
            total = 2 * iters,
        )
    };
    for iters in [2u64, 4, 8] {
        check_coeff_array(
            &format!("mixed loop, nested for (j = 0; j < {iters}; j++), then j"),
            &mixed(iters, "o[k] <== in * j;"),
            &[iters, iters],
            &[99, iters - 1, 0],
        );
    }
    // The last slot the nested loop wrote: `in * 4`.
    check_coeff_array(
        "mixed loop, nested for, then t[k * 4 + 3]",
        &mixed(4, "o[k] <== t[k * 4 + 3];"),
        &[4, 4],
        &[100],
    );
}

// ── Finding 5: anonymous components ─────────────────────────────────

const TWO: &str = "template Two() { signal input a; signal output x; signal output y; \
                   x <== a + 1; y <== a + 2; }";

/// `(w, z) = Two()(in)` rebinds `w` to a signal: its compile-time
/// value 5 must not survive into `var y = w * 2`.
#[test]
fn anonymous_component_tuple_evicts_the_target_constants() {
    let source = program(
        TWO,
        "signal input in; signal output o;",
        "var w = 5; var z = 0; (w, z) = Two()(in); var y = w * 2; o <== y;",
    );
    for optimize in [true, false] {
        // w = in + 1 → y = 2 * (in + 1). Pre-fix: 5 * 2.
        check_output(
            "var w = 5; (w, z) = Two()(in); var y = w * 2",
            &source,
            &[("in", IN)],
            "o",
            2 * (IN + 1),
            &[10],
            true,
            optimize,
        );
    }
}

/// Every iteration needs its own anonymous instance: the hint
/// `inv <-- 1 / a` and its constraint are per-`k`.
#[test]
fn anonymous_component_with_a_hint_in_a_memoizable_loop() {
    let source = program(
        "template Inv() { signal input a; signal output inv; signal output b; \
             inv <-- 1 / a; inv * a === 1; b <== a; }",
        "signal input in; signal output o[8];",
        "var w; var z; for (var k = 0; k < 8; k++) { (w, z) = Inv()(in + k); o[k] <== w; }",
    );
    assert_modes_agree(&source);
    for optimize in [true, false] {
        let built = build(&source, &[("in", IN)], optimize)
            .unwrap_or_else(|e| panic!("optimize={optimize}: {e}"));
        for k in 0..8u64 {
            let inv = wire_value(&built, &format!("o_{k}"));
            assert_eq!(
                inv.mul(&Fe::from_u64(IN + k)),
                Fe::from_u64(1),
                "o[{k}] must be 1 / (in + {k}) (optimize={optimize})",
            );
        }
    }
}

// ── Finding 6: redeclaration with a non-constant initialiser ────────

#[test]
fn redeclared_var_with_a_signal_initialiser_drops_the_bound_constant() {
    // Pre-fix: `y` folded to the first declaration's 1.
    check_coeff_of(
        "var z = 1; var z = in; var y = z",
        "var z = 1; var z = in; var y = z;",
        "y",
        IN,
        &[1],
    );
    let source = program(
        "",
        "signal input in; signal output o;",
        "var z = 1; var z = in; var y = z; o <== y;",
    );
    for optimize in [true, false] {
        check_output(
            "var z = 1; var z = in; var y = z; o <== y",
            &source,
            &[("in", IN)],
            "o",
            IN,
            &[1],
            true,
            optimize,
        );
    }
}
