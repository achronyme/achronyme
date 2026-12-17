//! Witness paths must reject inputs that violate a linear constraint
//! removed by O1 elimination (soundness audit finding H3).
//!
//! The reduced system never mentions an eliminated wire, so `cs.verify`
//! cannot notice a wrong value there. Both the compiler's witness fill and
//! `WitnessGenerator` therefore check the eliminated equations — the
//! retained substitution map after `optimize_r1cs()`, or the
//! eliminated-equation log after `optimize_r1cs_and_compact()` — instead of
//! overwriting eliminated wires from them.

use std::collections::HashMap;

use constraints::r1cs_optimize::EliminatedLinearError;
use ir_forge::test_utils::lower_circuit;
use memory::{Bn254Fr, FieldElement};
use zkc::error::R1CSError;
use zkc::r1cs_backend::R1CSCompiler;
use zkc::witness::{WitnessError, WitnessGenerator};

type Inputs = HashMap<String, FieldElement<Bn254Fr>>;

/// `c == a + b` is linear and eliminated; `d * d == o` survives.
const SOURCE: &str = "assert_eq(a + b, c)\nassert_eq(d * d, o)";

fn inputs(a: u64, b: u64, c: u64, d: u64, o: u64) -> Inputs {
    [("a", a), ("b", b), ("c", c), ("d", d), ("o", o)]
        .into_iter()
        .map(|(name, value)| (name.to_string(), FieldElement::from_u64(value)))
        .collect()
}

fn good() -> Inputs {
    inputs(2, 3, 5, 4, 16)
}

/// Violates only the eliminated `c == a + b`.
fn bad_linear() -> Inputs {
    inputs(2, 3, 7, 4, 16)
}

/// Violates `d * d == o`. The product gets its own wire `t` (`d * d = t`
/// survives, `t == o` is linear), so depending on which wire elimination
/// solved for, either the eliminated-equation check or `cs.verify` catches it.
fn bad_quadratic() -> Inputs {
    inputs(2, 3, 5, 4, 17)
}

/// Compiled, not yet optimized, with early IR evaluation disabled so only
/// the constraint checks can reject a witness (the production configuration
/// of `prove {}` and `ach circom`).
fn compiled(public: &[&str], witness: &[&str]) -> R1CSCompiler<Bn254Fr> {
    let program = lower_circuit::<Bn254Fr>(SOURCE, public, witness).unwrap();
    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.set_skip_eval_validation(true);
    rc.compile_ir(&program).unwrap();
    rc.release_emission_state();
    rc
}

fn assert_fill_rejects(result: Result<Vec<FieldElement<Bn254Fr>>, R1CSError>) {
    match result {
        Err(R1CSError::WitnessVerification(msg)) => assert!(
            msg.contains("eliminated linear constraint"),
            "unexpected message: {msg}"
        ),
        other => panic!("expected WitnessVerification, got {other:?}"),
    }
}

fn assert_generate_rejects(result: Result<Vec<FieldElement<Bn254Fr>>, WitnessError>) {
    match result {
        Err(WitnessError::EliminatedLinear(EliminatedLinearError::Violated { .. })) => {}
        other => panic!("expected EliminatedLinear(Violated), got {other:?}"),
    }
}

/// A witness is rejected when the fill refuses it on an eliminated equation
/// or the reduced system does not verify.
fn rejected(
    filled: Result<Vec<FieldElement<Bn254Fr>>, String>,
    cs: &constraints::r1cs::ConstraintSystem<Bn254Fr>,
) -> bool {
    match filled {
        Ok(w) => cs.verify(&w).is_err(),
        Err(msg) => {
            assert!(msg.contains("eliminated linear constraint"), "{msg}");
            true
        }
    }
}

/// Public/private splits, with whether `c == a + b` gets eliminated. With
/// every wire of the row public nothing can be solved for, so the row
/// survives and `cs.verify` rejects it on its own.
const SPLITS: [(&[&str], &[&str], bool); 3] = [
    (&["c", "o"], &["a", "b", "d"], true),
    (&["o"], &["a", "b", "c", "d"], true),
    (&["a", "b", "c", "o"], &["d"], false),
];

#[test]
fn fill_after_optimize_r1cs_verifies_the_substitution_map() {
    for (public, witness, eliminated) in SPLITS {
        let mut rc = compiled(public, witness);
        let before = rc.cs.num_constraints();
        rc.optimize_r1cs();
        assert!(rc.cs.num_constraints() < before);

        let w = rc.fill_witness(&good()).unwrap();
        rc.cs.verify(&w).unwrap();
        // The check never rewrites a wire: the fill equals the unoptimized one.
        let mut plain = compiled(public, witness);
        assert_eq!(w, plain.fill_witness(&good()).unwrap());

        let filled = rc.fill_witness(&bad_linear());
        if eliminated {
            assert_fill_rejects(filled);
        } else {
            assert!(rc.cs.verify(&filled.unwrap()).is_err());
        }

        let filled = rc.fill_witness(&bad_quadratic());
        assert!(rejected(filled.map_err(|e| e.to_string()), &rc.cs));
    }
}

#[test]
fn fill_after_optimize_and_compact_verifies_the_eliminated_log() {
    for (public, witness, eliminated) in SPLITS {
        let mut rc = compiled(public, witness);
        let full_num_vars = rc.cs.num_variables();
        let (gather, stats) = rc.optimize_r1cs_and_compact();
        assert!(rc.substitution_map.is_none());
        assert_eq!(
            rc.eliminated_linear_log().is_some(),
            stats.variables_eliminated > 0
        );
        let fill = |rc: &mut R1CSCompiler<Bn254Fr>, inputs: &Inputs| {
            rc.fill_witness_seeded_and_compacted(
                full_num_vars,
                Some(&gather),
                false,
                |name| inputs.get(name).copied(),
                || {},
            )
        };

        let w = fill(&mut rc, &good()).unwrap();
        assert_eq!(w.len(), gather.len());
        rc.cs.verify(&w).unwrap();

        let log = rc.eliminated_linear_log().expect("log recorded");
        assert!(log.len() >= stats.variables_eliminated);
        let filled = fill(&mut rc, &bad_linear());
        if eliminated {
            assert_fill_rejects(filled);
        } else {
            assert!(rc.cs.verify(&filled.unwrap()).is_err());
        }
        // Rejection leaves the compiler usable for the next input set.
        let w = fill(&mut rc, &good()).unwrap();
        rc.cs.verify(&w).unwrap();

        let filled = fill(&mut rc, &bad_quadratic());
        assert!(rejected(filled.map_err(|e| e.to_string()), &rc.cs));
    }
}

#[test]
fn generator_after_optimize_r1cs_verifies_instead_of_overwriting() {
    let (public, witness, _) = SPLITS[0];
    let mut rc = compiled(public, witness);
    rc.optimize_r1cs();
    assert!(rc.substitution_map.is_some());
    let generator = WitnessGenerator::from_compiler(&rc);

    let w = generator.generate(&good()).unwrap();
    rc.cs.verify(&w).unwrap();
    assert_generate_rejects(generator.generate(&bad_linear()));
    let generated = generator.generate(&bad_quadratic());
    assert!(rejected(generated.map_err(|e| e.to_string()), &rc.cs));
}

#[test]
fn compacted_generator_shares_the_eliminated_log_and_reverifies() {
    let (public, witness, _) = SPLITS[1];
    let mut rc = compiled(public, witness);
    let full_num_vars = rc.cs.num_variables();
    let (gather, stats) = rc.optimize_r1cs_and_compact();
    assert!(stats.variables_eliminated > 0);
    let generator = WitnessGenerator::from_compiler_compacted(&rc, full_num_vars, Some(gather));
    let cs = rc.into_constraint_system();

    // The generator outlives the compiler and re-reads the log per input.
    for _ in 0..3 {
        let w = generator.generate(&good()).unwrap();
        assert_eq!(w.len(), cs.num_variables());
        cs.verify(&w).unwrap();
        assert_generate_rejects(generator.generate(&bad_linear()));
    }
    let other = inputs(10, 20, 30, 7, 49);
    cs.verify(&generator.generate(&other).unwrap()).unwrap();
    let generated = generator.generate(&bad_quadratic());
    assert!(rejected(generated.map_err(|e| e.to_string()), &cs));
}

// ---------------------------------------------------------------------------
// Pass composition around `optimize_r1cs_and_compact()`
// ---------------------------------------------------------------------------

/// An earlier pass leaves its eliminated equations in `substitution_map`.
/// `optimize_r1cs_and_compact()` must move them into the log rather than
/// drop them: by then the rows are gone from the system, so the map held
/// the only remaining statement of `c == a + b`.
fn assert_prior_pass_survives_compaction(
    what: &str,
    prior: fn(&mut R1CSCompiler<Bn254Fr>) -> constraints::r1cs_optimize::R1CSOptimizeResult,
) {
    for (public, witness, eliminated) in SPLITS {
        let mut rc = compiled(public, witness);
        let full_num_vars = rc.cs.num_variables();
        prior(&mut rc);
        let prior_equations = rc.substitution_map.as_ref().map_or(0, |subs| subs.len());
        // (`eliminated` only speaks for `c == a + b`; the product wire's
        // `t == o` may be solved in any split.)
        assert!(prior_equations > 0 || !eliminated, "{what}");

        let (gather, _stats) = rc.optimize_r1cs_and_compact();
        assert!(rc.substitution_map.is_none(), "{what}: map must be drained");
        let logged = rc.eliminated_linear_log().map_or(0, |log| log.len());
        assert!(
            logged >= prior_equations,
            "{what}: {prior_equations} prior equations, only {logged} logged"
        );

        let fill = |rc: &mut R1CSCompiler<Bn254Fr>, inputs: &Inputs| {
            rc.fill_witness_seeded_and_compacted(
                full_num_vars,
                Some(&gather),
                false,
                |name| inputs.get(name).copied(),
                || {},
            )
        };
        let w = fill(&mut rc, &good()).unwrap();
        assert_eq!(w.len(), gather.len());
        rc.cs.verify(&w).unwrap();

        let filled = fill(&mut rc, &bad_linear());
        if eliminated {
            assert_fill_rejects(filled);
        } else {
            assert!(rc.cs.verify(&filled.unwrap()).is_err(), "{what}");
        }
        let filled = fill(&mut rc, &bad_quadratic());
        assert!(
            rejected(filled.map_err(|e| e.to_string()), &rc.cs),
            "{what}"
        );

        // A generator captured afterwards shares the same log.
        let generator =
            WitnessGenerator::from_compiler_compacted(&rc, full_num_vars, Some(gather.clone()));
        rc.cs.verify(&generator.generate(&good()).unwrap()).unwrap();
        if eliminated {
            assert_generate_rejects(generator.generate(&bad_linear()));
        }
    }
}

#[test]
fn optimize_r1cs_then_compact_keeps_checking_the_prior_substitutions() {
    assert_prior_pass_survives_compaction("optimize_r1cs", R1CSCompiler::optimize_r1cs);
}

#[test]
fn optimize_r1cs_o2_then_compact_keeps_checking_the_prior_substitutions() {
    assert_prior_pass_survives_compaction("optimize_r1cs_o2", R1CSCompiler::optimize_r1cs_o2);
    assert_prior_pass_survives_compaction(
        "optimize_r1cs_o2_sparse",
        R1CSCompiler::optimize_r1cs_o2_sparse,
    );
}

/// A single quadratic row `d * d == o` with a public output: O1 has nothing
/// to eliminate, so no log is recorded and only `wires_compacted` can tell
/// that compaction already ran.
fn compacted_without_eliminations() -> R1CSCompiler<Bn254Fr> {
    use constraints::r1cs::LinearCombination;

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    let o = rc.declare_public("o");
    let d = rc.declare_witness("d");
    rc.cs.enforce(
        LinearCombination::from_variable(d),
        LinearCombination::from_variable(d),
        LinearCombination::from_variable(o),
    );
    let (_gather, stats) = rc.optimize_r1cs_and_compact();
    assert_eq!(stats.variables_eliminated, 0);
    assert!(rc.eliminated_linear_log().is_none());
    assert!(rc.substitution_map.is_none());
    assert_eq!(rc.cs.num_constraints(), 1);
    rc
}

#[test]
#[should_panic(expected = "optimize_r1cs_and_compact cannot be called more than once")]
fn compacting_twice_panics_even_without_eliminations() {
    let mut rc = compacted_without_eliminations();
    rc.optimize_r1cs_and_compact();
}

#[test]
#[should_panic(expected = "optimize_r1cs_and_compact cannot be called more than once")]
fn compacting_twice_panics_with_eliminations() {
    let (public, witness, _) = SPLITS[0];
    let mut rc = compiled(public, witness);
    rc.optimize_r1cs_and_compact();
    assert!(rc.eliminated_linear_log().is_some());
    rc.optimize_r1cs_and_compact();
}

#[test]
#[should_panic(expected = "cannot run R1CS optimization after optimize_r1cs_and_compact")]
fn optimize_r1cs_after_compaction_panics() {
    let (public, witness, _) = SPLITS[0];
    let mut rc = compiled(public, witness);
    rc.optimize_r1cs_and_compact();
    rc.optimize_r1cs();
}

#[test]
#[should_panic(expected = "cannot run R1CS optimization after optimize_r1cs_and_compact")]
fn optimize_r1cs_after_compaction_panics_even_without_eliminations() {
    compacted_without_eliminations().optimize_r1cs();
}

#[test]
#[should_panic(expected = "cannot run R1CS optimization after optimize_r1cs_and_compact")]
fn optimize_r1cs_o2_after_compaction_panics() {
    compacted_without_eliminations().optimize_r1cs_o2();
}

#[test]
#[should_panic(expected = "cannot run R1CS optimization after optimize_r1cs_and_compact")]
fn optimize_r1cs_o2_sparse_after_compaction_panics() {
    compacted_without_eliminations().optimize_r1cs_o2_sparse();
}
