use super::*;
use ir_forge::types::{CircuitExpr, CircuitNode, FieldConst, ForRange};

// ── Basic template ──────────────────────────────────────────────

#[test]
fn simple_multiplier() {
    let result = parse_and_lower_full(
        r#"
        template Multiplier() {
            signal input a;
            signal input b;
            signal output c;
            c <== a * b;
        }
        component main = Multiplier();
        "#,
    );
    let ir = &result.prove_ir;

    assert_eq!(ir.name, Some("Multiplier".to_string()));
    // No public signals declared in main, so all inputs are witness
    // But output c is always public
    assert_eq!(ir.public_inputs.len(), 1);
    assert_eq!(ir.public_inputs[0].name, "c");
    assert!(result.output_names.contains("c"));
    assert_eq!(ir.witness_inputs.len(), 2);
    assert_eq!(ir.witness_inputs[0].name, "a");
    assert_eq!(ir.witness_inputs[1].name, "b");

    // c <== a * b → Let(c) only (no AssertEq)
    assert_eq!(ir.body.len(), 1);
    assert!(matches!(&ir.body[0], CircuitNode::Let { name, .. } if name == "c"));
}

#[test]
fn multiplier_with_public_inputs() {
    let result = parse_and_lower_full(
        r#"
        template Multiplier() {
            signal input a;
            signal input b;
            signal output c;
            c <== a * b;
        }
        component main {public [a]} = Multiplier();
        "#,
    );
    let ir = &result.prove_ir;

    // a is public input, c is public output
    assert_eq!(ir.public_inputs.len(), 2);
    assert_eq!(ir.public_inputs[0].name, "a");
    assert_eq!(ir.public_inputs[1].name, "c");
    assert!(result.output_names.contains("c"));
    assert!(!result.output_names.contains("a"));
    assert_eq!(ir.witness_inputs.len(), 1);
    assert_eq!(ir.witness_inputs[0].name, "b");
}

// ── IsZero pattern ──────────────────────────────────────────────

#[test]
fn iszero_template() {
    let ir = parse_and_lower(
        r#"
        template IsZero() {
            signal input in;
            signal output out;
            signal inv;
            inv <-- 1;
            out <== 0 - in * inv + 1;
            in * out === 0;
        }
        component main = IsZero();
        "#,
    );

    assert_eq!(ir.name, Some("IsZero".to_string()));
    assert_eq!(ir.witness_inputs.len(), 1);
    assert_eq!(ir.witness_inputs[0].name, "in");

    // inv <-- 1 → WitnessHint
    // out <== ... → Let (no AssertEq)
    // in * out === 0 → AssertEq
    assert_eq!(ir.body.len(), 3);
}

// ── For loop template ───────────────────────────────────────────

#[test]
fn num2bits_style() {
    // Pure var-only body (no signal ops, no write to a `var` declared
    // outside the loop) so the loop stays as `CircuitNode::For` — a
    // body with any `<--` / `<==` would be unrolled at lowering by
    // the `IndexedAssignmentLoop` catch-all. The body used to be
    // `lc += 1` over the outer `lc`; leaving that rolled dropped the
    // loop carry (soundness finding C1), so it now unrolls — pinned
    // by `var_only_accumulator_loop_unrolls` below.
    let ir = parse_and_lower(
        r#"
        template VarLoop() {
            signal input in;
            signal output out;
            var lc = 0;
            for (var i = 0; i < 8; i++) {
                var t = i + 1;
            }
            out <-- lc;
            lc === in;
        }
        component main = VarLoop();
        "#,
    );

    // var lc = 0 → Let(lc)
    // for loop → For
    // out <-- lc → Let(out)
    // lc === in → AssertEq
    assert_eq!(ir.body.len(), 4);
    match &ir.body[1] {
        CircuitNode::For {
            var, range, body, ..
        } => {
            assert_eq!(var, "i");
            assert_eq!(*range, ForRange::Literal { start: 0, end: 8 });
            // var t = i + 1 → Let
            assert_eq!(body.len(), 1);
        }
        other => panic!("expected For, got {:?}", other),
    }
}

#[test]
fn var_only_accumulator_loop_unrolls() {
    // C1: `lc += 1` over an outer `lc` is a loop-carried write; the
    // loop is unrolled at lowering into 8 sequential `Let(lc)` nodes.
    let ir = parse_and_lower(
        r#"
        template VarLoop() {
            signal input in;
            signal output out;
            var lc = 0;
            for (var i = 0; i < 8; i++) {
                lc += 1;
            }
            out <-- lc;
            lc === in;
        }
        component main = VarLoop();
        "#,
    );
    assert!(
        !ir.body.iter().any(|n| matches!(n, CircuitNode::For { .. })),
        "accumulator loop must not stay rolled",
    );
    let lc_lets = ir
        .body
        .iter()
        .filter(|n| matches!(n, CircuitNode::Let { name, .. } if name == "lc"))
        .count();
    // `var lc = 0` + one per iteration.
    assert_eq!(lc_lets, 9);
}

// ── If/else template ────────────────────────────────────────────

#[test]
fn conditional_template() {
    let ir = parse_and_lower(
        r#"
        template Cond() {
            signal input sel;
            signal output out;
            if (sel == 0) {
                out <-- 1;
            } else {
                out <-- 2;
            }
            out === sel + 1;
        }
        component main = Cond();
        "#,
    );

    // if/else → If, out === ... → AssertEq
    assert_eq!(ir.body.len(), 2);
    assert!(matches!(&ir.body[0], CircuitNode::If { .. }));
    assert!(matches!(&ir.body[1], CircuitNode::AssertEq { .. }));
}

// ── Assert template ─────────────────────────────────────────────

#[test]
fn assert_emits_witness_check_in_template() {
    // In Circom, assert() is a prover-side runtime check during witness
    // computation. We emit Assert nodes for the witness evaluator.
    let ir = parse_and_lower(
        r#"
        template CheckNonZero() {
            signal input x;
            assert(x != 0);
        }
        component main = CheckNonZero();
        "#,
    );

    assert_eq!(ir.body.len(), 1);
    assert!(matches!(&ir.body[0], CircuitNode::Assert { .. }));
}

// ── Empty template ──────────────────────────────────────────────

#[test]
fn empty_template() {
    let ir = parse_and_lower(
        r#"
        template Empty() {}
        component main = Empty();
        "#,
    );

    assert_eq!(ir.name, Some("Empty".to_string()));
    assert!(ir.public_inputs.is_empty()); // no inputs, no outputs
    assert!(ir.witness_inputs.is_empty());
    assert!(ir.body.is_empty());
}

// ── Template name ───────────────────────────────────────────────

#[test]
fn template_name_preserved() {
    let ir = parse_and_lower(
        r#"
        template MyCircuit() {
            signal input x;
            signal output y;
            y <== x;
        }
        component main = MyCircuit();
        "#,
    );

    assert_eq!(ir.name, Some("MyCircuit".to_string()));
}

// ── BabyAdd-style pattern ───────────────────────────────────────

#[test]
fn babyadd_pattern() {
    let ir = parse_and_lower(
        r#"
        template BabyAdd() {
            signal input x1;
            signal input y1;
            signal output xout;
            signal output yout;
            signal beta;
            signal gamma;
            xout <-- 1;
            yout <-- 1;
            xout === beta + gamma;
            yout === beta - gamma;
        }
        component main = BabyAdd();
        "#,
    );

    // 2 witness inputs (x1, y1), 2 public outputs (xout, yout), 4 body nodes
    assert_eq!(ir.witness_inputs.len(), 2); // x1, y1
    assert_eq!(ir.public_inputs.len(), 2); // xout, yout (outputs are public)
    assert_eq!(ir.body.len(), 4);
}

// ── Stale precomputed constants (review round 2, finding 3) ─────────

/// Coefficient of `in` in `o <== in * z`, as emitted by the full
/// template pipeline (precompute seeding included).
fn coefficient_of_in(setup: &str) -> CircuitExpr {
    let ir = parse_and_lower(&format!(
        "template T() {{ signal input in; signal output o; {setup} o <== in * z; }}\n\
         component main = T();"
    ));
    let value = ir
        .body
        .iter()
        .find_map(|n| match n {
            CircuitNode::Let { name, value, .. } if name == "o" => Some(value.clone()),
            _ => None,
        })
        .expect("Let o");
    match value {
        CircuitExpr::BinOp { rhs, .. } => *rhs,
        other => panic!("expected `in * z`, got {other:?}"),
    }
}

#[test]
fn var_declared_after_a_reassignment_folds_to_the_live_value() {
    // `precompute_all` evaluates `var z = …` against the INITIAL value
    // of `w` and seeds `known_constants[z]` with it; the declaration's
    // own lowering must overwrite that entry, or `z` folds to the
    // stale constant at every later use.
    for (setup, expected) in [
        ("var w = 0; w++; w++; var z = w;", 2),
        ("var w = 0; ++w; var z = w;", 1),
        ("var w = 3; w--; var z = w;", 2),
        (
            "var w = 0; for (var k = 0; k < 3; k++) { w++; } var z = w;",
            3,
        ),
        ("var w = 5; w = w + 10; var z = w * 2;", 30),
        ("var w = 5; w = w + 10; var z; z = w * 2;", 30),
        (
            "var w = 5; var u = 0; (w, u) = (w + 10, 1); var z = w * 2;",
            30,
        ),
        // Never reassigned: unchanged behaviour.
        ("var w = 5; var z = w * 2;", 10),
    ] {
        assert_eq!(
            coefficient_of_in(setup),
            CircuitExpr::Const(FieldConst::from_u64(expected)),
            "{setup}",
        );
    }
}

#[test]
fn var_declared_from_a_runtime_value_drops_the_precomputed_constant() {
    // `w` is rebound to a signal expression before `z` is declared:
    // the precomputed `z = 10` must not survive.
    let coeff = coefficient_of_in("var w = 5; w = w + in; var z = w * 2;");
    assert_eq!(coeff, CircuitExpr::Var("z".to_string()), "{coeff:?}");
    // A compound assign does not track a compile-time value for `w`,
    // so `z` is no longer a lowering-time constant either: it must
    // read its SSA binding (30 after instantiation), not fold to 10.
    let coeff = coefficient_of_in("var w = 5; w += 10; var z = w * 2;");
    assert_eq!(coeff, CircuitExpr::Var("z".to_string()), "{coeff:?}");
}
