//! Regression tests for the signal-shape soundness findings.
//!
//! * **C-A1** — a signal dimension read the *declaration-time* value of
//!   a `var` instead of its live value. `var m = 2; m = m + 1;
//!   signal input in[m]` declared two elements while the body used
//!   three; a `while`-computed width declared none at all. The missing
//!   elements never became wires, so they were unconstrained.
//! * **C-A2 / L-A1** — a sub-template's signal shapes were recomputed
//!   by the parent with a weaker evaluator, so the two sides disagreed
//!   on the strides of a multi-dimensional signal (`out[2][nb]`,
//!   `in[2][w]`, `out[2][nbits(n)]`).
//! * **C-A3** — `a[2]` flattens to `a_0`, `a_1`; a second declaration
//!   spelled `a_1` silently aliased the array element.
//!
//! Every accepted shape runs the whole pipeline optimized and
//! unoptimized, checks the public wire count and the output values,
//! and checks that a forged wire is rejected.

mod common;

use common::pipeline::{array_inputs, as_refs, build, compile_error, Built};
use memory::{Bn254Fr, FieldElement};

type Fe = FieldElement<Bn254Fr>;

fn fe(v: u64) -> Fe {
    Fe::from_u64(v)
}

/// Build `source` in both optimization modes and hand each result to
/// `check`.
fn in_both_modes(
    what: &str,
    source: &str,
    inputs: &[(String, u64)],
    check: impl Fn(&str, &Built<Bn254Fr>),
) {
    for optimize in [false, true] {
        let cfg = format!("{what} [optimize={optimize}]");
        let built = build(source, &as_refs(inputs), optimize)
            .unwrap_or_else(|e| panic!("{cfg}: honest witness must be accepted, got: {e}"));
        check(&cfg, &built);
    }
}

/// Assert `name_0 .. name_{n-1}` carry `expected` and that there is no
/// element past the end.
fn assert_array(cfg: &str, built: &Built<Bn254Fr>, name: &str, expected: &[u64]) {
    for (i, want) in expected.iter().enumerate() {
        let wire = format!("{name}_{i}");
        assert!(built.has_wire(&wire), "{cfg}: missing wire `{wire}`");
        assert_eq!(built.value(&wire), fe(*want), "{cfg}: value of `{wire}`");
    }
    let past = format!("{name}_{}", expected.len());
    assert!(!built.has_wire(&past), "{cfg}: unexpected wire `{past}`");
}

/// Every listed wire must be pinned: overwriting it alone is rejected.
fn assert_pinned(cfg: &str, built: &Built<Bn254Fr>, wires: &[String]) {
    for wire in wires {
        let forged = built.value(wire).add(&fe(1));
        assert!(
            built.rejects_forged(wire, forged),
            "{cfg}: forged `{wire}` must be rejected",
        );
    }
}

fn names(name: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{name}_{i}")).collect()
}

// ── C-A1: dimensions use the live value of a `var` ──────────────────

/// `var m = 2; m = m + 1;` — the arrays have three elements, not two.
#[test]
fn dimension_from_a_reassigned_var() {
    let source = "pragma circom 2.0.0;\n\
        template Main() {\n\
            var m = 2; m = m + 1;\n\
            signal input in[m]; signal output out[m];\n\
            for (var i = 0; i < m; i++) { out[i] <== in[i] * in[i]; }\n\
        }\n\
        component main {public [in]} = Main();\n";
    in_both_modes(
        "reassigned var dimension",
        source,
        &array_inputs("in", &[2, 3, 4]),
        |cfg, built| {
            assert_eq!(built.num_public(), 6, "{cfg}: 3 outputs + 3 public inputs");
            assert_array(cfg, built, "in", &[2, 3, 4]);
            assert_array(cfg, built, "out", &[4, 9, 16]);
            // Pre-fix `in[2]` / `out[2]` were not wires at all; forging
            // any element — `in[0]` included — must now be caught.
            assert_pinned(cfg, built, &names("in", 3));
            assert_pinned(cfg, built, &names("out", 3));
        },
    );
}

/// The third element is a required input: omitting it is an error, not
/// a silently unconstrained value.
#[test]
fn dimension_from_a_reassigned_var_requires_every_element() {
    let source = "pragma circom 2.0.0;\n\
        template Main() {\n\
            var m = 2; m = m + 1;\n\
            signal input in[m]; signal output o;\n\
            o <== in[0] * in[1] + in[2];\n\
        }\n\
        component main {public [in]} = Main();\n";
    let err = build(source, &[("in_0", 2), ("in_1", 3)], false)
        .err()
        .expect("a missing `in_2` must be reported");
    assert!(err.contains("in_2"), "error should name `in_2`: {err}");

    in_both_modes(
        "three inputs",
        source,
        &array_inputs("in", &[2, 3, 4]),
        |cfg, built| {
            assert_eq!(built.num_public(), 4, "{cfg}: 1 output + 3 public inputs");
            assert_eq!(built.value("o"), fe(10), "{cfg}: o");
            assert_pinned(cfg, built, &names("in", 3));
        },
    );
}

/// A dimension changed inside a compile-time `if`.
#[test]
fn dimension_from_a_var_assigned_in_a_branch() {
    let source = "pragma circom 2.0.0;\n\
        template Main(n) {\n\
            var m = 2; if (n > 1) { m = 4; }\n\
            var w = m + 1;\n\
            signal input in[w]; signal output o;\n\
            var s = 0; for (var i = 0; i < w; i++) { s += in[i]; }\n\
            o <== s;\n\
        }\n\
        component main {public [in]} = Main(3);\n";
    in_both_modes(
        "branch-assigned dimension",
        source,
        &array_inputs("in", &[1, 2, 3, 4, 5]),
        |cfg, built| {
            assert_eq!(built.num_public(), 6, "{cfg}: 1 output + 5 public inputs");
            assert_eq!(built.value("o"), fe(15), "{cfg}: o");
            assert_pinned(cfg, built, &names("in", 5));
        },
    );
}

const BITS_BODY: &str = "signal input in; signal output out[nb];\n\
    var lc = 0;\n\
    for (var i = 0; i < nb; i++) {\n\
        out[i] <-- (in >> i) & 1; out[i] * (out[i] - 1) === 0; lc += out[i] * (1 << i);\n\
    }\n\
    lc === in;\n";

/// `var nb = 0; while ((1 << nb) < n) { nb++; }` — `out[nb]` has `nb`
/// public wires. Pre-fix the array had zero elements, leaving every
/// bit unconstrained and non-public.
#[test]
fn dimension_computed_by_a_while_loop() {
    let source = format!(
        "pragma circom 2.0.0;\n\
         template Main(n) {{\n\
             var nb = 0; while ((1 << nb) < n) {{ nb++; }}\n\
             {BITS_BODY}\
         }}\n\
         component main {{public [in]}} = Main(8);\n"
    );
    in_both_modes(
        "while-computed dimension",
        &source,
        &[("in".to_string(), 5)],
        |cfg, built| {
            assert_eq!(built.num_public(), 4, "{cfg}: 3 output bits + `in`");
            assert_array(cfg, built, "out", &[1, 0, 1]);
            assert_pinned(cfg, built, &names("out", 3));
        },
    );
    // 3 bits cannot represent 9.
    assert!(build(&source, &[("in", 9)], false).is_err());
}

/// The same `while`-sized array on an inlined component, read by the
/// parent.
#[test]
fn while_computed_dimension_on_an_inlined_component() {
    let source = format!(
        "pragma circom 2.0.0;\n\
         template Bits(n) {{\n\
             var nb = 1; while ((1 << nb) < n) {{ nb++; }}\n\
             {BITS_BODY}\
         }}\n\
         template Main() {{\n\
             signal input x; signal output o[3];\n\
             component b = Bits(8); b.in <== x;\n\
             for (var i = 0; i < 3; i++) {{ o[i] <== b.out[i]; }}\n\
         }}\n\
         component main {{public [x]}} = Main();\n"
    );
    in_both_modes(
        "while-sized component output",
        &source,
        &[("x".to_string(), 6)],
        |cfg, built| {
            assert_eq!(built.num_public(), 4, "{cfg}: 3 outputs + `x`");
            assert_array(cfg, built, "o", &[0, 1, 1]);
            assert_pinned(cfg, built, &names("o", 3));
        },
    );
}

/// Two rows of `w` bits, row-major: `out[r] = Σ in[r][i] << i`.
const ROWS_BODY: &str = "signal input in[2][w]; signal output out[2];\n\
    for (var r = 0; r < 2; r++) {\n\
        var s = 0; for (var i = 0; i < w; i++) { s += in[r][i] * (1 << i); }\n\
        out[r] <== s;\n\
    }\n";

/// 2D `signal input in[2][w]` at top level with a `while`-computed `w`.
#[test]
fn two_dimensional_input_with_a_computed_width_at_top_level() {
    let source = format!(
        "pragma circom 2.0.0;\n\
         template Main(n) {{\n\
             var w = 1; while ((1 << w) < n) {{ w++; }}\n\
             {ROWS_BODY}\
         }}\n\
         component main {{public [in]}} = Main(8);\n"
    );
    in_both_modes(
        "top-level in[2][w]",
        &source,
        &array_inputs("in", &[1, 0, 1, 0, 1, 1]),
        |cfg, built| {
            assert_eq!(built.num_public(), 8, "{cfg}: 2 outputs + 6 public inputs");
            assert_array(cfg, built, "out", &[5, 6]);
            assert_array(cfg, built, "in", &[1, 0, 1, 0, 1, 1]);
            assert_pinned(cfg, built, &names("in", 6));
        },
    );
}

/// Parent source wiring `x[6]` row-major into `b.in[2][3]`.
fn rows_parent(sub: &str, instance: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         {sub}\n\
         template Main() {{\n\
             signal input x[6]; signal output o[2];\n\
             component b = {instance};\n\
             for (var r = 0; r < 2; r++) {{ for (var i = 0; i < 3; i++) {{ b.in[r][i] <== x[r * 3 + i]; }} }}\n\
             for (var r = 0; r < 2; r++) {{ o[r] <== b.out[r]; }}\n\
         }}\n\
         component main {{public [x]}} = Main();\n"
    )
}

fn check_rows_parent(what: &str, source: &str) {
    // Asymmetric rows: a wrong stride (2 instead of 3) or a swapped
    // row would change the sums.
    in_both_modes(
        what,
        source,
        &array_inputs("x", &[1, 0, 1, 0, 1, 1]),
        |cfg, built| {
            assert_eq!(built.num_public(), 8, "{cfg}: 2 outputs + 6 public inputs");
            assert_array(cfg, built, "o", &[5, 6]);
            assert_pinned(cfg, built, &names("x", 6));
            assert_pinned(cfg, built, &names("o", 2));
        },
    );
}

/// 2D `in[2][w]` on an inlined component, `w` from a `while` loop.
#[test]
fn two_dimensional_component_input_with_a_while_computed_width() {
    let sub = format!(
        "template Sub(n) {{\n\
             var w = 1; while ((1 << w) < n) {{ w++; }}\n\
             {ROWS_BODY}\
         }}"
    );
    check_rows_parent("component in[2][w], while", &rows_parent(&sub, "Sub(8)"));
}

/// 2D `in[2][w]` on an inlined component, `w` reassigned.
#[test]
fn two_dimensional_component_input_with_a_reassigned_width() {
    let sub = format!(
        "template Sub() {{\n\
             var w = 2; w = w + 1;\n\
             {ROWS_BODY}\
         }}"
    );
    check_rows_parent(
        "component in[2][w], reassigned",
        &rows_parent(&sub, "Sub()"),
    );
}

// ── C-A2 / L-A1: parent and sub-template agree on signal shapes ─────

/// Parent writing a 2D component input whose width is `var w = n + 1`.
#[test]
fn parent_writes_a_two_dimensional_component_input_sized_by_a_var() {
    let sub = format!(
        "template Sub(n) {{\n\
             var w = n + 1;\n\
             {ROWS_BODY}\
         }}"
    );
    check_rows_parent("component in[2][n + 1]", &rows_parent(&sub, "Sub(2)"));
}

const NBITS: &str =
    "function nbits(a) { var n = 1; var r = 0; while (n - 1 < a) { r++; n *= 2; } return r; }";

/// Parent reading `b.out[2][W]` into `o[6]`, where
/// `out[r][i] = in * (10 * r + i + 1)`.
fn table_parent(sub: &str, instance: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         {NBITS}\n\
         {sub}\n\
         template Main() {{\n\
             signal input x; signal output o[6];\n\
             component b = {instance}; b.in <== x;\n\
             for (var r = 0; r < 2; r++) {{ for (var i = 0; i < 3; i++) {{ o[r * 3 + i] <== b.out[r][i]; }} }}\n\
         }}\n\
         component main {{public [x]}} = Main();\n"
    )
}

fn check_table_parent(what: &str, source: &str) {
    in_both_modes(what, source, &[("x".to_string(), 1)], |cfg, built| {
        assert_eq!(built.num_public(), 7, "{cfg}: 6 outputs + `x`");
        // Pre-fix the parent read row 1 with the wrong stride.
        assert_array(cfg, built, "o", &[1, 2, 3, 11, 12, 13]);
        assert_pinned(cfg, built, &names("o", 6));
    });
    in_both_modes(what, source, &[("x".to_string(), 3)], |cfg, built| {
        assert_array(cfg, built, "o", &[3, 6, 9, 33, 36, 39]);
    });
}

/// `var nb = nbits(n); signal output out[2][nb]` read by the parent.
#[test]
fn parent_reads_a_two_dimensional_output_sized_by_a_function_var() {
    let sub = "template Tab(n) {\n\
        var nb = nbits(n); signal input in; signal output out[2][nb];\n\
        for (var r = 0; r < 2; r++) { for (var i = 0; i < nb; i++) { out[r][i] <== in * (10 * r + i + 1); } }\n\
    }";
    check_table_parent("out[2][nb], nb = nbits(n)", &table_parent(sub, "Tab(7)"));
}

/// `signal output out[2][nbits(n)]` with the function call spelled in
/// the dimension *and* in the loop bound.
#[test]
fn parent_reads_a_two_dimensional_output_sized_by_a_function_call() {
    let sub = "template Tab(n) {\n\
        signal input in; signal output out[2][nbits(n)];\n\
        for (var r = 0; r < 2; r++) { for (var i = 0; i < nbits(n); i++) { out[r][i] <== in * (10 * r + i + 1); } }\n\
    }";
    check_table_parent("out[2][nbits(n)]", &table_parent(sub, "Tab(7)"));
}

/// `var w = n + 1; signal output out[2][w]` read by the parent.
#[test]
fn parent_reads_a_two_dimensional_output_sized_by_a_var() {
    let sub = "template Tab(n) {\n\
        var w = n + 1; signal input in; signal output out[2][w];\n\
        for (var r = 0; r < 2; r++) { for (var i = 0; i < w; i++) { out[r][i] <== in * (10 * r + i + 1); } }\n\
    }";
    check_table_parent("out[2][n + 1]", &table_parent(sub, "Tab(2)"));
}

// ── C-A3: flattened-name collisions are rejected ────────────────────

fn assert_collision(source: &str, scalar: &str, element: &str) {
    let err = compile_error(source);
    assert!(
        err.contains("name collision") && err.contains(scalar) && err.contains(element),
        "expected a `{scalar}` / `{element}` name collision, got: {err}",
    );
}

/// `signal input a[2]; signal input a_1` — pre-fix `a_1` *was* `a[1]`,
/// so a prover choosing `a_1` also chose the public `a[1]`.
#[test]
fn scalar_input_aliasing_an_array_input_element_is_rejected() {
    for (scalar, element) in [("a_1", "a[1]"), ("a_0", "a[0]")] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             template Main() {{\n\
                 signal input a[2]; signal input {scalar}; signal output o;\n\
                 o <== a[0] * a[1] + {scalar};\n\
             }}\n\
             component main {{public [a]}} = Main();\n"
        );
        assert_collision(&source, scalar, element);
    }
}

/// The same collision with the scalar declared first.
#[test]
fn array_input_covering_an_earlier_scalar_input_is_rejected() {
    let source = "pragma circom 2.0.0;\n\
        template Main() {\n\
            signal input a_1; signal input a[2]; signal output o;\n\
            o <== a[0] * a[1] + a_1;\n\
        }\n\
        component main {public [a]} = Main();\n";
    assert_collision(source, "a_1", "a[1]");
}

/// `signal t[2]; signal t_1` — intermediate signals, at top level and
/// inside an inlined component.
#[test]
fn intermediate_signal_aliasing_an_array_element_is_rejected() {
    let body = "signal input x; signal input y; signal output o;\n\
        signal t[2]; signal t_1;\n\
        t[0] <== x * x; t[1] <== t[0] * x; t_1 <== y * y;\n\
        o <== t[1] + t_1;\n";
    assert_collision(
        &format!("pragma circom 2.0.0;\ntemplate Main() {{\n{body}}}\ncomponent main = Main();\n"),
        "t_1",
        "t[1]",
    );
    assert_collision(
        &format!(
            "pragma circom 2.0.0;\n\
             template Sub() {{\n{body}}}\n\
             template Main() {{\n\
                 signal input x; signal input y; signal output o;\n\
                 component s = Sub(); s.x <== x; s.y <== y; o <== s.o;\n\
             }}\n\
             component main = Main();\n"
        ),
        "t_1",
        "t[1]",
    );
}

/// `component c[2]; component c_0`.
#[test]
fn component_aliasing_a_component_array_element_is_rejected() {
    let source = "pragma circom 2.0.0;\n\
        template Sq() { signal input in; signal output out; out <== in * in; }\n\
        template Cube() { signal input in; signal output out; signal t; t <== in * in; out <== t * in; }\n\
        template Main() {\n\
            signal input x; signal input y; signal output o; signal output p;\n\
            component c[2]; component c_0;\n\
            c[0] = Sq(); c[1] = Sq(); c_0 = Cube();\n\
            c[0].in <== x; c[1].in <== x; c_0.in <== y;\n\
            o <== c[0].out + c[1].out; p <== c_0.out;\n\
        }\n\
        component main = Main();\n";
    assert_collision(source, "c_0", "c[0]");
}

/// A `var` shares the flattened namespace with signals.
#[test]
fn var_aliasing_a_signal_array_element_is_rejected() {
    let source = "pragma circom 2.0.0;\n\
        template Main() {\n\
            signal input x; signal output o;\n\
            signal t[2]; var t_1 = 7;\n\
            t[0] <== x * x; t[1] <== t[0] * x;\n\
            o <== t[1] + t_1;\n\
        }\n\
        component main = Main();\n";
    assert_collision(source, "t_1", "t[1]");
}

/// Names that merely look like elements — out of range, or with no
/// array of that base name — stay legal and keep distinct wires.
#[test]
fn names_that_only_look_like_elements_are_accepted() {
    let source = "pragma circom 2.0.0;\n\
        template Main() {\n\
            signal input a[2]; signal input a_2; signal input b_0; signal output o;\n\
            signal t; t <== a[0] * a[1];\n\
            o <== t * a_2 + b_0;\n\
        }\n\
        component main {public [a, a_2, b_0]} = Main();\n";
    let inputs: Vec<(String, u64)> = [("a_0", 2), ("a_1", 3), ("a_2", 5), ("b_0", 7)]
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    in_both_modes("look-alike names", source, &inputs, |cfg, built| {
        assert_eq!(built.num_public(), 5, "{cfg}: 1 output + 4 public inputs");
        assert_eq!(built.value("o"), fe(37), "{cfg}: o");
        assert_pinned(
            cfg,
            built,
            &["a_0", "a_1", "a_2", "b_0", "o"].map(String::from),
        );
    });
}
