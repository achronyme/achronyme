//! Regression tests for the second review round of the Circom IR
//! soundness work. One section per finding:
//!
//! 1.  a scalar `signal s;` and an array `signal s[2];` declared in the
//!     two branches of a runtime `if` (shape bookkeeping went out of
//!     step: a panic in a sub-template, a silently scalar layout at
//!     top level);
//! 2.  a runtime `if` threw away the flattened names its branches
//!     declared, so `a_1` declared inside one was not seen by a later
//!     `a[2]`;
//! 3.  array `var`s that claimed too few (or no) element names: a
//!     function-returned array, an Artik-lifted array, a nested literal
//!     — and the converse false positive for `var tmp[2]`;
//! 4.  `var n = 2;` inside a `for` body did not count as a write to the
//!     bound `n`;
//! 5.  `var d_0_1` next to `component d[2][3]` was only caught in one
//!     declaration order;
//! 6.  an `if` over a function call or a compile-time table was a
//!     compile-time branch for the signal shapes but a runtime one for
//!     the body;
//! 7.  a `var` initialised from a function or a table, and reassigned
//!     later, was unusable as a loop bound;
//! 8.  `for (var i = …)` shadowing an outer `var i` left the outer
//!     value inconsistent after the loop;
//! 9.  dimension / stride / index arithmetic could overflow;
//! 10. library-mode output dimensions were resolved in the wrong field;
//! 11. a template argument read from a `var` declared in a taken `if`
//!     branch.

mod common;

use common::pipeline::{array_inputs, as_refs, build, compile_error, Built};
use memory::{Bn254Fr, FieldElement};

type Fe = FieldElement<Bn254Fr>;

fn fe(v: u64) -> Fe {
    Fe::from_u64(v)
}

const IN: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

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
        let built = build(source, &as_refs(inputs), optimize).unwrap_or_else(|e| {
            panic!("{cfg}: honest witness must be accepted, got: {e}\n{source}")
        });
        check(&cfg, &built);
    }
}

/// `prelude` (functions, helper templates), then a `Main` template
/// with `signal input in[8];` followed by `body`. Every input is
/// public so no constraint can be optimized away.
fn main_with_in8(prelude: &str, body: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         {prelude}\n\
         template Main() {{\n\
             signal input in[8];\n\
             {body}\n\
         }}\n\
         component main {{public [in]}} = Main();\n"
    )
}

/// Assert every `name_0 .. name_{n-1}` wire carries `expected`, is
/// pinned by the constraints, and that there is no `name_n`.
fn assert_all(cfg: &str, built: &Built<Bn254Fr>, name: &str, n: usize, expected: u64) {
    for i in 0..n {
        let wire = format!("{name}_{i}");
        assert!(built.has_wire(&wire), "{cfg}: missing wire `{wire}`");
        assert_eq!(built.value(&wire), fe(expected), "{cfg}: `{wire}`");
        assert!(
            built.rejects_forged(&wire, fe(expected + 1)),
            "{cfg}: forged `{wire}` must be rejected",
        );
    }
    let past = format!("{name}_{n}");
    assert!(!built.has_wire(&past), "{cfg}: unexpected wire `{past}`");
}

fn assert_collision(source: &str, name: &str, element: &str) {
    let err = compile_error(source);
    assert!(
        err.contains("name collision") && err.contains(name) && err.contains(element),
        "expected a `{name}` / `{element}` name collision, got: {err}\n{source}",
    );
}

// ── 1. scalar vs array declaration of one signal ────────────────────

/// The two branch bodies, in both orders.
const SCALAR_THEN_ARRAY: &str =
    "if (c == 0) { signal s; s <== c; } else { signal s[2]; s[0] <== c; s[1] <== c; }";
const ARRAY_THEN_SCALAR: &str =
    "if (c == 0) { signal s[2]; s[0] <== c; s[1] <== c; } else { signal s; s <== c; }";

fn assert_shape_conflict(source: &str) {
    // `compile_error` panics if the circuit compiles; a panic inside
    // the compiler fails the test just the same.
    let err = compile_error(source);
    assert!(
        err.contains("signal `s`") && err.contains("not a compile-time constant"),
        "expected the conflicting shapes of `s` to be rejected, got: {err}\n{source}",
    );
}

#[test]
fn scalar_and_array_declarations_of_one_signal_at_top_level_are_rejected() {
    for branches in [SCALAR_THEN_ARRAY, ARRAY_THEN_SCALAR] {
        assert_shape_conflict(&format!(
            "pragma circom 2.0.0;\n\
             template Main() {{\n\
                 signal input c; signal output o;\n\
                 {branches}\n\
                 o <== c * c;\n\
             }}\n\
             component main {{public [c]}} = Main();\n"
        ));
    }
}

#[test]
fn scalar_and_array_declarations_of_one_signal_in_a_sub_template_are_rejected() {
    for branches in [SCALAR_THEN_ARRAY, ARRAY_THEN_SCALAR] {
        assert_shape_conflict(&format!(
            "pragma circom 2.0.0;\n\
             template Sub() {{\n\
                 signal input c; signal output o;\n\
                 {branches}\n\
                 o <== c * c;\n\
             }}\n\
             template Main() {{\n\
                 signal input c; signal output o;\n\
                 component sub = Sub(); sub.c <== c; o <== sub.o;\n\
             }}\n\
             component main {{public [c]}} = Main();\n"
        ));
    }
}

/// Arrays of different rank meet the same way.
#[test]
fn array_declarations_of_different_rank_are_rejected() {
    assert_shape_conflict(
        "pragma circom 2.0.0;\n\
         template Main() {\n\
             signal input c; signal output o;\n\
             if (c == 0) { signal s[2]; s[0] <== c; s[1] <== c; }\n\
             else { signal s[2][2]; s[0][0] <== c; }\n\
             o <== c * c;\n\
         }\n\
         component main {public [c]} = Main();\n",
    );
}

// ── 2. names declared inside a runtime `if` ─────────────────────────

fn after_runtime_if(branch: &str, after: &str) -> String {
    format!(
        "pragma circom 2.0.0;\n\
         template Main() {{\n\
             signal input c; signal output o;\n\
             {branch}\n\
             {after}\n\
         }}\n\
         component main {{public [c]}} = Main();\n"
    )
}

#[test]
fn var_declared_in_a_runtime_branch_still_collides_with_a_later_array() {
    assert_collision(
        &after_runtime_if(
            "if (c == 0) { var a_1 = 5; }",
            "signal input a[2]; o <== a[0] * a[1] + c;",
        ),
        "a_1",
        "a[1]",
    );
    // Declared in the `else` branch.
    assert_collision(
        &after_runtime_if(
            "if (c == 0) { var k = 1; } else { var a_0 = 5; }",
            "signal input a[2]; o <== a[0] * a[1] + c;",
        ),
        "a_0",
        "a[0]",
    );
}

#[test]
fn signal_declared_in_a_runtime_branch_still_collides_with_a_later_array() {
    assert_collision(
        &after_runtime_if(
            "if (c == 0) { signal a_1 <== 5; }",
            "signal input a[2]; o <== a[0] * a[1] + c;",
        ),
        "a_1",
        "a[1]",
    );
}

/// An array declared in a branch is seen by a later scalar, and a name
/// of one branch that aliases an array element of the other collides.
#[test]
fn array_declared_in_a_runtime_branch_is_visible_afterwards_and_across_branches() {
    assert_collision(
        &after_runtime_if(
            "if (c == 0) { var t[2]; t[0] = 1; }",
            "signal t_1; t_1 <== c * c; o <== t_1;",
        ),
        "t_1",
        "t[1]",
    );
    assert_collision(
        &after_runtime_if(
            "if (c == 0) { var t_1 = 5; } else { var t[2]; t[0] = 1; }",
            "o <== c * c;",
        ),
        "t_1",
        "t[1]",
    );
}

/// The same declaration in both branches is not a conflict, and
/// neither is a look-alike name that is out of range.
#[test]
fn same_declarations_in_both_branches_of_a_runtime_if_are_accepted() {
    let source = after_runtime_if(
        "var x = 0; if (c == 0) { var x_1 = 1; var t[2]; t[0] = 1; x = x_1 + t[0]; }\n\
         else { var x_1 = 2; var t[2]; t[0] = 0; x = x_1 + t[0]; }",
        "signal input q[2]; signal t_2; t_2 <== q[0] * q[1]; o <== t_2 + x + c;",
    );
    let inputs: Vec<(String, u64)> = [("c", 0), ("q_0", 3), ("q_1", 4)]
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    in_both_modes(
        "same names in both branches",
        &source,
        &inputs,
        |cfg, built| {
            assert_eq!(built.value("o"), fe(12 + 2), "{cfg}: o");
        },
    );
}

// ── 3. array `var`s claim every element name ────────────────────────

const MK_ARR: &str = "function mk_arr() { var r[2]; r[0] = 3; r[1] = 4; return r; }";

/// `var a = mk_arr();` and deferred `var a; a = mk_arr();` bind `a_0`, `a_1`.
#[test]
fn function_returned_var_array_collides_with_an_element_like_signal() {
    for (decls, what) in [
        ("signal input a_1; var a = mk_arr();", "signal first"),
        ("var a = mk_arr(); signal input a_1;", "array first"),
        (
            "signal input a_1; var a; a = mk_arr();",
            "signal first, deferred assign",
        ),
        (
            "var a; a = mk_arr(); signal input a_1;",
            "deferred assign first",
        ),
        (
            "signal input a_1; var a[1]; a = mk_arr();",
            "signal first, widened deferred assign",
        ),
    ] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             {MK_ARR}\n\
             template Main() {{\n\
                 signal input x; signal output o;\n\
                 {decls}\n\
                 o <== a_1 * a[1] + x;\n\
             }}\n\
             component main = Main();\n"
        );
        let err = compile_error(&source);
        assert!(
            err.contains("name collision") && err.contains("a_1") && err.contains("a[1]"),
            "{what}: expected an `a_1` / `a[1]` collision, got: {err}",
        );
    }
}

/// An array returned through the Artik witness lift (`LetArray`).
#[test]
fn artik_lifted_var_array_collides_with_an_element_like_signal() {
    for decls in [
        "signal input s_1; var s = split(x, 4);",
        "var s = split(x, 4); signal input s_1;",
    ] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             function split(v, n) {{ return [v % (1 << n), (v \\ (1 << n)) % (1 << n)]; }}\n\
             template Main() {{\n\
                 signal input x; signal output lo; signal output hi;\n\
                 {decls}\n\
                 lo <-- s[0]; hi <-- s[1];\n\
                 lo + hi * 16 === x + s_1;\n\
             }}\n\
             component main = Main();\n"
        );
        assert_collision(&source, "s_1", "s[1]");
    }
}

/// `[[1, 2], [3, 4]]` is flattened to four slots, not two.
#[test]
fn nested_array_literal_claims_every_flattened_slot() {
    for (scalar, element) in [("a_2", "a[2]"), ("a_3", "a[3]")] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             template Main() {{\n\
                 signal input x; signal output o;\n\
                 signal input {scalar};\n\
                 var a = [[1, 2], [3, 4]]; a[1][1] = 9;\n\
                 o <== {scalar} * a[1][1] + x;\n\
             }}\n\
             component main = Main();\n"
        );
        assert_collision(&source, scalar, element);
    }
}

/// `var tmp[2]` owns `tmp_0`, `tmp_1` — and nothing else.
#[test]
fn names_past_the_end_of_a_var_array_are_accepted() {
    let source = "pragma circom 2.0.0;\n\
        template Main() {\n\
            signal input x; signal output o; signal output tmp_2;\n\
            var tmp[2]; tmp[0] = 3; tmp[1] = 4;\n\
            var tmp_5 = 10;\n\
            var grid[2][3]; grid[1][2] = 7; var grid_6 = 100;\n\
            tmp_2 <== x * x;\n\
            o <== tmp_2 * tmp[1] + tmp[0] + tmp_5 + grid[1][2] + grid_6;\n\
        }\n\
        component main {public [x]} = Main();\n";
    let inputs = vec![("x".to_string(), 5u64)];
    in_both_modes("names past a var array", source, &inputs, |cfg, built| {
        assert_eq!(built.value("tmp_2"), fe(25), "{cfg}: tmp_2");
        assert_eq!(built.value("o"), fe(25 * 4 + 3 + 10 + 7 + 100), "{cfg}: o");
        assert!(built.rejects_forged("o", fe(1)), "{cfg}: forged `o`");
        assert!(
            built.rejects_forged("tmp_2", fe(26)),
            "{cfg}: forged `tmp_2`"
        );
    });

    // Inside the declared size it is still a collision — including the
    // inner slots of a multi-dimensional `var`.
    for (decl, name, element) in [
        ("var tmp[2]; signal tmp_1; tmp_1 <== x;", "tmp_1", "tmp[1]"),
        ("var grid[2][3]; var grid_5 = 1;", "grid_5", "grid[5]"),
    ] {
        assert_collision(
            &format!(
                "pragma circom 2.0.0;\n\
                 template Main() {{ signal input x; signal output o; {decl} o <== x * x; }}\n\
                 component main = Main();\n"
            ),
            name,
            element,
        );
    }
}

// ── 4. a `var` declaration in a `for` body writes the bound ─────────

/// Broadcast `acc` to eight outputs.
const BROADCAST: &str = "signal output out[8]; for (var k = 0; k < 8; k++) { out[k] <== acc; }";

/// `var n = 2;` at `i == 1` ends the loop after two iterations:
/// acc = in[0] + in[1].
#[test]
fn var_declaration_in_the_body_rewrites_the_loop_bound() {
    for body in [
        "var n = 8; var acc = 0;\n\
         for (var i = 0; i < n; i++) { acc += in[i]; if (i == 1) { var n = 2; } }",
        // Unconditional, and nested one block deeper.
        "var n = 8; var acc = 0;\n\
         for (var i = 0; i < n; i++) { acc += in[i]; { var n = 2; } }",
    ] {
        let source = main_with_in8("", &format!("{body}\n{BROADCAST}"));
        in_both_modes(
            "var decl rewrites the bound",
            &source,
            &array_inputs("in", &IN),
            |cfg, built| {
                assert_eq!(built.num_public(), 16, "{cfg}: 8 outputs + 8 inputs");
                assert_all(cfg, built, "out", 8, 3);
                // 36 is what the header's schedule (eight iterations)
                // would have produced.
                assert!(built.rejects_forged("out_0", fe(36)), "{cfg}: stale sum");
            },
        );
    }
}

// ── 5. `var` vs a row of a multi-dimensional component array ────────

#[test]
fn var_aliasing_a_row_element_of_a_component_array_is_rejected_in_both_orders() {
    for decls in [
        "var d_0_1 = 5; component d[2][3];",
        "component d[2][3]; var d_0_1 = 5;",
    ] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             template Sq() {{ signal input in; signal output out; out <== in * in; }}\n\
             template Main() {{\n\
                 signal input x; signal output o;\n\
                 {decls}\n\
                 var acc = 0;\n\
                 for (var i = 0; i < 2; i++) {{ for (var j = 0; j < 3; j++) {{\n\
                     d[i][j] = Sq(); d[i][j].in <== x; acc += d[i][j].out;\n\
                 }} }}\n\
                 o <== acc + d_0_1;\n\
             }}\n\
             component main = Main();\n"
        );
        assert_collision(&source, "d_0_1", "d_0[1]");
    }
}

/// The first segment (`d_1`, a whole row) in both orders, and a name
/// outside the shape, which stays legal.
#[test]
fn var_aliasing_a_row_of_a_component_array_is_rejected_and_look_alikes_accepted() {
    let with = |decls: &str| {
        format!(
            "pragma circom 2.0.0;\n\
             template Sq() {{ signal input in; signal output out; out <== in * in; }}\n\
             template Main() {{\n\
                 signal input x; signal output o;\n\
                 {decls}\n\
                 var acc = 0;\n\
                 for (var i = 0; i < 2; i++) {{ for (var j = 0; j < 3; j++) {{\n\
                     d[i][j] = Sq(); d[i][j].in <== x; acc += d[i][j].out;\n\
                 }} }}\n\
                 o <== acc + extra;\n\
             }}\n\
             component main {{public [x]}} = Main();\n"
        )
    };
    for decls in [
        "var d_1 = 5; var extra = d_1; component d[2][3];",
        "component d[2][3]; var d_1 = 5; var extra = d_1;",
    ] {
        assert_collision(&with(decls), "d_1", "d[1]");
    }
    for decls in [
        "var d_0_3 = 5; var d_2 = 1; var extra = d_0_3 + d_2; component d[2][3];",
        "component d[2][3]; var d_0_3 = 5; var d_2 = 1; var extra = d_0_3 + d_2;",
    ] {
        let inputs = vec![("x".to_string(), 3u64)];
        in_both_modes("out-of-shape names", &with(decls), &inputs, |cfg, built| {
            assert_eq!(built.value("o"), fe(6 * 9 + 6), "{cfg}: o");
        });
    }
}

// ── 6. compile-time `if` conditions: functions and tables ───────────

fn check_three_inputs(what: &str, source: &str) {
    in_both_modes(
        what,
        source,
        &array_inputs("in", &[2, 3, 4]),
        |cfg, built| {
            assert_eq!(built.num_public(), 4, "{cfg}: 1 output + 3 public inputs");
            assert_eq!(built.value("o"), fe(2 + 3 + 4 + 3), "{cfg}: o");
            for i in 0..3 {
                let wire = format!("in_{i}");
                assert!(
                    built.rejects_forged(&wire, built.value(&wire).add(&fe(1))),
                    "{cfg}: forged `{wire}` must be rejected",
                );
            }
            assert!(!built.has_wire("in_3"), "{cfg}: unexpected wire `in_3`");
        },
    );
}

/// `m` is 3 for the shapes *and* for the body: three inputs, and
/// `o == in[0] + in[1] + in[2] + m`.
#[test]
fn if_over_a_function_call_is_a_compile_time_branch() {
    for (cond, what) in [
        ("fn_cond()", "function call"),
        ("fn_cond() == 1", "comparison over a call"),
        ("is_big(5)", "call with an argument"),
    ] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             function fn_cond() {{ return 1; }}\n\
             function is_big(v) {{ if (v > 3) {{ return 1; }} return 0; }}\n\
             template Main() {{\n\
                 var m = 2; if ({cond}) {{ m = 3; }}\n\
                 signal input in[m]; signal output o;\n\
                 var s = 0; for (var i = 0; i < m; i++) {{ s += in[i]; }}\n\
                 o <== s + m;\n\
             }}\n\
             component main {{public [in]}} = Main();\n"
        );
        check_three_inputs(what, &source);
    }
}

#[test]
fn if_over_a_compile_time_table_is_a_compile_time_branch() {
    for (cond, what) in [
        ("tbl[0]", "table element"),
        ("tbl[0] == 1", "comparison over an element"),
        ("!tbl[1]", "negated element"),
        ("tbl[1] + tbl[0]", "arithmetic over elements"),
    ] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             template Main() {{\n\
                 var tbl[2] = [1, 0];\n\
                 var m = 2; if ({cond}) {{ m = 3; }}\n\
                 signal input in[m]; signal output o;\n\
                 var s = 0; for (var i = 0; i < m; i++) {{ s += in[i]; }}\n\
                 o <== s + m;\n\
             }}\n\
             component main {{public [in]}} = Main();\n"
        );
        check_three_inputs(what, &source);
    }
}

/// The untaken side: `m` keeps its value, the `else` branch runs.
#[test]
fn if_over_a_false_function_or_table_condition_takes_the_else_branch() {
    for cond in ["never()", "tbl[1]"] {
        let source = format!(
            "pragma circom 2.0.0;\n\
             function never() {{ return 0; }}\n\
             template Main() {{\n\
                 var tbl[2] = [1, 0];\n\
                 var m = 7; if ({cond}) {{ m = 9; }} else {{ m = 3; }}\n\
                 signal input in[m]; signal output o;\n\
                 var s = 0; for (var i = 0; i < m; i++) {{ s += in[i]; }}\n\
                 o <== s + m;\n\
             }}\n\
             component main {{public [in]}} = Main();\n"
        );
        check_three_inputs(cond, &source);
    }
}

// ── 7. bound from a function / table, reassigned after the loop ─────

const NBITS: &str =
    "function nbits(a) { var n = 1; var r = 0; while (n - 1 < a) { r++; n *= 2; } return r; }";

fn check_squares(what: &str, prelude: &str, body: &str) {
    let source = main_with_in8(prelude, &format!("signal output out[8];\n{body}"));
    in_both_modes(what, &source, &array_inputs("in", &IN), |cfg, built| {
        assert_eq!(built.num_public(), 16, "{cfg}: 8 outputs + 8 inputs");
        for (k, v) in IN.iter().enumerate() {
            let wire = format!("out_{k}");
            assert_eq!(built.value(&wire), fe(v * v), "{cfg}: `{wire}`");
            assert!(
                built.rejects_forged(&wire, fe(v * v + 1)),
                "{cfg}: forged `{wire}` must be rejected",
            );
        }
    });
}

#[test]
fn bound_from_a_function_call_reassigned_after_the_loop() {
    check_squares(
        "var n = nbits(k); … n = n - 1;",
        NBITS,
        "var k = 255; var n = nbits(k);\n\
         for (var i = 0; i < n; i++) { out[i] <== in[i] * in[i]; }\n\
         n = n - 1;",
    );
    // Reassigned before the loop as well: the live value drives it.
    check_squares(
        "var n = nbits(k); n = n + 1; …",
        NBITS,
        "var k = 127; var n = nbits(k); n = n + 1;\n\
         for (var i = 0; i < n; i++) { out[i] <== in[i] * in[i]; }\n\
         n = n - 1;",
    );
}

#[test]
fn bound_from_a_table_element_reassigned_after_the_loop() {
    check_squares(
        "var n = tbl[0]; … n = n - 1;",
        "",
        "var tbl[2] = [8, 0]; var n = tbl[0];\n\
         for (var i = 0; i < n; i++) { out[i] <== in[i] * in[i]; }\n\
         n = n - 1;",
    );
    check_squares(
        "var n = tbl[1] + tbl[0]; … n = n - 1;",
        "",
        "var tbl[2] = [5, 3]; var n = tbl[1] + tbl[0];\n\
         for (var i = 0; i < n; i++) { out[i] <== in[i] * in[i]; }\n\
         n = n - 1;",
    );
}

// ── 8. `for (var i = …)` shadowing an outer `var i` ─────────────────

/// `out` is declared with `i` elements and every element carries
/// `acc + m`, with `m = i + 1`: both the signal shape and the body see
/// the same value of `i` after the loop.
fn check_iterator_after_loop(what: &str, loop_src: &str, i_after: usize, acc: u64) {
    let source = main_with_in8(
        "",
        &format!(
            "var acc = 0;\n\
             {loop_src}\n\
             signal output out[i]; var m = i + 1;\n\
             for (var k = 0; k < {i_after}; k++) {{ out[k] <== acc + m; }}"
        ),
    );
    in_both_modes(what, &source, &array_inputs("in", &IN), |cfg, built| {
        assert_eq!(
            built.num_public(),
            i_after + 8,
            "{cfg}: {i_after} outputs + 8 inputs"
        );
        assert_all(cfg, built, "out", i_after, acc + i_after as u64 + 1);
    });
}

/// A loop-scoped iterator leaves the outer `i` at 100 — whichever
/// strategy lowers the loop.
#[test]
fn loop_scoped_iterator_does_not_leak_into_an_outer_var() {
    // Header-scheduled loop.
    check_iterator_after_loop(
        "shadowing iterator",
        "var i = 100; for (var i = 0; i < 8; i++) { acc += in[i]; }",
        100,
        36,
    );
    // Body-scheduled loop (`i++` in the body): i = 0, 2, 4, 6.
    check_iterator_after_loop(
        "shadowing iterator advanced by the body",
        "var i = 100; for (var i = 0; i < 8; i++) { acc += in[i]; i++; }",
        100,
        1 + 3 + 5 + 7,
    );
    // The outer value was itself reassigned before the loop.
    check_iterator_after_loop(
        "shadowing iterator over a reassigned outer var",
        "var i = 50; i = i * 2; for (var i = 0; i < 8; i++) { acc += in[i]; i++; }",
        100,
        1 + 3 + 5 + 7,
    );
}

/// A pre-declared iterator is an ordinary assignment: the outer `i`
/// holds the exit value, 8.
#[test]
fn pre_declared_iterator_keeps_its_exit_value_in_shapes_and_body() {
    check_iterator_after_loop(
        "pre-declared iterator advanced by the body",
        "var i = 100; for (i = 0; i < 8; i++) { acc += in[i]; i++; }",
        8,
        1 + 3 + 5 + 7,
    );
    check_iterator_after_loop(
        "pre-declared iterator",
        "var i = 100; for (i = 0; i < 8; i++) { acc += in[i]; }",
        8,
        36,
    );
}

/// The outer `var` is not a compile-time constant (it holds a signal
/// expression): after a body-scheduled loop it must still read the
/// signal, not the iterator's last value.
#[test]
fn loop_scoped_iterator_does_not_clobber_a_signal_valued_outer_var() {
    let source = main_with_in8(
        "",
        "signal output o; var acc = 0;\n\
         var i = in[7] * 3;\n\
         for (var i = 0; i < 8; i++) { acc += in[i]; i++; }\n\
         o <== acc + i;",
    );
    in_both_modes(
        "signal-valued outer var",
        &source,
        &array_inputs("in", &IN),
        |cfg, built| {
            assert_eq!(built.value("o"), fe(16 + 24), "{cfg}: o");
            // 16 + 8 is what reading the iterator's exit value gives.
            assert!(built.rejects_forged("o", fe(24)), "{cfg}: iterator leak");
        },
    );
}

// ── 9. checked dimension / stride / index arithmetic ────────────────

/// 2^32 * 2^32 * 2^32 overflows `usize`: a clean error, in debug and
/// release alike.
#[test]
fn overflowing_signal_dimensions_are_rejected() {
    let err = compile_error(
        "pragma circom 2.0.0;\n\
         template Main() {\n\
             signal input a[4294967296][4294967296][4294967296]; signal output o;\n\
             o <== a[0][0][0];\n\
         }\n\
         component main = Main();\n",
    );
    assert!(err.contains("too large"), "unexpected error: {err}");

    // In a sub-template, where the parent sizes the component's view.
    let err = compile_error(
        "pragma circom 2.0.0;\n\
         template Sub() {\n\
             signal input a[4294967296][4294967296][4294967296]; signal output o;\n\
             o <== a[0][0][1];\n\
         }\n\
         template Main() {\n\
             signal input x; signal output o;\n\
             component s = Sub(); s.a[0][0][1] <== x; o <== s.o;\n\
         }\n\
         component main = Main();\n",
    );
    assert!(!err.is_empty(), "an overflowing shape must be rejected");
}

#[test]
fn overflowing_var_dimensions_are_rejected() {
    let err = compile_error(
        "pragma circom 2.0.0;\n\
         template Main() {\n\
             signal input x; signal output o;\n\
             var big[4294967295][4294967295][4294967295];\n\
             o <== x * x;\n\
         }\n\
         component main = Main();\n",
    );
    assert!(err.contains("too large"), "unexpected error: {err}");
}

/// An index whose flat offset overflows is out of range — not a
/// wrapped-around element of the array.
#[test]
fn overflowing_constant_indices_are_rejected() {
    for access in [
        // Read of a signal array.
        "signal input a[2][3]; o <== a[18446744073709551615][2] + x;",
        "signal input a[2][3]; o <== a[6148914691236517206][0] + x;",
        // Write to a `var` array: 6148914691236517206 * 3 wraps to 2.
        "var v[2][3]; v[6148914691236517206][0] = 7; o <== x + v[0][2];",
    ] {
        let err = compile_error(&format!(
            "pragma circom 2.0.0;\n\
             template Main() {{ signal input x; signal output o; {access} }}\n\
             component main = Main();\n"
        ));
        assert!(!err.is_empty(), "`{access}` must be rejected");
    }

    // Row write (`v[i] = split3(x)`) with overflowing row index:
    // 6148914691236517206 * 3 wraps to 2 in 64-bit release without checked_mul.
    let err = compile_error(
        "pragma circom 2.0.0;\n\
         function split3(a) { return [a % 2, (a \\ 2) % 2, (a \\ 4) % 2]; }\n\
         template Main() {\n\
             signal input x; signal output o;\n\
             var v[2][3];\n\
             v[6148914691236517206] = split3(x);\n\
             o <-- v[0][2]; o * 1 === o;\n\
         }\n\
         component main = Main();\n",
    );
    assert!(
        err.contains("overflow") || err.contains("spans flat"),
        "expected overflow error on row write, got: {err}",
    );
}

// ── 11. template argument from a `var` in a taken branch ────────────

/// `w` is declared inside a compile-time-taken `if`; the component's
/// second dimension depends on it, and the parent reads `c.out[1][0]`.
#[test]
fn template_argument_from_a_var_declared_in_a_taken_branch() {
    let source = "pragma circom 2.0.0;\n\
        template Tab(w) {\n\
            signal input in; signal output out[2][w];\n\
            for (var r = 0; r < 2; r++) { for (var i = 0; i < w; i++) {\n\
                out[r][i] <== in * (10 * r + i + 1);\n\
            } }\n\
        }\n\
        template Main(n) {\n\
            signal input x; signal output o; signal output p;\n\
            if (n > 1) {\n\
                var w = 3;\n\
                component c = Tab(w); c.in <== x;\n\
                o <== c.out[1][0]; p <== c.out[0][2];\n\
            } else {\n\
                o <== x; p <== x;\n\
            }\n\
        }\n\
        component main {public [x]} = Main(2);\n";
    let inputs = vec![("x".to_string(), 5u64)];
    in_both_modes(
        "var template arg in a branch",
        source,
        &inputs,
        |cfg, built| {
            assert_eq!(built.value("o"), fe(5 * 11), "{cfg}: c.out[1][0]");
            assert_eq!(built.value("p"), fe(5 * 3), "{cfg}: c.out[0][2]");
            assert!(built.rejects_forged("o", fe(5 * 4)), "{cfg}: aliased slot");
        },
    );
}
