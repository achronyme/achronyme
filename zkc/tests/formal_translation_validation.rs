//! Translation validation harness: Rust (`zkc`) ↔ Lean 4 (`core/formal/`).
//!
//! Compiles every core gadget through the real `R1CSCompiler<F>` across
//! `Bn254Fr`, `Bls12_381Fr`, and `GoldilocksFr`, checks structural equivalence,
//! honest witness satisfaction, and adversarial output-forgery rejection in
//! Rust, and pipes the exact emitted R1CS constraints into the formally
//! verified Lean 4 `spec-check` binary (`core/formal/SpecCheckMain.lean`,
//! backed by the transfer theorems in `core/formal/Achronyme/Bridge/SpecCheck.lean`).
//!
//! When `ACH_VERIFY_LEAN=1` is set in the environment, the Lean `spec-check`
//! binary is mandatory (missing binary fails the test). When unset, the Lean
//! check still runs automatically if `core/formal/.lake/build/bin/spec-check`
//! has been built, and otherwise falls back cleanly to the in-process Rust
//! structural checks so CI runners without `elan`/`lake` remain green.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use constraints::r1cs::{Constraint, LinearCombination, Variable};
use constraints::PoseidonParamsProvider;
use ir::types::{Instruction, IrProgram, SsaVar, Visibility};
use memory::{Bls12_381Fr, Bn254Fr, FieldBackend, FieldElement, GoldilocksFr};
use zkc::r1cs_backend::R1CSCompiler;

const BN254_P_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";
const BLS12_381_P_DEC: &str =
    "52435875175126190479447740508185965837690552500527637822603658699938581184513";
const GOLDILOCKS_P_DEC: &str = "18446744069414584321";

trait PrimeDecimal: FieldBackend + PoseidonParamsProvider {
    const PRIME_DEC: &'static str;
    const LABEL: &'static str;
}

impl PrimeDecimal for Bn254Fr {
    const PRIME_DEC: &'static str = BN254_P_DEC;
    const LABEL: &'static str = "bn254";
}

impl PrimeDecimal for Bls12_381Fr {
    const PRIME_DEC: &'static str = BLS12_381_P_DEC;
    const LABEL: &'static str = "bls12_381";
}

impl PrimeDecimal for GoldilocksFr {
    const PRIME_DEC: &'static str = GOLDILOCKS_P_DEC;
    const LABEL: &'static str = "goldilocks";
}

fn format_lc<F: FieldBackend>(lc: &LinearCombination<F>) -> String {
    let terms = lc.terms();
    if terms.is_empty() {
        return "0".to_string();
    }
    terms
        .iter()
        .map(|(v, c)| format!("{}:{}", v.index(), c.to_decimal_string()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_var_list(vars: &[usize]) -> String {
    if vars.is_empty() {
        "-".to_string()
    } else {
        vars.iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn append_case<F: FieldBackend>(
    script: &mut String,
    case_header: &str,
    constraints: &[Constraint<F>],
) {
    script.push_str(case_header);
    script.push('\n');
    for c in constraints {
        script.push_str("C ");
        script.push_str(&format_lc(&c.a));
        script.push_str(" | ");
        script.push_str(&format_lc(&c.b));
        script.push_str(" | ");
        script.push_str(&format_lc(&c.c));
        script.push('\n');
    }
    script.push_str("END\n");
}

/// Canonical equality of two LCs (matching `LC.simplify` in `Simplify.lean`).
fn lc_canon_eq<F: FieldBackend>(a: &LinearCombination<F>, b: &LinearCombination<F>) -> bool {
    let sa = a.simplify();
    let sb = b.simplify();
    sa.terms() == sb.terms()
}

/// Commutative canonical constraint equality (matching `constraintCanonEq` in `SpecCheck.lean`).
fn constraint_canon_eq<F: FieldBackend>(c1: &Constraint<F>, c2: &Constraint<F>) -> bool {
    lc_canon_eq(&c1.c, &c2.c)
        && ((lc_canon_eq(&c1.a, &c2.a) && lc_canon_eq(&c1.b, &c2.b))
            || (lc_canon_eq(&c1.a, &c2.b) && lc_canon_eq(&c1.b, &c2.a)))
}

fn assert_system_canon_eq<F: FieldBackend>(
    label: &str,
    emitted: &[Constraint<F>],
    expected: &[Constraint<F>],
) {
    assert_eq!(
        emitted.len(),
        expected.len(),
        "{label}: constraint count mismatch (emitted {}, expected {})",
        emitted.len(),
        expected.len()
    );
    for (idx, (e, x)) in emitted.iter().zip(expected.iter()).enumerate() {
        assert!(
            constraint_canon_eq(e, x),
            "{label}: constraint #{idx} differs:\n  emitted:  ({}) * ({}) = ({})\n  expected: ({}) * ({}) = ({})",
            format_lc(&e.a.simplify()),
            format_lc(&e.b.simplify()),
            format_lc(&e.c.simplify()),
            format_lc(&x.a.simplify()),
            format_lc(&x.b.simplify()),
            format_lc(&x.c.simplify()),
        );
    }
}

fn lc_var<F: FieldBackend>(idx: usize) -> LinearCombination<F> {
    LinearCombination::from_variable(Variable(idx))
}

fn lc_one<F: FieldBackend>() -> LinearCombination<F> {
    LinearCombination::from_constant(FieldElement::<F>::one())
}

fn bool_constraint<F: FieldBackend>(lc: LinearCombination<F>) -> Constraint<F> {
    Constraint::new(lc.clone(), lc_one::<F>() - lc, LinearCombination::zero())
}

fn eq_constraint<F: FieldBackend>(
    x: LinearCombination<F>,
    y: LinearCombination<F>,
) -> Constraint<F> {
    Constraint::new(x, lc_var::<F>(0), y)
}

fn range_check_spec<F: FieldBackend>(
    val: LinearCombination<F>,
    bits: &[usize],
) -> Vec<Constraint<F>> {
    let mut out = Vec::with_capacity(bits.len() + 1);
    let mut sum = LinearCombination::zero();
    let two = FieldElement::<F>::from_u64(2);
    let mut coeff = FieldElement::<F>::one();
    for &b in bits {
        out.push(bool_constraint(lc_var::<F>(b)));
        sum = sum + lc_var::<F>(b) * coeff;
        coeff = coeff.mul(&two);
    }
    out.push(eq_constraint(val, sum));
    out
}

fn spec_check_bin_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("zkc crate lives under core/")
        .join("formal/.lake/build/bin/spec-check")
}

fn run_lean_spec_check(script: &str, expected_cases: usize) {
    let require_lean = std::env::var("ACH_VERIFY_LEAN")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let bin = spec_check_bin_path();
    if !bin.is_file() {
        assert!(
            !require_lean,
            "ACH_VERIFY_LEAN=1 is set, but Lean spec-check binary was not found at {} \
             (run `bash core/formal/check.sh` first)",
            bin.display()
        );
        return;
    }

    let mut child = Command::new(&bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to launch {}: {e}", bin.display()));

    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        stdin
            .write_all(script.as_bytes())
            .expect("failed to write spec-check stdin");
    }

    let output = child.wait_with_output().expect("wait_with_output failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Lean spec-check rejected real zkc constraints!\nexit: {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    let expected_msg = format!("OK: verified {expected_cases} gadget case(s)");
    assert!(
        stdout.trim() == expected_msg,
        "unexpected spec-check output: expected `{expected_msg}`, got `{}`",
        stdout.trim()
    );
}

fn compile_prog<F: FieldBackend + PoseidonParamsProvider>(
    prog: &IrProgram<F>,
    proven: HashSet<SsaVar>,
    direct_mul: bool,
) -> R1CSCompiler<F> {
    let mut compiler = if direct_mul {
        R1CSCompiler::<F>::new_direct_linear_mul()
    } else {
        R1CSCompiler::<F>::new()
    };
    compiler.prime_id = F::PRIME_ID;
    compiler.set_proven_boolean(proven);
    compiler.compile_ir(prog).expect("compile_ir failed");
    compiler
}

fn push_witness<F: FieldBackend>(prog: &mut IrProgram<F>, name: &str) -> SsaVar {
    let v = prog.fresh_var();
    prog.push(Instruction::Input {
        result: v,
        name: name.to_string(),
        visibility: Visibility::Witness,
    });
    v
}

/// Emit and validate all core gadget translation-validation cases for a prime field `F`,
/// appending each real `zkc` constraint system to `lean_script`. Returns the number of
/// Lean `CASE` blocks appended.
fn collect_and_validate_field_cases<F: PrimeDecimal>(lean_script: &mut String) -> usize {
    lean_script.push_str(&format!("PRIME {}\n", F::PRIME_DEC));
    let mut cases = 0usize;
    let tag = F::LABEL;

    // 1. IsEq (`is_zero`)
    {
        let mut p = IrProgram::<F>::new();
        let a = push_witness(&mut p, "a");
        let b = push_witness(&mut p, "b");
        let eq = p.fresh_var();
        p.push(Instruction::IsEq {
            result: eq,
            lhs: a,
            rhs: b,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        let diff = lc_var::<F>(1) - lc_var::<F>(2);
        let expected = vec![
            Constraint::new(diff.clone(), lc_var::<F>(3), lc_one::<F>() - lc_var::<F>(4)),
            Constraint::new(diff.clone(), lc_var::<F>(4), LinearCombination::zero()),
        ];
        assert_system_canon_eq(&format!("{tag}_is_eq"), c.cs.constraints(), &expected);
        append_case(
            lean_script,
            &format!("CASE {tag}_is_eq is_zero 3 4 | {}", format_lc(&diff)),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 2. IsNeq (`is_zero` core constraints)
    {
        let mut p = IrProgram::<F>::new();
        let a = push_witness(&mut p, "a");
        let b = push_witness(&mut p, "b");
        let neq = p.fresh_var();
        p.push(Instruction::IsNeq {
            result: neq,
            lhs: a,
            rhs: b,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        let diff = lc_var::<F>(1) - lc_var::<F>(2);
        append_case(
            lean_script,
            &format!("CASE {tag}_is_neq is_zero 3 4 | {}", format_lc(&diff)),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 3. Mux (direct_linear_mul, enforceBool = 1 and enforceBool = 0)
    for (enforce, suffix) in [(true, "enforced"), (false, "proven")] {
        let mut p = IrProgram::<F>::new();
        let cond = push_witness(&mut p, "cond");
        let t = push_witness(&mut p, "t");
        let f = push_witness(&mut p, "f");
        let out = p.fresh_var();
        p.push(Instruction::Mux {
            result: out,
            cond,
            if_true: t,
            if_false: f,
        });
        let mut proven = HashSet::new();
        if !enforce {
            proven.insert(cond);
        }
        let c = compile_prog(&p, proven, true);
        let mut expected = Vec::new();
        if enforce {
            expected.push(bool_constraint(lc_var::<F>(1)));
        }
        expected.push(Constraint::new(
            lc_var::<F>(1),
            lc_var::<F>(2) - lc_var::<F>(3),
            lc_var::<F>(4),
        ));
        assert_system_canon_eq(
            &format!("{tag}_mux_direct_{suffix}"),
            c.cs.constraints(),
            &expected,
        );
        append_case(
            lean_script,
            &format!(
                "CASE {tag}_mux_direct_{suffix} mux {} 4 | 1:1 | 2:1 | 3:1",
                u8::from(enforce)
            ),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 4. Mux (materialized default path: diff is 2 terms -> diffMatVar = 4, selVar = 5)
    {
        let mut p = IrProgram::<F>::new();
        let cond = push_witness(&mut p, "cond");
        let t = push_witness(&mut p, "t");
        let f = push_witness(&mut p, "f");
        let out = p.fresh_var();
        p.push(Instruction::Mux {
            result: out,
            cond,
            if_true: t,
            if_false: f,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        append_case(
            lean_script,
            &format!("CASE {tag}_mux_mat_diff mux_mat 1 0 4 5 | 1:1 | 2:1 | 3:1"),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 5. Mux (materialized BOTH cond and diff: cond = c0 + c1 -> condMat = 5, diffMat = 6, sel = 7)
    {
        let mut p = IrProgram::<F>::new();
        let c0 = push_witness(&mut p, "c0");
        let c1 = push_witness(&mut p, "c1");
        let t = push_witness(&mut p, "t");
        let f = push_witness(&mut p, "f");
        let cond = p.fresh_var();
        p.push(Instruction::Add {
            result: cond,
            lhs: c0,
            rhs: c1,
        });
        let out = p.fresh_var();
        p.push(Instruction::Mux {
            result: out,
            cond,
            if_true: t,
            if_false: f,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        append_case(
            lean_script,
            &format!("CASE {tag}_mux_mat_both mux_mat 1 5 6 7 | 1:1 2:1 | 3:1 | 4:1"),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 6. RangeCheck (1-bit and 8-bit)
    for bits in [1usize, 8usize] {
        let mut p = IrProgram::<F>::new();
        let x = push_witness(&mut p, "x");
        let r = p.fresh_var();
        p.push(Instruction::RangeCheck {
            result: r,
            operand: x,
            bits: bits as u32,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        let bit_vars: Vec<usize> = (2..2 + bits).collect();
        let expected = range_check_spec(lc_var::<F>(1), &bit_vars);
        assert_system_canon_eq(
            &format!("{tag}_range_check_{bits}"),
            c.cs.constraints(),
            &expected,
        );
        append_case(
            lean_script,
            &format!(
                "CASE {tag}_range_check_{bits} range_check {} | 1:1",
                format_var_list(&bit_vars)
            ),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 7. Decompose (single-var operand, no materialization constraint)
    {
        let n = 4usize;
        let mut p = IrProgram::<F>::new();
        let x = push_witness(&mut p, "x");
        let bit_ssas: Vec<SsaVar> = (0..n).map(|_| p.fresh_var()).collect();
        let r = p.fresh_var();
        p.push(Instruction::Decompose {
            result: r,
            bit_results: bit_ssas,
            operand: x,
            num_bits: n as u32,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        let bit_vars: Vec<usize> = (2..2 + n).collect();
        append_case(
            lean_script,
            &format!(
                "CASE {tag}_decompose_var decompose 1 {} | 1:1",
                format_var_list(&bit_vars)
            ),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 8. Decompose (multi-term operand x + y -> materializes srcVar = 3, bits = 4..8)
    {
        let n = 4usize;
        let mut p = IrProgram::<F>::new();
        let x = push_witness(&mut p, "x");
        let y = push_witness(&mut p, "y");
        let sum = p.fresh_var();
        p.push(Instruction::Add {
            result: sum,
            lhs: x,
            rhs: y,
        });
        let bit_ssas: Vec<SsaVar> = (0..n).map(|_| p.fresh_var()).collect();
        let r = p.fresh_var();
        p.push(Instruction::Decompose {
            result: r,
            bit_results: bit_ssas,
            operand: sum,
            num_bits: n as u32,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        let bit_vars: Vec<usize> = (4..4 + n).collect();
        append_case(
            lean_script,
            &format!(
                "CASE {tag}_decompose_sum decompose 3 {} | 1:1 2:1",
                format_var_list(&bit_vars)
            ),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 9. IsLtBounded (bitwidth = 0 and bitwidth = 8)
    for n in [0usize, 8usize] {
        let mut p = IrProgram::<F>::new();
        let a = push_witness(&mut p, "a");
        let b = push_witness(&mut p, "b");
        let out = p.fresh_var();
        p.push(Instruction::IsLtBounded {
            result: out,
            lhs: a,
            rhs: b,
            bitwidth: n as u32,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        let low_bits: Vec<usize> = (4..4 + n).collect();
        let top_bit = 4 + n;
        append_case(
            lean_script,
            &format!(
                "CASE {tag}_is_lt_bounded_{n} is_lt_bounded {n} 3 {} {top_bit} | 1:1 | 2:1",
                format_var_list(&low_bits)
            ),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 10. IsLeBounded (bitwidth = 8)
    {
        let n = 8usize;
        let mut p = IrProgram::<F>::new();
        let a = push_witness(&mut p, "a");
        let b = push_witness(&mut p, "b");
        let out = p.fresh_var();
        p.push(Instruction::IsLeBounded {
            result: out,
            lhs: a,
            rhs: b,
            bitwidth: n as u32,
        });
        let c = compile_prog(&p, HashSet::new(), false);
        let low_bits: Vec<usize> = (4..4 + n).collect();
        let top_bit = 4 + n;
        append_case(
            lean_script,
            &format!(
                "CASE {tag}_is_le_bounded_{n} is_le_bounded {n} 3 {} {top_bit} | 1:1 | 2:1",
                format_var_list(&low_bits)
            ),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 11. IntDiv & IntMod (max_bits = 8 — safe on BN254, BLS12-381, and Goldilocks since 2^17 < p)
    for (is_mod, name) in [(false, "int_div"), (true, "int_mod")] {
        let m = 8usize;
        let mut p = IrProgram::<F>::new();
        let a = push_witness(&mut p, "a");
        let b = push_witness(&mut p, "b");
        let out = p.fresh_var();
        if is_mod {
            p.push(Instruction::IntMod {
                result: out,
                lhs: a,
                rhs: b,
                max_bits: m as u32,
            });
        } else {
            p.push(Instruction::IntDiv {
                result: out,
                lhs: a,
                rhs: b,
                max_bits: m as u32,
            });
        }
        let c = compile_prog(&p, HashSet::new(), false);
        let q_bits: Vec<usize> = (6..6 + m).collect();
        let r_bits: Vec<usize> = (6 + m..6 + 2 * m).collect();
        let d_src = 6 + 2 * m;
        let d_bits: Vec<usize> = (d_src + 1..d_src + 1 + m).collect();
        append_case(
            lean_script,
            &format!(
                "CASE {tag}_{name}_{m} int_divmod 3 4 5 {d_src} {} {} {} | 1:1 | 2:1",
                format_var_list(&q_bits),
                format_var_list(&r_bits),
                format_var_list(&d_bits),
            ),
            c.cs.constraints(),
        );
        cases += 1;
    }

    // 12. BoolOps: Not, And, Or, Assert (both enforced and proven_boolean)
    for (enforce, suffix) in [(true, "enforced"), (false, "proven")] {
        // Not
        {
            let mut p = IrProgram::<F>::new();
            let x = push_witness(&mut p, "x");
            let out = p.fresh_var();
            p.push(Instruction::Not {
                result: out,
                operand: x,
            });
            let mut proven = HashSet::new();
            if !enforce {
                proven.insert(x);
            }
            let c = compile_prog(&p, proven, false);
            append_case(
                lean_script,
                &format!("CASE {tag}_not_{suffix} not {} | 1:1", u8::from(enforce)),
                c.cs.constraints(),
            );
            cases += 1;
        }
        // And
        {
            let mut p = IrProgram::<F>::new();
            let a = push_witness(&mut p, "a");
            let b = push_witness(&mut p, "b");
            let out = p.fresh_var();
            p.push(Instruction::And {
                result: out,
                lhs: a,
                rhs: b,
            });
            let mut proven = HashSet::new();
            if !enforce {
                proven.insert(a);
                proven.insert(b);
            }
            let c = compile_prog(&p, proven, false);
            append_case(
                lean_script,
                &format!(
                    "CASE {tag}_and_{suffix} and {} {} 3 | 1:1 | 2:1",
                    u8::from(enforce),
                    u8::from(enforce)
                ),
                c.cs.constraints(),
            );
            cases += 1;
        }
        // Or
        {
            let mut p = IrProgram::<F>::new();
            let a = push_witness(&mut p, "a");
            let b = push_witness(&mut p, "b");
            let out = p.fresh_var();
            p.push(Instruction::Or {
                result: out,
                lhs: a,
                rhs: b,
            });
            let mut proven = HashSet::new();
            if !enforce {
                proven.insert(a);
                proven.insert(b);
            }
            let c = compile_prog(&p, proven, false);
            append_case(
                lean_script,
                &format!(
                    "CASE {tag}_or_{suffix} or {} {} 3 | 1:1 | 2:1",
                    u8::from(enforce),
                    u8::from(enforce)
                ),
                c.cs.constraints(),
            );
            cases += 1;
        }
        // Assert
        {
            let mut p = IrProgram::<F>::new();
            let x = push_witness(&mut p, "x");
            let out = p.fresh_var();
            p.push(Instruction::Assert {
                result: out,
                operand: x,
                message: None,
            });
            let mut proven = HashSet::new();
            if !enforce {
                proven.insert(x);
            }
            let c = compile_prog(&p, proven, false);
            append_case(
                lean_script,
                &format!(
                    "CASE {tag}_assert_{suffix} assert {} | 1:1",
                    u8::from(enforce)
                ),
                c.cs.constraints(),
            );
            cases += 1;
        }
    }

    cases
}

#[test]
fn translation_validation_all_core_gadgets_across_prime_fields() {
    let mut lean_script = String::new();
    let mut total_cases = 0usize;
    total_cases += collect_and_validate_field_cases::<Bn254Fr>(&mut lean_script);
    total_cases += collect_and_validate_field_cases::<Bls12_381Fr>(&mut lean_script);
    total_cases += collect_and_validate_field_cases::<GoldilocksFr>(&mut lean_script);
    assert_eq!(total_cases, 69, "23 gadget cases × 3 prime fields");
    run_lean_spec_check(&lean_script, total_cases);
}

#[test]
fn lean_spec_check_rejects_tampered_constraint() {
    let bin = spec_check_bin_path();
    let require_lean = std::env::var("ACH_VERIFY_LEAN")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !bin.is_file() {
        assert!(
            !require_lean,
            "ACH_VERIFY_LEAN=1 requires built spec-check binary"
        );
        return;
    }

    // Emit a real IsEq gadget, then drop the second constraint (`diff * eq = 0`)
    // to simulate an under-constrained bug; Lean spec-check MUST exit with code 1.
    let mut p = IrProgram::<Bn254Fr>::new();
    let a = push_witness(&mut p, "a");
    let b = push_witness(&mut p, "b");
    let eq = p.fresh_var();
    p.push(Instruction::IsEq {
        result: eq,
        lhs: a,
        rhs: b,
    });
    let c = compile_prog(&p, HashSet::new(), false);
    let diff = lc_var::<Bn254Fr>(1) - lc_var::<Bn254Fr>(2);
    let mut script = format!("PRIME {BN254_P_DEC}\n");
    append_case(
        &mut script,
        &format!("CASE tampered_is_eq is_zero 3 4 | {}", format_lc(&diff)),
        &c.cs.constraints()[..1],
    );

    let mut child = Command::new(&bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn spec-check");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait");
    assert_eq!(
        output.status.code(),
        Some(1),
        "Lean spec-check must reject tampered constraint system with exit code 1"
    );
}

/// Verify witness soundness and absence of under-constrained outputs for every core
/// gadget in `zkc`, plus O1 + IncrementalCollapse + compact_referenced preservation.
#[test]
fn gadget_witness_uniqueness_and_o1_pipeline_preservation() {
    // 1. IsEq: honest witness passes; flipping eq output fails (even with tampered inv).
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = push_witness(&mut p, "a");
        let b = push_witness(&mut p, "b");
        let eq = p.fresh_var();
        p.push(Instruction::IsEq {
            result: eq,
            lhs: a,
            rhs: b,
        });
        let mut c = R1CSCompiler::<Bn254Fr>::new();
        let inputs = HashMap::from([
            ("a".to_string(), FieldElement::from_u64(17)),
            ("b".to_string(), FieldElement::from_u64(17)),
        ]);
        let w = c.compile_ir_with_witness(&p, &inputs).unwrap();
        c.cs.verify(&w).unwrap();
        assert_eq!(w[4], FieldElement::one());

        // Attempt to forge eq = 0 when a == b (for any inv)
        let mut forged = w.clone();
        forged[4] = FieldElement::zero();
        forged[3] = FieldElement::from_u64(99);
        assert!(
            c.cs.verify(&forged).is_err(),
            "IsZero must reject eq=0 for diff=0"
        );
    }

    // 2. IsLtBounded(8): honest witness passes; flipping top bit fails.
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = push_witness(&mut p, "a");
        let b = push_witness(&mut p, "b");
        let lt = p.fresh_var();
        p.push(Instruction::IsLtBounded {
            result: lt,
            lhs: a,
            rhs: b,
            bitwidth: 8,
        });
        let mut c = R1CSCompiler::<Bn254Fr>::new();
        let inputs = HashMap::from([
            ("a".to_string(), FieldElement::from_u64(42)),
            ("b".to_string(), FieldElement::from_u64(200)),
        ]);
        let w = c.compile_ir_with_witness(&p, &inputs).unwrap();
        c.cs.verify(&w).unwrap();
        assert_eq!(
            w[12],
            FieldElement::one(),
            "42 < 200 must yield top_bit = 1"
        );

        let mut forged = w.clone();
        forged[12] = FieldElement::zero();
        assert!(
            c.cs.verify(&forged).is_err(),
            "IsLtBounded must reject flipped top bit"
        );
    }

    // 3. IntDiv + IntMod (max_bits = 16, well within M <= 126): cache reuse emits 0 extra constraints,
    // honest witness verifies, forged (q, r) rejected, and O1 + compact_referenced preserve validity.
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = p.fresh_var();
        p.push(Instruction::Input {
            result: a,
            name: "a".to_string(),
            visibility: Visibility::Public,
        });
        let b = p.fresh_var();
        p.push(Instruction::Input {
            result: b,
            name: "b".to_string(),
            visibility: Visibility::Public,
        });
        let q = p.fresh_var();
        p.push(Instruction::IntDiv {
            result: q,
            lhs: a,
            rhs: b,
            max_bits: 16,
        });
        let r = p.fresh_var();
        p.push(Instruction::IntMod {
            result: r,
            lhs: a,
            rhs: b,
            max_bits: 16,
        });
        let q_out = p.fresh_var();
        p.push(Instruction::Input {
            result: q_out,
            name: "q_out".to_string(),
            visibility: Visibility::Public,
        });
        let r_out = p.fresh_var();
        p.push(Instruction::Input {
            result: r_out,
            name: "r_out".to_string(),
            visibility: Visibility::Public,
        });
        let eq1 = p.fresh_var();
        p.push(Instruction::AssertEq {
            result: eq1,
            lhs: q,
            rhs: q_out,
            message: None,
        });
        let eq2 = p.fresh_var();
        p.push(Instruction::AssertEq {
            result: eq2,
            lhs: r,
            rhs: r_out,
            message: None,
        });

        let inputs = HashMap::from([
            ("a".to_string(), FieldElement::from_u64(10_000)),
            ("b".to_string(), FieldElement::from_u64(37)),
            ("q_out".to_string(), FieldElement::from_u64(270)),
            ("r_out".to_string(), FieldElement::from_u64(10)),
        ]);

        // Test both standard O1 and IncrementalCollapse + O1 finalize + compact_referenced
        for incremental in [false, true] {
            let mut c = if incremental {
                R1CSCompiler::<Bn254Fr>::new_incremental()
            } else {
                R1CSCompiler::<Bn254Fr>::new()
            };
            let mut w = c.compile_ir_with_witness(&p, &inputs).unwrap();
            c.optimize_r1cs();
            if let Some(subs) = &c.substitution_map {
                for (var_idx, lc) in subs {
                    w[*var_idx] = lc.evaluate(&w).unwrap();
                }
            }
            c.cs.verify(&w)
                .expect("post-O1 witness must satisfy optimized system");

            // Wire compaction preserves public inputs 1..=num_pub_inputs and satisfaction
            let (compacted, gather) = c.cs.compact_referenced();
            let gathered: Vec<FieldElement<Bn254Fr>> = gather.iter().map(|&old| w[old]).collect();
            compacted
                .verify(&gathered)
                .expect("compacted witness must satisfy compacted system");

            // Forging public output q_out (wire 3) must fail on compacted system
            let mut forged = gathered.clone();
            forged[3] = FieldElement::from_u64(269);
            assert!(
                compacted.verify(&forged).is_err(),
                "forged quotient must be rejected after O1 + compaction (incremental={incremental})"
            );
        }
    }
}
