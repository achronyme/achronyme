//! Certified Lean 4 translation validation for Poseidon (`poseidon-check`):
//! Rust (`constraints::poseidon` + `zkc::r1cs_backend::R1CSCompiler`) ↔ Lean 4
//! (`core/formal/Achronyme/Bridge/PoseidonCheck.lean` & `Gadgets/Poseidon.lean`).
//!
//! Exports real production `PoseidonParams` (`Bn254Fr`, `Bls12_381Fr`, `GoldilocksFr`)
//! and real `zkc` emitted R1CS constraints (both direct-wire and materialized expression/
//! constant inputs) plus raw `poseidon_permutation_circuit` and native hash cross-checks,
//! validating them mechanically against Lean 4 `poseidon-check`. Also verifies 11 tampered
//! cases are rejected with exit code 1.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use constraints::poseidon::{
    poseidon_hash, poseidon_hash_circuit, poseidon_permutation_circuit, PoseidonParams,
};
use constraints::r1cs::{Constraint, ConstraintSystem, LinearCombination, Variable};
use constraints::PoseidonParamsProvider;
use ir::types::{Instruction, IrProgram, Visibility};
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

fn append_params<F: FieldBackend>(
    script: &mut String,
    params_id: &str,
    params: &PoseidonParams<F>,
) {
    script.push_str(&format!(
        "PARAMS {params_id} {} {} {} {}\n",
        params.t, params.r_f, params.r_p, params.alpha
    ));
    for chunk in params.round_constants.chunks(params.t) {
        script.push_str("RC");
        for c in chunk {
            script.push(' ');
            script.push_str(&c.to_decimal_string());
        }
        script.push('\n');
    }
    for row in &params.mds {
        script.push_str("MDS");
        for c in row {
            script.push(' ');
            script.push_str(&c.to_decimal_string());
        }
        script.push('\n');
    }
    script.push_str("END_PARAMS\n");
}

fn append_constraints<F: FieldBackend>(script: &mut String, constraints: &[Constraint<F>]) {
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

fn poseidon_check_bin_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("zkc crate lives under core/")
        .join("formal/.lake/build/bin/poseidon-check")
}

fn run_poseidon_check_raw(script: &str) -> Option<(i32, String, String)> {
    let require_lean = std::env::var("ACH_VERIFY_LEAN")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let bin = poseidon_check_bin_path();
    if !bin.is_file() {
        assert!(
            !require_lean,
            "ACH_VERIFY_LEAN=1 is set, but Lean poseidon-check binary was not found at {} \
             (run `bash core/formal/check.sh` first)",
            bin.display()
        );
        return None;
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
            .expect("failed to write poseidon-check stdin");
    }

    let output = child.wait_with_output().expect("wait_with_output failed");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Some((code, stdout, stderr))
}

fn assert_poseidon_check_accepts(script: &str, expected_cases: usize) {
    let Some((code, stdout, stderr)) = run_poseidon_check_raw(script) else {
        return;
    };
    assert_eq!(
        code, 0,
        "Lean poseidon-check rejected a valid Poseidon output!\nexit: {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let expected_msg = format!("OK: verified {expected_cases} poseidon case(s)");
    assert_eq!(
        stdout.trim(),
        expected_msg,
        "unexpected poseidon-check stdout: {stdout}"
    );
}

fn assert_poseidon_check_rejects(label: &str, script: &str) {
    let Some((code, stdout, stderr)) = run_poseidon_check_raw(script) else {
        return;
    };
    assert_eq!(
        code, 1,
        "Tampered Poseidon case `{label}` MUST be rejected with exit code 1!\n\
         got exit={code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

fn collect_field_poseidon_cases<F: PrimeDecimal>(script: &mut String) -> usize {
    let lbl = F::LABEL;
    let params = F::default_poseidon_t3();
    let params_id = format!("{lbl}_t3");
    script.push_str(&format!("PRIME {}\n", F::PRIME_DEC));
    append_params(script, &params_id, &params);
    let mut cases = 0usize;

    // 1. Direct-wire `zkc::R1CSCompiler` PoseidonHash(a, b) + honest witness check
    {
        let mut prog = IrProgram::<F>::new();
        let a = prog.fresh_var();
        prog.push(Instruction::Input {
            result: a,
            name: "a".to_string(),
            visibility: Visibility::Witness,
        });
        let b = prog.fresh_var();
        prog.push(Instruction::Input {
            result: b,
            name: "b".to_string(),
            visibility: Visibility::Witness,
        });
        let h = prog.fresh_var();
        prog.push(Instruction::PoseidonHash {
            result: h,
            left: a,
            right: b,
        });

        let mut inputs = HashMap::new();
        inputs.insert("a".to_string(), FieldElement::<F>::from_u64(1));
        inputs.insert("b".to_string(), FieldElement::<F>::from_u64(2));

        let mut compiler = R1CSCompiler::<F>::new();
        compiler.prime_id = F::PRIME_ID;
        let witness = compiler
            .compile_ir_with_witness(&prog, &inputs)
            .expect("compile_ir_with_witness failed");
        compiler
            .cs
            .verify(&witness)
            .expect("honest Poseidon witness failed Rust verify");

        // Wire layout: 0=ONE, 1=a, 2=b, n0=3=cap_var; poseidon_hash returns state[0]
        // which is the first of the 3 trailing materialized output wires.
        let n0 = 3usize;
        let cap_var = 3usize;
        let out_var = compiler.cs.num_variables() - 3;
        let expected_hash = poseidon_hash(
            &params,
            FieldElement::<F>::from_u64(1),
            FieldElement::<F>::from_u64(2),
        );
        assert_eq!(witness[out_var], expected_hash);

        let left_lc = LinearCombination::<F>::from_variable(Variable(1));
        let right_lc = LinearCombination::<F>::from_variable(Variable(2));
        script.push_str(&format!(
            "CASE {lbl}_zkc_poseidon_direct poseidon_hash {params_id} {n0} {cap_var} {out_var} | {} | {}\n",
            format_lc(&left_lc),
            format_lc(&right_lc),
        ));
        append_constraints(script, compiler.cs.constraints());
        cases += 1;
    }

    // 2. Expression + constant `zkc::R1CSCompiler` PoseidonHash(a + b, 5) exercising `materialize_lc`
    {
        let mut prog = IrProgram::<F>::new();
        let a = prog.fresh_var();
        prog.push(Instruction::Input {
            result: a,
            name: "a".to_string(),
            visibility: Visibility::Witness,
        });
        let b = prog.fresh_var();
        prog.push(Instruction::Input {
            result: b,
            name: "b".to_string(),
            visibility: Visibility::Witness,
        });
        let sum = prog.fresh_var();
        prog.push(Instruction::Add {
            result: sum,
            lhs: a,
            rhs: b,
        });
        let c5 = prog.fresh_var();
        prog.push(Instruction::Const {
            result: c5,
            value: FieldElement::<F>::from_u64(5),
        });
        let h = prog.fresh_var();
        prog.push(Instruction::PoseidonHash {
            result: h,
            left: sum,
            right: c5,
        });

        let mut inputs = HashMap::new();
        inputs.insert("a".to_string(), FieldElement::<F>::from_u64(10));
        inputs.insert("b".to_string(), FieldElement::<F>::from_u64(20));

        let mut compiler = R1CSCompiler::<F>::new();
        compiler.prime_id = F::PRIME_ID;
        let witness = compiler
            .compile_ir_with_witness(&prog, &inputs)
            .expect("compile_ir_with_witness failed");
        compiler
            .cs
            .verify(&witness)
            .expect("honest materialized Poseidon witness failed verify");

        // 0=ONE, 1=a, 2=b; materialize(a+b) allocates wire 3, materialize(5) allocates wire 4,
        // so cap_var = 5, and out_var = num_variables() - 3.
        let n0 = 3usize;
        let cap_var = 5usize;
        let out_var = compiler.cs.num_variables() - 3;
        let expected_hash = poseidon_hash(
            &params,
            FieldElement::<F>::from_u64(30),
            FieldElement::<F>::from_u64(5),
        );
        assert_eq!(witness[out_var], expected_hash);

        let mut left_lc = LinearCombination::<F>::from_variable(Variable(1));
        left_lc.add_term(Variable(2), FieldElement::<F>::one());
        let right_lc = LinearCombination::<F>::from_constant(FieldElement::<F>::from_u64(5));
        script.push_str(&format!(
            "CASE {lbl}_zkc_poseidon_materialized poseidon_hash {params_id} {n0} {cap_var} {out_var} | {} | {}\n",
            format_lc(&left_lc),
            format_lc(&right_lc),
        ));
        append_constraints(script, compiler.cs.constraints());
        cases += 1;
    }

    // 3. Raw `constraints::poseidon::poseidon_permutation_circuit` check
    {
        let mut cs = ConstraintSystem::<F>::new();
        let v0 = cs.alloc_witness();
        let v1 = cs.alloc_witness();
        let v2 = cs.alloc_witness();
        let n0 = cs.num_variables();
        let outs = poseidon_permutation_circuit(&mut cs, &params, &[v0, v1, v2]);
        assert_eq!(outs.len(), 3);
        script.push_str(&format!(
            "CASE {lbl}_raw_poseidon_perm poseidon_perm {params_id} {n0} {} {} {} | {} {} {}\n",
            v0.index(),
            v1.index(),
            v2.index(),
            outs[0].index(),
            outs[1].index(),
            outs[2].index(),
        ));
        append_constraints(script, cs.constraints());
        cases += 1;
    }

    // 4. Native hash cross-checks against Lean `poseidonHashNative`
    for (tag, l, r) in [
        ("zero_zero", 0u64, 0u64),
        ("one_two", 1, 2),
        ("42_99", 42, 99),
    ] {
        let lv = FieldElement::<F>::from_u64(l);
        let rv = FieldElement::<F>::from_u64(r);
        let out = poseidon_hash(&params, lv, rv);
        script.push_str(&format!(
            "NATIVE {lbl}_native_{tag} {params_id} {} {} {}\n",
            lv.to_decimal_string(),
            rv.to_decimal_string(),
            out.to_decimal_string(),
        ));
        cases += 1;
    }

    cases
}

#[test]
fn real_rust_poseidon_passes_lean_translation_validation_across_all_fields() {
    let mut script = String::new();
    let mut total = 0usize;
    total += collect_field_poseidon_cases::<Bn254Fr>(&mut script);
    total += collect_field_poseidon_cases::<Bls12_381Fr>(&mut script);
    total += collect_field_poseidon_cases::<GoldilocksFr>(&mut script);
    assert_eq!(
        total, 18,
        "expected 6 Poseidon cases (direct + materialized + perm + 3 native) × 3 fields"
    );
    assert_poseidon_check_accepts(&script, total);
}

#[test]
fn tampered_poseidon_certificates_are_rejected_by_lean() {
    // Baseline BN254 Poseidon(v1, v2)
    let bn_params = Bn254Fr::default_poseidon_t3();
    let mut bn_cs = ConstraintSystem::<Bn254Fr>::new();
    let a = bn_cs.alloc_witness();
    let b = bn_cs.alloc_witness();
    let n0 = bn_cs.num_variables();
    let out = poseidon_hash_circuit(&mut bn_cs, &bn_params, a, b);
    let bn_constraints = bn_cs.constraints().to_vec();
    let cap_var = n0;
    let out_var = out.index();

    let build_bn = |params: &PoseidonParams<Bn254Fr>,
                    cap: usize,
                    out_v: usize,
                    cons: &[Constraint<Bn254Fr>]| {
        let mut s = format!("PRIME {BN254_P_DEC}\n");
        append_params(&mut s, "bn", params);
        s.push_str(&format!(
            "CASE tamper poseidon_hash bn {n0} {cap} {out_v} | {}:1 | {}:1\n",
            a.index(),
            b.index()
        ));
        append_constraints(&mut s, cons);
        s
    };

    // T1: Wrong round constant in emitted constraint 1 (round 0 S-box input)
    {
        let mut bad = bn_constraints.clone();
        bad[1]
            .a
            .add_term(Variable::ONE, FieldElement::<Bn254Fr>::ONE);
        assert_poseidon_check_rejects(
            "wrong_rc_in_constraint",
            &build_bn(&bn_params, cap_var, out_var, &bad),
        );
    }

    // T2: Wrong RC constant in PARAMS
    {
        let mut bad_p = bn_params.clone();
        bad_p.round_constants[0] = bad_p.round_constants[0].add(&FieldElement::<Bn254Fr>::ONE);
        assert_poseidon_check_rejects(
            "wrong_rc_in_params",
            &build_bn(&bad_p, cap_var, out_var, &bn_constraints),
        );
    }

    // T3: Transposed asymmetric CIRCOMLIB_MDS^T on BN254 (M*s vs s*M orientation check)
    {
        let mut bad_p = bn_params.clone();
        for i in 0..3 {
            for j in 0..3 {
                bad_p.mds[i][j] = bn_params.mds[j][i];
            }
        }
        assert_ne!(bad_p.mds, bn_params.mds, "BN254 MDS must be asymmetric");
        assert_poseidon_check_rejects(
            "transposed_mds",
            &build_bn(&bad_p, cap_var, out_var, &bn_constraints),
        );
    }

    // T4: Mutated MDS coefficient in emitted round-1 constraint
    {
        let mut bad = bn_constraints.clone();
        // Constraint 10 is round 1 S-box 0 (uses MDS output of round 0)
        bad[10]
            .a
            .add_term(Variable(out_var), FieldElement::<Bn254Fr>::ONE);
        assert_poseidon_check_rejects(
            "wrong_mds_in_constraint",
            &build_bn(&bn_params, cap_var, out_var, &bad),
        );
    }

    // T5: Swapped S-box constraints (x^2 and x^4 swapped in round 0)
    {
        let mut bad = bn_constraints.clone();
        bad.swap(1, 2);
        assert_poseidon_check_rejects(
            "swapped_sbox_constraints",
            &build_bn(&bn_params, cap_var, out_var, &bad),
        );
    }

    // T6: Dropped S-box constraint (360 vs 361)
    {
        let mut bad = bn_constraints.clone();
        bad.remove(2);
        assert_poseidon_check_rejects(
            "dropped_sbox_constraint",
            &build_bn(&bn_params, cap_var, out_var, &bad),
        );
    }

    // T7: Dropped capacity=0 constraint (constraint 0)
    {
        let mut bad = bn_constraints.clone();
        bad.remove(0);
        assert_poseidon_check_rejects(
            "dropped_capacity_constraint",
            &build_bn(&bn_params, cap_var, out_var, &bad),
        );
    }

    // T8: Wrong output wire (state[1] instead of state[0])
    {
        assert_poseidon_check_rejects(
            "wrong_output_wire",
            &build_bn(&bn_params, cap_var, out_var + 1, &bn_constraints),
        );
    }

    // T9: Goldilocks alpha=5 emitted under alpha=7 PARAMS
    {
        let gl_params = GoldilocksFr::default_poseidon_t3();
        let mut bad_gl_params = gl_params.clone();
        bad_gl_params.alpha = 5;
        let mut cs5 = ConstraintSystem::<GoldilocksFr>::new();
        let ga = cs5.alloc_witness();
        let gb = cs5.alloc_witness();
        let gn0 = cs5.num_variables();
        let gout = poseidon_hash_circuit(&mut cs5, &bad_gl_params, ga, gb);

        let mut s = format!("PRIME {GOLDILOCKS_P_DEC}\n");
        append_params(&mut s, "gl7", &gl_params);
        s.push_str(&format!(
            "CASE tamper_gl_alpha_mismatch poseidon_hash gl7 {gn0} {gn0} {} | {}:1 | {}:1\n",
            gout.index(),
            ga.index(),
            gb.index()
        ));
        append_constraints(&mut s, cs5.constraints());
        assert_poseidon_check_rejects("goldilocks_alpha5_under_alpha7", &s);

        // T10: Goldilocks alpha=5 in BOTH PARAMS and constraints (caught by gcd(5, p-1) != 1!)
        let mut s2 = format!("PRIME {GOLDILOCKS_P_DEC}\n");
        append_params(&mut s2, "gl5_invalid", &bad_gl_params);
        s2.push_str(&format!(
            "CASE tamper_gl_alpha5_gcd poseidon_hash gl5_invalid {gn0} {gn0} {} | {}:1 | {}:1\n",
            gout.index(),
            ga.index(),
            gb.index()
        ));
        append_constraints(&mut s2, cs5.constraints());
        assert_poseidon_check_rejects("goldilocks_alpha5_invalid_gcd", &s2);
    }

    // T11: Wrong NATIVE expected hash value
    {
        let mut s = format!("PRIME {BN254_P_DEC}\n");
        append_params(&mut s, "bn", &bn_params);
        let h = poseidon_hash(
            &bn_params,
            FieldElement::<Bn254Fr>::from_u64(1),
            FieldElement::<Bn254Fr>::from_u64(2),
        )
        .add(&FieldElement::<Bn254Fr>::ONE);
        s.push_str(&format!(
            "NATIVE tamper_native bn 1 2 {}\n",
            h.to_decimal_string()
        ));
        assert_poseidon_check_rejects("wrong_native_hash", &s);
    }
}
