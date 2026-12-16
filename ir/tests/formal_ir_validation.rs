//! Certified Rust ↔ Lean 4 translation validation for the SSA IR optimizer
//! (`const_fold`, `bool_prop` + `bit_pattern` + `bound_inference`, `cse`, `dce`).
//!
//! Runs the real `ir::passes::cert::optimize_with_cert` pipeline over real
//! `.ach` circuits and multi-prime programs covering all 25 `Instruction<F>`
//! variants, streams the certificates into `formal/.lake/build/bin/ir-check`,
//! and asserts that every real optimization passes while every tampered
//! certificate is rejected with exit code 1.
//!
//! Gated on `ACH_VERIFY_LEAN=1` (invoked by `formal/check.sh --with-rust`).

use std::collections::HashMap;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ir::passes::cert::{
    optimize_with_cert, write_ir_cert, write_ir_fused_parity, write_prime, BoundRewrite, BoundWit,
    CseEntry, FoldEntry, IrOptCert, WSumStep,
};
use ir::types::{Instruction, IrProgram, Visibility, WitnessCallBody};
use ir_forge::ProveIrCompiler;
use memory::{Bls12_381Fr, Bn254Fr, FieldBackend, FieldElement, GoldilocksFr};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn find_ir_check() -> Option<PathBuf> {
    if std::env::var("ACH_VERIFY_LEAN").ok().as_deref() != Some("1") {
        return None;
    }
    let bin = workspace_root().join("formal/.lake/build/bin/ir-check");
    assert!(
        bin.is_file(),
        "ACH_VERIFY_LEAN=1 is set but Lean binary was not found at {}. Run `cd formal && lake build ir-check`.",
        bin.display()
    );
    Some(bin)
}

fn run_ir_check(bin: &Path, input: &[u8]) -> (i32, String, String) {
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin.display()));
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin.write_all(input).expect("write ir-check stdin");
    }
    let output = child.wait_with_output().expect("wait ir-check");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

/// Real `.ach` fixtures from `test/circuit/` covering arithmetic, division,
/// mux, booleans, comparisons, range checks, decompose, int_divmod, poseidon,
/// merkle, loops, and functions.
const ACH_CIRCUIT_FIXTURES: &[(&str, &str)] = &[
    ("basic_arithmetic", "test/circuit/basic_arithmetic.ach"),
    ("division", "test/circuit/division.ach"),
    ("mux", "test/circuit/mux.ach"),
    ("boolean_ops", "test/circuit/boolean_ops.ach"),
    ("complex_boolean", "test/circuit/complex_boolean.ach"),
    ("comparison_ops", "test/circuit/comparison_ops.ach"),
    ("range_check", "test/circuit/range_check.ach"),
    ("decompose", "test/circuit/decompose.ach"),
    ("int_divmod", "test/circuit/int_divmod.ach"),
    ("poseidon", "test/circuit/poseidon.ach"),
    ("merkle", "test/circuit/merkle.ach"),
    ("for_loop_unroll", "test/circuit/for_loop_unroll.ach"),
    (
        "arrays_and_functions",
        "test/circuit/arrays_and_functions.ach",
    ),
    ("commitment", "test/circuit/commitment.ach"),
    ("nullifier", "test/circuit/nullifier.ach"),
    ("secret_vote", "test/circuit/secret_vote.ach"),
];

fn emit_ach_fixture<F: FieldBackend, W: Write>(w: &mut W, label: &str, rel_path: &str) {
    let full_path = workspace_root().join(rel_path);
    let source = std::fs::read_to_string(&full_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", full_path.display()));
    let prove_ir = ProveIrCompiler::<F>::compile_circuit(&source, Some(&full_path))
        .unwrap_or_else(|e| panic!("compile_circuit failed on {rel_path}: {e:?}"));
    let mut prog: IrProgram<F> = prove_ir
        .instantiate(&HashMap::new(), None)
        .unwrap_or_else(|e| panic!("instantiate failed on {rel_path}: {e:?}"));
    let (_stats, cert) = optimize_with_cert(&mut prog);
    write_ir_cert(w, label, &cert).expect("write_ir_cert");
}

/// Program exercising all 4 stages simultaneously:
/// - `const_fold`: arithmetic, `x - x = 0`, `x * 0 = 0`, `Div`, `Mux`, `Not`/`And`/`Or`,
///   `IsEq`/`IsNeq`/`IsLt`/`IsLe`, and constant `Decompose` (with `result == operand` non-SSA!)
/// - `bool_prop` + `bit_pattern` (`v * (v - 1) = 0` + weighted sum) + `bound_inference`
/// - `cse`: both DCE-eliminable (`Add`, `PoseidonHash`) and constraint-bearing (`Div`, `Mux`,
///   `IsLtBounded`, `IntDiv`, `IntMod`) duplicates
/// - `dce`: dead arithmetic + tautological `AssertEq(x, x)` + `WitnessCall` preservation
fn build_full_25_op_program<F: FieldBackend>() -> IrProgram<F> {
    let mut p = IrProgram::<F>::new();
    let x = p.fresh_var();
    p.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: Visibility::Public,
    });
    let y = p.fresh_var();
    p.push(Instruction::Input {
        result: y,
        name: "y".into(),
        visibility: Visibility::Witness,
    });

    // Constant folding targets
    let c0 = p.fresh_var();
    p.push(Instruction::Const {
        result: c0,
        value: FieldElement::<F>::zero(),
    });
    let c1 = p.fresh_var();
    p.push(Instruction::Const {
        result: c1,
        value: FieldElement::<F>::one(),
    });
    let c2 = p.fresh_var();
    p.push(Instruction::Const {
        result: c2,
        value: FieldElement::<F>::from_u64(2),
    });
    let c4 = p.fresh_var();
    p.push(Instruction::Const {
        result: c4,
        value: FieldElement::<F>::from_u64(4),
    });
    let c5 = p.fresh_var();
    p.push(Instruction::Const {
        result: c5,
        value: FieldElement::<F>::from_u64(5),
    });
    let f_add = p.fresh_var();
    p.push(Instruction::Add {
        result: f_add,
        lhs: c2,
        rhs: c5,
    });
    let f_sub_self = p.fresh_var();
    p.push(Instruction::Sub {
        result: f_sub_self,
        lhs: y,
        rhs: y,
    });
    let f_mul_zero = p.fresh_var();
    p.push(Instruction::Mul {
        result: f_mul_zero,
        lhs: y,
        rhs: c0,
    });
    let f_div = p.fresh_var();
    p.push(Instruction::Div {
        result: f_div,
        lhs: c4,
        rhs: c2,
    });
    let f_neg = p.fresh_var();
    p.push(Instruction::Neg {
        result: f_neg,
        operand: c2,
    });
    let f_mux = p.fresh_var();
    p.push(Instruction::Mux {
        result: f_mux,
        cond: c1,
        if_true: c5,
        if_false: y,
    });
    let f_not = p.fresh_var();
    p.push(Instruction::Not {
        result: f_not,
        operand: c0,
    });
    let f_and = p.fresh_var();
    p.push(Instruction::And {
        result: f_and,
        lhs: c1,
        rhs: c0,
    });
    let f_or = p.fresh_var();
    p.push(Instruction::Or {
        result: f_or,
        lhs: c0,
        rhs: c1,
    });
    let f_eq = p.fresh_var();
    p.push(Instruction::IsEq {
        result: f_eq,
        lhs: c2,
        rhs: c2,
    });
    let f_neq = p.fresh_var();
    p.push(Instruction::IsNeq {
        result: f_neq,
        lhs: c2,
        rhs: c5,
    });
    let f_lt = p.fresh_var();
    p.push(Instruction::IsLt {
        result: f_lt,
        lhs: c2,
        rhs: c5,
    });
    let f_le = p.fresh_var();
    p.push(Instruction::IsLe {
        result: f_le,
        lhs: c5,
        rhs: c5,
    });

    // Constant Decompose with non-SSA `result == operand` (mirroring Lysis direct_core.rs:466)
    let db0 = p.fresh_var();
    let db1 = p.fresh_var();
    let db2 = p.fresh_var();
    p.push(Instruction::Decompose {
        result: c5,
        bit_results: vec![db0, db1, db2],
        operand: c5,
        num_bits: 3,
    });

    // Circom-style boolean enforcement `b0*(b0-1)=0`, `b1*(b1-1)=0` + 2-bit weighted sum
    let b0 = p.fresh_var();
    p.push(Instruction::Input {
        result: b0,
        name: "b0".into(),
        visibility: Visibility::Witness,
    });
    let b1 = p.fresh_var();
    p.push(Instruction::Input {
        result: b1,
        name: "b1".into(),
        visibility: Visibility::Witness,
    });
    for b in [b0, b1] {
        let sub = p.fresh_var();
        p.push(Instruction::Sub {
            result: sub,
            lhs: b,
            rhs: c1,
        });
        let prod = p.fresh_var();
        p.push(Instruction::Mul {
            result: prod,
            lhs: b,
            rhs: sub,
        });
        let aeq = p.fresh_var();
        p.push(Instruction::AssertEq {
            result: aeq,
            lhs: prod,
            rhs: c0,
            message: None,
        });
    }
    let w1 = p.fresh_var();
    p.push(Instruction::Mul {
        result: w1,
        lhs: b1,
        rhs: c2,
    });
    let wsum = p.fresh_var();
    p.push(Instruction::Add {
        result: wsum,
        lhs: b0,
        rhs: w1,
    });
    let bind_y = p.fresh_var();
    p.push(Instruction::AssertEq {
        result: bind_y,
        lhs: wsum,
        rhs: y,
        message: None,
    });

    // RangeCheck on x (4 bits) -> bound_inference rewrites IsLt(x, y) & IsLe(x, y) to bw=4
    let rc_x = p.fresh_var();
    p.push(Instruction::RangeCheck {
        result: rc_x,
        operand: x,
        bits: 4,
    });
    let cmp_lt_1 = p.fresh_var();
    p.push(Instruction::IsLt {
        result: cmp_lt_1,
        lhs: x,
        rhs: y,
    });
    // Duplicate IsLt -> after bound_inference becomes duplicate IsLtBounded -> dropped by CSE!
    let cmp_lt_2 = p.fresh_var();
    p.push(Instruction::IsLt {
        result: cmp_lt_2,
        lhs: x,
        rhs: y,
    });
    let cmp_le = p.fresh_var();
    p.push(Instruction::IsLe {
        result: cmp_le,
        lhs: x,
        rhs: y,
    });
    let a_le = p.fresh_var();
    p.push(Instruction::Assert {
        result: a_le,
        operand: cmp_le,
        message: None,
    });
    // AssertEq(cmp_lt_1, cmp_lt_2) -> becomes tautological AssertEq(cmp_lt_1, cmp_lt_1) after CSE -> dropped by DCE!
    let taut = p.fresh_var();
    p.push(Instruction::AssertEq {
        result: taut,
        lhs: cmp_lt_1,
        rhs: cmp_lt_2,
        message: None,
    });

    // CSE on PoseidonHash, Div, IntDiv, IntMod, and Mux
    let h1 = p.fresh_var();
    p.push(Instruction::PoseidonHash {
        result: h1,
        left: x,
        right: y,
    });
    let h2 = p.fresh_var();
    p.push(Instruction::PoseidonHash {
        result: h2,
        left: x,
        right: y,
    });
    let d1 = p.fresh_var();
    p.push(Instruction::Div {
        result: d1,
        lhs: x,
        rhs: c2,
    });
    let d2 = p.fresh_var();
    p.push(Instruction::Div {
        result: d2,
        lhs: x,
        rhs: c2,
    });
    let idiv1 = p.fresh_var();
    p.push(Instruction::IntDiv {
        result: idiv1,
        lhs: x,
        rhs: c2,
        max_bits: 8,
    });
    let idiv2 = p.fresh_var();
    p.push(Instruction::IntDiv {
        result: idiv2,
        lhs: x,
        rhs: c2,
        max_bits: 8,
    });
    let imod1 = p.fresh_var();
    p.push(Instruction::IntMod {
        result: imod1,
        lhs: x,
        rhs: c2,
        max_bits: 8,
    });
    let imod2 = p.fresh_var();
    p.push(Instruction::IntMod {
        result: imod2,
        lhs: x,
        rhs: c2,
        max_bits: 8,
    });
    let m1 = p.fresh_var();
    p.push(Instruction::Mux {
        result: m1,
        cond: b0,
        if_true: h1,
        if_false: d1,
    });
    let m2 = p.fresh_var();
    p.push(Instruction::Mux {
        result: m2,
        cond: b0,
        if_true: h2,
        if_false: d2,
    });

    // WitnessCall side-effecting wire producer
    let wc_out = p.fresh_var();
    p.push(Instruction::WitnessCall(Box::new(WitnessCallBody {
        outputs: vec![wc_out],
        inputs: vec![x, y],
        program_bytes: vec![0x41, 0x52, 0x54, 0x4b, 0x01],
    })));

    // Tie live outputs so CSE & DCE are meaningfully exercised
    let sum1 = p.fresh_var();
    p.push(Instruction::Add {
        result: sum1,
        lhs: m1,
        rhs: m2,
    });
    let sum2 = p.fresh_var();
    p.push(Instruction::Add {
        result: sum2,
        lhs: idiv2,
        rhs: imod2,
    });
    let sum3 = p.fresh_var();
    p.push(Instruction::Add {
        result: sum3,
        lhs: sum1,
        rhs: sum2,
    });
    let sum4 = p.fresh_var();
    p.push(Instruction::Add {
        result: sum4,
        lhs: sum3,
        rhs: wc_out,
    });
    let sum5 = p.fresh_var();
    p.push(Instruction::Add {
        result: sum5,
        lhs: sum4,
        rhs: db2,
    });
    let final_eq = p.fresh_var();
    p.push(Instruction::AssertEq {
        result: final_eq,
        lhs: sum5,
        rhs: f_add,
        message: None,
    });

    // Unused folded values (f_sub_self, f_mul_zero, f_div, f_neg, f_mux, f_not, f_and, f_or, f_eq, f_neq, f_lt, f_le)
    // will be eliminated by DCE cleanly.
    let _ = (
        f_sub_self, f_mul_zero, f_div, f_neg, f_mux, f_not, f_and, f_or, f_eq, f_neq, f_lt, f_le,
        rc_x, a_le, taut, idiv1, imod1, bind_y, final_eq,
    );
    p
}

#[test]
fn formal_ir_real_ach_circuits_and_all_25_ops() {
    let Some(bin) = find_ir_check() else {
        eprintln!("skipping formal_ir_validation (set ACH_VERIFY_LEAN=1 to enable)");
        return;
    };

    let mut buf = Vec::new();
    {
        let mut w = BufWriter::new(&mut buf);

        // 1. BN254: all 16 real test/circuit/*.ach fixtures + full 25-op synthetic program
        write_prime::<Bn254Fr, _>(&mut w).unwrap();
        for &(name, rel) in ACH_CIRCUIT_FIXTURES {
            emit_ach_fixture::<Bn254Fr, _>(&mut w, &format!("bn254_{name}"), rel);
        }
        let mut p_bn = build_full_25_op_program::<Bn254Fr>();
        let (stats_bn, cert_bn) = optimize_with_cert(&mut p_bn);
        assert!(stats_bn.const_fold_converted > 0, "expected const folds");
        assert!(
            stats_bn.bound_inference.rewritten >= 3,
            "expected bound rewrites"
        );
        assert!(stats_bn.cse_eliminated >= 5, "expected CSE eliminations");
        assert!(
            stats_bn.tautological_asserts_eliminated >= 1,
            "expected taut assert drop"
        );
        assert!(stats_bn.dce_eliminated > 0, "expected DCE drops");
        write_ir_cert(&mut w, "bn254_full_25_ops", &cert_bn).unwrap();

        // 2. BLS12-381: real circuits + full 25-op program
        write_prime::<Bls12_381Fr, _>(&mut w).unwrap();
        for &(name, rel) in &[
            ("basic_arithmetic", "test/circuit/basic_arithmetic.ach"),
            ("decompose", "test/circuit/decompose.ach"),
            ("int_divmod", "test/circuit/int_divmod.ach"),
            ("comparison_ops", "test/circuit/comparison_ops.ach"),
            ("poseidon", "test/circuit/poseidon.ach"),
        ] {
            emit_ach_fixture::<Bls12_381Fr, _>(&mut w, &format!("bls12_{name}"), rel);
        }
        let mut p_bls = build_full_25_op_program::<Bls12_381Fr>();
        let (_, cert_bls) = optimize_with_cert(&mut p_bls);
        write_ir_cert(&mut w, "bls12_full_25_ops", &cert_bls).unwrap();

        // 3. Goldilocks: real circuits + full 25-op program (64-bit prime, max_cmp_bits=62, max_divmod_bits=31)
        write_prime::<GoldilocksFr, _>(&mut w).unwrap();
        for &(name, rel) in &[
            ("basic_arithmetic", "test/circuit/basic_arithmetic.ach"),
            ("decompose", "test/circuit/decompose.ach"),
            ("range_check", "test/circuit/range_check.ach"),
            ("comparison_ops", "test/circuit/comparison_ops.ach"),
        ] {
            emit_ach_fixture::<GoldilocksFr, _>(&mut w, &format!("goldilocks_{name}"), rel);
        }
        let mut p_gl = build_full_25_op_program::<GoldilocksFr>();
        let (_, cert_gl) = optimize_with_cert(&mut p_gl);
        write_ir_cert(&mut w, "goldilocks_full_25_ops", &cert_gl).unwrap();

        w.flush().unwrap();
    }

    let (code, stdout, stderr) = run_ir_check(&bin, &buf);
    assert_eq!(
        code, 0,
        "ir-check failed on valid IR certificates (exit {code})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    eprintln!("formal_ir_real_ach_circuits_and_all_25_ops: {stdout}");
}

fn assert_tampered_rejected(bin: &Path, label: &str, expected_stage: &str, payload: &[u8]) {
    let (code, stdout, stderr) = run_ir_check(bin, payload);
    assert_eq!(
        code, 1,
        "tampered case `{label}` should fail with exit 1, got {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains(expected_stage),
        "tampered case `{label}` expected failure stage `{expected_stage}`, got:\n{combined}"
    );
}

fn serialize_cert(name: &str, cert: &IrOptCert<Bn254Fr>) -> Vec<u8> {
    let mut buf = Vec::new();
    write_prime::<Bn254Fr, _>(&mut buf).unwrap();
    write_ir_cert(&mut buf, name, cert).unwrap();
    buf
}

#[test]
fn formal_ir_tampered_certificates_rejected() {
    let Some(bin) = find_ir_check() else {
        return;
    };

    // Base valid certificate from the 25-op program
    let mut base_prog = build_full_25_op_program::<Bn254Fr>();
    let (_, base_cert) = optimize_with_cert(&mut base_prog);

    // T1: Wrong folded constant value -> const_fold
    {
        let mut c = base_cert.clone();
        if let FoldEntry::Const { val, .. } = &mut c.folds[0] {
            *val = val.add(&FieldElement::<Bn254Fr>::one());
        }
        assert_tampered_rejected(
            &bin,
            "T1_wrong_fold_val",
            "const_fold",
            &serialize_cert("T1", &c),
        );
    }

    // T2: Folding Div by zero -> const_fold
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = p.fresh_var();
        let z = p.fresh_var();
        let d = p.fresh_var();
        p.push(Instruction::Const {
            result: a,
            value: FieldElement::<Bn254Fr>::from_u64(5),
        });
        p.push(Instruction::Const {
            result: z,
            value: FieldElement::<Bn254Fr>::zero(),
        });
        p.push(Instruction::Div {
            result: d,
            lhs: a,
            rhs: z,
        });
        let cert = IrOptCert {
            max_var: d.0,
            pre: p.instructions.clone(),
            post: vec![
                p.instructions[0].clone(),
                p.instructions[1].clone(),
                Instruction::Const {
                    result: d,
                    value: FieldElement::<Bn254Fr>::zero(),
                },
            ],
            folds: vec![FoldEntry::Const {
                pre_idx: 2,
                val: FieldElement::<Bn254Fr>::zero(),
            }],
            bool_wits: vec![],
            bound_wits: vec![],
            bound_rewrites: vec![],
            cse_entries: vec![],
            dce_drops: vec![],
        };
        assert_tampered_rejected(
            &bin,
            "T2_fold_div_zero",
            "const_fold",
            &serialize_cert("T2", &cert),
        );
    }

    // T3: Folding unbounded IsLt with value >= 2^252 (closes G2!) -> const_fold
    {
        // p - 1 >= 2^252 on BN254
        let big = FieldElement::<Bn254Fr>::zero().sub(&FieldElement::<Bn254Fr>::one());
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = p.fresh_var();
        let b = p.fresh_var();
        let r = p.fresh_var();
        p.push(Instruction::Const {
            result: a,
            value: big,
        });
        p.push(Instruction::Const {
            result: b,
            value: FieldElement::<Bn254Fr>::zero(),
        });
        p.push(Instruction::IsLt {
            result: r,
            lhs: a,
            rhs: b,
        });
        let cert = IrOptCert {
            max_var: r.0,
            pre: p.instructions.clone(),
            post: vec![
                p.instructions[0].clone(),
                p.instructions[1].clone(),
                Instruction::Const {
                    result: r,
                    value: FieldElement::<Bn254Fr>::zero(),
                },
            ],
            folds: vec![FoldEntry::Const {
                pre_idx: 2,
                val: FieldElement::<Bn254Fr>::zero(),
            }],
            bool_wits: vec![],
            bound_wits: vec![],
            bound_rewrites: vec![],
            cse_entries: vec![],
            dce_drops: vec![],
        };
        assert_tampered_rejected(
            &bin,
            "T3_fold_islt_overflow",
            "const_fold",
            &serialize_cert("T3", &cert),
        );
    }

    // T4: Folding Decompose with val >= 2^num_bits -> const_fold
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let x = p.fresh_var();
        let r = p.fresh_var();
        let b0 = p.fresh_var();
        let b1 = p.fresh_var();
        p.push(Instruction::Const {
            result: x,
            value: FieldElement::<Bn254Fr>::from_u64(5), // >= 2^2
        });
        p.push(Instruction::Decompose {
            result: r,
            bit_results: vec![b0, b1],
            operand: x,
            num_bits: 2,
        });
        let cert = IrOptCert {
            max_var: b1.0,
            pre: p.instructions.clone(),
            post: vec![
                p.instructions[0].clone(),
                Instruction::Const {
                    result: r,
                    value: FieldElement::<Bn254Fr>::from_u64(5),
                },
                Instruction::Const {
                    result: b0,
                    value: FieldElement::<Bn254Fr>::one(),
                },
                Instruction::Const {
                    result: b1,
                    value: FieldElement::<Bn254Fr>::zero(),
                },
            ],
            folds: vec![FoldEntry::Decompose {
                pre_idx: 1,
                val: FieldElement::<Bn254Fr>::from_u64(5),
            }],
            bool_wits: vec![],
            bound_wits: vec![],
            bound_rewrites: vec![],
            cse_entries: vec![],
            dce_drops: vec![],
        };
        assert_tampered_rejected(
            &bin,
            "T4_fold_decompose_overflow",
            "const_fold",
            &serialize_cert("T4", &cert),
        );
    }

    // T5: Unsound bound_inference bitwidth smaller than RangeCheck (bw=2 vs 4) -> bounds
    {
        let mut c = base_cert.clone();
        c.bound_rewrites[0].bw = 2;
        assert_tampered_rejected(
            &bin,
            "T5_unsound_bound_bw",
            "bounds",
            &serialize_cert("T5", &c),
        );
    }

    // T6: Forged weighted-sum missing boolean witness -> bounds
    {
        let mut c = base_cert.clone();
        c.bool_wits.clear();
        assert_tampered_rejected(
            &bin,
            "T6_missing_bool_wit",
            "bounds",
            &serialize_cert("T6", &c),
        );
    }

    // T7: Forged weighted-sum with duplicate exponent -> bounds
    {
        let mut c = base_cert.clone();
        for bw in &mut c.bound_wits {
            if let BoundWit::FromWeightedSum { steps, .. } = bw {
                for s in steps.iter_mut() {
                    if let WSumStep::Term { exp, .. } = s {
                        *exp = 0; // collides with bit0
                    }
                }
            }
        }
        assert_tampered_rejected(&bin, "T7_wsum_dup_exp", "bounds", &serialize_cert("T7", &c));
    }

    // T8: Forged CSE aliasing a Public variable -> cse
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = p.fresh_var();
        let b = p.fresh_var();
        let s1 = p.fresh_var();
        p.push(Instruction::Input {
            result: a,
            name: "a".into(),
            visibility: Visibility::Public,
        });
        p.push(Instruction::Input {
            result: b,
            name: "b".into(),
            visibility: Visibility::Public,
        });
        p.push(Instruction::Add {
            result: s1,
            lhs: a,
            rhs: b,
        });
        let cert = IrOptCert {
            max_var: s1.0,
            pre: p.instructions.clone(),
            post: p.instructions.clone(),
            folds: vec![],
            bool_wits: vec![],
            bound_wits: vec![],
            bound_rewrites: vec![],
            cse_entries: vec![CseEntry {
                dup_idx: 1,
                dup_var: b,
                canon_var: a,
                canon_idx: 0,
            }],
            dce_drops: vec![],
        };
        assert_tampered_rejected(
            &bin,
            "T8_cse_public_var",
            "cse",
            &serialize_cert("T8", &cert),
        );
    }

    // T9: Forged CSE aliasing non-equivalent ops (Add vs Mul) -> cse
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = p.fresh_var();
        let b = p.fresh_var();
        let add = p.fresh_var();
        let mul = p.fresh_var();
        p.push(Instruction::Input {
            result: a,
            name: "a".into(),
            visibility: Visibility::Witness,
        });
        p.push(Instruction::Input {
            result: b,
            name: "b".into(),
            visibility: Visibility::Witness,
        });
        p.push(Instruction::Add {
            result: add,
            lhs: a,
            rhs: b,
        });
        p.push(Instruction::Mul {
            result: mul,
            lhs: a,
            rhs: b,
        });
        let cert = IrOptCert {
            max_var: mul.0,
            pre: p.instructions.clone(),
            post: p.instructions.clone(),
            folds: vec![],
            bool_wits: vec![],
            bound_wits: vec![],
            bound_rewrites: vec![],
            cse_entries: vec![CseEntry {
                dup_idx: 3,
                dup_var: mul,
                canon_var: add,
                canon_idx: 2,
            }],
            dce_drops: vec![],
        };
        assert_tampered_rejected(
            &bin,
            "T9_cse_add_vs_mul",
            "cse",
            &serialize_cert("T9", &cert),
        );
    }

    // T10: Dropping a non-tautological AssertEq in DCE -> dce
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = p.fresh_var();
        let b = p.fresh_var();
        let eq = p.fresh_var();
        p.push(Instruction::Input {
            result: a,
            name: "a".into(),
            visibility: Visibility::Public,
        });
        p.push(Instruction::Input {
            result: b,
            name: "b".into(),
            visibility: Visibility::Witness,
        });
        p.push(Instruction::AssertEq {
            result: eq,
            lhs: a,
            rhs: b,
            message: None,
        });
        let cert = IrOptCert {
            max_var: eq.0,
            pre: p.instructions.clone(),
            post: vec![p.instructions[0].clone(), p.instructions[1].clone()],
            folds: vec![],
            bool_wits: vec![],
            bound_wits: vec![],
            bound_rewrites: vec![],
            cse_entries: vec![],
            dce_drops: vec![2],
        };
        assert_tampered_rejected(
            &bin,
            "T10_dce_drop_asserteq",
            "dce",
            &serialize_cert("T10", &cert),
        );
    }

    // T11: Dropping a RangeCheck in DCE -> dce
    {
        let mut p = IrProgram::<Bn254Fr>::new();
        let a = p.fresh_var();
        let rc = p.fresh_var();
        p.push(Instruction::Input {
            result: a,
            name: "a".into(),
            visibility: Visibility::Witness,
        });
        p.push(Instruction::RangeCheck {
            result: rc,
            operand: a,
            bits: 8,
        });
        let cert = IrOptCert {
            max_var: rc.0,
            pre: p.instructions.clone(),
            post: vec![p.instructions[0].clone()],
            folds: vec![],
            bool_wits: vec![],
            bound_wits: vec![],
            bound_rewrites: vec![],
            cse_entries: vec![],
            dce_drops: vec![1],
        };
        assert_tampered_rejected(
            &bin,
            "T11_dce_drop_rangecheck",
            "dce",
            &serialize_cert("T11", &cert),
        );
    }

    // T12: IR_FUSED_PARITY with diverged REF_POST -> ref_parity
    {
        let mut ref_post = base_cert.post.clone();
        ref_post.pop();
        let mut buf = Vec::new();
        write_prime::<Bn254Fr, _>(&mut buf).unwrap();
        write_ir_fused_parity(&mut buf, "T12_ref_parity", &base_cert, &ref_post).unwrap();
        assert_tampered_rejected(&bin, "T12_ref_parity", "ref_parity", &buf);
    }

    // T13: Tampered public input visibility in POST -> dce (post mismatch)
    {
        let mut c = base_cert.clone();
        if let Some(Instruction::Input { visibility, .. }) = c.post.first_mut() {
            *visibility = Visibility::Witness;
        }
        assert_tampered_rejected(
            &bin,
            "T13_tampered_pub_vis",
            "dce",
            &serialize_cert("T13", &c),
        );
    }

    // Unused helper check to ensure BoundRewrite import is exercised
    let _ = BoundRewrite { mid1_idx: 0, bw: 0 };
}

#[test]
fn formal_ir_fused_fast_and_reference_fallback_parity() {
    let Some(bin) = find_ir_check() else {
        return;
    };

    let mut buf = Vec::new();
    {
        let mut w = BufWriter::new(&mut buf);
        write_prime::<Bn254Fr, _>(&mut w).unwrap();

        // 1. Decompose-bearing .ach circuit exercises `ScanPoison::Decompose` -> `used_fallback = true`
        // 2. Non-decompose .ach circuit exercises fused fast-path -> `used_fallback = false`
        for &(label, rel_path, expected_fallback) in &[
            ("ach_decompose_fallback", "test/circuit/decompose.ach", true),
            (
                "ach_comparison_fused",
                "test/circuit/comparison_ops.ach",
                false,
            ),
            ("ach_poseidon_fused", "test/circuit/poseidon.ach", false),
        ] {
            let full_path = workspace_root().join(rel_path);
            let source = std::fs::read_to_string(&full_path).unwrap();
            let prove_ir =
                ProveIrCompiler::<Bn254Fr>::compile_circuit(&source, Some(&full_path)).unwrap();

            let mut reference: IrProgram<Bn254Fr> = prove_ir
                .instantiate_sink(&HashMap::new(), None, false)
                .unwrap()
                .into_program();
            let (_stats, mut cert) = optimize_with_cert(&mut reference);
            let ref_post = reference.instructions;

            let bundle = prove_ir
                .instantiate_sink::<Bn254Fr>(&HashMap::new(), None, false)
                .unwrap();
            let outcome = ir::passes::fused::optimize_lean_sink(bundle);
            assert_eq!(
                outcome.used_fallback, expected_fallback,
                "{label}: unexpected fallback flag"
            );
            cert.post = outcome.program.instructions;
            write_ir_fused_parity(&mut w, label, &cert, &ref_post).unwrap();
        }
        w.flush().unwrap();
    }

    let (code, stdout, stderr) = run_ir_check(&bin, &buf);
    assert_eq!(
        code, 0,
        "ir-check failed on fused/fallback parity (exit {code})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
