//! Certified Lean 4 translation validation (`plonk-check`) for the real Rust
//! Plonkish / Halo2 stack (`constraints::plonkish` -> `zkc::plonkish_backend`
//! -> `proving::halo2_proof`).
//!
//! Exports real `PlonkishSystem` gates, lookups, lookup tables, copy constraints,
//! column assignments, and public inputs TOGETHER WITH the exact Halo2 synthesis
//! trace captured from `proving::halo2_proof::trace_halo2_circuit`, and validates
//! every invariant mechanically in Lean 4 (`core/formal/Achronyme/Bridge/PlonkCheck.lean`):
//! - Arithmetic gate polynomial equivalence (`s_arith * (a * b + c - d)`) & satisfaction
//! - Lookup selector / table padding / boolean selector / range soundness
//! - Absence of orphan / OOB / non-equality / dead-row copy constraints
//! - Exact copy / bridge / `constrain_instance` bijection & full public input coverage
//! - 13 tampered negative cases verified to be rejected with exit code 1.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use constraints::plonkish::{
    CellRef, Column, ColumnKind, CopyConstraint, Expression, PlonkishSystem,
};
use ir::types::{Instruction, IrProgram, Visibility};
use ir::IrLowering;
use memory::{Bn254Fr, FieldElement};
use proving::halo2_proof::{
    generate_plonkish_proof, trace_halo2_circuit, Halo2CellRef, Halo2ColKind, Halo2Expr,
    Halo2SynthesisTrace,
};
use zkc::plonkish_backend::{PlonkWitnessOp, PlonkishCompiler, PlonkishWitnessGenerator};

const BN254_P_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

fn plonk_check_bin_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("proving crate lives under core/")
        .join("formal/.lake/build/bin/plonk-check")
}

fn run_plonk_check_raw(script: &str) -> Option<(i32, String, String)> {
    let require_lean = std::env::var("ACH_VERIFY_LEAN")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let bin = plonk_check_bin_path();
    if !bin.is_file() {
        assert!(
            !require_lean,
            "ACH_VERIFY_LEAN=1 is set, but Lean plonk-check binary was not found at {} \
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
            .expect("failed to write plonk-check stdin");
    }

    let output = child.wait_with_output().expect("wait_with_output failed");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Some((code, stdout, stderr))
}

fn assert_plonk_check_accepts(script: &str, expected_cases: usize) {
    let Some((code, stdout, stderr)) = run_plonk_check_raw(script) else {
        return;
    };
    assert_eq!(
        code, 0,
        "Lean plonk-check rejected a valid Plonkish/Halo2 output!\nexit: {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let expected_msg = format!("OK: verified {expected_cases} plonk case(s)");
    assert_eq!(
        stdout.trim(),
        expected_msg,
        "unexpected plonk-check stdout: {stdout}"
    );
}

fn assert_plonk_check_rejects(label: &str, script: &str) {
    let Some((code, stdout, stderr)) = run_plonk_check_raw(script) else {
        return;
    };
    assert_eq!(
        code, 1,
        "Tampered Plonkish case `{label}` MUST be rejected with exit code 1!\n\
         got exit={code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

fn kind_tag(kind: ColumnKind) -> &'static str {
    match kind {
        ColumnKind::Fixed => "F",
        ColumnKind::Advice => "A",
        ColumnKind::Instance => "I",
    }
}

fn h2_kind_tag(kind: Halo2ColKind) -> &'static str {
    match kind {
        Halo2ColKind::Fixed => "F",
        Halo2ColKind::Advice => "A",
        Halo2ColKind::Instance => "I",
    }
}

fn format_expr_rpn(expr: &Expression<Bn254Fr>, out: &mut Vec<String>) {
    match expr {
        Expression::Constant(c) => out.push(format!("C:{}", c.to_decimal_string())),
        Expression::Cell(col, rot) => {
            out.push(format!("V:{}:{}:{}", kind_tag(col.kind), col.index, rot));
        }
        Expression::Neg(e) => {
            format_expr_rpn(e, out);
            out.push("NEG".to_string());
        }
        Expression::Sum(a, b) => {
            format_expr_rpn(a, out);
            format_expr_rpn(b, out);
            out.push("ADD".to_string());
        }
        Expression::Product(a, b) => {
            format_expr_rpn(a, out);
            format_expr_rpn(b, out);
            out.push("MUL".to_string());
        }
    }
}

fn expr_to_rpn_str(expr: &Expression<Bn254Fr>) -> String {
    let mut toks = Vec::new();
    format_expr_rpn(expr, &mut toks);
    toks.join(" ")
}

fn format_h2_expr_rpn(expr: &Halo2Expr, out: &mut Vec<String>) {
    match expr {
        Halo2Expr::Constant(c) => out.push(format!("C:{}", c.to_decimal_string())),
        Halo2Expr::Selector(s) => out.push(format!("S:{s}")),
        Halo2Expr::Fixed(c, rot) => out.push(format!("F:{c}:{rot}")),
        Halo2Expr::Advice(c, rot) => out.push(format!("A:{c}:{rot}")),
        Halo2Expr::Instance(c, rot) => out.push(format!("I:{c}:{rot}")),
        Halo2Expr::Neg(e) => {
            format_h2_expr_rpn(e, out);
            out.push("NEG".to_string());
        }
        Halo2Expr::Sum(a, b) => {
            format_h2_expr_rpn(a, out);
            format_h2_expr_rpn(b, out);
            out.push("ADD".to_string());
        }
        Halo2Expr::Product(a, b) => {
            format_h2_expr_rpn(a, out);
            format_h2_expr_rpn(b, out);
            out.push("MUL".to_string());
        }
        Halo2Expr::Scaled(e, c) => {
            format_h2_expr_rpn(e, out);
            out.push(format!("C:{}", c.to_decimal_string()));
            out.push("MUL".to_string());
        }
    }
}

fn h2_expr_to_rpn_str(expr: &Halo2Expr) -> String {
    let mut toks = Vec::new();
    format_h2_expr_rpn(expr, &mut toks);
    toks.join(" ")
}

fn collect_witness_rows(compiler: &PlonkishCompiler<Bn254Fr>) -> Vec<usize> {
    let mut rows = BTreeSet::new();
    for op in &compiler.witness_ops {
        match op {
            PlonkWitnessOp::AssignInput { cell, .. } | PlonkWitnessOp::SetConstant { cell, .. } => {
                if cell.column == compiler.col_a {
                    rows.insert(cell.row);
                }
            }
            PlonkWitnessOp::BitExtract { target, .. } => {
                if target.column == compiler.col_a {
                    rows.insert(target.row);
                }
            }
            PlonkWitnessOp::IntDivMod { q, r, .. } => {
                if q.column == compiler.col_a {
                    rows.insert(q.row);
                }
                if r.column == compiler.col_a {
                    rows.insert(r.row);
                }
            }
            PlonkWitnessOp::CopyValue { .. }
            | PlonkWitnessOp::ArithRow { .. }
            | PlonkWitnessOp::InverseRow { .. }
            | PlonkWitnessOp::IsZeroRow { .. } => {}
        }
    }
    rows.into_iter().collect()
}

fn append_plonk_case(
    script: &mut String,
    name: &str,
    compiler: &PlonkishCompiler<Bn254Fr>,
    trace: &Halo2SynthesisTrace,
) {
    let sys: &PlonkishSystem<Bn254Fr> = &compiler.system;
    let num_rows = sys
        .num_rows
        .max(compiler.num_circuit_rows())
        .max(compiler.public_inputs.len());
    let num_pub = compiler.public_inputs.len();

    let num_fixed = sys.fixed_columns.len();
    let num_advice = sys.advice_columns.len();
    let num_instance = sys.instance_columns.len();

    script.push_str(&format!("PLONK_CASE {name}\n"));
    script.push_str(&format!(
        "DIMS {num_fixed} {num_advice} {num_instance} {num_rows} {num_pub}\n"
    ));
    script.push_str(&format!(
        "ROLES {} {} {} {} {} {} {} {}\n",
        compiler.col_s_arith.index,
        compiler.col_constant.index,
        compiler.col_zero.index,
        compiler.col_a.index,
        compiler.col_b.index,
        compiler.col_c.index,
        compiler.col_d.index,
        compiler.col_instance.index,
    ));

    let range_bits = compiler.range_tables_bits();
    if range_bits.is_empty() {
        script.push_str("RANGE_MAP EMPTY\n");
    } else {
        script.push_str("RANGE_MAP");
        for &bits in &range_bits {
            let sel_col = compiler.range_selectors[&bits].index;
            let expected_len = 1usize << bits;
            let tbl_col = sys
                .lookup_tables
                .iter()
                .find(|t| t.name == format!("range_{bits}") || t.values.len() == expected_len)
                .expect("range table in lookup_tables")
                .column
                .index;
            script.push_str(&format!(" {bits}:{sel_col}:{tbl_col}"));
        }
        script.push('\n');
    }

    for g in &sys.gates {
        script.push_str(&format!(
            "GATE {} | {}\n",
            g.name.replace(' ', "_"),
            expr_to_rpn_str(&g.poly)
        ));
    }

    for l in &sys.lookups {
        let sel_str = match &l.selector {
            Some(e) => expr_to_rpn_str(e),
            None => "NONE".to_string(),
        };
        assert_eq!(l.input_exprs.len(), 1, "expected 1-column range lookup");
        assert_eq!(l.table_exprs.len(), 1, "expected 1-column range table");
        script.push_str(&format!(
            "LOOKUP {} | {} | {} | {}\n",
            l.name.replace(' ', "_"),
            sel_str,
            expr_to_rpn_str(&l.input_exprs[0]),
            expr_to_rpn_str(&l.table_exprs[0]),
        ));
    }

    for t in &sys.lookup_tables {
        script.push_str(&format!(
            "TABLE {} {} |",
            t.name.replace(' ', "_"),
            t.column.index
        ));
        if t.values.is_empty() {
            script.push_str(" EMPTY\n");
        } else {
            for v in &t.values {
                script.push(' ');
                script.push_str(&v.to_decimal_string());
            }
            script.push('\n');
        }
    }

    for cp in &sys.copies {
        script.push_str(&format!(
            "COPY {}:{}:{} | {}:{}:{}\n",
            kind_tag(cp.left.column.kind),
            cp.left.column.index,
            cp.left.row,
            kind_tag(cp.right.column.kind),
            cp.right.column.index,
            cp.right.row,
        ));
    }

    let witness_rows = collect_witness_rows(compiler);
    if witness_rows.is_empty() {
        script.push_str("WITNESS_CELLS EMPTY\n");
    } else {
        script.push_str("WITNESS_CELLS");
        for r in witness_rows {
            script.push_str(&format!(" {r}"));
        }
        script.push('\n');
    }

    for i in 0..num_fixed {
        let col = Column {
            kind: ColumnKind::Fixed,
            index: i,
        };
        script.push_str(&format!("COL_FIXED {i} |"));
        if num_rows == 0 {
            script.push_str(" EMPTY\n");
        } else {
            for r in 0..num_rows {
                script.push(' ');
                script.push_str(&sys.assignments.get(col, r).to_decimal_string());
            }
            script.push('\n');
        }
    }
    for i in 0..num_advice {
        let col = Column {
            kind: ColumnKind::Advice,
            index: i,
        };
        script.push_str(&format!("COL_ADVICE {i} |"));
        if num_rows == 0 {
            script.push_str(" EMPTY\n");
        } else {
            for r in 0..num_rows {
                script.push(' ');
                script.push_str(&sys.assignments.get(col, r).to_decimal_string());
            }
            script.push('\n');
        }
    }
    for i in 0..num_instance {
        let col = Column {
            kind: ColumnKind::Instance,
            index: i,
        };
        script.push_str(&format!("COL_INSTANCE {i} |"));
        if num_rows == 0 {
            script.push_str(" EMPTY\n");
        } else {
            for r in 0..num_rows {
                script.push(' ');
                script.push_str(&sys.assignments.get(col, r).to_decimal_string());
            }
            script.push('\n');
        }
    }

    if num_pub == 0 {
        script.push_str("PUBLIC_INPUTS EMPTY\n");
    } else {
        script.push_str("PUBLIC_INPUTS");
        for i in 0..num_pub {
            script.push(' ');
            script.push_str(
                &sys.assignments
                    .get(compiler.col_instance, i)
                    .to_decimal_string(),
            );
        }
        script.push('\n');
    }

    // Real Halo2 synthesis trace section
    script.push_str(&format!(
        "H2_DIMS {} {} {}\n",
        trace.num_rows, trace.bridge_rows, trace.k
    ));
    script.push_str(&format!(
        "H2_ROLES {} {} {} {} {} {} {}\n",
        trace.col_constant,
        trace.col_zero,
        trace.col_advice[0],
        trace.col_advice[1],
        trace.col_advice[2],
        trace.col_advice[3],
        trace.col_instance,
    ));
    if trace.range_cols.is_empty() {
        script.push_str("H2_RANGE EMPTY\n");
    } else {
        script.push_str("H2_RANGE");
        for &(bits, s, t) in &trace.range_cols {
            script.push_str(&format!(" {bits}:{s}:{t}"));
        }
        script.push('\n');
    }
    if trace.perm_cols.is_empty() {
        script.push_str("H2_PERM_COLS EMPTY\n");
    } else {
        script.push_str("H2_PERM_COLS");
        for &(k, idx) in &trace.perm_cols {
            script.push_str(&format!(" {}:{idx}", h2_kind_tag(k)));
        }
        script.push('\n');
    }
    for g in &trace.gates {
        script.push_str(&format!(
            "H2_GATE {} | {}\n",
            g.name,
            h2_expr_to_rpn_str(&g.poly)
        ));
    }
    for l in &trace.lookups {
        assert_eq!(l.inputs.len(), 1);
        assert_eq!(l.tables.len(), 1);
        script.push_str(&format!(
            "H2_LOOKUP {} | {} | {}\n",
            l.name,
            h2_expr_to_rpn_str(&l.inputs[0]),
            h2_expr_to_rpn_str(&l.tables[0]),
        ));
    }
    for (si, sel) in trace.selectors.iter().enumerate() {
        script.push_str(&format!("H2_SEL {si} |"));
        if sel.is_empty() {
            script.push_str(" EMPTY\n");
        } else {
            for &b in sel {
                script.push_str(if b { " 1" } else { " 0" });
            }
            script.push('\n');
        }
    }
    for (fi, col) in trace.fixed.iter().enumerate() {
        script.push_str(&format!("H2_FIXED {fi} |"));
        if col.is_empty() {
            script.push_str(" EMPTY\n");
        } else {
            for v in col {
                script.push(' ');
                script.push_str(&v.to_decimal_string());
            }
            script.push('\n');
        }
    }
    for (ai, col) in trace.advice.iter().enumerate() {
        script.push_str(&format!("H2_ADVICE {ai} |"));
        if col.is_empty() {
            script.push_str(" EMPTY\n");
        } else {
            for v in col {
                script.push(' ');
                script.push_str(&v.to_decimal_string());
            }
            script.push('\n');
        }
    }
    for &(l, r) in &trace.copies {
        script.push_str(&format!(
            "H2_COPY {}:{}:{} | {}:{}:{}\n",
            h2_kind_tag(l.kind),
            l.col,
            l.row,
            h2_kind_tag(r.kind),
            r.col,
            r.row,
        ));
    }
    for &(cell, inst_col, inst_row) in &trace.instance_copies {
        script.push_str(&format!(
            "H2_INST {}:{}:{} | {}:{}\n",
            h2_kind_tag(cell.kind),
            cell.col,
            cell.row,
            inst_col,
            inst_row,
        ));
    }
    script.push_str("END\n");
}

fn compile_source_plonkish(
    source: &str,
    pubs: &[&str],
    wits: &[&str],
    inputs: &[(&str, u64)],
) -> PlonkishCompiler<Bn254Fr> {
    let mut program = IrLowering::<Bn254Fr>::lower_circuit(source, pubs, wits)
        .unwrap_or_else(|e| panic!("IrLowering failed: {e:?}"));
    ir::passes::optimize(&mut program);
    compile_ir_plonkish(&program, inputs)
}

fn compile_ir_plonkish(
    program: &IrProgram<Bn254Fr>,
    inputs: &[(&str, u64)],
) -> PlonkishCompiler<Bn254Fr> {
    let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
    compiler
        .compile_ir(program)
        .unwrap_or_else(|e| panic!("Plonkish compile_ir failed: {e:?}"));
    let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
    let input_map: HashMap<String, FieldElement<Bn254Fr>> = inputs
        .iter()
        .map(|(k, v)| (k.to_string(), FieldElement::from_u64(*v)))
        .collect();
    wg.generate(&input_map, &mut compiler.system.assignments)
        .expect("witness generation failed");
    compiler
        .system
        .verify()
        .expect("honest Plonkish witness failed verify");
    compiler
}

#[test]
fn real_plonkish_and_halo2_circuits_pass_lean_plonk_check() {
    let mut script = format!("PRIME {BN254_P_DEC}\n");
    let mut total = 0usize;

    // 1. Arithmetic (mul + add + sub)
    {
        let compiler = compile_source_plonkish(
            "let p = a * b\nlet s = p + a - b\nassert_eq(s, out)\n",
            &["out"],
            &["a", "b"],
            &[("out", 41), ("a", 6), ("b", 7)],
        );
        let (compiler, trace) = trace_halo2_circuit(compiler).expect("trace_halo2_circuit");
        append_plonk_case(&mut script, "arith_mul_add_sub", &compiler, &trace);
        total += 1;
    }

    // 2. Division + Mux
    {
        let compiler = compile_source_plonkish(
            "let q = a / b\nlet m = mux(cond, q, b)\nassert_eq(m, out)\n",
            &["out"],
            &["a", "b", "cond"],
            &[("out", 6), ("a", 42), ("b", 7), ("cond", 1)],
        );
        let (compiler, trace) = trace_halo2_circuit(compiler).expect("trace_halo2_circuit");
        append_plonk_case(&mut script, "div_and_mux", &compiler, &trace);
        total += 1;
    }

    // 3. IsEq / IsNeq / Boolean logic (Not, And, Or)
    {
        let compiler = compile_source_plonkish(
            "let eq = (a == b)\nlet neq = (a != b)\nlet ok = (eq || neq) && !eq\nassert_eq(ok, out)\n",
            &["out"],
            &["a", "b"],
            &[("out", 1), ("a", 5), ("b", 9)],
        );
        let (compiler, trace) = trace_halo2_circuit(compiler).expect("trace_halo2_circuit");
        append_plonk_case(&mut script, "iseq_isneq_bool_logic", &compiler, &trace);
        total += 1;
    }

    // 4. Real Plonkish Poseidon hash
    {
        let params = constraints::poseidon::PoseidonParams::bn254_t3();
        let expected = constraints::poseidon::poseidon_hash(
            &params,
            FieldElement::from_u64(1),
            FieldElement::from_u64(2),
        );
        let mut program = IrLowering::<Bn254Fr>::lower_circuit(
            "let h = poseidon(a, b)\nassert_eq(h, out)\n",
            &["out"],
            &["a", "b"],
        )
        .expect("lower poseidon");
        ir::passes::optimize(&mut program);
        let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
        compiler.compile_ir(&program).expect("compile poseidon");
        let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
        let mut inputs = HashMap::new();
        inputs.insert("a".to_string(), FieldElement::from_u64(1));
        inputs.insert("b".to_string(), FieldElement::from_u64(2));
        inputs.insert("out".to_string(), expected);
        wg.generate(&inputs, &mut compiler.system.assignments)
            .expect("poseidon witness");
        compiler.system.verify().expect("poseidon verify");
        let (compiler, trace) = trace_halo2_circuit(compiler).expect("trace poseidon");
        append_plonk_case(&mut script, "plonkish_poseidon", &compiler, &trace);
        total += 1;
    }

    // 5. Combined multi-gadget (mul + mux + 8-bit range lookup) + full Halo2 KZG prove/verify
    {
        let compiler = compile_source_plonkish(
            "let p = a * b\nassert_eq(p, out)\nlet m = mux(cond, a, b)\nassert_eq(m, chosen)\nrange_check(big, 8)\n",
            &["out", "chosen"],
            &["a", "b", "cond", "big"],
            &[
                ("out", 42),
                ("chosen", 6),
                ("a", 6),
                ("b", 7),
                ("cond", 1),
                ("big", 200),
            ],
        );
        let (compiler, trace) = trace_halo2_circuit(compiler).expect("trace combined");
        append_plonk_case(&mut script, "combined_mul_mux_range8", &compiler, &trace);
        total += 1;

        let tmp = tempfile::tempdir().expect("tempdir");
        let res = generate_plonkish_proof(compiler, tmp.path()).expect("KZG prove/verify");
        assert!(
            matches!(res, akron::ProveResult::Proof { .. }),
            "expected Verified KZG Proof"
        );
    }

    // 6. IsLtBounded + IntDiv + IntMod via IR
    {
        let mut prog = IrProgram::<Bn254Fr>::new();
        let out_q = prog.fresh_var();
        prog.push(Instruction::Input {
            result: out_q,
            name: "out_q".to_string(),
            visibility: Visibility::Public,
        });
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
        let lt = prog.fresh_var();
        prog.push(Instruction::IsLtBounded {
            result: lt,
            lhs: a,
            rhs: b,
            bitwidth: 4,
        });
        let q = prog.fresh_var();
        prog.push(Instruction::IntDiv {
            result: q,
            lhs: a,
            rhs: b,
            max_bits: 4,
        });
        let r = prog.fresh_var();
        prog.push(Instruction::IntMod {
            result: r,
            lhs: a,
            rhs: b,
            max_bits: 4,
        });
        let s1 = prog.fresh_var();
        prog.push(Instruction::Add {
            result: s1,
            lhs: q,
            rhs: r,
        });
        let s2 = prog.fresh_var();
        prog.push(Instruction::Add {
            result: s2,
            lhs: s1,
            rhs: lt,
        });
        let ae = prog.fresh_var();
        prog.push(Instruction::AssertEq {
            result: ae,
            lhs: s2,
            rhs: out_q,
            message: None,
        });
        // 13 / 4 = 3 rem 1, 13 < 4 is 0 => 3 + 1 + 0 = 4
        let compiler = compile_ir_plonkish(&prog, &[("a", 13), ("b", 4), ("out_q", 4)]);
        let (compiler, trace) = trace_halo2_circuit(compiler).expect("trace divmod");
        append_plonk_case(&mut script, "islt_intdiv_intmod", &compiler, &trace);
        total += 1;
    }

    // 7. Public-to-public copy constraint (exercises Halo2 instance bridge row!)
    {
        let compiler = compile_source_plonkish(
            "assert_eq(pub_a, pub_b)\n",
            &["pub_a", "pub_b"],
            &[],
            &[("pub_a", 77), ("pub_b", 77)],
        );
        let (compiler, trace) = trace_halo2_circuit(compiler).expect("trace bridge");
        assert_eq!(
            trace.bridge_rows, 1,
            "expected 1 Halo2 instance bridge row for public-to-public copy"
        );
        append_plonk_case(&mut script, "public_to_public_bridge", &compiler, &trace);
        total += 1;
    }

    assert_eq!(total, 7);
    assert_plonk_check_accepts(&script, total);
}

#[test]
fn tampered_plonkish_and_halo2_cases_are_rejected_by_lean() {
    // Helper: baseline simple valid circuit (a * b == out) + range_check(big, 4)
    let make_base = || {
        let compiler = compile_source_plonkish(
            "let p = a * b\nassert_eq(p, out)\nrange_check(big, 4)\n",
            &["out"],
            &["a", "b", "big"],
            &[("out", 42), ("a", 6), ("b", 7), ("big", 11)],
        );
        trace_halo2_circuit(compiler).expect("trace base")
    };

    let render = |name: &str, c: &PlonkishCompiler<Bn254Fr>, t: &Halo2SynthesisTrace| {
        let mut s = format!("PRIME {BN254_P_DEC}\n");
        append_plonk_case(&mut s, name, c, t);
        s
    };

    // T1: Orphan copy constraint with out-of-range row (passes PlonkishSystem::verify()!)
    {
        let (mut c, mut t) = make_base();
        let oob_row = c.system.num_rows + 5;
        c.system.copies.push(CopyConstraint {
            left: CellRef {
                column: c.col_a,
                row: oob_row,
            },
            right: CellRef {
                column: c.col_zero,
                row: 0,
            },
        });
        t.copies.push((
            Halo2CellRef {
                kind: Halo2ColKind::Advice,
                col: t.col_advice[0],
                row: oob_row,
            },
            Halo2CellRef {
                kind: Halo2ColKind::Fixed,
                col: t.col_zero,
                row: 0,
            },
        ));
        assert!(
            c.system.verify().is_ok(),
            "sanity: Rust verify() silently ignores OOB orphan copy"
        );
        assert_plonk_check_rejects("orphan_copy_oob_row", &render("t1_oob_copy", &c, &t));
    }

    // T2: Orphan copy constraint referencing non-equality column (col_s_arith)
    {
        let (mut c, t) = make_base();
        c.system.copies.push(CopyConstraint {
            left: CellRef {
                column: c.col_s_arith,
                row: 0,
            },
            right: CellRef {
                column: c.col_zero,
                row: 0,
            },
        });
        assert_plonk_check_rejects("orphan_copy_s_arith", &render("t2_s_arith_copy", &c, &t));
    }

    // T3: Orphan copy constraint on dead/unassigned advice cells (col_b, col_c on s_arith=0 row)
    {
        let (mut c, mut t) = make_base();
        // Row `num_rows - 1` is table padding (s_arith = 0, not active gate).
        let dead_row = c.system.num_rows - 1;
        assert!(c.system.assignments.get(c.col_s_arith, dead_row).is_zero());
        c.system.copies.push(CopyConstraint {
            left: CellRef {
                column: c.col_b,
                row: dead_row,
            },
            right: CellRef {
                column: c.col_c,
                row: dead_row,
            },
        });
        t.copies.push((
            Halo2CellRef {
                kind: Halo2ColKind::Advice,
                col: t.col_advice[1],
                row: dead_row,
            },
            Halo2CellRef {
                kind: Halo2ColKind::Advice,
                col: t.col_advice[2],
                row: dead_row,
            },
        ));
        assert_plonk_check_rejects("orphan_copy_dead_advice", &render("t3_dead_advice", &c, &t));
    }

    // T4: Missing `constrain_instance` — unused public input `unused_pub`
    {
        let compiler = compile_source_plonkish(
            "let p = a * b\nassert_eq(p, out)\n",
            &["out", "unused_pub"],
            &["a", "b"],
            &[("out", 42), ("unused_pub", 99), ("a", 6), ("b", 7)],
        );
        let (c, t) = trace_halo2_circuit(compiler).expect("trace unused pub");
        assert_plonk_check_rejects(
            "missing_constrain_instance_unused_pub",
            &render("t4_unused_pub", &c, &t),
        );
    }

    // T5: Dropped `H2_INST` entry in Halo2 trace
    {
        let (c, mut t) = make_base();
        t.instance_copies.clear();
        assert_plonk_check_rejects(
            "dropped_h2_constrain_instance",
            &render("t5_drop_h2_inst", &c, &t),
        );
    }

    // T6: Out-of-range instance row (`inst_row == num_pub`) where Halo2 silently zero-pads
    {
        let (mut c, mut t) = make_base();
        let bad_inst_row = c.public_inputs.len();
        c.system.copies.push(CopyConstraint {
            left: CellRef {
                column: c.col_zero,
                row: 0,
            },
            right: CellRef {
                column: c.col_instance,
                row: bad_inst_row,
            },
        });
        t.instance_copies.push((
            Halo2CellRef {
                kind: Halo2ColKind::Fixed,
                col: t.col_zero,
                row: 0,
            },
            t.col_instance,
            bad_inst_row,
        ));
        assert_plonk_check_rejects("oob_instance_row", &render("t6_oob_inst_row", &c, &t));
    }

    // T7: Mismatched `PUBLIC_INPUTS` vs `COL_INSTANCE`
    {
        let (c, t) = make_base();
        let bad =
            render("t7_bad_pub_val", &c, &t).replace("PUBLIC_INPUTS 42\n", "PUBLIC_INPUTS 43\n");
        assert_plonk_check_rejects("mismatched_public_inputs", &bad);
    }

    // T8: Corrupted gate coefficient in PlonkishSystem (`s_arith * (2*a*b + c - d)`)
    {
        let (mut c, t) = make_base();
        c.system.gates[0].poly = Expression::cell(c.col_s_arith, 0).mul(
            Expression::Constant(FieldElement::from_u64(2))
                .mul(Expression::cell(c.col_a, 0))
                .mul(Expression::cell(c.col_b, 0))
                .add(Expression::cell(c.col_c, 0))
                .sub(Expression::cell(c.col_d, 0)),
        );
        assert_plonk_check_rejects(
            "corrupted_sys_gate_coeff",
            &render("t8_bad_sys_gate", &c, &t),
        );
    }

    // T9: Corrupted gate coefficient in Halo2 trace (`S:0 * (a*b + c + d)`)
    {
        let (c, mut t) = make_base();
        t.gates[0].poly = Halo2Expr::Product(
            Box::new(Halo2Expr::Selector(0)),
            Box::new(Halo2Expr::Sum(
                Box::new(Halo2Expr::Sum(
                    Box::new(Halo2Expr::Product(
                        Box::new(Halo2Expr::Advice(t.col_advice[0], 0)),
                        Box::new(Halo2Expr::Advice(t.col_advice[1], 0)),
                    )),
                    Box::new(Halo2Expr::Advice(t.col_advice[2], 0)),
                )),
                Box::new(Halo2Expr::Advice(t.col_advice[3], 0)),
            )),
        );
        assert_plonk_check_rejects("corrupted_h2_gate_sign", &render("t9_bad_h2_gate", &c, &t));
    }

    // T10: Invalid lookup entry (active 4-bit range check row with witness value 16 >= 2^4)
    {
        let (mut c, mut t) = make_base();
        let sel_col = c.range_selectors[&4];
        let active_row = (0..c.system.num_rows)
            .find(|&r| !c.system.assignments.get(sel_col, r).is_zero())
            .expect("active range_4 row");
        c.system
            .assignments
            .set(c.col_a, active_row, FieldElement::from_u64(16));
        t.advice[t.col_advice[0]][active_row] = FieldElement::from_u64(16);
        assert_plonk_check_rejects(
            "out_of_range_lookup_witness",
            &render("t10_bad_range_wit", &c, &t),
        );
    }

    // T11: Corrupted lookup table entry (`values[5] = 999`)
    {
        let (mut c, t) = make_base();
        let tbl_col = c.system.lookup_tables[0].column;
        c.system.lookup_tables[0].values[5] = FieldElement::from_u64(999);
        c.system
            .assignments
            .set(tbl_col, 5, FieldElement::from_u64(999));
        assert_plonk_check_rejects("corrupted_lookup_table", &render("t11_bad_table", &c, &t));
    }

    // T12: Non-boolean range selector (`range_sel = 2`, exploiting `s*a` vs `s!=0` mismatch)
    {
        let (mut c, mut t) = make_base();
        let sel_col = c.range_selectors[&4];
        let active_row = (0..c.system.num_rows)
            .find(|&r| !c.system.assignments.get(sel_col, r).is_zero())
            .expect("active range_4 row");
        c.system
            .assignments
            .set(sel_col, active_row, FieldElement::from_u64(2));
        let h2_sel_col = t.range_cols[0].1;
        t.fixed[h2_sel_col][active_row] = FieldElement::from_u64(2);
        assert_plonk_check_rejects(
            "non_boolean_range_selector",
            &render("t12_nonbool_sel", &c, &t),
        );
    }

    // T13: Legacy `selector: None` lookup
    {
        let (mut c, t) = make_base();
        c.system.lookups[0].selector = None;
        assert_plonk_check_rejects(
            "legacy_none_selector_lookup",
            &render("t13_none_sel", &c, &t),
        );
    }
}
