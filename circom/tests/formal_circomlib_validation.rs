//! Certified Lean 4 translation validation (`opt-check`) on REAL `circomlib`
//! circuits compiled through the production Circom -> Lysis -> Fused IR ->
//! `R1CSCompiler` -> O1 (`optimize_linear` + `RawSubs::Dense`) -> `compact_referenced`
//! pipeline.
//!
//! Covers:
//! - `Poseidon(2)` (`test/circomlib/poseidon_test.circom`)
//! - `EdDSAPoseidon` (`test/circomlib/eddsaposeidon_test.circom` — 4 fallback clusters `> 500`)
//! - `Sha256(64)` (`test/circomlib/sha256_test.circom` — ~29k wires, ~70k -> ~29k constraints)
//! - Tampered real-circuit outputs explicitly rejected by `opt-check` (exit code 1)
//! - `ECDSAVerify(64,4)` (`test/circomlib/ecdsa_verify_test.circom` — ~1.5M wires/constraints),
//!   gated behind `ACH_VERIFY_LEAN_LARGE=1` for local / pre-release verification with timing
//!   and Peak RSS reporting.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::Instant;

use constraints::r1cs::{Constraint, ConstraintSystem, LinearCombination, Variable};
use constraints::r1cs_optimize::SubstitutionMap;
use memory::{Bn254Fr, FieldBackend, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;

const BN254_P_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

fn opt_check_bin_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("circom crate lives under core/")
        .join("formal/.lake/build/bin/opt-check")
}

fn write_lc<F: FieldBackend, W: Write>(w: &mut W, lc: &LinearCombination<F>) {
    let terms = lc.terms();
    if terms.is_empty() {
        w.write_all(b"0").expect("write 0");
        return;
    }
    for (i, (v, c)) in terms.iter().enumerate() {
        if i > 0 {
            w.write_all(b" ").expect("write space");
        }
        write!(w, "{}:{}", v.index(), c.to_decimal_string()).expect("write term");
    }
}

fn write_constraint<F: FieldBackend, W: Write>(w: &mut W, c: &Constraint<F>) {
    write_lc(w, &c.a);
    w.write_all(b" | ").expect("write sep");
    write_lc(w, &c.b);
    w.write_all(b" | ").expect("write sep");
    write_lc(w, &c.c);
}

struct OptCheckStream {
    child: Child,
    writer: Option<BufWriter<ChildStdin>>,
}

impl OptCheckStream {
    fn spawn(require_env: &str) -> Option<Self> {
        let require_lean = std::env::var(require_env)
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
            || std::env::var("ACH_VERIFY_LEAN")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
        let bin = opt_check_bin_path();
        if !bin.is_file() {
            assert!(
                !require_lean,
                "{require_env}=1 is set, but Lean opt-check binary was not found at {} \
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
        let stdin = child.stdin.take().expect("child stdin");
        Some(Self {
            child,
            writer: Some(BufWriter::with_capacity(1 << 20, stdin)),
        })
    }

    fn writer(&mut self) -> &mut BufWriter<ChildStdin> {
        self.writer.as_mut().expect("stream still open")
    }

    fn child_pid(&self) -> u32 {
        self.child.id()
    }

    fn finish(mut self) -> (i32, String, String) {
        if let Some(mut w) = self.writer.take() {
            w.flush().expect("flush opt-check stdin");
            drop(w);
        }
        let output = self
            .child
            .wait_with_output()
            .expect("wait_with_output failed");
        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (code, stdout, stderr)
    }

    fn finish_and_assert_accepts(self, expected_cases: usize) {
        let (code, stdout, stderr) = self.finish();
        assert_eq!(
            code, 0,
            "Lean opt-check rejected a valid circomlib optimizer output!\nexit: {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let expected_msg = format!("OK: verified {expected_cases} optimizer case(s)");
        assert_eq!(
            stdout.trim(),
            expected_msg,
            "unexpected opt-check stdout: {stdout}"
        );
    }

    fn finish_and_assert_rejects(self, label: &str) {
        let (code, stdout, stderr) = self.finish();
        assert_eq!(
            code, 1,
            "Tampered circomlib case `{label}` MUST be rejected with exit code 1!\n\
             got exit={code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

/// Topologically flatten an acyclic (possibly chained) `SubstitutionMap` into a
/// one-hop canonical map. Iterative post-order DFS so 1M+ chains never overflow
/// the Rust call stack.
fn flatten_acyclic_subs_iter<F: FieldBackend>(
    subs: &SubstitutionMap<F>,
) -> Vec<(usize, LinearCombination<F>)> {
    let mut keys: Vec<usize> = subs.keys().copied().collect();
    keys.sort_unstable();

    // 0 = unvisited, 1 = visiting, 2 = done
    let mut state: HashMap<usize, u8> = HashMap::with_capacity(keys.len());
    let mut flat: HashMap<usize, LinearCombination<F>> = HashMap::with_capacity(keys.len());
    let mut stack: Vec<(usize, bool)> = Vec::new();

    for &root in &keys {
        if state.get(&root).copied().unwrap_or(0) == 2 {
            continue;
        }
        stack.push((root, false));
        while let Some((k, expanded)) = stack.pop() {
            if expanded {
                if state.get(&k).copied().unwrap_or(0) == 2 {
                    continue;
                }
                let rhs = &subs[&k];
                let mut has_dep = false;
                for &(v, _) in rhs.terms() {
                    if flat.contains_key(&v.index()) {
                        has_dep = true;
                        break;
                    }
                }
                let out = if !has_dep {
                    rhs.clone()
                } else {
                    let mut acc = LinearCombination::zero();
                    for &(v, c) in rhs.terms() {
                        if let Some(sub_lc) = flat.get(&v.index()) {
                            for &(sv, sc) in sub_lc.terms() {
                                acc.add_term(sv, c.mul(&sc));
                            }
                        } else {
                            acc.add_term(v, c);
                        }
                    }
                    acc.simplify()
                };
                flat.insert(k, out);
                state.insert(k, 2);
            } else {
                match state.get(&k).copied().unwrap_or(0) {
                    2 => continue,
                    1 => panic!("CYCLE detected in Rust optimizer SubstitutionMap at wire {k}!"),
                    _ => {}
                }
                state.insert(k, 1);
                stack.push((k, true));
                let rhs = &subs[&k];
                for &(v, _) in rhs.terms() {
                    let vi = v.index();
                    if subs.contains_key(&vi) {
                        match state.get(&vi).copied().unwrap_or(0) {
                            2 => {}
                            1 => panic!(
                                "CYCLE detected in Rust optimizer SubstitutionMap at wire {vi}!"
                            ),
                            _ => stack.push((vi, false)),
                        }
                    }
                }
            }
        }
    }

    keys.into_iter()
        .map(|k| (k, flat.remove(&k).unwrap()))
        .collect()
}

fn compile_circom_to_r1cs(fixture: &str) -> R1CSCompiler<Bn254Fr> {
    let core_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("circom crate lives under core/");
    let path = core_dir.join(fixture);
    let lib_dirs = vec![core_dir.join("test/circomlib")];

    let compile_result = circom::compile_file(&path, &lib_dirs)
        .unwrap_or_else(|e| panic!("circom::compile_file({fixture}) failed: {e}"));
    let fe_captures: HashMap<String, FieldElement<Bn254Fr>> = compile_result
        .capture_values
        .iter()
        .map(|(k, v)| (k.clone(), FieldElement::<Bn254Fr>::from_u64(*v)))
        .collect();
    let bundle = compile_result
        .prove_ir
        .instantiate_lysis_lean_sink_with_outputs(&fe_captures, &compile_result.output_names)
        .unwrap_or_else(|e| panic!("instantiate_lysis_lean_sink({fixture}) failed: {e}"));
    let outcome = ir::passes::fused::optimize_lean_sink(bundle);

    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    rc.compile_ir(&outcome.program)
        .unwrap_or_else(|e| panic!("compile_ir({fixture}) failed: {e}"));
    rc
}

fn assert_dense_parity(
    label: &str,
    cs_pre: &ConstraintSystem<Bn254Fr>,
    compacted_ref: &ConstraintSystem<Bn254Fr>,
    gather_ref: &[usize],
) {
    let mut cs_dense = cs_pre.clone();
    let (gather_dense, _stats_dense) = cs_dense.optimize_linear_and_compact_in_place();
    assert_eq!(
        cs_dense.num_variables(),
        compacted_ref.num_variables(),
        "{label}: RawSubs::Dense num_variables diverged"
    );
    assert_eq!(
        cs_dense.num_pub_inputs(),
        compacted_ref.num_pub_inputs(),
        "{label}: RawSubs::Dense num_pub_inputs diverged"
    );
    assert_eq!(
        gather_dense, gather_ref,
        "{label}: RawSubs::Dense gather diverged"
    );
    assert_eq!(
        cs_dense.constraints().len(),
        compacted_ref.constraints().len(),
        "{label}: RawSubs::Dense constraint count diverged"
    );
    for (idx, (d, r)) in cs_dense
        .constraints()
        .iter()
        .zip(compacted_ref.constraints().iter())
        .enumerate()
    {
        assert_eq!(d.a.terms(), r.a.terms(), "{label}: constraint {idx}.a");
        assert_eq!(d.b.terms(), r.b.terms(), "{label}: constraint {idx}.b");
        assert_eq!(d.c.terms(), r.c.terms(), "{label}: constraint {idx}.c");
    }
}

/// Extract the linear form `A * B - C = 0` of a linear constraint (`A` or `B` constant).
fn constraint_as_linear<F: FieldBackend>(c: &Constraint<F>) -> Option<LinearCombination<F>> {
    let a_const =
        c.a.terms().is_empty() || (c.a.terms().len() == 1 && c.a.terms()[0].0 == Variable::ONE);
    let b_const =
        c.b.terms().is_empty() || (c.b.terms().len() == 1 && c.b.terms()[0].0 == Variable::ONE);
    if !a_const && !b_const {
        return None;
    }
    let mut lin = LinearCombination::zero();
    if a_const {
        let k =
            c.a.terms()
                .first()
                .map(|t| t.1)
                .unwrap_or_else(FieldElement::<F>::zero);
        if !k.is_zero() {
            for &(v, f) in c.b.terms() {
                lin.add_term(v, k.mul(&f));
            }
        }
    } else {
        let k =
            c.b.terms()
                .first()
                .map(|t| t.1)
                .unwrap_or_else(FieldElement::<F>::zero);
        if !k.is_zero() {
            for &(v, f) in c.a.terms() {
                lin.add_term(v, k.mul(&f));
            }
        }
    }
    for &(v, f) in c.c.terms() {
        lin.add_term(v, f.neg());
    }
    lin.simplify_in_place();
    (!lin.terms().is_empty()).then_some(lin)
}

fn apply_sub_lc_once<F: FieldBackend>(
    lc: &LinearCombination<F>,
    pm: &HashMap<usize, LinearCombination<F>>,
) -> (LinearCombination<F>, bool) {
    let mut touched = false;
    for &(v, _) in lc.terms() {
        if pm.contains_key(&v.index()) {
            touched = true;
            break;
        }
    }
    if !touched {
        return (lc.clone(), false);
    }
    let mut acc = LinearCombination::zero();
    for &(v, c) in lc.terms() {
        if let Some(rhs) = pm.get(&v.index()) {
            for &(rv, rc) in rhs.terms() {
                acc.add_term(rv, c.mul(&rc));
            }
        } else {
            acc.add_term(v, c);
        }
    }
    acc.simplify_in_place();
    (acc, true)
}

type PolyStep<F> = (Vec<(usize, FieldElement<F>)>, LinearCombination<F>);
type PostSubEntry<F> = (Option<usize>, usize, LinearCombination<F>);

/// Build an acyclic, incrementally Lean-verified linear basis (`POST_SUB` / `POST_SUB_FROM`
/// plus any rare `STEP_POLY` derivations needed for deep overlaps) spanning ALL linear rows
/// of `post`. Every emitted entry is verified mechanically by Lean's `fastBuildPostSubMap`
/// (with `POST_SUB_FROM` verified in 1 hop of the already-verified prefix).
struct PostLinearBasis<F: FieldBackend> {
    /// Optional `STEP_POLY <combo> | 0:1 | <lin> | 0` appended to `post` pool before `POST_SUB`.
    steps: Vec<PolyStep<F>>,
    /// `(Option<pool_idx>, pivot_var, rhs_lc)` — `none` emits `POST_SUB`, `some idx` emits `POST_SUB_FROM`.
    post_subs: Vec<PostSubEntry<F>>,
}

fn build_post_linear_basis<F: FieldBackend>(post: &[Constraint<F>]) -> PostLinearBasis<F> {
    let mut raw_rows: Vec<(usize, LinearCombination<F>)> = Vec::new();
    for (idx, c) in post.iter().enumerate() {
        if let Some(lin) = constraint_as_linear(c) {
            raw_rows.push((idx, lin));
        }
    }
    if raw_rows.is_empty() {
        return PostLinearBasis {
            steps: Vec::new(),
            post_subs: Vec::new(),
        };
    }

    // Track each row's provenance as a linear combination of original `post` indices
    // ONLY when a multi-hop reduction is needed (rare); for 99%+ of rows `POST_SUB`
    // or `POST_SUB_FROM` succeeds in a single hop of `pm` with 0 `STEP_POLY` lines.
    //
    // Process rows in ascending order of `(max_var, len)` using a min-heap so lower-index
    // leaves are solved before higher-index dependents, keeping `pm` nearly 1-hop canonical.
    let mut heap: BinaryHeap<Reverse<(usize, usize, usize)>> =
        BinaryHeap::with_capacity(raw_rows.len());
    for (ri, (_, lin)) in raw_rows.iter().enumerate() {
        let max_v = lin.terms().last().map(|t| t.0.index()).unwrap_or(0);
        heap.push(Reverse((max_v, lin.terms().len(), ri)));
    }

    let mut pm: HashMap<usize, LinearCombination<F>> = HashMap::with_capacity(raw_rows.len());
    // Track provenance `(pool_idx -> coeff)` for every `pm` key so if a row ever needs
    // >1 hop to eliminate all `pm` keys, we can emit a single exact `STEP_POLY` line!
    let mut pm_prov: HashMap<usize, HashMap<usize, FieldElement<F>>> =
        HashMap::with_capacity(raw_rows.len());
    let mut steps: Vec<PolyStep<F>> = Vec::new();
    let mut post_subs: Vec<PostSubEntry<F>> = Vec::with_capacity(raw_rows.len());

    while let Some(Reverse((_, _, ri))) = heap.pop() {
        let (post_idx, ref orig_lin) = raw_rows[ri];
        let (reduced_1, touched_1) = apply_sub_lc_once(orig_lin, &pm);
        if reduced_1.terms().is_empty() {
            continue;
        }
        let still_has_pm = reduced_1
            .terms()
            .iter()
            .any(|(v, _)| pm.contains_key(&v.index()));

        let (final_lin, src_mode, final_prov) = if !still_has_pm {
            // 1-hop reduction against `pm` eliminated every `pm` key!
            let mut prov: HashMap<usize, FieldElement<F>> = HashMap::new();
            prov.insert(post_idx, FieldElement::<F>::one());
            if touched_1 {
                for &(v, c) in orig_lin.terms() {
                    if let Some(sub_p) = pm_prov.get(&v.index()) {
                        // orig_lin has `+c * v`; `v - rhs = sum sub_p`; subtracting `c * (v - rhs)`
                        // replaces `+c * v` with `+c * rhs`.
                        for (&pi, &pc) in sub_p {
                            let entry = prov.entry(pi).or_insert_with(FieldElement::<F>::zero);
                            *entry = entry.sub(&c.mul(&pc));
                        }
                    }
                }
                prov.retain(|_, v| !v.is_zero());
            }
            let mode = if touched_1 { Some(post_idx) } else { None };
            (reduced_1, mode, prov)
        } else {
            // Multi-hop reduction: keep reducing with `pm` while tracking exact `STEP_POLY`
            // provenance against original `post` indices.
            let mut cur = orig_lin.clone();
            let mut prov: HashMap<usize, FieldElement<F>> = HashMap::new();
            prov.insert(post_idx, FieldElement::<F>::one());
            loop {
                let mut any = false;
                for &(v, _) in cur.terms() {
                    if pm.contains_key(&v.index()) {
                        any = true;
                        break;
                    }
                }
                if !any {
                    break;
                }
                let mut next = LinearCombination::zero();
                for &(v, c) in cur.terms() {
                    if let Some(rhs) = pm.get(&v.index()) {
                        for &(rv, rc) in rhs.terms() {
                            next.add_term(rv, c.mul(&rc));
                        }
                        if let Some(sub_p) = pm_prov.get(&v.index()) {
                            for (&pi, &pc) in sub_p {
                                let entry = prov.entry(pi).or_insert_with(FieldElement::<F>::zero);
                                *entry = entry.sub(&c.mul(&pc));
                            }
                        }
                    } else {
                        next.add_term(v, c);
                    }
                }
                next.simplify_in_place();
                prov.retain(|_, f| !f.is_zero());
                cur = next;
            }
            if cur.terms().is_empty() {
                continue;
            }
            let mut combo: Vec<(usize, FieldElement<F>)> =
                prov.iter().map(|(&k, &v)| (k, v)).collect();
            combo.sort_unstable_by_key(|&(k, _)| k);
            steps.push((combo, cur.clone()));
            (cur, None, prov)
        };

        // Pick the highest-index non-ONE variable in `final_lin` as pivot.
        let Some(&(pivot_var, pivot_coeff)) = final_lin
            .terms()
            .iter()
            .rev()
            .find(|&&(v, _)| v != Variable::ONE)
        else {
            continue;
        };
        let pivot = pivot_var.index();
        let inv = pivot_coeff.inv().expect("nonzero pivot coeff");
        let inv_neg = inv.neg();

        // Scale provenance so `sum (pi, pc) * post[pi] == pivot - rhs` (coefficient +1 on `pivot`).
        let mut norm_prov = final_prov;
        for f in norm_prov.values_mut() {
            *f = f.mul(&inv);
        }

        let mut rhs = LinearCombination::zero();
        for &(v, c) in final_lin.terms() {
            if v.index() != pivot {
                rhs.add_term(v, c.mul(&inv_neg));
            }
        }
        rhs.simplify_in_place();

        pm.insert(pivot, rhs.clone());
        pm_prov.insert(pivot, norm_prov);
        post_subs.push((src_mode, pivot, rhs));
    }

    PostLinearBasis { steps, post_subs }
}

fn stream_circuit_opt_and_compact(
    stream: &mut Option<OptCheckStream>,
    name: &str,
    fixture: &str,
    check_dense_parity: bool,
) -> usize {
    let t0 = Instant::now();
    let mut rc = compile_circom_to_r1cs(fixture);
    let t_compile = t0.elapsed();
    let num_pub = rc.cs.num_pub_inputs();
    let pre_count = rc.cs.constraints().len();

    let cs_pre_for_dense = if check_dense_parity {
        Some(rc.cs.clone())
    } else {
        None
    };

    if let Some(s) = stream.as_mut() {
        let w = s.writer();
        writeln!(w, "OPT_SOUND {name}_o1 {num_pub}").expect("write OPT_SOUND");
        for c in rc.cs.constraints() {
            w.write_all(b"PRE ").expect("write PRE");
            write_constraint(w, c);
            w.write_all(b"\n").expect("write nl");
        }
    }

    let t1 = Instant::now();
    let (subs, stats) = rc.cs.optimize_linear();
    let t_o1 = t1.elapsed();
    let post_count = rc.cs.constraints().len();
    assert!(
        stats.variables_eliminated > 0,
        "{name}: expected O1 to eliminate linear wires"
    );

    let flat_subs = flatten_acyclic_subs_iter(&subs);
    let subs_count = flat_subs.len();
    drop(subs);
    let post_basis = build_post_linear_basis(rc.cs.constraints());
    let post_subs_count = post_basis.post_subs.len();
    let post_steps_count = post_basis.steps.len();

    if let Some(s) = stream.as_mut() {
        let w = s.writer();
        for (k, rhs) in &flat_subs {
            write!(w, "SUB {k} | ").expect("write SUB");
            write_lc(w, rhs);
            w.write_all(b"\n").expect("write nl");
        }
        drop(flat_subs);
        for c in rc.cs.constraints() {
            w.write_all(b"POST ").expect("write POST");
            write_constraint(w, c);
            w.write_all(b"\n").expect("write nl");
        }
        for (combo, target_lin) in &post_basis.steps {
            w.write_all(b"STEP_POLY").expect("write STEP_POLY");
            for &(pi, coeff) in combo {
                write!(w, " {pi}:{}", coeff.to_decimal_string()).expect("write combo pair");
            }
            w.write_all(b" | 0:1 | ").expect("write sep");
            write_lc(w, target_lin);
            w.write_all(b" | 0\n").expect("write tail");
        }
        for (src_idx, k, rhs) in &post_basis.post_subs {
            match src_idx {
                None => write!(w, "POST_SUB {k} | ").expect("write POST_SUB"),
                Some(li) => write!(w, "POST_SUB_FROM {li} {k} | ").expect("write POST_SUB_FROM"),
            }
            write_lc(w, rhs);
            w.write_all(b"\n").expect("write nl");
        }
        drop(post_basis);
        writeln!(w, "END").expect("write END");

        // Stream COMPACT PRE before compacting in place.
        writeln!(w, "COMPACT {name}_compact {num_pub}").expect("write COMPACT");
        for c in rc.cs.constraints() {
            w.write_all(b"PRE ").expect("write PRE");
            write_constraint(w, c);
            w.write_all(b"\n").expect("write nl");
        }
    }

    let t2 = Instant::now();
    let gather = rc.cs.compact_referenced_in_place();
    let t_compact = t2.elapsed();
    let compact_wires = rc.cs.num_variables();

    if let Some(cs_pre) = cs_pre_for_dense.as_ref() {
        assert_dense_parity(name, cs_pre, &rc.cs, &gather);
    }

    if let Some(s) = stream.as_mut() {
        let w = s.writer();
        for c in rc.cs.constraints() {
            w.write_all(b"POST ").expect("write POST");
            write_constraint(w, c);
            w.write_all(b"\n").expect("write nl");
        }
        w.write_all(b"REMAP").expect("write REMAP");
        for (new_idx, &old_idx) in gather.iter().enumerate() {
            write!(w, " {old_idx}:{new_idx}").expect("write pair");
        }
        w.write_all(b"\nEND\n").expect("write END");
    }

    eprintln!(
        "  [{name}] compile={t_compile:?} o1={t_o1:?} compact={t_compact:?} | \
         pre={pre_count} -> post={post_count} (subs={subs_count}, post_subs={post_subs_count}, steps={post_steps_count}, wires={compact_wires})"
    );
    2
}

#[test]
fn circomlib_poseidon_eddsa_sha256_pass_lean_opt_check() {
    let mut stream = OptCheckStream::spawn("ACH_VERIFY_LEAN");
    if let Some(s) = stream.as_mut() {
        writeln!(s.writer(), "PRIME {BN254_P_DEC}").expect("write PRIME");
    }

    let mut total_cases = 0usize;
    total_cases += stream_circuit_opt_and_compact(
        &mut stream,
        "circomlib_poseidon2",
        "test/circomlib/poseidon_test.circom",
        true,
    );
    total_cases += stream_circuit_opt_and_compact(
        &mut stream,
        "circomlib_eddsaposeidon",
        "test/circomlib/eddsaposeidon_test.circom",
        true,
    );
    total_cases += stream_circuit_opt_and_compact(
        &mut stream,
        "circomlib_sha256_64",
        "test/circomlib/sha256_test.circom",
        true,
    );

    if let Some(s) = stream {
        let t_wait = Instant::now();
        s.finish_and_assert_accepts(total_cases);
        eprintln!(
            "  [opt-check] verified {total_cases} real circomlib cases in {:?}",
            t_wait.elapsed()
        );
    }
}

#[test]
fn circomlib_tampered_outputs_rejected_by_lean() {
    // Compile real Poseidon(2) and run O1 + compact to get a genuine baseline.
    let mut rc = compile_circom_to_r1cs("test/circomlib/poseidon_test.circom");
    let num_pub = rc.cs.num_pub_inputs();
    let pre = rc.cs.constraints().to_vec();
    let (subs, _stats) = rc.cs.optimize_linear();
    let post = rc.cs.constraints().to_vec();
    let flat_subs = flatten_acyclic_subs_iter(&subs);
    let (compacted, gather) = rc.cs.compact_referenced();

    // Tamper 1: drop 1 surviving post constraint from real Poseidon(2) O1 output.
    if let Some(mut s) = OptCheckStream::spawn("ACH_VERIFY_LEAN") {
        let w = s.writer();
        writeln!(w, "PRIME {BN254_P_DEC}").unwrap();
        writeln!(w, "OPT_SOUND tamper_poseidon_drop_post {num_pub}").unwrap();
        for c in &pre {
            w.write_all(b"PRE ").unwrap();
            write_constraint(w, c);
            w.write_all(b"\n").unwrap();
        }
        for (k, rhs) in &flat_subs {
            write!(w, "SUB {k} | ").unwrap();
            write_lc(w, rhs);
            w.write_all(b"\n").unwrap();
        }
        for c in post.iter().skip(1) {
            w.write_all(b"POST ").unwrap();
            write_constraint(w, c);
            w.write_all(b"\n").unwrap();
        }
        writeln!(w, "END").unwrap();
        s.finish_and_assert_rejects("poseidon_drop_post");
    }

    // Tamper 2: mutate one coefficient in a surviving post constraint of real Poseidon(2).
    if let Some(mut s) = OptCheckStream::spawn("ACH_VERIFY_LEAN") {
        let w = s.writer();
        writeln!(w, "PRIME {BN254_P_DEC}").unwrap();
        writeln!(w, "OPT_SOUND tamper_poseidon_mutate_coeff {num_pub}").unwrap();
        for c in &pre {
            w.write_all(b"PRE ").unwrap();
            write_constraint(w, c);
            w.write_all(b"\n").unwrap();
        }
        for (k, rhs) in &flat_subs {
            write!(w, "SUB {k} | ").unwrap();
            write_lc(w, rhs);
            w.write_all(b"\n").unwrap();
        }
        for (idx, c) in post.iter().enumerate() {
            w.write_all(b"POST ").unwrap();
            if idx == 0 {
                let mut bad = c.clone();
                bad.c
                    .add_term(constraints::r1cs::Variable::ONE, FieldElement::ONE);
                write_constraint(w, &bad);
            } else {
                write_constraint(w, c);
            }
            w.write_all(b"\n").unwrap();
        }
        writeln!(w, "END").unwrap();
        s.finish_and_assert_rejects("poseidon_mutate_coeff");
    }

    // Tamper 3: collide two witness wires in the real Poseidon(2) COMPACT REMAP.
    if let Some(mut s) = OptCheckStream::spawn("ACH_VERIFY_LEAN") {
        let w = s.writer();
        writeln!(w, "PRIME {BN254_P_DEC}").unwrap();
        writeln!(w, "COMPACT tamper_poseidon_bad_remap {num_pub}").unwrap();
        for c in &post {
            w.write_all(b"PRE ").unwrap();
            write_constraint(w, c);
            w.write_all(b"\n").unwrap();
        }
        for c in compacted.constraints() {
            w.write_all(b"POST ").unwrap();
            write_constraint(w, c);
            w.write_all(b"\n").unwrap();
        }
        w.write_all(b"REMAP").unwrap();
        let last_new = gather.len() - 1;
        for (new_idx, &old_idx) in gather.iter().enumerate() {
            let mapped = if new_idx == last_new && last_new > num_pub + 1 {
                new_idx - 1
            } else {
                new_idx
            };
            write!(w, " {old_idx}:{mapped}").unwrap();
        }
        w.write_all(b"\nEND\n").unwrap();
        s.finish_and_assert_rejects("poseidon_bad_remap");
    }
}

fn read_vm_hwm_kib(pid: Option<u32>) -> Option<u64> {
    let path = match pid {
        Some(p) => format!("/proc/{p}/status"),
        None => "/proc/self/status".to_string(),
    };
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[test]
fn circomlib_ecdsa_verify_64_4_large_lean_opt_check() {
    let run_large = std::env::var("ACH_VERIFY_LEAN_LARGE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !run_large {
        eprintln!("skipping ECDSAVerify(64,4) Lean opt-check (set ACH_VERIFY_LEAN_LARGE=1 to run)");
        return;
    }

    let t_total = Instant::now();
    let mut stream = OptCheckStream::spawn("ACH_VERIFY_LEAN_LARGE");
    let child_pid = stream.as_ref().map(|s| s.child_pid());
    if let Some(s) = stream.as_mut() {
        writeln!(s.writer(), "PRIME {BN254_P_DEC}").expect("write PRIME");
    }

    // Stream without cloning `pre` in Rust so Peak RSS stays minimal on 1.5M wires.
    let cases = stream_circuit_opt_and_compact(
        &mut stream,
        "circomlib_ecdsa_verify_64_4",
        "test/circomlib/ecdsa_verify_test.circom",
        false,
    );

    if let Some(s) = stream {
        let t_lean = Instant::now();
        // Flush stdin and poll child VmHWM right before wait_with_output reaps it.
        let mut s = s;
        if let Some(mut w) = s.writer.take() {
            w.flush().expect("flush opt-check stdin");
            drop(w);
        }
        let mut child_peak_kib = 0u64;
        loop {
            if let Some(hwm) = read_vm_hwm_kib(child_pid) {
                child_peak_kib = child_peak_kib.max(hwm);
            }
            if s.child.try_wait().expect("try_wait").is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let output = s.child.wait_with_output().expect("wait_with_output");
        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            code, 0,
            "Lean opt-check rejected ECDSAVerify(64,4)!\nexit: {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let expected_msg = format!("OK: verified {cases} optimizer case(s)");
        assert_eq!(stdout.trim(), expected_msg);

        let rust_peak_kib = read_vm_hwm_kib(None).unwrap_or(0);
        eprintln!(
            "  [ECDSAVerify(64,4) Lean opt-check] PASS ({cases} cases) | \
             lean_tail={:?} total={:?} | opt-check Peak RSS={:.1} MiB | rust Peak RSS={:.1} MiB",
            t_lean.elapsed(),
            t_total.elapsed(),
            child_peak_kib as f64 / 1024.0,
            rust_peak_kib as f64 / 1024.0,
        );
    }
}
