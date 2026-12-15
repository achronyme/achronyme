//! Certified translation validation harness: Rust (`constraints` R1CS optimizer) ↔ Lean 4 (`core/formal/`).
//!
//! Runs the REAL, UNMODIFIED production R1CS optimizers (`IncrementalCollapse`,
//! `optimize_linear`, `optimize_o2`, `optimize_o2_sparse`, `compose_substitution_maps`,
//! and `ConstraintSystem::compact_referenced`) across `Bn254Fr`, `Bls12_381Fr`, and
//! `GoldilocksFr` on both synthetic adversarial systems (chains, multi-round cascades,
//! cyclic SCCs, multi-cluster Gauss, quadratic-monomial O2 cancellation, dedup/trivial)
//! and real `zkc::r1cs_backend::R1CSCompiler`-compiled circuits.
//!
//! An untrusted test-side certificate builder constructs degree-≤2 polynomial ideal
//! derivations purely from `(pre, subs, post)` — treating the production optimizer as a
//! black box — and pipes every case into the formally verified Lean 4 `opt-check` binary
//! (`core/formal/OptCheckMain.lean`, backed by `rawCheckOptCert_equisatisfiable`,
//! `rawCheckOptSound_sound`, and `rawCheckCompact_equisatisfiable` in
//! `core/formal/Achronyme/Bridge/OptCheck.lean`).
//!
//! Tampered/forged optimizer outputs (dropped constraints, eliminated public inputs,
//! cyclic substitutions, dangling wires, wrong coefficients, spurious constraints,
//! bogus O2 deductions, and colliding/shifted compaction remaps) are explicitly verified
//! to be REJECTED by `opt-check`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};

use constraints::r1cs::{Constraint, ConstraintSystem, LinearCombination, Variable};
use constraints::r1cs_optimize::{
    compose_substitution_maps, optimize_linear, optimize_o2, optimize_o2_sparse,
    IncrementalCollapse, SubstitutionMap,
};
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

// ============================================================================
// Formatting & Lean `opt-check` Process Driver
// ============================================================================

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

fn format_constraint<F: FieldBackend>(c: &Constraint<F>) -> String {
    format!(
        "{} | {} | {}",
        format_lc(&c.a),
        format_lc(&c.b),
        format_lc(&c.c)
    )
}

fn opt_check_bin_path() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("constraints crate lives under core/")
        .join("formal/.lake/build/bin/opt-check")
}

fn run_opt_check_raw(script: &str) -> Option<(i32, String, String)> {
    let require_lean = std::env::var("ACH_VERIFY_LEAN")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let bin = opt_check_bin_path();
    if !bin.is_file() {
        assert!(
            !require_lean,
            "ACH_VERIFY_LEAN=1 is set, but Lean opt-check binary was not found at {} \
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
            .expect("failed to write opt-check stdin");
    }

    let output = child.wait_with_output().expect("wait_with_output failed");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Some((code, stdout, stderr))
}

fn assert_opt_check_accepts(script: &str, expected_cases: usize) {
    let Some((code, stdout, stderr)) = run_opt_check_raw(script) else {
        return;
    };
    assert_eq!(
        code, 0,
        "Lean opt-check rejected a valid optimizer output!\nexit: {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let expected_msg = format!("OK: verified {expected_cases} optimizer case(s)");
    assert_eq!(
        stdout.trim(),
        expected_msg,
        "unexpected opt-check stdout: {stdout}"
    );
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
    fn spawn() -> Option<Self> {
        let require_lean = std::env::var("ACH_VERIFY_LEAN")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let bin = opt_check_bin_path();
        if !bin.is_file() {
            assert!(
                !require_lean,
                "ACH_VERIFY_LEAN=1 is set, but Lean opt-check binary was not found at {} \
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

    fn finish_and_assert_accepts(mut self, expected_cases: usize) {
        if let Some(mut w) = self.writer.take() {
            w.flush().expect("flush opt-check stdin");
            drop(w);
        }
        let output = self
            .child
            .wait_with_output()
            .expect("wait_with_output failed");
        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            code, 0,
            "Lean opt-check rejected a valid streamed optimizer output!\nexit: {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let expected_msg = format!("OK: verified {expected_cases} optimizer case(s)");
        assert_eq!(
            stdout.trim(),
            expected_msg,
            "unexpected opt-check stdout: {stdout}"
        );
    }
}

fn assert_drop_subs_parity<F: FieldBackend>(
    label: &str,
    cs_pre: &ConstraintSystem<F>,
    compacted_ref: &ConstraintSystem<F>,
    gather_ref: &[usize],
) {
    let mut cs_dense = cs_pre.clone();
    let (gather_dense, _stats_dense) = cs_dense.optimize_linear_and_compact_in_place();
    assert_eq!(
        cs_dense.num_variables(),
        compacted_ref.num_variables(),
        "{label}: RawSubs::Dense num_variables diverged from reference"
    );
    assert_eq!(
        cs_dense.num_pub_inputs(),
        compacted_ref.num_pub_inputs(),
        "{label}: RawSubs::Dense num_pub_inputs diverged from reference"
    );
    assert_eq!(
        gather_dense, gather_ref,
        "{label}: RawSubs::Dense compaction gather diverged from reference"
    );
    assert_eq!(
        cs_dense.constraints().len(),
        compacted_ref.constraints().len(),
        "{label}: RawSubs::Dense constraint count diverged from reference"
    );
    for (idx, (d, r)) in cs_dense
        .constraints()
        .iter()
        .zip(compacted_ref.constraints().iter())
        .enumerate()
    {
        assert_eq!(
            d.a.terms(),
            r.a.terms(),
            "{label}: RawSubs::Dense constraint {idx}.a diverged"
        );
        assert_eq!(
            d.b.terms(),
            r.b.terms(),
            "{label}: RawSubs::Dense constraint {idx}.b diverged"
        );
        assert_eq!(
            d.c.terms(),
            r.c.terms(),
            "{label}: RawSubs::Dense constraint {idx}.c diverged"
        );
    }
}

fn assert_opt_check_rejects(label: &str, script: &str) {
    let Some((code, stdout, stderr)) = run_opt_check_raw(script) else {
        return;
    };
    assert_eq!(
        code, 1,
        "Tampered case `{label}` MUST be rejected with exit code 1 by Lean opt-check!\n\
         got exit={code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

// ============================================================================
// Degree-≤2 Polynomial Arithmetic & Untrusted Certificate Builder
// ============================================================================

type Mono = (usize, usize);
type Poly<F> = BTreeMap<Mono, FieldElement<F>>;

fn mk_mono(u: usize, v: usize) -> Mono {
    if u <= v {
        (u, v)
    } else {
        (v, u)
    }
}

fn expand_constraint<F: FieldBackend>(c: &Constraint<F>) -> Poly<F> {
    let a = c.a.simplify();
    let b = c.b.simplify();
    let cc = c.c.simplify();
    let mut poly: Poly<F> = BTreeMap::new();
    for &(u, ca) in a.terms() {
        for &(v, cb) in b.terms() {
            let m = mk_mono(u.index(), v.index());
            let prod = ca.mul(&cb);
            let entry = poly.entry(m).or_insert_with(FieldElement::<F>::zero);
            *entry = entry.add(&prod);
        }
    }
    for &(v, cv) in cc.terms() {
        let m = (0, v.index());
        let entry = poly.entry(m).or_insert_with(FieldElement::<F>::zero);
        *entry = entry.sub(&cv);
    }
    poly.retain(|_, coeff| !coeff.is_zero());
    poly
}

fn linear_eq_constraint<F: FieldBackend>(
    pivot: usize,
    rhs: &LinearCombination<F>,
) -> Constraint<F> {
    let lhs = LinearCombination::from_variable(Variable(pivot)) - rhs.clone();
    Constraint::new(
        lhs.simplify(),
        LinearCombination::from_variable(Variable::ONE),
        LinearCombination::zero(),
    )
}

fn lc_canon_eq<F: FieldBackend>(a: &LinearCombination<F>, b: &LinearCombination<F>) -> bool {
    a.simplify().terms() == b.simplify().terms()
}

fn constraint_canon_eq<F: FieldBackend>(c1: &Constraint<F>, c2: &Constraint<F>) -> bool {
    lc_canon_eq(&c1.c, &c2.c)
        && ((lc_canon_eq(&c1.a, &c2.a) && lc_canon_eq(&c1.b, &c2.b))
            || (lc_canon_eq(&c1.a, &c2.b) && lc_canon_eq(&c1.b, &c2.a)))
}

fn apply_sub_lc<F: FieldBackend>(
    lc: &LinearCombination<F>,
    subs: &[(usize, LinearCombination<F>)],
) -> LinearCombination<F> {
    let map: HashMap<usize, &LinearCombination<F>> =
        subs.iter().map(|(k, rhs)| (*k, rhs)).collect();
    let mut out = LinearCombination::zero();
    for &(v, coeff) in lc.terms() {
        if let Some(rhs) = map.get(&v.index()) {
            for &(rv, rc) in rhs.terms() {
                out.add_term(rv, coeff.mul(&rc));
            }
        } else {
            out.add_term(v, coeff);
        }
    }
    out.simplify()
}

fn apply_sub_constraint<F: FieldBackend>(
    c: &Constraint<F>,
    subs: &[(usize, LinearCombination<F>)],
) -> Constraint<F> {
    Constraint::new(
        apply_sub_lc(&c.a, subs),
        apply_sub_lc(&c.b, subs),
        apply_sub_lc(&c.c, subs),
    )
}

fn is_trivial_raw<F: FieldBackend>(c: &Constraint<F>) -> bool {
    let a = c.a.simplify();
    let b = c.b.simplify();
    let cc = c.c.simplify();
    if (a.terms().is_empty() || b.terms().is_empty()) && cc.terms().is_empty() {
        return true;
    }
    if expand_constraint(c).is_empty() {
        return true;
    }
    let const_val = |lc: &LinearCombination<F>| -> Option<FieldElement<F>> {
        match lc.terms() {
            [] => Some(FieldElement::<F>::zero()),
            [(v, val)] if v.index() == 0 => Some(*val),
            _ => None,
        }
    };
    if let (Some(ka), Some(kb), Some(kc)) = (const_val(&a), const_val(&b), const_val(&cc)) {
        return ka.mul(&kb) == kc;
    }
    false
}

/// Solve `∑_i α_i * polys[i] = target` over `F` via Gaussian elimination on
/// the transposed system `M * α = target`, returning sparse `(i, α_i)` pairs.
fn solve_poly_combo<F: FieldBackend>(
    polys: &[Poly<F>],
    target: &Poly<F>,
) -> Option<Vec<(usize, FieldElement<F>)>> {
    if target.is_empty() {
        return Some(Vec::new());
    }
    let mut all_monos: Vec<Mono> = Vec::new();
    let mut mono_idx: HashMap<Mono, usize> = HashMap::new();
    for p in polys {
        for &m in p.keys() {
            if let std::collections::hash_map::Entry::Vacant(e) = mono_idx.entry(m) {
                let id = all_monos.len();
                e.insert(id);
                all_monos.push(m);
            }
        }
    }
    for &m in target.keys() {
        if !mono_idx.contains_key(&m) {
            return None;
        }
    }

    let n_rows = all_monos.len();
    let n_cols = polys.len();
    // Augmented matrix: `n_rows` × `(n_cols + 1)`.
    let mut mat = vec![vec![FieldElement::<F>::zero(); n_cols + 1]; n_rows];
    for (col, p) in polys.iter().enumerate() {
        for (&m, &coeff) in p {
            mat[mono_idx[&m]][col] = coeff;
        }
    }
    for (&m, &coeff) in target {
        mat[mono_idx[&m]][n_cols] = coeff;
    }

    let mut pivot_cols: Vec<(usize, usize)> = Vec::new();
    let mut cur_row = 0;
    for col in 0..n_cols {
        if cur_row >= n_rows {
            break;
        }
        let Some(piv) = (cur_row..n_rows).find(|&r| !mat[r][col].is_zero()) else {
            continue;
        };
        mat.swap(cur_row, piv);
        let inv = mat[cur_row][col].inv().expect("nonzero pivot");
        for cell in &mut mat[cur_row][col..=n_cols] {
            *cell = cell.mul(&inv);
        }
        let piv_row = mat[cur_row].clone();
        for (r, row) in mat.iter_mut().enumerate() {
            if r == cur_row || row[col].is_zero() {
                continue;
            }
            let factor = row[col];
            for (dst, src) in row[col..=n_cols].iter_mut().zip(&piv_row[col..=n_cols]) {
                let sub = factor.mul(src);
                *dst = dst.sub(&sub);
            }
        }
        pivot_cols.push((cur_row, col));
        cur_row += 1;
    }

    // Check consistency: any zero row with non-zero RHS means no solution.
    for row in mat.iter().skip(cur_row) {
        if !row[n_cols].is_zero() {
            return None;
        }
    }

    let mut combo = Vec::new();
    for (r, col) in pivot_cols {
        let val = mat[r][n_cols];
        if !val.is_zero() {
            combo.push((col, val));
        }
    }
    Some(combo)
}

type DeducedLinearRow<F> = (Vec<(usize, FieldElement<F>)>, LinearCombination<F>);

/// Extract all newly-derivable pure linear equations (`u == 0` for all surviving monomials)
/// from `polys` by putting quadratic monomials (`u > 0`) first in RREF.
/// Returns `(combo, lc)` where `lc(w) = 0` is implied by `polys`.
fn extract_deduced_linear_rows<F: FieldBackend>(polys: &[Poly<F>]) -> Vec<DeducedLinearRow<F>> {
    let n_rows = polys.len();
    if n_rows == 0 {
        return Vec::new();
    }

    let mut quad_monos: Vec<Mono> = Vec::new();
    let mut lin_monos: Vec<Mono> = Vec::new();
    let mut seen: HashSet<Mono> = HashSet::new();
    for p in polys {
        for &m in p.keys() {
            if seen.insert(m) {
                if m.0 > 0 {
                    quad_monos.push(m);
                } else {
                    lin_monos.push(m);
                }
            }
        }
    }
    quad_monos.sort_unstable();
    // Sort linear monomials in reverse variable order so higher variables are pivots first.
    lin_monos.sort_unstable_by_key(|b| std::cmp::Reverse(b.1));

    let n_quad = quad_monos.len();
    let all_monos: Vec<Mono> = quad_monos.into_iter().chain(lin_monos).collect();
    let n_monos = all_monos.len();
    let mono_col: HashMap<Mono, usize> =
        all_monos.iter().enumerate().map(|(i, &m)| (m, i)).collect();

    // Augmented matrix: `[poly_coeffs (n_monos) | combo_tracker (n_rows)]`.
    let total_cols = n_monos + n_rows;
    let mut mat = vec![vec![FieldElement::<F>::zero(); total_cols]; n_rows];
    for (r, p) in polys.iter().enumerate() {
        for (&m, &c) in p {
            mat[r][mono_col[&m]] = c;
        }
        mat[r][n_monos + r] = FieldElement::<F>::one();
    }

    // RREF over the monomial columns (quadratic columns first, then linear columns).
    let mut cur_row = 0;
    for col in 0..n_monos {
        if cur_row >= n_rows {
            break;
        }
        let Some(piv) = (cur_row..n_rows).find(|&r| !mat[r][col].is_zero()) else {
            continue;
        };
        mat.swap(cur_row, piv);
        let inv = mat[cur_row][col].inv().expect("nonzero pivot");
        for cell in &mut mat[cur_row][col..total_cols] {
            *cell = cell.mul(&inv);
        }
        let piv_row = mat[cur_row].clone();
        for (r, row) in mat.iter_mut().enumerate() {
            if r == cur_row || row[col].is_zero() {
                continue;
            }
            let factor = row[col];
            for (dst, src) in row[col..total_cols]
                .iter_mut()
                .zip(&piv_row[col..total_cols])
            {
                let sub = factor.mul(src);
                *dst = dst.sub(&sub);
            }
        }
        cur_row += 1;
    }

    let mut out = Vec::new();
    for row in &mat {
        if row[..n_quad].iter().any(|c| !c.is_zero()) {
            continue;
        }
        let mut lc = LinearCombination::zero();
        for (c_idx, &coeff) in row[n_quad..n_monos].iter().enumerate() {
            if !coeff.is_zero() {
                let (_, var) = all_monos[n_quad + c_idx];
                lc.add_term(Variable(var), coeff);
            }
        }
        lc = lc.simplify();
        if lc.terms().is_empty() {
            continue;
        }
        let combo: Vec<(usize, FieldElement<F>)> = row[n_monos..]
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.is_zero())
            .map(|(i, &c)| (i, c))
            .collect();
        out.push((combo, lc));
    }
    out
}

enum CertStep<F: FieldBackend> {
    PolyCombo(Vec<(usize, FieldElement<F>)>, Constraint<F>),
    ApplyLin {
        target_idx: usize,
        lin_idx: usize,
        pivot: usize,
        rhs: LinearCombination<F>,
    },
}

struct OptCert<F: FieldBackend> {
    subs_ordered: Vec<(usize, LinearCombination<F>)>,
    pre_hints: Vec<Option<usize>>,
    steps: Vec<CertStep<F>>,
    sub_idxs: Vec<usize>,
    post_hints: Vec<Option<usize>>,
}

/// Build an untrusted `OptCert` purely from `(pre, subs, post)` — zero instrumentation
/// of the production Rust optimizer. If this builder ever had a bug, Lean `opt-check`
/// would reject the certificate.
fn build_opt_cert<F: FieldBackend>(
    num_pub: usize,
    pre: &[Constraint<F>],
    subs_map: &SubstitutionMap<F>,
    post: &[Constraint<F>],
) -> OptCert<F> {
    let mut subs_ordered: Vec<(usize, LinearCombination<F>)> = subs_map
        .iter()
        .map(|(&k, rhs)| (k, rhs.simplify()))
        .collect();
    subs_ordered.sort_by_key(|(k, _)| *k);

    // 1. Pre-hints for soundness check (`rawCheckOptSoundHinted`).
    let mut pre_hints = Vec::with_capacity(pre.len());
    for c in pre {
        let c_sub = apply_sub_constraint(c, &subs_ordered);
        if is_trivial_raw(&c_sub) {
            pre_hints.push(None);
        } else {
            let pos = post
                .iter()
                .position(|d| constraint_canon_eq(&c_sub, d))
                .expect("soundness pre-hint: substituted pre constraint must appear in post");
            pre_hints.push(Some(pos));
        }
    }

    // 2. Completeness derivation pool starting from `pre`.
    let mut pool: Vec<Constraint<F>> = pre.to_vec();
    let mut pool_polys: Vec<Poly<F>> = pool.iter().map(expand_constraint).collect();
    let mut steps: Vec<CertStep<F>> = Vec::new();
    let mut sub_idx_map: HashMap<usize, usize> = HashMap::new();
    let mut applied_pairs: HashSet<(usize, usize)> = HashSet::new();
    let sub_keys: HashSet<usize> = subs_ordered.iter().map(|(k, _)| *k).collect();

    for _round in 0..16 {
        // First, check which target `(k, rhs)` entries in `subs_ordered` are directly
        // derivable as a degree-≤2 polynomial linear combination of `pool`.
        for (k, rhs) in &subs_ordered {
            if sub_idx_map.contains_key(k) {
                continue;
            }
            let target_c = linear_eq_constraint(*k, rhs);
            let target_poly = expand_constraint(&target_c);
            if let Some(combo) = solve_poly_combo(&pool_polys, &target_poly) {
                let new_idx = pool.len();
                steps.push(CertStep::PolyCombo(combo, target_c.clone()));
                pool.push(target_c);
                pool_polys.push(target_poly);
                sub_idx_map.insert(*k, new_idx);
            }
        }

        if sub_idx_map.len() == subs_ordered.len() {
            break;
        }

        // Otherwise, extract ALL linear consequences currently derivable from `pool`
        // (covers multi-round O1 cascades and O2 quadratic-monomial cancellations),
        // push any new normalized `(pivot - rhs) * 1 = 0`, and apply `ApplyLin` to
        // nonlinear pool constraints that mention `pivot`.
        let deduced = extract_deduced_linear_rows(&pool_polys);
        let mut progressed = false;
        let current_pool_len = pool.len();
        for (combo, lc) in deduced {
            // Choose a pivot: prefer a variable in `sub_keys`, else any non-public var > num_pub,
            // else any non-ONE variable.
            let terms = lc.terms();
            let chosen = terms
                .iter()
                .rev()
                .find(|(v, _)| sub_keys.contains(&v.index()))
                .or_else(|| terms.iter().rev().find(|(v, _)| v.index() > num_pub))
                .or_else(|| terms.iter().rev().find(|(v, _)| v.index() != 0));
            let Some(&(piv_var, piv_coeff)) = chosen else {
                continue;
            };
            let piv = piv_var.index();
            let inv = piv_coeff.inv().expect("nonzero pivot coeff");
            let mut rhs = LinearCombination::zero();
            for &(v, c) in terms {
                if v.index() != piv {
                    rhs.add_term(v, c.mul(&inv).neg());
                }
            }
            rhs = rhs.simplify();

            // Normalize combo so `∑ α_i * poly_i == (piv - rhs)` directly.
            let scaled_combo: Vec<(usize, FieldElement<F>)> = combo
                .into_iter()
                .map(|(i, a)| (i, a.mul(&inv)))
                .filter(|(_, a)| !a.is_zero())
                .collect();
            let lin_c = linear_eq_constraint(piv, &rhs);
            let lin_poly = expand_constraint(&lin_c);

            // Reuse existing matching pool row if present, else emit PolyCombo.
            let lin_idx = if let Some(existing) = pool_polys.iter().position(|p| p == &lin_poly) {
                existing
            } else {
                let idx = pool.len();
                steps.push(CertStep::PolyCombo(scaled_combo, lin_c.clone()));
                pool.push(lin_c);
                pool_polys.push(lin_poly);
                progressed = true;
                idx
            };

            // Apply `piv := rhs` to every nonlinear constraint in `pool[..current_pool_len]`
            // that mentions `piv`.
            for target_idx in 0..current_pool_len {
                if applied_pairs.contains(&(target_idx, lin_idx)) {
                    continue;
                }
                let is_nonlinear = pool_polys[target_idx].keys().any(|&(u, _)| u > 0);
                if !is_nonlinear {
                    continue;
                }
                let mentions_piv = pool[target_idx]
                    .a
                    .terms()
                    .iter()
                    .chain(pool[target_idx].b.terms())
                    .chain(pool[target_idx].c.terms())
                    .any(|(v, _)| v.index() == piv);
                if !mentions_piv {
                    continue;
                }
                let rewritten = apply_sub_constraint(&pool[target_idx], &[(piv, rhs.clone())]);
                let rewritten_poly = expand_constraint(&rewritten);
                applied_pairs.insert((target_idx, lin_idx));
                if !rewritten_poly.is_empty() && !pool_polys.iter().any(|p| p == &rewritten_poly) {
                    steps.push(CertStep::ApplyLin {
                        target_idx,
                        lin_idx,
                        pivot: piv,
                        rhs: rhs.clone(),
                    });
                    pool.push(rewritten);
                    pool_polys.push(rewritten_poly);
                    progressed = true;
                }
            }
        }
        if !progressed {
            break;
        }
    }

    let sub_idxs: Vec<usize> = subs_ordered
        .iter()
        .map(|(k, _)| {
            *sub_idx_map
                .get(k)
                .unwrap_or_else(|| panic!("could not derive certificate for substitution var {k}"))
        })
        .collect();

    // 3. Post-hints for completeness check (`rawCheckOptComplete`).
    let mut post_hints = Vec::with_capacity(post.len());
    for d in post {
        if is_trivial_raw(d) {
            post_hints.push(None);
            continue;
        }
        if let Some(idx) = pool
            .iter()
            .position(|c| constraint_canon_eq(&apply_sub_constraint(c, &subs_ordered), d))
        {
            post_hints.push(Some(idx));
            continue;
        }
        // E.g. O2 left a deduced linear constraint in `post`: derive `d` directly via PolyCombo.
        let target_poly = expand_constraint(d);
        let combo = solve_poly_combo(&pool_polys, &target_poly).unwrap_or_else(|| {
            panic!(
                "could not derive completeness certificate for post constraint: {}",
                format_constraint(d)
            )
        });
        let new_idx = pool.len();
        steps.push(CertStep::PolyCombo(combo, d.clone()));
        pool.push(d.clone());
        pool_polys.push(target_poly);
        post_hints.push(Some(new_idx));
    }

    OptCert {
        subs_ordered,
        pre_hints,
        steps,
        sub_idxs,
        post_hints,
    }
}

fn append_opt_cert_case<F: FieldBackend>(
    script: &mut String,
    name: &str,
    num_pub: usize,
    pre: &[Constraint<F>],
    post: &[Constraint<F>],
    cert: &OptCert<F>,
) {
    script.push_str(&format!("OPT_CERT {name} {num_pub}\n"));
    for c in pre {
        script.push_str("PRE ");
        script.push_str(&format_constraint(c));
        script.push('\n');
    }
    for (k, rhs) in &cert.subs_ordered {
        script.push_str(&format!("SUB {k} | {}\n", format_lc(rhs)));
    }
    for c in post {
        script.push_str("POST ");
        script.push_str(&format_constraint(c));
        script.push('\n');
    }
    if cert.pre_hints.is_empty() {
        script.push_str("PREHINTS EMPTY\n");
    } else {
        script.push_str("PREHINTS ");
        let hs: Vec<String> = cert
            .pre_hints
            .iter()
            .map(|h| match h {
                None => "-".to_string(),
                Some(i) => i.to_string(),
            })
            .collect();
        script.push_str(&hs.join(" "));
        script.push('\n');
    }
    for step in &cert.steps {
        match step {
            CertStep::PolyCombo(combo, target) => {
                let c_str: String = combo
                    .iter()
                    .map(|(i, a)| format!("{i}:{}", a.to_decimal_string()))
                    .collect::<Vec<_>>()
                    .join(" ");
                script.push_str(&format!(
                    "STEP_POLY {c_str} | {}\n",
                    format_constraint(target)
                ));
            }
            CertStep::ApplyLin {
                target_idx,
                lin_idx,
                pivot,
                rhs,
            } => {
                script.push_str(&format!(
                    "STEP_APPLYLIN {target_idx} {lin_idx} {pivot} | {}\n",
                    format_lc(rhs)
                ));
            }
        }
    }
    if cert.sub_idxs.is_empty() {
        script.push_str("SUBIDXS EMPTY\n");
    } else {
        script.push_str("SUBIDXS ");
        let idxs: Vec<String> = cert.sub_idxs.iter().map(ToString::to_string).collect();
        script.push_str(&idxs.join(" "));
        script.push('\n');
    }
    if cert.post_hints.is_empty() {
        script.push_str("POSTHINTS EMPTY\n");
    } else {
        script.push_str("POSTHINTS ");
        let hs: Vec<String> = cert
            .post_hints
            .iter()
            .map(|h| match h {
                None => "-".to_string(),
                Some(i) => i.to_string(),
            })
            .collect();
        script.push_str(&hs.join(" "));
        script.push('\n');
    }
    script.push_str("END\n");
}

fn append_compact_case<F: FieldBackend>(
    script: &mut String,
    name: &str,
    num_pub: usize,
    pre: &[Constraint<F>],
    post: &[Constraint<F>],
    gather: &[usize],
) {
    script.push_str(&format!("COMPACT {name} {num_pub}\n"));
    for c in pre {
        script.push_str("PRE ");
        script.push_str(&format_constraint(c));
        script.push('\n');
    }
    for c in post {
        script.push_str("POST ");
        script.push_str(&format_constraint(c));
        script.push('\n');
    }
    let pairs: Vec<String> = gather
        .iter()
        .enumerate()
        .map(|(new_idx, &old_idx)| format!("{old_idx}:{new_idx}"))
        .collect();
    script.push_str("REMAP ");
    script.push_str(&pairs.join(" "));
    script.push('\n');
    script.push_str("END\n");
}

// ============================================================================
// Constraint Builders
// ============================================================================

fn lc_var<F: FieldBackend>(v: usize) -> LinearCombination<F> {
    LinearCombination::from_variable(Variable(v))
}

fn lc_const<F: FieldBackend>(c: u64) -> LinearCombination<F> {
    LinearCombination::from_constant(FieldElement::<F>::from_u64(c))
}

fn eq_c<F: FieldBackend>(lhs: LinearCombination<F>, rhs: LinearCombination<F>) -> Constraint<F> {
    Constraint::new(lhs, lc_var(0), rhs)
}

fn mul_c<F: FieldBackend>(
    a: LinearCombination<F>,
    b: LinearCombination<F>,
    c: LinearCombination<F>,
) -> Constraint<F> {
    Constraint::new(a, b, c)
}

// ============================================================================
// Real Optimizer Translation Validation Suite (All 3 Prime Fields)
// ============================================================================

fn collect_field_cases<F: PrimeDecimal>(script: &mut String) -> usize {
    let mut cases = 0usize;
    let lbl = F::LABEL;
    script.push_str(&format!("PRIME {}\n", F::PRIME_DEC));

    // --- Case 1: O1 linear chain, public protection, duplicates, trivial rows ---
    {
        let num_pub = 2; // vars 1, 2 are public; 3..=7 are private witnesses
        let pre = vec![
            // Linear chain: v3 = v1 + 2, v4 = 3*v3 + v2, v5 = v4 - 5
            eq_c(lc_var::<F>(3), lc_var(1) + lc_const(2)),
            eq_c(lc_var(4), lc_var(3) * FieldElement::from_u64(3) + lc_var(2)),
            eq_c(lc_var(5), lc_var(4) - lc_const(5)),
            // Duplicate quadratic constraint
            mul_c(lc_var(5), lc_var(6), lc_var(7)),
            mul_c(lc_var(6), lc_var(5), lc_var(7)),
            // Trivial rows: 0 * v6 = 0 and 3 * 4 = 12
            mul_c(
                LinearCombination::zero(),
                lc_var(6),
                LinearCombination::zero(),
            ),
            mul_c(lc_const(3), lc_const(4), lc_const(12)),
            // Linear binding linking private v6 to public v1 + v2
            eq_c(lc_var(6), lc_var(1) + lc_var(2)),
        ];
        let mut post = pre.clone();
        let (subs, stats) = optimize_linear(&mut post, num_pub);
        assert!(
            stats.variables_eliminated >= 4,
            "{lbl}: expected O1 eliminations"
        );
        let cert = build_opt_cert(num_pub, &pre, &subs, &post);
        append_opt_cert_case(
            script,
            &format!("{lbl}_o1_chain_dedup_trivial"),
            num_pub,
            &pre,
            &post,
            &cert,
        );
        cases += 1;
    }

    // --- Case 2: Multi-round O1 cascade (nonlinear becomes linear in round 2 & 3) ---
    {
        let num_pub = 1; // v1 public; v2, v3, v4, v5 private
        let pre = vec![
            // Round 1: v2 = 3
            eq_c(lc_var::<F>(2), lc_const(3)),
            // Becomes linear in round 2: 3 * v3 = 6 => v3 = 2
            mul_c(lc_var(2), lc_var(3), lc_const(6)),
            // Becomes linear in round 3: 2 * v4 = v1 + 4 => v4 = (v1 + 4)/2
            mul_c(lc_var(3), lc_var(4), lc_var(1) + lc_const(4)),
            // Quadratic survivor referencing v4 and v5
            mul_c(lc_var(4), lc_var(5), lc_var(1)),
        ];
        let mut post = pre.clone();
        let (subs, stats) = optimize_linear(&mut post, num_pub);
        assert!(stats.rounds >= 2, "{lbl}: expected multi-round O1 cascade");
        assert!(stats.variables_eliminated >= 3);
        let cert = build_opt_cert(num_pub, &pre, &subs, &post);
        append_opt_cert_case(
            script,
            &format!("{lbl}_o1_multi_round_cascade"),
            num_pub,
            &pre,
            &post,
            &cert,
        );
        cases += 1;
    }

    // --- Case 3: Cyclic linear systems (2-cycle + 3-cycle + rank-deficient cycle) ---
    {
        let num_pub = 1; // v1 public; v2..=v8 private
        let pre = vec![
            // 2-cycle: v2 = v3 + 1, v3 = 2*v2 + v1
            eq_c(lc_var::<F>(2), lc_var(3) + lc_const(1)),
            eq_c(lc_var(3), lc_var(2) * FieldElement::from_u64(2) + lc_var(1)),
            // 3-cycle: v4 + v5 = v6, v5 + v6 = 2*v4 + 5, v6 + v4 = 3*v5 + 7
            eq_c(lc_var(4) + lc_var(5), lc_var(6)),
            eq_c(
                lc_var(5) + lc_var(6),
                lc_var(4) * FieldElement::from_u64(2) + lc_const(5),
            ),
            eq_c(
                lc_var(6) + lc_var(4),
                lc_var(5) * FieldElement::from_u64(3) + lc_const(7),
            ),
            // Rank-deficient 2-cycle: v7 - v8 = 1, 2*v7 - 2*v8 = 2
            eq_c(lc_var(7) - lc_var(8), lc_const(1)),
            eq_c(
                lc_var(7) * FieldElement::from_u64(2) - lc_var(8) * FieldElement::from_u64(2),
                lc_const(2),
            ),
            // Quadratic survivor using vars from all 3 cyclic components
            mul_c(lc_var(2) + lc_var(4), lc_var(7), lc_var(8)),
        ];
        let mut post = pre.clone();
        let (subs, stats) = optimize_linear(&mut post, num_pub);
        assert!(
            stats.variables_eliminated >= 6,
            "{lbl}: expected cycle resolutions"
        );
        let cert = build_opt_cert(num_pub, &pre, &subs, &post);
        append_opt_cert_case(
            script,
            &format!("{lbl}_o1_cyclic_scc_rref"),
            num_pub,
            &pre,
            &post,
            &cert,
        );
        cases += 1;
    }

    // --- Case 4: IncrementalCollapse standalone + composed with O1 ---
    {
        let num_pub = 2;
        let pre = vec![
            eq_c(lc_var::<F>(3), lc_var(1) + lc_const(7)),
            eq_c(lc_var(4), lc_var(3) + lc_var(2)),
            mul_c(lc_var(4), lc_var(5), lc_var(6)),
            eq_c(lc_var(5), lc_const(5)),
            mul_c(lc_var(6), lc_var(7), lc_var(2)),
        ];
        let mut collapse = IncrementalCollapse::<F>::new(num_pub);
        let mut collapsed = Vec::new();
        for c in &pre {
            if let Some(surv) = collapse.fold(c.clone()) {
                collapsed.push(surv);
            }
        }
        let collapse_subs = collapse.into_substitution_map();
        assert!(
            !collapse_subs.is_empty(),
            "{lbl}: IncrementalCollapse should fold linear rows"
        );

        // 4a: Verify IncrementalCollapse standalone
        let cert_col = build_opt_cert(num_pub, &pre, &collapse_subs, &collapsed);
        append_opt_cert_case(
            script,
            &format!("{lbl}_incremental_collapse"),
            num_pub,
            &pre,
            &collapsed,
            &cert_col,
        );
        cases += 1;

        // 4b: Compose IncrementalCollapse -> optimize_linear via compose_substitution_maps
        let mut post = collapsed.clone();
        let (o1_subs, _) = optimize_linear(&mut post, num_pub);
        let composed = compose_substitution_maps(collapse_subs, &o1_subs);
        let cert_full = build_opt_cert(num_pub, &pre, &composed, &post);
        append_opt_cert_case(
            script,
            &format!("{lbl}_incremental_plus_o1_composed"),
            num_pub,
            &pre,
            &post,
            &cert_full,
        );
        cases += 1;
    }

    // --- Case 5: O2 dense & sparse DEDUCE (quadratic monomial cancellation + O1 high-wire survival) ---
    {
        let num_pub = 3; // v1, v2, v3 public; v4, v5, v6, v7 private
                         // Multi-term quadratic constraints where O1 alone cannot relate v4 and v5:
                         //   (v1 + v2) * v3 = v4
                         //   (v1 + v2) * v3 = v5
                         // Plus high-index linear rows v6 = v1 + v2, v7 = v1 + v3 eliminated by O1 before O2.
                         // O2 decomposes, cancels quadratic monomials to deduce `v4 == v5`, eliminates one,
                         // and deduplicates the two quadratic constraints down to 1!
        let sum12 = lc_var::<F>(1) + lc_var(2);
        let pre = vec![
            mul_c(sum12.clone(), lc_var(3), lc_var(4)),
            mul_c(sum12.clone(), lc_var(3), lc_var(5)),
            eq_c(lc_var(6), sum12),
            eq_c(lc_var(7), lc_var(1) + lc_var(3)),
        ];
        let mut post_dense = pre.clone();
        let (subs_dense, stats_dense) = optimize_o2(&mut post_dense, num_pub);
        assert_eq!(
            post_dense.len(),
            1,
            "{lbl}: O2 dense should deduce v4 == v5 and reduce to 1 quadratic constraint"
        );
        assert!(
            stats_dense.variables_eliminated >= 3,
            "{lbl}: O2 dense should eliminate v6, v7, and one of v4/v5"
        );
        let cert_dense = build_opt_cert(num_pub, &pre, &subs_dense, &post_dense);
        append_opt_cert_case(
            script,
            &format!("{lbl}_o2_dense_deduce_cancel"),
            num_pub,
            &pre,
            &post_dense,
            &cert_dense,
        );
        cases += 1;

        // Same system through `optimize_o2_sparse`
        let mut post_sparse = pre.clone();
        let (subs_sparse, stats_sparse) = optimize_o2_sparse(&mut post_sparse, num_pub);
        assert_eq!(
            post_sparse.len(),
            1,
            "{lbl}: O2 sparse should deduce v4 == v5 and reduce to 1 quadratic constraint"
        );
        assert!(
            stats_sparse.variables_eliminated >= 3,
            "{lbl}: O2 sparse should eliminate v6, v7, and one of v4/v5"
        );
        let cert_sparse = build_opt_cert(num_pub, &pre, &subs_sparse, &post_sparse);
        append_opt_cert_case(
            script,
            &format!("{lbl}_o2_sparse_deduce_cancel"),
            num_pub,
            &pre,
            &post_sparse,
            &cert_sparse,
        );
        cases += 1;
    }

    // --- Case 6: O2 DEDUCE (`(x + y) * z = u`, `(x + y) * z = v` => `u == v`) + wire compaction ---
    {
        let mut cs = ConstraintSystem::<F>::new();
        let c1 = cs.alloc_input(); // 1
        let x = cs.alloc_witness(); // 2
        let y = cs.alloc_witness(); // 3
        let z = cs.alloc_witness(); // 4
        let u = cs.alloc_witness(); // 5
        let v = cs.alloc_witness(); // 6
        let unused = cs.alloc_witness(); // 7 (eliminated via linear row -> unreferenced)
        let w = cs.alloc_witness(); // 8
                                    // Neither quadratic row is linear for O1:
                                    //   r0: (x + y) * z = u
                                    //   r1: (x + y) * z = v
                                    // O2 DEDUCE cancels `(x+y)*z`, deducing `u == v`, eliminates one, and deduplicates r0/r1!
        let xy = LinearCombination::from_variable(x) + LinearCombination::from_variable(y);
        cs.enforce(
            xy.clone(),
            LinearCombination::from_variable(z),
            LinearCombination::from_variable(u),
        );
        cs.enforce(
            xy,
            LinearCombination::from_variable(z),
            LinearCombination::from_variable(v),
        );
        // Linear row eliminating `unused`
        cs.enforce_equal(
            LinearCombination::from_variable(unused),
            LinearCombination::from_variable(u) + lc_const(3),
        );
        // Survivor linking `v` and `w` (after O2 eliminates one of u/v, compaction shifts `w` down!)
        cs.enforce(
            LinearCombination::from_variable(v),
            LinearCombination::from_variable(w),
            LinearCombination::from_variable(c1),
        );

        let num_pub = cs.num_pub_inputs();
        let pre = cs.constraints().to_vec();
        let (subs, stats) = cs.optimize_o2();
        assert!(
            stats.variables_eliminated >= 2,
            "{lbl}: O2 DEDUCE should eliminate both `unused` and one of u/v"
        );
        let post_opt = cs.constraints().to_vec();
        let cert = build_opt_cert(num_pub, &pre, &subs, &post_opt);
        append_opt_cert_case(
            script,
            &format!("{lbl}_o2_deduce_pre_compact"),
            num_pub,
            &pre,
            &post_opt,
            &cert,
        );
        cases += 1;

        // Now run real `compact_referenced()` and validate via `COMPACT`
        let (compacted, gather) = cs.compact_referenced();
        assert!(
            compacted.num_variables() < cs.num_variables(),
            "{lbl}: compact_referenced should shrink wire count"
        );
        append_compact_case(
            script,
            &format!("{lbl}_o2_compact_referenced"),
            num_pub,
            &post_opt,
            compacted.constraints(),
            &gather,
        );
        cases += 1;
    }

    // --- Case 7: Real `zkc::R1CSCompiler` compiled circuit (IsZero + Mux + RangeCheck) -> O1 -> compact ---
    {
        let mut prog = IrProgram::<F>::new();
        let pub_out = prog.fresh_var();
        prog.push(Instruction::Input {
            result: pub_out,
            name: "out".to_string(),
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
        // RangeCheck(a, 4)
        let rc = prog.fresh_var();
        prog.push(Instruction::RangeCheck {
            result: rc,
            operand: a,
            bits: 4,
        });
        // eq = (a == b) via IsEq -> IsZero
        let eq = prog.fresh_var();
        prog.push(Instruction::IsEq {
            result: eq,
            lhs: a,
            rhs: b,
        });
        // linear combinations: sum = a + b, diff = a - b
        let sum = prog.fresh_var();
        prog.push(Instruction::Add {
            result: sum,
            lhs: a,
            rhs: b,
        });
        let diff = prog.fresh_var();
        prog.push(Instruction::Sub {
            result: diff,
            lhs: a,
            rhs: b,
        });
        // mux = Mux(eq, sum, diff)
        let mux = prog.fresh_var();
        prog.push(Instruction::Mux {
            result: mux,
            cond: eq,
            if_true: sum,
            if_false: diff,
        });
        // AssertEq(mux, pub_out)
        let ae = prog.fresh_var();
        prog.push(Instruction::AssertEq {
            result: ae,
            lhs: mux,
            rhs: pub_out,
            message: None,
        });

        let mut compiler = R1CSCompiler::<F>::new();
        compiler.prime_id = F::PRIME_ID;
        compiler.compile_ir(&prog).expect("compile_ir failed");

        let num_pub = compiler.cs.num_pub_inputs();
        let cs_pre = compiler.cs.clone();
        let pre = compiler.cs.constraints().to_vec();
        let (subs, stats) = compiler.cs.optimize_linear();
        assert!(
            stats.variables_eliminated > 0,
            "{lbl}: O1 should eliminate linear wires in compiled zkc circuit"
        );
        let post = compiler.cs.constraints().to_vec();
        let cert = build_opt_cert(num_pub, &pre, &subs, &post);
        append_opt_cert_case(
            script,
            &format!("{lbl}_zkc_real_circuit_o1"),
            num_pub,
            &pre,
            &post,
            &cert,
        );
        cases += 1;

        let (compacted, gather) = compiler.cs.compact_referenced();
        assert_drop_subs_parity(
            &format!("{lbl}_zkc_real_circuit"),
            &cs_pre,
            &compacted,
            &gather,
        );
        append_compact_case(
            script,
            &format!("{lbl}_zkc_real_circuit_compact"),
            num_pub,
            &post,
            compacted.constraints(),
            &gather,
        );
        cases += 1;
    }

    // --- Case 8: Real `zkc::R1CSCompiler` IntDiv + IsLtBounded + Decompose -> O1 -> compact ---
    {
        let mut prog = IrProgram::<F>::new();
        let pub_q = prog.fresh_var();
        prog.push(Instruction::Input {
            result: pub_q,
            name: "q_out".to_string(),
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
        let combined = prog.fresh_var();
        prog.push(Instruction::Add {
            result: combined,
            lhs: q,
            rhs: lt,
        });
        let ae = prog.fresh_var();
        prog.push(Instruction::AssertEq {
            result: ae,
            lhs: combined,
            rhs: pub_q,
            message: None,
        });

        let mut compiler = R1CSCompiler::<F>::new();
        compiler.prime_id = F::PRIME_ID;
        compiler.compile_ir(&prog).expect("compile_ir failed");

        let num_pub = compiler.cs.num_pub_inputs();
        let cs_pre = compiler.cs.clone();
        let pre = compiler.cs.constraints().to_vec();
        let (subs, _stats) = compiler.cs.optimize_linear();
        let post = compiler.cs.constraints().to_vec();
        let cert = build_opt_cert(num_pub, &pre, &subs, &post);
        append_opt_cert_case(
            script,
            &format!("{lbl}_zkc_intdiv_islt_o1"),
            num_pub,
            &pre,
            &post,
            &cert,
        );
        cases += 1;

        let (compacted, gather) = compiler.cs.compact_referenced();
        assert_drop_subs_parity(
            &format!("{lbl}_zkc_intdiv_islt"),
            &cs_pre,
            &compacted,
            &gather,
        );
        append_compact_case(
            script,
            &format!("{lbl}_zkc_intdiv_islt_compact"),
            num_pub,
            &post,
            compacted.constraints(),
            &gather,
        );
        cases += 1;
    }

    cases
}

#[test]
fn real_rust_optimizers_pass_lean_translation_validation_across_all_fields() {
    let mut script = String::new();
    let mut total = 0usize;
    total += collect_field_cases::<Bn254Fr>(&mut script);
    total += collect_field_cases::<Bls12_381Fr>(&mut script);
    total += collect_field_cases::<GoldilocksFr>(&mut script);
    assert_eq!(
        total, 39,
        "expected 13 optimizer/compaction cases × 3 prime fields"
    );
    assert_opt_check_accepts(&script, total);
}

/// Topologically flatten an acyclic (possibly chained) `SubstitutionMap` into a
/// one-hop canonical map. Panics immediately if any cycle exists in `subs`.
fn flatten_acyclic_subs<F: FieldBackend>(
    subs: &SubstitutionMap<F>,
) -> Vec<(usize, LinearCombination<F>)> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mark {
        Visiting,
        Done,
    }
    let mut keys: Vec<usize> = subs.keys().copied().collect();
    keys.sort_unstable();
    let mut marks: HashMap<usize, Mark> = HashMap::with_capacity(keys.len());
    let mut flat: HashMap<usize, LinearCombination<F>> = HashMap::with_capacity(keys.len());

    fn dfs<F: FieldBackend>(
        k: usize,
        subs: &SubstitutionMap<F>,
        marks: &mut HashMap<usize, Mark>,
        flat: &mut HashMap<usize, LinearCombination<F>>,
    ) {
        if let Some(&m) = marks.get(&k) {
            assert!(
                m == Mark::Done,
                "CYCLE detected in Rust optimizer SubstitutionMap at wire {k}!"
            );
            return;
        }
        marks.insert(k, Mark::Visiting);
        let rhs = &subs[&k];
        for &(v, _) in rhs.terms() {
            if subs.contains_key(&v.index()) {
                dfs(v.index(), subs, marks, flat);
            }
        }
        let mut out = LinearCombination::zero();
        for &(v, c) in rhs.terms() {
            if let Some(sub_lc) = flat.get(&v.index()) {
                for &(sv, sc) in sub_lc.terms() {
                    out.add_term(sv, c.mul(&sc));
                }
            } else {
                out.add_term(v, c);
            }
        }
        flat.insert(k, out.simplify());
        marks.insert(k, Mark::Done);
    }

    for k in &keys {
        dfs(*k, subs, &mut marks, &mut flat);
    }
    keys.into_iter()
        .map(|k| (k, flat.remove(&k).unwrap()))
        .collect()
}

#[test]
fn giant_cluster_greedy_fallback_and_cycles_pass_lean_soundness_validation() {
    // Cluster size 520 > CLUSTER_FALLBACK_THRESHOLD (500) forces `optimize_linear`
    // through the real greedy batch eliminator + Tarjan `resolve_cycles` +
    // `clean_constraints` path (zero unmodeled assumptions — checked directly by
    // Lean 4 `rawCheckOptSound` / `rawCheckOptSound_sound`).
    let num_pub = 1usize; // v1 public
    let n = 520usize;
    let mut pre: Vec<Constraint<Bn254Fr>> = Vec::with_capacity(n + 2);
    // Connected linear chain v2..=v(n+1) with an extra cycle-closing row so
    // the giant fallback path (`rows.len() > 500`) + Tarjan cycle resolution runs:
    pre.push(eq_c(lc_var::<Bn254Fr>(2), lc_var(1) + lc_const(1)));
    for k in 3..=(n + 1) {
        pre.push(eq_c(lc_var(k), lc_var(k - 1) + lc_const(1)));
    }
    // Extra linear row creating a cycle between v2, v(n), and v(n+1):
    //   2*v(n+1) - v(n) = v2 + n  (since v_k = v1 + k - 1 => 2(v1+n) - (v1+n-1) = v1+n+1 = v2+n)
    pre.push(eq_c(
        lc_var(n + 1) * FieldElement::from_u64(2) - lc_var(n),
        lc_var(2) + lc_const(n as u64),
    ));
    // Surviving quadratic constraint referencing endpoints of the giant cluster
    let free_var = n + 2;
    pre.push(mul_c(lc_var(n + 1), lc_var(free_var), lc_var(1)));

    let mut post = pre.clone();
    let (subs, stats) = optimize_linear(&mut post, num_pub);
    assert!(
        stats.variables_eliminated >= n,
        "giant fallback cluster must eliminate the linear chain (got {})",
        stats.variables_eliminated
    );
    assert_eq!(post.len(), 1, "only the quadratic survivor should remain");

    // The giant fallback leaves `subs` acyclic-chained (not one-hop flattened);
    // flattening verifies acyclicity of Rust's raw map and produces the canonical
    // reconstruction map whose soundness (`post -> pre`) Lean `opt-check` proves!
    let flat_subs = flatten_acyclic_subs(&subs);

    let mut script = format!("PRIME {BN254_P_DEC}\nOPT_SOUND bn254_giant_fallback_520 {num_pub}\n");
    for c in &pre {
        script.push_str("PRE ");
        script.push_str(&format_constraint(c));
        script.push('\n');
    }
    for (k, rhs) in &flat_subs {
        script.push_str(&format!("SUB {k} | {}\n", format_lc(rhs)));
    }
    for c in &post {
        script.push_str("POST ");
        script.push_str(&format_constraint(c));
        script.push('\n');
    }
    script.push_str("END\n");

    assert_opt_check_accepts(&script, 1);
}

/// Build a circuit that explicitly crosses `REVERT_ACTIVATION_MASS` (`> 2_000_000`)
/// inside a single giant fallback cluster (`> 500` linear rows), exercising:
/// 1. Pass-1 intermediate freeing (`!is_referenced`, `rem_parents == 0`),
/// 2. `REVERT_ACTIVATION_MASS` trigger and `is_terminal` pivot selection,
/// 3. Pass-2 `rebuild_for_revert` (`dirty` propagation, demand on freed non-leaf
///    intermediates, and `is_referenced && dirty` surviving nodes),
/// 4. Re-emission of `1 * (k - value) = 0` against `enforce_equal` (`k * 1 = rhs`)
///    and optional scaled linear / cyclic rows,
/// 5. `RawSubs::Dense` (`optimize_linear_and_compact_in_place`) bit-identity parity.
fn build_revert_mass_circuit(with_cycle_and_scale: bool) -> (ConstraintSystem<Bn254Fr>, usize) {
    let mut cs = ConstraintSystem::<Bn254Fr>::new();
    let num_pub_wires = 2_000usize;
    let pubs: Vec<Variable> = (0..num_pub_wires).map(|_| cs.alloc_input()).collect();
    let p0 = pubs[0];

    // Wide accumulator: x0 = sum_{j=0..2000} pubs[j]  (flat_len(x0) = 2000)
    let x0 = cs.alloc_witness();
    let mut sum_lc = LinearCombination::<Bn254Fr>::zero();
    for &pv in &pubs {
        sum_lc.add_term(pv, FieldElement::ONE);
    }
    cs.enforce_equal(LinearCombination::from_variable(x0), sum_lc);

    // Chain of 550 linear rows => single connected cluster of size 551 > 500.
    // Adding distinct multiples of p0 preserves flat_len == 2000 on every y_i
    // while keeping every pre constraint to just 3 terms.
    let chain_len = 550usize;
    let ys: Vec<Variable> = (0..chain_len).map(|_| cs.alloc_witness()).collect();
    if with_cycle_and_scale {
        // Scaled linear row: 2 * y0 = 2 * x0 + 4 * p0 (tests monic-linear key on revert)
        let mut lhs = LinearCombination::<Bn254Fr>::zero();
        lhs.add_term(ys[0], FieldElement::from_u64(2));
        let mut rhs = LinearCombination::<Bn254Fr>::zero();
        rhs.add_term(x0, FieldElement::from_u64(2));
        rhs.add_term(p0, FieldElement::from_u64(4));
        cs.enforce_equal(lhs, rhs);
    } else {
        let mut rhs = LinearCombination::from_variable(x0);
        rhs.add_term(p0, FieldElement::from_u64(2));
        cs.enforce_equal(LinearCombination::from_variable(ys[0]), rhs);
    }
    for i in 1..chain_len {
        let mut rhs = LinearCombination::from_variable(ys[i - 1]);
        rhs.add_term(p0, FieldElement::from_u64((i + 2) as u64));
        cs.enforce_equal(LinearCombination::from_variable(ys[i]), rhs);
    }

    if with_cycle_and_scale {
        // Extra dependent row coupling y_0, y_1, y_2 to exercise resolve_cycles
        // inside the >2M-mass giant cluster:
        // y_1 = y_0 + 3*p0, y_2 = y_1 + 4*p0 => 2*y_2 - y_1 = y_0 + 11*p0
        let mut lhs = LinearCombination::<Bn254Fr>::zero();
        lhs.add_term(ys[2], FieldElement::from_u64(2));
        lhs.add_term(ys[1], FieldElement::ONE.neg());
        let mut rhs = LinearCombination::from_variable(ys[0]);
        rhs.add_term(p0, FieldElement::from_u64(11));
        cs.enforce_equal(lhs, rhs);
    }

    let mut num_quad = 0usize;
    // Reference x0 in a quadratic survivor so node_uses[x0] >= 2 => x0 reverts
    // and marks downstream y_i dirty.
    let q_x = cs.alloc_witness();
    cs.enforce(
        LinearCombination::from_variable(x0),
        LinearCombination::from_variable(q_x),
        LinearCombination::from_variable(p0),
    );
    num_quad += 1;

    // Even y_{2k}: 2 quadratic survivors => node_uses = 3 => (3-1)*2000 = 4000 >= 512 => REVERTS.
    // Odd y_{2k+1} (k < 274): 0 quadratic survivors => node_uses = 1, !is_referenced
    //   => freed in Pass 1 and rebuilt in Pass 2 (`rebuild_for_revert`)!
    for k in 0..(chain_len / 2) {
        let y_even = ys[2 * k];
        for _ in 0..2 {
            let q = cs.alloc_witness();
            cs.enforce(
                LinearCombination::from_variable(y_even),
                LinearCombination::from_variable(q),
                LinearCombination::from_variable(p0),
            );
            num_quad += 1;
        }
    }

    // Final odd node y_{549}: 1 quadratic survivor => is_referenced && dirty, NOT reverted
    // => rebuilt in Pass 2 and substituted into its quadratic survivor!
    let q_last = cs.alloc_witness();
    cs.enforce(
        LinearCombination::from_variable(ys[chain_len - 1]),
        LinearCombination::from_variable(q_last),
        LinearCombination::from_variable(p0),
    );
    num_quad += 1;

    (cs, num_quad)
}

fn is_linear_constraint<F: FieldBackend>(c: &Constraint<F>) -> bool {
    let is_const = |lc: &LinearCombination<F>| {
        let t = lc.terms();
        t.is_empty() || (t.len() == 1 && t[0].0 == Variable::ONE)
    };
    is_const(&c.a) || is_const(&c.b)
}

struct PreWireStats {
    in_pre_linear: Vec<bool>,
    pre_quad_uses: Vec<u32>,
}

impl PreWireStats {
    fn from_constraints<F: FieldBackend>(num_vars: usize, constraints: &[Constraint<F>]) -> Self {
        let mut in_pre_linear = vec![false; num_vars];
        let mut pre_quad_uses = vec![0u32; num_vars];
        for c in constraints {
            if is_linear_constraint(c) {
                for &(v, _) in c.a.terms().iter().chain(c.b.terms()).chain(c.c.terms()) {
                    if v.index() < num_vars {
                        in_pre_linear[v.index()] = true;
                    }
                }
            } else {
                for &(v, _) in c.a.terms().iter().chain(c.b.terms()).chain(c.c.terms()) {
                    if v.index() < num_vars {
                        pre_quad_uses[v.index()] = pre_quad_uses[v.index()].saturating_add(1);
                    }
                }
            }
        }
        Self {
            in_pre_linear,
            pre_quad_uses,
        }
    }
}

/// Extract `POST_SUB k | rhs` bindings from reverted linear rows (`1 * row = 0`)
/// emitted by `flatten.rs` into `post`. Untrusted hint generator: Lean's
/// `fastBuildPostSubMap` mechanically verifies every binding against `post`.
fn extract_post_subs<F: FieldBackend>(
    num_pub: usize,
    pre_stats: &PreWireStats,
    post: &[Constraint<F>],
) -> Vec<(usize, LinearCombination<F>)> {
    let num_vars = pre_stats.in_pre_linear.len();
    let mut post_quad_uses = vec![0u32; num_vars];
    for c in post {
        if !is_linear_constraint(c) {
            for &(v, _) in c.a.terms().iter().chain(c.b.terms()).chain(c.c.terms()) {
                if v.index() < num_vars {
                    post_quad_uses[v.index()] = post_quad_uses[v.index()].saturating_add(1);
                }
            }
        }
    }

    let one = FieldElement::<F>::one();
    let mut used: HashSet<usize> = HashSet::new();
    let mut out = Vec::new();
    let mut prev_k = num_pub;

    for c in post {
        // Reverted rows from flatten.rs have the exact shape `1 * b = 0`.
        if !(c.a.terms().len() == 1
            && c.a.terms()[0] == (Variable::ONE, one)
            && c.c.terms().is_empty())
        {
            continue;
        }
        let terms = c.b.terms();
        let candidates: Vec<usize> = terms
            .iter()
            .filter_map(|&(v, coeff)| {
                let idx = v.index();
                (idx > num_pub
                    && coeff == one
                    && idx < num_vars
                    && pre_stats.in_pre_linear[idx]
                    && !used.contains(&idx))
                .then_some(idx)
            })
            .collect();
        if candidates.is_empty() {
            continue;
        }
        let pivot = if candidates.len() == 1 {
            candidates[0]
        } else {
            // Prefer a wire whose quadratic uses dropped (substituted out in Round 1),
            // and respect flatten.rs's ascending `revert` order (`idx > prev_k`).
            candidates
                .iter()
                .copied()
                .find(|&idx| idx > prev_k && post_quad_uses[idx] < pre_stats.pre_quad_uses[idx])
                .or_else(|| candidates.iter().copied().find(|&idx| idx > prev_k))
                .or_else(|| {
                    candidates
                        .iter()
                        .copied()
                        .find(|&idx| post_quad_uses[idx] < pre_stats.pre_quad_uses[idx])
                })
                .unwrap_or(candidates[0])
        };
        used.insert(pivot);
        if pivot > prev_k {
            prev_k = pivot;
        }
        let mut rhs = LinearCombination::zero();
        for &(v, coeff) in terms {
            if v.index() != pivot {
                rhs.add_term(v, coeff.neg());
            }
        }
        out.push((pivot, rhs.simplify()));
    }
    out
}

#[test]
fn revert_activation_mass_and_raw_subs_dense_pass_lean_validation() {
    let mut stream = OptCheckStream::spawn();
    if let Some(s) = stream.as_mut() {
        writeln!(s.writer(), "PRIME {BN254_P_DEC}").expect("write PRIME");
    }

    let mut total_cases = 0usize;
    for (name, with_cycle_and_scale) in [
        ("bn254_revert_mass_2m", false),
        ("bn254_revert_mass_2m_cycle_scaled", true),
    ] {
        let (mut cs, num_quad) = build_revert_mass_circuit(with_cycle_and_scale);
        let cs_pre = cs.clone();
        let num_pub = cs.num_pub_inputs();
        let pre_stats = PreWireStats::from_constraints(cs.num_variables(), cs.constraints());

        // Stream PRE directly before optimizing.
        if let Some(s) = stream.as_mut() {
            let w = s.writer();
            writeln!(w, "OPT_SOUND {name}_o1 {num_pub}").expect("write header");
            for c in cs.constraints() {
                w.write_all(b"PRE ").expect("write PRE");
                write_constraint(w, c);
                w.write_all(b"\n").expect("write nl");
            }
        }

        let (subs, _stats) = cs.optimize_linear();
        let post_len = cs.constraints().len();
        assert!(
            post_len > num_quad + 250,
            "{name}: expected REVERT_ACTIVATION_MASS (>2M) to revert >250 pivots into post, \
             got post_len={post_len} vs num_quad={num_quad}"
        );

        let flat_subs = flatten_acyclic_subs(&subs);
        let post_subs = extract_post_subs(num_pub, &pre_stats, cs.constraints());
        assert!(
            post_subs.len() > 250,
            "{name}: expected >250 reverted POST_SUB rows, got {}",
            post_subs.len()
        );
        if let Some(s) = stream.as_mut() {
            let w = s.writer();
            for (k, rhs) in &flat_subs {
                write!(w, "SUB {k} | ").expect("write SUB");
                write_lc(w, rhs);
                w.write_all(b"\n").expect("write nl");
            }
            for c in cs.constraints() {
                w.write_all(b"POST ").expect("write POST");
                write_constraint(w, c);
                w.write_all(b"\n").expect("write nl");
            }
            for (k, rhs) in &post_subs {
                write!(w, "POST_SUB {k} | ").expect("write POST_SUB");
                write_lc(w, rhs);
                w.write_all(b"\n").expect("write nl");
            }
            writeln!(w, "END").expect("write END");
        }
        total_cases += 1;

        // Compact and assert bit-identity with RawSubs::Dense (`optimize_linear_and_compact_in_place`).
        let (compacted, gather) = cs.compact_referenced();
        assert_drop_subs_parity(name, &cs_pre, &compacted, &gather);

        if let Some(s) = stream.as_mut() {
            let w = s.writer();
            writeln!(w, "COMPACT {name}_compact {num_pub}").expect("write COMPACT");
            for c in cs.constraints() {
                w.write_all(b"PRE ").expect("write PRE");
                write_constraint(w, c);
                w.write_all(b"\n").expect("write nl");
            }
            for c in compacted.constraints() {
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
        total_cases += 1;
    }

    if let Some(s) = stream {
        s.finish_and_assert_accepts(total_cases);
    }
}

#[test]
fn tampered_optimizer_certificates_are_rejected_by_lean() {
    // Base valid BN254 case: num_pub = 1 (v1 public), v2 = v1 + 3, v2 * v3 = v1.
    // Valid O1 eliminates v2 -> v1 + 3 and leaves (v1 + 3) * v3 = v1.

    // T1: Dropped non-trivial constraint from post (UNSOUND!)
    assert_opt_check_rejects(
        "dropped_nontrivial_constraint",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t1_dropped 1\n\
             PRE 2:1 | 0:1 | 1:1 0:3\n\
             PRE 2:1 | 3:1 | 1:1\n\
             SUB 2 | 1:1 0:3\n\
             END\n"
        ),
    );

    // T2: Public wire (v1 <= num_pub=1) eliminated in subs (UNSOUND!)
    assert_opt_check_rejects(
        "eliminated_public_wire",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t2_pub_elim 1\n\
             PRE 1:1 | 0:1 | 2:1\n\
             SUB 1 | 2:1\n\
             END\n"
        ),
    );

    // T3: Cyclic / non-canonical substitution map (UNSOUND!)
    assert_opt_check_rejects(
        "cyclic_substitution_map",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t3_cyclic_subs 1\n\
             PRE 2:1 | 0:1 | 3:1\n\
             PRE 3:1 | 0:1 | 2:1\n\
             SUB 2 | 3:1\n\
             SUB 3 | 2:1\n\
             END\n"
        ),
    );

    // T4: Dangling eliminated wire left in post (UNSOUND!)
    assert_opt_check_rejects(
        "dangling_eliminated_wire",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t4_dangling 1\n\
             PRE 2:1 | 0:1 | 1:1\n\
             PRE 2:1 | 3:1 | 1:1\n\
             SUB 2 | 1:1\n\
             POST 2:1 | 3:1 | 1:1\n\
             END\n"
        ),
    );

    // T5: Corrupted coefficient (sign/value flip) in subs (UNSOUND!)
    assert_opt_check_rejects(
        "corrupted_sub_coeff",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t5_bad_coeff 1\n\
             PRE 2:1 | 0:1 | 1:1 0:3\n\
             PRE 2:1 | 3:1 | 1:1\n\
             SUB 2 | 1:1 0:4\n\
             POST 1:1 0:4 | 3:1 | 1:1\n\
             END\n"
        ),
    );

    // T6: Spurious extra constraint inserted into post (INCOMPLETE!)
    assert_opt_check_rejects(
        "spurious_extra_constraint",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_CERT t6_spurious 1\n\
             PRE 2:1 | 0:1 | 1:1\n\
             PRE 2:1 | 3:1 | 1:1\n\
             SUB 2 | 1:1\n\
             POST 1:1 | 3:1 | 1:1\n\
             POST 3:1 | 0:1 | 0:7\n\
             PREHINTS - 0\n\
             STEP_POLY 0:1 | 2:1 1:21888242871839275222246405745257275088548364400416034343698204186575808495616 | 0:1 | 0\n\
             SUBIDXS 2\n\
             POSTHINTS 1 1\n\
             END\n"
        ),
    );

    // T7: Forged STEP_POLY claiming a bogus O2 deduced linear constraint (INCOMPLETE!)
    assert_opt_check_rejects(
        "forged_o2_poly_step",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_CERT t7_bogus_o2 1\n\
             PRE 2:1 | 3:1 | 1:1\n\
             POST 2:1 | 3:1 | 1:1\n\
             PREHINTS 0\n\
             STEP_POLY 0:1 | 2:1 | 0:1 | 0:5\n\
             SUBIDXS EMPTY\n\
             POSTHINTS 0\n\
             END\n"
        ),
    );

    // T8: Compaction remap colliding two distinct wires onto the same index (UNSOUND!)
    assert_opt_check_rejects(
        "compact_colliding_wires",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             COMPACT t8_collide 1\n\
             PRE 2:1 | 3:1 | 1:1\n\
             POST 2:1 | 2:1 | 1:1\n\
             REMAP 0:0 1:1 2:2 3:2\n\
             END\n"
        ),
    );

    // T9: Compaction remap shifting a public wire (v1 -> v2) (UNSOUND!)
    assert_opt_check_rejects(
        "compact_shifted_public_wire",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             COMPACT t9_shift_pub 1\n\
             PRE 1:1 | 3:1 | 0:1\n\
             POST 2:1 | 3:1 | 0:1\n\
             REMAP 0:0 1:2 3:3\n\
             END\n"
        ),
    );

    // T10: Reverted linear row with flipped sign (k - rhs mutated to k + rhs) (UNSOUND!)
    assert_opt_check_rejects(
        "tampered_reverted_linear_sign",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t10_bad_revert_sign 1\n\
             PRE 2:1 | 0:1 | 1:1 0:3\n\
             PRE 2:1 | 3:1 | 1:1\n\
             POST 0:1 | 2:1 1:1 0:3 | 0\n\
             POST 2:1 | 3:1 | 1:1\n\
             END\n"
        ),
    );

    // T11: Reverted wire omitted from SUB AND its defining row dropped from POST (UNSOUND!)
    assert_opt_check_rejects(
        "dropped_reverted_linear_row",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t11_dropped_revert_row 1\n\
             PRE 2:1 | 0:1 | 1:1 0:3\n\
             PRE 2:1 | 3:1 | 1:1\n\
             POST 2:1 | 3:1 | 1:1\n\
             END\n"
        ),
    );

    // T12: Forged post-side STEP_POLY inside OPT_SOUND claiming bogus equation (UNSOUND!)
    assert_opt_check_rejects(
        "forged_opt_sound_post_step",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t12_bogus_post_step 1\n\
             PRE 2:1 | 0:1 | 0:7\n\
             POST 2:1 | 3:1 | 1:1\n\
             STEP_POLY 0:1 | 2:1 | 0:1 | 0:7\n\
             END\n"
        ),
    );

    // T13: Forged POST_SUB not backed by any linear constraint in POST (UNSOUND!)
    assert_opt_check_rejects(
        "forged_post_sub_not_in_post",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t13_bogus_post_sub 1\n\
             PRE 2:1 | 3:1 | 1:1\n\
             POST 1:1 0:3 | 3:1 | 1:1\n\
             POST_SUB 2 | 1:1 0:3\n\
             END\n"
        ),
    );

    // T14: Forged POST_SUB_FROM claiming a wrong RHS from a real POST linear row (UNSOUND!)
    assert_opt_check_rejects(
        "forged_post_sub_from_wrong_rhs",
        &format!(
            "PRIME {BN254_P_DEC}\n\
             OPT_SOUND t14_bogus_post_sub_from 1\n\
             PRE 2:1 | 0:1 | 1:1 0:3\n\
             PRE 4:1 | 0:1 | 2:1 0:5\n\
             POST 0:1 | 2:1 1:21888242871839275222246405745257275088548364400416034343698204186575808495616 0:21888242871839275222246405745257275088548364400416034343698204186575808495614 | 0\n\
             POST 0:1 | 4:1 2:21888242871839275222246405745257275088548364400416034343698204186575808495616 0:21888242871839275222246405745257275088548364400416034343698204186575808495612 | 0\n\
             POST_SUB 2 | 1:1 0:3\n\
             POST_SUB_FROM 1 4 | 1:1 0:9\n\
             END\n"
        ),
    );
}
