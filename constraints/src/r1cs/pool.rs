//! Segmented Structure-of-Arrays (SoA) CSR storage for R1CS constraints.
//!
//! Replaces `Vec<Constraint<F>>` (72 B/row + per-LC `Vec<(Variable, F)>` heap
//! allocations of 48 B+ in jemalloc and multi-hundred-MB doubling spikes) with:
//! - `ArmRef(u32)` (`4 B/arm` = `12 B/row`): encodes `Zero` and `1 * var`
//!   (including `1 * Variable::ONE`) in **0 arena bytes**.
//! - Segmented SoA term arena (`Vec<u32>` + `Vec<FieldElement<F>>` = exact
//!   `36 B/term`, vs `40 B` AoS + jemalloc bin rounding) with bounded segment
//!   sizes (zero global doubling spikes).
//! - Optional linear/non-linear split at emission so linear constraints live in
//!   their own compact pool and are dropped as soon as O1 solves them, before
//!   flattening expands the surviving non-linear rows.

use std::io::{self, Write};

use memory::{FieldBackend, FieldElement};
use rayon::prelude::*;

use super::{Constraint, ConstraintError, LinearCombination, Variable};

/// Rows per row-segment (`262,144` rows × `12 B` = `3 MiB` max per segment).
const ROW_SEG_SHIFT: usize = 18;
const ROW_SEG_LEN: usize = 1 << ROW_SEG_SHIFT;
const ROW_SEG_MASK: usize = ROW_SEG_LEN - 1;

/// Terms per SoA term-segment (`1,048,576` terms × `(4 + 32) B` = `36 MiB` max).
const TERM_SEG_SHIFT: usize = 20;
const TERM_SEG_LEN: usize = 1 << TERM_SEG_SHIFT;
const TERM_SEG_MASK: usize = TERM_SEG_LEN - 1;

const PAYLOAD_MASK: u32 = (1u32 << 30) - 1;
const TAG_SHIFT: u32 = 30;
const TAG_ZERO: u32 = 0;
const TAG_UNIT: u32 = 1;
const TAG_SINGLE: u32 = 2;
const TAG_SPAN: u32 = 3;

const PARALLEL_VERIFY_THRESHOLD: usize = 4096;
const PARALLEL_R1CS_EXPORT_THRESHOLD: usize = 4096;
const R1CS_EXPORT_SUPER_BATCH: usize = 131_072;
const R1CS_EXPORT_CHUNK: usize = 2048;

/// Compact 4-byte handle for one linear-combination arm (`A`, `B`, or `C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct ArmRef(u32);

impl ArmRef {
    pub const ZERO: Self = Self(TAG_ZERO << TAG_SHIFT);
    pub const UNIT_ONE: Self = Self(TAG_UNIT << TAG_SHIFT);

    #[inline]
    pub fn unit_var(var: u32) -> Self {
        assert!(var <= PAYLOAD_MASK, "variable index exceeded 2^30");
        Self((TAG_UNIT << TAG_SHIFT) | var)
    }

    #[inline]
    fn single_idx(idx: u32) -> Self {
        assert!(idx <= PAYLOAD_MASK, "term index exceeded 2^30");
        Self((TAG_SINGLE << TAG_SHIFT) | idx)
    }

    #[inline]
    fn span_idx(idx: u32) -> Self {
        assert!(idx <= PAYLOAD_MASK, "span index exceeded 2^30");
        Self((TAG_SPAN << TAG_SHIFT) | idx)
    }

    #[inline]
    pub fn tag(self) -> u32 {
        self.0 >> TAG_SHIFT
    }

    #[inline]
    pub fn payload(self) -> u32 {
        self.0 & PAYLOAD_MASK
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        self.tag() == TAG_ZERO
    }
}

/// Segmented SoA CSR pool of R1CS constraints.
#[derive(Clone)]
pub struct ConstraintPool<F: FieldBackend> {
    rows: Vec<Vec<[ArmRef; 3]>>,
    row_len: usize,
    spans: Vec<(u32, u32)>,
    var_ids: Vec<Vec<u32>>,
    coeffs: Vec<Vec<FieldElement<F>>>,
    term_len: usize,
}

impl<F: FieldBackend> Default for ConstraintPool<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: FieldBackend> ConstraintPool<F> {
    pub fn new() -> Self {
        Self {
            rows: Vec::new(),
            row_len: 0,
            spans: Vec::new(),
            var_ids: Vec::new(),
            coeffs: Vec::new(),
            term_len: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.row_len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.row_len == 0
    }

    #[inline]
    pub fn num_terms_stored(&self) -> usize {
        self.term_len
    }

    #[inline]
    fn push_term(&mut self, var: u32, coeff: FieldElement<F>) -> u32 {
        let idx = self.term_len;
        assert!(
            idx <= PAYLOAD_MASK as usize,
            "ConstraintPool term arena exceeded 2^30 terms"
        );
        let seg = idx >> TERM_SEG_SHIFT;
        if seg == self.var_ids.len() {
            // Start with a modest first segment so small circuits don't pay 36 MiB;
            // grow up to TERM_SEG_LEN on subsequent segments with zero doubling spikes.
            let cap = if seg == 0 { 1024 } else { TERM_SEG_LEN };
            self.var_ids.push(Vec::with_capacity(cap));
            self.coeffs.push(Vec::with_capacity(cap));
        }
        self.var_ids[seg].push(var);
        self.coeffs[seg].push(coeff);
        self.term_len = idx + 1;
        idx as u32
    }

    #[inline]
    fn push_simplified_terms(&mut self, terms: &[(Variable, FieldElement<F>)]) -> ArmRef {
        match terms {
            [] => ArmRef::ZERO,
            [(var, coeff)] => {
                if coeff.is_zero() {
                    return ArmRef::ZERO;
                }
                let v = u32::try_from(var.index()).expect("variable index exceeded u32");
                if *coeff == FieldElement::<F>::one() {
                    ArmRef::unit_var(v)
                } else {
                    let idx = self.push_term(v, *coeff);
                    ArmRef::single_idx(idx)
                }
            }
            many => {
                let start = self.term_len as u32;
                let len = u32::try_from(many.len()).expect("LC term count exceeded u32");
                for (var, coeff) in many {
                    let v = u32::try_from(var.index()).expect("variable index exceeded u32");
                    self.push_term(v, *coeff);
                }
                let span_idx = self.spans.len();
                assert!(
                    span_idx <= PAYLOAD_MASK as usize,
                    "ConstraintPool span table exceeded 2^30 spans"
                );
                self.spans.push((start, len));
                ArmRef::span_idx(span_idx as u32)
            }
        }
    }

    #[inline]
    pub fn push_lc(&mut self, lc: &LinearCombination<F>) -> ArmRef {
        if lc.is_simplified() {
            self.push_simplified_terms(lc.terms())
        } else {
            let simplified = lc.simplify();
            self.push_simplified_terms(simplified.terms())
        }
    }

    #[inline]
    fn push_row(&mut self, row: [ArmRef; 3]) {
        let idx = self.row_len;
        let seg = idx >> ROW_SEG_SHIFT;
        if seg == self.rows.len() {
            let cap = if seg == 0 { 256 } else { ROW_SEG_LEN };
            self.rows.push(Vec::with_capacity(cap));
        }
        self.rows[seg].push(row);
        self.row_len = idx + 1;
    }

    #[inline]
    pub fn push_constraint_arms(&mut self, a: ArmRef, b: ArmRef, c: ArmRef) {
        self.push_row([a, b, c]);
    }

    /// Push a general constraint `a * b = c`.
    #[inline]
    pub fn push_constraint(
        &mut self,
        a: &LinearCombination<F>,
        b: &LinearCombination<F>,
        c: &LinearCombination<F>,
    ) {
        let ra = self.push_lc(a);
        let rb = self.push_lc(b);
        let rc = self.push_lc(c);
        self.push_row([ra, rb, rc]);
    }

    /// Push a linear equality `x * 1 = y` without constructing a temporary
    /// `LinearCombination::from_variable(Variable::ONE)` heap allocation.
    #[inline]
    pub fn push_equal(&mut self, x: &LinearCombination<F>, y: &LinearCombination<F>) {
        let ra = self.push_lc(x);
        let rc = self.push_lc(y);
        self.push_row([ra, ArmRef::UNIT_ONE, rc]);
    }

    #[inline]
    pub fn row_arms(&self, idx: usize) -> [ArmRef; 3] {
        self.rows[idx >> ROW_SEG_SHIFT][idx & ROW_SEG_MASK]
    }

    #[inline]
    pub fn term_at(&self, idx: usize) -> (u32, FieldElement<F>) {
        let seg = idx >> TERM_SEG_SHIFT;
        let off = idx & TERM_SEG_MASK;
        (self.var_ids[seg][off], self.coeffs[seg][off])
    }

    #[inline]
    pub fn arm_len(&self, arm: ArmRef) -> usize {
        match arm.tag() {
            TAG_ZERO => 0,
            TAG_UNIT | TAG_SINGLE => 1,
            TAG_SPAN => self.spans[arm.payload() as usize].1 as usize,
            _ => unreachable!(),
        }
    }

    /// Iterate over every `(var_index, coeff)` term of `arm` with zero heap
    /// allocation. Uses contiguous slice fast-path whenever a span fits inside
    /// a single term segment.
    #[inline]
    pub fn for_each_arm_term(&self, arm: ArmRef, mut f: impl FnMut(usize, FieldElement<F>)) {
        match arm.tag() {
            TAG_ZERO => {}
            TAG_UNIT => {
                f(arm.payload() as usize, FieldElement::<F>::one());
            }
            TAG_SINGLE => {
                let (v, c) = self.term_at(arm.payload() as usize);
                f(v as usize, c);
            }
            TAG_SPAN => {
                let (start, len) = self.spans[arm.payload() as usize];
                let start = start as usize;
                let len = len as usize;
                let end = start + len;
                let seg_s = start >> TERM_SEG_SHIFT;
                let seg_e = (end - 1) >> TERM_SEG_SHIFT;
                if seg_s == seg_e {
                    let off = start & TERM_SEG_MASK;
                    let vs = &self.var_ids[seg_s][off..off + len];
                    let cs = &self.coeffs[seg_s][off..off + len];
                    for (&v, &c) in vs.iter().zip(cs.iter()) {
                        f(v as usize, c);
                    }
                } else {
                    for k in start..end {
                        let (v, c) = self.term_at(k);
                        f(v as usize, c);
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    /// Visit only the variable indices of `arm` (skips reading `coeffs` for
    /// spans and single terms!).
    #[inline]
    pub fn for_each_arm_var(&self, arm: ArmRef, mut f: impl FnMut(usize)) {
        match arm.tag() {
            TAG_ZERO => {}
            TAG_UNIT => f(arm.payload() as usize),
            TAG_SINGLE => {
                let idx = arm.payload() as usize;
                f(self.var_ids[idx >> TERM_SEG_SHIFT][idx & TERM_SEG_MASK] as usize);
            }
            TAG_SPAN => {
                let (start, len) = self.spans[arm.payload() as usize];
                let start = start as usize;
                let len = len as usize;
                let end = start + len;
                let seg_s = start >> TERM_SEG_SHIFT;
                let seg_e = (end - 1) >> TERM_SEG_SHIFT;
                if seg_s == seg_e {
                    let off = start & TERM_SEG_MASK;
                    for &v in &self.var_ids[seg_s][off..off + len] {
                        f(v as usize);
                    }
                } else {
                    for k in start..end {
                        f(self.var_ids[k >> TERM_SEG_SHIFT][k & TERM_SEG_MASK] as usize);
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    /// True if `arm` contains only `Variable::ONE` (or zero terms), matching
    /// `LinearCombination::is_constant`.
    #[inline]
    pub fn arm_is_constant(&self, arm: ArmRef) -> bool {
        match arm.tag() {
            TAG_ZERO => true,
            TAG_UNIT => arm.payload() == 0,
            TAG_SINGLE => {
                let idx = arm.payload() as usize;
                self.var_ids[idx >> TERM_SEG_SHIFT][idx & TERM_SEG_MASK] == 0
            }
            TAG_SPAN => {
                let (start, len) = self.spans[arm.payload() as usize];
                let start = start as usize;
                let len = len as usize;
                let end = start + len;
                let seg_s = start >> TERM_SEG_SHIFT;
                let seg_e = (end - 1) >> TERM_SEG_SHIFT;
                if seg_s == seg_e {
                    let off = start & TERM_SEG_MASK;
                    self.var_ids[seg_s][off..off + len].iter().all(|&v| v == 0)
                } else {
                    (start..end).all(|k| self.var_ids[k >> TERM_SEG_SHIFT][k & TERM_SEG_MASK] == 0)
                }
            }
            _ => unreachable!(),
        }
    }

    /// True if the row at `idx` has linear shape (`A` is constant or `B` is
    /// constant), matching `r1cs_optimize::predicates::is_linear_shape`.
    #[inline]
    pub fn is_row_linear(&self, idx: usize) -> bool {
        let [a, b, _] = self.row_arms(idx);
        self.arm_is_constant(a) || self.arm_is_constant(b)
    }

    #[inline]
    pub fn arm_to_lc(&self, arm: ArmRef) -> LinearCombination<F> {
        match arm.tag() {
            TAG_ZERO => LinearCombination::zero(),
            TAG_UNIT => LinearCombination::from_variable(Variable(arm.payload() as usize)),
            TAG_SINGLE => {
                let (v, c) = self.term_at(arm.payload() as usize);
                LinearCombination::from_terms(vec![(Variable(v as usize), c)])
            }
            TAG_SPAN => {
                let (_start, len) = self.spans[arm.payload() as usize];
                let mut terms = Vec::with_capacity(len as usize);
                self.for_each_arm_term(arm, |v, c| terms.push((Variable(v), c)));
                LinearCombination::from_terms(terms)
            }
            _ => unreachable!(),
        }
    }

    #[inline]
    pub fn row_to_constraint(&self, idx: usize) -> Constraint<F> {
        let [a, b, c] = self.row_arms(idx);
        Constraint {
            a: self.arm_to_lc(a),
            b: self.arm_to_lc(b),
            c: self.arm_to_lc(c),
        }
    }

    /// Materialize every row into a `Vec<Constraint<F>>` (for cold/legacy paths).
    pub fn to_constraints_vec(&self) -> Vec<Constraint<F>> {
        let mut out = Vec::with_capacity(self.row_len);
        for i in 0..self.row_len {
            out.push(self.row_to_constraint(i));
        }
        out
    }

    /// Evaluate one arm against `witness` with zero heap allocation.
    #[inline]
    pub fn eval_arm(&self, arm: ArmRef, witness: &[FieldElement<F>]) -> FieldElement<F> {
        match arm.tag() {
            TAG_ZERO => FieldElement::<F>::zero(),
            TAG_UNIT => witness[arm.payload() as usize],
            TAG_SINGLE => {
                let (v, c) = self.term_at(arm.payload() as usize);
                c.mul(&witness[v as usize])
            }
            TAG_SPAN => {
                let (start, len) = self.spans[arm.payload() as usize];
                let start = start as usize;
                let len = len as usize;
                let end = start + len;
                let seg_s = start >> TERM_SEG_SHIFT;
                let seg_e = (end - 1) >> TERM_SEG_SHIFT;
                let mut acc = FieldElement::<F>::zero();
                if seg_s == seg_e {
                    let off = start & TERM_SEG_MASK;
                    let vs = &self.var_ids[seg_s][off..off + len];
                    let cs = &self.coeffs[seg_s][off..off + len];
                    for (&v, &c) in vs.iter().zip(cs.iter()) {
                        acc = acc.add(&c.mul(&witness[v as usize]));
                    }
                } else {
                    for k in start..end {
                        let (v, c) = self.term_at(k);
                        acc = acc.add(&c.mul(&witness[v as usize]));
                    }
                }
                acc
            }
            _ => unreachable!(),
        }
    }

    /// Verify every constraint in this pool against `witness` (parallel on
    /// large systems, reporting the smallest failing index deterministically).
    pub fn verify(
        &self,
        witness: &[FieldElement<F>],
        index_offset: usize,
    ) -> Result<(), ConstraintError> {
        if self.row_len >= PARALLEL_VERIFY_THRESHOLD && rayon::current_num_threads() > 1 {
            let first_bad = (0..self.row_len)
                .into_par_iter()
                .chunks(2048)
                .filter_map(|chunk| {
                    for idx in chunk {
                        let [a, b, c] = self.row_arms(idx);
                        let va = self.eval_arm(a, witness);
                        let vb = self.eval_arm(b, witness);
                        let vc = self.eval_arm(c, witness);
                        if va.mul(&vb) != vc {
                            return Some(index_offset + idx);
                        }
                    }
                    None
                })
                .min();
            if let Some(i) = first_bad {
                return Err(ConstraintError::ConstraintUnsatisfied(i));
            }
        } else {
            for idx in 0..self.row_len {
                let [a, b, c] = self.row_arms(idx);
                let va = self.eval_arm(a, witness);
                let vb = self.eval_arm(b, witness);
                let vc = self.eval_arm(c, witness);
                if va.mul(&vb) != vc {
                    return Err(ConstraintError::ConstraintUnsatisfied(index_offset + idx));
                }
            }
        }
        Ok(())
    }

    /// Mark all referenced variable indices into `keep`.
    pub fn mark_referenced_vars(&self, keep: &mut [bool]) {
        for seg in &self.rows {
            for &[a, b, c] in seg {
                for arm in [a, b, c] {
                    if arm.tag() == TAG_UNIT {
                        keep[arm.payload() as usize] = true;
                    }
                }
            }
        }
        for seg in &self.var_ids {
            for &v in seg {
                keep[v as usize] = true;
            }
        }
    }

    /// Remap all stored variable indices in place using `old_to_new`.
    pub fn remap_vars_in_place(&mut self, old_to_new: &[usize]) {
        for seg in &mut self.rows {
            for row in seg.iter_mut() {
                for arm in row.iter_mut() {
                    if arm.tag() == TAG_UNIT {
                        let new_v = old_to_new[arm.payload() as usize];
                        *arm = ArmRef::unit_var(new_v as u32);
                    }
                }
            }
        }
        for seg in &mut self.var_ids {
            for v in seg.iter_mut() {
                *v = old_to_new[*v as usize] as u32;
            }
        }
    }

    /// Format one arm into iden3 `.r1cs` binary wire format (identical to
    /// `export::write_lc`).
    fn format_arm_r1cs(&self, buf: &mut Vec<u8>, arm: ArmRef) {
        let n = self.arm_len(arm) as u32;
        buf.extend_from_slice(&n.to_le_bytes());
        self.for_each_arm_term(arm, |v, c| {
            buf.extend_from_slice(&(v as u32).to_le_bytes());
            buf.extend_from_slice(&c.to_le_bytes()[..F::BYTE_SIZE]);
        });
    }

    /// Stream this pool's constraints in iden3 `.r1cs` Section 2 binary format,
    /// producing bytes identical to `export::write_r1cs_to_file`.
    pub fn write_r1cs_section2<W: Write>(&self, w: &mut W) -> io::Result<u64> {
        let mut written = 0u64;
        if self.row_len >= PARALLEL_R1CS_EXPORT_THRESHOLD && rayon::current_num_threads() > 1 {
            let mut batch_start = 0usize;
            while batch_start < self.row_len {
                let batch_end = (batch_start + R1CS_EXPORT_SUPER_BATCH).min(self.row_len);
                let num_chunks = (batch_end - batch_start).div_ceil(R1CS_EXPORT_CHUNK);
                let chunk_bufs: Vec<Vec<u8>> = (0..num_chunks)
                    .into_par_iter()
                    .map(|c_idx| {
                        let s = batch_start + c_idx * R1CS_EXPORT_CHUNK;
                        let e = (s + R1CS_EXPORT_CHUNK).min(batch_end);
                        let mut buf = Vec::with_capacity((e - s) * 256);
                        for idx in s..e {
                            let [a, b, c] = self.row_arms(idx);
                            self.format_arm_r1cs(&mut buf, a);
                            self.format_arm_r1cs(&mut buf, b);
                            self.format_arm_r1cs(&mut buf, c);
                        }
                        buf
                    })
                    .collect();
                for buf in chunk_bufs {
                    w.write_all(&buf)?;
                    written += buf.len() as u64;
                }
                batch_start = batch_end;
            }
        } else {
            let mut buf = Vec::with_capacity(4096);
            for idx in 0..self.row_len {
                buf.clear();
                let [a, b, c] = self.row_arms(idx);
                self.format_arm_r1cs(&mut buf, a);
                self.format_arm_r1cs(&mut buf, b);
                self.format_arm_r1cs(&mut buf, c);
                w.write_all(&buf)?;
                written += buf.len() as u64;
            }
        }
        Ok(written)
    }

    /// Append this pool's constraints in iden3 `.r1cs` Section 2 binary format
    /// into an in-memory buffer.
    pub fn append_r1cs_section2(&self, buf: &mut Vec<u8>) {
        for idx in 0..self.row_len {
            let [a, b, c] = self.row_arms(idx);
            self.format_arm_r1cs(buf, a);
            self.format_arm_r1cs(buf, b);
            self.format_arm_r1cs(buf, c);
        }
    }

    /// Shrink unused tail capacity in the last segment and `spans`.
    pub fn shrink_to_fit(&mut self) {
        if let Some(last) = self.rows.last_mut() {
            last.shrink_to_fit();
        }
        self.rows.shrink_to_fit();
        self.spans.shrink_to_fit();
        if let Some(last) = self.var_ids.last_mut() {
            last.shrink_to_fit();
        }
        self.var_ids.shrink_to_fit();
        if let Some(last) = self.coeffs.last_mut() {
            last.shrink_to_fit();
        }
        self.coeffs.shrink_to_fit();
    }
}

/// Linear / non-linear split storage enabled on the optimized R1CS paths
/// (`ConstraintSystem::enable_compact_pool`).
#[derive(Clone)]
pub struct SplitPool<F: FieldBackend> {
    pub nonlinear: ConstraintPool<F>,
    pub linear: ConstraintPool<F>,
}

impl<F: FieldBackend> SplitPool<F> {
    pub fn new() -> Self {
        Self {
            nonlinear: ConstraintPool::new(),
            linear: ConstraintPool::new(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.nonlinear.len() + self.linear.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nonlinear.is_empty() && self.linear.is_empty()
    }
}

impl<F: FieldBackend> Default for SplitPool<F> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use crate::export::write_r1cs;
    use crate::r1cs::{ConstraintSystem, LinearCombination};
    use memory::field::PrimeId;
    use memory::{Bn254Fr, FieldElement};

    fn build_sample_system(
        use_pool: bool,
    ) -> (ConstraintSystem<Bn254Fr>, Vec<FieldElement<Bn254Fr>>) {
        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        if use_pool {
            cs.enable_compact_pool();
        }
        let pub_out = cs.alloc_input();
        let x = cs.alloc_witness();
        let y = cs.alloc_witness();
        let z = cs.alloc_witness();
        let alias = cs.alloc_witness();
        let t1 = cs.alloc_witness();
        let t2 = cs.alloc_witness();

        // Linear alias + linear sum + non-linear mul + zero-rhs boolean check
        cs.enforce_equal(
            LinearCombination::from_variable(alias),
            LinearCombination::from_variable(x),
        );
        // x * (x - 1) = 0
        let mut x_minus_1 = LinearCombination::from_variable(alias);
        x_minus_1.add_term(
            crate::r1cs::Variable::ONE,
            FieldElement::<Bn254Fr>::one().neg(),
        );
        cs.enforce(
            LinearCombination::from_variable(alias),
            x_minus_1,
            LinearCombination::zero(),
        );
        // t1 = y * z
        cs.enforce(
            LinearCombination::from_variable(y),
            LinearCombination::from_variable(z),
            LinearCombination::from_variable(t1),
        );
        // t2 = t1 + alias (linear)
        let mut sum = LinearCombination::from_variable(t1);
        sum.add_term(alias, FieldElement::<Bn254Fr>::one());
        cs.enforce_equal(LinearCombination::from_variable(t2), sum);
        // pub_out = t2 * y
        cs.enforce(
            LinearCombination::from_variable(t2),
            LinearCombination::from_variable(y),
            LinearCombination::from_variable(pub_out),
        );

        let w = vec![
            FieldElement::<Bn254Fr>::one(),
            FieldElement::<Bn254Fr>::from_u64(45), // pub_out = (3*4 + 1) * 3 = 39? wait: 3*(3*4+1)=39
            FieldElement::<Bn254Fr>::from_u64(1),  // x = 1
            FieldElement::<Bn254Fr>::from_u64(3),  // y = 3
            FieldElement::<Bn254Fr>::from_u64(4),  // z = 4
            FieldElement::<Bn254Fr>::from_u64(1),  // alias = 1
            FieldElement::<Bn254Fr>::from_u64(12), // t1 = 12
            FieldElement::<Bn254Fr>::from_u64(13), // t2 = 13
        ];
        let mut w = w;
        w[1] = FieldElement::<Bn254Fr>::from_u64(39);
        (cs, w)
    }

    #[test]
    fn compact_pool_matches_legacy_vec_bit_for_bit_across_o1_compact_verify_and_export() {
        let (mut cs_vec, w_vec) = build_sample_system(false);
        let (mut cs_pool, w_pool) = build_sample_system(true);

        cs_vec.verify(&w_vec).expect("vec pre-O1 verify");
        cs_pool.verify(&w_pool).expect("pool pre-O1 verify");

        let (gather_vec, stats_vec) = cs_vec.optimize_linear_and_compact_in_place();
        let (gather_pool, stats_pool) = cs_pool.optimize_linear_and_compact_in_place();

        assert_eq!(gather_vec, gather_pool);
        assert_eq!(stats_vec.constraints_after, stats_pool.constraints_after);
        assert_eq!(
            stats_vec.variables_eliminated,
            stats_pool.variables_eliminated
        );

        let cw_vec: Vec<_> = gather_vec.iter().map(|&i| w_vec[i]).collect();
        let cw_pool: Vec<_> = gather_pool.iter().map(|&i| w_pool[i]).collect();
        assert_eq!(cw_vec, cw_pool);

        cs_vec.verify(&cw_vec).expect("vec post-O1 verify");
        cs_pool.verify(&cw_pool).expect("pool post-O1 verify");

        // Forged witness must fail on both.
        let mut forged = cw_pool.clone();
        forged[1] = FieldElement::<Bn254Fr>::from_u64(40);
        assert!(cs_vec.verify(&forged).is_err());
        assert!(cs_pool.verify(&forged).is_err());

        // Serialized `.r1cs` binary must be byte-for-byte identical.
        let bytes_vec = write_r1cs(&cs_vec, PrimeId::Bn254);
        let bytes_pool = write_r1cs(&cs_pool, PrimeId::Bn254);
        assert_eq!(bytes_vec, bytes_pool);
    }
}
