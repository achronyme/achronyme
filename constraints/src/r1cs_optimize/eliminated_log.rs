//! Prover-side verification of eliminated linear equations.
//!
//! O1 linear elimination solves a linear constraint for one wire
//! (`x = lc`), substitutes `lc` for `x` everywhere and drops the row. The
//! reduced system is equisatisfiable, so a verifier is not fooled, but a
//! prover that only checks the reduced system never tests the concrete
//! value it holds for `x`: a witness violating `x = lc` still "verifies".
//!
//! Two checks close that gap:
//!
//! - [`verify_substitution_map`] checks a retained [`SubstitutionMap`]
//!   against a full-width witness.
//! - [`EliminatedLinearLog`] records every solved equation of every O1 round
//!   in a compact append-only encoding for the drop-subs entry points, which
//!   discard the substitution map before flattening to cap peak RSS. The log
//!   spills to an anonymous temporary file past a small threshold, so its
//!   resident cost stays bounded regardless of circuit size.
//!
//! Why the per-round equations are the right thing to check: every later
//! rewrite the optimizer performs (cross-round composition, cycle
//! resolution, flattening, substitution into survivors) only ever replaces
//! a wire by an expression implied by these equations. A witness that
//! satisfies all of them therefore satisfies a rewritten constraint exactly
//! when it satisfies the constraint it was rewritten from, and each consumed
//! linear row is itself spanned by its round's equations plus the residual
//! rows that stay in the system. Conversely each recorded equation is a
//! linear consequence of the original constraints, so an honest witness
//! always passes.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use memory::{FieldBackend, FieldElement};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use super::linear_cluster::parallel::ClusterSubs;
use super::types::SubstitutionMap;
use crate::r1cs::LinearCombination;

/// Why a witness failed the eliminated-equation check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EliminatedLinearError {
    /// `witness[var_idx]` differs from its eliminated definition. `var_idx`
    /// is the smallest violating wire, independent of thread count and of
    /// hash-map iteration order.
    Violated { var_idx: usize },
    /// An equation references a wire outside the witness.
    OutOfBounds { index: usize, witness_len: usize },
    /// The log itself is unusable (I/O failure, wire index beyond `u32`,
    /// truncated or corrupt data). Reported instead of silently accepting.
    Log(String),
}

impl fmt::Display for EliminatedLinearError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Violated { var_idx } => {
                write!(f, "eliminated linear constraint on wire {var_idx} violated")
            }
            Self::OutOfBounds { index, witness_len } => write!(
                f,
                "eliminated linear constraint references wire {index} outside the witness \
                 (length {witness_len})"
            ),
            Self::Log(msg) => write!(f, "eliminated linear constraint log unusable: {msg}"),
        }
    }
}

impl std::error::Error for EliminatedLinearError {}

/// Smallest failure seen so far. Out-of-bounds outranks a violation so the
/// reported error does not depend on scan order.
#[derive(Clone, Copy, Default)]
struct Failure {
    out_of_bounds: Option<usize>,
    violated: Option<usize>,
}

impl Failure {
    #[inline]
    fn is_none(&self) -> bool {
        self.out_of_bounds.is_none() && self.violated.is_none()
    }

    #[inline]
    fn note_out_of_bounds(&mut self, index: usize) {
        self.out_of_bounds = Some(self.out_of_bounds.map_or(index, |m| m.min(index)));
    }

    #[inline]
    fn note_violated(&mut self, var_idx: usize) {
        self.violated = Some(self.violated.map_or(var_idx, |m| m.min(var_idx)));
    }

    fn merge(mut self, other: Self) -> Self {
        if let Some(i) = other.out_of_bounds {
            self.note_out_of_bounds(i);
        }
        if let Some(v) = other.violated {
            self.note_violated(v);
        }
        self
    }

    fn into_result(self, witness_len: usize) -> Result<(), EliminatedLinearError> {
        if let Some(index) = self.out_of_bounds {
            return Err(EliminatedLinearError::OutOfBounds { index, witness_len });
        }
        if let Some(var_idx) = self.violated {
            return Err(EliminatedLinearError::Violated { var_idx });
        }
        Ok(())
    }
}

const PARALLEL_VERIFY_THRESHOLD: usize = 4096;

/// Check every `(var_idx, lc)` of `subs` against `witness`:
/// `witness[var_idx] == lc.evaluate(witness)`.
///
/// `witness` must be the full-width (pre-compaction) assignment the map's
/// wire indices refer to, holding the prover's own values for eliminated
/// wires. On failure the smallest offending wire is reported, so the error
/// is deterministic across thread counts.
pub fn verify_substitution_map<F: FieldBackend>(
    subs: &SubstitutionMap<F>,
    witness: &[FieldElement<F>],
) -> Result<(), EliminatedLinearError> {
    let check = |var_idx: usize, lc: &LinearCombination<F>| -> Failure {
        let mut failure = Failure::default();
        if var_idx >= witness.len() {
            failure.note_out_of_bounds(var_idx);
        }
        for (var, _) in lc.terms() {
            if var.index() >= witness.len() {
                failure.note_out_of_bounds(var.index());
            }
        }
        if failure.is_none() && lc.evaluate(witness).ok() != Some(witness[var_idx]) {
            failure.note_violated(var_idx);
        }
        failure
    };

    let failure = if subs.len() >= PARALLEL_VERIFY_THRESHOLD && rayon::current_num_threads() > 1 {
        subs.par_iter()
            .map(|(&var_idx, lc)| check(var_idx, lc))
            .reduce(Failure::default, Failure::merge)
    } else {
        subs.iter().fold(Failure::default(), |acc, (&var_idx, lc)| {
            acc.merge(check(var_idx, lc))
        })
    };
    failure.into_result(witness.len())
}

/// Default resident budget before the log spills to a temporary file.
const DEFAULT_SPILL_THRESHOLD: usize = 8 * 1024 * 1024;
/// Write-buffer size once spilled.
const SPILL_WRITE_CHUNK: usize = 256 * 1024;
/// Read-buffer size when verifying a spilled log.
const SPILL_READ_CHUNK: usize = 2 * 1024 * 1024;
/// Distinct coefficients interned before falling back to inline encoding.
const MAX_INTERNED_COEFFS: usize = 1 << 16;
/// Coefficient id marking an inline canonical coefficient.
const INLINE_COEFF: u32 = u32::MAX;
const COEFF_ONE: u32 = 0;
const COEFF_NEG_ONE: u32 = 1;
const HEADER_BYTES: usize = 8;
const TERM_BYTES: usize = 8;
const INLINE_BYTES: usize = 32;

/// Removes the named path on drop. Holds `Some` only when the spill file
/// could not be unlinked right after creation.
struct CleanupPath(Option<PathBuf>);

impl Drop for CleanupPath {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct SpillFile {
    file: File,
    /// Declared AFTER `file`: fields drop in declaration order, so the handle
    /// is closed before the deferred unlink runs. Platforms that refuse to
    /// unlink an open file (the reason the unlink was deferred) would
    /// otherwise leak the temporary file.
    _cleanup: CleanupPath,
}

/// Create an unnamed read/write scratch file in the system temp directory.
/// Exclusive creation (`O_EXCL`, mode `0600` on Unix) with an unpredictable
/// name, unlinked immediately so nothing outlives the process.
fn create_spill_file() -> io::Result<SpillFile> {
    #[cfg(target_family = "wasm")]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no temporary files on this target",
        ))
    }
    #[cfg(not(target_family = "wasm"))]
    {
        use std::hash::{BuildHasher, Hasher};
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir();
        let mut last_err = io::Error::new(io::ErrorKind::AlreadyExists, "no unique name");
        for _ in 0..16 {
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
            let path = dir.join(format!(
                ".ach-eliminated-{}-{:016x}.tmp",
                std::process::id(),
                hasher.finish()
            ));
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(file) => {
                    let leftover = std::fs::remove_file(&path).is_err().then_some(path);
                    return Ok(SpillFile {
                        file,
                        _cleanup: CleanupPath(leftover),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last_err = e,
                Err(e) => return Err(e),
            }
        }
        Err(last_err)
    }
}

/// Append-only record of the linear equations `x = lc` eliminated by O1.
///
/// Each equation is stored as `var: u32, payload_len: u32` followed by
/// `(wire: u32, coeff_id: u32)` terms. Coefficients are interned (the
/// overwhelming majority are `±1` or a handful of small constants), so a
/// term costs 8 bytes and verification never converts field
/// representations; once the intern table is full a coefficient is written
/// inline as 32 canonical bytes.
///
/// The encoded stream stays in memory up to the spill threshold and moves
/// to an anonymous temporary file past it. If no temporary file can be
/// created (read-only or missing temp directory) the log simply stays in
/// memory: every equation is still verified.
pub struct EliminatedLinearLog<F: FieldBackend> {
    /// Coefficient id → value. Ids `0` and `1` are `1` and `-1`.
    coeffs: Vec<FieldElement<F>>,
    /// Value → id, only while recording.
    coeff_ids: FxHashMap<FieldElement<F>, u32>,
    /// Entire stream when resident; pending write buffer when spilled.
    buf: Vec<u8>,
    spill: Option<Mutex<SpillFile>>,
    spill_threshold: usize,
    /// Temp-file creation failed once; stay resident without retrying.
    spill_unavailable: bool,
    /// Fail-closed marker: the stream is incomplete or unrepresentable.
    poisoned: Option<String>,
    equations: usize,
    bytes: u64,
}

impl<F: FieldBackend> Default for EliminatedLinearLog<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: FieldBackend> fmt::Debug for EliminatedLinearLog<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EliminatedLinearLog")
            .field("equations", &self.equations)
            .field("bytes", &self.bytes)
            .field("spilled", &self.is_spilled())
            .finish()
    }
}

impl<F: FieldBackend> EliminatedLinearLog<F> {
    /// Empty log with the default spill threshold.
    pub fn new() -> Self {
        Self::with_spill_threshold(DEFAULT_SPILL_THRESHOLD)
    }

    /// Empty log that spills to a temporary file once its encoded size
    /// reaches `bytes`.
    pub fn with_spill_threshold(bytes: usize) -> Self {
        let one = FieldElement::<F>::one();
        Self {
            coeffs: vec![one, one.neg()],
            coeff_ids: FxHashMap::default(),
            buf: Vec::new(),
            spill: None,
            spill_threshold: bytes,
            spill_unavailable: false,
            poisoned: None,
            equations: 0,
            bytes: 0,
        }
    }

    /// Number of recorded equations.
    pub fn len(&self) -> usize {
        self.equations
    }

    /// `true` when no equation was recorded.
    pub fn is_empty(&self) -> bool {
        self.equations == 0
    }

    /// Encoded size of the recorded equations in bytes.
    pub fn byte_len(&self) -> u64 {
        self.bytes
    }

    /// `true` once the stream lives in a temporary file.
    pub fn is_spilled(&self) -> bool {
        self.spill.is_some()
    }

    fn poison(&mut self, msg: String) {
        if self.poisoned.is_none() {
            self.poisoned = Some(msg);
        }
    }

    #[inline]
    fn coeff_id(&mut self, coeff: &FieldElement<F>) -> u32 {
        if *coeff == self.coeffs[COEFF_ONE as usize] {
            return COEFF_ONE;
        }
        if *coeff == self.coeffs[COEFF_NEG_ONE as usize] {
            return COEFF_NEG_ONE;
        }
        if let Some(&id) = self.coeff_ids.get(coeff) {
            return id;
        }
        if self.coeffs.len() >= MAX_INTERNED_COEFFS {
            return INLINE_COEFF;
        }
        let id = self.coeffs.len() as u32;
        self.coeffs.push(*coeff);
        self.coeff_ids.insert(*coeff, id);
        id
    }

    /// Record one eliminated equation `witness[var_idx] == lc(witness)`.
    pub fn record(&mut self, var_idx: usize, lc: &LinearCombination<F>) {
        if self.poisoned.is_some() {
            return;
        }
        let Ok(var) = u32::try_from(var_idx) else {
            self.poison(format!("wire index {var_idx} exceeds u32"));
            return;
        };
        let start = self.buf.len();
        let terms = lc.terms();
        self.buf
            .reserve(HEADER_BYTES + terms.len() * (TERM_BYTES + INLINE_BYTES));
        let mut header = [0u8; HEADER_BYTES];
        header[..4].copy_from_slice(&var.to_le_bytes());
        self.buf.extend_from_slice(&header);
        for (wire, coeff) in terms {
            let Ok(wire) = u32::try_from(wire.index()) else {
                self.buf.truncate(start);
                self.poison(format!("wire index {} exceeds u32", wire.index()));
                return;
            };
            let id = self.coeff_id(coeff);
            let mut term = [0u8; TERM_BYTES];
            term[..4].copy_from_slice(&wire.to_le_bytes());
            term[4..].copy_from_slice(&id.to_le_bytes());
            self.buf.extend_from_slice(&term);
            if id == INLINE_COEFF {
                let mut inline = [0u8; INLINE_BYTES];
                for (chunk, limb) in inline.chunks_exact_mut(8).zip(coeff.to_canonical()) {
                    chunk.copy_from_slice(&limb.to_le_bytes());
                }
                self.buf.extend_from_slice(&inline);
            }
        }
        let payload = self.buf.len() - start - HEADER_BYTES;
        let Ok(payload_len) = u32::try_from(payload) else {
            self.buf.truncate(start);
            self.poison(format!(
                "equation on wire {var_idx} exceeds the encodable size"
            ));
            return;
        };
        self.buf[start + 4..start + HEADER_BYTES].copy_from_slice(&payload_len.to_le_bytes());
        self.equations += 1;
        self.bytes += HEADER_BYTES as u64 + u64::from(payload_len);
        self.maybe_spill();
    }

    /// Record every equation of a substitution map, in ascending wire order.
    ///
    /// Ascending order keeps the log deterministic and, because an
    /// equation's terms sit near the wire it defines, lets verification walk
    /// the witness almost sequentially instead of in hash order.
    pub fn record_round(&mut self, subs: &SubstitutionMap<F>) {
        if subs.len() <= 1 {
            for (&var_idx, lc) in subs {
                self.record(var_idx, lc);
            }
            return;
        }
        // Sort `(wire, &lc)` pairs rather than keys so the ordered walk does
        // not pay a second hash probe per equation.
        let mut entries: Vec<(usize, &LinearCombination<F>)> =
            subs.iter().map(|(&var_idx, lc)| (var_idx, lc)).collect();
        entries.sort_unstable_by_key(|&(var_idx, _)| var_idx);
        for (var_idx, lc) in entries {
            self.record(var_idx, lc);
        }
    }

    /// Record the equations one cluster solve produced. The drivers call
    /// this in cluster order while merging a round, which follows constraint
    /// (and so allocation) order far more closely than iterating the merged
    /// round map would.
    pub(super) fn record_cluster(&mut self, subs: &ClusterSubs<F>) {
        match subs {
            ClusterSubs::Empty => {}
            ClusterSubs::Single(var_idx, lc) => self.record(*var_idx, lc),
            ClusterSubs::Map(map) => self.record_round(map),
        }
    }

    fn maybe_spill(&mut self) {
        if self.spill.is_some() {
            if self.buf.len() >= SPILL_WRITE_CHUNK {
                self.flush_to_spill();
            }
            return;
        }
        if self.spill_unavailable || self.buf.len() < self.spill_threshold {
            return;
        }
        match create_spill_file() {
            Ok(spill) => {
                self.spill = Some(Mutex::new(spill));
                self.flush_to_spill();
                self.buf = Vec::with_capacity(SPILL_WRITE_CHUNK + 4096);
            }
            Err(_) => self.spill_unavailable = true,
        }
    }

    fn flush_to_spill(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let result = match self.spill.as_mut().map(Mutex::get_mut) {
            Some(Ok(spill)) => spill.file.write_all(&self.buf),
            Some(Err(_)) => Err(io::Error::other("spill file lock poisoned")),
            None => return,
        };
        self.buf.clear();
        if let Err(e) = result {
            self.poison(format!("cannot write temporary file: {e}"));
        }
    }

    /// Seal the log after the optimizer finished recording: flush the
    /// pending write buffer of a spilled log and free the intern map.
    pub fn finish(&mut self) {
        self.coeff_ids = FxHashMap::default();
        self.coeffs.shrink_to_fit();
        if self.spill.is_some() {
            self.flush_to_spill();
            self.buf = Vec::new();
        } else {
            self.buf.shrink_to_fit();
        }
    }

    /// Check every recorded equation against `witness`, the full-width
    /// (pre-compaction) assignment holding the prover's own values for the
    /// eliminated wires. May be called repeatedly.
    ///
    /// The happy path is a single sequential pass with no sorting. On
    /// failure the whole log is scanned so the smallest offending wire is
    /// reported regardless of record order or thread count.
    pub fn verify(&self, witness: &[FieldElement<F>]) -> Result<(), EliminatedLinearError> {
        if let Some(msg) = &self.poisoned {
            return Err(EliminatedLinearError::Log(msg.clone()));
        }
        let mut failure = Failure::default();
        if let Some(spill) = &self.spill {
            let mut guard = spill
                .lock()
                .map_err(|_| EliminatedLinearError::Log("spill file lock poisoned".into()))?;
            let io_err = |e: io::Error| {
                EliminatedLinearError::Log(format!("cannot read temporary file: {e}"))
            };
            let file = &mut guard.file;
            file.flush().map_err(io_err)?;
            file.seek(SeekFrom::Start(0)).map_err(io_err)?;
            let mut chunk = vec![0u8; SPILL_READ_CHUNK];
            let mut filled = 0usize;
            loop {
                let n = file.read(&mut chunk[filled..]).map_err(io_err)?;
                filled += n;
                let complete = complete_prefix(&chunk[..filled])?;
                failure = failure.merge(self.verify_block(&chunk[..complete], witness)?);
                chunk.copy_within(complete..filled, 0);
                filled -= complete;
                if n == 0 {
                    break;
                }
                if filled == chunk.len() {
                    // One equation larger than the buffer: grow to fit it.
                    let grown = chunk.len().checked_mul(2).ok_or_else(corrupt_equation)?;
                    chunk.resize(grown, 0);
                }
            }
            if filled != 0 {
                return Err(EliminatedLinearError::Log("truncated equation".into()));
            }
        }
        // Resident stream (or, before `finish`, the unflushed tail).
        let complete = complete_prefix(&self.buf)?;
        if complete != self.buf.len() {
            return Err(EliminatedLinearError::Log("truncated equation".into()));
        }
        failure = failure.merge(self.verify_block(&self.buf, witness)?);
        failure.into_result(witness.len())
    }

    /// Verify a block made of whole equations.
    fn verify_block(
        &self,
        block: &[u8],
        witness: &[FieldElement<F>],
    ) -> Result<Failure, EliminatedLinearError> {
        if block.is_empty() {
            return Ok(Failure::default());
        }
        if block.len() >= PARALLEL_VERIFY_THRESHOLD * (HEADER_BYTES + TERM_BYTES)
            && rayon::current_num_threads() > 1
        {
            let mut starts: Vec<usize> = Vec::with_capacity(block.len() / 32);
            let mut pos = 0usize;
            while pos < block.len() {
                starts.push(pos);
                pos = equation_end(block, pos)
                    .filter(|&end| end <= block.len())
                    .ok_or_else(corrupt_equation)?;
            }
            return starts
                .par_chunks(1024)
                .map(|group| {
                    let mut failure = Failure::default();
                    for &start in group {
                        self.verify_equation(&block[start..], witness, &mut failure)?;
                    }
                    Ok(failure)
                })
                .try_reduce(Failure::default, |a, b| Ok(a.merge(b)));
        }
        let mut failure = Failure::default();
        let mut pos = 0usize;
        while pos < block.len() {
            pos += self.verify_equation(&block[pos..], witness, &mut failure)?;
        }
        Ok(failure)
    }

    /// Verify the equation at the start of `bytes`; returns its encoded size.
    #[inline]
    fn verify_equation(
        &self,
        bytes: &[u8],
        witness: &[FieldElement<F>],
        failure: &mut Failure,
    ) -> Result<usize, EliminatedLinearError> {
        let corrupt = corrupt_equation;
        let total = equation_end(bytes, 0)
            .filter(|&total| total <= bytes.len())
            .ok_or_else(corrupt)?;
        let var_idx = read_u32(bytes, 0) as usize;
        let mut pos = HEADER_BYTES;
        let mut sum = FieldElement::<F>::zero();
        let mut in_bounds = true;
        while pos < total {
            // `pos < total`, so the subtractions cannot underflow and no sum
            // can wrap on a 32-bit target.
            if total - pos < TERM_BYTES {
                return Err(corrupt());
            }
            let wire = read_u32(bytes, pos) as usize;
            let id = read_u32(bytes, pos + 4);
            pos += TERM_BYTES;
            let inline = if id == INLINE_COEFF {
                if total - pos < INLINE_BYTES {
                    return Err(corrupt());
                }
                let mut limbs = [0u64; 4];
                for (i, limb) in limbs.iter_mut().enumerate() {
                    let at = pos + i * 8;
                    *limb = u64::from_le_bytes(
                        bytes[at..at + 8].try_into().expect("8-byte limb slice"),
                    );
                }
                pos += INLINE_BYTES;
                Some(FieldElement::<F>::from_canonical(limbs))
            } else {
                None
            };
            let Some(value) = witness.get(wire) else {
                failure.note_out_of_bounds(wire);
                in_bounds = false;
                continue;
            };
            sum = match (id, inline) {
                (_, Some(coeff)) => sum.add(&coeff.mul(value)),
                (COEFF_ONE, None) => sum.add(value),
                (COEFF_NEG_ONE, None) => sum.sub(value),
                (id, None) => {
                    let coeff = self.coeffs.get(id as usize).ok_or_else(corrupt)?;
                    sum.add(&coeff.mul(value))
                }
            };
        }
        match witness.get(var_idx) {
            None => failure.note_out_of_bounds(var_idx),
            Some(actual) => {
                if in_bounds && *actual != sum {
                    failure.note_violated(var_idx);
                }
            }
        }
        Ok(total)
    }
}

#[inline]
fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4-byte slice"))
}

fn corrupt_equation() -> EliminatedLinearError {
    EliminatedLinearError::Log("corrupt equation".into())
}

/// End offset of the equation whose header starts at `bytes[pos..]`, or
/// `None` when the header is cut short or the declared length does not fit
/// in `usize`. Checked arithmetic matters on 32-bit targets (`wasm32`),
/// where a corrupt `payload_len` near `u32::MAX` would otherwise wrap the
/// offset back into the buffer.
#[inline]
fn equation_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let header_end = pos.checked_add(HEADER_BYTES)?;
    if header_end > bytes.len() {
        return None;
    }
    header_end.checked_add(read_u32(bytes, pos + 4) as usize)
}

/// Length of the longest prefix of `bytes` made of whole equations. A
/// declared length that overflows `usize` can never be completed by reading
/// more data, so it is reported as corruption rather than as a short read.
fn complete_prefix(bytes: &[u8]) -> Result<usize, EliminatedLinearError> {
    let mut pos = 0usize;
    while bytes.len() - pos >= HEADER_BYTES {
        let end = equation_end(bytes, pos).ok_or_else(corrupt_equation)?;
        if end > bytes.len() {
            break;
        }
        pos = end;
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::Variable;
    use memory::Bn254Fr;

    type Fe = FieldElement<Bn254Fr>;

    fn lc(terms: &[(usize, i64)]) -> LinearCombination<Bn254Fr> {
        LinearCombination::from_terms(
            terms
                .iter()
                .map(|&(v, k)| (Variable(v), Fe::from_i64(k)))
                .collect(),
        )
    }

    /// Wires: 0 = ONE, 1..=4 free, 5 = w1 + w2, 6 = 3*w3 - w4 + 7, 7 = w5 - w6.
    fn sample_witness() -> Vec<Fe> {
        let mut w: Vec<Fe> = [1u64, 2, 3, 5, 4, 5, 18]
            .iter()
            .map(|&v| Fe::from_u64(v))
            .collect();
        w.push(Fe::from_i64(-13));
        w
    }

    fn sample_equations() -> Vec<(usize, LinearCombination<Bn254Fr>)> {
        vec![
            (7, lc(&[(5, 1), (6, -1)])),
            (5, lc(&[(1, 1), (2, 1)])),
            (6, lc(&[(3, 3), (4, -1), (0, 7)])),
        ]
    }

    fn sample_log(threshold: usize) -> EliminatedLinearLog<Bn254Fr> {
        let mut log = EliminatedLinearLog::with_spill_threshold(threshold);
        for (var, lc) in sample_equations() {
            log.record(var, &lc);
        }
        log.finish();
        log
    }

    #[test]
    fn empty_log_accepts_anything() {
        let mut log = EliminatedLinearLog::<Bn254Fr>::new();
        log.finish();
        assert!(log.is_empty());
        assert_eq!(log.byte_len(), 0);
        assert!(!log.is_spilled());
        assert_eq!(log.verify(&[]), Ok(()));
        assert_eq!(log.verify(&sample_witness()), Ok(()));
    }

    #[test]
    fn resident_log_accepts_valid_and_rejects_smallest_violation() {
        let log = sample_log(usize::MAX);
        assert!(!log.is_spilled());
        assert_eq!(log.len(), 3);
        let w = sample_witness();
        assert_eq!(log.verify(&w), Ok(()));

        // Break wire 2: equation on wire 5 fails (7 still holds: it reads 5, 6).
        let mut bad = w.clone();
        bad[2] = Fe::from_u64(99);
        assert_eq!(
            log.verify(&bad),
            Err(EliminatedLinearError::Violated { var_idx: 5 })
        );

        // Break wires 5 and 6 so equations 5, 6 and 7 all fail: smallest wins
        // even though wire 7 was recorded first.
        let mut bad = w.clone();
        bad[5] = Fe::from_u64(1000);
        bad[6] = Fe::from_u64(2000);
        assert_eq!(
            log.verify(&bad),
            Err(EliminatedLinearError::Violated { var_idx: 5 })
        );
    }

    #[test]
    fn spilled_log_matches_resident_and_reverifies() {
        let log = sample_log(16);
        assert!(log.is_spilled(), "a 16-byte threshold must force a spill");
        assert_eq!(log.len(), 3);
        assert_eq!(log.byte_len(), sample_log(usize::MAX).byte_len());
        let w = sample_witness();
        // Repeated verification rewinds the file each time.
        for _ in 0..3 {
            assert_eq!(log.verify(&w), Ok(()));
        }
        let mut bad = w.clone();
        bad[5] = Fe::from_u64(1000);
        bad[6] = Fe::from_u64(2000);
        for _ in 0..2 {
            assert_eq!(
                log.verify(&bad),
                Err(EliminatedLinearError::Violated { var_idx: 5 })
            );
        }
        assert_eq!(log.verify(&w), Ok(()));
    }

    #[test]
    fn verify_before_finish_sees_unflushed_tail() {
        let mut log = EliminatedLinearLog::<Bn254Fr>::with_spill_threshold(16);
        for (var, lc) in sample_equations() {
            log.record(var, &lc);
        }
        assert!(log.is_spilled());
        let mut bad = sample_witness();
        bad[4] = Fe::from_u64(77);
        assert_eq!(log.verify(&sample_witness()), Ok(()));
        assert_eq!(
            log.verify(&bad),
            Err(EliminatedLinearError::Violated { var_idx: 6 })
        );
    }

    #[test]
    fn equation_offsets_never_wrap() {
        let header = |payload: u32| {
            let mut h = [0u8; HEADER_BYTES];
            h[4..].copy_from_slice(&payload.to_le_bytes());
            h
        };
        // Cut-short header, and offsets at the very top of the address space.
        assert_eq!(equation_end(&header(0)[..7], 0), None);
        assert_eq!(equation_end(&header(0), usize::MAX - 3), None);
        assert_eq!(equation_end(&header(16), 0), Some(HEADER_BYTES + 16));
        // The largest declarable payload: representable on 64-bit (a short
        // read), an overflow on 32-bit (corruption). Never a wrapped offset.
        let huge = header(u32::MAX);
        match (u32::MAX as usize).checked_add(HEADER_BYTES) {
            Some(end) => {
                assert_eq!(equation_end(&huge, 0), Some(end));
                assert_eq!(complete_prefix(&huge), Ok(0));
            }
            None => {
                assert_eq!(equation_end(&huge, 0), None);
                assert!(matches!(
                    complete_prefix(&huge),
                    Err(EliminatedLinearError::Log(_))
                ));
            }
        }
        // Whole equations followed by a partial one stop at the boundary.
        let mut stream = header(8).to_vec();
        stream.extend_from_slice(&[0u8; 8]);
        stream.extend_from_slice(&header(8));
        assert_eq!(complete_prefix(&stream), Ok(16));
        assert_eq!(complete_prefix(&stream[..15]), Ok(0));
        assert_eq!(complete_prefix(&[]), Ok(0));
    }

    #[test]
    fn corrupt_declared_length_is_an_error_not_a_panic() {
        let w = sample_witness();
        // Last equation claims far more payload than the stream holds.
        let mut log = sample_log(usize::MAX);
        let last = log.buf.len() - (HEADER_BYTES + 3 * TERM_BYTES);
        log.buf[last + 4..last + HEADER_BYTES].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(log.verify(&w), Err(EliminatedLinearError::Log(_))));
        // A payload that is not a whole number of terms.
        let mut log = sample_log(usize::MAX);
        let tail = log.buf.len();
        log.buf.truncate(tail - 4);
        log.buf[last + 4..last + HEADER_BYTES]
            .copy_from_slice(&((3 * TERM_BYTES - 4) as u32).to_le_bytes());
        assert!(matches!(log.verify(&w), Err(EliminatedLinearError::Log(_))));
        // `verify_equation` on a slice shorter than its declared length.
        let log = sample_log(usize::MAX);
        let mut failure = Failure::default();
        assert!(matches!(
            log.verify_equation(&log.buf[..HEADER_BYTES + 4], &w, &mut failure),
            Err(EliminatedLinearError::Log(_))
        ));
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn deferred_cleanup_removes_the_file_after_the_handle_closes() {
        let path = std::env::temp_dir().join(format!(
            ".ach-eliminated-cleanup-test-{}.tmp",
            std::process::id()
        ));
        let file = File::create(&path).unwrap();
        let spill = SpillFile {
            file,
            _cleanup: CleanupPath(Some(path.clone())),
        };
        assert!(path.exists());
        drop(spill);
        assert!(!path.exists());
        // Nothing to remove once the eager unlink succeeded.
        drop(CleanupPath(None));
    }

    #[test]
    fn out_of_bounds_wire_is_an_error_not_a_panic() {
        for threshold in [usize::MAX, 16] {
            let log = sample_log(threshold);
            let w = sample_witness();
            // Witness too short for wire 7 (and for 5/6 once shorter still).
            assert_eq!(
                log.verify(&w[..7]),
                Err(EliminatedLinearError::OutOfBounds {
                    index: 7,
                    witness_len: 7
                })
            );
            assert_eq!(
                log.verify(&w[..3]),
                Err(EliminatedLinearError::OutOfBounds {
                    index: 3,
                    witness_len: 3
                })
            );
        }
    }

    #[test]
    fn large_spilled_log_crosses_read_chunks_in_parallel_and_sequential() {
        // > 2 MiB of equations so the reader refills, with arbitrary
        // coefficients beyond the intern table to exercise inline encoding.
        let n = 150_000usize;
        let mut w: Vec<Fe> = vec![Fe::one()];
        for i in 1..=n {
            w.push(Fe::from_u64(i as u64 * 7 + 1));
        }
        let mut log = EliminatedLinearLog::<Bn254Fr>::with_spill_threshold(1024);
        for i in 0..n {
            // wire n+1+i = k_i * w[i+1] - w[(i*13 % n) + 1] + i
            let k = Fe::from_u64(i as u64 + 2);
            let a = i + 1;
            let b = (i * 13 % n) + 1;
            let value = k.mul(&w[a]).sub(&w[b]).add(&Fe::from_u64(i as u64));
            let terms = vec![
                (Variable(a), k),
                (Variable(b), Fe::one().neg()),
                (Variable(0), Fe::from_u64(i as u64)),
            ];
            log.record(n + 1 + i, &LinearCombination::from_terms(terms));
            w.push(value);
        }
        log.finish();
        assert!(log.is_spilled());
        assert!(log.byte_len() > 2 * SPILL_READ_CHUNK as u64);
        assert_eq!(log.len(), n);
        assert_eq!(log.verify(&w), Ok(()));

        let mut bad = w.clone();
        bad[n + 1 + 140_000] = Fe::zero();
        bad[n + 1 + 90_001] = Fe::zero();
        let expected = Err(EliminatedLinearError::Violated {
            var_idx: n + 1 + 90_001,
        });
        assert_eq!(log.verify(&bad), expected);
        let single = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("single-thread pool");
        assert_eq!(single.install(|| log.verify(&bad)), expected);
        assert_eq!(single.install(|| log.verify(&w)), Ok(()));
    }

    #[test]
    fn verify_substitution_map_accepts_valid_and_reports_smallest_wire() {
        let subs: SubstitutionMap<Bn254Fr> = sample_equations().into_iter().collect();
        let w = sample_witness();
        assert_eq!(verify_substitution_map(&subs, &w), Ok(()));
        assert_eq!(
            verify_substitution_map(&SubstitutionMap::<Bn254Fr>::default(), &[]),
            Ok(())
        );

        let mut bad = w.clone();
        bad[5] = Fe::from_u64(1000);
        bad[6] = Fe::from_u64(2000);
        for _ in 0..4 {
            assert_eq!(
                verify_substitution_map(&subs, &bad),
                Err(EliminatedLinearError::Violated { var_idx: 5 })
            );
        }
        let mut bad = w.clone();
        bad[7] = Fe::zero();
        assert_eq!(
            verify_substitution_map(&subs, &bad),
            Err(EliminatedLinearError::Violated { var_idx: 7 })
        );
    }

    #[test]
    fn verify_substitution_map_rejects_out_of_bounds() {
        let subs: SubstitutionMap<Bn254Fr> = sample_equations().into_iter().collect();
        let w = sample_witness();
        assert_eq!(
            verify_substitution_map(&subs, &w[..7]),
            Err(EliminatedLinearError::OutOfBounds {
                index: 7,
                witness_len: 7
            })
        );
        assert_eq!(
            verify_substitution_map(&subs, &w[..3]),
            Err(EliminatedLinearError::OutOfBounds {
                index: 3,
                witness_len: 3
            })
        );
    }

    #[test]
    fn large_substitution_map_is_deterministic_across_thread_counts() {
        let n = 3 * PARALLEL_VERIFY_THRESHOLD;
        let mut w: Vec<Fe> = vec![Fe::one()];
        let mut subs = SubstitutionMap::<Bn254Fr>::default();
        for i in 1..=n {
            w.push(Fe::from_u64(i as u64));
        }
        for i in 1..=n {
            subs.insert(n + i, lc(&[(i, 2), (0, 1)]));
            w.push(Fe::from_u64(2 * i as u64 + 1));
        }
        assert_eq!(verify_substitution_map(&subs, &w), Ok(()));
        let mut bad = w.clone();
        bad[n + 9000] = Fe::zero();
        bad[n + 4500] = Fe::zero();
        bad[n + 11_000] = Fe::zero();
        let expected = Err(EliminatedLinearError::Violated { var_idx: n + 4500 });
        assert_eq!(verify_substitution_map(&subs, &bad), expected);
        let single = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("single-thread pool");
        assert_eq!(
            single.install(|| verify_substitution_map(&subs, &bad)),
            expected
        );
    }
}
