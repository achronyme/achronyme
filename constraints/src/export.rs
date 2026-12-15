/// Binary export for R1CS and witness files (iden3/snarkjs format).
///
/// Produces `.r1cs` (version 1) and `.wtns` (version 2) files that can be
/// consumed directly by `snarkjs` for Groth16 proof generation.
use std::fs::File;
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

use rayon::prelude::*;

use crate::r1cs::{ConstraintSystem, LinearCombination};
use memory::field::PrimeId;
use memory::{FieldBackend, FieldElement};

const STREAM_BUF_CAPACITY: usize = 256 * 1024;
const PARALLEL_R1CS_EXPORT_THRESHOLD: usize = 4096;
const R1CS_EXPORT_CHUNK: usize = 4096;
const R1CS_EXPORT_SUPER_BATCH: usize = 131_072;
const PARALLEL_WTNS_EXPORT_THRESHOLD: usize = 16_384;
const WTNS_EXPORT_CHUNK: usize = 8192;
const WTNS_EXPORT_SUPER_BATCH: usize = 262_144;

// ============================================================================
// Helpers
// ============================================================================

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_lc<F: FieldBackend>(buf: &mut Vec<u8>, lc: &LinearCombination<F>) {
    // Simplify to merge duplicate wire IDs before serialization.
    // The iden3 R1CS spec expects unique wire IDs per LC; snarkjs
    // silently drops duplicates, causing witness check failures.
    // Fast path (verified by `simplify_of_isSimplified` in Simplify.lean):
    // already-simplified LCs serialize directly without cloning or sorting.
    let byte_size = F::BYTE_SIZE;
    if lc.is_simplified() {
        write_u32(buf, lc.terms.len() as u32);
        for (var, coeff) in &lc.terms {
            write_u32(buf, var.index() as u32);
            buf.extend_from_slice(&coeff.to_le_bytes()[..byte_size]);
        }
        return;
    }
    let simplified = lc.simplify();
    write_u32(buf, simplified.terms.len() as u32);
    for (var, coeff) in &simplified.terms {
        write_u32(buf, var.index() as u32);
        buf.extend_from_slice(&coeff.to_le_bytes()[..byte_size]);
    }
}

fn write_lc_to<F: FieldBackend, W: Write>(w: &mut W, lc: &LinearCombination<F>) -> io::Result<u64> {
    let byte_size = F::BYTE_SIZE;
    let term_bytes = 4 + byte_size as u64;
    if lc.is_simplified() {
        let len = lc.terms.len() as u32;
        w.write_all(&len.to_le_bytes())?;
        for (var, coeff) in &lc.terms {
            w.write_all(&(var.index() as u32).to_le_bytes())?;
            w.write_all(&coeff.to_le_bytes()[..byte_size])?;
        }
        return Ok(4 + lc.terms.len() as u64 * term_bytes);
    }
    let simplified = lc.simplify();
    let len = simplified.terms.len() as u32;
    w.write_all(&len.to_le_bytes())?;
    for (var, coeff) in &simplified.terms {
        w.write_all(&(var.index() as u32).to_le_bytes())?;
        w.write_all(&coeff.to_le_bytes()[..byte_size])?;
    }
    Ok(4 + simplified.terms.len() as u64 * term_bytes)
}

// ============================================================================
// write_r1cs
// ============================================================================

/// Serialize a `ConstraintSystem` to the iden3 `.r1cs` binary format (version 1).
///
/// Wire layout: `[ONE, pub1..pubN, wit1..witM, intermediates...]`
///
/// Section mapping (iden3 R1CS v1 spec):
/// - `nPubOut` = 0 (Achronyme has no separate computed outputs)
/// - `nPubIn`  = `num_pub_inputs` (public vars are verifier-supplied inputs)
/// - `nPrvIn`  = `num_variables - 1 - num_pub_inputs`
///
/// ```
/// use constraints::{ConstraintSystem, LinearCombination, write_r1cs};
/// use memory::field::PrimeId;
///
/// let mut cs: ConstraintSystem = ConstraintSystem::new();
/// let a = cs.alloc_witness();
/// let b = cs.alloc_witness();
/// cs.enforce(
///     LinearCombination::from_variable(a),
///     LinearCombination::from_variable(b),
///     LinearCombination::zero(),
/// );
///
/// let data = write_r1cs(&cs, PrimeId::Bn254);
/// assert_eq!(&data[0..4], b"r1cs");
/// ```
pub fn write_r1cs<F: FieldBackend>(cs: &ConstraintSystem<F>, _prime_id: PrimeId) -> Vec<u8> {
    let n_wires = cs.num_variables() as u32;
    let n_pub_out: u32 = 0;
    let n_pub_in = cs.num_pub_inputs() as u32;
    let n_prv_in = n_wires - 1 - n_pub_in;
    let n_labels = n_wires as u64;
    let n_constraints = cs.num_constraints() as u32;
    let field_size = F::BYTE_SIZE as u32;
    let prime_le = FieldElement::<F>::modulus_le_bytes();
    let prime_bytes = &prime_le[..F::BYTE_SIZE];

    let mut buf = Vec::new();

    // Magic + version + number of sections
    buf.extend_from_slice(b"r1cs");
    write_u32(&mut buf, 1); // version
    write_u32(&mut buf, 3); // n_sections

    // ── Section 1: Header ──────────────────────────────────────────────
    let mut header = Vec::new();
    write_u32(&mut header, field_size);
    header.extend_from_slice(prime_bytes);
    write_u32(&mut header, n_wires);
    write_u32(&mut header, n_pub_out);
    write_u32(&mut header, n_pub_in);
    write_u32(&mut header, n_prv_in);
    write_u64(&mut header, n_labels);
    write_u32(&mut header, n_constraints);

    write_u32(&mut buf, 1); // section type
    write_u64(&mut buf, header.len() as u64);
    buf.extend_from_slice(&header);

    // ── Section 2: Constraints ─────────────────────────────────────────
    let mut constraints_buf = Vec::new();
    if let Some(ref pool) = cs.pool {
        pool.nonlinear.append_r1cs_section2(&mut constraints_buf);
        pool.linear.append_r1cs_section2(&mut constraints_buf);
    } else {
        for c in cs.constraints() {
            write_lc(&mut constraints_buf, &c.a);
            write_lc(&mut constraints_buf, &c.b);
            write_lc(&mut constraints_buf, &c.c);
        }
    }

    write_u32(&mut buf, 2); // section type
    write_u64(&mut buf, constraints_buf.len() as u64);
    buf.extend_from_slice(&constraints_buf);

    // ── Section 3: Wire2LabelId ────────────────────────────────────────
    let w2l_size = n_wires as u64 * 8;
    write_u32(&mut buf, 3); // section type
    write_u64(&mut buf, w2l_size);
    for i in 0..n_wires {
        write_u64(&mut buf, i as u64);
    }

    buf
}

/// Stream a `ConstraintSystem` directly to a `.r1cs` file on disk, producing
/// bytes identical to [`write_r1cs`] without allocating multi-hundred-MB
/// intermediate serialization buffers in RAM. Returns total bytes written.
pub fn write_r1cs_to_file<F: FieldBackend>(
    cs: &ConstraintSystem<F>,
    _prime_id: PrimeId,
    path: &Path,
) -> io::Result<u64> {
    let n_wires = cs.num_variables() as u32;
    let n_pub_out: u32 = 0;
    let n_pub_in = cs.num_pub_inputs() as u32;
    let n_prv_in = n_wires - 1 - n_pub_in;
    let n_labels = n_wires as u64;
    let n_constraints = cs.num_constraints() as u32;
    let field_size = F::BYTE_SIZE as u32;
    let prime_le = FieldElement::<F>::modulus_le_bytes();
    let prime_bytes = &prime_le[..F::BYTE_SIZE];

    let file = File::create(path)?;
    let mut w = BufWriter::with_capacity(STREAM_BUF_CAPACITY, file);

    // Magic + version + number of sections (12 bytes)
    w.write_all(b"r1cs")?;
    w.write_all(&1u32.to_le_bytes())?;
    w.write_all(&3u32.to_le_bytes())?;

    // Section 1: Header (12-byte section header + 64-byte body)
    let header_len = 4 + prime_bytes.len() as u64 + 4 + 4 + 4 + 4 + 8 + 4;
    w.write_all(&1u32.to_le_bytes())?;
    w.write_all(&header_len.to_le_bytes())?;
    w.write_all(&field_size.to_le_bytes())?;
    w.write_all(prime_bytes)?;
    w.write_all(&n_wires.to_le_bytes())?;
    w.write_all(&n_pub_out.to_le_bytes())?;
    w.write_all(&n_pub_in.to_le_bytes())?;
    w.write_all(&n_prv_in.to_le_bytes())?;
    w.write_all(&n_labels.to_le_bytes())?;
    w.write_all(&n_constraints.to_le_bytes())?;

    // Section 2: Constraints (write placeholder length, stream constraints, patch length)
    w.write_all(&2u32.to_le_bytes())?;
    let sec2_len_pos = 12 + 12 + header_len + 4;
    w.write_all(&0u64.to_le_bytes())?;
    let mut sec2_bytes = 0u64;
    if let Some(ref pool) = cs.pool {
        sec2_bytes += pool.nonlinear.write_r1cs_section2(&mut w)?;
        sec2_bytes += pool.linear.write_r1cs_section2(&mut w)?;
    } else {
        let constraints = cs.constraints();
        if constraints.len() >= PARALLEL_R1CS_EXPORT_THRESHOLD {
            // Format constraints in bounded parallel super-batches so Montgomery
            // reductions (`to_le_bytes`) scale across cores while keeping transient
            // serialization memory small (~35 MiB instead of the full file size).
            for batch in constraints.chunks(R1CS_EXPORT_SUPER_BATCH) {
                let chunk_bufs: Vec<Vec<u8>> = batch
                    .par_chunks(R1CS_EXPORT_CHUNK)
                    .map(|chunk| {
                        let est = chunk.len() * 256;
                        let mut buf = Vec::with_capacity(est);
                        for c in chunk {
                            write_lc(&mut buf, &c.a);
                            write_lc(&mut buf, &c.b);
                            write_lc(&mut buf, &c.c);
                        }
                        buf
                    })
                    .collect();
                for buf in chunk_bufs {
                    w.write_all(&buf)?;
                    sec2_bytes += buf.len() as u64;
                }
            }
        } else {
            for c in constraints {
                sec2_bytes += write_lc_to(&mut w, &c.a)?;
                sec2_bytes += write_lc_to(&mut w, &c.b)?;
                sec2_bytes += write_lc_to(&mut w, &c.c)?;
            }
        }
    }

    // Section 3: Wire2LabelId (chunked write avoids millions of 8-byte write_all calls)
    let w2l_size = n_wires as u64 * 8;
    w.write_all(&3u32.to_le_bytes())?;
    w.write_all(&w2l_size.to_le_bytes())?;
    const W2L_CHUNK: u32 = 32_768;
    let mut w2l_buf = Vec::with_capacity((W2L_CHUNK.min(n_wires) as usize) * 8);
    let mut start = 0u32;
    while start < n_wires {
        let end = start.saturating_add(W2L_CHUNK).min(n_wires);
        w2l_buf.clear();
        for i in start..end {
            w2l_buf.extend_from_slice(&(i as u64).to_le_bytes());
        }
        w.write_all(&w2l_buf)?;
        start = end;
    }

    // Flush buffer, patch Section 2 byte length, and flush again.
    w.flush()?;
    w.seek(SeekFrom::Start(sec2_len_pos))?;
    w.write_all(&sec2_bytes.to_le_bytes())?;
    w.flush()?;

    let total_bytes = 12 + (12 + header_len) + (12 + sec2_bytes) + (12 + w2l_size);
    Ok(total_bytes)
}

// ============================================================================
// write_wtns
// ============================================================================

/// Serialize a witness vector to the iden3 `.wtns` binary format (version 2).
///
/// `witness[0]` must be `FieldElement::ONE` (the constant-1 wire).
///
/// ```
/// use constraints::write_wtns;
/// use memory::FieldElement;
/// use memory::field::PrimeId;
///
/// let witness = vec![FieldElement::ONE, FieldElement::from_u64(42)];
/// let data = write_wtns(&witness, PrimeId::Bn254);
/// assert_eq!(&data[0..4], b"wtns");
/// ```
pub fn write_wtns<F: FieldBackend>(witness: &[FieldElement<F>], _prime_id: PrimeId) -> Vec<u8> {
    let n_witness = witness.len() as u32;
    let field_size = F::BYTE_SIZE as u32;
    let prime_le = FieldElement::<F>::modulus_le_bytes();
    let prime_bytes = &prime_le[..F::BYTE_SIZE];

    let values_size = n_witness as u64 * F::BYTE_SIZE as u64;
    let header_len = 4 + prime_bytes.len() as u64 + 4;
    let mut buf = Vec::with_capacity((12 + 12 + header_len + 12 + values_size) as usize);

    // Magic + version + number of sections
    buf.extend_from_slice(b"wtns");
    write_u32(&mut buf, 2); // version
    write_u32(&mut buf, 2); // n_sections

    // ── Section 1: Header ──────────────────────────────────────────────
    write_u32(&mut buf, 1); // section type
    write_u64(&mut buf, header_len);
    write_u32(&mut buf, field_size);
    buf.extend_from_slice(prime_bytes);
    write_u32(&mut buf, n_witness);

    // ── Section 2: Witness values ──────────────────────────────────────
    write_u32(&mut buf, 2); // section type
    write_u64(&mut buf, values_size);
    for val in witness {
        buf.extend_from_slice(&val.to_le_bytes()[..F::BYTE_SIZE]);
    }

    buf
}

/// Stream a witness vector directly to a `.wtns` file on disk, producing
/// bytes identical to [`write_wtns`] without allocating a giant `Vec<u8>`.
/// Returns total bytes written.
pub fn write_wtns_to_file<F: FieldBackend>(
    witness: &[FieldElement<F>],
    _prime_id: PrimeId,
    path: &Path,
) -> io::Result<u64> {
    let n_witness = witness.len() as u32;
    let field_size = F::BYTE_SIZE as u32;
    let prime_le = FieldElement::<F>::modulus_le_bytes();
    let prime_bytes = &prime_le[..F::BYTE_SIZE];
    let header_len = 4 + prime_bytes.len() as u64 + 4;
    let values_size = n_witness as u64 * F::BYTE_SIZE as u64;

    let file = File::create(path)?;
    let mut w = BufWriter::with_capacity(STREAM_BUF_CAPACITY, file);

    w.write_all(b"wtns")?;
    w.write_all(&2u32.to_le_bytes())?;
    w.write_all(&2u32.to_le_bytes())?;

    w.write_all(&1u32.to_le_bytes())?;
    w.write_all(&header_len.to_le_bytes())?;
    w.write_all(&field_size.to_le_bytes())?;
    w.write_all(prime_bytes)?;
    w.write_all(&n_witness.to_le_bytes())?;

    w.write_all(&2u32.to_le_bytes())?;
    w.write_all(&values_size.to_le_bytes())?;
    if witness.len() >= PARALLEL_WTNS_EXPORT_THRESHOLD {
        // Bounded parallel super-batches (~8 MiB transient) parallelize
        // Montgomery `to_le_bytes()` conversions across cores.
        for batch in witness.chunks(WTNS_EXPORT_SUPER_BATCH) {
            let chunk_bufs: Vec<Vec<u8>> = batch
                .par_chunks(WTNS_EXPORT_CHUNK)
                .map(|chunk| {
                    let mut buf = Vec::with_capacity(chunk.len() * F::BYTE_SIZE);
                    for val in chunk {
                        buf.extend_from_slice(&val.to_le_bytes()[..F::BYTE_SIZE]);
                    }
                    buf
                })
                .collect();
            for buf in chunk_bufs {
                w.write_all(&buf)?;
            }
        }
    } else {
        for val in witness {
            w.write_all(&val.to_le_bytes()[..F::BYTE_SIZE])?;
        }
    }
    w.flush()?;

    Ok(12 + 12 + header_len + 12 + values_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::{ConstraintSystem, LinearCombination};

    /// Build a simple a * b = c circuit for testing.
    fn make_mul_circuit() -> ConstraintSystem {
        let mut cs = ConstraintSystem::new();
        let c = cs.alloc_input(); // public output, index 1
        let a = cs.alloc_witness(); // index 2
        let b = cs.alloc_witness(); // index 3
        cs.enforce(
            LinearCombination::from_variable(a),
            LinearCombination::from_variable(b),
            LinearCombination::from_variable(c),
        );
        cs
    }

    #[test]
    fn test_r1cs_magic_and_version() {
        let cs = make_mul_circuit();
        let data = write_r1cs(&cs, PrimeId::Bn254);
        assert_eq!(&data[0..4], b"r1cs");
        assert_eq!(u32::from_le_bytes(data[4..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(data[8..12].try_into().unwrap()), 3);
    }

    #[test]
    fn test_r1cs_header_values() {
        let cs = make_mul_circuit();
        let data = write_r1cs(&cs, PrimeId::Bn254);

        // Section 1 header: type=1 at offset 12, size at 16..24, body starts at 24
        let sec_type = u32::from_le_bytes(data[12..16].try_into().unwrap());
        assert_eq!(sec_type, 1);

        let sec_size = u64::from_le_bytes(data[16..24].try_into().unwrap());
        assert_eq!(sec_size, 64); // 4 + 32 + 4 + 4 + 4 + 4 + 8 + 4 = 64

        let body = &data[24..24 + 64];
        let field_size = u32::from_le_bytes(body[0..4].try_into().unwrap());
        assert_eq!(field_size, 32);

        let prime = &body[4..36];
        assert_eq!(prime, &memory::Bn254Fr::modulus_le_bytes());

        let n_wires = u32::from_le_bytes(body[36..40].try_into().unwrap());
        assert_eq!(n_wires, 4); // ONE, c, a, b

        let n_pub_out = u32::from_le_bytes(body[40..44].try_into().unwrap());
        assert_eq!(n_pub_out, 0);

        let n_pub_in = u32::from_le_bytes(body[44..48].try_into().unwrap());
        assert_eq!(n_pub_in, 1); // c is a public input

        let n_prv_in = u32::from_le_bytes(body[48..52].try_into().unwrap());
        assert_eq!(n_prv_in, 2); // a, b

        let n_constraints = u32::from_le_bytes(body[60..64].try_into().unwrap());
        assert_eq!(n_constraints, 1);
    }

    #[test]
    fn test_r1cs_constraint_encoding() {
        let cs = make_mul_circuit();
        let data = write_r1cs(&cs, PrimeId::Bn254);

        // Section 2 starts after section 1: 12 (file header) + 12 (sec1 header) + 64 (sec1 body) = 88
        let sec2_offset = 88;
        let sec_type = u32::from_le_bytes(data[sec2_offset..sec2_offset + 4].try_into().unwrap());
        assert_eq!(sec_type, 2);

        let body_offset = sec2_offset + 12; // skip type(4) + size(8)

        // A = 1*var(2): nTerms=1, wireId=2, coeff=ONE
        let n_terms_a = u32::from_le_bytes(data[body_offset..body_offset + 4].try_into().unwrap());
        assert_eq!(n_terms_a, 1);
        let wire_id =
            u32::from_le_bytes(data[body_offset + 4..body_offset + 8].try_into().unwrap());
        assert_eq!(wire_id, 2); // variable a

        // B = 1*var(3): after A's data (4 + 4 + 32 = 40 bytes)
        let b_offset = body_offset + 4 + (4 + 32);
        let n_terms_b = u32::from_le_bytes(data[b_offset..b_offset + 4].try_into().unwrap());
        assert_eq!(n_terms_b, 1);
        let wire_id_b = u32::from_le_bytes(data[b_offset + 4..b_offset + 8].try_into().unwrap());
        assert_eq!(wire_id_b, 3); // variable b

        // C = 1*var(1): after B's data
        let c_offset = b_offset + 4 + (4 + 32);
        let n_terms_c = u32::from_le_bytes(data[c_offset..c_offset + 4].try_into().unwrap());
        assert_eq!(n_terms_c, 1);
        let wire_id_c = u32::from_le_bytes(data[c_offset + 4..c_offset + 8].try_into().unwrap());
        assert_eq!(wire_id_c, 1); // variable c (public output)
    }

    #[test]
    fn test_r1cs_wire2label_identity() {
        let cs = make_mul_circuit();
        let data = write_r1cs(&cs, PrimeId::Bn254);

        // Section 3 starts after section 2
        // Sec1: 12 + 64 = 76 bytes (header + body), sec2: 12 + constraint data
        // Constraint: 3 LCs, each with 1 term = 3*(4 + 4 + 32) = 120 bytes
        let sec3_offset = 88 + 12 + 120;
        let sec_type = u32::from_le_bytes(data[sec3_offset..sec3_offset + 4].try_into().unwrap());
        assert_eq!(sec_type, 3);

        let body_offset = sec3_offset + 12;
        for i in 0..4u64 {
            let off = body_offset + i as usize * 8;
            let label = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
            assert_eq!(label, i);
        }
    }

    #[test]
    fn test_wtns_magic_and_version() {
        let witness = vec![FieldElement::ONE, FieldElement::from_u64(42)];
        let data = write_wtns(&witness, PrimeId::Bn254);
        assert_eq!(&data[0..4], b"wtns");
        assert_eq!(u32::from_le_bytes(data[4..8].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(data[8..12].try_into().unwrap()), 2);
    }

    #[test]
    fn test_wtns_header_and_values() {
        let witness = vec![
            FieldElement::ONE,
            FieldElement::from_u64(42),
            FieldElement::from_u64(6),
            FieldElement::from_u64(7),
        ];
        let data = write_wtns(&witness, PrimeId::Bn254);

        // Section 1 body at offset 24 (12 file header + 12 sec header)
        let body = &data[24..];
        let field_size = u32::from_le_bytes(body[0..4].try_into().unwrap());
        assert_eq!(field_size, 32);
        let n_witness = u32::from_le_bytes(body[36..40].try_into().unwrap());
        assert_eq!(n_witness, 4);

        // Section 2: values start at 24 + 40 (sec1 body) + 12 (sec2 header) = 76
        let values_offset = 24 + 40 + 12;
        // First value should be ONE
        let mut one_bytes = [0u8; 32];
        one_bytes[0] = 1;
        assert_eq!(&data[values_offset..values_offset + 32], &one_bytes);
    }

    #[test]
    fn test_bn254_prime_bytes() {
        // Verify modulus_le_bytes matches the known MODULUS limbs
        let mut expected = [0u8; 32];
        let modulus: [u64; 4] = [
            0x43e1f593f0000001,
            0x2833e84879b97091,
            0xb85045b68181585d,
            0x30644e72e131a029,
        ];
        for i in 0..4 {
            expected[i * 8..(i + 1) * 8].copy_from_slice(&modulus[i].to_le_bytes());
        }
        assert_eq!(memory::Bn254Fr::modulus_le_bytes(), expected);
    }

    #[test]
    fn test_r1cs_zero_public_inputs() {
        // Circuit with only witness variables, no public inputs
        let mut cs: ConstraintSystem = ConstraintSystem::new();
        let a = cs.alloc_witness();
        let b = cs.alloc_witness();
        let c = cs.alloc_witness();
        cs.enforce(
            LinearCombination::from_variable(a),
            LinearCombination::from_variable(b),
            LinearCombination::from_variable(c),
        );

        let data = write_r1cs(&cs, PrimeId::Bn254);
        let body = &data[24..24 + 64];

        let n_wires = u32::from_le_bytes(body[36..40].try_into().unwrap());
        assert_eq!(n_wires, 4); // ONE, a, b, c

        let n_pub_out = u32::from_le_bytes(body[40..44].try_into().unwrap());
        assert_eq!(n_pub_out, 0);

        let n_pub_in = u32::from_le_bytes(body[44..48].try_into().unwrap());
        assert_eq!(n_pub_in, 0);

        let n_prv_in = u32::from_le_bytes(body[48..52].try_into().unwrap());
        assert_eq!(n_prv_in, 3); // a, b, c
    }

    #[test]
    fn test_streaming_export_matches_in_memory_byte_for_byte() {
        let mut cs: ConstraintSystem = ConstraintSystem::new();
        let pub_out = cs.alloc_input();
        let a = cs.alloc_witness();
        let b = cs.alloc_witness();

        // Include both an already-simplified LC and an unsorted duplicate LC.
        let mut unsorted = LinearCombination::zero();
        unsorted.add_term(b, FieldElement::from_u64(3));
        unsorted.add_term(a, FieldElement::from_u64(2));
        unsorted.add_term(b, FieldElement::from_u64(4));
        unsorted.add_term(a, FieldElement::from_u64(2).neg()); // cancels a -> zero

        cs.enforce(
            unsorted,
            LinearCombination::from_variable(a),
            LinearCombination::from_variable(pub_out),
        );
        cs.enforce(
            LinearCombination::from_variable(a),
            LinearCombination::from_variable(b),
            LinearCombination::from_variable(pub_out),
        );

        let witness = vec![
            FieldElement::ONE,
            FieldElement::from_u64(42),
            FieldElement::from_u64(6),
            FieldElement::from_u64(7),
        ];

        let dir =
            std::env::temp_dir().join(format!("ach_export_stream_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r1cs_path = dir.join("test.r1cs");
        let wtns_path = dir.join("test.wtns");

        let r1cs_mem = write_r1cs(&cs, PrimeId::Bn254);
        let r1cs_len = write_r1cs_to_file(&cs, PrimeId::Bn254, &r1cs_path).unwrap();
        let r1cs_disk = std::fs::read(&r1cs_path).unwrap();
        assert_eq!(r1cs_len as usize, r1cs_mem.len());
        assert_eq!(r1cs_disk, r1cs_mem);

        let wtns_mem = write_wtns(&witness, PrimeId::Bn254);
        let wtns_len = write_wtns_to_file(&witness, PrimeId::Bn254, &wtns_path).unwrap();
        let wtns_disk = std::fs::read(&wtns_path).unwrap();
        assert_eq!(wtns_len as usize, wtns_mem.len());
        assert_eq!(wtns_disk, wtns_mem);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parallel_streaming_export_matches_in_memory_byte_for_byte() {
        let mut cs: ConstraintSystem = ConstraintSystem::new();
        let pub_out = cs.alloc_input();
        let a = cs.alloc_witness();
        let b = cs.alloc_witness();
        for i in 0..(PARALLEL_R1CS_EXPORT_THRESHOLD + 73) {
            let mut lc_a = LinearCombination::from_variable(a);
            lc_a.add_term(b, FieldElement::from_u64((i as u64) + 1));
            cs.enforce(
                lc_a,
                LinearCombination::from_variable(b),
                LinearCombination::from_variable(pub_out),
            );
        }

        let witness: Vec<FieldElement> = (0..(PARALLEL_WTNS_EXPORT_THRESHOLD + 123))
            .map(|i| FieldElement::from_u64(i as u64))
            .collect();

        let dir =
            std::env::temp_dir().join(format!("ach_export_par_stream_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r1cs_path = dir.join("par.r1cs");
        let wtns_path = dir.join("par.wtns");

        let r1cs_mem = write_r1cs(&cs, PrimeId::Bn254);
        let r1cs_len = write_r1cs_to_file(&cs, PrimeId::Bn254, &r1cs_path).unwrap();
        let r1cs_disk = std::fs::read(&r1cs_path).unwrap();
        assert_eq!(r1cs_len as usize, r1cs_mem.len());
        assert_eq!(r1cs_disk, r1cs_mem);

        let wtns_mem = write_wtns(&witness, PrimeId::Bn254);
        let wtns_len = write_wtns_to_file(&witness, PrimeId::Bn254, &wtns_path).unwrap();
        let wtns_disk = std::fs::read(&wtns_path).unwrap();
        assert_eq!(wtns_len as usize, wtns_mem.len());
        assert_eq!(wtns_disk, wtns_mem);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn goldilocks_r1cs_and_wtns_header_field_size_matches_8_byte_payloads() {
        use memory::field::GoldilocksFr;

        let mut cs: ConstraintSystem<GoldilocksFr> = ConstraintSystem::new();
        let pub_c = cs.alloc_input();
        let a = cs.alloc_witness();
        let b = cs.alloc_witness();
        cs.enforce(
            LinearCombination::from_variable(a),
            LinearCombination::from_variable(b),
            LinearCombination::from_variable(pub_c),
        );

        let r1cs = write_r1cs(&cs, PrimeId::Goldilocks);
        // Header section: 4 (field_size) + 8 (prime) + 4*4 + 8 + 4 = 40 bytes.
        let sec1_size = u64::from_le_bytes(r1cs[16..24].try_into().unwrap());
        assert_eq!(sec1_size, 40);
        let body = &r1cs[24..24 + 40];
        assert_eq!(u32::from_le_bytes(body[0..4].try_into().unwrap()), 8);
        assert_eq!(&body[4..12], &GoldilocksFr::modulus_le_bytes()[..8]);
        assert_eq!(u32::from_le_bytes(body[12..16].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(body[36..40].try_into().unwrap()), 1);

        // Section 2 (constraints): 1 constraint * 3 LCs * (4 + 4 + 8) = 48 bytes.
        let sec2_off = 24 + 40;
        assert_eq!(
            u32::from_le_bytes(r1cs[sec2_off..sec2_off + 4].try_into().unwrap()),
            2
        );
        assert_eq!(
            u64::from_le_bytes(r1cs[sec2_off + 4..sec2_off + 12].try_into().unwrap()),
            48
        );

        // Witness: header section = 4 + 8 + 4 = 16 bytes; values section = 4 * 8 = 32 bytes.
        let witness = vec![
            FieldElement::<GoldilocksFr>::one(),
            FieldElement::<GoldilocksFr>::from_u64(42),
            FieldElement::<GoldilocksFr>::from_u64(6),
            FieldElement::<GoldilocksFr>::from_u64(7),
        ];
        let wtns = write_wtns(&witness, PrimeId::Goldilocks);
        assert_eq!(u64::from_le_bytes(wtns[16..24].try_into().unwrap()), 16);
        assert_eq!(u32::from_le_bytes(wtns[24..28].try_into().unwrap()), 8);
        assert_eq!(&wtns[28..36], &GoldilocksFr::modulus_le_bytes()[..8]);
        assert_eq!(u32::from_le_bytes(wtns[36..40].try_into().unwrap()), 4);
        let val_sec_off = 40;
        assert_eq!(
            u32::from_le_bytes(wtns[val_sec_off..val_sec_off + 4].try_into().unwrap()),
            2
        );
        assert_eq!(
            u64::from_le_bytes(wtns[val_sec_off + 4..val_sec_off + 12].try_into().unwrap()),
            32
        );
        assert_eq!(
            u64::from_le_bytes(wtns[val_sec_off + 20..val_sec_off + 28].try_into().unwrap()),
            42
        );

        // Streaming file writers must match byte-for-byte.
        let dir = std::env::temp_dir().join(format!("ach_export_gl_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r1cs_path = dir.join("gl.r1cs");
        let wtns_path = dir.join("gl.wtns");
        write_r1cs_to_file(&cs, PrimeId::Goldilocks, &r1cs_path).unwrap();
        write_wtns_to_file(&witness, PrimeId::Goldilocks, &wtns_path).unwrap();
        assert_eq!(std::fs::read(&r1cs_path).unwrap(), r1cs);
        assert_eq!(std::fs::read(&wtns_path).unwrap(), wtns);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
