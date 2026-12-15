use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use akron::ProveResult;
use halo2_proofs::halo2curves::bn256::{Bn256, Fr, G1Affine};
use halo2_proofs::plonk::{create_proof, keygen_pk, keygen_vk, verify_proof};
use halo2_proofs::poly::kzg::commitment::KZGCommitmentScheme;
use halo2_proofs::poly::kzg::multiopen::{ProverSHPLONK, VerifierSHPLONK};
use halo2_proofs::poly::kzg::strategy::SingleStrategy;
use halo2_proofs::transcript::{
    Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
};
use rand::rngs::OsRng;
use zkc::plonkish_backend::PlonkishCompiler;

use super::{
    fe_to_halo2, load_or_create_kzg_params, serialize_proof_json, serialize_public_json,
    serialize_vkey_json, AchronymePlonkishCircuit, CircuitParams,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct PlonkishProofTiming {
    pub params: Duration,
    pub keygen_vk: Duration,
    pub keygen_pk: Duration,
    pub prove: Duration,
    pub verify: Duration,
    pub serialize: Duration,
}

pub struct TimedPlonkishProof {
    pub result: ProveResult,
    pub timing: PlonkishProofTiming,
    pub k: u32,
    pub rows: usize,
}

/// Generate a native Plonkish proof using halo2 KZG, taking ownership of the compiler.
pub fn generate_plonkish_proof(
    compiler: PlonkishCompiler,
    cache_dir: &Path,
) -> Result<ProveResult, String> {
    generate_plonkish_proof_timed(compiler, cache_dir).map(|timed| timed.result)
}

/// Generate a native Plonkish proof and report phase timings.
pub fn generate_plonkish_proof_timed(
    compiler: PlonkishCompiler,
    cache_dir: &Path,
) -> Result<TimedPlonkishProof, String> {
    // Include `system.num_rows` (lookup tables) and `public_inputs.len()` so
    // range tables are never truncated and instance copies stay in-bounds.
    let instance_bridge_rows = compiler
        .system
        .copies
        .iter()
        .filter(|c| {
            c.left.column == compiler.col_instance && c.right.column == compiler.col_instance
        })
        .count();
    let rows = compiler
        .system
        .num_rows
        .max(compiler.num_circuit_rows())
        .max(compiler.public_inputs.len());
    let total_rows = rows + instance_bridge_rows;
    let k = (((total_rows + 10) as f64).log2().ceil() as u32).max(4);
    let mut timing = PlonkishProofTiming::default();

    let params = CircuitParams {
        range_table_bits: compiler.range_tables_bits(),
    };
    validate_plonkish_for_halo2(&compiler, rows, &params.range_table_bits)?;
    let instance_values: Vec<Fr> = compiler
        .public_inputs
        .iter()
        .enumerate()
        .map(|(i, _)| {
            let val = compiler.system.assignments.get(compiler.col_instance, i);
            fe_to_halo2(&val)
        })
        .collect::<Result<Vec<Fr>, String>>()?;

    let started = Instant::now();
    let params_path = cache_dir.join("plonkish").join(format!("params_k{k}.bin"));
    let kzg_params = load_or_create_kzg_params(k, &params_path)?;
    timing.params = started.elapsed();

    let compiler = Arc::new(compiler);
    let keygen_circuit = AchronymePlonkishCircuit {
        params: params.clone(),
        compiler: Arc::clone(&compiler),
        num_circuit_rows: rows,
        with_witness: false,
    };

    let started = Instant::now();
    let vk = keygen_vk(&kzg_params, &keygen_circuit)
        .map_err(|e| format!("halo2 keygen_vk failed: {e:?}"))?;
    timing.keygen_vk = started.elapsed();

    let started = Instant::now();
    let pk = keygen_pk(&kzg_params, vk.clone(), &keygen_circuit)
        .map_err(|e| format!("halo2 keygen_pk failed: {e:?}"))?;
    timing.keygen_pk = started.elapsed();

    let prove_circuit = AchronymePlonkishCircuit {
        params,
        compiler,
        num_circuit_rows: rows,
        with_witness: true,
    };
    let mut transcript = Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(vec![]);
    let instance_slice: &[Fr] = &instance_values;
    let instances: &[&[Fr]] = &[instance_slice];

    let started = Instant::now();
    create_proof::<
        KZGCommitmentScheme<Bn256>,
        ProverSHPLONK<'_, Bn256>,
        Challenge255<G1Affine>,
        OsRng,
        Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
        AchronymePlonkishCircuit,
    >(
        &kzg_params,
        &pk,
        &[prove_circuit],
        &[instances],
        OsRng,
        &mut transcript,
    )
    .map_err(|e| format!("halo2 proof creation failed: {e:?}"))?;
    let proof_bytes = transcript.finalize();
    timing.prove = started.elapsed();

    let started = Instant::now();
    let mut verifier_transcript =
        Blake2bRead::<&[u8], G1Affine, Challenge255<G1Affine>>::init(proof_bytes.as_slice());
    let strategy = SingleStrategy::new(&kzg_params);
    verify_proof::<
        KZGCommitmentScheme<Bn256>,
        VerifierSHPLONK<'_, Bn256>,
        Challenge255<G1Affine>,
        Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
        SingleStrategy<'_, Bn256>,
    >(
        &kzg_params,
        &vk,
        strategy,
        &[instances],
        &mut verifier_transcript,
    )
    .map_err(|e| format!("halo2 proof verification failed: {e:?}"))?;
    timing.verify = started.elapsed();

    let started = Instant::now();
    let proof_json = serialize_proof_json(&proof_bytes, &instance_values, k)?;
    let public_json = serialize_public_json(&instance_values)?;
    let vkey_json = serialize_vkey_json(&vk, k)?;
    timing.serialize = started.elapsed();

    Ok(TimedPlonkishProof {
        result: ProveResult::Proof {
            proof_json,
            public_json,
            vkey_json,
        },
        timing,
        k,
        rows,
    })
}

/// Production runtime preflight enforcing the structural invariants assumed by
/// `AchronymePlonkishCircuit` (mirroring `plonk-check`):
/// - exact single arithmetic gate `s_arith * (a * b + c - d) = 0`,
/// - exact range lookups `(sel_i, col_a) in table_i` with `table_i == 0..2^bits`,
/// - `col_zero == 0` and boolean `{0, 1}` selectors across `0..num_rows`,
/// - every copy constraint endpoint in bounds (`instance_row < num_pub` for
///   instance cells; `row < num_rows` on equality-enabled columns otherwise),
///   preventing Halo2 zero-padding bypasses or silently dropped gates/lookups.
pub(super) fn validate_plonkish_for_halo2(
    compiler: &PlonkishCompiler,
    num_rows: usize,
    range_table_bits: &[u32],
) -> Result<(), String> {
    use constraints::plonkish::Expression;
    use memory::FieldElement;

    let sys = &compiler.system;

    let expected_gate = Expression::cell(compiler.col_s_arith, 0).mul(
        Expression::cell(compiler.col_a, 0)
            .mul(Expression::cell(compiler.col_b, 0))
            .add(Expression::cell(compiler.col_c, 0))
            .sub(Expression::cell(compiler.col_d, 0)),
    );
    if sys.gates.len() != 1 || sys.gates[0].poly != expected_gate {
        return Err(format!(
            "unsupported Plonkish gate configuration for Halo2 backend (expected 1 standard arithmetic gate, got {})",
            sys.gates.len()
        ));
    }

    if sys.lookups.len() != range_table_bits.len()
        || sys.lookup_tables.len() != range_table_bits.len()
    {
        return Err(format!(
            "unsupported Plonkish lookup configuration for Halo2 backend (lookups={}, tables={}, range_tables={})",
            sys.lookups.len(),
            sys.lookup_tables.len(),
            range_table_bits.len()
        ));
    }

    for &bits in range_table_bits {
        let &sel_col = compiler
            .range_selectors
            .get(&bits)
            .ok_or_else(|| format!("missing range selector column for {bits}-bit range table"))?;
        let table_idx = compiler
            .range_table_index(bits)
            .ok_or_else(|| format!("missing range table index for {bits}-bit range table"))?;
        let table = sys
            .lookup_tables
            .get(table_idx)
            .ok_or_else(|| format!("out-of-bounds range table index {table_idx}"))?;
        let expected_len = 1usize
            .checked_shl(bits)
            .ok_or_else(|| format!("range table bit width {bits} overflows usize"))?;
        if table.values.len() != expected_len
            || !table
                .values
                .iter()
                .enumerate()
                .all(|(i, v)| *v == FieldElement::from_u64(i as u64))
        {
            return Err(format!(
                "range table `{}` values do not match 0..2^{bits}",
                table.name
            ));
        }

        let expected_sel = Some(Expression::cell(sel_col, 0));
        let expected_in = vec![Expression::cell(compiler.col_a, 0)];
        let expected_tbl = vec![Expression::cell(table.column, 0)];
        let matched = sys.lookups.iter().any(|l| {
            l.selector == expected_sel
                && l.input_exprs == expected_in
                && l.table_exprs == expected_tbl
        });
        if !matched {
            return Err(format!(
                "Plonkish lookup for {bits}-bit range table does not match Halo2 circuit shape"
            ));
        }

        for row in 0..num_rows {
            let sel_val = sys.assignments.get(sel_col, row);
            if !sel_val.is_zero() && sel_val != FieldElement::one() {
                return Err(format!(
                    "non-boolean range selector value at {bits}-bit row {row}"
                ));
            }
        }
    }

    for row in 0..num_rows {
        let s_arith = sys.assignments.get(compiler.col_s_arith, row);
        if !s_arith.is_zero() && s_arith != FieldElement::one() {
            return Err(format!("non-boolean s_arith selector at row {row}"));
        }
        if !sys.assignments.get(compiler.col_zero, row).is_zero() {
            return Err(format!("col_zero must be 0 at row {row}"));
        }
    }

    let num_pub = compiler.public_inputs.len();
    let is_valid_non_inst = |col: constraints::plonkish::Column, row: usize| -> bool {
        row < num_rows
            && (col == compiler.col_a
                || col == compiler.col_b
                || col == compiler.col_c
                || col == compiler.col_d
                || col == compiler.col_constant
                || col == compiler.col_zero)
    };
    for copy in &sys.copies {
        for cell in [copy.left, copy.right] {
            if cell.column == compiler.col_instance {
                if cell.row >= num_pub {
                    return Err(format!(
                        "copy constraint references out-of-bounds instance row {} (num_pub={num_pub})",
                        cell.row
                    ));
                }
            } else if !is_valid_non_inst(cell.column, cell.row) {
                return Err(format!(
                    "copy constraint references invalid or out-of-bounds cell {:?} (num_rows={num_rows})",
                    cell
                ));
            }
        }
    }

    Ok(())
}
