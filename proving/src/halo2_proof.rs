//! Native Plonkish proof generation using PSE halo2 with KZG on BN254.
//!
//! Maps the `PlonkishCompiler` output to a halo2 `Circuit` and generates
//! real KZG-PlonK proofs (setup, prove, verify) — in-process, no external deps.

use std::path::Path;
use std::sync::Arc;

use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::halo2curves::bn256::{Bn256, Fr};
use halo2_proofs::halo2curves::ff::PrimeField;
use halo2_proofs::plonk::{
    self, Advice, Circuit, Column as H2Column, ConstraintSystem, Fixed, Instance, Selector,
};
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::poly::kzg::commitment::ParamsKZG;
use halo2_proofs::poly::Rotation;
use memory::FieldElement;
use rand::rngs::OsRng;
use zkc::plonkish_backend::PlonkishCompiler;

mod serialization;
mod timing;
mod trace;

use serialization::{serialize_proof_json, serialize_public_json, serialize_vkey_json};
pub use timing::{
    generate_plonkish_proof, generate_plonkish_proof_timed, PlonkishProofTiming, TimedPlonkishProof,
};
pub use trace::{
    trace_halo2_circuit, Halo2CellRef, Halo2ColKind, Halo2Expr, Halo2GateTrace, Halo2LookupTrace,
    Halo2SynthesisTrace,
};

// ============================================================================
// Field conversion
// ============================================================================

/// Convert an Achronyme `FieldElement` (BN254 Fr) to a halo2 `Fr`.
fn fe_to_halo2(fe: &FieldElement) -> Result<Fr, String> {
    let bytes = fe.to_le_bytes();
    let mut repr = [0u8; 32];
    repr.copy_from_slice(&bytes);
    Option::from(Fr::from_repr(repr)).ok_or_else(|| "invalid BN254 field element".to_string())
}

// ============================================================================
// Circuit parameters
// ============================================================================

#[derive(Clone, Debug, Default)]
struct CircuitParams {
    range_table_bits: Vec<u32>,
}

// ============================================================================
// Circuit config (column handles from configure)
// ============================================================================

#[derive(Clone, Debug)]
struct AchronymeConfig {
    s_arith: Selector,
    /// Fixed columns for range lookup selectors (not dynamic Selectors —
    /// dynamic selectors are compressed by halo2 and break lookup arguments).
    range_sel_fixed: Vec<H2Column<Fixed>>,
    /// Fixed columns for range lookup tables (not TableColumn —
    /// lookup_any requires Expression-based tables).
    range_table_fixed: Vec<H2Column<Fixed>>,
    col_constant: H2Column<Fixed>,
    /// Dedicated fixed zero column (always 0) matching `PlonkishCompiler::col_zero`.
    col_zero: H2Column<Fixed>,
    col_a: H2Column<Advice>,
    col_b: H2Column<Advice>,
    col_c: H2Column<Advice>,
    col_d: H2Column<Advice>,
    col_instance: H2Column<Instance>,
}

// ============================================================================
// Circuit struct
// ============================================================================

/// Adapter circuit that maps Achronyme's PlonkishCompiler output to halo2.
struct AchronymePlonkishCircuit {
    params: CircuitParams,
    compiler: Arc<PlonkishCompiler>,
    num_circuit_rows: usize,
    /// When `false` (keygen / `without_witnesses`), advice cells are assigned
    /// `Value::unknown()` while ALL fixed columns, selectors, lookup tables,
    /// and copy/instance constraints remain intact so `vk` commits to the real circuit.
    with_witness: bool,
}

impl Circuit<Fr> for AchronymePlonkishCircuit {
    type Config = AchronymeConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = CircuitParams;

    fn without_witnesses(&self) -> Self {
        AchronymePlonkishCircuit {
            params: self.params.clone(),
            compiler: Arc::clone(&self.compiler),
            num_circuit_rows: self.num_circuit_rows,
            with_witness: false,
        }
    }

    fn params(&self) -> Self::Params {
        self.params.clone()
    }

    fn configure_with_params(
        meta: &mut ConstraintSystem<Fr>,
        params: Self::Params,
    ) -> Self::Config {
        configure_impl(meta, &params)
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        configure_impl(meta, &CircuitParams::default())
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), plonk::Error> {
        let sys = &self.compiler.system;
        let num_rows = self.num_circuit_rows;

        // Every range table must fit inside `num_rows`; truncating would break lookup soundness/completeness.
        for &bits in &self.params.range_table_bits {
            if (1usize << bits) > num_rows {
                return Err(plonk::Error::Synthesis);
            }
        }

        // Single region for the main circuit; return `(cell, instance_row)` bindings
        // from `assign_region` so `SimpleFloorPlanner`'s shape-measurement pass does
        // not duplicate `constrain_instance` calls.
        let instance_constraints = layouter.assign_region(
            || "main",
            |mut region| {
                let mut instance_constraints: Vec<(halo2_proofs::circuit::Cell, usize)> =
                    Vec::new();
                // Track assigned advice cells for copy constraints
                let mut assigned_advice: Vec<
                    Vec<Option<halo2_proofs::circuit::AssignedCell<Fr, Fr>>>,
                > = vec![vec![None; num_rows]; 4];

                // Track assigned fixed cells (`col_constant` and `col_zero`) for copy constraints
                let mut assigned_constant: Vec<Option<halo2_proofs::circuit::Cell>> =
                    vec![None; num_rows];
                let mut assigned_zero: Vec<Option<halo2_proofs::circuit::Cell>> =
                    vec![None; num_rows];

                // Assign fixed values (selectors + constant + zero columns)
                #[allow(clippy::needless_range_loop)]
                for row in 0..num_rows {
                    let s_arith_val = sys.assignments.get(self.compiler.col_s_arith, row);
                    if s_arith_val == FieldElement::one() {
                        config.s_arith.enable(&mut region, row)?;
                    } else if !s_arith_val.is_zero() {
                        return Err(plonk::Error::Synthesis);
                    }

                    // Assign range selector fixed columns (1 = active, 0 = inactive)
                    for (i, &bits) in self.params.range_table_bits.iter().enumerate() {
                        let &sel_col = self
                            .compiler
                            .range_selectors
                            .get(&bits)
                            .ok_or(plonk::Error::Synthesis)?;
                        let sel_val = sys.assignments.get(sel_col, row);
                        if !sel_val.is_zero() && sel_val != FieldElement::one() {
                            return Err(plonk::Error::Synthesis);
                        }
                        let sel_fr = fe_to_halo2(&sel_val).map_err(|_| plonk::Error::Synthesis)?;
                        region.assign_fixed(
                            || format!("range_sel_{bits}[{row}]"),
                            config.range_sel_fixed[i],
                            row,
                            || Value::known(sel_fr),
                        )?;
                    }

                    let const_val = sys.assignments.get(self.compiler.col_constant, row);
                    let const_fr = fe_to_halo2(&const_val).map_err(|_| plonk::Error::Synthesis)?;
                    let fixed_cell = region.assign_fixed(
                        || format!("constant[{row}]"),
                        config.col_constant,
                        row,
                        || Value::known(const_fr),
                    )?;
                    assigned_constant[row] = Some(fixed_cell.cell());

                    let zero_val = sys.assignments.get(self.compiler.col_zero, row);
                    if !zero_val.is_zero() {
                        return Err(plonk::Error::Synthesis);
                    }
                    let zero_cell = region.assign_fixed(
                        || format!("zero[{row}]"),
                        config.col_zero,
                        row,
                        || Value::known(Fr::zero()),
                    )?;
                    assigned_zero[row] = Some(zero_cell.cell());
                }

                // Assign range table fixed columns.
                // Each table column contains 0..2^bits-1 at the first 2^bits rows,
                // and 0 at all remaining rows. The lookup_any argument checks that
                // (sel * input) is in the multiset of table values.
                for (i, &bits) in self.params.range_table_bits.iter().enumerate() {
                    let table_size = 1usize << bits;
                    for row in 0..num_rows {
                        let val = if row < table_size {
                            Fr::from(row as u64)
                        } else {
                            Fr::zero()
                        };
                        region.assign_fixed(
                            || format!("range_table_{bits}[{row}]"),
                            config.range_table_fixed[i],
                            row,
                            || Value::known(val),
                        )?;
                    }
                }

                // Assign advice columns
                let advice_cols = [
                    (self.compiler.col_a, config.col_a, 0usize),
                    (self.compiler.col_b, config.col_b, 1),
                    (self.compiler.col_c, config.col_c, 2),
                    (self.compiler.col_d, config.col_d, 3),
                ];

                for &(achr_col, h2_col, idx) in &advice_cols {
                    #[allow(clippy::needless_range_loop)]
                    for row in 0..num_rows {
                        let val = if self.with_witness {
                            let raw = sys.assignments.get(achr_col, row);
                            Value::known(fe_to_halo2(&raw).map_err(|_| plonk::Error::Synthesis)?)
                        } else {
                            Value::unknown()
                        };
                        let cell = region.assign_advice(
                            || format!("advice_{idx}[{row}]"),
                            h2_col,
                            row,
                            || val,
                        )?;
                        assigned_advice[idx][row] = Some(cell);
                    }
                }

                // Extra advice row offset for equating two public instance cells directly
                // (`public a; public b; assert_eq(a, b)`), since Halo2's `constrain_instance`
                // binds a region cell to an instance row.
                let mut bridge_row = num_rows;

                // Apply copy constraints — fail closed on any OOB instance row
                // or unresolved endpoint!
                let num_pub = self.compiler.public_inputs.len();
                for copy in &sys.copies {
                    let left_is_inst = copy.left.column == self.compiler.col_instance;
                    let right_is_inst = copy.right.column == self.compiler.col_instance;
                    match (left_is_inst, right_is_inst) {
                        (false, false) => {
                            let l = resolve_cell(
                                &copy.left,
                                &assigned_advice,
                                &assigned_constant,
                                &assigned_zero,
                                &self.compiler,
                            )
                            .ok_or(plonk::Error::Synthesis)?;
                            let r = resolve_cell(
                                &copy.right,
                                &assigned_advice,
                                &assigned_constant,
                                &assigned_zero,
                                &self.compiler,
                            )
                            .ok_or(plonk::Error::Synthesis)?;
                            region.constrain_equal(l, r)?;
                        }
                        (true, false) => {
                            if copy.left.row >= num_pub {
                                return Err(plonk::Error::Synthesis);
                            }
                            let r = resolve_cell(
                                &copy.right,
                                &assigned_advice,
                                &assigned_constant,
                                &assigned_zero,
                                &self.compiler,
                            )
                            .ok_or(plonk::Error::Synthesis)?;
                            instance_constraints.push((r, copy.left.row));
                        }
                        (false, true) => {
                            if copy.right.row >= num_pub {
                                return Err(plonk::Error::Synthesis);
                            }
                            let l = resolve_cell(
                                &copy.left,
                                &assigned_advice,
                                &assigned_constant,
                                &assigned_zero,
                                &self.compiler,
                            )
                            .ok_or(plonk::Error::Synthesis)?;
                            instance_constraints.push((l, copy.right.row));
                        }
                        (true, true) => {
                            if copy.left.row >= num_pub || copy.right.row >= num_pub {
                                return Err(plonk::Error::Synthesis);
                            }
                            let val = if self.with_witness {
                                let raw = sys
                                    .assignments
                                    .get(self.compiler.col_instance, copy.left.row);
                                Value::known(
                                    fe_to_halo2(&raw).map_err(|_| plonk::Error::Synthesis)?,
                                )
                            } else {
                                Value::unknown()
                            };
                            let bridge = region.assign_advice(
                                || format!("instance_bridge[{bridge_row}]"),
                                config.col_a,
                                bridge_row,
                                || val,
                            )?;
                            bridge_row += 1;
                            instance_constraints.push((bridge.cell(), copy.left.row));
                            instance_constraints.push((bridge.cell(), copy.right.row));
                        }
                    }
                }

                Ok(instance_constraints)
            },
        )?;

        for (cell, instance_row) in instance_constraints {
            layouter.constrain_instance(cell, config.col_instance, instance_row)?;
        }

        Ok(())
    }
}

// ============================================================================
// Configure implementation
// ============================================================================

fn configure_impl(meta: &mut ConstraintSystem<Fr>, params: &CircuitParams) -> AchronymeConfig {
    let col_constant = meta.fixed_column();
    let col_zero = meta.fixed_column();
    let col_a = meta.advice_column();
    let col_b = meta.advice_column();
    let col_c = meta.advice_column();
    let col_d = meta.advice_column();
    let col_instance = meta.instance_column();

    meta.enable_equality(col_constant);
    meta.enable_equality(col_zero);
    meta.enable_equality(col_a);
    meta.enable_equality(col_b);
    meta.enable_equality(col_c);
    meta.enable_equality(col_d);
    meta.enable_equality(col_instance);

    let s_arith = meta.selector();

    // Arithmetic gate: s_arith * (a * b + c - d) = 0
    meta.create_gate("arithmetic", |vc| {
        let s = vc.query_selector(s_arith);
        let a = vc.query_advice(col_a, Rotation::cur());
        let b = vc.query_advice(col_b, Rotation::cur());
        let c = vc.query_advice(col_c, Rotation::cur());
        let d = vc.query_advice(col_d, Rotation::cur());
        vec![s * (a * b + c - d)]
    });

    // Range check lookups — one fixed selector + one fixed table per bit-width.
    // Uses lookup_any() with fixed columns (NOT dynamic Selectors) to avoid
    // the halo2 selector compression bug that breaks lookup arguments.
    // Pattern from PSE zkEVM-circuits: bilateral multiplication (s*input, s*table).
    let mut range_sel_fixed = Vec::new();
    let mut range_table_fixed = Vec::new();
    for &bits in &params.range_table_bits {
        let sel_col = meta.fixed_column();
        let table_col = meta.fixed_column();
        meta.enable_equality(sel_col);
        meta.enable_equality(table_col);
        range_sel_fixed.push(sel_col);
        range_table_fixed.push(table_col);

        meta.lookup_any(format!("range_{bits}"), |vc| {
            let s = vc.query_fixed(sel_col, Rotation::cur());
            let input = vc.query_advice(col_a, Rotation::cur());
            let table = vc.query_fixed(table_col, Rotation::cur());
            // Unilateral: s * input must be in the table multiset.
            // When s=0: LHS=0, and 0 is in the table (range starts at 0).
            // When s=1: LHS=input, must be in {0..2^bits-1}.
            vec![(s * input, table)]
        });
    }

    AchronymeConfig {
        s_arith,
        range_sel_fixed,
        range_table_fixed,
        col_constant,
        col_zero,
        col_a,
        col_b,
        col_c,
        col_d,
        col_instance,
    }
}

// ============================================================================
// Helper: resolve Achronyme CellRef → halo2 Cell
// ============================================================================

fn resolve_cell(
    cell: &constraints::plonkish::CellRef,
    assigned_advice: &[Vec<Option<halo2_proofs::circuit::AssignedCell<Fr, Fr>>>],
    assigned_constant: &[Option<halo2_proofs::circuit::Cell>],
    assigned_zero: &[Option<halo2_proofs::circuit::Cell>],
    compiler: &PlonkishCompiler,
) -> Option<halo2_proofs::circuit::Cell> {
    let col = cell.column;
    let row = cell.row;

    // Check advice columns
    if col == compiler.col_a {
        return assigned_advice
            .first()?
            .get(row)?
            .as_ref()
            .map(|c| c.cell());
    } else if col == compiler.col_b {
        return assigned_advice.get(1)?.get(row)?.as_ref().map(|c| c.cell());
    } else if col == compiler.col_c {
        return assigned_advice.get(2)?.get(row)?.as_ref().map(|c| c.cell());
    } else if col == compiler.col_d {
        return assigned_advice.get(3)?.get(row)?.as_ref().map(|c| c.cell());
    }

    // Check fixed columns (constant and dedicated zero column)
    if col == compiler.col_constant {
        return assigned_constant.get(row).copied().flatten();
    }
    if col == compiler.col_zero {
        return assigned_zero.get(row).copied().flatten();
    }

    None
}

// ============================================================================
// KZG params management
// ============================================================================

fn load_or_create_kzg_params(k: u32, path: &Path) -> Result<ParamsKZG<Bn256>, String> {
    if path.exists() {
        let data = std::fs::read(path).map_err(|e| format!("failed to read KZG params: {e}"))?;
        let params = ParamsKZG::<Bn256>::read(&mut &data[..])
            .map_err(|e| format!("failed to deserialize KZG params: {e}"))?;
        if params.k() != k {
            return Err(format!(
                "cached KZG params at {} have k={}, expected k={k}",
                path.display(),
                params.k()
            ));
        }
        return Ok(params);
    }

    eprintln!("generating KZG params for k={k} (this may take a moment)...");
    let params = ParamsKZG::<Bn256>::setup(k, OsRng);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create KZG params dir: {e}"))?;
    }
    let mut buf = Vec::new();
    params
        .write(&mut buf)
        .map_err(|e| format!("failed to serialize KZG params: {e}"))?;
    std::fs::write(path, &buf).map_err(|e| format!("failed to write KZG params: {e}"))?;

    Ok(params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::halo2curves::bn256::G1Affine;
    use halo2_proofs::plonk::{create_proof, keygen_pk, keygen_vk, verify_proof};
    use halo2_proofs::poly::kzg::commitment::KZGCommitmentScheme;
    use halo2_proofs::poly::kzg::multiopen::{ProverSHPLONK, VerifierSHPLONK};
    use halo2_proofs::poly::kzg::strategy::SingleStrategy;
    use halo2_proofs::transcript::{
        Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
    };
    use ir_forge::test_utils::lower_circuit;
    use memory::Bn254Fr;
    use std::collections::HashMap;
    use zkc::plonkish_backend::PlonkishWitnessGenerator;

    fn compile_plonkish_with_witness(
        source: &str,
        pubs: &[&str],
        wits: &[&str],
        inputs: &[(&str, u64)],
    ) -> PlonkishCompiler<Bn254Fr> {
        let mut program = lower_circuit::<Bn254Fr>(source, pubs, wits).unwrap();
        ir::passes::optimize(&mut program);
        let mut compiler = PlonkishCompiler::<Bn254Fr>::new();
        compiler.compile_ir(&program).unwrap();
        let wg = PlonkishWitnessGenerator::from_compiler(&compiler);
        let input_map: HashMap<String, FieldElement<Bn254Fr>> = inputs
            .iter()
            .map(|(k, v)| (k.to_string(), FieldElement::from_u64(*v)))
            .collect();
        wg.generate(&input_map, &mut compiler.system.assignments)
            .unwrap();
        compiler
            .system
            .verify()
            .expect("honest witness must verify");
        compiler
    }

    #[test]
    fn halo2_keygen_enforces_gates_public_inputs_col_zero_and_range_tables() {
        // Circuit exercises: arithmetic gate (a * b == out), public input copy (`out`),
        // `col_zero` copy (via `mux` boolean check `cond * (1 - cond) = 0`),
        // and 8-bit range lookup with a value (200) > num_circuit_rows.
        let source = "\
            let p = a * b\n\
            assert_eq(p, out)\n\
            let m = mux(cond, a, b)\n\
            assert_eq(m, chosen)\n\
            range_check(big, 8)\n\
        ";
        let compiler = compile_plonkish_with_witness(
            source,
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

        let rows = compiler
            .system
            .num_rows
            .max(compiler.num_circuit_rows())
            .max(compiler.public_inputs.len());
        // 8-bit range table has 256 rows; verify `rows` was NOT truncated to gate row count.
        assert!(
            rows >= 256,
            "range table rows must not be truncated: {rows}"
        );
        let k = (((rows + 10) as f64).log2().ceil() as u32).max(4);
        let kzg_params = ParamsKZG::<Bn256>::setup(k, OsRng);

        let params = CircuitParams {
            range_table_bits: compiler.range_tables_bits(),
        };
        let compiler_arc = Arc::new(compiler);
        let keygen_circuit = AchronymePlonkishCircuit {
            params: params.clone(),
            compiler: Arc::clone(&compiler_arc),
            num_circuit_rows: rows,
            with_witness: false,
        };
        let vk = keygen_vk(&kzg_params, &keygen_circuit).expect("keygen_vk");
        let pk = keygen_pk(&kzg_params, vk.clone(), &keygen_circuit).expect("keygen_pk");

        // 1. Honest proof verifies with honest public inputs [42, 6].
        let honest_instances = [Fr::from(42u64), Fr::from(6u64)];
        let prove_circuit = AchronymePlonkishCircuit {
            params: params.clone(),
            compiler: Arc::clone(&compiler_arc),
            num_circuit_rows: rows,
            with_witness: true,
        };
        let mut transcript =
            Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(vec![]);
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
            &[&[&honest_instances[..]]],
            OsRng,
            &mut transcript,
        )
        .expect("honest create_proof");
        let proof_bytes = transcript.finalize();

        let mut vt =
            Blake2bRead::<&[u8], G1Affine, Challenge255<G1Affine>>::init(proof_bytes.as_slice());
        assert!(
            verify_proof::<
                KZGCommitmentScheme<Bn256>,
                VerifierSHPLONK<'_, Bn256>,
                Challenge255<G1Affine>,
                Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
                SingleStrategy<'_, Bn256>,
            >(
                &kzg_params,
                &vk,
                SingleStrategy::new(&kzg_params),
                &[&[&honest_instances[..]]],
                &mut vt,
            )
            .is_ok(),
            "honest proof must verify against vk"
        );

        // 2. Verifying the honest proof against forged public inputs [999, 6] MUST FAIL!
        let forged_instances = [Fr::from(999u64), Fr::from(6u64)];
        let mut vt_bad_pub =
            Blake2bRead::<&[u8], G1Affine, Challenge255<G1Affine>>::init(proof_bytes.as_slice());
        assert!(
            verify_proof::<
                KZGCommitmentScheme<Bn256>,
                VerifierSHPLONK<'_, Bn256>,
                Challenge255<G1Affine>,
                Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
                SingleStrategy<'_, Bn256>,
            >(
                &kzg_params,
                &vk,
                SingleStrategy::new(&kzg_params),
                &[&[&forged_instances[..]]],
                &mut vt_bad_pub,
            )
            .is_err(),
            "forged public input MUST be rejected by Halo2 vk"
        );

        // 3. Proving with a tampered witness (corrupting col_a on row 0) MUST FAIL verification!
        let mut forged_compiler = compile_plonkish_with_witness(
            source,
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
        // Tamper `a` advice cell from 6 -> 123 (breaking `a * b == out`)
        let a_cell = forged_compiler.bindings["a"];
        forged_compiler.system.assignments.set(
            a_cell.column,
            a_cell.row,
            FieldElement::from_u64(123),
        );
        let forged_circuit = AchronymePlonkishCircuit {
            params,
            compiler: Arc::new(forged_compiler),
            num_circuit_rows: rows,
            with_witness: true,
        };
        let mut forged_tx = Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(vec![]);
        let forged_prove = create_proof::<
            KZGCommitmentScheme<Bn256>,
            ProverSHPLONK<'_, Bn256>,
            Challenge255<G1Affine>,
            OsRng,
            Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
            AchronymePlonkishCircuit,
        >(
            &kzg_params,
            &pk,
            &[forged_circuit],
            &[&[&honest_instances[..]]],
            OsRng,
            &mut forged_tx,
        );
        if let Ok(()) = forged_prove {
            let forged_bytes = forged_tx.finalize();
            let mut vt_bad_wit = Blake2bRead::<&[u8], G1Affine, Challenge255<G1Affine>>::init(
                forged_bytes.as_slice(),
            );
            assert!(
                verify_proof::<
                    KZGCommitmentScheme<Bn256>,
                    VerifierSHPLONK<'_, Bn256>,
                    Challenge255<G1Affine>,
                    Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
                    SingleStrategy<'_, Bn256>,
                >(
                    &kzg_params,
                    &vk,
                    SingleStrategy::new(&kzg_params),
                    &[&[&honest_instances[..]]],
                    &mut vt_bad_wit,
                )
                .is_err(),
                "forged witness proof MUST fail Halo2 verification against real vk"
            );
        }
    }

    #[test]
    fn halo2_preflight_rejects_oob_instance_copy_custom_gate_and_nonzero_col_zero() {
        use constraints::plonkish::{CellRef, Expression};
        use timing::validate_plonkish_for_halo2;

        let source = "let p = a * b\nassert_eq(p, out)\n";
        let base = || {
            compile_plonkish_with_witness(
                source,
                &["out"],
                &["a", "b"],
                &[("out", 42), ("a", 6), ("b", 7)],
            )
        };

        let ok = base();
        let rows = ok
            .system
            .num_rows
            .max(ok.num_circuit_rows())
            .max(ok.public_inputs.len());
        validate_plonkish_for_halo2(&ok, rows, &ok.range_tables_bits())
            .expect("honest Plonkish compiler must pass Halo2 preflight");

        // 1. Out-of-bounds instance row copy (>= public_inputs.len()).
        let mut oob = base();
        oob.system.add_copy(
            CellRef {
                column: oob.col_a,
                row: 0,
            },
            CellRef {
                column: oob.col_instance,
                row: oob.public_inputs.len(),
            },
        );
        assert!(
            validate_plonkish_for_halo2(&oob, rows, &oob.range_tables_bits()).is_err(),
            "preflight must reject out-of-bounds instance copy"
        );

        // 2. Extra custom gate silently ignored by Halo2 must be rejected.
        let mut extra_gate = base();
        extra_gate
            .system
            .register_gate("extra", Expression::cell(extra_gate.col_a, 0));
        assert!(
            validate_plonkish_for_halo2(&extra_gate, rows, &extra_gate.range_tables_bits())
                .is_err(),
            "preflight must reject extra custom gates"
        );

        // 3. Non-zero col_zero entry must be rejected.
        let mut bad_zero = base();
        bad_zero
            .system
            .assignments
            .set(bad_zero.col_zero, 0, FieldElement::from_u64(1));
        assert!(
            validate_plonkish_for_halo2(&bad_zero, rows, &bad_zero.range_tables_bits()).is_err(),
            "preflight must reject non-zero col_zero"
        );

        // 4. Non-boolean s_arith selector must be rejected.
        let mut bad_sel = base();
        bad_sel
            .system
            .assignments
            .set(bad_sel.col_s_arith, 0, FieldElement::from_u64(2));
        assert!(
            validate_plonkish_for_halo2(&bad_sel, rows, &bad_sel.range_tables_bits()).is_err(),
            "preflight must reject non-boolean s_arith selector"
        );
    }
}
