use std::collections::HashMap;

use akron::{ProveError, ProveResult};
use constraints::r1cs::ConstraintSystem;
use constraints::PoseidonParamsProvider;
use memory::{Bls12_381Fr, Bn254Fr, FieldBackend, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;

use crate::{walk_circom_hints, ProofEvent, ProveBackend, ProveEngine};

type CompiledR1cs<F> = (ConstraintSystem<F>, Vec<FieldElement<F>>, usize);

impl ProveEngine {
    fn compile_and_verify_r1cs<F: FieldBackend + PoseidonParamsProvider>(
        &self,
        program: ir::IrProgram<F>,
        prove_ir: &ir_forge::ProveIR,
        mut inputs: HashMap<String, FieldElement<F>>,
        circuit_stats: Option<ir::stats::CircuitStats>,
    ) -> Result<CompiledR1cs<F>, ProveError> {
        let mut r1cs = R1CSCompiler::<F>::new();
        let proven = ir::passes::bool_prop::compute_proven_boolean(&program);
        r1cs.set_proven_boolean(proven);
        r1cs.set_skip_eval_validation(true);
        r1cs.compile_ir(&program)
            .map_err(|e| ProveError::Compilation(format!("{e}")))?;
        drop(program);
        r1cs.release_emission_state();

        let mut artik_memo = artik::ArtikMemo::<F>::new();
        walk_circom_hints(prove_ir, &mut inputs, &mut artik_memo)?;
        r1cs.set_artik_memo(artik_memo);

        let witness = r1cs
            .fill_witness(&inputs)
            .map_err(|e| ProveError::Compilation(format!("{e}")))?;
        drop(inputs);

        r1cs.witness_ops = Default::default();
        let _ = r1cs.take_artik_memo();

        let _ = r1cs.optimize_r1cs();
        // `witness` was filled before optimization, so every wire holds the
        // value the prove block actually computed. The reduced system no
        // longer mentions eliminated wires; check each eliminated equation
        // here instead of overwriting the wire from it, which would let a
        // violated linear `assert_eq` prove.
        if let Some(subs) = &r1cs.substitution_map {
            constraints::r1cs_optimize::verify_substitution_map(subs, &witness)
                .map_err(|e| ProveError::Verification(format!("{e}")))?;
        }

        r1cs.cs
            .verify(&witness)
            .map_err(|e| ProveError::Verification(format!("{e}")))?;

        let n_constraints = r1cs.cs.num_constraints();
        if let Some(stats) = circuit_stats {
            self.observer
                .on_circuit_stats(stats.with_final_r1cs_constraints(n_constraints));
        }
        let cs = r1cs.into_constraint_system();
        Ok((cs, witness, n_constraints))
    }

    pub(crate) fn prove_r1cs_bn254(
        &self,
        program: ir::IrProgram<Bn254Fr>,
        prove_ir: &ir_forge::ProveIR,
        inputs: HashMap<String, FieldElement<Bn254Fr>>,
        circuit_stats: Option<ir::stats::CircuitStats>,
    ) -> Result<ProveResult, ProveError> {
        let (cs, witness, n_constraints) =
            self.compile_and_verify_r1cs(program, prove_ir, inputs, circuit_stats)?;
        let result = proving::groth16_bn254::generate_proof(
            &cs,
            &witness,
            &self.opts.cache_dir,
            &self.opts.key_source,
        )
        .map_err(ProveError::ProofGeneration)?;
        if let ProveResult::Proof { ref proof_json, .. } = result {
            self.observer.on_proof_generated(&ProofEvent {
                backend: ProveBackend::R1cs,
                count: n_constraints,
                proof_len: proof_json.len(),
            });
        }
        Ok(result)
    }

    pub(crate) fn prove_r1cs_bls12_381(
        &self,
        program: ir::IrProgram<Bls12_381Fr>,
        prove_ir: &ir_forge::ProveIR,
        inputs: HashMap<String, FieldElement<Bls12_381Fr>>,
        circuit_stats: Option<ir::stats::CircuitStats>,
    ) -> Result<ProveResult, ProveError> {
        let (cs, witness, n_constraints) =
            self.compile_and_verify_r1cs(program, prove_ir, inputs, circuit_stats)?;
        let result = proving::groth16_bls12_381::generate_proof(
            &cs,
            &witness,
            &self.opts.cache_dir,
            &self.opts.key_source,
        )
        .map_err(ProveError::ProofGeneration)?;
        if let ProveResult::Proof { ref proof_json, .. } = result {
            self.observer.on_proof_generated(&ProofEvent {
                backend: ProveBackend::R1cs,
                count: n_constraints,
                proof_len: proof_json.len(),
            });
        }
        Ok(result)
    }
}
