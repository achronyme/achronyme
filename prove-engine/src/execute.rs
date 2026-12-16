use std::collections::HashMap;

use akron::{ProveError, ProveHandler, ProveResult};
use constraints::PoseidonParamsProvider;
use memory::field::PrimeId;
use memory::{Bls12_381Fr, Bn254Fr, FieldBackend, FieldElement};

use crate::{walk_circom_hints, ProveBackend, ProveEngine};

fn vm_fe_to_bls12_381(fe: FieldElement<Bn254Fr>) -> FieldElement<Bls12_381Fr> {
    let canon = fe.to_canonical();
    let neg = fe.neg();
    let neg_canon = neg.to_canonical();
    let is_neg = [neg_canon[3], neg_canon[2], neg_canon[1], neg_canon[0]]
        < [canon[3], canon[2], canon[1], canon[0]];
    if is_neg {
        let pos = FieldElement::<Bls12_381Fr>::from_le_bytes(&neg.to_le_bytes())
            .expect("BN254 canonical element fits strictly inside BLS12-381");
        pos.neg()
    } else {
        FieldElement::<Bls12_381Fr>::from_le_bytes(&fe.to_le_bytes())
            .expect("BN254 canonical element fits strictly inside BLS12-381")
    }
}

fn collect_inputs<F: FieldBackend>(
    prove_ir: &ir_forge::ProveIR,
    scope_values: &HashMap<String, FieldElement<F>>,
) -> Result<HashMap<String, FieldElement<F>>, ProveError> {
    let mut inputs = HashMap::new();
    for input in prove_ir
        .public_inputs
        .iter()
        .chain(prove_ir.witness_inputs.iter())
    {
        match &input.array_size {
            Some(ir_forge::ArraySize::Literal(n)) => {
                for i in 0..*n {
                    let elem_name = format!("{}_{i}", input.name);
                    let fe = scope_values.get(&elem_name).ok_or_else(|| {
                        ProveError::IrLowering(format!("variable `{elem_name}` not found in scope"))
                    })?;
                    inputs.insert(elem_name, *fe);
                }
            }
            None => {
                let fe = scope_values.get(&input.name).ok_or_else(|| {
                    ProveError::IrLowering(format!("variable `{}` not found in scope", input.name))
                })?;
                inputs.insert(input.name.clone(), *fe);
            }
            Some(ir_forge::ArraySize::Capture(_)) => {}
        }
    }
    for cap in &prove_ir.captures {
        let fe = scope_values.get(&cap.name).ok_or_else(|| {
            ProveError::IrLowering(format!("capture `{}` not found in scope", cap.name))
        })?;
        inputs.insert(cap.name.clone(), *fe);
    }
    Ok(inputs)
}

impl ProveEngine {
    fn instantiate_and_stats<F: FieldBackend + PoseidonParamsProvider>(
        &self,
        prove_ir: &ir_forge::ProveIR,
        scope_values: &HashMap<String, FieldElement<F>>,
    ) -> Result<(ir::IrProgram<F>, Option<ir::stats::CircuitStats>), ProveError> {
        // Groth16/R1CS always takes the streaming instantiate + fused
        // optimizer; `circuit_stats` only reads the outcome and never
        // changes the pipeline. Plonkish walks the materialized program.
        let lean = matches!(self.opts.backend, ProveBackend::R1cs);
        let name = prove_ir.name.as_deref();
        let (program, circuit_stats) = if lean {
            let bundle = prove_ir
                .instantiate_sink::<F>(scope_values, None, false)
                .map_err(|e| ProveError::IrLowering(format!("{e}")))?;
            let outcome = ir::passes::fused::optimize_lean_sink(bundle);
            let circuit_stats = self
                .opts
                .circuit_stats
                .then(|| ir::stats::CircuitStats::from_fused_outcome(&outcome, name));
            (outcome.program, circuit_stats)
        } else {
            let mut program = prove_ir
                .instantiate::<F>(scope_values, None)
                .map_err(|e| ProveError::IrLowering(format!("{e}")))?;
            ir::passes::optimize(&mut program);
            let circuit_stats = self.opts.circuit_stats.then(|| {
                let proven = ir::passes::bool_prop::compute_proven_boolean_dense(&program);
                ir::stats::CircuitStats::from_program_dense(&program, &proven, name)
            });
            (program, circuit_stats)
        };
        Ok((program, circuit_stats))
    }
}

impl ProveHandler for ProveEngine {
    fn execute_prove_ir(
        &self,
        prove_ir_bytes: &[u8],
        scope_values: &HashMap<String, FieldElement>,
    ) -> Result<ProveResult, ProveError> {
        // 1. Deserialize ProveIR from bytes and verify its serialized prime
        //    matches the engine's target curve so BN254-folded constants can
        //    never silently enter a BLS12-381 proof (or vice versa).
        let (prove_ir, serialized_prime) = ir_forge::ProveIR::from_bytes(prove_ir_bytes)
            .map_err(|e| ProveError::IrLowering(format!("ProveIR deserialization: {e}")))?;
        if serialized_prime != self.opts.prime_id {
            return Err(ProveError::IrLowering(format!(
                "ProveIR was compiled for prime `{}` but prove engine targets `{}`",
                serialized_prime.name(),
                self.opts.prime_id.name()
            )));
        }

        match self.opts.backend {
            ProveBackend::R1cs => match self.opts.prime_id {
                PrimeId::Bn254 => {
                    let (program, circuit_stats) =
                        self.instantiate_and_stats::<Bn254Fr>(&prove_ir, scope_values)?;
                    let inputs = collect_inputs::<Bn254Fr>(&prove_ir, scope_values)?;
                    self.prove_r1cs_bn254(program, &prove_ir, inputs, circuit_stats)
                }
                PrimeId::Bls12_381 => {
                    let bls_scope: HashMap<String, FieldElement<Bls12_381Fr>> = scope_values
                        .iter()
                        .map(|(k, &v)| (k.clone(), vm_fe_to_bls12_381(v)))
                        .collect();
                    let (program, circuit_stats) =
                        self.instantiate_and_stats::<Bls12_381Fr>(&prove_ir, &bls_scope)?;
                    let inputs = collect_inputs::<Bls12_381Fr>(&prove_ir, &bls_scope)?;
                    self.prove_r1cs_bls12_381(program, &prove_ir, inputs, circuit_stats)
                }
                other => Err(ProveError::ProofGeneration(format!(
                    "Groth16 proof generation not supported for prime `{}`",
                    other.name()
                ))),
            },
            ProveBackend::Plonkish => {
                if self.opts.prime_id != PrimeId::Bn254 {
                    return Err(ProveError::ProofGeneration(format!(
                        "Plonkish/Halo2 proving is only supported for bn254, got `{}`",
                        self.opts.prime_id.name()
                    )));
                }
                let (program, circuit_stats) =
                    self.instantiate_and_stats::<Bn254Fr>(&prove_ir, scope_values)?;
                let mut inputs = collect_inputs::<Bn254Fr>(&prove_ir, scope_values)?;
                if let Some(stats) = circuit_stats {
                    self.observer.on_circuit_stats(stats);
                }
                let mut artik_memo = artik::ArtikMemo::<Bn254Fr>::new();
                walk_circom_hints(&prove_ir, &mut inputs, &mut artik_memo)?;
                self.prove_plonkish(&program, &inputs)
            }
        }
    }
}
