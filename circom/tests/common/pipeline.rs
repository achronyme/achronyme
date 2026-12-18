//! Full in-process Circom pipeline for regression tests:
//! Circom → ProveIR → instantiate → (optimize) → R1CS → witness →
//! `cs.verify`, generic over the scalar field.

use std::collections::HashMap;

use memory::{FieldBackend, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;

/// A compiled circuit together with its honest, verified witness.
pub struct Built<F: FieldBackend> {
    pub compiler: R1CSCompiler<F>,
    pub witness: Vec<FieldElement<F>>,
}

impl<F: FieldBackend> Built<F> {
    /// Honest witness value of the named wire (`out_3`, `in_0`, …).
    pub fn value(&self, wire: &str) -> FieldElement<F> {
        self.witness[self.index(wire)]
    }

    /// Whether the circuit has a wire with this flattened name.
    pub fn has_wire(&self, wire: &str) -> bool {
        self.compiler.bindings.contains_key(wire)
    }

    /// Number of public wires (outputs + public inputs), excluding the
    /// constant-one wire.
    pub fn num_public(&self) -> usize {
        self.compiler.cs.num_pub_inputs()
    }

    /// Whether the constraint system rejects the honest witness with
    /// `wire` overwritten by `value`.
    pub fn rejects_forged(&self, wire: &str, value: FieldElement<F>) -> bool {
        let mut forged = self.witness.clone();
        forged[self.index(wire)] = value;
        self.compiler.cs.verify(&forged).is_err()
    }

    fn index(&self, wire: &str) -> usize {
        self.compiler
            .bindings
            .get(wire)
            .unwrap_or_else(|| panic!("no wire `{wire}`"))
            .index()
    }
}

/// Run the whole pipeline in field `F`. `optimize` toggles both the IR
/// passes and the R1CS linear elimination (the CLI default vs
/// `--no-optimize`). Returns `Err` when any stage rejects the circuit
/// or its inputs: compilation, instantiation, witness generation, or
/// R1CS verification.
pub fn build_in<F>(source: &str, inputs: &[(&str, u64)], optimize: bool) -> Result<Built<F>, String>
where
    F: FieldBackend + constraints::poseidon::PoseidonParamsProvider,
{
    let compiled = circom::compile_to_prove_ir_with_prime(source, F::PRIME_ID)
        .map_err(|e| format!("compile: {e}"))?;
    let prove_ir = &compiled.prove_ir;
    let captures: HashMap<String, FieldElement<F>> = compiled
        .capture_values
        .iter()
        .map(|(k, v)| (k.clone(), FieldElement::<F>::from_u64(*v)))
        .collect();

    let mut program = prove_ir
        .instantiate::<F>(&captures, Some(&compiled.output_names))
        .map_err(|e| format!("instantiate: {e}"))?;
    if optimize {
        ir::passes::optimize(&mut program);
    }

    let fe_inputs: HashMap<String, FieldElement<F>> = inputs
        .iter()
        .map(|(k, v)| (k.to_string(), FieldElement::<F>::from_u64(*v)))
        .collect();
    let mut signals = circom::witness::compute_witness_hints_with_captures(
        prove_ir,
        &fe_inputs,
        &compiled.capture_values,
    )
    .map_err(|e| format!("witness hints: {e}"))?;
    for (name, fe) in &captures {
        signals.entry(name.clone()).or_insert(*fe);
    }

    let mut compiler = R1CSCompiler::<F>::new();
    let mut witness = compiler
        .compile_ir_with_witness(&program, &signals)
        .map_err(|e| format!("r1cs compile: {e}"))?;
    // The unoptimized system is the ground truth: check it before
    // linear elimination can re-derive (and so mask) a violated wire.
    compiler
        .cs
        .verify(&witness)
        .map_err(|e| format!("r1cs verify: {e:?}"))?;

    if optimize {
        compiler.optimize_r1cs();
        if let Some(subs) = &compiler.substitution_map {
            for (var_idx, lc) in subs {
                witness[*var_idx] = lc
                    .evaluate(&witness)
                    .map_err(|e| format!("substitution: {e:?}"))?;
            }
        }
        compiler
            .cs
            .verify(&witness)
            .map_err(|e| format!("optimized r1cs verify: {e:?}"))?;
    }

    Ok(Built { compiler, witness })
}

/// [`build_in`] over BN254, the default field.
pub fn build(
    source: &str,
    inputs: &[(&str, u64)],
    optimize: bool,
) -> Result<Built<memory::Bn254Fr>, String> {
    build_in::<memory::Bn254Fr>(source, inputs, optimize)
}

/// Compile only, returning the rendered compile error.
pub fn compile_error(source: &str) -> String {
    match circom::compile_to_prove_ir(source) {
        Ok(_) => panic!("expected a compile error, but the circuit compiled:\n{source}"),
        Err(e) => format!("{e}"),
    }
}

/// `[(name_0, v0), (name_1, v1), …]` for an array input.
pub fn array_inputs(name: &str, values: &[u64]) -> Vec<(String, u64)> {
    values
        .iter()
        .enumerate()
        .map(|(i, v)| (format!("{name}_{i}"), *v))
        .collect()
}

/// Borrowed view of [`array_inputs`] for [`build_in`].
pub fn as_refs(inputs: &[(String, u64)]) -> Vec<(&str, u64)> {
    inputs.iter().map(|(k, v)| (k.as_str(), *v)).collect()
}
