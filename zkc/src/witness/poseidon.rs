use constraints::poseidon::PoseidonParams;
use constraints::r1cs::Variable;
use memory::{FieldBackend, FieldElement};

use super::WitnessError;

/// Fill the ~361 internal Poseidon wires by replaying the permutation natively.
///
/// This must replicate *exactly* the variable allocation order of
/// `poseidon_hash_circuit` → `poseidon_permutation_circuit` in
/// `constraints/src/poseidon.rs`.
#[allow(clippy::needless_range_loop)]
pub(crate) fn fill_poseidon_witness<F: FieldBackend>(
    witness: &mut [FieldElement<F>],
    params: &PoseidonParams<F>,
    left: Variable,
    right: Variable,
    internal_start: usize,
    internal_count: usize,
) -> Result<(), WitnessError> {
    let total_rounds = params.r_f + params.r_p;
    let half_f = params.r_f / 2;

    let mut var_idx = internal_start;

    // First wire: capacity = 0
    witness[var_idx] = FieldElement::<F>::zero();
    var_idx += 1;

    // Initial state: [capacity=0, left, right]
    let mut state = [
        FieldElement::<F>::zero(),
        witness[left.index()],
        witness[right.index()],
    ];

    for r in 0..total_rounds {
        // 1. Add round constants
        for i in 0..params.t {
            state[i] = state[i].add(&params.round_constants[r * params.t + i]);
        }

        // 2. S-box layer (must match `constraints/src/poseidon/circuit.rs::sbox_circuit`)
        let mut fill_sbox = |x: FieldElement<F>, var_idx: &mut usize| -> FieldElement<F> {
            match params.alpha {
                5 => {
                    let x2 = x.mul(&x);
                    witness[*var_idx] = x2;
                    *var_idx += 1;
                    let x4 = x2.mul(&x2);
                    witness[*var_idx] = x4;
                    *var_idx += 1;
                    let x5 = x4.mul(&x);
                    witness[*var_idx] = x5;
                    *var_idx += 1;
                    x5
                }
                7 => {
                    let x2 = x.mul(&x);
                    witness[*var_idx] = x2;
                    *var_idx += 1;
                    let x3 = x2.mul(&x);
                    witness[*var_idx] = x3;
                    *var_idx += 1;
                    let x6 = x3.mul(&x3);
                    witness[*var_idx] = x6;
                    *var_idx += 1;
                    let x7 = x6.mul(&x);
                    witness[*var_idx] = x7;
                    *var_idx += 1;
                    x7
                }
                other => panic!("unsupported S-box exponent α={other} in Poseidon witness"),
            }
        };
        if r < half_f || r >= half_f + params.r_p {
            // Full round: S-box on all elements
            for i in 0..params.t {
                state[i] = fill_sbox(state[i], &mut var_idx);
            }
        } else {
            // Partial round: S-box on state[0] only
            state[0] = fill_sbox(state[0], &mut var_idx);
        }

        // 3. MDS matrix multiplication
        let old = state;
        for i in 0..params.t {
            state[i] = FieldElement::<F>::zero();
            for j in 0..params.t {
                state[i] = state[i].add(&params.mds[i][j].mul(&old[j]));
            }
        }

        // 4. Materialize state[1..] in partial rounds
        if r >= half_f && r < half_f + params.r_p {
            for i in 1..params.t {
                witness[var_idx] = state[i];
                var_idx += 1;
            }
        }
    }

    // Output state materialization (3 variables)
    for i in 0..params.t {
        witness[var_idx] = state[i];
        var_idx += 1;
    }

    // Sanity check: we filled exactly the expected number of wires
    debug_assert_eq!(
        var_idx - internal_start,
        internal_count,
        "Poseidon fill mismatch: filled {} wires but expected {}",
        var_idx - internal_start,
        internal_count
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use constraints::poseidon::{poseidon_hash, PoseidonParams};
    use ir::types::{Instruction, IrProgram, Visibility};
    use memory::field::{GoldilocksFr, PrimeId};
    use memory::FieldElement;

    use crate::plonkish_backend::{PlonkishCompiler, PlonkishWitnessGenerator};
    use crate::r1cs_backend::R1CSCompiler;

    #[test]
    fn poseidon_goldilocks_alpha7_matches_native_in_r1cs_and_plonkish() {
        let a = FieldElement::<GoldilocksFr>::from_u64(11);
        let b = FieldElement::<GoldilocksFr>::from_u64(29);
        let params = PoseidonParams::<GoldilocksFr>::goldilocks_t3();
        let expected = poseidon_hash(&params, a, b);

        let mut prog = IrProgram::<GoldilocksFr>::new();
        let va = prog.fresh_var();
        let vb = prog.fresh_var();
        let vout = prog.fresh_var();
        let vh = prog.fresh_var();
        let veq = prog.fresh_var();
        prog.push(Instruction::Input {
            result: vout,
            name: "out".into(),
            visibility: Visibility::Public,
        });
        prog.push(Instruction::Input {
            result: va,
            name: "a".into(),
            visibility: Visibility::Witness,
        });
        prog.push(Instruction::Input {
            result: vb,
            name: "b".into(),
            visibility: Visibility::Witness,
        });
        prog.push(Instruction::PoseidonHash {
            result: vh,
            left: va,
            right: vb,
        });
        prog.push(Instruction::AssertEq {
            result: veq,
            lhs: vh,
            rhs: vout,
            message: None,
        });

        let inputs: HashMap<String, FieldElement<GoldilocksFr>> =
            [("out".into(), expected), ("a".into(), a), ("b".into(), b)]
                .into_iter()
                .collect();

        // 1. R1CS witness generation + verification over GoldilocksFr (alpha = 7)
        let mut rc = R1CSCompiler::<GoldilocksFr>::new();
        rc.prime_id = PrimeId::Goldilocks;
        let w = rc.compile_ir_with_witness(&prog, &inputs).unwrap();
        rc.cs
            .verify(&w)
            .expect("R1CS Goldilocks Poseidon alpha=7 witness must verify");

        // 2. Plonkish witness generation + verification over GoldilocksFr (alpha = 7)
        let mut pc = PlonkishCompiler::<GoldilocksFr>::new();
        pc.compile_ir(&prog).unwrap();
        let wg = PlonkishWitnessGenerator::from_compiler(&pc);
        wg.generate(&inputs, &mut pc.system.assignments).unwrap();
        pc.system
            .verify()
            .expect("Plonkish Goldilocks Poseidon alpha=7 must match native hash");
    }
}
