use std::sync::Arc;

use constraints::r1cs::{LinearCombination, Variable};
use memory::{Bn254Fr, FieldBackend};

// ============================================================================
// WitnessOp — compact 40-byte witness-replay operation
// ============================================================================

/// Boxed payload for multi-term `Multiply` (used under `direct_linear_mul` or
/// `divide_lcs` when operands are not single variables).
#[derive(Debug, Clone)]
pub struct MultiplyOp<F: FieldBackend = Bn254Fr> {
    pub target: Variable,
    pub a: LinearCombination<F>,
    pub b: LinearCombination<F>,
}

/// Boxed payload for multi-term `BitExtract` (when source is not a single wire).
#[derive(Debug, Clone)]
pub struct BitExtractOp<F: FieldBackend = Bn254Fr> {
    pub target: Variable,
    pub source: LinearCombination<F>,
    pub bit_index: u32,
}

/// Boxed payload for `IsZero` witness computation.
#[derive(Debug, Clone)]
pub struct IsZeroOp<F: FieldBackend = Bn254Fr> {
    pub diff: LinearCombination<F>,
    pub target_inv: Variable,
    pub target_result: Variable,
}

/// Boxed payload for `PoseidonHash` witness computation.
#[derive(Debug, Clone)]
pub struct PoseidonHashOp {
    pub left: Variable,
    pub right: Variable,
    pub output: Variable,
    pub internal_start: usize,
    pub internal_count: usize,
}

/// Boxed payload for `ArtikCall` witness computation.
///
/// `program_bytes` is `Arc<[u8]>` so the R1CS backend interns identical
/// bytecode payloads across emitted Artik calls.
#[derive(Debug, Clone)]
pub struct ArtikCallOp {
    pub outputs: Vec<Variable>,
    pub inputs: Vec<Variable>,
    pub program_bytes: Arc<[u8]>,
}

/// A single witness computation operation recorded during circuit compilation.
///
/// Each variant corresponds to a point where `R1CSCompiler` allocates an
/// intermediate variable. Replaying these operations with concrete input
/// values produces the full witness vector.
///
/// Memory layout: rare/wide variants (`Multiply`, `BitExtract`, `IsZero`,
/// `PoseidonHash`, `ArtikCall`) are boxed, while the dominant hot-path ops
/// (`MulVars`, `BitExtractVar`, `AssignLC`) live inline at `<= 40 B` with zero
/// heap allocations for single-wire products and bit extractions.
#[derive(Debug, Clone)]
pub enum WitnessOp<F: FieldBackend = Bn254Fr> {
    /// Assign: `target = lc.evaluate(witness)`
    /// Emitted by `materialize_lc` when it allocates a new variable.
    AssignLC {
        target: Variable,
        lc: LinearCombination<F>,
    },
    /// Fast single-wire multiply: `target = witness[a] * witness[b]` (0 heap allocs).
    MulVars {
        target: Variable,
        a: Variable,
        b: Variable,
    },
    /// General multi-term multiply: `target = a.evaluate(witness) * b.evaluate(witness)`.
    Multiply(Box<MultiplyOp<F>>),
    /// Inverse: `target = 1 / operand.evaluate(witness)`.
    Inverse {
        target: Variable,
        operand: LinearCombination<F>,
    },
    /// Fast single-wire bit extraction: `target = (witness[source] >> bit_index) & 1` (0 heap allocs).
    BitExtractVar {
        target: Variable,
        source: Variable,
        bit_index: u32,
    },
    /// General multi-term bit extraction: `target = (source.evaluate(witness) >> bit_index) & 1`.
    BitExtract(Box<BitExtractOp<F>>),
    /// IsZero gadget: if diff==0 then inv=0,result=1 else inv=1/diff,result=0.
    IsZero(Box<IsZeroOp<F>>),
    /// Integer division and modulo: q = floor(lhs / rhs), r = lhs - rhs * q.
    IntDivMod {
        q: Variable,
        r: Variable,
        lhs: Variable,
        rhs: Variable,
    },
    /// Poseidon hash: compute all ~361 internal wires by replaying the
    /// permutation natively.
    PoseidonHash(Box<PoseidonHashOp>),
    /// Artik witness program: decode + execute the embedded bytecode.
    ArtikCall(Box<ArtikCallOp>),
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn witness_op_stays_compact_at_40_bytes() {
        assert!(
            std::mem::size_of::<WitnessOp<Bn254Fr>>() <= 40,
            "WitnessOp<Bn254Fr> regressed above 40 bytes: {}",
            std::mem::size_of::<WitnessOp<Bn254Fr>>()
        );
    }
}
