use std::path::Path;

use ir::passes::dense::DenseVarSet;
use ir::passes::fused::FusedInstructionStream;
use ir::stats::CircuitStats;
use ir::IrProgram;
use memory::FieldBackend;

fn circuit_name(path: &str) -> Option<String> {
    Path::new(path)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
}

/// `--circuit-stats` estimate from a materialized, optimized program.
pub(super) fn collect<F: FieldBackend>(
    enabled: bool,
    path: &str,
    program: &IrProgram<F>,
    proven: &DenseVarSet,
) -> Option<CircuitStats> {
    enabled
        .then(|| CircuitStats::from_program_dense(program, proven, circuit_name(path).as_deref()))
}

/// `--circuit-stats` estimate read straight off the streaming pipeline's
/// post-optimize stream. Borrows the stream — it is neither consumed nor
/// materialized, so enabling stats never changes how the circuit compiles.
pub(super) fn collect_from_stream<F: FieldBackend>(
    enabled: bool,
    path: &str,
    stream: &FusedInstructionStream<F>,
    proven: &DenseVarSet,
) -> Option<CircuitStats> {
    enabled.then(|| CircuitStats::from_fused_stream(stream, proven, circuit_name(path).as_deref()))
}

pub(super) fn print(stats: Option<CircuitStats>, final_r1cs_constraints: Option<usize>) {
    if let Some(stats) = stats {
        let stats = match final_r1cs_constraints {
            Some(constraints) => stats.with_final_r1cs_constraints(constraints),
            None => stats,
        };
        eprintln!("{stats}");
    }
}
