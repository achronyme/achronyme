//! Golden instruction streams for the direct interning path.
//!
//! Each `golden/*.txt` file holds one materialized stream, one
//! `Instruction` per line in `Debug` form, optionally preceded by a
//! `@@ next_var=N` header pinning the program watermark. The streams
//! were captured while the direct path was still differentially
//! checked against the retired bytecode-VM pipeline, so they pin the
//! exact `NodeId` numbering that pipeline produced (the two
//! `direct_only_*` shapes excepted — the VM pipeline rejected those).
//! A diff here means the emitted constraint system changed.

use ir_core::{Instruction, IrProgram};
use memory::Bn254Fr;

type F = Bn254Fr;

macro_rules! golden {
    ($name:literal) => {
        include_str!(concat!("golden/", $name, ".txt"))
    };
}
pub(super) use golden;

pub(super) fn stream(instructions: &[Instruction<F>]) -> Vec<String> {
    instructions
        .iter()
        .map(|inst| format!("{inst:?}"))
        .collect()
}

/// Assert `instructions` (and `next_var`, when the golden pins one)
/// match `golden` line for line. Returns the stream for shape
/// assertions.
#[track_caller]
pub(super) fn assert_golden_stream(
    instructions: &[Instruction<F>],
    next_var: u64,
    golden: &str,
) -> Vec<String> {
    let mut expected: Vec<&str> = golden.lines().collect();
    if let Some(header) = expected
        .first()
        .and_then(|l| l.strip_prefix("@@ next_var="))
    {
        let expected_next_var: u64 = header.parse().expect("golden next_var header");
        assert_eq!(next_var, expected_next_var, "next_var watermark");
        expected.remove(0);
    }
    let actual = stream(instructions);
    for (i, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
        assert_eq!(a, e, "instruction {i} diverges from the golden stream");
    }
    assert_eq!(actual.len(), expected.len(), "instruction count");
    actual
}

/// [`assert_golden_stream`] over a materialized program.
#[track_caller]
pub(super) fn assert_golden(program: &IrProgram<F>, golden: &str) -> Vec<String> {
    assert_golden_stream(&program.instructions, program.next_var, golden)
}
