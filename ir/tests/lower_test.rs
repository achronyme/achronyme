use ir::{Instruction, Visibility};
use ir_forge::test_utils::{lower_circuit, lower_self_contained, lower_self_contained_extended};
use ir_forge::{ExtendedInstruction, ExtendedIrProgram};
use memory::FieldElement;

/// Helper: lower a circuit with given public/witness inputs.
fn lower(source: &str, public: &[&str], witness: &[&str]) -> Vec<Instruction> {
    lower_circuit::<memory::Bn254Fr>(source, public, witness)
        .expect("lowering failed")
        .into_instructions()
}

/// Lower to the pre-Lysis `ExtendedIrProgram`. Lysis intentionally clears
/// `var_types` at its boundary (downstream passes must not trust type
/// metadata for soundness), so type-propagation tests observe types here.
fn lower_typed(source: &str) -> ExtendedIrProgram {
    lower_self_contained_extended::<memory::Bn254Fr>(source)
        .expect("should lower")
        .2
}

/// The top-level plain instructions of an extended program.
fn plain(prog: &ExtendedIrProgram) -> impl Iterator<Item = &Instruction> {
    prog.body.iter().filter_map(|node| match node {
        ExtendedInstruction::Plain(inst) => Some(inst),
        _ => None,
    })
}

/// Count instructions of a specific type.
fn count<F>(insts: &[Instruction], pred: F) -> usize
where
    F: Fn(&Instruction) -> bool,
{
    insts.iter().filter(|i| pred(i)).count()
}

#[path = "lower_test/atoms_ops.rs"]
mod atoms_ops;

#[path = "lower_test/builtins_control_errors.rs"]
mod builtins_control_errors;

#[path = "lower_test/dce.rs"]
mod dce;

#[path = "lower_test/typing_basics.rs"]
mod typing_basics;

#[path = "lower_test/typing_enforcement.rs"]
mod typing_enforcement;
