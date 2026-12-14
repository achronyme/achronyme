use std::collections::HashMap;
use std::fmt;

use diagnostics::SpanRange;

use memory::FieldBackend;

use super::dense::DenseVarSet;
use crate::types::{Instruction, IrProgram, SsaVar, Visibility};

/// Taint level for an SSA variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taint {
    Constant,
    Public,
    Witness,
}

impl Taint {
    fn merge(self, other: Taint) -> Taint {
        match (self, other) {
            (Taint::Witness, _) | (_, Taint::Witness) => Taint::Witness,
            (Taint::Public, _) | (_, Taint::Public) => Taint::Public,
            _ => Taint::Constant,
        }
    }
}

/// A warning emitted by taint analysis.
#[derive(Debug)]
pub enum TaintWarning {
    /// An input variable that appears in computations but never flows into
    /// any `assert_eq` constraint — the prover could supply any value.
    UnderConstrained {
        name: String,
        var: SsaVar,
        visibility: Visibility,
        span: Option<SpanRange>,
    },
    /// An input variable that is never referenced by any instruction.
    UnusedInput {
        name: String,
        var: SsaVar,
        visibility: Visibility,
        span: Option<SpanRange>,
    },
}

impl TaintWarning {
    pub fn span(&self) -> Option<&SpanRange> {
        match self {
            TaintWarning::UnderConstrained { span, .. }
            | TaintWarning::UnusedInput { span, .. } => span.as_ref(),
        }
    }
}

impl fmt::Display for TaintWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TaintWarning::UnderConstrained {
                name, visibility, ..
            } => {
                let vis = match visibility {
                    Visibility::Public => "public",
                    Visibility::Witness => "witness",
                };
                write!(
                    f,
                    "{vis} input `{name}` is under-constrained (not in any assert_eq)"
                )
            }
            TaintWarning::UnusedInput {
                name, visibility, ..
            } => {
                let vis = match visibility {
                    Visibility::Public => "public",
                    Visibility::Witness => "witness",
                };
                write!(f, "{vis} input `{name}` is unused")
            }
        }
    }
}

/// Run under-constrained / unused input analysis without constructing the
/// per-instruction `HashMap<SsaVar, Taint>`.
///
/// Produces the exact same `Vec<TaintWarning>` in the same order as
/// [`taint_analysis`], using dense bitsets and zero-allocation operand
/// traversal (`for_each_operand`) instead of SipHash sets and per-instruction
/// `Vec<SsaVar>` clones.
pub fn taint_warnings<F: FieldBackend>(program: &IrProgram<F>) -> Vec<TaintWarning> {
    let cap = program.next_var() as usize;
    let mut inputs: Vec<(SsaVar, String, Visibility)> = Vec::new();
    let mut used_vars = DenseVarSet::with_capacity(cap);
    let mut constrained_vars = DenseVarSet::with_capacity(cap);

    for inst in &program.instructions {
        inst.for_each_operand(|v| {
            used_vars.insert(v);
        });
        match inst {
            Instruction::Input {
                result,
                name,
                visibility,
            } => {
                inputs.push((*result, name.clone(), *visibility));
            }
            Instruction::AssertEq { lhs, rhs, .. } => {
                constrained_vars.insert(*lhs);
                constrained_vars.insert(*rhs);
            }
            Instruction::RangeCheck { operand, .. }
            | Instruction::Assert { operand, .. }
            | Instruction::Decompose { operand, .. } => {
                constrained_vars.insert(*operand);
            }
            _ => {}
        }
    }

    propagate_constrained(program, &mut constrained_vars);
    collect_warnings(program, &inputs, &used_vars, &constrained_vars)
}

fn propagate_constrained<F: FieldBackend>(
    program: &IrProgram<F>,
    constrained_vars: &mut DenseVarSet,
) {
    loop {
        let mut changed = false;
        for inst in program.iter().rev() {
            let result = inst.result_var();
            if constrained_vars.contains(result) {
                inst.for_each_operand(|op| {
                    if constrained_vars.insert(op) {
                        changed = true;
                    }
                });
            }
        }
        if !changed {
            break;
        }
    }
}

fn collect_warnings<F: FieldBackend>(
    program: &IrProgram<F>,
    inputs: &[(SsaVar, String, Visibility)],
    used_vars: &DenseVarSet,
    constrained_vars: &DenseVarSet,
) -> Vec<TaintWarning> {
    let mut warnings = Vec::new();
    for (var, name, visibility) in inputs {
        let span = program.input_spans.get(name).cloned();
        if !used_vars.contains(*var) {
            warnings.push(TaintWarning::UnusedInput {
                name: name.clone(),
                var: *var,
                visibility: *visibility,
                span,
            });
        } else if !constrained_vars.contains(*var) {
            warnings.push(TaintWarning::UnderConstrained {
                name: name.clone(),
                var: *var,
                visibility: *visibility,
                span,
            });
        }
    }
    warnings
}

/// Run taint analysis on an IR program.
///
/// Returns the taint map and a list of warnings about under-constrained
/// or unused inputs.
pub fn taint_analysis<F: FieldBackend>(
    program: &IrProgram<F>,
) -> (HashMap<SsaVar, Taint>, Vec<TaintWarning>) {
    let cap = program.next_var() as usize;
    let mut inputs: Vec<(SsaVar, String, Visibility)> = Vec::new();
    let mut taints: HashMap<SsaVar, Taint> = HashMap::new();
    let mut used_vars = DenseVarSet::with_capacity(cap);
    let mut constrained_vars = DenseVarSet::with_capacity(cap);

    // Forward pass: compute taints and track usage
    for inst in &program.instructions {
        match inst {
            Instruction::Const { result, .. } => {
                taints.insert(*result, Taint::Constant);
            }
            Instruction::Input {
                result,
                name,
                visibility,
            } => {
                let taint = match visibility {
                    Visibility::Public => Taint::Public,
                    Visibility::Witness => Taint::Witness,
                };
                taints.insert(*result, taint);
                inputs.push((*result, name.clone(), *visibility));
            }
            Instruction::Add { result, lhs, rhs } | Instruction::Mul { result, lhs, rhs } => {
                used_vars.insert(*lhs);
                used_vars.insert(*rhs);
                let t = taint_of(&taints, *lhs).merge(taint_of(&taints, *rhs));
                taints.insert(*result, t);
            }
            Instruction::Sub { result, lhs, rhs } => {
                used_vars.insert(*lhs);
                used_vars.insert(*rhs);
                let t = if lhs == rhs {
                    Taint::Constant
                } else {
                    taint_of(&taints, *lhs).merge(taint_of(&taints, *rhs))
                };
                taints.insert(*result, t);
            }
            Instruction::Div { result, lhs, rhs } => {
                used_vars.insert(*lhs);
                used_vars.insert(*rhs);
                let t = if lhs == rhs {
                    Taint::Constant
                } else {
                    taint_of(&taints, *lhs).merge(taint_of(&taints, *rhs))
                };
                taints.insert(*result, t);
            }
            Instruction::Neg { result, operand } => {
                used_vars.insert(*operand);
                taints.insert(*result, taint_of(&taints, *operand));
            }
            Instruction::Mux {
                result,
                cond,
                if_true,
                if_false,
            } => {
                used_vars.insert(*cond);
                used_vars.insert(*if_true);
                used_vars.insert(*if_false);
                let t = taint_of(&taints, *cond)
                    .merge(taint_of(&taints, *if_true))
                    .merge(taint_of(&taints, *if_false));
                taints.insert(*result, t);
            }
            Instruction::AssertEq {
                result, lhs, rhs, ..
            } => {
                used_vars.insert(*lhs);
                used_vars.insert(*rhs);
                constrained_vars.insert(*lhs);
                constrained_vars.insert(*rhs);
                let t = taint_of(&taints, *lhs).merge(taint_of(&taints, *rhs));
                taints.insert(*result, t);
            }
            Instruction::PoseidonHash {
                result,
                left,
                right,
            } => {
                used_vars.insert(*left);
                used_vars.insert(*right);
                let t = taint_of(&taints, *left).merge(taint_of(&taints, *right));
                taints.insert(*result, t);
            }
            Instruction::RangeCheck {
                result, operand, ..
            } => {
                used_vars.insert(*operand);
                constrained_vars.insert(*operand);
                taints.insert(*result, taint_of(&taints, *operand));
            }
            Instruction::Not { result, operand } => {
                used_vars.insert(*operand);
                taints.insert(*result, taint_of(&taints, *operand));
            }
            Instruction::And { result, lhs, rhs }
            | Instruction::Or { result, lhs, rhs }
            | Instruction::IsEq { result, lhs, rhs }
            | Instruction::IsNeq { result, lhs, rhs }
            | Instruction::IsLt { result, lhs, rhs }
            | Instruction::IsLe { result, lhs, rhs }
            | Instruction::IsLtBounded {
                result, lhs, rhs, ..
            }
            | Instruction::IsLeBounded {
                result, lhs, rhs, ..
            } => {
                used_vars.insert(*lhs);
                used_vars.insert(*rhs);
                let t = taint_of(&taints, *lhs).merge(taint_of(&taints, *rhs));
                taints.insert(*result, t);
            }
            Instruction::Assert {
                result, operand, ..
            } => {
                used_vars.insert(*operand);
                constrained_vars.insert(*operand);
                taints.insert(*result, taint_of(&taints, *operand));
            }
            Instruction::Decompose {
                result,
                bit_results,
                operand,
                ..
            } => {
                used_vars.insert(*operand);
                constrained_vars.insert(*operand);
                let t = taint_of(&taints, *operand);
                taints.insert(*result, t);
                for bv in bit_results {
                    taints.insert(*bv, t);
                }
            }
            Instruction::IntDiv {
                result, lhs, rhs, ..
            }
            | Instruction::IntMod {
                result, lhs, rhs, ..
            } => {
                used_vars.insert(*lhs);
                used_vars.insert(*rhs);
                let t = taint_of(&taints, *lhs).merge(taint_of(&taints, *rhs));
                taints.insert(*result, t);
            }
            Instruction::WitnessCall(call) => {
                // Each output is a witness-only wire whose value comes
                // from Artik — taint-wise equivalent to `Input
                // { visibility: Witness }`. Inputs flow in and get
                // marked used; no constraints are emitted here so
                // `constrained_vars` stays untouched.
                for v in &call.inputs {
                    used_vars.insert(*v);
                }
                for v in &call.outputs {
                    taints.insert(*v, Taint::Witness);
                }
            }
        }
    }

    // Backward fixpoint: propagate constrained status transitively.
    // If a result is constrained, its operands are also constrained.
    // SSA is acyclic, so we iterate backward until no changes.
    propagate_constrained(program, &mut constrained_vars);

    let warnings = collect_warnings(program, &inputs, &used_vars, &constrained_vars);
    (taints, warnings)
}

fn taint_of(taints: &HashMap<SsaVar, Taint>, var: SsaVar) -> Taint {
    taints.get(&var).copied().unwrap_or(Taint::Constant)
}
