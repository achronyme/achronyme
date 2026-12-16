use std::collections::{HashMap, HashSet};

use ir_forge::lysis_bridge::ssa_var_from_node_id;
use lysis::intern::{EmissionEventRef, NodeKey, SideEffect};
use memory::FieldBackend;

use super::costs::is_lt_cost;
use super::ConstraintCategory;
use crate::passes::dense::DenseVarSet;
use crate::passes::fused::{FusedInstructionStream, FusedOutcome};
use crate::types::{Instruction, IrProgram, SsaVar, Visibility};

/// Aggregated cost for one category of instructions.
#[derive(Debug, Clone)]
pub struct CategoryCost {
    pub category: ConstraintCategory,
    /// Number of IR instructions in this category.
    pub count: usize,
    /// Total estimated R1CS constraints.
    pub constraints: usize,
}

/// Profiling stats for a single circuit / prove block.
#[derive(Debug, Clone)]
pub struct CircuitStats {
    /// Name from ProveIR (or `<anonymous>`).
    pub name: String,
    /// Per-category constraint breakdown, sorted by constraints descending.
    pub categories: Vec<CategoryCost>,
    /// Number of public inputs.
    pub n_public: usize,
    /// Number of witness inputs.
    pub n_witness: usize,
    /// Total IR instructions (excluding Const/Input).
    pub n_instructions: usize,
    /// Pre-optimization R1CS constraint estimate derived from optimized IR.
    pub total_constraints: usize,
    /// Exact constraint count in the finalized R1CS used for proving.
    ///
    /// This is `None` until an R1CS backend has emitted and finalized the
    /// constraint system. Non-R1CS backends leave it unset.
    pub final_r1cs_constraints: Option<usize>,
}

/// Read-only view of a proven-boolean set, so the cost model runs
/// unchanged over the `HashSet<SsaVar>` and [`DenseVarSet`] shapes the
/// callers hold.
pub trait ProvenBooleans {
    fn is_proven_boolean(&self, var: SsaVar) -> bool;
}

impl ProvenBooleans for HashSet<SsaVar> {
    fn is_proven_boolean(&self, var: SsaVar) -> bool {
        self.contains(&var)
    }
}

impl ProvenBooleans for DenseVarSet {
    fn is_proven_boolean(&self, var: SsaVar) -> bool {
        self.contains(var)
    }
}

/// The cost-relevant projection of one post-optimize instruction:
/// exactly the fields the cost model reads, as plain `Copy` data. Both
/// [`Instruction`] and the fused stream's interner events project onto
/// it, so a stream is costed without materializing instructions (or
/// touching input-name `String`s).
#[derive(Debug, Clone, Copy)]
enum StatOp {
    /// `Const`, `Add`, `Sub`, `Neg` — free, not counted.
    Free,
    Input(Visibility),
    Mul {
        result: SsaVar,
    },
    Div {
        result: SsaVar,
    },
    AssertEq,
    Assert {
        operand: SsaVar,
    },
    RangeCheck {
        operand: SsaVar,
        bits: u32,
    },
    Not {
        operand: SsaVar,
    },
    /// `And` / `Or` — identical cost shape.
    BoolBinary {
        lhs: SsaVar,
        rhs: SsaVar,
    },
    Mux {
        result: SsaVar,
        cond: SsaVar,
    },
    /// `IsEq` / `IsNeq`.
    Equality,
    /// `IsLt` / `IsLe` with no inferred bound.
    Ordering {
        lhs: SsaVar,
        rhs: SsaVar,
    },
    /// `IsLtBounded` / `IsLeBounded`.
    OrderingBounded {
        bitwidth: u32,
    },
    PoseidonHash {
        left: SsaVar,
        right: SsaVar,
    },
    Decompose {
        num_bits: u32,
    },
    /// `IntDiv` / `IntMod`.
    IntDivMod {
        max_bits: u32,
    },
    WitnessCall {
        outputs: usize,
    },
}

impl StatOp {
    fn from_inst<F: FieldBackend>(inst: &Instruction<F>) -> Self {
        match inst {
            Instruction::Const { .. }
            | Instruction::Add { .. }
            | Instruction::Sub { .. }
            | Instruction::Neg { .. } => Self::Free,
            Instruction::Input { visibility, .. } => Self::Input(*visibility),
            Instruction::Mul { result, .. } => Self::Mul { result: *result },
            Instruction::Div { result, .. } => Self::Div { result: *result },
            Instruction::AssertEq { .. } => Self::AssertEq,
            Instruction::Assert { operand, .. } => Self::Assert { operand: *operand },
            Instruction::RangeCheck { operand, bits, .. } => Self::RangeCheck {
                operand: *operand,
                bits: *bits,
            },
            Instruction::Not { operand, .. } => Self::Not { operand: *operand },
            Instruction::And { lhs, rhs, .. } | Instruction::Or { lhs, rhs, .. } => {
                Self::BoolBinary {
                    lhs: *lhs,
                    rhs: *rhs,
                }
            }
            Instruction::Mux { result, cond, .. } => Self::Mux {
                result: *result,
                cond: *cond,
            },
            Instruction::IsEq { .. } | Instruction::IsNeq { .. } => Self::Equality,
            Instruction::IsLt { lhs, rhs, .. } | Instruction::IsLe { lhs, rhs, .. } => {
                Self::Ordering {
                    lhs: *lhs,
                    rhs: *rhs,
                }
            }
            Instruction::IsLtBounded { bitwidth, .. }
            | Instruction::IsLeBounded { bitwidth, .. } => Self::OrderingBounded {
                bitwidth: *bitwidth,
            },
            Instruction::PoseidonHash { left, right, .. } => Self::PoseidonHash {
                left: *left,
                right: *right,
            },
            Instruction::Decompose { num_bits, .. } => Self::Decompose {
                num_bits: *num_bits,
            },
            Instruction::IntDiv { max_bits, .. } | Instruction::IntMod { max_bits, .. } => {
                Self::IntDivMod {
                    max_bits: *max_bits,
                }
            }
            Instruction::WitnessCall(call) => Self::WitnessCall {
                outputs: call.outputs.len(),
            },
        }
    }

    /// Projection of a pure interner node, mirroring the
    /// `NodeKey -> Instruction` bridge. `result` is the node's SSA var.
    fn from_node_key<F: FieldBackend>(result: SsaVar, key: &NodeKey<F>) -> Self {
        let v = ssa_var_from_node_id;
        match key {
            NodeKey::Const(_) | NodeKey::Add(..) | NodeKey::Sub(..) | NodeKey::Neg(_) => Self::Free,
            NodeKey::Mul(..) => Self::Mul { result },
            NodeKey::Div(..) => Self::Div { result },
            NodeKey::Mux { cond, .. } => Self::Mux {
                result,
                cond: v(*cond),
            },
            NodeKey::PoseidonHash { left, right } => Self::PoseidonHash {
                left: v(*left),
                right: v(*right),
            },
            NodeKey::Not(operand) => Self::Not {
                operand: v(*operand),
            },
            NodeKey::And(lhs, rhs) | NodeKey::Or(lhs, rhs) => Self::BoolBinary {
                lhs: v(*lhs),
                rhs: v(*rhs),
            },
            NodeKey::IsEq(..) | NodeKey::IsNeq(..) => Self::Equality,
            NodeKey::IsLt(lhs, rhs) | NodeKey::IsLe(lhs, rhs) => Self::Ordering {
                lhs: v(*lhs),
                rhs: v(*rhs),
            },
            NodeKey::IsLtBounded { bitwidth, .. } | NodeKey::IsLeBounded { bitwidth, .. } => {
                Self::OrderingBounded {
                    bitwidth: *bitwidth,
                }
            }
            NodeKey::IntDiv { max_bits, .. } | NodeKey::IntMod { max_bits, .. } => {
                Self::IntDivMod {
                    max_bits: *max_bits,
                }
            }
        }
    }

    /// Projection of a side-effect emission, mirroring the
    /// `SideEffect -> Instruction` bridge.
    fn from_side_effect(effect: &SideEffect) -> Self {
        let v = ssa_var_from_node_id;
        let vis = |visibility: &lysis::intern::Visibility| match visibility {
            lysis::intern::Visibility::Public => Visibility::Public,
            lysis::intern::Visibility::Witness => Visibility::Witness,
        };
        match effect {
            SideEffect::Input { visibility, .. } | SideEffect::InputSlot { visibility, .. } => {
                Self::Input(vis(visibility))
            }
            SideEffect::AssertEq { .. } => Self::AssertEq,
            SideEffect::Assert { operand, .. } => Self::Assert {
                operand: v(*operand),
            },
            SideEffect::RangeCheck { operand, bits, .. } => Self::RangeCheck {
                operand: v(*operand),
                bits: *bits,
            },
            SideEffect::Decompose { num_bits, .. } => Self::Decompose {
                num_bits: *num_bits,
            },
            SideEffect::WitnessCall(call) => Self::WitnessCall {
                outputs: call.outputs.len(),
            },
        }
    }
}

/// Single source of truth for the constraint-cost model: every
/// [`CircuitStats`] constructor feeds its instruction stream through
/// one accumulator, so the materialized-program and streaming paths
/// cannot drift apart.
///
/// The model is order-sensitive (boolean-enforcement dedup, range
/// bounds feeding later comparisons, non-single-variable Poseidon
/// inputs), so instructions must be recorded in program order.
pub struct CircuitStatsAccumulator<'p, P: ProvenBooleans + ?Sized> {
    proven_boolean: &'p P,
    /// `(instruction count, constraints)` per category.
    categories: HashMap<ConstraintCategory, (usize, usize)>,
    range_bounds: HashMap<SsaVar, u32>,
    /// Boolean-enforcement dedup (mirrors R1CS backend behavior).
    bool_enforced: DenseVarSet,
    /// Variables whose LC is non-trivial (products from Mul/Div/Mux).
    /// PoseidonHash materializes these inputs, adding 1 constraint each.
    non_single: DenseVarSet,
    n_public: usize,
    n_witness: usize,
    n_instructions: usize,
}

impl<'p, P: ProvenBooleans + ?Sized> CircuitStatsAccumulator<'p, P> {
    /// `n_vars` pre-sizes the dense per-variable sets (pass the
    /// program's SSA watermark); they grow on demand past it.
    pub fn new(proven_boolean: &'p P, n_vars: usize) -> Self {
        Self {
            proven_boolean,
            categories: HashMap::new(),
            range_bounds: HashMap::new(),
            bool_enforced: DenseVarSet::with_capacity(n_vars),
            non_single: DenseVarSet::with_capacity(n_vars),
            n_public: 0,
            n_witness: 0,
            n_instructions: 0,
        }
    }

    /// Account for one instruction.
    pub fn record_inst<F: FieldBackend>(&mut self, inst: &Instruction<F>) {
        self.record(StatOp::from_inst(inst));
    }

    /// 1 if `var` still needs a boolean-enforcement constraint (and
    /// mark it enforced), 0 if it is proven boolean or already enforced.
    fn bool_enforcement_cost(&mut self, var: SsaVar) -> usize {
        usize::from(!self.proven_boolean.is_proven_boolean(var) && self.bool_enforced.insert(var))
    }

    fn record(&mut self, op: StatOp) {
        let (category, cost) = match op {
            StatOp::Free => return,
            StatOp::Input(Visibility::Public) => {
                self.n_public += 1;
                return;
            }
            StatOp::Input(Visibility::Witness) => {
                self.n_witness += 1;
                return;
            }

            StatOp::Mul { result } => {
                self.non_single.insert(result);
                (ConstraintCategory::Arithmetic, 1)
            }
            StatOp::Div { result } => {
                self.non_single.insert(result);
                (ConstraintCategory::Arithmetic, 2)
            }

            StatOp::AssertEq => (ConstraintCategory::Assertion, 1),
            StatOp::Assert { operand } => (
                ConstraintCategory::Assertion,
                1 + self.bool_enforcement_cost(operand),
            ),

            StatOp::RangeCheck { operand, bits } => {
                self.range_bounds.insert(operand, bits);
                (ConstraintCategory::RangeCheck, (bits as usize) + 1)
            }

            StatOp::Not { operand } => {
                let cost = self.bool_enforcement_cost(operand);
                if cost == 0 {
                    return;
                }
                (ConstraintCategory::Boolean, cost)
            }
            StatOp::BoolBinary { lhs, rhs } => {
                // 1 product + boolean enforcement per unproven operand
                let cost = 1 + self.bool_enforcement_cost(lhs) + self.bool_enforcement_cost(rhs);
                (ConstraintCategory::Boolean, cost)
            }

            StatOp::Mux { result, cond } => {
                self.non_single.insert(result);
                // 1 materialize(then - else) + 1 multiply for selection
                (
                    ConstraintCategory::Selection,
                    2 + self.bool_enforcement_cost(cond),
                )
            }

            StatOp::Equality => (ConstraintCategory::Comparison, 2),
            StatOp::Ordering { lhs, rhs } => (
                ConstraintCategory::Comparison,
                is_lt_cost(&self.range_bounds, &lhs, &rhs),
            ),
            // 1 materialize + (bitwidth+1) boolean + 1 sum
            StatOp::OrderingBounded { bitwidth } => {
                (ConstraintCategory::Comparison, (bitwidth as usize) + 3)
            }

            // S-box: full=8*3*3=72, partial=57*1*3=171, subtotal=243
            // Materializations: partial=57*2=114, final=3
            // Capacity: 1
            // Total: 243 + 114 + 3 + 1 = 361
            // + input materializations (1 each for non-single-variable inputs)
            StatOp::PoseidonHash { left, right } => {
                let cost = 361
                    + usize::from(self.non_single.contains(left))
                    + usize::from(self.non_single.contains(right));
                (ConstraintCategory::Hash, cost)
            }

            // Decompose: n boolean constraints + 1 reconstruction sum constraint
            StatOp::Decompose { num_bits } => {
                (ConstraintCategory::RangeCheck, (num_bits as usize) + 1)
            }

            // IntDiv/IntMod: division constraint + range checks on quotient and remainder
            // Cost: 1 (division relation) + 2*(max_bits+1) (range checks for q and r)
            StatOp::IntDivMod { max_bits } => (
                ConstraintCategory::Arithmetic,
                1 + 2 * (max_bits as usize + 1),
            ),

            // Artik witness call — each output is a raw witness
            // wire, no constraints. Count each output slot toward
            // the witness-input tally so size reports reflect the
            // real witness surface, then skip category accounting.
            StatOp::WitnessCall { outputs } => {
                self.n_witness += outputs;
                return;
            }
        };

        self.n_instructions += 1;
        let entry = self.categories.entry(category).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += cost;
    }

    /// Close the tally. `name` is typically `ProveIR.name`.
    pub fn finish(self, name: Option<&str>) -> CircuitStats {
        let total_constraints: usize = self.categories.values().map(|(_, c)| c).sum();

        let mut categories: Vec<CategoryCost> = self
            .categories
            .into_iter()
            .map(|(category, (count, constraints))| CategoryCost {
                category,
                count,
                constraints,
            })
            .collect();
        // Constraints descending; ties broken by the fixed display order
        // so the result never depends on hash-map iteration order.
        categories.sort_by_key(|c| (std::cmp::Reverse(c.constraints), c.category.display_order()));

        CircuitStats {
            name: name.unwrap_or("<anonymous>").to_string(),
            categories,
            n_public: self.n_public,
            n_witness: self.n_witness,
            n_instructions: self.n_instructions,
            total_constraints,
            final_r1cs_constraints: None,
        }
    }
}

fn stats_from_program<F: FieldBackend, P: ProvenBooleans + ?Sized>(
    program: &IrProgram<F>,
    proven_boolean: &P,
    name: Option<&str>,
) -> CircuitStats {
    let mut acc = CircuitStatsAccumulator::new(proven_boolean, program.next_var as usize);
    for inst in &program.instructions {
        acc.record_inst(inst);
    }
    acc.finish(name)
}

impl CircuitStats {
    /// Compute circuit stats from an optimized IR program.
    ///
    /// The `proven_boolean` set should come from `bool_prop::compute_proven_boolean`.
    /// The `name` is typically from `ProveIR.name`.
    pub fn from_program<F: FieldBackend>(
        program: &IrProgram<F>,
        proven_boolean: &HashSet<SsaVar>,
        name: Option<&str>,
    ) -> Self {
        stats_from_program(program, proven_boolean, name)
    }

    /// [`Self::from_program`] over the dense proven-boolean bitset
    /// (`bool_prop::compute_proven_boolean_dense`), avoiding a
    /// multi-million-entry `HashSet<SsaVar>` on large circuits.
    pub fn from_program_dense<F: FieldBackend>(
        program: &IrProgram<F>,
        proven_boolean: &DenseVarSet,
        name: Option<&str>,
    ) -> Self {
        stats_from_program(program, proven_boolean, name)
    }

    /// Stats for the result of `fused::optimize_lean_sink`. Reuses the
    /// proven-boolean set the fused fast path already computed, and
    /// derives it from the program on the reference-fallback path.
    pub fn from_fused_outcome<F: FieldBackend>(
        outcome: &FusedOutcome<F>,
        name: Option<&str>,
    ) -> Self {
        match &outcome.proven_booleans {
            Some(proven) => Self::from_program_dense(&outcome.program, proven, name),
            None => {
                let proven =
                    crate::passes::bool_prop::compute_proven_boolean_dense(&outcome.program);
                Self::from_program_dense(&outcome.program, &proven, name)
            }
        }
    }

    /// Stats straight off a post-optimize [`FusedInstructionStream`],
    /// borrowing it: the stream is not consumed and stays usable for
    /// R1CS emission afterwards.
    ///
    /// On the fused fast path this walks the interner's emission events
    /// by reference, applying the same dead / tautology / const-fold /
    /// bound-rewrite overlays the instruction iterator applies — no
    /// `Vec<Instruction<F>>` is materialized and no input name is
    /// formatted or cloned. The result equals [`Self::from_program`] on
    /// the materialized stream.
    ///
    /// `proven_boolean` is `FusedStreamOutcome::proven_booleans`, or
    /// `stream.compute_proven_boolean_dense()` when that is `None`.
    pub fn from_fused_stream<F: FieldBackend>(
        stream: &FusedInstructionStream<F>,
        proven_boolean: &DenseVarSet,
        name: Option<&str>,
    ) -> Self {
        match stream {
            FusedInstructionStream::Fallback(program) => {
                Self::from_program_dense(program, proven_boolean, name)
            }
            FusedInstructionStream::Fused {
                interner,
                dead,
                taut,
                folded,
                rewrites,
                watermark,
                next_var,
                ..
            } => {
                let n_vars = (*watermark).max(*next_var) as usize;
                let mut acc = CircuitStatsAccumulator::new(proven_boolean, n_vars);
                let events = interner
                    .emission_events()
                    .expect("FusedInstructionStream::Fused always holds an eager interner");
                for (e, event) in events.enumerate() {
                    if dead[e] || taut[e] {
                        continue;
                    }
                    let e32 = e as u32;
                    let op = match event {
                        EmissionEventRef::Pure { id, key } => {
                            if folded.contains_key(&e32) {
                                // Folded to a `Const`.
                                continue;
                            }
                            match (rewrites.get(&e32), key) {
                                (Some(&bitwidth), NodeKey::IsLt(..) | NodeKey::IsLe(..)) => {
                                    StatOp::OrderingBounded { bitwidth }
                                }
                                _ => StatOp::from_node_key(ssa_var_from_node_id(id), key),
                            }
                        }
                        EmissionEventRef::Effect(effect) => StatOp::from_side_effect(effect),
                    };
                    acc.record(op);
                }
                acc.finish(name)
            }
        }
    }

    /// Attach the exact constraint count from the finalized proving R1CS.
    pub fn with_final_r1cs_constraints(mut self, constraints: usize) -> Self {
        self.final_r1cs_constraints = Some(constraints);
        self
    }

    /// Returns the category with the highest constraint cost, if any.
    pub fn bottleneck(&self) -> Option<&CategoryCost> {
        self.categories.first()
    }
}
