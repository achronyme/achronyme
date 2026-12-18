//! Certified translation-validation trace emitter for Lean 4 `ir-check`.
//!
//! Runs the real `const_fold`, `bool_prop` + `bit_pattern` + `bound_inference`,
//! `cse`, and `dce` passes unchanged while recording lightweight witness tables
//! that can be streamed into `formal/.lake/build/bin/ir-check` for mechanical
//! verification of equisatisfiability and public-boundary preservation.
//!
//! This module is strictly opt-in: the normal [`crate::passes::optimize`] hot
//! path never invokes it and pays zero overhead.

use std::collections::HashSet;
use std::io::{self, Write};

use memory::{FieldBackend, FieldElement};
use rustc_hash::FxHashMap;

use crate::types::{Instruction, IrProgram, SsaVar, Visibility};

use super::{bit_pattern, bool_prop, bound_inference, const_fold, cse, dce, dense, OptimizeStats};

/// Stage-1 constant-fold witness.
#[derive(Debug, Clone)]
pub enum FoldEntry<F: FieldBackend> {
    Const {
        pre_idx: usize,
        val: FieldElement<F>,
    },
    Decompose {
        pre_idx: usize,
        val: FieldElement<F>,
    },
}

/// Stage-2 boolean witness.
#[derive(Debug, Clone)]
pub enum BoolWit {
    FromInst {
        var: SsaVar,
        mid1_idx: usize,
    },
    FromProp {
        var: SsaVar,
        mid1_idx: usize,
    },
    FromMulSubOne {
        var: SsaVar,
        assert_idx: usize,
        mul_idx: usize,
        sub_idx: usize,
        one_idx: usize,
        zero_idx: usize,
    },
}

/// Post-order weighted-sum derivation step for `BOUND_WSUM`.
#[derive(Debug, Clone)]
pub enum WSumStep {
    Zero {
        node_var: SsaVar,
        const_idx: usize,
    },
    Bit0 {
        node_var: SsaVar,
    },
    Term {
        node_var: SsaVar,
        mul_idx: usize,
        const_idx: usize,
        bool_var: SsaVar,
        exp: u32,
    },
    Add {
        node_var: SsaVar,
        add_idx: usize,
        left_step: usize,
        right_step: usize,
    },
}

/// Stage-2 bitwidth bound witness.
#[derive(Debug, Clone)]
pub enum BoundWit {
    FromRangeCheck {
        var: SsaVar,
        bw: u32,
        mid1_idx: usize,
    },
    FromDecompose {
        var: SsaVar,
        bw: u32,
        mid1_idx: usize,
    },
    FromWeightedSum {
        var: SsaVar,
        bw: u32,
        assert_idx: usize,
        sum_root: SsaVar,
        steps: Vec<WSumStep>,
    },
}

/// Stage-2 comparison rewrite (`IsLt`/`IsLe` → `IsLtBounded`/`IsLeBounded`).
#[derive(Debug, Clone, Copy)]
pub struct BoundRewrite {
    pub mid1_idx: usize,
    pub bw: u32,
}

/// Stage-3 CSE alias entry in discovery order.
#[derive(Debug, Clone, Copy)]
pub struct CseEntry {
    pub dup_idx: usize,
    pub dup_var: SsaVar,
    pub canon_var: SsaVar,
    pub canon_idx: usize,
}

/// Complete 4-stage optimization certificate for Lean 4 `ir-check`.
#[derive(Debug, Clone)]
pub struct IrOptCert<F: FieldBackend> {
    pub max_var: u64,
    pub pre: Vec<Instruction<F>>,
    pub post: Vec<Instruction<F>>,
    pub folds: Vec<FoldEntry<F>>,
    pub bool_wits: Vec<BoolWit>,
    pub bound_wits: Vec<BoundWit>,
    pub bound_rewrites: Vec<BoundRewrite>,
    pub cse_entries: Vec<CseEntry>,
    pub dce_drops: Vec<usize>,
}

/// Run the real optimization pipeline and collect a Lean 4 `ir-check`
/// translation-validation certificate.
pub fn optimize_with_cert<F: FieldBackend>(
    program: &mut IrProgram<F>,
) -> (OptimizeStats, IrOptCert<F>) {
    let pre = program.instructions.clone();
    let total_before = pre.len();
    let consts_before = pre
        .iter()
        .filter(|i| matches!(i, Instruction::Const { .. }))
        .count();

    // Stage 1: real constant folding
    const_fold::constant_fold(program);
    let folds = extract_folds(&pre, &program.instructions);

    let consts_after = program
        .instructions
        .iter()
        .filter(|i| matches!(i, Instruction::Const { .. }))
        .count();
    let const_fold_converted = consts_after.saturating_sub(consts_before);

    // Stage 2: real bool_prop + bit_pattern + bound_inference
    let mid1 = program.instructions.clone();
    let (bool_wits, bound_wits, bp_result) = {
        let def_index = dense::DefIndex::build(program);
        let const_index = dense::ConstIndex::build(program);
        let proven_booleans = bool_prop::proven_boolean_dense(program, &def_index, &const_index);
        let bp_result = bit_pattern::detect_bit_patterns_with(
            program,
            &def_index,
            &const_index,
            &proven_booleans,
        );
        let (bool_wits, bound_wits) = extract_bound_witnesses::<F>(&mid1);
        (bool_wits, bound_wits, bp_result)
    };
    let bi_result = bound_inference::bound_inference(program, &bp_result.bounds);
    let bound_rewrites = extract_bound_rewrites(&mid1, &program.instructions);

    // Stage 3: real CSE with trace
    let mut raw_cse = Vec::new();
    let cse_eliminated = cse::cse_traced(program, Some(&mut raw_cse));
    let cse_entries: Vec<CseEntry> = raw_cse
        .into_iter()
        .map(|(dup_idx, dup_var, canon_var, canon_idx)| CseEntry {
            dup_idx,
            dup_var,
            canon_var,
            canon_idx,
        })
        .collect();

    // Stage 4: real DCE
    let mid3 = program.instructions.clone();
    let tautological_before = mid3
        .iter()
        .filter(|i| matches!(i, Instruction::AssertEq { lhs, rhs, .. } if lhs == rhs))
        .count();
    let before_dce = mid3.len();
    dce::dead_code_elimination(program);
    let dce_drops = extract_dce_drops(&mid3, &program.instructions);

    let dce_eliminated = before_dce
        .saturating_sub(program.len())
        .saturating_sub(tautological_before);
    let total_after = program.len();
    let post = program.instructions.clone();

    let mut max_var: u64 = 0;
    for inst in pre.iter().chain(post.iter()) {
        max_var = max_var.max(inst.result_var().0);
        for v in inst.extra_result_vars() {
            max_var = max_var.max(v.0);
        }
        for v in inst.operands() {
            max_var = max_var.max(v.0);
        }
    }

    let stats = OptimizeStats {
        total_before,
        const_fold_converted,
        cse_eliminated,
        dce_eliminated,
        tautological_asserts_eliminated: tautological_before,
        total_after,
        bound_inference: bi_result,
        bit_pattern_bounds: bp_result.bounds.len(),
        bit_pattern_booleans: bp_result.booleans_detected,
    };

    let cert = IrOptCert {
        max_var,
        pre,
        post,
        folds,
        bool_wits,
        bound_wits,
        bound_rewrites,
        cse_entries,
        dce_drops,
    };

    (stats, cert)
}

fn extract_folds<F: FieldBackend>(
    pre: &[Instruction<F>],
    mid1: &[Instruction<F>],
) -> Vec<FoldEntry<F>> {
    let mut folds = Vec::new();
    let mut j = 0usize;
    for (i, pre_inst) in pre.iter().enumerate() {
        let mid_inst = &mid1[j];
        match (pre_inst, mid_inst) {
            (Instruction::Const { .. }, Instruction::Const { .. }) => {
                j += 1;
            }
            (Instruction::Decompose { bit_results, .. }, Instruction::Const { value, .. }) => {
                folds.push(FoldEntry::Decompose {
                    pre_idx: i,
                    val: *value,
                });
                j += 1 + bit_results.len();
            }
            (_, Instruction::Const { value, .. }) => {
                folds.push(FoldEntry::Const {
                    pre_idx: i,
                    val: *value,
                });
                j += 1;
            }
            _ => {
                j += 1;
            }
        }
    }
    debug_assert_eq!(j, mid1.len(), "extract_folds cursor mismatch");
    folds
}

fn extract_bound_witnesses<F: FieldBackend>(
    mid1: &[Instruction<F>],
) -> (Vec<BoolWit>, Vec<BoundWit>) {
    let one = FieldElement::<F>::one();
    let max_range_bits = F::PRIME_ID.modulus_bit_size().saturating_sub(1);
    let max_cmp_bits = F::PRIME_ID.modulus_bit_size().saturating_sub(2);

    // Map each variable to its defining instruction index (last wins, matching DefIndex/ConstIndex).
    let mut def_idx: FxHashMap<SsaVar, usize> = FxHashMap::default();
    let mut const_idx: FxHashMap<SsaVar, (usize, FieldElement<F>)> = FxHashMap::default();
    for (idx, inst) in mid1.iter().enumerate() {
        let r = inst.result_var();
        def_idx.insert(r, idx);
        if let Instruction::Const { value, .. } = inst {
            const_idx.insert(r, (idx, *value));
        }
    }

    let mut bool_wits = Vec::new();
    let mut proven_bools: HashSet<SsaVar> = HashSet::new();

    // Pass 1: mirror bool_prop::proven_boolean_dense in program order.
    for (idx, inst) in mid1.iter().enumerate() {
        match inst {
            Instruction::Const { result, value } => {
                if (value.is_zero() || *value == one) && proven_bools.insert(*result) {
                    bool_wits.push(BoolWit::FromInst {
                        var: *result,
                        mid1_idx: idx,
                    });
                }
            }
            Instruction::IsEq { result, .. }
            | Instruction::IsNeq { result, .. }
            | Instruction::IsLt { result, .. }
            | Instruction::IsLe { result, .. }
            | Instruction::IsLtBounded { result, .. }
            | Instruction::IsLeBounded { result, .. } => {
                if proven_bools.insert(*result) {
                    bool_wits.push(BoolWit::FromInst {
                        var: *result,
                        mid1_idx: idx,
                    });
                }
            }
            Instruction::Not { result, operand } => {
                if proven_bools.contains(operand) && proven_bools.insert(*result) {
                    bool_wits.push(BoolWit::FromProp {
                        var: *result,
                        mid1_idx: idx,
                    });
                }
            }
            Instruction::And { result, lhs, rhs } | Instruction::Or { result, lhs, rhs } => {
                if proven_bools.contains(lhs)
                    && proven_bools.contains(rhs)
                    && proven_bools.insert(*result)
                {
                    bool_wits.push(BoolWit::FromProp {
                        var: *result,
                        mid1_idx: idx,
                    });
                }
            }
            Instruction::Mux {
                result,
                if_true,
                if_false,
                ..
            } => {
                if proven_bools.contains(if_true)
                    && proven_bools.contains(if_false)
                    && proven_bools.insert(*result)
                {
                    bool_wits.push(BoolWit::FromProp {
                        var: *result,
                        mid1_idx: idx,
                    });
                }
            }
            Instruction::RangeCheck {
                result,
                operand,
                bits,
            } => {
                if *bits == 1 {
                    if proven_bools.insert(*operand) {
                        bool_wits.push(BoolWit::FromInst {
                            var: *operand,
                            mid1_idx: idx,
                        });
                    }
                    if proven_bools.insert(*result) {
                        bool_wits.push(BoolWit::FromInst {
                            var: *result,
                            mid1_idx: idx,
                        });
                    }
                }
            }
            Instruction::Assert {
                result, operand, ..
            } => {
                if proven_bools.insert(*operand) {
                    bool_wits.push(BoolWit::FromInst {
                        var: *operand,
                        mid1_idx: idx,
                    });
                }
                if proven_bools.insert(*result) {
                    bool_wits.push(BoolWit::FromInst {
                        var: *result,
                        mid1_idx: idx,
                    });
                }
            }
            Instruction::Decompose { bit_results, .. } => {
                for &b in bit_results {
                    if proven_bools.insert(b) {
                        bool_wits.push(BoolWit::FromInst {
                            var: b,
                            mid1_idx: idx,
                        });
                    }
                }
            }
            Instruction::AssertEq { lhs, rhs, .. } => {
                for (mul_side, zero_side) in [(*lhs, *rhs), (*rhs, *lhs)] {
                    if let Some(wit) =
                        find_mul_sub_one(idx, mul_side, zero_side, mid1, &def_idx, &const_idx)
                    {
                        if let BoolWit::FromMulSubOne { var, .. } = wit {
                            if proven_bools.insert(var) {
                                bool_wits.push(wit);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Pass 2: collect bound witnesses (RangeCheck + bit_pattern weighted sums).
    let mut bound_wits = Vec::new();
    for (idx, inst) in mid1.iter().enumerate() {
        match inst {
            Instruction::RangeCheck { operand, bits, .. } => {
                if *bits <= max_range_bits {
                    bound_wits.push(BoundWit::FromRangeCheck {
                        var: *operand,
                        bw: *bits,
                        mid1_idx: idx,
                    });
                }
            }
            Instruction::Decompose {
                operand,
                num_bits,
                bit_results,
                ..
            } => {
                if *num_bits <= max_range_bits && bit_results.len() == *num_bits as usize {
                    bound_wits.push(BoundWit::FromDecompose {
                        var: *operand,
                        bw: *num_bits,
                        mid1_idx: idx,
                    });
                }
            }
            Instruction::AssertEq { lhs, rhs, .. } => {
                for (sum_side, target_side) in [(*lhs, *rhs), (*rhs, *lhs)] {
                    if let Some((bw, steps)) = extract_weighted_sum_steps(
                        sum_side,
                        mid1,
                        &def_idx,
                        &const_idx,
                        &proven_bools,
                        max_cmp_bits,
                    ) {
                        bound_wits.push(BoundWit::FromWeightedSum {
                            var: target_side,
                            bw,
                            assert_idx: idx,
                            sum_root: sum_side,
                            steps,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    (bool_wits, bound_wits)
}

fn find_mul_sub_one<F: FieldBackend>(
    assert_idx: usize,
    mul_side: SsaVar,
    zero_side: SsaVar,
    mid1: &[Instruction<F>],
    def_idx: &FxHashMap<SsaVar, usize>,
    const_idx: &FxHashMap<SsaVar, (usize, FieldElement<F>)>,
) -> Option<BoolWit> {
    let &(zero_idx, zero_val) = const_idx.get(&zero_side)?;
    if !zero_val.is_zero() {
        return None;
    }
    let &mul_idx = def_idx.get(&mul_side)?;
    let (a, b) = match mid1[mul_idx] {
        Instruction::Mul { lhs, rhs, .. } => (lhs, rhs),
        _ => return None,
    };
    let one = FieldElement::<F>::one();
    for (base, sub_var) in [(a, b), (b, a)] {
        if let Some(&sub_idx) = def_idx.get(&sub_var) {
            if let Instruction::Sub { lhs, rhs, .. } = mid1[sub_idx] {
                if lhs == base {
                    if let Some(&(one_idx, one_val)) = const_idx.get(&rhs) {
                        if one_val == one {
                            return Some(BoolWit::FromMulSubOne {
                                var: base,
                                assert_idx,
                                mul_idx,
                                sub_idx,
                                one_idx,
                                zero_idx,
                            });
                        }
                    }
                }
            }
        }
    }
    None
}

fn is_power_of_two<F: FieldBackend>(val: &FieldElement<F>) -> Option<u32> {
    if val.is_zero() {
        return None;
    }
    let limbs = val.to_canonical();
    for (limb_idx, &limb) in limbs.iter().enumerate() {
        if limb != 0 {
            if limbs[limb_idx + 1..].iter().all(|&l| l == 0) && limb.is_power_of_two() {
                return Some(limb_idx as u32 * 64 + limb.trailing_zeros());
            }
            return None;
        }
    }
    None
}

fn extract_weighted_sum_steps<F: FieldBackend>(
    root: SsaVar,
    mid1: &[Instruction<F>],
    def_idx: &FxHashMap<SsaVar, usize>,
    const_idx: &FxHashMap<SsaVar, (usize, FieldElement<F>)>,
    booleans: &HashSet<SsaVar>,
    max_cmp_bits: u32,
) -> Option<(u32, Vec<WSumStep>)> {
    let mut replay = SumReplay {
        steps: Vec::new(),
        exps: Vec::new(),
        // Same node budget as `bit_pattern::sum::decompose_sum`: the
        // replay gives up on exactly the inputs the detector gives up
        // on, and the recursion below can never go deeper than the
        // budget.
        budget: crate::passes::bit_pattern::weighted_sum_visit_cap::<F>(),
    };
    let root_step = decompose_sum_steps(root, mid1, def_idx, const_idx, booleans, &mut replay)?;
    let SumReplay { steps, exps, .. } = replay;
    if exps.is_empty() || root_step + 1 != steps.len() {
        return None;
    }
    let mut seen: HashSet<u32> = HashSet::new();
    for &e in &exps {
        if !seen.insert(e) {
            return None;
        }
    }
    let n = exps.len() as u32;
    if n == 0 || n > max_cmp_bits {
        return None;
    }
    let max_e = exps.iter().copied().max().unwrap_or(0);
    let min_e = exps.iter().copied().min().unwrap_or(1);
    if min_e != 0 || max_e != n - 1 {
        return None;
    }
    Some((n, steps))
}

/// Mutable state of one weighted-sum replay: the steps emitted so far,
/// the exponent of every bit term, and the remaining node budget.
struct SumReplay {
    steps: Vec<WSumStep>,
    exps: Vec<u32>,
    budget: usize,
}

fn decompose_sum_steps<F: FieldBackend>(
    var: SsaVar,
    mid1: &[Instruction<F>],
    def_idx: &FxHashMap<SsaVar, usize>,
    const_idx: &FxHashMap<SsaVar, (usize, FieldElement<F>)>,
    booleans: &HashSet<SsaVar>,
    replay: &mut SumReplay,
) -> Option<usize> {
    replay.budget = replay.budget.checked_sub(1)?;
    let Some(&idx) = def_idx.get(&var) else {
        if booleans.contains(&var) {
            let s = replay.steps.len();
            replay.steps.push(WSumStep::Bit0 { node_var: var });
            replay.exps.push(0);
            return Some(s);
        }
        return None;
    };
    match mid1[idx] {
        Instruction::Add { lhs, rhs, .. } => {
            let left_step = decompose_sum_steps(lhs, mid1, def_idx, const_idx, booleans, replay)?;
            let right_step = decompose_sum_steps(rhs, mid1, def_idx, const_idx, booleans, replay)?;
            let s = replay.steps.len();
            replay.steps.push(WSumStep::Add {
                node_var: var,
                add_idx: idx,
                left_step,
                right_step,
            });
            Some(s)
        }
        Instruction::Mul { lhs, rhs, .. } => {
            if booleans.contains(&lhs) {
                if let Some(&(ci, val)) = const_idx.get(&rhs) {
                    if let Some(exp) = is_power_of_two(&val) {
                        let s = replay.steps.len();
                        replay.steps.push(WSumStep::Term {
                            node_var: var,
                            mul_idx: idx,
                            const_idx: ci,
                            bool_var: lhs,
                            exp,
                        });
                        replay.exps.push(exp);
                        return Some(s);
                    }
                }
            }
            if booleans.contains(&rhs) {
                if let Some(&(ci, val)) = const_idx.get(&lhs) {
                    if let Some(exp) = is_power_of_two(&val) {
                        let s = replay.steps.len();
                        replay.steps.push(WSumStep::Term {
                            node_var: var,
                            mul_idx: idx,
                            const_idx: ci,
                            bool_var: rhs,
                            exp,
                        });
                        replay.exps.push(exp);
                        return Some(s);
                    }
                }
            }
            None
        }
        Instruction::Const { value, .. } => {
            if value.is_zero() {
                let s = replay.steps.len();
                replay.steps.push(WSumStep::Zero {
                    node_var: var,
                    const_idx: idx,
                });
                Some(s)
            } else {
                None
            }
        }
        _ => {
            if booleans.contains(&var) {
                let s = replay.steps.len();
                replay.steps.push(WSumStep::Bit0 { node_var: var });
                replay.exps.push(0);
                Some(s)
            } else {
                None
            }
        }
    }
}

fn extract_bound_rewrites<F: FieldBackend>(
    mid1: &[Instruction<F>],
    mid2: &[Instruction<F>],
) -> Vec<BoundRewrite> {
    debug_assert_eq!(mid1.len(), mid2.len());
    let mut rws = Vec::new();
    for (i, (a, b)) in mid1.iter().zip(mid2.iter()).enumerate() {
        match (a, b) {
            (Instruction::IsLt { .. }, Instruction::IsLtBounded { bitwidth, .. })
            | (Instruction::IsLe { .. }, Instruction::IsLeBounded { bitwidth, .. }) => {
                rws.push(BoundRewrite {
                    mid1_idx: i,
                    bw: *bitwidth,
                });
            }
            _ => {}
        }
    }
    rws
}

fn inst_eq<F: FieldBackend>(a: &Instruction<F>, b: &Instruction<F>) -> bool {
    match (a, b) {
        (
            Instruction::Const {
                result: r1,
                value: v1,
            },
            Instruction::Const {
                result: r2,
                value: v2,
            },
        ) => r1 == r2 && v1 == v2,
        (
            Instruction::Input {
                result: r1,
                name: n1,
                visibility: v1,
            },
            Instruction::Input {
                result: r2,
                name: n2,
                visibility: v2,
            },
        ) => r1 == r2 && n1 == n2 && v1 == v2,
        (
            Instruction::Add {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::Add {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::Sub {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::Sub {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::Mul {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::Mul {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::Div {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::Div {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::And {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::And {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::Or {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::Or {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::IsEq {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::IsEq {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::IsNeq {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::IsNeq {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::IsLt {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::IsLt {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::IsLe {
                result: r1,
                lhs: a1,
                rhs: b1,
            },
            Instruction::IsLe {
                result: r2,
                lhs: a2,
                rhs: b2,
            },
        )
        | (
            Instruction::AssertEq {
                result: r1,
                lhs: a1,
                rhs: b1,
                ..
            },
            Instruction::AssertEq {
                result: r2,
                lhs: a2,
                rhs: b2,
                ..
            },
        ) => r1 == r2 && a1 == a2 && b1 == b2,
        (
            Instruction::PoseidonHash {
                result: r1,
                left: a1,
                right: b1,
            },
            Instruction::PoseidonHash {
                result: r2,
                left: a2,
                right: b2,
            },
        ) => r1 == r2 && a1 == a2 && b1 == b2,
        (
            Instruction::Neg {
                result: r1,
                operand: a1,
            },
            Instruction::Neg {
                result: r2,
                operand: a2,
            },
        )
        | (
            Instruction::Not {
                result: r1,
                operand: a1,
            },
            Instruction::Not {
                result: r2,
                operand: a2,
            },
        )
        | (
            Instruction::Assert {
                result: r1,
                operand: a1,
                ..
            },
            Instruction::Assert {
                result: r2,
                operand: a2,
                ..
            },
        ) => r1 == r2 && a1 == a2,
        (
            Instruction::Mux {
                result: r1,
                cond: c1,
                if_true: t1,
                if_false: f1,
            },
            Instruction::Mux {
                result: r2,
                cond: c2,
                if_true: t2,
                if_false: f2,
            },
        ) => r1 == r2 && c1 == c2 && t1 == t2 && f1 == f2,
        (
            Instruction::IsLtBounded {
                result: r1,
                lhs: a1,
                rhs: b1,
                bitwidth: w1,
            },
            Instruction::IsLtBounded {
                result: r2,
                lhs: a2,
                rhs: b2,
                bitwidth: w2,
            },
        )
        | (
            Instruction::IsLeBounded {
                result: r1,
                lhs: a1,
                rhs: b1,
                bitwidth: w1,
            },
            Instruction::IsLeBounded {
                result: r2,
                lhs: a2,
                rhs: b2,
                bitwidth: w2,
            },
        ) => r1 == r2 && a1 == a2 && b1 == b2 && w1 == w2,
        (
            Instruction::IntDiv {
                result: r1,
                lhs: a1,
                rhs: b1,
                max_bits: w1,
            },
            Instruction::IntDiv {
                result: r2,
                lhs: a2,
                rhs: b2,
                max_bits: w2,
            },
        )
        | (
            Instruction::IntMod {
                result: r1,
                lhs: a1,
                rhs: b1,
                max_bits: w1,
            },
            Instruction::IntMod {
                result: r2,
                lhs: a2,
                rhs: b2,
                max_bits: w2,
            },
        ) => r1 == r2 && a1 == a2 && b1 == b2 && w1 == w2,
        (
            Instruction::RangeCheck {
                result: r1,
                operand: a1,
                bits: b1,
            },
            Instruction::RangeCheck {
                result: r2,
                operand: a2,
                bits: b2,
            },
        ) => r1 == r2 && a1 == a2 && b1 == b2,
        (
            Instruction::Decompose {
                result: r1,
                bit_results: br1,
                operand: a1,
                num_bits: n1,
            },
            Instruction::Decompose {
                result: r2,
                bit_results: br2,
                operand: a2,
                num_bits: n2,
            },
        ) => r1 == r2 && a1 == a2 && n1 == n2 && br1 == br2,
        (Instruction::WitnessCall(b1), Instruction::WitnessCall(b2)) => {
            b1.outputs == b2.outputs
                && b1.inputs == b2.inputs
                && b1.program_bytes == b2.program_bytes
        }
        _ => false,
    }
}

fn extract_dce_drops<F: FieldBackend>(
    mid3: &[Instruction<F>],
    post: &[Instruction<F>],
) -> Vec<usize> {
    let mut drops = Vec::new();
    let mut q = 0usize;
    for (i, inst) in mid3.iter().enumerate() {
        if q < post.len() && inst_eq(inst, &post[q]) {
            q += 1;
        } else {
            drops.push(i);
        }
    }
    debug_assert_eq!(q, post.len(), "extract_dce_drops post mismatch");
    drops
}

/// Decimal prime string for `F` computed directly from `(-1_F) + 1`.
pub fn prime_decimal<F: FieldBackend>() -> String {
    let p_minus_1 = FieldElement::<F>::zero()
        .sub(&FieldElement::<F>::one())
        .to_canonical();
    let mut limbs = p_minus_1;
    let mut carry = 1u64;
    for limb in &mut limbs {
        let (sum, ovf) = limb.overflowing_add(carry);
        *limb = sum;
        carry = u64::from(ovf);
        if carry == 0 {
            break;
        }
    }
    limbs_to_decimal(limbs, carry)
}

fn limbs_to_decimal(mut limbs: [u64; 4], mut top_carry: u64) -> String {
    if top_carry == 0 && limbs == [0, 0, 0, 0] {
        return "0".to_string();
    }
    const BASE: u64 = 1_000_000_000;
    let mut chunks = Vec::new();
    while top_carry != 0 || limbs.iter().any(|&l| l != 0) {
        let mut rem: u128 = u128::from(top_carry);
        top_carry = (rem / u128::from(BASE)) as u64;
        rem %= u128::from(BASE);
        for limb in limbs.iter_mut().rev() {
            let cur = (rem << 64) | u128::from(*limb);
            *limb = (cur / u128::from(BASE)) as u64;
            rem = cur % u128::from(BASE);
        }
        chunks.push(rem as u32);
    }
    let mut out = String::new();
    if let Some(&top) = chunks.last() {
        out.push_str(&top.to_string());
    }
    for &c in chunks[..chunks.len().saturating_sub(1)].iter().rev() {
        out.push_str(&format!("{c:09}"));
    }
    out
}

/// Format a canonical field element as an unsigned base-10 integer.
pub fn fe_to_decimal<F: FieldBackend>(fe: &FieldElement<F>) -> String {
    limbs_to_decimal(fe.to_canonical(), 0)
}

fn encode_name_tok(name: &str) -> String {
    if name.is_empty() {
        return "%00".to_string();
    }
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        match b {
            b'%' => out.push_str("%25"),
            b' ' => out.push_str("%20"),
            b'\t' => out.push_str("%09"),
            b'\n' => out.push_str("%0A"),
            b'\r' => out.push_str("%0D"),
            _ => out.push(b as char),
        }
    }
    out
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Emit `PRIME <decimal_p>`.
pub fn write_prime<F: FieldBackend, W: Write>(w: &mut W) -> io::Result<()> {
    writeln!(w, "PRIME {}", prime_decimal::<F>())
}

/// Emit one instruction line with the given prefix (`PRE`, `POST`, or `REF_POST`).
pub fn write_inst<F: FieldBackend, W: Write>(
    w: &mut W,
    prefix: &str,
    inst: &Instruction<F>,
) -> io::Result<()> {
    match inst {
        Instruction::Const { result, value } => {
            writeln!(w, "{prefix} CONST {} {}", result.0, fe_to_decimal(value))
        }
        Instruction::Input {
            result,
            name,
            visibility,
        } => {
            let pub_flag = usize::from(*visibility == Visibility::Public);
            writeln!(
                w,
                "{prefix} INPUT {} {} {}",
                result.0,
                pub_flag,
                encode_name_tok(name)
            )
        }
        Instruction::Add { result, lhs, rhs } => {
            writeln!(w, "{prefix} ADD {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::Sub { result, lhs, rhs } => {
            writeln!(w, "{prefix} SUB {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::Mul { result, lhs, rhs } => {
            writeln!(w, "{prefix} MUL {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::Div { result, lhs, rhs } => {
            writeln!(w, "{prefix} DIV {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::Neg { result, operand } => {
            writeln!(w, "{prefix} NEG {} {}", result.0, operand.0)
        }
        Instruction::Mux {
            result,
            cond,
            if_true,
            if_false,
        } => {
            writeln!(
                w,
                "{prefix} MUX {} {} {} {}",
                result.0, cond.0, if_true.0, if_false.0
            )
        }
        Instruction::PoseidonHash {
            result,
            left,
            right,
        } => {
            writeln!(w, "{prefix} POSEIDON {} {} {}", result.0, left.0, right.0)
        }
        Instruction::Not { result, operand } => {
            writeln!(w, "{prefix} NOT {} {}", result.0, operand.0)
        }
        Instruction::And { result, lhs, rhs } => {
            writeln!(w, "{prefix} AND {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::Or { result, lhs, rhs } => {
            writeln!(w, "{prefix} OR {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::IsEq { result, lhs, rhs } => {
            writeln!(w, "{prefix} ISEQ {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::IsNeq { result, lhs, rhs } => {
            writeln!(w, "{prefix} ISNEQ {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::IsLt { result, lhs, rhs } => {
            writeln!(w, "{prefix} ISLT {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::IsLe { result, lhs, rhs } => {
            writeln!(w, "{prefix} ISLE {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::IsLtBounded {
            result,
            lhs,
            rhs,
            bitwidth,
        } => {
            writeln!(
                w,
                "{prefix} ISLTB {} {} {} {}",
                result.0, lhs.0, rhs.0, bitwidth
            )
        }
        Instruction::IsLeBounded {
            result,
            lhs,
            rhs,
            bitwidth,
        } => {
            writeln!(
                w,
                "{prefix} ISLEB {} {} {} {}",
                result.0, lhs.0, rhs.0, bitwidth
            )
        }
        Instruction::IntDiv {
            result,
            lhs,
            rhs,
            max_bits,
        } => {
            writeln!(
                w,
                "{prefix} INTDIV {} {} {} {}",
                result.0, lhs.0, rhs.0, max_bits
            )
        }
        Instruction::IntMod {
            result,
            lhs,
            rhs,
            max_bits,
        } => {
            writeln!(
                w,
                "{prefix} INTMOD {} {} {} {}",
                result.0, lhs.0, rhs.0, max_bits
            )
        }
        Instruction::AssertEq {
            result, lhs, rhs, ..
        } => {
            writeln!(w, "{prefix} ASSERTEQ {} {} {}", result.0, lhs.0, rhs.0)
        }
        Instruction::Assert {
            result, operand, ..
        } => {
            writeln!(w, "{prefix} ASSERT {} {}", result.0, operand.0)
        }
        Instruction::RangeCheck {
            result,
            operand,
            bits,
        } => {
            writeln!(w, "{prefix} RANGECHECK {} {} {}", result.0, operand.0, bits)
        }
        Instruction::Decompose {
            result,
            bit_results,
            operand,
            num_bits,
        } => {
            write!(
                w,
                "{prefix} DECOMPOSE {} {} {}",
                result.0, operand.0, num_bits
            )?;
            for b in bit_results {
                write!(w, " {}", b.0)?;
            }
            writeln!(w)
        }
        Instruction::WitnessCall(body) => {
            let hash = fnv1a_64(&body.program_bytes);
            write!(w, "{prefix} WITNESSCALL {hash} {}", body.outputs.len())?;
            for o in &body.outputs {
                write!(w, " {}", o.0)?;
            }
            write!(w, " {}", body.inputs.len())?;
            for i in &body.inputs {
                write!(w, " {}", i.0)?;
            }
            writeln!(w)
        }
    }
}

fn write_cert_body<F: FieldBackend, W: Write>(w: &mut W, cert: &IrOptCert<F>) -> io::Result<()> {
    for inst in &cert.pre {
        write_inst(w, "PRE", inst)?;
    }
    for inst in &cert.post {
        write_inst(w, "POST", inst)?;
    }
    for f in &cert.folds {
        match f {
            FoldEntry::Const { pre_idx, val } => {
                writeln!(w, "FOLD {pre_idx} {}", fe_to_decimal(val))?;
            }
            FoldEntry::Decompose { pre_idx, val } => {
                writeln!(w, "FOLD_DECOMPOSE {pre_idx} {}", fe_to_decimal(val))?;
            }
        }
    }
    for bw in &cert.bool_wits {
        match bw {
            BoolWit::FromInst { var, mid1_idx } => {
                writeln!(w, "BOOL_INST {} {mid1_idx}", var.0)?;
            }
            BoolWit::FromProp { var, mid1_idx } => {
                writeln!(w, "BOOL_PROP {} {mid1_idx}", var.0)?;
            }
            BoolWit::FromMulSubOne {
                var,
                assert_idx,
                mul_idx,
                sub_idx,
                one_idx,
                zero_idx,
            } => {
                writeln!(
                    w,
                    "BOOL_MUL_SUB {} {assert_idx} {mul_idx} {sub_idx} {one_idx} {zero_idx}",
                    var.0
                )?;
            }
        }
    }
    for bw in &cert.bound_wits {
        match bw {
            BoundWit::FromRangeCheck { var, bw, mid1_idx } => {
                writeln!(w, "BOUND_RC {} {bw} {mid1_idx}", var.0)?;
            }
            BoundWit::FromDecompose { var, bw, mid1_idx } => {
                writeln!(w, "BOUND_DECOMP {} {bw} {mid1_idx}", var.0)?;
            }
            BoundWit::FromWeightedSum {
                var,
                bw,
                assert_idx,
                sum_root,
                steps,
            } => {
                writeln!(
                    w,
                    "BOUND_WSUM {} {bw} {assert_idx} {} {}",
                    var.0,
                    sum_root.0,
                    steps.len()
                )?;
                for step in steps {
                    match step {
                        WSumStep::Zero {
                            node_var,
                            const_idx,
                        } => {
                            writeln!(w, "WSUM_ZERO {} {const_idx}", node_var.0)?;
                        }
                        WSumStep::Bit0 { node_var } => {
                            writeln!(w, "WSUM_BIT0 {}", node_var.0)?;
                        }
                        WSumStep::Term {
                            node_var,
                            mul_idx,
                            const_idx,
                            bool_var,
                            exp,
                        } => {
                            writeln!(
                                w,
                                "WSUM_TERM {} {mul_idx} {const_idx} {} {exp}",
                                node_var.0, bool_var.0
                            )?;
                        }
                        WSumStep::Add {
                            node_var,
                            add_idx,
                            left_step,
                            right_step,
                        } => {
                            writeln!(
                                w,
                                "WSUM_ADD {} {add_idx} {left_step} {right_step}",
                                node_var.0
                            )?;
                        }
                    }
                }
            }
        }
    }
    for rw in &cert.bound_rewrites {
        writeln!(w, "BOUND_RW {} {}", rw.mid1_idx, rw.bw)?;
    }
    for c in &cert.cse_entries {
        writeln!(
            w,
            "CSE {} {} {} {}",
            c.dup_idx, c.dup_var.0, c.canon_var.0, c.canon_idx
        )?;
    }
    for &d in &cert.dce_drops {
        writeln!(w, "DCE_DROP {d}")?;
    }
    Ok(())
}

/// Emit a complete `IR_CERT` block.
pub fn write_ir_cert<F: FieldBackend, W: Write>(
    w: &mut W,
    name: &str,
    cert: &IrOptCert<F>,
) -> io::Result<()> {
    writeln!(w, "IR_CERT {name} {}", cert.max_var)?;
    write_cert_body(w, cert)?;
    writeln!(w, "END")
}

/// Emit a complete `IR_FUSED_PARITY` block.
///
/// `cert` is the certificate for `pre -> post_fused` (with `cert.post` set to
/// the fused optimizer's actual output), and `ref_post` is the reference
/// `ir::passes::optimize` output.
pub fn write_ir_fused_parity<F: FieldBackend, W: Write>(
    w: &mut W,
    name: &str,
    cert: &IrOptCert<F>,
    ref_post: &[Instruction<F>],
) -> io::Result<()> {
    writeln!(w, "IR_FUSED_PARITY {name} {}", cert.max_var)?;
    write_cert_body(w, cert)?;
    for inst in ref_post {
        write_inst(w, "REF_POST", inst)?;
    }
    writeln!(w, "END")
}
