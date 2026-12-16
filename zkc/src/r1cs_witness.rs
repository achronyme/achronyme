use memory::{FieldBackend, FieldElement};
use rayon::prelude::*;
use std::collections::HashMap;

use constraints::PoseidonParamsProvider;

use crate::error::R1CSError;
use crate::r1cs_backend::R1CSCompiler;
use crate::witness::{fill_poseidon_witness, int_divmod_field_pub, WitnessOp};

use ir::types::IrProgram;

/// Witness generation methods for R1CSCompiler.
impl<F: FieldBackend> R1CSCompiler<F> {
    /// Compile an SSA IR program and generate a witness in a single pass.
    ///
    /// Three-pass design (intentional):
    /// 1. **Evaluate** (skippable): runs IR with concrete inputs for early
    ///    validation — catches assertion failures and missing inputs *before*
    ///    emitting constraints, avoiding wasted work on invalid witnesses.
    ///    Skipped when `skip_eval_validation` is set; callers that do so must
    ///    verify the produced witness downstream (`cs.verify` / SNARK verify),
    ///    which gives the same guarantee far more cheaply on large circuits.
    /// 2. **Compile**: lowers IR → R1CS constraints (same as `compile_ir`), populating
    ///    `witness_ops` as a side-effect.
    /// 3. **Witness**: builds the witness vector by replaying `witness_ops` with
    ///    concrete input values (see [`fill_witness`](Self::fill_witness)).
    ///
    /// Memory-constrained callers can run the same passes separately —
    /// `compile_ir` then [`fill_witness`](Self::fill_witness) — and drop the
    /// (often multi-GB) IR program in between: the witness fill replays the
    /// recorded ops and never reads the program.
    ///
    /// ```
    /// use std::collections::HashMap;
    /// use zkc::r1cs_backend::R1CSCompiler;
    /// use ir_forge::ProveIrCompiler;
    /// use memory::{Bn254Fr, FieldElement};
    ///
    /// let prog: ir::types::IrProgram = ProveIrCompiler::<Bn254Fr>::compile_circuit(
    ///     "circuit c(z: Public, x: Witness, y: Witness) { assert_eq(x * y, z) }",
    ///     None,
    /// )
    /// .unwrap()
    /// .instantiate(&HashMap::new(), None)
    /// .unwrap();
    /// let mut inputs = HashMap::new();
    /// inputs.insert("z".to_string(), FieldElement::from_u64(42));
    /// inputs.insert("x".to_string(), FieldElement::from_u64(6));
    /// inputs.insert("y".to_string(), FieldElement::from_u64(7));
    ///
    /// let mut rc = R1CSCompiler::new();
    /// let witness = rc.compile_ir_with_witness(&prog, &inputs).unwrap();
    /// assert!(rc.cs.verify(&witness).is_ok());
    /// ```
    pub fn compile_ir_with_witness(
        &mut self,
        program: &IrProgram<F>,
        inputs: &HashMap<String, FieldElement<F>>,
    ) -> Result<Vec<FieldElement<F>>, R1CSError>
    where
        F: PoseidonParamsProvider,
    {
        // 1. Evaluate IR — early validation (skippable).
        if !self.skip_eval_validation {
            ir::eval::evaluate(program, inputs)
                .map_err(|e| R1CSError::EvalError(format!("{e}")))?;
        }

        // 2. Compile constraints (populates witness_ops).
        self.compile_ir(program)?;

        // 3. Build the witness from the recorded op trace.
        self.fill_witness(inputs)
    }

    /// Build the witness vector for an already-compiled circuit by replaying
    /// the recorded `witness_ops` with concrete input values.
    ///
    /// This is the witness pass of `compile_ir_with_witness`, exposed
    /// separately so callers can drop the IR program (which the replay never
    /// reads) between constraint emission and witness generation. Must be
    /// called after `compile_ir` / `compile_instructions` on the same
    /// instance.
    pub fn fill_witness<S: std::hash::BuildHasher>(
        &mut self,
        inputs: &HashMap<String, FieldElement<F>, S>,
    ) -> Result<Vec<FieldElement<F>>, R1CSError>
    where
        F: PoseidonParamsProvider,
    {
        self.fill_witness_with(|name| inputs.get(name).copied())
    }

    /// Lookup-closure counterpart of [`Self::fill_witness`] that avoids
    /// materializing an intermediate `HashMap<String, FieldElement<F>>` when
    /// the caller already holds a slot-indexed environment (`SlotEnv`).
    pub fn fill_witness_with<L>(&mut self, lookup: L) -> Result<Vec<FieldElement<F>>, R1CSError>
    where
        F: PoseidonParamsProvider,
        L: FnMut(&str) -> Option<FieldElement<F>>,
    {
        let full_num_vars = self.cs.num_variables();
        self.fill_witness_seeded_and_compacted(full_num_vars, None, false, lookup, || {})
    }

    /// Low-memory witness fill supporting:
    /// - `full_num_vars`: pre-compaction wire count needed during `witness_ops` replay
    ///   when `self.cs` has already been compacted via `compact_referenced_in_place`;
    /// - `wire_gather`: optional strictly-ascending gather map to compact the witness
    ///   vector in place after replay (`new_idx <= gather[new_idx]`);
    /// - `release_bindings`: when `true` (single-shot runs), clears and shrinks
    ///   `bindings`, `public_inputs`, and `witnesses` right after Step 3a;
    /// - `on_inputs_loaded`: invoked immediately after Step 3a (before Step 3b replay)
    ///   so the caller can drop its `SlotEnv` and purge allocator arenas before replay.
    pub fn fill_witness_seeded_and_compacted<L, FDrop>(
        &mut self,
        full_num_vars: usize,
        wire_gather: Option<&[usize]>,
        release_bindings: bool,
        lookup: L,
        on_inputs_loaded: FDrop,
    ) -> Result<Vec<FieldElement<F>>, R1CSError>
    where
        F: PoseidonParamsProvider,
        L: FnMut(&str) -> Option<FieldElement<F>>,
        FDrop: FnOnce(),
    {
        self.fill_witness_slotted_and_compacted(
            full_num_vars,
            wire_gather,
            release_bindings,
            lookup,
            |_slot| None,
            on_inputs_loaded,
        )
    }

    /// Slotted counterpart of [`Self::fill_witness_seeded_and_compacted`]:
    /// seeds named inputs (`21..320`) via `lookup_name` and slotted internal
    /// signals (`1.515M` on ECDSAVerify) via `lookup_slot` in `O(1)` dense
    /// array indexing with zero UTF-8 slicing or string hashing.
    pub fn fill_witness_slotted_and_compacted<LN, LS, FDrop>(
        &mut self,
        full_num_vars: usize,
        wire_gather: Option<&[usize]>,
        release_bindings: bool,
        mut lookup_name: LN,
        mut lookup_slot: LS,
        on_inputs_loaded: FDrop,
    ) -> Result<Vec<FieldElement<F>>, R1CSError>
    where
        F: PoseidonParamsProvider,
        LN: FnMut(&str) -> Option<FieldElement<F>>,
        LS: FnMut(ir::SlotId) -> Option<FieldElement<F>>,
        FDrop: FnOnce(),
    {
        // 3. Allocate the witness vector at the pre-compaction wire width
        //    expected by `witness_ops`.
        let mut witness = vec![FieldElement::<F>::zero(); full_num_vars];
        witness[0] = FieldElement::<F>::one();

        // 3a. Fill inputs. With early validation skipped, a missing input or
        //     unbound signal must surface as an error here, not an index panic.
        if self.uses_compact_input_bindings() {
            let mut start = 0usize;
            for &(end_u32, packed_var) in &self.compact_input_records {
                let end = end_u32 as usize;
                let name = std::str::from_utf8(&self.compact_input_names[start..end])
                    .expect("compact input names are valid UTF-8");
                let var_idx = (packed_var & !(1u32 << 31)) as usize;
                let val = lookup_name(name)
                    .ok_or_else(|| R1CSError::EvalError(format!("missing input `{name}`")))?;
                witness[var_idx] = val;
                start = end;
            }
            for &(slot_u32, packed_var) in &self.compact_slot_records {
                let slot = ir::SlotId(slot_u32);
                let var_idx = (packed_var & !(1u32 << 31)) as usize;
                let val = lookup_slot(slot).ok_or_else(|| {
                    let name = self
                        .slot_catalog
                        .as_deref()
                        .map(|c| c.format_name(slot))
                        .unwrap_or_else(|| format!("__slot_{slot_u32}"));
                    R1CSError::EvalError(format!("missing input `{name}`"))
                })?;
                witness[var_idx] = val;
            }
            if release_bindings {
                self.compact_input_names = Vec::new();
                self.compact_input_records = Vec::new();
                self.compact_slot_records = Vec::new();
                self.slot_catalog = None;
            }
        } else {
            for name in self.public_inputs.iter().chain(self.witnesses.iter()) {
                let var = self.bindings.get(name).ok_or_else(|| {
                    R1CSError::EvalError(format!("unbound input signal `{name}`"))
                })?;
                let val = lookup_name(name)
                    .ok_or_else(|| R1CSError::EvalError(format!("missing input `{name}`")))?;
                witness[var.index()] = val;
            }
            if release_bindings {
                self.bindings = HashMap::new();
                self.public_inputs = Vec::new();
                self.witnesses = Vec::new();
            }
        }
        // Release the caller's multi-million-entry `SlotEnv` BEFORE replaying ops.
        on_inputs_loaded();

        // 3b. Replay witness ops (which may have been filtered by optimize_r1cs).
        // Take the Artik cache out for the duration of the replay so each
        // `ArtikCall` can borrow it mutably without conflicting with the
        // immutable borrow of `witness_ops`; it is restored afterward.
        let mut artik_memo = self.artik_memo.take();
        let mut artik_signal_buf: Vec<FieldElement<F>> = Vec::new();
        let mut artik_slot_buf: Vec<FieldElement<F>> = Vec::new();
        for op in &self.witness_ops {
            match op {
                WitnessOp::AssignLC { target, lc } => {
                    witness[target.index()] = lc
                        .evaluate(&witness)
                        .map_err(|e| R1CSError::EvalError(e.to_string()))?;
                }
                WitnessOp::MulVars { target, a, b } => {
                    witness[target.index()] = witness[a.index()].mul(&witness[b.index()]);
                }
                WitnessOp::Multiply(op) => {
                    let a_val =
                        op.a.evaluate(&witness)
                            .map_err(|e| R1CSError::EvalError(e.to_string()))?;
                    let b_val =
                        op.b.evaluate(&witness)
                            .map_err(|e| R1CSError::EvalError(e.to_string()))?;
                    witness[op.target.index()] = a_val.mul(&b_val);
                }
                WitnessOp::Inverse { target, operand } => {
                    let val = operand
                        .evaluate(&witness)
                        .map_err(|e| R1CSError::EvalError(e.to_string()))?;
                    witness[target.index()] = val.inv().ok_or_else(|| {
                        R1CSError::EvalError(format!("division by zero at wire {}", target.index()))
                    })?;
                }
                WitnessOp::BitExtractVar {
                    target,
                    source,
                    bit_index,
                } => {
                    let limbs = witness[source.index()].to_canonical();
                    let li = (*bit_index / 64) as usize;
                    let bp = *bit_index % 64;
                    let bit = if li < 4 { (limbs[li] >> bp) & 1 } else { 0 };
                    witness[target.index()] = FieldElement::<F>::from_u64(bit);
                }
                WitnessOp::BitExtract(op) => {
                    let val = op
                        .source
                        .evaluate(&witness)
                        .map_err(|e| R1CSError::EvalError(e.to_string()))?;
                    let limbs = val.to_canonical();
                    let li = (op.bit_index / 64) as usize;
                    let bp = op.bit_index % 64;
                    let bit = if li < 4 { (limbs[li] >> bp) & 1 } else { 0 };
                    witness[op.target.index()] = FieldElement::<F>::from_u64(bit);
                }
                WitnessOp::IsZero(op) => {
                    let d = op
                        .diff
                        .evaluate(&witness)
                        .map_err(|e| R1CSError::EvalError(e.to_string()))?;
                    if d.is_zero() {
                        witness[op.target_inv.index()] = FieldElement::<F>::zero();
                        witness[op.target_result.index()] = FieldElement::<F>::one();
                    } else {
                        witness[op.target_inv.index()] = d
                            .inv()
                            .ok_or_else(|| R1CSError::EvalError("IsZero inverse failed".into()))?;
                        witness[op.target_result.index()] = FieldElement::<F>::zero();
                    }
                }
                WitnessOp::IntDivMod { q, r, lhs, rhs } => {
                    let a = witness[lhs.index()];
                    let b = witness[rhs.index()];
                    let a_limbs = a.to_canonical();
                    let b_limbs = b.to_canonical();
                    let (q_val, r_val) = int_divmod_field_pub::<F>(&a_limbs, &b_limbs);
                    witness[q.index()] = q_val;
                    witness[r.index()] = r_val;
                }
                WitnessOp::PoseidonHash(op) => {
                    let params = self.poseidon_params.as_ref().ok_or_else(|| {
                        R1CSError::EvalError("poseidon params not initialized".into())
                    })?;
                    fill_poseidon_witness(
                        &mut witness,
                        params,
                        op.left,
                        op.right,
                        op.internal_start,
                        op.internal_count,
                    )
                    .map_err(|e| R1CSError::EvalError(format!("{e}")))?;
                }
                WitnessOp::ArtikCall(op) => {
                    crate::witness::dispatch_artik_call_with_scratch::<F>(
                        &op.outputs,
                        &op.inputs,
                        &op.program_bytes,
                        &mut witness,
                        artik_memo.as_mut(),
                        &mut artik_signal_buf,
                        &mut artik_slot_buf,
                    )
                    .map_err(|e| R1CSError::EvalError(format!("{e}")))?;
                }
            }
        }
        self.artik_memo = artik_memo;

        // 3c. Post-fixup: fill substituted-away wires from substitution map.
        // The op replay above already pre-filled every wire (eliminated
        // ones included) with its honest value, so this single arbitrary-
        // order pass is correct even where a value chains through another
        // eliminated wire: that wire already holds its honest value. This
        // relies on `witness_ops` staying un-pruned (the map is never used
        // as the sole source of an eliminated wire's value).
        if let Some(subs) = &self.substitution_map {
            const PARALLEL_FIXUP_THRESHOLD: usize = 4096;
            if subs.len() >= PARALLEL_FIXUP_THRESHOLD && rayon::current_num_threads() > 1 {
                // Every wire already holds its honest value from Step 3b, so
                // evaluating each substitution against `&witness` in parallel
                // produces the exact same values as the sequential loop.
                let updates: Vec<(usize, FieldElement<F>)> = subs
                    .par_iter()
                    .map(|(&var_idx, lc)| {
                        lc.evaluate(&witness)
                            .map(|val| (var_idx, val))
                            .map_err(|e| R1CSError::EvalError(e.to_string()))
                    })
                    .collect::<Result<_, _>>()?;
                for (var_idx, val) in updates {
                    witness[var_idx] = val;
                }
            } else {
                for (var_idx, lc) in subs {
                    witness[*var_idx] = lc
                        .evaluate(&witness)
                        .map_err(|e| R1CSError::EvalError(e.to_string()))?;
                }
            }
        }

        if let Some(gather) = wire_gather {
            // `gather` is strictly ascending (`new_idx <= old_idx`), so in-place
            // compaction never overwrites an unread element.
            for (new_idx, &old_idx) in gather.iter().enumerate() {
                witness[new_idx] = witness[old_idx];
            }
            witness.truncate(gather.len());
            witness.shrink_to_fit();
        }

        Ok(witness)
    }
}
