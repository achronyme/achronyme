use super::*;

impl<F: FieldBackend> Default for R1CSCompiler<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: FieldBackend> R1CSCompiler<F> {
    /// Create an empty R1CS compiler with a fresh constraint system.
    ///
    /// Tracks named input metadata (`bindings` / `public_inputs` /
    /// `witnesses`, or the compact arena once
    /// [`enable_compact_input_bindings`](Self::enable_compact_input_bindings)
    /// is called) and records witness ops. Emission always applies the
    /// Lean-verified zero-fill-in `Mul + AssertEq` peephole, deduplicates
    /// constant witness wires in `materialize_lc`, and skips trivial
    /// `c == c` constant tautologies.
    pub fn new() -> Self {
        Self {
            cs: ConstraintSystem::new(),
            bindings: HashMap::new(),
            public_inputs: Vec::new(),
            witnesses: Vec::new(),
            compact_input_bindings: false,
            compact_input_names: Vec::new(),
            compact_input_records: Vec::new(),
            compact_slot_records: Vec::new(),
            slot_catalog: None,
            compact_pub_count: 0,
            compact_wit_count: 0,
            prime_id: F::PRIME_ID,
            poseidon_params: None,
            witness_ops: SegmentedVec::new(),
            proven_boolean: DenseVarSet::new(),
            bool_enforced: DenseVarSet::new(),
            pending_mul: None,
            const_witness_wires: HashMap::new(),
            skip_eval_validation: false,
            substitution_map: None,
            eliminated_linear_log: None,
            wires_compacted: false,
            lc_map: LcMap::new(),
            range_bounds: HashMap::new(),
            divmod_cache: HashMap::new(),
            artik_program_intern: Vec::new(),
            artik_memo: None,
        }
    }

    /// Install an Artik execution cache (typically pre-populated by the
    /// off-circuit hint walk of the same proof) for the witness fill to
    /// consult. The fill re-runs the same Artik programs the hint walk
    /// already ran, so a shared cache turns those re-executions into hits.
    /// Content-addressed: the produced witness is byte-identical with or
    /// without it.
    pub fn set_artik_memo(&mut self, memo: artik::ArtikMemo<F>) {
        self.artik_memo = Some(memo);
    }

    /// Take back the Artik execution cache after a witness fill — exposes
    /// hit/miss counters for diagnostics.
    pub fn take_artik_memo(&mut self) -> Option<artik::ArtikMemo<F>> {
        self.artik_memo.take()
    }

    /// Skip the early-validation IR evaluation in `compile_ir_with_witness`.
    ///
    /// Only safe for callers that verify the produced witness downstream
    /// (`cs.verify` or the SNARK verifier). See `skip_eval_validation`.
    pub fn set_skip_eval_validation(&mut self, skip: bool) {
        self.skip_eval_validation = skip;
    }

    /// Store declared input `(name, wire)` bindings in a contiguous UTF-8 byte
    /// arena instead of duplicating every `String` across `bindings: HashMap`
    /// and `public_inputs`/`witnesses: Vec<String>`.
    ///
    /// Saves ~220–300 MiB and millions of `String` clones + SipHash inserts on
    /// multi-million-witness circuits where inputs are only scanned once during
    /// witness seeding (`fill_witness_seeded_and_compacted`).
    pub fn enable_compact_input_bindings(&mut self) {
        self.compact_input_bindings = true;
    }

    /// True if compact arena-backed input bindings are active.
    pub fn uses_compact_input_bindings(&self) -> bool {
        self.compact_input_bindings
    }

    /// `(num_public_inputs, num_witness_inputs)` across both normal and
    /// compact input-binding modes.
    pub fn input_counts(&self) -> (usize, usize) {
        if self.compact_input_bindings {
            (self.compact_pub_count, self.compact_wit_count)
        } else {
            (self.public_inputs.len(), self.witnesses.len())
        }
    }

    pub fn lc_map_shape_counts(&self) -> LcMapShapeCounts {
        self.lc_map.shape_counts()
    }

    pub fn retained_stats(&self) -> R1CSRetainedStats {
        let shapes = self.lc_map.shape_counts();
        R1CSRetainedStats {
            lc_empty_slots: shapes.empty_slots,
            lc_zero_entries: shapes.zero_entries,
            lc_unit_variable_entries: shapes.unit_variable_entries,
            lc_single_term_entries: shapes.single_term_entries,
            lc_multi_term_entries: shapes.multi_term_entries,
            lc_stored_terms: shapes.stored_terms,
            proven_boolean_len: self.proven_boolean.len(),
            bool_enforced_len: self.bool_enforced.len(),
            range_bounds_len: self.range_bounds.len(),
            divmod_cache_len: self.divmod_cache.len(),
            artik_program_intern_len: self.artik_program_intern.len(),
        }
    }

    pub(crate) fn cache_lc(&mut self, result: SsaVar, lc: LinearCombination<F>) {
        self.lc_map.insert(result, lc);
    }

    pub(crate) fn push_witness_op(&mut self, op: WitnessOp<F>) {
        self.witness_ops.push(op);
    }

    /// Intern an Artik bytecode payload. Returns an `Arc<[u8]>` shared
    /// with prior emissions whose `program_bytes` are byte-identical;
    /// otherwise allocates a fresh `Arc` and registers it.
    ///
    /// Linear scan is intentional — see the field doc on
    /// `artik_program_intern` for the cardinality reasoning.
    pub(super) fn intern_artik_program(&mut self, bytes: &[u8]) -> Arc<[u8]> {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        let digest = hasher.finish();

        for (h, arc) in self.artik_program_intern.iter() {
            if *h == digest && arc.as_ref() == bytes {
                return arc.clone();
            }
        }
        let arc: Arc<[u8]> = Arc::from(bytes);
        self.artik_program_intern.push((digest, arc.clone()));
        arc
    }

    /// Number of unique Artik bytecode payloads currently interned.
    /// Test-only accessor — production code has no reason to inspect
    /// the intern table.
    #[cfg(test)]
    pub(crate) fn artik_program_intern_len(&self) -> usize {
        self.artik_program_intern.len()
    }

    /// Look up the cached `LinearCombination` for `var`. Returns an error if
    /// the variable was referenced before it was defined — a structural
    /// invariant of SSA form that the walker relies on.
    pub(super) fn lookup_lc(&self, var: &SsaVar) -> Result<LinearCombination<F>, R1CSError> {
        self.lc_map.get(var).ok_or_else(|| {
            R1CSError::UnsupportedOperation(format!("undefined SSA variable {:?}", var), None)
        })
    }

    /// Set the proven-boolean set from bool_prop analysis.
    /// Variables in this set skip redundant boolean enforcement constraints.
    pub fn set_proven_boolean(&mut self, set: std::collections::HashSet<ir::types::SsaVar>) {
        self.proven_boolean = set.into_iter().collect();
    }

    /// Set the proven-boolean set directly from a dense bitset, avoiding
    /// `HashSet<SsaVar>` allocation and cloning on large circuits.
    pub fn set_proven_boolean_dense(&mut self, set: DenseVarSet) {
        self.proven_boolean = set;
    }

    /// Run linear constraint elimination on the compiled R1CS.
    ///
    /// Must be called after `compile_ir()` / `compile_ir_with_witness()`.
    /// Identifies constraints of the form `k * LC = LC` (linear, no real
    /// multiplication) and substitutes one wire with the LC, eliminating
    /// the constraint. Runs to fixpoint.
    ///
    /// `witness_ops` is left untouched: it stays the pristine emission
    /// trace, so a `WitnessGenerator` captured after this call replays
    /// every recorded wire (ops like `ArtikCall` read input wires
    /// directly by index, including wires eliminated here as R1CS
    /// variables) and applies the stored substitution map as a final
    /// fixup — the same order the fused `compile_ir_with_witness` +
    /// refill path uses.
    ///
    /// The substitution map is stored for witness post-fixup.
    ///
    /// # Panics
    ///
    /// If called after [`Self::optimize_r1cs_and_compact`].
    pub fn optimize_r1cs(&mut self) -> R1CSOptimizeResult {
        self.assert_wires_not_compacted();
        let (subs, stats) = self.cs.optimize_linear();
        self.install_finalize_substitutions(subs);
        stats
    }

    /// Run O1 optimization and immediately compact referenced wires in place,
    /// dropping the eliminated-wire `SubstitutionMap` BEFORE the flattening
    /// apply pass expands surviving constraints and BEFORE dedup / compaction.
    ///
    /// Returns `(gather, stats)` and clears `substitution_map`. Callers use `gather` with
    /// [`Self::fill_witness_seeded_and_compacted`] or
    /// [`crate::witness::WitnessGenerator::from_compiler_compacted`].
    ///
    /// The eliminated equations are not lost with the map: each O1 round's
    /// solved equations are recorded in a compact, disk-spilling
    /// [`EliminatedLinearLog`](constraints::r1cs_optimize::EliminatedLinearLog)
    /// that the witness fill (and any `WitnessGenerator` captured afterwards)
    /// checks against the full-width witness before applying `gather`.
    ///
    /// A `substitution_map` left by an earlier pass (`optimize_r1cs()`,
    /// `optimize_r1cs_o2()`, `optimize_r1cs_o2_sparse()`) is drained into the
    /// same log first, in ascending wire order, so the equations those passes
    /// eliminated keep being checked after the map is gone. Its wire ids are
    /// full-width, the same index space the log is verified in.
    ///
    /// This is the terminal optimization pass: it renumbers the wires of
    /// `cs`, while `witness_ops` and the log keep full-width ids that only
    /// the returned `gather` relates to the compacted ones.
    ///
    /// # Panics
    ///
    /// If called more than once, and every `optimize_r1cs*` method panics if
    /// called afterwards, whether or not anything was eliminated.
    pub fn optimize_r1cs_and_compact(&mut self) -> (Vec<usize>, R1CSOptimizeResult) {
        assert!(
            !self.wires_compacted,
            "optimize_r1cs_and_compact cannot be called more than once (wires are already compacted)"
        );
        assert!(
            self.eliminated_linear_log.is_none(),
            "eliminated_linear_log already populated"
        );
        let mut log = constraints::r1cs_optimize::EliminatedLinearLog::new();
        if let Some(subs) = self.substitution_map.take() {
            log.record_round(&subs);
        }
        let res = self.cs.optimize_linear_and_compact_recording_into(&mut log);
        self.eliminated_linear_log = (!log.is_empty()).then(|| std::sync::Arc::new(log));
        self.wires_compacted = true;
        res
    }

    /// Optimization passes rewrite `cs` in the full-width wire space that
    /// `witness_ops`, `substitution_map` and `eliminated_linear_log` share.
    /// After compaction `cs` is renumbered, so a later pass would return
    /// substitutions in compacted ids and desynchronize all three.
    fn assert_wires_not_compacted(&self) {
        assert!(
            !self.wires_compacted,
            "cannot run R1CS optimization after optimize_r1cs_and_compact"
        );
    }

    /// The eliminated-equation log recorded by
    /// [`Self::optimize_r1cs_and_compact`], if that pass eliminated anything.
    pub fn eliminated_linear_log(
        &self,
    ) -> Option<&std::sync::Arc<constraints::r1cs_optimize::EliminatedLinearLog<F>>> {
        self.eliminated_linear_log.as_ref()
    }

    /// Install a finalize pass's substitution map for witness
    /// reconstruction, composing it after any map already stored by an
    /// earlier pass (e.g. `optimize_r1cs()` followed by
    /// `optimize_r1cs_o2()`) so a single witness fixup reconstructs every
    /// eliminated wire.
    ///
    /// `witness_ops` is deliberately NOT pruned or rewritten against the
    /// map: ops such as `ArtikCall`, `IntDivMod`, and `PoseidonHash` read
    /// input wires directly by index, so a replay needs every producing
    /// op present — eliminated or not — with the substitution fixup
    /// applied only after the full replay.
    fn install_finalize_substitutions(&mut self, finalize_subs: SubstitutionMap<F>) {
        self.assert_wires_not_compacted();
        let subs = match self.substitution_map.take() {
            Some(prev_subs) => {
                constraints::r1cs_optimize::compose_substitution_maps(prev_subs, &finalize_subs)
            }
            None => finalize_subs,
        };

        if !subs.is_empty() {
            self.substitution_map = Some(subs);
        }
    }

    /// Run O2 constraint simplification on the compiled R1CS.
    ///
    /// Includes O1 (linear elimination) plus DEDUCE: extracts linear
    /// constraints implied by quadratic constraints via Gaussian elimination
    /// on the monomial matrix. Matches circom `--O2`.
    ///
    /// # Panics
    ///
    /// If called after [`Self::optimize_r1cs_and_compact`].
    pub fn optimize_r1cs_o2(&mut self) -> R1CSOptimizeResult {
        self.assert_wires_not_compacted();
        let (subs, stats) = self.cs.optimize_o2();
        self.install_finalize_substitutions(subs);
        stats
    }

    /// Run O2 constraint simplification with sparse-row DEDUCE.
    ///
    /// Functionally identical to `optimize_r1cs_o2` but partitions the
    /// constraint set into connected components (Union-Find on shared
    /// quadratic monomials) and runs Gaussian elimination on each
    /// component independently using `BTreeMap`-row representation.
    /// This avoids the dense `k x q` matrix that OOMs on bit-heavy
    /// circuits like SHA-256, where both dimensions exceed 60k.
    ///
    /// Clusters larger than the configured threshold are skipped --
    /// they would still fit in RAM in sparse form but full reduction
    /// without Markowitz pivoting / fill-in management is not
    /// worthwhile in this conservative path. Skipping is safe; the
    /// cluster's quadratic constraints stay in the system unchanged.
    ///
    /// # Panics
    ///
    /// If called after [`Self::optimize_r1cs_and_compact`].
    pub fn optimize_r1cs_o2_sparse(&mut self) -> R1CSOptimizeResult {
        self.assert_wires_not_compacted();
        let (subs, stats) = self.cs.optimize_o2_sparse();
        self.install_finalize_substitutions(subs);
        stats
    }

    /// Declare a public input variable and bind it to `name`.
    ///
    /// Public inputs must be declared before witnesses to maintain the
    /// snarkjs-compatible wire layout.
    pub fn declare_public(&mut self, name: &str) -> Variable {
        let var = self.cs.alloc_input();
        self.bindings.insert(name.to_string(), var);
        self.public_inputs.push(name.to_string());
        var
    }

    /// Declare a private witness variable and bind it to `name`.
    pub fn declare_witness(&mut self, name: &str) -> Variable {
        let var = self.cs.alloc_witness();
        self.bindings.insert(name.to_string(), var);
        self.witnesses.push(name.to_string());
        var
    }

    /// Materialize an LC if it exceeds the auto-materialization threshold.
    ///
    /// Prevents exponential LC term growth in long chains of Add/Sub
    /// (e.g. MDS matrix multiplication in Poseidon partial rounds).
    /// Adds at most 1 constraint per materialization.
    pub(super) fn auto_materialize(&mut self, lc: LinearCombination<F>) -> LinearCombination<F> {
        if lc.terms().len() > LC_AUTO_MATERIALIZE_THRESHOLD {
            let var = self.materialize_lc(&lc);
            LinearCombination::from_variable(var)
        } else {
            lc
        }
    }

    /// Look up a previously declared variable by name.
    pub fn lookup(&self, name: &str) -> Result<Variable, R1CSError> {
        self.bindings
            .get(name)
            .copied()
            .ok_or_else(|| R1CSError::UndeclaredVariable(name.to_string(), None))
    }

    fn ensure_prime_matches_backend(&self) -> Result<(), R1CSError> {
        if self.prime_id != F::PRIME_ID {
            return Err(R1CSError::EvalError(format!(
                "R1CSCompiler prime_id `{}` does not match field backend `{}`",
                self.prime_id.name(),
                F::PRIME_ID.name()
            )));
        }
        Ok(())
    }

    /// Compile an SSA IR program into R1CS constraints.
    ///
    /// ```
    /// use zkc::r1cs_backend::R1CSCompiler;
    /// use ir_forge::ProveIrCompiler;
    /// use memory::Bn254Fr;
    ///
    /// let prog: ir::types::IrProgram = ProveIrCompiler::<Bn254Fr>::compile_circuit(
    ///     "circuit c(z: Public, x: Witness, y: Witness) { assert_eq(x * y, z) }",
    ///     None,
    /// )
    /// .unwrap()
    /// .instantiate(&Default::default(), None)
    /// .unwrap();
    /// let mut rc = R1CSCompiler::new();
    /// rc.compile_ir(&prog).unwrap();
    /// assert!(rc.cs.num_constraints() > 0);
    /// ```
    pub fn compile_ir(&mut self, program: &IrProgram<F>) -> Result<(), R1CSError>
    where
        F: PoseidonParamsProvider,
    {
        self.ensure_prime_matches_backend()?;
        self.pending_mul = None;
        self.const_witness_wires.clear();
        self.lc_map.clear();
        self.range_bounds.clear();
        self.divmod_cache.clear();
        // The trait impl flushes the trailing deferred `Mul` itself (on
        // success and on error), so trait callers get the same guarantee.
        <Self as constraints::ConstraintBackend<F>>::compile_ir(self, program)
    }

    /// Streaming counterpart of [`compile_ir`](Self::compile_ir): consume
    /// owned instructions from any [`IntoIterator`] source so each
    /// `Instruction<F>` drops the moment its constraints are emitted.
    /// Lets the bridge feed a Lysis interner directly into the backend
    /// without ever materializing a `Vec<Instruction<F>>`.
    ///
    /// The per-program caches are cleared up front, matching the
    /// [`compile_ir`](Self::compile_ir) contract.
    pub fn compile_instructions<I>(&mut self, instructions: I) -> Result<(), R1CSError>
    where
        F: PoseidonParamsProvider,
        I: IntoIterator<Item = IrInstruction<F>>,
    {
        self.ensure_prime_matches_backend()?;
        self.pending_mul = None;
        self.const_witness_wires.clear();
        self.lc_map.clear();
        self.range_bounds.clear();
        self.divmod_cache.clear();
        // Trailing deferred `Mul` is flushed by the trait impl.
        <Self as constraints::ConstraintBackend<F>>::compile_instructions(self, instructions)
    }

    /// Compile a single slotted internal input (`SlotId(u32)`) directly without
    /// constructing a mangled `String`, recording `(slot_id, packed_var)` in
    /// `compact_slot_records`.
    pub fn compile_input_slot(
        &mut self,
        result: SsaVar,
        slot: ir::SlotId,
        visibility: IrVisibility,
    ) {
        debug_assert!(
            self.compact_input_bindings,
            "compile_input_slot requires compact_input_bindings"
        );
        if self.pending_mul.is_some() {
            self.flush_pending_mul();
        }
        let var = match visibility {
            IrVisibility::Public => {
                let v = self.cs.alloc_input();
                let raw_var = u32::try_from(v.index()).expect("wire index exceeded 2^31");
                assert!(
                    raw_var & (1u32 << 31) == 0,
                    "wire index exceeded 31-bit compact limit"
                );
                self.compact_slot_records
                    .push((slot.0, raw_var | (1u32 << 31)));
                self.compact_pub_count += 1;
                v
            }
            IrVisibility::Witness => {
                let v = self.cs.alloc_witness();
                let raw_var = u32::try_from(v.index()).expect("wire index exceeded 2^31");
                assert!(
                    raw_var & (1u32 << 31) == 0,
                    "wire index exceeded 31-bit compact limit"
                );
                self.compact_slot_records.push((slot.0, raw_var));
                self.compact_wit_count += 1;
                v
            }
        };
        self.cache_lc(result, LinearCombination::from_variable(var));
    }

    /// Consume a [`ir::passes::fused::FusedInstructionStream`] directly into
    /// this R1CS compiler: slotted internal inputs go through
    /// [`Self::compile_input_slot`] with zero `String` allocations while all
    /// other instructions dispatch through `compile_instruction`.
    pub fn compile_fused_stream(
        &mut self,
        stream: ir::passes::fused::FusedInstructionStream<F>,
        slot_catalog: Option<Arc<ir::SlotCatalog>>,
    ) -> Result<(), R1CSError>
    where
        F: PoseidonParamsProvider,
    {
        self.ensure_prime_matches_backend()?;
        self.pending_mul = None;
        self.const_witness_wires.clear();
        self.lc_map.clear();
        self.range_bounds.clear();
        self.divmod_cache.clear();
        self.slot_catalog = slot_catalog;
        let mut ir_idx = 0usize;
        let res = stream.for_each_stream_item(|item| {
            let r = match item {
                ir::passes::fused::FusedStreamItem::Inst(inst) => {
                    <Self as constraints::ConstraintBackend<F>>::compile_instruction(
                        self, ir_idx, &inst,
                    )
                }
                ir::passes::fused::FusedStreamItem::InputSlot {
                    result,
                    slot,
                    visibility,
                } => {
                    self.compile_input_slot(result, slot, visibility);
                    Ok(())
                }
            };
            ir_idx += 1;
            r
        });
        self.flush_pending_mul();
        res
    }

    /// Multi-batch counterpart of
    /// [`compile_instructions`](Self::compile_instructions). Consumes
    /// owned instructions from any [`IntoIterator`] source like the
    /// single-batch entry point, but does **not** clear the per-program
    /// caches (`lc_map`, `range_bounds`, `divmod_cache`) on entry —
    /// state carries across calls so operands defined in an earlier
    /// batch remain resolvable in a later batch.
    ///
    /// Intended for feeding a single program in multiple batches, one
    /// batch per emission chunk of a chunked interner stream: the
    /// consumer routes each chunk here so per-chunk allocations drop
    /// while operand lookup state survives the chunk boundary.
    ///
    /// Caller manages cache lifecycle: invoke this on a freshly
    /// constructed [`R1CSCompiler::new`] for the first batch of a
    /// program, then continue invoking it for every subsequent batch of
    /// the same program. Reusing the compiler across distinct programs
    /// requires constructing a fresh instance — the trait's
    /// [`compile_ir`](Self::compile_ir) /
    /// [`compile_instructions`](Self::compile_instructions) entries
    /// keep the cache-clearing semantics for that case.
    pub fn compile_instructions_streaming<I>(&mut self, instructions: I) -> Result<(), R1CSError>
    where
        F: PoseidonParamsProvider,
        I: IntoIterator<Item = IrInstruction<F>>,
    {
        // The trait impl flushes the deferred `Mul` at the end of every
        // batch, so a `Mul` + `AssertEq` pair never fuses across a seal.
        <Self as constraints::ConstraintBackend<F>>::compile_instructions(self, instructions)
    }
}
