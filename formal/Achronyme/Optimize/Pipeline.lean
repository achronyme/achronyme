import Achronyme.Optimize.FlattenCycles

/-
  Phase 1B.2a — end-to-end soundness and completeness of the `O1` pipeline.

  Composes the Phase 1 theorems along the passes Achronyme actually runs:

  1. `IncrementalCollapse` during emission (`collapseFoldAll`);
  2. the `O1` rounds: clustered Gauss rounds (`optimize_linear_clustered`) and/or the greedy
     batch eliminator followed by `resolve_cycles` and `clean_constraints`
     (`optimize_linear_with_protected` + `canonicalize_against_constraints`);
  3. `deduplicate_constraints`;
  4. `retain_nontrivial_constraints`;
  5. `compact_referenced`.

  Modelling notes.
  * The classification of a round (which rows are linear, how Union-Find clusters them) is
    not recomputed here: a clustered round is given by a split `nonlin ++ linearSys` of the
    current rows and a `ClustersDisjoint` family covering `linearSys`, exactly the contract
    of `clusteredGaussRound_equisatisfiable`.
  * The greedy fallback takes the data the unmodelled parts of Rust produce (the cyclic
    components with their row operations and pivots, the revert set, the flatten order)
    together with the properties those parts guarantee (`GreedyFallbackValid`).
  * `compact_referenced` needs a bound `numVars` on the wires of the system it receives;
    it is stated on the optimizer's output, the system actually handed to compaction.
  * The substitution maps (and the witness fixup) live in pre-compaction wire indices, so
    the witness theorem is stated for the optimizer's output before compaction.
-/

namespace Achronyme.Optimize

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-! ### Final passes -/

/-- `deduplicate_constraints` → `retain_nontrivial_constraints` → `compact_referenced`. -/
def finalizeSystem (numVars numPub : Nat) (sys : System F) : System F :=
  (compactReferenced numVars numPub (retainNontrivial (dedupConstraints sys))).1

/-- Satisfaction only depends on the set of constraints. -/
theorem satisfies_congr_mem {s₁ s₂ : System F} (h : ∀ c, c ∈ s₁ ↔ c ∈ s₂) (w : Witness F) :
    Satisfies w s₁ ↔ Satisfies w s₂ :=
  ⟨fun hs => ⟨hs.1, fun c hc => hs.2 c ((h c).mpr hc)⟩,
    fun hs => ⟨hs.1, fun c hc => hs.2 c ((h c).mp hc)⟩⟩

theorem allVarsBelow_dedup_retain {numVars : Nat} {sys : System F}
    (hb : AllVarsBelow numVars sys) :
    AllVarsBelow numVars (retainNontrivial (dedupConstraints sys)) := by
  intro c hc
  unfold retainNontrivial at hc
  exact hb c (mem_of_mem_dedupConstraints (List.mem_filter.mp hc).1)

/-- The three final passes preserve equisatisfiability. -/
theorem finalizeSystem_equisatisfiable {numVars numPub : Nat} {sys : System F}
    (hb : AllVarsBelow numVars sys) (hp : numPub < numVars) :
    Equisatisfiable numPub sys (finalizeSystem numVars numPub sys) :=
  ((dedupConstraints_equisatisfiable numPub sys).trans
    (retainNontrivial_equisatisfiable numPub _)).trans
    (compactReferenced_equisatisfiable (allVarsBelow_dedup_retain hb) hp)

/-! ### Clustered Gauss rounds -/

/-- `k` rounds of `optimize_linear_clustered`: each round splits the current rows into the
non-linear survivors and the linear rows, clusters the latter and runs
`clusteredRoundSystem` (which already includes the round's trivial sweep). -/
inductive ClusteredGaussRounds (pick : (Var → Bool) → LC F → Option (Var × F))
    (prot : Var → Bool) : Nat → System F → System F → Prop where
  | zero (sys : System F) : ClusteredGaussRounds pick prot 0 sys sys
  | succ {k : Nat} {sys nonlin linearSys out : System F} {clusters : List (System F)}
      (hsplit : ∀ c, c ∈ sys ↔ c ∈ nonlin ++ linearSys)
      (hdisj : ClustersDisjoint prot clusters)
      (hpart : ∀ c, c ∈ linearSys ↔ ∃ cl ∈ clusters, c ∈ cl)
      (hrest : ClusteredGaussRounds pick prot k
        (clusteredRoundSystem (solveClusters pick prot clusters) nonlin) out) :
      ClusteredGaussRounds pick prot (k + 1) sys out

/-- Any number of clustered Gauss rounds is equisatisfiable. -/
theorem clusteredGaussRounds_equisatisfiable
    {pick : (Var → Bool) → LC F → Option (Var × F)} (hpick : PickPivotSpec pick)
    {prot : Var → Bool} {numPub : Nat} (hprot : ∀ v, v ≤ numPub → prot v = true)
    {k : Nat} {sys out : System F} (h : ClusteredGaussRounds pick prot k sys out) :
    Equisatisfiable numPub sys out := by
  induction h with
  | zero sys => exact Equisatisfiable.refl numPub sys
  | succ hsplit hdisj hpart _ ih =>
    exact ((equisatisfiable_of_satisfies_iff numPub (satisfies_congr_mem hsplit)).trans
      (clusteredGaussRound_equisatisfiable hpick hprot hdisj hpart _).1).trans ih

/-- **`O1`, clustered path.** `IncrementalCollapse` → `k` clustered Gauss rounds →
`deduplicate_constraints` → `retain_nontrivial_constraints` → `compact_referenced` accepts
exactly the public inputs of the emitted system. -/
theorem o1_clustered_pipeline_equisatisfiable
    {pickC pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpickC : PickPivotSpec pickC) (hpick : PickPivotSpec pick) {prot : Var → Bool}
    {numPub numVars k : Nat} (hprot : ∀ v, v ≤ numPub → prot v = true) (orig : System F)
    {out : System F}
    (hrounds : ClusteredGaussRounds pick prot k (collapseFoldAll pickC numPub orig).survivors
      out)
    (hb : AllVarsBelow numVars out) (hpv : numPub < numVars) :
    Equisatisfiable numPub orig (finalizeSystem numVars numPub out) :=
  ((collapseFoldAll_equisatisfiable hpickC numPub orig).trans
    (clusteredGaussRounds_equisatisfiable hpick hprot hrounds)).trans
    (finalizeSystem_equisatisfiable hb hpv)

/-! ### Greedy fallback: batch rounds, cycle resolution, cleaning -/

/-- `optimize_linear_with_protected` up to and including `resolve_cycles` and
`constraints.extend(leftover_rows)`. -/
def greedyResolved (pick : (Var → Bool) → LC F → Option (Var × F)) (prot : Var → Bool)
    (fuel : Nat) (rs : List (CycleResolution F)) (sys : System F) : SubMap F × System F :=
  resolveCycles rs (greedyBatchRounds pick prot fuel [] sys).1
    (greedyBatchRounds pick prot fuel [] sys).2

/-- ... followed by `clean_constraints` with an arbitrary revert set. Returns the final
(chained, acyclic) map and the cleaned constraints. -/
def greedyFallback (pick : (Var → Bool) → LC F → Option (Var × F)) (prot : Var → Bool)
    (fuel : Nat) (rs : List (CycleResolution F)) (revert : Var → Bool) (order : List Var)
    (sys : System F) : SubMap F × System F :=
  revertAndClean (greedyResolved pick prot fuel rs sys).1 (greedyResolved pick prot fuel rs sys).2
    revert order

/-- What the unmodelled parts of the fallback guarantee: each cyclic component is resolved
by valid row operations into reduced row-echelon form, the map is acyclic once every
component is resolved (Tarjan), and the flatten order is seeded as in `clean_constraints`. -/
structure GreedyFallbackValid (pick : (Var → Bool) → LC F → Option (Var × F))
    (prot : Var → Bool) (fuel : Nat) (rs : List (CycleResolution F)) (revert : Var → Bool)
    (order : List Var) (sys : System F) : Prop where
  cycles : ResolutionsValid rs (greedyBatchRounds pick prot fuel [] sys).1
  acyclic : SubMap.IsAcyclic (greedyResolved pick prot fuel rs sys).1
  seeds : CleanSeeds (greedyResolved pick prot fuel rs sys).1
    (greedyResolved pick prot fuel rs sys).2 revert order

section Fallback

variable {pick : (Var → Bool) → LC F → Option (Var × F)} {prot : Var → Bool} {fuel : Nat}
  {rs : List (CycleResolution F)} {revert : Var → Bool} {order : List Var} {sys : System F}

/-- The fallback keeps the coupled system: `sys` holds iff the cleaned rows and the final
map hold. -/
theorem greedyFallback_coupled (hpick : PickPivotSpec pick)
    (hv : GreedyFallbackValid pick prot fuel rs revert order sys) (w : Witness F) :
    Satisfies w sys ↔
      Satisfies w (greedyFallback pick prot fuel rs revert order sys).2 ∧
        SubMap.SatisfiesSub w (greedyFallback pick prot fuel rs revert order sys).1 :=
  ((greedyBatchRounds_coupled_init hpick fuel sys w).trans
    (resolveCycles_coupled rs _ _ hv.cycles w)).trans (revertAndClean_coupled hv.seeds w)

theorem greedyResolved_protects (hpick : PickPivotSpec pick) {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true)
    (hv : GreedyFallbackValid pick prot fuel rs revert order sys) :
    SubMap.Protects numPub (greedyResolved pick prot fuel rs sys).1 :=
  resolveCycles_protects rs _ hv.cycles
    (greedyBatchRounds_protects hpick hprot fuel [] sys (fun _ _ => rfl))

/-- No cleaned constraint references a wire that is still eliminated. -/
theorem greedyFallback_noDangling (hpick : PickPivotSpec pick) {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true)
    (hv : GreedyFallbackValid pick prot fuel rs revert order sys) :
    SubMap.NoDangling (greedyFallback pick prot fuel rs revert order sys).1
      (greedyFallback pick prot fuel rs revert order sys).2 :=
  revertAndClean_noDangling hv.seeds
    (greedyResolved_protects hpick hprot hv Var.ONE (Nat.zero_le _))

/-- Greedy batch rounds → `resolve_cycles` → `clean_constraints` is equisatisfiable. -/
theorem greedyFallback_equisatisfiable (hpick : PickPivotSpec pick) {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true)
    (hv : GreedyFallbackValid pick prot fuel rs revert order sys) :
    Equisatisfiable numPub sys (greedyFallback pick prot fuel rs revert order sys).2 :=
  revertAndClean_equisatisfiable
    (fun w => (greedyBatchRounds_coupled_init hpick fuel sys w).trans
      (resolveCycles_coupled rs _ _ hv.cycles w))
    hv.acyclic (greedyResolved_protects hpick hprot hv) hv.seeds

/-- **`O1`, greedy fallback path.** The coupled system left by `greedyBatchRounds` →
`resolve_cycles` (RREF) → `clean_constraints` (any revert set) → `deduplicate_constraints` →
`retain_nontrivial_constraints` → `compact_referenced` accepts exactly the public inputs of
the input system. -/
theorem o1_with_greedy_fallback_equisatisfiable (hpick : PickPivotSpec pick)
    {numPub numVars : Nat} (hprot : ∀ v, v ≤ numPub → prot v = true)
    (hv : GreedyFallbackValid pick prot fuel rs revert order sys)
    (hb : AllVarsBelow numVars (greedyFallback pick prot fuel rs revert order sys).2)
    (hpv : numPub < numVars) :
    Equisatisfiable numPub sys
      (finalizeSystem numVars numPub (greedyFallback pick prot fuel rs revert order sys).2) :=
  (greedyFallback_equisatisfiable hpick hprot hv).trans (finalizeSystem_equisatisfiable hb hpv)

end Fallback

/-! ### The passes as a relation -/

/-- One pass of the `O1` pipeline on the constraint vector. -/
inductive OptPass (numPub : Nat) : System F → System F → Prop where
  | collapse {pick : (Var → Bool) → LC F → Option (Var × F)} (hpick : PickPivotSpec pick)
      (sys : System F) : OptPass numPub sys (collapseFoldAll pick numPub sys).survivors
  | clusteredRounds {pick : (Var → Bool) → LC F → Option (Var × F)}
      (hpick : PickPivotSpec pick) {prot : Var → Bool}
      (hprot : ∀ v, v ≤ numPub → prot v = true) {k : Nat} {sys out : System F}
      (h : ClusteredGaussRounds pick prot k sys out) : OptPass numPub sys out
  | greedyFallback {pick : (Var → Bool) → LC F → Option (Var × F)}
      (hpick : PickPivotSpec pick) {prot : Var → Bool}
      (hprot : ∀ v, v ≤ numPub → prot v = true) {fuel : Nat} {rs : List (CycleResolution F)}
      {revert : Var → Bool} {order : List Var} {sys : System F}
      (hv : GreedyFallbackValid pick prot fuel rs revert order sys) :
      OptPass numPub sys (Achronyme.Optimize.greedyFallback pick prot fuel rs revert order sys).2
  | dedup (sys : System F) : OptPass numPub sys (dedupConstraints sys)
  | retainNontrivial (sys : System F) :
      OptPass numPub sys (Achronyme.Optimize.retainNontrivial sys)
  | compact {numVars : Nat} {sys : System F} (hb : AllVarsBelow numVars sys)
      (hp : numPub < numVars) : OptPass numPub sys (compactReferenced numVars numPub sys).1

/-- Any sequence of passes. -/
inductive OptPipeline (numPub : Nat) : System F → System F → Prop where
  | done (sys : System F) : OptPipeline numPub sys sys
  | step {s₁ s₂ s₃ : System F} (h : OptPass numPub s₁ s₂) (rest : OptPipeline numPub s₂ s₃) :
      OptPipeline numPub s₁ s₃

/-- Every pass is equisatisfiable. -/
theorem optPass_equisatisfiable {numPub : Nat} {s₁ s₂ : System F}
    (h : OptPass numPub s₁ s₂) : Equisatisfiable numPub s₁ s₂ := by
  cases h with
  | collapse hpick => exact collapseFoldAll_equisatisfiable hpick numPub s₁
  | clusteredRounds hpick hprot h => exact clusteredGaussRounds_equisatisfiable hpick hprot h
  | greedyFallback hpick hprot hv => exact greedyFallback_equisatisfiable hpick hprot hv
  | dedup => exact dedupConstraints_equisatisfiable numPub s₁
  | retainNontrivial => exact retainNontrivial_equisatisfiable numPub s₁
  | compact hb hp => exact compactReferenced_equisatisfiable hb hp

/-- **Any pipeline built from the `O1` passes is sound and complete.** -/
theorem optPipeline_equisatisfiable {numPub : Nat} {s₁ s₂ : System F}
    (h : OptPipeline numPub s₁ s₂) : Equisatisfiable numPub s₁ s₂ := by
  induction h with
  | done sys => exact Equisatisfiable.refl numPub sys
  | step h _ ih => exact (optPass_equisatisfiable h).trans ih

/-- **`O1` end to end, both eliminators.** `IncrementalCollapse` → `k` clustered Gauss
rounds → greedy fallback (batch rounds, RREF cycle resolution, cleaning with any revert
set) → dedup → trivial sweep → compaction. -/
theorem o1_full_pipeline_equisatisfiable
    {pickC pick pickG : (Var → Bool) → LC F → Option (Var × F)}
    (hpickC : PickPivotSpec pickC) (hpick : PickPivotSpec pick) (hpickG : PickPivotSpec pickG)
    {prot : Var → Bool} {numPub numVars k : Nat} (hprot : ∀ v, v ≤ numPub → prot v = true)
    (orig : System F) {mid : System F}
    (hrounds : ClusteredGaussRounds pick prot k (collapseFoldAll pickC numPub orig).survivors
      mid)
    {fuel : Nat} {rs : List (CycleResolution F)} {revert : Var → Bool} {order : List Var}
    (hv : GreedyFallbackValid pickG prot fuel rs revert order mid)
    (hb : AllVarsBelow numVars (greedyFallback pickG prot fuel rs revert order mid).2)
    (hpv : numPub < numVars) :
    Equisatisfiable numPub orig
      (finalizeSystem numVars numPub (greedyFallback pickG prot fuel rs revert order mid).2) :=
  ((collapseFoldAll_equisatisfiable hpickC numPub orig).trans
    (clusteredGaussRounds_equisatisfiable hpick hprot hrounds)).trans
    (o1_with_greedy_fallback_equisatisfiable hpickG hprot hv hb hpv)

/-! ### Witness reconstruction through the composed map -/

/-- **`compose_substitution_maps(collapse_subs, &finalize_subs)` reconstructs the original
witness** (`zkc/src/r1cs_backend/api.rs:315-321`). Let `finalizeSubs` be a one-hop canonical
map over the collapse survivors (the Gauss rounds' map, or the flattened form of the greedy
fallback's acyclic map), protecting `0..=numPub`, with `final` free of dangling references
and coupled to the survivors. Then one reconstruction pass with the composed map turns any
witness of `final` into a witness of the *pre-collapse* system that agrees with it on
`0..=numPub`. Under disjoint domains and no back-edge the composed map is itself one-hop
canonical and the reconstructed witness satisfies every one of its equations. -/
theorem compose_collapse_and_finalize_witness_sound
    {pickC : (Var → Bool) → LC F → Option (Var × F)} (hpickC : PickPivotSpec pickC)
    {numPub : Nat} (orig : System F) {finalizeSubs : SubMap F} {final : System F}
    (hcan : SubMap.IsCanonical finalizeSubs) (hprot : SubMap.Protects numPub finalizeSubs)
    (hnd : SubMap.NoDangling finalizeSubs final)
    (hcoupled : ∀ w, Satisfies w (collapseFoldAll pickC numPub orig).survivors ↔
      Satisfies w final ∧ SubMap.SatisfiesSub w finalizeSubs)
    {w : Witness F} (hw : Satisfies w final) :
    Satisfies
        (reconstructOnePass (composeSubs (collapseFoldAll pickC numPub orig).subs finalizeSubs) w)
        orig ∧
      PublicAgreement numPub w
        (reconstructOnePass (composeSubs (collapseFoldAll pickC numPub orig).subs finalizeSubs)
          w) ∧
      (SubMap.Disjoint (collapseFoldAll pickC numPub orig).subs finalizeSubs →
        SubMap.NoBackEdge (collapseFoldAll pickC numPub orig).subs finalizeSubs →
        SubMap.IsCanonical (composeSubs (collapseFoldAll pickC numPub orig).subs finalizeSubs) ∧
          SubMap.SatisfiesSub
            (reconstructOnePass
              (composeSubs (collapseFoldAll pickC numPub orig).subs finalizeSubs) w)
            (composeSubs (collapseFoldAll pickC numPub orig).subs finalizeSubs)) := by
  have inv := collapseFoldAll_inv hpickC numPub orig
  have hmid : Satisfies (reconstructOnePass finalizeSubs w)
      (collapseFoldAll pickC numPub orig).survivors :=
    satisfies_reconstruct_of_coupled hcan hnd (hprot Var.ONE (Nat.zero_le _))
      (fun w' hs hsub => (hcoupled w').mpr ⟨hs, hsub⟩) w hw
  rw [reconstructOnePass_composeSubs]
  refine ⟨inv.sound _ hmid,
    (reconstructOnePass_publicAgreement hprot w).trans
      (reconstructOnePass_publicAgreement inv.protects _), fun _ hback => ?_⟩
  have hcc := composeSubs_isCanonical inv.canonical hcan hback
  refine ⟨hcc, ?_⟩
  rw [← reconstructOnePass_composeSubs]
  exact reconstructOnePass_satisfies hcc w

/-- The same statement for a chained, acyclic finalize map (the greedy fallback's): compose
with its flattened form `flattenMap finalizeSubs order`. -/
theorem compose_collapse_and_flattened_finalize_witness_sound
    {pickC : (Var → Bool) → LC F → Option (Var × F)} (hpickC : PickPivotSpec pickC)
    {numPub : Nat} (orig : System F) {finalizeSubs : SubMap F} {final : System F}
    {order : List Var} (htopo : SubMap.TopoOrder finalizeSubs (fun _ => false) order)
    (hcover : ∀ k, (SubMap.lookup finalizeSubs k).isSome = true → k ∈ order)
    (hprot : SubMap.Protects numPub finalizeSubs)
    (hnd : SubMap.NoDangling finalizeSubs final)
    (hcoupled : ∀ w, Satisfies w (collapseFoldAll pickC numPub orig).survivors ↔
      Satisfies w final ∧ SubMap.SatisfiesSub w finalizeSubs)
    {w : Witness F} (hw : Satisfies w final) :
    Satisfies
        (reconstructOnePass
          (composeSubs (collapseFoldAll pickC numPub orig).subs (flattenMap finalizeSubs order))
          w) orig ∧
      PublicAgreement numPub w
        (reconstructOnePass
          (composeSubs (collapseFoldAll pickC numPub orig).subs (flattenMap finalizeSubs order))
          w) := by
  obtain ⟨hcan, hdom, hiff, _⟩ := flatten_acyclic_canonical_and_equiv htopo hcover
  have hnone : ∀ v, SubMap.lookup finalizeSubs v = none →
      SubMap.lookup (flattenMap finalizeSubs order) v = none := by
    intro v hv
    apply lookup_none_of_not_isSome
    intro hs
    have := (hdom v).mp hs
    rw [hv] at this
    cases this
  have h := compose_collapse_and_finalize_witness_sound hpickC orig hcan
    (fun v hv => hnone v (hprot v hv)) (fun c hc v hm => hnone v (hnd c hc v hm))
    (fun w' => (hcoupled w').trans (and_congr Iff.rfl (hiff w'))) hw
  exact ⟨h.1, h.2.1⟩

end Achronyme.Optimize
