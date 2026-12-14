import Achronyme.R1CS.Core

/-
  Phase 1A.2b — wire compaction.

  Models `ConstraintSystem::compact_referenced` (`constraints/src/r1cs/compact.rs`).

  Modelling notes.
  * `keep[v]` (for `v < numVars`) is `v <= num_pub_inputs || v is referenced`.
  * The Rust loop appends every kept index to `gather` in ascending order and records
    `old_to_new[old] = gather.len()` at that moment. In closed form, `gather` is the
    ascending list of kept indices below `numVars` and `old_to_new[old]` is the number of
    kept indices below `old`.
  * Rust stores `usize::MAX` in `old_to_new` for dropped wires. Those entries are never
    read (dropped wires occur in no constraint), so the model's value there is immaterial.
-/

namespace Achronyme.R1CS

open Achronyme.Field

section Structural

variable {F : Type}

/-- Rename every wire of a linear combination (`remap_lc`). -/
def remapLC (f : Var → Var) (lc : LC F) : LC F := lc.map (fun t => (f t.1, t.2))

def remapConstraint (f : Var → Var) (c : Constraint F) : Constraint F :=
  ⟨remapLC f c.a, remapLC f c.b, remapLC f c.c⟩

def remapSystem (f : Var → Var) (sys : System F) : System F := sys.map (remapConstraint f)

/-- Computable version of `Constraint.mentions`. -/
def Constraint.mentionsBool (c : Constraint F) (v : Var) : Bool :=
  LC.mentionsBool c.a v || (LC.mentionsBool c.b v || LC.mentionsBool c.c v)

/-- Some constraint of the system references `v`. -/
def System.mentionsBool (sys : System F) (v : Var) : Bool :=
  sys.any (fun c => Constraint.mentionsBool c v)

/-- Every referenced wire is allocated (`index < num_variables`). -/
def AllVarsBelow (numVars : Nat) (sys : System F) : Prop :=
  ∀ c ∈ sys, ∀ v, Constraint.mentions c v → v < numVars

/-- `keep[v]`: the constant wire, the public inputs and every referenced wire. -/
def compactKeep (numPub : Nat) (sys : System F) (v : Var) : Bool :=
  decide (v ≤ numPub) || System.mentionsBool sys v

/-- `gather`: the kept old indices, ascending. -/
def compactGather (numVars numPub : Nat) (sys : System F) : List Var :=
  (List.range numVars).filter (compactKeep numPub sys)

/-- `old_to_new[v]`: the number of kept wires below `v`. -/
def compactOldToNew (numPub : Nat) (sys : System F) (v : Var) : Var :=
  ((List.range v).filter (compactKeep numPub sys)).length

/-- `gather[n]` as a total function. -/
def gatherFn (gather : List Var) (n : Var) : Var := gather.getD n 0

/-- `compact_referenced`: the renumbered system and the gather list. -/
def compactReferenced (numVars numPub : Nat) (sys : System F) : System F × List Var :=
  (remapSystem (compactOldToNew numPub sys) sys, compactGather numVars numPub sys)

theorem Constraint.mentionsBool_iff (c : Constraint F) (v : Var) :
    Constraint.mentionsBool c v = true ↔ Constraint.mentions c v := by
  unfold Constraint.mentionsBool Constraint.mentions
  simp only [Bool.or_eq_true, LC.mentionsBool_iff]

theorem System.mentionsBool_iff (sys : System F) (v : Var) :
    System.mentionsBool sys v = true ↔ ∃ c ∈ sys, Constraint.mentions c v := by
  unfold System.mentionsBool
  rw [List.any_eq_true]
  constructor
  · rintro ⟨c, hc, h⟩
    exact ⟨c, hc, (Constraint.mentionsBool_iff c v).mp h⟩
  · rintro ⟨c, hc, h⟩
    exact ⟨c, hc, (Constraint.mentionsBool_iff c v).mpr h⟩

theorem compactKeep_of_le {numPub : Nat} (sys : System F) {v : Var} (h : v ≤ numPub) :
    compactKeep numPub sys v = true := by
  unfold compactKeep
  rw [Bool.or_eq_true]
  exact Or.inl (decide_eq_true h)

theorem compactKeep_of_mentions (numPub : Nat) {sys : System F} {c : Constraint F} {v : Var}
    (hc : c ∈ sys) (hm : Constraint.mentions c v) : compactKeep numPub sys v = true := by
  unfold compactKeep
  rw [Bool.or_eq_true]
  exact Or.inr ((System.mentionsBool_iff sys v).mpr ⟨c, hc, hm⟩)

/-- The `k`-th kept index, where `k` counts the kept indices below `v`, is `v` itself. -/
theorem filter_range_getElem? (p : Nat → Bool) (n v : Nat) (hv : v < n) (hp : p v = true) :
    ((List.range n).filter p)[((List.range v).filter p).length]? = some v := by
  induction n with
  | zero => omega
  | succ n ih =>
    rw [List.range_succ, List.filter_append]
    by_cases hvn : v = n
    · subst hvn
      rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
      simp [hp]
    · have h := ih (by omega)
      obtain ⟨hlt, _⟩ := List.getElem?_eq_some_iff.mp h
      rw [List.getElem?_append_left hlt]
      exact h

/-- `ONE` and the public inputs keep their indices. -/
theorem compactOldToNew_of_le {numPub : Nat} (sys : System F) {v : Var} (h : v ≤ numPub) :
    compactOldToNew numPub sys v = v := by
  have hself : (List.range v).filter (compactKeep numPub sys) = List.range v := by
    apply List.filter_eq_self.mpr
    intro u hu
    have := List.mem_range.mp hu
    exact compactKeep_of_le sys (Nat.le_trans (Nat.le_of_lt this) h)
  unfold compactOldToNew
  rw [hself, List.length_range]

/-- `gather[old_to_new[v]] = v` for every kept wire. -/
theorem gather_compactOldToNew {numVars numPub : Nat} {sys : System F} {v : Var}
    (hv : v < numVars) (hk : compactKeep numPub sys v = true) :
    gatherFn (compactGather numVars numPub sys) (compactOldToNew numPub sys v) = v := by
  unfold gatherFn compactGather compactOldToNew
  rw [List.getD_eq_getElem?_getD, filter_range_getElem? _ _ _ hv hk]
  rfl

/-- Kept wires land inside the compacted index range. -/
theorem compactOldToNew_lt {numVars numPub : Nat} {sys : System F} {v : Var}
    (hv : v < numVars) (hk : compactKeep numPub sys v = true) :
    compactOldToNew numPub sys v < (compactGather numVars numPub sys).length := by
  obtain ⟨hlt, _⟩ := List.getElem?_eq_some_iff.mp
    (filter_range_getElem? (compactKeep numPub sys) numVars v hv hk)
  exact hlt

theorem gatherFn_compactGather_of_le {numVars numPub : Nat} (sys : System F) {v : Var}
    (hp : numPub < numVars) (h : v ≤ numPub) :
    gatherFn (compactGather numVars numPub sys) v = v := by
  have hg := gather_compactOldToNew (sys := sys) (numVars := numVars) (numPub := numPub)
    (v := v) (Nat.lt_of_le_of_lt h hp) (compactKeep_of_le sys h)
  rw [compactOldToNew_of_le sys h] at hg
  exact hg

theorem remapLC_mentions {f : Var → Var} {lc : LC F} {n : Var}
    (h : LC.mentions (remapLC f lc) n) : ∃ v, LC.mentions lc v ∧ f v = n := by
  obtain ⟨c, hc⟩ := h
  obtain ⟨⟨v, c'⟩, hm, he⟩ := List.mem_map.mp hc
  exact ⟨v, ⟨c', hm⟩, (Prod.mk.inj he).1⟩

theorem remapConstraint_mentions {f : Var → Var} {c : Constraint F} {n : Var}
    (h : Constraint.mentions (remapConstraint f c) n) :
    ∃ v, Constraint.mentions c v ∧ f v = n := by
  rcases h with h | h | h
  · obtain ⟨v, hv, e⟩ := remapLC_mentions h
    exact ⟨v, Or.inl hv, e⟩
  · obtain ⟨v, hv, e⟩ := remapLC_mentions h
    exact ⟨v, Or.inr (Or.inl hv), e⟩
  · obtain ⟨v, hv, e⟩ := remapLC_mentions h
    exact ⟨v, Or.inr (Or.inr hv), e⟩

/-- The compacted system only references wires below `gather.len()`. -/
theorem compactReferenced_allVarsBelow {numVars numPub : Nat} {sys : System F}
    (hb : AllVarsBelow numVars sys) :
    AllVarsBelow (compactReferenced numVars numPub sys).2.length
      (compactReferenced numVars numPub sys).1 := by
  intro c' hc' n hn
  obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hc'
  obtain ⟨v, hv, rfl⟩ := remapConstraint_mentions hn
  exact compactOldToNew_lt (hb c hc v hv) (compactKeep_of_mentions numPub hc hv)

end Structural

variable {F : Type} [PrimeField F]

/-- Evaluating a renamed LC is evaluating the original over the pulled-back witness. -/
theorem evalLC_remapLC (w : Witness F) (f : Var → Var) (lc : LC F) :
    evalLC w (remapLC f lc) = evalLC (fun v => w (f v)) lc := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    show c * w (f v) + evalLC w (remapLC f rest) = c * w (f v) + evalLC (fun v => w (f v)) rest
    rw [ih]

theorem satisfiesConstraint_remap (w : Witness F) (f : Var → Var) (c : Constraint F) :
    SatisfiesConstraint w (remapConstraint f c) ↔ SatisfiesConstraint (fun v => w (f v)) c := by
  show evalLC w (remapLC f c.a) * evalLC w (remapLC f c.b) = evalLC w (remapLC f c.c) ↔ _
  rw [evalLC_remapLC, evalLC_remapLC, evalLC_remapLC]
  exact Iff.rfl

/-- A witness satisfies the renamed system iff its pull-back satisfies the original. -/
theorem satisfies_remapSystem_iff (w : Witness F) {f : Var → Var} (sys : System F)
    (hone : f Var.ONE = Var.ONE) :
    Satisfies w (remapSystem f sys) ↔ Satisfies (fun v => w (f v)) sys := by
  unfold Satisfies
  show (w Var.ONE = 1 ∧ _) ↔ (w (f Var.ONE) = 1 ∧ _)
  rw [hone]
  constructor
  · rintro ⟨h1, h⟩
    exact ⟨h1, fun c hc => (satisfiesConstraint_remap w f c).mp
      (h _ (List.mem_map.mpr ⟨c, hc, rfl⟩))⟩
  · rintro ⟨h1, h⟩
    refine ⟨h1, fun c' hc' => ?_⟩
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hc'
    exact (satisfiesConstraint_remap w f c).mpr (h c hc)

/-- A witness satisfies the original system iff its gathered projection satisfies the
renamed one, for any `gather` that inverts the renaming on the referenced wires. -/
theorem satisfies_remapSystem_gather_iff (w : Witness F) {f g : Var → Var} {sys : System F}
    (hone : f Var.ONE = Var.ONE) (hgone : g Var.ONE = Var.ONE)
    (hinv : ∀ c ∈ sys, ∀ v, Constraint.mentions c v → g (f v) = v) :
    Satisfies w sys ↔ Satisfies (fun n => w (g n)) (remapSystem f sys) := by
  rw [satisfies_remapSystem_iff _ sys hone]
  unfold Satisfies
  show (w Var.ONE = 1 ∧ _) ↔ (w (g (f Var.ONE)) = 1 ∧ _)
  rw [hone, hgone]
  have hc : ∀ c ∈ sys, (SatisfiesConstraint w c ↔
      SatisfiesConstraint (fun v => (fun n => w (g n)) (f v)) c) := by
    intro c hc
    apply satisfiesConstraint_congr
    intro v hv
    show w v = w (g (f v))
    rw [hinv c hc v hv]
  constructor
  · rintro ⟨h1, h⟩
    exact ⟨h1, fun c hcm => (hc c hcm).mp (h c hcm)⟩
  · rintro ⟨h1, h⟩
    exact ⟨h1, fun c hcm => (hc c hcm).mpr (h c hcm)⟩

/-- **General renaming theorem.** Any renaming that fixes `0..=numPub` and has a left
inverse `gather` (also fixing `0..=numPub`) on the referenced wires preserves
satisfiability. -/
theorem remap_equisatisfiable {numPub : Nat} {oldToNew gather : Var → Var} {sys : System F}
    (hf : ∀ v, v ≤ numPub → oldToNew v = v) (hg : ∀ v, v ≤ numPub → gather v = v)
    (hinv : ∀ c ∈ sys, ∀ v, Constraint.mentions c v → gather (oldToNew v) = v) :
    Equisatisfiable numPub sys (remapSystem oldToNew sys) := by
  have hone : oldToNew Var.ONE = Var.ONE := hf Var.ONE (Nat.zero_le _)
  have hgone : gather Var.ONE = Var.ONE := hg Var.ONE (Nat.zero_le _)
  refine ⟨fun w₁ h => ⟨fun n => w₁ (gather n),
      (satisfies_remapSystem_gather_iff w₁ hone hgone hinv).mp h,
      fun v hv => (congrArg w₁ (hg v hv)).symm⟩,
    fun w₂ h => ⟨fun v => w₂ (oldToNew v), (satisfies_remapSystem_iff w₂ sys hone).mp h,
      fun v hv => congrArg w₂ (hf v hv)⟩⟩

/-- A witness satisfies the system iff `gather.iter().map(|&old| witness[old])` satisfies
the compacted one (the claim in the `compact_referenced` doc comment). -/
theorem compactReferenced_satisfies_iff {numVars numPub : Nat} {sys : System F}
    (hb : AllVarsBelow numVars sys) (hp : numPub < numVars) (w : Witness F) :
    Satisfies w sys ↔
      Satisfies (fun n => w (gatherFn (compactReferenced numVars numPub sys).2 n))
        (compactReferenced numVars numPub sys).1 :=
  satisfies_remapSystem_gather_iff w
    (compactOldToNew_of_le sys (Nat.zero_le _))
    (gatherFn_compactGather_of_le sys hp (Nat.zero_le _))
    (fun c hc v hm =>
      gather_compactOldToNew (hb c hc v hm) (compactKeep_of_mentions numPub hc hm))

/-- **`compact_referenced` preserves satisfiability** (and the public wires). -/
theorem compactReferenced_equisatisfiable {numVars numPub : Nat} {sys : System F}
    (hb : AllVarsBelow numVars sys) (hp : numPub < numVars) :
    Equisatisfiable numPub sys (compactReferenced numVars numPub sys).1 :=
  remap_equisatisfiable (gather := gatherFn (compactGather numVars numPub sys))
    (fun _ hv => compactOldToNew_of_le sys hv)
    (fun _ hv => gatherFn_compactGather_of_le sys hp hv)
    (fun c hc v hm =>
      gather_compactOldToNew (hb c hc v hm) (compactKeep_of_mentions numPub hc hm))

end Achronyme.R1CS
