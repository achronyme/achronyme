import Achronyme.R1CS.Predicates

/-
  Phase 1A.2b — trivial-constraint removal and deduplication.

  Models `retain_nontrivial_constraints` (`r1cs_optimize/predicates.rs`) and
  `deduplicate_constraints` / `constraint_fingerprint` (`r1cs_optimize/linear.rs`).

  Modelling notes.
  * Both Rust functions have a sequential path and a rayon path that computes the same
    keep-mask and compacts in order; they denote the same order-preserving filter.
  * `constraint_fingerprint` serialises `(simplify a, simplify b, simplify c)` after
    sorting the first two byte strings. Two fingerprints are compared here by comparing
    the simplified LCs themselves up to the swap `(a, b) ↔ (b, a)`, i.e. the model assumes
    the byte encoding does not collide. Soundness below only uses the direction
    "same key ⇒ equivalent constraint", which is what a collision-free encoding provides.
-/

namespace Achronyme.Optimize

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-- Systems satisfied by exactly the same witnesses are equisatisfiable. -/
theorem equisatisfiable_of_satisfies_iff (numPub : Nat) {s₁ s₂ : System F}
    (h : ∀ w : Witness F, Satisfies w s₁ ↔ Satisfies w s₂) : Equisatisfiable numPub s₁ s₂ :=
  ⟨fun w hw => ⟨w, (h w).mp hw, PublicAgreement.refl numPub w⟩,
   fun w hw => ⟨w, (h w).mpr hw, PublicAgreement.refl numPub w⟩⟩

/-! ### `retain_nontrivial_constraints` -/

/-- `constraints.retain(|c| !is_trivially_satisfied(c))`. -/
def retainNontrivial (sys : System F) : System F :=
  sys.filter (fun c => !isTriviallySatisfied c)

theorem satisfies_retainNontrivial_iff (w : Witness F) (sys : System F) :
    Satisfies w (retainNontrivial sys) ↔ Satisfies w sys := by
  unfold Satisfies retainNontrivial
  constructor
  · rintro ⟨h1, h⟩
    refine ⟨h1, fun c hc => ?_⟩
    by_cases ht : isTriviallySatisfied c = true
    · exact isTriviallySatisfied_sound ht h1
    · exact h c (List.mem_filter.mpr ⟨hc, by simp [ht]⟩)
  · rintro ⟨h1, h⟩
    exact ⟨h1, fun c hc => h c (List.mem_filter.mp hc).1⟩

theorem retainNontrivial_equisatisfiable (numPub : Nat) (sys : System F) :
    Equisatisfiable numPub sys (retainNontrivial sys) :=
  equisatisfiable_of_satisfies_iff numPub (fun w => (satisfies_retainNontrivial_iff w sys).symm)

/-! ### `deduplicate_constraints` -/

/-- Equality of `constraint_fingerprint`s: same simplified `C`, and the same simplified
`{A, B}` up to order. -/
def constraintSameModComm (c₁ c₂ : Constraint F) : Bool :=
  decide (LC.simplify c₁.c = LC.simplify c₂.c) &&
    (decide (LC.simplify c₁.a = LC.simplify c₂.a ∧ LC.simplify c₁.b = LC.simplify c₂.b) ||
     decide (LC.simplify c₁.a = LC.simplify c₂.b ∧ LC.simplify c₁.b = LC.simplify c₂.a))

/-- `retain(|c| seen.insert(fingerprint(c)))`: `seen` holds the constraints kept so far. -/
def dedupGo (seen : List (Constraint F)) : System F → System F
  | [] => []
  | c :: rest =>
    if seen.any (fun s => constraintSameModComm s c) = true then dedupGo seen rest
    else c :: dedupGo (c :: seen) rest

/-- `deduplicate_constraints`: keep the first constraint of every fingerprint class. -/
def dedupConstraints (sys : System F) : System F := dedupGo [] sys

theorem constraintSameModComm_refl (c : Constraint F) : constraintSameModComm c c = true := by
  simp [constraintSameModComm]

/-- Constraints with the same fingerprint are satisfied by the same witnesses. -/
theorem satisfiesConstraint_of_sameModComm {c₁ c₂ : Constraint F} (w : Witness F)
    (h : constraintSameModComm c₁ c₂ = true) :
    SatisfiesConstraint w c₁ ↔ SatisfiesConstraint w c₂ := by
  unfold constraintSameModComm at h
  simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at h
  obtain ⟨hc, hab⟩ := h
  unfold SatisfiesConstraint
  rw [← evalLC_simplify w c₁.a, ← evalLC_simplify w c₁.b, ← evalLC_simplify w c₁.c,
    ← evalLC_simplify w c₂.a, ← evalLC_simplify w c₂.b, ← evalLC_simplify w c₂.c]
  rcases hab with ⟨ha, hb⟩ | ⟨ha, hb⟩
  · rw [ha, hb, hc]
  · rw [ha, hb, hc, PrimeField.mul_comm]

theorem mem_of_mem_dedupGo (seen : List (Constraint F)) (sys : System F) (c : Constraint F) :
    c ∈ dedupGo seen sys → c ∈ sys := by
  induction sys generalizing seen with
  | nil => exact fun h => h
  | cons d rest ih =>
    unfold dedupGo
    split
    · exact fun h => List.mem_cons_of_mem _ (ih seen h)
    · intro h
      cases List.mem_cons.mp h with
      | inl e => rw [e]; exact List.mem_cons_self
      | inr m => exact List.mem_cons_of_mem _ (ih _ m)

/-- Deduplication only drops constraints. -/
theorem mem_of_mem_dedupConstraints {sys : System F} {c : Constraint F}
    (h : c ∈ dedupConstraints sys) : c ∈ sys :=
  mem_of_mem_dedupGo [] sys c h

theorem dedupGo_iff (w : Witness F) (seen : List (Constraint F)) (sys : System F)
    (hseen : ∀ s ∈ seen, SatisfiesConstraint w s) :
    (∀ c ∈ dedupGo seen sys, SatisfiesConstraint w c) ↔ ∀ c ∈ sys, SatisfiesConstraint w c := by
  induction sys generalizing seen with
  | nil => exact Iff.rfl
  | cons c rest ih =>
    unfold dedupGo
    split
    · next hany =>
      obtain ⟨s, hs, hsc⟩ := List.any_eq_true.mp hany
      have hcs : SatisfiesConstraint w c :=
        (satisfiesConstraint_of_sameModComm w hsc).mp (hseen s hs)
      rw [ih seen hseen, List.forall_mem_cons]
      exact ⟨fun h => ⟨hcs, h⟩, fun h => h.2⟩
    · rw [List.forall_mem_cons, List.forall_mem_cons]
      have hseen' : SatisfiesConstraint w c → ∀ s ∈ c :: seen, SatisfiesConstraint w s :=
        fun hc => List.forall_mem_cons.mpr ⟨hc, hseen⟩
      constructor
      · rintro ⟨hc, h⟩
        exact ⟨hc, (ih (c :: seen) (hseen' hc)).mp h⟩
      · rintro ⟨hc, h⟩
        exact ⟨hc, (ih (c :: seen) (hseen' hc)).mpr h⟩

theorem satisfies_dedupConstraints_iff (w : Witness F) (sys : System F) :
    Satisfies w (dedupConstraints sys) ↔ Satisfies w sys := by
  unfold Satisfies dedupConstraints
  rw [dedupGo_iff w [] sys (fun _ h => by cases h)]

theorem dedupConstraints_equisatisfiable (numPub : Nat) (sys : System F) :
    Equisatisfiable numPub sys (dedupConstraints sys) :=
  equisatisfiable_of_satisfies_iff numPub (fun w => (satisfies_dedupConstraints_iff w sys).symm)

end Achronyme.Optimize
