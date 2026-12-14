import Achronyme.Gadgets.BoolOps

/-
  Phase 2A.1 — The `IsZero` gadget behind `IrInstruction::IsEq` / `IsNeq`.

  Mirrors `zkc/src/r1cs_backend/dispatch.rs:208-251`:

      enforce(diff, inv, 1 - eq)      -- diff * inv = 1 - eq
      enforce(diff, eq,  0)           -- diff * eq  = 0

  and the witness generator `WitnessOp::IsZero` (`zkc/src/r1cs_witness.rs:146-163`):

      if d == 0 { inv := 0; eq := 1 } else { inv := d⁻¹; eq := 0 }

  The key property is that `eq` is *fully determined* by `diff` (no under-constrained
  output), even though `inv` is free when `diff = 0`.
-/

namespace Achronyme.Gadgets

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-- The two `IsZero` constraints over fresh wires `invVar`, `eqVar`. -/
def isZeroConstraints (diff : LC F) (invVar eqVar : Var) : System F :=
  [⟨diff, LC.fromVar invVar, LC.sub (LC.fromConst 1) (LC.fromVar eqVar)⟩,
   ⟨diff, LC.fromVar eqVar, LC.zero⟩]

/-- `IrInstruction::IsEq`: `IsZero(a - b)`, output `eq`. -/
def isEqGadget (a b : LC F) (invVar eqVar : Var) : System F × LC F :=
  (isZeroConstraints (LC.sub a b) invVar eqVar, LC.fromVar eqVar)

/-- `IrInstruction::IsNeq`: `IsZero(a - b)`, output `1 - eq`. -/
def isNeqGadget (a b : LC F) (invVar eqVar : Var) : System F × LC F :=
  (isZeroConstraints (LC.sub a b) invVar eqVar, LC.sub (LC.fromConst 1) (LC.fromVar eqVar))

/-- The `IsZero` system in equational form. -/
theorem isZero_sat_iff (diff : LC F) (invVar eqVar : Var) (w : Witness F) :
    Satisfies w (isZeroConstraints diff invVar eqVar) ↔
      w Var.ONE = 1 ∧ evalLC w diff * w invVar = 1 - w eqVar ∧
      evalLC w diff * w eqVar = 0 := by
  unfold isZeroConstraints
  simp only [sat_cons, sat_nil, SatisfiesConstraint, evalLC_fromVar, evalLC_sub, evalLC_zero]
  constructor
  · rintro ⟨hc₁, hc₂, h1⟩
    rw [evalLC_fromConst w 1 h1] at hc₁
    exact ⟨h1, hc₁, hc₂⟩
  · rintro ⟨h1, hc₁, hc₂⟩
    rw [evalLC_fromConst w 1 h1]
    exact ⟨hc₁, hc₂, h1⟩

/-- The output wire is a function of `diff`: `eq = (diff == 0)`. -/
theorem isZero_output_eq (diff : LC F) (invVar eqVar : Var) (w : Witness F)
    (hsat : Satisfies w (isZeroConstraints diff invVar eqVar)) :
    w eqVar = (if evalLC w diff = 0 then 1 else 0) := by
  obtain ⟨_, hc₁, hc₂⟩ := (isZero_sat_iff diff invVar eqVar w).mp hsat
  split
  · next hd =>
    rw [hd, PrimeField.zero_mul] at hc₁
    grind
  · next hd =>
    rcases PrimeField.mul_eq_zero_iff.mp hc₂ with h | h
    · exact absurd h hd
    · exact h

/-- Soundness of `IsZero`: the output is boolean and is `1` exactly when `diff = 0`. -/
theorem isZero_sound (diff : LC F) (invVar eqVar : Var) (w : Witness F)
    (hsat : Satisfies w (isZeroConstraints diff invVar eqVar)) :
    IsBool (w eqVar) ∧ (w eqVar = 1 ↔ evalLC w diff = 0) ∧
    (w eqVar = 0 ↔ evalLC w diff ≠ 0) := by
  have h := isZero_output_eq diff invVar eqVar w hsat
  by_cases hd : evalLC w diff = 0
  · rw [ite_eq_left hd] at h
    refine ⟨Or.inr h, ⟨fun _ => hd, fun _ => h⟩, ⟨fun h0 => ?_, fun hne => absurd hd hne⟩⟩
    rw [h] at h0
    exact absurd h0 PrimeField.one_ne_zero
  · rw [ite_eq_right hd] at h
    refine ⟨Or.inl h, ⟨fun h1 => ?_, fun h0 => absurd h0 hd⟩, ⟨fun _ => hd, fun _ => h⟩⟩
    rw [h] at h1
    exact absurd h1 PrimeField.zero_ne_one

/-- No under-constrained output: two satisfying witnesses that agree on `diff` agree on the
output wire (they may still differ on `invVar` when `diff = 0`). -/
theorem isZero_output_unique (diff : LC F) (invVar eqVar : Var) (w₁ w₂ : Witness F)
    (h₁ : Satisfies w₁ (isZeroConstraints diff invVar eqVar))
    (h₂ : Satisfies w₂ (isZeroConstraints diff invVar eqVar))
    (hdiff : evalLC w₁ diff = evalLC w₂ diff) : w₁ eqVar = w₂ eqVar := by
  rw [isZero_output_eq diff invVar eqVar w₁ h₁, isZero_output_eq diff invVar eqVar w₂ h₂,
    hdiff]

/-- The witness computed by `WitnessOp::IsZero` (`r1cs_witness.rs:154-162`). -/
def isZeroWitness (w : Witness F) (diff : LC F) (invVar eqVar : Var) : Witness F :=
  updateWitness
    (updateWitness w invVar (if evalLC w diff = 0 then 0 else (evalLC w diff)⁻¹))
    eqVar (if evalLC w diff = 0 then 1 else 0)

theorem isZeroWitness_eqVar (w : Witness F) (diff : LC F) (invVar eqVar : Var) :
    isZeroWitness w diff invVar eqVar eqVar = (if evalLC w diff = 0 then 1 else 0) :=
  updateWitness_self _ eqVar _

theorem isZeroWitness_invVar (w : Witness F) (diff : LC F) {invVar eqVar : Var}
    (hne : invVar ≠ eqVar) :
    isZeroWitness w diff invVar eqVar invVar =
      (if evalLC w diff = 0 then 0 else (evalLC w diff)⁻¹) :=
  (updateWitness_of_ne _ _ hne).trans (updateWitness_self w invVar _)

theorem isZeroWitness_of_ne (w : Witness F) (diff : LC F) {invVar eqVar v : Var}
    (hi : v ≠ invVar) (he : v ≠ eqVar) : isZeroWitness w diff invVar eqVar v = w v :=
  (updateWitness_of_ne _ _ he).trans (updateWitness_of_ne w _ hi)

theorem evalLC_isZeroWitness (w : Witness F) (diff lc : LC F) {invVar eqVar : Var}
    (hi : ¬ LC.mentions lc invVar) (he : ¬ LC.mentions lc eqVar) :
    evalLC (isZeroWitness w diff invVar eqVar) lc = evalLC w lc :=
  (evalLC_updateWitness _ lc eqVar _ he).trans (evalLC_updateWitness w lc invVar _ hi)

/-- Completeness of `IsZero`: the Rust witness generator always produces a satisfying
assignment, touching only the two fresh wires. -/
theorem isZero_complete (diff : LC F) (invVar eqVar : Var) (w : Witness F)
    (h1 : w Var.ONE = 1) (hInvOne : invVar ≠ Var.ONE) (hEqOne : eqVar ≠ Var.ONE)
    (hne : invVar ≠ eqVar)
    (hdInv : ¬ LC.mentions diff invVar) (hdEq : ¬ LC.mentions diff eqVar) :
    Satisfies (isZeroWitness w diff invVar eqVar) (isZeroConstraints diff invVar eqVar) ∧
    (∀ v, v ≠ invVar → v ≠ eqVar → isZeroWitness w diff invVar eqVar v = w v) := by
  refine ⟨?_, fun v hi he => isZeroWitness_of_ne w diff hi he⟩
  rw [isZero_sat_iff, evalLC_isZeroWitness w diff diff hdInv hdEq, isZeroWitness_eqVar,
    isZeroWitness_invVar w diff hne,
    isZeroWitness_of_ne w diff (Ne.symm hInvOne) (Ne.symm hEqOne)]
  refine ⟨h1, ?_, ?_⟩
  · by_cases hd : evalLC w diff = 0
    · rw [ite_eq_left hd, ite_eq_left hd, hd]
      grind
    · rw [ite_eq_right hd, ite_eq_right hd, PrimeField.mul_inv_cancel _ hd]
      grind
  · by_cases hd : evalLC w diff = 0
    · rw [ite_eq_left hd, hd]
      grind
    · rw [ite_eq_right hd]
      grind

/-! ### `IsEq` -/

theorem evalLC_isEq_diff (w : Witness F) (a b : LC F) :
    evalLC w (LC.sub a b) = 0 ↔ evalLC w a = evalLC w b := by
  rw [evalLC_sub]
  exact PrimeField.sub_eq_zero_iff

/-- Soundness and output uniqueness of `IsEq`. -/
theorem isEq_sound_unique (a b : LC F) (invVar eqVar : Var) (w : Witness F)
    (hsat : Satisfies w (isEqGadget a b invVar eqVar).1) :
    IsBool (evalLC w (isEqGadget a b invVar eqVar).2) ∧
    (evalLC w (isEqGadget a b invVar eqVar).2 = 1 ↔ evalLC w a = evalLC w b) ∧
    (evalLC w (isEqGadget a b invVar eqVar).2 = 0 ↔ evalLC w a ≠ evalLC w b) ∧
    evalLC w (isEqGadget a b invVar eqVar).2 =
      (if evalLC w a = evalLC w b then 1 else 0) := by
  have hout : evalLC w (isEqGadget a b invVar eqVar).2 = w eqVar := evalLC_fromVar w eqVar
  obtain ⟨hb, h1, h0⟩ := isZero_sound (LC.sub a b) invVar eqVar w hsat
  have hite := isZero_output_eq (LC.sub a b) invVar eqVar w hsat
  rw [evalLC_isEq_diff] at h1
  simp only [ne_eq, evalLC_isEq_diff] at h0
  simp only [evalLC_isEq_diff] at hite
  rw [hout]
  exact ⟨hb, h1, h0, hite⟩

/-- Two satisfying witnesses of `IsEq` that agree on both operands agree on the output. -/
theorem isEq_output_unique (a b : LC F) (invVar eqVar : Var) (w₁ w₂ : Witness F)
    (h₁ : Satisfies w₁ (isEqGadget a b invVar eqVar).1)
    (h₂ : Satisfies w₂ (isEqGadget a b invVar eqVar).1)
    (ha : evalLC w₁ a = evalLC w₂ a) (hb : evalLC w₁ b = evalLC w₂ b) :
    evalLC w₁ (isEqGadget a b invVar eqVar).2 = evalLC w₂ (isEqGadget a b invVar eqVar).2 := by
  rw [(isEq_sound_unique a b invVar eqVar w₁ h₁).2.2.2,
    (isEq_sound_unique a b invVar eqVar w₂ h₂).2.2.2, ha, hb]

/-- Completeness of `IsEq` with the Rust witness generator. -/
theorem isEq_complete (a b : LC F) (invVar eqVar : Var) (w : Witness F)
    (h1 : w Var.ONE = 1) (hInvOne : invVar ≠ Var.ONE) (hEqOne : eqVar ≠ Var.ONE)
    (hne : invVar ≠ eqVar)
    (haInv : ¬ LC.mentions a invVar) (haEq : ¬ LC.mentions a eqVar)
    (hbInv : ¬ LC.mentions b invVar) (hbEq : ¬ LC.mentions b eqVar) :
    let w' := isZeroWitness w (LC.sub a b) invVar eqVar
    Satisfies w' (isEqGadget a b invVar eqVar).1 ∧
    (∀ v, v ≠ invVar → v ≠ eqVar → w' v = w v) ∧
    evalLC w' (isEqGadget a b invVar eqVar).2 =
      (if evalLC w a = evalLC w b then 1 else 0) := by
  intro w'
  have hmI := not_mentions_sub haInv hbInv
  have hmE := not_mentions_sub haEq hbEq
  obtain ⟨hsat, hframe⟩ :=
    isZero_complete (LC.sub a b) invVar eqVar w h1 hInvOne hEqOne hne hmI hmE
  refine ⟨hsat, hframe, ?_⟩
  show evalLC w' (LC.fromVar eqVar) = _
  rw [evalLC_fromVar]
  show isZeroWitness w (LC.sub a b) invVar eqVar eqVar = _
  rw [isZeroWitness_eqVar]
  simp only [evalLC_isEq_diff]

/-! ### `IsNeq` -/

/-- Soundness and output uniqueness of `IsNeq`. -/
theorem isNeq_sound_unique (a b : LC F) (invVar eqVar : Var) (w : Witness F)
    (hsat : Satisfies w (isNeqGadget a b invVar eqVar).1) :
    IsBool (evalLC w (isNeqGadget a b invVar eqVar).2) ∧
    (evalLC w (isNeqGadget a b invVar eqVar).2 = 1 ↔ evalLC w a ≠ evalLC w b) ∧
    (evalLC w (isNeqGadget a b invVar eqVar).2 = 0 ↔ evalLC w a = evalLC w b) ∧
    evalLC w (isNeqGadget a b invVar eqVar).2 =
      (if evalLC w a = evalLC w b then 0 else 1) := by
  have hone : w Var.ONE = 1 := hsat.1
  have hout : evalLC w (isNeqGadget a b invVar eqVar).2 = 1 - w eqVar := by
    show evalLC w (LC.sub (LC.fromConst 1) (LC.fromVar eqVar)) = _
    rw [evalLC_sub, evalLC_fromConst w 1 hone, evalLC_fromVar]
  have hite := isZero_output_eq (LC.sub a b) invVar eqVar w hsat
  simp only [evalLC_isEq_diff] at hite
  have h01 : (0 : F) ≠ 1 := PrimeField.zero_ne_one
  rw [hout, hite]
  by_cases hab : evalLC w a = evalLC w b
  · simp only [ite_eq_left hab]
    refine ⟨Or.inl (by grind), ⟨fun h => ?_, fun h => absurd hab h⟩,
      ⟨fun _ => hab, fun _ => by grind⟩, by grind⟩
    exact absurd (show (0 : F) = 1 by grind) h01
  · simp only [ite_eq_right hab]
    refine ⟨Or.inr (by grind), ⟨fun _ => hab, fun _ => by grind⟩,
      ⟨fun h => ?_, fun h => absurd h hab⟩, by grind⟩
    exact absurd (show (0 : F) = 1 by grind) h01

/-- Two satisfying witnesses of `IsNeq` that agree on both operands agree on the output. -/
theorem isNeq_output_unique (a b : LC F) (invVar eqVar : Var) (w₁ w₂ : Witness F)
    (h₁ : Satisfies w₁ (isNeqGadget a b invVar eqVar).1)
    (h₂ : Satisfies w₂ (isNeqGadget a b invVar eqVar).1)
    (ha : evalLC w₁ a = evalLC w₂ a) (hb : evalLC w₁ b = evalLC w₂ b) :
    evalLC w₁ (isNeqGadget a b invVar eqVar).2 =
      evalLC w₂ (isNeqGadget a b invVar eqVar).2 := by
  rw [(isNeq_sound_unique a b invVar eqVar w₁ h₁).2.2.2,
    (isNeq_sound_unique a b invVar eqVar w₂ h₂).2.2.2, ha, hb]

/-- Completeness of `IsNeq` with the Rust witness generator. -/
theorem isNeq_complete (a b : LC F) (invVar eqVar : Var) (w : Witness F)
    (h1 : w Var.ONE = 1) (hInvOne : invVar ≠ Var.ONE) (hEqOne : eqVar ≠ Var.ONE)
    (hne : invVar ≠ eqVar)
    (haInv : ¬ LC.mentions a invVar) (haEq : ¬ LC.mentions a eqVar)
    (hbInv : ¬ LC.mentions b invVar) (hbEq : ¬ LC.mentions b eqVar) :
    let w' := isZeroWitness w (LC.sub a b) invVar eqVar
    Satisfies w' (isNeqGadget a b invVar eqVar).1 ∧
    (∀ v, v ≠ invVar → v ≠ eqVar → w' v = w v) ∧
    evalLC w' (isNeqGadget a b invVar eqVar).2 =
      (if evalLC w a = evalLC w b then 0 else 1) := by
  intro w'
  obtain ⟨hsat, hframe, _⟩ :=
    isEq_complete a b invVar eqVar w h1 hInvOne hEqOne hne haInv haEq hbInv hbEq
  exact ⟨hsat, hframe, (isNeq_sound_unique a b invVar eqVar w' hsat).2.2.2.trans (by
    rw [evalLC_isZeroWitness w (LC.sub a b) a haInv haEq,
      evalLC_isZeroWitness w (LC.sub a b) b hbInv hbEq])⟩

end Achronyme.Gadgets
