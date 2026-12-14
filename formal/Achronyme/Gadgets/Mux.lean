import Achronyme.Gadgets.BoolOps

/-
  Phase 2A.1 — The `Mux` gadget.

  Mirrors `IrInstruction::Mux` (`zkc/src/r1cs_backend/dispatch.rs:74-97`):

      [cond * (1 - cond) = 0]                 -- skipped if proven / already enforced
      selected = multiply_lcs(cond, then - else)
      result   = selected + else

  `multiply_lcs` (`zkc/src/r1cs_gadgets.rs:57-108`) has two non-constant shapes:

  * `direct_linear_mul`: a single constraint `cond * (then - else) = sel` (`muxGadget`);
  * otherwise, every operand with more than one term is first materialized into a fresh
    wire (`materialize_lc`), and the product is taken over the materialized operands
    (`muxGadgetMaterialized`).

  Not modelled: the constant-operand shortcut of `multiply_lcs` (scalar multiplication,
  no constraint).
-/

namespace Achronyme.Gadgets

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-- `IrInstruction::Mux` with `direct_linear_mul`. -/
def muxGadget (enforceCondBool : Bool) (condLC thenLC elseLC : LC F) (selVar : Var) :
    System F × LC F :=
  ((if enforceCondBool then [boolConstraint condLC] else []) ++
    [mulConstraint condLC (LC.sub thenLC elseLC) selVar],
   LC.add (LC.fromVar selVar) elseLC)

/-- The operand clean-up of `multiply_lcs` (`r1cs_gadgets.rs:85-98`): an operand with more
than one term is replaced by a fresh wire constrained to equal it. -/
def matOperand (lc : LC F) (v : Var) : System F × LC F :=
  if lc.length > 1 then ([materializeConstraint lc v], LC.fromVar v) else ([], lc)

/-- `IrInstruction::Mux` through the materializing path of `multiply_lcs`. -/
def muxGadgetMaterialized (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (condMatVar diffMatVar selVar : Var) : System F × LC F :=
  ((if enforceCondBool then [boolConstraint condLC] else []) ++
    (matOperand condLC condMatVar).1 ++
    (matOperand (LC.sub thenLC elseLC) diffMatVar).1 ++
    [mulConstraint (matOperand condLC condMatVar).2
      (matOperand (LC.sub thenLC elseLC) diffMatVar).2 selVar],
   LC.add (LC.fromVar selVar) elseLC)

/-! ### Direct path -/

theorem muxGadget_sat_iff (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (selVar : Var) (w : Witness F) :
    Satisfies w (muxGadget enforceCondBool condLC thenLC elseLC selVar).1 ↔
      w Var.ONE = 1 ∧ (enforceCondBool = true → IsBool (evalLC w condLC)) ∧
      w selVar = evalLC w condLC * (evalLC w thenLC - evalLC w elseLC) := by
  unfold muxGadget
  simp only [sat_append, sat_boolIf, sat_cons, sat_nil, mulConstraint_sat_iff, evalLC_sub]
  grind

/-- The output of either path is `sel + else`. -/
theorem evalLC_mux_out (w : Witness F) (elseLC : LC F) (selVar : Var) :
    evalLC w (LC.add (LC.fromVar selVar) elseLC) = w selVar + evalLC w elseLC := by
  rw [evalLC_add, evalLC_fromVar]

/-- The selection identity `c * (t - e) + e = if c = 1 then t else e` for boolean `c`. -/
theorem mux_select {c t e : F} (hb : IsBool c) :
    c * (t - e) + e = (if c = 1 then t else e) := by
  split
  · next h => rw [h]; grind
  · next h => rw [hb.eq_zero_of_ne_one h]; grind

/-- Soundness of `Mux`: the condition is boolean and the output selects `then` / `else`. -/
theorem mux_sound (enforceCondBool : Bool) (condLC thenLC elseLC : LC F) (selVar : Var)
    (w : Witness F)
    (hsat : Satisfies w (muxGadget enforceCondBool condLC thenLC elseLC selVar).1)
    (hskip : enforceCondBool = false → IsBool (evalLC w condLC)) :
    IsBool (evalLC w condLC) ∧
    evalLC w (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 =
      (if evalLC w condLC = 1 then evalLC w thenLC else evalLC w elseLC) ∧
    (evalLC w condLC = 1 →
      evalLC w (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 = evalLC w thenLC) ∧
    (evalLC w condLC = 0 →
      evalLC w (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 = evalLC w elseLC) := by
  obtain ⟨_, hon, hsel⟩ :=
    (muxGadget_sat_iff enforceCondBool condLC thenLC elseLC selVar w).mp hsat
  have hb : IsBool (evalLC w condLC) := isBool_of_flag hon hskip
  have hout : evalLC w (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 =
      (if evalLC w condLC = 1 then evalLC w thenLC else evalLC w elseLC) := by
    show evalLC w (LC.add (LC.fromVar selVar) elseLC) = _
    rw [evalLC_mux_out, hsel]
    exact mux_select hb
  refine ⟨hb, hout, fun h => ?_, fun h => ?_⟩
  · rw [hout, ite_eq_left h]
  · have hne : evalLC w condLC ≠ 1 := by
      rw [h]
      exact PrimeField.zero_ne_one
    rw [hout, ite_eq_right hne]

/-- No under-constrained output: two satisfying witnesses that agree on the condition and on
both branches produce the same output (booleanity of the condition is not even needed). -/
theorem mux_output_unique (enforceCondBool : Bool) (condLC thenLC elseLC : LC F) (selVar : Var)
    (w₁ w₂ : Witness F)
    (h₁ : Satisfies w₁ (muxGadget enforceCondBool condLC thenLC elseLC selVar).1)
    (h₂ : Satisfies w₂ (muxGadget enforceCondBool condLC thenLC elseLC selVar).1)
    (hc : evalLC w₁ condLC = evalLC w₂ condLC)
    (ht : evalLC w₁ thenLC = evalLC w₂ thenLC)
    (he : evalLC w₁ elseLC = evalLC w₂ elseLC) :
    evalLC w₁ (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 =
      evalLC w₂ (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 := by
  obtain ⟨_, _, hs₁⟩ := (muxGadget_sat_iff enforceCondBool condLC thenLC elseLC selVar w₁).mp h₁
  obtain ⟨_, _, hs₂⟩ := (muxGadget_sat_iff enforceCondBool condLC thenLC elseLC selVar w₂).mp h₂
  show evalLC w₁ (LC.add (LC.fromVar selVar) elseLC) =
    evalLC w₂ (LC.add (LC.fromVar selVar) elseLC)
  rw [evalLC_mux_out, evalLC_mux_out, hs₁, hs₂, hc, ht, he]

/-- Completeness of `Mux`: with a boolean condition and a fresh selector wire, the witness
extended with `sel := cond * (then - else)` (`WitnessOp::Multiply`) satisfies the gadget. -/
theorem mux_complete (enforceCondBool : Bool) (condLC thenLC elseLC : LC F) (selVar : Var)
    (w : Witness F) (h1 : w Var.ONE = 1) (hb : IsBool (evalLC w condLC))
    (hfresh : selVar ≠ Var.ONE)
    (hnc : ¬ LC.mentions condLC selVar) (hnt : ¬ LC.mentions thenLC selVar)
    (hne : ¬ LC.mentions elseLC selVar) :
    let w' := updateWitness w selVar
      (evalLC w condLC * (evalLC w thenLC - evalLC w elseLC))
    Satisfies w' (muxGadget enforceCondBool condLC thenLC elseLC selVar).1 ∧
    (∀ v, v ≠ selVar → w' v = w v) ∧
    evalLC w' (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 =
      (if evalLC w condLC = 1 then evalLC w thenLC else evalLC w elseLC) := by
  intro w'
  have hsel : w' selVar = evalLC w condLC * (evalLC w thenLC - evalLC w elseLC) :=
    updateWitness_self w selVar _
  have hec : evalLC w' condLC = evalLC w condLC := evalLC_updateWitness w condLC selVar _ hnc
  have het : evalLC w' thenLC = evalLC w thenLC := evalLC_updateWitness w thenLC selVar _ hnt
  have hee : evalLC w' elseLC = evalLC w elseLC := evalLC_updateWitness w elseLC selVar _ hne
  refine ⟨?_, fun v hv => updateWitness_of_ne w _ hv, ?_⟩
  · rw [muxGadget_sat_iff, hec, het, hee]
    exact ⟨(updateWitness_of_ne w _ (Ne.symm hfresh)).trans h1, fun _ => hb, hsel⟩
  · show evalLC w' (LC.add (LC.fromVar selVar) elseLC) = _
    rw [evalLC_mux_out, hsel, hee]
    exact mux_select hb

/-- `Mux` over boolean branches yields a boolean (the fact `bool_prop` relies on). -/
theorem mux_preserves_bool (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (selVar : Var) (w : Witness F)
    (hsat : Satisfies w (muxGadget enforceCondBool condLC thenLC elseLC selVar).1)
    (hskip : enforceCondBool = false → IsBool (evalLC w condLC))
    (ht : IsBool (evalLC w thenLC)) (he : IsBool (evalLC w elseLC)) :
    IsBool (evalLC w (muxGadget enforceCondBool condLC thenLC elseLC selVar).2) := by
  rw [(mux_sound enforceCondBool condLC thenLC elseLC selVar w hsat hskip).2.1]
  split
  · exact ht
  · exact he

/-! ### Materialized path -/

/-- The materialization side constraints say that a materialized wire carries the value of
its operand. -/
theorem matOperand_sat_iff (lc : LC F) (v : Var) (w : Witness F) :
    Satisfies w (matOperand lc v).1 ↔
      w Var.ONE = 1 ∧ (lc.length > 1 → w v = evalLC w lc) := by
  unfold matOperand
  split
  · next h =>
    simp only [sat_cons, sat_nil]
    constructor
    · rintro ⟨hc, h1⟩
      exact ⟨h1, fun _ => (materializeConstraint_sat_iff h1).mp hc⟩
    · rintro ⟨h1, hv⟩
      exact ⟨(materializeConstraint_sat_iff h1).mpr (hv h), h1⟩
  · next h =>
    rw [sat_nil]
    exact ⟨fun h1 => ⟨h1, fun hl => absurd hl h⟩, fun h1 => h1.1⟩

/-- Under its side constraints, the cleaned-up operand evaluates like the original one. -/
theorem evalLC_matOperand (lc : LC F) (v : Var) (w : Witness F)
    (hv : lc.length > 1 → w v = evalLC w lc) :
    evalLC w (matOperand lc v).2 = evalLC w lc := by
  unfold matOperand
  split
  · next h =>
    show evalLC w (LC.fromVar v) = _
    rw [evalLC_fromVar, hv h]
  · rfl

/-- Both paths expose the same output linear combination. -/
theorem muxGadgetMaterialized_out (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (condMatVar diffMatVar selVar : Var) :
    (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC condMatVar diffMatVar selVar).2 =
      (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 := rfl

/-- Equivalence of the two paths: the materialized system is the direct system plus the
definitions of the materialized wires. -/
theorem muxGadgetMaterialized_sat_iff (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (condMatVar diffMatVar selVar : Var) (w : Witness F) :
    Satisfies w
      (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).1 ↔
      Satisfies w (muxGadget enforceCondBool condLC thenLC elseLC selVar).1 ∧
      (condLC.length > 1 → w condMatVar = evalLC w condLC) ∧
      ((LC.sub thenLC elseLC).length > 1 →
        w diffMatVar = evalLC w (LC.sub thenLC elseLC)) := by
  rw [muxGadget_sat_iff]
  unfold muxGadgetMaterialized
  simp only [sat_append, sat_boolIf, sat_cons, sat_nil, mulConstraint_sat_iff,
    matOperand_sat_iff]
  constructor
  · rintro ⟨⟨⟨⟨h1, hb⟩, _, hcm⟩, _, hdm⟩, hmul, _⟩
    rw [evalLC_matOperand condLC condMatVar w hcm,
      evalLC_matOperand (LC.sub thenLC elseLC) diffMatVar w hdm, evalLC_sub] at hmul
    exact ⟨⟨h1, hb, hmul⟩, hcm, hdm⟩
  · rintro ⟨⟨h1, hb, hmul⟩, hcm, hdm⟩
    refine ⟨⟨⟨⟨h1, hb⟩, h1, hcm⟩, h1, hdm⟩, ?_, h1⟩
    rw [evalLC_matOperand condLC condMatVar w hcm,
      evalLC_matOperand (LC.sub thenLC elseLC) diffMatVar w hdm, evalLC_sub]
    exact hmul

/-- Soundness of the materialized `Mux`: same guarantees as the direct path. -/
theorem mux_sound_materialized (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (condMatVar diffMatVar selVar : Var) (w : Witness F)
    (hsat : Satisfies w
      (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).1)
    (hskip : enforceCondBool = false → IsBool (evalLC w condLC)) :
    IsBool (evalLC w condLC) ∧
    evalLC w (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).2 =
      (if evalLC w condLC = 1 then evalLC w thenLC else evalLC w elseLC) ∧
    (evalLC w condLC = 1 →
      evalLC w (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).2 = evalLC w thenLC) ∧
    (evalLC w condLC = 0 →
      evalLC w (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).2 = evalLC w elseLC) :=
  mux_sound enforceCondBool condLC thenLC elseLC selVar w
    ((muxGadgetMaterialized_sat_iff enforceCondBool condLC thenLC elseLC
      condMatVar diffMatVar selVar w).mp hsat).1 hskip

/-- Output uniqueness of the materialized `Mux`. -/
theorem mux_output_unique_materialized (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (condMatVar diffMatVar selVar : Var) (w₁ w₂ : Witness F)
    (h₁ : Satisfies w₁
      (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).1)
    (h₂ : Satisfies w₂
      (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).1)
    (hc : evalLC w₁ condLC = evalLC w₂ condLC)
    (ht : evalLC w₁ thenLC = evalLC w₂ thenLC)
    (he : evalLC w₁ elseLC = evalLC w₂ elseLC) :
    evalLC w₁ (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).2 =
      evalLC w₂ (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).2 :=
  mux_output_unique enforceCondBool condLC thenLC elseLC selVar w₁ w₂
    ((muxGadgetMaterialized_sat_iff enforceCondBool condLC thenLC elseLC
      condMatVar diffMatVar selVar w₁).mp h₁).1
    ((muxGadgetMaterialized_sat_iff enforceCondBool condLC thenLC elseLC
      condMatVar diffMatVar selVar w₂).mp h₂).1 hc ht he

/-- Boolean preservation for the materialized `Mux`. -/
theorem mux_preserves_bool_materialized (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (condMatVar diffMatVar selVar : Var) (w : Witness F)
    (hsat : Satisfies w
      (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).1)
    (hskip : enforceCondBool = false → IsBool (evalLC w condLC))
    (ht : IsBool (evalLC w thenLC)) (he : IsBool (evalLC w elseLC)) :
    IsBool (evalLC w (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
      condMatVar diffMatVar selVar).2) :=
  mux_preserves_bool enforceCondBool condLC thenLC elseLC selVar w
    ((muxGadgetMaterialized_sat_iff enforceCondBool condLC thenLC elseLC
      condMatVar diffMatVar selVar w).mp hsat).1 hskip ht he

/-- Completeness of the materialized `Mux`: with a boolean condition and three fresh,
pairwise distinct wires, the witness extended with `condMat := cond`,
`diffMat := then - else` (`WitnessOp::AssignLC`) and `sel := cond * (then - else)`
(`WitnessOp::Multiply`) satisfies the gadget. -/
theorem mux_complete_materialized (enforceCondBool : Bool) (condLC thenLC elseLC : LC F)
    (condMatVar diffMatVar selVar : Var) (w : Witness F)
    (h1 : w Var.ONE = 1) (hb : IsBool (evalLC w condLC))
    (hcmOne : condMatVar ≠ Var.ONE) (hdmOne : diffMatVar ≠ Var.ONE) (hselOne : selVar ≠ Var.ONE)
    (hcd : condMatVar ≠ diffMatVar) (hcs : condMatVar ≠ selVar) (hds : diffMatVar ≠ selVar)
    (hc_cm : ¬ LC.mentions condLC condMatVar) (hc_dm : ¬ LC.mentions condLC diffMatVar)
    (hc_s : ¬ LC.mentions condLC selVar)
    (ht_cm : ¬ LC.mentions thenLC condMatVar) (ht_dm : ¬ LC.mentions thenLC diffMatVar)
    (ht_s : ¬ LC.mentions thenLC selVar)
    (he_cm : ¬ LC.mentions elseLC condMatVar) (he_dm : ¬ LC.mentions elseLC diffMatVar)
    (he_s : ¬ LC.mentions elseLC selVar) :
    let w' := updateWitness
      (updateWitness (updateWitness w condMatVar (evalLC w condLC))
        diffMatVar (evalLC w thenLC - evalLC w elseLC))
      selVar (evalLC w condLC * (evalLC w thenLC - evalLC w elseLC))
    Satisfies w'
      (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).1 ∧
    (∀ v, v ≠ condMatVar → v ≠ diffMatVar → v ≠ selVar → w' v = w v) ∧
    evalLC w' (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).2 =
      (if evalLC w condLC = 1 then evalLC w thenLC else evalLC w elseLC) := by
  intro w'
  have hframe : ∀ lc : LC F, ¬ LC.mentions lc condMatVar → ¬ LC.mentions lc diffMatVar →
      ¬ LC.mentions lc selVar → evalLC w' lc = evalLC w lc := fun lc h₁ h₂ h₃ =>
    (evalLC_updateWitness _ lc selVar _ h₃).trans
      ((evalLC_updateWitness _ lc diffMatVar _ h₂).trans
        (evalLC_updateWitness w lc condMatVar _ h₁))
  have hec := hframe condLC hc_cm hc_dm hc_s
  have het := hframe thenLC ht_cm ht_dm ht_s
  have hee := hframe elseLC he_cm he_dm he_s
  have hsel : w' selVar = evalLC w condLC * (evalLC w thenLC - evalLC w elseLC) :=
    updateWitness_self _ selVar _
  have hdm : w' diffMatVar = evalLC w thenLC - evalLC w elseLC :=
    (updateWitness_of_ne _ _ hds).trans (updateWitness_self _ diffMatVar _)
  have hcm : w' condMatVar = evalLC w condLC :=
    (updateWitness_of_ne _ _ hcs).trans
      ((updateWitness_of_ne _ _ hcd).trans (updateWitness_self w condMatVar _))
  have h1' : w' Var.ONE = 1 :=
    (updateWitness_of_ne _ _ (Ne.symm hselOne)).trans
      ((updateWitness_of_ne _ _ (Ne.symm hdmOne)).trans
        ((updateWitness_of_ne w _ (Ne.symm hcmOne)).trans h1))
  refine ⟨?_, fun v hv₁ hv₂ hv₃ =>
    (updateWitness_of_ne _ _ hv₃).trans
      ((updateWitness_of_ne _ _ hv₂).trans (updateWitness_of_ne w _ hv₁)), ?_⟩
  · rw [muxGadgetMaterialized_sat_iff, muxGadget_sat_iff, evalLC_sub, hec, het, hee]
    exact ⟨⟨h1', fun _ => hb, hsel⟩, fun _ => hcm, fun _ => hdm⟩
  · show evalLC w' (LC.add (LC.fromVar selVar) elseLC) = _
    rw [evalLC_mux_out, hsel, hee]
    exact mux_select hb

end Achronyme.Gadgets
