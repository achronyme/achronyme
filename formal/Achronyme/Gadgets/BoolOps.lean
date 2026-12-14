import Achronyme.R1CS.Core
import Achronyme.R1CS.Substitution

/-
  Phase 2A.1 — Boolean gadgets and field division of the `zkc` R1CS backend.

  Mirrors the constraints emitted by `zkc/src/r1cs_backend/dispatch.rs`
  (`Not` / `And` / `Or` at lines 151-207, `Assert` at lines 333-350) and
  `zkc/src/r1cs_gadgets.rs` (`materialize_lc` 28-40, `multiply_lcs` 85-108 in its
  `direct_linear_mul` shape, `divide_lcs` 127-139).

  Each gadget takes a flag saying whether the boolean-enforcement constraint
  `x * (1 - x) = 0` is emitted. The Rust compiler skips it when the operand is in
  `proven_boolean` or already in `bool_enforced`; the theorems below show that the
  skip is safe exactly under the side condition `IsBool (evalLC w x)`.

  Not modelled here: the constant-folding shortcuts of `multiply_lcs` / `divide_lcs`
  (a constant operand yields a scaled LC and no constraint at all).
-/

namespace Achronyme.Gadgets

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-- A field element is boolean: it is `0` or `1`. -/
def IsBool (x : F) : Prop := x = 0 ∨ x = 1

/-- Boolean enforcement `lc * (1 - lc) = 0`. -/
def boolConstraint (lc : LC F) : Constraint F :=
  ⟨lc, LC.sub (LC.fromConst 1) lc, LC.zero⟩

/-- `materialize_lc`: `enforce_equal(lc, v)` for a fresh wire `v`. -/
def materializeConstraint (lc : LC F) (v : Var) : Constraint F :=
  Constraint.eq lc (LC.fromVar v)

/-- `cs.mul_lc(a, b)`: `a * b = out`. -/
def mulConstraint (a b : LC F) (out : Var) : Constraint F :=
  ⟨a, b, LC.fromVar out⟩

/-- `cs.inv_lc(x)`: `x * xInv = 1`. -/
def invConstraint (x : LC F) (xInv : Var) : Constraint F :=
  ⟨x, LC.fromVar xInv, LC.fromConst 1⟩

/-- `IrInstruction::Not`: optional boolean enforcement, output `1 - op`. -/
def notGadget (enforceBool : Bool) (op : LC F) : System F × LC F :=
  ((if enforceBool then [boolConstraint op] else []), LC.sub (LC.fromConst 1) op)

/-- `IrInstruction::And`: optional boolean enforcements, output `lhs * rhs`. -/
def andGadget (enforceLhs enforceRhs : Bool) (lhs rhs : LC F) (outVar : Var) :
    System F × LC F :=
  ((if enforceLhs then [boolConstraint lhs] else []) ++
    (if enforceRhs then [boolConstraint rhs] else []) ++
    [mulConstraint lhs rhs outVar],
   LC.fromVar outVar)

/-- `IrInstruction::Or`: optional boolean enforcements, output `lhs + rhs - lhs * rhs`. -/
def orGadget (enforceLhs enforceRhs : Bool) (lhs rhs : LC F) (prodVar : Var) :
    System F × LC F :=
  ((if enforceLhs then [boolConstraint lhs] else []) ++
    (if enforceRhs then [boolConstraint rhs] else []) ++
    [mulConstraint lhs rhs prodVar],
   LC.sub (LC.add lhs rhs) (LC.fromVar prodVar))

/-- `IrInstruction::Assert`: optional boolean enforcement, then `enforce_equal(op, 1)`. -/
def assertGadget (enforceBool : Bool) (op : LC F) : System F :=
  (if enforceBool then [boolConstraint op] else []) ++
    [Constraint.eq op (LC.fromConst 1)]

/-- `divide_lcs` (non-constant denominator): `den * denInv = 1`, `num * denInv = out`. -/
def divideGadget (num den : LC F) (denInv outVar : Var) : System F :=
  [invConstraint den denInv, mulConstraint num (LC.fromVar denInv) outVar]

/-! ### Boolean values -/

theorem isBool_zero : IsBool (0 : F) := Or.inl rfl

theorem isBool_one : IsBool (1 : F) := Or.inr rfl

theorem isBool_iff_mul (x : F) : IsBool x ↔ x * (1 - x) = 0 :=
  (PrimeField.bool_mul_sub_eq_zero x).symm

theorem isBool_one_sub {x : F} (h : IsBool x) : IsBool (1 - x) := by
  rcases h with h | h
  · exact Or.inr (by rw [h]; grind)
  · exact Or.inl (by rw [h]; grind)

theorem isBool_mul {x y : F} (hx : IsBool x) (hy : IsBool y) : IsBool (x * y) := by
  rcases hx with hx | hx
  · exact Or.inl (by rw [hx]; grind)
  · rcases hy with hy | hy
    · exact Or.inl (by rw [hy]; grind)
    · exact Or.inr (by rw [hx, hy]; grind)

theorem isBool_or {x y : F} (hx : IsBool x) (hy : IsBool y) : IsBool (x + y - x * y) := by
  rcases hx with hx | hx
  · rcases hy with hy | hy
    · exact Or.inl (by rw [hx, hy]; grind)
    · exact Or.inr (by rw [hx, hy]; grind)
  · exact Or.inr (by rw [hx]; grind)

/-- A boolean other than `1` is `0`. -/
theorem IsBool.eq_zero_of_ne_one {x : F} (h : IsBool x) (h1 : x ≠ 1) : x = 0 := by
  rcases h with h | h
  · exact h
  · exact absurd h h1

/-! ### Satisfaction of structured systems -/

theorem sat_nil (w : Witness F) : Satisfies w ([] : System F) ↔ w Var.ONE = 1 := by
  unfold Satisfies
  constructor
  · rintro ⟨h1, _⟩
    exact h1
  · intro h1
    exact ⟨h1, fun c hc => by cases hc⟩

theorem sat_cons (w : Witness F) (c : Constraint F) (sys : System F) :
    Satisfies w (c :: sys) ↔ SatisfiesConstraint w c ∧ Satisfies w sys := by
  unfold Satisfies
  constructor
  · rintro ⟨h1, h⟩
    exact ⟨h c List.mem_cons_self, h1, fun d hd => h d (List.mem_cons_of_mem _ hd)⟩
  · rintro ⟨hc, h1, h⟩
    refine ⟨h1, fun d hd => ?_⟩
    cases List.mem_cons.mp hd with
    | inl e => rw [e]; exact hc
    | inr e => exact h d e

theorem sat_append (w : Witness F) (s₁ s₂ : System F) :
    Satisfies w (s₁ ++ s₂) ↔ Satisfies w s₁ ∧ Satisfies w s₂ := by
  induction s₁ with
  | nil =>
    rw [List.nil_append, sat_nil]
    exact ⟨fun h => ⟨h.1, h⟩, fun h => h.2⟩
  | cons c rest ih =>
    rw [List.cons_append, sat_cons, sat_cons, ih]
    exact ⟨fun ⟨a, b, c⟩ => ⟨⟨a, b⟩, c⟩, fun ⟨⟨a, b⟩, c⟩ => ⟨a, b, c⟩⟩

/-- Overwriting a wire the linear combination does not mention leaves its value unchanged. -/
theorem evalLC_updateWitness (w : Witness F) (lc : LC F) (v : Var) (val : F)
    (h : ¬ LC.mentions lc v) : evalLC (updateWitness w v val) lc = evalLC w lc :=
  evalLC_congr _ _ lc (fun _ hu => updateWitness_of_ne w val (fun e => h (e ▸ hu)))

/-- A wire mentioned by neither operand is not mentioned by their difference. -/
theorem not_mentions_sub {a b : LC F} {v : Var} (ha : ¬ LC.mentions a v)
    (hb : ¬ LC.mentions b v) : ¬ LC.mentions (LC.sub a b) v := by
  intro h
  rcases (LC.mentions_append _ _ _).mp h with h | ⟨c, hc⟩
  · exact ha h
  · unfold LC.neg at hc
    obtain ⟨⟨u, d⟩, hmem, heq⟩ := List.mem_map.mp hc
    cases heq
    exact hb ⟨d, hmem⟩

/-! ### The primitive constraints -/

theorem boolConstraint_sat_iff {w : Witness F} {lc : LC F} (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (boolConstraint lc) ↔ IsBool (evalLC w lc) := by
  unfold SatisfiesConstraint boolConstraint
  simp only [evalLC_sub, evalLC_fromConst w 1 h1, evalLC_zero]
  exact (isBool_iff_mul _).symm

theorem materializeConstraint_sat_iff {w : Witness F} {lc : LC F} {v : Var}
    (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (materializeConstraint lc v) ↔ w v = evalLC w lc := by
  unfold materializeConstraint
  rw [satisfiesConstraint_eq_iff w _ _ h1, evalLC_fromVar]
  exact eq_comm

theorem mulConstraint_sat_iff {w : Witness F} {a b : LC F} {out : Var} :
    SatisfiesConstraint w (mulConstraint a b out) ↔ w out = evalLC w a * evalLC w b := by
  unfold SatisfiesConstraint mulConstraint
  simp only [evalLC_fromVar]
  exact eq_comm

theorem invConstraint_sat_iff {w : Witness F} {x : LC F} {xInv : Var} (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (invConstraint x xInv) ↔ evalLC w x * w xInv = 1 := by
  unfold SatisfiesConstraint invConstraint
  simp only [evalLC_fromVar, evalLC_fromConst w 1 h1]

/-- The optional boolean-enforcement prefix shared by `Not`/`And`/`Or`/`Assert`/`Mux`. -/
theorem sat_boolIf (w : Witness F) (e : Bool) (lc : LC F) :
    Satisfies w (if e then [boolConstraint lc] else []) ↔
      w Var.ONE = 1 ∧ (e = true → IsBool (evalLC w lc)) := by
  cases e with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, sat_nil, false_imp_iff, and_true]
  | true =>
    simp only [↓reduceIte, sat_cons, sat_nil, true_imp_iff]
    constructor
    · rintro ⟨hc, h1⟩
      exact ⟨h1, (boolConstraint_sat_iff h1).mp hc⟩
    · rintro ⟨h1, hb⟩
      exact ⟨(boolConstraint_sat_iff h1).mpr hb, h1⟩

/-- Booleanity is available either from the emitted constraint or from the side condition
(`proven_boolean` / `bool_enforced`) that justified skipping it. -/
theorem isBool_of_flag {e : Bool} {x : F} (hon : e = true → IsBool x)
    (hoff : e = false → IsBool x) : IsBool x := by
  cases e with
  | false => exact hoff rfl
  | true => exact hon rfl

/-! ### `Not` -/

theorem notGadget_sat_iff (enforceBool : Bool) (op : LC F) (w : Witness F) :
    Satisfies w (notGadget enforceBool op).1 ↔
      w Var.ONE = 1 ∧ (enforceBool = true → IsBool (evalLC w op)) :=
  sat_boolIf w enforceBool op

/-- Soundness and output uniqueness of `Not`: the output is the boolean negation of the
operand. When the enforcement is skipped, booleanity of the operand is the side condition. -/
theorem notGadget_sound_unique (enforceBool : Bool) (op : LC F) (w : Witness F)
    (hsat : Satisfies w (notGadget enforceBool op).1)
    (hskip : enforceBool = false → IsBool (evalLC w op)) :
    IsBool (evalLC w op) ∧
    IsBool (evalLC w (notGadget enforceBool op).2) ∧
    evalLC w (notGadget enforceBool op).2 = 1 - evalLC w op ∧
    evalLC w (notGadget enforceBool op).2 = (if evalLC w op = 1 then 0 else 1) := by
  obtain ⟨h1, hon⟩ := (notGadget_sat_iff enforceBool op w).mp hsat
  have hb : IsBool (evalLC w op) := isBool_of_flag hon hskip
  have hout : evalLC w (notGadget enforceBool op).2 = 1 - evalLC w op := by
    show evalLC w (LC.sub (LC.fromConst 1) op) = _
    rw [evalLC_sub, evalLC_fromConst w 1 h1]
  refine ⟨hb, ?_, hout, ?_⟩
  · rw [hout]
    exact isBool_one_sub hb
  · rw [hout]
    split
    · next h => rw [h]; grind
    · next h => rw [hb.eq_zero_of_ne_one h]; grind

/-- Completeness of `Not`: any witness with a boolean operand satisfies the gadget
(no fresh wire is allocated). -/
theorem notGadget_complete (enforceBool : Bool) (op : LC F) (w : Witness F)
    (h1 : w Var.ONE = 1) (hb : IsBool (evalLC w op)) :
    Satisfies w (notGadget enforceBool op).1 :=
  (notGadget_sat_iff enforceBool op w).mpr ⟨h1, fun _ => hb⟩

/-! ### `And` -/

theorem andGadget_sat_iff (enforceLhs enforceRhs : Bool) (lhs rhs : LC F) (outVar : Var)
    (w : Witness F) :
    Satisfies w (andGadget enforceLhs enforceRhs lhs rhs outVar).1 ↔
      w Var.ONE = 1 ∧ (enforceLhs = true → IsBool (evalLC w lhs)) ∧
      (enforceRhs = true → IsBool (evalLC w rhs)) ∧
      w outVar = evalLC w lhs * evalLC w rhs := by
  unfold andGadget
  simp only [sat_append, sat_boolIf, sat_cons, sat_nil, mulConstraint_sat_iff]
  grind

/-- Soundness and output uniqueness of `And`. -/
theorem andGadget_sound_unique (enforceLhs enforceRhs : Bool) (lhs rhs : LC F) (outVar : Var)
    (w : Witness F)
    (hsat : Satisfies w (andGadget enforceLhs enforceRhs lhs rhs outVar).1)
    (hskipL : enforceLhs = false → IsBool (evalLC w lhs))
    (hskipR : enforceRhs = false → IsBool (evalLC w rhs)) :
    IsBool (evalLC w lhs) ∧ IsBool (evalLC w rhs) ∧
    IsBool (evalLC w (andGadget enforceLhs enforceRhs lhs rhs outVar).2) ∧
    evalLC w (andGadget enforceLhs enforceRhs lhs rhs outVar).2 =
      evalLC w lhs * evalLC w rhs ∧
    evalLC w (andGadget enforceLhs enforceRhs lhs rhs outVar).2 =
      (if evalLC w lhs = 1 ∧ evalLC w rhs = 1 then 1 else 0) := by
  obtain ⟨_, honL, honR, hmul⟩ :=
    (andGadget_sat_iff enforceLhs enforceRhs lhs rhs outVar w).mp hsat
  have hl : IsBool (evalLC w lhs) := isBool_of_flag honL hskipL
  have hr : IsBool (evalLC w rhs) := isBool_of_flag honR hskipR
  have hout : evalLC w (andGadget enforceLhs enforceRhs lhs rhs outVar).2 =
      evalLC w lhs * evalLC w rhs := by
    show evalLC w (LC.fromVar outVar) = _
    rw [evalLC_fromVar, hmul]
  refine ⟨hl, hr, ?_, hout, ?_⟩
  · rw [hout]
    exact isBool_mul hl hr
  · rw [hout]
    split
    · next h => rw [h.1, h.2]; grind
    · next h =>
      by_cases hl1 : evalLC w lhs = 1
      · have hr1 : evalLC w rhs ≠ 1 := fun e => h ⟨hl1, e⟩
        rw [hr.eq_zero_of_ne_one hr1]
        grind
      · rw [hl.eq_zero_of_ne_one hl1]
        grind

/-- Completeness of `And`: with boolean operands and a fresh product wire, the witness
extended with `out := lhs * rhs` (`WitnessOp::Multiply`) satisfies the gadget. -/
theorem andGadget_complete (enforceLhs enforceRhs : Bool) (lhs rhs : LC F) (outVar : Var)
    (w : Witness F) (h1 : w Var.ONE = 1)
    (hl : IsBool (evalLC w lhs)) (hr : IsBool (evalLC w rhs))
    (hfresh : outVar ≠ Var.ONE)
    (hnl : ¬ LC.mentions lhs outVar) (hnr : ¬ LC.mentions rhs outVar) :
    let w' := updateWitness w outVar (evalLC w lhs * evalLC w rhs)
    Satisfies w' (andGadget enforceLhs enforceRhs lhs rhs outVar).1 ∧
    (∀ v, v ≠ outVar → w' v = w v) ∧
    evalLC w' (andGadget enforceLhs enforceRhs lhs rhs outVar).2 =
      evalLC w lhs * evalLC w rhs := by
  intro w'
  have hout : w' outVar = evalLC w lhs * evalLC w rhs := updateWitness_self w outVar _
  have hel : evalLC w' lhs = evalLC w lhs := evalLC_updateWitness w lhs outVar _ hnl
  have her : evalLC w' rhs = evalLC w rhs := evalLC_updateWitness w rhs outVar _ hnr
  refine ⟨?_, fun v hv => updateWitness_of_ne w _ hv, ?_⟩
  · rw [andGadget_sat_iff, hel, her]
    exact ⟨(updateWitness_of_ne w _ (Ne.symm hfresh)).trans h1, fun _ => hl, fun _ => hr, hout⟩
  · show evalLC w' (LC.fromVar outVar) = _
    rw [evalLC_fromVar, hout]

/-! ### `Or` -/

theorem orGadget_sat_iff (enforceLhs enforceRhs : Bool) (lhs rhs : LC F) (prodVar : Var)
    (w : Witness F) :
    Satisfies w (orGadget enforceLhs enforceRhs lhs rhs prodVar).1 ↔
      w Var.ONE = 1 ∧ (enforceLhs = true → IsBool (evalLC w lhs)) ∧
      (enforceRhs = true → IsBool (evalLC w rhs)) ∧
      w prodVar = evalLC w lhs * evalLC w rhs :=
  andGadget_sat_iff enforceLhs enforceRhs lhs rhs prodVar w

/-- Soundness and output uniqueness of `Or`. -/
theorem orGadget_sound_unique (enforceLhs enforceRhs : Bool) (lhs rhs : LC F) (prodVar : Var)
    (w : Witness F)
    (hsat : Satisfies w (orGadget enforceLhs enforceRhs lhs rhs prodVar).1)
    (hskipL : enforceLhs = false → IsBool (evalLC w lhs))
    (hskipR : enforceRhs = false → IsBool (evalLC w rhs)) :
    IsBool (evalLC w lhs) ∧ IsBool (evalLC w rhs) ∧
    IsBool (evalLC w (orGadget enforceLhs enforceRhs lhs rhs prodVar).2) ∧
    evalLC w (orGadget enforceLhs enforceRhs lhs rhs prodVar).2 =
      evalLC w lhs + evalLC w rhs - evalLC w lhs * evalLC w rhs ∧
    evalLC w (orGadget enforceLhs enforceRhs lhs rhs prodVar).2 =
      (if evalLC w lhs = 1 ∨ evalLC w rhs = 1 then 1 else 0) := by
  obtain ⟨_, honL, honR, hmul⟩ :=
    (orGadget_sat_iff enforceLhs enforceRhs lhs rhs prodVar w).mp hsat
  have hl : IsBool (evalLC w lhs) := isBool_of_flag honL hskipL
  have hr : IsBool (evalLC w rhs) := isBool_of_flag honR hskipR
  have hout : evalLC w (orGadget enforceLhs enforceRhs lhs rhs prodVar).2 =
      evalLC w lhs + evalLC w rhs - evalLC w lhs * evalLC w rhs := by
    show evalLC w (LC.sub (LC.add lhs rhs) (LC.fromVar prodVar)) = _
    rw [evalLC_sub, evalLC_add, evalLC_fromVar, hmul]
  refine ⟨hl, hr, ?_, hout, ?_⟩
  · rw [hout]
    exact isBool_or hl hr
  · rw [hout]
    split
    · next h =>
      rcases h with h | h
      · rw [h]; grind
      · rw [h]; grind
    · next h =>
      rw [hl.eq_zero_of_ne_one (fun e => h (Or.inl e)),
        hr.eq_zero_of_ne_one (fun e => h (Or.inr e))]
      grind

/-- Completeness of `Or`: with boolean operands and a fresh product wire, the witness
extended with `prod := lhs * rhs` satisfies the gadget. -/
theorem orGadget_complete (enforceLhs enforceRhs : Bool) (lhs rhs : LC F) (prodVar : Var)
    (w : Witness F) (h1 : w Var.ONE = 1)
    (hl : IsBool (evalLC w lhs)) (hr : IsBool (evalLC w rhs))
    (hfresh : prodVar ≠ Var.ONE)
    (hnl : ¬ LC.mentions lhs prodVar) (hnr : ¬ LC.mentions rhs prodVar) :
    let w' := updateWitness w prodVar (evalLC w lhs * evalLC w rhs)
    Satisfies w' (orGadget enforceLhs enforceRhs lhs rhs prodVar).1 ∧
    (∀ v, v ≠ prodVar → w' v = w v) ∧
    evalLC w' (orGadget enforceLhs enforceRhs lhs rhs prodVar).2 =
      evalLC w lhs + evalLC w rhs - evalLC w lhs * evalLC w rhs := by
  intro w'
  have hout : w' prodVar = evalLC w lhs * evalLC w rhs := updateWitness_self w prodVar _
  have hel : evalLC w' lhs = evalLC w lhs := evalLC_updateWitness w lhs prodVar _ hnl
  have her : evalLC w' rhs = evalLC w rhs := evalLC_updateWitness w rhs prodVar _ hnr
  refine ⟨?_, fun v hv => updateWitness_of_ne w _ hv, ?_⟩
  · rw [orGadget_sat_iff, hel, her]
    exact ⟨(updateWitness_of_ne w _ (Ne.symm hfresh)).trans h1, fun _ => hl, fun _ => hr, hout⟩
  · show evalLC w' (LC.sub (LC.add lhs rhs) (LC.fromVar prodVar)) = _
    rw [evalLC_sub, evalLC_add, evalLC_fromVar, hout, hel, her]

/-! ### `Assert` -/

/-- `Assert` accepts exactly the witnesses whose operand evaluates to `1`, whether or not
the boolean enforcement is emitted. -/
theorem assertGadget_sound_iff (enforceBool : Bool) (op : LC F) (w : Witness F) :
    Satisfies w (assertGadget enforceBool op) ↔ w Var.ONE = 1 ∧ evalLC w op = 1 := by
  unfold assertGadget
  simp only [sat_append, sat_boolIf, sat_cons, sat_nil]
  constructor
  · rintro ⟨⟨h1, _⟩, hc, _⟩
    rw [satisfiesConstraint_eq_iff w _ _ h1, evalLC_fromConst w 1 h1] at hc
    exact ⟨h1, hc⟩
  · rintro ⟨h1, hop⟩
    refine ⟨⟨h1, fun _ => Or.inr hop⟩, ?_, h1⟩
    rw [satisfiesConstraint_eq_iff w _ _ h1, evalLC_fromConst w 1 h1]
    exact hop

/-- The boolean enforcement inside `Assert` is redundant: both variants have the same
solution set. -/
theorem assertGadget_enforce_irrelevant (op : LC F) (w : Witness F) :
    Satisfies w (assertGadget true op) ↔ Satisfies w (assertGadget false op) := by
  rw [assertGadget_sound_iff, assertGadget_sound_iff]

/-! ### Field division -/

/-- Soundness and output uniqueness of `divide_lcs`: the denominator is non-zero, the
auxiliary wire is its inverse and the output is the quotient. -/
theorem divideGadget_sound_unique (num den : LC F) (denInv outVar : Var) (w : Witness F)
    (hsat : Satisfies w (divideGadget num den denInv outVar)) :
    evalLC w den ≠ 0 ∧ w denInv = (evalLC w den)⁻¹ ∧
    w outVar = evalLC w num * (evalLC w den)⁻¹ := by
  unfold divideGadget at hsat
  simp only [sat_cons, sat_nil] at hsat
  obtain ⟨hinv, hmul, h1⟩ := hsat
  rw [invConstraint_sat_iff h1] at hinv
  rw [mulConstraint_sat_iff, evalLC_fromVar] at hmul
  have hd : evalLC w den ≠ 0 := by
    intro h0
    rw [h0, PrimeField.zero_mul] at hinv
    exact PrimeField.zero_ne_one hinv
  have hi : w denInv = (evalLC w den)⁻¹ := by
    have h := PrimeField.inv_mul_cancel_left hd (w denInv)
    rw [hinv, PrimeField.mul_one] at h
    exact h.symm
  exact ⟨hd, hi, by rw [hmul, hi]⟩

/-- Completeness of `divide_lcs`: for a non-zero denominator and fresh distinct wires, the
witness extended with `denInv := den⁻¹`, `out := num * den⁻¹` satisfies the gadget. -/
theorem divideGadget_complete (num den : LC F) (denInv outVar : Var) (w : Witness F)
    (h1 : w Var.ONE = 1) (hd : evalLC w den ≠ 0)
    (hInvOne : denInv ≠ Var.ONE) (hOutOne : outVar ≠ Var.ONE) (hne : denInv ≠ outVar)
    (hnumInv : ¬ LC.mentions num denInv) (hnumOut : ¬ LC.mentions num outVar)
    (hdenInv : ¬ LC.mentions den denInv) (hdenOut : ¬ LC.mentions den outVar) :
    let w' := updateWitness (updateWitness w denInv (evalLC w den)⁻¹) outVar
      (evalLC w num * (evalLC w den)⁻¹)
    Satisfies w' (divideGadget num den denInv outVar) ∧
    (∀ v, v ≠ denInv → v ≠ outVar → w' v = w v) ∧
    w' outVar = evalLC w num * (evalLC w den)⁻¹ := by
  intro w'
  have hout : w' outVar = evalLC w num * (evalLC w den)⁻¹ := updateWitness_self _ outVar _
  have hinv : w' denInv = (evalLC w den)⁻¹ :=
    (updateWitness_of_ne _ _ hne).trans (updateWitness_self w denInv _)
  have h1' : w' Var.ONE = 1 :=
    (updateWitness_of_ne _ _ (Ne.symm hOutOne)).trans
      ((updateWitness_of_ne w _ (Ne.symm hInvOne)).trans h1)
  have hen : evalLC w' num = evalLC w num :=
    (evalLC_updateWitness _ num outVar _ hnumOut).trans
      (evalLC_updateWitness w num denInv _ hnumInv)
  have hed : evalLC w' den = evalLC w den :=
    (evalLC_updateWitness _ den outVar _ hdenOut).trans
      (evalLC_updateWitness w den denInv _ hdenInv)
  refine ⟨?_, fun v hv hv' =>
    (updateWitness_of_ne _ _ hv').trans (updateWitness_of_ne w _ hv), hout⟩
  unfold divideGadget
  simp only [sat_cons, sat_nil]
  refine ⟨?_, ?_, h1'⟩
  · rw [invConstraint_sat_iff h1', hed, hinv]
    exact PrimeField.mul_inv_cancel _ hd
  · rw [mulConstraint_sat_iff, evalLC_fromVar, hen, hinv, hout]

end Achronyme.Gadgets
