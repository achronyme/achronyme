import Achronyme.Field.PrimeField
import Achronyme.Field.GrindRing

/-
  Phase 1A.2a — R1CS core model.

  Mirrors `constraints/src/r1cs/linear_combination.rs` and `r1cs/system.rs`:
  sparse linear combinations as lists of `(variable, coefficient)` terms,
  constraints `A * B = C`, witness satisfaction and equisatisfiability
  (up to agreement on the constant-one wire and the public inputs).
-/

namespace Achronyme.R1CS

open Achronyme.Field

/-- A wire index (`Variable(pub usize)` in Rust). -/
abbrev Var := Nat

/-- The constant-one wire (`Variable::ONE`, index 0). -/
def Var.ONE : Var := 0

/-- Sparse linear combination: `Σ coeffᵢ * varᵢ` (`LinearCombination<F>::terms`). -/
abbrev LC (F : Type) := List (Var × F)

/-- An R1CS constraint `A * B = C`. -/
structure Constraint (F : Type) where
  a : LC F
  b : LC F
  c : LC F

/-- A constraint system: the list of its constraints. -/
abbrev System (F : Type) := List (Constraint F)

/-- A (total) witness assignment. -/
abbrev Witness (F : Type) := Var → F

section Structural

variable {F : Type}

/-- `LinearCombination::zero`. -/
def LC.zero : LC F := []

/-- `impl Add`: term-list concatenation (no canonicalization). -/
def LC.add (a b : LC F) : LC F := a ++ b

/-- `v` occurs (with some coefficient) in `lc`. -/
def LC.mentions (lc : LC F) (v : Var) : Prop := ∃ c, (v, c) ∈ lc

/-- Computable version of `LC.mentions`. -/
def LC.mentionsBool (lc : LC F) (v : Var) : Bool := lc.any (fun t => t.1 == v)

/-- `v` occurs in one of the three linear combinations of the constraint. -/
def Constraint.mentions (con : Constraint F) (v : Var) : Prop :=
  LC.mentions con.a v ∨ LC.mentions con.b v ∨ LC.mentions con.c v

/-- Two witnesses agree on the constant-one wire and the public inputs `1..=numPub`. -/
def PublicAgreement (numPub : Nat) (w₁ w₂ : Witness F) : Prop :=
  ∀ v, v ≤ numPub → w₁ v = w₂ v

theorem LC.mentionsBool_iff (lc : LC F) (v : Var) :
    LC.mentionsBool lc v = true ↔ LC.mentions lc v := by
  unfold LC.mentionsBool LC.mentions
  rw [List.any_eq_true]
  constructor
  · rintro ⟨⟨v', c⟩, hmem, hv⟩
    have : v' = v := by simpa using hv
    subst this
    exact ⟨c, hmem⟩
  · rintro ⟨c, hmem⟩
    exact ⟨(v, c), hmem, by simp⟩

instance (lc : LC F) (v : Var) : Decidable (LC.mentions lc v) :=
  decidable_of_iff _ (LC.mentionsBool_iff lc v)

theorem LC.mentions_nil (v : Var) : ¬ LC.mentions ([] : LC F) v := by
  rintro ⟨c, h⟩
  cases h

theorem LC.mentions_cons (t : Var × F) (lc : LC F) (v : Var) :
    LC.mentions (t :: lc) v ↔ t.1 = v ∨ LC.mentions lc v := by
  obtain ⟨v', c'⟩ := t
  unfold LC.mentions
  constructor
  · rintro ⟨c, h⟩
    cases List.mem_cons.mp h with
    | inl h => exact Or.inl (by cases h; rfl)
    | inr h => exact Or.inr ⟨c, h⟩
  · rintro (h | ⟨c, h⟩)
    · exact ⟨c', by cases h; exact List.mem_cons_self⟩
    · exact ⟨c, List.mem_cons_of_mem _ h⟩

theorem LC.mentions_append (a b : LC F) (v : Var) :
    LC.mentions (a ++ b) v ↔ LC.mentions a v ∨ LC.mentions b v := by
  unfold LC.mentions
  constructor
  · rintro ⟨c, h⟩
    cases List.mem_append.mp h with
    | inl h => exact Or.inl ⟨c, h⟩
    | inr h => exact Or.inr ⟨c, h⟩
  · rintro (⟨c, h⟩ | ⟨c, h⟩)
    · exact ⟨c, List.mem_append_left _ h⟩
    · exact ⟨c, List.mem_append_right _ h⟩

theorem PublicAgreement.refl (numPub : Nat) (w : Witness F) : PublicAgreement numPub w w :=
  fun _ _ => rfl

theorem PublicAgreement.symm {numPub : Nat} {w₁ w₂ : Witness F}
    (h : PublicAgreement numPub w₁ w₂) : PublicAgreement numPub w₂ w₁ :=
  fun v hv => (h v hv).symm

theorem PublicAgreement.trans {numPub : Nat} {w₁ w₂ w₃ : Witness F}
    (h₁ : PublicAgreement numPub w₁ w₂) (h₂ : PublicAgreement numPub w₂ w₃) :
    PublicAgreement numPub w₁ w₃ :=
  fun v hv => (h₁ v hv).trans (h₂ v hv)

end Structural

variable {F : Type} [PrimeField F]

/-- `LinearCombination::from_variable`. -/
def LC.fromVar (v : Var) : LC F := [(v, 1)]

/-- `LinearCombination::from_constant` (the zero constant is the empty LC). -/
def LC.fromConst (c : F) : LC F := if c = 0 then [] else [(Var.ONE, c)]

/-- `impl Mul<FieldElement>`: scale every coefficient. -/
def LC.scale (a : LC F) (s : F) : LC F := a.map (fun (v, c) => (v, c * s))

/-- Negate every coefficient. -/
def LC.neg (a : LC F) : LC F := a.map (fun (v, c) => (v, -c))

/-- `impl Sub`: append the negated terms of `b`. -/
def LC.sub (a b : LC F) : LC F := a ++ LC.neg b

/-- `cs.enforce_equal(x, y)`, i.e. `x * 1 = y`. -/
def Constraint.eq (x y : LC F) : Constraint F := ⟨x, LC.fromVar Var.ONE, y⟩

/-- `LinearCombination::evaluate` over a total witness. -/
def evalLC (w : Witness F) : LC F → F
  | [] => 0
  | (v, c) :: rest => c * w v + evalLC w rest

/-- The witness satisfies `A * B = C`. -/
def SatisfiesConstraint (w : Witness F) (c : Constraint F) : Prop :=
  evalLC w c.a * evalLC w c.b = evalLC w c.c

/-- The witness assigns `1` to the constant wire and satisfies every constraint. -/
def Satisfies (w : Witness F) (sys : System F) : Prop :=
  w Var.ONE = 1 ∧ ∀ c ∈ sys, SatisfiesConstraint w c

/-- Both systems accept the same public inputs (each satisfying witness of one can be
matched by a satisfying witness of the other that agrees on the public wires). -/
def Equisatisfiable (numPub : Nat) (s₁ s₂ : System F) : Prop :=
  (∀ w₁, Satisfies w₁ s₁ → ∃ w₂, Satisfies w₂ s₂ ∧ PublicAgreement numPub w₁ w₂) ∧
  (∀ w₂, Satisfies w₂ s₂ → ∃ w₁, Satisfies w₁ s₁ ∧ PublicAgreement numPub w₁ w₂)

/-! ### Algebra of `evalLC` -/

@[simp] theorem evalLC_nil (w : Witness F) : evalLC w ([] : LC F) = 0 := rfl

@[simp] theorem evalLC_cons (w : Witness F) (v : Var) (c : F) (rest : LC F) :
    evalLC w ((v, c) :: rest) = c * w v + evalLC w rest := rfl

theorem evalLC_zero (w : Witness F) : evalLC w (LC.zero : LC F) = 0 := rfl

theorem evalLC_fromVar (w : Witness F) (v : Var) : evalLC w (LC.fromVar v : LC F) = w v := by
  simp only [LC.fromVar, evalLC_cons, evalLC_nil]
  grind

theorem evalLC_fromConst (w : Witness F) (c : F) (h1 : w Var.ONE = 1) :
    evalLC w (LC.fromConst c) = c := by
  unfold LC.fromConst
  split
  · next h => rw [h]; rfl
  · simp only [evalLC_cons, evalLC_nil, h1]
    grind

theorem evalLC_append (w : Witness F) (a b : LC F) :
    evalLC w (a ++ b) = evalLC w a + evalLC w b := by
  induction a with
  | nil => simp only [List.nil_append, evalLC_nil]; grind
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    simp only [List.cons_append, evalLC_cons, ih]
    grind

theorem evalLC_add (w : Witness F) (a b : LC F) :
    evalLC w (LC.add a b) = evalLC w a + evalLC w b :=
  evalLC_append w a b

theorem evalLC_scale (w : Witness F) (a : LC F) (s : F) :
    evalLC w (LC.scale a s) = evalLC w a * s := by
  induction a with
  | nil => simp only [LC.scale, List.map_nil, evalLC_nil]; grind
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    simp only [LC.scale, List.map_cons, evalLC_cons] at ih ⊢
    rw [ih]
    grind

theorem evalLC_neg (w : Witness F) (a : LC F) :
    evalLC w (LC.neg a) = -evalLC w a := by
  induction a with
  | nil => simp only [LC.neg, List.map_nil, evalLC_nil]; grind
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    simp only [LC.neg, List.map_cons, evalLC_cons] at ih ⊢
    rw [ih]
    grind

theorem evalLC_sub (w : Witness F) (a b : LC F) :
    evalLC w (LC.sub a b) = evalLC w a - evalLC w b := by
  unfold LC.sub
  rw [evalLC_append, evalLC_neg]
  grind

/-- Evaluation only depends on the wires the linear combination mentions. -/
theorem evalLC_congr (w₁ w₂ : Witness F) (lc : LC F)
    (h : ∀ v, LC.mentions lc v → w₁ v = w₂ v) : evalLC w₁ lc = evalLC w₂ lc := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    simp only [evalLC_cons]
    rw [h v ((LC.mentions_cons _ _ _).mpr (Or.inl rfl)),
      ih (fun u hu => h u ((LC.mentions_cons _ _ _).mpr (Or.inr hu)))]

theorem satisfiesConstraint_congr (w₁ w₂ : Witness F) (c : Constraint F)
    (h : ∀ v, Constraint.mentions c v → w₁ v = w₂ v) :
    SatisfiesConstraint w₁ c ↔ SatisfiesConstraint w₂ c := by
  unfold SatisfiesConstraint
  rw [evalLC_congr w₁ w₂ c.a (fun v hv => h v (Or.inl hv)),
    evalLC_congr w₁ w₂ c.b (fun v hv => h v (Or.inr (Or.inl hv))),
    evalLC_congr w₁ w₂ c.c (fun v hv => h v (Or.inr (Or.inr hv)))]

theorem satisfiesConstraint_eq_iff (w : Witness F) (x y : LC F) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (Constraint.eq x y) ↔ evalLC w x = evalLC w y := by
  unfold SatisfiesConstraint Constraint.eq
  simp only [evalLC_fromVar, h1]
  grind

/-! ### `Equisatisfiable` is an equivalence relation -/

theorem Equisatisfiable.refl (numPub : Nat) (s : System F) : Equisatisfiable numPub s s :=
  ⟨fun w hw => ⟨w, hw, PublicAgreement.refl numPub w⟩,
   fun w hw => ⟨w, hw, PublicAgreement.refl numPub w⟩⟩

theorem Equisatisfiable.symm {numPub : Nat} {s₁ s₂ : System F}
    (h : Equisatisfiable numPub s₁ s₂) : Equisatisfiable numPub s₂ s₁ :=
  ⟨fun w hw =>
      let ⟨w', hw', hp⟩ := h.2 w hw
      ⟨w', hw', hp.symm⟩,
   fun w hw =>
      let ⟨w', hw', hp⟩ := h.1 w hw
      ⟨w', hw', hp.symm⟩⟩

theorem Equisatisfiable.trans {numPub : Nat} {s₁ s₂ s₃ : System F}
    (h₁₂ : Equisatisfiable numPub s₁ s₂) (h₂₃ : Equisatisfiable numPub s₂ s₃) :
    Equisatisfiable numPub s₁ s₃ :=
  ⟨fun w₁ hw₁ =>
      let ⟨w₂, hw₂, hp₁₂⟩ := h₁₂.1 w₁ hw₁
      let ⟨w₃, hw₃, hp₂₃⟩ := h₂₃.1 w₂ hw₂
      ⟨w₃, hw₃, hp₁₂.trans hp₂₃⟩,
   fun w₃ hw₃ =>
      let ⟨w₂, hw₂, hp₂₃⟩ := h₂₃.2 w₃ hw₃
      let ⟨w₁, hw₁, hp₁₂⟩ := h₁₂.2 w₂ hw₂
      ⟨w₁, hw₁, hp₁₂.trans hp₂₃⟩⟩

end Achronyme.R1CS
