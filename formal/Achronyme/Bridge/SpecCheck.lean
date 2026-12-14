import Achronyme.Optimize.TrivialAndDedup
import Achronyme.Gadgets.IsZero
import Achronyme.Gadgets.Mux
import Achronyme.Gadgets.Bits
import Achronyme.Gadgets.Compare
import Achronyme.Gadgets.IntDivMod

/-
  Phase 2B — Rust ↔ Lean bridge (translation validation).

  The Rust compiler (`zkc`) dumps the constraints it emits for a gadget instance; the
  `spec-check` executable (`SpecCheckMain.lean`) rebuilds the Lean specification of that
  gadget and decides whether both systems are equal *canonically* (constraint by
  constraint, each linear combination simplified, `A`/`B` up to swap).

  This file provides
  * the executable canonical equivalence `systemCanonEq` over any `PrimeField` and the
    proof that it transfers satisfaction (`systemCanonEq_sat_iff`), hence every
    soundness/uniqueness theorem of `Achronyme/Gadgets/*.lean` (`check*_sound_unique`);
  * a `Nat`-coefficient ("raw") mirror of linear combinations, with `rawNormalize`
    mirroring `LC.simplify` step by step, so that the check runs on 254-bit moduli
    without evaluating any primality proof (`rawSystemEq_implies_systemCanonEq`);
  * raw constructors `raw*Spec` and the proofs that their `Fp p` image is *exactly* the
    gadget definition proved sound in `Achronyme/Gadgets/`.

  Modelling notes (what Rust emits, `zkc/src/r1cs_backend/dispatch.rs`, `r1cs_gadgets.rs`,
  `int_divmod.rs`).
  * `enforce_n_range` / `compile_is_lt_via_bits` / `Decompose` first call
    `materialize_lc`, which emits `lc * 1 = src` unless `lc.as_single_variable()` is
    `Some`. That is `enforceNRangeConstraints` (`Gadgets/Bits.lean`); the `*EmittedSpec`
    constructors below use it, so both shapes are covered by one specification.
  * `IntDiv`/`IntMod` range-check `b - r - 1` through `enforce_n_range`, i.e. with the
    `d_src` materialization: `intDivModEmittedConstraints`.
  * The primality of the modulus is a *hypothesis* (`[FactPrime p]`) of every theorem
    here; the executable only performs arithmetic modulo `p`.
-/

namespace Achronyme.Bridge

open Achronyme.Field Achronyme.R1CS Achronyme.Gadgets Achronyme.Optimize

/-! ## Canonical equivalence over an arbitrary prime field -/

section Generic

variable {F : Type} [PrimeField F]

/-- Two linear combinations have the same canonical (`simplify`) form. -/
def lcCanonEq (a b : LC F) : Bool := decide (LC.simplify a = LC.simplify b)

/-- Same canonical `C`, same canonical `{A, B}` up to order. -/
def constraintCanonEq (c₁ c₂ : Constraint F) : Bool := constraintSameModComm c₁ c₂

/-- Same number of constraints, pairwise canonically equal, in order. -/
def systemCanonEq : System F → System F → Bool
  | [], [] => true
  | c₁ :: s₁, c₂ :: s₂ => constraintCanonEq c₁ c₂ && systemCanonEq s₁ s₂
  | _, _ => false

theorem lcCanonEq_refl (a : LC F) : lcCanonEq a a = true := by
  simp [lcCanonEq]

theorem lcCanonEq_eval {a b : LC F} (h : lcCanonEq a b = true) (w : Witness F) :
    evalLC w a = evalLC w b := by
  have h' : LC.simplify a = LC.simplify b := of_decide_eq_true h
  rw [← evalLC_simplify w a, ← evalLC_simplify w b, h']

theorem constraintCanonEq_refl (c : Constraint F) : constraintCanonEq c c = true :=
  constraintSameModComm_refl c

theorem constraintCanonEq_sat_iff {c₁ c₂ : Constraint F} (h : constraintCanonEq c₁ c₂ = true)
    (w : Witness F) : SatisfiesConstraint w c₁ ↔ SatisfiesConstraint w c₂ :=
  satisfiesConstraint_of_sameModComm w h

theorem systemCanonEq_refl (s : System F) : systemCanonEq s s = true := by
  induction s with
  | nil => rfl
  | cons c s ih => simp [systemCanonEq, constraintCanonEq_refl, ih]

theorem systemCanonEq_length {s₁ s₂ : System F} (h : systemCanonEq s₁ s₂ = true) :
    s₁.length = s₂.length := by
  induction s₁ generalizing s₂ with
  | nil =>
    cases s₂ with
    | nil => rfl
    | cons c s => simp [systemCanonEq] at h
  | cons c₁ s₁ ih =>
    cases s₂ with
    | nil => simp [systemCanonEq] at h
    | cons c₂ s₂ =>
      simp only [systemCanonEq, Bool.and_eq_true] at h
      simp only [List.length_cons, ih h.2]

theorem systemCanonEq_sat_iff {s₁ s₂ : System F} (h : systemCanonEq s₁ s₂ = true)
    (w : Witness F) : Satisfies w s₁ ↔ Satisfies w s₂ := by
  induction s₁ generalizing s₂ with
  | nil =>
    cases s₂ with
    | nil => exact Iff.rfl
    | cons c s => simp [systemCanonEq] at h
  | cons c₁ s₁ ih =>
    cases s₂ with
    | nil => simp [systemCanonEq] at h
    | cons c₂ s₂ =>
      simp only [systemCanonEq, Bool.and_eq_true] at h
      rw [sat_cons, sat_cons, constraintCanonEq_sat_iff h.1 w, ih h.2]

/-- A system that passes the check accepts exactly the public inputs of its spec. -/
theorem systemCanonEq_equisatisfiable (numPub : Nat) {s₁ s₂ : System F}
    (h : systemCanonEq s₁ s₂ = true) : Equisatisfiable numPub s₁ s₂ :=
  equisatisfiable_of_satisfies_iff numPub (systemCanonEq_sat_iff h)

/-! ### Transfer of the gadget theorems (field-generic gadgets) -/

/-- `IsEq`/`IsNeq`: a system canonically equal to the `IsZero` spec inherits its
soundness and the uniqueness of its output. -/
theorem checkIsZero_sound_unique {emitted : System F} (diff : LC F) (invVar eqVar : Var)
    (hchk : systemCanonEq emitted (isZeroConstraints diff invVar eqVar) = true) :
    (∀ w : Witness F, Satisfies w emitted →
      IsBool (w eqVar) ∧ (w eqVar = 1 ↔ evalLC w diff = 0) ∧
      (w eqVar = 0 ↔ evalLC w diff ≠ 0)) ∧
    (∀ w₁ w₂ : Witness F, Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ diff = evalLC w₂ diff → w₁ eqVar = w₂ eqVar) :=
  ⟨fun w h => isZero_sound diff invVar eqVar w ((systemCanonEq_sat_iff hchk w).mp h),
   fun w₁ w₂ h₁ h₂ hd =>
    isZero_output_unique diff invVar eqVar w₁ w₂ ((systemCanonEq_sat_iff hchk w₁).mp h₁)
      ((systemCanonEq_sat_iff hchk w₂).mp h₂) hd⟩

/-- `Mux` (no operand materialization). -/
theorem checkMux_sound_unique {emitted : System F} (enforceCondBool : Bool)
    (condLC thenLC elseLC : LC F) (selVar : Var)
    (hchk : systemCanonEq emitted
      (muxGadget enforceCondBool condLC thenLC elseLC selVar).1 = true) :
    (∀ w : Witness F, Satisfies w emitted →
      (enforceCondBool = false → IsBool (evalLC w condLC)) →
      IsBool (evalLC w condLC) ∧
      evalLC w (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 =
        (if evalLC w condLC = 1 then evalLC w thenLC else evalLC w elseLC)) ∧
    (∀ w₁ w₂ : Witness F, Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ condLC = evalLC w₂ condLC → evalLC w₁ thenLC = evalLC w₂ thenLC →
      evalLC w₁ elseLC = evalLC w₂ elseLC →
      evalLC w₁ (muxGadget enforceCondBool condLC thenLC elseLC selVar).2 =
        evalLC w₂ (muxGadget enforceCondBool condLC thenLC elseLC selVar).2) :=
  ⟨fun w h hskip =>
    let hs := mux_sound enforceCondBool condLC thenLC elseLC selVar w
      ((systemCanonEq_sat_iff hchk w).mp h) hskip
    ⟨hs.1, hs.2.1⟩,
   fun w₁ w₂ h₁ h₂ hc ht he =>
    mux_output_unique enforceCondBool condLC thenLC elseLC selVar w₁ w₂
      ((systemCanonEq_sat_iff hchk w₁).mp h₁) ((systemCanonEq_sat_iff hchk w₂).mp h₂) hc ht he⟩

/-- `Mux` as emitted through `multiply_lcs` (multi-term operands materialized). -/
theorem checkMuxMaterialized_sound_unique {emitted : System F} (enforceCondBool : Bool)
    (condLC thenLC elseLC : LC F) (condMatVar diffMatVar selVar : Var)
    (hchk : systemCanonEq emitted
      (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar).1 = true) :
    (∀ w : Witness F, Satisfies w emitted →
      (enforceCondBool = false → IsBool (evalLC w condLC)) →
      IsBool (evalLC w condLC) ∧
      evalLC w (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
          condMatVar diffMatVar selVar).2 =
        (if evalLC w condLC = 1 then evalLC w thenLC else evalLC w elseLC)) ∧
    (∀ w₁ w₂ : Witness F, Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ condLC = evalLC w₂ condLC → evalLC w₁ thenLC = evalLC w₂ thenLC →
      evalLC w₁ elseLC = evalLC w₂ elseLC →
      evalLC w₁ (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
          condMatVar diffMatVar selVar).2 =
        evalLC w₂ (muxGadgetMaterialized enforceCondBool condLC thenLC elseLC
          condMatVar diffMatVar selVar).2) :=
  ⟨fun w h hskip =>
    let hs := mux_sound_materialized enforceCondBool condLC thenLC elseLC
      condMatVar diffMatVar selVar w ((systemCanonEq_sat_iff hchk w).mp h) hskip
    ⟨hs.1, hs.2.1⟩,
   fun w₁ w₂ h₁ h₂ hc ht he =>
    mux_output_unique_materialized enforceCondBool condLC thenLC elseLC
      condMatVar diffMatVar selVar w₁ w₂
      ((systemCanonEq_sat_iff hchk w₁).mp h₁) ((systemCanonEq_sat_iff hchk w₂).mp h₂) hc ht he⟩

/-- `Not`. -/
theorem checkNot_sound_unique {emitted : System F} (enforceBool : Bool) (op : LC F)
    (hchk : systemCanonEq emitted (notGadget enforceBool op).1 = true) :
    ∀ w : Witness F, Satisfies w emitted → (enforceBool = false → IsBool (evalLC w op)) →
      IsBool (evalLC w op) ∧ IsBool (evalLC w (notGadget enforceBool op).2) ∧
      evalLC w (notGadget enforceBool op).2 = 1 - evalLC w op ∧
      evalLC w (notGadget enforceBool op).2 = (if evalLC w op = 1 then 0 else 1) :=
  fun w h hskip =>
    notGadget_sound_unique enforceBool op w ((systemCanonEq_sat_iff hchk w).mp h) hskip

/-- `And`. -/
theorem checkAnd_sound_unique {emitted : System F} (enforceLhs enforceRhs : Bool)
    (lhs rhs : LC F) (outVar : Var)
    (hchk : systemCanonEq emitted (andGadget enforceLhs enforceRhs lhs rhs outVar).1 = true) :
    ∀ w : Witness F, Satisfies w emitted →
      (enforceLhs = false → IsBool (evalLC w lhs)) →
      (enforceRhs = false → IsBool (evalLC w rhs)) →
      IsBool (evalLC w lhs) ∧ IsBool (evalLC w rhs) ∧
      IsBool (evalLC w (andGadget enforceLhs enforceRhs lhs rhs outVar).2) ∧
      evalLC w (andGadget enforceLhs enforceRhs lhs rhs outVar).2 =
        evalLC w lhs * evalLC w rhs ∧
      evalLC w (andGadget enforceLhs enforceRhs lhs rhs outVar).2 =
        (if evalLC w lhs = 1 ∧ evalLC w rhs = 1 then 1 else 0) :=
  fun w h hl hr =>
    andGadget_sound_unique enforceLhs enforceRhs lhs rhs outVar w
      ((systemCanonEq_sat_iff hchk w).mp h) hl hr

/-- `Or`. -/
theorem checkOr_sound_unique {emitted : System F} (enforceLhs enforceRhs : Bool)
    (lhs rhs : LC F) (prodVar : Var)
    (hchk : systemCanonEq emitted (orGadget enforceLhs enforceRhs lhs rhs prodVar).1 = true) :
    ∀ w : Witness F, Satisfies w emitted →
      (enforceLhs = false → IsBool (evalLC w lhs)) →
      (enforceRhs = false → IsBool (evalLC w rhs)) →
      IsBool (evalLC w lhs) ∧ IsBool (evalLC w rhs) ∧
      IsBool (evalLC w (orGadget enforceLhs enforceRhs lhs rhs prodVar).2) ∧
      evalLC w (orGadget enforceLhs enforceRhs lhs rhs prodVar).2 =
        evalLC w lhs + evalLC w rhs - evalLC w lhs * evalLC w rhs ∧
      evalLC w (orGadget enforceLhs enforceRhs lhs rhs prodVar).2 =
        (if evalLC w lhs = 1 ∨ evalLC w rhs = 1 then 1 else 0) :=
  fun w h hl hr =>
    orGadget_sound_unique enforceLhs enforceRhs lhs rhs prodVar w
      ((systemCanonEq_sat_iff hchk w).mp h) hl hr

/-- `Assert`. -/
theorem checkAssert_sound_iff {emitted : System F} (enforceBool : Bool) (op : LC F)
    (hchk : systemCanonEq emitted (assertGadget enforceBool op) = true) (w : Witness F) :
    Satisfies w emitted ↔ w Var.ONE = 1 ∧ evalLC w op = 1 :=
  (systemCanonEq_sat_iff hchk w).trans (assertGadget_sound_iff enforceBool op w)

end Generic

/-! ## Transfer of the gadget theorems over `Fp p` -/

section FpTransfer

variable {p : Nat} [FactPrime p]

/-- `IntDiv`/`IntMod` exactly as emitted by `int_divmod.rs`: the gap `b - r - 1` goes
through `enforce_n_range`, hence through `materialize_lc` (wire `dSrcVar`). -/
def intDivModEmittedConstraints (p : Nat) [FactPrime p] (a b : LC (Fp p))
    (qVar rVar bqVar dSrcVar : Var) (qBits rBits dBits : List Var) : System (Fp p) :=
  [mulConstraint b (LC.fromVar qVar) bqVar,
   Constraint.eq (LC.add (LC.fromVar bqVar) (LC.fromVar rVar)) a] ++
    rangeCheckConstraints p (LC.fromVar qVar) qBits ++
    rangeCheckConstraints p (LC.fromVar rVar) rBits ++
    enforceNRangeConstraints p (divRemGapLC p b rVar) dSrcVar dBits

/-- The emitted `IntDivMod` system implies the core system of `Gadgets/IntDivMod.lean`. -/
theorem intDivModEmitted_sat_core (a b : LC (Fp p)) (qVar rVar bqVar dSrcVar : Var)
    (qBits rBits dBits : List Var) (w : Witness (Fp p))
    (h : Satisfies w
      (intDivModEmittedConstraints p a b qVar rVar bqVar dSrcVar qBits rBits dBits)) :
    Satisfies w (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits) := by
  have h' := (sat_append w _ _).mp h
  exact (sat_append w _ _).mpr ⟨h'.1, enforceNRange_sat_rangeCheck _ _ _ _ h'.2⟩

/-- `RangeCheck`: range bound, bit values and uniqueness of the bits. -/
theorem checkRangeCheck_sound_unique {emitted : System (Fp p)} (valLC : LC (Fp p))
    (bitVars : List Var) (hp : 2 ^ bitVars.length ≤ p)
    (hchk : systemCanonEq emitted (rangeCheckConstraints p valLC bitVars) = true) :
    (∀ w : Witness (Fp p), Satisfies w emitted →
      (evalLC w valLC).val = natBitSum w bitVars ∧
      (evalLC w valLC).val < 2 ^ bitVars.length ∧
      ∀ (i : Nat) (hi : i < bitVars.length),
        (w (bitVars[i]'hi)).val = ((evalLC w valLC).val / 2 ^ i) % 2) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ valLC = evalLC w₂ valLC → ∀ b ∈ bitVars, w₁ b = w₂ b) :=
  ⟨fun w h => rangeCheck_sound valLC bitVars w hp ((systemCanonEq_sat_iff hchk w).mp h),
   fun w₁ w₂ h₁ h₂ hv =>
    rangeCheck_bits_unique valLC bitVars w₁ w₂ hp ((systemCanonEq_sat_iff hchk w₁).mp h₁)
      ((systemCanonEq_sat_iff hchk w₂).mp h₂) hv⟩

/-- `Decompose` with the source materialized (`lc * 1 = src` emitted). -/
theorem checkDecompose_sound_unique {emitted : System (Fp p)} (valLC : LC (Fp p))
    (srcVar : Var) (bitVars : List Var) (hp : 2 ^ bitVars.length ≤ p)
    (hchk : systemCanonEq emitted (decomposeConstraints p valLC srcVar bitVars) = true) :
    (∀ w : Witness (Fp p), Satisfies w emitted →
      w srcVar = evalLC w valLC ∧
      (evalLC w valLC).val = natBitSum w bitVars ∧
      (evalLC w valLC).val < 2 ^ bitVars.length ∧
      ∀ (i : Nat) (hi : i < bitVars.length),
        (w (bitVars[i]'hi)).val = ((evalLC w valLC).val / 2 ^ i) % 2) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ valLC = evalLC w₂ valLC →
      w₁ srcVar = w₂ srcVar ∧ ∀ b ∈ bitVars, w₁ b = w₂ b) :=
  ⟨fun w h =>
    let hs := decompose_sound_unique valLC srcVar bitVars w hp
      ((systemCanonEq_sat_iff hchk w).mp h)
    ⟨hs.1, hs.2.1, hs.2.2.1, hs.2.2.2.1⟩,
   fun w₁ w₂ h₁ h₂ hv =>
    (decompose_sound_unique valLC srcVar bitVars w₂ hp
      ((systemCanonEq_sat_iff hchk w₂).mp h₂)).2.2.2.2 w₁
      ((systemCanonEq_sat_iff hchk w₁).mp h₁) hv⟩

/-- `Decompose` / `enforce_n_range` in the shape Rust really emits (materialization only
when the operand is not already a single wire). -/
theorem checkEnforceNRange_sound_unique {emitted : System (Fp p)} (valLC : LC (Fp p))
    (srcVar : Var) (bitVars : List Var) (hp : 2 ^ bitVars.length ≤ p)
    (hchk : systemCanonEq emitted (enforceNRangeConstraints p valLC srcVar bitVars) = true) :
    (∀ w : Witness (Fp p), Satisfies w emitted →
      (evalLC w valLC).val = natBitSum w bitVars ∧
      (evalLC w valLC).val < 2 ^ bitVars.length ∧
      ∀ (i : Nat) (hi : i < bitVars.length),
        (w (bitVars[i]'hi)).val = ((evalLC w valLC).val / 2 ^ i) % 2) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ valLC = evalLC w₂ valLC → ∀ b ∈ bitVars, w₁ b = w₂ b) :=
  have core : ∀ w : Witness (Fp p), Satisfies w emitted →
      Satisfies w (rangeCheckConstraints p valLC bitVars) :=
    fun w h => enforceNRange_sat_rangeCheck valLC srcVar bitVars w
      ((systemCanonEq_sat_iff hchk w).mp h)
  ⟨fun w h => rangeCheck_sound valLC bitVars w hp (core w h),
   fun w₁ w₂ h₁ h₂ hv =>
    rangeCheck_bits_unique valLC bitVars w₁ w₂ hp (core w₁ h₁) (core w₂ h₂) hv⟩

/-- `IsLtBounded` as emitted by `compile_is_lt_via_bits`. -/
theorem checkIsLtBounded_sound_unique {emitted : System (Fp p)} (a b : LC (Fp p)) (n : Nat)
    (srcVar : Var) (lowBits : List Var) (topBit : Var) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (hchk : systemCanonEq emitted
      (enforceNRangeConstraints p (isLtDiffLC p a b n) srcVar (lowBits ++ [topBit])) = true) :
    (∀ w : Witness (Fp p), Satisfies w emitted →
      (evalLC w a).val < 2 ^ n → (evalLC w b).val < 2 ^ n →
      IsBool (w topBit) ∧
      (w topBit = 1 ↔ (evalLC w a).val < (evalLC w b).val) ∧
      (w topBit = 0 ↔ (evalLC w b).val ≤ (evalLC w a).val)) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ a = evalLC w₂ a → evalLC w₁ b = evalLC w₂ b → w₁ topBit = w₂ topBit) :=
  have core : ∀ w : Witness (Fp p), Satisfies w emitted →
      Satisfies w (isLtBoundedConstraints p a b n lowBits topBit) :=
    fun w h => enforceNRange_sat_rangeCheck _ srcVar _ w ((systemCanonEq_sat_iff hchk w).mp h)
  ⟨fun w h ha hb => isLtBounded_sound a b n lowBits topBit w hlen hp ha hb (core w h),
   fun w₁ w₂ h₁ h₂ ha hb =>
    (isLtBounded_output_unique a b n lowBits topBit w₁ w₂ hlen hp (core w₁ h₁) (core w₂ h₂)
      ha hb).1⟩

/-- `IsLeBounded` as emitted by `compile_is_lt_via_bits` on the swapped difference. -/
theorem checkIsLeBounded_sound_unique {emitted : System (Fp p)} (a b : LC (Fp p)) (n : Nat)
    (srcVar : Var) (lowBits : List Var) (topBit : Var) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (hchk : systemCanonEq emitted
      (enforceNRangeConstraints p (isLtDiffLC p b a n) srcVar (lowBits ++ [topBit])) = true) :
    (∀ w : Witness (Fp p), Satisfies w emitted →
      (evalLC w a).val < 2 ^ n → (evalLC w b).val < 2 ^ n →
      IsBool (evalLC w (isLeBoundedGadget p a b n lowBits topBit).2) ∧
      (evalLC w (isLeBoundedGadget p a b n lowBits topBit).2 = 1 ↔
        (evalLC w a).val ≤ (evalLC w b).val) ∧
      (evalLC w (isLeBoundedGadget p a b n lowBits topBit).2 = 0 ↔
        (evalLC w b).val < (evalLC w a).val) ∧
      evalLC w (isLeBoundedGadget p a b n lowBits topBit).2 =
        (if (evalLC w a).val ≤ (evalLC w b).val then 1 else 0)) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ a = evalLC w₂ a → evalLC w₁ b = evalLC w₂ b →
      evalLC w₁ (isLeBoundedGadget p a b n lowBits topBit).2 =
        evalLC w₂ (isLeBoundedGadget p a b n lowBits topBit).2) :=
  have core : ∀ w : Witness (Fp p), Satisfies w emitted →
      Satisfies w (isLeBoundedGadget p a b n lowBits topBit).1 :=
    fun w h => enforceNRange_sat_rangeCheck _ srcVar _ w ((systemCanonEq_sat_iff hchk w).mp h)
  ⟨fun w h ha hb => isLeBounded_sound_unique a b n lowBits topBit w hlen hp ha hb (core w h),
   fun w₁ w₂ h₁ h₂ ha hb =>
    isLeBounded_output_unique a b n lowBits topBit w₁ w₂ hlen hp (core w₁ h₁) (core w₂ h₂)
      ha hb⟩

/-- `IntDiv`/`IntMod` as emitted by `int_divmod.rs` (with the `d_src` materialization). -/
theorem checkIntDivMod_sound_unique {emitted : System (Fp p)} (a b : LC (Fp p))
    (qVar rVar bqVar dSrcVar : Var) (qBits rBits dBits : List Var) (M : Nat)
    (hqLen : qBits.length = M) (hrLen : rBits.length = M) (hdLen : dBits.length = M)
    (hp : 2 ^ (2 * M + 1) ≤ p)
    (hchk : systemCanonEq emitted
      (intDivModEmittedConstraints p a b qVar rVar bqVar dSrcVar qBits rBits dBits) = true) :
    (∀ w : Witness (Fp p), Satisfies w emitted →
      0 < (evalLC w b).val ∧
      (evalLC w a).val = (evalLC w b).val * (w qVar).val + (w rVar).val ∧
      (w rVar).val < (evalLC w b).val ∧
      (w qVar).val = (evalLC w a).val / (evalLC w b).val ∧
      (w rVar).val = (evalLC w a).val % (evalLC w b).val) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ emitted → Satisfies w₂ emitted →
      evalLC w₁ a = evalLC w₂ a → evalLC w₁ b = evalLC w₂ b →
      w₁ qVar = w₂ qVar ∧ w₁ rVar = w₂ rVar) :=
  have core : ∀ w : Witness (Fp p), Satisfies w emitted →
      Satisfies w (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits) :=
    fun w h => intDivModEmitted_sat_core a b qVar rVar bqVar dSrcVar qBits rBits dBits w
      ((systemCanonEq_sat_iff hchk w).mp h)
  ⟨fun w h =>
    intDivMod_sound_unique a b qVar rVar bqVar qBits rBits dBits M w hqLen hrLen hdLen hp
      (core w h),
   fun w₁ w₂ h₁ h₂ ha hb =>
    intDivMod_outputs_unique a b qVar rVar bqVar qBits rBits dBits M w₁ w₂ hqLen hrLen hdLen hp
      (core w₁ h₁) (core w₂ h₂) ha hb⟩

end FpTransfer

/-! ## Raw (`Nat`-coefficient) systems and their normalization modulo `p` -/

/-- A term `coeff * var` with an unreduced natural coefficient. -/
abbrev RawTerm := Var × Nat

/-- A raw linear combination. -/
abbrev RawLC := List RawTerm

/-- A raw constraint `(A, B, C)`, read as `A * B = C`. -/
abbrev RawConstraint := RawLC × RawLC × RawLC

/-- A raw constraint system. -/
abbrev RawSystem := List RawConstraint

/-- Mirror of `LC.pushNZ`: keep the term, reduced, unless its coefficient is `0 mod p`. -/
def rawPushNZ (p : Nat) (v : Var) (c : Nat) (rest : RawLC) : RawLC :=
  if c % p = 0 then rest else (v, c % p) :: rest

/-- Mirror of `LC.mergeRun`: sum the run of variable `v` modulo `p`. -/
def rawMergeRun (p : Nat) (v : Var) (acc : Nat) : RawLC → RawLC
  | [] => rawPushNZ p v acc []
  | (v', c) :: rest =>
    if v' = v then rawMergeRun p v ((acc + c) % p) rest
    else rawPushNZ p v acc (rawMergeRun p v' c rest)

/-- Mirror of `LC.mergeSorted`. -/
def rawMergeSorted (p : Nat) : RawLC → RawLC
  | [] => []
  | (v, c) :: rest => rawMergeRun p v c rest

/-- Canonical form modulo `p`: sort by variable, merge duplicates summing modulo `p`,
reduce every coefficient and drop the zero ones. Mirrors `LC.simplify`. -/
def rawNormalize (p : Nat) (lc : RawLC) : RawLC := rawMergeSorted p (LC.sortByVar lc)

/-- Raw counterpart of `lcCanonEq`. -/
def rawLcCanonEq (p : Nat) (a b : RawLC) : Bool := decide (rawNormalize p a = rawNormalize p b)

/-- Raw counterpart of `constraintCanonEq`. -/
def rawConstraintCanonEq (p : Nat) (c₁ c₂ : RawConstraint) : Bool :=
  decide (rawNormalize p c₁.2.2 = rawNormalize p c₂.2.2) &&
    (decide (rawNormalize p c₁.1 = rawNormalize p c₂.1 ∧
        rawNormalize p c₁.2.1 = rawNormalize p c₂.2.1) ||
     decide (rawNormalize p c₁.1 = rawNormalize p c₂.2.1 ∧
        rawNormalize p c₁.2.1 = rawNormalize p c₂.1))

/-- Raw counterpart of `systemCanonEq`. -/
def rawSystemCanonEq (p : Nat) : RawSystem → RawSystem → Bool
  | [], [] => true
  | c₁ :: s₁, c₂ :: s₂ => rawConstraintCanonEq p c₁ c₂ && rawSystemCanonEq p s₁ s₂
  | _, _ => false

/-! ### Raw constructors (mirrors of the `LC` / gadget building blocks) -/

/-- `LinearCombination::from_variable`. -/
def rawFromVar (v : Var) : RawLC := [(v, 1)]

/-- `LinearCombination::from_constant`. -/
def rawFromConst (p c : Nat) : RawLC := if c % p = 0 then [] else [(Var.ONE, c)]

/-- Negate every coefficient modulo `p`. -/
def rawNeg (p : Nat) (a : RawLC) : RawLC := a.map (fun t => (t.1, p - t.2 % p))

/-- `impl Sub`. -/
def rawSub (p : Nat) (a b : RawLC) : RawLC := a ++ rawNeg p b

/-- `impl Add`. -/
def rawAdd (a b : RawLC) : RawLC := a ++ b

/-- `enforce_equal(x, y)`. -/
def rawEq (x y : RawLC) : RawConstraint := (x, rawFromVar Var.ONE, y)

/-- `lc * (1 - lc) = 0`. -/
def rawBool (p : Nat) (lc : RawLC) : RawConstraint :=
  (lc, rawSub p (rawFromConst p 1) lc, [])

/-- `lc * 1 = v`. -/
def rawMaterialize (lc : RawLC) (v : Var) : RawConstraint := rawEq lc (rawFromVar v)

/-- `a * b = out`. -/
def rawMul (a b : RawLC) (out : Var) : RawConstraint := (a, b, rawFromVar out)

/-- Optional boolean enforcement. -/
def rawBoolIf (p : Nat) (e : Bool) (lc : RawLC) : RawSystem :=
  if e then [rawBool p lc] else []

/-- Mirror of `matOperand`. -/
def rawMatOperand (lc : RawLC) (v : Var) : RawSystem × RawLC :=
  if lc.length > 1 then ([rawMaterialize lc v], rawFromVar v) else ([], lc)

/-- Mirror of `bitSumLCFrom`. -/
def rawBitSumFrom (k : Nat) : List Var → RawLC
  | [] => []
  | b :: bs => (b, 2 ^ k) :: rawBitSumFrom (k + 1) bs

/-- Mirror of `boolConstraints`. -/
def rawBoolConstraints (p : Nat) (bitVars : List Var) : RawSystem :=
  bitVars.map (fun b => rawBool p (rawFromVar b))

/-- Mirror of `LC.singleVarOfTerms`. -/
def rawSingleVarOfTerms (p : Nat) : RawLC → Option Var
  | [(v, c)] => if v ≠ Var.ONE ∧ c % p = 1 then some v else none
  | _ => none

/-- Mirror of `LC.asSingleVar` (`LinearCombination::as_single_variable`). -/
def rawAsSingleVar (p : Nat) : RawLC → Option Var
  | [t] => rawSingleVarOfTerms p [t]
  | lc => rawSingleVarOfTerms p (rawNormalize p lc)

/-- `2^n - 1` as a (non-reduced) residue modulo `p`. -/
def rawLtOffset (p n : Nat) : Nat := 2 ^ n + (p - 1)

/-- Mirror of `isLtDiffLC`: `b - a + (2^n - 1)`. -/
def rawIsLtDiff (p : Nat) (a b : RawLC) (n : Nat) : RawLC :=
  rawAdd (rawSub p b a) (rawFromConst p (rawLtOffset p n))

/-- Mirror of `divRemGapLC`: `b - r - 1`. -/
def rawDivRemGap (p : Nat) (b : RawLC) (rVar : Var) : RawLC :=
  rawSub p (rawSub p b (rawFromVar rVar)) (rawFromConst p 1)

/-! ### Raw gadget specifications -/

/-- Mirror of `isZeroConstraints`. -/
def rawIsZeroSpec (p : Nat) (diff : RawLC) (invVar eqVar : Var) : RawSystem :=
  [(diff, rawFromVar invVar, rawSub p (rawFromConst p 1) (rawFromVar eqVar)),
   (diff, rawFromVar eqVar, [])]

/-- Mirror of `(muxGadget ..).1`. -/
def rawMuxSpec (p : Nat) (enforceCondBool : Bool) (condLC thenLC elseLC : RawLC)
    (selVar : Var) : RawSystem :=
  rawBoolIf p enforceCondBool condLC ++ [rawMul condLC (rawSub p thenLC elseLC) selVar]

/-- Mirror of `(muxGadgetMaterialized ..).1`. -/
def rawMuxMaterializedSpec (p : Nat) (enforceCondBool : Bool) (condLC thenLC elseLC : RawLC)
    (condMatVar diffMatVar selVar : Var) : RawSystem :=
  rawBoolIf p enforceCondBool condLC ++
    (rawMatOperand condLC condMatVar).1 ++
    (rawMatOperand (rawSub p thenLC elseLC) diffMatVar).1 ++
    [rawMul (rawMatOperand condLC condMatVar).2
      (rawMatOperand (rawSub p thenLC elseLC) diffMatVar).2 selVar]

/-- Mirror of `rangeCheckConstraints`. -/
def rawRangeCheckSpec (p : Nat) (valLC : RawLC) (bitVars : List Var) : RawSystem :=
  rawBoolConstraints p bitVars ++ [rawEq valLC (rawBitSumFrom 0 bitVars)]

/-- Mirror of `decomposeConstraints` (source always materialized). -/
def rawDecomposeSpec (p : Nat) (valLC : RawLC) (srcVar : Var) (bitVars : List Var) :
    RawSystem :=
  rawMaterialize valLC srcVar :: rawRangeCheckSpec p (rawFromVar srcVar) bitVars

/-- Mirror of `enforceNRangeConstraints` (what `materialize_lc` + bit loop emits). -/
def rawEnforceNRangeSpec (p : Nat) (valLC : RawLC) (srcVar : Var) (bitVars : List Var) :
    RawSystem :=
  match rawAsSingleVar p valLC with
  | some v => rawRangeCheckSpec p (rawFromVar v) bitVars
  | none => rawDecomposeSpec p valLC srcVar bitVars

/-- Mirror of `isLtBoundedConstraints`. -/
def rawIsLtBoundedSpec (p : Nat) (a b : RawLC) (n : Nat) (lowBits : List Var)
    (topBit : Var) : RawSystem :=
  rawRangeCheckSpec p (rawIsLtDiff p a b n) (lowBits ++ [topBit])

/-- Mirror of `isLtBoundedMaterializedConstraints`. -/
def rawIsLtBoundedMaterializedSpec (p : Nat) (a b : RawLC) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) : RawSystem :=
  rawDecomposeSpec p (rawIsLtDiff p a b n) srcVar (lowBits ++ [topBit])

/-- `IsLtBounded` as emitted (`compile_is_lt_via_bits`: conditional materialization). -/
def rawIsLtBoundedEmittedSpec (p : Nat) (a b : RawLC) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) : RawSystem :=
  rawEnforceNRangeSpec p (rawIsLtDiff p a b n) srcVar (lowBits ++ [topBit])

/-- Mirror of `(isLeBoundedGadget ..).1`. -/
def rawIsLeBoundedSpec (p : Nat) (a b : RawLC) (n : Nat) (lowBits : List Var)
    (topBit : Var) : RawSystem :=
  rawIsLtBoundedSpec p b a n lowBits topBit

/-- `IsLeBounded` as emitted (`IsLt(b, a)` with conditional materialization). -/
def rawIsLeBoundedEmittedSpec (p : Nat) (a b : RawLC) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) : RawSystem :=
  rawIsLtBoundedEmittedSpec p b a n srcVar lowBits topBit

/-- Mirror of `intDivModConstraints` (gap range-checked without materialization). -/
def rawIntDivModCoreSpec (p : Nat) (a b : RawLC) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) : RawSystem :=
  [rawMul b (rawFromVar qVar) bqVar,
   rawEq (rawAdd (rawFromVar bqVar) (rawFromVar rVar)) a] ++
    rawRangeCheckSpec p (rawFromVar qVar) qBits ++
    rawRangeCheckSpec p (rawFromVar rVar) rBits ++
    rawRangeCheckSpec p (rawDivRemGap p b rVar) dBits

/-- Mirror of `intDivModEmittedConstraints`: `IntDiv`/`IntMod` exactly as `int_divmod.rs`
emits them, the gap going through `enforce_n_range` (wire `dSrcVar`). -/
def rawIntDivModSpec (p : Nat) (a b : RawLC) (qVar rVar bqVar dSrcVar : Var)
    (qBits rBits dBits : List Var) : RawSystem :=
  [rawMul b (rawFromVar qVar) bqVar,
   rawEq (rawAdd (rawFromVar bqVar) (rawFromVar rVar)) a] ++
    rawRangeCheckSpec p (rawFromVar qVar) qBits ++
    rawRangeCheckSpec p (rawFromVar rVar) rBits ++
    rawEnforceNRangeSpec p (rawDivRemGap p b rVar) dSrcVar dBits

/-- Mirror of `(notGadget ..).1`. -/
def rawNotSpec (p : Nat) (enforceBool : Bool) (op : RawLC) : RawSystem :=
  rawBoolIf p enforceBool op

/-- Mirror of `(andGadget ..).1`. -/
def rawAndSpec (p : Nat) (enforceLhs enforceRhs : Bool) (lhs rhs : RawLC) (outVar : Var) :
    RawSystem :=
  rawBoolIf p enforceLhs lhs ++ rawBoolIf p enforceRhs rhs ++ [rawMul lhs rhs outVar]

/-- Mirror of `(orGadget ..).1`. -/
def rawOrSpec (p : Nat) (enforceLhs enforceRhs : Bool) (lhs rhs : RawLC) (prodVar : Var) :
    RawSystem :=
  rawBoolIf p enforceLhs lhs ++ rawBoolIf p enforceRhs rhs ++ [rawMul lhs rhs prodVar]

/-- Mirror of `assertGadget`. -/
def rawAssertSpec (p : Nat) (enforceBool : Bool) (op : RawLC) : RawSystem :=
  rawBoolIf p enforceBool op ++ [rawEq op (rawFromConst p 1)]

/-- A gadget instance as described by one `CASE` line of `spec-check`. -/
inductive GadgetCase where
  | isZero (invVar eqVar : Var) (diff : RawLC)
  | mux (enforceBool : Bool) (selVar : Var) (cond thn els : RawLC)
  | muxMat (enforceBool : Bool) (condMatVar diffMatVar selVar : Var) (cond thn els : RawLC)
  | rangeCheck (bits : List Var) (val : RawLC)
  | decompose (srcVar : Var) (bits : List Var) (val : RawLC)
  | isLtBounded (n : Nat) (diffMatVar : Var) (lowBits : List Var) (topBit : Var) (a b : RawLC)
  | isLeBounded (n : Nat) (diffMatVar : Var) (lowBits : List Var) (topBit : Var) (a b : RawLC)
  | intDivMod (qVar rVar bqVar dSrcVar : Var) (qBits rBits dBits : List Var) (a b : RawLC)
  | not (enforceBool : Bool) (op : RawLC)
  | and (enforceLhs enforceRhs : Bool) (outVar : Var) (lhs rhs : RawLC)
  | or (enforceLhs enforceRhs : Bool) (prodVar : Var) (lhs rhs : RawLC)
  | assert (enforceBool : Bool) (op : RawLC)

/-- The raw specification `spec-check` compares the emitted constraints against. -/
def GadgetCase.spec (p : Nat) : GadgetCase → RawSystem
  | .isZero invVar eqVar diff => rawIsZeroSpec p diff invVar eqVar
  | .mux e selVar c t el => rawMuxSpec p e c t el selVar
  | .muxMat e condMatVar diffMatVar selVar c t el =>
    rawMuxMaterializedSpec p e c t el condMatVar diffMatVar selVar
  | .rangeCheck bits val => rawRangeCheckSpec p val bits
  | .decompose srcVar bits val => rawEnforceNRangeSpec p val srcVar bits
  | .isLtBounded n diffMatVar lowBits topBit a b =>
    rawIsLtBoundedEmittedSpec p a b n diffMatVar lowBits topBit
  | .isLeBounded n diffMatVar lowBits topBit a b =>
    rawIsLeBoundedEmittedSpec p a b n diffMatVar lowBits topBit
  | .intDivMod qVar rVar bqVar dSrcVar qBits rBits dBits a b =>
    rawIntDivModSpec p a b qVar rVar bqVar dSrcVar qBits rBits dBits
  | .not e op => rawNotSpec p e op
  | .and el er outVar lhs rhs => rawAndSpec p el er lhs rhs outVar
  | .or el er prodVar lhs rhs => rawOrSpec p el er lhs rhs prodVar
  | .assert e op => rawAssertSpec p e op

/-- The decision procedure run by `spec-check` for one case. -/
def GadgetCase.check (p : Nat) (c : GadgetCase) (emitted : RawSystem) : Bool :=
  rawSystemCanonEq p emitted (c.spec p)

/-! ## Interpretation in `Fp p` and the bridge lemma -/

section Bridge

variable {p : Nat} [FactPrime p]

/-- Interpret a raw term in `Fp p`. -/
def toFpTerm (p : Nat) [FactPrime p] (t : RawTerm) : Var × Fp p := (t.1, Fp.ofNat p t.2)

/-- Interpret a raw linear combination in `Fp p`. -/
def toFpLC (p : Nat) [FactPrime p] (lc : RawLC) : LC (Fp p) := lc.map (toFpTerm p)

/-- Interpret a raw constraint in `Fp p`. -/
def toFpConstraint (p : Nat) [FactPrime p] (c : RawConstraint) : Constraint (Fp p) :=
  ⟨toFpLC p c.1, toFpLC p c.2.1, toFpLC p c.2.2⟩

/-- Interpret a raw system in `Fp p`. -/
def toFpSystem (p : Nat) [FactPrime p] (s : RawSystem) : System (Fp p) :=
  s.map (toFpConstraint p)

theorem toFpLC_nil : toFpLC p [] = [] := rfl

theorem toFpLC_cons (t : RawTerm) (l : RawLC) :
    toFpLC p (t :: l) = (t.1, Fp.ofNat p t.2) :: toFpLC p l := rfl

theorem toFpLC_append (a b : RawLC) : toFpLC p (a ++ b) = toFpLC p a ++ toFpLC p b :=
  List.map_append

theorem toFpLC_length (l : RawLC) : (toFpLC p l).length = l.length :=
  List.length_map _

theorem toFpSystem_nil : toFpSystem p [] = [] := rfl

theorem toFpSystem_cons (c : RawConstraint) (s : RawSystem) :
    toFpSystem p (c :: s) = toFpConstraint p c :: toFpSystem p s := rfl

theorem toFpSystem_append (s₁ s₂ : RawSystem) :
    toFpSystem p (s₁ ++ s₂) = toFpSystem p s₁ ++ toFpSystem p s₂ :=
  List.map_append

theorem ofNat_mod (n : Nat) : Fp.ofNat p (n % p) = Fp.ofNat p n :=
  Fp.ext (Nat.mod_mod _ _)

theorem ofNat_eq_zero_iff_mod (n : Nat) : Fp.ofNat p n = 0 ↔ n % p = 0 :=
  Fp.eq_zero_iff_val

theorem ofNat_eq_one_iff_mod (n : Nat) : Fp.ofNat p n = 1 ↔ n % p = 1 :=
  ⟨fun h => by rw [← Fp.val_ofNat (p := p), h]; rfl, fun h => Fp.ext h⟩

theorem ofNat_neg (c : Nat) : Fp.ofNat p (p - c % p) = -Fp.ofNat p c :=
  Fp.ext rfl

theorem ofNat_pred : Fp.ofNat p (p - 1) = -1 := by
  have h := ofNat_neg (p := p) 1
  rw [Nat.mod_eq_of_lt (FactPrime.one_lt p), Fp.ofNat_one] at h
  exact h

/-! ### `rawNormalize` computes `LC.simplify` -/

theorem toFpLC_insertByVar (t : RawTerm) (l : RawLC) :
    toFpLC p (LC.insertByVar t l) = LC.insertByVar (toFpTerm p t) (toFpLC p l) := by
  induction l with
  | nil => rfl
  | cons u rest ih =>
    show toFpLC p (if t.1 ≤ u.1 then t :: u :: rest else u :: LC.insertByVar t rest) =
      (if t.1 ≤ u.1 then toFpTerm p t :: toFpTerm p u :: toFpLC p rest
        else toFpTerm p u :: LC.insertByVar (toFpTerm p t) (toFpLC p rest))
    by_cases h : t.1 ≤ u.1
    · rw [ite_eq_left h, ite_eq_left h]; rfl
    · rw [ite_eq_right h, ite_eq_right h, ← ih]; rfl

theorem toFpLC_sortByVar (l : RawLC) :
    toFpLC p (LC.sortByVar l) = LC.sortByVar (toFpLC p l) := by
  induction l with
  | nil => rfl
  | cons t rest ih =>
    show toFpLC p (LC.insertByVar t (LC.sortByVar rest)) =
      LC.insertByVar (toFpTerm p t) (LC.sortByVar (toFpLC p rest))
    rw [toFpLC_insertByVar, ih]

theorem toFpLC_rawPushNZ (v : Var) (c : Nat) (rest : RawLC) :
    toFpLC p (rawPushNZ p v c rest) = LC.pushNZ v (Fp.ofNat p c) (toFpLC p rest) := by
  unfold rawPushNZ LC.pushNZ
  by_cases h : c % p = 0
  · rw [ite_eq_left h, ite_eq_left ((ofNat_eq_zero_iff_mod c).mpr h)]
  · rw [ite_eq_right h, ite_eq_right (fun e => h ((ofNat_eq_zero_iff_mod c).mp e)), toFpLC_cons, ofNat_mod]

theorem toFpLC_rawMergeRun (v : Var) (acc : Nat) (l : RawLC) :
    toFpLC p (rawMergeRun p v acc l) = LC.mergeRun v (Fp.ofNat p acc) (toFpLC p l) := by
  induction l generalizing v acc with
  | nil => exact toFpLC_rawPushNZ v acc []
  | cons t rest ih =>
    obtain ⟨v', c⟩ := t
    show toFpLC p (if v' = v then rawMergeRun p v ((acc + c) % p) rest
        else rawPushNZ p v acc (rawMergeRun p v' c rest)) =
      (if v' = v then LC.mergeRun v (Fp.ofNat p acc + Fp.ofNat p c) (toFpLC p rest)
        else LC.pushNZ v (Fp.ofNat p acc) (LC.mergeRun v' (Fp.ofNat p c) (toFpLC p rest)))
    by_cases h : v' = v
    · rw [ite_eq_left h, ite_eq_left h, ih, ofNat_mod, Fp.ofNat_add]
    · rw [ite_eq_right h, ite_eq_right h, toFpLC_rawPushNZ, ih]

theorem toFpLC_rawMergeSorted (l : RawLC) :
    toFpLC p (rawMergeSorted p l) = LC.mergeSorted (toFpLC p l) := by
  cases l with
  | nil => rfl
  | cons t rest =>
    obtain ⟨v, c⟩ := t
    exact toFpLC_rawMergeRun v c rest

/-- The raw normal form is the `Fp p` canonical form, term for term. -/
theorem toFpLC_rawNormalize (l : RawLC) :
    toFpLC p (rawNormalize p l) = LC.simplify (toFpLC p l) := by
  unfold rawNormalize LC.simplify
  rw [toFpLC_rawMergeSorted, toFpLC_sortByVar]

theorem rawNormalize_eq_implies {a b : RawLC} (h : rawNormalize p a = rawNormalize p b) :
    LC.simplify (toFpLC p a) = LC.simplify (toFpLC p b) := by
  rw [← toFpLC_rawNormalize, ← toFpLC_rawNormalize, h]

theorem rawLcCanonEq_implies_lcCanonEq {a b : RawLC} (h : rawLcCanonEq p a b = true) :
    lcCanonEq (toFpLC p a) (toFpLC p b) = true :=
  decide_eq_true (rawNormalize_eq_implies (of_decide_eq_true h))

theorem rawConstraintCanonEq_implies_constraintCanonEq {c₁ c₂ : RawConstraint}
    (h : rawConstraintCanonEq p c₁ c₂ = true) :
    constraintCanonEq (toFpConstraint p c₁) (toFpConstraint p c₂) = true := by
  unfold rawConstraintCanonEq at h
  unfold constraintCanonEq constraintSameModComm toFpConstraint
  simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at h ⊢
  refine ⟨rawNormalize_eq_implies h.1, ?_⟩
  rcases h.2 with ⟨ha, hb⟩ | ⟨ha, hb⟩
  · exact Or.inl ⟨rawNormalize_eq_implies ha, rawNormalize_eq_implies hb⟩
  · exact Or.inr ⟨rawNormalize_eq_implies ha, rawNormalize_eq_implies hb⟩

/-- **Bridge lemma.** The `Nat`-level check run by `spec-check` implies canonical
equivalence of the two systems over `Fp p`, for every prime `p`. -/
theorem rawSystemEq_implies_systemCanonEq {r₁ r₂ : RawSystem}
    (h : rawSystemCanonEq p r₁ r₂ = true) :
    systemCanonEq (toFpSystem p r₁) (toFpSystem p r₂) = true := by
  induction r₁ generalizing r₂ with
  | nil =>
    cases r₂ with
    | nil => rfl
    | cons c s => simp [rawSystemCanonEq] at h
  | cons c₁ s₁ ih =>
    cases r₂ with
    | nil => simp [rawSystemCanonEq] at h
    | cons c₂ s₂ =>
      simp only [rawSystemCanonEq, Bool.and_eq_true] at h
      simp only [toFpSystem_cons, systemCanonEq, Bool.and_eq_true]
      exact ⟨rawConstraintCanonEq_implies_constraintCanonEq h.1, ih h.2⟩

/-- The check against a raw spec whose `Fp p` image is `spec`. -/
theorem rawCheck_systemCanonEq {emitted r : RawSystem} {spec : System (Fp p)}
    (hchk : rawSystemCanonEq p emitted r = true) (hspec : toFpSystem p r = spec) :
    systemCanonEq (toFpSystem p emitted) spec = true := by
  rw [← hspec]
  exact rawSystemEq_implies_systemCanonEq hchk

/-- A system accepted by `spec-check` has exactly the satisfying witnesses of its spec. -/
theorem rawCheck_sat_iff {emitted r : RawSystem} {spec : System (Fp p)}
    (hchk : rawSystemCanonEq p emitted r = true) (hspec : toFpSystem p r = spec)
    (w : Witness (Fp p)) : Satisfies w (toFpSystem p emitted) ↔ Satisfies w spec :=
  systemCanonEq_sat_iff (rawCheck_systemCanonEq hchk hspec) w

/-! ### The raw building blocks denote the `LC` / constraint building blocks -/

theorem toFpLC_rawFromVar (v : Var) : toFpLC p (rawFromVar v) = LC.fromVar v := by
  show [(v, Fp.ofNat p 1)] = [(v, (1 : Fp p))]
  rw [Fp.ofNat_one]

theorem toFpLC_rawFromConst (c : Nat) :
    toFpLC p (rawFromConst p c) = LC.fromConst (Fp.ofNat p c) := by
  unfold rawFromConst LC.fromConst
  by_cases h : c % p = 0
  · rw [ite_eq_left h, ite_eq_left ((ofNat_eq_zero_iff_mod c).mpr h)]; rfl
  · rw [ite_eq_right h, ite_eq_right (fun e => h ((ofNat_eq_zero_iff_mod c).mp e))]; rfl

theorem toFpLC_rawFromConst_one : toFpLC p (rawFromConst p 1) = LC.fromConst (1 : Fp p) := by
  rw [toFpLC_rawFromConst, Fp.ofNat_one]

theorem toFpLC_rawNeg (a : RawLC) : toFpLC p (rawNeg p a) = LC.neg (toFpLC p a) := by
  induction a with
  | nil => rfl
  | cons t rest ih =>
    show (t.1, Fp.ofNat p (p - t.2 % p)) :: toFpLC p (rawNeg p rest) =
      (t.1, -Fp.ofNat p t.2) :: LC.neg (toFpLC p rest)
    rw [ih, ofNat_neg]

theorem toFpLC_rawSub (a b : RawLC) :
    toFpLC p (rawSub p a b) = LC.sub (toFpLC p a) (toFpLC p b) := by
  unfold rawSub LC.sub
  rw [toFpLC_append, toFpLC_rawNeg]

theorem toFpLC_rawAdd (a b : RawLC) :
    toFpLC p (rawAdd a b) = LC.add (toFpLC p a) (toFpLC p b) :=
  toFpLC_append a b

theorem toFpConstraint_rawEq (x y : RawLC) :
    toFpConstraint p (rawEq x y) = Constraint.eq (toFpLC p x) (toFpLC p y) := by
  unfold rawEq toFpConstraint Constraint.eq
  rw [toFpLC_rawFromVar]

theorem toFpConstraint_rawBool (lc : RawLC) :
    toFpConstraint p (rawBool p lc) = boolConstraint (toFpLC p lc) := by
  unfold rawBool toFpConstraint boolConstraint
  rw [toFpLC_rawSub, toFpLC_rawFromConst_one]
  rfl

theorem toFpConstraint_rawMaterialize (lc : RawLC) (v : Var) :
    toFpConstraint p (rawMaterialize lc v) = materializeConstraint (toFpLC p lc) v := by
  unfold rawMaterialize materializeConstraint
  rw [toFpConstraint_rawEq, toFpLC_rawFromVar]

theorem toFpConstraint_rawMul (a b : RawLC) (out : Var) :
    toFpConstraint p (rawMul a b out) = mulConstraint (toFpLC p a) (toFpLC p b) out := by
  unfold rawMul toFpConstraint mulConstraint
  rw [toFpLC_rawFromVar]

theorem toFpSystem_rawBoolIf (e : Bool) (lc : RawLC) :
    toFpSystem p (rawBoolIf p e lc) = (if e then [boolConstraint (toFpLC p lc)] else []) := by
  cases e with
  | false => rfl
  | true =>
    show [toFpConstraint p (rawBool p lc)] = [boolConstraint (toFpLC p lc)]
    rw [toFpConstraint_rawBool]

theorem rawMatOperand_fst (lc : RawLC) (v : Var) :
    toFpSystem p (rawMatOperand lc v).1 = (matOperand (toFpLC p lc) v).1 := by
  unfold rawMatOperand matOperand
  rw [toFpLC_length]
  by_cases h : lc.length > 1
  · rw [ite_eq_left h, ite_eq_left h]
    show [toFpConstraint p (rawMaterialize lc v)] = [materializeConstraint (toFpLC p lc) v]
    rw [toFpConstraint_rawMaterialize]
  · rw [ite_eq_right h, ite_eq_right h]
    rfl

theorem rawMatOperand_snd (lc : RawLC) (v : Var) :
    toFpLC p (rawMatOperand lc v).2 = (matOperand (toFpLC p lc) v).2 := by
  unfold rawMatOperand matOperand
  rw [toFpLC_length]
  by_cases h : lc.length > 1
  · rw [ite_eq_left h, ite_eq_left h]
    exact toFpLC_rawFromVar v
  · rw [ite_eq_right h, ite_eq_right h]

theorem toFpLC_rawBitSumFrom (k : Nat) (bitVars : List Var) :
    toFpLC p (rawBitSumFrom k bitVars) = bitSumLCFrom p k bitVars := by
  induction bitVars generalizing k with
  | nil => rfl
  | cons b bs ih =>
    show (b, Fp.ofNat p (2 ^ k)) :: toFpLC p (rawBitSumFrom (k + 1) bs) =
      (b, Fp.ofNat p (2 ^ k)) :: bitSumLCFrom p (k + 1) bs
    rw [ih]

theorem toFpSystem_rawBoolConstraints (bitVars : List Var) :
    toFpSystem p (rawBoolConstraints p bitVars) = boolConstraints p bitVars := by
  induction bitVars with
  | nil => rfl
  | cons b bs ih =>
    show toFpConstraint p (rawBool p (rawFromVar b)) ::
        toFpSystem p (rawBoolConstraints p bs) =
      boolConstraint (LC.fromVar b) :: boolConstraints p bs
    rw [ih, toFpConstraint_rawBool, toFpLC_rawFromVar]

theorem rawSingleVarOfTerms_eq (l : RawLC) :
    rawSingleVarOfTerms p l = LC.singleVarOfTerms (toFpLC p l) := by
  match l with
  | [] => rfl
  | [(v, c)] =>
    show (if v ≠ Var.ONE ∧ c % p = 1 then some v else none) =
      (if v ≠ Var.ONE ∧ Fp.ofNat p c = 1 then some v else none)
    by_cases h : v ≠ Var.ONE ∧ c % p = 1
    · rw [ite_eq_left h, ite_eq_left ⟨h.1, (ofNat_eq_one_iff_mod c).mpr h.2⟩]
    · rw [ite_eq_right h, ite_eq_right (fun e => h ⟨e.1, (ofNat_eq_one_iff_mod c).mp e.2⟩)]
  | _ :: _ :: _ => rfl

theorem rawAsSingleVar_eq (l : RawLC) :
    rawAsSingleVar p l = LC.asSingleVar (toFpLC p l) := by
  match l with
  | [] =>
    show rawSingleVarOfTerms p (rawNormalize p []) =
      LC.singleVarOfTerms (LC.simplify (toFpLC p []))
    rw [rawSingleVarOfTerms_eq, toFpLC_rawNormalize]
  | [t] => exact rawSingleVarOfTerms_eq [t]
  | t :: u :: rest =>
    show rawSingleVarOfTerms p (rawNormalize p (t :: u :: rest)) =
      LC.singleVarOfTerms (LC.simplify (toFpLC p (t :: u :: rest)))
    rw [rawSingleVarOfTerms_eq, toFpLC_rawNormalize]

theorem ofNat_rawLtOffset (n : Nat) : Fp.ofNat p (rawLtOffset p n) = ltOffset p n := by
  unfold rawLtOffset ltOffset
  rw [Fp.ofNat_add, ofNat_pred, PrimeField.sub_eq_add_neg]

theorem toFpLC_rawIsLtDiff (a b : RawLC) (n : Nat) :
    toFpLC p (rawIsLtDiff p a b n) = isLtDiffLC p (toFpLC p a) (toFpLC p b) n := by
  unfold rawIsLtDiff isLtDiffLC
  rw [toFpLC_rawAdd, toFpLC_rawSub, toFpLC_rawFromConst, ofNat_rawLtOffset]

theorem toFpLC_rawDivRemGap (b : RawLC) (rVar : Var) :
    toFpLC p (rawDivRemGap p b rVar) = divRemGapLC p (toFpLC p b) rVar := by
  unfold rawDivRemGap divRemGapLC
  rw [toFpLC_rawSub, toFpLC_rawSub, toFpLC_rawFromVar, toFpLC_rawFromConst_one]

/-! ### The raw specifications denote the gadget definitions of `Achronyme/Gadgets/` -/

theorem toFpSystem_rawIsZeroSpec (diff : RawLC) (invVar eqVar : Var) :
    toFpSystem p (rawIsZeroSpec p diff invVar eqVar) =
      isZeroConstraints (toFpLC p diff) invVar eqVar := by
  unfold rawIsZeroSpec isZeroConstraints
  simp only [toFpSystem_cons, toFpSystem_nil, toFpConstraint, toFpLC_rawSub,
    toFpLC_rawFromVar, toFpLC_rawFromConst_one]
  rfl

theorem toFpSystem_rawMuxSpec (enforceCondBool : Bool) (condLC thenLC elseLC : RawLC)
    (selVar : Var) :
    toFpSystem p (rawMuxSpec p enforceCondBool condLC thenLC elseLC selVar) =
      (muxGadget enforceCondBool (toFpLC p condLC) (toFpLC p thenLC) (toFpLC p elseLC)
        selVar).1 := by
  unfold rawMuxSpec muxGadget
  rw [toFpSystem_append, toFpSystem_rawBoolIf, toFpSystem_cons, toFpConstraint_rawMul,
    toFpLC_rawSub]
  rfl

theorem toFpSystem_rawMuxMaterializedSpec (enforceCondBool : Bool)
    (condLC thenLC elseLC : RawLC) (condMatVar diffMatVar selVar : Var) :
    toFpSystem p (rawMuxMaterializedSpec p enforceCondBool condLC thenLC elseLC
        condMatVar diffMatVar selVar) =
      (muxGadgetMaterialized enforceCondBool (toFpLC p condLC) (toFpLC p thenLC)
        (toFpLC p elseLC) condMatVar diffMatVar selVar).1 := by
  unfold rawMuxMaterializedSpec muxGadgetMaterialized
  rw [toFpSystem_append, toFpSystem_append, toFpSystem_append, toFpSystem_rawBoolIf,
    rawMatOperand_fst, rawMatOperand_fst, toFpSystem_cons, toFpConstraint_rawMul,
    rawMatOperand_snd, rawMatOperand_snd, toFpLC_rawSub]
  rfl

theorem toFpSystem_rawRangeCheckSpec (valLC : RawLC) (bitVars : List Var) :
    toFpSystem p (rawRangeCheckSpec p valLC bitVars) =
      rangeCheckConstraints p (toFpLC p valLC) bitVars := by
  unfold rawRangeCheckSpec rangeCheckConstraints bitSumLC
  rw [toFpSystem_append, toFpSystem_rawBoolConstraints, toFpSystem_cons, toFpConstraint_rawEq,
    toFpLC_rawBitSumFrom]
  rfl

theorem toFpSystem_rawDecomposeSpec (valLC : RawLC) (srcVar : Var) (bitVars : List Var) :
    toFpSystem p (rawDecomposeSpec p valLC srcVar bitVars) =
      decomposeConstraints p (toFpLC p valLC) srcVar bitVars := by
  unfold rawDecomposeSpec decomposeConstraints
  rw [toFpSystem_cons, toFpConstraint_rawMaterialize, toFpSystem_rawRangeCheckSpec,
    toFpLC_rawFromVar]

theorem toFpSystem_rawEnforceNRangeSpec (valLC : RawLC) (srcVar : Var) (bitVars : List Var) :
    toFpSystem p (rawEnforceNRangeSpec p valLC srcVar bitVars) =
      enforceNRangeConstraints p (toFpLC p valLC) srcVar bitVars := by
  unfold rawEnforceNRangeSpec enforceNRangeConstraints
  rw [← rawAsSingleVar_eq]
  cases rawAsSingleVar p valLC with
  | none => exact toFpSystem_rawDecomposeSpec valLC srcVar bitVars
  | some v =>
    show toFpSystem p (rawRangeCheckSpec p (rawFromVar v) bitVars) =
      rangeCheckConstraints p (LC.fromVar v) bitVars
    rw [toFpSystem_rawRangeCheckSpec, toFpLC_rawFromVar]

theorem toFpSystem_rawIsLtBoundedSpec (a b : RawLC) (n : Nat) (lowBits : List Var)
    (topBit : Var) :
    toFpSystem p (rawIsLtBoundedSpec p a b n lowBits topBit) =
      isLtBoundedConstraints p (toFpLC p a) (toFpLC p b) n lowBits topBit := by
  unfold rawIsLtBoundedSpec isLtBoundedConstraints
  rw [toFpSystem_rawRangeCheckSpec, toFpLC_rawIsLtDiff]

theorem toFpSystem_rawIsLtBoundedMaterializedSpec (a b : RawLC) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) :
    toFpSystem p (rawIsLtBoundedMaterializedSpec p a b n srcVar lowBits topBit) =
      isLtBoundedMaterializedConstraints p (toFpLC p a) (toFpLC p b) n srcVar lowBits
        topBit := by
  unfold rawIsLtBoundedMaterializedSpec isLtBoundedMaterializedConstraints
  rw [toFpSystem_rawDecomposeSpec, toFpLC_rawIsLtDiff]

theorem toFpSystem_rawIsLtBoundedEmittedSpec (a b : RawLC) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) :
    toFpSystem p (rawIsLtBoundedEmittedSpec p a b n srcVar lowBits topBit) =
      enforceNRangeConstraints p (isLtDiffLC p (toFpLC p a) (toFpLC p b) n) srcVar
        (lowBits ++ [topBit]) := by
  unfold rawIsLtBoundedEmittedSpec
  rw [toFpSystem_rawEnforceNRangeSpec, toFpLC_rawIsLtDiff]

theorem toFpSystem_rawIsLeBoundedSpec (a b : RawLC) (n : Nat) (lowBits : List Var)
    (topBit : Var) :
    toFpSystem p (rawIsLeBoundedSpec p a b n lowBits topBit) =
      (isLeBoundedGadget p (toFpLC p a) (toFpLC p b) n lowBits topBit).1 :=
  toFpSystem_rawIsLtBoundedSpec b a n lowBits topBit

theorem toFpSystem_rawIsLeBoundedEmittedSpec (a b : RawLC) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) :
    toFpSystem p (rawIsLeBoundedEmittedSpec p a b n srcVar lowBits topBit) =
      enforceNRangeConstraints p (isLtDiffLC p (toFpLC p b) (toFpLC p a) n) srcVar
        (lowBits ++ [topBit]) :=
  toFpSystem_rawIsLtBoundedEmittedSpec b a n srcVar lowBits topBit

theorem toFpSystem_rawIntDivModCoreSpec (a b : RawLC) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) :
    toFpSystem p (rawIntDivModCoreSpec p a b qVar rVar bqVar qBits rBits dBits) =
      intDivModConstraints p (toFpLC p a) (toFpLC p b) qVar rVar bqVar qBits rBits dBits := by
  unfold rawIntDivModCoreSpec intDivModConstraints
  rw [toFpSystem_append, toFpSystem_append, toFpSystem_append, toFpSystem_cons,
    toFpSystem_cons, toFpConstraint_rawMul, toFpConstraint_rawEq, toFpLC_rawAdd,
    toFpSystem_rawRangeCheckSpec, toFpSystem_rawRangeCheckSpec, toFpSystem_rawRangeCheckSpec,
    toFpLC_rawDivRemGap, toFpLC_rawFromVar, toFpLC_rawFromVar, toFpLC_rawFromVar]
  rfl

theorem toFpSystem_rawIntDivModSpec (a b : RawLC) (qVar rVar bqVar dSrcVar : Var)
    (qBits rBits dBits : List Var) :
    toFpSystem p (rawIntDivModSpec p a b qVar rVar bqVar dSrcVar qBits rBits dBits) =
      intDivModEmittedConstraints p (toFpLC p a) (toFpLC p b) qVar rVar bqVar dSrcVar
        qBits rBits dBits := by
  unfold rawIntDivModSpec intDivModEmittedConstraints
  rw [toFpSystem_append, toFpSystem_append, toFpSystem_append, toFpSystem_cons,
    toFpSystem_cons, toFpConstraint_rawMul, toFpConstraint_rawEq, toFpLC_rawAdd,
    toFpSystem_rawRangeCheckSpec, toFpSystem_rawRangeCheckSpec,
    toFpSystem_rawEnforceNRangeSpec,
    toFpLC_rawDivRemGap, toFpLC_rawFromVar, toFpLC_rawFromVar, toFpLC_rawFromVar]
  rfl

theorem toFpSystem_rawNotSpec (enforceBool : Bool) (op : RawLC) :
    toFpSystem p (rawNotSpec p enforceBool op) = (notGadget enforceBool (toFpLC p op)).1 :=
  toFpSystem_rawBoolIf enforceBool op

theorem toFpSystem_rawAndSpec (enforceLhs enforceRhs : Bool) (lhs rhs : RawLC)
    (outVar : Var) :
    toFpSystem p (rawAndSpec p enforceLhs enforceRhs lhs rhs outVar) =
      (andGadget enforceLhs enforceRhs (toFpLC p lhs) (toFpLC p rhs) outVar).1 := by
  unfold rawAndSpec andGadget
  rw [toFpSystem_append, toFpSystem_append, toFpSystem_rawBoolIf, toFpSystem_rawBoolIf,
    toFpSystem_cons, toFpConstraint_rawMul]
  rfl

theorem toFpSystem_rawOrSpec (enforceLhs enforceRhs : Bool) (lhs rhs : RawLC)
    (prodVar : Var) :
    toFpSystem p (rawOrSpec p enforceLhs enforceRhs lhs rhs prodVar) =
      (orGadget enforceLhs enforceRhs (toFpLC p lhs) (toFpLC p rhs) prodVar).1 := by
  unfold rawOrSpec orGadget
  rw [toFpSystem_append, toFpSystem_append, toFpSystem_rawBoolIf, toFpSystem_rawBoolIf,
    toFpSystem_cons, toFpConstraint_rawMul]
  rfl

theorem toFpSystem_rawAssertSpec (enforceBool : Bool) (op : RawLC) :
    toFpSystem p (rawAssertSpec p enforceBool op) =
      assertGadget enforceBool (toFpLC p op) := by
  unfold rawAssertSpec assertGadget
  rw [toFpSystem_append, toFpSystem_rawBoolIf, toFpSystem_cons, toFpConstraint_rawEq,
    toFpLC_rawFromConst_one]
  rfl

/-! ### End to end: what a passing `spec-check` case proves -/

/-- `is_zero`: a passing case yields the `IsZero` soundness/uniqueness for the emitted
system read over `Fp p`. -/
theorem rawCheckIsZero_sound_unique {emitted : RawSystem} (diff : RawLC) (invVar eqVar : Var)
    (hchk : GadgetCase.check p (.isZero invVar eqVar diff) emitted = true) :
    (∀ w : Witness (Fp p), Satisfies w (toFpSystem p emitted) →
      IsBool (w eqVar) ∧ (w eqVar = 1 ↔ evalLC w (toFpLC p diff) = 0) ∧
      (w eqVar = 0 ↔ evalLC w (toFpLC p diff) ≠ 0)) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ (toFpSystem p emitted) →
      Satisfies w₂ (toFpSystem p emitted) →
      evalLC w₁ (toFpLC p diff) = evalLC w₂ (toFpLC p diff) → w₁ eqVar = w₂ eqVar) :=
  checkIsZero_sound_unique (toFpLC p diff) invVar eqVar
    (rawCheck_systemCanonEq hchk (toFpSystem_rawIsZeroSpec diff invVar eqVar))

/-- `is_lt_bounded`: a passing case yields the comparison semantics of the top bit. -/
theorem rawCheckIsLtBounded_sound_unique {emitted : RawSystem} (a b : RawLC) (n : Nat)
    (srcVar : Var) (lowBits : List Var) (topBit : Var) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (hchk : GadgetCase.check p (.isLtBounded n srcVar lowBits topBit a b) emitted = true) :
    (∀ w : Witness (Fp p), Satisfies w (toFpSystem p emitted) →
      (evalLC w (toFpLC p a)).val < 2 ^ n → (evalLC w (toFpLC p b)).val < 2 ^ n →
      IsBool (w topBit) ∧
      (w topBit = 1 ↔ (evalLC w (toFpLC p a)).val < (evalLC w (toFpLC p b)).val) ∧
      (w topBit = 0 ↔ (evalLC w (toFpLC p b)).val ≤ (evalLC w (toFpLC p a)).val)) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ (toFpSystem p emitted) →
      Satisfies w₂ (toFpSystem p emitted) →
      evalLC w₁ (toFpLC p a) = evalLC w₂ (toFpLC p a) →
      evalLC w₁ (toFpLC p b) = evalLC w₂ (toFpLC p b) → w₁ topBit = w₂ topBit) :=
  checkIsLtBounded_sound_unique (toFpLC p a) (toFpLC p b) n srcVar lowBits topBit hlen hp
    (rawCheck_systemCanonEq hchk
      (toFpSystem_rawIsLtBoundedEmittedSpec a b n srcVar lowBits topBit))

/-- `int_divmod`: a passing case yields Euclidean division for the emitted system. -/
theorem rawCheckIntDivMod_sound_unique {emitted : RawSystem} (a b : RawLC)
    (qVar rVar bqVar dSrcVar : Var) (qBits rBits dBits : List Var) (M : Nat)
    (hqLen : qBits.length = M) (hrLen : rBits.length = M) (hdLen : dBits.length = M)
    (hp : 2 ^ (2 * M + 1) ≤ p)
    (hchk : GadgetCase.check p (.intDivMod qVar rVar bqVar dSrcVar qBits rBits dBits a b)
      emitted = true) :
    (∀ w : Witness (Fp p), Satisfies w (toFpSystem p emitted) →
      0 < (evalLC w (toFpLC p b)).val ∧
      (evalLC w (toFpLC p a)).val =
        (evalLC w (toFpLC p b)).val * (w qVar).val + (w rVar).val ∧
      (w rVar).val < (evalLC w (toFpLC p b)).val ∧
      (w qVar).val = (evalLC w (toFpLC p a)).val / (evalLC w (toFpLC p b)).val ∧
      (w rVar).val = (evalLC w (toFpLC p a)).val % (evalLC w (toFpLC p b)).val) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ (toFpSystem p emitted) →
      Satisfies w₂ (toFpSystem p emitted) →
      evalLC w₁ (toFpLC p a) = evalLC w₂ (toFpLC p a) →
      evalLC w₁ (toFpLC p b) = evalLC w₂ (toFpLC p b) →
      w₁ qVar = w₂ qVar ∧ w₁ rVar = w₂ rVar) :=
  checkIntDivMod_sound_unique (toFpLC p a) (toFpLC p b) qVar rVar bqVar dSrcVar
    qBits rBits dBits M hqLen hrLen hdLen hp
    (rawCheck_systemCanonEq hchk
      (toFpSystem_rawIntDivModSpec a b qVar rVar bqVar dSrcVar qBits rBits dBits))

end Bridge

end Achronyme.Bridge
