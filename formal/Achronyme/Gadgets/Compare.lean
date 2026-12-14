import Achronyme.Gadgets.Bits

/-
  Phase 2A.2 — Ordered comparisons: `IsLt`, `IsLe`, `IsLtBounded`, `IsLeBounded`.

  Mirrors `zkc/src/r1cs_gadgets.rs:194-232` (`compile_is_lt_via_bits`) and
  `zkc/src/r1cs_backend/dispatch.rs:252-332`:

      offset = 2^n - 1
      diff   = b - a + offset                 -- IsLt  (IsLe swaps the operands)
      bits   = decompose(diff, n + 1)         -- n low bits and one top bit
      lt     = bits[n]                        -- IsLe returns 1 - bits[n]

  For `a, b < 2^n` the integer `b + 2^n - 1 - a` lies in `[0, 2^(n+1) - 2]` and its bit `n`
  is set exactly when `a < b`. The argument needs `2^(n+1) ≤ p` so that neither the
  difference nor the decomposition wraps around the modulus; without it the output can be
  forged (`isLtBounded_overflow_forgeable_counterexample`).

  The unbounded `IsLt` / `IsLe` first range-check both operands to `n` bits
  (`enforce_default_range`); `enforce_n_range` is modelled by its value-equivalent
  `rangeCheckConstraints` (see `enforceNRange_sat_rangeCheck` / `decompose_sat_iff` for the
  materialization bridge).
-/

namespace Achronyme.Gadgets

open Achronyme.Field Achronyme.R1CS

variable {p : Nat} [FactPrime p]

/-! ### Definitions -/

/-- `power_of_two(n) - 1` as a field element. -/
def ltOffset (p : Nat) [FactPrime p] (n : Nat) : Fp p := Fp.ofNat p (2 ^ n) - 1

/-- `diff = b - a + offset`. -/
def isLtDiffLC (p : Nat) [FactPrime p] (a b : LC (Fp p)) (n : Nat) : LC (Fp p) :=
  LC.add (LC.sub b a) (LC.fromConst (ltOffset p n))

/-- `IsLtBounded`: decomposition of `diff` into `n` low bits and the top bit (the output). -/
def isLtBoundedConstraints (p : Nat) [FactPrime p] (a b : LC (Fp p)) (n : Nat)
    (lowBits : List Var) (topBit : Var) : System (Fp p) :=
  rangeCheckConstraints p (isLtDiffLC p a b n) (lowBits ++ [topBit])

/-- `compile_is_lt_via_bits` on the materializing path (`r1cs_gadgets.rs:199`): `diff` is
first materialized into the fresh wire `srcVar`, which is then decomposed. -/
def isLtBoundedMaterializedConstraints (p : Nat) [FactPrime p] (a b : LC (Fp p)) (n : Nat)
    (srcVar : Var) (lowBits : List Var) (topBit : Var) : System (Fp p) :=
  decomposeConstraints p (isLtDiffLC p a b n) srcVar (lowBits ++ [topBit])

/-- `IsLeBounded`: `a ≤ b ≡ ¬ (b < a)`, output `1 - IsLt(b, a)` (`dispatch.rs:319-332`). -/
def isLeBoundedGadget (p : Nat) [FactPrime p] (a b : LC (Fp p)) (n : Nat)
    (lowBits : List Var) (topBit : Var) : System (Fp p) × LC (Fp p) :=
  (isLtBoundedConstraints p b a n lowBits topBit,
   LC.sub (LC.fromConst 1) (LC.fromVar topBit))

/-- Unbounded `IsLt`: both operands are range-checked to `n` bits first
(`dispatch.rs:262-275`). -/
def isLtUnboundedConstraints (p : Nat) [FactPrime p] (a b : LC (Fp p)) (n : Nat)
    (aBits bBits lowBits : List Var) (topBit : Var) : System (Fp p) :=
  rangeCheckConstraints p a aBits ++ rangeCheckConstraints p b bBits ++
    isLtBoundedConstraints p a b n lowBits topBit

/-- Unbounded `IsLe`: range checks, then `1 - IsLt(b, a)` (`dispatch.rs:278-304`). -/
def isLeUnboundedGadget (p : Nat) [FactPrime p] (a b : LC (Fp p)) (n : Nat)
    (aBits bBits lowBits : List Var) (topBit : Var) : System (Fp p) × LC (Fp p) :=
  (rangeCheckConstraints p a aBits ++ rangeCheckConstraints p b bBits ++
    isLtBoundedConstraints p b a n lowBits topBit,
   LC.sub (LC.fromConst 1) (LC.fromVar topBit))

/-! ### Auxiliary facts -/

/-- Bit `n` of a number below `2^(n+1)`. -/
theorem top_bit_eq (d n : Nat) (hd : d < 2 ^ (n + 1)) :
    (d / 2 ^ n) % 2 = if 2 ^ n ≤ d then 1 else 0 := by
  have hpow : 2 ^ (n + 1) = 2 * 2 ^ n := Nat.pow_succ'
  split
  · next h =>
    rw [Nat.div_eq_of_lt_le (k := 1) (by omega) (by omega)]
  · next h =>
    rw [Nat.div_eq_of_lt (by omega)]

/-- A field element given as a `0/1` indicator. -/
theorem indicator_facts {x : Fp p} {c : Prop} [Decidable c] (h : x = if c then 1 else 0) :
    IsBool x ∧ (x = 1 ↔ c) ∧ (x = 0 ↔ ¬ c) := by
  have h01 : (0 : Fp p) ≠ 1 := PrimeField.zero_ne_one
  by_cases hc : c
  · rw [ite_eq_left hc] at h
    exact ⟨Or.inr h, ⟨fun _ => hc, fun _ => h⟩,
      ⟨fun h0 => absurd (h0.symm.trans h) h01, fun hn => absurd hc hn⟩⟩
  · rw [ite_eq_right hc] at h
    exact ⟨Or.inl h, ⟨fun h1 => absurd (h.symm.trans h1) h01, fun hc' => absurd hc' hc⟩,
      ⟨fun _ => hc, fun _ => h⟩⟩

theorem mentions_fromConst {c : Fp p} {v : Var} (h : LC.mentions (LC.fromConst c) v) :
    v = Var.ONE := by
  unfold LC.fromConst at h
  split at h
  · exact absurd h (LC.mentions_nil v)
  · rcases (LC.mentions_cons _ _ _).mp h with e | e
    · exact e.symm
    · exact absurd e (LC.mentions_nil v)

theorem not_mentions_isLtDiffLC {a b : LC (Fp p)} {n : Nat} {v : Var} (hv : v ≠ Var.ONE)
    (ha : ¬ LC.mentions a v) (hb : ¬ LC.mentions b v) :
    ¬ LC.mentions (isLtDiffLC p a b n) v := by
  intro h
  rcases (LC.mentions_append _ _ _).mp h with h | h
  · exact not_mentions_sub hb ha h
  · exact hv (mentions_fromConst h)

theorem getElem_topBit (lowBits : List Var) (topBit : Var) (n : Nat)
    (hlen : lowBits.length = n) (h : n < (lowBits ++ [topBit]).length) :
    (lowBits ++ [topBit])[n]'h = topBit := by
  subst hlen
  simp

theorem length_bits (lowBits : List Var) (topBit : Var) (n : Nat)
    (hlen : lowBits.length = n) : (lowBits ++ [topBit]).length = n + 1 := by
  simp [hlen]

theorem evalLC_isLtDiffLC (w : Witness (Fp p)) (a b : LC (Fp p)) (n : Nat)
    (h1 : w Var.ONE = 1) :
    evalLC w (isLtDiffLC p a b n) = evalLC w b - evalLC w a + ltOffset p n := by
  unfold isLtDiffLC
  rw [evalLC_add, evalLC_sub, evalLC_fromConst w _ h1]

/-- For operands below `2^n` and `2^(n+1) ≤ p`, the field value of `diff` is the integer
`b + (2^n - 1) - a` (no wrap-around). -/
theorem isLtDiff_val (w : Witness (Fp p)) (a b : LC (Fp p)) (n : Nat) (h1 : w Var.ONE = 1)
    (hp : 2 ^ (n + 1) ≤ p) (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n) :
    (evalLC w (isLtDiffLC p a b n)).val =
      (evalLC w b).val + (2 ^ n - 1) - (evalLC w a).val := by
  have hpow : 2 ^ (n + 1) = 2 * 2 ^ n := Nat.pow_succ'
  have hpos : 0 < 2 ^ n := Nat.two_pow_pos n
  have hd : ((evalLC w b).val + (2 ^ n - 1) - (evalLC w a).val) + (evalLC w a).val + 1 =
      (evalLC w b).val + 2 ^ n := by omega
  have hf := congrArg (Fp.ofNat p) hd
  rw [Fp.ofNat_add, Fp.ofNat_add, Fp.ofNat_one, Fp.ofNat_val, Fp.ofNat_add, Fp.ofNat_val] at hf
  have he : evalLC w (isLtDiffLC p a b n) =
      Fp.ofNat p ((evalLC w b).val + (2 ^ n - 1) - (evalLC w a).val) := by
    rw [evalLC_isLtDiffLC w a b n h1]
    unfold ltOffset
    grind
  rw [he]
  exact Fp.val_ofNat_of_lt (by omega)

/-! ### `IsLtBounded` -/

/-- The output wire is a function of the operands: `top = (a < b)`. -/
theorem isLtBounded_output_eq (a b : LC (Fp p)) (n : Nat) (lowBits : List Var) (topBit : Var)
    (w : Witness (Fp p)) (hlen : lowBits.length = n) (hp : 2 ^ (n + 1) ≤ p)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hsat : Satisfies w (isLtBoundedConstraints p a b n lowBits topBit)) :
    w topBit = if (evalLC w a).val < (evalLC w b).val then 1 else 0 := by
  have hl := length_bits lowBits topBit n hlen
  have hp' : 2 ^ (lowBits ++ [topBit]).length ≤ p := by rw [hl]; exact hp
  have hpow : 2 ^ (n + 1) = 2 * 2 ^ n := Nat.pow_succ'
  have htop := (rangeCheck_sound _ _ w hp' hsat).2.2 n (by omega)
  rw [getElem_topBit lowBits topBit n hlen, isLtDiff_val w a b n hsat.1 hp ha hb,
    top_bit_eq _ n (by omega)] at htop
  apply Fp.ext
  rw [htop]
  by_cases hab : (evalLC w a).val < (evalLC w b).val
  · rw [ite_eq_left hab, ite_eq_left (by omega)]; rfl
  · rw [ite_eq_right hab, ite_eq_right (by omega)]; rfl

/-- Soundness of `IsLtBounded` (any `n`, including `n = 0`): the top bit is boolean and is
`1` exactly when `a < b` as integers. -/
theorem isLtBounded_sound (a b : LC (Fp p)) (n : Nat) (lowBits : List Var) (topBit : Var)
    (w : Witness (Fp p)) (hlen : lowBits.length = n) (hp : 2 ^ (n + 1) ≤ p)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hsat : Satisfies w (isLtBoundedConstraints p a b n lowBits topBit)) :
    IsBool (w topBit) ∧
    (w topBit = 1 ↔ (evalLC w a).val < (evalLC w b).val) ∧
    (w topBit = 0 ↔ (evalLC w b).val ≤ (evalLC w a).val) := by
  obtain ⟨hbool, h1, h0⟩ :=
    indicator_facts (isLtBounded_output_eq a b n lowBits topBit w hlen hp ha hb hsat)
  exact ⟨hbool, h1, h0.trans Nat.not_lt⟩

/-- No under-constrained output: two satisfying witnesses that agree on both operands have
the same output bit, and in fact identical bit wires. (Needs only `2^(n+1) ≤ p`, not the
operand bounds.) -/
theorem isLtBounded_output_unique (a b : LC (Fp p)) (n : Nat) (lowBits : List Var)
    (topBit : Var) (w₁ w₂ : Witness (Fp p)) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (h₁ : Satisfies w₁ (isLtBoundedConstraints p a b n lowBits topBit))
    (h₂ : Satisfies w₂ (isLtBoundedConstraints p a b n lowBits topBit))
    (ha : evalLC w₁ a = evalLC w₂ a) (hb : evalLC w₁ b = evalLC w₂ b) :
    w₁ topBit = w₂ topBit ∧ ∀ v ∈ lowBits ++ [topBit], w₁ v = w₂ v := by
  have hp' : 2 ^ (lowBits ++ [topBit]).length ≤ p := by
    rw [length_bits lowBits topBit n hlen]; exact hp
  have hd : evalLC w₁ (isLtDiffLC p a b n) = evalLC w₂ (isLtDiffLC p a b n) := by
    rw [evalLC_isLtDiffLC w₁ a b n h₁.1, evalLC_isLtDiffLC w₂ a b n h₂.1, ha, hb]
  have hall := rangeCheck_bits_unique _ _ w₁ w₂ hp' h₁ h₂ hd
  exact ⟨hall topBit (by simp), hall⟩

/-- Completeness of `IsLtBounded`: the `BitExtract` witness on the integer
`b + (2^n - 1) - a` satisfies the system, touches only the bit wires, and outputs `a < b`. -/
theorem isLtBounded_complete (a b : LC (Fp p)) (n : Nat) (lowBits : List Var) (topBit : Var)
    (w : Witness (Fp p)) (hlen : lowBits.length = n) (hp : 2 ^ (n + 1) ≤ p)
    (h1 : w Var.ONE = 1)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hnd : (lowBits ++ [topBit]).Nodup)
    (hfresh : ∀ v ∈ lowBits ++ [topBit],
      v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v) :
    let w' := bitExtractWitness p ((evalLC w b).val + (2 ^ n - 1) - (evalLC w a).val)
      (lowBits ++ [topBit]) w
    Satisfies w' (isLtBoundedConstraints p a b n lowBits topBit) ∧
    (∀ v, v ∉ lowBits ++ [topBit] → w' v = w v) ∧
    w' topBit = (if (evalLC w a).val < (evalLC w b).val then 1 else 0) := by
  intro w'
  have hl := length_bits lowBits topBit n hlen
  have hpow : 2 ^ (n + 1) = 2 * 2 ^ n := Nat.pow_succ'
  have hd := isLtDiff_val w a b n h1 hp ha hb
  obtain ⟨hsat, hframe⟩ := rangeCheck_complete (isLtDiffLC p a b n) (lowBits ++ [topBit]) w h1
    (by rw [hd, hl]; omega) hnd
    (fun v hv => ⟨(hfresh v hv).1,
      not_mentions_isLtDiffLC (hfresh v hv).1 (hfresh v hv).2.1 (hfresh v hv).2.2⟩)
  rw [hd] at hsat hframe
  refine ⟨hsat, hframe, ?_⟩
  have hget := bitExtractWitness_getElem
    ((evalLC w b).val + (2 ^ n - 1) - (evalLC w a).val) (lowBits ++ [topBit]) w hnd n
    (by omega)
  rw [getElem_topBit lowBits topBit n hlen, top_bit_eq _ n (by omega)] at hget
  show bitExtractWitness p _ (lowBits ++ [topBit]) w topBit = _
  rw [hget]
  by_cases hab : (evalLC w a).val < (evalLC w b).val
  · rw [ite_eq_left hab, ite_eq_left (by omega)]; exact Fp.ofNat_one
  · rw [ite_eq_right hab, ite_eq_right (by omega)]; exact Fp.ofNat_zero

/-! ### The materializing path of `compile_is_lt_via_bits` -/

/-- The materialized system is the direct one plus the definition of the source wire. -/
theorem isLtBoundedMaterialized_sat_iff (a b : LC (Fp p)) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) (w : Witness (Fp p)) :
    Satisfies w (isLtBoundedMaterializedConstraints p a b n srcVar lowBits topBit) ↔
      w srcVar = evalLC w (isLtDiffLC p a b n) ∧
      Satisfies w (isLtBoundedConstraints p a b n lowBits topBit) :=
  decompose_sat_iff _ srcVar _ w

/-- Soundness of the materialized `IsLtBounded`: same guarantees as the direct system. -/
theorem isLtBoundedMaterialized_sound (a b : LC (Fp p)) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) (w : Witness (Fp p)) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hsat : Satisfies w (isLtBoundedMaterializedConstraints p a b n srcVar lowBits topBit)) :
    IsBool (w topBit) ∧
    (w topBit = 1 ↔ (evalLC w a).val < (evalLC w b).val) ∧
    (w topBit = 0 ↔ (evalLC w b).val ≤ (evalLC w a).val) :=
  isLtBounded_sound a b n lowBits topBit w hlen hp ha hb
    ((isLtBoundedMaterialized_sat_iff a b n srcVar lowBits topBit w).mp hsat).2

/-- Output uniqueness of the materialized `IsLtBounded`. -/
theorem isLtBoundedMaterialized_output_unique (a b : LC (Fp p)) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) (w₁ w₂ : Witness (Fp p)) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (h₁ : Satisfies w₁ (isLtBoundedMaterializedConstraints p a b n srcVar lowBits topBit))
    (h₂ : Satisfies w₂ (isLtBoundedMaterializedConstraints p a b n srcVar lowBits topBit))
    (ha : evalLC w₁ a = evalLC w₂ a) (hb : evalLC w₁ b = evalLC w₂ b) :
    w₁ topBit = w₂ topBit :=
  (isLtBounded_output_unique a b n lowBits topBit w₁ w₂ hlen hp
    ((isLtBoundedMaterialized_sat_iff a b n srcVar lowBits topBit w₁).mp h₁).2
    ((isLtBoundedMaterialized_sat_iff a b n srcVar lowBits topBit w₂).mp h₂).2 ha hb).1

/-- Completeness of the materialized `IsLtBounded` (`AssignLC` then `BitExtract`s). -/
theorem isLtBoundedMaterialized_complete (a b : LC (Fp p)) (n : Nat) (srcVar : Var)
    (lowBits : List Var) (topBit : Var) (w : Witness (Fp p)) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p) (h1 : w Var.ONE = 1)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hsrcOne : srcVar ≠ Var.ONE) (hsrcA : ¬ LC.mentions a srcVar)
    (hsrcB : ¬ LC.mentions b srcVar) (hsrcBits : srcVar ∉ lowBits ++ [topBit])
    (hnd : (lowBits ++ [topBit]).Nodup)
    (hfresh : ∀ v ∈ lowBits ++ [topBit],
      v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v) :
    let w' := decomposeWitness p (isLtDiffLC p a b n) srcVar (lowBits ++ [topBit]) w
    Satisfies w' (isLtBoundedMaterializedConstraints p a b n srcVar lowBits topBit) ∧
    (∀ v, v ≠ srcVar → v ∉ lowBits ++ [topBit] → w' v = w v) ∧
    w' topBit = (if (evalLC w a).val < (evalLC w b).val then 1 else 0) := by
  intro w'
  have hl := length_bits lowBits topBit n hlen
  have hpow : 2 ^ (n + 1) = 2 * 2 ^ n := Nat.pow_succ'
  have hd := isLtDiff_val w a b n h1 hp ha hb
  obtain ⟨hsat, hframe, hbits⟩ := decompose_complete (isLtDiffLC p a b n) srcVar
    (lowBits ++ [topBit]) w h1 (by rw [hd, hl]; omega) hsrcOne
    (not_mentions_isLtDiffLC hsrcOne hsrcA hsrcB) hsrcBits hnd
    (fun v hv => ⟨(hfresh v hv).1,
      not_mentions_isLtDiffLC (hfresh v hv).1 (hfresh v hv).2.1 (hfresh v hv).2.2⟩)
  refine ⟨hsat, hframe, ?_⟩
  have hget := hbits n (by omega)
  rw [getElem_topBit lowBits topBit n hlen, hd, top_bit_eq _ n (by omega)] at hget
  show decomposeWitness p _ srcVar (lowBits ++ [topBit]) w topBit = _
  rw [hget]
  by_cases hab : (evalLC w a).val < (evalLC w b).val
  · rw [ite_eq_left hab, ite_eq_left (by omega)]; exact Fp.ofNat_one
  · rw [ite_eq_right hab, ite_eq_right (by omega)]; exact Fp.ofNat_zero

/-! ### `IsLeBounded` -/

theorem evalLC_isLe_out (w : Witness (Fp p)) (topBit : Var) (h1 : w Var.ONE = 1) :
    evalLC w (LC.sub (LC.fromConst 1) (LC.fromVar topBit)) = 1 - w topBit := by
  rw [evalLC_sub, evalLC_fromConst w 1 h1, evalLC_fromVar]

theorem one_sub_indicator (x y : Nat) :
    (1 : Fp p) - (if y < x then 1 else 0) = if x ≤ y then 1 else 0 := by
  by_cases h : y < x
  · rw [ite_eq_left h, ite_eq_right (by omega)]; grind
  · rw [ite_eq_right h, ite_eq_left (by omega)]; grind

/-- Soundness and output uniqueness of `IsLeBounded`: the output is boolean, is `1` exactly
when `a ≤ b` as integers, and is a function of the operands. -/
theorem isLeBounded_sound_unique (a b : LC (Fp p)) (n : Nat) (lowBits : List Var)
    (topBit : Var) (w : Witness (Fp p)) (hlen : lowBits.length = n) (hp : 2 ^ (n + 1) ≤ p)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hsat : Satisfies w (isLeBoundedGadget p a b n lowBits topBit).1) :
    IsBool (evalLC w (isLeBoundedGadget p a b n lowBits topBit).2) ∧
    (evalLC w (isLeBoundedGadget p a b n lowBits topBit).2 = 1 ↔
      (evalLC w a).val ≤ (evalLC w b).val) ∧
    (evalLC w (isLeBoundedGadget p a b n lowBits topBit).2 = 0 ↔
      (evalLC w b).val < (evalLC w a).val) ∧
    evalLC w (isLeBoundedGadget p a b n lowBits topBit).2 =
      (if (evalLC w a).val ≤ (evalLC w b).val then 1 else 0) := by
  have hout : evalLC w (isLeBoundedGadget p a b n lowBits topBit).2 =
      (if (evalLC w a).val ≤ (evalLC w b).val then 1 else 0) := by
    show evalLC w (LC.sub (LC.fromConst 1) (LC.fromVar topBit)) = _
    rw [evalLC_isLe_out w topBit hsat.1,
      isLtBounded_output_eq b a n lowBits topBit w hlen hp hb ha hsat, one_sub_indicator]
  obtain ⟨hbool, h1, h0⟩ := indicator_facts hout
  exact ⟨hbool, h1, h0.trans Nat.not_le, hout⟩

/-- Two satisfying witnesses of `IsLeBounded` that agree on both operands agree on the
output. -/
theorem isLeBounded_output_unique (a b : LC (Fp p)) (n : Nat) (lowBits : List Var)
    (topBit : Var) (w₁ w₂ : Witness (Fp p)) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (h₁ : Satisfies w₁ (isLeBoundedGadget p a b n lowBits topBit).1)
    (h₂ : Satisfies w₂ (isLeBoundedGadget p a b n lowBits topBit).1)
    (ha : evalLC w₁ a = evalLC w₂ a) (hb : evalLC w₁ b = evalLC w₂ b) :
    evalLC w₁ (isLeBoundedGadget p a b n lowBits topBit).2 =
      evalLC w₂ (isLeBoundedGadget p a b n lowBits topBit).2 := by
  show evalLC w₁ (LC.sub (LC.fromConst 1) (LC.fromVar topBit)) =
    evalLC w₂ (LC.sub (LC.fromConst 1) (LC.fromVar topBit))
  rw [evalLC_isLe_out w₁ topBit h₁.1, evalLC_isLe_out w₂ topBit h₂.1,
    (isLtBounded_output_unique b a n lowBits topBit w₁ w₂ hlen hp h₁ h₂ hb ha).1]

/-- Completeness of `IsLeBounded` with the Rust witness generator. -/
theorem isLeBounded_complete (a b : LC (Fp p)) (n : Nat) (lowBits : List Var) (topBit : Var)
    (w : Witness (Fp p)) (hlen : lowBits.length = n) (hp : 2 ^ (n + 1) ≤ p)
    (h1 : w Var.ONE = 1)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hnd : (lowBits ++ [topBit]).Nodup)
    (hfresh : ∀ v ∈ lowBits ++ [topBit],
      v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v) :
    let w' := bitExtractWitness p ((evalLC w a).val + (2 ^ n - 1) - (evalLC w b).val)
      (lowBits ++ [topBit]) w
    Satisfies w' (isLeBoundedGadget p a b n lowBits topBit).1 ∧
    (∀ v, v ∉ lowBits ++ [topBit] → w' v = w v) ∧
    evalLC w' (isLeBoundedGadget p a b n lowBits topBit).2 =
      (if (evalLC w a).val ≤ (evalLC w b).val then 1 else 0) := by
  intro w'
  obtain ⟨hsat, hframe, htop⟩ := isLtBounded_complete b a n lowBits topBit w hlen hp h1 hb ha
    hnd (fun v hv => ⟨(hfresh v hv).1, (hfresh v hv).2.2, (hfresh v hv).2.1⟩)
  refine ⟨hsat, hframe, ?_⟩
  show evalLC w' (LC.sub (LC.fromConst 1) (LC.fromVar topBit)) = _
  rw [evalLC_isLe_out w' topBit hsat.1]
  show (1 : Fp p) - bitExtractWitness p _ (lowBits ++ [topBit]) w topBit = _
  rw [htop, one_sub_indicator]

/-! ### Unbounded `IsLt` / `IsLe` -/

theorem isLtUnbounded_sat_iff (a b : LC (Fp p)) (n : Nat) (aBits bBits lowBits : List Var)
    (topBit : Var) (w : Witness (Fp p)) :
    Satisfies w (isLtUnboundedConstraints p a b n aBits bBits lowBits topBit) ↔
      Satisfies w (rangeCheckConstraints p a aBits) ∧
      Satisfies w (rangeCheckConstraints p b bBits) ∧
      Satisfies w (isLtBoundedConstraints p a b n lowBits topBit) := by
  unfold isLtUnboundedConstraints
  rw [sat_append, sat_append]
  exact ⟨fun ⟨⟨x, y⟩, z⟩ => ⟨x, y, z⟩, fun ⟨x, y, z⟩ => ⟨⟨x, y⟩, z⟩⟩

omit [FactPrime p] in
theorem two_pow_le_of_succ {n : Nat} (hp : 2 ^ (n + 1) ≤ p) : 2 ^ n ≤ p := by
  have hpow : 2 ^ (n + 1) = 2 * 2 ^ n := Nat.pow_succ'
  omega

/-- Soundness and output uniqueness of the unbounded `IsLt`: no external assumption on the
operands is needed, the gadget itself bounds them below `2^n`. -/
theorem isLtUnbounded_sound_unique (a b : LC (Fp p)) (n : Nat)
    (aBits bBits lowBits : List Var) (topBit : Var) (w : Witness (Fp p))
    (haLen : aBits.length = n) (hbLen : bBits.length = n) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (hsat : Satisfies w (isLtUnboundedConstraints p a b n aBits bBits lowBits topBit)) :
    (evalLC w a).val < 2 ^ n ∧ (evalLC w b).val < 2 ^ n ∧
    IsBool (w topBit) ∧
    (w topBit = 1 ↔ (evalLC w a).val < (evalLC w b).val) ∧
    (w topBit = 0 ↔ (evalLC w b).val ≤ (evalLC w a).val) ∧
    w topBit = (if (evalLC w a).val < (evalLC w b).val then 1 else 0) := by
  obtain ⟨hA, hB, hL⟩ := (isLtUnbounded_sat_iff a b n aBits bBits lowBits topBit w).mp hsat
  have hpn := two_pow_le_of_succ hp
  have ha : (evalLC w a).val < 2 ^ n := by
    have := (rangeCheck_sound a aBits w (by rw [haLen]; exact hpn) hA).2.1
    rwa [haLen] at this
  have hb : (evalLC w b).val < 2 ^ n := by
    have := (rangeCheck_sound b bBits w (by rw [hbLen]; exact hpn) hB).2.1
    rwa [hbLen] at this
  obtain ⟨hbool, h1, h0⟩ := isLtBounded_sound a b n lowBits topBit w hlen hp ha hb hL
  exact ⟨ha, hb, hbool, h1, h0, isLtBounded_output_eq a b n lowBits topBit w hlen hp ha hb hL⟩

/-- Two satisfying witnesses of the unbounded `IsLt` that agree on both operands agree on
the output bit. -/
theorem isLtUnbounded_output_unique (a b : LC (Fp p)) (n : Nat)
    (aBits bBits lowBits : List Var) (topBit : Var) (w₁ w₂ : Witness (Fp p))
    (hlen : lowBits.length = n) (hp : 2 ^ (n + 1) ≤ p)
    (h₁ : Satisfies w₁ (isLtUnboundedConstraints p a b n aBits bBits lowBits topBit))
    (h₂ : Satisfies w₂ (isLtUnboundedConstraints p a b n aBits bBits lowBits topBit))
    (ha : evalLC w₁ a = evalLC w₂ a) (hb : evalLC w₁ b = evalLC w₂ b) :
    w₁ topBit = w₂ topBit :=
  (isLtBounded_output_unique a b n lowBits topBit w₁ w₂ hlen hp
    ((isLtUnbounded_sat_iff a b n aBits bBits lowBits topBit w₁).mp h₁).2.2
    ((isLtUnbounded_sat_iff a b n aBits bBits lowBits topBit w₂).mp h₂).2.2 ha hb).1

/-- The witness of the unbounded `IsLt`: bits of `a`, bits of `b`, bits of `diff`. -/
def isLtUnboundedWitness (p : Nat) [FactPrime p] (a b : LC (Fp p)) (n : Nat)
    (aBits bBits lowBits : List Var) (topBit : Var) (w : Witness (Fp p)) : Witness (Fp p) :=
  bitExtractWitness p ((evalLC w b).val + (2 ^ n - 1) - (evalLC w a).val) (lowBits ++ [topBit])
    (bitExtractWitness p (evalLC w b).val bBits
      (bitExtractWitness p (evalLC w a).val aBits w))

/-- Completeness of the unbounded `IsLt`: for operands below `2^n` the Rust witness
generator satisfies the whole system, touching only the fresh bit wires. -/
theorem isLtUnbounded_complete (a b : LC (Fp p)) (n : Nat) (aBits bBits lowBits : List Var)
    (topBit : Var) (w : Witness (Fp p))
    (haLen : aBits.length = n) (hbLen : bBits.length = n) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p) (h1 : w Var.ONE = 1)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hnd : (aBits ++ bBits ++ (lowBits ++ [topBit])).Nodup)
    (hfresh : ∀ v ∈ aBits ++ bBits ++ (lowBits ++ [topBit]),
      v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v) :
    let w' := isLtUnboundedWitness p a b n aBits bBits lowBits topBit w
    Satisfies w' (isLtUnboundedConstraints p a b n aBits bBits lowBits topBit) ∧
    (∀ v, v ∉ aBits ++ bBits ++ (lowBits ++ [topBit]) → w' v = w v) ∧
    w' topBit = (if (evalLC w a).val < (evalLC w b).val then 1 else 0) := by
  intro w'
  obtain ⟨hndAB, hndL, hdisjL⟩ := List.nodup_append.mp hnd
  obtain ⟨hndA, hndB, hdisjAB⟩ := List.nodup_append.mp hndAB
  have hfA : ∀ v ∈ aBits, v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v :=
    fun v hv => hfresh v (List.mem_append_left _ (List.mem_append_left _ hv))
  have hfB : ∀ v ∈ bBits, v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v :=
    fun v hv => hfresh v (List.mem_append_left _ (List.mem_append_right _ hv))
  have hfL : ∀ v ∈ lowBits ++ [topBit], v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v :=
    fun v hv => hfresh v (List.mem_append_right _ hv)
  -- stage 1: bits of `a`
  obtain ⟨hS1, hF1⟩ := rangeCheck_complete a aBits w h1 (by rw [haLen]; exact ha) hndA
    (fun v hv => ⟨(hfA v hv).1, (hfA v hv).2.1⟩)
  have ea1 : evalLC (bitExtractWitness p (evalLC w a).val aBits w) a = evalLC w a :=
    evalLC_bitExtractWitness _ aBits w a (fun v hv => (hfA v hv).2.1)
  have eb1 : evalLC (bitExtractWitness p (evalLC w a).val aBits w) b = evalLC w b :=
    evalLC_bitExtractWitness _ aBits w b (fun v hv => (hfA v hv).2.2)
  -- stage 2: bits of `b`
  obtain ⟨hS2, hF2⟩ := rangeCheck_complete b bBits
    (bitExtractWitness p (evalLC w a).val aBits w) hS1.1 (by rw [eb1, hbLen]; exact hb) hndB
    (fun v hv => ⟨(hfB v hv).1, (hfB v hv).2.2⟩)
  rw [eb1] at hS2 hF2
  have ea2 : evalLC (bitExtractWitness p (evalLC w b).val bBits
      (bitExtractWitness p (evalLC w a).val aBits w)) a = evalLC w a :=
    (evalLC_bitExtractWitness _ bBits _ a (fun v hv => (hfB v hv).2.1)).trans ea1
  have eb2 : evalLC (bitExtractWitness p (evalLC w b).val bBits
      (bitExtractWitness p (evalLC w a).val aBits w)) b = evalLC w b :=
    (evalLC_bitExtractWitness _ bBits _ b (fun v hv => (hfB v hv).2.2)).trans eb1
  -- stage 3: bits of `diff`
  obtain ⟨hS3, hF3, hT3⟩ := isLtBounded_complete a b n lowBits topBit
    (bitExtractWitness p (evalLC w b).val bBits
      (bitExtractWitness p (evalLC w a).val aBits w)) hlen hp hS2.1
    (by rw [ea2]; exact ha) (by rw [eb2]; exact hb) hndL hfL
  rw [ea2, eb2] at hS3 hF3 hT3
  have ea3 : evalLC w' a = evalLC w a :=
    (evalLC_bitExtractWitness _ (lowBits ++ [topBit]) _ a (fun v hv => (hfL v hv).2.1)).trans ea2
  have eb3 : evalLC w' b = evalLC w b :=
    (evalLC_bitExtractWitness _ (lowBits ++ [topBit]) _ b (fun v hv => (hfL v hv).2.2)).trans eb2
  have hnotL_A : ∀ v ∈ aBits, v ∉ lowBits ++ [topBit] :=
    fun v hv hm => hdisjL v (List.mem_append_left _ hv) v hm rfl
  have hnotL_B : ∀ v ∈ bBits, v ∉ lowBits ++ [topBit] :=
    fun v hv hm => hdisjL v (List.mem_append_right _ hv) v hm rfl
  have hnotB_A : ∀ v ∈ aBits, v ∉ bBits := fun v hv hm => hdisjAB v hv v hm rfl
  refine ⟨(isLtUnbounded_sat_iff a b n aBits bBits lowBits topBit w').mpr ⟨?_, ?_, hS3⟩,
    fun v hv => ?_, hT3⟩
  · refine rangeCheck_sat_congr (hS1.1.trans hS3.1.symm) (fun v hv => ?_) (ea1.trans ea3.symm) hS1
    exact ((hF3 v (hnotL_A v hv)).trans (hF2 v (hnotB_A v hv))).symm
  · refine rangeCheck_sat_congr (hS2.1.trans hS3.1.symm) (fun v hv => ?_) (eb2.trans eb3.symm) hS2
    exact (hF3 v (hnotL_B v hv)).symm
  · have hvL : v ∉ lowBits ++ [topBit] := fun hm => hv (List.mem_append_right _ hm)
    have hvB : v ∉ bBits :=
      fun hm => hv (List.mem_append_left _ (List.mem_append_right _ hm))
    have hvA : v ∉ aBits :=
      fun hm => hv (List.mem_append_left _ (List.mem_append_left _ hm))
    exact ((hF3 v hvL).trans (hF2 v hvB)).trans (hF1 v hvA)

/-- The unbounded `IsLe` system is the unbounded `IsLt` system of the swapped operands (up
to the order of the constraints). -/
theorem isLeUnbounded_sat_iff (a b : LC (Fp p)) (n : Nat) (aBits bBits lowBits : List Var)
    (topBit : Var) (w : Witness (Fp p)) :
    Satisfies w (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).1 ↔
      Satisfies w (isLtUnboundedConstraints p b a n bBits aBits lowBits topBit) := by
  rw [isLtUnbounded_sat_iff]
  show Satisfies w (rangeCheckConstraints p a aBits ++ rangeCheckConstraints p b bBits ++
    isLtBoundedConstraints p b a n lowBits topBit) ↔ _
  rw [sat_append, sat_append]
  exact ⟨fun ⟨⟨x, y⟩, z⟩ => ⟨y, x, z⟩, fun ⟨y, x, z⟩ => ⟨⟨x, y⟩, z⟩⟩

/-- Soundness and output uniqueness of the unbounded `IsLe`. -/
theorem isLeUnbounded_sound_unique (a b : LC (Fp p)) (n : Nat)
    (aBits bBits lowBits : List Var) (topBit : Var) (w : Witness (Fp p))
    (haLen : aBits.length = n) (hbLen : bBits.length = n) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (hsat : Satisfies w (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).1) :
    (evalLC w a).val < 2 ^ n ∧ (evalLC w b).val < 2 ^ n ∧
    IsBool (evalLC w (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).2) ∧
    (evalLC w (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).2 = 1 ↔
      (evalLC w a).val ≤ (evalLC w b).val) ∧
    (evalLC w (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).2 = 0 ↔
      (evalLC w b).val < (evalLC w a).val) ∧
    evalLC w (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).2 =
      (if (evalLC w a).val ≤ (evalLC w b).val then 1 else 0) := by
  have hsat' := (isLeUnbounded_sat_iff a b n aBits bBits lowBits topBit w).mp hsat
  obtain ⟨hb, ha, _, _, _, htop⟩ :=
    isLtUnbounded_sound_unique b a n bBits aBits lowBits topBit w hbLen haLen hlen hp hsat'
  have hout : evalLC w (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).2 =
      (if (evalLC w a).val ≤ (evalLC w b).val then 1 else 0) := by
    show evalLC w (LC.sub (LC.fromConst 1) (LC.fromVar topBit)) = _
    rw [evalLC_isLe_out w topBit hsat.1, htop, one_sub_indicator]
  obtain ⟨hbool, h1, h0⟩ := indicator_facts hout
  exact ⟨ha, hb, hbool, h1, h0.trans Nat.not_le, hout⟩

/-- Completeness of the unbounded `IsLe` with the Rust witness generator. -/
theorem isLeUnbounded_complete (a b : LC (Fp p)) (n : Nat) (aBits bBits lowBits : List Var)
    (topBit : Var) (w : Witness (Fp p))
    (haLen : aBits.length = n) (hbLen : bBits.length = n) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p) (h1 : w Var.ONE = 1)
    (ha : (evalLC w a).val < 2 ^ n) (hb : (evalLC w b).val < 2 ^ n)
    (hnd : (bBits ++ aBits ++ (lowBits ++ [topBit])).Nodup)
    (hfresh : ∀ v ∈ bBits ++ aBits ++ (lowBits ++ [topBit]),
      v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v) :
    let w' := isLtUnboundedWitness p b a n bBits aBits lowBits topBit w
    Satisfies w' (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).1 ∧
    (∀ v, v ∉ bBits ++ aBits ++ (lowBits ++ [topBit]) → w' v = w v) ∧
    evalLC w' (isLeUnboundedGadget p a b n aBits bBits lowBits topBit).2 =
      (if (evalLC w a).val ≤ (evalLC w b).val then 1 else 0) := by
  intro w'
  obtain ⟨hsat, hframe, htop⟩ := isLtUnbounded_complete b a n bBits aBits lowBits topBit w
    hbLen haLen hlen hp h1 hb ha hnd
    (fun v hv => ⟨(hfresh v hv).1, (hfresh v hv).2.2, (hfresh v hv).2.1⟩)
  refine ⟨(isLeUnbounded_sat_iff a b n aBits bBits lowBits topBit w').mpr hsat, hframe, ?_⟩
  show evalLC w' (LC.sub (LC.fromConst 1) (LC.fromVar topBit)) = _
  rw [evalLC_isLe_out w' topBit hsat.1]
  show (1 : Fp p) - isLtUnboundedWitness p b a n bBits aBits lowBits topBit w topBit = _
  rw [htop, one_sub_indicator]

/-! ### The bound holds for Achronyme's primes (`default_range_bits = modulus_bits - 2`) -/

theorem bn254_isLt_bound_ok : 2 ^ (252 + 1) ≤ BN254_P := by decide

theorem bls12_381_isLt_bound_ok : 2 ^ (253 + 1) ≤ BLS12_381_P := by decide

theorem goldilocks_isLt_bound_ok : 2 ^ (62 + 1) ≤ GOLDILOCKS_P := by decide

/-! ### The bound `2^(n+1) ≤ p` is necessary -/

/-- With `p = 5` and `n = 2` (`2^(2+1) = 8 > 5`), for `a = 3`, `b = 0` (both below `2^2`)
we get `diff = 0 - 3 + 3 = 0`, and the bit pattern `[1, 0, 1]` (`1 + 4 = 5 ≡ 0`) satisfies
the system with top bit `1`: the gadget "proves" `3 < 0`. -/
theorem isLtBounded_overflow_forgeable_counterexample :
    ∃ w : Witness (Fp 5),
      Satisfies w (isLtBoundedConstraints 5 (LC.fromVar 1) (LC.fromVar 2) 2 [3, 4] 5) ∧
      (evalLC w (LC.fromVar 1)).val = 3 ∧ (evalLC w (LC.fromVar 2)).val = 0 ∧
      (evalLC w (LC.fromVar 1)).val < 2 ^ 2 ∧ (evalLC w (LC.fromVar 2)).val < 2 ^ 2 ∧
      w 5 = 1 ∧ ¬ ((3 : Nat) < 0) ∧ ¬ (2 ^ (2 + 1) ≤ 5) :=
  ⟨fun v => Fp.ofNat 5 ([1, 3, 0, 1, 0, 1].getD v 0), by decide⟩

end Achronyme.Gadgets
