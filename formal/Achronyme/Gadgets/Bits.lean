import Achronyme.Field.Fp
import Achronyme.R1CS.Simplify
import Achronyme.Gadgets.BoolOps

/-
  Phase 2A.2 — Bit decomposition: `RangeCheck`, `enforce_n_range` and `Decompose`.

  Mirrors `zkc/src/r1cs_backend/dispatch.rs:117-150` (`RangeCheck`),
  `zkc/src/r1cs_gadgets.rs:142-175` (`enforce_n_range`) and
  `zkc/src/r1cs_backend/dispatch.rs:386-428` (`Decompose`):

      for i in 0..n {
          enforce(bit_i, 1 - bit_i, 0)          -- bit_i ∈ {0, 1}
          sum = sum + bit_i * coeff; coeff *= 2
      }
      enforce_equal(src, sum)

  and the witness generator `WitnessOp::BitExtract` (`zkc/src/r1cs_witness.rs:132-145`):
  `bit_i := (canonical(src) >> i) & 1`.

  The key facts are that, as soon as `2 ^ n ≤ p`, the gadget forces the canonical
  representative of the source below `2 ^ n` *and* fully determines every bit wire (no
  under-constrained bit witnesses). Without that bound both properties fail
  (`rangeCheck_overflow_nonunique_counterexample`).
-/

namespace Achronyme.Gadgets

open Achronyme.Field Achronyme.R1CS

/-! ### Decidability of satisfaction (used by the concrete counterexamples) -/

instance instDecidableSatisfiesConstraint {F : Type} [PrimeField F] (w : Witness F)
    (c : Constraint F) : Decidable (SatisfiesConstraint w c) :=
  inferInstanceAs (Decidable (evalLC w c.a * evalLC w c.b = evalLC w c.c))

instance instDecidableSatisfies {F : Type} [PrimeField F] (w : Witness F) (sys : System F) :
    Decidable (Satisfies w sys) :=
  inferInstanceAs (Decidable (w Var.ONE = 1 ∧ ∀ c ∈ sys, SatisfiesConstraint w c))

/-- `5` is prime (modulus of the small counterexamples). -/
instance factPrime_five : FactPrime 5 where
  prime := by
    refine ⟨by decide, fun d hd => ?_⟩
    have hle := Nat.le_of_dvd (by decide) hd
    obtain ⟨k, hk⟩ := hd
    have hcases : d = 0 ∨ d = 1 ∨ d = 2 ∨ d = 3 ∨ d = 4 ∨ d = 5 := by omega
    rcases hcases with h | h | h | h | h | h <;> subst h <;> omega

variable {p : Nat} [FactPrime p]

/-! ### Definitions -/

/-- `∑ᵢ 2^(k+i) * bitVars[i]`: the running `sum` of the Rust loop when `coeff` starts at
`2^k`. -/
def bitSumLCFrom (p : Nat) [FactPrime p] (k : Nat) : List Var → LC (Fp p)
  | [] => []
  | b :: bs => (b, Fp.ofNat p (2 ^ k)) :: bitSumLCFrom p (k + 1) bs

/-- `∑_{i < n} 2^i * bitVars[i]` (`sum = sum + from_variable(bit_var) * coeff; coeff *= 2`). -/
def bitSumLC (p : Nat) [FactPrime p] (bitVars : List Var) : LC (Fp p) :=
  bitSumLCFrom p 0 bitVars

/-- One boolean enforcement `b * (1 - b) = 0` per bit wire. -/
def boolConstraints (p : Nat) [FactPrime p] (bitVars : List Var) : System (Fp p) :=
  bitVars.map (fun b => boolConstraint (LC.fromVar b))

/-- `IrInstruction::RangeCheck`: boolean bits plus `enforce_equal(val, sum)`. -/
def rangeCheckConstraints (p : Nat) [FactPrime p] (valLC : LC (Fp p)) (bitVars : List Var) :
    System (Fp p) :=
  boolConstraints p bitVars ++ [Constraint.eq valLC (bitSumLC p bitVars)]

/-- `IrInstruction::Decompose` / `enforce_n_range` on the materializing path of
`materialize_lc`: `enforce_equal(val, src)` then the decomposition of the fresh wire. -/
def decomposeConstraints (p : Nat) [FactPrime p] (valLC : LC (Fp p)) (srcVar : Var)
    (bitVars : List Var) : System (Fp p) :=
  materializeConstraint valLC srcVar :: rangeCheckConstraints p (LC.fromVar srcVar) bitVars

/-- `enforce_n_range` with the exact branching of `materialize_lc`: a linear combination
that already is a single variable is decomposed in place (no extra wire/constraint). -/
def enforceNRangeConstraints (p : Nat) [FactPrime p] (valLC : LC (Fp p)) (srcVar : Var)
    (bitVars : List Var) : System (Fp p) :=
  match LC.asSingleVar valLC with
  | some v => rangeCheckConstraints p (LC.fromVar v) bitVars
  | none => decomposeConstraints p valLC srcVar bitVars

/-- The natural number `∑ᵢ (w bitVars[i]).val * 2^i` (little-endian). -/
def natBitSum (w : Witness (Fp p)) : List Var → Nat
  | [] => 0
  | b :: bs => (w b).val + 2 * natBitSum w bs

/-- `WitnessOp::BitExtract` for every bit wire: `bitVars[i] ↦ (val / 2^i) % 2`. -/
def bitExtractWitness (p : Nat) [FactPrime p] (val : Nat) (bitVars : List Var)
    (w : Witness (Fp p)) : Witness (Fp p) :=
  match bitVars with
  | [] => w
  | b :: bs => updateWitness (bitExtractWitness p (val / 2) bs w) b (Fp.ofNat p (val % 2))

/-! ### Boolean field elements as naturals -/

theorem IsBool.val_le_one {x : Fp p} (h : IsBool x) : x.val ≤ 1 := by
  rcases h with h | h <;> rw [h] <;> simp

theorem isBool_ofNat_mod_two (n : Nat) : IsBool (Fp.ofNat p (n % 2)) := by
  rcases Nat.mod_two_eq_zero_or_one n with h | h
  · rw [h]; exact Or.inl Fp.ofNat_zero
  · rw [h]; exact Or.inr Fp.ofNat_one

theorem val_ofNat_mod_two (n : Nat) : (Fp.ofNat p (n % 2)).val = n % 2 := by
  have h1 := FactPrime.one_lt p
  exact Fp.val_ofNat_of_lt (by omega)

/-! ### `natBitSum` -/

omit [FactPrime p] in
theorem natBitSum_congr (w₁ w₂ : Witness (Fp p)) (bitVars : List Var)
    (h : ∀ b ∈ bitVars, w₁ b = w₂ b) : natBitSum w₁ bitVars = natBitSum w₂ bitVars := by
  induction bitVars with
  | nil => rfl
  | cons b bs ih =>
    simp only [natBitSum]
    rw [h b List.mem_cons_self, ih (fun v hv => h v (List.mem_cons_of_mem _ hv))]

/-- Boolean bits encode a number below `2 ^ n`. -/
theorem natBitSum_lt_two_pow (w : Witness (Fp p)) (bitVars : List Var)
    (hb : ∀ b ∈ bitVars, IsBool (w b)) : natBitSum w bitVars < 2 ^ bitVars.length := by
  induction bitVars with
  | nil => simp [natBitSum]
  | cons b bs ih =>
    have h1 := (hb b List.mem_cons_self).val_le_one
    have h2 := ih (fun v hv => hb v (List.mem_cons_of_mem _ hv))
    simp only [natBitSum, List.length_cons, Nat.pow_succ]
    omega

/-- Boolean bits are the binary digits of their sum. -/
theorem natBitSum_testBit (w : Witness (Fp p)) (bitVars : List Var)
    (hb : ∀ b ∈ bitVars, IsBool (w b)) (i : Nat) (hi : i < bitVars.length) :
    (w (bitVars[i]'hi)).val = (natBitSum w bitVars / 2 ^ i) % 2 := by
  induction bitVars generalizing i with
  | nil => exact absurd hi (Nat.not_lt_zero _)
  | cons b bs ih =>
    have h1 := (hb b List.mem_cons_self).val_le_one
    cases i with
    | zero =>
      simp only [List.getElem_cons_zero, natBitSum, Nat.pow_zero, Nat.div_one]
      omega
    | succ j =>
      have hj : j < bs.length := by simpa using hi
      have hdiv : ((w b).val + 2 * natBitSum w bs) / 2 = natBitSum w bs := by omega
      simp only [List.getElem_cons_succ, natBitSum]
      rw [ih (fun v hv => hb v (List.mem_cons_of_mem _ hv)) j hj, Nat.pow_succ',
        ← Nat.div_div_eq_div_mul, hdiv]

/-! ### `bitSumLC` -/

theorem evalLC_bitSumLCFrom (w : Witness (Fp p)) (k : Nat) (bitVars : List Var) :
    evalLC w (bitSumLCFrom p k bitVars) = Fp.ofNat p (2 ^ k * natBitSum w bitVars) := by
  induction bitVars generalizing k with
  | nil =>
    simp only [bitSumLCFrom, natBitSum, evalLC_nil, Nat.mul_zero]
    exact Fp.ofNat_zero.symm
  | cons b bs ih =>
    have e : 2 ^ k * ((w b).val + 2 * natBitSum w bs) =
        2 ^ k * (w b).val + 2 ^ (k + 1) * natBitSum w bs := by
      rw [Nat.mul_add, Nat.pow_succ, Nat.mul_assoc]
    simp only [bitSumLCFrom, natBitSum, evalLC_cons]
    rw [ih, e, Fp.ofNat_add, Fp.ofNat_mul (2 ^ k), Fp.ofNat_val]

/-- The sum linear combination evaluates to the (reduced) natural bit sum. -/
theorem evalLC_bitSumLC (w : Witness (Fp p)) (bitVars : List Var) :
    evalLC w (bitSumLC p bitVars) = Fp.ofNat p (natBitSum w bitVars) := by
  unfold bitSumLC
  rw [evalLC_bitSumLCFrom, Nat.pow_zero, Nat.one_mul]

/-! ### Equational form of the systems -/

theorem boolConstraints_sat_iff (w : Witness (Fp p)) (bitVars : List Var) :
    Satisfies w (boolConstraints p bitVars) ↔
      w Var.ONE = 1 ∧ ∀ b ∈ bitVars, IsBool (w b) := by
  induction bitVars with
  | nil =>
    show Satisfies w [] ↔ _
    rw [sat_nil]
    exact ⟨fun h => ⟨h, fun b hb => by cases hb⟩, fun h => h.1⟩
  | cons b bs ih =>
    show Satisfies w (boolConstraint (LC.fromVar b) :: boolConstraints p bs) ↔ _
    rw [sat_cons, ih]
    constructor
    · rintro ⟨hc, h1, hrest⟩
      refine ⟨h1, fun v hv => ?_⟩
      rcases List.mem_cons.mp hv with e | e
      · rw [e, ← evalLC_fromVar w b]
        exact (boolConstraint_sat_iff h1).mp hc
      · exact hrest v e
    · rintro ⟨h1, hall⟩
      refine ⟨(boolConstraint_sat_iff h1).mpr ?_, h1,
        fun v hv => hall v (List.mem_cons_of_mem _ hv)⟩
      rw [evalLC_fromVar]
      exact hall b List.mem_cons_self

/-- The `RangeCheck` system in equational form. -/
theorem rangeCheck_sat_iff (valLC : LC (Fp p)) (bitVars : List Var) (w : Witness (Fp p)) :
    Satisfies w (rangeCheckConstraints p valLC bitVars) ↔
      w Var.ONE = 1 ∧ (∀ b ∈ bitVars, IsBool (w b)) ∧
      evalLC w valLC = Fp.ofNat p (natBitSum w bitVars) := by
  unfold rangeCheckConstraints
  rw [sat_append, boolConstraints_sat_iff, sat_cons, sat_nil]
  constructor
  · rintro ⟨⟨h1, hb⟩, hc, _⟩
    rw [satisfiesConstraint_eq_iff w _ _ h1, evalLC_bitSumLC] at hc
    exact ⟨h1, hb, hc⟩
  · rintro ⟨h1, hb, hc⟩
    refine ⟨⟨h1, hb⟩, ?_, h1⟩
    rw [satisfiesConstraint_eq_iff w _ _ h1, evalLC_bitSumLC]
    exact hc

/-- Satisfaction of a range check only depends on the constant wire, the bit wires and the
*value* of the checked linear combination. -/
theorem rangeCheck_sat_congr {valLC₁ valLC₂ : LC (Fp p)} {bitVars : List Var}
    {w₁ w₂ : Witness (Fp p)} (hone : w₁ Var.ONE = w₂ Var.ONE)
    (hbits : ∀ b ∈ bitVars, w₁ b = w₂ b) (hval : evalLC w₁ valLC₁ = evalLC w₂ valLC₂)
    (hsat : Satisfies w₁ (rangeCheckConstraints p valLC₁ bitVars)) :
    Satisfies w₂ (rangeCheckConstraints p valLC₂ bitVars) := by
  obtain ⟨h1, hb, hc⟩ := (rangeCheck_sat_iff valLC₁ bitVars w₁).mp hsat
  refine (rangeCheck_sat_iff valLC₂ bitVars w₂).mpr ⟨hone ▸ h1, fun b hmem => ?_, ?_⟩
  · rw [← hbits b hmem]
    exact hb b hmem
  · rw [← hval, hc, natBitSum_congr w₁ w₂ bitVars hbits]

/-! ### Soundness and uniqueness -/

/-- Soundness of `RangeCheck`: when `2 ^ n ≤ p`, the canonical value of the source is the
natural bit sum, lies below `2 ^ n`, and every bit wire is the corresponding binary digit. -/
theorem rangeCheck_sound (valLC : LC (Fp p)) (bitVars : List Var) (w : Witness (Fp p))
    (hp : 2 ^ bitVars.length ≤ p)
    (hsat : Satisfies w (rangeCheckConstraints p valLC bitVars)) :
    (evalLC w valLC).val = natBitSum w bitVars ∧
    (evalLC w valLC).val < 2 ^ bitVars.length ∧
    ∀ (i : Nat) (hi : i < bitVars.length),
      (w (bitVars[i]'hi)).val = ((evalLC w valLC).val / 2 ^ i) % 2 := by
  obtain ⟨_, hb, hc⟩ := (rangeCheck_sat_iff valLC bitVars w).mp hsat
  have hlt := natBitSum_lt_two_pow w bitVars hb
  have hval : (evalLC w valLC).val = natBitSum w bitVars := by
    rw [hc]
    exact Fp.val_ofNat_of_lt (Nat.lt_of_lt_of_le hlt hp)
  refine ⟨hval, hval ▸ hlt, fun i hi => ?_⟩
  rw [hval]
  exact natBitSum_testBit w bitVars hb i hi

/-- No under-constrained bit witnesses: when `2 ^ n ≤ p`, two satisfying witnesses that
agree on the value of the source agree on every bit wire. -/
theorem rangeCheck_bits_unique (valLC : LC (Fp p)) (bitVars : List Var)
    (w₁ w₂ : Witness (Fp p)) (hp : 2 ^ bitVars.length ≤ p)
    (h₁ : Satisfies w₁ (rangeCheckConstraints p valLC bitVars))
    (h₂ : Satisfies w₂ (rangeCheckConstraints p valLC bitVars))
    (hval : evalLC w₁ valLC = evalLC w₂ valLC) :
    ∀ b ∈ bitVars, w₁ b = w₂ b := by
  intro b hb
  obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hb
  apply Fp.ext
  rw [(rangeCheck_sound valLC bitVars w₁ hp h₁).2.2 i hi,
    (rangeCheck_sound valLC bitVars w₂ hp h₂).2.2 i hi, hval]

/-! ### The `BitExtract` witness -/

theorem bitExtractWitness_of_not_mem (val : Nat) (bitVars : List Var) (w : Witness (Fp p))
    {v : Var} (hv : v ∉ bitVars) : bitExtractWitness p val bitVars w v = w v := by
  induction bitVars generalizing val with
  | nil => rfl
  | cons b bs ih =>
    have hne : v ≠ b := fun e => hv (e ▸ List.mem_cons_self)
    have hnm : v ∉ bs := fun e => hv (List.mem_cons_of_mem _ e)
    show updateWitness _ b _ v = w v
    rw [updateWitness_of_ne _ _ hne, ih (val / 2) hnm]

/-- Each bit wire receives the corresponding binary digit (`r1cs_witness.rs:140-144`). -/
theorem bitExtractWitness_getElem (val : Nat) (bitVars : List Var) (w : Witness (Fp p))
    (hnd : bitVars.Nodup) (i : Nat) (hi : i < bitVars.length) :
    bitExtractWitness p val bitVars w (bitVars[i]'hi) = Fp.ofNat p ((val / 2 ^ i) % 2) := by
  induction bitVars generalizing val i with
  | nil => exact absurd hi (Nat.not_lt_zero _)
  | cons b bs ih =>
    obtain ⟨hnb, hnd'⟩ := List.nodup_cons.mp hnd
    cases i with
    | zero =>
      simp only [List.getElem_cons_zero, Nat.pow_zero, Nat.div_one]
      exact updateWitness_self _ b _
    | succ j =>
      have hj : j < bs.length := by simpa using hi
      have hne : bs[j] ≠ b := fun e => hnb (e ▸ List.getElem_mem hj)
      simp only [List.getElem_cons_succ]
      show updateWitness _ b _ bs[j] = _
      rw [updateWitness_of_ne _ _ hne, ih (val / 2) hnd' j hj, Nat.pow_succ',
        Nat.div_div_eq_div_mul]

theorem bitExtractWitness_isBool (val : Nat) (bitVars : List Var) (w : Witness (Fp p))
    (hnd : bitVars.Nodup) : ∀ b ∈ bitVars, IsBool (bitExtractWitness p val bitVars w b) := by
  intro b hb
  obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hb
  rw [bitExtractWitness_getElem val bitVars w hnd i hi]
  exact isBool_ofNat_mod_two _

/-- The extracted bits recompose to `val mod 2 ^ n`. -/
theorem natBitSum_bitExtractWitness (val : Nat) (bitVars : List Var) (w : Witness (Fp p))
    (hnd : bitVars.Nodup) :
    natBitSum (bitExtractWitness p val bitVars w) bitVars = val % 2 ^ bitVars.length := by
  induction bitVars generalizing val with
  | nil => simp [natBitSum, Nat.mod_one]
  | cons b bs ih =>
    obtain ⟨hnb, hnd'⟩ := List.nodup_cons.mp hnd
    have htail : natBitSum (bitExtractWitness p val (b :: bs) w) bs =
        natBitSum (bitExtractWitness p (val / 2) bs w) bs :=
      natBitSum_congr _ _ bs (fun v hv =>
        updateWitness_of_ne _ _ (fun e => hnb (e ▸ hv)))
    have hhead : bitExtractWitness p val (b :: bs) w b = Fp.ofNat p (val % 2) :=
      updateWitness_self _ b _
    simp only [natBitSum, List.length_cons]
    rw [htail, hhead, ih (val / 2) hnd', val_ofNat_mod_two, Nat.pow_succ', Nat.mod_mul]

theorem evalLC_bitExtractWitness (val : Nat) (bitVars : List Var) (w : Witness (Fp p))
    (lc : LC (Fp p)) (h : ∀ b ∈ bitVars, ¬ LC.mentions lc b) :
    evalLC (bitExtractWitness p val bitVars w) lc = evalLC w lc :=
  evalLC_congr _ _ lc (fun v hv =>
    bitExtractWitness_of_not_mem val bitVars w (fun hmem => h v hmem hv))

/-- Completeness of `RangeCheck`: for a source value below `2 ^ n`, the Rust witness
generator satisfies the system and only touches the (fresh, distinct) bit wires.
No relation between `2 ^ n` and `p` is needed for this direction. -/
theorem rangeCheck_complete (valLC : LC (Fp p)) (bitVars : List Var) (w : Witness (Fp p))
    (h1 : w Var.ONE = 1) (hlt : (evalLC w valLC).val < 2 ^ bitVars.length)
    (hnd : bitVars.Nodup)
    (hfresh : ∀ b ∈ bitVars, b ≠ Var.ONE ∧ ¬ LC.mentions valLC b) :
    Satisfies (bitExtractWitness p (evalLC w valLC).val bitVars w)
      (rangeCheckConstraints p valLC bitVars) ∧
    (∀ v, v ∉ bitVars → bitExtractWitness p (evalLC w valLC).val bitVars w v = w v) := by
  refine ⟨?_, fun v hv => bitExtractWitness_of_not_mem _ bitVars w hv⟩
  rw [rangeCheck_sat_iff]
  refine ⟨?_, bitExtractWitness_isBool _ bitVars w hnd, ?_⟩
  · rw [bitExtractWitness_of_not_mem _ bitVars w (fun hmem => (hfresh _ hmem).1 rfl)]
    exact h1
  · rw [evalLC_bitExtractWitness _ bitVars w valLC (fun b hb => (hfresh b hb).2),
      natBitSum_bitExtractWitness _ bitVars w hnd, Nat.mod_eq_of_lt hlt, Fp.ofNat_val]

/-! ### `Decompose` / `enforce_n_range` -/

/-- The materializing path is the plain range check plus the definition of the source
wire. -/
theorem decompose_sat_iff (valLC : LC (Fp p)) (srcVar : Var) (bitVars : List Var)
    (w : Witness (Fp p)) :
    Satisfies w (decomposeConstraints p valLC srcVar bitVars) ↔
      w srcVar = evalLC w valLC ∧ Satisfies w (rangeCheckConstraints p valLC bitVars) := by
  unfold decomposeConstraints
  rw [sat_cons]
  constructor
  · rintro ⟨hm, hr⟩
    have hsrc := (materializeConstraint_sat_iff hr.1).mp hm
    exact ⟨hsrc, rangeCheck_sat_congr rfl (fun _ _ => rfl)
      ((evalLC_fromVar w srcVar).trans hsrc) hr⟩
  · rintro ⟨hsrc, hr⟩
    exact ⟨(materializeConstraint_sat_iff hr.1).mpr hsrc,
      rangeCheck_sat_congr rfl (fun _ _ => rfl)
        ((evalLC_fromVar w srcVar).trans hsrc).symm hr⟩

/-- Bridge lemma: whichever branch `materialize_lc` takes, `enforce_n_range` implies the
plain range check on the original linear combination. -/
theorem enforceNRange_sat_rangeCheck (valLC : LC (Fp p)) (srcVar : Var) (bitVars : List Var)
    (w : Witness (Fp p))
    (hsat : Satisfies w (enforceNRangeConstraints p valLC srcVar bitVars)) :
    Satisfies w (rangeCheckConstraints p valLC bitVars) := by
  unfold enforceNRangeConstraints at hsat
  split at hsat
  · next v hv =>
    exact rangeCheck_sat_congr rfl (fun _ _ => rfl)
      ((evalLC_fromVar w v).trans ((asSingleVar_some_eval hv).2 w).symm) hsat
  · exact ((decompose_sat_iff valLC srcVar bitVars w).mp hsat).2

/-- Bridge lemma (single-variable branch): no extra wire, the system *is* the range check
of that variable, which is equivalent to the range check of the original combination. -/
theorem enforceNRange_singleVar_sat_iff (valLC : LC (Fp p)) (srcVar v : Var)
    (bitVars : List Var) (w : Witness (Fp p)) (hv : LC.asSingleVar valLC = some v) :
    Satisfies w (enforceNRangeConstraints p valLC srcVar bitVars) ↔
      Satisfies w (rangeCheckConstraints p valLC bitVars) := by
  have he : evalLC w (LC.fromVar v) = evalLC w valLC :=
    (evalLC_fromVar w v).trans ((asSingleVar_some_eval hv).2 w).symm
  unfold enforceNRangeConstraints
  rw [hv]
  exact ⟨rangeCheck_sat_congr rfl (fun _ _ => rfl) he,
    rangeCheck_sat_congr rfl (fun _ _ => rfl) he.symm⟩

/-- Soundness and bit uniqueness of `Decompose`. -/
theorem decompose_sound_unique (valLC : LC (Fp p)) (srcVar : Var) (bitVars : List Var)
    (w : Witness (Fp p)) (hp : 2 ^ bitVars.length ≤ p)
    (hsat : Satisfies w (decomposeConstraints p valLC srcVar bitVars)) :
    w srcVar = evalLC w valLC ∧
    (evalLC w valLC).val = natBitSum w bitVars ∧
    (evalLC w valLC).val < 2 ^ bitVars.length ∧
    (∀ (i : Nat) (hi : i < bitVars.length),
      (w (bitVars[i]'hi)).val = ((evalLC w valLC).val / 2 ^ i) % 2) ∧
    (∀ w' : Witness (Fp p), Satisfies w' (decomposeConstraints p valLC srcVar bitVars) →
      evalLC w' valLC = evalLC w valLC → w' srcVar = w srcVar ∧ ∀ b ∈ bitVars, w' b = w b) := by
  obtain ⟨hsrc, hr⟩ := (decompose_sat_iff valLC srcVar bitVars w).mp hsat
  obtain ⟨hv, hlt, hbits⟩ := rangeCheck_sound valLC bitVars w hp hr
  refine ⟨hsrc, hv, hlt, hbits, fun w' hsat' hval => ?_⟩
  obtain ⟨hsrc', hr'⟩ := (decompose_sat_iff valLC srcVar bitVars w').mp hsat'
  exact ⟨by rw [hsrc', hsrc, hval],
    rangeCheck_bits_unique valLC bitVars w' w hp hr' hr hval⟩

/-- Soundness of `enforce_n_range` (both branches of `materialize_lc`). -/
theorem enforceNRange_sound (valLC : LC (Fp p)) (srcVar : Var) (bitVars : List Var)
    (w : Witness (Fp p)) (hp : 2 ^ bitVars.length ≤ p)
    (hsat : Satisfies w (enforceNRangeConstraints p valLC srcVar bitVars)) :
    (evalLC w valLC).val < 2 ^ bitVars.length :=
  (rangeCheck_sound valLC bitVars w hp
    (enforceNRange_sat_rangeCheck valLC srcVar bitVars w hsat)).2.1

/-- The witness of `Decompose`: `AssignLC` for the source wire, then `BitExtract`s. -/
def decomposeWitness (p : Nat) [FactPrime p] (valLC : LC (Fp p)) (srcVar : Var)
    (bitVars : List Var) (w : Witness (Fp p)) : Witness (Fp p) :=
  bitExtractWitness p (evalLC w valLC).val bitVars (updateWitness w srcVar (evalLC w valLC))

/-- Completeness of `Decompose` with the Rust witness generator. -/
theorem decompose_complete (valLC : LC (Fp p)) (srcVar : Var) (bitVars : List Var)
    (w : Witness (Fp p)) (h1 : w Var.ONE = 1)
    (hlt : (evalLC w valLC).val < 2 ^ bitVars.length)
    (hsrcOne : srcVar ≠ Var.ONE) (hsrcVal : ¬ LC.mentions valLC srcVar)
    (hsrcBits : srcVar ∉ bitVars) (hnd : bitVars.Nodup)
    (hfresh : ∀ b ∈ bitVars, b ≠ Var.ONE ∧ ¬ LC.mentions valLC b) :
    Satisfies (decomposeWitness p valLC srcVar bitVars w)
      (decomposeConstraints p valLC srcVar bitVars) ∧
    (∀ v, v ≠ srcVar → v ∉ bitVars → decomposeWitness p valLC srcVar bitVars w v = w v) ∧
    (∀ (i : Nat) (hi : i < bitVars.length),
      decomposeWitness p valLC srcVar bitVars w (bitVars[i]'hi) =
        Fp.ofNat p (((evalLC w valLC).val / 2 ^ i) % 2)) := by
  have hev : evalLC (updateWitness w srcVar (evalLC w valLC)) valLC = evalLC w valLC :=
    evalLC_updateWitness w valLC srcVar _ hsrcVal
  have h1' : updateWitness w srcVar (evalLC w valLC) Var.ONE = 1 :=
    (updateWitness_of_ne w _ (Ne.symm hsrcOne)).trans h1
  obtain ⟨hsat, hframe⟩ := rangeCheck_complete valLC bitVars
    (updateWitness w srcVar (evalLC w valLC)) h1' (by rw [hev]; exact hlt) hnd hfresh
  rw [hev] at hsat hframe
  refine ⟨(decompose_sat_iff valLC srcVar bitVars _).mpr ⟨?_, hsat⟩, fun v hv hvb => ?_,
    fun i hi => bitExtractWitness_getElem _ bitVars _ hnd i hi⟩
  · show bitExtractWitness p _ bitVars _ srcVar = evalLC (bitExtractWitness p _ bitVars _) valLC
    rw [hframe srcVar hsrcBits, updateWitness_self,
      evalLC_bitExtractWitness _ bitVars _ valLC (fun b hb => (hfresh b hb).2), hev]
  · exact (hframe v hvb).trans (updateWitness_of_ne w _ hv)

/-! ### The bound `2 ^ n ≤ p` is necessary -/

/-- With `p = 5` and `n = 3` bits (`2 ^ 3 = 8 > 5`) the range check of the value `0` is
satisfied by the bit patterns `[0,0,0]` and `[1,0,1]` (`1 + 4 = 5 ≡ 0`): the bits are
under-constrained and the "range" wraps around the modulus. -/
theorem rangeCheck_overflow_nonunique_counterexample :
    ∃ w₁ w₂ : Witness (Fp 5),
      Satisfies w₁ (rangeCheckConstraints 5 (LC.fromVar 4) [1, 2, 3]) ∧
      Satisfies w₂ (rangeCheckConstraints 5 (LC.fromVar 4) [1, 2, 3]) ∧
      evalLC w₁ (LC.fromVar 4) = 0 ∧ evalLC w₂ (LC.fromVar 4) = 0 ∧
      [w₁ 1, w₁ 2, w₁ 3] = [0, 0, 0] ∧ [w₂ 1, w₂ 2, w₂ 3] = [1, 0, 1] ∧
      w₁ 1 ≠ w₂ 1 ∧ ¬ (2 ^ 3 ≤ 5) :=
  ⟨fun v => Fp.ofNat 5 ([1, 0, 0, 0, 0].getD v 0),
   fun v => Fp.ofNat 5 ([1, 1, 0, 1, 0].getD v 0), by decide⟩

end Achronyme.Gadgets
