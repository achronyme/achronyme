import Achronyme.Field.PrimeField
import Achronyme.Field.Fp
import Achronyme.Field.GrindRing
import Achronyme.R1CS.Core
import Achronyme.R1CS.Compact
import Achronyme.Gadgets.Plonkish

/-!
  Phase 4 — pre-release 1.0.3 audit: formal counterexamples and soundness theorems.

  Each section pairs the *negative* result (a machine-checked counterexample showing the
  audited behaviour is unsound) with the *positive* result (the repaired behaviour is sound).

  1. `compact_referenced` empty-pool bypass (`constraints/src/r1cs/compact.rs`).
  2. Cross-field BN254 → BLS12-381 constant folding.
  3. 254-bit decomposition wraparound when BLS12-381's cap is applied to BN254.
  4. Halo2 out-of-bounds `instance_row` zero padding, uncovered public inputs and
     Plonkish out-of-bounds copy constraints.
  5. `IntDiv` / `IntMod` (`zkc/src/r1cs_backend/int_divmod.rs`) are sound without a
     separate range check on `lhs`.
-/

namespace Achronyme.Soundness

open Achronyme.Field Achronyme.R1CS Achronyme.Gadgets

/-! ## 1. `compact_referenced` empty-pool bypass -/

section Compact

variable {F : Type} [PrimeField F]

/-- The boolean constraint `x * (x - 1) = 0`. -/
def boolConstraint (x : Var) : Constraint F :=
  ⟨LC.fromVar x, [(x, 1), (Var.ONE, -1)], []⟩

/-- A non-empty constraint system: wire 1 is boolean. -/
def boolSystem : System F := [boolConstraint 1]

/-- The buggy compaction: when the constraint pool is (wrongly) seen as empty, every
constraint is dropped. -/
def compactEmptyPoolBuggy (_sys : System F) : System F := []

/-- The invalid witness: `w 0 = 1`, `w 1 = 2`. -/
def invalidBoolWitness : Witness F := fun v => if v = 0 then 1 else if v = 1 then 1 + 1 else 0

/-- The boolean system is exactly the booleanity of wire 1. -/
theorem boolSystem_satisfies_iff (w : Witness F) :
    Satisfies w (boolSystem (F := F)) ↔ w Var.ONE = 1 ∧ (w 1 = 0 ∨ w 1 = 1) := by
  have key : w Var.ONE = 1 →
      (SatisfiesConstraint w (boolConstraint 1) ↔ (w 1 = 0 ∨ w 1 = 1)) := by
    intro h1
    rw [← PrimeField.bool_mul_sub_self_eq_zero]
    show evalLC w (LC.fromVar 1) * evalLC w [(1, 1), (Var.ONE, -1)] = evalLC w [] ↔ _
    simp only [LC.fromVar, evalLC_cons, evalLC_nil]
    rw [h1]
    constructor <;> intro h <;> grind
  unfold Satisfies boolSystem
  constructor
  · rintro ⟨h1, h⟩
    exact ⟨h1, (key h1).mp (h _ (List.mem_singleton.mpr rfl))⟩
  · rintro ⟨h1, h⟩
    refine ⟨h1, fun c hc => ?_⟩
    rw [List.mem_singleton.mp hc]
    exact (key h1).mpr h

/-- A witness with `w 1 = 2` is rejected by the boolean system in characteristic `≠ 2`. -/
theorem boolSystem_rejects_two (h2 : (1 + 1 : F) ≠ 0) (w : Witness F) (hw : w 1 = 1 + 1) :
    ¬ Satisfies w (boolSystem (F := F)) := by
  intro hs
  obtain ⟨_, h | h⟩ := (boolSystem_satisfies_iff w).mp hs
  · exact h2 (hw.symm.trans h)
  · rw [hw] at h
    exact PrimeField.zero_ne_one (F := F) (by grind)

/-- **Empty-pool bypass is unsound.** The invalid witness `w 1 = 2` (neither `0` nor `1`)
fails the original system yet satisfies the compacted system `[]`. -/
theorem compact_empty_pool_unsound (h2 : (1 + 1 : F) ≠ 0) :
    ∃ w : Witness F, w 1 = 1 + 1 ∧ w 1 ≠ 0 ∧ w 1 ≠ 1 ∧
      ¬ Satisfies w (boolSystem (F := F)) ∧
      Satisfies w (compactEmptyPoolBuggy (boolSystem (F := F))) := by
  have hw : (invalidBoolWitness (F := F)) 1 = 1 + 1 := rfl
  have hrej := boolSystem_rejects_two h2 invalidBoolWitness hw
  refine ⟨invalidBoolWitness, hw, ?_, ?_, hrej, rfl, fun c hc => nomatch hc⟩
  · exact fun h => hrej ((boolSystem_satisfies_iff _).mpr ⟨rfl, Or.inl h⟩)
  · exact fun h => hrej ((boolSystem_satisfies_iff _).mpr ⟨rfl, Or.inr h⟩)

/-- The bypass breaks equisatisfiability as soon as wire 1 is public. -/
theorem compact_empty_pool_not_equisatisfiable (h2 : (1 + 1 : F) ≠ 0) :
    ¬ Equisatisfiable 1 (boolSystem (F := F)) (compactEmptyPoolBuggy (boolSystem (F := F))) := by
  rintro ⟨_, hback⟩
  obtain ⟨w₁, hs, hagree⟩ := hback invalidBoolWitness ⟨rfl, fun c hc => nomatch hc⟩
  exact boolSystem_rejects_two h2 w₁ (hagree 1 (Nat.le_refl 1)) hs

/-- Concrete instance over `Fp p` for every prime `p > 2`. -/
theorem compact_empty_pool_unsound_fp (p : Nat) [FactPrime p] (hp : 2 < p) :
    ∃ w : Witness (Fp p), (w 1).val = 2 ∧
      ¬ Satisfies w (boolSystem (F := Fp p)) ∧
      Satisfies w (compactEmptyPoolBuggy (boolSystem (F := Fp p))) := by
  have hval : ((1 + 1 : Fp p)).val = 2 := by
    rw [Fp.val_add, Fp.val_one]
    exact Nat.mod_eq_of_lt hp
  have h2 : (1 + 1 : Fp p) ≠ 0 := by
    intro h
    rw [h, Fp.val_zero] at hval
    exact absurd hval (by decide)
  obtain ⟨w, hw, _, _, hrej, hsat⟩ := compact_empty_pool_unsound (F := Fp p) h2
  exact ⟨w, by rw [hw]; exact hval, hrej, hsat⟩

/-- A left inverse of a wire renaming (`0` outside its range). -/
noncomputable def leftInverse (f : Var → Var) (n : Var) : Var :=
  open Classical in if h : ∃ v, f v = n then Classical.choose h else 0

theorem leftInverse_apply {f : Var → Var} (hinj : ∀ a b, f a = f b → a = b) (v : Var) :
    leftInverse f (f v) = v := by
  have h : ∃ u, f u = f v := ⟨v, rfl⟩
  unfold leftInverse
  rw [dite_eq_left h]
  exact hinj _ _ (Classical.choose_spec h)

/-- Witness-level form: under an injective compaction that keeps *every* pool constraint,
a witness satisfies the pool iff its gathered projection satisfies the compacted pool. -/
theorem compact_preserves_pool_satisfies_iff {f : Var → Var} (sys : System F)
    (hinj : ∀ a b, f a = f b → a = b) (hone : f Var.ONE = Var.ONE) (w : Witness F) :
    Satisfies w sys ↔ Satisfies (fun n => w (leftInverse f n)) (remapSystem f sys) :=
  satisfies_remapSystem_gather_iff w hone
    (by have h := leftInverse_apply hinj Var.ONE; rw [hone] at h; exact h)
    (fun _ _ v _ => leftInverse_apply hinj v)

/-- **Preserving the pool is sound.** An injective wire compaction fixing the constant and
public wires, applied to *all* pool constraints, is equisatisfiable with the original. -/
theorem compact_preserves_pool_sound {numPub : Nat} {f : Var → Var} (sys : System F)
    (hinj : ∀ a b, f a = f b → a = b) (hfix : ∀ v, v ≤ numPub → f v = v) :
    Equisatisfiable numPub sys (remapSystem f sys) :=
  remap_equisatisfiable (gather := leftInverse f) hfix
    (fun v hv => by have h := leftInverse_apply hinj v; rw [hfix v hv] at h; exact h)
    (fun _ _ v _ => leftInverse_apply hinj v)

end Compact

/-! ## 2. Cross-field BN254 → BLS12-381 constant folding -/

/-- The BN254 scalar-field modulus. -/
def pBN254 : Nat :=
  21888242871839275222246405745257275088548364400416034343698204186575808495617

/-- The BLS12-381 scalar-field modulus. -/
def pBLS381 : Nat :=
  52435875175126190479447740508185965837690552500527637822603658699938581184513

/-- The Goldilocks modulus `2^64 - 2^32 + 1`. -/
def pGoldilocks : Nat := 18446744069414584321

theorem pBN254_eq : pBN254 = BN254_P := by decide

theorem pBLS381_eq : pBLS381 = BLS12_381_P := by decide

theorem pGoldilocks_eq : pGoldilocks = GOLDILOCKS_P := by decide

theorem bn254_lt_bls381 : pBN254 < pBLS381 := by decide

/-- The canonical BN254 representative of `-1` is already reduced in BLS12-381 but is not
`-1` there: a constant folded in BN254 and reused in BLS12-381 changes meaning. -/
theorem bn254_neg_one_not_bls381_neg_one :
    pBN254 - 1 < pBLS381 ∧ ((pBN254 - 1) + 1) % pBLS381 ≠ 0 := by decide

/-- Likewise the BN254 inverse of two is not the BLS12-381 inverse of two. -/
theorem bn254_inv_two_not_bls381_inv_two :
    let inv2 := (pBN254 + 1) / 2
    inv2 < pBLS381 ∧ (2 * inv2) % pBN254 = 1 ∧ (2 * inv2) % pBLS381 ≠ 1 := by decide

/-! ## 3. 254-bit decomposition wraparound on BN254 -/

theorem bn254_lt_pow254 : pBN254 < 2 ^ 254 := by decide

/-- With a 254-bit cap on BN254, two distinct bit patterns encode the same field element. -/
theorem bn254_range_254_non_unique :
    ∃ a b : Nat, a < 2 ^ 254 ∧ b < 2 ^ 254 ∧ a ≠ b ∧ a % pBN254 = b % pBN254 :=
  ⟨0, pBN254, by decide, by decide, by decide, by decide⟩

/-- When `2^n ≤ p`, an `n`-bit decomposition is unique modulo `p`. -/
theorem range_lt_prime_unique (p n : Nat) (hp : 2 ^ n ≤ p) (a b : Nat)
    (ha : a < 2 ^ n) (hb : b < 2 ^ n) (h : a % p = b % p) : a = b := by
  rw [Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le ha hp),
    Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le hb hp)] at h
  exact h

/-- The sound caps: 253 bits on BN254, 254 bits on BLS12-381. -/
theorem bn254_range_253_unique (a b : Nat) (ha : a < 2 ^ 253) (hb : b < 2 ^ 253)
    (h : a % pBN254 = b % pBN254) : a = b :=
  range_lt_prime_unique pBN254 253 (by decide) a b ha hb h

theorem bls381_range_254_unique (a b : Nat) (ha : a < 2 ^ 254) (hb : b < 2 ^ 254)
    (h : a % pBLS381 = b % pBLS381) : a = b :=
  range_lt_prime_unique pBLS381 254 (by decide) a b ha hb h

/-! ## 4. Halo2 instance rows and Plonkish copy constraints -/

section Halo2

variable {F : Type} [PrimeField F]

/-- Zero-padded instance column lookup (rows past the public inputs read as `0`). -/
def instanceZeroPad (pub : Array F) (i : Nat) : F :=
  if h : i < pub.size then pub[i] else 0

/-- A copy constraint between a witness cell and a row of the instance column. -/
structure InstanceCopy where
  cell : Nat
  instRow : Nat

/-- Every instance copy holds against the given instance column. -/
def InstanceCopiesSat (inst : Nat → F) (wit : Nat → F) (copies : List InstanceCopy) : Prop :=
  ∀ c ∈ copies, wit c.cell = inst c.instRow

theorem instanceZeroPad_of_lt {pub : Array F} {i : Nat} (h : i < pub.size) :
    instanceZeroPad pub i = pub[i] := dite_eq_left h

theorem instanceZeroPad_of_ge {pub : Array F} {i : Nat} (h : pub.size ≤ i) :
    instanceZeroPad pub i = 0 := dite_eq_right (Nat.not_lt.mpr h)

/-- **Out-of-bounds `instance_row` is unsound under zero padding.** Such a copy pins the
witness cell to `0` whatever the public inputs are; concretely the same witness and copy
set accept the two distinct public inputs `[0]` and `[1]`. -/
theorem halo2_oob_instance_zero_pad_unsound :
    (∀ (pub : Array F) (wit : Nat → F) (copies : List InstanceCopy) (c : InstanceCopy),
        c ∈ copies → pub.size ≤ c.instRow →
        InstanceCopiesSat (instanceZeroPad pub) wit copies → wit c.cell = 0) ∧
    ∃ (pub pub' : Array F) (wit : Nat → F) (copies : List InstanceCopy),
      pub ≠ pub' ∧
      (∀ c ∈ copies, pub.size ≤ c.instRow ∧ pub'.size ≤ c.instRow) ∧
      InstanceCopiesSat (instanceZeroPad pub) wit copies ∧
      InstanceCopiesSat (instanceZeroPad pub') wit copies := by
  refine ⟨fun pub wit copies c hc hoob hsat => ?_, #[0], #[1], fun _ => 0, [⟨0, 1⟩], ?_, ?_, ?_, ?_⟩
  · rw [hsat c hc, instanceZeroPad_of_ge hoob]
  · intro h
    have h0 : instanceZeroPad #[(0 : F)] 0 = instanceZeroPad #[(1 : F)] 0 := by rw [h]
    exact PrimeField.zero_ne_one (F := F) h0
  · intro c hc
    rw [List.mem_singleton.mp hc]
    exact ⟨Nat.le_refl 1, Nat.le_refl 1⟩
  · intro c hc
    rw [List.mem_singleton.mp hc]
    exact (instanceZeroPad_of_ge (Nat.le_refl 1)).symm
  · intro c hc
    rw [List.mem_singleton.mp hc]
    exact (instanceZeroPad_of_ge (Nat.le_refl 1)).symm

/-- Changing an uncovered public input does not change any instance copy. -/
theorem instanceCopiesSat_set_uncovered (pub : Array F) (j : Nat) (hj : j < pub.size) (v : F)
    (wit : Nat → F) (copies : List InstanceCopy) (hunc : ∀ c ∈ copies, c.instRow ≠ j) :
    InstanceCopiesSat (instanceZeroPad pub) wit copies ↔
      InstanceCopiesSat (instanceZeroPad (pub.set j v hj)) wit copies := by
  have key : ∀ c ∈ copies,
      instanceZeroPad (pub.set j v hj) c.instRow = instanceZeroPad pub c.instRow := by
    intro c hc
    have hne : j ≠ c.instRow := fun h => hunc c hc h.symm
    unfold instanceZeroPad
    by_cases hlt : c.instRow < pub.size
    · have hlt' : c.instRow < (pub.set j v hj).size := by rw [Array.size_set]; exact hlt
      rw [dite_eq_left hlt, dite_eq_left hlt', Array.getElem_set_ne hj hlt hne]
    · have hlt' : ¬ c.instRow < (pub.set j v hj).size := by rw [Array.size_set]; exact hlt
      rw [dite_eq_right hlt, dite_eq_right hlt']
  constructor
  · intro h c hc
    rw [key c hc]
    exact h c hc
  · intro h c hc
    rw [← key c hc]
    exact h c hc

/-- **An uncovered public input is forgeable.** If no instance copy targets row `j`, the
public input `pub[j]` can be flipped from `0` to `1` and every instance constraint still
holds for the same witness. -/
theorem halo2_uncovered_public_input_forgeable (pub : Array F) (j : Nat) (hj : j < pub.size)
    (h0 : pub[j] = 0) (wit : Nat → F) (copies : List InstanceCopy)
    (hunc : ∀ c ∈ copies, c.instRow ≠ j)
    (hsat : InstanceCopiesSat (instanceZeroPad pub) wit copies) :
    pub.set j 1 hj ≠ pub ∧
    (pub.set j 1 hj)[j]'(by rw [Array.size_set]; exact hj) = 1 ∧
    InstanceCopiesSat (instanceZeroPad (pub.set j 1 hj)) wit copies := by
  have hget : (pub.set j 1 hj)[j]'(by rw [Array.size_set]; exact hj) = 1 :=
    Array.getElem_set_self hj
  refine ⟨fun h => ?_, hget, (instanceCopiesSat_set_uncovered pub j hj 1 wit copies hunc).mp hsat⟩
  have h1 : (1 : F) = pub[j] := by
    rw [← hget]
    simp [h]
  exact PrimeField.zero_ne_one (F := F) (h1.trans h0).symm

/-- Zero-defaulting cell lookup: rows outside the table read as `0`. -/
def cellValZeroOOB (numRows : Nat) (T : Table F) (c : CellRef) : F :=
  if c.row < numRows then cellVal T c else 0

/-- A copy constraint checked with zero-defaulting lookups. -/
def CopySatZeroOOB (numRows : Nat) (T : Table F) (cp : CopyConstraint) : Prop :=
  cellValZeroOOB numRows T cp.left = cellValZeroOOB numRows T cp.right

/-- Both endpoints of a copy constraint lie inside the table. -/
def CopyInBounds (numRows : Nat) (cp : CopyConstraint) : Prop :=
  cp.left.row < numRows ∧ cp.right.row < numRows

/-- **Out-of-bounds copies are unsound under zero defaulting.** A copy `(valid, oob)` is
accepted exactly when the valid cell is `0` — the real content of `oob` is never read — and
concretely it is accepted with `val = 0` while the two real cells differ. -/
theorem plonkish_oob_copy_zero_unsound :
    (∀ (numRows : Nat) (T : Table F) (valid oob : CellRef),
        valid.row < numRows → numRows ≤ oob.row →
        (CopySatZeroOOB numRows T ⟨valid, oob⟩ ↔ cellVal T valid = 0) ∧
        ¬ CopyInBounds numRows ⟨valid, oob⟩) ∧
    ∃ (numRows : Nat) (T : Table F) (valid oob : CellRef),
      valid.row < numRows ∧ numRows ≤ oob.row ∧ cellVal T valid = 0 ∧
      CopySatZeroOOB numRows T ⟨valid, oob⟩ ∧ cellVal T valid ≠ cellVal T oob := by
  have gen : ∀ (numRows : Nat) (T : Table F) (valid oob : CellRef),
      valid.row < numRows → numRows ≤ oob.row →
      (CopySatZeroOOB numRows T ⟨valid, oob⟩ ↔ cellVal T valid = 0) := by
    intro numRows T valid oob hv ho
    unfold CopySatZeroOOB cellValZeroOOB
    show (if valid.row < numRows then cellVal T valid else 0)
      = (if oob.row < numRows then cellVal T oob else 0) ↔ _
    rw [ite_eq_left hv, ite_eq_right (Nat.not_lt.mpr ho)]
  refine ⟨fun numRows T valid oob hv ho =>
      ⟨gen numRows T valid oob hv ho, fun h => Nat.not_lt.mpr ho h.2⟩,
    1, fun _ r => if r = 0 then 0 else 1, ⟨.a, 0⟩, ⟨.a, 1⟩, Nat.zero_lt_one, Nat.le_refl 1,
    rfl, (gen _ _ _ _ Nat.zero_lt_one (Nat.le_refl 1)).mpr rfl, ?_⟩
  exact PrimeField.zero_ne_one (F := F)

/-- **Bounded copies are sound.** If every instance copy targets a real public input, every
public input is covered and every copy endpoint is inside the table, then

* each constrained witness cell equals the in-bounds public input it is copied from,
* each copy constraint equates the two real cells, and
* the public inputs are uniquely determined by the witness (no forgery). -/
theorem plonkish_bounded_copies_sound (pub : Array F) (wit : Nat → F)
    (instCopies : List InstanceCopy) (numRows : Nat) (T : Table F) (copies : List CopyConstraint)
    (hbound : ∀ c ∈ instCopies, c.instRow < pub.size)
    (hcover : ∀ j, j < pub.size → ∃ c ∈ instCopies, c.instRow = j)
    (hrows : ∀ cp ∈ copies, CopyInBounds numRows cp)
    (hinst : InstanceCopiesSat (instanceZeroPad pub) wit instCopies)
    (hcopies : ∀ cp ∈ copies, CopySatZeroOOB numRows T cp) :
    (∀ c, ∀ hc : c ∈ instCopies, wit c.cell = pub[c.instRow]'(hbound c hc)) ∧
    (∀ cp ∈ copies, cellVal T cp.left = cellVal T cp.right) ∧
    (∀ pub' : Array F, pub'.size = pub.size →
      InstanceCopiesSat (instanceZeroPad pub') wit instCopies → pub' = pub) := by
  have hcells : ∀ c, ∀ hc : c ∈ instCopies, wit c.cell = pub[c.instRow]'(hbound c hc) :=
    fun c hc => (hinst c hc).trans (instanceZeroPad_of_lt (hbound c hc))
  refine ⟨hcells, fun cp hcp => ?_, fun pub' hsize hinst' => ?_⟩
  · have h := hcopies cp hcp
    unfold CopySatZeroOOB cellValZeroOOB at h
    rw [ite_eq_left (hrows cp hcp).1, ite_eq_left (hrows cp hcp).2] at h
    exact h
  · apply Array.ext hsize
    intro j hj' hj
    obtain ⟨c, hc, rfl⟩ := hcover j hj
    rw [← hcells c hc, ← instanceZeroPad_of_lt hj']
    exact (hinst' c hc).symm

end Halo2

/-! ## 5. `IntDiv` / `IntMod` without a separate `lhs` range check -/

/-- **`IntDiv` / `IntMod` soundness (integer form).** The constraint system emitted by
`int_divmod.rs` is `b * q + r = a` in the field together with the `M`-bit range checks of
`q`, `r` and `t = b - r - 1`. Here `a b q r t` are the canonical representatives, so the
two field equations read `(r + t + 1) % p = b` and `(b * q + r) % p = a`. Whenever
`2^(2M+1) ≤ p` they force exact Euclidean division — with *no* range check on `a` and no
primality assumption on `p`. -/
theorem int_divmod_no_lhs_range_sound (p M : Nat) (hp : 2 ^ (2 * M + 1) ≤ p)
    (a b q r t : Nat) (_ha : a < p) (_hb : b < p)
    (hq : q < 2 ^ M) (hr : r < 2 ^ M) (ht : t < 2 ^ M)
    (hgap : (r + t + 1) % p = b) (hdiv : (b * q + r) % p = a) :
    (1 ≤ b ∧ b < 2 ^ (M + 1)) ∧ r < b ∧ b * q + r = a ∧ (q = a / b ∧ r = a % b) := by
  have hpow : 2 ^ (M + 1) = 2 * 2 ^ M := Nat.pow_succ'
  have hle : 2 ^ (M + 1) ≤ 2 ^ (2 * M + 1) :=
    Nat.pow_le_pow_right (by decide) (by omega)
  have hprod : 2 ^ (M + 1) * 2 ^ M = 2 ^ (2 * M + 1) := by
    rw [← Nat.pow_add]
    congr 1
    omega
  have hb : r + t + 1 = b := by
    rw [Nat.mod_eq_of_lt (by omega)] at hgap
    exact hgap
  have hb1 : 1 ≤ b := by omega
  have hb2 : b < 2 ^ (M + 1) := by omega
  have hrb : r < b := by omega
  have hlt : b * q + r < p :=
    calc b * q + r < b * q + b := Nat.add_lt_add_left hrb _
      _ = b * (q + 1) := (Nat.mul_succ b q).symm
      _ ≤ b * 2 ^ M := Nat.mul_le_mul_left b hq
      _ ≤ 2 ^ (M + 1) * 2 ^ M := Nat.mul_le_mul_right _ (Nat.le_of_lt hb2)
      _ = 2 ^ (2 * M + 1) := hprod
      _ ≤ p := hp
  have hexact : b * q + r = a := by
    rw [Nat.mod_eq_of_lt hlt] at hdiv
    exact hdiv
  refine ⟨⟨hb1, hb2⟩, hrb, hexact, ?_, ?_⟩
  · rw [← hexact, Nat.mul_add_div hb1, Nat.div_eq_of_lt hrb, Nat.add_zero]
  · rw [← hexact, Nat.mul_add_mod, Nat.mod_eq_of_lt hrb]

/-- **`IntDiv` / `IntMod` soundness (field form).** The exact constraint system of
`int_divmod.rs` over `Fp p`: `B * Q + R = A` plus `M`-bit range checks on `Q`, `R` and
`B - R - 1`. -/
theorem int_divmod_no_lhs_range_sound_fp (p M : Nat) [FactPrime p] (hp : 2 ^ (2 * M + 1) ≤ p)
    (A B Q R : Fp p) (heq : B * Q + R = A)
    (hq : Q.val < 2 ^ M) (hr : R.val < 2 ^ M) (ht : (B - R - 1).val < 2 ^ M) :
    (1 ≤ B.val ∧ B.val < 2 ^ (M + 1)) ∧ R.val < B.val ∧ B.val * Q.val + R.val = A.val ∧
      (Q.val = A.val / B.val ∧ R.val = A.val % B.val) := by
  have hgapF : R + (B - R - 1) + 1 = B := by grind
  have hgap : (R.val + (B - R - 1).val + 1) % p = B.val := by
    have h := congrArg Fp.val hgapF
    rw [Fp.val_add, Fp.val_add, Fp.val_one, Nat.mod_add_mod] at h
    exact h
  have hdiv : (B.val * Q.val + R.val) % p = A.val := by
    have h := congrArg Fp.val heq
    rw [Fp.val_add, Fp.val_mul, Nat.mod_add_mod] at h
    exact h
  exact int_divmod_no_lhs_range_sound p M hp A.val B.val Q.val R.val (B - R - 1).val
    A.isLt B.isLt hq hr ht hgap hdiv

/-- BN254: `max_divmod_bits = 126`. -/
theorem int_divmod_bn254_cap : 2 ^ (2 * 126 + 1) ≤ pBN254 := by decide

/-- BLS12-381: `max_divmod_bits = 126`. -/
theorem int_divmod_bls381_cap : 2 ^ (2 * 126 + 1) ≤ pBLS381 := by decide

/-- Goldilocks: `max_divmod_bits = 31`. -/
theorem int_divmod_goldilocks_cap : 2 ^ (2 * 31 + 1) ≤ pGoldilocks := by decide

/-- The caps are tight: one more bit breaks the hypothesis on every supported field. -/
theorem int_divmod_caps_tight :
    ¬ 2 ^ (2 * 127 + 1) ≤ pBN254 ∧ ¬ 2 ^ (2 * 127 + 1) ≤ pBLS381 ∧
      ¬ 2 ^ (2 * 32 + 1) ≤ pGoldilocks := by decide

theorem int_divmod_no_lhs_range_sound_bn254 (a b q r t : Nat) (ha : a < pBN254)
    (hb : b < pBN254) (hq : q < 2 ^ 126) (hr : r < 2 ^ 126) (ht : t < 2 ^ 126)
    (hgap : (r + t + 1) % pBN254 = b) (hdiv : (b * q + r) % pBN254 = a) :
    (1 ≤ b ∧ b < 2 ^ (126 + 1)) ∧ r < b ∧ b * q + r = a ∧ (q = a / b ∧ r = a % b) :=
  int_divmod_no_lhs_range_sound pBN254 126 int_divmod_bn254_cap a b q r t ha hb hq hr ht hgap hdiv

theorem int_divmod_no_lhs_range_sound_bls381 (a b q r t : Nat) (ha : a < pBLS381)
    (hb : b < pBLS381) (hq : q < 2 ^ 126) (hr : r < 2 ^ 126) (ht : t < 2 ^ 126)
    (hgap : (r + t + 1) % pBLS381 = b) (hdiv : (b * q + r) % pBLS381 = a) :
    (1 ≤ b ∧ b < 2 ^ (126 + 1)) ∧ r < b ∧ b * q + r = a ∧ (q = a / b ∧ r = a % b) :=
  int_divmod_no_lhs_range_sound pBLS381 126 int_divmod_bls381_cap a b q r t ha hb hq hr ht
    hgap hdiv

theorem int_divmod_no_lhs_range_sound_goldilocks (a b q r t : Nat) (ha : a < pGoldilocks)
    (hb : b < pGoldilocks) (hq : q < 2 ^ 31) (hr : r < 2 ^ 31) (ht : t < 2 ^ 31)
    (hgap : (r + t + 1) % pGoldilocks = b) (hdiv : (b * q + r) % pGoldilocks = a) :
    (1 ≤ b ∧ b < 2 ^ (31 + 1)) ∧ r < b ∧ b * q + r = a ∧ (q = a / b ∧ r = a % b) :=
  int_divmod_no_lhs_range_sound pGoldilocks 31 int_divmod_goldilocks_cap a b q r t ha hb hq hr ht
    hgap hdiv

end Achronyme.Soundness
