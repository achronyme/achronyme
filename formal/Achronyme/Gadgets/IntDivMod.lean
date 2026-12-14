import Achronyme.Gadgets.Bits
import Achronyme.Gadgets.Compare

/-
  Phase 2A.2 — Integer division with remainder: `IntDiv` / `IntMod`.

  Mirrors `zkc/src/r1cs_backend/int_divmod.rs` (`compile_int_div` / `compile_int_mod`, which
  emit the same constraints and differ only in the cached output, `q` or `r`):

      bq = b * q                                -- multiply_lcs
      enforce_equal(bq + r, a)
      enforce_n_range(q, M)
      enforce_n_range(r, M)
      enforce_n_range(b - r - 1, M)             -- r < b, hence also b ≠ 0

  and the witness generator `WitnessOp::IntDivMod` (`zkc/src/r1cs_witness.rs:164-172`):
  `q := a / b`, `r := a % b` on canonical representatives.

  The field equation `b * q + r = a` only pins down the *integer* quotient and remainder if
  the product cannot wrap around the modulus. From the three range checks one gets
  `b < 2^(M+1)`, `q < 2^M`, `r < b`, hence `b * q + r < 2^(2M+1)`: soundness needs
  `2^(2M+1) ≤ p` (or `2^(2M) ≤ p` when `b < 2^M` is known). Without such a bound the
  outputs can be forged (`intDivMod_overflow_forgeable_counterexample`).

  Not modelled: the constant-operand shortcut and the operand materialization of
  `multiply_lcs` (see `Mux.lean` for the latter), and the materialization inside
  `enforce_n_range` (value-equivalent, see `enforceNRange_sat_rangeCheck`).
-/

namespace Achronyme.Gadgets

open Achronyme.Field Achronyme.R1CS

/-- `13` is prime (modulus of the overflow counterexample). -/
instance factPrime_thirteen : FactPrime 13 where
  prime := by
    refine ⟨by decide, fun d hd => ?_⟩
    have hle := Nat.le_of_dvd (by decide) hd
    have hall : ∀ e, e ≤ 13 → e ∣ 13 → e = 1 ∨ e = 13 := by decide
    exact hall d hle hd

variable {p : Nat} [FactPrime p]

/-! ### Definitions -/

/-- `b - r - 1`, whose range check enforces `r < b`. -/
def divRemGapLC (p : Nat) [FactPrime p] (b : LC (Fp p)) (rVar : Var) : LC (Fp p) :=
  LC.sub (LC.sub b (LC.fromVar rVar)) (LC.fromConst 1)

/-- The constraints of `compile_int_div` / `compile_int_mod`. -/
def intDivModConstraints (p : Nat) [FactPrime p] (a b : LC (Fp p)) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) : System (Fp p) :=
  [mulConstraint b (LC.fromVar qVar) bqVar,
   Constraint.eq (LC.add (LC.fromVar bqVar) (LC.fromVar rVar)) a] ++
    rangeCheckConstraints p (LC.fromVar qVar) qBits ++
    rangeCheckConstraints p (LC.fromVar rVar) rBits ++
    rangeCheckConstraints p (divRemGapLC p b rVar) dBits

/-- The witness of the gadget: `IntDivMod` (`q`, `r`), `Multiply` (`bq`), then the
`BitExtract`s of the three range checks, in the order the Rust compiler pushes them.
`aVal`, `bVal` are the canonical values of the operands. -/
def intDivModWitness (p : Nat) [FactPrime p] (aVal bVal : Nat) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) (w : Witness (Fp p)) : Witness (Fp p) :=
  bitExtractWitness p (bVal - aVal % bVal - 1) dBits
    (bitExtractWitness p (aVal % bVal) rBits
      (bitExtractWitness p (aVal / bVal) qBits
        (updateWitness
          (updateWitness (updateWitness w qVar (Fp.ofNat p (aVal / bVal)))
            rVar (Fp.ofNat p (aVal % bVal)))
          bqVar (Fp.ofNat p bVal * Fp.ofNat p (aVal / bVal)))))

/-! ### Equational form -/

theorem evalLC_divRemGapLC (w : Witness (Fp p)) (b : LC (Fp p)) (rVar : Var)
    (h1 : w Var.ONE = 1) :
    evalLC w (divRemGapLC p b rVar) = evalLC w b - w rVar - 1 := by
  unfold divRemGapLC
  rw [evalLC_sub, evalLC_sub, evalLC_fromVar, evalLC_fromConst w 1 h1]

theorem intDivMod_sat_iff (a b : LC (Fp p)) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) (w : Witness (Fp p)) :
    Satisfies w (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits) ↔
      w bqVar = evalLC w b * w qVar ∧
      w bqVar + w rVar = evalLC w a ∧
      Satisfies w (rangeCheckConstraints p (LC.fromVar qVar) qBits) ∧
      Satisfies w (rangeCheckConstraints p (LC.fromVar rVar) rBits) ∧
      Satisfies w (rangeCheckConstraints p (divRemGapLC p b rVar) dBits) := by
  unfold intDivModConstraints
  rw [sat_append, sat_append, sat_append, sat_cons, sat_cons, sat_nil, mulConstraint_sat_iff,
    evalLC_fromVar]
  constructor
  · rintro ⟨⟨⟨⟨hm, he, h1⟩, hq⟩, hr⟩, hd⟩
    rw [satisfiesConstraint_eq_iff w _ _ h1, evalLC_add, evalLC_fromVar, evalLC_fromVar] at he
    exact ⟨hm, he, hq, hr, hd⟩
  · rintro ⟨hm, he, hq, hr, hd⟩
    refine ⟨⟨⟨⟨hm, ?_, hq.1⟩, hq⟩, hr⟩, hd⟩
    rw [satisfiesConstraint_eq_iff w _ _ hq.1, evalLC_add, evalLC_fromVar, evalLC_fromVar]
    exact he

/-! ### Arithmetic lemmas -/

omit [FactPrime p] in
theorem mul_add_lt_of_bounds {B q r X Y : Nat} (hr : r < B) (hq : q < Y) (hB : B ≤ X) :
    B * q + r < X * Y :=
  calc B * q + r < B * q + B := Nat.add_lt_add_left hr _
    _ = B * (q + 1) := (Nat.mul_succ B q).symm
    _ ≤ B * Y := Nat.mul_le_mul_left B hq
    _ ≤ X * Y := Nat.mul_le_mul_right Y hB

omit [FactPrime p] in
/-- If `b * q + r = a` holds in the field and the integer `b * q + r` does not wrap, then
`q` and `r` are the Euclidean quotient and remainder. -/
theorem euclid_of_field_eq {A B q r : Fp p} (heq : B * q + r = A) (hr : r.val < B.val)
    (hlt : B.val * q.val + r.val < p) :
    A.val = B.val * q.val + r.val ∧ q.val = A.val / B.val ∧ r.val = A.val % B.val := by
  have hA : A.val = B.val * q.val + r.val := by
    rw [← heq, Fp.val_add, Fp.val_mul, Nat.mod_add_mod]
    exact Nat.mod_eq_of_lt hlt
  have hpos : 0 < B.val := by omega
  refine ⟨hA, ?_, ?_⟩
  · rw [hA, Nat.mul_add_div hpos, Nat.div_eq_of_lt hr, Nat.add_zero]
  · rw [hA, Nat.mul_add_mod, Nat.mod_eq_of_lt hr]

/-- `(b - r - 1)` computed in the field is the integer `b - r - 1` when `r < b`. -/
theorem val_gap_of_lt {bVal r : Nat} (hr : r < bVal) (hb : bVal < p) :
    (Fp.ofNat p bVal - Fp.ofNat p r - 1).val = bVal - r - 1 := by
  have hd : (bVal - r - 1) + r + 1 = bVal := by omega
  have hf := congrArg (Fp.ofNat p) hd
  rw [Fp.ofNat_add, Fp.ofNat_add, Fp.ofNat_one] at hf
  have he : Fp.ofNat p bVal - Fp.ofNat p r - 1 = Fp.ofNat p (bVal - r - 1) := by grind
  rw [he]
  exact Fp.val_ofNat_of_lt (by omega)

theorem mentions_fromVar {v u : Var} (h : LC.mentions (LC.fromVar v : LC (Fp p)) u) :
    v = u := by
  rcases (LC.mentions_cons _ _ _).mp h with e | e
  · exact e
  · exact absurd e (LC.mentions_nil u)

theorem not_mentions_divRemGapLC {b : LC (Fp p)} {rVar v : Var} (hv : v ≠ Var.ONE)
    (hb : ¬ LC.mentions b v) (hr : v ≠ rVar) : ¬ LC.mentions (divRemGapLC p b rVar) v :=
  not_mentions_sub (not_mentions_sub hb (fun h => hr (mentions_fromVar h).symm))
    (fun h => hv (mentions_fromConst h))

/-! ### Soundness -/

/-- The three range checks bound the divisor: `0 < b`, `b < 2^(M+1)` and `r < b`. In
particular division by zero is rejected. -/
theorem intDivMod_b_bounds (a b : LC (Fp p)) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) (M : Nat) (w : Witness (Fp p))
    (hrLen : rBits.length = M) (hdLen : dBits.length = M) (hp : 2 ^ (M + 1) ≤ p)
    (hsat : Satisfies w (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits)) :
    0 < (evalLC w b).val ∧ (evalLC w b).val < 2 ^ (M + 1) ∧ (w rVar).val < (evalLC w b).val := by
  obtain ⟨_, _, _, hr, hd⟩ := (intDivMod_sat_iff a b qVar rVar bqVar qBits rBits dBits w).mp hsat
  have hpow : 2 ^ (M + 1) = 2 * 2 ^ M := Nat.pow_succ'
  have hpM := two_pow_le_of_succ hp
  have hrlt := (rangeCheck_sound _ rBits w (by rw [hrLen]; exact hpM) hr).2.1
  have hdlt := (rangeCheck_sound _ dBits w (by rw [hdLen]; exact hpM) hd).2.1
  rw [evalLC_fromVar, hrLen] at hrlt
  rw [evalLC_divRemGapLC w b rVar hr.1, hdLen] at hdlt
  have hB : evalLC w b =
      Fp.ofNat p ((evalLC w b - w rVar - 1).val + (w rVar).val + 1) := by
    rw [Fp.ofNat_add, Fp.ofNat_add, Fp.ofNat_val, Fp.ofNat_val, Fp.ofNat_one]
    grind
  have hBv : (evalLC w b).val = (evalLC w b - w rVar - 1).val + (w rVar).val + 1 := by
    have h := congrArg Fp.val hB
    rwa [Fp.val_ofNat_of_lt (by omega)] at h
  omega

/-- Core soundness, given any bound `X` on the divisor with `X * 2^M ≤ p`. -/
theorem intDivMod_sound_of_bound (a b : LC (Fp p)) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) (M X : Nat) (w : Witness (Fp p))
    (hqLen : qBits.length = M) (hrLen : rBits.length = M) (hdLen : dBits.length = M)
    (hp1 : 2 ^ (M + 1) ≤ p) (hbX : (evalLC w b).val ≤ X) (hp : X * 2 ^ M ≤ p)
    (hsat : Satisfies w (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits)) :
    0 < (evalLC w b).val ∧
    (evalLC w a).val = (evalLC w b).val * (w qVar).val + (w rVar).val ∧
    (w rVar).val < (evalLC w b).val ∧
    (w qVar).val = (evalLC w a).val / (evalLC w b).val ∧
    (w rVar).val = (evalLC w a).val % (evalLC w b).val := by
  obtain ⟨hbpos, _, hrb⟩ :=
    intDivMod_b_bounds a b qVar rVar bqVar qBits rBits dBits M w hrLen hdLen hp1 hsat
  obtain ⟨hm, he, hq, _, _⟩ :=
    (intDivMod_sat_iff a b qVar rVar bqVar qBits rBits dBits w).mp hsat
  have hqlt := (rangeCheck_sound _ qBits w
    (by rw [hqLen]; exact two_pow_le_of_succ hp1) hq).2.1
  rw [evalLC_fromVar, hqLen] at hqlt
  rw [hm] at he
  obtain ⟨hA, hqv, hrv⟩ := euclid_of_field_eq he hrb
    (Nat.lt_of_lt_of_le (mul_add_lt_of_bounds hrb hqlt hbX) hp)
  exact ⟨hbpos, hA, hrb, hqv, hrv⟩

/-- Soundness of `IntDiv` / `IntMod` under `2^(2M+1) ≤ p`: the divisor is nonzero and the
wires `q`, `r` are exactly the integer quotient and remainder of the canonical operands. -/
theorem intDivMod_sound_unique (a b : LC (Fp p)) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) (M : Nat) (w : Witness (Fp p))
    (hqLen : qBits.length = M) (hrLen : rBits.length = M) (hdLen : dBits.length = M)
    (hp : 2 ^ (2 * M + 1) ≤ p)
    (hsat : Satisfies w (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits)) :
    0 < (evalLC w b).val ∧
    (evalLC w a).val = (evalLC w b).val * (w qVar).val + (w rVar).val ∧
    (w rVar).val < (evalLC w b).val ∧
    (w qVar).val = (evalLC w a).val / (evalLC w b).val ∧
    (w rVar).val = (evalLC w a).val % (evalLC w b).val := by
  have hp1 : 2 ^ (M + 1) ≤ p :=
    Nat.le_trans (Nat.pow_le_pow_right (by decide) (by omega)) hp
  have hsplit : 2 ^ (2 * M + 1) = 2 ^ (M + 1) * 2 ^ M := by
    rw [← Nat.pow_add]
    congr 1
    omega
  have hb := (intDivMod_b_bounds a b qVar rVar bqVar qBits rBits dBits M w hrLen hdLen hp1
    hsat).2.1
  exact intDivMod_sound_of_bound a b qVar rVar bqVar qBits rBits dBits M (2 ^ (M + 1)) w
    hqLen hrLen hdLen hp1 (Nat.le_of_lt hb) (hsplit ▸ hp) hsat

/-- Tighter variant when the divisor is known to fit in `M` bits: `2^(2M) ≤ p` suffices. -/
theorem intDivMod_sound_unique_bounded_b (a b : LC (Fp p)) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) (M : Nat) (w : Witness (Fp p))
    (hqLen : qBits.length = M) (hrLen : rBits.length = M) (hdLen : dBits.length = M)
    (hbM : (evalLC w b).val < 2 ^ M) (hp : 2 ^ (2 * M) ≤ p)
    (hsat : Satisfies w (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits)) :
    0 < (evalLC w b).val ∧
    (evalLC w a).val = (evalLC w b).val * (w qVar).val + (w rVar).val ∧
    (w rVar).val < (evalLC w b).val ∧
    (w qVar).val = (evalLC w a).val / (evalLC w b).val ∧
    (w rVar).val = (evalLC w a).val % (evalLC w b).val := by
  have hp1 : 2 ^ (M + 1) ≤ p := by
    cases M with
    | zero => exact FactPrime.one_lt p
    | succ k => exact Nat.le_trans (Nat.pow_le_pow_right (by decide) (by omega)) hp
  have hsplit : 2 ^ (2 * M) = 2 ^ M * 2 ^ M := by
    rw [← Nat.pow_add]
    congr 1
    omega
  exact intDivMod_sound_of_bound a b qVar rVar bqVar qBits rBits dBits M (2 ^ M) w
    hqLen hrLen hdLen hp1 (Nat.le_of_lt hbM) (hsplit ▸ hp) hsat

/-- No under-constrained outputs: two satisfying witnesses that agree on both operands have
the same quotient wire and the same remainder wire. -/
theorem intDivMod_outputs_unique (a b : LC (Fp p)) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) (M : Nat) (w₁ w₂ : Witness (Fp p))
    (hqLen : qBits.length = M) (hrLen : rBits.length = M) (hdLen : dBits.length = M)
    (hp : 2 ^ (2 * M + 1) ≤ p)
    (h₁ : Satisfies w₁ (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits))
    (h₂ : Satisfies w₂ (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits))
    (ha : evalLC w₁ a = evalLC w₂ a) (hb : evalLC w₁ b = evalLC w₂ b) :
    w₁ qVar = w₂ qVar ∧ w₁ rVar = w₂ rVar := by
  obtain ⟨_, _, _, hq₁, hr₁⟩ := intDivMod_sound_unique a b qVar rVar bqVar qBits rBits dBits M
    w₁ hqLen hrLen hdLen hp h₁
  obtain ⟨_, _, _, hq₂, hr₂⟩ := intDivMod_sound_unique a b qVar rVar bqVar qBits rBits dBits M
    w₂ hqLen hrLen hdLen hp h₂
  exact ⟨Fp.ext (by rw [hq₁, hq₂, ha, hb]), Fp.ext (by rw [hr₁, hr₂, ha, hb])⟩

/-! ### Completeness -/

/-- Completeness of `IntDiv` / `IntMod`: for a nonzero divisor, whenever the quotient, the
remainder and the gap `b - r - 1` fit in `M` bits, the Rust witness generator satisfies
the system, touching only the fresh auxiliary wires. No relation between `M` and `p` is
needed for this direction. -/
theorem intDivMod_complete (a b : LC (Fp p)) (qVar rVar bqVar : Var)
    (qBits rBits dBits : List Var) (M aVal bVal : Nat) (w : Witness (Fp p))
    (hqLen : qBits.length = M) (hrLen : rBits.length = M) (hdLen : dBits.length = M)
    (h1 : w Var.ONE = 1)
    (haV : (evalLC w a).val = aVal) (hbV : (evalLC w b).val = bVal) (hbpos : 0 < bVal)
    (hq : aVal / bVal < 2 ^ M) (hr : aVal % bVal < 2 ^ M)
    (hd : bVal - aVal % bVal - 1 < 2 ^ M)
    (hnd : (qVar :: rVar :: bqVar :: (qBits ++ rBits ++ dBits)).Nodup)
    (hfresh : ∀ v ∈ qVar :: rVar :: bqVar :: (qBits ++ rBits ++ dBits),
      v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v) :
    let w' := intDivModWitness p aVal bVal qVar rVar bqVar qBits rBits dBits w
    Satisfies w' (intDivModConstraints p a b qVar rVar bqVar qBits rBits dBits) ∧
    (∀ v, v ∉ qVar :: rVar :: bqVar :: (qBits ++ rBits ++ dBits) → w' v = w v) ∧
    w' qVar = Fp.ofNat p (aVal / bVal) ∧ w' rVar = Fp.ofNat p (aVal % bVal) := by
  intro w'
  -- the three stages of scalar assignments
  let w3 : Witness (Fp p) :=
    updateWitness
      (updateWitness (updateWitness w qVar (Fp.ofNat p (aVal / bVal)))
        rVar (Fp.ofNat p (aVal % bVal)))
      bqVar (Fp.ofNat p bVal * Fp.ofNat p (aVal / bVal))
  let w4 : Witness (Fp p) := bitExtractWitness p (aVal / bVal) qBits w3
  let w5 : Witness (Fp p) := bitExtractWitness p (aVal % bVal) rBits w4
  have hw' : w' = bitExtractWitness p (bVal - aVal % bVal - 1) dBits w5 := rfl
  -- canonical bounds
  have haP : aVal < p := haV ▸ (evalLC w a).isLt
  have hbP : bVal < p := hbV ▸ (evalLC w b).isLt
  have hA : evalLC w a = Fp.ofNat p aVal := by rw [← haV, Fp.ofNat_val]
  have hB : evalLC w b = Fp.ofNat p bVal := by rw [← hbV, Fp.ofNat_val]
  have hqle : aVal / bVal ≤ aVal := Nat.div_le_self _ _
  have hrlt : aVal % bVal < bVal := Nat.mod_lt _ hbpos
  -- distinctness / freshness bookkeeping
  have hmem : ∀ {v : Var}, v ∈ qBits ∨ v ∈ rBits ∨ v ∈ dBits →
      v ∈ qVar :: rVar :: bqVar :: (qBits ++ rBits ++ dBits) := by
    intro v hv
    simp only [List.mem_cons, List.mem_append]
    rcases hv with h | h | h
    · exact Or.inr (Or.inr (Or.inr (Or.inl (Or.inl h))))
    · exact Or.inr (Or.inr (Or.inr (Or.inl (Or.inr h))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr h)))
  obtain ⟨hqN, hnd1⟩ := List.nodup_cons.mp hnd
  obtain ⟨hrN, hnd2⟩ := List.nodup_cons.mp hnd1
  obtain ⟨hbqN, hnd3⟩ := List.nodup_cons.mp hnd2
  obtain ⟨hndQR, hndD, hdisjD⟩ := List.nodup_append.mp hnd3
  obtain ⟨hndQ, hndR, hdisjQR⟩ := List.nodup_append.mp hndQR
  have hq_r : qVar ≠ rVar := fun e => hqN (e ▸ List.mem_cons_self)
  have hq_bq : qVar ≠ bqVar :=
    fun e => hqN (e ▸ List.mem_cons_of_mem _ List.mem_cons_self)
  have hr_bq : rVar ≠ bqVar := fun e => hrN (e ▸ List.mem_cons_self)
  have hbits3 : ∀ v, v ∈ qBits ∨ v ∈ rBits ∨ v ∈ dBits → v ∈ qBits ++ rBits ++ dBits := by
    intro v hv
    simp only [List.mem_append]
    rcases hv with h | h | h
    · exact Or.inl (Or.inl h)
    · exact Or.inl (Or.inr h)
    · exact Or.inr h
  have hq_bits : ∀ v, v ∈ qBits ∨ v ∈ rBits ∨ v ∈ dBits → v ≠ qVar :=
    fun v hv e => hqN (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (e ▸ hbits3 v hv)))
  have hr_bits : ∀ v, v ∈ qBits ∨ v ∈ rBits ∨ v ∈ dBits → v ≠ rVar :=
    fun v hv e => hrN (List.mem_cons_of_mem _ (e ▸ hbits3 v hv))
  have hbq_bits : ∀ v, v ∈ qBits ∨ v ∈ rBits ∨ v ∈ dBits → v ≠ bqVar :=
    fun v hv e => hbqN (e ▸ hbits3 v hv)
  have hQ_notR : ∀ v ∈ qBits, v ∉ rBits := fun v hv hm => hdisjQR v hv v hm rfl
  have hQ_notD : ∀ v ∈ qBits, v ∉ dBits :=
    fun v hv hm => hdisjD v (List.mem_append_left _ hv) v hm rfl
  have hR_notD : ∀ v ∈ rBits, v ∉ dBits :=
    fun v hv hm => hdisjD v (List.mem_append_right _ hv) v hm rfl
  have hfq := hfresh qVar List.mem_cons_self
  have hfr := hfresh rVar (List.mem_cons_of_mem _ List.mem_cons_self)
  have hfbq := hfresh bqVar
    (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ List.mem_cons_self))
  have hfbits : ∀ v, v ∈ qBits ∨ v ∈ rBits ∨ v ∈ dBits →
      v ≠ Var.ONE ∧ ¬ LC.mentions a v ∧ ¬ LC.mentions b v := fun v hv => hfresh v (hmem hv)
  -- values of the scalar stage
  have w3_of : ∀ v, v ≠ qVar → v ≠ rVar → v ≠ bqVar → w3 v = w v := fun v h₁ h₂ h₃ =>
    ((updateWitness_of_ne _ _ h₃).trans (updateWitness_of_ne _ _ h₂)).trans
      (updateWitness_of_ne _ _ h₁)
  have w3_one : w3 Var.ONE = 1 :=
    (w3_of _ (Ne.symm hfq.1) (Ne.symm hfr.1) (Ne.symm hfbq.1)).trans h1
  have w3_q : w3 qVar = Fp.ofNat p (aVal / bVal) :=
    ((updateWitness_of_ne _ _ hq_bq).trans (updateWitness_of_ne _ _ hq_r)).trans
      (updateWitness_self _ _ _)
  have w3_r : w3 rVar = Fp.ofNat p (aVal % bVal) :=
    (updateWitness_of_ne _ _ hr_bq).trans (updateWitness_self _ _ _)
  have w3_bq : w3 bqVar = Fp.ofNat p bVal * Fp.ofNat p (aVal / bVal) :=
    updateWitness_self _ _ _
  have w3_lc : ∀ lc : LC (Fp p), ¬ LC.mentions lc qVar → ¬ LC.mentions lc rVar →
      ¬ LC.mentions lc bqVar → evalLC w3 lc = evalLC w lc := fun lc h₁ h₂ h₃ =>
    ((evalLC_updateWitness _ lc bqVar _ h₃).trans (evalLC_updateWitness _ lc rVar _ h₂)).trans
      (evalLC_updateWitness _ lc qVar _ h₁)
  -- stage `q`
  have hval4 : (evalLC w3 (LC.fromVar qVar)).val = aVal / bVal := by
    rw [evalLC_fromVar, w3_q]
    exact Fp.val_ofNat_of_lt (by omega)
  have C4 := rangeCheck_complete (LC.fromVar qVar) qBits w3 w3_one
    (by rw [hval4, hqLen]; exact hq) hndQ
    (fun v hv => ⟨(hfbits v (Or.inl hv)).1,
      fun h => hq_bits v (Or.inl hv) (mentions_fromVar h).symm⟩)
  rw [hval4] at C4
  have S4 : Satisfies w4 (rangeCheckConstraints p (LC.fromVar qVar) qBits) := C4.1
  have F4 : ∀ v, v ∉ qBits → w4 v = w3 v := C4.2
  -- stage `r`
  have w4_r : w4 rVar = Fp.ofNat p (aVal % bVal) :=
    (F4 rVar (fun hm => hr_bits rVar (Or.inl hm) rfl)).trans w3_r
  have hval5 : (evalLC w4 (LC.fromVar rVar)).val = aVal % bVal := by
    rw [evalLC_fromVar, w4_r]
    exact Fp.val_ofNat_of_lt (by omega)
  have C5 := rangeCheck_complete (LC.fromVar rVar) rBits w4 S4.1
    (by rw [hval5, hrLen]; exact hr) hndR
    (fun v hv => ⟨(hfbits v (Or.inr (Or.inl hv))).1,
      fun h => hr_bits v (Or.inr (Or.inl hv)) (mentions_fromVar h).symm⟩)
  rw [hval5] at C5
  have S5 : Satisfies w5 (rangeCheckConstraints p (LC.fromVar rVar) rBits) := C5.1
  have F5 : ∀ v, v ∉ rBits → w5 v = w4 v := C5.2
  -- stage `b - r - 1`
  have w5_r : w5 rVar = Fp.ofNat p (aVal % bVal) :=
    (F5 rVar (fun hm => hr_bits rVar (Or.inr (Or.inl hm)) rfl)).trans w4_r
  have w5_b : evalLC w5 b = Fp.ofNat p bVal :=
    (((evalLC_bitExtractWitness _ rBits w4 b
      (fun v hv => (hfbits v (Or.inr (Or.inl hv))).2.2)).trans
      (evalLC_bitExtractWitness _ qBits w3 b (fun v hv => (hfbits v (Or.inl hv)).2.2))).trans
      (w3_lc b hfq.2.2 hfr.2.2 hfbq.2.2)).trans hB
  have hval6 : (evalLC w5 (divRemGapLC p b rVar)).val = bVal - aVal % bVal - 1 := by
    rw [evalLC_divRemGapLC w5 b rVar S5.1, w5_b, w5_r]
    exact val_gap_of_lt hrlt hbP
  have C6 := rangeCheck_complete (divRemGapLC p b rVar) dBits w5 S5.1
    (by rw [hval6, hdLen]; exact hd) hndD
    (fun v hv => ⟨(hfbits v (Or.inr (Or.inr hv))).1,
      not_mentions_divRemGapLC (hfbits v (Or.inr (Or.inr hv))).1
        (hfbits v (Or.inr (Or.inr hv))).2.2 (hr_bits v (Or.inr (Or.inr hv)))⟩)
  rw [hval6] at C6
  have S6 : Satisfies w' (rangeCheckConstraints p (divRemGapLC p b rVar) dBits) := C6.1
  have F6 : ∀ v, v ∉ dBits → w' v = w5 v := C6.2
  -- the final witness on non-bit wires
  have w'_of : ∀ v, v ∉ qBits → v ∉ rBits → v ∉ dBits → w' v = w3 v :=
    fun v hQ hR hD => ((F6 v hD).trans (F5 v hR)).trans (F4 v hQ)
  have nb : ∀ {x : Var}, (∀ v, v ∈ qBits ∨ v ∈ rBits ∨ v ∈ dBits → v ≠ x) →
      x ∉ qBits ∧ x ∉ rBits ∧ x ∉ dBits := fun h =>
    ⟨fun hm => h _ (Or.inl hm) rfl, fun hm => h _ (Or.inr (Or.inl hm)) rfl,
      fun hm => h _ (Or.inr (Or.inr hm)) rfl⟩
  have w'_q : w' qVar = Fp.ofNat p (aVal / bVal) :=
    (w'_of qVar (nb hq_bits).1 (nb hq_bits).2.1 (nb hq_bits).2.2).trans w3_q
  have w'_r : w' rVar = Fp.ofNat p (aVal % bVal) :=
    (w'_of rVar (nb hr_bits).1 (nb hr_bits).2.1 (nb hr_bits).2.2).trans w3_r
  have w'_bq : w' bqVar = Fp.ofNat p bVal * Fp.ofNat p (aVal / bVal) :=
    (w'_of bqVar (nb hbq_bits).1 (nb hbq_bits).2.1 (nb hbq_bits).2.2).trans w3_bq
  have w'_lc : ∀ lc : LC (Fp p), ¬ LC.mentions lc qVar → ¬ LC.mentions lc rVar →
      ¬ LC.mentions lc bqVar →
      (∀ v, v ∈ qBits ∨ v ∈ rBits ∨ v ∈ dBits → ¬ LC.mentions lc v) →
      evalLC w' lc = evalLC w lc := fun lc h₁ h₂ h₃ hb =>
    (evalLC_congr w' w3 lc (fun v hv => w'_of v (fun hm => hb v (Or.inl hm) hv)
      (fun hm => hb v (Or.inr (Or.inl hm)) hv)
      (fun hm => hb v (Or.inr (Or.inr hm)) hv))).trans (w3_lc lc h₁ h₂ h₃)
  have w'_a : evalLC w' a = Fp.ofNat p aVal :=
    (w'_lc a hfq.2.1 hfr.2.1 hfbq.2.1 (fun v hv => (hfbits v hv).2.1)).trans hA
  have w'_b : evalLC w' b = Fp.ofNat p bVal :=
    (w'_lc b hfq.2.2 hfr.2.2 hfbq.2.2 (fun v hv => (hfbits v hv).2.2)).trans hB
  refine ⟨(intDivMod_sat_iff a b qVar rVar bqVar qBits rBits dBits w').mpr
    ⟨?_, ?_, ?_, ?_, S6⟩, fun v hv => ?_, w'_q, w'_r⟩
  · rw [w'_bq, w'_b, w'_q]
  · rw [w'_bq, w'_r, w'_a, ← Fp.ofNat_mul, ← Fp.ofNat_add, Nat.div_add_mod]
  · refine rangeCheck_sat_congr (S4.1.trans S6.1.symm) (fun v hv => ?_) ?_ S4
    · exact ((F6 v (hQ_notD v hv)).trans (F5 v (hQ_notR v hv))).symm
    · rw [evalLC_fromVar, evalLC_fromVar, w'_q]
      exact (F4 qVar (nb hq_bits).1).trans w3_q
  · refine rangeCheck_sat_congr (S5.1.trans S6.1.symm) (fun v hv => ?_) ?_ S5
    · exact (F6 v (hR_notD v hv)).symm
    · rw [evalLC_fromVar, evalLC_fromVar, w'_r, w5_r]
  · have hv' : ∀ x, x ∈ qVar :: rVar :: bqVar :: (qBits ++ rBits ++ dBits) → v ≠ x :=
      fun x hx e => hv (e ▸ hx)
    have hvq := hv' qVar List.mem_cons_self
    have hvr := hv' rVar (List.mem_cons_of_mem _ List.mem_cons_self)
    have hvbq := hv' bqVar
      (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ List.mem_cons_self))
    exact (w'_of v (fun hm => hv (hmem (Or.inl hm)))
      (fun hm => hv (hmem (Or.inr (Or.inl hm))))
      (fun hm => hv (hmem (Or.inr (Or.inr hm))))).trans (w3_of v hvq hvr hvbq)

/-! ### The bounds for Achronyme's primes -/

/-- BN254: `M ≤ 126` is admissible for the general bound `2^(2M+1) ≤ p`. -/
theorem bn254_intDivMod_bound_ok : 2 ^ (2 * 126 + 1) ≤ BN254_P := by decide

/-- BN254: `M = 127` already exceeds the modulus, even for the bounded-divisor variant. -/
theorem bn254_intDivMod_bound_tight : ¬ (2 ^ (2 * 127) ≤ BN254_P) := by decide

/-- BN254, bounded divisor: `2^(2M) ≤ p` for `M = 126`. -/
theorem bn254_intDivMod_bounded_b_ok : 2 ^ (2 * 126) ≤ BN254_P := by decide

/-- BLS12-381: `M ≤ 126` for the general bound. -/
theorem bls12_381_intDivMod_bound_ok : 2 ^ (2 * 126 + 1) ≤ BLS12_381_P := by decide

/-- BLS12-381, bounded divisor: `M ≤ 127`. -/
theorem bls12_381_intDivMod_bounded_b_ok : 2 ^ (2 * 127) ≤ BLS12_381_P := by decide

/-- Goldilocks: `M ≤ 31` is admissible for the general bound `2^(2M+1) ≤ p`. -/
theorem goldilocks_intDivMod_bound_ok : 2 ^ (2 * 31 + 1) ≤ GOLDILOCKS_P := by decide

/-- Goldilocks: `M = 32` already exceeds the modulus. -/
theorem goldilocks_intDivMod_bound_tight : ¬ (2 ^ (2 * 32) ≤ GOLDILOCKS_P) := by decide

/-- Goldilocks, bounded divisor: `2^(2M) ≤ p` for `M = 31`. -/
theorem goldilocks_intDivMod_bounded_b_ok : 2 ^ (2 * 31) ≤ GOLDILOCKS_P := by decide

/-! ### The bounds are necessary -/

/-- With `p = 13` and `M = 2` (`2^(2*2+1) = 32 > 13`), for `a = 1`, `b = 4` the forged pair
`q' = 3`, `r' = 2` satisfies every constraint (`4 * 3 + 2 = 14 ≡ 1`, `q', r' < 4`,
`b - r' - 1 = 1 < 4`) although `1 / 4 = 0` and `1 % 4 = 1`. -/
theorem intDivMod_overflow_forgeable_counterexample :
    ∃ w : Witness (Fp 13),
      Satisfies w (intDivModConstraints 13 (LC.fromVar 1) (LC.fromVar 2) 3 4 5
        [6, 7] [8, 9] [10, 11]) ∧
      (evalLC w (LC.fromVar 1)).val = 1 ∧ (evalLC w (LC.fromVar 2)).val = 4 ∧
      (w 3).val = 3 ∧ (w 4).val = 2 ∧
      (w 3).val ≠ 1 / 4 ∧ (w 4).val ≠ 1 % 4 ∧ ¬ (2 ^ (2 * 2 + 1) ≤ 13) :=
  ⟨fun v => Fp.ofNat 13 ([1, 1, 4, 3, 2, 12, 1, 1, 0, 1, 1, 0].getD v 0), by decide⟩

/-- Witness of the division-by-zero counterexample, for the claimed quotient `v`. -/
def divZeroWitness (v : Nat) : Witness (Fp 5) := fun x =>
  Fp.ofNat 5
    ([1, 2, 0, v, 2, 0, v % 2, v / 2 % 2, v / 4 % 2, 0, 1, 0, 0, 1, 0].getD x 0)

/-- With `p = 5` and `M = 3` (`2^3 = 8 > 5`: the range checks are vacuous), the divisor
`b = 0` is accepted: for `a = 2`, the remainder `r = 2` and *every* quotient `q` satisfy
the constraints (`0 * q + 2 = 2`, and `b - r - 1 = -3 ≡ 2` has a 3-bit decomposition). -/
theorem intDivMod_div_zero_forgeable_counterexample :
    ∀ q : Fp 5, ∃ w : Witness (Fp 5),
      Satisfies w (intDivModConstraints 5 (LC.fromVar 1) (LC.fromVar 2) 3 4 5
        [6, 7, 8] [9, 10, 11] [12, 13, 14]) ∧
      evalLC w (LC.fromVar 1) = Fp.ofNat 5 2 ∧ evalLC w (LC.fromVar 2) = 0 ∧
      w 3 = q ∧ w 4 = Fp.ofNat 5 2 ∧ ¬ (2 ^ 3 ≤ 5) := by
  intro q
  have hall : ∀ k, k ≤ 4 →
      Satisfies (divZeroWitness k) (intDivModConstraints 5 (LC.fromVar 1) (LC.fromVar 2) 3 4 5
        [6, 7, 8] [9, 10, 11] [12, 13, 14]) ∧
      evalLC (divZeroWitness k) (LC.fromVar 1) = Fp.ofNat 5 2 ∧
      evalLC (divZeroWitness k) (LC.fromVar 2) = 0 ∧
      divZeroWitness k 3 = Fp.ofNat 5 k ∧ divZeroWitness k 4 = Fp.ofNat 5 2 ∧
      ¬ (2 ^ 3 ≤ 5) := by decide
  have h := hall q.val (by have := q.isLt; omega)
  rw [Fp.ofNat_val] at h
  exact ⟨divZeroWitness q.val, h⟩

end Achronyme.Gadgets
