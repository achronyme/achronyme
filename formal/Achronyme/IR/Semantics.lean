import Achronyme.Field.Fp
import Achronyme.Field.GrindRing
import Achronyme.IR.Syntax

/-
  Phase 2B — `ir-check`: constraint semantics of the full SSA IR over `Fp p`.

  `SatInstFull` gives every one of the 25 instructions the constraints its R1CS lowering
  emits (`zkc/src/r1cs_backend/dispatch.rs`, `int_divmod.rs`), *including* the bit-width
  caps the backend enforces, which are derived here from the prime itself:

  * G1 — `RangeCheck` / `Decompose` widths are capped by `maxRangeBits p`
    (`modulus_bit_size - 1`), so `2 ^ bits < p`;
  * G2 — unbounded `IsLt` / `IsLe` range-check both operands to `maxCmpBits p` bits
    (`modulus_bit_size - 2`);
  * G3 — `IsLtBounded` / `IsLeBounded` widths are capped by `maxCmpBits p`, and
    `IntDiv` / `IntMod` widths by `maxDivModBits p` (`(modulus_bit_size - 2) / 2`), which is
    what makes the Euclidean quotient and remainder unique.

  The file also provides the equisatisfiability relation between programs, determinism
  of the 18 `CseKey` computations and witness evaluation for the DCE-eliminable ones.
-/

namespace Achronyme.IR

open Achronyme.Field

/-! ### Bit-width caps derived from the prime -/

/-- Bit length of `p` (`PrimeId::modulus_bit_size`). -/
def modulusBitSize (p : Nat) : Nat := Nat.log2 p + 1

/-- Widest sound `RangeCheck` / `Decompose` (253 on BN254, 254 on BLS12-381, 63 on
Goldilocks). -/
def maxRangeBits (p : Nat) : Nat := Nat.log2 p

/-- Widest sound comparison (252 on BN254, 253 on BLS12-381, 62 on Goldilocks). -/
def maxCmpBits (p : Nat) : Nat := Nat.log2 p - 1

/-- Widest sound `IntDiv` / `IntMod` (126 on BN254 and BLS12-381, 31 on Goldilocks). -/
def maxDivModBits (p : Nat) : Nat := (Nat.log2 p - 1) / 2

theorem maxRangeBits_bn254 : maxRangeBits BN254_P = 253 := by decide
theorem maxRangeBits_bls12_381 : maxRangeBits BLS12_381_P = 254 := by decide
theorem maxRangeBits_goldilocks : maxRangeBits GOLDILOCKS_P = 63 := by decide
theorem maxCmpBits_bn254 : maxCmpBits BN254_P = 252 := by decide
theorem maxCmpBits_bls12_381 : maxCmpBits BLS12_381_P = 253 := by decide
theorem maxCmpBits_goldilocks : maxCmpBits GOLDILOCKS_P = 62 := by decide
theorem maxDivModBits_bn254 : maxDivModBits BN254_P = 126 := by decide
theorem maxDivModBits_bls12_381 : maxDivModBits BLS12_381_P = 126 := by decide
theorem maxDivModBits_goldilocks : maxDivModBits GOLDILOCKS_P = 31 := by decide

theorem maxRangeBits_eq (p : Nat) : maxRangeBits p = modulusBitSize p - 1 := rfl

theorem maxCmpBits_eq (p : Nat) : maxCmpBits p = modulusBitSize p - 2 := rfl

theorem maxDivModBits_eq (p : Nat) : maxDivModBits p = (modulusBitSize p - 2) / 2 := rfl

/-- `2 ^ maxRangeBits p < p` for an odd prime: a full-width range check cannot wrap. -/
theorem two_pow_maxRangeBits_lt {p : Nat} (hp : IsPrime p) (h2 : 2 < p) :
    2 ^ maxRangeBits p < p := by
  unfold maxRangeBits
  have hle : 2 ^ Nat.log2 p ≤ p := Nat.log2_self_le (by omega)
  refine Nat.lt_of_le_of_ne hle (fun heq => ?_)
  cases hk : Nat.log2 p with
  | zero => rw [hk] at heq; simp at heq; omega
  | succ k =>
    rw [hk] at heq
    have hdvd : 2 ∣ p := ⟨2 ^ k, by rw [← heq, Nat.pow_succ, Nat.mul_comm]⟩
    cases hp.2 2 hdvd with
    | inl h => omega
    | inr h => omega

theorem one_le_log2 {p : Nat} (h2 : 2 < p) : 1 ≤ Nat.log2 p :=
  (Nat.le_log2 (by omega)).mpr (by omega)

/-- `2 ^ (maxCmpBits p + 1) < p`: the offset difference of a comparison cannot wrap. -/
theorem two_pow_maxCmpBits_succ_lt {p : Nat} (hp : IsPrime p) (h2 : 2 < p) :
    2 ^ (maxCmpBits p + 1) < p := by
  have h1 := one_le_log2 h2
  have e : maxCmpBits p + 1 = maxRangeBits p := by unfold maxCmpBits maxRangeBits; omega
  rw [e]
  exact two_pow_maxRangeBits_lt hp h2

theorem maxCmpBits_le_maxRangeBits (p : Nat) : maxCmpBits p ≤ maxRangeBits p := by
  unfold maxCmpBits maxRangeBits; omega

theorem two_pow_maxCmpBits_lt {p : Nat} (hp : IsPrime p) (h2 : 2 < p) :
    2 ^ maxCmpBits p < p :=
  Nat.lt_of_le_of_lt (Nat.pow_le_pow_right (by omega) (maxCmpBits_le_maxRangeBits p))
    (two_pow_maxRangeBits_lt hp h2)

/-- `2 ^ (2 * maxDivModBits p + 1) ≤ p`, the exact bound of `max_divmod_bits`. -/
theorem two_pow_two_mul_maxDivModBits_succ_le {p : Nat} (h2 : 2 < p) :
    2 ^ (2 * maxDivModBits p + 1) ≤ p := by
  have h1 := one_le_log2 h2
  have hle : 2 * maxDivModBits p + 1 ≤ Nat.log2 p := by unfold maxDivModBits; omega
  exact Nat.le_trans (Nat.pow_le_pow_right (by omega) hle) (Nat.log2_self_le (by omega))

/-- `2 ^ (2 * maxDivModBits p) < p`: `b * q + r` cannot wrap. -/
theorem two_pow_two_mul_maxDivModBits_lt {p : Nat} (h2 : 2 < p) :
    2 ^ (2 * maxDivModBits p) < p := by
  have h := two_pow_two_mul_maxDivModBits_succ_le h2
  have hlt : 2 ^ (2 * maxDivModBits p) < 2 ^ (2 * maxDivModBits p + 1) :=
    Nat.pow_lt_pow_right (by omega) (by omega)
  omega

theorem two_pow_two_mul_lt_of_le_maxDivModBits {p mb : Nat} (h2 : 2 < p)
    (hmb : mb ≤ maxDivModBits p) : 2 ^ (2 * mb) < p :=
  Nat.lt_of_le_of_lt (Nat.pow_le_pow_right (by omega) (by omega))
    (two_pow_two_mul_maxDivModBits_lt h2)

variable {p : Nat} [FactPrime p]

/-! ### Constraint semantics -/

/-- Satisfaction with separate assignments for the variables an instruction *defines*
(`envD`) and the ones it *reads* (`envO`). `SatInstFull` is the diagonal; the split form
makes operand rewriting and witness updates definitional. -/
def SatInst2 (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p) : FastIRInst → Prop
  | .const r v => envD r = Fp.ofNat p v
  | .input _ _ _ => True
  | .add r a b => envD r = envO a + envO b
  | .sub r a b => envD r = envO a - envO b
  | .mul r a b => envD r = envO a * envO b
  | .div r a b => envO b ≠ 0 ∧ envD r * envO b = envO a
  | .neg r a => envD r = -(envO a)
  | .mux r c t f =>
      (envO c = 0 ∨ envO c = 1) ∧ envD r = (if envO c = 1 then envO t else envO f)
  | .poseidonHash r a b => envD r = H (envO a) (envO b)
  | .not r a => (envO a = 0 ∨ envO a = 1) ∧ envD r = 1 - envO a
  | .and r a b =>
      (envO a = 0 ∨ envO a = 1) ∧ (envO b = 0 ∨ envO b = 1) ∧ envD r = envO a * envO b
  | .or r a b =>
      (envO a = 0 ∨ envO a = 1) ∧ (envO b = 0 ∨ envO b = 1) ∧
        envD r = envO a + envO b - envO a * envO b
  | .isEq r a b => envD r = (if envO a = envO b then 1 else 0)
  | .isNeq r a b => envD r = (if envO a ≠ envO b then 1 else 0)
  | .isLt r a b =>
      (envO a).val < 2 ^ maxCmpBits p ∧ (envO b).val < 2 ^ maxCmpBits p ∧
        envD r = (if (envO a).val < (envO b).val then 1 else 0)
  | .isLe r a b =>
      (envO a).val < 2 ^ maxCmpBits p ∧ (envO b).val < 2 ^ maxCmpBits p ∧
        envD r = (if (envO a).val ≤ (envO b).val then 1 else 0)
  | .isLtBounded r a b bw =>
      bw ≤ maxCmpBits p ∧ (envO a).val < 2 ^ bw ∧ (envO b).val < 2 ^ bw ∧
        envD r = (if (envO a).val < (envO b).val then 1 else 0)
  | .isLeBounded r a b bw =>
      bw ≤ maxCmpBits p ∧ (envO a).val < 2 ^ bw ∧ (envO b).val < 2 ^ bw ∧
        envD r = (if (envO a).val ≤ (envO b).val then 1 else 0)
  | .intDiv r a b mb =>
      mb ≤ maxDivModBits p ∧ (envO a).val < 2 ^ mb ∧ (envO b).val < 2 ^ mb ∧
        (envO b).val > 0 ∧
        ∃ rem : Fp p, (envD r).val < 2 ^ mb ∧ rem.val < 2 ^ mb ∧ rem.val < (envO b).val ∧
          envO a = envO b * envD r + rem
  | .intMod r a b mb =>
      mb ≤ maxDivModBits p ∧ (envO a).val < 2 ^ mb ∧ (envO b).val < 2 ^ mb ∧
        (envO b).val > 0 ∧
        ∃ q : Fp p, q.val < 2 ^ mb ∧ (envD r).val < 2 ^ mb ∧ (envD r).val < (envO b).val ∧
          envO a = envO b * q + envD r
  | .assertEq r a b => envO a = envO b ∧ envD r = envO b
  | .assert r a => envO a = 1 ∧ envD r = envO a
  | .rangeCheck r a bits =>
      bits ≤ maxRangeBits p ∧ (envO a).val < 2 ^ bits ∧ envD r = envO a
  | .decompose r a numBits bitResults =>
      numBits ≤ maxRangeBits p ∧ bitResults.size = numBits ∧ (envO a).val < 2 ^ numBits ∧
        envD r = envO a ∧
        ∀ i (hi : i < bitResults.size),
          envD bitResults[i] = Fp.ofNat p (((envO a).val >>> i) % 2)
  | .witnessCall _ _ _ => True

/-- Satisfaction of one instruction by an assignment, following the constraints the R1CS
lowering emits, including the implicit ones (`rhs ≠ 0` for `Div`, boolean enforcement of
the operands of `Mux` / `Not` / `And` / `Or`, the range checks of every comparison and of
`IntDiv` / `IntMod`) and the backend's bit-width caps. -/
def SatInstFull (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) : FastIRInst → Prop
  | .const r v => env r = Fp.ofNat p v
  | .input _ _ _ => True
  | .add r a b => env r = env a + env b
  | .sub r a b => env r = env a - env b
  | .mul r a b => env r = env a * env b
  | .div r a b => env b ≠ 0 ∧ env r * env b = env a
  | .neg r a => env r = -(env a)
  | .mux r c t f => (env c = 0 ∨ env c = 1) ∧ env r = (if env c = 1 then env t else env f)
  | .poseidonHash r a b => env r = H (env a) (env b)
  | .not r a => (env a = 0 ∨ env a = 1) ∧ env r = 1 - env a
  | .and r a b => (env a = 0 ∨ env a = 1) ∧ (env b = 0 ∨ env b = 1) ∧ env r = env a * env b
  | .or r a b =>
      (env a = 0 ∨ env a = 1) ∧ (env b = 0 ∨ env b = 1) ∧
        env r = env a + env b - env a * env b
  | .isEq r a b => env r = (if env a = env b then 1 else 0)
  | .isNeq r a b => env r = (if env a ≠ env b then 1 else 0)
  | .isLt r a b =>
      (env a).val < 2 ^ maxCmpBits p ∧ (env b).val < 2 ^ maxCmpBits p ∧
        env r = (if (env a).val < (env b).val then 1 else 0)
  | .isLe r a b =>
      (env a).val < 2 ^ maxCmpBits p ∧ (env b).val < 2 ^ maxCmpBits p ∧
        env r = (if (env a).val ≤ (env b).val then 1 else 0)
  | .isLtBounded r a b bw =>
      bw ≤ maxCmpBits p ∧ (env a).val < 2 ^ bw ∧ (env b).val < 2 ^ bw ∧
        env r = (if (env a).val < (env b).val then 1 else 0)
  | .isLeBounded r a b bw =>
      bw ≤ maxCmpBits p ∧ (env a).val < 2 ^ bw ∧ (env b).val < 2 ^ bw ∧
        env r = (if (env a).val ≤ (env b).val then 1 else 0)
  | .intDiv r a b mb =>
      mb ≤ maxDivModBits p ∧ (env a).val < 2 ^ mb ∧ (env b).val < 2 ^ mb ∧
        (env b).val > 0 ∧
        ∃ rem : Fp p, (env r).val < 2 ^ mb ∧ rem.val < 2 ^ mb ∧ rem.val < (env b).val ∧
          env a = env b * env r + rem
  | .intMod r a b mb =>
      mb ≤ maxDivModBits p ∧ (env a).val < 2 ^ mb ∧ (env b).val < 2 ^ mb ∧
        (env b).val > 0 ∧
        ∃ q : Fp p, q.val < 2 ^ mb ∧ (env r).val < 2 ^ mb ∧ (env r).val < (env b).val ∧
          env a = env b * q + env r
  | .assertEq r a b => env a = env b ∧ env r = env b
  | .assert r a => env a = 1 ∧ env r = env a
  | .rangeCheck r a bits => bits ≤ maxRangeBits p ∧ (env a).val < 2 ^ bits ∧ env r = env a
  | .decompose r a numBits bitResults =>
      numBits ≤ maxRangeBits p ∧ bitResults.size = numBits ∧ (env a).val < 2 ^ numBits ∧
        env r = env a ∧
        ∀ i (hi : i < bitResults.size),
          env bitResults[i] = Fp.ofNat p (((env a).val >>> i) % 2)
  | .witnessCall _ _ _ => True

/-- An assignment satisfies a program when it satisfies every instruction. -/
def SatIRFull (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) (prog : Array FastIRInst) : Prop :=
  ∀ i (hi : i < prog.size), SatInstFull H env prog[i]

/-- Two programs are equisatisfiable relative to the public variables: every satisfying
assignment of one can be turned into a satisfying assignment of the other with the same
public values, for every interpretation `H` of the Poseidon hash. -/
def EquisatIRFull (pubVars : Array Nat) (p1 p2 : Array FastIRInst) : Prop :=
  ∀ (H : Fp p → Fp p → Fp p),
    (∀ env, SatIRFull H env p1 →
      ∃ env', (∀ v ∈ pubVars.toList, env' v = env v) ∧ SatIRFull H env' p2) ∧
    (∀ env, SatIRFull H env p2 →
      ∃ env', (∀ v ∈ pubVars.toList, env' v = env v) ∧ SatIRFull H env' p1)

theorem satInstFull_iff (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) (i : FastIRInst) :
    SatInstFull H env i ↔ SatInst2 H env env i := by
  cases i <;> exact Iff.rfl

theorem satIRFull_iff_mem (H : Fp p → Fp p → Fp p) (env : Nat → Fp p)
    (prog : Array FastIRInst) :
    SatIRFull H env prog ↔ ∀ x ∈ prog.toList, SatInstFull H env x := by
  constructor
  · intro h x hx
    obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hx
    exact h i (by simpa using hi)
  · intro h i hi
    exact h _ (by simp)

theorem equisatIRFull_refl (pubVars : Array Nat) (prog : Array FastIRInst) :
    EquisatIRFull (p := p) pubVars prog prog :=
  fun _ => ⟨fun env h => ⟨env, fun _ _ => rfl, h⟩, fun env h => ⟨env, fun _ _ => rfl, h⟩⟩

theorem equisatIRFull_symm {pubVars : Array Nat} {p1 p2 : Array FastIRInst}
    (h : EquisatIRFull (p := p) pubVars p1 p2) : EquisatIRFull (p := p) pubVars p2 p1 :=
  fun H => ⟨(h H).2, (h H).1⟩

theorem equisatIRFull_trans {pubVars : Array Nat} {p1 p2 p3 : Array FastIRInst}
    (h12 : EquisatIRFull (p := p) pubVars p1 p2) (h23 : EquisatIRFull (p := p) pubVars p2 p3) :
    EquisatIRFull (p := p) pubVars p1 p3 := by
  intro H
  constructor
  · intro env h
    obtain ⟨e2, hp2, hs2⟩ := (h12 H).1 env h
    obtain ⟨e3, hp3, hs3⟩ := (h23 H).1 e2 hs2
    exact ⟨e3, fun v hv => (hp3 v hv).trans (hp2 v hv), hs3⟩
  · intro env h
    obtain ⟨e2, hp2, hs2⟩ := (h23 H).2 env h
    obtain ⟨e1, hp1, hs1⟩ := (h12 H).2 e2 hs2
    exact ⟨e1, fun v hv => (hp1 v hv).trans (hp2 v hv), hs1⟩

/-- Programs with the same solution set are equisatisfiable. -/
theorem equisatIRFull_of_iff {pubVars : Array Nat} {p1 p2 : Array FastIRInst}
    (h : ∀ (H : Fp p → Fp p → Fp p) env, SatIRFull H env p1 ↔ SatIRFull H env p2) :
    EquisatIRFull (p := p) pubVars p1 p2 :=
  fun H => ⟨fun env hs => ⟨env, fun _ _ => rfl, (h H env).mp hs⟩,
    fun env hs => ⟨env, fun _ _ => rfl, (h H env).mpr hs⟩⟩

/-! ### Operand rewriting and locality -/

/-- Rewriting the operands of an instruction is reading them through the renaming. -/
theorem satInst2_rewriteOperands (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p)
    (rep : Nat → Nat) (i : FastIRInst) :
    SatInst2 H envD envO (i.rewriteOperands rep) ↔ SatInst2 H envD (fun v => envO (rep v)) i := by
  cases i <;> exact Iff.rfl

/-- Satisfaction only depends on the defined variables and on the operands. -/
theorem satInst2_congr (H : Fp p → Fp p → Fp p) {envD envD' envO envO' : Nat → Fp p}
    (i : FastIRInst) (hD : ∀ d ∈ i.definedVars, envD d = envD' d)
    (hO : ∀ o ∈ i.operands, envO o = envO' o) :
    SatInst2 H envD envO i ↔ SatInst2 H envD' envO' i := by
  cases i with
  | decompose r a n bits =>
    have hr : envD r = envD' r := hD r (by simp [FastIRInst.definedVars])
    have ha : envO a = envO' a := hO a (by simp [FastIRInst.operands])
    have hb : ∀ i (hi : i < bits.size), envD bits[i] = envD' bits[i] := fun i hi =>
      hD _ (by simp [FastIRInst.definedVars])
    simp only [SatInst2, hr, ha]
    constructor
    · rintro ⟨h1, h2, h3, h4, h5⟩
      exact ⟨h1, h2, h3, h4, fun i hi => (hb i hi) ▸ h5 i hi⟩
    · rintro ⟨h1, h2, h3, h4, h5⟩
      exact ⟨h1, h2, h3, h4, fun i hi => (hb i hi).symm ▸ h5 i hi⟩
  | witnessCall _ _ _ => exact Iff.rfl
  | input _ _ _ => exact Iff.rfl
  | _ =>
    simp only [FastIRInst.definedVars, FastIRInst.operands, List.mem_cons, List.not_mem_nil,
      or_false, forall_eq_or_imp, forall_eq] at hD hO
    simp [SatInst2, *]

/-! ### Witness evaluation for the DCE-eliminable instructions -/

/-- The value the result of a DCE-eliminable instruction (or of a tautological
`AssertEq`) is forced to take. -/
def evalInst (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) : FastIRInst → Fp p
  | .const _ v => Fp.ofNat p v
  | .add _ a b => env a + env b
  | .sub _ a b => env a - env b
  | .mul _ a b => env a * env b
  | .neg _ a => -(env a)
  | .isEq _ a b => if env a = env b then 1 else 0
  | .isNeq _ a b => if env a ≠ env b then 1 else 0
  | .poseidonHash _ a b => H (env a) (env b)
  | .assertEq _ _ b => env b
  | _ => 0

/-- A DCE-eliminable instruction is a total definition of its result. -/
theorem satInst2_of_isDceEliminable (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p)
    {i : FastIRInst} (h : i.isDceEliminable = true) :
    SatInst2 H envD envO i ↔ envD i.resultVar = evalInst H envO i := by
  cases i <;> simp only [FastIRInst.isDceEliminable, Bool.false_eq_true] at h <;> exact Iff.rfl

theorem satInst2_const (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p) (r v : Nat) :
    SatInst2 H envD envO (.const r v) ↔ envD r = Fp.ofNat p v := Iff.rfl

theorem satInst2_add (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p) (r a b : Nat) :
    SatInst2 H envD envO (.add r a b) ↔ envD r = envO a + envO b := Iff.rfl

theorem satInst2_sub (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p) (r a b : Nat) :
    SatInst2 H envD envO (.sub r a b) ↔ envD r = envO a - envO b := Iff.rfl

theorem satInst2_mul (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p) (r a b : Nat) :
    SatInst2 H envD envO (.mul r a b) ↔ envD r = envO a * envO b := Iff.rfl

theorem satInst2_neg (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p) (r a : Nat) :
    SatInst2 H envD envO (.neg r a) ↔ envD r = -(envO a) := Iff.rfl

theorem satInst2_isEq (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p) (r a b : Nat) :
    SatInst2 H envD envO (.isEq r a b) ↔ envD r = (if envO a = envO b then 1 else 0) :=
  Iff.rfl

theorem satInst2_isNeq (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p) (r a b : Nat) :
    SatInst2 H envD envO (.isNeq r a b) ↔ envD r = (if envO a ≠ envO b then 1 else 0) :=
  Iff.rfl

theorem satInst2_poseidonHash (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p)
    (r a b : Nat) :
    SatInst2 H envD envO (.poseidonHash r a b) ↔ envD r = H (envO a) (envO b) := Iff.rfl

/-- A tautological `AssertEq(x, x)` only defines its alias. -/
theorem satInst2_assertEq_self (H : Fp p → Fp p → Fp p) (envD envO : Nat → Fp p)
    (r x : Nat) :
    SatInst2 H envD envO (.assertEq r x x) ↔ envD r = evalInst H envO (.assertEq r x x) :=
  ⟨fun h => h.2, fun h => ⟨rfl, h⟩⟩

/-- Assignment update at one variable. -/
def updEnv (env : Nat → Fp p) (x : Nat) (val : Fp p) : Nat → Fp p :=
  fun v => if v = x then val else env v

omit [FactPrime p] in
theorem updEnv_self (env : Nat → Fp p) (x : Nat) (val : Fp p) : updEnv env x val x = val := by
  simp [updEnv]

omit [FactPrime p] in
theorem updEnv_of_ne {env : Nat → Fp p} {x v : Nat} {val : Fp p} (h : v ≠ x) :
    updEnv env x val v = env v := by
  simp [updEnv, h]

/-- Every DCE-eliminable instruction can be satisfied by assigning its result. -/
theorem isDceEliminable_exists_witness (H : Fp p → Fp p → Fp p) (env : Nat → Fp p)
    {i : FastIRInst} (h : i.isDceEliminable = true) :
    SatInst2 H (updEnv env i.resultVar (evalInst H env i)) env i :=
  (satInst2_of_isDceEliminable H _ _ h).mpr (updEnv_self _ _ _)

/-- A tautological `AssertEq(x, x)` can be satisfied by assigning its alias. -/
theorem assertEq_self_exists_witness (H : Fp p → Fp p → Fp p) (env : Nat → Fp p)
    (r x : Nat) :
    SatInst2 H (updEnv env r (evalInst H env (.assertEq r x x))) env (.assertEq r x x) :=
  (satInst2_assertEq_self H _ _ r x).mpr (updEnv_self _ _ _)

/-! ### Determinism of the 18 `CseKey` computations -/

/-- The field quotient is unique when the divisor is nonzero. -/
theorem div_unique {x y r₁ r₂ : Fp p} (hy : y ≠ 0) (h₁ : r₁ * y = x) (h₂ : r₂ * y = x) :
    r₁ = r₂ :=
  PrimeField.mul_right_cancel hy (h₁.trans h₂.symm)

omit [FactPrime p] in
/-- Euclidean uniqueness: below the wrap-around bound `2 ^ (2 * mb) < p` the field
equation `a = b * q + r` with `r < b` pins down the integer quotient and remainder. -/
theorem euclid_unique {a b q r : Fp p} {mb : Nat} (hp : 2 ^ (2 * mb) < p)
    (hb : b.val < 2 ^ mb) (hq : q.val < 2 ^ mb) (hr : r.val < b.val) (h : a = b * q + r) :
    q.val = a.val / b.val ∧ r.val = a.val % b.val := by
  have hmul : b.val * (q.val + 1) ≤ 2 ^ mb * 2 ^ mb :=
    Nat.mul_le_mul (Nat.le_of_lt hb) hq
  have hpow : 2 ^ mb * 2 ^ mb = 2 ^ (2 * mb) := by rw [Nat.two_mul, Nat.pow_add]
  have hexp : b.val * (q.val + 1) = b.val * q.val + b.val := by rw [Nat.mul_add, Nat.mul_one]
  have hlt : b.val * q.val + r.val < p := by omega
  have hval : a.val = b.val * q.val + r.val := by
    rw [h, Fp.val_add, Fp.val_mul, Nat.mod_add_mod, Nat.mod_eq_of_lt hlt]
  have hbpos : 0 < b.val := by omega
  constructor
  · rw [hval, Nat.mul_add_div hbpos, Nat.div_eq_of_lt hr, Nat.add_zero]
  · rw [hval, Nat.mul_add_mod, Nat.mod_eq_of_lt hr]

omit [FactPrime p] in
/-- The integer quotient of `IntDiv` is unique. -/
theorem intDiv_unique {a b q₁ q₂ r₁ r₂ : Fp p} {mb : Nat} (hp : 2 ^ (2 * mb) < p)
    (hb : b.val < 2 ^ mb) (hq₁ : q₁.val < 2 ^ mb) (hr₁ : r₁.val < b.val)
    (h₁ : a = b * q₁ + r₁) (hq₂ : q₂.val < 2 ^ mb) (hr₂ : r₂.val < b.val)
    (h₂ : a = b * q₂ + r₂) : q₁ = q₂ :=
  Fp.ext ((euclid_unique hp hb hq₁ hr₁ h₁).1.trans (euclid_unique hp hb hq₂ hr₂ h₂).1.symm)

omit [FactPrime p] in
/-- The integer remainder of `IntMod` is unique. -/
theorem intMod_unique {a b q₁ q₂ r₁ r₂ : Fp p} {mb : Nat} (hp : 2 ^ (2 * mb) < p)
    (hb : b.val < 2 ^ mb) (hq₁ : q₁.val < 2 ^ mb) (hr₁ : r₁.val < b.val)
    (h₁ : a = b * q₁ + r₁) (hq₂ : q₂.val < 2 ^ mb) (hr₂ : r₂.val < b.val)
    (h₂ : a = b * q₂ + r₂) : r₁ = r₂ :=
  Fp.ext ((euclid_unique hp hb hq₁ hr₁ h₁).2.trans (euclid_unique hp hb hq₂ hr₂ h₂).2.symm)

/-- Every `CseKey` computation is deterministic: two instructions with the same key
(hence the same operands) have the same result in every satisfying assignment. -/
theorem cseKey_deterministic (H : Fp p → Fp p → Fp p) (h2 : 2 < p)
    {envD envO : Nat → Fp p} (k : CseKey) {r₁ r₂ : Nat}
    (h₁ : SatInst2 H envD envO (k.toInst r₁)) (h₂ : SatInst2 H envD envO (k.toInst r₂)) :
    envD r₁ = envD r₂ := by
  cases k with
  | add a b => exact h₁.trans h₂.symm
  | sub a b => exact h₁.trans h₂.symm
  | mul a b => exact h₁.trans h₂.symm
  | div a b => exact div_unique h₁.1 h₁.2 h₂.2
  | neg a => exact h₁.trans h₂.symm
  | mux c t f => exact h₁.2.trans h₂.2.symm
  | poseidonHash a b => exact h₁.trans h₂.symm
  | not a => exact h₁.2.trans h₂.2.symm
  | and a b => exact h₁.2.2.trans h₂.2.2.symm
  | or a b => exact h₁.2.2.trans h₂.2.2.symm
  | isEq a b => exact h₁.trans h₂.symm
  | isNeq a b => exact h₁.trans h₂.symm
  | isLt a b => exact h₁.2.2.trans h₂.2.2.symm
  | isLe a b => exact h₁.2.2.trans h₂.2.2.symm
  | isLtBounded a b bw => exact h₁.2.2.2.trans h₂.2.2.2.symm
  | isLeBounded a b bw => exact h₁.2.2.2.trans h₂.2.2.2.symm
  | intDiv a b mb =>
    obtain ⟨hmb, _, hb, _, rem₁, hq₁, _, hr₁, e₁⟩ := h₁
    obtain ⟨_, _, _, _, rem₂, hq₂, _, hr₂, e₂⟩ := h₂
    exact intDiv_unique (two_pow_two_mul_lt_of_le_maxDivModBits h2 hmb) hb hq₁ hr₁ e₁ hq₂ hr₂ e₂
  | intMod a b mb =>
    obtain ⟨hmb, _, hb, _, q₁, hq₁, _, hr₁, e₁⟩ := h₁
    obtain ⟨_, _, _, _, q₂, hq₂, _, hr₂, e₂⟩ := h₂
    exact intMod_unique (two_pow_two_mul_lt_of_le_maxDivModBits h2 hmb) hb hq₁ hr₁ e₁ hq₂ hr₂ e₂

/-- Satisfaction of a key's instruction only sees its result through the assignment. -/
theorem satInst2_toInst_result (H : Fp p → Fp p → Fp p) {envD envD' envO : Nat → Fp p}
    (k : CseKey) {r₁ r₂ : Nat} (h : envD r₁ = envD' r₂) :
    SatInst2 H envD envO (k.toInst r₁) ↔ SatInst2 H envD' envO (k.toInst r₂) := by
  cases k <;> simp only [CseKey.toInst, SatInst2, h]

end Achronyme.IR
