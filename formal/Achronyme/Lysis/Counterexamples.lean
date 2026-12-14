import Achronyme.Gadgets.Bits

/-
  Round 3C — mechanized counterexamples for the Round 3 soundness bugs found by audit,
  together with the soundness of the Rust fixes.

  1. Bit-decomposition field overflow (`structural_op_width` in
     `ir-forge/src/instantiate/exprs/bitwise.rs`, `enforce_n_range` in
     `zkc/src/plonkish_backend/gadgets/range.rs`): with `p < 2 ^ n` the bit patterns of
     `0` and `p` are two distinct boolean vectors with the same sum modulo `p`. The fix
     caps the width at `modulus_bit_size - 1`, where decomposition is unique.
  2. Symbolic loop with an `If` in its body (`body_contains_if` in
     `ir-forge/src/instantiate/stmts/loops.rs`): the symbolic `LoopUnroll` could not
     evaluate the condition and emitted BOTH branches, turning a satisfiable program
     into an unsatisfiable one. The fix forces eager unrolling.
  3. Forward `AssertEq` collapse on a tracked `Input(Witness)`
     (`zkc/src/r1cs_backend/dispatch.rs`): collapsing drops the only constraint on an
     externally bound wire. The fix only marks the SSA value as fresh when
     `!track_input_metadata`.
  4. `EmitDecompose` register slice (`lysis/src/bytecode/validate/registers.rs`): the
     validator only checked the first destination register instead of the whole slice
     `dst_arr .. dst_arr + n_bits`.
-/

namespace Achronyme.Lysis.Counterexamples

open Achronyme.Field Achronyme.R1CS Achronyme.Gadgets

/-- `7` is prime (`modulus_bit_size = 3`, modulus of the small counterexamples). -/
instance factPrime_seven : FactPrime 7 where
  prime := by
    refine ⟨by decide, fun d hd => ?_⟩
    have hle := Nat.le_of_dvd (by decide) hd
    obtain ⟨k, hk⟩ := hd
    have hcases : d = 0 ∨ d = 1 ∨ d = 2 ∨ d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6 ∨ d = 7 := by omega
    rcases hcases with h | h | h | h | h | h | h | h <;> subst h <;> omega

/-- `1 ≠ 2` in every prime field (for `p = 2` the right-hand side is `0`). -/
theorem fp_one_ne_two (p : Nat) [FactPrime p] : Fp.ofNat p 1 ≠ Fp.ofNat p 2 := by
  intro h
  have hp := FactPrime.one_lt p
  have hv : 1 % p = 2 % p := congrArg Fp.val h
  rw [Nat.mod_eq_of_lt hp] at hv
  by_cases h2 : p = 2
  · rw [h2] at hv
    omega
  · rw [Nat.mod_eq_of_lt (by omega)] at hv
    omega

/-! ## 1. Bit-decomposition overflow (`p < 2 ^ n`) -/

/-- `∑_{i < n} b i * 2 ^ i`: the natural number encoded by the bits `b 0, …, b (n - 1)`. -/
def bitSum (b : Nat → Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => bitSum b n + b n * 2 ^ n

/-- The bit vector has length `n` and every entry is `0` or `1`. -/
def IsBitVec (b : Nat → Nat) (n : Nat) : Prop := ∀ i, i < n → b i = 0 ∨ b i = 1

/-- The binary digits of `m` (`WitnessOp::BitExtract`). -/
def bitsOf (m : Nat) : Nat → Nat := fun i => m / 2 ^ i % 2

/-- `structural_op_width` / `enforce_n_range`: `max_field_bits = modulus_bit_size - 1`. -/
def maxFieldBits (modulusBitSize : Nat) : Nat := modulusBitSize - 1

theorem isBitVec_bitsOf (m n : Nat) : IsBitVec (bitsOf m) n := by
  intro i _
  have := Nat.mod_lt (m / 2 ^ i) (by decide : 0 < 2)
  unfold bitsOf
  omega

theorem bitSum_bitsOf (m n : Nat) : bitSum (bitsOf m) n = m % 2 ^ n := by
  induction n with
  | zero => simp [bitSum, Nat.mod_one]
  | succ n ih =>
    simp only [bitSum]
    rw [ih, Nat.mod_pow_succ, bitsOf, Nat.mul_comm]

theorem bitSum_lt_two_pow (b : Nat → Nat) (n : Nat) (hb : IsBitVec b n) :
    bitSum b n < 2 ^ n := by
  induction n with
  | zero => simp [bitSum]
  | succ n ih =>
    have h1 := ih (fun i hi => hb i (Nat.lt_succ_of_lt hi))
    have h2 : b n * 2 ^ n ≤ 2 ^ n := by
      rcases hb n (Nat.lt_succ_self n) with h | h <;> rw [h] <;> omega
    simp only [bitSum, Nat.pow_succ]
    omega

/-- Over the naturals (no modular wraparound) boolean bits are determined by their sum. -/
theorem bitSum_injective (b b' : Nat → Nat) (n : Nat) (hb : IsBitVec b n)
    (hb' : IsBitVec b' n) (h : bitSum b n = bitSum b' n) : ∀ i, i < n → b i = b' i := by
  induction n with
  | zero => intro i hi; exact absurd hi (Nat.not_lt_zero _)
  | succ n ih =>
    have hbn : IsBitVec b n := fun i hi => hb i (Nat.lt_succ_of_lt hi)
    have hbn' : IsBitVec b' n := fun i hi => hb' i (Nat.lt_succ_of_lt hi)
    have h1 := bitSum_lt_two_pow b n hbn
    have h2 := bitSum_lt_two_pow b' n hbn'
    have hpos : 0 < 2 ^ n := Nat.pos_of_ne_zero (by simp)
    simp only [bitSum] at h
    have hmod := congrArg (· % 2 ^ n) h
    simp only [Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt h1, Nat.mod_eq_of_lt h2] at hmod
    have hdiv := congrArg (· / 2 ^ n) h
    simp only [Nat.add_mul_div_right _ _ hpos, Nat.div_eq_of_lt h1, Nat.div_eq_of_lt h2,
      Nat.zero_add] at hdiv
    intro i hi
    rcases Nat.lt_succ_iff_lt_or_eq.mp hi with hlt | heq
    · exact ih hbn hbn' hmod i hlt
    · rw [heq]; exact hdiv

/-- General overflow counterexample: for every prime `p` and width `n` with `p < 2 ^ n`
there are two DISTINCT boolean vectors of length `n` (the binary digits of `0` and of
`p`) whose sums `∑ bᵢ 2^i` are equal in `Fp p` (both are `0`). -/
theorem decompose_overflow_nonunique_general (p : Nat) [FactPrime p] (n : Nat)
    (h : p < 2 ^ n) :
    ∃ b b' : Nat → Nat, IsBitVec b n ∧ IsBitVec b' n ∧ (∃ i, i < n ∧ b i ≠ b' i) ∧
      bitSum b n = 0 ∧ bitSum b' n = p ∧
      Fp.ofNat p (bitSum b n) = Fp.ofNat p (bitSum b' n) ∧ Fp.ofNat p (bitSum b n) = 0 := by
  have hp := FactPrime.pos p
  have h0 : bitSum (bitsOf 0) n = 0 := by
    rw [bitSum_bitsOf, Nat.zero_mod]
  have h1 : bitSum (bitsOf p) n = p := by
    rw [bitSum_bitsOf, Nat.mod_eq_of_lt h]
  have hz : Fp.ofNat p (bitSum (bitsOf 0) n) = 0 := by
    rw [h0]; exact Fp.ofNat_zero
  refine ⟨bitsOf 0, bitsOf p, isBitVec_bitsOf 0 n, isBitVec_bitsOf p n, ?_, h0, h1, ?_, hz⟩
  · apply Classical.byContradiction
    intro hne
    have hall : ∀ i, i < n → bitsOf 0 i = bitsOf p i := fun i hi =>
      Classical.byContradiction (fun hc => hne ⟨i, hi, hc⟩)
    have hsum : ∀ k, k ≤ n → bitSum (bitsOf 0) k = bitSum (bitsOf p) k := by
      intro k
      induction k with
      | zero => intro _; rfl
      | succ k ih =>
        intro hk
        simp only [bitSum]
        rw [ih (Nat.le_of_succ_le hk), hall k hk]
    have := hsum n (Nat.le_refl n)
    omega
  · rw [hz, h1]
    exact ((Fp.ofNat_eq_zero_iff p).mpr (Nat.dvd_refl p)).symm

/-- Fix corollary: when `2 ^ n ≤ p`, two boolean vectors with the same sum in `Fp p` are
equal — bit decomposition is unique. -/
theorem decompose_unique_of_pow2_le_prime (p : Nat) [FactPrime p] (n : Nat)
    (hp : 2 ^ n ≤ p) (b b' : Nat → Nat) (hb : IsBitVec b n) (hb' : IsBitVec b' n)
    (h : Fp.ofNat p (bitSum b n) = Fp.ofNat p (bitSum b' n)) : ∀ i, i < n → b i = b' i :=
  bitSum_injective b b' n hb hb'
    (Fp.ofNat_inj_of_lt (Nat.lt_of_lt_of_le (bitSum_lt_two_pow b n hb) hp)
      (Nat.lt_of_lt_of_le (bitSum_lt_two_pow b' n hb') hp) h)

/-- A width accepted by the Rust guard (`n ≤ modulus_bit_size - 1`) satisfies `2 ^ n < p`
whenever `modulus_bit_size` really is the bit size of `p` (`2 ^ (bits - 1) < p`). -/
theorem pow2_lt_of_le_maxFieldBits (p modulusBitSize n : Nat)
    (hbits : 2 ^ (modulusBitSize - 1) < p) (hn : n ≤ maxFieldBits modulusBitSize) :
    2 ^ n < p :=
  Nat.lt_of_le_of_lt (Nat.pow_le_pow_right (by decide) hn) hbits

/-- The guarded width makes decomposition unique (the fixed `structural_op_width` /
`enforce_n_range` overflow guard). -/
theorem decompose_unique_of_le_maxFieldBits (p : Nat) [FactPrime p] (modulusBitSize n : Nat)
    (hbits : 2 ^ (modulusBitSize - 1) < p) (hn : n ≤ maxFieldBits modulusBitSize)
    (b b' : Nat → Nat) (hb : IsBitVec b n) (hb' : IsBitVec b' n)
    (h : Fp.ofNat p (bitSum b n) = Fp.ofNat p (bitSum b' n)) : ∀ i, i < n → b i = b' i :=
  decompose_unique_of_pow2_le_prime p n
    (Nat.le_of_lt (pow2_lt_of_le_maxFieldBits p modulusBitSize n hbits hn)) b b' hb hb' h

/-- The guard is sharp: one bit more than `max_field_bits` already overflows whenever
`modulus_bit_size` is the bit size of `p` (`p < 2 ^ bits`). -/
theorem decompose_overflow_at_modulusBitSize (p : Nat) [FactPrime p] (modulusBitSize : Nat)
    (hbits : p < 2 ^ modulusBitSize) :
    ∃ b b' : Nat → Nat, IsBitVec b modulusBitSize ∧ IsBitVec b' modulusBitSize ∧
      (∃ i, i < modulusBitSize ∧ b i ≠ b' i) ∧
      Fp.ofNat p (bitSum b modulusBitSize) = Fp.ofNat p (bitSum b' modulusBitSize) := by
  obtain ⟨b, b', hb, hb', hne, _, _, heq, _⟩ :=
    decompose_overflow_nonunique_general p modulusBitSize hbits
  exact ⟨b, b', hb, hb', hne, heq⟩

/-- The production ceilings asserted by the Rust test
`structural_op_width_respects_field_safe_ceiling` (253 / 254 / 63) are field-safe. -/
theorem maxFieldBits_production_safe :
    2 ^ maxFieldBits 254 < BN254_P ∧ 2 ^ maxFieldBits 255 < BLS12_381_P ∧
      2 ^ maxFieldBits 64 < GOLDILOCKS_P :=
  ⟨bn254_two_pow_253_lt, bls12_381_two_pow_254_lt, goldilocks_two_pow_63_lt⟩

/-! ### The same overflow on the real R1CS gadgets -/

/-- If wire `k + i` carries the `i`-th binary digit of `m`, the bit wires
`k, …, k + n - 1` sum to `m % 2 ^ n`. -/
theorem natBitSum_range'_digits {p : Nat} [FactPrime p] (w : Witness (Fp p)) (n k m : Nat)
    (hw : ∀ i, i < n → (w (k + i)).val = m / 2 ^ i % 2) :
    natBitSum w (List.range' k n) = m % 2 ^ n := by
  induction n generalizing k m with
  | zero => simp [natBitSum, Nat.mod_one]
  | succ n ih =>
    have h0 : (w k).val = m % 2 := by
      have := hw 0 (Nat.succ_pos n)
      simpa using this
    have hrec : natBitSum w (List.range' (k + 1) n) = m / 2 % 2 ^ n := by
      apply ih
      intro i hi
      have := hw (i + 1) (Nat.succ_lt_succ hi)
      rw [Nat.pow_succ', ← Nat.div_div_eq_div_mul] at this
      have e : k + 1 + i = k + (i + 1) := by omega
      rw [e]
      exact this
    simp only [List.range'_succ, natBitSum]
    rw [h0, hrec, Nat.pow_succ', Nat.mod_mul]

/-- The witness whose bit wires `1 … n` hold the binary digits of `m` (every other wire
except the constant-one wire is `0`). -/
def digitWitness (p : Nat) [FactPrime p] (n m : Nat) : Witness (Fp p) :=
  fun v => if v = 0 then 1 else if v ≤ n then Fp.ofNat p (m / 2 ^ (v - 1) % 2) else 0

theorem digitWitness_bit {p : Nat} [FactPrime p] (n m i : Nat) (hi : i < n) :
    (digitWitness p n m (1 + i)).val = m / 2 ^ i % 2 := by
  have h1 : ¬ (1 + i = 0) := by omega
  have h2 : 1 + i ≤ n := by omega
  have h3 : 1 + i - 1 = i := by omega
  simp only [digitWitness, h1, h2, ↓reduceIte, h3]
  exact val_ofNat_mod_two _

theorem digitWitness_sat {p : Nat} [FactPrime p] (n m : Nat) (hm : p ∣ m % 2 ^ n) :
    Satisfies (digitWitness p n m)
      (rangeCheckConstraints p (LC.fromVar (n + 1)) (List.range' 1 n)) := by
  rw [rangeCheck_sat_iff]
  refine ⟨rfl, fun b hb => ?_, ?_⟩
  · obtain ⟨hb1, hb2⟩ := List.mem_range'_1.mp hb
    have h1 : ¬ (b = 0) := Nat.ne_of_gt hb1
    have h2 : b ≤ n := by
      rw [Nat.add_comm] at hb2
      exact Nat.le_of_lt_succ hb2
    simp only [digitWitness, h1, h2, ↓reduceIte]
    exact isBool_ofNat_mod_two _
  · rw [evalLC_fromVar, natBitSum_range'_digits _ n 1 m (fun i hi => digitWitness_bit n m i hi)]
    have h1 : ¬ (n + 1 = 0) := by omega
    have h2 : ¬ (n + 1 ≤ n) := by omega
    simp only [digitWitness, h1, h2, ↓reduceIte]
    exact ((Fp.ofNat_eq_zero_iff _).mpr hm).symm

/-- General R1CS-level overflow: for every prime `p` and width `n` with `p < 2 ^ n`, the
`RangeCheck` / `Decompose` system of the value `0` over bit wires `1 … n` is satisfied by
two witnesses that differ on a bit wire. -/
theorem rangeCheck_overflow_nonunique_general (p : Nat) [FactPrime p] (n : Nat)
    (h : p < 2 ^ n) :
    ∃ w₁ w₂ : Witness (Fp p),
      Satisfies w₁ (rangeCheckConstraints p (LC.fromVar (n + 1)) (List.range' 1 n)) ∧
      Satisfies w₂ (rangeCheckConstraints p (LC.fromVar (n + 1)) (List.range' 1 n)) ∧
      evalLC w₁ (LC.fromVar (n + 1)) = 0 ∧ evalLC w₂ (LC.fromVar (n + 1)) = 0 ∧
      ∃ b ∈ List.range' 1 n, w₁ b ≠ w₂ b := by
  have hp := FactPrime.pos p
  have hval : ∀ m, evalLC (digitWitness p n m) (LC.fromVar (n + 1)) = 0 := by
    intro m
    have h1 : ¬ (n + 1 = 0) := by omega
    have h2 : ¬ (n + 1 ≤ n) := by omega
    rw [evalLC_fromVar]
    simp only [digitWitness, h1, h2, ↓reduceIte]
  refine ⟨digitWitness p n 0, digitWitness p n p,
    digitWitness_sat n 0 (by rw [Nat.zero_mod]; exact Nat.dvd_zero p),
    digitWitness_sat n p (by rw [Nat.mod_eq_of_lt h]; exact Nat.dvd_refl p),
    hval 0, hval p, ?_⟩
  apply Classical.byContradiction
  intro hne
  have hall : ∀ b ∈ List.range' 1 n, digitWitness p n 0 b = digitWitness p n p b :=
    fun b hb => Classical.byContradiction (fun hc => hne ⟨b, hb, hc⟩)
  have hsum := natBitSum_congr (digitWitness p n 0) (digitWitness p n p) _ hall
  rw [natBitSum_range'_digits _ n 1 0 (fun i hi => digitWitness_bit n 0 i hi),
    natBitSum_range'_digits _ n 1 p (fun i hi => digitWitness_bit n p i hi),
    Nat.zero_mod, Nat.mod_eq_of_lt h] at hsum
  omega

/-- Concrete `Decompose` overflow: `p = 7` (`modulus_bit_size = 3`) and `n = 3` bits
(`2 ^ 3 = 8 ≥ 7`). The materializing `Decompose` system of the value `0` is satisfied by
the bit patterns `[0,0,0]` (`= 0`) and `[1,1,1]` (`= 7 ≡ 0`): two distinct boolean
vectors, same sum constraint. The unguarded width exceeds `max_field_bits = 2`. -/
theorem decompose_overflow_nonunique_counterexample :
    ∃ w₁ w₂ : Witness (Fp 7),
      Satisfies w₁ (decomposeConstraints 7 (LC.fromVar 5) 4 [1, 2, 3]) ∧
      Satisfies w₂ (decomposeConstraints 7 (LC.fromVar 5) 4 [1, 2, 3]) ∧
      evalLC w₁ (LC.fromVar 5) = 0 ∧ evalLC w₂ (LC.fromVar 5) = 0 ∧
      [w₁ 1, w₁ 2, w₁ 3] = [0, 0, 0] ∧ [w₂ 1, w₂ 2, w₂ 3] = [1, 1, 1] ∧
      w₁ 1 ≠ w₂ 1 ∧ ¬ (2 ^ 3 ≤ 7) ∧ ¬ (3 ≤ maxFieldBits 3) :=
  ⟨fun v => Fp.ofNat 7 ([1, 0, 0, 0, 0, 0].getD v 0),
   fun v => Fp.ofNat 7 ([1, 1, 1, 1, 0, 0].getD v 0), by decide⟩

/-- Concrete `enforce_n_range` overflow on the single-variable path of `materialize_lc`
(`p = 7`, `n = 3`): the range check `x ∈ [0, 2 ^ 3)` of `x = 0` accepts both `[0,0,0]`
and `[1,1,1]`. -/
theorem enforceNRange_overflow_nonunique_counterexample :
    ∃ w₁ w₂ : Witness (Fp 7),
      Satisfies w₁ (enforceNRangeConstraints 7 (LC.fromVar 4) 5 [1, 2, 3]) ∧
      Satisfies w₂ (enforceNRangeConstraints 7 (LC.fromVar 4) 5 [1, 2, 3]) ∧
      evalLC w₁ (LC.fromVar 4) = 0 ∧ evalLC w₂ (LC.fromVar 4) = 0 ∧
      [w₁ 1, w₁ 2, w₁ 3] = [0, 0, 0] ∧ [w₂ 1, w₂ 2, w₂ 3] = [1, 1, 1] ∧
      w₁ 1 ≠ w₂ 1 ∧ ¬ (2 ^ 3 ≤ 7) ∧ ¬ (3 ≤ maxFieldBits 3) :=
  ⟨fun v => Fp.ofNat 7 ([1, 0, 0, 0, 0, 0].getD v 0),
   fun v => Fp.ofNat 7 ([1, 1, 1, 1, 0, 0].getD v 0), by decide⟩

/-- Fix on the real gadget: once the width passes the guard `n ≤ modulus_bit_size - 1`,
two satisfying `enforce_n_range` witnesses with the same source value agree on every bit
wire. -/
theorem enforceNRange_bits_unique_of_le_maxFieldBits (p : Nat) [FactPrime p]
    (modulusBitSize : Nat) (valLC : LC (Fp p)) (srcVar : Var) (bitVars : List Var)
    (w₁ w₂ : Witness (Fp p)) (hbits : 2 ^ (modulusBitSize - 1) < p)
    (hn : bitVars.length ≤ maxFieldBits modulusBitSize)
    (h₁ : Satisfies w₁ (enforceNRangeConstraints p valLC srcVar bitVars))
    (h₂ : Satisfies w₂ (enforceNRangeConstraints p valLC srcVar bitVars))
    (hval : evalLC w₁ valLC = evalLC w₂ valLC) : ∀ b ∈ bitVars, w₁ b = w₂ b :=
  rangeCheck_bits_unique valLC bitVars w₁ w₂
    (Nat.le_of_lt (pow2_lt_of_le_maxFieldBits p modulusBitSize _ hbits hn))
    (enforceNRange_sat_rangeCheck valLC srcVar bitVars w₁ h₁)
    (enforceNRange_sat_rangeCheck valLC srcVar bitVars w₂ h₂) hval

/-! ## 2. Symbolic loop emitting both `If` branches -/

/-- `assert_eq(var, const)`. -/
structure AssertEq where
  var : Nat
  const : Nat
deriving DecidableEq, Repr

/-- A loop-body node: a plain assertion, or `if iter_var == k { then } else { else }`
(`CircuitNode::If` whose condition depends on the loop variable). -/
inductive LoopNode where
  | assert (a : AssertEq)
  | ifIterEq (k : Nat) (thenBody elseBody : List AssertEq)
deriving Repr

/-- All emitted assertions hold in `env`. -/
def AssertsHold {p : Nat} [FactPrime p] (env : Nat → Fp p) (l : List AssertEq) : Prop :=
  ∀ a ∈ l, env a.var = Fp.ofNat p a.const

/-- Source semantics of one node at iteration `i`: only the taken branch is asserted. -/
def nodeSem {p : Nat} [FactPrime p] (env : Nat → Fp p) (i : Nat) : LoopNode → Prop
  | .assert a => AssertsHold env [a]
  | .ifIterEq k t e => if i = k then AssertsHold env t else AssertsHold env e

/-- Source semantics of `for i in start .. start + len { body }`. -/
def loopSem {p : Nat} [FactPrime p] (env : Nat → Fp p) (start len : Nat)
    (body : List LoopNode) : Prop :=
  ∀ i, start ≤ i → i < start + len → ∀ node ∈ body, nodeSem env i node

/-- Eager unrolling of one node: `iter_var` is the constant `i`, so `eval_const_expr(cond)`
succeeds and only the taken branch is emitted. -/
def eagerNode (i : Nat) : LoopNode → List AssertEq
  | .assert a => [a]
  | .ifIterEq k t e => if i = k then t else e

/-- The fixed path (`body_contains_if` forces eager unrolling): one copy of the body per
iteration with the loop variable bound to a constant. -/
def eagerUnroll (start len : Nat) (body : List LoopNode) : List AssertEq :=
  (List.range' start len).flatMap (fun i => body.flatMap (eagerNode i))

/-- The buggy symbolic `LoopUnroll`: `iter_var` is symbolic, `eval_const_expr(cond)`
fails, and BOTH `then_body` and `else_body` are emitted. -/
def symbolicNode : LoopNode → List AssertEq
  | .assert a => [a]
  | .ifIterEq _ t e => t ++ e

/-- The buggy symbolic body, replayed for every iteration. -/
def symbolicUnroll (start len : Nat) (body : List LoopNode) : List AssertEq :=
  (List.range' start len).flatMap (fun _ => body.flatMap symbolicNode)

/-- Eager unrolling emits exactly the taken branch. -/
theorem eagerNode_taken (k : Nat) (t e : List AssertEq) :
    eagerNode k (.ifIterEq k t e) = t := by
  simp [eagerNode]

/-- Eager unrolling emits exactly the `else` branch when the condition is false. -/
theorem eagerNode_not_taken (i k : Nat) (t e : List AssertEq) (h : i ≠ k) :
    eagerNode i (.ifIterEq k t e) = e := by
  simp [eagerNode, h]

theorem assertsHold_eagerNode {p : Nat} [FactPrime p] (env : Nat → Fp p) (i : Nat)
    (node : LoopNode) : AssertsHold env (eagerNode i node) ↔ nodeSem env i node := by
  cases node with
  | assert a => exact Iff.rfl
  | ifIterEq k t e =>
    by_cases h : i = k <;> simp [eagerNode, nodeSem, h]

/-- Fix soundness: the eager unrolling is satisfied by exactly the environments that
satisfy the source semantics of the loop — only the taken branch of every iteration is
constrained, so satisfiability is preserved (in both directions). -/
theorem eager_unroll_if_branch_preserves_sat {p : Nat} [FactPrime p] (env : Nat → Fp p)
    (start len : Nat) (body : List LoopNode) :
    AssertsHold env (eagerUnroll start len body) ↔ loopSem env start len body := by
  constructor
  · intro h i hlo hhi node hnode
    rw [← assertsHold_eagerNode]
    intro a ha
    apply h a
    simp only [eagerUnroll, List.mem_flatMap]
    exact ⟨i, List.mem_range'_1.mpr ⟨hlo, hhi⟩, node, hnode, ha⟩
  · intro h a ha
    simp only [eagerUnroll, List.mem_flatMap] at ha
    obtain ⟨i, hi, node, hnode, ha⟩ := ha
    obtain ⟨hlo, hhi⟩ := List.mem_range'_1.mp hi
    exact (assertsHold_eagerNode env i node).mpr (h i hlo hhi node hnode) a ha

/-- Every eagerly emitted assertion is also emitted by the symbolic path. -/
theorem eagerNode_subset_symbolicNode (i : Nat) (node : LoopNode) (a : AssertEq)
    (ha : a ∈ eagerNode i node) : a ∈ symbolicNode node := by
  cases node with
  | assert b => exact ha
  | ifIterEq k t e =>
    simp only [eagerNode] at ha
    simp only [symbolicNode, List.mem_append]
    split at ha
    · exact Or.inl ha
    · exact Or.inr ha

/-- The symbolic emission only ever ADDS constraints: it over-constrains the circuit
(rejecting valid executions) rather than dropping a constraint. -/
theorem symbolic_sat_implies_eager_sat {p : Nat} [FactPrime p] (env : Nat → Fp p)
    (start len : Nat) (body : List LoopNode)
    (h : AssertsHold env (symbolicUnroll start len body)) :
    AssertsHold env (eagerUnroll start len body) := by
  intro a ha
  apply h a
  simp only [eagerUnroll, List.mem_flatMap] at ha
  obtain ⟨i, hi, node, hnode, ha⟩ := ha
  simp only [symbolicUnroll, List.mem_flatMap]
  exact ⟨i, hi, node, hnode, eagerNode_subset_symbolicNode i node a ha⟩

/-- The body `if i == 0 { assert_eq(x, 1) } else { assert_eq(x, 2) }` with `x` = variable
`0`. -/
def dualBranchBody : List LoopNode := [.ifIterEq 0 [⟨0, 1⟩] [⟨0, 2⟩]]

/-- The symbolic emission of `dualBranchBody` is `assert_eq(x, 1) ∧ assert_eq(x, 2)`. -/
theorem symbolicUnroll_dualBranchBody :
    symbolicUnroll 0 1 dualBranchBody = [⟨0, 1⟩, ⟨0, 2⟩] := by decide

/-- The eager emission of `dualBranchBody` is `assert_eq(x, 1)` alone. -/
theorem eagerUnroll_dualBranchBody : eagerUnroll 0 1 dualBranchBody = [⟨0, 1⟩] := by decide

/-- Counterexample: `for i in 0..1 { if i == 0 { assert_eq(x, 1) } else { assert_eq(x, 2) } }`
over ANY prime field. The source program and its eager unrolling are satisfiable
(`x = 1`), but the buggy symbolic `LoopUnroll` emits both branches, i.e.
`assert_eq(x, 1) ∧ assert_eq(x, 2)`, which no assignment satisfies. -/
theorem symbolic_loop_dual_branch_unsat_counterexample (p : Nat) [FactPrime p] :
    (∃ env : Nat → Fp p, loopSem env 0 1 dualBranchBody) ∧
    (∃ env : Nat → Fp p, AssertsHold env (eagerUnroll 0 1 dualBranchBody)) ∧
    ¬ ∃ env : Nat → Fp p, AssertsHold env (symbolicUnroll 0 1 dualBranchBody) := by
  have heager : AssertsHold (fun _ => Fp.ofNat p 1) (eagerUnroll 0 1 dualBranchBody) := by
    rw [eagerUnroll_dualBranchBody]
    intro a ha
    rw [List.mem_singleton.mp ha]
  refine ⟨⟨_, (eager_unroll_if_branch_preserves_sat _ 0 1 dualBranchBody).mp heager⟩,
    ⟨_, heager⟩, ?_⟩
  rintro ⟨env, h⟩
  rw [symbolicUnroll_dualBranchBody] at h
  have h1 : env 0 = Fp.ofNat p 1 := h ⟨0, 1⟩ (by simp)
  have h2 : env 0 = Fp.ofNat p 2 := h ⟨0, 2⟩ (by simp)
  exact fp_one_ne_two p (h1.symm.trans h2)

/-! ## 3. Forward `AssertEq` collapse on a tracked `Input(Witness)` -/

/-- Buggy bookkeeping: the `Input(Witness)` result is inserted into
`fresh_unconstrained_ssa` regardless of `track_input_metadata`. -/
def freshBuggy (_trackInputMetadata : Bool) : Bool := true

/-- Fixed bookkeeping (`dispatch.rs`): inserted only when `!self.track_input_metadata`. -/
def freshFixed (trackInputMetadata : Bool) : Bool := !trackInputMetadata

/-- R1CS emitted for `Input(Witness) x` (bound to wire `wx`) followed by
`AssertEq(x, c)`. When `forward_assert_eq_collapse` fires on a fresh private SSA value,
`lc_map[x]` is rebound to `Const(c)` and NO constraint is emitted; otherwise
`enforce_equal(wx, c)` is emitted. -/
def compileInputAssertEq {p : Nat} [FactPrime p] (forwardCollapse fresh : Bool) (wx : Var)
    (c : Fp p) : System (Fp p) :=
  if forwardCollapse && fresh then [] else [Constraint.eq (LC.fromVar wx) (LC.fromConst c)]

theorem compileInputAssertEq_buggy {p : Nat} [FactPrime p] (track : Bool) (wx : Var)
    (c : Fp p) : compileInputAssertEq true (freshBuggy track) wx c = [] := rfl

theorem compileInputAssertEq_fixed_tracked {p : Nat} [FactPrime p] (forwardCollapse : Bool)
    (wx : Var) (c : Fp p) :
    compileInputAssertEq forwardCollapse (freshFixed true) wx c =
      [Constraint.eq (LC.fromVar wx) (LC.fromConst c)] := by
  simp [compileInputAssertEq, freshFixed]

/-- The buggy collapse leaves the externally bound wire completely unconstrained: EVERY
witness (with the constant wire set) is accepted. -/
theorem buggy_forward_collapse_accepts_every_witness {p : Nat} [FactPrime p] (track : Bool)
    (wx : Var) (c : Fp p) (w : Witness (Fp p)) (h1 : w Var.ONE = 1) :
    Satisfies w (compileInputAssertEq true (freshBuggy track) wx c) := by
  rw [compileInputAssertEq_buggy]
  exact ⟨h1, fun _ hc => absurd hc List.not_mem_nil⟩

/-- Fix soundness: with `track_input_metadata = true` the gated system binds the witness
wire — whatever the value of `forward_assert_eq_collapse`, a witness satisfies it iff the
constant wire is `1` and `w(wx) = c`. -/
theorem gated_forward_collapse_preserves_witness_binding {p : Nat} [FactPrime p]
    (forwardCollapse : Bool) (wx : Var) (c : Fp p) (w : Witness (Fp p)) :
    Satisfies w (compileInputAssertEq forwardCollapse (freshFixed true) wx c) ↔
      w Var.ONE = 1 ∧ w wx = c := by
  rw [compileInputAssertEq_fixed_tracked]
  constructor
  · rintro ⟨h1, hc⟩
    have := (satisfiesConstraint_eq_iff w _ _ h1).mp (hc _ List.mem_cons_self)
    rw [evalLC_fromVar, evalLC_fromConst w c h1] at this
    exact ⟨h1, this⟩
  · rintro ⟨h1, hx⟩
    refine ⟨h1, fun con hcon => ?_⟩
    rw [List.mem_singleton.mp hcon, satisfiesConstraint_eq_iff w _ _ h1, evalLC_fromVar,
      evalLC_fromConst w c h1]
    exact hx

/-- The fixed system rejects every forged witness. -/
theorem gated_forward_collapse_rejects_forged_witness {p : Nat} [FactPrime p]
    (forwardCollapse : Bool) (wx : Var) (c : Fp p) (w : Witness (Fp p)) (hne : w wx ≠ c) :
    ¬ Satisfies w (compileInputAssertEq forwardCollapse (freshFixed true) wx c) :=
  fun h => hne ((gated_forward_collapse_preserves_witness_binding forwardCollapse wx c w).mp h).2

/-- General counterexample: over every prime field, for every asserted constant `c` and
every witness wire `wx` (not the constant wire), the buggy collapse accepts a forged
witness with `w(wx) = c + 1 ≠ c` that the fixed system rejects. -/
theorem forward_assert_collapse_unbound_witness_general (p : Nat) [FactPrime p] (wx : Var)
    (hwx : wx ≠ Var.ONE) (c : Fp p) :
    ∃ w : Witness (Fp p), w wx ≠ c ∧
      Satisfies w (compileInputAssertEq true (freshBuggy true) wx c) ∧
      ¬ Satisfies w (compileInputAssertEq true (freshFixed true) wx c) := by
  have hself : updateWitness (fun _ => (1 : Fp p)) wx (c + 1) wx = c + 1 :=
    updateWitness_self _ _ _
  have hne : updateWitness (fun _ => (1 : Fp p)) wx (c + 1) wx ≠ c := by
    rw [hself]
    intro h
    have h' : c + 1 = c + 0 := by rw [h, PrimeField.add_zero]
    exact PrimeField.one_ne_zero (PrimeField.add_left_cancel h')
  refine ⟨_, hne, buggy_forward_collapse_accepts_every_witness true wx c _ ?_,
    gated_forward_collapse_rejects_forged_witness true wx c _ hne⟩
  exact updateWitness_of_ne _ _ (Ne.symm hwx)

/-- Concrete counterexample over `Fp 7`: `Input(Witness) x` on wire `1`, then
`AssertEq(x, 1)` with `track_input_metadata = true`. The forged witness `w(1) = 2`
SATISFIES the (empty) buggy collapsed system, while the fixed system — which keeps
`w(1) = 1` — rejects it, and in fact rejects every witness with `w(1) ≠ 1`. -/
theorem forward_assert_collapse_unbound_witness_counterexample :
    ∃ w : Witness (Fp 7), w Var.ONE = 1 ∧ w 1 = Fp.ofNat 7 2 ∧ w 1 ≠ 1 ∧
      compileInputAssertEq true (freshBuggy true) 1 (1 : Fp 7) = [] ∧
      Satisfies w (compileInputAssertEq true (freshBuggy true) 1 (1 : Fp 7)) ∧
      ¬ Satisfies w (compileInputAssertEq true (freshFixed true) 1 (1 : Fp 7)) ∧
      ∀ w' : Witness (Fp 7), w' 1 ≠ 1 →
        ¬ Satisfies w' (compileInputAssertEq true (freshFixed true) 1 (1 : Fp 7)) := by
  have hne : (fun v => Fp.ofNat 7 ([1, 2].getD v 0) : Witness (Fp 7)) 1 ≠ 1 := by decide
  exact ⟨fun v => Fp.ofNat 7 ([1, 2].getD v 0), by decide, by decide, hne, rfl,
    buggy_forward_collapse_accepts_every_witness true 1 1 _ (by decide),
    gated_forward_collapse_rejects_forged_witness true 1 1 _ hne,
    fun w' hw' => gated_forward_collapse_rejects_forged_witness true 1 1 w' hw'⟩

/-- Why the collapse is legitimate in the untracked case (`track_input_metadata = false`,
the wire is a private intermediate nobody binds externally): dropping `wx = c` is
equisatisfiable up to the public wires, because the prover can always set `wx := c`. -/
theorem untracked_forward_collapse_equisat {p : Nat} [FactPrime p] (numPub : Nat) (wx : Var)
    (hwx : numPub < wx) (c : Fp p) :
    Equisatisfiable numPub (compileInputAssertEq true (freshFixed false) wx c)
      (compileInputAssertEq false (freshFixed false) wx c) := by
  have hl : compileInputAssertEq true (freshFixed false) wx c = [] := rfl
  have hr : compileInputAssertEq false (freshFixed false) wx c =
      [Constraint.eq (LC.fromVar wx) (LC.fromConst c)] := rfl
  rw [hl, hr]
  constructor
  · rintro w ⟨h1, _⟩
    have hone : updateWitness w wx c Var.ONE = 1 := by
      have hne : (0 : Nat) ≠ wx := by omega
      rw [updateWitness_of_ne w c (show Var.ONE ≠ wx from hne)]
      exact h1
    refine ⟨updateWitness w wx c, ⟨hone, fun con hcon => ?_⟩, fun v hv => ?_⟩
    · rw [List.mem_singleton.mp hcon, satisfiesConstraint_eq_iff _ _ _ hone, evalLC_fromVar,
        evalLC_fromConst _ c hone]
      exact updateWitness_self w wx c
    · have hne : (v : Nat) ≠ wx := by omega
      exact (updateWitness_of_ne w c hne).symm
  · rintro w ⟨h1, _⟩
    exact ⟨w, ⟨h1, fun _ hc => absurd hc List.not_mem_nil⟩, fun _ _ => rfl⟩

/-! ## 4. `EmitDecompose` register-slice bounds -/

/-- `Opcode::EmitDecompose { dst_arr, src, n_bits }`: reads register `src` and writes the
registers `dst_arr, dst_arr + 1, …, dst_arr + n_bits - 1`. -/
structure EmitDecompose where
  dstArr : Nat
  src : Nat
  nBits : Nat
deriving DecidableEq, Repr

/-- Registers read by the instruction. -/
def EmitDecompose.reads (op : EmitDecompose) : List Nat := [op.src]

/-- Registers written by the instruction. -/
def EmitDecompose.writes (op : EmitDecompose) : List Nat := List.range' op.dstArr op.nBits

/-- Every register touched by the instruction lies inside a frame of `frameSize`
registers. -/
def EmitDecompose.InBounds (frameSize : Nat) (op : EmitDecompose) : Prop :=
  (∀ r ∈ op.reads, r < frameSize) ∧ ∀ r ∈ op.writes, r < frameSize

/-- The buggy validator: `dst_arr` and `src` are treated as two single registers. -/
def buggyRegisterCheck (frameSize : Nat) (op : EmitDecompose) : Bool :=
  decide (op.dstArr < frameSize) && decide (op.src < frameSize)

/-- The fixed validator (`validate/registers.rs`): `src < frame_size`, and when
`n_bits > 0` the whole slice must fit, `dst_arr + n_bits ≤ frame_size`. -/
def fixedRegisterCheck (frameSize : Nat) (op : EmitDecompose) : Bool :=
  decide (op.src < frameSize) &&
    (decide (op.nBits = 0) || decide (op.dstArr + op.nBits ≤ frameSize))

theorem EmitDecompose.mem_writes (op : EmitDecompose) (r : Nat) :
    r ∈ op.writes ↔ ∃ i, i < op.nBits ∧ r = op.dstArr + i := by
  unfold EmitDecompose.writes
  rw [List.mem_range'_1]
  constructor
  · rintro ⟨h1, h2⟩
    exact ⟨r - op.dstArr, by omega, by omega⟩
  · rintro ⟨i, hi, rfl⟩
    omega

/-- Counterexample (`frameSize = 4`, `dstArr = 2`, `src = 0`, `nBits = 4`): the buggy
single-register check PASSES (`2 < 4 ∧ 0 < 4`), yet the instruction writes register
`dstArr + 2 = 4 ≥ frameSize` — out of bounds. The fixed check rejects it. -/
theorem emitDecompose_oob_counterexample :
    buggyRegisterCheck 4 ⟨2, 0, 4⟩ = true ∧
    (2 + 2 ∈ (⟨2, 0, 4⟩ : EmitDecompose).writes ∧ ¬ (2 + 2 < 4)) ∧
    ¬ EmitDecompose.InBounds 4 ⟨2, 0, 4⟩ ∧
    fixedRegisterCheck 4 ⟨2, 0, 4⟩ = false := by
  have hmem : 2 + 2 ∈ (⟨2, 0, 4⟩ : EmitDecompose).writes := by decide
  exact ⟨by decide, ⟨hmem, by decide⟩, fun h => absurd (h.2 _ hmem) (by decide), by decide⟩

/-- Fix soundness (as stated by the audit): `src < frameSize ∧ dstArr + nBits ≤ frameSize`
guarantees that the read register and every written register `dstArr + i` (`i < nBits`)
are strictly below `frameSize`. -/
theorem emitDecompose_slice_check_sound (frameSize : Nat) (op : EmitDecompose)
    (hsrc : op.src < frameSize) (hslice : op.dstArr + op.nBits ≤ frameSize) :
    op.src < frameSize ∧ (∀ i, i < op.nBits → op.dstArr + i < frameSize) ∧
      op.InBounds frameSize := by
  have hw : ∀ i, i < op.nBits → op.dstArr + i < frameSize := fun i hi => by omega
  refine ⟨hsrc, hw, fun r hr => ?_, fun r hr => ?_⟩
  · rw [List.mem_singleton.mp hr]
    exact hsrc
  · obtain ⟨i, hi, rfl⟩ := (op.mem_writes r).mp hr
    exact hw i hi

/-- The executable fixed validator is sound AND complete: it accepts exactly the
instructions whose register accesses are all in bounds (including the `n_bits = 0`
case, where no destination register is touched). -/
theorem fixedRegisterCheck_iff_inBounds (frameSize : Nat) (op : EmitDecompose) :
    fixedRegisterCheck frameSize op = true ↔ op.InBounds frameSize := by
  simp only [fixedRegisterCheck, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq]
  constructor
  · rintro ⟨hsrc, hn | hslice⟩
    · refine ⟨fun r hr => ?_, fun r hr => ?_⟩
      · rw [List.mem_singleton.mp hr]
        exact hsrc
      · obtain ⟨i, hi, _⟩ := (op.mem_writes r).mp hr
        omega
    · exact (emitDecompose_slice_check_sound frameSize op hsrc hslice).2.2
  · rintro ⟨hr, hw⟩
    refine ⟨hr _ (List.mem_singleton.mpr rfl), ?_⟩
    by_cases hn : op.nBits = 0
    · exact Or.inl hn
    · have := hw (op.dstArr + (op.nBits - 1))
        ((op.mem_writes _).mpr ⟨op.nBits - 1, by omega, rfl⟩)
      exact Or.inr (by omega)

/-- The fixed validator guarantees every read and every write is in bounds. -/
theorem fixedRegisterCheck_sound (frameSize : Nat) (op : EmitDecompose)
    (h : fixedRegisterCheck frameSize op = true) :
    op.src < frameSize ∧ ∀ i, i < op.nBits → op.dstArr + i < frameSize := by
  obtain ⟨hr, hw⟩ := (fixedRegisterCheck_iff_inBounds frameSize op).mp h
  exact ⟨hr _ (List.mem_singleton.mpr rfl),
    fun i hi => hw _ ((op.mem_writes _).mpr ⟨i, hi, rfl⟩)⟩

/-- The buggy check is strictly weaker: whenever at least two bits are written into the
last register of the frame it passes although the slice overflows. -/
theorem buggyRegisterCheck_unsound (frameSize nBits : Nat) (hf : 0 < frameSize)
    (hn : 2 ≤ nBits) :
    buggyRegisterCheck frameSize ⟨frameSize - 1, 0, nBits⟩ = true ∧
      ¬ EmitDecompose.InBounds frameSize ⟨frameSize - 1, 0, nBits⟩ := by
  refine ⟨?_, fun h => ?_⟩
  · simp only [buggyRegisterCheck, Bool.and_eq_true, decide_eq_true_eq]
    omega
  · have := h.2 (frameSize - 1 + 1)
      ((EmitDecompose.mem_writes _ _).mpr ⟨1, by show 1 < nBits; omega, rfl⟩)
    omega

end Achronyme.Lysis.Counterexamples
