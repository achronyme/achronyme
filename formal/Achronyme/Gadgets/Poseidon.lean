import Achronyme.Gadgets.Mux
import Achronyme.Field.Fp

/-
  Round 2D — Poseidon (α = 5 and α = 7) and the `MerkleVerify` conditional-swap gadget.

  Mirrors `constraints/src/poseidon/circuit.rs`:

  * `sbox_circuit` (13-37): `x² → x⁴ → x⁵` (3 constraints) for α = 5 and
    `x² → x³ → x⁶ → x⁷` (4 constraints) for α = 7, every product being a `cs.mul_lc`
    that allocates its output wire;
  * `poseidon_permutation_circuit` (45-112): round constants and the MDS matrix are folded
    into linear combinations (no constraint), S-boxes allocate wires, partial rounds
    materialize `state[1..]` with `enforce_equal`, and the final state is materialized
    into `t` output wires;
  * `poseidon_hash_circuit` (120-140): a fresh capacity wire constrained to `0`, the
    permutation over `[capacity, left, right]`, output `output_vars[0]`.

  and `ir-forge/src/instantiate/exprs/crypto.rs:88-167` (`emit_merkle_verify`): per level
  `left = Mux(idx, sib, cur)`, `right = Mux(idx, cur, sib)`, `cur' = PoseidonHash(left, right)`
  (the R1CS backend materializes both operands, `zkc/src/r1cs_backend/dispatch.rs:393-425`),
  followed by `AssertEq(cur, root)`.

  Wires are allocated from an explicit counter `n` exactly like `cs.alloc_witness`, so
  freshness is the statement "every input wire is `< n`".

  Modelling notes:

  * the state is a list; the Rust loops `for i in 0..t` index a state of length `t`, which
    is the intended use (`inputVars.length = params.t`). After the first round the state
    has length `t` unconditionally (`roundOut_length`);
  * `r_f` is stored as `halfF` with `rF = 2 * halfF` (Rust computes `half_f = r_f / 2`);
  * the MDS fold `((0 + s₀) + s₁) + …` is written right-nested; the two term lists are
    equal up to `List.append_assoc`.
-/

namespace Achronyme.Gadgets

open Achronyme.Field Achronyme.R1CS

/-- `omega` after unfolding the wire-index abbreviation `Var := Nat`. -/
local macro "vomega" : tactic => `(tactic| (try simp only [Var] at *) <;> omega)

/-- The supported S-box exponents: `α = 5` (BN254 / BLS12-381) and `α = 7` (Goldilocks). -/
inductive SboxAlpha where
  | alpha5
  | alpha7
  deriving DecidableEq

/-- `PoseidonParams<F>` (`constraints/src/poseidon/mod.rs`). -/
structure PoseidonParams (F : Type) where
  /-- State width. -/
  t : Nat
  /-- Half the number of full rounds (`r_f / 2`). -/
  halfF : Nat
  /-- Number of partial rounds. -/
  rP : Nat
  /-- S-box exponent. -/
  alpha : SboxAlpha
  /-- `round_constants[r * t + i]`, indexed by round `r` and lane `i`. -/
  roundConstants : Nat → Nat → F
  /-- `mds[i][j]`. -/
  mds : Nat → Nat → F

/-- A pair in a zip of two equally long lists can be found for every right element. -/
theorem exists_mem_zip_of_mem_right {α β : Type} (l₁ : List α) :
    ∀ (l₂ : List β), l₁.length = l₂.length → ∀ b ∈ l₂, ∃ a, (a, b) ∈ l₁.zip l₂ := by
  induction l₁ with
  | nil =>
    intro l₂ h b hb
    cases l₂ with
    | nil => cases hb
    | cons y ys => rw [List.length_nil, List.length_cons] at h; vomega
  | cons x xs ih =>
    intro l₂ h b hb
    cases l₂ with
    | nil => cases hb
    | cons y ys =>
      rw [List.length_cons, List.length_cons] at h
      rcases List.mem_cons.mp hb with e | e
      · refine ⟨x, ?_⟩
        show (x, b) ∈ (x, y) :: xs.zip ys
        rw [e]
        exact List.mem_cons_self
      · obtain ⟨a, ha⟩ := ih ys (by vomega) b e
        exact ⟨a, List.mem_cons_of_mem _ ha⟩

theorem mem_triple {a b c v : Var} (h : v ∈ [a, b, c]) : v = a ∨ v = b ∨ v = c := by
  rcases List.mem_cons.mp h with e | h
  · exact Or.inl e
  rcases List.mem_cons.mp h with e | h
  · exact Or.inr (Or.inl e)
  rcases List.mem_cons.mp h with e | h
  · exact Or.inr (Or.inr e)
  · cases h

variable {F : Type} [PrimeField F]

/-! ## Native specification -/

/-- The S-box `x ↦ x^α`, by explicit multiplication. -/
def sboxNative (alpha : SboxAlpha) (x : F) : F :=
  match alpha with
  | .alpha5 => x * x * x * x * x
  | .alpha7 => x * x * x * x * x * x * x

/-- Number of full rounds. -/
def PoseidonParams.rF (params : PoseidonParams F) : Nat := 2 * params.halfF

/-- `total_rounds = r_f + r_p`. -/
def PoseidonParams.totalRounds (params : PoseidonParams F) : Nat :=
  2 * params.halfF + params.rP

/-- `r < half_f || r >= half_f + r_p`. -/
def PoseidonParams.isFullRound (params : PoseidonParams F) (r : Nat) : Bool :=
  decide (r < params.halfF) || decide (params.halfF + params.rP ≤ r)

/-- Add `rc (i + k)` to the `k`-th lane. -/
def addRCFrom (rc : Nat → F) : Nat → List F → List F
  | _, [] => []
  | i, x :: xs => (x + rc i) :: addRCFrom rc (i + 1) xs

/-- Round-constant addition of round `r`. -/
def addRC (params : PoseidonParams F) (r : Nat) (st : List F) : List F :=
  addRCFrom (params.roundConstants r) 0 st

/-- Partial-round S-box layer: first lane only. -/
def sboxFirst (alpha : SboxAlpha) : List F → List F
  | [] => []
  | x :: xs => sboxNative alpha x :: xs

/-- S-box layer: every lane in a full round, the first lane in a partial round. -/
def sboxLayer (alpha : SboxAlpha) (isFull : Bool) (st : List F) : List F :=
  match isFull with
  | true => st.map (sboxNative alpha)
  | false => sboxFirst alpha st

/-- `Σ_k row (j + k) * st[k]`. -/
def mdsDot (row : Nat → F) : Nat → List F → F
  | _, [] => 0
  | j, x :: xs => row j * x + mdsDot row (j + 1) xs

/-- MDS layer: lane `i < t` becomes `Σ_j mds i j * st[j]`. -/
def mdsLayer (params : PoseidonParams F) (st : List F) : List F :=
  (List.range params.t).map (fun i => mdsDot (params.mds i) 0 st)

/-- One Poseidon round: round constants, S-box layer, MDS. -/
def poseidonRoundNative (params : PoseidonParams F) (r : Nat) (st : List F) : List F :=
  mdsLayer params (sboxLayer params.alpha (params.isFullRound r) (addRC params r st))

/-- Rounds `r, r + 1, …, r + k - 1`. -/
def poseidonRoundsNative (params : PoseidonParams F) : Nat → Nat → List F → List F
  | _, 0, st => st
  | r, k + 1, st => poseidonRoundsNative params (r + 1) k (poseidonRoundNative params r st)

/-- The Poseidon permutation: rounds `0 ..< 2 * halfF + rP`. -/
def poseidonPermNative (params : PoseidonParams F) (st : List F) : List F :=
  poseidonRoundsNative params 0 params.totalRounds st

/-- The 2-to-1 hash: permute `[0, left, right]` and take lane `0`. -/
def poseidonHashNative (params : PoseidonParams F) (left right : F) : F :=
  (poseidonPermNative params [0, left, right]).headD 0

/-! ## S-box circuits -/

/-- `sbox_circuit` for `α = 5` (`circuit.rs:19-25`). -/
def sbox5Spec (x : LC F) (x2 x4 x5 : Var) : System F :=
  [⟨x, x, LC.fromVar x2⟩,
   ⟨LC.fromVar x2, LC.fromVar x2, LC.fromVar x4⟩,
   ⟨LC.fromVar x4, x, LC.fromVar x5⟩]

/-- `sbox_circuit` for `α = 7` (`circuit.rs:26-34`). -/
def sbox7Spec (x : LC F) (x2 x3 x6 x7 : Var) : System F :=
  [⟨x, x, LC.fromVar x2⟩,
   ⟨LC.fromVar x2, x, LC.fromVar x3⟩,
   ⟨LC.fromVar x3, LC.fromVar x3, LC.fromVar x6⟩,
   ⟨LC.fromVar x6, x, LC.fromVar x7⟩]

theorem sbox5_sat_iff (x : LC F) (x2 x4 x5 : Var) (w : Witness F) :
    Satisfies w (sbox5Spec x x2 x4 x5) ↔
      w Var.ONE = 1 ∧ w x2 = evalLC w x * evalLC w x ∧ w x4 = w x2 * w x2 ∧
      w x5 = w x4 * evalLC w x := by
  unfold sbox5Spec
  simp only [sat_cons, sat_nil, SatisfiesConstraint, evalLC_fromVar]
  constructor
  · rintro ⟨h₁, h₂, h₃, h1⟩
    exact ⟨h1, h₁.symm, h₂.symm, h₃.symm⟩
  · rintro ⟨h1, h₁, h₂, h₃⟩
    exact ⟨h₁.symm, h₂.symm, h₃.symm, h1⟩

theorem sbox7_sat_iff (x : LC F) (x2 x3 x6 x7 : Var) (w : Witness F) :
    Satisfies w (sbox7Spec x x2 x3 x6 x7) ↔
      w Var.ONE = 1 ∧ w x2 = evalLC w x * evalLC w x ∧ w x3 = w x2 * evalLC w x ∧
      w x6 = w x3 * w x3 ∧ w x7 = w x6 * evalLC w x := by
  unfold sbox7Spec
  simp only [sat_cons, sat_nil, SatisfiesConstraint, evalLC_fromVar]
  constructor
  · rintro ⟨h₁, h₂, h₃, h₄, h1⟩
    exact ⟨h1, h₁.symm, h₂.symm, h₃.symm, h₄.symm⟩
  · rintro ⟨h1, h₁, h₂, h₃, h₄⟩
    exact ⟨h₁.symm, h₂.symm, h₃.symm, h₄.symm, h1⟩

/-- Soundness and uniqueness of the `α = 5` S-box: every allocated wire is a function of
the input, and the output is `x⁵`. -/
theorem sbox5_sound_unique (x : LC F) (x2 x4 x5 : Var) (w : Witness F)
    (hsat : Satisfies w (sbox5Spec x x2 x4 x5)) :
    w x2 = evalLC w x * evalLC w x ∧
    w x4 = evalLC w x * evalLC w x * (evalLC w x * evalLC w x) ∧
    w x5 = sboxNative .alpha5 (evalLC w x) := by
  obtain ⟨_, h₁, h₂, h₃⟩ := (sbox5_sat_iff x x2 x4 x5 w).mp hsat
  refine ⟨h₁, ?_, ?_⟩
  · rw [h₂, h₁]
  · rw [h₃, h₂, h₁]
    show _ = evalLC w x * evalLC w x * evalLC w x * evalLC w x * evalLC w x
    grind

/-- Soundness and uniqueness of the `α = 7` S-box. -/
theorem sbox7_sound_unique (x : LC F) (x2 x3 x6 x7 : Var) (w : Witness F)
    (hsat : Satisfies w (sbox7Spec x x2 x3 x6 x7)) :
    w x2 = evalLC w x * evalLC w x ∧
    w x3 = evalLC w x * evalLC w x * evalLC w x ∧
    w x6 = evalLC w x * evalLC w x * evalLC w x * (evalLC w x * evalLC w x * evalLC w x) ∧
    w x7 = sboxNative .alpha7 (evalLC w x) := by
  obtain ⟨_, h₁, h₂, h₃, h₄⟩ := (sbox7_sat_iff x x2 x3 x6 x7 w).mp hsat
  refine ⟨h₁, ?_, ?_, ?_⟩
  · rw [h₂, h₁]
  · rw [h₃, h₂, h₁]
  · rw [h₄, h₃, h₂, h₁]
    show _ = evalLC w x * evalLC w x * evalLC w x * evalLC w x * evalLC w x * evalLC w x *
      evalLC w x
    grind

/-- Completeness of the `α = 5` S-box over fresh, pairwise distinct wires. -/
theorem sbox5_complete (x : LC F) (x2 x4 x5 : Var) (w : Witness F) (h1 : w Var.ONE = 1)
    (h2One : x2 ≠ Var.ONE) (h4One : x4 ≠ Var.ONE) (h5One : x5 ≠ Var.ONE)
    (h24 : x2 ≠ x4) (h25 : x2 ≠ x5) (h45 : x4 ≠ x5)
    (hx2 : ¬ LC.mentions x x2) (hx4 : ¬ LC.mentions x x4) (hx5 : ¬ LC.mentions x x5) :
    ∃ w' : Witness F, Satisfies w' (sbox5Spec x x2 x4 x5) ∧
      (∀ v, v ≠ x2 → v ≠ x4 → v ≠ x5 → w' v = w v) ∧
      w' x5 = sboxNative .alpha5 (evalLC w x) := by
  let a := evalLC w x
  let w' := updateWitness (updateWitness (updateWitness w x2 (a * a)) x4 (a * a * (a * a)))
    x5 (a * a * (a * a) * a)
  have hex : evalLC w' x = evalLC w x :=
    (evalLC_updateWitness _ x x5 _ hx5).trans
      ((evalLC_updateWitness _ x x4 _ hx4).trans (evalLC_updateWitness w x x2 _ hx2))
  have e5 : w' x5 = a * a * (a * a) * a := updateWitness_self _ x5 _
  have e4 : w' x4 = a * a * (a * a) :=
    (updateWitness_of_ne _ _ h45).trans (updateWitness_self _ x4 _)
  have e2 : w' x2 = a * a :=
    (updateWitness_of_ne _ _ h25).trans
      ((updateWitness_of_ne _ _ h24).trans (updateWitness_self w x2 _))
  have e1 : w' Var.ONE = 1 :=
    (updateWitness_of_ne _ _ (Ne.symm h5One)).trans
      ((updateWitness_of_ne _ _ (Ne.symm h4One)).trans
        ((updateWitness_of_ne w _ (Ne.symm h2One)).trans h1))
  have hsat : Satisfies w' (sbox5Spec x x2 x4 x5) := by
    rw [sbox5_sat_iff, hex, e2, e4, e5]
    exact ⟨e1, rfl, rfl, rfl⟩
  refine ⟨w', hsat, fun v hv2 hv4 hv5 =>
    (updateWitness_of_ne _ _ hv5).trans
      ((updateWitness_of_ne _ _ hv4).trans (updateWitness_of_ne w _ hv2)), ?_⟩
  rw [(sbox5_sound_unique x x2 x4 x5 w' hsat).2.2, hex]

/-- Completeness of the `α = 7` S-box over fresh, pairwise distinct wires. -/
theorem sbox7_complete (x : LC F) (x2 x3 x6 x7 : Var) (w : Witness F) (h1 : w Var.ONE = 1)
    (h2One : x2 ≠ Var.ONE) (h3One : x3 ≠ Var.ONE) (h6One : x6 ≠ Var.ONE)
    (h7One : x7 ≠ Var.ONE)
    (h23 : x2 ≠ x3) (h26 : x2 ≠ x6) (h27 : x2 ≠ x7) (h36 : x3 ≠ x6) (h37 : x3 ≠ x7)
    (h67 : x6 ≠ x7)
    (hx2 : ¬ LC.mentions x x2) (hx3 : ¬ LC.mentions x x3) (hx6 : ¬ LC.mentions x x6)
    (hx7 : ¬ LC.mentions x x7) :
    ∃ w' : Witness F, Satisfies w' (sbox7Spec x x2 x3 x6 x7) ∧
      (∀ v, v ≠ x2 → v ≠ x3 → v ≠ x6 → v ≠ x7 → w' v = w v) ∧
      w' x7 = sboxNative .alpha7 (evalLC w x) := by
  let a := evalLC w x
  let w' := updateWitness (updateWitness (updateWitness (updateWitness w x2 (a * a))
    x3 (a * a * a)) x6 (a * a * a * (a * a * a))) x7 (a * a * a * (a * a * a) * a)
  have hex : evalLC w' x = evalLC w x :=
    (evalLC_updateWitness _ x x7 _ hx7).trans
      ((evalLC_updateWitness _ x x6 _ hx6).trans
        ((evalLC_updateWitness _ x x3 _ hx3).trans (evalLC_updateWitness w x x2 _ hx2)))
  have e7 : w' x7 = a * a * a * (a * a * a) * a := updateWitness_self _ x7 _
  have e6 : w' x6 = a * a * a * (a * a * a) :=
    (updateWitness_of_ne _ _ h67).trans (updateWitness_self _ x6 _)
  have e3 : w' x3 = a * a * a :=
    (updateWitness_of_ne _ _ h37).trans
      ((updateWitness_of_ne _ _ h36).trans (updateWitness_self _ x3 _))
  have e2 : w' x2 = a * a :=
    (updateWitness_of_ne _ _ h27).trans
      ((updateWitness_of_ne _ _ h26).trans
        ((updateWitness_of_ne _ _ h23).trans (updateWitness_self w x2 _)))
  have e1 : w' Var.ONE = 1 :=
    (updateWitness_of_ne _ _ (Ne.symm h7One)).trans
      ((updateWitness_of_ne _ _ (Ne.symm h6One)).trans
        ((updateWitness_of_ne _ _ (Ne.symm h3One)).trans
          ((updateWitness_of_ne w _ (Ne.symm h2One)).trans h1)))
  have hsat : Satisfies w' (sbox7Spec x x2 x3 x6 x7) := by
    rw [sbox7_sat_iff, hex, e2, e3, e6, e7]
    exact ⟨e1, rfl, rfl, rfl, rfl⟩
  refine ⟨w', hsat, fun v hv2 hv3 hv6 hv7 =>
    (updateWitness_of_ne _ _ hv7).trans
      ((updateWitness_of_ne _ _ hv6).trans
        ((updateWitness_of_ne _ _ hv3).trans (updateWitness_of_ne w _ hv2))), ?_⟩
  rw [(sbox7_sound_unique x x2 x3 x6 x7 w' hsat).2.2.2, hex]

/-! ### The Round 2 Batch 1 bug: `α = 5` hard-coded where `α = 7` was required -/

theorem sboxNative_alpha5_two (p : Nat) [FactPrime p] :
    sboxNative .alpha5 (Fp.ofNat p 2) = Fp.ofNat p 32 := by
  show Fp.ofNat p 2 * Fp.ofNat p 2 * Fp.ofNat p 2 * Fp.ofNat p 2 * Fp.ofNat p 2 =
    Fp.ofNat p (2 * 2 * 2 * 2 * 2)
  simp only [Fp.ofNat_mul]

theorem sboxNative_alpha7_two (p : Nat) [FactPrime p] :
    sboxNative .alpha7 (Fp.ofNat p 2) = Fp.ofNat p 128 := by
  show Fp.ofNat p 2 * Fp.ofNat p 2 * Fp.ofNat p 2 * Fp.ofNat p 2 * Fp.ofNat p 2 *
    Fp.ofNat p 2 * Fp.ofNat p 2 = Fp.ofNat p (2 * 2 * 2 * 2 * 2 * 2 * 2)
  simp only [Fp.ofNat_mul]

/-- `2⁵ = 32 ≠ 128 = 2⁷` in `Fp p` whenever `p ∤ 96`. -/
theorem poseidon_alpha5_vs_alpha7_mismatch_of_not_dvd (p : Nat) [FactPrime p]
    (h : ¬ p ∣ 96) :
    sboxNative .alpha5 (Fp.ofNat p 2) ≠ sboxNative .alpha7 (Fp.ofNat p 2) := by
  intro he
  rw [sboxNative_alpha5_two, sboxNative_alpha7_two] at he
  have hv : 32 % p = 128 % p := congrArg Fp.val he
  exact h (Nat.dvd_of_mod_eq_zero (Nat.sub_mod_eq_zero_of_mod_eq hv.symm))

/-- A prime above `5` does not divide `96 = 2⁵ · 3`. -/
theorem not_dvd_96_of_prime {p : Nat} (hp : IsPrime p) (h5 : 5 < p) : ¬ p ∣ 96 := by
  intro hd
  have hle : p ≤ 96 := Nat.le_of_dvd (by decide) hd
  have key : ∀ q, q < 97 → 96 % q = 0 → 5 < q → q % 2 = 0 := by decide
  have h2 : 2 ∣ p := Nat.dvd_of_mod_eq_zero (key p (by vomega) (Nat.mod_eq_zero_of_dvd hd) h5)
  rcases hp.2 2 h2 with h | h <;> vomega

/-- The Goldilocks witness / Plonkish bug: over any prime field with `p > 5` (in particular
Goldilocks, whose Poseidon uses `α = 7`), the `α = 5` S-box disagrees with the `α = 7`
S-box already at `x = 2` (`32` versus `128`). -/
theorem poseidon_alpha5_vs_alpha7_mismatch_counterexample (p : Nat) [FactPrime p]
    (h5 : 5 < p) :
    sboxNative .alpha5 (Fp.ofNat p 2) = Fp.ofNat p 32 ∧
    sboxNative .alpha7 (Fp.ofNat p 2) = Fp.ofNat p 128 ∧
    sboxNative .alpha5 (Fp.ofNat p 2) ≠ sboxNative .alpha7 (Fp.ofNat p 2) :=
  ⟨sboxNative_alpha5_two p, sboxNative_alpha7_two p,
    poseidon_alpha5_vs_alpha7_mismatch_of_not_dvd p (not_dvd_96_of_prime FactPrime.prime h5)⟩

/-! ## Wire-allocation bookkeeping -/

/-- Every wire of the linear combination was allocated before `n`. -/
def LCBelow (n : Var) (lc : LC F) : Prop := ∀ v, LC.mentions lc v → v < n

/-- Every wire of the system was allocated before `n`. -/
def SysBelow (n : Var) (sys : System F) : Prop :=
  ∀ c ∈ sys, LCBelow n c.a ∧ LCBelow n c.b ∧ LCBelow n c.c

omit [PrimeField F] in
theorem lcBelow_mono {n m : Var} {lc : LC F} (h : n ≤ m) (hl : LCBelow n lc) :
    LCBelow m lc :=
  fun v hv => Nat.lt_of_lt_of_le (hl v hv) h

omit [PrimeField F] in
theorem lcBelow_zero (n : Var) : LCBelow n (LC.zero : LC F) :=
  fun v hv => absurd hv (LC.mentions_nil v)

theorem lcBelow_fromVar {v n : Var} (h : v < n) : LCBelow n (LC.fromVar v : LC F) := by
  intro u hu
  rcases (LC.mentions_cons _ _ _).mp hu with e | e
  · have e' : v = u := e
    vomega
  · exact absurd e (LC.mentions_nil u)

theorem lcBelow_fromConst (c : F) {n : Var} (hn : 0 < n) : LCBelow n (LC.fromConst c) := by
  unfold LC.fromConst
  split
  · exact lcBelow_zero n
  · intro u hu
    rcases (LC.mentions_cons _ _ _).mp hu with e | e
    · have e' : 0 = u := e
      vomega
    · exact absurd e (LC.mentions_nil u)

omit [PrimeField F] in
theorem lcBelow_add {n : Var} {a b : LC F} (ha : LCBelow n a) (hb : LCBelow n b) :
    LCBelow n (LC.add a b) := by
  intro v hv
  rcases (LC.mentions_append a b v).mp hv with h | h
  · exact ha v h
  · exact hb v h

theorem lcBelow_scale {n : Var} {a : LC F} (s : F) (ha : LCBelow n a) :
    LCBelow n (LC.scale a s) := by
  rintro v ⟨c, hc⟩
  unfold LC.scale at hc
  obtain ⟨⟨u, d⟩, hmem, heq⟩ := List.mem_map.mp hc
  cases heq
  exact ha _ ⟨d, hmem⟩

theorem lcBelow_sub {n : Var} {a b : LC F} (ha : LCBelow n a) (hb : LCBelow n b) :
    LCBelow n (LC.sub a b) := by
  intro v hv
  rcases (LC.mentions_append _ _ _).mp hv with h | ⟨c, hc⟩
  · exact ha v h
  · unfold LC.neg at hc
    obtain ⟨⟨u, d⟩, hmem, heq⟩ := List.mem_map.mp hc
    cases heq
    exact hb _ ⟨d, hmem⟩

omit [PrimeField F] in
theorem not_mentions_of_lcBelow {n v : Var} {lc : LC F} (h : LCBelow n lc) (hv : n ≤ v) :
    ¬ LC.mentions lc v :=
  fun hm => Nat.not_lt.mpr hv (h v hm)

theorem evalLC_congr_below {n : Var} {lc : LC F} {w w' : Witness F} (h : LCBelow n lc)
    (hag : ∀ v, v < n → w' v = w v) : evalLC w' lc = evalLC w lc :=
  evalLC_congr w' w lc (fun v hv => hag v (h v hv))

omit [PrimeField F] in
theorem sysBelow_nil (n : Var) : SysBelow n ([] : System F) :=
  fun _ h => by cases h

omit [PrimeField F] in
theorem sysBelow_cons {n : Var} {c : Constraint F} {sys : System F} :
    SysBelow n (c :: sys) ↔
      (LCBelow n c.a ∧ LCBelow n c.b ∧ LCBelow n c.c) ∧ SysBelow n sys := by
  constructor
  · intro h
    exact ⟨h c List.mem_cons_self, fun d hd => h d (List.mem_cons_of_mem _ hd)⟩
  · rintro ⟨hc, hs⟩ d hd
    rcases List.mem_cons.mp hd with e | e
    · rw [e]
      exact hc
    · exact hs d e

omit [PrimeField F] in
theorem sysBelow_append {n : Var} {s₁ s₂ : System F} :
    SysBelow n (s₁ ++ s₂) ↔ SysBelow n s₁ ∧ SysBelow n s₂ := by
  constructor
  · intro h
    exact ⟨fun c hc => h c (List.mem_append_left _ hc),
      fun c hc => h c (List.mem_append_right _ hc)⟩
  · rintro ⟨h₁, h₂⟩ c hc
    rcases List.mem_append.mp hc with e | e
    · exact h₁ c e
    · exact h₂ c e

omit [PrimeField F] in
theorem sysBelow_mono {n m : Var} {sys : System F} (h : n ≤ m) (hs : SysBelow n sys) :
    SysBelow m sys :=
  fun c hc => ⟨lcBelow_mono h (hs c hc).1, lcBelow_mono h (hs c hc).2.1,
    lcBelow_mono h (hs c hc).2.2⟩

/-- Satisfaction only depends on the wires below the allocation counter. -/
theorem sat_congr_below {n : Var} {sys : System F} {w w' : Witness F} (hn : 0 < n)
    (hs : SysBelow n sys) (hag : ∀ v, v < n → w' v = w v) (h : Satisfies w sys) :
    Satisfies w' sys := by
  obtain ⟨h1, hc⟩ := h
  refine ⟨(hag Var.ONE hn).trans h1, fun c hmem => ?_⟩
  obtain ⟨ha, hb, hcc⟩ := hs c hmem
  have hsc := hc c hmem
  unfold SatisfiesConstraint at hsc ⊢
  rw [evalLC_congr_below ha hag, evalLC_congr_below hb hag, evalLC_congr_below hcc hag]
  exact hsc

/-- Completeness of a synthesis step that allocates the wires `n ..< next`: the system only
uses wires below `next`, and any witness can be extended, without touching the wires below
`n`, into a satisfying one. -/
def Completes (n next : Var) (sys : System F) : Prop :=
  n ≤ next ∧ SysBelow next sys ∧
  ∀ w : Witness F, w Var.ONE = 1 →
    ∃ w' : Witness F, (∀ v, v < n → w' v = w v) ∧ Satisfies w' sys

theorem completes_nil (n : Var) : Completes n n ([] : System F) :=
  ⟨Nat.le_refl n, sysBelow_nil n, fun w h1 => ⟨w, fun _ _ => rfl, (sat_nil w).mpr h1⟩⟩

theorem completes_weaken {n m k : Var} {s : System F} (h : Completes n m s) (hmk : m ≤ k) :
    Completes n k s :=
  ⟨Nat.le_trans h.1 hmk, sysBelow_mono hmk h.2.1, h.2.2⟩

/-- Sequential composition of synthesis steps. -/
theorem completes_append {n m k : Var} {s₁ s₂ : System F} (hn : 0 < n)
    (h₁ : Completes n m s₁) (h₂ : Completes m k s₂) : Completes n k (s₁ ++ s₂) := by
  obtain ⟨hnm, hb₁, hc₁⟩ := h₁
  obtain ⟨hmk, hb₂, hc₂⟩ := h₂
  refine ⟨Nat.le_trans hnm hmk, sysBelow_append.mpr ⟨sysBelow_mono hmk hb₁, hb₂⟩,
    fun w h1 => ?_⟩
  obtain ⟨w₁, hag₁, hs₁⟩ := hc₁ w h1
  obtain ⟨w₂, hag₂, hs₂⟩ := hc₂ w₁ hs₁.1
  exact ⟨w₂, fun v hv => (hag₂ v (Nat.lt_of_lt_of_le hv hnm)).trans (hag₁ v hv),
    (sat_append w₂ s₁ s₂).mpr
      ⟨sat_congr_below (Nat.lt_of_lt_of_le hn hnm) hb₁ hag₂ hs₁, hs₂⟩⟩

/-! ## S-box with allocated wires -/

/-- Number of wires (and constraints) of one S-box. -/
def sboxWidth : SboxAlpha → Nat
  | .alpha5 => 3
  | .alpha7 => 4

/-- `sbox_circuit` with its wires allocated from `n`. -/
def sboxSpec (alpha : SboxAlpha) (x : LC F) (n : Var) : System F :=
  match alpha with
  | .alpha5 => sbox5Spec x n (n + 1) (n + 2)
  | .alpha7 => sbox7Spec x n (n + 1) (n + 2) (n + 3)

/-- The wire holding `x^α`. -/
def sboxOut (alpha : SboxAlpha) (n : Var) : Var :=
  match alpha with
  | .alpha5 => n + 2
  | .alpha7 => n + 3

theorem sboxOut_lt (alpha : SboxAlpha) (n : Var) : sboxOut alpha n < n + sboxWidth alpha := by
  cases alpha with
  | alpha5 => exact Nat.lt_succ_self (n + 2)
  | alpha7 => exact Nat.lt_succ_self (n + 3)

theorem sboxSpec_sound (alpha : SboxAlpha) (x : LC F) (n : Var) (w : Witness F)
    (hsat : Satisfies w (sboxSpec alpha x n)) :
    w (sboxOut alpha n) = sboxNative alpha (evalLC w x) := by
  cases alpha with
  | alpha5 => exact (sbox5_sound_unique x n (n + 1) (n + 2) w hsat).2.2
  | alpha7 => exact (sbox7_sound_unique x n (n + 1) (n + 2) (n + 3) w hsat).2.2.2

theorem sboxSpec_completes (alpha : SboxAlpha) (x : LC F) (n : Var) (hn : 0 < n)
    (hx : LCBelow n x) : Completes n (n + sboxWidth alpha) (sboxSpec alpha x n) := by
  have hm : ∀ k, ¬ LC.mentions x (n + k) := fun k =>
    not_mentions_of_lcBelow hx (Nat.le_add_right n k)
  have ne0 : ∀ k, n + k ≠ Var.ONE := fun k => by
    show n + k ≠ 0
    vomega
  cases alpha with
  | alpha5 =>
    have hx' : LCBelow (n + 3) x := lcBelow_mono (Nat.le_add_right n 3) hx
    have v0 : LCBelow (n + 3) (LC.fromVar n : LC F) := lcBelow_fromVar (by vomega)
    have v1 : LCBelow (n + 3) (LC.fromVar (n + 1) : LC F) := lcBelow_fromVar (by vomega)
    have v2 : LCBelow (n + 3) (LC.fromVar (n + 2) : LC F) := lcBelow_fromVar (by vomega)
    refine ⟨Nat.le_add_right n 3, ?_, fun w h1 => ?_⟩
    · show SysBelow (n + 3) (sbox5Spec x n (n + 1) (n + 2))
      unfold sbox5Spec
      exact sysBelow_cons.mpr ⟨⟨hx', hx', v0⟩, sysBelow_cons.mpr ⟨⟨v0, v0, v1⟩,
        sysBelow_cons.mpr ⟨⟨v1, hx', v2⟩, sysBelow_nil _⟩⟩⟩
    · obtain ⟨w', hs, hfr, _⟩ := sbox5_complete x n (n + 1) (n + 2) w h1 (ne0 0) (ne0 1)
        (ne0 2) (by vomega) (by vomega) (by vomega) (hm 0) (hm 1) (hm 2)
      exact ⟨w', fun v hv => hfr v (by vomega) (by vomega) (by vomega), hs⟩
  | alpha7 =>
    have hx' : LCBelow (n + 4) x := lcBelow_mono (Nat.le_add_right n 4) hx
    have v0 : LCBelow (n + 4) (LC.fromVar n : LC F) := lcBelow_fromVar (by vomega)
    have v1 : LCBelow (n + 4) (LC.fromVar (n + 1) : LC F) := lcBelow_fromVar (by vomega)
    have v2 : LCBelow (n + 4) (LC.fromVar (n + 2) : LC F) := lcBelow_fromVar (by vomega)
    have v3 : LCBelow (n + 4) (LC.fromVar (n + 3) : LC F) := lcBelow_fromVar (by vomega)
    refine ⟨Nat.le_add_right n 4, ?_, fun w h1 => ?_⟩
    · show SysBelow (n + 4) (sbox7Spec x n (n + 1) (n + 2) (n + 3))
      unfold sbox7Spec
      exact sysBelow_cons.mpr ⟨⟨hx', hx', v0⟩, sysBelow_cons.mpr ⟨⟨v0, hx', v1⟩,
        sysBelow_cons.mpr ⟨⟨v1, v1, v2⟩, sysBelow_cons.mpr ⟨⟨v2, hx', v3⟩,
          sysBelow_nil _⟩⟩⟩⟩
    · obtain ⟨w', hs, hfr, _⟩ := sbox7_complete x n (n + 1) (n + 2) (n + 3) w h1 (ne0 0)
        (ne0 1) (ne0 2) (ne0 3) (by vomega) (by vomega) (by vomega) (by vomega) (by vomega)
        (by vomega) (hm 0) (hm 1) (hm 2) (hm 3)
      exact ⟨w', fun v hv => hfr v (by vomega) (by vomega) (by vomega) (by vomega), hs⟩

/-! ### Full-round S-box layer (`circuit.rs:68-74`) -/

def sboxAllSys (alpha : SboxAlpha) : Var → List (LC F) → System F
  | _, [] => []
  | n, x :: xs => sboxSpec alpha x n ++ sboxAllSys alpha (n + sboxWidth alpha) xs

def sboxAllOut (alpha : SboxAlpha) : Var → List (LC F) → List (LC F)
  | _, [] => []
  | n, _ :: xs => LC.fromVar (sboxOut alpha n) :: sboxAllOut alpha (n + sboxWidth alpha) xs

def sboxAllNext (alpha : SboxAlpha) : Var → List (LC F) → Var
  | n, [] => n
  | n, _ :: xs => sboxAllNext alpha (n + sboxWidth alpha) xs

theorem sboxAll_sound (alpha : SboxAlpha) (w : Witness F) (xs : List (LC F)) :
    ∀ n : Var, Satisfies w (sboxAllSys alpha n xs) →
      (sboxAllOut alpha n xs).map (evalLC w) = (xs.map (evalLC w)).map (sboxNative alpha) := by
  induction xs with
  | nil =>
    intro n _
    rfl
  | cons x xs ih =>
    intro n h
    obtain ⟨hx, hr⟩ :=
      (sat_append w (sboxSpec alpha x n) (sboxAllSys alpha (n + sboxWidth alpha) xs)).mp h
    show evalLC w (LC.fromVar (sboxOut alpha n)) ::
        (sboxAllOut alpha (n + sboxWidth alpha) xs).map (evalLC w) =
      sboxNative alpha (evalLC w x) :: (xs.map (evalLC w)).map (sboxNative alpha)
    rw [evalLC_fromVar, sboxSpec_sound alpha x n w hx, ih _ hr]

omit [PrimeField F] in
theorem le_sboxAllNext (alpha : SboxAlpha) (xs : List (LC F)) :
    ∀ n : Var, n ≤ sboxAllNext alpha n xs := by
  induction xs with
  | nil =>
    intro n
    exact Nat.le_refl n
  | cons x xs ih =>
    intro n
    exact Nat.le_trans (Nat.le_add_right n _) (ih (n + sboxWidth alpha))

theorem sboxAll_completes (alpha : SboxAlpha) (xs : List (LC F)) :
    ∀ n : Var, 0 < n → (∀ lc ∈ xs, LCBelow n lc) →
      Completes n (sboxAllNext alpha n xs) (sboxAllSys alpha n xs) := by
  induction xs with
  | nil =>
    intro n _ _
    exact completes_nil n
  | cons x xs ih =>
    intro n hn hx
    exact completes_append hn (sboxSpec_completes alpha x n hn (hx x List.mem_cons_self))
      (ih (n + sboxWidth alpha) (Nat.lt_of_lt_of_le hn (Nat.le_add_right _ _))
        (fun lc h => lcBelow_mono (Nat.le_add_right _ _) (hx lc (List.mem_cons_of_mem _ h))))

theorem sboxAll_out_below (alpha : SboxAlpha) (xs : List (LC F)) :
    ∀ n : Var, ∀ lc ∈ sboxAllOut alpha n xs, LCBelow (sboxAllNext alpha n xs) lc := by
  induction xs with
  | nil =>
    intro n lc h
    have h' : lc ∈ ([] : List (LC F)) := h
    cases h'
  | cons x xs ih =>
    intro n lc h
    have h' : lc ∈ LC.fromVar (sboxOut alpha n) :: sboxAllOut alpha (n + sboxWidth alpha) xs :=
      h
    rcases List.mem_cons.mp h' with e | e
    · rw [e]
      exact lcBelow_fromVar
        (Nat.lt_of_lt_of_le (sboxOut_lt alpha n) (le_sboxAllNext alpha xs _))
    · exact ih _ lc e

/-! ### Partial-round S-box (`circuit.rs:75-79`) -/

def sboxFirstSys (alpha : SboxAlpha) (n : Var) : List (LC F) → System F
  | [] => []
  | x :: _ => sboxSpec alpha x n

def sboxFirstOut (alpha : SboxAlpha) (n : Var) : List (LC F) → List (LC F)
  | [] => []
  | _ :: xs => LC.fromVar (sboxOut alpha n) :: xs

theorem sboxFirst_sound (alpha : SboxAlpha) (n : Var) (st : List (LC F)) (w : Witness F)
    (h : Satisfies w (sboxFirstSys alpha n st)) :
    (sboxFirstOut alpha n st).map (evalLC w) = sboxFirst alpha (st.map (evalLC w)) := by
  cases st with
  | nil => rfl
  | cons x xs =>
    show evalLC w (LC.fromVar (sboxOut alpha n)) :: xs.map (evalLC w) =
      sboxNative alpha (evalLC w x) :: xs.map (evalLC w)
    rw [evalLC_fromVar, sboxSpec_sound alpha x n w h]

theorem sboxFirst_completes (alpha : SboxAlpha) (n : Var) (st : List (LC F)) (hn : 0 < n)
    (hst : ∀ lc ∈ st, LCBelow n lc) :
    Completes n (n + sboxWidth alpha) (sboxFirstSys alpha n st) := by
  cases st with
  | nil => exact completes_weaken (completes_nil n) (Nat.le_add_right _ _)
  | cons x xs => exact sboxSpec_completes alpha x n hn (hst x List.mem_cons_self)

theorem sboxFirst_out_below (alpha : SboxAlpha) (n : Var) (st : List (LC F))
    (hst : ∀ lc ∈ st, LCBelow n lc) :
    ∀ lc ∈ sboxFirstOut alpha n st, LCBelow (n + sboxWidth alpha) lc := by
  cases st with
  | nil =>
    intro lc h
    have h' : lc ∈ ([] : List (LC F)) := h
    cases h'
  | cons x xs =>
    intro lc h
    have h' : lc ∈ LC.fromVar (sboxOut alpha n) :: xs := h
    rcases List.mem_cons.mp h' with e | e
    · rw [e]
      exact lcBelow_fromVar (sboxOut_lt alpha n)
    · exact lcBelow_mono (Nat.le_add_right _ _) (hst lc (List.mem_cons_of_mem _ e))

/-! ### S-box layer, full or partial -/

def sboxLayerSys (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List (LC F)) :
    System F :=
  match isFull with
  | true => sboxAllSys alpha n st
  | false => sboxFirstSys alpha n st

def sboxLayerOut (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List (LC F)) :
    List (LC F) :=
  match isFull with
  | true => sboxAllOut alpha n st
  | false => sboxFirstOut alpha n st

def sboxLayerNext (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List (LC F)) : Var :=
  match isFull with
  | true => sboxAllNext alpha n st
  | false => n + sboxWidth alpha

theorem sboxLayer_sound (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List (LC F))
    (w : Witness F) (h : Satisfies w (sboxLayerSys alpha isFull n st)) :
    (sboxLayerOut alpha isFull n st).map (evalLC w) =
      sboxLayer alpha isFull (st.map (evalLC w)) := by
  cases isFull with
  | true => exact sboxAll_sound alpha w st n h
  | false => exact sboxFirst_sound alpha n st w h

theorem sboxLayer_completes (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List (LC F))
    (hn : 0 < n) (hst : ∀ lc ∈ st, LCBelow n lc) :
    Completes n (sboxLayerNext alpha isFull n st) (sboxLayerSys alpha isFull n st) := by
  cases isFull with
  | true => exact sboxAll_completes alpha st n hn hst
  | false => exact sboxFirst_completes alpha n st hn hst

theorem sboxLayer_out_below (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List (LC F))
    (hst : ∀ lc ∈ st, LCBelow n lc) :
    ∀ lc ∈ sboxLayerOut alpha isFull n st,
      LCBelow (sboxLayerNext alpha isFull n st) lc := by
  cases isFull with
  | true => exact sboxAll_out_below alpha st n
  | false => exact sboxFirst_out_below alpha n st hst

/-! ## Linear layers folded into linear combinations -/

/-- `state[i] + from_constant(rc)` (`circuit.rs:61-64`). -/
def addRCLCFrom (rc : Nat → F) : Nat → List (LC F) → List (LC F)
  | _, [] => []
  | i, x :: xs => LC.add x (LC.fromConst (rc i)) :: addRCLCFrom rc (i + 1) xs

def addRCLC (params : PoseidonParams F) (r : Nat) (st : List (LC F)) : List (LC F) :=
  addRCLCFrom (params.roundConstants r) 0 st

/-- `Σ_j old_state[j] * mds[i][j]` as a linear combination (`circuit.rs:83-90`). -/
def mdsDotLC (row : Nat → F) : Nat → List (LC F) → LC F
  | _, [] => LC.zero
  | j, x :: xs => LC.add (LC.scale x (row j)) (mdsDotLC row (j + 1) xs)

def mdsLayerLC (params : PoseidonParams F) (st : List (LC F)) : List (LC F) :=
  (List.range params.t).map (fun i => mdsDotLC (params.mds i) 0 st)

theorem addRCLCFrom_eval (w : Witness F) (h1 : w Var.ONE = 1) (rc : Nat → F)
    (st : List (LC F)) :
    ∀ i : Nat, (addRCLCFrom rc i st).map (evalLC w) = addRCFrom rc i (st.map (evalLC w)) := by
  induction st with
  | nil =>
    intro i
    rfl
  | cons x xs ih =>
    intro i
    show evalLC w (LC.add x (LC.fromConst (rc i))) :: (addRCLCFrom rc (i + 1) xs).map (evalLC w) =
      (evalLC w x + rc i) :: addRCFrom rc (i + 1) (xs.map (evalLC w))
    rw [evalLC_add, evalLC_fromConst w _ h1, ih]

theorem addRCLC_eval (w : Witness F) (h1 : w Var.ONE = 1) (params : PoseidonParams F)
    (r : Nat) (st : List (LC F)) :
    (addRCLC params r st).map (evalLC w) = addRC params r (st.map (evalLC w)) :=
  addRCLCFrom_eval w h1 _ st 0

theorem mdsDotLC_eval (w : Witness F) (row : Nat → F) (st : List (LC F)) :
    ∀ j : Nat, evalLC w (mdsDotLC row j st) = mdsDot row j (st.map (evalLC w)) := by
  induction st with
  | nil =>
    intro j
    rfl
  | cons x xs ih =>
    intro j
    show evalLC w (LC.add (LC.scale x (row j)) (mdsDotLC row (j + 1) xs)) =
      row j * evalLC w x + mdsDot row (j + 1) (xs.map (evalLC w))
    rw [evalLC_add, evalLC_scale, ih]
    grind

/-- The MDS fold evaluates to the native MDS layer. -/
theorem mdsLC_eval (w : Witness F) (params : PoseidonParams F) (st : List (LC F)) :
    (mdsLayerLC params st).map (evalLC w) = mdsLayer params (st.map (evalLC w)) := by
  unfold mdsLayerLC mdsLayer
  rw [List.map_map]
  exact List.map_congr_left (fun i _ => mdsDotLC_eval w (params.mds i) st 0)

theorem addRCLCFrom_below {n : Var} (hn : 0 < n) (rc : Nat → F) (st : List (LC F)) :
    ∀ i : Nat, (∀ lc ∈ st, LCBelow n lc) → ∀ lc ∈ addRCLCFrom rc i st, LCBelow n lc := by
  induction st with
  | nil =>
    intro i _ lc h
    have h' : lc ∈ ([] : List (LC F)) := h
    cases h'
  | cons x xs ih =>
    intro i hst lc h
    have h' : lc ∈ LC.add x (LC.fromConst (rc i)) :: addRCLCFrom rc (i + 1) xs := h
    rcases List.mem_cons.mp h' with e | e
    · rw [e]
      exact lcBelow_add (hst x List.mem_cons_self) (lcBelow_fromConst _ hn)
    · exact ih (i + 1) (fun lc' h'' => hst lc' (List.mem_cons_of_mem _ h'')) lc e

theorem mdsDotLC_below {n : Var} (row : Nat → F) (st : List (LC F)) :
    ∀ j : Nat, (∀ lc ∈ st, LCBelow n lc) → LCBelow n (mdsDotLC row j st) := by
  induction st with
  | nil =>
    intro j _
    exact lcBelow_zero n
  | cons x xs ih =>
    intro j hst
    exact lcBelow_add (lcBelow_scale _ (hst x List.mem_cons_self))
      (ih (j + 1) (fun lc h => hst lc (List.mem_cons_of_mem _ h)))

theorem mdsLayerLC_below {n : Var} (params : PoseidonParams F) (st : List (LC F))
    (hst : ∀ lc ∈ st, LCBelow n lc) : ∀ lc ∈ mdsLayerLC params st, LCBelow n lc := by
  intro lc h
  obtain ⟨i, _, rfl⟩ := List.mem_map.mp h
  exact mdsDotLC_below _ st 0 hst

/-! ## Materialization (`circuit.rs:92-110`) -/

/-- `enforce_equal(state[i], v_i)` over the fresh wires `n, n + 1, …`. -/
def materializeSys : Var → List (LC F) → System F
  | _, [] => []
  | n, x :: xs => materializeConstraint x n :: materializeSys (n + 1) xs

/-- The fresh wires `n, n + 1, …`, one per materialized linear combination. -/
def materializeVars : Var → List (LC F) → List Var
  | _, [] => []
  | n, _ :: xs => n :: materializeVars (n + 1) xs

def materializeOut (n : Var) (xs : List (LC F)) : List (LC F) :=
  (materializeVars n xs).map LC.fromVar

omit [PrimeField F] in
theorem materializeVars_length (xs : List (LC F)) :
    ∀ n : Var, (materializeVars n xs).length = xs.length := by
  induction xs with
  | nil =>
    intro n
    rfl
  | cons x xs ih =>
    intro n
    show (materializeVars (n + 1) xs).length + 1 = xs.length + 1
    rw [ih]

omit [PrimeField F] in
theorem materializeVars_lt (xs : List (LC F)) :
    ∀ n : Var, ∀ v ∈ materializeVars n xs, v < n + xs.length := by
  induction xs with
  | nil =>
    intro n v h
    have h' : v ∈ ([] : List Var) := h
    cases h'
  | cons x xs ih =>
    intro n v h
    have h' : v ∈ n :: materializeVars (n + 1) xs := h
    have hl : (x :: xs).length = xs.length + 1 := rfl
    rcases List.mem_cons.mp h' with e | e
    · vomega
    · have := ih (n + 1) v e
      vomega

omit [PrimeField F] in
theorem materializeVars_headD (n : Var) (xs : List (LC F)) (h : 0 < xs.length) :
    (materializeVars n xs).headD 0 = n := by
  cases xs with
  | nil => exact absurd h (Nat.lt_irrefl 0)
  | cons x xs => rfl

theorem materializeOut_eval (w : Witness F) (n : Var) (xs : List (LC F)) :
    (materializeOut n xs).map (evalLC w) = (materializeVars n xs).map w := by
  unfold materializeOut
  rw [List.map_map]
  exact List.map_congr_left (fun v _ => evalLC_fromVar w v)

theorem materialize_sound (w : Witness F) (xs : List (LC F)) :
    ∀ n : Var, Satisfies w (materializeSys n xs) →
      (materializeVars n xs).map w = xs.map (evalLC w) := by
  induction xs with
  | nil =>
    intro n _
    rfl
  | cons x xs ih =>
    intro n h
    obtain ⟨hc, hr⟩ :=
      (sat_cons w (materializeConstraint x n) (materializeSys (n + 1) xs)).mp h
    show w n :: (materializeVars (n + 1) xs).map w = evalLC w x :: xs.map (evalLC w)
    rw [(materializeConstraint_sat_iff hr.1).mp hc, ih _ hr]

theorem materializeOne_completes (x : LC F) (n : Var) (hn : 0 < n) (hx : LCBelow n x) :
    Completes n (n + 1) [materializeConstraint x n] := by
  refine ⟨Nat.le_add_right n 1,
    sysBelow_cons.mpr ⟨⟨lcBelow_mono (Nat.le_add_right n 1) hx,
      lcBelow_fromVar (Nat.succ_pos n), lcBelow_fromVar (Nat.lt_succ_self n)⟩,
      sysBelow_nil _⟩, fun w h1 => ?_⟩
  have h1' : updateWitness w n (evalLC w x) Var.ONE = 1 :=
    (updateWitness_of_ne w _ (Ne.symm (Nat.ne_of_gt hn))).trans h1
  refine ⟨updateWitness w n (evalLC w x),
    fun v hv => updateWitness_of_ne w _ (Nat.ne_of_lt hv), ?_⟩
  refine (sat_cons _ _ _).mpr ⟨(materializeConstraint_sat_iff h1').mpr ?_, (sat_nil _).mpr h1'⟩
  rw [updateWitness_self,
    evalLC_updateWitness w x n _ (not_mentions_of_lcBelow hx (Nat.le_refl n))]

theorem materialize_completes (xs : List (LC F)) :
    ∀ n : Var, 0 < n → (∀ lc ∈ xs, LCBelow n lc) →
      Completes n (n + xs.length) (materializeSys n xs) := by
  induction xs with
  | nil =>
    intro n _ _
    exact completes_nil n
  | cons x xs ih =>
    intro n hn hx
    have h₁ := materializeOne_completes x n hn (hx x List.mem_cons_self)
    have h₂ := ih (n + 1) (Nat.succ_pos n)
      (fun lc h => lcBelow_mono (Nat.le_add_right n 1) (hx lc (List.mem_cons_of_mem _ h)))
    have e : n + (x :: xs).length = n + 1 + xs.length := by
      rw [List.length_cons]
      vomega
    rw [e]
    exact completes_append hn h₁ h₂

/-- Partial rounds keep `state[0]` and materialize `state[1..]`. -/
def materializeTailSys (n : Var) : List (LC F) → System F
  | [] => []
  | _ :: xs => materializeSys n xs

def materializeTailOut (n : Var) : List (LC F) → List (LC F)
  | [] => []
  | x :: xs => x :: materializeOut n xs

theorem materializeTail_sound (w : Witness F) (n : Var) (l : List (LC F))
    (h : Satisfies w (materializeTailSys n l)) :
    (materializeTailOut n l).map (evalLC w) = l.map (evalLC w) := by
  cases l with
  | nil => rfl
  | cons x xs =>
    show evalLC w x :: (materializeOut n xs).map (evalLC w) = evalLC w x :: xs.map (evalLC w)
    rw [materializeOut_eval, materialize_sound w xs n h]

theorem materializeTail_completes (n : Var) (l : List (LC F)) (hn : 0 < n)
    (hl : ∀ lc ∈ l, LCBelow n lc) :
    Completes n (n + l.tail.length) (materializeTailSys n l) := by
  cases l with
  | nil => exact completes_nil n
  | cons x xs =>
    exact materialize_completes xs n hn (fun lc h => hl lc (List.mem_cons_of_mem _ h))

theorem materializeTail_out_below (n : Var) (l : List (LC F))
    (hl : ∀ lc ∈ l, LCBelow n lc) :
    ∀ lc ∈ materializeTailOut n l, LCBelow (n + l.tail.length) lc := by
  cases l with
  | nil =>
    intro lc h
    have h' : lc ∈ ([] : List (LC F)) := h
    cases h'
  | cons x xs =>
    intro lc h
    have h' : lc ∈ x :: materializeOut n xs := h
    rcases List.mem_cons.mp h' with e | e
    · rw [e]
      exact lcBelow_mono (Nat.le_add_right _ _) (hl x List.mem_cons_self)
    · obtain ⟨v, hv, rfl⟩ := List.mem_map.mp e
      exact lcBelow_fromVar (materializeVars_lt xs n v hv)

/-- Step 4 of a round: nothing in a full round, tail materialization in a partial one. -/
def matLayerSys (isFull : Bool) (n : Var) (l : List (LC F)) : System F :=
  match isFull with
  | true => []
  | false => materializeTailSys n l

def matLayerOut (isFull : Bool) (n : Var) (l : List (LC F)) : List (LC F) :=
  match isFull with
  | true => l
  | false => materializeTailOut n l

def matLayerNext (isFull : Bool) (n : Var) (l : List (LC F)) : Var :=
  match isFull with
  | true => n
  | false => n + l.tail.length

theorem matLayer_sound (isFull : Bool) (n : Var) (l : List (LC F)) (w : Witness F)
    (h : Satisfies w (matLayerSys isFull n l)) :
    (matLayerOut isFull n l).map (evalLC w) = l.map (evalLC w) := by
  cases isFull with
  | true => rfl
  | false => exact materializeTail_sound w n l h

theorem matLayer_completes (isFull : Bool) (n : Var) (l : List (LC F)) (hn : 0 < n)
    (hl : ∀ lc ∈ l, LCBelow n lc) :
    Completes n (matLayerNext isFull n l) (matLayerSys isFull n l) := by
  cases isFull with
  | true => exact completes_nil n
  | false => exact materializeTail_completes n l hn hl

theorem matLayer_out_below (isFull : Bool) (n : Var) (l : List (LC F))
    (hl : ∀ lc ∈ l, LCBelow n lc) :
    ∀ lc ∈ matLayerOut isFull n l, LCBelow (matLayerNext isFull n l) lc := by
  cases isFull with
  | true => exact hl
  | false => exact materializeTail_out_below n l hl

theorem matLayerOut_length (isFull : Bool) (n : Var) (l : List (LC F)) :
    (matLayerOut isFull n l).length = l.length := by
  cases isFull with
  | true => rfl
  | false =>
    cases l with
    | nil => rfl
    | cons x xs =>
      show ((materializeVars n xs).map LC.fromVar).length + 1 = xs.length + 1
      rw [List.length_map, materializeVars_length]

/-! ## One round (`circuit.rs:59-101`) -/

/-- The state after round constants, S-boxes and MDS, before materialization. -/
def roundPre (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F)) :
    List (LC F) :=
  mdsLayerLC params
    (sboxLayerOut params.alpha (params.isFullRound r) n (addRCLC params r st))

/-- The allocation counter after the S-box layer of the round. -/
def roundMid (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F)) : Var :=
  sboxLayerNext params.alpha (params.isFullRound r) n (addRCLC params r st)

/-- Constraints emitted by round `r` with allocation counter `n`. -/
def roundSys (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F)) :
    System F :=
  sboxLayerSys params.alpha (params.isFullRound r) n (addRCLC params r st) ++
    matLayerSys (params.isFullRound r) (roundMid params r n st) (roundPre params r n st)

/-- The state (as linear combinations) after round `r`. -/
def roundOut (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F)) :
    List (LC F) :=
  matLayerOut (params.isFullRound r) (roundMid params r n st) (roundPre params r n st)

/-- The allocation counter after round `r`. -/
def roundNext (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F)) : Var :=
  matLayerNext (params.isFullRound r) (roundMid params r n st) (roundPre params r n st)

/-- Soundness and uniqueness of one round (full or partial, including the partial-round
materialization): the output state evaluates to the native round of the input state. -/
theorem poseidonRound_sound_unique (params : PoseidonParams F) (r : Nat) (n : Var)
    (st : List (LC F)) (w : Witness F) (hsat : Satisfies w (roundSys params r n st)) :
    (roundOut params r n st).map (evalLC w) =
      poseidonRoundNative params r (st.map (evalLC w)) := by
  unfold roundSys at hsat
  obtain ⟨hs, hm⟩ := (sat_append _ _ _).mp hsat
  unfold roundOut
  rw [matLayer_sound _ _ _ w hm]
  unfold roundPre
  rw [mdsLC_eval, sboxLayer_sound _ _ _ _ w hs, addRCLC_eval w hs.1]
  rfl

theorem roundOut_length (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F)) :
    (roundOut params r n st).length = params.t := by
  unfold roundOut
  rw [matLayerOut_length]
  unfold roundPre mdsLayerLC
  rw [List.length_map, List.length_range]

theorem roundPre_below (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F))
    (hn : 0 < n) (hst : ∀ lc ∈ st, LCBelow n lc) :
    ∀ lc ∈ roundPre params r n st, LCBelow (roundMid params r n st) lc :=
  mdsLayerLC_below params _
    (sboxLayer_out_below params.alpha (params.isFullRound r) n (addRCLC params r st)
      (addRCLCFrom_below hn _ st 0 hst))

theorem round_completes (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F))
    (hn : 0 < n) (hst : ∀ lc ∈ st, LCBelow n lc) :
    Completes n (roundNext params r n st) (roundSys params r n st) := by
  have hc₁ := sboxLayer_completes params.alpha (params.isFullRound r) n (addRCLC params r st)
    hn (addRCLCFrom_below hn _ st 0 hst)
  exact completes_append hn hc₁
    (matLayer_completes _ _ _ (Nat.lt_of_lt_of_le hn hc₁.1)
      (roundPre_below params r n st hn hst))

theorem round_out_below (params : PoseidonParams F) (r : Nat) (n : Var) (st : List (LC F))
    (hn : 0 < n) (hst : ∀ lc ∈ st, LCBelow n lc) :
    ∀ lc ∈ roundOut params r n st, LCBelow (roundNext params r n st) lc :=
  matLayer_out_below _ _ _ (roundPre_below params r n st hn hst)

/-! ## All rounds and the permutation (`circuit.rs:45-112`) -/

/-- Constraints of rounds `r, …, r + k - 1`. -/
def roundsSys (params : PoseidonParams F) : Nat → Nat → Var → List (LC F) → System F
  | _, 0, _, _ => []
  | r, k + 1, n, st =>
    roundSys params r n st ++
      roundsSys params (r + 1) k (roundNext params r n st) (roundOut params r n st)

def roundsOut (params : PoseidonParams F) : Nat → Nat → Var → List (LC F) → List (LC F)
  | _, 0, _, st => st
  | r, k + 1, n, st =>
    roundsOut params (r + 1) k (roundNext params r n st) (roundOut params r n st)

def roundsNext (params : PoseidonParams F) : Nat → Nat → Var → List (LC F) → Var
  | _, 0, n, _ => n
  | r, k + 1, n, st =>
    roundsNext params (r + 1) k (roundNext params r n st) (roundOut params r n st)

theorem rounds_sound (params : PoseidonParams F) (w : Witness F) (k : Nat) :
    ∀ (r : Nat) (n : Var) (st : List (LC F)), Satisfies w (roundsSys params r k n st) →
      (roundsOut params r k n st).map (evalLC w) =
        poseidonRoundsNative params r k (st.map (evalLC w)) := by
  induction k with
  | zero =>
    intro r n st _
    rfl
  | succ k ih =>
    intro r n st h
    obtain ⟨h₁, h₂⟩ := (sat_append w (roundSys params r n st)
      (roundsSys params (r + 1) k (roundNext params r n st) (roundOut params r n st))).mp h
    show (roundsOut params (r + 1) k (roundNext params r n st)
        (roundOut params r n st)).map (evalLC w) =
      poseidonRoundsNative params (r + 1) k (poseidonRoundNative params r (st.map (evalLC w)))
    rw [ih _ _ _ h₂, poseidonRound_sound_unique params r n st w h₁]

theorem rounds_completes (params : PoseidonParams F) (k : Nat) :
    ∀ (r : Nat) (n : Var) (st : List (LC F)), 0 < n → (∀ lc ∈ st, LCBelow n lc) →
      Completes n (roundsNext params r k n st) (roundsSys params r k n st) := by
  induction k with
  | zero =>
    intro r n st _ _
    exact completes_nil n
  | succ k ih =>
    intro r n st hn hst
    have hc := round_completes params r n st hn hst
    exact completes_append hn hc
      (ih (r + 1) _ _ (Nat.lt_of_lt_of_le hn hc.1) (round_out_below params r n st hn hst))

theorem rounds_out_below (params : PoseidonParams F) (k : Nat) :
    ∀ (r : Nat) (n : Var) (st : List (LC F)), 0 < n → (∀ lc ∈ st, LCBelow n lc) →
      ∀ lc ∈ roundsOut params r k n st, LCBelow (roundsNext params r k n st) lc := by
  induction k with
  | zero =>
    intro r n st _ hst
    exact hst
  | succ k ih =>
    intro r n st hn hst
    exact ih (r + 1) _ _ (Nat.lt_of_lt_of_le hn (round_completes params r n st hn hst).1)
      (round_out_below params r n st hn hst)

theorem roundsOut_length_pos (params : PoseidonParams F) (ht : 0 < params.t) (k : Nat) :
    ∀ (r : Nat) (n : Var) (st : List (LC F)), 0 < st.length →
      0 < (roundsOut params r k n st).length := by
  induction k with
  | zero =>
    intro r n st h
    exact h
  | succ k ih =>
    intro r n st _
    exact ih (r + 1) _ _ (by rw [roundOut_length]; exact ht)

/-- `poseidon_permutation_circuit`: all rounds, then the final materialization. -/
def poseidonPermSpec (params : PoseidonParams F) (n : Var) (inputVars : List Var) :
    System F :=
  roundsSys params 0 params.totalRounds n (inputVars.map LC.fromVar) ++
    materializeSys (roundsNext params 0 params.totalRounds n (inputVars.map LC.fromVar))
      (roundsOut params 0 params.totalRounds n (inputVars.map LC.fromVar))

/-- `output_vars`. -/
def poseidonPermOutVars (params : PoseidonParams F) (n : Var) (inputVars : List Var) :
    List Var :=
  materializeVars (roundsNext params 0 params.totalRounds n (inputVars.map LC.fromVar))
    (roundsOut params 0 params.totalRounds n (inputVars.map LC.fromVar))

/-- The allocation counter after the permutation circuit. -/
def poseidonPermNext (params : PoseidonParams F) (n : Var) (inputVars : List Var) : Var :=
  roundsNext params 0 params.totalRounds n (inputVars.map LC.fromVar) +
    (roundsOut params 0 params.totalRounds n (inputVars.map LC.fromVar)).length

theorem map_evalLC_fromVar (w : Witness F) (vars : List Var) :
    (vars.map (LC.fromVar (F := F))).map (evalLC w) = vars.map w := by
  rw [List.map_map]
  exact List.map_congr_left (fun v _ => evalLC_fromVar w v)

/-- Soundness and uniqueness of the permutation circuit: the output wires carry the native
permutation of the input wires. -/
theorem poseidonPerm_sound_unique (params : PoseidonParams F) (n : Var)
    (inputVars : List Var) (w : Witness F)
    (hsat : Satisfies w (poseidonPermSpec params n inputVars)) :
    (poseidonPermOutVars params n inputVars).map w =
      poseidonPermNative params (inputVars.map w) := by
  unfold poseidonPermSpec at hsat
  obtain ⟨hr, hm⟩ := (sat_append _ _ _).mp hsat
  unfold poseidonPermOutVars poseidonPermNative
  rw [materialize_sound w _ _ hm, rounds_sound params w _ _ _ _ hr, map_evalLC_fromVar]

/-- No under-constrained output: two satisfying witnesses that agree on the inputs agree on
every output wire. -/
theorem poseidonPerm_output_unique (params : PoseidonParams F) (n : Var)
    (inputVars : List Var) (w₁ w₂ : Witness F)
    (h₁ : Satisfies w₁ (poseidonPermSpec params n inputVars))
    (h₂ : Satisfies w₂ (poseidonPermSpec params n inputVars))
    (hin : inputVars.map w₁ = inputVars.map w₂) :
    (poseidonPermOutVars params n inputVars).map w₁ =
      (poseidonPermOutVars params n inputVars).map w₂ := by
  rw [poseidonPerm_sound_unique params n inputVars w₁ h₁,
    poseidonPerm_sound_unique params n inputVars w₂ h₂, hin]

theorem poseidonPerm_completes (params : PoseidonParams F) (n : Var) (inputVars : List Var)
    (hn : 0 < n) (hin : ∀ v ∈ inputVars, v < n) :
    Completes n (poseidonPermNext params n inputVars) (poseidonPermSpec params n inputVars) := by
  have hst : ∀ lc ∈ inputVars.map (LC.fromVar (F := F)), LCBelow n lc := by
    intro lc h
    obtain ⟨v, hv, rfl⟩ := List.mem_map.mp h
    exact lcBelow_fromVar (hin v hv)
  have hc := rounds_completes params params.totalRounds 0 n _ hn hst
  exact completes_append hn hc
    (materialize_completes _ _ (Nat.lt_of_lt_of_le hn hc.1)
      (rounds_out_below params params.totalRounds 0 n _ hn hst))

/-- Completeness of the permutation circuit: with every internal wire fresh (allocated from
`n > 0`, inputs below `n`), any assignment extends to a satisfying witness whose output
wires carry the native permutation. -/
theorem poseidonPerm_complete (params : PoseidonParams F) (n : Var) (inputVars : List Var)
    (w : Witness F) (h1 : w Var.ONE = 1) (hn : 0 < n) (hin : ∀ v ∈ inputVars, v < n) :
    ∃ w' : Witness F, (∀ v, v < n → w' v = w v) ∧
      Satisfies w' (poseidonPermSpec params n inputVars) ∧
      (poseidonPermOutVars params n inputVars).map w' =
        poseidonPermNative params (inputVars.map w) := by
  obtain ⟨w', hag, hsat⟩ := (poseidonPerm_completes params n inputVars hn hin).2.2 w h1
  refine ⟨w', hag, hsat, ?_⟩
  rw [poseidonPerm_sound_unique params n inputVars w' hsat]
  exact congrArg _ (List.map_congr_left (fun v hv => hag v (hin v hv)))

theorem poseidonPermOutVars_length_pos (params : PoseidonParams F) (ht : 0 < params.t)
    (n : Var) (inputVars : List Var) (hin : 0 < inputVars.length) :
    0 < (poseidonPermOutVars params n inputVars).length := by
  unfold poseidonPermOutVars
  rw [materializeVars_length]
  exact roundsOut_length_pos params ht _ _ _ _ (by rw [List.length_map]; exact hin)

/-! ## The 2-to-1 hash (`circuit.rs:120-140`) -/

/-- `poseidon_hash_circuit`: capacity wire `n` constrained to zero, then the permutation
over `[capacity, left, right]`. -/
def poseidonHashSpec (params : PoseidonParams F) (n left right : Var) : System F :=
  Constraint.eq (LC.fromVar n) LC.zero :: poseidonPermSpec params (n + 1) [n, left, right]

/-- `output_vars[0]`. -/
def poseidonHashOut (params : PoseidonParams F) (n left right : Var) : Var :=
  (poseidonPermOutVars params (n + 1) [n, left, right]).headD 0

/-- The allocation counter after the hash circuit. -/
def poseidonHashNext (params : PoseidonParams F) (n left right : Var) : Var :=
  poseidonPermNext params (n + 1) [n, left, right]

theorem poseidonHashSpec_sat_iff (params : PoseidonParams F) (n left right : Var)
    (w : Witness F) :
    Satisfies w (poseidonHashSpec params n left right) ↔
      w n = 0 ∧ Satisfies w (poseidonPermSpec params (n + 1) [n, left, right]) := by
  unfold poseidonHashSpec
  rw [sat_cons]
  constructor
  · rintro ⟨hc, hp⟩
    rw [satisfiesConstraint_eq_iff w _ _ hp.1, evalLC_fromVar, evalLC_zero] at hc
    exact ⟨hc, hp⟩
  · rintro ⟨hc, hp⟩
    refine ⟨?_, hp⟩
    rw [satisfiesConstraint_eq_iff w _ _ hp.1, evalLC_fromVar, evalLC_zero]
    exact hc

theorem headD_map_of_length_pos (w : Witness F) (l : List Var) (h : 0 < l.length) :
    (l.map w).headD 0 = w (l.headD 0) := by
  cases l with
  | nil => exact absurd h (Nat.lt_irrefl 0)
  | cons x xs => rfl

/-- Soundness and uniqueness of the hash circuit: the capacity is zero and the output wire
carries the native 2-to-1 hash. -/
theorem poseidonHash_sound_unique (params : PoseidonParams F) (ht : 0 < params.t)
    (n left right : Var) (w : Witness F)
    (hsat : Satisfies w (poseidonHashSpec params n left right)) :
    w n = 0 ∧
    w (poseidonHashOut params n left right) = poseidonHashNative params (w left) (w right) := by
  obtain ⟨hcap, hperm⟩ := (poseidonHashSpec_sat_iff params n left right w).mp hsat
  refine ⟨hcap, ?_⟩
  have hout := poseidonPerm_sound_unique params (n + 1) [n, left, right] w hperm
  have hpos := poseidonPermOutVars_length_pos params ht (n + 1) [n, left, right]
    (Nat.succ_pos 2)
  have hmap : ([n, left, right] : List Var).map w = [0, w left, w right] := by
    show [w n, w left, w right] = _
    rw [hcap]
  unfold poseidonHashOut poseidonHashNative
  rw [← headD_map_of_length_pos w _ hpos, hout, hmap]

/-- No under-constrained output: the hash wire is a function of the two input wires. -/
theorem poseidonHash_output_unique (params : PoseidonParams F) (ht : 0 < params.t)
    (n left right : Var) (w₁ w₂ : Witness F)
    (h₁ : Satisfies w₁ (poseidonHashSpec params n left right))
    (h₂ : Satisfies w₂ (poseidonHashSpec params n left right))
    (hl : w₁ left = w₂ left) (hr : w₁ right = w₂ right) :
    w₁ (poseidonHashOut params n left right) = w₂ (poseidonHashOut params n left right) := by
  rw [(poseidonHash_sound_unique params ht n left right w₁ h₁).2,
    (poseidonHash_sound_unique params ht n left right w₂ h₂).2, hl, hr]

theorem poseidonHash_completes (params : PoseidonParams F) (n left right : Var) (hn : 0 < n)
    (hl : left < n) (hr : right < n) :
    Completes n (poseidonHashNext params n left right)
      (poseidonHashSpec params n left right) := by
  have hcap : Completes n (n + 1) [Constraint.eq (LC.fromVar n) (LC.zero : LC F)] := by
    refine ⟨Nat.le_add_right n 1,
      sysBelow_cons.mpr ⟨⟨lcBelow_fromVar (Nat.lt_succ_self n),
        lcBelow_fromVar (Nat.succ_pos n), lcBelow_zero _⟩, sysBelow_nil _⟩, fun w h1 => ?_⟩
    have h1' : updateWitness w n 0 Var.ONE = 1 :=
      (updateWitness_of_ne w _ (Ne.symm (Nat.ne_of_gt hn))).trans h1
    refine ⟨updateWitness w n 0, fun v hv => updateWitness_of_ne w _ (Nat.ne_of_lt hv), ?_⟩
    refine (sat_cons _ _ _).mpr ⟨?_, (sat_nil _).mpr h1'⟩
    rw [satisfiesConstraint_eq_iff _ _ _ h1', evalLC_fromVar, evalLC_zero]
    exact updateWitness_self w n 0
  have hperm := poseidonPerm_completes params (n + 1) [n, left, right] (Nat.succ_pos n)
    (fun v hv => by
      rcases mem_triple hv with e | e | e <;> vomega)
  exact completes_append hn hcap hperm

/-- Completeness of the hash circuit. -/
theorem poseidonHash_complete (params : PoseidonParams F) (ht : 0 < params.t)
    (n left right : Var) (w : Witness F) (h1 : w Var.ONE = 1) (hn : 0 < n)
    (hl : left < n) (hr : right < n) :
    ∃ w' : Witness F, (∀ v, v < n → w' v = w v) ∧
      Satisfies w' (poseidonHashSpec params n left right) ∧
      w' (poseidonHashOut params n left right) =
        poseidonHashNative params (w left) (w right) := by
  obtain ⟨w', hag, hsat⟩ := (poseidonHash_completes params n left right hn hl hr).2.2 w h1
  refine ⟨w', hag, hsat, ?_⟩
  rw [(poseidonHash_sound_unique params ht n left right w' hsat).2, hag left hl, hag right hr]

/-- Why `circuit.rs:128-132` constrains the capacity: without that constraint a malicious
prover sets the capacity wire to `1`, satisfies every permutation constraint, and obtains
the permutation of `[1, left, right]` instead of `[0, left, right]`. The forged witness is
rejected by the real circuit. -/
theorem poseidonHash_unconstrained_capacity_forgeable_counterexample
    (params : PoseidonParams F) (n left right : Var) (w : Witness F)
    (h1 : w Var.ONE = 1) (hn : 0 < n) (hl : left < n) (hr : right < n) :
    ∃ w' : Witness F, Satisfies w' (poseidonPermSpec params (n + 1) [n, left, right]) ∧
      (∀ v, v < n → w' v = w v) ∧ w' n = 1 ∧
      (poseidonPermOutVars params (n + 1) [n, left, right]).map w' =
        poseidonPermNative params [1, w left, w right] ∧
      ¬ Satisfies w' (poseidonHashSpec params n left right) := by
  have h1' : updateWitness w n 1 Var.ONE = 1 :=
    (updateWitness_of_ne w _ (Ne.symm (Nat.ne_of_gt hn))).trans h1
  obtain ⟨w', hag, hsat⟩ :=
    (poseidonPerm_completes params (n + 1) [n, left, right] (Nat.succ_pos n)
      (fun v hv => by
        rcases mem_triple hv with e | e | e <;> vomega)).2.2 (updateWitness w n 1) h1'
  have hlow : ∀ v, v < n → w' v = w v := fun v hv =>
    (hag v (Nat.lt_succ_of_lt hv)).trans (updateWitness_of_ne w _ (Nat.ne_of_lt hv))
  have hcap : w' n = 1 := (hag n (Nat.lt_succ_self n)).trans (updateWitness_self w n 1)
  refine ⟨w', hsat, hlow, hcap, ?_, ?_⟩
  · rw [poseidonPerm_sound_unique params (n + 1) [n, left, right] w' hsat]
    show poseidonPermNative params [w' n, w' left, w' right] = _
    rw [hcap, hlow left hl, hlow right hr]
  · intro h
    have h0 := ((poseidonHashSpec_sat_iff params n left right w').mp h).1
    rw [hcap] at h0
    exact PrimeField.one_ne_zero h0

/-! ## `MerkleVerify` (`ir-forge/src/instantiate/exprs/crypto.rs:88-167`) -/

/-- An R1CS gadget computing a 2-to-1 hash `H`: constraints over input wires `left`,
`right` with internal wires allocated from `n`, a designated output wire, soundness
(the output is `H left right`) and completeness. -/
structure HashGadget (F : Type) [PrimeField F] (H : F → F → F) where
  /-- The constraints, for allocation counter `n` and input wires `left`, `right`. -/
  sys : Var → Var → Var → System F
  /-- The output wire. -/
  out : Var → Var → Var → Var
  /-- The allocation counter after the gadget. -/
  next : Var → Var → Var → Var
  sound : ∀ (w : Witness F) (n left right : Var),
    Satisfies w (sys n left right) → w (out n left right) = H (w left) (w right)
  out_lt : ∀ n left right : Var, out n left right < next n left right
  complete : ∀ n left right : Var, 0 < n → left < n → right < n →
    Completes n (next n left right) (sys n left right)

/-- The Poseidon hash circuit is a `HashGadget` for `poseidonHashNative`. -/
def poseidonHashGadget (params : PoseidonParams F) (ht : 0 < params.t) :
    HashGadget F (poseidonHashNative params) where
  sys := poseidonHashSpec params
  out := poseidonHashOut params
  next := poseidonHashNext params
  sound := fun w n left right h => (poseidonHash_sound_unique params ht n left right w h).2
  out_lt := fun n left right => by
    have hpos : 0 < (roundsOut params 0 params.totalRounds (n + 1)
        (([n, left, right] : List Var).map LC.fromVar)).length :=
      roundsOut_length_pos params ht _ _ _ _ (Nat.succ_pos 2)
    show (materializeVars _ _).headD 0 < _ + _
    rw [materializeVars_headD _ _ hpos]
    exact Nat.lt_add_of_pos_right hpos
  complete := fun n left right hn hl hr => poseidonHash_completes params n left right hn hl hr

variable {H : F → F → F}

/-- The Merkle root recomputed from a leaf and its authentication path; the flag says
whether the current node is the right child. -/
def merkleRootNative (H : F → F → F) : F → List (F × Bool) → F
  | leaf, [] => leaf
  | leaf, (sib, false) :: rest => merkleRootNative H (H leaf sib) rest
  | leaf, (sib, true) :: rest => merkleRootNative H (H sib leaf) rest

/-- One level of `emit_merkle_verify` (`crypto.rs:132-154`) lowered to R1CS:

    left  = Mux(idx, sib, cur)      -- selector wire `n`,     output `n + sib·…`
    right = Mux(idx, cur, sib)      -- selector wire `n + 1`
    next  = PoseidonHash(left, right)

`PoseidonHash` materializes both operands (wires `n + 2`, `n + 3`) and runs the hash gadget
from `n + 4`. The materialized linear combinations are the `Mux` outputs
`(muxGadget …).2 = sel + else`. `enforce₁` / `enforce₂` say whether each `Mux` emits the
boolean check on `idx`. -/
def merkleStepSpec (G : HashGadget F H) (enforce₁ enforce₂ : Bool) (n idx sib cur : Var) :
    System F :=
  (muxGadget enforce₁ (LC.fromVar idx) (LC.fromVar sib) (LC.fromVar cur) n).1 ++
    (muxGadget enforce₂ (LC.fromVar idx) (LC.fromVar cur) (LC.fromVar sib) (n + 1)).1 ++
    [materializeConstraint (LC.add (LC.fromVar n) (LC.fromVar cur)) (n + 2),
     materializeConstraint (LC.add (LC.fromVar (n + 1)) (LC.fromVar sib)) (n + 3)] ++
    G.sys (n + 4) (n + 2) (n + 3)

/-- The wire holding the parent hash. -/
def merkleStepOut (G : HashGadget F H) (n : Var) : Var := G.out (n + 4) (n + 2) (n + 3)

/-- The allocation counter after one level. -/
def merkleStepNext (G : HashGadget F H) (n : Var) : Var := G.next (n + 4) (n + 2) (n + 3)

theorem matMux_sat_iff {w : Witness F} {a b v : Var} (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (materializeConstraint (LC.add (LC.fromVar a) (LC.fromVar b)) v) ↔
      w v = w a + w b := by
  rw [materializeConstraint_sat_iff h1, evalLC_add, evalLC_fromVar, evalLC_fromVar]

theorem merkleStepSpec_sat_iff (G : HashGadget F H) (e₁ e₂ : Bool) (n idx sib cur : Var)
    (w : Witness F) :
    Satisfies w (merkleStepSpec G e₁ e₂ n idx sib cur) ↔
      (e₁ = true → IsBool (w idx)) ∧ (e₂ = true → IsBool (w idx)) ∧
      w n = w idx * (w sib - w cur) ∧ w (n + 1) = w idx * (w cur - w sib) ∧
      w (n + 2) = w n + w cur ∧ w (n + 3) = w (n + 1) + w sib ∧
      Satisfies w (G.sys (n + 4) (n + 2) (n + 3)) := by
  unfold merkleStepSpec
  rw [sat_append, sat_append, sat_append, muxGadget_sat_iff, muxGadget_sat_iff, sat_cons,
    sat_cons, sat_nil]
  simp only [evalLC_fromVar]
  constructor
  · rintro ⟨⟨⟨⟨h1, hb₁, hs₁⟩, _, hb₂, hs₂⟩, hc₁, hc₂, _⟩, hG⟩
    exact ⟨hb₁, hb₂, hs₁, hs₂, (matMux_sat_iff h1).mp hc₁, (matMux_sat_iff h1).mp hc₂, hG⟩
  · rintro ⟨hb₁, hb₂, hs₁, hs₂, hc₁, hc₂, hG⟩
    have h1 := hG.1
    exact ⟨⟨⟨⟨h1, hb₁, hs₁⟩, h1, hb₂, hs₂⟩, (matMux_sat_iff h1).mpr hc₁,
      (matMux_sat_iff h1).mpr hc₂, h1⟩, hG⟩

/-- Soundness and uniqueness of one level: the index is boolean and the parent hash is
`H(sib, cur)` when `idx = 1` and `H(cur, sib)` when `idx = 0`. The second `Mux` may skip its
boolean check (`enforce₂`), the first one already enforces it. -/
theorem merkleStep_sound_unique (G : HashGadget F H) (enforce₂ : Bool) (n idx sib cur : Var)
    (w : Witness F) (hsat : Satisfies w (merkleStepSpec G true enforce₂ n idx sib cur)) :
    (w idx = 0 ∨ w idx = 1) ∧
    w (merkleStepOut G n) =
      (if w idx = 1 then H (w sib) (w cur) else H (w cur) (w sib)) := by
  obtain ⟨hb₁, _, hs₁, hs₂, hc₁, hc₂, hG⟩ :=
    (merkleStepSpec_sat_iff G true enforce₂ n idx sib cur w).mp hsat
  have hb : IsBool (w idx) := hb₁ rfl
  refine ⟨hb, ?_⟩
  show w (G.out (n + 4) (n + 2) (n + 3)) = _
  rw [G.sound w _ _ _ hG, hc₁, hc₂, hs₁, hs₂, mux_select hb, mux_select hb]
  split <;> rfl

theorem muxGadget_below {m : Var} (e : Bool) {c t el : LC F} {sel : Var} (hm : 0 < m)
    (hc : LCBelow m c) (ht : LCBelow m t) (he : LCBelow m el) (hsel : sel < m) :
    SysBelow m (muxGadget e c t el sel).1 := by
  unfold muxGadget
  refine sysBelow_append.mpr
    ⟨?_, sysBelow_cons.mpr ⟨⟨hc, lcBelow_sub ht he, lcBelow_fromVar hsel⟩, sysBelow_nil _⟩⟩
  cases e with
  | false => exact sysBelow_nil _
  | true =>
    exact sysBelow_cons.mpr
      ⟨⟨hc, lcBelow_sub (lcBelow_fromConst 1 hm) hc, lcBelow_zero m⟩, sysBelow_nil _⟩

theorem merkleStepNext_ge (G : HashGadget F H) (n : Var) : n + 4 ≤ merkleStepNext G n :=
  (G.complete (n + 4) (n + 2) (n + 3) (Nat.succ_pos _) (by vomega) (by vomega)).1

theorem merkleStepSpec_below (G : HashGadget F H) (e₁ e₂ : Bool) (n idx sib cur : Var)
    (hidx : idx < n) (hsib : sib < n) (hcur : cur < n) :
    SysBelow (merkleStepNext G n) (merkleStepSpec G e₁ e₂ n idx sib cur) := by
  have hG := G.complete (n + 4) (n + 2) (n + 3) (Nat.succ_pos _) (by vomega) (by vomega)
  have h4 : 0 < n + 4 := Nat.succ_pos _
  have bi : LCBelow (n + 4) (LC.fromVar idx : LC F) := lcBelow_fromVar (by vomega)
  have bs : LCBelow (n + 4) (LC.fromVar sib : LC F) := lcBelow_fromVar (by vomega)
  have bc : LCBelow (n + 4) (LC.fromVar cur : LC F) := lcBelow_fromVar (by vomega)
  have b1 : LCBelow (n + 4) (LC.fromVar Var.ONE : LC F) := lcBelow_fromVar h4
  unfold merkleStepSpec
  exact sysBelow_append.mpr ⟨sysBelow_mono hG.1 (sysBelow_append.mpr
    ⟨sysBelow_append.mpr ⟨muxGadget_below e₁ h4 bi bs bc (by vomega),
      muxGadget_below e₂ h4 bi bc bs (by vomega)⟩,
     sysBelow_cons.mpr ⟨⟨lcBelow_add (lcBelow_fromVar (by vomega)) bc, b1,
       lcBelow_fromVar (by vomega)⟩,
      sysBelow_cons.mpr ⟨⟨lcBelow_add (lcBelow_fromVar (by vomega)) bs, b1,
        lcBelow_fromVar (by vomega)⟩, sysBelow_nil _⟩⟩⟩), hG.2.1⟩

/-- The witness generator of the two `Mux` selectors and the two materialized operands. -/
def merkleStepWitness (w : Witness F) (n idx sib cur : Var) : Witness F :=
  updateWitness
    (updateWitness
      (updateWitness (updateWitness w n (w idx * (w sib - w cur)))
        (n + 1) (w idx * (w cur - w sib)))
      (n + 2) (w idx * (w sib - w cur) + w cur))
    (n + 3) (w idx * (w cur - w sib) + w sib)

/-- Witness extension for one level, with or without the boolean checks: the hash gadget is
fed `idx·(sib − cur) + cur` and `idx·(cur − sib) + sib`, whatever the value of `idx` is
when no check is emitted. -/
theorem merkleStep_extend (G : HashGadget F H) (e₁ e₂ : Bool) (n idx sib cur : Var)
    (w : Witness F) (h1 : w Var.ONE = 1) (hn : 0 < n) (hidx : idx < n) (hsib : sib < n)
    (hcur : cur < n) (hb₁ : e₁ = true → IsBool (w idx)) (hb₂ : e₂ = true → IsBool (w idx)) :
    ∃ w' : Witness F, (∀ v, v < n → w' v = w v) ∧
      Satisfies w' (merkleStepSpec G e₁ e₂ n idx sib cur) ∧
      w' (n + 2) = w idx * (w sib - w cur) + w cur ∧
      w' (n + 3) = w idx * (w cur - w sib) + w sib ∧
      w' (merkleStepOut G n) =
        H (w idx * (w sib - w cur) + w cur) (w idx * (w cur - w sib) + w sib) := by
  have hlow : ∀ v, v < n → merkleStepWitness w n idx sib cur v = w v := fun v hv =>
    (updateWitness_of_ne _ _ (by vomega)).trans
      ((updateWitness_of_ne _ _ (by vomega)).trans
        ((updateWitness_of_ne _ _ (by vomega)).trans (updateWitness_of_ne w _ (by vomega))))
  have e3 : merkleStepWitness w n idx sib cur (n + 3) = w idx * (w cur - w sib) + w sib :=
    updateWitness_self _ _ _
  have e2 : merkleStepWitness w n idx sib cur (n + 2) = w idx * (w sib - w cur) + w cur :=
    (updateWitness_of_ne _ _ (by vomega)).trans (updateWitness_self _ _ _)
  have e1 : merkleStepWitness w n idx sib cur (n + 1) = w idx * (w cur - w sib) :=
    (updateWitness_of_ne _ _ (by vomega)).trans
      ((updateWitness_of_ne _ _ (by vomega)).trans (updateWitness_self _ _ _))
  have e0 : merkleStepWitness w n idx sib cur n = w idx * (w sib - w cur) :=
    (updateWitness_of_ne _ _ (by vomega)).trans
      ((updateWitness_of_ne _ _ (by vomega)).trans
        ((updateWitness_of_ne _ _ (by vomega)).trans (updateWitness_self _ _ _)))
  obtain ⟨w₂, hag, hG⟩ :=
    (G.complete (n + 4) (n + 2) (n + 3) (Nat.succ_pos _) (by vomega) (by vomega)).2.2
      (merkleStepWitness w n idx sib cur) ((hlow Var.ONE hn).trans h1)
  have hi : w₂ idx = w idx := (hag idx (by vomega)).trans (hlow idx hidx)
  have hs : w₂ sib = w sib := (hag sib (by vomega)).trans (hlow sib hsib)
  have hc : w₂ cur = w cur := (hag cur (by vomega)).trans (hlow cur hcur)
  have h0 : w₂ n = w idx * (w sib - w cur) := (hag n (by vomega)).trans e0
  have h1' : w₂ (n + 1) = w idx * (w cur - w sib) := (hag (n + 1) (by vomega)).trans e1
  have h2 : w₂ (n + 2) = w idx * (w sib - w cur) + w cur := (hag (n + 2) (by vomega)).trans e2
  have h3 : w₂ (n + 3) = w idx * (w cur - w sib) + w sib := (hag (n + 3) (by vomega)).trans e3
  refine ⟨w₂, fun v hv => (hag v (by vomega)).trans (hlow v hv), ?_, h2, h3, ?_⟩
  · rw [merkleStepSpec_sat_iff, hi, hs, hc, h0, h1', h2, h3]
    exact ⟨hb₁, hb₂, rfl, rfl, rfl, rfl, hG⟩
  · show w₂ (G.out (n + 4) (n + 2) (n + 3)) = _
    rw [G.sound w₂ _ _ _ hG, h2, h3]

/-- Completeness of one level for a boolean index. -/
theorem merkleStep_complete (G : HashGadget F H) (enforce₂ : Bool) (n idx sib cur : Var)
    (w : Witness F) (h1 : w Var.ONE = 1) (hn : 0 < n) (hidx : idx < n) (hsib : sib < n)
    (hcur : cur < n) (hb : IsBool (w idx)) :
    ∃ w' : Witness F, (∀ v, v < n → w' v = w v) ∧
      Satisfies w' (merkleStepSpec G true enforce₂ n idx sib cur) ∧
      w' (merkleStepOut G n) =
        (if w idx = 1 then H (w sib) (w cur) else H (w cur) (w sib)) := by
  obtain ⟨w', hag, hsat, _, _, _⟩ :=
    merkleStep_extend G true enforce₂ n idx sib cur w h1 hn hidx hsib hcur
      (fun _ => hb) (fun _ => hb)
  refine ⟨w', hag, hsat, ?_⟩
  rw [(merkleStep_sound_unique G enforce₂ n idx sib cur w' hsat).2, hag idx hidx,
    hag sib hsib, hag cur hcur]

/-- The levels of the path, as `(sibling, index)` wire pairs. -/
def merkleChainSys (G : HashGadget F H) (enforce₂ : Bool) :
    Var → Var → List (Var × Var) → System F
  | _, _, [] => []
  | n, cur, (sib, idx) :: rest =>
    merkleStepSpec G true enforce₂ n idx sib cur ++
      merkleChainSys G enforce₂ (merkleStepNext G n) (merkleStepOut G n) rest

/-- The wire holding the recomputed root. -/
def merkleChainOut (G : HashGadget F H) : Var → Var → List (Var × Var) → Var
  | _, cur, [] => cur
  | n, _, _ :: rest => merkleChainOut G (merkleStepNext G n) (merkleStepOut G n) rest

/-- `emit_merkle_verify`: walk up the tree (`path.iter().zip(indices.iter())`), then
`AssertEq(current, root)`. -/
def merkleVerifySpec (G : HashGadget F H) (enforce₂ : Bool) (n root leaf : Var)
    (path indices : List Var) : System F :=
  merkleChainSys G enforce₂ n leaf (path.zip indices) ++
    [Constraint.eq (LC.fromVar (merkleChainOut G n leaf (path.zip indices)))
      (LC.fromVar root)]

theorem merkleChain_sound (G : HashGadget F H) (enforce₂ : Bool) (w : Witness F)
    (steps : List (Var × Var)) :
    ∀ n cur : Var, Satisfies w (merkleChainSys G enforce₂ n cur steps) →
      (∀ p ∈ steps, IsBool (w p.2)) ∧
      w (merkleChainOut G n cur steps) =
        merkleRootNative H (w cur)
          (steps.map (Prod.map w (fun v => decide (w v = 1)))) := by
  induction steps with
  | nil =>
    intro n cur _
    exact ⟨fun _ h => (by cases h), rfl⟩
  | cons p rest ih =>
    obtain ⟨sib, idx⟩ := p
    intro n cur hsat
    obtain ⟨hstep, hrest⟩ := (sat_append w (merkleStepSpec G true enforce₂ n idx sib cur)
      (merkleChainSys G enforce₂ (merkleStepNext G n) (merkleStepOut G n) rest)).mp hsat
    obtain ⟨hb, hout⟩ := merkleStep_sound_unique G enforce₂ n idx sib cur w hstep
    obtain ⟨hbs, hroot⟩ := ih _ _ hrest
    refine ⟨fun q hq => ?_, ?_⟩
    · rcases List.mem_cons.mp hq with e | e
      · rw [e]
        exact hb
      · exact hbs q e
    · show w (merkleChainOut G (merkleStepNext G n) (merkleStepOut G n) rest) =
        merkleRootNative H (w cur)
          ((w sib, decide (w idx = 1)) ::
            rest.map (Prod.map w (fun v => decide (w v = 1))))
      rw [hroot, hout]
      by_cases h : w idx = 1
      · rw [ite_eq_left h, decide_eq_true h]
        rfl
      · rw [ite_eq_right h, decide_eq_false h]
        rfl

/-- Soundness and uniqueness of `MerkleVerify`: every index wire is boolean and the root
wire carries the Merkle root recomputed from the leaf, the path and the index bits. -/
theorem merkleVerify_sound_unique (G : HashGadget F H) (enforce₂ : Bool) (n root leaf : Var)
    (path indices : List Var) (w : Witness F) (hlen : path.length = indices.length)
    (hsat : Satisfies w (merkleVerifySpec G enforce₂ n root leaf path indices)) :
    (∀ idx ∈ indices, w idx = 0 ∨ w idx = 1) ∧
    w root = merkleRootNative H (w leaf)
      (List.zip (path.map w) (indices.map (fun v => decide (w v = 1)))) := by
  unfold merkleVerifySpec at hsat
  obtain ⟨hchain, hfin⟩ := (sat_append _ _ _).mp hsat
  obtain ⟨hbs, hroot⟩ := merkleChain_sound G enforce₂ w (path.zip indices) n leaf hchain
  have heq : w (merkleChainOut G n leaf (path.zip indices)) = w root := by
    have hc := ((sat_cons _ _ _).mp hfin).1
    rwa [satisfiesConstraint_eq_iff w _ _ hchain.1, evalLC_fromVar, evalLC_fromVar] at hc
  refine ⟨fun idx hidx => ?_, ?_⟩
  · obtain ⟨s, hs⟩ := exists_mem_zip_of_mem_right path indices hlen idx hidx
    exact hbs (s, idx) hs
  · rw [List.zip_map, ← heq, hroot]

theorem merkleChain_complete (G : HashGadget F H) (enforce₂ : Bool)
    (steps : List (Var × Var)) :
    ∀ (n cur : Var) (w : Witness F), w Var.ONE = 1 → 0 < n → cur < n →
      (∀ p ∈ steps, p.1 < n ∧ p.2 < n ∧ IsBool (w p.2)) →
      ∃ w' : Witness F, (∀ v, v < n → w' v = w v) ∧
        Satisfies w' (merkleChainSys G enforce₂ n cur steps) := by
  induction steps with
  | nil =>
    intro n cur w h1 _ _ _
    exact ⟨w, fun _ _ => rfl, (sat_nil w).mpr h1⟩
  | cons p rest ih =>
    obtain ⟨sib, idx⟩ := p
    intro n cur w h1 hn hcur hsteps
    obtain ⟨hsib, hidx, hb⟩ := hsteps (sib, idx) List.mem_cons_self
    obtain ⟨w₁, hag₁, hs₁, _⟩ :=
      merkleStep_complete G enforce₂ n idx sib cur w h1 hn hidx hsib hcur hb
    have hge := merkleStepNext_ge G n
    have hm : 0 < merkleStepNext G n := Nat.lt_of_lt_of_le (Nat.succ_pos _) hge
    obtain ⟨w₂, hag₂, hs₂⟩ := ih (merkleStepNext G n) (merkleStepOut G n) w₁
      ((hag₁ Var.ONE hn).trans h1) hm (G.out_lt _ _ _)
      (fun q hq => by
        obtain ⟨hq₁, hq₂, hqb⟩ := hsteps q (List.mem_cons_of_mem _ hq)
        refine ⟨by vomega, by vomega, ?_⟩
        rw [hag₁ q.2 hq₂]
        exact hqb)
    refine ⟨w₂, fun v hv => (hag₂ v (by vomega)).trans (hag₁ v hv), ?_⟩
    exact (sat_append w₂ (merkleStepSpec G true enforce₂ n idx sib cur)
      (merkleChainSys G enforce₂ (merkleStepNext G n) (merkleStepOut G n) rest)).mpr
      ⟨sat_congr_below hm (merkleStepSpec_below G true enforce₂ n idx sib cur hidx hsib hcur)
        hag₂ hs₁, hs₂⟩

/-- Completeness of `MerkleVerify`: for a valid opening (boolean index values, root equal to
the recomputed root) and fresh internal wires, a satisfying witness exists. -/
theorem merkleVerify_complete (G : HashGadget F H) (enforce₂ : Bool) (n root leaf : Var)
    (path indices : List Var) (w : Witness F) (h1 : w Var.ONE = 1) (hn : 0 < n)
    (hroot : root < n) (hleaf : leaf < n) (hpath : ∀ v ∈ path, v < n)
    (hidx : ∀ v ∈ indices, v < n ∧ IsBool (w v))
    (hopen : w root = merkleRootNative H (w leaf)
      (List.zip (path.map w) (indices.map (fun v => decide (w v = 1))))) :
    ∃ w' : Witness F, (∀ v, v < n → w' v = w v) ∧
      Satisfies w' (merkleVerifySpec G enforce₂ n root leaf path indices) := by
  have hsteps : ∀ p ∈ path.zip indices, p.1 < n ∧ p.2 < n ∧ IsBool (w p.2) := by
    rintro ⟨s, i⟩ hp
    obtain ⟨hs, hi⟩ := List.of_mem_zip hp
    exact ⟨hpath s hs, hidx i hi⟩
  obtain ⟨w', hag, hsat⟩ :=
    merkleChain_complete G enforce₂ (path.zip indices) n leaf w h1 hn hleaf hsteps
  refine ⟨w', hag, ?_⟩
  obtain ⟨_, hout⟩ := merkleChain_sound G enforce₂ w' (path.zip indices) n leaf hsat
  have hmap : (path.zip indices).map (Prod.map w' (fun v => decide (w' v = 1))) =
      (path.zip indices).map (Prod.map w (fun v => decide (w v = 1))) := by
    apply List.map_congr_left
    rintro ⟨s, i⟩ hp
    obtain ⟨hs, hi, _⟩ := hsteps (s, i) hp
    show (w' s, decide (w' i = 1)) = (w s, decide (w i = 1))
    rw [hag s hs, hag i hi]
  unfold merkleVerifySpec
  refine (sat_append _ _ _).mpr ⟨hsat, (sat_cons _ _ _).mpr ⟨?_, (sat_nil _).mpr hsat.1⟩⟩
  rw [satisfiesConstraint_eq_iff w' _ _ hsat.1, evalLC_fromVar, evalLC_fromVar, hout, hmap,
    hag leaf hleaf, hag root hroot, hopen, List.zip_map]

/-- `MerkleVerify` instantiated with the Poseidon 2-to-1 hash circuit. -/
theorem merkleVerify_poseidon_sound_unique (params : PoseidonParams F) (ht : 0 < params.t)
    (enforce₂ : Bool) (n root leaf : Var) (path indices : List Var) (w : Witness F)
    (hlen : path.length = indices.length)
    (hsat : Satisfies w
      (merkleVerifySpec (poseidonHashGadget params ht) enforce₂ n root leaf path indices)) :
    (∀ idx ∈ indices, w idx = 0 ∨ w idx = 1) ∧
    w root = merkleRootNative (poseidonHashNative params) (w leaf)
      (List.zip (path.map w) (indices.map (fun v => decide (w v = 1)))) :=
  merkleVerify_sound_unique (poseidonHashGadget params ht) enforce₂ n root leaf path indices
    w hlen hsat

/-- Why the conditional swap must enforce `idx ∈ {0, 1}`: with both boolean checks omitted
(`left = idx·(sib − cur) + cur`, `right = idx·(cur − sib) + sib`), over `Fp p` with `p > 3`
the assignment `cur = 0`, `sib = 1`, `idx = 2` satisfies the level and makes the hash gadget
absorb the fabricated pair `(2, −1)`, which is neither `(cur, sib)` nor `(sib, cur)`.
Wires: `idx = 1`, `sib = 2`, `cur = 3`, allocation counter `4` (so `left = 6`, `right = 7`). -/
theorem merkleVerify_nonbool_index_forgeable_counterexample (p : Nat) [FactPrime p]
    (hp : 3 < p) {H : Fp p → Fp p → Fp p} (G : HashGadget (Fp p) H) :
    ∃ w : Witness (Fp p), Satisfies w (merkleStepSpec G false false 4 1 2 3) ∧
      w 1 = Fp.ofNat p 2 ∧ w 2 = 1 ∧ w 3 = 0 ∧
      w 6 = Fp.ofNat p 2 ∧ w 7 = -1 ∧
      w (merkleStepOut G 4) = H (Fp.ofNat p 2) (-1) ∧
      (w 6, w 7) ≠ (w 3, w 2) ∧ (w 6, w 7) ≠ (w 2, w 3) := by
  let w₀ : Witness (Fp p) := fun v =>
    if v = 0 then 1 else if v = 1 then Fp.ofNat p 2 else if v = 2 then 1 else 0
  have n10 : ¬ ((1 : Var) = 0) := by decide
  have n20 : ¬ ((2 : Var) = 0) := by decide
  have n21 : ¬ ((2 : Var) = 1) := by decide
  have n30 : ¬ ((3 : Var) = 0) := by decide
  have n31 : ¬ ((3 : Var) = 1) := by decide
  have n32 : ¬ ((3 : Var) = 2) := by decide
  have v0 : w₀ Var.ONE = 1 := ite_eq_left rfl
  have v1 : w₀ 1 = Fp.ofNat p 2 := (ite_eq_right n10).trans (ite_eq_left rfl)
  have v2 : w₀ 2 = 1 := (ite_eq_right n20).trans ((ite_eq_right n21).trans (ite_eq_left rfl))
  have v3 : w₀ 3 = 0 := (ite_eq_right n30).trans ((ite_eq_right n31).trans (ite_eq_right n32))
  have htwo : Fp.ofNat p 2 = (1 : Fp p) + 1 := by
    rw [show (2 : Nat) = 1 + 1 from rfl, Fp.ofNat_add, Fp.ofNat_one]
  have h20 : Fp.ofNat p 2 ≠ (0 : Fp p) := fun h => by
    have := Fp.ofNat_inj_of_lt (by vomega) (by vomega) (h.trans Fp.ofNat_zero.symm)
    vomega
  have h21 : Fp.ofNat p 2 ≠ (1 : Fp p) := fun h => by
    have := Fp.ofNat_inj_of_lt (by vomega) (by vomega) (h.trans Fp.ofNat_one.symm)
    vomega
  obtain ⟨w, hag, hsat, h6, h7, hout⟩ :=
    merkleStep_extend G false false 4 1 2 3 w₀ v0 (by decide) (by decide) (by decide)
      (by decide) (fun h => absurd h Bool.false_ne_true) (fun h => absurd h Bool.false_ne_true)
  rw [v1, v2, v3] at h6 h7 hout
  have el : Fp.ofNat p 2 * ((1 : Fp p) - 0) + 0 = Fp.ofNat p 2 := by grind
  have er : Fp.ofNat p 2 * ((0 : Fp p) - 1) + 1 = -1 := by
    rw [htwo]
    grind
  rw [el] at h6
  rw [er] at h7
  rw [el, er] at hout
  have w1 : w 1 = Fp.ofNat p 2 := (hag 1 (by decide)).trans v1
  have w2 : w 2 = 1 := (hag 2 (by decide)).trans v2
  have w3 : w 3 = 0 := (hag 3 (by decide)).trans v3
  refine ⟨w, hsat, w1, w2, w3, h6, h7, hout, fun h => ?_, fun h => ?_⟩
  · have e : w 6 = w 3 := congrArg Prod.fst h
    exact h20 (h6.symm.trans (e.trans w3))
  · have e : w 6 = w 2 := congrArg Prod.fst h
    exact h21 (h6.symm.trans (e.trans w2))

end Achronyme.Gadgets
