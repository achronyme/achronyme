import Achronyme.Field.PrimeField
import Achronyme.Field.Fp
import Achronyme.Field.GrindRing
import Achronyme.R1CS.Core
import Achronyme.R1CS.Substitution
import Achronyme.R1CS.Compact
import Achronyme.Optimize.Pipeline
import Achronyme.Gadgets.Bits
import Achronyme.Gadgets.Compare
import Achronyme.Gadgets.Mux
import Achronyme.Gadgets.Plonkish
import Achronyme.Soundness.PreReleaseAudit

/-!
  Pre-release 0.2.0 soundness audit: formal counterexamples and soundness theorems.

  Covers every soundness finding fixed across Pass 1 (PRs #120, #123–#127) and Pass 2
  (PRs #128–#129). Each section pairs a *negative* result (a machine-checked counterexample
  witnessing the actual pre-fix unsound behaviour) with a *positive* result (proving the
  repaired invariant is sound).

  Sections proved directly on Achronyme's existing Lean models:
  1.  H3   — `EliminatedLinearLog`, checked fixup & `compactReferenced` (`R1CS`, `Compact`, `SubMap`)
  2.  M3   — Circom `<--` signed comparison shift & `0 - |v|` round-trip (`Field.Fp p`, BN254/BLS12-381/Goldilocks)
  7.  M1a  — Constant comparison folding range-bound enforcement (`Gadgets.isLtUnboundedConstraints`)
  8.  M2   — Indexed write on `mut` arrays: R1CS over-constraint vs. fresh-wire rebind (`R1CS.System`)
  9.  #120 — Conditional `if`/`mut` Mux merge (`Gadgets.muxGadget`, `mux_sound`, `mux_complete`) & #123 `for` trailing expr
  13. L-A2 — Right-shift `s ≥ w` missing `RangeCheck` (`Gadgets.rangeCheckConstraints`) & `MODULUS_BIT_SIZE` skip
  16. M-B1 — Plonkish wide range checks `bits > 16` via `enforceNRange` (`Gadgets.Plonkish`)

  Sections formalizing the exact compiler/frontend invariants from Rust:
  3.  C1 & H-A1 — Circom `var` loop carry, AST `writeSet` (`VarDecl` inclusion), & dynamic loop schedule
  4.  MiMCSponge / CompConstant — Stale constant-cache eviction across dynamic writes
  5.  H1   — Direct-only `return` scoping with dead-tail truncation vs. dropped nested returns
  6.  H2   — Closure lexical scoping & live `mut` captures keyed by `BindingId`
  10. C-A1 / C-A2 — Signal shape `declaredLen = bodyLen` / branch conflict & multi-dim stride injectivity
  11. C-A3 / H-B1 — Flat-name injectivity under `FlatNameRegistry` (scalars, 1D/segmented arrays)
  12. M-A1 — Bounded iterative `decompose_sum` visit/term cap (`max(4 * MODULUS_BIT_SIZE, 1024)`)
  14. C-B1 — Content-handle `circuit_ir_handle` dispatch, `ensureConstant`, local shadowing, & module prefix fallback
  15. H-B2 — Grain LFSR S-box nibble (`0000`) & exact `field_size`-bit MSB-first packing vs. left-aligned pad bug

  Note on scope: `M1(b)` (branch-guarded dynamic `if` with side-effectful assertions) is
  deferred to the P1 backlog and is not claimed as fixed here.
-/

namespace Achronyme.Soundness.Audit020

open Achronyme.Field Achronyme.R1CS Achronyme.Optimize Achronyme.Gadgets Achronyme.Soundness

/-! ## 1. H3 — `EliminatedLinearLog`, checked witness fixup, and `compactReferenced` (PR #125) -/

section H3EliminatedLinearLog

variable {F : Type} [PrimeField F]

/-- Linear equality constraint `1 * (v₁ - v₂) = 0`. -/
def eqConstraint (v₁ v₂ : Var) : Constraint F :=
  ⟨[(Var.ONE, 1)], [(v₁, 1), (v₂, -1)], []⟩

/-- Two-constraint system: wire `1` is boolean and `w 2 = w 1`. -/
def h3OrigSystem : System F :=
  [boolConstraint (F := F) 1, eqConstraint 1 2]

/-- Surviving system after linear elimination substitutes wire `2 ↦ LC.fromVar 1`. -/
def h3SurvivingSystem : System F :=
  [boolConstraint (F := F) 1]

/-- Substitution map eliminating wire `2` in favour of wire `1`. -/
def h3SubMap : SubMap F :=
  [(2, LC.fromVar 1)]

/-- Prover witness `w 0 = 1, w 1 = 1, w 2 = 2` (violating `w 1 = w 2`). -/
def h3BadWitness : Witness F :=
  fun v => if v = 0 then 1 else if v = 1 then 1 else if v = 2 then 1 + 1 else 0

theorem eqConstraint_satisfies_iff (v₁ v₂ : Var) (w : Witness F) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (eqConstraint (F := F) v₁ v₂) ↔ w v₁ = w v₂ := by
  show evalLC w [(Var.ONE, 1)] * evalLC w [(v₁, 1), (v₂, -1)] = evalLC w [] ↔ w v₁ = w v₂
  simp only [evalLC_cons, evalLC_nil]
  rw [h1]
  constructor <;> intro h <;> grind

/-- **Unchecked substitution fixup masks a constraint violation (H3).**
The bad witness `w = (1, 1, 2)` violates `h3OrigSystem`, yet blindly overwriting eliminated
wires via `reconstructOnePass h3SubMap w` silently repairs `w 2` to `1` so the reconstructed
witness satisfies both `h3SurvivingSystem` and `h3OrigSystem`. -/
theorem unchecked_fixup_masks_violation :
    ¬ Satisfies (h3BadWitness (F := F)) (h3OrigSystem (F := F)) ∧
    Satisfies (h3BadWitness (F := F)) (h3SurvivingSystem (F := F)) ∧
    ¬ SubMap.SatisfiesSub (h3BadWitness (F := F)) (h3SubMap (F := F)) ∧
    Satisfies (reconstructOnePass (h3SubMap (F := F)) (h3BadWitness (F := F)))
      (h3SurvivingSystem (F := F)) ∧
    Satisfies (reconstructOnePass (h3SubMap (F := F)) (h3BadWitness (F := F)))
      (h3OrigSystem (F := F)) := by
  have h0 : (h3BadWitness (F := F)) Var.ONE = 1 := rfl
  have h1 : (h3BadWitness (F := F)) 1 = 1 := rfl
  have h2 : (h3BadWitness (F := F)) 2 = 1 + 1 := rfl
  have hne : (h3BadWitness (F := F)) 1 ≠ (h3BadWitness (F := F)) 2 := by
    rw [h1, h2]
    intro h
    exact PrimeField.zero_ne_one (F := F) (by grind)
  have hboolBad : Satisfies (h3BadWitness (F := F)) (h3SurvivingSystem (F := F)) :=
    (boolSystem_satisfies_iff _).mpr ⟨h0, Or.inr h1⟩
  have hnotOrig : ¬ Satisfies (h3BadWitness (F := F)) (h3OrigSystem (F := F)) := by
    intro hs
    have heq := (eqConstraint_satisfies_iff 1 2 _ h0).mp
      (hs.2 (eqConstraint 1 2) (by simp [h3OrigSystem]))
    exact hne heq
  have hnotSub : ¬ SubMap.SatisfiesSub (h3BadWitness (F := F)) (h3SubMap (F := F)) := by
    intro hs
    have h := hs 2 (LC.fromVar 1) (by simp [h3SubMap, SubMap.lookup])
    rw [evalLC_fromVar] at h
    exact hne h.symm
  have hrec0 : reconstructOnePass (h3SubMap (F := F)) h3BadWitness Var.ONE = 1 := by
    rw [reconstructOnePass_of_none _ (by simp [h3SubMap, SubMap.lookup, Var.ONE])]; exact h0
  have hrec1 : reconstructOnePass (h3SubMap (F := F)) h3BadWitness 1 = 1 := by
    rw [reconstructOnePass_of_none _ (by simp [h3SubMap, SubMap.lookup])]; exact h1
  have hrec2 : reconstructOnePass (h3SubMap (F := F)) h3BadWitness 2 = 1 := by
    rw [reconstructOnePass_of_some _
      (show SubMap.lookup (h3SubMap (F := F)) 2 = some (LC.fromVar 1) by
        simp [h3SubMap, SubMap.lookup]), evalLC_fromVar]
    exact h1
  have hrecSurv : Satisfies (reconstructOnePass (h3SubMap (F := F)) h3BadWitness)
      (h3SurvivingSystem (F := F)) :=
    (boolSystem_satisfies_iff _).mpr ⟨hrec0, Or.inr hrec1⟩
  have hrecOrig : Satisfies (reconstructOnePass (h3SubMap (F := F)) h3BadWitness)
      (h3OrigSystem (F := F)) := by
    refine ⟨hrec0, fun c hc => ?_⟩
    simp only [h3OrigSystem, List.mem_cons, List.not_mem_nil, or_false] at hc
    rcases hc with rfl | rfl
    · exact hrecSurv.2 _ List.mem_cons_self
    · exact (eqConstraint_satisfies_iff 1 2 _ hrec0).mpr (hrec1.trans hrec2.symm)
  exact ⟨hnotOrig, hboolBad, hnotSub, hrecSurv, hrecOrig⟩

/-- **Single-round checked fixup is sound.** Checking `SatisfiesSub w subs` BEFORE compaction
or fixup accepts `w` iff `w` satisfies `orig`, and leaves `w` unchanged under reconstruction. -/
theorem checked_eliminated_log_sound (orig surviving : System F) (subs : SubMap F)
    (hcoupled : ∀ w : Witness F,
      Satisfies w orig ↔ Satisfies w surviving ∧ SubMap.SatisfiesSub w subs)
    (w : Witness F) :
    (Satisfies w surviving ∧ SubMap.SatisfiesSub w subs ↔ Satisfies w orig) ∧
    (SubMap.SatisfiesSub w subs → reconstructOnePass subs w = w) :=
  ⟨(hcoupled w).symm, fun hsub => reconstructOnePass_eq_self hsub⟩

/-- A chain of O1 linear-elimination rounds recording each round's eliminated `SubMap`
into an `EliminatedLinearLog` (`constraints/src/r1cs_optimize/eliminated_log.rs`). -/
inductive EliminationLogChain : System F → System F → List (SubMap F) → Prop where
  | nil (sys : System F) : EliminationLogChain sys sys []
  | cons {s₁ s₂ s₃ : System F} {sub : SubMap F} {rest : List (SubMap F)}
      (hstep : ∀ w : Witness F, Satisfies w s₁ ↔ Satisfies w s₂ ∧ SubMap.SatisfiesSub w sub)
      (hrest : EliminationLogChain s₂ s₃ rest) :
      EliminationLogChain s₁ s₃ (sub :: rest)

/-- **Multi-round `EliminatedLinearLog::verify` soundness.** -/
theorem multi_round_eliminated_log_sound {orig final : System F} {log : List (SubMap F)}
    (hchain : EliminationLogChain orig final log) (w : Witness F) :
    Satisfies w orig ↔ Satisfies w final ∧ ∀ sub ∈ log, SubMap.SatisfiesSub w sub := by
  induction hchain with
  | nil sys =>
    constructor
    · intro hs; exact ⟨hs, fun _ hm => nomatch hm⟩
    · exact fun h => h.1
  | cons hstep _ ih =>
    rw [hstep w, ih]
    constructor
    · rintro ⟨⟨hf, hrest⟩, hsub⟩
      refine ⟨hf, fun s hs => ?_⟩
      rcases List.mem_cons.mp hs with rfl | hmem
      · exact hsub
      · exact hrest s hmem
    · rintro ⟨hf, hall⟩
      exact ⟨⟨hf, fun s hs => hall s (List.mem_cons_of_mem _ hs)⟩, hall _ List.mem_cons_self⟩

/-- **Multi-round `EliminatedLinearLog::verify` + real `compactReferenced` soundness
(`zkc/src/r1cs_witness.rs:335-348`).**
Uses the actual `compactReferenced numVars numPub final` (which drops unreferenced eliminated
wires and is NOT globally injective) via `compactReferenced_satisfies_iff`: verifying every
recorded round's equations on the full-width witness `w` and verifying the compacted system
on `gather.iter().map(|&old| w[old])` is equivalent to `Satisfies w orig`. -/
theorem multi_round_eliminated_log_and_compactReferenced_sound
    {numVars numPub : Nat} {orig final : System F} {log : List (SubMap F)}
    (hchain : EliminationLogChain orig final log)
    (hb : AllVarsBelow numVars final) (hp : numPub < numVars)
    (w : Witness F) :
    Satisfies w orig ↔
      Satisfies (fun n => w (gatherFn (compactReferenced numVars numPub final).2 n))
        (compactReferenced numVars numPub final).1 ∧
      ∀ sub ∈ log, SubMap.SatisfiesSub w sub := by
  rw [multi_round_eliminated_log_sound hchain w, compactReferenced_satisfies_iff hb hp w]

end H3EliminatedLinearLog

/-! ## 2. M3 — Circom signed `<--` comparison shift and `0 - |v|` round-trip (PR #127) -/

section M3CircomSignedCompare

/-- Circom's signed interpretation of a prime-field element `x ∈ Fp p` (for odd prime `p`):
elements in `[0, (p - 1) / 2]` are non-negative; elements in `[(p + 1) / 2, p - 1]`
represent `x - p < 0`. -/
def circomSignedInt (p : Nat) (x : Fp p) : Int :=
  if x.val ≤ (p - 1) / 2 then (x.val : Int) else (x.val : Int) - (p : Int)

/-- **Unsigned comparison is unsound for Circom signed `<--` comparisons.**
In every odd prime field `Fp p` (`p > 2`), `-1` has canonical residue `p - 1 > 0`, so
unsigned `<` reports `0 < -1` even though Circom's signed order has `-1 < 0`. -/
theorem unsigned_cmp_wrong_for_negative_field_elem (p : Nat) [FactPrime p] (hp : 2 < p)
    (hodd : p % 2 = 1) :
    ((0 : Fp p).val < (-1 : Fp p).val) ∧
    circomSignedInt p (-1 : Fp p) = -1 ∧
    circomSignedInt p (0 : Fp p) = 0 ∧
    circomSignedInt p (-1 : Fp p) < circomSignedInt p (0 : Fp p) := by
  have hneg : ((-1 : Fp p)).val = p - 1 := by
    rw [Fp.val_neg, Fp.val_one]
    exact Nat.mod_eq_of_lt (by omega)
  have hnotle : ¬ p - 1 ≤ (p - 1) / 2 := by omega
  have hsneg : circomSignedInt p (-1 : Fp p) = -1 := by
    unfold circomSignedInt
    rw [hneg, ite_eq_right hnotle]
    omega
  have hs0 : circomSignedInt p (0 : Fp p) = 0 := by
    unfold circomSignedInt
    simp [Fp.val_zero]
  refine ⟨by rw [Fp.val_zero, hneg]; omega, hsneg, hs0, by omega⟩

theorem shift_by_half_eq_signed_add_half (p : Nat) [FactPrime p] (hodd : p % 2 = 1) (x : Fp p) :
    (((x + Fp.ofNat p ((p - 1) / 2)).val : Int)) =
      circomSignedInt p x + (((p - 1) / 2 : Nat) : Int) := by
  have hp : 1 < p := FactPrime.one_lt p
  have hx : x.val < p := x.isLt
  have hhalf_lt : (p - 1) / 2 < p := by omega
  have hhalf_val : (Fp.ofNat p ((p - 1) / 2)).val = (p - 1) / 2 :=
    Fp.val_ofNat_of_lt hhalf_lt
  rw [Fp.val_add, hhalf_val]
  unfold circomSignedInt
  by_cases h : x.val ≤ (p - 1) / 2
  · rw [ite_eq_left h, Nat.mod_eq_of_lt (by omega)]
    omega
  · rw [ite_eq_right h]
    have hsub : x.val + (p - 1) / 2 - p < p := by omega
    have hmod : (x.val + (p - 1) / 2) % p = x.val + (p - 1) / 2 - p :=
      calc (x.val + (p - 1) / 2) % p
          = ((x.val + (p - 1) / 2 - p) + p) % p := by congr 1; omega
        _ = (x.val + (p - 1) / 2 - p) % p := Nat.add_mod_right _ _
        _ = x.val + (p - 1) / 2 - p := Nat.mod_eq_of_lt hsub
    rw [hmod]
    omega

/-- **Signed comparison shift theorem over `Fp p` (M3).** -/
theorem circom_signed_cmp_shift_iff (p : Nat) [FactPrime p] (hodd : p % 2 = 1) (a b : Fp p) :
    (circomSignedInt p a < circomSignedInt p b ↔
      (a + Fp.ofNat p ((p - 1) / 2)).val < (b + Fp.ofNat p ((p - 1) / 2)).val) ∧
    (circomSignedInt p a ≤ circomSignedInt p b ↔
      (a + Fp.ofNat p ((p - 1) / 2)).val ≤ (b + Fp.ofNat p ((p - 1) / 2)).val) := by
  have ha := shift_by_half_eq_signed_add_half p hodd a
  have hb := shift_by_half_eq_signed_add_half p hodd b
  constructor <;> constructor <;> intro h <;> omega

/-- Concrete `Nat`-level shift theorem requiring only `1 < p ∧ p % 2 = 1` (no primality
typeclass needed), so BN254, BLS12-381, and Goldilocks instantiate unconditionally. -/
def circomSignedNat (p a : Nat) : Int :=
  if a ≤ (p - 1) / 2 then (a : Int) else (a : Int) - (p : Int)

theorem circom_signed_cmp_shift_nat (p : Nat) (hp : 1 < p) (hodd : p % 2 = 1)
    (a b : Nat) (ha : a < p) (hb : b < p) :
    (circomSignedNat p a < circomSignedNat p b ↔
      (a + (p - 1) / 2) % p < (b + (p - 1) / 2) % p) ∧
    (circomSignedNat p a ≤ circomSignedNat p b ↔
      (a + (p - 1) / 2) % p ≤ (b + (p - 1) / 2) % p) := by
  have hshift : ∀ x, x < p →
      (((x + (p - 1) / 2) % p : Nat) : Int) = circomSignedNat p x + (((p - 1) / 2 : Nat) : Int) := by
    intro x hx
    unfold circomSignedNat
    by_cases h : x ≤ (p - 1) / 2
    · rw [ite_eq_left h, Nat.mod_eq_of_lt (by omega)]
      omega
    · rw [ite_eq_right h]
      have hsub : x + (p - 1) / 2 - p < p := by omega
      have hmod : (x + (p - 1) / 2) % p = x + (p - 1) / 2 - p :=
        calc (x + (p - 1) / 2) % p
            = ((x + (p - 1) / 2 - p) + p) % p := by congr 1; omega
          _ = (x + (p - 1) / 2 - p) % p := Nat.add_mod_right _ _
          _ = x + (p - 1) / 2 - p := Nat.mod_eq_of_lt hsub
      rw [hmod]
      omega
  have ha' := hshift a ha
  have hb' := hshift b hb
  constructor <;> constructor <;> intro h <;> omega

theorem bn254_odd : pBN254 % 2 = 1 := by decide
theorem bls381_odd : pBLS381 % 2 = 1 := by decide
theorem goldilocks_odd : pGoldilocks % 2 = 1 := by decide

theorem circom_signed_cmp_shift_bn254 (a b : Nat) (ha : a < pBN254) (hb : b < pBN254) :
    circomSignedNat pBN254 a < circomSignedNat pBN254 b ↔
      (a + (pBN254 - 1) / 2) % pBN254 < (b + (pBN254 - 1) / 2) % pBN254 :=
  (circom_signed_cmp_shift_nat pBN254 (by decide) bn254_odd a b ha hb).1

theorem circom_signed_cmp_shift_bls381 (a b : Nat) (ha : a < pBLS381) (hb : b < pBLS381) :
    circomSignedNat pBLS381 a < circomSignedNat pBLS381 b ↔
      (a + (pBLS381 - 1) / 2) % pBLS381 < (b + (pBLS381 - 1) / 2) % pBLS381 :=
  (circom_signed_cmp_shift_nat pBLS381 (by decide) bls381_odd a b ha hb).1

theorem circom_signed_cmp_shift_goldilocks (a b : Nat) (ha : a < pGoldilocks) (hb : b < pGoldilocks) :
    circomSignedNat pGoldilocks a < circomSignedNat pGoldilocks b ↔
      (a + (pGoldilocks - 1) / 2) % pGoldilocks < (b + (pGoldilocks - 1) / 2) % pGoldilocks :=
  (circom_signed_cmp_shift_nat pGoldilocks (by decide) goldilocks_odd a b ha hb).1

/-- **Negative-magnitude `0 - |v|` round-trip and `x.val > (-x).val` equivalence (M3).**
Matches `circom/src/witness/eval.rs` and `limbs::signed_cmp`: for every negative signed
element `v` (`(p - 1) / 2 < v.val < p`), its magnitude `m = (-circomSignedInt p v).toNat`
lies in `[1, (p - 1) / 2]`, satisfies `0 - Fp.ofNat p m = v`, and `v.val > (-v).val`. -/
theorem circom_signed_neg_roundtrip (p : Nat) [FactPrime p] (hodd : p % 2 = 1) (v : Fp p)
    (hneg : (p - 1) / 2 < v.val) :
    let m := (-circomSignedInt p v).toNat
    0 < m ∧ m ≤ (p - 1) / 2 ∧
    (0 : Fp p) - Fp.ofNat p m = v ∧
    (-v).val < v.val := by
  have hp : 1 < p := FactPrime.one_lt p
  have hv : v.val < p := v.isLt
  have hnotle : ¬ v.val ≤ (p - 1) / 2 := by omega
  have hsi : circomSignedInt p v = (v.val : Int) - (p : Int) := by
    unfold circomSignedInt; rw [ite_eq_right hnotle]
  have hm_eq : (-circomSignedInt p v).toNat = p - v.val := by
    rw [hsi]; omega
  have hm_lt : p - v.val < p := by omega
  have hneg_val : (-v).val = p - v.val := by
    rw [Fp.val_neg]
    exact Nat.mod_eq_of_lt hm_lt
  refine ⟨by rw [hm_eq]; omega, by rw [hm_eq]; omega, ?_, by rw [hneg_val]; omega⟩
  apply Fp.ext
  rw [hm_eq, Fp.val_sub, Fp.val_zero, Fp.val_ofNat_of_lt hm_lt, Nat.zero_add]
  have hsub : p - (p - v.val) = v.val := by omega
  rw [hsub, Nat.mod_eq_of_lt hv]

end M3CircomSignedCompare

/-! ## 3. C1 (Circom `var` loop carry) & H-A1 (for-loop write-set & dynamic schedule) (PRs #124, #128) -/

section C1AndHA1LoopCarry

abbrev VarState := String → Nat

def VarState.set (s : VarState) (k : String) (v : Nat) : VarState :=
  fun x => if x = k then v else s x

/-- Minimal Circom loop-body statement AST capturing assignments, inner `var` declarations
(`Stmt::VarDecl`), conditional branches, and sequencing (`circom/src/lowering/statements/loops/`). -/
inductive LoopBodyStmt where
  | assign (x : String) (rhs : VarState → Nat)
  | varDecl (x : String) (rhs : VarState → Nat)
  | ifElse (cond : VarState → Bool) (t e : LoopBodyStmt)
  | seq (a b : LoopBodyStmt)

def evalLoopStmt : LoopBodyStmt → VarState → VarState
  | .assign x f, s => s.set x (f s)
  | .varDecl x f, s => s.set x (f s)
  | .ifElse c t e, s => if c s then evalLoopStmt t s else evalLoopStmt e s
  | .seq a b, s => evalLoopStmt b (evalLoopStmt a s)

/-- Sound write-set collector (PR #128): records BOTH `assign` AND `varDecl` targets. -/
def writeSet : LoopBodyStmt → List String
  | .assign x _ => [x]
  | .varDecl x _ => [x]
  | .ifElse _ t e => writeSet t ++ writeSet e
  | .seq a b => writeSet a ++ writeSet b

/-- Buggy write-set collector (pre-PR #128): omitted `Stmt::VarDecl` inside loop bodies. -/
def buggyWriteSet : LoopBodyStmt → List String
  | .assign x _ => [x]
  | .varDecl _ _ => []
  | .ifElse _ t e => buggyWriteSet t ++ buggyWriteSet e
  | .seq a b => buggyWriteSet a ++ buggyWriteSet b

/-- Exact sequential loop unrolling: iteration `k` executes on the state carried from `k - 1`. -/
def unrollCarry (body : LoopBodyStmt) : Nat → VarState → VarState
  | 0, s => s
  | n + 1, s => evalLoopStmt body (unrollCarry body n s)

/-- Buggy snapshot unrolling (pre-PR #124): resets carried `var`s to `s₀` each iteration. -/
def unrollFrozen (body : LoopBodyStmt) (n : Nat) (s₀ : VarState) : VarState :=
  match n with
  | 0 => s₀
  | _ + 1 => evalLoopStmt body s₀

/-- **Frozen `var` loop carry is unsound (C1).** On `for (i = 0; i < 2; i++) { acc = acc + 1; }`,
resetting `acc` to `s₀` yields `1` instead of `2`. -/
theorem frozen_var_carry_unsound :
    let body := LoopBodyStmt.assign "acc" (fun s => s "acc" + 1)
    let s₀ : VarState := fun _ => 0
    unrollCarry body 2 s₀ "acc" = 2 ∧
    unrollFrozen body 2 s₀ "acc" = 1 ∧
    unrollCarry body 2 s₀ "acc" ≠ unrollFrozen body 2 s₀ "acc" := by
  decide

/-- Single-step frame lemma for `writeSet`. -/
theorem evalLoopStmt_frame (body : LoopBodyStmt) (s : VarState) (x : String)
    (hx : x ∉ writeSet body) :
    evalLoopStmt body s x = s x := by
  induction body generalizing s with
  | assign y f =>
    simp only [writeSet, List.mem_singleton] at hx
    simp only [evalLoopStmt, VarState.set, ite_eq_right hx]
  | varDecl y f =>
    simp only [writeSet, List.mem_singleton] at hx
    simp only [evalLoopStmt, VarState.set, ite_eq_right hx]
  | ifElse c t e iht ihe =>
    simp only [writeSet, List.mem_append, not_or] at hx
    simp only [evalLoopStmt]
    cases c s
    · exact ihe s hx.2
    · exact iht s hx.1
  | seq a b iha ihb =>
    simp only [writeSet, List.mem_append, not_or] at hx
    simp only [evalLoopStmt]
    rw [ihb _ hx.2, iha _ hx.1]

/-- **Sound write-set frame theorem (C1 / H-A1):** Any variable outside `writeSet body`
(which includes both `assign` and `varDecl`) is preserved across all `n` sequential iterations. -/
theorem loop_frame_condition (body : LoopBodyStmt) (n : Nat) (s₀ : VarState) (x : String)
    (hx : x ∉ writeSet body) :
    unrollCarry body n s₀ x = s₀ x := by
  induction n with
  | zero => rfl
  | succ k ih =>
    show evalLoopStmt body (unrollCarry body k s₀) x = s₀ x
    rw [evalLoopStmt_frame body _ x hx, ih]

/-- **Omitting `Stmt::VarDecl` from `writeSet` breaks the frame condition (H-A1).**
A loop body containing `var t = 42;` has `"t" ∉ buggyWriteSet body` yet mutates `"t"` to `42`. -/
theorem buggy_write_set_misses_vardecl :
    let body := LoopBodyStmt.varDecl "t" (fun _ => 42)
    let s₀ : VarState := fun _ => 0
    "t" ∉ buggyWriteSet body ∧
    "t" ∈ writeSet body ∧
    unrollCarry body 1 s₀ "t" = 42 ∧
    unrollCarry body 1 s₀ "t" ≠ s₀ "t" := by
  decide

/-- Dynamic `for` loop execution (`for (init; cond; step) { body }`) with fuel: re-evaluates
`cond` and `step` against the live post-body state (`for_loop.rs:598-661`). -/
def execDynamicFor (cond : VarState → Bool) (body step : LoopBodyStmt) :
    Nat → VarState → Nat × VarState
  | 0, s => (0, s)
  | fuel + 1, s =>
    if cond s then
      let s' := evalLoopStmt step (evalLoopStmt body s)
      let (iters, sFinal) := execDynamicFor cond body step fuel s'
      (iters + 1, sFinal)
    else
      (0, s)

/-- **Static header-bound schedule `(bound - start)` is unsound when the body mutates `i` or
the bound `n` (H-A1).** For `n = 4; for (i = 0; i < n; i++) { n = 2; }`, the true dynamic
execution runs `2` iterations, whereas pre-PR #128's frozen schedule ran `4 - 0 = 4`. -/
theorem static_loop_schedule_unsound_on_mutated_bound :
    let s₀ : VarState := VarState.set (VarState.set (fun _ => 0) "n" 4) "i" 0
    let cond : VarState → Bool := fun s => s "i" < s "n"
    let body := LoopBodyStmt.assign "n" (fun _ => 2)
    let step := LoopBodyStmt.assign "i" (fun s => s "i" + 1)
    let staticTripCount := s₀ "n" - s₀ "i"
    (execDynamicFor cond body step 10 s₀).1 = 2 ∧
    staticTripCount = 4 ∧
    (execDynamicFor cond body step 10 s₀).1 ≠ staticTripCount := by
  decide

/-- **When neither the loop variable `i` nor the bound `n` appears in `writeSet body`, dynamic
execution executes the exact static trip count `n - i` (H-A1 soundness).** -/
theorem static_loop_schedule_sound_when_unwritten (body : LoopBodyStmt)
    (hi_clean : "i" ∉ writeSet body) (hn_clean : "n" ∉ writeSet body)
    (s : VarState) (fuel : Nat) (hfuel : s "n" - s "i" < fuel) :
    (execDynamicFor (fun st => st "i" < st "n") body
      (LoopBodyStmt.assign "i" (fun st => st "i" + 1)) fuel s).1 = s "n" - s "i" := by
  generalize hk : s "n" - s "i" = k
  induction k generalizing s fuel with
  | zero =>
    cases fuel with
    | zero => omega
    | succ f =>
      simp only [execDynamicFor]
      have hfalse : decide (s "i" < s "n") = false := decide_eq_false (by omega)
      simp [hfalse]
  | succ k' ih =>
    cases fuel with
    | zero => omega
    | succ f =>
      simp only [execDynamicFor]
      have htrue : decide (s "i" < s "n") = true := decide_eq_true (by omega)
      simp only [htrue, ↓reduceIte]
      let s1 := evalLoopStmt body s
      let s2 := evalLoopStmt (LoopBodyStmt.assign "i" (fun st => st "i" + 1)) s1
      have hs1_i : s1 "i" = s "i" := evalLoopStmt_frame body s "i" hi_clean
      have hs1_n : s1 "n" = s "n" := evalLoopStmt_frame body s "n" hn_clean
      have hs2_i : s2 "i" = s "i" + 1 := by
        show VarState.set s1 "i" (s1 "i" + 1) "i" = s "i" + 1
        simp [VarState.set, hs1_i]
      have hs2_n : s2 "n" = s "n" := by
        show VarState.set s1 "i" (s1 "i" + 1) "n" = s "n"
        simp [VarState.set, hs1_n]
      have hk' : s2 "n" - s2 "i" = k' := by rw [hs2_n, hs2_i]; omega
      have hrec := ih s2 f (by omega) hk'
      show (execDynamicFor (fun st => st "i" < st "n") body
        (LoopBodyStmt.assign "i" (fun st => st "i" + 1)) f s2).1 + 1 = k' + 1
      rw [hrec]

end C1AndHA1LoopCarry

/-! ## 4. `MiMCSponge` & `CompConstant` stale constant-cache eviction (PRs #124, #127) -/

section StaleConstCache

abbrev ConstCache := String → Option Nat

def ConstCache.set (c : ConstCache) (k : String) (v : Option Nat) : ConstCache :=
  fun x => if x = k then v else c x

def CacheSynced (cache : ConstCache) (env : VarState) : Prop :=
  ∀ k v, cache k = some v → env k = v

/-- **Stale constant cache is unsound (`MiMCSponge` / `CompConstant`).** -/
theorem stale_const_cache_unsound :
    let env₀ : VarState := fun _ => 0
    let cache₀ : ConstCache := fun k => if k = "c" then some 0 else none
    let env₁ : VarState := VarState.set env₀ "c" 7
    CacheSynced cache₀ env₀ ∧
    ¬ CacheSynced cache₀ env₁ ∧
    cache₀ "c" = some 0 ∧ env₁ "c" = 7 := by
  dsimp only
  refine ⟨fun k v h => ?_, fun h => ?_, rfl, rfl⟩
  · by_cases hk : k = "c"
    · subst hk; simp at h; exact h
    · simp [hk] at h
  · have h0 := h "c" 0 rfl
    have h7 : VarState.set (fun _ => 0) "c" 7 "c" = 7 := rfl
    rw [h7] at h0
    exact absurd h0 (by decide)

/-- **Updating on constant writes and evicting (`none`) on dynamic writes preserves `CacheSynced`.** -/
theorem synced_const_cache_preserves (cache : ConstCache) (env : VarState)
    (hsync : CacheSynced cache env) (k : String) (v : Nat) :
    CacheSynced (cache.set k (some v)) (env.set k v) ∧
    CacheSynced (cache.set k none) (env.set k v) := by
  constructor
  · intro x u hx
    unfold ConstCache.set at hx
    unfold VarState.set
    by_cases hxk : x = k
    · rw [ite_eq_left hxk] at hx ⊢
      cases hx; rfl
    · rw [ite_eq_right hxk] at hx ⊢
      exact hsync x u hx
  · intro x u hx
    unfold ConstCache.set at hx
    unfold VarState.set
    by_cases hxk : x = k
    · rw [ite_eq_left hxk] at hx
      cases hx
    · rw [ite_eq_right hxk] at hx ⊢
      exact hsync x u hx

end StaleConstCache

/-! ## 5. H1 — Direct-only `return` scoping with dead-tail truncation (PR #126) -/

section H1ReturnScoping

/-- Structured circuit function body where `return f` computes a value from the current
accumulator state (`ir-forge/src/ast_lower/control.rs:472-490`). -/
inductive FnStmt where
  | update (f : Nat → Nat)
  | ret (f : Nat → Nat)
  | ifBranch (cond : Nat → Bool) (t e : FnStmt)
  | seq (a b : FnStmt)

inductive FnOutcome where
  | cont (acc : Nat)
  | returned (val : Nat)
  deriving DecidableEq

/-- Big-step semantics: `return` immediately exits, discarding any trailing statements. -/
def evalFnStmt (acc : Nat) : FnStmt → FnOutcome
  | .update f => .cont (f acc)
  | .ret f => .returned (f acc)
  | .ifBranch c t e => if c acc then evalFnStmt acc t else evalFnStmt acc e
  | .seq a b =>
    match evalFnStmt acc a with
    | .cont acc' => evalFnStmt acc' b
    | .returned v => .returned v

/-- Buggy lowering (pre-PR #126): does not stop on nested `return` and keeps executing
trailing statements. -/
def lowerIgnoringNestedRet (acc : Nat) : FnStmt → Nat
  | .update f => f acc
  | .ret f => f acc
  | .ifBranch c t e => if c acc then lowerIgnoringNestedRet acc t else lowerIgnoringNestedRet acc e
  | .seq a b => lowerIgnoringNestedRet (lowerIgnoringNestedRet acc a) b

/-- **Ignoring nested `return` is unsound (H1).** In `if (acc == 0) { return acc + 1; }; acc += 10`,
big-step evaluation returns `1` whereas fallthrough lowering produces `11`. -/
theorem nested_return_ignored_unsound :
    let prog := FnStmt.seq
      (.ifBranch (fun a => a == 0) (.ret (fun a => a + 1)) (.update id))
      (.update (fun a => a + 10))
    evalFnStmt 0 prog = .returned 1 ∧
    lowerIgnoringNestedRet 0 prog = 11 := by
  decide

/-- Predicate characterizing statements free of `return` (enforced inside branches by PR #126). -/
def NoReturn : FnStmt → Prop
  | .update _ => True
  | .ret _ => False
  | .ifBranch _ t e => NoReturn t ∧ NoReturn e
  | .seq a b => NoReturn a ∧ NoReturn b

/-- Straight-line expression evaluation of a `NoReturn` prefix followed by direct top-level
`return f` that truncates any dead trailing block `deadTail` (`control.rs:472-490`). -/
def lowerDirectRetBlock (acc : Nat) (prefixStmt : FnStmt) (retFn : Nat → Nat)
    (_deadTail : FnStmt) : Nat :=
  retFn (lowerIgnoringNestedRet acc prefixStmt)

theorem no_return_never_exits (s : FnStmt) (hn : NoReturn s) (acc : Nat) :
    evalFnStmt acc s = .cont (lowerIgnoringNestedRet acc s) := by
  induction s generalizing acc with
  | update _ => rfl
  | ret _ => exact False.elim hn
  | ifBranch c t e iht ihe =>
    simp only [evalFnStmt, lowerIgnoringNestedRet]
    cases c acc
    · exact ihe hn.2 acc
    · exact iht hn.1 acc
  | seq a b iha ihb =>
    simp only [evalFnStmt, lowerIgnoringNestedRet]
    rw [iha hn.1 acc]
    exact ihb hn.2 _

/-- **PR #126 soundness (H1):** On any `NoReturn` prefix followed by a direct top-level
`return f` and arbitrary dead trailing statements `deadTail`, truncating `deadTail` agrees
identically with big-step evaluation — and genuinely relies on `NoReturn prefixStmt` so
neither branch inside `prefixStmt` can exit early. -/
theorem direct_return_block_sound (prefixStmt deadTail : FnStmt) (hn : NoReturn prefixStmt)
    (retFn : Nat → Nat) (acc : Nat) :
    evalFnStmt acc (.seq (.seq prefixStmt (.ret retFn)) deadTail) =
      .returned (lowerDirectRetBlock acc prefixStmt retFn deadTail) := by
  simp only [evalFnStmt, lowerDirectRetBlock, no_return_never_exits prefixStmt hn acc]

end H1ReturnScoping

/-! ## 6. H2 — Closure lexical scoping and live `mut` capture by `BindingId` (PR #126) -/

section H2BindingIdCapture

abbrev BindingId := Nat
abbrev LexEnv := String → Option BindingId
abbrev Store := BindingId → Nat

def Store.write (st : Store) (id : BindingId) (v : Nat) : Store :=
  fun i => if i = id then v else st i

def LexEnv.bind (env : LexEnv) (name : String) (id : BindingId) : LexEnv :=
  fun n => if n = name then some id else env n

/-- State of lexical scopes + unique `BindingId` allocator + mutable value store. -/
structure ScopeState where
  nextId : BindingId
  env : LexEnv
  store : Store

/-- `let mut name = v`: allocates a fresh `BindingId` and shadows `name` in `env`. -/
def ScopeState.declare (st : ScopeState) (name : String) (v : Nat) : ScopeState :=
  { nextId := st.nextId + 1
    env := st.env.bind name st.nextId
    store := st.store.write st.nextId v }

/-- `name = v`: mutates the existing `BindingId` currently bound to `name` in `env`. -/
def ScopeState.mutate (st : ScopeState) (name : String) (v : Nat) : ScopeState :=
  match st.env name with
  | some id => { st with store := st.store.write id v }
  | none => st

/-- A closure capturing its definition-time lexical environment `defEnv` (`name ↦ BindingId`)
and body reading variable `target`. -/
structure Closure where
  defEnv : LexEnv
  target : String

/-- Buggy closure evaluation (pre-PR #126): resolves `target` by name in the *caller's* `env`. -/
def evalClosureDynamic (cl : Closure) (callState : ScopeState) : Option Nat :=
  (callState.env cl.target).map callState.store

/-- Fixed closure evaluation (PR #126): resolves `target` via the captured lexical `BindingId`
in `cl.defEnv`, then reads the *live* value at that `BindingId` in `callState.store`. -/
def evalClosureById (cl : Closure) (callState : ScopeState) : Option Nat :=
  (cl.defEnv cl.target).map callState.store

def ScopeState.WellFormed (st : ScopeState) : Prop :=
  ∀ name id, st.env name = some id → id < st.nextId

theorem scopeState_declare_wf (st : ScopeState) (hwf : st.WellFormed) (name : String) (v : Nat) :
    (st.declare name v).WellFormed := by
  intro n id h
  simp only [ScopeState.declare, LexEnv.bind] at h
  by_cases hn : n = name
  · rw [ite_eq_left hn] at h; cases h; exact Nat.lt_succ_self _
  · rw [ite_eq_right hn] at h; exact Nat.lt_succ_of_lt (hwf n id h)

/-- **Dynamic-scope and same-scope shadowing by name corrupt closures (H2).**
In `let mut x = 1; fn f() { x }; let mut x = 2; f()`, resolving `"x"` in the caller's
environment returns `some 2` (the shadowing declaration), whereas `evalClosureById` returns
`some 1` (the captured binding). -/
theorem dynamic_and_shadow_capture_unsound :
    let s0 : ScopeState := { nextId := 0, env := fun _ => none, store := fun _ => 0 }
    let s1 := s0.declare "x" 1
    let cl : Closure := { defEnv := s1.env, target := "x" }
    let s2 := s1.declare "x" 2
    evalClosureDynamic cl s2 = some 2 ∧
    evalClosureById cl s2 = some 1 ∧
    evalClosureDynamic cl s2 ≠ evalClosureById cl s2 := by
  decide

/-- **`BindingId`-keyed closure evaluation is sound under both live mutation and shadowing (H2).**
Given a well-formed scope where `target` is bound to `id < st.nextId`:
1. Mutating `target` before shadowing (`st.mutate target vMut`) is immediately observed by `cl`.
2. Any subsequent shadowing declaration (`declare target vShadow`, allocating `st.nextId ≠ id`)
   leaves `evalClosureById cl` completely unchanged (`some vMut`), while `evalClosureDynamic`
   would wrongly observe `vShadow`. -/
theorem binding_id_closure_sound (st : ScopeState) (hwf : st.WellFormed)
    (target : String) (id : BindingId) (hbound : st.env target = some id)
    (vMut vShadow : Nat) :
    let cl : Closure := { defEnv := st.env, target := target }
    let stMut := st.mutate target vMut
    let stShadow := stMut.declare target vShadow
    evalClosureById cl stMut = some vMut ∧
    evalClosureById cl stShadow = some vMut ∧
    evalClosureDynamic cl stShadow = some vShadow := by
  have hlt : id < st.nextId := hwf target id hbound
  have hne : id ≠ st.nextId := Nat.ne_of_lt hlt
  refine ⟨?_, ?_, ?_⟩
  · simp [evalClosureById, ScopeState.mutate, hbound, Store.write]
  · simp [evalClosureById, ScopeState.mutate, ScopeState.declare, hbound, Store.write, hne]
  · simp [evalClosureDynamic, ScopeState.mutate, ScopeState.declare, LexEnv.bind, Store.write]

end H2BindingIdCapture

/-! ## 7. M1(a) — Constant comparison folding must enforce bit-width range checks (PR #126) -/

section M1ConstComparisonFold

/-- **Unvalidated constant comparison folding is unsound (M1a).**
Over `Fp 5` with bit-width `n = 1` (`2^(1+1) = 4 ≤ 5`), folding `IsLt(2, 3)` directly to
constant `1` drops the operand range checks: the empty folded system accepts any witness,
whereas the real `isLtUnboundedConstraints` gadget rejects *every* witness. -/
theorem const_cmp_fold_drops_range_check_unsound :
    let a : LC (Fp 5) := LC.fromConst (Fp.ofNat 5 2)
    let b : LC (Fp 5) := LC.fromConst (Fp.ofNat 5 3)
    (∃ w : Witness (Fp 5), Satisfies w ([] : System (Fp 5))) ∧
    (∀ w : Witness (Fp 5),
      ¬ Satisfies w (isLtUnboundedConstraints 5 a b 1 [1] [2] [3] 4)) := by
  refine ⟨⟨fun _ => 1, rfl, fun _ h => nomatch h⟩, fun w hsat => ?_⟩
  have hsound := isLtUnbounded_sound_unique (p := 5)
    (LC.fromConst (Fp.ofNat 5 2)) (LC.fromConst (Fp.ofNat 5 3)) 1 [1] [2] [3] 4 w
    rfl rfl rfl (by decide) hsat
  have ha : (evalLC w (LC.fromConst (Fp.ofNat 5 2))).val = 2 := by
    rw [evalLC_fromConst w _ hsat.1]
    decide
  have hlt := hsound.1
  rw [ha] at hlt
  omega

/-- **Guarded constant comparison folding is sound and complete (M1a).**
When both constants satisfy `a.val < 2^n` and `b.val < 2^n` (with `2^(n+1) ≤ p`), folding
`IsLt(a, b)` to `if a.val < b.val then 1 else 0` agrees with `isLtUnboundedConstraints` in
both soundness and completeness. -/
theorem guarded_const_cmp_fold_sound {p : Nat} [FactPrime p] (a b : Fp p) (n : Nat)
    (aBits bBits lowBits : List Var) (topBit : Var)
    (haLen : aBits.length = n) (hbLen : bBits.length = n) (hlen : lowBits.length = n)
    (hp : 2 ^ (n + 1) ≤ p)
    (ha : a.val < 2 ^ n) (hb : b.val < 2 ^ n)
    (hnd : (aBits ++ bBits ++ (lowBits ++ [topBit])).Nodup)
    (hfresh : ∀ v ∈ aBits ++ bBits ++ (lowBits ++ [topBit]), v ≠ Var.ONE) :
    (∀ w : Witness (Fp p),
      Satisfies w (isLtUnboundedConstraints p (LC.fromConst a) (LC.fromConst b) n
        aBits bBits lowBits topBit) →
      w topBit = (if a.val < b.val then 1 else 0)) ∧
    (∃ w : Witness (Fp p),
      Satisfies w (isLtUnboundedConstraints p (LC.fromConst a) (LC.fromConst b) n
        aBits bBits lowBits topBit) ∧
      w topBit = (if a.val < b.val then 1 else 0)) := by
  constructor
  · intro w hsat
    have hs := isLtUnbounded_sound_unique (LC.fromConst a) (LC.fromConst b) n
      aBits bBits lowBits topBit w haLen hbLen hlen hp hsat
    have heq := hs.2.2.2.2.2
    rw [evalLC_fromConst w a hsat.1, evalLC_fromConst w b hsat.1] at heq
    exact heq
  · let w₀ : Witness (Fp p) := fun v => if v = Var.ONE then 1 else 0
    have h1 : w₀ Var.ONE = 1 := rfl
    have hfr : ∀ v ∈ aBits ++ bBits ++ (lowBits ++ [topBit]),
        v ≠ Var.ONE ∧ ¬ LC.mentions (LC.fromConst a) v ∧ ¬ LC.mentions (LC.fromConst b) v := by
      intro v hv
      have hv1 := hfresh v hv
      exact ⟨hv1, fun hm => hv1 (mentions_fromConst hm), fun hm => hv1 (mentions_fromConst hm)⟩
    have hc := isLtUnbounded_complete (LC.fromConst a) (LC.fromConst b) n
      aBits bBits lowBits topBit w₀ haLen hbLen hlen hp h1
      (by rw [evalLC_fromConst w₀ a h1]; exact ha)
      (by rw [evalLC_fromConst w₀ b h1]; exact hb)
      hnd hfr
    refine ⟨_, hc.1, ?_⟩
    have htop := hc.2.2
    rw [evalLC_fromConst w₀ a h1, evalLC_fromConst w₀ b h1] at htop
    exact htop

end M1ConstComparisonFold

/-! ## 8. M2 — Indexed write on `mut` arrays: R1CS over-constraint vs. fresh-wire rebind (PR #126) -/

section M2MutArrayWrite

/-- **Over-constraining an existing wire on `arr[i] = v_new` is unsatisfiable (M2).**
If wire `1` was initialized to `0` (`w 1 = 0`) and a mutable write `arr[0] = 1` emits
`w 1 = 1` on the *same* wire, no witness in any prime field satisfies both constraints. -/
theorem mut_array_inplace_constraint_unsat {F : Type} [PrimeField F] :
    let initC : Constraint F := Constraint.eq (LC.fromVar 1) (LC.fromConst 0)
    let writeC : Constraint F := Constraint.eq (LC.fromVar 1) (LC.fromConst 1)
    ∀ w : Witness F, ¬ Satisfies w [initC, writeC] := by
  intro initC writeC w hs
  have h1 : w Var.ONE = 1 := hs.1
  have h0 : w 1 = 0 := by
    have hc := (satisfiesConstraint_eq_iff w (LC.fromVar 1) (LC.fromConst (0 : F)) h1).mp
      (hs.2 initC List.mem_cons_self)
    rw [evalLC_fromVar, evalLC_fromConst w 0 h1] at hc
    exact hc
  have h2 : w 1 = 1 := by
    have hc := (satisfiesConstraint_eq_iff w (LC.fromVar 1) (LC.fromConst (1 : F)) h1).mp
      (hs.2 writeC (List.mem_cons_of_mem _ List.mem_cons_self))
    rw [evalLC_fromVar, evalLC_fromConst w 1 h1] at hc
    exact hc
  exact PrimeField.zero_ne_one (F := F) (h0.symm.trans h2)

/-- Rebinding slot `i` of a bounded length-`len` array to a fresh wire `fresh`. -/
def rebindSlot (arr : Nat → Var) (i : Nat) (fresh : Var) : Nat → Var :=
  fun j => if j = i then fresh else arr j

/-- **Rebinding slot `i` to a fresh wire preserves R1CS satisfiability and slot isolation (M2).**
For any bounded array (`len` elements) where `fresh` is distinct from `Var.ONE`, from all
prior constraints `priorSys`, and from all `arr j` (`j < len`), extending an honest witness
with `w[fresh] := val` satisfies both `priorSys` and the new write constraint `arr'[i] = val`
even when `val ≠ w (arr i)`. -/
theorem mut_array_rebind_r1cs_sound {F : Type} [PrimeField F]
    (len : Nat) (arr : Nat → Var) (i : Nat) (fresh : Var)
    (priorSys : System F) (w : Witness F) (val : F)
    (hsat : Satisfies w priorSys)
    (hfreshOne : fresh ≠ Var.ONE)
    (hfreshArr : ∀ j, j < len → arr j ≠ fresh)
    (hfreshSys : ∀ c ∈ priorSys, ¬ Constraint.mentions c fresh) :
    let arr' := rebindSlot arr i fresh
    let writeC : Constraint F := Constraint.eq (LC.fromVar (arr' i)) (LC.fromConst val)
    let w' := updateWitness w fresh val
    Satisfies w' (priorSys ++ [writeC]) ∧
    w' (arr' i) = val ∧
    (∀ j, j < len → j ≠ i → w' (arr' j) = w (arr j)) ∧
    (i < len → w' (arr i) = w (arr i)) := by
  intro arr' writeC w'
  have h1' : w' Var.ONE = 1 := (updateWitness_of_ne w val (Ne.symm hfreshOne)).trans hsat.1
  have hprior : Satisfies w' priorSys := by
    refine ⟨h1', fun c hc => ?_⟩
    have hcongr : SatisfiesConstraint w' c ↔ SatisfiesConstraint w c :=
      satisfiesConstraint_congr w' w c (fun v hv =>
        updateWitness_of_ne w val (fun heq => hfreshSys c hc (by rw [← heq]; exact hv)))
    exact hcongr.mpr (hsat.2 c hc)
  have hwrite : SatisfiesConstraint w' writeC := by
    rw [satisfiesConstraint_eq_iff w' _ _ h1', evalLC_fromVar, evalLC_fromConst w' val h1']
    simp [arr', rebindSlot, w', updateWitness_self]
  refine ⟨(sat_append w' priorSys [writeC]).mpr ⟨hprior, h1', fun c hc => ?_⟩, ?_, ?_, ?_⟩
  · rw [List.mem_singleton.mp hc]; exact hwrite
  · simp [arr', rebindSlot, w', updateWitness_self]
  · intro j hj hji
    simp only [arr', rebindSlot, ite_eq_right hji]
    exact updateWitness_of_ne w val (hfreshArr j hj)
  · intro hi
    exact updateWitness_of_ne w val (hfreshArr i hi)

end M2MutArrayWrite

/-! ## 9. PR #120 (`if`/`mut` Mux merge via `Gadgets.Mux`) & PR #123 (`for` trailing expr) -/

section IfMuxAndForTrailing

/-- **Unmerged `if`/`mut` (pinning the `then`-branch wire directly after `if (c) { x = t } else { x = e }`)
is unsound/incomplete at the R1CS level (#120).**
When `c = 0`, `t = 1`, `e = 0`, the true post-`if` value is `e = 0`, so asserting `x_post = e`
against the unmerged `then` wire (`w tVar = 1`) produces an unsatisfiable R1CS system `[w tVar = 1, w tVar = 0]`. -/
theorem unmerged_if_mut_r1cs_unsat {F : Type} [PrimeField F] :
    let thenBranchC : Constraint F := Constraint.eq (LC.fromVar 1) (LC.fromConst 1)
    let postAssertOnUnmergedThen : Constraint F := Constraint.eq (LC.fromVar 1) (LC.fromConst 0)
    ∀ w : Witness F, ¬ Satisfies w [thenBranchC, postAssertOnUnmergedThen] := by
  intro c1 c2 w hs
  have h1 : w Var.ONE = 1 := hs.1
  have ht1 : w 1 = 1 := by
    have hc := (satisfiesConstraint_eq_iff w _ _ h1).mp (hs.2 c1 List.mem_cons_self)
    rw [evalLC_fromVar, evalLC_fromConst w 1 h1] at hc; exact hc
  have ht0 : w 1 = 0 := by
    have hc := (satisfiesConstraint_eq_iff w _ _ h1).mp (hs.2 c2 (List.mem_cons_of_mem _ List.mem_cons_self))
    rw [evalLC_fromVar, evalLC_fromConst w 0 h1] at hc; exact hc
  exact PrimeField.zero_ne_one (F := F) (ht0.symm.trans ht1)

/-- **Merging `if`/`mut` via the real `Achronyme.Gadgets.muxGadget` is sound and complete (#120).**
Directly invokes `mux_sound` and `mux_complete`: any satisfying witness evaluates the merged
wire to `if c = 1 then t else e`, and for every honest witness with boolean `c` and fresh
`selVar`, the merged gadget is satisfiable and produces that exact branch value. -/
theorem if_mut_mux_merge_gadget_sound_and_complete {F : Type} [PrimeField F]
    (condLC thenLC elseLC : LC F) (selVar : Var) (w : Witness F)
    (h1 : w Var.ONE = 1) (hb : IsBool (evalLC w condLC))
    (hfresh : selVar ≠ Var.ONE)
    (hnc : ¬ LC.mentions condLC selVar) (hnt : ¬ LC.mentions thenLC selVar)
    (hne : ¬ LC.mentions elseLC selVar) :
    (∀ w' : Witness F,
      Satisfies w' (muxGadget true condLC thenLC elseLC selVar).1 →
      IsBool (evalLC w' condLC) ∧
      evalLC w' (muxGadget true condLC thenLC elseLC selVar).2 =
        (if evalLC w' condLC = 1 then evalLC w' thenLC else evalLC w' elseLC)) ∧
    (∃ w' : Witness F,
      Satisfies w' (muxGadget true condLC thenLC elseLC selVar).1 ∧
      (∀ v, v ≠ selVar → w' v = w v) ∧
      evalLC w' (muxGadget true condLC thenLC elseLC selVar).2 =
        (if evalLC w condLC = 1 then evalLC w thenLC else evalLC w elseLC)) := by
  constructor
  · intro w' hsat
    have hs := mux_sound true condLC thenLC elseLC selVar w' hsat (fun h => by cases h)
    exact ⟨hs.1, hs.2.1⟩
  · have hc := mux_complete true condLC thenLC elseLC selVar w h1 hb hfresh hnc hnt hne
    exact ⟨_, hc.1, hc.2.1, hc.2.2⟩

/-- A `for` loop body emits constraints from both its prefix statements and its trailing
expression (`for i in 0..n { body; tail_expr }`). -/
def collectForConstraints {F : Type} (n : Nat) (bodyC tailC : Nat → System F) : System F :=
  (List.range n).flatMap (fun i => bodyC i ++ tailC i)

/-- Buggy lowering (pre-PR #123) that drops the trailing expression of a `for` loop body. -/
def collectForDropTail {F : Type} (n : Nat) (bodyC : Nat → System F) : System F :=
  (List.range n).flatMap bodyC

/-- **Dropping a `for` loop's trailing expression silently drops assertions (#123).** -/
theorem for_drop_tail_unsound {F : Type} [PrimeField F] (h2 : (1 + 1 : F) ≠ 0) :
    let bodyC : Nat → System F := fun _ => []
    let tailC : Nat → System F := fun _ => [boolConstraint 1]
    ∃ w : Witness F,
      ¬ Satisfies w (collectForConstraints 1 bodyC tailC) ∧
      Satisfies w (collectForDropTail 1 bodyC) := by
  obtain ⟨w, _, _, _, hrej, hsat⟩ := compact_empty_pool_unsound (F := F) h2
  exact ⟨w, by simpa [collectForConstraints, boolSystem] using hrej,
    by simpa [collectForDropTail, compactEmptyPoolBuggy] using hsat⟩

/-- **Preserving trailing expressions enforces every iteration's body and tail constraints (#123).** -/
theorem for_trailing_expr_sound {F : Type} [PrimeField F] (n : Nat)
    (bodyC tailC : Nat → System F) (w : Witness F) :
    Satisfies w (collectForConstraints n bodyC tailC) ↔
      w Var.ONE = 1 ∧ ∀ i, i < n →
        (∀ c ∈ bodyC i, SatisfiesConstraint w c) ∧
        (∀ c ∈ tailC i, SatisfiesConstraint w c) := by
  constructor
  · rintro ⟨h1, hall⟩
    refine ⟨h1, fun i hi => ⟨fun c hc => ?_, fun c hc => ?_⟩⟩
    · exact hall c (List.mem_flatMap.mpr ⟨i, List.mem_range.mpr hi, List.mem_append_left _ hc⟩)
    · exact hall c (List.mem_flatMap.mpr ⟨i, List.mem_range.mpr hi, List.mem_append_right _ hc⟩)
  · rintro ⟨h1, hall⟩
    refine ⟨h1, fun c hc => ?_⟩
    obtain ⟨i, hi, hmem⟩ := List.mem_flatMap.mp hc
    have hlt := List.mem_range.mp hi
    rcases List.mem_append.mp hmem with hb | ht
    · exact (hall i hlt).1 c hb
    · exact (hall i hlt).2 c ht

end IfMuxAndForTrailing

/-! ## 10. C-A1 (signal shape agreement) & C-A2 (multi-dim stride bijection) (PR #128) -/

section CA1CA2ShapesAndStrides

/-! ### Part A: C-A1 — Interface layout vs. body `WitnessArrayDecl` shape agreement -/

/-- Branch-merged signal shape (`circom/src/lowering/signals/shapes.rs`):
two branches declaring the same signal with conflicting shapes merge to `unresolved`,
which compilation rejects rather than silently letting one branch win. -/
inductive SignalShape where
  | scalar
  | array (dims : List Nat)
  | unresolved
  deriving DecidableEq

def mergeBranchShape (a b : SignalShape) : SignalShape :=
  if a = b then a else .unresolved

/-- **Conflicting conditional signal shapes cannot agree and merge to `unresolved` (C-A1).** -/
theorem conflicting_branch_shapes_unresolved :
    mergeBranchShape (.array [2]) (.array [3]) = .unresolved ∧
    mergeBranchShape .scalar (.array [1]) = .unresolved := by
  decide

/-- **Layout-vs-body slot count mismatch leaves wires detached from the interface (C-A1).**
If the public interface declares `declaredLen = 2` input wires while the body lowers
`bodyLen = 3` slots (e.g. a fallback size `1` vs `nbits(k)`), slot `2` has no interface
binding (`2 < bodyLen ∧ ¬ 2 < declaredLen`); conversely if `bodyLen < declaredLen`, an
interface wire is never bound by the body. -/
theorem layout_body_len_mismatch_detaches_wire (declaredLen bodyLen : Nat)
    (hne : declaredLen ≠ bodyLen) :
    (∃ i, i < bodyLen ∧ ¬ i < declaredLen) ∨ (∃ i, i < declaredLen ∧ ¬ i < bodyLen) := by
  by_cases h : declaredLen < bodyLen
  · exact Or.inl ⟨declaredLen, h, Nat.lt_irrefl _⟩
  · exact Or.inr ⟨bodyLen, by omega, Nat.lt_irrefl _⟩

/-- **Shared `compute_signal_shapes` guarantees 1-to-1 interface↔body slot bijection (C-A1).**
When interface layout and body lowering read the exact same resolved shape (`declaredLen = bodyLen`),
every interface wire index lies in-bounds of the body array and vice versa. -/
theorem layout_body_shape_agreement_bijection (declaredLen bodyLen : Nat)
    (hagree : declaredLen = bodyLen) (i : Nat) :
    i < declaredLen ↔ i < bodyLen := by
  rw [hagree]

/-! ### Part B: C-A2 — Multi-dimensional row-major stride injectivity -/

/-- Total flat slot count `∏ dims` of a multi-dimensional signal array. -/
def dimProd : List Nat → Nat
  | [] => 1
  | d :: ds => d * dimProd ds

/-- Row-major linearization of a multi-index `idxs` against dimensions `dims`. -/
def linearize : List Nat → List Nat → Nat
  | [], _ => 0
  | _, [] => 0
  | _ :: ds, i :: is => i * dimProd ds + linearize ds is

/-- Every index is strictly within its corresponding dimension. -/
inductive InBounds : List Nat → List Nat → Prop where
  | nil : InBounds [] []
  | cons {d i : Nat} {ds is : List Nat} (hi : i < d) (hrest : InBounds ds is) :
      InBounds (d :: ds) (i :: is)

/-- **Fallback stride `1` on a 2D array aliases distinct elements (C-A2).** -/
theorem stride_one_aliasing_unsound :
    let strideOne := fun (i j : Nat) => i * 1 + j
    strideOne 1 0 = strideOne 0 1 ∧
    linearize [2, 3] [1, 0] = 3 ∧
    linearize [2, 3] [0, 1] = 1 ∧
    linearize [2, 3] [1, 0] ≠ linearize [2, 3] [0, 1] := by
  decide

/-- Every in-bounds multi-index maps strictly inside `[0, dimProd dims)`. -/
theorem linearize_lt_dimProd {dims idxs : List Nat} (hb : InBounds dims idxs) :
    linearize dims idxs < dimProd dims := by
  induction hb with
  | nil => exact Nat.zero_lt_one
  | cons hi hrest ih =>
    rename_i d i ds is
    show i * dimProd ds + linearize ds is < d * dimProd ds
    have h1 : i * dimProd ds + linearize ds is < i * dimProd ds + dimProd ds :=
      Nat.add_lt_add_left ih _
    have h2 : i * dimProd ds + dimProd ds = (i + 1) * dimProd ds := by
      rw [Nat.add_mul, Nat.one_mul]
    have h3 : (i + 1) * dimProd ds ≤ d * dimProd ds :=
      Nat.mul_le_mul_right _ hi
    omega

/-- **Row-major multi-dim stride linearization is strictly injective (C-A2).** -/
theorem linearize_injective {dims idxs₁ idxs₂ : List Nat}
    (h₁ : InBounds dims idxs₁) (h₂ : InBounds dims idxs₂)
    (heq : linearize dims idxs₁ = linearize dims idxs₂) :
    idxs₁ = idxs₂ := by
  induction h₁ generalizing idxs₂ with
  | nil =>
    cases h₂
    rfl
  | cons hi₁ hrest₁ ih =>
    cases h₂ with
    | cons hi₂ hrest₂ =>
      rename_i d i₁ ds is₁ i₂ is₂
      have hlt₁ := linearize_lt_dimProd hrest₁
      have hlt₂ := linearize_lt_dimProd hrest₂
      have hp : 0 < dimProd ds := Nat.lt_of_le_of_lt (Nat.zero_le _) hlt₁
      have heq' : i₁ * dimProd ds + linearize ds is₁ = i₂ * dimProd ds + linearize ds is₂ := heq
      have hq : i₁ = i₂ := by
        have hdiv₁ : (i₁ * dimProd ds + linearize ds is₁) / dimProd ds = i₁ := by
          rw [Nat.add_comm, Nat.mul_comm, Nat.add_mul_div_left _ _ hp,
            Nat.div_eq_of_lt hlt₁, Nat.zero_add]
        have hdiv₂ : (i₂ * dimProd ds + linearize ds is₂) / dimProd ds = i₂ := by
          rw [Nat.add_comm, Nat.mul_comm, Nat.add_mul_div_left _ _ hp,
            Nat.div_eq_of_lt hlt₂, Nat.zero_add]
        rw [← hdiv₁, heq', hdiv₂]
      subst hq
      have hrem : linearize ds is₁ = linearize ds is₂ := Nat.add_left_cancel heq'
      rw [ih hrest₂ hrem]

end CA1CA2ShapesAndStrides

/-! ## 11. C-A3 / H-B1 — Flat-name injectivity under `FlatNameRegistry` (PRs #128, #129) -/

section CA3HB1FlatNames

/-- Flat wire name emitted for a scalar (`none`) or array slot `i` (`some i`). -/
def flatName (base : String) : Option Nat → String
  | none => base
  | some i => base ++ "_" ++ toString i

/-- A declared binding in a Circom template or `.ach` circuit / `prove {}` scope. -/
inductive DeclEntry where
  | scalar (name : String)
  | array (base : String) (len : Nat)
  deriving DecidableEq

/-- A valid `(entry, slot)` pair within a declaration list. -/
def ValidSlot : DeclEntry → Option Nat → Prop
  | .scalar _, none => True
  | .scalar _, some _ => False
  | .array _ len, some i => i < len
  | .array _ _, none => False

def DeclEntry.baseName : DeclEntry → String
  | .scalar n => n
  | .array b _ => b

/-- **Unchecked flat naming collides between scalars and 1D array elements (C-A3 / H-B1).**
An array `a[2]` emits `"a_0"`, `"a_1"`, colliding with scalar `a_1`. -/
theorem flat_name_collision_unsound :
    flatName "a" (some 1) = "a_1" ∧
    flatName "a_1" none = "a_1" ∧
    flatName "a" (some 1) = flatName "a_1" none := by
  decide

/-- **Cross-array segmented collision (C-A3):** a 2D segmented component array `a[2][2]`
emits `"a_0_1"`, colliding with 1D array `a_0[2]` slot `1` (`"a_0_1"`). -/
theorem flat_name_segmented_collision_unsound :
    flatName "a_0" (some 1) = "a_0_1" ∧
    flatName (flatName "a" (some 0)) (some 1) = "a_0_1" := by
  decide

/-- `FlatNameRegistry` well-formedness: distinct declaration indices never emit the same
flat name for any valid slots (checked at declaration time in `FlatNameRegistry::declare_*`
and `FlatNameRegistry::merge`). -/
def RegistryDisjoint (decls : List DeclEntry) : Prop :=
  ∀ (k₁ k₂ : Nat) (h₁ : k₁ < decls.length) (h₂ : k₂ < decls.length)
    (s₁ s₂ : Option Nat),
    ValidSlot decls[k₁] s₁ → ValidSlot decls[k₂] s₂ →
    flatName decls[k₁].baseName s₁ = flatName decls[k₂].baseName s₂ →
    k₁ = k₂

/-- Helper: `Nat.toDigitsCore 10` is injective (needed for intra-array slot injectivity). -/
theorem nat_toDigitsCore_inj :
    ∀ fuel₁ fuel₂ n₁ n₂ acc,
      n₁ < fuel₁ → n₂ < fuel₂ →
      Nat.toDigitsCore 10 fuel₁ n₁ acc = Nat.toDigitsCore 10 fuel₂ n₂ acc →
      n₁ = n₂ := by
  have hge_len : ∀ f m (a : List Char), a.length < (Nat.toDigitsCore 10 (f + 1) m a).length := by
    intro f
    induction f with
    | zero =>
      intro m a
      simp only [Nat.toDigitsCore]
      split <;> simp
    | succ f' ih' =>
      intro m a
      rw [Nat.toDigitsCore]
      split
      · simp
      · have h := ih' (m / 10) (Nat.digitChar (m % 10) :: a)
        simp only [List.length_cons] at h
        omega
  have htail : ∀ f m (a : List Char), ∃ pre, Nat.toDigitsCore 10 f m a = pre ++ a := by
    intro f
    induction f with
    | zero => intro m a; exact ⟨[], rfl⟩
    | succ f' ih' =>
      intro m a
      simp only [Nat.toDigitsCore]
      split
      · exact ⟨[Nat.digitChar (m % 10)], rfl⟩
      · obtain ⟨pre, hp⟩ := ih' (m / 10) (Nat.digitChar (m % 10) :: a)
        exact ⟨pre ++ [Nat.digitChar (m % 10)], by rw [hp, List.append_assoc]; rfl⟩
  intro fuel₁
  induction fuel₁ with
  | zero => intro _ n₁ _ _ h₁; omega
  | succ f₁ ih =>
    intro fuel₂ n₁ n₂ acc h₁ h₂ heq
    cases fuel₂ with
    | zero => omega
    | succ f₂ =>
      simp only [Nat.toDigitsCore] at heq
      split at heq <;> split at heq
      · rename_i hlt₁ hlt₂
        have hc : Nat.digitChar (n₁ % 10) = Nat.digitChar (n₂ % 10) := (List.cons.inj heq).1
        rw [Nat.mod_eq_of_lt (by omega : n₁ < 10), Nat.mod_eq_of_lt (by omega : n₂ < 10)] at hc
        have : n₁ = 0 ∨ n₁ = 1 ∨ n₁ = 2 ∨ n₁ = 3 ∨ n₁ = 4 ∨
               n₁ = 5 ∨ n₁ = 6 ∨ n₁ = 7 ∨ n₁ = 8 ∨ n₁ = 9 := by omega
        have : n₂ = 0 ∨ n₂ = 1 ∨ n₂ = 2 ∨ n₂ = 3 ∨ n₂ = 4 ∨
               n₂ = 5 ∨ n₂ = 6 ∨ n₂ = 7 ∨ n₂ = 8 ∨ n₂ = 9 := by omega
        rcases ‹n₁ = 0 ∨ _› with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;>
        rcases ‹n₂ = 0 ∨ _› with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;>
        first | rfl | exact absurd hc (by decide)
      · rename_i hlt₁ hge₂
        exfalso
        have hlen := congrArg List.length heq
        cases f₂ with
        | zero => omega
        | succ f₂' =>
          have h := hge_len f₂' (n₂ / 10) (Nat.digitChar (n₂ % 10) :: acc)
          simp only [List.length_cons] at hlen h
          omega
      · rename_i hge₁ hlt₂
        exfalso
        have hlen := congrArg List.length heq
        cases f₁ with
        | zero => omega
        | succ f₁' =>
          have h := hge_len f₁' (n₁ / 10) (Nat.digitChar (n₁ % 10) :: acc)
          simp only [List.length_cons] at hlen h
          omega
      · rename_i hge₁ hge₂
        obtain ⟨p₁, hp₁⟩ := htail f₁ (n₁ / 10) (Nat.digitChar (n₁ % 10) :: acc)
        obtain ⟨p₂, hp₂⟩ := htail f₂ (n₂ / 10) (Nat.digitChar (n₂ % 10) :: acc)
        rw [hp₁, hp₂] at heq
        have hrev := congrArg List.reverse heq
        simp only [List.reverse_append, List.reverse_cons, List.append_assoc] at hrev
        have hcut : ∀ (xs ys zs : List Char), xs ++ ys = xs ++ zs → ys = zs := by
          intro xs
          induction xs with
          | nil => intro _ _ h; exact h
          | cons _ _ ihx => intro _ _ h; exact ihx _ _ (List.cons.inj h).2
        have htailEq := hcut acc.reverse _ _ hrev
        have hchar : Nat.digitChar (n₁ % 10) = Nat.digitChar (n₂ % 10) :=
          (List.cons.inj htailEq).1
        have hmod : n₁ % 10 = n₂ % 10 := by
          have hm1 : n₁ % 10 < 10 := Nat.mod_lt _ (by decide)
          have hm2 : n₂ % 10 < 10 := Nat.mod_lt _ (by decide)
          have : n₁ % 10 = 0 ∨ n₁ % 10 = 1 ∨ n₁ % 10 = 2 ∨ n₁ % 10 = 3 ∨ n₁ % 10 = 4 ∨
                 n₁ % 10 = 5 ∨ n₁ % 10 = 6 ∨ n₁ % 10 = 7 ∨ n₁ % 10 = 8 ∨ n₁ % 10 = 9 := by omega
          have : n₂ % 10 = 0 ∨ n₂ % 10 = 1 ∨ n₂ % 10 = 2 ∨ n₂ % 10 = 3 ∨ n₂ % 10 = 4 ∨
                 n₂ % 10 = 5 ∨ n₂ % 10 = 6 ∨ n₂ % 10 = 7 ∨ n₂ % 10 = 8 ∨ n₂ % 10 = 9 := by omega
          rcases ‹n₁ % 10 = 0 ∨ _› with h1'|h1'|h1'|h1'|h1'|h1'|h1'|h1'|h1'|h1' <;>
          rcases ‹n₂ % 10 = 0 ∨ _› with h2'|h2'|h2'|h2'|h2'|h2'|h2'|h2'|h2'|h2' <;>
          rw [h1', h2'] at hchar <;>
          first | omega | exact absurd hchar (by decide)
        rw [← hp₁, ← hp₂, hmod] at heq
        have hdiv := ih f₂ (n₁ / 10) (n₂ / 10) (Nat.digitChar (n₂ % 10) :: acc)
          (by omega) (by omega) heq
        omega

theorem nat_toString_inj {n₁ n₂ : Nat} (h : toString n₁ = toString n₂) : n₁ = n₂ := by
  have hchars : (toString n₁).toList = (toString n₂).toList := congrArg String.toList h
  have hdig : Nat.toDigits 10 n₁ = Nat.toDigits 10 n₂ := by
    simpa [toString, Nat.repr, String.toList_ofList] using hchars
  exact nat_toDigitsCore_inj (n₁ + 1) (n₂ + 1) n₁ n₂ [] (Nat.lt_succ_self n₁)
    (Nat.lt_succ_self n₂) hdig

/-- **Under `FlatNameRegistry` disjointness, `(declIdx, slot) ↦ flatName` is strictly
injective (C-A3 / H-B1).** -/
theorem flat_name_registry_injective (decls : List DeclEntry) (hdisj : RegistryDisjoint decls)
    (k₁ k₂ : Nat) (h₁ : k₁ < decls.length) (h₂ : k₂ < decls.length)
    (s₁ s₂ : Option Nat) (hv₁ : ValidSlot decls[k₁] s₁) (hv₂ : ValidSlot decls[k₂] s₂)
    (heq : flatName decls[k₁].baseName s₁ = flatName decls[k₂].baseName s₂) :
    k₁ = k₂ ∧ s₁ = s₂ := by
  have hk : k₁ = k₂ := hdisj k₁ k₂ h₁ h₂ s₁ s₂ hv₁ hv₂ heq
  subst hk
  refine ⟨rfl, ?_⟩
  cases hd : decls[k₁] with
  | scalar name =>
    rw [hd] at hv₁ hv₂
    cases s₁ <;> cases s₂ <;> first | rfl | exact False.elim hv₁ | exact False.elim hv₂
  | array base len =>
    rw [hd] at hv₁ hv₂
    cases s₁ with
    | none => exact False.elim hv₁
    | some i₁ =>
      cases s₂ with
      | none => exact False.elim hv₂
      | some i₂ =>
        rw [hd] at heq
        simp only [DeclEntry.baseName, flatName] at heq
        have hl : (base ++ "_" ++ toString i₁).toList = (base ++ "_" ++ toString i₂).toList :=
          congrArg String.toList heq
        simp only [String.toList_append] at hl
        have hcut : ∀ (xs ys zs : List Char), xs ++ ys = xs ++ zs → ys = zs := by
          intro xs
          induction xs with
          | nil => intro _ _ h; exact h
          | cons _ _ ihx => intro _ _ h; exact ihx _ _ (List.cons.inj h).2
        have h1 := hcut (base.toList ++ "_".toList) _ _ hl
        have hstr : toString i₁ = toString i₂ := by
          rw [← String.ofList_toList (s := toString i₁),
            ← String.ofList_toList (s := toString i₂), h1]
        rw [nat_toString_inj hstr]

def DeclEntry.emittedNames : DeclEntry → List String
  | .scalar n => [n]
  | .array b len => (List.range len).map (fun i => flatName b (some i))

theorem mem_emittedNames_iff (d : DeclEntry) (s : String) :
    s ∈ d.emittedNames ↔ ∃ slot, ValidSlot d slot ∧ flatName d.baseName slot = s := by
  cases d with
  | scalar n =>
    simp only [DeclEntry.emittedNames, List.mem_singleton, DeclEntry.baseName]
    constructor
    · intro h; exact ⟨none, trivial, h.symm⟩
    · rintro ⟨slot, hv, heq⟩
      cases slot with
      | none => exact heq.symm
      | some _ => exact False.elim hv
  | array b len =>
    simp only [DeclEntry.emittedNames, List.mem_map, List.mem_range, DeclEntry.baseName]
    constructor
    · rintro ⟨i, hi, heq⟩; exact ⟨some i, hi, heq⟩
    · rintro ⟨slot, hv, heq⟩
      cases slot with
      | none => exact False.elim hv
      | some i => exact ⟨i, hv, heq⟩

/-- **Inductive preservation of `RegistryDisjoint` when inserting a new declaration whose
emitted flat names do not collide with any existing declaration.** -/
theorem registryDisjoint_cons (d : DeclEntry) (decls : List DeclEntry)
    (hrest : RegistryDisjoint decls)
    (hnew : ∀ old ∈ decls, ∀ nm ∈ d.emittedNames, nm ∉ old.emittedNames) :
    RegistryDisjoint (d :: decls) := by
  intro k₁ k₂ h₁ h₂ s₁ s₂ hv₁ hv₂ heq
  cases k₁ with
  | zero =>
    cases k₂ with
    | zero => rfl
    | succ k₂' =>
      exfalso
      have hk₂' : k₂' < decls.length := Nat.lt_of_succ_lt_succ h₂
      simp only [List.getElem_cons_zero, List.getElem_cons_succ] at hv₁ hv₂ heq
      have hm₁ : flatName d.baseName s₁ ∈ d.emittedNames :=
        (mem_emittedNames_iff d _).mpr ⟨s₁, hv₁, rfl⟩
      have hm₂ : flatName d.baseName s₁ ∈ (decls[k₂']'hk₂').emittedNames := by
        rw [heq]
        exact (mem_emittedNames_iff (decls[k₂']'hk₂') _).mpr ⟨s₂, hv₂, rfl⟩
      exact hnew (decls[k₂']'hk₂') (List.getElem_mem hk₂') _ hm₁ hm₂
  | succ k₁' =>
    cases k₂ with
    | zero =>
      exfalso
      have hk₁' : k₁' < decls.length := Nat.lt_of_succ_lt_succ h₁
      simp only [List.getElem_cons_zero, List.getElem_cons_succ] at hv₁ hv₂ heq
      have hm₂ : flatName d.baseName s₂ ∈ d.emittedNames :=
        (mem_emittedNames_iff d _).mpr ⟨s₂, hv₂, rfl⟩
      have hm₁ : flatName d.baseName s₂ ∈ (decls[k₁']'hk₁').emittedNames := by
        rw [← heq]
        exact (mem_emittedNames_iff (decls[k₁']'hk₁') _).mpr ⟨s₁, hv₁, rfl⟩
      exact hnew (decls[k₁']'hk₁') (List.getElem_mem hk₁') _ hm₂ hm₁
    | succ k₂' =>
      have hk := hrest k₁' k₂' (Nat.lt_of_succ_lt_succ h₁) (Nat.lt_of_succ_lt_succ h₂)
        s₁ s₂ hv₁ hv₂ heq
      rw [hk]

end CA3HB1FlatNames

/-! ## 12. M-A1 — Bounded iterative `decompose_sum` visit/term cap (PR #128) -/

section MA1WeightedSumVisitCap

/-- Exact node-visit cap shared across `ir/src/passes/bit_pattern/sum.rs:63-70`,
`fused/facts.rs`, and `cert.rs`. -/
def weightedSumVisitCap (modulusBits : Nat) : Nat :=
  max (4 * modulusBits) 1024

/-- IR expression tree inspected by `decompose_sum`: `Add`, `Mul(bool, 2^pos)`,
accumulator `Zero`, or any non-bit-sum node `Other`. -/
inductive SumExpr where
  | zero
  | bitTerm (bitVal : Nat) (pos : Nat)
  | add (l r : SumExpr)
  | other

def SumExpr.nodeCount : SumExpr → Nat
  | .add l r => 1 + l.nodeCount + r.nodeCount
  | _ => 1

def SumExpr.eval : SumExpr → Nat
  | .zero => 0
  | .bitTerm b pos => b * 2 ^ pos
  | .add l r => l.eval + r.eval
  | .other => 0

def evalTerms : List (Nat × Nat) → Nat
  | [] => 0
  | (b, pos) :: rest => b * 2 ^ pos + evalTerms rest

/-- Exact iterative pre-order work-stack walk of `decompose_sum` (`sum.rs:84-145`):
terminates in at most `visitCap` steps and collects at most `maxTerms` bit terms,
returning `none` (conservatively declining optimization) if either cap is exceeded or a
non-bit-sum node is encountered. -/
def decomposeSumWalk (visitCap maxTerms : Nat) (stack : List SumExpr)
    (acc : List (Nat × Nat)) : Option (List (Nat × Nat)) :=
  match stack with
  | [] => some acc
  | top :: rest =>
    match visitCap with
    | 0 => none
    | cap + 1 =>
      match top with
      | .add l r => decomposeSumWalk cap maxTerms (l :: r :: rest) acc
      | .zero => decomposeSumWalk cap maxTerms rest acc
      | .bitTerm b pos =>
        if acc.length < maxTerms then
          decomposeSumWalk cap maxTerms rest (acc ++ [(b, pos)])
        else
          none
      | .other => none

/-- A chain of `n` nested `.add` nodes (`0 + other + other + ...` or `acc += x`). -/
def addChain : Nat → SumExpr → SumExpr
  | 0, base => base
  | n + 1, base => .add (addChain n base) .zero

/-- **A deep `Add` chain exceeding `weightedSumVisitCap` is safely abandoned with `none` (M-A1).**
Models the 200,000-step `acc += x` chain that previously overflowed the stack; declining with
`none` is unconditionally sound because the pass simply leaves the original constraints intact. -/
theorem deep_add_chain_abandoned_safely (cap maxTerms : Nat) (base : SumExpr)
    (rest : List SumExpr) (acc : List (Nat × Nat)) :
    decomposeSumWalk cap maxTerms (addChain cap base :: rest) acc = none := by
  induction cap generalizing rest acc with
  | zero => rfl
  | succ k ih =>
    simp only [addChain, decomposeSumWalk]
    exact ih (.zero :: rest) acc

/-- Canonical seeded left-leaning bit-sum tree `0 + b₀*2^0 + ... + b_{k-1}*2^{k-1}`
(the exact IR shape produced by `lc = 0; for i in 0..k { lc += bit_i * 2^i }`). -/
def canonicalBitSum (bits : Nat → Nat) : Nat → SumExpr
  | 0 => .zero
  | k + 1 => .add (canonicalBitSum bits k) (.bitTerm (bits k) k)

theorem canonicalBitSum_nodeCount (bits : Nat → Nat) (k : Nat) :
    (canonicalBitSum bits k).nodeCount = 2 * k + 1 := by
  induction k with
  | zero => rfl
  | succ n ih =>
    simp only [canonicalBitSum, SumExpr.nodeCount, ih]
    omega

/-- **Every valid canonical bit-sum of `k ≤ modulusBits` bits has strictly fewer nodes than
`weightedSumVisitCap modulusBits` (M-A1).** -/
theorem canonicalBitSum_nodeCount_lt_cap (bits : Nat → Nat) (modulusBits k : Nat)
    (hk : k ≤ modulusBits) :
    (canonicalBitSum bits k).nodeCount < weightedSumVisitCap modulusBits := by
  rw [canonicalBitSum_nodeCount]
  unfold weightedSumVisitCap
  omega

/-- Concrete field caps (BN254 `254`, BLS12-381 `255`, Goldilocks `64`): every full-width
bit-sum tree fits strictly below `weightedSumVisitCap`. -/
theorem weighted_sum_visit_cap_fields_ok :
    2 * 254 + 1 < weightedSumVisitCap 254 ∧
    2 * 255 + 1 < weightedSumVisitCap 255 ∧
    2 * 64 + 1 < weightedSumVisitCap 64 := by
  decide

theorem evalTerms_append (a b : List (Nat × Nat)) :
    evalTerms (a ++ b) = evalTerms a + evalTerms b := by
  induction a with
  | nil => simp [evalTerms]
  | cons h t ih =>
    rcases h with ⟨bv, pos⟩
    simp only [List.cons_append, evalTerms, ih, Nat.add_assoc]

/-- **Soundness of `decomposeSumWalk`:** whenever the bounded walk succeeds (`some terms`),
`evalTerms terms` equals the exact arithmetic sum of the stack expressions plus `acc`. -/
theorem decomposeSumWalk_sound (cap maxTerms : Nat) (stack : List SumExpr)
    (acc terms : List (Nat × Nat))
    (hok : decomposeSumWalk cap maxTerms stack acc = some terms) :
    evalTerms terms = evalTerms acc + (stack.map SumExpr.eval).sum := by
  induction cap generalizing stack acc with
  | zero =>
    cases stack with
    | nil =>
      simp only [decomposeSumWalk, Option.some.injEq] at hok
      rw [← hok]; simp
    | cons _ _ =>
      simp only [decomposeSumWalk] at hok
      cases hok
  | succ c ih =>
    cases stack with
    | nil =>
      simp only [decomposeSumWalk, Option.some.injEq] at hok
      rw [← hok]; simp
    | cons top rest =>
      cases top with
      | add l r =>
        simp only [decomposeSumWalk] at hok
        have h := ih (l :: r :: rest) acc hok
        simp only [List.map_cons, List.sum_cons, SumExpr.eval] at h ⊢
        omega
      | zero =>
        simp only [decomposeSumWalk] at hok
        have h := ih rest acc hok
        simp only [List.map_cons, List.sum_cons, SumExpr.eval] at h ⊢
        omega
      | bitTerm b pos =>
        simp only [decomposeSumWalk] at hok
        split at hok
        · have h := ih rest (acc ++ [(b, pos)]) hok
          rw [evalTerms_append] at h
          simp only [evalTerms, List.map_cons, List.sum_cons, SumExpr.eval] at h ⊢
          omega
        · cases hok
      | other =>
        simp only [decomposeSumWalk] at hok
        cases hok

/-- **Completeness on canonical bit sums (M-A1):** for any `k ≤ modulusBits` and boolean
digits `bits i ≤ 1`, `decomposeSumWalk (weightedSumVisitCap modulusBits) modulusBits`
succeeds on `canonicalBitSum bits k` and recovers the exact bit sum `< 2 ^ k`. -/
theorem decomposeSumWalk_canonical_step (bits : Nat → Nat) (k : Nat) :
    ∀ cap maxTerms rest acc,
      2 * k + 1 ≤ cap →
      acc.length + k ≤ maxTerms →
      decomposeSumWalk cap maxTerms (canonicalBitSum bits k :: rest) acc =
        decomposeSumWalk (cap - (2 * k + 1)) maxTerms rest
          (acc ++ (List.range k).map (fun i => (bits i, i))) := by
  induction k with
  | zero =>
    intro cap maxTerms rest acc hcap _
    cases cap with
    | zero => omega
    | succ c =>
      simp [canonicalBitSum, decomposeSumWalk]
  | succ n ih =>
    intro cap maxTerms rest acc hcap hterms
    cases cap with
    | zero => omega
    | succ c =>
      simp only [canonicalBitSum, decomposeSumWalk]
      have h1 := ih c maxTerms (.bitTerm (bits n) n :: rest) acc (by omega) (by omega)
      rw [h1]
      have hrem : c - (2 * n + 1) = (c - (2 * n + 2)) + 1 := by omega
      rw [hrem]
      simp only [decomposeSumWalk]
      have hlen : (acc ++ (List.range n).map (fun i => (bits i, i))).length < maxTerms := by
        simp only [List.length_append, List.length_map, List.length_range]; omega
      rw [ite_eq_left hlen]
      have hcapEq : c - (2 * n + 2) = c + 1 - (2 * (n + 1) + 1) := by omega
      rw [hcapEq, List.range_succ, List.map_append, List.map_singleton, List.append_assoc]

theorem canonicalBitSum_eval_lt_pow (bits : Nat → Nat) (hbool : ∀ i, bits i ≤ 1) (k : Nat) :
    (canonicalBitSum bits k).eval < 2 ^ k := by
  induction k with
  | zero => exact Nat.zero_lt_one
  | succ n ih =>
    simp only [canonicalBitSum, SumExpr.eval]
    have hb : bits n ≤ 1 := hbool n
    have hpow : 2 ^ (n + 1) = 2 ^ n + 2 ^ n := by rw [Nat.pow_succ']; omega
    have hm : bits n * 2 ^ n ≤ 2 ^ n := by
      have : bits n = 0 ∨ bits n = 1 := by omega
      rcases this with h | h <;> simp [h]
    omega

theorem canonicalBitSum_accepted_and_bounded (bits : Nat → Nat) (hbool : ∀ i, bits i ≤ 1)
    (modulusBits k : Nat) (hk : k ≤ modulusBits) :
    let expected := (List.range k).map (fun i => (bits i, i))
    decomposeSumWalk (weightedSumVisitCap modulusBits) modulusBits
      [canonicalBitSum bits k] [] = some expected ∧
    evalTerms expected = (canonicalBitSum bits k).eval ∧
    evalTerms expected < 2 ^ k := by
  have hcap : 2 * k + 1 ≤ weightedSumVisitCap modulusBits := by
    unfold weightedSumVisitCap; omega
  have hwalk := decomposeSumWalk_canonical_step bits k
    (weightedSumVisitCap modulusBits) modulusBits [] [] hcap (by simp; exact hk)
  simp only [List.nil_append, decomposeSumWalk] at hwalk
  have hsound := decomposeSumWalk_sound (weightedSumVisitCap modulusBits) modulusBits
    [canonicalBitSum bits k] [] _ hwalk
  simp only [evalTerms, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
    Nat.zero_add, Nat.add_zero] at hsound
  exact ⟨hwalk, hsound, hsound ▸ canonicalBitSum_eval_lt_pow bits hbool k⟩

end MA1WeightedSumVisitCap

/-! ## 13. L-A2 — Right-shift `s ≥ w` missing `RangeCheck` & `MODULUS_BIT_SIZE` skip (PR #128) -/

section LA2ShiftRangeCheck

/-- **Omitting `RangeCheck(x, num_bits)` when `shift ≥ num_bits` returns `0` is unsound (L-A2).**
Matches `ir-forge/src/instantiate/bits.rs:227-284` and `direct_symbolic.rs:631-650`:
- At `w = 1` over `Fp 5`, the empty system `[]` accepts out-of-range `w 1 = 2 ≥ 2^1`, whereas
  emitting `rangeCheckConstraints 5 (LC.fromVar 1) [2]` rejects every witness with `w 1 = 2`.
- At `w = 0`, the empty system `[]` accepts `w 1 = 1 ≥ 2^0`, whereas `rangeCheckConstraints 5
  (LC.fromVar 1) []` rejects every witness with `w 1 = 1`. -/
theorem shift_ge_width_omitting_range_check_unsound :
    (∃ w : Witness (Fp 5), (w 1).val = 2 ∧ Satisfies w ([] : System (Fp 5)) ∧
      ∀ w' : Witness (Fp 5), w' 1 = w 1 →
        ¬ Satisfies w' (rangeCheckConstraints 5 (LC.fromVar 1) [2])) ∧
    (∃ w : Witness (Fp 5), (w 1).val = 1 ∧ Satisfies w ([] : System (Fp 5)) ∧
      ∀ w' : Witness (Fp 5), w' 1 = w 1 →
        ¬ Satisfies w' (rangeCheckConstraints 5 (LC.fromVar 1) [])) := by
  constructor
  · let w : Witness (Fp 5) := fun v => if v = 0 then 1 else if v = 1 then Fp.ofNat 5 2 else 0
    refine ⟨w, by decide, ⟨rfl, fun _ h => nomatch h⟩, fun w' heq hsat => ?_⟩
    have hlt := (rangeCheck_sound (p := 5) (LC.fromVar 1) [2] w' (by decide) hsat).2.1
    rw [evalLC_fromVar, heq] at hlt
    have h2 : (w 1).val = 2 := by decide
    rw [h2] at hlt
    simp at hlt
  · let w : Witness (Fp 5) := fun v => if v = 0 then 1 else if v = 1 then 1 else 0
    refine ⟨w, rfl, ⟨rfl, fun _ h => nomatch h⟩, fun w' heq hsat => ?_⟩
    have hlt := (rangeCheck_sound (p := 5) (LC.fromVar 1) [] w' (by decide) hsat).2.1
    rw [evalLC_fromVar, heq] at hlt
    have h1 : (w 1).val = 1 := rfl
    rw [h1] at hlt
    simp at hlt

/-- **Emitting `rangeCheckConstraints` when `shift ≥ num_bits` is sound (L-A2).**
Directly uses `Achronyme.Gadgets.rangeCheck_sound`: whenever `2 ^ numBits ≤ p`, the emitted
`numBits`-bit range check forces `(w x).val < 2 ^ numBits` and hence `(w x).val / 2 ^ s = 0`
for every shift distance `s ≥ numBits`. -/
theorem shift_ge_width_with_range_check_sound {p : Nat} [FactPrime p]
    (x : Var) (bitVars : List Var) (s : Nat) (w : Witness (Fp p))
    (hp : 2 ^ bitVars.length ≤ p) (hs : bitVars.length ≤ s)
    (hsat : Satisfies w (rangeCheckConstraints p (LC.fromVar x) bitVars)) :
    (w x).val < 2 ^ bitVars.length ∧ (w x).val / 2 ^ s = 0 := by
  have hlt := (rangeCheck_sound (LC.fromVar x) bitVars w hp hsat).2.1
  rw [evalLC_fromVar] at hlt
  have hpow : 2 ^ bitVars.length ≤ 2 ^ s := Nat.pow_le_pow_right (by decide) hs
  exact ⟨hlt, Nat.div_eq_of_lt (Nat.lt_of_lt_of_le hlt hpow)⟩

/-- **Skipping `RangeCheck` when `num_bits ≥ MODULUS_BIT_SIZE` (`p ≤ 2 ^ numBits`) is sound
(`ir-forge/src/instantiate/bits.rs:240`).** Every canonical `Fp p` element already satisfies
`x.val < p ≤ 2 ^ numBits`, so `x.val / 2 ^ s = 0` holds unconditionally for all `s ≥ numBits`. -/
theorem shift_ge_modulus_bits_skip_sound {p : Nat} (numBits s : Nat) (hp : p ≤ 2 ^ numBits)
    (hs : numBits ≤ s) (x : Fp p) :
    x.val < 2 ^ numBits ∧ x.val / 2 ^ s = 0 := by
  have hlt : x.val < 2 ^ numBits := Nat.lt_of_lt_of_le x.isLt hp
  have hpow : 2 ^ numBits ≤ 2 ^ s := Nat.pow_le_pow_right (by decide) hs
  exact ⟨hlt, Nat.div_eq_of_lt (Nat.lt_of_lt_of_le hlt hpow)⟩

theorem modulus_bit_size_covers_all_fields :
    pBN254 ≤ 2 ^ 254 ∧ pBLS381 ≤ 2 ^ 255 ∧ pGoldilocks ≤ 2 ^ 64 := by
  decide

end LA2ShiftRangeCheck

/-! ## 14. C-B1 — Content-handle `circuit_ir_handle` dispatch, shadowing & module isolation (PR #129) -/

section CB1CircuitDispatch

/-- Constant pool entry: either a scalar constant or `Value::bytes(irHandle)`. -/
inductive PoolEntry where
  | scalar (v : Nat)
  | bytes (irHandle : Nat)
  deriving DecidableEq

/-- Buggy dispatch (pre-PR #129): scans the constant pool for the *first* `bytes` entry,
ignoring `GlobalEntry.circuit_ir_handle`. -/
def dispatchFirstBytes : List PoolEntry → Option Nat
  | [] => none
  | .bytes h :: _ => some h
  | .scalar _ :: rest => dispatchFirstBytes rest

/-- Exact PR #129 content-handle lookup (`akronc/src/control_flow/zk.rs:388-405`):
finds the pool index whose entry is `.bytes irHandle` (NOT treating `irHandle` as an array
index), or appends `.bytes irHandle` to the function's constant pool (`ensureConstant`). -/
def findBytesHandleIdx : List PoolEntry → Nat → Nat → Option Nat
  | [], _, _ => none
  | .bytes h :: rest, irHandle, idx =>
    if h = irHandle then some idx else findBytesHandleIdx rest irHandle (idx + 1)
  | .scalar _ :: rest, irHandle, idx => findBytesHandleIdx rest irHandle (idx + 1)

def ensureCircuitConstant (pool : List PoolEntry) (irHandle : Nat) : List PoolEntry × Nat :=
  match findBytesHandleIdx pool irHandle 0 with
  | some idx => (pool, idx)
  | none => (pool ++ [.bytes irHandle], pool.length)

theorem findBytesHandleIdx_sound (pool : List PoolEntry) (irHandle start idx : Nat)
    (h : findBytesHandleIdx pool irHandle start = some idx) :
    start ≤ idx ∧ pool[idx - start]? = some (.bytes irHandle) := by
  induction pool generalizing start with
  | nil => simp [findBytesHandleIdx] at h
  | cons e rest ih =>
    cases e with
    | scalar v =>
      simp only [findBytesHandleIdx] at h
      obtain ⟨hle, hget⟩ := ih (start + 1) h
      have hsub : idx - start = (idx - (start + 1)) + 1 := by omega
      exact ⟨by omega, by rw [hsub]; exact hget⟩
    | bytes bh =>
      simp only [findBytesHandleIdx] at h
      by_cases heq : bh = irHandle
      · rw [ite_eq_left heq] at h
        cases h
        simp [heq]
      · rw [ite_eq_right heq] at h
        obtain ⟨hle, hget⟩ := ih (start + 1) h
        have hsub : idx - start = (idx - (start + 1)) + 1 := by omega
        exact ⟨by omega, by rw [hsub]; exact hget⟩

/-- **First-`Bytes` constant-pool scan mis-dispatches when another circuit or `prove {}` block
precedes the target circuit in the constant pool (C-B1).** -/
theorem first_bytes_dispatch_unsound :
    let pool : List PoolEntry := [.scalar 42, .bytes 100, .bytes 200]
    let (pool', idx) := ensureCircuitConstant pool 200
    dispatchFirstBytes pool = some 100 ∧
    pool'[idx]? = some (.bytes 200) ∧
    dispatchFirstBytes pool ≠ some 200 := by
  decide

/-- **`ensureCircuitConstant` always yields a pool index pointing to `.bytes irHandle` and
never mutates existing pool entries (C-B1).** -/
theorem ensureCircuitConstant_sound (pool : List PoolEntry) (irHandle : Nat) :
    let (pool', idx) := ensureCircuitConstant pool irHandle
    pool'[idx]? = some (.bytes irHandle) ∧
    ∀ j, j < pool.length → pool'[j]? = pool[j]? := by
  unfold ensureCircuitConstant
  cases h : findBytesHandleIdx pool irHandle 0 with
  | some idx =>
    have hs := findBytesHandleIdx_sound pool irHandle 0 idx h
    simp only [Nat.sub_zero] at hs
    exact ⟨hs.2, fun _ _ => rfl⟩
  | none =>
    refine ⟨?_, fun j hj => List.getElem?_append_left hj⟩
    rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
    rfl

/-- Module-qualified circuit symbol resolution matching `akronc/src/control_flow/zk.rs:348-385`:
1. If `name` is shadowed by a local, parameter, or upvalue (`isLocalShadowed = true`), returns `none`.
2. Otherwise looks up `modulePrefix ++ "::" ++ name` first (when `modulePrefix ≠ ""`),
   falling back to unprefixed `name` (imported/top-level globals). -/
def lookupGlobal (globals : List (String × Nat)) (key : String) : Option Nat :=
  (globals.find? (fun e => e.1 == key)).map Prod.snd

def resolveCircuitHandle (modulePrefix name : String) (isLocalShadowed : Bool)
    (globals : List (String × Nat)) : Option Nat :=
  if isLocalShadowed then none
  else if modulePrefix = "" then
    lookupGlobal globals name
  else
    match lookupGlobal globals (modulePrefix ++ "::" ++ name) with
    | some h => some h
    | none => lookupGlobal globals name

/-- **Quantified local-shadowing suppression and cross-module isolation (C-B1).**
1. Any local/parameter/upvalue shadowing `name` suppresses global circuit dispatch for *every*
   `modulePrefix` and `globals`.
2. Whenever `modA ≠ modB` and `globals` binds `"modA::c" ↦ hA` and `"modB::c" ↦ hB`,
   resolving `"c"` inside `modA` yields `hA` and inside `modB` yields `hB` (no collision).
3. When a module has no local circuit `"c"`, resolution falls back to unprefixed `"c"`. -/
theorem resolveCircuitHandle_shadow_and_isolation_sound
    (modulePrefix name : String) (globals : List (String × Nat)) :
    resolveCircuitHandle modulePrefix name true globals = none ∧
    (modulePrefix ≠ "" →
      ∀ h, lookupGlobal globals (modulePrefix ++ "::" ++ name) = some h →
      resolveCircuitHandle modulePrefix name false globals = some h) ∧
    (modulePrefix ≠ "" →
      lookupGlobal globals (modulePrefix ++ "::" ++ name) = none →
      resolveCircuitHandle modulePrefix name false globals = lookupGlobal globals name) := by
  refine ⟨rfl, ?_, ?_⟩
  · intro hne h hlook
    simp [resolveCircuitHandle, hne, hlook]
  · intro hne hnone
    simp [resolveCircuitHandle, hne, hnone]

end CB1CircuitDispatch

/-! ## 15. H-B2 — Grain LFSR S-box nibble (`0000`) & exact `field_size`-bit packing (PR #129) -/

section HB2GrainLfsr

/-- Exact MSB-first bit packing (`constraints/src/poseidon/lfsr.rs`):
`acc = (acc << 1) | bit` for each of the `n` bits, producing an `n`-bit integer `< 2^n`. -/
def packBitsExact (bits : List Bool) : Nat :=
  bits.foldl (fun acc b => acc * 2 + if b then 1 else 0) 0

/-- Left-alignment pad width produced by the buggy big-endian-byte packing in pre-PR #129
`constraints/src/poseidon/lfsr.rs`: `8 * ceil(fieldSize / 8) - fieldSize = (8 - fieldSize % 8) % 8`. -/
def leftPadBits (fieldSize : Nat) : Nat :=
  (8 - fieldSize % 8) % 8

/-- Exact pre-PR #129 buggy packing: left-aligning `fieldSize` bits in `ceil(fieldSize / 8)`
bytes multiplies the intended `fieldSize`-bit integer by `2 ^ leftPadBits fieldSize`. -/
def packBitsLeftAlignedBuggy (fieldSize : Nat) (bits : List Bool) : Nat :=
  packBitsExact bits * 2 ^ leftPadBits fieldSize

/-- **Left-aligned Grain LFSR packing biases non-byte-aligned primes (H-B2).**
- BN254 (`254` bits): `leftPadBits 254 = 2`, forcing every output to be `≡ 0 (mod 4)`.
- BLS12-381 (`255` bits): `leftPadBits 255 = 1`, forcing every output to be even (`≡ 0 (mod 2)`). -/
theorem left_aligned_pack_bias_bn254_bls381 (bits : List Bool) :
    leftPadBits 254 = 2 ∧
    packBitsLeftAlignedBuggy 254 bits % 4 = 0 ∧
    leftPadBits 255 = 1 ∧
    packBitsLeftAlignedBuggy 255 bits % 2 = 0 := by
  refine ⟨by decide, ?_, by decide, ?_⟩
  · show (packBitsExact bits * 2 ^ leftPadBits 254) % 4 = 0
    have h2 : 2 ^ leftPadBits 254 = 4 := by decide
    rw [h2]; exact Nat.mul_mod_left _ 4
  · show (packBitsExact bits * 2 ^ leftPadBits 255) % 2 = 0
    have h1 : 2 ^ leftPadBits 255 = 2 := by decide
    rw [h1]; exact Nat.mul_mod_left _ 2

theorem packBitsExact_foldl (acc : Nat) (bits : List Bool) :
    bits.foldl (fun a b => a * 2 + if b then 1 else 0) acc =
      acc * 2 ^ bits.length + packBitsExact bits := by
  induction bits generalizing acc with
  | nil => simp [packBitsExact]
  | cons b bs ih =>
    simp only [List.foldl_cons, List.length_cons, packBitsExact]
    rw [ih (acc * 2 + if b then 1 else 0), ih (0 * 2 + if b then 1 else 0)]
    have hpow : 2 ^ (bs.length + 1) = 2 * 2 ^ bs.length := Nat.pow_succ'
    rw [hpow]
    cases b <;> simp only [Bool.false_eq_true, ↓reduceIte, Nat.add_zero, Nat.zero_add,
      Nat.zero_mul, Nat.one_mul, Nat.add_mul, Nat.mul_assoc]
    omega

/-- **Exact MSB-first packing produces a value strictly below `2 ^ bits.length` (H-B2).** -/
theorem packBitsExact_lt_two_pow (bits : List Bool) :
    packBitsExact bits < 2 ^ bits.length := by
  induction bits with
  | nil => decide
  | cons b bs ih =>
    simp only [packBitsExact, List.foldl_cons, List.length_cons]
    rw [packBitsExact_foldl]
    have hpow : 2 ^ (bs.length + 1) = 2 * 2 ^ bs.length := Nat.pow_succ'
    cases b <;> simp <;> omega

/-- **Exact MSB-first packing sets the LSB directly from the final bit (H-B2).** -/
theorem packBitsExact_snoc_lsb (pre : List Bool) (last : Bool) :
    packBitsExact (pre ++ [last]) % 2 = if last then 1 else 0 := by
  simp only [packBitsExact, List.foldl_append, List.foldl_cons, List.foldl_nil]
  cases last <;> simp

/-- 80-bit Grain LFSR initial state prefix: bits `0..1` encode `field_type` (`01` = prime),
bits `2..5` encode `sbox_type` (`0000` = `x^alpha`, `0001` = `x^(-1)` per Grassi et al.). -/
def grainSeedPrefix (sboxNibble : Fin 16) : List Bool :=
  [false, true,
   (sboxNibble.val / 8) % 2 == 1,
   (sboxNibble.val / 4) % 2 == 1,
   (sboxNibble.val / 2) % 2 == 1,
   sboxNibble.val % 2 == 1]

/-- **Poseidon `x^5` S-box nibble `0000` differs from `x^(-1)` nibble `0001` at bit 5 (H-B2).** -/
theorem grain_sbox_nibble_x5_ne_inv :
    grainSeedPrefix ⟨0, by decide⟩ = [false, true, false, false, false, false] ∧
    grainSeedPrefix ⟨1, by decide⟩ = [false, true, false, false, false, true] ∧
    grainSeedPrefix ⟨0, by decide⟩ ≠ grainSeedPrefix ⟨1, by decide⟩ := by
  decide

end HB2GrainLfsr

/-! ## 16. M-B1 — Plonkish wide range checks (`bits > 16`) via `enforceNRange` (PR #129) -/

section MB1PlonkishWideRange

/-- **Truncating a wide range check (`bits = 32`) to the 16-bit lookup table cap rejects valid
values (`2^16 < 2^32`), while omitting the check leaves values unconstrained (M-B1).** -/
theorem plonkish_lookup_cap_insufficient_for_wide :
    2 ^ 16 < 2 ^ 32 ∧
    (∃ x : Nat, x < 2 ^ 32 ∧ ¬ x < 2 ^ 16) :=
  ⟨by decide, ⟨2 ^ 16, by decide, by decide⟩⟩

/-- **Delegating `bits > 16` to `enforceNRange` is sound and bit-unique (M-B1).**
Directly invokes the real `Achronyme.Gadgets.plonkEnforceNRange_sound` and
`plonkEnforceNRange_bits_unique` theorems on `PlonkishCircuit (Fp p)`. -/
theorem plonkish_wide_range_check_sound {p : Nat} [FactPrime p]
    (circ : PlonkishCircuit (Fp p)) (T₁ T₂ : Table (Fp p))
    (cell : CellRef) (bits row : Nat)
    (hwide : 16 < bits) (hp : 2 ^ bits ≤ p)
    (h₁ : PlonkSat circ T₁) (h₂ : PlonkSat circ T₂)
    (hem : circ.EmitsAll (enforceNRange p cell bits row))
    (hval : cellVal T₁ cell = cellVal T₂ cell) :
    (cellVal T₁ cell).val < 2 ^ bits ∧
    (∀ i, i < bits → IsBool (T₁ .a (row + 2 * i)) ∧
      (T₁ .a (row + 2 * i)).val = ((cellVal T₁ cell).val / 2 ^ i) % 2) ∧
    (∀ i, i < bits → T₁ .a (row + 2 * i) = T₂ .a (row + 2 * i)) := by
  have hpos : 0 < bits := by omega
  have hs := plonkEnforceNRange_sound circ T₁ cell bits row hpos hp h₁ hem
  have hu := plonkEnforceNRange_bits_unique circ T₁ T₂ cell bits row hpos hp h₁ h₂ hem hval
  exact ⟨hs.1, hs.2, hu⟩

/-- Concrete field bounds across all three Achronyme scalar fields (BN254, BLS12-381, Goldilocks). -/
theorem plonkish_wide_range_bounds_ok :
    (2 ^ 32 ≤ pBN254 ∧ 2 ^ 64 ≤ pBN254 ∧ 2 ^ 128 ≤ pBN254 ∧ 2 ^ 253 ≤ pBN254) ∧
    (2 ^ 32 ≤ pBLS381 ∧ 2 ^ 64 ≤ pBLS381 ∧ 2 ^ 128 ≤ pBLS381 ∧ 2 ^ 254 ≤ pBLS381) ∧
    (2 ^ 32 ≤ pGoldilocks ∧ 2 ^ 63 ≤ pGoldilocks) := by
  decide

end MB1PlonkishWideRange

end Achronyme.Soundness.Audit020
