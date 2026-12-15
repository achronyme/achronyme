import Achronyme.Gadgets.Poseidon
import Achronyme.Bridge.SpecCheck

/-
  `poseidon-check` — certified Rust ↔ Lean translation validation for Poseidon.

  The Rust side dumps the real `constraints::poseidon::PoseidonParams` (round constants and
  MDS matrix as decimal residues) and the real R1CS constraints emitted by
  `poseidon_permutation_circuit` / `poseidon_hash_circuit` (`constraints/src/poseidon/
  circuit.rs`) and by the `PoseidonHash` arm of `zkc::R1CSCompiler`
  (`zkc/src/r1cs_backend/dispatch.rs`: `materialize_lc` on both operands, then the hash
  circuit). This file provides

  * `RawPoseidonParams` / `rawParamsValid` / `toFpParams`: the dumped parameters and their
    interpretation as `Gadgets.PoseidonParams (Fp p)`;
  * `Nat`-coefficient ("raw") mirrors `raw*` of every definition of
    `Achronyme/Gadgets/Poseidon.lean`, with the proofs (`toFpSystem_raw*`) that their `Fp p`
    image is *exactly* the specification proved sound there;
  * a `Nat` evaluator `rawPoseidonHashNative` and the proof that it computes
    `poseidonHashNative`;
  * the decision procedures `rawCheckPoseidonHash` / `rawCheckPoseidonPerm` /
    `rawCheckPoseidonNative` run by the `poseidon-check` executable and what a passing check
    proves (`rawCheckPoseidon*_sound`, `_output_unique`, `_complete`).

  As in `SpecCheck.lean`, primality of the modulus is a hypothesis (`[FactPrime p]`) of the
  theorems; the executable only performs arithmetic modulo `p`.

  Modelling note: the wire-allocation counters (`raw*Next`, `rawPoseidonPermOutVars`,
  `rawPoseidonHashOut`) mirror the `Gadgets` definitions one to one, hence take the same
  arguments (modulus and input wires included) even though only list lengths matter.
-/

namespace Achronyme.Bridge

open Achronyme.Field Achronyme.R1CS Achronyme.Gadgets

/-! ## Raw parameters -/

/-- `PoseidonParams<F>` as dumped by Rust: decimal residues. -/
structure RawPoseidonParams where
  /-- State width. -/
  t : Nat
  /-- Number of full rounds. -/
  rF : Nat
  /-- Number of partial rounds. -/
  rP : Nat
  /-- S-box exponent. -/
  alpha : Nat
  /-- `round_constants`, length `(rF + rP) * t`, indexed `r * t + i`. -/
  rc : Array Nat
  /-- `mds`, row-major, length `t * t`, indexed `i * t + j`. -/
  mds : Array Nat

/-- Well-formedness of dumped parameters for the modulus `p`. In particular
`gcd(alpha, p - 1) = 1` (the S-box is a permutation), which rejects `alpha = 5` over
Goldilocks. -/
def rawParamsValid (p : Nat) (rp : RawPoseidonParams) : Bool :=
  decide (2 ≤ p) &&
  decide (rp.t = 3) &&
  decide (0 < rp.rF) &&
  decide (rp.rF % 2 = 0) &&
  (decide (rp.alpha = 5) || decide (rp.alpha = 7)) &&
  decide (Nat.gcd rp.alpha (p - 1) = 1) &&
  decide (rp.rc.size = (rp.rF + rp.rP) * rp.t) &&
  decide (rp.mds.size = rp.t * rp.t) &&
  rp.rc.all (fun c => decide (c < p)) &&
  rp.mds.all (fun c => decide (c < p))

/-- The S-box exponent as a `SboxAlpha`. -/
def rawAlpha (rp : RawPoseidonParams) : SboxAlpha :=
  if rp.alpha = 5 then .alpha5 else .alpha7

/-- `round_constants[r * t + i]`. -/
def rawRC (rp : RawPoseidonParams) (r i : Nat) : Nat := rp.rc.getD (r * rp.t + i) 0

/-- `mds[i][j]`. -/
def rawMds (rp : RawPoseidonParams) (i j : Nat) : Nat := rp.mds.getD (i * rp.t + j) 0

/-- `r < half_f || r >= half_f + r_p`. -/
def rawIsFullRound (rp : RawPoseidonParams) (r : Nat) : Bool :=
  decide (r < rp.rF / 2) || decide (rp.rF / 2 + rp.rP ≤ r)

/-- `total_rounds`; equal to `rF + rP` for valid parameters (`rF` even). -/
def rawTotalRounds (rp : RawPoseidonParams) : Nat := 2 * (rp.rF / 2) + rp.rP

/-- The dumped parameters read over `Fp p`. -/
def toFpParams (p : Nat) [FactPrime p] (rp : RawPoseidonParams) : PoseidonParams (Fp p) where
  t := rp.t
  halfF := rp.rF / 2
  rP := rp.rP
  alpha := rawAlpha rp
  roundConstants := fun r i => Fp.ofNat p (rawRC rp r i)
  mds := fun i j => Fp.ofNat p (rawMds rp i j)

theorem rawParamsValid_t {p : Nat} {rp : RawPoseidonParams} (h : rawParamsValid p rp = true) :
    rp.t = 3 := by
  unfold rawParamsValid at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1.1.1.1.1.1.1.1.2

theorem rawParamsValid_gcd {p : Nat} {rp : RawPoseidonParams}
    (h : rawParamsValid p rp = true) : Nat.gcd rp.alpha (p - 1) = 1 := by
  unfold rawParamsValid at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1.1.1.1.2

theorem rawParamsValid_rF {p : Nat} {rp : RawPoseidonParams} (h : rawParamsValid p rp = true) :
    0 < rp.rF ∧ rp.rF % 2 = 0 := by
  unfold rawParamsValid at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.2⟩

/-- For valid parameters the round count is `rF + rP`, as in Rust. -/
theorem rawTotalRounds_eq {p : Nat} {rp : RawPoseidonParams} (h : rawParamsValid p rp = true) :
    rawTotalRounds rp = rp.rF + rp.rP := by
  have h2 := (rawParamsValid_rF h).2
  unfold rawTotalRounds
  omega

/-! ## Raw specification builders (mirrors of `Gadgets/Poseidon.lean`) -/

/-- `impl Mul<FieldElement>`: scale every coefficient modulo `p`. -/
def rawScale (p : Nat) (lc : RawLC) (s : Nat) : RawLC :=
  lc.map (fun t => (t.1, (t.2 * s) % p))

/-- Mirror of `sbox5Spec`. -/
def rawSbox5Spec (x : RawLC) (x2 x4 x5 : Var) : RawSystem :=
  [(x, x, rawFromVar x2),
   (rawFromVar x2, rawFromVar x2, rawFromVar x4),
   (rawFromVar x4, x, rawFromVar x5)]

/-- Mirror of `sbox7Spec`. -/
def rawSbox7Spec (x : RawLC) (x2 x3 x6 x7 : Var) : RawSystem :=
  [(x, x, rawFromVar x2),
   (rawFromVar x2, x, rawFromVar x3),
   (rawFromVar x3, rawFromVar x3, rawFromVar x6),
   (rawFromVar x6, x, rawFromVar x7)]

/-- Mirror of `sboxSpec`. -/
def rawSboxSpec (alpha : SboxAlpha) (x : RawLC) (n : Var) : RawSystem :=
  match alpha with
  | .alpha5 => rawSbox5Spec x n (n + 1) (n + 2)
  | .alpha7 => rawSbox7Spec x n (n + 1) (n + 2) (n + 3)

/-- Mirror of `sboxAllSys`. -/
def rawSboxAllSys (alpha : SboxAlpha) : Var → List RawLC → RawSystem
  | _, [] => []
  | n, x :: xs => rawSboxSpec alpha x n ++ rawSboxAllSys alpha (n + sboxWidth alpha) xs

/-- Mirror of `sboxAllOut`. -/
def rawSboxAllOut (alpha : SboxAlpha) : Var → List RawLC → List RawLC
  | _, [] => []
  | n, _ :: xs => rawFromVar (sboxOut alpha n) :: rawSboxAllOut alpha (n + sboxWidth alpha) xs

/-- Mirror of `sboxAllNext`. -/
def rawSboxAllNext (alpha : SboxAlpha) : Var → List RawLC → Var
  | n, [] => n
  | n, _ :: xs => rawSboxAllNext alpha (n + sboxWidth alpha) xs

/-- Mirror of `sboxFirstSys`. -/
def rawSboxFirstSys (alpha : SboxAlpha) (n : Var) : List RawLC → RawSystem
  | [] => []
  | x :: _ => rawSboxSpec alpha x n

/-- Mirror of `sboxFirstOut`. -/
def rawSboxFirstOut (alpha : SboxAlpha) (n : Var) : List RawLC → List RawLC
  | [] => []
  | _ :: xs => rawFromVar (sboxOut alpha n) :: xs

/-- Mirror of `sboxLayerSys`. -/
def rawSboxLayerSys (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List RawLC) :
    RawSystem :=
  match isFull with
  | true => rawSboxAllSys alpha n st
  | false => rawSboxFirstSys alpha n st

/-- Mirror of `sboxLayerOut`. -/
def rawSboxLayerOut (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List RawLC) :
    List RawLC :=
  match isFull with
  | true => rawSboxAllOut alpha n st
  | false => rawSboxFirstOut alpha n st

/-- Mirror of `sboxLayerNext`. -/
def rawSboxLayerNext (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List RawLC) : Var :=
  match isFull with
  | true => rawSboxAllNext alpha n st
  | false => n + sboxWidth alpha

/-- Mirror of `addRCLCFrom`. -/
def rawAddRCLCFrom (p : Nat) (rc : Nat → Nat) : Nat → List RawLC → List RawLC
  | _, [] => []
  | i, x :: xs => rawAdd x (rawFromConst p (rc i)) :: rawAddRCLCFrom p rc (i + 1) xs

/-- Mirror of `addRCLC`. -/
def rawAddRCLC (p : Nat) (rp : RawPoseidonParams) (r : Nat) (st : List RawLC) : List RawLC :=
  rawAddRCLCFrom p (rawRC rp r) 0 st

/-- Mirror of `mdsDotLC`: `Σ_j mds[i][j] * state[j]`. -/
def rawMdsDotLC (p : Nat) (row : Nat → Nat) : Nat → List RawLC → RawLC
  | _, [] => []
  | j, x :: xs => rawAdd (rawScale p x (row j)) (rawMdsDotLC p row (j + 1) xs)

/-- Mirror of `mdsLayerLC`. -/
def rawMdsLayerLC (p : Nat) (rp : RawPoseidonParams) (st : List RawLC) : List RawLC :=
  (List.range rp.t).map (fun i => rawMdsDotLC p (rawMds rp i) 0 st)

/-- Mirror of `materializeSys`. -/
def rawMaterializeSys : Var → List RawLC → RawSystem
  | _, [] => []
  | n, x :: xs => rawMaterialize x n :: rawMaterializeSys (n + 1) xs

/-- Mirror of `materializeVars`. -/
def rawMaterializeVars : Var → List RawLC → List Var
  | _, [] => []
  | n, _ :: xs => n :: rawMaterializeVars (n + 1) xs

/-- Mirror of `materializeOut`. -/
def rawMaterializeOut (n : Var) (xs : List RawLC) : List RawLC :=
  (rawMaterializeVars n xs).map rawFromVar

/-- Mirror of `materializeTailSys`. -/
def rawMaterializeTailSys (n : Var) : List RawLC → RawSystem
  | [] => []
  | _ :: xs => rawMaterializeSys n xs

/-- Mirror of `materializeTailOut`. -/
def rawMaterializeTailOut (n : Var) : List RawLC → List RawLC
  | [] => []
  | x :: xs => x :: rawMaterializeOut n xs

/-- Mirror of `matLayerSys`: partial-round tail materialization. -/
def rawMatLayerSys (isFull : Bool) (n : Var) (l : List RawLC) : RawSystem :=
  match isFull with
  | true => []
  | false => rawMaterializeTailSys n l

/-- Mirror of `matLayerOut`. -/
def rawMatLayerOut (isFull : Bool) (n : Var) (l : List RawLC) : List RawLC :=
  match isFull with
  | true => l
  | false => rawMaterializeTailOut n l

/-- Mirror of `matLayerNext`. -/
def rawMatLayerNext (isFull : Bool) (n : Var) (l : List RawLC) : Var :=
  match isFull with
  | true => n
  | false => n + l.tail.length

/-- Mirror of `roundPre`. -/
def rawRoundPre (p : Nat) (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    List RawLC :=
  rawMdsLayerLC p rp (rawSboxLayerOut (rawAlpha rp) (rawIsFullRound rp r) n (rawAddRCLC p rp r st))

/-- Mirror of `roundMid`. -/
def rawRoundMid (p : Nat) (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    Var :=
  rawSboxLayerNext (rawAlpha rp) (rawIsFullRound rp r) n (rawAddRCLC p rp r st)

/-- Mirror of `roundSys`. -/
def rawRoundSys (p : Nat) (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    RawSystem :=
  rawSboxLayerSys (rawAlpha rp) (rawIsFullRound rp r) n (rawAddRCLC p rp r st) ++
    rawMatLayerSys (rawIsFullRound rp r) (rawRoundMid p rp r n st) (rawRoundPre p rp r n st)

/-- Mirror of `roundOut`. -/
def rawRoundOut (p : Nat) (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    List RawLC :=
  rawMatLayerOut (rawIsFullRound rp r) (rawRoundMid p rp r n st) (rawRoundPre p rp r n st)

/-- Mirror of `roundNext`. -/
def rawRoundNext (p : Nat) (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    Var :=
  rawMatLayerNext (rawIsFullRound rp r) (rawRoundMid p rp r n st) (rawRoundPre p rp r n st)

/-- Mirror of `roundsSys`. -/
def rawRoundsSys (p : Nat) (rp : RawPoseidonParams) : Nat → Nat → Var → List RawLC → RawSystem
  | _, 0, _, _ => []
  | r, k + 1, n, st =>
    rawRoundSys p rp r n st ++
      rawRoundsSys p rp (r + 1) k (rawRoundNext p rp r n st) (rawRoundOut p rp r n st)

/-- Mirror of `roundsOut`. -/
def rawRoundsOut (p : Nat) (rp : RawPoseidonParams) :
    Nat → Nat → Var → List RawLC → List RawLC
  | _, 0, _, st => st
  | r, k + 1, n, st =>
    rawRoundsOut p rp (r + 1) k (rawRoundNext p rp r n st) (rawRoundOut p rp r n st)

/-- Mirror of `roundsNext`. -/
def rawRoundsNext (p : Nat) (rp : RawPoseidonParams) : Nat → Nat → Var → List RawLC → Var
  | _, 0, n, _ => n
  | r, k + 1, n, st =>
    rawRoundsNext p rp (r + 1) k (rawRoundNext p rp r n st) (rawRoundOut p rp r n st)

/-- Mirror of `poseidonPermSpec` (`poseidon_permutation_circuit`). -/
def rawPoseidonPermSpec (p : Nat) (rp : RawPoseidonParams) (n : Var) (inVars : List Var) :
    RawSystem :=
  rawRoundsSys p rp 0 (rawTotalRounds rp) n (inVars.map rawFromVar) ++
    rawMaterializeSys (rawRoundsNext p rp 0 (rawTotalRounds rp) n (inVars.map rawFromVar))
      (rawRoundsOut p rp 0 (rawTotalRounds rp) n (inVars.map rawFromVar))

/-- Mirror of `poseidonPermOutVars` (`output_vars`). -/
def rawPoseidonPermOutVars (p : Nat) (rp : RawPoseidonParams) (n : Var) (inVars : List Var) :
    List Var :=
  rawMaterializeVars (rawRoundsNext p rp 0 (rawTotalRounds rp) n (inVars.map rawFromVar))
    (rawRoundsOut p rp 0 (rawTotalRounds rp) n (inVars.map rawFromVar))

/-- Mirror of `poseidonHashSpec` (`poseidon_hash_circuit`): `cap * 1 = 0` with `cap = n`,
then the permutation over `[cap, left, right]` allocated from `n + 1`. -/
def rawPoseidonHashSpec (p : Nat) (rp : RawPoseidonParams) (n leftVar rightVar : Var) :
    RawSystem :=
  rawEq (rawFromVar n) [] :: rawPoseidonPermSpec p rp (n + 1) [n, leftVar, rightVar]

/-- Mirror of `poseidonHashOut` (`output_vars[0]`). -/
def rawPoseidonHashOut (p : Nat) (rp : RawPoseidonParams) (n leftVar rightVar : Var) : Var :=
  (rawPoseidonPermOutVars p rp (n + 1) [n, leftVar, rightVar]).headD 0

/-- `R1CSCompiler::materialize_lc`: the operand itself when it is a single wire, otherwise
a fresh wire `n` with `lc * 1 = n`. Returns `(constraints, wire, next counter)`. -/
def rawMatLC (p : Nat) (lc : RawLC) (n : Var) : RawSystem × Var × Var :=
  match rawAsSingleVar p lc with
  | some v => ([], v, n)
  | none => ([rawMaterialize lc n], n, n + 1)

/-- The `PoseidonHash` instruction as emitted by `zkc` (`dispatch.rs`): materialize the
left operand, materialize the right operand, then the hash circuit. Returns
`(constraints, capacity wire, output wire)`. -/
def rawPoseidonHashEmittedSpec (p : Nat) (rp : RawPoseidonParams) (n0 : Var)
    (leftLC rightLC : RawLC) : RawSystem × Var × Var :=
  let l := rawMatLC p leftLC n0
  let r := rawMatLC p rightLC l.2.2
  (l.1 ++ r.1 ++ rawPoseidonHashSpec p rp r.2.2 l.2.1 r.2.1, r.2.2,
    rawPoseidonHashOut p rp r.2.2 l.2.1 r.2.1)

/-! ## Raw native evaluator -/

/-- `x^alpha mod p` by explicit multiplication. -/
def rawSboxNat (p : Nat) (alpha : SboxAlpha) (x : Nat) : Nat :=
  match alpha with
  | .alpha5 => x * x % p * x % p * x % p * x % p
  | .alpha7 => x * x % p * x % p * x % p * x % p * x % p * x % p

/-- Mirror of `addRCFrom`. -/
def rawAddRCNatFrom (p : Nat) (rc : Nat → Nat) : Nat → List Nat → List Nat
  | _, [] => []
  | i, x :: xs => (x + rc i) % p :: rawAddRCNatFrom p rc (i + 1) xs

/-- Mirror of `sboxFirst`. -/
def rawSboxFirstNat (p : Nat) (alpha : SboxAlpha) : List Nat → List Nat
  | [] => []
  | x :: xs => rawSboxNat p alpha x :: xs

/-- Mirror of `sboxLayer`. -/
def rawSboxLayerNat (p : Nat) (alpha : SboxAlpha) (isFull : Bool) (st : List Nat) : List Nat :=
  match isFull with
  | true => st.map (rawSboxNat p alpha)
  | false => rawSboxFirstNat p alpha st

/-- Mirror of `mdsDot`. -/
def rawMdsDotNat (p : Nat) (row : Nat → Nat) : Nat → List Nat → Nat
  | _, [] => 0
  | j, x :: xs => (row j * x + rawMdsDotNat p row (j + 1) xs) % p

/-- Mirror of `mdsLayer`. -/
def rawMdsLayerNat (p : Nat) (rp : RawPoseidonParams) (st : List Nat) : List Nat :=
  (List.range rp.t).map (fun i => rawMdsDotNat p (rawMds rp i) 0 st)

/-- Mirror of `poseidonRoundNative`. -/
def rawRoundNat (p : Nat) (rp : RawPoseidonParams) (r : Nat) (st : List Nat) : List Nat :=
  rawMdsLayerNat p rp
    (rawSboxLayerNat p (rawAlpha rp) (rawIsFullRound rp r) (rawAddRCNatFrom p (rawRC rp r) 0 st))

/-- Mirror of `poseidonRoundsNative`. -/
def rawRoundsNat (p : Nat) (rp : RawPoseidonParams) : Nat → Nat → List Nat → List Nat
  | _, 0, st => st
  | r, k + 1, st => rawRoundsNat p rp (r + 1) k (rawRoundNat p rp r st)

/-- Mirror of `poseidonPermNative`. -/
def rawPoseidonPermNative (p : Nat) (rp : RawPoseidonParams) (st : List Nat) : List Nat :=
  rawRoundsNat p rp 0 (rawTotalRounds rp) st

/-- The 2-to-1 hash computed with `Nat` arithmetic modulo `p`. -/
def rawPoseidonHashNative (p : Nat) (rp : RawPoseidonParams) (leftVal rightVal : Nat) : Nat :=
  (rawPoseidonPermNative p rp [0, leftVal, rightVal]).headD 0 % p

/-! ## Checkers -/

/-- `poseidon_hash` case: parameters valid, capacity/output wires as predicted, and the
emitted constraints canonically equal to the specification. -/
def rawCheckPoseidonHash (p : Nat) (rp : RawPoseidonParams) (n0 capVar outVar : Var)
    (leftLC rightLC : RawLC) (emitted : RawSystem) : Bool :=
  rawParamsValid p rp &&
  decide (capVar = (rawPoseidonHashEmittedSpec p rp n0 leftLC rightLC).2.1) &&
  decide (outVar = (rawPoseidonHashEmittedSpec p rp n0 leftLC rightLC).2.2) &&
  rawSystemCanonEq p emitted (rawPoseidonHashEmittedSpec p rp n0 leftLC rightLC).1

/-- `poseidon_perm` case. -/
def rawCheckPoseidonPerm (p : Nat) (rp : RawPoseidonParams) (n0 : Var)
    (inVars outVars : List Var) (emitted : RawSystem) : Bool :=
  rawParamsValid p rp &&
  decide (inVars.length = 3) &&
  decide (outVars = rawPoseidonPermOutVars p rp n0 inVars) &&
  rawSystemCanonEq p emitted (rawPoseidonPermSpec p rp n0 inVars)

/-- `NATIVE` case. -/
def rawCheckPoseidonNative (p : Nat) (rp : RawPoseidonParams) (l r expected : Nat) : Bool :=
  rawParamsValid p rp && decide (l < p) && decide (r < p) && decide (expected < p) &&
  decide (rawPoseidonHashNative p rp l r = expected)

/-! ## Interpretation in `Fp p` -/

section Bridge

variable {p : Nat} [FactPrime p]

/-- A raw state read over `Fp p`. -/
def toFpState (p : Nat) [FactPrime p] (st : List RawLC) : List (LC (Fp p)) :=
  st.map (toFpLC p)

theorem toFpState_cons (x : RawLC) (xs : List RawLC) :
    toFpState p (x :: xs) = toFpLC p x :: toFpState p xs := rfl

theorem toFpLC_rawScale (lc : RawLC) (s : Nat) :
    toFpLC p (rawScale p lc s) = LC.scale (toFpLC p lc) (Fp.ofNat p s) := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    show (v, Fp.ofNat p ((c * s) % p)) :: toFpLC p (rawScale p rest s) =
      (v, Fp.ofNat p c * Fp.ofNat p s) :: LC.scale (toFpLC p rest) (Fp.ofNat p s)
    rw [ih, ofNat_mod, Fp.ofNat_mul]

theorem toFpSystem_rawSboxSpec (alpha : SboxAlpha) (x : RawLC) (n : Var) :
    toFpSystem p (rawSboxSpec alpha x n) = sboxSpec alpha (toFpLC p x) n := by
  cases alpha with
  | alpha5 =>
    show [toFpConstraint p (x, x, rawFromVar n),
        toFpConstraint p (rawFromVar n, rawFromVar n, rawFromVar (n + 1)),
        toFpConstraint p (rawFromVar (n + 1), x, rawFromVar (n + 2))] =
      sbox5Spec (toFpLC p x) n (n + 1) (n + 2)
    unfold toFpConstraint sbox5Spec
    simp only [toFpLC_rawFromVar]
  | alpha7 =>
    show [toFpConstraint p (x, x, rawFromVar n),
        toFpConstraint p (rawFromVar n, x, rawFromVar (n + 1)),
        toFpConstraint p (rawFromVar (n + 1), rawFromVar (n + 1), rawFromVar (n + 2)),
        toFpConstraint p (rawFromVar (n + 2), x, rawFromVar (n + 3))] =
      sbox7Spec (toFpLC p x) n (n + 1) (n + 2) (n + 3)
    unfold toFpConstraint sbox7Spec
    simp only [toFpLC_rawFromVar]

theorem toFpSystem_rawSboxAllSys (alpha : SboxAlpha) (xs : List RawLC) :
    ∀ n : Var, toFpSystem p (rawSboxAllSys alpha n xs) =
      sboxAllSys alpha n (toFpState p xs) := by
  induction xs with
  | nil =>
    intro n
    rfl
  | cons x xs ih =>
    intro n
    show toFpSystem p (rawSboxSpec alpha x n ++ rawSboxAllSys alpha (n + sboxWidth alpha) xs) =
      sboxSpec alpha (toFpLC p x) n ++ sboxAllSys alpha (n + sboxWidth alpha) (toFpState p xs)
    rw [toFpSystem_append, toFpSystem_rawSboxSpec, ih]

theorem toFpState_rawSboxAllOut (alpha : SboxAlpha) (xs : List RawLC) :
    ∀ n : Var, toFpState p (rawSboxAllOut alpha n xs) =
      sboxAllOut alpha n (toFpState p xs) := by
  induction xs with
  | nil =>
    intro n
    rfl
  | cons x xs ih =>
    intro n
    show toFpLC p (rawFromVar (sboxOut alpha n)) ::
        toFpState p (rawSboxAllOut alpha (n + sboxWidth alpha) xs) =
      LC.fromVar (sboxOut alpha n) :: sboxAllOut alpha (n + sboxWidth alpha) (toFpState p xs)
    rw [ih, toFpLC_rawFromVar]

theorem rawSboxAllNext_eq (alpha : SboxAlpha) (xs : List RawLC) :
    ∀ n : Var, rawSboxAllNext alpha n xs = sboxAllNext alpha n (toFpState p xs) := by
  induction xs with
  | nil =>
    intro n
    rfl
  | cons x xs ih =>
    intro n
    exact ih (n + sboxWidth alpha)

theorem toFpSystem_rawSboxLayerSys (alpha : SboxAlpha) (isFull : Bool) (n : Var)
    (st : List RawLC) :
    toFpSystem p (rawSboxLayerSys alpha isFull n st) =
      sboxLayerSys alpha isFull n (toFpState p st) := by
  cases isFull with
  | true => exact toFpSystem_rawSboxAllSys alpha st n
  | false =>
    cases st with
    | nil => rfl
    | cons x xs => exact toFpSystem_rawSboxSpec alpha x n

theorem toFpState_rawSboxLayerOut (alpha : SboxAlpha) (isFull : Bool) (n : Var)
    (st : List RawLC) :
    toFpState p (rawSboxLayerOut alpha isFull n st) =
      sboxLayerOut alpha isFull n (toFpState p st) := by
  cases isFull with
  | true => exact toFpState_rawSboxAllOut alpha st n
  | false =>
    cases st with
    | nil => rfl
    | cons x xs =>
      show toFpLC p (rawFromVar (sboxOut alpha n)) :: toFpState p xs =
        LC.fromVar (sboxOut alpha n) :: toFpState p xs
      rw [toFpLC_rawFromVar]

theorem rawSboxLayerNext_eq (alpha : SboxAlpha) (isFull : Bool) (n : Var) (st : List RawLC) :
    rawSboxLayerNext alpha isFull n st = sboxLayerNext alpha isFull n (toFpState p st) := by
  cases isFull with
  | true => exact rawSboxAllNext_eq alpha st n
  | false => rfl

theorem toFpState_rawAddRCLCFrom (rc : Nat → Nat) (st : List RawLC) :
    ∀ i : Nat, toFpState p (rawAddRCLCFrom p rc i st) =
      addRCLCFrom (fun k => Fp.ofNat p (rc k)) i (toFpState p st) := by
  induction st with
  | nil =>
    intro i
    rfl
  | cons x xs ih =>
    intro i
    show toFpLC p (rawAdd x (rawFromConst p (rc i))) ::
        toFpState p (rawAddRCLCFrom p rc (i + 1) xs) =
      LC.add (toFpLC p x) (LC.fromConst (Fp.ofNat p (rc i))) ::
        addRCLCFrom (fun k => Fp.ofNat p (rc k)) (i + 1) (toFpState p xs)
    rw [ih, toFpLC_rawAdd, toFpLC_rawFromConst]

theorem toFpState_rawAddRCLC (rp : RawPoseidonParams) (r : Nat) (st : List RawLC) :
    toFpState p (rawAddRCLC p rp r st) = addRCLC (toFpParams p rp) r (toFpState p st) :=
  toFpState_rawAddRCLCFrom (rawRC rp r) st 0

theorem toFpLC_rawMdsDotLC (row : Nat → Nat) (st : List RawLC) :
    ∀ j : Nat, toFpLC p (rawMdsDotLC p row j st) =
      mdsDotLC (fun k => Fp.ofNat p (row k)) j (toFpState p st) := by
  induction st with
  | nil =>
    intro j
    rfl
  | cons x xs ih =>
    intro j
    show toFpLC p (rawAdd (rawScale p x (row j)) (rawMdsDotLC p row (j + 1) xs)) =
      LC.add (LC.scale (toFpLC p x) (Fp.ofNat p (row j)))
        (mdsDotLC (fun k => Fp.ofNat p (row k)) (j + 1) (toFpState p xs))
    rw [toFpLC_rawAdd, toFpLC_rawScale, ih]

theorem toFpState_rawMdsLayerLC (rp : RawPoseidonParams) (st : List RawLC) :
    toFpState p (rawMdsLayerLC p rp st) = mdsLayerLC (toFpParams p rp) (toFpState p st) := by
  unfold toFpState rawMdsLayerLC mdsLayerLC
  rw [List.map_map]
  exact List.map_congr_left (fun i _ => toFpLC_rawMdsDotLC (rawMds rp i) st 0)

theorem toFpSystem_rawMaterializeSys (xs : List RawLC) :
    ∀ n : Var, toFpSystem p (rawMaterializeSys n xs) = materializeSys n (toFpState p xs) := by
  induction xs with
  | nil =>
    intro n
    rfl
  | cons x xs ih =>
    intro n
    show toFpConstraint p (rawMaterialize x n) :: toFpSystem p (rawMaterializeSys (n + 1) xs) =
      materializeConstraint (toFpLC p x) n :: materializeSys (n + 1) (toFpState p xs)
    rw [toFpConstraint_rawMaterialize, ih]

theorem rawMaterializeVars_eq (xs : List RawLC) :
    ∀ n : Var, rawMaterializeVars n xs = materializeVars n (toFpState p xs) := by
  induction xs with
  | nil =>
    intro n
    rfl
  | cons x xs ih =>
    intro n
    show n :: rawMaterializeVars (n + 1) xs = n :: materializeVars (n + 1) (toFpState p xs)
    rw [ih]

theorem toFpState_map_rawFromVar (vars : List Var) :
    toFpState p (vars.map rawFromVar) = vars.map (LC.fromVar (F := Fp p)) := by
  unfold toFpState
  rw [List.map_map]
  exact List.map_congr_left (fun v _ => toFpLC_rawFromVar v)

theorem toFpState_rawMaterializeOut (n : Var) (xs : List RawLC) :
    toFpState p (rawMaterializeOut n xs) = materializeOut n (toFpState p xs) := by
  unfold rawMaterializeOut materializeOut
  rw [toFpState_map_rawFromVar, rawMaterializeVars_eq (p := p)]

theorem toFpSystem_rawMatLayerSys (isFull : Bool) (n : Var) (l : List RawLC) :
    toFpSystem p (rawMatLayerSys isFull n l) = matLayerSys isFull n (toFpState p l) := by
  cases isFull with
  | true => rfl
  | false =>
    cases l with
    | nil => rfl
    | cons x xs => exact toFpSystem_rawMaterializeSys xs n

theorem toFpState_rawMatLayerOut (isFull : Bool) (n : Var) (l : List RawLC) :
    toFpState p (rawMatLayerOut isFull n l) = matLayerOut isFull n (toFpState p l) := by
  cases isFull with
  | true => rfl
  | false =>
    cases l with
    | nil => rfl
    | cons x xs =>
      show toFpLC p x :: toFpState p (rawMaterializeOut n xs) =
        toFpLC p x :: materializeOut n (toFpState p xs)
      rw [toFpState_rawMaterializeOut]

theorem rawMatLayerNext_eq (isFull : Bool) (n : Var) (l : List RawLC) :
    rawMatLayerNext isFull n l = matLayerNext isFull n (toFpState p l) := by
  cases isFull with
  | true => rfl
  | false =>
    cases l with
    | nil => rfl
    | cons x xs =>
      show n + xs.length = n + (toFpState p xs).length
      unfold toFpState
      rw [List.length_map]

theorem toFpState_rawRoundPre (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    toFpState p (rawRoundPre p rp r n st) = roundPre (toFpParams p rp) r n (toFpState p st) := by
  unfold rawRoundPre
  rw [toFpState_rawMdsLayerLC, toFpState_rawSboxLayerOut, toFpState_rawAddRCLC]
  rfl

theorem rawRoundMid_eq (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    rawRoundMid p rp r n st = roundMid (toFpParams p rp) r n (toFpState p st) := by
  unfold rawRoundMid
  rw [rawSboxLayerNext_eq (p := p), toFpState_rawAddRCLC]
  rfl

theorem toFpSystem_rawRoundSys (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    toFpSystem p (rawRoundSys p rp r n st) = roundSys (toFpParams p rp) r n (toFpState p st) := by
  unfold rawRoundSys
  rw [toFpSystem_append, toFpSystem_rawSboxLayerSys, toFpSystem_rawMatLayerSys,
    toFpState_rawAddRCLC, toFpState_rawRoundPre, rawRoundMid_eq]
  rfl

theorem toFpState_rawRoundOut (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    toFpState p (rawRoundOut p rp r n st) = roundOut (toFpParams p rp) r n (toFpState p st) := by
  unfold rawRoundOut
  rw [toFpState_rawMatLayerOut, toFpState_rawRoundPre, rawRoundMid_eq]
  rfl

theorem rawRoundNext_eq (rp : RawPoseidonParams) (r : Nat) (n : Var) (st : List RawLC) :
    rawRoundNext p rp r n st = roundNext (toFpParams p rp) r n (toFpState p st) := by
  unfold rawRoundNext
  rw [rawMatLayerNext_eq (p := p), toFpState_rawRoundPre, rawRoundMid_eq]
  rfl

theorem toFpSystem_rawRoundsSys (rp : RawPoseidonParams) (k : Nat) :
    ∀ (r : Nat) (n : Var) (st : List RawLC),
      toFpSystem p (rawRoundsSys p rp r k n st) =
        roundsSys (toFpParams p rp) r k n (toFpState p st) := by
  induction k with
  | zero =>
    intro r n st
    rfl
  | succ k ih =>
    intro r n st
    show toFpSystem p (rawRoundSys p rp r n st ++
        rawRoundsSys p rp (r + 1) k (rawRoundNext p rp r n st) (rawRoundOut p rp r n st)) =
      roundSys (toFpParams p rp) r n (toFpState p st) ++
        roundsSys (toFpParams p rp) (r + 1) k (roundNext (toFpParams p rp) r n (toFpState p st))
          (roundOut (toFpParams p rp) r n (toFpState p st))
    rw [toFpSystem_append, toFpSystem_rawRoundSys, ih, toFpState_rawRoundOut, rawRoundNext_eq]

theorem toFpState_rawRoundsOut (rp : RawPoseidonParams) (k : Nat) :
    ∀ (r : Nat) (n : Var) (st : List RawLC),
      toFpState p (rawRoundsOut p rp r k n st) =
        roundsOut (toFpParams p rp) r k n (toFpState p st) := by
  induction k with
  | zero =>
    intro r n st
    rfl
  | succ k ih =>
    intro r n st
    show toFpState p (rawRoundsOut p rp (r + 1) k (rawRoundNext p rp r n st)
        (rawRoundOut p rp r n st)) =
      roundsOut (toFpParams p rp) (r + 1) k (roundNext (toFpParams p rp) r n (toFpState p st))
        (roundOut (toFpParams p rp) r n (toFpState p st))
    rw [ih, toFpState_rawRoundOut, rawRoundNext_eq]

theorem rawRoundsNext_eq (rp : RawPoseidonParams) (k : Nat) :
    ∀ (r : Nat) (n : Var) (st : List RawLC),
      rawRoundsNext p rp r k n st = roundsNext (toFpParams p rp) r k n (toFpState p st) := by
  induction k with
  | zero =>
    intro r n st
    rfl
  | succ k ih =>
    intro r n st
    show rawRoundsNext p rp (r + 1) k (rawRoundNext p rp r n st) (rawRoundOut p rp r n st) =
      roundsNext (toFpParams p rp) (r + 1) k (roundNext (toFpParams p rp) r n (toFpState p st))
        (roundOut (toFpParams p rp) r n (toFpState p st))
    rw [ih, toFpState_rawRoundOut, rawRoundNext_eq]

/-- The raw permutation spec denotes `poseidonPermSpec`. -/
theorem toFpSystem_rawPoseidonPermSpec (rp : RawPoseidonParams) (n : Var) (inVars : List Var) :
    toFpSystem p (rawPoseidonPermSpec p rp n inVars) =
      poseidonPermSpec (toFpParams p rp) n inVars := by
  unfold rawPoseidonPermSpec poseidonPermSpec
  rw [toFpSystem_append, toFpSystem_rawRoundsSys, toFpSystem_rawMaterializeSys,
    toFpState_rawRoundsOut, rawRoundsNext_eq (p := p), toFpState_map_rawFromVar]
  rfl

theorem rawPoseidonPermOutVars_eq (rp : RawPoseidonParams) (n : Var) (inVars : List Var) :
    rawPoseidonPermOutVars p rp n inVars = poseidonPermOutVars (toFpParams p rp) n inVars := by
  unfold rawPoseidonPermOutVars poseidonPermOutVars
  rw [rawMaterializeVars_eq (p := p), toFpState_rawRoundsOut, rawRoundsNext_eq (p := p),
    toFpState_map_rawFromVar]
  rfl

/-- The raw hash spec denotes `poseidonHashSpec`. -/
theorem toFpSystem_rawPoseidonHashSpec (rp : RawPoseidonParams) (n leftVar rightVar : Var) :
    toFpSystem p (rawPoseidonHashSpec p rp n leftVar rightVar) =
      poseidonHashSpec (toFpParams p rp) n leftVar rightVar := by
  unfold rawPoseidonHashSpec poseidonHashSpec
  rw [toFpSystem_cons, toFpConstraint_rawEq, toFpLC_rawFromVar, toFpSystem_rawPoseidonPermSpec]
  rfl

theorem rawPoseidonHashOut_eq (rp : RawPoseidonParams) (n leftVar rightVar : Var) :
    rawPoseidonHashOut p rp n leftVar rightVar =
      poseidonHashOut (toFpParams p rp) n leftVar rightVar := by
  unfold rawPoseidonHashOut poseidonHashOut
  rw [rawPoseidonPermOutVars_eq]

/-! ### Native evaluator -/

theorem toFp_rawSboxNat (alpha : SboxAlpha) (x : Nat) :
    Fp.ofNat p (rawSboxNat p alpha x) = sboxNative alpha (Fp.ofNat p x) := by
  cases alpha with
  | alpha5 =>
    show Fp.ofNat p (x * x % p * x % p * x % p * x % p) =
      Fp.ofNat p x * Fp.ofNat p x * Fp.ofNat p x * Fp.ofNat p x * Fp.ofNat p x
    simp only [ofNat_mod, Fp.ofNat_mul]
  | alpha7 =>
    show Fp.ofNat p (x * x % p * x % p * x % p * x % p * x % p * x % p) =
      Fp.ofNat p x * Fp.ofNat p x * Fp.ofNat p x * Fp.ofNat p x * Fp.ofNat p x * Fp.ofNat p x *
        Fp.ofNat p x
    simp only [ofNat_mod, Fp.ofNat_mul]

theorem toFp_rawAddRCNatFrom (rc : Nat → Nat) (st : List Nat) :
    ∀ i : Nat, (rawAddRCNatFrom p rc i st).map (Fp.ofNat p) =
      addRCFrom (fun k => Fp.ofNat p (rc k)) i (st.map (Fp.ofNat p)) := by
  induction st with
  | nil =>
    intro i
    rfl
  | cons x xs ih =>
    intro i
    show Fp.ofNat p ((x + rc i) % p) :: (rawAddRCNatFrom p rc (i + 1) xs).map (Fp.ofNat p) =
      (Fp.ofNat p x + Fp.ofNat p (rc i)) ::
        addRCFrom (fun k => Fp.ofNat p (rc k)) (i + 1) (xs.map (Fp.ofNat p))
    rw [ih, ofNat_mod, Fp.ofNat_add]

theorem toFp_rawSboxLayerNat (alpha : SboxAlpha) (isFull : Bool) (st : List Nat) :
    (rawSboxLayerNat p alpha isFull st).map (Fp.ofNat p) =
      sboxLayer alpha isFull (st.map (Fp.ofNat p)) := by
  cases isFull with
  | true =>
    show (st.map (rawSboxNat p alpha)).map (Fp.ofNat p) =
      (st.map (Fp.ofNat p)).map (sboxNative alpha)
    rw [List.map_map, List.map_map]
    exact List.map_congr_left (fun x _ => toFp_rawSboxNat alpha x)
  | false =>
    cases st with
    | nil => rfl
    | cons x xs =>
      show Fp.ofNat p (rawSboxNat p alpha x) :: xs.map (Fp.ofNat p) =
        sboxNative alpha (Fp.ofNat p x) :: xs.map (Fp.ofNat p)
      rw [toFp_rawSboxNat]

theorem toFp_rawMdsDotNat (row : Nat → Nat) (st : List Nat) :
    ∀ j : Nat, Fp.ofNat p (rawMdsDotNat p row j st) =
      mdsDot (fun k => Fp.ofNat p (row k)) j (st.map (Fp.ofNat p)) := by
  induction st with
  | nil =>
    intro j
    exact Fp.ofNat_zero
  | cons x xs ih =>
    intro j
    show Fp.ofNat p ((row j * x + rawMdsDotNat p row (j + 1) xs) % p) =
      Fp.ofNat p (row j) * Fp.ofNat p x +
        mdsDot (fun k => Fp.ofNat p (row k)) (j + 1) (xs.map (Fp.ofNat p))
    rw [ofNat_mod, Fp.ofNat_add, Fp.ofNat_mul, ih]

theorem toFp_rawMdsLayerNat (rp : RawPoseidonParams) (st : List Nat) :
    (rawMdsLayerNat p rp st).map (Fp.ofNat p) =
      mdsLayer (toFpParams p rp) (st.map (Fp.ofNat p)) := by
  unfold rawMdsLayerNat mdsLayer
  rw [List.map_map]
  exact List.map_congr_left (fun i _ => toFp_rawMdsDotNat (rawMds rp i) st 0)

theorem toFp_rawRoundNat (rp : RawPoseidonParams) (r : Nat) (st : List Nat) :
    (rawRoundNat p rp r st).map (Fp.ofNat p) =
      poseidonRoundNative (toFpParams p rp) r (st.map (Fp.ofNat p)) := by
  unfold rawRoundNat
  rw [toFp_rawMdsLayerNat, toFp_rawSboxLayerNat, toFp_rawAddRCNatFrom]
  rfl

theorem toFp_rawRoundsNat (rp : RawPoseidonParams) (k : Nat) :
    ∀ (r : Nat) (st : List Nat), (rawRoundsNat p rp r k st).map (Fp.ofNat p) =
      poseidonRoundsNative (toFpParams p rp) r k (st.map (Fp.ofNat p)) := by
  induction k with
  | zero =>
    intro r st
    rfl
  | succ k ih =>
    intro r st
    show (rawRoundsNat p rp (r + 1) k (rawRoundNat p rp r st)).map (Fp.ofNat p) =
      poseidonRoundsNative (toFpParams p rp) (r + 1) k
        (poseidonRoundNative (toFpParams p rp) r (st.map (Fp.ofNat p)))
    rw [ih, toFp_rawRoundNat]

/-- The `Nat` permutation computes `poseidonPermNative`. -/
theorem toFp_rawPoseidonPermNative (rp : RawPoseidonParams) (st : List Nat) :
    (rawPoseidonPermNative p rp st).map (Fp.ofNat p) =
      poseidonPermNative (toFpParams p rp) (st.map (Fp.ofNat p)) :=
  toFp_rawRoundsNat rp (rawTotalRounds rp) 0 st

theorem toFp_headD (l : List Nat) :
    Fp.ofNat p (l.headD 0) = (l.map (Fp.ofNat p)).headD 0 := by
  cases l with
  | nil => exact Fp.ofNat_zero
  | cons x xs => rfl

/-- The `Nat` evaluator computes `poseidonHashNative`. -/
theorem toFp_rawPoseidonHashNative (rp : RawPoseidonParams) (l r : Nat) :
    Fp.ofNat p (rawPoseidonHashNative p rp l r) =
      poseidonHashNative (toFpParams p rp) (Fp.ofNat p l) (Fp.ofNat p r) := by
  unfold rawPoseidonHashNative poseidonHashNative
  rw [ofNat_mod, toFp_headD, toFp_rawPoseidonPermNative]
  show (poseidonPermNative (toFpParams p rp) [Fp.ofNat p 0, Fp.ofNat p l, Fp.ofNat p r]).headD 0 =
    _
  rw [Fp.ofNat_zero]

/-! ### `materialize_lc` -/

theorem lcBelow_toFpLC {n : Var} {lc : RawLC} (h : ∀ t ∈ lc, t.1 < n) :
    LCBelow n (toFpLC p lc) := by
  rintro v ⟨c, hc⟩
  obtain ⟨t, ht, heq⟩ := List.mem_map.mp hc
  have hv : t.1 = v := congrArg Prod.fst heq
  rw [← hv]
  exact h t ht

/-- A wire recognized by `as_single_variable` is one of the wires of the operand. -/
theorem asSingleVar_lt_of_lcBelow {n v : Var} {lc : LC (Fp p)} (hb : LCBelow n lc)
    (hv : LC.asSingleVar lc = some v) : v < n := by
  apply Nat.lt_of_not_le
  intro hle
  have hev := (asSingleVar_some_eval hv).2
  have h0 := hev (fun _ => 0)
  have h1 := hev (updateWitness (fun _ => 0) v 1)
  rw [evalLC_updateWitness _ lc v 1 (not_mentions_of_lcBelow hb hle), h0,
    updateWitness_self] at h1
  exact PrimeField.one_ne_zero h1.symm

/-- Soundness of `materialize_lc`: the returned wire carries the operand. -/
theorem rawMatLC_sound (lc : RawLC) (n : Var) (w : Witness (Fp p))
    (h : Satisfies w (toFpSystem p (rawMatLC p lc n).1)) :
    w (rawMatLC p lc n).2.1 = evalLC w (toFpLC p lc) := by
  unfold rawMatLC at h ⊢
  cases hs : rawAsSingleVar p lc with
  | some v =>
    rw [rawAsSingleVar_eq] at hs
    exact ((asSingleVar_some_eval hs).2 w).symm
  | none =>
    rw [hs] at h
    have h' : Satisfies w [toFpConstraint p (rawMaterialize lc n)] := h
    rw [toFpConstraint_rawMaterialize] at h'
    obtain ⟨hc, hr⟩ := (sat_cons _ _ _).mp h'
    exact (materializeConstraint_sat_iff hr.1).mp hc

/-- Completeness of `materialize_lc`, and freshness bookkeeping of the returned wire. -/
theorem rawMatLC_completes (lc : RawLC) (n : Var) (hn : 0 < n)
    (hlc : LCBelow n (toFpLC p lc)) :
    Completes n (rawMatLC p lc n).2.2 (toFpSystem p (rawMatLC p lc n).1) ∧
      (rawMatLC p lc n).2.1 < (rawMatLC p lc n).2.2 := by
  unfold rawMatLC
  cases hs : rawAsSingleVar p lc with
  | some v =>
    rw [rawAsSingleVar_eq] at hs
    exact ⟨completes_nil n, asSingleVar_lt_of_lcBelow hlc hs⟩
  | none =>
    refine ⟨?_, Nat.lt_succ_self n⟩
    show Completes n (n + 1) [toFpConstraint p (rawMaterialize lc n)]
    rw [toFpConstraint_rawMaterialize]
    exact materializeOne_completes _ n hn hlc

/-! ## What a passing `poseidon-check` case proves -/

theorem toFpParams_t_pos {rp : RawPoseidonParams} (h : rawParamsValid p rp = true) :
    0 < (toFpParams p rp).t := by
  show 0 < rp.t
  rw [rawParamsValid_t h]
  exact Nat.succ_pos 2

/-- The components of a passing `poseidon_hash` check. -/
theorem rawCheckPoseidonHash_parts {rp : RawPoseidonParams} {n0 capVar outVar : Var}
    {leftLC rightLC : RawLC} {emitted : RawSystem}
    (hchk : rawCheckPoseidonHash p rp n0 capVar outVar leftLC rightLC emitted = true) :
    rawParamsValid p rp = true ∧
    capVar = (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.2 ∧
    outVar = poseidonHashOut (toFpParams p rp)
      (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.2 (rawMatLC p leftLC n0).2.1
      (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.1 ∧
    ∀ w : Witness (Fp p), Satisfies w (toFpSystem p emitted) ↔
      (Satisfies w (toFpSystem p (rawMatLC p leftLC n0).1) ∧
        Satisfies w (toFpSystem p (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).1)) ∧
      Satisfies w (poseidonHashSpec (toFpParams p rp)
        (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.2 (rawMatLC p leftLC n0).2.1
        (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.1) := by
  unfold rawCheckPoseidonHash at hchk
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hchk
  obtain ⟨⟨⟨hv, hcap⟩, hout⟩, hsys⟩ := hchk
  refine ⟨hv, hcap, ?_, fun w => ?_⟩
  · rw [hout]
    exact rawPoseidonHashOut_eq rp _ _ _
  · rw [rawCheck_sat_iff hsys rfl w]
    show Satisfies w (toFpSystem p ((rawMatLC p leftLC n0).1 ++
      (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).1 ++
      rawPoseidonHashSpec p rp (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.2
        (rawMatLC p leftLC n0).2.1 (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.1)) ↔ _
    rw [toFpSystem_append, toFpSystem_append, sat_append, sat_append,
      toFpSystem_rawPoseidonHashSpec]

/-- **Soundness.** For a passing `poseidon_hash` case, every witness of the emitted
constraints has a zero capacity wire and its output wire carries the native Poseidon hash
of the two operands; moreover the S-box exponent is coprime to `p - 1`. -/
theorem rawCheckPoseidonHash_sound {rp : RawPoseidonParams} {n0 capVar outVar : Var}
    {leftLC rightLC : RawLC} {emitted : RawSystem}
    (hchk : rawCheckPoseidonHash p rp n0 capVar outVar leftLC rightLC emitted = true)
    (w : Witness (Fp p)) (hsat : Satisfies w (toFpSystem p emitted)) :
    w capVar = 0 ∧
    w outVar = poseidonHashNative (toFpParams p rp) (evalLC w (toFpLC p leftLC))
      (evalLC w (toFpLC p rightLC)) ∧
    Nat.gcd rp.alpha (p - 1) = 1 := by
  obtain ⟨hv, hcap, hout, hiff⟩ := rawCheckPoseidonHash_parts hchk
  obtain ⟨⟨hl, hr⟩, hh⟩ := (hiff w).mp hsat
  obtain ⟨h0, hH⟩ := poseidonHash_sound_unique (toFpParams p rp) (toFpParams_t_pos hv) _ _ _ w hh
  rw [rawMatLC_sound leftLC n0 w hl, rawMatLC_sound rightLC _ w hr] at hH
  rw [hcap, hout]
  exact ⟨h0, hH, rawParamsValid_gcd hv⟩

/-- **Uniqueness.** No under-constrained output: two witnesses of the emitted constraints
that agree on the two operands agree on the output wire. -/
theorem rawCheckPoseidonHash_output_unique {rp : RawPoseidonParams} {n0 capVar outVar : Var}
    {leftLC rightLC : RawLC} {emitted : RawSystem}
    (hchk : rawCheckPoseidonHash p rp n0 capVar outVar leftLC rightLC emitted = true)
    (w₁ w₂ : Witness (Fp p)) (h₁ : Satisfies w₁ (toFpSystem p emitted))
    (h₂ : Satisfies w₂ (toFpSystem p emitted))
    (hl : evalLC w₁ (toFpLC p leftLC) = evalLC w₂ (toFpLC p leftLC))
    (hr : evalLC w₁ (toFpLC p rightLC) = evalLC w₂ (toFpLC p rightLC)) :
    w₁ outVar = w₂ outVar := by
  rw [(rawCheckPoseidonHash_sound hchk w₁ h₁).2.1, (rawCheckPoseidonHash_sound hchk w₂ h₂).2.1,
    hl, hr]

/-- **Completeness.** For a passing `poseidon_hash` case whose operands only mention wires
allocated before `n0`, every assignment extends (without touching the wires below `n0`) to
a witness of the emitted constraints whose output wire carries the native hash. -/
theorem rawCheckPoseidonHash_complete {rp : RawPoseidonParams} {n0 capVar outVar : Var}
    {leftLC rightLC : RawLC} {emitted : RawSystem}
    (hchk : rawCheckPoseidonHash p rp n0 capVar outVar leftLC rightLC emitted = true)
    (hn : 0 < n0) (hleft : ∀ t ∈ leftLC, t.1 < n0) (hright : ∀ t ∈ rightLC, t.1 < n0)
    (w : Witness (Fp p)) (h1 : w Var.ONE = 1) :
    ∃ w' : Witness (Fp p), (∀ v, v < n0 → w' v = w v) ∧
      Satisfies w' (toFpSystem p emitted) ∧
      w' outVar = poseidonHashNative (toFpParams p rp) (evalLC w (toFpLC p leftLC))
        (evalLC w (toFpLC p rightLC)) := by
  obtain ⟨_, _, _, hiff⟩ := rawCheckPoseidonHash_parts hchk
  have hbl : LCBelow n0 (toFpLC p leftLC) := lcBelow_toFpLC hleft
  have hbr : LCBelow n0 (toFpLC p rightLC) := lcBelow_toFpLC hright
  obtain ⟨hcl, hlv⟩ := rawMatLC_completes leftLC n0 hn hbl
  have hn1 : 0 < (rawMatLC p leftLC n0).2.2 := Nat.lt_of_lt_of_le hn hcl.1
  obtain ⟨hcr, hrv⟩ := rawMatLC_completes rightLC (rawMatLC p leftLC n0).2.2 hn1
    (lcBelow_mono hcl.1 hbr)
  have hn2 : 0 < (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.2 :=
    Nat.lt_of_lt_of_le hn1 hcr.1
  have hch := poseidonHash_completes (toFpParams p rp)
    (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.2 (rawMatLC p leftLC n0).2.1
    (rawMatLC p rightLC (rawMatLC p leftLC n0).2.2).2.1 hn2
    (Nat.lt_of_lt_of_le hlv hcr.1) hrv
  obtain ⟨w', hag, hsat⟩ := (completes_append hn (completes_append hn hcl hcr) hch).2.2 w h1
  obtain ⟨⟨hsl, hsr⟩, hsh⟩ := (sat_append _ _ _).mp hsat |>.imp_left (sat_append _ _ _).mp
  have hemit : Satisfies w' (toFpSystem p emitted) := (hiff w').mpr ⟨⟨hsl, hsr⟩, hsh⟩
  refine ⟨w', hag, hemit, ?_⟩
  rw [(rawCheckPoseidonHash_sound hchk w' hemit).2.1, evalLC_congr_below hbl hag,
    evalLC_congr_below hbr hag]

/-- **Permutation soundness and uniqueness.** For a passing `poseidon_perm` case, the
output wires of every witness of the emitted constraints carry the native permutation of
the input wires (hence are functions of them); the S-box exponent is coprime to `p - 1`. -/
theorem rawCheckPoseidonPerm_sound {rp : RawPoseidonParams} {n0 : Var}
    {inVars outVars : List Var} {emitted : RawSystem}
    (hchk : rawCheckPoseidonPerm p rp n0 inVars outVars emitted = true) :
    (∀ w : Witness (Fp p), Satisfies w (toFpSystem p emitted) →
      outVars.map w = poseidonPermNative (toFpParams p rp) (inVars.map w)) ∧
    (∀ w₁ w₂ : Witness (Fp p), Satisfies w₁ (toFpSystem p emitted) →
      Satisfies w₂ (toFpSystem p emitted) → inVars.map w₁ = inVars.map w₂ →
      outVars.map w₁ = outVars.map w₂) ∧
    Nat.gcd rp.alpha (p - 1) = 1 := by
  unfold rawCheckPoseidonPerm at hchk
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hchk
  obtain ⟨⟨⟨hv, _⟩, hout⟩, hsys⟩ := hchk
  have hiff := fun w => rawCheck_sat_iff hsys (toFpSystem_rawPoseidonPermSpec rp n0 inVars) w
  rw [rawPoseidonPermOutVars_eq (p := p)] at hout
  rw [hout]
  exact ⟨fun w h => poseidonPerm_sound_unique _ n0 inVars w ((hiff w).mp h),
    fun w₁ w₂ h₁ h₂ hin =>
      poseidonPerm_output_unique _ n0 inVars w₁ w₂ ((hiff w₁).mp h₁) ((hiff w₂).mp h₂) hin,
    rawParamsValid_gcd hv⟩

/-- **Native cross-check.** A passing `NATIVE` case certifies the value of the Lean
specification `poseidonHashNative` on the given inputs. -/
theorem rawCheckPoseidonNative_sound {rp : RawPoseidonParams} {l r expected : Nat}
    (hchk : rawCheckPoseidonNative p rp l r expected = true) :
    poseidonHashNative (toFpParams p rp) (Fp.ofNat p l) (Fp.ofNat p r) = Fp.ofNat p expected ∧
    (poseidonHashNative (toFpParams p rp) (Fp.ofNat p l) (Fp.ofNat p r)).val = expected ∧
    Nat.gcd rp.alpha (p - 1) = 1 := by
  unfold rawCheckPoseidonNative at hchk
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hchk
  obtain ⟨⟨⟨⟨hv, _⟩, _⟩, hexp⟩, hval⟩ := hchk
  have he : poseidonHashNative (toFpParams p rp) (Fp.ofNat p l) (Fp.ofNat p r) =
      Fp.ofNat p expected := by
    rw [← toFp_rawPoseidonHashNative, hval]
  exact ⟨he, by rw [he]; exact Fp.val_ofNat_of_lt hexp, rawParamsValid_gcd hv⟩

end Bridge

end Achronyme.Bridge
