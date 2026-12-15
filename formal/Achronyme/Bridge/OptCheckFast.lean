import Achronyme.Bridge.OptCheck
import Std.Data.HashMap

/-
  Phase 2D — a verified `Array` + `Std.HashMap` execution engine for `opt-check`.

  `OptCheck.lean` stays the abstract specification (lists, first-match association lists,
  quadratic searches). This file provides the engine the `opt-check` binary actually runs on
  real circuits (millions of wires and constraints): every loop is tail recursive on an
  index, every lookup is a hash lookup, and every linear combination is normalized once.

  The theorems have the same conclusions as their `raw*` counterparts, stated through the
  projections `toRaw*` (`Array.toList`), for every prime `p`:

  * `fastCheckOptSound_sound`, `fastCheckOptSoundHinted_sound`
  * `fastCheckOptComplete_complete`
  * `fastCheckOptCert_equisatisfiable`, `fastCheckOptCert_witness`
  * `fastCheckCompact_equisatisfiable`, `fastCheckOptAndCompact_equisatisfiable`

  Two things go beyond the specification checker, both sound:

  * monic-linear canonicalization: a constraint with a constant factor is a linear equation
    `L = 0`; two linear equations whose monic normal forms coincide have the same solutions.
    This certifies `rebuild_for_revert`, which re-emits `1 * (k - rhs) = 0` where `pre` had
    `k * 1 = rhs` or a scaled row.
  * optional derivation steps on the `post` side of `OPT_SOUND` (`postSteps`): every derived
    row holds whenever `post` holds, so `pre` rows may be matched against derived rows.

  * optional `post`-verified rewrites on the `post` side of `OPT_SOUND` (`postSubs`): a
    binding `k ↦ rhs` is accepted only when `k = rhs` is itself a (monic-linear) row of the
    `post` pool, so every witness of `post` already satisfies it and rewriting a `pre` row
    with it is an equivalence on the same witness — no acyclicity is needed. This certifies
    `REVERT_ACTIVATION_MASS`, where a pivot `k` was inlined into surviving rows and then
    reverted, leaving both `value_k * q = p` and `1 * (k - value_k) = 0` in `post`.
    A binding may also be justified incrementally (`POST_SUB_FROM`): a pool row reduced with
    the bindings verified before it must be the equation `k = rhs`, which lets the certificate
    carry a canonical (echelon) basis of the linear rows of `post`. Rows left uncovered by
    the direct pass are then matched *modulo that basis*: the `pre` row and the pool rows
    that mention a bound wire are both reduced with the verified map (`fastReduceConstraint`)
    and compared by hash, so two rows equal modulo `span(post_lin)` meet in one lookup.

  Modelling note: the duplicate-key and no-dangling checks are run (they are invariants of
  the Rust optimizer) but, as in `OptCheck.lean`, the theorems do not depend on
  `fastNoDangling`.
-/

namespace Achronyme.Bridge

open Achronyme.Field Achronyme.R1CS Achronyme.Optimize

/-! ## Array-backed types and their projections to the specification types -/

/-- A raw linear combination stored in an array. -/
abbrev FastLC := Array RawTerm

/-- A raw constraint `(A, B, C)` over array-backed linear combinations. -/
abbrev FastConstraint := FastLC × FastLC × FastLC

/-- A raw constraint system stored in an array. -/
abbrev FastSystem := Array FastConstraint

/-- A substitution map as dumped by the optimizer. -/
abbrev FastSubMap := Array (Var × FastLC)

/-- A polynomial of degree at most two stored in an array. -/
abbrev FastPoly := Array (RawMono × Nat)

/-- One step of a derivation (array-backed mirror of `OptCertStep`). -/
inductive FastOptStep where
  /-- `target` is the linear combination `Σ α * pool[idx]` of derived rows. -/
  | polyCombo (combo : Array (Nat × Nat)) (target : FastConstraint)
  /-- Rewrite `pool[targetIdx]` with `pivot ↦ rhs`, justified by the row `pool[linIdx]`. -/
  | applyLin (targetIdx linIdx : Nat) (pivot : Var) (rhs : FastLC)

def toRawLC (lc : FastLC) : RawLC := lc.toList

def toRawConstraint (c : FastConstraint) : RawConstraint :=
  (c.1.toList, c.2.1.toList, c.2.2.toList)

def toRawSystem (s : FastSystem) : RawSystem := s.toList.map toRawConstraint

def toRawSubMap (s : FastSubMap) : RawSubMap := s.toList.map (fun t => (t.1, t.2.toList))

def toRawPoly (q : FastPoly) : RawPoly := q.toList

def toRawStep : FastOptStep → OptCertStep
  | .polyCombo combo target => .polyCombo combo.toList (toRawConstraint target)
  | .applyLin targetIdx linIdx pivot rhs => .applyLin targetIdx linIdx pivot rhs.toList

/-! ## Generic facts -/

/-- Insertion sort by variable is the (stable) merge sort by variable. -/
theorem LC.insertByVar_append_of_lt {F : Type} (a : Var × F) :
    ∀ (l₁ l₂ : LC F), (∀ b ∈ l₁, ¬ a.1 ≤ b.1) → (∀ b ∈ l₂, a.1 ≤ b.1) →
      LC.insertByVar a (l₁ ++ l₂) = l₁ ++ a :: l₂
  | [], [], _, _ => rfl
  | [], u :: r, _, h₂ => by
    show (if a.1 ≤ u.1 then a :: u :: r else u :: LC.insertByVar a r) = a :: u :: r
    rw [ite_eq_left (h₂ u List.mem_cons_self)]
  | b :: l₁, l₂, h₁, h₂ => by
    show (if a.1 ≤ b.1 then a :: b :: (l₁ ++ l₂) else b :: LC.insertByVar a (l₁ ++ l₂)) =
      b :: (l₁ ++ a :: l₂)
    rw [ite_eq_right (h₁ b List.mem_cons_self),
      LC.insertByVar_append_of_lt a l₁ l₂ (fun x hx => h₁ x (List.mem_cons_of_mem _ hx)) h₂]

theorem LC.sortByVar_eq_mergeSort {F : Type} (l : LC F) :
    LC.sortByVar l = l.mergeSort (fun a b => decide (a.1 ≤ b.1)) := by
  have htrans : ∀ (a b c : Var × F), decide (a.1 ≤ b.1) = true → decide (b.1 ≤ c.1) = true →
      decide (a.1 ≤ c.1) = true := by
    intro a b c h₁ h₂
    exact decide_eq_true (Nat.le_trans (of_decide_eq_true h₁) (of_decide_eq_true h₂))
  have htotal : ∀ (a b : Var × F), (decide (a.1 ≤ b.1) || decide (b.1 ≤ a.1)) = true := by
    intro a b
    rcases Nat.le_total a.1 b.1 with h | h
    · rw [decide_eq_true h]; rfl
    · rw [decide_eq_true h, Bool.or_true]
  induction l with
  | nil => simp [LC.sortByVar]
  | cons a rest ih =>
    obtain ⟨l₁, l₂, h₁, h₂, h₃⟩ := List.mergeSort_cons htrans htotal a rest
    have hsorted := List.pairwise_mergeSort htrans htotal (a :: rest)
    rw [h₁] at hsorted
    have hright : ∀ b ∈ l₂, a.1 ≤ b.1 := by
      intro b hb
      have := (List.pairwise_cons.mp (List.pairwise_append.mp hsorted).2.1).1 b hb
      exact of_decide_eq_true this
    have hleft : ∀ b ∈ l₁, ¬ a.1 ≤ b.1 := by
      intro b hb hle
      have := h₃ b hb
      rw [decide_eq_true hle] at this
      cases this
    show LC.insertByVar a (LC.sortByVar rest) = _
    rw [ih, h₂, h₁]
    exact LC.insertByVar_append_of_lt a l₁ l₂ hleft hright

theorem rawPushNZ_eq_append (p : Nat) (v : Var) (c : Nat) (rest : RawLC) :
    rawPushNZ p v c rest = rawPushNZ p v c [] ++ rest := by
  unfold rawPushNZ
  by_cases h : c % p = 0
  · rw [ite_eq_left h, ite_eq_left h]; rfl
  · rw [ite_eq_right h, ite_eq_right h]; rfl

theorem rawPolyPushNZ_eq_append (p : Nat) (m : RawMono) (c : Nat) (rest : RawPoly) :
    rawPolyPushNZ p m c rest = rawPolyPushNZ p m c [] ++ rest := by
  unfold rawPolyPushNZ
  by_cases h : c % p = 0
  · rw [ite_eq_left h, ite_eq_left h]; rfl
  · rw [ite_eq_right h, ite_eq_right h]; rfl

/-! ## Fast normalization -/

/-- List specification of the canonical-form test: variables strictly ascending from `lo`,
coefficients in `(0, p)`. -/
def rawCanonFrom (p : Nat) : Nat → RawLC → Bool
  | _, [] => true
  | lo, (v, c) :: rest =>
    decide (lo ≤ v) && decide (0 < c) && decide (c < p) && rawCanonFrom p (v + 1) rest

/-- Tail-recursive index loop of `fastIsCanonSorted`. -/
def fastIsCanonSortedGo (p : Nat) (lc : FastLC) (i lo : Nat) : Bool :=
  if h : i < lc.size then
    let t := lc[i]
    if decide (lo ≤ t.1) && decide (0 < t.2) && decide (t.2 < p) then
      fastIsCanonSortedGo p lc (i + 1) (t.1 + 1)
    else false
  else true
termination_by lc.size - i

/-- `lc` is already in canonical form: strictly ascending variables and coefficients in
`(0, p)`. `O(k)`, no allocation. -/
def fastIsCanonSorted (p : Nat) (lc : FastLC) : Bool := fastIsCanonSortedGo p lc 0 0

theorem fastIsCanonSortedGo_eq (p : Nat) (lc : FastLC) (i lo : Nat) :
    fastIsCanonSortedGo p lc i lo = rawCanonFrom p lo (lc.toList.drop i) := by
  induction hn : lc.size - i generalizing i lo with
  | zero =>
    unfold fastIsCanonSortedGo
    have hi : ¬ i < lc.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi)]
    rfl
  | succ n ih =>
    unfold fastIsCanonSortedGo
    have hi : i < lc.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi)]
    show (if _ then _ else false) = _
    rw [ih (i + 1) (lc[i].1 + 1) (by omega)]
    simp only [Array.getElem_toList, rawCanonFrom]
    cases (decide (lo ≤ lc[i].1) && decide (0 < lc[i].2) && decide (lc[i].2 < p)) <;> simp

theorem rawCanonFrom_lower {p : Nat} :
    ∀ (l : RawLC) (lo : Nat), rawCanonFrom p lo l = true → ∀ u ∈ l, lo ≤ u.1
  | [], _, _, _, hu => by cases hu
  | (v, c) :: rest, lo, h, u, hu => by
    simp only [rawCanonFrom, Bool.and_eq_true, decide_eq_true_eq] at h
    cases List.mem_cons.mp hu with
    | inl e => rw [e]; exact h.1.1.1
    | inr hm => exact Nat.le_trans (Nat.le_succ_of_le h.1.1.1) (rawCanonFrom_lower rest _ h.2 u hm)

theorem rawCanonFrom_sortByVar {p : Nat} :
    ∀ (l : RawLC) (lo : Nat), rawCanonFrom p lo l = true → LC.sortByVar l = l
  | [], _, _ => rfl
  | (v, c) :: rest, lo, h => by
    simp only [rawCanonFrom, Bool.and_eq_true, decide_eq_true_eq] at h
    show LC.insertByVar (v, c) (LC.sortByVar rest) = _
    rw [rawCanonFrom_sortByVar rest _ h.2]
    exact insertByVar_of_lt (v, c) rest (fun u hu => rawCanonFrom_lower rest _ h.2 u hu)

theorem rawCanonFrom_mergeRun {p : Nat} :
    ∀ (rest : RawLC) (v : Var) (c : Nat), 0 < c → c < p → rawCanonFrom p (v + 1) rest = true →
      rawMergeRun p v c rest = (v, c) :: rest
  | [], v, c, h0, hp, _ => by
    show rawPushNZ p v c [] = _
    unfold rawPushNZ
    rw [Nat.mod_eq_of_lt hp, ite_eq_right (Nat.ne_of_gt h0)]
  | (v', c') :: rest, v, c, h0, hp, h => by
    simp only [rawCanonFrom, Bool.and_eq_true, decide_eq_true_eq] at h
    have hne : ¬ v' = v := Nat.ne_of_gt h.1.1.1
    show (if v' = v then rawMergeRun p v ((c + c') % p) rest
      else rawPushNZ p v c (rawMergeRun p v' c' rest)) = _
    rw [ite_eq_right hne, rawCanonFrom_mergeRun rest v' c' h.1.1.2 h.1.2 h.2]
    unfold rawPushNZ
    rw [Nat.mod_eq_of_lt hp, ite_eq_right (Nat.ne_of_gt h0)]

/-- A linear combination accepted by the canonical-form test is its own normal form. -/
theorem rawCanonFrom_normalize {p : Nat} {l : RawLC} (h : rawCanonFrom p 0 l = true) :
    rawNormalize p l = l := by
  unfold rawNormalize
  rw [rawCanonFrom_sortByVar l 0 h]
  cases l with
  | nil => rfl
  | cons t rest =>
    obtain ⟨v, c⟩ := t
    simp only [rawCanonFrom, Bool.and_eq_true, decide_eq_true_eq] at h
    exact rawCanonFrom_mergeRun rest v c h.1.1.2 h.1.2 h.2

/-- Array mirror of `rawPushNZ` (pushes at the end). -/
@[inline] def fastPushNZ (p : Nat) (out : FastLC) (v : Var) (c : Nat) : FastLC :=
  let r := c % p
  if r = 0 then out else out.push (v, r)

theorem fastPushNZ_toList (p : Nat) (out : FastLC) (v : Var) (c : Nat) :
    (fastPushNZ p out v c).toList = out.toList ++ rawPushNZ p v c [] := by
  unfold fastPushNZ rawPushNZ
  by_cases h : c % p = 0
  · simp [h]
  · simp [h]

/-- Tail-recursive merge of the sorted array `arr` from index `i`, the current run being
variable `v` with accumulated coefficient `acc`. Pushes into the single output array. -/
def fastMergeRunGo (p : Nat) (arr : FastLC) (i : Nat) (v : Var) (acc : Nat) (out : FastLC) :
    FastLC :=
  if h : i < arr.size then
    let t := arr[i]
    if t.1 = v then fastMergeRunGo p arr (i + 1) v ((acc + t.2) % p) out
    else fastMergeRunGo p arr (i + 1) t.1 t.2 (fastPushNZ p out v acc)
  else fastPushNZ p out v acc
termination_by arr.size - i

theorem fastMergeRunGo_toList (p : Nat) (arr : FastLC) (i : Nat) (v : Var) (acc : Nat)
    (out : FastLC) :
    (fastMergeRunGo p arr i v acc out).toList =
      out.toList ++ rawMergeRun p v acc (arr.toList.drop i) := by
  induction hn : arr.size - i generalizing i v acc out with
  | zero =>
    unfold fastMergeRunGo
    have hi : ¬ i < arr.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi),
      fastPushNZ_toList]
    rfl
  | succ n ih =>
    unfold fastMergeRunGo
    have hi : i < arr.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi)]
    show (if arr[i].1 = v then _ else _ : FastLC).toList =
      out.toList ++ (if arr[i].1 = v then rawMergeRun p v ((acc + arr[i].2) % p) _
        else rawPushNZ p v acc (rawMergeRun p arr[i].1 arr[i].2 _))
    by_cases hv : arr[i].1 = v
    · rw [ite_eq_left hv, ite_eq_left hv, ih (i + 1) v _ out (by omega)]
    · rw [ite_eq_right hv, ite_eq_right hv, ih (i + 1) _ _ _ (by omega), fastPushNZ_toList,
        List.append_assoc, ← rawPushNZ_eq_append]

/-- Merge adjacent equal variables of a sorted array. -/
def fastMergeSorted (p : Nat) (s : FastLC) : FastLC :=
  if h : 0 < s.size then
    fastMergeRunGo p s 1 s[0].1 s[0].2 (Array.emptyWithCapacity s.size)
  else #[]

theorem fastMergeSorted_toList (p : Nat) (s : FastLC) :
    (fastMergeSorted p s).toList = rawMergeSorted p s.toList := by
  unfold fastMergeSorted
  by_cases h : 0 < s.size
  · rw [dite_eq_left h, fastMergeRunGo_toList]
    obtain ⟨l⟩ := s
    cases l with
    | nil => simp at h
    | cons t rest => simp [rawMergeSorted]
  · rw [dite_eq_right h]
    have : s = #[] := Array.eq_empty_of_size_eq_zero (by omega)
    rw [this]
    rfl

/-- Canonical form modulo `p`. Returns `lc` itself (no allocation) when it is already
canonical; otherwise merge sort by variable and merge the runs. -/
def fastNormalize (p : Nat) (lc : FastLC) : FastLC :=
  if fastIsCanonSorted p lc then lc
  else fastMergeSorted p (lc.mergeSort (fun a b => decide (a.1 ≤ b.1)))

/-- **The fast normal form is the specification normal form.** -/
theorem fastNormalize_toList (p : Nat) (lc : FastLC) :
    (fastNormalize p lc).toList = rawNormalize p lc.toList := by
  unfold fastNormalize
  by_cases h : fastIsCanonSorted p lc = true
  · rw [ite_eq_left h]
    unfold fastIsCanonSorted at h
    rw [fastIsCanonSortedGo_eq, List.drop_zero] at h
    exact (rawCanonFrom_normalize h).symm
  · rw [ite_eq_right h, fastMergeSorted_toList, Array.toList_mergeSort]
    unfold rawNormalize
    rw [LC.sortByVar_eq_mergeSort]

/-! ## Scaling and monic-linear canonicalization -/

/-- Tail-recursive loop of `fastScalePush`. -/
def fastScalePushGo (p k : Nat) (src : FastLC) (i : Nat) (out : FastLC) : FastLC :=
  if h : i < src.size then
    fastScalePushGo p k src (i + 1) (out.push (src[i].1, (k * src[i].2) % p))
  else out
termination_by src.size - i

/-- Append `k * src` (coefficients reduced modulo `p`) to `out`. -/
def fastScalePush (p k : Nat) (src out : FastLC) : FastLC := fastScalePushGo p k src 0 out

/-- `k * lc` modulo `p`. -/
def fastScaleLC (p k : Nat) (lc : FastLC) : FastLC :=
  fastScalePush p k lc (Array.emptyWithCapacity lc.size)

theorem fastScalePushGo_toList (p k : Nat) (src : FastLC) (i : Nat) (out : FastLC) :
    (fastScalePushGo p k src i out).toList =
      out.toList ++ rawScaleLC p k (src.toList.drop i) := by
  induction hn : src.size - i generalizing i out with
  | zero =>
    unfold fastScalePushGo
    have hi : ¬ i < src.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi)]
    exact (List.append_nil _).symm
  | succ n ih =>
    unfold fastScalePushGo
    have hi : i < src.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi), ih (i + 1) _ (by omega)]
    simp [rawScaleLC]

theorem fastScalePush_toList (p k : Nat) (src out : FastLC) :
    (fastScalePush p k src out).toList = out.toList ++ rawScaleLC p k src.toList := by
  unfold fastScalePush
  rw [fastScalePushGo_toList, List.drop_zero]

theorem fastScaleLC_toList (p k : Nat) (lc : FastLC) :
    (fastScaleLC p k lc).toList = rawScaleLC p k lc.toList := by
  unfold fastScaleLC
  rw [fastScalePush_toList]
  simp

/-- Extended Euclid on naturals modulo `p`, invariant `tᵢ * a ≡ rᵢ (mod p)`. -/
def fastModInvGo (p r0 r1 t0 t1 : Nat) : Nat :=
  if _h : r1 = 0 then t0
  else fastModInvGo p r1 (r0 % r1) t1 ((t0 + (p - (r0 / r1 * t1) % p)) % p)
termination_by r1
decreasing_by exact Nat.mod_lt _ (Nat.pos_of_ne_zero (by assumption))

/-- A candidate inverse of `a` modulo `p`. Nothing is proved about it: every use is guarded
by the runtime test `(a * inv) % p = 1`. -/
def fastModInv (a p : Nat) : Nat := fastModInvGo p p (a % p) 0 1

/-- The constant denoted by a normalized linear combination (`#[]` or a single `ONE` term). -/
def fastConstOf (lc : FastLC) : Option Nat :=
  if lc.size = 0 then some 0
  else if h : lc.size = 1 then (if lc[0].1 = 0 then some lc[0].2 else none)
  else none

/-- The normal form of `k * x - nc`. -/
def fastLinearOf (p k : Nat) (x nc : FastLC) : FastLC :=
  fastNormalize p
    (fastScalePush p k x (fastScalePush p (p - 1) nc (Array.emptyWithCapacity (x.size + nc.size))))

/-- A constraint one of whose factors is a constant `k` is the linear equation
`k * other - C = 0`; the result is its left-hand side in normal form. -/
def fastConstraintAsLinear (p : Nat) (na nb nc : FastLC) : Option FastLC :=
  match fastConstOf na with
  | some k => some (fastLinearOf p k nb nc)
  | none =>
    match fastConstOf nb with
    | some k => some (fastLinearOf p k na nc)
    | none => none

/-- The monic multiple of a nonempty normalized linear form: scale by the inverse of the
leading coefficient. `none` when the form is empty or the inverse test fails. -/
def fastLinearMonicKey (p : Nat) (lin : FastLC) : Option FastLC :=
  if h : 0 < lin.size then
    let c0 := lin[0].2
    if c0 = 1 then some lin
    else
      let inv := fastModInv c0 p
      if (c0 * inv) % p = 1 then some (fastNormalize p (fastScaleLC p inv lin)) else none
  else none

section FastLinear

variable {p : Nat} [FactPrime p]

theorem evalLC_toFp_fastNormalize (w : Witness (Fp p)) (lc : FastLC) :
    evalLC w (toFpLC p (fastNormalize p lc).toList) = evalLC w (toFpLC p lc.toList) := by
  rw [fastNormalize_toList, evalLC_toFp_rawNormalize]

theorem evalLC_toFp_fastScalePush (w : Witness (Fp p)) (k : Nat) (src out : FastLC) :
    evalLC w (toFpLC p (fastScalePush p k src out).toList) =
      evalLC w (toFpLC p out.toList) + Fp.ofNat p k * evalLC w (toFpLC p src.toList) := by
  rw [fastScalePush_toList, toFpLC_append, evalLC_append, evalLC_toFp_rawScaleLC]

theorem evalLC_toFp_fastScaleLC (w : Witness (Fp p)) (k : Nat) (lc : FastLC) :
    evalLC w (toFpLC p (fastScaleLC p k lc).toList) =
      Fp.ofNat p k * evalLC w (toFpLC p lc.toList) := by
  rw [fastScaleLC_toList, evalLC_toFp_rawScaleLC]

theorem fastConstOf_eval {lc : FastLC} {k : Nat} {w : Witness (Fp p)}
    (h : fastConstOf lc = some k) (h1 : w Var.ONE = 1) :
    evalLC w (toFpLC p lc.toList) = Fp.ofNat p k := by
  obtain ⟨l⟩ := lc
  match l, h with
  | [], h =>
    simp [fastConstOf] at h
    subst h
    exact Fp.ofNat_zero.symm
  | [(v, c)], h =>
    simp [fastConstOf] at h
    obtain ⟨hv, hk⟩ := h
    subst hv hk
    have h1' : w 0 = 1 := h1
    show Fp.ofNat p c * w 0 + 0 = Fp.ofNat p c
    rw [h1']
    grind
  | _ :: _ :: _, h => simp [fastConstOf] at h

theorem evalLC_toFp_fastLinearOf (w : Witness (Fp p)) (k : Nat) (x nc : FastLC) :
    evalLC w (toFpLC p (fastLinearOf p k x nc).toList) =
      Fp.ofNat p k * evalLC w (toFpLC p x.toList) - evalLC w (toFpLC p nc.toList) := by
  unfold fastLinearOf
  rw [evalLC_toFp_fastNormalize, evalLC_toFp_fastScalePush, evalLC_toFp_fastScalePush, ofNat_pred]
  have e : evalLC w (toFpLC p (Array.emptyWithCapacity (x.size + nc.size) : FastLC).toList) = 0 :=
    rfl
  rw [e]
  grind

/-- **A constraint with a constant factor is its linear form.** -/
theorem fastConstraintAsLinear_sound {na nb nc lin : FastLC}
    (h : fastConstraintAsLinear p na nb nc = some lin) {w : Witness (Fp p)}
    (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint (na, nb, nc))) ↔
      evalLC w (toFpLC p lin.toList) = 0 := by
  show evalLC w (toFpLC p na.toList) * evalLC w (toFpLC p nb.toList) =
    evalLC w (toFpLC p nc.toList) ↔ _
  unfold fastConstraintAsLinear at h
  cases ha : fastConstOf na with
  | some k =>
    simp only [ha, Option.some.injEq] at h
    subst h
    rw [evalLC_toFp_fastLinearOf, fastConstOf_eval ha h1]
    exact PrimeField.sub_eq_zero_iff.symm
  | none =>
    cases hb : fastConstOf nb with
    | some k =>
      simp only [ha, hb, Option.some.injEq] at h
      subst h
      rw [evalLC_toFp_fastLinearOf, fastConstOf_eval hb h1]
      have e : evalLC w (toFpLC p na.toList) * Fp.ofNat p k =
          Fp.ofNat p k * evalLC w (toFpLC p na.toList) := by grind
      rw [e]
      exact PrimeField.sub_eq_zero_iff.symm
    | none => simp [ha, hb] at h

/-- A constraint whose linear form is empty holds under every witness with `w ONE = 1`. -/
theorem fastConstraintAsLinear_empty_sound {na nb nc : FastLC}
    (h : fastConstraintAsLinear p na nb nc = some #[]) {w : Witness (Fp p)}
    (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint (na, nb, nc))) :=
  (fastConstraintAsLinear_sound h h1).mpr rfl

/-- A linear form and its monic key vanish on the same witnesses. -/
theorem fastLinearMonicKey_eval_zero_iff {lin key : FastLC}
    (h : fastLinearMonicKey p lin = some key) (w : Witness (Fp p)) :
    evalLC w (toFpLC p key.toList) = 0 ↔ evalLC w (toFpLC p lin.toList) = 0 := by
  unfold fastLinearMonicKey at h
  by_cases hs : 0 < lin.size
  · rw [dite_eq_left hs] at h
    by_cases hc : lin[0].2 = 1
    · simp only [hc, ↓reduceIte, Option.some.injEq] at h
      rw [h]
    · simp only [hc, ↓reduceIte] at h
      by_cases hinv : (lin[0].2 * fastModInv lin[0].2 p) % p = 1
      · rw [ite_eq_left hinv] at h
        cases h
        rw [evalLC_toFp_fastNormalize, evalLC_toFp_fastScaleLC]
        have hone : Fp.ofNat p lin[0].2 * Fp.ofNat p (fastModInv lin[0].2 p) = 1 := by
          rw [← Fp.ofNat_mul, ← ofNat_mod, hinv, Fp.ofNat_one]
        generalize evalLC w (toFpLC p lin.toList) = e
        generalize Fp.ofNat p lin[0].2 = a at hone
        generalize Fp.ofNat p (fastModInv lin[0].2 p) = b at hone
        constructor
        · intro hz
          have e1 : e = a * b * e := by rw [hone]; grind
          have e2 : a * b * e = a * (b * e) := by grind
          rw [e1, e2, hz]
          grind
        · intro hz
          rw [hz]
          grind
      · rw [ite_eq_right hinv] at h
        cases h
  · rw [dite_eq_right hs] at h
    cases h

/-- **Linear forms with the same monic key have the same solutions.** -/
theorem fastLinearMonicKey_eq_sound {lin₁ lin₂ key : FastLC}
    (h₁ : fastLinearMonicKey p lin₁ = some key) (h₂ : fastLinearMonicKey p lin₂ = some key)
    {w : Witness (Fp p)} (hz : evalLC w (toFpLC p lin₂.toList) = 0) :
    evalLC w (toFpLC p lin₁.toList) = 0 :=
  (fastLinearMonicKey_eval_zero_iff h₁ w).mp ((fastLinearMonicKey_eval_zero_iff h₂ w).mpr hz)

end FastLinear

/-! ## Substitution maps as hash maps -/

/-- First binding of `v` in a list of array-backed bindings. -/
def fastSubLookupL : List (Var × FastLC) → Var → Option FastLC
  | [], _ => none
  | (k, rhs) :: rest, v => if k = v then some rhs else fastSubLookupL rest v

theorem rawSubLookup_map_toList (l : List (Var × FastLC)) (v : Var) :
    rawSubLookup (l.map (fun t => (t.1, t.2.toList))) v =
      (fastSubLookupL l v).map Array.toList := by
  induction l with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨k, rhs⟩ := t
    show (if k = v then some rhs.toList else rawSubLookup _ v) =
      (if k = v then some rhs else fastSubLookupL rest v).map Array.toList
    by_cases h : k = v
    · rw [ite_eq_left h, ite_eq_left h]; rfl
    · rw [ite_eq_right h, ite_eq_right h]; exact ih

/-- List specification of `fastBuildSubMapGo`. -/
def fastBuildSubMapL :
    List (Var × FastLC) → Std.HashMap Var FastLC → Option (Std.HashMap Var FastLC)
  | [], m => some m
  | t :: rest, m => if m.contains t.1 then none else fastBuildSubMapL rest (m.insert t.1 t.2)

/-- Single pass inserting every binding, rejecting a wire bound twice. -/
def fastBuildSubMapGo (subs : FastSubMap) (i : Nat) (m : Std.HashMap Var FastLC) :
    Option (Std.HashMap Var FastLC) :=
  if h : i < subs.size then
    if m.contains subs[i].1 then none
    else fastBuildSubMapGo subs (i + 1) (m.insert subs[i].1 subs[i].2)
  else some m
termination_by subs.size - i

/-- The substitution map as a hash map; `none` when a wire is bound twice. -/
def fastBuildSubMap (subs : FastSubMap) : Option (Std.HashMap Var FastLC) :=
  fastBuildSubMapGo subs 0 (Std.HashMap.emptyWithCapacity subs.size)

theorem fastBuildSubMapGo_eq (subs : FastSubMap) (i : Nat) (m : Std.HashMap Var FastLC) :
    fastBuildSubMapGo subs i m = fastBuildSubMapL (subs.toList.drop i) m := by
  induction hn : subs.size - i generalizing i m with
  | zero =>
    unfold fastBuildSubMapGo
    have hi : ¬ i < subs.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi)]
    rfl
  | succ n ih =>
    unfold fastBuildSubMapGo
    have hi : i < subs.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi), ih (i + 1) _ (by omega)]
    rfl

theorem fastBuildSubMapL_spec :
    ∀ (l : List (Var × FastLC)) (m m' : Std.HashMap Var FastLC),
      fastBuildSubMapL l m = some m' →
        (∀ v, m'[v]? = (m[v]?).or (fastSubLookupL l v)) ∧
        (∀ t ∈ l, m[t.1]? = none) ∧ (l.map Prod.fst).Nodup
  | [], m, m', h => by
    cases h
    exact ⟨fun v => by simp [fastSubLookupL], fun _ ht => absurd ht List.not_mem_nil,
      List.nodup_nil⟩
  | t :: rest, m, m', h => by
    have h' : (if m.contains t.1 then none else fastBuildSubMapL rest (m.insert t.1 t.2)) =
        some m' := h
    by_cases hc : m.contains t.1 = true
    · rw [ite_eq_left hc] at h'
      cases h'
    · rw [ite_eq_right hc] at h'
      obtain ⟨ih₁, ih₂, ih₃⟩ := fastBuildSubMapL_spec rest _ m' h'
      have hnone : m[t.1]? = none := by
        rw [Std.HashMap.contains_eq_isSome_getElem?] at hc
        exact Option.not_isSome_iff_eq_none.mp hc
      have hrest : ∀ u ∈ rest, ¬ t.1 = u.1 ∧ m[u.1]? = none := by
        intro u hu
        have := ih₂ u hu
        rw [Std.HashMap.getElem?_insert] at this
        by_cases he : t.1 = u.1
        · simp [he] at this
        · simp only [beq_iff_eq, he, ↓reduceIte] at this
          exact ⟨he, this⟩
      refine ⟨fun v => ?_, fun u hu => ?_, ?_⟩
      · rw [ih₁ v, Std.HashMap.getElem?_insert]
        show _ = (m[v]?).or (if t.1 = v then some t.2 else fastSubLookupL rest v)
        by_cases hv : t.1 = v
        · subst hv
          simp [hnone]
        · simp [hv]
      · cases List.mem_cons.mp hu with
        | inl e => rw [e]; exact hnone
        | inr hm => exact (hrest u hm).2
      · rw [List.map_cons, List.nodup_cons]
        refine ⟨fun hmem => ?_, ih₃⟩
        obtain ⟨u, hu, e⟩ := List.mem_map.mp hmem
        exact (hrest u hu).1 e.symm

/-- **The hash map is the dumped association list.** -/
theorem fastBuildSubMap_lookup {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (h : fastBuildSubMap subs = some m) (v : Var) :
    (m[v]?).map Array.toList = rawSubLookup (toRawSubMap subs) v := by
  unfold fastBuildSubMap at h
  rw [fastBuildSubMapGo_eq, List.drop_zero] at h
  have := (fastBuildSubMapL_spec _ _ _ h).1 v
  rw [Std.HashMap.getElem?_emptyWithCapacity, Option.none_or] at this
  unfold toRawSubMap
  rw [rawSubLookup_map_toList, this]

/-- An accepted substitution map binds every wire at most once. -/
theorem fastBuildSubMap_nodup {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (h : fastBuildSubMap subs = some m) : ((toRawSubMap subs).map Prod.fst).Nodup := by
  unfold fastBuildSubMap at h
  rw [fastBuildSubMapGo_eq, List.drop_zero] at h
  have := (fastBuildSubMapL_spec _ _ _ h).2.2
  unfold toRawSubMap
  rw [List.map_map]
  exact this

theorem fastBuildSubMap_some {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (h : fastBuildSubMap subs = some m) {v : Var} {rhs : FastLC} (hv : m[v]? = some rhs) :
    rawSubLookup (toRawSubMap subs) v = some rhs.toList := by
  rw [← fastBuildSubMap_lookup h, hv]; rfl

theorem fastBuildSubMap_none {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (h : fastBuildSubMap subs = some m) {v : Var} (hv : m[v]? = none) :
    rawSubLookup (toRawSubMap subs) v = none := by
  rw [← fastBuildSubMap_lookup h, hv]; rfl

/-- The constant wire and the public inputs are never substituted. -/
def fastProtects (numPub : Nat) (subs : FastSubMap) : Bool :=
  subs.all (fun t => decide (numPub < t.1))

/-- A normalized linear combination mentions no substituted wire. -/
def fastNoSubKeyNorm (m : Std.HashMap Var FastLC) (n : FastLC) : Bool :=
  n.all (fun t => !m.contains t.1)

/-- The normal form of `lc` mentions no substituted wire. -/
def fastNoSubKeyInLC (p : Nat) (m : Std.HashMap Var FastLC) (lc : FastLC) : Bool :=
  fastNoSubKeyNorm m (fastNormalize p lc)

/-- One-hop canonical map: no (normalized) replacement mentions a substituted wire. -/
def fastIsCanonical (p : Nat) (m : Std.HashMap Var FastLC) (subs : FastSubMap) : Bool :=
  subs.all (fun t => fastNoSubKeyInLC p m t.2)

/-- No constraint of `sys` mentions a substituted wire. -/
def fastNoDangling (p : Nat) (m : Std.HashMap Var FastLC) (sys : FastSystem) : Bool :=
  sys.all (fun c =>
    fastNoSubKeyInLC p m c.1 && fastNoSubKeyInLC p m c.2.1 && fastNoSubKeyInLC p m c.2.2)

theorem fastProtects_raw {numPub : Nat} {subs : FastSubMap}
    (h : fastProtects numPub subs = true) : rawProtects numPub (toRawSubMap subs) = true := by
  unfold fastProtects at h
  rw [← Array.all_toList] at h
  unfold rawProtects toRawSubMap
  rw [List.all_map]
  exact h

theorem fastNoSubKeyInLC_raw {p : Nat} {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (hm : fastBuildSubMap subs = some m) {lc : FastLC}
    (h : fastNoSubKeyInLC p m lc = true) :
    rawNoSubKeyInLC p (toRawSubMap subs) lc.toList = true := by
  unfold fastNoSubKeyInLC fastNoSubKeyNorm at h
  rw [← Array.all_toList, fastNormalize_toList] at h
  unfold rawNoSubKeyInLC
  rw [List.all_eq_true] at h ⊢
  intro t ht
  have hc := h t ht
  rw [Bool.not_eq_true', Std.HashMap.contains_eq_isSome_getElem?] at hc
  have hn : m[t.1]? = none := Option.not_isSome_iff_eq_none.mp (by rw [hc]; simp)
  rw [fastBuildSubMap_none hm hn]
  rfl

/-- Some term of `lc` is a substituted wire. -/
def fastHasSubKey (m : Std.HashMap Var FastLC) (lc : FastLC) : Bool :=
  lc.any (fun t => m.contains t.1)

/-- Tail-recursive term rewriting loop of `apply_substitution_in_place`. -/
def fastSubstTermsGo (p : Nat) (m : Std.HashMap Var FastLC) (lc : FastLC) (i : Nat)
    (out : FastLC) : FastLC :=
  if h : i < lc.size then
    match m[lc[i].1]? with
    | some rhs => fastSubstTermsGo p m lc (i + 1) (fastScalePush p lc[i].2 rhs out)
    | none => fastSubstTermsGo p m lc (i + 1) (out.push (lc[i].1, lc[i].2 % p))
  else out
termination_by lc.size - i

/-- Substitute and normalize. When no term is a substituted wire nothing is rewritten. -/
def fastApplySubLC (p : Nat) (m : Std.HashMap Var FastLC) (lc : FastLC) : FastLC :=
  if fastHasSubKey m lc then
    fastNormalize p (fastSubstTermsGo p m lc 0 (Array.emptyWithCapacity lc.size))
  else fastNormalize p lc

/-- Substitute in the three linear combinations, normalizing each exactly once. -/
def fastApplySubConstraintNorm (p : Nat) (m : Std.HashMap Var FastLC) (c : FastConstraint) :
    FastConstraint :=
  (fastApplySubLC p m c.1, fastApplySubLC p m c.2.1, fastApplySubLC p m c.2.2)

/-- Normalize the three linear combinations. -/
def fastNormConstraint (p : Nat) (c : FastConstraint) : FastConstraint :=
  (fastNormalize p c.1, fastNormalize p c.2.1, fastNormalize p c.2.2)

section FastSubst

variable {p : Nat} [FactPrime p]

theorem evalLC_toFp_fastSubstTermsGo {m : Std.HashMap Var FastLC} {w w' : Witness (Fp p)}
    (hsome : ∀ v rhs, m[v]? = some rhs → w' v = evalLC w (toFpLC p rhs.toList))
    (hnone : ∀ v, m[v]? = none → w' v = w v) (lc : FastLC) (i : Nat) (out : FastLC) :
    evalLC w (toFpLC p (fastSubstTermsGo p m lc i out).toList) =
      evalLC w (toFpLC p out.toList) + evalLC w' (toFpLC p (lc.toList.drop i)) := by
  induction hn : lc.size - i generalizing i out with
  | zero =>
    unfold fastSubstTermsGo
    have hi : ¬ i < lc.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi)]
    show _ = _ + (0 : Fp p)
    grind
  | succ n ih =>
    unfold fastSubstTermsGo
    have hi : i < lc.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi)]
    show _ = _ + (Fp.ofNat p lc[i].2 * w' lc[i].1 + evalLC w' (toFpLC p (lc.toList.drop (i + 1))))
    split
    · next rhs hr =>
      rw [ih (i + 1) _ (by omega), evalLC_toFp_fastScalePush, hsome _ _ hr]
      grind
    · next hr =>
      rw [ih (i + 1) _ (by omega), Array.toList_push, toFpLC_append, evalLC_append, hnone _ hr]
      show _ + (Fp.ofNat p (lc[i].2 % p) * w lc[i].1 + 0) + _ = _
      rw [ofNat_mod]
      grind

/-- **Fast substitution evaluates like the substituted witness**, for any witness `w'`
that agrees with `w` off the map and takes the value of the replacement on it. -/
theorem evalLC_toFp_fastApplySubLC {m : Std.HashMap Var FastLC} {w w' : Witness (Fp p)}
    (hsome : ∀ v rhs, m[v]? = some rhs → w' v = evalLC w (toFpLC p rhs.toList))
    (hnone : ∀ v, m[v]? = none → w' v = w v) (lc : FastLC) :
    evalLC w (toFpLC p (fastApplySubLC p m lc).toList) = evalLC w' (toFpLC p lc.toList) := by
  unfold fastApplySubLC
  by_cases hk : fastHasSubKey m lc = true
  · rw [ite_eq_left hk, evalLC_toFp_fastNormalize, evalLC_toFp_fastSubstTermsGo hsome hnone,
      List.drop_zero]
    show (0 : Fp p) + _ = _
    grind
  · rw [ite_eq_right hk, evalLC_toFp_fastNormalize]
    apply evalLC_congr
    intro v hv
    obtain ⟨c, hc⟩ := toFpLC_mentions hv
    symm
    apply hnone
    unfold fastHasSubKey at hk
    rw [← Array.any_toList, Bool.not_eq_true, List.any_eq_false] at hk
    have := hk (v, c) hc
    rw [Std.HashMap.contains_eq_isSome_getElem?] at this
    exact Option.not_isSome_iff_eq_none.mp this

theorem satisfies_fastApplySubConstraintNorm {m : Std.HashMap Var FastLC}
    {w w' : Witness (Fp p)}
    (hsome : ∀ v rhs, m[v]? = some rhs → w' v = evalLC w (toFpLC p rhs.toList))
    (hnone : ∀ v, m[v]? = none → w' v = w v) (c : FastConstraint) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint (fastApplySubConstraintNorm p m c))) ↔
      SatisfiesConstraint w' (toFpConstraint p (toRawConstraint c)) := by
  show evalLC w (toFpLC p (fastApplySubLC p m c.1).toList) *
      evalLC w (toFpLC p (fastApplySubLC p m c.2.1).toList) =
        evalLC w (toFpLC p (fastApplySubLC p m c.2.2).toList) ↔ _
  rw [evalLC_toFp_fastApplySubLC hsome hnone, evalLC_toFp_fastApplySubLC hsome hnone,
    evalLC_toFp_fastApplySubLC hsome hnone]
  exact Iff.rfl

theorem satisfies_fastNormConstraint (w : Witness (Fp p)) (c : FastConstraint) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint (fastNormConstraint p c))) ↔
      SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) := by
  show evalLC w (toFpLC p (fastNormalize p c.1).toList) *
      evalLC w (toFpLC p (fastNormalize p c.2.1).toList) =
        evalLC w (toFpLC p (fastNormalize p c.2.2).toList) ↔ _
  rw [evalLC_toFp_fastNormalize, evalLC_toFp_fastNormalize, evalLC_toFp_fastNormalize]
  exact Iff.rfl

/-- The hash map of an accepted substitution map, read on the reconstructed witness. -/
theorem fastBuildSubMap_reconstruct_some {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (hm : fastBuildSubMap subs = some m) (w : Witness (Fp p)) :
    ∀ v rhs, m[v]? = some rhs →
      reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w v =
        evalLC w (toFpLC p rhs.toList) :=
  fun _ _ hv =>
    reconstructOnePass_of_some w (lookup_toFpSubMap_of_some (fastBuildSubMap_some hm hv))

theorem fastBuildSubMap_reconstruct_none {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (hm : fastBuildSubMap subs = some m) (w : Witness (Fp p)) :
    ∀ v, m[v]? = none → reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w v = w v :=
  fun _ hv =>
    reconstructOnePass_of_none w (lookup_toFpSubMap_of_none (fastBuildSubMap_none hm hv))

/-- A witness satisfying the map reads every binding of the hash map as an equation. -/
theorem fastBuildSubMap_satisfiesSub_some {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (hm : fastBuildSubMap subs = some m) {w : Witness (Fp p)}
    (hsub : SubMap.SatisfiesSub w (toFpSubMap p (toRawSubMap subs))) :
    ∀ v rhs, m[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList) :=
  fun v _ hv => hsub v _ (lookup_toFpSubMap_of_some (fastBuildSubMap_some hm hv))

theorem fastProtects_sound {numPub : Nat} {subs : FastSubMap}
    (h : fastProtects numPub subs = true) :
    SubMap.Protects numPub (toFpSubMap p (toRawSubMap subs)) :=
  rawProtects_sound (fastProtects_raw h)

/-- For a map accepted by `fastIsCanonical`, one reconstruction pass yields a witness
satisfying every substitution. -/
theorem fastIsCanonical_satisfiesSub {subs : FastSubMap} {m : Std.HashMap Var FastLC}
    (hm : fastBuildSubMap subs = some m) (h : fastIsCanonical p m subs = true)
    (w : Witness (Fp p)) :
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
      (toFpSubMap p (toRawSubMap subs)) := by
  intro v lc hl
  rw [reconstructOnePass_of_some w hl]
  obtain ⟨rhs, hr, rfl⟩ := lookup_toFpSubMap_some_inv hl
  obtain ⟨t, ht, he⟩ := List.mem_map.mp (rawSubLookup_mem hr)
  unfold fastIsCanonical at h
  rw [← Array.all_toList, List.all_eq_true] at h
  have hk := fastNoSubKeyInLC_raw hm (h t ht)
  have he' : t.2.toList = rhs := congrArg Prod.snd he
  rw [he'] at hk
  exact (evalLC_reconstruct_of_noSubKey hk w).symm

end FastSubst

/-! ## Degree-≤2 polynomials on arrays -/

/-- Array mirror of `rawPolyPushNZ` (pushes at the end). -/
@[inline] def fastPolyPushNZ (p : Nat) (out : FastPoly) (m : RawMono) (c : Nat) : FastPoly :=
  let r := c % p
  if r = 0 then out else out.push (m, r)

theorem fastPolyPushNZ_toList (p : Nat) (out : FastPoly) (m : RawMono) (c : Nat) :
    (fastPolyPushNZ p out m c).toList = out.toList ++ rawPolyPushNZ p m c [] := by
  unfold fastPolyPushNZ rawPolyPushNZ
  by_cases h : c % p = 0
  · simp [h]
  · simp [h]

/-- Tail-recursive merge of the runs of equal monomials of a sorted array. -/
def fastPolyMergeRunGo (p : Nat) (arr : FastPoly) (i : Nat) (m : RawMono) (acc : Nat)
    (out : FastPoly) : FastPoly :=
  if h : i < arr.size then
    let t := arr[i]
    if t.1 = m then fastPolyMergeRunGo p arr (i + 1) m ((acc + t.2) % p) out
    else fastPolyMergeRunGo p arr (i + 1) t.1 t.2 (fastPolyPushNZ p out m acc)
  else fastPolyPushNZ p out m acc
termination_by arr.size - i

theorem fastPolyMergeRunGo_toList (p : Nat) (arr : FastPoly) (i : Nat) (m : RawMono)
    (acc : Nat) (out : FastPoly) :
    (fastPolyMergeRunGo p arr i m acc out).toList =
      out.toList ++ rawPolyMergeRun p m acc (arr.toList.drop i) := by
  induction hn : arr.size - i generalizing i m acc out with
  | zero =>
    unfold fastPolyMergeRunGo
    have hi : ¬ i < arr.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi),
      fastPolyPushNZ_toList]
    rfl
  | succ n ih =>
    unfold fastPolyMergeRunGo
    have hi : i < arr.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi)]
    show (if arr[i].1 = m then _ else _ : FastPoly).toList =
      out.toList ++ (if arr[i].1 = m then rawPolyMergeRun p m ((acc + arr[i].2) % p) _
        else rawPolyPushNZ p m acc (rawPolyMergeRun p arr[i].1 arr[i].2 _))
    by_cases hv : arr[i].1 = m
    · rw [ite_eq_left hv, ite_eq_left hv, ih (i + 1) m _ out (by omega)]
    · rw [ite_eq_right hv, ite_eq_right hv, ih (i + 1) _ _ _ (by omega), fastPolyPushNZ_toList,
        List.append_assoc, ← rawPolyPushNZ_eq_append]

/-- Merge adjacent equal monomials of a sorted array. -/
def fastPolyMergeSorted (p : Nat) (s : FastPoly) : FastPoly :=
  if h : 0 < s.size then
    fastPolyMergeRunGo p s 1 s[0].1 s[0].2 (Array.emptyWithCapacity s.size)
  else #[]

theorem fastPolyMergeSorted_toList (p : Nat) (s : FastPoly) :
    (fastPolyMergeSorted p s).toList = rawPolyMergeSorted p s.toList := by
  unfold fastPolyMergeSorted
  by_cases h : 0 < s.size
  · rw [dite_eq_left h, fastPolyMergeRunGo_toList]
    obtain ⟨l⟩ := s
    cases l with
    | nil => simp at h
    | cons t rest => simp [rawPolyMergeSorted]
  · rw [dite_eq_right h]
    have : s = #[] := Array.eq_empty_of_size_eq_zero (by omega)
    rw [this]
    rfl

/-- Canonical form of a polynomial modulo `p`. -/
def fastPolyNormalize (p : Nat) (poly : FastPoly) : FastPoly :=
  fastPolyMergeSorted p (poly.mergeSort (fun a b => monoLe a.1 b.1))

theorem fastPolyNormalize_toList (p : Nat) (poly : FastPoly) :
    (fastPolyNormalize p poly).toList = rawPolyNormalize p poly.toList := by
  unfold fastPolyNormalize rawPolyNormalize
  rw [fastPolyMergeSorted_toList, Array.toList_mergeSort]

/-- `(ca * x_u) * Σ cb * x_v`, appended to `out`. -/
def fastMulTermRowGo (p : Nat) (u : Var) (ca : Nat) (b : FastLC) (j : Nat) (out : FastPoly) :
    FastPoly :=
  if h : j < b.size then
    fastMulTermRowGo p u ca b (j + 1) (out.push (mkMono u b[j].1, (ca * b[j].2) % p))
  else out
termination_by b.size - j

theorem fastMulTermRowGo_toList (p : Nat) (u : Var) (ca : Nat) (b : FastLC) (j : Nat)
    (out : FastPoly) :
    (fastMulTermRowGo p u ca b j out).toList =
      out.toList ++ rawMulTermRow p u ca (b.toList.drop j) := by
  induction hn : b.size - j generalizing j out with
  | zero =>
    unfold fastMulTermRowGo
    have hj : ¬ j < b.size := by omega
    rw [dite_eq_right hj, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hj)]
    exact (List.append_nil _).symm
  | succ n ih =>
    unfold fastMulTermRowGo
    have hj : j < b.size := by omega
    rw [dite_eq_left hj, List.drop_eq_getElem_cons (by simpa using hj), ih (j + 1) _ (by omega)]
    simp [rawMulTermRow]

/-- All pairwise products of the terms of two linear combinations, appended to `out`. -/
def fastMulTermsGo (p : Nat) (a b : FastLC) (i : Nat) (out : FastPoly) : FastPoly :=
  if h : i < a.size then
    fastMulTermsGo p a b (i + 1) (fastMulTermRowGo p a[i].1 a[i].2 b 0 out)
  else out
termination_by a.size - i

theorem fastMulTermsGo_toList (p : Nat) (a b : FastLC) (i : Nat) (out : FastPoly) :
    (fastMulTermsGo p a b i out).toList =
      out.toList ++ rawMulTerms p (a.toList.drop i) b.toList := by
  induction hn : a.size - i generalizing i out with
  | zero =>
    unfold fastMulTermsGo
    have hi : ¬ i < a.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi)]
    exact (List.append_nil _).symm
  | succ n ih =>
    unfold fastMulTermsGo
    have hi : i < a.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi), ih (i + 1) _ (by omega),
      fastMulTermRowGo_toList, List.drop_zero]
    simp [rawMulTerms]

/-- `-Σ c * x_v` as linear monomials `x_0 * x_v`, appended to `out`. -/
def fastNegLinTermsGo (p : Nat) (cc : FastLC) (i : Nat) (out : FastPoly) : FastPoly :=
  if h : i < cc.size then
    fastNegLinTermsGo p cc (i + 1) (out.push ((Var.ONE, cc[i].1), (p - cc[i].2 % p) % p))
  else out
termination_by cc.size - i

theorem fastNegLinTermsGo_toList (p : Nat) (cc : FastLC) (i : Nat) (out : FastPoly) :
    (fastNegLinTermsGo p cc i out).toList =
      out.toList ++ rawNegLinTerms p (cc.toList.drop i) := by
  induction hn : cc.size - i generalizing i out with
  | zero =>
    unfold fastNegLinTermsGo
    have hi : ¬ i < cc.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi)]
    exact (List.append_nil _).symm
  | succ n ih =>
    unfold fastNegLinTermsGo
    have hi : i < cc.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi), ih (i + 1) _ (by omega)]
    simp [rawNegLinTerms]

/-- The canonical polynomial `A * B - C` of already normalized linear combinations. -/
def fastExpandConstraintNorm (p : Nat) (na nb nc : FastLC) : FastPoly :=
  fastPolyNormalize p
    (fastNegLinTermsGo p nc 0
      (fastMulTermsGo p na nb 0 (Array.emptyWithCapacity (na.size * nb.size + nc.size))))

theorem fastExpandConstraintNorm_toList (p : Nat) (na nb nc : FastLC) :
    (fastExpandConstraintNorm p na nb nc).toList =
      rawPolyNormalize p (rawMulTerms p na.toList nb.toList ++ rawNegLinTerms p nc.toList) := by
  unfold fastExpandConstraintNorm
  rw [fastPolyNormalize_toList, fastNegLinTermsGo_toList, fastMulTermsGo_toList]
  simp

/-- The polynomial `A * B - C` of a constraint, in canonical form. -/
def fastExpandConstraint (p : Nat) (c : FastConstraint) : FastPoly :=
  fastExpandConstraintNorm p (fastNormalize p c.1) (fastNormalize p c.2.1) (fastNormalize p c.2.2)

/-- **The fast expansion is the specification expansion.** -/
theorem fastExpandConstraint_toList (p : Nat) (c : FastConstraint) :
    (fastExpandConstraint p c).toList = rawExpandConstraint p (toRawConstraint c) := by
  unfold fastExpandConstraint rawExpandConstraint toRawConstraint
  rw [fastExpandConstraintNorm_toList, fastNormalize_toList, fastNormalize_toList,
    fastNormalize_toList]

/-- Two constraints denote the same polynomial `A * B - C`. -/
def fastPolyEq (p : Nat) (c₁ c₂ : FastConstraint) : Bool :=
  fastExpandConstraint p c₁ == fastExpandConstraint p c₂

theorem fastPolyEq_raw {p : Nat} {c₁ c₂ : FastConstraint} (h : fastPolyEq p c₁ c₂ = true) :
    rawPolyEq p (toRawConstraint c₁) (toRawConstraint c₂) = true := by
  unfold fastPolyEq at h
  unfold rawPolyEq
  rw [← fastExpandConstraint_toList, ← fastExpandConstraint_toList, eq_of_beq h]
  exact decide_eq_true rfl

/-- The constraint `(pivot - rhs) * 1 = 0`. -/
def fastLinearEqConstraint (p : Nat) (pivot : Var) (rhs : FastLC) : FastConstraint :=
  (#[(pivot, 1)] ++ rhs.map (fun t => (t.1, p - t.2 % p)), #[(Var.ONE, 1)], #[])

theorem toRawConstraint_fastLinearEqConstraint (p : Nat) (pivot : Var) (rhs : FastLC) :
    toRawConstraint (fastLinearEqConstraint p pivot rhs) =
      rawLinearEqConstraint p pivot rhs.toList := by
  simp [toRawConstraint, fastLinearEqConstraint, rawLinearEqConstraint, rawSub, rawNeg,
    rawFromVar]

/-- Tail-recursive loop appending `α * poly` to `out`. -/
def fastScalePolyPushGo (p α : Nat) (poly : FastPoly) (i : Nat) (out : FastPoly) : FastPoly :=
  if h : i < poly.size then
    fastScalePolyPushGo p α poly (i + 1) (out.push (poly[i].1, (α * poly[i].2) % p))
  else out
termination_by poly.size - i

theorem fastScalePolyPushGo_toList (p α : Nat) (poly : FastPoly) (i : Nat) (out : FastPoly) :
    (fastScalePolyPushGo p α poly i out).toList =
      out.toList ++ rawScalePoly p α (poly.toList.drop i) := by
  induction hn : poly.size - i generalizing i out with
  | zero =>
    unfold fastScalePolyPushGo
    have hi : ¬ i < poly.size := by omega
    rw [dite_eq_right hi, List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi)]
    exact (List.append_nil _).symm
  | succ n ih =>
    unfold fastScalePolyPushGo
    have hi : i < poly.size := by omega
    rw [dite_eq_left hi, List.drop_eq_getElem_cons (by simpa using hi), ih (i + 1) _ (by omega)]
    simp [rawScalePoly]

/-- The unnormalized terms of `Σ α * (A * B - C)(pool[idx])`; `none` on a bad index. -/
def fastLinComboTermsGo (p : Nat) (pool : Array FastConstraint) (combo : Array (Nat × Nat))
    (i : Nat) (out : FastPoly) : Option FastPoly :=
  if h : i < combo.size then
    match pool[combo[i].1]? with
    | none => none
    | some c =>
      fastLinComboTermsGo p pool combo (i + 1)
        (fastScalePolyPushGo p combo[i].2 (fastExpandConstraint p c) 0 out)
  else some out
termination_by combo.size - i

/-- The one-binding substitution map `pivot ↦ rhs`. -/
def fastSingleSub (pivot : Var) (rhs : FastLC) : Std.HashMap Var FastLC :=
  (∅ : Std.HashMap Var FastLC).insert pivot rhs

/-- Check one derivation step and append the derived row to the pool. -/
def fastRunStep (p : Nat) (pool : Array FastConstraint) :
    FastOptStep → Option (Array FastConstraint)
  | .polyCombo combo target =>
    match fastLinComboTermsGo p pool combo 0 #[] with
    | none => none
    | some terms =>
      if fastPolyNormalize p terms == fastExpandConstraint p target then some (pool.push target)
      else none
  | .applyLin targetIdx linIdx pivot rhs =>
    match pool[targetIdx]? with
    | none => none
    | some tc =>
      match pool[linIdx]? with
      | none => none
      | some lc =>
        if fastPolyEq p lc (fastLinearEqConstraint p pivot rhs) then
          some (pool.push (fastApplySubConstraintNorm p (fastSingleSub pivot rhs) tc))
        else none

/-- Tail-recursive loop of `fastRunSteps`. -/
def fastRunStepsGo (p : Nat) (steps : Array FastOptStep) (i : Nat)
    (pool : Array FastConstraint) : Option (Array FastConstraint) :=
  if h : i < steps.size then
    match fastRunStep p pool steps[i] with
    | none => none
    | some pool' => fastRunStepsGo p steps (i + 1) pool'
  else some pool
termination_by steps.size - i

/-- Run a whole derivation starting from `pool`. -/
def fastRunSteps (p : Nat) (pool : Array FastConstraint) (steps : Array FastOptStep) :
    Option (Array FastConstraint) :=
  fastRunStepsGo p steps 0 pool

section FastPoly

variable {p : Nat} [FactPrime p]

theorem evalRawPoly_fastExpandConstraintNorm (w : Witness (Fp p)) (h1 : w Var.ONE = 1)
    (na nb nc : FastLC) :
    evalRawPoly p w (fastExpandConstraintNorm p na nb nc).toList =
      evalLC w (toFpLC p na.toList) * evalLC w (toFpLC p nb.toList) -
        evalLC w (toFpLC p nc.toList) := by
  rw [fastExpandConstraintNorm_toList, evalRawPoly_normalize, evalRawPoly_append,
    evalRawPoly_mulTerms, evalRawPoly_negLinTerms w h1]
  grind

/-- Every row of the pool holds under `w`. -/
def FastPoolSat (w : Witness (Fp p)) (pool : Array FastConstraint) : Prop :=
  ∀ (i : Nat) (c : FastConstraint), pool[i]? = some c →
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c))

theorem FastPoolSat.push {w : Witness (Fp p)} {pool : Array FastConstraint}
    {c : FastConstraint} (h : FastPoolSat w pool)
    (hc : SatisfiesConstraint w (toFpConstraint p (toRawConstraint c))) :
    FastPoolSat w (pool.push c) := by
  intro i d hd
  rw [Array.getElem?_push] at hd
  by_cases hi : i = pool.size
  · rw [ite_eq_left hi] at hd
    cases hd
    exact hc
  · rw [ite_eq_right hi] at hd
    exact h i d hd

theorem FastPoolSat.getElem {w : Witness (Fp p)} {pool : Array FastConstraint}
    (h : FastPoolSat w pool) (i : Nat) (hi : i < pool.size) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint pool[i])) :=
  h i _ (Array.getElem?_eq_getElem hi)

theorem fastPoolSat_of_satisfies {sys : FastSystem} {w : Witness (Fp p)}
    (hw : Satisfies w (toFpSystem p (toRawSystem sys))) : FastPoolSat w sys := by
  intro i c hc
  apply hw.2
  refine List.mem_map.mpr ⟨toRawConstraint c, List.mem_map.mpr ⟨c, ?_, rfl⟩, rfl⟩
  rw [← Array.getElem?_toList] at hc
  exact List.mem_of_getElem? hc

theorem satisfies_of_fastPoolSat {sys : FastSystem} {w : Witness (Fp p)} (h1 : w Var.ONE = 1)
    (hp : FastPoolSat w sys) : Satisfies w (toFpSystem p (toRawSystem sys)) := by
  refine ⟨h1, fun c' hc' => ?_⟩
  obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hc'
  obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hr
  obtain ⟨i, hi⟩ := List.getElem?_of_mem hc
  rw [Array.getElem?_toList] at hi
  exact hp i c hi

theorem fastLinComboTermsGo_eval_zero {w : Witness (Fp p)} {pool : Array FastConstraint}
    (h1 : w Var.ONE = 1) (hp : FastPoolSat w pool) (combo : Array (Nat × Nat)) (i : Nat)
    (out acc : FastPoly) (hout : evalRawPoly p w out.toList = 0)
    (h : fastLinComboTermsGo p pool combo i out = some acc) :
    evalRawPoly p w acc.toList = 0 := by
  induction hn : combo.size - i generalizing i out with
  | zero =>
    unfold fastLinComboTermsGo at h
    have hi : ¬ i < combo.size := by omega
    rw [dite_eq_right hi] at h
    cases h
    exact hout
  | succ n ih =>
    unfold fastLinComboTermsGo at h
    have hi : i < combo.size := by omega
    rw [dite_eq_left hi] at h
    split at h
    · cases h
    · next c hc =>
      refine ih (i + 1) _ ?_ h (by omega)
      rw [fastScalePolyPushGo_toList, List.drop_zero, evalRawPoly_append, evalRawPoly_scale, hout,
        fastExpandConstraint_toList,
        evalRawPoly_expandConstraint_eq_zero_of_satisfies (hp _ c hc) h1]
      grind

theorem fastRunStep_sound {w : Witness (Fp p)} (h1 : w Var.ONE = 1)
    {pool pool' : Array FastConstraint} {step : FastOptStep} (hp : FastPoolSat w pool)
    (h : fastRunStep p pool step = some pool') : FastPoolSat w pool' := by
  cases step with
  | polyCombo combo target =>
    rw [fastRunStep] at h
    split at h
    · cases h
    · next terms ht =>
      by_cases heq : (fastPolyNormalize p terms == fastExpandConstraint p target) = true
      · rw [ite_eq_left heq] at h
        cases h
        apply hp.push
        apply satisfies_of_evalRawPoly_expandConstraint_eq_zero h1
        rw [← fastExpandConstraint_toList, ← eq_of_beq heq, fastPolyNormalize_toList,
          evalRawPoly_normalize]
        exact fastLinComboTermsGo_eval_zero h1 hp combo 0 #[] terms rfl ht
      · rw [ite_eq_right heq] at h
        cases h
  | applyLin targetIdx linIdx pivot rhs =>
    rw [fastRunStep] at h
    split at h
    · cases h
    · next tc ht =>
      split at h
      · cases h
      · next lc hl =>
        by_cases heq : fastPolyEq p lc (fastLinearEqConstraint p pivot rhs) = true
        · rw [ite_eq_left heq] at h
          cases h
          apply hp.push
          have heq' := fastPolyEq_raw heq
          rw [toRawConstraint_fastLinearEqConstraint] at heq'
          have hpiv : w pivot = evalLC w (toFpLC p rhs.toList) :=
            (satisfies_rawLinearEqConstraint_iff w h1 pivot rhs.toList).mp
              ((rawPolyEq_sat_iff heq' h1).mp (hp _ lc hl))
          refine (satisfies_fastApplySubConstraintNorm (w' := w) ?_ ?_ tc).mpr (hp _ tc ht)
          · intro v r hv
            unfold fastSingleSub at hv
            rw [Std.HashMap.getElem?_insert] at hv
            by_cases hpv : pivot = v
            · simp only [hpv, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hv
              rw [← hv, ← hpv]
              exact hpiv
            · simp [hpv] at hv
          · intro v _
            rfl
        · rw [ite_eq_right heq] at h
          cases h

theorem fastRunStepsGo_sound {w : Witness (Fp p)} (h1 : w Var.ONE = 1)
    (steps : Array FastOptStep) (i : Nat) (pool pool' : Array FastConstraint)
    (hp : FastPoolSat w pool) (h : fastRunStepsGo p steps i pool = some pool') :
    FastPoolSat w pool' := by
  induction hn : steps.size - i generalizing i pool with
  | zero =>
    unfold fastRunStepsGo at h
    have hi : ¬ i < steps.size := by omega
    rw [dite_eq_right hi] at h
    cases h
    exact hp
  | succ n ih =>
    unfold fastRunStepsGo at h
    have hi : i < steps.size := by omega
    rw [dite_eq_left hi] at h
    split at h
    · cases h
    · next mid hs => exact ih (i + 1) mid (fastRunStep_sound h1 hp hs) h (by omega)

/-- **Every row derived by an accepted derivation holds wherever the initial pool holds.** -/
theorem fastRunSteps_sound {w : Witness (Fp p)} (h1 : w Var.ONE = 1)
    {steps : Array FastOptStep} {pool pool' : Array FastConstraint} (hp : FastPoolSat w pool)
    (h : fastRunSteps p pool steps = some pool') : FastPoolSat w pool' :=
  fastRunStepsGo_sound h1 steps 0 pool pool' hp h

end FastPoly

/-! ## Canonical keys, matching and triviality -/

theorem nat_all_true :
    ∀ {n : Nat} {f : (i : Nat) → i < n → Bool}, Nat.all n f = true →
      ∀ (i : Nat) (h : i < n), f i h = true
  | 0, _, _, i, h => absurd h (Nat.not_lt_zero i)
  | n + 1, f, hall, i, h => by
    rw [Nat.all_succ, Bool.and_eq_true] at hall
    by_cases hi : i = n
    · subst hi
      exact hall.2
    · exact nat_all_true hall.1 i (by omega)

/-- Tail-recursive lexicographic comparison of two linear combinations of equal size. -/
def fastLcLeGo (a b : FastLC) (i : Nat) : Bool :=
  if h : i < a.size then
    if h' : i < b.size then
      let x := a[i]
      let y := b[i]
      if x.1 < y.1 then true
      else if y.1 < x.1 then false
      else if x.2 < y.2 then true
      else if y.2 < x.2 then false
      else fastLcLeGo a b (i + 1)
    else false
  else true
termination_by a.size - i

/-- A total order on linear combinations: by size, then lexicographic on the terms. -/
def fastLcLe (a b : FastLC) : Bool :=
  if a.size < b.size then true
  else if b.size < a.size then false
  else fastLcLeGo a b 0

/-- Order the two factors so that `(a, b, c)` and `(b, a, c)` share one hash key. -/
def fastCanonConstraintKey (na nb nc : FastLC) : FastLC × FastLC × FastLC :=
  if fastLcLe na nb then (na, nb, nc) else (nb, na, nc)

/-- Equality up to commutation of the factors, on already normalized constraints. -/
def fastConstraintCanonEqNorm (c d : FastConstraint) : Bool :=
  c.2.2 == d.2.2 && ((c.1 == d.1 && c.2.1 == d.2.1) || (c.1 == d.2.1 && c.2.1 == d.1))

/-- Canonical equality of two constraints. -/
def fastConstraintCanonEq (p : Nat) (c d : FastConstraint) : Bool :=
  fastConstraintCanonEqNorm (fastNormConstraint p c) (fastNormConstraint p d)

/-- The monic key of the linear form of a constraint with a constant factor. -/
def fastLinearKeyOf (p : Nat) (c : FastConstraint) : Option FastLC :=
  match fastConstraintAsLinear p c.1 c.2.1 c.2.2 with
  | some lin => fastLinearMonicKey p lin
  | none => none

/-- Both constraints are linear equations with the same monic key. -/
def fastLinearMatchNorm (p : Nat) (c d : FastConstraint) : Bool :=
  match fastLinearKeyOf p c with
  | none => false
  | some k₁ =>
    match fastLinearKeyOf p d with
    | none => false
    | some k₂ => k₁ == k₂

/-- Canonically equal, or the same linear equation up to a nonzero scalar. -/
def fastConstraintMatchNorm (p : Nat) (c d : FastConstraint) : Bool :=
  fastConstraintCanonEqNorm c d || fastLinearMatchNorm p c d

/-- Triviality of an already normalized constraint. A constraint with a constant factor
(`0 * B = 0`, `A * 0 = 0`, `const * const = const`, every linear tautology) is trivial iff
its linear form is empty; otherwise fall back on the polynomial `A * B - C`. -/
def fastIsTrivialNorm (p : Nat) (c : FastConstraint) : Bool :=
  match fastConstraintAsLinear p c.1 c.2.1 c.2.2 with
  | some lin => lin.isEmpty
  | none => (fastExpandConstraintNorm p c.1 c.2.1 c.2.2).isEmpty

section FastMatch

variable {p : Nat} [FactPrime p]

theorem satisfies_fastCanonConstraintKey (w : Witness (Fp p)) (na nb nc : FastLC) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint (fastCanonConstraintKey na nb nc))) ↔
      SatisfiesConstraint w (toFpConstraint p (toRawConstraint (na, nb, nc))) := by
  unfold fastCanonConstraintKey
  by_cases h : fastLcLe na nb = true
  · rw [ite_eq_left h]
  · rw [ite_eq_right h]
    show evalLC w (toFpLC p nb.toList) * evalLC w (toFpLC p na.toList) = _ ↔
      evalLC w (toFpLC p na.toList) * evalLC w (toFpLC p nb.toList) = _
    have e : evalLC w (toFpLC p nb.toList) * evalLC w (toFpLC p na.toList) =
        evalLC w (toFpLC p na.toList) * evalLC w (toFpLC p nb.toList) := by grind
    rw [e]
    exact Iff.rfl

theorem fastConstraintCanonEqNorm_sat_iff {c d : FastConstraint}
    (h : fastConstraintCanonEqNorm c d = true) (w : Witness (Fp p)) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) ↔
      SatisfiesConstraint w (toFpConstraint p (toRawConstraint d)) := by
  obtain ⟨ca, cb, cc⟩ := c
  obtain ⟨da, db, dc⟩ := d
  simp only [fastConstraintCanonEqNorm, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
  obtain ⟨hc, hab⟩ := h
  subst hc
  rcases hab with ⟨ha, hb⟩ | ⟨ha, hb⟩
  · subst ha hb
    exact Iff.rfl
  · subst ha hb
    show evalLC w (toFpLC p ca.toList) * evalLC w (toFpLC p cb.toList) = _ ↔
      evalLC w (toFpLC p cb.toList) * evalLC w (toFpLC p ca.toList) = _
    have e : evalLC w (toFpLC p ca.toList) * evalLC w (toFpLC p cb.toList) =
        evalLC w (toFpLC p cb.toList) * evalLC w (toFpLC p ca.toList) := by grind
    rw [e]
    exact Iff.rfl

theorem fastConstraintCanonEq_sat_iff {c d : FastConstraint}
    (h : fastConstraintCanonEq p c d = true) (w : Witness (Fp p)) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) ↔
      SatisfiesConstraint w (toFpConstraint p (toRawConstraint d)) := by
  rw [← satisfies_fastNormConstraint w c, ← satisfies_fastNormConstraint w d]
  exact fastConstraintCanonEqNorm_sat_iff h w

/-- A constraint with a monic key holds iff the key vanishes. -/
theorem fastLinearKeyOf_sat_iff {c : FastConstraint} {key : FastLC}
    (h : fastLinearKeyOf p c = some key) {w : Witness (Fp p)} (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) ↔
      evalLC w (toFpLC p key.toList) = 0 := by
  unfold fastLinearKeyOf at h
  split at h
  · next lin hlin =>
    exact (fastConstraintAsLinear_sound hlin h1).trans
      (fastLinearMonicKey_eval_zero_iff h w).symm
  · cases h

theorem fastConstraintMatchNorm_sat_iff {c d : FastConstraint}
    (h : fastConstraintMatchNorm p c d = true) {w : Witness (Fp p)} (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) ↔
      SatisfiesConstraint w (toFpConstraint p (toRawConstraint d)) := by
  unfold fastConstraintMatchNorm at h
  rcases Bool.or_eq_true_iff.mp h with h | h
  · exact fastConstraintCanonEqNorm_sat_iff h w
  · unfold fastLinearMatchNorm at h
    split at h
    · cases h
    · next k₁ hk₁ =>
      split at h
      · cases h
      · next k₂ hk₂ =>
        rw [fastLinearKeyOf_sat_iff hk₁ h1, fastLinearKeyOf_sat_iff hk₂ h1, eq_of_beq h]

/-- A constraint flagged by `fastIsTrivialNorm` holds under every witness with `w ONE = 1`. -/
theorem fastIsTrivialNorm_sound {c : FastConstraint} {w : Witness (Fp p)}
    (h : fastIsTrivialNorm p c = true) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) := by
  unfold fastIsTrivialNorm at h
  split at h
  · next lin hlin =>
    rw [Array.isEmpty_iff] at h
    subst h
    exact fastConstraintAsLinear_empty_sound hlin h1
  · rw [Array.isEmpty_iff] at h
    have hz := evalRawPoly_fastExpandConstraintNorm w h1 c.1 c.2.1 c.2.2
    rw [h] at hz
    exact PrimeField.eq_of_sub_eq_zero hz.symm

end FastMatch

/-! ## Indexing the `post` pool -/

/-- One pass over the pool: normalize every row once, record its canonical key and, when
it is a linear equation, its monic key. -/
def fastPostIndexGo (p : Nat) (pool : FastSystem) (i : Nat)
    (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit) (lin : Std.HashMap FastLC Unit) :
    Std.HashMap (FastLC × FastLC × FastLC) Unit × Std.HashMap FastLC Unit :=
  if h : i < pool.size then
    let c := fastNormConstraint p pool[i]
    let canon' := canon.insert (fastCanonConstraintKey c.1 c.2.1 c.2.2) ()
    match fastLinearKeyOf p c with
    | some k => fastPostIndexGo p pool (i + 1) canon' (lin.insert k ())
    | none => fastPostIndexGo p pool (i + 1) canon' lin
  else (canon, lin)
termination_by pool.size - i

/-- Every canonical key of the set is the key of a pool row. -/
def FastCanonInv (p : Nat) (pool : FastSystem)
    (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit) : Prop :=
  ∀ k, canon.contains k = true → ∃ (j : Nat) (d : FastConstraint), pool[j]? = some d ∧
    k = fastCanonConstraintKey (fastNormConstraint p d).1 (fastNormConstraint p d).2.1
      (fastNormConstraint p d).2.2

/-- Every monic key of the set is the key of a (linear) pool row. -/
def FastLinInv (p : Nat) (pool : FastSystem) (lin : Std.HashMap FastLC Unit) : Prop :=
  ∀ k, lin.contains k = true → ∃ (j : Nat) (d : FastConstraint), pool[j]? = some d ∧
    fastLinearKeyOf p (fastNormConstraint p d) = some k

theorem fastPostIndexGo_inv (p : Nat) (pool : FastSystem) (i : Nat)
    (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit) (lin : Std.HashMap FastLC Unit)
    (hc : FastCanonInv p pool canon) (hl : FastLinInv p pool lin) :
    FastCanonInv p pool (fastPostIndexGo p pool i canon lin).1 ∧
      FastLinInv p pool (fastPostIndexGo p pool i canon lin).2 := by
  induction hn : pool.size - i generalizing i canon lin with
  | zero =>
    unfold fastPostIndexGo
    have hi : ¬ i < pool.size := by omega
    rw [dite_eq_right hi]
    exact ⟨hc, hl⟩
  | succ n ih =>
    unfold fastPostIndexGo
    have hi : i < pool.size := by omega
    rw [dite_eq_left hi]
    have hc' : FastCanonInv p pool
        (canon.insert (fastCanonConstraintKey (fastNormConstraint p pool[i]).1
          (fastNormConstraint p pool[i]).2.1 (fastNormConstraint p pool[i]).2.2) ()) := by
      intro k hk
      rw [Std.HashMap.contains_insert, Bool.or_eq_true] at hk
      rcases hk with he | hk
      · exact ⟨i, pool[i], Array.getElem?_eq_getElem hi, (eq_of_beq he).symm⟩
      · exact hc k hk
    dsimp only
    split
    · next k hk =>
      refine ih (i + 1) _ _ hc' ?_ (by omega)
      intro k' hk'
      rw [Std.HashMap.contains_insert, Bool.or_eq_true] at hk'
      rcases hk' with he | hk'
      · exact ⟨i, pool[i], Array.getElem?_eq_getElem hi, by rw [← eq_of_beq he]; exact hk⟩
      · exact hl k' hk'
    · exact ih (i + 1) _ _ hc' hl (by omega)

/-- A rewritten `pre` row is covered: it matches a pool row canonically, it is trivial, or
it is the same linear equation as a pool row up to a nonzero scalar. -/
def fastPreRowOk (p : Nat) (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (lin : Std.HashMap FastLC Unit) (c : FastConstraint) : Bool :=
  canon.contains (fastCanonConstraintKey c.1 c.2.1 c.2.2) || fastIsTrivialNorm p c ||
    (match fastLinearKeyOf p c with
     | some k => lin.contains k
     | none => false)

/-- A `post`-side binding `(src, v, rhs)`: the equation `v = rhs`, justified either
directly by a monic-linear row of the indexed pool (`src = none`, `POST_SUB`) or by the pool
row `pool[linIdx]` reduced with the already verified prefix of the map (`src = some linIdx`,
`POST_SUB_FROM`). -/
abbrev FastPostSub := Option Nat × Var × FastLC

/-- One binding of the `post`-side map is justified, `m` being the map verified so far. -/
def fastPostSubOk (p : Nat) (pool : FastSystem) (lin : Std.HashMap FastLC Unit)
    (m : Std.HashMap Var FastLC) (e : FastPostSub) : Bool :=
  match fastLinearKeyOf p (fastNormConstraint p (fastLinearEqConstraint p e.2.1 e.2.2)) with
  | none => false
  | some key =>
    match e.1 with
    | none => lin.contains key
    | some linIdx =>
      match pool[linIdx]? with
      | none => false
      | some d =>
        match fastConstraintAsLinear p (fastNormalize p d.1) (fastNormalize p d.2.1)
            (fastNormalize p d.2.2) with
        | none => false
        | some dLin =>
          match fastLinearMonicKey p (fastApplySubLC p m dLin) with
          | none => false
          | some k => k == key

/-- Tail-recursive loop of `fastBuildPostSubMap`. -/
def fastBuildPostSubMapGo (p : Nat) (pool : FastSystem) (lin : Std.HashMap FastLC Unit)
    (postSubs : Array FastPostSub) (i : Nat) (m : Std.HashMap Var FastLC) :
    Option (Std.HashMap Var FastLC) :=
  if h : i < postSubs.size then
    if m.contains postSubs[i].2.1 then none
    else if fastPostSubOk p pool lin m postSubs[i] then
      fastBuildPostSubMapGo p pool lin postSubs (i + 1)
        (m.insert postSubs[i].2.1 (fastNormalize p postSubs[i].2.2))
    else none
  else some m
termination_by postSubs.size - i

/-- The `post`-side rewrite map: every binding `v ↦ rhs` must be an equation `v = rhs` that
is a (monic-linear) row of the indexed pool, or a pool row reduced with the bindings verified
before it. `none` when a wire is bound twice or a binding is not justified. Replacements are
stored normalized. -/
def fastBuildPostSubMap (p : Nat) (pool : FastSystem) (lin : Std.HashMap FastLC Unit)
    (postSubs : Array FastPostSub) : Option (Std.HashMap Var FastLC) :=
  fastBuildPostSubMapGo p pool lin postSubs 0 (Std.HashMap.emptyWithCapacity postSubs.size)

/-- Reduce `lc` modulo the map `pm`: rewrite simultaneously while a bound wire is mentioned,
at most `fuel` times, stopping at a fixed point. The input is returned untouched when it
mentions no bound wire. -/
def fastReduceLC (p : Nat) (pm : Std.HashMap Var FastLC) : Nat → FastLC → FastLC
  | 0, lc => lc
  | fuel + 1, lc =>
    if fastHasSubKey pm lc then
      let next := fastApplySubLC p pm lc
      if next == lc then lc else fastReduceLC p pm fuel next
    else lc

/-- Reduce the three linear combinations modulo `pm`. -/
def fastReduceConstraint (p : Nat) (pm : Std.HashMap Var FastLC) (fuel : Nat)
    (c : FastConstraint) : FastConstraint :=
  (fastReduceLC p pm fuel c.1, fastReduceLC p pm fuel c.2.1, fastReduceLC p pm fuel c.2.2)

/-- One pass over the pool, restricted to the rows that mention a wire bound by `pm`: record
the canonical key of the row reduced modulo `pm` and, when it is a linear equation, its monic
key. Rows that mention no bound wire are their own reduction and are already indexed. -/
def fastPostRedIndexGo (p : Nat) (pm : Std.HashMap Var FastLC) (fuel : Nat) (pool : FastSystem)
    (i : Nat) (canonRed : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (linRed : Std.HashMap FastLC Unit) :
    Std.HashMap (FastLC × FastLC × FastLC) Unit × Std.HashMap FastLC Unit :=
  if h : i < pool.size then
    if fastHasSubKey pm pool[i].1 || fastHasSubKey pm pool[i].2.1 ||
        fastHasSubKey pm pool[i].2.2 then
      let d := fastReduceConstraint p pm fuel (fastNormConstraint p pool[i])
      let canon' := canonRed.insert (fastCanonConstraintKey d.1 d.2.1 d.2.2) ()
      match fastLinearKeyOf p d with
      | some k => fastPostRedIndexGo p pm fuel pool (i + 1) canon' (linRed.insert k ())
      | none => fastPostRedIndexGo p pm fuel pool (i + 1) canon' linRed
    else fastPostRedIndexGo p pm fuel pool (i + 1) canonRed linRed
  else (canonRed, linRed)
termination_by pool.size - i

/-- Accumulating loop of `fastStepLCs`: keep rewriting `cur` with `pm` while it still
mentions a bound wire, recording every intermediate linear combination. -/
def fastStepLCsGo (p : Nat) (pm : Std.HashMap Var FastLC) (fuel : Nat) (cur : FastLC)
    (acc : Array FastLC) : Array FastLC :=
  match fuel with
  | 0 => acc
  | fuel' + 1 =>
    if fastHasSubKey pm cur then
      let next := fastApplySubLC p pm cur
      if next == cur then acc
      else fastStepLCsGo p pm fuel' next (acc.push next)
    else acc

/-- Tail-recursive loop of `fastBuildRankMap`. -/
def fastBuildRankMapGo (postSubs : Array FastPostSub) (i : Nat) (r : Std.HashMap Var Nat) :
    Std.HashMap Var Nat :=
  if h : i < postSubs.size then
    fastBuildRankMapGo postSubs (i + 1) (r.insert postSubs[i].2.1 i)
  else r
termination_by postSubs.size - i

/-- Priority of every `post`-side binding: its 0-based position in `postSubs` (smaller is
higher; the optimizer emits parents before children). A pure search heuristic: it only
chooses which key of the verified map is looked up, so nothing is proved about it. -/
def fastBuildRankMap (postSubs : Array FastPostSub) : Std.HashMap Var Nat :=
  fastBuildRankMapGo postSubs 0 (Std.HashMap.emptyWithCapacity postSubs.size)

/-- Single scan of `lc` for the ranked wire of minimum rank (first one on ties). -/
def fastBestPostSubVarGo (ranks : Std.HashMap Var Nat) (lc : FastLC) (i : Nat)
    (best : Option (Nat × Var)) : Option (Nat × Var) :=
  if h : i < lc.size then
    match ranks[lc[i].1]? with
    | none => fastBestPostSubVarGo ranks lc (i + 1) best
    | some r =>
      match best with
      | none => fastBestPostSubVarGo ranks lc (i + 1) (some (r, lc[i].1))
      | some b =>
        if r < b.1 then fastBestPostSubVarGo ranks lc (i + 1) (some (r, lc[i].1))
        else fastBestPostSubVarGo ranks lc (i + 1) best
  else best
termination_by lc.size - i

/-- The highest-priority (minimum-rank) wire of `lc`, with its binding in `pm`. -/
def fastBestPostSubKey (pm : Std.HashMap Var FastLC) (ranks : Std.HashMap Var Nat)
    (lc : FastLC) : Option (Var × FastLC) :=
  match fastBestPostSubVarGo ranks lc 0 none with
  | none => none
  | some b =>
    match pm[b.2]? with
    | none => none
    | some rhs => some (b.2, rhs)

/-- Whatever the ranks say, the selected binding is a binding of `pm`. -/
theorem fastBestPostSubKey_some {pm : Std.HashMap Var FastLC} {ranks : Std.HashMap Var Nat}
    {lc : FastLC} {v : Var} {rhs : FastLC}
    (h : fastBestPostSubKey pm ranks lc = some (v, rhs)) : pm[v]? = some rhs := by
  unfold fastBestPostSubKey at h
  split at h
  · cases h
  · split at h
    · cases h
    · next hr =>
      cases h
      exact hr

/-- Accumulating loop of the single-key trajectory: rewrite `cur` with only its
highest-priority binding, at most `fuel` times, recording every intermediate linear
combination. Rewriting one reverted pivot at a time cancels a cycle residual in one step,
where the simultaneous rewrite would expand both it and its replacement. -/
def fastStepSingleGo (p : Nat) (pm : Std.HashMap Var FastLC) (ranks : Std.HashMap Var Nat)
    (fuel : Nat) (cur : FastLC) (acc : Array FastLC) : Array FastLC :=
  match fuel with
  | 0 => acc
  | fuel' + 1 =>
    match fastBestPostSubKey pm ranks cur with
    | none => acc
    | some kr =>
      let next := fastApplySubLC p (fastSingleSub kr.1 kr.2) cur
      if next == cur then acc
      else fastStepSingleGo p pm ranks fuel' next (acc.push next)

/-- `lc`, its successive simultaneous rewrites with `pm` (at most `fuel` of them), then its
successive minimum-rank single-key rewrites (at most `fuel` of them). -/
def fastStepLCs (p : Nat) (pm : Std.HashMap Var FastLC) (ranks : Std.HashMap Var Nat)
    (fuel : Nat) (lc : FastLC) : Array FastLC :=
  fastStepSingleGo p pm ranks fuel lc (fastStepLCsGo p pm fuel lc #[lc])

/-- A rewritten `pre` row is covered, possibly after rewriting each of its three linear
combinations *independently* up to `fuel` more times with the `post`-verified map `pm`
(the optimizer may have expanded a wire in one of them and not in another). When the row is
covered immediately (always the case for an empty `pm`) nothing else is evaluated. `ranks`
only orders the single-key rewrites. -/
def fastPreRowOkFuel (p : Nat) (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (lin : Std.HashMap FastLC Unit) (pm : Std.HashMap Var FastLC)
    (ranks : Std.HashMap Var Nat) (fuel : Nat) (c : FastConstraint) : Bool :=
  if fastPreRowOk p canon lin c then true
  else if fuel == 0 then false
  else if !(fastHasSubKey pm c.1 || fastHasSubKey pm c.2.1 || fastHasSubKey pm c.2.2) then false
  else
    let as := fastStepLCs p pm ranks fuel c.1
    let bs := fastStepLCs p pm ranks fuel c.2.1
    let cs := fastStepLCs p pm ranks fuel c.2.2
    as.any (fun a' => bs.any (fun b' => cs.any (fun c' =>
      fastPreRowOk p canon lin (a', b', c'))))

section FastSound

variable {p : Nat} [FactPrime p]

/-- **A justified binding is an equation that holds under every witness of the pool**
satisfying the bindings verified before it. -/
theorem fastPostSubOk_sound {pool : FastSystem} {lin : Std.HashMap FastLC Unit}
    {m : Std.HashMap Var FastLC} {w : Witness (Fp p)} (hl : FastLinInv p pool lin)
    (hp : FastPoolSat w pool) (h1 : w Var.ONE = 1)
    (hm : ∀ v rhs, m[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList))
    {e : FastPostSub} (h : fastPostSubOk p pool lin m e = true) :
    w e.2.1 = evalLC w (toFpLC p e.2.2.toList) := by
  unfold fastPostSubOk at h
  split at h
  · cases h
  · next key hkey =>
    have hfin : evalLC w (toFpLC p key.toList) = 0 →
        w e.2.1 = evalLC w (toFpLC p e.2.2.toList) := by
      intro hkz
      have hsat := (satisfies_fastNormConstraint w _).mp
        ((fastLinearKeyOf_sat_iff hkey h1).mpr hkz)
      rw [toRawConstraint_fastLinearEqConstraint] at hsat
      exact (satisfies_rawLinearEqConstraint_iff w h1 _ _).mp hsat
    apply hfin
    split at h
    · obtain ⟨j, d, hd, hk'⟩ := hl key h
      exact (fastLinearKeyOf_sat_iff hk' h1).mp
        ((satisfies_fastNormConstraint w d).mpr (hp j d hd))
    · split at h
      · cases h
      · next _ d hd =>
        split at h
        · cases h
        · next dLin hlin =>
          split at h
          · cases h
          · next k hk =>
            rw [← eq_of_beq h, fastLinearMonicKey_eval_zero_iff hk w,
              evalLC_toFp_fastApplySubLC (w' := w) hm (fun _ _ => rfl)]
            exact (fastConstraintAsLinear_sound hlin h1).mp
              ((satisfies_fastNormConstraint w d).mpr (hp _ d hd))

theorem fastBuildPostSubMapGo_sound {pool : FastSystem} {lin : Std.HashMap FastLC Unit}
    {w : Witness (Fp p)} (hl : FastLinInv p pool lin) (hp : FastPoolSat w pool)
    (h1 : w Var.ONE = 1) (postSubs : Array FastPostSub) (i : Nat)
    (m pm : Std.HashMap Var FastLC)
    (hm : ∀ v rhs, m[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList))
    (h : fastBuildPostSubMapGo p pool lin postSubs i m = some pm) :
    ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList) := by
  induction hn : postSubs.size - i generalizing i m with
  | zero =>
    unfold fastBuildPostSubMapGo at h
    have hi : ¬ i < postSubs.size := by omega
    rw [dite_eq_right hi] at h
    cases h
    exact hm
  | succ n ih =>
    unfold fastBuildPostSubMapGo at h
    have hi : i < postSubs.size := by omega
    rw [dite_eq_left hi] at h
    by_cases hc : m.contains postSubs[i].2.1 = true
    · rw [ite_eq_left hc] at h
      cases h
    · rw [ite_eq_right hc] at h
      by_cases hk : fastPostSubOk p pool lin m postSubs[i] = true
      · rw [ite_eq_left hk] at h
        refine ih (i + 1) _ ?_ h (by omega)
        have hpiv := fastPostSubOk_sound hl hp h1 hm hk
        intro v rhs hv
        rw [Std.HashMap.getElem?_insert] at hv
        by_cases hpv : postSubs[i].2.1 = v
        · simp only [hpv, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hv
          rw [← hv, ← hpv, evalLC_toFp_fastNormalize]
          exact hpiv
        · simp only [beq_iff_eq, hpv, ↓reduceIte] at hv
          exact hm v rhs hv
      · rw [ite_eq_right hk] at h
        cases h

/-- **Every binding of an accepted `post`-side rewrite map is an equation that holds under
every witness of the pool.** -/
theorem fastBuildPostSubMap_sound {pool : FastSystem} {lin : Std.HashMap FastLC Unit}
    {postSubs : Array FastPostSub} {pm : Std.HashMap Var FastLC} {w : Witness (Fp p)}
    (hl : FastLinInv p pool lin) (hp : FastPoolSat w pool) (h1 : w Var.ONE = 1)
    (h : fastBuildPostSubMap p pool lin postSubs = some pm) :
    ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList) :=
  fastBuildPostSubMapGo_sound hl hp h1 postSubs 0 _ pm
    (fun v rhs hv => by rw [Std.HashMap.getElem?_emptyWithCapacity] at hv; cases hv) h

/-- **Reduction modulo a map of equations that hold under `w` preserves evaluation.** -/
theorem evalLC_toFp_fastReduceLC {pm : Std.HashMap Var FastLC} {w : Witness (Fp p)}
    (hpm : ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList)) :
    ∀ (fuel : Nat) (lc : FastLC),
      evalLC w (toFpLC p (fastReduceLC p pm fuel lc).toList) =
        evalLC w (toFpLC p lc.toList) := by
  intro fuel
  induction fuel with
  | zero =>
    intro lc
    unfold fastReduceLC
    rfl
  | succ fuel' ih =>
    intro lc
    unfold fastReduceLC
    by_cases hk : fastHasSubKey pm lc = true
    · rw [ite_eq_left hk]
      dsimp only
      by_cases he : (fastApplySubLC p pm lc == lc) = true
      · rw [ite_eq_left he]
      · rw [ite_eq_right he, ih, evalLC_toFp_fastApplySubLC (w' := w) hpm (fun _ _ => rfl)]
    · rw [ite_eq_right hk]

/-- **A constraint reduced modulo a map of equations that hold under `w` is equivalent to
the constraint itself.** -/
theorem satisfies_fastReduceConstraint {pm : Std.HashMap Var FastLC} {w : Witness (Fp p)}
    (hpm : ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList))
    (fuel : Nat) (c : FastConstraint) :
    SatisfiesConstraint w
        (toFpConstraint p (toRawConstraint (fastReduceConstraint p pm fuel c))) ↔
      SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) := by
  show evalLC w (toFpLC p (fastReduceLC p pm fuel c.1).toList) *
      evalLC w (toFpLC p (fastReduceLC p pm fuel c.2.1).toList) =
        evalLC w (toFpLC p (fastReduceLC p pm fuel c.2.2).toList) ↔ _
  rw [evalLC_toFp_fastReduceLC hpm, evalLC_toFp_fastReduceLC hpm, evalLC_toFp_fastReduceLC hpm]
  exact Iff.rfl

/-- Every canonical key of the reduced index holds under `w`. -/
def FastCanonRedInv (w : Witness (Fp p))
    (canonRed : Std.HashMap (FastLC × FastLC × FastLC) Unit) : Prop :=
  ∀ k, canonRed.contains k = true → SatisfiesConstraint w (toFpConstraint p (toRawConstraint k))

/-- Every monic key of the reduced index vanishes under `w`. -/
def FastLinRedInv (w : Witness (Fp p)) (linRed : Std.HashMap FastLC Unit) : Prop :=
  ∀ k, linRed.contains k = true → evalLC w (toFpLC p k.toList) = 0

/-- **Every key of the reduced index is implied by the pool and the verified map.** -/
theorem fastPostRedIndexGo_inv {pm : Std.HashMap Var FastLC} {w : Witness (Fp p)}
    {pool : FastSystem} (hp : FastPoolSat w pool) (h1 : w Var.ONE = 1)
    (hpm : ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList))
    (fuel i : Nat) (canonRed : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (linRed : Std.HashMap FastLC Unit)
    (hc : FastCanonRedInv w canonRed) (hl : FastLinRedInv w linRed) :
    FastCanonRedInv w (fastPostRedIndexGo p pm fuel pool i canonRed linRed).1 ∧
      FastLinRedInv w (fastPostRedIndexGo p pm fuel pool i canonRed linRed).2 := by
  induction hn : pool.size - i generalizing i canonRed linRed with
  | zero =>
    unfold fastPostRedIndexGo
    have hi : ¬ i < pool.size := by omega
    rw [dite_eq_right hi]
    exact ⟨hc, hl⟩
  | succ n ih =>
    unfold fastPostRedIndexGo
    have hi : i < pool.size := by omega
    rw [dite_eq_left hi]
    split
    · have hsat : SatisfiesConstraint w (toFpConstraint p (toRawConstraint
          (fastReduceConstraint p pm fuel (fastNormConstraint p pool[i])))) :=
        (satisfies_fastReduceConstraint hpm fuel _).mpr
          ((satisfies_fastNormConstraint w pool[i]).mpr
            (hp i pool[i] (Array.getElem?_eq_getElem hi)))
      have hc' : FastCanonRedInv w
          (canonRed.insert (fastCanonConstraintKey
            (fastReduceConstraint p pm fuel (fastNormConstraint p pool[i])).1
            (fastReduceConstraint p pm fuel (fastNormConstraint p pool[i])).2.1
            (fastReduceConstraint p pm fuel (fastNormConstraint p pool[i])).2.2) ()) := by
        intro k hk
        rw [Std.HashMap.contains_insert, Bool.or_eq_true] at hk
        rcases hk with he | hk
        · rw [← eq_of_beq he]
          exact (satisfies_fastCanonConstraintKey w _ _ _).mpr hsat
        · exact hc k hk
      dsimp only
      split
      · next k hk =>
        refine ih (i + 1) _ _ hc' ?_ (by omega)
        intro k' hk'
        rw [Std.HashMap.contains_insert, Bool.or_eq_true] at hk'
        rcases hk' with he | hk'
        · rw [← eq_of_beq he]
          exact (fastLinearKeyOf_sat_iff hk h1).mp hsat
        · exact hl k' hk'
      · exact ih (i + 1) _ _ hc' hl (by omega)
    · exact ih (i + 1) _ _ hc hl (by omega)

/-- A row covered by an index whose keys all hold under `w` holds under `w`. -/
theorem fastPreRowOk_sound_of_inv
    {canon : Std.HashMap (FastLC × FastLC × FastLC) Unit} {lin : Std.HashMap FastLC Unit}
    {c : FastConstraint} {w : Witness (Fp p)} (hc : FastCanonRedInv w canon)
    (hl : FastLinRedInv w lin) (h1 : w Var.ONE = 1)
    (h : fastPreRowOk p canon lin c = true) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) := by
  unfold fastPreRowOk at h
  simp only [Bool.or_eq_true] at h
  rcases h with (h | h) | h
  · exact (satisfies_fastCanonConstraintKey w c.1 c.2.1 c.2.2).mp (hc _ h)
  · exact fastIsTrivialNorm_sound h h1
  · split at h
    · next k hk => exact (fastLinearKeyOf_sat_iff hk h1).mpr (hl _ h)
    · cases h

theorem fastPreRowOk_sound {pool : FastSystem}
    {canon : Std.HashMap (FastLC × FastLC × FastLC) Unit} {lin : Std.HashMap FastLC Unit}
    {c : FastConstraint} {w : Witness (Fp p)} (hc : FastCanonInv p pool canon)
    (hl : FastLinInv p pool lin) (hp : FastPoolSat w pool) (h1 : w Var.ONE = 1)
    (h : fastPreRowOk p canon lin c = true) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) := by
  unfold fastPreRowOk at h
  simp only [Bool.or_eq_true] at h
  rcases h with (h | h) | h
  · obtain ⟨j, d, hd, hk⟩ := hc _ h
    have hsat := (satisfies_fastNormConstraint w d).mpr (hp j d hd)
    have hkey := (satisfies_fastCanonConstraintKey w (fastNormConstraint p d).1
      (fastNormConstraint p d).2.1 (fastNormConstraint p d).2.2).mpr hsat
    rw [← hk] at hkey
    exact (satisfies_fastCanonConstraintKey w c.1 c.2.1 c.2.2).mp hkey
  · exact fastIsTrivialNorm_sound h h1
  · split at h
    · next k hk =>
      obtain ⟨j, d, hd, hk'⟩ := hl _ h
      exact (fastLinearKeyOf_sat_iff hk h1).mpr
        ((fastLinearKeyOf_sat_iff hk' h1).mp ((satisfies_fastNormConstraint w d).mpr (hp j d hd)))
    · cases h

theorem fastStepLCsGo_eval {pm : Std.HashMap Var FastLC} {w : Witness (Fp p)}
    (hpm : ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList)) (lc : FastLC) :
    ∀ (fuel : Nat) (cur : FastLC) (acc : Array FastLC),
      evalLC w (toFpLC p cur.toList) = evalLC w (toFpLC p lc.toList) →
      (∀ x, x ∈ acc.toList → evalLC w (toFpLC p x.toList) = evalLC w (toFpLC p lc.toList)) →
      ∀ lc', lc' ∈ (fastStepLCsGo p pm fuel cur acc).toList →
        evalLC w (toFpLC p lc'.toList) = evalLC w (toFpLC p lc.toList) := by
  intro fuel
  induction fuel with
  | zero =>
    intro cur acc _ hacc
    unfold fastStepLCsGo
    exact hacc
  | succ fuel' ih =>
    intro cur acc hcur hacc
    unfold fastStepLCsGo
    have hnext : evalLC w (toFpLC p (fastApplySubLC p pm cur).toList) =
        evalLC w (toFpLC p lc.toList) := by
      rw [evalLC_toFp_fastApplySubLC (w' := w) hpm (fun _ _ => rfl)]
      exact hcur
    by_cases hk : fastHasSubKey pm cur = true
    · by_cases he : (fastApplySubLC p pm cur == cur) = true
      · simp only [hk, he, ↓reduceIte]
        exact hacc
      · simp only [hk, he, ↓reduceIte]
        refine ih _ _ hnext ?_
        intro x hx
        rw [Array.toList_push, List.mem_append, List.mem_singleton] at hx
        rcases hx with hx | hx
        · exact hacc x hx
        · rw [hx]
          exact hnext
    · simp only [hk]
      exact hacc

/-- The one-binding map of an equation that holds under `w` reads as that equation. -/
theorem fastSingleSub_eval {w : Witness (Fp p)} {pivot : Var} {rhs : FastLC}
    (h : w pivot = evalLC w (toFpLC p rhs.toList)) :
    ∀ v r, (fastSingleSub pivot rhs)[v]? = some r → w v = evalLC w (toFpLC p r.toList) := by
  intro v r hv
  unfold fastSingleSub at hv
  rw [Std.HashMap.getElem?_insert] at hv
  by_cases hpv : pivot = v
  · simp only [hpv, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hv
    rw [← hv, ← hpv]
    exact h
  · simp [hpv] at hv

theorem fastStepSingleGo_eval {pm : Std.HashMap Var FastLC} {ranks : Std.HashMap Var Nat}
    {w : Witness (Fp p)}
    (hpm : ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList)) (lc : FastLC) :
    ∀ (fuel : Nat) (cur : FastLC) (acc : Array FastLC),
      evalLC w (toFpLC p cur.toList) = evalLC w (toFpLC p lc.toList) →
      (∀ x, x ∈ acc.toList → evalLC w (toFpLC p x.toList) = evalLC w (toFpLC p lc.toList)) →
      ∀ lc', lc' ∈ (fastStepSingleGo p pm ranks fuel cur acc).toList →
        evalLC w (toFpLC p lc'.toList) = evalLC w (toFpLC p lc.toList) := by
  intro fuel
  induction fuel with
  | zero =>
    intro cur acc _ hacc
    unfold fastStepSingleGo
    exact hacc
  | succ fuel' ih =>
    intro cur acc hcur hacc
    unfold fastStepSingleGo
    split
    · exact hacc
    · next kr hkr =>
      have hnext : evalLC w (toFpLC p (fastApplySubLC p (fastSingleSub kr.1 kr.2) cur).toList) =
          evalLC w (toFpLC p lc.toList) := by
        rw [evalLC_toFp_fastApplySubLC (w' := w)
          (fastSingleSub_eval (hpm _ _ (fastBestPostSubKey_some hkr))) (fun _ _ => rfl)]
        exact hcur
      by_cases he : (fastApplySubLC p (fastSingleSub kr.1 kr.2) cur == cur) = true
      · simp only [he, ↓reduceIte]
        exact hacc
      · simp only [he]
        refine ih _ _ hnext ?_
        intro x hx
        rw [Array.toList_push, List.mem_append, List.mem_singleton] at hx
        rcases hx with hx | hx
        · exact hacc x hx
        · rw [hx]
          exact hnext

/-- **Every recorded `post`-verified rewrite of `lc` — simultaneous or single-key —
evaluates like `lc`.** -/
theorem fastStepLCs_eval {pm : Std.HashMap Var FastLC} {ranks : Std.HashMap Var Nat}
    {w : Witness (Fp p)}
    (hpm : ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList))
    {fuel : Nat} {lc lc' : FastLC} (h : lc' ∈ (fastStepLCs p pm ranks fuel lc).toList) :
    evalLC w (toFpLC p lc'.toList) = evalLC w (toFpLC p lc.toList) := by
  unfold fastStepLCs at h
  refine fastStepSingleGo_eval hpm lc fuel lc _ rfl ?_ lc' h
  refine fastStepLCsGo_eval hpm lc fuel lc #[lc] rfl ?_
  intro x hx
  rw [List.mem_singleton.mp hx]

/-- **A row covered after `post`-verified rewrites holds.** Each rewrite replaces a wire by
a linear combination it is equal to under `w` itself, so no acyclicity of `pm` is needed,
and the three linear combinations may be rewritten a different number of times. -/
theorem fastPreRowOkFuel_sound {pool : FastSystem}
    {canon : Std.HashMap (FastLC × FastLC × FastLC) Unit} {lin : Std.HashMap FastLC Unit}
    {pm : Std.HashMap Var FastLC} {ranks : Std.HashMap Var Nat} {w : Witness (Fp p)}
    (hc : FastCanonInv p pool canon)
    (hl : FastLinInv p pool lin) (hp : FastPoolSat w pool) (h1 : w Var.ONE = 1)
    (hpm : ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList)) :
    ∀ (fuel : Nat) (c : FastConstraint), fastPreRowOkFuel p canon lin pm ranks fuel c = true →
      SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) := by
  intro fuel c h
  unfold fastPreRowOkFuel at h
  by_cases hok : fastPreRowOk p canon lin c = true
  · exact fastPreRowOk_sound hc hl hp h1 hok
  · rw [ite_eq_right hok] at h
    by_cases hf : (fuel == 0) = true
    · rw [ite_eq_left hf] at h
      cases h
    · rw [ite_eq_right hf] at h
      by_cases hk : (!(fastHasSubKey pm c.1 || fastHasSubKey pm c.2.1 ||
          fastHasSubKey pm c.2.2)) = true
      · rw [ite_eq_left hk] at h
        cases h
      · rw [ite_eq_right hk] at h
        dsimp only at h
        rw [← Array.any_toList, List.any_eq_true] at h
        obtain ⟨a', ha, h⟩ := h
        rw [← Array.any_toList, List.any_eq_true] at h
        obtain ⟨b', hb, h⟩ := h
        rw [← Array.any_toList, List.any_eq_true] at h
        obtain ⟨c', hc', h⟩ := h
        have hs : evalLC w (toFpLC p a'.toList) * evalLC w (toFpLC p b'.toList) =
            evalLC w (toFpLC p c'.toList) :=
          fastPreRowOk_sound (c := (a', b', c')) hc hl hp h1 h
        rw [fastStepLCs_eval hpm ha, fastStepLCs_eval hpm hb, fastStepLCs_eval hpm hc'] at hs
        exact hs

/-- Shared conclusion of the two soundness checkers. -/
theorem fastSound_frame {numPub : Nat} {pre : FastSystem} {subs : FastSubMap}
    {m : Std.HashMap Var FastLC} {w : Witness (Fp p)} (hm : fastBuildSubMap subs = some m)
    (hprot : fastProtects numPub subs = true) (hcan : fastIsCanonical p m subs = true)
    (h1 : w Var.ONE = 1)
    (hrows : ∀ (i : Nat) (hi : i < pre.size), SatisfiesConstraint w
      (toFpConstraint p (toRawConstraint (fastApplySubConstraintNorm p m pre[i])))) :
    Satisfies (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
        (toFpSystem p (toRawSystem pre)) ∧
    PublicAgreement numPub w (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w) ∧
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
      (toFpSubMap p (toRawSubMap subs)) := by
  have hP : SubMap.Protects numPub (toFpSubMap p (toRawSubMap subs)) := fastProtects_sound hprot
  refine ⟨satisfies_of_fastPoolSat ?_ ?_, reconstructOnePass_publicAgreement hP w,
    fastIsCanonical_satisfiesSub hm hcan w⟩
  · rw [reconstructOnePass_of_none w (hP Var.ONE (Nat.zero_le _))]
    exact h1
  · intro i c hc
    obtain ⟨hi, rfl⟩ := Array.getElem?_eq_some_iff.mp hc
    exact (satisfies_fastApplySubConstraintNorm (fastBuildSubMap_reconstruct_some hm w)
      (fastBuildSubMap_reconstruct_none hm w) pre[i]).mp (hrows i hi)

end FastSound

/-! ## Part 1 — the fast soundness checkers -/

/-- Number of extra `post`-verified rewriting rounds tried, independently on each linear
combination, on a `pre` row that is not covered directly. -/
def fastPostSubFuel : Nat := 8

/-- Maximum number of simultaneous rewriting rounds of the two-sided reduction modulo the
`post`-side map (the depth of the longest chain of bindings it flattens). -/
def fastReduceFuel : Nat := 32

/-- Pass 1 of `fastPreCovered` with a `post`-side map: the rewritten `pre` rows that are not
covered directly by the indexed pool, in order. -/
def fastUncoveredGo (p : Nat) (pre : FastSystem) (m : Std.HashMap Var FastLC)
    (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit) (lin : Std.HashMap FastLC Unit)
    (i : Nat) (acc : Array FastConstraint) : Array FastConstraint :=
  if h : i < pre.size then
    if fastPreRowOk p canon lin (fastApplySubConstraintNorm p m pre[i]) then
      fastUncoveredGo p pre m canon lin (i + 1) acc
    else
      fastUncoveredGo p pre m canon lin (i + 1) (acc.push (fastApplySubConstraintNorm p m pre[i]))
  else acc
termination_by pre.size - i

/-- Pass 2 of `fastPreCovered` on one row left uncovered by pass 1: reduce it modulo the
`post`-side map and look it up in the pool index and in the index of the pool rows reduced
the same way (two-sided reduction: both sides land on the same normal form); only when that
misses, fall back on the independent per-combination search of `fastPreRowOkFuel`. -/
def fastPreRowOkRed (p : Nat) (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (lin : Std.HashMap FastLC Unit) (canonRed : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (linRed : Std.HashMap FastLC Unit) (pm : Std.HashMap Var FastLC)
    (ranks : Std.HashMap Var Nat) (c : FastConstraint) : Bool :=
  let c' := fastReduceConstraint p pm fastReduceFuel c
  fastPreRowOk p canon lin c' || fastPreRowOk p canonRed linRed c' ||
    fastPreRowOkFuel p canon lin pm ranks fastPostSubFuel c

/-- Coverage of every rewritten `pre` row by the indexed pool. With no `postSubs` this is
the plain `fastPreRowOk` pass. Otherwise the bindings are first validated against the pool;
pass 1 collects the rows that are not covered directly (none on most circuits, and then
nothing else is built), and pass 2 matches those modulo the verified bindings, against an
index of the pool rows that mention a bound wire, reduced the same way. -/
def fastPreCovered (p : Nat) (pre : FastSystem) (m : Std.HashMap Var FastLC)
    (pool : FastSystem) (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (lin : Std.HashMap FastLC Unit) (postSubs : Array FastPostSub) : Bool :=
  if postSubs.isEmpty then
    Nat.all pre.size (fun i _ =>
      fastPreRowOk p canon lin (fastApplySubConstraintNorm p m pre[i]))
  else
    match fastBuildPostSubMap p pool lin postSubs with
    | none => false
    | some pm =>
      let uncovered := fastUncoveredGo p pre m canon lin 0 #[]
      if uncovered.isEmpty then true
      else
        let ranks := fastBuildRankMap postSubs
        let idxRed := fastPostRedIndexGo p pm fastReduceFuel pool 0 ∅ ∅
        uncovered.all (fun c => fastPreRowOkRed p canon lin idxRed.1 idxRed.2 pm ranks c)

/-- Soundness check against a prebuilt hash map. `postSteps` optionally extends `post`
with derived rows before `pre` is matched against it; `postSubs` optionally lists equations
`k = rhs` of that pool with which `pre` rows may be rewritten before matching. -/
def fastCheckOptSoundCore (p numPub : Nat) (pre : FastSystem) (subs : FastSubMap)
    (m : Std.HashMap Var FastLC) (post : FastSystem) (postSteps : Array FastOptStep)
    (postSubs : Array FastPostSub := #[]) : Bool :=
  fastProtects numPub subs && fastIsCanonical p m subs && fastNoDangling p m post &&
    (match fastRunSteps p post postSteps with
     | none => false
     | some pool =>
       let idx := fastPostIndexGo p pool 0 (Std.HashMap.emptyWithCapacity pool.size) ∅
       fastPreCovered p pre m pool idx.1 idx.2 postSubs)

/-- Soundness check without hints: `O(|pre| + |post|)` hash operations. -/
def fastCheckOptSound (p numPub : Nat) (pre : FastSystem) (subs : FastSubMap)
    (post : FastSystem) (postSteps : Array FastOptStep := #[])
    (postSubs : Array FastPostSub := #[]) : Bool :=
  match fastBuildSubMap subs with
  | none => false
  | some m => fastCheckOptSoundCore p numPub pre subs m post postSteps postSubs

/-- Hinted soundness check against a prebuilt hash map. -/
def fastCheckOptSoundHintedCore (p numPub : Nat) (pre : FastSystem) (subs : FastSubMap)
    (m : Std.HashMap Var FastLC) (post : FastSystem) (hints : Array (Option Nat)) : Bool :=
  fastProtects numPub subs && fastIsCanonical p m subs && fastNoDangling p m post &&
    hints.size == pre.size &&
    Nat.all pre.size (fun i _ =>
      let c' := fastApplySubConstraintNorm p m pre[i]
      match hints.getD i none with
      | none => fastIsTrivialNorm p c'
      | some idx =>
        match post[idx]? with
        | some d => fastConstraintMatchNorm p c' (fastNormConstraint p d)
        | none => false)

/-- Soundness check with hints: no search and no hash set. -/
def fastCheckOptSoundHinted (p numPub : Nat) (pre : FastSystem) (subs : FastSubMap)
    (post : FastSystem) (hints : Array (Option Nat)) : Bool :=
  match fastBuildSubMap subs with
  | none => false
  | some m => fastCheckOptSoundHintedCore p numPub pre subs m post hints

section Part1Fast

variable {p : Nat} [FactPrime p]

omit [FactPrime p] in
/-- Pass 1 keeps what it was given, and every row from `i` on is either covered directly
or collected. -/
theorem fastUncoveredGo_spec (pre : FastSystem) (m : Std.HashMap Var FastLC)
    (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit) (lin : Std.HashMap FastLC Unit)
    (i : Nat) (acc : Array FastConstraint) :
    (∀ x, x ∈ acc.toList → x ∈ (fastUncoveredGo p pre m canon lin i acc).toList) ∧
      ∀ (j : Nat) (hj : j < pre.size), i ≤ j →
        fastPreRowOk p canon lin (fastApplySubConstraintNorm p m pre[j]) = true ∨
          fastApplySubConstraintNorm p m pre[j] ∈
            (fastUncoveredGo p pre m canon lin i acc).toList := by
  induction hn : pre.size - i generalizing i acc with
  | zero =>
    unfold fastUncoveredGo
    have hi : ¬ i < pre.size := by omega
    rw [dite_eq_right hi]
    exact ⟨fun _ hx => hx, fun j hj hij => absurd hj (by omega)⟩
  | succ n ih =>
    unfold fastUncoveredGo
    have hi : i < pre.size := by omega
    rw [dite_eq_left hi]
    by_cases hok : fastPreRowOk p canon lin (fastApplySubConstraintNorm p m pre[i]) = true
    · rw [ite_eq_left hok]
      have ih' := ih (i + 1) acc (by omega)
      refine ⟨ih'.1, fun j hj hij => ?_⟩
      by_cases hji : j = i
      · subst hji
        exact Or.inl hok
      · exact ih'.2 j hj (by omega)
    · rw [ite_eq_right hok]
      have ih' := ih (i + 1) (acc.push (fastApplySubConstraintNorm p m pre[i])) (by omega)
      refine ⟨fun x hx => ih'.1 x ?_, fun j hj hij => ?_⟩
      · rw [Array.toList_push]
        exact List.mem_append_left _ hx
      · by_cases hji : j = i
        · subst hji
          refine Or.inr (ih'.1 _ ?_)
          rw [Array.toList_push]
          exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
        · exact ih'.2 j hj (by omega)

/-- **A row accepted by pass 2 holds wherever the pool holds.** -/
theorem fastPreRowOkRed_sound {pool : FastSystem}
    {canon : Std.HashMap (FastLC × FastLC × FastLC) Unit} {lin : Std.HashMap FastLC Unit}
    {canonRed : Std.HashMap (FastLC × FastLC × FastLC) Unit} {linRed : Std.HashMap FastLC Unit}
    {pm : Std.HashMap Var FastLC} {ranks : Std.HashMap Var Nat} {w : Witness (Fp p)}
    (hc : FastCanonInv p pool canon) (hl : FastLinInv p pool lin)
    (hcr : FastCanonRedInv w canonRed) (hlr : FastLinRedInv w linRed)
    (hp : FastPoolSat w pool) (h1 : w Var.ONE = 1)
    (hpm : ∀ v rhs, pm[v]? = some rhs → w v = evalLC w (toFpLC p rhs.toList))
    {c : FastConstraint} (h : fastPreRowOkRed p canon lin canonRed linRed pm ranks c = true) :
    SatisfiesConstraint w (toFpConstraint p (toRawConstraint c)) := by
  unfold fastPreRowOkRed at h
  simp only [Bool.or_eq_true] at h
  rcases h with (h | h) | h
  · exact (satisfies_fastReduceConstraint hpm _ c).mp (fastPreRowOk_sound hc hl hp h1 h)
  · exact (satisfies_fastReduceConstraint hpm _ c).mp (fastPreRowOk_sound_of_inv hcr hlr h1 h)
  · exact fastPreRowOkFuel_sound hc hl hp h1 hpm _ _ h

/-- **Every row accepted by `fastPreCovered` holds wherever the pool holds.** -/
theorem fastPreCovered_sound {pre pool : FastSystem} {m : Std.HashMap Var FastLC}
    {canon : Std.HashMap (FastLC × FastLC × FastLC) Unit} {lin : Std.HashMap FastLC Unit}
    {postSubs : Array FastPostSub} {w : Witness (Fp p)} (hc : FastCanonInv p pool canon)
    (hl : FastLinInv p pool lin) (hp : FastPoolSat w pool) (h1 : w Var.ONE = 1)
    (h : fastPreCovered p pre m pool canon lin postSubs = true) (i : Nat) (hi : i < pre.size) :
    SatisfiesConstraint w
      (toFpConstraint p (toRawConstraint (fastApplySubConstraintNorm p m pre[i]))) := by
  unfold fastPreCovered at h
  by_cases he : postSubs.isEmpty = true
  · rw [ite_eq_left he] at h
    exact fastPreRowOk_sound hc hl hp h1 (nat_all_true h i hi)
  · rw [ite_eq_right he] at h
    split at h
    · cases h
    · next pm hpm =>
      have hpm' := fastBuildPostSubMap_sound hl hp h1 hpm
      dsimp only at h
      rcases (fastUncoveredGo_spec pre m canon lin 0 #[]).2 i hi (Nat.zero_le i) with hok | hmem
      · exact fastPreRowOk_sound hc hl hp h1 hok
      · by_cases hu : (fastUncoveredGo p pre m canon lin 0 #[]).isEmpty = true
        · rw [Array.isEmpty_iff] at hu
          rw [hu] at hmem
          cases hmem
        · rw [ite_eq_right hu, ← Array.all_toList, List.all_eq_true] at h
          have hinv := fastPostRedIndexGo_inv hp h1 hpm' fastReduceFuel 0 ∅ ∅
            (fun k hk => by rw [Std.HashMap.contains_empty] at hk; cases hk)
            (fun k hk => by rw [Std.HashMap.contains_empty] at hk; cases hk)
          exact fastPreRowOkRed_sound hc hl hinv.1 hinv.2 hp h1 hpm' (h _ hmem)

theorem fastCheckOptSoundCore_sound {numPub : Nat} {pre post : FastSystem} {subs : FastSubMap}
    {m : Std.HashMap Var FastLC} {postSteps : Array FastOptStep} {postSubs : Array FastPostSub}
    {w : Witness (Fp p)}
    (hm : fastBuildSubMap subs = some m)
    (h : fastCheckOptSoundCore p numPub pre subs m post postSteps postSubs = true)
    (hw : Satisfies w (toFpSystem p (toRawSystem post))) :
    Satisfies (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
        (toFpSystem p (toRawSystem pre)) ∧
    PublicAgreement numPub w (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w) ∧
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
      (toFpSubMap p (toRawSubMap subs)) := by
  unfold fastCheckOptSoundCore at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨⟨hprot, hcan⟩, _⟩, hcov⟩ := h
  refine fastSound_frame hm hprot hcan hw.1 (fun i hi => ?_)
  split at hcov
  · cases hcov
  · next pool hpool =>
    have hsat : FastPoolSat w pool :=
      fastRunSteps_sound hw.1 (fastPoolSat_of_satisfies hw) hpool
    have hinv := fastPostIndexGo_inv p pool 0 (Std.HashMap.emptyWithCapacity pool.size) ∅
      (fun k hk => by rw [Std.HashMap.contains_emptyWithCapacity] at hk; cases hk)
      (fun k hk => by rw [Std.HashMap.contains_empty] at hk; cases hk)
    exact fastPreCovered_sound hinv.1 hinv.2 hsat hw.1 hcov i hi

/-- **Soundness of an accepted (unhinted) optimizer run**, same conclusion as
`rawCheckOptSound_sound`. -/
theorem fastCheckOptSound_sound {numPub : Nat} {pre post : FastSystem} {subs : FastSubMap}
    {postSteps : Array FastOptStep} {postSubs : Array FastPostSub} {w : Witness (Fp p)}
    (h : fastCheckOptSound p numPub pre subs post postSteps postSubs = true)
    (hw : Satisfies w (toFpSystem p (toRawSystem post))) :
    Satisfies (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
        (toFpSystem p (toRawSystem pre)) ∧
    PublicAgreement numPub w (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w) ∧
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
      (toFpSubMap p (toRawSubMap subs)) := by
  unfold fastCheckOptSound at h
  split at h
  · cases h
  · next m hm => exact fastCheckOptSoundCore_sound hm h hw

theorem fastCheckOptSoundHintedCore_sound {numPub : Nat} {pre post : FastSystem}
    {subs : FastSubMap} {m : Std.HashMap Var FastLC} {hints : Array (Option Nat)}
    {w : Witness (Fp p)} (hm : fastBuildSubMap subs = some m)
    (h : fastCheckOptSoundHintedCore p numPub pre subs m post hints = true)
    (hw : Satisfies w (toFpSystem p (toRawSystem post))) :
    Satisfies (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
        (toFpSystem p (toRawSystem pre)) ∧
    PublicAgreement numPub w (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w) ∧
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
      (toFpSubMap p (toRawSubMap subs)) := by
  unfold fastCheckOptSoundHintedCore at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨⟨⟨hprot, hcan⟩, _⟩, _⟩, hcov⟩ := h
  refine fastSound_frame hm hprot hcan hw.1 (fun i hi => ?_)
  have hch := nat_all_true hcov i hi
  split at hch
  · exact fastIsTrivialNorm_sound hch hw.1
  · next idx _ =>
    split at hch
    · next d hd =>
      exact (fastConstraintMatchNorm_sat_iff hch hw.1).mpr
        ((satisfies_fastNormConstraint w d).mpr (fastPoolSat_of_satisfies hw idx d hd))
    · cases hch

/-- **Soundness of an accepted (hinted) optimizer run**, same conclusion as
`rawCheckOptSoundHinted_sound`. -/
theorem fastCheckOptSoundHinted_sound {numPub : Nat} {pre post : FastSystem}
    {subs : FastSubMap} {hints : Array (Option Nat)} {w : Witness (Fp p)}
    (h : fastCheckOptSoundHinted p numPub pre subs post hints = true)
    (hw : Satisfies w (toFpSystem p (toRawSystem post))) :
    Satisfies (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
        (toFpSystem p (toRawSystem pre)) ∧
    PublicAgreement numPub w (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w) ∧
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
      (toFpSubMap p (toRawSubMap subs)) := by
  unfold fastCheckOptSoundHinted at h
  split at h
  · cases h
  · next m hm => exact fastCheckOptSoundHintedCore_sound hm h hw

end Part1Fast

/-! ## Part 2 — the fast completeness checker -/

/-- Completeness check against a prebuilt hash map: starting from `pre`, the derivation
reaches every equation `k = rhs` of `subs` (`subIdxs`) and, modulo `subs`, every
non-trivial row of `post` (`postHints`). -/
def fastCheckOptCompleteCore (p : Nat) (pre : FastSystem) (subs : FastSubMap)
    (m : Std.HashMap Var FastLC) (post : FastSystem) (steps : Array FastOptStep)
    (subIdxs : Array Nat) (postHints : Array (Option Nat)) : Bool :=
  match fastRunSteps p pre steps with
  | none => false
  | some pool =>
    subIdxs.size == subs.size &&
    Nat.all subs.size (fun i _ =>
      match subIdxs[i]? with
      | none => false
      | some idx =>
        match pool[idx]? with
        | some c => fastPolyEq p c (fastLinearEqConstraint p subs[i].1 subs[i].2)
        | none => false) &&
    postHints.size == post.size &&
    Nat.all post.size (fun i _ =>
      let d := fastNormConstraint p post[i]
      match postHints.getD i none with
      | none => fastIsTrivialNorm p d
      | some idx =>
        match pool[idx]? with
        | some c => fastConstraintMatchNorm p (fastApplySubConstraintNorm p m c) d
        | none => false)

/-- Completeness check. -/
def fastCheckOptComplete (p : Nat) (pre : FastSystem) (subs : FastSubMap) (post : FastSystem)
    (steps : Array FastOptStep) (subIdxs : Array Nat) (postHints : Array (Option Nat)) : Bool :=
  match fastBuildSubMap subs with
  | none => false
  | some m => fastCheckOptCompleteCore p pre subs m post steps subIdxs postHints

section Part2Fast

variable {p : Nat} [FactPrime p]

theorem fastCheckOptCompleteCore_complete {pre post : FastSystem} {subs : FastSubMap}
    {m : Std.HashMap Var FastLC} {steps : Array FastOptStep} {subIdxs : Array Nat}
    {postHints : Array (Option Nat)} {w : Witness (Fp p)}
    (hm : fastBuildSubMap subs = some m)
    (h : fastCheckOptCompleteCore p pre subs m post steps subIdxs postHints = true)
    (hw : Satisfies w (toFpSystem p (toRawSystem pre))) :
    Satisfies w (toFpSystem p (toRawSystem post)) ∧
      SubMap.SatisfiesSub w (toFpSubMap p (toRawSubMap subs)) := by
  unfold fastCheckOptCompleteCore at h
  split at h
  · cases h
  · next pool hr =>
    simp only [Bool.and_eq_true] at h
    obtain ⟨⟨⟨_, hsubs⟩, _⟩, hpost⟩ := h
    have h1 := hw.1
    have hpool : FastPoolSat w pool :=
      fastRunSteps_sound h1 (fastPoolSat_of_satisfies hw) hr
    have hsub : SubMap.SatisfiesSub w (toFpSubMap p (toRawSubMap subs)) := by
      intro v lc hl
      obtain ⟨rhs, hq, rfl⟩ := lookup_toFpSubMap_some_inv hl
      obtain ⟨t, ht, he⟩ := List.mem_map.mp (rawSubLookup_mem hq)
      obtain ⟨i, hi, hti⟩ := Array.mem_iff_getElem.mp (Array.mem_toList_iff.mp ht)
      have hchk := nat_all_true hsubs i hi
      have hv : t.1 = v := congrArg Prod.fst he
      have hr' : t.2.toList = rhs := congrArg Prod.snd he
      split at hchk
      · cases hchk
      · next idx _ =>
        split at hchk
        · next c hc =>
          have heq := fastPolyEq_raw hchk
          rw [toRawConstraint_fastLinearEqConstraint, hti, hv, hr'] at heq
          exact (satisfies_rawLinearEqConstraint_iff w h1 v rhs).mp
            ((rawPolyEq_sat_iff heq h1).mp (hpool idx c hc))
        · cases hchk
    refine ⟨satisfies_of_fastPoolSat h1 ?_, hsub⟩
    intro i d hd
    obtain ⟨hi, rfl⟩ := Array.getElem?_eq_some_iff.mp hd
    have hchk := nat_all_true hpost i hi
    rw [← satisfies_fastNormConstraint]
    split at hchk
    · exact fastIsTrivialNorm_sound hchk h1
    · next idx _ =>
      split at hchk
      · next c hc =>
        apply (fastConstraintMatchNorm_sat_iff hchk h1).mp
        exact (satisfies_fastApplySubConstraintNorm (w' := w)
          (fastBuildSubMap_satisfiesSub_some hm hsub) (fun _ _ => rfl) c).mpr (hpool idx c hc)
      · cases hchk

/-- **Completeness of an accepted optimizer run**, same conclusion as
`rawCheckOptComplete_complete`. -/
theorem fastCheckOptComplete_complete {pre post : FastSystem} {subs : FastSubMap}
    {steps : Array FastOptStep} {subIdxs : Array Nat} {postHints : Array (Option Nat)}
    {w : Witness (Fp p)}
    (h : fastCheckOptComplete p pre subs post steps subIdxs postHints = true)
    (hw : Satisfies w (toFpSystem p (toRawSystem pre))) :
    Satisfies w (toFpSystem p (toRawSystem post)) ∧
      SubMap.SatisfiesSub w (toFpSubMap p (toRawSubMap subs)) := by
  unfold fastCheckOptComplete at h
  split at h
  · cases h
  · next m hm => exact fastCheckOptCompleteCore_complete hm h hw

end Part2Fast

/-! ## Part 3 — end-to-end translation validation of the optimizer -/

/-- The full optimizer certificate: soundness (hinted) and completeness, sharing one hash
map of the substitutions. -/
def fastCheckOptCert (p numPub : Nat) (pre : FastSystem) (subs : FastSubMap)
    (post : FastSystem) (preHints : Array (Option Nat)) (steps : Array FastOptStep)
    (subIdxs : Array Nat) (postHints : Array (Option Nat)) : Bool :=
  match fastBuildSubMap subs with
  | none => false
  | some m =>
    fastCheckOptSoundHintedCore p numPub pre subs m post preHints &&
    fastCheckOptCompleteCore p pre subs m post steps subIdxs postHints

/-- What the certificate says about witnesses, same conclusion as `rawCheckOptCert_witness`. -/
theorem fastCheckOptCert_witness {p numPub : Nat} [FactPrime p]
    {pre post : FastSystem} {subs : FastSubMap}
    {preHints : Array (Option Nat)} {steps : Array FastOptStep}
    {subIdxs : Array Nat} {postHints : Array (Option Nat)}
    (h : fastCheckOptCert p numPub pre subs post preHints steps subIdxs postHints = true) :
    (∀ w : Witness (Fp p), Satisfies w (toFpSystem p (toRawSystem pre)) →
      Satisfies w (toFpSystem p (toRawSystem post)) ∧
        SubMap.SatisfiesSub w (toFpSubMap p (toRawSubMap subs))) ∧
    (∀ w : Witness (Fp p), Satisfies w (toFpSystem p (toRawSystem post)) →
      Satisfies (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
        (toFpSystem p (toRawSystem pre)) ∧
      PublicAgreement numPub w (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w) ∧
      SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w)
        (toFpSubMap p (toRawSubMap subs))) := by
  unfold fastCheckOptCert at h
  split at h
  · cases h
  · next m hm =>
    obtain ⟨hs, hc⟩ := Bool.and_eq_true_iff.mp h
    exact ⟨fun _ hw => fastCheckOptCompleteCore_complete hm hc hw,
      fun _ hw => fastCheckOptSoundHintedCore_sound hm hs hw⟩

/-- **An accepted optimizer certificate proves equisatisfiability** of the system before
and after optimization, for every prime `p`. -/
theorem fastCheckOptCert_equisatisfiable {p numPub : Nat} [FactPrime p]
    {pre post : FastSystem} {subs : FastSubMap}
    {preHints : Array (Option Nat)} {steps : Array FastOptStep}
    {subIdxs : Array Nat} {postHints : Array (Option Nat)}
    (h : fastCheckOptCert p numPub pre subs post preHints steps subIdxs postHints = true) :
    Equisatisfiable numPub (toFpSystem p (toRawSystem pre)) (toFpSystem p (toRawSystem post)) := by
  obtain ⟨hc, hs⟩ := fastCheckOptCert_witness h
  refine ⟨fun w hw => ⟨w, (hc w hw).1, PublicAgreement.refl numPub w⟩, fun w hw => ?_⟩
  have hsound := hs w hw
  exact ⟨reconstructOnePass (toFpSubMap p (toRawSubMap subs)) w, hsound.1, hsound.2.1.symm⟩

/-! ## Part 4 — fast wire compaction -/

/-- Single pass over `remap`: every pair fixes `0..=numPub` or lands above `numPub`, no old
wire is mapped twice (`fwd`) and no new wire is hit twice (`seen`). -/
def fastBuildRemapGo (numPub : Nat) (remap : Array (Var × Var)) (i : Nat)
    (fwd : Std.HashMap Var Var) (seen : Std.HashMap Var Unit) : Option (Std.HashMap Var Var) :=
  if h : i < remap.size then
    let o := remap[i].1
    let n := remap[i].2
    if (if o ≤ numPub then n == o else decide (numPub < n)) && !fwd.contains o &&
        !seen.contains n then
      fastBuildRemapGo numPub remap (i + 1) (fwd.insert o n) (seen.insert n ())
    else none
  else some fwd
termination_by remap.size - i

/-- The renaming as a hash map; `none` unless it is injective and preserves the public
wires. -/
def fastBuildRemap (numPub : Nat) (remap : Array (Var × Var)) : Option (Std.HashMap Var Var) :=
  fastBuildRemapGo numPub remap 0 (Std.HashMap.emptyWithCapacity remap.size)
    (Std.HashMap.emptyWithCapacity remap.size)

/-- What an accepted renaming guarantees. -/
def FastRemapOk (numPub : Nat) (fwd : Std.HashMap Var Var) : Prop :=
  (∀ (o n : Var), fwd[o]? = some n → (o ≤ numPub → n = o) ∧ (¬ o ≤ numPub → numPub < n)) ∧
  (∀ (a b n : Var), fwd[a]? = some n → fwd[b]? = some n → a = b)

/-- Loop invariant of `fastBuildRemapGo`. -/
def FastRemapInv (numPub : Nat) (fwd : Std.HashMap Var Var) (seen : Std.HashMap Var Unit) :
    Prop :=
  FastRemapOk numPub fwd ∧ (∀ (o n : Var), fwd[o]? = some n → seen.contains n = true)

theorem fastBuildRemapGo_spec (numPub : Nat) (remap : Array (Var × Var)) (i : Nat)
    (fwd : Std.HashMap Var Var) (seen : Std.HashMap Var Unit) (fwd' : Std.HashMap Var Var)
    (hinv : FastRemapInv numPub fwd seen)
    (h : fastBuildRemapGo numPub remap i fwd seen = some fwd') : FastRemapOk numPub fwd' := by
  induction hn : remap.size - i generalizing i fwd seen with
  | zero =>
    unfold fastBuildRemapGo at h
    have hi : ¬ i < remap.size := by omega
    rw [dite_eq_right hi] at h
    cases h
    exact hinv.1
  | succ k ih =>
    unfold fastBuildRemapGo at h
    have hi : i < remap.size := by omega
    rw [dite_eq_left hi] at h
    dsimp only at h
    by_cases hcond : ((if remap[i].1 ≤ numPub then remap[i].2 == remap[i].1
        else decide (numPub < remap[i].2)) && !fwd.contains remap[i].1 &&
        !seen.contains remap[i].2) = true
    · rw [ite_eq_left hcond] at h
      refine ih (i + 1) _ _ ?_ h (by omega)
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hcond
      obtain ⟨⟨hfix, hfo⟩, hsn⟩ := hcond
      obtain ⟨⟨hfixes, hinj⟩, hseen⟩ := hinv
      have hnew : ∀ (b n : Var), fwd[b]? = some n → ¬ n = remap[i].2 := by
        intro b n hb he
        have := hseen b n hb
        rw [he, hsn] at this
        cases this
      refine ⟨⟨?_, ?_⟩, ?_⟩
      · intro o n ho
        rw [Std.HashMap.getElem?_insert] at ho
        by_cases he : remap[i].1 = o
        · simp only [he, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at ho
          rw [← ho, ← he]
          constructor
          · intro hle
            rw [ite_eq_left hle] at hfix
            exact beq_iff_eq.mp hfix
          · intro hle
            rw [ite_eq_right hle] at hfix
            exact of_decide_eq_true hfix
        · simp only [beq_iff_eq, he, ↓reduceIte] at ho
          exact hfixes o n ho
      · intro a b n ha hb
        rw [Std.HashMap.getElem?_insert] at ha hb
        by_cases hea : remap[i].1 = a
        · by_cases heb : remap[i].1 = b
          · exact hea.symm.trans heb
          · simp only [hea, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at ha
            simp only [beq_iff_eq, heb, ↓reduceIte] at hb
            exact absurd ha.symm (hnew b n hb)
        · by_cases heb : remap[i].1 = b
          · simp only [heb, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hb
            simp only [beq_iff_eq, hea, ↓reduceIte] at ha
            exact absurd hb.symm (hnew a n ha)
          · simp only [beq_iff_eq, hea, ↓reduceIte] at ha
            simp only [beq_iff_eq, heb, ↓reduceIte] at hb
            exact hinj a b n ha hb
      · intro o n ho
        rw [Std.HashMap.getElem?_insert] at ho
        rw [Std.HashMap.contains_insert, Bool.or_eq_true]
        by_cases he : remap[i].1 = o
        · simp only [he, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at ho
          exact Or.inl (beq_iff_eq.mpr ho)
        · simp only [beq_iff_eq, he, ↓reduceIte] at ho
          exact Or.inr (hseen o n ho)
    · rw [ite_eq_right hcond] at h
      cases h

theorem fastBuildRemap_spec {numPub : Nat} {remap : Array (Var × Var)}
    {fwd : Std.HashMap Var Var} (h : fastBuildRemap numPub remap = some fwd) :
    FastRemapOk numPub fwd := by
  refine fastBuildRemapGo_spec numPub remap 0 _ _ fwd ⟨⟨?_, ?_⟩, ?_⟩ h
  · intro o n ho
    rw [Std.HashMap.getElem?_emptyWithCapacity] at ho
    cases ho
  · intro a b n ha
    rw [Std.HashMap.getElem?_emptyWithCapacity] at ha
    cases ha
  · intro o n ho
    rw [Std.HashMap.getElem?_emptyWithCapacity] at ho
    cases ho

/-- Tail-recursive renaming loop; `none` when a wire has no image. -/
def fastRemapLCGo (fwd : Std.HashMap Var Var) (lc : FastLC) (i : Nat) (out : FastLC) :
    Option FastLC :=
  if h : i < lc.size then
    match fwd[lc[i].1]? with
    | none => none
    | some nv => fastRemapLCGo fwd lc (i + 1) (out.push (nv, lc[i].2))
  else some out
termination_by lc.size - i

/-- Rename every wire of a linear combination. -/
def fastRemapLC (fwd : Std.HashMap Var Var) (lc : FastLC) : Option FastLC :=
  fastRemapLCGo fwd lc 0 (Array.emptyWithCapacity lc.size)

def fastRemapConstraint (fwd : Std.HashMap Var Var) (c : FastConstraint) :
    Option FastConstraint :=
  match fastRemapLC fwd c.1 with
  | none => none
  | some a =>
    match fastRemapLC fwd c.2.1 with
    | none => none
    | some b =>
      match fastRemapLC fwd c.2.2 with
      | none => none
      | some cc => some (a, b, cc)

/-- Compaction check: `remap` is injective, fixes `0..=numPub`, sends every other wire
above `numPub`, and `post[i]` is canonically the renamed `pre[i]`. The renamed system is
never materialized. -/
def fastCheckCompact (p numPub : Nat) (pre post : FastSystem) (remap : Array (Var × Var)) :
    Bool :=
  pre.size == post.size &&
    (match fastBuildRemap numPub remap with
     | none => false
     | some fwd =>
       Nat.all pre.size (fun i _ =>
         match post[i]? with
         | none => false
         | some d =>
           match fastRemapConstraint fwd pre[i] with
           | none => false
           | some mapped => fastConstraintCanonEq p mapped d))

section Part4Fast

variable {p : Nat} [FactPrime p]

theorem evalLC_fastRemapLCGo {fwd : Std.HashMap Var Var} {w₁ w₂ : Witness (Fp p)}
    (hcpl : ∀ (v nv : Var), fwd[v]? = some nv → w₂ nv = w₁ v) (lc : FastLC) (i : Nat)
    (out lc' : FastLC) (h : fastRemapLCGo fwd lc i out = some lc') :
    evalLC w₂ (toFpLC p lc'.toList) =
      evalLC w₂ (toFpLC p out.toList) + evalLC w₁ (toFpLC p (lc.toList.drop i)) := by
  induction hn : lc.size - i generalizing i out with
  | zero =>
    unfold fastRemapLCGo at h
    have hi : ¬ i < lc.size := by omega
    rw [dite_eq_right hi] at h
    cases h
    rw [List.drop_of_length_le (by simpa using Nat.le_of_not_lt hi)]
    show _ = _ + (0 : Fp p)
    grind
  | succ n ih =>
    unfold fastRemapLCGo at h
    have hi : i < lc.size := by omega
    rw [dite_eq_left hi] at h
    split at h
    · cases h
    · next nv hv =>
      rw [List.drop_eq_getElem_cons (by simpa using hi), ih (i + 1) _ h (by omega),
        Array.toList_push, toFpLC_append, evalLC_append]
      show _ + (Fp.ofNat p lc[i].2 * w₂ nv + 0) + _ =
        _ + (Fp.ofNat p lc[i].2 * w₁ lc[i].1 + evalLC w₁ (toFpLC p (lc.toList.drop (i + 1))))
      rw [hcpl _ _ hv]
      grind

theorem evalLC_fastRemapLC {fwd : Std.HashMap Var Var} {w₁ w₂ : Witness (Fp p)}
    (hcpl : ∀ (v nv : Var), fwd[v]? = some nv → w₂ nv = w₁ v) {lc lc' : FastLC}
    (h : fastRemapLC fwd lc = some lc') :
    evalLC w₂ (toFpLC p lc'.toList) = evalLC w₁ (toFpLC p lc.toList) := by
  rw [evalLC_fastRemapLCGo hcpl lc 0 _ lc' h, List.drop_zero]
  show (0 : Fp p) + _ = _
  grind

theorem satisfies_fastRemapConstraint {fwd : Std.HashMap Var Var} {w₁ w₂ : Witness (Fp p)}
    (hcpl : ∀ (v nv : Var), fwd[v]? = some nv → w₂ nv = w₁ v) {c c' : FastConstraint}
    (h : fastRemapConstraint fwd c = some c') :
    SatisfiesConstraint w₂ (toFpConstraint p (toRawConstraint c')) ↔
      SatisfiesConstraint w₁ (toFpConstraint p (toRawConstraint c)) := by
  unfold fastRemapConstraint at h
  split at h
  · cases h
  · next a ha =>
    split at h
    · cases h
    · next b hb =>
      split at h
      · cases h
      · next cc hc =>
        cases h
        show evalLC w₂ (toFpLC p a.toList) * evalLC w₂ (toFpLC p b.toList) =
            evalLC w₂ (toFpLC p cc.toList) ↔
          evalLC w₁ (toFpLC p c.1.toList) * evalLC w₁ (toFpLC p c.2.1.toList) =
            evalLC w₁ (toFpLC p c.2.2.toList)
        rw [evalLC_fastRemapLC hcpl ha, evalLC_fastRemapLC hcpl hb, evalLC_fastRemapLC hcpl hc]

open Classical in
/-- The compacted witness: read every new wire at the old wire it comes from. -/
noncomputable def fastRemapPull (fwd : Std.HashMap Var Var) (w₁ : Witness (Fp p)) :
    Witness (Fp p) :=
  fun n => if h : ∃ o : Var, fwd[o]? = some n then w₁ (Classical.choose h) else w₁ n

omit [FactPrime p] in
theorem fastRemapPull_of_some {fwd : Std.HashMap Var Var}
    (hinj : ∀ (a b n : Var), fwd[a]? = some n → fwd[b]? = some n → a = b)
    (w₁ : Witness (Fp p)) {v nv : Var} (hv : fwd[v]? = some nv) :
    fastRemapPull fwd w₁ nv = w₁ v := by
  have hex : ∃ o : Var, fwd[o]? = some nv := ⟨v, hv⟩
  unfold fastRemapPull
  rw [dite_eq_left hex, hinj _ _ _ (Classical.choose_spec hex) hv]

/-- **An accepted compaction is equisatisfiable**, same conclusion as
`rawCheckCompact_equisatisfiable`. -/
theorem fastCheckCompact_equisatisfiable {p numPub : Nat} [FactPrime p]
    {pre post : FastSystem} {remap : Array (Var × Var)}
    (h : fastCheckCompact p numPub pre post remap = true) :
    Equisatisfiable numPub (toFpSystem p (toRawSystem pre)) (toFpSystem p (toRawSystem post)) := by
  unfold fastCheckCompact at h
  obtain ⟨hsize, hrest⟩ := Bool.and_eq_true_iff.mp h
  have hsize' : pre.size = post.size := beq_iff_eq.mp hsize
  split at hrest
  · cases hrest
  · next fwd hfwd =>
    obtain ⟨hfix, hinj⟩ := fastBuildRemap_spec hfwd
    have hrow : ∀ (i : Nat) (hi : i < pre.size) (hi' : i < post.size) (w₁ w₂ : Witness (Fp p)),
        (∀ (v nv : Var), fwd[v]? = some nv → w₂ nv = w₁ v) →
        (SatisfiesConstraint w₂ (toFpConstraint p (toRawConstraint post[i])) ↔
          SatisfiesConstraint w₁ (toFpConstraint p (toRawConstraint pre[i]))) := by
      intro i hi hi' w₁ w₂ hcpl
      have hch := nat_all_true hrest i hi
      rw [Array.getElem?_eq_getElem hi'] at hch
      dsimp only at hch
      split at hch
      · cases hch
      · next mapped hmap =>
        exact (fastConstraintCanonEq_sat_iff hch w₂).symm.trans
          (satisfies_fastRemapConstraint hcpl hmap)
    constructor
    · intro w₁ hw₁
      have hcpl : ∀ (v nv : Var), fwd[v]? = some nv → fastRemapPull fwd w₁ nv = w₁ v :=
        fun _ _ hv => fastRemapPull_of_some hinj w₁ hv
      have hpa : PublicAgreement numPub w₁ (fastRemapPull fwd w₁) := by
        intro n hn
        by_cases hex : ∃ o : Var, fwd[o]? = some n
        · obtain ⟨o, ho⟩ := hex
          rw [hcpl o n ho]
          have hf := hfix o n ho
          by_cases hle : o ≤ numPub
          · rw [hf.1 hle]
          · exact absurd hn (Nat.not_le_of_gt (hf.2 hle))
        · unfold fastRemapPull
          rw [dite_eq_right hex]
      refine ⟨fastRemapPull fwd w₁, satisfies_of_fastPoolSat ?_ ?_, hpa⟩
      · rw [← hpa Var.ONE (Nat.zero_le _)]
        exact hw₁.1
      · intro i d hd
        obtain ⟨hi', rfl⟩ := Array.getElem?_eq_some_iff.mp hd
        have hi : i < pre.size := by omega
        exact (hrow i hi hi' w₁ _ hcpl).mpr ((fastPoolSat_of_satisfies hw₁).getElem i hi)
    · intro w₂ hw₂
      let w₁ : Witness (Fp p) := fun v =>
        match fwd[v]? with
        | some n => w₂ n
        | none => w₂ v
      have hw₁ : ∀ v, w₁ v =
          (match fwd[v]? with
           | some n => w₂ n
           | none => w₂ v) := fun _ => rfl
      have hcpl : ∀ (v nv : Var), fwd[v]? = some nv → w₂ nv = w₁ v := by
        intro v nv hl
        rw [hw₁, hl]
      have hpa : PublicAgreement numPub w₁ w₂ := by
        intro v hv
        rw [hw₁]
        cases hl : fwd[v]? with
        | none => rfl
        | some n =>
          have hf := hfix v n hl
          rw [hf.1 hv]
      refine ⟨w₁, satisfies_of_fastPoolSat ?_ ?_, hpa⟩
      · rw [hpa Var.ONE (Nat.zero_le _)]
        exact hw₂.1
      · intro i c hc
        obtain ⟨hi, rfl⟩ := Array.getElem?_eq_some_iff.mp hc
        have hi' : i < post.size := by omega
        exact (hrow i hi hi' w₁ w₂ hcpl).mp ((fastPoolSat_of_satisfies hw₂).getElem i hi')

/-- **Optimizer certificate followed by compaction.** -/
theorem fastCheckOptAndCompact_equisatisfiable {p numPub : Nat} [FactPrime p]
    {pre post compacted : FastSystem} {subs : FastSubMap}
    {preHints : Array (Option Nat)} {steps : Array FastOptStep}
    {subIdxs : Array Nat} {postHints : Array (Option Nat)} {remap : Array (Var × Var)}
    (hopt : fastCheckOptCert p numPub pre subs post preHints steps subIdxs postHints = true)
    (hcompact : fastCheckCompact p numPub post compacted remap = true) :
    Equisatisfiable numPub (toFpSystem p (toRawSystem pre))
      (toFpSystem p (toRawSystem compacted)) :=
  (fastCheckOptCert_equisatisfiable hopt).trans (fastCheckCompact_equisatisfiable hcompact)

end Part4Fast

end Achronyme.Bridge
