import Achronyme.Bridge.SpecCheck
import Achronyme.Optimize.Pipeline

/-
  Phase 2C — translation validation of the R1CS optimizer (`O1`/`O2`) and of wire
  compaction.

  The Rust optimizer dumps the system before (`pre`) and after (`post`) optimization, the
  substitution map it built (`subs`) and a small certificate. This file provides the
  executable checkers (pure `Nat` arithmetic modulo `p`, no primality evidence needed to
  run them) and the theorems stating what an accepted certificate proves over `Fp p`:

  * Part 1 — soundness: every `post` witness reconstructs (one pass over `subs`) into a
    `pre` witness with the same public inputs (`rawCheckOptSound*_sound`).
  * Part 2 — completeness: every `pre` witness is a `post` witness and satisfies `subs`
    (`rawCheckOptComplete_complete`). The certificate is a derivation in a two-rule
    calculus over degree-≤2 polynomials: linear combination of already derived rows
    (`polyCombo`) and substitution of a derived linear equation (`applyLin`).
  * Part 3 — both together: `Equisatisfiable numPub pre post`.
  * Part 4 — `compact_referenced` as an injective renaming fixing `0..=numPub`.
  * Part 5 — an executable topological-order check discharging `SubMap.IsAcyclic`, and
    the clustered `O1` pipeline theorem instantiated with the concrete pivot selector.

  Modelling notes.
  * Soundness never needs the syntactic `SubMap.IsCanonical` / `SubMap.NoDangling`
    predicates: the checker inspects *normalized* replacements, so a replacement may still
    mention a substituted wire with a coefficient that is `0 mod p`. The proofs go through
    the semantic statement directly (`rawIsCanonical_satisfiesSub`).
  * `rawNoDupKeys` and `rawNoDangling` are part of the checker (they are invariants the
    Rust optimizer must maintain) but the theorems below do not depend on them: lookups
    are first-match, and reconstruction of `pre` holds for any map.
-/

namespace Achronyme.Bridge

open Achronyme.Field Achronyme.R1CS Achronyme.Optimize

/-! ## Part 1 — raw substitution maps and the soundness checker -/

/-- A substitution map with unreduced natural coefficients. -/
abbrev RawSubMap := List (Var × RawLC)

/-- First binding of `v` (mirror of `SubMap.lookup`). -/
def rawSubLookup : RawSubMap → Var → Option RawLC
  | [], _ => none
  | (k, rhs) :: rest, v => if k = v then some rhs else rawSubLookup rest v

/-- Strictly ascending list. -/
def rawStrictAsc : List Nat → Bool
  | a :: b :: rest => decide (a < b) && rawStrictAsc (b :: rest)
  | _ => true

/-- No duplicates: the sorted list is strictly ascending (`O(n log n)`). -/
def rawNoDupNat (l : List Nat) : Bool :=
  rawStrictAsc (l.mergeSort (fun a b => decide (a ≤ b)))

/-- No wire is bound twice. -/
def rawNoDupKeys (subs : RawSubMap) : Bool := rawNoDupNat (subs.map Prod.fst)

/-- The constant wire and the public inputs are never substituted. -/
def rawProtects (numPub : Nat) (subs : RawSubMap) : Bool :=
  subs.all (fun t => decide (numPub < t.1))

/-- The normal form of `lc` mentions no substituted wire. -/
def rawNoSubKeyInLC (p : Nat) (subs : RawSubMap) (lc : RawLC) : Bool :=
  (rawNormalize p lc).all (fun t => (rawSubLookup subs t.1).isNone)

/-- One-hop canonical map: no (normalized) replacement mentions a substituted wire. -/
def rawIsCanonical (p : Nat) (subs : RawSubMap) : Bool :=
  rawNoDupKeys subs && subs.all (fun t => rawNoSubKeyInLC p subs t.2)

/-- No constraint of `sys` mentions a substituted wire. -/
def rawNoDangling (p : Nat) (subs : RawSubMap) (sys : RawSystem) : Bool :=
  sys.all (fun c =>
    rawNoSubKeyInLC p subs c.1 && rawNoSubKeyInLC p subs c.2.1 && rawNoSubKeyInLC p subs c.2.2)

/-- Multiply every coefficient by `s` modulo `p`. -/
def rawScaleLC (p : Nat) (s : Nat) (lc : RawLC) : RawLC :=
  lc.map (fun t => (t.1, (s * t.2) % p))

/-- Term rewriting loop of `apply_substitution_in_place` (before normalization). -/
def rawSubstTerms (p : Nat) (subs : RawSubMap) : RawLC → RawLC
  | [] => []
  | (v, c) :: rest =>
    match rawSubLookup subs v with
    | some rhs => rawScaleLC p c rhs ++ rawSubstTerms p subs rest
    | none => (v, c % p) :: rawSubstTerms p subs rest

/-- `apply_substitution_in_place` followed by normalization. -/
def rawApplySubLC (p : Nat) (subs : RawSubMap) (lc : RawLC) : RawLC :=
  rawNormalize p (rawSubstTerms p subs lc)

/-- `apply_substitution_to_constraint_in_place`. -/
def rawApplySubConstraint (p : Nat) (subs : RawSubMap) (c : RawConstraint) : RawConstraint :=
  (rawApplySubLC p subs c.1, rawApplySubLC p subs c.2.1, rawApplySubLC p subs c.2.2)

/-! ### Degree-≤2 polynomials (shared by the triviality test and by Part 2) -/

/-- A monomial `x_u * x_v` with `u ≤ v` (a linear term is `x_0 * x_v`). -/
abbrev RawMono := Var × Var

/-- The canonical (sorted) monomial of `x_u * x_v`. -/
def mkMono (u v : Var) : RawMono := if u ≤ v then (u, v) else (v, u)

/-- Lexicographic order on monomials. -/
def monoLe (m₁ m₂ : RawMono) : Bool :=
  decide (m₁.1 < m₂.1) || (m₁.1 == m₂.1 && decide (m₁.2 ≤ m₂.2))

/-- A polynomial of degree at most two, as a list of `coeff * monomial`. -/
abbrev RawPoly := List (RawMono × Nat)

/-- Keep the term, reduced, unless its coefficient is `0 mod p`. -/
def rawPolyPushNZ (p : Nat) (m : RawMono) (c : Nat) (rest : RawPoly) : RawPoly :=
  if c % p = 0 then rest else (m, c % p) :: rest

/-- Sum the run of monomial `m` modulo `p`. -/
def rawPolyMergeRun (p : Nat) (m : RawMono) (acc : Nat) : RawPoly → RawPoly
  | [] => rawPolyPushNZ p m acc []
  | (m', c) :: rest =>
    if m' = m then rawPolyMergeRun p m ((acc + c) % p) rest
    else rawPolyPushNZ p m acc (rawPolyMergeRun p m' c rest)

/-- Merge adjacent equal monomials. -/
def rawPolyMergeSorted (p : Nat) : RawPoly → RawPoly
  | [] => []
  | (m, c) :: rest => rawPolyMergeRun p m c rest

/-- Canonical form modulo `p`: merge sort by monomial, merge duplicates summing modulo `p`,
drop the zero coefficients. -/
def rawPolyNormalize (p : Nat) (poly : RawPoly) : RawPoly :=
  rawPolyMergeSorted p (poly.mergeSort (fun a b => monoLe a.1 b.1))

/-- `(ca * x_u) * Σ cb * x_v`. -/
def rawMulTermRow (p : Nat) (u : Var) (ca : Nat) : RawLC → RawPoly
  | [] => []
  | (v, cb) :: rest => (mkMono u v, (ca * cb) % p) :: rawMulTermRow p u ca rest

/-- All pairwise products of the terms of two linear combinations. -/
def rawMulTerms (p : Nat) : RawLC → RawLC → RawPoly
  | [], _ => []
  | (u, ca) :: rest, b => rawMulTermRow p u ca b ++ rawMulTerms p rest b

/-- `-Σ c * x_v` as linear monomials `x_0 * x_v`. -/
def rawNegLinTerms (p : Nat) (cc : RawLC) : RawPoly :=
  cc.map (fun t => ((Var.ONE, t.1), (p - t.2 % p) % p))

/-- The polynomial `A * B - C` of a constraint, in canonical form. -/
def rawExpandConstraint (p : Nat) (c : RawConstraint) : RawPoly :=
  rawPolyNormalize p
    (rawMulTerms p (rawNormalize p c.1) (rawNormalize p c.2.1) ++
      rawNegLinTerms p (rawNormalize p c.2.2))

/-- Multiply every coefficient of a polynomial by `α` modulo `p`. -/
def rawScalePoly (p α : Nat) (poly : RawPoly) : RawPoly :=
  poly.map (fun t => (t.1, (α * t.2) % p))

/-- The constant denoted by `lc`, when its normal form is empty or a single `ONE` term. -/
def rawConstVal (p : Nat) (lc : RawLC) : Option Nat :=
  match rawNormalize p lc with
  | [] => some 0
  | [(v, c)] => if v = 0 then some (c % p) else none
  | _ => none

/-- `ka * kb = kc (mod p)` when the three constants exist. -/
def rawConstProdCheck (p : Nat) (x y z : Option Nat) : Bool :=
  match x with
  | none => false
  | some ka =>
    match y with
    | none => false
    | some kb =>
      match z with
      | none => false
      | some kc => decide ((ka * kb) % p = kc % p)

/-- `0 * B = 0`, `A * 0 = 0`, a true identity between constants, or a constraint whose
polynomial `A * B - C` is identically zero (e.g. the linear tautology `L * 1 = L` a solved
row becomes once its own substitution is applied). -/
def rawIsTrivial (p : Nat) (c : RawConstraint) : Bool :=
  let a := rawNormalize p c.1
  let b := rawNormalize p c.2.1
  let cc := rawNormalize p c.2.2
  ((a.isEmpty || b.isEmpty) && cc.isEmpty) ||
    rawConstProdCheck p (rawConstVal p a) (rawConstVal p b) (rawConstVal p cc) ||
    (rawExpandConstraint p c).isEmpty

/-- Every `pre` constraint, rewritten by `subs`, is trivial (`none`) or canonically equal
to the `post` constraint its hint points at. -/
def rawCheckPreCoveredHinted (p : Nat) (pre : RawSystem) (subs : RawSubMap)
    (post : Array RawConstraint) (hints : List (Option Nat)) : Bool :=
  pre.length == hints.length &&
    (pre.zip hints).all (fun ch =>
      let c' := rawApplySubConstraint p subs ch.1
      match ch.2 with
      | none => rawIsTrivial p c'
      | some idx =>
        match post[idx]? with
        | some d => rawConstraintCanonEq p c' d
        | none => false)

/-- Soundness check, `O(|pre|)` lookups thanks to the hints. -/
def rawCheckOptSoundHinted (p numPub : Nat) (pre : RawSystem) (subs : RawSubMap)
    (post : RawSystem) (preHints : List (Option Nat)) : Bool :=
  rawProtects numPub subs && rawIsCanonical p subs && rawNoDangling p subs post &&
    rawCheckPreCoveredHinted p pre subs post.toArray preHints

/-- Soundness check without hints (searches `post` for every `pre` constraint). -/
def rawCheckOptSound (p numPub : Nat) (pre : RawSystem) (subs : RawSubMap)
    (post : RawSystem) : Bool :=
  rawProtects numPub subs && rawIsCanonical p subs && rawNoDangling p subs post &&
    pre.all (fun c =>
      let c' := rawApplySubConstraint p subs c
      rawIsTrivial p c' || post.any (fun d => rawConstraintCanonEq p c' d))

/-! ### Generic list facts -/

theorem exists_mem_zip_of_mem {α β : Type} {l₁ : List α} {l₂ : List β}
    (hlen : l₁.length = l₂.length) {a : α} (ha : a ∈ l₁) : ∃ b, (a, b) ∈ l₁.zip l₂ := by
  induction l₁ generalizing l₂ with
  | nil => cases ha
  | cons x xs ih =>
    cases l₂ with
    | nil => exact absurd hlen (by simp)
    | cons y ys =>
      rw [List.zip_cons_cons]
      cases List.mem_cons.mp ha with
      | inl e => exact ⟨y, by rw [e]; exact List.mem_cons_self⟩
      | inr hm =>
        obtain ⟨b, hb⟩ := ih (by simpa using hlen) hm
        exact ⟨b, List.mem_cons_of_mem _ hb⟩

theorem rawStrictAsc_pairwise :
    ∀ l : List Nat, rawStrictAsc l = true → List.Pairwise (fun a b => a < b) l
  | [], _ => List.Pairwise.nil
  | [_], _ => List.pairwise_singleton _ _
  | a :: b :: rest, h => by
    simp only [rawStrictAsc, Bool.and_eq_true, decide_eq_true_eq] at h
    have ih := rawStrictAsc_pairwise (b :: rest) h.2
    have ih' := List.pairwise_cons.mp ih
    refine List.pairwise_cons.mpr ⟨fun x hx => ?_, ih⟩
    cases List.mem_cons.mp hx with
    | inl e => rw [e]; exact h.1
    | inr hm => exact Nat.lt_trans h.1 (ih'.1 x hm)

/-- The executable duplicate check is sound. -/
theorem rawNoDupNat_nodup {l : List Nat} (h : rawNoDupNat l = true) : l.Nodup := by
  have hp := rawStrictAsc_pairwise _ h
  have hn : (l.mergeSort (fun a b => decide (a ≤ b))).Nodup :=
    hp.imp (fun hlt => Nat.ne_of_lt hlt)
  exact (List.mergeSort_perm l _).nodup_iff.mp hn

theorem rawSubLookup_mem {subs : RawSubMap} {v : Var} {rhs : RawLC}
    (h : rawSubLookup subs v = some rhs) : (v, rhs) ∈ subs := by
  induction subs with
  | nil => cases h
  | cons t rest ih =>
    obtain ⟨k, r⟩ := t
    have h' : (if k = v then some r else rawSubLookup rest v) = some rhs := h
    by_cases hk : k = v
    · rw [ite_eq_left hk] at h'
      cases h'
      rw [hk]
      exact List.mem_cons_self
    · rw [ite_eq_right hk] at h'
      exact List.mem_cons_of_mem _ (ih h')

theorem rawConstProdCheck_true {p : Nat} {x y z : Option Nat}
    (h : rawConstProdCheck p x y z = true) :
    ∃ ka kb kc, x = some ka ∧ y = some kb ∧ z = some kc ∧ (ka * kb) % p = kc % p := by
  cases x with
  | none => simp [rawConstProdCheck] at h
  | some ka =>
    cases y with
    | none => simp [rawConstProdCheck] at h
    | some kb =>
      cases z with
      | none => simp [rawConstProdCheck] at h
      | some kc =>
        simp only [rawConstProdCheck, decide_eq_true_eq] at h
        exact ⟨ka, kb, kc, rfl, rfl, rfl, h⟩

section Part1

variable {p : Nat} [FactPrime p]

/-- Interpret a raw substitution map in `Fp p`. -/
def toFpSubMap (p : Nat) [FactPrime p] (subs : RawSubMap) : SubMap (Fp p) :=
  subs.map (fun t => (t.1, toFpLC p t.2))

theorem lookup_toFpSubMap (subs : RawSubMap) (v : Var) :
    SubMap.lookup (toFpSubMap p subs) v = (rawSubLookup subs v).map (toFpLC p) := by
  induction subs with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨k, rhs⟩ := t
    show (if k = v then some (toFpLC p rhs) else SubMap.lookup (toFpSubMap p rest) v) =
      (if k = v then some rhs else rawSubLookup rest v).map (toFpLC p)
    by_cases h : k = v
    · rw [ite_eq_left h, ite_eq_left h]; rfl
    · rw [ite_eq_right h, ite_eq_right h]; exact ih

theorem lookup_toFpSubMap_of_some {subs : RawSubMap} {v : Var} {rhs : RawLC}
    (h : rawSubLookup subs v = some rhs) :
    SubMap.lookup (toFpSubMap p subs) v = some (toFpLC p rhs) := by
  rw [lookup_toFpSubMap, h]; rfl

theorem lookup_toFpSubMap_of_none {subs : RawSubMap} {v : Var}
    (h : rawSubLookup subs v = none) : SubMap.lookup (toFpSubMap p subs) v = none := by
  rw [lookup_toFpSubMap, h]; rfl

/-- Every binding of the `Fp p` map comes from a raw binding. -/
theorem lookup_toFpSubMap_some_inv {subs : RawSubMap} {v : Var} {lc : LC (Fp p)}
    (h : SubMap.lookup (toFpSubMap p subs) v = some lc) :
    ∃ rhs, rawSubLookup subs v = some rhs ∧ toFpLC p rhs = lc := by
  rw [lookup_toFpSubMap] at h
  cases hr : rawSubLookup subs v with
  | none => rw [hr] at h; cases h
  | some rhs =>
    rw [hr] at h
    exact ⟨rhs, rfl, Option.some.inj h⟩

theorem evalLC_toFp_rawNormalize (w : Witness (Fp p)) (lc : RawLC) :
    evalLC w (toFpLC p (rawNormalize p lc)) = evalLC w (toFpLC p lc) := by
  rw [toFpLC_rawNormalize, evalLC_simplify]

theorem toFpLC_mentions {l : RawLC} {v : Var} (h : LC.mentions (toFpLC p l) v) :
    ∃ c, (v, c) ∈ l := by
  obtain ⟨c, hc⟩ := h
  obtain ⟨t, ht, he⟩ := List.mem_map.mp hc
  have he' : (t.1, Fp.ofNat p t.2) = (v, c) := he
  have hv : t.1 = v := congrArg Prod.fst he'
  subst hv
  exact ⟨t.2, ht⟩

theorem evalLC_toFp_rawScaleLC (w : Witness (Fp p)) (s : Nat) (lc : RawLC) :
    evalLC w (toFpLC p (rawScaleLC p s lc)) = Fp.ofNat p s * evalLC w (toFpLC p lc) := by
  induction lc with
  | nil =>
    show (0 : Fp p) = Fp.ofNat p s * 0
    grind
  | cons t rest ih =>
    show Fp.ofNat p ((s * t.2) % p) * w t.1 + evalLC w (toFpLC p (rawScaleLC p s rest)) =
      Fp.ofNat p s * (Fp.ofNat p t.2 * w t.1 + evalLC w (toFpLC p rest))
    rw [ih, ofNat_mod, Fp.ofNat_mul]
    grind

theorem evalLC_toFp_rawSubstTerms (w : Witness (Fp p)) (subs : RawSubMap) (lc : RawLC) :
    evalLC w (toFpLC p (rawSubstTerms p subs lc)) =
      evalLC (reconstructOnePass (toFpSubMap p subs) w) (toFpLC p lc) := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    show _ = Fp.ofNat p c * reconstructOnePass (toFpSubMap p subs) w v +
      evalLC (reconstructOnePass (toFpSubMap p subs) w) (toFpLC p rest)
    cases hl : rawSubLookup subs v with
    | some rhs =>
      have e : rawSubstTerms p subs ((v, c) :: rest) =
          rawScaleLC p c rhs ++ rawSubstTerms p subs rest := by
        simp only [rawSubstTerms, hl]
      rw [e, toFpLC_append, evalLC_append, evalLC_toFp_rawScaleLC, ih,
        reconstructOnePass_of_some w (lookup_toFpSubMap_of_some hl)]
    | none =>
      have e : rawSubstTerms p subs ((v, c) :: rest) =
          (v, c % p) :: rawSubstTerms p subs rest := by
        simp only [rawSubstTerms, hl]
      rw [e, reconstructOnePass_of_none w (lookup_toFpSubMap_of_none hl), ← ih]
      show Fp.ofNat p (c % p) * w v + _ = _
      rw [ofNat_mod]
      rfl

/-- **Raw substitution is one-pass witness reconstruction.** -/
theorem evalLC_toFp_rawApplySubLC (w : Witness (Fp p)) (subs : RawSubMap) (lc : RawLC) :
    evalLC w (toFpLC p (rawApplySubLC p subs lc)) =
      evalLC (reconstructOnePass (toFpSubMap p subs) w) (toFpLC p lc) := by
  unfold rawApplySubLC
  rw [evalLC_toFp_rawNormalize, evalLC_toFp_rawSubstTerms]

theorem satisfies_rawApplySubConstraint (w : Witness (Fp p)) (subs : RawSubMap)
    (c : RawConstraint) :
    SatisfiesConstraint w (toFpConstraint p (rawApplySubConstraint p subs c)) ↔
      SatisfiesConstraint (reconstructOnePass (toFpSubMap p subs) w) (toFpConstraint p c) := by
  show evalLC w (toFpLC p (rawApplySubLC p subs c.1)) *
      evalLC w (toFpLC p (rawApplySubLC p subs c.2.1)) =
        evalLC w (toFpLC p (rawApplySubLC p subs c.2.2)) ↔ _
  rw [evalLC_toFp_rawApplySubLC, evalLC_toFp_rawApplySubLC, evalLC_toFp_rawApplySubLC]
  exact Iff.rfl

/-- Canonically equal raw constraints have the same satisfying witnesses. -/
theorem rawConstraintCanonEq_sat_iff {c₁ c₂ : RawConstraint}
    (h : rawConstraintCanonEq p c₁ c₂ = true) (w : Witness (Fp p)) :
    SatisfiesConstraint w (toFpConstraint p c₁) ↔ SatisfiesConstraint w (toFpConstraint p c₂) :=
  constraintCanonEq_sat_iff (rawConstraintCanonEq_implies_constraintCanonEq h) w

/-- Value of a monomial. -/
def evalMono {p : Nat} (w : Witness (Fp p)) (m : RawMono) : Fp p := w m.1 * w m.2

/-- Value of a raw polynomial over `Fp p`. -/
def evalRawPoly (p : Nat) [FactPrime p] (w : Witness (Fp p)) : RawPoly → Fp p
  | [] => 0
  | (m, c) :: rest => Fp.ofNat p c * evalMono w m + evalRawPoly p w rest

theorem evalRawPoly_nil (w : Witness (Fp p)) : evalRawPoly p w [] = 0 := rfl

theorem evalRawPoly_cons (w : Witness (Fp p)) (m : RawMono) (c : Nat) (rest : RawPoly) :
    evalRawPoly p w ((m, c) :: rest) = Fp.ofNat p c * evalMono w m + evalRawPoly p w rest :=
  rfl

theorem evalRawPoly_append (w : Witness (Fp p)) (a b : RawPoly) :
    evalRawPoly p w (a ++ b) = evalRawPoly p w a + evalRawPoly p w b := by
  induction a with
  | nil =>
    show evalRawPoly p w b = 0 + evalRawPoly p w b
    grind
  | cons t rest ih =>
    show Fp.ofNat p t.2 * evalMono w t.1 + evalRawPoly p w (rest ++ b) =
      Fp.ofNat p t.2 * evalMono w t.1 + evalRawPoly p w rest + evalRawPoly p w b
    rw [ih]
    grind

theorem evalRawPoly_perm (w : Witness (Fp p)) {l₁ l₂ : RawPoly} (h : l₁.Perm l₂) :
    evalRawPoly p w l₁ = evalRawPoly p w l₂ := by
  induction h with
  | nil => rfl
  | cons x _ ih =>
    show Fp.ofNat p x.2 * evalMono w x.1 + _ = Fp.ofNat p x.2 * evalMono w x.1 + _
    rw [ih]
  | swap x y l =>
    show Fp.ofNat p y.2 * evalMono w y.1 + (Fp.ofNat p x.2 * evalMono w x.1 + _) =
      Fp.ofNat p x.2 * evalMono w x.1 + (Fp.ofNat p y.2 * evalMono w y.1 + _)
    grind
  | trans _ _ ih₁ ih₂ => rw [ih₁, ih₂]

theorem evalRawPoly_pushNZ (w : Witness (Fp p)) (m : RawMono) (c : Nat) (rest : RawPoly) :
    evalRawPoly p w (rawPolyPushNZ p m c rest) =
      Fp.ofNat p c * evalMono w m + evalRawPoly p w rest := by
  unfold rawPolyPushNZ
  by_cases h : c % p = 0
  · rw [ite_eq_left h, (ofNat_eq_zero_iff_mod c).mpr h]
    grind
  · rw [ite_eq_right h, evalRawPoly_cons, ofNat_mod]

theorem evalRawPoly_mergeRun (w : Witness (Fp p)) (m : RawMono) (acc : Nat) (l : RawPoly) :
    evalRawPoly p w (rawPolyMergeRun p m acc l) =
      Fp.ofNat p acc * evalMono w m + evalRawPoly p w l := by
  induction l generalizing m acc with
  | nil => exact evalRawPoly_pushNZ w m acc []
  | cons t rest ih =>
    obtain ⟨m', c⟩ := t
    show evalRawPoly p w (if m' = m then rawPolyMergeRun p m ((acc + c) % p) rest
        else rawPolyPushNZ p m acc (rawPolyMergeRun p m' c rest)) =
      Fp.ofNat p acc * evalMono w m + (Fp.ofNat p c * evalMono w m' + evalRawPoly p w rest)
    by_cases h : m' = m
    · rw [ite_eq_left h, ih, ofNat_mod, Fp.ofNat_add, h]
      grind
    · rw [ite_eq_right h, evalRawPoly_pushNZ, ih]

theorem evalRawPoly_mergeSorted (w : Witness (Fp p)) (l : RawPoly) :
    evalRawPoly p w (rawPolyMergeSorted p l) = evalRawPoly p w l := by
  cases l with
  | nil => rfl
  | cons t rest =>
    obtain ⟨m, c⟩ := t
    exact evalRawPoly_mergeRun w m c rest

/-- Normalization preserves the value of a polynomial. -/
theorem evalRawPoly_normalize (w : Witness (Fp p)) (poly : RawPoly) :
    evalRawPoly p w (rawPolyNormalize p poly) = evalRawPoly p w poly := by
  unfold rawPolyNormalize
  rw [evalRawPoly_mergeSorted]
  exact evalRawPoly_perm w (List.mergeSort_perm poly _)

theorem evalRawPoly_scale (w : Witness (Fp p)) (α : Nat) (poly : RawPoly) :
    evalRawPoly p w (rawScalePoly p α poly) = Fp.ofNat p α * evalRawPoly p w poly := by
  induction poly with
  | nil =>
    show (0 : Fp p) = Fp.ofNat p α * 0
    grind
  | cons t rest ih =>
    show Fp.ofNat p ((α * t.2) % p) * evalMono w t.1 + evalRawPoly p w (rawScalePoly p α rest) =
      Fp.ofNat p α * (Fp.ofNat p t.2 * evalMono w t.1 + evalRawPoly p w rest)
    rw [ih, ofNat_mod, Fp.ofNat_mul]
    grind

theorem evalMono_mkMono (w : Witness (Fp p)) (u v : Var) :
    evalMono w (mkMono u v) = w u * w v := by
  unfold mkMono
  by_cases h : u ≤ v
  · rw [ite_eq_left h]; rfl
  · rw [ite_eq_right h]
    show w v * w u = w u * w v
    grind

theorem evalRawPoly_mulTermRow (w : Witness (Fp p)) (u : Var) (ca : Nat) (b : RawLC) :
    evalRawPoly p w (rawMulTermRow p u ca b) =
      Fp.ofNat p ca * w u * evalLC w (toFpLC p b) := by
  induction b with
  | nil =>
    show (0 : Fp p) = Fp.ofNat p ca * w u * 0
    grind
  | cons t rest ih =>
    show Fp.ofNat p ((ca * t.2) % p) * evalMono w (mkMono u t.1) +
        evalRawPoly p w (rawMulTermRow p u ca rest) =
      Fp.ofNat p ca * w u * (Fp.ofNat p t.2 * w t.1 + evalLC w (toFpLC p rest))
    rw [ih, ofNat_mod, Fp.ofNat_mul, evalMono_mkMono]
    grind

theorem evalRawPoly_mulTerms (w : Witness (Fp p)) (a b : RawLC) :
    evalRawPoly p w (rawMulTerms p a b) = evalLC w (toFpLC p a) * evalLC w (toFpLC p b) := by
  induction a with
  | nil =>
    show (0 : Fp p) = 0 * evalLC w (toFpLC p b)
    grind
  | cons t rest ih =>
    show evalRawPoly p w (rawMulTermRow p t.1 t.2 b ++ rawMulTerms p rest b) =
      (Fp.ofNat p t.2 * w t.1 + evalLC w (toFpLC p rest)) * evalLC w (toFpLC p b)
    rw [evalRawPoly_append, evalRawPoly_mulTermRow, ih]
    grind

theorem evalRawPoly_negLinTerms (w : Witness (Fp p)) (h1 : w Var.ONE = 1) (cc : RawLC) :
    evalRawPoly p w (rawNegLinTerms p cc) = -evalLC w (toFpLC p cc) := by
  induction cc with
  | nil =>
    show (0 : Fp p) = -0
    grind
  | cons t rest ih =>
    show Fp.ofNat p ((p - t.2 % p) % p) * (w Var.ONE * w t.1) +
        evalRawPoly p w (rawNegLinTerms p rest) =
      -(Fp.ofNat p t.2 * w t.1 + evalLC w (toFpLC p rest))
    rw [ih, ofNat_mod, ofNat_neg, h1]
    grind

/-- **The expansion of a constraint evaluates to `A * B - C`.** -/
theorem evalRawPoly_expandConstraint (w : Witness (Fp p)) (h1 : w Var.ONE = 1)
    (c : RawConstraint) :
    evalRawPoly p w (rawExpandConstraint p c) =
      evalLC w (toFpLC p c.1) * evalLC w (toFpLC p c.2.1) - evalLC w (toFpLC p c.2.2) := by
  unfold rawExpandConstraint
  rw [evalRawPoly_normalize, evalRawPoly_append, evalRawPoly_mulTerms,
    evalRawPoly_negLinTerms w h1, evalLC_toFp_rawNormalize, evalLC_toFp_rawNormalize,
    evalLC_toFp_rawNormalize]
  grind

/-- A constraint holds iff its polynomial vanishes. -/
theorem evalRawPoly_expandConstraint_eq_zero_iff (w : Witness (Fp p)) (h1 : w Var.ONE = 1)
    (c : RawConstraint) :
    evalRawPoly p w (rawExpandConstraint p c) = 0 ↔
      SatisfiesConstraint w (toFpConstraint p c) := by
  rw [evalRawPoly_expandConstraint w h1]
  exact PrimeField.sub_eq_zero_iff

theorem evalRawPoly_expandConstraint_eq_zero_of_satisfies {w : Witness (Fp p)}
    {c : RawConstraint} (h : SatisfiesConstraint w (toFpConstraint p c))
    (h1 : w Var.ONE = 1) : evalRawPoly p w (rawExpandConstraint p c) = 0 :=
  (evalRawPoly_expandConstraint_eq_zero_iff w h1 c).mpr h

theorem satisfies_of_evalRawPoly_expandConstraint_eq_zero {w : Witness (Fp p)}
    {c : RawConstraint} (h1 : w Var.ONE = 1)
    (h : evalRawPoly p w (rawExpandConstraint p c) = 0) :
    SatisfiesConstraint w (toFpConstraint p c) :=
  (evalRawPoly_expandConstraint_eq_zero_iff w h1 c).mp h

theorem rawConstVal_eval {lc : RawLC} {k : Nat} {w : Witness (Fp p)}
    (h : rawConstVal p lc = some k) (h1 : w Var.ONE = 1) :
    evalLC w (toFpLC p lc) = Fp.ofNat p k := by
  rw [← evalLC_toFp_rawNormalize]
  unfold rawConstVal at h
  generalize rawNormalize p lc = n at h ⊢
  match n, h with
  | [], h =>
    cases h
    exact Fp.ofNat_zero.symm
  | [(v, c)], h =>
    have h' : (if v = 0 then some (c % p) else none) = some k := h
    by_cases hv : v = 0
    · rw [ite_eq_left hv] at h'
      cases h'
      subst hv
      have h1' : w 0 = 1 := h1
      show Fp.ofNat p c * w 0 + 0 = Fp.ofNat p (c % p)
      rw [ofNat_mod, h1']
      grind
    · rw [ite_eq_right hv] at h'
      cases h'
  | _ :: _ :: _, h => cases h

/-- A constraint flagged by `rawIsTrivial` holds under every witness with `w ONE = 1`. -/
theorem rawIsTrivial_sound {c : RawConstraint} {w : Witness (Fp p)}
    (h : rawIsTrivial p c = true) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (toFpConstraint p c) := by
  have hnorm : evalLC w (toFpLC p (rawNormalize p c.1)) *
      evalLC w (toFpLC p (rawNormalize p c.2.1)) =
        evalLC w (toFpLC p (rawNormalize p c.2.2)) → SatisfiesConstraint w (toFpConstraint p c) := by
    intro hn
    rw [evalLC_toFp_rawNormalize, evalLC_toFp_rawNormalize, evalLC_toFp_rawNormalize] at hn
    exact hn
  unfold rawIsTrivial at h
  simp only [Bool.or_eq_true, Bool.and_eq_true, List.isEmpty_iff] at h
  rcases h with (⟨hab, hc⟩ | h) | hz
  · apply hnorm
    rw [hc]
    rcases hab with ha | hb
    · rw [ha]
      show (0 : Fp p) * _ = 0
      grind
    · rw [hb]
      show _ * (0 : Fp p) = 0
      grind
  · apply hnorm
    obtain ⟨ka, kb, kc, ha, hb, hc, hk⟩ := rawConstProdCheck_true h
    rw [rawConstVal_eval ha h1, rawConstVal_eval hb h1, rawConstVal_eval hc h1,
      ← Fp.ofNat_mul]
    exact Fp.ext hk
  · apply satisfies_of_evalRawPoly_expandConstraint_eq_zero h1
    rw [hz]
    rfl

/-- An LC whose normal form avoids the substituted wires is blind to reconstruction. -/
theorem evalLC_reconstruct_of_noSubKey {subs : RawSubMap} {lc : RawLC}
    (h : rawNoSubKeyInLC p subs lc = true) (w : Witness (Fp p)) :
    evalLC (reconstructOnePass (toFpSubMap p subs) w) (toFpLC p lc) =
      evalLC w (toFpLC p lc) := by
  rw [← evalLC_toFp_rawNormalize (reconstructOnePass (toFpSubMap p subs) w) lc,
    ← evalLC_toFp_rawNormalize w lc]
  apply evalLC_congr
  intro v hv
  obtain ⟨c, hc⟩ := toFpLC_mentions hv
  unfold rawNoSubKeyInLC at h
  have hn : (rawSubLookup subs v).isNone = true := List.all_eq_true.mp h (v, c) hc
  exact reconstructOnePass_of_none w
    (lookup_toFpSubMap_of_none (Option.isNone_iff_eq_none.mp hn))

theorem rawProtects_sound {numPub : Nat} {subs : RawSubMap}
    (h : rawProtects numPub subs = true) : SubMap.Protects numPub (toFpSubMap p subs) := by
  intro v hv
  cases hl : rawSubLookup subs v with
  | none => exact lookup_toFpSubMap_of_none hl
  | some rhs =>
    unfold rawProtects at h
    have hd : decide (numPub < v) = true := List.all_eq_true.mp h (v, rhs) (rawSubLookup_mem hl)
    have hlt : numPub < v := of_decide_eq_true hd
    exact absurd hv (Nat.not_le_of_gt hlt)

/-- For a map accepted by `rawIsCanonical`, one reconstruction pass yields a witness
satisfying every substitution. -/
theorem rawIsCanonical_satisfiesSub {subs : RawSubMap} (h : rawIsCanonical p subs = true)
    (w : Witness (Fp p)) :
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p subs) w) (toFpSubMap p subs) := by
  intro v lc hl
  rw [reconstructOnePass_of_some w hl]
  obtain ⟨rhs, hr, rfl⟩ := lookup_toFpSubMap_some_inv hl
  unfold rawIsCanonical at h
  have h2 := (Bool.and_eq_true_iff.mp h).2
  have hk : rawNoSubKeyInLC p subs rhs = true :=
    List.all_eq_true.mp h2 (v, rhs) (rawSubLookup_mem hr)
  exact (evalLC_reconstruct_of_noSubKey hk w).symm

theorem satisfies_toFpSystem_of_getElem? {sys : RawSystem} {w : Witness (Fp p)}
    (hw : Satisfies w (toFpSystem p sys)) {i : Nat} {c : RawConstraint}
    (hc : sys[i]? = some c) : SatisfiesConstraint w (toFpConstraint p c) :=
  hw.2 _ (List.mem_map.mpr ⟨c, List.mem_of_getElem? hc, rfl⟩)

theorem rawCheckPreCoveredHinted_sound {pre post : RawSystem} {subs : RawSubMap}
    {hints : List (Option Nat)}
    (h : rawCheckPreCoveredHinted p pre subs post.toArray hints = true) {w : Witness (Fp p)}
    (hw : Satisfies w (toFpSystem p post)) :
    ∀ c ∈ pre,
      SatisfiesConstraint (reconstructOnePass (toFpSubMap p subs) w) (toFpConstraint p c) := by
  unfold rawCheckPreCoveredHinted at h
  obtain ⟨hlen, hall⟩ := Bool.and_eq_true_iff.mp h
  have hlen' : pre.length = hints.length := beq_iff_eq.mp hlen
  intro c hc
  obtain ⟨hint, hmem⟩ := exists_mem_zip_of_mem hlen' hc
  have hch := List.all_eq_true.mp hall (c, hint) hmem
  rw [← satisfies_rawApplySubConstraint]
  cases hint with
  | none => exact rawIsTrivial_sound hch hw.1
  | some idx =>
    simp only [List.getElem?_toArray] at hch
    cases hd : post[idx]? with
    | none => simp [hd] at hch
    | some d =>
      simp only [hd] at hch
      exact (rawConstraintCanonEq_sat_iff hch w).mpr (satisfies_toFpSystem_of_getElem? hw hd)

/-- **Soundness of an accepted (hinted) optimizer run.** Every witness of the optimized
system reconstructs, in one pass over the substitution map, into a witness of the original
system with the same public inputs, and the reconstructed witness satisfies the map. -/
theorem rawCheckOptSoundHinted_sound {numPub : Nat} {pre post : RawSystem} {subs : RawSubMap}
    {preHints : List (Option Nat)} {w : Witness (Fp p)}
    (h : rawCheckOptSoundHinted p numPub pre subs post preHints = true)
    (hw : Satisfies w (toFpSystem p post)) :
    Satisfies (reconstructOnePass (toFpSubMap p subs) w) (toFpSystem p pre) ∧
    PublicAgreement numPub w (reconstructOnePass (toFpSubMap p subs) w) ∧
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p subs) w) (toFpSubMap p subs) := by
  unfold rawCheckOptSoundHinted at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨⟨hprot, hcan⟩, _⟩, hcov⟩ := h
  have hP : SubMap.Protects numPub (toFpSubMap p subs) := rawProtects_sound hprot
  refine ⟨⟨?_, ?_⟩, reconstructOnePass_publicAgreement hP w,
    rawIsCanonical_satisfiesSub hcan w⟩
  · rw [reconstructOnePass_of_none w (hP Var.ONE (Nat.zero_le _))]
    exact hw.1
  · intro c' hc'
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hc'
    exact rawCheckPreCoveredHinted_sound hcov hw c hc

/-- **Soundness of an accepted (unhinted) optimizer run.** -/
theorem rawCheckOptSound_sound {numPub : Nat} {pre post : RawSystem} {subs : RawSubMap}
    {w : Witness (Fp p)} (h : rawCheckOptSound p numPub pre subs post = true)
    (hw : Satisfies w (toFpSystem p post)) :
    Satisfies (reconstructOnePass (toFpSubMap p subs) w) (toFpSystem p pre) ∧
    PublicAgreement numPub w (reconstructOnePass (toFpSubMap p subs) w) ∧
    SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p subs) w) (toFpSubMap p subs) := by
  unfold rawCheckOptSound at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨⟨hprot, hcan⟩, _⟩, hcov⟩ := h
  have hP : SubMap.Protects numPub (toFpSubMap p subs) := rawProtects_sound hprot
  refine ⟨⟨?_, ?_⟩, reconstructOnePass_publicAgreement hP w,
    rawIsCanonical_satisfiesSub hcan w⟩
  · rw [reconstructOnePass_of_none w (hP Var.ONE (Nat.zero_le _))]
    exact hw.1
  · intro c' hc'
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hc'
    have hch := List.all_eq_true.mp hcov c hc
    simp only [Bool.or_eq_true, List.any_eq_true] at hch
    rw [← satisfies_rawApplySubConstraint]
    rcases hch with ht | ⟨d, hd, heq⟩
    · exact rawIsTrivial_sound ht hw.1
    · exact (rawConstraintCanonEq_sat_iff heq w).mpr
        (hw.2 _ (List.mem_map.mpr ⟨d, hd, rfl⟩))

end Part1

/-! ## Part 2 — degree-≤2 polynomials and the completeness checker -/

/-- Two constraints denote the same polynomial `A * B - C`. -/
def rawPolyEq (p : Nat) (c₁ c₂ : RawConstraint) : Bool :=
  decide (rawExpandConstraint p c₁ = rawExpandConstraint p c₂)

/-- The constraint `(pivot - rhs) * 1 = 0`. -/
def rawLinearEqConstraint (p : Nat) (pivot : Var) (rhs : RawLC) : RawConstraint :=
  (rawSub p (rawFromVar pivot) rhs, [(Var.ONE, 1)], [])

/-- One step of a completeness derivation. -/
inductive OptCertStep where
  /-- `target` is the linear combination `Σ α * pool[idx]` of derived rows. -/
  | polyCombo (combo : List (Nat × Nat)) (target : RawConstraint)
  /-- Rewrite `pool[targetIdx]` with `pivot ↦ rhs`, justified by the row `pool[linIdx]`. -/
  | applyLin (targetIdx : Nat) (linIdx : Nat) (pivot : Var) (rhs : RawLC)

/-- The unnormalized terms of `Σ α * (A * B - C)(pool[idx])`; `none` on a bad index. -/
def rawLinComboTerms (p : Nat) (pool : Array RawConstraint) :
    List (Nat × Nat) → Option RawPoly
  | [] => some []
  | (idx, α) :: rest =>
    match pool[idx]? with
    | none => none
    | some c =>
      match rawLinComboTerms p pool rest with
      | none => none
      | some acc => some (rawScalePoly p α (rawExpandConstraint p c) ++ acc)

/-- The canonical polynomial of a linear combination of pool rows. -/
def rawLinComboPoly (p : Nat) (pool : Array RawConstraint) (combo : List (Nat × Nat)) :
    Option RawPoly :=
  (rawLinComboTerms p pool combo).map (rawPolyNormalize p)

/-- Check one derivation step and append the derived row to the pool. -/
def rawRunStep (p : Nat) (pool : Array RawConstraint) :
    OptCertStep → Option (Array RawConstraint)
  | .polyCombo combo target =>
    match rawLinComboPoly p pool combo with
    | none => none
    | some poly =>
      if poly = rawExpandConstraint p target then some (pool.push target) else none
  | .applyLin targetIdx linIdx pivot rhs =>
    match pool[targetIdx]? with
    | none => none
    | some tc =>
      match pool[linIdx]? with
      | none => none
      | some lc =>
        if rawPolyEq p lc (rawLinearEqConstraint p pivot rhs) = true then
          some (pool.push (rawApplySubConstraint p [(pivot, rhs)] tc))
        else none

/-- Run a whole derivation. -/
def rawRunSteps (p : Nat) (pool : Array RawConstraint) :
    List OptCertStep → Option (Array RawConstraint)
  | [] => some pool
  | step :: rest =>
    match rawRunStep p pool step with
    | none => none
    | some pool' => rawRunSteps p pool' rest

/-- Completeness check: starting from `pre`, the derivation reaches every equation
`k = rhs` of `subs` (`subIdxs`) and, modulo `subs`, every non-trivial row of `post`
(`postHints`). -/
def rawCheckOptComplete (p : Nat) (pre : RawSystem) (subs : RawSubMap) (post : RawSystem)
    (steps : List OptCertStep) (subIdxs : List Nat) (postHints : List (Option Nat)) : Bool :=
  match rawRunSteps p pre.toArray steps with
  | none => false
  | some pool =>
    decide (subIdxs.length = subs.length) &&
    (subs.zip subIdxs).all (fun t =>
      match pool[t.2]? with
      | some c => rawPolyEq p c (rawLinearEqConstraint p t.1.1 t.1.2)
      | none => false) &&
    decide (postHints.length = post.length) &&
    (post.zip postHints).all (fun t =>
      match t.2 with
      | none => rawIsTrivial p t.1
      | some idx =>
        match pool[idx]? with
        | some c => rawConstraintCanonEq p (rawApplySubConstraint p subs c) t.1
        | none => false)

section Part2

variable {p : Nat} [FactPrime p]

/-- Constraints with the same polynomial have the same satisfying witnesses. -/
theorem rawPolyEq_sat_iff {c₁ c₂ : RawConstraint} (h : rawPolyEq p c₁ c₂ = true)
    {w : Witness (Fp p)} (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (toFpConstraint p c₁) ↔ SatisfiesConstraint w (toFpConstraint p c₂) := by
  have he : rawExpandConstraint p c₁ = rawExpandConstraint p c₂ := of_decide_eq_true h
  rw [← evalRawPoly_expandConstraint_eq_zero_iff w h1, ← evalRawPoly_expandConstraint_eq_zero_iff w h1,
    he]

theorem satisfies_rawLinearEqConstraint_iff (w : Witness (Fp p)) (h1 : w Var.ONE = 1)
    (pivot : Var) (rhs : RawLC) :
    SatisfiesConstraint w (toFpConstraint p (rawLinearEqConstraint p pivot rhs)) ↔
      w pivot = evalLC w (toFpLC p rhs) := by
  show evalLC w (toFpLC p (rawSub p (rawFromVar pivot) rhs)) *
      (Fp.ofNat p 1 * w Var.ONE + 0) = 0 ↔ _
  rw [toFpLC_rawSub, evalLC_sub, toFpLC_rawFromVar, evalLC_fromVar, h1, Fp.ofNat_one]
  constructor
  · intro h
    apply PrimeField.eq_of_sub_eq_zero
    grind
  · intro h
    rw [h]
    grind

/-- Every row of the pool holds under `w`. -/
def PoolSat (w : Witness (Fp p)) (pool : Array RawConstraint) : Prop :=
  ∀ (i : Nat) (c : RawConstraint), pool[i]? = some c → SatisfiesConstraint w (toFpConstraint p c)

theorem PoolSat.push {w : Witness (Fp p)} {pool : Array RawConstraint} {c : RawConstraint}
    (h : PoolSat w pool) (hc : SatisfiesConstraint w (toFpConstraint p c)) :
    PoolSat w (pool.push c) := by
  intro i d hd
  rw [Array.getElem?_push] at hd
  by_cases hi : i = pool.size
  · rw [ite_eq_left hi] at hd
    cases hd
    exact hc
  · rw [ite_eq_right hi] at hd
    exact h i d hd

theorem poolSat_toArray {sys : RawSystem} {w : Witness (Fp p)}
    (hw : Satisfies w (toFpSystem p sys)) : PoolSat w sys.toArray := by
  intro i c hc
  rw [List.getElem?_toArray] at hc
  exact satisfies_toFpSystem_of_getElem? hw hc

theorem rawLinComboTerms_eval_zero {w : Witness (Fp p)} {pool : Array RawConstraint}
    (h1 : w Var.ONE = 1) (hp : PoolSat w pool) :
    ∀ (combo : List (Nat × Nat)) (acc : RawPoly),
      rawLinComboTerms p pool combo = some acc → evalRawPoly p w acc = 0 := by
  intro combo
  induction combo with
  | nil =>
    intro acc h
    cases h
    rfl
  | cons t rest ih =>
    intro acc h
    obtain ⟨idx, α⟩ := t
    cases hc : pool[idx]? with
    | none => simp [rawLinComboTerms, hc] at h
    | some c =>
      cases hr : rawLinComboTerms p pool rest with
      | none => simp [rawLinComboTerms, hc, hr] at h
      | some acc' =>
        simp only [rawLinComboTerms, hc, hr, Option.some.injEq] at h
        subst h
        rw [evalRawPoly_append, evalRawPoly_scale, ih acc' hr,
          evalRawPoly_expandConstraint_eq_zero_of_satisfies (hp idx c hc) h1]
        grind

/-- Substituting a derived linear equation into a derived row gives a valid row. -/
theorem satisfies_applyLin {w : Witness (Fp p)} (h1 : w Var.ONE = 1) {lc tc : RawConstraint}
    {pivot : Var} {rhs : RawLC}
    (heq : rawPolyEq p lc (rawLinearEqConstraint p pivot rhs) = true)
    (hlc : SatisfiesConstraint w (toFpConstraint p lc))
    (htc : SatisfiesConstraint w (toFpConstraint p tc)) :
    SatisfiesConstraint w (toFpConstraint p (rawApplySubConstraint p [(pivot, rhs)] tc)) := by
  have hpiv : w pivot = evalLC w (toFpLC p rhs) :=
    (satisfies_rawLinearEqConstraint_iff w h1 pivot rhs).mp ((rawPolyEq_sat_iff heq h1).mp hlc)
  have hsub : SubMap.SatisfiesSub w (toFpSubMap p [(pivot, rhs)]) := by
    intro v lc' hl
    have hl' : (if pivot = v then some (toFpLC p rhs) else none) = some lc' := hl
    by_cases hv : pivot = v
    · rw [ite_eq_left hv] at hl'
      cases hl'
      rw [← hv]
      exact hpiv
    · rw [ite_eq_right hv] at hl'
      cases hl'
  rw [satisfies_rawApplySubConstraint, reconstructOnePass_eq_self hsub]
  exact htc

theorem rawRunStep_sound {w : Witness (Fp p)} (h1 : w Var.ONE = 1)
    {pool pool' : Array RawConstraint} {step : OptCertStep} (hp : PoolSat w pool)
    (h : rawRunStep p pool step = some pool') : PoolSat w pool' := by
  cases step with
  | polyCombo combo target =>
    cases hc : rawLinComboTerms p pool combo with
    | none => simp [rawRunStep, rawLinComboPoly, hc] at h
    | some acc =>
      simp only [rawRunStep, rawLinComboPoly, hc, Option.map_some] at h
      by_cases heq : rawPolyNormalize p acc = rawExpandConstraint p target
      · rw [ite_eq_left heq] at h
        cases h
        apply hp.push
        apply satisfies_of_evalRawPoly_expandConstraint_eq_zero h1
        rw [← heq, evalRawPoly_normalize]
        exact rawLinComboTerms_eval_zero h1 hp combo acc hc
      · rw [ite_eq_right heq] at h
        cases h
  | applyLin targetIdx linIdx pivot rhs =>
    cases ht : pool[targetIdx]? with
    | none => simp [rawRunStep, ht] at h
    | some tc =>
      cases hl : pool[linIdx]? with
      | none => simp [rawRunStep, ht, hl] at h
      | some lc =>
        simp only [rawRunStep, ht, hl] at h
        by_cases heq : rawPolyEq p lc (rawLinearEqConstraint p pivot rhs) = true
        · rw [ite_eq_left heq] at h
          cases h
          exact hp.push (satisfies_applyLin h1 heq (hp linIdx lc hl) (hp targetIdx tc ht))
        · rw [ite_eq_right heq] at h
          cases h

theorem rawRunSteps_sound {w : Witness (Fp p)} (h1 : w Var.ONE = 1) :
    ∀ (steps : List OptCertStep) (pool pool' : Array RawConstraint), PoolSat w pool →
      rawRunSteps p pool steps = some pool' → PoolSat w pool' := by
  intro steps
  induction steps with
  | nil =>
    intro pool pool' hp h
    cases h
    exact hp
  | cons step rest ih =>
    intro pool pool' hp h
    cases hs : rawRunStep p pool step with
    | none => simp [rawRunSteps, hs] at h
    | some mid =>
      simp only [rawRunSteps, hs] at h
      exact ih mid pool' (rawRunStep_sound h1 hp hs) h

/-- **Completeness of an accepted optimizer run.** Every witness of the original system
satisfies the optimized system and every equation of the substitution map. -/
theorem rawCheckOptComplete_complete {pre post : RawSystem} {subs : RawSubMap}
    {steps : List OptCertStep} {subIdxs : List Nat} {postHints : List (Option Nat)}
    {w : Witness (Fp p)}
    (h : rawCheckOptComplete p pre subs post steps subIdxs postHints = true)
    (hw : Satisfies w (toFpSystem p pre)) :
    Satisfies w (toFpSystem p post) ∧ SubMap.SatisfiesSub w (toFpSubMap p subs) := by
  unfold rawCheckOptComplete at h
  cases hr : rawRunSteps p pre.toArray steps with
  | none => simp [hr] at h
  | some pool =>
    simp only [hr, Bool.and_eq_true, decide_eq_true_eq] at h
    obtain ⟨⟨⟨hlen₁, hsubs⟩, hlen₂⟩, hpost⟩ := h
    have h1 := hw.1
    have hpool : PoolSat w pool :=
      rawRunSteps_sound h1 steps pre.toArray pool (poolSat_toArray hw) hr
    have hsub : SubMap.SatisfiesSub w (toFpSubMap p subs) := by
      intro v lc hl
      obtain ⟨rhs, hq, rfl⟩ := lookup_toFpSubMap_some_inv hl
      obtain ⟨idx, hidx⟩ := exists_mem_zip_of_mem hlen₁.symm (rawSubLookup_mem hq)
      have hchk := List.all_eq_true.mp hsubs _ hidx
      cases hc : pool[idx]? with
      | none => simp [hc] at hchk
      | some c =>
        simp only [hc] at hchk
        exact (satisfies_rawLinearEqConstraint_iff w h1 v rhs).mp
          ((rawPolyEq_sat_iff hchk h1).mp (hpool idx c hc))
    refine ⟨⟨h1, ?_⟩, hsub⟩
    intro d' hd'
    obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hd'
    obtain ⟨hint, hmem⟩ := exists_mem_zip_of_mem hlen₂.symm hd
    have hchk := List.all_eq_true.mp hpost _ hmem
    cases hint with
    | none => exact rawIsTrivial_sound hchk h1
    | some idx =>
      cases hc : pool[idx]? with
      | none => simp [hc] at hchk
      | some c =>
        simp only [hc] at hchk
        apply (rawConstraintCanonEq_sat_iff hchk w).mp
        rw [satisfies_rawApplySubConstraint, reconstructOnePass_eq_self hsub]
        exact hpool idx c hc

end Part2

/-! ## Part 3 — end-to-end translation validation of the optimizer -/

/-- The full optimizer certificate: soundness (hinted) and completeness. -/
def rawCheckOptCert (p numPub : Nat) (pre : RawSystem) (subs : RawSubMap) (post : RawSystem)
    (preHints : List (Option Nat)) (steps : List OptCertStep)
    (subIdxs : List Nat) (postHints : List (Option Nat)) : Bool :=
  rawCheckOptSoundHinted p numPub pre subs post preHints &&
  rawCheckOptComplete p pre subs post steps subIdxs postHints

/-- **An accepted optimizer certificate proves equisatisfiability** of the system before
and after optimization, for every prime `p`. -/
theorem rawCheckOptCert_equisatisfiable {p numPub : Nat} [FactPrime p]
    {pre post : RawSystem} {subs : RawSubMap}
    {preHints : List (Option Nat)} {steps : List OptCertStep}
    {subIdxs : List Nat} {postHints : List (Option Nat)}
    (h : rawCheckOptCert p numPub pre subs post preHints steps subIdxs postHints = true) :
    Equisatisfiable numPub (toFpSystem p pre) (toFpSystem p post) := by
  unfold rawCheckOptCert at h
  obtain ⟨hs, hc⟩ := Bool.and_eq_true_iff.mp h
  refine ⟨fun w hw => ⟨w, (rawCheckOptComplete_complete hc hw).1,
    PublicAgreement.refl numPub w⟩, fun w hw => ?_⟩
  have hsound := rawCheckOptSoundHinted_sound hs hw
  exact ⟨reconstructOnePass (toFpSubMap p subs) w, hsound.1, hsound.2.1.symm⟩

/-- What the certificate says about witnesses: `pre` witnesses are `post` witnesses, and
`post` witnesses reconstruct into `pre` witnesses through the dumped substitution map. -/
theorem rawCheckOptCert_witness {p numPub : Nat} [FactPrime p]
    {pre post : RawSystem} {subs : RawSubMap}
    {preHints : List (Option Nat)} {steps : List OptCertStep}
    {subIdxs : List Nat} {postHints : List (Option Nat)}
    (h : rawCheckOptCert p numPub pre subs post preHints steps subIdxs postHints = true) :
    (∀ w : Witness (Fp p), Satisfies w (toFpSystem p pre) →
      Satisfies w (toFpSystem p post) ∧ SubMap.SatisfiesSub w (toFpSubMap p subs)) ∧
    (∀ w : Witness (Fp p), Satisfies w (toFpSystem p post) →
      Satisfies (reconstructOnePass (toFpSubMap p subs) w) (toFpSystem p pre) ∧
      PublicAgreement numPub w (reconstructOnePass (toFpSubMap p subs) w) ∧
      SubMap.SatisfiesSub (reconstructOnePass (toFpSubMap p subs) w) (toFpSubMap p subs)) := by
  unfold rawCheckOptCert at h
  obtain ⟨hs, hc⟩ := Bool.and_eq_true_iff.mp h
  exact ⟨fun _ hw => rawCheckOptComplete_complete hc hw,
    fun _ hw => rawCheckOptSoundHinted_sound hs hw⟩

/-! ## Part 4 — wire compaction (`ConstraintSystem::compact_referenced`) -/

/-- `old_to_new[v]` as an association list lookup. -/
def rawRemapLookup : List (Var × Var) → Var → Option Var
  | [], _ => none
  | (o, n) :: rest, v => if o = v then some n else rawRemapLookup rest v

/-- Rename every wire of a raw LC; `none` when a wire has no image. -/
def rawRemapLC (remap : List (Var × Var)) : RawLC → Option RawLC
  | [] => some []
  | (v, c) :: rest =>
    match rawRemapLookup remap v with
    | none => none
    | some nv =>
      match rawRemapLC remap rest with
      | none => none
      | some rest' => some ((nv, c) :: rest')

def rawRemapConstraint (remap : List (Var × Var)) (c : RawConstraint) :
    Option RawConstraint :=
  match rawRemapLC remap c.1 with
  | none => none
  | some a =>
    match rawRemapLC remap c.2.1 with
    | none => none
    | some b =>
      match rawRemapLC remap c.2.2 with
      | none => none
      | some cc => some (a, b, cc)

def rawRemapSystem (remap : List (Var × Var)) : RawSystem → Option RawSystem
  | [] => some []
  | c :: rest =>
    match rawRemapConstraint remap c with
    | none => none
    | some c' =>
      match rawRemapSystem remap rest with
      | none => none
      | some rest' => some (c' :: rest')

/-- `gather` as a lookup: the old wire a new index comes from. -/
def rawRemapInv (remap : List (Var × Var)) (n : Var) : Option Var :=
  rawRemapLookup (remap.map (fun t => (t.2, t.1))) n

/-- Compaction check: `remap` is injective, fixes `0..=numPub`, sends every other wire
above `numPub`, and `post` is canonically the renamed `pre`. -/
def rawCheckCompact (p numPub : Nat) (pre post : RawSystem) (remap : List (Var × Var)) :
    Bool :=
  rawNoDupNat (remap.map Prod.fst) &&
  rawNoDupNat (remap.map Prod.snd) &&
  remap.all (fun t => if t.1 ≤ numPub then t.2 == t.1 else decide (numPub < t.2)) &&
  (match rawRemapSystem remap pre with
   | some mapped => rawSystemCanonEq p mapped post
   | none => false)

theorem rawRemapLookup_mem {remap : List (Var × Var)} {v n : Var}
    (h : rawRemapLookup remap v = some n) : (v, n) ∈ remap := by
  induction remap with
  | nil => cases h
  | cons t rest ih =>
    obtain ⟨o, m⟩ := t
    have h' : (if o = v then some m else rawRemapLookup rest v) = some n := h
    by_cases ho : o = v
    · rw [ite_eq_left ho] at h'
      cases h'
      rw [ho]
      exact List.mem_cons_self
    · rw [ite_eq_right ho] at h'
      exact List.mem_cons_of_mem _ (ih h')

theorem rawRemapLookup_isSome_of_mem {remap : List (Var × Var)} {v n : Var}
    (h : (v, n) ∈ remap) : ∃ n', rawRemapLookup remap v = some n' := by
  induction remap with
  | nil => cases h
  | cons t rest ih =>
    obtain ⟨o, m⟩ := t
    show ∃ n', (if o = v then some m else rawRemapLookup rest v) = some n'
    by_cases ho : o = v
    · exact ⟨m, by rw [ite_eq_left ho]⟩
    · rw [ite_eq_right ho]
      cases List.mem_cons.mp h with
      | inl e => exact absurd (congrArg Prod.fst e).symm ho
      | inr hm => exact ih hm

theorem rawRemapInv_mem {remap : List (Var × Var)} {o n : Var}
    (h : rawRemapInv remap n = some o) : (o, n) ∈ remap := by
  obtain ⟨t, ht, he⟩ := List.mem_map.mp (rawRemapLookup_mem h)
  have he' : (t.2, t.1) = (n, o) := he
  have h₁ : t.2 = n := congrArg Prod.fst he'
  have h₂ : t.1 = o := congrArg Prod.snd he'
  rw [← h₁, ← h₂]
  exact ht

theorem rawRemapInv_isSome_of_mem {remap : List (Var × Var)} {o n : Var}
    (h : (o, n) ∈ remap) : ∃ o', rawRemapInv remap n = some o' :=
  rawRemapLookup_isSome_of_mem (n := o) (List.mem_map.mpr ⟨(o, n), h, rfl⟩)

/-- Distinct new indices: the renaming is injective on its domain. -/
theorem remap_snd_inj {remap : List (Var × Var)} (h : (remap.map Prod.snd).Nodup)
    {a b n : Var} (ha : (a, n) ∈ remap) (hb : (b, n) ∈ remap) : a = b := by
  induction remap with
  | nil => cases ha
  | cons t rest ih =>
    obtain ⟨hnot, hnd⟩ := List.nodup_cons.mp h
    have hin : ∀ x, (x, n) ∈ rest → n ∈ rest.map Prod.snd :=
      fun x hx => List.mem_map.mpr ⟨(x, n), hx, rfl⟩
    cases List.mem_cons.mp ha with
    | inl ea =>
      cases List.mem_cons.mp hb with
      | inl eb => exact congrArg Prod.fst (ea.trans eb.symm)
      | inr hb' =>
        have e : t.2 = n := (congrArg Prod.snd ea).symm
        exact absurd (e ▸ hin b hb') hnot
    | inr ha' =>
      cases List.mem_cons.mp hb with
      | inl eb =>
        have e : t.2 = n := (congrArg Prod.snd eb).symm
        exact absurd (e ▸ hin a ha') hnot
      | inr hb' => exact ih hnd ha' hb'

section Part4

variable {p : Nat} [FactPrime p]

theorem evalLC_rawRemapLC {remap : List (Var × Var)} {w₁ w₂ : Witness (Fp p)}
    (hcpl : ∀ v nv, rawRemapLookup remap v = some nv → w₂ nv = w₁ v) :
    ∀ (lc lc' : RawLC), rawRemapLC remap lc = some lc' →
      evalLC w₂ (toFpLC p lc') = evalLC w₁ (toFpLC p lc) := by
  intro lc
  induction lc with
  | nil =>
    intro lc' h
    cases h
    rfl
  | cons t rest ih =>
    intro lc' h
    obtain ⟨v, c⟩ := t
    cases hv : rawRemapLookup remap v with
    | none => simp [rawRemapLC, hv] at h
    | some nv =>
      cases hr : rawRemapLC remap rest with
      | none => simp [rawRemapLC, hv, hr] at h
      | some rest' =>
        simp only [rawRemapLC, hv, hr, Option.some.injEq] at h
        subst h
        show Fp.ofNat p c * w₂ nv + evalLC w₂ (toFpLC p rest') =
          Fp.ofNat p c * w₁ v + evalLC w₁ (toFpLC p rest)
        rw [ih rest' hr, hcpl v nv hv]

theorem satisfies_rawRemapConstraint {remap : List (Var × Var)} {w₁ w₂ : Witness (Fp p)}
    (hcpl : ∀ v nv, rawRemapLookup remap v = some nv → w₂ nv = w₁ v)
    {c c' : RawConstraint} (h : rawRemapConstraint remap c = some c') :
    SatisfiesConstraint w₂ (toFpConstraint p c') ↔ SatisfiesConstraint w₁ (toFpConstraint p c) := by
  cases ha : rawRemapLC remap c.1 with
  | none => simp [rawRemapConstraint, ha] at h
  | some a =>
    cases hb : rawRemapLC remap c.2.1 with
    | none => simp [rawRemapConstraint, ha, hb] at h
    | some b =>
      cases hc : rawRemapLC remap c.2.2 with
      | none => simp [rawRemapConstraint, ha, hb, hc] at h
      | some cc =>
        simp only [rawRemapConstraint, ha, hb, hc, Option.some.injEq] at h
        subst h
        show evalLC w₂ (toFpLC p a) * evalLC w₂ (toFpLC p b) = evalLC w₂ (toFpLC p cc) ↔
          evalLC w₁ (toFpLC p c.1) * evalLC w₁ (toFpLC p c.2.1) = evalLC w₁ (toFpLC p c.2.2)
        rw [evalLC_rawRemapLC hcpl _ _ ha, evalLC_rawRemapLC hcpl _ _ hb,
          evalLC_rawRemapLC hcpl _ _ hc]

theorem satisfies_rawRemapSystem {remap : List (Var × Var)} {w₁ w₂ : Witness (Fp p)}
    (hcpl : ∀ v nv, rawRemapLookup remap v = some nv → w₂ nv = w₁ v) :
    ∀ (sys sys' : RawSystem), rawRemapSystem remap sys = some sys' →
      ((∀ c ∈ toFpSystem p sys', SatisfiesConstraint w₂ c) ↔
        (∀ c ∈ toFpSystem p sys, SatisfiesConstraint w₁ c)) := by
  intro sys
  induction sys with
  | nil =>
    intro sys' h
    cases h
    exact ⟨fun _ _ hc => absurd hc List.not_mem_nil, fun _ _ hc => absurd hc List.not_mem_nil⟩
  | cons c rest ih =>
    intro sys' h
    cases hc : rawRemapConstraint remap c with
    | none => simp [rawRemapSystem, hc] at h
    | some c' =>
      cases hr : rawRemapSystem remap rest with
      | none => simp [rawRemapSystem, hc, hr] at h
      | some rest' =>
        simp only [rawRemapSystem, hc, hr, Option.some.injEq] at h
        subst h
        rw [toFpSystem_cons, toFpSystem_cons, List.forall_mem_cons, List.forall_mem_cons,
          satisfies_rawRemapConstraint hcpl hc, ih rest' hr]

/-- **An accepted compaction is equisatisfiable.** -/
theorem rawCheckCompact_equisatisfiable {p numPub : Nat} [FactPrime p]
    {pre post : RawSystem} {remap : List (Var × Var)}
    (h : rawCheckCompact p numPub pre post remap = true) :
    Equisatisfiable numPub (toFpSystem p pre) (toFpSystem p post) := by
  unfold rawCheckCompact at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨⟨_, hnd⟩, hfix⟩, hsys⟩ := h
  cases hm : rawRemapSystem remap pre with
  | none => simp [hm] at hsys
  | some mapped =>
    simp only [hm] at hsys
    have hcanon : ∀ w : Witness (Fp p),
        Satisfies w (toFpSystem p mapped) ↔ Satisfies w (toFpSystem p post) :=
      fun w => systemCanonEq_sat_iff (rawSystemEq_implies_systemCanonEq hsys) w
    have hfix' : ∀ o n, (o, n) ∈ remap →
        (o ≤ numPub → n = o) ∧ (¬ o ≤ numPub → numPub < n) := by
      intro o n hmem
      have hch : (if o ≤ numPub then n == o else decide (numPub < n)) = true :=
        List.all_eq_true.mp hfix (o, n) hmem
      constructor
      · intro ho
        rw [ite_eq_left ho] at hch
        exact beq_iff_eq.mp hch
      · intro ho
        rw [ite_eq_right ho] at hch
        exact of_decide_eq_true hch
    have hinj : ∀ {a b n : Var}, (a, n) ∈ remap → (b, n) ∈ remap → a = b :=
      fun ha hb => remap_snd_inj (rawNoDupNat_nodup hnd) ha hb
    constructor
    · intro w₁ hw₁
      let w₂ : Witness (Fp p) := fun n =>
        match rawRemapInv remap n with
        | some o => w₁ o
        | none => w₁ n
      have hw₂ : ∀ n, w₂ n =
          (match rawRemapInv remap n with
           | some o => w₁ o
           | none => w₁ n) := fun _ => rfl
      have hcpl : ∀ v nv, rawRemapLookup remap v = some nv → w₂ nv = w₁ v := by
        intro v nv hl
        have hmem := rawRemapLookup_mem hl
        obtain ⟨o', ho'⟩ := rawRemapInv_isSome_of_mem hmem
        have e : o' = v := hinj (rawRemapInv_mem ho') hmem
        rw [hw₂, ho', e]
      have hpa : PublicAgreement numPub w₁ w₂ := by
        intro n hn
        rw [hw₂]
        cases ho : rawRemapInv remap n with
        | none => rfl
        | some o =>
          have hf := hfix' o n (rawRemapInv_mem ho)
          by_cases hle : o ≤ numPub
          · rw [hf.1 hle]
          · exact absurd hn (Nat.not_le_of_gt (hf.2 hle))
      refine ⟨w₂, (hcanon w₂).mp ⟨?_, ?_⟩, hpa⟩
      · rw [← hpa Var.ONE (Nat.zero_le _)]
        exact hw₁.1
      · exact (satisfies_rawRemapSystem hcpl pre mapped hm).mpr hw₁.2
    · intro w₂ hw₂
      let w₁ : Witness (Fp p) := fun v =>
        match rawRemapLookup remap v with
        | some n => w₂ n
        | none => w₂ v
      have hw₁ : ∀ v, w₁ v =
          (match rawRemapLookup remap v with
           | some n => w₂ n
           | none => w₂ v) := fun _ => rfl
      have hcpl : ∀ v nv, rawRemapLookup remap v = some nv → w₂ nv = w₁ v := by
        intro v nv hl
        rw [hw₁, hl]
      have hpa : PublicAgreement numPub w₁ w₂ := by
        intro v hv
        rw [hw₁]
        cases hl : rawRemapLookup remap v with
        | none => rfl
        | some n =>
          have hf := hfix' v n (rawRemapLookup_mem hl)
          rw [hf.1 hv]
      have hs := (hcanon w₂).mpr hw₂
      refine ⟨w₁, ⟨?_, (satisfies_rawRemapSystem hcpl pre mapped hm).mp hs.2⟩, hpa⟩
      rw [hpa Var.ONE (Nat.zero_le _)]
      exact hw₂.1

/-- **Optimizer certificate followed by compaction.** -/
theorem rawCheckOptAndCompact_equisatisfiable {p numPub : Nat} [FactPrime p]
    {pre post compacted : RawSystem} {subs : RawSubMap}
    {preHints : List (Option Nat)} {steps : List OptCertStep}
    {subIdxs : List Nat} {postHints : List (Option Nat)} {remap : List (Var × Var)}
    (hopt : rawCheckOptCert p numPub pre subs post preHints steps subIdxs postHints = true)
    (hcompact : rawCheckCompact p numPub post compacted remap = true) :
    Equisatisfiable numPub (toFpSystem p pre) (toFpSystem p compacted) :=
  (rawCheckOptCert_equisatisfiable hopt).trans (rawCheckCompact_equisatisfiable hcompact)

end Part4

/-! ## Part 5 — executable acyclicity and the concrete pipeline -/

section Part5

variable {F : Type}

/-- Walk `order`: every key referenced by the value of the current key was already seen. -/
def checkTopoGo (subs : SubMap F) : List Var → List Var → Bool
  | _, [] => true
  | seen, k :: post =>
    (match SubMap.lookup subs k with
     | some raw => raw.all (fun t => !(SubMap.lookup subs t.1).isSome || seen.contains t.1)
     | none => true) &&
    checkTopoGo subs (k :: seen) post

/-- `order` has no duplicates, contains every key of `subs`, and is a post-order of the
key-dependency graph (`SubMap.TopoOrder` with no terminals). -/
def checkTopoOrder (subs : SubMap F) (order : List Var) : Bool :=
  rawNoDupNat order && subs.all (fun t => order.contains t.1) && checkTopoGo subs [] order

theorem checkTopoGo_sound (subs : SubMap F) :
    ∀ (rest seen : List Var), checkTopoGo subs seen rest = true →
      ∀ pre k post, rest = pre ++ k :: post → ∀ raw, SubMap.lookup subs k = some raw →
        ∀ v, LC.mentions raw v → (SubMap.lookup subs v).isSome = true →
          v ∈ seen ∨ v ∈ pre := by
  intro rest
  induction rest with
  | nil =>
    intro seen _ pre k post he
    cases pre <;> cases he
  | cons x xs ih =>
    intro seen h pre k post he raw hraw v hv hsome
    simp only [checkTopoGo, Bool.and_eq_true] at h
    obtain ⟨hx, hrest⟩ := h
    cases pre with
    | nil =>
      have he' : x :: xs = k :: post := he
      have hk : x = k := (List.cons.inj he').1
      rw [hk, hraw] at hx
      obtain ⟨c, hc⟩ := hv
      have hch := List.all_eq_true.mp hx (v, c) hc
      simp only [hsome, Bool.not_true, Bool.false_or, List.contains_iff_mem] at hch
      exact Or.inl hch
    | cons y ys =>
      have he' : x :: xs = y :: (ys ++ k :: post) := he
      obtain ⟨hxy, hxs⟩ := List.cons.inj he'
      cases ih (x :: seen) hrest ys k post hxs raw hraw v hv hsome with
      | inl hm =>
        cases List.mem_cons.mp hm with
        | inl e => exact Or.inr (by rw [e, hxy]; exact List.mem_cons_self)
        | inr hm' => exact Or.inl hm'
      | inr hm => exact Or.inr (List.mem_cons_of_mem _ hm)

theorem lookup_isSome_mem_keys {subs : SubMap F} {k : Var}
    (h : (SubMap.lookup subs k).isSome = true) : ∃ t ∈ subs, t.1 = k := by
  induction subs with
  | nil => cases h
  | cons t rest ih =>
    obtain ⟨k', repl⟩ := t
    rw [SubMap.lookup_cons] at h
    by_cases hk : k' = k
    · exact ⟨(k', repl), List.mem_cons_self, hk⟩
    · rw [ite_eq_right hk] at h
      obtain ⟨t, ht, e⟩ := ih h
      exact ⟨t, List.mem_cons_of_mem _ ht, e⟩

/-- **The executable check certifies a topological order, hence acyclicity.** This turns
the `acyclic` hypothesis of `GreedyFallbackValid` into a decidable certificate. -/
theorem checkTopoOrder_sound {subs : SubMap F} {order : List Var}
    (h : checkTopoOrder subs order = true) :
    SubMap.TopoOrder subs (fun _ => false) order ∧ SubMap.IsAcyclic subs := by
  unfold checkTopoOrder at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨_, hkeys⟩, hgo⟩ := h
  have htopo : SubMap.TopoOrder subs (fun _ => false) order := by
    intro pre k post he raw hraw v hv hsome _
    cases checkTopoGo_sound subs order [] hgo pre k post he raw hraw v hv hsome with
    | inl hm => cases hm
    | inr hm => exact hm
  refine ⟨htopo, order, htopo, fun k hk => ?_⟩
  obtain ⟨t, ht, e⟩ := lookup_isSome_mem_keys hk
  have hc := List.all_eq_true.mp hkeys t ht
  rw [← e]
  exact List.contains_iff_mem.mp hc

theorem checkTopoOrder_isAcyclic {subs : SubMap F} {order : List Var}
    (h : checkTopoOrder subs order = true) : SubMap.IsAcyclic subs :=
  (checkTopoOrder_sound h).2

end Part5

/-- **`O1`, clustered path, with the Rust pivot selector.** `o1_clustered_pipeline_equisatisfiable`
instantiated with `pickHighestUnbarred` (`select_solve_target`), whose contract is proved
(`pickHighestUnbarred_spec`): no abstract `PickPivotSpec` hypothesis is left. -/
theorem o1_clustered_pipeline_concrete_equisatisfiable {F : Type} [PrimeField F]
    {prot : Var → Bool} {numPub numVars k : Nat} (hprot : ∀ v, v ≤ numPub → prot v = true)
    (orig : System F) {out : System F}
    (hrounds : ClusteredGaussRounds pickHighestUnbarred prot k
      (collapseFoldAll pickHighestUnbarred numPub orig).survivors out)
    (hb : AllVarsBelow numVars out) (hpv : numPub < numVars) :
    Equisatisfiable numPub orig (finalizeSystem numVars numPub out) :=
  o1_clustered_pipeline_equisatisfiable pickHighestUnbarred_spec pickHighestUnbarred_spec
    hprot orig hrounds hb hpv

/-- **`O1`, both eliminators, with the Rust pivot selector and a checked flatten order.**
The `acyclic` field of `GreedyFallbackValid` is discharged by `checkTopoOrder`. -/
theorem o1_full_pipeline_concrete_equisatisfiable {F : Type} [PrimeField F]
    {prot : Var → Bool} {numPub numVars k : Nat} (hprot : ∀ v, v ≤ numPub → prot v = true)
    (orig : System F) {mid : System F}
    (hrounds : ClusteredGaussRounds pickHighestUnbarred prot k
      (collapseFoldAll pickHighestUnbarred numPub orig).survivors mid)
    {fuel : Nat} {rs : List (CycleResolution F)} {revert : Var → Bool}
    {order topo : List Var}
    (hcycles : ResolutionsValid rs (greedyBatchRounds pickHighestUnbarred prot fuel [] mid).1)
    (htopo : checkTopoOrder (greedyResolved pickHighestUnbarred prot fuel rs mid).1 topo = true)
    (hseeds : CleanSeeds (greedyResolved pickHighestUnbarred prot fuel rs mid).1
      (greedyResolved pickHighestUnbarred prot fuel rs mid).2 revert order)
    (hb : AllVarsBelow numVars
      (greedyFallback pickHighestUnbarred prot fuel rs revert order mid).2)
    (hpv : numPub < numVars) :
    Equisatisfiable numPub orig
      (finalizeSystem numVars numPub
        (greedyFallback pickHighestUnbarred prot fuel rs revert order mid).2) :=
  o1_full_pipeline_equisatisfiable pickHighestUnbarred_spec pickHighestUnbarred_spec
    pickHighestUnbarred_spec hprot orig hrounds
    ⟨hcycles, checkTopoOrder_isAcyclic htopo, hseeds⟩ hb hpv

end Achronyme.Bridge
