import Achronyme.R1CS.Core

/-
  Phase 1A.2a — canonicalization of linear combinations.

  Models `LinearCombination::simplify_in_place`, `constant_value`, `is_constant`
  and `as_single_variable` from `constraints/src/r1cs/linear_combination.rs`.

  `simplify_in_place` sorts the terms by variable index and then runs a two-cursor
  merge that sums each run of equal variables and drops zero sums. The Rust sort is
  unstable, but the merged output does not depend on the order inside a run (field
  addition is commutative), so an insertion sort is a faithful model. The Rust
  `len <= 1` fast path coincides with the general path.
-/

namespace Achronyme.R1CS

open Achronyme.Field

section Sorting

variable {F : Type}

/-- Terms are sorted by (weakly) increasing variable index. -/
def LC.SortedLE (lc : LC F) : Prop := List.Pairwise (fun a b => a.1 ≤ b.1) lc

/-- Insert a term into a list sorted by variable index. -/
def LC.insertByVar (t : Var × F) : LC F → LC F
  | [] => [t]
  | u :: rest => if t.1 ≤ u.1 then t :: u :: rest else u :: LC.insertByVar t rest

/-- `terms.sort_unstable_by_key(|(var, _)| var.0)` (insertion sort). -/
def LC.sortByVar : LC F → LC F
  | [] => []
  | t :: rest => LC.insertByVar t (LC.sortByVar rest)

theorem LC.mem_insertByVar (x t : Var × F) (l : LC F) :
    x ∈ LC.insertByVar t l ↔ x = t ∨ x ∈ l := by
  induction l with
  | nil => simp [LC.insertByVar]
  | cons u rest ih =>
    unfold LC.insertByVar
    split
    · simp
    · simp only [List.mem_cons, ih]
      grind

theorem LC.mem_sortByVar (x : Var × F) (l : LC F) : x ∈ LC.sortByVar l ↔ x ∈ l := by
  induction l with
  | nil => simp [LC.sortByVar]
  | cons t rest ih => simp only [LC.sortByVar, LC.mem_insertByVar, ih, List.mem_cons]

theorem LC.sortedLE_insertByVar (t : Var × F) (l : LC F) (h : LC.SortedLE l) :
    LC.SortedLE (LC.insertByVar t l) := by
  induction l with
  | nil => simp [LC.insertByVar, LC.SortedLE]
  | cons u rest ih =>
    unfold LC.SortedLE at h ih ⊢
    rw [List.pairwise_cons] at h
    unfold LC.insertByVar
    split
    · next hle =>
      refine List.pairwise_cons.mpr ⟨?_, List.pairwise_cons.mpr h⟩
      intro x hx
      cases List.mem_cons.mp hx with
      | inl hx => rw [hx]; exact hle
      | inr hx => exact Nat.le_trans hle (h.1 x hx)
    · next hgt =>
      refine List.pairwise_cons.mpr ⟨?_, ih h.2⟩
      intro x hx
      cases (LC.mem_insertByVar x t rest).mp hx with
      | inl hx => rw [hx]; exact Nat.le_of_lt (Nat.lt_of_not_le hgt)
      | inr hx => exact h.1 x hx

theorem LC.sortedLE_sortByVar (l : LC F) : LC.SortedLE (LC.sortByVar l) := by
  induction l with
  | nil => simp [LC.sortByVar, LC.SortedLE]
  | cons t rest ih => exact LC.sortedLE_insertByVar t _ ih

theorem insertByVar_of_lt (t : Var × F) (l : LC F) (h : ∀ u ∈ l, t.1 < u.1) :
    LC.insertByVar t l = t :: l := by
  cases l with
  | nil => rfl
  | cons u rest =>
    simp only [LC.insertByVar, Nat.le_of_lt (h u List.mem_cons_self), ↓reduceIte]

end Sorting

variable {F : Type} [PrimeField F]

/-- Post-`simplify` invariant: strictly increasing variable indices, no zero coefficient. -/
def LC.IsSimplified (lc : LC F) : Prop :=
  List.Pairwise (fun a b => a.1 < b.1) lc ∧ ∀ t ∈ lc, t.2 ≠ 0

/-- Push `(v, c)` in front of `rest` unless `c` is zero (`if !coeff.is_zero() { push }`). -/
def LC.pushNZ (v : Var) (c : F) (rest : LC F) : LC F :=
  if c = 0 then rest else (v, c) :: rest

/-- Inner loop of the two-cursor merge: `acc` accumulates the run of variable `v`. -/
def LC.mergeRun (v : Var) (acc : F) : LC F → LC F
  | [] => LC.pushNZ v acc []
  | (v', c) :: rest =>
    if v' = v then LC.mergeRun v (acc + c) rest
    else LC.pushNZ v acc (LC.mergeRun v' c rest)

/-- Merge adjacent duplicates of a sorted list, summing coefficients and dropping zeros. -/
def LC.mergeSorted : LC F → LC F
  | [] => []
  | (v, c) :: rest => LC.mergeRun v c rest

/-- `LinearCombination::simplify`. -/
def LC.simplify (lc : LC F) : LC F := LC.mergeSorted (LC.sortByVar lc)

/-- `Σ coeff` over the terms, in Rust's left-to-right accumulation order. -/
def LC.sumCoeffs (lc : LC F) : F := lc.foldl (fun acc t => acc + t.2) 0

/-- Slow path of `constant_value`: simplify, check every variable is `ONE`, sum. -/
def LC.constantValueSlow (lc : LC F) : Option F :=
  let s := LC.simplify lc
  if s.all (fun t => t.1 == Var.ONE) then some (LC.sumCoeffs s) else none

/-- `LinearCombination::constant_value`, including its two raw-term fast paths.
Note the fast path returns `none` on the raw single term `[(v, 0)]` with `v ≠ ONE`. -/
def LC.constantValue : LC F → Option F
  | [] => some 0
  | [(v, c)] => if v = Var.ONE then some c else none
  | t₁ :: t₂ :: rest => LC.constantValueSlow (t₁ :: t₂ :: rest)

/-- `LinearCombination::is_constant`. -/
def LC.isConstant (lc : LC F) : Bool := (LC.constantValue lc).isSome

/-- The `[(var, 1)]` with `var != ONE` test shared by both paths of `as_single_variable`. -/
def LC.singleVarOfTerms : LC F → Option Var
  | [(v, c)] => if v ≠ Var.ONE ∧ c = 1 then some v else none
  | _ => none

/-- `LinearCombination::as_single_variable` (raw single-term fast path, then simplify). -/
def LC.asSingleVar : LC F → Option Var
  | [t] => LC.singleVarOfTerms [t]
  | lc => LC.singleVarOfTerms (LC.simplify lc)

/-! ### `IsSimplified` -/

theorem isSimplified_nil : LC.IsSimplified ([] : LC F) :=
  ⟨List.Pairwise.nil, fun _ h => by cases h⟩

theorem isSimplified_cons_iff (v : Var) (c : F) (rest : LC F) :
    LC.IsSimplified ((v, c) :: rest) ↔
      c ≠ 0 ∧ (∀ t ∈ rest, v < t.1) ∧ LC.IsSimplified rest := by
  unfold LC.IsSimplified
  rw [List.pairwise_cons]
  constructor
  · rintro ⟨⟨hlt, hp⟩, hnz⟩
    exact ⟨hnz (v, c) List.mem_cons_self, hlt, hp, fun t ht => hnz t (List.mem_cons_of_mem _ ht)⟩
  · rintro ⟨hc, hlt, hp, hnz⟩
    refine ⟨⟨hlt, hp⟩, ?_⟩
    intro t ht
    cases List.mem_cons.mp ht with
    | inl h => rw [h]; exact hc
    | inr h => exact hnz t h

theorem isSimplified_cons_tail {t : Var × F} {rest : LC F}
    (h : LC.IsSimplified (t :: rest)) : LC.IsSimplified rest := by
  obtain ⟨v, c⟩ := t
  exact ((isSimplified_cons_iff v c rest).mp h).2.2

theorem isSimplified_coeff_ne_zero {lc : LC F} (h : LC.IsSimplified lc) {v : Var} {c : F}
    (hmem : (v, c) ∈ lc) : c ≠ 0 :=
  h.2 (v, c) hmem

/-- Every variable appears at most once in a simplified linear combination. -/
theorem isSimplified_nodup_vars {lc : LC F} (h : LC.IsSimplified lc) :
    (lc.map Prod.fst).Nodup :=
  List.pairwise_map.mpr (h.1.imp (fun hlt => Nat.ne_of_lt hlt))

/-- Functional form of `isSimplified_nodup_vars`: the coefficient of a variable is unique. -/
theorem isSimplified_coeff_unique {lc : LC F} (h : LC.IsSimplified lc) {v : Var} {c₁ c₂ : F}
    (h₁ : (v, c₁) ∈ lc) (h₂ : (v, c₂) ∈ lc) : c₁ = c₂ := by
  induction lc with
  | nil => cases h₁
  | cons t rest ih =>
    obtain ⟨v', c'⟩ := t
    obtain ⟨_, hlt, hrest⟩ := (isSimplified_cons_iff v' c' rest).mp h
    cases List.mem_cons.mp h₁ with
    | inl e₁ =>
      cases List.mem_cons.mp h₂ with
      | inl e₂ => cases e₁; cases e₂; rfl
      | inr m₂ => cases e₁; exact absurd (hlt _ m₂) (Nat.lt_irrefl _)
    | inr m₁ =>
      cases List.mem_cons.mp h₂ with
      | inl e₂ => cases e₂; exact absurd (hlt _ m₁) (Nat.lt_irrefl _)
      | inr m₂ => exact ih hrest m₁ m₂

/-! ### `pushNZ` -/

theorem evalLC_pushNZ (w : Witness F) (v : Var) (c : F) (rest : LC F) :
    evalLC w (LC.pushNZ v c rest) = c * w v + evalLC w rest := by
  unfold LC.pushNZ
  split
  · next h => rw [h]; grind
  · rfl

theorem mem_pushNZ {t : Var × F} {v : Var} {c : F} {rest : LC F}
    (h : t ∈ LC.pushNZ v c rest) : t = (v, c) ∨ t ∈ rest := by
  unfold LC.pushNZ at h
  split at h
  · exact Or.inr h
  · exact List.mem_cons.mp h

theorem isSimplified_pushNZ {v : Var} {c : F} {rest : LC F}
    (hrest : LC.IsSimplified rest) (hlt : ∀ t ∈ rest, v < t.1) :
    LC.IsSimplified (LC.pushNZ v c rest) := by
  unfold LC.pushNZ
  split
  · exact hrest
  · next hc => exact (isSimplified_cons_iff v c rest).mpr ⟨hc, hlt, hrest⟩

/-! ### Evaluation is preserved -/

theorem evalLC_insertByVar (w : Witness F) (t : Var × F) (l : LC F) :
    evalLC w (LC.insertByVar t l) = t.2 * w t.1 + evalLC w l := by
  obtain ⟨v, c⟩ := t
  induction l with
  | nil => rfl
  | cons u rest ih =>
    obtain ⟨v', c'⟩ := u
    unfold LC.insertByVar
    split
    · rfl
    · simp only [evalLC_cons, ih]
      grind

theorem evalLC_sortByVar (w : Witness F) (l : LC F) :
    evalLC w (LC.sortByVar l) = evalLC w l := by
  induction l with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    simp only [LC.sortByVar, evalLC_insertByVar, ih, evalLC_cons]

theorem evalLC_mergeRun (w : Witness F) (v : Var) (acc : F) (l : LC F) :
    evalLC w (LC.mergeRun v acc l) = acc * w v + evalLC w l := by
  induction l generalizing v acc with
  | nil => simp only [LC.mergeRun, evalLC_pushNZ]
  | cons t rest ih =>
    obtain ⟨v', c⟩ := t
    unfold LC.mergeRun
    split
    · next h => rw [ih, h, evalLC_cons]; grind
    · rw [evalLC_pushNZ, ih, evalLC_cons]

theorem evalLC_mergeSorted (w : Witness F) (l : LC F) :
    evalLC w (LC.mergeSorted l) = evalLC w l := by
  cases l with
  | nil => rfl
  | cons t rest =>
    obtain ⟨v, c⟩ := t
    exact evalLC_mergeRun w v c rest

/-- `simplify` preserves the value of the linear combination under every witness. -/
theorem evalLC_simplify (w : Witness F) (lc : LC F) :
    evalLC w (LC.simplify lc) = evalLC w lc := by
  unfold LC.simplify
  rw [evalLC_mergeSorted, evalLC_sortByVar]

/-! ### The output is canonical -/

theorem mergeRun_spec (v : Var) (acc : F) (l : LC F)
    (hge : ∀ t ∈ l, v ≤ t.1) (hs : LC.SortedLE l) :
    LC.IsSimplified (LC.mergeRun v acc l) ∧ ∀ t ∈ LC.mergeRun v acc l, v ≤ t.1 := by
  induction l generalizing v acc with
  | nil =>
    unfold LC.mergeRun
    refine ⟨isSimplified_pushNZ isSimplified_nil (fun _ h => by cases h), ?_⟩
    intro t ht
    cases mem_pushNZ ht with
    | inl h => rw [h]; exact Nat.le_refl _
    | inr h => cases h
  | cons u rest ih =>
    obtain ⟨v', c⟩ := u
    unfold LC.SortedLE at hs
    rw [List.pairwise_cons] at hs
    unfold LC.mergeRun
    split
    · next heq =>
      exact ih v (acc + c) (fun t ht => hge t (List.mem_cons_of_mem _ ht)) hs.2
    · next hne =>
      have hvv' : v < v' :=
        Nat.lt_of_le_of_ne (hge (v', c) List.mem_cons_self) (fun h => hne h.symm)
      obtain ⟨hsimp, hge'⟩ := ih v' c hs.1 hs.2
      refine ⟨isSimplified_pushNZ hsimp (fun t ht => Nat.lt_of_lt_of_le hvv' (hge' t ht)), ?_⟩
      intro t ht
      cases mem_pushNZ ht with
      | inl h => rw [h]; exact Nat.le_refl _
      | inr h => exact Nat.le_of_lt (Nat.lt_of_lt_of_le hvv' (hge' t h))

theorem mergeSorted_isSimplified (l : LC F) (hs : LC.SortedLE l) :
    LC.IsSimplified (LC.mergeSorted l) := by
  cases l with
  | nil => exact isSimplified_nil
  | cons t rest =>
    obtain ⟨v, c⟩ := t
    unfold LC.SortedLE at hs
    rw [List.pairwise_cons] at hs
    exact (mergeRun_spec v c rest hs.1 hs.2).1

/-- `simplify` establishes the canonical-form invariant. -/
theorem simplify_isSimplified (lc : LC F) : LC.IsSimplified (LC.simplify lc) :=
  mergeSorted_isSimplified _ (LC.sortedLE_sortByVar lc)

/-! ### `simplify` introduces no variables -/

theorem mergeRun_mentions (v : Var) (acc : F) (l : LC F) (u : Var)
    (h : LC.mentions (LC.mergeRun v acc l) u) : u = v ∨ LC.mentions l u := by
  induction l generalizing v acc with
  | nil =>
    obtain ⟨c, hc⟩ := h
    unfold LC.mergeRun at hc
    cases mem_pushNZ hc with
    | inl h => exact Or.inl (by cases h; rfl)
    | inr h => cases h
  | cons t rest ih =>
    obtain ⟨v', c'⟩ := t
    rw [LC.mentions_cons]
    unfold LC.mergeRun at h
    split at h
    · next heq =>
      cases ih v (acc + c') h with
      | inl h => exact Or.inl h
      | inr h => exact Or.inr (Or.inr h)
    · obtain ⟨c, hc⟩ := h
      cases mem_pushNZ hc with
      | inl h => exact Or.inl (by cases h; rfl)
      | inr h =>
        cases ih v' c' ⟨c, h⟩ with
        | inl h => exact Or.inr (Or.inl h.symm)
        | inr h => exact Or.inr (Or.inr h)

theorem mergeSorted_mentions (l : LC F) (u : Var)
    (h : LC.mentions (LC.mergeSorted l) u) : LC.mentions l u := by
  cases l with
  | nil => exact h
  | cons t rest =>
    obtain ⟨v, c⟩ := t
    rw [LC.mentions_cons]
    cases mergeRun_mentions v c rest u h with
    | inl h => exact Or.inl h.symm
    | inr h => exact Or.inr h

/-- Every variable of `simplify lc` already occurs in `lc`. -/
theorem simplify_mentions_subset (lc : LC F) (v : Var)
    (h : LC.mentions (LC.simplify lc) v) : LC.mentions lc v := by
  obtain ⟨c, hc⟩ := mergeSorted_mentions _ v h
  exact ⟨c, (LC.mem_sortByVar _ _).mp hc⟩

theorem evalLC_zero_of_simplify_nil {lc : LC F} (h : LC.simplify lc = []) (w : Witness F) :
    evalLC w lc = 0 := by
  rw [← evalLC_simplify, h]
  rfl

/-! ### `simplify` is the identity on canonical forms -/

theorem sortByVar_of_isSimplified {lc : LC F} (h : LC.IsSimplified lc) :
    LC.sortByVar lc = lc := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    obtain ⟨_, hlt, hrest⟩ := (isSimplified_cons_iff v c rest).mp h
    unfold LC.sortByVar
    rw [ih hrest]
    exact insertByVar_of_lt (v, c) rest hlt

theorem mergeRun_of_isSimplified (v : Var) (c : F) (rest : LC F)
    (h : LC.IsSimplified ((v, c) :: rest)) : LC.mergeRun v c rest = (v, c) :: rest := by
  induction rest generalizing v c with
  | nil =>
    obtain ⟨hc, _, _⟩ := (isSimplified_cons_iff v c []).mp h
    simp only [LC.mergeRun, LC.pushNZ, hc, ↓reduceIte]
  | cons u rest ih =>
    obtain ⟨v', c'⟩ := u
    obtain ⟨hc, hlt, hrest⟩ := (isSimplified_cons_iff v c _).mp h
    have hne : v' ≠ v := Nat.ne_of_gt (hlt (v', c') List.mem_cons_self)
    unfold LC.mergeRun
    simp only [hne, ↓reduceIte]
    rw [ih v' c' hrest]
    simp only [LC.pushNZ, hc, ↓reduceIte]

theorem simplify_of_isSimplified {lc : LC F} (h : LC.IsSimplified lc) : LC.simplify lc = lc := by
  unfold LC.simplify
  rw [sortByVar_of_isSimplified h]
  cases lc with
  | nil => rfl
  | cons t rest =>
    obtain ⟨v, c⟩ := t
    exact mergeRun_of_isSimplified v c rest h

theorem simplify_idempotent (lc : LC F) : LC.simplify (LC.simplify lc) = LC.simplify lc :=
  simplify_of_isSimplified (simplify_isSimplified lc)

/-! ### `constant_value` / `is_constant` -/

theorem sumCoeffs_foldl_eval (w : Witness F) (h1 : w Var.ONE = 1) (s : LC F) (acc : F)
    (hall : ∀ t ∈ s, t.1 = Var.ONE) :
    s.foldl (fun acc t => acc + t.2) acc = acc + evalLC w s := by
  induction s generalizing acc with
  | nil => simp only [List.foldl_nil, evalLC_nil]; grind
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    have hv : v = Var.ONE := hall (v, c) List.mem_cons_self
    rw [List.foldl_cons, ih _ (fun t ht => hall t (List.mem_cons_of_mem _ ht)), evalLC_cons,
      hv, h1]
    grind

theorem constantValueSlow_some_eval {lc : LC F} {k : F} {w : Witness F}
    (h : LC.constantValueSlow lc = some k) (h1 : w Var.ONE = 1) : evalLC w lc = k := by
  unfold LC.constantValueSlow at h
  simp only at h
  split at h
  · next hall =>
    have hall' : ∀ t ∈ LC.simplify lc, t.1 = Var.ONE := by
      intro t ht
      have := List.all_eq_true.mp hall t ht
      simpa using this
    have hk : LC.sumCoeffs (LC.simplify lc) = k := Option.some.inj h
    rw [← evalLC_simplify, ← hk]
    unfold LC.sumCoeffs
    rw [sumCoeffs_foldl_eval w h1 _ 0 hall']
    grind
  · cases h

/-- A linear combination with a constant value evaluates to that constant. -/
theorem constantValue_some_eval {lc : LC F} {k : F} {w : Witness F}
    (h : LC.constantValue lc = some k) (h1 : w Var.ONE = 1) : evalLC w lc = k := by
  match lc, h with
  | [], h =>
    have : (0 : F) = k := Option.some.inj h
    rw [← this]; rfl
  | [(v, c)], h =>
    have h : (if v = Var.ONE then some c else none) = some k := h
    split at h
    · next hv =>
      have : c = k := Option.some.inj h
      rw [evalLC_cons, evalLC_nil, hv, h1, this]
      grind
    · cases h
  | t₁ :: t₂ :: rest, h => exact constantValueSlow_some_eval h h1

/-- If the canonical form mentions a non-`ONE` wire, there is no constant value. -/
theorem constantValue_none_of_mentions_nonOne {lc : LC F} {v : Var}
    (hm : LC.mentions (LC.simplify lc) v) (hv : v ≠ Var.ONE) : LC.constantValue lc = none := by
  match lc, hm with
  | [], hm => exact absurd hm (LC.mentions_nil v)
  | [(v', c)], hm =>
    have hraw := simplify_mentions_subset _ v hm
    rw [LC.mentions_cons] at hraw
    cases hraw with
    | inl h =>
      have h' : v' = v := h
      subst h'
      simp only [LC.constantValue, hv, ↓reduceIte]
    | inr h => exact absurd h (LC.mentions_nil v)
  | t₁ :: t₂ :: rest, hm =>
    show LC.constantValueSlow (t₁ :: t₂ :: rest) = none
    unfold LC.constantValueSlow
    simp only
    split
    · next hall =>
      obtain ⟨c, hc⟩ := hm
      have := List.all_eq_true.mp hall (v, c) hc
      exact absurd (by simpa using this) hv
    · rfl

/-- On canonical forms `constant_value` is exactly "empty, or a single `ONE` term". -/
theorem constantValue_of_isSimplified {s : LC F} (hs : LC.IsSimplified s) (k : F) :
    LC.constantValue s = some k ↔ (s = [] ∧ k = 0) ∨ s = [(Var.ONE, k)] := by
  match s, hs with
  | [], _ =>
    unfold LC.constantValue
    constructor
    · intro h; exact Or.inl ⟨rfl, (Option.some.inj h).symm⟩
    · rintro (⟨_, h⟩ | h)
      · rw [h]
      · cases h
  | [(v, c)], _ =>
    show (if v = Var.ONE then some c else none) = some k ↔ _
    constructor
    · intro h
      split at h
      · next hv => cases h; rw [hv]; exact Or.inr rfl
      · cases h
    · rintro (⟨h, _⟩ | h)
      · cases h
      · cases h; simp only [↓reduceIte]
  | (v₁, c₁) :: (v₂, c₂) :: rest, hs =>
    have hlt : v₁ < v₂ :=
      ((isSimplified_cons_iff v₁ c₁ _).mp hs).2.1 (v₂, c₂) List.mem_cons_self
    have hmem : (v₂, c₂) ∈ LC.simplify ((v₁, c₁) :: (v₂, c₂) :: rest) := by
      rw [simplify_of_isSimplified hs]
      exact List.mem_cons_of_mem _ List.mem_cons_self
    have hnone := constantValue_none_of_mentions_nonOne (v := v₂) ⟨c₂, hmem⟩
      (Nat.ne_of_gt (Nat.lt_of_le_of_lt (Nat.zero_le v₁) hlt))
    rw [hnone]
    constructor
    · intro h; cases h
    · rintro (⟨h, _⟩ | h) <;> cases h

/-- Characterization of `constant_value` in terms of the canonical form. -/
theorem constantValue_simplify_iff (lc : LC F) (k : F) :
    LC.constantValue (LC.simplify lc) = some k ↔
      (LC.simplify lc = [] ∧ k = 0) ∨ LC.simplify lc = [(Var.ONE, k)] :=
  constantValue_of_isSimplified (simplify_isSimplified lc) k

theorem isConstant_iff (lc : LC F) : LC.isConstant lc = true ↔ ∃ k, LC.constantValue lc = some k := by
  unfold LC.isConstant
  exact Option.isSome_iff_exists

/-! ### `as_single_variable` -/

theorem singleVarOfTerms_eq_some_iff (s : LC F) (v : Var) :
    LC.singleVarOfTerms s = some v ↔ s = [(v, 1)] ∧ v ≠ Var.ONE := by
  unfold LC.singleVarOfTerms
  split
  · next v' c =>
    constructor
    · intro h
      split at h
      · next hc => cases h; rw [hc.2]; exact ⟨rfl, hc.1⟩
      · cases h
    · rintro ⟨h, hv⟩
      cases h
      simp [hv]
  · next hne =>
    constructor
    · intro h; cases h
    · rintro ⟨h, _⟩
      exact absurd h (hne v 1)

theorem simplify_singleton (v : Var) (c : F) :
    LC.simplify [(v, c)] = if c = 0 then [] else [(v, c)] := rfl

/-- `as_single_variable` returns `v` exactly when the canonical form is `1 * v`, `v ≠ ONE`. -/
theorem asSingleVar_eq_some_iff (lc : LC F) (v : Var) :
    LC.asSingleVar lc = some v ↔ LC.simplify lc = [(v, 1)] ∧ v ≠ Var.ONE := by
  unfold LC.asSingleVar
  split
  · next t =>
    obtain ⟨v', c⟩ := t
    rw [singleVarOfTerms_eq_some_iff, simplify_singleton]
    constructor
    · rintro ⟨h, hv⟩
      cases h
      refine ⟨?_, hv⟩
      split
      · next h0 => exact absurd h0 PrimeField.one_ne_zero
      · rfl
    · rintro ⟨h, hv⟩
      split at h
      · cases h
      · exact ⟨h, hv⟩
  · exact singleVarOfTerms_eq_some_iff _ v

/-- A linear combination recognized as the single variable `v` evaluates to `w v`. -/
theorem asSingleVar_some_eval {lc : LC F} {v : Var} (h : LC.asSingleVar lc = some v) :
    v ≠ Var.ONE ∧ ∀ w : Witness F, evalLC w lc = w v := by
  obtain ⟨hs, hv⟩ := (asSingleVar_eq_some_iff lc v).mp h
  refine ⟨hv, fun w => ?_⟩
  rw [← evalLC_simplify, hs, evalLC_cons, evalLC_nil]
  grind

end Achronyme.R1CS
