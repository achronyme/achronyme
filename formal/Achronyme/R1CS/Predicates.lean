import Achronyme.R1CS.Simplify

/-
  Phase 1A.2a — optimizer predicates.

  Models `is_linear` / `is_trivially_satisfied` from
  `constraints/src/r1cs_optimize/predicates.rs` and `linear_constraint_combined`,
  `combine_linear_parts`, `combine_sorted_linear_parts`, `combine_linear_parts_slow`
  and `terms_are_simplified` from `constraints/src/r1cs_optimize/linear_combine.rs`.
-/

namespace Achronyme.R1CS

open Achronyme.Field

variable {F : Type} [PrimeField F]

/-! ### `is_linear` -/

/-- The `0 * B = C` tail shared by both arms: `C` simplified, if it is non-empty. -/
def zeroProductC (c : LC F) : Option (LC F) :=
  let cs := LC.simplify c
  if cs.isEmpty then none else some cs

/-- `is_linear`: rewrite `A * B = C` as `k * other = c` when one factor is a scalar
(with the zero-product case encoded as `1 * 0 = C`). -/
def isLinear (con : Constraint F) : Option (F × LC F × LC F) :=
  match LC.constantValue (LC.simplify con.a) with
  | some k =>
    if k ≠ 0 then some (k, LC.simplify con.b, LC.simplify con.c)
    else (zeroProductC con.c).map (fun cs => (1, LC.zero, cs))
  | none =>
    match LC.constantValue (LC.simplify con.b) with
    | some k =>
      if k ≠ 0 then some (k, LC.simplify con.a, LC.simplify con.c)
      else (zeroProductC con.c).map (fun cs => (1, LC.zero, cs))
    | none => none

/-! ### `combine_linear_parts` -/

/-- `SORTED_COMBINE_MIN_TERMS`. -/
def sortedCombineMinTerms : Nat := 8

/-- `prev.is_some_and(|idx| var.index() <= idx)`. -/
def prevBlocks (prev : Option Var) (v : Var) : Bool :=
  match prev with
  | some i => decide (v ≤ i)
  | none => false

/-- Loop of `terms_are_simplified`; `prev` is the previously seen variable index. -/
def LC.termsAreSimplifiedFrom : Option Var → LC F → Bool
  | _, [] => true
  | prev, (v, c) :: rest =>
    if c = 0 ∨ prevBlocks prev v = true then false
    else LC.termsAreSimplifiedFrom (some v) rest

/-- `terms_are_simplified`. -/
def LC.termsAreSimplified (lc : LC F) : Bool := LC.termsAreSimplifiedFrom none lc

/-- Trailing loop over the remaining `other` terms: scale by `s`, drop zeros. -/
def LC.scaleNZ (s : F) : LC F → LC F
  | [] => []
  | (v, c) :: rest => LC.pushNZ v (c * s) (LC.scaleNZ s rest)

/-- Two-cursor merge of `combine_sorted_linear_parts` (`negK = -k`). -/
def combineSortedGo (negK : F) : LC F → LC F → LC F
  | [], os => LC.scaleNZ negK os
  | (cv, cc) :: cs, [] => (cv, cc) :: cs
  | (cv, cc) :: cs, (ov, oc) :: os =>
    if cv < ov then (cv, cc) :: combineSortedGo negK cs ((ov, oc) :: os)
    else if ov < cv then LC.pushNZ ov (oc * negK) (combineSortedGo negK ((cv, cc) :: cs) os)
    else LC.pushNZ cv (cc + oc * negK) (combineSortedGo negK cs os)
termination_by c o => c.length + o.length

/-- `combine_sorted_linear_parts`: `c - k * other` over two canonical term lists. -/
def combineSortedLinearParts (other c : LC F) (k : F) : LC F := combineSortedGo (-k) c other

/-- `combine_linear_parts_slow`: push `c`, push `other * (-k)`, simplify. -/
def combineLinearPartsSlow (other c : LC F) (k : F) : LC F :=
  LC.simplify (LC.add c (LC.scale other (-k)))

/-- `combine_linear_parts`: sorted fast path when both inputs are canonical and large. -/
def combineLinearParts (other c : LC F) (k : F) : LC F :=
  if sortedCombineMinTerms ≤ c.length + other.length
      ∧ LC.termsAreSimplified c = true ∧ LC.termsAreSimplified other = true then
    combineSortedLinearParts other c k
  else combineLinearPartsSlow other c k

/-- `linear_constraint_combined`: the single LC that must vanish, for a linear constraint. -/
def linearCombined (con : Constraint F) : Option (LC F) :=
  match LC.constantValue con.a with
  | some k => if k ≠ 0 then some (combineLinearParts con.b con.c k) else zeroProductC con.c
  | none =>
    match LC.constantValue con.b with
    | some k => if k ≠ 0 then some (combineLinearParts con.a con.c k) else zeroProductC con.c
    | none => none

/-! ### `is_trivially_satisfied` -/

/-- Third branch: `kLC` is the nonzero constant `k` and `c - other * k` simplifies to `0`. -/
def linearTautology (kLC other c : LC F) : Bool :=
  match LC.constantValue kLC with
  | some k => decide (k ≠ 0) && (LC.simplify (LC.sub c (LC.scale other k))).isEmpty
  | none => false

/-- `is_trivially_satisfied`. -/
def isTriviallySatisfied (con : Constraint F) : Bool :=
  let a := LC.simplify con.a
  let b := LC.simplify con.b
  let c := LC.simplify con.c
  if (a.isEmpty || b.isEmpty) && c.isEmpty then true
  else
    match LC.constantValue a, LC.constantValue b, LC.constantValue c with
    | some ka, some kb, some kc => decide (ka * kb = kc)
    | _, _, _ => linearTautology a b c || linearTautology b a c

theorem evalLC_scaleNZ (w : Witness F) (s : F) (l : LC F) :
    evalLC w (LC.scaleNZ s l) = evalLC w l * s := by
  induction l with
  | nil => simp only [LC.scaleNZ, evalLC_nil]; grind
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    simp only [LC.scaleNZ, evalLC_pushNZ, ih, evalLC_cons]
    grind

theorem evalLC_combineSortedGo (w : Witness F) (negK : F) (c o : LC F) :
    evalLC w (combineSortedGo negK c o) = evalLC w c + negK * evalLC w o := by
  fun_induction combineSortedGo negK c o
  all_goals (try simp only [evalLC_cons, evalLC_nil, evalLC_pushNZ, evalLC_scaleNZ, *])
  all_goals grind

/-! ### Variable-occurrence helpers -/

theorem pushNZ_mentions {v : Var} {c : F} {rest : LC F} {u : Var}
    (h : LC.mentions (LC.pushNZ v c rest) u) : v = u ∨ LC.mentions rest u := by
  obtain ⟨c', hc'⟩ := h
  cases mem_pushNZ hc' with
  | inl e => exact Or.inl (by cases e; rfl)
  | inr m => exact Or.inr ⟨c', m⟩

theorem scaleNZ_mentions {s : F} {l : LC F} {u : Var}
    (h : LC.mentions (LC.scaleNZ s l) u) : LC.mentions l u := by
  induction l with
  | nil => exact h
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    rw [LC.mentions_cons]
    cases pushNZ_mentions h with
    | inl e => exact Or.inl e
    | inr m => exact Or.inr (ih m)

theorem isSimplified_head_lt {v : Var} {c : F} {rest : LC F} {u : Var}
    (h : LC.IsSimplified ((v, c) :: rest)) (hm : LC.mentions rest u) : v < u := by
  obtain ⟨c', hc'⟩ := hm
  exact ((isSimplified_cons_iff v c rest).mp h).2.1 (u, c') hc'

theorem isSimplified_head_le {v : Var} {c : F} {rest : LC F} {u : Var}
    (h : LC.IsSimplified ((v, c) :: rest)) (hm : LC.mentions ((v, c) :: rest) u) : v ≤ u := by
  cases (LC.mentions_cons _ _ _).mp hm with
  | inl e => exact Nat.le_of_eq e
  | inr m => exact Nat.le_of_lt (isSimplified_head_lt h m)

theorem scaleNZ_isSimplified (s : F) {l : LC F} (h : LC.IsSimplified l) :
    LC.IsSimplified (LC.scaleNZ s l) := by
  induction l with
  | nil => exact isSimplified_nil
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    refine isSimplified_pushNZ (ih (isSimplified_cons_tail h)) ?_
    intro t ht
    exact isSimplified_head_lt h (scaleNZ_mentions ⟨t.2, ht⟩)

theorem combineSortedGo_mentions (negK : F) (c o : LC F) (u : Var) :
    LC.mentions (combineSortedGo negK c o) u → LC.mentions c u ∨ LC.mentions o u := by
  fun_induction combineSortedGo negK c o
  case case1 os => exact fun h => Or.inr (scaleNZ_mentions h)
  case case2 cv cc cs => exact fun h => Or.inl h
  case case3 cv cc cs ov oc os hlt ih =>
    intro h
    simp only [LC.mentions_cons] at h ih ⊢
    grind
  case case4 cv cc cs ov oc os hnlt hlt ih =>
    intro h
    have h := pushNZ_mentions h
    simp only [LC.mentions_cons] at h ih ⊢
    grind
  case case5 cv cc cs ov oc os hnlt hnlt' ih =>
    intro h
    have h := pushNZ_mentions h
    simp only [LC.mentions_cons] at h ih ⊢
    grind

theorem combineSortedGo_isSimplified (negK : F) (c o : LC F) :
    LC.IsSimplified c → LC.IsSimplified o → LC.IsSimplified (combineSortedGo negK c o) := by
  fun_induction combineSortedGo negK c o
  case case1 os => exact fun _ ho => scaleNZ_isSimplified negK ho
  case case2 cv cc cs => exact fun hc _ => hc
  case case3 cv cc cs ov oc os hlt ih =>
    intro hc ho
    refine (isSimplified_cons_iff cv cc _).mpr
      ⟨((isSimplified_cons_iff cv cc cs).mp hc).1, ?_, ih (isSimplified_cons_tail hc) ho⟩
    intro t ht
    cases combineSortedGo_mentions negK _ _ t.1 ⟨t.2, ht⟩ with
    | inl m => exact isSimplified_head_lt hc m
    | inr m => exact Nat.lt_of_lt_of_le hlt (isSimplified_head_le ho m)
  case case4 cv cc cs ov oc os hnlt hlt ih =>
    intro hc ho
    refine isSimplified_pushNZ (ih hc (isSimplified_cons_tail ho)) ?_
    intro t ht
    cases combineSortedGo_mentions negK _ _ t.1 ⟨t.2, ht⟩ with
    | inl m => exact Nat.lt_of_lt_of_le hlt (isSimplified_head_le hc m)
    | inr m => exact isSimplified_head_lt ho m
  case case5 cv cc cs ov oc os hnlt hnlt' ih =>
    intro hc ho
    have heq : cv = ov := Nat.le_antisymm (Nat.le_of_not_lt hnlt') (Nat.le_of_not_lt hnlt)
    refine isSimplified_pushNZ (ih (isSimplified_cons_tail hc) (isSimplified_cons_tail ho)) ?_
    intro t ht
    cases combineSortedGo_mentions negK _ _ t.1 ⟨t.2, ht⟩ with
    | inl m => exact isSimplified_head_lt hc m
    | inr m => rw [heq]; exact isSimplified_head_lt ho m

/-! ### `combine_sorted_linear_parts` / `combine_linear_parts` -/

/-- The sorted merge computes `c - k * other` (no ordering hypothesis needed). -/
theorem combineSortedLinearParts_eval (w : Witness F) (other c : LC F) (k : F) :
    evalLC w (combineSortedLinearParts other c k) = evalLC w c - k * evalLC w other := by
  unfold combineSortedLinearParts
  rw [evalLC_combineSortedGo]
  grind

/-- The sorted merge preserves the canonical form. -/
theorem combineSortedLinearParts_isSimplified {other c : LC F} (k : F)
    (ho : LC.IsSimplified other) (hc : LC.IsSimplified c) :
    LC.IsSimplified (combineSortedLinearParts other c k) :=
  combineSortedGo_isSimplified (-k) c other hc ho

theorem combineSortedLinearParts_mentions {other c : LC F} {k : F} {u : Var}
    (h : LC.mentions (combineSortedLinearParts other c k) u) :
    LC.mentions c u ∨ LC.mentions other u :=
  combineSortedGo_mentions (-k) c other u h

theorem scale_neg_eq (l : LC F) (k : F) : LC.scale l (-k) = LC.neg (LC.scale l k) := by
  induction l with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    simp only [LC.scale, LC.neg, List.map_cons] at ih ⊢
    rw [ih, PrimeField.mul_neg]

/-- The Rust slow path (`c ++ other * (-k)`, simplified) is `simplify (c - other * k)`. -/
theorem combineLinearPartsSlow_eq (other c : LC F) (k : F) :
    combineLinearPartsSlow other c k = LC.simplify (LC.sub c (LC.scale other k)) := by
  unfold combineLinearPartsSlow LC.add LC.sub
  rw [scale_neg_eq]

theorem combineLinearPartsSlow_eval (w : Witness F) (other c : LC F) (k : F) :
    evalLC w (combineLinearPartsSlow other c k) = evalLC w c - k * evalLC w other := by
  unfold combineLinearPartsSlow
  rw [evalLC_simplify, evalLC_add, evalLC_scale]
  grind

theorem combineLinearPartsSlow_isSimplified (other c : LC F) (k : F) :
    LC.IsSimplified (combineLinearPartsSlow other c k) :=
  simplify_isSimplified _

theorem termsAreSimplifiedFrom_sound (prev : Option Var) (l : LC F)
    (h : LC.termsAreSimplifiedFrom prev l = true) :
    LC.IsSimplified l ∧ ∀ i, prev = some i → ∀ t ∈ l, i < t.1 := by
  induction l generalizing prev with
  | nil => exact ⟨isSimplified_nil, fun _ _ _ ht => by cases ht⟩
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    unfold LC.termsAreSimplifiedFrom at h
    split at h
    · cases h
    · next hcond =>
      obtain ⟨hsimp, hb⟩ := ih (some v) h
      refine ⟨(isSimplified_cons_iff v c rest).mpr
        ⟨fun hc => hcond (Or.inl hc), hb v rfl, hsimp⟩, ?_⟩
      intro i hi t ht
      have hiv : i < v := by
        apply Nat.lt_of_not_le
        intro hle
        apply hcond
        refine Or.inr ?_
        rw [hi]
        exact decide_eq_true hle
      cases List.mem_cons.mp ht with
      | inl e => rw [e]; exact hiv
      | inr m => exact Nat.lt_trans hiv (hb v rfl t m)

/-- `terms_are_simplified` only accepts canonical term lists. -/
theorem termsAreSimplified_sound {l : LC F} (h : LC.termsAreSimplified l = true) :
    LC.IsSimplified l :=
  (termsAreSimplifiedFrom_sound none l h).1

theorem combineLinearParts_eval (w : Witness F) (other c : LC F) (k : F) :
    evalLC w (combineLinearParts other c k) = evalLC w c - k * evalLC w other := by
  unfold combineLinearParts
  split
  · exact combineSortedLinearParts_eval w other c k
  · exact combineLinearPartsSlow_eval w other c k

theorem combineLinearParts_isSimplified (other c : LC F) (k : F) :
    LC.IsSimplified (combineLinearParts other c k) := by
  unfold combineLinearParts
  split
  · next h =>
    exact combineSortedLinearParts_isSimplified k (termsAreSimplified_sound h.2.2)
      (termsAreSimplified_sound h.2.1)
  · exact combineLinearPartsSlow_isSimplified other c k

/-! ### Soundness of `is_linear` -/

theorem zeroProductC_some {c cs : LC F} (h : zeroProductC c = some cs) : cs = LC.simplify c := by
  unfold zeroProductC at h
  simp only at h
  split at h
  · cases h
  · exact (Option.some.inj h).symm

/-- `is_linear` returns an equation `k * other = c_lc` equivalent to the constraint. -/
theorem isLinear_sound {con : Constraint F} {k : F} {other c_lc : LC F} {w : Witness F}
    (h : isLinear con = some (k, other, c_lc)) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w con ↔ k * evalLC w other = evalLC w c_lc := by
  unfold SatisfiesConstraint
  unfold isLinear at h
  split at h
  · next k' ha =>
    have ea : evalLC w con.a = k' := by
      rw [← evalLC_simplify]; exact constantValue_some_eval ha h1
    split at h
    · cases h
      rw [evalLC_simplify, evalLC_simplify, ea]
    · next hk =>
      have hk0 : k' = 0 := Decidable.not_not.mp hk
      obtain ⟨cs, hcs, hx⟩ := Option.map_eq_some_iff.mp h
      cases hx
      rw [zeroProductC_some hcs, evalLC_simplify, ea, hk0, evalLC_zero]
      constructor <;> intro h' <;> grind
  · split at h
    · next k' hb =>
      have eb : evalLC w con.b = k' := by
        rw [← evalLC_simplify]; exact constantValue_some_eval hb h1
      split at h
      · cases h
        rw [evalLC_simplify, evalLC_simplify, eb, PrimeField.mul_comm]
      · next hk =>
        have hk0 : k' = 0 := Decidable.not_not.mp hk
        obtain ⟨cs, hcs, hx⟩ := Option.map_eq_some_iff.mp h
        cases hx
        rw [zeroProductC_some hcs, evalLC_simplify, eb, hk0, evalLC_zero]
        constructor <;> intro h' <;> grind
    · cases h

/-! ### Soundness of `linear_constraint_combined` -/

/-- A linear constraint holds iff its combined linear combination vanishes. -/
theorem linearCombined_sound {con : Constraint F} {comb : LC F} {w : Witness F}
    (h : linearCombined con = some comb) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w con ↔ evalLC w comb = 0 := by
  unfold SatisfiesConstraint
  unfold linearCombined at h
  split at h
  · next k' ha =>
    have ea : evalLC w con.a = k' := constantValue_some_eval ha h1
    split at h
    · cases h
      rw [combineLinearParts_eval, ea]
      constructor <;> intro h' <;> grind
    · next hk =>
      have hk0 : k' = 0 := Decidable.not_not.mp hk
      rw [zeroProductC_some h, evalLC_simplify, ea, hk0]
      constructor <;> intro h' <;> grind
  · split at h
    · next k' hb =>
      have eb : evalLC w con.b = k' := constantValue_some_eval hb h1
      split at h
      · cases h
        rw [combineLinearParts_eval, eb]
        constructor <;> intro h' <;> grind
      · next hk =>
        have hk0 : k' = 0 := Decidable.not_not.mp hk
        rw [zeroProductC_some h, evalLC_simplify, eb, hk0]
        constructor <;> intro h' <;> grind
    · cases h

/-- The combined linear combination is always in canonical form. -/
theorem linearCombined_isSimplified {con : Constraint F} {comb : LC F}
    (h : linearCombined con = some comb) : LC.IsSimplified comb := by
  unfold linearCombined at h
  split at h
  · split at h
    · cases h; exact combineLinearParts_isSimplified _ _ _
    · rw [zeroProductC_some h]; exact simplify_isSimplified _
  · split at h
    · split at h
      · cases h; exact combineLinearParts_isSimplified _ _ _
      · rw [zeroProductC_some h]; exact simplify_isSimplified _
    · cases h

/-- When the zero-product arm fires, the result is non-empty (as Rust guarantees). -/
theorem zeroProductC_ne_nil {c cs : LC F} (h : zeroProductC c = some cs) : cs ≠ [] := by
  unfold zeroProductC at h
  simp only at h
  split at h
  · cases h
  · next hne =>
    cases h
    intro hnil
    exact hne (by rw [hnil]; rfl)

/-! ### Soundness of `is_trivially_satisfied` -/

theorem linearTautology_sound {kLC other c : LC F} {w : Witness F}
    (h : linearTautology kLC other c = true) (h1 : w Var.ONE = 1) :
    evalLC w kLC * evalLC w other = evalLC w c := by
  unfold linearTautology at h
  split at h
  · next k hk =>
    have ek : evalLC w kLC = k := constantValue_some_eval hk h1
    have hnil := List.isEmpty_iff.mp (Bool.and_eq_true_iff.mp h).2
    have hz := evalLC_zero_of_simplify_nil hnil w
    rw [evalLC_sub, evalLC_scale] at hz
    rw [ek]
    grind
  · cases h

/-- A constraint flagged as trivially satisfied holds under every witness with `w ONE = 1`. -/
theorem isTriviallySatisfied_sound {con : Constraint F} {w : Witness F}
    (h : isTriviallySatisfied con = true) (h1 : w Var.ONE = 1) : SatisfiesConstraint w con := by
  unfold SatisfiesConstraint
  rw [← evalLC_simplify w con.a, ← evalLC_simplify w con.b, ← evalLC_simplify w con.c]
  unfold isTriviallySatisfied at h
  simp only at h
  split at h
  · next hz =>
    obtain ⟨hab, hc⟩ := Bool.and_eq_true_iff.mp hz
    rw [List.isEmpty_iff.mp hc]
    cases Bool.or_eq_true_iff.mp hab with
    | inl ha => rw [List.isEmpty_iff.mp ha, evalLC_nil]; grind
    | inr hb => rw [List.isEmpty_iff.mp hb, evalLC_nil]; grind
  · split at h
    · next ka kb kc ha hb hc =>
      rw [constantValue_some_eval ha h1, constantValue_some_eval hb h1,
        constantValue_some_eval hc h1]
      exact of_decide_eq_true h
    · cases Bool.or_eq_true_iff.mp h with
      | inl ht => exact linearTautology_sound ht h1
      | inr ht => rw [PrimeField.mul_comm]; exact linearTautology_sound ht h1

end Achronyme.R1CS
