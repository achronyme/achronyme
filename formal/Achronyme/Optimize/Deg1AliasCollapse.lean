import Achronyme.Optimize.MulAssertEqCollapse

/-
  Phase 3 (pre-work) — strictly degree-1, zero-fill-in streaming alias collapse.

  Specializes `IncrementalCollapse` (`Incremental.lean`) to a pivot selector that only fires
  on the alias shapes `x = 0`, `x = c`, `x = y`, `x = -y`, and proves

  * the selector meets `PickPivotSpec`, so the generic collapse theorems apply verbatim;
  * every recorded replacement is `IsDeg1Rhs` (at most one term), and substituting such a
    replacement never increases the term count of a canonical linear combination
    (`deg1_no_fill_in_lc`): fill-in is exactly zero;
  * tracked `Input(Witness)` wires are never eliminated once they are barred, neither by the
    streaming collapse nor by the `Mul` + `AssertEq` peephole, so every externally bound
    value survives the optimization (the general form of Round 3 Bug #3 in
    `Lysis/Counterexamples.lean`).

  Modelling notes.
  * The homogeneous row handed to the selector is canonical (`LC.simplify`), hence sorted by
    wire index with the constant wire first. The alias shapes are therefore exactly
    `[(v, c)]`, `[(ONE, k), (v, c)]` and `[(u, a), (v, b)]` with `a = b` or `a = -b`.
  * `IncrementalCollapse::new` followed by `protect` calls is modelled by an arbitrary
    initial barred set containing the constant wire and the public inputs
    (`CollapseState.initBarred`); `deg1CollapseFoldAll` is the instance without extra
    protection.
  * The total coefficient of a wire in a (possibly non-canonical) linear combination is its
    evaluation on the indicator witness of that wire (`lcCoeff`); `LC.simplify` keeps exactly
    the wires whose total coefficient is nonzero (`mentions_simplify_iff`).
-/

namespace Achronyme.Optimize

open Achronyme.Field Achronyme.R1CS

section Structural

variable {F : Type}

/-- The externally supplied values of the tracked `Input(Witness)` wires are the ones the
witness carries. -/
def WitnessMatchesInputs (isTrackedWitness : Var → Bool) (inputs : Var → F)
    (w : Witness F) : Prop :=
  ∀ v, isTrackedWitness v = true → w v = inputs v

/-- Two witnesses agree on every tracked `Input(Witness)` wire. -/
def TrackedAgreement (isTrackedWitness : Var → Bool) (w₁ w₂ : Witness F) : Prop :=
  ∀ v, isTrackedWitness v = true → w₁ v = w₂ v

theorem TrackedAgreement.refl (isTrackedWitness : Var → Bool) (w : Witness F) :
    TrackedAgreement isTrackedWitness w w :=
  fun _ _ => rfl

theorem TrackedAgreement.symm {isTrackedWitness : Var → Bool} {w₁ w₂ : Witness F}
    (h : TrackedAgreement isTrackedWitness w₁ w₂) : TrackedAgreement isTrackedWitness w₂ w₁ :=
  fun v hv => (h v hv).symm

/-- Bindings of tracked inputs are transported along tracked agreement. -/
theorem WitnessMatchesInputs.of_agreement {isTrackedWitness : Var → Bool} {inputs : Var → F}
    {w₁ w₂ : Witness F} (h : WitnessMatchesInputs isTrackedWitness inputs w₁)
    (ha : TrackedAgreement isTrackedWitness w₁ w₂) :
    WitnessMatchesInputs isTrackedWitness inputs w₂ :=
  fun v hv => (ha v hv).symm.trans (h v hv)

/-- `IncrementalCollapse::new` followed by `protect` calls: an arbitrary initial barred set. -/
def CollapseState.initBarred (barred : Var → Bool) : CollapseState F :=
  { subs := [], barred := barred, survivors := [] }

/-- A map between lists without repetition that is injective on the source bounds its
length. -/
theorem length_le_of_injOn (f : Var → Var) :
    ∀ (l₁ l₂ : List Var), l₁.Nodup → (∀ x ∈ l₁, ∀ y ∈ l₁, f x = f y → x = y) →
      (∀ x ∈ l₁, f x ∈ l₂) → l₁.length ≤ l₂.length
  | [], _, _, _, _ => Nat.zero_le _
  | a :: t, l₂, hnd, hinj, hmem => by
    obtain ⟨ha, hnt⟩ := List.nodup_cons.mp hnd
    have hfa : f a ∈ l₂ := hmem a List.mem_cons_self
    have hpos := List.length_pos_of_mem hfa
    have ih := length_le_of_injOn f t (l₂.erase (f a)) hnt
      (fun x hx y hy => hinj x (List.mem_cons_of_mem _ hx) y (List.mem_cons_of_mem _ hy))
      (fun x hx => by
        have hne : f x ≠ f a := by
          intro e
          have hxa := hinj x (List.mem_cons_of_mem _ hx) a List.mem_cons_self e
          rw [hxa] at hx
          exact ha hx
        exact (List.mem_erase_of_ne hne).mpr (hmem x (List.mem_cons_of_mem _ hx)))
    rw [List.length_erase_of_mem hfa] at ih
    simp only [List.length_cons]
    omega

theorem mem_map_fst_iff (lc : LC F) (x : Var) :
    x ∈ lc.map Prod.fst ↔ LC.mentions lc x := by
  constructor
  · intro h
    obtain ⟨⟨u, c⟩, hm, rfl⟩ := List.mem_map.mp h
    exact ⟨c, hm⟩
  · rintro ⟨c, hc⟩
    exact List.mem_map.mpr ⟨(x, c), hc, rfl⟩

/-- A linear combination with at most one term mentions at most one wire. -/
theorem mentions_unique_of_length_le_one {repl : LC F} (h : repl.length ≤ 1) {x y : Var}
    (hx : LC.mentions repl x) (hy : LC.mentions repl y) : x = y := by
  match repl, h, hx, hy with
  | [], _, hx, _ => exact absurd hx (LC.mentions_nil x)
  | [(u, c)], _, hx, hy => exact (mentions_singleton hx).symm.trans (mentions_singleton hy)
  | _ :: _ :: _, h, _, _ =>
    simp only [List.length_cons] at h
    omega

end Structural

variable {F : Type} [PrimeField F]

/-! ### The degree-1 pivot selector -/

/-- Pivot candidates of a canonical homogeneous row, highest wire first. Only the alias
shapes qualify: `c·v = 0`, `k + c·v = 0`, and `a·u + b·v = 0` with `a = ±b`. -/
def deg1Candidates : LC F → List (Var × F)
  | [(v, c)] => [(v, c)]
  | [(u, a), (v, b)] =>
    if u = Var.ONE then [(v, b)]
    else if a = b ∨ a = -b then [(v, b), (u, a)]
    else []
  | _ => []

/-- Degree-1 unbarred selector: the first candidate that is neither the constant wire nor
barred. Same signature as `pickHighestUnbarred`. -/
def pickDeg1Unbarred (barred : Var → Bool) (lc : LC F) : Option (Var × F) :=
  (deg1Candidates lc).find? (fun t => decide (t.1 ≠ Var.ONE) && !barred t.1)

theorem deg1Candidates_pair (u v : Var) (a b : F) :
    deg1Candidates [(u, a), (v, b)] =
      if u = Var.ONE then [(v, b)]
      else if a = b ∨ a = -b then [(v, b), (u, a)]
      else [] := rfl

/-- Every candidate is a term of the row. -/
theorem deg1Candidates_subset : ∀ (lc : LC F) (t : Var × F), t ∈ deg1Candidates lc → t ∈ lc
  | [], _, ht => absurd ht List.not_mem_nil
  | [(_, _)], _, ht => ht
  | [(u, a), (v, b)], t, ht => by
    rw [deg1Candidates_pair] at ht
    split at ht
    · rw [List.mem_singleton.mp ht]
      exact List.mem_cons_of_mem _ List.mem_cons_self
    · split at ht
      · rcases List.mem_cons.mp ht with e | e
        · rw [e]
          exact List.mem_cons_of_mem _ List.mem_cons_self
        · rw [List.mem_singleton.mp e]
          exact List.mem_cons_self
      · exact absurd ht List.not_mem_nil
  | (_, _) :: (_, _) :: _ :: _, _, ht => absurd ht List.not_mem_nil

theorem pickDeg1Unbarred_props {barred : Var → Bool} {lc : LC F} {v : Var} {coeff : F}
    (h : pickDeg1Unbarred barred lc = some (v, coeff)) :
    (v, coeff) ∈ deg1Candidates lc ∧ v ≠ Var.ONE ∧ barred v = false := by
  unfold pickDeg1Unbarred at h
  have hm := List.mem_of_find?_eq_some h
  have hp := List.find?_some h
  cases hb : barred v with
  | true => simp [hb] at hp
  | false => exact ⟨hm, by simpa [hb] using hp, rfl⟩

/-- The degree-1 selector meets the contract of `IncrementalCollapse`. -/
theorem pickDeg1Unbarred_spec : PickPivotSpec (pickDeg1Unbarred (F := F)) := by
  intro barred lc v coeff h
  obtain ⟨hm, _, hb⟩ := pickDeg1Unbarred_props h
  exact ⟨deg1Candidates_subset lc _ hm, hb⟩

/-- The degree-1 selector never picks the constant wire. -/
theorem pickDeg1Unbarred_ne_one {barred : Var → Bool} {lc : LC F} {v : Var} {coeff : F}
    (h : pickDeg1Unbarred barred lc = some (v, coeff)) : v ≠ Var.ONE :=
  (pickDeg1Unbarred_props h).2.1

/-! ### The solved replacement is strictly degree-1 -/

theorem mul_inv_neg_self {b : F} (hb : b ≠ 0) : b * (-b)⁻¹ = -1 := by
  rw [PrimeField.inv_neg, PrimeField.mul_neg, PrimeField.mul_inv_cancel b hb]

theorem neg_mul_inv_neg_self {b : F} (hb : b ≠ 0) : -b * (-b)⁻¹ = 1 :=
  PrimeField.mul_inv_cancel _ (fun h => hb (PrimeField.neg_eq_zero_iff.mp h))

theorem buildSolveResult_single (v : Var) (c : F) : buildSolveResult [(v, c)] v c = [] := by
  simp [buildSolveResult, LC.scale]

theorem buildSolveResult_pair_snd {u v : Var} (a b : F) (h : u ≠ v) :
    buildSolveResult [(u, a), (v, b)] v b = [(u, a * (-b)⁻¹)] := by
  simp [buildSolveResult, LC.scale, h]

theorem buildSolveResult_pair_fst {u v : Var} (a b : F) (h : u ≠ v) :
    buildSolveResult [(u, a), (v, b)] u a = [(v, b * (-a)⁻¹)] := by
  simp [buildSolveResult, LC.scale, Ne.symm h]

/-- Solving a canonical row for one of its degree-1 candidates yields `0`, a constant,
`u` or `-u`. -/
theorem deg1Candidates_isDeg1 : ∀ (lc : LC F), LC.IsSimplified lc → ∀ (v : Var) (coeff : F),
    (v, coeff) ∈ deg1Candidates lc → v ≠ Var.ONE → IsDeg1Rhs v (buildSolveResult lc v coeff)
  | [], _, _, _, hm, _ => absurd hm List.not_mem_nil
  | [(v', c)], _, v, coeff, hm, _ => by
    have e : (v, coeff) = (v', c) := List.mem_singleton.mp hm
    cases e
    exact Or.inl (buildSolveResult_single _ _)
  | [(u, a), (v', b)], hs, v, coeff, hm, hv => by
    obtain ⟨ha, hlt, hrest⟩ := (isSimplified_cons_iff u a _).mp hs
    obtain ⟨hb, _, _⟩ := (isSimplified_cons_iff v' b _).mp hrest
    have huv : u ≠ v' := Nat.ne_of_lt (hlt (v', b) List.mem_cons_self)
    rw [deg1Candidates_pair] at hm
    split at hm
    · next hu =>
      have e : (v, coeff) = (v', b) := List.mem_singleton.mp hm
      cases e
      refine Or.inr (Or.inl ⟨a * (-b)⁻¹, ?_⟩)
      rw [buildSolveResult_pair_snd a b huv, hu]
    · split at hm
      · next hab =>
        rcases List.mem_cons.mp hm with e | e
        · cases e
          refine Or.inr (Or.inr ⟨u, huv, ?_⟩)
          rw [buildSolveResult_pair_snd a b huv]
          rcases hab with hab | hab
          · rw [hab, mul_inv_neg_self hb]
            exact Or.inr rfl
          · rw [hab, neg_mul_inv_neg_self hb]
            exact Or.inl rfl
        · have e' : (v, coeff) = (u, a) := List.mem_singleton.mp e
          cases e'
          refine Or.inr (Or.inr ⟨v', Ne.symm huv, ?_⟩)
          rw [buildSolveResult_pair_fst a b huv]
          rcases hab with hab | hab
          · rw [hab, mul_inv_neg_self hb]
            exact Or.inr rfl
          · rw [hab, PrimeField.neg_neg, PrimeField.mul_inv_cancel b hb]
            exact Or.inl rfl
      · exact absurd hm List.not_mem_nil
  | (_, _) :: (_, _) :: _ :: _, _, _, _, hm, _ => absurd hm List.not_mem_nil

/-- **The selector only produces strictly degree-1 replacements** (`x = 0`, `x = c`,
`x = y`, `x = -y`). -/
theorem pickDeg1Unbarred_isDeg1 {barred : Var → Bool} {lc : LC F} {v : Var} {coeff : F}
    (hs : LC.IsSimplified lc) (h : pickDeg1Unbarred barred lc = some (v, coeff)) :
    IsDeg1Rhs v (buildSolveResult lc v coeff) :=
  have hp := pickDeg1Unbarred_props h
  deg1Candidates_isDeg1 lc hs v coeff hp.1 hp.2.1

/-- The replacement recorded for a degree-1 pivot has at most one term. -/
theorem pickDeg1Unbarred_length_le_one {barred : Var → Bool} {lc : LC F} {v : Var} {coeff : F}
    (hs : LC.IsSimplified lc) (h : pickDeg1Unbarred barred lc = some (v, coeff)) :
    (buildSolveResult lc v coeff).length ≤ 1 :=
  (pickDeg1Unbarred_isDeg1 hs h).length_le_one

/-! ### Total coefficients and the wires kept by `simplify` -/

/-- Indicator witness of the wire `x`. -/
def deltaWitness (x : Var) (y : Var) : F := if y = x then 1 else 0

/-- Total coefficient of `x` in `lc` (terms of `x` summed), read off the indicator witness. -/
def lcCoeff (lc : LC F) (x : Var) : F := evalLC (deltaWitness x) lc

theorem deltaWitness_self (x : Var) : deltaWitness (F := F) x x = 1 := by
  simp only [deltaWitness, ↓reduceIte]

theorem deltaWitness_of_ne {x y : Var} (h : y ≠ x) : deltaWitness (F := F) x y = 0 := by
  simp only [deltaWitness, h, ↓reduceIte]

theorem lcCoeff_of_not_mentions {lc : LC F} {x : Var} (h : ¬ LC.mentions lc x) :
    lcCoeff lc x = 0 := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨u, c⟩ := t
    have hne : u ≠ x := fun e => h ((LC.mentions_cons _ _ _).mpr (Or.inl e))
    have ih' : evalLC (deltaWitness x) rest = 0 :=
      ih (fun hm => h ((LC.mentions_cons _ _ _).mpr (Or.inr hm)))
    show evalLC (deltaWitness x) ((u, c) :: rest) = 0
    rw [evalLC_cons, ih', deltaWitness_of_ne hne]
    grind

/-- In a canonical linear combination the total coefficient is the stored coefficient. -/
theorem lcCoeff_of_mem {s : LC F} (hs : LC.IsSimplified s) {x : Var} {c : F}
    (hm : (x, c) ∈ s) : lcCoeff s x = c := by
  have hf : evalLC (deltaWitness x) (s.filter (fun t => t.1 != x)) = 0 := by
    apply lcCoeff_of_not_mentions
    rintro ⟨c', hc'⟩
    have h := (List.mem_filter.mp hc').2
    simp at h
  show evalLC (deltaWitness x) s = c
  rw [evalLC_filter_ne_of_mem _ hs hm, hf, deltaWitness_self]
  grind

theorem lcCoeff_simplify (lc : LC F) (x : Var) : lcCoeff (LC.simplify lc) x = lcCoeff lc x :=
  evalLC_simplify _ lc

/-- **`simplify` keeps exactly the wires with a nonzero total coefficient.** -/
theorem mentions_simplify_iff (lc : LC F) (x : Var) :
    LC.mentions (LC.simplify lc) x ↔ lcCoeff lc x ≠ 0 := by
  constructor
  · rintro ⟨c, hc⟩ h0
    have hcx := lcCoeff_of_mem (simplify_isSimplified lc) hc
    rw [lcCoeff_simplify, h0] at hcx
    exact isSimplified_coeff_ne_zero (simplify_isSimplified lc) hc hcx.symm
  · intro hne
    apply Classical.byContradiction
    intro hn
    exact hne ((lcCoeff_simplify lc x).symm.trans (lcCoeff_of_not_mentions hn))

/-- Overwriting one wire shifts the evaluation by the total coefficient of that wire. -/
theorem evalLC_updateWitness (w : Witness F) (v : Var) (t : F) (lc : LC F) :
    evalLC (updateWitness w v t) lc = evalLC w lc + (t - w v) * lcCoeff lc v := by
  induction lc with
  | nil =>
    show (0 : F) = 0 + (t - w v) * 0
    grind
  | cons p rest ih =>
    obtain ⟨u, c⟩ := p
    show evalLC (updateWitness w v t) ((u, c) :: rest) =
      evalLC w ((u, c) :: rest) + (t - w v) * evalLC (deltaWitness v) ((u, c) :: rest)
    simp only [evalLC_cons]
    rw [ih]
    show _ = c * w u + evalLC w rest + (t - w v) * (c * deltaWitness v u + lcCoeff rest v)
    by_cases e : u = v
    · rw [e, updateWitness_self, deltaWitness_self]
      grind
    · rw [updateWitness_of_ne w t e, deltaWitness_of_ne e]
      grind

/-- Total coefficients after substituting `v ↦ repl`. -/
theorem lcCoeff_substTermsSingle (v : Var) (repl lc : LC F) (x : Var) :
    lcCoeff (substTermsSingle v repl lc) x =
      lcCoeff lc x + (lcCoeff repl x - deltaWitness x v) * lcCoeff lc v := by
  show evalLC (deltaWitness x) (substTermsSingle v repl lc) = _
  rw [evalLC_substTermsSingle, evalLC_updateWitness]
  rfl

/-- A wire that appears only after the substitution comes from the replacement, and the
pivot really was present. -/
theorem subst_new_var {v : Var} {repl lc : LC F} {x : Var}
    (hnew : lcCoeff (substTermsSingle v repl lc) x ≠ 0) (hx0 : lcCoeff lc x = 0) :
    lcCoeff lc v ≠ 0 ∧ x ≠ v ∧ LC.mentions repl x := by
  rw [lcCoeff_substTermsSingle, hx0] at hnew
  have hv : lcCoeff lc v ≠ 0 := by
    intro h
    apply hnew
    rw [h]
    grind
  have hxv : x ≠ v := by
    intro e
    rw [e] at hx0
    exact hv hx0
  refine ⟨hv, hxv, ?_⟩
  apply Classical.byContradiction
  intro hn
  apply hnew
  rw [lcCoeff_of_not_mentions hn, deltaWitness_of_ne (Ne.symm hxv)]
  grind

/-- If the pivot survives the substitution, the replacement mentions it. -/
theorem subst_pivot_survives {v : Var} {repl lc : LC F}
    (hnew : lcCoeff (substTermsSingle v repl lc) v ≠ 0) : LC.mentions repl v := by
  rw [lcCoeff_substTermsSingle, deltaWitness_self] at hnew
  apply Classical.byContradiction
  intro hn
  apply hnew
  rw [lcCoeff_of_not_mentions hn]
  grind

/-! ### Zero fill-in -/

/-- Where a wire of the substituted LC is charged in the original one: itself if it was
already present, the pivot otherwise. -/
def substVarMap (v : Var) (lc : LC F) (x : Var) : Var := if lcCoeff lc x = 0 then v else x

theorem substVarMap_of_zero {v : Var} {lc : LC F} {x : Var} (h : lcCoeff lc x = 0) :
    substVarMap v lc x = v := by
  simp only [substVarMap, h, ↓reduceIte]

theorem substVarMap_of_ne {v : Var} {lc : LC F} {x : Var} (h : lcCoeff lc x ≠ 0) :
    substVarMap v lc x = x := by
  simp only [substVarMap, h, ↓reduceIte]

/-- Core of zero fill-in: a replacement with at most one term cannot add a term to the
canonical form. -/
theorem simplify_substTermsSingle_length_le (v : Var) {repl : LC F} (hlen : repl.length ≤ 1)
    (lc : LC F) :
    (LC.simplify (substTermsSingle v repl lc)).length ≤ (LC.simplify lc).length := by
  have key : ((LC.simplify (substTermsSingle v repl lc)).map Prod.fst).length ≤
      ((LC.simplify lc).map Prod.fst).length := by
    apply length_le_of_injOn (substVarMap v lc)
    · exact isSimplified_nodup_vars (simplify_isSimplified _)
    · intro x hx y hy hf
      have hx' := (mentions_simplify_iff _ x).mp ((mem_map_fst_iff _ x).mp hx)
      have hy' := (mentions_simplify_iff _ y).mp ((mem_map_fst_iff _ y).mp hy)
      by_cases hx0 : lcCoeff lc x = 0
      · obtain ⟨_, hxv, hxr⟩ := subst_new_var hx' hx0
        by_cases hy0 : lcCoeff lc y = 0
        · exact mentions_unique_of_length_le_one hlen hxr (subst_new_var hy' hy0).2.2
        · rw [substVarMap_of_zero hx0, substVarMap_of_ne hy0] at hf
          rw [← hf] at hy'
          exact absurd
            (mentions_unique_of_length_le_one hlen hxr (subst_pivot_survives hy')) hxv
      · by_cases hy0 : lcCoeff lc y = 0
        · obtain ⟨_, hyv, hyr⟩ := subst_new_var hy' hy0
          rw [substVarMap_of_ne hx0, substVarMap_of_zero hy0] at hf
          rw [hf] at hx'
          exact absurd
            (mentions_unique_of_length_le_one hlen hyr (subst_pivot_survives hx')) hyv
        · rw [substVarMap_of_ne hx0, substVarMap_of_ne hy0] at hf
          exact hf
    · intro x hx
      have hx' := (mentions_simplify_iff _ x).mp ((mem_map_fst_iff _ x).mp hx)
      apply (mem_map_fst_iff _ _).mpr
      apply (mentions_simplify_iff _ _).mpr
      by_cases hx0 : lcCoeff lc x = 0
      · rw [substVarMap_of_zero hx0]
        exact (subst_new_var hx' hx0).1
      · rw [substVarMap_of_ne hx0]
        exact hx0
  simpa only [List.length_map] using key

/-- **Zero fill-in of a degree-1 substitution.** For any replacement with at most one term
(`[]` or `[(u, c)]`), substituting `v ↦ repl` into any linear combination and canonicalizing
does not increase the term count. -/
theorem deg1_no_fill_in_lc (v : Var) {repl : LC F} (hlen : repl.length ≤ 1) (lc : LC F) :
    (LC.simplify (applySingleSubLC v repl lc)).length ≤ (LC.simplify lc).length := by
  unfold applySingleSubLC
  split
  · rw [simplify_idempotent]
    exact simplify_substTermsSingle_length_le v hlen lc
  · exact Nat.le_refl _

/-- On an already canonical LC the substituted LC itself is no longer. -/
theorem deg1_no_fill_in_simplified (v : Var) {repl : LC F} (hlen : repl.length ≤ 1)
    {lc : LC F} (hs : LC.IsSimplified lc) : (applySingleSubLC v repl lc).length ≤ lc.length := by
  have h := deg1_no_fill_in_lc v hlen lc
  rwa [simplify_of_isSimplified (applySingleSubLC_isSimplified hs),
    simplify_of_isSimplified hs] at h

/-- Zero fill-in for the replacements the degree-1 collapse and the `Mul` + `AssertEq`
peephole record. -/
theorem deg1_no_fill_in_isDeg1 {v : Var} {repl : LC F} (hdeg : IsDeg1Rhs v repl) (lc : LC F) :
    (LC.simplify (applySingleSubLC v repl lc)).length ≤ (LC.simplify lc).length :=
  deg1_no_fill_in_lc v hdeg.length_le_one lc

/-! ### The degree-1 streaming collapse -/

/-- `IncrementalCollapse` driven by the degree-1 selector. -/
def deg1CollapseFoldAll (numPub : Nat) (sys : System F) : CollapseState F :=
  collapseFoldAll pickDeg1Unbarred numPub sys

/-- The same fold started from an arbitrary barred set (`new` + `protect` calls). -/
def deg1CollapseFoldFrom (barred : Var → Bool) (sys : System F) : CollapseState F :=
  sys.foldl (collapseFoldStep pickDeg1Unbarred) (CollapseState.initBarred barred)

theorem deg1CollapseFoldAll_eq_from (numPub : Nat) (sys : System F) :
    deg1CollapseFoldAll numPub sys = deg1CollapseFoldFrom (fun v => decide (v ≤ numPub)) sys :=
  rfl

/-- **Degree-1 alias collapse is equisatisfiable.** -/
theorem deg1CollapseFoldAll_equisatisfiable (numPub : Nat) (sys : System F) :
    Equisatisfiable numPub sys (deg1CollapseFoldAll numPub sys).survivors :=
  collapseFoldAll_equisatisfiable pickDeg1Unbarred_spec numPub sys

/-- The alias map is one-hop canonical and no survivor references an eliminated wire. -/
theorem deg1CollapseFoldAll_canonical_and_noDangling (numPub : Nat) (sys : System F) :
    SubMap.IsCanonical (deg1CollapseFoldAll numPub sys).subs ∧
      SubMap.NoDangling (deg1CollapseFoldAll numPub sys).subs
        (deg1CollapseFoldAll numPub sys).survivors :=
  collapseFoldAll_canonical_and_noDangling pickDeg1Unbarred_spec numPub sys

/-- The constant wire and the public inputs are never aliased away. -/
theorem deg1CollapseFoldAll_protects (numPub : Nat) (sys : System F) :
    SubMap.Protects numPub (deg1CollapseFoldAll numPub sys).subs :=
  (collapseFoldAll_inv pickDeg1Unbarred_spec numPub sys).protects

theorem collapseInv_initBarred {numPub : Nat} {barred : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true) :
    CollapseInv numPub (CollapseState.initBarred barred : CollapseState F) [] where
  pubBarred := hpub
  protects := fun _ _ => rfl
  keysBarred := fun k hk => by cases hk
  canonical := fun k repl hk => by cases hk
  replBarred := fun k repl hk => by cases hk
  noDangling := fun c hc => by cases hc
  survBarred := fun c hc => by cases hc
  complete := fun w hw => ⟨hw, fun v lc h => by cases h⟩
  sound := fun w hw => hw

/-- The full `IncrementalCollapse` invariant, from any barred set covering the public block. -/
theorem deg1CollapseFoldFrom_inv {numPub : Nat} {barred : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true) (sys : System F) :
    CollapseInv numPub (deg1CollapseFoldFrom barred sys) sys := by
  have h := collapseInv_foldl pickDeg1Unbarred_spec sys _ _
    (collapseInv_initBarred (F := F) hpub)
  rwa [List.nil_append] at h

theorem deg1CollapseFoldFrom_equisatisfiable {numPub : Nat} {barred : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true) (sys : System F) :
    Equisatisfiable numPub sys (deg1CollapseFoldFrom barred sys).survivors :=
  have inv := deg1CollapseFoldFrom_inv hpub sys
  equisatisfiable_of_reconstruct inv.protects (fun w hw => (inv.complete w hw).1) inv.sound

/-! ### Tracked inputs are never eliminated; every binding is degree-1 -/

/-- One `fold` either leaves the map alone (barring more wires) or absorbs the pivot chosen
on a canonical row. -/
theorem collapseFoldStep_cases (pick : (Var → Bool) → LC F → Option (Var × F))
    (st : CollapseState F) (c : Constraint F) :
    ((collapseFoldStep pick st c).subs = st.subs ∧
        ∀ x, st.barred x = true → (collapseFoldStep pick st c).barred x = true) ∨
      ∃ zeroLC v coeff, LC.IsSimplified zeroLC ∧ pick st.barred zeroLC = some (v, coeff) ∧
        collapseFoldStep pick st c = st.absorb v (buildSolveResult zeroLC v coeff) := by
  unfold collapseFoldStep
  simp only
  split
  · exact Or.inl ⟨rfl, fun _ h => h⟩
  · split
    · split
      · next v coeff hp =>
        exact Or.inr ⟨_, v, coeff, simplify_isSimplified _, hp, rfl⟩
      · exact Or.inl ⟨rfl, fun _ h => keep_barred_of h⟩
    · exact Or.inl ⟨rfl, fun _ h => keep_barred_of h⟩

/-- What the degree-1 collapse maintains about a set of tracked wires. -/
structure Deg1TrackedInv (tracked : Var → Bool) (st : CollapseState F) : Prop where
  trackedBarred : ∀ v, tracked v = true → st.barred v = true
  trackedKept : ∀ v, tracked v = true → SubMap.lookup st.subs v = none
  subsDeg1 : ∀ k repl, SubMap.lookup st.subs k = some repl → IsDeg1Rhs k repl

theorem deg1TrackedInv_init {tracked barred : Var → Bool}
    (htracked : ∀ v, tracked v = true → barred v = true) :
    Deg1TrackedInv tracked (CollapseState.initBarred barred : CollapseState F) where
  trackedBarred := htracked
  trackedKept := fun _ _ => rfl
  subsDeg1 := fun k repl hk => by cases hk

theorem deg1TrackedInv_step {tracked : Var → Bool} {st : CollapseState F}
    (inv : Deg1TrackedInv tracked st) (c : Constraint F) :
    Deg1TrackedInv tracked (collapseFoldStep pickDeg1Unbarred st c) := by
  rcases collapseFoldStep_cases pickDeg1Unbarred st c with
    ⟨hs, hb⟩ | ⟨zeroLC, v, coeff, hsimp, hp, hstep⟩
  · refine ⟨fun x hx => hb x (inv.trackedBarred x hx), fun x hx => ?_, fun k repl hk => ?_⟩
    · rw [hs]
      exact inv.trackedKept x hx
    · rw [hs] at hk
      exact inv.subsDeg1 k repl hk
  · rw [hstep]
    have hvb := (pickDeg1Unbarred_props hp).2.2
    refine ⟨fun x hx => absorb_barred_of (inv.trackedBarred x hx), fun x hx => ?_,
      fun k repl hk => ?_⟩
    · show SubMap.lookup ((v, _) :: st.subs) x = none
      have hne : v ≠ x := by
        intro e
        have hbx := inv.trackedBarred x hx
        rw [← e, hvb] at hbx
        cases hbx
      rw [SubMap.lookup_cons, ite_neg_eq hne]
      exact inv.trackedKept x hx
    · change SubMap.lookup ((v, _) :: st.subs) k = some repl at hk
      rw [SubMap.lookup_cons] at hk
      by_cases e : v = k
      · rw [ite_pos_eq e] at hk
        cases hk
        rw [← e]
        exact pickDeg1Unbarred_isDeg1 hsimp hp
      · rw [ite_neg_eq e] at hk
        exact inv.subsDeg1 k repl hk

theorem deg1TrackedInv_foldl {tracked : Var → Bool} (cs : System F) :
    ∀ st : CollapseState F, Deg1TrackedInv tracked st →
      Deg1TrackedInv tracked (cs.foldl (collapseFoldStep pickDeg1Unbarred) st) := by
  induction cs with
  | nil => intro st inv; exact inv
  | cons c rest ih =>
    intro st inv
    rw [List.foldl_cons]
    exact ih _ (deg1TrackedInv_step inv c)

theorem deg1CollapseFoldFrom_trackedInv {tracked barred : Var → Bool}
    (htracked : ∀ v, tracked v = true → barred v = true) (sys : System F) :
    Deg1TrackedInv tracked (deg1CollapseFoldFrom barred sys) :=
  deg1TrackedInv_foldl sys _ (deg1TrackedInv_init htracked)

/-- **A barred tracked wire is never a key of the alias map.** -/
theorem deg1CollapseFoldFrom_tracked_not_eliminated {barred isTrackedWitness : Var → Bool}
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true) (sys : System F) :
    ∀ v, isTrackedWitness v = true → SubMap.lookup (deg1CollapseFoldFrom barred sys).subs v = none :=
  (deg1CollapseFoldFrom_trackedInv htracked sys).trackedKept

/-- **Every recorded alias is strictly degree-1** (`x = 0`, `x = c`, `x = y`, `x = -y`). -/
theorem deg1CollapseFoldFrom_subs_deg1 (barred : Var → Bool) (sys : System F) :
    ∀ k repl, SubMap.lookup (deg1CollapseFoldFrom barred sys).subs k = some repl →
      IsDeg1Rhs k repl ∧ repl.length ≤ 1 := by
  intro k repl hk
  have h := (deg1CollapseFoldFrom_trackedInv (tracked := fun _ => false) (barred := barred)
    (fun _ hv => by simp at hv) sys).subsDeg1 k repl hk
  exact ⟨h, h.length_le_one⟩

theorem deg1CollapseFoldAll_subs_deg1 (numPub : Nat) (sys : System F) :
    ∀ k repl, SubMap.lookup (deg1CollapseFoldAll numPub sys).subs k = some repl →
      IsDeg1Rhs k repl ∧ repl.length ≤ 1 :=
  deg1CollapseFoldFrom_subs_deg1 _ sys

/-- Resolving any eliminated wire through the alias map is fill-in free. -/
theorem deg1CollapseFoldAll_no_fill_in (numPub : Nat) (sys : System F) {k : Var} {repl : LC F}
    (hk : SubMap.lookup (deg1CollapseFoldAll numPub sys).subs k = some repl) (lc : LC F) :
    (LC.simplify (applySingleSubLC k repl lc)).length ≤ (LC.simplify lc).length :=
  deg1_no_fill_in_lc k (deg1CollapseFoldAll_subs_deg1 numPub sys k repl hk).2 lc

/-! ### Equisatisfiability relative to the public *and* the tracked wires -/

/-- Like `Equisatisfiable`, but the matching witness also agrees on every tracked
`Input(Witness)` wire: the optimization cannot move an externally bound value. -/
def TrackedEquisatisfiable (numPub : Nat) (isTrackedWitness : Var → Bool)
    (s₁ s₂ : System F) : Prop :=
  (∀ w₁, Satisfies w₁ s₁ → ∃ w₂, Satisfies w₂ s₂ ∧ PublicAgreement numPub w₁ w₂ ∧
    TrackedAgreement isTrackedWitness w₁ w₂) ∧
  (∀ w₂, Satisfies w₂ s₂ → ∃ w₁, Satisfies w₁ s₁ ∧ PublicAgreement numPub w₁ w₂ ∧
    TrackedAgreement isTrackedWitness w₁ w₂)

theorem TrackedEquisatisfiable.toEquisatisfiable {numPub : Nat} {isTrackedWitness : Var → Bool}
    {s₁ s₂ : System F} (h : TrackedEquisatisfiable numPub isTrackedWitness s₁ s₂) :
    Equisatisfiable numPub s₁ s₂ :=
  ⟨fun w hw => let ⟨w', hw', hp, _⟩ := h.1 w hw; ⟨w', hw', hp⟩,
   fun w hw => let ⟨w', hw', hp, _⟩ := h.2 w hw; ⟨w', hw', hp⟩⟩

/-- A witness of the optimized system that carries the external inputs comes from a witness
of the original system that carries the same inputs (and the same public values). -/
theorem TrackedEquisatisfiable.matches_back {numPub : Nat} {isTrackedWitness : Var → Bool}
    {s₁ s₂ : System F} (h : TrackedEquisatisfiable numPub isTrackedWitness s₁ s₂)
    {inputs : Var → F} {w : Witness F} (hw : Satisfies w s₂)
    (hm : WitnessMatchesInputs isTrackedWitness inputs w) :
    ∃ w', Satisfies w' s₁ ∧ PublicAgreement numPub w' w ∧
      WitnessMatchesInputs isTrackedWitness inputs w' :=
  let ⟨w', hw', hp, ht⟩ := h.2 w hw
  ⟨w', hw', hp, hm.of_agreement ht.symm⟩

/-- Conversely, honest inputs accepted by the original system are accepted after the
optimization. -/
theorem TrackedEquisatisfiable.matches_forward {numPub : Nat} {isTrackedWitness : Var → Bool}
    {s₁ s₂ : System F} (h : TrackedEquisatisfiable numPub isTrackedWitness s₁ s₂)
    {inputs : Var → F} {w : Witness F} (hw : Satisfies w s₁)
    (hm : WitnessMatchesInputs isTrackedWitness inputs w) :
    ∃ w', Satisfies w' s₂ ∧ PublicAgreement numPub w w' ∧
      WitnessMatchesInputs isTrackedWitness inputs w' :=
  let ⟨w', hw', hp, ht⟩ := h.1 w hw
  ⟨w', hw', hp, hm.of_agreement ht⟩

/-- **Degree-1 collapse with protected tracked inputs.** If every tracked `Input(Witness)`
wire is barred, the collapse is equisatisfiable relative to the public and the tracked
wires. -/
theorem deg1CollapseFoldFrom_trackedEquisatisfiable {numPub : Nat}
    {barred isTrackedWitness : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true)
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true) (sys : System F) :
    TrackedEquisatisfiable numPub isTrackedWitness sys
      (deg1CollapseFoldFrom barred sys).survivors := by
  have inv := deg1CollapseFoldFrom_inv hpub sys
  have hkept := deg1CollapseFoldFrom_tracked_not_eliminated htracked sys
  refine ⟨fun w hw => ⟨w, (inv.complete w hw).1, PublicAgreement.refl numPub w,
    TrackedAgreement.refl _ w⟩, fun w hw => ⟨reconstructOnePass _ w, inv.sound w hw,
    (reconstructOnePass_publicAgreement inv.protects w).symm, fun v hv => ?_⟩⟩
  exact reconstructOnePass_of_none w (hkept v hv)

theorem fromConst_mentions {c : F} {u : Var} (h : LC.mentions (LC.fromConst c) u) :
    u = Var.ONE := by
  unfold LC.fromConst at h
  split at h
  · exact absurd h (LC.mentions_nil u)
  · exact (mentions_singleton h).symm

/-- **Tracked bindings survive the collapse.** An emitted `AssertEq(x, rhs)` on a tracked
wire `x`, with `rhs` built from the constant wire and tracked wires (`x = c`, `x = ±y`),
is still enforced by the collapsed system. -/
theorem deg1Collapse_tracked_binding {numPub : Nat} {barred isTrackedWitness : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true)
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true) (sys : System F)
    {x : Var} {rhs : LC F} (hx : isTrackedWitness x = true)
    (hmem : Constraint.eq (LC.fromVar x) rhs ∈ sys)
    (hrhs : ∀ u, LC.mentions rhs u → u = Var.ONE ∨ isTrackedWitness u = true)
    (w : Witness F) (hw : Satisfies w (deg1CollapseFoldFrom barred sys).survivors) :
    w x = evalLC w rhs := by
  have inv := deg1CollapseFoldFrom_inv hpub sys
  have hkept := deg1CollapseFoldFrom_tracked_not_eliminated htracked sys
  have hs := inv.sound w hw
  have heq := (assertEq_left_iff _ x rhs hs.1).mp (hs.2 _ hmem)
  rw [reconstructOnePass_of_none w (hkept x hx)] at heq
  rw [heq]
  apply evalLC_congr
  intro u hu
  rcases hrhs u hu with e | e
  · rw [e]
    exact reconstructOnePass_of_none w (inv.protects Var.ONE (Nat.zero_le _))
  · exact reconstructOnePass_of_none w (hkept u e)

/-- The constant case (`Input(Witness) x; AssertEq(x, c)`), generalizing
`gated_forward_collapse_preserves_witness_binding`: whatever the collapse does to the rest
of the stream, every witness of the collapsed system has `w x = c`. -/
theorem deg1Collapse_tracked_const_binding {numPub : Nat} {barred isTrackedWitness : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true)
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true) (sys : System F)
    {x : Var} {c : F} (hx : isTrackedWitness x = true)
    (hmem : Constraint.eq (LC.fromVar x) (LC.fromConst c) ∈ sys)
    (w : Witness F) (hw : Satisfies w (deg1CollapseFoldFrom barred sys).survivors) :
    w x = c := by
  rw [deg1Collapse_tracked_binding hpub htracked sys hx hmem
    (fun _ hu => Or.inl (fromConst_mentions hu)) w hw]
  exact evalLC_fromConst w c hw.1

/-! ### The `Mul` + `AssertEq` peephole never touches a tracked input -/

/-- A wire the peephole may eliminate (unbarred) is not a tracked input. -/
theorem not_tracked_of_unbarred {barred isTrackedWitness : Var → Bool}
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true) {m : Var}
    (hm : barred m = false) : isTrackedWitness m = false := by
  cases h : isTrackedWitness m with
  | false => rfl
  | true =>
    have hb := htracked m h
    rw [hm] at hb
    cases hb

/-- Peephole on an unbarred `m`, any equality row equivalent to `m = rhs`: equisatisfiable
relative to the public and the tracked wires. -/
theorem mulAssertEq_core_trackedEquisatisfiable {numPub : Nat}
    {barred isTrackedWitness : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true)
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true)
    {prior : System F} (rest : System F) {a b rhs : LC F} {m : Var} {e : Constraint F}
    (he : ∀ w : Witness F, w Var.ONE = 1 → (SatisfiesConstraint w e ↔ w m = evalLC w rhs))
    (hm : barred m = false) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false) :
    TrackedEquisatisfiable numPub isTrackedWitness
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), e] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) := by
  have hne : ∀ v, barred v = true → v ≠ m := by
    intro v hv e'
    rw [e', hm] at hv
    cases hv
  have hm1 : m ≠ Var.ONE := Ne.symm (hne Var.ONE (hpub Var.ONE (Nat.zero_le _)))
  exact ⟨fun w hw => ⟨w, (mulAssertEq_core_complete he hw).2, PublicAgreement.refl numPub w,
      TrackedAgreement.refl _ w⟩,
    fun w hw => ⟨updateWitness w m (evalLC w rhs),
      mulAssertEq_core_sound he hm1 ha hb hrhs hprior hw,
      fun v hv => updateWitness_of_ne w _ (hne v (hpub v hv)),
      fun v hv => updateWitness_of_ne w _ (hne v (htracked v hv))⟩⟩

/-- `AssertEq(m, rhs)` orientation. -/
theorem mulAssertEq_trackedEquisatisfiable {numPub : Nat} {barred isTrackedWitness : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true)
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true)
    {prior : System F} (rest : System F) {a b rhs : LC F} {m : Var}
    (hm : barred m = false) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false) :
    TrackedEquisatisfiable numPub isTrackedWitness
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq (LC.fromVar m) rhs] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) :=
  mulAssertEq_core_trackedEquisatisfiable hpub htracked rest
    (fun w h1 => assertEq_left_iff w m rhs h1) hm ha hb hrhs hprior

/-- `AssertEq(rhs, m)` orientation. -/
theorem mulAssertEq_trackedEquisatisfiable_symm {numPub : Nat}
    {barred isTrackedWitness : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true)
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true)
    {prior : System F} (rest : System F) {a b rhs : LC F} {m : Var}
    (hm : barred m = false) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false) :
    TrackedEquisatisfiable numPub isTrackedWitness
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq rhs (LC.fromVar m)] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) :=
  mulAssertEq_core_trackedEquisatisfiable hpub htracked rest
    (fun w h1 => assertEq_right_iff w m rhs h1) hm ha hb hrhs hprior

/-! ### Main theorem -/

/-- **Tracked `Input(Witness)` protection** (closes Round 3 Bug #3 for `x = c`, `x = ±y` and
`Mul` + `AssertEq`). Assume every tracked witness wire is barred. Then

1. the degree-1 streaming collapse never records a tracked wire as an alias key, and every
   witness of its survivors that carries the external inputs lifts to a witness of the
   emitted system carrying the same inputs and the same public values;
2. the `Mul` + `AssertEq` peephole, which only fires on an unbarred wire `m`, never
   eliminates a tracked wire, and enjoys the same lifting property (with later readers of
   `%m` rebound to `rhs`). -/
theorem deg1_tracked_input_sound {numPub : Nat} {barred isTrackedWitness : Var → Bool}
    (hpub : ∀ v, v ≤ numPub → barred v = true)
    (htracked : ∀ v, isTrackedWitness v = true → barred v = true) (inputs : Var → F) :
    (∀ sys : System F,
      (∀ v, isTrackedWitness v = true →
        SubMap.lookup (deg1CollapseFoldFrom barred sys).subs v = none) ∧
      ∀ w, Satisfies w (deg1CollapseFoldFrom barred sys).survivors →
        WitnessMatchesInputs isTrackedWitness inputs w →
        ∃ w', Satisfies w' sys ∧ PublicAgreement numPub w' w ∧
          WitnessMatchesInputs isTrackedWitness inputs w') ∧
    (∀ (prior rest : System F) (a b rhs : LC F) (m : Var),
      barred m = false → ¬ LC.mentions a m → ¬ LC.mentions b m → ¬ LC.mentions rhs m →
      System.mentionsBool prior m = false →
      isTrackedWitness m = false ∧
      ∀ w, Satisfies w
          (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) →
        WitnessMatchesInputs isTrackedWitness inputs w →
        ∃ w', Satisfies w' (prior ++
            [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq (LC.fromVar m) rhs] ++ rest) ∧
          PublicAgreement numPub w' w ∧ WitnessMatchesInputs isTrackedWitness inputs w') :=
  ⟨fun sys => ⟨deg1CollapseFoldFrom_tracked_not_eliminated htracked sys,
      fun _ hw hmatch =>
        (deg1CollapseFoldFrom_trackedEquisatisfiable hpub htracked sys).matches_back hw hmatch⟩,
   fun _ rest _ _ _ _ hm ha hb hrhs hprior => ⟨not_tracked_of_unbarred htracked hm,
      fun _ hw hmatch =>
        (mulAssertEq_trackedEquisatisfiable hpub htracked rest hm ha hb hrhs hprior).matches_back
          hw hmatch⟩⟩

end Achronyme.Optimize
