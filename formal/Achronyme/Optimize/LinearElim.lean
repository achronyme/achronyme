import Achronyme.Optimize.Incremental

/-
  Phase 1B.1 — batch linear elimination.

  Algebraic core of `constraints/src/r1cs_optimize/linear_cluster.rs`,
  `linear_cluster/gauss.rs`, `linear_cluster/picker.rs` and `linear.rs`:

  (a) one eager elimination step (`apply_single_substitution_in_place` on the remaining
      rows and on the recorded replacements, then `subs.insert`);
  (b) `solve_cluster_linear`, the per-cluster Gaussian elimination;
  (c) independence of the clusters produced by `build_clusters_by_signal`, and the merged
      clustered round of `optimize_linear_clustered`;
  (d) one greedy batch round of `optimize_linear`.

  Modelling notes.
  * Pivot selection is a parameter constrained only by `PickPivotSpec`, so both
    `Picker::MaxFrequency` and `Picker::MinOccurrence` (and any frequency table) are covered.
    The protected sets (`protected`, `local_protected`, `round_protected`) are characteristic
    functions; the `var_idx == 0` skip is folded into the barred set handed to the selector.
  * `zero_lcs.swap_remove(i)` is modelled exactly (`pre ++ lastToFront post`), although every
    theorem only depends on the multiset of rows.
  * The Gauss loop runs on fuel `zero_lcs.len()`: each iteration removes one row, so the fuel
    never runs out before the loop stops by itself (`gaussLoop_no_pivot_left`).
  * Union-Find itself is not modelled: `ClustersDisjoint` is the property its output has
    (rows of different clusters share no unprotected wire) and is all part (c) needs.
  * The greedy round's map may chain or cycle between wires eliminated in the same round, so
    only the *coupled* equivalence is claimed for it; flattening is Phase 1B.2.
-/

namespace Achronyme.Optimize

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-! ### Single-wire substitution -/

omit [PrimeField F] in
theorem updateWitness_eq_self {w : Witness F} {v : Var} {val : F} (h : w v = val) :
    updateWitness w v val = w := by
  funext x
  by_cases e : x = v
  · rw [e, updateWitness_self, h]
  · exact updateWitness_of_ne w val e

/-- Substituting `v ↦ repl` is invisible to a witness in which `v` already equals `repl`. -/
theorem evalLC_applySingleSubLC_of_eq {w : Witness F} {v : Var} {repl : LC F}
    (h : w v = evalLC w repl) (lc : LC F) :
    evalLC w (applySingleSubLC v repl lc) = evalLC w lc := by
  rw [evalLC_applySingleSubLC, updateWitness_eq_self h]

theorem applySingleSubLC_mentions {v : Var} {repl lc : LC F} {u : Var}
    (h : LC.mentions (applySingleSubLC v repl lc) u) :
    LC.mentions repl u ∨ (u ≠ v ∧ LC.mentions lc u) := by
  unfold applySingleSubLC at h
  split at h
  · exact substTermsSingle_mentions v repl lc u (simplify_mentions_subset _ _ h)
  · next hb =>
    refine Or.inr ⟨fun e => hb ((LC.mentionsBool_iff lc v).mpr (e ▸ h)), h⟩

theorem applySingleSubLC_isSimplified {v : Var} {repl lc : LC F} (h : LC.IsSimplified lc) :
    LC.IsSimplified (applySingleSubLC v repl lc) := by
  unfold applySingleSubLC
  split
  · exact simplify_isSimplified _
  · exact h

/-- `apply_single_substitution_in_place` on the three LCs of a constraint. -/
def applySingleSubConstraint (v : Var) (repl : LC F) (c : Constraint F) : Constraint F :=
  ⟨applySingleSubLC v repl c.a, applySingleSubLC v repl c.b, applySingleSubLC v repl c.c⟩

theorem satisfiesConstraint_applySingleSub_of_eq {w : Witness F} {v : Var} {repl : LC F}
    (h : w v = evalLC w repl) (c : Constraint F) :
    SatisfiesConstraint w (applySingleSubConstraint v repl c) ↔ SatisfiesConstraint w c := by
  show evalLC w (applySingleSubLC v repl c.a) * evalLC w (applySingleSubLC v repl c.b)
      = evalLC w (applySingleSubLC v repl c.c) ↔ _
  rw [evalLC_applySingleSubLC_of_eq h, evalLC_applySingleSubLC_of_eq h,
    evalLC_applySingleSubLC_of_eq h]
  exact Iff.rfl

theorem applySingleSubConstraint_mentions {v : Var} {repl : LC F} {c : Constraint F} {u : Var}
    (h : Constraint.mentions (applySingleSubConstraint v repl c) u) :
    LC.mentions repl u ∨ (u ≠ v ∧ Constraint.mentions c u) := by
  rcases h with h | h | h
  · exact (applySingleSubLC_mentions h).imp id (fun h' => ⟨h'.1, Or.inl h'.2⟩)
  · exact (applySingleSubLC_mentions h).imp id (fun h' => ⟨h'.1, Or.inr (Or.inl h'.2)⟩)
  · exact (applySingleSubLC_mentions h).imp id (fun h' => ⟨h'.1, Or.inr (Or.inr h'.2)⟩)

/-- `for prev in subs.values_mut() { apply_single_substitution_in_place(prev, v, repl) }`
followed by `subs.insert(v, repl)` (`gauss.rs:170-173`). -/
def insertSub (subs : SubMap F) (v : Var) (repl : LC F) : SubMap F :=
  (v, repl) :: subs.map (fun e => (e.1, applySingleSubLC v repl e.2))

theorem lookup_insertSub (subs : SubMap F) (v : Var) (repl : LC F) (k : Var) :
    SubMap.lookup (insertSub subs v repl) k =
      if v = k then some repl else (SubMap.lookup subs k).map (applySingleSubLC v repl) := by
  unfold insertSub
  rw [SubMap.lookup_cons]
  by_cases e : v = k
  · rw [ite_pos_eq e, ite_pos_eq e]
  · rw [ite_neg_eq e, ite_neg_eq e]
    induction subs with
    | nil => rfl
    | cons t rest ih =>
      obtain ⟨k', lc⟩ := t
      rw [List.map_cons, SubMap.lookup_cons, SubMap.lookup_cons]
      by_cases e' : k' = k
      · rw [ite_pos_eq e', ite_pos_eq e']
        rfl
      · rw [ite_neg_eq e', ite_neg_eq e']
        exact ih

theorem lookup_insertSub_none {subs : SubMap F} {v : Var} {repl : LC F} {u : Var}
    (hne : u ≠ v) (h : SubMap.lookup subs u = none) :
    SubMap.lookup (insertSub subs v repl) u = none := by
  rw [lookup_insertSub, ite_neg_eq (fun e => hne e.symm), h]
  rfl

theorem lookup_insertSub_some {subs : SubMap F} {v : Var} {repl : LC F} {k : Var} {r : LC F}
    (h : SubMap.lookup (insertSub subs v repl) k = some r) :
    (v = k ∧ r = repl) ∨
      (v ≠ k ∧ ∃ r₀, SubMap.lookup subs k = some r₀ ∧ r = applySingleSubLC v repl r₀) := by
  rw [lookup_insertSub] at h
  by_cases e : v = k
  · rw [ite_pos_eq e] at h
    cases h
    exact Or.inl ⟨e, rfl⟩
  · rw [ite_neg_eq e] at h
    cases hl : SubMap.lookup subs k with
    | none => rw [hl] at h; cases h
    | some r₀ =>
      rw [hl] at h
      cases h
      exact Or.inr ⟨e, r₀, rfl, rfl⟩

/-- Inserting a fresh pivot adds its defining equation and keeps the old ones. -/
theorem insertSub_satisfies_iff {subs : SubMap F} {v : Var} {repl : LC F}
    (hv : SubMap.lookup subs v = none) (w : Witness F) :
    SubMap.SatisfiesSub w (insertSub subs v repl) ↔
      w v = evalLC w repl ∧ SubMap.SatisfiesSub w subs := by
  constructor
  · intro h
    have hv' : w v = evalLC w repl := h v repl (by rw [lookup_insertSub, ite_pos_eq rfl])
    refine ⟨hv', fun k lc hk => ?_⟩
    have hne : v ≠ k := by
      intro e
      rw [e, hk] at hv
      cases hv
    have := h k (applySingleSubLC v repl lc) (by rw [lookup_insertSub, ite_neg_eq hne, hk]; rfl)
    rw [this, evalLC_applySingleSubLC_of_eq hv']
  · rintro ⟨hv', hs⟩ k r hk
    rcases lookup_insertSub_some hk with ⟨e, rfl⟩ | ⟨_, r₀, hl, rfl⟩
    · rw [← e]
      exact hv'
    · rw [evalLC_applySingleSubLC_of_eq hv']
      exact hs k r₀ hl

/-- Eager composition keeps the map one-hop canonical. -/
theorem insertSub_isCanonical {subs : SubMap F} {v : Var} {repl : LC F}
    (hc : SubMap.IsCanonical subs)
    (hrepl : ∀ u, LC.mentions repl u → SubMap.lookup subs u = none)
    (hv : ¬ LC.mentions repl v) : SubMap.IsCanonical (insertSub subs v repl) := by
  intro k r hk u hu
  rcases lookup_insertSub_some hk with ⟨_, rfl⟩ | ⟨_, r₀, hl, rfl⟩
  · exact lookup_insertSub_none (fun e => hv (e ▸ hu)) (hrepl u hu)
  · cases applySingleSubLC_mentions hu with
    | inl h => exact lookup_insertSub_none (fun e => hv (e ▸ h)) (hrepl u h)
    | inr h => exact lookup_insertSub_none h.1 (hc k r₀ hl u h.2)

theorem insertSub_isSome {subs : SubMap F} {v : Var} {repl : LC F} {k : Var}
    (h : (SubMap.lookup (insertSub subs v repl) k).isSome = true) :
    v = k ∨ (SubMap.lookup subs k).isSome = true := by
  obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp h
  rcases lookup_insertSub_some hr with ⟨e, _⟩ | ⟨_, r₀, hl, _⟩
  · exact Or.inl e
  · exact Or.inr (by rw [hl]; rfl)

/-! ### (a) One eager elimination step -/

/-- `linear_constraint_combined` only reports wires of the constraint it was given. -/
theorem linearCombined_mentions {con : Constraint F} {comb : LC F}
    (h : linearCombined con = some comb) :
    ∀ u, LC.mentions comb u → Constraint.mentions con u := by
  have hcomb : ∀ (other : LC F) (k : F) (u : Var),
      LC.mentions (combineLinearParts other con.c k) u →
        LC.mentions con.c u ∨ LC.mentions other u := by
    intro other k u hu
    unfold combineLinearParts at hu
    split at hu
    · exact combineSortedLinearParts_mentions hu
    · rw [combineLinearPartsSlow_eq] at hu
      have hu' := simplify_mentions_subset _ _ hu
      unfold LC.sub at hu'
      rw [LC.mentions_append] at hu'
      cases hu' with
      | inl h => exact Or.inl h
      | inr h =>
        obtain ⟨cf, hcf⟩ := h
        obtain ⟨⟨u', c'⟩, hm, he⟩ := List.mem_map.mp hcf
        cases he
        exact Or.inr ((scale_mentions _ _ _).mp ⟨c', hm⟩)
  have hz : zeroProductC con.c = some comb → ∀ u, LC.mentions comb u →
      Constraint.mentions con u := by
    intro hzp u hu
    rw [zeroProductC_some hzp] at hu
    exact Or.inr (Or.inr (simplify_mentions_subset _ _ hu))
  unfold linearCombined at h
  split at h
  · split at h
    · cases h
      intro u hu
      exact (hcomb _ _ u hu).elim (fun h => Or.inr (Or.inr h)) (fun h => Or.inr (Or.inl h))
    · exact hz h
  · split at h
    · split at h
      · cases h
        intro u hu
        exact (hcomb _ _ u hu).elim (fun h => Or.inr (Or.inr h)) (fun h => Or.inl h)
      · exact hz h
    · cases h

/-- Eliminate the pivot `(v, coeff)` of the homogeneous row `comb`: rewrite the remaining
constraints and the recorded replacements, then record `v ↦ repl`. -/
def elimLinearStep (subs : SubMap F) (rest : System F) (comb : LC F) (v : Var) (coeff : F) :
    SubMap F × System F :=
  (insertSub subs v (buildSolveResult comb v coeff),
    rest.map (applySingleSubConstraint v (buildSolveResult comb v coeff)))

section ElimLinearStep

variable {subs : SubMap F} {rest : System F} {c : Constraint F} {comb : LC F}
  {v : Var} {coeff : F}

theorem elimLinearStep_isCanonical (hlin : linearCombined c = some comb)
    (hc : SubMap.IsCanonical subs) (hnd : SubMap.NoDangling subs (c :: rest)) :
    SubMap.IsCanonical (elimLinearStep subs rest comb v coeff).1 :=
  insertSub_isCanonical hc
    (fun u hu => hnd c List.mem_cons_self u
      (linearCombined_mentions hlin u (buildSolveResult_mentions hu)))
    (buildSolveResult_not_mentions comb v coeff)

theorem elimLinearStep_protects {numPub : Nat} (hpub : numPub < v)
    (hp : SubMap.Protects numPub subs) :
    SubMap.Protects numPub (elimLinearStep subs rest comb v coeff).1 :=
  fun u hu => lookup_insertSub_none (fun e => Nat.not_lt.mpr hu (e ▸ hpub)) (hp u hu)

theorem elimLinearStep_noDangling (hlin : linearCombined c = some comb)
    (hnd : SubMap.NoDangling subs (c :: rest)) :
    SubMap.NoDangling (elimLinearStep subs rest comb v coeff).1
      (elimLinearStep subs rest comb v coeff).2 := by
  intro c' hc' u hu
  obtain ⟨c₀, hc₀, rfl⟩ := List.mem_map.mp hc'
  have hv := buildSolveResult_not_mentions comb v coeff
  cases applySingleSubConstraint_mentions hu with
  | inl h =>
    exact lookup_insertSub_none (fun e => hv (e ▸ h))
      (hnd c List.mem_cons_self u (linearCombined_mentions hlin u (buildSolveResult_mentions h)))
  | inr h => exact lookup_insertSub_none h.1 (hnd c₀ (List.mem_cons_of_mem _ hc₀) u h.2)

/-- The eliminated row is equivalent to the pivot equation; every other row is rewritten. -/
theorem elimLinearStep_satisfies_iff (hlin : linearCombined c = some comb)
    (hmem : (v, coeff) ∈ comb) (w : Witness F) :
    Satisfies w (c :: rest) ↔
      Satisfies w (elimLinearStep subs rest comb v coeff).2 ∧
        w v = evalLC w (buildSolveResult comb v coeff) := by
  have hsolve := (buildSolveResult_iff (linearCombined_isSimplified hlin) hmem).2 w
  rw [satisfies_cons]
  constructor
  · rintro ⟨hc, h1, hr⟩
    have hv := hsolve.mp ((linearCombined_sound hlin h1).mp hc)
    refine ⟨⟨h1, fun c' hc' => ?_⟩, hv⟩
    obtain ⟨c₀, hc₀, rfl⟩ := List.mem_map.mp hc'
    exact (satisfiesConstraint_applySingleSub_of_eq hv c₀).mpr (hr c₀ hc₀)
  · rintro ⟨⟨h1, hr⟩, hv⟩
    refine ⟨(linearCombined_sound hlin h1).mpr (hsolve.mpr hv), h1, fun c₀ hc₀ => ?_⟩
    exact (satisfiesConstraint_applySingleSub_of_eq hv c₀).mp
      (hr _ (List.mem_map.mpr ⟨c₀, hc₀, rfl⟩))

/-- **Exact coupled equivalence of one eager step.** -/
theorem elimLinearStep_coupled (hlin : linearCombined c = some comb)
    (hmem : (v, coeff) ∈ comb) (hv : SubMap.lookup subs v = none) (w : Witness F) :
    (Satisfies w (c :: rest) ∧ SubMap.SatisfiesSub w subs) ↔
      (Satisfies w (elimLinearStep subs rest comb v coeff).2 ∧
        SubMap.SatisfiesSub w (elimLinearStep subs rest comb v coeff).1) := by
  rw [elimLinearStep_satisfies_iff (subs := subs) hlin hmem w]
  show _ ↔ _ ∧ SubMap.SatisfiesSub w (insertSub subs v _)
  rw [insertSub_satisfies_iff hv w]
  exact ⟨fun ⟨⟨a, b⟩, d⟩ => ⟨a, b, d⟩, fun ⟨a, b, d⟩ => ⟨⟨a, b⟩, d⟩⟩

/-- Completeness: a witness of the input satisfies the rewritten rows unchanged. -/
theorem elimLinearStep_complete (hlin : linearCombined c = some comb)
    (hmem : (v, coeff) ∈ comb) (w : Witness F) (hw : Satisfies w (c :: rest)) :
    Satisfies w (elimLinearStep subs rest comb v coeff).2 :=
  ((elimLinearStep_satisfies_iff (subs := subs) hlin hmem w).mp hw).1

/-- Soundness: one-pass reconstruction over the new map recovers a witness of the input. -/
theorem elimLinearStep_sound {numPub : Nat} (hlin : linearCombined c = some comb)
    (hmem : (v, coeff) ∈ comb) (hpub : numPub < v) (hv : SubMap.lookup subs v = none)
    (hc : SubMap.IsCanonical subs) (hp : SubMap.Protects numPub subs)
    (hnd : SubMap.NoDangling subs (c :: rest)) (w : Witness F)
    (hw : Satisfies w (elimLinearStep subs rest comb v coeff).2) :
    Satisfies (reconstructOnePass (elimLinearStep subs rest comb v coeff).1 w) (c :: rest) :=
  satisfies_reconstruct_of_coupled (elimLinearStep_isCanonical hlin hc hnd)
    (elimLinearStep_noDangling hlin hnd)
    (elimLinearStep_protects hpub hp Var.ONE (Nat.zero_le _))
    (fun w' hs hsub => (elimLinearStep_satisfies_iff (subs := subs) hlin hmem w').mpr
      ⟨hs, ((insertSub_satisfies_iff hv w').mp hsub).1⟩) w hw

/-- One eager elimination step is equisatisfiable. -/
theorem elimLinearStep_equisatisfiable {numPub : Nat} (hlin : linearCombined c = some comb)
    (hmem : (v, coeff) ∈ comb) (hpub : numPub < v) (hv : SubMap.lookup subs v = none)
    (hc : SubMap.IsCanonical subs) (hp : SubMap.Protects numPub subs)
    (hnd : SubMap.NoDangling subs (c :: rest)) :
    Equisatisfiable numPub (c :: rest) (elimLinearStep subs rest comb v coeff).2 :=
  equisatisfiable_of_reconstruct (elimLinearStep_protects hpub hp)
    (elimLinearStep_complete hlin hmem)
    (elimLinearStep_sound hlin hmem hpub hv hc hp hnd)

end ElimLinearStep

/-! ### (b) Per-cluster Gaussian elimination -/

/-- Move the last element to the front: what `swap_remove(i)` does to the tail `i+1..`. -/
def lastToFront {α : Type} : List α → List α
  | [] => []
  | x :: xs =>
    match lastToFront xs with
    | [] => [x]
    | l :: rest => l :: x :: rest

theorem mem_lastToFront {α : Type} (x : α) (l : List α) : x ∈ lastToFront l ↔ x ∈ l := by
  induction l with
  | nil => exact Iff.rfl
  | cons y ys ih =>
    unfold lastToFront
    split
    · next h =>
      rw [h] at ih
      simp only [List.mem_cons, List.not_mem_nil, or_false]
      constructor
      · exact Or.inl
      · rintro (h' | h')
        · exact h'
        · exact absurd (ih.mpr h') List.not_mem_nil
    · next l rest h =>
      rw [h] at ih
      simp only [List.mem_cons] at ih ⊢
      rw [← ih]
      constructor
      · rintro (h' | h' | h')
        · exact Or.inr (Or.inl h')
        · exact Or.inl h'
        · exact Or.inr (Or.inr h')
      · rintro (h' | h' | h')
        · exact Or.inr (Or.inl h')
        · exact Or.inl h'
        · exact Or.inr (Or.inr h')

theorem length_lastToFront {α : Type} (l : List α) : (lastToFront l).length = l.length := by
  induction l with
  | nil => rfl
  | cons y ys ih =>
    unfold lastToFront
    split
    · next h => rw [h] at ih; simp only [List.length_cons, ← ih, List.length_nil]
    · next l rest h => rw [h] at ih; simp only [List.length_cons] at ih ⊢; omega

/-- The barred set handed to the picker: `ONE`, `protected` and `local_protected`
(the wires already in `subs`). -/
def gaussBarred (prot : Var → Bool) (subs : SubMap F) (x : Var) : Bool :=
  decide (x = Var.ONE) || (prot x || SubMap.containsBool subs x)

omit [PrimeField F] in
theorem gaussBarred_false {prot : Var → Bool} {subs : SubMap F} {x : Var}
    (h : gaussBarred prot subs x = false) :
    x ≠ Var.ONE ∧ prot x = false ∧ SubMap.lookup subs x = none := by
  unfold gaussBarred SubMap.containsBool at h
  simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at h
  refine ⟨h.1, h.2.1, ?_⟩
  cases hl : SubMap.lookup subs x with
  | none => rfl
  | some r => rw [hl] at h; exact absurd h.2.2 (by simp)

/-- `for (i, lc) in zero_lcs.iter().enumerate()`: the first row with a pivot, split as
`pre ++ row :: post`. -/
def findPivotRow (pick : LC F → Option (Var × F)) :
    List (LC F) → Option (List (LC F) × LC F × List (LC F) × Var × F)
  | [] => none
  | r :: rs =>
    match pick r with
    | some (v, coeff) => some ([], r, rs, v, coeff)
    | none =>
      match findPivotRow pick rs with
      | some (pre, row, post, v, coeff) => some (r :: pre, row, post, v, coeff)
      | none => none

omit [PrimeField F] in
theorem findPivotRow_some {pick : LC F → Option (Var × F)} :
    ∀ {rows pre : List (LC F)} {row : LC F} {post : List (LC F)} {v : Var} {coeff : F},
      findPivotRow pick rows = some (pre, row, post, v, coeff) →
        rows = pre ++ row :: post ∧ pick row = some (v, coeff) := by
  intro rows
  induction rows with
  | nil => intro pre row post v coeff h; cases h
  | cons r rs ih =>
    intro pre row post v coeff h
    unfold findPivotRow at h
    split at h
    · next v' c' hp =>
      cases h
      exact ⟨rfl, hp⟩
    · split at h
      · next pre' row' post' v' c' hf =>
        cases h
        obtain ⟨hrows, hp⟩ := ih hf
        exact ⟨by rw [hrows]; rfl, hp⟩
      · cases h

omit [PrimeField F] in
theorem findPivotRow_none {pick : LC F → Option (Var × F)} :
    ∀ {rows : List (LC F)}, findPivotRow pick rows = none → ∀ r ∈ rows, pick r = none := by
  intro rows
  induction rows with
  | nil => intro _ r hr; cases hr
  | cons r rs ih =>
    intro h x hx
    unfold findPivotRow at h
    split at h
    · cases h
    · next hp =>
      split at h
      · cases h
      · next hf =>
        cases List.mem_cons.mp hx with
        | inl e => rw [e]; exact hp
        | inr m => exact ih hf x m

/-- The `loop { .. }` of `solve_cluster_linear`. -/
def gaussLoop (pick : (Var → Bool) → LC F → Option (Var × F)) (prot : Var → Bool) :
    Nat → SubMap F → List (LC F) → SubMap F × List (LC F)
  | 0, subs, rows => (subs, rows)
  | fuel + 1, subs, rows =>
    match findPivotRow (pick (gaussBarred prot subs)) rows with
    | none => (subs, rows)
    | some (pre, row, post, v, coeff) =>
      gaussLoop pick prot fuel (insertSub subs v (buildSolveResult row v coeff))
        ((pre ++ lastToFront post).map (applySingleSubLC v (buildSolveResult row v coeff)))

/-- Every row evaluates to zero. -/
def RowsSat (w : Witness F) (rows : List (LC F)) : Prop := ∀ r ∈ rows, evalLC w r = 0

/-- Loop invariant of `solve_cluster_linear`; `P` over-approximates the wires in play. -/
structure GaussInv (prot : Var → Bool) (P : Var → Prop) (subs : SubMap F)
    (rows : List (LC F)) : Prop where
  simplified : ∀ r ∈ rows, LC.IsSimplified r
  canonical : SubMap.IsCanonical subs
  keys : ∀ k, (SubMap.lookup subs k).isSome = true → prot k = false ∧ k ≠ Var.ONE
  rowsClean : ∀ r ∈ rows, ∀ u, LC.mentions r u → SubMap.lookup subs u = none
  rowsIn : ∀ r ∈ rows, ∀ u, LC.mentions r u → P u
  keysIn : ∀ k repl, SubMap.lookup subs k = some repl → P k ∧ ∀ u, LC.mentions repl u → P u

theorem gaussStep_inv {prot : Var → Bool} {P : Var → Prop} {subs : SubMap F}
    {rows rem : List (LC F)} {row : LC F} {v : Var} {coeff : F}
    (inv : GaussInv prot P subs rows) (hrows : ∀ x, x ∈ rows ↔ x = row ∨ x ∈ rem)
    (hmem : (v, coeff) ∈ row) (hb : gaussBarred prot subs v = false) :
    GaussInv prot P (insertSub subs v (buildSolveResult row v coeff))
      (rem.map (applySingleSubLC v (buildSolveResult row v coeff))) := by
  obtain ⟨hv1, hvp, _⟩ := gaussBarred_false hb
  have hrow : row ∈ rows := (hrows row).mpr (Or.inl rfl)
  have hrem : ∀ x, x ∈ rem → x ∈ rows := fun x hx => (hrows x).mpr (Or.inr hx)
  have hnv := buildSolveResult_not_mentions row v coeff
  have hreplS : ∀ u, LC.mentions (buildSolveResult row v coeff) u →
      SubMap.lookup subs u = none :=
    fun u hu => inv.rowsClean row hrow u (buildSolveResult_mentions hu)
  have hreplP : ∀ u, LC.mentions (buildSolveResult row v coeff) u → P u :=
    fun u hu => inv.rowsIn row hrow u (buildSolveResult_mentions hu)
  refine ⟨?_, insertSub_isCanonical inv.canonical hreplS hnv, ?_, ?_, ?_, ?_⟩
  · intro r' hr'
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hr'
    exact applySingleSubLC_isSimplified (inv.simplified r (hrem r hr))
  · intro k hk
    cases insertSub_isSome hk with
    | inl e => rw [← e]; exact ⟨hvp, hv1⟩
    | inr h => exact inv.keys k h
  · intro r' hr' u hu
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hr'
    cases applySingleSubLC_mentions hu with
    | inl h => exact lookup_insertSub_none (fun e => hnv (e ▸ h)) (hreplS u h)
    | inr h => exact lookup_insertSub_none h.1 (inv.rowsClean r (hrem r hr) u h.2)
  · intro r' hr' u hu
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hr'
    cases applySingleSubLC_mentions hu with
    | inl h => exact hreplP u h
    | inr h => exact inv.rowsIn r (hrem r hr) u h.2
  · intro k r hk
    rcases lookup_insertSub_some hk with ⟨e, rfl⟩ | ⟨_, r₀, hl, rfl⟩
    · exact ⟨e ▸ inv.rowsIn row hrow v ⟨coeff, hmem⟩, hreplP⟩
    · refine ⟨(inv.keysIn k r₀ hl).1, fun u hu => ?_⟩
      cases applySingleSubLC_mentions hu with
      | inl h => exact hreplP u h
      | inr h => exact (inv.keysIn k r₀ hl).2 u h.2

theorem gaussStep_iff {subs : SubMap F} {rows rem : List (LC F)} {row : LC F} {v : Var}
    {coeff : F} (hsimp : LC.IsSimplified row) (hrows : ∀ x, x ∈ rows ↔ x = row ∨ x ∈ rem)
    (hmem : (v, coeff) ∈ row) (hv : SubMap.lookup subs v = none) (w : Witness F) :
    (RowsSat w rows ∧ SubMap.SatisfiesSub w subs) ↔
      (RowsSat w (rem.map (applySingleSubLC v (buildSolveResult row v coeff))) ∧
        SubMap.SatisfiesSub w (insertSub subs v (buildSolveResult row v coeff))) := by
  have hsolve := (buildSolveResult_iff hsimp hmem).2 w
  rw [insertSub_satisfies_iff hv w]
  constructor
  · rintro ⟨hr, hs⟩
    have hv' := hsolve.mp (hr row ((hrows row).mpr (Or.inl rfl)))
    refine ⟨fun r' hr' => ?_, hv', hs⟩
    obtain ⟨r, hrm, rfl⟩ := List.mem_map.mp hr'
    rw [evalLC_applySingleSubLC_of_eq hv']
    exact hr r ((hrows r).mpr (Or.inr hrm))
  · rintro ⟨hr, hv', hs⟩
    refine ⟨fun r hrm => ?_, hs⟩
    cases (hrows r).mp hrm with
    | inl e => rw [e]; exact hsolve.mpr hv'
    | inr m =>
      rw [← evalLC_applySingleSubLC_of_eq hv' r]
      exact hr _ (List.mem_map.mpr ⟨r, m, rfl⟩)

omit [PrimeField F] in
theorem mem_swapRemove {pre post : List (LC F)} {row : LC F} (x : LC F) :
    x ∈ pre ++ row :: post ↔ x = row ∨ x ∈ pre ++ lastToFront post := by
  simp only [List.mem_append, List.mem_cons, mem_lastToFront]
  constructor
  · rintro (h | h | h)
    · exact Or.inr (Or.inl h)
    · exact Or.inl h
    · exact Or.inr (Or.inr h)
  · rintro (h | h | h)
    · exact Or.inr (Or.inl h)
    · exact Or.inl h
    · exact Or.inr (Or.inr h)

/-- The loop preserves its invariant and the coupled solution set, for any fuel. -/
theorem gaussLoop_spec {pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpick : PickPivotSpec pick) {prot : Var → Bool} {P : Var → Prop} :
    ∀ (fuel : Nat) (subs : SubMap F) (rows : List (LC F)), GaussInv prot P subs rows →
      GaussInv prot P (gaussLoop pick prot fuel subs rows).1
          (gaussLoop pick prot fuel subs rows).2 ∧
        ∀ w : Witness F, (RowsSat w rows ∧ SubMap.SatisfiesSub w subs) ↔
          (RowsSat w (gaussLoop pick prot fuel subs rows).2 ∧
            SubMap.SatisfiesSub w (gaussLoop pick prot fuel subs rows).1) := by
  intro fuel
  induction fuel with
  | zero => intro subs rows inv; exact ⟨inv, fun _ => Iff.rfl⟩
  | succ n ih =>
    intro subs rows inv
    unfold gaussLoop
    split
    · exact ⟨inv, fun _ => Iff.rfl⟩
    · next pre row post v coeff hf =>
      obtain ⟨hrows, hp⟩ := findPivotRow_some hf
      obtain ⟨hmem, hb⟩ := hpick _ _ _ _ hp
      have hmemRows : ∀ x, x ∈ rows ↔ x = row ∨ x ∈ pre ++ lastToFront post := by
        intro x
        rw [hrows]
        exact mem_swapRemove x
      have hsimp := inv.simplified row ((hmemRows row).mpr (Or.inl rfl))
      obtain ⟨hinv', hiff'⟩ := ih _ _ (gaussStep_inv inv hmemRows hmem hb)
      exact ⟨hinv', fun w =>
        (gaussStep_iff hsimp hmemRows hmem (gaussBarred_false hb).2.2 w).trans (hiff' w)⟩

/-- With fuel `rows.length` the loop stops by itself: no remaining row admits a pivot. -/
theorem gaussLoop_no_pivot_left (pick : (Var → Bool) → LC F → Option (Var × F))
    (prot : Var → Bool) :
    ∀ (fuel : Nat) (subs : SubMap F) (rows : List (LC F)), rows.length ≤ fuel →
      ∀ r ∈ (gaussLoop pick prot fuel subs rows).2,
        pick (gaussBarred prot (gaussLoop pick prot fuel subs rows).1) r = none := by
  intro fuel
  induction fuel with
  | zero =>
    intro subs rows hlen r hr
    have : rows = [] := List.eq_nil_of_length_eq_zero (Nat.le_zero.mp hlen)
    rw [show (gaussLoop pick prot 0 subs rows).2 = rows from rfl, this] at hr
    cases hr
  | succ n ih =>
    intro subs rows hlen
    unfold gaussLoop
    split
    · next hf => exact findPivotRow_none hf
    · next pre row post v coeff hf =>
      apply ih
      obtain ⟨hrows, _⟩ := findPivotRow_some hf
      rw [hrows] at hlen
      simp only [List.length_map, List.length_append, List.length_cons,
        length_lastToFront] at hlen ⊢
      omega

/-- The homogeneous row of a linear constraint, `(c_lc - other * k).simplify()`. -/
def clusterZeroLC (c : Constraint F) : Option (LC F) :=
  match isLinear c with
  | some (k, other, c_lc) => some (LC.simplify (LC.sub c_lc (LC.scale other k)))
  | none => none

/-- The linearised rows of a cluster. -/
def clusterRows (cluster : System F) : List (LC F) := cluster.filterMap clusterZeroLC

/-- Rows `is_linear` rejects flow straight to the residual. -/
def clusterNonlinear (cluster : System F) : System F :=
  cluster.filter (fun c => (isLinear c).isNone)

/-- A remaining row re-emitted as `1 * lc = 0`. -/
def rowConstraint (lc : LC F) : Constraint F := ⟨LC.fromConst 1, lc, LC.zero⟩

/-- Re-emission of the non-empty remaining rows. -/
def emitRows (rows : List (LC F)) : System F :=
  (rows.filter (fun lc => !lc.isEmpty)).map rowConstraint

/-- `solve_cluster_linear`. -/
def solveClusterLinear (pick : (Var → Bool) → LC F → Option (Var × F)) (prot : Var → Bool)
    (cluster : System F) : SubMap F × System F :=
  ((gaussLoop pick prot (clusterRows cluster).length [] (clusterRows cluster)).1,
    clusterNonlinear cluster ++
      emitRows (gaussLoop pick prot (clusterRows cluster).length [] (clusterRows cluster)).2)

/-- Every constraint of the cluster is linear (what `optimize_linear_clustered` passes). -/
def AllLinear (cluster : System F) : Prop := ∀ c ∈ cluster, (isLinear c).isSome = true

/-- The wires occurring in a system. -/
def SystemMentions (sys : System F) (u : Var) : Prop := ∃ c ∈ sys, Constraint.mentions c u

theorem clusterZeroLC_spec {c : Constraint F} {r : LC F} (h : clusterZeroLC c = some r) :
    LC.IsSimplified r ∧ (∀ u, LC.mentions r u → Constraint.mentions c u) ∧
      ∀ w : Witness F, w Var.ONE = 1 → (SatisfiesConstraint w c ↔ evalLC w r = 0) := by
  unfold clusterZeroLC at h
  split at h
  · next k other c_lc hlin =>
    cases h
    obtain ⟨ho, hcl⟩ := isLinear_mentions hlin
    refine ⟨simplify_isSimplified _, fun u hu => ?_, fun w h1 => ?_⟩
    · have hu' := simplify_mentions_subset _ _ hu
      unfold LC.sub at hu'
      rw [LC.mentions_append] at hu'
      cases hu' with
      | inl h => exact hcl u h
      | inr h =>
        obtain ⟨cf, hcf⟩ := h
        obtain ⟨⟨u', c'⟩, hm, he⟩ := List.mem_map.mp hcf
        cases he
        exact ho u ((scale_mentions _ _ _).mp ⟨c', hm⟩)
    · rw [isLinear_sound hlin h1, evalLC_simplify, evalLC_sub, evalLC_scale]
      generalize evalLC w other = x
      generalize evalLC w c_lc = y
      constructor <;> intro h <;> grind
  · cases h

theorem clusterZeroLC_isSome_of_linear {c : Constraint F} (h : (isLinear c).isSome = true) :
    ∃ r, clusterZeroLC c = some r := by
  unfold clusterZeroLC
  cases hl : isLinear c with
  | none => rw [hl] at h; cases h
  | some p => obtain ⟨k, other, c_lc⟩ := p; exact ⟨_, rfl⟩

theorem clusterZeroLC_none {c : Constraint F} (h : clusterZeroLC c = none) :
    (isLinear c).isNone = true := by
  unfold clusterZeroLC at h
  split at h
  · cases h
  · next hl => rw [hl]; rfl

/-- A cluster is its non-linear rows plus the vanishing of its linearised rows. -/
theorem cluster_sat_iff (cluster : System F) {w : Witness F} (h1 : w Var.ONE = 1) :
    (∀ c ∈ cluster, SatisfiesConstraint w c) ↔
      (∀ c ∈ clusterNonlinear cluster, SatisfiesConstraint w c) ∧
        RowsSat w (clusterRows cluster) := by
  constructor
  · intro h
    refine ⟨fun c hc => h c (List.mem_filter.mp hc).1, fun r hr => ?_⟩
    obtain ⟨c, hc, hz⟩ := List.mem_filterMap.mp hr
    exact ((clusterZeroLC_spec hz).2.2 w h1).mp (h c hc)
  · rintro ⟨hn, hr⟩ c hc
    cases hz : clusterZeroLC c with
    | none => exact hn c (List.mem_filter.mpr ⟨hc, clusterZeroLC_none hz⟩)
    | some r =>
      exact ((clusterZeroLC_spec hz).2.2 w h1).mpr (hr r (List.mem_filterMap.mpr ⟨c, hc, hz⟩))

theorem satisfiesConstraint_rowConstraint {w : Witness F} (h1 : w Var.ONE = 1) (lc : LC F) :
    SatisfiesConstraint w (rowConstraint lc) ↔ evalLC w lc = 0 := by
  unfold SatisfiesConstraint rowConstraint
  simp only [evalLC_fromConst w 1 h1, evalLC_zero]
  generalize evalLC w lc = x
  constructor <;> intro h <;> grind

theorem emitRows_sat_iff (rows : List (LC F)) {w : Witness F} (h1 : w Var.ONE = 1) :
    (∀ c ∈ emitRows rows, SatisfiesConstraint w c) ↔ RowsSat w rows := by
  unfold emitRows
  constructor
  · intro h r hr
    cases r with
    | nil => rfl
    | cons t ts =>
      exact (satisfiesConstraint_rowConstraint h1 _).mp
        (h _ (List.mem_map.mpr ⟨t :: ts, List.mem_filter.mpr ⟨hr, rfl⟩, rfl⟩))
  · intro h c hc
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hc
    exact (satisfiesConstraint_rowConstraint h1 r).mpr (h r (List.mem_filter.mp hr).1)

theorem rowConstraint_mentions {lc : LC F} {u : Var}
    (h : Constraint.mentions (rowConstraint lc) u) : u = Var.ONE ∨ LC.mentions lc u := by
  rcases h with h | h | h
  · obtain ⟨cf, hcf⟩ := h
    change (u, cf) ∈ (LC.fromConst (1 : F)) at hcf
    unfold LC.fromConst at hcf
    split at hcf
    · cases hcf
    · cases List.mem_singleton.mp hcf
      exact Or.inl rfl
  · exact Or.inr h
  · exact absurd h (LC.mentions_nil u)

theorem gaussInv_init (prot : Var → Bool) (cluster : System F) :
    GaussInv prot (SystemMentions cluster) ([] : SubMap F) (clusterRows cluster) where
  simplified := fun r hr => by
    obtain ⟨c, _, hz⟩ := List.mem_filterMap.mp hr
    exact (clusterZeroLC_spec hz).1
  canonical := fun k repl hk => by cases hk
  keys := fun k hk => by cases hk
  rowsClean := fun _ _ _ _ => rfl
  rowsIn := fun r hr u hu => by
    obtain ⟨c, hc, hz⟩ := List.mem_filterMap.mp hr
    exact ⟨c, hc, (clusterZeroLC_spec hz).2.1 u hu⟩
  keysIn := fun k repl hk => by cases hk

section SolveCluster

variable {pick : (Var → Bool) → LC F → Option (Var × F)} {prot : Var → Bool}

theorem solveClusterLinear_gaussInv (hpick : PickPivotSpec pick) (prot : Var → Bool)
    (cluster : System F) :
    GaussInv prot (SystemMentions cluster) (solveClusterLinear pick prot cluster).1
      (gaussLoop pick prot (clusterRows cluster).length [] (clusterRows cluster)).2 :=
  (gaussLoop_spec hpick _ _ _ (gaussInv_init prot cluster)).1

theorem solveClusterLinear_isCanonical (hpick : PickPivotSpec pick) (prot : Var → Bool)
    (cluster : System F) : SubMap.IsCanonical (solveClusterLinear pick prot cluster).1 :=
  (solveClusterLinear_gaussInv hpick prot cluster).canonical

/-- Only unprotected wires of the cluster are eliminated, never the constant wire. -/
theorem solveClusterLinear_keys (hpick : PickPivotSpec pick) (prot : Var → Bool)
    (cluster : System F) {k : Var}
    (hk : (SubMap.lookup (solveClusterLinear pick prot cluster).1 k).isSome = true) :
    prot k = false ∧ k ≠ Var.ONE ∧ SystemMentions cluster k := by
  have inv := solveClusterLinear_gaussInv hpick prot cluster
  obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp hk
  exact ⟨(inv.keys k hk).1, (inv.keys k hk).2, (inv.keysIn k r hr).1⟩

/-- Replacements only mention wires of the cluster. -/
theorem solveClusterLinear_vals (hpick : PickPivotSpec pick) (prot : Var → Bool)
    (cluster : System F) {k : Var} {repl : LC F}
    (hk : SubMap.lookup (solveClusterLinear pick prot cluster).1 k = some repl) :
    ∀ u, LC.mentions repl u → SystemMentions cluster u :=
  ((solveClusterLinear_gaussInv hpick prot cluster).keysIn k repl hk).2

theorem solveClusterLinear_protects (hpick : PickPivotSpec pick) {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true) (cluster : System F) :
    SubMap.Protects numPub (solveClusterLinear pick prot cluster).1 := by
  intro v hv
  cases hl : SubMap.lookup (solveClusterLinear pick prot cluster).1 v with
  | none => rfl
  | some r =>
    have hk := (solveClusterLinear_keys hpick prot cluster (k := v) (by rw [hl]; rfl)).1
    rw [hprot v hv] at hk
    cases hk

/-- **Exact coupled equivalence of `solve_cluster_linear`** (no linearity assumption). -/
theorem solveClusterLinear_coupled (hpick : PickPivotSpec pick) (prot : Var → Bool)
    (cluster : System F) (w : Witness F) :
    Satisfies w cluster ↔
      Satisfies w (solveClusterLinear pick prot cluster).2 ∧
        SubMap.SatisfiesSub w (solveClusterLinear pick prot cluster).1 := by
  have hiff := (gaussLoop_spec hpick (clusterRows cluster).length [] (clusterRows cluster)
    (gaussInv_init prot cluster)).2 w
  have hnil : SubMap.SatisfiesSub w ([] : SubMap F) := fun v lc h => by cases h
  constructor
  · rintro ⟨h1, h⟩
    obtain ⟨hn, hr⟩ := (cluster_sat_iff cluster h1).mp h
    obtain ⟨hr', hs'⟩ := hiff.mp ⟨hr, hnil⟩
    refine ⟨⟨h1, fun c hc => ?_⟩, hs'⟩
    cases List.mem_append.mp hc with
    | inl m => exact hn c m
    | inr m => exact (emitRows_sat_iff _ h1).mpr hr' c m
  · rintro ⟨⟨h1, h⟩, hs'⟩
    refine ⟨h1, (cluster_sat_iff cluster h1).mpr
      ⟨fun c hc => h c (List.mem_append_left _ hc), ?_⟩⟩
    exact (hiff.mpr ⟨(emitRows_sat_iff _ h1).mp
      (fun c hc => h c (List.mem_append_right _ hc)), hs'⟩).1

/-- No residual references an eliminated wire (for an all-linear cluster, which is what the
clustered optimizer passes; a non-linear row would be forwarded untouched). -/
theorem solveClusterLinear_noDangling (hpick : PickPivotSpec pick) (prot : Var → Bool)
    {cluster : System F} (hlin : AllLinear cluster) :
    SubMap.NoDangling (solveClusterLinear pick prot cluster).1
      (solveClusterLinear pick prot cluster).2 := by
  have inv := solveClusterLinear_gaussInv hpick prot cluster
  intro c hc u hu
  cases List.mem_append.mp hc with
  | inl m =>
    obtain ⟨hm, hnone⟩ := List.mem_filter.mp m
    have hs := hlin c hm
    cases hl : isLinear c with
    | none => rw [hl] at hs; cases hs
    | some p => rw [hl] at hnone; cases hnone
  | inr m =>
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp m
    cases rowConstraint_mentions hu with
    | inl e =>
      cases hl : SubMap.lookup (solveClusterLinear pick prot cluster).1 u with
      | none => rfl
      | some x => exact absurd e (inv.keys u (by rw [hl]; rfl)).2
    | inr h => exact inv.rowsClean r (List.mem_filter.mp hr).1 u h

/-- Completeness and reconstruction soundness of `solve_cluster_linear`. -/
theorem solveClusterLinear_sound_complete (hpick : PickPivotSpec pick) {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true) {cluster : System F}
    (hlin : AllLinear cluster) (w : Witness F) :
    (Satisfies w cluster →
        Satisfies w (solveClusterLinear pick prot cluster).2 ∧
          SubMap.SatisfiesSub w (solveClusterLinear pick prot cluster).1) ∧
      (Satisfies w (solveClusterLinear pick prot cluster).2 →
        Satisfies (reconstructOnePass (solveClusterLinear pick prot cluster).1 w) cluster) :=
  ⟨(solveClusterLinear_coupled hpick prot cluster w).mp,
    satisfies_reconstruct_of_coupled (solveClusterLinear_isCanonical hpick prot cluster)
      (solveClusterLinear_noDangling hpick prot hlin)
      (solveClusterLinear_protects hpick hprot cluster Var.ONE (Nat.zero_le _))
      (fun w' hs hsub => (solveClusterLinear_coupled hpick prot cluster w').mpr ⟨hs, hsub⟩) w⟩

theorem solveClusterLinear_equisatisfiable (hpick : PickPivotSpec pick) {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true) {cluster : System F}
    (hlin : AllLinear cluster) :
    Equisatisfiable numPub cluster (solveClusterLinear pick prot cluster).2 :=
  equisatisfiable_of_coupled (solveClusterLinear_isCanonical hpick prot cluster)
    (solveClusterLinear_noDangling hpick prot hlin)
    (solveClusterLinear_protects hpick hprot cluster)
    (solveClusterLinear_coupled hpick prot cluster)

end SolveCluster

/-! ### (c) Cluster independence -/

/-- Two row sets share no unprotected wire. -/
def VarsDisjoint (prot : Var → Bool) (A B : System F) : Prop :=
  ∀ a ∈ A, ∀ b ∈ B, ∀ v, Constraint.mentions a v → Constraint.mentions b v → prot v = true

/-- What `build_clusters_by_signal` guarantees: rows of different clusters share no
unprotected wire. -/
def ClustersDisjoint (prot : Var → Bool) (clusters : List (System F)) : Prop :=
  clusters.Pairwise (VarsDisjoint prot)

/-- A cluster together with the result of solving it. -/
structure ClusterPart (F : Type) where
  cluster : System F
  subs : SubMap F
  residual : System F

/-- What part (c) needs from a per-cluster solver. -/
structure ClusterSolved (prot : Var → Bool) (p : ClusterPart F) : Prop where
  keys : ∀ k, (SubMap.lookup p.subs k).isSome = true →
    prot k = false ∧ SystemMentions p.cluster k
  vals : ∀ k repl, SubMap.lookup p.subs k = some repl →
    ∀ u, LC.mentions repl u → SystemMentions p.cluster u
  canonical : SubMap.IsCanonical p.subs
  coupled : ∀ w, Satisfies w p.cluster ↔
    Satisfies w p.residual ∧ SubMap.SatisfiesSub w p.subs

/-- `round_subs`: the union of the per-cluster maps, in cluster order. -/
def mergedSubs (parts : List (ClusterPart F)) : SubMap F := (parts.map (·.subs)).flatten

/-- `residuals`: the concatenated per-cluster residuals. -/
def mergedResiduals (parts : List (ClusterPart F)) : System F :=
  (parts.map (·.residual)).flatten

/-- Next constraint set of `optimize_linear_clustered`: `round_subs` applied to the
non-linear survivors and to the residuals, then the trivial sweep. -/
def clusteredRoundSystem (parts : List (ClusterPart F)) (nonlin : System F) : System F :=
  retainNontrivial (applySubSystem (mergedSubs parts) (nonlin ++ mergedResiduals parts))

omit [PrimeField F] in
theorem VarsDisjoint.symm {prot : Var → Bool} {A B : System F} (h : VarsDisjoint prot A B) :
    VarsDisjoint prot B A :=
  fun b hb a ha v hbv hav => h a ha b hb v hav hbv

theorem pairwise_mem_cases {α : Type} {R : α → α → Prop} :
    ∀ {l : List α}, l.Pairwise R → ∀ {a b : α}, a ∈ l → b ∈ l → a = b ∨ R a b ∨ R b a := by
  intro l
  induction l with
  | nil => intro _ a b ha; cases ha
  | cons x xs ih =>
    intro h a b ha hb
    obtain ⟨hx, hxs⟩ := List.pairwise_cons.mp h
    cases List.mem_cons.mp ha with
    | inl ea =>
      cases List.mem_cons.mp hb with
      | inl eb => exact Or.inl (ea.trans eb.symm)
      | inr mb => exact Or.inr (Or.inl (ea ▸ hx b mb))
    | inr ma =>
      cases List.mem_cons.mp hb with
      | inl eb => exact Or.inr (Or.inr (eb ▸ hx a ma))
      | inr mb => exact ih hxs ma mb

omit [PrimeField F] in
theorem lookup_append (a b : SubMap F) (k : Var) :
    SubMap.lookup (a ++ b) k =
      match SubMap.lookup a k with
      | some r => some r
      | none => SubMap.lookup b k := by
  induction a with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨k', lc⟩ := t
    rw [List.cons_append, SubMap.lookup_cons, SubMap.lookup_cons]
    by_cases e : k' = k
    · rw [ite_pos_eq e, ite_pos_eq e]
    · rw [ite_neg_eq e, ite_neg_eq e]
      exact ih

omit [PrimeField F] in
theorem mergedSubs_cons (p : ClusterPart F) (ps : List (ClusterPart F)) :
    mergedSubs (p :: ps) = p.subs ++ mergedSubs ps := rfl

omit [PrimeField F] in
theorem lookup_mergedSubs_some {parts : List (ClusterPart F)} {k : Var} {r : LC F}
    (h : SubMap.lookup (mergedSubs parts) k = some r) :
    ∃ p ∈ parts, SubMap.lookup p.subs k = some r := by
  induction parts with
  | nil => cases h
  | cons p ps ih =>
    rw [mergedSubs_cons, lookup_append] at h
    cases hp : SubMap.lookup p.subs k with
    | some r' =>
      rw [hp] at h
      cases h
      exact ⟨p, List.mem_cons_self, hp⟩
    | none =>
      rw [hp] at h
      obtain ⟨q, hq, hl⟩ := ih h
      exact ⟨q, List.mem_cons_of_mem _ hq, hl⟩

omit [PrimeField F] in
theorem lookup_mergedSubs_none {parts : List (ClusterPart F)} {k : Var}
    (h : ∀ p ∈ parts, SubMap.lookup p.subs k = none) :
    SubMap.lookup (mergedSubs parts) k = none := by
  cases hl : SubMap.lookup (mergedSubs parts) k with
  | none => rfl
  | some r =>
    obtain ⟨p, hp, hpl⟩ := lookup_mergedSubs_some hl
    rw [h p hp] at hpl
    cases hpl

omit [PrimeField F] in
theorem lookup_mergedSubs_eq_none {parts : List (ClusterPart F)} {k : Var}
    (h : SubMap.lookup (mergedSubs parts) k = none) :
    ∀ p ∈ parts, SubMap.lookup p.subs k = none := by
  induction parts with
  | nil => intro p hp; cases hp
  | cons x xs ih =>
    intro p hp
    rw [mergedSubs_cons, lookup_append] at h
    cases hx : SubMap.lookup x.subs k with
    | some r' => rw [hx] at h; cases h
    | none =>
      rw [hx] at h
      cases List.mem_cons.mp hp with
      | inl e => rw [e]; exact hx
      | inr m => exact ih h p m

omit [PrimeField F] in
theorem mem_mergedResiduals {parts : List (ClusterPart F)} {c : Constraint F} :
    c ∈ mergedResiduals parts ↔ ∃ p ∈ parts, c ∈ p.residual := by
  unfold mergedResiduals
  rw [List.mem_flatten]
  constructor
  · rintro ⟨l, hl, hc⟩
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hl
    exact ⟨p, hp, hc⟩
  · rintro ⟨p, hp, hc⟩
    exact ⟨p.residual, List.mem_map.mpr ⟨p, hp, rfl⟩, hc⟩

/-- A wire of one cluster is never eliminated by the solver of a disjoint cluster. -/
theorem ClusterSolved.lookup_none_of_disjoint {prot : Var → Bool} {p q : ClusterPart F}
    (hq : ClusterSolved prot q) (hd : VarsDisjoint prot p.cluster q.cluster) {u : Var}
    (hu : SystemMentions p.cluster u) : SubMap.lookup q.subs u = none := by
  cases hl : SubMap.lookup q.subs u with
  | none => rfl
  | some r =>
    obtain ⟨hpf, b, hb, hbu⟩ := hq.keys u (by rw [hl]; rfl)
    obtain ⟨a, ha, hau⟩ := hu
    rw [hd a ha b hb u hau hbu] at hpf
    cases hpf

/-- (c.1) Disjoint clusters eliminate disjoint sets of wires. -/
theorem clusterSubs_disjoint {prot : Var → Bool} {p q : ClusterPart F}
    (hp : ClusterSolved prot p) (hq : ClusterSolved prot q)
    (hd : VarsDisjoint prot p.cluster q.cluster) : SubMap.Disjoint p.subs q.subs :=
  fun v lc h => hq.lookup_none_of_disjoint hd (hp.keys v (by rw [h]; rfl)).2

/-- (c.2) No replacement of one cluster mentions a wire eliminated by another. -/
theorem clusterSubs_noBackEdge {prot : Var → Bool} {p q : ClusterPart F}
    (hp : ClusterSolved prot p) (hq : ClusterSolved prot q)
    (hd : VarsDisjoint prot p.cluster q.cluster) : SubMap.NoBackEdge q.subs p.subs :=
  fun k repl h u hu => hq.lookup_none_of_disjoint hd (hp.vals k repl h u hu)

section Merged

variable {prot : Var → Bool} {parts : List (ClusterPart F)}

omit [PrimeField F] in
theorem parts_cases (hdisj : ClustersDisjoint prot (parts.map (·.cluster)))
    {p q : ClusterPart F} (hp : p ∈ parts) (hq : q ∈ parts) :
    p = q ∨ VarsDisjoint prot p.cluster q.cluster := by
  have h := pairwise_mem_cases (List.pairwise_map.mp hdisj) hp hq
  rcases h with h | h | h
  · exact Or.inl h
  · exact Or.inr h
  · exact Or.inr h.symm

/-- The merged map restricted to one cluster's keys is that cluster's map. -/
theorem lookup_mergedSubs_of_mem (hdisj : ClustersDisjoint prot (parts.map (·.cluster)))
    (hsolved : ∀ p ∈ parts, ClusterSolved prot p) {p : ClusterPart F} (hp : p ∈ parts)
    {k : Var} {r : LC F} (h : SubMap.lookup p.subs k = some r) :
    SubMap.lookup (mergedSubs parts) k = some r := by
  cases hl : SubMap.lookup (mergedSubs parts) k with
  | none =>
    have hn := lookup_mergedSubs_eq_none hl p hp
    rw [h] at hn
    cases hn
  | some r' =>
    obtain ⟨q, hq, hql⟩ := lookup_mergedSubs_some hl
    cases parts_cases hdisj hp hq with
    | inl e =>
      rw [← e, h] at hql
      rw [hql]
    | inr hd =>
      have := clusterSubs_disjoint (hsolved p hp) (hsolved q hq) hd k r h
      rw [this] at hql
      cases hql

/-- (c.2) **The merged map is immediately canonical.** -/
theorem mergedSubs_isCanonical (hdisj : ClustersDisjoint prot (parts.map (·.cluster)))
    (hsolved : ∀ p ∈ parts, ClusterSolved prot p) : SubMap.IsCanonical (mergedSubs parts) := by
  intro k repl hk u hu
  obtain ⟨p, hp, hpl⟩ := lookup_mergedSubs_some hk
  apply lookup_mergedSubs_none
  intro q hq
  cases parts_cases hdisj hp hq with
  | inl e => rw [← e]; exact (hsolved p hp).canonical k repl hpl u hu
  | inr hd => exact clusterSubs_noBackEdge (hsolved p hp) (hsolved q hq) hd k repl hpl u hu

theorem mergedSubs_protects {numPub : Nat} (hprot : ∀ v, v ≤ numPub → prot v = true)
    (hsolved : ∀ p ∈ parts, ClusterSolved prot p) :
    SubMap.Protects numPub (mergedSubs parts) := by
  intro v hv
  apply lookup_mergedSubs_none
  intro p hp
  cases hl : SubMap.lookup p.subs v with
  | none => rfl
  | some r =>
    have hk := ((hsolved p hp).keys v (by rw [hl]; rfl)).1
    rw [hprot v hv] at hk
    cases hk

/-- Satisfying the merged map is satisfying every cluster's map. -/
theorem mergedSubs_satisfies_iff (hdisj : ClustersDisjoint prot (parts.map (·.cluster)))
    (hsolved : ∀ p ∈ parts, ClusterSolved prot p) (w : Witness F) :
    SubMap.SatisfiesSub w (mergedSubs parts) ↔
      ∀ p ∈ parts, SubMap.SatisfiesSub w p.subs := by
  constructor
  · intro h p hp v lc hl
    exact h v lc (lookup_mergedSubs_of_mem hdisj hsolved hp hl)
  · intro h v lc hl
    obtain ⟨p, hp, hpl⟩ := lookup_mergedSubs_some hl
    exact h p hp v lc hpl

/-- (c.3) **Exact coupled equivalence of the clustered round.** -/
theorem clusteredRound_coupled (hdisj : ClustersDisjoint prot (parts.map (·.cluster)))
    (hsolved : ∀ p ∈ parts, ClusterSolved prot p) {linearSys : System F}
    (hpart : ∀ c, c ∈ linearSys ↔ ∃ p ∈ parts, c ∈ p.cluster) (nonlin : System F)
    (w : Witness F) :
    Satisfies w (nonlin ++ linearSys) ↔
      Satisfies w (clusteredRoundSystem parts nonlin) ∧
        SubMap.SatisfiesSub w (mergedSubs parts) := by
  unfold clusteredRoundSystem
  rw [satisfies_retainNontrivial_iff]
  constructor
  · intro hw
    obtain ⟨hn, h1, hl⟩ := (satisfies_append w _ _).mp hw
    have hparts : ∀ p ∈ parts, Satisfies w p.residual ∧ SubMap.SatisfiesSub w p.subs :=
      fun p hp => ((hsolved p hp).coupled w).mp
        ⟨h1, fun c hc => hl c ((hpart c).mpr ⟨p, hp, hc⟩)⟩
    have hsub := (mergedSubs_satisfies_iff hdisj hsolved w).mpr (fun p hp => (hparts p hp).2)
    refine ⟨(satisfies_applySubSystem_of_satisfies hsub _).mpr
      ((satisfies_append w _ _).mpr ⟨hn, h1, fun c hc => ?_⟩), hsub⟩
    obtain ⟨p, hp, hcp⟩ := mem_mergedResiduals.mp hc
    exact (hparts p hp).1.2 c hcp
  · rintro ⟨hs, hsub⟩
    obtain ⟨hn, h1, hr⟩ := (satisfies_append w _ _).mp
      ((satisfies_applySubSystem_of_satisfies hsub _).mp hs)
    refine (satisfies_append w _ _).mpr ⟨hn, h1, fun c hc => ?_⟩
    obtain ⟨p, hp, hcp⟩ := (hpart c).mp hc
    exact (((hsolved p hp).coupled w).mpr
      ⟨⟨h1, fun c' hc' => hr c' (mem_mergedResiduals.mpr ⟨p, hp, hc'⟩)⟩,
        (mergedSubs_satisfies_iff hdisj hsolved w).mp hsub p hp⟩).2 c hcp

/-- No constraint of the next round references a wire eliminated this round. -/
theorem clusteredRound_noDangling (hdisj : ClustersDisjoint prot (parts.map (·.cluster)))
    (hsolved : ∀ p ∈ parts, ClusterSolved prot p) (nonlin : System F) :
    SubMap.NoDangling (mergedSubs parts) (clusteredRoundSystem parts nonlin) :=
  fun c hc => applySubSystem_noDangling (mergedSubs_isCanonical hdisj hsolved) _ c
    (List.mem_filter.mp hc).1

/-- (c.3) Completeness and reconstruction soundness of the clustered round. -/
theorem clusteredRound_sound_complete {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true)
    (hdisj : ClustersDisjoint prot (parts.map (·.cluster)))
    (hsolved : ∀ p ∈ parts, ClusterSolved prot p) {linearSys : System F}
    (hpart : ∀ c, c ∈ linearSys ↔ ∃ p ∈ parts, c ∈ p.cluster) (nonlin : System F)
    (w : Witness F) :
    (Satisfies w (nonlin ++ linearSys) →
        Satisfies w (clusteredRoundSystem parts nonlin) ∧
          SubMap.SatisfiesSub w (mergedSubs parts)) ∧
      (Satisfies w (clusteredRoundSystem parts nonlin) →
        Satisfies (reconstructOnePass (mergedSubs parts) w) (nonlin ++ linearSys)) :=
  ⟨(clusteredRound_coupled hdisj hsolved hpart nonlin w).mp,
    satisfies_reconstruct_of_coupled (mergedSubs_isCanonical hdisj hsolved)
      (clusteredRound_noDangling hdisj hsolved nonlin)
      (mergedSubs_protects hprot hsolved Var.ONE (Nat.zero_le _))
      (fun w' hs hsub => (clusteredRound_coupled hdisj hsolved hpart nonlin w').mpr
        ⟨hs, hsub⟩) w⟩

/-- (c.3) **The clustered round is equisatisfiable.** -/
theorem clusteredRound_equisatisfiable {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true)
    (hdisj : ClustersDisjoint prot (parts.map (·.cluster)))
    (hsolved : ∀ p ∈ parts, ClusterSolved prot p) {linearSys : System F}
    (hpart : ∀ c, c ∈ linearSys ↔ ∃ p ∈ parts, c ∈ p.cluster) (nonlin : System F) :
    Equisatisfiable numPub (nonlin ++ linearSys) (clusteredRoundSystem parts nonlin) :=
  equisatisfiable_of_coupled (mergedSubs_isCanonical hdisj hsolved)
    (clusteredRound_noDangling hdisj hsolved nonlin) (mergedSubs_protects hprot hsolved)
    (clusteredRound_coupled hdisj hsolved hpart nonlin)

end Merged

/-- `solve_clusters_ordered`: solve every cluster with `solve_cluster_linear`. -/
def solveClusters (pick : (Var → Bool) → LC F → Option (Var × F)) (prot : Var → Bool)
    (clusters : List (System F)) : List (ClusterPart F) :=
  clusters.map (fun cl =>
    ⟨cl, (solveClusterLinear pick prot cl).1, (solveClusterLinear pick prot cl).2⟩)

/-- `solve_cluster_linear` meets the per-cluster contract of part (c). -/
theorem solveClusterLinear_clusterSolved {pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpick : PickPivotSpec pick) (prot : Var → Bool) (cluster : System F) :
    ClusterSolved prot
      ⟨cluster, (solveClusterLinear pick prot cluster).1,
        (solveClusterLinear pick prot cluster).2⟩ where
  keys := fun _ hk =>
    ⟨(solveClusterLinear_keys hpick prot cluster hk).1,
      (solveClusterLinear_keys hpick prot cluster hk).2.2⟩
  vals := fun _ _ hk => solveClusterLinear_vals hpick prot cluster hk
  canonical := solveClusterLinear_isCanonical hpick prot cluster
  coupled := solveClusterLinear_coupled hpick prot cluster

/-- **End-to-end clustered Gauss round**: Union-Find-disjoint clusters, each solved by
`solve_cluster_linear` with any admissible picker, merged and applied. -/
theorem clusteredGaussRound_equisatisfiable {pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpick : PickPivotSpec pick) {prot : Var → Bool} {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true) {clusters : List (System F)}
    (hdisj : ClustersDisjoint prot clusters) {linearSys : System F}
    (hpart : ∀ c, c ∈ linearSys ↔ ∃ cl ∈ clusters, c ∈ cl) (nonlin : System F) :
    Equisatisfiable numPub (nonlin ++ linearSys)
        (clusteredRoundSystem (solveClusters pick prot clusters) nonlin) ∧
      SubMap.IsCanonical (mergedSubs (solveClusters pick prot clusters)) ∧
      SubMap.NoDangling (mergedSubs (solveClusters pick prot clusters))
        (clusteredRoundSystem (solveClusters pick prot clusters) nonlin) := by
  have hmap : (solveClusters pick prot clusters).map (·.cluster) = clusters := by
    unfold solveClusters
    rw [List.map_map]
    exact List.map_id' clusters
  have hdisj' : ClustersDisjoint prot ((solveClusters pick prot clusters).map (·.cluster)) := by
    rw [hmap]
    exact hdisj
  have hsolved : ∀ p ∈ solveClusters pick prot clusters, ClusterSolved prot p := by
    intro p hp
    obtain ⟨cl, _, rfl⟩ := List.mem_map.mp hp
    exact solveClusterLinear_clusterSolved hpick prot cl
  have hpart' : ∀ c, c ∈ linearSys ↔ ∃ p ∈ solveClusters pick prot clusters, c ∈ p.cluster := by
    intro c
    rw [hpart c]
    constructor
    · rintro ⟨cl, hcl, hc⟩
      exact ⟨_, List.mem_map.mpr ⟨cl, hcl, rfl⟩, hc⟩
    · rintro ⟨p, hp, hc⟩
      obtain ⟨cl, hcl, rfl⟩ := List.mem_map.mp hp
      exact ⟨cl, hcl, hc⟩
  exact ⟨clusteredRound_equisatisfiable hprot hdisj' hsolved hpart' nonlin,
    mergedSubs_isCanonical hdisj' hsolved, clusteredRound_noDangling hdisj' hsolved nonlin⟩

/-! ### (d) Greedy batch round -/

/-- `round_protected` during the scan: `ONE`, the protected wires, the wires eliminated in
earlier rounds (`all_subs.keys()`) and the wires claimed so far this round. -/
def greedyBarred (prot : Var → Bool) (allSubs roundSubs : SubMap F) (x : Var) : Bool :=
  decide (x = Var.ONE) ||
    (prot x || (SubMap.containsBool allSubs x || SubMap.containsBool roundSubs x))

/-- The scan of one greedy round: every row is solved from its *original* form; a solved row
is dropped (`remove_mask`) and its pivot recorded in `round_subs`. Returns
`(round_subs, kept rows)`. -/
def greedyScan (pick : (Var → Bool) → LC F → Option (Var × F)) (prot : Var → Bool)
    (allSubs : SubMap F) : SubMap F → System F → SubMap F × System F
  | rs, [] => (rs, [])
  | rs, c :: rest =>
    match linearCombined c with
    | some comb =>
      match pick (greedyBarred prot allSubs rs) comb with
      | some (v, coeff) =>
        greedyScan pick prot allSubs ((v, buildSolveResult comb v coeff) :: rs) rest
      | none =>
        ((greedyScan pick prot allSubs rs rest).1,
          c :: (greedyScan pick prot allSubs rs rest).2)
    | none =>
      ((greedyScan pick prot allSubs rs rest).1, c :: (greedyScan pick prot allSubs rs rest).2)

/-- One round of `optimize_linear`: scan, apply `round_subs` to the kept rows, sweep trivial
rows, compose `round_subs` into `all_subs`. Returns `(all_subs', constraints')`. -/
def greedyBatchRound (pick : (Var → Bool) → LC F → Option (Var × F)) (prot : Var → Bool)
    (allSubs : SubMap F) (sys : System F) : SubMap F × System F :=
  (composeSubs allSubs (greedyScan pick prot allSubs [] sys).1,
    retainNontrivial (applySubSystem (greedyScan pick prot allSubs [] sys).1
      (greedyScan pick prot allSubs [] sys).2))

/-- `fuel` rounds of the greedy loop. -/
def greedyBatchRounds (pick : (Var → Bool) → LC F → Option (Var × F)) (prot : Var → Bool) :
    Nat → SubMap F → System F → SubMap F × System F
  | 0, allSubs, sys => (allSubs, sys)
  | fuel + 1, allSubs, sys =>
    greedyBatchRounds pick prot fuel (greedyBatchRound pick prot allSubs sys).1
      (greedyBatchRound pick prot allSubs sys).2

omit [PrimeField F] in
theorem greedyBarred_false {prot : Var → Bool} {allSubs rs : SubMap F} {x : Var}
    (h : greedyBarred prot allSubs rs x = false) :
    prot x = false ∧ SubMap.lookup allSubs x = none ∧ SubMap.lookup rs x = none := by
  unfold greedyBarred SubMap.containsBool at h
  simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at h
  refine ⟨h.2.1, ?_, ?_⟩
  · cases hl : SubMap.lookup allSubs x with
    | none => rfl
    | some r => rw [hl] at h; exact absurd h.2.2.1 (by simp)
  · cases hl : SubMap.lookup rs x with
    | none => rfl
    | some r => rw [hl] at h; exact absurd h.2.2.2 (by simp)

section Greedy

variable {pick : (Var → Bool) → LC F → Option (Var × F)} {prot : Var → Bool}
  {allSubs : SubMap F}

/-- The scan only claims unprotected wires not eliminated in earlier rounds, and replaces the
dropped rows by exactly their pivot equations. -/
theorem greedyScan_spec (hpick : PickPivotSpec pick) :
    ∀ (sys : System F) (rs : SubMap F),
      (∀ k, (SubMap.lookup (greedyScan pick prot allSubs rs sys).1 k).isSome = true →
        (SubMap.lookup rs k).isSome = true ∨
          (prot k = false ∧ SubMap.lookup allSubs k = none)) ∧
      ∀ w : Witness F, w Var.ONE = 1 →
        (((∀ c ∈ sys, SatisfiesConstraint w c) ∧ SubMap.SatisfiesSub w rs) ↔
          ((∀ c ∈ (greedyScan pick prot allSubs rs sys).2, SatisfiesConstraint w c) ∧
            SubMap.SatisfiesSub w (greedyScan pick prot allSubs rs sys).1)) := by
  intro sys
  induction sys with
  | nil =>
    intro rs
    exact ⟨fun k hk => Or.inl hk, fun w _ => Iff.rfl⟩
  | cons c rest ih =>
    intro rs
    have hkeep :
        (∀ k, (SubMap.lookup (greedyScan pick prot allSubs rs rest).1 k).isSome = true →
          (SubMap.lookup rs k).isSome = true ∨
            (prot k = false ∧ SubMap.lookup allSubs k = none)) ∧
        ∀ w : Witness F, w Var.ONE = 1 →
          (((∀ c' ∈ c :: rest, SatisfiesConstraint w c') ∧ SubMap.SatisfiesSub w rs) ↔
            ((∀ c' ∈ c :: (greedyScan pick prot allSubs rs rest).2, SatisfiesConstraint w c') ∧
              SubMap.SatisfiesSub w (greedyScan pick prot allSubs rs rest).1)) := by
      refine ⟨(ih rs).1, fun w h1 => ?_⟩
      have hi := (ih rs).2 w h1
      simp only [List.forall_mem_cons]
      constructor
      · rintro ⟨⟨hc, hr⟩, hs⟩
        obtain ⟨a, b⟩ := hi.mp ⟨hr, hs⟩
        exact ⟨⟨hc, a⟩, b⟩
      · rintro ⟨⟨hc, hr⟩, hs⟩
        obtain ⟨a, b⟩ := hi.mpr ⟨hr, hs⟩
        exact ⟨⟨hc, a⟩, b⟩
    unfold greedyScan
    split
    · next comb hlin =>
      split
      · next v coeff hp =>
        obtain ⟨hmem, hb⟩ := hpick _ _ _ _ hp
        obtain ⟨hvp, hva, hvr⟩ := greedyBarred_false hb
        obtain ⟨hkeys, hiff⟩ := ih ((v, buildSolveResult comb v coeff) :: rs)
        refine ⟨fun k hk => ?_, fun w h1 => ?_⟩
        · cases hkeys k hk with
          | inl h =>
            rw [SubMap.lookup_cons] at h
            by_cases e : v = k
            · exact Or.inr (e ▸ ⟨hvp, hva⟩)
            · rw [ite_neg_eq e] at h
              exact Or.inl h
          | inr h => exact Or.inr h
        · rw [← hiff w h1, satisfiesSub_cons_iff hvr w]
          have hsolve := (buildSolveResult_iff (linearCombined_isSimplified hlin) hmem).2 w
          have hc := linearCombined_sound (w := w) hlin h1
          simp only [List.forall_mem_cons]
          constructor
          · rintro ⟨⟨h, hr⟩, hs⟩
            exact ⟨hr, hsolve.mp (hc.mp h), hs⟩
          · rintro ⟨hr, hv, hs⟩
            exact ⟨⟨hc.mpr (hsolve.mpr hv), hr⟩, hs⟩
      · exact hkeep
    · exact hkeep

theorem greedyScan_keys (hpick : PickPivotSpec pick) (sys : System F) {k : Var}
    (hk : (SubMap.lookup (greedyScan pick prot allSubs [] sys).1 k).isSome = true) :
    prot k = false ∧ SubMap.lookup allSubs k = none := by
  cases (greedyScan_spec hpick sys []).1 k hk with
  | inl h => cases h
  | inr h => exact h

/-- This round's pivots are disjoint from the wires eliminated in earlier rounds. -/
theorem greedyScan_disjoint (hpick : PickPivotSpec pick) (sys : System F) :
    SubMap.Disjoint allSubs (greedyScan pick prot allSubs [] sys).1 := by
  intro v lc h
  cases hl : SubMap.lookup (greedyScan pick prot allSubs [] sys).1 v with
  | none => rfl
  | some r =>
    have := (greedyScan_keys hpick sys (k := v) (by rw [hl]; rfl)).2
    rw [this] at h
    cases h

/-- **Coupled system equivalence of one greedy batch round.** The round's map may chain or
cycle, so no reconstruction claim is made: a witness satisfies the input rows and the old map
iff it satisfies the surviving rows and the new map. -/
theorem greedyBatchRound_coupled (hpick : PickPivotSpec pick) (sys : System F)
    (w : Witness F) :
    (Satisfies w sys ∧ SubMap.SatisfiesSub w allSubs) ↔
      (Satisfies w (greedyBatchRound pick prot allSubs sys).2 ∧
        SubMap.SatisfiesSub w (greedyBatchRound pick prot allSubs sys).1) := by
  unfold greedyBatchRound
  simp only
  rw [satisfies_retainNontrivial_iff, composeSubs_satisfies_iff (greedyScan_disjoint hpick sys)]
  have hnil : SubMap.SatisfiesSub w ([] : SubMap F) := fun v lc h => by cases h
  constructor
  · rintro ⟨⟨h1, hs⟩, ha⟩
    obtain ⟨hk, hr⟩ := ((greedyScan_spec hpick sys []).2 w h1).mp ⟨hs, hnil⟩
    exact ⟨(satisfies_applySubSystem_of_satisfies hr _).mpr ⟨h1, hk⟩, ha, hr⟩
  · rintro ⟨hs, ha, hr⟩
    obtain ⟨h1, hk⟩ := (satisfies_applySubSystem_of_satisfies hr _).mp hs
    exact ⟨⟨h1, (((greedyScan_spec hpick sys []).2 w h1).mpr ⟨hk, hr⟩).1⟩, ha⟩

/-- Starting from the empty map: the original rows are equivalent to the surviving rows plus
the substitution equations. -/
theorem greedyBatchRound_coupled_init (hpick : PickPivotSpec pick) (orig : System F)
    (w : Witness F) :
    Satisfies w orig ↔
      Satisfies w (greedyBatchRound pick prot [] orig).2 ∧
        SubMap.SatisfiesSub w (greedyBatchRound pick prot [] orig).1 := by
  rw [← greedyBatchRound_coupled hpick orig w]
  exact ⟨fun h => ⟨h, fun v lc hl => by cases hl⟩, fun h => h.1⟩

/-- The accumulated map never eliminates the constant wire or a public input. -/
theorem greedyBatchRound_protects (hpick : PickPivotSpec pick) {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true) (hp : SubMap.Protects numPub allSubs)
    (sys : System F) :
    SubMap.Protects numPub (greedyBatchRound pick prot allSubs sys).1 := by
  intro v hv
  show SubMap.lookup (composeSubs allSubs _) v = none
  rw [lookup_composeSubs_of_none _ (hp v hv)]
  cases hl : SubMap.lookup (greedyScan pick prot allSubs [] sys).1 v with
  | none => rfl
  | some r =>
    have := (greedyScan_keys hpick sys (k := v) (by rw [hl]; rfl)).1
    rw [hprot v hv] at this
    cases this

/-- The coupled equivalence is an invariant of the whole greedy loop. -/
theorem greedyBatchRounds_coupled (hpick : PickPivotSpec pick) :
    ∀ (fuel : Nat) (allSubs : SubMap F) (sys : System F) (w : Witness F),
      (Satisfies w sys ∧ SubMap.SatisfiesSub w allSubs) ↔
        (Satisfies w (greedyBatchRounds pick prot fuel allSubs sys).2 ∧
          SubMap.SatisfiesSub w (greedyBatchRounds pick prot fuel allSubs sys).1) := by
  intro fuel
  induction fuel with
  | zero => intro allSubs sys w; exact Iff.rfl
  | succ n ih =>
    intro allSubs sys w
    exact (greedyBatchRound_coupled hpick sys w).trans (ih _ _ w)

/-- **Greedy loop, from the empty map**: `orig` holds iff the surviving rows and every
substitution equation hold. This is the input contract of cycle flattening (Phase 1B.2). -/
theorem greedyBatchRounds_coupled_init (hpick : PickPivotSpec pick) (fuel : Nat)
    (orig : System F) (w : Witness F) :
    Satisfies w orig ↔
      Satisfies w (greedyBatchRounds pick prot fuel [] orig).2 ∧
        SubMap.SatisfiesSub w (greedyBatchRounds pick prot fuel [] orig).1 := by
  rw [← greedyBatchRounds_coupled hpick fuel [] orig w]
  exact ⟨fun h => ⟨h, fun v lc hl => by cases hl⟩, fun h => h.1⟩

theorem greedyBatchRounds_protects (hpick : PickPivotSpec pick) {numPub : Nat}
    (hprot : ∀ v, v ≤ numPub → prot v = true) :
    ∀ (fuel : Nat) (allSubs : SubMap F) (sys : System F), SubMap.Protects numPub allSubs →
      SubMap.Protects numPub (greedyBatchRounds pick prot fuel allSubs sys).1 := by
  intro fuel
  induction fuel with
  | zero => intro allSubs sys hp; exact hp
  | succ n ih =>
    intro allSubs sys hp
    exact ih _ _ (greedyBatchRound_protects hpick hprot hp sys)

end Greedy

end Achronyme.Optimize
