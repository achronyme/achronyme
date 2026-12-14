import Achronyme.R1CS.Simplify

/-
  Phase 1A.2b — substitution primitives.

  Models `constraints/src/r1cs_optimize/substitution.rs`:
  `apply_single_substitution_in_place`, `apply_substitution_in_place`,
  `apply_substitution_to_constraint_in_place`, `build_solve_result` and
  `compose_substitution_maps`, together with the one-pass witness reconstruction
  that the substitution map induces.

  Modelling notes.
  * `SubstitutionMap<F>` is an `FxHashMap<usize, LinearCombination<F>>`; here it is an
    association list with first-match lookup. Every statement is phrased through
    `SubMap.lookup`, so it only depends on the finite map the list denotes.
  * Rust pushes `coeff * rep_coeff`; `LC.scale` produces `rep_coeff * coeff`. The two
    agree because field multiplication is commutative.
  * `apply_substitution_to_constraint_in_place` first tests whether the whole constraint
    references a substituted wire and then rewrites the three LCs, each of which repeats
    the test on its own terms. The outer test is therefore a pure optimisation and the
    function equals the component-wise `applySubLC`.
-/

namespace Achronyme.R1CS

open Achronyme.Field

/-- Finite substitution map `wire ↦ replacement` (`SubstitutionMap<F>`). -/
abbrev SubMap (F : Type) := List (Var × LC F)

section Structural

variable {F : Type}

/-- `subs.get(&v)`: the first binding of `v`. -/
def SubMap.lookup : SubMap F → Var → Option (LC F)
  | [], _ => none
  | (k, repl) :: rest, v => if k = v then some repl else SubMap.lookup rest v

/-- `subs.contains_key(&v)`. -/
def SubMap.containsBool (subs : SubMap F) (v : Var) : Bool := (SubMap.lookup subs v).isSome

/-- `v` is in the domain of the substitution map. -/
def SubMap.mem (v : Var) (subs : SubMap F) : Prop := (SubMap.lookup subs v).isSome = true

/-- No surviving constraint mentions a substituted wire. -/
def SubMap.NoDangling (subs : SubMap F) (sys : System F) : Prop :=
  ∀ c ∈ sys, ∀ v, Constraint.mentions c v → SubMap.lookup subs v = none

/-- One-hop canonical map: no replacement mentions a substituted wire
(the shape produced by `IncrementalCollapse` and `solve_cluster_linear`). -/
def SubMap.IsCanonical (subs : SubMap F) : Prop :=
  ∀ k repl, SubMap.lookup subs k = some repl →
    ∀ v, LC.mentions repl v → SubMap.lookup subs v = none

/-- The constant wire and the public inputs are never substituted. -/
def SubMap.Protects (numPub : Nat) (subs : SubMap F) : Prop :=
  ∀ v, v ≤ numPub → SubMap.lookup subs v = none

/-- The two maps eliminate disjoint sets of wires. -/
def SubMap.Disjoint (earlier later : SubMap F) : Prop :=
  ∀ v lc, SubMap.lookup earlier v = some lc → SubMap.lookup later v = none

/-- No replacement of `later` mentions a wire eliminated by `earlier`. -/
def SubMap.NoBackEdge (earlier later : SubMap F) : Prop :=
  ∀ k repl, SubMap.lookup later k = some repl →
    ∀ v, LC.mentions repl v → SubMap.lookup earlier v = none

/-- Overwrite one wire of a witness. -/
def updateWitness (w : Witness F) (v : Var) (val : F) : Witness F :=
  fun x => if x = v then val else w x

theorem SubMap.lookup_nil (v : Var) : SubMap.lookup ([] : SubMap F) v = none := rfl

theorem SubMap.lookup_cons (k : Var) (repl : LC F) (rest : SubMap F) (v : Var) :
    SubMap.lookup ((k, repl) :: rest) v = if k = v then some repl else SubMap.lookup rest v :=
  rfl

theorem SubMap.containsBool_iff (subs : SubMap F) (v : Var) :
    SubMap.containsBool subs v = true ↔ SubMap.mem v subs := Iff.rfl

theorem SubMap.mem_iff (subs : SubMap F) (v : Var) :
    SubMap.mem v subs ↔ ∃ repl, SubMap.lookup subs v = some repl :=
  Option.isSome_iff_exists

theorem updateWitness_self (w : Witness F) (v : Var) (val : F) :
    updateWitness w v val v = val := by
  simp only [updateWitness, ↓reduceIte]

theorem updateWitness_of_ne (w : Witness F) {v x : Var} (val : F) (h : x ≠ v) :
    updateWitness w v val x = w x := by
  simp only [updateWitness, h, ↓reduceIte]

end Structural

variable {F : Type} [PrimeField F]

/-- Every substituted wire equals its replacement under `w`. -/
def SubMap.SatisfiesSub (w : Witness F) (subs : SubMap F) : Prop :=
  ∀ v lc, SubMap.lookup subs v = some lc → w v = evalLC w lc

/-- One forward pass of witness reconstruction: every eliminated wire is recomputed from
its replacement, evaluated over the *input* witness. -/
def reconstructOnePass (subs : SubMap F) (w : Witness F) : Witness F :=
  fun v =>
    match SubMap.lookup subs v with
    | some repl => evalLC w repl
    | none => w v

theorem reconstructOnePass_of_some {subs : SubMap F} {v : Var} {repl : LC F} (w : Witness F)
    (h : SubMap.lookup subs v = some repl) : reconstructOnePass subs w v = evalLC w repl := by
  simp only [reconstructOnePass, h]

theorem reconstructOnePass_of_none {subs : SubMap F} {v : Var} (w : Witness F)
    (h : SubMap.lookup subs v = none) : reconstructOnePass subs w v = w v := by
  simp only [reconstructOnePass, h]

/-- A witness that already satisfies the substitutions is a fixed point of reconstruction. -/
theorem reconstructOnePass_eq_self {subs : SubMap F} {w : Witness F}
    (h : SubMap.SatisfiesSub w subs) : reconstructOnePass subs w = w := by
  funext v
  cases hl : SubMap.lookup subs v with
  | none => exact reconstructOnePass_of_none w hl
  | some repl => rw [reconstructOnePass_of_some w hl]; exact (h v repl hl).symm

/-- For a canonical map, one pass yields a witness satisfying every substitution. -/
theorem reconstructOnePass_satisfies {subs : SubMap F} (hc : SubMap.IsCanonical subs)
    (w : Witness F) : SubMap.SatisfiesSub (reconstructOnePass subs w) subs := by
  intro v lc h
  rw [reconstructOnePass_of_some w h]
  apply evalLC_congr
  intro u hu
  exact (reconstructOnePass_of_none w (hc v lc h u hu)).symm

/-- Reconstruction never touches the constant wire or the public inputs. -/
theorem reconstructOnePass_publicAgreement {numPub : Nat} {subs : SubMap F}
    (hp : SubMap.Protects numPub subs) (w : Witness F) :
    PublicAgreement numPub w (reconstructOnePass subs w) :=
  fun v hv => (reconstructOnePass_of_none w (hp v hv)).symm

theorem scale_mentions (l : LC F) (s : F) (v : Var) :
    LC.mentions (LC.scale l s) v ↔ LC.mentions l v := by
  unfold LC.mentions LC.scale
  constructor
  · rintro ⟨c, h⟩
    obtain ⟨⟨u, c'⟩, hm, he⟩ := List.mem_map.mp h
    have he' : (u, c' * s) = (v, c) := he
    cases he'
    exact ⟨c', hm⟩
  · rintro ⟨c, h⟩
    exact ⟨c * s, List.mem_map.mpr ⟨(v, c), h, rfl⟩⟩

/-! ### `apply_single_substitution_in_place` -/

/-- Term rewriting loop of `apply_single_substitution_in_place` (before `simplify`). -/
def substTermsSingle (v : Var) (repl : LC F) : LC F → LC F
  | [] => []
  | (u, c) :: rest =>
    if u = v then LC.scale repl c ++ substTermsSingle v repl rest
    else (u, c) :: substTermsSingle v repl rest

/-- `apply_single_substitution_in_place`: untouched when `lc` does not reference `v`. -/
def applySingleSubLC (v : Var) (repl : LC F) (lc : LC F) : LC F :=
  if LC.mentionsBool lc v = true then LC.simplify (substTermsSingle v repl lc) else lc

theorem evalLC_substTermsSingle (w : Witness F) (v : Var) (repl lc : LC F) :
    evalLC w (substTermsSingle v repl lc) =
      evalLC (updateWitness w v (evalLC w repl)) lc := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨u, c⟩ := t
    unfold substTermsSingle
    split
    · next h =>
      subst h
      rw [evalLC_append, evalLC_scale, ih, evalLC_cons, updateWitness_self]
      grind
    · next h =>
      rw [evalLC_cons, ih, evalLC_cons, updateWitness_of_ne w _ h]

/-- Substituting `v ↦ repl` syntactically is evaluating with `v` overwritten by `repl`. -/
theorem evalLC_applySingleSubLC (w : Witness F) (v : Var) (repl lc : LC F) :
    evalLC w (applySingleSubLC v repl lc) =
      evalLC (updateWitness w v (evalLC w repl)) lc := by
  unfold applySingleSubLC
  split
  · rw [evalLC_simplify, evalLC_substTermsSingle]
  · next h =>
    apply evalLC_congr
    intro u hu
    have hne : u ≠ v := fun e => h ((LC.mentionsBool_iff lc v).mpr (e ▸ hu))
    exact (updateWitness_of_ne w _ hne).symm

theorem substTermsSingle_mentions (v : Var) (repl lc : LC F) (u : Var) :
    LC.mentions (substTermsSingle v repl lc) u →
      LC.mentions repl u ∨ (u ≠ v ∧ LC.mentions lc u) := by
  induction lc with
  | nil => exact fun h => absurd h (LC.mentions_nil u)
  | cons t rest ih =>
    obtain ⟨x, c⟩ := t
    unfold substTermsSingle
    split
    · next hx =>
      intro h
      rw [LC.mentions_append, scale_mentions] at h
      simp only [LC.mentions_cons]
      grind
    · next hx =>
      intro h
      simp only [LC.mentions_cons] at h ⊢
      grind

/-- The pivot disappears as soon as its replacement does not mention it. -/
theorem applySingleSubLC_not_mentions {v : Var} {repl : LC F} (lc : LC F)
    (h : ¬ LC.mentions repl v) : ¬ LC.mentions (applySingleSubLC v repl lc) v := by
  unfold applySingleSubLC
  split
  · intro hm
    cases substTermsSingle_mentions v repl lc v (simplify_mentions_subset _ _ hm) with
    | inl h' => exact h h'
    | inr h' => exact h'.1 rfl
  · next hb => exact fun hm => hb ((LC.mentionsBool_iff lc v).mpr hm)

/-! ### `apply_substitution_in_place` -/

/-- Term rewriting loop of `apply_substitution_in_place` (before `simplify`). -/
def substTerms (subs : SubMap F) : LC F → LC F
  | [] => []
  | (u, c) :: rest =>
    match SubMap.lookup subs u with
    | some repl => LC.scale repl c ++ substTerms subs rest
    | none => (u, c) :: substTerms subs rest

/-- `lc_references_any_substitution_var`. -/
def lcReferencesSub (subs : SubMap F) (lc : LC F) : Bool :=
  lc.any (fun t => SubMap.containsBool subs t.1)

/-- `apply_substitution_in_place`, including its
`subs.is_empty() || !lc_references_any_substitution_var(lc, subs)` early return. -/
def applySubLC (subs : SubMap F) (lc : LC F) : LC F :=
  if subs.isEmpty = true ∨ lcReferencesSub subs lc = false then lc
  else LC.simplify (substTerms subs lc)

/-- `apply_substitution_to_constraint_in_place`. -/
def applySubConstraint (subs : SubMap F) (c : Constraint F) : Constraint F :=
  ⟨applySubLC subs c.a, applySubLC subs c.b, applySubLC subs c.c⟩

/-- The per-round constraint sweep. -/
def applySubSystem (subs : SubMap F) (sys : System F) : System F :=
  sys.map (applySubConstraint subs)

omit [PrimeField F] in
/-- On the early-return path no term of `lc` is substituted. -/
theorem applySubLC_fast {subs : SubMap F} {lc : LC F}
    (h : subs.isEmpty = true ∨ lcReferencesSub subs lc = false) :
    ∀ v, LC.mentions lc v → SubMap.lookup subs v = none := by
  rintro v ⟨c, hc⟩
  cases h with
  | inl he => rw [List.isEmpty_iff.mp he]; rfl
  | inr hr =>
    unfold lcReferencesSub at hr
    have hv := List.any_eq_false.mp hr (v, c) hc
    unfold SubMap.containsBool at hv
    cases hl : SubMap.lookup subs v with
    | none => rfl
    | some repl => rw [hl] at hv; exact absurd rfl hv

theorem evalLC_substTerms (w : Witness F) (subs : SubMap F) (lc : LC F) :
    evalLC w (substTerms subs lc) = evalLC (reconstructOnePass subs w) lc := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨u, c⟩ := t
    unfold substTerms
    split
    · next repl h =>
      rw [evalLC_append, evalLC_scale, ih, evalLC_cons, reconstructOnePass_of_some w h]
      grind
    · next h =>
      rw [evalLC_cons, ih, evalLC_cons, reconstructOnePass_of_none w h]

/-- **Syntactic substitution is one-pass witness reconstruction.** -/
theorem evalLC_applySubLC_reconstruct (w : Witness F) (subs : SubMap F) (lc : LC F) :
    evalLC w (applySubLC subs lc) = evalLC (reconstructOnePass subs w) lc := by
  unfold applySubLC
  split
  · next h =>
    exact evalLC_congr _ _ _
      (fun v hv => (reconstructOnePass_of_none w (applySubLC_fast h v hv)).symm)
  · rw [evalLC_simplify, evalLC_substTerms]

/-- Substitution preserves the value under any witness that satisfies the substitutions. -/
theorem evalLC_applySubLC_of_satisfies {w : Witness F} {subs : SubMap F}
    (h : SubMap.SatisfiesSub w subs) (lc : LC F) :
    evalLC w (applySubLC subs lc) = evalLC w lc := by
  rw [evalLC_applySubLC_reconstruct, reconstructOnePass_eq_self h]

/-- A witness satisfies the rewritten constraint iff its reconstruction satisfies the
original one. (No hypothesis on the constant wire is needed at the constraint level.) -/
theorem satisfiesConstraint_applySub_reconstruct (w : Witness F) (subs : SubMap F)
    (c : Constraint F) :
    SatisfiesConstraint w (applySubConstraint subs c) ↔
      SatisfiesConstraint (reconstructOnePass subs w) c := by
  show evalLC w (applySubLC subs c.a) * evalLC w (applySubLC subs c.b)
      = evalLC w (applySubLC subs c.c) ↔ _
  rw [evalLC_applySubLC_reconstruct, evalLC_applySubLC_reconstruct,
    evalLC_applySubLC_reconstruct]
  exact Iff.rfl

theorem satisfiesConstraint_applySub_of_satisfies {w : Witness F} {subs : SubMap F}
    (h : SubMap.SatisfiesSub w subs) (c : Constraint F) :
    SatisfiesConstraint w (applySubConstraint subs c) ↔ SatisfiesConstraint w c := by
  rw [satisfiesConstraint_applySub_reconstruct, reconstructOnePass_eq_self h]

/-- System-level version; here the constant wire must not be substituted. -/
theorem satisfies_applySubSystem_reconstruct (w : Witness F) {subs : SubMap F}
    (sys : System F) (hone : SubMap.lookup subs Var.ONE = none) :
    Satisfies w (applySubSystem subs sys) ↔ Satisfies (reconstructOnePass subs w) sys := by
  unfold Satisfies
  rw [reconstructOnePass_of_none w hone]
  constructor
  · rintro ⟨h1, h⟩
    exact ⟨h1, fun c hc => (satisfiesConstraint_applySub_reconstruct w subs c).mp
      (h _ (List.mem_map.mpr ⟨c, hc, rfl⟩))⟩
  · rintro ⟨h1, h⟩
    refine ⟨h1, fun c' hc' => ?_⟩
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hc'
    exact (satisfiesConstraint_applySub_reconstruct w subs c).mpr (h c hc)

theorem substTerms_mentions (subs : SubMap F) (lc : LC F) (v : Var) :
    LC.mentions (substTerms subs lc) v →
      (LC.mentions lc v ∧ SubMap.lookup subs v = none) ∨
        ∃ k repl, SubMap.lookup subs k = some repl ∧ LC.mentions repl v := by
  induction lc with
  | nil => exact fun h => absurd h (LC.mentions_nil v)
  | cons t rest ih =>
    obtain ⟨u, c⟩ := t
    unfold substTerms
    split
    · next repl hl =>
      intro h
      rw [LC.mentions_append, scale_mentions] at h
      cases h with
      | inl h => exact Or.inr ⟨u, repl, hl, h⟩
      | inr h =>
        cases ih h with
        | inl h' => exact Or.inl ⟨(LC.mentions_cons _ _ _).mpr (Or.inr h'.1), h'.2⟩
        | inr h' => exact Or.inr h'
    · next hl =>
      intro h
      cases (LC.mentions_cons _ _ _).mp h with
      | inl e =>
        have e' : u = v := e
        subst e'
        exact Or.inl ⟨(LC.mentions_cons _ _ _).mpr (Or.inl rfl), hl⟩
      | inr h =>
        cases ih h with
        | inl h' => exact Or.inl ⟨(LC.mentions_cons _ _ _).mpr (Or.inr h'.1), h'.2⟩
        | inr h' => exact Or.inr h'

/-- Every wire of the rewritten LC is an unsubstituted wire of the input or comes from a
replacement. -/
theorem applySubLC_mentions {subs : SubMap F} {lc : LC F} {v : Var}
    (h : LC.mentions (applySubLC subs lc) v) :
    (LC.mentions lc v ∧ SubMap.lookup subs v = none) ∨
      ∃ k repl, SubMap.lookup subs k = some repl ∧ LC.mentions repl v := by
  unfold applySubLC at h
  split at h
  · next hf => exact Or.inl ⟨h, applySubLC_fast hf v h⟩
  · exact substTerms_mentions subs lc v (simplify_mentions_subset _ _ h)

/-- With a canonical map, the rewritten LC mentions no substituted wire. -/
theorem applySubLC_no_dangling {subs : SubMap F} (hc : SubMap.IsCanonical subs) (lc : LC F) :
    ∀ v, LC.mentions (applySubLC subs lc) v → SubMap.lookup subs v = none := by
  intro v hm
  cases applySubLC_mentions hm with
  | inl h => exact h.2
  | inr h =>
    obtain ⟨k, repl, hl, hr⟩ := h
    exact hc k repl hl v hr

theorem applySubSystem_noDangling {subs : SubMap F} (hc : SubMap.IsCanonical subs)
    (sys : System F) : SubMap.NoDangling subs (applySubSystem subs sys) := by
  intro c' hc' v hm
  obtain ⟨c, _, rfl⟩ := List.mem_map.mp hc'
  rcases hm with h | h | h
  · exact applySubLC_no_dangling hc c.a v h
  · exact applySubLC_no_dangling hc c.b v h
  · exact applySubLC_no_dangling hc c.c v h

/-! ### `build_solve_result` -/

/-- `build_solve_result`: `(-targetCoeff)⁻¹ * (every term whose wire is not targetVar)`. -/
def buildSolveResult (lc : LC F) (targetVar : Var) (targetCoeff : F) : LC F :=
  LC.scale (lc.filter (fun t => t.1 != targetVar)) ((-targetCoeff)⁻¹)

theorem buildSolveResult_not_mentions (lc : LC F) (targetVar : Var) (targetCoeff : F) :
    ¬ LC.mentions (buildSolveResult lc targetVar targetCoeff) targetVar := by
  unfold buildSolveResult
  rw [scale_mentions]
  rintro ⟨c, hc⟩
  have h := (List.mem_filter.mp hc).2
  simp at h

theorem buildSolveResult_mentions {lc : LC F} {targetVar : Var} {targetCoeff : F} {v : Var}
    (h : LC.mentions (buildSolveResult lc targetVar targetCoeff) v) : LC.mentions lc v := by
  unfold buildSolveResult at h
  rw [scale_mentions] at h
  obtain ⟨c, hc⟩ := h
  exact ⟨c, (List.mem_filter.mp hc).1⟩

/-- In canonical form the pivot occurs once, so it splits off the evaluation. -/
theorem evalLC_filter_ne_of_mem (w : Witness F) {lc : LC F} (hs : LC.IsSimplified lc)
    {v : Var} {c : F} (hm : (v, c) ∈ lc) :
    evalLC w lc = c * w v + evalLC w (lc.filter (fun t => t.1 != v)) := by
  induction lc with
  | nil => cases hm
  | cons t rest ih =>
    obtain ⟨v', c'⟩ := t
    obtain ⟨_, hlt, hrest⟩ := (isSimplified_cons_iff v' c' rest).mp hs
    cases List.mem_cons.mp hm with
    | inl e =>
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj e
      have hself : rest.filter (fun t => t.1 != v) = rest := by
        apply List.filter_eq_self.mpr
        intro t ht
        have hvt := hlt t ht
        show (t.1 != v) = true
        exact bne_iff_ne.mpr (Nat.ne_of_gt hvt)
      rw [List.filter_cons_of_neg (by simp), hself]
      rfl
    | inr m =>
      have hne : v' ≠ v := Nat.ne_of_lt (hlt _ m)
      rw [List.filter_cons_of_pos (by simpa using hne), evalLC_cons, evalLC_cons, ih hrest m]
      grind

/-- **Soundness of `solve_for_variable`, for any pivot choice.** If `(targetVar, targetCoeff)`
is a term of the canonical `lc`, then the pivot coefficient is invertible and `lc = 0` is
equivalent to `targetVar = build_solve_result(lc, targetVar, targetCoeff)`. -/
theorem buildSolveResult_iff {lc : LC F} {targetVar : Var} {targetCoeff : F}
    (hs : LC.IsSimplified lc) (hm : (targetVar, targetCoeff) ∈ lc) :
    targetCoeff ≠ 0 ∧ ∀ w : Witness F,
      (evalLC w lc = 0 ↔
        w targetVar = evalLC w (buildSolveResult lc targetVar targetCoeff)) := by
  have hc : targetCoeff ≠ 0 := isSimplified_coeff_ne_zero hs hm
  refine ⟨hc, fun w => ?_⟩
  have hn : -targetCoeff ≠ 0 := fun h => hc (PrimeField.neg_eq_zero_iff.mp h)
  have hinv := PrimeField.mul_inv_cancel _ hn
  unfold buildSolveResult
  rw [evalLC_scale, evalLC_filter_ne_of_mem w hs hm]
  generalize (-targetCoeff)⁻¹ = i at hinv ⊢
  generalize evalLC w (lc.filter (fun t => t.1 != targetVar)) = r
  generalize w targetVar = x
  constructor <;> intro h <;> grind

theorem scale_isSimplified {l : LC F} (h : LC.IsSimplified l) {s : F} (hs : s ≠ 0) :
    LC.IsSimplified (LC.scale l s) := by
  induction l with
  | nil => exact isSimplified_nil
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    obtain ⟨hc, hlt, hrest⟩ := (isSimplified_cons_iff v c rest).mp h
    show LC.IsSimplified ((v, c * s) :: LC.scale rest s)
    refine (isSimplified_cons_iff _ _ _).mpr ⟨?_, ?_, ih hrest⟩
    · intro h0
      cases PrimeField.mul_eq_zero_iff.mp h0 with
      | inl h0 => exact hc h0
      | inr h0 => exact hs h0
    · intro t ht
      obtain ⟨c', hc'⟩ := (scale_mentions rest s t.1).mp ⟨t.2, ht⟩
      exact hlt (t.1, c') hc'

/-- The solved expression of a canonical LC is canonical (no re-simplification needed). -/
theorem buildSolveResult_isSimplified {lc : LC F} {targetVar : Var} {targetCoeff : F}
    (hs : LC.IsSimplified lc) (hc : targetCoeff ≠ 0) :
    LC.IsSimplified (buildSolveResult lc targetVar targetCoeff) := by
  unfold buildSolveResult
  apply scale_isSimplified
  · exact ⟨hs.1.sublist List.filter_sublist, fun t ht => hs.2 t (List.mem_filter.mp ht).1⟩
  · exact PrimeField.inv_ne_zero (fun h => hc (PrimeField.neg_eq_zero_iff.mp h))

/-! ### `compose_substitution_maps` -/

/-- `compose_substitution_maps`: rewrite every `earlier` replacement with `later`, then add
the `later` bindings. (Rust asserts the domains are disjoint; in the list model an
`earlier` binding would shadow a clashing `later` one.) -/
def composeSubs (earlier later : SubMap F) : SubMap F :=
  earlier.map (fun e => (e.1, applySubLC later e.2)) ++ later

theorem composeSubs_cons (k : Var) (lc : LC F) (rest later : SubMap F) :
    composeSubs ((k, lc) :: rest) later = (k, applySubLC later lc) :: composeSubs rest later :=
  rfl

theorem lookup_composeSubs (earlier later : SubMap F) (v : Var) :
    SubMap.lookup (composeSubs earlier later) v =
      match SubMap.lookup earlier v with
      | some lc => some (applySubLC later lc)
      | none => SubMap.lookup later v := by
  induction earlier with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨k, lc⟩ := t
    rw [composeSubs_cons, SubMap.lookup_cons, SubMap.lookup_cons]
    by_cases h : k = v
    · simp only [h, ↓reduceIte]
    · simp only [h, ↓reduceIte]
      exact ih

theorem lookup_composeSubs_of_some {earlier : SubMap F} {v : Var} {lc : LC F}
    (later : SubMap F) (h : SubMap.lookup earlier v = some lc) :
    SubMap.lookup (composeSubs earlier later) v = some (applySubLC later lc) := by
  rw [lookup_composeSubs, h]

theorem lookup_composeSubs_of_none {earlier : SubMap F} {v : Var} (later : SubMap F)
    (h : SubMap.lookup earlier v = none) :
    SubMap.lookup (composeSubs earlier later) v = SubMap.lookup later v := by
  rw [lookup_composeSubs, h]

/-- One pass over the composed map is the `later` pass followed by the `earlier` pass. -/
theorem reconstructOnePass_composeSubs (earlier later : SubMap F) (w : Witness F) :
    reconstructOnePass (composeSubs earlier later) w =
      reconstructOnePass earlier (reconstructOnePass later w) := by
  funext v
  cases he : SubMap.lookup earlier v with
  | some lc =>
    rw [reconstructOnePass_of_some w (lookup_composeSubs_of_some later he),
      reconstructOnePass_of_some _ he, evalLC_applySubLC_reconstruct]
  | none =>
    rw [reconstructOnePass_of_none _ he]
    cases hl : SubMap.lookup later v with
    | some lc =>
      rw [reconstructOnePass_of_some w ((lookup_composeSubs_of_none later he).trans hl),
        reconstructOnePass_of_some w hl]
    | none =>
      rw [reconstructOnePass_of_none w ((lookup_composeSubs_of_none later he).trans hl),
        reconstructOnePass_of_none w hl]

/-- Under disjoint domains, satisfying the composed map is satisfying both maps. -/
theorem composeSubs_satisfies_iff {earlier later : SubMap F}
    (hdisj : SubMap.Disjoint earlier later) (w : Witness F) :
    SubMap.SatisfiesSub w (composeSubs earlier later) ↔
      SubMap.SatisfiesSub w earlier ∧ SubMap.SatisfiesSub w later := by
  constructor
  · intro hcomp
    have hl : SubMap.SatisfiesSub w later := by
      intro v lc h
      have hne : SubMap.lookup earlier v = none := by
        cases he : SubMap.lookup earlier v with
        | none => rfl
        | some x => rw [hdisj v x he] at h; cases h
      exact hcomp v lc ((lookup_composeSubs_of_none later hne).trans h)
    refine ⟨?_, hl⟩
    intro v lc h
    rw [hcomp v _ (lookup_composeSubs_of_some later h), evalLC_applySubLC_of_satisfies hl]
  · rintro ⟨he, hl⟩ v lc h
    cases hev : SubMap.lookup earlier v with
    | none =>
      rw [lookup_composeSubs_of_none later hev] at h
      exact hl v lc h
    | some x =>
      rw [lookup_composeSubs_of_some later hev] at h
      cases h
      rw [evalLC_applySubLC_of_satisfies hl]
      exact he v x hev

/-- Composition of canonical maps is canonical when `later` has no back-edge into the
wires eliminated by `earlier`. -/
theorem composeSubs_isCanonical {earlier later : SubMap F}
    (he : SubMap.IsCanonical earlier) (hl : SubMap.IsCanonical later)
    (hback : SubMap.NoBackEdge earlier later) :
    SubMap.IsCanonical (composeSubs earlier later) := by
  intro k repl hk v hv
  cases hek : SubMap.lookup earlier k with
  | none =>
    rw [lookup_composeSubs_of_none later hek] at hk
    rw [lookup_composeSubs_of_none later (hback k repl hk v hv)]
    exact hl k repl hk v hv
  | some lc =>
    rw [lookup_composeSubs_of_some later hek] at hk
    cases hk
    cases applySubLC_mentions hv with
    | inl h =>
      rw [lookup_composeSubs_of_none later (he k lc hek v h.1)]
      exact h.2
    | inr h =>
      obtain ⟨k', r', hl', hm'⟩ := h
      rw [lookup_composeSubs_of_none later (hback k' r' hl' v hm')]
      exact hl k' r' hl' v hm'

end Achronyme.R1CS
