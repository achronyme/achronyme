import Achronyme.Optimize.LinearElim

/-
  Phase 3 (pre-work) — `Mul` + `AssertEq` emission-time peephole.

  Models the zero-fill-in, one-instruction peephole that rewrites the adjacent pair

      a * b = m          (`Mul`, fresh output wire `m`)
      m = rhs            (`AssertEq`)

  into the single constraint `a * b = rhs`, where `rhs` is strictly degree-1
  (`0`, a constant `c`, another wire `u`, or `-u`).

  Modelling notes.
  * The emitted stream is `prior ++ [mul, eq] ++ rest`. `prior` never references the fresh
    wire `m`; `rest` may (a later instruction can still read `%m`), in which case the backend
    rebinds `lc_map[m] := rhs`, i.e. every later occurrence of `m` is replaced by `rhs`
    (`applySingleSubSystem m rhs rest`).
  * `AssertEq` is orientation-agnostic. Every core lemma is stated for an arbitrary equality
    row `e` that is equivalent to `w m = evalLC w rhs`; the two `enforce_equal` orientations
    are the instances `Constraint.eq (LC.fromVar m) rhs` and `Constraint.eq rhs (LC.fromVar m)`.
  * Equisatisfiability only needs "`m` is private and unreferenced by `a`, `b`, `rhs`,
    `prior`"; `IsDeg1Rhs` is what makes the rewrite *fill-in free* (`mulAssertEq_no_fill_in`)
    and it implies the `rhs` side condition by itself (`IsDeg1Rhs.not_mentions`).
-/

namespace Achronyme.Optimize

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-! ### Strictly degree-1 right-hand sides -/

/-- `rhs` is a strictly degree-1 replacement for the wire `m`: `m = 0`, `m = c`, `m = u` or
`m = -u` with `u ≠ m`. -/
def IsDeg1Rhs (m : Var) (rhs : LC F) : Prop :=
  rhs = [] ∨ (∃ c : F, rhs = [(Var.ONE, c)]) ∨
    ∃ u : Var, u ≠ m ∧ (rhs = [(u, 1)] ∨ rhs = [(u, -1)])

omit [PrimeField F] in
theorem mentions_singleton {u : Var} {c : F} {x : Var} (h : LC.mentions [(u, c)] x) : u = x := by
  rcases (LC.mentions_cons _ _ _).mp h with e | e
  · exact e
  · exact absurd e (LC.mentions_nil x)

/-- A degree-1 right-hand side has at most one term. -/
theorem IsDeg1Rhs.length_le_one {m : Var} {rhs : LC F} (h : IsDeg1Rhs m rhs) :
    rhs.length ≤ 1 := by
  rcases h with h | ⟨c, h⟩ | ⟨u, _, h | h⟩ <;> subst h
  · exact Nat.zero_le _
  · exact Nat.le_refl _
  · exact Nat.le_refl _
  · exact Nat.le_refl _

/-- **Zero fill-in**: the merged constraint `a * b = rhs` has no more terms in its `C` slot
than the `Mul` it replaces (`a * b = m`). -/
theorem mulAssertEq_no_fill_in {m : Var} {rhs : LC F} (h : IsDeg1Rhs m rhs) :
    rhs.length ≤ (LC.fromVar m : LC F).length :=
  h.length_le_one

/-- A degree-1 right-hand side never refers back to the wire it replaces. -/
theorem IsDeg1Rhs.not_mentions {m : Var} {rhs : LC F} (h : IsDeg1Rhs m rhs)
    (hm : m ≠ Var.ONE) : ¬ LC.mentions rhs m := by
  rcases h with h | ⟨c, h⟩ | ⟨u, hu, h | h⟩ <;> subst h
  · exact LC.mentions_nil m
  · exact fun hmen => hm (mentions_singleton hmen).symm
  · exact fun hmen => hu (mentions_singleton hmen)
  · exact fun hmen => hu (mentions_singleton hmen)

/-- A wire above the public block is not the constant wire. -/
theorem ne_one_of_numPub_lt {numPub : Nat} {m : Var} (h : numPub < m) : m ≠ Var.ONE := by
  intro e
  subst e
  exact Nat.not_lt_zero _ h

/-! ### Single-wire substitution on a system -/

/-- `lc_map[v] := repl` applied to every later constraint. -/
def applySingleSubSystem (v : Var) (repl : LC F) (sys : System F) : System F :=
  sys.map (applySingleSubConstraint v repl)

theorem map_eq_self_of_forall {α : Type} {f : α → α} :
    ∀ (l : List α), (∀ x ∈ l, f x = x) → l.map f = l
  | [], _ => rfl
  | x :: rest, h => by
    rw [List.map_cons, h x List.mem_cons_self,
      map_eq_self_of_forall rest (fun y hy => h y (List.mem_cons_of_mem _ hy))]

theorem applySingleSubLC_of_not_mentions {v : Var} {repl lc : LC F}
    (h : ¬ LC.mentions lc v) : applySingleSubLC v repl lc = lc := by
  unfold applySingleSubLC
  exact ite_neg_eq (fun hb => h ((LC.mentionsBool_iff lc v).mp hb))

omit [PrimeField F] in
theorem not_mentions_of_mentionsBool_false {sys : System F} {v : Var}
    (h : System.mentionsBool sys v = false) : ∀ c ∈ sys, ¬ Constraint.mentions c v := by
  intro c hc hm
  have ht := (System.mentionsBool_iff sys v).mpr ⟨c, hc, hm⟩
  rw [h] at ht
  cases ht

/-- Rebinding a wire nobody reads later is the identity. -/
theorem applySingleSubSystem_of_not_mentions {v : Var} {repl : LC F} {sys : System F}
    (h : System.mentionsBool sys v = false) : applySingleSubSystem v repl sys = sys := by
  apply map_eq_self_of_forall
  intro c hc
  have hn := not_mentions_of_mentionsBool_false h c hc
  obtain ⟨ca, cb, cc⟩ := c
  show (⟨applySingleSubLC v repl ca, applySingleSubLC v repl cb,
    applySingleSubLC v repl cc⟩ : Constraint F) = ⟨ca, cb, cc⟩
  rw [applySingleSubLC_of_not_mentions (fun x => hn (Or.inl x)),
    applySingleSubLC_of_not_mentions (fun x => hn (Or.inr (Or.inl x))),
    applySingleSubLC_of_not_mentions (fun x => hn (Or.inr (Or.inr x)))]

/-- After `v ↦ repl` (with `repl` free of `v`) nothing references `v` any more. -/
theorem applySingleSubSystem_not_mentions {v : Var} {repl : LC F}
    (hr : ¬ LC.mentions repl v) (sys : System F) :
    ∀ c ∈ applySingleSubSystem v repl sys, ¬ Constraint.mentions c v := by
  intro c' hc' hm
  obtain ⟨c, _, rfl⟩ := List.mem_map.mp hc'
  rcases hm with h | h | h
  · exact applySingleSubLC_not_mentions c.a hr h
  · exact applySingleSubLC_not_mentions c.b hr h
  · exact applySingleSubLC_not_mentions c.c hr h

/-- **Downstream rebinding is invisible** to any witness in which `m` already carries the
value of `rhs`: reading `%m` after the `AssertEq` through `lc_map[m] := rhs` constrains
exactly what reading the original wire would. -/
theorem mulAssertEq_downstream_subst_iff {w : Witness F} {m : Var} {rhs : LC F}
    (h : w m = evalLC w rhs) (rest : System F) :
    Satisfies w (applySingleSubSystem m rhs rest) ↔ Satisfies w rest := by
  constructor
  · rintro ⟨h1, hs⟩
    exact ⟨h1, fun c hc => (satisfiesConstraint_applySingleSub_of_eq h c).mp
      (hs _ (List.mem_map.mpr ⟨c, hc, rfl⟩))⟩
  · rintro ⟨h1, hs⟩
    refine ⟨h1, fun c' hc' => ?_⟩
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hc'
    exact (satisfiesConstraint_applySingleSub_of_eq h c).mpr (hs c hc)

/-! ### Overwriting an unreferenced wire -/

theorem evalLC_updateWitness_of_not_mentions {w : Witness F} {m : Var} {val : F} {lc : LC F}
    (h : ¬ LC.mentions lc m) : evalLC (updateWitness w m val) lc = evalLC w lc :=
  evalLC_congr _ _ _ (fun _ hv => updateWitness_of_ne w val (fun e => h (e ▸ hv)))

theorem satisfies_updateWitness_of_not_mentions {w : Witness F} {m : Var} {val : F}
    {sys : System F} (hm : m ≠ Var.ONE) (hsys : ∀ c ∈ sys, ¬ Constraint.mentions c m) :
    Satisfies (updateWitness w m val) sys ↔ Satisfies w sys := by
  have hc : ∀ c ∈ sys,
      (SatisfiesConstraint (updateWitness w m val) c ↔ SatisfiesConstraint w c) :=
    fun c hc => satisfiesConstraint_congr _ w c
      (fun _ hv => updateWitness_of_ne w val (fun e => hsys c hc (e ▸ hv)))
  unfold Satisfies
  rw [updateWitness_of_ne w val (Ne.symm hm)]
  exact ⟨fun h => ⟨h.1, fun c hcm => (hc c hcm).mp (h.2 c hcm)⟩,
    fun h => ⟨h.1, fun c hcm => (hc c hcm).mpr (h.2 c hcm)⟩⟩

/-! ### The two orientations of `AssertEq` -/

theorem assertEq_left_iff (w : Witness F) (m : Var) (rhs : LC F) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (Constraint.eq (LC.fromVar m) rhs) ↔ w m = evalLC w rhs := by
  rw [satisfiesConstraint_eq_iff w _ _ h1, evalLC_fromVar]

theorem assertEq_right_iff (w : Witness F) (m : Var) (rhs : LC F) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w (Constraint.eq rhs (LC.fromVar m)) ↔ w m = evalLC w rhs := by
  rw [satisfiesConstraint_eq_iff w _ _ h1, evalLC_fromVar]
  exact eq_comm

/-! ### Core: any equality row equivalent to `m = rhs` -/

/-- Completeness, same witness: the original pair forces `m = rhs`, hence the merged
constraint and the rebound downstream constraints. -/
theorem mulAssertEq_core_complete {w : Witness F} {prior rest : System F} {a b rhs : LC F}
    {m : Var} {e : Constraint F}
    (he : ∀ w : Witness F, w Var.ONE = 1 → (SatisfiesConstraint w e ↔ w m = evalLC w rhs))
    (hw : Satisfies w (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), e] ++ rest)) :
    w m = evalLC w rhs ∧
      Satisfies w (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) := by
  have h1 := hw.1
  obtain ⟨hpm, hrest⟩ := (satisfies_append w _ _).mp hw
  obtain ⟨hprior, hpair⟩ := (satisfies_append w _ _).mp hpm
  obtain ⟨hmul, hpair'⟩ := (satisfies_cons w _ _).mp hpair
  have hm := (he w h1).mp ((satisfies_cons w _ _).mp hpair').1
  have hmul' : evalLC w a * evalLC w b = evalLC w (LC.fromVar m) := hmul
  rw [evalLC_fromVar, hm] at hmul'
  have hnew : SatisfiesConstraint w (⟨a, b, rhs⟩ : Constraint F) := hmul'
  exact ⟨hm, (satisfies_append w _ _).mpr ⟨(satisfies_append w _ _).mpr
    ⟨hprior, (satisfies_cons w _ _).mpr ⟨hnew, h1, fun _ hc => absurd hc List.not_mem_nil⟩⟩,
    (mulAssertEq_downstream_subst_iff hm rest).mpr hrest⟩⟩

/-- Soundness, explicit witness: from a witness of the collapsed stream, recomputing the
eliminated wire as `m := rhs` gives a witness of the original stream. Only `m` changes. -/
theorem mulAssertEq_core_sound {w : Witness F} {prior rest : System F} {a b rhs : LC F}
    {m : Var} {e : Constraint F}
    (he : ∀ w : Witness F, w Var.ONE = 1 → (SatisfiesConstraint w e ↔ w m = evalLC w rhs))
    (hm : m ≠ Var.ONE) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false)
    (hw : Satisfies w
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest)) :
    Satisfies (updateWitness w m (evalLC w rhs))
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), e] ++ rest) := by
  have hone := hw.1
  obtain ⟨hpm, hrest⟩ := (satisfies_append w _ _).mp hw
  obtain ⟨hpr, hsingle⟩ := (satisfies_append w _ _).mp hpm
  have hmul : evalLC w a * evalLC w b = evalLC w rhs := ((satisfies_cons w _ _).mp hsingle).1
  have hval : updateWitness w m (evalLC w rhs) m =
      evalLC (updateWitness w m (evalLC w rhs)) rhs := by
    rw [updateWitness_self, evalLC_updateWitness_of_not_mentions hrhs]
  have hone' : updateWitness w m (evalLC w rhs) Var.ONE = 1 := by
    rw [updateWitness_of_ne w _ (Ne.symm hm)]
    exact hone
  have hmul' : SatisfiesConstraint (updateWitness w m (evalLC w rhs))
      (⟨a, b, LC.fromVar m⟩ : Constraint F) := by
    show evalLC (updateWitness w m (evalLC w rhs)) a * evalLC (updateWitness w m (evalLC w rhs)) b
      = evalLC (updateWitness w m (evalLC w rhs)) (LC.fromVar m)
    rw [evalLC_updateWitness_of_not_mentions ha, evalLC_updateWitness_of_not_mentions hb,
      evalLC_fromVar, updateWitness_self]
    exact hmul
  refine (satisfies_append _ _ _).mpr ⟨(satisfies_append _ _ _).mpr
    ⟨(satisfies_updateWitness_of_not_mentions hm
        (not_mentions_of_mentionsBool_false hprior)).mpr hpr,
      (satisfies_cons _ _ _).mpr ⟨hmul', (satisfies_cons _ _ _).mpr
        ⟨(he _ hone').mpr hval, hone', fun _ hc => absurd hc List.not_mem_nil⟩⟩⟩, ?_⟩
  exact (mulAssertEq_downstream_subst_iff hval rest).mp
    ((satisfies_updateWitness_of_not_mentions hm
      (applySingleSubSystem_not_mentions hrhs rest)).mpr hrest)

/-- Equisatisfiability of the peephole for any equality row equivalent to `m = rhs`, with
downstream readers of `m` rebound to `rhs`. -/
theorem mulAssertEq_core_equisatisfiable {numPub : Nat} {prior rest : System F}
    {a b rhs : LC F} {m : Var} {e : Constraint F}
    (he : ∀ w : Witness F, w Var.ONE = 1 → (SatisfiesConstraint w e ↔ w m = evalLC w rhs))
    (hnp : numPub < m) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false) :
    Equisatisfiable numPub
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), e] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) :=
  ⟨fun w hw => ⟨w, (mulAssertEq_core_complete he hw).2, PublicAgreement.refl numPub w⟩,
   fun w hw => ⟨updateWitness w m (evalLC w rhs),
     mulAssertEq_core_sound he (ne_one_of_numPub_lt hnp) ha hb hrhs hprior hw,
     fun _ hv => updateWitness_of_ne w _ (Nat.ne_of_lt (Nat.lt_of_le_of_lt hv hnp))⟩⟩

/-! ### Main theorems -/

/-- **`Mul` + `AssertEq` with later readers of `%m`** (`AssertEq(m, rhs)` orientation):
merging the pair into `a * b = rhs` and rebinding `lc_map[m] := rhs` for the rest of the
stream is equisatisfiable. -/
theorem mulAssertEq_downstream_equisatisfiable {numPub : Nat} {prior : System F}
    (rest : System F) {a b rhs : LC F} {m : Var}
    (hnp : numPub < m) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false) :
    Equisatisfiable numPub
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq (LC.fromVar m) rhs] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) :=
  mulAssertEq_core_equisatisfiable (fun w h1 => assertEq_left_iff w m rhs h1) hnp ha hb hrhs
    hprior

/-- Same, for the `AssertEq(rhs, m)` orientation. -/
theorem mulAssertEq_downstream_equisatisfiable_symm {numPub : Nat} {prior : System F}
    (rest : System F) {a b rhs : LC F} {m : Var}
    (hnp : numPub < m) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false) :
    Equisatisfiable numPub
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq rhs (LC.fromVar m)] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) :=
  mulAssertEq_core_equisatisfiable (fun w h1 => assertEq_right_iff w m rhs h1) hnp ha hb hrhs
    hprior

/-- **`Mul` + `AssertEq` peephole** (`AssertEq(m, rhs)` orientation): when the fresh wire
`m` is private and referenced by nothing else, the pair collapses to `a * b = rhs`. -/
theorem mulAssertEq_deg1_equisatisfiable {numPub : Nat} {prior rest : System F}
    {a b rhs : LC F} {m : Var}
    (hnp : numPub < m) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false)
    (hrest : System.mentionsBool rest m = false) :
    Equisatisfiable numPub
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq (LC.fromVar m) rhs] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ rest) := by
  have h := mulAssertEq_downstream_equisatisfiable rest hnp ha hb hrhs hprior
  rwa [applySingleSubSystem_of_not_mentions hrest] at h

/-- Same, for the `AssertEq(rhs, m)` orientation. -/
theorem mulAssertEq_deg1_equisatisfiable_symm {numPub : Nat} {prior rest : System F}
    {a b rhs : LC F} {m : Var}
    (hnp : numPub < m) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hrhs : ¬ LC.mentions rhs m) (hprior : System.mentionsBool prior m = false)
    (hrest : System.mentionsBool rest m = false) :
    Equisatisfiable numPub
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq rhs (LC.fromVar m)] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ rest) := by
  have h := mulAssertEq_downstream_equisatisfiable_symm rest hnp ha hb hrhs hprior
  rwa [applySingleSubSystem_of_not_mentions hrest] at h

/-- For a syntactically degree-1 `rhs` the side condition on `rhs` is automatic: the
peephole is sound as soon as `m` is private and unreferenced by `a`, `b`, `prior`, `rest`. -/
theorem mulAssertEq_isDeg1_equisatisfiable {numPub : Nat} {prior rest : System F}
    {a b rhs : LC F} {m : Var} (hdeg : IsDeg1Rhs m rhs)
    (hnp : numPub < m) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hprior : System.mentionsBool prior m = false)
    (hrest : System.mentionsBool rest m = false) :
    Equisatisfiable numPub
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq (LC.fromVar m) rhs] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ rest) :=
  mulAssertEq_deg1_equisatisfiable hnp ha hb (hdeg.not_mentions (ne_one_of_numPub_lt hnp))
    hprior hrest

/-- Degree-1 `rhs`, `AssertEq(rhs, m)` orientation. -/
theorem mulAssertEq_isDeg1_equisatisfiable_symm {numPub : Nat} {prior rest : System F}
    {a b rhs : LC F} {m : Var} (hdeg : IsDeg1Rhs m rhs)
    (hnp : numPub < m) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hprior : System.mentionsBool prior m = false)
    (hrest : System.mentionsBool rest m = false) :
    Equisatisfiable numPub
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq rhs (LC.fromVar m)] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ rest) :=
  mulAssertEq_deg1_equisatisfiable_symm hnp ha hb
    (hdeg.not_mentions (ne_one_of_numPub_lt hnp)) hprior hrest

/-- Degree-1 `rhs` with later readers of `%m`: merge the pair and rebind `lc_map[m] := rhs`. -/
theorem mulAssertEq_isDeg1_downstream_equisatisfiable {numPub : Nat} {prior : System F}
    (rest : System F) {a b rhs : LC F} {m : Var} (hdeg : IsDeg1Rhs m rhs)
    (hnp : numPub < m) (ha : ¬ LC.mentions a m) (hb : ¬ LC.mentions b m)
    (hprior : System.mentionsBool prior m = false) :
    Equisatisfiable numPub
      (prior ++ [(⟨a, b, LC.fromVar m⟩ : Constraint F), Constraint.eq (LC.fromVar m) rhs] ++ rest)
      (prior ++ [(⟨a, b, rhs⟩ : Constraint F)] ++ applySingleSubSystem m rhs rest) :=
  mulAssertEq_downstream_equisatisfiable rest hnp ha hb
    (hdeg.not_mentions (ne_one_of_numPub_lt hnp)) hprior

end Achronyme.Optimize
