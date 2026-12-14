import Achronyme.R1CS.Predicates
import Achronyme.R1CS.Substitution
import Achronyme.R1CS.Compact
import Achronyme.Optimize.TrivialAndDedup

/-
  Phase 1B.1 — incremental linear collapse.

  Models `IncrementalCollapse` (`constraints/src/r1cs_optimize/incremental.rs`) in its full
  mode (`track_barred = true`, `retain_substitutions = true`).

  Modelling notes.
  * `barred : HashSet<usize>` is modelled by its characteristic function `Var → Bool`;
    `insert` is a pointwise `||`.
  * `solve_for_variable(zero_lc, &barred, &empty_freq, ..)` is split into a pivot selector
    `pick barred zeroLC` and `buildSolveResult`. Every theorem is stated for an arbitrary
    selector satisfying `PickPivotSpec`; `pickHighestUnbarred` is the concrete selector Rust
    runs (with the always-empty frequency table every candidate ties at frequency `0`, so
    the tie-break "highest index" decides).
  * `fold` returns the survivor to its caller, which stores it; here the state carries the
    survivor list itself, in emission order.
  * The file also hosts the two generic bridges from the *coupled* form of soundness
    (`Satisfies w sys ∧ SatisfiesSub w subs → Satisfies w orig`) to one-pass witness
    reconstruction and to `Equisatisfiable`; `LinearElim.lean` reuses them.
-/

namespace Achronyme.Optimize

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-! ### Generic bridges -/

theorem ite_pos_eq {α : Type} {c : Prop} [Decidable c] {a b : α} (h : c) :
    (if c then a else b) = a := by
  simp only [h, ↓reduceIte]

theorem ite_neg_eq {α : Type} {c : Prop} [Decidable c] {a b : α} (h : ¬ c) :
    (if c then a else b) = b := by
  simp only [h, ↓reduceIte]

theorem satisfies_append (w : Witness F) (s₁ s₂ : System F) :
    Satisfies w (s₁ ++ s₂) ↔ Satisfies w s₁ ∧ Satisfies w s₂ := by
  constructor
  · rintro ⟨h1, h⟩
    exact ⟨⟨h1, fun c hc => h c (List.mem_append_left _ hc)⟩,
      ⟨h1, fun c hc => h c (List.mem_append_right _ hc)⟩⟩
  · rintro ⟨⟨h1, ha⟩, ⟨_, hb⟩⟩
    exact ⟨h1, fun c hc => (List.mem_append.mp hc).elim (ha c) (hb c)⟩

theorem satisfies_snoc (w : Witness F) (sys : System F) (c : Constraint F) :
    Satisfies w (sys ++ [c]) ↔ Satisfies w sys ∧ SatisfiesConstraint w c := by
  rw [satisfies_append]
  constructor
  · rintro ⟨h, _, hc⟩
    exact ⟨h, hc c List.mem_cons_self⟩
  · rintro ⟨h, hc⟩
    refine ⟨h, h.1, fun c' hc' => ?_⟩
    cases List.mem_singleton.mp hc'
    exact hc

theorem satisfies_cons (w : Witness F) (c : Constraint F) (sys : System F) :
    Satisfies w (c :: sys) ↔ SatisfiesConstraint w c ∧ Satisfies w sys := by
  constructor
  · rintro ⟨h1, h⟩
    exact ⟨h _ List.mem_cons_self, h1, fun c' hc' => h c' (List.mem_cons_of_mem _ hc')⟩
  · rintro ⟨hc, h1, h⟩
    refine ⟨h1, fun c' hc' => ?_⟩
    cases List.mem_cons.mp hc' with
    | inl e => rw [e]; exact hc
    | inr m => exact h c' m

/-- Adding a binding for a fresh key adds exactly one equation. -/
theorem satisfiesSub_cons_iff {v : Var} {repl : LC F} {subs : SubMap F}
    (hv : SubMap.lookup subs v = none) (w : Witness F) :
    SubMap.SatisfiesSub w ((v, repl) :: subs) ↔
      w v = evalLC w repl ∧ SubMap.SatisfiesSub w subs := by
  constructor
  · intro h
    refine ⟨h v repl (by rw [SubMap.lookup_cons, ite_pos_eq rfl]), fun k lc hk => h k lc ?_⟩
    have hne : v ≠ k := by
      intro e
      rw [e, hk] at hv
      cases hv
    rw [SubMap.lookup_cons, ite_neg_eq hne]
    exact hk
  · rintro ⟨h1, h2⟩ k lc hk
    rw [SubMap.lookup_cons] at hk
    by_cases e : v = k
    · rw [ite_pos_eq e] at hk
      cases hk
      rw [← e]
      exact h1
    · rw [ite_neg_eq e] at hk
      exact h2 k lc hk

/-- Under a witness satisfying the map, the rewritten system is the original one. -/
theorem satisfies_applySubSystem_of_satisfies {w : Witness F} {subs : SubMap F}
    (h : SubMap.SatisfiesSub w subs) (sys : System F) :
    Satisfies w (applySubSystem subs sys) ↔ Satisfies w sys := by
  constructor
  · rintro ⟨h1, hs⟩
    exact ⟨h1, fun c hc => (satisfiesConstraint_applySub_of_satisfies h c).mp
      (hs _ (List.mem_map.mpr ⟨c, hc, rfl⟩))⟩
  · rintro ⟨h1, hs⟩
    refine ⟨h1, fun c' hc' => ?_⟩
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hc'
    exact (satisfiesConstraint_applySub_of_satisfies h c).mpr (hs c hc)

theorem applySubConstraint_no_dangling {subs : SubMap F} (hc : SubMap.IsCanonical subs)
    (c : Constraint F) :
    ∀ v, Constraint.mentions (applySubConstraint subs c) v → SubMap.lookup subs v = none := by
  intro v hm
  rcases hm with h | h | h
  · exact applySubLC_no_dangling hc c.a v h
  · exact applySubLC_no_dangling hc c.b v h
  · exact applySubLC_no_dangling hc c.c v h

/-- **Coupled soundness ⇒ reconstruction soundness.** For a canonical map with no dangling
reference in `sys`, the one-pass reconstruction of any witness of `sys` satisfies both `sys`
and the map, hence whatever the coupled system implies. -/
theorem satisfies_reconstruct_of_coupled {subs : SubMap F} {sys orig : System F}
    (hc : SubMap.IsCanonical subs) (hnd : SubMap.NoDangling subs sys)
    (hone : SubMap.lookup subs Var.ONE = none)
    (h : ∀ w, Satisfies w sys → SubMap.SatisfiesSub w subs → Satisfies w orig) :
    ∀ w, Satisfies w sys → Satisfies (reconstructOnePass subs w) orig := by
  intro w hw
  refine h _ ⟨?_, fun c hc' => ?_⟩ (reconstructOnePass_satisfies hc w)
  · rw [reconstructOnePass_of_none w hone]
    exact hw.1
  · exact (satisfiesConstraint_congr _ _ c
      (fun v hv => reconstructOnePass_of_none w (hnd c hc' v hv))).mpr (hw.2 c hc')

/-- Completeness plus reconstruction soundness give equisatisfiability, as long as the map
never eliminates the constant wire or a public input. -/
theorem equisatisfiable_of_reconstruct {numPub : Nat} {subs : SubMap F} {orig sys : System F}
    (hp : SubMap.Protects numPub subs)
    (hcomp : ∀ w, Satisfies w orig → Satisfies w sys)
    (hsound : ∀ w, Satisfies w sys → Satisfies (reconstructOnePass subs w) orig) :
    Equisatisfiable numPub orig sys :=
  ⟨fun w hw => ⟨w, hcomp w hw, PublicAgreement.refl numPub w⟩,
   fun w hw => ⟨reconstructOnePass subs w, hsound w hw,
     (reconstructOnePass_publicAgreement hp w).symm⟩⟩

/-- The packaged statement used by every eliminator: a coupled equivalence over a canonical,
protecting, non-dangling map yields completeness, reconstruction soundness and
equisatisfiability. -/
theorem equisatisfiable_of_coupled {numPub : Nat} {subs : SubMap F} {orig sys : System F}
    (hc : SubMap.IsCanonical subs) (hnd : SubMap.NoDangling subs sys)
    (hp : SubMap.Protects numPub subs)
    (h : ∀ w, Satisfies w orig ↔ Satisfies w sys ∧ SubMap.SatisfiesSub w subs) :
    Equisatisfiable numPub orig sys :=
  equisatisfiable_of_reconstruct hp (fun w hw => ((h w).mp hw).1)
    (satisfies_reconstruct_of_coupled hc hnd (hp Var.ONE (Nat.zero_le _))
      (fun w hs hsub => (h w).mpr ⟨hs, hsub⟩))

/-! ### Pivot selection -/

/-- Contract of a pivot selector: the chosen term belongs to the LC and its wire is not
barred. Nothing else about the heuristic matters for soundness. -/
def PickPivotSpec (pick : (Var → Bool) → LC F → Option (Var × F)) : Prop :=
  ∀ barred lc v coeff, pick barred lc = some (v, coeff) → (v, coeff) ∈ lc ∧ barred v = false

/-- One iteration of `select_solve_target` with an empty frequency table: skip `ONE` and
barred wires, otherwise keep the candidate with the strictly higher index. -/
def pickStep (barred : Var → Bool) (best : Option (Var × F)) (t : Var × F) :
    Option (Var × F) :=
  if t.1 = Var.ONE ∨ barred t.1 = true then best
  else
    match best with
    | none => some t
    | some p => if p.1 < t.1 then some t else some p

/-- `select_solve_target(lc, barred, None, &empty_freq)`: the highest-index unbarred wire. -/
def pickHighestUnbarred (barred : Var → Bool) (lc : LC F) : Option (Var × F) :=
  lc.foldl (pickStep barred) none

omit [PrimeField F] in
theorem pickStep_foldl_spec (barred : Var → Bool) (all : LC F) :
    ∀ (lc : LC F) (best : Option (Var × F)),
      (∀ t ∈ lc, t ∈ all) →
      (∀ p, best = some p → p ∈ all ∧ barred p.1 = false ∧ p.1 ≠ Var.ONE) →
      ∀ p, lc.foldl (pickStep barred) best = some p →
        p ∈ all ∧ barred p.1 = false ∧ p.1 ≠ Var.ONE := by
  intro lc
  induction lc with
  | nil => intro best _ hb p hp; exact hb p hp
  | cons t rest ih =>
    intro best hsub hb p hp
    rw [List.foldl_cons] at hp
    refine ih _ (fun x hx => hsub x (List.mem_cons_of_mem _ hx)) ?_ p hp
    intro q hq
    unfold pickStep at hq
    split at hq
    · exact hb q hq
    · next hnot =>
      have ht : q = t → q ∈ all ∧ barred q.1 = false ∧ q.1 ≠ Var.ONE := by
        intro e
        subst e
        refine ⟨hsub q List.mem_cons_self, ?_, fun h1 => hnot (Or.inl h1)⟩
        cases hbq : barred q.1 with
        | false => rfl
        | true => exact absurd (Or.inr hbq) hnot
      split at hq
      · exact ht (Option.some.inj hq).symm
      · next p' =>
        split at hq
        · exact ht (Option.some.inj hq).symm
        · exact hb q (by rw [← hq])

omit [PrimeField F] in
/-- The Rust selector meets the contract. -/
theorem pickHighestUnbarred_spec : PickPivotSpec (pickHighestUnbarred (F := F)) := by
  intro barred lc v coeff h
  have := pickStep_foldl_spec barred lc lc none (fun _ ht => ht)
    (fun p hp => by cases hp) (v, coeff) h
  exact ⟨this.1, this.2.1⟩

omit [PrimeField F] in
/-- `pickHighestUnbarred` never selects the constant wire (the `var_idx == 0` skip). -/
theorem pickHighestUnbarred_ne_one {barred : Var → Bool} {lc : LC F} {v : Var} {coeff : F}
    (h : pickHighestUnbarred barred lc = some (v, coeff)) : v ≠ Var.ONE :=
  (pickStep_foldl_spec barred lc lc none (fun _ ht => ht)
    (fun p hp => by cases hp) (v, coeff) h).2.2

/-! ### Collapse state -/

/-- State of `IncrementalCollapse` plus the survivors handed back to the caller. -/
structure CollapseState (F : Type) where
  subs : SubMap F
  barred : Var → Bool
  survivors : System F

/-- `IncrementalCollapse::new`: `barred = 0..=num_pub_inputs`. -/
def CollapseState.init (numPub : Nat) : CollapseState F :=
  { subs := [], barred := fun v => decide (v ≤ numPub), survivors := [] }

/-- `IncrementalCollapse::protect`. -/
def CollapseState.protect (st : CollapseState F) (v : Var) : CollapseState F :=
  { st with barred := fun x => st.barred x || decide (x = v) }

/-- Record `v ↦ repl`: bar `v` and every wire of `repl`, insert into the map. -/
def CollapseState.absorb (st : CollapseState F) (v : Var) (repl : LC F) : CollapseState F :=
  { subs := (v, repl) :: st.subs
    barred := fun x => st.barred x || (decide (x = v) || LC.mentionsBool repl x)
    survivors := st.survivors }

/-- Keep `c` as a survivor: `bar_constraint(c)` and hand it back. -/
def CollapseState.keep (st : CollapseState F) (c : Constraint F) : CollapseState F :=
  { subs := st.subs
    barred := fun x => st.barred x || Constraint.mentionsBool c x
    survivors := st.survivors ++ [c] }

/-- `IncrementalCollapse::fold`. -/
def collapseFoldStep (pick : (Var → Bool) → LC F → Option (Var × F))
    (st : CollapseState F) (c : Constraint F) : CollapseState F :=
  let c' := applySubConstraint st.subs c
  if isTriviallySatisfied c' = true then st
  else
    match isLinear c' with
    | some (k, other, c_lc) =>
      let zeroLC := LC.simplify (LC.sub (LC.scale other k) c_lc)
      match pick st.barred zeroLC with
      | some (v, coeff) => st.absorb v (buildSolveResult zeroLC v coeff)
      | none => st.keep c'
    | none => st.keep c'

/-- Fold a whole emission stream, starting from `IncrementalCollapse::new(numPub)`. -/
def collapseFoldAll (pick : (Var → Bool) → LC F → Option (Var × F)) (numPub : Nat)
    (sys : System F) : CollapseState F :=
  sys.foldl (collapseFoldStep pick) (CollapseState.init numPub)

/-! ### The invariant -/

/-- Everything `IncrementalCollapse` maintains about the constraints `orig` folded so far. -/
structure CollapseInv (numPub : Nat) (st : CollapseState F) (orig : System F) : Prop where
  pubBarred : ∀ v, v ≤ numPub → st.barred v = true
  protects : SubMap.Protects numPub st.subs
  keysBarred : ∀ k, (SubMap.lookup st.subs k).isSome = true → st.barred k = true
  canonical : SubMap.IsCanonical st.subs
  replBarred : ∀ k repl, SubMap.lookup st.subs k = some repl →
    ∀ v, LC.mentions repl v → st.barred v = true
  noDangling : SubMap.NoDangling st.subs st.survivors
  survBarred : ∀ c ∈ st.survivors, ∀ v, Constraint.mentions c v → st.barred v = true
  complete : ∀ w, Satisfies w orig →
    Satisfies w st.survivors ∧ SubMap.SatisfiesSub w st.subs
  sound : ∀ w, Satisfies w st.survivors → Satisfies (reconstructOnePass st.subs w) orig

/-- Coupled form of soundness: survivors plus substitution equations imply the original. -/
theorem CollapseInv.coupled {numPub : Nat} {st : CollapseState F} {orig : System F}
    (inv : CollapseInv numPub st orig) (w : Witness F) (hs : Satisfies w st.survivors)
    (hsub : SubMap.SatisfiesSub w st.subs) : Satisfies w orig := by
  have h := inv.sound w hs
  rwa [reconstructOnePass_eq_self hsub] at h

/-- **Exact coupled equivalence** of the collapsed state. -/
theorem CollapseInv.coupled_iff {numPub : Nat} {st : CollapseState F} {orig : System F}
    (inv : CollapseInv numPub st orig) (w : Witness F) :
    Satisfies w orig ↔ Satisfies w st.survivors ∧ SubMap.SatisfiesSub w st.subs :=
  ⟨inv.complete w, fun h => inv.coupled w h.1 h.2⟩

theorem collapseInv_init (numPub : Nat) :
    CollapseInv numPub (CollapseState.init numPub : CollapseState F) [] where
  pubBarred := fun v hv => decide_eq_true hv
  protects := fun _ _ => rfl
  keysBarred := fun k hk => by cases hk
  canonical := fun k repl hk => by cases hk
  replBarred := fun k repl hk => by cases hk
  noDangling := fun c hc => by cases hc
  survBarred := fun c hc => by cases hc
  complete := fun w hw => ⟨hw, fun v lc h => by cases h⟩
  sound := fun w hw => hw

theorem collapseInv_protect {numPub : Nat} {st : CollapseState F} {orig : System F}
    (inv : CollapseInv numPub st orig) (v : Var) :
    CollapseInv numPub (st.protect v) orig where
  pubBarred := fun x hx => by simp [CollapseState.protect, inv.pubBarred x hx]
  protects := inv.protects
  keysBarred := fun k hk => by
    have := inv.keysBarred k hk
    simp [CollapseState.protect, this]
  canonical := inv.canonical
  replBarred := fun k repl hk u hu => by
    have := inv.replBarred k repl hk u hu
    simp [CollapseState.protect, this]
  noDangling := inv.noDangling
  survBarred := fun c hc u hu => by
    have := inv.survBarred c hc u hu
    simp [CollapseState.protect, this]
  complete := inv.complete
  sound := inv.sound

/-- `is_linear` only reports wires of the constraint it was given. -/
theorem isLinear_mentions {con : Constraint F} {k : F} {other c_lc : LC F}
    (h : isLinear con = some (k, other, c_lc)) :
    (∀ u, LC.mentions other u → Constraint.mentions con u) ∧
      (∀ u, LC.mentions c_lc u → Constraint.mentions con u) := by
  have hz : ∀ {cs : LC F}, (zeroProductC con.c).map (fun cs => ((1 : F), (LC.zero : LC F), cs))
      = some (k, other, c_lc) →
      (∀ u, LC.mentions other u → Constraint.mentions con u) ∧
      (∀ u, LC.mentions c_lc u → Constraint.mentions con u) := by
    intro _ hm
    cases hzp : zeroProductC con.c with
    | none => rw [hzp] at hm; cases hm
    | some cs =>
      rw [hzp] at hm
      cases hm
      refine ⟨fun u hu => absurd hu (LC.mentions_nil u), fun u hu => ?_⟩
      rw [zeroProductC_some hzp] at hu
      exact Or.inr (Or.inr (simplify_mentions_subset _ _ hu))
  unfold isLinear at h
  split at h
  · split at h
    · cases h
      exact ⟨fun u hu => Or.inr (Or.inl (simplify_mentions_subset _ _ hu)),
        fun u hu => Or.inr (Or.inr (simplify_mentions_subset _ _ hu))⟩
    · exact hz (cs := []) h
  · split at h
    · split at h
      · cases h
        exact ⟨fun u hu => Or.inl (simplify_mentions_subset _ _ hu),
          fun u hu => Or.inr (Or.inr (simplify_mentions_subset _ _ hu))⟩
      · exact hz (cs := []) h
    · cases h

/-- The homogeneous row `other * k - c_lc` vanishes exactly when the constraint holds. -/
theorem isLinear_zeroLC_iff {con : Constraint F} {k : F} {other c_lc : LC F} {w : Witness F}
    (h : isLinear con = some (k, other, c_lc)) (h1 : w Var.ONE = 1) :
    SatisfiesConstraint w con ↔
      evalLC w (LC.simplify (LC.sub (LC.scale other k) c_lc)) = 0 := by
  rw [isLinear_sound h h1, evalLC_simplify, evalLC_sub, evalLC_scale]
  generalize evalLC w other = x
  generalize evalLC w c_lc = y
  constructor <;> intro h <;> grind

omit [PrimeField F] in
theorem absorb_barred_of {st : CollapseState F} {v : Var} {repl : LC F} {x : Var}
    (h : st.barred x = true) : (st.absorb v repl).barred x = true := by
  simp [CollapseState.absorb, h]

omit [PrimeField F] in
theorem keep_barred_of {st : CollapseState F} {c : Constraint F} {x : Var}
    (h : st.barred x = true) : (st.keep c).barred x = true := by
  simp [CollapseState.keep, h]

/-- Build the invariant from the coupled form of soundness. -/
theorem CollapseInv.ofCoupled {numPub : Nat} {st : CollapseState F} {orig : System F}
    (pubBarred : ∀ v, v ≤ numPub → st.barred v = true)
    (protects : SubMap.Protects numPub st.subs)
    (keysBarred : ∀ k, (SubMap.lookup st.subs k).isSome = true → st.barred k = true)
    (canonical : SubMap.IsCanonical st.subs)
    (replBarred : ∀ k repl, SubMap.lookup st.subs k = some repl →
      ∀ v, LC.mentions repl v → st.barred v = true)
    (noDangling : SubMap.NoDangling st.subs st.survivors)
    (survBarred : ∀ c ∈ st.survivors, ∀ v, Constraint.mentions c v → st.barred v = true)
    (complete : ∀ w, Satisfies w orig →
      Satisfies w st.survivors ∧ SubMap.SatisfiesSub w st.subs)
    (coupled : ∀ w, Satisfies w st.survivors → SubMap.SatisfiesSub w st.subs →
      Satisfies w orig) :
    CollapseInv numPub st orig :=
  { pubBarred, protects, keysBarred, canonical, replBarred, noDangling, survBarred, complete
    sound := satisfies_reconstruct_of_coupled canonical noDangling
      (protects Var.ONE (Nat.zero_le _)) coupled }

/-- Absorbed-as-trivial branch of `fold`. -/
theorem collapseInv_trivial {numPub : Nat} {st : CollapseState F} {orig : System F}
    (inv : CollapseInv numPub st orig) {c : Constraint F}
    (ht : isTriviallySatisfied (applySubConstraint st.subs c) = true) :
    CollapseInv numPub st (orig ++ [c]) :=
  CollapseInv.ofCoupled inv.pubBarred inv.protects inv.keysBarred inv.canonical inv.replBarred
    inv.noDangling inv.survBarred
    (fun w hw => inv.complete w ((satisfies_snoc w orig c).mp hw).1)
    (fun w hs hsub => by
      have ho := inv.coupled w hs hsub
      exact (satisfies_snoc w orig c).mpr ⟨ho,
        (satisfiesConstraint_applySub_of_satisfies hsub c).mp
          (isTriviallySatisfied_sound ht ho.1)⟩)

/-- Survivor branch of `fold`. -/
theorem collapseInv_keep {numPub : Nat} {st : CollapseState F} {orig : System F}
    (inv : CollapseInv numPub st orig) (c : Constraint F) :
    CollapseInv numPub (st.keep (applySubConstraint st.subs c)) (orig ++ [c]) := by
  refine CollapseInv.ofCoupled (fun v hv => keep_barred_of (inv.pubBarred v hv)) inv.protects
    (fun k hk => keep_barred_of (inv.keysBarred k hk)) inv.canonical
    (fun k repl hk u hu => keep_barred_of (inv.replBarred k repl hk u hu)) ?_ ?_ ?_ ?_
  · intro c' hc' u hu
    cases List.mem_append.mp hc' with
    | inl m => exact inv.noDangling c' m u hu
    | inr m =>
      cases List.mem_singleton.mp m
      exact applySubConstraint_no_dangling inv.canonical c u hu
  · intro c' hc' u hu
    cases List.mem_append.mp hc' with
    | inl m => exact keep_barred_of (inv.survBarred c' m u hu)
    | inr m =>
      cases List.mem_singleton.mp m
      have hb := (Constraint.mentionsBool_iff _ u).mpr hu
      simp [CollapseState.keep, hb]
  · intro w hw
    obtain ⟨ho, hc⟩ := (satisfies_snoc w orig c).mp hw
    obtain ⟨hs, hsub⟩ := inv.complete w ho
    exact ⟨(satisfies_snoc w _ _).mpr
      ⟨hs, (satisfiesConstraint_applySub_of_satisfies hsub c).mpr hc⟩, hsub⟩
  · intro w hs hsub
    obtain ⟨hs', hc'⟩ := (satisfies_snoc w st.survivors _).mp hs
    exact (satisfies_snoc w orig c).mpr ⟨inv.coupled w hs' hsub,
      (satisfiesConstraint_applySub_of_satisfies hsub c).mp hc'⟩

/-- Absorbed-as-substitution branch of `fold`, for any admissible homogeneous row. -/
theorem collapseInv_absorb {numPub : Nat} {st : CollapseState F} {orig : System F}
    (inv : CollapseInv numPub st orig) {c : Constraint F} {zeroLC : LC F} {v : Var} {coeff : F}
    (hsimp : LC.IsSimplified zeroLC)
    (hvars : ∀ u, LC.mentions zeroLC u →
      Constraint.mentions (applySubConstraint st.subs c) u)
    (hzero : ∀ w : Witness F, w Var.ONE = 1 →
      (SatisfiesConstraint w (applySubConstraint st.subs c) ↔ evalLC w zeroLC = 0))
    (hmem : (v, coeff) ∈ zeroLC) (hv : st.barred v = false) :
    CollapseInv numPub (st.absorb v (buildSolveResult zeroLC v coeff)) (orig ++ [c]) := by
  have hvS : SubMap.lookup st.subs v = none := by
    cases hl : SubMap.lookup st.subs v with
    | none => rfl
    | some r =>
      have hb := inv.keysBarred v (by rw [hl]; rfl)
      rw [hv] at hb
      cases hb
  have hvpub : ¬ v ≤ numPub := by
    intro hle
    have hb := inv.pubBarred v hle
    rw [hv] at hb
    cases hb
  have hreplS : ∀ u, LC.mentions (buildSolveResult zeroLC v coeff) u →
      SubMap.lookup st.subs u = none := fun u hu =>
    applySubConstraint_no_dangling inv.canonical c u (hvars u (buildSolveResult_mentions hu))
  have hreplv := buildSolveResult_not_mentions zeroLC v coeff
  have hne_of_barred : ∀ u, st.barred u = true → v ≠ u := by
    intro u hu e
    rw [← e, hv] at hu
    cases hu
  have hsolve := (buildSolveResult_iff hsimp hmem).2
  refine CollapseInv.ofCoupled (fun x hx => absorb_barred_of (inv.pubBarred x hx))
    ?_ ?_ ?_ ?_ ?_ (fun c' hc' u hu => absorb_barred_of (inv.survBarred c' hc' u hu)) ?_ ?_
  · intro x hx
    show SubMap.lookup ((v, _) :: st.subs) x = none
    rw [SubMap.lookup_cons, ite_neg_eq (fun (e : v = x) => hvpub (e ▸ hx))]
    exact inv.protects x hx
  · intro k hk
    change (SubMap.lookup ((v, _) :: st.subs) k).isSome = true at hk
    rw [SubMap.lookup_cons] at hk
    by_cases e : v = k
    · simp [CollapseState.absorb, e]
    · rw [ite_neg_eq e] at hk
      exact absorb_barred_of (inv.keysBarred k hk)
  · intro k r hk u hu
    change SubMap.lookup ((v, _) :: st.subs) k = some r at hk
    show SubMap.lookup ((v, _) :: st.subs) u = none
    rw [SubMap.lookup_cons] at hk
    by_cases e : v = k
    · rw [ite_pos_eq e] at hk
      cases hk
      rw [SubMap.lookup_cons, ite_neg_eq (fun (e' : v = u) => hreplv (e' ▸ hu))]
      exact hreplS u hu
    · rw [ite_neg_eq e] at hk
      rw [SubMap.lookup_cons, ite_neg_eq (hne_of_barred u (inv.replBarred k r hk u hu))]
      exact inv.canonical k r hk u hu
  · intro k r hk u hu
    change SubMap.lookup ((v, _) :: st.subs) k = some r at hk
    rw [SubMap.lookup_cons] at hk
    by_cases e : v = k
    · rw [ite_pos_eq e] at hk
      cases hk
      have hb := (LC.mentionsBool_iff _ u).mpr hu
      simp [CollapseState.absorb, hb]
    · rw [ite_neg_eq e] at hk
      exact absorb_barred_of (inv.replBarred k r hk u hu)
  · intro c' hc' u hu
    show SubMap.lookup ((v, _) :: st.subs) u = none
    rw [SubMap.lookup_cons, ite_neg_eq (hne_of_barred u (inv.survBarred c' hc' u hu))]
    exact inv.noDangling c' hc' u hu
  · intro w hw
    obtain ⟨ho, hc⟩ := (satisfies_snoc w orig c).mp hw
    obtain ⟨hs, hsub⟩ := inv.complete w ho
    refine ⟨hs, (satisfiesSub_cons_iff hvS w).mpr ⟨?_, hsub⟩⟩
    exact (hsolve w).mp ((hzero w ho.1).mp
      ((satisfiesConstraint_applySub_of_satisfies hsub c).mpr hc))
  · intro w hs hsub'
    obtain ⟨hv', hsub⟩ := (satisfiesSub_cons_iff hvS w).mp hsub'
    have ho := inv.coupled w hs hsub
    exact (satisfies_snoc w orig c).mpr ⟨ho,
      (satisfiesConstraint_applySub_of_satisfies hsub c).mp
        ((hzero w ho.1).mpr ((hsolve w).mpr hv'))⟩

/-- **`fold` preserves the invariant**, for any selector meeting `PickPivotSpec`. -/
theorem collapseInv_foldStep {pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpick : PickPivotSpec pick) {numPub : Nat} {st : CollapseState F} {orig : System F}
    (inv : CollapseInv numPub st orig) (c : Constraint F) :
    CollapseInv numPub (collapseFoldStep pick st c) (orig ++ [c]) := by
  unfold collapseFoldStep
  simp only
  split
  · next ht => exact collapseInv_trivial inv ht
  · split
    · next k other c_lc hlin =>
      split
      · next v coeff hp =>
        obtain ⟨hmem, hv⟩ := hpick _ _ _ _ hp
        obtain ⟨ho, hcl⟩ := isLinear_mentions hlin
        refine collapseInv_absorb inv (simplify_isSimplified _) ?_
          (fun w h1 => isLinear_zeroLC_iff hlin h1) hmem hv
        intro u hu
        have hu' := simplify_mentions_subset _ _ hu
        unfold LC.sub at hu'
        rw [LC.mentions_append] at hu'
        cases hu' with
        | inl h => exact ho u ((scale_mentions _ _ _).mp h)
        | inr h =>
          apply hcl u
          obtain ⟨cf, hcf⟩ := h
          obtain ⟨⟨u', c'⟩, hm, he⟩ := List.mem_map.mp hcf
          cases he
          exact ⟨c', hm⟩
      · exact collapseInv_keep inv c
    · exact collapseInv_keep inv c

theorem collapseInv_foldl {pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpick : PickPivotSpec pick) {numPub : Nat} (cs : System F) :
    ∀ (st : CollapseState F) (orig : System F), CollapseInv numPub st orig →
      CollapseInv numPub (cs.foldl (collapseFoldStep pick) st) (orig ++ cs) := by
  induction cs with
  | nil => intro st orig inv; rwa [List.append_nil]
  | cons c rest ih =>
    intro st orig inv
    have h := ih _ _ (collapseInv_foldStep hpick inv c)
    rwa [List.append_assoc] at h

/-- The invariant holds after folding any emission stream. -/
theorem collapseFoldAll_inv {pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpick : PickPivotSpec pick) (numPub : Nat) (sys : System F) :
    CollapseInv numPub (collapseFoldAll pick numPub sys) sys := by
  have h := collapseInv_foldl hpick sys _ _ (collapseInv_init (F := F) numPub)
  rwa [List.nil_append] at h

/-- **Incremental collapse is equisatisfiable**: the stored survivors accept exactly the
public inputs of the emitted system. -/
theorem collapseFoldAll_equisatisfiable {pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpick : PickPivotSpec pick) (numPub : Nat) (sys : System F) :
    Equisatisfiable numPub sys (collapseFoldAll pick numPub sys).survivors :=
  have inv := collapseFoldAll_inv hpick numPub sys
  equisatisfiable_of_reconstruct inv.protects (fun w hw => (inv.complete w hw).1) inv.sound

/-- The final map is one-hop canonical and no survivor references an eliminated wire. -/
theorem collapseFoldAll_canonical_and_noDangling
    {pick : (Var → Bool) → LC F → Option (Var × F)}
    (hpick : PickPivotSpec pick) (numPub : Nat) (sys : System F) :
    SubMap.IsCanonical (collapseFoldAll pick numPub sys).subs ∧
      SubMap.NoDangling (collapseFoldAll pick numPub sys).subs
        (collapseFoldAll pick numPub sys).survivors :=
  have inv := collapseFoldAll_inv hpick numPub sys
  ⟨inv.canonical, inv.noDangling⟩

/-- Instance for the selector Rust actually runs. -/
theorem collapseFoldAll_highest_equisatisfiable (numPub : Nat) (sys : System F) :
    Equisatisfiable numPub sys (collapseFoldAll pickHighestUnbarred numPub sys).survivors :=
  collapseFoldAll_equisatisfiable pickHighestUnbarred_spec numPub sys

end Achronyme.Optimize
