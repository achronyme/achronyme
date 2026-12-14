import Achronyme.Optimize.LinearElim

/-
  Phase 1B.2a — cycle resolution and survivor cleaning.

  Models `constraints/src/r1cs_optimize/flatten/cycles.rs` and
  `constraints/src/r1cs_optimize/flatten.rs`:

  (a) the three elementary row operations of `rref_in_place`, the initial matrix of
      `resolve_cycle` and the extraction of pivot substitutions and leftover rows;
  (b) `flatten_referenced` (memoised post-order flattening of an acyclic map, with
      terminals) and `clean_constraints` (density-budget revert + apply pass).

  Modelling notes.
  * A row of the coupled system `M x = rhs` over `members` is a `LinearRow`: the dense
    coefficient vector (`matrix[r]`, a `List F`) and the symbolic right-hand side
    (`rhs[r]`, an `LC F`). `evalRow` is `Σ_c coeffs[c] * w members[c] - evalLC w rhs`.
  * `rref_in_place` only touches the columns `col..` of a row; the columns before `col` of
    the pivot row are zero at that point, so the operation equals the full-row one modelled
    here. It also skips the elimination when `factor` is zero; the model allows any factor.
  * The pivot search loop of `rref_in_place` and Tarjan's SCC are *not* modelled. What they
    guarantee is taken as a hypothesis: the matrix handed to the extraction is reached by
    valid elementary operations (`RowOp.Valid`) and is in reduced row-echelon form with
    respect to the returned pivot list (`IsRREF`); the map left after all components are
    resolved is acyclic (`SubMap.IsAcyclic`).
  * `matrix[r][c] = matrix[r][c].sub(&coeff)` is the left fold `initCoeff`.
  * `flatten_referenced` is an iterative post-order DFS. The model folds over the order in
    which keys are *built* (`order`), which the DFS guarantees to be a post-order of the
    key-dependency graph (`SubMap.TopoOrder`): every non-terminal key a value references is
    built before it. Seeds are always keys of the map, so a non-key in `order` is skipped.
  * The reverted rows are emitted in the order of the flattened map rather than sorted by
    wire index; satisfaction does not depend on the order of the constraints.
  * `REVERT_SCORE_THRESHOLD` / `REVERT_ACTIVATION_MASS` only decide *which* pivots are
    reverted. `revert` is an arbitrary `Var → Bool` here: any revert set is sound.
-/

namespace Achronyme.Optimize

open Achronyme.Field Achronyme.R1CS

variable {F : Type} [PrimeField F]

/-! ## (a) Coupled linear rows and elementary row operations -/

/-- One row of `M x = rhs`: `matrix[r]` and `rhs[r]`. -/
structure LinearRow (F : Type) where
  coeffs : List F
  rhs : LC F

/-- The left-hand side `Σ_c coeffs[c] * members[c]` as a linear combination. -/
def rowLHS (members : List Var) (coeffs : List F) : LC F := members.zip coeffs

/-- `Σ_c coeffs[c] * w members[c] - evalLC w rhs`. -/
def evalRow (w : Witness F) (members : List Var) (row : LinearRow F) : F :=
  evalLC w (rowLHS members row.coeffs) - evalLC w row.rhs

/-- The row equation `M[r] x = rhs[r]` holds. -/
def RowSat (w : Witness F) (members : List Var) (row : LinearRow F) : Prop :=
  evalRow w members row = 0

def AllRowsSat (w : Witness F) (members : List Var) (rows : List (LinearRow F)) : Prop :=
  ∀ r ∈ rows, RowSat w members r

/-- Every row has `s` coefficients (the matrix is `_ × s`). -/
def RowsWF (s : Nat) (rows : List (LinearRow F)) : Prop := ∀ r ∈ rows, r.coeffs.length = s

/-- No right-hand side mentions an unknown of the component. -/
def RhsAvoids (members : List Var) (rows : List (LinearRow F)) : Prop :=
  ∀ r ∈ rows, ∀ v, LC.mentions r.rhs v → v ∉ members

/-- Scale the pivot row by `inv` (`cycles.rs:183-188`, `scale_lc`). -/
def LinearRow.scale (row : LinearRow F) (inv : F) : LinearRow F :=
  ⟨row.coeffs.map (fun c => c * inv), LC.simplify (LC.scale row.rhs inv)⟩

/-- `dst -= factor * pivot` (`cycles.rs:192-204`, `sub_scaled_lc`). -/
def LinearRow.subScaled (dst pivot : LinearRow F) (factor : F) : LinearRow F :=
  ⟨List.zipWith (fun d p => d - p * factor) dst.coeffs pivot.coeffs,
    LC.simplify (LC.sub dst.rhs (LC.scale pivot.rhs factor))⟩

/-- `matrix.swap(i, j); rhs.swap(i, j)`. -/
def rowSwap (i j : Nat) (rows : List (LinearRow F)) : List (LinearRow F) :=
  match rows[i]?, rows[j]? with
  | some a, some b => (rows.set i b).set j a
  | _, _ => rows

/-- Scale row `r` by `inv`. -/
def rowScale (r : Nat) (inv : F) (rows : List (LinearRow F)) : List (LinearRow F) :=
  match rows[r]? with
  | some row => rows.set r (row.scale inv)
  | none => rows

/-- Subtract `factor * rows[piv]` from row `r`. -/
def rowElim (piv r : Nat) (factor : F) (rows : List (LinearRow F)) : List (LinearRow F) :=
  match rows[piv]?, rows[r]? with
  | some p, some d => rows.set r (d.subScaled p factor)
  | _, _ => rows

theorem neg_mentions (l : LC F) (v : Var) : LC.mentions (LC.neg l) v ↔ LC.mentions l v := by
  unfold LC.mentions LC.neg
  constructor
  · rintro ⟨c, h⟩
    obtain ⟨⟨u, c'⟩, hm, he⟩ := List.mem_map.mp h
    cases he
    exact ⟨c', hm⟩
  · rintro ⟨c, h⟩
    exact ⟨-c, List.mem_map.mpr ⟨(v, c), h, rfl⟩⟩

theorem evalLC_rowLHS_scale (w : Witness F) (inv : F) (members : List Var) (cs : List F) :
    evalLC w (rowLHS members (cs.map (fun c => c * inv))) =
      evalLC w (rowLHS members cs) * inv := by
  unfold rowLHS
  induction members generalizing cs with
  | nil => simp only [List.zip_nil_left, evalLC_nil]; grind
  | cons m ms ih =>
    cases cs with
    | nil => simp only [List.map_nil, List.zip_nil_right, evalLC_nil]; grind
    | cons c cs =>
      simp only [List.map_cons, List.zip_cons_cons, evalLC_cons]
      rw [ih]
      grind

theorem evalLC_rowLHS_subScaled (w : Witness F) (factor : F) (members : List Var) :
    ∀ (ds ps : List F), ds.length = ps.length →
      evalLC w (rowLHS members (List.zipWith (fun d p => d - p * factor) ds ps)) =
        evalLC w (rowLHS members ds) - evalLC w (rowLHS members ps) * factor := by
  unfold rowLHS
  induction members with
  | nil => intro ds ps _; simp only [List.zip_nil_left, evalLC_nil]; grind
  | cons m ms ih =>
    intro ds ps hlen
    cases ds with
    | nil =>
      cases ps with
      | nil => simp only [List.zipWith_nil_left, List.zip_nil_right, evalLC_nil]; grind
      | cons p ps => cases hlen
    | cons d ds =>
      cases ps with
      | nil => cases hlen
      | cons p ps =>
        simp only [List.zipWith_cons_cons, List.zip_cons_cons, evalLC_cons]
        rw [ih ds ps (Nat.succ.inj hlen)]
        grind

theorem evalRow_scale (w : Witness F) (members : List Var) (row : LinearRow F) (inv : F) :
    evalRow w members (row.scale inv) = evalRow w members row * inv := by
  unfold evalRow LinearRow.scale
  simp only [evalLC_rowLHS_scale, evalLC_simplify, evalLC_scale]
  grind

theorem evalRow_subScaled (w : Witness F) (members : List Var) (dst pivot : LinearRow F)
    (factor : F) (hlen : dst.coeffs.length = pivot.coeffs.length) :
    evalRow w members (dst.subScaled pivot factor) =
      evalRow w members dst - evalRow w members pivot * factor := by
  unfold evalRow LinearRow.subScaled
  simp only [evalLC_rowLHS_subScaled w factor members _ _ hlen, evalLC_simplify, evalLC_sub,
    evalLC_scale]
  grind

omit [PrimeField F] in
theorem mem_rowSwap (i j : Nat) (rows : List (LinearRow F)) (x : LinearRow F) :
    x ∈ rowSwap i j rows ↔ x ∈ rows := by
  unfold rowSwap
  split
  · next a b ha hb =>
    have hi : i < rows.length := (List.getElem?_eq_some_iff.mp ha).1
    have hj : j < rows.length := (List.getElem?_eq_some_iff.mp hb).1
    constructor
    · intro h
      cases List.mem_or_eq_of_mem_set h with
      | inl h =>
        cases List.mem_or_eq_of_mem_set h with
        | inl h => exact h
        | inr h => rw [h]; exact List.mem_of_getElem? hb
      | inr h => rw [h]; exact List.mem_of_getElem? ha
    · intro h
      obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp h
      have hj' : j < (rows.set i b).length := by rw [List.length_set]; exact hj
      by_cases hki : k = i
      · have hxa : x = a := by
          rw [hki, ha] at hk
          exact (Option.some.inj hk).symm
        rw [hxa]
        exact List.mem_iff_getElem?.mpr ⟨j, List.getElem?_set_self hj'⟩
      · by_cases hkj : k = j
        · have hxb : x = b := by
            rw [hkj, hb] at hk
            exact (Option.some.inj hk).symm
          rw [hxb]
          have hij : j ≠ i := fun e => hki (hkj.trans e)
          exact List.mem_iff_getElem?.mpr
            ⟨i, by rw [List.getElem?_set_ne hij, List.getElem?_set_self hi]⟩
        · exact List.mem_iff_getElem?.mpr
            ⟨k, by
              rw [List.getElem?_set_ne (fun e => hkj e.symm),
                List.getElem?_set_ne (fun e => hki e.symm)]
              exact hk⟩
  · exact Iff.rfl

omit [PrimeField F] in
/-- Membership after overwriting one row. -/
theorem mem_set_cases {rows : List (LinearRow F)} {r : Nat} {old new x : LinearRow F}
    (hold : rows[r]? = some old) :
    x ∈ rows.set r new ↔ x = new ∨ ∃ k, k ≠ r ∧ rows[k]? = some x := by
  have hr : r < rows.length := (List.getElem?_eq_some_iff.mp hold).1
  constructor
  · intro h
    obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp h
    by_cases hkr : k = r
    · rw [hkr, List.getElem?_set_self hr] at hk
      exact Or.inl (Option.some.inj hk).symm
    · rw [List.getElem?_set_ne (fun e => hkr e.symm)] at hk
      exact Or.inr ⟨k, hkr, hk⟩
  · rintro (h | ⟨k, hkr, hk⟩)
    · rw [h]
      exact List.mem_set hr _
    · exact List.mem_iff_getElem?.mpr
        ⟨k, by rw [List.getElem?_set_ne (fun e => hkr e.symm)]; exact hk⟩

/-- **Row swap preserves the solution set.** -/
theorem rowSwap_sat_iff (w : Witness F) (members : List Var) (i j : Nat)
    (rows : List (LinearRow F)) :
    AllRowsSat w members rows ↔ AllRowsSat w members (rowSwap i j rows) :=
  ⟨fun h r hr => h r ((mem_rowSwap i j rows r).mp hr),
    fun h r hr => h r ((mem_rowSwap i j rows r).mpr hr)⟩

/-- **Scaling a row by a non-zero factor preserves the solution set.** -/
theorem rowScale_sat_iff (w : Witness F) (members : List Var) (r : Nat) {inv : F}
    (hinv : inv ≠ 0) (rows : List (LinearRow F)) :
    AllRowsSat w members rows ↔ AllRowsSat w members (rowScale r inv rows) := by
  unfold rowScale
  split
  · next row hrow =>
    have hrm : row ∈ rows := List.mem_of_getElem? hrow
    constructor
    · intro h x hx
      cases (mem_set_cases hrow).mp hx with
      | inl e =>
        rw [e]
        show evalRow w members (row.scale inv) = 0
        rw [evalRow_scale, show evalRow w members row = 0 from h row hrm]
        grind
      | inr e =>
        obtain ⟨k, _, hk⟩ := e
        exact h x (List.mem_of_getElem? hk)
    · intro h x hx
      obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp hx
      by_cases hkr : k = r
      · have hxr : x = row := by
          rw [hkr, hrow] at hk
          exact (Option.some.inj hk).symm
        rw [hxr]
        have hs : evalRow w members (row.scale inv) = 0 :=
          h _ ((mem_set_cases hrow).mpr (Or.inl rfl))
        rw [evalRow_scale] at hs
        cases PrimeField.mul_eq_zero_iff.mp hs with
        | inl h0 => exact h0
        | inr h0 => exact absurd h0 hinv
      · exact h x ((mem_set_cases hrow).mpr (Or.inr ⟨k, hkr, hk⟩))
  · exact Iff.rfl

/-- **Subtracting a multiple of the pivot row from another row preserves the solution
set.** -/
theorem rowElim_sat_iff (w : Witness F) (members : List Var) {piv r : Nat} (hne : piv ≠ r)
    (factor : F) {s : Nat} {rows : List (LinearRow F)} (hwf : RowsWF s rows) :
    AllRowsSat w members rows ↔ AllRowsSat w members (rowElim piv r factor rows) := by
  unfold rowElim
  split
  · next p d hp hd =>
    have hpm : p ∈ rows := List.mem_of_getElem? hp
    have hdm : d ∈ rows := List.mem_of_getElem? hd
    have hlen : d.coeffs.length = p.coeffs.length := (hwf d hdm).trans (hwf p hpm).symm
    constructor
    · intro h x hx
      cases (mem_set_cases hd).mp hx with
      | inl e =>
        rw [e]
        show evalRow w members (d.subScaled p factor) = 0
        rw [evalRow_subScaled w members d p factor hlen,
          show evalRow w members d = 0 from h d hdm,
          show evalRow w members p = 0 from h p hpm]
        grind
      | inr e =>
        obtain ⟨k, _, hk⟩ := e
        exact h x (List.mem_of_getElem? hk)
    · intro h x hx
      obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp hx
      by_cases hkr : k = r
      · have hxr : x = d := by
          rw [hkr, hd] at hk
          exact (Option.some.inj hk).symm
        rw [hxr]
        have hs : evalRow w members (d.subScaled p factor) = 0 :=
          h _ ((mem_set_cases hd).mpr (Or.inl rfl))
        have hpz : evalRow w members p = 0 :=
          h p ((mem_set_cases hd).mpr (Or.inr ⟨piv, hne, hp⟩))
        rw [evalRow_subScaled w members d p factor hlen, hpz] at hs
        show evalRow w members d = 0
        grind
      · exact h x ((mem_set_cases hd).mpr (Or.inr ⟨k, hkr, hk⟩))
  · exact Iff.rfl

/-- Any property of all rows that is stable under the two row rewrites is stable under the
three matrix operations. -/
theorem rowScale_forall {P : LinearRow F → Prop} {r : Nat} {inv : F}
    {rows : List (LinearRow F)} (hP : ∀ x ∈ rows, P x)
    (hs : ∀ x ∈ rows, P (x.scale inv)) : ∀ x ∈ rowScale r inv rows, P x := by
  unfold rowScale
  split
  · next row hrow =>
    intro x hx
    cases (mem_set_cases hrow).mp hx with
    | inl e => rw [e]; exact hs row (List.mem_of_getElem? hrow)
    | inr e =>
      obtain ⟨k, _, hk⟩ := e
      exact hP x (List.mem_of_getElem? hk)
  · exact hP

theorem rowElim_forall {P : LinearRow F → Prop} {piv r : Nat} {factor : F}
    {rows : List (LinearRow F)} (hP : ∀ x ∈ rows, P x)
    (hs : ∀ d ∈ rows, ∀ p ∈ rows, P (d.subScaled p factor)) :
    ∀ x ∈ rowElim piv r factor rows, P x := by
  unfold rowElim
  split
  · next p d hp hd =>
    intro x hx
    cases (mem_set_cases hd).mp hx with
    | inl e => rw [e]; exact hs d (List.mem_of_getElem? hd) p (List.mem_of_getElem? hp)
    | inr e =>
      obtain ⟨k, _, hk⟩ := e
      exact hP x (List.mem_of_getElem? hk)
  · exact hP

/-! ### Sequences of elementary operations -/

/-- The three elementary operations performed by `rref_in_place`. -/
inductive RowOp (F : Type) where
  | swap (i j : Nat)
  | scale (r : Nat) (inv : F)
  | elim (piv r : Nat) (factor : F)

def RowOp.apply : RowOp F → List (LinearRow F) → List (LinearRow F)
  | .swap i j, rows => rowSwap i j rows
  | .scale r inv, rows => rowScale r inv rows
  | .elim piv r factor, rows => rowElim piv r factor rows

/-- Side conditions of `rref_in_place`: the scale factor is the inverse of a non-zero pivot,
and a row is never eliminated against itself (`if r == row { continue; }`). -/
def RowOp.Valid : RowOp F → Prop
  | .swap _ _ => True
  | .scale _ inv => inv ≠ 0
  | .elim piv r _ => piv ≠ r

def applyRowOps (ops : List (RowOp F)) (rows : List (LinearRow F)) : List (LinearRow F) :=
  ops.foldl (fun rs op => op.apply rs) rows

theorem RowOp.apply_wf (op : RowOp F) {s : Nat} {rows : List (LinearRow F)}
    (hwf : RowsWF s rows) : RowsWF s (op.apply rows) := by
  cases op with
  | swap i j => exact fun x hx => hwf x ((mem_rowSwap i j rows x).mp hx)
  | scale r inv =>
    refine rowScale_forall (P := fun x => x.coeffs.length = s) hwf (fun x hx => ?_)
    show (x.coeffs.map _).length = s
    rw [List.length_map]
    exact hwf x hx
  | elim piv r factor =>
    refine rowElim_forall (P := fun x => x.coeffs.length = s) hwf (fun d hd p hp => ?_)
    show (List.zipWith _ d.coeffs p.coeffs).length = s
    rw [List.length_zipWith, hwf d hd, hwf p hp, Nat.min_self]

theorem RowOp.apply_avoids (op : RowOp F) {members : List Var} {rows : List (LinearRow F)}
    (h : RhsAvoids members rows) : RhsAvoids members (op.apply rows) := by
  cases op with
  | swap i j => exact fun x hx => h x ((mem_rowSwap i j rows x).mp hx)
  | scale r inv =>
    refine rowScale_forall (P := fun x => ∀ v, LC.mentions x.rhs v → v ∉ members) h
      (fun x hx v hv => ?_)
    exact h x hx v ((scale_mentions _ _ _).mp (simplify_mentions_subset _ _ hv))
  | elim piv r factor =>
    refine rowElim_forall (P := fun x => ∀ v, LC.mentions x.rhs v → v ∉ members) h
      (fun d hd p hp v hv => ?_)
    have hv' := simplify_mentions_subset _ _ hv
    unfold LC.sub at hv'
    rw [LC.mentions_append, neg_mentions, scale_mentions] at hv'
    cases hv' with
    | inl hv' => exact h d hd v hv'
    | inr hv' => exact h p hp v hv'

theorem RowOp.apply_sat_iff (op : RowOp F) (hv : op.Valid) (w : Witness F)
    (members : List Var) {s : Nat} {rows : List (LinearRow F)} (hwf : RowsWF s rows) :
    AllRowsSat w members rows ↔ AllRowsSat w members (op.apply rows) := by
  cases op with
  | swap i j => exact rowSwap_sat_iff w members i j rows
  | scale r inv => exact rowScale_sat_iff w members r hv rows
  | elim piv r factor => exact rowElim_sat_iff w members hv factor hwf

theorem applyRowOps_wf (ops : List (RowOp F)) {s : Nat} :
    ∀ {rows : List (LinearRow F)}, RowsWF s rows → RowsWF s (applyRowOps ops rows) := by
  induction ops with
  | nil => exact fun h => h
  | cons op rest ih => exact fun h => ih (op.apply_wf h)

theorem applyRowOps_avoids (ops : List (RowOp F)) {members : List Var} :
    ∀ {rows : List (LinearRow F)}, RhsAvoids members rows →
      RhsAvoids members (applyRowOps ops rows) := by
  induction ops with
  | nil => exact fun h => h
  | cons op rest ih => exact fun h => ih (op.apply_avoids h)

/-- **Any sequence of valid elementary operations preserves the solution set exactly.** -/
theorem applyRowOps_sat_iff (ops : List (RowOp F)) (hv : ∀ op ∈ ops, op.Valid)
    (w : Witness F) (members : List Var) {s : Nat} :
    ∀ {rows : List (LinearRow F)}, RowsWF s rows →
      (AllRowsSat w members rows ↔ AllRowsSat w members (applyRowOps ops rows)) := by
  induction ops with
  | nil => exact fun _ => Iff.rfl
  | cons op rest ih =>
    intro rows hwf
    exact (op.apply_sat_iff (hv op List.mem_cons_self) w members hwf).trans
      (ih (fun o ho => hv o (List.mem_cons_of_mem _ ho)) (op.apply_wf hwf))

/-! ### Initial matrix of `resolve_cycle` -/

/-- `Σ` of the coefficients `lc` gives to wire `m`. -/
def sumCoeff : LC F → Var → F
  | [], _ => 0
  | (v, c) :: rest, m => (if v = m then c else 0) + sumCoeff rest m

/-- `matrix[r][c] = matrix[r][c].sub(&coeff)` for every term of `lc` on wire `m`, starting
from `d`. -/
def initCoeff (lc : LC F) (m : Var) (d : F) : F :=
  lc.foldl (fun acc t => if t.1 = m then acc - t.2 else acc) d

/-- Row `r` of the initial matrix, encoding `x_k - subs[k] = 0`: the wire on the diagonal,
its component siblings as matrix columns, everything else on the right-hand side. -/
def initRow (members : List Var) (k : Var) (lc : LC F) : LinearRow F :=
  ⟨members.map (fun m => initCoeff lc m (if k = m then 1 else 0)),
    lc.filter (fun t => !decide (t.1 ∈ members))⟩

/-- The initial `s × s` system of a component. -/
def initRows (members : List Var) (subs : SubMap F) : List (LinearRow F) :=
  members.map (fun k => initRow members k ((SubMap.lookup subs k).getD []))

theorem initCoeff_eq (lc : LC F) (m : Var) (d : F) : initCoeff lc m d = d - sumCoeff lc m := by
  unfold initCoeff
  induction lc generalizing d with
  | nil => simp only [List.foldl_nil, sumCoeff]; grind
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    rw [List.foldl_cons, ih]
    simp only [sumCoeff]
    by_cases h : v = m
    · rw [ite_pos_eq h, ite_pos_eq h]; grind
    · rw [ite_neg_eq h, ite_neg_eq h]; grind

theorem evalLC_zipMap_sub (w : Witness F) (a b : Var → F) (ms : List Var) :
    evalLC w (ms.zip (ms.map (fun m => a m - b m))) =
      evalLC w (ms.zip (ms.map a)) - evalLC w (ms.zip (ms.map b)) := by
  induction ms with
  | nil => simp only [List.map_nil, List.zip_nil_left, evalLC_nil]; grind
  | cons m ms ih =>
    simp only [List.map_cons, List.zip_cons_cons, evalLC_cons]
    rw [ih]
    grind

theorem evalLC_zipMap_add (w : Witness F) (a b : Var → F) (ms : List Var) :
    evalLC w (ms.zip (ms.map (fun m => a m + b m))) =
      evalLC w (ms.zip (ms.map a)) + evalLC w (ms.zip (ms.map b)) := by
  induction ms with
  | nil => simp only [List.map_nil, List.zip_nil_left, evalLC_nil]; grind
  | cons m ms ih =>
    simp only [List.map_cons, List.zip_cons_cons, evalLC_cons]
    rw [ih]
    grind

theorem evalLC_zipMap_zero (w : Witness F) (a : Var → F) (ms : List Var)
    (h : ∀ m ∈ ms, a m = 0) : evalLC w (ms.zip (ms.map a)) = 0 := by
  induction ms with
  | nil => rfl
  | cons m ms ih =>
    simp only [List.map_cons, List.zip_cons_cons, evalLC_cons]
    rw [ih (fun x hx => h x (List.mem_cons_of_mem _ hx)), h m List.mem_cons_self]
    grind

theorem evalLC_zipMap_delta (w : Witness F) (k : Var) (c : F) {ms : List Var}
    (hnd : ms.Nodup) (hk : k ∈ ms) :
    evalLC w (ms.zip (ms.map (fun m => if k = m then c else 0))) = c * w k := by
  induction ms with
  | nil => cases hk
  | cons m ms ih =>
    obtain ⟨hm, hnd'⟩ := List.nodup_cons.mp hnd
    simp only [List.map_cons, List.zip_cons_cons, evalLC_cons]
    by_cases e : k = m
    · subst e
      rw [ite_pos_eq rfl, evalLC_zipMap_zero w _ ms (fun x hx =>
        ite_neg_eq (fun (e' : k = x) => hm (e' ▸ hx)))]
      grind
    · rw [ite_neg_eq e]
      have hk' : k ∈ ms := by
        cases List.mem_cons.mp hk with
        | inl h => exact absurd h e
        | inr h => exact h
      rw [ih hnd' hk']
      grind

theorem evalLC_zipMap_sumCoeff (w : Witness F) (lc : LC F) {ms : List Var} (hnd : ms.Nodup) :
    evalLC w (ms.zip (ms.map (sumCoeff lc))) =
      evalLC w (lc.filter (fun t => decide (t.1 ∈ ms))) := by
  induction lc with
  | nil => exact evalLC_zipMap_zero w _ ms (fun _ _ => rfl)
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    have hfun : sumCoeff ((v, c) :: rest) = fun m => (if v = m then c else 0) + sumCoeff rest m :=
      rfl
    rw [hfun, evalLC_zipMap_add, ih]
    by_cases hv : v ∈ ms
    · rw [List.filter_cons_of_pos (by simpa using hv), evalLC_cons,
        evalLC_zipMap_delta w v c hnd hv]
    · rw [List.filter_cons_of_neg (by simpa using hv),
        evalLC_zipMap_zero w _ ms (fun x hx => ite_neg_eq (fun (e : v = x) => hv (e ▸ hx)))]
      grind

theorem evalLC_filter_split (w : Witness F) (p : Var × F → Bool) (lc : LC F) :
    evalLC w lc = evalLC w (lc.filter p) + evalLC w (lc.filter (fun t => !p t)) := by
  induction lc with
  | nil => simp only [List.filter_nil, evalLC_nil]; grind
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    cases hp : p (v, c) with
    | true =>
      rw [List.filter_cons_of_pos hp, List.filter_cons_of_neg (by simp [hp]), evalLC_cons,
        evalLC_cons, ih]
      grind
    | false =>
      rw [List.filter_cons_of_neg (by simp [hp]), List.filter_cons_of_pos (by simp [hp]),
        evalLC_cons, evalLC_cons, ih]
      grind

/-- The initial row is exactly `x_k - subs[k]`. -/
theorem evalRow_initRow (w : Witness F) {members : List Var} (hnd : members.Nodup) {k : Var}
    (hk : k ∈ members) (lc : LC F) :
    evalRow w members (initRow members k lc) = w k - evalLC w lc := by
  unfold evalRow initRow rowLHS
  have hfun : (fun m => initCoeff lc m (if k = m then 1 else 0)) =
      fun m => (if k = m then (1 : F) else 0) - sumCoeff lc m :=
    funext (fun m => initCoeff_eq lc m _)
  simp only [hfun]
  rw [evalLC_zipMap_sub, evalLC_zipMap_delta w k 1 hnd hk, evalLC_zipMap_sumCoeff w lc hnd,
    evalLC_filter_split w (fun t => decide (t.1 ∈ members)) lc]
  grind

/-- The initial matrix encodes the component's equations `x_k = subs[k]`. -/
theorem initRows_sat_iff (w : Witness F) {members : List Var} (hnd : members.Nodup)
    (subs : SubMap F) (hkeys : ∀ k ∈ members, (SubMap.lookup subs k).isSome = true) :
    AllRowsSat w members (initRows members subs) ↔
      ∀ k ∈ members, ∀ lc, SubMap.lookup subs k = some lc → w k = evalLC w lc := by
  unfold AllRowsSat initRows RowSat
  rw [List.forall_mem_map]
  constructor
  · intro h k hk lc hl
    have := h k hk
    rw [hl, evalRow_initRow w hnd hk] at this
    exact PrimeField.eq_of_sub_eq_zero this
  · intro h k hk
    obtain ⟨lc, hl⟩ := Option.isSome_iff_exists.mp (hkeys k hk)
    rw [hl, evalRow_initRow w hnd hk]
    exact PrimeField.sub_eq_zero_iff.mpr (h k hk lc hl)

theorem initRows_wf (members : List Var) (subs : SubMap F) :
    RowsWF members.length (initRows members subs) := by
  intro r hr
  obtain ⟨k, _, rfl⟩ := List.mem_map.mp hr
  exact List.length_map _

theorem initRows_avoids (members : List Var) (subs : SubMap F) :
    RhsAvoids members (initRows members subs) := by
  intro r hr v hv
  obtain ⟨k, _, rfl⟩ := List.mem_map.mp hr
  obtain ⟨c, hc⟩ := hv
  have := (List.mem_filter.mp hc).2
  simpa using this

/-! ### Extraction after `rref_in_place` -/

/-- `rows[i]` (a dummy empty row out of range). -/
def rowAt (rows : List (LinearRow F)) (i : Nat) : LinearRow F := (rows[i]?).getD ⟨[], []⟩

/-- `matrix[r][c]`. -/
def coefAt (coeffs : List F) (c : Nat) : F := (coeffs[c]?).getD 0

/-- `members[c]`. -/
def memberAt (members : List Var) (c : Nat) : Var := (members[c]?).getD 0

/-- The wires of the pivot columns (`is_pivot_col`). -/
def pivotVars (members : List Var) (pivots : List (Nat × Nat)) : List Var :=
  pivots.map (fun p => memberAt members p.2)

/-- A free-column entry that the extraction keeps: not a pivot column, non-zero coefficient. -/
def isFreeTerm (members : List Var) (pivots : List (Nat × Nat)) (t : Var × F) : Bool :=
  !decide (t.1 ∈ pivotVars members pivots) && !decide (t.2 = 0)

/-- Value of a pivot wire: its row's right-hand side minus the free-wire terms still on the
row (`cycles.rs:128-140`). -/
def pivotValue (members : List Var) (pivots : List (Nat × Nat)) (row : LinearRow F) : LC F :=
  LC.simplify
    (row.rhs ++ LC.neg ((rowLHS members row.coeffs).filter (isFreeTerm members pivots)))

/-- The substitutions re-inserted for the pivot wires. -/
def pivotSubs (members : List Var) (pivots : List (Nat × Nat)) (rows : List (LinearRow F)) :
    SubMap F :=
  pivots.map (fun p => (memberAt members p.2, pivotValue members pivots (rowAt rows p.1)))

/-- `leftovers`: all-zero rows whose simplified right-hand side is non-empty, re-emitted as
`1 * rhs = 0` (`cycles.rs:148-160`). -/
def leftoverRows (rows : List (LinearRow F)) : System F :=
  (rows.filter (fun row =>
      row.coeffs.all (fun c => decide (c = 0)) && !(LC.simplify row.rhs).isEmpty)).map
    (fun row => rowConstraint (LC.simplify row.rhs))

/-- Reduced row-echelon form with respect to the pivot list returned by `rref_in_place`:
each pivot entry is `1`, a pivot row is zero in every other pivot column, a column holds at
most one pivot, and every row without a pivot is zero. -/
structure IsRREF (members : List Var) (rows : List (LinearRow F))
    (pivots : List (Nat × Nat)) : Prop where
  colLt : ∀ p ∈ pivots, p.2 < members.length
  rowLt : ∀ p ∈ pivots, p.1 < rows.length
  colInj : ∀ p ∈ pivots, ∀ q ∈ pivots, p.2 = q.2 → p.1 = q.1
  pivotOne : ∀ p ∈ pivots, coefAt (rowAt rows p.1).coeffs p.2 = 1
  pivotClear : ∀ p ∈ pivots, ∀ q ∈ pivots, q.2 ≠ p.2 →
    coefAt (rowAt rows p.1).coeffs q.2 = 0
  zeroRows : ∀ i row, rows[i]? = some row → (∀ p ∈ pivots, p.1 ≠ i) →
    ∀ c ∈ row.coeffs, c = 0

omit [PrimeField F] in
theorem getElem?_rowAt {rows : List (LinearRow F)} {i : Nat} (h : i < rows.length) :
    rows[i]? = some (rowAt rows i) := by
  unfold rowAt
  rw [List.getElem?_eq_getElem h]
  rfl

theorem getElem?_coefAt {coeffs : List F} {c : Nat} (h : c < coeffs.length) :
    coeffs[c]? = some (coefAt coeffs c) := by
  unfold coefAt
  rw [List.getElem?_eq_getElem h]
  rfl

theorem getElem?_memberAt {members : List Var} {c : Nat} (h : c < members.length) :
    members[c]? = some (memberAt members c) := by
  unfold memberAt
  rw [List.getElem?_eq_getElem h]
  rfl

omit [PrimeField F] in
theorem zip_mem_of_getElem? {ms : List Var} :
    ∀ {cs : List F} {c : Nat} {v : Var} {x : F},
      ms[c]? = some v → cs[c]? = some x → (v, x) ∈ ms.zip cs := by
  induction ms with
  | nil =>
    intro cs c v x h _
    rw [List.getElem?_nil] at h
    cases h
  | cons m ms ih =>
    intro cs c v x h1 h2
    cases cs with
    | nil =>
      rw [List.getElem?_nil] at h2
      cases h2
    | cons a cs =>
      cases c with
      | zero =>
        rw [List.getElem?_cons_zero] at h1 h2
        cases h1
        cases h2
        exact List.mem_cons_self
      | succ c =>
        rw [List.getElem?_cons_succ] at h1 h2
        exact List.mem_cons_of_mem _ (ih h1 h2)

omit [PrimeField F] in
theorem getElem?_of_zip_mem {ms : List Var} :
    ∀ {cs : List F} {v : Var} {x : F},
      (v, x) ∈ ms.zip cs → ∃ c : Nat, ms[c]? = some v ∧ cs[c]? = some x := by
  induction ms with
  | nil =>
    intro cs v x h
    rw [List.zip_nil_left] at h
    cases h
  | cons m ms ih =>
    intro cs v x h
    cases cs with
    | nil =>
      rw [List.zip_nil_right] at h
      cases h
    | cons a cs =>
      rw [List.zip_cons_cons] at h
      cases List.mem_cons.mp h with
      | inl e =>
        cases e
        exact ⟨0, List.getElem?_cons_zero, List.getElem?_cons_zero⟩
      | inr h' =>
        obtain ⟨c, h1, h2⟩ := ih h'
        exact ⟨c + 1, by rw [List.getElem?_cons_succ]; exact h1,
          by rw [List.getElem?_cons_succ]; exact h2⟩

theorem nodup_getElem?_inj {ms : List Var} (hnd : ms.Nodup) :
    ∀ {i j : Nat} {v : Var}, ms[i]? = some v → ms[j]? = some v → i = j := by
  induction ms with
  | nil =>
    intro i j v h _
    rw [List.getElem?_nil] at h
    cases h
  | cons m ms ih =>
    obtain ⟨hm, hnd'⟩ := List.nodup_cons.mp hnd
    intro i j v h1 h2
    cases i with
    | zero =>
      cases j with
      | zero => rfl
      | succ j =>
        rw [List.getElem?_cons_zero] at h1
        rw [List.getElem?_cons_succ] at h2
        cases h1
        exact absurd (List.mem_of_getElem? h2) hm
    | succ i =>
      cases j with
      | zero =>
        rw [List.getElem?_cons_zero] at h2
        rw [List.getElem?_cons_succ] at h1
        cases h2
        exact absurd (List.mem_of_getElem? h1) hm
      | succ j =>
        rw [List.getElem?_cons_succ] at h1 h2
        rw [ih hnd' h1 h2]

/-- With distinct unknowns, one column splits off the left-hand side. -/
theorem evalLC_zip_split (w : Witness F) {ms : List Var} (hnd : ms.Nodup) :
    ∀ {cs : List F} {v : Var} {x : F}, (v, x) ∈ ms.zip cs →
      evalLC w (ms.zip cs) =
        x * w v + evalLC w ((ms.zip cs).filter (fun t => !decide (t.1 = v))) := by
  induction ms with
  | nil =>
    intro cs v x h
    rw [List.zip_nil_left] at h
    cases h
  | cons m ms ih =>
    obtain ⟨hm, hnd'⟩ := List.nodup_cons.mp hnd
    intro cs v x h
    cases cs with
    | nil =>
      rw [List.zip_nil_right] at h
      cases h
    | cons a cs =>
      rw [List.zip_cons_cons] at h ⊢
      cases List.mem_cons.mp h with
      | inl e =>
        have hv : v = m := (Prod.mk.inj e).1
        have hx : x = a := (Prod.mk.inj e).2
        subst hv hx
        have hself : (ms.zip cs).filter (fun t => !decide (t.1 = v)) = ms.zip cs := by
          apply List.filter_eq_self.mpr
          rintro ⟨u, y⟩ ht
          have hne : u ≠ v := fun e => hm (e ▸ (List.of_mem_zip ht).1)
          simpa using hne
        rw [List.filter_cons_of_neg (by simp), hself, evalLC_cons]
      | inr h' =>
        have hne : m ≠ v := fun e => hm (e ▸ (List.of_mem_zip h').1)
        rw [List.filter_cons_of_pos (by simpa using hne), evalLC_cons, evalLC_cons,
          ih hnd' h']
        grind

/-- Two filters that only disagree on zero-coefficient terms evaluate alike. -/
theorem evalLC_filter_congr (w : Witness F) (p q : Var × F → Bool) (lc : LC F)
    (h : ∀ t ∈ lc, p t ≠ q t → t.2 = 0) :
    evalLC w (lc.filter p) = evalLC w (lc.filter q) := by
  induction lc with
  | nil => rfl
  | cons t rest ih =>
    obtain ⟨v, c⟩ := t
    have ih' := ih (fun t ht => h t (List.mem_cons_of_mem _ ht))
    cases hp : p (v, c) with
    | true =>
      cases hq : q (v, c) with
      | true =>
        rw [List.filter_cons_of_pos hp, List.filter_cons_of_pos hq, evalLC_cons, evalLC_cons,
          ih']
      | false =>
        have hc : c = 0 := h (v, c) List.mem_cons_self (by simp [hp, hq])
        rw [List.filter_cons_of_pos hp, List.filter_cons_of_neg (by simp [hq]), evalLC_cons,
          ih', hc]
        grind
    | false =>
      cases hq : q (v, c) with
      | true =>
        have hc : c = 0 := h (v, c) List.mem_cons_self (by simp [hp, hq])
        rw [List.filter_cons_of_neg (by simp [hp]), List.filter_cons_of_pos hq, evalLC_cons,
          ih', hc]
        grind
      | false =>
        rw [List.filter_cons_of_neg (by simp [hp]), List.filter_cons_of_neg (by simp [hq])]
        exact ih'

theorem evalLC_rowLHS_zero (w : Witness F) (members : List Var) :
    ∀ (cs : List F), (∀ c ∈ cs, c = 0) → evalLC w (rowLHS members cs) = 0 := by
  unfold rowLHS
  induction members with
  | nil => intro cs _; rw [List.zip_nil_left]; rfl
  | cons m ms ih =>
    intro cs h
    cases cs with
    | nil => rw [List.zip_nil_right]; rfl
    | cons a cs =>
      rw [List.zip_cons_cons, evalLC_cons, ih cs (fun c hc => h c (List.mem_cons_of_mem _ hc)),
        h a List.mem_cons_self]
      grind

/-- A pivot row reads `x_pivot + Σ_free coeff * x_free`. -/
theorem evalLC_pivotRow (w : Witness F) {members : List Var} {rows : List (LinearRow F)}
    {pivots : List (Nat × Nat)} (hnd : members.Nodup) (hwf : RowsWF members.length rows)
    (hr : IsRREF members rows pivots) {p : Nat × Nat} (hp : p ∈ pivots) :
    evalLC w (rowLHS members (rowAt rows p.1).coeffs) =
      w (memberAt members p.2) +
        evalLC w ((rowLHS members (rowAt rows p.1).coeffs).filter
          (isFreeTerm members pivots)) := by
  have hrow := getElem?_rowAt (hr.rowLt p hp)
  have hlen : (rowAt rows p.1).coeffs.length = members.length :=
    hwf _ (List.mem_of_getElem? hrow)
  have hmv := getElem?_memberAt (hr.colLt p hp)
  have hcv : (rowAt rows p.1).coeffs[p.2]? = some 1 := by
    rw [getElem?_coefAt (by rw [hlen]; exact hr.colLt p hp), hr.pivotOne p hp]
  have hin := zip_mem_of_getElem? hmv hcv
  unfold rowLHS
  rw [evalLC_zip_split w hnd hin,
    evalLC_filter_congr w _ (isFreeTerm members pivots) _ ?_]
  · grind
  · rintro ⟨u, y⟩ ht hne
    show y = 0
    by_cases hu : u ∈ pivotVars members pivots
    · have hfree : isFreeTerm members pivots (u, y) = false := by simp [isFreeTerm, hu]
      rw [hfree] at hne
      have huv : u ≠ memberAt members p.2 := by
        intro e
        apply hne
        simp [e]
      obtain ⟨q, hq, hqu⟩ := List.mem_map.mp hu
      have hqp : q.2 ≠ p.2 := fun e => huv (by rw [← hqu, e])
      obtain ⟨c, h1, h2⟩ := getElem?_of_zip_mem ht
      have hmq := getElem?_memberAt (hr.colLt q hq)
      rw [hqu] at hmq
      have hc : c = q.2 := nodup_getElem?_inj hnd h1 hmq
      have h0 := hr.pivotClear p hp q hq hqp
      unfold coefAt at h0
      rw [← hc, h2] at h0
      exact h0
    · by_cases hy : y = 0
      · exact hy
      · have hfree : isFreeTerm members pivots (u, y) = true := by simp [isFreeTerm, hu, hy]
        rw [hfree] at hne
        have huv : u = memberAt members p.2 := by
          apply Classical.byContradiction
          intro e
          apply hne
          simp [e]
        exact absurd (huv ▸ List.mem_map.mpr ⟨p, hp, rfl⟩) hu

theorem evalLC_pivotValue (w : Witness F) (members : List Var) (pivots : List (Nat × Nat))
    (row : LinearRow F) :
    evalLC w (pivotValue members pivots row) =
      evalLC w row.rhs -
        evalLC w ((rowLHS members row.coeffs).filter (isFreeTerm members pivots)) := by
  unfold pivotValue
  rw [evalLC_simplify, evalLC_append, evalLC_neg]
  grind

/-- A pivot row holds iff its pivot wire equals the extracted value. -/
theorem pivotRow_sat_iff (w : Witness F) {members : List Var} {rows : List (LinearRow F)}
    {pivots : List (Nat × Nat)} (hnd : members.Nodup) (hwf : RowsWF members.length rows)
    (hr : IsRREF members rows pivots) {p : Nat × Nat} (hp : p ∈ pivots) :
    RowSat w members (rowAt rows p.1) ↔
      w (memberAt members p.2) =
        evalLC w (pivotValue members pivots (rowAt rows p.1)) := by
  unfold RowSat evalRow
  rw [evalLC_pivotValue, evalLC_pivotRow w hnd hwf hr hp]
  generalize w (memberAt members p.2) = x
  generalize evalLC w (List.filter _ _) = y
  generalize evalLC w (rowAt rows p.1).rhs = z
  constructor <;> intro h <;> grind

omit [PrimeField F] in
theorem lookup_map_of_mem {α : Type} (key : α → Var) (val : α → LC F) :
    ∀ (l : List α) (a : α), a ∈ l → (∀ b ∈ l, key b = key a → val b = val a) →
      SubMap.lookup (l.map (fun x => (key x, val x))) (key a) = some (val a) := by
  intro l
  induction l with
  | nil => intro a ha; cases ha
  | cons x xs ih =>
    intro a ha hval
    rw [List.map_cons, SubMap.lookup_cons]
    by_cases e : key x = key a
    · rw [ite_pos_eq e, hval x List.mem_cons_self e]
    · rw [ite_neg_eq e]
      cases List.mem_cons.mp ha with
      | inl h => exact absurd (by rw [h]) e
      | inr h => exact ih a h (fun b hb => hval b (List.mem_cons_of_mem _ hb))

omit [PrimeField F] in
theorem lookup_map_some {α : Type} (key : α → Var) (val : α → LC F) :
    ∀ (l : List α) (k : Var) (lc : LC F),
      SubMap.lookup (l.map (fun x => (key x, val x))) k = some lc →
        ∃ a ∈ l, key a = k ∧ val a = lc := by
  intro l
  induction l with
  | nil => intro k lc h; cases h
  | cons x xs ih =>
    intro k lc h
    rw [List.map_cons, SubMap.lookup_cons] at h
    by_cases e : key x = k
    · rw [ite_pos_eq e] at h
      exact ⟨x, List.mem_cons_self, e, Option.some.inj h⟩
    · rw [ite_neg_eq e] at h
      obtain ⟨a, ha, h1, h2⟩ := ih k lc h
      exact ⟨a, List.mem_cons_of_mem _ ha, h1, h2⟩

theorem lookup_pivotSubs_some {members : List Var} {rows : List (LinearRow F)}
    {pivots : List (Nat × Nat)} {k : Var} {lc : LC F}
    (h : SubMap.lookup (pivotSubs members pivots rows) k = some lc) :
    ∃ p ∈ pivots, memberAt members p.2 = k ∧
      pivotValue members pivots (rowAt rows p.1) = lc :=
  lookup_map_some (fun p : Nat × Nat => memberAt members p.2)
    (fun p => pivotValue members pivots (rowAt rows p.1)) pivots k lc h

/-- **Extraction is exact.** For a matrix in reduced row-echelon form, the rows hold iff
every pivot substitution holds and every re-emitted leftover row holds. -/
theorem extract_sat_iff (w : Witness F) {members : List Var} {rows : List (LinearRow F)}
    {pivots : List (Nat × Nat)} (hnd : members.Nodup) (hwf : RowsWF members.length rows)
    (hr : IsRREF members rows pivots) (h1 : w Var.ONE = 1) :
    AllRowsSat w members rows ↔
      SubMap.SatisfiesSub w (pivotSubs members pivots rows) ∧
        ∀ c ∈ leftoverRows rows, SatisfiesConstraint w c := by
  constructor
  · intro h
    refine ⟨fun k lc hl => ?_, fun c hc => ?_⟩
    · obtain ⟨p, hp, rfl, rfl⟩ := lookup_pivotSubs_some hl
      exact (pivotRow_sat_iff w hnd hwf hr hp).mp
        (h _ (List.mem_of_getElem? (getElem?_rowAt (hr.rowLt p hp))))
    · obtain ⟨row, hrow, rfl⟩ := List.mem_map.mp hc
      obtain ⟨hm, hcond⟩ := List.mem_filter.mp hrow
      have hz : ∀ c ∈ row.coeffs, c = 0 := fun c hc' =>
        of_decide_eq_true (List.all_eq_true.mp (Bool.and_eq_true_iff.mp hcond).1 c hc')
      have hsat : evalRow w members row = 0 := h row hm
      unfold evalRow at hsat
      rw [evalLC_rowLHS_zero w members _ hz] at hsat
      apply (satisfiesConstraint_rowConstraint h1 _).mpr
      rw [evalLC_simplify]
      grind
  · rintro ⟨hs, hl⟩ row hrow
    obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hrow
    by_cases hex : ∃ p ∈ pivots, p.1 = i
    · obtain ⟨p, hp, rfl⟩ := hex
      have hrow' : row = rowAt rows p.1 := by
        have := getElem?_rowAt (hr.rowLt p hp)
        rw [hi] at this
        exact Option.some.inj this
      rw [hrow']
      apply (pivotRow_sat_iff w hnd hwf hr hp).mpr
      refine hs _ _ (lookup_map_of_mem (fun p : Nat × Nat => memberAt members p.2)
        (fun p => pivotValue members pivots (rowAt rows p.1)) pivots p hp (fun q hq hkey => ?_))
      have hq2 := getElem?_memberAt (hr.colLt q hq)
      have hkey' : memberAt members q.2 = memberAt members p.2 := hkey
      rw [hkey'] at hq2
      have h2 : q.2 = p.2 := nodup_getElem?_inj hnd hq2 (getElem?_memberAt (hr.colLt p hp))
      show pivotValue members pivots (rowAt rows q.1) =
        pivotValue members pivots (rowAt rows p.1)
      rw [hr.colInj q hq p hp h2]
    · have hz := hr.zeroRows i row hi (fun p hp e => hex ⟨p, hp, e⟩)
      have hrhs : evalLC w row.rhs = 0 := by
        by_cases hn : LC.simplify row.rhs = []
        · exact evalLC_zero_of_simplify_nil hn w
        · have hmem : rowConstraint (LC.simplify row.rhs) ∈ leftoverRows rows := by
            refine List.mem_map.mpr ⟨row, List.mem_filter.mpr ⟨hrow, ?_⟩, rfl⟩
            refine Bool.and_eq_true_iff.mpr
              ⟨List.all_eq_true.mpr (fun c hc => decide_eq_true (hz c hc)), ?_⟩
            cases hsr : LC.simplify row.rhs with
            | nil => exact absurd hsr hn
            | cons _ _ => rfl
          rw [← evalLC_simplify]
          exact (satisfiesConstraint_rowConstraint h1 _).mp (hl _ hmem)
      show evalRow w members row = 0
      unfold evalRow
      rw [evalLC_rowLHS_zero w members _ hz, hrhs]
      grind

theorem pivotSubs_key {members : List Var} {rows : List (LinearRow F)}
    {pivots : List (Nat × Nat)} (hr : IsRREF members rows pivots) {k : Var} {lc : LC F}
    (hl : SubMap.lookup (pivotSubs members pivots rows) k = some lc) :
    k ∈ members ∧ k ∈ pivotVars members pivots := by
  obtain ⟨p, hp, rfl, _⟩ := lookup_pivotSubs_some hl
  exact ⟨List.mem_of_getElem? (getElem?_memberAt (hr.colLt p hp)),
    List.mem_map.mpr ⟨p, hp, rfl⟩⟩

/-- **Intra-component acyclicity**: an extracted pivot value mentions no pivot wire. -/
theorem pivotSubs_isCanonical {members : List Var} {rows : List (LinearRow F)}
    {pivots : List (Nat × Nat)} (hav : RhsAvoids members rows)
    (hr : IsRREF members rows pivots) : SubMap.IsCanonical (pivotSubs members pivots rows) := by
  intro k lc hl v hv
  obtain ⟨p, hp, _, rfl⟩ := lookup_pivotSubs_some hl
  cases hl' : SubMap.lookup (pivotSubs members pivots rows) v with
  | none => rfl
  | some r =>
    obtain ⟨hvm, hvp⟩ := pivotSubs_key hr hl'
    have hv' := simplify_mentions_subset _ _ hv
    rw [LC.mentions_append, neg_mentions] at hv'
    cases hv' with
    | inl h =>
      exact absurd hvm
        (hav _ (List.mem_of_getElem? (getElem?_rowAt (hr.rowLt p hp))) v h)
    | inr h =>
      obtain ⟨c, hc⟩ := h
      have hfree := (List.mem_filter.mp hc).2
      unfold isFreeTerm at hfree
      have := (Bool.and_eq_true_iff.mp hfree).1
      exact absurd hvp (by simpa using this)

/-- The matrix handed to the extraction: the component's initial rows after the elementary
operations performed by `rref_in_place`. -/
def cycleRows (members : List Var) (ops : List (RowOp F)) (subs : SubMap F) :
    List (LinearRow F) :=
  applyRowOps ops (initRows members subs)

/-- **`resolve_cycle` is an exact rewrite of a component** (of any size, including the
self-loop `s = 1`). If the matrix reached by valid elementary operations is in reduced
row-echelon form, a witness satisfies the component's original equations iff it satisfies
the extracted pivot substitutions and the re-emitted leftover rows; the extracted map is
one-hop canonical, i.e. no pivot value mentions a pivot wire, and its keys are members. -/
theorem resolveCycle_coupled_equiv {members : List Var} {subs : SubMap F}
    {ops : List (RowOp F)} {pivots : List (Nat × Nat)} (hnd : members.Nodup)
    (hkeys : ∀ k ∈ members, (SubMap.lookup subs k).isSome = true)
    (hops : ∀ op ∈ ops, op.Valid)
    (hr : IsRREF members (cycleRows members ops subs) pivots) :
    (∀ w : Witness F, w Var.ONE = 1 →
      ((∀ k ∈ members, ∀ lc, SubMap.lookup subs k = some lc → w k = evalLC w lc) ↔
        SubMap.SatisfiesSub w (pivotSubs members pivots (cycleRows members ops subs)) ∧
          ∀ c ∈ leftoverRows (cycleRows members ops subs), SatisfiesConstraint w c)) ∧
      SubMap.IsCanonical (pivotSubs members pivots (cycleRows members ops subs)) ∧
      ∀ k lc, SubMap.lookup (pivotSubs members pivots (cycleRows members ops subs)) k = some lc →
        k ∈ members := by
  have hwf0 := initRows_wf members subs
  have hwf : RowsWF members.length (cycleRows members ops subs) := applyRowOps_wf ops hwf0
  refine ⟨fun w h1 => ?_, ?_, fun k lc hl => (pivotSubs_key hr hl).1⟩
  · rw [← initRows_sat_iff w hnd subs hkeys,
      applyRowOps_sat_iff ops hops w members hwf0]
    exact extract_sat_iff w hnd hwf hr h1
  · exact pivotSubs_isCanonical (applyRowOps_avoids ops (initRows_avoids members subs)) hr

/-! ### `resolve_cycle` on the whole map, and a sequence of components -/

/-- Remove the keys selected by `t`. -/
def dropKeys (t : Var → Bool) (subs : SubMap F) : SubMap F := subs.filter (fun e => !t e.1)

omit [PrimeField F] in
theorem lookup_dropKeys (t : Var → Bool) (subs : SubMap F) (v : Var) :
    SubMap.lookup (dropKeys t subs) v = if t v = true then none else SubMap.lookup subs v := by
  induction subs with
  | nil => simp [dropKeys, SubMap.lookup]
  | cons e rest ih =>
    obtain ⟨k, lc⟩ := e
    unfold dropKeys at ih ⊢
    cases htk : t k with
    | true =>
      rw [List.filter_cons_of_neg (by simp [htk]), ih, SubMap.lookup_cons]
      by_cases e : k = v
      · subst e
        simp [htk]
      · simp [e]
    | false =>
      rw [List.filter_cons_of_pos (by simp [htk]), SubMap.lookup_cons, SubMap.lookup_cons, ih]
      by_cases e : k = v
      · subst e
        simp [htk]
      · simp [e]

omit [PrimeField F] in
theorem lookup_dropKeys_of_true {t : Var → Bool} {v : Var} (subs : SubMap F)
    (h : t v = true) : SubMap.lookup (dropKeys t subs) v = none := by
  rw [lookup_dropKeys, ite_pos_eq h]

omit [PrimeField F] in
theorem lookup_dropKeys_of_false {t : Var → Bool} {v : Var} (subs : SubMap F)
    (h : t v = false) : SubMap.lookup (dropKeys t subs) v = SubMap.lookup subs v := by
  rw [lookup_dropKeys, ite_neg_eq (by simp [h])]

omit [PrimeField F] in
theorem lookup_dropKeys_some {t : Var → Bool} {v : Var} {subs : SubMap F} {lc : LC F}
    (h : SubMap.lookup (dropKeys t subs) v = some lc) :
    t v = false ∧ SubMap.lookup subs v = some lc := by
  cases htv : t v with
  | true => rw [lookup_dropKeys_of_true subs htv] at h; cases h
  | false => rw [lookup_dropKeys_of_false subs htv] at h; exact ⟨rfl, h⟩

omit [PrimeField F] in
theorem lookup_append_none {a : SubMap F} {k : Var} (b : SubMap F)
    (h : SubMap.lookup a k = none) : SubMap.lookup (a ++ b) k = SubMap.lookup b k := by
  rw [lookup_append, h]

omit [PrimeField F] in
theorem lookup_append_some {a : SubMap F} {k : Var} {r : LC F} (b : SubMap F)
    (h : SubMap.lookup a k = some r) : SubMap.lookup (a ++ b) k = some r := by
  rw [lookup_append, h]

/-- `all_subs` after `resolve_cycle`: every member removed, the pivot wires re-inserted. -/
def resolveCycleMap (members : List Var) (pivots : List (Nat × Nat))
    (rows : List (LinearRow F)) (subs : SubMap F) : SubMap F :=
  pivotSubs members pivots rows ++ dropKeys (fun v => decide (v ∈ members)) subs

/-- **`resolve_cycle` preserves the coupled system**: the old map holds iff the new map and
the leftover rows hold. -/
theorem resolveCycleMap_equiv {members : List Var} {subs : SubMap F}
    {ops : List (RowOp F)} {pivots : List (Nat × Nat)} (hnd : members.Nodup)
    (hkeys : ∀ k ∈ members, (SubMap.lookup subs k).isSome = true)
    (hops : ∀ op ∈ ops, op.Valid)
    (hr : IsRREF members (cycleRows members ops subs) pivots)
    {w : Witness F} (h1 : w Var.ONE = 1) :
    SubMap.SatisfiesSub w subs ↔
      SubMap.SatisfiesSub w
          (resolveCycleMap members pivots (cycleRows members ops subs) subs) ∧
        ∀ c ∈ leftoverRows (cycleRows members ops subs), SatisfiesConstraint w c := by
  obtain ⟨hiff, _, hkey⟩ := resolveCycle_coupled_equiv hnd hkeys hops hr
  unfold resolveCycleMap
  constructor
  · intro hsub
    obtain ⟨hp, hl⟩ := (hiff w h1).mp (fun k _ lc hl => hsub k lc hl)
    refine ⟨fun v lc h => ?_, hl⟩
    cases hpv : SubMap.lookup (pivotSubs members pivots (cycleRows members ops subs)) v with
    | none =>
      rw [lookup_append_none _ hpv] at h
      exact hsub v lc (lookup_dropKeys_some h).2
    | some r =>
      rw [lookup_append_some _ hpv] at h
      rw [← Option.some.inj h]
      exact hp v r hpv
  · rintro ⟨hnew, hl⟩
    have hp : SubMap.SatisfiesSub w (pivotSubs members pivots (cycleRows members ops subs)) :=
      fun k lc h => hnew k lc (lookup_append_some _ h)
    have hmem := (hiff w h1).mpr ⟨hp, hl⟩
    intro v lc h
    by_cases hm : v ∈ members
    · exact hmem v hm lc h
    · apply hnew v lc
      have hpv : SubMap.lookup (pivotSubs members pivots (cycleRows members ops subs)) v
          = none := by
        cases hpv : SubMap.lookup (pivotSubs members pivots (cycleRows members ops subs)) v with
        | none => rfl
        | some r => exact absurd (hkey v r hpv) hm
      rw [lookup_append_none _ hpv, lookup_dropKeys_of_false _ (by simpa using hm)]
      exact h

/-- `resolve_cycle` never adds a key: pivots are members, members were keys. -/
theorem resolveCycleMap_keys {members : List Var} {subs : SubMap F}
    {rows : List (LinearRow F)} {pivots : List (Nat × Nat)}
    (hkeys : ∀ k ∈ members, (SubMap.lookup subs k).isSome = true)
    (hr : IsRREF members rows pivots) {k : Var}
    (h : (SubMap.lookup (resolveCycleMap members pivots rows subs) k).isSome = true) :
    (SubMap.lookup subs k).isSome = true := by
  unfold resolveCycleMap at h
  cases hpv : SubMap.lookup (pivotSubs members pivots rows) k with
  | none =>
    rw [lookup_append_none _ hpv] at h
    obtain ⟨r, hr'⟩ := Option.isSome_iff_exists.mp h
    rw [(lookup_dropKeys_some hr').2]
    rfl
  | some r => exact hkeys k (pivotSubs_key hr hpv).1

/-- One cyclic component together with what `rref_in_place` did to it. -/
structure CycleResolution (F : Type) where
  members : List Var
  ops : List (RowOp F)
  pivots : List (Nat × Nat)

/-- The component is well-formed against the current map. -/
structure CycleResolution.Valid (r : CycleResolution F) (subs : SubMap F) : Prop where
  nodup : r.members.Nodup
  keys : ∀ k ∈ r.members, (SubMap.lookup subs k).isSome = true
  ops : ∀ op ∈ r.ops, op.Valid
  rref : IsRREF r.members (cycleRows r.members r.ops subs) r.pivots

/-- `resolve_cycle(&members, all_subs, &mut leftovers)` on `(all_subs, constraints)`. -/
def resolveCycleStep (st : SubMap F × System F) (r : CycleResolution F) :
    SubMap F × System F :=
  (resolveCycleMap r.members r.pivots (cycleRows r.members r.ops st.1) st.1,
    st.2 ++ leftoverRows (cycleRows r.members r.ops st.1))

/-- `resolve_cycles` followed by `constraints.extend(leftovers)`. -/
def resolveCycles (rs : List (CycleResolution F)) (subs : SubMap F) (sys : System F) :
    SubMap F × System F :=
  rs.foldl resolveCycleStep (subs, sys)

/-- Every component is well-formed against the map as it stands when it is resolved. -/
def ResolutionsValid : List (CycleResolution F) → SubMap F → Prop
  | [], _ => True
  | r :: rs, subs =>
    r.Valid subs ∧
      ResolutionsValid rs
        (resolveCycleMap r.members r.pivots (cycleRows r.members r.ops subs) subs)

/-- **`resolve_cycles` preserves the coupled system.** -/
theorem resolveCycles_coupled :
    ∀ (rs : List (CycleResolution F)) (subs : SubMap F) (sys : System F),
      ResolutionsValid rs subs → ∀ w : Witness F,
        (Satisfies w sys ∧ SubMap.SatisfiesSub w subs) ↔
          (Satisfies w (resolveCycles rs subs sys).2 ∧
            SubMap.SatisfiesSub w (resolveCycles rs subs sys).1) := by
  intro rs
  induction rs with
  | nil => intro subs sys _ w; exact Iff.rfl
  | cons r rest ih =>
    intro subs sys hv w
    obtain ⟨hr, hrest⟩ := hv
    refine Iff.trans ?_ (ih _ (sys ++ leftoverRows (cycleRows r.members r.ops subs)) hrest w)
    rw [satisfies_append]
    constructor
    · rintro ⟨hs, hsub⟩
      obtain ⟨hnew, hl⟩ := (resolveCycleMap_equiv hr.nodup hr.keys hr.ops hr.rref hs.1).mp hsub
      exact ⟨⟨hs, hs.1, hl⟩, hnew⟩
    · rintro ⟨⟨hs, _, hl⟩, hnew⟩
      exact ⟨hs, (resolveCycleMap_equiv hr.nodup hr.keys hr.ops hr.rref hs.1).mpr ⟨hnew, hl⟩⟩

theorem resolveCycles_keys :
    ∀ (rs : List (CycleResolution F)) (subs : SubMap F) (sys : System F),
      ResolutionsValid rs subs → ∀ k,
        (SubMap.lookup (resolveCycles rs subs sys).1 k).isSome = true →
          (SubMap.lookup subs k).isSome = true := by
  intro rs
  induction rs with
  | nil => intro subs sys _ k h; exact h
  | cons r rest ih =>
    intro subs sys hv k h
    obtain ⟨hr, hrest⟩ := hv
    exact resolveCycleMap_keys hr.keys hr.rref (ih _ _ hrest k h)

/-- Cycle resolution never eliminates the constant wire or a public input. -/
theorem resolveCycles_protects {numPub : Nat} (rs : List (CycleResolution F))
    {subs : SubMap F} (sys : System F) (hv : ResolutionsValid rs subs)
    (hp : SubMap.Protects numPub subs) :
    SubMap.Protects numPub (resolveCycles rs subs sys).1 := by
  intro v hvp
  cases hl : SubMap.lookup (resolveCycles rs subs sys).1 v with
  | none => rfl
  | some r =>
    have := resolveCycles_keys rs subs sys hv v (by rw [hl]; rfl)
    rw [hp v hvp] at this
    cases this

/-! ## (b) Acyclic flattening and survivor cleaning -/

/-- `order` is a post-order of the key-dependency graph of `subs` with the `terminals` cut
out: every non-terminal key referenced by the value of `order[i]` occurs before position
`i`. In particular no key of `order` references itself. -/
def _root_.Achronyme.R1CS.SubMap.TopoOrder (subs : SubMap F) (terminals : Var → Bool)
    (order : List Var) : Prop :=
  ∀ pre k post, order = pre ++ k :: post → ∀ raw, SubMap.lookup subs k = some raw →
    ∀ v, LC.mentions raw v → (SubMap.lookup subs v).isSome = true → terminals v = false →
      v ∈ pre

/-- The key-dependency graph is a DAG: all keys admit a topological order. -/
def _root_.Achronyme.R1CS.SubMap.IsAcyclic (subs : SubMap F) : Prop :=
  ∃ order : List Var, SubMap.TopoOrder subs (fun _ => false) order ∧
    ∀ k, (SubMap.lookup subs k).isSome = true → k ∈ order

/-- The "second visit" of `flatten_referenced`: build `k` from the already flattened,
non-terminal children. A key that is already flattened is not rebuilt. -/
def flattenStep (subs : SubMap F) (terminals : Var → Bool) (flat : SubMap F) (k : Var) :
    SubMap F :=
  if (SubMap.lookup flat k).isSome = true then flat
  else
    match SubMap.lookup subs k with
    | some raw => (k, LC.simplify (substTerms (dropKeys terminals flat) raw)) :: flat
    | none => flat

/-- `flatten_referenced(seeds, all_subs, terminals)`, along the build order `order`. -/
def flattenReferenced (subs : SubMap F) (terminals : Var → Bool) (order : List Var) :
    SubMap F :=
  order.foldl (flattenStep subs terminals) []

/-- Flattening without terminals. -/
def flattenMap (subs : SubMap F) (order : List Var) : SubMap F :=
  flattenReferenced subs (fun _ => false) order

/-- What `flatten_referenced` maintains about the partial map `flat`. -/
structure FlatInv (subs : SubMap F) (terminals : Var → Bool) (flat : SubMap F) : Prop where
  dom : ∀ k r, SubMap.lookup flat k = some r → (SubMap.lookup subs k).isSome = true
  entries : ∀ e ∈ flat, SubMap.lookup flat e.1 = some e.2
  surv : ∀ k r, SubMap.lookup flat k = some r → ∀ v, LC.mentions r v →
    SubMap.lookup subs v = none ∨ terminals v = true
  value : ∀ w : Witness F, SubMap.SatisfiesSub w (dropKeys terminals flat) →
    ∀ k r raw, SubMap.lookup flat k = some r → SubMap.lookup subs k = some raw →
      evalLC w r = evalLC w raw
  fwd : ∀ w : Witness F,
    (∀ k raw, SubMap.lookup subs k = some raw → terminals k = false → w k = evalLC w raw) →
      SubMap.SatisfiesSub w (dropKeys terminals flat)

omit [PrimeField F] in
theorem lookup_mem {m : SubMap F} {k : Var} {r : LC F} (h : SubMap.lookup m k = some r) :
    (k, r) ∈ m := by
  induction m with
  | nil => cases h
  | cons e rest ih =>
    obtain ⟨k', lc⟩ := e
    rw [SubMap.lookup_cons] at h
    by_cases e : k' = k
    · rw [ite_pos_eq e] at h
      rw [← e, ← Option.some.inj h]
      exact List.mem_cons_self
    · rw [ite_neg_eq e] at h
      exact List.mem_cons_of_mem _ (ih h)

omit [PrimeField F] in
theorem lookup_none_of_not_isSome {m : SubMap F} {k : Var}
    (h : ¬ (SubMap.lookup m k).isSome = true) : SubMap.lookup m k = none := by
  cases hl : SubMap.lookup m k with
  | none => rfl
  | some r => rw [hl] at h; exact absurd rfl h

omit [PrimeField F] in
theorem dropKeys_false (m : SubMap F) : dropKeys (fun _ => false) m = m :=
  List.filter_eq_self.mpr (fun _ _ => rfl)

theorem flatInv_nil (subs : SubMap F) (terminals : Var → Bool) :
    FlatInv subs terminals [] where
  dom := fun k r h => by cases h
  entries := fun e he => by cases he
  surv := fun k r h => by cases h
  value := fun w _ k r raw h => by cases h
  fwd := fun w _ v lc h => by cases h

theorem flattenStep_mono (subs : SubMap F) (terminals : Var → Bool) (flat : SubMap F)
    (k : Var) {v : Var} (h : (SubMap.lookup flat v).isSome = true) :
    (SubMap.lookup (flattenStep subs terminals flat k) v).isSome = true := by
  unfold flattenStep
  split
  · exact h
  · split
    · rw [SubMap.lookup_cons]
      by_cases e : k = v
      · rw [ite_pos_eq e]; rfl
      · rw [ite_neg_eq e]; exact h
    · exact h

theorem flattenStep_self (subs : SubMap F) (terminals : Var → Bool) (flat : SubMap F)
    {k : Var} (h : (SubMap.lookup subs k).isSome = true) :
    (SubMap.lookup (flattenStep subs terminals flat k) k).isSome = true := by
  unfold flattenStep
  split
  · next hk => exact hk
  · split
    · rw [SubMap.lookup_cons, ite_pos_eq rfl]; rfl
    · next hn => rw [hn] at h; cases h

/-- One build step preserves the invariant, provided the non-terminal children of `k` are
already flattened. -/
theorem flatInv_step {subs : SubMap F} {terminals : Var → Bool} {flat : SubMap F}
    (inv : FlatInv subs terminals flat) {k : Var}
    (hcov : ∀ raw, SubMap.lookup subs k = some raw → ∀ v, LC.mentions raw v →
      (SubMap.lookup subs v).isSome = true → terminals v = false →
        (SubMap.lookup flat v).isSome = true) :
    FlatInv subs terminals (flattenStep subs terminals flat k) := by
  unfold flattenStep
  split
  · exact inv
  · next hk =>
    have hkn := lookup_none_of_not_isSome hk
    split
    · next raw hraw =>
      have hV : ∀ w : Witness F, SubMap.SatisfiesSub w (dropKeys terminals flat) →
          evalLC w (LC.simplify (substTerms (dropKeys terminals flat) raw)) = evalLC w raw := by
        intro w hP
        rw [evalLC_simplify, evalLC_substTerms, reconstructOnePass_eq_self hP]
      have hD : ∀ w : Witness F,
          SubMap.SatisfiesSub w (dropKeys terminals
            ((k, LC.simplify (substTerms (dropKeys terminals flat) raw)) :: flat)) →
          SubMap.SatisfiesSub w (dropKeys terminals flat) := by
        intro w hs v lc h
        obtain ⟨htv, hl⟩ := lookup_dropKeys_some h
        have hne : k ≠ v := by
          intro e
          rw [← e, hkn] at hl
          cases hl
        apply hs v lc
        rw [lookup_dropKeys_of_false _ htv, SubMap.lookup_cons, ite_neg_eq hne]
        exact hl
      refine ⟨?_, ?_, ?_, ?_, ?_⟩
      · intro k' r' h
        rw [SubMap.lookup_cons] at h
        by_cases e : k = k'
        · rw [← e, hraw]; rfl
        · rw [ite_neg_eq e] at h
          exact inv.dom k' r' h
      · intro e he
        rw [SubMap.lookup_cons]
        cases List.mem_cons.mp he with
        | inl h => rw [h, ite_pos_eq rfl]
        | inr h =>
          have hl := inv.entries e h
          have hne : k ≠ e.1 := by
            intro e'
            rw [← e', hkn] at hl
            cases hl
          rw [ite_neg_eq hne]
          exact hl
      · intro k' r' h v hv
        rw [SubMap.lookup_cons] at h
        by_cases e : k = k'
        · rw [ite_pos_eq e] at h
          rw [← Option.some.inj h] at hv
          cases substTerms_mentions _ _ _ (simplify_mentions_subset _ _ hv) with
          | inl hv' =>
            cases hsv : SubMap.lookup subs v with
            | none => exact Or.inl rfl
            | some x =>
              cases htv : terminals v with
              | true => exact Or.inr rfl
              | false =>
                have hf := hcov raw hraw v hv'.1 (by rw [hsv]; rfl) htv
                rw [← lookup_dropKeys_of_false flat htv, hv'.2] at hf
                cases hf
          | inr hv' =>
            obtain ⟨j, rj, hj, hm⟩ := hv'
            exact inv.surv j rj (lookup_dropKeys_some hj).2 v hm
        · rw [ite_neg_eq e] at h
          exact inv.surv k' r' h v hv
      · intro w hs k' r' raw' h hr'
        have hP := hD w hs
        rw [SubMap.lookup_cons] at h
        by_cases e : k = k'
        · rw [ite_pos_eq e] at h
          rw [← e, hraw] at hr'
          rw [← Option.some.inj h, ← Option.some.inj hr']
          exact hV w hP
        · rw [ite_neg_eq e] at h
          exact inv.value w hP k' r' raw' h hr'
      · intro w heq v lc h
        have hP := inv.fwd w heq
        obtain ⟨htv, hl⟩ := lookup_dropKeys_some h
        rw [SubMap.lookup_cons] at hl
        by_cases e : k = v
        · rw [ite_pos_eq e] at hl
          rw [← Option.some.inj hl, hV w hP, ← e]
          exact heq k raw hraw (e ▸ htv)
        · rw [ite_neg_eq e] at hl
          apply hP v lc
          rw [lookup_dropKeys_of_false _ htv]
          exact hl
    · exact inv

theorem flattenFold_inv {subs : SubMap F} {terminals : Var → Bool} :
    ∀ (post pre : List Var) (flat : SubMap F),
      SubMap.TopoOrder subs terminals (pre ++ post) → FlatInv subs terminals flat →
      (∀ v ∈ pre, (SubMap.lookup subs v).isSome = true →
        (SubMap.lookup flat v).isSome = true) →
      FlatInv subs terminals (post.foldl (flattenStep subs terminals) flat) ∧
        ∀ v ∈ pre ++ post, (SubMap.lookup subs v).isSome = true →
          (SubMap.lookup (post.foldl (flattenStep subs terminals) flat) v).isSome = true := by
  intro post
  induction post with
  | nil =>
    intro pre flat _ inv hcov
    rw [List.append_nil]
    exact ⟨inv, hcov⟩
  | cons k post ih =>
    intro pre flat htopo inv hcov
    have e : pre ++ k :: post = (pre ++ [k]) ++ post := by simp
    rw [e] at htopo ⊢
    rw [List.foldl_cons]
    refine ih (pre ++ [k]) _ htopo
      (flatInv_step inv (fun raw hraw v hv hs ht =>
        hcov v (htopo pre k post e.symm raw hraw v hv hs ht) hs)) ?_
    intro v hv hs
    cases List.mem_append.mp hv with
    | inl h => exact flattenStep_mono subs terminals flat k (hcov v h hs)
    | inr h =>
      rw [List.mem_singleton.mp h] at hs ⊢
      exact flattenStep_self subs terminals flat hs

/-- The flattened map satisfies the invariant and covers every key of `order`. -/
theorem flattenReferenced_inv {subs : SubMap F} {terminals : Var → Bool} {order : List Var}
    (htopo : SubMap.TopoOrder subs terminals order) :
    FlatInv subs terminals (flattenReferenced subs terminals order) ∧
      ∀ v ∈ order, (SubMap.lookup subs v).isSome = true →
        (SubMap.lookup (flattenReferenced subs terminals order) v).isSome = true := by
  have h := flattenFold_inv order [] [] (by rw [List.nil_append]; exact htopo)
    (flatInv_nil subs terminals) (fun v hv => by cases hv)
  rwa [List.nil_append] at h

omit [PrimeField F] in
/-- Cutting more terminals only weakens the ordering requirement. -/
theorem topoOrder_terminals {subs : SubMap F} {order : List Var}
    (h : SubMap.TopoOrder subs (fun _ => false) order) (terminals : Var → Bool) :
    SubMap.TopoOrder subs terminals order :=
  fun pre k post e raw hraw v hv hs _ => h pre k post e raw hraw v hv hs rfl

/-- **Flattening an acyclic map.** Along a topological order covering every key, the
chained map flattens to a one-hop canonical map with the same domain and the same
solutions; and one reconstruction pass over the flattened map satisfies the original
(chained) map. -/
theorem flatten_acyclic_canonical_and_equiv {subs : SubMap F} {order : List Var}
    (htopo : SubMap.TopoOrder subs (fun _ => false) order)
    (hcover : ∀ k, (SubMap.lookup subs k).isSome = true → k ∈ order) :
    SubMap.IsCanonical (flattenMap subs order) ∧
      (∀ k, (SubMap.lookup (flattenMap subs order) k).isSome = true ↔
        (SubMap.lookup subs k).isSome = true) ∧
      (∀ w : Witness F,
        SubMap.SatisfiesSub w subs ↔ SubMap.SatisfiesSub w (flattenMap subs order)) ∧
      ∀ w : Witness F,
        SubMap.SatisfiesSub (reconstructOnePass (flattenMap subs order) w) subs := by
  obtain ⟨inv, cov⟩ := flattenReferenced_inv htopo
  have hdom : ∀ k, (SubMap.lookup (flattenMap subs order) k).isSome = true ↔
      (SubMap.lookup subs k).isSome = true := by
    intro k
    constructor
    · intro h
      obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp h
      exact inv.dom k r hr
    · exact fun h => cov k (hcover k h) h
  have hcan : SubMap.IsCanonical (flattenMap subs order) := by
    intro k r hk v hv
    cases inv.surv k r hk v hv with
    | inl h =>
      apply lookup_none_of_not_isSome
      intro hs
      have := (hdom v).mp hs
      rw [h] at this
      cases this
    | inr h => cases h
  have hiff : ∀ w : Witness F,
      SubMap.SatisfiesSub w subs ↔ SubMap.SatisfiesSub w (flattenMap subs order) := by
    intro w
    constructor
    · intro hs
      have := inv.fwd w (fun k raw h _ => hs k raw h)
      rwa [dropKeys_false] at this
    · intro hs k raw hl
      obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp (cov k (hcover k (by rw [hl]; rfl))
        (by rw [hl]; rfl))
      have hv := inv.value w (by rw [dropKeys_false]; exact hs) k r raw hr hl
      rw [← hv]
      exact hs k r hr
  exact ⟨hcan, hdom, hiff, fun w => (hiff _).mpr (reconstructOnePass_satisfies hcan w)⟩

/-- **Coupled equivalence over an acyclic (possibly chained) map is equisatisfiability.**
The witness of `orig` is rebuilt by one reconstruction pass over the flattened map. -/
theorem equisatisfiable_of_coupled_acyclic {numPub : Nat} {subs : SubMap F}
    {orig sys : System F} (hacyc : SubMap.IsAcyclic subs)
    (hnd : SubMap.NoDangling subs sys) (hp : SubMap.Protects numPub subs)
    (h : ∀ w, Satisfies w orig ↔ Satisfies w sys ∧ SubMap.SatisfiesSub w subs) :
    Equisatisfiable numPub orig sys := by
  obtain ⟨order, htopo, hcover⟩ := hacyc
  obtain ⟨hcan, hdom, hiff, _⟩ := flatten_acyclic_canonical_and_equiv htopo hcover
  have hnone : ∀ v, SubMap.lookup subs v = none →
      SubMap.lookup (flattenMap subs order) v = none := by
    intro v hv
    apply lookup_none_of_not_isSome
    intro hs
    have := (hdom v).mp hs
    rw [hv] at this
    cases this
  exact equisatisfiable_of_coupled hcan (fun c hc v hm => hnone v (hnd c hc v hm))
    (fun v hv => hnone v (hp v hv))
    (fun w => (h w).trans (and_congr Iff.rfl (hiff w)))

/-! ### `clean_constraints` -/

/-- The re-emitted defining row of a reverted pivot: `1 * (x_k - value) = 0`. -/
def revertRow (k : Var) (value : LC F) : Constraint F :=
  rowConstraint (LC.simplify (LC.sub (LC.fromVar k) value))

/-- The rows pushed for the reverted pivots (`flat2.remove(&k)` for every `k` in `revert`). -/
def revertedRows (revert : Var → Bool) (flat2 : SubMap F) : System F :=
  (flat2.filter (fun e => revert e.1)).map (fun e => revertRow e.1 e.2)

/-- `clean_constraints` for an arbitrary revert set: re-flatten with the reverted pivots as
terminals, push their defining rows, drop them from the map, and apply the remaining
flattened forms to every constraint (the pushed rows included, as in Rust). Returns
`(all_subs', constraints')`. -/
def revertAndClean (subs : SubMap F) (sys : System F) (revert : Var → Bool)
    (order : List Var) : SubMap F × System F :=
  (dropKeys revert subs,
    applySubSystem (dropKeys revert (flattenReferenced subs revert order))
      (sys ++ revertedRows revert (flattenReferenced subs revert order)))

theorem revertRow_sat_iff {w : Witness F} (h1 : w Var.ONE = 1) (k : Var) (value : LC F) :
    SatisfiesConstraint w (revertRow k value) ↔ w k = evalLC w value := by
  unfold revertRow
  rw [satisfiesConstraint_rowConstraint h1, evalLC_simplify, evalLC_sub, evalLC_fromVar]
  exact PrimeField.sub_eq_zero_iff

/-- What the seeds of `flatten_referenced` guarantee about `order`. -/
structure CleanSeeds (subs : SubMap F) (sys : System F) (revert : Var → Bool)
    (order : List Var) : Prop where
  /-- The build order is a post-order with the reverted pivots as terminals. -/
  topo : SubMap.TopoOrder subs revert order
  /-- `referenced`: every key a constraint mentions is seeded. -/
  refs : ∀ c ∈ sys, ∀ v, Constraint.mentions c v → (SubMap.lookup subs v).isSome = true →
    v ∈ order
  /-- `seeds.extend(terminals)`: every reverted pivot is seeded. -/
  reverted : ∀ k, revert k = true → (SubMap.lookup subs k).isSome = true → k ∈ order

theorem clean_lc_noDangling {subs : SubMap F} {revert : Var → Bool} {flat2 : SubMap F}
    (inv : FlatInv subs revert flat2) {lc : LC F}
    (hlc : ∀ v, LC.mentions lc v → (SubMap.lookup subs v).isSome = true → revert v = false →
      (SubMap.lookup flat2 v).isSome = true) :
    ∀ v, LC.mentions (applySubLC (dropKeys revert flat2) lc) v →
      SubMap.lookup (dropKeys revert subs) v = none := by
  intro v hv
  have hfin : SubMap.lookup subs v = none ∨ revert v = true →
      SubMap.lookup (dropKeys revert subs) v = none := by
    intro h
    cases htv : revert v with
    | true => exact lookup_dropKeys_of_true subs htv
    | false =>
      rw [lookup_dropKeys_of_false subs htv]
      cases h with
      | inl h => exact h
      | inr h => rw [htv] at h; cases h
  cases applySubLC_mentions hv with
  | inl h =>
    cases htv : revert v with
    | true => exact hfin (Or.inr htv)
    | false =>
      apply hfin
      apply Or.inl
      apply lookup_none_of_not_isSome
      intro hs
      have hf := hlc v h.1 hs htv
      rw [← lookup_dropKeys_of_false flat2 htv, h.2] at hf
      cases hf
  | inr h =>
    obtain ⟨j, rj, hj, hm⟩ := h
    exact hfin (inv.surv j rj (lookup_dropKeys_some hj).2 v hm)

/-- **No dangling reference after `clean_constraints`**, for any revert set: no resulting
constraint mentions a key that is still in the map. -/
theorem revertAndClean_noDangling {subs : SubMap F} {sys : System F} {revert : Var → Bool}
    {order : List Var} (hseeds : CleanSeeds subs sys revert order)
    (hone : SubMap.lookup subs Var.ONE = none) :
    SubMap.NoDangling (revertAndClean subs sys revert order).1
      (revertAndClean subs sys revert order).2 := by
  obtain ⟨inv, cov⟩ := flattenReferenced_inv hseeds.topo
  intro c' hc' v hm
  obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hc'
  have hcl : ∀ u, Constraint.mentions c u → (SubMap.lookup subs u).isSome = true →
      revert u = false →
        (SubMap.lookup (flattenReferenced subs revert order) u).isSome = true := by
    intro u hu hs hru
    cases List.mem_append.mp hc with
    | inl hsys => exact cov u (hseeds.refs c hsys u hu hs) hs
    | inr hrow =>
      obtain ⟨e, he, rfl⟩ := List.mem_map.mp hrow
      obtain ⟨hmem, hrev⟩ := List.mem_filter.mp he
      exfalso
      cases rowConstraint_mentions hu with
      | inl h1 =>
        rw [h1, hone] at hs
        cases hs
      | inr hlc =>
        have hlc' := simplify_mentions_subset _ _ hlc
        unfold LC.sub at hlc'
        rw [LC.mentions_append, neg_mentions] at hlc'
        cases hlc' with
        | inl h =>
          have hue : e.1 = u := by
            obtain ⟨cf, hcf⟩ := h
            cases List.mem_singleton.mp hcf
            rfl
          rw [← hue, hrev] at hru
          cases hru
        | inr h =>
          cases inv.surv e.1 e.2 (inv.entries e hmem) u h with
          | inl h' => rw [h'] at hs; cases hs
          | inr h' => rw [h'] at hru; cases hru
  rcases hm with h | h | h
  · exact clean_lc_noDangling inv (fun u hu => hcl u (Or.inl hu)) v h
  · exact clean_lc_noDangling inv (fun u hu => hcl u (Or.inr (Or.inl hu))) v h
  · exact clean_lc_noDangling inv (fun u hu => hcl u (Or.inr (Or.inr hu))) v h

/-- **`clean_constraints` preserves the coupled system**, for any revert set: the input
rows and map hold iff the cleaned rows (with the reverted pivots' rows) and the shrunken
map hold. -/
theorem revertAndClean_coupled {subs : SubMap F} {sys : System F} {revert : Var → Bool}
    {order : List Var} (hseeds : CleanSeeds subs sys revert order) (w : Witness F) :
    (Satisfies w sys ∧ SubMap.SatisfiesSub w subs) ↔
      (Satisfies w (revertAndClean subs sys revert order).2 ∧
        SubMap.SatisfiesSub w (revertAndClean subs sys revert order).1) := by
  obtain ⟨inv, cov⟩ := flattenReferenced_inv hseeds.topo
  unfold revertAndClean
  simp only
  constructor
  · rintro ⟨hs, hsub⟩
    have hflat := inv.fwd w (fun k raw h _ => hsub k raw h)
    refine ⟨(satisfies_applySubSystem_of_satisfies hflat _).mpr
      ((satisfies_append w _ _).mpr ⟨hs, hs.1, fun c hc => ?_⟩),
      fun v lc h => hsub v lc (lookup_dropKeys_some h).2⟩
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hc
    have hl := inv.entries e (List.mem_filter.mp he).1
    obtain ⟨raw, hraw⟩ := Option.isSome_iff_exists.mp (inv.dom e.1 e.2 hl)
    rw [revertRow_sat_iff hs.1, inv.value w hflat e.1 e.2 raw hl hraw]
    exact hsub e.1 raw hraw
  · rintro ⟨hs', hsub'⟩
    have heq : ∀ k raw, SubMap.lookup subs k = some raw → revert k = false →
        w k = evalLC w raw := by
      intro k raw hl hrk
      apply hsub' k raw
      rw [lookup_dropKeys_of_false subs hrk]
      exact hl
    have hflat := inv.fwd w heq
    obtain ⟨hs, _, hrows⟩ :=
      (satisfies_append w _ _).mp ((satisfies_applySubSystem_of_satisfies hflat _).mp hs')
    refine ⟨hs, fun k raw hl => ?_⟩
    cases hrk : revert k with
    | false => exact heq k raw hl hrk
    | true =>
      have hsome : (SubMap.lookup subs k).isSome = true := by rw [hl]; rfl
      obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp
        (cov k (hseeds.reverted k hrk hsome) hsome)
      have hrow : revertRow k r ∈ revertedRows revert (flattenReferenced subs revert order) :=
        List.mem_map.mpr ⟨(k, r), List.mem_filter.mpr ⟨lookup_mem hr, hrk⟩, rfl⟩
      rw [← inv.value w hflat k r raw hr hl]
      exact (revertRow_sat_iff hs.1 k r).mp (hrows _ hrow)

omit [PrimeField F] in
/-- Removing keys keeps the map acyclic. -/
theorem isAcyclic_dropKeys {subs : SubMap F} (h : SubMap.IsAcyclic subs) (t : Var → Bool) :
    SubMap.IsAcyclic (dropKeys t subs) := by
  obtain ⟨order, htopo, hcover⟩ := h
  refine ⟨order, ?_, ?_⟩
  · intro pre k post e raw hraw v hv hs hf
    obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp hs
    exact htopo pre k post e raw (lookup_dropKeys_some hraw).2 v hv
      (by rw [(lookup_dropKeys_some hr).2]; rfl) hf
  · intro k hk
    obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp hk
    exact hcover k (by rw [(lookup_dropKeys_some hr).2]; rfl)

omit [PrimeField F] in
theorem protects_dropKeys {numPub : Nat} {subs : SubMap F}
    (hp : SubMap.Protects numPub subs) (t : Var → Bool) :
    SubMap.Protects numPub (dropKeys t subs) := by
  intro v hv
  rw [lookup_dropKeys, hp v hv]
  split <;> rfl

/-- **`clean_constraints` is equisatisfiable, for any revert set.** Given a coupled system
`(survivors, subs)` equivalent to `orig`, with `subs` acyclic and protecting `0..=numPub`,
the cleaned system (with the reverted pivots' rows) accepts exactly the public inputs of
`orig`: completeness is direct, soundness reconstructs the eliminated wires from the
resulting map. -/
theorem revertAndClean_equisatisfiable {numPub : Nat} {orig sys : System F} {subs : SubMap F}
    {revert : Var → Bool} {order : List Var}
    (hcoupled : ∀ w, Satisfies w orig ↔ Satisfies w sys ∧ SubMap.SatisfiesSub w subs)
    (hacyc : SubMap.IsAcyclic subs) (hp : SubMap.Protects numPub subs)
    (hseeds : CleanSeeds subs sys revert order) :
    Equisatisfiable numPub orig (revertAndClean subs sys revert order).2 :=
  equisatisfiable_of_coupled_acyclic (subs := (revertAndClean subs sys revert order).1)
    (isAcyclic_dropKeys hacyc revert)
    (revertAndClean_noDangling hseeds (hp Var.ONE (Nat.zero_le _)))
    (protects_dropKeys hp revert)
    (fun w => (hcoupled w).trans (revertAndClean_coupled hseeds w))

end Achronyme.Optimize
