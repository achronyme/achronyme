import Achronyme.Optimize.Pipeline
import Achronyme.Field.Fp

/-
  Round 2A — soundness, completeness and witness reconstruction of the `O2` DEDUCE pass.

  Models `constraints/src/r1cs_optimize/deduce.rs`:

  1. `expand_constraint_product` (`deduce.rs:45-97`);
  2. `deduce_linear_from_quadratic` (`deduce.rs:103-223`): the monomial matrix, the
     row-reduction loop and the extraction of the rows whose quadratic part vanished;
  3. the scratch decomposition `decompose_for_deduce_tracked` together with the
     `aux_definitions` back-substitution (`deduce.rs:235-328`, `406-459`);
  4. the atomic outer loop of `optimize_o2_with_deducer` (`deduce.rs:358-484`);
  5. a mechanized counterexample for the Round 1 implementation (aux-wire collision with an
     already eliminated key / rollback of `constraints` without rollback of `all_subs`).

  Modelling notes.
  * The quadratic part is a `HashMap<Monomial, FieldElement>`; here it is an association
    list. `expandConstraintProduct` returns it in the state Rust leaves it in: one entry per
    distinct monomial (`normalizeQuad` aggregates the pushed products with `quadCoeff`) and
    no zero entry (`quadratic.retain(|_, v| !v.is_zero())`).
  * `monomial_list` is the sorted list of distinct keys (`collectMonos`). Only the absence of
    duplicates and the coverage of every expanded monomial matter for soundness.
  * A work row carries its `used_as_pivot` flag (`GaussRow`). `pivot_col_for_row` is
    write-only in Rust and is not modelled. The `None => continue` arm of `inv()` is
    unreachable (the pivot entry is non-zero) and the model scales by `⁻¹` directly.
  * `addScaledVec` is the `iter_mut().zip(pivot_row)` loop. All rows have length `q` in Rust;
    the model is total and pads ragged rows with zeros, so no length invariant is needed.
  * `decompose_for_deduce_tracked` (fingerprint cache, fresh-wire allocation) is modelled by
    its contract `ScratchDecompValid`; replaced operands may be bound to any linear
    combination that evaluates like the original one (Rust binds `simplify` of it).
  * The linear eliminator run on the candidate is `optimize_linear`; it enters through the
    properties the `O1` development proves for it (`O2Commit`, `O1PassValid`).
-/

namespace Achronyme.Optimize

open Achronyme.Field Achronyme.R1CS

/-! ### Monomials -/

/-- Quadratic monomial `w_i * w_j` (`type Monomial = (usize, usize)`). -/
abbrev Monomial := Var × Var

/-- Canonical ordering of a monomial: `if i <= j { (i, j) } else { (j, i) }`. -/
def canonMono (i j : Var) : Monomial := if i ≤ j then (i, j) else (j, i)

/-- Quadratic polynomial: a list of `(monomial, coefficient)` entries. -/
abbrev QuadPoly (F : Type) := List (Monomial × F)

/-- Lexicographic order on monomials (the order `monomial_list.sort()` uses). -/
def monoLe (a b : Monomial) : Bool := decide (a.1 < b.1 ∨ (a.1 = b.1 ∧ a.2 ≤ b.2))

/-- Sorted insertion. -/
def insertMono (m : Monomial) : List Monomial → List Monomial
  | [] => [m]
  | x :: xs => if monoLe m x = true then m :: x :: xs else x :: insertMono m xs

/-- The sorted list of the distinct monomials of a list (`monomial_set` + `sort`). -/
def collectMonos : List Monomial → List Monomial
  | [] => []
  | m :: ms => if m ∈ collectMonos ms then collectMonos ms else insertMono m (collectMonos ms)

theorem mem_insertMono (y m : Monomial) (l : List Monomial) :
    y ∈ insertMono m l ↔ y = m ∨ y ∈ l := by
  induction l with
  | nil => exact List.mem_singleton.trans (by simp only [List.not_mem_nil, or_false])
  | cons x xs ih =>
    unfold insertMono
    split
    · exact List.mem_cons
    · rw [List.mem_cons, ih, List.mem_cons]
      constructor
      · rintro (h | h | h)
        · exact Or.inr (Or.inl h)
        · exact Or.inl h
        · exact Or.inr (Or.inr h)
      · rintro (h | h | h)
        · exact Or.inr (Or.inl h)
        · exact Or.inl h
        · exact Or.inr (Or.inr h)

theorem nodup_insertMono {m : Monomial} {l : List Monomial} (hm : m ∉ l) (hnd : l.Nodup) :
    (insertMono m l).Nodup := by
  induction l with
  | nil => exact List.nodup_cons.mpr ⟨hm, hnd⟩
  | cons x xs ih =>
    unfold insertMono
    split
    · exact List.nodup_cons.mpr ⟨hm, hnd⟩
    · obtain ⟨hx, hxs⟩ := List.nodup_cons.mp hnd
      refine List.nodup_cons.mpr ⟨fun hmem => ?_, ih (fun h => hm (List.mem_cons_of_mem _ h)) hxs⟩
      cases (mem_insertMono x m xs).mp hmem with
      | inl h => exact hm (h ▸ List.mem_cons_self)
      | inr h => exact hx h

theorem mem_collectMonos (y : Monomial) (l : List Monomial) : y ∈ collectMonos l ↔ y ∈ l := by
  induction l generalizing y with
  | nil => exact Iff.rfl
  | cons m ms ih =>
    unfold collectMonos
    split
    · next hin =>
      rw [ih, List.mem_cons]
      constructor
      · exact Or.inr
      · rintro (h | h)
        · rw [h]
          exact (ih m).mp hin
        · exact h
    · rw [mem_insertMono, ih, List.mem_cons]

theorem nodup_collectMonos (l : List Monomial) : (collectMonos l).Nodup := by
  induction l with
  | nil => exact List.nodup_nil
  | cons m ms ih =>
    unfold collectMonos
    split
    · exact ih
    · next hnin => exact nodup_insertMono hnin ih

variable {F : Type} [PrimeField F]

/-! ### Evaluation of quadratic parts -/

/-- Value of a monomial under a witness. -/
def evalMono (w : Witness F) (m : Monomial) : F := w m.1 * w m.2

/-- Value of a quadratic polynomial. -/
def evalQuad (w : Witness F) : QuadPoly F → F
  | [] => 0
  | (m, c) :: rest => c * evalMono w m + evalQuad w rest

/-- Indexed row evaluation: the dot product of `coeffs` with `monos.map (evalMono w)`. -/
def evalQuadVec (w : Witness F) : List Monomial → List F → F
  | [], _ => 0
  | _ :: _, [] => 0
  | m :: ms, c :: cs => c * evalMono w m + evalQuadVec w ms cs

/-- Aggregated coefficient of a monomial (the `HashMap` value after all `entry.add`s). -/
def quadCoeff : QuadPoly F → Monomial → F
  | [], _ => 0
  | (m', c) :: rest, m => (if m' = m then c else 0) + quadCoeff rest m

/-- The `HashMap` the pushed products denote, after `retain(|_, v| !v.is_zero())`: one entry
per distinct monomial, none of them zero. -/
def normalizeQuad (q : QuadPoly F) : QuadPoly F :=
  (collectMonos (q.map (fun t => t.1))).filterMap
    (fun m => if quadCoeff q m = 0 then none else some (m, quadCoeff q m))

@[simp] theorem evalQuad_nil (w : Witness F) : evalQuad w ([] : QuadPoly F) = 0 := rfl

@[simp] theorem evalQuad_cons (w : Witness F) (m : Monomial) (c : F) (rest : QuadPoly F) :
    evalQuad w ((m, c) :: rest) = c * evalMono w m + evalQuad w rest := rfl

theorem evalQuad_append (w : Witness F) (a b : QuadPoly F) :
    evalQuad w (a ++ b) = evalQuad w a + evalQuad w b := by
  induction a with
  | nil => simp only [List.nil_append, evalQuad_nil]; grind
  | cons t rest ih =>
    obtain ⟨m, c⟩ := t
    simp only [List.cons_append, evalQuad_cons, ih]
    grind

theorem evalMono_canonMono (w : Witness F) (i j : Var) :
    evalMono w (canonMono i j) = w i * w j := by
  unfold canonMono
  split
  · rfl
  · show w j * w i = w i * w j
    grind

theorem evalQuadVec_nil_left (w : Witness F) (cs : List F) : evalQuadVec w [] cs = 0 := rfl

theorem evalQuadVec_nil_right (w : Witness F) (ms : List Monomial) :
    evalQuadVec w ms ([] : List F) = 0 := by
  cases ms <;> rfl

theorem evalQuadVec_cons (w : Witness F) (m : Monomial) (ms : List Monomial) (c : F)
    (cs : List F) :
    evalQuadVec w (m :: ms) (c :: cs) = c * evalMono w m + evalQuadVec w ms cs := rfl

/-- A row of zeros evaluates to zero. -/
theorem evalQuadVec_zero (w : Witness F) (monos : List Monomial) {coeffs : List F}
    (hz : ∀ x ∈ coeffs, x = 0) : evalQuadVec w monos coeffs = 0 := by
  induction monos generalizing coeffs with
  | nil => rfl
  | cons m ms ih =>
    cases coeffs with
    | nil => rfl
    | cons c cs =>
      rw [evalQuadVec_cons, hz c List.mem_cons_self,
        ih (fun x hx => hz x (List.mem_cons_of_mem _ hx))]
      grind

theorem evalQuadVec_map_add (w : Witness F) (monos : List Monomial) (f g : Monomial → F) :
    evalQuadVec w monos (monos.map (fun m => f m + g m)) =
      evalQuadVec w monos (monos.map f) + evalQuadVec w monos (monos.map g) := by
  induction monos with
  | nil => simp only [List.map_nil, evalQuadVec_nil_left]; grind
  | cons m ms ih =>
    simp only [List.map_cons, evalQuadVec_cons, ih]
    grind

theorem evalQuadVec_map_single_of_not_mem (w : Witness F) {monos : List Monomial}
    {m0 : Monomial} (hm : m0 ∉ monos) (c : F) :
    evalQuadVec w monos (monos.map (fun m => if m0 = m then c else 0)) = 0 := by
  induction monos with
  | nil => rfl
  | cons m ms ih =>
    have hne : m0 ≠ m := fun h => hm (h ▸ List.mem_cons_self)
    simp only [List.map_cons, evalQuadVec_cons, ite_eq_right hne,
      ih (fun h => hm (List.mem_cons_of_mem _ h))]
    grind

theorem evalQuadVec_map_single (w : Witness F) {monos : List Monomial} {m0 : Monomial}
    (hnd : monos.Nodup) (hm : m0 ∈ monos) (c : F) :
    evalQuadVec w monos (monos.map (fun m => if m0 = m then c else 0)) = c * evalMono w m0 := by
  induction monos with
  | nil => cases hm
  | cons m ms ih =>
    obtain ⟨hnotin, hnd'⟩ := List.nodup_cons.mp hnd
    by_cases he : m0 = m
    · subst he
      simp only [List.map_cons, evalQuadVec_cons, ite_eq_left,
        evalQuadVec_map_single_of_not_mem w hnotin c]
      grind
    · have hmem : m0 ∈ ms := by
        cases List.mem_cons.mp hm with
        | inl h => exact absurd h he
        | inr h => exact h
      simp only [List.map_cons, evalQuadVec_cons, ite_eq_right he, ih hnd' hmem]
      grind

/-- Over a duplicate-free monomial list covering `q`, the row of aggregated coefficients
evaluates like `q`. -/
theorem evalQuadVec_quadCoeff (w : Witness F) {monos : List Monomial} (hnd : monos.Nodup)
    {q : QuadPoly F} (hcov : ∀ t ∈ q, t.1 ∈ monos) :
    evalQuadVec w monos (monos.map (quadCoeff q)) = evalQuad w q := by
  induction q with
  | nil =>
    have h : ∀ x ∈ monos.map (quadCoeff ([] : QuadPoly F)), x = 0 := by
      intro x hx
      obtain ⟨m, _, rfl⟩ := List.mem_map.mp hx
      rfl
    exact evalQuadVec_zero w monos h
  | cons t rest ih =>
    obtain ⟨m', c⟩ := t
    have hstep : evalQuadVec w monos (monos.map (quadCoeff ((m', c) :: rest))) =
        evalQuadVec w monos
          (monos.map (fun m => (if m' = m then c else 0) + quadCoeff rest m)) := rfl
    rw [hstep, evalQuadVec_map_add w monos (fun m => if m' = m then c else 0) (quadCoeff rest),
      evalQuadVec_map_single w hnd (hcov (m', c) List.mem_cons_self) c,
      ih (fun t ht => hcov t (List.mem_cons_of_mem _ ht))]
    rfl

theorem evalQuad_filterMap_coeff (w : Witness F) (f : Monomial → F) (ms : List Monomial) :
    evalQuad w (ms.filterMap (fun m => if f m = 0 then none else some (m, f m))) =
      evalQuadVec w ms (ms.map f) := by
  induction ms with
  | nil => rfl
  | cons m ms ih =>
    rw [List.map_cons, evalQuadVec_cons]
    by_cases hz : f m = 0
    · have hstep : (m :: ms).filterMap (fun m => if f m = 0 then none else some (m, f m)) =
          ms.filterMap (fun m => if f m = 0 then none else some (m, f m)) :=
        List.filterMap_cons_none (ite_eq_left hz)
      rw [hstep, ih, hz]
      grind
    · have hstep : (m :: ms).filterMap (fun m => if f m = 0 then none else some (m, f m)) =
          (m, f m) :: ms.filterMap (fun m => if f m = 0 then none else some (m, f m)) :=
        List.filterMap_cons_some (ite_eq_right hz)
      rw [hstep, evalQuad_cons, ih]

/-- Aggregating per monomial and dropping the zero entries preserves the value. -/
theorem evalQuad_normalizeQuad (w : Witness F) (q : QuadPoly F) :
    evalQuad w (normalizeQuad q) = evalQuad w q := by
  unfold normalizeQuad
  rw [evalQuad_filterMap_coeff w (quadCoeff q)]
  exact evalQuadVec_quadCoeff w (nodup_collectMonos _)
    (fun t ht => (mem_collectMonos _ _).mpr (List.mem_map.mpr ⟨t, ht, rfl⟩))

/-! ### `expand_constraint_product` -/

/-- One iteration of the double loop: the product of the terms `(i, ci)` and `(j, cj)`. -/
def expandPair (i : Var) (ci : F) (j : Var) (cj : F) : QuadPoly F × LC F :=
  if ci * cj = 0 then ([], [])
  else if i = 0 ∧ j = 0 then ([], [(Var.ONE, ci * cj)])
  else if i = 0 then ([], [(j, ci * cj)])
  else if j = 0 then ([], [(i, ci * cj)])
  else ([(canonMono i j, ci * cj)], [])

/-- The inner loop over the terms of `b`. -/
def expandRow (i : Var) (ci : F) : LC F → QuadPoly F × LC F
  | [] => ([], [])
  | (j, cj) :: rest =>
    ((expandPair i ci j cj).1 ++ (expandRow i ci rest).1,
      (expandPair i ci j cj).2 ++ (expandRow i ci rest).2)

/-- The outer loop over the terms of `a`. -/
def expandProduct : LC F → LC F → QuadPoly F × LC F
  | [], _ => ([], [])
  | (i, ci) :: rest, b =>
    ((expandRow i ci b).1 ++ (expandProduct rest b).1,
      (expandRow i ci b).2 ++ (expandProduct rest b).2)

/-- `expand_constraint_product`: the quadratic monomials of `A * B` and the linear residual
`(linear terms of A * B) - C`. -/
def expandConstraintProduct (c : Constraint F) : QuadPoly F × LC F :=
  (normalizeQuad (expandProduct (LC.simplify c.a) (LC.simplify c.b)).1,
    LC.simplify
      ((expandProduct (LC.simplify c.a) (LC.simplify c.b)).2 ++ LC.neg (LC.simplify c.c)))

theorem expandPair_eval (w : Witness F) (h1 : w Var.ONE = 1) (i : Var) (ci : F) (j : Var)
    (cj : F) :
    evalQuad w (expandPair i ci j cj).1 + evalLC w (expandPair i ci j cj).2 =
      ci * w i * (cj * w j) := by
  have h0 : w 0 = 1 := h1
  unfold expandPair
  split
  · next hz =>
    show (0 : F) + 0 = ci * w i * (cj * w j)
    have : ci * w i * (cj * w j) = ci * cj * (w i * w j) := by grind
    rw [this, hz]
    grind
  · split
    · next hij =>
      obtain ⟨hi, hj⟩ := hij
      subst hi
      subst hj
      show (0 : F) + (ci * cj * w 0 + 0) = ci * w 0 * (cj * w 0)
      rw [h0]
      grind
    · split
      · next hi =>
        subst hi
        show (0 : F) + (ci * cj * w j + 0) = ci * w 0 * (cj * w j)
        rw [h0]
        grind
      · split
        · next hj =>
          subst hj
          show (0 : F) + (ci * cj * w i + 0) = ci * w i * (cj * w 0)
          rw [h0]
          grind
        · show ci * cj * evalMono w (canonMono i j) + 0 + 0 = ci * w i * (cj * w j)
          rw [evalMono_canonMono]
          grind

theorem expandRow_eval (w : Witness F) (h1 : w Var.ONE = 1) (i : Var) (ci : F) (b : LC F) :
    evalQuad w (expandRow i ci b).1 + evalLC w (expandRow i ci b).2 =
      ci * w i * evalLC w b := by
  induction b with
  | nil =>
    show (0 : F) + 0 = ci * w i * 0
    grind
  | cons t rest ih =>
    obtain ⟨j, cj⟩ := t
    have hp := expandPair_eval w h1 i ci j cj
    show evalQuad w ((expandPair i ci j cj).1 ++ (expandRow i ci rest).1) +
      evalLC w ((expandPair i ci j cj).2 ++ (expandRow i ci rest).2) = _
    rw [evalQuad_append, evalLC_append, evalLC_cons]
    grind

theorem expandProduct_eval (w : Witness F) (h1 : w Var.ONE = 1) (a b : LC F) :
    evalQuad w (expandProduct a b).1 + evalLC w (expandProduct a b).2 =
      evalLC w a * evalLC w b := by
  induction a with
  | nil =>
    show (0 : F) + 0 = 0 * evalLC w b
    grind
  | cons t rest ih =>
    obtain ⟨i, ci⟩ := t
    have hr := expandRow_eval w h1 i ci b
    show evalQuad w ((expandRow i ci b).1 ++ (expandProduct rest b).1) +
      evalLC w ((expandRow i ci b).2 ++ (expandProduct rest b).2) = _
    rw [evalQuad_append, evalLC_append, evalLC_cons]
    grind

/-- **The expansion is the constraint polynomial `A * B - C`.** -/
theorem expandConstraintProduct_eval (w : Witness F) (h1 : w Var.ONE = 1) (c : Constraint F) :
    evalQuad w (expandConstraintProduct c).1 + evalLC w (expandConstraintProduct c).2 =
      evalLC w c.a * evalLC w c.b - evalLC w c.c := by
  have h := expandProduct_eval w h1 (LC.simplify c.a) (LC.simplify c.b)
  rw [evalLC_simplify, evalLC_simplify] at h
  show evalQuad w (normalizeQuad (expandProduct (LC.simplify c.a) (LC.simplify c.b)).1) +
    evalLC w (LC.simplify
      ((expandProduct (LC.simplify c.a) (LC.simplify c.b)).2 ++ LC.neg (LC.simplify c.c))) = _
  rw [evalQuad_normalizeQuad, evalLC_simplify, evalLC_append, evalLC_neg, evalLC_simplify]
  grind

/-- A witness satisfies the constraint iff the expansion vanishes on it. -/
theorem expandConstraintProduct_zero_iff (w : Witness F) (h1 : w Var.ONE = 1)
    (c : Constraint F) :
    SatisfiesConstraint w c ↔
      evalQuad w (expandConstraintProduct c).1 + evalLC w (expandConstraintProduct c).2 = 0 := by
  rw [expandConstraintProduct_eval w h1 c]
  unfold SatisfiesConstraint
  generalize evalLC w c.a * evalLC w c.b = x
  generalize evalLC w c.c = y
  constructor <;> intro h <;> grind

/-! ### Work rows and row operations -/

/-- The row `(quad, lin)` holds on every satisfying witness of `sys`. -/
def RowImplied (sys : System F) (monos : List Monomial) (row : List F × LC F) : Prop :=
  ∀ w, Satisfies w sys → evalQuadVec w monos row.1 + evalLC w row.2 = 0

/-- Initial work row of a constraint: `row[mono_idx[mono]] = coeff`, and its linear part. -/
def deduceInitRow (monos : List Monomial) (c : Constraint F) : List F × LC F :=
  (monos.map (quadCoeff (expandConstraintProduct c).1), (expandConstraintProduct c).2)

/-- Normalisation of the pivot row (`deduce.rs:181-184`). -/
def scaleRow (s : F) (row : List F × LC F) : List F × LC F :=
  (row.1.map (fun e => e * s), LC.scale row.2 s)

/-- `entry += pivot_val * f` along `zip` (missing entries count as zero). -/
def addScaledVec : List F → List F → F → List F
  | [], ys, f => ys.map (fun y => y * f)
  | x :: xs, [], _ => x :: xs
  | x :: xs, y :: ys, f => (x + y * f) :: addScaledVec xs ys f

/-- Elimination `row + (-factor) * piv` (`deduce.rs:195-204`). -/
def elimRow (factor : F) (piv row : List F × LC F) : List F × LC F :=
  (addScaledVec row.1 piv.1 (-factor),
    LC.simplify (LC.add row.2 (LC.scale piv.2 (-factor))))

theorem evalQuadVec_scale (w : Witness F) (monos : List Monomial) (coeffs : List F) (s : F) :
    evalQuadVec w monos (coeffs.map (fun e => e * s)) = evalQuadVec w monos coeffs * s := by
  induction monos generalizing coeffs with
  | nil =>
    show (0 : F) = 0 * s
    grind
  | cons m ms ih =>
    cases coeffs with
    | nil =>
      show (0 : F) = 0 * s
      grind
    | cons c cs =>
      rw [List.map_cons, evalQuadVec_cons, evalQuadVec_cons, ih]
      grind

theorem evalQuadVec_addScaledVec (w : Witness F) (monos : List Monomial) (xs ys : List F)
    (f : F) :
    evalQuadVec w monos (addScaledVec xs ys f) =
      evalQuadVec w monos xs + evalQuadVec w monos ys * f := by
  induction monos generalizing xs ys with
  | nil =>
    show (0 : F) = 0 + 0 * f
    grind
  | cons m ms ih =>
    cases xs with
    | nil =>
      show evalQuadVec w (m :: ms) (ys.map (fun y => y * f)) = _
      rw [evalQuadVec_scale, evalQuadVec_nil_right]
      grind
    | cons x xs =>
      cases ys with
      | nil =>
        show evalQuadVec w (m :: ms) (x :: xs) = _
        rw [evalQuadVec_nil_right]
        grind
      | cons y ys =>
        show evalQuadVec w (m :: ms) ((x + y * f) :: addScaledVec xs ys f) = _
        rw [evalQuadVec_cons, evalQuadVec_cons, evalQuadVec_cons, ih]
        grind

/-- The initial row of a constraint of `sys` is implied by `sys`. -/
theorem initRow_implied {sys : System F} {monos : List Monomial} (hnd : monos.Nodup)
    {c : Constraint F} (hc : c ∈ sys)
    (hcov : ∀ t ∈ (expandConstraintProduct c).1, t.1 ∈ monos) :
    RowImplied sys monos (deduceInitRow monos c) := by
  intro w hw
  show evalQuadVec w monos (monos.map (quadCoeff (expandConstraintProduct c).1)) +
    evalLC w (expandConstraintProduct c).2 = 0
  rw [evalQuadVec_quadCoeff w hnd hcov]
  exact (expandConstraintProduct_zero_iff w hw.1 c).mp (hw.2 c hc)

/-- Scaling a row preserves implication. -/
theorem scaleRow_implied {sys : System F} {monos : List Monomial} {row : List F × LC F}
    (h : RowImplied sys monos row) (s : F) : RowImplied sys monos (scaleRow s row) := by
  intro w hw
  have hr := h w hw
  show evalQuadVec w monos (row.1.map (fun e => e * s)) + evalLC w (LC.scale row.2 s) = 0
  rw [evalQuadVec_scale, evalLC_scale]
  grind

/-- Eliminating against an implied pivot row preserves implication. -/
theorem elimRow_implied {sys : System F} {monos : List Monomial} {piv row : List F × LC F}
    (hp : RowImplied sys monos piv) (hr : RowImplied sys monos row) (factor : F) :
    RowImplied sys monos (elimRow factor piv row) := by
  intro w hw
  have h₁ := hp w hw
  have h₂ := hr w hw
  show evalQuadVec w monos (addScaledVec row.1 piv.1 (-factor)) +
    evalLC w (LC.simplify (LC.add row.2 (LC.scale piv.2 (-factor)))) = 0
  rw [evalQuadVec_addScaledVec, evalLC_simplify, evalLC_add, evalLC_scale]
  grind

/-- A row whose quadratic vector vanished is a deduced linear constraint. -/
theorem zeroQuadRow_deduces_linear {sys : System F} {monos : List Monomial}
    {row : List F × LC F} (h : RowImplied sys monos row) (hz : ∀ x ∈ row.1, x = 0) :
    ∀ w, Satisfies w sys → evalLC w row.2 = 0 := by
  intro w hw
  have hr := h w hw
  rw [evalQuadVec_zero w monos hz] at hr
  grind

/-! ### `deduce_linear_from_quadratic` -/

/-- A work row with its `used_as_pivot` flag. -/
abbrev GaussRow (F : Type) := Bool × (List F × LC F)

/-- `(0..k).find(|&r| !used_as_pivot[r] && !quad_matrix[r][col].is_zero())`, returned as the
split of the rows around the pivot row. -/
def splitPivot (col : Nat) :
    List (GaussRow F) → Option (List (GaussRow F) × GaussRow F × List (GaussRow F))
  | [] => none
  | r :: rest =>
    if r.1 = false ∧ r.2.1.getD col 0 ≠ 0 then some ([], r, rest)
    else
      match splitPivot col rest with
      | none => none
      | some (pre, p, post) => some (r :: pre, p, post)

/-- Elimination of column `col` from a non-pivot row (skipped when the entry is zero). -/
def elimAgainst (col : Nat) (piv : List F × LC F) (r : GaussRow F) : GaussRow F :=
  if r.2.1.getD col 0 = 0 then r else (r.1, elimRow (r.2.1.getD col 0) piv r.2)

/-- One iteration of `for col in 0..q`. -/
def gaussColumn (rows : List (GaussRow F)) (col : Nat) : List (GaussRow F) :=
  match splitPivot col rows with
  | none => rows
  | some (pre, p, post) =>
    pre.map (elimAgainst col (scaleRow (p.2.1.getD col 0)⁻¹ p.2)) ++
      (true, scaleRow (p.2.1.getD col 0)⁻¹ p.2) ::
        post.map (elimAgainst col (scaleRow (p.2.1.getD col 0)⁻¹ p.2))

/-- Step 5: the non-pivot rows whose quadratic part is all zero and whose simplified linear
part is non-empty. -/
def collectDeduced (rows : List (GaussRow F)) : List (LC F) :=
  rows.filterMap (fun r =>
    if r.1 = false ∧ r.2.1.all (fun x => decide (x = 0)) = true ∧
        (LC.simplify r.2.2).isEmpty = false then
      some (LC.simplify r.2.2)
    else none)

/-- `monomial_list`: the sorted distinct monomials of all the expansions. -/
def deduceMonomials (sys : System F) : List Monomial :=
  collectMonos (sys.flatMap (fun c => (expandConstraintProduct c).1.map (fun t => t.1)))

/-- `deduce_linear_from_quadratic` (the early returns on `constraints.is_empty()` and
`q == 0` are both the empty monomial list). -/
def deduceLinearFromQuadratic (sys : System F) : List (LC F) :=
  if (deduceMonomials sys).isEmpty = true then []
  else
    collectDeduced
      ((List.range (deduceMonomials sys).length).foldl gaussColumn
        (sys.map (fun c => (false, deduceInitRow (deduceMonomials sys) c))))

/-- Every work row is implied by `sys`. -/
def RowsImplied (sys : System F) (monos : List Monomial) (rows : List (GaussRow F)) : Prop :=
  ∀ r ∈ rows, RowImplied sys monos r.2

theorem splitPivot_eq {col : Nat} {rows pre post : List (GaussRow F)} {p : GaussRow F}
    (h : splitPivot col rows = some (pre, p, post)) : rows = pre ++ p :: post := by
  induction rows generalizing pre with
  | nil => cases h
  | cons r rest ih =>
    unfold splitPivot at h
    split at h
    · cases h
      rfl
    · split at h
      · cases h
      · next pre' p' post' heq =>
        cases h
        rw [ih heq]
        rfl

theorem elimAgainst_implied {sys : System F} {monos : List Monomial} {piv : List F × LC F}
    (hp : RowImplied sys monos piv) (col : Nat) {r : GaussRow F}
    (hr : RowImplied sys monos r.2) : RowImplied sys monos (elimAgainst col piv r).2 := by
  unfold elimAgainst
  split
  · exact hr
  · exact elimRow_implied hp hr _

/-- One column step keeps every row implied. -/
theorem gaussColumn_implied {sys : System F} {monos : List Monomial} {rows : List (GaussRow F)}
    (h : RowsImplied sys monos rows) (col : Nat) :
    RowsImplied sys monos (gaussColumn rows col) := by
  unfold gaussColumn
  split
  · exact h
  · next pre p post heq =>
    have hrows := splitPivot_eq heq
    subst hrows
    have hpiv : RowImplied sys monos (scaleRow (p.2.1.getD col 0)⁻¹ p.2) :=
      scaleRow_implied (h p (List.mem_append_right _ List.mem_cons_self)) _
    intro r hr
    cases List.mem_append.mp hr with
    | inl h1 =>
      obtain ⟨r0, hr0, rfl⟩ := List.mem_map.mp h1
      exact elimAgainst_implied hpiv col (h r0 (List.mem_append_left _ hr0))
    | inr h1 =>
      cases List.mem_cons.mp h1 with
      | inl h2 => rw [h2]; exact hpiv
      | inr h2 =>
        obtain ⟨r0, hr0, rfl⟩ := List.mem_map.mp h2
        exact elimAgainst_implied hpiv col
          (h r0 (List.mem_append_right _ (List.mem_cons_of_mem _ hr0)))

/-- Any sequence of column steps keeps every row implied. -/
theorem gaussFold_implied {sys : System F} {monos : List Monomial} (cols : List Nat)
    {rows : List (GaussRow F)} (h : RowsImplied sys monos rows) :
    RowsImplied sys monos (cols.foldl gaussColumn rows) := by
  induction cols generalizing rows with
  | nil => exact h
  | cons col cols ih => exact ih (gaussColumn_implied h col)

theorem collectDeduced_sound {sys : System F} {monos : List Monomial}
    {rows : List (GaussRow F)} (h : RowsImplied sys monos rows) :
    ∀ lc ∈ collectDeduced rows, ∀ w, Satisfies w sys → evalLC w lc = 0 := by
  intro lc hlc w hw
  obtain ⟨r, hr, hf⟩ := List.mem_filterMap.mp hlc
  split at hf
  · next hcond =>
    cases hf
    rw [evalLC_simplify]
    exact zeroQuadRow_deduces_linear (h r hr)
      (fun x hx => of_decide_eq_true (List.all_eq_true.mp hcond.2.1 x hx)) w hw
  · cases hf

/-- **Soundness of DEDUCE.** Every linear combination returned by the Gaussian elimination
vanishes on every satisfying witness of the input system. -/
theorem deduceLinearFromQuadratic_sound (sys : System F) :
    ∀ lc ∈ deduceLinearFromQuadratic sys, ∀ w, Satisfies w sys → evalLC w lc = 0 := by
  intro lc hlc
  unfold deduceLinearFromQuadratic at hlc
  split at hlc
  · cases hlc
  · refine collectDeduced_sound (monos := deduceMonomials sys) (gaussFold_implied _ ?_) lc hlc
    intro r hr
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hr
    exact initRow_implied (nodup_collectMonos _) hc
      (fun t ht => (mem_collectMonos _ _).mpr
        (List.mem_flatMap.mpr ⟨c, hc, List.mem_map.mpr ⟨t, ht, rfl⟩⟩))

/-! ### The abstract null-space statement -/

/-- `Σ vₖ * quadratic_partₖ` under a witness. -/
def combineQuad (w : Witness F) : List F → System F → F
  | [], _ => 0
  | _ :: _, [] => 0
  | v :: vs, c :: cs => v * evalQuad w (expandConstraintProduct c).1 + combineQuad w vs cs

/-- `Σ vₖ * linear_partₖ`. -/
def combineLin : List F → System F → LC F
  | [], _ => []
  | _ :: _, [] => []
  | v :: vs, c :: cs => LC.scale (expandConstraintProduct c).2 v ++ combineLin vs cs

theorem combine_eval (w : Witness F) (h1 : w Var.ONE = 1) (v : List F) (sys : System F)
    (hs : ∀ c ∈ sys, SatisfiesConstraint w c) :
    combineQuad w v sys + evalLC w (combineLin v sys) = 0 := by
  induction v generalizing sys with
  | nil =>
    show (0 : F) + 0 = 0
    grind
  | cons x xs ih =>
    cases sys with
    | nil =>
      show (0 : F) + 0 = 0
      grind
    | cons c cs =>
      have hc := (expandConstraintProduct_zero_iff w h1 c).mp (hs c List.mem_cons_self)
      have hrest := ih cs (fun c' hc' => hs c' (List.mem_cons_of_mem _ hc'))
      show x * evalQuad w (expandConstraintProduct c).1 + combineQuad w xs cs +
        evalLC w (LC.scale (expandConstraintProduct c).2 x ++ combineLin xs cs) = 0
      rw [evalLC_append, evalLC_scale]
      grind

/-- **Null-space soundness.** If the combination `v` of the constraints of `sys` cancels the
quadratic parts identically, the combined linear residual vanishes on every satisfying
witness of `sys`. -/
theorem nullspace_combination_sound (sys : System F) (v : List F)
    (hnull : ∀ w : Witness F, w Var.ONE = 1 → combineQuad w v sys = 0) :
    ∀ w, Satisfies w sys → evalLC w (combineLin v sys) = 0 := by
  intro w hw
  have h := combine_eval w hw.1 v sys hw.2
  rw [hnull w hw.1] at h
  grind

/-! ### Scratch decomposition and auxiliary back-substitution -/

/-- An operand of a decomposed constraint: untouched, or replaced by the auxiliary wire
bound to a linear combination that evaluates like the original operand (`orig.a` itself, or
`orig.a.simplify()` as in Rust). -/
def DecompOperand (auxDefs : SubMap F) (origLC newLC : LC F) : Prop :=
  newLC = origLC ∨
    ∃ k d, SubMap.lookup auxDefs k = some d ∧ (∀ w : Witness F, evalLC w d = evalLC w origLC) ∧
      newLC = LC.fromVar k

/-- The two kinds of rows of the scratch copy: a definition `1 * (def - w_k) = 0`, or an
original constraint with `a` and/or `b` replaced by an auxiliary wire. -/
def DecompShape (sys : System F) (auxDefs : SubMap F) (c : Constraint F) : Prop :=
  (∃ k d, SubMap.lookup auxDefs k = some d ∧
      c = ⟨LC.fromConst 1, LC.sub d (LC.fromVar k), LC.zero⟩) ∨
    ∃ orig ∈ sys, DecompOperand auxDefs orig.a c.a ∧ DecompOperand auxDefs orig.b c.b ∧
      c.c = orig.c

/-- Contract of `decompose_for_deduce_tracked` + the `aux_definitions` extraction: auxiliary
wires are allocated strictly above `base`, which bounds every wire of `sys`. -/
structure ScratchDecompValid (base : Nat) (sys : System F) (auxDefs : SubMap F)
    (decomposed : System F) : Prop where
  sysBound : ∀ c ∈ sys, ∀ v, Constraint.mentions c v → v ≤ base
  keysAbove : ∀ k repl, SubMap.lookup auxDefs k = some repl → k > base
  replBound : ∀ k repl, SubMap.lookup auxDefs k = some repl →
    ∀ v, LC.mentions repl v → v ≤ base
  shape : ∀ c ∈ decomposed, DecompShape sys auxDefs c

theorem fromConst_mentions {c : F} {u : Var} (h : LC.mentions (LC.fromConst c) u) :
    u = Var.ONE := by
  obtain ⟨cf, hcf⟩ := h
  unfold LC.fromConst at hcf
  split at hcf
  · cases hcf
  · cases List.mem_singleton.mp hcf
    rfl

section ScratchDecomp

variable {base : Nat} {sys decomposed : System F} {auxDefs : SubMap F}

theorem scratchDecomp_lookup_none (hd : ScratchDecompValid base sys auxDefs decomposed)
    {v : Var} (hv : v ≤ base) : SubMap.lookup auxDefs v = none := by
  cases hl : SubMap.lookup auxDefs v with
  | none => rfl
  | some repl => exact absurd (hd.keysAbove v repl hl) (Nat.not_lt.mpr hv)

/-- The auxiliary definitions form a one-hop canonical map. -/
theorem scratchDecomp_auxDefs_canonical (hd : ScratchDecompValid base sys auxDefs decomposed) :
    SubMap.IsCanonical auxDefs :=
  fun k repl hl v hv => scratchDecomp_lookup_none hd (hd.replBound k repl hl v hv)

/-- No auxiliary wire is the constant wire or a public input. -/
theorem scratchDecomp_auxDefs_protects (hd : ScratchDecompValid base sys auxDefs decomposed)
    {numPub : Nat} (hpub : numPub ≤ base) : SubMap.Protects numPub auxDefs :=
  fun _ hv => scratchDecomp_lookup_none hd (Nat.le_trans hv hpub)

theorem decompOperand_eval (hd : ScratchDecompValid base sys auxDefs decomposed)
    {origLC newLC : LC F} (hb : ∀ v, LC.mentions origLC v → v ≤ base)
    (hop : DecompOperand auxDefs origLC newLC) (w : Witness F) :
    evalLC (reconstructOnePass auxDefs w) newLC = evalLC w origLC := by
  cases hop with
  | inl h =>
    rw [h]
    exact evalLC_congr _ _ _
      (fun v hv => reconstructOnePass_of_none w (scratchDecomp_lookup_none hd (hb v hv)))
  | inr h =>
    obtain ⟨k, d, hl, hsem, rfl⟩ := h
    rw [evalLC_fromVar, reconstructOnePass_of_some w hl]
    exact hsem w

/-- **Witness lift.** Extending a witness of `sys` with the auxiliary definitions gives a
witness of the scratch copy that agrees with it on every original wire. -/
theorem scratchDecomp_witness_lift (hd : ScratchDecompValid base sys auxDefs decomposed)
    {w : Witness F} (hw : Satisfies w sys) :
    Satisfies (reconstructOnePass auxDefs w) decomposed ∧
      ∀ v, v ≤ base → reconstructOnePass auxDefs w v = w v := by
  have hlow : ∀ v, v ≤ base → reconstructOnePass auxDefs w v = w v :=
    fun v hv => reconstructOnePass_of_none w (scratchDecomp_lookup_none hd hv)
  have h1 : reconstructOnePass auxDefs w Var.ONE = 1 := by
    rw [hlow Var.ONE (Nat.zero_le _)]
    exact hw.1
  refine ⟨⟨h1, fun c hc => ?_⟩, hlow⟩
  cases hd.shape c hc with
  | inl h =>
    obtain ⟨k, d, hl, rfl⟩ := h
    have hdv : evalLC (reconstructOnePass auxDefs w) d = evalLC w d :=
      evalLC_congr _ _ _ (fun v hv => hlow v (hd.replBound k d hl v hv))
    show evalLC (reconstructOnePass auxDefs w) (LC.fromConst 1) *
        evalLC (reconstructOnePass auxDefs w) (LC.sub d (LC.fromVar k)) =
      evalLC (reconstructOnePass auxDefs w) LC.zero
    rw [evalLC_fromConst _ _ h1, evalLC_sub, evalLC_fromVar, evalLC_zero, hdv,
      reconstructOnePass_of_some w hl]
    grind
  | inr h =>
    obtain ⟨orig, horig, ha, hb, hcc⟩ := h
    have hbound := hd.sysBound orig horig
    unfold SatisfiesConstraint
    rw [hcc, decompOperand_eval hd (fun v hv => hbound v (Or.inl hv)) ha w,
      decompOperand_eval hd (fun v hv => hbound v (Or.inr (Or.inl hv))) hb w,
      evalLC_congr (reconstructOnePass auxDefs w) w orig.c
        (fun v hv => hlow v (hbound v (Or.inr (Or.inr hv))))]
    exact hw.2 orig horig

theorem decompOperand_mentions {origLC newLC : LC F} (hop : DecompOperand auxDefs origLC newLC)
    {v : Var} (hv : LC.mentions newLC v) :
    LC.mentions origLC v ∨ ∃ d, SubMap.lookup auxDefs v = some d := by
  cases hop with
  | inl h => exact Or.inl (h ▸ hv)
  | inr h =>
    obtain ⟨k, d, hl, _, rfl⟩ := h
    obtain ⟨cf, hcf⟩ := hv
    cases List.mem_singleton.mp hcf
    exact Or.inr ⟨d, hl⟩

/-- Induction principle on the wires of the scratch copy: the constant wire, the wires of
`sys`, the wires of the auxiliary definitions and the auxiliary wires themselves. -/
theorem scratchDecomp_mentions_ind (hd : ScratchDecompValid base sys auxDefs decomposed)
    (P : Var → Prop) (hone : P Var.ONE) (hsys : ∀ v, SystemMentions sys v → P v)
    (hrepl : ∀ k repl, SubMap.lookup auxDefs k = some repl → ∀ v, LC.mentions repl v → P v)
    (hkey : ∀ k repl, SubMap.lookup auxDefs k = some repl → P k) :
    ∀ v, SystemMentions decomposed v → P v := by
  rintro v ⟨c, hc, hm⟩
  cases hd.shape c hc with
  | inl h =>
    obtain ⟨k, d, hl, rfl⟩ := h
    rcases hm with h | h | h
    · rw [fromConst_mentions h]
      exact hone
    · have h' : LC.mentions (d ++ LC.neg (LC.fromVar k)) v := h
      rw [LC.mentions_append] at h'
      cases h' with
      | inl h' => exact hrepl k d hl v h'
      | inr h' =>
        obtain ⟨cf, hcf⟩ := h'
        have hcf' : (v, cf) ∈ [(k, -(1 : F))] := hcf
        cases List.mem_singleton.mp hcf'
        exact hkey v d hl
    · exact absurd h (LC.mentions_nil v)
  | inr h =>
    obtain ⟨orig, horig, ha, hb, hcc⟩ := h
    rcases hm with h | h | h
    · cases decompOperand_mentions ha h with
      | inl h' => exact hsys v ⟨orig, horig, Or.inl h'⟩
      | inr h' => obtain ⟨d, hl⟩ := h'; exact hkey v d hl
    · cases decompOperand_mentions hb h with
      | inl h' => exact hsys v ⟨orig, horig, Or.inr (Or.inl h')⟩
      | inr h' => obtain ⟨d, hl⟩ := h'; exact hkey v d hl
    · exact hsys v ⟨orig, horig, Or.inr (Or.inr (hcc ▸ h))⟩

/-- The scratch copy only mentions original wires (`≤ base`) and auxiliary wires. -/
theorem scratchDecomp_mentions (hd : ScratchDecompValid base sys auxDefs decomposed) :
    ∀ v, SystemMentions decomposed v → v ≤ base ∨ ∃ d, SubMap.lookup auxDefs v = some d :=
  scratchDecomp_mentions_ind hd (fun v => v ≤ base ∨ ∃ d, SubMap.lookup auxDefs v = some d)
    (Or.inl (Nat.zero_le _))
    (fun v hv => by
      obtain ⟨c, hc, hm⟩ := hv
      exact Or.inl (hd.sysBound c hc v hm))
    (fun k repl hl v hv => Or.inl (hd.replBound k repl hl v hv))
    (fun _ repl hl => Or.inr ⟨repl, hl⟩)

/-- **Back-substitution of a deduced relation.** For any sound deducer run on the scratch
copy, substituting the auxiliary definitions into a deduced linear combination yields one
that (1) mentions no auxiliary wire, (2) only mentions wires `≤ base` as soon as the deducer
only mentions wires of its input, and (3) vanishes on every satisfying witness of `sys`. -/
theorem backSubstitute_deduced_sound (hd : ScratchDecompValid base sys auxDefs decomposed)
    {deducer : System F → List (LC F)}
    (hsound : ∀ s lc, lc ∈ deducer s → ∀ w, Satisfies w s → evalLC w lc = 0)
    {lc : LC F} (hlc : lc ∈ deducer decomposed) :
    (∀ v, LC.mentions (applySubLC auxDefs lc) v → SubMap.lookup auxDefs v = none) ∧
      ((∀ v, LC.mentions lc v → SystemMentions decomposed v) →
        ∀ v, LC.mentions (applySubLC auxDefs lc) v → v ≤ base) ∧
      ∀ w, Satisfies w sys → evalLC w (applySubLC auxDefs lc) = 0 := by
  refine ⟨applySubLC_no_dangling (scratchDecomp_auxDefs_canonical hd) lc, fun hment v hv => ?_,
    fun w hw => ?_⟩
  · cases applySubLC_mentions hv with
    | inl h =>
      cases scratchDecomp_mentions hd v (hment v h.1) with
      | inl hle => exact hle
      | inr hk =>
        obtain ⟨d, hl⟩ := hk
        rw [h.2] at hl
        cases hl
    | inr h =>
      obtain ⟨k, repl, hl, hr⟩ := h
      exact hd.replBound k repl hl v hr
  · rw [evalLC_applySubLC_reconstruct]
    exact hsound decomposed lc hlc _ (scratchDecomp_witness_lift hd hw).1

/-- The deduced relations after back-substitution of the auxiliary wires. -/
def backSubDeduced (auxDefs : SubMap F) (deduced : List (LC F)) : List (LC F) :=
  deduced.map (applySubLC auxDefs)

/-- `candidate`: the constraints plus `1 * lc' = 0` for every non-empty back-substituted
relation. -/
def appendBackSubDeduced (sys : System F) (auxDefs : SubMap F) (deduced : List (LC F)) :
    System F :=
  sys ++ emitRows (backSubDeduced auxDefs deduced)

/-- **Appending the deduced constraints does not change the satisfying witnesses.** -/
theorem appendBackSubDeduced_satisfies_iff (hd : ScratchDecompValid base sys auxDefs decomposed)
    {deducer : System F → List (LC F)}
    (hsound : ∀ s lc, lc ∈ deducer s → ∀ w, Satisfies w s → evalLC w lc = 0) (w : Witness F) :
    Satisfies w (appendBackSubDeduced sys auxDefs (deducer decomposed)) ↔ Satisfies w sys := by
  constructor
  · intro h
    exact ⟨h.1, fun c hc => h.2 c (List.mem_append_left _ hc)⟩
  · intro h
    refine ⟨h.1, fun c hc => ?_⟩
    cases List.mem_append.mp hc with
    | inl hc => exact h.2 c hc
    | inr hc =>
      refine (emitRows_sat_iff _ h.1).mpr (fun r hr => ?_) c hc
      obtain ⟨lc, hlc, rfl⟩ := List.mem_map.mp hr
      exact (backSubstitute_deduced_sound hd hsound hlc).2.2 w h

/-- ... hence the extended system is equisatisfiable with the original one. -/
theorem appendBackSubDeduced_equisatisfiable
    (hd : ScratchDecompValid base sys auxDefs decomposed) {deducer : System F → List (LC F)}
    (hsound : ∀ s lc, lc ∈ deducer s → ∀ w, Satisfies w s → evalLC w lc = 0) (numPub : Nat) :
    Equisatisfiable numPub sys (appendBackSubDeduced sys auxDefs (deducer decomposed)) :=
  equisatisfiable_of_satisfies_iff numPub
    (fun w => (appendBackSubDeduced_satisfies_iff hd hsound w).symm)

end ScratchDecomp

/-! ### The atomic outer loop of `optimize_o2_with_deducer` -/

/-- Everything a committed outer iteration establishes before `*constraints = candidate`:
`base` covers the public inputs, the wires of `constraints` and the keys/terms of
`all_subs`; the scratch decomposition allocates above it; the deducer is sound; and
`(newSubs, candidate)` is the result of `optimize_linear` on the constraints extended with
the back-substituted deduced relations, with a strict reduction of the constraint count. -/
structure O2Commit (numPub base : Nat) (sys : System F) (allSubs auxDefs : SubMap F)
    (decomposed : System F) (deducer : System F → List (LC F)) (newSubs : SubMap F)
    (candidate : System F) : Prop where
  pubBound : numPub ≤ base
  subsKeys : ∀ k repl, SubMap.lookup allSubs k = some repl → k ≤ base
  subsVals : ∀ k repl, SubMap.lookup allSubs k = some repl → ∀ v, LC.mentions repl v → v ≤ base
  decomp : ScratchDecompValid base sys auxDefs decomposed
  auxFromSys : ∀ k repl, SubMap.lookup auxDefs k = some repl →
    ∀ v, LC.mentions repl v → SystemMentions sys v
  deducerSound : ∀ s lc, lc ∈ deducer s → ∀ w, Satisfies w s → evalLC w lc = 0
  deducerMentions : ∀ lc, lc ∈ deducer decomposed →
    ∀ v, LC.mentions lc v → SystemMentions decomposed v
  improves : candidate.length < sys.length
  canonical : SubMap.IsCanonical newSubs
  protects : SubMap.Protects numPub newSubs
  noDangling : SubMap.NoDangling newSubs candidate
  coupled : ∀ w, Satisfies w (appendBackSubDeduced sys auxDefs (deducer decomposed)) ↔
    Satisfies w candidate ∧ SubMap.SatisfiesSub w newSubs
  elimKeys : ∀ k repl, SubMap.lookup newSubs k = some repl →
    SystemMentions (appendBackSubDeduced sys auxDefs (deducer decomposed)) k
  elimVals : ∀ k repl, SubMap.lookup newSubs k = some repl → ∀ v, LC.mentions repl v →
    SystemMentions (appendBackSubDeduced sys auxDefs (deducer decomposed)) v
  candMentions : ∀ v, SystemMentions candidate v →
    SystemMentions (appendBackSubDeduced sys auxDefs (deducer decomposed)) v

/-- One outer iteration. `rollback` is every `break` path (`deduced` empty, nothing pushed,
`candidate.len() >= count_before`): neither `constraints` nor `all_subs` changes. `commit`
replaces the constraints by `candidate` and composes `all_subs` with `new_subs`. -/
inductive O2Iter (numPub : Nat) : System F → SubMap F → System F → SubMap F → Prop where
  | rollback (sys : System F) (allSubs : SubMap F) : O2Iter numPub sys allSubs sys allSubs
  | commit {base : Nat} {sys : System F} {allSubs auxDefs : SubMap F} {decomposed : System F}
      {deducer : System F → List (LC F)} {newSubs : SubMap F} {candidate : System F}
      (h : O2Commit numPub base sys allSubs auxDefs decomposed deducer newSubs candidate) :
      O2Iter numPub sys allSubs candidate (composeSubs allSubs newSubs)

/-- Any number of outer iterations (in particular the `0..50` bounded loop). -/
inductive O2Loop (numPub : Nat) : System F → SubMap F → System F → SubMap F → Prop where
  | done (sys : System F) (allSubs : SubMap F) : O2Loop numPub sys allSubs sys allSubs
  | step {s₁ s₂ s₃ : System F} {m₁ m₂ m₃ : SubMap F} (h : O2Iter numPub s₁ m₁ s₂ m₂)
      (rest : O2Loop numPub s₂ m₂ s₃ m₃) : O2Loop numPub s₁ m₁ s₃ m₃

/-- The state invariant of the loop: `all_subs` is one-hop canonical, protects the public
wires and no constraint references an eliminated wire. -/
structure O2SubsValid (numPub : Nat) (subs : SubMap F) (sys : System F) : Prop where
  canonical : SubMap.IsCanonical subs
  protects : SubMap.Protects numPub subs
  noDangling : SubMap.NoDangling subs sys

/-- What `optimize_linear` guarantees for its output `(subs, sys)` on the input `orig`. -/
structure O1PassValid (numPub : Nat) (orig : System F) (subs : SubMap F) (sys : System F) :
    Prop where
  valid : O2SubsValid numPub subs sys
  coupled : ∀ w, Satisfies w orig ↔ Satisfies w sys ∧ SubMap.SatisfiesSub w subs

/-- `optimize_o2_with_deducer`: the initial `O1` pass followed by the outer loop. -/
inductive O2Pipeline (numPub : Nat) (orig : System F) : System F → SubMap F → Prop where
  | mk {o1Subs : SubMap F} {o1Sys final : System F} {finalSubs : SubMap F}
      (h1 : O1PassValid numPub orig o1Subs o1Sys)
      (hloop : O2Loop numPub o1Sys o1Subs final finalSubs) :
      O2Pipeline numPub orig final finalSubs

section Commit

variable {numPub base : Nat} {sys decomposed candidate : System F}
  {allSubs auxDefs newSubs : SubMap F} {deducer : System F → List (LC F)}

/-- The candidate fed to `optimize_linear` lives purely over the wires of `constraints`. -/
theorem o2Commit_mentions
    (h : O2Commit numPub base sys allSubs auxDefs decomposed deducer newSubs candidate) :
    ∀ v, SystemMentions (appendBackSubDeduced sys auxDefs (deducer decomposed)) v →
      v = Var.ONE ∨ SystemMentions sys v := by
  rintro v ⟨c, hc, hm⟩
  cases List.mem_append.mp hc with
  | inl hc => exact Or.inr ⟨c, hc, hm⟩
  | inr hc =>
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hc
    obtain ⟨lc, hlc, rfl⟩ := List.mem_map.mp (List.mem_filter.mp hr).1
    cases rowConstraint_mentions hm with
    | inl h1 => exact Or.inl h1
    | inr hv =>
      cases applySubLC_mentions hv with
      | inl h' =>
        have hP := scratchDecomp_mentions_ind h.decomp
          (fun v => v = Var.ONE ∨ SystemMentions sys v ∨ ∃ d, SubMap.lookup auxDefs v = some d)
          (Or.inl rfl) (fun v hv => Or.inr (Or.inl hv))
          (fun k repl hl v hv => Or.inr (Or.inl (h.auxFromSys k repl hl v hv)))
          (fun _ repl hl => Or.inr (Or.inr ⟨repl, hl⟩)) v (h.deducerMentions lc hlc v h'.1)
        rcases hP with h1 | h2 | h3
        · exact Or.inl h1
        · exact Or.inr h2
        · obtain ⟨d, hl⟩ := h3
          rw [h'.2] at hl
          cases hl
      | inr h' =>
        obtain ⟨k, repl, hl, hr'⟩ := h'
        exact Or.inr (h.auxFromSys k repl hl v hr')

theorem o2Commit_le_base
    (h : O2Commit numPub base sys allSubs auxDefs decomposed deducer newSubs candidate) :
    ∀ v, SystemMentions (appendBackSubDeduced sys auxDefs (deducer decomposed)) v →
      v ≤ base := by
  intro v hv
  cases o2Commit_mentions h v hv with
  | inl h1 => rw [h1]; exact Nat.zero_le _
  | inr h2 =>
    obtain ⟨c, hc, hm⟩ := h2
    exact h.decomp.sysBound c hc v hm

theorem o2Commit_not_eliminated
    (h : O2Commit numPub base sys allSubs auxDefs decomposed deducer newSubs candidate)
    (hv : O2SubsValid numPub allSubs sys) :
    ∀ v, SystemMentions (appendBackSubDeduced sys auxDefs (deducer decomposed)) v →
      SubMap.lookup allSubs v = none := by
  intro v hm
  cases o2Commit_mentions h v hm with
  | inl h1 => rw [h1]; exact hv.protects Var.ONE (Nat.zero_le _)
  | inr h2 =>
    obtain ⟨c, hc, hm'⟩ := h2
    exact hv.noDangling c hc v hm'

/-- **No key of `all_subs` is ever re-eliminated and no new replacement references one.**
This is the `debug_assert!` before the commit, and what makes `compose` + `extend` sound. -/
theorem o2Iter_disjoint_noBackEdge
    (h : O2Commit numPub base sys allSubs auxDefs decomposed deducer newSubs candidate)
    (hprot : SubMap.Protects numPub allSubs) (hnd : SubMap.NoDangling allSubs sys) :
    SubMap.Disjoint allSubs newSubs ∧ SubMap.NoBackEdge allSubs newSubs := by
  have hne : ∀ v, SystemMentions (appendBackSubDeduced sys auxDefs (deducer decomposed)) v →
      SubMap.lookup allSubs v = none := by
    intro v hm
    cases o2Commit_mentions h v hm with
    | inl h1 => rw [h1]; exact hprot Var.ONE (Nat.zero_le _)
    | inr h2 =>
      obtain ⟨c, hc, hm'⟩ := h2
      exact hnd c hc v hm'
  refine ⟨fun v lc hl => ?_, fun k repl hl v hv => hne v (h.elimVals k repl hl v hv)⟩
  cases hn : SubMap.lookup newSubs v with
  | none => rfl
  | some r =>
    rw [hne v (h.elimKeys v r hn)] at hl
    cases hl

/-- **No auxiliary wire ever enters `all_subs` or `constraints`**: it is not a key of the
committed map, no committed replacement mentions it and no committed constraint does. -/
theorem o2Iter_aux_fresh
    (h : O2Commit numPub base sys allSubs auxDefs decomposed deducer newSubs candidate)
    {k : Var} {d : LC F} (hk : SubMap.lookup auxDefs k = some d) :
    SubMap.lookup (composeSubs allSubs newSubs) k = none ∧
      (∀ k' repl, SubMap.lookup (composeSubs allSubs newSubs) k' = some repl →
        ¬ LC.mentions repl k) ∧
      ¬ SystemMentions candidate k := by
  have hgt : base < k := h.decomp.keysAbove k d hk
  have hnk : SubMap.lookup newSubs k = none := by
    cases hn : SubMap.lookup newSubs k with
    | none => rfl
    | some r => exact absurd (o2Commit_le_base h k (h.elimKeys k r hn)) (Nat.not_le.mpr hgt)
  have hak : SubMap.lookup allSubs k = none := by
    cases ha : SubMap.lookup allSubs k with
    | none => rfl
    | some r => exact absurd (h.subsKeys k r ha) (Nat.not_le.mpr hgt)
  refine ⟨(lookup_composeSubs_of_none newSubs hak).trans hnk, fun k' repl hl hm => ?_,
    fun hm => absurd (o2Commit_le_base h k (h.candMentions k hm)) (Nat.not_le.mpr hgt)⟩
  cases ha : SubMap.lookup allSubs k' with
  | none =>
    rw [lookup_composeSubs_of_none newSubs ha] at hl
    exact absurd (o2Commit_le_base h k (h.elimVals k' repl hl k hm)) (Nat.not_le.mpr hgt)
  | some lc =>
    rw [lookup_composeSubs_of_some newSubs ha] at hl
    cases hl
    cases applySubLC_mentions hm with
    | inl h' => exact absurd (h.subsVals k' lc ha k h'.1) (Nat.not_le.mpr hgt)
    | inr h' =>
      obtain ⟨k₂, r₂, hl₂, hm₂⟩ := h'
      exact absurd (o2Commit_le_base h k (h.elimVals k₂ r₂ hl₂ k hm₂)) (Nat.not_le.mpr hgt)

/-- A committed iteration: the invariant is re-established, the constraint systems are
equisatisfiable, and the `new_subs` pass maps witnesses of `candidate` back to `sys`. -/
theorem o2Commit_spec
    (h : O2Commit numPub base sys allSubs auxDefs decomposed deducer newSubs candidate)
    (hv : O2SubsValid numPub allSubs sys) :
    O2SubsValid numPub (composeSubs allSubs newSubs) candidate ∧
      Equisatisfiable numPub sys candidate ∧
      ∀ w, Satisfies w candidate → Satisfies (reconstructOnePass newSubs w) sys := by
  have hiff := appendBackSubDeduced_satisfies_iff h.decomp h.deducerSound
  have hrec : ∀ w, Satisfies w candidate → Satisfies (reconstructOnePass newSubs w)
      (appendBackSubDeduced sys auxDefs (deducer decomposed)) :=
    satisfies_reconstruct_of_coupled h.canonical h.noDangling
      (h.protects Var.ONE (Nat.zero_le _)) (fun w' hs hsub => (h.coupled w').mpr ⟨hs, hsub⟩)
  have hback := (o2Iter_disjoint_noBackEdge h hv.protects hv.noDangling).2
  refine ⟨⟨composeSubs_isCanonical hv.canonical h.canonical hback, fun v hle => ?_,
    fun c hc v hm => ?_⟩, ⟨fun w hw => ?_, fun w hw => ?_⟩,
    fun w hw => (hiff _).mp (hrec w hw)⟩
  · rw [lookup_composeSubs_of_none newSubs (hv.protects v hle)]
    exact h.protects v hle
  · rw [lookup_composeSubs_of_none newSubs
      (o2Commit_not_eliminated h hv v (h.candMentions v ⟨c, hc, hm⟩))]
    exact h.noDangling c hc v hm
  · exact ⟨w, ((h.coupled w).mp ((hiff w).mpr hw)).1, PublicAgreement.refl numPub w⟩
  · exact ⟨reconstructOnePass newSubs w, (hiff _).mp (hrec w hw),
      (reconstructOnePass_publicAgreement h.protects w).symm⟩

end Commit

/-- One outer iteration (committed or rolled back). The last component is the witness
bookkeeping: the pass with the new map factors through the pass with the old one. -/
theorem o2Iter_spec {numPub : Nat} {sys sys' : System F} {subs subs' : SubMap F}
    (h : O2Iter numPub sys subs sys' subs') (hv : O2SubsValid numPub subs sys) :
    O2SubsValid numPub subs' sys' ∧ Equisatisfiable numPub sys sys' ∧
      ∀ w, Satisfies w sys' →
        ∃ w₁, Satisfies w₁ sys ∧ reconstructOnePass subs' w = reconstructOnePass subs w₁ := by
  cases h with
  | rollback => exact ⟨hv, Equisatisfiable.refl numPub sys, fun w hw => ⟨w, hw, rfl⟩⟩
  | commit hc =>
    obtain ⟨hv', heq, hrec⟩ := o2Commit_spec hc hv
    exact ⟨hv', heq, fun w hw =>
      ⟨_, hrec w hw, reconstructOnePass_composeSubs _ _ w⟩⟩

theorem o2Loop_spec {numPub : Nat} {sys sys' : System F} {subs subs' : SubMap F}
    (h : O2Loop numPub sys subs sys' subs') (hv : O2SubsValid numPub subs sys) :
    O2SubsValid numPub subs' sys' ∧ Equisatisfiable numPub sys sys' ∧
      ∀ w, Satisfies w sys' →
        ∃ w₁, Satisfies w₁ sys ∧ reconstructOnePass subs' w = reconstructOnePass subs w₁ := by
  induction h with
  | done sys allSubs => exact ⟨hv, Equisatisfiable.refl numPub sys, fun w hw => ⟨w, hw, rfl⟩⟩
  | step hit _ ih =>
    obtain ⟨hv₂, heq₂, hrec₂⟩ := o2Iter_spec hit hv
    obtain ⟨hv₃, heq₃, hrec₃⟩ := ih hv₂
    refine ⟨hv₃, heq₂.trans heq₃, fun w hw => ?_⟩
    obtain ⟨w₂, hw₂, e₂⟩ := hrec₃ w hw
    obtain ⟨w₁, hw₁, e₁⟩ := hrec₂ w₂ hw₂
    exact ⟨w₁, hw₁, e₂.trans e₁⟩

/-- **The outer loop is sound and complete**, whatever mix of commits and rollbacks. -/
theorem o2Loop_equisatisfiable {numPub : Nat} {sys final : System F} {subs finalSubs : SubMap F}
    (h : O2Loop numPub sys subs final finalSubs) (hv : O2SubsValid numPub subs sys) :
    Equisatisfiable numPub sys final :=
  (o2Loop_spec h hv).2.1

/-- The initial `O1` pass is equisatisfiable. -/
theorem o1PassValid_equisatisfiable {numPub : Nat} {orig sys : System F} {subs : SubMap F}
    (h : O1PassValid numPub orig subs sys) : Equisatisfiable numPub orig sys :=
  ⟨fun w hw => ⟨w, ((h.coupled w).mp hw).1, PublicAgreement.refl numPub w⟩,
    fun w hw => ⟨reconstructOnePass subs w,
      satisfies_reconstruct_of_coupled h.valid.canonical h.valid.noDangling
        (h.valid.protects Var.ONE (Nat.zero_le _))
        (fun w' hs hsub => (h.coupled w').mpr ⟨hs, hsub⟩) w hw,
      (reconstructOnePass_publicAgreement h.valid.protects w).symm⟩⟩

/-- **`O2` end to end**: the optimized system accepts exactly the public inputs of the
original one. -/
theorem o2Pipeline_equisatisfiable {numPub : Nat} {orig final : System F} {finalSubs : SubMap F}
    (h : O2Pipeline numPub orig final finalSubs) : Equisatisfiable numPub orig final := by
  cases h with
  | mk h1 hloop =>
    exact (o1PassValid_equisatisfiable h1).trans (o2Loop_equisatisfiable hloop h1.valid)

/-- **`O2` witness reconstruction.** One pass with the returned substitution map turns any
witness of the optimized system into a witness of the original system that agrees with it
on the public wires; the returned map is one-hop canonical and the optimized system does not
reference any eliminated wire. -/
theorem o2Pipeline_witness_sound {numPub : Nat} {orig final : System F} {finalSubs : SubMap F}
    (h : O2Pipeline numPub orig final finalSubs) {w : Witness F} (hw : Satisfies w final) :
    Satisfies (reconstructOnePass finalSubs w) orig ∧
      PublicAgreement numPub w (reconstructOnePass finalSubs w) ∧
      SubMap.IsCanonical finalSubs ∧ SubMap.NoDangling finalSubs final := by
  cases h with
  | mk h1 hloop =>
    obtain ⟨hv, _, hrec⟩ := o2Loop_spec hloop h1.valid
    obtain ⟨w₁, hw₁, e⟩ := hrec w hw
    refine ⟨?_, reconstructOnePass_publicAgreement hv.protects w, hv.canonical, hv.noDangling⟩
    rw [e]
    exact satisfies_reconstruct_of_coupled h1.valid.canonical h1.valid.noDangling
      (h1.valid.protects Var.ONE (Nat.zero_le _))
      (fun w' hs hsub => (h1.coupled w').mpr ⟨hs, hsub⟩) w₁ hw₁

/-! ### Counterexample for the Round 1 implementation

Round 1 decomposed `constraints` in place, allocating auxiliary wires above the largest wire
*still present in the constraints*, pushed the auxiliary definitions through `O1`, extended
`all_subs` with the result and, on no improvement, restored `constraints` only.

Wires: `1` is public, `2` and `3` are private.
`orig = [x₁ * 1 = x₃, (x₁ + x₂) * x₂ = x₂ + x₂]`.
`O1` eliminates `3 ↦ x₁`; the remaining constraint only mentions wires `≤ 2`, so the first
auxiliary wire is `3` again, defined as `x₁ + x₂`. After the rollback `all_subs` holds
`3 ↦ x₁ + x₂`, and reconstruction with it violates `x₁ * 1 = x₃`. -/

/-- `(x₁ + x₂) * x₂ = x₂ + x₂`. -/
def cexQuad : Constraint F := ⟨[(1, 1), (2, 1)], [(2, 1)], [(2, 1), (2, 1)]⟩

/-- `x₁ * 1 = x₃` and `(x₁ + x₂) * x₂ = x₂ + x₂`. -/
def cexOrig : System F := [Constraint.eq (LC.fromVar 1) (LC.fromVar 3), cexQuad]

/-- `O1` result: `3 ↦ x₁`. -/
def cexO1Subs : SubMap F := [(3, [(1, 1)])]

/-- `O1` result: the quadratic constraint survives. -/
def cexO1Sys : System F := [cexQuad]

/-- `all_subs` after the rolled-back iteration: the aux wire `3 ↦ x₁ + x₂` overwrote the
eliminated key `3`. -/
def cexBadSubs : SubMap F := [(3, [(1, 1), (2, 1)])]

/-- The all-ones assignment. -/
def cexWitness : Witness F := fun _ => 1

theorem cexO1Subs_lookup {v : Var} {lc : LC F}
    (h : SubMap.lookup (cexO1Subs : SubMap F) v = some lc) : v = 3 ∧ lc = [(1, 1)] := by
  have h' : (if 3 = v then some [((1 : Var), (1 : F))] else none) = some lc := h
  split at h'
  · next e =>
    cases h'
    exact ⟨e.symm, rfl⟩
  · cases h'

theorem cexO1Subs_lookup_none {v : Var} (hv : v ≠ 3) :
    SubMap.lookup (cexO1Subs : SubMap F) v = none := by
  show (if 3 = v then some [((1 : Var), (1 : F))] else none) = none
  exact ite_eq_right (fun e => hv e.symm)

theorem cexQuad_mentions {v : Var} (h : Constraint.mentions (cexQuad : Constraint F) v) :
    v = 1 ∨ v = 2 := by
  rcases h with h | h | h
  · have h' : LC.mentions [((1 : Var), (1 : F)), (2, 1)] v := h
    rcases (LC.mentions_cons _ _ v).mp h' with e | h''
    · exact Or.inl e.symm
    · rcases (LC.mentions_cons _ _ v).mp h'' with e | h₃
      · exact Or.inr e.symm
      · exact absurd h₃ (LC.mentions_nil v)
  · have h' : LC.mentions [((2 : Var), (1 : F))] v := h
    rcases (LC.mentions_cons _ _ v).mp h' with e | h''
    · exact Or.inr e.symm
    · exact absurd h'' (LC.mentions_nil v)
  · have h' : LC.mentions [((2 : Var), (1 : F)), (2, 1)] v := h
    rcases (LC.mentions_cons _ _ v).mp h' with e | h''
    · exact Or.inr e.symm
    · rcases (LC.mentions_cons _ _ v).mp h'' with e | h₃
      · exact Or.inr e.symm
      · exact absurd h₃ (LC.mentions_nil v)

/-- `(cexO1Subs, cexO1Sys)` is a legitimate `O1` result for `cexOrig` with one public input. -/
theorem cexO1PassValid (F : Type) [PrimeField F] :
    O1PassValid 1 (cexOrig : System F) cexO1Subs cexO1Sys := by
  refine ⟨⟨fun k repl hl v hv => ?_,
    fun v hv => cexO1Subs_lookup_none (v := v) (Nat.ne_of_lt (Nat.lt_of_le_of_lt hv (by decide))),
    fun c hc v hm => ?_⟩, fun w => ⟨fun h => ⟨⟨h.1, fun c hc => h.2 c (List.mem_cons_of_mem _ hc)⟩,
      fun v lc hl => ?_⟩, fun h => ⟨h.1.1, fun c hc => ?_⟩⟩⟩
  · obtain ⟨_, rfl⟩ := cexO1Subs_lookup hl
    rcases (LC.mentions_cons _ _ v).mp hv with e | h'
    · have e' : 1 = v := e
      subst e'
      exact cexO1Subs_lookup_none (by decide)
    · exact absurd h' (LC.mentions_nil v)
  · cases List.mem_singleton.mp hc
    rcases cexQuad_mentions hm with rfl | rfl
    · exact cexO1Subs_lookup_none (by decide)
    · exact cexO1Subs_lookup_none (by decide)
  · obtain ⟨rfl, rfl⟩ := cexO1Subs_lookup hl
    have he := (satisfiesConstraint_eq_iff w _ _ h.1).mp (h.2 _ List.mem_cons_self)
    rw [evalLC_fromVar, evalLC_fromVar] at he
    show w 3 = 1 * w 1 + 0
    rw [← he]
    grind
  · cases List.mem_cons.mp hc with
    | inl e =>
      rw [e]
      refine (satisfiesConstraint_eq_iff w _ _ h.1.1).mpr ?_
      have h3 : w 3 = 1 * w 1 + 0 := h.2 3 [(1, 1)] rfl
      rw [evalLC_fromVar, evalLC_fromVar, h3]
      grind
    | inr hc' => exact h.1.2 c hc'

theorem cexLookup_ne :
    SubMap.lookup (cexO1Subs : SubMap F) 3 ≠ SubMap.lookup (cexBadSubs : SubMap F) 3 := by
  intro h
  have h' : some [((1 : Var), (1 : F))] = some [((1 : Var), (1 : F)), (2, 1)] := h
  cases h'

/-- The counterexample over an arbitrary field. -/
theorem deduceO2_round1_counterexample (F : Type) [PrimeField F] :
    Satisfies (cexWitness : Witness F) cexO1Sys ∧
      Satisfies (reconstructOnePass cexO1Subs (cexWitness : Witness F)) cexOrig ∧
      ¬ Satisfies (reconstructOnePass cexBadSubs (cexWitness : Witness F)) cexOrig := by
  have hquad : ((1 : F) * 1 + (1 * 1 + 0)) * (1 * 1 + 0) = 1 * 1 + (1 * 1 + 0) := by grind
  refine ⟨⟨rfl, fun c hc => ?_⟩, ⟨rfl, fun c hc => ?_⟩, fun hbad => ?_⟩
  · cases List.mem_singleton.mp hc
    exact hquad
  · cases List.mem_cons.mp hc with
    | inl h =>
      cases h
      show ((1 : F) * 1 + 0) * (1 * 1 + 0) = 1 * (1 * 1 + 0) + 0
      grind
    | inr h =>
      cases List.mem_singleton.mp h
      exact hquad
  · have h := hbad.2 (Constraint.eq (LC.fromVar 1) (LC.fromVar 3)) List.mem_cons_self
    have h' : ((1 : F) * 1 + 0) * (1 * 1 + 0) = 1 * (1 * 1 + (1 * 1 + 0)) + 0 := h
    have h0 : (0 : F) = 1 := by grind
    exact PrimeField.zero_ne_one h0

/-- **Why Round 1 was unsound.** Over any prime field there is a system `orig`, its `O1`
result `(o1Subs, o1Sys)` and a polluted map `badSubs` (the aux wire `3` of a rolled-back
`O2` iteration overwriting the already eliminated key `3`) such that some witness of `o1Sys`
reconstructs to a witness of `orig` through `o1Subs` but not through `badSubs`. -/
theorem deduceO2_partial_rollback_and_aux_collision_counterexample (p : Nat) [FactPrime p] :
    ∃ (orig : System (Fp p)) (o1Subs : SubMap (Fp p)) (o1Sys : System (Fp p))
      (badSubs : SubMap (Fp p)) (w : Witness (Fp p)),
      O1PassValid 1 orig o1Subs o1Sys ∧
        SubMap.lookup o1Subs 3 ≠ SubMap.lookup badSubs 3 ∧
        Satisfies w o1Sys ∧
        Satisfies (reconstructOnePass o1Subs w) orig ∧
        ¬ Satisfies (reconstructOnePass badSubs w) orig := by
  obtain ⟨h1, h2, h3⟩ := deduceO2_round1_counterexample (Fp p)
  exact ⟨cexOrig, cexO1Subs, cexO1Sys, cexBadSubs, cexWitness, cexO1PassValid (Fp p), cexLookup_ne,
    h1, h2, h3⟩

end Achronyme.Optimize
