import Achronyme.Field.Fp
import Achronyme.Field.GrindRing
import Achronyme.Gadgets.Bits
import Achronyme.Gadgets.IntDivMod

/-
  Round 2C — the Plonkish backend: constraint-system model, core gadgets and the Halo2
  translation.

  Mirrors
    * `constraints/src/plonkish/system.rs` (`PlonkishSystem::verify`: gate, copy and lookup
      checks),
    * `zkc/src/plonkish_backend/compiler/api.rs` (columns of `PlonkishCompiler::new`, the gate
      `s_arith * (a * b + c - d) = 0`, `finalize_lookup_tables`),
    * `zkc/src/plonkish_backend/primitives.rs` (`wire`, `constrain_constant`,
      `constrain_zero` / `enforce_cell_is_zero`, `negate_cell`, `emit_arith_row`,
      `materialize_val`),
    * `zkc/src/plonkish_backend/gadgets/{basic,equality,range,int_divmod}.rs`,
    * `proving/src/halo2_proof.rs` (`configure_impl`, `synthesize`, `resolve_cell`).

  Structure of the model. A gadget is the list of primitive emissions (`PlonkOp`) the Rust
  compiler performs, at explicit rows (`alloc_row` hands out consecutive rows, so a gadget
  starting at `row` owns `row, row + 1, …`):

      arith row       -- system.set(col_s_arith, row, 1)
      wire from to    -- system.add_copy(from, to)
      const cell v    -- constrain_constant(cell, v)
      zero cell       -- constrain_zero(cell) / enforce_cell_is_zero(cell)

  `PlonkishCircuit.Emits` says what an emission leaves in the circuit (selector / fixed
  values / copy constraints) and `PlonkOp.Holds` what it forces on a satisfying table;
  `plonkOps_sound` connects both through `PlonkSat`. Every gadget theorem `plonk*_sound*`
  is stated against `PlonkSat` of *any* circuit containing the gadget's emissions, so the
  results compose exactly like the compiler appends rows. Completeness theorems exhibit
  the row values written by the Rust witness generator (`ArithRow`, `InverseRow`,
  `IsZeroRow`) and show that every emission holds.

  Witness generation is *not* part of the constraints: `constrain_zero` and
  `enforce_cell_is_zero` emit the same copy constraint and differ only in the
  `SetConstant(0)` witness op, which is what
  `plonkish_zero_bit_clobber_vs_enforce_counterexample` is about.
-/

namespace Achronyme.Gadgets

open Achronyme.Field

/-! ## 1. The Plonkish constraint system -/

/-- The columns of `PlonkishCompiler` (`compiler/api.rs:19-29`) plus one selector / table
pair per range-lookup bit-width (`gadgets/range.rs:194-242`). -/
inductive PlonkCol
  | sArith | constant | zero | a | b | c | d | «instance»
  | rangeSel (bits : Nat) | rangeTable (bits : Nat)
  deriving DecidableEq

/-- `constraints::plonkish::CellRef`. -/
structure CellRef where
  col : PlonkCol
  row : Nat
  deriving DecidableEq

/-- `constraints::plonkish::CopyConstraint`. -/
structure CopyConstraint where
  left : CellRef
  right : CellRef
  deriving DecidableEq

/-- A range lookup registered by `ensure_range_table`: on rows where `selCol` is non-zero,
`col_a` must appear in `tableCol`. -/
structure RangeLookup where
  bits : Nat
  selCol : PlonkCol
  tableCol : PlonkCol

/-- A full assignment of the table (`Assignments`). -/
abbrev Table (F : Type) := PlonkCol → Nat → F

/-- The value of a cell. -/
def cellVal {F : Type} (T : Table F) (c : CellRef) : F := T c.col c.row

/-- The fixed / structural part of a compiled `PlonkishCompiler`. -/
structure PlonkishCircuit (F : Type) where
  numRows : Nat
  fixedVal : PlonkCol → Nat → F
  copies : List CopyConstraint
  rangeLookups : List Nat

/-- The lookup arguments of a circuit (`register_lookup_with_selector`). -/
def PlonkishCircuit.lookupArgs {F : Type} (circ : PlonkishCircuit F) : List RangeLookup :=
  circ.rangeLookups.map (fun bits => ⟨bits, .rangeSel bits, .rangeTable bits⟩)

/-- Fixed columns: committed by the verifying key, not chosen by the prover. -/
def PlonkCol.isFixed : PlonkCol → Bool
  | .sArith | .constant | .zero | .rangeSel _ | .rangeTable _ => true
  | _ => false

section Core

variable {F : Type} [PrimeField F]

/-- The table agrees with the circuit on every fixed column, and `col_zero` is all zero. -/
def FixedCompatible (circ : PlonkishCircuit F) (T : Table F) : Prop :=
  (∀ col : PlonkCol, col.isFixed = true → ∀ r, r < circ.numRows → T col r = circ.fixedVal col r) ∧
  ∀ r, r < circ.numRows → circ.fixedVal .zero r = 0

/-- The single gate `s_arith * (a * b + c - d) = 0` on every row. -/
def ArithGateSat (circ : PlonkishCircuit F) (T : Table F) : Prop :=
  ∀ r, r < circ.numRows → T .sArith r * (T .a r * T .b r + T .c r - T .d r) = 0

/-- Every copy constraint holds. -/
def CopiesSat (circ : PlonkishCircuit F) (T : Table F) : Prop :=
  ∀ cp ∈ circ.copies, T cp.left.col cp.left.row = T cp.right.col cp.right.row

/-- Every active row of every range lookup finds its `col_a` value in the table column. -/
def LookupsSat (circ : PlonkishCircuit F) (T : Table F) : Prop :=
  ∀ bits ∈ circ.rangeLookups, ∀ r, r < circ.numRows → T (.rangeSel bits) r ≠ 0 →
    ∃ tr, tr < circ.numRows ∧ T .a r = T (.rangeTable bits) tr

/-- `PlonkishSystem::verify` on a table whose fixed columns are the circuit's. -/
def PlonkSat (circ : PlonkishCircuit F) (T : Table F) : Prop :=
  FixedCompatible circ T ∧ ArithGateSat circ T ∧ CopiesSat circ T ∧ LookupsSat circ T

/-- `LookupsSat` phrased over the registered lookup arguments. -/
theorem lookupsSat_iff_lookupArgs (circ : PlonkishCircuit F) (T : Table F) :
    LookupsSat circ T ↔
      ∀ lk ∈ circ.lookupArgs, ∀ r, r < circ.numRows → T lk.selCol r ≠ 0 →
        ∃ tr, tr < circ.numRows ∧ T .a r = T lk.tableCol tr := by
  constructor
  · intro h lk hlk
    obtain ⟨bits, hb, rfl⟩ := List.mem_map.mp hlk
    exact h bits hb
  · intro h bits hb
    exact h ⟨bits, .rangeSel bits, .rangeTable bits⟩ (List.mem_map.mpr ⟨bits, hb, rfl⟩)

/-! ### Primitive emissions -/

/-- The primitive emissions of the compiler (`primitives.rs`). -/
inductive PlonkOp (F : Type)
  | arith (row : Nat)
  | wire (frm to : CellRef)
  | const (cell : CellRef) (v : F)
  | zero (cell : CellRef)

/-- What an emission leaves in the compiled circuit. -/
def PlonkishCircuit.Emits (circ : PlonkishCircuit F) : PlonkOp F → Prop
  | .arith row => row < circ.numRows ∧ circ.fixedVal .sArith row = 1
  | .wire frm to => (⟨frm, to⟩ : CopyConstraint) ∈ circ.copies
  | .const cell v =>
      cell.row < circ.numRows ∧ circ.fixedVal .constant cell.row = v ∧
      (⟨cell, ⟨.constant, cell.row⟩⟩ : CopyConstraint) ∈ circ.copies
  | .zero cell =>
      cell.row < circ.numRows ∧ (⟨cell, ⟨.zero, cell.row⟩⟩ : CopyConstraint) ∈ circ.copies

/-- The circuit contains every emission of a gadget. -/
@[reducible] def PlonkishCircuit.EmitsAll (circ : PlonkishCircuit F) (ops : List (PlonkOp F)) :
    Prop :=
  ∀ op ∈ ops, circ.Emits op

instance PlonkishCircuit.decEmits (circ : PlonkishCircuit F) :
    (op : PlonkOp F) → Decidable (circ.Emits op)
  | .arith row =>
      inferInstanceAs (Decidable (row < circ.numRows ∧ circ.fixedVal .sArith row = 1))
  | .wire frm to => inferInstanceAs (Decidable ((⟨frm, to⟩ : CopyConstraint) ∈ circ.copies))
  | .const cell v =>
      inferInstanceAs (Decidable (cell.row < circ.numRows ∧
        circ.fixedVal .constant cell.row = v ∧
        (⟨cell, ⟨.constant, cell.row⟩⟩ : CopyConstraint) ∈ circ.copies))
  | .zero cell =>
      inferInstanceAs (Decidable (cell.row < circ.numRows ∧
        (⟨cell, ⟨.zero, cell.row⟩⟩ : CopyConstraint) ∈ circ.copies))

/-- What an emission forces on a satisfying table. -/
def PlonkOp.Holds (T : Table F) : PlonkOp F → Prop
  | .arith row => T .a row * T .b row + T .c row - T .d row = 0
  | .wire frm to => cellVal T frm = cellVal T to
  | .const cell v => cellVal T cell = v
  | .zero cell => cellVal T cell = 0

/-- Every emission of a gadget holds. -/
def OpsHold (T : Table F) (ops : List (PlonkOp F)) : Prop :=
  ∀ op ∈ ops, op.Holds T

theorem opsHold_nil (T : Table F) : OpsHold T [] ↔ True :=
  ⟨fun _ => trivial, fun _ _ h => by cases h⟩

theorem opsHold_cons (T : Table F) (op : PlonkOp F) (ops : List (PlonkOp F)) :
    OpsHold T (op :: ops) ↔ op.Holds T ∧ OpsHold T ops := by
  constructor
  · intro h
    exact ⟨h op List.mem_cons_self, fun o ho => h o (List.mem_cons_of_mem _ ho)⟩
  · rintro ⟨h1, h2⟩ o ho
    rcases List.mem_cons.mp ho with e | e
    · rw [e]; exact h1
    · exact h2 o e

theorem opsHold_append (T : Table F) (ops₁ ops₂ : List (PlonkOp F)) :
    OpsHold T (ops₁ ++ ops₂) ↔ OpsHold T ops₁ ∧ OpsHold T ops₂ := by
  constructor
  · intro h
    exact ⟨fun o ho => h o (List.mem_append_left _ ho),
      fun o ho => h o (List.mem_append_right _ ho)⟩
  · rintro ⟨h1, h2⟩ o ho
    rcases List.mem_append.mp ho with e | e
    · exact h1 o e
    · exact h2 o e

/-- Soundness of a single emission: a satisfying table of a circuit containing the emission
obeys it. For `zero` this is exactly `enforce_cell_is_zero`: the copy to `col_zero` (whose
fixed value is `0`) forces the cell to `0`. -/
theorem plonkOp_sound {circ : PlonkishCircuit F} {T : Table F} (hsat : PlonkSat circ T) :
    ∀ op : PlonkOp F, circ.Emits op → op.Holds T
  | .arith row, ⟨hr, hs⟩ => by
    have hg := hsat.2.1 row hr
    rw [hsat.1.1 .sArith rfl row hr, hs, PrimeField.one_mul] at hg
    exact hg
  | .wire frm to, hm => hsat.2.2.1 ⟨frm, to⟩ hm
  | .const cell _, ⟨hr, hv, hm⟩ =>
    (hsat.2.2.1 ⟨cell, ⟨.constant, cell.row⟩⟩ hm).trans
      ((hsat.1.1 .constant rfl cell.row hr).trans hv)
  | .zero cell, ⟨hr, hm⟩ =>
    (hsat.2.2.1 ⟨cell, ⟨.zero, cell.row⟩⟩ hm).trans
      ((hsat.1.1 .zero rfl cell.row hr).trans (hsat.1.2 cell.row hr))

/-- Soundness of a gadget's emissions as a whole. -/
theorem plonkOps_sound {circ : PlonkishCircuit F} {T : Table F} (hsat : PlonkSat circ T)
    {ops : List (PlonkOp F)} (hem : circ.EmitsAll ops) : OpsHold T ops :=
  fun op hop => plonkOp_sound hsat op (hem op hop)

/-- The gate with `s_arith = 1`, solved for `d`. -/
theorem plonkGate_iff (a b c d : F) : a * b + c - d = 0 ↔ d = a * b + c :=
  ⟨fun h => (PrimeField.eq_of_sub_eq_zero h).symm, fun h => by rw [h, PrimeField.sub_self]⟩

/-! ### Witness rows -/

/-- Write the four advice cells of one row (what `ArithRow` & co. do in the generator). -/
def setRow (T : Table F) (row : Nat) (a b c d : F) : Table F :=
  fun col r =>
    if r = row then
      match col with
      | .a => a
      | .b => b
      | .c => c
      | .d => d
      | _ => T col r
    else T col r

/-- Overwrite one cell (`PlonkWitnessOp::SetConstant`). -/
def setCell (T : Table F) (cell : CellRef) (v : F) : Table F :=
  fun col r => if col = cell.col ∧ r = cell.row then v else T col r

omit [PrimeField F] in
theorem cellVal_setCell_self (T : Table F) (cell : CellRef) (v : F) :
    cellVal (setCell T cell v) cell = v := by
  simp [cellVal, setCell]

/-! ## 2. Gadgets over an arbitrary field -/

/-! ### `emit_bool_check` (`basic.rs:117-148`) -/

/-- Row `row`: `a = b = d = cell`, `c = 0`, i.e. `cell * cell + 0 - cell = 0`. -/
def emitBoolCheck (cell : CellRef) (row : Nat) : List (PlonkOp F) :=
  [.arith row, .wire cell ⟨.a, row⟩, .wire cell ⟨.b, row⟩, .wire cell ⟨.d, row⟩,
   .zero ⟨.c, row⟩]

/-- The emissions of `emit_bool_check` hold iff the cell is boolean and the row carries the
copies of it: soundness (`→`) and completeness (`←`) in one statement. -/
theorem plonkBoolCheck_sound_iff (T : Table F) (cell : CellRef) (row : Nat) :
    OpsHold T (emitBoolCheck cell row) ↔
      (cellVal T cell = 0 ∨ cellVal T cell = 1) ∧
      T .a row = cellVal T cell ∧ T .b row = cellVal T cell ∧ T .d row = cellVal T cell ∧
      T .c row = 0 := by
  simp only [emitBoolCheck, opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true]
  constructor
  · rintro ⟨hg, ha, hb, hd, hc⟩
    refine ⟨?_, ha.symm, hb.symm, hd.symm, hc⟩
    rw [← ha, ← hb, ← hd, hc] at hg
    have h : T cell.col cell.row * (T cell.col cell.row - 1) = 0 := by grind
    exact (PrimeField.bool_mul_sub_self_eq_zero _).mp h
  · rintro ⟨hbool, ha, hb, hd, hc⟩
    refine ⟨?_, ha.symm, hb.symm, hd.symm, hc⟩
    rw [ha, hb, hd, hc]
    rcases hbool with h | h <;> rw [h] <;> grind

/-- Circuit-level soundness of `emit_bool_check`. -/
theorem plonkBoolCheck_sound (circ : PlonkishCircuit F) (T : Table F) (cell : CellRef)
    (row : Nat) (hsat : PlonkSat circ T) (hem : circ.EmitsAll (emitBoolCheck cell row)) :
    cellVal T cell = 0 ∨ cellVal T cell = 1 :=
  ((plonkBoolCheck_sound_iff T cell row).mp (plonkOps_sound hsat hem)).1

/-! ### Row helpers of `primitives.rs` -/

/-- `emit_arith_row`: `d = a * b + c` (`c` constrained to zero when absent). Output
`⟨d, row⟩`. -/
def emitArithRow (a b : CellRef) (c : Option CellRef) (row : Nat) : List (PlonkOp F) :=
  [.arith row, .wire a ⟨.a, row⟩, .wire b ⟨.b, row⟩,
   match c with
   | some cc => .wire cc ⟨.c, row⟩
   | none => .zero ⟨.c, row⟩]

/-- `negate_cell`: `d = a * (-1) + 0`. Output `⟨d, row⟩`. -/
def negateCell (cell : CellRef) (row : Nat) : List (PlonkOp F) :=
  [.arith row, .wire cell ⟨.a, row⟩, .const ⟨.b, row⟩ (-1), .zero ⟨.c, row⟩]

/-- The `d = a * 1 + c` row used for sums (`DeferredAdd`, and inline in `emit_mux` /
`emit_is_zero`). Output `⟨d, row⟩`. -/
def emitLinRow (a c : CellRef) (row : Nat) : List (PlonkOp F) :=
  [.arith row, .const ⟨.b, row⟩ 1, .wire a ⟨.a, row⟩, .wire c ⟨.c, row⟩]

/-- `a - b` as `negate_cell(b)` followed by `d = a * 1 + (-b)`. Output `⟨d, row + 1⟩`. -/
def emitSub (a b : CellRef) (row : Nat) : List (PlonkOp F) :=
  negateCell b row ++ emitLinRow a ⟨.d, row⟩ (row + 1)

/-- `materialize_val(Constant(v))`: `a = 0`, `c = v`, `d = 0 * b + v`. Output `⟨d, row⟩`. -/
def materializeConst (v : F) (row : Nat) : List (PlonkOp F) :=
  [.arith row, .zero ⟨.a, row⟩, .const ⟨.c, row⟩ v]

theorem emitArithRow_some_holds {T : Table F} {a b c : CellRef} {row : Nat}
    (h : OpsHold T (emitArithRow a b (some c) row)) :
    T .d row = cellVal T a * cellVal T b + cellVal T c := by
  simp only [emitArithRow, opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true] at h ⊢
  obtain ⟨hg, ha, hb, hc⟩ := h
  rw [plonkGate_iff] at hg
  rw [hg, ha, hb, hc]

theorem emitArithRow_none_holds {T : Table F} {a b : CellRef} {row : Nat}
    (h : OpsHold T (emitArithRow a b none row)) :
    T .d row = cellVal T a * cellVal T b := by
  simp only [emitArithRow, opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true] at h ⊢
  obtain ⟨hg, ha, hb, hc⟩ := h
  rw [plonkGate_iff] at hg
  rw [hg, ha, hb, hc, PrimeField.add_zero]

theorem negateCell_holds {T : Table F} {cell : CellRef} {row : Nat}
    (h : OpsHold T (negateCell cell row)) : T .d row = -cellVal T cell := by
  simp only [negateCell, opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true] at h ⊢
  obtain ⟨hg, ha, hb, hc⟩ := h
  rw [plonkGate_iff] at hg
  rw [hg, ha, hb, hc, PrimeField.add_zero, PrimeField.mul_neg, PrimeField.mul_one]

theorem emitLinRow_holds {T : Table F} {a c : CellRef} {row : Nat}
    (h : OpsHold T (emitLinRow a c row)) : T .d row = cellVal T a + cellVal T c := by
  simp only [emitLinRow, opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true] at h ⊢
  obtain ⟨hg, hb, ha, hc⟩ := h
  rw [plonkGate_iff] at hg
  rw [hg, ha, hb, hc, PrimeField.mul_one]

theorem emitSub_holds {T : Table F} {a b : CellRef} {row : Nat}
    (h : OpsHold T (emitSub a b row)) : T .d (row + 1) = cellVal T a - cellVal T b := by
  rw [emitSub, opsHold_append] at h
  have hn := negateCell_holds h.1
  have hl := emitLinRow_holds h.2
  simp only [cellVal] at hn hl ⊢
  rw [hl, hn, PrimeField.sub_eq_add_neg]

theorem materializeConst_holds {T : Table F} {v : F} {row : Nat}
    (h : OpsHold T (materializeConst v row)) : T .d row = v := by
  simp only [materializeConst, opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal,
    and_true] at h
  obtain ⟨hg, ha, hc⟩ := h
  rw [plonkGate_iff] at hg
  rw [hg, ha, hc, PrimeField.zero_mul, PrimeField.zero_add]

/-! ### `emit_div` (`basic.rs:8-43`) -/

/-- Row `row`: `den * inv + 0 = 1`; row `row + 1`: `num * inv + 0 = res`.
Output `⟨d, row + 1⟩`. -/
def emitDiv (num den : CellRef) (row : Nat) : List (PlonkOp F) :=
  [.arith row, .wire den ⟨.a, row⟩, .zero ⟨.c, row⟩, .const ⟨.d, row⟩ 1] ++
    emitArithRow num ⟨.b, row⟩ none (row + 1)

theorem emitDiv_holds {T : Table F} {num den : CellRef} {row : Nat}
    (h : OpsHold T (emitDiv num den row)) :
    cellVal T den ≠ 0 ∧ T .b row = (cellVal T den)⁻¹ ∧
    T .d (row + 1) * cellVal T den = cellVal T num ∧
    T .d (row + 1) = cellVal T num * (cellVal T den)⁻¹ := by
  rw [emitDiv, opsHold_append] at h
  obtain ⟨h1, h2⟩ := h
  have hres := emitArithRow_none_holds h2
  simp only [opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true] at h1 hres ⊢
  obtain ⟨hg, ha, hc, hd⟩ := h1
  rw [plonkGate_iff, hd, hc, PrimeField.add_zero, ← ha] at hg
  have hden : T den.col den.row ≠ 0 := by
    intro h0
    rw [h0, PrimeField.zero_mul] at hg
    exact PrimeField.zero_ne_one hg.symm
  have hinv : T .b row = (T den.col den.row)⁻¹ := by
    have h := PrimeField.inv_mul_cancel_left hden (T .b row)
    rw [← hg, PrimeField.mul_one] at h
    exact h.symm
  refine ⟨hden, hinv, ?_, by rw [hres, hinv]⟩
  rw [hres, PrimeField.mul_assoc, PrimeField.mul_comm (T .b row), ← hg, PrimeField.mul_one]

/-- Soundness and output uniqueness of `emit_div`: the denominator is non-zero and the
output cell is the field quotient. -/
theorem plonkDiv_sound_unique (circ : PlonkishCircuit F) (T : Table F) (num den : CellRef)
    (row : Nat) (hsat : PlonkSat circ T) (hem : circ.EmitsAll (emitDiv num den row)) :
    cellVal T den ≠ 0 ∧ T .d (row + 1) * cellVal T den = cellVal T num ∧
    T .d (row + 1) = cellVal T num * (cellVal T den)⁻¹ :=
  have h := emitDiv_holds (plonkOps_sound hsat hem)
  ⟨h.1, h.2.2.1, h.2.2.2⟩

/-- Completeness of `emit_div`: for a non-zero denominator, the rows written by the witness
generator (`InverseRow`, `ArithRow`) satisfy every emission, touching only the two fresh
rows. -/
theorem plonkDiv_complete (T : Table F) (num den : CellRef) (row : Nat)
    (hn : num.row < row) (hd : den.row < row) (hden : cellVal T den ≠ 0) :
    let T' := setRow (setRow T row (cellVal T den) (cellVal T den)⁻¹ 0 1) (row + 1)
      (cellVal T num) (cellVal T den)⁻¹ 0 (cellVal T num * (cellVal T den)⁻¹)
    OpsHold T' (emitDiv num den row) ∧
    (∀ col r, r ≠ row → r ≠ row + 1 → T' col r = T col r) ∧
    T' .d (row + 1) = cellVal T num * (cellVal T den)⁻¹ := by
  intro T'
  have hn0 : num.row ≠ row := by omega
  have hn1 : num.row ≠ row + 1 := by omega
  have hd0 : den.row ≠ row := by omega
  have hd1 : den.row ≠ row + 1 := by omega
  have hinv := PrimeField.mul_inv_cancel _ hden
  refine ⟨?_, fun col r h0 h1 => by simp [T', setRow, h0, h1], by simp [T', setRow]⟩
  simp only [emitDiv, emitArithRow, opsHold_append, opsHold_cons, opsHold_nil, PlonkOp.Holds,
    cellVal, and_true]
  simp [T', setRow, hn0, hn1, hd0, hd1]
  exact ⟨⟨by grind, rfl⟩, by grind, rfl⟩

/-! ### `emit_mux` (`basic.rs:45-115`) -/

/-- Row `row`: boolean check of `cond`; rows `row + 1`, `row + 2`: `diff = t - f`;
row `row + 3`: `res = cond * diff + f`. Output `⟨d, row + 3⟩`. -/
def emitMux (cond t f : CellRef) (row : Nat) : List (PlonkOp F) :=
  emitBoolCheck cond row ++ emitSub t f (row + 1) ++
    emitArithRow cond ⟨.d, row + 2⟩ (some f) (row + 3)

theorem emitMux_holds {T : Table F} {cond t f : CellRef} {row : Nat}
    (h : OpsHold T (emitMux cond t f row)) :
    (cellVal T cond = 0 ∨ cellVal T cond = 1) ∧
    T .d (row + 3) = if cellVal T cond = 1 then cellVal T t else cellVal T f := by
  rw [emitMux, opsHold_append, opsHold_append] at h
  obtain ⟨⟨hb, hs⟩, hr⟩ := h
  have hbool := ((plonkBoolCheck_sound_iff T cond row).mp hb).1
  have hdiff : T .d (row + 2) = cellVal T t - cellVal T f := emitSub_holds hs
  have hres := emitArithRow_some_holds hr
  have e : cellVal T ⟨.d, row + 2⟩ = T .d (row + 2) := rfl
  rw [e, hdiff] at hres
  refine ⟨hbool, ?_⟩
  rw [hres]
  split
  · next h1 =>
    rw [h1]
    grind
  · next hne =>
    rw [hbool.resolve_right hne]
    grind

/-- Soundness and output uniqueness of `emit_mux`: the condition is boolean and the output
cell is the selected branch. -/
theorem plonkMux_sound_unique (circ : PlonkishCircuit F) (T : Table F) (cond t f : CellRef)
    (row : Nat) (hsat : PlonkSat circ T) (hem : circ.EmitsAll (emitMux cond t f row)) :
    (cellVal T cond = 0 ∨ cellVal T cond = 1) ∧
    T .d (row + 3) = if cellVal T cond = 1 then cellVal T t else cellVal T f :=
  emitMux_holds (plonkOps_sound hsat hem)

/-- The rows written by the witness generator for `emit_mux` (four `ArithRow`s). -/
def muxWitness (T : Table F) (cond t f : CellRef) (row : Nat) : Table F :=
  setRow
    (setRow
      (setRow
        (setRow T row (cellVal T cond) (cellVal T cond) 0 (cellVal T cond))
        (row + 1) (cellVal T f) (-1) 0 (-cellVal T f))
      (row + 2) (cellVal T t) 1 (-cellVal T f) (cellVal T t - cellVal T f))
    (row + 3) (cellVal T cond) (cellVal T t - cellVal T f) (cellVal T f)
    (cellVal T cond * (cellVal T t - cellVal T f) + cellVal T f)

/-- Completeness of `emit_mux`: for a boolean condition the generated rows satisfy every
emission, touch only the four fresh rows, and the output is the selected branch. -/
theorem plonkMux_complete (T : Table F) (cond t f : CellRef) (row : Nat)
    (hc : cond.row < row) (ht : t.row < row) (hf : f.row < row)
    (hbool : cellVal T cond = 0 ∨ cellVal T cond = 1) :
    OpsHold (muxWitness T cond t f row) (emitMux cond t f row) ∧
    (∀ col r, r < row → muxWitness T cond t f row col r = T col r) ∧
    muxWitness T cond t f row .d (row + 3) =
      if cellVal T cond = 1 then cellVal T t else cellVal T f := by
  have hc' : ∀ k, cond.row ≠ row + k := fun k => by omega
  have ht' : ∀ k, t.row ≠ row + k := fun k => by omega
  have hf' : ∀ k, f.row ≠ row + k := fun k => by omega
  have hc0 : cond.row ≠ row := by omega
  have ht0 : t.row ≠ row := by omega
  have hf0 : f.row ≠ row := by omega
  refine ⟨?_, fun col r hr => ?_, ?_⟩
  · simp only [emitMux, emitBoolCheck, emitSub, negateCell, emitLinRow, emitArithRow,
      opsHold_append, opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true]
    simp [muxWitness, setRow, hc', ht', hf', hc0, ht0, hf0]
    have hcc : cellVal T cond * cellVal T cond + 0 - cellVal T cond = 0 := by
      rcases hbool with h | h <;> rw [h] <;> grind
    exact ⟨⟨⟨hcc, rfl⟩, ⟨by grind, rfl⟩, by grind, rfl⟩, by grind, rfl, rfl⟩
  · have h0 : r ≠ row := by omega
    have hk : ∀ k, r ≠ row + k := fun k => by omega
    simp [muxWitness, setRow, h0, hk]
  · have e : muxWitness T cond t f row .d (row + 3) =
        cellVal T cond * (cellVal T t - cellVal T f) + cellVal T f := by
      simp [muxWitness, setRow]
    rw [e]
    split
    · next h1 =>
      rw [h1]
      grind
    · next hne =>
      rw [hbool.resolve_right hne]
      grind

/-! ### `emit_is_zero` (`equality.rs:8-173`) -/

/-- Rows `row`, `row + 1`: `diff = a - b`; row `row + 2`: the `IsZeroRow` (`inv` in `b`,
`diff * inv` in `d`); rows `row + 3 … row + 5`: `eq = 1 - diff * inv` (witness computation);
row `row + 6` (`enforce_row`): `diff * inv + eq = 1`; row `row + 7` (`check_row`):
`diff * eq + 0 = 0`. Output `⟨d, row + 5⟩`. -/
def emitIsZero (a b : CellRef) (row : Nat) : List (PlonkOp F) :=
  emitSub a b row ++
  [.arith (row + 2), .wire ⟨.d, row + 1⟩ ⟨.a, row + 2⟩, .zero ⟨.c, row + 2⟩] ++
  materializeConst 1 (row + 3) ++
  negateCell ⟨.d, row + 2⟩ (row + 4) ++
  emitLinRow ⟨.d, row + 3⟩ ⟨.d, row + 4⟩ (row + 5) ++
  [.arith (row + 6), .wire ⟨.d, row + 1⟩ ⟨.a, row + 6⟩, .wire ⟨.b, row + 2⟩ ⟨.b, row + 6⟩,
   .wire ⟨.d, row + 5⟩ ⟨.c, row + 6⟩, .const ⟨.d, row + 6⟩ 1,
   .arith (row + 7), .wire ⟨.d, row + 1⟩ ⟨.a, row + 7⟩, .wire ⟨.d, row + 5⟩ ⟨.b, row + 7⟩,
   .zero ⟨.c, row + 7⟩, .zero ⟨.d, row + 7⟩]

theorem emitIsZero_holds {T : Table F} {a b : CellRef} {row : Nat}
    (h : OpsHold T (emitIsZero a b row)) :
    T .d (row + 5) = if cellVal T a = cellVal T b then 1 else 0 := by
  rw [emitIsZero, opsHold_append, opsHold_append, opsHold_append, opsHold_append,
    opsHold_append] at h
  obtain ⟨⟨⟨⟨⟨hs, _⟩, _⟩, _⟩, _⟩, he⟩ := h
  have hdiff := emitSub_holds hs
  simp only [opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true] at he
  obtain ⟨g6, a6, b6, c6, d6, g7, a7, b7, c7, d7⟩ := he
  rw [plonkGate_iff, ← a6, ← b6, ← c6, d6] at g6
  rw [plonkGate_iff, ← a7, ← b7, c7, d7, PrimeField.add_zero] at g7
  split
  · next heq =>
    rw [hdiff, heq, PrimeField.sub_self, PrimeField.zero_mul, PrimeField.zero_add] at g6
    exact g6.symm
  · next hne =>
    have hd : T .d (row + 1) ≠ 0 := by
      rw [hdiff]
      exact fun h0 => hne (PrimeField.eq_of_sub_eq_zero h0)
    exact (PrimeField.mul_eq_zero_iff.mp g7.symm).resolve_left hd

/-- Soundness and output uniqueness of `emit_is_zero`: the output cell is the equality
indicator of the operands, whatever the prover puts in the free `inv` cell. -/
theorem plonkIsZero_sound_unique (circ : PlonkishCircuit F) (T : Table F) (a b : CellRef)
    (row : Nat) (hsat : PlonkSat circ T) (hem : circ.EmitsAll (emitIsZero a b row)) :
    T .d (row + 5) = if cellVal T a = cellVal T b then 1 else 0 :=
  emitIsZero_holds (plonkOps_sound hsat hem)

/-- The rows written by the witness generator for `emit_is_zero` (`ArithRow`s and the
`IsZeroRow`, whose `inv` is `diff⁻¹` with the convention `0⁻¹ = 0`). -/
def plonkIsZeroWitness (T : Table F) (a b : CellRef) (row : Nat) : Table F :=
  let A := cellVal T a
  let B := cellVal T b
  let D := A - B
  let P := D * D⁻¹
  setRow
    (setRow
      (setRow
        (setRow
          (setRow
            (setRow
              (setRow
                (setRow T row B (-1) 0 (-B))
                (row + 1) A 1 (-B) D)
              (row + 2) D D⁻¹ 0 P)
            (row + 3) 0 0 1 1)
          (row + 4) P (-1) 0 (-P))
        (row + 5) 1 1 (-P) (1 - P))
      (row + 6) D D⁻¹ (1 - P) 1)
    (row + 7) D (1 - P) 0 0

/-- Completeness of `emit_is_zero`: the generated rows satisfy every emission, touch only
the eight fresh rows, and the output is the equality indicator. -/
theorem plonkIsZero_complete (T : Table F) (a b : CellRef) (row : Nat)
    (ha : a.row < row) (hb : b.row < row) :
    OpsHold (plonkIsZeroWitness T a b row) (emitIsZero a b row) ∧
    (∀ col r, r < row → plonkIsZeroWitness T a b row col r = T col r) ∧
    plonkIsZeroWitness T a b row .d (row + 5) = if cellVal T a = cellVal T b then 1 else 0 := by
  have ha' : ∀ k, a.row ≠ row + k := fun k => by omega
  have hb' : ∀ k, b.row ≠ row + k := fun k => by omega
  have ha0 : a.row ≠ row := by omega
  have hb0 : b.row ≠ row := by omega
  have hkey : (cellVal T a - cellVal T b) *
      (1 - (cellVal T a - cellVal T b) * (cellVal T a - cellVal T b)⁻¹) = 0 := by
    by_cases hd : cellVal T a - cellVal T b = 0
    · rw [hd, PrimeField.zero_mul]
    · rw [PrimeField.mul_inv_cancel _ hd, PrimeField.sub_self, PrimeField.mul_zero]
  refine ⟨?_, fun col r hr => ?_, ?_⟩
  · simp only [emitIsZero, emitSub, negateCell, emitLinRow, materializeConst,
      opsHold_append, opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true]
    simp [plonkIsZeroWitness, setRow, ha', hb', ha0, hb0]
    exact ⟨⟨⟨⟨⟨⟨⟨by grind, rfl⟩, by grind, rfl⟩, by grind⟩, by grind⟩, by grind⟩, by grind⟩,
      by grind, by grind⟩
  · have h0 : r ≠ row := by omega
    have hk : ∀ k, r ≠ row + k := fun k => by omega
    simp [plonkIsZeroWitness, setRow, h0, hk]
  · have e : plonkIsZeroWitness T a b row .d (row + 5) =
        1 - (cellVal T a - cellVal T b) * (cellVal T a - cellVal T b)⁻¹ := by
      simp [plonkIsZeroWitness, setRow]
    rw [e]
    split
    · next heq => rw [heq, PrimeField.sub_self, PrimeField.zero_mul, PrimeField.sub_zero]
    · next hne =>
      have hd : cellVal T a - cellVal T b ≠ 0 := fun h0 => hne (PrimeField.eq_of_sub_eq_zero h0)
      rw [PrimeField.mul_inv_cancel _ hd, PrimeField.sub_self]

end Core

/-! ## 3. Gadgets over `Fp p`: range checks and integer division -/

section Range

variable {p : Nat} [FactPrime p]

/-! ### `enforce_n_range` / `emit_decompose` (`range.rs:11-66, 246-314`) -/

/-- Iteration `i` of the loop at accumulator row `row`: `d = bit * 2^i + prev` (with `prev`
constrained to zero on the first iteration, wired to the previous running sum
`⟨d, row - 2⟩` afterwards), then `emit_bool_check(bit)` on row `row + 1`. -/
def rangeStep (p : Nat) [FactPrime p] (i row : Nat) : List (PlonkOp (Fp p)) :=
  [.arith row, .const ⟨.b, row⟩ (Fp.ofNat p (2 ^ i)),
   if i = 0 then .zero ⟨.c, row⟩ else .wire ⟨.d, row - 2⟩ ⟨.c, row⟩] ++
    emitBoolCheck ⟨.a, row⟩ (row + 1)

/-- The first `n` iterations: bit `i` lives in `⟨a, row + 2 * i⟩`. -/
def emitRangeBits (p : Nat) [FactPrime p] (row : Nat) : Nat → List (PlonkOp (Fp p))
  | 0 => []
  | n + 1 => emitRangeBits p row n ++ rangeStep p n (row + 2 * n)

/-- `enforce_n_range(cell, numBits)`: for `numBits = 0` the single copy constraint of
`enforce_cell_is_zero`; otherwise the running-sum rows followed by `add_copy(sum, cell)`. -/
def enforceNRange (p : Nat) [FactPrime p] (cell : CellRef) (numBits row : Nat) :
    List (PlonkOp (Fp p)) :=
  match numBits with
  | 0 => [.zero cell]
  | n + 1 => emitRangeBits p row (n + 1) ++ [.wire ⟨.d, row + 2 * n⟩ cell]

/-- `emit_decompose` emits exactly the constraints of `enforce_n_range` (including the
0-bit `enforce_cell_is_zero` branch) and additionally returns the bit cells. -/
def emitDecompose (p : Nat) [FactPrime p] (operand : CellRef) (numBits row : Nat) :
    List (PlonkOp (Fp p)) :=
  enforceNRange p operand numBits row

/-- The bit cells returned by `emit_decompose` (LSB first). -/
def decomposeBitCells (numBits row : Nat) : List CellRef :=
  (List.range numBits).map (fun i => ⟨.a, row + 2 * i⟩)

/-- The bit cells of a range check seen as an R1CS-style witness indexed by bit position,
so that the `natBitSum` lemmas of `Bits.lean` apply. -/
def rangeBitWitness (T : Table (Fp p)) (row : Nat) : Nat → Fp p :=
  fun i => T .a (row + 2 * i)

omit [FactPrime p] in
theorem natBitSum_append_singleton (w : Nat → Fp p) (l : List Nat) (b : Nat) :
    natBitSum w (l ++ [b]) = natBitSum w l + 2 ^ l.length * (w b).val := by
  induction l with
  | nil => simp [natBitSum]
  | cons a as ih =>
    simp only [List.cons_append, natBitSum, List.length_cons, ih, Nat.pow_succ]
    rw [Nat.mul_add, Nat.mul_comm (2 ^ as.length) 2, Nat.mul_assoc, Nat.add_assoc]

/-- The running-sum rows force every bit cell to be boolean and the last accumulator cell
to hold the (reduced) binary value of the bits. -/
theorem emitRangeBits_holds (T : Table (Fp p)) (row : Nat) (n : Nat)
    (h : OpsHold T (emitRangeBits p row n)) :
    (∀ i, i < n → IsBool (T .a (row + 2 * i))) ∧
    (∀ m, n = m + 1 → T .d (row + 2 * m) =
      Fp.ofNat p (natBitSum (rangeBitWitness T row) (List.range n))) := by
  induction n with
  | zero => exact ⟨fun i hi => absurd hi (Nat.not_lt_zero i), fun m hm => by omega⟩
  | succ n ih =>
    rw [emitRangeBits, opsHold_append] at h
    obtain ⟨hprev, hstep⟩ := h
    obtain ⟨hbools, hsum⟩ := ih hprev
    rw [rangeStep, opsHold_append] at hstep
    obtain ⟨hrow, hbc⟩ := hstep
    have hbit : IsBool (T .a (row + 2 * n)) :=
      ((plonkBoolCheck_sound_iff T ⟨.a, row + 2 * n⟩ (row + 2 * n + 1)).mp hbc).1
    rw [opsHold_cons, opsHold_cons, opsHold_cons] at hrow
    obtain ⟨hg, hb, hc, _⟩ := hrow
    have hg' : T .d (row + 2 * n) = T .a (row + 2 * n) * T .b (row + 2 * n) +
        T .c (row + 2 * n) := (plonkGate_iff _ _ _ _).mp hg
    have hb' : T .b (row + 2 * n) = Fp.ofNat p (2 ^ n) := hb
    have hcv : T .c (row + 2 * n) =
        Fp.ofNat p (natBitSum (rangeBitWitness T row) (List.range n)) := by
      cases n with
      | zero =>
        have hc' : T .c (row + 2 * 0) = 0 := hc
        rw [hc']
        exact Fp.ofNat_zero.symm
      | succ m =>
        have hc' : T .d (row + 2 * (m + 1) - 2) = T .c (row + 2 * (m + 1)) := hc
        have e : row + 2 * (m + 1) - 2 = row + 2 * m := by omega
        rw [← hc', e]
        exact hsum m rfl
    refine ⟨fun i hi => ?_, fun m hm => ?_⟩
    · rcases Nat.lt_succ_iff_lt_or_eq.mp hi with h' | h'
      · exact hbools i h'
      · rw [h']
        exact hbit
    · obtain rfl : m = n := by omega
      rw [List.range_succ, natBitSum_append_singleton, List.length_range, Fp.ofNat_add,
        Fp.ofNat_mul, ← hcv, Fp.ofNat_val, hg', hb']
      show _ = _ + _ * T .a (row + 2 * m)
      grind

/-- Core soundness of `enforce_n_range` for `numBits > 0`. -/
theorem enforceNRange_holds (T : Table (Fp p)) (cell : CellRef) (n row : Nat) (hn : 0 < n)
    (hp : 2 ^ n ≤ p) (h : OpsHold T (enforceNRange p cell n row)) :
    (cellVal T cell).val < 2 ^ n ∧
    ∀ i, i < n → IsBool (T .a (row + 2 * i)) ∧
      (T .a (row + 2 * i)).val = ((cellVal T cell).val / 2 ^ i) % 2 := by
  obtain ⟨m, rfl⟩ : ∃ m, n = m + 1 := ⟨n - 1, by omega⟩
  rw [enforceNRange, opsHold_append] at h
  obtain ⟨hbits, hcopy⟩ := h
  have hcopy' : T .d (row + 2 * m) = cellVal T cell := hcopy _ List.mem_cons_self
  obtain ⟨hbools, hsum⟩ := emitRangeBits_holds T row (m + 1) hbits
  have hb : ∀ b ∈ List.range (m + 1), IsBool (rangeBitWitness T row b) :=
    fun b hb => hbools b (List.mem_range.mp hb)
  have hlt := natBitSum_lt_two_pow (rangeBitWitness T row) (List.range (m + 1)) hb
  rw [List.length_range] at hlt
  have hval : (cellVal T cell).val =
      natBitSum (rangeBitWitness T row) (List.range (m + 1)) := by
    rw [← hcopy', hsum m rfl]
    exact Fp.val_ofNat_of_lt (Nat.lt_of_lt_of_le hlt hp)
  refine ⟨by rw [hval]; exact hlt, fun i hi => ⟨hbools i hi, ?_⟩⟩
  have ht := natBitSum_testBit (rangeBitWitness T row) (List.range (m + 1)) hb i
    (by rw [List.length_range]; exact hi)
  rw [List.getElem_range] at ht
  rw [hval]
  exact ht

/-- The range bound for every bit-width, including the 0-bit `enforce_cell_is_zero`
branch (`[0, 2^0) = {0}`). -/
theorem enforceNRange_val_lt (T : Table (Fp p)) (cell : CellRef) (n row : Nat)
    (hp : 2 ^ n ≤ p) (h : OpsHold T (enforceNRange p cell n row)) :
    (cellVal T cell).val < 2 ^ n := by
  cases n with
  | zero =>
    have h0 : cellVal T cell = 0 := h _ List.mem_cons_self
    rw [h0]
    exact Nat.one_pos
  | succ m => exact (enforceNRange_holds T cell (m + 1) row (Nat.succ_pos m) hp h).1

/-- `enforce_n_range` with `num_bits = 0`: the gadget is the single copy constraint
`cell == col_zero[cell.row]`, which forces the cell to zero. It is a pure constraint on the
*existing* cell: nothing here rewrites the witness (contrast with `SetConstant(0)`, see
`plonkish_zero_bit_clobber_vs_enforce_counterexample`). -/
theorem plonkEnforceNRange_zero_sound (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (cell : CellRef) (row : Nat) (hsat : PlonkSat circ T)
    (hem : circ.EmitsAll (enforceNRange p cell 0 row)) :
    T cell.col cell.row = 0 ∧
    (⟨cell, ⟨.zero, cell.row⟩⟩ : CopyConstraint) ∈ circ.copies ∧
    T cell.col cell.row = T .zero cell.row :=
  have hop : circ.Emits (.zero cell) := hem _ List.mem_cons_self
  ⟨plonkOp_sound hsat _ hop, hop.2, hsat.2.2.1 _ hop.2⟩

/-- Soundness of `enforce_n_range` for `num_bits > 0` with `2^num_bits ≤ p`: the checked
cell lies below `2^num_bits` and every bit cell is the corresponding binary digit of it. -/
theorem plonkEnforceNRange_sound (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (cell : CellRef) (n row : Nat) (hn : 0 < n) (hp : 2 ^ n ≤ p) (hsat : PlonkSat circ T)
    (hem : circ.EmitsAll (enforceNRange p cell n row)) :
    (cellVal T cell).val < 2 ^ n ∧
    ∀ i, i < n → IsBool (T .a (row + 2 * i)) ∧
      (T .a (row + 2 * i)).val = ((cellVal T cell).val / 2 ^ i) % 2 :=
  enforceNRange_holds T cell n row hn hp (plonkOps_sound hsat hem)

/-- No under-constrained bit cells: two satisfying tables that agree on the checked cell
agree on every bit cell. -/
theorem plonkEnforceNRange_bits_unique (circ : PlonkishCircuit (Fp p)) (T₁ T₂ : Table (Fp p))
    (cell : CellRef) (n row : Nat) (hn : 0 < n) (hp : 2 ^ n ≤ p)
    (h₁ : PlonkSat circ T₁) (h₂ : PlonkSat circ T₂)
    (hem : circ.EmitsAll (enforceNRange p cell n row))
    (hval : cellVal T₁ cell = cellVal T₂ cell) :
    ∀ i, i < n → T₁ .a (row + 2 * i) = T₂ .a (row + 2 * i) := by
  intro i hi
  apply Fp.ext
  rw [((plonkEnforceNRange_sound circ T₁ cell n row hn hp h₁ hem).2 i hi).2,
    ((plonkEnforceNRange_sound circ T₂ cell n row hn hp h₂ hem).2 i hi).2, hval]

/-- Soundness and bit uniqueness of `emit_decompose` for every bit-width: the operand lies
below `2^num_bits` and each returned bit cell is boolean and equal to the corresponding
binary digit (for `num_bits = 0` there are no bit cells and the operand is zero). -/
theorem plonkDecompose_sound_unique (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (operand : CellRef) (n row : Nat) (hp : 2 ^ n ≤ p) (hsat : PlonkSat circ T)
    (hem : circ.EmitsAll (emitDecompose p operand n row)) :
    (cellVal T operand).val < 2 ^ n ∧
    ∀ i, i < n → IsBool (T .a (row + 2 * i)) ∧
      (T .a (row + 2 * i)).val = ((cellVal T operand).val / 2 ^ i) % 2 := by
  have h := plonkOps_sound hsat hem
  refine ⟨enforceNRange_val_lt T operand n row hp h, fun i hi => ?_⟩
  exact (enforceNRange_holds T operand n row (by omega) hp h).2 i hi

/-! ### `emit_int_divmod` (`int_divmod.rs:10-156`) -/

/-- `q = ⟨a, row⟩`, `r = ⟨a, row + 1⟩` (bare witness cells); row `row + 2`:
`b * q + r = d` with `d` copy-constrained to `a`; range checks of `q` and `r`; row
`row + 4 + 4M`: `-(r + 1) = r * (-1) + (-1)`; row `row + 3 + 4M`: `diff = b * 1 - (r + 1)`;
range check of `diff`. -/
def emitIntDivMod (p : Nat) [FactPrime p] (aCell bCell : CellRef) (M row : Nat) :
    List (PlonkOp (Fp p)) :=
  [.arith (row + 2), .wire bCell ⟨.a, row + 2⟩, .wire ⟨.a, row⟩ ⟨.b, row + 2⟩,
   .wire ⟨.a, row + 1⟩ ⟨.c, row + 2⟩, .wire ⟨.d, row + 2⟩ aCell] ++
  enforceNRange p ⟨.a, row⟩ M (row + 3) ++
  enforceNRange p ⟨.a, row + 1⟩ M (row + 3 + 2 * M) ++
  [.arith (row + 3 + 4 * M), .wire bCell ⟨.a, row + 3 + 4 * M⟩,
   .const ⟨.b, row + 3 + 4 * M⟩ 1,
   .arith (row + 4 + 4 * M), .wire ⟨.a, row + 1⟩ ⟨.a, row + 4 + 4 * M⟩,
   .const ⟨.b, row + 4 + 4 * M⟩ (-1), .const ⟨.c, row + 4 + 4 * M⟩ (-1),
   .wire ⟨.d, row + 4 + 4 * M⟩ ⟨.c, row + 3 + 4 * M⟩] ++
  enforceNRange p ⟨.d, row + 3 + 4 * M⟩ M (row + 5 + 4 * M)

theorem emitIntDivMod_holds (T : Table (Fp p)) (aCell bCell : CellRef) (M row : Nat)
    (hp : 2 ^ (2 * M + 1) ≤ p) (h : OpsHold T (emitIntDivMod p aCell bCell M row)) :
    0 < (cellVal T bCell).val ∧
    (T .a (row + 1)).val < (cellVal T bCell).val ∧
    (cellVal T aCell).val = (cellVal T bCell).val * (T .a row).val + (T .a (row + 1)).val ∧
    (T .a row).val = (cellVal T aCell).val / (cellVal T bCell).val ∧
    (T .a (row + 1)).val = (cellVal T aCell).val % (cellVal T bCell).val := by
  have hp1 : 2 ^ (M + 1) ≤ p :=
    Nat.le_trans (Nat.pow_le_pow_right (by decide) (by omega)) hp
  have hpM : 2 ^ M ≤ p := two_pow_le_of_succ hp1
  have hpow : 2 ^ (M + 1) = 2 * 2 ^ M := Nat.pow_succ'
  have hsplit : 2 ^ (2 * M + 1) = 2 ^ (M + 1) * 2 ^ M := by
    rw [← Nat.pow_add]
    congr 1
    omega
  rw [emitIntDivMod, opsHold_append, opsHold_append, opsHold_append, opsHold_append] at h
  obtain ⟨⟨⟨⟨hmul, hq⟩, hr⟩, hgap⟩, hd⟩ := h
  have hqlt := enforceNRange_val_lt T _ M _ hpM hq
  have hrlt := enforceNRange_val_lt T _ M _ hpM hr
  have hdlt := enforceNRange_val_lt T _ M _ hpM hd
  simp only [opsHold_cons, opsHold_nil, PlonkOp.Holds, cellVal, and_true]
    at hmul hgap hqlt hrlt hdlt ⊢
  obtain ⟨g1, wb, wq, wr, wa⟩ := hmul
  obtain ⟨g2, wb2, b1, g3, wr3, bn, cn, wd⟩ := hgap
  have heq : T bCell.col bCell.row * T .a row + T .a (row + 1) = T aCell.col aCell.row := by
    grind
  have hgv : T .d (row + 3 + 4 * M) = T bCell.col bCell.row - T .a (row + 1) - 1 := by
    grind
  have hB : T bCell.col bCell.row =
      Fp.ofNat p ((T .d (row + 3 + 4 * M)).val + (T .a (row + 1)).val + 1) := by
    rw [Fp.ofNat_add, Fp.ofNat_add, Fp.ofNat_val, Fp.ofNat_val, Fp.ofNat_one]
    grind
  have hBv : (T bCell.col bCell.row).val =
      (T .d (row + 3 + 4 * M)).val + (T .a (row + 1)).val + 1 := by
    have h := congrArg Fp.val hB
    rwa [Fp.val_ofNat_of_lt (by omega)] at h
  have hrb : (T .a (row + 1)).val < (T bCell.col bCell.row).val := by omega
  have hbX : (T bCell.col bCell.row).val ≤ 2 ^ (M + 1) := by omega
  have hlt : (T bCell.col bCell.row).val * (T .a row).val + (T .a (row + 1)).val < p :=
    Nat.lt_of_lt_of_le (mul_add_lt_of_bounds hrb hqlt hbX) (hsplit ▸ hp)
  obtain ⟨hA, hqv, hrv⟩ := euclid_of_field_eq heq hrb hlt
  exact ⟨by omega, hrb, hA, hqv, hrv⟩

/-- Soundness and output uniqueness of `emit_int_divmod` under `2^(2M+1) ≤ p` (the
`max_bits ≤ cap` guard of the Rust code): the divisor is non-zero and the cells `q`, `r`
hold exactly the integer quotient and remainder of the canonical operands. No bound on
the operands has to be assumed: the three range checks bound `b` below `2^(M+1)`. -/
theorem plonkIntDivMod_sound_unique (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (aCell bCell : CellRef) (M row : Nat) (hp : 2 ^ (2 * M + 1) ≤ p) (hsat : PlonkSat circ T)
    (hem : circ.EmitsAll (emitIntDivMod p aCell bCell M row)) :
    (cellVal T bCell).val > 0 ∧
    (T .a row).val = (cellVal T aCell).val / (cellVal T bCell).val ∧
    (T .a (row + 1)).val = (cellVal T aCell).val % (cellVal T bCell).val :=
  have h := emitIntDivMod_holds T aCell bCell M row hp (plonkOps_sound hsat hem)
  ⟨h.1, h.2.2.2.1, h.2.2.2.2⟩

/-- No under-constrained outputs: two satisfying tables that agree on both operands have
the same quotient cell and the same remainder cell. -/
theorem plonkIntDivMod_outputs_unique (circ : PlonkishCircuit (Fp p)) (T₁ T₂ : Table (Fp p))
    (aCell bCell : CellRef) (M row : Nat) (hp : 2 ^ (2 * M + 1) ≤ p)
    (h₁ : PlonkSat circ T₁) (h₂ : PlonkSat circ T₂)
    (hem : circ.EmitsAll (emitIntDivMod p aCell bCell M row))
    (ha : cellVal T₁ aCell = cellVal T₂ aCell) (hb : cellVal T₁ bCell = cellVal T₂ bCell) :
    T₁ .a row = T₂ .a row ∧ T₁ .a (row + 1) = T₂ .a (row + 1) := by
  obtain ⟨_, hq₁, hr₁⟩ := plonkIntDivMod_sound_unique circ T₁ aCell bCell M row hp h₁ hem
  obtain ⟨_, hq₂, hr₂⟩ := plonkIntDivMod_sound_unique circ T₂ aCell bCell M row hp h₂ hem
  exact ⟨Fp.ext (by rw [hq₁, hq₂, ha, hb]), Fp.ext (by rw [hr₁, hr₂, ha, hb])⟩

end Range

/-! ## 4. Lookup tables: `finalize_lookup_tables` (`compiler/api.rs:108-138`) -/

section Lookup

variable {p : Nat} [FactPrime p]

/-- The fixed table column of a `bits`-bit range lookup after `finalize_lookup_tables`:
rows `0 ..< 2^bits` hold `0, 1, …, 2^bits - 1` (`ensure_range_table`) and the remaining
rows are padded with the *last* entry `2^bits - 1` (which is `0` only when `bits = 0`). -/
def RangeTableFinalized (p : Nat) [FactPrime p] (circ : PlonkishCircuit (Fp p))
    (bits : Nat) : Prop :=
  (∀ i, i < 2 ^ bits → circ.fixedVal (.rangeTable bits) i = Fp.ofNat p i) ∧
  (∀ r, 2 ^ bits ≤ r → r < circ.numRows →
    circ.fixedVal (.rangeTable bits) r = Fp.ofNat p (2 ^ bits - 1))

/-- Padding with the last entry adds no value to the table: its set of values over the
whole column is exactly `{0, …, 2^bits - 1}`. -/
theorem finalizedRangeTable_mem_iff (circ : PlonkishCircuit (Fp p)) (bits : Nat)
    (hfin : RangeTableFinalized p circ bits) (hfit : 2 ^ bits ≤ circ.numRows) (x : Fp p) :
    (∃ tr, tr < circ.numRows ∧ x = circ.fixedVal (.rangeTable bits) tr) ↔
      ∃ i, i < 2 ^ bits ∧ x = Fp.ofNat p i := by
  have hpos : 0 < 2 ^ bits := Nat.two_pow_pos bits
  constructor
  · rintro ⟨tr, htr, hx⟩
    by_cases h : tr < 2 ^ bits
    · exact ⟨tr, h, hx.trans (hfin.1 tr h)⟩
    · exact ⟨2 ^ bits - 1, by omega, hx.trans (hfin.2 tr (by omega) htr)⟩
  · rintro ⟨i, hi, hx⟩
    exact ⟨i, Nat.lt_of_lt_of_le hi hfit, hx.trans (hfin.1 i hi).symm⟩

/-- Non-zero table padding is sound: with the finalized (last-entry padded) table, every
active row of the `bits`-bit range lookup has `col_a` canonically below `2^bits`. -/
theorem finalizeLookupTable_sound (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (bits : Nat) (hsat : PlonkSat circ T) (hmem : bits ∈ circ.rangeLookups)
    (hfin : RangeTableFinalized p circ bits) (hfit : 2 ^ bits ≤ circ.numRows)
    (hp : 2 ^ bits ≤ p) (r : Nat) (hr : r < circ.numRows)
    (hact : T (.rangeSel bits) r ≠ 0) : (T .a r).val < 2 ^ bits := by
  obtain ⟨hfix, _, _, hlk⟩ := hsat
  obtain ⟨tr, htr, heq⟩ := hlk bits hmem r hr hact
  rw [hfix.1 (.rangeTable bits) rfl tr htr] at heq
  obtain ⟨i, hi, hx⟩ := (finalizedRangeTable_mem_iff circ bits hfin hfit _).mp ⟨tr, htr, heq⟩
  rw [hx, Fp.val_ofNat_of_lt (by omega)]
  exact hi

/-- A 4-row circuit with one lookup whose valid entries are `{1, 2}` (rows `0`, `1` of the
table column), padded with `pad` on rows `2`, `3`; the lookup is active on row `0`. -/
def paddedLookupCircuit (pad : Fp 5) : PlonkishCircuit (Fp 5) where
  numRows := 4
  fixedVal := fun col r =>
    if col = .rangeSel 1 then (if r = 0 then 1 else 0)
    else if col = .rangeTable 1 then
      (if r = 0 then 1 else if r = 1 then Fp.ofNat 5 2 else pad)
    else 0
  copies := []
  rangeLookups := [1]

/-- The table an attacker submits: the circuit's fixed columns and all-zero advice, in
particular `col_a[0] = 0` on the active lookup row. -/
def paddedLookupForgery (pad : Fp 5) : Table (Fp 5) :=
  fun col r => if col.isFixed = true then (paddedLookupCircuit pad).fixedVal col r else 0

/-- The 0-padded table vulnerability (the pre-B4 behaviour): the valid entries `{1, 2}` do
not contain `0`, yet with zero padding the forged table with `col_a = 0` on the active row
satisfies the whole system — the attacker "proves" `0 ∈ {1, 2}`. Padding with the last
valid entry (`2`) rejects every table with `col_a[0] = 0`. -/
theorem lookup_zero_padding_unsound_counterexample :
    (∀ i, i < 2 → (paddedLookupCircuit 0).fixedVal (.rangeTable 1) i ≠ 0) ∧
    paddedLookupForgery 0 (.rangeSel 1) 0 ≠ 0 ∧
    paddedLookupForgery 0 .a 0 = 0 ∧
    PlonkSat (paddedLookupCircuit 0) (paddedLookupForgery 0) ∧
    (∀ T : Table (Fp 5), T .a 0 = 0 → ¬ PlonkSat (paddedLookupCircuit (Fp.ofNat 5 2)) T) := by
  refine ⟨by decide, by decide, rfl, ⟨⟨?_, ?_⟩, ?_, ?_, ?_⟩, ?_⟩
  · intro col hcol r _
    simp [paddedLookupForgery, hcol]
  · intro r _
    rfl
  · intro r _
    have h : paddedLookupForgery 0 .sArith r = 0 := rfl
    rw [h, PrimeField.zero_mul]
  · intro cp hcp
    cases hcp
  · intro bits hb r _ _
    obtain rfl : bits = 1 := by simpa [paddedLookupCircuit] using hb
    exact ⟨2, by decide, rfl⟩
  · intro T ha hsat
    obtain ⟨hfix, _, _, hlk⟩ := hsat
    have hsel : T (.rangeSel 1) 0 ≠ 0 := by
      rw [hfix.1 (.rangeSel 1) rfl 0 (by decide)]
      decide
    obtain ⟨tr, htr, heq⟩ := hlk 1 (by simp [paddedLookupCircuit]) 0 (by decide) hsel
    rw [ha, hfix.1 (.rangeTable 1) rfl tr htr] at heq
    have hall : ∀ tr, tr < 4 →
        (0 : Fp 5) ≠ (paddedLookupCircuit (Fp.ofNat 5 2)).fixedVal (.rangeTable 1) tr := by
      decide
    exact hall tr htr heq

end Lookup

/-! ## 5. The Halo2 translation (`proving/src/halo2_proof.rs`) -/

/-- A copy constraint as Halo2 sees it. -/
inductive Halo2Copy
  /-- `region.constrain_equal(l, r)` between two region cells. -/
  | equal (l r : CellRef)
  /-- `layouter.constrain_instance(cell, col_instance, row)`. -/
  | instanceCell (cell : CellRef) (row : Nat)
  /-- Two instance rows equated through a fresh bridge advice cell. -/
  | bridge (i j : Nat)
  deriving DecidableEq

/-- What the verifying key commits to: selector, fixed columns, lookup tables and the
permutation / instance bindings. -/
structure Halo2Circuit (F : Type) where
  numRows : Nat
  sArith : Nat → Bool
  constant : Nat → F
  rangeBits : List Nat
  rangeSel : Nat → Nat → F
  rangeTable : Nat → Nat → F
  permutation : List Halo2Copy

/-- Columns whose cells `resolve_cell` maps to an assigned region cell (advice,
`col_constant`, `col_zero`). -/
def PlonkCol.isRegion : PlonkCol → Bool
  | .a | .b | .c | .d | .constant | .zero => true
  | _ => false

/-- The branch taken by `synthesize` for one copy constraint (`halo2_proof.rs:254-316`). -/
def halo2CopyOf (cp : CopyConstraint) : Halo2Copy :=
  if cp.left.col = .instance then
    if cp.right.col = .instance then .bridge cp.left.row cp.right.row
    else .instanceCell cp.right cp.left.row
  else if cp.right.col = .instance then .instanceCell cp.left cp.right.row
  else .equal cp.left cp.right

section Halo2

variable {F : Type} [PrimeField F]

/-- The value of a region cell: advice cells come from the prover's witness, `col_constant`
and `col_zero` from the fixed assignment (`Value::known(const_fr)`, `Fr::zero()`). -/
def Halo2Circuit.cell (h : Halo2Circuit F) (W : Table F) (c : CellRef) : F :=
  match c.col with
  | .constant => h.constant c.row
  | .zero => 0
  | col => W col c.row

/-- Satisfaction of one Halo2 copy / instance binding. Instance rows beyond the supplied
public inputs are zero. -/
def Halo2Copy.Holds (h : Halo2Circuit F) (W : Table F) (inst : List F) : Halo2Copy → Prop
  | .equal l r => h.cell W l = h.cell W r
  | .instanceCell c i => h.cell W c = inst.getD i 0
  | .bridge i j => ∃ v : F, v = inst.getD i 0 ∧ v = inst.getD j 0

instance Halo2Copy.decHolds (h : Halo2Circuit F) (W : Table F) (inst : List F) :
    (c : Halo2Copy) → Decidable (c.Holds h W inst)
  | .equal l r => inferInstanceAs (Decidable (h.cell W l = h.cell W r))
  | .instanceCell c i => inferInstanceAs (Decidable (h.cell W c = inst.getD i 0))
  | .bridge i j =>
    decidable_of_iff (inst.getD i 0 = inst.getD j 0)
      ⟨fun e => ⟨_, rfl, e⟩, fun ⟨_, h1, h2⟩ => h1.symm.trans h2⟩

/-- The relation proved by a Halo2 proof against the verifying key of `h`, for advice
columns `W` and public inputs `inst`: the arithmetic gate on enabled rows, the permutation
argument with the instance bindings, and the `lookup_any` arguments
`sel * col_a ∈ table` on every row. -/
@[reducible] def Halo2Sat (h : Halo2Circuit F) (W : Table F) (inst : List F) : Prop :=
  (∀ r, r < h.numRows → h.sArith r = true → W .a r * W .b r + W .c r - W .d r = 0) ∧
  (∀ c ∈ h.permutation, c.Holds h W inst) ∧
  (∀ bits ∈ h.rangeBits, ∀ r, r < h.numRows →
    ∃ tr, tr < h.numRows ∧ h.rangeSel bits r * W .a r = h.rangeTable bits tr)

/-- The table's instance column is the public-input vector. -/
def InstanceMatches (T : Table F) (pubInputs : List F) : Prop :=
  ∀ i (h : i < pubInputs.length), T .instance i = pubInputs[i]

/-- `resolve_cell` succeeds on the cell, or it is a public-input row. -/
def CellResolvable (circ : PlonkishCircuit F) (numPub : Nat) (c : CellRef) : Prop :=
  (c.col = .instance ∧ c.row < numPub) ∨ (c.col.isRegion = true ∧ c.row < circ.numRows)

/-- The pre-fix keygen: `without_witnesses` synthesized an empty circuit, so the verifying
key committed to no selector, no copy constraint, no instance binding and no lookup. -/
def halo2EmptyKeygen (F : Type) [PrimeField F] (numRows : Nat) : Halo2Circuit F where
  numRows := numRows
  sArith := fun _ => false
  constant := fun _ => 0
  rangeBits := []
  rangeSel := fun _ _ => 0
  rangeTable := fun _ _ => 0
  permutation := []

/-- The empty verifying key accepts every witness and every public-input vector. -/
theorem halo2EmptyKeygen_accepts_all (numRows : Nat) (W : Table F) (inst : List F) :
    Halo2Sat (halo2EmptyKeygen F numRows) W inst := by
  refine ⟨fun r _ h => ?_, fun c hc => ?_, fun bits hb => ?_⟩
  · exact Bool.noConfusion h
  · cases hc
  · cases hb

theorem instance_cellVal {T : Table F} {pubInputs : List F} (hinst : InstanceMatches T pubInputs)
    (c : CellRef) (hc : c.col = .instance) (hr : c.row < pubInputs.length) :
    cellVal T c = pubInputs.getD c.row 0 := by
  unfold cellVal
  rw [hc, hinst c.row hr]
  simp [hr]

end Halo2

section Halo2Fp

variable {p : Nat} [FactPrime p]

/-- `AchronymePlonkishCircuit::synthesize` (with `configure_impl`). The structure the
verifying key commits to does not depend on `with_witness`: fixed columns, the selector,
the lookup tables (regenerated as `0 … 2^bits - 1`, zero elsewhere) and *all* copy /
instance constraints are laid out identically for keygen (`without_witnesses`) and for
proving; only the advice values differ, and they are not part of this structure. -/
def halo2Synthesize (p : Nat) [FactPrime p] (_withWitness : Bool)
    (circ : PlonkishCircuit (Fp p)) : Halo2Circuit (Fp p) where
  numRows := circ.numRows
  sArith := fun r => decide (circ.fixedVal .sArith r ≠ 0)
  constant := circ.fixedVal .constant
  rangeBits := circ.rangeLookups
  rangeSel := fun bits => circ.fixedVal (.rangeSel bits)
  rangeTable := fun bits r => if r < 2 ^ bits then Fp.ofNat p r else 0
  permutation := circ.copies.map halo2CopyOf

/-- Keygen soundness: the verifying key is derived from exactly the circuit the prover
synthesizes. -/
theorem halo2Keygen_eq_prover (circ : PlonkishCircuit (Fp p)) :
    halo2Synthesize p false circ = halo2Synthesize p true circ := rfl

/-- The conditions under which `synthesize` returns `Ok` and the range lookups have the
shape produced by the compiler: every copy endpoint resolves (or is a public-input row),
every range table fits in the circuit and is finalized, and range selectors are `0 / 1`. -/
structure Halo2Synthesizable (p : Nat) [FactPrime p] (circ : PlonkishCircuit (Fp p))
    (numPub : Nat) : Prop where
  copies_resolve : ∀ cp ∈ circ.copies,
    CellResolvable circ numPub cp.left ∧ CellResolvable circ numPub cp.right
  tables_fit : ∀ bits ∈ circ.rangeLookups, 2 ^ bits ≤ circ.numRows
  tables_final : ∀ bits ∈ circ.rangeLookups, RangeTableFinalized p circ bits
  sel_bool : ∀ bits ∈ circ.rangeLookups, ∀ r, r < circ.numRows →
    circ.fixedVal (.rangeSel bits) r = 0 ∨ circ.fixedVal (.rangeSel bits) r = 1

/-- A resolvable region cell has the same value in Halo2 as in the Plonkish table. -/
theorem halo2Cell_eq (w : Bool) (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (hfix : FixedCompatible circ T) (c : CellRef) (hreg : c.col.isRegion = true)
    (hr : c.row < circ.numRows) : (halo2Synthesize p w circ).cell T c = cellVal T c := by
  obtain ⟨col, row⟩ := c
  cases col <;>
    first
    | rfl
    | exact absurd hreg (by decide)
    | exact (hfix.1 .constant rfl row hr).symm
    | exact ((hfix.1 .zero rfl row hr).trans (hfix.2 row hr)).symm

/-- Halo2's regenerated (zero-padded) range table has the value set `{0, …, 2^bits - 1}`:
zero padding is harmless *here* because `0` is a valid entry of every range table. -/
theorem halo2RangeTable_mem_iff (n bits : Nat) (hfit : 2 ^ bits ≤ n) (x : Fp p) :
    (∃ tr, tr < n ∧ x = if tr < 2 ^ bits then Fp.ofNat p tr else 0) ↔
      ∃ i, i < 2 ^ bits ∧ x = Fp.ofNat p i := by
  have hpos : 0 < 2 ^ bits := Nat.two_pow_pos bits
  constructor
  · rintro ⟨tr, htr, hx⟩
    by_cases h : tr < 2 ^ bits
    · exact ⟨tr, h, by simpa [h] using hx⟩
    · exact ⟨0, hpos, by simpa [h, Fp.ofNat_zero] using hx⟩
  · rintro ⟨i, hi, hx⟩
    exact ⟨i, Nat.lt_of_lt_of_le hi hfit, by simpa [hi] using hx⟩

/-- One copy constraint: the Halo2 branch chosen by `synthesize` holds iff the Plonkish
copy constraint does. -/
theorem halo2Copy_holds_iff (w : Bool) (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (pubInputs : List (Fp p)) (hfix : FixedCompatible circ T)
    (hinst : InstanceMatches T pubInputs) (cp : CopyConstraint)
    (hl : CellResolvable circ pubInputs.length cp.left)
    (hr : CellResolvable circ pubInputs.length cp.right) :
    (halo2CopyOf cp).Holds (halo2Synthesize p w circ) T pubInputs ↔
      cellVal T cp.left = cellVal T cp.right := by
  have hni : ∀ c : CellRef, c.col = .instance → ¬ (c.col.isRegion = true) := by
    intro c hc h
    rw [hc] at h
    exact absurd h (by decide)
  unfold halo2CopyOf
  by_cases hL : cp.left.col = .instance <;> by_cases hR : cp.right.col = .instance
  · have hl' := (hl.resolve_right (fun h => hni _ hL h.1)).2
    have hr' := (hr.resolve_right (fun h => hni _ hR h.1)).2
    simp only [hL, hR, ↓reduceIte]
    show (∃ v : Fp p, v = pubInputs.getD cp.left.row 0 ∧ v = pubInputs.getD cp.right.row 0) ↔ _
    rw [instance_cellVal hinst _ hL hl', instance_cellVal hinst _ hR hr']
    exact ⟨fun ⟨_, h1, h2⟩ => h1.symm.trans h2, fun h => ⟨_, rfl, h⟩⟩
  · have hl' := (hl.resolve_right (fun h => hni _ hL h.1)).2
    have hr' := hr.resolve_left (fun h => hR h.1)
    simp only [hL, hR, ↓reduceIte]
    show (halo2Synthesize p w circ).cell T cp.right = pubInputs.getD cp.left.row 0 ↔ _
    rw [halo2Cell_eq w circ T hfix _ hr'.1 hr'.2, instance_cellVal hinst _ hL hl']
    exact eq_comm
  · have hl' := hl.resolve_left (fun h => hL h.1)
    have hr' := (hr.resolve_right (fun h => hni _ hR h.1)).2
    simp only [hL, hR, ↓reduceIte]
    show (halo2Synthesize p w circ).cell T cp.left = pubInputs.getD cp.right.row 0 ↔ _
    rw [halo2Cell_eq w circ T hfix _ hl'.1 hl'.2, instance_cellVal hinst _ hR hr']
  · have hl' := hl.resolve_left (fun h => hL h.1)
    have hr' := hr.resolve_left (fun h => hR h.1)
    simp only [hL, hR, ↓reduceIte]
    show (halo2Synthesize p w circ).cell T cp.left = (halo2Synthesize p w circ).cell T cp.right ↔ _
    rw [halo2Cell_eq w circ T hfix _ hl'.1 hl'.2, halo2Cell_eq w circ T hfix _ hr'.1 hr'.2]

/-- One lookup row: Halo2's `sel * col_a ∈ table` (regenerated table) holds iff the
compiler's selector-gated lookup into the finalized table does. -/
theorem halo2Lookup_iff (circ : PlonkishCircuit (Fp p)) (numPub : Nat)
    (hsyn : Halo2Synthesizable p circ numPub) (T : Table (Fp p))
    (hfix : FixedCompatible circ T) (bits : Nat) (hb : bits ∈ circ.rangeLookups) (r : Nat)
    (hr : r < circ.numRows) :
    (∃ tr, tr < circ.numRows ∧ circ.fixedVal (.rangeSel bits) r * T .a r =
        if tr < 2 ^ bits then Fp.ofNat p tr else 0) ↔
      (T (.rangeSel bits) r ≠ 0 →
        ∃ tr, tr < circ.numRows ∧ T .a r = T (.rangeTable bits) tr) := by
  have hfit := hsyn.tables_fit bits hb
  have hfin := hsyn.tables_final bits hb
  have hT : ∀ tr, tr < circ.numRows →
      T (.rangeTable bits) tr = circ.fixedVal (.rangeTable bits) tr :=
    hfix.1 (.rangeTable bits) rfl
  rw [hfix.1 (.rangeSel bits) rfl r hr]
  rcases hsyn.sel_bool bits hb r hr with h0 | h1
  · rw [h0, PrimeField.zero_mul]
    exact ⟨fun _ hne => absurd rfl hne, fun _ =>
      (halo2RangeTable_mem_iff circ.numRows bits hfit 0).mpr
        ⟨0, Nat.two_pow_pos bits, Fp.ofNat_zero.symm⟩⟩
  · rw [h1, PrimeField.one_mul]
    constructor
    · intro h _
      obtain ⟨tr, htr, hx⟩ := (finalizedRangeTable_mem_iff circ bits hfin hfit _).mpr
        ((halo2RangeTable_mem_iff circ.numRows bits hfit _).mp h)
      exact ⟨tr, htr, hx.trans (hT tr htr).symm⟩
    · intro h
      obtain ⟨tr, htr, hx⟩ := h PrimeField.one_ne_zero
      exact (halo2RangeTable_mem_iff circ.numRows bits hfit _).mpr
        ((finalizedRangeTable_mem_iff circ bits hfin hfit _).mp
          ⟨tr, htr, hx.trans (hT tr htr)⟩)

/-- Soundness and completeness of the Halo2 translation. Let `T` be a full table whose
fixed columns are the committed ones and whose instance column is the public-input vector.
Then the advice columns of `T` together with `pubInputs` satisfy the compiled Halo2
circuit (the one the verifying key is generated from, see `halo2Keygen_eq_prover`) iff
`T` satisfies the Plonkish system `PlonkSat circ T` and matches the public instances. -/
theorem halo2Translation_sound_complete (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (pubInputs : List (Fp p)) (hsyn : Halo2Synthesizable p circ pubInputs.length) :
    (Halo2Sat (halo2Synthesize p true circ) T pubInputs ∧ FixedCompatible circ T ∧
        InstanceMatches T pubInputs) ↔
      (PlonkSat circ T ∧ ∀ i (h : i < pubInputs.length), T .instance i = pubInputs[i]) := by
  constructor
  · rintro ⟨⟨hg, hperm, hlk⟩, hfix, hinst⟩
    refine ⟨⟨hfix, ?_, ?_, ?_⟩, hinst⟩
    · intro r hr
      by_cases hs : circ.fixedVal .sArith r = 0
      · rw [hfix.1 .sArith rfl r hr, hs, PrimeField.zero_mul]
      · rw [hg r hr (decide_eq_true hs), PrimeField.mul_zero]
    · intro cp hcp
      obtain ⟨hl, hr⟩ := hsyn.copies_resolve cp hcp
      exact (halo2Copy_holds_iff true circ T pubInputs hfix hinst cp hl hr).mp
        (hperm _ (List.mem_map.mpr ⟨cp, hcp, rfl⟩))
    · intro bits hb r hr
      exact (halo2Lookup_iff circ pubInputs.length hsyn T hfix bits hb r hr).mp
        (hlk bits hb r hr)
  · rintro ⟨⟨hfix, hg, hcp, hlk⟩, hinst⟩
    refine ⟨⟨?_, ?_, ?_⟩, hfix, hinst⟩
    · intro r hr hs
      have hne : circ.fixedVal .sArith r ≠ 0 := of_decide_eq_true hs
      have h := hg r hr
      rw [hfix.1 .sArith rfl r hr] at h
      exact (PrimeField.mul_eq_zero_iff.mp h).resolve_left hne
    · intro c hc
      obtain ⟨cp, hcp', rfl⟩ := List.mem_map.mp hc
      obtain ⟨hl, hr⟩ := hsyn.copies_resolve cp hcp'
      exact (halo2Copy_holds_iff true circ T pubInputs hfix hinst cp hl hr).mpr (hcp cp hcp')
    · intro bits hb r hr
      exact (halo2Lookup_iff circ pubInputs.length hsyn T hfix bits hb r hr).mpr
        (hlk bits hb r hr)

end Halo2Fp

/-! ## 6. Mechanized counterexamples for the Round 2 Batch 1 Halo2 / Plonkish bugs -/

section Counterexamples

/-! ### Bug 1: keygen over an empty circuit -/

/-- `public x; assert x == 1`: the instance cell is wired to `a[0]`, which is
copy-constrained to the constant `1`. -/
def pinnedPublicCircuit : PlonkishCircuit (Fp 5) where
  numRows := 1
  fixedVal := fun col _ => if col = .constant then 1 else 0
  copies := [⟨⟨.instance, 0⟩, ⟨.a, 0⟩⟩, ⟨⟨.a, 0⟩, ⟨.constant, 0⟩⟩]
  rangeLookups := []

/-- If keygen synthesizes an empty circuit, the verifying key accepts *any* forged witness
with *any* forged public input — here the public input `2` for a circuit that pins its
public input to `1`: the real system is unsatisfiable for it and the faithful keygen
(`halo2Synthesize`, identical for `with_witness = false`) rejects every witness. -/
theorem halo2_empty_keygen_forgeable_counterexample :
    (¬ ∃ T : Table (Fp 5),
      PlonkSat pinnedPublicCircuit T ∧ InstanceMatches T [Fp.ofNat 5 2]) ∧
    (∀ W : Table (Fp 5),
      ¬ Halo2Sat (halo2Synthesize 5 false pinnedPublicCircuit) W [Fp.ofNat 5 2]) ∧
    (∀ (W : Table (Fp 5)) (forgedPub : List (Fp 5)),
      Halo2Sat (halo2EmptyKeygen (Fp 5) pinnedPublicCircuit.numRows) W forgedPub) := by
  refine ⟨?_, ?_, fun W forgedPub => halo2EmptyKeygen_accepts_all _ W forgedPub⟩
  · rintro ⟨T, hsat, hinst⟩
    have h1 : T .instance 0 = T .a 0 := hsat.2.2.1 ⟨⟨.instance, 0⟩, ⟨.a, 0⟩⟩ (by decide)
    have h2 : T .a 0 = T .constant 0 := hsat.2.2.1 ⟨⟨.a, 0⟩, ⟨.constant, 0⟩⟩ (by decide)
    have h3 : T .constant 0 = 1 := hsat.1.1 .constant rfl 0 (by decide)
    have h4 : T .instance 0 = Fp.ofNat 5 2 := hinst 0 (by decide)
    have h5 : Fp.ofNat 5 2 = (1 : Fp 5) := by rw [← h4, h1, h2, h3]
    exact absurd h5 (by decide)
  · rintro W ⟨_, hperm, _⟩
    have h1 : W .a 0 = Fp.ofNat 5 2 := hperm (.instanceCell ⟨.a, 0⟩ 0) (by decide)
    have h2 : W .a 0 = 1 := hperm (.equal ⟨.a, 0⟩ ⟨.constant, 0⟩) (by decide)
    have h3 : Fp.ofNat 5 2 = (1 : Fp 5) := by rw [← h1, h2]
    exact absurd h3 (by decide)

/-! ### Bug 2: copy constraints on `col_instance` / `col_zero` silently dropped -/

/-- The columns the old `resolve_cell` knew about: advice and `col_constant` only. -/
def PlonkCol.isOldResolvable : PlonkCol → Bool
  | .a | .b | .c | .d | .constant => true
  | _ => false

/-- The old `synthesize` loop: `if let (Some(l), Some(r)) = (resolve(left), resolve(right))`
— a copy constraint with an unresolvable endpoint (`col_instance`, `col_zero`) is skipped
without error. -/
def halo2CopyOfDropping (cp : CopyConstraint) : Option Halo2Copy :=
  if cp.left.col.isOldResolvable = true ∧ cp.right.col.isOldResolvable = true then
    some (.equal cp.left cp.right)
  else none

/-- The Halo2 circuit produced by the old, dropping `synthesize`. -/
def halo2SynthesizeDropping (p : Nat) [FactPrime p] (circ : PlonkishCircuit (Fp p)) :
    Halo2Circuit (Fp p) :=
  { halo2Synthesize p true circ with
    permutation := circ.copies.filterMap halo2CopyOfDropping }

/-- `public x; witness w; x == w`: a single copy `instance[0] == a[0]`. -/
def publicWireCircuit : PlonkishCircuit (Fp 5) where
  numRows := 1
  fixedVal := fun _ _ => 0
  copies := [⟨⟨.instance, 0⟩, ⟨.a, 0⟩⟩]
  rangeLookups := []

/-- A witness with `a[0] = 1`. -/
def witnessOneTable : Table (Fp 5) := fun col _ => if col = .a then 1 else 0

/-- A witness cell `x = a[0]` (row `0`) followed by `emit_bool_check(x)` on row `1`. -/
def boolCheckCircuit : PlonkishCircuit (Fp 5) where
  numRows := 2
  fixedVal := fun col r => if col = .sArith ∧ r = 1 then 1 else 0
  copies := [⟨⟨.a, 0⟩, ⟨.a, 1⟩⟩, ⟨⟨.a, 0⟩, ⟨.b, 1⟩⟩, ⟨⟨.a, 0⟩, ⟨.d, 1⟩⟩, ⟨⟨.c, 1⟩, ⟨.zero, 1⟩⟩]
  rangeLookups := []

/-- The forged witness: `x = 2` and `col_c[1] = x - x² = 3 ≠ 0`. -/
def forgedBoolTable : Table (Fp 5) := fun col r =>
  match col, r with
  | .a, _ => Fp.ofNat 5 2
  | .b, 1 => Fp.ofNat 5 2
  | .c, 1 => Fp.ofNat 5 3
  | .d, 1 => Fp.ofNat 5 2
  | _, _ => 0

/-- If copy constraints touching `col_instance` or `col_zero` are dropped during synthesis:

* dropping the `col_instance` copy lets the witness `1` be proven against the forged public
  input `2` (the faithful translation rejects it);
* dropping the `col_zero` copy of `emit_bool_check` lets the non-boolean `x = 2` through the
  gate `x * x + c - x = 0` with `c = x - x² ≠ 0` (the faithful translation rejects it, and
  every table satisfying the Plonkish system has `x ∈ {0, 1}`). -/
theorem halo2_dropped_instance_or_zero_copy_forgeable_counterexample :
    (witnessOneTable .a 0 ≠ Fp.ofNat 5 2 ∧
      Halo2Sat (halo2SynthesizeDropping 5 publicWireCircuit) witnessOneTable [Fp.ofNat 5 2] ∧
      ¬ Halo2Sat (halo2Synthesize 5 true publicWireCircuit) witnessOneTable [Fp.ofNat 5 2]) ∧
    (boolCheckCircuit.EmitsAll (emitBoolCheck ⟨.a, 0⟩ 1) ∧
      forgedBoolTable .a 0 = Fp.ofNat 5 2 ∧
      ¬ (forgedBoolTable .a 0 = 0 ∨ forgedBoolTable .a 0 = 1) ∧
      forgedBoolTable .c 1 =
        forgedBoolTable .a 0 - forgedBoolTable .a 0 * forgedBoolTable .a 0 ∧
      forgedBoolTable .c 1 ≠ 0 ∧
      Halo2Sat (halo2SynthesizeDropping 5 boolCheckCircuit) forgedBoolTable [] ∧
      ¬ Halo2Sat (halo2Synthesize 5 true boolCheckCircuit) forgedBoolTable [] ∧
      ∀ T : Table (Fp 5), PlonkSat boolCheckCircuit T → (T .a 0 = 0 ∨ T .a 0 = 1)) := by
  have hem : boolCheckCircuit.EmitsAll (emitBoolCheck ⟨.a, 0⟩ 1) := by decide
  refine ⟨by decide, hem, by decide, by decide, by decide, by decide, by decide, by decide,
    fun T hsat => plonkBoolCheck_sound boolCheckCircuit T ⟨.a, 0⟩ 1 hsat hem⟩

/-! ### Bug 3: `SetConstant(0)` clobbering vs `enforce_cell_is_zero` -/

variable {p : Nat} [FactPrime p]

/-- The old 0-bit path went through `constrain_zero`, whose `SetConstant(0)` witness op
overwrites the operand before the check: whatever the cell held, the constraint passes. -/
theorem setConstantZero_clobbers (T : Table (Fp p)) (cell : CellRef) (row : Nat) :
    OpsHold (setCell T cell 0) (enforceNRange p cell 0 row) := by
  intro op hop
  rw [List.eq_of_mem_singleton hop]
  exact cellVal_setCell_self T cell 0

/-- `enforce_cell_is_zero` leaves the witness alone: a non-zero cell violates the
`col_zero` copy constraint, so no circuit containing it is satisfied. -/
theorem enforceCellIsZero_rejects (circ : PlonkishCircuit (Fp p)) (T : Table (Fp p))
    (cell : CellRef) (row : Nat) (hem : circ.EmitsAll (enforceNRange p cell 0 row))
    (hne : cellVal T cell ≠ 0) : ¬ PlonkSat circ T :=
  fun hsat => hne (plonkOps_sound hsat hem _ List.mem_cons_self)

/-- A witness with `x = 5` under a 0-bit range check (`x ∈ [0, 2^0) = {0}`):
`SetConstant(0)` overwrites `x` with `0` and the check passes on the clobbered table,
whereas `enforce_cell_is_zero` preserves `T x = 5` and the `col_zero` copy constraint
rejects it (`5 ≠ 0`) in every circuit containing the gadget. -/
theorem plonkish_zero_bit_clobber_vs_enforce_counterexample :
    ∃ (T : Table (Fp 13)) (x : CellRef),
      cellVal T x = Fp.ofNat 13 5 ∧
      cellVal (setCell T x 0) x = 0 ∧
      OpsHold (setCell T x 0) (enforceNRange 13 x 0 1) ∧
      ¬ OpsHold T (enforceNRange 13 x 0 1) ∧
      ∀ circ : PlonkishCircuit (Fp 13),
        circ.EmitsAll (enforceNRange 13 x 0 1) → ¬ PlonkSat circ T := by
  have hne : Fp.ofNat 13 5 ≠ (0 : Fp 13) := by decide
  refine ⟨fun _ _ => Fp.ofNat 13 5, ⟨.a, 0⟩, rfl, cellVal_setCell_self _ _ _,
    setConstantZero_clobbers _ _ _, fun h => hne (h _ List.mem_cons_self),
    fun circ hem => enforceCellIsZero_rejects circ _ _ 1 hem hne⟩

end Counterexamples

end Achronyme.Gadgets
