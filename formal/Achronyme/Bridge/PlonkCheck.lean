import Achronyme.Gadgets.Plonkish
import Std.Data.HashMap
import Std.Data.HashSet

/-!
  `plonk-check` — certified translation validation of a real `PlonkishSystem` and of the real
  Halo2 synthesis trace of `proving/src/halo2_proof.rs` (`trace_halo2_circuit`) against the
  Plonkish model of `Achronyme/Gadgets/Plonkish.lean`.

  * §1 raw wire data, RPN expressions and a multivariate polynomial normalizer mod `p`
    (`rawNormMultiPoly`, proved evaluation-preserving in `evalRawMultiPoly_norm`);
  * §2 the executable checker `fastCheckPlonkCase` (dimensions, gates, lookups, copies,
    Halo2 alignment, `constrain_instance` coverage);
  * §3 the semantic reading of a raw case (`toFpPlonkCirc`, `toFpPlonkTable`,
    `toFpPubInputs`) and the certificates `fastCheckPlonkCase_*`.
-/

namespace Achronyme.Bridge

open Achronyme.Field Achronyme.Gadgets

/-! ## 1. Raw data, RPN expressions and the polynomial normalizer -/

/-- The kind of a column on the wire. -/
inductive RawColKind
  | fixed | advice | «instance»
  deriving DecidableEq, Repr, Inhabited

/-- A cell on the wire. -/
structure RawCellRef where
  kind : RawColKind
  col : Nat
  row : Nat
  deriving DecidableEq, Repr, Inhabited

/-- One RPN token of a gate / lookup expression. -/
inductive RawExprTok
  | const (n : Nat)
  | var (kind : RawColKind) (col : Nat) (rot : Int)
  | sel (idx : Nat)
  | neg | add | mul
  deriving DecidableEq, Repr, Inhabited

/-- Expression AST (`constraints::plonkish::Expression` / Halo2 `Expression`). -/
inductive RawExpr
  | const (n : Nat)
  | var (kind : RawColKind) (col : Nat) (rot : Int)
  | sel (idx : Nat)
  | neg (e : RawExpr)
  | add (a b : RawExpr)
  | mul (a b : RawExpr)
  deriving DecidableEq, Repr, Inhabited

/-- One step of the RPN stack machine (`none` = malformed). -/
def rpnStep (st : Option (List RawExpr)) (t : RawExprTok) : Option (List RawExpr) :=
  match st with
  | none => none
  | some s =>
    match t, s with
    | .const n, s => some (.const n :: s)
    | .var k c r, s => some (.var k c r :: s)
    | .sel i, s => some (.sel i :: s)
    | .neg, e :: s => some (.neg e :: s)
    | .add, b :: a :: s => some (.add a b :: s)
    | .mul, b :: a :: s => some (.mul a b :: s)
    | _, _ => none

/-- Parse an RPN token stream: it must leave exactly one expression on the stack. -/
def parseRpn (ts : List RawExprTok) : Option RawExpr :=
  match ts.foldl rpnStep (some []) with
  | some [e] => some e
  | _ => none

/-- The variables of an expression: Halo2 selectors and (rotated) column queries. -/
inductive ExprAtom
  | sel (idx : Nat)
  | cell (kind : RawColKind) (col : Nat) (rot : Int)
  deriving DecidableEq, Repr, Inhabited

def RawColKind.toNat : RawColKind → Nat
  | .fixed => 0
  | .advice => 1
  | .instance => 2

/-- Strict total order on atoms: selectors first, then cells by `(kind, col, rot)`. -/
def ExprAtom.lt : ExprAtom → ExprAtom → Bool
  | .sel i, .sel j => decide (i < j)
  | .sel _, .cell _ _ _ => true
  | .cell _ _ _, .sel _ => false
  | .cell k c r, .cell k' c' r' =>
    decide (k.toNat < k'.toNat) ||
      (k == k' && (decide (c < c') || (c == c' && decide (r < r'))))

instance : Ord ExprAtom where
  compare a b := if a.lt b then .lt else if a = b then .eq else .gt

/-- Strict lexicographic order on monomials (sorted atom lists). -/
def monoLt : List ExprAtom → List ExprAtom → Bool
  | [], [] => false
  | [], _ :: _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => a.lt b || (a == b && monoLt as bs)

/-- A multivariate polynomial: monomials (sorted atoms) with coefficients, sorted. -/
abbrev RawMultiPoly := List (List ExprAtom × Nat)

/-- Sorted insertion of an atom into a monomial. -/
def insertAtom (a : ExprAtom) : List ExprAtom → List ExprAtom
  | [] => [a]
  | b :: bs => if a.lt b then a :: b :: bs else b :: insertAtom a bs

/-- Product of two monomials. -/
def mulAtoms (m₁ m₂ : List ExprAtom) : List ExprAtom := m₁.foldr insertAtom m₂

/-- Insert `k * m` (with `0 < k < p`) into a sorted polynomial, merging equal monomials and
dropping a monomial whose coefficient cancels. -/
def addMonoGo (p : Nat) (m : List ExprAtom) (k : Nat) : RawMultiPoly → RawMultiPoly
  | [] => [(m, k)]
  | (m', k') :: rest =>
    if m = m' then
      if (k + k') % p = 0 then rest else (m', (k + k') % p) :: rest
    else if monoLt m m' then (m, k) :: (m', k') :: rest
    else (m', k') :: addMonoGo p m k rest

/-- Add `k * m` to a polynomial (nothing to do when `k ≡ 0`). -/
def addMono (p : Nat) (m : List ExprAtom) (k : Nat) (P : RawMultiPoly) : RawMultiPoly :=
  if k % p = 0 then P else addMonoGo p m (k % p) P

def polyAdd (p : Nat) (P Q : RawMultiPoly) : RawMultiPoly :=
  P.foldr (fun mk acc => addMono p mk.1 mk.2 acc) Q

/-- `acc + k * m * Q`. -/
def mulMonoPoly (p : Nat) (m : List ExprAtom) (k : Nat) (Q acc : RawMultiPoly) :
    RawMultiPoly :=
  Q.foldr (fun mk acc => addMono p (mulAtoms m mk.1) (k * mk.2) acc) acc

def polyMul (p : Nat) (P Q : RawMultiPoly) : RawMultiPoly :=
  P.foldr (fun mk acc => mulMonoPoly p mk.1 mk.2 Q acc) []

/-- Normal form of an expression modulo `p`: monomials with sorted atoms, sorted, merged,
without zero coefficients. Two expressions with the same normal form are equal as
polynomials over `Fp p` (`evalRawMultiPoly_norm`). -/
def rawNormMultiPoly (p : Nat) : RawExpr → RawMultiPoly
  | .const n => addMono p [] n []
  | .var k c r => addMono p [.cell k c r] 1 []
  | .sel i => addMono p [.sel i] 1 []
  | .neg e => polyMul p [([], p - 1)] (rawNormMultiPoly p e)
  | .add a b => polyAdd p (rawNormMultiPoly p a) (rawNormMultiPoly p b)
  | .mul a b => polyMul p (rawNormMultiPoly p a) (rawNormMultiPoly p b)

section Eval

variable {p : Nat} [FactPrime p] (ρ : ExprAtom → Fp p)

/-- Value of an expression under an assignment of its atoms. -/
def evalRawExpr : RawExpr → Fp p
  | .const n => Fp.ofNat p n
  | .var k c r => ρ (.cell k c r)
  | .sel i => ρ (.sel i)
  | .neg e => - evalRawExpr e
  | .add a b => evalRawExpr a + evalRawExpr b
  | .mul a b => evalRawExpr a * evalRawExpr b

def evalAtoms : List ExprAtom → Fp p
  | [] => 1
  | a :: as => ρ a * evalAtoms as

def evalRawMultiPoly : RawMultiPoly → Fp p
  | [] => 0
  | mk :: rest => Fp.ofNat p mk.2 * evalAtoms ρ mk.1 + evalRawMultiPoly rest

theorem evalAtoms_insertAtom (a : ExprAtom) (l : List ExprAtom) :
    evalAtoms ρ (insertAtom a l) = ρ a * evalAtoms ρ l := by
  induction l with
  | nil => rfl
  | cons b bs ih =>
    unfold insertAtom
    split
    · rfl
    · simp only [evalAtoms, ih]; grind

theorem evalAtoms_mulAtoms (m₁ m₂ : List ExprAtom) :
    evalAtoms ρ (mulAtoms m₁ m₂) = evalAtoms ρ m₁ * evalAtoms ρ m₂ := by
  induction m₁ with
  | nil => simp only [mulAtoms, List.foldr_nil, evalAtoms]; grind
  | cons a as ih =>
    have : mulAtoms (a :: as) m₂ = insertAtom a (mulAtoms as m₂) := rfl
    rw [this, evalAtoms_insertAtom, ih]
    simp only [evalAtoms]; grind

theorem ofNat_eq_zero_of_mod {k : Nat} (h : k % p = 0) : Fp.ofNat p k = 0 :=
  Fp.ext h

theorem ofNat_mod (k : Nat) : Fp.ofNat p (k % p) = Fp.ofNat p k :=
  Fp.ext (Nat.mod_mod _ _)

theorem ofNat_pred_eq_neg_one : Fp.ofNat p (p - 1) = -1 := Fp.ext rfl

theorem ofNat_sub_mod_eq_neg (d : Nat) : Fp.ofNat p (p - d % p) = - Fp.ofNat p d := Fp.ext rfl

theorem evalRawMultiPoly_addMonoGo (m : List ExprAtom) (k : Nat) (P : RawMultiPoly) :
    evalRawMultiPoly ρ (addMonoGo p m k P) =
      Fp.ofNat p k * evalAtoms ρ m + evalRawMultiPoly ρ P := by
  induction P with
  | nil => simp only [addMonoGo, evalRawMultiPoly]
  | cons hd rest ih =>
    obtain ⟨m', k'⟩ := hd
    unfold addMonoGo
    split
    · rename_i hm
      subst hm
      split
      · rename_i hz
        have h0 : Fp.ofNat p k + Fp.ofNat p k' = 0 := by
          rw [← Fp.ofNat_add]; exact ofNat_eq_zero_of_mod hz
        simp only [evalRawMultiPoly]
        grind
      · simp only [evalRawMultiPoly, ofNat_mod, Fp.ofNat_add]
        grind
    · split
      · simp only [evalRawMultiPoly]
      · simp only [evalRawMultiPoly, ih]
        grind

theorem evalRawMultiPoly_addMono (m : List ExprAtom) (k : Nat) (P : RawMultiPoly) :
    evalRawMultiPoly ρ (addMono p m k P) =
      Fp.ofNat p k * evalAtoms ρ m + evalRawMultiPoly ρ P := by
  unfold addMono
  split
  · rename_i hz
    rw [ofNat_eq_zero_of_mod hz]; grind
  · rw [evalRawMultiPoly_addMonoGo, ofNat_mod]

theorem evalRawMultiPoly_polyAdd (P Q : RawMultiPoly) :
    evalRawMultiPoly ρ (polyAdd p P Q) = evalRawMultiPoly ρ P + evalRawMultiPoly ρ Q := by
  induction P with
  | nil => simp only [polyAdd, List.foldr_nil, evalRawMultiPoly]; grind
  | cons mk rest ih =>
    have : polyAdd p (mk :: rest) Q = addMono p mk.1 mk.2 (polyAdd p rest Q) := rfl
    rw [this, evalRawMultiPoly_addMono, ih]
    simp only [evalRawMultiPoly]; grind

theorem evalRawMultiPoly_mulMonoPoly (m : List ExprAtom) (k : Nat) (Q acc : RawMultiPoly) :
    evalRawMultiPoly ρ (mulMonoPoly p m k Q acc) =
      Fp.ofNat p k * evalAtoms ρ m * evalRawMultiPoly ρ Q + evalRawMultiPoly ρ acc := by
  induction Q with
  | nil => simp only [mulMonoPoly, List.foldr_nil, evalRawMultiPoly]; grind
  | cons mk rest ih =>
    have : mulMonoPoly p m k (mk :: rest) acc =
        addMono p (mulAtoms m mk.1) (k * mk.2) (mulMonoPoly p m k rest acc) := rfl
    rw [this, evalRawMultiPoly_addMono, ih, evalAtoms_mulAtoms, Fp.ofNat_mul]
    simp only [evalRawMultiPoly]; grind

theorem evalRawMultiPoly_polyMul (P Q : RawMultiPoly) :
    evalRawMultiPoly ρ (polyMul p P Q) = evalRawMultiPoly ρ P * evalRawMultiPoly ρ Q := by
  induction P with
  | nil => simp only [polyMul, List.foldr_nil, evalRawMultiPoly]; grind
  | cons mk rest ih =>
    have : polyMul p (mk :: rest) Q = mulMonoPoly p mk.1 mk.2 Q (polyMul p rest Q) := rfl
    rw [this, evalRawMultiPoly_mulMonoPoly, ih]
    simp only [evalRawMultiPoly]; grind

/-- The normalizer preserves the value of the expression under every assignment: equal
normal forms mean equal polynomials over `Fp p`, whatever the parenthesization, term order
or representation of the coefficients. -/
theorem evalRawMultiPoly_norm (e : RawExpr) :
    evalRawMultiPoly ρ (rawNormMultiPoly p e) = evalRawExpr ρ e := by
  induction e with
  | const n =>
    simp only [rawNormMultiPoly, evalRawMultiPoly_addMono, evalRawMultiPoly, evalAtoms,
      evalRawExpr]
    grind
  | var k c r =>
    simp only [rawNormMultiPoly, evalRawMultiPoly_addMono, evalRawMultiPoly, evalAtoms,
      evalRawExpr, Fp.ofNat_one]
    grind
  | sel i =>
    simp only [rawNormMultiPoly, evalRawMultiPoly_addMono, evalRawMultiPoly, evalAtoms,
      evalRawExpr, Fp.ofNat_one]
    grind
  | neg e ih =>
    simp only [rawNormMultiPoly, evalRawMultiPoly_polyMul, ih, evalRawMultiPoly, evalAtoms,
      evalRawExpr, ofNat_pred_eq_neg_one]
    grind
  | add a b iha ihb =>
    simp only [rawNormMultiPoly, evalRawMultiPoly_polyAdd, iha, ihb, evalRawExpr]
  | mul a b iha ihb =>
    simp only [rawNormMultiPoly, evalRawMultiPoly_polyMul, iha, ihb, evalRawExpr]

/-- Two expressions with the same normal form agree under every assignment. -/
theorem evalRawExpr_eq_of_norm_eq {e₁ e₂ : RawExpr}
    (h : rawNormMultiPoly p e₁ = rawNormMultiPoly p e₂) :
    evalRawExpr ρ e₁ = evalRawExpr ρ e₂ := by
  rw [← evalRawMultiPoly_norm, ← evalRawMultiPoly_norm, h]

end Eval

/-! ## 2. The raw case and the executable checker -/

/-- A range lookup `(bits, selector fixed column, table fixed column)`. -/
structure RawRangeEntry where
  bits : Nat
  sel : Nat
  tbl : Nat
  deriving DecidableEq, Repr, Inhabited

structure RawGate where
  name : String
  rpn : List RawExprTok
  deriving Repr, Inhabited

/-- A `PlonkishSystem` lookup: optional selector, input and table expressions (RPN). -/
structure RawLookup where
  name : String
  sel : Option (List RawExprTok)
  inp : List RawExprTok
  tbl : List RawExprTok
  deriving Repr, Inhabited

/-- A registered lookup table (`PlonkishSystem::tables`). -/
structure RawTable where
  name : String
  fixedCol : Nat
  values : Array Nat
  deriving Repr, Inhabited

/-- A Halo2 `lookup_any` argument: input and table expressions (RPN). -/
structure RawH2Lookup where
  name : String
  inp : List RawExprTok
  tbl : List RawExprTok
  deriving Repr, Inhabited

/-- One `PLONK_CASE`: the compiled `PlonkishSystem` with its assignments, and the trace of
the Halo2 synthesis of the same compiler (`trace_halo2_circuit`). -/
structure RawPlonkCase where
  name : String := ""
  numFixed : Nat := 0
  numAdvice : Nat := 0
  numInstance : Nat := 0
  numRows : Nat := 0
  numPub : Nat := 0
  sArith : Nat := 0
  constF : Nat := 0
  zeroF : Nat := 0
  colA : Nat := 0
  colB : Nat := 0
  colC : Nat := 0
  colD : Nat := 0
  colInst : Nat := 0
  rangeMap : Array RawRangeEntry := #[]
  gates : Array RawGate := #[]
  lookups : Array RawLookup := #[]
  tables : Array RawTable := #[]
  copies : Array (RawCellRef × RawCellRef) := #[]
  witnessCells : Array Nat := #[]
  colFixed : Array (Array Nat) := #[]
  colAdvice : Array (Array Nat) := #[]
  colInstance : Array (Array Nat) := #[]
  publicInputs : Array Nat := #[]
  h2NumRows : Nat := 0
  h2BridgeRows : Nat := 0
  h2K : Nat := 0
  h2ColConst : Nat := 0
  h2ColZero : Nat := 0
  h2ColA : Nat := 0
  h2ColB : Nat := 0
  h2ColC : Nat := 0
  h2ColD : Nat := 0
  h2ColInst : Nat := 0
  h2RangeCols : Array RawRangeEntry := #[]
  h2PermCols : Array (RawColKind × Nat) := #[]
  h2Gates : Array RawGate := #[]
  h2Lookups : Array RawH2Lookup := #[]
  h2Selectors : Array (Array Bool) := #[]
  h2Fixed : Array (Array Nat) := #[]
  h2Advice : Array (Array Nat) := #[]
  h2Copies : Array (RawCellRef × RawCellRef) := #[]
  h2Inst : Array (RawCellRef × Nat × Nat) := #[]
  deriving Inhabited

namespace RawPlonkCase

/-- Fixed / advice / instance assignment (`0` outside the table). -/
def fx (c : RawPlonkCase) (col r : Nat) : Nat := (c.colFixed.getD col #[]).getD r 0
def adv (c : RawPlonkCase) (col r : Nat) : Nat := (c.colAdvice.getD col #[]).getD r 0
def ins (c : RawPlonkCase) (col r : Nat) : Nat := (c.colInstance.getD col #[]).getD r 0
def pub (c : RawPlonkCase) (i : Nat) : Nat := c.publicInputs.getD i 0
def h2fx (c : RawPlonkCase) (col r : Nat) : Nat := (c.h2Fixed.getD col #[]).getD r 0
def h2adv (c : RawPlonkCase) (col r : Nat) : Nat := (c.h2Advice.getD col #[]).getD r 0

/-- The range lookup registered for a bit-width. -/
def rangeFind (c : RawPlonkCase) (bits : Nat) : Option RawRangeEntry :=
  c.rangeMap.toList.find? (fun e => e.bits == bits)

def gateExpr? (c : RawPlonkCase) : Option RawExpr :=
  c.gates[0]?.bind (fun g => parseRpn g.rpn)

def h2GateExpr? (c : RawPlonkCase) : Option RawExpr :=
  c.h2Gates[0]?.bind (fun g => parseRpn g.rpn)

def h2LookupIn? (c : RawPlonkCase) (i : Nat) : Option RawExpr :=
  c.h2Lookups[i]?.bind (fun l => parseRpn l.inp)

def h2LookupTbl? (c : RawPlonkCase) (i : Nat) : Option RawExpr :=
  c.h2Lookups[i]?.bind (fun l => parseRpn l.tbl)

end RawPlonkCase

/-- The model column of a wire column (`PlonkishCompiler` roles and range maps). Columns
with no role are never accepted as copy endpoints by the checker. -/
def toPlonkCol (c : RawPlonkCase) : RawColKind → Nat → PlonkCol
  | .fixed, col =>
    if col = c.constF then .constant
    else if col = c.zeroF then .zero
    else if col = c.sArith then .sArith
    else
      match c.rangeMap.toList.find? (fun e => e.sel == col) with
      | some e => .rangeSel e.bits
      | none =>
        match c.rangeMap.toList.find? (fun e => e.tbl == col) with
        | some e => .rangeTable e.bits
        | none => .sArith
  | .advice, col =>
    if col = c.colA then .a else if col = c.colB then .b else if col = c.colC then .c else .d
  | .instance, _ => .instance

/-- The assignment table over the model columns, as naturals. -/
def rawTable (c : RawPlonkCase) : PlonkCol → Nat → Nat
  | .sArith, r => c.fx c.sArith r
  | .constant, r => c.fx c.constF r
  | .zero, r => c.fx c.zeroF r
  | .a, r => c.adv c.colA r
  | .b, r => c.adv c.colB r
  | .c, r => c.adv c.colC r
  | .d, r => c.adv c.colD r
  | .instance, r => c.ins c.colInst r
  | .rangeSel bits, r =>
    match c.rangeFind bits with
    | some e => c.fx e.sel r
    | none => 0
  | .rangeTable bits, r =>
    match c.rangeFind bits with
    | some e => c.fx e.tbl r
    | none => 0

def toCellRef (c : RawPlonkCase) (e : RawCellRef) : CellRef := ⟨toPlonkCol c e.kind e.col, e.row⟩

def toCopy (c : RawPlonkCase) (cp : RawCellRef × RawCellRef) : CopyConstraint :=
  ⟨toCellRef c cp.1, toCellRef c cp.2⟩

/-- The value of a wire cell. -/
def rawCellVal (c : RawPlonkCase) (e : RawCellRef) : Nat :=
  rawTable c (toPlonkCol c e.kind e.col) e.row

/-- `f i` for every `i < n`. -/
def allBelow (n : Nat) (f : Nat → Bool) : Bool := (List.range n).all f

theorem allBelow_iff {n : Nat} {f : Nat → Bool} :
    allBelow n f = true ↔ ∀ i, i < n → f i = true := by
  simp [allBelow]

def listNodup {α : Type} [DecidableEq α] : List α → Bool
  | [] => true
  | a :: as => !as.contains a && listNodup as

/-! ### A. Dimensions, roles, table integrity -/

def rolesOk (c : RawPlonkCase) : Bool :=
  decide (c.sArith < c.numFixed) && decide (c.constF < c.numFixed) &&
  decide (c.zeroF < c.numFixed) &&
  decide (c.colA < c.numAdvice) && decide (c.colB < c.numAdvice) &&
  decide (c.colC < c.numAdvice) && decide (c.colD < c.numAdvice) &&
  decide (c.colInst < c.numInstance) &&
  listNodup [c.colA, c.colB, c.colC, c.colD] &&
  listNodup ([c.sArith, c.constF, c.zeroF] ++ c.rangeMap.toList.flatMap (fun e => [e.sel, e.tbl])) &&
  listNodup (c.rangeMap.toList.map (fun e => e.bits))

def rangeEntryOk (p : Nat) (c : RawPlonkCase) (e : RawRangeEntry) : Bool :=
  decide (e.sel < c.numFixed) && decide (e.tbl < c.numFixed) && decide (e.bits < 256) &&
  decide (c.rangeFind e.bits = some e) && decide (2 ^ e.bits ≤ c.numRows) &&
  decide (2 ^ e.bits < p)

def colsOk (p : Nat) (cols : Array (Array Nat)) (n rows : Nat) : Bool :=
  decide (cols.size = n) &&
  cols.all (fun col => decide (col.size = rows) && col.all (fun v => decide (v < p)))

def checkDims (p : Nat) (c : RawPlonkCase) : Bool :=
  decide (2 ≤ p) && decide (0 < c.numRows) && decide (c.numPub ≤ c.numRows) &&
  rolesOk c &&
  colsOk p c.colFixed c.numFixed c.numRows && colsOk p c.colAdvice c.numAdvice c.numRows &&
  colsOk p c.colInstance c.numInstance c.numRows &&
  c.publicInputs.all (fun v => decide (v < p)) &&
  (decide (c.publicInputs.size = c.numPub) &&
  (allBelow c.numRows (fun r => decide (c.fx c.zeroF r = 0)) &&
  (allBelow c.numRows (fun r => decide (c.fx c.sArith r = 0 ∨ c.fx c.sArith r = 1)) &&
  (allBelow c.numPub (fun i => decide (c.pub i = c.ins c.colInst i)) &&
  c.rangeMap.toList.all (fun e => rangeEntryOk p c e)))))

/-! ### B. Gates -/

/-- `s * (a * b + c - d)`. -/
def canonArith (s a b c d : RawExpr) : RawExpr :=
  .mul s (.add (.add (.mul a b) c) (.neg d))

/-- The single gate of `PlonkishCompiler`. -/
def plonkCanonGate (c : RawPlonkCase) : RawExpr :=
  canonArith (.var .fixed c.sArith 0) (.var .advice c.colA 0) (.var .advice c.colB 0)
    (.var .advice c.colC 0) (.var .advice c.colD 0)

/-- The single gate of `configure_impl`. -/
def h2CanonGate (c : RawPlonkCase) : RawExpr :=
  canonArith (.sel 0) (.var .advice c.h2ColA 0) (.var .advice c.h2ColB 0)
    (.var .advice c.h2ColC 0) (.var .advice c.h2ColD 0)

/-- Every query of a `PlonkishSystem` expression is an in-range column at rotation `0`. -/
def exprRefsOk (c : RawPlonkCase) : RawExpr → Bool
  | .const _ => true
  | .sel _ => false
  | .var k col rot =>
    decide (rot = 0) &&
      (match k with
       | .fixed => decide (col < c.numFixed)
       | .advice => decide (col < c.numAdvice)
       | .instance => decide (col < c.numInstance))
  | .neg e => exprRefsOk c e
  | .add a b => exprRefsOk c a && exprRefsOk c b
  | .mul a b => exprRefsOk c a && exprRefsOk c b

/-- The expression parsed, and is the polynomial `canon` modulo `p`. -/
def polyMatches (p : Nat) (canon : RawExpr) : Option RawExpr → Bool
  | some e => decide (rawNormMultiPoly p e = rawNormMultiPoly p canon)
  | none => false

/-- `s_arith * (a * b + c - d) mod p` on a row. -/
def evalArithGate (p : Nat) (c : RawPlonkCase) (r : Nat) : Nat :=
  (c.fx c.sArith r *
    (c.adv c.colA r * c.adv c.colB r + c.adv c.colC r + (p - c.adv c.colD r % p))) % p

def checkGates (p : Nat) (c : RawPlonkCase) : Bool :=
  decide (c.gates.size = 1) &&
  (match c.gateExpr? with
   | some e => exprRefsOk c e
   | none => false) &&
  (polyMatches p (plonkCanonGate c) c.gateExpr? &&
  allBelow c.numRows (fun r => decide (evalArithGate p c r = 0)))

/-! ### C. Lookups and lookup tables -/

def lookupShapeOk (c : RawPlonkCase) (i : Nat) (e : RawRangeEntry) : Bool :=
  match c.lookups[i]? with
  | none => false
  | some lk =>
    (match lk.sel with
     | some s => decide (parseRpn s = some (.var .fixed e.sel 0))
     | none => false) &&
    decide (parseRpn lk.inp = some (.var .advice c.colA 0)) &&
    decide (parseRpn lk.tbl = some (.var .fixed e.tbl 0))

def tableShapeOk (c : RawPlonkCase) (i : Nat) (e : RawRangeEntry) (n : Nat) : Bool :=
  match c.tables[i]? with
  | none => false
  | some t =>
    decide (t.fixedCol = e.tbl) && decide (t.values.size = n) &&
    allBelow n (fun r => decide (t.values.getD r 0 = r))

/-- Rows of one range lookup, with `n = 2 ^ bits`: finalized table column, boolean
selector, and the lookup itself. -/
def rangeRowsOk (c : RawPlonkCase) (e : RawRangeEntry) (n : Nat) : Bool :=
  allBelow c.numRows (fun r =>
    decide (c.fx e.tbl r = if r < n then r else n - 1) &&
    decide (c.fx e.sel r = 0 ∨ c.fx e.sel r = 1) &&
    decide (c.fx e.sel r = 1 → c.adv c.colA r < n))

def checkLookups (c : RawPlonkCase) : Bool :=
  decide (c.lookups.size = c.rangeMap.size) && decide (c.tables.size = c.rangeMap.size) &&
  allBelow c.rangeMap.size (fun i =>
    let e := c.rangeMap.getD i default
    decide (e.bits < 256) && lookupShapeOk c i e && tableShapeOk c i e (2 ^ e.bits)) &&
  c.rangeMap.toList.all (fun e => decide (e.bits < 256) && rangeRowsOk c e (2 ^ e.bits))

/-! ### D. Copy constraints, no orphans -/

/-- An advice cell is constrained by something: its row is an arithmetic row, or it is a
`col_a` cell on a range-lookup row or a declared witness-input row. -/
def rowActive (c : RawPlonkCase) (ws : Nat → Bool) (col row : Nat) : Bool :=
  decide (c.fx c.sArith row = 1) ||
    (decide (col = c.colA) &&
      (c.rangeMap.toList.any (fun e => decide (c.fx e.sel row = 1)) || ws row))

def endpointOk (c : RawPlonkCase) (ws : Nat → Bool) (e : RawCellRef) : Bool :=
  match e.kind with
  | .fixed => (decide (e.col = c.constF) || decide (e.col = c.zeroF)) && decide (e.row < c.numRows)
  | .advice =>
    (decide (e.col = c.colA) || decide (e.col = c.colB) || decide (e.col = c.colC) ||
      decide (e.col = c.colD)) && decide (e.row < c.numRows) && rowActive c ws e.col e.row
  | .instance => decide (e.col = c.colInst) && decide (e.row < c.numPub)

def checkCopies (c : RawPlonkCase) : Bool :=
  let ws := Std.HashSet.ofList c.witnessCells.toList
  c.copies.toList.all (fun cp =>
    endpointOk c ws.contains cp.1 && endpointOk c ws.contains cp.2 &&
    decide (rawCellVal c cp.1 = rawCellVal c cp.2))

/-! ### E. Halo2 synthesis alignment -/

/-- `resolve_cell`: the Halo2 region cell of a model cell. -/
def h2CellOf (c : RawPlonkCase) (cell : CellRef) : RawCellRef :=
  match cell.col with
  | .constant => ⟨.fixed, c.h2ColConst, cell.row⟩
  | .zero => ⟨.fixed, c.h2ColZero, cell.row⟩
  | .a => ⟨.advice, c.h2ColA, cell.row⟩
  | .b => ⟨.advice, c.h2ColB, cell.row⟩
  | .c => ⟨.advice, c.h2ColC, cell.row⟩
  | .d => ⟨.advice, c.h2ColD, cell.row⟩
  | _ => ⟨.instance, c.h2ColInst, cell.row⟩

/-- What `synthesize` must have emitted for a prefix of the copy constraints. -/
structure H2Expected where
  bridges : Nat := 0
  copies : Array (RawCellRef × RawCellRef) := #[]
  inst : Array (RawCellRef × Nat × Nat) := #[]
  bridgeOk : Bool := true

/-- One copy constraint through `halo2CopyOf` (the model of the `synthesize` branches):
`constrain_equal`, one `constrain_instance`, or a fresh bridge advice cell at
`num_rows + bridge index` bound to both instance rows. -/
def h2ExpectStep (c : RawPlonkCase) (st : H2Expected) (cp : RawCellRef × RawCellRef) :
    H2Expected :=
  match halo2CopyOf (toCopy c cp) with
  | .equal l r => { st with copies := st.copies.push (h2CellOf c l, h2CellOf c r) }
  | .instanceCell cell row => { st with inst := st.inst.push (h2CellOf c cell, c.h2ColInst, row) }
  | .bridge i j =>
    let cell : RawCellRef := ⟨.advice, c.h2ColA, c.numRows + st.bridges⟩
    { bridges := st.bridges + 1
      copies := st.copies
      inst := (st.inst.push (cell, c.h2ColInst, i)).push (cell, c.h2ColInst, j)
      bridgeOk := st.bridgeOk &&
        decide (c.h2adv c.h2ColA (c.numRows + st.bridges) = c.pub i) &&
        decide (c.h2adv c.h2ColA (c.numRows + st.bridges) = c.pub j) }

def h2Expected (c : RawPlonkCase) : H2Expected := c.copies.foldl (h2ExpectStep c) {}

def h2ColSized (cols : Array (Array Nat)) (col n : Nat) : Bool :=
  decide ((cols.getD col #[]).size = n)

/-- The `i`-th range lookup as Halo2 sees it, with `n = 2 ^ bits`. -/
def h2RangeOk (p : Nat) (c : RawPlonkCase) (i : Nat) (e h : RawRangeEntry) (n : Nat) : Bool :=
  decide (h.bits = e.bits) &&
  polyMatches p (.mul (.var .fixed h.sel 0) (.var .advice c.h2ColA 0)) (c.h2LookupIn? i) &&
  polyMatches p (.var .fixed h.tbl 0) (c.h2LookupTbl? i) &&
  h2ColSized c.h2Fixed h.sel c.numRows && h2ColSized c.h2Fixed h.tbl c.numRows &&
  allBelow c.numRows (fun r =>
    decide (c.h2fx h.sel r = c.fx e.sel r) &&
    decide (c.h2fx h.tbl r = if r < n then r else 0))

def h2PermOk (c : RawPlonkCase) : Bool :=
  [(RawColKind.fixed, c.h2ColConst), (.fixed, c.h2ColZero), (.advice, c.h2ColA),
    (.advice, c.h2ColB), (.advice, c.h2ColC), (.advice, c.h2ColD),
    (.instance, c.h2ColInst)].all (fun x => c.h2PermCols.contains x)

def checkHalo2 (p : Nat) (c : RawPlonkCase) : Bool :=
  let ex := h2Expected c
  let sel0 := c.h2Selectors.getD 0 #[]
  decide (c.h2NumRows = c.numRows) && decide (c.h2BridgeRows = ex.bridges) &&
  decide (c.h2K ≤ 64) && decide (c.h2NumRows + c.h2BridgeRows + 6 ≤ 2 ^ c.h2K) &&
  h2PermOk c &&
  listNodup [c.h2ColA, c.h2ColB, c.h2ColC, c.h2ColD] &&
  listNodup ([c.h2ColConst, c.h2ColZero] ++
    c.h2RangeCols.toList.flatMap (fun e => [e.sel, e.tbl])) &&
  decide (c.h2Selectors.size = 1) && decide (sel0.size = c.numRows) &&
  allBelow c.numRows (fun r => sel0.getD r false == decide (c.fx c.sArith r = 1)) &&
  decide (c.h2RangeCols.size = c.rangeMap.size) &&
  allBelow c.rangeMap.size (fun i =>
    let e := c.rangeMap.getD i default
    decide (e.bits < 256) && h2RangeOk p c i e (c.h2RangeCols.getD i default) (2 ^ e.bits)) &&
  h2ColSized c.h2Fixed c.h2ColConst c.numRows && h2ColSized c.h2Fixed c.h2ColZero c.numRows &&
  allBelow c.numRows (fun r =>
    decide (c.h2fx c.h2ColConst r = c.fx c.constF r) && decide (c.h2fx c.h2ColZero r = 0)) &&
  [c.h2ColA, c.h2ColB, c.h2ColC, c.h2ColD].all
    (fun col => h2ColSized c.h2Advice col (c.numRows + c.h2BridgeRows)) &&
  allBelow c.numRows (fun r =>
    decide (c.h2adv c.h2ColA r = c.adv c.colA r) && decide (c.h2adv c.h2ColB r = c.adv c.colB r) &&
    decide (c.h2adv c.h2ColC r = c.adv c.colC r) && decide (c.h2adv c.h2ColD r = c.adv c.colD r)) &&
  ex.bridgeOk && ex.copies == c.h2Copies && ex.inst == c.h2Inst &&
  (decide (c.h2Gates.size = 1) && (polyMatches p (h2CanonGate c) c.h2GateExpr? &&
  (decide (c.h2Lookups.size = c.rangeMap.size) &&
  allBelow c.rangeMap.size (fun i =>
    polyMatches p (.mul (.var .fixed (c.h2RangeCols.getD i default).sel 0)
      (.var .advice c.h2ColA 0)) (c.h2LookupIn? i) &&
    polyMatches p (.var .fixed (c.h2RangeCols.getD i default).tbl 0) (c.h2LookupTbl? i)))))

/-! ### Exact `constrain_instance` coverage -/

/-- A cell `constrain_instance` may bind: an assigned region cell, or a bridge cell. -/
def h2InstCellOk (c : RawPlonkCase) (cell : RawCellRef) : Bool :=
  match cell.kind with
  | .fixed =>
    (decide (cell.col = c.h2ColConst) || decide (cell.col = c.h2ColZero)) &&
      decide (cell.row < c.numRows)
  | .advice =>
    ((decide (cell.col = c.h2ColA) || decide (cell.col = c.h2ColB) ||
        decide (cell.col = c.h2ColC) || decide (cell.col = c.h2ColD)) &&
      decide (cell.row < c.numRows)) ||
    (decide (cell.col = c.h2ColA) && decide (c.numRows ≤ cell.row) &&
      decide (cell.row < c.numRows + c.h2BridgeRows))
  | .instance => false

def h2CellVal (c : RawPlonkCase) (cell : RawCellRef) : Nat :=
  match cell.kind with
  | .fixed => c.h2fx cell.col cell.row
  | .advice => c.h2adv cell.col cell.row
  | .instance => 0

def instCoverageOn (c : RawPlonkCase) (l : List (RawCellRef × Nat × Nat)) : Bool :=
  l.all (fun e =>
    decide (e.2.1 = c.h2ColInst) && decide (e.2.2 < c.numPub) && h2InstCellOk c e.1 &&
    decide (h2CellVal c e.1 = c.pub e.2.2)) &&
  allBelow c.numPub (fun i => l.any (fun e => decide (e.2.1 = c.h2ColInst) && decide (e.2.2 = i)))

def checkInstCoverage (c : RawPlonkCase) : Bool := instCoverageOn c c.h2Inst.toList

/-- The certified checker: every invariant of sections A–E. -/
def fastCheckPlonkCase (p : Nat) (c : RawPlonkCase) : Bool :=
  checkDims p c && checkGates p c && checkLookups c && checkCopies c && checkHalo2 p c &&
    checkInstCoverage c

/-! ## 3. Semantics of a raw case and certificates -/

/-- An endpoint the checker accepts in a copy constraint. -/
def CopyEndpointOk (c : RawPlonkCase) (e : RawCellRef) : Prop :=
  (e.kind = .fixed ∧ (e.col = c.constF ∨ e.col = c.zeroF) ∧ e.row < c.numRows) ∨
  (e.kind = .advice ∧
    (e.col = c.colA ∨ e.col = c.colB ∨ e.col = c.colC ∨ e.col = c.colD) ∧
    e.row < c.numRows ∧
    (c.fx c.sArith e.row = 1 ∨
      (e.col = c.colA ∧
        ((∃ re ∈ c.rangeMap.toList, c.fx re.sel e.row = 1) ∨
          e.row ∈ c.witnessCells.toList)))) ∨
  (e.kind = .instance ∧ e.col = c.colInst ∧ e.row < c.numPub)

theorem endpointOk_sound {c : RawPlonkCase} {l : List Nat} {e : RawCellRef}
    (h : endpointOk c (Std.HashSet.ofList l).contains e = true) :
    (e.kind = .fixed ∧ (e.col = c.constF ∨ e.col = c.zeroF) ∧ e.row < c.numRows) ∨
    (e.kind = .advice ∧
      (e.col = c.colA ∨ e.col = c.colB ∨ e.col = c.colC ∨ e.col = c.colD) ∧
      e.row < c.numRows ∧
      (c.fx c.sArith e.row = 1 ∨
        (e.col = c.colA ∧
          ((∃ re ∈ c.rangeMap.toList, c.fx re.sel e.row = 1) ∨ e.row ∈ l)))) ∨
    (e.kind = .instance ∧ e.col = c.colInst ∧ e.row < c.numPub) := by
  obtain ⟨k, col, row⟩ := e
  cases k
  · simp only [endpointOk, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at h
    exact Or.inl ⟨rfl, h.1, h.2⟩
  · simp only [endpointOk, rowActive, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq,
      List.any_eq_true, Std.HashSet.contains_ofList, List.contains_iff_mem, or_assoc] at h
    exact Or.inr (Or.inl ⟨rfl, h.1.1, h.1.2, h.2⟩)
  · simp only [endpointOk, Bool.and_eq_true, decide_eq_true_eq] at h
    exact Or.inr (Or.inr ⟨rfl, h.1, h.2⟩)

theorem polyMatches_sound {p : Nat} [FactPrime p] {canon : RawExpr} {oe : Option RawExpr}
    (h : polyMatches p canon oe = true) :
    ∃ e, oe = some e ∧ ∀ ρ : ExprAtom → Fp p, evalRawExpr ρ e = evalRawExpr ρ canon := by
  cases oe with
  | none => exact absurd h (by simp [polyMatches])
  | some e =>
    exact ⟨e, rfl, fun ρ => evalRawExpr_eq_of_norm_eq ρ (by simpa [polyMatches] using h)⟩

theorem evalRawExpr_canonArith {p : Nat} [FactPrime p] (ρ : ExprAtom → Fp p)
    (s a b c d : RawExpr) :
    evalRawExpr ρ (canonArith s a b c d) =
      evalRawExpr ρ s * (evalRawExpr ρ a * evalRawExpr ρ b + evalRawExpr ρ c - evalRawExpr ρ d) := by
  simp only [canonArith, evalRawExpr]
  grind

theorem fastCheckPlonkCase_parts {p : Nat} {c : RawPlonkCase}
    (h : fastCheckPlonkCase p c = true) :
    checkDims p c = true ∧ checkGates p c = true ∧ checkLookups c = true ∧
      checkCopies c = true ∧ checkHalo2 p c = true ∧ checkInstCoverage c = true := by
  simpa [fastCheckPlonkCase, and_assoc] using h

/-- What the theorems need from section A. -/
theorem checkDims_facts {p : Nat} {c : RawPlonkCase} (h : checkDims p c = true) :
    c.publicInputs.size = c.numPub ∧
    (∀ r, r < c.numRows → c.fx c.zeroF r = 0) ∧
    (∀ r, r < c.numRows → c.fx c.sArith r = 0 ∨ c.fx c.sArith r = 1) ∧
    (∀ i, i < c.numPub → c.pub i = c.ins c.colInst i) ∧
    (∀ e ∈ c.rangeMap.toList,
      c.rangeFind e.bits = some e ∧ 2 ^ e.bits ≤ c.numRows ∧ 2 ^ e.bits < p) := by
  simp only [checkDims, Bool.and_eq_true] at h
  obtain ⟨_, hsz, hz, hs, hp, hr⟩ := h
  refine ⟨of_decide_eq_true hsz, ?_, ?_, ?_, ?_⟩
  · intro r hr'
    exact of_decide_eq_true (allBelow_iff.mp hz r hr')
  · intro r hr'
    exact of_decide_eq_true (allBelow_iff.mp hs r hr')
  · intro i hi
    exact of_decide_eq_true (allBelow_iff.mp hp i hi)
  · intro e he
    have := List.all_eq_true.mp hr e he
    simp only [rangeEntryOk, Bool.and_eq_true, decide_eq_true_eq] at this
    exact ⟨this.1.1.2, this.1.2, this.2⟩

/-- What the theorems need from section C. -/
theorem checkLookups_facts {c : RawPlonkCase} (h : checkLookups c = true) :
    ∀ e ∈ c.rangeMap.toList, ∀ r, r < c.numRows →
      c.fx e.tbl r = (if r < 2 ^ e.bits then r else 2 ^ e.bits - 1) ∧
      (c.fx e.sel r = 0 ∨ c.fx e.sel r = 1) ∧
      (c.fx e.sel r = 1 → c.adv c.colA r < 2 ^ e.bits) := by
  intro e he r hr
  simp only [checkLookups, Bool.and_eq_true] at h
  have := (Bool.and_eq_true _ _).mp (List.all_eq_true.mp h.2 e he)
  have := allBelow_iff.mp this.2 r hr
  simpa only [Bool.and_eq_true, decide_eq_true_eq, and_assoc] using this

/-- What the theorems need from section D. -/
theorem checkCopies_facts {c : RawPlonkCase} (h : checkCopies c = true) :
    ∀ cp ∈ c.copies.toList,
      CopyEndpointOk c cp.1 ∧ CopyEndpointOk c cp.2 ∧ rawCellVal c cp.1 = rawCellVal c cp.2 := by
  intro cp hcp
  have := List.all_eq_true.mp h cp hcp
  simp only [Bool.and_eq_true, decide_eq_true_eq] at this
  exact ⟨endpointOk_sound this.1.1, endpointOk_sound this.1.2, this.2⟩

theorem rawTable_rangeSel {c : RawPlonkCase} {bits : Nat} {e : RawRangeEntry}
    (h : c.rangeFind bits = some e) (r : Nat) : rawTable c (.rangeSel bits) r = c.fx e.sel r := by
  simp [rawTable, h]

theorem rawTable_rangeTable {c : RawPlonkCase} {bits : Nat} {e : RawRangeEntry}
    (h : c.rangeFind bits = some e) (r : Nat) :
    rawTable c (.rangeTable bits) r = c.fx e.tbl r := by
  simp [rawTable, h]

/-- An accepted endpoint is a cell `resolve_cell` resolves, or a public-input row. -/
theorem copyEndpointOk_toCellRef {c : RawPlonkCase} {e : RawCellRef} (h : CopyEndpointOk c e) :
    ((toCellRef c e).col = .instance ∧ (toCellRef c e).row < c.numPub) ∨
      ((toCellRef c e).col.isRegion = true ∧ (toCellRef c e).row < c.numRows) := by
  obtain ⟨k, col, row⟩ := e
  rcases h with ⟨hk, hcol, hrow⟩ | ⟨hk, _, hrow, _⟩ | ⟨hk, _, hrow⟩
  · simp only at hk hcol hrow
    subst hk
    refine Or.inr ⟨?_, hrow⟩
    simp only [toCellRef, toPlonkCol]
    rcases hcol with h1 | h1
    · simp [h1, PlonkCol.isRegion]
    · rw [h1]
      by_cases h2 : c.zeroF = c.constF <;> simp [h2, PlonkCol.isRegion]
  · simp only at hk hrow
    subst hk
    refine Or.inr ⟨?_, hrow⟩
    simp only [toCellRef, toPlonkCol]
    repeat' split
    all_goals rfl
  · simp only at hk hrow
    subst hk
    exact Or.inl ⟨rfl, hrow⟩

section Certificates

variable {p : Nat} [FactPrime p] {c : RawPlonkCase}

/-- The assignment table of the case over `Fp p`. -/
def toFpPlonkTable (p : Nat) [FactPrime p] (c : RawPlonkCase) : Table (Fp p) :=
  fun col r => Fp.ofNat p (rawTable c col r)

/-- The compiled circuit of the case: its fixed columns, copy constraints and range
lookups. -/
def toFpPlonkCirc (p : Nat) [FactPrime p] (c : RawPlonkCase) : PlonkishCircuit (Fp p) where
  numRows := c.numRows
  fixedVal := toFpPlonkTable p c
  copies := c.copies.toList.map (toCopy c)
  rangeLookups := c.rangeMap.toList.map (fun e => e.bits)

/-- The public-input vector of the case. -/
def toFpPubInputs (p : Nat) [FactPrime p] (c : RawPlonkCase) : List (Fp p) :=
  c.publicInputs.toList.map (Fp.ofNat p)

/-- A case accepted by the checker is a satisfying table of its `PlonkishSystem`:
`PlonkishSystem::verify` holds in the model. -/
theorem fastCheckPlonkCase_plonkSat (h : fastCheckPlonkCase p c = true) :
    PlonkSat (toFpPlonkCirc p c) (toFpPlonkTable p c) := by
  obtain ⟨hd, hg, hl, hc, _, _⟩ := fastCheckPlonkCase_parts h
  obtain ⟨_, hzero, hsb, _, hrange⟩ := checkDims_facts hd
  have hlk := checkLookups_facts hl
  have hcp := checkCopies_facts hc
  refine ⟨⟨fun _ _ _ _ => rfl, ?_⟩, ?_, ?_, ?_⟩
  · intro r hr
    show Fp.ofNat p (c.fx c.zeroF r) = 0
    rw [hzero r hr]
    exact Fp.ofNat_zero
  · intro r hr
    show Fp.ofNat p (c.fx c.sArith r) *
      (Fp.ofNat p (c.adv c.colA r) * Fp.ofNat p (c.adv c.colB r) + Fp.ofNat p (c.adv c.colC r) -
        Fp.ofNat p (c.adv c.colD r)) = 0
    rcases hsb r hr with h0 | h1
    · rw [h0, Fp.ofNat_zero, PrimeField.zero_mul]
    · simp only [checkGates, Bool.and_eq_true] at hg
      have hev : evalArithGate p c r = 0 := of_decide_eq_true (allBelow_iff.mp hg.2.2 r hr)
      unfold evalArithGate at hev
      rw [h1, Nat.one_mul] at hev
      have hz := ofNat_eq_zero_of_mod hev
      rw [Fp.ofNat_add, Fp.ofNat_add, Fp.ofNat_mul, ofNat_sub_mod_eq_neg] at hz
      rw [h1, Fp.ofNat_one]
      grind
  · intro cp hcp'
    obtain ⟨rc, hrc, rfl⟩ := List.mem_map.mp hcp'
    show Fp.ofNat p (rawCellVal c rc.1) = Fp.ofNat p (rawCellVal c rc.2)
    rw [(hcp rc hrc).2.2]
  · intro bits hb r hr hne
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hb
    obtain ⟨hfind, hfit, _⟩ := hrange e he
    obtain ⟨_, hsel, hin⟩ := hlk e he r hr
    have hne' : Fp.ofNat p (c.fx e.sel r) ≠ 0 := by
      rw [← rawTable_rangeSel hfind r]; exact hne
    have hone : c.fx e.sel r = 1 := by
      rcases hsel with h0 | h1
      · exact absurd (by rw [h0]; exact Fp.ofNat_zero) hne'
      · exact h1
    have hlt := hin hone
    have htr : c.adv c.colA r < c.numRows := Nat.lt_of_lt_of_le hlt hfit
    refine ⟨c.adv c.colA r, htr, ?_⟩
    show Fp.ofNat p (c.adv c.colA r) = Fp.ofNat p (rawTable c (.rangeTable e.bits) (c.adv c.colA r))
    rw [rawTable_rangeTable hfind, (hlk e he _ htr).1]
    simp [hlt]

/-- A case accepted by the checker meets the conditions under which `synthesize` returns
`Ok`: every copy endpoint resolves (or is a public-input row), range tables fit and are
finalized, range selectors are boolean. -/
theorem fastCheckPlonkCase_halo2Synthesizable (h : fastCheckPlonkCase p c = true) :
    Halo2Synthesizable p (toFpPlonkCirc p c) c.numPub := by
  obtain ⟨hd, _, hl, hc, _, _⟩ := fastCheckPlonkCase_parts h
  obtain ⟨_, _, _, _, hrange⟩ := checkDims_facts hd
  have hlk := checkLookups_facts hl
  have hcp := checkCopies_facts hc
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro cp hcp'
    obtain ⟨rc, hrc, rfl⟩ := List.mem_map.mp hcp'
    obtain ⟨h1, h2, _⟩ := hcp rc hrc
    exact ⟨copyEndpointOk_toCellRef h1, copyEndpointOk_toCellRef h2⟩
  · intro bits hb
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hb
    exact (hrange e he).2.1
  · intro bits hb
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hb
    obtain ⟨hfind, hfit, _⟩ := hrange e he
    constructor
    · intro i hi
      show Fp.ofNat p (rawTable c (.rangeTable e.bits) i) = Fp.ofNat p i
      rw [rawTable_rangeTable hfind, (hlk e he i (Nat.lt_of_lt_of_le hi hfit)).1]
      simp [hi]
    · intro r hr1 hr2
      show Fp.ofNat p (rawTable c (.rangeTable e.bits) r) = Fp.ofNat p (2 ^ e.bits - 1)
      rw [rawTable_rangeTable hfind, (hlk e he r hr2).1]
      simp [show ¬ r < 2 ^ e.bits by omega]
  · intro bits hb r hr
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hb
    obtain ⟨hfind, _, _⟩ := hrange e he
    show Fp.ofNat p (rawTable c (.rangeSel e.bits) r) = 0 ∨
      Fp.ofNat p (rawTable c (.rangeSel e.bits) r) = 1
    rw [rawTable_rangeSel hfind]
    rcases (hlk e he r hr).2.1 with h0 | h1
    · exact Or.inl (by rw [h0]; exact Fp.ofNat_zero)
    · exact Or.inr (by rw [h1]; exact Fp.ofNat_one)

theorem toFpPubInputs_length (h : fastCheckPlonkCase p c = true) :
    (toFpPubInputs p c).length = c.numPub := by
  have := (checkDims_facts (fastCheckPlonkCase_parts h).1).1
  simp [toFpPubInputs, this]

/-- The instance column of the table is the public-input vector. -/
theorem fastCheckPlonkCase_instanceMatches (h : fastCheckPlonkCase p c = true) :
    InstanceMatches (toFpPlonkTable p c) (toFpPubInputs p c) := by
  obtain ⟨hsz, _, _, hpub, _⟩ := checkDims_facts (fastCheckPlonkCase_parts h).1
  intro i hi
  have hi' : i < c.publicInputs.size := by simpa [toFpPubInputs] using hi
  show Fp.ofNat p (c.ins c.colInst i) = _
  rw [← hpub i (hsz ▸ hi')]
  simp [toFpPubInputs, RawPlonkCase.pub, hi']

/-- End-to-end: the advice columns of an accepted case, with its public inputs, satisfy the
Halo2 circuit `synthesize` lays out for the prover (`halo2Translation_sound_complete`). -/
theorem fastCheckPlonkCase_halo2_equiv (h : fastCheckPlonkCase p c = true) :
    Halo2Sat (halo2Synthesize p true (toFpPlonkCirc p c)) (toFpPlonkTable p c)
        (toFpPubInputs p c) ∧
      InstanceMatches (toFpPlonkTable p c) (toFpPubInputs p c) := by
  have hsyn := fastCheckPlonkCase_halo2Synthesizable h
  rw [← toFpPubInputs_length h] at hsyn
  have hinst := fastCheckPlonkCase_instanceMatches h
  have := (halo2Translation_sound_complete (toFpPlonkCirc p c) (toFpPlonkTable p c)
    (toFpPubInputs p c) hsyn).mpr ⟨fastCheckPlonkCase_plonkSat h, hinst⟩
  exact ⟨this.1, hinst⟩

/-- The same statement against the circuit the verifying key is generated from
(`halo2Keygen_eq_prover`: keygen and prover synthesize the same structure). -/
theorem fastCheckPlonkCase_halo2_keygen (h : fastCheckPlonkCase p c = true) :
    Halo2Sat (halo2Synthesize p false (toFpPlonkCirc p c)) (toFpPlonkTable p c)
      (toFpPubInputs p c) := by
  rw [halo2Keygen_eq_prover]
  exact (fastCheckPlonkCase_halo2_equiv h).1

/-- Exact `constrain_instance` coverage of the traced Halo2 synthesis: every public input
is bound by some `constrain_instance`, and every binding targets the instance column on a
public-input row. -/
theorem fastCheckPlonkCase_instanceCoverage {p : Nat} {c : RawPlonkCase}
    (h : fastCheckPlonkCase p c = true) :
    (∀ i, i < c.numPub → ∃ cell, (cell, c.h2ColInst, i) ∈ c.h2Inst.toList) ∧
    (∀ cell ic ir, (cell, ic, ir) ∈ c.h2Inst.toList → ic = c.h2ColInst ∧ ir < c.numPub) := by
  have hi := (fastCheckPlonkCase_parts h).2.2.2.2.2
  simp only [checkInstCoverage, instCoverageOn, Bool.and_eq_true] at hi
  constructor
  · intro i hlt
    obtain ⟨⟨cell, ic, ir⟩, hmem, hp⟩ := List.any_eq_true.mp (allBelow_iff.mp hi.2 i hlt)
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hp
    obtain ⟨rfl, rfl⟩ := hp
    exact ⟨cell, hmem⟩
  · intro cell ic ir hmem
    have := List.all_eq_true.mp hi.1 _ hmem
    simp only [Bool.and_eq_true, decide_eq_true_eq] at this
    exact ⟨this.1.1.1, this.1.1.2⟩

/-- Every `constrain_instance` binding of the trace holds on the traced assignment: the
bound region (or bridge) cell carries the public input of its instance row. -/
theorem fastCheckPlonkCase_instanceBindings {p : Nat} {c : RawPlonkCase}
    (h : fastCheckPlonkCase p c = true) :
    ∀ cell ic ir, (cell, ic, ir) ∈ c.h2Inst.toList →
      h2InstCellOk c cell = true ∧ h2CellVal c cell = c.pub ir := by
  have hi := (fastCheckPlonkCase_parts h).2.2.2.2.2
  simp only [checkInstCoverage, instCoverageOn, Bool.and_eq_true] at hi
  intro cell ic ir hmem
  have := List.all_eq_true.mp hi.1 _ hmem
  simp only [Bool.and_eq_true, decide_eq_true_eq] at this
  exact ⟨this.1.2, this.2⟩

/-- No orphan copies: every endpoint of every copy constraint is an equality-enabled,
resolvable column within bounds (`< numRows` in the region, `< numPub` on the instance
column), advice endpoints sit on constrained rows, and the two cells agree. -/
theorem fastCheckPlonkCase_noOrphanCopies {p : Nat} {c : RawPlonkCase}
    (h : fastCheckPlonkCase p c = true) :
    ∀ cp ∈ c.copies.toList,
      CopyEndpointOk c cp.1 ∧ CopyEndpointOk c cp.2 ∧ rawCellVal c cp.1 = rawCellVal c cp.2 :=
  checkCopies_facts (fastCheckPlonkCase_parts h).2.2.2.1

/-- The single gate of the `PlonkishSystem` and the single gate of the Halo2 constraint
system are, as polynomials over `Fp p`, the arithmetic gate `s * (a * b + c - d)` over the
role columns — whatever their parenthesization, term order or coefficient encoding. -/
theorem fastCheckPlonkCase_gatePoly_sound (h : fastCheckPlonkCase p c = true) :
    (∃ e, c.gateExpr? = some e ∧ ∀ ρ : ExprAtom → Fp p,
      evalRawExpr ρ e =
        ρ (.cell .fixed c.sArith 0) *
          (ρ (.cell .advice c.colA 0) * ρ (.cell .advice c.colB 0) + ρ (.cell .advice c.colC 0) -
            ρ (.cell .advice c.colD 0))) ∧
    (∃ e, c.h2GateExpr? = some e ∧ ∀ ρ : ExprAtom → Fp p,
      evalRawExpr ρ e =
        ρ (.sel 0) *
          (ρ (.cell .advice c.h2ColA 0) * ρ (.cell .advice c.h2ColB 0) +
            ρ (.cell .advice c.h2ColC 0) - ρ (.cell .advice c.h2ColD 0))) := by
  obtain ⟨_, hg, _, _, hh, _⟩ := fastCheckPlonkCase_parts h
  simp only [checkGates, Bool.and_eq_true] at hg
  simp only [checkHalo2, Bool.and_eq_true] at hh
  constructor
  · obtain ⟨e, he, hev⟩ := polyMatches_sound (p := p) hg.2.1
    exact ⟨e, he, fun ρ => by rw [hev ρ, plonkCanonGate, evalRawExpr_canonArith]; rfl⟩
  · obtain ⟨e, he, hev⟩ := polyMatches_sound (p := p) hh.2.2.1
    exact ⟨e, he, fun ρ => by rw [hev ρ, h2CanonGate, evalRawExpr_canonArith]; rfl⟩

/-- Every Halo2 `lookup_any` argument is, as polynomials over `Fp p`, the pair
`(range_sel * col_a, range_table)` of its bit-width. -/
theorem fastCheckPlonkCase_h2LookupPoly_sound (h : fastCheckPlonkCase p c = true) :
    c.h2Lookups.size = c.rangeMap.size ∧
    ∀ i, i < c.rangeMap.size →
      (∃ e, c.h2LookupIn? i = some e ∧ ∀ ρ : ExprAtom → Fp p,
        evalRawExpr ρ e =
          ρ (.cell .fixed (c.h2RangeCols.getD i default).sel 0) * ρ (.cell .advice c.h2ColA 0)) ∧
      (∃ e, c.h2LookupTbl? i = some e ∧ ∀ ρ : ExprAtom → Fp p,
        evalRawExpr ρ e = ρ (.cell .fixed (c.h2RangeCols.getD i default).tbl 0)) := by
  obtain ⟨_, _, _, _, hh, _⟩ := fastCheckPlonkCase_parts h
  simp only [checkHalo2, Bool.and_eq_true] at hh
  refine ⟨of_decide_eq_true hh.2.2.2.1, fun i hi => ?_⟩
  have := allBelow_iff.mp hh.2.2.2.2 i hi
  simp only [Bool.and_eq_true] at this
  obtain ⟨e₁, he₁, hev₁⟩ := polyMatches_sound (p := p) this.1
  obtain ⟨e₂, he₂, hev₂⟩ := polyMatches_sound (p := p) this.2
  exact ⟨⟨e₁, he₁, fun ρ => by rw [hev₁ ρ]; rfl⟩, ⟨e₂, he₂, fun ρ => by rw [hev₂ ρ]; rfl⟩⟩

/-- Range lookups are sound: on every active row of a `bits`-bit range lookup, `col_a` is
below `2 ^ bits` — on the wire and canonically in `Fp p`
(`finalizeLookupTable_sound`). -/
theorem fastCheckPlonkCase_rangeSound (h : fastCheckPlonkCase p c = true) :
    (∀ e ∈ c.rangeMap.toList, ∀ r, r < c.numRows → c.fx e.sel r = 1 →
      c.adv c.colA r < 2 ^ e.bits) ∧
    (∀ bits ∈ (toFpPlonkCirc p c).rangeLookups, ∀ r, r < c.numRows →
      toFpPlonkTable p c (.rangeSel bits) r ≠ 0 → (toFpPlonkTable p c .a r).val < 2 ^ bits) := by
  obtain ⟨hd, _, hl, _, _, _⟩ := fastCheckPlonkCase_parts h
  obtain ⟨_, _, _, _, hrange⟩ := checkDims_facts hd
  have hlk := checkLookups_facts hl
  have hsyn := fastCheckPlonkCase_halo2Synthesizable h
  refine ⟨fun e he r hr => (hlk e he r hr).2.2, fun bits hb r hr hact => ?_⟩
  have hp : 2 ^ bits ≤ p := by
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hb
    exact Nat.le_of_lt (hrange e he).2.2
  exact finalizeLookupTable_sound (toFpPlonkCirc p c) (toFpPlonkTable p c) bits
    (fastCheckPlonkCase_plonkSat h) hb (hsyn.tables_final bits hb) (hsyn.tables_fit bits hb) hp
    r hr hact

end Certificates

end Achronyme.Bridge
