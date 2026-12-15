/-
  Phase 2B — `ir-check`: syntax of the SSA IR.

  A first-order, field-independent model of every `Instruction<F>` variant of
  `ir-core/src/types/instruction.rs` (constants are carried as naturals and reduced by
  the semantics), together with the syntactic helpers the IR passes rely on:
  `result_var`, `extra_result_vars`, `operands`, `is_dce_eliminable`, the `CseKey` of
  `ir/src/passes/cse.rs`, operand rewriting and the ordered list of public inputs.
-/

namespace Achronyme.IR

/-- The 25 variants of `Instruction<F>` (`ir-core/src/types/instruction.rs`).
`AssertEq` / `Assert` messages and the Artik program bytes carry no constraint and are
dropped (the program is identified by a 64-bit hash). -/
inductive FastIRInst where
  | const (r : Nat) (val : Nat)
  | input (r : Nat) (isPub : Bool) (name : String)
  | add (r lhs rhs : Nat)
  | sub (r lhs rhs : Nat)
  | mul (r lhs rhs : Nat)
  | div (r lhs rhs : Nat)
  | neg (r op : Nat)
  | mux (r cond ifTrue ifFalse : Nat)
  | poseidonHash (r left right : Nat)
  | not (r op : Nat)
  | and (r lhs rhs : Nat)
  | or (r lhs rhs : Nat)
  | isEq (r lhs rhs : Nat)
  | isNeq (r lhs rhs : Nat)
  | isLt (r lhs rhs : Nat)
  | isLe (r lhs rhs : Nat)
  | isLtBounded (r lhs rhs bw : Nat)
  | isLeBounded (r lhs rhs bw : Nat)
  | intDiv (r lhs rhs maxBits : Nat)
  | intMod (r lhs rhs maxBits : Nat)
  | assertEq (r lhs rhs : Nat)
  | assert (r op : Nat)
  | rangeCheck (r op bits : Nat)
  | decompose (r op numBits : Nat) (bitResults : Array Nat)
  | witnessCall (outputs : Array Nat) (inputs : Array Nat) (progHash : UInt64)
  deriving DecidableEq, Repr, Inhabited

namespace FastIRInst

/-- `Instruction::result_var` (`outputs[0]` for a witness call). -/
def resultVar : FastIRInst → Nat
  | .const r _ | .input r _ _ | .add r _ _ | .sub r _ _ | .mul r _ _ | .div r _ _
  | .neg r _ | .mux r _ _ _ | .poseidonHash r _ _ | .not r _ | .and r _ _ | .or r _ _
  | .isEq r _ _ | .isNeq r _ _ | .isLt r _ _ | .isLe r _ _ | .isLtBounded r _ _ _
  | .isLeBounded r _ _ _ | .intDiv r _ _ _ | .intMod r _ _ _ | .assertEq r _ _
  | .assert r _ | .rangeCheck r _ _ | .decompose r _ _ _ => r
  | .witnessCall outputs _ _ => outputs[0]?.getD 0

/-- Every variable an instruction defines: `result_var` plus `extra_result_vars`. -/
def definedVars : FastIRInst → List Nat
  | .decompose r _ _ bitResults => r :: bitResults.toList
  | .witnessCall outputs _ _ => outputs.toList
  | .const r _ | .input r _ _ | .add r _ _ | .sub r _ _ | .mul r _ _ | .div r _ _
  | .neg r _ | .mux r _ _ _ | .poseidonHash r _ _ | .not r _ | .and r _ _ | .or r _ _
  | .isEq r _ _ | .isNeq r _ _ | .isLt r _ _ | .isLe r _ _ | .isLtBounded r _ _ _
  | .isLeBounded r _ _ _ | .intDiv r _ _ _ | .intMod r _ _ _ | .assertEq r _ _
  | .assert r _ | .rangeCheck r _ _ => [r]

/-- `Instruction::operands`: the variables an instruction reads. -/
def operands : FastIRInst → List Nat
  | .const _ _ | .input _ _ _ => []
  | .add _ a b | .sub _ a b | .mul _ a b | .div _ a b | .poseidonHash _ a b
  | .and _ a b | .or _ a b | .isEq _ a b | .isNeq _ a b | .isLt _ a b | .isLe _ a b
  | .isLtBounded _ a b _ | .isLeBounded _ a b _ | .intDiv _ a b _ | .intMod _ a b _
  | .assertEq _ a b => [a, b]
  | .neg _ a | .not _ a | .assert _ a | .rangeCheck _ a _ | .decompose _ a _ _ => [a]
  | .mux _ c t f => [c, t, f]
  | .witnessCall _ inputs _ => inputs.toList

/-- `Instruction::is_dce_eliminable`: total instructions with no operand constraint. -/
def isDceEliminable : FastIRInst → Bool
  | .const _ _ | .add _ _ _ | .sub _ _ _ | .mul _ _ _ | .neg _ _ | .isEq _ _ _
  | .isNeq _ _ _ | .poseidonHash _ _ _ => true
  | _ => false

/-- Rewrite every operand through `rep` (`cse.rs`, `rewrite_operands`); defined variables
are left alone. -/
def rewriteOperands (rep : Nat → Nat) : FastIRInst → FastIRInst
  | .const r v => .const r v
  | .input r pub name => .input r pub name
  | .add r a b => .add r (rep a) (rep b)
  | .sub r a b => .sub r (rep a) (rep b)
  | .mul r a b => .mul r (rep a) (rep b)
  | .div r a b => .div r (rep a) (rep b)
  | .neg r a => .neg r (rep a)
  | .mux r c t f => .mux r (rep c) (rep t) (rep f)
  | .poseidonHash r a b => .poseidonHash r (rep a) (rep b)
  | .not r a => .not r (rep a)
  | .and r a b => .and r (rep a) (rep b)
  | .or r a b => .or r (rep a) (rep b)
  | .isEq r a b => .isEq r (rep a) (rep b)
  | .isNeq r a b => .isNeq r (rep a) (rep b)
  | .isLt r a b => .isLt r (rep a) (rep b)
  | .isLe r a b => .isLe r (rep a) (rep b)
  | .isLtBounded r a b bw => .isLtBounded r (rep a) (rep b) bw
  | .isLeBounded r a b bw => .isLeBounded r (rep a) (rep b) bw
  | .intDiv r a b mb => .intDiv r (rep a) (rep b) mb
  | .intMod r a b mb => .intMod r (rep a) (rep b) mb
  | .assertEq r a b => .assertEq r (rep a) (rep b)
  | .assert r a => .assert r (rep a)
  | .rangeCheck r a bits => .rangeCheck r (rep a) bits
  | .decompose r a n bitResults => .decompose r (rep a) n bitResults
  | .witnessCall outputs inputs h => .witnessCall outputs (inputs.map rep) h

end FastIRInst

/-- `CseKey` of `ir/src/passes/cse.rs:18-37`: the 18 pure, non-constant computations. -/
inductive CseKey where
  | add (a b : Nat)
  | sub (a b : Nat)
  | mul (a b : Nat)
  | div (a b : Nat)
  | neg (a : Nat)
  | mux (c t f : Nat)
  | poseidonHash (a b : Nat)
  | not (a : Nat)
  | and (a b : Nat)
  | or (a b : Nat)
  | isEq (a b : Nat)
  | isNeq (a b : Nat)
  | isLt (a b : Nat)
  | isLe (a b : Nat)
  | isLtBounded (a b bw : Nat)
  | isLeBounded (a b bw : Nat)
  | intDiv (a b mb : Nat)
  | intMod (a b mb : Nat)
  deriving DecidableEq, Repr, Inhabited

namespace CseKey

/-- Canonicalize a key through `f` (`cse.rs`, `canonicalize_key`). -/
def map (f : Nat → Nat) : CseKey → CseKey
  | .add a b => .add (f a) (f b)
  | .sub a b => .sub (f a) (f b)
  | .mul a b => .mul (f a) (f b)
  | .div a b => .div (f a) (f b)
  | .neg a => .neg (f a)
  | .mux c t e => .mux (f c) (f t) (f e)
  | .poseidonHash a b => .poseidonHash (f a) (f b)
  | .not a => .not (f a)
  | .and a b => .and (f a) (f b)
  | .or a b => .or (f a) (f b)
  | .isEq a b => .isEq (f a) (f b)
  | .isNeq a b => .isNeq (f a) (f b)
  | .isLt a b => .isLt (f a) (f b)
  | .isLe a b => .isLe (f a) (f b)
  | .isLtBounded a b bw => .isLtBounded (f a) (f b) bw
  | .isLeBounded a b bw => .isLeBounded (f a) (f b) bw
  | .intDiv a b mb => .intDiv (f a) (f b) mb
  | .intMod a b mb => .intMod (f a) (f b) mb

/-- The instruction computing key `k` into the variable `r`. -/
def toInst (r : Nat) : CseKey → FastIRInst
  | .add a b => .add r a b
  | .sub a b => .sub r a b
  | .mul a b => .mul r a b
  | .div a b => .div r a b
  | .neg a => .neg r a
  | .mux c t f => .mux r c t f
  | .poseidonHash a b => .poseidonHash r a b
  | .not a => .not r a
  | .and a b => .and r a b
  | .or a b => .or r a b
  | .isEq a b => .isEq r a b
  | .isNeq a b => .isNeq r a b
  | .isLt a b => .isLt r a b
  | .isLe a b => .isLe r a b
  | .isLtBounded a b bw => .isLtBounded r a b bw
  | .isLeBounded a b bw => .isLeBounded r a b bw
  | .intDiv a b mb => .intDiv r a b mb
  | .intMod a b mb => .intMod r a b mb

end CseKey

namespace FastIRInst

/-- `cse_key` followed by `canonicalize_key` through `rep`; `none` for the seven
side-effecting / unique variants. -/
def cseKey? (rep : Nat → Nat) : FastIRInst → Option CseKey
  | .add _ a b => some (.add (rep a) (rep b))
  | .sub _ a b => some (.sub (rep a) (rep b))
  | .mul _ a b => some (.mul (rep a) (rep b))
  | .div _ a b => some (.div (rep a) (rep b))
  | .neg _ a => some (.neg (rep a))
  | .mux _ c t f => some (.mux (rep c) (rep t) (rep f))
  | .poseidonHash _ a b => some (.poseidonHash (rep a) (rep b))
  | .not _ a => some (.not (rep a))
  | .and _ a b => some (.and (rep a) (rep b))
  | .or _ a b => some (.or (rep a) (rep b))
  | .isEq _ a b => some (.isEq (rep a) (rep b))
  | .isNeq _ a b => some (.isNeq (rep a) (rep b))
  | .isLt _ a b => some (.isLt (rep a) (rep b))
  | .isLe _ a b => some (.isLe (rep a) (rep b))
  | .isLtBounded _ a b bw => some (.isLtBounded (rep a) (rep b) bw)
  | .isLeBounded _ a b bw => some (.isLeBounded (rep a) (rep b) bw)
  | .intDiv _ a b mb => some (.intDiv (rep a) (rep b) mb)
  | .intMod _ a b mb => some (.intMod (rep a) (rep b) mb)
  | .const _ _ | .input _ _ _ | .assertEq _ _ _ | .assert _ _ | .rangeCheck _ _ _
  | .decompose _ _ _ _ | .witnessCall _ _ _ => none

/-- `(r, name)` when the instruction declares a public input. -/
def pubInput? : FastIRInst → Option (Nat × String)
  | .input r true name => some (r, name)
  | _ => none

/-! ### Syntactic facts -/

theorem cseKey?_comp (g f : Nat → Nat) (i : FastIRInst) :
    i.cseKey? (fun v => g (f v)) = (i.cseKey? f).map (CseKey.map g) := by
  cases i <;> rfl

/-- An instruction with a key is the key's instruction, up to operand rewriting. -/
theorem toInst_of_cseKey? {rep : Nat → Nat} {i : FastIRInst} {k : CseKey}
    (h : i.cseKey? rep = some k) : k.toInst i.resultVar = i.rewriteOperands rep := by
  cases i <;> simp only [cseKey?, Option.some.injEq, reduceCtorEq] at h <;> subst h <;> rfl

theorem definedVars_of_cseKey? {rep : Nat → Nat} {i : FastIRInst} {k : CseKey}
    (h : i.cseKey? rep = some k) : i.definedVars = [i.resultVar] := by
  cases i <;> simp only [cseKey?, reduceCtorEq] at h <;> rfl

theorem pubInput?_of_cseKey? {rep : Nat → Nat} {i : FastIRInst} {k : CseKey}
    (h : i.cseKey? rep = some k) : i.pubInput? = none := by
  cases i <;> simp only [cseKey?, reduceCtorEq] at h <;> rfl

theorem pubInput?_rewriteOperands (rep : Nat → Nat) (i : FastIRInst) :
    (i.rewriteOperands rep).pubInput? = i.pubInput? := by
  cases i <;> rfl

theorem pubInput?_of_isDceEliminable {i : FastIRInst} (h : i.isDceEliminable = true) :
    i.pubInput? = none := by
  cases i <;> simp only [isDceEliminable, Bool.false_eq_true] at h <;> rfl

/-- A public input defines the variable it declares. -/
theorem pubInput?_eq_some {i : FastIRInst} {r : Nat} {name : String}
    (h : i.pubInput? = some (r, name)) : i = .input r true name := by
  cases i with
  | input r' pub name' =>
    cases pub with
    | false => simp [pubInput?] at h
    | true =>
      simp only [pubInput?, Option.some.injEq, Prod.mk.injEq] at h
      rw [h.1, h.2]
  | _ => simp [pubInput?] at h

end FastIRInst

/-- The public inputs of a program, in declaration order. -/
def publicInputs (prog : Array FastIRInst) : Array (Nat × String) :=
  prog.filterMap FastIRInst.pubInput?

end Achronyme.IR
