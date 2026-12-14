import Achronyme.Bridge.SpecCheck

/-!
  `spec-check` — translation validation of the R1CS gadgets emitted by the Rust compiler.

  Reads from stdin (blank lines and lines starting with `#` are ignored):

      PRIME <decimal_p>
      CASE <name> <kind> <params...> | <lc> | ...
      C <a_lc> | <b_lc> | <c_lc>
      ...
      END

  For every `CASE` it builds the Lean specification (`GadgetCase.spec`) and decides
  `rawSystemCanonEq p emitted spec` (`GadgetCase.check`). Exit code: `0` when every case
  matches, `1` when some case differs, `2` on malformed input.

  The parser works on `List Char` only, so that it does not depend on the `String` API.
-/

open Achronyme.R1CS Achronyme.Bridge

namespace SpecCheckCLI

/-- Split on a separator character (always returns at least one piece). -/
def splitOn (sep : Char) (cs : List Char) : List (List Char) :=
  cs.foldr
    (fun c acc =>
      if c = sep then [] :: acc
      else
        match acc with
        | [] => [[c]]
        | h :: t => (c :: h) :: t)
    [[]]

def isWs (c : Char) : Bool := c = ' ' || c = '\t' || c = '\r' || c = '\n'

/-- Whitespace-separated tokens. -/
def tokens (cs : List Char) : List (List Char) :=
  ((splitOn ' ' (cs.map (fun c => if isWs c then ' ' else c))).filter (fun t => !t.isEmpty))

def str (cs : List Char) : String := String.ofList cs

def parseNat (what : String) (cs : List Char) : Except String Nat :=
  if cs.isEmpty then .error s!"expected {what}, found nothing"
  else
    match cs.foldl
        (fun acc c => acc.bind (fun n => if c.isDigit then some (n * 10 + (c.toNat - 48)) else none))
        (some 0) with
    | some n => .ok n
    | none => .error s!"expected {what} (decimal natural), found '{str cs}'"

def parseBool (what : String) (cs : List Char) : Except String Bool :=
  if cs = ['0'] then .ok false
  else if cs = ['1'] then .ok true
  else .error s!"expected {what} (0 or 1), found '{str cs}'"

/-- `-` for the empty list, otherwise comma-separated variable indices. -/
def parseVarList (what : String) (cs : List Char) : Except String (List Var) :=
  if cs = ['-'] then .ok []
  else (splitOn ',' cs).mapM (parseNat what)

def parseTerm (cs : List Char) : Except String RawTerm :=
  match splitOn ':' cs with
  | [v, c] => do
    let v ← parseNat "variable index" v
    let c ← parseNat "coefficient" c
    pure (v, c)
  | _ => .error s!"expected term 'var:coeff', found '{str cs}'"

/-- `0` for the empty linear combination, otherwise space-separated `var:coeff` terms. -/
def parseLC (cs : List Char) : Except String RawLC :=
  match tokens cs with
  | [] => .error "empty linear combination (write '0')"
  | [['0']] => .ok []
  | ts => ts.mapM parseTerm

def showLC (lc : RawLC) : String :=
  if lc.isEmpty then "0"
  else " ".intercalate (lc.map (fun t => s!"{t.1}:{t.2}"))

def showConstraint (p : Nat) (c : RawConstraint) : String :=
  s!"{showLC (rawNormalize p c.1)} | {showLC (rawNormalize p c.2.1)} | {showLC (rawNormalize p c.2.2)}"

def expectLen (what : String) (l : List Var) (n : Nat) : Except String Unit :=
  if l.length = n then .ok ()
  else .error s!"{what}: expected {n} variable(s), found {l.length}"

/-- Build the gadget instance from the `<kind> <params...>` tokens and the `|` segments. -/
def parseCase (kind : String) (params : List (List Char)) (lcs : List RawLC) :
    Except String GadgetCase :=
  match kind, params, lcs with
  | "is_zero", [inv, eq], [diff] => do
    pure (.isZero (← parseNat "invVar" inv) (← parseNat "eqVar" eq) diff)
  | "mux", [e, sel], [c, t, el] => do
    pure (.mux (← parseBool "enforceBool" e) (← parseNat "selVar" sel) c t el)
  | "mux_mat", [e, cm, dm, sel], [c, t, el] => do
    pure (.muxMat (← parseBool "enforceBool" e) (← parseNat "condMatVar" cm)
      (← parseNat "diffMatVar" dm) (← parseNat "selVar" sel) c t el)
  | "range_check", [bits], [val] => do
    pure (.rangeCheck (← parseVarList "bit variable" bits) val)
  | "decompose", [src, bits], [val] => do
    pure (.decompose (← parseNat "srcVar" src) (← parseVarList "bit variable" bits) val)
  | "is_lt_bounded", [n, dm, low, top], [a, b] => do
    let n ← parseNat "n" n
    let low ← parseVarList "bit variable" low
    expectLen "is_lt_bounded low bits" low n
    pure (.isLtBounded n (← parseNat "diffMatVar" dm) low (← parseNat "topBit" top) a b)
  | "is_le_bounded", [n, dm, low, top], [a, b] => do
    let n ← parseNat "n" n
    let low ← parseVarList "bit variable" low
    expectLen "is_le_bounded low bits" low n
    pure (.isLeBounded n (← parseNat "diffMatVar" dm) low (← parseNat "topBit" top) a b)
  | "int_divmod", [q, r, bq, dSrc, qBits, rBits, dBits], [a, b] => do
    let qBits ← parseVarList "bit variable" qBits
    let rBits ← parseVarList "bit variable" rBits
    let dBits ← parseVarList "bit variable" dBits
    expectLen "int_divmod rBits (must match qBits)" rBits qBits.length
    expectLen "int_divmod dBits (must match qBits)" dBits qBits.length
    pure (.intDivMod (← parseNat "qVar" q) (← parseNat "rVar" r) (← parseNat "bqVar" bq)
      (← parseNat "dSrcVar" dSrc) qBits rBits dBits a b)
  | "not", [e], [op] => do
    pure (.not (← parseBool "enforceBool" e) op)
  | "and", [el, er, out], [l, r] => do
    pure (.and (← parseBool "enforceLhs" el) (← parseBool "enforceRhs" er)
      (← parseNat "outVar" out) l r)
  | "or", [el, er, prod], [l, r] => do
    pure (.or (← parseBool "enforceLhs" el) (← parseBool "enforceRhs" er)
      (← parseNat "prodVar" prod) l r)
  | "assert", [e], [op] => do
    pure (.assert (← parseBool "enforceBool" e) op)
  | _, _, _ =>
    .error s!"unknown kind '{kind}' or wrong arity ({params.length} parameter(s), {lcs.length} linear combination(s))"

/-- First position where the two systems differ canonically. -/
def firstMismatch (p : Nat) : Nat → RawSystem → RawSystem → Option (Nat × RawConstraint × RawConstraint)
  | i, c₁ :: s₁, c₂ :: s₂ =>
    if rawConstraintCanonEq p c₁ c₂ then firstMismatch p (i + 1) s₁ s₂ else some (i, c₁, c₂)
  | _, _, _ => none

/-- An open `CASE` block. -/
structure OpenCase where
  name : String
  kind : String
  gadget : GadgetCase
  emitted : Array RawConstraint

structure State where
  prime : Option Nat := none
  cur : Option OpenCase := none
  total : Nat := 0
  failed : Nat := 0

/-- Check a finished case, reporting a mismatch on stdout. Returns `true` when it passes. -/
def finishCase (p : Nat) (c : OpenCase) : IO Bool := do
  let emitted := c.emitted.toList
  if c.gadget.check p emitted then
    return true
  let spec := c.gadget.spec p
  if emitted.length ≠ spec.length then
    IO.println s!"FAIL: case {c.name} ({c.kind}): constraint count differs: emitted {emitted.length}, expected {spec.length}"
  match firstMismatch p 0 emitted spec with
  | some (i, e, s) =>
    IO.println s!"FAIL: case {c.name} ({c.kind}): constraint #{i} differs (canonical forms mod p)"
    IO.println s!"  emitted : {showConstraint p e}"
    IO.println s!"  expected: {showConstraint p s}"
  | none => pure ()
  return false

def step (st : State) (line : String) : ExceptT String IO State := do
  let cs := line.toList
  match tokens cs with
  | [] => return st
  | head :: rest =>
    if head.head? = some '#' then return st
    match str head with
    | "PRIME" =>
      if st.cur.isSome then throw "PRIME inside an open CASE"
      match rest with
      | [n] =>
        let p ← liftExcept (parseNat "prime modulus" n)
        if p < 2 then throw "PRIME must be at least 2"
        return { st with prime := some p }
      | _ => throw "expected 'PRIME <decimal_p>'"
    | "CASE" =>
      if st.cur.isSome then throw "CASE inside an open CASE (missing END)"
      if st.prime.isNone then throw "CASE before PRIME"
      match splitOn '|' cs with
      | [] => throw "empty CASE line"
      | hd :: segs =>
        match tokens hd with
        | _ :: name :: kind :: params =>
          let lcs ← liftExcept (segs.mapM parseLC)
          let gadget ← liftExcept (parseCase (str kind) params lcs)
          return { st with
            cur := some { name := str name, kind := str kind, gadget, emitted := #[] } }
        | _ => throw "expected 'CASE <name> <kind> <params...> | <lc> | ...'"
    | "C" =>
      match st.cur with
      | none => throw "C line outside of a CASE"
      | some c =>
        match splitOn '|' (cs.dropWhile isWs |>.drop 1) with
        | [a, b, cc] =>
          let a ← liftExcept (parseLC a)
          let b ← liftExcept (parseLC b)
          let cc ← liftExcept (parseLC cc)
          return { st with cur := some { c with emitted := c.emitted.push (a, b, cc) } }
        | _ => throw "expected 'C <a_lc> | <b_lc> | <c_lc>'"
    | "END" =>
      match st.cur, st.prime with
      | some c, some p =>
        let ok ← finishCase p c
        return { st with
          cur := none, total := st.total + 1, failed := st.failed + (if ok then 0 else 1) }
      | _, _ => throw "END without an open CASE"
    | other => throw s!"unknown directive '{other}'"
where
  liftExcept {α : Type} (e : Except String α) : ExceptT String IO α :=
    match e with
    | .ok a => pure a
    | .error m => throw m

partial def loop (stdin : IO.FS.Stream) (st : State) (lineNo : Nat) : IO (Except String State) := do
  let line ← stdin.getLine
  if line.isEmpty then
    return .ok st
  match ← (step st line).run with
  | .ok st' => loop stdin st' (lineNo + 1)
  | .error m => return .error s!"line {lineNo}: {m}"

end SpecCheckCLI

def main : IO UInt32 := do
  let stdin ← IO.getStdin
  match ← SpecCheckCLI.loop stdin {} 1 with
  | .error m =>
    IO.eprintln s!"ERROR: {m}"
    return 2
  | .ok st =>
    if st.cur.isSome then
      IO.eprintln "ERROR: unexpected end of input inside a CASE (missing END)"
      return 2
    if st.total = 0 then
      IO.eprintln "ERROR: no CASE found in input"
      return 2
    if st.failed = 0 then
      IO.println s!"OK: verified {st.total} gadget case(s)"
      return 0
    IO.println s!"FAILED: {st.failed} of {st.total} gadget case(s) differ from their specification"
    return 1
