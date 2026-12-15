import Achronyme.Bridge.PoseidonCheck

/-!
  `poseidon-check` — translation validation of the Poseidon parameters and R1CS constraints
  produced by the Rust implementation (`constraints::poseidon`, `zkc::R1CSCompiler`).

  Reads from stdin (blank lines and lines starting with `#` are ignored):

      PRIME <decimal_p>

      PARAMS <params_id> <t> <r_f> <r_p> <alpha>
      RC <c0> <c1> ...          # repeatable until END_PARAMS
      MDS <m0> <m1> ...         # repeatable until END_PARAMS
      END_PARAMS

      CASE <name> poseidon_hash <params_id> <n0> <cap_var> <out_var> | <left_lc> | <right_lc>
      C <a_lc> | <b_lc> | <c_lc>
      ...
      END

      CASE <name> poseidon_perm <params_id> <n0> <in_v0> <in_v1> <in_v2> | <out_v0> <out_v1> <out_v2>
      C <a_lc> | <b_lc> | <c_lc>
      ...
      END

      NATIVE <name> <params_id> <left_dec> <right_dec> <expected_dec>

  A linear combination is `0` or space-separated `var:coeff` terms. Every case is decided by
  `rawCheckPoseidonHash` / `rawCheckPoseidonPerm` / `rawCheckPoseidonNative`
  (`Achronyme/Bridge/PoseidonCheck.lean`). A `PRIME` line starts a new section: parameter
  sets declared before it are forgotten.

  Exit code: `0` when every case passes, `1` when some case fails, `2` on malformed input
  or when the input contains no case.
-/

open Achronyme.R1CS Achronyme.Bridge

namespace PoseidonCheckCLI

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

def showVars (vs : List Var) : String := " ".intercalate (vs.map toString)

/-- First position where the two systems differ canonically. -/
def firstMismatch (p : Nat) :
    Nat → RawSystem → RawSystem → Option (Nat × RawConstraint × RawConstraint)
  | i, c₁ :: s₁, c₂ :: s₂ =>
    if rawConstraintCanonEq p c₁ c₂ then firstMismatch p (i + 1) s₁ s₂ else some (i, c₁, c₂)
  | _, _, _ => none

/-- Why `rawParamsValid` rejects the parameters (`none` when it accepts them). -/
def paramsProblem (p : Nat) (rp : RawPoseidonParams) : Option String :=
  if rawParamsValid p rp then none
  else if p < 2 then some "modulus below 2"
  else if rp.t ≠ 3 then some s!"unsupported state width t = {rp.t} (expected 3)"
  else if rp.rF = 0 || rp.rF % 2 ≠ 0 then
    some s!"r_f = {rp.rF} must be positive and even"
  else if rp.alpha ≠ 5 && rp.alpha ≠ 7 then
    some s!"unsupported S-box exponent alpha = {rp.alpha} (expected 5 or 7)"
  else if Nat.gcd rp.alpha (p - 1) ≠ 1 then
    some s!"gcd(alpha = {rp.alpha}, p - 1) = {Nat.gcd rp.alpha (p - 1)} ≠ 1: the S-box is not a permutation of the field"
  else if rp.rc.size ≠ (rp.rF + rp.rP) * rp.t then
    some s!"{rp.rc.size} round constant(s), expected (r_f + r_p) * t = {(rp.rF + rp.rP) * rp.t}"
  else if rp.mds.size ≠ rp.t * rp.t then
    some s!"{rp.mds.size} MDS entr(ies), expected t * t = {rp.t * rp.t}"
  else if !rp.rc.all (fun c => decide (c < p)) then some "a round constant is not reduced modulo p"
  else if !rp.mds.all (fun c => decide (c < p)) then some "an MDS entry is not reduced modulo p"
  else some "invalid parameters"

/-- The instance described by a `CASE` line. -/
inductive CaseKind where
  | hash (n0 capVar outVar : Var) (leftLC rightLC : RawLC)
  | perm (n0 : Var) (inVars outVars : List Var)

/-- An open `CASE` block. -/
structure OpenCase where
  name : String
  paramsId : String
  rp : RawPoseidonParams
  kind : CaseKind
  emitted : Array RawConstraint

/-- An open `PARAMS` block. -/
structure OpenParams where
  id : String
  rp : RawPoseidonParams

structure State where
  prime : Option Nat := none
  params : List (String × RawPoseidonParams) := []
  curParams : Option OpenParams := none
  cur : Option OpenCase := none
  total : Nat := 0
  failed : Nat := 0

/-- Report the difference between the emitted constraints and the specification. -/
def reportSystemDiff (p : Nat) (label : String) (emitted spec : RawSystem) : IO Unit := do
  if emitted.length ≠ spec.length then
    IO.println s!"FAIL: {label}: constraint count differs: emitted {emitted.length}, expected {spec.length}"
  match firstMismatch p 0 emitted spec with
  | some (i, e, s) =>
    IO.println s!"FAIL: {label}: constraint #{i} differs (canonical forms mod p)"
    IO.println s!"  emitted : {showConstraint p e}"
    IO.println s!"  expected: {showConstraint p s}"
  | none => pure ()

/-- Check a finished case, reporting failures on stdout. Returns `true` when it passes. -/
def finishCase (p : Nat) (c : OpenCase) : IO Bool := do
  let emitted := c.emitted.toList
  match c.kind with
  | .hash n0 capVar outVar leftLC rightLC =>
    let label := s!"case {c.name} (poseidon_hash, params {c.paramsId})"
    if rawCheckPoseidonHash p c.rp n0 capVar outVar leftLC rightLC emitted then
      return true
    match paramsProblem p c.rp with
    | some why =>
      IO.println s!"FAIL: {label}: invalid Poseidon parameters: {why}"
    | none =>
      let spec := rawPoseidonHashEmittedSpec p c.rp n0 leftLC rightLC
      if capVar ≠ spec.2.1 then
        IO.println s!"FAIL: {label}: capacity wire is {capVar}, expected {spec.2.1}"
      if outVar ≠ spec.2.2 then
        IO.println s!"FAIL: {label}: output wire is {outVar}, expected {spec.2.2}"
      reportSystemDiff p label emitted spec.1
    return false
  | .perm n0 inVars outVars =>
    let label := s!"case {c.name} (poseidon_perm, params {c.paramsId})"
    if rawCheckPoseidonPerm p c.rp n0 inVars outVars emitted then
      return true
    match paramsProblem p c.rp with
    | some why =>
      IO.println s!"FAIL: {label}: invalid Poseidon parameters: {why}"
    | none =>
      if inVars.length ≠ 3 then
        IO.println s!"FAIL: {label}: {inVars.length} input wire(s), expected 3"
      let expOut := rawPoseidonPermOutVars p c.rp n0 inVars
      if outVars ≠ expOut then
        IO.println s!"FAIL: {label}: output wires are [{showVars outVars}], expected [{showVars expOut}]"
      reportSystemDiff p label emitted (rawPoseidonPermSpec p c.rp n0 inVars)
    return false

/-- Check a `NATIVE` line, reporting failures on stdout. -/
def checkNative (p : Nat) (name pid : String) (rp : RawPoseidonParams) (l r expected : Nat) :
    IO Bool := do
  if rawCheckPoseidonNative p rp l r expected then
    return true
  let label := s!"native {name} (params {pid})"
  match paramsProblem p rp with
  | some why => IO.println s!"FAIL: {label}: invalid Poseidon parameters: {why}"
  | none =>
    if l ≥ p || r ≥ p || expected ≥ p then
      IO.println s!"FAIL: {label}: an input or the expected hash is not reduced modulo p"
    else
      IO.println s!"FAIL: {label}: poseidon({l}, {r}) = {rawPoseidonHashNative p rp l r}, Rust reported {expected}"
  return false

def liftExcept {α : Type} (e : Except String α) : ExceptT String IO α :=
  match e with
  | .ok a => pure a
  | .error m => throw m

def lookupParams (st : State) (pid : String) : ExceptT String IO RawPoseidonParams :=
  match st.params.find? (fun e => e.1 == pid) with
  | some e => pure e.2
  | none => throw s!"unknown params id '{pid}' (no PARAMS block with that id in this PRIME section)"

def step (st : State) (line : String) : ExceptT String IO State := do
  let cs := line.toList
  match tokens cs with
  | [] => return st
  | head :: rest =>
    if head.head? = some '#' then return st
    match str head with
    | "PRIME" =>
      if st.cur.isSome then throw "PRIME inside an open CASE"
      if st.curParams.isSome then throw "PRIME inside an open PARAMS"
      match rest with
      | [n] =>
        let p ← liftExcept (parseNat "prime modulus" n)
        if p < 2 then throw "PRIME must be at least 2"
        return { st with prime := some p, params := [] }
      | _ => throw "expected 'PRIME <decimal_p>'"
    | "PARAMS" =>
      if st.cur.isSome then throw "PARAMS inside an open CASE"
      if st.curParams.isSome then throw "PARAMS inside an open PARAMS (missing END_PARAMS)"
      if st.prime.isNone then throw "PARAMS before PRIME"
      match rest with
      | [pid, t, rF, rP, alpha] =>
        let pid := str pid
        if st.params.any (fun e => e.1 == pid) then throw s!"duplicate params id '{pid}'"
        let t ← liftExcept (parseNat "t" t)
        let rF ← liftExcept (parseNat "r_f" rF)
        let rP ← liftExcept (parseNat "r_p" rP)
        let alpha ← liftExcept (parseNat "alpha" alpha)
        return { st with
          curParams := some { id := pid, rp := { t, rF, rP, alpha, rc := #[], mds := #[] } } }
      | _ => throw "expected 'PARAMS <params_id> <t> <r_f> <r_p> <alpha>'"
    | "RC" =>
      match st.curParams with
      | none => throw "RC line outside of a PARAMS block"
      | some op =>
        let vals ← liftExcept (rest.mapM (parseNat "round constant"))
        return { st with
          curParams := some { op with rp := { op.rp with rc := op.rp.rc ++ vals.toArray } } }
    | "MDS" =>
      match st.curParams with
      | none => throw "MDS line outside of a PARAMS block"
      | some op =>
        let vals ← liftExcept (rest.mapM (parseNat "MDS entry"))
        return { st with
          curParams := some { op with rp := { op.rp with mds := op.rp.mds ++ vals.toArray } } }
    | "END_PARAMS" =>
      match st.curParams with
      | none => throw "END_PARAMS without an open PARAMS"
      | some op => return { st with curParams := none, params := (op.id, op.rp) :: st.params }
    | "CASE" =>
      if st.cur.isSome then throw "CASE inside an open CASE (missing END)"
      if st.curParams.isSome then throw "CASE inside an open PARAMS (missing END_PARAMS)"
      if st.prime.isNone then throw "CASE before PRIME"
      match splitOn '|' cs with
      | [] => throw "empty CASE line"
      | hd :: segs =>
        match tokens hd with
        | _ :: name :: kind :: pid :: args =>
          let pid := str pid
          let rp ← lookupParams st pid
          let kind ←
            match str kind, args, segs with
            | "poseidon_hash", [n0, cap, out], [l, r] => do
              let n0 ← liftExcept (parseNat "n0" n0)
              let cap ← liftExcept (parseNat "cap_var" cap)
              let out ← liftExcept (parseNat "out_var" out)
              let l ← liftExcept (parseLC l)
              let r ← liftExcept (parseLC r)
              pure (CaseKind.hash n0 cap out l r)
            | "poseidon_perm", n0 :: ins, [outs] => do
              let n0 ← liftExcept (parseNat "n0" n0)
              let ins ← liftExcept (ins.mapM (parseNat "input wire"))
              let outs ← liftExcept ((tokens outs).mapM (parseNat "output wire"))
              pure (CaseKind.perm n0 ins outs)
            | k, _, _ =>
              throw s!"unknown kind '{k}' or wrong arity ({args.length} parameter(s), {segs.length} '|' segment(s))"
          return { st with
            cur := some { name := str name, paramsId := pid, rp, kind, emitted := #[] } }
        | _ => throw "expected 'CASE <name> <kind> <params_id> <params...> | ...'"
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
    | "NATIVE" =>
      if st.cur.isSome then throw "NATIVE inside an open CASE"
      if st.curParams.isSome then throw "NATIVE inside an open PARAMS"
      match st.prime, rest with
      | none, _ => throw "NATIVE before PRIME"
      | some p, [name, pid, l, r, e] =>
        let pid := str pid
        let rp ← lookupParams st pid
        let l ← liftExcept (parseNat "left input" l)
        let r ← liftExcept (parseNat "right input" r)
        let e ← liftExcept (parseNat "expected hash" e)
        let ok ← checkNative p (str name) pid rp l r e
        return { st with total := st.total + 1, failed := st.failed + (if ok then 0 else 1) }
      | some _, _ =>
        throw "expected 'NATIVE <name> <params_id> <left_dec> <right_dec> <expected_dec>'"
    | other => throw s!"unknown directive '{other}'"

partial def loop (stdin : IO.FS.Stream) (st : State) (lineNo : Nat) : IO (Except String State) := do
  let line ← stdin.getLine
  if line.isEmpty then
    return .ok st
  match ← (step st line).run with
  | .ok st' => loop stdin st' (lineNo + 1)
  | .error m => return .error s!"line {lineNo}: {m}"

end PoseidonCheckCLI

def main : IO UInt32 := do
  let stdin ← IO.getStdin
  match ← PoseidonCheckCLI.loop stdin {} 1 with
  | .error m =>
    IO.eprintln s!"ERROR: {m}"
    return 2
  | .ok st =>
    if st.cur.isSome then
      IO.eprintln "ERROR: unexpected end of input inside a CASE (missing END)"
      return 2
    if st.curParams.isSome then
      IO.eprintln "ERROR: unexpected end of input inside a PARAMS block (missing END_PARAMS)"
      return 2
    if st.total = 0 then
      IO.eprintln "ERROR: no CASE or NATIVE found in input"
      return 2
    if st.failed = 0 then
      IO.println s!"OK: verified {st.total} poseidon case(s)"
      return 0
    IO.println s!"FAILED: {st.failed} of {st.total} poseidon case(s) rejected"
    return 1
