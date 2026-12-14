import Achronyme.Bridge.OptCheck

/-!
  `opt-check` — certified translation validation of the real Rust R1CS optimizer
  (`IncrementalCollapse`, `optimize_linear`, `optimize_o2`, `optimize_o2_sparse`,
  and `ConstraintSystem::compact_referenced`).

  Reads cases from stdin (blank lines and `#` comments ignored):

      PRIME <decimal_p>

      OPT_CERT <name> <num_pub>
      PRE <a_lc> | <b_lc> | <c_lc>
      SUB <var> | <rhs_lc>
      POST <a_lc> | <b_lc> | <c_lc>
      PREHINTS <none_or_idx...>         # '-' for none/trivial, decimal idx for some; 'EMPTY' if 0 pre
      STEP_POLY <i1:c1 ...> | <a_lc> | <b_lc> | <c_lc>
      STEP_APPLYLIN <targetIdx> <linIdx> <pivot> | <rhs_lc>
      SUBIDXS <idx...>                  # 'EMPTY' if 0 subs
      POSTHINTS <none_or_idx...>        # '-' for none/trivial, decimal idx for some; 'EMPTY' if 0 post
      END

      OPT_SOUND <name> <num_pub>
      PRE <a_lc> | <b_lc> | <c_lc>
      SUB <var> | <rhs_lc>
      POST <a_lc> | <b_lc> | <c_lc>
      END

      COMPACT <name> <num_pub>
      PRE <a_lc> | <b_lc> | <c_lc>
      POST <a_lc> | <b_lc> | <c_lc>
      REMAP <old:new> ...
      END

  Every passing `OPT_CERT` invokes `rawCheckOptCert` (backed by
  `rawCheckOptCert_equisatisfiable` and `rawCheckOptCert_witness`); every passing
  `OPT_SOUND` invokes `rawCheckOptSound` (`rawCheckOptSound_sound`); every passing
  `COMPACT` invokes `rawCheckCompact` (`rawCheckCompact_equisatisfiable`).
  Exit codes: `0` if all cases pass, `1` if any case fails, `2` on parse error.
-/

open Achronyme.R1CS Achronyme.Bridge

namespace OptCheckCLI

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

def tokens (cs : List Char) : List (List Char) :=
  (splitOn ' ' (cs.map (fun c => if isWs c then ' ' else c))).filter (fun t => !t.isEmpty)

def str (cs : List Char) : String := String.ofList cs

def parseNat (what : String) (cs : List Char) : Except String Nat :=
  if cs.isEmpty then .error s!"expected {what}, found nothing"
  else
    match cs.foldl
        (fun acc c => acc.bind (fun n => if c.isDigit then some (n * 10 + (c.toNat - 48)) else none))
        (some 0) with
    | some n => .ok n
    | none => .error s!"expected {what} (decimal natural), found '{str cs}'"

def parsePair (whatA whatB : String) (cs : List Char) : Except String (Nat × Nat) :=
  match splitOn ':' cs with
  | [a, b] => do
    let a ← parseNat whatA a
    let b ← parseNat whatB b
    pure (a, b)
  | _ => .error s!"expected pair 'a:b', found '{str cs}'"

def parseLC (cs : List Char) : Except String RawLC :=
  match tokens cs with
  | [] => .error "empty linear combination (write '0')"
  | [['0']] => .ok []
  | ts => ts.mapM (parsePair "variable index" "coefficient")

def parseConstraint (segs : List (List Char)) : Except String RawConstraint :=
  match segs with
  | [a, b, cc] => do
    let a ← parseLC a
    let b ← parseLC b
    let cc ← parseLC cc
    pure (a, b, cc)
  | _ => .error "expected '<a_lc> | <b_lc> | <c_lc>'"

def parseOptNatList (ts : List (List Char)) : Except String (List (Option Nat)) :=
  match ts with
  | [t] =>
    if str t = "EMPTY" then .ok []
    else if t = ['-'] then .ok [none]
    else do pure [some (← parseNat "hint index" t)]
  | _ =>
    ts.mapM fun t =>
      if t = ['-'] then .ok none
      else do pure (some (← parseNat "hint index" t))

def parseNatList (ts : List (List Char)) : Except String (List Nat) :=
  match ts with
  | [t] =>
    if str t = "EMPTY" then .ok []
    else do pure [← parseNat "pool index" t]
  | _ => ts.mapM (parseNat "pool index")

inductive CaseKind where
  | optCert
  | optSound
  | compact

structure OpenCase where
  name : String
  kind : CaseKind
  numPub : Nat
  pre : Array RawConstraint := #[]
  subs : Array (Var × RawLC) := #[]
  post : Array RawConstraint := #[]
  preHints : Option (List (Option Nat)) := none
  steps : Array OptCertStep := #[]
  subIdxs : Option (List Nat) := none
  postHints : Option (List (Option Nat)) := none
  remap : Array (Var × Var) := #[]

structure State where
  prime : Option Nat := none
  cur : Option OpenCase := none
  total : Nat := 0
  failed : Nat := 0

def finishCase (p : Nat) (c : OpenCase) : IO Bool := do
  match c.kind with
  | .optSound =>
    if rawCheckOptSound p c.numPub c.pre.toList c.subs.toList c.post.toList then
      return true
    IO.println s!"FAIL: OPT_SOUND case {c.name} failed rawCheckOptSound"
    return false
  | .optCert =>
    let preHints := c.preHints.getD []
    let subIdxs := c.subIdxs.getD []
    let postHints := c.postHints.getD []
    let preL := c.pre.toList
    let subsL := c.subs.toList
    let postL := c.post.toList
    let stepsL := c.steps.toList
    if rawCheckOptCert p c.numPub preL subsL postL preHints stepsL subIdxs postHints then
      return true
    let soundOk := rawCheckOptSoundHinted p c.numPub preL subsL postL preHints
    let compOk := rawCheckOptComplete p preL subsL postL stepsL subIdxs postHints
    IO.println s!"FAIL: OPT_CERT case {c.name} (sound={soundOk}, complete={compOk})"
    if !soundOk then
      IO.println s!"  protects={rawProtects c.numPub subsL}, canonical={rawIsCanonical p subsL}, noDangling={rawNoDangling p subsL postL}, preCovered={rawCheckPreCoveredHinted p preL subsL c.post preHints}"
    if !compOk then
      let stepsOk := (rawRunSteps p c.pre stepsL).isSome
      IO.println s!"  stepsOk={stepsOk} (pre={preL.length}, subs={subsL.length}, post={postL.length}, steps={stepsL.length})"
    return false
  | .compact =>
    if rawCheckCompact p c.numPub c.pre.toList c.post.toList c.remap.toList then
      return true
    IO.println s!"FAIL: COMPACT case {c.name} failed rawCheckCompact"
    return false

def dropDirective (cs : List Char) : List Char :=
  (cs.dropWhile isWs).dropWhile (fun c => !isWs c)

def step (st : State) (line : String) : ExceptT String IO State := do
  let cs := line.toList
  match tokens cs with
  | [] => return st
  | head :: rest =>
    if head.head? = some '#' then return st
    match str head with
    | "PRIME" =>
      if st.cur.isSome then throw "PRIME inside an open case"
      match rest with
      | [n] =>
        let p ← liftExcept (parseNat "prime modulus" n)
        if p < 2 then throw "PRIME must be at least 2"
        return { st with prime := some p }
      | _ => throw "expected 'PRIME <decimal_p>'"
    | "OPT_CERT" =>
      if st.cur.isSome then throw "OPT_CERT inside an open case (missing END)"
      if st.prime.isNone then throw "OPT_CERT before PRIME"
      match rest with
      | [name, numPub] =>
        let np ← liftExcept (parseNat "num_pub" numPub)
        return { st with cur := some { name := str name, kind := .optCert, numPub := np } }
      | _ => throw "expected 'OPT_CERT <name> <num_pub>'"
    | "OPT_SOUND" =>
      if st.cur.isSome then throw "OPT_SOUND inside an open case (missing END)"
      if st.prime.isNone then throw "OPT_SOUND before PRIME"
      match rest with
      | [name, numPub] =>
        let np ← liftExcept (parseNat "num_pub" numPub)
        return { st with cur := some { name := str name, kind := .optSound, numPub := np } }
      | _ => throw "expected 'OPT_SOUND <name> <num_pub>'"
    | "COMPACT" =>
      if st.cur.isSome then throw "COMPACT inside an open case (missing END)"
      if st.prime.isNone then throw "COMPACT before PRIME"
      match rest with
      | [name, numPub] =>
        let np ← liftExcept (parseNat "num_pub" numPub)
        return { st with cur := some { name := str name, kind := .compact, numPub := np } }
      | _ => throw "expected 'COMPACT <name> <num_pub>'"
    | "PRE" =>
      match st.cur with
      | none => throw "PRE outside of a case"
      | some c =>
        let con ← liftExcept (parseConstraint (splitOn '|' (dropDirective cs)))
        return { st with cur := some { c with pre := c.pre.push con } }
    | "POST" =>
      match st.cur with
      | none => throw "POST outside of a case"
      | some c =>
        let con ← liftExcept (parseConstraint (splitOn '|' (dropDirective cs)))
        return { st with cur := some { c with post := c.post.push con } }
    | "SUB" =>
      match st.cur with
      | none => throw "SUB outside of a case"
      | some c =>
        match splitOn '|' (dropDirective cs) with
        | [lhs, rhs] =>
          match tokens lhs with
          | [vTok] =>
            let v ← liftExcept (parseNat "sub variable" vTok)
            let rhsLc ← liftExcept (parseLC rhs)
            return { st with cur := some { c with subs := c.subs.push (v, rhsLc) } }
          | _ => throw "expected 'SUB <var> | <rhs_lc>'"
        | _ => throw "expected 'SUB <var> | <rhs_lc>'"
    | "PREHINTS" =>
      match st.cur with
      | none => throw "PREHINTS outside of a case"
      | some c =>
        let hs ← liftExcept (parseOptNatList rest)
        return { st with cur := some { c with preHints := some hs } }
    | "SUBIDXS" =>
      match st.cur with
      | none => throw "SUBIDXS outside of a case"
      | some c =>
        let idxs ← liftExcept (parseNatList rest)
        return { st with cur := some { c with subIdxs := some idxs } }
    | "POSTHINTS" =>
      match st.cur with
      | none => throw "POSTHINTS outside of a case"
      | some c =>
        let hs ← liftExcept (parseOptNatList rest)
        return { st with cur := some { c with postHints := some hs } }
    | "STEP_POLY" =>
      match st.cur with
      | none => throw "STEP_POLY outside of a case"
      | some c =>
        match splitOn '|' (dropDirective cs) with
        | [comboSeg, a, b, cc] =>
          let combo ← liftExcept ((tokens comboSeg).mapM (parsePair "pool index" "coefficient"))
          let target ← liftExcept (parseConstraint [a, b, cc])
          return { st with cur := some { c with steps := c.steps.push (.polyCombo combo target) } }
        | _ => throw "expected 'STEP_POLY <i:c ...> | <a_lc> | <b_lc> | <c_lc>'"
    | "STEP_APPLYLIN" =>
      match st.cur with
      | none => throw "STEP_APPLYLIN outside of a case"
      | some c =>
        match splitOn '|' (dropDirective cs) with
        | [hdr, rhs] =>
          match tokens hdr with
          | [tTok, lTok, pTok] =>
            let tIdx ← liftExcept (parseNat "targetIdx" tTok)
            let lIdx ← liftExcept (parseNat "linIdx" lTok)
            let piv ← liftExcept (parseNat "pivot" pTok)
            let rhsLc ← liftExcept (parseLC rhs)
            return { st with cur := some { c with steps := c.steps.push (.applyLin tIdx lIdx piv rhsLc) } }
          | _ => throw "expected 'STEP_APPLYLIN <targetIdx> <linIdx> <pivot> | <rhs_lc>'"
        | _ => throw "expected 'STEP_APPLYLIN <targetIdx> <linIdx> <pivot> | <rhs_lc>'"
    | "REMAP" =>
      match st.cur with
      | none => throw "REMAP outside of a case"
      | some c =>
        let pairs ← liftExcept (rest.mapM (parsePair "old var" "new var"))
        return { st with cur := some { c with remap := c.remap ++ pairs.toArray } }
    | "END" =>
      match st.cur, st.prime with
      | some c, some p =>
        let ok ← finishCase p c
        return { st with
          cur := none, total := st.total + 1, failed := st.failed + (if ok then 0 else 1) }
      | _, _ => throw "END without an open case"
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

end OptCheckCLI

def main : IO UInt32 := do
  let stdin ← IO.getStdin
  match ← OptCheckCLI.loop stdin {} 1 with
  | .error m =>
    IO.eprintln s!"ERROR: {m}"
    return 2
  | .ok st =>
    if st.cur.isSome then
      IO.eprintln "ERROR: unexpected end of input inside a case (missing END)"
      return 2
    if st.total = 0 then
      IO.eprintln "ERROR: no case found in input"
      return 2
    if st.failed = 0 then
      IO.println s!"OK: verified {st.total} optimizer case(s)"
      return 0
    IO.println s!"FAILED: {st.failed} of {st.total} optimizer case(s) failed verification"
    return 1
