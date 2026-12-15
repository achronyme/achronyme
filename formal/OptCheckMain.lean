import Achronyme.Bridge.OptCheckFast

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
      STEP_POLY ... / STEP_APPLYLIN ... # optional: rows derived from POST (appended to it)
      POST_SUB <var> | <rhs_lc>         # optional: an equation `var = rhs` that is a row of
                                        # POST (+ derived rows); PRE rows may be rewritten with it
      POST_SUB_FROM <lin_idx> <var> | <rhs_lc>
                                        # optional: same, but justified by row `lin_idx` of
                                        # POST (+ derived rows) reduced with the POST_SUB /
                                        # POST_SUB_FROM bindings listed before it
      END

      COMPACT <name> <num_pub>
      PRE <a_lc> | <b_lc> | <c_lc>
      POST <a_lc> | <b_lc> | <c_lc>
      REMAP <old:new> ...
      END

  Every passing `OPT_CERT` invokes `fastCheckOptCert` (backed by
  `fastCheckOptCert_equisatisfiable` and `fastCheckOptCert_witness`); every passing
  `OPT_SOUND` invokes `fastCheckOptSound` (`fastCheckOptSound_sound`); every passing
  `COMPACT` invokes `fastCheckCompact` (`fastCheckCompact_equisatisfiable`).
  Exit codes: `0` if all cases pass, `1` if any case fails, `2` on parse error.

  The input is streamed: stdin is read in 1 MiB chunks and every line is parsed in place
  from the bytes of the chunk (a line crossing a chunk boundary is assembled in a carry
  buffer), straight into the `Array`-backed structures the verified checkers consume.
  Decimal naturals are accumulated 18 digits at a time in a `UInt64`.
-/

open Achronyme.R1CS Achronyme.Bridge

namespace OptCheckCLI

/-! ### Byte-level scanning -/

@[inline] def isWs (c : UInt8) : Bool := c == 32 || c == 9 || c == 13 || c == 10

@[inline] def isDigit (c : UInt8) : Bool := 48 ≤ c && c ≤ 57

/-- First index `≥ i` holding a newline, or `b.size`. -/
partial def findNl (b : ByteArray) (i : Nat) : Nat :=
  if i < b.size then
    if b.get! i == 10 then i else findNl b (i + 1)
  else i

/-- First index in `[i, stop)` that is not whitespace, or `stop`. -/
partial def skipWs (b : ByteArray) (stop i : Nat) : Nat :=
  if i < stop then
    if isWs (b.get! i) then skipWs b stop (i + 1) else i
  else i

/-- First index in `[i, stop)` that is whitespace, or `stop`. -/
partial def tokenEnd (b : ByteArray) (stop i : Nat) : Nat :=
  if i < stop then
    if isWs (b.get! i) then i else tokenEnd b stop (i + 1)
  else i

partial def bytesEqGo (b : ByteArray) (s : Nat) (lit : ByteArray) (k : Nat) : Bool :=
  if k < lit.size then
    if b.get! (s + k) == lit.get! k then bytesEqGo b s lit (k + 1) else false
  else true

/-- The token `b[s, e)` is the literal `lit`. -/
def tokIs (b : ByteArray) (s e : Nat) (lit : ByteArray) : Bool :=
  e - s == lit.size && bytesEqGo b s lit 0

def tokStr (b : ByteArray) (s e : Nat) : String :=
  match String.fromUTF8? (b.extract s e) with
  | some str => str
  | none => "<invalid utf-8>"

/-- The token ends at `i`: end of line or whitespace. -/
@[inline] def atTokEnd (b : ByteArray) (stop i : Nat) : Bool :=
  i ≥ stop || isWs (b.get! i)

/-- The token ends at `i`: end of line, whitespace or the segment separator `|`. -/
@[inline] def atSegEnd (b : ByteArray) (stop i : Nat) : Bool :=
  i ≥ stop || isWs (b.get! i) || b.get! i == 124

/-- Decimal digits starting at `i`: 18 digits at a time in a `UInt64`, so wire indices never
touch a big number and a field element costs one big multiplication per 18 digits. Returns
the value and the index after the last digit (`= i` when there is no digit). -/
partial def parseNatGo (b : ByteArray) (stop i : Nat) (val : Nat) (chunk : UInt64)
    (len : Nat) : Nat × Nat :=
  if i < stop then
    let c := b.get! i
    if isDigit c then
      if len == 18 then
        parseNatGo b stop (i + 1) (val * 1000000000000000000 + chunk.toNat)
          (c.toUInt64 - 48) 1
      else parseNatGo b stop (i + 1) val (chunk * 10 + (c.toUInt64 - 48)) (len + 1)
    else (if val == 0 then chunk.toNat else val * 10 ^ len + chunk.toNat, i)
  else (if val == 0 then chunk.toNat else val * 10 ^ len + chunk.toNat, i)

/-- A whole token that is a decimal natural. -/
def parseNatTok (what : String) (b : ByteArray) (stop i : Nat) : Except String (Nat × Nat) :=
  let r := parseNatGo b stop i 0 0 0
  if r.2 == i then .error s!"expected {what} (decimal natural)"
  else if atSegEnd b stop r.2 then .ok r
  else .error s!"expected {what} (decimal natural), found '{tokStr b i (tokenEnd b stop i)}'"

/-- A linear combination: `0`, or `var:coeff` terms, up to `|` or the end of the line.
Returns the index where it stopped. -/
partial def parseLCGo (b : ByteArray) (stop i : Nat) (acc : FastLC) (sawZero : Bool) :
    Except String (FastLC × Nat) :=
  let i := skipWs b stop i
  if i ≥ stop || b.get! i == 124 then
    if acc.isEmpty && !sawZero then .error "empty linear combination (write '0')"
    else .ok (acc, i)
  else if sawZero then .error "expected pair 'a:b' ('0' must be alone)"
  else
    let r := parseNatGo b stop i 0 0 0
    let j := r.2
    if j == i then
      .error s!"expected variable index (decimal natural), found '{tokStr b i (tokenEnd b stop i)}'"
    else if j < stop && b.get! j == 58 then
      let r' := parseNatGo b stop (j + 1) 0 0 0
      let k := r'.2
      if k == j + 1 || !atSegEnd b stop k then
        .error s!"expected coefficient (decimal natural) in '{tokStr b i (tokenEnd b stop i)}'"
      else parseLCGo b stop k (acc.push (r.1, r'.1)) false
    else if j == i + 1 && b.get! i == 48 && atSegEnd b stop j && acc.isEmpty then
      parseLCGo b stop j acc true
    else .error s!"expected pair 'a:b', found '{tokStr b i (tokenEnd b stop i)}'"

def parseLC (b : ByteArray) (stop i : Nat) : Except String (FastLC × Nat) :=
  parseLCGo b stop i #[] false

/-- `<a_lc> | <b_lc> | <c_lc>` up to the end of the line. -/
def parseConstraint (b : ByteArray) (stop i : Nat) : Except String FastConstraint :=
  match parseLC b stop i with
  | .error m => .error m
  | .ok (a, i₁) =>
    if i₁ ≥ stop then .error "expected '<a_lc> | <b_lc> | <c_lc>'"
    else
      match parseLC b stop (i₁ + 1) with
      | .error m => .error m
      | .ok (bb, i₂) =>
        if i₂ ≥ stop then .error "expected '<a_lc> | <b_lc> | <c_lc>'"
        else
          match parseLC b stop (i₂ + 1) with
          | .error m => .error m
          | .ok (cc, i₃) =>
            if i₃ < stop then .error "expected '<a_lc> | <b_lc> | <c_lc>'"
            else .ok (a, bb, cc)

/-- Whitespace-separated pairs `a:b`, up to `|` or the end of the line, pushed on `acc`. -/
partial def parsePairsGo (whatA whatB : String) (b : ByteArray) (stop i : Nat)
    (acc : Array (Nat × Nat)) : Except String (Array (Nat × Nat) × Nat) :=
  let i := skipWs b stop i
  if i ≥ stop || b.get! i == 124 then .ok (acc, i)
  else
    let r := parseNatGo b stop i 0 0 0
    let j := r.2
    if j == i then .error s!"expected {whatA} (decimal natural)"
    else if j < stop && b.get! j == 58 then
      let r' := parseNatGo b stop (j + 1) 0 0 0
      let k := r'.2
      if k == j + 1 || !atSegEnd b stop k then .error s!"expected {whatB} (decimal natural)"
      else parsePairsGo whatA whatB b stop k (acc.push (r.1, r'.1))
    else .error s!"expected pair 'a:b', found '{tokStr b i (tokenEnd b stop i)}'"

def kwEMPTY : ByteArray := "EMPTY".toUTF8

/-- The rest of the line is the single token `EMPTY`. -/
def isEmptyMarker (b : ByteArray) (stop i : Nat) : Bool :=
  let s := skipWs b stop i
  let e := tokenEnd b stop s
  tokIs b s e kwEMPTY && skipWs b stop e ≥ stop

/-- Hints: `-` (none) or a decimal index, whitespace separated. -/
partial def parseOptNatsGo (b : ByteArray) (stop i : Nat) (acc : Array (Option Nat)) :
    Except String (Array (Option Nat)) :=
  let i := skipWs b stop i
  if i ≥ stop then .ok acc
  else if b.get! i == 45 && atTokEnd b stop (i + 1) then
    parseOptNatsGo b stop (i + 1) (acc.push none)
  else
    let r := parseNatGo b stop i 0 0 0
    if r.2 == i || !atTokEnd b stop r.2 then
      .error s!"expected hint index (decimal natural), found '{tokStr b i (tokenEnd b stop i)}'"
    else parseOptNatsGo b stop r.2 (acc.push (some r.1))

def parseOptNatList (b : ByteArray) (stop i : Nat) : Except String (Array (Option Nat)) :=
  if isEmptyMarker b stop i then .ok #[] else parseOptNatsGo b stop i #[]

partial def parseNatsGo (b : ByteArray) (stop i : Nat) (acc : Array Nat) :
    Except String (Array Nat) :=
  let i := skipWs b stop i
  if i ≥ stop then .ok acc
  else
    let r := parseNatGo b stop i 0 0 0
    if r.2 == i || !atTokEnd b stop r.2 then
      .error s!"expected pool index (decimal natural), found '{tokStr b i (tokenEnd b stop i)}'"
    else parseNatsGo b stop r.2 (acc.push r.1)

def parseNatList (b : ByteArray) (stop i : Nat) : Except String (Array Nat) :=
  if isEmptyMarker b stop i then .ok #[] else parseNatsGo b stop i #[]

/-! ### Cases -/

inductive CaseKind where
  | optCert
  | optSound
  | compact

structure FastOpenCase where
  name : String
  kind : CaseKind
  numPub : Nat
  pre : FastSystem := #[]
  subs : FastSubMap := #[]
  post : FastSystem := #[]
  preHints : Option (Array (Option Nat)) := none
  steps : Array FastOptStep := #[]
  postSubs : Array FastPostSub := #[]
  subIdxs : Option (Array Nat) := none
  postHints : Option (Array (Option Nat)) := none
  remap : Array (Var × Var) := #[]

structure State where
  prime : Option Nat := none
  cur : Option FastOpenCase := none
  total : Nat := 0
  failed : Nat := 0
  /-- Failure reports not yet printed. -/
  msgs : Array String := #[]

/-- Diagnostic only: first index `≥ i` of a `pre` row that is not covered by the indexed
pool, with no `post`-side rewrite (pass 1 of `fastPreCovered`). Index loop, no allocation. -/
def firstUncoveredGo (p : Nat) (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (lin : Std.HashMap FastLC Unit) (m : Std.HashMap Var FastLC) (pre : FastSystem) (i : Nat) :
    Option Nat :=
  if h : i < pre.size then
    if fastPreRowOk p canon lin (fastApplySubConstraintNorm p m pre[i]) then
      firstUncoveredGo p canon lin m pre (i + 1)
    else some i
  else none
termination_by pre.size - i

/-- Diagnostic only: first index `≥ i` of a `pre` row that is covered neither directly nor
modulo the `post`-side map `pm` (passes 1 and 2 of `fastPreCovered`). -/
def firstUncoveredRedGo (p : Nat) (canon : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (lin : Std.HashMap FastLC Unit) (canonRed : Std.HashMap (FastLC × FastLC × FastLC) Unit)
    (linRed : Std.HashMap FastLC Unit) (m pm : Std.HashMap Var FastLC)
    (ranks : Std.HashMap Var Nat) (pre : FastSystem) (i : Nat) : Option Nat :=
  if h : i < pre.size then
    let c' := fastApplySubConstraintNorm p m pre[i]
    if fastPreRowOk p canon lin c' ||
        fastPreRowOkRed p canon lin canonRed linRed pm ranks c' then
      firstUncoveredRedGo p canon lin canonRed linRed m pm ranks pre (i + 1)
    else some i
  else none
termination_by pre.size - i

/-- Diagnostic only: index of the first `POST_SUB` / `POST_SUB_FROM` binding rejected by
`fastBuildPostSubMap` (duplicate wire or unjustified equation). -/
def firstBadPostSubGo (p : Nat) (pool : FastSystem) (lin : Std.HashMap FastLC Unit)
    (postSubs : Array FastPostSub) (i : Nat) (m : Std.HashMap Var FastLC) : Option Nat :=
  if h : i < postSubs.size then
    if m.contains postSubs[i].2.1 then some i
    else if fastPostSubOk p pool lin m postSubs[i] then
      firstBadPostSubGo p pool lin postSubs (i + 1)
        (m.insert postSubs[i].2.1 (fastNormalize p postSubs[i].2.2))
    else some i
  else none
termination_by postSubs.size - i

/-- Diagnostic only: why `fastCheckOptSound` rejected an `OPT_SOUND` case. -/
def optSoundFailInfo (p : Nat) (c : FastOpenCase) : String :=
  match fastBuildSubMap c.subs with
  | none => " (duplicate SUB key)"
  | some m =>
    let prot := fastProtects c.numPub c.subs
    let can := fastIsCanonical p m c.subs
    let nd := fastNoDangling p m c.post
    let head := s!"protects={prot}, canonical={can}, noDangling={nd}"
    match fastRunSteps p c.post c.steps with
    | none => s!" ({head}, stepsOk=false)"
    | some pool =>
      let idx := fastPostIndexGo p pool 0 (Std.HashMap.emptyWithCapacity pool.size) ∅
      match fastBuildPostSubMap p pool idx.2 c.postSubs with
      | none =>
        -- Report the rejected binding and the rows left uncovered without any `post`-side
        -- rewrite.
        let badSub := firstBadPostSubGo p pool idx.2 c.postSubs 0 ∅
        let firstBad := firstUncoveredGo p idx.1 idx.2 m c.pre 0
        s!" ({head}, stepsOk=true, postSubsOk=false, firstBadPostSub={badSub}, " ++
          s!"firstUncoveredPre={firstBad})"
      | some pm =>
        let idxRed := fastPostRedIndexGo p pm fastReduceFuel pool 0 ∅ ∅
        let firstBad := firstUncoveredRedGo p idx.1 idx.2 idxRed.1 idxRed.2 m pm
          (fastBuildRankMap c.postSubs) c.pre 0
        s!" ({head}, stepsOk=true, postSubsOk=true, reducedPostRows={idxRed.1.size}, " ++
          s!"firstUncoveredPre={firstBad})"

/-- Run the verified checker of a closed case; `none` when it passes, the report otherwise. -/
def finishCase (p : Nat) (c : FastOpenCase) : Option String :=
  match c.kind with
  | .optSound =>
    if fastCheckOptSound p c.numPub c.pre c.subs c.post c.steps c.postSubs then none
    else some s!"FAIL: OPT_SOUND case {c.name} failed fastCheckOptSound{optSoundFailInfo p c}"
  | .optCert =>
    let preHints := c.preHints.getD #[]
    let subIdxs := c.subIdxs.getD #[]
    let postHints := c.postHints.getD #[]
    if fastCheckOptCert p c.numPub c.pre c.subs c.post preHints c.steps subIdxs postHints then
      none
    else
      let soundOk := fastCheckOptSoundHinted p c.numPub c.pre c.subs c.post preHints
      let compOk := fastCheckOptComplete p c.pre c.subs c.post c.steps subIdxs postHints
      let head := s!"FAIL: OPT_CERT case {c.name} (sound={soundOk}, complete={compOk})"
      let soundInfo :=
        if soundOk then ""
        else
          match fastBuildSubMap c.subs with
          | none => "\n  duplicate SUB key"
          | some m =>
            s!"\n  protects={fastProtects c.numPub c.subs}, canonical={fastIsCanonical p m c.subs}, noDangling={fastNoDangling p m c.post}"
      let compInfo :=
        if compOk then ""
        else
          let stepsOk := (fastRunSteps p c.pre c.steps).isSome
          s!"\n  stepsOk={stepsOk} (pre={c.pre.size}, subs={c.subs.size}, post={c.post.size}, steps={c.steps.size})"
      some (head ++ soundInfo ++ compInfo)
  | .compact =>
    if fastCheckCompact p c.numPub c.pre c.post c.remap then none
    else some s!"FAIL: COMPACT case {c.name} failed fastCheckCompact"

def kwPRE : ByteArray := "PRE".toUTF8
def kwPOST : ByteArray := "POST".toUTF8
def kwSUB : ByteArray := "SUB".toUTF8
def kwPOST_SUB : ByteArray := "POST_SUB".toUTF8
def kwPOST_SUB_FROM : ByteArray := "POST_SUB_FROM".toUTF8
def kwSTEP_POLY : ByteArray := "STEP_POLY".toUTF8
def kwSTEP_APPLYLIN : ByteArray := "STEP_APPLYLIN".toUTF8
def kwREMAP : ByteArray := "REMAP".toUTF8
def kwPREHINTS : ByteArray := "PREHINTS".toUTF8
def kwPOSTHINTS : ByteArray := "POSTHINTS".toUTF8
def kwSUBIDXS : ByteArray := "SUBIDXS".toUTF8
def kwEND : ByteArray := "END".toUTF8
def kwOPT_CERT : ByteArray := "OPT_CERT".toUTF8
def kwOPT_SOUND : ByteArray := "OPT_SOUND".toUTF8
def kwCOMPACT : ByteArray := "COMPACT".toUTF8
def kwPRIME : ByteArray := "PRIME".toUTF8

/-- `<name> <num_pub>` up to the end of the line. -/
def parseHeader (label : String) (b : ByteArray) (stop i : Nat) : Except String (String × Nat) :=
  let s := skipWs b stop i
  let e := tokenEnd b stop s
  if s ≥ stop then .error s!"expected '{label} <name> <num_pub>'"
  else
    let s₂ := skipWs b stop e
    let r := parseNatGo b stop s₂ 0 0 0
    if r.2 == s₂ || !atTokEnd b stop r.2 then
      if s₂ ≥ stop then .error s!"expected '{label} <name> <num_pub>'"
      else .error s!"expected num_pub (decimal natural), found '{tokStr b s₂ (tokenEnd b stop s₂)}'"
    else if skipWs b stop r.2 < stop then .error s!"expected '{label} <name> <num_pub>'"
    else .ok (tokStr b s e, r.1)

def openCase (st : State) (label : String) (kind : CaseKind) (b : ByteArray) (stop i : Nat) :
    Except String State :=
  if st.cur.isSome then .error s!"{label} inside an open case (missing END)"
  else if st.prime.isNone then .error s!"{label} before PRIME"
  else
    match parseHeader label b stop i with
    | .error m => .error m
    | .ok (name, np) => .ok { st with cur := some { name := name, kind := kind, numPub := np } }

/-- `STEP_POLY <i:c ...> | <a_lc> | <b_lc> | <c_lc>`. -/
def parseStepPoly (b : ByteArray) (stop i : Nat) : Except String FastOptStep :=
  let usage := "expected 'STEP_POLY <i:c ...> | <a_lc> | <b_lc> | <c_lc>'"
  match parsePairsGo "pool index" "coefficient" b stop i #[] with
  | .error m => .error m
  | .ok (combo, j) =>
    if j ≥ stop then .error usage
    else
      match parseConstraint b stop (j + 1) with
      | .error m => .error m
      | .ok target => .ok (.polyCombo combo target)

/-- `STEP_APPLYLIN <targetIdx> <linIdx> <pivot> | <rhs_lc>`. -/
def parseStepApplyLin (b : ByteArray) (stop i : Nat) : Except String FastOptStep :=
  let usage := "expected 'STEP_APPLYLIN <targetIdx> <linIdx> <pivot> | <rhs_lc>'"
  match parseNatTok "targetIdx" b stop (skipWs b stop i) with
  | .error m => .error m
  | .ok (tIdx, i₁) =>
    match parseNatTok "linIdx" b stop (skipWs b stop i₁) with
    | .error m => .error m
    | .ok (lIdx, i₂) =>
      match parseNatTok "pivot" b stop (skipWs b stop i₂) with
      | .error m => .error m
      | .ok (piv, i₃) =>
        let j := skipWs b stop i₃
        if j ≥ stop || b.get! j != 124 then .error usage
        else
          match parseLC b stop (j + 1) with
          | .error m => .error m
          | .ok (rhs, k) =>
            if k < stop then .error usage else .ok (.applyLin tIdx lIdx piv rhs)

/-- `SUB <var> | <rhs_lc>` (and `POST_SUB`, same shape). -/
def parseSub (b : ByteArray) (stop i : Nat) (label : String := "SUB") :
    Except String (Var × FastLC) :=
  let usage := s!"expected '{label} <var> | <rhs_lc>'"
  let s := skipWs b stop i
  if s ≥ stop || b.get! s == 124 then .error usage
  else
    match parseNatTok "sub variable" b stop s with
    | .error m => .error m
    | .ok (v, i₁) =>
      let j := skipWs b stop i₁
      if j ≥ stop || b.get! j != 124 then .error usage
      else
        match parseLC b stop (j + 1) with
        | .error m => .error m
        | .ok (rhs, k) => if k < stop then .error usage else .ok (v, rhs)

/-- Process the line `b[start, stop)`. The open case is taken out of the state before its
arrays are extended, so every `push` is in place. -/
def stepLine (st : State) (b : ByteArray) (start stop : Nat) : Except String State :=
  let s := skipWs b stop start
  if s ≥ stop then .ok st
  else if b.get! s == 35 then .ok st
  else
    let e := tokenEnd b stop s
    if tokIs b s e kwPRE then
      match st.cur with
      | none => .error "PRE outside of a case"
      | some c =>
        let st := { st with cur := none }
        match parseConstraint b stop e with
        | .error m => .error m
        | .ok con => .ok { st with cur := some { c with pre := c.pre.push con } }
    else if tokIs b s e kwPOST then
      match st.cur with
      | none => .error "POST outside of a case"
      | some c =>
        let st := { st with cur := none }
        match parseConstraint b stop e with
        | .error m => .error m
        | .ok con => .ok { st with cur := some { c with post := c.post.push con } }
    else if tokIs b s e kwSUB then
      match st.cur with
      | none => .error "SUB outside of a case"
      | some c =>
        let st := { st with cur := none }
        match parseSub b stop e with
        | .error m => .error m
        | .ok sub => .ok { st with cur := some { c with subs := c.subs.push sub } }
    else if tokIs b s e kwPOST_SUB then
      match st.cur with
      | none => .error "POST_SUB outside of a case"
      | some c =>
        match c.kind with
        | .optSound =>
          let st := { st with cur := none }
          match parseSub b stop e "POST_SUB" with
          | .error m => .error m
          | .ok sub =>
            .ok { st with cur := some { c with postSubs := c.postSubs.push (none, sub) } }
        | _ => .error "POST_SUB is only accepted inside OPT_SOUND"
    else if tokIs b s e kwPOST_SUB_FROM then
      match st.cur with
      | none => .error "POST_SUB_FROM outside of a case"
      | some c =>
        match c.kind with
        | .optSound =>
          let st := { st with cur := none }
          match parseNatTok "POST_SUB_FROM linIdx" b stop (skipWs b stop e) with
          | .error m => .error m
          | .ok (linIdx, i₁) =>
            match parseSub b stop i₁ "POST_SUB_FROM <lin_idx>" with
            | .error m => .error m
            | .ok sub =>
              .ok { st with
                cur := some { c with postSubs := c.postSubs.push (some linIdx, sub) } }
        | _ => .error "POST_SUB_FROM is only accepted inside OPT_SOUND"
    else if tokIs b s e kwSTEP_POLY then
      match st.cur with
      | none => .error "STEP_POLY outside of a case"
      | some c =>
        let st := { st with cur := none }
        match parseStepPoly b stop e with
        | .error m => .error m
        | .ok step => .ok { st with cur := some { c with steps := c.steps.push step } }
    else if tokIs b s e kwSTEP_APPLYLIN then
      match st.cur with
      | none => .error "STEP_APPLYLIN outside of a case"
      | some c =>
        let st := { st with cur := none }
        match parseStepApplyLin b stop e with
        | .error m => .error m
        | .ok step => .ok { st with cur := some { c with steps := c.steps.push step } }
    else if tokIs b s e kwREMAP then
      match st.cur with
      | none => .error "REMAP outside of a case"
      | some c =>
        let st := { st with cur := none }
        let remap := c.remap
        let c := { c with remap := #[] }
        match parsePairsGo "old var" "new var" b stop e remap with
        | .error m => .error m
        | .ok (remap, j) =>
          if j < stop then .error "expected 'REMAP <old:new> ...'"
          else .ok { st with cur := some { c with remap := remap } }
    else if tokIs b s e kwPREHINTS then
      match st.cur with
      | none => .error "PREHINTS outside of a case"
      | some c =>
        let st := { st with cur := none }
        match parseOptNatList b stop e with
        | .error m => .error m
        | .ok hs => .ok { st with cur := some { c with preHints := some hs } }
    else if tokIs b s e kwPOSTHINTS then
      match st.cur with
      | none => .error "POSTHINTS outside of a case"
      | some c =>
        let st := { st with cur := none }
        match parseOptNatList b stop e with
        | .error m => .error m
        | .ok hs => .ok { st with cur := some { c with postHints := some hs } }
    else if tokIs b s e kwSUBIDXS then
      match st.cur with
      | none => .error "SUBIDXS outside of a case"
      | some c =>
        let st := { st with cur := none }
        match parseNatList b stop e with
        | .error m => .error m
        | .ok idxs => .ok { st with cur := some { c with subIdxs := some idxs } }
    else if tokIs b s e kwEND then
      match st.cur, st.prime with
      | some c, some p =>
        let st := { st with cur := none }
        match finishCase p c with
        | none => .ok { st with total := st.total + 1 }
        | some msg =>
          .ok { st with total := st.total + 1, failed := st.failed + 1, msgs := st.msgs.push msg }
      | _, _ => .error "END without an open case"
    else if tokIs b s e kwOPT_CERT then openCase st "OPT_CERT" .optCert b stop e
    else if tokIs b s e kwOPT_SOUND then openCase st "OPT_SOUND" .optSound b stop e
    else if tokIs b s e kwCOMPACT then openCase st "COMPACT" .compact b stop e
    else if tokIs b s e kwPRIME then
      if st.cur.isSome then .error "PRIME inside an open case"
      else
        let s₂ := skipWs b stop e
        let r := parseNatGo b stop s₂ 0 0 0
        if s₂ ≥ stop then .error "expected 'PRIME <decimal_p>'"
        else if r.2 == s₂ || !atTokEnd b stop r.2 then
          .error s!"expected prime modulus (decimal natural), found '{tokStr b s₂ (tokenEnd b stop s₂)}'"
        else if skipWs b stop r.2 < stop then .error "expected 'PRIME <decimal_p>'"
        else if r.1 < 2 then .error "PRIME must be at least 2"
        else .ok { st with prime := some r.1 }
    else .error s!"unknown directive '{tokStr b s e}'"

/-! ### Streaming reader -/

/-- Outcome of processing one chunk. -/
structure ChunkResult where
  st : State
  /-- Bytes of the unterminated last line. -/
  carry : ByteArray
  lineNo : Nat
  err : Option String := none

instance : Inhabited ChunkResult := ⟨{ st := {}, carry := ByteArray.empty, lineNo := 0 }⟩

/-- Process every complete line of `chunk` from `pos`. A line started in a previous chunk
is completed in `carry`; all others are parsed in place. -/
partial def processChunk (chunk : ByteArray) (pos : Nat) (st : State) (carry : ByteArray)
    (lineNo : Nat) : ChunkResult :=
  let nl := findNl chunk pos
  if nl < chunk.size then
    let msgs := st.msgs
    if carry.isEmpty then
      match stepLine st chunk pos nl with
      | .error m =>
        { st := { msgs := msgs }, carry := ByteArray.empty, lineNo := lineNo,
          err := some s!"line {lineNo}: {m}" }
      | .ok st' => processChunk chunk (nl + 1) st' carry (lineNo + 1)
    else
      let line := chunk.copySlice pos carry carry.size (nl - pos)
      match stepLine st line 0 line.size with
      | .error m =>
        { st := { msgs := msgs }, carry := ByteArray.empty, lineNo := lineNo,
          err := some s!"line {lineNo}: {m}" }
      | .ok st' => processChunk chunk (nl + 1) st' ByteArray.empty (lineNo + 1)
  else
    { st := st, carry := chunk.copySlice pos carry carry.size (chunk.size - pos) (exact := false),
      lineNo := lineNo }

def flushMsgs (st : State) : IO State := do
  if st.msgs.isEmpty then return st
  for m in st.msgs do
    IO.println m
  return { st with msgs := #[] }

partial def loop (stdin : IO.FS.Stream) (st : State) (carry : ByteArray) (lineNo : Nat) :
    IO (Except String State) := do
  let chunk ← stdin.read 1048576
  if chunk.isEmpty then
    if carry.isEmpty then
      return .ok st
    match stepLine st carry 0 carry.size with
    | .error m => return .error s!"line {lineNo}: {m}"
    | .ok st' => return .ok (← flushMsgs st')
  else
    let r := processChunk chunk 0 st carry lineNo
    match r.err with
    | some m =>
      discard <| flushMsgs r.st
      return .error m
    | none =>
      let st' ← flushMsgs r.st
      loop stdin st' r.carry r.lineNo

end OptCheckCLI

def main : IO UInt32 := do
  let stdin ← IO.getStdin
  match ← OptCheckCLI.loop stdin {} ByteArray.empty 1 with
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
