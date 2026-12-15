import Achronyme.Bridge.PlonkCheck

/-!
  `plonk-check` — translation validation of a real `PlonkishSystem` and of the real Halo2
  synthesis trace (`proving::halo2_proof::trace_halo2_circuit`) against the Plonkish model
  (`Achronyme/Gadgets/Plonkish.lean`).

  Reads from stdin (blank lines and lines starting with `#` are ignored):

      PRIME <decimal_p>

      PLONK_CASE <name>
      DIMS <num_fixed> <num_advice> <num_instance> <num_rows> <num_pub>
      ROLES <s_arith_f> <const_f> <zero_f> <a_adv> <b_adv> <c_adv> <d_adv> <inst_col>
      RANGE_MAP <bits>:<sel_fixed>:<table_fixed> ...     # or EMPTY
      GATE <name> | <expr_rpn>
      LOOKUP <name> | <sel_rpn_or_NONE> | <in_rpn> | <tbl_rpn>
      TABLE <name> <fixed_col> | <v0> <v1> ...           # or EMPTY after '|'
      COPY <F|A|I>:<col>:<row> | <F|A|I>:<col>:<row>
      WITNESS_CELLS <row0> <row1> ...                    # or EMPTY
      COL_FIXED <idx> | <v0> <v1> ...
      COL_ADVICE <idx> | <v0> <v1> ...
      COL_INSTANCE <idx> | <v0> <v1> ...
      PUBLIC_INPUTS <v0> <v1> ...                        # or EMPTY
      H2_DIMS <num_rows> <bridge_rows> <k>
      H2_ROLES <const_f> <zero_f> <a_adv> <b_adv> <c_adv> <d_adv> <inst_col>
      H2_RANGE <bits>:<h2_sel_fixed>:<h2_table_fixed> ... # or EMPTY
      H2_PERM_COLS <F|A|I>:<col> ...                     # or EMPTY
      H2_GATE <name> | <h2_expr_rpn>
      H2_LOOKUP <name> | <h2_in_rpn> | <h2_tbl_rpn>
      H2_SEL <sel_idx> | <0/1 ...>
      H2_FIXED <h2_col> | <v0> <v1> ...
      H2_ADVICE <h2_col> | <v0> <v1> ...
      H2_COPY <F|A|I>:<h2_col>:<row> | <F|A|I>:<h2_col>:<row>
      H2_INST <F|A|I>:<h2_col>:<row> | <inst_col>:<inst_row>
      END

  RPN tokens: `C:<dec>`, `V:<F|A|I>:<col>:<rot>`, `S:<sel_idx>`, `<F|A|I>:<col>:<rot>`,
  `NEG`, `ADD`, `MUL`.

  Every case is decided by `fastCheckPlonkCase` (`Achronyme/Bridge/PlonkCheck.lean`); the
  diagnostics printed for a rejected case only explain which sub-check failed.

  Exit code: `0` when every case passes, `1` when some case fails, `2` on malformed input
  or when the input contains no case.
-/

open Achronyme.Bridge

namespace PlonkCheckCLI

/-! ### Byte-level scanning -/

@[inline] def isWs (c : UInt8) : Bool := c == 32 || c == 9 || c == 13 || c == 10

@[inline] def isDigit (c : UInt8) : Bool := 48 ≤ c && c ≤ 57

/-- `|` -/
def barByte : UInt8 := 124

/-- `:` -/
def colonByte : UInt8 := 58

partial def findNl (b : ByteArray) (i : Nat) : Nat :=
  if i < b.size then
    if b.get! i == 10 then i else findNl b (i + 1)
  else i

partial def skipWs (b : ByteArray) (stop i : Nat) : Nat :=
  if i < stop then
    if isWs (b.get! i) then skipWs b stop (i + 1) else i
  else i

/-- First index in `[i, stop)` that is whitespace, or `stop`. -/
partial def tokenEnd (b : ByteArray) (stop i : Nat) : Nat :=
  if i < stop then
    if isWs (b.get! i) then i else tokenEnd b stop (i + 1)
  else i

def tokStr (b : ByteArray) (s e : Nat) : String :=
  String.fromUTF8! (b.extract s e)

partial def tokIsGo (b : ByteArray) (s : Nat) (kw : ByteArray) (j : Nat) : Bool :=
  if j < kw.size then
    if b.get! (s + j) == kw.get! j then tokIsGo b s kw (j + 1) else false
  else true

def tokIs (b : ByteArray) (s e : Nat) (kw : ByteArray) : Bool :=
  e - s == kw.size && tokIsGo b s kw 0

/-- Decimal digits starting at `i`, accumulated 18 digits at a time in a `UInt64` so a
field element costs one big multiplication per 18 digits. Returns the value and the index
after the last digit (`= i` when there is no digit). -/
partial def parseNatGo (b : ByteArray) (stop i : Nat) (val : Nat) (chunk : UInt64)
    (len : Nat) (big : Bool) : Nat × Nat :=
  if i < stop then
    let c := b.get! i
    if isDigit c then
      if len == 18 then
        parseNatGo b stop (i + 1)
          (if big then val * 1000000000000000000 + chunk.toNat else chunk.toNat)
          (c.toUInt64 - 48) 1 true
      else parseNatGo b stop (i + 1) val (chunk * 10 + (c.toUInt64 - 48)) (len + 1) big
    else (if big then val * 10 ^ len + chunk.toNat else chunk.toNat, i)
  else (if big then val * 10 ^ len + chunk.toNat else chunk.toNat, i)

/-- A decimal natural at `i` (not necessarily a whole token). -/
def natAt (what : String) (b : ByteArray) (stop i : Nat) : Except String (Nat × Nat) :=
  let r := parseNatGo b stop i 0 0 0 false
  if r.2 == i then
    .error s!"expected {what} (decimal natural), found '{tokStr b i (tokenEnd b stop i)}'"
  else .ok r

@[inline] def atTokEnd (b : ByteArray) (stop i : Nat) : Bool := i ≥ stop || isWs (b.get! i)

/-- A whole whitespace-delimited token that is a decimal natural. -/
def natTok (what : String) (b : ByteArray) (stop i : Nat) : Except String (Nat × Nat) := do
  let i := skipWs b stop i
  let r ← natAt what b stop i
  if atTokEnd b stop r.2 then pure r
  else .error s!"expected {what} (decimal natural), found '{tokStr b i (tokenEnd b stop i)}'"

def kwEMPTY : ByteArray := "EMPTY".toUTF8
def kwNONE : ByteArray := "NONE".toUTF8
def kwNEG : ByteArray := "NEG".toUTF8
def kwADD : ByteArray := "ADD".toUTF8
def kwMUL : ByteArray := "MUL".toUTF8

def expectColon (b : ByteArray) (stop i : Nat) : Except String Nat :=
  if i < stop && b.get! i == colonByte then .ok (i + 1)
  else .error s!"expected ':' in '{tokStr b i (tokenEnd b stop i)}'"

def expectBar (b : ByteArray) (stop i : Nat) : Except String Nat :=
  let i := skipWs b stop i
  if i < stop && b.get! i == barByte then .ok (i + 1) else .error "expected '|'"

def expectEnd (b : ByteArray) (stop i : Nat) : Except String Unit :=
  let i := skipWs b stop i
  if i ≥ stop then .ok ()
  else .error s!"unexpected trailing '{tokStr b i (tokenEnd b stop i)}'"

/-- Whether the next token is `EMPTY`; returns the index after it. -/
def emptyTok? (b : ByteArray) (stop i : Nat) : Option Nat :=
  let i := skipWs b stop i
  let e := tokenEnd b stop i
  if tokIs b i e kwEMPTY then some e else none

/-- Whitespace-separated naturals up to the end of the line. -/
partial def natsGo (what : String) (b : ByteArray) (stop i : Nat) (acc : Array Nat) :
    Except String (Array Nat) :=
  let i := skipWs b stop i
  if i ≥ stop then .ok acc
  else
    let r := parseNatGo b stop i 0 0 0 false
    if r.2 == i || !atTokEnd b stop r.2 then
      .error s!"expected {what} (decimal natural), found '{tokStr b i (tokenEnd b stop i)}'"
    else natsGo what b stop r.2 (acc.push r.1)

/-- `EMPTY`, or one or more naturals, up to the end of the line. -/
def natList (what : String) (b : ByteArray) (stop i : Nat) : Except String (Array Nat) :=
  match emptyTok? b stop i with
  | some e => do
    expectEnd b stop e
    pure #[]
  | none => do
    let r ← natsGo what b stop i #[]
    if r.isEmpty then .error s!"expected {what} values or EMPTY" else pure r

def kindOf (c : UInt8) : Option RawColKind :=
  if c == 70 then some .fixed else if c == 65 then some .advice
  else if c == 73 then some .instance else none

/-- `<F|A|I>` at `i`, followed by `:`; returns the index after the colon. -/
def kindAt (b : ByteArray) (stop i : Nat) : Except String (RawColKind × Nat) :=
  if i < stop then
    match kindOf (b.get! i) with
    | some k => do
      let j ← expectColon b stop (i + 1)
      pure (k, j)
    | none => .error s!"expected column kind F, A or I in '{tokStr b i (tokenEnd b stop i)}'"
  else .error "expected a cell '<F|A|I>:<col>:<row>'"

/-- A whole token `<F|A|I>:<col>:<row>`. -/
def cellTok (b : ByteArray) (stop i : Nat) : Except String (RawCellRef × Nat) := do
  let i := skipWs b stop i
  let (k, j) ← kindAt b stop i
  let (col, j) ← natAt "column index" b stop j
  let j ← expectColon b stop j
  let (row, j) ← natAt "row" b stop j
  if atTokEnd b stop j then pure (⟨k, col, row⟩, j)
  else .error s!"malformed cell '{tokStr b i (tokenEnd b stop i)}'"

/-- A signed rotation at `i`. -/
def intAt (b : ByteArray) (stop i : Nat) : Except String (Int × Nat) :=
  if i < stop && b.get! i == 45 then do
    let (n, j) ← natAt "rotation" b stop (i + 1)
    pure (-(n : Int), j)
  else do
    let (n, j) ← natAt "rotation" b stop i
    pure ((n : Int), j)

/-- One RPN token spanning `[i, e)`. -/
def rpnTok (b : ByteArray) (i e : Nat) : Except String RawExprTok := do
  let bad : Except String RawExprTok := .error s!"malformed expression token '{tokStr b i e}'"
  if tokIs b i e kwNEG then pure .neg
  else if tokIs b i e kwADD then pure .add
  else if tokIs b i e kwMUL then pure .mul
  else
    let c := b.get! i
    if c == 67 then
      let j ← expectColon b e (i + 1)
      let (n, j) ← natAt "constant" b e j
      if j == e then pure (.const n) else bad
    else if c == 83 then
      let j ← expectColon b e (i + 1)
      let (n, j) ← natAt "selector index" b e j
      if j == e then pure (.sel n) else bad
    else
      let start ← if c == 86 then expectColon b e (i + 1) else pure i
      let (k, j) ← kindAt b e start
      let (col, j) ← natAt "column index" b e j
      let j ← expectColon b e j
      let (rot, j) ← intAt b e j
      if j == e then pure (.var k col rot) else bad

/-- RPN tokens up to `|` or the end of the line; returns the index where it stopped. -/
partial def rpnGo (b : ByteArray) (stop i : Nat) (acc : Array RawExprTok) :
    Except String (List RawExprTok × Nat) :=
  let i := skipWs b stop i
  if i ≥ stop || b.get! i == barByte then .ok (acc.toList, i)
  else
    let e := tokenEnd b stop i
    match rpnTok b i e with
    | .error m => .error m
    | .ok t => rpnGo b stop e (acc.push t)

/-- A `:`-separated triple of naturals spanning a whole token. -/
def tripleTok (what : String) (b : ByteArray) (stop i : Nat) : Except String (RawRangeEntry × Nat) := do
  let (x, j) ← natAt what b stop i
  let j ← expectColon b stop j
  let (y, j) ← natAt what b stop j
  let j ← expectColon b stop j
  let (z, j) ← natAt what b stop j
  if atTokEnd b stop j then pure (⟨x, y, z⟩, j)
  else .error s!"malformed {what} '{tokStr b i (tokenEnd b stop i)}'"

partial def triplesGo (what : String) (b : ByteArray) (stop i : Nat) (acc : Array RawRangeEntry) :
    Except String (Array RawRangeEntry) :=
  let i := skipWs b stop i
  if i ≥ stop then .ok acc
  else
    match tripleTok what b stop i with
    | .error m => .error m
    | .ok (t, j) => triplesGo what b stop j (acc.push t)

def tripleList (what : String) (b : ByteArray) (stop i : Nat) :
    Except String (Array RawRangeEntry) :=
  match emptyTok? b stop i with
  | some e => do
    expectEnd b stop e
    pure #[]
  | none => triplesGo what b stop i #[]

partial def permColsGo (b : ByteArray) (stop i : Nat) (acc : Array (RawColKind × Nat)) :
    Except String (Array (RawColKind × Nat)) :=
  let i := skipWs b stop i
  if i ≥ stop then .ok acc
  else
    match (do
      let (k, j) ← kindAt b stop i
      let (col, j) ← natAt "column index" b stop j
      if atTokEnd b stop j then pure ((k, col), j)
      else .error s!"malformed column '{tokStr b i (tokenEnd b stop i)}'" :
        Except String ((RawColKind × Nat) × Nat)) with
    | .error m => .error m
    | .ok (t, j) => permColsGo b stop j (acc.push t)

/-- A name token; returns the index after it. -/
def nameTok (b : ByteArray) (stop i : Nat) : Except String (String × Nat) :=
  let i := skipWs b stop i
  let e := tokenEnd b stop i
  if e == i || b.get! i == barByte then .error "expected a name" else .ok (tokStr b i e, e)

/-- Store `v` at index `idx`, growing the array with `fill`. -/
def setGrow {α : Type} (a : Array α) (idx : Nat) (v fill : α) : Array α :=
  if idx < a.size then a.set! idx v
  else (a ++ Array.replicate (idx - a.size) fill).push v

/-! ### Diagnostics -/

def showCell (e : RawCellRef) : String :=
  let k := match e.kind with
    | .fixed => "F"
    | .advice => "A"
    | .instance => "I"
  s!"{k}:{e.col}:{e.row}"

/-- First `i < n` with `f i = false`. -/
def firstFail (n : Nat) (f : Nat → Bool) : Option Nat :=
  (List.range n).find? (fun i => !f i)

def dimsProblems (p : Nat) (c : RawPlonkCase) : List String :=
  (if p < 2 then ["modulus below 2"] else []) ++
  (if c.numRows = 0 then ["num_rows = 0"] else []) ++
  (if c.numPub > c.numRows then [s!"num_pub = {c.numPub} exceeds num_rows = {c.numRows}"] else []) ++
  (if !rolesOk c then ["role columns are out of range or not distinct (ROLES / RANGE_MAP)"]
   else []) ++
  (if !colsOk p c.colFixed c.numFixed c.numRows then
    ["fixed columns: wrong count, wrong length, or value not reduced mod p"] else []) ++
  (if !colsOk p c.colAdvice c.numAdvice c.numRows then
    ["advice columns: wrong count, wrong length, or value not reduced mod p"] else []) ++
  (if !colsOk p c.colInstance c.numInstance c.numRows then
    ["instance columns: wrong count, wrong length, or value not reduced mod p"] else []) ++
  (if c.publicInputs.size ≠ c.numPub then
    [s!"{c.publicInputs.size} public input(s), expected num_pub = {c.numPub}"] else []) ++
  (if !c.publicInputs.all (fun v => decide (v < p)) then
    ["a public input is not reduced mod p"] else []) ++
  (match firstFail c.numRows (fun r => decide (c.fx c.zeroF r = 0)) with
   | some r => [s!"col_zero[{r}] = {c.fx c.zeroF r} is not 0"]
   | none => []) ++
  (match firstFail c.numRows (fun r => decide (c.fx c.sArith r = 0 ∨ c.fx c.sArith r = 1)) with
   | some r => [s!"s_arith[{r}] = {c.fx c.sArith r} is not boolean"]
   | none => []) ++
  (match firstFail c.numPub (fun i => decide (c.pub i = c.ins c.colInst i)) with
   | some i => [s!"public input {i} differs from the instance column"]
   | none => []) ++
  (c.rangeMap.toList.filter (fun e => !rangeEntryOk p c e)).map (fun e =>
    s!"range table of {e.bits} bits: bad columns, duplicate width, or 2^bits exceeds num_rows / p")

def gatesProblems (p : Nat) (c : RawPlonkCase) : List String :=
  (if c.gates.size ≠ 1 then [s!"{c.gates.size} gate(s), expected exactly 1"]
   else
    match c.gateExpr? with
    | none => ["the gate expression is not well-formed RPN"]
    | some e =>
      (if !exprRefsOk c e then
        ["the gate queries a selector, an out-of-range column or a non-zero rotation"]
       else []) ++
      (if !polyMatches p (plonkCanonGate c) (some e) then
        ["the gate polynomial is not s_arith * (a * b + c - d) mod p"] else [])) ++
  (match firstFail c.numRows (fun r => decide (evalArithGate p c r = 0)) with
   | some r => [s!"arithmetic gate violated on row {r}: s_arith * (a * b + c - d) ≠ 0"]
   | none => [])

def lookupsProblems (c : RawPlonkCase) : List String :=
  (if c.lookups.size ≠ c.rangeMap.size then
    [s!"{c.lookups.size} lookup(s) for {c.rangeMap.size} range table(s)"] else []) ++
  (if c.tables.size ≠ c.rangeMap.size then
    [s!"{c.tables.size} table(s) for {c.rangeMap.size} range table(s)"] else []) ++
  ((List.range c.rangeMap.size).flatMap (fun i =>
    let e := c.rangeMap.getD i default
    if e.bits ≥ 256 then [s!"range table {i}: {e.bits} bits is not supported"]
    else
      (if !lookupShapeOk c i e then
        [s!"lookup {i} ({e.bits} bits) is not (selector F:{e.sel}, input col_a, table F:{e.tbl})"]
       else []) ++
      (if !tableShapeOk c i e (2 ^ e.bits) then
        [s!"table {i} ({e.bits} bits) is not 0 .. 2^bits - 1 on fixed column {e.tbl}"]
       else []) ++
      (match firstFail c.numRows (fun r =>
          decide (c.fx e.tbl r = if r < 2 ^ e.bits then r else 2 ^ e.bits - 1)) with
       | some r => [s!"range table column of {e.bits} bits is not finalized on row {r}"]
       | none => []) ++
      (match firstFail c.numRows (fun r => decide (c.fx e.sel r = 0 ∨ c.fx e.sel r = 1)) with
       | some r => [s!"range selector of {e.bits} bits is not boolean on row {r}"]
       | none => []) ++
      (match firstFail c.numRows (fun r =>
          decide (c.fx e.sel r = 1 → c.adv c.colA r < 2 ^ e.bits)) with
       | some r => [s!"range lookup of {e.bits} bits violated on row {r}: col_a is not below 2^bits"]
       | none => [])))

def copiesProblems (c : RawPlonkCase) : List String :=
  let ws := Std.HashSet.ofList c.witnessCells.toList
  let bad := (List.range c.copies.size).filter (fun i =>
    let cp := c.copies.getD i default
    !(endpointOk c ws.contains cp.1 && endpointOk c ws.contains cp.2 &&
      decide (rawCellVal c cp.1 = rawCellVal c cp.2)))
  (bad.take 5).map (fun i =>
    let cp := c.copies.getD i default
    let why :=
      if !endpointOk c ws.contains cp.1 then
        s!"endpoint {showCell cp.1} is unresolvable, out of bounds or an orphan advice cell"
      else if !endpointOk c ws.contains cp.2 then
        s!"endpoint {showCell cp.2} is unresolvable, out of bounds or an orphan advice cell"
      else "the two cells hold different values"
    s!"copy {i} ({showCell cp.1} == {showCell cp.2}): {why}")

def halo2Problems (p : Nat) (c : RawPlonkCase) : List String :=
  let ex := h2Expected c
  let sel0 := c.h2Selectors.getD 0 #[]
  (if c.h2NumRows ≠ c.numRows then
    [s!"halo2 num_rows = {c.h2NumRows}, expected {c.numRows}"] else []) ++
  (if c.h2BridgeRows ≠ ex.bridges then
    [s!"halo2 bridge_rows = {c.h2BridgeRows}, expected {ex.bridges} (instance-instance copies)"]
   else []) ++
  (if c.h2K > 64 || c.h2NumRows + c.h2BridgeRows + 6 > 2 ^ c.h2K then
    [s!"k = {c.h2K} leaves no room for the usable rows and the blinding rows"] else []) ++
  (if !h2PermOk c then ["an equality-enabled column is missing from the permutation"] else []) ++
  (if c.h2Gates.size ≠ 1 then [s!"{c.h2Gates.size} halo2 gate polynomial(s), expected exactly 1"]
   else if !polyMatches p (h2CanonGate c) c.h2GateExpr? then
    ["the halo2 gate polynomial is not S:0 * (a * b + c - d) mod p"] else []) ++
  (if c.h2Selectors.size ≠ 1 || sel0.size ≠ c.numRows ||
      !allBelow c.numRows (fun r => sel0.getD r false == decide (c.fx c.sArith r = 1)) then
    ["the halo2 selector does not match s_arith"] else []) ++
  (if c.h2RangeCols.size ≠ c.rangeMap.size || c.h2Lookups.size ≠ c.rangeMap.size then
    ["halo2 range columns / lookups do not match the range tables"]
   else
    (List.range c.rangeMap.size).flatMap (fun i =>
      let e := c.rangeMap.getD i default
      if e.bits < 256 && h2RangeOk p c i e (c.h2RangeCols.getD i default) (2 ^ e.bits) then []
      else [s!"halo2 range lookup {i} ({e.bits} bits): lookup expressions or fixed columns differ"])) ++
  (if !(h2ColSized c.h2Fixed c.h2ColConst c.numRows && h2ColSized c.h2Fixed c.h2ColZero c.numRows &&
      allBelow c.numRows (fun r =>
        decide (c.h2fx c.h2ColConst r = c.fx c.constF r) && decide (c.h2fx c.h2ColZero r = 0))) then
    ["halo2 constant / zero fixed columns differ from the system"] else []) ++
  (if !([c.h2ColA, c.h2ColB, c.h2ColC, c.h2ColD].all
        (fun col => h2ColSized c.h2Advice col (c.numRows + c.h2BridgeRows)) &&
      allBelow c.numRows (fun r =>
        decide (c.h2adv c.h2ColA r = c.adv c.colA r) && decide (c.h2adv c.h2ColB r = c.adv c.colB r) &&
        decide (c.h2adv c.h2ColC r = c.adv c.colC r) &&
        decide (c.h2adv c.h2ColD r = c.adv c.colD r))) then
    ["halo2 advice columns differ from the system"] else []) ++
  (if !ex.bridgeOk then ["a bridge advice cell does not hold its public inputs"] else []) ++
  (if !(ex.copies == c.h2Copies) then
    [s!"halo2 constrain_equal calls ({c.h2Copies.size}) are not the translation of the copy constraints ({ex.copies.size} expected)"]
   else []) ++
  (if !(ex.inst == c.h2Inst) then
    [s!"halo2 constrain_instance calls ({c.h2Inst.size}) are not the translation of the copy constraints ({ex.inst.size} expected)"]
   else [])

def instProblems (c : RawPlonkCase) : List String :=
  let l := c.h2Inst.toList
  ((l.filter (fun e =>
      !(decide (e.2.1 = c.h2ColInst) && decide (e.2.2 < c.numPub) && h2InstCellOk c e.1 &&
        decide (h2CellVal c e.1 = c.pub e.2.2)))).take 5).map (fun e =>
    s!"constrain_instance({showCell e.1}, {e.2.1}:{e.2.2}) is out of bounds, binds an unassigned cell, or the cell differs from the public input") ++
  (((List.range c.numPub).filter (fun i =>
      !l.any (fun e => decide (e.2.1 = c.h2ColInst) && decide (e.2.2 = i)))).take 5).map (fun i =>
    s!"public input {i} is not bound by any constrain_instance")

/-- Diagnostics of a rejected case: one `FAIL:` line per failing sub-check. -/
def failLines (p : Nat) (c : RawPlonkCase) : List String :=
  let line (check : String) (ok : Bool) (why : List String) : List String :=
    if ok then []
    else
      let detail := if why.isEmpty then "check failed" else "; ".intercalate why
      [s!"FAIL: PLONK_CASE {c.name} [{check}] {detail}"]
  line "dims" (checkDims p c) (dimsProblems p c) ++
  line "gates" (checkGates p c) (gatesProblems p c) ++
  line "lookups" (checkLookups c) (lookupsProblems c) ++
  line "copies" (checkCopies c) (copiesProblems c) ++
  line "halo2" (checkHalo2 p c) (halo2Problems p c) ++
  line "instCoverage" (checkInstCoverage c) (instProblems c)

/-! ### Line-by-line state machine -/

structure State where
  prime : Option Nat := none
  cur : Option RawPlonkCase := none
  total : Nat := 0
  failed : Nat := 0
  msgs : Array String := #[]

def kwPRIME : ByteArray := "PRIME".toUTF8
def kwPLONK_CASE : ByteArray := "PLONK_CASE".toUTF8
def kwDIMS : ByteArray := "DIMS".toUTF8
def kwROLES : ByteArray := "ROLES".toUTF8
def kwRANGE_MAP : ByteArray := "RANGE_MAP".toUTF8
def kwGATE : ByteArray := "GATE".toUTF8
def kwLOOKUP : ByteArray := "LOOKUP".toUTF8
def kwTABLE : ByteArray := "TABLE".toUTF8
def kwCOPY : ByteArray := "COPY".toUTF8
def kwWITNESS_CELLS : ByteArray := "WITNESS_CELLS".toUTF8
def kwCOL_FIXED : ByteArray := "COL_FIXED".toUTF8
def kwCOL_ADVICE : ByteArray := "COL_ADVICE".toUTF8
def kwCOL_INSTANCE : ByteArray := "COL_INSTANCE".toUTF8
def kwPUBLIC_INPUTS : ByteArray := "PUBLIC_INPUTS".toUTF8
def kwH2_DIMS : ByteArray := "H2_DIMS".toUTF8
def kwH2_ROLES : ByteArray := "H2_ROLES".toUTF8
def kwH2_RANGE : ByteArray := "H2_RANGE".toUTF8
def kwH2_PERM_COLS : ByteArray := "H2_PERM_COLS".toUTF8
def kwH2_GATE : ByteArray := "H2_GATE".toUTF8
def kwH2_LOOKUP : ByteArray := "H2_LOOKUP".toUTF8
def kwH2_SEL : ByteArray := "H2_SEL".toUTF8
def kwH2_FIXED : ByteArray := "H2_FIXED".toUTF8
def kwH2_ADVICE : ByteArray := "H2_ADVICE".toUTF8
def kwH2_COPY : ByteArray := "H2_COPY".toUTF8
def kwH2_INST : ByteArray := "H2_INST".toUTF8
def kwEND : ByteArray := "END".toUTF8

/-- Exactly `n` naturals up to the end of the line. -/
def fixedNats (what : String) (n : Nat) (b : ByteArray) (stop i : Nat) :
    Except String (Array Nat) := do
  let r ← natsGo what b stop i #[]
  if r.size == n then pure r else .error s!"expected '{what}' ({n} naturals), found {r.size}"

/-- `<idx> | <values or EMPTY>`. -/
def indexedNats (what : String) (b : ByteArray) (stop i : Nat) :
    Except String (Nat × Array Nat) := do
  let (idx, j) ← natTok s!"{what} index" b stop i
  let j ← expectBar b stop j
  let vs ← natList s!"{what} value" b stop j
  pure (idx, vs)

/-- A declared column: the index must be below the count announced by `DIMS`. -/
def setCol (what : String) (cols : Array (Array Nat)) (idx : Nat) (vs : Array Nat) :
    Except String (Array (Array Nat)) :=
  if idx < cols.size then .ok (cols.set! idx vs)
  else .error s!"{what} index {idx} out of range (DIMS declares {cols.size}; DIMS must come first)"

def caseLine (c : RawPlonkCase) (b : ByteArray) (stop s e : Nat) : Except String RawPlonkCase := do
  if tokIs b s e kwDIMS then
    let v ← fixedNats "DIMS <num_fixed> <num_advice> <num_instance> <num_rows> <num_pub>" 5 b stop e
    if v[0]! > 4096 || v[1]! > 4096 || v[2]! > 4096 then
      .error "DIMS: more than 4096 columns of one kind"
    else
      pure { c with
        numFixed := v[0]!, numAdvice := v[1]!, numInstance := v[2]!, numRows := v[3]!,
        numPub := v[4]!,
        colFixed := Array.replicate v[0]! #[], colAdvice := Array.replicate v[1]! #[],
        colInstance := Array.replicate v[2]! #[] }
  else if tokIs b s e kwROLES then
    let v ← fixedNats
      "ROLES <s_arith_f> <const_f> <zero_f> <a_adv> <b_adv> <c_adv> <d_adv> <inst_col>" 8 b stop e
    pure { c with
      sArith := v[0]!, constF := v[1]!, zeroF := v[2]!, colA := v[3]!, colB := v[4]!,
      colC := v[5]!, colD := v[6]!, colInst := v[7]! }
  else if tokIs b s e kwRANGE_MAP then
    pure { c with rangeMap := ← tripleList "range entry <bits>:<sel>:<table>" b stop e }
  else if tokIs b s e kwGATE then
    let (name, j) ← nameTok b stop e
    let j ← expectBar b stop j
    let (rpn, j) ← rpnGo b stop j #[]
    expectEnd b stop j
    pure { c with gates := c.gates.push ⟨name, rpn⟩ }
  else if tokIs b s e kwLOOKUP then
    let (name, j) ← nameTok b stop e
    let j ← expectBar b stop j
    let j₀ := skipWs b stop j
    let e₀ := tokenEnd b stop j₀
    let (sel, j) ←
      if tokIs b j₀ e₀ kwNONE then pure ((none : Option (List RawExprTok)), e₀)
      else do
        let (r, j) ← rpnGo b stop j #[]
        pure (some r, j)
    let j ← expectBar b stop j
    let (inp, j) ← rpnGo b stop j #[]
    let j ← expectBar b stop j
    let (tbl, j) ← rpnGo b stop j #[]
    expectEnd b stop j
    pure { c with lookups := c.lookups.push ⟨name, sel, inp, tbl⟩ }
  else if tokIs b s e kwTABLE then
    let (name, j) ← nameTok b stop e
    let (col, j) ← natTok "table fixed column" b stop j
    let j ← expectBar b stop j
    let vs ← natList "table value" b stop j
    pure { c with tables := c.tables.push ⟨name, col, vs⟩ }
  else if tokIs b s e kwCOPY then
    let (l, j) ← cellTok b stop e
    let j ← expectBar b stop j
    let (r, j) ← cellTok b stop j
    expectEnd b stop j
    pure { c with copies := c.copies.push (l, r) }
  else if tokIs b s e kwWITNESS_CELLS then
    pure { c with witnessCells := c.witnessCells ++ (← natList "witness row" b stop e) }
  else if tokIs b s e kwCOL_FIXED then
    let (idx, vs) ← indexedNats "COL_FIXED" b stop e
    pure { c with colFixed := ← setCol "COL_FIXED" c.colFixed idx vs }
  else if tokIs b s e kwCOL_ADVICE then
    let (idx, vs) ← indexedNats "COL_ADVICE" b stop e
    pure { c with colAdvice := ← setCol "COL_ADVICE" c.colAdvice idx vs }
  else if tokIs b s e kwCOL_INSTANCE then
    let (idx, vs) ← indexedNats "COL_INSTANCE" b stop e
    pure { c with colInstance := ← setCol "COL_INSTANCE" c.colInstance idx vs }
  else if tokIs b s e kwPUBLIC_INPUTS then
    pure { c with publicInputs := ← natList "public input" b stop e }
  else if tokIs b s e kwH2_DIMS then
    let v ← fixedNats "H2_DIMS <num_rows> <bridge_rows> <k>" 3 b stop e
    pure { c with h2NumRows := v[0]!, h2BridgeRows := v[1]!, h2K := v[2]! }
  else if tokIs b s e kwH2_ROLES then
    let v ← fixedNats
      "H2_ROLES <const_f> <zero_f> <a_adv> <b_adv> <c_adv> <d_adv> <inst_col>" 7 b stop e
    pure { c with
      h2ColConst := v[0]!, h2ColZero := v[1]!, h2ColA := v[2]!, h2ColB := v[3]!,
      h2ColC := v[4]!, h2ColD := v[5]!, h2ColInst := v[6]! }
  else if tokIs b s e kwH2_RANGE then
    pure { c with h2RangeCols := ← tripleList "range entry <bits>:<sel>:<table>" b stop e }
  else if tokIs b s e kwH2_PERM_COLS then
    match emptyTok? b stop e with
    | some j =>
      expectEnd b stop j
      pure { c with h2PermCols := #[] }
    | none => pure { c with h2PermCols := ← permColsGo b stop e #[] }
  else if tokIs b s e kwH2_GATE then
    let (name, j) ← nameTok b stop e
    let j ← expectBar b stop j
    let (rpn, j) ← rpnGo b stop j #[]
    expectEnd b stop j
    pure { c with h2Gates := c.h2Gates.push ⟨name, rpn⟩ }
  else if tokIs b s e kwH2_LOOKUP then
    let (name, j) ← nameTok b stop e
    let j ← expectBar b stop j
    let (inp, j) ← rpnGo b stop j #[]
    let j ← expectBar b stop j
    let (tbl, j) ← rpnGo b stop j #[]
    expectEnd b stop j
    pure { c with h2Lookups := c.h2Lookups.push ⟨name, inp, tbl⟩ }
  else if tokIs b s e kwH2_SEL then
    let (idx, vs) ← indexedNats "H2_SEL" b stop e
    if idx > 4096 then .error "H2_SEL: selector index above 4096"
    else if !vs.all (fun v => v ≤ 1) then .error "H2_SEL: selector values must be 0 or 1"
    else pure { c with h2Selectors := setGrow c.h2Selectors idx (vs.map (fun v => v == 1)) #[] }
  else if tokIs b s e kwH2_FIXED then
    let (idx, vs) ← indexedNats "H2_FIXED" b stop e
    if idx > 4096 then .error "H2_FIXED: column index above 4096"
    else pure { c with h2Fixed := setGrow c.h2Fixed idx vs #[] }
  else if tokIs b s e kwH2_ADVICE then
    let (idx, vs) ← indexedNats "H2_ADVICE" b stop e
    if idx > 4096 then .error "H2_ADVICE: column index above 4096"
    else pure { c with h2Advice := setGrow c.h2Advice idx vs #[] }
  else if tokIs b s e kwH2_COPY then
    let (l, j) ← cellTok b stop e
    let j ← expectBar b stop j
    let (r, j) ← cellTok b stop j
    expectEnd b stop j
    pure { c with h2Copies := c.h2Copies.push (l, r) }
  else if tokIs b s e kwH2_INST then
    let (cell, j) ← cellTok b stop e
    let j ← expectBar b stop j
    let j := skipWs b stop j
    let (ic, j) ← natAt "instance column" b stop j
    let j ← expectColon b stop j
    let (ir, j) ← natAt "instance row" b stop j
    expectEnd b stop j
    pure { c with h2Inst := c.h2Inst.push (cell, ic, ir) }
  else .error s!"unknown directive '{tokStr b s e}'"

def stepLine (st : State) (b : ByteArray) (pos stop : Nat) : Except String State := do
  let s := skipWs b stop pos
  if s ≥ stop || b.get! s == 35 then return st
  let e := tokenEnd b stop s
  if tokIs b s e kwPRIME then
    if st.cur.isSome then .error "PRIME inside an open case"
    else
      let (p, j) ← natTok "prime modulus" b stop e
      expectEnd b stop j
      if p < 2 then .error "PRIME must be at least 2" else pure { st with prime := some p }
  else if tokIs b s e kwPLONK_CASE then
    if st.cur.isSome then .error "PLONK_CASE inside an open case (missing END)"
    else if st.prime.isNone then .error "PLONK_CASE before PRIME"
    else
      let (name, j) ← nameTok b stop e
      expectEnd b stop j
      pure { st with cur := some { name := name } }
  else if tokIs b s e kwEND then
    expectEnd b stop e
    match st.cur, st.prime with
    | some c, some p =>
      if fastCheckPlonkCase p c then pure { st with cur := none, total := st.total + 1 }
      else
        let lines := failLines p c
        let lines :=
          if lines.isEmpty then [s!"FAIL: PLONK_CASE {c.name} rejected by fastCheckPlonkCase"]
          else lines
        pure { st with
          cur := none, total := st.total + 1, failed := st.failed + 1,
          msgs := st.msgs ++ lines.toArray }
    | _, _ => .error "END without an open case"
  else
    match st.cur with
    | none => .error s!"'{tokStr b s e}' outside a PLONK_CASE"
    | some c =>
      let c ← caseLine c b stop s e
      pure { st with cur := some c }

partial def readAll (stdin : IO.FS.Stream) (acc : ByteArray) : IO ByteArray := do
  let chunk ← stdin.read 1048576
  if chunk.isEmpty then return acc else readAll stdin (acc ++ chunk)

partial def run (b : ByteArray) (pos lineNo : Nat) (st : State) : Except String State :=
  if pos ≥ b.size then .ok st
  else
    let nl := findNl b pos
    match stepLine st b pos nl with
    | .error m => .error s!"line {lineNo}: {m}"
    | .ok st' => run b (nl + 1) (lineNo + 1) st'

end PlonkCheckCLI

def main : IO UInt32 := do
  let stdin ← IO.getStdin
  let input ← PlonkCheckCLI.readAll stdin ByteArray.empty
  match PlonkCheckCLI.run input 0 1 {} with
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
    for m in st.msgs do
      IO.println m
    if st.failed = 0 then
      IO.println s!"OK: verified {st.total} plonk case(s)"
      return 0
    IO.println s!"FAILED: {st.failed} of {st.total} plonk case(s) failed verification"
    return 1
