import Achronyme.IR.CertFast

/-!
  `ir-check` — certified translation validation of the real Rust SSA IR optimizer
  (`const_fold`, `bool_prop` / `bound_inference`, `cse`, `dce` and their fused mirror).

  Reads cases from stdin (blank lines and `#` comments ignored):

      PRIME <decimal_p>                 # optional; defaults to the BN254 scalar field

      IR_CERT <name> <max_var>
      PRE <inst>                        # the program before optimization
      POST <inst>                       # the program after optimization
      FOLD <pre_idx> <val>              # stage 1, increasing pre_idx
      FOLD_DECOMPOSE <pre_idx> <val>
      BOOL_INST <var> <mid1_idx>        # stage 2
      BOOL_PROP <var> <mid1_idx>
      BOOL_MUL_SUB <var> <assert_idx> <mul_idx> <sub_idx> <one_idx> <zero_idx>
      BOUND_RC <var> <bw> <mid1_idx>
      BOUND_DECOMP <var> <bw> <mid1_idx>
      BOUND_WSUM <var> <bw> <assert_idx> <sum_root> <num_steps>
      WSUM_ZERO <node_var> <const_idx>  # exactly <num_steps> WSUM_* lines follow
      WSUM_BIT0 <node_var>
      WSUM_TERM <node_var> <mul_idx> <const_idx> <bool_var> <exp>
      WSUM_ADD <node_var> <add_idx> <left_step> <right_step>
      BOUND_RW <mid1_idx> <bw>          # increasing mid1_idx
      CSE <dup_idx> <dup_var> <canon_var> <canon_idx>      # stage 3, discovery order
      DCE_DROP <mid3_idx>               # stage 4, increasing mid3_idx
      END

      IR_FUSED_PARITY <name> <max_var>  # same body, plus:
      REF_POST <inst>                   # the reference (unfused) output
      END

  `<inst>` is one of

      CONST <r> <val>                   INPUT <r> <0|1> <name_tok>
      ADD|SUB|MUL|DIV <r> <a> <b>       NEG <r> <a>
      MUX <r> <c> <t> <f>               POSEIDON <r> <a> <b>
      NOT <r> <a>                       AND|OR <r> <a> <b>
      ISEQ|ISNEQ|ISLT|ISLE <r> <a> <b>  ISLTB|ISLEB <r> <a> <b> <bw>
      INTDIV|INTMOD <r> <a> <b> <mb>    ASSERTEQ <r> <a> <b>
      ASSERT <r> <a>                    RANGECHECK <r> <a> <bits>
      DECOMPOSE <r> <a> <num_bits> <b0> ... <b_{k-1}>
      WITNESSCALL <prog_hash_u64> <num_out> <o0> ... <num_in> <i0> ...

  Every passing `IR_CERT` invokes `fastCheckIrCert` (backed by `fastCheckIrCert_equisat`);
  every passing `IR_FUSED_PARITY` invokes `fastCheckFusedParity`
  (`fastCheckFusedParity_equisat`). The diagnostics printed for a rejected case only name
  the stage that failed (`const_fold`, `bounds`, `cse`, `dce`, `pub_inputs`, `ref_parity`).

  Exit code: `0` when every case passes, `1` when some case fails, `2` on malformed input
  or when the input contains no case.

  The input is streamed: stdin is read in 1 MiB chunks and each line is parsed in place.
  Decimal naturals are accumulated 18 digits at a time in a `UInt64`.
-/

open Achronyme.IR

namespace IrCheckCLI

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

/-- Decimal digits starting at `i`: 18 digits at a time in a `UInt64`, so variable indices
never touch a big number and a field element costs one big multiplication per 18 digits.
Returns the value and the index after the last digit (`= i` when there is no digit). -/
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

/-- Whitespace-separated decimal naturals up to the end of the line, pushed on `acc`. -/
partial def parseNatsGo (b : ByteArray) (stop i : Nat) (acc : Array Nat) :
    Except String (Array Nat) :=
  let i := skipWs b stop i
  if i ≥ stop then .ok acc
  else
    let r := parseNatGo b stop i 0 0 0
    if r.2 == i || !atTokEnd b stop r.2 then
      .error s!"expected a decimal natural, found '{tokStr b i (tokenEnd b stop i)}'"
    else parseNatsGo b stop r.2 (acc.push r.1)

/-- The rest of the line as exactly `n` decimal naturals. -/
def parseArgs (usage : String) (n : Nat) (b : ByteArray) (stop i : Nat) :
    Except String (Array Nat) :=
  match parseNatsGo b stop i (Array.emptyWithCapacity n) with
  | .error m => .error m
  | .ok a => if a.size == n then .ok a else .error s!"expected '{usage}'"

/-! ### Instructions -/

def kwCONST : ByteArray := "CONST".toUTF8
def kwINPUT : ByteArray := "INPUT".toUTF8
def kwADD : ByteArray := "ADD".toUTF8
def kwSUB : ByteArray := "SUB".toUTF8
def kwMUL : ByteArray := "MUL".toUTF8
def kwDIV : ByteArray := "DIV".toUTF8
def kwNEG : ByteArray := "NEG".toUTF8
def kwMUX : ByteArray := "MUX".toUTF8
def kwPOSEIDON : ByteArray := "POSEIDON".toUTF8
def kwNOT : ByteArray := "NOT".toUTF8
def kwAND : ByteArray := "AND".toUTF8
def kwOR : ByteArray := "OR".toUTF8
def kwISEQ : ByteArray := "ISEQ".toUTF8
def kwISNEQ : ByteArray := "ISNEQ".toUTF8
def kwISLT : ByteArray := "ISLT".toUTF8
def kwISLE : ByteArray := "ISLE".toUTF8
def kwISLTB : ByteArray := "ISLTB".toUTF8
def kwISLEB : ByteArray := "ISLEB".toUTF8
def kwINTDIV : ByteArray := "INTDIV".toUTF8
def kwINTMOD : ByteArray := "INTMOD".toUTF8
def kwASSERTEQ : ByteArray := "ASSERTEQ".toUTF8
def kwASSERT : ByteArray := "ASSERT".toUTF8
def kwRANGECHECK : ByteArray := "RANGECHECK".toUTF8
def kwDECOMPOSE : ByteArray := "DECOMPOSE".toUTF8
def kwWITNESSCALL : ByteArray := "WITNESSCALL".toUTF8

/-- `INPUT <r> <0|1> <name_tok>` after the opcode. -/
def parseInput (b : ByteArray) (stop i : Nat) : Except String FastIRInst :=
  let usage := "expected 'INPUT <r> <0|1> <name_tok>'"
  let s₁ := skipWs b stop i
  let r := parseNatGo b stop s₁ 0 0 0
  if r.2 == s₁ || !atTokEnd b stop r.2 then .error usage
  else
    let s₂ := skipWs b stop r.2
    let v := parseNatGo b stop s₂ 0 0 0
    if v.2 == s₂ || !atTokEnd b stop v.2 || v.1 > 1 then .error usage
    else
      let s₃ := skipWs b stop v.2
      let e₃ := tokenEnd b stop s₃
      if s₃ ≥ stop || skipWs b stop e₃ < stop then .error usage
      else
        match String.fromUTF8? (b.extract s₃ e₃) with
        | some name => .ok (.input r.1 (v.1 == 1) name)
        | none => .error "INPUT name is not valid UTF-8"

/-- `<num_out> <o0> ... <num_in> <i0> ...` laid out in `a` from index 1. -/
def parseWitnessCall (a : Array Nat) : Except String FastIRInst :=
  let usage := "expected 'WITNESSCALL <prog_hash_u64> <num_out> <o0> ... <num_in> <i0> ...'"
  if a.size < 3 then .error usage
  else
    let hash := a[0]!
    let nOut := a[1]!
    if hash ≥ 18446744073709551616 then .error "WITNESSCALL program hash does not fit in 64 bits"
    else if a.size < 3 + nOut then .error usage
    else
      let nIn := a[2 + nOut]!
      if a.size != 3 + nOut + nIn then .error usage
      else
        .ok (.witnessCall (a.extract 2 (2 + nOut)) (a.extract (3 + nOut) (3 + nOut + nIn))
          (UInt64.ofNat hash))

/-- One instruction: the opcode token starts at or after `i`. -/
def parseInst (b : ByteArray) (stop i : Nat) : Except String FastIRInst :=
  let s := skipWs b stop i
  let e := tokenEnd b stop s
  if s ≥ stop then .error "expected an instruction"
  else if tokIs b s e kwINPUT then parseInput b stop e
  else
    let args (usage : String) (n : Nat) (k : Array Nat → FastIRInst) :
        Except String FastIRInst :=
      match parseArgs usage n b stop e with
      | .error m => .error m
      | .ok a => .ok (k a)
    if tokIs b s e kwCONST then args "CONST <r> <val>" 2 fun a => .const a[0]! a[1]!
    else if tokIs b s e kwADD then args "ADD <r> <a> <b>" 3 fun a => .add a[0]! a[1]! a[2]!
    else if tokIs b s e kwSUB then args "SUB <r> <a> <b>" 3 fun a => .sub a[0]! a[1]! a[2]!
    else if tokIs b s e kwMUL then args "MUL <r> <a> <b>" 3 fun a => .mul a[0]! a[1]! a[2]!
    else if tokIs b s e kwDIV then args "DIV <r> <a> <b>" 3 fun a => .div a[0]! a[1]! a[2]!
    else if tokIs b s e kwNEG then args "NEG <r> <a>" 2 fun a => .neg a[0]! a[1]!
    else if tokIs b s e kwMUX then
      args "MUX <r> <c> <t> <f>" 4 fun a => .mux a[0]! a[1]! a[2]! a[3]!
    else if tokIs b s e kwPOSEIDON then
      args "POSEIDON <r> <a> <b>" 3 fun a => .poseidonHash a[0]! a[1]! a[2]!
    else if tokIs b s e kwNOT then args "NOT <r> <a>" 2 fun a => .not a[0]! a[1]!
    else if tokIs b s e kwAND then args "AND <r> <a> <b>" 3 fun a => .and a[0]! a[1]! a[2]!
    else if tokIs b s e kwOR then args "OR <r> <a> <b>" 3 fun a => .or a[0]! a[1]! a[2]!
    else if tokIs b s e kwISEQ then args "ISEQ <r> <a> <b>" 3 fun a => .isEq a[0]! a[1]! a[2]!
    else if tokIs b s e kwISNEQ then
      args "ISNEQ <r> <a> <b>" 3 fun a => .isNeq a[0]! a[1]! a[2]!
    else if tokIs b s e kwISLT then args "ISLT <r> <a> <b>" 3 fun a => .isLt a[0]! a[1]! a[2]!
    else if tokIs b s e kwISLE then args "ISLE <r> <a> <b>" 3 fun a => .isLe a[0]! a[1]! a[2]!
    else if tokIs b s e kwISLTB then
      args "ISLTB <r> <a> <b> <bw>" 4 fun a => .isLtBounded a[0]! a[1]! a[2]! a[3]!
    else if tokIs b s e kwISLEB then
      args "ISLEB <r> <a> <b> <bw>" 4 fun a => .isLeBounded a[0]! a[1]! a[2]! a[3]!
    else if tokIs b s e kwINTDIV then
      args "INTDIV <r> <a> <b> <mb>" 4 fun a => .intDiv a[0]! a[1]! a[2]! a[3]!
    else if tokIs b s e kwINTMOD then
      args "INTMOD <r> <a> <b> <mb>" 4 fun a => .intMod a[0]! a[1]! a[2]! a[3]!
    else if tokIs b s e kwASSERTEQ then
      args "ASSERTEQ <r> <a> <b>" 3 fun a => .assertEq a[0]! a[1]! a[2]!
    else if tokIs b s e kwASSERT then args "ASSERT <r> <a>" 2 fun a => .assert a[0]! a[1]!
    else if tokIs b s e kwRANGECHECK then
      args "RANGECHECK <r> <a> <bits>" 3 fun a => .rangeCheck a[0]! a[1]! a[2]!
    else if tokIs b s e kwDECOMPOSE then
      match parseNatsGo b stop e #[] with
      | .error m => .error m
      | .ok a =>
        if a.size < 3 then .error "expected 'DECOMPOSE <r> <a> <num_bits> <b0> ...'"
        else .ok (.decompose a[0]! a[1]! a[2]! (a.extract 3 a.size))
    else if tokIs b s e kwWITNESSCALL then
      match parseNatsGo b stop e #[] with
      | .error m => .error m
      | .ok a => parseWitnessCall a
    else .error s!"unknown opcode '{tokStr b s e}'"

/-! ### Cases -/

inductive CaseKind where
  | cert
  | parity

/-- A `BOUND_WSUM` header whose step lines are still being read. -/
structure PendingWSum where
  var : Nat
  bw : Nat
  assertIdx : Nat
  sumRoot : Nat
  numSteps : Nat

structure OpenCase where
  name : String
  kind : CaseKind
  maxVar : Nat
  pre : Array FastIRInst := #[]
  post : Array FastIRInst := #[]
  refPost : Array FastIRInst := #[]
  folds : Array FoldEntry := #[]
  boolWits : Array BoolWit := #[]
  boundWits : Array BoundWit := #[]
  boundRewrites : Array BoundRewrite := #[]
  cseEntries : Array CseEntry := #[]
  dceDrops : Array Nat := #[]
  pending : Option PendingWSum := none
  wsumSteps : Array WSumStep := #[]

structure State where
  prime : Nat := Achronyme.Field.BN254_P
  cur : Option OpenCase := none
  total : Nat := 0
  failed : Nat := 0
  /-- Failure reports not yet printed. -/
  msgs : Array String := #[]

def stageName : IrStage → String
  | .prime => "prime (p must be an odd prime)"
  | .constFold => "const_fold"
  | .bounds => "bounds"
  | .cse => "cse"
  | .dce => "dce"
  | .pubInputs => "pub_inputs"

/-- Run the verified checker of a closed case; `none` when it passes, the report otherwise. -/
def finishCase (p : Nat) (c : OpenCase) : Option String :=
  let cert : IrCert :=
    { maxVar := c.maxVar, pre := c.pre, folds := c.folds, boolWits := c.boolWits,
      boundWits := c.boundWits, boundRewrites := c.boundRewrites,
      cseEntries := c.cseEntries, dceDrops := c.dceDrops, post := c.post }
  let sizes :=
    s!"pre={c.pre.size}, post={c.post.size}, folds={c.folds.size}, " ++
      s!"bool_wits={c.boolWits.size}, bound_wits={c.boundWits.size}, " ++
      s!"bound_rewrites={c.boundRewrites.size}, cse={c.cseEntries.size}, " ++
      s!"dce_drops={c.dceDrops.size}"
  match c.kind with
  | .cert =>
    if fastCheckIrCert p cert then none
    else
      let stage :=
        match irCertFailure p cert with
        | some st => stageName st
        | none => "unknown"
      some s!"FAIL: IR_CERT case {c.name} failed at stage {stage} ({sizes})"
  | .parity =>
    if fastCheckFusedParity p cert c.refPost then none
    else
      let stage :=
        match irCertFailure p cert with
        | some st => stageName st
        | none => "ref_parity"
      some
        (s!"FAIL: IR_FUSED_PARITY case {c.name} failed at stage {stage} " ++
          s!"({sizes}, ref_post={c.refPost.size})")

def kwPRE : ByteArray := "PRE".toUTF8
def kwPOST : ByteArray := "POST".toUTF8
def kwREF_POST : ByteArray := "REF_POST".toUTF8
def kwFOLD : ByteArray := "FOLD".toUTF8
def kwFOLD_DECOMPOSE : ByteArray := "FOLD_DECOMPOSE".toUTF8
def kwBOOL_INST : ByteArray := "BOOL_INST".toUTF8
def kwBOOL_PROP : ByteArray := "BOOL_PROP".toUTF8
def kwBOOL_MUL_SUB : ByteArray := "BOOL_MUL_SUB".toUTF8
def kwBOUND_RC : ByteArray := "BOUND_RC".toUTF8
def kwBOUND_DECOMP : ByteArray := "BOUND_DECOMP".toUTF8
def kwBOUND_WSUM : ByteArray := "BOUND_WSUM".toUTF8
def kwWSUM_ZERO : ByteArray := "WSUM_ZERO".toUTF8
def kwWSUM_BIT0 : ByteArray := "WSUM_BIT0".toUTF8
def kwWSUM_TERM : ByteArray := "WSUM_TERM".toUTF8
def kwWSUM_ADD : ByteArray := "WSUM_ADD".toUTF8
def kwBOUND_RW : ByteArray := "BOUND_RW".toUTF8
def kwCSE : ByteArray := "CSE".toUTF8
def kwDCE_DROP : ByteArray := "DCE_DROP".toUTF8
def kwEND : ByteArray := "END".toUTF8
def kwIR_CERT : ByteArray := "IR_CERT".toUTF8
def kwIR_FUSED_PARITY : ByteArray := "IR_FUSED_PARITY".toUTF8
def kwPRIME : ByteArray := "PRIME".toUTF8

/-- `<name> <max_var>` up to the end of the line. -/
def parseHeader (label : String) (b : ByteArray) (stop i : Nat) : Except String (String × Nat) :=
  let usage := s!"expected '{label} <name> <max_var>'"
  let s := skipWs b stop i
  let e := tokenEnd b stop s
  if s ≥ stop then .error usage
  else
    let s₂ := skipWs b stop e
    let r := parseNatGo b stop s₂ 0 0 0
    if r.2 == s₂ || !atTokEnd b stop r.2 then
      if s₂ ≥ stop then .error usage
      else .error s!"expected max_var (decimal natural), found '{tokStr b s₂ (tokenEnd b stop s₂)}'"
    else if skipWs b stop r.2 < stop then .error usage
    else .ok (tokStr b s e, r.1)

def openCase (st : State) (label : String) (kind : CaseKind) (b : ByteArray) (stop i : Nat) :
    Except String State :=
  if st.cur.isSome then .error s!"{label} inside an open case (missing END)"
  else
    match parseHeader label b stop i with
    | .error m => .error m
    | .ok (name, mv) => .ok { st with cur := some { name := name, kind := kind, maxVar := mv } }

/-- Record one step of the pending weighted sum; close it when it is complete. -/
def pushWSumStep (c : OpenCase) (step : WSumStep) : Except String OpenCase :=
  match c.pending with
  | none => .error "WSUM_* step outside of a BOUND_WSUM block"
  | some pw =>
    let steps := c.wsumSteps.push step
    if steps.size == pw.numSteps then
      .ok { c with
        pending := none, wsumSteps := #[],
        boundWits :=
          c.boundWits.push (.fromWeightedSum pw.var pw.bw pw.assertIdx pw.sumRoot steps) }
    else .ok { c with wsumSteps := steps }

/-- A directive of an open case with a fixed number of numeric arguments. The open case is
taken out of the state before its arrays are extended, so every `push` is in place. -/
def withArgs (st : State) (label usage : String) (n : Nat) (b : ByteArray) (stop i : Nat)
    (k : OpenCase → Array Nat → Except String OpenCase) (allowPending : Bool := false) :
    Except String State :=
  match st.cur with
  | none => .error s!"{label} outside of a case"
  | some c =>
    if c.pending.isSome && !allowPending then
      .error s!"{label} inside an unfinished BOUND_WSUM block"
    else
      let st := { st with cur := none }
      match parseArgs usage n b stop i with
      | .error m => .error m
      | .ok a =>
        match k c a with
        | .error m => .error m
        | .ok c' => .ok { st with cur := some c' }

/-- A directive of an open case carrying one instruction. -/
def withInst (st : State) (label : String) (b : ByteArray) (stop i : Nat)
    (k : OpenCase → FastIRInst → Except String OpenCase) : Except String State :=
  match st.cur with
  | none => .error s!"{label} outside of a case"
  | some c =>
    if c.pending.isSome then .error s!"{label} inside an unfinished BOUND_WSUM block"
    else
      let st := { st with cur := none }
      match parseInst b stop i with
      | .error m => .error m
      | .ok inst =>
        match k c inst with
        | .error m => .error m
        | .ok c' => .ok { st with cur := some c' }

/-- Process the line `b[start, stop)`. -/
def stepLine (st : State) (b : ByteArray) (start stop : Nat) : Except String State :=
  let s := skipWs b stop start
  if s ≥ stop then .ok st
  else if b.get! s == 35 then .ok st
  else
    let e := tokenEnd b stop s
    if tokIs b s e kwPRE then
      withInst st "PRE" b stop e fun c inst => .ok { c with pre := c.pre.push inst }
    else if tokIs b s e kwPOST then
      withInst st "POST" b stop e fun c inst => .ok { c with post := c.post.push inst }
    else if tokIs b s e kwREF_POST then
      withInst st "REF_POST" b stop e fun c inst =>
        match c.kind with
        | .parity => .ok { c with refPost := c.refPost.push inst }
        | .cert => .error "REF_POST is only accepted inside IR_FUSED_PARITY"
    else if tokIs b s e kwFOLD then
      withArgs st "FOLD" "FOLD <pre_idx> <val>" 2 b stop e fun c a =>
        .ok { c with folds := c.folds.push (.foldConst a[0]! a[1]!) }
    else if tokIs b s e kwFOLD_DECOMPOSE then
      withArgs st "FOLD_DECOMPOSE" "FOLD_DECOMPOSE <pre_idx> <val>" 2 b stop e fun c a =>
        .ok { c with folds := c.folds.push (.foldDecompose a[0]! a[1]!) }
    else if tokIs b s e kwBOOL_INST then
      withArgs st "BOOL_INST" "BOOL_INST <var> <mid1_idx>" 2 b stop e fun c a =>
        .ok { c with boolWits := c.boolWits.push (.fromInst a[0]! a[1]!) }
    else if tokIs b s e kwBOOL_PROP then
      withArgs st "BOOL_PROP" "BOOL_PROP <var> <mid1_idx>" 2 b stop e fun c a =>
        .ok { c with boolWits := c.boolWits.push (.fromProp a[0]! a[1]!) }
    else if tokIs b s e kwBOOL_MUL_SUB then
      withArgs st "BOOL_MUL_SUB"
        "BOOL_MUL_SUB <var> <assert_idx> <mul_idx> <sub_idx> <one_idx> <zero_idx>" 6 b stop e
        fun c a =>
          .ok { c with
            boolWits := c.boolWits.push (.fromMulSubOne a[0]! a[1]! a[2]! a[3]! a[4]! a[5]!) }
    else if tokIs b s e kwBOUND_RC then
      withArgs st "BOUND_RC" "BOUND_RC <var> <bw> <mid1_idx>" 3 b stop e fun c a =>
        .ok { c with boundWits := c.boundWits.push (.fromRangeCheck a[0]! a[1]! a[2]!) }
    else if tokIs b s e kwBOUND_DECOMP then
      withArgs st "BOUND_DECOMP" "BOUND_DECOMP <var> <bw> <mid1_idx>" 3 b stop e fun c a =>
        .ok { c with boundWits := c.boundWits.push (.fromDecompose a[0]! a[1]! a[2]!) }
    else if tokIs b s e kwBOUND_WSUM then
      withArgs st "BOUND_WSUM" "BOUND_WSUM <var> <bw> <assert_idx> <sum_root> <num_steps>" 5
        b stop e fun c a =>
          if a[4]! == 0 then
            .ok { c with
              boundWits := c.boundWits.push (.fromWeightedSum a[0]! a[1]! a[2]! a[3]! #[]) }
          else
            .ok { c with
              pending := some
                { var := a[0]!, bw := a[1]!, assertIdx := a[2]!, sumRoot := a[3]!,
                  numSteps := a[4]! } }
    else if tokIs b s e kwWSUM_ZERO then
      withArgs st "WSUM_ZERO" "WSUM_ZERO <node_var> <const_idx>" 2 b stop e
        (fun c a => pushWSumStep c (.zero a[0]! a[1]!)) (allowPending := true)
    else if tokIs b s e kwWSUM_BIT0 then
      withArgs st "WSUM_BIT0" "WSUM_BIT0 <node_var>" 1 b stop e
        (fun c a => pushWSumStep c (.bit0 a[0]!)) (allowPending := true)
    else if tokIs b s e kwWSUM_TERM then
      withArgs st "WSUM_TERM" "WSUM_TERM <node_var> <mul_idx> <const_idx> <bool_var> <exp>" 5
        b stop e (fun c a => pushWSumStep c (.term a[0]! a[1]! a[2]! a[3]! a[4]!))
        (allowPending := true)
    else if tokIs b s e kwWSUM_ADD then
      withArgs st "WSUM_ADD" "WSUM_ADD <node_var> <add_idx> <left_step> <right_step>" 4
        b stop e (fun c a => pushWSumStep c (.add a[0]! a[1]! a[2]! a[3]!))
        (allowPending := true)
    else if tokIs b s e kwBOUND_RW then
      withArgs st "BOUND_RW" "BOUND_RW <mid1_idx> <bw>" 2 b stop e fun c a =>
        .ok { c with boundRewrites := c.boundRewrites.push { mid1Idx := a[0]!, bw := a[1]! } }
    else if tokIs b s e kwCSE then
      withArgs st "CSE" "CSE <dup_idx> <dup_var> <canon_var> <canon_idx>" 4 b stop e fun c a =>
        .ok { c with
          cseEntries := c.cseEntries.push
            { dupIdx := a[0]!, dupVar := a[1]!, canonVar := a[2]!, canonIdx := a[3]! } }
    else if tokIs b s e kwDCE_DROP then
      withArgs st "DCE_DROP" "DCE_DROP <mid3_idx>" 1 b stop e fun c a =>
        .ok { c with dceDrops := c.dceDrops.push a[0]! }
    else if tokIs b s e kwEND then
      match st.cur with
      | some c =>
        if skipWs b stop e < stop then .error "expected 'END'"
        else if c.pending.isSome then .error "END inside an unfinished BOUND_WSUM block"
        else
          let st := { st with cur := none }
          match finishCase st.prime c with
          | none => .ok { st with total := st.total + 1 }
          | some msg =>
            .ok { st with total := st.total + 1, failed := st.failed + 1, msgs := st.msgs.push msg }
      | none => .error "END without an open case"
    else if tokIs b s e kwIR_CERT then openCase st "IR_CERT" .cert b stop e
    else if tokIs b s e kwIR_FUSED_PARITY then openCase st "IR_FUSED_PARITY" .parity b stop e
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
        else .ok { st with prime := r.1 }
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

end IrCheckCLI

def main : IO UInt32 := do
  let stdin ← IO.getStdin
  match ← IrCheckCLI.loop stdin {} ByteArray.empty 1 with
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
      IO.println s!"OK: verified {st.total} IR optimizer case(s)"
      return 0
    IO.println s!"FAILED: {st.failed} of {st.total} IR optimizer case(s) failed verification"
    return 1
