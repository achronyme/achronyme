import Achronyme.Field.Fp
import Achronyme.Field.GrindRing

/-
  Phase 1B.2b — SSA IR passes: `bool_prop` and `const_fold`.

  * A faithful model of the SSA IR instructions that matter for
    `ir/src/passes/bool_prop.rs` and `ir/src/passes/const_fold.rs`, together with
    their circuit (constraint) semantics over `Fp p`.
  * `boolProp_sound`: every variable in the `proven_boolean` set is `0` or `1` in
    every satisfying assignment; `skip_bool_check_sound`: dropping the boolean
    enforcement `v * (1 - v) = 0` for proven-boolean operands keeps the solution set.
  * `constFoldSafe_sound_complete`: constant folding *with the exact soundness
    guards* preserves the solution set, plus mechanized counterexamples for two
    real unguarded folds of `const_fold.rs`.
-/

namespace Achronyme.Optimize

open Achronyme.Field

/-- SSA variable identifiers (`SsaVar(u32)` in Rust). -/
abbrev SsaVar := Nat

/-- The IR instructions relevant to `bool_prop` / `const_fold`
(`ir-core/src/types/instruction.rs`). -/
inductive IRInst (F : Type) where
  | const (res : SsaVar) (val : F)
  | input (res : SsaVar) (isPublic : Bool)
  | add (res lhs rhs : SsaVar)
  | sub (res lhs rhs : SsaVar)
  | mul (res lhs rhs : SsaVar)
  | div (res lhs rhs : SsaVar)
  | neg (res op : SsaVar)
  | mux (res cond t f : SsaVar)
  | assertEq (res lhs rhs : SsaVar)
  | rangeCheck (res op : SsaVar) (bits : Nat)
  | not (res op : SsaVar)
  | and (res lhs rhs : SsaVar)
  | or (res lhs rhs : SsaVar)
  | isEq (res lhs rhs : SsaVar)
  | isNeq (res lhs rhs : SsaVar)
  | isLt (res lhs rhs : SsaVar)
  | isLe (res lhs rhs : SsaVar)
  | isLtBounded (res lhs rhs : SsaVar) (bw : Nat)
  | isLeBounded (res lhs rhs : SsaVar) (bw : Nat)
  | assert (res op : SsaVar)
  | decompose (res op : SsaVar) (bitResults : List SsaVar) (numBits : Nat)

/-- The variable an instruction defines (`Instruction::result_var`). -/
def IRInst.result {F : Type} : IRInst F → SsaVar
  | .const r _ | .input r _ | .add r _ _ | .sub r _ _ | .mul r _ _ | .div r _ _
  | .neg r _ | .mux r _ _ _ | .assertEq r _ _ | .rangeCheck r _ _ | .not r _
  | .and r _ _ | .or r _ _ | .isEq r _ _ | .isNeq r _ _ | .isLt r _ _ | .isLe r _ _
  | .isLtBounded r _ _ _ | .isLeBounded r _ _ _ | .assert r _ | .decompose r _ _ _ => r

variable {p : Nat} [FactPrime p]

/-! ### Constraint semantics -/

/-- `x ∈ {0, 1}`. -/
def IsBool (x : Fp p) : Prop := x = 0 ∨ x = 1

/-- The field encoding of a decidable proposition (`1` if it holds, `0` otherwise). -/
def boolF (c : Prop) [Decidable c] : Fp p := if c then 1 else 0

/-- The field encoding of the lowest bit of `n`. -/
def bitF (n : Nat) : Fp p := if n % 2 = 1 then 1 else 0

/-- `bits` holds the little-endian binary digits of `n` (bit `i` of `n` in position `i`). -/
def BitsOf (env : SsaVar → Fp p) : Nat → List SsaVar → Prop
  | _, [] => True
  | n, b :: bs => env b = bitF n ∧ BitsOf env (n / 2) bs

/-- Little-endian value `∑ bᵢ · 2ⁱ` of a list of bit variables, as a natural number. -/
def bitsValue (env : SsaVar → Fp p) : List SsaVar → Nat
  | [] => 0
  | b :: bs => (env b).val + 2 * bitsValue env bs

/-- Satisfaction of one instruction by an assignment, following the constraints the
R1CS/Plonkish lowering emits (including the implicit ones: `rhs ≠ 0` for `div`,
boolean enforcement of the operands of `mux`/`not`/`and`/`or`, range bounds). -/
def SatInst (env : SsaVar → Fp p) : IRInst (Fp p) → Prop
  | .const r v => env r = v
  | .input _ _ => True
  | .add r a b => env r = env a + env b
  | .sub r a b => env r = env a - env b
  | .mul r a b => env r = env a * env b
  | .div r a b => env b ≠ 0 ∧ env r * env b = env a
  | .neg r a => env r = -env a
  | .mux r c t f => IsBool (env c) ∧ env r = env c * (env t - env f) + env f
  | .assertEq r a b => env a = env b ∧ env r = env b
  | .rangeCheck r a bits => (env a).val < 2 ^ bits ∧ env r = env a
  | .not r a => IsBool (env a) ∧ env r = 1 - env a
  | .and r a b => IsBool (env a) ∧ IsBool (env b) ∧ env r = env a * env b
  | .or r a b => IsBool (env a) ∧ IsBool (env b) ∧ env r = env a + env b - env a * env b
  | .isEq r a b => env r = boolF (env a = env b)
  | .isNeq r a b => env r = boolF (env a ≠ env b)
  | .isLt r a b => env r = boolF ((env a).val < (env b).val)
  | .isLe r a b => env r = boolF ((env a).val ≤ (env b).val)
  | .isLtBounded r a b bw =>
      (env a).val < 2 ^ bw ∧ (env b).val < 2 ^ bw ∧ env r = boolF ((env a).val < (env b).val)
  | .isLeBounded r a b bw =>
      (env a).val < 2 ^ bw ∧ (env b).val < 2 ^ bw ∧ env r = boolF ((env a).val ≤ (env b).val)
  | .assert r a => env a = 1 ∧ env r = env a
  | .decompose r a bits n =>
      bits.length = n ∧ (∀ b ∈ bits, IsBool (env b)) ∧ (env a).val < 2 ^ n ∧
        BitsOf env (env a).val bits ∧ env r = env a

/-- An assignment satisfies a program when it satisfies every instruction. -/
def SatIR (env : SsaVar → Fp p) (prog : List (IRInst (Fp p))) : Prop :=
  ∀ inst ∈ prog, SatInst env inst

theorem satIR_nil (env : SsaVar → Fp p) : SatIR env [] := by
  intro i hi; cases hi

theorem satIR_cons (env : SsaVar → Fp p) (i : IRInst (Fp p)) (is : List (IRInst (Fp p))) :
    SatIR env (i :: is) ↔ SatInst env i ∧ SatIR env is := by
  simp [SatIR]

theorem satIR_append (env : SsaVar → Fp p) (xs ys : List (IRInst (Fp p))) :
    SatIR env (xs ++ ys) ↔ SatIR env xs ∧ SatIR env ys := by
  simp only [SatIR, List.mem_append]
  exact ⟨fun h => ⟨fun i hi => h i (Or.inl hi), fun i hi => h i (Or.inr hi)⟩,
    fun h i hi => hi.elim (h.1 i) (h.2 i)⟩

theorem satIR_singleton (env : SsaVar → Fp p) (i : IRInst (Fp p)) :
    SatIR env [i] ↔ SatInst env i := by
  simp [SatIR]

/-! ### Boolean facts -/

theorem isBool_zero : IsBool (0 : Fp p) := Or.inl rfl

theorem isBool_one : IsBool (1 : Fp p) := Or.inr rfl

theorem isBool_boolF (c : Prop) [Decidable c] : IsBool (boolF c : Fp p) := by
  unfold boolF; split
  · exact isBool_one
  · exact isBool_zero

theorem isBool_bitF (n : Nat) : IsBool (bitF n : Fp p) := by
  unfold bitF; split
  · exact isBool_one
  · exact isBool_zero

/-- `IsBool` is exactly the R1CS boolean-enforcement constraint. -/
theorem isBool_iff_constraint (x : Fp p) : IsBool x ↔ x * (1 - x) = 0 :=
  (PrimeField.bool_mul_sub_eq_zero x).symm

theorem isBool_not {x : Fp p} (h : IsBool x) : IsBool (1 - x) := by
  rcases h with rfl | rfl
  · exact Or.inr (PrimeField.sub_zero _)
  · exact Or.inl (PrimeField.sub_self _)

theorem isBool_and {x y : Fp p} (hx : IsBool x) (_hy : IsBool y) : IsBool (x * y) := by
  rcases hx with rfl | rfl
  · exact Or.inl (PrimeField.zero_mul _)
  · rw [PrimeField.one_mul]; exact _hy

theorem isBool_or {x y : Fp p} (hx : IsBool x) (hy : IsBool y) : IsBool (x + y - x * y) := by
  rcases hx with rfl | rfl
  · have e : (0 : Fp p) + y - 0 * y = y := by grind
    rw [e]; exact hy
  · have e : (1 : Fp p) + y - 1 * y = 1 := by grind
    rw [e]; exact isBool_one

theorem isBool_mux {c t f : Fp p} (hc : IsBool c) (ht : IsBool t) (hf : IsBool f) :
    IsBool (c * (t - f) + f) := by
  rcases hc with rfl | rfl
  · have e : (0 : Fp p) * (t - f) + f = f := by grind
    rw [e]; exact hf
  · have e : (1 : Fp p) * (t - f) + f = t := by grind
    rw [e]; exact ht

theorem bitF_val (n : Nat) : (bitF n : Fp p).val = n % 2 := by
  unfold bitF; split
  · rw [Fp.val_one]; omega
  · rw [Fp.val_zero]; omega

theorem bitsOf_isBool {env : SsaVar → Fp p} :
    ∀ {n : Nat} {bits : List SsaVar}, BitsOf env n bits → ∀ b ∈ bits, IsBool (env b)
  | _, [], _, b, hb => by cases hb
  | n, x :: xs, h, b, hb => by
    rcases List.mem_cons.mp hb with rfl | hb
    · rw [h.1]; exact isBool_bitF n
    · exact bitsOf_isBool h.2 b hb

/-- The bit-wise semantics of `decompose` is the recomposition `op = ∑ bᵢ · 2ⁱ`. -/
theorem bitsOf_bitsValue {env : SsaVar → Fp p} :
    ∀ {n : Nat} {bits : List SsaVar}, BitsOf env n bits → n < 2 ^ bits.length →
      bitsValue env bits = n
  | n, [], _, hn => by
    simp at hn
    simp [bitsValue, hn]
  | n, x :: xs, h, hn => by
    have hlt : n / 2 < 2 ^ xs.length := by
      rw [List.length_cons, Nat.pow_succ] at hn
      omega
    have ih := bitsOf_bitsValue h.2 hlt
    simp only [bitsValue]
    rw [ih, h.1, bitF_val]
    omega

/-! ### `bool_prop`: the `proven_boolean` forward analysis -/

/-- Insert one variable into a (dense) variable set. -/
def markB (S : SsaVar → Bool) (v : SsaVar) : SsaVar → Bool := fun x => x == v || S x

/-- Insert a list of variables into a variable set. -/
def markAll (S : SsaVar → Bool) (vs : List SsaVar) : SsaVar → Bool :=
  fun x => vs.contains x || S x

/-- Insert an optional variable. -/
def markOpt (S : SsaVar → Bool) : Option SsaVar → SsaVar → Bool
  | some v => markB S v
  | none => S

/-- `is_sub_one`: `var` is defined as `Sub(base, Const(1))`.
`defs` models `DefIndex`, `cdefs` models `ConstIndex`. -/
def isSubOne (defs : SsaVar → Option (IRInst (Fp p))) (cdefs : SsaVar → Option (Fp p))
    (var base : SsaVar) : Bool :=
  match defs var with
  | some (.sub _ l r) => l == base && cdefs r == some 1
  | _ => false

/-- `try_detect_boolean_enforcement`: `mulSide = Mul(v, Sub(v, 1))` (either operand
order) and `zeroSide = Const(0)` — the Circom idiom `v * (v - 1) === 0`. -/
def detectBoolEnforcement (defs : SsaVar → Option (IRInst (Fp p)))
    (cdefs : SsaVar → Option (Fp p)) (mulSide zeroSide : SsaVar) : Option SsaVar :=
  match cdefs zeroSide with
  | some z =>
    if z = 0 then
      match defs mulSide with
      | some (.mul _ a b) =>
        if isSubOne defs cdefs b a then some a
        else if isSubOne defs cdefs a b then some b
        else none
      | _ => none
    else none
  | none => none

/-- One iteration of the `for inst in &program.instructions` loop of
`proven_boolean_dense`. -/
def bpStep (defs : SsaVar → Option (IRInst (Fp p))) (cdefs : SsaVar → Option (Fp p))
    (S : SsaVar → Bool) : IRInst (Fp p) → SsaVar → Bool
  | .const r v => if v = 0 ∨ v = 1 then markB S r else S
  | .isEq r _ _ | .isNeq r _ _ | .isLt r _ _ | .isLe r _ _
  | .isLtBounded r _ _ _ | .isLeBounded r _ _ _ => markB S r
  | .not r a => if S a then markB S r else S
  | .and r a b => if S a && S b then markB S r else S
  | .or r a b => if S a && S b then markB S r else S
  | .mux r _ t f => if S t && S f then markB S r else S
  | .rangeCheck r a bits => if bits = 1 then markB (markB S r) a else S
  | .assert r a => markB (markB S a) r
  | .decompose _ _ bits _ => markAll S bits
  | .assertEq _ l r =>
      markOpt (markOpt S (detectBoolEnforcement defs cdefs l r))
        (detectBoolEnforcement defs cdefs r l)
  | .input _ _ | .add _ _ _ | .sub _ _ _ | .mul _ _ _ | .div _ _ _ | .neg _ _ => S

/-- The forward analysis with explicit definition / constant indices. -/
def provenBooleanWith (defs : SsaVar → Option (IRInst (Fp p)))
    (cdefs : SsaVar → Option (Fp p)) (seedBool : SsaVar → Bool)
    (prog : List (IRInst (Fp p))) : SsaVar → Bool :=
  prog.foldl (bpStep defs cdefs) seedBool

/-- `DefIndex::build`: the last instruction defining `v`. -/
def buildDefs (prog : List (IRInst (Fp p))) (v : SsaVar) : Option (IRInst (Fp p)) :=
  prog.reverse.find? (fun i => i.result == v)

/-- `ConstIndex::build`: the value of the last `Const` instruction defining `v`. -/
def buildConsts (prog : List (IRInst (Fp p))) (v : SsaVar) : Option (Fp p) :=
  prog.reverse.findSome? (fun i =>
    match i with
    | .const r c => if r = v then some c else none
    | _ => none)

/-- `compute_proven_boolean`: `seedBool` models the `IrType::Bool` annotations. -/
def computeProvenBoolean (seedBool : SsaVar → Bool) (prog : List (IRInst (Fp p))) :
    SsaVar → Bool :=
  provenBooleanWith (buildDefs prog) (buildConsts prog) seedBool prog

/-- Every variable in the set is boolean under `env`. -/
def BoolSound (S : SsaVar → Bool) (env : SsaVar → Fp p) : Prop :=
  ∀ v, S v = true → IsBool (env v)

/-- Satisfaction where the boolean enforcement of an operand of
`Mux`/`Not`/`And`/`Or` is *omitted* when the operand is in `S`
(`proven_boolean.contains(v)` in the lowering). `Assert` enforces `op = 1`, which
subsumes its boolean check, so it needs no separate clause. -/
def SatInstSkip (S : SsaVar → Bool) (env : SsaVar → Fp p) : IRInst (Fp p) → Prop
  | .mux r c t f => (S c = false → IsBool (env c)) ∧ env r = env c * (env t - env f) + env f
  | .not r a => (S a = false → IsBool (env a)) ∧ env r = 1 - env a
  | .and r a b =>
      (S a = false → IsBool (env a)) ∧ (S b = false → IsBool (env b)) ∧ env r = env a * env b
  | .or r a b =>
      (S a = false → IsBool (env a)) ∧ (S b = false → IsBool (env b)) ∧
        env r = env a + env b - env a * env b
  | i => SatInst env i

/-- The definition / constant indices are coherent with the program as seen by `env`:
an indexed definition really defines that variable and its (check-free) constraint
holds, and an indexed constant is the value of the variable. -/
def DefsOK (defs : SsaVar → Option (IRInst (Fp p))) (cdefs : SsaVar → Option (Fp p))
    (env : SsaVar → Fp p) : Prop :=
  (∀ v i, defs v = some i → i.result = v ∧ SatInstSkip (fun _ => true) env i) ∧
    (∀ v c, cdefs v = some c → env v = c)

theorem boolSound_markB {S : SsaVar → Bool} {env : SsaVar → Fp p} {v : SsaVar}
    (hS : BoolSound S env) (hv : IsBool (env v)) : BoolSound (markB S v) env := by
  intro x hx
  simp only [markB, Bool.or_eq_true, beq_iff_eq] at hx
  rcases hx with rfl | hx
  · exact hv
  · exact hS x hx

theorem boolSound_markOpt {S : SsaVar → Bool} {env : SsaVar → Fp p} {o : Option SsaVar}
    (hS : BoolSound S env) (ho : ∀ v, o = some v → IsBool (env v)) :
    BoolSound (markOpt S o) env := by
  cases o with
  | none => exact hS
  | some v => exact boolSound_markB hS (ho v rfl)

theorem boolSound_markAll {S : SsaVar → Bool} {env : SsaVar → Fp p} {vs : List SsaVar}
    (hS : BoolSound S env) (hv : ∀ b ∈ vs, IsBool (env b)) : BoolSound (markAll S vs) env := by
  intro x hx
  simp only [markAll, Bool.or_eq_true, List.contains_iff_mem] at hx
  rcases hx with hx | hx
  · exact hv x hx
  · exact hS x hx

/-- Skipping the checks of proven-boolean operands is a weakening. -/
theorem satInstSkip_of_satInst {S : SsaVar → Bool} {env : SsaVar → Fp p}
    {i : IRInst (Fp p)} (h : SatInst env i) : SatInstSkip S env i := by
  cases i <;> simp only [SatInstSkip, SatInst] at h ⊢ <;> first | exact h | grind

theorem satInstSkip_weaken {S : SsaVar → Bool} {env : SsaVar → Fp p}
    {i : IRInst (Fp p)} (h : SatInstSkip S env i) : SatInstSkip (fun _ => true) env i := by
  cases i <;> simp only [SatInstSkip, SatInst] at h ⊢ <;> first | exact h | grind

theorem isSubOne_sound {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hd : DefsOK defs cdefs env)
    {var base : SsaVar} (h : isSubOne defs cdefs var base = true) :
    env var = env base - 1 := by
  unfold isSubOne at h
  split at h
  · next r l c hdef =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨hres, hsat⟩ := hd.1 _ _ hdef
    have hc := hd.2 _ _ h.2
    simp only [IRInst.result] at hres
    simp only [SatInstSkip, SatInst] at hsat
    rw [← hres, hsat, h.1, hc]
  · cases h

theorem detectBoolEnforcement_sound {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hd : DefsOK defs cdefs env)
    {m z v : SsaVar} (h : detectBoolEnforcement defs cdefs m z = some v)
    (heq : env m = env z) : IsBool (env v) := by
  unfold detectBoolEnforcement at h
  split at h
  · next zv hz =>
    have hzv := hd.2 _ _ hz
    split at h
    · next hz0 =>
      split at h
      · next r a b hdef =>
        obtain ⟨hres, hsat⟩ := hd.1 _ _ hdef
        simp only [IRInst.result] at hres
        simp only [SatInstSkip, SatInst] at hsat
        have hprod : env a * env b = 0 := by rw [← hsat, hres, heq, hzv, hz0]
        split at h
        · next hs =>
          cases h
          have e := isSubOne_sound hd hs
          rw [e] at hprod
          exact (PrimeField.bool_mul_sub_self_eq_zero _).mp hprod
        · split at h
          · next hs =>
            cases h
            have e := isSubOne_sound hd hs
            rw [e, PrimeField.mul_comm] at hprod
            exact (PrimeField.bool_mul_sub_self_eq_zero _).mp hprod
          · cases h
      · cases h
    · cases h
  · cases h

/-- One loop iteration preserves soundness of the boolean set. -/
theorem bpStep_sound {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hd : DefsOK defs cdefs env)
    {S : SsaVar → Bool} (hS : BoolSound S env) {i : IRInst (Fp p)} (hi : SatInst env i) :
    BoolSound (bpStep defs cdefs S i) env := by
  cases i with
  | const r v =>
    simp only [bpStep]
    split
    · next hv =>
      apply boolSound_markB hS
      simp only [SatInst] at hi
      rw [hi]; exact hv
    · exact hS
  | input r pub => exact hS
  | add r a b => exact hS
  | sub r a b => exact hS
  | mul r a b => exact hS
  | div r a b => exact hS
  | neg r a => exact hS
  | mux r c t f =>
    simp only [bpStep]
    split
    · next h =>
      simp only [Bool.and_eq_true] at h
      apply boolSound_markB hS
      rw [hi.2]; exact isBool_mux hi.1 (hS _ h.1) (hS _ h.2)
    · exact hS
  | assertEq r a b =>
    simp only [bpStep]
    apply boolSound_markOpt
    · apply boolSound_markOpt hS
      intro v hv
      exact detectBoolEnforcement_sound hd hv hi.1
    · intro v hv
      exact detectBoolEnforcement_sound hd hv hi.1.symm
  | rangeCheck r a bits =>
    simp only [bpStep]
    split
    · next hb =>
      subst hb
      have ha : IsBool (env a) := by
        have h1 : (env a).val < 2 := hi.1
        have h2 : (env a).val = 0 ∨ (env a).val = 1 := by omega
        rcases h2 with h2 | h2
        · exact Or.inl (Fp.ext h2)
        · exact Or.inr (Fp.ext h2)
      apply boolSound_markB (boolSound_markB hS _) ha
      rw [hi.2]; exact ha
    · exact hS
  | not r a =>
    simp only [bpStep]
    split
    · apply boolSound_markB hS
      rw [hi.2]; exact isBool_not hi.1
    · exact hS
  | and r a b =>
    simp only [bpStep]
    split
    · apply boolSound_markB hS
      rw [hi.2.2]; exact isBool_and hi.1 hi.2.1
    · exact hS
  | or r a b =>
    simp only [bpStep]
    split
    · apply boolSound_markB hS
      rw [hi.2.2]; exact isBool_or hi.1 hi.2.1
    · exact hS
  | isEq r a b =>
    apply boolSound_markB hS
    simp only [SatInst] at hi
    rw [hi]; exact isBool_boolF _
  | isNeq r a b =>
    apply boolSound_markB hS
    simp only [SatInst] at hi
    rw [hi]; exact isBool_boolF _
  | isLt r a b =>
    apply boolSound_markB hS
    simp only [SatInst] at hi
    rw [hi]; exact isBool_boolF _
  | isLe r a b =>
    apply boolSound_markB hS
    simp only [SatInst] at hi
    rw [hi]; exact isBool_boolF _
  | isLtBounded r a b bw =>
    apply boolSound_markB hS
    rw [hi.2.2]; exact isBool_boolF _
  | isLeBounded r a b bw =>
    apply boolSound_markB hS
    rw [hi.2.2]; exact isBool_boolF _
  | assert r a =>
    have ha : IsBool (env a) := Or.inr hi.1
    apply boolSound_markB (boolSound_markB hS ha)
    rw [hi.2]; exact ha
  | decompose r a bits n => exact boolSound_markAll hS hi.2.1

/-- Soundness of the analysis for arbitrary coherent definition indices. -/
theorem provenBooleanWith_sound {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hd : DefsOK defs cdefs env) :
    ∀ (prog : List (IRInst (Fp p))) {S : SsaVar → Bool}, BoolSound S env → SatIR env prog →
      BoolSound (provenBooleanWith defs cdefs S prog) env
  | [], _, hS, _ => hS
  | i :: is, _, hS, hsat => by
    rw [satIR_cons] at hsat
    exact provenBooleanWith_sound hd is (bpStep_sound hd hS hsat.1) hsat.2

/-- The concrete `DefIndex` / `ConstIndex` are coherent with any assignment whose
(check-free) constraints hold on the program. -/
theorem defsOK_build {env : SsaVar → Fp p} {prog : List (IRInst (Fp p))}
    (h : ∀ i ∈ prog, SatInstSkip (fun _ => true) env i) :
    DefsOK (buildDefs prog) (buildConsts prog) env := by
  constructor
  · intro v i hi
    unfold buildDefs at hi
    have hmem := List.mem_reverse.mp (List.mem_of_find?_eq_some hi)
    have hres := List.find?_some hi
    exact ⟨by simpa using hres, h i hmem⟩
  · intro v c hc
    unfold buildConsts at hc
    obtain ⟨i, hmem, hi⟩ := List.exists_of_findSome?_eq_some hc
    have hsat := h i (List.mem_reverse.mp hmem)
    cases i with
    | const r c' =>
      simp only [SatInstSkip, SatInst] at hsat
      by_cases hr : r = v
      · simp only [hr, ite_true, Option.some.injEq] at hi
        rw [← hr, ← hi]; exact hsat
      · simp [hr] at hi
    | _ => simp at hi

/-- **Soundness of `bool_prop`.** If `env` satisfies the program and the frontend's
`IrType::Bool` annotations are valid for `env`, every variable in the
`proven_boolean` set is `0` or `1`. (The coherence of the definition indices with the
program is discharged internally by `defsOK_build`; no SSA assumption is needed
because constraints are conjunctive.) -/
theorem boolProp_sound {env : SsaVar → Fp p} {seedBool : SsaVar → Bool}
    {prog : List (IRInst (Fp p))} (hsat : SatIR env prog)
    (hseed : ∀ v, seedBool v = true → IsBool (env v)) :
    ∀ v, computeProvenBoolean seedBool prog v = true → IsBool (env v) :=
  provenBooleanWith_sound
    (defsOK_build (fun i hi => satInstSkip_of_satInst (hsat i hi))) prog hseed hsat

/-! ### Skipping boolean enforcement for proven-boolean operands -/

/-- For a boolean value the enforcement constraint `v * (1 - v) = 0` holds
automatically, so conjoining it to any constraint `P` changes nothing. -/
theorem skip_bool_check_constraint {x : Fp p} (hx : IsBool x) (P : Prop) :
    (x * (1 - x) = 0 ∧ P) ↔ P :=
  ⟨fun h => h.2, fun h => ⟨(isBool_iff_constraint x).mp hx, h⟩⟩

/-- Per instruction: omitting the checks of operands in a sound boolean set keeps the
exact set of solutions. -/
theorem satInstSkip_iff {S : SsaVar → Bool} {env : SsaVar → Fp p} (hS : BoolSound S env)
    (i : IRInst (Fp p)) : SatInstSkip S env i ↔ SatInst env i := by
  refine ⟨fun h => ?_, satInstSkip_of_satInst⟩
  have key : ∀ v, (S v = false → IsBool (env v)) → IsBool (env v) := by
    intro v hv
    cases hsv : S v with
    | true => exact hS v hsv
    | false => exact hv hsv
  cases i <;> simp only [SatInstSkip, SatInst] at h ⊢ <;> first | exact h | skip
  · exact ⟨key _ h.1, h.2⟩
  · exact ⟨key _ h.1, h.2⟩
  · exact ⟨key _ h.1, key _ h.2.1, h.2.2⟩
  · exact ⟨key _ h.1, key _ h.2.1, h.2.2⟩

/-- **Corollary (`proven_boolean.contains(v)` ⇒ skip the check).** On any solution of
the program, every proven-boolean variable satisfies `v * (1 - v) = 0` on its own, and
the lowering that omits those checks in `Mux`/`Not`/`And`/`Or`/`Assert` accepts
exactly the same assignments instruction by instruction. -/
theorem skip_bool_check_sound {env : SsaVar → Fp p} {seedBool : SsaVar → Bool}
    {prog : List (IRInst (Fp p))} (hsat : SatIR env prog)
    (hseed : ∀ v, seedBool v = true → IsBool (env v)) :
    (∀ v, computeProvenBoolean seedBool prog v = true → env v * (1 - env v) = 0) ∧
      ∀ i, SatInstSkip (computeProvenBoolean seedBool prog) env i ↔ SatInst env i :=
  ⟨fun v hv => (isBool_iff_constraint _).mp (boolProp_sound hsat hseed v hv),
    satInstSkip_iff (boolProp_sound hsat hseed)⟩

/-- The program lowered with checks skipped *as the forward analysis discovers them*:
each instruction omits the checks of the operands proven boolean so far. -/
def SatIRSkip (defs : SsaVar → Option (IRInst (Fp p))) (cdefs : SsaVar → Option (Fp p))
    (env : SsaVar → Fp p) : (SsaVar → Bool) → List (IRInst (Fp p)) → Prop
  | _, [] => True
  | S, i :: is => SatInstSkip S env i ∧ SatIRSkip defs cdefs env (bpStep defs cdefs S i) is

theorem satIRSkip_weak {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} :
    ∀ (prog : List (IRInst (Fp p))) {S : SsaVar → Bool}, SatIRSkip defs cdefs env S prog →
      ∀ i ∈ prog, SatInstSkip (fun _ => true) env i
  | [], _, _, i, hi => by cases hi
  | x :: xs, _, h, i, hi => by
    rcases List.mem_cons.mp hi with rfl | hi
    · exact satInstSkip_weaken h.1
    · exact satIRSkip_weak xs h.2 i hi

theorem satIRSkip_iff_aux {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hd : DefsOK defs cdefs env) :
    ∀ (prog : List (IRInst (Fp p))) {S : SsaVar → Bool}, BoolSound S env →
      (SatIRSkip defs cdefs env S prog ↔ SatIR env prog)
  | [], _, _ => by simp [SatIRSkip, satIR_nil]
  | i :: is, S, hS => by
    rw [satIR_cons]
    simp only [SatIRSkip]
    constructor
    · intro h
      have hi := (satInstSkip_iff hS i).mp h.1
      exact ⟨hi, (satIRSkip_iff_aux hd is (bpStep_sound hd hS hi)).mp h.2⟩
    · intro h
      exact ⟨satInstSkip_of_satInst h.1,
        (satIRSkip_iff_aux hd is (bpStep_sound hd hS h.1)).mpr h.2⟩

/-- **Whole-program version, with no hypothesis on the unoptimized system.** The
check-skipping lowering (skips justified by the facts established *before* each
instruction) has exactly the solutions of the fully checked program. In particular
a solution of the optimized circuit can never violate a skipped boolean check. -/
theorem skip_bool_check_program_sound {env : SsaVar → Fp p} {seedBool : SsaVar → Bool}
    (prog : List (IRInst (Fp p))) (hseed : ∀ v, seedBool v = true → IsBool (env v)) :
    SatIRSkip (buildDefs prog) (buildConsts prog) env seedBool prog ↔ SatIR env prog := by
  constructor
  · intro h
    exact (satIRSkip_iff_aux (defsOK_build (satIRSkip_weak prog h)) prog hseed).mp h
  · intro h
    exact (satIRSkip_iff_aux
      (defsOK_build (fun i hi => satInstSkip_of_satInst (h i hi))) prog hseed).mpr h

/-! ### `const_fold` with the exact soundness guards -/

/-- Record a known constant (`constants.insert`). -/
def cset (cm : SsaVar → Option (Fp p)) (v : SsaVar) (c : Fp p) : SsaVar → Option (Fp p) :=
  fun x => if x = v then some c else cm x

/-- Record the bits of `n` as known constants for the variables `bits`. -/
def csetBits : (SsaVar → Option (Fp p)) → Nat → List SsaVar → SsaVar → Option (Fp p)
  | cm, _, [] => cm
  | cm, n, b :: bs => csetBits (cset cm b (bitF n)) (n / 2) bs

/-- The `Const` instructions a constant `Decompose` expands to (one per bit). -/
def bitConsts : Nat → List SsaVar → List (IRInst (Fp p))
  | _, [] => []
  | n, b :: bs => .const b (bitF n) :: bitConsts (n / 2) bs

/-- Replace the instruction by `Const { result, value }` and record the constant. -/
def foldTo (cm : SsaVar → Option (Fp p)) (r : SsaVar) (c : Fp p) :
    (SsaVar → Option (Fp p)) × List (IRInst (Fp p)) :=
  (cset cm r c, [.const r c])

/-- Leave the instruction untouched. -/
def keepI (cm : SsaVar → Option (Fp p)) (i : IRInst (Fp p)) :
    (SsaVar → Option (Fp p)) × List (IRInst (Fp p)) :=
  (cm, [i])

/-- The operand is guaranteed boolean: proven by `bool_prop`, or a known constant in
`{0, 1}`. This is the guard missing from the short-circuit folds of `const_fold.rs`. -/
def okBool (pb : SsaVar → Bool) (cm : SsaVar → Option (Fp p)) (v : SsaVar) : Bool :=
  pb v || (match cm v with
    | some c => decide (c = 0 ∨ c = 1)
    | none => false)

/-- One iteration of the main loop of `constant_fold`, with every fold guarded so that
no implicit constraint of the replaced instruction is lost.

Differences with the Rust code (each one a soundness guard):

* `div`: Rust (`const_fold.rs:167`, `if lhs_zero && !rhs_zero`) folds `0 / x → 0` also
  when `x` is *not a known constant* (`rhs_val = None` makes `rhs_zero = false`),
  silently dropping the implicit `x ≠ 0` constraint. Here every `div` fold requires a
  known non-zero divisor (see `constFold_div_zero_unsound_counterexample`).
* `mux`: Rust folds `mux(c, t, f)` with `t = f` constants for any `c`, and picks a
  branch for any non-zero constant `c`; both drop the boolean enforcement of `c`.
  Here `c` must be the constant `0`/`1`, or proven boolean for the equal-branch fold.
* `and` / `or`: the short-circuits `0 && x → 0`, `1 || x → 1` drop the boolean
  enforcement of `x`; here they require `okBool x`.
* `rangeCheck`: the constant is propagated only if `val < 2 ^ bits` exactly. Rust
  (`const_fold.rs:248-262`) skips the partial-limb comparison when `bits % 64 = 0`
  (`remaining_bits > 0` fails), so e.g. `bits = 64` accepts any value below `2 ^ 128`.
* `isLtBounded` / `isLeBounded`: folded only when both constants fit in `bw` bits
  (Rust folds them like the unbounded comparisons).
* `decompose`: Rust (`const_fold.rs:412-441`) expands `Decompose(Const(val), n)` into
  constants unconditionally, even when `val ≥ 2 ^ n`, turning an unsatisfiable
  constraint into a satisfiable one. Here it requires `val < 2 ^ n`
  (see `constFold_decompose_overflow_unsound_counterexample`).

The identity folds of Rust (`x + 0`, `x * 1`, `x / 1`, …) only fire when the other
operand is also a known constant, so they are instances of the const–const case. -/
def cfStep (pb : SsaVar → Bool) (cm : SsaVar → Option (Fp p)) :
    IRInst (Fp p) → (SsaVar → Option (Fp p)) × List (IRInst (Fp p))
  | .const r v => (cset cm r v, [.const r v])
  | .input r pub => keepI cm (.input r pub)
  | .assertEq r a b => keepI cm (.assertEq r a b)
  | .assert r a => keepI cm (.assert r a)
  | .neg r a =>
    match cm a with
    | some x => foldTo cm r (-x)
    | none => keepI cm (.neg r a)
  | .add r a b =>
    match cm a, cm b with
    | some x, some y => foldTo cm r (x + y)
    | _, _ => keepI cm (.add r a b)
  | .sub r a b =>
    if a = b then foldTo cm r 0
    else
      match cm a, cm b with
      | some x, some y => foldTo cm r (x - y)
      | _, _ => keepI cm (.sub r a b)
  | .mul r a b =>
    if cm a = some 0 ∨ cm b = some 0 then foldTo cm r 0
    else
      match cm a, cm b with
      | some x, some y => foldTo cm r (x * y)
      | _, _ => keepI cm (.mul r a b)
  | .div r a b =>
    match cm b with
    | some y =>
      if y = 0 then keepI cm (.div r a b)
      else if a = b then foldTo cm r 1
      else
        match cm a with
        | some x => if x = 0 then foldTo cm r 0 else foldTo cm r (x * y⁻¹)
        | none => keepI cm (.div r a b)
    | none => keepI cm (.div r a b)
  | .mux r c t f =>
    match cm c with
    | some cv =>
      if cv = 0 then
        match cm f with
        | some fv => foldTo cm r fv
        | none => keepI cm (.mux r c t f)
      else if cv = 1 then
        match cm t with
        | some tv => foldTo cm r tv
        | none => keepI cm (.mux r c t f)
      else keepI cm (.mux r c t f)
    | none =>
      if pb c then
        match cm t, cm f with
        | some tv, some fv => if tv = fv then foldTo cm r tv else keepI cm (.mux r c t f)
        | _, _ => keepI cm (.mux r c t f)
      else keepI cm (.mux r c t f)
  | .rangeCheck r a bits =>
    match cm a with
    | some x =>
      if x.val < 2 ^ bits then (cset cm r x, [.rangeCheck r a bits])
      else keepI cm (.rangeCheck r a bits)
    | none => keepI cm (.rangeCheck r a bits)
  | .not r a =>
    match cm a with
    | some x => if x = 0 ∨ x = 1 then foldTo cm r (1 - x) else keepI cm (.not r a)
    | none => keepI cm (.not r a)
  | .and r a b =>
    if (cm a = some 0 ∧ okBool pb cm b = true) ∨ (cm b = some 0 ∧ okBool pb cm a = true) then
      foldTo cm r 0
    else
      match cm a, cm b with
      | some x, some y =>
        if (x = 0 ∨ x = 1) ∧ (y = 0 ∨ y = 1) then foldTo cm r (x * y)
        else keepI cm (.and r a b)
      | _, _ => keepI cm (.and r a b)
  | .or r a b =>
    if (cm a = some 1 ∧ okBool pb cm b = true) ∨ (cm b = some 1 ∧ okBool pb cm a = true) then
      foldTo cm r 1
    else
      match cm a, cm b with
      | some x, some y =>
        if (x = 0 ∨ x = 1) ∧ (y = 0 ∨ y = 1) then foldTo cm r (x + y - x * y)
        else keepI cm (.or r a b)
      | _, _ => keepI cm (.or r a b)
  | .isEq r a b =>
    match cm a, cm b with
    | some x, some y => foldTo cm r (boolF (x = y))
    | _, _ => keepI cm (.isEq r a b)
  | .isNeq r a b =>
    match cm a, cm b with
    | some x, some y => foldTo cm r (boolF (x ≠ y))
    | _, _ => keepI cm (.isNeq r a b)
  | .isLt r a b =>
    match cm a, cm b with
    | some x, some y => foldTo cm r (boolF (x.val < y.val))
    | _, _ => keepI cm (.isLt r a b)
  | .isLe r a b =>
    match cm a, cm b with
    | some x, some y => foldTo cm r (boolF (x.val ≤ y.val))
    | _, _ => keepI cm (.isLe r a b)
  | .isLtBounded r a b bw =>
    match cm a, cm b with
    | some x, some y =>
      if x.val < 2 ^ bw ∧ y.val < 2 ^ bw then foldTo cm r (boolF (x.val < y.val))
      else keepI cm (.isLtBounded r a b bw)
    | _, _ => keepI cm (.isLtBounded r a b bw)
  | .isLeBounded r a b bw =>
    match cm a, cm b with
    | some x, some y =>
      if x.val < 2 ^ bw ∧ y.val < 2 ^ bw then foldTo cm r (boolF (x.val ≤ y.val))
      else keepI cm (.isLeBounded r a b bw)
    | _, _ => keepI cm (.isLeBounded r a b bw)
  | .decompose r a bits n =>
    match cm a with
    | some x =>
      if bits.length = n ∧ x.val < 2 ^ n then
        (cset (csetBits cm x.val bits) r x, .const r x :: bitConsts x.val bits)
      else keepI cm (.decompose r a bits n)
    | none => keepI cm (.decompose r a bits n)

/-- The forward pass, threading the map of known constants. -/
def constFoldGo (pb : SsaVar → Bool) :
    (SsaVar → Option (Fp p)) → List (IRInst (Fp p)) → List (IRInst (Fp p))
  | _, [] => []
  | cm, i :: is => (cfStep pb cm i).2 ++ constFoldGo pb (cfStep pb cm i).1 is

/-- `constant_fold` with the safe guards; `provenBool` is the `proven_boolean` set. -/
def constFoldSafe (provenBool : SsaVar → Bool) (prog : List (IRInst (Fp p))) :
    List (IRInst (Fp p)) :=
  constFoldGo provenBool (fun _ => none) prog

/-- The map of known constants is coherent with the assignment. -/
def CAgree (cm : SsaVar → Option (Fp p)) (env : SsaVar → Fp p) : Prop :=
  ∀ v c, cm v = some c → env v = c

omit [FactPrime p] in
theorem cagree_cset {cm : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} {v : SsaVar}
    {c : Fp p} (hc : CAgree cm env) (hv : env v = c) : CAgree (cset cm v c) env := by
  intro x c' h
  simp only [cset] at h
  split at h
  · next hx => cases h; rw [hx]; exact hv
  · exact hc _ _ h

theorem cagree_csetBits {env : SsaVar → Fp p} :
    ∀ (bits : List SsaVar) {cm : SsaVar → Option (Fp p)} {n : Nat}, CAgree cm env →
      BitsOf env n bits → CAgree (csetBits cm n bits) env
  | [], _, _, hc, _ => hc
  | _ :: bs, _, _, hc, h => cagree_csetBits bs (cagree_cset hc h.1) h.2

theorem satIR_bitConsts (env : SsaVar → Fp p) :
    ∀ (bits : List SsaVar) (n : Nat), SatIR env (bitConsts n bits) ↔ BitsOf env n bits
  | [], _ => by simp [bitConsts, BitsOf, satIR_nil]
  | b :: bs, n => by
    simp only [bitConsts, BitsOf, satIR_cons, SatInst]
    rw [satIR_bitConsts env bs]

theorem okBool_sound {pb : SsaVar → Bool} {cm : SsaVar → Option (Fp p)}
    {env : SsaVar → Fp p} (hpb : BoolSound pb env) (hc : CAgree cm env) {v : SsaVar}
    (h : okBool pb cm v = true) : IsBool (env v) := by
  simp only [okBool, Bool.or_eq_true] at h
  rcases h with h | h
  · exact hpb v h
  · split at h
    · next c hcv =>
      rw [hc _ _ hcv]
      have h' : c = 0 ∨ c = 1 := of_decide_eq_true h
      exact h'
    · cases h

theorem keepI_spec {cm : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hc : CAgree cm env)
    (i : IRInst (Fp p)) :
    (SatInst env i ↔ SatIR env (keepI cm i).2) ∧ (SatInst env i → CAgree (keepI cm i).1 env) :=
  ⟨(satIR_singleton env i).symm, fun _ => hc⟩

theorem foldTo_spec {cm : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hc : CAgree cm env)
    {i : IRInst (Fp p)} {r : SsaVar} {c : Fp p} (h : SatInst env i ↔ env r = c) :
    (SatInst env i ↔ SatIR env (foldTo cm r c).2) ∧
      (SatInst env i → CAgree (foldTo cm r c).1 env) :=
  ⟨h.trans (satIR_singleton env (.const r c)).symm, fun hs => cagree_cset hc (h.mp hs)⟩

theorem div_spec {x y : Fp p} (r : Fp p) (hy : y ≠ 0) :
    (y ≠ 0 ∧ r * y = x) ↔ r = x * y⁻¹ := by
  constructor
  · intro h
    rw [← h.2, PrimeField.mul_assoc, PrimeField.mul_inv_cancel _ hy, PrimeField.mul_one]
  · intro h
    exact ⟨hy, by rw [h, PrimeField.mul_assoc, PrimeField.inv_mul_cancel hy,
      PrimeField.mul_one]⟩

theorem mux_zero (t f : Fp p) : (0 : Fp p) * (t - f) + f = f := by grind

theorem mux_one (t f : Fp p) : (1 : Fp p) * (t - f) + f = t := by grind

theorem mux_same (c t : Fp p) : c * (t - t) + t = t := by grind

theorem or_one_left (y : Fp p) : (1 : Fp p) + y - 1 * y = 1 := by grind

theorem or_one_right (x : Fp p) : x + 1 - x * 1 = 1 := by grind

/-- One guarded fold step: the emitted instructions are equivalent to the original
one, and every recorded constant is forced by it. -/
theorem cfStep_spec {pb : SsaVar → Bool} {cm : SsaVar → Option (Fp p)}
    {env : SsaVar → Fp p} (hpb : BoolSound pb env) (hc : CAgree cm env)
    (i : IRInst (Fp p)) :
    (SatInst env i ↔ SatIR env (cfStep pb cm i).2) ∧
      (SatInst env i → CAgree (cfStep pb cm i).1 env) := by
  cases i with
  | const r v => exact ⟨(satIR_singleton env _).symm, fun h => cagree_cset hc h⟩
  | input r pub => exact keepI_spec hc _
  | assertEq r a b => exact keepI_spec hc _
  | assert r a => exact keepI_spec hc _
  | neg r a =>
    simp only [cfStep]
    split
    · next x hx =>
      have ha := hc _ _ hx
      exact foldTo_spec hc (by simp only [SatInst, ha])
    · exact keepI_spec hc _
  | add r a b =>
    simp only [cfStep]
    split
    · next x y hx hy =>
      have ha := hc _ _ hx
      have hb := hc _ _ hy
      exact foldTo_spec hc (by simp only [SatInst, ha, hb])
    · exact keepI_spec hc _
  | sub r a b =>
    simp only [cfStep]
    split
    · next hab =>
      subst hab
      exact foldTo_spec hc (by simp only [SatInst, PrimeField.sub_self])
    · split
      · next x y hx hy =>
        have ha := hc _ _ hx
        have hb := hc _ _ hy
        exact foldTo_spec hc (by simp only [SatInst, ha, hb])
      · exact keepI_spec hc _
  | mul r a b =>
    simp only [cfStep]
    split
    · next h0 =>
      rcases h0 with h0 | h0
      · have ha := hc _ _ h0
        exact foldTo_spec hc (by simp only [SatInst, ha, PrimeField.zero_mul])
      · have hb := hc _ _ h0
        exact foldTo_spec hc (by simp only [SatInst, hb, PrimeField.mul_zero])
    · split
      · next x y hx hy =>
        have ha := hc _ _ hx
        have hb := hc _ _ hy
        exact foldTo_spec hc (by simp only [SatInst, ha, hb])
      · exact keepI_spec hc _
  | div r a b =>
    simp only [cfStep]
    split
    · next y hy =>
      have hb := hc _ _ hy
      split
      · exact keepI_spec hc _
      · next hy0 =>
        split
        · next hab =>
          subst hab
          refine foldTo_spec hc ?_
          simp only [SatInst, hb]
          rw [div_spec _ hy0, PrimeField.mul_inv_cancel _ hy0]
        · split
          · next x hx =>
            have ha := hc _ _ hx
            split
            · next hx0 =>
              refine foldTo_spec hc ?_
              simp only [SatInst, ha, hb]
              rw [div_spec _ hy0, hx0, PrimeField.zero_mul]
            · refine foldTo_spec hc ?_
              simp only [SatInst, ha, hb]
              exact div_spec _ hy0
          · exact keepI_spec hc _
    · exact keepI_spec hc _
  | mux r c t f =>
    simp only [cfStep]
    split
    · next cv hcv =>
      have hcc := hc _ _ hcv
      split
      · next h0 =>
        split
        · next fv hfv =>
          have hf := hc _ _ hfv
          exact foldTo_spec hc
            (by simp only [SatInst, hcc, h0, hf, isBool_zero, true_and, mux_zero])
        · exact keepI_spec hc _
      · split
        · next h1 =>
          split
          · next tv htv =>
            have ht := hc _ _ htv
            exact foldTo_spec hc
              (by simp only [SatInst, hcc, h1, ht, isBool_one, true_and, mux_one])
          · exact keepI_spec hc _
        · exact keepI_spec hc _
    · split
      · next hpc =>
        have hbc : IsBool (env c) := hpb _ hpc
        split
        · next tv fv htv hfv =>
          have ht := hc _ _ htv
          have hf := hc _ _ hfv
          split
          · next htf =>
            exact foldTo_spec hc
              (by simp only [SatInst, ht, hf, htf, hbc, true_and, mux_same])
          · exact keepI_spec hc _
        · exact keepI_spec hc _
      · exact keepI_spec hc _
  | rangeCheck r a bits =>
    simp only [cfStep]
    split
    · next x hx =>
      have ha := hc _ _ hx
      split
      · exact ⟨(satIR_singleton env _).symm, fun h => cagree_cset hc (h.2.trans ha)⟩
      · exact keepI_spec hc _
    · exact keepI_spec hc _
  | not r a =>
    simp only [cfStep]
    split
    · next x hx =>
      have ha := hc _ _ hx
      split
      · next hb =>
        have hb' : IsBool x := hb
        exact foldTo_spec hc (by simp only [SatInst, ha, hb', true_and])
      · exact keepI_spec hc _
    · exact keepI_spec hc _
  | and r a b =>
    simp only [cfStep]
    split
    · next h0 =>
      rcases h0 with ⟨h0, hob⟩ | ⟨h0, hoa⟩
      · have ha := hc _ _ h0
        have hb' := okBool_sound hpb hc hob
        exact foldTo_spec hc
          (by simp only [SatInst, ha, hb', isBool_zero, true_and, PrimeField.zero_mul])
      · have hb := hc _ _ h0
        have ha' := okBool_sound hpb hc hoa
        exact foldTo_spec hc
          (by simp only [SatInst, hb, ha', isBool_zero, true_and, PrimeField.mul_zero])
    · split
      · next x y hx hy =>
        have ha := hc _ _ hx
        have hb := hc _ _ hy
        split
        · next hxy =>
          have hx' : IsBool x := hxy.1
          have hy' : IsBool y := hxy.2
          exact foldTo_spec hc (by simp only [SatInst, ha, hb, hx', hy', true_and])
        · exact keepI_spec hc _
      · exact keepI_spec hc _
  | or r a b =>
    simp only [cfStep]
    split
    · next h0 =>
      rcases h0 with ⟨h0, hob⟩ | ⟨h0, hoa⟩
      · have ha := hc _ _ h0
        have hb' := okBool_sound hpb hc hob
        exact foldTo_spec hc
          (by simp only [SatInst, ha, hb', isBool_one, true_and, or_one_left])
      · have hb := hc _ _ h0
        have ha' := okBool_sound hpb hc hoa
        exact foldTo_spec hc
          (by simp only [SatInst, hb, ha', isBool_one, true_and, or_one_right])
    · split
      · next x y hx hy =>
        have ha := hc _ _ hx
        have hb := hc _ _ hy
        split
        · next hxy =>
          have hx' : IsBool x := hxy.1
          have hy' : IsBool y := hxy.2
          exact foldTo_spec hc (by simp only [SatInst, ha, hb, hx', hy', true_and])
        · exact keepI_spec hc _
      · exact keepI_spec hc _
  | isEq r a b =>
    simp only [cfStep]
    split
    · next x y hx hy =>
      have ha := hc _ _ hx
      have hb := hc _ _ hy
      exact foldTo_spec hc (by simp only [SatInst, ha, hb])
    · exact keepI_spec hc _
  | isNeq r a b =>
    simp only [cfStep]
    split
    · next x y hx hy =>
      have ha := hc _ _ hx
      have hb := hc _ _ hy
      exact foldTo_spec hc (by simp only [SatInst, ha, hb])
    · exact keepI_spec hc _
  | isLt r a b =>
    simp only [cfStep]
    split
    · next x y hx hy =>
      have ha := hc _ _ hx
      have hb := hc _ _ hy
      exact foldTo_spec hc (by simp only [SatInst, ha, hb])
    · exact keepI_spec hc _
  | isLe r a b =>
    simp only [cfStep]
    split
    · next x y hx hy =>
      have ha := hc _ _ hx
      have hb := hc _ _ hy
      exact foldTo_spec hc (by simp only [SatInst, ha, hb])
    · exact keepI_spec hc _
  | isLtBounded r a b bw =>
    simp only [cfStep]
    split
    · next x y hx hy =>
      have ha := hc _ _ hx
      have hb := hc _ _ hy
      split
      · next hbd =>
        exact foldTo_spec hc (by simp only [SatInst, ha, hb, hbd.1, hbd.2, true_and])
      · exact keepI_spec hc _
    · exact keepI_spec hc _
  | isLeBounded r a b bw =>
    simp only [cfStep]
    split
    · next x y hx hy =>
      have ha := hc _ _ hx
      have hb := hc _ _ hy
      split
      · next hbd =>
        exact foldTo_spec hc (by simp only [SatInst, ha, hb, hbd.1, hbd.2, true_and])
      · exact keepI_spec hc _
    · exact keepI_spec hc _
  | decompose r a bits n =>
    simp only [cfStep]
    split
    · next x hx =>
      have ha := hc _ _ hx
      split
      · next hg =>
        have key : SatInst env (.decompose r a bits n) ↔ env r = x ∧ BitsOf env x.val bits := by
          simp only [SatInst, ha]
          exact ⟨fun h => ⟨h.2.2.2.2, h.2.2.2.1⟩,
            fun h => ⟨hg.1, bitsOf_isBool h.2, hg.2, h.2, h.1⟩⟩
        refine ⟨?_, fun h => ?_⟩
        · rw [key, satIR_cons, satIR_bitConsts]
          exact Iff.rfl
        · have h' := key.mp h
          exact cagree_cset (cagree_csetBits bits hc h'.2) h'.1
      · exact keepI_spec hc _
    · exact keepI_spec hc _

theorem constFoldGo_sound_complete {pb : SsaVar → Bool} {env : SsaVar → Fp p}
    (hpb : BoolSound pb env) :
    ∀ (prog : List (IRInst (Fp p))) {cm : SsaVar → Option (Fp p)}, CAgree cm env →
      (SatIR env prog ↔ SatIR env (constFoldGo pb cm prog))
  | [], _, _ => Iff.rfl
  | i :: is, cm, hc => by
    have hs := cfStep_spec hpb hc i
    simp only [constFoldGo]
    rw [satIR_cons, satIR_append]
    constructor
    · intro h
      exact ⟨hs.1.mp h.1, (constFoldGo_sound_complete hpb is (hs.2 h.1)).mp h.2⟩
    · intro h
      have hi := hs.1.mpr h.1
      exact ⟨hi, (constFoldGo_sound_complete hpb is (hs.2 hi)).mpr h.2⟩

/-- **Soundness and completeness of guarded constant folding.** For every assignment
on which the `provenBool` set is valid, the folded program has exactly the same
solutions as the original. No SSA-uniqueness side condition is needed: the map of
known constants is coherent with `env` by construction (it starts empty and every
entry is forced by an already-satisfied instruction). -/
theorem constFoldSafe_sound_complete {provenBool : SsaVar → Bool} {env : SsaVar → Fp p}
    (hpb : ∀ v, provenBool v = true → IsBool (env v)) (prog : List (IRInst (Fp p))) :
    SatIR env prog ↔ SatIR env (constFoldSafe provenBool prog) :=
  constFoldGo_sound_complete hpb prog (fun _ _ h => by cases h)

/-- Completeness against the real `proven_boolean` set: every solution of the program
is a solution of the folded one. -/
theorem constFoldSafe_complete_boolProp {env : SsaVar → Fp p} {seedBool : SsaVar → Bool}
    {prog : List (IRInst (Fp p))} (hseed : ∀ v, seedBool v = true → IsBool (env v))
    (hsat : SatIR env prog) :
    SatIR env (constFoldSafe (computeProvenBoolean seedBool prog) prog) :=
  (constFoldSafe_sound_complete (boolProp_sound hsat hseed) prog).mp hsat

/-! ### Fused `bool_prop` + `const_fold` (no hypothesis on the folded system) -/

/-- Extend a definition index with one more instruction (last definition wins). -/
def pushDef (defs : SsaVar → Option (IRInst (Fp p))) (i : IRInst (Fp p)) :
    SsaVar → Option (IRInst (Fp p)) :=
  fun v => if i.result = v then some i else defs v

/-- Extend a constant index with one more instruction. -/
def pushConst (cdefs : SsaVar → Option (Fp p)) : IRInst (Fp p) → SsaVar → Option (Fp p)
  | .const r c => cset cdefs r c
  | _ => cdefs

/-- Constant folding interleaved with the boolean analysis: the boolean set and the
definition indices are those of the prefix already processed (under SSA
def-before-use these are the facts `bool_prop` derives for the operands at hand). -/
def constFoldFusedGo :
    (SsaVar → Bool) → (SsaVar → Option (IRInst (Fp p))) → (SsaVar → Option (Fp p)) →
      (SsaVar → Option (Fp p)) → List (IRInst (Fp p)) → List (IRInst (Fp p))
  | _, _, _, _, [] => []
  | S, defs, cdefs, cm, i :: is =>
    (cfStep S cm i).2 ++
      constFoldFusedGo (bpStep (pushDef defs i) (pushConst cdefs i) S i) (pushDef defs i)
        (pushConst cdefs i) (cfStep S cm i).1 is

/-- The fused optimizer, seeded with the `IrType::Bool` annotations. -/
def constFoldWithBoolProp (seedBool : SsaVar → Bool) (prog : List (IRInst (Fp p))) :
    List (IRInst (Fp p)) :=
  constFoldFusedGo seedBool (fun _ => none) (fun _ => none) (fun _ => none) prog

theorem defsOK_push {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hd : DefsOK defs cdefs env)
    {i : IRInst (Fp p)} (hi : SatInst env i) :
    DefsOK (pushDef defs i) (pushConst cdefs i) env := by
  constructor
  · intro v j hj
    simp only [pushDef] at hj
    split at hj
    · next hv => cases hj; exact ⟨hv, satInstSkip_of_satInst hi⟩
    · exact hd.1 v j hj
  · cases i with
    | const r c => exact cagree_cset hd.2 hi
    | _ => exact hd.2

theorem constFoldFusedGo_sound_complete {env : SsaVar → Fp p} :
    ∀ (prog : List (IRInst (Fp p))) {S : SsaVar → Bool}
      {defs : SsaVar → Option (IRInst (Fp p))} {cdefs cm : SsaVar → Option (Fp p)},
      BoolSound S env → DefsOK defs cdefs env → CAgree cm env →
      (SatIR env prog ↔ SatIR env (constFoldFusedGo S defs cdefs cm prog))
  | [], _, _, _, _, _, _, _ => Iff.rfl
  | i :: is, S, defs, cdefs, cm, hS, hd, hc => by
    have hs := cfStep_spec hS hc i
    have next : SatInst env i →
        (SatIR env is ↔ SatIR env (constFoldFusedGo
          (bpStep (pushDef defs i) (pushConst cdefs i) S i) (pushDef defs i)
          (pushConst cdefs i) (cfStep S cm i).1 is)) := fun hi =>
      constFoldFusedGo_sound_complete is (bpStep_sound (defsOK_push hd hi) hS hi)
        (defsOK_push hd hi) (hs.2 hi)
    simp only [constFoldFusedGo]
    rw [satIR_cons, satIR_append]
    constructor
    · intro h
      exact ⟨hs.1.mp h.1, (next h.1).mp h.2⟩
    · intro h
      have hi := hs.1.mpr h.1
      exact ⟨hi, (next hi).mpr h.2⟩

/-- **End-to-end equivalence of the fused pass.** The only assumption is the validity
of the frontend's `IrType::Bool` annotations; in particular a solution of the *folded*
program is a solution of the original one, with every boolean fact re-derived from
the folded constraints themselves. -/
theorem constFoldWithBoolProp_sound_complete {env : SsaVar → Fp p}
    {seedBool : SsaVar → Bool} (hseed : ∀ v, seedBool v = true → IsBool (env v))
    (prog : List (IRInst (Fp p))) :
    SatIR env prog ↔ SatIR env (constFoldWithBoolProp seedBool prog) :=
  constFoldFusedGo_sound_complete prog hseed
    ⟨fun _ _ h => (by cases h), fun _ _ h => (by cases h)⟩ (fun _ _ h => by cases h)

/-! ### Mechanized counterexamples for the unguarded folds of `const_fold.rs` -/

/-- **Bug `const_fold.rs:167`.** Folding `0 / x → 0` when `x` is not a known non-zero
constant is unsound: with `x = 0` the folded program (`Const 0` in place of the `Div`)
is satisfied, but the original `Div` — whose lowering enforces `x ≠ 0` — is not. -/
theorem constFold_div_zero_unsound_counterexample :
    ∃ env : SsaVar → Fp p,
      SatIR env [.const 0 0, .input 1 false, .const 2 0] ∧
        ¬ SatInst env (.div 2 0 1) ∧
        ¬ SatIR env [.const 0 0, .input 1 false, .div 2 0 1] := by
  refine ⟨fun _ => 0, ?_, ?_, ?_⟩
  · intro i hi
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hi
    rcases hi with rfl | rfl | rfl <;> simp [SatInst]
  · simp [SatInst]
  · intro h
    have := h (.div 2 0 1) (by simp)
    simp [SatInst] at this

/-- **Bug `const_fold.rs:412-441`.** `Decompose(Const 5, numBits = 1)` is
unsatisfiable (`5` does not fit in one bit), yet the unguarded fold replaces it by the
constants `result = 5`, `bit₀ = 1`, which are satisfiable: the fold would accept a
witness for a circuit that has none. -/
theorem constFold_decompose_overflow_unsound_counterexample (h5 : 5 < p) :
    (¬ ∃ env : SsaVar → Fp p,
        SatInst env (.const 0 (Fp.ofNat p 5)) ∧ SatInst env (.decompose 1 0 [2] 1)) ∧
      ∃ env : SsaVar → Fp p,
        SatIR env [.const 0 (Fp.ofNat p 5), .const 1 (Fp.ofNat p 5), .const 2 1] := by
  constructor
  · rintro ⟨env, h0, hd⟩
    simp only [SatInst] at h0 hd
    have hlt := hd.2.2.1
    rw [h0, Fp.val_ofNat_of_lt h5] at hlt
    omega
  · refine ⟨fun v => if v = 2 then 1 else Fp.ofNat p 5, ?_⟩
    intro i hi
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hi
    rcases hi with rfl | rfl | rfl <;> simp [SatInst]

/-! ## Round 2B — unseeded `bool_prop` and sound dead code elimination

### Unseeded `bool_prop` (`bool_prop.rs:60-152`)

`proven_boolean_dense` does **not** seed the set from `program.var_types`: type
annotations are non-enforcing metadata (and go stale after SSA renumbering). The
analysis therefore starts from the empty set, and every theorem below is
*unconditional* — there is no `hseed` assumption left to discharge. -/

/-- `compute_proven_boolean` exactly as in Rust: the set starts empty. -/
def computeProvenBooleanUnseeded (prog : List (IRInst (Fp p))) : SsaVar → Bool :=
  computeProvenBoolean (fun _ => false) prog

/-- The fused `bool_prop` + `const_fold` optimizer with no trusted seed. -/
def constFoldWithBoolPropUnseeded (prog : List (IRInst (Fp p))) : List (IRInst (Fp p)) :=
  constFoldWithBoolProp (fun _ => false) prog

/-- **Unconditional soundness of `bool_prop`.** With the empty seed, every variable
of the `proven_boolean` set is `0` or `1` in every satisfying assignment. -/
theorem boolProp_sound_unseeded {env : SsaVar → Fp p} {prog : List (IRInst (Fp p))}
    (hsat : SatIR env prog) : BoolSound (computeProvenBooleanUnseeded prog) env :=
  boolProp_sound hsat (fun _ h => Bool.noConfusion h)

/-- The analysis only ever inserts: one loop iteration keeps every marked variable. -/
theorem bpStep_mono (defs : SsaVar → Option (IRInst (Fp p))) (cdefs : SsaVar → Option (Fp p))
    {S : SsaVar → Bool} (i : IRInst (Fp p)) {v : SsaVar} (h : S v = true) :
    bpStep defs cdefs S i v = true := by
  have hm : ∀ (T : SsaVar → Bool) (w : SsaVar), T v = true → markB T w v = true := by
    intro T w hT
    simp [markB, hT]
  have ho : ∀ (T : SsaVar → Bool) (o : Option SsaVar), T v = true → markOpt T o v = true := by
    intro T o hT
    cases o with
    | none => exact hT
    | some w => exact hm T w hT
  cases i with
  | const r c => simp only [bpStep]; split <;> first | exact hm _ _ h | exact h
  | not r a => simp only [bpStep]; split <;> first | exact hm _ _ h | exact h
  | and r a b => simp only [bpStep]; split <;> first | exact hm _ _ h | exact h
  | or r a b => simp only [bpStep]; split <;> first | exact hm _ _ h | exact h
  | mux r c t f => simp only [bpStep]; split <;> first | exact hm _ _ h | exact h
  | rangeCheck r a bits =>
    simp only [bpStep]; split <;> first | exact hm _ _ (hm _ _ h) | exact h
  | assert r a => exact hm _ _ (hm _ _ h)
  | decompose r a bits n => simp [bpStep, markAll, h]
  | assertEq r a b => exact ho _ _ (ho _ _ h)
  | isEq r a b => exact hm _ _ h
  | isNeq r a b => exact hm _ _ h
  | isLt r a b => exact hm _ _ h
  | isLe r a b => exact hm _ _ h
  | isLtBounded r a b bw => exact hm _ _ h
  | isLeBounded r a b bw => exact hm _ _ h
  | input r b => exact h
  | add r a b => exact h
  | sub r a b => exact h
  | mul r a b => exact h
  | div r a b => exact h
  | neg r a => exact h

/-- Monotonicity of the whole forward analysis in its starting set. -/
theorem provenBooleanWith_mono (defs : SsaVar → Option (IRInst (Fp p)))
    (cdefs : SsaVar → Option (Fp p)) :
    ∀ (prog : List (IRInst (Fp p))) {S : SsaVar → Bool} {v : SsaVar}, S v = true →
      provenBooleanWith defs cdefs S prog v = true
  | [], _, _, h => h
  | i :: is, _, _, h => provenBooleanWith_mono defs cdefs is (bpStep_mono defs cdefs i h)

/-- Every seeded variable stays in the `proven_boolean` set — which is exactly why an
*unverified* seed is dangerous (see `boolProp_untrusted_seed_unsound_counterexample`). -/
theorem computeProvenBoolean_seed_mono {seedBool : SsaVar → Bool}
    (prog : List (IRInst (Fp p))) {v : SsaVar} (h : seedBool v = true) :
    computeProvenBoolean seedBool prog v = true :=
  provenBooleanWith_mono _ _ prog h

theorem provenBooleanWith_rangeCheck1 (defs : SsaVar → Option (IRInst (Fp p)))
    (cdefs : SsaVar → Option (Fp p)) {r a : SsaVar} :
    ∀ (prog : List (IRInst (Fp p))) (S : SsaVar → Bool), IRInst.rangeCheck r a 1 ∈ prog →
      provenBooleanWith defs cdefs S prog r = true ∧
        provenBooleanWith defs cdefs S prog a = true
  | [], _, h => by cases h
  | i :: is, S, h => by
    rcases List.mem_cons.mp h with rfl | h
    · exact ⟨provenBooleanWith_mono defs cdefs is (by simp [bpStep, markB]),
        provenBooleanWith_mono defs cdefs is (by simp [bpStep, markB])⟩
    · exact provenBooleanWith_rangeCheck1 defs cdefs is _ h

/-- **`RangeCheck { bits: 1 }` is the enforcing replacement for `: Bool` metadata.**
Both the operand and the result of a 1-bit range check are inserted in the (unseeded)
`proven_boolean` set, and both really are boolean in every satisfying assignment. -/
theorem boolProp_rangeCheck1_marks_both {prog : List (IRInst (Fp p))} {r a : SsaVar}
    (hmem : IRInst.rangeCheck r a 1 ∈ prog) :
    computeProvenBooleanUnseeded prog r = true ∧
      computeProvenBooleanUnseeded prog a = true ∧
      ∀ env : SsaVar → Fp p, SatIR env prog → IsBool (env a) ∧ IsBool (env r) := by
  have h := provenBooleanWith_rangeCheck1 (buildDefs prog) (buildConsts prog) prog
    (fun _ => false) hmem
  exact ⟨h.1, h.2, fun env hsat =>
    ⟨boolProp_sound_unseeded hsat a h.2, boolProp_sound_unseeded hsat r h.1⟩⟩

/-- **Unconditional end-to-end equivalence of the fused optimizer**: with the empty
seed the folded program has exactly the solutions of the original, for *every*
assignment and with no side condition at all. -/
theorem constFoldWithBoolProp_unseeded_sound_complete (env : SsaVar → Fp p)
    (prog : List (IRInst (Fp p))) :
    SatIR env prog ↔ SatIR env (constFoldWithBoolPropUnseeded prog) :=
  constFoldWithBoolProp_sound_complete (fun _ h => Bool.noConfusion h) prog

theorem not_isBool_two (h2 : 2 < p) : ¬ IsBool (Fp.ofNat p 2) := by
  intro h
  have hv : (Fp.ofNat p 2).val = 2 := Fp.val_ofNat_of_lt h2
  rcases h with h | h
  · rw [h, Fp.val_zero] at hv; omega
  · rw [h, Fp.val_one] at hv; omega

/-- **Why `var_types` must not seed the analysis.** Let a stale / unverified
annotation mark the unconstrained witness `Input 0` as boolean. Then the assignment
`env 0 = 2` satisfies every constraint of the check-skipping lowering of
`[Input 0, Not 1 0]` (the boolean enforcement of the `Not` operand is skipped because
`0` is "proven" boolean), yet it is **not** a solution of the program: `2 ∉ {0, 1}`.
The optimized circuit accepts a witness the source semantics rejects. -/
theorem boolProp_untrusted_seed_unsound_counterexample (h2 : 2 < p)
    (seedBool : SsaVar → Bool) (hstale : seedBool 0 = true) :
    ∃ env : SsaVar → Fp p, env 0 = Fp.ofNat p 2 ∧
      (∀ i ∈ ([.input 0 false, .not 1 0] : List (IRInst (Fp p))),
        SatInstSkip (computeProvenBoolean seedBool
          ([.input 0 false, .not 1 0] : List (IRInst (Fp p)))) env i) ∧
      ¬ SatIR env [.input 0 false, .not 1 0] := by
  refine ⟨fun v => if v = 0 then Fp.ofNat p 2 else 1 - Fp.ofNat p 2, by simp, ?_, ?_⟩
  · intro i hi
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hi
    rcases hi with rfl | rfl
    · simp [SatInstSkip, SatInst]
    · have hS := computeProvenBoolean_seed_mono
        ([.input 0 false, .not 1 0] : List (IRInst (Fp p))) hstale
      simp [SatInstSkip, hS]
  · intro h
    have hn := h (.not 1 0) (by simp)
    simp only [SatInst] at hn
    exact not_isBool_two h2 (by simpa using hn.1)

/-! ### Dead code elimination (`instruction.rs:286-335`, `dce.rs:25-162`) -/

/-- `Instruction::operands` (`instruction.rs:301-335`): the variables an instruction
reads. -/
def IRInst.operands {F : Type} : IRInst F → List SsaVar
  | .const _ _ | .input _ _ => []
  | .add _ a b | .sub _ a b | .mul _ a b | .div _ a b => [a, b]
  | .neg _ a | .not _ a | .assert _ a => [a]
  | .and _ a b | .or _ a b | .isEq _ a b | .isNeq _ a b | .isLt _ a b | .isLe _ a b
  | .isLtBounded _ a b _ | .isLeBounded _ a b _ => [a, b]
  | .mux _ c t f => [c, t, f]
  | .assertEq _ a b => [a, b]
  | .rangeCheck _ a _ | .decompose _ a _ _ => [a]

/-- `Instruction::is_dce_eliminable` (`instruction.rs:286-298`): only total,
constraint-free instructions may be dropped when unused. (`PoseidonHash`, absent from
this model, is total as well and is the eighth variant of the Rust `matches!`.)
Everything with an explicit side effect or an implicit operand constraint — `Div`
(`rhs ≠ 0`), `Mux`/`Not`/`And`/`Or` (boolean operands), the comparisons (range
bounds) — is retained. -/
def IRInst.isDceEliminable {F : Type} : IRInst F → Bool
  | .const _ _ | .add _ _ _ | .sub _ _ _ | .mul _ _ _ | .neg _ _
  | .isEq _ _ _ | .isNeq _ _ _ => true
  | .input _ _ | .div _ _ _ | .mux _ _ _ _ | .assertEq _ _ _ | .rangeCheck _ _ _
  | .not _ _ | .and _ _ _ | .or _ _ _ | .isLt _ _ _ | .isLe _ _ _
  | .isLtBounded _ _ _ _ | .isLeBounded _ _ _ _ | .assert _ _ | .decompose _ _ _ _ => false

/-- All variables an instruction defines (`result_var` plus `extra_result_vars`). -/
def IRInst.definedVars {F : Type} : IRInst F → List SsaVar
  | .decompose r _ bits _ => r :: bits
  | i => [i.result]

/-- A tautological `AssertEq(x, x)` (the pre-pass of `dead_code_elimination`). -/
def IRInst.isTautAssert {F : Type} : IRInst F → Bool
  | .assertEq _ l r => l == r
  | _ => false

theorem IRInst.result_mem_definedVars {F : Type} (i : IRInst F) :
    i.result ∈ i.definedVars := by
  cases i <;> simp [IRInst.definedVars, IRInst.result]

/-- Point update of an assignment. -/
def updEnv (env : SsaVar → Fp p) (x : SsaVar) (val : Fp p) : SsaVar → Fp p :=
  fun v => if v = x then val else env v

omit [FactPrime p] in
theorem updEnv_of_ne {env : SsaVar → Fp p} {x v : SsaVar} {val : Fp p} (h : v ≠ x) :
    updEnv env x val v = env v := by
  simp [updEnv, h]

theorem bitsOf_congr {e₁ e₂ : SsaVar → Fp p} :
    ∀ (bits : List SsaVar) (n : Nat), (∀ b ∈ bits, e₁ b = e₂ b) →
      (BitsOf e₁ n bits ↔ BitsOf e₂ n bits)
  | [], _, _ => Iff.rfl
  | b :: bs, n, h => by
    simp only [BitsOf]
    rw [h b (by simp), bitsOf_congr bs (n / 2) (fun x hx => h x (by simp [hx]))]

/-- Satisfaction of an instruction only depends on the variables it reads or defines. -/
theorem satInst_congr {e₁ e₂ : SsaVar → Fp p} (j : IRInst (Fp p))
    (ho : ∀ v ∈ j.operands, e₁ v = e₂ v) (hd : ∀ v ∈ j.definedVars, e₁ v = e₂ v) :
    SatInst e₁ j ↔ SatInst e₂ j := by
  cases j with
  | decompose r a bits n =>
    have hr : e₁ r = e₂ r := hd r (by simp [IRInst.definedVars])
    have ha : e₁ a = e₂ a := ho a (by simp [IRInst.operands])
    have hb : ∀ b ∈ bits, e₁ b = e₂ b := fun b hb => hd b (by simp [IRInst.definedVars, hb])
    have hall : (∀ b ∈ bits, IsBool (e₁ b)) ↔ (∀ b ∈ bits, IsBool (e₂ b)) :=
      ⟨fun h b hm => by rw [← hb b hm]; exact h b hm,
        fun h b hm => by rw [hb b hm]; exact h b hm⟩
    simp only [SatInst]
    rw [hr, ha, hall, bitsOf_congr bits _ hb]
  | _ =>
    simp only [IRInst.operands, IRInst.definedVars, IRInst.result, List.mem_cons,
      List.mem_nil_iff, or_false, forall_eq_or_imp, forall_eq] at ho hd
    simp_all [SatInst]

/-- Changing the assignment at `x` is invisible to an instruction that neither reads
nor defines `x`. -/
theorem satInst_updEnv_iff {env : SsaVar → Fp p} {x : SsaVar} (val : Fp p)
    (j : IRInst (Fp p)) (ho : x ∉ j.operands) (hd : x ∉ j.definedVars) :
    SatInst (updEnv env x val) j ↔ SatInst env j :=
  satInst_congr j
    (fun _ hv => updEnv_of_ne (fun e => ho (e ▸ hv)))
    (fun _ hv => updEnv_of_ne (fun e => hd (e ▸ hv)))

/-- Every DCE-eliminable instruction is a *total definition* of its result: whatever
the other variables are, some value of the result satisfies it (provided the
instruction does not read its own result). -/
theorem isDceEliminable_exists (i : IRInst (Fp p)) (helim : i.isDceEliminable = true)
    (env : SsaVar → Fp p) (hself : i.result ∉ i.operands) :
    ∃ val : Fp p, SatInst (updEnv env i.result val) i := by
  cases i with
  | const r c => exact ⟨c, by simp [SatInst, updEnv, IRInst.result]⟩
  | add r a b =>
    simp only [IRInst.result, IRInst.operands, List.mem_cons, List.mem_nil_iff, or_false,
      not_or] at hself
    exact ⟨env a + env b, by
      simp [SatInst, updEnv, IRInst.result, Ne.symm hself.1, Ne.symm hself.2]⟩
  | sub r a b =>
    simp only [IRInst.result, IRInst.operands, List.mem_cons, List.mem_nil_iff, or_false,
      not_or] at hself
    exact ⟨env a - env b, by
      simp [SatInst, updEnv, IRInst.result, Ne.symm hself.1, Ne.symm hself.2]⟩
  | mul r a b =>
    simp only [IRInst.result, IRInst.operands, List.mem_cons, List.mem_nil_iff, or_false,
      not_or] at hself
    exact ⟨env a * env b, by
      simp [SatInst, updEnv, IRInst.result, Ne.symm hself.1, Ne.symm hself.2]⟩
  | neg r a =>
    simp only [IRInst.result, IRInst.operands, List.mem_cons, List.mem_nil_iff, or_false]
      at hself
    exact ⟨-env a, by simp [SatInst, updEnv, IRInst.result, Ne.symm hself]⟩
  | isEq r a b =>
    simp only [IRInst.result, IRInst.operands, List.mem_cons, List.mem_nil_iff, or_false,
      not_or] at hself
    exact ⟨boolF (env a = env b), by
      simp [SatInst, updEnv, IRInst.result, Ne.symm hself.1, Ne.symm hself.2]⟩
  | isNeq r a b =>
    simp only [IRInst.result, IRInst.operands, List.mem_cons, List.mem_nil_iff, or_false,
      not_or] at hself
    exact ⟨boolF (env a ≠ env b), by
      simp [SatInst, updEnv, IRInst.result, Ne.symm hself.1, Ne.symm hself.2]⟩
  | _ => cases helim

/-- **Totality of DCE-eliminable instructions** (`is_dce_eliminable`). For every
eliminable, non-self-referential `i` and every assignment `env`:

* some value of `i.result` satisfies `i`, and
* modifying `env` *only* at `i.result` preserves the satisfaction of every
  instruction `j` that neither reads nor defines `i.result`.

Together these say an unused eliminable instruction constrains nothing. -/
theorem isDceEliminable_total (i : IRInst (Fp p)) (helim : i.isDceEliminable = true)
    (env : SsaVar → Fp p) (hself : i.result ∉ i.operands) :
    (∃ val : Fp p, SatInst (fun v => if v = i.result then val else env v) i) ∧
      ∀ (val : Fp p) (j : IRInst (Fp p)), i.result ∉ j.operands → i.result ∉ j.definedVars →
        (SatInst (fun v => if v = i.result then val else env v) j ↔ SatInst env j) :=
  ⟨isDceEliminable_exists i helim env hself,
    fun val j ho hd => satInst_updEnv_iff val j ho hd⟩

/-- A tautological `AssertEq(x, x)` is likewise a total definition of its result
(its constraints are `x = x` and `result = x`), as long as `result ≠ x`. -/
theorem isTautAssert_exists (i : IRInst (Fp p)) (htaut : i.isTautAssert = true)
    (env : SsaVar → Fp p) (hself : i.result ∉ i.operands) :
    ∃ val : Fp p, SatInst (updEnv env i.result val) i := by
  cases i with
  | assertEq r a b =>
    simp only [IRInst.isTautAssert, beq_iff_eq] at htaut
    subst htaut
    simp only [IRInst.result, IRInst.operands, List.mem_cons, List.mem_nil_iff, or_false,
      or_self] at hself
    exact ⟨env a, by simp [SatInst, updEnv, IRInst.result, Ne.symm hself]⟩
  | _ => cases htaut

/-- Equisatisfiability of two IR programs, preserving every observed (`pubVars`)
variable in both directions: each solution of one program has a solution of the other
that agrees with it on all public variables. -/
def EquisatIR (pubVars : SsaVar → Bool) (p₁ p₂ : List (IRInst (Fp p))) : Prop :=
  (∀ env₁, SatIR env₁ p₁ → ∃ env₂, SatIR env₂ p₂ ∧ ∀ v, pubVars v = true → env₁ v = env₂ v) ∧
    (∀ env₂, SatIR env₂ p₂ → ∃ env₁, SatIR env₁ p₁ ∧ ∀ v, pubVars v = true → env₁ v = env₂ v)

theorem EquisatIR.refl (pubVars : SsaVar → Bool) (prog : List (IRInst (Fp p))) :
    EquisatIR pubVars prog prog :=
  ⟨fun env h => ⟨env, h, fun _ _ => rfl⟩, fun env h => ⟨env, h, fun _ _ => rfl⟩⟩

theorem EquisatIR.trans {pubVars : SsaVar → Bool} {p₁ p₂ p₃ : List (IRInst (Fp p))}
    (h₁₂ : EquisatIR pubVars p₁ p₂) (h₂₃ : EquisatIR pubVars p₂ p₃) :
    EquisatIR pubVars p₁ p₃ := by
  constructor
  · intro e₁ hs
    obtain ⟨e₂, hs₂, he₂⟩ := h₁₂.1 e₁ hs
    obtain ⟨e₃, hs₃, he₃⟩ := h₂₃.1 e₂ hs₂
    exact ⟨e₃, hs₃, fun v hv => (he₂ v hv).trans (he₃ v hv)⟩
  · intro e₃ hs
    obtain ⟨e₂, hs₂, he₂⟩ := h₂₃.2 e₃ hs
    obtain ⟨e₁, hs₁, he₁⟩ := h₁₂.2 e₂ hs₂
    exact ⟨e₁, hs₁, fun v hv => (he₁ v hv).trans (he₂ v hv)⟩

/-- SSA uniqueness: no two distinct positions of the program share a defined
variable (the `def[r] != NO_DEF` check of `dce.rs:98`). -/
def UniqueDefs {F : Type} (prog : List (IRInst F)) : Prop :=
  prog.Pairwise (fun i j => ∀ v ∈ i.definedVars, v ∉ j.definedVars)

theorem UniqueDefs.filter {F : Type} {prog : List (IRInst F)} (h : UniqueDefs prog)
    (keep : IRInst F → Bool) : UniqueDefs (prog.filter keep) :=
  List.Pairwise.sublist List.filter_sublist h

/-- Under SSA uniqueness two *different* instructions of a program define disjoint
variables, whatever their relative order. -/
theorem UniqueDefs.disjoint {F : Type} :
    ∀ {prog : List (IRInst F)}, UniqueDefs prog → ∀ {a b : IRInst F}, a ∈ prog → b ∈ prog →
      a ≠ b → ∀ v ∈ a.definedVars, v ∉ b.definedVars
  | [], _, _, _, ha, _, _, _, _ => by cases ha
  | x :: xs, h, a, b, ha, hb, hne, v, hva => by
    have hp := List.pairwise_cons.mp h
    rcases List.mem_cons.mp ha with ha' | ha'
    · rcases List.mem_cons.mp hb with hb' | hb'
      · exact absurd (ha'.trans hb'.symm) hne
      · rw [ha'] at hva
        exact hp.1 b hb' v hva
    · rcases List.mem_cons.mp hb with hb' | hb'
      · intro hvb
        rw [hb'] at hvb
        exact hp.1 a ha' v hvb hva
      · exact UniqueDefs.disjoint hp.2 ha' hb' hne v hva

/-- `v` is read by some instruction of `prog` (the `used` set of `fixpoint_dce`,
i.e. `counts[v] > 0` in the worklist version). -/
def usedIn {F : Type} (prog : List (IRInst F)) (v : SsaVar) : Bool :=
  prog.any (fun j => j.operands.contains v)

theorem not_mem_operands_of_usedIn_false {F : Type} {prog : List (IRInst F)} {v : SsaVar}
    (h : usedIn prog v = false) {j : IRInst F} (hj : j ∈ prog) : v ∉ j.operands := by
  intro hv
  have : usedIn prog v = true := by
    simp only [usedIn, List.any_eq_true]
    exact ⟨j, hj, by simpa using hv⟩
  rw [h] at this
  cases this

/-- **Extension lemma.** Let `env` satisfy the kept instructions `ks`, and let `ds` be
total definitions (in the sense of `isDceEliminable_exists`) with pairwise distinct
results, none of which is read anywhere in `ds ++ ks` or defined in `ks`. Then `env`
can be extended — changing only the results of `ds` — to satisfy `ds` and `ks`. -/
theorem satIR_extend_dropped {ks : List (IRInst (Fp p))} {env : SsaVar → Fp p}
    (hks : SatIR env ks) :
    ∀ (ds : List (IRInst (Fp p))),
      (∀ d ∈ ds, ∀ e : SsaVar → Fp p, ∃ val : Fp p, SatInst (updEnv e d.result val) d) →
      UniqueDefs ds →
      (∀ d ∈ ds, ∀ j ∈ ds, d.result ∉ j.operands) →
      (∀ d ∈ ds, ∀ k ∈ ks, d.result ∉ k.operands ∧ d.result ∉ k.definedVars) →
      ∃ env' : SsaVar → Fp p, SatIR env' ds ∧ SatIR env' ks ∧
        ∀ v, (∀ d ∈ ds, v ≠ d.result) → env' v = env v
  | [], _, _, _, _ => ⟨env, satIR_nil env, hks, fun _ _ => rfl⟩
  | d :: ds, htot, huniq, hds, hdk => by
    have hp := List.pairwise_cons.mp huniq
    obtain ⟨e, hsd, hsk, hagree⟩ := satIR_extend_dropped hks ds
      (fun x hx => htot x (List.mem_cons_of_mem _ hx)) hp.2
      (fun x hx j hj => hds x (List.mem_cons_of_mem _ hx) j (List.mem_cons_of_mem _ hj))
      (fun x hx => hdk x (List.mem_cons_of_mem _ hx))
    obtain ⟨val, hval⟩ := htot d (List.mem_cons_self) e
    refine ⟨updEnv e d.result val, ?_, ?_, ?_⟩
    · rw [satIR_cons]
      refine ⟨hval, fun j hj => ?_⟩
      exact (satInst_updEnv_iff val j
        (hds d (List.mem_cons_self) j (List.mem_cons_of_mem _ hj))
        (hp.1 j hj _ d.result_mem_definedVars)).mpr (hsd j hj)
    · intro k hk
      have hk' := hdk d (List.mem_cons_self) k hk
      exact (satInst_updEnv_iff val k hk'.1 hk'.2).mpr (hsk k hk)
    · intro v hv
      rw [updEnv_of_ne (hv d (List.mem_cons_self))]
      exact hagree v (fun x hx => hv x (List.mem_cons_of_mem _ hx))

/-- **Master DCE lemma: dropping any set of unused total definitions.** Let `keep`
select the surviving instructions of an SSA program. If every dropped instruction is
a total definition of a non-public result that *no* instruction of the program reads
(itself included), the filtered program is equisatisfiable with the original. -/
theorem dropUnused_equisat (pubVars : SsaVar → Bool) {prog : List (IRInst (Fp p))}
    (keep : IRInst (Fp p) → Bool) (huniq : UniqueDefs prog)
    (hdrop : ∀ d ∈ prog, keep d = false →
      (d.isDceEliminable = true ∨ d.isTautAssert = true) ∧ pubVars d.result = false ∧
        ∀ j ∈ prog, d.result ∉ j.operands) :
    EquisatIR pubVars prog (prog.filter keep) := by
  constructor
  · intro env hs
    exact ⟨env, fun i hi => hs i (List.mem_filter.mp hi).1, fun _ _ => rfl⟩
  · intro env hs
    have hmemd : ∀ d, d ∈ prog.filter (fun i => !keep i) → d ∈ prog ∧ keep d = false := by
      intro d hd
      have h := List.mem_filter.mp hd
      exact ⟨h.1, by simpa using h.2⟩
    obtain ⟨env', hsd, hsk, hagree⟩ := satIR_extend_dropped hs
      (prog.filter (fun i => !keep i))
      (by
        intro d hd e
        obtain ⟨hdp, hdk⟩ := hmemd d hd
        obtain ⟨hkind, -, hun⟩ := hdrop d hdp hdk
        rcases hkind with hk | hk
        · exact isDceEliminable_exists d hk e (hun d hdp)
        · exact isTautAssert_exists d hk e (hun d hdp))
      (huniq.filter _)
      (by
        intro d hd j hj
        obtain ⟨hdp, hdk⟩ := hmemd d hd
        exact (hdrop d hdp hdk).2.2 j (hmemd j hj).1)
      (by
        intro d hd k hk
        obtain ⟨hdp, hdk⟩ := hmemd d hd
        have hkm := List.mem_filter.mp hk
        refine ⟨(hdrop d hdp hdk).2.2 k hkm.1, ?_⟩
        have hne : d ≠ k := by
          intro e
          rw [e, hkm.2] at hdk
          cases hdk
        exact huniq.disjoint hdp hkm.1 hne _ d.result_mem_definedVars)
    refine ⟨env', ?_, ?_⟩
    · intro i hi
      cases hk : keep i with
      | true => exact hsk i (List.mem_filter.mpr ⟨hi, hk⟩)
      | false => exact hsd i (List.mem_filter.mpr ⟨hi, by simp [hk]⟩)
    · intro v hv
      apply hagree
      intro d hd e
      obtain ⟨hdp, hdk⟩ := hmemd d hd
      have := (hdrop d hdp hdk).2.1
      rw [← e, hv] at this
      cases this

/-- Every public variable is defined by an `Input` instruction of the program — the
shape of `pubVars` in a real `IrProgram` (public inputs are the observed wires). -/
def PubAreInputs {F : Type} (pubVars : SsaVar → Bool) (prog : List (IRInst F)) : Prop :=
  ∀ v, pubVars v = true → ∃ b, IRInst.input v b ∈ prog

/-- Under SSA uniqueness a public (input-defined) variable is not the result of any
non-`Input` instruction — in particular of nothing DCE may drop. -/
theorem pubVars_result_false {F : Type} {pubVars : SsaVar → Bool} {prog : List (IRInst F)}
    (huniq : UniqueDefs prog) (hpub : PubAreInputs pubVars prog) {d : IRInst F}
    (hd : d ∈ prog) (hni : ∀ r b, d ≠ .input r b) : pubVars d.result = false := by
  cases hp : pubVars d.result with
  | false => rfl
  | true =>
    obtain ⟨b, hb⟩ := hpub _ hp
    exact absurd d.result_mem_definedVars
      (huniq.disjoint hb hd (fun e => hni _ _ e.symm) d.result
        (by simp [IRInst.definedVars, IRInst.result]))

/-- **DCE pre-pass (`dce.rs:26-63`).** Drop `AssertEq(x, x)` exactly when its result
is read by no instruction of the program (`!used_taut.contains(result)`); a
tautological assert whose result *is* referenced must stay
(see `dce_drop_used_taut_assert_unsound_counterexample`). -/
def dropUnusedTautAsserts {F : Type} (prog : List (IRInst F)) : List (IRInst F) :=
  prog.filter (fun i => !(i.isTautAssert && !usedIn prog i.result))

/-- One round of `fixpoint_dce` (`dce.rs:143-157`): collect the variables read by all
retained instructions (self-references included, so `v = Add(v, v)` is kept), then
retain every instruction that is not eliminable or whose result is used. -/
def dceOneStep {F : Type} (prog : List (IRInst F)) : List (IRInst F) :=
  prog.filter (fun i => !i.isDceEliminable || usedIn prog i.result)

/-- `n` rounds of `fixpoint_dce`. Removing an instruction only ever *enables* further
removals, so the use-count worklist cascade of `dce.rs:75-133` computes the same
result as iterating the rounds to their fixpoint. -/
def dceFixpoint {F : Type} : Nat → List (IRInst F) → List (IRInst F)
  | 0, prog => prog
  | n + 1, prog => dceFixpoint n (dceOneStep prog)

/-- The DCE main loop run to its fixpoint: every productive round removes at least
one instruction, so `prog.length` rounds suffice (`dcePass_fixpoint`). -/
def dcePass {F : Type} (prog : List (IRInst F)) : List (IRInst F) :=
  dceFixpoint prog.length prog

/-- `dead_code_elimination`: the tautological-assert pre-pass, then the main loop. -/
def dceFull {F : Type} (n : Nat) (prog : List (IRInst F)) : List (IRInst F) :=
  dceFixpoint n (dropUnusedTautAsserts prog)

/-- **Soundness of the pre-pass**, general form: `pubVars` is never true on the
result of a dropped tautological assert. -/
theorem dropUnusedTautAsserts_equisat' (pubVars : SsaVar → Bool)
    {prog : List (IRInst (Fp p))} (huniq : UniqueDefs prog)
    (hpub : ∀ i ∈ prog, i.isTautAssert = true → usedIn prog i.result = false →
      pubVars i.result = false) :
    EquisatIR pubVars prog (dropUnusedTautAsserts prog) := by
  apply dropUnused_equisat pubVars _ huniq
  intro d hd hk
  simp only [Bool.not_eq_false', Bool.and_eq_true, Bool.not_eq_true'] at hk
  exact ⟨Or.inr hk.1, hpub d hd hk.1 hk.2,
    fun j hj => not_mem_operands_of_usedIn_false hk.2 hj⟩

/-- **Soundness of the pre-pass** when the public variables are `Input`s. -/
theorem dropUnusedTautAsserts_equisat (pubVars : SsaVar → Bool)
    {prog : List (IRInst (Fp p))} (huniq : UniqueDefs prog)
    (hpub : PubAreInputs pubVars prog) :
    EquisatIR pubVars prog (dropUnusedTautAsserts prog) := by
  apply dropUnusedTautAsserts_equisat' pubVars huniq
  intro i hi ht _
  apply pubVars_result_false huniq hpub hi
  intro r b e
  rw [e] at ht
  cases ht

/-- **Dropping one dead instruction.** An eliminable `i` whose result is read neither
by the rest of the program nor by `i` itself, and is not public, can be removed. -/
theorem dceDropOne_equisat (pubVars : SsaVar → Bool) (pre post : List (IRInst (Fp p)))
    (i : IRInst (Fp p)) (helim : i.isDceEliminable = true)
    (huniq : UniqueDefs (pre ++ i :: post))
    (hunused : ∀ j ∈ pre ++ post, i.result ∉ j.operands)
    (hself : i.result ∉ i.operands) (hpub : pubVars i.result = false) :
    EquisatIR pubVars (pre ++ i :: post) (pre ++ post) := by
  constructor
  · intro env hs
    refine ⟨env, fun j hj => hs j ?_, fun _ _ => rfl⟩
    rcases List.mem_append.mp hj with h | h
    · exact List.mem_append.mpr (Or.inl h)
    · exact List.mem_append.mpr (Or.inr (List.mem_cons_of_mem _ h))
  · intro env hs
    obtain ⟨val, hval⟩ := isDceEliminable_exists i helim env hself
    have hmem : ∀ j ∈ pre ++ post, j ∈ pre ++ i :: post := by
      intro j hj
      rcases List.mem_append.mp hj with h | h
      · exact List.mem_append.mpr (Or.inl h)
      · exact List.mem_append.mpr (Or.inr (List.mem_cons_of_mem _ h))
    have hi : i ∈ pre ++ i :: post := List.mem_append.mpr (Or.inr (List.mem_cons_self))
    have hnotin : i ∉ pre ++ post := by
      intro hin
      rw [List.mem_append] at hin
      have hpw := List.pairwise_append.mp huniq
      have hpc := List.pairwise_cons.mp hpw.2.1
      rcases hin with h | h
      · exact hpw.2.2 i h i (List.mem_cons_self) _ i.result_mem_definedVars
          i.result_mem_definedVars
      · exact hpc.1 i h _ i.result_mem_definedVars i.result_mem_definedVars
    have hkeep : ∀ j ∈ pre ++ post, SatInst (updEnv env i.result val) j := by
      intro j hj
      have hne : i ≠ j := fun e => hnotin (e ▸ hj)
      exact (satInst_updEnv_iff val j (hunused j hj)
        (huniq.disjoint hi (hmem j hj) hne _ i.result_mem_definedVars)).mpr (hs j hj)
    refine ⟨updEnv env i.result val, ?_, ?_⟩
    · intro j hj
      rcases List.mem_append.mp hj with h | h
      · exact hkeep j (List.mem_append.mpr (Or.inl h))
      · rcases List.mem_cons.mp h with rfl | h
        · exact hval
        · exact hkeep j (List.mem_append.mpr (Or.inr h))
    · intro v hv
      apply updEnv_of_ne
      intro e
      rw [e, hpub] at hv
      cases hv

/-- **One round of DCE**, general form (`pubVars` false on every dropped result). -/
theorem dceOneStep_equisat' (pubVars : SsaVar → Bool) {prog : List (IRInst (Fp p))}
    (huniq : UniqueDefs prog)
    (hpub : ∀ i ∈ prog, i.isDceEliminable = true → pubVars i.result = false) :
    EquisatIR pubVars prog (dceOneStep prog) := by
  apply dropUnused_equisat pubVars _ huniq
  intro d hd hk
  simp only [Bool.or_eq_false_iff, Bool.not_eq_false'] at hk
  exact ⟨Or.inl hk.1, hpub d hd hk.1, fun j hj => not_mem_operands_of_usedIn_false hk.2 hj⟩

theorem pubAreInputs_filter {F : Type} {pubVars : SsaVar → Bool} {prog : List (IRInst F)}
    (hpub : PubAreInputs pubVars prog) (keep : IRInst F → Bool)
    (hkeep : ∀ r b, keep (.input r b) = true) : PubAreInputs pubVars (prog.filter keep) := by
  intro v hv
  obtain ⟨b, hb⟩ := hpub v hv
  exact ⟨b, List.mem_filter.mpr ⟨hb, hkeep v b⟩⟩

theorem eliminable_result_not_pub {F : Type} {pubVars : SsaVar → Bool}
    {prog : List (IRInst F)} (huniq : UniqueDefs prog) (hpub : PubAreInputs pubVars prog)
    {i : IRInst F} (hi : i ∈ prog) (helim : i.isDceEliminable = true) :
    pubVars i.result = false := by
  apply pubVars_result_false huniq hpub hi
  intro r b e
  rw [e] at helim
  cases helim

/-- **One round of DCE** when the public variables are `Input`s. -/
theorem dceOneStep_equisat (pubVars : SsaVar → Bool) {prog : List (IRInst (Fp p))}
    (huniq : UniqueDefs prog) (hpub : PubAreInputs pubVars prog) :
    EquisatIR pubVars prog (dceOneStep prog) :=
  dceOneStep_equisat' pubVars huniq
    (fun _ hi helim => eliminable_result_not_pub huniq hpub hi helim)

/-- **Soundness of the DCE fixpoint for any fuel** (`fixpoint_dce`, `dce.rs:139-162`,
equivalently the worklist cascade of `dce.rs:75-133`): every prefix of the iteration
— hence its fixpoint — is equisatisfiable with the input program. -/
theorem dceFixpoint_equisat (pubVars : SsaVar → Bool) :
    ∀ (n : Nat) {prog : List (IRInst (Fp p))}, UniqueDefs prog → PubAreInputs pubVars prog →
      EquisatIR pubVars prog (dceFixpoint n prog)
  | 0, prog, _, _ => EquisatIR.refl pubVars prog
  | n + 1, _, huniq, hpub =>
    (dceOneStep_equisat pubVars huniq hpub).trans
      (dceFixpoint_equisat pubVars n (huniq.filter _)
        (pubAreInputs_filter hpub _ (fun _ _ => rfl)))

/-- Soundness of the main loop run to its fixpoint. -/
theorem dcePass_equisat (pubVars : SsaVar → Bool) {prog : List (IRInst (Fp p))}
    (huniq : UniqueDefs prog) (hpub : PubAreInputs pubVars prog) :
    EquisatIR pubVars prog (dcePass prog) :=
  dceFixpoint_equisat pubVars prog.length huniq hpub

/-- **Soundness of `dead_code_elimination`**: the tautological-assert pre-pass
followed by the DCE fixpoint (any fuel) preserves satisfiability and every public
input, in both directions. -/
theorem dceFull_equisat (pubVars : SsaVar → Bool) (n : Nat) {prog : List (IRInst (Fp p))}
    (huniq : UniqueDefs prog) (hpub : PubAreInputs pubVars prog) :
    EquisatIR pubVars prog (dceFull n prog) :=
  (dropUnusedTautAsserts_equisat pubVars huniq hpub).trans
    (dceFixpoint_equisat pubVars n (huniq.filter _)
      (pubAreInputs_filter hpub _ (fun _ _ => rfl)))

/-! #### `dcePass` really is the fixpoint -/

theorem dceFixpoint_of_fixed {F : Type} {prog : List (IRInst F)}
    (h : dceOneStep prog = prog) : ∀ n, dceFixpoint n prog = prog
  | 0 => rfl
  | n + 1 => by
    simp only [dceFixpoint]
    rw [h]
    exact dceFixpoint_of_fixed h n

theorem dceOneStep_length_lt {F : Type} {prog : List (IRInst F)}
    (h : dceOneStep prog ≠ prog) : (dceOneStep prog).length < prog.length := by
  have hle : (dceOneStep prog).length ≤ prog.length := List.length_filter_le _ _
  rcases Nat.lt_or_eq_of_le hle with hlt | heq
  · exact hlt
  · exact absurd (List.filter_sublist.eq_of_length heq) h

theorem dceFixpoint_fixed_of_length_le {F : Type} :
    ∀ (n : Nat) (prog : List (IRInst F)), prog.length ≤ n →
      dceOneStep (dceFixpoint n prog) = dceFixpoint n prog
  | 0, prog, h => by
    have : prog = [] := List.length_eq_zero_iff.mp (Nat.le_zero.mp h)
    subst this
    rfl
  | n + 1, prog, h => by
    by_cases hfix : dceOneStep prog = prog
    · rw [dceFixpoint_of_fixed hfix]; exact hfix
    · have hlt := dceOneStep_length_lt hfix
      exact dceFixpoint_fixed_of_length_le n (dceOneStep prog) (by omega)

/-- `dcePass` reaches the fixpoint of `fixpoint_dce`: one more round changes nothing
(the `program.len() == before` exit condition of `dce.rs:158`). -/
theorem dcePass_fixpoint {F : Type} (prog : List (IRInst F)) :
    dceOneStep (dcePass prog) = dcePass prog :=
  dceFixpoint_fixed_of_length_le prog.length prog (Nat.le_refl _)

/-! ### Mechanized counterexamples for the unsound DCE variants caught in round 2 -/

/-- **Dropping an unused `Div` is unsound.** `Div` enforces `rhs ≠ 0`. With the public
input `1` as divisor, `[Const 0 1, Input 1, Div 2 0 1]` rejects `env 1 = 0`, while the
program with the "dead" `Div` removed accepts it: the two are not equisatisfiable. -/
theorem dce_drop_div_unsound_counterexample :
    ¬ EquisatIR (fun v => v == 1)
      ([.const 0 1, .input 1 true, .div 2 0 1] : List (IRInst (Fp p)))
      [.const 0 1, .input 1 true] := by
  intro h
  obtain ⟨env₁, hs, hag⟩ := h.2 (fun v => if v = 0 then 1 else 0) (by
    intro i hi
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hi
    rcases hi with rfl | rfl <;> simp [SatInst])
  have hd := hs (.div 2 0 1) (by simp)
  simp only [SatInst] at hd
  have h1 := hag 1 (by simp)
  simp at h1
  exact hd.1 h1

/-- **Dropping an unused `Mux` is unsound.** `Mux` enforces that its condition is
boolean. With the public input `0` as condition, the original program rejects
`env 0 = 2`, while the program without the "dead" `Mux` accepts it. -/
theorem dce_drop_mux_unsound_counterexample (h2 : 2 < p) :
    ¬ EquisatIR (fun v => v == 0)
      ([.input 0 true, .input 1 false, .input 2 false, .mux 3 0 1 2] : List (IRInst (Fp p)))
      [.input 0 true, .input 1 false, .input 2 false] := by
  intro h
  obtain ⟨env₁, hs, hag⟩ := h.2 (fun _ => Fp.ofNat p 2) (by
    intro i hi
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hi
    rcases hi with rfl | rfl | rfl <;> simp [SatInst])
  have hm := hs (.mux 3 0 1 2) (by simp)
  simp only [SatInst] at hm
  have h0 : env₁ 0 = Fp.ofNat p 2 := hag 0 (by simp)
  rw [h0] at hm
  exact not_isBool_two h2 hm.1

/-- **Dropping a tautological `AssertEq` whose result is read is unsound.**
`AssertEq 1 0 0` also *defines* `1 := env 0`. In `[Const 0 0, AssertEq 1 0 0,
Assert 2 1]` this forces `env 1 = 0`, contradicting `Assert 2 1` (`env 1 = 1`): the
program is unsatisfiable. Dropping the assert leaves `1` dangling and unconstrained,
and `[Const 0 0, Assert 2 1]` is satisfiable. Hence the two programs are not
equisatisfiable for any choice of public variables — and the pre-pass, which checks
`used_taut`, correctly keeps the assert. -/
theorem dce_drop_used_taut_assert_unsound_counterexample :
    (¬ ∃ env : SsaVar → Fp p, SatIR env [.const 0 0, .assertEq 1 0 0, .assert 2 1]) ∧
      (∃ env : SsaVar → Fp p, SatIR env [.const 0 0, .assert 2 1]) ∧
      (∀ pubVars : SsaVar → Bool, ¬ EquisatIR pubVars
        ([.const 0 0, .assertEq 1 0 0, .assert 2 1] : List (IRInst (Fp p)))
        [.const 0 0, .assert 2 1]) ∧
      dropUnusedTautAsserts ([.const 0 0, .assertEq 1 0 0, .assert 2 1] : List (IRInst (Fp p)))
        = [.const 0 0, .assertEq 1 0 0, .assert 2 1] := by
  have hunsat : ¬ ∃ env : SsaVar → Fp p,
      SatIR env [.const 0 0, .assertEq 1 0 0, .assert 2 1] := by
    rintro ⟨env, hs⟩
    have hc := hs (.const 0 0) (by simp)
    have he := hs (.assertEq 1 0 0) (by simp)
    have ha := hs (.assert 2 1) (by simp)
    simp only [SatInst] at hc he ha
    have : (0 : Fp p) = 1 := by rw [← hc, ← he.2, ha.1]
    exact PrimeField.zero_ne_one this
  have hsat : ∃ env : SsaVar → Fp p, SatIR env [.const 0 0, .assert 2 1] := by
    refine ⟨fun v => if v = 0 then 0 else 1, ?_⟩
    intro i hi
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hi
    rcases hi with rfl | rfl <;> simp [SatInst]
  refine ⟨hunsat, hsat, ?_, ?_⟩
  · intro pubVars h
    obtain ⟨env, hs⟩ := hsat
    obtain ⟨env₁, hs₁, -⟩ := h.2 env hs
    exact hunsat ⟨env₁, hs₁⟩
  · rfl

end Achronyme.Optimize
