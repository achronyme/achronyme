import Achronyme.IR.Semantics

/-
  Phase 2B — `ir-check`: certified translation validation of the SSA IR optimizer.

  A certificate (`IrCert`) carries the input program `pre`, the output program `post` and
  the evidence for the four passes that connect them:

      pre ──const_fold──▶ mid1 ──bound_inference──▶ mid2 ──cse──▶ mid3 ──dce──▶ post

  Each stage is an `Array`-based checker over dense per-variable tables, with a theorem
  relating the two programs under the full constraint semantics `SatIRFull`:

  * `fastIrCheckConstFold_iff`, `fastIrCheckBounds_iff` — same solution set;
  * `fastIrCheckCse_equisat`, `fastIrCheckDce_equisat` — equisatisfiable relative to the
    public inputs;
  * every stage preserves the ordered list of public inputs.

  `fastCheckIrCert_equisat` composes them; `fastCheckFusedParity_equisat` additionally pins
  the output to a reference program.
-/

namespace Achronyme.IR

open Achronyme.Field

/-! ## Shared infrastructure -/

/-! ### Dense maps indexed by SSA variable -/

theorem getD_setIfInBounds {α : Type} (a : Array α) (i j : Nat) (x d : α) :
    (a.setIfInBounds i x).getD j d = if i = j ∧ i < a.size then x else a.getD j d := by
  simp only [Array.getD_eq_getD_getElem?, Array.getElem?_setIfInBounds]
  by_cases h : i = j
  · subst h
    by_cases h' : i < a.size <;> simp [h']
  · simp [h]

theorem getD_setIfInBounds_of_ne {α : Type} (a : Array α) {i j : Nat} (x d : α) (h : i ≠ j) :
    (a.setIfInBounds i x).getD j d = a.getD j d := by
  rw [getD_setIfInBounds]; simp [h]

theorem getD_replicate {α : Type} (n j : Nat) (x : α) : (Array.replicate n x).getD j x = x := by
  simp only [Array.getD_eq_getD_getElem?, Array.getElem?_replicate]
  split <;> rfl

/-- A dense boolean set only gains the inserted element. -/
theorem getD_set_true {bm : Array Bool} {i j : Nat}
    (h : (bm.setIfInBounds i true).getD j false = true) : j = i ∨ bm.getD j false = true := by
  rw [getD_setIfInBounds] at h
  by_cases hij : i = j
  · exact Or.inl hij.symm
  · simp only [hij, false_and, ↓reduceIte] at h; exact Or.inr h

/-- Reading a dense set inside its bounds. -/
theorem getD_set_true_self {bm : Array Bool} {i : Nat} (h : i < bm.size) :
    (bm.setIfInBounds i true).getD i false = true := by
  rw [getD_setIfInBounds]; simp [h]

theorem getD_set_true_mono {bm : Array Bool} {i j : Nat} (h : bm.getD j false = true) :
    (bm.setIfInBounds i true).getD j false = true := by
  rw [getD_setIfInBounds]; split <;> simp [h]

theorem lt_size_of_getD_true {bm : Array Bool} {j : Nat} (h : bm.getD j false = true) :
    j < bm.size := by
  rw [Array.getD_eq_getD_getElem?] at h
  by_cases hj : j < bm.size
  · exact hj
  · rw [Array.getElem?_eq_none (by omega)] at h; simp at h

theorem lt_size_of_getD_some {α : Type} {m : Array (Option α)} {j : Nat} {c : α}
    (h : m.getD j none = some c) : j < m.size := by
  rw [Array.getD_eq_getD_getElem?] at h
  by_cases hj : j < m.size
  · exact hj
  · rw [Array.getElem?_eq_none (by omega)] at h; simp at h

/-! ### List view of programs -/

variable {p : Nat} [FactPrime p]

/-- Satisfaction of a list of instructions. -/
def SatL (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) (l : List FastIRInst) : Prop :=
  ∀ x ∈ l, SatInstFull H env x

theorem satIRFull_iff_satL (H : Fp p → Fp p → Fp p) (env : Nat → Fp p)
    (prog : Array FastIRInst) : SatIRFull H env prog ↔ SatL H env prog.toList :=
  satIRFull_iff_mem H env prog

theorem satL_append (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) (xs ys : List FastIRInst) :
    SatL H env (xs ++ ys) ↔ SatL H env xs ∧ SatL H env ys := by
  simp only [SatL, List.mem_append]
  exact ⟨fun h => ⟨fun i hi => h i (Or.inl hi), fun i hi => h i (Or.inr hi)⟩,
    fun h i hi => hi.elim (h.1 i) (h.2 i)⟩

theorem satL_singleton (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) (x : FastIRInst) :
    SatL H env [x] ↔ SatInstFull H env x := by
  simp [SatL]

omit [FactPrime p] in
theorem publicInputs_toList (prog : Array FastIRInst) :
    (publicInputs prog).toList = prog.toList.filterMap FastIRInst.pubInput? := by
  simp [publicInputs]

theorem publicInputs_eq_of_toList {a b : Array FastIRInst}
    (h : a.toList.filterMap FastIRInst.pubInput? = b.toList.filterMap FastIRInst.pubInput?) :
    publicInputs a = publicInputs b := by
  apply Array.toList_inj.mp
  rw [publicInputs_toList, publicInputs_toList, h]

/-! ### Field helpers -/

/-- `x ∈ {0, 1}`. -/
abbrev IsB (x : Fp p) : Prop := x = 0 ∨ x = 1

theorem ofNat_eq_of_mod_eq {a b : Nat} (h : a % p = b % p) : Fp.ofNat p a = Fp.ofNat p b :=
  Fp.ext h

theorem ofNat_eq_zero_of_mod {a : Nat} (h : a % p = 0) : Fp.ofNat p a = 0 :=
  Fp.ext h

theorem ofNat_eq_one_of_mod {a : Nat} (h : a % p = 1) : Fp.ofNat p a = 1 :=
  Fp.ext h

theorem eq_ofNat_of_val {x : Fp p} {n : Nat} (h : x.val = n) : x = Fp.ofNat p n := by
  rw [← h, Fp.ofNat_val]

theorem one_mod_prime : 1 % p = 1 := Nat.mod_eq_of_lt (FactPrime.one_lt p)

theorem val_eq_one_iff {x : Fp p} : x = 1 ↔ x.val = 1 :=
  ⟨fun h => by rw [h]; rfl, fun h => Fp.ext h⟩

/-- The field encoding of a bit is boolean. -/
theorem isB_ofNat_mod_two (n : Nat) : IsB (Fp.ofNat p (n % 2)) := by
  rcases Nat.mod_two_eq_zero_or_one n with h | h
  · left; rw [h]; exact Fp.ofNat_zero
  · right; rw [h]; exact Fp.ofNat_one

theorem ite_ofNat (c : Prop) [Decidable c] :
    (if c then (1 : Fp p) else 0) = Fp.ofNat p (if c then 1 else 0) := by
  split
  · exact Fp.ofNat_one.symm
  · exact Fp.ofNat_zero.symm

theorem eq_zero_of_val {x : Fp p} (h : x.val = 0) : x = 0 := Fp.ext h

theorem eq_one_of_val {x : Fp p} (h : x.val = 1) : x = 1 := Fp.ext h

theorem isB_of_val {x : Fp p} (h : x.val = 0 ∨ x.val = 1) : IsB x :=
  h.elim (fun h => Or.inl (Fp.ext h)) (fun h => Or.inr (Fp.ext h))

theorem isB_ite (c : Prop) [Decidable c] : IsB (if c then (1 : Fp p) else 0) := by
  split
  · exact Or.inr rfl
  · exact Or.inl rfl

theorem isB_one_sub {x : Fp p} (h : IsB x) : IsB (1 - x) := by
  rcases h with rfl | rfl
  · right; grind
  · left; grind

theorem isB_mul {x y : Fp p} (hx : IsB x) (hy : IsB y) : IsB (x * y) := by
  rcases hx with rfl | rfl
  · left; grind
  · rcases hy with rfl | rfl
    · left; grind
    · right; grind

theorem isB_or {x y : Fp p} (hx : IsB x) (hy : IsB y) : IsB (x + y - x * y) := by
  rcases hx with rfl | rfl
  · rcases hy with rfl | rfl
    · left; grind
    · right; grind
  · right; grind

/-! ### Generic loops -/

/-- Invariants are preserved by an `Option`-valued left fold. -/
theorem foldlM_option_inv {σ α : Type} (f : σ → α → Option σ) (P : σ → Prop)
    (hstep : ∀ s a s', P s → f s a = some s' → P s') :
    ∀ (l : List α) (s s' : σ), P s → l.foldlM f s = some s' → P s'
  | [], s, s', hs, h => by
    simp only [List.foldlM_nil, pure, Option.some.injEq] at h
    exact h ▸ hs
  | a :: l, s, s', hs, h => by
    rw [List.foldlM_cons] at h
    cases hf : f s a with
    | none => rw [hf] at h; cases h
    | some s1 =>
      rw [hf] at h
      exact foldlM_option_inv f P hstep l s1 s' (hstep s a s1 hs hf) h

/-- Every instruction stored in a satisfied program is satisfied. -/
theorem sat_of_getElem? {H : Fp p → Fp p → Fp p} {env : Nat → Fp p} {prog : Array FastIRInst}
    (h : SatIRFull H env prog) {i : Nat} {x : FastIRInst} (hx : prog[i]? = some x) :
    SatInstFull H env x := by
  obtain ⟨hi, rfl⟩ := Array.getElem?_eq_some_iff.mp hx
  exact h i hi

/-! ## Stage 1 — constant folding (`ir/src/passes/const_fold.rs`) -/

/-- One certified fold: instruction `preIdx` of `pre` becomes the constant `val`
(`foldConst`), or a constant `Decompose` is expanded into `val` and its bits
(`foldDecompose`). -/
inductive FoldEntry where
  | foldConst (preIdx : Nat) (val : Nat)
  | foldDecompose (preIdx : Nat) (val : Nat)
  deriving DecidableEq, Repr, Inhabited

def FoldEntry.preIdx : FoldEntry → Nat
  | .foldConst i _ | .foldDecompose i _ => i

/-- `is_bool_fe` on an unreduced constant. -/
def isBoolNat (p v : Nat) : Bool := v % p == 0 || v % p == 1

theorem isB_ofNat_of_isBoolNat {v : Nat} (h : isBoolNat p v = true) : IsB (Fp.ofNat p v) := by
  simp only [isBoolNat, Bool.or_eq_true, beq_iff_eq] at h
  exact h.elim (fun h => Or.inl (ofNat_eq_zero_of_mod h)) (fun h => Or.inr (ofNat_eq_one_of_mod h))

/-- The forward facts of `const_fold.rs`: `constants` (dense, unreduced values) and
`uncond_bool`. -/
structure Facts where
  cm : Array (Option Nat)
  bm : Array Bool

namespace Facts

def const? (f : Facts) (v : Nat) : Option Nat := f.cm.getD v none

/-- The canonical residue of a known constant. -/
def val? (p : Nat) (f : Facts) (v : Nat) : Option Nat :=
  match f.const? v with
  | some c => some (c % p)
  | none => none

def isBool (f : Facts) (v : Nat) : Bool := f.bm.getD v false

def setBool : Facts → Nat → Facts
  | ⟨cm, bm⟩, r => ⟨cm, bm.setIfInBounds r true⟩

def setConst (p : Nat) : Facts → Nat → Nat → Facts
  | ⟨cm, bm⟩, r, v =>
    ⟨cm.setIfInBounds r (some v), if isBoolNat p v then bm.setIfInBounds r true else bm⟩

/-- The facts hold in an assignment. -/
def Agree (f : Facts) (env : Nat → Fp p) : Prop :=
  (∀ v c, f.const? v = some c → env v = Fp.ofNat p c) ∧
    (∀ v, f.isBool v = true → IsB (env v))

theorem Agree.setBool {f : Facts} {env : Nat → Fp p} (h : f.Agree env) {r : Nat}
    (hr : IsB (env r)) : (f.setBool r).Agree env := by
  obtain ⟨cm, bm⟩ := f
  refine ⟨h.1, fun v hv => ?_⟩
  rcases getD_set_true hv with rfl | hv
  · exact hr
  · exact h.2 v hv

theorem Agree.setConst {f : Facts} {env : Nat → Fp p} (h : f.Agree env) {r c : Nat}
    (hr : env r = Fp.ofNat p c) : (f.setConst p r c).Agree env := by
  obtain ⟨cm, bm⟩ := f
  constructor
  · intro v c' hv
    simp only [Facts.setConst, Facts.const?] at hv
    rw [getD_setIfInBounds] at hv
    split at hv
    · rename_i hc
      rw [← hc.1, hr]
      simp only [Option.some.injEq] at hv
      rw [hv]
    · exact h.1 v c' hv
  · intro v hv
    simp only [Facts.setConst, Facts.isBool] at hv
    split at hv
    · rename_i hb
      rcases getD_set_true hv with rfl | hv
      · rw [hr]; exact isB_ofNat_of_isBoolNat hb
      · exact h.2 v hv
    · exact h.2 v hv

theorem Agree.val {f : Facts} {env : Nat → Fp p} (h : f.Agree env) {v x : Nat}
    (hv : f.val? p v = some x) : (env v).val = x := by
  unfold Facts.val? at hv
  split at hv
  · rename_i c hc
    simp only [Option.some.injEq] at hv
    rw [h.1 v c hc, Fp.val_ofNat, hv]
  · simp at hv

end Facts

/-- Fact propagation through one (kept or folded) instruction. -/
def cfPropagate (p : Nat) (f : Facts) : FastIRInst → Facts
  | .const r v => f.setConst p r v
  | .rangeCheck r a bits =>
    let f := if bits == 1 then (f.setBool a).setBool r else f
    if bits ≤ maxRangeBits p then
      match f.const? a with
      | some v => if v % p < 2 ^ bits then f.setConst p r v else f
      | none => f
    else f
  | .assert r a => (f.setBool a).setBool r
  | .decompose _ _ _ bits => bits.foldl Facts.setBool f
  | .isEq r _ _ | .isNeq r _ _ | .isLt r _ _ | .isLe r _ _ | .isLtBounded r _ _ _
  | .isLeBounded r _ _ _ => f.setBool r
  | .not r a => if f.isBool a then f.setBool r else f
  | .and r a b | .or r a b => if f.isBool a && f.isBool b then f.setBool r else f
  | .mux r _ t e => if f.isBool t && f.isBool e then f.setBool r else f
  | _ => f

theorem agree_foldl_setBool {env : Nat → Fp p} :
    ∀ (l : List Nat) (f : Facts), f.Agree env → (∀ b ∈ l, IsB (env b)) →
      (l.foldl Facts.setBool f).Agree env
  | [], _, h, _ => h
  | b :: l, f, h, hb =>
    agree_foldl_setBool l (f.setBool b) (h.setBool (hb b (by simp)))
      (fun b' hb' => hb b' (by simp [hb']))

theorem cfPropagate_agree (H : Fp p → Fp p → Fp p) {f : Facts} {env : Nat → Fp p}
    (h : f.Agree env) {i : FastIRInst} (hs : SatInstFull H env i) :
    (cfPropagate p f i).Agree env := by
  cases i with
  | const r v => exact h.setConst hs
  | rangeCheck r a bits =>
    obtain ⟨_, hlt, hra⟩ := hs
    simp only [cfPropagate]
    have h1 : (if (bits == 1) = true then (f.setBool a).setBool r else f).Agree env := by
      split
      · rename_i hb
        have hb : bits = 1 := by simpa using hb
        subst hb
        have ha : IsB (env a) := isB_of_val (by omega)
        exact (h.setBool ha).setBool (hra ▸ ha)
      · exact h
    revert h1
    generalize (if (bits == 1) = true then (f.setBool a).setBool r else f) = f'
    intro h1
    by_cases hc : bits ≤ maxRangeBits p
    · simp only [hc, ↓reduceIte]
      split
      · rename_i v hv
        split
        · exact h1.setConst (hra.trans (h1.1 a v hv))
        · exact h1
      · exact h1
    · simp only [hc, ↓reduceIte]
      exact h1
  | assert r a =>
    have ha : IsB (env a) := Or.inr hs.1
    exact (h.setBool ha).setBool (hs.2 ▸ ha)
  | decompose r a n bits =>
    simp only [cfPropagate]
    rw [← Array.foldl_toList]
    refine agree_foldl_setBool _ _ h (fun b hb => ?_)
    obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hb
    have := hs.2.2.2.2 i (by simpa using hi)
    simp only [Array.getElem_toList]
    rw [this]
    exact isB_ofNat_mod_two _
  | isEq r a b => exact h.setBool (by rw [show env r = _ from hs]; exact isB_ite _)
  | isNeq r a b => exact h.setBool (by rw [show env r = _ from hs]; exact isB_ite _)
  | isLt r a b => exact h.setBool (by rw [show env r = _ from hs.2.2]; exact isB_ite _)
  | isLe r a b => exact h.setBool (by rw [show env r = _ from hs.2.2]; exact isB_ite _)
  | isLtBounded r a b bw =>
    exact h.setBool (by rw [show env r = _ from hs.2.2.2]; exact isB_ite _)
  | isLeBounded r a b bw =>
    exact h.setBool (by rw [show env r = _ from hs.2.2.2]; exact isB_ite _)
  | not r a =>
    simp only [cfPropagate]
    split
    · refine h.setBool ?_
      rw [show env r = _ from hs.2]
      exact isB_one_sub hs.1
    · exact h
  | and r a b =>
    simp only [cfPropagate]
    split
    · refine h.setBool ?_
      rw [show env r = _ from hs.2.2]
      exact isB_mul hs.1 hs.2.1
    · exact h
  | or r a b =>
    simp only [cfPropagate]
    split
    · refine h.setBool ?_
      rw [show env r = _ from hs.2.2]
      exact isB_or hs.1 hs.2.1
    · exact h
  | mux r c t e =>
    simp only [cfPropagate]
    split
    · rename_i hb
      simp only [Bool.and_eq_true] at hb
      refine h.setBool ?_
      rw [show env r = _ from hs.2]
      split
      · exact h.2 t hb.1
      · exact h.2 e hb.2
    · exact h
  | _ => exact h

theorem cfPropagate_agree_list (H : Fp p → Fp p → Fp p) {env : Nat → Fp p} :
    ∀ (em : List FastIRInst) (f : Facts), f.Agree env → SatL H env em →
      (em.foldl (cfPropagate p) f).Agree env
  | [], _, h, _ => h
  | x :: em, f, h, hs =>
    cfPropagate_agree_list H em _ (cfPropagate_agree H h (hs x (by simp)))
      (fun y hy => hs y (by simp [hy]))

/-- The side condition under which instruction `inst` is forced to the constant `val`
(canonical, `val < p`), given the facts `f`. Mirrors every folding rule of
`const_fold.rs`; identity folds (`x + 0`, `x * 1`, `x / 1`, `x / x`, `0 / c`) are
instances of the both-constant rule because Rust only applies them to constants. -/
def cfFoldOk (p : Nat) (f : Facts) (val : Nat) : FastIRInst → Bool
  | .add _ a b =>
    match f.val? p a, f.val? p b with
    | some x, some y => (x + y) % p == val
    | _, _ => false
  | .sub _ a b =>
    (a == b && val == 0) ||
    match f.val? p a, f.val? p b with
    | some x, some y => (x + (p - y)) % p == val
    | _, _ => false
  | .mul _ a b =>
    (val == 0 && (f.val? p a == some 0 || f.val? p b == some 0)) ||
    match f.val? p a, f.val? p b with
    | some x, some y => (x * y) % p == val
    | _, _ => false
  | .div _ a b =>
    match f.val? p a, f.val? p b with
    | some x, some y => y != 0 && (val * y) % p == x
    | _, _ => false
  | .neg _ a =>
    match f.val? p a with
    | some x => (p - x) % p == val
    | none => false
  | .mux _ c t e =>
    (f.isBool c && f.val? p t == some val && f.val? p e == some val) ||
    (f.val? p c == some 1 && f.val? p t == some val) ||
    (f.val? p c == some 0 && f.val? p e == some val)
  | .not _ a =>
    (f.val? p a == some 0 && val == 1) || (f.val? p a == some 1 && val == 0)
  | .and _ a b =>
    (f.isBool a && f.isBool b && val == 0 && (f.val? p a == some 0 || f.val? p b == some 0)) ||
    match f.val? p a, f.val? p b with
    | some x, some y => (x == 0 || x == 1) && (y == 0 || y == 1) && (x * y) % p == val
    | _, _ => false
  | .or _ a b =>
    (f.isBool a && f.isBool b && val == 1 && (f.val? p a == some 1 || f.val? p b == some 1)) ||
    match f.val? p a, f.val? p b with
    | some x, some y =>
      (x == 0 || x == 1) && (y == 0 || y == 1) && val == (if x == 1 || y == 1 then 1 else 0)
    | _, _ => false
  | .isEq _ a b =>
    match f.val? p a, f.val? p b with
    | some x, some y => val == (if x = y then 1 else 0)
    | _, _ => false
  | .isNeq _ a b =>
    match f.val? p a, f.val? p b with
    | some x, some y => val == (if x ≠ y then 1 else 0)
    | _, _ => false
  | .isLt _ a b =>
    match f.val? p a, f.val? p b with
    | some x, some y =>
      x < 2 ^ maxCmpBits p && y < 2 ^ maxCmpBits p && val == (if x < y then 1 else 0)
    | _, _ => false
  | .isLe _ a b =>
    match f.val? p a, f.val? p b with
    | some x, some y =>
      x < 2 ^ maxCmpBits p && y < 2 ^ maxCmpBits p && val == (if x ≤ y then 1 else 0)
    | _, _ => false
  | .isLtBounded _ a b bw =>
    bw ≤ maxCmpBits p &&
    match f.val? p a, f.val? p b with
    | some x, some y => x < 2 ^ bw && y < 2 ^ bw && val == (if x < y then 1 else 0)
    | _, _ => false
  | .isLeBounded _ a b bw =>
    bw ≤ maxCmpBits p &&
    match f.val? p a, f.val? p b with
    | some x, some y => x < 2 ^ bw && y < 2 ^ bw && val == (if x ≤ y then 1 else 0)
    | _, _ => false
  | _ => false

/-- A definition `env r = e` whose right-hand side is the constant `val`. -/
theorem def_iff_const {env : Nat → Fp p} {r val : Nat} {e : Fp p} (he : e = Fp.ofNat p val) :
    env r = e ↔ env r = Fp.ofNat p val := by rw [he]

theorem cfFoldOk_spec (H : Fp p → Fp p → Fp p) {f : Facts} {env : Nat → Fp p}
    (h : f.Agree env) {val : Nat} (hval : val < p) {i : FastIRInst}
    (hok : cfFoldOk p f val i = true) :
    SatInstFull H env i ↔ env i.resultVar = Fp.ofNat p val := by
  have hvv : (Fp.ofNat p val).val = val := Fp.val_ofNat_of_lt hval
  cases i with
  | add r a b =>
    simp only [cfFoldOk] at hok
    split at hok
    · rename_i x y hx hy
      refine def_iff_const (Fp.ext ?_)
      rw [Fp.val_add, h.val hx, h.val hy, hvv]
      exact beq_iff_eq.mp hok
    · cases hok
  | sub r a b =>
    simp only [cfFoldOk, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hok
    rcases hok with ⟨rfl, rfl⟩ | hok
    · exact def_iff_const (by rw [PrimeField.sub_self, Fp.ofNat_zero])
    · split at hok
      · rename_i x y hx hy
        refine def_iff_const (Fp.ext ?_)
        rw [Fp.val_sub, h.val hx, h.val hy, hvv]
        exact beq_iff_eq.mp hok
      · cases hok
  | mul r a b =>
    simp only [cfFoldOk, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hok
    rcases hok with ⟨rfl, hz⟩ | hok
    · refine def_iff_const ?_
      rw [Fp.ofNat_zero]
      rcases hz with hz | hz
      · rw [eq_zero_of_val (h.val hz), PrimeField.zero_mul]
      · rw [eq_zero_of_val (h.val hz), PrimeField.mul_zero]
    · split at hok
      · rename_i x y hx hy
        refine def_iff_const (Fp.ext ?_)
        rw [Fp.val_mul, h.val hx, h.val hy, hvv]
        exact beq_iff_eq.mp hok
      · cases hok
  | div r a b =>
    simp only [cfFoldOk] at hok
    split at hok
    · rename_i x y hx hy
      simp only [Bool.and_eq_true, bne_iff_ne, ne_eq, beq_iff_eq] at hok
      have hb : env b ≠ 0 := fun hb0 => hok.1 (by rw [← h.val hy, hb0]; rfl)
      have hmul : Fp.ofNat p val * env b = env a := by
        apply Fp.ext
        rw [Fp.val_mul, hvv, h.val hx, h.val hy]
        exact hok.2
      constructor
      · rintro ⟨_, e⟩
        exact PrimeField.mul_right_cancel hb (e.trans hmul.symm)
      · intro e
        exact ⟨hb, by rw [show env r = _ from e]; exact hmul⟩
    · cases hok
  | neg r a =>
    simp only [cfFoldOk] at hok
    split at hok
    · rename_i x hx
      refine def_iff_const (Fp.ext ?_)
      rw [Fp.val_neg, h.val hx, hvv]
      exact beq_iff_eq.mp hok
    · cases hok
  | mux r c t e =>
    simp only [cfFoldOk, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hok
    show (env c = 0 ∨ env c = 1) ∧ env r = (if env c = 1 then env t else env e) ↔ _
    rcases hok with (⟨⟨hc, ht⟩, he⟩ | ⟨hc, ht⟩) | ⟨hc, he⟩
    · rw [eq_ofNat_of_val (h.val ht), eq_ofNat_of_val (h.val he)]
      simp only [ite_self]
      exact ⟨fun hh => hh.2, fun hh => ⟨h.2 c hc, hh⟩⟩
    · rw [eq_ofNat_of_val (h.val ht), eq_one_of_val (h.val hc)]
      simp
      exact Iff.rfl
    · rw [eq_ofNat_of_val (h.val he), eq_zero_of_val (h.val hc)]
      simp [PrimeField.zero_ne_one]
      exact Iff.rfl
  | not r a =>
    simp only [cfFoldOk, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hok
    show (env a = 0 ∨ env a = 1) ∧ env r = 1 - env a ↔ _
    rcases hok with ⟨ha, rfl⟩ | ⟨ha, rfl⟩
    · rw [eq_zero_of_val (h.val ha), PrimeField.sub_zero, Fp.ofNat_one]
      simp
      exact Iff.rfl
    · rw [eq_one_of_val (h.val ha), PrimeField.sub_self, Fp.ofNat_zero]
      simp
      exact Iff.rfl
  | and r a b =>
    simp only [cfFoldOk, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hok
    show (env a = 0 ∨ env a = 1) ∧ (env b = 0 ∨ env b = 1) ∧ env r = env a * env b ↔ _
    rcases hok with ⟨⟨⟨ha, hb⟩, rfl⟩, hz⟩ | hok
    · have he : env a * env b = Fp.ofNat p 0 := by
        rw [Fp.ofNat_zero]
        rcases hz with hz | hz
        · rw [eq_zero_of_val (h.val hz), PrimeField.zero_mul]
        · rw [eq_zero_of_val (h.val hz), PrimeField.mul_zero]
      rw [he]
      exact ⟨fun hh => hh.2.2, fun hh => ⟨h.2 a ha, h.2 b hb, hh⟩⟩
    · split at hok
      · rename_i x y hx hy
        simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hok
        have he : env a * env b = Fp.ofNat p val := by
          apply Fp.ext
          rw [Fp.val_mul, h.val hx, h.val hy, hvv]
          exact hok.2
        rw [he]
        exact ⟨fun hh => hh.2.2, fun hh =>
          ⟨isB_of_val (by rw [h.val hx]; exact hok.1.1),
            isB_of_val (by rw [h.val hy]; exact hok.1.2), hh⟩⟩
      · cases hok
  | or r a b =>
    simp only [cfFoldOk, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hok
    show (env a = 0 ∨ env a = 1) ∧ (env b = 0 ∨ env b = 1) ∧
      env r = env a + env b - env a * env b ↔ _
    rcases hok with ⟨⟨⟨ha, hb⟩, rfl⟩, hz⟩ | hok
    · have he : env a + env b - env a * env b = Fp.ofNat p 1 := by
        rw [Fp.ofNat_one]
        rcases hz with hz | hz
        · rw [eq_one_of_val (h.val hz)]; grind
        · rw [eq_one_of_val (h.val hz)]; grind
      rw [he]
      exact ⟨fun hh => hh.2.2, fun hh => ⟨h.2 a ha, h.2 b hb, hh⟩⟩
    · split at hok
      · rename_i x y hx hy
        simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hok
        obtain ⟨⟨hxb, hyb⟩, rfl⟩ := hok
        have hA : IsB (env a) := isB_of_val (by rw [h.val hx]; exact hxb)
        have hB : IsB (env b) := isB_of_val (by rw [h.val hy]; exact hyb)
        have he : env a + env b - env a * env b
            = Fp.ofNat p (if x = 1 ∨ y = 1 then 1 else 0) := by
          rcases hxb with rfl | rfl <;> rcases hyb with rfl | rfl
          · show _ = Fp.ofNat p 0
            rw [eq_zero_of_val (h.val hx), eq_zero_of_val (h.val hy), Fp.ofNat_zero]
            grind
          · show _ = Fp.ofNat p 1
            rw [eq_zero_of_val (h.val hx), eq_one_of_val (h.val hy), Fp.ofNat_one]
            grind
          · show _ = Fp.ofNat p 1
            rw [eq_one_of_val (h.val hx), eq_zero_of_val (h.val hy), Fp.ofNat_one]
            grind
          · show _ = Fp.ofNat p 1
            rw [eq_one_of_val (h.val hx), eq_one_of_val (h.val hy), Fp.ofNat_one]
            grind
        rw [he]
        exact ⟨fun hh => hh.2.2, fun hh => ⟨hA, hB, hh⟩⟩
      · cases hok
  | isEq r a b =>
    simp only [cfFoldOk] at hok
    split at hok
    · rename_i x y hx hy
      have hv := beq_iff_eq.mp hok
      subst hv
      refine def_iff_const ?_
      have hiff : env a = env b ↔ x = y := by rw [Fp.ext_iff, h.val hx, h.val hy]
      rw [← ite_ofNat]
      simp only [hiff]
    · cases hok
  | isNeq r a b =>
    simp only [cfFoldOk] at hok
    split at hok
    · rename_i x y hx hy
      have hv := beq_iff_eq.mp hok
      subst hv
      refine def_iff_const ?_
      have hiff : env a = env b ↔ x = y := by rw [Fp.ext_iff, h.val hx, h.val hy]
      rw [← ite_ofNat]
      simp only [ne_eq, hiff]
    · cases hok
  | isLt r a b =>
    simp only [cfFoldOk] at hok
    split at hok
    · rename_i x y hx hy
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hok
      obtain ⟨⟨hxl, hyl⟩, rfl⟩ := hok
      show (env a).val < _ ∧ (env b).val < _ ∧ env r = _ ↔ _
      rw [h.val hx, h.val hy, ite_ofNat]
      exact ⟨fun hh => hh.2.2, fun hh => ⟨hxl, hyl, hh⟩⟩
    · cases hok
  | isLe r a b =>
    simp only [cfFoldOk] at hok
    split at hok
    · rename_i x y hx hy
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hok
      obtain ⟨⟨hxl, hyl⟩, rfl⟩ := hok
      show (env a).val < _ ∧ (env b).val < _ ∧ env r = _ ↔ _
      rw [h.val hx, h.val hy, ite_ofNat]
      exact ⟨fun hh => hh.2.2, fun hh => ⟨hxl, hyl, hh⟩⟩
    · cases hok
  | isLtBounded r a b bw =>
    simp only [cfFoldOk, Bool.and_eq_true, decide_eq_true_eq] at hok
    obtain ⟨hbw, hok⟩ := hok
    split at hok
    · rename_i x y hx hy
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hok
      obtain ⟨⟨hxl, hyl⟩, rfl⟩ := hok
      show _ ∧ (env a).val < _ ∧ (env b).val < _ ∧ env r = _ ↔ _
      rw [h.val hx, h.val hy, ite_ofNat]
      exact ⟨fun hh => hh.2.2.2, fun hh => ⟨hbw, hxl, hyl, hh⟩⟩
    · cases hok
  | isLeBounded r a b bw =>
    simp only [cfFoldOk, Bool.and_eq_true, decide_eq_true_eq] at hok
    obtain ⟨hbw, hok⟩ := hok
    split at hok
    · rename_i x y hx hy
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hok
      obtain ⟨⟨hxl, hyl⟩, rfl⟩ := hok
      show _ ∧ (env a).val < _ ∧ (env b).val < _ ∧ env r = _ ↔ _
      rw [h.val hx, h.val hy, ite_ofNat]
      exact ⟨fun hh => hh.2.2.2, fun hh => ⟨hbw, hxl, hyl, hh⟩⟩
    · cases hok
  | _ => simp [cfFoldOk] at hok

/-- The constant bits a folded `Decompose` expands into (LSB first). -/
def bitConsts (val : Nat) (bits : Array Nat) : List FastIRInst :=
  (bits.mapIdx fun i b => FastIRInst.const b ((val >>> i) % 2)).toList

/-- The instructions `inst` is replaced with: itself when no fold is claimed, a constant
for a certified `foldConst`, a constant and its bits for a certified `foldDecompose`. -/
def cfEmitted (p : Nat) (f : Facts) (inst : FastIRInst) :
    Option FoldEntry → Option (List FastIRInst)
  | none => some [inst]
  | some (.foldConst _ val) =>
    if val < p && cfFoldOk p f val inst then some [.const inst.resultVar val] else none
  | some (.foldDecompose _ val) =>
    match inst with
    | .decompose r a n bits =>
      if val < p && n ≤ maxRangeBits p && bits.size == n && f.val? p a == some val &&
          val < 2 ^ n then
        some (.const r val :: bitConsts val bits)
      else none
    | _ => none

theorem satL_bitConsts (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) (val : Nat)
    (bits : Array Nat) :
    SatL H env (bitConsts val bits) ↔
      ∀ i (hi : i < bits.size), env bits[i] = Fp.ofNat p ((val >>> i) % 2) := by
  unfold SatL bitConsts
  constructor
  · intro h i hi
    exact h (.const bits[i] ((val >>> i) % 2))
      (Array.mem_toList_iff.mpr (Array.mem_iff_getElem.mpr ⟨i, by simpa using hi, by simp⟩))
  · intro h x hx
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp (Array.mem_toList_iff.mp hx)
    simp only [Array.getElem_mapIdx]
    exact h i (by simpa using hi)

theorem pubInput?_bitConsts (val : Nat) (bits : Array Nat) :
    (bitConsts val bits).filterMap FastIRInst.pubInput? = [] := by
  rw [List.filterMap_eq_nil_iff]
  intro x hx
  obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp (Array.mem_toList_iff.mp hx)
  simp only [Array.getElem_mapIdx]
  rfl

theorem cfEmitted_spec (H : Fp p → Fp p → Fp p) {f : Facts} {env : Nat → Fp p}
    (h : f.Agree env) {inst : FastIRInst} {fe : Option FoldEntry} {em : List FastIRInst}
    (hem : cfEmitted p f inst fe = some em) :
    SatInstFull H env inst ↔ SatL H env em := by
  unfold cfEmitted at hem
  split at hem
  · simp only [Option.some.injEq] at hem
    subst hem
    exact (satL_singleton H env inst).symm
  · rename_i val
    split at hem
    · rename_i hc
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      simp only [Option.some.injEq] at hem
      subst hem
      rw [satL_singleton]
      exact cfFoldOk_spec H h hc.1 hc.2
    · cases hem
  · rename_i val
    split at hem
    · rename_i r a n bits
      split at hem
      · rename_i hc
        simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hc
        obtain ⟨⟨⟨⟨hval, hn⟩, hsz⟩, ha⟩, hlt⟩ := hc
        simp only [Option.some.injEq] at hem
        subst hem
        have hav : (env a).val = val := h.val ha
        have hae : env a = Fp.ofNat p val := eq_ofNat_of_val hav
        have hcons : SatL H env (.const r val :: bitConsts val bits) ↔
            env r = Fp.ofNat p val ∧ SatL H env (bitConsts val bits) := by
          rw [show (FastIRInst.const r val :: bitConsts val bits)
            = [FastIRInst.const r val] ++ bitConsts val bits from rfl, satL_append,
            satL_singleton]
          exact Iff.rfl
        rw [hcons, satL_bitConsts]
        show _ ∧ _ ∧ (env a).val < _ ∧ env r = env a ∧
          (∀ i (hi : i < bits.size), env bits[i] = Fp.ofNat p (((env a).val >>> i) % 2)) ↔ _
        rw [hav, hae]
        exact ⟨fun hh => ⟨hh.2.2.2.1, hh.2.2.2.2⟩, fun hh => ⟨hn, hsz, hlt, hh.1, hh.2⟩⟩
      · cases hem
    · cases hem

omit [FactPrime p] in
theorem cfEmitted_pub {f : Facts} {inst : FastIRInst} {fe : Option FoldEntry}
    {em : List FastIRInst} (hem : cfEmitted p f inst fe = some em) :
    em.filterMap FastIRInst.pubInput? = [inst].filterMap FastIRInst.pubInput? := by
  unfold cfEmitted at hem
  split at hem
  · simp only [Option.some.injEq] at hem
    rw [hem]
  · rename_i val
    split at hem
    · rename_i hc
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      simp only [Option.some.injEq] at hem
      subst hem
      have : inst.pubInput? = none := by
        have := hc.2
        cases inst <;> first | rfl | simp [cfFoldOk] at this
      simp only [List.filterMap_cons, this, List.filterMap_nil]
      rfl
    · cases hem
  · rename_i val
    split at hem
    · rename_i r a n bits
      split at hem
      · simp only [Option.some.injEq] at hem
        subst hem
        rw [List.filterMap_cons, pubInput?_bitConsts]
        rfl
      · cases hem
    · cases hem

/-- State of the constant-folding walk. -/
structure CfState where
  /-- Index of the next instruction of `pre`. -/
  i : Nat
  /-- Index of the next unconsumed fold. -/
  k : Nat
  facts : Facts
  out : Array FastIRInst

/-- One step of the walk: consume the next fold when it targets this instruction. -/
def cfStep (p : Nat) (folds : Array FoldEntry) : CfState → FastIRInst → Option CfState
  | ⟨i, k, facts, out⟩, inst =>
    let fe : Option FoldEntry :=
      match folds[k]? with
      | some e => if e.preIdx == i then some e else none
      | none => none
    match cfEmitted p facts inst fe with
    | none => none
    | some em =>
      some ⟨i + 1, if fe.isSome then k + 1 else k, em.foldl (cfPropagate p) facts, out ++ em⟩

/-- Stage 1: a single forward pass over `pre` certifying every fold of `const_fold.rs`.
Returns the folded program `mid1`. All folds must be consumed, which forces them to be
sorted by strictly increasing `preIdx`. -/
def fastIrCheckConstFold (p : Nat) (maxVar : Nat) (pre : Array FastIRInst)
    (folds : Array FoldEntry) : Option (Array FastIRInst) :=
  match pre.foldlM (cfStep p folds)
      ⟨0, 0, ⟨Array.replicate (maxVar + 1) none, Array.replicate (maxVar + 1) false⟩,
        Array.emptyWithCapacity pre.size⟩ with
  | some st => if st.k == folds.size then some st.out else none
  | none => none

theorem cfGo_spec (H : Fp p → Fp p → Fp p) (folds : Array FoldEntry) :
    ∀ (rest done : List FastIRInst) (st st' : CfState),
      rest.foldlM (cfStep p folds) st = some st' →
      (∀ env, SatL H env done → st.facts.Agree env) →
      (∀ env, SatL H env done ↔ SatL H env st.out.toList) →
      st.out.toList.filterMap FastIRInst.pubInput? = done.filterMap FastIRInst.pubInput? →
      (∀ env, SatL H env (done ++ rest) ↔ SatL H env st'.out.toList) ∧
        st'.out.toList.filterMap FastIRInst.pubInput?
          = (done ++ rest).filterMap FastIRInst.pubInput? := by
  intro rest
  induction rest with
  | nil =>
    intro done st st' hgo _ hiff hpub
    simp only [List.foldlM_nil, pure, Option.some.injEq] at hgo
    subst hgo
    simpa using ⟨hiff, hpub⟩
  | cons x rest ih =>
    intro done st st' hgo hag hiff hpub
    rw [List.foldlM_cons] at hgo
    cases hstep : cfStep p folds st x with
    | none => rw [hstep] at hgo; cases hgo
    | some st1 =>
      rw [hstep] at hgo
      obtain ⟨i, k, facts, out⟩ := st
      simp only [cfStep] at hstep
      split at hstep
      · cases hstep
      · rename_i em hem
        simp only [Option.some.injEq] at hstep
        subst hstep
        have hx : ∀ env, SatL H env done → (SatInstFull H env x ↔ SatL H env em) :=
          fun env hd => cfEmitted_spec H (hag env hd) hem
        have := ih (done ++ [x]) _ st' hgo
          (fun env hd => by
            rw [satL_append, satL_singleton] at hd
            exact cfPropagate_agree_list H em facts (hag env hd.1) ((hx env hd.1).mp hd.2))
          (fun env => by
            simp only [Array.toList_appendList]
            rw [satL_append, satL_append, satL_singleton]
            constructor
            · rintro ⟨hd, hxs⟩
              exact ⟨(hiff env).mp hd, (hx env hd).mp hxs⟩
            · rintro ⟨ho, hems⟩
              have hd := (hiff env).mpr ho
              exact ⟨hd, (hx env hd).mpr hems⟩)
          (by
            simp only [Array.toList_appendList]
            rw [List.filterMap_append, List.filterMap_append, hpub, cfEmitted_pub hem])
        simpa using this

/-- **Stage 1 soundness and completeness.** A certified constant folding preserves the
solution set exactly, and the ordered public inputs. -/
theorem fastIrCheckConstFold_iff {maxVar : Nat} {pre mid1 : Array FastIRInst}
    {folds : Array FoldEntry} (h : fastIrCheckConstFold p maxVar pre folds = some mid1) :
    (∀ (H : Fp p → Fp p → Fp p) (env : Nat → Fp p),
      SatIRFull H env pre ↔ SatIRFull H env mid1) ∧
    publicInputs pre = publicInputs mid1 := by
  unfold fastIrCheckConstFold at h
  rw [← Array.foldlM_toList] at h
  split at h
  · rename_i st hgo
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      have hinit : ∀ (env : Nat → Fp p), Facts.Agree
          ⟨Array.replicate (maxVar + 1) none, Array.replicate (maxVar + 1) false⟩ env := by
        intro env
        constructor
        · intro v c hv
          have hv' : (Array.replicate (maxVar + 1) (none : Option Nat)).getD v none = some c := hv
          rw [getD_replicate] at hv'
          cases hv'
        · intro v hv
          have hv' : (Array.replicate (maxVar + 1) false).getD v false = true := hv
          rw [getD_replicate] at hv'
          cases hv'
      constructor
      · intro H env
        have := cfGo_spec H folds pre.toList [] _ st hgo (fun env _ => hinit env)
          (fun env => by simp [SatL]) (by simp)
        rw [satIRFull_iff_satL, satIRFull_iff_satL]
        simpa using this.1 env
      · have := cfGo_spec (fun x _ => x) folds pre.toList [] _ st hgo (fun env _ => hinit env)
          (fun env => by simp [SatL]) (by simp)
        exact publicInputs_eq_of_toList (by simpa using this.2.symm)
    · cases h
  · cases h

/-! ## Stage 2 — bound inference (`ir/src/passes/bound_inference.rs`, `bool_prop.rs`) -/

/-- Evidence that a variable is boolean in every satisfying assignment. -/
inductive BoolWit where
  /-- The instruction at `mid1Idx` forces `var ∈ {0, 1}` by itself: a boolean constant,
  a comparison result, a 1-bit `RangeCheck`, an `Assert`, or a `Decompose` bit. -/
  | fromInst (var : Nat) (mid1Idx : Nat)
  /-- `var` is the result of `Not` / `And` / `Or` / `Mux` over proven-boolean values. -/
  | fromProp (var : Nat) (mid1Idx : Nat)
  /-- The enforcement pattern `var * (var - 1) = 0`. -/
  | fromMulSubOne (var assertIdx mulIdx subIdx oneIdx zeroIdx : Nat)
  deriving DecidableEq, Repr, Inhabited

/-- One node of a certified weighted sum `Σ bᵢ · 2^eᵢ`. -/
inductive WSumStep where
  | zero (nodeVar constIdx : Nat)
  | bit0 (nodeVar : Nat)
  | term (nodeVar mulIdx constIdx boolVar exp : Nat)
  | add (nodeVar addIdx leftStep rightStep : Nat)
  deriving DecidableEq, Repr, Inhabited

/-- Evidence that a variable fits in `bw` bits in every satisfying assignment. -/
inductive BoundWit where
  | fromRangeCheck (var bw mid1Idx : Nat)
  | fromDecompose (var bw mid1Idx : Nat)
  | fromWeightedSum (var bw assertIdx sumRoot : Nat) (steps : Array WSumStep)
  deriving DecidableEq, Repr, Inhabited

/-- Rewrite the unbounded comparison at `mid1Idx` into its `bw`-bit bounded form. -/
structure BoundRewrite where
  mid1Idx : Nat
  bw : Nat
  deriving DecidableEq, Repr, Inhabited

/-! ### Boolean witnesses -/

def instBoolOk (p : Nat) (var : Nat) : FastIRInst → Bool
  | .const r c => r == var && isBoolNat p c
  | .isEq r _ _ | .isNeq r _ _ | .isLt r _ _ | .isLe r _ _ | .isLtBounded r _ _ _
  | .isLeBounded r _ _ _ => r == var
  | .rangeCheck r a bits => bits == 1 && (r == var || a == var)
  | .assert r a => r == var || a == var
  | .decompose _ _ _ bits => bits.contains var
  | _ => false

theorem instBoolOk_sound (H : Fp p → Fp p → Fp p) {env : Nat → Fp p} {var : Nat}
    {i : FastIRInst} (hok : instBoolOk p var i = true) (hs : SatInstFull H env i) :
    IsB (env var) := by
  cases i with
  | const r c =>
    simp only [instBoolOk, Bool.and_eq_true, beq_iff_eq] at hok
    rw [← hok.1, show env r = _ from hs]
    exact isB_ofNat_of_isBoolNat hok.2
  | isEq r a b =>
    simp only [instBoolOk, beq_iff_eq] at hok
    rw [← hok, show env r = _ from hs]; exact isB_ite _
  | isNeq r a b =>
    simp only [instBoolOk, beq_iff_eq] at hok
    rw [← hok, show env r = _ from hs]; exact isB_ite _
  | isLt r a b =>
    simp only [instBoolOk, beq_iff_eq] at hok
    rw [← hok, show env r = _ from hs.2.2]; exact isB_ite _
  | isLe r a b =>
    simp only [instBoolOk, beq_iff_eq] at hok
    rw [← hok, show env r = _ from hs.2.2]; exact isB_ite _
  | isLtBounded r a b bw =>
    simp only [instBoolOk, beq_iff_eq] at hok
    rw [← hok, show env r = _ from hs.2.2.2]; exact isB_ite _
  | isLeBounded r a b bw =>
    simp only [instBoolOk, beq_iff_eq] at hok
    rw [← hok, show env r = _ from hs.2.2.2]; exact isB_ite _
  | rangeCheck r a bits =>
    simp only [instBoolOk, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hok
    obtain ⟨rfl, hv⟩ := hok
    obtain ⟨_, hlt, hra⟩ := hs
    have ha : IsB (env a) := isB_of_val (by omega)
    rcases hv with rfl | rfl
    · exact hra ▸ ha
    · exact ha
  | assert r a =>
    simp only [instBoolOk, Bool.or_eq_true, beq_iff_eq] at hok
    have ha : IsB (env a) := Or.inr hs.1
    rcases hok with rfl | rfl
    · exact hs.2 ▸ ha
    · exact ha
  | decompose r a n bits =>
    simp only [instBoolOk] at hok
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp (Array.contains_iff_mem.mp hok)
    rw [hs.2.2.2.2 i hi]
    exact isB_ofNat_mod_two _
  | _ => simp [instBoolOk] at hok

def propBoolOk (bm : Array Bool) (var : Nat) : FastIRInst → Bool
  | .not r a => r == var && bm.getD a false
  | .and r a b | .or r a b => r == var && bm.getD a false && bm.getD b false
  | .mux r _ t e => r == var && bm.getD t false && bm.getD e false
  | _ => false

theorem propBoolOk_sound (H : Fp p → Fp p → Fp p) {env : Nat → Fp p} {bm : Array Bool}
    (hbm : ∀ v, bm.getD v false = true → IsB (env v)) {var : Nat} {i : FastIRInst}
    (hok : propBoolOk bm var i = true) (hs : SatInstFull H env i) : IsB (env var) := by
  cases i with
  | not r a =>
    simp only [propBoolOk, Bool.and_eq_true, beq_iff_eq] at hok
    rw [← hok.1, show env r = _ from hs.2]
    exact isB_one_sub hs.1
  | and r a b =>
    simp only [propBoolOk, Bool.and_eq_true, beq_iff_eq] at hok
    rw [← hok.1.1, show env r = _ from hs.2.2]
    exact isB_mul hs.1 hs.2.1
  | or r a b =>
    simp only [propBoolOk, Bool.and_eq_true, beq_iff_eq] at hok
    rw [← hok.1.1, show env r = _ from hs.2.2]
    exact isB_or hs.1 hs.2.1
  | mux r c t e =>
    simp only [propBoolOk, Bool.and_eq_true, beq_iff_eq] at hok
    rw [← hok.1.1, show env r = _ from hs.2]
    split
    · exact hbm t hok.1.2
    · exact hbm e hok.2
  | _ => simp [propBoolOk] at hok

/-- `AssertEq(Mul(var, Sub(var, 1)), 0)` up to the orientation of `AssertEq` and `Mul`. -/
def mulSubOneOk (p : Nat) (prog : Array FastIRInst)
    (var assertIdx mulIdx subIdx oneIdx zeroIdx : Nat) : Bool :=
  match prog[assertIdx]?, prog[mulIdx]?, prog[subIdx]?, prog[oneIdx]?, prog[zeroIdx]? with
  | some (.assertEq _ x y), some (.mul m a b), some (.sub s v o), some (.const o' c1),
      some (.const z c0) =>
    v == var && o' == o && c1 % p == 1 && c0 % p == 0 &&
      ((x == m && y == z) || (x == z && y == m)) &&
      ((a == var && b == s) || (a == s && b == var))
  | _, _, _, _, _ => false

theorem mulSubOneOk_sound (H : Fp p → Fp p → Fp p) {env : Nat → Fp p}
    {prog : Array FastIRInst} (hs : SatIRFull H env prog)
    {var assertIdx mulIdx subIdx oneIdx zeroIdx : Nat}
    (hok : mulSubOneOk p prog var assertIdx mulIdx subIdx oneIdx zeroIdx = true) :
    IsB (env var) := by
  unfold mulSubOneOk at hok
  split at hok
  · rename_i r x y m a b s v o o' c1 z c0 h1 h2 h3 h4 h5
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hok
    obtain ⟨⟨⟨⟨⟨rfl, rfl⟩, hc1⟩, hc0⟩, hxy⟩, hab⟩ := hok
    have e1 : env x = env y := (sat_of_getElem? hs h1).1
    have e2 : env m = env a * env b := sat_of_getElem? hs h2
    have e3 : env s = env v - env o' := sat_of_getElem? hs h3
    have e4 : env o' = 1 := (sat_of_getElem? hs h4 : env o' = _).trans (ofNat_eq_one_of_mod hc1)
    have e5 : env z = 0 := (sat_of_getElem? hs h5 : env z = _).trans (ofNat_eq_zero_of_mod hc0)
    have hm : env m = 0 := by
      rcases hxy with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
      · exact e1.trans e5
      · exact e1.symm.trans e5
    have hprod : env v * (env v - 1) = 0 := by
      rcases hab with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
      · rw [← hm, e2, e3, e4]
      · rw [← hm, e2, e3, e4, PrimeField.mul_comm]
    exact (PrimeField.bool_mul_sub_self_eq_zero _).mp hprod
  · cases hok

/-- Verify one boolean witness against `mid1` and the booleans proven so far. -/
def boolWitStep (p : Nat) (prog : Array FastIRInst) (bm : Array Bool) :
    BoolWit → Option (Array Bool)
  | .fromInst var idx =>
    match prog[idx]? with
    | some inst => if instBoolOk p var inst then some (bm.setIfInBounds var true) else none
    | none => none
  | .fromProp var idx =>
    match prog[idx]? with
    | some inst => if propBoolOk bm var inst then some (bm.setIfInBounds var true) else none
    | none => none
  | .fromMulSubOne var assertIdx mulIdx subIdx oneIdx zeroIdx =>
    if mulSubOneOk p prog var assertIdx mulIdx subIdx oneIdx zeroIdx then
      some (bm.setIfInBounds var true)
    else none

/-- Every marked variable is boolean in every satisfying assignment. -/
def BoolSound (H : Fp p → Fp p → Fp p) (prog : Array FastIRInst) (bm : Array Bool) : Prop :=
  ∀ env, SatIRFull H env prog → ∀ v, bm.getD v false = true → IsB (env v)

theorem boolSound_set {H : Fp p → Fp p → Fp p} {prog : Array FastIRInst} {bm : Array Bool}
    (h : BoolSound H prog bm) {var : Nat}
    (hv : ∀ env, SatIRFull H env prog → IsB (env var)) :
    BoolSound H prog (bm.setIfInBounds var true) := by
  intro env hs v hb
  rcases getD_set_true hb with rfl | hb
  · exact hv env hs
  · exact h env hs v hb

theorem boolWitStep_sound (H : Fp p → Fp p → Fp p) (prog : Array FastIRInst)
    (bm : Array Bool) (w : BoolWit) (bm' : Array Bool) (h : BoolSound H prog bm)
    (hstep : boolWitStep p prog bm w = some bm') : BoolSound H prog bm' := by
  cases w with
  | fromInst var idx =>
    simp only [boolWitStep] at hstep
    split at hstep
    · rename_i inst hinst
      split at hstep
      · rename_i hok
        simp only [Option.some.injEq] at hstep
        subst hstep
        exact boolSound_set h (fun env hs => instBoolOk_sound H hok (sat_of_getElem? hs hinst))
      · cases hstep
    · cases hstep
  | fromProp var idx =>
    simp only [boolWitStep] at hstep
    split at hstep
    · rename_i inst hinst
      split at hstep
      · rename_i hok
        simp only [Option.some.injEq] at hstep
        subst hstep
        exact boolSound_set h
          (fun env hs => propBoolOk_sound H (h env hs) hok (sat_of_getElem? hs hinst))
      · cases hstep
    · cases hstep
  | fromMulSubOne var assertIdx mulIdx subIdx oneIdx zeroIdx =>
    simp only [boolWitStep] at hstep
    split at hstep
    · rename_i hok
      simp only [Option.some.injEq] at hstep
      subst hstep
      exact boolSound_set h (fun env hs => mulSubOneOk_sound H hs hok)
    · cases hstep

/-! ### Bound witnesses -/

/-- Record the bound `b` for `v`, keeping the tightest one. -/
def setBound (ba : Array (Option Nat)) (v b : Nat) : Array (Option Nat) :=
  match ba.getD v none with
  | some b0 => if b < b0 then ba.setIfInBounds v (some b) else ba
  | none => ba.setIfInBounds v (some b)

/-- Every recorded bound holds in every satisfying assignment. -/
def BoundSound (H : Fp p → Fp p → Fp p) (prog : Array FastIRInst)
    (ba : Array (Option Nat)) : Prop :=
  ∀ env, SatIRFull H env prog → ∀ v b, ba.getD v none = some b → (env v).val < 2 ^ b

theorem boundSound_setIfInBounds {H : Fp p → Fp p → Fp p} {prog : Array FastIRInst}
    {ba : Array (Option Nat)} (h : BoundSound H prog ba) {var bw : Nat}
    (hv : ∀ env, SatIRFull H env prog → (env var).val < 2 ^ bw) :
    BoundSound H prog (ba.setIfInBounds var (some bw)) := by
  intro env hs v b hb
  rw [getD_setIfInBounds] at hb
  split at hb
  · rename_i hc
    simp only [Option.some.injEq] at hb
    rw [← hc.1, ← hb]
    exact hv env hs
  · exact h env hs v b hb

theorem boundSound_setBound {H : Fp p → Fp p → Fp p} {prog : Array FastIRInst}
    {ba : Array (Option Nat)} (h : BoundSound H prog ba) {var bw : Nat}
    (hv : ∀ env, SatIRFull H env prog → (env var).val < 2 ^ bw) :
    BoundSound H prog (setBound ba var bw) := by
  unfold setBound
  split
  · split
    · exact boundSound_setIfInBounds h hv
    · exact h
  · exact boundSound_setIfInBounds h hv

/-- Verify one node of a weighted sum. `res` holds `(nodeVar, mask)` for the nodes
verified so far; `mask` is the set of covered exponents (disjoint unions, so it is also
the largest value the node can take). -/
def wsumStep (p : Nat) (prog : Array FastIRInst) (bm : Array Bool) (bw : Nat)
    (res : Array (Nat × Nat)) : WSumStep → Option (Array (Nat × Nat))
  | .zero nv ci =>
    match prog[ci]? with
    | some (.const r c) => if r == nv && c % p == 0 then some (res.push (nv, 0)) else none
    | _ => none
  | .bit0 nv => if bm.getD nv false then some (res.push (nv, 1)) else none
  | .term nv mi ci bv exp =>
    match prog[mi]?, prog[ci]? with
    | some (.mul r a b), some (.const cv c) =>
      if r == nv && exp < bw && c % p == 2 ^ exp % p && bm.getD bv false &&
          ((a == bv && b == cv) || (a == cv && b == bv)) then
        some (res.push (nv, 1 <<< exp))
      else none
    | _, _ => none
  | .add nv ai l r =>
    match prog[ai]?, res[l]?, res[r]? with
    | some (.add r' a b), some (lv, lm), some (rv, rm) =>
      -- the masks are disjoint, so `lm + rm = lm ||| rm`
      if r' == nv && a == lv && b == rv && lm &&& rm == 0 then some (res.push (nv, lm + rm))
      else none
    | _, _, _ => none

/-- Every verified node is a natural number bounded by its mask. -/
def WSumSound (H : Fp p → Fp p → Fp p) (prog : Array FastIRInst)
    (res : Array (Nat × Nat)) : Prop :=
  ∀ env, SatIRFull H env prog → ∀ (j : Nat) (x : Nat × Nat), res[j]? = some x →
    ∃ n, n ≤ x.2 ∧ env x.1 = Fp.ofNat p n

theorem wsumSound_push {H : Fp p → Fp p → Fp p} {prog : Array FastIRInst}
    {res : Array (Nat × Nat)} (h : WSumSound H prog res) {nv mask : Nat}
    (hv : ∀ env, SatIRFull H env prog → ∃ n, n ≤ mask ∧ env nv = Fp.ofNat p n) :
    WSumSound H prog (res.push (nv, mask)) := by
  intro env hs j x hx
  rw [Array.getElem?_push] at hx
  split at hx
  · simp only [Option.some.injEq] at hx
    subst hx
    exact hv env hs
  · exact h env hs j x hx

theorem wsumStep_sound (H : Fp p → Fp p → Fp p) (prog : Array FastIRInst) (bm : Array Bool)
    (hbm : BoolSound H prog bm) (bw : Nat) (res : Array (Nat × Nat)) (w : WSumStep)
    (res' : Array (Nat × Nat)) (h : WSumSound H prog res)
    (hstep : wsumStep p prog bm bw res w = some res') : WSumSound H prog res' := by
  cases w with
  | zero nv ci =>
    simp only [wsumStep] at hstep
    split at hstep
    · rename_i r c hc
      split at hstep
      · rename_i hok
        simp only [Bool.and_eq_true, beq_iff_eq] at hok
        simp only [Option.some.injEq] at hstep
        subst hstep
        refine wsumSound_push h (fun env hs => ⟨0, Nat.le_refl _, ?_⟩)
        rw [← hok.1, show env r = _ from sat_of_getElem? hs hc]
        exact ofNat_eq_of_mod_eq (by rw [hok.2, Nat.zero_mod])
      · cases hstep
    · cases hstep
  | bit0 nv =>
    simp only [wsumStep] at hstep
    split at hstep
    · rename_i hok
      simp only [Option.some.injEq] at hstep
      subst hstep
      refine wsumSound_push h (fun env hs => ?_)
      rcases hbm env hs nv hok with h0 | h1
      · exact ⟨0, by omega, h0.trans Fp.ofNat_zero.symm⟩
      · exact ⟨1, by omega, h1.trans Fp.ofNat_one.symm⟩
    · cases hstep
  | term nv mi ci bv exp =>
    simp only [wsumStep] at hstep
    split at hstep
    · rename_i r a b cv c hm hc
      split at hstep
      · rename_i hok
        simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq] at hok
        obtain ⟨⟨⟨⟨rfl, _⟩, hcp⟩, hb⟩, hab⟩ := hok
        simp only [Option.some.injEq] at hstep
        subst hstep
        refine wsumSound_push h (fun env hs => ?_)
        have e1 : env r = env a * env b := sat_of_getElem? hs hm
        have e2 : env cv = Fp.ofNat p (2 ^ exp) :=
          (sat_of_getElem? hs hc : env cv = _).trans (ofNat_eq_of_mod_eq hcp)
        have e3 : env r = env bv * Fp.ofNat p (2 ^ exp) := by
          rcases hab with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
          · rw [e1, e2]
          · rw [e1, e2, PrimeField.mul_comm]
        rw [Nat.one_shiftLeft]
        rcases hbm env hs bv hb with h0 | h1
        · exact ⟨0, Nat.zero_le _, by rw [e3, h0, PrimeField.zero_mul, Fp.ofNat_zero]⟩
        · exact ⟨2 ^ exp, Nat.le_refl _, by rw [e3, h1, PrimeField.one_mul]⟩
      · cases hstep
    · cases hstep
  | add nv ai l r =>
    simp only [wsumStep] at hstep
    split at hstep
    · rename_i r' a b lv lm rv rm ha hl hr
      split at hstep
      · rename_i hok
        simp only [Bool.and_eq_true, beq_iff_eq] at hok
        obtain ⟨⟨⟨rfl, rfl⟩, rfl⟩, _⟩ := hok
        simp only [Option.some.injEq] at hstep
        subst hstep
        refine wsumSound_push h (fun env hs => ?_)
        obtain ⟨n1, hn1, e1⟩ := h env hs l _ hl
        obtain ⟨n2, hn2, e2⟩ := h env hs r _ hr
        refine ⟨n1 + n2, Nat.add_le_add hn1 hn2, ?_⟩
        rw [show env r' = env a + env b from sat_of_getElem? hs ha, Fp.ofNat_add]
        exact congr (congrArg _ e1) e2
      · cases hstep
    · cases hstep

/-- Verify a weighted sum `var = Σ bᵢ · 2^eᵢ` whose exponents cover `0 .. bw - 1`. -/
def wsumOk (p : Nat) (prog : Array FastIRInst) (bm : Array Bool)
    (var bw assertIdx sumRoot : Nat) (steps : Array WSumStep) : Bool :=
  0 < bw && bw ≤ maxCmpBits p &&
  match steps.foldlM (wsumStep p prog bm bw) #[] with
  | some res =>
    (match res[res.size - 1]? with
      | some (nv, mask) => nv == sumRoot && mask == (1 <<< bw) - 1
      | none => false) &&
    (match prog[assertIdx]? with
      | some (.assertEq _ x y) => (x == sumRoot && y == var) || (x == var && y == sumRoot)
      | _ => false)
  | none => false

theorem wsumOk_sound (H : Fp p → Fp p → Fp p) {prog : Array FastIRInst} {bm : Array Bool}
    (hbm : BoolSound H prog bm) {var bw assertIdx sumRoot : Nat} {steps : Array WSumStep}
    (hok : wsumOk p prog bm var bw assertIdx sumRoot steps = true) {env : Nat → Fp p}
    (hs : SatIRFull H env prog) : (env var).val < 2 ^ bw := by
  unfold wsumOk at hok
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
  obtain ⟨_, hok⟩ := hok
  split at hok
  · rename_i res hres
    rw [← Array.foldlM_toList] at hres
    have hsound : WSumSound H prog res :=
      foldlM_option_inv (wsumStep p prog bm bw) (WSumSound H prog)
        (fun s a s' hs' hf => wsumStep_sound H prog bm hbm bw s a s' hs' hf)
        steps.toList #[] res (fun _ _ j x hx => by simp at hx) hres
    simp only [Bool.and_eq_true] at hok
    obtain ⟨hlast, hassert⟩ := hok
    split at hlast
    · rename_i nv mask hnv
      simp only [Bool.and_eq_true, beq_iff_eq] at hlast
      obtain ⟨rfl, rfl⟩ := hlast
      obtain ⟨n, hn, en⟩ := hsound env hs _ _ hnv
      split at hassert
      · rename_i r x y hxy
        simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hassert
        have e : env x = env y := (sat_of_getElem? hs hxy).1
        have ev : env var = Fp.ofNat p n := by
          rcases hassert with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
          · exact e.symm.trans en
          · exact e.trans en
        rw [ev, Fp.val_ofNat]
        rw [Nat.one_shiftLeft] at hn
        have hpos : 0 < 2 ^ bw := Nat.pow_pos (by omega)
        have := Nat.mod_le n p
        omega
      · cases hassert
    · cases hlast
  · cases hok

/-- Verify one bound witness against `mid1` and the proven booleans. -/
def boundWitStep (p : Nat) (prog : Array FastIRInst) (bm : Array Bool)
    (ba : Array (Option Nat)) : BoundWit → Option (Array (Option Nat))
  | .fromRangeCheck var bw idx =>
    match prog[idx]? with
    | some (.rangeCheck _ a bits) =>
      if a == var && bits == bw && bw ≤ maxRangeBits p then some (setBound ba var bw) else none
    | _ => none
  | .fromDecompose var bw idx =>
    match prog[idx]? with
    | some (.decompose _ a n bits) =>
      if a == var && n == bw && bw ≤ maxRangeBits p && bits.size == bw then
        some (setBound ba var bw)
      else none
    | _ => none
  | .fromWeightedSum var bw assertIdx sumRoot steps =>
    if wsumOk p prog bm var bw assertIdx sumRoot steps then some (setBound ba var bw) else none

theorem boundWitStep_sound (H : Fp p → Fp p → Fp p) (prog : Array FastIRInst)
    (bm : Array Bool) (hbm : BoolSound H prog bm) (ba : Array (Option Nat)) (w : BoundWit)
    (ba' : Array (Option Nat)) (h : BoundSound H prog ba)
    (hstep : boundWitStep p prog bm ba w = some ba') : BoundSound H prog ba' := by
  cases w with
  | fromRangeCheck var bw idx =>
    simp only [boundWitStep] at hstep
    split at hstep
    · rename_i r a bits hinst
      split at hstep
      · rename_i hok
        simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hok
        obtain ⟨⟨rfl, rfl⟩, _⟩ := hok
        simp only [Option.some.injEq] at hstep
        subst hstep
        exact boundSound_setBound h (fun env hs => (sat_of_getElem? hs hinst).2.1)
      · cases hstep
    · cases hstep
  | fromDecompose var bw idx =>
    simp only [boundWitStep] at hstep
    split at hstep
    · rename_i r a n bits hinst
      split at hstep
      · rename_i hok
        simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hok
        obtain ⟨⟨⟨rfl, rfl⟩, _⟩, _⟩ := hok
        simp only [Option.some.injEq] at hstep
        subst hstep
        exact boundSound_setBound h (fun env hs => (sat_of_getElem? hs hinst).2.2.1)
      · cases hstep
    · cases hstep
  | fromWeightedSum var bw assertIdx sumRoot steps =>
    simp only [boundWitStep] at hstep
    split at hstep
    · rename_i hok
      simp only [Option.some.injEq] at hstep
      subst hstep
      exact boundSound_setBound h (fun env hs => wsumOk_sound H hbm hok hs)
    · cases hstep

/-! ### Comparison rewrites -/

/-- `IsLt` / `IsLe` over operands with proven bounds `≤ bw` become bounded. -/
def rwInst (p : Nat) (ba : Array (Option Nat)) (bw : Nat) : FastIRInst → Option FastIRInst
  | .isLt r a b =>
    match ba.getD a none, ba.getD b none with
    | some x, some y =>
      if max x y ≤ bw && bw ≤ maxCmpBits p then some (.isLtBounded r a b bw) else none
    | _, _ => none
  | .isLe r a b =>
    match ba.getD a none, ba.getD b none with
    | some x, some y =>
      if max x y ≤ bw && bw ≤ maxCmpBits p then some (.isLeBounded r a b bw) else none
    | _, _ => none
  | _ => none

omit [FactPrime p] in
theorem lt_two_pow_of_le {n a b : Nat} (h : n < 2 ^ a) (hab : a ≤ b) : n < 2 ^ b :=
  Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by omega) hab)

theorem rwInst_spec (H : Fp p → Fp p → Fp p) {ba : Array (Option Nat)} {bw : Nat}
    {inst inst' : FastIRInst} (h : rwInst p ba bw inst = some inst') (env : Nat → Fp p) :
    ((∀ v b, ba.getD v none = some b → (env v).val < 2 ^ b) →
      SatInstFull H env inst → SatInstFull H env inst') ∧
    (SatInstFull H env inst' → SatInstFull H env inst) ∧
    inst'.pubInput? = inst.pubInput? := by
  cases inst with
  | isLt r a b =>
    simp only [rwInst] at h
    split at h
    · rename_i x y hx hy
      split at h
      · rename_i hok
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
        simp only [Option.some.injEq] at h
        subst h
        refine ⟨fun hb hs => ⟨hok.2, lt_two_pow_of_le (hb a x hx) (by omega),
          lt_two_pow_of_le (hb b y hy) (by omega), hs.2.2⟩,
          fun hs => ⟨lt_two_pow_of_le hs.2.1 hs.1, lt_two_pow_of_le hs.2.2.1 hs.1, hs.2.2.2⟩,
          rfl⟩
      · cases h
    · cases h
  | isLe r a b =>
    simp only [rwInst] at h
    split at h
    · rename_i x y hx hy
      split at h
      · rename_i hok
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
        simp only [Option.some.injEq] at h
        subst h
        refine ⟨fun hb hs => ⟨hok.2, lt_two_pow_of_le (hb a x hx) (by omega),
          lt_two_pow_of_le (hb b y hy) (by omega), hs.2.2⟩,
          fun hs => ⟨lt_two_pow_of_le hs.2.1 hs.1, lt_two_pow_of_le hs.2.2.1 hs.1, hs.2.2.2⟩,
          rfl⟩
      · cases h
    · cases h
  | _ => simp [rwInst] at h

/-- One step of the rewrite walk: `(index, next rewrite, output)`. -/
def rwStep (p : Nat) (ba : Array (Option Nat)) (rws : Array BoundRewrite) :
    Nat × Nat × Array FastIRInst → FastIRInst → Option (Nat × Nat × Array FastIRInst)
  | (i, k, out), inst =>
    match rws[k]? with
    | some rw =>
      if rw.mid1Idx == i then
        match rwInst p ba rw.bw inst with
        | some inst' => some (i + 1, k + 1, out.push inst')
        | none => none
      else some (i + 1, k, out.push inst)
    | none => some (i + 1, k, out.push inst)

theorem rwGo_spec (H : Fp p → Fp p → Fp p) (ba : Array (Option Nat))
    (rws : Array BoundRewrite) :
    ∀ (rest done : List FastIRInst) (st st' : Nat × Nat × Array FastIRInst),
      rest.foldlM (rwStep p ba rws) st = some st' →
      (∀ env, (∀ v b, ba.getD v none = some b → (env v).val < 2 ^ b) →
        SatL H env done → SatL H env st.2.2.toList) →
      (∀ env, SatL H env st.2.2.toList → SatL H env done) →
      st.2.2.toList.filterMap FastIRInst.pubInput? = done.filterMap FastIRInst.pubInput? →
      (∀ env, (∀ v b, ba.getD v none = some b → (env v).val < 2 ^ b) →
        SatL H env (done ++ rest) → SatL H env st'.2.2.toList) ∧
      (∀ env, SatL H env st'.2.2.toList → SatL H env (done ++ rest)) ∧
      st'.2.2.toList.filterMap FastIRInst.pubInput?
        = (done ++ rest).filterMap FastIRInst.pubInput? := by
  intro rest
  induction rest with
  | nil =>
    intro done st st' hgo h1 h2 h3
    simp only [List.foldlM_nil, pure, Option.some.injEq] at hgo
    subst hgo
    rw [List.append_nil]
    exact ⟨h1, h2, h3⟩
  | cons x rest ih =>
    intro done st st' hgo h1 h2 h3
    rw [List.foldlM_cons] at hgo
    cases hstep : rwStep p ba rws st x with
    | none => rw [hstep] at hgo; cases hgo
    | some st1 =>
      rw [hstep] at hgo
      obtain ⟨i, k, out⟩ := st
      -- the instruction pushed for `x`
      have hx : ∃ x', st1.2.2 = out.push x' ∧
          ∀ env, ((∀ v b, ba.getD v none = some b → (env v).val < 2 ^ b) →
            SatInstFull H env x → SatInstFull H env x') ∧
          (SatInstFull H env x' → SatInstFull H env x) ∧ x'.pubInput? = x.pubInput? := by
        simp only [rwStep] at hstep
        split at hstep
        · rename_i rw hrw
          split at hstep
          · split at hstep
            · rename_i x' hx'
              simp only [Option.some.injEq] at hstep
              subst hstep
              exact ⟨x', rfl, fun env => rwInst_spec H hx' env⟩
            · cases hstep
          · simp only [Option.some.injEq] at hstep
            subst hstep
            exact ⟨x, rfl, fun env => ⟨fun _ h => h, fun h => h, rfl⟩⟩
        · simp only [Option.some.injEq] at hstep
          subst hstep
          exact ⟨x, rfl, fun env => ⟨fun _ h => h, fun h => h, rfl⟩⟩
      obtain ⟨x', hout, hx'⟩ := hx
      have := ih (done ++ [x]) st1 st' hgo
        (fun env hb hd => by
          rw [satL_append, satL_singleton] at hd
          rw [hout, Array.toList_push, satL_append, satL_singleton]
          exact ⟨h1 env hb hd.1, (hx' env).1 hb hd.2⟩)
        (fun env ho => by
          rw [hout, Array.toList_push, satL_append, satL_singleton] at ho
          rw [satL_append, satL_singleton]
          exact ⟨h2 env ho.1, (hx' env).2.1 ho.2⟩)
        (by
          rw [hout, Array.toList_push, List.filterMap_append, List.filterMap_append, h3]
          simp only [List.filterMap_cons, (hx' (fun _ => 0)).2.2])
      simp only [List.append_assoc, List.singleton_append] at this
      exact this

/-- Stage 2: verify the boolean and bound witnesses against `mid1`, then apply the
comparison rewrites. Returns the rewritten program `mid2`. All rewrites must be consumed,
which forces them to be sorted by strictly increasing `mid1Idx`. -/
def fastIrCheckBounds (p : Nat) (maxVar : Nat) (mid1 : Array FastIRInst)
    (boolWits : Array BoolWit) (boundWits : Array BoundWit) (rewrites : Array BoundRewrite) :
    Option (Array FastIRInst) :=
  match boolWits.foldlM (boolWitStep p mid1) (Array.replicate (maxVar + 1) false) with
  | none => none
  | some bm =>
    match boundWits.foldlM (boundWitStep p mid1 bm) (Array.replicate (maxVar + 1) none) with
    | none => none
    | some ba =>
      match mid1.foldlM (rwStep p ba rewrites) (0, 0, Array.emptyWithCapacity mid1.size) with
      | some (_, k, out) => if k == rewrites.size then some out else none
      | none => none

/-- **Stage 2 soundness and completeness.** Certified bound inference preserves the
solution set exactly, and the ordered public inputs. -/
theorem fastIrCheckBounds_iff {maxVar : Nat} {mid1 mid2 : Array FastIRInst}
    {boolWits : Array BoolWit} {boundWits : Array BoundWit} {rewrites : Array BoundRewrite}
    (h : fastIrCheckBounds p maxVar mid1 boolWits boundWits rewrites = some mid2) :
    (∀ (H : Fp p → Fp p → Fp p) (env : Nat → Fp p),
      SatIRFull H env mid1 ↔ SatIRFull H env mid2) ∧
    publicInputs mid1 = publicInputs mid2 := by
  unfold fastIrCheckBounds at h
  split at h
  · cases h
  · rename_i bm hbm
    split at h
    · cases h
    · rename_i ba hba
      split at h
      · rename_i i k out hgo
        split at h
        · simp only [Option.some.injEq] at h
          subst h
          rw [← Array.foldlM_toList] at hbm hba hgo
          have hbool : ∀ H : Fp p → Fp p → Fp p, BoolSound H mid1 bm := fun H =>
            foldlM_option_inv (boolWitStep p mid1) (BoolSound H mid1)
              (fun s a s' hs hf => boolWitStep_sound H mid1 s a s' hs hf) _ _ _
              (fun env _ v hv => by rw [getD_replicate] at hv; cases hv) hbm
          have hbound : ∀ H : Fp p → Fp p → Fp p, BoundSound H mid1 ba := fun H =>
            foldlM_option_inv (boundWitStep p mid1 bm) (BoundSound H mid1)
              (fun s a s' hs hf => boundWitStep_sound H mid1 bm (hbool H) s a s' hs hf) _ _ _
              (fun env _ v b hv => by rw [getD_replicate] at hv; cases hv) hba
          have hrw := fun H : Fp p → Fp p → Fp p =>
            rwGo_spec H ba rewrites mid1.toList [] _ _ hgo (fun env _ _ => by simp [SatL])
              (fun env _ => by simp [SatL]) (by simp)
          constructor
          · intro H env
            rw [satIRFull_iff_satL, satIRFull_iff_satL]
            constructor
            · intro hs
              have hb := hbound H env ((satIRFull_iff_satL H env mid1).mpr hs)
              simpa using (hrw H).1 env hb (by simpa using hs)
            · intro hs
              simpa using (hrw H).2.1 env hs
          · exact publicInputs_eq_of_toList (by simpa using (hrw (fun x _ => x)).2.2.symm)
        · cases h
      · cases h

/-! ## Program-wide dense analyses shared by CSE and DCE -/

/-- Dense set of the variables declared as public inputs. -/
def pubMask (maxVar : Nat) (prog : Array FastIRInst) : Array Bool :=
  prog.foldl
    (fun m i =>
      match i.pubInput? with
      | some (r, _) => m.setIfInBounds r true
      | none => m)
    (Array.replicate (maxVar + 1) false)

omit [FactPrime p] in
theorem pubFold_spec :
    ∀ (l : List FastIRInst) (m : Array Bool),
      let m' := l.foldl
        (fun m i =>
          match i.pubInput? with
          | some (r, _) => m.setIfInBounds r true
          | none => m) m
      m'.size = m.size ∧ (∀ v, m.getD v false = true → m'.getD v false = true) ∧
        (∀ x ∈ l, ∀ r name, x.pubInput? = some (r, name) → r < m.size →
          m'.getD r false = true)
  | [], m => ⟨rfl, fun _ h => h, fun _ hx => by cases hx⟩
  | y :: l, m => by
    have ih := pubFold_spec l
      (match y.pubInput? with
        | some (r, _) => m.setIfInBounds r true
        | none => m)
    have hsz : (match y.pubInput? with
        | some (r, _) => m.setIfInBounds r true
        | none => m).size = m.size := by
      split <;> simp
    have hmono : ∀ v, m.getD v false = true → (match y.pubInput? with
        | some (r, _) => m.setIfInBounds r true
        | none => m).getD v false = true := by
      intro v hv
      split
      · exact getD_set_true_mono hv
      · exact hv
    refine ⟨ih.1.trans hsz, fun v hv => ih.2.1 v (hmono v hv), ?_⟩
    intro x hx r name hr hlt
    rcases List.mem_cons.mp hx with rfl | hx
    · refine ih.2.1 r ?_
      rw [hr]
      exact getD_set_true_self hlt
    · exact ih.2.2 x hx r name hr (by rw [hsz]; exact hlt)

omit [FactPrime p] in
/-- Every public input within range is in the mask. -/
theorem pubMask_spec {maxVar : Nat} {prog : Array FastIRInst} {x : FastIRInst}
    (hx : x ∈ prog.toList) {r : Nat} {name : String} (hr : x.pubInput? = some (r, name))
    (hle : r ≤ maxVar) : (pubMask maxVar prog).getD r false = true := by
  unfold pubMask
  rw [← Array.foldl_toList]
  exact (pubFold_spec prog.toList _).2.2 x hx r name hr (by simp; omega)

/-- Saturating increment of a definition counter (capped at 2). -/
def bumpCount (c : Array Nat) (v : Nat) : Array Nat :=
  c.setIfInBounds v (min 2 (c.getD v 0 + 1))

/-- How many times each variable is defined, capped at 2. -/
def defCounts (maxVar : Nat) (prog : Array FastIRInst) : Array Nat :=
  prog.foldl (fun c i => i.definedVars.foldl bumpCount c) (Array.replicate (maxVar + 1) 0)

omit [FactPrime p] in
theorem bumpFold_spec :
    ∀ (ds : List Nat) (c : Array Nat),
      (ds.foldl bumpCount c).size = c.size ∧
        ∀ v, v < c.size →
          min 2 ((ds.foldl bumpCount c).getD v 0) = min 2 (c.getD v 0 + ds.count v)
  | [], c => ⟨rfl, fun v _ => by simp⟩
  | d :: ds, c => by
    have ih := bumpFold_spec ds (bumpCount c d)
    have hsz : (bumpCount c d).size = c.size := by simp [bumpCount]
    refine ⟨ih.1.trans hsz, fun v hv => ?_⟩
    have h1 := ih.2 v (by rw [hsz]; exact hv)
    rw [List.foldl_cons, h1, List.count_cons]
    unfold bumpCount
    rw [getD_setIfInBounds]
    by_cases hdv : d = v
    · subst hdv
      simp only [hv, and_self, ↓reduceIte, beq_self_eq_true]
      omega
    · have : (d == v) = false := by simpa using hdv
      simp only [hdv, false_and, ↓reduceIte, this, Bool.false_eq_true, Nat.add_zero]

omit [FactPrime p] in
theorem defFold_spec :
    ∀ (l : List FastIRInst) (c : Array Nat),
      (l.foldl (fun c i => i.definedVars.foldl bumpCount c) c).size = c.size ∧
        ∀ v, v < c.size →
          min 2 ((l.foldl (fun c i => i.definedVars.foldl bumpCount c) c).getD v 0)
            = min 2 (c.getD v 0 + (l.flatMap FastIRInst.definedVars).count v)
  | [], c => ⟨rfl, fun v _ => by simp⟩
  | x :: l, c => by
    have ih := defFold_spec l (x.definedVars.foldl bumpCount c)
    have hb := bumpFold_spec x.definedVars c
    refine ⟨ih.1.trans hb.1, fun v hv => ?_⟩
    have h1 := ih.2 v (by rw [hb.1]; exact hv)
    have h2 := hb.2 v hv
    rw [List.foldl_cons, h1, List.flatMap_cons, List.count_append]
    omega

omit [FactPrime p] in
/-- Two distinct positions defining `v` make it count at least twice. -/
theorem two_le_count_flatMap {α : Type} (f : α → List Nat) (v : Nat) :
    ∀ (l : List α) (j₁ j₂ : Nat) (h₁ : j₁ < l.length) (h₂ : j₂ < l.length), j₁ < j₂ →
      v ∈ f l[j₁] → v ∈ f l[j₂] → 2 ≤ (l.flatMap f).count v
  | [], _, _, h₁, _, _, _, _ => by cases h₁
  | x :: t, j₁, j₂, h₁, h₂, hlt, hm₁, hm₂ => by
    rw [List.flatMap_cons, List.count_append]
    cases j₂ with
    | zero => omega
    | succ j₂ =>
      simp only [List.getElem_cons_succ] at hm₂
      cases j₁ with
      | zero =>
        simp only [List.getElem_cons_zero] at hm₁
        have c1 : 0 < (f x).count v := List.count_pos_iff.mpr hm₁
        have c2 : 0 < (t.flatMap f).count v :=
          List.count_pos_iff.mpr (List.mem_flatMap.mpr ⟨_, List.getElem_mem _, hm₂⟩)
        omega
      | succ j₁ =>
        simp only [List.getElem_cons_succ] at hm₁
        have := two_le_count_flatMap f v t j₁ j₂ (by simpa using h₁) (by simpa using h₂)
          (by omega) hm₁ hm₂
        omega

omit [FactPrime p] in
/-- A variable with definition count `1` is defined by a single instruction. -/
theorem defCounts_unique {maxVar : Nat} {prog : Array FastIRInst} {v : Nat}
    (h : (defCounts maxVar prog).getD v 0 = 1) {j₁ j₂ : Nat} (h₁ : j₁ < prog.size)
    (h₂ : j₂ < prog.size) (hm₁ : v ∈ prog[j₁].definedVars) (hm₂ : v ∈ prog[j₂].definedVars) :
    j₁ = j₂ := by
  unfold defCounts at h
  rw [← Array.foldl_toList] at h
  have hspec := defFold_spec prog.toList (Array.replicate (maxVar + 1) 0)
  have hv : v < (Array.replicate (maxVar + 1) 0).size := by
    rw [← hspec.1]
    rw [Array.getD_eq_getD_getElem?] at h
    by_cases hlt : v < (prog.toList.foldl (fun c i => i.definedVars.foldl bumpCount c)
        (Array.replicate (maxVar + 1) 0)).size
    · exact hlt
    · rw [Array.getElem?_eq_none (by omega)] at h; simp at h
  have hc := hspec.2 v hv
  rw [h, getD_replicate] at hc
  have hcount : (prog.toList.flatMap FastIRInst.definedVars).count v = 1 := by omega
  have hl₁ : j₁ < prog.toList.length := by simpa using h₁
  have hl₂ : j₂ < prog.toList.length := by simpa using h₂
  rcases Nat.lt_trichotomy j₁ j₂ with hlt | heq | hgt
  · have := two_le_count_flatMap FastIRInst.definedVars v prog.toList j₁ j₂ hl₁ hl₂ hlt
      (by simpa using hm₁) (by simpa using hm₂)
    omega
  · exact heq
  · have := two_le_count_flatMap FastIRInst.definedVars v prog.toList j₂ j₁ hl₂ hl₁ hgt
      (by simpa using hm₂) (by simpa using hm₁)
    omega

/-! ## Stage 3 — common sub-expression elimination (`ir/src/passes/cse.rs`) -/

/-- One certified duplicate: instruction `dupIdx` (defining `dupVar`) computes the same
key as instruction `canonIdx` (defining `canonVar`). -/
structure CseEntry where
  dupIdx : Nat
  dupVar : Nat
  canonVar : Nat
  canonIdx : Nat
  deriving DecidableEq, Repr, Inhabited

/-- The replacement map as a function (identity outside the map). -/
def applyRep (rep : Array (Option Nat)) (v : Nat) : Nat := (rep.getD v none).getD v

omit [FactPrime p] in
theorem applyRep_of_some {rep : Array (Option Nat)} {v c : Nat}
    (h : rep.getD v none = some c) : applyRep rep v = c := by
  simp [applyRep, h]

omit [FactPrime p] in
theorem applyRep_of_none {rep : Array (Option Nat)} {v : Nat}
    (h : rep.getD v none = none) : applyRep rep v = v := by
  simp [applyRep, h]

omit [FactPrime p] in
theorem applyRep_cases (rep : Array (Option Nat)) (u : Nat) :
    applyRep rep u = u ∨ rep.getD u none = some (applyRep rep u) := by
  cases h : rep.getD u none with
  | none => exact Or.inl (applyRep_of_none h)
  | some c => exact Or.inr (by rw [applyRep_of_some h])

/-- The two instructions have the same `CseKey` once canonicalized through `rep`. -/
def cseKeysMatch (rep : Array (Option Nat)) (di ci : FastIRInst) : Bool :=
  match di.cseKey? (applyRep rep), ci.cseKey? (applyRep rep) with
  | some k₁, some k₂ => k₁ == k₂
  | _, _ => false

omit [FactPrime p] in
theorem cseKeysMatch_spec {rep : Array (Option Nat)} {di ci : FastIRInst}
    (h : cseKeysMatch rep di ci = true) :
    ∃ k, di.cseKey? (applyRep rep) = some k ∧ ci.cseKey? (applyRep rep) = some k := by
  unfold cseKeysMatch at h
  split at h
  · rename_i k₁ k₂ hk₁ hk₂
    have := beq_iff_eq.mp h
    subst this
    exact ⟨k₁, hk₁, hk₂⟩
  · cases h

/-- Verify one duplicate against `mid2` and extend the replacement map. -/
def cseStep (maxVar : Nat) (prog : Array FastIRInst) (isPub : Array Bool)
    (defCount : Array Nat) (rep : Array (Option Nat)) (e : CseEntry) :
    Option (Array (Option Nat)) :=
  match prog[e.dupIdx]?, prog[e.canonIdx]? with
  | some di, some ci =>
    if e.dupVar ≤ maxVar && e.canonVar ≤ maxVar && e.dupVar != e.canonVar &&
        !isPub.getD e.dupVar false && defCount.getD e.dupVar 0 == 1 &&
        (rep.getD e.dupVar none).isNone && (rep.getD e.canonVar none).isNone &&
        di.resultVar == e.dupVar && ci.resultVar == e.canonVar &&
        cseKeysMatch rep di ci then
      some (rep.setIfInBounds e.dupVar (some e.canonVar))
    else none
  | _, _ => none

/-- What the replacement map certifies. `fwd`: replaced variables equal their replacement
in every satisfying assignment of `mid2`. `bwd`: every binding comes from a verified
duplicate whose key matches the canonical instruction's under a renaming `ρ'` that the
map extends. -/
structure CseInv (h2 : 2 < p) (maxVar : Nat) (prog : Array FastIRInst)
    (rep : Array (Option Nat)) : Prop where
  fwd : ∀ (H : Fp p → Fp p → Fp p) (env : Nat → Fp p), SatIRFull H env prog →
    ∀ v, env (applyRep rep v) = env v
  bwd : ∀ v c, rep.getD v none = some c →
    v ≤ maxVar ∧ (pubMask maxVar prog).getD v false = false ∧
      (defCounts maxVar prog).getD v 0 = 1 ∧
      ∃ (idxd idxc : Nat) (di ci : FastIRInst) (k : CseKey) (ρ' : Nat → Nat),
        prog[idxd]? = some di ∧ prog[idxc]? = some ci ∧ di.resultVar = v ∧
          ci.resultVar = c ∧ di.cseKey? ρ' = some k ∧ ci.cseKey? ρ' = some k ∧
          ∀ u, ρ' u = u ∨ rep.getD u none = some (ρ' u)

omit [FactPrime p] in
theorem getD_set_some_mono {rep : Array (Option Nat)} {d c u x : Nat}
    (hd : rep.getD d none = none) (hu : rep.getD u none = some x) :
    (rep.setIfInBounds d (some c)).getD u none = some x := by
  rw [getD_setIfInBounds]
  split
  · rename_i hc
    rw [hc.1, hu] at hd
    cases hd
  · exact hu

theorem cseStep_inv (h2 : 2 < p) (maxVar : Nat) (prog : Array FastIRInst)
    (rep : Array (Option Nat)) (e : CseEntry) (rep' : Array (Option Nat))
    (hinv : CseInv (p := p) h2 maxVar prog rep)
    (hstep : cseStep maxVar prog (pubMask maxVar prog) (defCounts maxVar prog) rep e
      = some rep') : CseInv (p := p) h2 maxVar prog rep' := by
  unfold cseStep at hstep
  split at hstep
  · rename_i di ci hdi hci
    split at hstep
    · rename_i hok
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, bne_iff_ne, ne_eq,
        Bool.not_eq_true', Option.isNone_iff_eq_none] at hok
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨hdle, _⟩, _⟩, hpub⟩, hcnt⟩, hdnone⟩, _⟩, hdres⟩, hcres⟩, hkey⟩ := hok
      simp only [Option.some.injEq] at hstep
      subst hstep
      -- the common key
      obtain ⟨k, hk₁, hk₂⟩ := cseKeysMatch_spec hkey
      constructor
      · intro H env hs v
        have hρ : ∀ u, env (applyRep rep u) = env u := hinv.fwd H env hs
        have hfun : (fun u => env (applyRep rep u)) = env := funext hρ
        have s₁ : SatInst2 H env env (k.toInst e.dupVar) := by
          rw [← hdres, FastIRInst.toInst_of_cseKey? hk₁, satInst2_rewriteOperands, hfun]
          exact (satInstFull_iff H env di).mp (sat_of_getElem? hs hdi)
        have s₂ : SatInst2 H env env (k.toInst e.canonVar) := by
          rw [← hcres, FastIRInst.toInst_of_cseKey? hk₂, satInst2_rewriteOperands, hfun]
          exact (satInstFull_iff H env ci).mp (sat_of_getElem? hs hci)
        have heq : env e.dupVar = env e.canonVar := cseKey_deterministic H h2 k s₁ s₂
        unfold applyRep
        rw [getD_setIfInBounds]
        split
        · rename_i hc
          rw [← hc.1]
          exact heq.symm
        · exact hρ v
      · intro v c hv
        rw [getD_setIfInBounds] at hv
        split at hv
        · rename_i hc
          simp only [Option.some.injEq] at hv
          obtain ⟨rfl, _⟩ := hc
          subst hv
          refine ⟨hdle, hpub, hcnt, e.dupIdx, e.canonIdx, di, ci, k, applyRep rep, hdi, hci,
            hdres, hcres, hk₁, hk₂, fun u => ?_⟩
          rcases applyRep_cases rep u with h | h
          · exact Or.inl h
          · exact Or.inr (getD_set_some_mono hdnone h)
        · obtain ⟨h1, h2', h3, idxd, idxc, di', ci', k', ρ', a1, a2, a3, a4, a5, a6, a7⟩ :=
            hinv.bwd v c hv
          refine ⟨h1, h2', h3, idxd, idxc, di', ci', k', ρ', a1, a2, a3, a4, a5, a6,
            fun u => ?_⟩
          rcases a7 u with h | h
          · exact Or.inl h
          · exact Or.inr (getD_set_some_mono hdnone h)
    · cases hstep
  · cases hstep

/-- The instruction kept for `inst` after CSE: operands rewritten, proven-redundant
constraint-bearing duplicates dropped (`cse.rs:126-128`). -/
def cseKeep (rep : Array (Option Nat)) (inst : FastIRInst) : Option FastIRInst :=
  if !inst.isDceEliminable && (rep.getD inst.resultVar none).isSome then none
  else some (inst.rewriteOperands (applyRep rep))

/-- No replacement target is itself replaced (one-hop acyclicity). The targets are exactly
the `canonVar`s of the verified entries. -/
def repIdempotent (rep : Array (Option Nat)) : Bool :=
  rep.all fun o =>
    match o with
    | some c => (rep.getD c none).isNone
    | none => true

omit [FactPrime p] in
theorem repIdempotent_spec {rep : Array (Option Nat)} (h : repIdempotent rep = true)
    {v c : Nat} (hv : rep.getD v none = some c) : rep.getD c none = none := by
  have hlt := lt_size_of_getD_some hv
  rw [Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem hlt] at hv
  have := Array.all_eq_true.mp h v hlt
  simp only [Option.getD_some] at hv
  rw [hv] at this
  simpa using this

/-- Stage 3: verify every duplicate in order, check one-hop acyclicity, and rebuild the
program. Returns `mid3`. -/
def fastIrCheckCse (maxVar : Nat) (mid2 : Array FastIRInst) (entries : Array CseEntry) :
    Option (Array FastIRInst) :=
  match entries.foldlM (cseStep maxVar mid2 (pubMask maxVar mid2) (defCounts maxVar mid2))
      (Array.replicate (maxVar + 1) none) with
  | none => none
  | some rep => if repIdempotent rep then some (mid2.filterMap (cseKeep rep)) else none

omit [FactPrime p] in
theorem filterMap_congr' {α β : Type} {f g : α → Option β} :
    ∀ {l : List α}, (∀ x ∈ l, f x = g x) → l.filterMap f = l.filterMap g
  | [], _ => rfl
  | x :: l, h => by
    rw [List.filterMap_cons, List.filterMap_cons, h x (by simp),
      filterMap_congr' (fun y hy => h y (by simp [hy]))]

omit [FactPrime p] in
theorem resultVar_mem_or_witnessCall (i : FastIRInst) :
    i.resultVar ∈ i.definedVars ∨ ∃ o ins h, i = .witnessCall o ins h := by
  cases i with
  | witnessCall o ins h => exact Or.inr ⟨o, ins, h, rfl⟩
  | _ => exact Or.inl (by simp [FastIRInst.resultVar, FastIRInst.definedVars])

/-- **Stage 3 equisatisfiability.** Certified CSE preserves satisfiability relative to
the public inputs, and the ordered public inputs. -/
theorem fastIrCheckCse_equisat (h2 : 2 < p) {maxVar : Nat} {mid2 mid3 : Array FastIRInst}
    {entries : Array CseEntry} (h : fastIrCheckCse maxVar mid2 entries = some mid3) :
    EquisatIRFull (p := p) ((publicInputs mid2).map Prod.fst) mid2 mid3 ∧
      publicInputs mid2 = publicInputs mid3 := by
  unfold fastIrCheckCse at h
  split at h
  · cases h
  · rename_i rep hrep
    split at h
    · rename_i hidem
      simp only [Option.some.injEq] at h
      subst h
      rw [← Array.foldlM_toList] at hrep
      have hinv : CseInv (p := p) h2 maxVar mid2 rep :=
        foldlM_option_inv _ (CseInv (p := p) h2 maxVar mid2)
          (fun s a s' hs hf => cseStep_inv h2 maxVar mid2 s a s' hs hf) _ _ _
          ⟨fun _ _ _ v => by rw [applyRep_of_none (getD_replicate _ _ _)],
            fun v c hv => by rw [getD_replicate] at hv; cases hv⟩ hrep
      have hmem : ∀ y, y ∈ (mid2.filterMap (cseKeep rep)).toList ↔
          ∃ x ∈ mid2.toList, cseKeep rep x = some y := by
        intro y
        rw [Array.toList_filterMap, List.mem_filterMap]
      -- a replaced variable is not a public input
      have hnotpub : ∀ {x : FastIRInst} {r : Nat} {name : String}, x ∈ mid2.toList →
          x.pubInput? = some (r, name) → rep.getD r none = none := by
        intro x r name hx hr
        cases hc : rep.getD r none with
        | none => rfl
        | some c =>
          obtain ⟨hle, hpub, _⟩ := hinv.bwd r c hc
          rw [pubMask_spec hx hr hle] at hpub
          cases hpub
      refine ⟨fun H => ⟨fun env hs => ⟨env, fun _ _ => rfl, ?_⟩, fun env hs => ?_⟩, ?_⟩
      · -- forward: the same assignment works
        have hρ := hinv.fwd H env hs
        have hfun : (fun u => env (applyRep rep u)) = env := funext hρ
        rw [satIRFull_iff_satL]
        intro y hy
        obtain ⟨x, hx, hxy⟩ := (hmem y).mp hy
        unfold cseKeep at hxy
        split at hxy
        · cases hxy
        · simp only [Option.some.injEq] at hxy
          subst hxy
          rw [satInstFull_iff, satInst2_rewriteOperands, hfun, ← satInstFull_iff]
          exact (satIRFull_iff_satL H env mid2).mp hs x hx
      · -- backward: read every variable through the replacement map
        have hs' := (satIRFull_iff_satL H env _).mp hs
        refine ⟨fun v => env (applyRep rep v), ?_, ?_⟩
        · intro v hv
          simp only [Array.toList_map, List.mem_map] at hv
          obtain ⟨⟨r, name⟩, hmemr, rfl⟩ := hv
          rw [publicInputs_toList, List.mem_filterMap] at hmemr
          obtain ⟨x, hx, hr⟩ := hmemr
          show env (applyRep rep r) = env r
          rw [applyRep_of_none (hnotpub hx hr)]
        · rw [satIRFull_iff_satL]
          intro x hx
          rw [satInstFull_iff]
          obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem hx
          have hj' : j < mid2.size := by simpa using hj
          simp only [Array.getElem_toList]
          by_cases hA : ∃ d ∈ mid2[j].definedVars, ∃ c, rep.getD d none = some c
          · -- `mid2[j]` is a verified duplicate
            obtain ⟨d, hd, c, hdc⟩ := hA
            obtain ⟨_, _, hcnt, idxd, idxc, di, ci, k, ρ', hdi, hci, hdres, hcres, hk₁, hk₂,
              hρ'⟩ := hinv.bwd d c hdc
            obtain ⟨hidxd, rfl⟩ := Array.getElem?_eq_some_iff.mp hdi
            obtain ⟨hidxc, rfl⟩ := Array.getElem?_eq_some_iff.mp hci
            have hdefs := FastIRInst.definedVars_of_cseKey? hk₁
            have hjeq : idxd = j := defCounts_unique hcnt hidxd hj'
              (by rw [hdefs, hdres]; simp) hd
            subst hjeq
            have hcnone : rep.getD c none = none := repIdempotent_spec hidem hdc
            -- the keys agree under the final map
            have hcomp : (fun u => applyRep rep (ρ' u)) = applyRep rep := by
              funext u
              rcases hρ' u with h | h
              · rw [h]
              · rw [applyRep_of_some h, applyRep_of_none (repIdempotent_spec hidem h)]
            have hK₁ : mid2[idxd].cseKey? (applyRep rep) = some (k.map (applyRep rep)) := by
              have := FastIRInst.cseKey?_comp (applyRep rep) ρ' mid2[idxd]
              rw [hcomp, hk₁] at this
              exact this
            have hK₂ : mid2[idxc].cseKey? (applyRep rep) = some (k.map (applyRep rep)) := by
              have := FastIRInst.cseKey?_comp (applyRep rep) ρ' mid2[idxc]
              rw [hcomp, hk₂] at this
              exact this
            -- the canonical instruction is kept
            have hkept : mid2[idxc].rewriteOperands (applyRep rep)
                ∈ (mid2.filterMap (cseKeep rep)).toList := by
              refine (hmem _).mpr ⟨mid2[idxc], by simp, ?_⟩
              unfold cseKeep
              rw [hcres, hcnone]
              simp
            have hsc := (satInstFull_iff H env _).mp (hs' _ hkept)
            rw [← FastIRInst.toInst_of_cseKey? hK₂, hcres] at hsc
            have : SatInst2 H (fun v => env (applyRep rep v)) env
                ((k.map (applyRep rep)).toInst d) :=
              (satInst2_toInst_result H (envD := fun v => env (applyRep rep v)) (envD' := env)
                (k.map (applyRep rep)) (r₁ := d) (r₂ := c)
                (by
                  show env (applyRep rep d) = env c
                  rw [applyRep_of_some hdc])).mpr hsc
            rw [← hdres, FastIRInst.toInst_of_cseKey? hK₁, satInst2_rewriteOperands] at this
            exact this
          · -- no defined variable of `mid2[j]` is replaced
            have hB : ∀ d ∈ mid2[j].definedVars, rep.getD d none = none := by
              intro d hd
              cases hc : rep.getD d none with
              | none => rfl
              | some c => exact absurd ⟨d, hd, c, hc⟩ hA
            rcases resultVar_mem_or_witnessCall mid2[j] with hres | ⟨o, ins, hh, hw⟩
            · have hkept : mid2[j].rewriteOperands (applyRep rep)
                  ∈ (mid2.filterMap (cseKeep rep)).toList := by
                refine (hmem _).mpr ⟨mid2[j], by simp, ?_⟩
                unfold cseKeep
                rw [hB _ hres]
                simp
              have hsc := (satInstFull_iff H env _).mp (hs' _ hkept)
              rw [satInst2_rewriteOperands] at hsc
              exact (satInst2_congr H mid2[j]
                (fun d hd => by
                  show env d = env (applyRep rep d)
                  rw [applyRep_of_none (hB d hd)])
                (fun _ _ => rfl)).mp hsc
            · rw [hw]
              trivial
      · -- public inputs
        apply publicInputs_eq_of_toList
        rw [Array.toList_filterMap, List.filterMap_filterMap]
        refine (filterMap_congr' fun x hx => ?_).symm
        unfold cseKeep
        split
        · rename_i hdrop
          simp only [Bool.and_eq_true, Bool.not_eq_true', Option.isSome_iff_exists] at hdrop
          obtain ⟨_, c, hc⟩ := hdrop
          cases hpi : x.pubInput? with
          | none => rfl
          | some rn =>
            obtain ⟨r, name⟩ := rn
            have hx' := FastIRInst.pubInput?_eq_some hpi
            have := hnotpub hx hpi
            rw [hx'] at hc
            rw [show (FastIRInst.input r true name).resultVar = r from rfl, this] at hc
            cases hc
        · simp only [Option.bind_some]
          exact FastIRInst.pubInput?_rewriteOperands _ _
    · cases h

/-! ## Stage 4 — dead code elimination (`ir/src/passes/dce.rs`) -/

/-- Dense set of the variables listed by `g` over a whole program. -/
def markAll (g : FastIRInst → List Nat) (maxVar : Nat) (prog : Array FastIRInst) :
    Array Bool :=
  prog.foldl (fun m i => (g i).foldl (fun m v => m.setIfInBounds v true) m)
    (Array.replicate (maxVar + 1) false)

omit [FactPrime p] in
theorem markList_spec :
    ∀ (vs : List Nat) (m : Array Bool),
      (vs.foldl (fun m v => m.setIfInBounds v true) m).size = m.size ∧
        (∀ v, m.getD v false = true →
          (vs.foldl (fun m v => m.setIfInBounds v true) m).getD v false = true) ∧
        (∀ v ∈ vs, v < m.size →
          (vs.foldl (fun m v => m.setIfInBounds v true) m).getD v false = true)
  | [], m => ⟨rfl, fun _ h => h, fun _ hv => by cases hv⟩
  | w :: vs, m => by
    have ih := markList_spec vs (m.setIfInBounds w true)
    have hsz : (m.setIfInBounds w true).size = m.size := by simp
    refine ⟨ih.1.trans hsz, fun v hv => ih.2.1 v (getD_set_true_mono hv), ?_⟩
    intro v hv hlt
    rcases List.mem_cons.mp hv with rfl | hv
    · exact ih.2.1 v (getD_set_true_self hlt)
    · exact ih.2.2 v hv (by rw [hsz]; exact hlt)

omit [FactPrime p] in
theorem markFold_spec (g : FastIRInst → List Nat) :
    ∀ (l : List FastIRInst) (m : Array Bool),
      (l.foldl (fun m i => (g i).foldl (fun m v => m.setIfInBounds v true) m) m).size
          = m.size ∧
        (∀ v, m.getD v false = true →
          (l.foldl (fun m i => (g i).foldl (fun m v => m.setIfInBounds v true) m) m).getD v
            false = true) ∧
        (∀ x ∈ l, ∀ v ∈ g x, v < m.size →
          (l.foldl (fun m i => (g i).foldl (fun m v => m.setIfInBounds v true) m) m).getD v
            false = true)
  | [], m => ⟨rfl, fun _ h => h, fun _ hx => by cases hx⟩
  | y :: l, m => by
    have ih := markFold_spec g l ((g y).foldl (fun m v => m.setIfInBounds v true) m)
    have hy := markList_spec (g y) m
    refine ⟨ih.1.trans hy.1, fun v hv => ih.2.1 v (hy.2.1 v hv), ?_⟩
    intro x hx v hv hlt
    rcases List.mem_cons.mp hx with rfl | hx
    · exact ih.2.1 v (hy.2.2 v hv hlt)
    · exact ih.2.2 x hx v hv (by rw [hy.1]; exact hlt)

omit [FactPrime p] in
theorem markAll_spec {g : FastIRInst → List Nat} {maxVar : Nat} {prog : Array FastIRInst}
    {x : FastIRInst} (hx : x ∈ prog.toList) {v : Nat} (hv : v ∈ g x) (hle : v ≤ maxVar) :
    (markAll g maxVar prog).getD v false = true := by
  unfold markAll
  rw [← Array.foldl_toList]
  exact (markFold_spec g prog.toList _).2.2 x hx v hv (by simp; omega)

/-- Index of the first instruction reading each variable (`prog.size` when never read). -/
def firstUses (maxVar : Nat) (prog : Array FastIRInst) : Array Nat :=
  (prog.foldl
    (fun (st : Nat × Array Nat) inst =>
      (st.1 + 1,
        inst.operands.foldl (fun fu o => fu.setIfInBounds o (min (fu.getD o st.1) st.1)) st.2))
    (0, Array.replicate (maxVar + 1) prog.size)).2

omit [FactPrime p] in
theorem getD_default_irrel {a : Array Nat} {v : Nat} (h : v < a.size) (d d' : Nat) :
    a.getD v d = a.getD v d' := by
  simp [Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem h]

omit [FactPrime p] in
theorem firstUseInner_spec (D j : Nat) :
    ∀ (os : List Nat) (fu : Array Nat),
      (os.foldl (fun fu o => fu.setIfInBounds o (min (fu.getD o j) j)) fu).size = fu.size ∧
        (∀ v, v < fu.size →
          (os.foldl (fun fu o => fu.setIfInBounds o (min (fu.getD o j) j)) fu).getD v D
            ≤ fu.getD v D) ∧
        (∀ v ∈ os, v < fu.size →
          (os.foldl (fun fu o => fu.setIfInBounds o (min (fu.getD o j) j)) fu).getD v D ≤ j)
  | [], fu => ⟨rfl, fun _ _ => Nat.le_refl _, fun _ hv => by cases hv⟩
  | o :: os, fu => by
    have ih := firstUseInner_spec D j os (fu.setIfInBounds o (min (fu.getD o j) j))
    have hsz : (fu.setIfInBounds o (min (fu.getD o j) j)).size = fu.size := by simp
    have hstep : ∀ v, v < fu.size →
        (fu.setIfInBounds o (min (fu.getD o j) j)).getD v D ≤ fu.getD v D := by
      intro v hv
      rw [getD_setIfInBounds]
      by_cases hc : o = v ∧ o < fu.size
      · obtain ⟨rfl, _⟩ := hc
        rw [ite_eq_left_of_eq_true _ _ (by simp [hv])]
        exact Nat.le_trans (Nat.min_le_left _ _) (Nat.le_of_eq (getD_default_irrel hv j D))
      · rw [ite_eq_right_of_eq_false _ _ (by simp [hc])]
        exact Nat.le_refl _
    refine ⟨ih.1.trans hsz, fun v hv =>
      Nat.le_trans (ih.2.1 v (by rw [hsz]; exact hv)) (hstep v hv), ?_⟩
    intro v hv hlt
    rcases List.mem_cons.mp hv with rfl | hv
    · refine Nat.le_trans (ih.2.1 v (by rw [hsz]; exact hlt)) ?_
      rw [getD_setIfInBounds]
      simp only [hlt, and_self, ↓reduceIte]
      exact Nat.min_le_right _ _
    · exact ih.2.2 v hv (by rw [hsz]; exact hlt)

omit [FactPrime p] in
theorem firstUseFold_spec (D : Nat) :
    ∀ (l : List FastIRInst) (j : Nat) (fu : Array Nat),
      let step := fun (st : Nat × Array Nat) (inst : FastIRInst) =>
        (st.1 + 1,
          inst.operands.foldl (fun fu o => fu.setIfInBounds o (min (fu.getD o st.1) st.1)) st.2)
      (l.foldl step (j, fu)).2.size = fu.size ∧
        (∀ v, v < fu.size → (l.foldl step (j, fu)).2.getD v D ≤ fu.getD v D) ∧
        (∀ (i : Nat) (hi : i < l.length), ∀ v ∈ l[i].operands, v < fu.size →
          (l.foldl step (j, fu)).2.getD v D ≤ j + i)
  | [], j, fu => ⟨rfl, fun _ _ => Nat.le_refl _, fun _ hi => by cases hi⟩
  | x :: l, j, fu => by
    intro step
    have hin := firstUseInner_spec D j x.operands fu
    have ih := firstUseFold_spec D l (j + 1)
      (x.operands.foldl (fun fu o => fu.setIfInBounds o (min (fu.getD o j) j)) fu)
    refine ⟨ih.1.trans hin.1, fun v hv =>
      Nat.le_trans (ih.2.1 v (by rw [hin.1]; exact hv)) (hin.2.1 v hv), ?_⟩
    intro i hi v hv hlt
    cases i with
    | zero =>
      simp only [List.getElem_cons_zero] at hv
      exact Nat.le_trans (ih.2.1 v (by rw [hin.1]; exact hlt)) (hin.2.2 v hv hlt)
    | succ i =>
      simp only [List.getElem_cons_succ] at hv
      have := ih.2.2 i (by simpa using hi) v hv (by rw [hin.1]; exact hlt)
      have h' : (l.foldl step (step (j, fu) x)).2.getD v D ≤ j + 1 + i := this
      show (l.foldl step (step (j, fu) x)).2.getD v D ≤ j + (i + 1)
      omega

omit [FactPrime p] in
/-- No instruction at or before index `i` reads a variable whose first use is after `i`. -/
theorem firstUses_spec {maxVar : Nat} {prog : Array FastIRInst} {v i : Nat} (hle : v ≤ maxVar)
    (h : i < (firstUses maxVar prog).getD v prog.size) {j : Nat} (hj : j < prog.size)
    (hji : j ≤ i) : v ∉ prog[j].operands := by
  intro hmem
  unfold firstUses at h
  rw [← Array.foldl_toList] at h
  have := (firstUseFold_spec prog.size prog.toList 0 (Array.replicate (maxVar + 1) prog.size)).2.2
    j (by simpa using hj) v (by simpa using hmem) (by simp; omega)
  omega

/-- The constants defined by `post` (the last definition of each variable). -/
def constDefs (maxVar : Nat) (prog : Array FastIRInst) : Array (Option Nat) :=
  prog.foldl
    (fun m i =>
      match i with
      | .const r c => m.setIfInBounds r (some c)
      | _ => m)
    (Array.replicate (maxVar + 1) none)

omit [FactPrime p] in
theorem constFold_spec :
    ∀ (l : List FastIRInst) (m : Array (Option Nat)) (r c : Nat),
      (l.foldl
        (fun m i =>
          match i with
          | .const r c => m.setIfInBounds r (some c)
          | _ => m) m).getD r none = some c →
      m.getD r none = some c ∨ FastIRInst.const r c ∈ l
  | [], _, _, _, h => Or.inl h
  | x :: l, m, r, c, h => by
    rw [List.foldl_cons] at h
    rcases constFold_spec l _ r c h with h | h
    · split at h
      · rename_i r' c'
        rw [getD_setIfInBounds] at h
        split at h
        · rename_i hc
          simp only [Option.some.injEq] at h
          right
          rw [← hc.1, ← h]
          simp
        · exact Or.inl h
      · exact Or.inl h
    · exact Or.inr (by simp [h])

omit [FactPrime p] in
theorem constDefs_spec {maxVar : Nat} {prog : Array FastIRInst} {r c : Nat}
    (h : (constDefs maxVar prog).getD r none = some c) : FastIRInst.const r c ∈ prog.toList := by
  unfold constDefs at h
  rw [← Array.foldl_toList] at h
  rcases constFold_spec prog.toList _ r c h with h | h
  · rw [getD_replicate] at h; cases h
  · exact h

/-- `AssertEq(x, x)`. -/
def isTautAssert : FastIRInst → Bool
  | .assertEq _ x y => x == y
  | _ => false

/-- A dropped `Const` duplicated by a `Const` of the same variable and value in `post`. -/
def constDupOk (p : Nat) (pc : Array (Option Nat)) : FastIRInst → Bool
  | .const r c =>
    match pc.getD r none with
    | some c' => c % p == c' % p
    | none => false
  | _ => false

/-- One step of `firstConsts`: `(next index, first `Const` definition of each variable)`. -/
def firstConstStep :
    Nat × Array (Option (Nat × Nat)) → FastIRInst → Nat × Array (Option (Nat × Nat))
  | (j, m), .const r c =>
    (j + 1, if (m.getD r none).isNone then m.setIfInBounds r (some (j, c)) else m)
  | (j, m), _ => (j + 1, m)

/-- For each variable, the `(index, value)` of its first `Const` definition. -/
def firstConsts (maxVar : Nat) (prog : Array FastIRInst) : Array (Option (Nat × Nat)) :=
  (prog.foldl firstConstStep (0, Array.replicate (maxVar + 1) none)).2

omit [FactPrime p] in
theorem firstConstFold_spec :
    ∀ (l : List FastIRInst) (j : Nat) (m : Array (Option (Nat × Nat))) (r j0 c0 : Nat),
      (l.foldl firstConstStep (j, m)).2.getD r none = some (j0, c0) →
      m.getD r none = some (j0, c0) ∨
        ∃ (k : Nat) (hk : k < l.length), j0 = j + k ∧ l[k] = FastIRInst.const r c0
  | [], _, _, _, _, _, h => Or.inl h
  | x :: l, j, m, r, j0, c0, h => by
    rw [List.foldl_cons] at h
    have hother : (firstConstStep (j, m) x = (j + 1, m)) →
        m.getD r none = some (j0, c0) ∨
          ∃ (k : Nat) (hk : k < (x :: l).length), j0 = j + k ∧
            (x :: l)[k] = FastIRInst.const r c0 := by
      intro hst
      rw [hst] at h
      rcases firstConstFold_spec l (j + 1) m r j0 c0 h with h | ⟨k, hk, hj, hl⟩
      · exact Or.inl h
      · exact Or.inr ⟨k + 1, by simpa using hk, by omega, by simpa using hl⟩
    cases x with
    | const r' c' =>
      by_cases hnone : (m.getD r' none).isNone = true
      · have hst : firstConstStep (j, m) (.const r' c')
            = (j + 1, m.setIfInBounds r' (some (j, c'))) := by
          show (j + 1, if (m.getD r' none).isNone then _ else m) = _
          simp only [hnone, ↓reduceIte]
        rw [hst] at h
        rcases firstConstFold_spec l (j + 1) _ r j0 c0 h with h | ⟨k, hk, hj, hl⟩
        · rw [getD_setIfInBounds] at h
          split at h
          · rename_i hc
            simp only [Option.some.injEq, Prod.mk.injEq] at h
            refine Or.inr ⟨0, by simp, by omega, ?_⟩
            simp only [List.getElem_cons_zero]
            rw [hc.1, h.2]
          · exact Or.inl h
        · exact Or.inr ⟨k + 1, by simpa using hk, by omega, by simpa using hl⟩
      · refine hother ?_
        show (j + 1, if (m.getD r' none).isNone then _ else m) = _
        simp only [hnone, Bool.false_eq_true, ↓reduceIte]
    | _ => exact hother rfl

omit [FactPrime p] in
/-- An entry of `firstConsts` points at a `Const` of that variable and value. -/
theorem firstConsts_spec {maxVar : Nat} {prog : Array FastIRInst} {r j0 c0 : Nat}
    (h : (firstConsts maxVar prog).getD r none = some (j0, c0)) :
    ∃ (hj : j0 < prog.size), prog[j0] = FastIRInst.const r c0 := by
  unfold firstConsts at h
  rw [← Array.foldl_toList] at h
  rcases firstConstFold_spec prog.toList 0 _ r j0 c0 h with h | ⟨k, hk, hj, hl⟩
  · rw [getD_replicate] at h; cases h
  · have hj' : j0 = k := by omega
    subst hj'
    exact ⟨by simpa using hk, by simpa using hl⟩

/-- The variables an instruction defines *other than* as the constant recorded in `fc`
(same value modulo `p`). A variable never listed is defined only by agreeing `Const`s. -/
def constConflictVars (p : Nat) (fc : Array (Option (Nat × Nat))) : FastIRInst → List Nat
  | .const r c =>
    match fc.getD r none with
    | some (_, c0) => if c0 % p == c % p then [] else [r]
    | none => [r]
  | i => i.definedVars

omit [FactPrime p] in
theorem const_of_no_conflict {fc : Array (Option (Nat × Nat))} {x : FastIRInst}
    {r j0 c0 : Nat} (hfc : fc.getD r none = some (j0, c0)) (hm : r ∈ x.definedVars)
    (hn : r ∉ constConflictVars p fc x) : ∃ c', x = FastIRInst.const r c' ∧ c0 % p = c' % p := by
  cases x with
  | const r' c' =>
    have hr : r = r' := by simpa [FastIRInst.definedVars] using hm
    subst hr
    simp only [constConflictVars, hfc] at hn
    split at hn
    · rename_i heq
      exact ⟨c', rfl, beq_iff_eq.mp heq⟩
    · simp at hn
  | _ => exact absurd hm hn

/-- The analyses of `mid3` / `post` the drop conditions consult. -/
structure DceTables where
  isPub : Array Bool
  usedInPost : Array Bool
  definedInPost : Array Bool
  defCount : Array Nat
  firstUse : Array Nat
  postConsts : Array (Option Nat)
  /-- `(index, value)` of the first `Const` definition of each variable in `mid3`. -/
  firstConst : Array (Option (Nat × Nat))
  /-- Variables with a definition in `mid3` that is not a `Const` agreeing with
  `firstConst` modulo `p`. -/
  constConflict : Array Bool

def dceTables (p maxVar : Nat) (mid3 post : Array FastIRInst) : DceTables where
  isPub := pubMask maxVar mid3
  usedInPost := markAll FastIRInst.operands maxVar post
  definedInPost := markAll FastIRInst.definedVars maxVar post
  defCount := defCounts maxVar mid3
  firstUse := firstUses maxVar mid3
  postConsts := constDefs maxVar post
  firstConst := firstConsts maxVar mid3
  constConflict := markAll (constConflictVars p (firstConsts maxVar mid3)) maxVar mid3

/-- A dropped `Const(r, c)` that `post` no longer defines, where `r` may be defined several
times in `mid3` (the folded non-SSA `Decompose`): either an earlier `Const` of `r` with the
same value has already fixed `r`, or `r` is dead — private, unused and undefined in `post`,
not read at or before `i` — and *every* definition of `r` in `mid3` is a `Const` of that
same value, so one assignment satisfies them all. -/
def deadConstOk (p maxVar size : Nat) (t : DceTables) (i : Nat) : FastIRInst → Bool
  | .const r c =>
    match t.firstConst.getD r none with
    | some (j0, c0) =>
      c0 % p == c % p &&
        (j0 < i ||
          (r ≤ maxVar && !t.isPub.getD r false && !t.usedInPost.getD r false &&
            !t.definedInPost.getD r false && !t.constConflict.getD r false &&
            i < t.firstUse.getD r size))
    | none => false
  | _ => false

/-- The instruction `inst = mid3[i]` may be dropped: it is a total definition (or a
tautological `AssertEq`) whose result is (a) dead — private, unused and undefined in
`post`, defined once, and not read at or before `i` — or (b) a constant `post` still
defines with the same value, or (c) a dead constant all of whose definitions agree
(`deadConstOk`). (`definedInPost` is implied by `defCount == 1`; it is checked
directly to keep the proof local.) -/
def dceDropOk (p maxVar size : Nat) (t : DceTables) (i : Nat) (inst : FastIRInst) : Bool :=
  (inst.isDceEliminable || isTautAssert inst) &&
    ((inst.resultVar ≤ maxVar && !t.isPub.getD inst.resultVar false &&
        !t.usedInPost.getD inst.resultVar false &&
        !t.definedInPost.getD inst.resultVar false &&
        t.defCount.getD inst.resultVar 0 == 1 &&
        i < t.firstUse.getD inst.resultVar size) ||
      constDupOk p t.postConsts inst || deadConstOk p maxVar size t i inst)

/-- One step of the two-pointer walk: `(index into mid3, next drop, index into post)`. -/
def dceStep (p maxVar size : Nat) (t : DceTables) (drops : Array Nat)
    (post : Array FastIRInst) : Nat × Nat × Nat → FastIRInst → Option (Nat × Nat × Nat)
  | (i, k, q), inst =>
    if drops[k]? == some i then
      if dceDropOk p maxVar size t i inst then some (i + 1, k + 1, q) else none
    else if post[q]? == some inst then some (i + 1, k, q + 1)
    else none

/-- `drops` is strictly increasing and within `[0, size)`. -/
def dropsSorted (size : Nat) (drops : Array Nat) : Bool :=
  (List.range drops.size).all fun k =>
    drops[k]! < size && (k == 0 || drops[k - 1]! < drops[k]!)

/-- Stage 4: `post` is `mid3` minus the instructions at `dceDrops`, and every dropped
instruction satisfies `dceDropOk`. -/
def fastIrCheckDce (p : Nat) (maxVar : Nat) (mid3 post : Array FastIRInst)
    (dceDrops : Array Nat) : Bool :=
  dropsSorted mid3.size dceDrops &&
  match mid3.foldlM (dceStep p maxVar mid3.size (dceTables p maxVar mid3 post) dceDrops post)
      (0, 0, 0) with
  | some (_, k, q) => k == dceDrops.size && q == post.size
  | none => false

omit [FactPrime p] in
theorem take_succ_of_getElem? {α : Type} {l : List α} {q : Nat} {x : α} (h : l[q]? = some x) :
    l.take (q + 1) = l.take q ++ [x] := by
  rw [List.take_add_one, h]
  rfl

omit [FactPrime p] in
theorem pubInput?_of_dceDropOk {maxVar size : Nat} {t : DceTables} {i : Nat}
    {inst : FastIRInst} (h : dceDropOk p maxVar size t i inst = true) :
    inst.pubInput? = none := by
  unfold dceDropOk at h
  simp only [Bool.and_eq_true, Bool.or_eq_true] at h
  rcases h.1 with h | h
  · exact FastIRInst.pubInput?_of_isDceEliminable h
  · cases inst <;> first | rfl | simp [isTautAssert] at h

omit [FactPrime p] in
/-- Structure of the walk: the part of `post` it consumes is a sub-list of the remaining
instructions with the same public inputs. -/
theorem dceGo_struct (maxVar size : Nat) (t : DceTables) (drops : Array Nat)
    (post : Array FastIRInst) :
    ∀ (rest : List FastIRInst) (st st' : Nat × Nat × Nat),
      rest.foldlM (dceStep p maxVar size t drops post) st = some st' →
      ∃ ks, post.toList.take st'.2.2 = post.toList.take st.2.2 ++ ks ∧ (∀ x ∈ ks, x ∈ rest) ∧
        ks.filterMap FastIRInst.pubInput? = rest.filterMap FastIRInst.pubInput? := by
  intro rest
  induction rest with
  | nil =>
    intro st st' hgo
    simp only [List.foldlM_nil, pure, Option.some.injEq] at hgo
    subst hgo
    exact ⟨[], by simp, fun _ h => h, rfl⟩
  | cons x rest ih =>
    intro st st' hgo
    rw [List.foldlM_cons] at hgo
    cases hstep : dceStep p maxVar size t drops post st x with
    | none => rw [hstep] at hgo; cases hgo
    | some st1 =>
      rw [hstep] at hgo
      obtain ⟨ks, hks, hmem, hpub⟩ := ih st1 st' hgo
      obtain ⟨i, k, q⟩ := st
      simp only [dceStep] at hstep
      split at hstep
      · split at hstep
        · rename_i hok
          simp only [Option.some.injEq] at hstep
          subst hstep
          refine ⟨ks, hks, fun y hy => List.mem_cons_of_mem _ (hmem y hy), ?_⟩
          rw [hpub, List.filterMap_cons, pubInput?_of_dceDropOk hok]
        · cases hstep
      · split at hstep
        · rename_i hq
          simp only [Option.some.injEq] at hstep
          subst hstep
          have hq' : post.toList[q]? = some x := by simpa using hq
          refine ⟨x :: ks, ?_, ?_, ?_⟩
          · rw [hks]
            show _ = List.take q post.toList ++ x :: ks
            rw [take_succ_of_getElem? hq', List.append_assoc]
            rfl
          · intro y hy
            rcases List.mem_cons.mp hy with rfl | hy
            · simp
            · exact List.mem_cons_of_mem _ (hmem y hy)
          · rw [List.filterMap_cons, List.filterMap_cons, hpub]
        · cases hstep

/-- Updating a variable an instruction neither defines nor reads does not affect it. -/
theorem sat_updEnv_of_not_mem (H : Fp p → Fp p → Fp p) {env : Nat → Fp p} {x : FastIRInst}
    {r : Nat} (val : Fp p) (hd : r ∉ x.definedVars) (ho : r ∉ x.operands) :
    SatInstFull H (updEnv env r val) x ↔ SatInstFull H env x := by
  rw [satInstFull_iff, satInstFull_iff]
  exact satInst2_congr H x
    (fun d hdm => updEnv_of_ne (fun e => hd (e ▸ hdm)))
    (fun o hom => updEnv_of_ne (fun e => ho (e ▸ hom)))

/-- A total definition or a tautological `AssertEq` is satisfied by assigning its result. -/
theorem dropWitness (H : Fp p → Fp p → Fp p) (env : Nat → Fp p) {x : FastIRInst}
    (h : x.isDceEliminable = true ∨ isTautAssert x = true) :
    SatInst2 H (updEnv env x.resultVar (evalInst H env x)) env x ∧
      x.definedVars = [x.resultVar] := by
  rcases h with h | h
  · refine ⟨isDceEliminable_exists_witness H env h, ?_⟩
    cases x <;> first | rfl | simp [FastIRInst.isDceEliminable] at h
  · cases x with
    | assertEq r a b =>
      simp only [isTautAssert, beq_iff_eq] at h
      subst h
      exact ⟨assertEq_self_exists_witness H env r a, rfl⟩
    | _ => simp [isTautAssert] at h

/-- Backward direction of the walk: a satisfying assignment of `post` that already
satisfies the first `i` instructions of `mid3` extends to all of `mid3`, changing only
dead private variables. -/
theorem dceGo_back (H : Fp p → Fp p → Fp p) (maxVar : Nat) (mid3 post : Array FastIRInst)
    (drops : Array Nat) :
    ∀ (rest : List FastIRInst) (i k q : Nat) (st' : Nat × Nat × Nat),
      mid3.toList.drop i = rest →
      rest.foldlM (dceStep p maxVar mid3.size (dceTables p maxVar mid3 post) drops post)
        (i, k, q) = some st' →
      ∀ env : Nat → Fp p, SatL H env post.toList →
        (∀ j (hj : j < mid3.size), j < i → SatInstFull H env mid3[j]) →
        ∃ env', SatL H env' post.toList ∧
          (∀ j (hj : j < mid3.size), SatInstFull H env' mid3[j]) ∧
          (∀ x ∈ mid3.toList, ∀ r name, x.pubInput? = some (r, name) → env' r = env r) := by
  intro rest
  induction rest with
  | nil =>
    intro i k q st' hdrop _ env hpost hpre
    have hlen : mid3.size ≤ i := by simpa using List.drop_eq_nil_iff.mp hdrop
    exact ⟨env, hpost, fun j hj => hpre j hj (by omega), fun _ _ _ _ _ => rfl⟩
  | cons x rest ih =>
    intro i k q st' hdrop hgo env hpost hpre
    have hi : i < mid3.size := by
      by_cases hi : i < mid3.size
      · exact hi
      · rw [List.drop_eq_nil_iff.mpr (by simpa using hi)] at hdrop
        cases hdrop
    rw [List.drop_eq_getElem_cons (by simpa using hi)] at hdrop
    simp only [Array.getElem_toList, List.cons.injEq] at hdrop
    obtain ⟨hx, hrest⟩ := hdrop
    rw [List.foldlM_cons] at hgo
    cases hstep : dceStep p maxVar mid3.size (dceTables p maxVar mid3 post) drops post (i, k, q) x
      with
    | none => rw [hstep] at hgo; cases hgo
    | some st1 =>
      rw [hstep] at hgo
      simp only [dceStep] at hstep
      -- once `x` is satisfied, continue with the same assignment
      have hcont : ∀ k' q', st1 = (i + 1, k', q') → SatInstFull H env x →
          ∃ env', SatL H env' post.toList ∧
            (∀ j (hj : j < mid3.size), SatInstFull H env' mid3[j]) ∧
            (∀ x ∈ mid3.toList, ∀ r name, x.pubInput? = some (r, name) → env' r = env r) := by
        intro k' q' hst hsx
        subst hst
        refine ih (i + 1) k' q' st' hrest hgo env hpost (fun j hj hlt => ?_)
        by_cases hji : j = i
        · subst hji; rw [hx]; exact hsx
        · exact hpre j hj (by omega)
      split at hstep
      · split at hstep
        · rename_i hok
          simp only [Option.some.injEq] at hstep
          unfold dceDropOk at hok
          simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq,
            beq_iff_eq] at hok
          obtain ⟨hkind, hwhy⟩ := hok
          rcases hwhy with (⟨⟨⟨⟨⟨hle, hpub⟩, hused⟩, hdef⟩, hcnt⟩, hfirst⟩ | hdup) | hdead
          · -- (a) dead definition: assign its result
            obtain ⟨hw, hdefs⟩ := dropWitness H env hkind
            have hrmem : x.resultVar ∈ mid3[i].definedVars := by rw [hx, hdefs]; simp
            have hpost1 : SatL H (updEnv env x.resultVar (evalInst H env x)) post.toList := by
              intro y hy
              refine (sat_updEnv_of_not_mem H _ (fun hm => ?_) (fun hm => ?_)).mpr (hpost y hy)
              · have := markAll_spec (g := FastIRInst.definedVars) hy hm hle
                exact absurd (this.symm.trans hdef) (by decide)
              · have := markAll_spec (g := FastIRInst.operands) hy hm hle
                exact absurd (this.symm.trans hused) (by decide)
            have hpre1 : ∀ j (hj : j < mid3.size), j < i + 1 →
                SatInstFull H (updEnv env x.resultVar (evalInst H env x)) mid3[j] := by
              intro j hj hlt
              have hnop : x.resultVar ∉ mid3[j].operands :=
                firstUses_spec hle hfirst hj (by omega)
              by_cases hji : j = i
              · subst hji
                rw [satInstFull_iff, hx]
                refine (satInst2_congr H x (fun _ _ => rfl) (fun o ho => ?_)).mp hw
                exact (updEnv_of_ne (fun e => hnop (by rw [hx]; exact e ▸ ho))).symm
              · refine (sat_updEnv_of_not_mem H _ (fun hm => ?_) hnop).mpr
                  (hpre j hj (by omega))
                exact hji (defCounts_unique hcnt hj hi hm hrmem)
            obtain ⟨env', h1, h2, h3⟩ := ih (i + 1) (k + 1) q st' hrest (hstep ▸ hgo) _ hpost1
              hpre1
            refine ⟨env', h1, h2, fun y hy r name hr => ?_⟩
            rw [h3 y hy r name hr]
            refine updEnv_of_ne (fun e => ?_)
            subst e
            have := pubMask_spec hy hr hle
            exact absurd (this.symm.trans hpub) (by decide)
          · -- (b) duplicate constant
            refine hcont (k + 1) q hstep.symm ?_
            cases x with
            | const r c =>
              simp only [constDupOk] at hdup
              split at hdup
              · rename_i c' hc'
                have hmem := constDefs_spec hc'
                have : env r = Fp.ofNat p c' := hpost _ hmem
                exact this.trans (ofNat_eq_of_mod_eq (beq_iff_eq.mp hdup)).symm
              · cases hdup
            | _ => simp [constDupOk] at hdup
          · -- (c) dead constant, possibly defined several times
            cases x with
            | const r c =>
              simp only [deadConstOk] at hdead
              split at hdead
              · rename_i j0 c0 hfc
                simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true',
                  decide_eq_true_eq, beq_iff_eq] at hdead
                obtain ⟨hmod, hcase⟩ := hdead
                obtain ⟨hj0, hj0eq⟩ := firstConsts_spec hfc
                rcases hcase with hlt | ⟨⟨⟨⟨⟨hle, hpub⟩, hused⟩, hdef⟩, hconf⟩, hfirst⟩
                · -- an earlier `Const` already fixed `r`
                  refine hcont (k + 1) q hstep.symm ?_
                  have h0 := hpre j0 hj0 hlt
                  rw [hj0eq] at h0
                  have h0' : env r = Fp.ofNat p c0 := h0
                  exact h0'.trans (ofNat_eq_of_mod_eq hmod)
                · -- first definition: assign `r`, satisfying every `Const` of `r`
                  have hpost1 : SatL H (updEnv env r (Fp.ofNat p c)) post.toList := by
                    intro y hy
                    refine (sat_updEnv_of_not_mem H _ (fun hm => ?_) (fun hm => ?_)).mpr
                      (hpost y hy)
                    · have := markAll_spec (g := FastIRInst.definedVars) hy hm hle
                      exact absurd (this.symm.trans hdef) (by decide)
                    · have := markAll_spec (g := FastIRInst.operands) hy hm hle
                      exact absurd (this.symm.trans hused) (by decide)
                  have hpre1 : ∀ j (hj : j < mid3.size), j < i + 1 →
                      SatInstFull H (updEnv env r (Fp.ofNat p c)) mid3[j] := by
                    intro j hj hlt
                    have hnop : r ∉ mid3[j].operands :=
                      firstUses_spec hle hfirst hj (by omega)
                    by_cases hm : r ∈ mid3[j].definedVars
                    · have hng : r ∉ constConflictVars p (firstConsts maxVar mid3) mid3[j] := by
                        intro hm'
                        have := markAll_spec
                          (g := constConflictVars p (firstConsts maxVar mid3))
                          (prog := mid3) (x := mid3[j]) (by simp) hm' hle
                        exact absurd (this.symm.trans hconf) (by decide)
                      obtain ⟨c', hc', hmod'⟩ := const_of_no_conflict hfc hm hng
                      rw [hc']
                      show updEnv env r (Fp.ofNat p c) r = Fp.ofNat p c'
                      rw [updEnv_self]
                      exact ofNat_eq_of_mod_eq (hmod.symm.trans hmod')
                    · refine (sat_updEnv_of_not_mem H _ hm hnop).mpr (hpre j hj ?_)
                      by_cases hji : j = i
                      · subst hji
                        exact absurd (by rw [hx]; simp [FastIRInst.definedVars]) hm
                      · omega
                  obtain ⟨env', h1, h2, h3⟩ := ih (i + 1) (k + 1) q st' hrest (hstep ▸ hgo) _
                    hpost1 hpre1
                  refine ⟨env', h1, h2, fun y hy r' name hr => ?_⟩
                  rw [h3 y hy r' name hr]
                  refine updEnv_of_ne (fun e => ?_)
                  subst e
                  have := pubMask_spec hy hr hle
                  exact absurd (this.symm.trans hpub) (by decide)
              · cases hdead
            | _ => simp [deadConstOk] at hdead
        · cases hstep
      · split at hstep
        · rename_i hq
          simp only [Option.some.injEq] at hstep
          refine hcont k (q + 1) hstep.symm (hpost x ?_)
          have hq' : post.toList[q]? = some x := by simpa using hq
          exact List.mem_of_getElem? hq'
        · cases hstep

/-- **Stage 4 equisatisfiability.** Certified DCE preserves satisfiability relative to
the public inputs, and the ordered public inputs. -/
theorem fastIrCheckDce_equisat {maxVar : Nat} {mid3 post : Array FastIRInst}
    {dceDrops : Array Nat} (h : fastIrCheckDce p maxVar mid3 post dceDrops = true) :
    EquisatIRFull (p := p) ((publicInputs mid3).map Prod.fst) mid3 post ∧
      publicInputs mid3 = publicInputs post := by
  unfold fastIrCheckDce at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨_, h⟩ := h
  split at h
  · rename_i i k q hgo
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨_, rfl⟩ := h
    rw [← Array.foldlM_toList] at hgo
    obtain ⟨ks, hks, hmem, hpub⟩ := dceGo_struct maxVar mid3.size _ dceDrops post mid3.toList _ _
      hgo
    have hall : post.toList.take post.size = post.toList := by
      rw [← Array.length_toList]; exact List.take_length
    simp only [hall, List.take_zero, List.nil_append] at hks
    subst hks
    refine ⟨fun H => ⟨fun env hs => ⟨env, fun _ _ => rfl, ?_⟩, fun env hs => ?_⟩, ?_⟩
    · rw [satIRFull_iff_satL] at hs ⊢
      exact fun y hy => hs y (hmem y hy)
    · obtain ⟨env', h1, h2, h3⟩ := dceGo_back H maxVar mid3 post dceDrops mid3.toList 0 0 0 _
        rfl hgo env ((satIRFull_iff_satL H env post).mp hs) (fun _ _ hlt => by omega)
      refine ⟨env', fun v hv => ?_, h2⟩
      simp only [Array.toList_map, List.mem_map] at hv
      obtain ⟨⟨r, name⟩, hmemr, rfl⟩ := hv
      rw [publicInputs_toList, List.mem_filterMap] at hmemr
      obtain ⟨x, hx, hr⟩ := hmemr
      exact h3 x hx r name hr
    · exact publicInputs_eq_of_toList hpub.symm
  · cases h

/-! ## The four-stage certificate -/

/-- A certificate for one run of the IR optimizer: the input and output programs and the
evidence for each stage (`pre → mid1 → mid2 → mid3 → post`). -/
structure IrCert where
  /-- Largest SSA variable index (dense tables have `maxVar + 1` slots). -/
  maxVar : Nat
  pre : Array FastIRInst
  /-- Stage 1, sorted by strictly increasing `preIdx`. -/
  folds : Array FoldEntry
  /-- Stage 2. -/
  boolWits : Array BoolWit
  boundWits : Array BoundWit
  /-- Stage 2, sorted by strictly increasing `mid1Idx`. -/
  boundRewrites : Array BoundRewrite
  /-- Stage 3, in discovery order. -/
  cseEntries : Array CseEntry
  /-- Stage 4, strictly increasing indices into `mid3`. -/
  dceDrops : Array Nat
  post : Array FastIRInst
  deriving Repr, Inhabited

/-- The stage at which a certificate is rejected. -/
inductive IrStage where
  | prime
  | constFold
  | bounds
  | cse
  | dce
  | pubInputs
  deriving DecidableEq, Repr, Inhabited

/-- Run the four stages; `none` when the certificate is accepted, the failing stage
otherwise. -/
def irCertFailure (p : Nat) (cert : IrCert) : Option IrStage :=
  if p ≤ 2 then some .prime
  else
    match fastIrCheckConstFold p cert.maxVar cert.pre cert.folds with
    | none => some .constFold
    | some mid1 =>
      match fastIrCheckBounds p cert.maxVar mid1 cert.boolWits cert.boundWits
          cert.boundRewrites with
      | none => some .bounds
      | some mid2 =>
        match fastIrCheckCse cert.maxVar mid2 cert.cseEntries with
        | none => some .cse
        | some mid3 =>
          if !fastIrCheckDce p cert.maxVar mid3 cert.post cert.dceDrops then some .dce
          else if publicInputs cert.pre != publicInputs cert.post then some .pubInputs
          else none

/-- The certified checker: `p > 2`, stages 1–4, and equal ordered public inputs. -/
def fastCheckIrCert (p : Nat) (cert : IrCert) : Bool := (irCertFailure p cert).isNone

/-- **`ir-check` soundness.** An accepted certificate proves that the optimized program is
equisatisfiable with the original one relative to its public inputs — for every
interpretation of the Poseidon hash — and declares the same public inputs in the same
order. -/
theorem fastCheckIrCert_equisat {cert : IrCert} (h : fastCheckIrCert p cert = true) :
    EquisatIRFull (p := p) ((publicInputs cert.pre).map Prod.fst) cert.pre cert.post ∧
      publicInputs cert.pre = publicInputs cert.post := by
  unfold fastCheckIrCert irCertFailure at h
  split at h
  · cases h
  · rename_i hp
    have h2 : 2 < p := by omega
    split at h
    · cases h
    · rename_i mid1 h1
      split at h
      · cases h
      · rename_i mid2 hm2
        split at h
        · cases h
        · rename_i mid3 hm3
          split at h
          · cases h
          · rename_i hdce
            simp only [Bool.not_eq_true', Bool.not_eq_false] at hdce
            have hdce : fastIrCheckDce p cert.maxVar mid3 cert.post cert.dceDrops = true := by
              cases hd : fastIrCheckDce p cert.maxVar mid3 cert.post cert.dceDrops
              · rw [hd] at hdce; simp at hdce
              · rfl
            obtain ⟨e1, p1⟩ := fastIrCheckConstFold_iff h1
            obtain ⟨e2, p2⟩ := fastIrCheckBounds_iff hm2
            obtain ⟨e3, p3⟩ := fastIrCheckCse_equisat h2 hm3
            obtain ⟨e4, p4⟩ := fastIrCheckDce_equisat hdce
            rw [← p3, ← p2, ← p1] at e4
            rw [← p2, ← p1] at e3
            exact ⟨equisatIRFull_trans (equisatIRFull_of_iff e1)
              (equisatIRFull_trans (equisatIRFull_of_iff e2) (equisatIRFull_trans e3 e4)),
              p1.trans (p2.trans (p3.trans p4))⟩

/-- Fused-pipeline parity: the certificate is accepted and its output is exactly the
program `refPost` produced by the reference (unfused) pipeline. -/
def fastCheckFusedParity (p : Nat) (cert : IrCert) (refPost : Array FastIRInst) : Bool :=
  fastCheckIrCert p cert && cert.post == refPost

/-- **Fused parity soundness.** The fused and reference outputs are the same program, and
both are equisatisfiable with the input. -/
theorem fastCheckFusedParity_equisat {cert : IrCert} {refPost : Array FastIRInst}
    (h : fastCheckFusedParity p cert refPost = true) :
    EquisatIRFull (p := p) ((publicInputs cert.pre).map Prod.fst) cert.pre cert.post ∧
      EquisatIRFull (p := p) ((publicInputs cert.pre).map Prod.fst) cert.pre refPost ∧
      cert.post = refPost ∧ publicInputs cert.pre = publicInputs refPost := by
  unfold fastCheckFusedParity at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  obtain ⟨hc, heq⟩ := h
  obtain ⟨e, hp⟩ := fastCheckIrCert_equisat hc
  exact ⟨e, heq ▸ e, heq, heq ▸ hp⟩

end Achronyme.IR
