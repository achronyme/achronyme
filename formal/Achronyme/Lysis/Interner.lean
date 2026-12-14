import Achronyme.Optimize.IRPasses

/-
  Round 3A — Lysis `NodeInterner` (3-tier hash-consing DAG) and scoped
  component-frame resolution.

  * `LNodeKey` / `LSideEffect` / `LEvent`: the pure structural keys of
    `lysis/src/intern/key.rs`, the never-interned side effects of
    `lysis/src/intern/effect.rs`, and the materialized emission stream. Their
    constraint semantics reuse the `IRPasses` semantics over `Fp p`.
  * `nodeKey_pure_determines_result`: every pure key is a *function* of its operands
    once satisfied, which is exactly why collapsing two equal keys into one `NodeId`
    is sound and complete.
  * `InternerState` / `internPure` / `emitEffect`: the 3-tier interner of
    `lysis/src/intern/interner/core.rs` (Tier 3 windowed `nodes` with FIFO eviction,
    Tier 1 eternal `const_table`, Tier 2 eternal symmetric `mul_cc_table`).
    `internPure_preserves_inv`, `internPure_hit_sound_complete`, and
    `interner_streaming_eviction_equisat`: eager, windowed (any capacity) and
    un-interned executions of the same command sequence are equisatisfiable with
    identical register / public-input valuations.
  * `scoped_eval_eq_mangled`: resolving component bodies through pushed local frames
    emits the exact same instruction stream as prefix-mangling every name into one
    flat global environment (`mangle_nodes` + `Instantiator::env`,
    `ir-forge/src/instantiate/stmts/dispatch.rs`).
-/

namespace Achronyme.Lysis

open Achronyme.Field
open Achronyme.Optimize

private theorem ite_pos_eq {α : Type} {c : Prop} [Decidable c] (h : c) {a b : α} :
    (if c then a else b) = a := by simp [h]

private theorem ite_neg_eq {α : Type} {c : Prop} [Decidable c] (h : ¬c) {a b : α} :
    (if c then a else b) = b := by simp [h]

/-! ## Pure keys, side effects and events -/

/-- `NodeKey<F>` (`lysis/src/intern/key.rs:26-76`): the structural key of a pure,
hash-consable node. Operands are `NodeId`s; the result id is deliberately absent. -/
inductive LNodeKey (F : Type) where
  | const (v : F)
  | add (a b : Nat)
  | sub (a b : Nat)
  | mul (a b : Nat)
  | div (a b : Nat)
  | neg (a : Nat)
  | mux (c t f : Nat)
  | poseidon (l r : Nat)
  | not (a : Nat)
  | and (a b : Nat)
  | or (a b : Nat)
  | isEq (a b : Nat)
  | isNeq (a b : Nat)
  | isLt (a b : Nat)
  | isLe (a b : Nat)
  | isLtBounded (a b : Nat) (bitwidth : Nat)
  | isLeBounded (a b : Nat) (bitwidth : Nat)
  | intDiv (a b : Nat) (maxBits : Nat)
  | intMod (a b : Nat) (maxBits : Nat)
  deriving DecidableEq

/-- The `NodeId`s a key reads. -/
def LNodeKey.operands {F : Type} : LNodeKey F → List Nat
  | .const _ => []
  | .neg a | .not a => [a]
  | .add a b | .sub a b | .mul a b | .div a b | .and a b | .or a b
  | .isEq a b | .isNeq a b | .isLt a b | .isLe a b
  | .isLtBounded a b _ | .isLeBounded a b _ | .intDiv a b _ | .intMod a b _ => [a, b]
  | .poseidon l r => [l, r]
  | .mux c t f => [c, t, f]

/-- Renaming of the operand ids of a key (widths and constants are untouched). -/
def LNodeKey.map {F : Type} (f : Nat → Nat) : LNodeKey F → LNodeKey F
  | .const v => .const v
  | .add a b => .add (f a) (f b)
  | .sub a b => .sub (f a) (f b)
  | .mul a b => .mul (f a) (f b)
  | .div a b => .div (f a) (f b)
  | .neg a => .neg (f a)
  | .mux c t e => .mux (f c) (f t) (f e)
  | .poseidon l r => .poseidon (f l) (f r)
  | .not a => .not (f a)
  | .and a b => .and (f a) (f b)
  | .or a b => .or (f a) (f b)
  | .isEq a b => .isEq (f a) (f b)
  | .isNeq a b => .isNeq (f a) (f b)
  | .isLt a b => .isLt (f a) (f b)
  | .isLe a b => .isLe (f a) (f b)
  | .isLtBounded a b w => .isLtBounded (f a) (f b) w
  | .isLeBounded a b w => .isLeBounded (f a) (f b) w
  | .intDiv a b w => .intDiv (f a) (f b) w
  | .intMod a b w => .intMod (f a) (f b) w

theorem LNodeKey.map_id {F : Type} (k : LNodeKey F) : k.map (fun x => x) = k := by
  cases k <;> rfl

theorem LNodeKey.map_map {F : Type} (f g : Nat → Nat) (k : LNodeKey F) :
    (k.map f).map g = k.map (fun x => g (f x)) := by
  cases k <;> rfl

theorem LNodeKey.operands_map {F : Type} (f : Nat → Nat) (k : LNodeKey F) :
    (k.map f).operands = k.operands.map f := by
  cases k <;> rfl

theorem LNodeKey.map_congr {F : Type} {f g : Nat → Nat} (k : LNodeKey F)
    (h : ∀ x ∈ k.operands, f x = g x) : k.map f = k.map g := by
  cases k <;>
    simp only [LNodeKey.operands, List.mem_cons, List.mem_nil_iff, or_false, forall_eq_or_imp,
      forall_eq] at h <;>
    simp_all [LNodeKey.map]

/-- `SideEffect` (`lysis/src/intern/effect.rs`): never interned, never deduplicated.
Names, messages and Artik bytecode carry no constraint content and are elided. -/
inductive LSideEffect where
  | input (res : Nat) (isPub : Bool)
  | assertEq (res a b : Nat)
  | assert (res a : Nat)
  | rangeCheck (res op bits : Nat)
  | decompose (res op : Nat) (bits : List Nat)
  | witnessCall (inputs outputs : List Nat)
  deriving DecidableEq

/-- The `NodeId`s a side effect reads. -/
def LSideEffect.operands : LSideEffect → List Nat
  | .input _ _ => []
  | .assertEq _ a b => [a, b]
  | .assert _ a => [a]
  | .rangeCheck _ a _ => [a]
  | .decompose _ a _ => [a]
  | .witnessCall ins _ => ins

/-- The (opaque) `NodeId`s a side effect defines. -/
def LSideEffect.defs : LSideEffect → List Nat
  | .input r _ => [r]
  | .assertEq r _ _ => [r]
  | .assert r _ => [r]
  | .rangeCheck r _ _ => [r]
  | .decompose r _ bits => r :: bits
  | .witnessCall _ outs => outs

/-- Rename the operand ids by `f` and the defined ids by `g`. -/
def LSideEffect.mapSplit (f g : Nat → Nat) : LSideEffect → LSideEffect
  | .input r isPub => .input (g r) isPub
  | .assertEq r a b => .assertEq (g r) (f a) (f b)
  | .assert r a => .assert (g r) (f a)
  | .rangeCheck r a bits => .rangeCheck (g r) (f a) bits
  | .decompose r a bits => .decompose (g r) (f a) (bits.map g)
  | .witnessCall ins outs => .witnessCall (ins.map f) (outs.map g)

/-- Uniform renaming of every id of a side effect. -/
def LSideEffect.map (f : Nat → Nat) (e : LSideEffect) : LSideEffect := e.mapSplit f f

/-- The public-input wires a side effect introduces. -/
def LSideEffect.pubs : LSideEffect → List Nat
  | .input r true => [r]
  | _ => []

theorem LSideEffect.operands_mapSplit (f g : Nat → Nat) (e : LSideEffect) :
    (e.mapSplit f g).operands = e.operands.map f := by
  cases e <;> rfl

theorem LSideEffect.defs_mapSplit (f g : Nat → Nat) (e : LSideEffect) :
    (e.mapSplit f g).defs = e.defs.map g := by
  cases e <;> rfl

theorem LSideEffect.map_mapSplit (f g h : Nat → Nat) (e : LSideEffect) :
    (e.mapSplit f g).map h = e.mapSplit (fun i => h (f i)) (fun i => h (g i)) := by
  cases e <;> simp [LSideEffect.map, LSideEffect.mapSplit]

theorem LSideEffect.mapSplit_congr {f f' g g' : Nat → Nat} (e : LSideEffect)
    (hf : ∀ x ∈ e.operands, f x = f' x) (hg : ∀ x ∈ e.defs, g x = g' x) :
    e.mapSplit f g = e.mapSplit f' g' := by
  cases e with
  | decompose r a bits =>
    have h1 : g r = g' r := hg r (by simp [LSideEffect.defs])
    have h2 : f a = f' a := hf a (by simp [LSideEffect.operands])
    have h3 : bits.map g = bits.map g' :=
      List.map_congr_left (fun b hb => hg b (by simp [LSideEffect.defs, hb]))
    simp [LSideEffect.mapSplit, h1, h2, h3]
  | witnessCall ins outs =>
    have h1 : ins.map f = ins.map f' := List.map_congr_left hf
    have h2 : outs.map g = outs.map g' := List.map_congr_left hg
    simp [LSideEffect.mapSplit, h1, h2]
  | _ =>
    simp only [LSideEffect.operands, LSideEffect.defs, List.mem_cons, List.mem_nil_iff,
      or_false, forall_eq_or_imp, forall_eq] at hf hg
    simp_all [LSideEffect.mapSplit]

theorem LSideEffect.pubs_map (f : Nat → Nat) (e : LSideEffect) :
    (e.map f).pubs = e.pubs.map f := by
  cases e with
  | input r isPub => cases isPub <;> rfl
  | _ => rfl

theorem LSideEffect.pubs_subset_defs {e : LSideEffect} {x : Nat} (h : x ∈ e.pubs) :
    x ∈ e.defs := by
  cases e with
  | input r isPub =>
    cases isPub with
    | true => exact h
    | false => cases h
  | _ => cases h

/-- The materialized emission stream: one entry per *fresh* pure insert (carrying the
`NodeId` the interner assigned) and one per side effect, in emission order. -/
inductive LEvent (F : Type) where
  | pure (res : Nat) (key : LNodeKey F)
  | effect (eff : LSideEffect)

/-- Every `NodeId` an event mentions (result first). -/
def LEvent.ids {F : Type} : LEvent F → List Nat
  | .pure r k => r :: k.operands
  | .effect e => e.operands ++ e.defs

/-- Uniform renaming of every id of an event. -/
def LEvent.map {F : Type} (f : Nat → Nat) : LEvent F → LEvent F
  | .pure r k => .pure (f r) (k.map f)
  | .effect e => .effect (e.map f)

/-- `NodeKey::into_instruction` for the variants the `IRPasses` instruction model
covers (`PoseidonHash`, `IntDiv` and `IntMod` are outside that model). -/
def keyToIRInst? {F : Type} (res : Nat) : LNodeKey F → Option (IRInst F)
  | .const v => some (.const res v)
  | .add a b => some (.add res a b)
  | .sub a b => some (.sub res a b)
  | .mul a b => some (.mul res a b)
  | .div a b => some (.div res a b)
  | .neg a => some (.neg res a)
  | .mux c t f => some (.mux res c t f)
  | .not a => some (.not res a)
  | .and a b => some (.and res a b)
  | .or a b => some (.or res a b)
  | .isEq a b => some (.isEq res a b)
  | .isNeq a b => some (.isNeq res a b)
  | .isLt a b => some (.isLt res a b)
  | .isLe a b => some (.isLe res a b)
  | .isLtBounded a b w => some (.isLtBounded res a b w)
  | .isLeBounded a b w => some (.isLeBounded res a b w)
  | .poseidon _ _ | .intDiv _ _ _ | .intMod _ _ _ => none

/-! ### Syntactic separation of keys -/

/-- Two bounded comparisons with different bit widths are different keys, and a bounded
comparison never collides with the unbounded one or with `IsLeBounded`. -/
theorem nodeKey_width_sep_isLtBounded {F : Type} (a b w₁ w₂ : Nat) (h : w₁ ≠ w₂) :
    (LNodeKey.isLtBounded a b w₁ : LNodeKey F) ≠ .isLtBounded a b w₂ ∧
      (LNodeKey.isLtBounded a b w₁ : LNodeKey F) ≠ .isLt a b ∧
      (LNodeKey.isLtBounded a b w₁ : LNodeKey F) ≠ .isLeBounded a b w₁ ∧
      (LNodeKey.isLeBounded a b w₁ : LNodeKey F) ≠ .isLeBounded a b w₂ := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> intro he <;> cases he <;> exact h rfl

/-- Two integer divisions with different `max_bits` are different keys, and `IntDiv`
never collides with `IntMod` or the field `Div`. -/
theorem nodeKey_width_sep_intDiv {F : Type} (a b w₁ w₂ : Nat) (h : w₁ ≠ w₂) :
    (LNodeKey.intDiv a b w₁ : LNodeKey F) ≠ .intDiv a b w₂ ∧
      (LNodeKey.intDiv a b w₁ : LNodeKey F) ≠ .intMod a b w₁ ∧
      (LNodeKey.intDiv a b w₁ : LNodeKey F) ≠ .div a b ∧
      (LNodeKey.intMod a b w₁ : LNodeKey F) ≠ .intMod a b w₂ := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> intro he <;> cases he <;> exact h rfl

/-- Key equality is exactly component-wise equality for the width-carrying variants. -/
theorem nodeKey_isLtBounded_inj {F : Type} {a b w a' b' w' : Nat}
    (h : (LNodeKey.isLtBounded a b w : LNodeKey F) = .isLtBounded a' b' w') :
    a = a' ∧ b = b' ∧ w = w' := by
  cases h; exact ⟨rfl, rfl, rfl⟩

theorem nodeKey_intDiv_inj {F : Type} {a b w a' b' w' : Nat}
    (h : (LNodeKey.intDiv a b w : LNodeKey F) = .intDiv a' b' w') :
    a = a' ∧ b = b' ∧ w = w' := by
  cases h; exact ⟨rfl, rfl, rfl⟩

/-! ### Constraint semantics -/

section Semantics

variable {p : Nat} [FactPrime p] (H : Fp p → Fp p → Fp p)

/-- Satisfaction of a pure key by a candidate *value* `v` of its result, following the
`IRPasses.SatInst` semantics (implicit constraints included: `rhs ≠ 0` for `div`,
boolean operands for `mux`/`not`/`and`/`or`, range bounds for the bounded comparisons
and the integer division). `H` is the two-to-one Poseidon hash. -/
def satKeyVal (env : Nat → Fp p) (v : Fp p) : LNodeKey (Fp p) → Prop
  | .const c => v = c
  | .add a b => v = env a + env b
  | .sub a b => v = env a - env b
  | .mul a b => v = env a * env b
  | .div a b => env b ≠ 0 ∧ v * env b = env a
  | .neg a => v = -env a
  | .mux c t f => IsBool (env c) ∧ v = env c * (env t - env f) + env f
  | .poseidon l r => v = H (env l) (env r)
  | .not a => IsBool (env a) ∧ v = 1 - env a
  | .and a b => IsBool (env a) ∧ IsBool (env b) ∧ v = env a * env b
  | .or a b => IsBool (env a) ∧ IsBool (env b) ∧ v = env a + env b - env a * env b
  | .isEq a b => v = boolF (env a = env b)
  | .isNeq a b => v = boolF (env a ≠ env b)
  | .isLt a b => v = boolF ((env a).val < (env b).val)
  | .isLe a b => v = boolF ((env a).val ≤ (env b).val)
  | .isLtBounded a b bw =>
      (env a).val < 2 ^ bw ∧ (env b).val < 2 ^ bw ∧ v = boolF ((env a).val < (env b).val)
  | .isLeBounded a b bw =>
      (env a).val < 2 ^ bw ∧ (env b).val < 2 ^ bw ∧ v = boolF ((env a).val ≤ (env b).val)
  | .intDiv a b mb =>
      (env a).val < 2 ^ mb ∧ (env b).val < 2 ^ mb ∧ env b ≠ 0 ∧
        v = Fp.ofNat p ((env a).val / (env b).val)
  | .intMod a b mb =>
      (env a).val < 2 ^ mb ∧ (env b).val < 2 ^ mb ∧ env b ≠ 0 ∧
        v = Fp.ofNat p ((env a).val % (env b).val)

/-- Satisfaction of the pure node `res := k`. -/
def satPureKey (env : Nat → Fp p) (res : Nat) (k : LNodeKey (Fp p)) : Prop :=
  satKeyVal H env (env res) k

/-- Satisfaction of a side effect, through the `IRPasses` instruction semantics.
`Input` and `WitnessCall` only introduce wires and constrain nothing. -/
def satSideEffect (env : Nat → Fp p) : LSideEffect → Prop
  | .input _ _ => True
  | .assertEq r a b => SatInst env (.assertEq r a b)
  | .assert r a => SatInst env (.assert r a)
  | .rangeCheck r a bits => SatInst env (.rangeCheck r a bits)
  | .decompose r a bits => SatInst env (.decompose r a bits bits.length)
  | .witnessCall _ _ => True

/-- Satisfaction of one emitted event. -/
def satEvent (env : Nat → Fp p) : LEvent (Fp p) → Prop
  | .pure r k => satPureKey H env r k
  | .effect e => satSideEffect env e

/-- An assignment satisfies an emission stream when it satisfies every event. -/
def satEvents (env : Nat → Fp p) (es : List (LEvent (Fp p))) : Prop :=
  ∀ e ∈ es, satEvent H env e

theorem satEvents_append (env : Nat → Fp p) (xs ys : List (LEvent (Fp p))) :
    satEvents H env (xs ++ ys) ↔ satEvents H env xs ∧ satEvents H env ys := by
  simp only [satEvents, List.mem_append]
  exact ⟨fun h => ⟨fun e he => h e (Or.inl he), fun e he => h e (Or.inr he)⟩,
    fun h e he => he.elim (h.1 e) (h.2 e)⟩

/-- On the variants the `IRPasses` model covers, `satPureKey` *is* `SatInst` of the
materialized instruction. -/
theorem satPureKey_iff_satInst (env : Nat → Fp p) (res : Nat) (k : LNodeKey (Fp p))
    (i : IRInst (Fp p)) (h : keyToIRInst? res k = some i) :
    satPureKey H env res k ↔ SatInst env i := by
  cases k <;> simp only [keyToIRInst?, Option.some.injEq] at h <;> first
    | (subst h; exact Iff.rfl)
    | cases h

/-- **Functional uniqueness of every pure key.** Two values satisfying the same key
under the same assignment coincide. -/
theorem satKeyVal_unique {env : Nat → Fp p} {v₁ v₂ : Fp p} (k : LNodeKey (Fp p))
    (h₁ : satKeyVal H env v₁ k) (h₂ : satKeyVal H env v₂ k) : v₁ = v₂ := by
  cases k with
  | div a b =>
    exact ((div_spec v₁ h₁.1).mp h₁).trans ((div_spec v₂ h₂.1).mp h₂).symm
  | const c => exact Eq.trans h₁ (Eq.symm h₂)
  | add a b => exact Eq.trans h₁ (Eq.symm h₂)
  | sub a b => exact Eq.trans h₁ (Eq.symm h₂)
  | mul a b => exact Eq.trans h₁ (Eq.symm h₂)
  | neg a => exact Eq.trans h₁ (Eq.symm h₂)
  | poseidon l r => exact Eq.trans h₁ (Eq.symm h₂)
  | isEq a b => exact Eq.trans h₁ (Eq.symm h₂)
  | isNeq a b => exact Eq.trans h₁ (Eq.symm h₂)
  | isLt a b => exact Eq.trans h₁ (Eq.symm h₂)
  | isLe a b => exact Eq.trans h₁ (Eq.symm h₂)
  | mux c t f => exact Eq.trans h₁.2 (Eq.symm h₂.2)
  | not a => exact Eq.trans h₁.2 (Eq.symm h₂.2)
  | and a b => exact Eq.trans h₁.2.2 (Eq.symm h₂.2.2)
  | or a b => exact Eq.trans h₁.2.2 (Eq.symm h₂.2.2)
  | isLtBounded a b w => exact Eq.trans h₁.2.2 (Eq.symm h₂.2.2)
  | isLeBounded a b w => exact Eq.trans h₁.2.2 (Eq.symm h₂.2.2)
  | intDiv a b w => exact Eq.trans h₁.2.2.2 (Eq.symm h₂.2.2.2)
  | intMod a b w => exact Eq.trans h₁.2.2.2 (Eq.symm h₂.2.2.2)

/-- **Every pure `NodeKey` determines its result.** If two wires both satisfy the same
key (all 19 constructors), they carry the same value — the fact that makes
hash-consing two identical keys into a single `NodeId` sound *and* complete. -/
theorem nodeKey_pure_determines_result {env : Nat → Fp p} {r₁ r₂ : Nat}
    (k : LNodeKey (Fp p)) (h₁ : satPureKey H env r₁ k) (h₂ : satPureKey H env r₂ k) :
    env r₁ = env r₂ :=
  satKeyVal_unique H k h₁ h₂

/-- Transport of key satisfaction along an id renaming. -/
theorem satKeyVal_map_congr {e₁ e₂ : Nat → Fp p} {f : Nat → Nat} {v : Fp p}
    (k : LNodeKey (Fp p)) (h : ∀ x ∈ k.operands, e₁ (f x) = e₂ x) :
    satKeyVal H e₁ v (k.map f) ↔ satKeyVal H e₂ v k := by
  cases k <;>
    simp only [LNodeKey.operands, List.mem_cons, List.mem_nil_iff, or_false, forall_eq_or_imp,
      forall_eq] at h <;>
    simp_all [satKeyVal, LNodeKey.map]

/-- Key satisfaction only depends on the operand values. -/
theorem satKeyVal_congr {e₁ e₂ : Nat → Fp p} {v : Fp p} (k : LNodeKey (Fp p))
    (h : ∀ x ∈ k.operands, e₁ x = e₂ x) : satKeyVal H e₁ v k ↔ satKeyVal H e₂ v k := by
  have := satKeyVal_map_congr H (f := fun x => x) (v := v) k h
  rwa [LNodeKey.map_id] at this

theorem bitsOf_map {e₁ e₂ : Nat → Fp p} {f : Nat → Nat} :
    ∀ (bits : List Nat) (n : Nat), (∀ b ∈ bits, e₁ (f b) = e₂ b) →
      (BitsOf e₁ n (bits.map f) ↔ BitsOf e₂ n bits)
  | [], _, _ => Iff.rfl
  | b :: bs, n, h => by
    simp only [List.map_cons, BitsOf]
    rw [h b (by simp), bitsOf_map bs (n / 2) (fun x hx => h x (by simp [hx]))]

/-- Transport of side-effect satisfaction along an id renaming. -/
theorem satSideEffect_map_congr {e₁ e₂ : Nat → Fp p} {f : Nat → Nat} (e : LSideEffect)
    (h : ∀ x ∈ e.operands ++ e.defs, e₁ (f x) = e₂ x) :
    satSideEffect e₁ (e.map f) ↔ satSideEffect e₂ e := by
  cases e with
  | input r isPub => exact Iff.rfl
  | witnessCall ins outs => exact Iff.rfl
  | decompose r a bits =>
    have hr : e₁ (f r) = e₂ r := h r (by simp [LSideEffect.operands, LSideEffect.defs])
    have ha : e₁ (f a) = e₂ a := h a (by simp [LSideEffect.operands, LSideEffect.defs])
    have hb : ∀ b ∈ bits, e₁ (f b) = e₂ b := fun b hb =>
      h b (by simp [LSideEffect.operands, LSideEffect.defs, hb])
    have hall : (∀ b ∈ bits.map f, IsBool (e₁ b)) ↔ (∀ b ∈ bits, IsBool (e₂ b)) := by
      constructor
      · intro hh b hm
        rw [← hb b hm]
        exact hh (f b) (List.mem_map.mpr ⟨b, hm, rfl⟩)
      · intro hh b hm
        obtain ⟨b', hm', rfl⟩ := List.mem_map.mp hm
        rw [hb b' hm']
        exact hh b' hm'
    simp only [LSideEffect.map, LSideEffect.mapSplit, satSideEffect, SatInst,
      List.length_map, hr, ha]
    rw [hall, bitsOf_map bits _ hb]
  | assertEq r a b =>
    simp only [LSideEffect.operands, LSideEffect.defs, List.mem_append, List.mem_cons,
      List.mem_nil_iff, or_false] at h
    simp [LSideEffect.map, LSideEffect.mapSplit, satSideEffect, SatInst,
      h r (Or.inr rfl), h a (Or.inl (Or.inl rfl)), h b (Or.inl (Or.inr rfl))]
  | assert r a =>
    simp only [LSideEffect.operands, LSideEffect.defs, List.mem_append, List.mem_cons,
      List.mem_nil_iff, or_false] at h
    simp [LSideEffect.map, LSideEffect.mapSplit, satSideEffect, SatInst,
      h r (Or.inr rfl), h a (Or.inl rfl)]
  | rangeCheck r a bits =>
    simp only [LSideEffect.operands, LSideEffect.defs, List.mem_append, List.mem_cons,
      List.mem_nil_iff, or_false] at h
    simp [LSideEffect.map, LSideEffect.mapSplit, satSideEffect, SatInst,
      h r (Or.inr rfl), h a (Or.inl rfl)]

/-- Transport of event satisfaction along an id renaming. -/
theorem satEvent_map_congr {e₁ e₂ : Nat → Fp p} {f : Nat → Nat} (ev : LEvent (Fp p))
    (h : ∀ x ∈ ev.ids, e₁ (f x) = e₂ x) :
    satEvent H e₁ (ev.map f) ↔ satEvent H e₂ ev := by
  cases ev with
  | pure r k =>
    show satKeyVal H e₁ (e₁ (f r)) (k.map f) ↔ satKeyVal H e₂ (e₂ r) k
    rw [h r (by simp [LEvent.ids])]
    exact satKeyVal_map_congr H k (fun x hx => h x (by simp [LEvent.ids, hx]))
  | effect e => exact satSideEffect_map_congr e h

/-- Satisfying a renamed event is satisfying the event under the composed assignment. -/
theorem satEvent_map (env : Nat → Fp p) (f : Nat → Nat) (ev : LEvent (Fp p)) :
    satEvent H env (ev.map f) ↔ satEvent H (fun i => env (f i)) ev :=
  satEvent_map_congr H ev (fun _ _ => rfl)

/-- Event satisfaction only depends on the ids the event mentions. -/
theorem satEvent_congr {e₁ e₂ : Nat → Fp p} (ev : LEvent (Fp p))
    (h : ∀ x ∈ ev.ids, e₁ x = e₂ x) : satEvent H e₁ ev ↔ satEvent H e₂ ev := by
  cases ev with
  | pure r k =>
    show satKeyVal H e₁ (e₁ r) k ↔ satKeyVal H e₂ (e₂ r) k
    rw [h r (by simp [LEvent.ids])]
    exact satKeyVal_congr H k (fun x hx => h x (by simp [LEvent.ids, hx]))
  | effect e =>
    have := satSideEffect_map_congr (f := fun x => x) e h
    have hid : e.map (fun x => x) = e := by
      cases e <;> simp [LSideEffect.map, LSideEffect.mapSplit]
    rwa [hid] at this

/-- Two renamings that agree below the watermark `n` are indistinguishable on a stream
whose ids are all below `n`. -/
theorem satEvents_agree {env : Nat → Fp p} {f g : Nat → Nat} {n : Nat}
    {es : List (LEvent (Fp p))} (hl : ∀ e ∈ es, ∀ i ∈ e.ids, i < n)
    (h : ∀ i, i < n → f i = g i) :
    satEvents H (fun i => env (f i)) es ↔ satEvents H (fun i => env (g i)) es := by
  constructor
  · intro hs e he
    exact (satEvent_congr H e (fun x hx => congrArg env (h x (hl e he x hx)))).mp (hs e he)
  · intro hs e he
    exact (satEvent_congr H e (fun x hx => congrArg env (h x (hl e he x hx)))).mpr (hs e he)

/-- **Tier-2 justification.** Field commutativity: a `Mul(Const, Const)` node also
satisfies the operand-swapped key, so keying the eternal table on the normalized pair
`(min a b, max a b)` is sound. -/
theorem mul_cc_tier_sound {env : Nat → Fp p} {a b id : Nat} {va vb : Fp p}
    (_ha : satPureKey H env a (.const va)) (_hb : satPureKey H env b (.const vb))
    (h : satPureKey H env id (.mul a b)) : satPureKey H env id (.mul b a) := by
  show env id = env b * env a
  rw [PrimeField.mul_comm]
  exact h

/-- The value a Tier-2 node carries is the product of the two constants, whichever
operand order was interned first. -/
theorem mul_cc_tier_value {env : Nat → Fp p} {a b id : Nat} {va vb : Fp p}
    (ha : satPureKey H env a (.const va)) (hb : satPureKey H env b (.const vb))
    (h : satPureKey H env id (.mul a b) ∨ satPureKey H env id (.mul b a)) :
    env id = va * vb := by
  have ha' : env a = va := ha
  have hb' : env b = vb := hb
  rcases h with h | h
  · have h' : env id = env a * env b := h
    rw [h', ha', hb']
  · have h' : env id = env b * env a := h
    rw [h', ha', hb', PrimeField.mul_comm]

/-- Commutativity of `Mul` keys without the constness side conditions. -/
theorem satPureKey_mul_swap {env : Nat → Fp p} {a b id : Nat}
    (h : satPureKey H env id (.mul b a)) : satPureKey H env id (.mul a b) := by
  show env id = env a * env b
  rw [PrimeField.mul_comm]
  exact h

end Semantics

/-! ## The 3-tier `NodeInterner` -/

/-- First-match association-list lookup (`HashMap::get` / `IndexMap::get_full`). -/
def lookupId {α : Type} [DecidableEq α] : List (α × Nat) → α → Option Nat
  | [], _ => none
  | (k', id) :: rest, k => if k' = k then some id else lookupId rest k

theorem lookupId_mem {α : Type} [DecidableEq α] {k : α} {id : Nat} :
    ∀ {l : List (α × Nat)}, lookupId l k = some id → (k, id) ∈ l
  | [], h => by simp [lookupId] at h
  | (k', i) :: rest, h => by
    simp only [lookupId] at h
    split at h
    · next hk =>
      cases h
      simp [hk]
    · exact List.mem_cons_of_mem _ (lookupId_mem h)

/-- FIFO eviction of the Tier-3 window (`while nodes.len() > cap { pop_front }`):
keep the `cap` most recent entries; `none` is the eager, unbounded interner. -/
def evict {α : Type} : Option Nat → List α → List α
  | none, w => w
  | some c, w => w.drop (w.length - c)

theorem mem_evict {α : Type} {cap : Option Nat} {l : List α} {x : α}
    (h : x ∈ evict cap l) : x ∈ l := by
  cases cap with
  | none => exact h
  | some c => exact List.mem_of_mem_drop h

theorem evict_map {α β : Type} (f : α → β) (cap : Option Nat) (l : List α) :
    evict cap (l.map f) = (evict cap l).map f := by
  cases cap <;> simp [evict, List.map_drop]

/-- `NodeInterner<F>` (`lysis/src/intern/interner/mod.rs`), restricted to the fields
that determine node ids and the emission stream. The `const_nodes` set of the Rust
struct is exactly the set of ids stored in `constTable`. -/
structure InternerState (F : Type) where
  /-- `next_node_id`: monotonic across pure and opaque ids. -/
  nextId : Nat
  /-- Tier 3: `nodes`, insertion-ordered (oldest first). -/
  window : List (LNodeKey F × Nat)
  /-- Tier 1: eternal `const_table` (`Const(v) ↦ id`). -/
  constTable : List (F × Nat)
  /-- Tier 2: eternal `mul_cc_table`, keyed by `(min a b, max a b)`. -/
  mulCCTable : List ((Nat × Nat) × Nat)
  /-- The emitted topological stream (`timeline` replay / `streaming_output`). -/
  events : List (LEvent F)

/-- `NodeInterner::new`. -/
def InternerState.empty (F : Type) : InternerState F := ⟨0, [], [], [], []⟩

/-- `const_nodes.contains(a)`. -/
def isConstNode {F : Type} (ct : List (F × Nat)) (a : Nat) : Bool :=
  ct.any (fun e => e.2 == a)

/-- Specification of `isConstNode`: `a` is the id of some interned constant. -/
def IsConstId {F : Type} (ct : List (F × Nat)) (a : Nat) : Prop := ∃ v, (v, a) ∈ ct

theorem isConstNode_sound {F : Type} {ct : List (F × Nat)} {a : Nat}
    (h : isConstNode ct a = true) : IsConstId ct a := by
  simp only [isConstNode, List.any_eq_true, beq_iff_eq] at h
  obtain ⟨⟨v, i⟩, hm, hi⟩ := h
  exact ⟨v, by rw [← hi]; exact hm⟩

/-- Symmetric normalization of a `Mul` operand pair (smaller index first). -/
def mulPair (a b : Nat) : Nat × Nat := if a ≤ b then (a, b) else (b, a)

/-- Tier 1 lookup. -/
def tier1 {F : Type} [DecidableEq F] (s : InternerState F) : LNodeKey F → Option Nat
  | .const v => lookupId s.constTable v
  | _ => none

/-- Tier 2 lookup. -/
def tier2 {F : Type} (s : InternerState F) : LNodeKey F → Option Nat
  | .mul a b =>
    if isConstNode s.constTable a && isConstNode s.constTable b then
      lookupId s.mulCCTable (mulPair a b)
    else none
  | _ => none

/-- The three lookups of `intern_pure`, in order: Tier 3, Tier 1, Tier 2. -/
def lookupTiers {F : Type} [DecidableEq F] (s : InternerState F) (k : LNodeKey F) :
    Option Nat :=
  match lookupId s.window k with
  | some id => some id
  | none =>
    match tier1 s k with
    | some id => some id
    | none => tier2 s k

/-- Tier 1 population on a fresh insert. -/
def constInsert {F : Type} (ct : List (F × Nat)) (id : Nat) : LNodeKey F → List (F × Nat)
  | .const v => (v, id) :: ct
  | _ => ct

/-- Tier 2 population on a fresh insert. -/
def mulInsert {F : Type} (s : InternerState F) (id : Nat) :
    LNodeKey F → List ((Nat × Nat) × Nat)
  | .mul a b =>
    if isConstNode s.constTable a && isConstNode s.constTable b then
      (mulPair a b, id) :: s.mulCCTable
    else s.mulCCTable
  | _ => s.mulCCTable

/-- The all-tiers-missed branch of `intern_pure`: mint a fresh id, populate the eternal
tiers, emit the node, insert it in the window and evict the oldest entries. -/
def insertFresh {F : Type} (cap : Option Nat) (s : InternerState F) (k : LNodeKey F) :
    InternerState F :=
  { nextId := s.nextId + 1
    window := evict cap (s.window ++ [(k, s.nextId)])
    constTable := constInsert s.constTable s.nextId k
    mulCCTable := mulInsert s s.nextId k
    events := s.events ++ [.pure s.nextId k] }

/-- `NodeInterner::intern_pure` (`core.rs:12-121`). `cap = none` is the eager interner,
`cap = some c` the streaming interner with a `c`-entry FIFO window. -/
def internPure {F : Type} [DecidableEq F] (cap : Option Nat) (s : InternerState F)
    (k : LNodeKey F) : InternerState F × Nat :=
  match lookupTiers s k with
  | some id => (s, id)
  | none => (insertFresh cap s k, s.nextId)

/-- `NodeInterner::emit_effect` (`core.rs:129-150`). -/
def emitEffect {F : Type} (s : InternerState F) (e : LSideEffect) : InternerState F :=
  { s with events := s.events ++ [.effect e] }

/-- `m` consecutive calls to `NodeInterner::reserve_opaque_id`. -/
def reserveOpaque {F : Type} (m : Nat) (s : InternerState F) : InternerState F :=
  { s with nextId := s.nextId + m }

/-- The un-interned (no-CSE) reference: every pure node gets a fresh id. -/
def rawPure {F : Type} (s : InternerState F) (k : LNodeKey F) : InternerState F × Nat :=
  ({ s with nextId := s.nextId + 1, events := s.events ++ [.pure s.nextId k] }, s.nextId)

theorem internPure_of_hit {F : Type} [DecidableEq F] (cap : Option Nat)
    {s : InternerState F} {k : LNodeKey F} {id : Nat} (h : lookupTiers s k = some id) :
    internPure cap s k = (s, id) := by
  simp [internPure, h]

theorem internPure_of_miss {F : Type} [DecidableEq F] (cap : Option Nat)
    {s : InternerState F} {k : LNodeKey F} (h : lookupTiers s k = none) :
    internPure cap s k = (insertFresh cap s k, s.nextId) := by
  simp [internPure, h]

/-- The interner invariant. -/
structure InternerInv {F : Type} (s : InternerState F) : Prop where
  /-- Tier 3 entries point at an emitted node with that exact key. -/
  window_ok : ∀ k id, (k, id) ∈ s.window → id < s.nextId ∧ LEvent.pure id k ∈ s.events
  /-- Tier 1 entries point at an emitted `Const` node. -/
  const_ok : ∀ v id, (v, id) ∈ s.constTable →
    id < s.nextId ∧ LEvent.pure id (.const v) ∈ s.events
  /-- Tier 2 entries are normalized, relate two constant nodes, and point at an emitted
  `Mul` node over those operands in one of the two orders. -/
  mulcc_ok : ∀ a b id, ((a, b), id) ∈ s.mulCCTable →
    a ≤ b ∧ IsConstId s.constTable a ∧ IsConstId s.constTable b ∧ id < s.nextId ∧
      (LEvent.pure id (.mul a b) ∈ s.events ∨ LEvent.pure id (.mul b a) ∈ s.events)
  /-- Every id mentioned in the stream has been allocated. -/
  bounded : ∀ e ∈ s.events, ∀ i ∈ e.ids, i < s.nextId
  /-- The stream is topological: a pure node only reads strictly earlier ids. -/
  topo : ∀ id k, LEvent.pure id k ∈ s.events → ∀ x ∈ k.operands, x < id
  /-- Pure result ids are unique — strictly increasing along the stream. -/
  unique : s.events.Pairwise (fun e₁ e₂ =>
    ∀ r₁ k₁ r₂ k₂, e₁ = LEvent.pure r₁ k₁ → e₂ = LEvent.pure r₂ k₂ → r₁ < r₂)

theorem internerInv_empty (F : Type) : InternerInv (InternerState.empty F) :=
  ⟨fun _ _ h => (by cases h), fun _ _ h => (by cases h), fun _ _ _ h => (by cases h),
    fun _ h => (by cases h), fun _ _ h => (by cases h), List.Pairwise.nil⟩

theorem mem_constInsert {F : Type} {ct : List (F × Nat)} {id : Nat} {k : LNodeKey F}
    {v : F} {i : Nat} (h : (v, i) ∈ constInsert ct id k) :
    (v, i) ∈ ct ∨ (k = .const v ∧ i = id) := by
  cases k with
  | const c =>
    rcases List.mem_cons.mp h with h | h
    · obtain ⟨rfl, rfl⟩ := Prod.mk.inj h
      exact Or.inr ⟨rfl, rfl⟩
    · exact Or.inl h
  | _ => exact Or.inl h

theorem constInsert_mono {F : Type} {ct : List (F × Nat)} (id : Nat) (k : LNodeKey F)
    {e : F × Nat} (h : e ∈ ct) : e ∈ constInsert ct id k := by
  cases k with
  | const c => exact List.mem_cons_of_mem _ h
  | _ => exact h

theorem isConstId_constInsert {F : Type} {ct : List (F × Nat)} (id : Nat) (k : LNodeKey F)
    {a : Nat} (h : IsConstId ct a) : IsConstId (constInsert ct id k) a := by
  obtain ⟨v, hv⟩ := h
  exact ⟨v, constInsert_mono id k hv⟩

theorem mem_mulInsert {F : Type} {s : InternerState F} {id : Nat} {k : LNodeKey F}
    {e : (Nat × Nat) × Nat} (h : e ∈ mulInsert s id k) :
    e ∈ s.mulCCTable ∨ ∃ a b, k = .mul a b ∧ IsConstId s.constTable a ∧
      IsConstId s.constTable b ∧ e = (mulPair a b, id) := by
  cases k with
  | mul a b =>
    simp only [mulInsert] at h
    split at h
    · next hc =>
      rw [Bool.and_eq_true] at hc
      rcases List.mem_cons.mp h with h | h
      · exact Or.inr ⟨a, b, rfl, isConstNode_sound hc.1, isConstNode_sound hc.2, h⟩
      · exact Or.inl h
    · exact Or.inl h
  | _ => exact Or.inl h

/-- A fresh insert (with optional FIFO eviction) preserves the invariant. -/
theorem insertFresh_preserves_inv {F : Type} (cap : Option Nat) {s : InternerState F}
    (hinv : InternerInv s) {k : LNodeKey F} (hk : ∀ x ∈ k.operands, x < s.nextId) :
    InternerInv (insertFresh cap s k) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro k' id hm
    have hm' : (k', id) ∈ s.window ++ [(k, s.nextId)] := mem_evict hm
    show id < s.nextId + 1 ∧ LEvent.pure id k' ∈ s.events ++ [.pure s.nextId k]
    rcases List.mem_append.mp hm' with h | h
    · obtain ⟨h1, h2⟩ := hinv.window_ok k' id h
      exact ⟨Nat.lt_succ_of_lt h1, List.mem_append_left _ h2⟩
    · obtain ⟨rfl, rfl⟩ := Prod.mk.inj (List.mem_singleton.mp h)
      exact ⟨Nat.lt_succ_self _, List.mem_append_right _ (List.mem_singleton.mpr rfl)⟩
  · intro v id hm
    have hm' : (v, id) ∈ constInsert s.constTable s.nextId k := hm
    show id < s.nextId + 1 ∧ LEvent.pure id (.const v) ∈ s.events ++ [.pure s.nextId k]
    rcases mem_constInsert hm' with h | ⟨hk', hid⟩
    · obtain ⟨h1, h2⟩ := hinv.const_ok v id h
      exact ⟨Nat.lt_succ_of_lt h1, List.mem_append_left _ h2⟩
    · subst hk' hid
      exact ⟨Nat.lt_succ_self _, List.mem_append_right _ (List.mem_singleton.mpr rfl)⟩
  · intro a b id hm
    have hm' : ((a, b), id) ∈ mulInsert s s.nextId k := hm
    show a ≤ b ∧ IsConstId (constInsert s.constTable s.nextId k) a ∧
      IsConstId (constInsert s.constTable s.nextId k) b ∧ id < s.nextId + 1 ∧
      (LEvent.pure id (.mul a b) ∈ s.events ++ [.pure s.nextId k] ∨
        LEvent.pure id (.mul b a) ∈ s.events ++ [.pure s.nextId k])
    rcases mem_mulInsert hm' with h | ⟨a', b', hk', ha', hb', he⟩
    · obtain ⟨h1, h2, h3, h4, h5⟩ := hinv.mulcc_ok a b id h
      exact ⟨h1, isConstId_constInsert _ _ h2, isConstId_constInsert _ _ h3,
        Nat.lt_succ_of_lt h4,
        h5.imp (List.mem_append_left _) (List.mem_append_left _)⟩
    · subst hk'
      obtain ⟨hp, hid⟩ := Prod.mk.inj he
      subst hid
      have hnew : LEvent.pure s.nextId (LNodeKey.mul a' b') ∈
          s.events ++ [LEvent.pure s.nextId (LNodeKey.mul a' b')] :=
        List.mem_append_right _ (List.mem_singleton.mpr rfl)
      by_cases hle : a' ≤ b'
      · rw [mulPair, ite_pos_eq hle] at hp
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj hp
        exact ⟨hle, isConstId_constInsert _ _ ha', isConstId_constInsert _ _ hb',
          Nat.lt_succ_self _, Or.inl hnew⟩
      · rw [mulPair, ite_neg_eq hle] at hp
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj hp
        exact ⟨Nat.le_of_lt (Nat.lt_of_not_le hle), isConstId_constInsert _ _ hb',
          isConstId_constInsert _ _ ha', Nat.lt_succ_self _, Or.inr hnew⟩
  · intro e he i hi
    have he' : e ∈ s.events ++ [.pure s.nextId k] := he
    show i < s.nextId + 1
    rcases List.mem_append.mp he' with h | h
    · exact Nat.lt_succ_of_lt (hinv.bounded e h i hi)
    · rw [List.mem_singleton.mp h] at hi
      rcases List.mem_cons.mp hi with h' | h'
      · rw [h']; exact Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (hk i h')
  · intro id k' hm x hx
    have hm' : LEvent.pure id k' ∈ s.events ++ [.pure s.nextId k] := hm
    rcases List.mem_append.mp hm' with h | h
    · exact hinv.topo id k' h x hx
    · obtain ⟨rfl, rfl⟩ := LEvent.pure.inj (List.mem_singleton.mp h)
      exact hk x hx
  · show (s.events ++ [LEvent.pure s.nextId k]).Pairwise _
    refine List.pairwise_append.mpr ⟨hinv.unique, List.pairwise_singleton _ _, ?_⟩
    intro e₁ h₁ e₂ h₂ r₁ k₁ r₂ k₂ he₁ he₂
    rw [List.mem_singleton.mp h₂] at he₂
    obtain ⟨hr, _⟩ := LEvent.pure.inj he₂
    rw [← hr]
    exact hinv.bounded e₁ h₁ r₁ (by rw [he₁]; simp [LEvent.ids])

/-- **`intern_pure` preserves the invariant** on every path: Tier 3 hit, Tier 1 hit,
Tier 2 symmetric hit, or fresh miss (with FIFO eviction when `cap = some c`). -/
theorem internPure_preserves_inv {F : Type} [DecidableEq F] (cap : Option Nat)
    {s : InternerState F} (hinv : InternerInv s) {k : LNodeKey F}
    (hk : ∀ x ∈ k.operands, x < s.nextId) : InternerInv (internPure cap s k).1 := by
  cases h : lookupTiers s k with
  | some id => rw [internPure_of_hit cap h]; exact hinv
  | none => rw [internPure_of_miss cap h]; exact insertFresh_preserves_inv cap hinv hk

/-- `reserve_opaque_id` (any number of times) preserves the invariant. -/
theorem reserveOpaque_preserves_inv {F : Type} (m : Nat) {s : InternerState F}
    (hinv : InternerInv s) : InternerInv (reserveOpaque m s) :=
  ⟨fun k id h => ⟨Nat.lt_of_lt_of_le (hinv.window_ok k id h).1 (Nat.le_add_right _ _),
      (hinv.window_ok k id h).2⟩,
    fun v id h => ⟨Nat.lt_of_lt_of_le (hinv.const_ok v id h).1 (Nat.le_add_right _ _),
      (hinv.const_ok v id h).2⟩,
    fun a b id h =>
      have h' := hinv.mulcc_ok a b id h
      ⟨h'.1, h'.2.1, h'.2.2.1, Nat.lt_of_lt_of_le h'.2.2.2.1 (Nat.le_add_right _ _),
        h'.2.2.2.2⟩,
    fun e he i hi => Nat.lt_of_lt_of_le (hinv.bounded e he i hi) (Nat.le_add_right _ _),
    hinv.topo, hinv.unique⟩

/-- `emit_effect` preserves the invariant as long as the effect only mentions
allocated ids (its outputs having been reserved up-front). -/
theorem emitEffect_preserves_inv {F : Type} {s : InternerState F} (hinv : InternerInv s)
    {e : LSideEffect} (he : ∀ i ∈ e.operands ++ e.defs, i < s.nextId) :
    InternerInv (emitEffect s e) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro k id h
    exact ⟨(hinv.window_ok k id h).1, List.mem_append_left _ (hinv.window_ok k id h).2⟩
  · intro v id h
    exact ⟨(hinv.const_ok v id h).1, List.mem_append_left _ (hinv.const_ok v id h).2⟩
  · intro a b id h
    have h' := hinv.mulcc_ok a b id h
    exact ⟨h'.1, h'.2.1, h'.2.2.1, h'.2.2.2.1,
      h'.2.2.2.2.imp (List.mem_append_left _) (List.mem_append_left _)⟩
  · intro ev hev i hi
    have hev' : ev ∈ s.events ++ [.effect e] := hev
    rcases List.mem_append.mp hev' with h | h
    · exact hinv.bounded ev h i hi
    · rw [List.mem_singleton.mp h] at hi
      exact he i hi
  · intro id k hm x hx
    have hm' : LEvent.pure id k ∈ s.events ++ [.effect e] := hm
    rcases List.mem_append.mp hm' with h | h
    · exact hinv.topo id k h x hx
    · cases List.mem_singleton.mp h
  · show (s.events ++ [LEvent.effect e]).Pairwise _
    refine List.pairwise_append.mpr ⟨hinv.unique, List.pairwise_singleton _ _, ?_⟩
    intro e₁ _ e₂ h₂ r₁ k₁ r₂ k₂ _ he₂
    rw [List.mem_singleton.mp h₂] at he₂
    cases he₂

theorem tier1_sound {F : Type} [DecidableEq F] {s : InternerState F} {k : LNodeKey F}
    {id : Nat} (h : tier1 s k = some id) : ∃ v, k = .const v ∧ (v, id) ∈ s.constTable := by
  cases k with
  | const v => exact ⟨v, rfl, lookupId_mem h⟩
  | _ => simp [tier1] at h

theorem tier2_sound {F : Type} {s : InternerState F} {k : LNodeKey F} {id : Nat}
    (h : tier2 s k = some id) : ∃ a b, k = .mul a b ∧ (mulPair a b, id) ∈ s.mulCCTable := by
  cases k with
  | mul a b =>
    simp only [tier2] at h
    split at h
    · exact ⟨a, b, rfl, lookupId_mem h⟩
    · cases h
  | _ => simp [tier2] at h

/-- **Structural soundness of a hit.** Whatever tier answers, the returned id is an
already-emitted node whose key is the requested one — up to the operand swap of the
symmetric Tier 2. -/
theorem lookupTiers_sound {F : Type} [DecidableEq F] {s : InternerState F}
    (hinv : InternerInv s) {k : LNodeKey F} {id : Nat} (h : lookupTiers s k = some id) :
    id < s.nextId ∧ (LEvent.pure id k ∈ s.events ∨
      ∃ a b, k = .mul a b ∧ LEvent.pure id (.mul b a) ∈ s.events) := by
  unfold lookupTiers at h
  split at h
  · next i hw =>
    have hi := Option.some.inj h
    subst hi
    obtain ⟨h1, h2⟩ := hinv.window_ok k i (lookupId_mem hw)
    exact ⟨h1, Or.inl h2⟩
  · split at h
    · next i h1 =>
      have hi := Option.some.inj h
      subst hi
      obtain ⟨v, rfl, hm⟩ := tier1_sound h1
      obtain ⟨h2, h3⟩ := hinv.const_ok v i hm
      exact ⟨h2, Or.inl h3⟩
    · obtain ⟨a, b, rfl, hm⟩ := tier2_sound h
      by_cases hle : a ≤ b
      · rw [mulPair, ite_pos_eq hle] at hm
        obtain ⟨_, _, _, h4, h5⟩ := hinv.mulcc_ok a b id hm
        exact ⟨h4, h5.imp (fun h' => h') (fun h' => ⟨a, b, rfl, h'⟩)⟩
      · rw [mulPair, ite_neg_eq hle] at hm
        obtain ⟨_, _, _, h4, h5⟩ := hinv.mulcc_ok b a id hm
        exact ⟨h4, h5.symm.imp (fun h' => h') (fun h' => ⟨a, b, rfl, h'⟩)⟩

/-- The id returned by `intern_pure` is always allocated afterwards. -/
theorem internPure_id_lt {F : Type} [DecidableEq F] (cap : Option Nat)
    {s : InternerState F} (hinv : InternerInv s) (k : LNodeKey F) :
    (internPure cap s k).2 < (internPure cap s k).1.nextId := by
  cases h : lookupTiers s k with
  | some id => rw [internPure_of_hit cap h]; exact (lookupTiers_sound hinv h).1
  | none => rw [internPure_of_miss cap h]; exact Nat.lt_succ_self _

/-! ### Interning strategies -/

/-- The single-probe eager fast path (`window_size.is_none()` with one
`IndexMap::entry` probe): Tier 3 only, never evicting, eternal tiers neither consulted
nor populated. -/
def internPureEager {F : Type} [DecidableEq F] (s : InternerState F) (k : LNodeKey F) :
    InternerState F × Nat :=
  match lookupId s.window k with
  | some id => (s, id)
  | none =>
    ({ s with nextId := s.nextId + 1, window := s.window ++ [(k, s.nextId)],
              events := s.events ++ [.pure s.nextId k] }, s.nextId)

/-- The streaming path with a *saturating* Tier 2: once `mul_cc_table` holds `mulCap`
entries (`MUL_CC_TIER_CAP`), further `Mul(Const, Const)` nodes are simply not
recorded. -/
def internPureCapped {F : Type} [DecidableEq F] (cap : Option Nat) (mulCap : Nat)
    (s : InternerState F) (k : LNodeKey F) : InternerState F × Nat :=
  match lookupTiers s k with
  | some id => (s, id)
  | none =>
    ({ insertFresh cap s k with
        mulCCTable := if s.mulCCTable.length < mulCap then mulInsert s s.nextId k
          else s.mulCCTable }, s.nextId)

/-- What the equisatisfiability proof needs from a pure-node strategy: on every call
it either *reuses* an already-emitted node carrying the requested key (up to the
Tier-2 operand swap) without touching the state, or it *mints* the next id, emits
exactly that node, and re-establishes the invariant. -/
def GoodIntern {F : Type} (f : InternerState F → LNodeKey F → InternerState F × Nat) : Prop :=
  ∀ s k, InternerInv s → (∀ x ∈ k.operands, x < s.nextId) →
    (∃ id, f s k = (s, id) ∧ id < s.nextId ∧
      (LEvent.pure id k ∈ s.events ∨
        ∃ a b, k = .mul a b ∧ LEvent.pure id (.mul b a) ∈ s.events)) ∨
    ((f s k).2 = s.nextId ∧ InternerInv (f s k).1 ∧ (f s k).1.nextId = s.nextId + 1 ∧
      (f s k).1.events = s.events ++ [.pure s.nextId k])

/-- The 3-tier interner, eager or windowed with any capacity, is a good strategy. -/
theorem internPure_good {F : Type} [DecidableEq F] (cap : Option Nat) :
    GoodIntern (internPure (F := F) cap) := by
  intro s k hinv hk
  cases h : lookupTiers s k with
  | some id =>
    exact Or.inl ⟨id, internPure_of_hit cap h, (lookupTiers_sound hinv h).1,
      (lookupTiers_sound hinv h).2⟩
  | none =>
    rw [internPure_of_miss cap h]
    exact Or.inr ⟨rfl, insertFresh_preserves_inv cap hinv hk, rfl, rfl⟩

/-- The eager single-probe fast path is a good strategy. -/
theorem internPureEager_good {F : Type} [DecidableEq F] :
    GoodIntern (internPureEager (F := F)) := by
  intro s k hinv hk
  unfold internPureEager
  split
  · next id hw =>
    obtain ⟨h1, h2⟩ := hinv.window_ok k id (lookupId_mem hw)
    exact Or.inl ⟨id, rfl, h1, Or.inl h2⟩
  · have h' := insertFresh_preserves_inv none hinv hk
    refine Or.inr ⟨rfl, ⟨h'.window_ok, ?_, ?_, h'.bounded, h'.topo, h'.unique⟩, rfl, rfl⟩
    · intro v id hm
      obtain ⟨h1, h2⟩ := hinv.const_ok v id hm
      exact ⟨Nat.lt_succ_of_lt h1, List.mem_append_left _ h2⟩
    · intro a b id hm
      obtain ⟨h1, h2, h3, h4, h5⟩ := hinv.mulcc_ok a b id hm
      exact ⟨h1, h2, h3, Nat.lt_succ_of_lt h4,
        h5.imp (List.mem_append_left _) (List.mem_append_left _)⟩

/-- The streaming path with a saturating Tier 2 is a good strategy. -/
theorem internPureCapped_good {F : Type} [DecidableEq F] (cap : Option Nat) (mulCap : Nat) :
    GoodIntern (internPureCapped (F := F) cap mulCap) := by
  intro s k hinv hk
  unfold internPureCapped
  split
  · next id h =>
    exact Or.inl ⟨id, rfl, (lookupTiers_sound hinv h).1, (lookupTiers_sound hinv h).2⟩
  · have h' := insertFresh_preserves_inv cap hinv hk
    refine Or.inr ⟨rfl, ⟨h'.window_ok, h'.const_ok, ?_, h'.bounded, h'.topo, h'.unique⟩,
      rfl, rfl⟩
    intro a b id hm
    by_cases hc : s.mulCCTable.length < mulCap
    · exact h'.mulcc_ok a b id (by
        have hm' : ((a, b), id) ∈
            (if s.mulCCTable.length < mulCap then mulInsert s s.nextId k
              else s.mulCCTable) := hm
        rw [ite_pos_eq hc] at hm'
        exact hm')
    · have hm' : ((a, b), id) ∈
          (if s.mulCCTable.length < mulCap then mulInsert s s.nextId k
            else s.mulCCTable) := hm
      rw [ite_neg_eq hc] at hm'
      obtain ⟨h1, h2, h3, h4, h5⟩ := hinv.mulcc_ok a b id hm'
      exact ⟨h1, isConstId_constInsert _ _ h2, isConstId_constInsert _ _ h3,
        Nat.lt_succ_of_lt h4, h5.imp (List.mem_append_left _) (List.mem_append_left _)⟩

section InternerSemantics

variable {p : Nat} [FactPrime p] (H : Fp p → Fp p → Fp p)

/-- A reused node satisfies the requested key in every solution of the stream. -/
theorem reuse_sound {es : List (LEvent (Fp p))} {k : LNodeKey (Fp p)} {id : Nat}
    (h : LEvent.pure id k ∈ es ∨ ∃ a b, k = .mul a b ∧ LEvent.pure id (.mul b a) ∈ es)
    (env : Nat → Fp p) (hs : satEvents H env es) : satPureKey H env id k := by
  rcases h with hm | ⟨a, b, rfl, hm⟩
  · exact hs _ hm
  · exact satPureKey_mul_swap H (hs _ hm)

/-- **Semantic soundness of a hit**: in every assignment satisfying the stream, the
reused id already satisfies the requested key. -/
theorem internPure_hit_sound {s : InternerState (Fp p)} (hinv : InternerInv s)
    {k : LNodeKey (Fp p)} {id : Nat} (h : lookupTiers s k = some id)
    (env : Nat → Fp p) (hs : satEvents H env s.events) : satPureKey H env id k :=
  reuse_sound H (lookupTiers_sound hinv h).2 env hs

/-- **Hash-consing a hit is sound and complete.** When `intern_pure` answers from any
tier (Tier 3 window, Tier 1 constants, Tier 2 symmetric products — eager or windowed),
reusing the returned `id` is equisatisfiable with emitting a fresh copy
`pure freshId k`:

* (sound) every solution of the stream extends to a solution of the stream with the
  fresh copy, changing only the fresh wire, which takes the reused wire's value;
* (complete) every solution of the stream with the fresh copy solves the original
  stream and *forces* the fresh wire to equal the reused one. -/
theorem internPure_hit_sound_complete (cap : Option Nat) {s : InternerState (Fp p)}
    (hinv : InternerInv s) {k : LNodeKey (Fp p)} {id : Nat}
    (hk : ∀ x ∈ k.operands, x < s.nextId) (hhit : lookupTiers s k = some id) :
    internPure cap s k = (s, id) ∧
      (∀ env, satEvents H env s.events →
        satEvents H (updEnv env s.nextId (env id)) (s.events ++ [.pure s.nextId k])) ∧
      (∀ env, satEvents H env (s.events ++ [.pure s.nextId k]) →
        satEvents H env s.events ∧ env s.nextId = env id) := by
  refine ⟨internPure_of_hit cap hhit, ?_, ?_⟩
  · intro env hs
    have hne : ∀ x, x < s.nextId → updEnv env s.nextId (env id) x = env x :=
      fun x hx => updEnv_of_ne (Nat.ne_of_lt hx)
    rw [satEvents_append]
    constructor
    · intro e he
      exact (satEvent_congr H e (fun x hx => hne x (hinv.bounded e he x hx))).mpr (hs e he)
    · intro e he
      rw [List.mem_singleton.mp he]
      show satKeyVal H (updEnv env s.nextId (env id)) (updEnv env s.nextId (env id) s.nextId) k
      have hself : updEnv env s.nextId (env id) s.nextId = env id := by simp [updEnv]
      rw [hself]
      exact (satKeyVal_congr H k (fun x hx => hne x (hk x hx))).mpr
        (internPure_hit_sound H hinv hhit env hs)
  · intro env hs
    rw [satEvents_append] at hs
    refine ⟨hs.1, ?_⟩
    have h1 : satPureKey H env s.nextId k := hs.2 _ (List.mem_singleton.mpr rfl)
    exact nodeKey_pure_determines_result H k h1 (internPure_hit_sound H hinv hhit env hs.1)

end InternerSemantics

/-! ### Lazy `NodeMeta.hash` -/

/-- The Tier-3 map as the Rust code stores it today: `key ↦ NodeMeta { id, hash }`,
the hash being computed eagerly at insertion time. -/
def annotateHash {F : Type} (hash : LNodeKey F → Nat) (w : List (LNodeKey F × Nat)) :
    List (LNodeKey F × Nat × Nat) :=
  w.map (fun e => (e.1, e.2, hash e.1))

/-- `NodeInterner::hash_of` on the eager representation: read the cached field. -/
def eagerHashOf {F : Type} (w : List (LNodeKey F × Nat × Nat)) (id : Nat) : Option Nat :=
  (w.find? (fun e => e.2.1 == id)).map (fun e => e.2.2)

/-- `hash_of` without `NodeMeta.hash`: recompute from the stored key (`key_of`). -/
def lazyHashOf {F : Type} (hash : LNodeKey F → Nat) (w : List (LNodeKey F × Nat))
    (id : Nat) : Option Nat :=
  (w.find? (fun e => e.2 == id)).map (fun e => hash e.1)

/-- The eager representation is maintained by insertion and FIFO eviction: storing
`(id, hash k)` at insertion time and then evicting is the annotation of the lazy
window after the same insertion and eviction. -/
theorem annotateHash_insert_evict {F : Type} (hash : LNodeKey F → Nat) (cap : Option Nat)
    (w : List (LNodeKey F × Nat)) (k : LNodeKey F) (id : Nat) :
    evict cap (annotateHash hash w ++ [(k, id, hash k)]) =
      annotateHash hash (evict cap (w ++ [(k, id)])) := by
  have h : annotateHash hash w ++ [(k, id, hash k)] = annotateHash hash (w ++ [(k, id)]) := by
    simp [annotateHash]
  rw [h]
  exact evict_map _ cap _

/-- **Dropping `NodeMeta.hash` is unobservable.** Computing `hash(k)` lazily from the
stored key gives exactly the value the eager interner cached at insertion time. -/
theorem interner_lazy_hash_obs_equiv {F : Type} (hash : LNodeKey F → Nat)
    (w : List (LNodeKey F × Nat)) (id : Nat) :
    eagerHashOf (annotateHash hash w) id = lazyHashOf hash w id := by
  induction w with
  | nil => rfl
  | cons e rest ih =>
    simp only [eagerHashOf, lazyHashOf, annotateHash, List.map_cons, List.find?_cons] at ih ⊢
    cases hc : e.2 == id with
    | true => rfl
    | false => exact ih

/-- The same statement on a whole interner state, after any `intern_pure`. -/
theorem interner_lazy_hash_obs_equiv_internPure {F : Type} [DecidableEq F]
    (hash : LNodeKey F → Nat) (cap : Option Nat) (s : InternerState F) (k : LNodeKey F)
    (id : Nat) :
    eagerHashOf (annotateHash hash (internPure cap s k).1.window) id =
      lazyHashOf hash (internPure cap s k).1.window id :=
  interner_lazy_hash_obs_equiv hash _ id

/-! ### Abstract command sequences and streaming equisatisfiability -/

/-- An abstract Lysis command. Operands are *register indices* (the executor's
registers hold `NodeId`s), so the same command sequence can be run through interners
that assign different ids.

* `pure k`: resolve the operand registers, `intern_pure`, bind the result to a new
  register.
* `effect e m`: reserve `m` fresh opaque ids, then `emit_effect`; the operand fields
  of the template `e` are register indices and its result fields are offsets into the
  freshly reserved block. Every reserved id is bound to a new register. -/
inductive LOp (F : Type) where
  | pure (k : LNodeKey F)
  | effect (e : LSideEffect) (m : Nat)

/-- The block of `m` consecutive ids starting at `base`. -/
def block (base m : Nat) : List Nat := (List.range m).map (fun o => base + o)

theorem mem_block {base m r : Nat} (h : r ∈ block base m) : r < base + m := by
  obtain ⟨o, ho, rfl⟩ := List.mem_map.mp h
  exact Nat.add_lt_add_left (List.mem_range.mp ho) _

/-- Executor state: the interner, the register file, and the public-input wires. -/
structure ExecState (F : Type) where
  st : InternerState F
  regs : List Nat
  pubs : List Nat

/-- The initial executor state. -/
def ExecState.init (F : Type) : ExecState F := ⟨InternerState.empty F, [], []⟩

/-- One command, parameterized by the pure-node strategy `intern`. Commands that read
an unbound register or define a result outside their reserved block are rejected
(skipped), as bytecode validation does. -/
def execOp {F : Type} (intern : InternerState F → LNodeKey F → InternerState F × Nat)
    (x : ExecState F) : LOp F → ExecState F
  | .pure k =>
    if ∀ i ∈ k.operands, i < x.regs.length then
      { st := (intern x.st (k.map (fun i => x.regs.getD i 0))).1
        regs := x.regs ++ [(intern x.st (k.map (fun i => x.regs.getD i 0))).2]
        pubs := x.pubs }
    else x
  | .effect e m =>
    if (∀ i ∈ e.operands, i < x.regs.length) ∧ (∀ o ∈ e.defs, o < m) then
      { st := emitEffect (reserveOpaque m x.st)
          (e.mapSplit (fun i => x.regs.getD i 0) (fun o => x.st.nextId + o))
        regs := x.regs ++ block x.st.nextId m
        pubs := x.pubs ++
          (e.mapSplit (fun i => x.regs.getD i 0) (fun o => x.st.nextId + o)).pubs }
    else x

/-- Run a command sequence from the empty state. -/
def exec {F : Type} (intern : InternerState F → LNodeKey F → InternerState F × Nat)
    (ops : List (LOp F)) : ExecState F :=
  ops.foldl (execOp intern) (ExecState.init F)

theorem getD_map_lt (σ : Nat → Nat) :
    ∀ (l : List Nat) (i : Nat), i < l.length → (l.map σ).getD i 0 = σ (l.getD i 0)
  | [], _, h => absurd h (Nat.not_lt_zero _)
  | _ :: _, 0, _ => by simp
  | _ :: l, i + 1, h => by
    simpa using getD_map_lt σ l i (Nat.lt_of_succ_lt_succ h)

theorem getD_mem_lt : ∀ (l : List Nat) (i : Nat), i < l.length → l.getD i 0 ∈ l
  | [], _, h => absurd h (Nat.not_lt_zero _)
  | _ :: _, 0, _ => by simp
  | a :: l, i + 1, h => by
    have := getD_mem_lt l i (Nat.lt_of_succ_lt_succ h)
    simpa using Or.inr this

/-- Shift the ids at or above the watermark `a` to the block starting at `b`. -/
def shift (σ : Nat → Nat) (a b : Nat) : Nat → Nat :=
  fun i => if a ≤ i then b + (i - a) else σ i

theorem shift_lt {σ : Nat → Nat} {a b i : Nat} (h : i < a) : shift σ a b i = σ i := by
  simp [shift, Nat.not_le.mpr h]

theorem shift_ge {σ : Nat → Nat} {a b i : Nat} (h : a ≤ i) :
    shift σ a b i = b + (i - a) := by
  simp [shift, h]

/-- Send the single id `a` to `b`. -/
def pointUpd (σ : Nat → Nat) (a b : Nat) : Nat → Nat := fun i => if i = a then b else σ i

theorem pointUpd_self (σ : Nat → Nat) (a b : Nat) : pointUpd σ a b a = b := by
  simp [pointUpd]

theorem pointUpd_ne {σ : Nat → Nat} {a b i : Nat} (h : i ≠ a) : pointUpd σ a b i = σ i := by
  simp [pointUpd, h]

theorem block_map_shift (σ : Nat → Nat) (a b m : Nat) :
    (block a m).map (shift σ a b) = block b m := by
  simp only [block, List.map_map]
  apply List.map_congr_left
  intro o _
  show shift σ a b (a + o) = b + o
  rw [shift_ge (Nat.le_add_right _ _), Nat.add_sub_cancel_left]

theorem map_agree {f g : Nat → Nat} {n : Nat} {l : List Nat} (hl : ∀ r ∈ l, r < n)
    (h : ∀ i, i < n → f i = g i) : l.map f = l.map g :=
  List.map_congr_left (fun r hr => h r (hl r hr))

section Streaming

variable {p : Nat} [FactPrime p] (H : Fp p → Fp p → Fp p)

/-- The simulation between an interned run `x` and the un-interned run `y` of the same
commands. `σ` sends each un-interned id to the interned id it was collapsed into; `τ`
picks, for each interned id, one un-interned representative. -/
structure SimData (x y : ExecState (Fp p)) (σ τ : Nat → Nat) : Prop where
  inv : InternerInv x.st
  regs_eq : x.regs = y.regs.map σ
  pubs_eq : x.pubs = y.pubs.map σ
  regs_lt : ∀ r ∈ y.regs, r < y.st.nextId
  pubs_lt : ∀ r ∈ y.pubs, r < y.st.nextId
  ev_lt : ∀ e ∈ y.st.events, ∀ i ∈ e.ids, i < y.st.nextId
  sig_lt : ∀ i, i < y.st.nextId → σ i < x.st.nextId
  /-- Soundness of collapsing: an interned solution, read through `σ`, solves the
  un-interned stream. -/
  fwd : ∀ env, satEvents H env x.st.events → satEvents H (fun i => env (σ i)) y.st.events
  /-- Completeness of collapsing: an un-interned solution, read through `τ`, solves the
  interned stream, and all un-interned ids collapsed together carry the same value. -/
  bwd : ∀ env, satEvents H env y.st.events →
    satEvents H (fun i => env (τ i)) x.st.events ∧
      ∀ i, i < y.st.nextId → env (τ (σ i)) = env i

/-- Existence of a simulation. -/
def Sim (x y : ExecState (Fp p)) : Prop := ∃ σ τ, SimData H x y σ τ

theorem sim_init : Sim H (ExecState.init (Fp p)) (ExecState.init (Fp p)) :=
  ⟨fun i => i, fun i => i,
    ⟨internerInv_empty _, rfl, rfl, fun _ h => (by cases h), fun _ h => (by cases h),
      fun _ h => (by cases h), fun _ h => absurd h (Nat.not_lt_zero _),
      fun _ _ _ h => (by cases h),
      fun _ _ => ⟨fun _ h => (by cases h), fun _ h => absurd h (Nat.not_lt_zero _)⟩⟩⟩

/-- Both runs allocate a fresh block of `m` ids and emit corresponding events. -/
theorem simData_fresh {x y x' y' : ExecState (Fp p)} {σ τ : Nat → Nat}
    (h : SimData H x y σ τ) (m : Nat) (evN : LEvent (Fp p)) (newR newP : List Nat)
    (hinv : InternerInv x'.st)
    (hxn : x'.st.nextId = x.st.nextId + m)
    (hxe : x'.st.events =
      x.st.events ++ [evN.map (shift σ y.st.nextId x.st.nextId)])
    (hxr : x'.regs = x.regs ++ newR.map (shift σ y.st.nextId x.st.nextId))
    (hxp : x'.pubs = x.pubs ++ newP.map (shift σ y.st.nextId x.st.nextId))
    (hyn : y'.st.nextId = y.st.nextId + m)
    (hye : y'.st.events = y.st.events ++ [evN])
    (hyr : y'.regs = y.regs ++ newR)
    (hyp : y'.pubs = y.pubs ++ newP)
    (hev : ∀ i ∈ evN.ids, i < y.st.nextId + m)
    (hR : ∀ r ∈ newR, r < y.st.nextId + m)
    (hP : ∀ r ∈ newP, r < y.st.nextId + m) :
    SimData H x' y' (shift σ y.st.nextId x.st.nextId) (shift τ x.st.nextId y.st.nextId) := by
  have hσ : ∀ i, i < y.st.nextId → shift σ y.st.nextId x.st.nextId i = σ i :=
    fun i hi => shift_lt hi
  have hτ : ∀ i, i < x.st.nextId → shift τ x.st.nextId y.st.nextId i = τ i :=
    fun i hi => shift_lt hi
  refine ⟨hinv, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hxr, hyr, List.map_append, h.regs_eq, map_agree h.regs_lt hσ]
  · rw [hxp, hyp, List.map_append, h.pubs_eq, map_agree h.pubs_lt hσ]
  · intro r hr
    rw [hyr] at hr
    rw [hyn]
    rcases List.mem_append.mp hr with h1 | h1
    · exact Nat.lt_of_lt_of_le (h.regs_lt r h1) (Nat.le_add_right _ _)
    · exact hR r h1
  · intro r hr
    rw [hyp] at hr
    rw [hyn]
    rcases List.mem_append.mp hr with h1 | h1
    · exact Nat.lt_of_lt_of_le (h.pubs_lt r h1) (Nat.le_add_right _ _)
    · exact hP r h1
  · intro e he i hi
    rw [hye] at he
    rw [hyn]
    rcases List.mem_append.mp he with h1 | h1
    · exact Nat.lt_of_lt_of_le (h.ev_lt e h1 i hi) (Nat.le_add_right _ _)
    · rw [List.mem_singleton.mp h1] at hi
      exact hev i hi
  · intro i hi
    rw [hyn] at hi
    rw [hxn]
    by_cases hlt : i < y.st.nextId
    · rw [shift_lt hlt]
      exact Nat.lt_of_lt_of_le (h.sig_lt i hlt) (Nat.le_add_right _ _)
    · rw [shift_ge (Nat.le_of_not_lt hlt)]
      omega
  · intro env hs
    rw [hxe, satEvents_append] at hs
    rw [hye, satEvents_append]
    refine ⟨(satEvents_agree H h.ev_lt hσ).mpr (h.fwd env hs.1), ?_⟩
    intro e he
    rw [List.mem_singleton.mp he]
    exact (satEvent_map H env _ evN).mp (hs.2 _ (List.mem_singleton.mpr rfl))
  · intro env hs
    rw [hye, satEvents_append] at hs
    obtain ⟨hB, hC⟩ := h.bwd env hs.1
    have hC' : ∀ i, i < y.st.nextId + m →
        env (shift τ x.st.nextId y.st.nextId (shift σ y.st.nextId x.st.nextId i)) = env i := by
      intro i hi
      by_cases hlt : i < y.st.nextId
      · rw [shift_lt hlt, shift_lt (h.sig_lt i hlt)]
        exact hC i hlt
      · rw [shift_ge (Nat.le_of_not_lt hlt), shift_ge (Nat.le_add_right _ _)]
        congr 1
        omega
    refine ⟨?_, by rw [hyn]; exact hC'⟩
    rw [hxe, satEvents_append]
    refine ⟨(satEvents_agree H h.inv.bounded hτ).mpr hB, ?_⟩
    intro e he
    rw [List.mem_singleton.mp he]
    exact (satEvent_map_congr H (e₁ := fun i => env (shift τ x.st.nextId y.st.nextId i))
      (e₂ := env) evN (fun i hi => hC' i (hev i hi))).mpr
      (hs.2 evN (List.mem_singleton.mpr rfl))

/-- The interned run reuses the existing id `id`; the un-interned run emits a fresh
copy. -/
theorem simData_hit {x y x' y' : ExecState (Fp p)} {σ τ : Nat → Nat}
    (h : SimData H x y σ τ) (id : Nat) (kN : LNodeKey (Fp p))
    (hid : id < x.st.nextId)
    (hsound : ∀ env, satEvents H env x.st.events → satPureKey H env id (kN.map σ))
    (hkN : ∀ i ∈ kN.operands, i < y.st.nextId)
    (hxs : x'.st = x.st)
    (hxr : x'.regs = x.regs ++ [id])
    (hxp : x'.pubs = x.pubs)
    (hyn : y'.st.nextId = y.st.nextId + 1)
    (hye : y'.st.events = y.st.events ++ [.pure y.st.nextId kN])
    (hyr : y'.regs = y.regs ++ [y.st.nextId])
    (hyp : y'.pubs = y.pubs) :
    SimData H x' y' (pointUpd σ y.st.nextId id) τ := by
  have hσ : ∀ i, i < y.st.nextId → (pointUpd σ y.st.nextId id) i = σ i :=
    fun i hi => pointUpd_ne (Nat.ne_of_lt hi)
  have hself : (pointUpd σ y.st.nextId id) y.st.nextId = id := pointUpd_self _ _ _
  have hkmap : kN.map (pointUpd σ y.st.nextId id) = kN.map σ :=
    LNodeKey.map_congr kN (fun i hi => hσ i (hkN i hi))
  refine ⟨by rw [hxs]; exact h.inv, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hxr, hyr, List.map_append, h.regs_eq, map_agree h.regs_lt hσ, List.map_cons,
      List.map_nil, hself]
  · rw [hxp, hyp, h.pubs_eq, map_agree h.pubs_lt hσ]
  · intro r hr
    rw [hyr] at hr
    rw [hyn]
    rcases List.mem_append.mp hr with h1 | h1
    · exact Nat.lt_succ_of_lt (h.regs_lt r h1)
    · rw [List.mem_singleton.mp h1]; exact Nat.lt_succ_self _
  · intro r hr
    rw [hyp] at hr
    rw [hyn]
    exact Nat.lt_succ_of_lt (h.pubs_lt r hr)
  · intro e he i hi
    rw [hye] at he
    rw [hyn]
    rcases List.mem_append.mp he with h1 | h1
    · exact Nat.lt_succ_of_lt (h.ev_lt e h1 i hi)
    · rw [List.mem_singleton.mp h1] at hi
      rcases List.mem_cons.mp hi with h2 | h2
      · rw [h2]; exact Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (hkN i h2)
  · intro i hi
    rw [hyn] at hi
    rw [hxs]
    by_cases hlt : i < y.st.nextId
    · rw [hσ i hlt]; exact h.sig_lt i hlt
    · have : i = y.st.nextId := by omega
      rw [this, hself]; exact hid
  · intro env hs
    rw [hxs] at hs
    rw [hye, satEvents_append]
    refine ⟨(satEvents_agree H h.ev_lt hσ).mpr (h.fwd env hs), ?_⟩
    intro e he
    rw [List.mem_singleton.mp he]
    refine (satEvent_map H env _ (LEvent.pure y.st.nextId kN)).mp ?_
    show satPureKey H env ((pointUpd σ y.st.nextId id) y.st.nextId)
      (kN.map (pointUpd σ y.st.nextId id))
    rw [hself, hkmap]
    exact hsound env hs
  · intro env hs
    rw [hye, satEvents_append] at hs
    obtain ⟨hB, hC⟩ := h.bwd env hs.1
    refine ⟨by rw [hxs]; exact hB, ?_⟩
    intro i hi
    rw [hyn] at hi
    by_cases hlt : i < y.st.nextId
    · rw [hσ i hlt]; exact hC i hlt
    · have hi' : i = y.st.nextId := by omega
      rw [hi', hself]
      have h1 : satKeyVal H (fun i => env (τ i)) (env (τ id)) (kN.map σ) :=
        hsound (fun i => env (τ i)) hB
      have h2 : satKeyVal H env (env (τ id)) kN :=
        (satKeyVal_map_congr H (e₁ := fun i => env (τ i)) (e₂ := env) kN
          (fun x hx => hC x (hkN x hx))).mp h1
      have h3 : satKeyVal H env (env y.st.nextId) kN :=
        hs.2 _ (List.mem_singleton.mpr rfl)
      exact satKeyVal_unique H kN h2 h3

/-- One command preserves the simulation, for *any* good interning strategy. -/
theorem sim_step {f : InternerState (Fp p) → LNodeKey (Fp p) → InternerState (Fp p) × Nat}
    (hf : GoodIntern f) {x y : ExecState (Fp p)} (h : Sim H x y) (op : LOp (Fp p)) :
    Sim H (execOp f x op) (execOp rawPure y op) := by
  obtain ⟨σ, τ, hd⟩ := h
  have hlen : x.regs.length = y.regs.length := by rw [hd.regs_eq, List.length_map]
  have hxlt : ∀ r ∈ x.regs, r < x.st.nextId := by
    intro r hr
    rw [hd.regs_eq] at hr
    obtain ⟨r', hr', rfl⟩ := List.mem_map.mp hr
    exact hd.sig_lt r' (hd.regs_lt r' hr')
  cases op with
  | pure k =>
    by_cases hk : ∀ i ∈ k.operands, i < y.regs.length
    · simp only [execOp, hlen, ite_pos_eq hk]
      have hkI : k.map (fun i => x.regs.getD i 0) =
          (k.map (fun i => y.regs.getD i 0)).map σ := by
        rw [LNodeKey.map_map]
        exact LNodeKey.map_congr k (fun i hi => by
          rw [hd.regs_eq]; exact getD_map_lt σ y.regs i (hk i hi))
      have hkN : ∀ i ∈ (k.map (fun i => y.regs.getD i 0)).operands, i < y.st.nextId := by
        rw [LNodeKey.operands_map]
        intro i hi
        obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hi
        exact hd.regs_lt _ (getD_mem_lt y.regs j (hk j hj))
      have hkI' : ∀ i ∈ ((k.map (fun i => y.regs.getD i 0)).map σ).operands,
          i < x.st.nextId := by
        rw [LNodeKey.operands_map]
        intro i hi
        obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hi
        exact hd.sig_lt j (hkN j hj)
      rw [hkI]
      rcases hf x.st ((k.map (fun i => y.regs.getD i 0)).map σ) hd.inv hkI' with
        ⟨id, hfe, hid, hmem⟩ | ⟨hres, hinv', hn', he'⟩
      · rw [hfe]
        exact ⟨_, _, simData_hit H hd id (k.map (fun i => y.regs.getD i 0)) hid
          (fun env hs => reuse_sound H hmem env hs) hkN rfl rfl rfl rfl rfl rfl rfl⟩
      · have hmap : (LEvent.pure y.st.nextId (k.map (fun i => y.regs.getD i 0))).map
            (shift σ y.st.nextId x.st.nextId) =
            LEvent.pure x.st.nextId ((k.map (fun i => y.regs.getD i 0)).map σ) := by
          show LEvent.pure (shift σ y.st.nextId x.st.nextId y.st.nextId)
            ((k.map (fun i => y.regs.getD i 0)).map (shift σ y.st.nextId x.st.nextId)) = _
          rw [shift_ge (Nat.le_refl _), Nat.sub_self, Nat.add_zero,
            LNodeKey.map_congr _ (fun i hi => shift_lt (hkN i hi))]
        refine ⟨_, _, simData_fresh H hd 1
          (LEvent.pure y.st.nextId (k.map (fun i => y.regs.getD i 0))) [y.st.nextId] []
          hinv' hn' ?_ ?_ ?_ rfl rfl rfl ?_ ?_ ?_ ?_⟩
        · rw [hmap]; exact he'
        · show x.regs ++ [(f x.st _).2] = _
          rw [hres]
          simp [shift]
        · simp
        · simp
        · intro i hi
          rcases List.mem_cons.mp hi with h2 | h2
          · rw [h2]; exact Nat.lt_succ_self _
          · exact Nat.lt_succ_of_lt (hkN i h2)
        · intro r hr
          rw [List.mem_singleton.mp hr]; exact Nat.lt_succ_self _
        · intro r hr
          cases hr
    · simp only [execOp, hlen, ite_neg_eq hk]
      exact ⟨σ, τ, hd⟩
  | effect e m =>
    by_cases hc : (∀ i ∈ e.operands, i < y.regs.length) ∧ (∀ o ∈ e.defs, o < m)
    · simp only [execOp, hlen, ite_pos_eq hc]
      obtain ⟨hop, hdef⟩ := hc
      have heff : e.mapSplit (fun i => x.regs.getD i 0) (fun o => x.st.nextId + o) =
          (e.mapSplit (fun i => y.regs.getD i 0) (fun o => y.st.nextId + o)).map
            (shift σ y.st.nextId x.st.nextId) := by
        rw [LSideEffect.map_mapSplit]
        apply LSideEffect.mapSplit_congr
        · intro i hi
          show x.regs.getD i 0 = shift σ y.st.nextId x.st.nextId (y.regs.getD i 0)
          rw [shift_lt (hd.regs_lt _ (getD_mem_lt y.regs i (hop i hi))), hd.regs_eq]
          exact getD_map_lt σ y.regs i (hop i hi)
        · intro o _
          show x.st.nextId + o = shift σ y.st.nextId x.st.nextId (y.st.nextId + o)
          rw [shift_ge (Nat.le_add_right _ _), Nat.add_sub_cancel_left]
      have hevN : ∀ i ∈ (e.mapSplit (fun i => y.regs.getD i 0)
          (fun o => y.st.nextId + o)).operands ++
          (e.mapSplit (fun i => y.regs.getD i 0) (fun o => y.st.nextId + o)).defs,
          i < y.st.nextId + m := by
        intro i hi
        rw [LSideEffect.operands_mapSplit, LSideEffect.defs_mapSplit] at hi
        rcases List.mem_append.mp hi with h1 | h1
        · obtain ⟨j, hj, rfl⟩ := List.mem_map.mp h1
          exact Nat.lt_of_lt_of_le (hd.regs_lt _ (getD_mem_lt y.regs j (hop j hj)))
            (Nat.le_add_right _ _)
        · obtain ⟨o, ho, rfl⟩ := List.mem_map.mp h1
          exact Nat.add_lt_add_left (hdef o ho) _
      have hevI : ∀ i ∈ (e.mapSplit (fun i => x.regs.getD i 0)
          (fun o => x.st.nextId + o)).operands ++
          (e.mapSplit (fun i => x.regs.getD i 0) (fun o => x.st.nextId + o)).defs,
          i < (reserveOpaque m x.st).nextId := by
        intro i hi
        show i < x.st.nextId + m
        rw [LSideEffect.operands_mapSplit, LSideEffect.defs_mapSplit] at hi
        rcases List.mem_append.mp hi with h1 | h1
        · obtain ⟨j, hj, rfl⟩ := List.mem_map.mp h1
          exact Nat.lt_of_lt_of_le
            (hxlt _ (getD_mem_lt x.regs j (by rw [hlen]; exact hop j hj)))
            (Nat.le_add_right _ _)
        · obtain ⟨o, ho, rfl⟩ := List.mem_map.mp h1
          exact Nat.add_lt_add_left (hdef o ho) _
      refine ⟨_, _, simData_fresh H hd m
        (LEvent.effect (e.mapSplit (fun i => y.regs.getD i 0) (fun o => y.st.nextId + o)))
        (block y.st.nextId m)
        (e.mapSplit (fun i => y.regs.getD i 0) (fun o => y.st.nextId + o)).pubs
        (emitEffect_preserves_inv (reserveOpaque_preserves_inv m hd.inv) hevI)
        rfl ?_ ?_ ?_ rfl rfl rfl rfl hevN ?_ ?_⟩
      · show x.st.events ++ [LEvent.effect _] = x.st.events ++ [LEvent.effect _]
        rw [heff]
      · show x.regs ++ block x.st.nextId m = _
        rw [block_map_shift]
      · show x.pubs ++ _ = _
        rw [heff, LSideEffect.pubs_map]
      · intro r hr
        exact mem_block hr
      · intro r hr
        exact hevN r (List.mem_append_right _ (LSideEffect.pubs_subset_defs hr))
    · simp only [execOp, hlen, ite_neg_eq hc]
      exact ⟨σ, τ, hd⟩

theorem sim_foldl {f : InternerState (Fp p) → LNodeKey (Fp p) → InternerState (Fp p) × Nat}
    (hf : GoodIntern f) (ops : List (LOp (Fp p))) :
    ∀ {x y : ExecState (Fp p)}, Sim H x y →
      Sim H (ops.foldl (execOp f) x) (ops.foldl (execOp rawPure) y) := by
  induction ops with
  | nil => intro x y h; exact h
  | cons op rest ih => intro x y h; exact ih (sim_step H hf h op)

/-- Every run through a good interning strategy simulates the un-interned run. -/
theorem sim_exec {f : InternerState (Fp p) → LNodeKey (Fp p) → InternerState (Fp p) × Nat}
    (hf : GoodIntern f) (ops : List (LOp (Fp p))) :
    Sim H (exec f ops) (exec rawPure ops) :=
  sim_foldl H hf ops (sim_init H)

/-- Observational equisatisfiability of two runs: every solution of one emission
stream has a solution of the other that gives the *same values to every register* and
to every public input, in both directions. -/
def RunEquiv (x y : ExecState (Fp p)) : Prop :=
  (∀ e₁, satEvents H e₁ x.st.events → ∃ e₂, satEvents H e₂ y.st.events ∧
      y.regs.map e₂ = x.regs.map e₁ ∧ y.pubs.map e₂ = x.pubs.map e₁) ∧
    (∀ e₂, satEvents H e₂ y.st.events → ∃ e₁, satEvents H e₁ x.st.events ∧
      x.regs.map e₁ = y.regs.map e₂ ∧ x.pubs.map e₁ = y.pubs.map e₂)

theorem RunEquiv.symm {x y : ExecState (Fp p)} (h : RunEquiv H x y) : RunEquiv H y x :=
  ⟨h.2, h.1⟩

theorem RunEquiv.trans {x y z : ExecState (Fp p)} (h₁ : RunEquiv H x y)
    (h₂ : RunEquiv H y z) : RunEquiv H x z := by
  constructor
  · intro e₁ hs
    obtain ⟨e₂, hs₂, hr₂, hp₂⟩ := h₁.1 e₁ hs
    obtain ⟨e₃, hs₃, hr₃, hp₃⟩ := h₂.1 e₂ hs₂
    exact ⟨e₃, hs₃, hr₃.trans hr₂, hp₃.trans hp₂⟩
  · intro e₃ hs
    obtain ⟨e₂, hs₂, hr₂, hp₂⟩ := h₂.2 e₃ hs
    obtain ⟨e₁, hs₁, hr₁, hp₁⟩ := h₁.2 e₂ hs₂
    exact ⟨e₁, hs₁, hr₁.trans hr₂, hp₁.trans hp₂⟩

theorem runEquiv_of_sim {x y : ExecState (Fp p)} (h : Sim H x y) : RunEquiv H x y := by
  obtain ⟨σ, τ, hd⟩ := h
  constructor
  · intro env hs
    refine ⟨fun i => env (σ i), hd.fwd env hs, ?_, ?_⟩
    · rw [hd.regs_eq, List.map_map]; rfl
    · rw [hd.pubs_eq, List.map_map]; rfl
  · intro env hs
    obtain ⟨hB, hC⟩ := hd.bwd env hs
    refine ⟨fun i => env (τ i), hB, ?_, ?_⟩
    · rw [hd.regs_eq, List.map_map]
      exact List.map_congr_left (fun r hr => hC r (hd.regs_lt r hr))
    · rw [hd.pubs_eq, List.map_map]
      exact List.map_congr_left (fun r hr => hC r (hd.pubs_lt r hr))

/-- Any good interning strategy is equisatisfiable with no CSE at all. -/
theorem goodIntern_equisat_uninterned
    {f : InternerState (Fp p) → LNodeKey (Fp p) → InternerState (Fp p) × Nat}
    (hf : GoodIntern f) (ops : List (LOp (Fp p))) :
    RunEquiv H (exec f ops) (exec rawPure ops) :=
  runEquiv_of_sim H (sim_exec H hf ops)

/-- Hash-consing with any window capacity is equisatisfiable with no CSE at all. -/
theorem interner_equisat_uninterned (cap : Option Nat) (ops : List (LOp (Fp p))) :
    RunEquiv H (exec (internPure cap) ops) (exec rawPure ops) :=
  goodIntern_equisat_uninterned H (internPure_good cap) ops

/-- Any two good interning strategies are equisatisfiable with each other. -/
theorem goodIntern_equisat
    {f g : InternerState (Fp p) → LNodeKey (Fp p) → InternerState (Fp p) × Nat}
    (hf : GoodIntern f) (hg : GoodIntern g) (ops : List (LOp (Fp p))) :
    RunEquiv H (exec f ops) (exec g ops) :=
  (goodIntern_equisat_uninterned H hf ops).trans H (goodIntern_equisat_uninterned H hg ops).symm

/-- The single-probe eager fast path and the saturating-Tier-2 streaming path are
equisatisfiable with the 3-tier interner (any capacity) and with no CSE at all. -/
theorem interner_fast_paths_equisat (cap cap' : Option Nat) (mulCap : Nat)
    (ops : List (LOp (Fp p))) :
    RunEquiv H (exec internPureEager ops) (exec (internPure cap) ops) ∧
      RunEquiv H (exec (internPureCapped cap' mulCap) ops) (exec (internPure cap) ops) ∧
      RunEquiv H (exec internPureEager ops) (exec rawPure ops) ∧
      RunEquiv H (exec (internPureCapped cap' mulCap) ops) (exec rawPure ops) :=
  ⟨goodIntern_equisat H internPureEager_good (internPure_good cap) ops,
    goodIntern_equisat H (internPureCapped_good cap' mulCap) (internPure_good cap) ops,
    goodIntern_equisat_uninterned H internPureEager_good ops,
    goodIntern_equisat_uninterned H (internPureCapped_good cap' mulCap) ops⟩

/-- **Streaming eviction preserves equisatisfiability.** For any command sequence, the
eager interner (`cap = none`), the windowed FIFO interner with *any* capacity `c`
(including `c = 0`), and the un-interned execution are pairwise equisatisfiable, with
identical register and public-input valuations. -/
theorem interner_streaming_eviction_equisat (c : Nat) (ops : List (LOp (Fp p))) :
    RunEquiv H (exec (internPure none) ops) (exec (internPure (some c)) ops) ∧
      RunEquiv H (exec (internPure none) ops) (exec rawPure ops) ∧
      RunEquiv H (exec (internPure (some c)) ops) (exec rawPure ops) :=
  ⟨(interner_equisat_uninterned H none ops).trans H
      (interner_equisat_uninterned H (some c) ops).symm,
    interner_equisat_uninterned H none ops, interner_equisat_uninterned H (some c) ops⟩

/-- Two windowed interners with arbitrary capacities are equisatisfiable. -/
theorem interner_window_capacity_irrelevant (c₁ c₂ : Option Nat) (ops : List (LOp (Fp p))) :
    RunEquiv H (exec (internPure c₁) ops) (exec (internPure c₂) ops) :=
  (interner_equisat_uninterned H c₁ ops).trans H (interner_equisat_uninterned H c₂ ops).symm

/-- **Same satisfiable public-input projections.** A vector of public-input values is
realized by a solution of the eager stream iff it is realized by a solution of the
windowed stream iff it is realized by a solution of the un-interned stream. -/
theorem interner_streaming_public_projection_eq (c : Nat) (ops : List (LOp (Fp p)))
    (vals : List (Fp p)) :
    ((∃ env, satEvents H env (exec (internPure none) ops).st.events ∧
        (exec (internPure none) ops).pubs.map env = vals) ↔
      (∃ env, satEvents H env (exec (internPure (some c)) ops).st.events ∧
        (exec (internPure (some c)) ops).pubs.map env = vals)) ∧
    ((∃ env, satEvents H env (exec (internPure none) ops).st.events ∧
        (exec (internPure none) ops).pubs.map env = vals) ↔
      (∃ env, satEvents H env (exec rawPure ops).st.events ∧
        (exec rawPure ops).pubs.map env = vals)) := by
  obtain ⟨h₁, h₂, _⟩ := interner_streaming_eviction_equisat H c ops
  refine ⟨⟨?_, ?_⟩, ⟨?_, ?_⟩⟩
  · rintro ⟨env, hs, hv⟩
    obtain ⟨e₂, hs₂, _, hp⟩ := h₁.1 env hs
    exact ⟨e₂, hs₂, hp.trans hv⟩
  · rintro ⟨env, hs, hv⟩
    obtain ⟨e₁, hs₁, _, hp⟩ := h₁.2 env hs
    exact ⟨e₁, hs₁, hp.trans hv⟩
  · rintro ⟨env, hs, hv⟩
    obtain ⟨e₂, hs₂, _, hp⟩ := h₂.1 env hs
    exact ⟨e₂, hs₂, hp.trans hv⟩
  · rintro ⟨env, hs, hv⟩
    obtain ⟨e₁, hs₁, _, hp⟩ := h₂.2 env hs
    exact ⟨e₁, hs₁, hp.trans hv⟩

/-- The invariant holds along every run through a good strategy — in particular along
every eager or windowed run of the 3-tier interner. -/
theorem exec_internerInv
    {f : InternerState (Fp p) → LNodeKey (Fp p) → InternerState (Fp p) × Nat}
    (hf : GoodIntern f) (ops : List (LOp (Fp p))) : InternerInv (exec f ops).st := by
  obtain ⟨_, _, hd⟩ := sim_exec (fun a _ => a) hf ops
  exact hd.inv

end Streaming

/-! ## Scoped component-frame resolution vs. `mangle_nodes` -/

/-- Identifiers, as character lists. -/
abbrev CName := List Char

/-- The name does not contain the mangling separator `.`. -/
def NoDot (x : CName) : Prop := '.' ∉ x

/-- `c.y`: the separator-joined name. -/
def dotted (c y : CName) : CName := c ++ '.' :: y

/-- `mangle_name(prefix, name) = prefix ++ "." ++ name`; the top level has no prefix. -/
def mangle : Option CName → CName → CName
  | none, w => w
  | some q, w => q ++ '.' :: w

/-- The prefix of a sub-component instance `c` declared under prefix `q`. -/
def subPrefix : Option CName → CName → Option CName
  | none, c => some c
  | some q, c => some (q ++ '.' :: c)

theorem mangle_inj {q : Option CName} {w w' : CName} (h : mangle q w = mangle q w') :
    w = w' := by
  cases q with
  | none => exact h
  | some q =>
    have h' : q ++ '.' :: w = q ++ '.' :: w' := h
    exact List.cons.inj (List.append_cancel_left h') |>.2

theorem mangle_subPrefix (q : Option CName) (c w : CName) :
    mangle (subPrefix q c) w = mangle q (dotted c w) := by
  cases q with
  | none => rfl
  | some q => simp [mangle, subPrefix, dotted]

theorem dot_mem_dotted (c y : CName) : '.' ∈ dotted c y := by
  simp [dotted]

/-- Splitting at the first separator is unambiguous. -/
theorem dotted_inj : ∀ {c c' : CName} {r r' : CName}, NoDot c → NoDot c' →
    dotted c r = dotted c' r' → c = c' ∧ r = r'
  | [], [], _, _, _, _, h => ⟨rfl, (List.cons.inj h).2⟩
  | [], a :: t, _, _, _, hc', h => by
    have ha : '.' = a := (List.cons.inj h).1
    exact absurd (by rw [ha]; exact List.mem_cons_self) hc'
  | a :: t, [], _, _, hc, _, h => by
    have ha : a = '.' := (List.cons.inj h).1
    exact absurd (by rw [ha]; exact List.mem_cons_self) hc
  | a :: t, a' :: t', r, r', hc, hc', h => by
    have h' : a :: (t ++ '.' :: r) = a' :: (t' ++ '.' :: r') := h
    obtain ⟨ha, ht⟩ := List.cons.inj h'
    have hct : NoDot t := fun hm => hc (List.mem_cons_of_mem _ hm)
    have hct' : NoDot t' := fun hm => hc' (List.mem_cons_of_mem _ hm)
    obtain ⟨h1, h2⟩ := dotted_inj hct hct' ht
    exact ⟨by rw [ha, h1], h2⟩

/-- A reference inside a component body: one of its own locals, or a port `c.y` of one
of its own sub-component instances. -/
inductive CRef where
  | loc (x : CName)
  | port (c y : CName)

/-- The un-mangled flat spelling of a reference. -/
def CRef.flat : CRef → CName
  | .loc x => x
  | .port c y => dotted c y

/-- A minimal hierarchical component AST (`CircuitNode` restricted to the shapes that
interact with name resolution). `callComp c outs body` is the deferred
`CircuitNode::ComponentCall`: instance name, declared output ports, shared un-mangled
body. -/
inductive CompStmt where
  | letLocal (x : CName) (src : CRef)
  | assignPort (c y : CName) (src : CRef)
  | emitBin (x : CName) (a b : CRef)
  | emitAssertEq (a b : CRef)
  | callComp (c : CName) (outs : List CName) (body : List CompStmt)

/-- Emission state: the fresh-variable counter and the instruction stream. -/
structure Emit (F : Type) where
  next : Nat
  out : List (IRInst F)

/-- The global `Instantiator::env`, keyed by fully mangled names. -/
abbrev FlatEnv := CName → Option Nat

/-- `env.insert(name, v)`. -/
def setEnv (G : FlatEnv) (k : CName) (v : Nat) : FlatEnv :=
  fun k' => if k' = k then some v else G k'

/-- **Reference semantics**: every name is prefix-mangled (`mangle_nodes`) and resolved
in the single flat global environment. A `callComp` mangles the shared body with the
instance prefix and emits it in the same environment
(`dispatch.rs`, `CircuitNode::ComponentCall`). -/
def evalMangled {F : Type} (q : Option CName) (G : FlatEnv) (em : Emit F) :
    List CompStmt → FlatEnv × Emit F
  | [] => (G, em)
  | .letLocal x src :: rest =>
    evalMangled q (setEnv G (mangle q x) ((G (mangle q src.flat)).getD 0)) em rest
  | .assignPort c y src :: rest =>
    evalMangled q (setEnv G (mangle q (dotted c y)) ((G (mangle q src.flat)).getD 0)) em rest
  | .emitBin x a b :: rest =>
    evalMangled q (setEnv G (mangle q x) em.next)
      ⟨em.next + 1, em.out ++ [.add em.next ((G (mangle q a.flat)).getD 0)
        ((G (mangle q b.flat)).getD 0)]⟩ rest
  | .emitAssertEq a b :: rest =>
    evalMangled q G
      ⟨em.next + 1, em.out ++ [.assertEq em.next ((G (mangle q a.flat)).getD 0)
        ((G (mangle q b.flat)).getD 0)]⟩ rest
  | .callComp c _ body :: rest =>
    evalMangled q (evalMangled (subPrefix q c) G em body).1
      (evalMangled (subPrefix q c) G em body).2 rest

/-- A component frame: un-mangled locals, plus the ports of the frame's own
sub-component instances. -/
structure Frame where
  locals : CName → Option Nat
  ports : CName → CName → Option Nat

/-- The empty frame. -/
def Frame.empty : Frame := ⟨fun _ => none, fun _ _ => none⟩

/-- Resolve a reference in the current frame only. -/
def Frame.resolve (fr : Frame) : CRef → Nat
  | .loc x => (fr.locals x).getD 0
  | .port c y => (fr.ports c y).getD 0

/-- **Optimized semantics**: the un-mangled body is walked by reference. A `callComp`
pushes a fresh local frame holding only the input ports the caller wired to the
instance (`fr.ports c`), evaluates the shared body in it, pops it, and forwards only
the declared output ports back into the caller's frame. -/
def evalScoped {F : Type} (fr : Frame) (em : Emit F) : List CompStmt → Frame × Emit F
  | [] => (fr, em)
  | .letLocal x src :: rest =>
    evalScoped ⟨fun x' => if x' = x then some (fr.resolve src) else fr.locals x', fr.ports⟩
      em rest
  | .assignPort c y src :: rest =>
    evalScoped ⟨fr.locals, fun c' y' =>
      if c' = c ∧ y' = y then some (fr.resolve src) else fr.ports c' y'⟩ em rest
  | .emitBin x a b :: rest =>
    evalScoped ⟨fun x' => if x' = x then some em.next else fr.locals x', fr.ports⟩
      ⟨em.next + 1, em.out ++ [.add em.next (fr.resolve a) (fr.resolve b)]⟩ rest
  | .emitAssertEq a b :: rest =>
    evalScoped fr
      ⟨em.next + 1, em.out ++ [.assertEq em.next (fr.resolve a) (fr.resolve b)]⟩ rest
  | .callComp c outs body :: rest =>
    evalScoped ⟨fr.locals, fun c' y =>
        if c' = c ∧ y ∈ outs then
          (evalScoped ⟨fr.ports c, fun _ _ => none⟩ em body).1.locals y
        else fr.ports c' y⟩
      (evalScoped ⟨fr.ports c, fun _ _ => none⟩ em body).2 rest

/-- Static scope information: for each sub-component instance name, `none` while it
has not been instantiated, `some outs` once it has (with its output ports). -/
abbrev ScopeInfo := CName → Option (List CName)

/-- A port reference is allowed before the instance is called (the caller's own input
wiring) and, afterwards, only for the declared outputs. -/
def Allowed (st : ScopeInfo) (c y : CName) : Prop := ∀ outs, st c = some outs → y ∈ outs

/-- Well-formed references: separator-free components, visible ports only. -/
def RefOK (st : ScopeInfo) : CRef → Prop
  | .loc x => NoDot x
  | .port c y => NoDot c ∧ NoDot y ∧ Allowed st c y

/-- Record that instance `c` has been called with outputs `outs`. -/
def markCalled (st : ScopeInfo) (c : CName) (outs : List CName) : ScopeInfo :=
  fun c' => if c' = c then some outs else st c'

/-- Standard well-formedness: local, port and instance names do not contain the
separator; instance names within a scope are distinct (each is called at most once,
and its inputs are wired before the call); bodies only reference their own locals and
the visible ports of their own instances. -/
def WFStmts : ScopeInfo → List CompStmt → Prop
  | _, [] => True
  | st, .letLocal x src :: rest => NoDot x ∧ RefOK st src ∧ WFStmts st rest
  | st, .assignPort c y src :: rest =>
    NoDot c ∧ NoDot y ∧ st c = none ∧ RefOK st src ∧ WFStmts st rest
  | st, .emitBin x a b :: rest => NoDot x ∧ RefOK st a ∧ RefOK st b ∧ WFStmts st rest
  | st, .emitAssertEq a b :: rest => RefOK st a ∧ RefOK st b ∧ WFStmts st rest
  | st, .callComp c outs body :: rest =>
    NoDot c ∧ st c = none ∧ WFStmts (fun _ => none) body ∧ WFStmts (markCalled st c outs) rest

/-- The relation between a scoped frame at prefix `q` and the flat global environment:
they agree on every well-formed local, on every visible port, and the environment has
nothing strictly below a not-yet-instantiated sub-component. -/
structure FrameRel (q : Option CName) (st : ScopeInfo) (fr : Frame) (G : FlatEnv) : Prop where
  locals : ∀ x, NoDot x → G (mangle q x) = fr.locals x
  ports : ∀ c y, NoDot c → NoDot y → Allowed st c y → G (mangle q (dotted c y)) = fr.ports c y
  fresh : ∀ c r, NoDot c → st c = none → '.' ∈ r → G (mangle q (dotted c r)) = none

theorem frameRel_resolve {q : Option CName} {st : ScopeInfo} {fr : Frame} {G : FlatEnv}
    (h : FrameRel q st fr G) {r : CRef} (hr : RefOK st r) :
    (G (mangle q r.flat)).getD 0 = fr.resolve r := by
  cases r with
  | loc x => show (G (mangle q x)).getD 0 = (fr.locals x).getD 0; rw [h.locals x hr]
  | port c y =>
    show (G (mangle q (dotted c y))).getD 0 = (fr.ports c y).getD 0
    rw [h.ports c y hr.1 hr.2.1 hr.2.2]

theorem noDot_ne_dotted {x : CName} (hx : NoDot x) (c y : CName) : x ≠ dotted c y :=
  fun h => hx (by rw [h]; exact dot_mem_dotted c y)

/-- Binding a local on both sides preserves the relation. -/
theorem frameRel_setLocal {q : Option CName} {st : ScopeInfo} {fr : Frame} {G : FlatEnv}
    (h : FrameRel q st fr G) {x : CName} (hx : NoDot x) (v : Nat) :
    FrameRel q st ⟨fun x' => if x' = x then some v else fr.locals x', fr.ports⟩
      (setEnv G (mangle q x) v) := by
  refine ⟨?_, ?_, ?_⟩
  · intro x' hx'
    show (if mangle q x' = mangle q x then some v else G (mangle q x')) =
      if x' = x then some v else fr.locals x'
    by_cases he : x' = x
    · rw [ite_pos_eq he, ite_pos_eq (by rw [he])]
    · rw [ite_neg_eq he, ite_neg_eq (fun hm => he (mangle_inj hm))]
      exact h.locals x' hx'
  · intro c y hc hy ha
    show (if mangle q (dotted c y) = mangle q x then some v else G (mangle q (dotted c y))) =
      fr.ports c y
    rw [ite_neg_eq (fun hm => noDot_ne_dotted hx c y (mangle_inj hm).symm)]
    exact h.ports c y hc hy ha
  · intro c r hc hst hr
    show (if mangle q (dotted c r) = mangle q x then some v else G (mangle q (dotted c r))) =
      none
    rw [ite_neg_eq (fun hm => noDot_ne_dotted hx c r (mangle_inj hm).symm)]
    exact h.fresh c r hc hst hr

/-- Wiring a port of a not-yet-instantiated sub-component preserves the relation. -/
theorem frameRel_setPort {q : Option CName} {st : ScopeInfo} {fr : Frame} {G : FlatEnv}
    (h : FrameRel q st fr G) {c y : CName} (hc : NoDot c) (hy : NoDot y) (v : Nat) :
    FrameRel q st ⟨fr.locals, fun c' y' => if c' = c ∧ y' = y then some v else fr.ports c' y'⟩
      (setEnv G (mangle q (dotted c y)) v) := by
  refine ⟨?_, ?_, ?_⟩
  · intro x hx
    show (if mangle q x = mangle q (dotted c y) then some v else G (mangle q x)) = fr.locals x
    rw [ite_neg_eq (fun hm => noDot_ne_dotted hx c y (mangle_inj hm))]
    exact h.locals x hx
  · intro c' y' hc' hy' ha
    show (if mangle q (dotted c' y') = mangle q (dotted c y) then some v
        else G (mangle q (dotted c' y'))) =
      if c' = c ∧ y' = y then some v else fr.ports c' y'
    by_cases he : c' = c ∧ y' = y
    · rw [ite_pos_eq he, ite_pos_eq (by rw [he.1, he.2])]
    · rw [ite_neg_eq he, ite_neg_eq (fun hm => he (dotted_inj hc' hc (mangle_inj hm)))]
      exact h.ports c' y' hc' hy' ha
  · intro c' r hc' hst hr
    show (if mangle q (dotted c' r) = mangle q (dotted c y) then some v
        else G (mangle q (dotted c' r))) = none
    rw [ite_neg_eq (fun hm => hy (by
      rw [← (dotted_inj hc' hc (mangle_inj hm)).2]; exact hr))]
    exact h.fresh c' r hc' hst hr

/-- The simulation between the scoped and the mangled evaluators: identical emission
state (counter *and* instruction list), final agreement on locals, and the mangled
evaluator only writes names under its own prefix. -/
theorem scoped_sim {F : Type} : ∀ (stmts : List CompStmt) (q : Option CName)
    (st : ScopeInfo) (fr : Frame) (G : FlatEnv) (em : Emit F),
    WFStmts st stmts → FrameRel q st fr G →
    (evalScoped fr em stmts).2 = (evalMangled q G em stmts).2 ∧
      (∀ x, NoDot x →
        (evalMangled q G em stmts).1 (mangle q x) = (evalScoped fr em stmts).1.locals x) ∧
      (∀ k, (∀ w, k ≠ mangle q w) → (evalMangled q G em stmts).1 k = G k)
  | [], q, st, fr, G, em, _, hrel => by
    rw [evalScoped, evalMangled]
    exact ⟨rfl, hrel.locals, fun _ _ => rfl⟩
  | .letLocal x src :: rest, q, st, fr, G, em, hwf, hrel => by
    simp only [WFStmts] at hwf
    obtain ⟨hx, hsrc, hrest⟩ := hwf
    simp only [evalScoped, evalMangled]
    rw [frameRel_resolve hrel hsrc]
    obtain ⟨h1, h2, h3⟩ := scoped_sim rest q st _ _ em hrest
      (frameRel_setLocal hrel hx (fr.resolve src))
    refine ⟨h1, h2, fun k hk => (h3 k hk).trans ?_⟩
    show (if k = mangle q x then _ else G k) = G k
    rw [ite_neg_eq (hk x)]
  | .assignPort c y src :: rest, q, st, fr, G, em, hwf, hrel => by
    simp only [WFStmts] at hwf
    obtain ⟨hc, hy, _, hsrc, hrest⟩ := hwf
    simp only [evalScoped, evalMangled]
    rw [frameRel_resolve hrel hsrc]
    obtain ⟨h1, h2, h3⟩ := scoped_sim rest q st _ _ em hrest
      (frameRel_setPort hrel hc hy (fr.resolve src))
    refine ⟨h1, h2, fun k hk => (h3 k hk).trans ?_⟩
    show (if k = mangle q (dotted c y) then _ else G k) = G k
    rw [ite_neg_eq (hk _)]
  | .emitBin x a b :: rest, q, st, fr, G, em, hwf, hrel => by
    simp only [WFStmts] at hwf
    obtain ⟨hx, ha, hb, hrest⟩ := hwf
    simp only [evalScoped, evalMangled]
    rw [frameRel_resolve hrel ha, frameRel_resolve hrel hb]
    obtain ⟨h1, h2, h3⟩ := scoped_sim rest q st _ _
      ⟨em.next + 1, em.out ++ [.add em.next (fr.resolve a) (fr.resolve b)]⟩ hrest
      (frameRel_setLocal hrel hx em.next)
    refine ⟨h1, h2, fun k hk => (h3 k hk).trans ?_⟩
    show (if k = mangle q x then _ else G k) = G k
    rw [ite_neg_eq (hk x)]
  | .emitAssertEq a b :: rest, q, st, fr, G, em, hwf, hrel => by
    simp only [WFStmts] at hwf
    obtain ⟨ha, hb, hrest⟩ := hwf
    simp only [evalScoped, evalMangled]
    rw [frameRel_resolve hrel ha, frameRel_resolve hrel hb]
    exact scoped_sim rest q st fr G
      ⟨em.next + 1, em.out ++ [.assertEq em.next (fr.resolve a) (fr.resolve b)]⟩ hrest hrel
  | .callComp c outs body :: rest, q, st, fr, G, em, hwf, hrel => by
    simp only [WFStmts] at hwf
    obtain ⟨hc, hst, hbody, hrest⟩ := hwf
    simp only [evalScoped, evalMangled]
    -- the pushed frame is related to the same global environment at the sub-prefix
    have hrelC : FrameRel (subPrefix q c) (fun _ => none) ⟨fr.ports c, fun _ _ => none⟩ G := by
      refine ⟨?_, ?_, ?_⟩
      · intro x hx
        rw [mangle_subPrefix]
        exact hrel.ports c x hc hx (fun outs' ho => by rw [hst] at ho; cases ho)
      · intro d y _ _ _
        rw [mangle_subPrefix]
        exact hrel.fresh c _ hc hst (dot_mem_dotted d y)
      · intro d r _ _ _
        rw [mangle_subPrefix]
        exact hrel.fresh c _ hc hst (dot_mem_dotted d r)
    obtain ⟨c1, c2, c3⟩ := scoped_sim body (subPrefix q c) (fun _ => none)
      ⟨fr.ports c, fun _ _ => none⟩ G em hbody hrelC
    -- the callee only wrote names of the form `q.c.w`
    have hkeep : ∀ k, (∀ w, k ≠ mangle q (dotted c w)) →
        (evalMangled (subPrefix q c) G em body).1 k = G k :=
      fun k hk => c3 k (fun w => by rw [mangle_subPrefix]; exact hk w)
    -- popping the frame and forwarding the outputs re-establishes the relation
    have hrel₁ : FrameRel q (markCalled st c outs)
        ⟨fr.locals, fun c' y =>
          if c' = c ∧ y ∈ outs then
            (evalScoped (F := F) ⟨fr.ports c, fun _ _ => none⟩ em body).1.locals y
          else fr.ports c' y⟩
        (evalMangled (subPrefix q c) G em body).1 := by
      refine ⟨?_, ?_, ?_⟩
      · intro x hx
        rw [hkeep _ (fun w hm => noDot_ne_dotted hx c w (mangle_inj hm))]
        exact hrel.locals x hx
      · intro c' y hc' hy ha
        show _ = if c' = c ∧ y ∈ outs then _ else fr.ports c' y
        by_cases he : c' = c
        · subst he
          have hy' : y ∈ outs := ha outs (by simp [markCalled])
          rw [ite_pos_eq ⟨rfl, hy'⟩, ← mangle_subPrefix]
          exact c2 y hy
        · rw [ite_neg_eq (fun hh => he hh.1),
            hkeep _ (fun w hm => he (dotted_inj hc' hc (mangle_inj hm)).1)]
          exact hrel.ports c' y hc' hy (fun outs' ho => ha outs' (by
            simp only [markCalled, ite_neg_eq he]; exact ho))
      · intro c' r hc' hst' hr
        have he : c' ≠ c := by
          intro he
          rw [he] at hst'
          simp [markCalled] at hst'
        rw [hkeep _ (fun w hm => he (dotted_inj hc' hc (mangle_inj hm)).1)]
        exact hrel.fresh c' r hc' (by simpa [markCalled, he] using hst') hr
    rw [c1]
    obtain ⟨h1, h2, h3⟩ := scoped_sim rest q (markCalled st c outs) _ _
      (evalMangled (subPrefix q c) G em body).2 hrest hrel₁
    exact ⟨h1, h2, fun k hk => (h3 k hk).trans (hkeep k (fun w => hk _))⟩

/-- The scoped evaluator at any prefix emits exactly what the mangled evaluator emits,
from any pair of related frame / global environment. -/
theorem scoped_eval_eq_mangled_at {F : Type} (q : Option CName) (st : ScopeInfo)
    (fr : Frame) (G : FlatEnv) (em : Emit F) (stmts : List CompStmt)
    (hwf : WFStmts st stmts) (hrel : FrameRel q st fr G) :
    (evalScoped fr em stmts).2 = (evalMangled q G em stmts).2 :=
  (scoped_sim stmts q st fr G em hwf hrel).1

theorem frameRel_empty : FrameRel none (fun _ => none) Frame.empty (fun _ => none) :=
  ⟨fun _ _ => rfl, fun _ _ _ _ _ => rfl, fun _ _ _ _ _ => rfl⟩

/-- **Scoped component-frame resolution is exact.** For every well-formed program,
walking the un-mangled AST with pushed/popped local frames emits the *identical*
instruction stream (same list, same SSA variables) as prefix-mangling every name into
one flat global environment. -/
theorem scoped_eval_eq_mangled {F : Type} (prog : List CompStmt)
    (hwf : WFStmts (fun _ => none) prog) :
    (evalScoped (F := F) Frame.empty ⟨0, []⟩ prog).2.out =
      (evalMangled (F := F) none (fun _ => none) ⟨0, []⟩ prog).2.out := by
  rw [scoped_eval_eq_mangled_at none (fun _ => none) Frame.empty (fun _ => none) ⟨0, []⟩ prog
    hwf frameRel_empty]

end Achronyme.Lysis
