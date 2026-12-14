import Achronyme.Optimize.IRPasses

/-
  Round 3B — bit-pattern detection, bound inference, and the fused optimizer.

  Models (grounded in `ir/src/passes/`):

  * `bit_pattern/boolean.rs` — `try_detect_boolean_enforcement` / `is_sub_one`, and the
    fused mirror in `fused/facts.rs` that replaces the `ConstIndex` lookups by the
    `post_fold_zero` / `post_fold_one` bitsets collected in `fused/scan.rs`.
  * `bit_pattern/sum.rs` — `decompose_sum`, `is_power_of_two`,
    `try_extract_weighted_sum`, and the allocation-free `WeightedSumAcc` of
    `fused/facts.rs`.
  * `bound_inference.rs` — the `IsLt → IsLtBounded` / `IsLe → IsLeBounded` rewrite
    under `bitwidth = max ba bb ≤ max_cmp_bits`.
  * `fused/mod.rs` — `FusedInstructionIter::next` (overlay filtering and rewriting of
    the eager emission stream), `into_program`, the post-DCE `proven_booleans`
    pruning, and the monotonicity early-stop of `taint_warnings`.
-/

namespace Achronyme.Optimize.BitPatternAndFused

open Achronyme.Field Achronyme.Optimize

/-! ## Part 0 — list / arithmetic helpers (no field involved) -/

/-- `∑ 2 ^ x` over a list of bit positions. -/
def powSum : List Nat → Nat
  | [] => 0
  | x :: xs => 2 ^ x + powSum xs

theorem powSum_erase {n : Nat} : ∀ {l : List Nat}, n ∈ l → powSum l = 2 ^ n + powSum (l.erase n)
  | [], h => by cases h
  | x :: xs, h => by
    by_cases hx : x = n
    · subst hx
      simp [powSum]
    · have hmem : n ∈ xs := by
        rcases List.mem_cons.mp h with h | h
        · exact absurd h.symm hx
        · exact h
      have ih := powSum_erase hmem
      have he : (x :: xs).erase n = x :: xs.erase n := by
        simp [hx]
      rw [he]
      simp only [powSum]
      omega

/-- Distinct positions below `n` sum to less than `2 ^ n`. -/
theorem powSum_lt : ∀ (n : Nat) (l : List Nat), l.Nodup → (∀ x ∈ l, x < n) → powSum l < 2 ^ n
  | 0, l, _, hlt => by
    cases l with
    | nil => simp [powSum]
    | cons x xs => exact absurd (hlt x List.mem_cons_self) (Nat.not_lt_zero _)
  | n + 1, l, hnd, hlt => by
    have hpow : 2 ^ (n + 1) = 2 ^ n + 2 ^ n := by rw [Nat.pow_succ]; omega
    by_cases hn : n ∈ l
    · have ih := powSum_lt n (l.erase n) (hnd.erase n) (by
        intro x hx
        have hx' := (hnd.mem_erase_iff).mp hx
        have := hlt x hx'.2
        have := hx'.1
        omega)
      rw [powSum_erase hn]
      omega
    · have ih := powSum_lt n l hnd (by
        intro x hx
        have := hlt x hx
        have : x ≠ n := fun e => hn (e ▸ hx)
        omega)
      omega

/-- Pigeonhole: a duplicate-free list of naturals below `n` has at most `n` entries. -/
theorem nodup_length_le : ∀ (n : Nat) (l : List Nat), l.Nodup → (∀ x ∈ l, x < n) → l.length ≤ n
  | 0, l, _, hlt => by
    cases l with
    | nil => simp
    | cons x xs => exact absurd (hlt x List.mem_cons_self) (Nat.not_lt_zero _)
  | n + 1, l, hnd, hlt => by
    by_cases hn : n ∈ l
    · have ih := nodup_length_le n (l.erase n) (hnd.erase n) (by
        intro x hx
        have hx' := (hnd.mem_erase_iff).mp hx
        have := hlt x hx'.2
        have := hx'.1
        omega)
      rw [List.length_erase_of_mem hn] at ih
      omega
    · have ih := nodup_length_le n l hnd (by
        intro x hx
        have := hlt x hx
        have : x ≠ n := fun e => hn (e ▸ hx)
        omega)
      omega

/-- Pigeonhole, surjective form: `n` distinct naturals below `n` hit every `i < n`. -/
theorem mem_of_nodup_length_eq {n : Nat} {l : List Nat} (hnd : l.Nodup) (hlt : ∀ x ∈ l, x < n)
    (hlen : l.length = n) : ∀ i, i < n → i ∈ l := by
  intro i hi
  by_cases h : i ∈ l
  · exact h
  · have := nodup_length_le n (i :: l) (List.nodup_cons.mpr ⟨h, hnd⟩) (by
      intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact hi
      · exact hlt x hx)
    simp only [List.length_cons] at this
    omega

theorem filterMap_congr_mem {α β : Type} {f g : α → Option β} : ∀ {l : List α},
    (∀ x ∈ l, f x = g x) → l.filterMap f = l.filterMap g
  | [], _ => rfl
  | x :: xs, h => by
    simp only [List.filterMap_cons, h x List.mem_cons_self,
      filterMap_congr_mem (fun y hy => h y (List.mem_cons_of_mem _ hy))]

/-- The bit positions are exactly `{0, 1, …, n-1}`, each recorded once. -/
def ContiguousBits (ps : List Nat) (n : Nat) : Prop :=
  ps.Nodup ∧ ps.length = n ∧ ∀ i, i ∈ ps ↔ i < n

/-- The check of `try_extract_weighted_sum`: distinct positions whose maximum is
`len - 1` form the contiguous range (the `min_pos == 0` test is implied). -/
theorem contiguous_of_nodup_max {ps : List Nat} (hnd : ps.Nodup)
    (hmax : ∀ x ∈ ps, x < ps.length) : ContiguousBits ps ps.length :=
  ⟨hnd, rfl, fun i => ⟨hmax i, mem_of_nodup_length_eq hnd hmax rfl i⟩⟩

theorem count_eq_one_of_nodup {i : Nat} : ∀ {l : List Nat}, l.Nodup → i ∈ l → l.count i = 1
  | [], _, h => by cases h
  | x :: xs, hnd, h => by
    have hp := List.nodup_cons.mp hnd
    by_cases hx : x = i
    · subst hx
      simp [List.count_eq_zero_of_not_mem hp.1]
    · have hmem : i ∈ xs := by
        rcases List.mem_cons.mp h with h | h
        · exact absurd h.symm hx
        · exact h
      simp [hx, count_eq_one_of_nodup hp.2 hmem]

/-- **Exactness of the contiguity invariant**: `count = n` and every position `i < n`
appears exactly once (and no other position appears). -/
theorem contiguousBits_exact {ps : List Nat} {n : Nat} (h : ContiguousBits ps n) :
    ps.length = n ∧ (∀ i, i < n → ps.count i = 1) ∧ ∀ i, n ≤ i → ps.count i = 0 := by
  refine ⟨h.2.1, fun i hi => count_eq_one_of_nodup h.1 ((h.2.2 i).mpr hi), fun i hi => ?_⟩
  apply List.count_eq_zero_of_not_mem
  intro hm
  have := (h.2.2 i).mp hm
  omega

/-! ### `WeightedSumAcc` (`fused/facts.rs`) -/

/-- The accumulator of `collect_weighted_sum`. `seen` abstracts the `[u64; 4]` bitmask
plus the `seen_high` spill vector (a set of recorded positions). -/
structure WeightedSumAcc where
  seen : List Nat
  count : Nat
  minPos : Nat
  maxPos : Nat

/-- `WeightedSumAcc::new` (`min_pos = u32::MAX`, `max_pos = 0`). -/
def WeightedSumAcc.new : WeightedSumAcc := ⟨[], 0, 4294967295, 0⟩

/-- `WeightedSumAcc::record`: fails on a duplicate position. -/
def WeightedSumAcc.record (acc : WeightedSumAcc) (pos : Nat) : Option WeightedSumAcc :=
  if pos ∈ acc.seen then none
  else some ⟨pos :: acc.seen, acc.count + 1,
    if pos < acc.minPos then pos else acc.minPos,
    if pos > acc.maxPos then pos else acc.maxPos⟩

/-- Recording the positions of a sum tree left to right, aborting on the first duplicate. -/
def WeightedSumAcc.recordAll : WeightedSumAcc → List Nat → Option WeightedSumAcc
  | acc, [] => some acc
  | acc, x :: xs =>
    match acc.record x with
    | some a => a.recordAll xs
    | none => none

/-- The bitmask invariants. -/
structure WeightedSumAcc.Inv (acc : WeightedSumAcc) : Prop where
  nodup : acc.seen.Nodup
  count_eq : acc.count = acc.seen.length
  le_max : ∀ x ∈ acc.seen, x ≤ acc.maxPos
  min_le : ∀ x ∈ acc.seen, acc.minPos ≤ x
  max_mem : acc.maxPos = 0 ∨ acc.maxPos ∈ acc.seen

theorem WeightedSumAcc.new_inv : WeightedSumAcc.new.Inv :=
  ⟨List.nodup_nil, rfl, fun _ h => (by cases h), fun _ h => (by cases h), Or.inl rfl⟩

theorem WeightedSumAcc.record_spec {acc a : WeightedSumAcc} {x : Nat} (hinv : acc.Inv)
    (h : acc.record x = some a) : a.Inv ∧ a.seen = x :: acc.seen ∧ x ∉ acc.seen := by
  unfold WeightedSumAcc.record at h
  split at h
  · cases h
  · next hx =>
    cases h
    refine ⟨⟨List.nodup_cons.mpr ⟨hx, hinv.nodup⟩, ?_, ?_, ?_, ?_⟩, rfl, hx⟩
    · simp [hinv.count_eq]
    · intro y hy
      rcases List.mem_cons.mp hy with rfl | hy
      · show y ≤ (if y > acc.maxPos then y else acc.maxPos)
        split <;> omega
      · have := hinv.le_max y hy
        show y ≤ (if x > acc.maxPos then x else acc.maxPos)
        split <;> omega
    · intro y hy
      rcases List.mem_cons.mp hy with rfl | hy
      · show (if y < acc.minPos then y else acc.minPos) ≤ y
        split <;> omega
      · have := hinv.min_le y hy
        show (if x < acc.minPos then x else acc.minPos) ≤ y
        split <;> omega
    · show (if x > acc.maxPos then x else acc.maxPos) = 0 ∨
        (if x > acc.maxPos then x else acc.maxPos) ∈ x :: acc.seen
      split
      · exact Or.inr List.mem_cons_self
      · exact hinv.max_mem.imp id (List.mem_cons_of_mem _)

theorem WeightedSumAcc.recordAll_spec : ∀ (ps : List Nat) {acc a : WeightedSumAcc}, acc.Inv →
    acc.recordAll ps = some a →
    a.Inv ∧ ps.Nodup ∧ (∀ x ∈ ps, x ∉ acc.seen) ∧ (∀ x, x ∈ a.seen ↔ x ∈ ps ∨ x ∈ acc.seen) ∧
      a.seen.length = ps.length + acc.seen.length
  | [], acc, a, hinv, h => by
    simp only [WeightedSumAcc.recordAll, Option.some.injEq] at h
    subst h
    exact ⟨hinv, List.nodup_nil, fun _ hx => (by cases hx), fun x => (by simp), (by simp)⟩
  | x :: xs, acc, a, hinv, h => by
    simp only [WeightedSumAcc.recordAll] at h
    cases hr : acc.record x with
    | none => rw [hr] at h; cases h
    | some b =>
      rw [hr] at h
      obtain ⟨hbinv, hbseen, hx⟩ := WeightedSumAcc.record_spec hinv hr
      obtain ⟨hainv, hnd, hfresh, hmem, hlen⟩ := WeightedSumAcc.recordAll_spec xs hbinv h
      rw [hbseen] at hfresh hmem hlen
      refine ⟨hainv, List.nodup_cons.mpr ⟨fun hxs => hfresh x hxs List.mem_cons_self, hnd⟩,
        ?_, ?_, ?_⟩
      · intro y hy
        rcases List.mem_cons.mp hy with rfl | hy
        · exact hx
        · exact fun hya => hfresh y hy (List.mem_cons_of_mem _ hya)
      · intro y
        rw [hmem y]
        simp only [List.mem_cons]
        constructor
        · rintro (h | h | h)
          · exact Or.inl (Or.inr h)
          · exact Or.inl (Or.inl h)
          · exact Or.inr h
        · rintro ((h | h) | h)
          · exact Or.inr (Or.inl h)
          · exact Or.inl h
          · exact Or.inr (Or.inr h)
      · simp only [List.length_cons] at hlen ⊢
        omega

theorem WeightedSumAcc.recordAll_complete : ∀ (ps : List Nat) (acc : WeightedSumAcc),
    ps.Nodup → (∀ x ∈ ps, x ∉ acc.seen) → ∃ a, acc.recordAll ps = some a
  | [], acc, _, _ => ⟨acc, rfl⟩
  | x :: xs, acc, hnd, hfresh => by
    have hp := List.nodup_cons.mp hnd
    have hx : x ∉ acc.seen := hfresh x List.mem_cons_self
    have hr : acc.record x = some ⟨x :: acc.seen, acc.count + 1,
        if x < acc.minPos then x else acc.minPos,
        if x > acc.maxPos then x else acc.maxPos⟩ := by
      simp [WeightedSumAcc.record, hx]
    simp only [WeightedSumAcc.recordAll, hr]
    apply WeightedSumAcc.recordAll_complete xs _ hp.2
    intro y hy hmem
    rcases List.mem_cons.mp hmem with rfl | hmem
    · exact hp.1 hy
    · exact hfresh y (List.mem_cons_of_mem _ hy) hmem

/-- The acceptance test of `extract_weighted_sum` on the recorded positions:
`count != 0 && min_pos == 0 && max_pos == count - 1`. -/
def acceptPositions (ps : List Nat) : Option Nat :=
  match WeightedSumAcc.new.recordAll ps with
  | some acc =>
    if acc.count = 0 ∨ acc.minPos ≠ 0 ∨ acc.maxPos ≠ acc.count - 1 then none else some acc.count
  | none => none

/-- **Tightness of the `WeightedSumAcc` invariants.** The accumulator accepts with
`n` iff the positions are non-empty, duplicate-free and exactly `{0, …, n-1}`. -/
theorem acceptPositions_eq_some_iff (ps : List Nat) (n : Nat) :
    acceptPositions ps = some n ↔ 0 < n ∧ ContiguousBits ps n := by
  constructor
  · intro h
    unfold acceptPositions at h
    split at h
    · next acc hacc =>
      obtain ⟨hinv, hnd, -, hmem, hlen⟩ :=
        WeightedSumAcc.recordAll_spec ps WeightedSumAcc.new_inv hacc
      split at h
      · cases h
      · next hc =>
        simp only [Option.some.injEq] at h
        have hcnt := hinv.count_eq
        simp only [WeightedSumAcc.new, List.length_nil, Nat.add_zero] at hlen
        have hc0 : acc.count ≠ 0 := fun e => hc (Or.inl e)
        have hmx : acc.maxPos = acc.count - 1 :=
          Classical.byContradiction fun e => hc (Or.inr (Or.inr e))
        have hlenn : ps.length = n := by omega
        refine ⟨by omega, ?_⟩
        rw [← hlenn]
        apply contiguous_of_nodup_max hnd
        intro x hx
        have := hinv.le_max x ((hmem x).mpr (Or.inl hx))
        omega
    · cases h
  · rintro ⟨hn, hnd, hlen, hmem⟩
    obtain ⟨acc, hacc⟩ := WeightedSumAcc.recordAll_complete ps WeightedSumAcc.new hnd
      (fun _ _ h => by cases h)
    obtain ⟨hinv, -, -, hseen, hslen⟩ :=
      WeightedSumAcc.recordAll_spec ps WeightedSumAcc.new_inv hacc
    simp only [WeightedSumAcc.new, List.length_nil, Nat.add_zero] at hslen
    have hseen' : ∀ x, x ∈ acc.seen ↔ x < n := by
      intro x
      rw [hseen x, ← hmem x]
      simp [WeightedSumAcc.new]
    have hcnt : acc.count = n := by rw [hinv.count_eq, hslen, hlen]
    have hmin : acc.minPos = 0 := by
      have := hinv.min_le 0 ((hseen' 0).mpr hn)
      omega
    have hmax : acc.maxPos = n - 1 := by
      have h1 := hinv.le_max (n - 1) ((hseen' (n - 1)).mpr (by omega))
      rcases hinv.max_mem with h0 | hm
      · omega
      · have := (hseen' _).mp hm
        omega
    unfold acceptPositions
    rw [hacc]
    show (if acc.count = 0 ∨ acc.minPos ≠ 0 ∨ acc.maxPos ≠ acc.count - 1 then none
      else some acc.count) = some n
    rw [hcnt, hmin, hmax]
    split
    · next h => exact absurd h (by omega)
    · rfl

/-! ## Part 5 (field-free) — taint propagation monotonicity early-stop -/

section Taint

variable {F : Type}

/-- One instruction of the reverse sweep of `propagate_constrained`: a constrained
result constrains all operands. -/
def taintSweepStep (C : SsaVar → Bool) (i : IRInst F) : SsaVar → Bool :=
  if C i.result then markAll C i.operands else C

/-- One full in-place pass `for inst in program.iter().rev()`. -/
def taintSweep (prog : List (IRInst F)) (C : SsaVar → Bool) : SsaVar → Bool :=
  prog.reverse.foldl taintSweepStep C

/-- The iterate `C_k` after `k` passes of the `loop`. -/
def taintIter (prog : List (IRInst F)) (C₀ : SsaVar → Bool) : Nat → SsaVar → Bool
  | 0 => C₀
  | k + 1 => taintSweep prog (taintIter prog C₀ k)

/-- `C` is a fixpoint of the propagation: closed under "constrained result ⇒
constrained operands". -/
def IsTaintClosed (prog : List (IRInst F)) (C : SsaVar → Bool) : Prop :=
  ∀ i ∈ prog, C i.result = true → ∀ v ∈ i.operands, C v = true

theorem taintSweepStep_mono (C : SsaVar → Bool) (i : IRInst F) {v : SsaVar}
    (h : C v = true) : taintSweepStep C i v = true := by
  unfold taintSweepStep
  split
  · simp [markAll, h]
  · exact h

theorem taintFold_mono : ∀ (l : List (IRInst F)) (C : SsaVar → Bool) {v : SsaVar},
    C v = true → l.foldl taintSweepStep C v = true
  | [], _, _, h => h
  | i :: l, C, _, h => taintFold_mono l _ (taintSweepStep_mono C i h)

/-- Each pass is inflationary. -/
theorem taintSweep_mono (prog : List (IRInst F)) (C : SsaVar → Bool) {v : SsaVar}
    (h : C v = true) : taintSweep prog C v = true :=
  taintFold_mono _ C h

/-- The iterates form an increasing chain. -/
theorem taintIter_mono (prog : List (IRInst F)) (C₀ : SsaVar → Bool) {k m : Nat} (hkm : k ≤ m)
    {v : SsaVar} (h : taintIter prog C₀ k v = true) : taintIter prog C₀ m v = true := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le hkm
  induction d with
  | zero => exact h
  | succ d ih => exact taintSweep_mono prog _ (ih (Nat.le_add_right _ _))

theorem taintFold_le_closed {prog : List (IRInst F)} {D : SsaVar → Bool}
    (hD : IsTaintClosed prog D) : ∀ (l : List (IRInst F)) (C : SsaVar → Bool),
    (∀ i ∈ l, i ∈ prog) → (∀ v, C v = true → D v = true) →
    ∀ v, l.foldl taintSweepStep C v = true → D v = true
  | [], _, _, hC => hC
  | i :: l, C, hl, hC => by
    apply taintFold_le_closed hD l _ (fun j hj => hl j (List.mem_cons_of_mem _ hj))
    intro v hv
    unfold taintSweepStep at hv
    split at hv
    · next hres =>
      simp only [markAll, Bool.or_eq_true, List.contains_iff_mem] at hv
      rcases hv with hv | hv
      · exact hD i (hl i List.mem_cons_self) (hC _ hres) v hv
      · exact hC v hv
    · exact hC v hv

/-- Every iterate lies below every closed superset of `C₀` — in particular below the
least fixpoint `C_*`. -/
theorem taintIter_le_closed {prog : List (IRInst F)} {C₀ D : SsaVar → Bool}
    (hD : IsTaintClosed prog D) (h0 : ∀ v, C₀ v = true → D v = true) :
    ∀ (k : Nat) (v : SsaVar), taintIter prog C₀ k v = true → D v = true
  | 0, v, h => h0 v h
  | k + 1, v, h =>
    taintFold_le_closed hD prog.reverse _ (fun _ hi => List.mem_reverse.mp hi)
      (taintIter_le_closed hD h0 k) v h

theorem taintFold_closes : ∀ (l : List (IRInst F)) (C : SsaVar → Bool) (i : IRInst F),
    i ∈ l → C i.result = true → ∀ v ∈ i.operands, l.foldl taintSweepStep C v = true
  | [], _, _, h, _, _, _ => by cases h
  | j :: l, C, i, h, hres, v, hv => by
    rcases List.mem_cons.mp h with heq | h
    · rw [List.foldl_cons]
      apply taintFold_mono
      rw [← heq]
      simp [taintSweepStep, hres, markAll, hv]
    · exact taintFold_closes l _ i h (taintSweepStep_mono C j hres) v hv

/-- When a pass changes nothing (`!changed`), the set is a fixpoint. -/
theorem taintSweep_fixed_closed {prog : List (IRInst F)} {C : SsaVar → Bool}
    (hfix : ∀ v, taintSweep prog C v = C v) : IsTaintClosed prog C := by
  intro i hi hres v hv
  rw [← hfix v]
  exact taintFold_closes prog.reverse C i (List.mem_reverse.mpr hi) hres v hv

/-- `TaintWarning` (name / visibility / span are per-input data independent of the
constrained set and are omitted). -/
inductive TaintWarning where
  | unusedInput (v : SsaVar)
  | underConstrained (v : SsaVar)

/-- `collect_warnings`. -/
def taintWarnings (used C : SsaVar → Bool) (inputs : List SsaVar) : List TaintWarning :=
  inputs.filterMap (fun v =>
    if used v = false then some (.unusedInput v)
    else if C v = false then some (.underConstrained v)
    else none)

/-- The early-stop test of `FusedInstructionStream::taint_warnings`:
`inputs.iter().all(|v| !used_vars.contains(v) || constrained_vars.contains(v))`. -/
def EarlyStop (used C : SsaVar → Bool) (inputs : List SsaVar) : Prop :=
  ∀ v ∈ inputs, used v = true → C v = true

/-- Once the early-stop test holds, any superset of the constrained set yields the
same warning list. -/
theorem taintWarnings_eq_of_superset {used C C' : SsaVar → Bool} {inputs : List SsaVar}
    (hstop : EarlyStop used C inputs) (hsup : ∀ v, C v = true → C' v = true) :
    taintWarnings used C' inputs = taintWarnings used C inputs := by
  unfold taintWarnings
  apply filterMap_congr_mem
  intro v hv
  cases hu : used v with
  | false => simp
  | true =>
    have hc := hstop v hv hu
    simp [hc, hsup v hc]

/-- **Taint propagation early-stop soundness.** If at iterate `C_k` every used input
is already constrained, then (1) for all `m ≥ k` membership of every used input in
`C_m` coincides with `C_k` and the emitted warning list is identical; (2) the same
holds for every fixpoint `C_*` above `C₀` (in particular the least one, the result of
running `propagate_constrained` to completion). -/
theorem taint_monotonic_early_stop_sound (prog : List (IRInst F)) (C₀ used : SsaVar → Bool)
    (inputs : List SsaVar) (k : Nat) (hstop : EarlyStop used (taintIter prog C₀ k) inputs) :
    (∀ m, k ≤ m →
      (∀ v ∈ inputs, used v = true →
        (taintIter prog C₀ m v = true ↔ taintIter prog C₀ k v = true)) ∧
      taintWarnings used (taintIter prog C₀ m) inputs =
        taintWarnings used (taintIter prog C₀ k) inputs) ∧
    (∀ Cstar : SsaVar → Bool, IsTaintClosed prog Cstar → (∀ v, C₀ v = true → Cstar v = true) →
      (∀ v ∈ inputs, used v = true → (Cstar v = true ↔ taintIter prog C₀ k v = true)) ∧
      taintWarnings used Cstar inputs = taintWarnings used (taintIter prog C₀ k) inputs) := by
  constructor
  · intro m hkm
    exact ⟨fun v hv hu => ⟨fun _ => hstop v hv hu, taintIter_mono prog C₀ hkm⟩,
      taintWarnings_eq_of_superset hstop (fun _ h => taintIter_mono prog C₀ hkm h)⟩
  · intro Cstar hclosed h0
    have hsup := taintIter_le_closed hclosed h0 k
    exact ⟨fun v hv hu => ⟨fun _ => hstop v hv hu, hsup v⟩,
      taintWarnings_eq_of_superset hstop hsup⟩

/-- Corollary: stopping early at pass `k` emits the same warnings as the reference
loop, which exits at the first pass `n` that changes nothing. -/
theorem taint_early_stop_eq_full_fixpoint (prog : List (IRInst F)) (C₀ used : SsaVar → Bool)
    (inputs : List SsaVar) (k n : Nat) (hstop : EarlyStop used (taintIter prog C₀ k) inputs)
    (hfix : ∀ v, taintSweep prog (taintIter prog C₀ n) v = taintIter prog C₀ n v) :
    taintWarnings used (taintIter prog C₀ n) inputs =
      taintWarnings used (taintIter prog C₀ k) inputs :=
  ((taint_monotonic_early_stop_sound prog C₀ used inputs k hstop).2 _
    (taintSweep_fixed_closed hfix) (fun _ h => taintIter_mono prog C₀ (Nat.zero_le n) h)).2

end Taint

variable {p : Nat} [FactPrime p]

/-! ## Part 1 — boolean enforcement detection -/

theorem isBool_of_mul_sub_one {x : Fp p} (h : x * (x - 1) = 0) : IsBool x :=
  (PrimeField.bool_mul_sub_self_eq_zero x).mp h

theorem isBool_of_sub_one_mul {x : Fp p} (h : (x - 1) * x = 0) : IsBool x := by
  rw [PrimeField.mul_comm] at h
  exact isBool_of_mul_sub_one h

/-- **The pattern itself, in all four orientations.** `AssertEq(Mul(v, Sub(v, 1)), 0)`,
`AssertEq(Mul(Sub(v, 1), v), 0)` and the two `0 = Mul(…)` forms force `v ∈ {0, 1}`. -/
theorem boolEnforcementPattern_sound {env : SsaVar → Fp p} {v s one m z r : SsaVar}
    (hone : SatInst env (.const one 1)) (hzero : SatInst env (.const z 0))
    (hsub : SatInst env (.sub s v one))
    (hmul : SatInst env (.mul m v s) ∨ SatInst env (.mul m s v))
    (hassert : SatInst env (.assertEq r m z) ∨ SatInst env (.assertEq r z m)) :
    env v = 0 ∨ env v = 1 := by
  simp only [SatInst] at hone hzero hsub hmul hassert
  have hm0 : env m = 0 := by
    rcases hassert with h | h
    · rw [h.1, hzero]
    · rw [← h.1, hzero]
  rcases hmul with h | h
  · apply isBool_of_mul_sub_one
    rw [← hone, ← hsub, ← h, hm0]
  · apply isBool_of_sub_one_mul
    rw [← hone, ← hsub, ← h, hm0]

/-- **`try_detect_boolean_enforcement` is sound** on a satisfied `AssertEq`, whichever
side the detector is run on (`detect_bit_patterns_with` tries both). -/
theorem detectBoolEnforcement_sound {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {env : SsaVar → Fp p} (hd : DefsOK defs cdefs env)
    {r lhs rhs v : SsaVar} (hassert : SatInst env (.assertEq r lhs rhs))
    (h : detectBoolEnforcement defs cdefs lhs rhs = some v ∨
      detectBoolEnforcement defs cdefs rhs lhs = some v) :
    env v = 0 ∨ env v = 1 := by
  simp only [SatInst] at hassert
  rcases h with h | h
  · exact _root_.Achronyme.Optimize.detectBoolEnforcement_sound hd h hassert.1
  · exact _root_.Achronyme.Optimize.detectBoolEnforcement_sound hd h hassert.1.symm

/-! ### `post_fold_zero` / `post_fold_one` vs `ConstIndex` -/

/-- The constant-tracking state of `fused/scan.rs`: the fold pass's in-flight
`constants` map (which also receives `RangeCheck` propagations) and the two bitsets
of variables whose *post-fold defining instruction* is `Const(0)` / `Const(1)`. -/
structure ScanConsts (p : Nat) where
  constants : SsaVar → Option (Fp p)
  zero : SsaVar → Bool
  one : SsaVar → Bool

/-- The empty scan state. -/
def ScanConsts.empty : ScanConsts p := ⟨fun _ => none, fun _ => false, fun _ => false⟩

/-- One scan step over the post-fold view of an event. A (possibly folded) `Const`
updates `constants` *and* the bitsets; a satisfied `RangeCheck` over a known constant
propagates into `constants` only. -/
def scanStep (maxRangeBits : Nat) (s : ScanConsts p) : IRInst (Fp p) → ScanConsts p
  | .const r v =>
    { constants := cset s.constants r v
      zero := if v = 0 then markB s.zero r else s.zero
      one := if v = 1 then markB s.one r else s.one }
  | .rangeCheck r a bits =>
    match s.constants a with
    | some v =>
      if bits ≤ maxRangeBits ∧ v.val < 2 ^ bits then
        { s with constants := cset s.constants r v }
      else s
    | none => s
  | _ => s

/-- The scan over a whole (post-fold) stream. -/
def scanConsts (maxRangeBits : Nat) (prog : List (IRInst (Fp p))) : ScanConsts p :=
  prog.foldl (scanStep maxRangeBits) ScanConsts.empty

theorem scanStep_zero (m : Nat) (s : ScanConsts p) (i : IRInst (Fp p)) (v : SsaVar) :
    (scanStep m s i).zero v = true ↔ s.zero v = true ∨ i = .const v 0 := by
  cases i with
  | const r c =>
    simp only [scanStep]
    by_cases hc : c = 0
    · simp only [hc, ite_true, markB, Bool.or_eq_true, beq_iff_eq, IRInst.const.injEq, and_true]
      constructor
      · rintro (h | h)
        · exact Or.inr h.symm
        · exact Or.inl h
      · rintro (h | h)
        · exact Or.inr h
        · exact Or.inl h.symm
    · simp [hc]
  | rangeCheck r a bits =>
    simp only [scanStep]
    split
    · split <;> simp
    · simp
  | _ => simp [scanStep]

theorem scanStep_one (m : Nat) (s : ScanConsts p) (i : IRInst (Fp p)) (v : SsaVar) :
    (scanStep m s i).one v = true ↔ s.one v = true ∨ i = .const v 1 := by
  cases i with
  | const r c =>
    simp only [scanStep]
    by_cases hc : c = 1
    · simp only [hc, ite_true, markB, Bool.or_eq_true, beq_iff_eq, IRInst.const.injEq, and_true]
      constructor
      · rintro (h | h)
        · exact Or.inr h.symm
        · exact Or.inl h
      · rintro (h | h)
        · exact Or.inr h
        · exact Or.inl h.symm
    · simp [hc]
  | rangeCheck r a bits =>
    simp only [scanStep]
    split
    · split <;> simp
    · simp
  | _ => simp [scanStep]

theorem scanFold_zero (m : Nat) : ∀ (prog : List (IRInst (Fp p))) (s : ScanConsts p) (v : SsaVar),
    (prog.foldl (scanStep m) s).zero v = true ↔ s.zero v = true ∨ IRInst.const v 0 ∈ prog
  | [], s, v => by simp
  | i :: is, s, v => by
    rw [List.foldl_cons, scanFold_zero m is, scanStep_zero, List.mem_cons, or_assoc]
    constructor
    · rintro (h | h | h)
      · exact Or.inl h
      · exact Or.inr (Or.inl h.symm)
      · exact Or.inr (Or.inr h)
    · rintro (h | h | h)
      · exact Or.inl h
      · exact Or.inr (Or.inl h.symm)
      · exact Or.inr (Or.inr h)

theorem scanFold_one (m : Nat) : ∀ (prog : List (IRInst (Fp p))) (s : ScanConsts p) (v : SsaVar),
    (prog.foldl (scanStep m) s).one v = true ↔ s.one v = true ∨ IRInst.const v 1 ∈ prog
  | [], s, v => by simp
  | i :: is, s, v => by
    rw [List.foldl_cons, scanFold_one m is, scanStep_one, List.mem_cons, or_assoc]
    constructor
    · rintro (h | h | h)
      · exact Or.inl h
      · exact Or.inr (Or.inl h.symm)
      · exact Or.inr (Or.inr h)
    · rintro (h | h | h)
      · exact Or.inl h
      · exact Or.inr (Or.inl h.symm)
      · exact Or.inr (Or.inr h)

/-- `post_fold_zero` holds exactly the variables defined by a `Const(0)`. -/
theorem postFoldZero_iff_mem (m : Nat) (prog : List (IRInst (Fp p))) (v : SsaVar) :
    (scanConsts m prog).zero v = true ↔ IRInst.const v 0 ∈ prog := by
  unfold scanConsts
  rw [scanFold_zero]
  simp [ScanConsts.empty]

/-- `post_fold_one` holds exactly the variables defined by a `Const(1)`. -/
theorem postFoldOne_iff_mem (m : Nat) (prog : List (IRInst (Fp p))) (v : SsaVar) :
    (scanConsts m prog).one v = true ↔ IRInst.const v 1 ∈ prog := by
  unfold scanConsts
  rw [scanFold_one]
  simp [ScanConsts.empty]

/-- Each variable has at most one `Const` definition (the scan poisons duplicate
definitions, `ScanPoison::DuplicateDef`). -/
def ConstUnique (prog : List (IRInst (Fp p))) : Prop :=
  ∀ v c c', IRInst.const v c ∈ prog → IRInst.const v c' ∈ prog → c = c'

omit [FactPrime p] in
theorem mem_of_buildConsts_eq_some {prog : List (IRInst (Fp p))} {v : SsaVar} {c : Fp p}
    (h : buildConsts prog v = some c) : IRInst.const v c ∈ prog := by
  unfold buildConsts at h
  obtain ⟨a, ha, hfa⟩ := List.exists_of_findSome?_eq_some h
  have ha' := List.mem_reverse.mp ha
  cases a with
  | const r c' =>
    simp only at hfa
    split at hfa
    · next hr =>
      simp only [Option.some.injEq] at hfa
      rw [← hr, ← hfa]
      exact ha'
    · cases hfa
  | _ => cases hfa

omit [FactPrime p] in
/-- `ConstIndex::get` returns `c` exactly when the defining instruction is `Const(c)`. -/
theorem buildConsts_eq_some_iff {prog : List (IRInst (Fp p))} (hu : ConstUnique prog)
    (v : SsaVar) (c : Fp p) : buildConsts prog v = some c ↔ IRInst.const v c ∈ prog := by
  refine ⟨mem_of_buildConsts_eq_some, fun hmem => ?_⟩
  cases hb : buildConsts prog v with
  | some c' => rw [hu v c c' hmem (mem_of_buildConsts_eq_some hb)]
  | none =>
    unfold buildConsts at hb
    have := List.findSome?_eq_none_iff.mp hb _ (List.mem_reverse.mpr hmem)
    simp at this

/-- **`post_fold_zero` matches the `ConstIndex` lookup exactly.** -/
theorem postFoldZero_eq_constIndex (m : Nat) {prog : List (IRInst (Fp p))}
    (hu : ConstUnique prog) (v : SsaVar) :
    (scanConsts m prog).zero v = true ↔ buildConsts prog v = some 0 := by
  rw [postFoldZero_iff_mem, buildConsts_eq_some_iff hu]

/-- **`post_fold_one` matches the `ConstIndex` lookup exactly.** -/
theorem postFoldOne_eq_constIndex (m : Nat) {prog : List (IRInst (Fp p))}
    (hu : ConstUnique prog) (v : SsaVar) :
    (scanConsts m prog).one v = true ↔ buildConsts prog v = some 1 := by
  rw [postFoldOne_iff_mem, buildConsts_eq_some_iff hu]

/-- **No false positives from `RangeCheck` propagation.** A variable that is not
defined by a `Const` is in neither bitset and has no `ConstIndex` entry, whatever
the fold pass's `constants` map says about it. -/
theorem postFold_excludes_rangeCheck_propagation (m : Nat) (prog : List (IRInst (Fp p)))
    (r : SsaVar) (hnc : ∀ c, IRInst.const r c ∉ prog) :
    (scanConsts m prog).zero r = false ∧ (scanConsts m prog).one r = false ∧
      buildConsts prog r = none := by
  refine ⟨?_, ?_, ?_⟩
  · cases h : (scanConsts m prog).zero r with
    | false => rfl
    | true => exact absurd ((postFoldZero_iff_mem m prog r).mp h) (hnc 0)
  · cases h : (scanConsts m prog).one r with
    | false => rfl
    | true => exact absurd ((postFoldOne_iff_mem m prog r).mp h) (hnc 1)
  · cases h : buildConsts prog r with
    | none => rfl
    | some c => exact absurd (mem_of_buildConsts_eq_some h) (hnc c)

/-- The separation is real: on `[%0 = Const(0); %1 = RangeCheck(%0, 1)]` the in-flight
`constants` map knows `%1 = 0`, yet `%1` is not in `post_fold_zero` and has no
`ConstIndex` entry. Using `constants` instead of the bitsets would diverge from the
reference `bit_pattern` pass. -/
theorem rangeCheck_propagation_witness (m : Nat) (hm : 1 ≤ m) :
    (scanConsts m [IRInst.const 0 (0 : Fp p), .rangeCheck 1 0 1]).constants 1 = some 0 ∧
      (scanConsts m [IRInst.const 0 (0 : Fp p), .rangeCheck 1 0 1]).zero 1 = false ∧
      buildConsts [IRInst.const 0 (0 : Fp p), .rangeCheck 1 0 1] 1 = none := by
  refine ⟨?_, ?_, ?_⟩
  · simp [scanConsts, scanStep, ScanConsts.empty, cset, hm]
  · exact (postFold_excludes_rangeCheck_propagation m _ 1 (by simp)).1
  · exact (postFold_excludes_rangeCheck_propagation m _ 1 (by simp)).2.2

/-- Fused `is_sub_one` (`facts.rs`): `post_fold_one.contains(rhs)` replaces the
`ConstIndex` lookup. -/
def isSubOneFused (defs : SsaVar → Option (IRInst (Fp p))) (one : SsaVar → Bool)
    (var base : SsaVar) : Bool :=
  match defs var with
  | some (.sub _ l r) => l == base && one r
  | _ => false

/-- Fused `detect_boolean_enforcement` (`facts.rs`). -/
def detectBoolEnforcementFused (defs : SsaVar → Option (IRInst (Fp p)))
    (zero one : SsaVar → Bool) (mulSide zeroSide : SsaVar) : Option SsaVar :=
  if zero zeroSide then
    match defs mulSide with
    | some (.mul _ a b) =>
      if isSubOneFused defs one b a then some a
      else if isSubOneFused defs one a b then some b
      else none
    | _ => none
  else none

theorem isSubOneFused_eq {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {one : SsaVar → Bool}
    (ho : ∀ v, one v = true ↔ cdefs v = some 1) (var base : SsaVar) :
    isSubOneFused defs one var base = isSubOne defs cdefs var base := by
  have hb : ∀ v, one v = (cdefs v == some 1) := by
    intro v
    rw [Bool.eq_iff_iff, ho v, beq_iff_eq]
  cases hdef : defs var with
  | none => simp [isSubOneFused, isSubOne, hdef]
  | some i => cases i <;> simp [isSubOneFused, isSubOne, hdef, hb]

/-- **The bitset shortcut is exact**: with bitsets that agree with the `ConstIndex`,
the fused detector returns the same answer as the reference detector. -/
theorem detectBoolEnforcementFused_eq {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {zero one : SsaVar → Bool}
    (hz : ∀ v, zero v = true ↔ cdefs v = some 0) (ho : ∀ v, one v = true ↔ cdefs v = some 1)
    (mulSide zeroSide : SsaVar) :
    detectBoolEnforcementFused defs zero one mulSide zeroSide =
      detectBoolEnforcement defs cdefs mulSide zeroSide := by
  unfold detectBoolEnforcementFused detectBoolEnforcement
  simp only [isSubOneFused_eq ho]
  cases hc : cdefs zeroSide with
  | none =>
    have : zero zeroSide = false := by
      cases hzz : zero zeroSide with
      | false => rfl
      | true => rw [(hz _).mp hzz] at hc; cases hc
    simp [this]
  | some c =>
    by_cases hc0 : c = 0
    · have : zero zeroSide = true := (hz _).mpr (by rw [hc, hc0])
      simp only [this, ite_true, hc0]
      split <;> simp_all
    · have : zero zeroSide = false := by
        cases hzz : zero zeroSide with
        | false => rfl
        | true =>
          rw [(hz _).mp hzz] at hc
          exact absurd (Option.some.inj hc).symm hc0
      simp [this, hc0]

/-- **Soundness of the fused detector** on the bitsets collected by the scan. -/
theorem detectBoolEnforcementFused_sound (m : Nat) {prog : List (IRInst (Fp p))}
    {defs : SsaVar → Option (IRInst (Fp p))} {env : SsaVar → Fp p}
    (hu : ConstUnique prog) (hd : DefsOK defs (buildConsts prog) env)
    {r lhs rhs v : SsaVar} (hassert : SatInst env (.assertEq r lhs rhs))
    (h : detectBoolEnforcementFused defs (scanConsts m prog).zero (scanConsts m prog).one
        lhs rhs = some v ∨
      detectBoolEnforcementFused defs (scanConsts m prog).zero (scanConsts m prog).one
        rhs lhs = some v) :
    env v = 0 ∨ env v = 1 := by
  rw [detectBoolEnforcementFused_eq (postFoldZero_eq_constIndex m hu)
    (postFoldOne_eq_constIndex m hu),
    detectBoolEnforcementFused_eq (postFoldZero_eq_constIndex m hu)
    (postFoldOne_eq_constIndex m hu)] at h
  exact detectBoolEnforcement_sound hd hassert h

/-! ## Part 2 — weighted boolean sums -/

/-- `∑ bᵢ · 2^posᵢ` over `(boolean_var, bit_position)` pairs, as a natural number. -/
def termsNat (env : SsaVar → Fp p) : List (SsaVar × Nat) → Nat
  | [] => 0
  | t :: ts => (env t.1).val * 2 ^ t.2 + termsNat env ts

omit [FactPrime p] in
theorem termsNat_append (env : SsaVar → Fp p) : ∀ (xs ys : List (SsaVar × Nat)),
    termsNat env (xs ++ ys) = termsNat env xs + termsNat env ys
  | [], ys => by simp [termsNat]
  | x :: xs, ys => by
    simp only [List.cons_append, termsNat, termsNat_append env xs ys]
    omega

theorem isBool_val_le_one {x : Fp p} (h : IsBool x) : x.val ≤ 1 := by
  rcases h with h | h <;> rw [h] <;> simp

theorem termsNat_le_powSum {env : SsaVar → Fp p} : ∀ {ts : List (SsaVar × Nat)},
    (∀ t ∈ ts, IsBool (env t.1)) → termsNat env ts ≤ powSum (ts.map (·.2))
  | [], _ => Nat.le_refl _
  | t :: ts, h => by
    have h1 := isBool_val_le_one (h t List.mem_cons_self)
    have h2 := termsNat_le_powSum (ts := ts) (fun x hx => h x (List.mem_cons_of_mem _ hx))
    have h3 : (env t.1).val * 2 ^ t.2 ≤ 1 * 2 ^ t.2 := Nat.mul_le_mul_right _ h1
    simp only [termsNat, List.map_cons, powSum]
    omega

/-- A sum of boolean-weighted distinct powers of two below `2 ^ n` is below `2 ^ n`. -/
theorem termsNat_lt {env : SsaVar → Fp p} {ts : List (SsaVar × Nat)} {n : Nat}
    (hb : ∀ t ∈ ts, IsBool (env t.1)) (hc : ContiguousBits (ts.map (·.2)) n) :
    termsNat env ts < 2 ^ n :=
  Nat.lt_of_le_of_lt (termsNat_le_powSum hb)
    (powSum_lt n _ hc.1 (fun x hx => (hc.2.2 x).mp hx))

/-- The field value of such a sum has canonical residue below `2 ^ n` — no wrap. -/
theorem terms_range_bound {env : SsaVar → Fp p} {ts : List (SsaVar × Nat)} {n : Nat}
    (hb : ∀ t ∈ ts, IsBool (env t.1)) (hc : ContiguousBits (ts.map (·.2)) n)
    (hp : 2 ^ n ≤ p) : (Fp.ofNat p (termsNat env ts)).val < 2 ^ n := by
  have h := termsNat_lt hb hc
  rw [Fp.val_ofNat_of_lt (Nat.lt_of_lt_of_le h hp)]
  exact h

/-- An arbitrary binary-tree sum of weighted bits, as walked by `decompose_sum`:
a zero constant, a bare boolean (`coefficient 1 = 2^0`), `b * 2^i`, or an `Add`. -/
inductive SumTree where
  | zero
  | bit (b : SsaVar)
  | term (b : SsaVar) (i : Nat)
  | add (l r : SumTree)

/-- The field value of the tree. -/
def SumTree.eval (env : SsaVar → Fp p) : SumTree → Fp p
  | .zero => 0
  | .bit b => env b
  | .term b i => env b * Fp.ofNat p (2 ^ i)
  | .add l r => l.eval env + r.eval env

/-- The `(boolean_var, bit_position)` pairs, left to right. -/
def SumTree.terms : SumTree → List (SsaVar × Nat)
  | .zero => []
  | .bit b => [(b, 0)]
  | .term b i => [(b, i)]
  | .add l r => l.terms ++ r.terms

theorem ofNat_single (x : Fp p) (e : Nat) :
    Fp.ofNat p (x.val * 2 ^ e + 0) = x * Fp.ofNat p (2 ^ e) := by
  rw [Nat.add_zero, Fp.ofNat_mul, Fp.ofNat_val]

theorem ofNat_single_zero (x : Fp p) : Fp.ofNat p (x.val * 2 ^ 0 + 0) = x := by
  rw [Nat.pow_zero, Nat.mul_one, Nat.add_zero, Fp.ofNat_val]

theorem SumTree.eval_eq (env : SsaVar → Fp p) : ∀ t : SumTree,
    t.eval env = Fp.ofNat p (termsNat env t.terms)
  | .zero => Fp.ofNat_zero.symm
  | .bit b => (ofNat_single_zero (env b)).symm
  | .term b i => (ofNat_single (env b) i).symm
  | .add l r => by
    simp only [SumTree.eval, SumTree.terms, termsNat_append, Fp.ofNat_add,
      SumTree.eval_eq env l, SumTree.eval_eq env r]

/-- **Weighted boolean sum range bound.** If `x` is asserted equal (either
orientation) to a binary-tree sum of proven booleans weighted by distinct powers of
two at the contiguous positions `{0, …, n-1}`, and `2 ^ n ≤ p`, then `x` fits in `n`
bits. -/
theorem weightedBooleanSum_range_sound {env : SsaVar → Fp p} (t : SumTree) {n : Nat}
    {s x r : SsaVar} (hbool : ∀ b ∈ t.terms, env b.1 = 0 ∨ env b.1 = 1)
    (hpos : ContiguousBits (t.terms.map (·.2)) n) (hp : 2 ^ n ≤ p)
    (hs : env s = t.eval env)
    (hassert : SatInst env (.assertEq r s x) ∨ SatInst env (.assertEq r x s)) :
    (env x).val < 2 ^ n := by
  have hx : env x = t.eval env := by
    simp only [SatInst] at hassert
    rcases hassert with h | h
    · rw [← h.1, hs]
    · rw [h.1, hs]
  rw [hx, SumTree.eval_eq]
  exact terms_range_bound hbool hpos hp

/-- The value is moreover *exactly* the natural-number weighted sum. -/
theorem weightedBooleanSum_value {env : SsaVar → Fp p} (t : SumTree) {n : Nat}
    (hbool : ∀ b ∈ t.terms, env b.1 = 0 ∨ env b.1 = 1)
    (hpos : ContiguousBits (t.terms.map (·.2)) n) (hp : 2 ^ n ≤ p) :
    (t.eval env).val = termsNat env t.terms := by
  rw [SumTree.eval_eq]
  exact Fp.val_ofNat_of_lt (Nat.lt_of_lt_of_le (termsNat_lt hbool hpos) hp)

/-! ### The detector itself (`decompose_sum`, `is_power_of_two`) -/

/-- `is_power_of_two`: the canonical value is `2 ^ e` (`e` = its trailing zeros). -/
def isPowerOfTwo (c : Fp p) : Option Nat :=
  if c.val = 2 ^ c.val.log2 then some c.val.log2 else none

theorem isPowerOfTwo_sound {c : Fp p} {e : Nat} (h : isPowerOfTwo c = some e) :
    c = Fp.ofNat p (2 ^ e) := by
  unfold isPowerOfTwo at h
  split at h
  · next hc =>
    simp only [Option.some.injEq] at h
    apply Fp.ext
    rw [Fp.val_ofNat, ← h, ← hc, Nat.mod_eq_of_lt c.isLt]
  · cases h

omit [FactPrime p] in
theorem isPowerOfTwo_complete {c : Fp p} {e : Nat} (h : c.val = 2 ^ e) :
    isPowerOfTwo c = some e := by
  unfold isPowerOfTwo
  rw [h, Nat.log2_two_pow]
  simp

/-- `decompose_sum` (`fuel` bounds the recursion through the definition index). -/
def decomposeSum (defs : SsaVar → Option (IRInst (Fp p))) (cdefs : SsaVar → Option (Fp p))
    (B : SsaVar → Bool) : Nat → SsaVar → Option (List (SsaVar × Nat))
  | 0, _ => none
  | fuel + 1, var =>
    match defs var with
    | some (.add _ l r) =>
      match decomposeSum defs cdefs B fuel l, decomposeSum defs cdefs B fuel r with
      | some a, some b => some (a ++ b)
      | _, _ => none
    | some (.mul _ l r) =>
      match (if B l then (cdefs r).bind isPowerOfTwo else none) with
      | some e => some [(l, e)]
      | none =>
        match (if B r then (cdefs l).bind isPowerOfTwo else none) with
        | some e => some [(r, e)]
        | none => none
    | some (.const _ c) => if c = 0 then some [] else none
    | _ => if B var then some [(var, 0)] else none

/-- `try_extract_weighted_sum` with the fused `WeightedSumAcc` acceptance test. -/
def extractWeightedSum (defs : SsaVar → Option (IRInst (Fp p)))
    (cdefs : SsaVar → Option (Fp p)) (B : SsaVar → Bool) (fuel : Nat) (var : SsaVar) :
    Option Nat :=
  match decomposeSum defs cdefs B fuel var with
  | some ts => acceptPositions (ts.map (·.2))
  | none => none

theorem guarded_pow2 {B : SsaVar → Bool} {cdefs : SsaVar → Option (Fp p)} {b k : SsaVar}
    {e : Nat} (h : (if B b then (cdefs k).bind isPowerOfTwo else none) = some e) :
    B b = true ∧ ∃ c, cdefs k = some c ∧ c = Fp.ofNat p (2 ^ e) := by
  split at h
  · next hb =>
    refine ⟨hb, ?_⟩
    cases hc : cdefs k with
    | none => rw [hc] at h; cases h
    | some c =>
      rw [hc] at h
      exact ⟨c, rfl, isPowerOfTwo_sound h⟩
  · cases h

/-- `decompose_sum` is sound: the variable equals the weighted sum of the returned
terms, and every returned variable is in the boolean set. -/
theorem decomposeSum_sound {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {B : SsaVar → Bool} {env : SsaVar → Fp p}
    (hd : DefsOK defs cdefs env) : ∀ (fuel : Nat) (var : SsaVar) (ts : List (SsaVar × Nat)),
    decomposeSum defs cdefs B fuel var = some ts →
    env var = Fp.ofNat p (termsNat env ts) ∧ ∀ t ∈ ts, B t.1 = true
  | 0, _, _, h => by cases h
  | fuel + 1, var, ts, h => by
    simp only [decomposeSum] at h
    split at h
    · next res l r hdef =>
      obtain ⟨hres, hsat⟩ := hd.1 _ _ hdef
      simp only [IRInst.result] at hres
      simp only [SatInstSkip, SatInst] at hsat
      split at h
      · next a b ha hb =>
        simp only [Option.some.injEq] at h
        obtain ⟨hla, hlb⟩ := decomposeSum_sound hd fuel l a ha
        obtain ⟨hra, hrb⟩ := decomposeSum_sound hd fuel r b hb
        subst h
        refine ⟨?_, ?_⟩
        · rw [← hres, hsat, termsNat_append, Fp.ofNat_add, hla, hra]
        · intro t ht
          rcases List.mem_append.mp ht with ht | ht
          · exact hlb t ht
          · exact hrb t ht
      · cases h
    · next res l r hdef =>
      obtain ⟨hres, hsat⟩ := hd.1 _ _ hdef
      simp only [IRInst.result] at hres
      simp only [SatInstSkip, SatInst] at hsat
      split at h
      · next e he =>
        simp only [Option.some.injEq] at h
        obtain ⟨hb, c, hc, hce⟩ := guarded_pow2 he
        subst h
        refine ⟨?_, by simpa using hb⟩
        simp only [termsNat]
        rw [ofNat_single, ← hres, hsat, hd.2 _ _ hc, hce]
      · split at h
        · next e he =>
          simp only [Option.some.injEq] at h
          obtain ⟨hb, c, hc, hce⟩ := guarded_pow2 he
          subst h
          refine ⟨?_, by simpa using hb⟩
          simp only [termsNat]
          rw [ofNat_single, ← hres, hsat, hd.2 _ _ hc, hce, PrimeField.mul_comm]
        · cases h
    · next res c hdef =>
      obtain ⟨hres, hsat⟩ := hd.1 _ _ hdef
      simp only [IRInst.result] at hres
      simp only [SatInstSkip, SatInst] at hsat
      split at h
      · next hc =>
        simp only [Option.some.injEq] at h
        subst h
        refine ⟨?_, fun _ ht => by cases ht⟩
        rw [← hres, hsat, hc]
        exact Fp.ofNat_zero.symm
      · cases h
    · split at h
      · next hb =>
        simp only [Option.some.injEq] at h
        subst h
        refine ⟨?_, by simpa using hb⟩
        simp only [termsNat]
        exact (ofNat_single_zero (env var)).symm
      · cases h

/-- **End-to-end soundness of the bit-pattern bound.** When the detector returns
`Some(n)` for one side of a satisfied `AssertEq`, the other side fits in `n` bits. -/
theorem extractWeightedSum_sound {defs : SsaVar → Option (IRInst (Fp p))}
    {cdefs : SsaVar → Option (Fp p)} {B : SsaVar → Bool} {env : SsaVar → Fp p}
    (hd : DefsOK defs cdefs env) (hB : BoolSound B env) {fuel n : Nat} {s x r : SsaVar}
    (h : extractWeightedSum defs cdefs B fuel s = some n) (hp : 2 ^ n ≤ p)
    (hassert : SatInst env (.assertEq r s x) ∨ SatInst env (.assertEq r x s)) :
    (env x).val < 2 ^ n := by
  unfold extractWeightedSum at h
  split at h
  · next ts hts =>
    obtain ⟨hval, hbs⟩ := decomposeSum_sound hd fuel s ts hts
    have hc := ((acceptPositions_eq_some_iff _ _).mp h).2
    have hx : env x = env s := by
      simp only [SatInst] at hassert
      rcases hassert with h | h
      · exact h.1.symm
      · exact h.1
    rw [hx, hval]
    exact terms_range_bound (fun t ht => hB _ (hbs t ht)) hc hp
  · cases h

/-! ## Part 3 — bound inference -/

/-- A bounds map is sound for an assignment: every recorded variable fits its width. -/
def BoundsSound (B : SsaVar → Option Nat) (env : SsaVar → Fp p) : Prop :=
  ∀ v b, B v = some b → (env v).val < 2 ^ b

/-- **Bound-inference rewrite equivalence (single instruction).** Under proven
operand bounds `ba`, `bb`, the bounded comparison at `bitwidth = max ba bb` has
exactly the solutions of the unbounded one. -/
theorem boundInference_rewrite_iff {env : SsaVar → Fp p} {r lhs rhs ba bb : Nat}
    (ha : (env lhs).val < 2 ^ ba) (hb : (env rhs).val < 2 ^ bb) :
    (SatInst env (.isLtBounded r lhs rhs (max ba bb)) ↔ SatInst env (.isLt r lhs rhs)) ∧
      (SatInst env (.isLeBounded r lhs rhs (max ba bb)) ↔ SatInst env (.isLe r lhs rhs)) := by
  have ha' : (env lhs).val < 2 ^ max ba bb :=
    Nat.lt_of_lt_of_le ha (Nat.pow_le_pow_right (by omega) (Nat.le_max_left ba bb))
  have hb' : (env rhs).val < 2 ^ max ba bb :=
    Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by omega) (Nat.le_max_right ba bb))
  simp only [SatInst]
  exact ⟨⟨fun h => h.2.2, fun h => ⟨ha', hb', h⟩⟩, ⟨fun h => h.2.2, fun h => ⟨ha', hb', h⟩⟩⟩

omit [FactPrime p] in
/-- The `max_cmp_bits = modulus_bit_size - 2` cap discharges the precondition
`2 ^ (bitwidth + 1) ≤ p` of the bounded-comparison gadget (`Gadgets/Compare.lean`),
so `b - a + 2^bitwidth - 1` cannot wrap. (`modulus_bit_size = mbits` means
`2 ^ (mbits - 1) ≤ p`.) -/
theorem boundInference_gadget_precondition {mbits bw : Nat} (hm : 2 ≤ mbits)
    (hbits : 2 ^ (mbits - 1) ≤ p) (hbw : bw ≤ mbits - 2) : 2 ^ (bw + 1) ≤ p :=
  Nat.le_trans (Nat.pow_le_pow_right (by omega) (by omega)) hbits

/-- The per-instruction rewrite of `bound_inference`. -/
def boundRewriteInst (B : SsaVar → Option Nat) (maxCmp : Nat) : IRInst (Fp p) → IRInst (Fp p)
  | .isLt r a b =>
    match B a, B b with
    | some ba, some bb => if max ba bb ≤ maxCmp then .isLtBounded r a b (max ba bb) else .isLt r a b
    | _, _ => .isLt r a b
  | .isLe r a b =>
    match B a, B b with
    | some ba, some bb => if max ba bb ≤ maxCmp then .isLeBounded r a b (max ba bb) else .isLe r a b
    | _, _ => .isLe r a b
  | i => i

/-- Step 2 of `bound_inference` over the whole program. -/
def boundInference (B : SsaVar → Option Nat) (maxCmp : Nat) (prog : List (IRInst (Fp p))) :
    List (IRInst (Fp p)) :=
  prog.map (boundRewriteInst B maxCmp)

/-- The rewrite never weakens an instruction (no soundness hypothesis needed). -/
theorem boundRewriteInst_imp {env : SsaVar → Fp p} (B : SsaVar → Option Nat) (m : Nat)
    (i : IRInst (Fp p)) (h : SatInst env (boundRewriteInst B m i)) : SatInst env i := by
  cases i with
  | isLt r a b =>
    simp only [boundRewriteInst] at h
    split at h
    · split at h
      · exact h.2.2
      · exact h
    · exact h
  | isLe r a b =>
    simp only [boundRewriteInst] at h
    split at h
    · split at h
      · exact h.2.2
      · exact h
    · exact h
  | _ => exact h

/-- With sound bounds, the rewritten instruction is equivalent to the original. -/
theorem boundRewriteInst_iff {env : SsaVar → Fp p} {B : SsaVar → Option Nat}
    (hB : BoundsSound B env) (m : Nat) (i : IRInst (Fp p)) :
    SatInst env (boundRewriteInst B m i) ↔ SatInst env i := by
  refine ⟨boundRewriteInst_imp B m i, fun h => ?_⟩
  cases i with
  | isLt r a b =>
    simp only [boundRewriteInst]
    split
    · next ba bb hba hbb =>
      split
      · exact (boundInference_rewrite_iff (hB _ _ hba) (hB _ _ hbb)).1.mpr h
      · exact h
    · exact h
  | isLe r a b =>
    simp only [boundRewriteInst]
    split
    · next ba bb hba hbb =>
      split
      · exact (boundInference_rewrite_iff (hB _ _ hba) (hB _ _ hbb)).2.mpr h
      · exact h
    · exact h
  | _ => exact h

/-- **Program-level rewrite equivalence**: with bounds that are sound for every
solution of the original program, the rewritten program has the same solutions. -/
theorem boundInference_sat_iff {env : SsaVar → Fp p} {B : SsaVar → Option Nat} (m : Nat)
    {prog : List (IRInst (Fp p))} (hB : SatIR env prog → BoundsSound B env) :
    SatIR env (boundInference B m prog) ↔ SatIR env prog := by
  constructor
  · intro h i hi
    exact boundRewriteInst_imp B m i (h _ (List.mem_map.mpr ⟨i, hi, rfl⟩))
  · intro h i' hi'
    obtain ⟨i, hi, rfl⟩ := List.mem_map.mp hi'
    exact (boundRewriteInst_iff (hB h) m i).mpr (h i hi)

/-- `bounds.entry(var).or_insert(bits)` followed by the keep-tightest update. -/
def mergeBound (B : SsaVar → Option Nat) (v bits : Nat) : SsaVar → Option Nat :=
  fun x =>
    if x = v then
      match B v with
      | some b => some (min b bits)
      | none => some bits
    else B x

/-- Step 1 of `bound_inference`: one `RangeCheck { operand, bits }`. -/
def rangeBoundsStep (B : SsaVar → Option Nat) : IRInst (Fp p) → SsaVar → Option Nat
  | .rangeCheck _ a bits => mergeBound B a bits
  | _ => B

/-- The `RangeCheck` bounds of a program (tightest per variable). -/
def rangeBounds (prog : List (IRInst (Fp p))) : SsaVar → Option Nat :=
  prog.foldl rangeBoundsStep (fun _ => none)

/-- Merging the `extra_bounds` of the bit-pattern pass, tightest wins. -/
def mergeExtra (B extra : SsaVar → Option Nat) : SsaVar → Option Nat :=
  fun v =>
    match B v, extra v with
    | some a, some b => some (min a b)
    | some a, none => some a
    | none, e => e

/-- The full bounds map used by the rewrite. -/
def inferredBounds (extra : SsaVar → Option Nat) (prog : List (IRInst (Fp p))) :
    SsaVar → Option Nat :=
  mergeExtra (rangeBounds prog) extra

omit [FactPrime p] in
theorem mergeBound_sound {env : SsaVar → Fp p} {B : SsaVar → Option Nat} {v bits : Nat}
    (hB : BoundsSound B env) (hv : (env v).val < 2 ^ bits) :
    BoundsSound (mergeBound B v bits) env := by
  intro x b h
  unfold mergeBound at h
  split at h
  · next hx =>
    subst hx
    split at h
    · next b0 hb0 =>
      simp only [Option.some.injEq] at h
      subst h
      have := hB _ _ hb0
      rcases Nat.le_total b0 bits with hle | hle
      · rw [Nat.min_eq_left hle]; exact this
      · rw [Nat.min_eq_right hle]; exact hv
    · simp only [Option.some.injEq] at h
      subst h
      exact hv
  · exact hB _ _ h

theorem rangeBoundsFold_sound {env : SsaVar → Fp p} : ∀ (prog : List (IRInst (Fp p)))
    (B : SsaVar → Option Nat), BoundsSound B env → SatIR env prog →
    BoundsSound (prog.foldl rangeBoundsStep B) env
  | [], _, hB, _ => hB
  | i :: is, B, hB, hs => by
    have hs' := (satIR_cons env i is).mp hs
    apply rangeBoundsFold_sound is _ _ hs'.2
    cases i with
    | rangeCheck r a bits =>
      have h := hs'.1
      simp only [SatInst] at h
      exact mergeBound_sound hB h.1
    | _ => exact hB

/-- The collected bounds are sound for every solution of the program, given sound
extra bounds. -/
theorem inferredBounds_sound {env : SsaVar → Fp p} {extra : SsaVar → Option Nat}
    {prog : List (IRInst (Fp p))} (hs : SatIR env prog) (he : BoundsSound extra env) :
    BoundsSound (inferredBounds extra prog) env := by
  have hr : BoundsSound (rangeBounds prog) env :=
    rangeBoundsFold_sound prog _ (fun _ _ h => by cases h) hs
  intro v b h
  unfold inferredBounds mergeExtra at h
  split at h
  · next a c ha hc =>
    simp only [Option.some.injEq] at h
    subst h
    have h1 := hr _ _ ha
    have h2 := he _ _ hc
    rcases Nat.le_total a c with hle | hle
    · rw [Nat.min_eq_left hle]; exact h1
    · rw [Nat.min_eq_right hle]; exact h2
  · next a ha _ =>
    simp only [Option.some.injEq] at h
    subst h
    exact hr _ _ ha
  · exact he _ _ h

/-- **The whole `bound_inference` pass preserves the solution set**, for every
assignment under which the extra (bit-pattern) bounds are sound. -/
theorem boundInferencePass_sat_iff {env : SsaVar → Fp p} {extra : SsaVar → Option Nat} (m : Nat)
    {prog : List (IRInst (Fp p))} (hextra : SatIR env prog → BoundsSound extra env) :
    SatIR env (boundInference (inferredBounds extra prog) m prog) ↔ SatIR env prog :=
  boundInference_sat_iff m (fun hs => inferredBounds_sound hs (hextra hs))

/-- Programs with identical solution sets are equisatisfiable. -/
theorem equisatIR_of_sat_iff (pubVars : SsaVar → Bool) {p₁ p₂ : List (IRInst (Fp p))}
    (h : ∀ env, SatIR env p₁ ↔ SatIR env p₂) : EquisatIR pubVars p₁ p₂ :=
  ⟨fun env hs => ⟨env, (h env).mp hs, fun _ _ => rfl⟩,
    fun env hs => ⟨env, (h env).mpr hs, fun _ _ => rfl⟩⟩

/-- **Equisatisfiability of `bound_inference`** with sound extra bounds. -/
theorem boundInferencePass_equisat (pubVars : SsaVar → Bool) {extra : SsaVar → Option Nat}
    (m : Nat) {prog : List (IRInst (Fp p))}
    (hextra : ∀ env, SatIR env prog → BoundsSound extra env) :
    EquisatIR pubVars prog (boundInference (inferredBounds extra prog) m prog) :=
  equisatIR_of_sat_iff pubVars (fun env => (boundInferencePass_sat_iff m (hextra env)).symm)

/-- Unconditional corollary for pure `RangeCheck` bounds (no extra bounds). -/
theorem boundInference_rangeCheck_equisat (pubVars : SsaVar → Bool) (m : Nat)
    (prog : List (IRInst (Fp p))) :
    EquisatIR pubVars prog (boundInference (inferredBounds (fun _ => none) prog) m prog) :=
  boundInferencePass_equisat pubVars m (fun _ _ _ _ h => by cases h)

/-! ## Part 4 — the fused overlay pipeline and streaming emission -/

/-- The pass overlays of `FusedInstructionStream::Fused`, keyed by event index. -/
structure Overlay (p : Nat) where
  dead : Nat → Bool
  taut : Nat → Bool
  folded : Nat → Option (Fp p)
  rewrites : Nat → Option Nat

/-- `EmissionEvent::Effect` (as opposed to `EmissionEvent::Pure`). -/
def isEffectEvent : IRInst (Fp p) → Bool
  | .input _ _ | .assertEq _ _ _ | .rangeCheck _ _ _ | .assert _ _ | .decompose _ _ _ _ => true
  | _ => false

/-- The body of `FusedInstructionIter::next` for a surviving event `e`. -/
def emitEvent (ov : Overlay p) (e : Nat) (i : IRInst (Fp p)) : IRInst (Fp p) :=
  if isEffectEvent i then i
  else
    match ov.folded e with
    | some c => .const i.result c
    | none =>
      match ov.rewrites e with
      | some bw =>
        match i with
        | .isLt r a b => .isLtBounded r a b bw
        | .isLe r a b => .isLeBounded r a b bw
        | i => i
      | none => i

/-- `into_program`: the materialized post-optimize instruction `Vec`. -/
def materializeFrom (ov : Overlay p) : Nat → List (IRInst (Fp p)) → List (IRInst (Fp p))
  | _, [] => []
  | e, i :: is =>
    if ov.dead e || ov.taut e then materializeFrom ov (e + 1) is
    else emitEvent ov e i :: materializeFrom ov (e + 1) is

/-- The materialized program of a whole event stream. -/
def materialize (ov : Overlay p) (events : List (IRInst (Fp p))) : List (IRInst (Fp p)) :=
  materializeFrom ov 0 events

/-- `FusedInstructionIter::next`: skip dead / tautological events, yield the next
post-optimize instruction together with the remaining iterator state. -/
def streamNext (ov : Overlay p) :
    Nat → List (IRInst (Fp p)) → Option (IRInst (Fp p) × Nat × List (IRInst (Fp p)))
  | _, [] => none
  | e, i :: is =>
    if ov.dead e || ov.taut e then streamNext ov (e + 1) is
    else some (emitEvent ov e i, e + 1, is)

/-- Streaming direct emission: each surviving instruction is pushed into the sink as
soon as it is produced; no intermediate list is ever built. -/
def streamIntoFrom {σ : Type} (ov : Overlay p) (sink : σ → IRInst (Fp p) → σ) :
    σ → Nat → List (IRInst (Fp p)) → σ
  | s, _, [] => s
  | s, e, i :: is =>
    if ov.dead e || ov.taut e then streamIntoFrom ov sink s (e + 1) is
    else streamIntoFrom ov sink (sink s (emitEvent ov e i)) (e + 1) is

/-- Streaming a whole event stream into a sink. -/
def streamInto {σ : Type} (ov : Overlay p) (sink : σ → IRInst (Fp p) → σ) (init : σ)
    (events : List (IRInst (Fp p))) : σ :=
  streamIntoFrom ov sink init 0 events

omit [FactPrime p] in
/-- The iterator yields exactly the materialized list, one element at a time. -/
theorem materializeFrom_eq_streamNext (ov : Overlay p) : ∀ (e : Nat) (evs : List (IRInst (Fp p))),
    materializeFrom ov e evs =
      match streamNext ov e evs with
      | none => []
      | some (i, e', rest) => i :: materializeFrom ov e' rest
  | _, [] => rfl
  | e, i :: is => by
    simp only [materializeFrom, streamNext]
    split
    · exact materializeFrom_eq_streamNext ov (e + 1) is
    · rfl

omit [FactPrime p] in
theorem streamIntoFrom_eq_foldl {σ : Type} (ov : Overlay p) (sink : σ → IRInst (Fp p) → σ) :
    ∀ (evs : List (IRInst (Fp p))) (s : σ) (e : Nat),
    streamIntoFrom ov sink s e evs = (materializeFrom ov e evs).foldl sink s
  | [], _, _ => rfl
  | i :: is, s, e => by
    simp only [streamIntoFrom, materializeFrom]
    split
    · exact streamIntoFrom_eq_foldl ov sink is s (e + 1)
    · exact streamIntoFrom_eq_foldl ov sink is _ (e + 1)

omit [FactPrime p] in
/-- **Streaming matches materialization, identically.** Feeding the fused stream
one-by-one into any sink produces the same final sink state as materializing the
post-optimize list and folding the same sink over it. -/
theorem fused_stream_matches_materialized {σ : Type} (ov : Overlay p)
    (sink : σ → IRInst (Fp p) → σ) (init : σ) (events : List (IRInst (Fp p))) :
    streamInto ov sink init events = (materialize ov events).foldl sink init :=
  streamIntoFrom_eq_foldl ov sink events init 0

theorem foldl_and_iff {α : Type} (P : α → Prop) : ∀ (l : List α) (a : Prop),
    l.foldl (fun acc i => acc ∧ P i) a ↔ a ∧ ∀ i ∈ l, P i
  | [], a => by simp
  | x :: xs, a => by
    rw [List.foldl_cons, foldl_and_iff P xs]
    simp only [List.mem_cons, forall_eq_or_imp]
    exact and_assoc

/-- The satisfaction relation accumulated by the streaming consumer is `SatIR` of
the materialized program. -/
theorem fused_stream_sat_iff (ov : Overlay p) (env : SsaVar → Fp p)
    (events : List (IRInst (Fp p))) :
    streamInto ov (fun acc i => acc ∧ SatInst env i) True events ↔
      SatIR env (materialize ov events) := by
  rw [fused_stream_matches_materialized, foldl_and_iff]
  simp [SatIR]

/-! ### Semantics of the overlay pipeline -/

/-- An emission event zipped with its row of the overlay maps (the maps are keyed by
the event index, so the zip loses nothing). -/
structure FusedEvent (p : Nat) where
  inst : IRInst (Fp p)
  dead : Bool
  taut : Bool
  folded : Option (Fp p)
  rewrite : Option Nat

/-- Zip an event stream with its overlays. -/
def annotateFrom (ov : Overlay p) : Nat → List (IRInst (Fp p)) → List (FusedEvent p)
  | _, [] => []
  | e, i :: is =>
    ⟨i, ov.dead e, ov.taut e, ov.folded e, ov.rewrites e⟩ :: annotateFrom ov (e + 1) is

/-- The post-fold view of an event (`scan.folded`): a folded pure event is
`Const { result, value }`. -/
def FusedEvent.foldInst (ev : FusedEvent p) : IRInst (Fp p) :=
  if isEffectEvent ev.inst then ev.inst
  else
    match ev.folded with
    | some c => .const ev.inst.result c
    | none => ev.inst

/-- The bound rewrite of an `IsLt` / `IsLe` site (`facts.rewrites`). -/
def rewriteWith (rw : Option Nat) : IRInst (Fp p) → IRInst (Fp p)
  | .isLt r a b =>
    match rw with
    | some bw => .isLtBounded r a b bw
    | none => .isLt r a b
  | .isLe r a b =>
    match rw with
    | some bw => .isLeBounded r a b bw
    | none => .isLe r a b
  | i => i

/-- The emitted (post-fold, post-rewrite) instruction of an event. -/
def FusedEvent.emit (ev : FusedEvent p) : IRInst (Fp p) :=
  rewriteWith ev.rewrite ev.foldInst

/-- The event is filtered out of the stream (`dead[e] || taut[e]`). -/
def FusedEvent.dropped (ev : FusedEvent p) : Bool := ev.dead || ev.taut

/-- The post-optimize program in terms of annotated events. -/
def fusedOutput (evs : List (FusedEvent p)) : List (IRInst (Fp p)) :=
  (evs.filter (fun ev => !ev.dropped)).map FusedEvent.emit

omit [FactPrime p] in
theorem emitEvent_eq_emit (ov : Overlay p) (e : Nat) (i : IRInst (Fp p)) :
    emitEvent ov e i =
      (FusedEvent.mk i (ov.dead e) (ov.taut e) (ov.folded e) (ov.rewrites e)).emit := by
  unfold emitEvent FusedEvent.emit FusedEvent.foldInst
  cases i <;> simp only [isEffectEvent, rewriteWith] <;>
    cases ov.folded e <;> cases ov.rewrites e <;> simp

omit [FactPrime p] in
theorem materializeFrom_eq_fusedOutput (ov : Overlay p) :
    ∀ (e : Nat) (evs : List (IRInst (Fp p))),
    materializeFrom ov e evs = fusedOutput (annotateFrom ov e evs)
  | _, [] => rfl
  | e, i :: is => by
    have ih := materializeFrom_eq_fusedOutput ov (e + 1) is
    unfold fusedOutput at ih ⊢
    simp only [materializeFrom, annotateFrom, List.filter_cons, FusedEvent.dropped]
    split
    · next h => simp [h, ih, FusedEvent.dropped]
    · next h => simp [h, ih, FusedEvent.dropped, emitEvent_eq_emit]

omit [FactPrime p] in
theorem annotateFrom_map_inst (ov : Overlay p) : ∀ (e : Nat) (evs : List (IRInst (Fp p))),
    (annotateFrom ov e evs).map (·.inst) = evs
  | _, [] => rfl
  | e, i :: is => by simp [annotateFrom, annotateFrom_map_inst ov (e + 1) is]

/-- **Validity of the fold overlay** (`scan.folded`): given that the *post-fold
prefix* is satisfied, each event's post-fold form is equivalent to the event itself
(i.e. a folded pure event really is forced to its constant by what precedes it). -/
def FoldValid (evs : List (FusedEvent p)) : Prop :=
  ∀ pre ev post, evs = pre ++ ev :: post → ∀ env : SsaVar → Fp p,
    SatIR env (pre.map FusedEvent.foldInst) → (SatInst env ev.foldInst ↔ SatInst env ev.inst)

theorem foldStage_aux {evs : List (FusedEvent p)} (h : FoldValid evs) (env : SsaVar → Fp p) :
    ∀ (suf pre : List (FusedEvent p)), evs = pre ++ suf →
    (SatIR env (pre.map FusedEvent.foldInst) ↔ SatIR env (pre.map (·.inst))) →
    (SatIR env (evs.map FusedEvent.foldInst) ↔ SatIR env (evs.map (·.inst)))
  | [], pre, heq, hpre => by
    rw [List.append_nil] at heq
    rw [heq]
    exact hpre
  | ev :: post, pre, heq, hpre => by
    apply foldStage_aux h env post (pre ++ [ev]) (by rw [heq, List.append_assoc]; rfl)
    rw [List.map_append, List.map_append, satIR_append, satIR_append]
    simp only [List.map_cons, List.map_nil, satIR_singleton]
    constructor
    · rintro ⟨a, b⟩
      exact ⟨hpre.mp a, (h pre ev post heq env a).mp b⟩
    · rintro ⟨a, b⟩
      have a' := hpre.mpr a
      exact ⟨a', (h pre ev post heq env a').mpr b⟩

/-- A valid fold overlay preserves the solution set. -/
theorem foldStage_sat_iff {evs : List (FusedEvent p)} (h : FoldValid evs)
    (env : SsaVar → Fp p) :
    SatIR env (evs.map FusedEvent.foldInst) ↔ SatIR env (evs.map (·.inst)) :=
  foldStage_aux h env evs [] rfl Iff.rfl

/-- The decision of the `for site in &scan.cmps` loop of `facts::analyze`. -/
def rewriteDecision (B : SsaVar → Option Nat) (maxCmp : Nat) : IRInst (Fp p) → Option Nat
  | .isLt _ a b | .isLe _ a b =>
    match B a, B b with
    | some ba, some bb => if max ba bb ≤ maxCmp then some (max ba bb) else none
    | _, _ => none
  | _ => none

omit [FactPrime p] in
/-- The `rewrites` overlay built by `facts::analyze` applies exactly the reference
`bound_inference` rewrite. -/
theorem rewriteWith_decision (B : SsaVar → Option Nat) (m : Nat) (i : IRInst (Fp p)) :
    rewriteWith (rewriteDecision B m i) i = boundRewriteInst B m i := by
  cases i with
  | isLt r a b =>
    simp only [rewriteDecision, boundRewriteInst]
    split
    · split <;> simp [rewriteWith]
    · simp [rewriteWith]
  | isLe r a b =>
    simp only [rewriteDecision, boundRewriteInst]
    split
    · split <;> simp [rewriteWith]
    · simp [rewriteWith]
  | _ => rfl

/-- A valid rewrite overlay over sound bounds preserves the solution set of the
post-fold stream. -/
theorem rewriteStage_sat_iff {evs : List (FusedEvent p)} {B : SsaVar → Option Nat} {m : Nat}
    (hrw : ∀ ev ∈ evs, ev.emit = boundRewriteInst B m ev.foldInst) (env : SsaVar → Fp p)
    (hB : SatIR env (evs.map FusedEvent.foldInst) → BoundsSound B env) :
    SatIR env (evs.map FusedEvent.emit) ↔ SatIR env (evs.map FusedEvent.foldInst) := by
  have hmap : evs.map FusedEvent.emit = boundInference B m (evs.map FusedEvent.foldInst) := by
    unfold boundInference
    rw [List.map_map]
    exact List.map_congr_left hrw
  rw [hmap]
  exact boundInference_sat_iff m hB

/-- The relation between an earlier (`a`) and a later (`b`) tagged instruction
(`tag = true` means dropped): SSA-unique definitions; a dropped result is never read
by a later *kept* instruction; and no instruction reads the result of a later dropped
one (definition before use). Cascaded dead chains (a dead instruction read only by
later dead instructions) are allowed, exactly as the liveness worklist produces. -/
def TagRel (a b : Bool × IRInst (Fp p)) : Prop :=
  (∀ v ∈ a.2.definedVars, v ∉ b.2.definedVars) ∧
    (a.1 = true → b.1 = false → a.2.result ∉ b.2.operands) ∧
    (b.1 = true → b.2.result ∉ a.2.operands)

/-- **Validity of the `dead` / `taut` overlays** (`dce::liveness` and the scan's
tautology marking). -/
def DropValid (pubVars : SsaVar → Bool) (ts : List (Bool × IRInst (Fp p))) : Prop :=
  ts.Pairwise TagRel ∧
    ∀ t ∈ ts, t.1 = true →
      (t.2.isDceEliminable = true ∨ t.2.isTautAssert = true) ∧
        t.2.result ∉ t.2.operands ∧ pubVars t.2.result = false

/-- **Extension lemma for cascaded drops.** An assignment satisfying the kept
instructions extends — changing only results of dropped instructions — to one
satisfying every instruction. -/
theorem extend_dropped_tagged : ∀ (ts : List (Bool × IRInst (Fp p))) (env : SsaVar → Fp p),
    ts.Pairwise TagRel →
    (∀ t ∈ ts, t.1 = true →
      (t.2.isDceEliminable = true ∨ t.2.isTautAssert = true) ∧ t.2.result ∉ t.2.operands) →
    (∀ t ∈ ts, t.1 = false → SatInst env t.2) →
    ∃ env' : SsaVar → Fp p, (∀ t ∈ ts, SatInst env' t.2) ∧
      ∀ v, (∀ t ∈ ts, t.1 = true → v ≠ t.2.result) → env' v = env v
  | [], env, _, _, _ => ⟨env, fun _ h => (by cases h), fun _ _ => rfl⟩
  | (b, i) :: ts, env, hpw, htot, hkept => by
    have hp := List.pairwise_cons.mp hpw
    have hcongr : ∀ (e e' : SsaVar → Fp p),
        (∀ v, (∀ t ∈ ts, t.1 = true → v ≠ t.2.result) → e' v = e v) →
        (SatInst e' i ↔ SatInst e i) := by
      intro e e' hag
      apply satInst_congr
      · intro v hv
        apply hag
        intro t ht htd heq
        apply (hp.1 t ht).2.2 htd
        rw [← heq]
        exact hv
      · intro v hv
        apply hag
        intro t ht _ heq
        apply (hp.1 t ht).1 v hv
        rw [heq]
        exact t.2.result_mem_definedVars
    cases b with
    | false =>
      obtain ⟨env', hsat, hag⟩ := extend_dropped_tagged ts env hp.2
        (fun t ht => htot t (List.mem_cons_of_mem _ ht))
        (fun t ht => hkept t (List.mem_cons_of_mem _ ht))
      refine ⟨env', ?_, ?_⟩
      · intro t ht
        rcases List.mem_cons.mp ht with rfl | ht
        · exact (hcongr env env' hag).mpr (hkept _ List.mem_cons_self rfl)
        · exact hsat t ht
      · intro v hv
        exact hag v (fun t ht => hv t (List.mem_cons_of_mem _ ht))
    | true =>
      obtain ⟨hkind, hself⟩ := htot _ List.mem_cons_self rfl
      obtain ⟨val, hval⟩ : ∃ val : Fp p, SatInst (updEnv env i.result val) i := by
        rcases hkind with hk | hk
        · exact isDceEliminable_exists i hk env hself
        · exact isTautAssert_exists i hk env hself
      obtain ⟨env', hsat, hag⟩ := extend_dropped_tagged ts (updEnv env i.result val) hp.2
        (fun t ht => htot t (List.mem_cons_of_mem _ ht))
        (fun t ht hk =>
          (satInst_updEnv_iff val t.2 ((hp.1 t ht).2.1 rfl hk)
            ((hp.1 t ht).1 _ i.result_mem_definedVars)).mpr
            (hkept t (List.mem_cons_of_mem _ ht) hk))
      refine ⟨env', ?_, ?_⟩
      · intro t ht
        rcases List.mem_cons.mp ht with rfl | ht
        · exact (hcongr _ env' hag).mpr hval
        · exact hsat t ht
      · intro v hv
        rw [hag v (fun t ht => hv t (List.mem_cons_of_mem _ ht))]
        exact updEnv_of_ne (hv _ List.mem_cons_self rfl)

/-- **Dropping validly-flagged instructions is equisatisfiable** (taut filter + DCE,
including cascades, in one step). -/
theorem dropTagged_equisat (pubVars : SsaVar → Bool) {ts : List (Bool × IRInst (Fp p))}
    (h : DropValid pubVars ts) :
    EquisatIR pubVars (ts.map (·.2)) ((ts.filter (fun t => !t.1)).map (·.2)) := by
  constructor
  · intro env hs
    refine ⟨env, fun i hi => ?_, fun _ _ => rfl⟩
    obtain ⟨t, ht, rfl⟩ := List.mem_map.mp hi
    exact hs _ (List.mem_map.mpr ⟨t, (List.mem_filter.mp ht).1, rfl⟩)
  · intro env hs
    obtain ⟨env', hsat, hag⟩ := extend_dropped_tagged ts env h.1
      (fun t ht hd => ⟨(h.2 t ht hd).1, (h.2 t ht hd).2.1⟩)
      (fun t ht hk => hs _ (List.mem_map.mpr ⟨t, List.mem_filter.mpr ⟨ht, by simp [hk]⟩, rfl⟩))
    refine ⟨env', fun i hi => ?_, fun v hv => ?_⟩
    · obtain ⟨t, ht, rfl⟩ := List.mem_map.mp hi
      exact hsat t ht
    · apply hag
      intro t ht hd heq
      have := (h.2 t ht hd).2.2
      rw [← heq, hv] at this
      cases this

/-- The tagged view of an annotated stream: `(dead || taut, emitted instruction)`. -/
def tagged (evs : List (FusedEvent p)) : List (Bool × IRInst (Fp p)) :=
  evs.map (fun ev => (ev.dropped, ev.emit))

omit [FactPrime p] in
theorem tagged_map_snd (evs : List (FusedEvent p)) :
    (tagged evs).map (·.2) = evs.map FusedEvent.emit := by
  simp [tagged, List.map_map, Function.comp_def]

omit [FactPrime p] in
theorem tagged_filter_map_snd (evs : List (FusedEvent p)) :
    ((tagged evs).filter (fun t => !t.1)).map (·.2) = fusedOutput evs := by
  simp [tagged, fusedOutput, List.filter_map, List.map_map, Function.comp_def]

/-- **The fused `scan + facts + dce` overlay pipeline preserves satisfiability.**
With a valid fold overlay, a rewrite overlay that applies `bound_inference` over
bounds sound for the post-fold stream, and valid dead / taut flags, the post-optimize
program is equisatisfiable with the unoptimized event stream. -/
theorem fused_pipeline_equisat (pubVars : SsaVar → Bool) (evs : List (FusedEvent p))
    (B : SsaVar → Option Nat) (m : Nat) (hfold : FoldValid evs)
    (hrw : ∀ ev ∈ evs, ev.emit = boundRewriteInst B m ev.foldInst)
    (hB : ∀ env, SatIR env (evs.map FusedEvent.foldInst) → BoundsSound B env)
    (hdrop : DropValid pubVars (tagged evs)) :
    EquisatIR pubVars (evs.map (·.inst)) (fusedOutput evs) := by
  have h1 : EquisatIR pubVars (evs.map (·.inst)) (evs.map FusedEvent.emit) :=
    equisatIR_of_sat_iff pubVars (fun env =>
      ((rewriteStage_sat_iff hrw env (hB env)).trans (foldStage_sat_iff hfold env)).symm)
  have h2 := dropTagged_equisat pubVars hdrop
  rw [tagged_map_snd, tagged_filter_map_snd] at h2
  exact h1.trans h2

/-- **Streaming direct emission is equisatisfiable with materialize → optimize →
compile.** For any backend consumer `compile` (e.g. `R1CSCompiler::compile_instructions`
as a fold over instructions): (1) streaming the fused output straight into the
backend yields the *same backend state* as compiling the materialized post-optimize
program, (2) the satisfaction relation seen by the streaming consumer is `SatIR` of
that program, and (3) that program is equisatisfiable with the unoptimized stream. -/
theorem fused_direct_r1cs_equisat {σ : Type} (pubVars : SsaVar → Bool) (ov : Overlay p)
    (events : List (IRInst (Fp p))) (B : SsaVar → Option Nat) (m : Nat)
    (compile : σ → IRInst (Fp p) → σ) (init : σ)
    (hfold : FoldValid (annotateFrom ov 0 events))
    (hrw : ∀ ev ∈ annotateFrom ov 0 events, ev.emit = boundRewriteInst B m ev.foldInst)
    (hB : ∀ env, SatIR env ((annotateFrom ov 0 events).map FusedEvent.foldInst) →
      BoundsSound B env)
    (hdrop : DropValid pubVars (tagged (annotateFrom ov 0 events))) :
    streamInto ov compile init events = (materialize ov events).foldl compile init ∧
      (∀ env, streamInto ov (fun acc i => acc ∧ SatInst env i) True events ↔
        SatIR env (materialize ov events)) ∧
      EquisatIR pubVars events (materialize ov events) := by
  refine ⟨fused_stream_matches_materialized ov compile init events,
    fun env => fused_stream_sat_iff ov env events, ?_⟩
  have h := fused_pipeline_equisat pubVars _ B m hfold hrw hB hdrop
  rw [annotateFrom_map_inst] at h
  unfold materialize
  rw [materializeFrom_eq_fusedOutput]
  exact h

/-! ### Post-DCE pruning of `proven_booleans` -/

/-- `proven_booleans.remove(id)` for every dead pure event. -/
def pruneBooleans (S : SsaVar → Bool) (evs : List (FusedEvent p)) : SsaVar → Bool :=
  fun v => S v && !(evs.any (fun ev => ev.dead && ev.emit.result == v))

omit [FactPrime p] in
/-- Pruning only removes ids. -/
theorem pruneBooleans_subset (S : SsaVar → Bool) (evs : List (FusedEvent p)) (v : SsaVar)
    (h : pruneBooleans S evs v = true) : S v = true := by
  simp only [pruneBooleans, Bool.and_eq_true] at h
  exact h.1

/-- **Soundness of the post-DCE pruned `proven_booleans`.** If `facts.booleans` is
sound for the full emitted stream, then after removing the ids of dead events every
remaining id is boolean under *any* satisfying assignment of the surviving program —
even though that assignment need not satisfy the dropped instructions. (Tautological
asserts' results are never in `facts.booleans`: the scan poisons any use of them.) -/
theorem proven_booleans_post_dce_pruning (pubVars : SsaVar → Bool) (evs : List (FusedEvent p))
    (S : SsaVar → Bool) (hdrop : DropValid pubVars (tagged evs))
    (hS : ∀ env, SatIR env (evs.map FusedEvent.emit) → BoolSound S env)
    (htaut : ∀ ev ∈ evs, ev.taut = true → S ev.emit.result = false) :
    ∀ env, SatIR env (fusedOutput evs) → BoolSound (pruneBooleans S evs) env := by
  intro env hs v hv
  simp only [pruneBooleans, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false,
    beq_iff_eq, not_and] at hv
  obtain ⟨hSv, hdead⟩ := hv
  obtain ⟨env', hsat, hag⟩ := extend_dropped_tagged (tagged evs) env hdrop.1
    (fun t ht hd => ⟨(hdrop.2 t ht hd).1, (hdrop.2 t ht hd).2.1⟩)
    (by
      intro t ht hk
      obtain ⟨ev, hev, rfl⟩ := List.mem_map.mp ht
      exact hs _ (List.mem_map.mpr ⟨ev, List.mem_filter.mpr ⟨hev, by simpa using hk⟩, rfl⟩))
  have hall : SatIR env' (evs.map FusedEvent.emit) := by
    intro i hi
    obtain ⟨ev, hev, rfl⟩ := List.mem_map.mp hi
    exact hsat _ (List.mem_map.mpr ⟨ev, hev, rfl⟩)
  have hb := hS env' hall v hSv
  have heq : env' v = env v := by
    apply hag
    intro t ht hd hvt
    obtain ⟨ev, hev, rfl⟩ := List.mem_map.mp ht
    simp only [FusedEvent.dropped, Bool.or_eq_true] at hd
    rcases hd with hd | hd
    · exact hdead ev hev hd hvt.symm
    · have := htaut ev hev hd
      rw [← hvt, hSv] at this
      cases this
  rw [← heq]
  exact hb

end Achronyme.Optimize.BitPatternAndFused
