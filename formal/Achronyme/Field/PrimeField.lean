/-
  Phase 1A.1 — abstract prime-field interface.

  `PrimeField F` packages the field operations and laws that the R1CS / gadget
  formalization relies on. It is deliberately self-contained (no Mathlib): every
  derived lemma below is proved from the class axioms alone.
-/

namespace Achronyme.Field

/-- A (commutative) field with decidable equality and a total inverse (`0⁻¹ = 0`).
The name reflects its intended models (`Fp p`), but only field laws are assumed. -/
class PrimeField (F : Type) extends Zero F, One F, Add F, Sub F, Neg F, Mul F, Inv F where
  /-- Equality in the field is decidable. -/
  decEq : DecidableEq F
  add_assoc : ∀ a b c : F, a + b + c = a + (b + c)
  add_comm : ∀ a b : F, a + b = b + a
  zero_add : ∀ a : F, 0 + a = a
  add_left_neg : ∀ a : F, -a + a = 0
  mul_assoc : ∀ a b c : F, a * b * c = a * (b * c)
  mul_comm : ∀ a b : F, a * b = b * a
  one_mul : ∀ a : F, 1 * a = a
  left_distrib : ∀ a b c : F, a * (b + c) = a * b + a * c
  sub_eq_add_neg : ∀ a b : F, a - b = a + -b
  zero_ne_one : (0 : F) ≠ 1
  inv_zero : (0 : F)⁻¹ = 0
  mul_inv_cancel : ∀ a : F, a ≠ 0 → a * a⁻¹ = 1

instance (priority := 100) PrimeField.instDecidableEq (F : Type) [PrimeField F] :
    DecidableEq F :=
  PrimeField.decEq

namespace PrimeField

variable {F : Type} [PrimeField F]

/-! ### Additive structure -/

theorem add_zero (a : F) : a + 0 = a := by
  rw [add_comm, zero_add]

theorem add_right_neg (a : F) : a + -a = 0 := by
  rw [add_comm, add_left_neg]

theorem add_left_cancel {a b c : F} (h : a + b = a + c) : b = c := by
  have h' : -a + (a + b) = -a + (a + c) := by rw [h]
  rw [← add_assoc, ← add_assoc, add_left_neg, zero_add, zero_add] at h'
  exact h'

theorem add_right_cancel {a b c : F} (h : a + c = b + c) : a = b := by
  rw [add_comm a c, add_comm b c] at h
  exact add_left_cancel h

theorem neg_neg (a : F) : - -a = a :=
  add_left_cancel (a := -a) (by rw [add_right_neg, add_left_neg])

theorem neg_zero : -(0 : F) = 0 := by
  have h := add_right_neg (0 : F)
  rw [zero_add] at h
  exact h

theorem neg_add (a b : F) : -(a + b) = -a + -b := by
  apply add_left_cancel (a := a + b)
  rw [add_right_neg, add_assoc, ← add_assoc b, add_comm b (-a), add_assoc (-a),
    add_right_neg, add_zero, add_right_neg]

theorem neg_eq_zero_iff {a : F} : -a = 0 ↔ a = 0 := by
  constructor
  · intro h
    have h' := neg_neg a
    rw [h, neg_zero] at h'
    exact h'.symm
  · intro h
    rw [h, neg_zero]

theorem sub_self (a : F) : a - a = 0 := by
  rw [sub_eq_add_neg, add_right_neg]

theorem sub_zero (a : F) : a - 0 = a := by
  rw [sub_eq_add_neg, neg_zero, add_zero]

theorem zero_sub (a : F) : 0 - a = -a := by
  rw [sub_eq_add_neg, zero_add]

theorem add_sub_cancel (a b : F) : a + b - b = a := by
  rw [sub_eq_add_neg, add_assoc, add_right_neg, add_zero]

theorem sub_add_cancel (a b : F) : a - b + b = a := by
  rw [sub_eq_add_neg, add_assoc, add_left_neg, add_zero]

theorem neg_sub (a b : F) : -(a - b) = b - a := by
  rw [sub_eq_add_neg, sub_eq_add_neg, neg_add, neg_neg, add_comm]

theorem eq_of_sub_eq_zero {a b : F} (h : a - b = 0) : a = b := by
  have h' := sub_add_cancel a b
  rw [h, zero_add] at h'
  exact h'.symm

theorem sub_eq_zero_iff {a b : F} : a - b = 0 ↔ a = b :=
  ⟨eq_of_sub_eq_zero, fun h => by rw [h, sub_self]⟩

/-! ### Multiplicative structure and distributivity -/

theorem mul_one (a : F) : a * 1 = a := by
  rw [mul_comm, one_mul]

theorem right_distrib (a b c : F) : (a + b) * c = a * c + b * c := by
  rw [mul_comm, left_distrib, mul_comm c a, mul_comm c b]

theorem mul_zero (a : F) : a * 0 = 0 := by
  apply add_left_cancel (a := a * 0)
  rw [← left_distrib, add_zero, add_zero]

theorem zero_mul (a : F) : 0 * a = 0 := by
  rw [mul_comm, mul_zero]

theorem one_ne_zero : (1 : F) ≠ 0 :=
  fun h => zero_ne_one h.symm

theorem neg_mul (a b : F) : -a * b = -(a * b) := by
  apply add_left_cancel (a := a * b)
  rw [← right_distrib, add_right_neg, add_right_neg, zero_mul]

theorem mul_neg (a b : F) : a * -b = -(a * b) := by
  rw [mul_comm, neg_mul, mul_comm]

theorem neg_one_mul (a : F) : -1 * a = -a := by
  rw [neg_mul, one_mul]

theorem mul_sub (a b c : F) : a * (b - c) = a * b - a * c := by
  rw [sub_eq_add_neg, sub_eq_add_neg, left_distrib, mul_neg]

theorem sub_mul (a b c : F) : (a - b) * c = a * c - b * c := by
  rw [sub_eq_add_neg, sub_eq_add_neg, right_distrib, neg_mul]

/-! ### Inverses and integral-domain facts -/

theorem inv_mul_cancel {a : F} (h : a ≠ 0) : a⁻¹ * a = 1 := by
  rw [mul_comm]
  exact mul_inv_cancel a h

theorem inv_mul_cancel_left {a : F} (h : a ≠ 0) (b : F) : a⁻¹ * (a * b) = b := by
  rw [← mul_assoc, inv_mul_cancel h, one_mul]

/-- A field is an integral domain: a product vanishes iff one of its factors does. -/
theorem mul_eq_zero_iff {a b : F} : a * b = 0 ↔ a = 0 ∨ b = 0 := by
  constructor
  · intro h
    by_cases ha : a = 0
    · exact Or.inl ha
    · refine Or.inr ?_
      have h' := inv_mul_cancel_left ha b
      rw [h, mul_zero] at h'
      exact h'.symm
  · intro h
    cases h with
    | inl h => rw [h, zero_mul]
    | inr h => rw [h, mul_zero]

theorem mul_left_cancel {a b c : F} (ha : a ≠ 0) (h : a * b = a * c) : b = c := by
  rw [← inv_mul_cancel_left ha b, ← inv_mul_cancel_left ha c, h]

theorem mul_right_cancel {a b c : F} (hc : c ≠ 0) (h : a * c = b * c) : a = b := by
  rw [mul_comm a c, mul_comm b c] at h
  exact mul_left_cancel hc h

theorem inv_ne_zero {a : F} (h : a ≠ 0) : a⁻¹ ≠ 0 := by
  intro h0
  have h' := mul_inv_cancel a h
  rw [h0, mul_zero] at h'
  exact zero_ne_one h'

theorem inv_one : (1 : F)⁻¹ = 1 := by
  have h := mul_inv_cancel (1 : F) one_ne_zero
  rw [one_mul] at h
  exact h

theorem inv_neg (a : F) : (-a)⁻¹ = -a⁻¹ := by
  by_cases ha : a = 0
  · rw [ha, neg_zero, inv_zero, neg_zero]
  · have hna : -a ≠ 0 := fun h => ha (neg_eq_zero_iff.mp h)
    apply mul_left_cancel hna
    rw [mul_inv_cancel _ hna, neg_mul, mul_neg, neg_neg, mul_inv_cancel _ ha]

theorem inv_neg_one : (-1 : F)⁻¹ = -1 := by
  rw [inv_neg, inv_one]

/-! ### Boolean constraints -/

/-- The R1CS boolean constraint `b * (1 - b) = 0` characterizes `b ∈ {0, 1}`. -/
theorem bool_mul_sub_eq_zero (b : F) : b * (1 - b) = 0 ↔ b = 0 ∨ b = 1 := by
  constructor
  · intro h
    cases mul_eq_zero_iff.mp h with
    | inl h0 => exact Or.inl h0
    | inr h1 => exact Or.inr (eq_of_sub_eq_zero h1).symm
  · intro h
    cases h with
    | inl h0 => rw [h0, zero_mul]
    | inr h1 => rw [h1, sub_self, mul_zero]

/-- The boolean constraint in the form `b * (b - 1) = 0`. -/
theorem bool_mul_sub_self_eq_zero (b : F) : b * (b - 1) = 0 ↔ b = 0 ∨ b = 1 := by
  constructor
  · intro h
    cases mul_eq_zero_iff.mp h with
    | inl h0 => exact Or.inl h0
    | inr h1 => exact Or.inr (eq_of_sub_eq_zero h1)
  · intro h
    cases h with
    | inl h0 => rw [h0, zero_mul]
    | inr h1 => rw [h1, sub_self, mul_zero]

/-! ### Natural-number embedding and powers -/

/-- The canonical map `Nat → F` (`n ↦ 1 + ⋯ + 1`). -/
def ofNat (F : Type) [PrimeField F] : Nat → F
  | 0 => 0
  | n + 1 => ofNat F n + 1

/-- Exponentiation by a natural number. -/
def pow (F : Type) [PrimeField F] (a : F) : Nat → F
  | 0 => 1
  | n + 1 => pow F a n * a

theorem ofNat_zero : ofNat F 0 = 0 := rfl

theorem ofNat_succ (n : Nat) : ofNat F (n + 1) = ofNat F n + 1 := rfl

theorem ofNat_one : ofNat F 1 = 1 := by
  rw [ofNat_succ, ofNat_zero, zero_add]

theorem ofNat_add (m n : Nat) : ofNat F (m + n) = ofNat F m + ofNat F n := by
  induction n with
  | zero => rw [Nat.add_zero, ofNat_zero, add_zero]
  | succ n ih => rw [← Nat.add_assoc, ofNat_succ, ofNat_succ, ih, add_assoc]

theorem ofNat_mul (m n : Nat) : ofNat F (m * n) = ofNat F m * ofNat F n := by
  induction n with
  | zero => rw [Nat.mul_zero, ofNat_zero, mul_zero]
  | succ n ih => rw [Nat.mul_succ, ofNat_add, ofNat_succ, ih, left_distrib, mul_one]

theorem pow_zero (a : F) : pow F a 0 = 1 := rfl

theorem pow_succ (a : F) (n : Nat) : pow F a (n + 1) = pow F a n * a := rfl

theorem pow_one (a : F) : pow F a 1 = a := by
  rw [pow_succ, pow_zero, one_mul]

theorem ofNat_pow (m n : Nat) : ofNat F (m ^ n) = pow F (ofNat F m) n := by
  induction n with
  | zero => rw [Nat.pow_zero, ofNat_one, pow_zero]
  | succ n ih => rw [Nat.pow_succ, ofNat_mul, ih, pow_succ]

end PrimeField

end Achronyme.Field
