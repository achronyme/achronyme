import Achronyme.Field.PrimeField

/-
  Phase 1A.1 — the concrete prime field `Fp p` (canonical residues `0 ≤ val < p`),
  its `PrimeField` instance, bridge lemmas to `Nat`, and Achronyme's prime moduli.
-/

namespace Achronyme.Field

/-- `p` is prime: greater than one with no divisors besides `1` and itself. -/
def IsPrime (p : Nat) : Prop := 1 < p ∧ ∀ d, d ∣ p → d = 1 ∨ d = p

/-- Typeclass wrapper so primality can be supplied by instance resolution. -/
class FactPrime (p : Nat) : Prop where
  prime : IsPrime p

theorem IsPrime.one_lt {p : Nat} (hp : IsPrime p) : 1 < p := hp.1

theorem IsPrime.pos {p : Nat} (hp : IsPrime p) : 0 < p := Nat.lt_trans Nat.zero_lt_one hp.1

/-- Every nonzero residue below a prime is coprime to it. -/
theorem IsPrime.gcd_eq_one {p a : Nat} (hp : IsPrime p) (h0 : 0 < a) (hlt : a < p) :
    Nat.gcd a p = 1 := by
  cases hp.2 _ (Nat.gcd_dvd_right a p) with
  | inl h => exact h
  | inr h =>
    have hdvd : p ∣ a := by
      have := Nat.gcd_dvd_left a p
      rw [h] at this
      exact this
    have := Nat.le_of_dvd h0 hdvd
    omega

theorem FactPrime.one_lt (p : Nat) [h : FactPrime p] : 1 < p := h.prime.one_lt

theorem FactPrime.pos (p : Nat) [h : FactPrime p] : 0 < p := h.prime.pos

/-! ### Extended Euclidean algorithm -/

/-- Bézout coefficients: `(xgcd a b).1 * a + (xgcd a b).2 * b = gcd a b`. -/
def xgcd (a b : Nat) : Int × Int :=
  if _ : a = 0 then (0, 1)
  else
    let r := xgcd (b % a) a
    (r.2 - ((b / a : Nat) : Int) * r.1, r.1)
termination_by a
decreasing_by exact Nat.mod_lt _ (Nat.pos_of_ne_zero (by assumption))

theorem xgcd_zero_left (b : Nat) : xgcd 0 b = (0, 1) := by
  rw [xgcd]
  simp

theorem xgcd_bezout (a b : Nat) :
    (xgcd a b).1 * (a : Int) + (xgcd a b).2 * (b : Int) = ((Nat.gcd a b : Nat) : Int) := by
  induction a using Nat.strongRecOn generalizing b with
  | _ a ih =>
    by_cases h : a = 0
    · subst h
      rw [xgcd_zero_left]
      simp
    · have hlt : b % a < a := Nat.mod_lt _ (Nat.pos_of_ne_zero h)
      have hrec := ih (b % a) hlt a
      have hb : (b : Int) = ((b % a : Nat) : Int) + (a : Int) * ((b / a : Nat) : Int) := by
        rw [← Int.natCast_mul, ← Int.natCast_add, Nat.mod_add_div]
      rw [xgcd, Nat.gcd_rec a b, ← hrec]
      simp only [h, ↓reduceDIte]
      generalize (xgcd (b % a) a).1 = x
      generalize (xgcd (b % a) a).2 = y
      rw [hb]
      generalize ((b % a : Nat) : Int) = m
      generalize ((b / a : Nat) : Int) = q
      generalize (a : Int) = a'
      grind

/-! ### The type `Fp p` -/

/-- Elements of the prime field, represented by their canonical residue. -/
@[ext]
structure Fp (p : Nat) where
  val : Nat
  isLt : val < p
  deriving DecidableEq, Repr

namespace Fp

variable {p : Nat}

theorem pos_of (a : Fp p) : 0 < p := Nat.lt_of_le_of_lt (Nat.zero_le _) a.isLt

/-- Reduction of a natural number modulo `p`. -/
def ofNat (p : Nat) [FactPrime p] (n : Nat) : Fp p :=
  ⟨n % p, Nat.mod_lt _ (FactPrime.pos p)⟩

protected def zero [FactPrime p] : Fp p := ⟨0, FactPrime.pos p⟩

protected def one [FactPrime p] : Fp p := ⟨1, FactPrime.one_lt p⟩

protected def add (a b : Fp p) : Fp p :=
  ⟨(a.val + b.val) % p, Nat.mod_lt _ a.pos_of⟩

protected def neg (a : Fp p) : Fp p :=
  ⟨(p - a.val) % p, Nat.mod_lt _ a.pos_of⟩

protected def sub (a b : Fp p) : Fp p :=
  ⟨(a.val + (p - b.val)) % p, Nat.mod_lt _ a.pos_of⟩

protected def mul (a b : Fp p) : Fp p :=
  ⟨(a.val * b.val) % p, Nat.mod_lt _ a.pos_of⟩

/-- Modular inverse via the extended Euclidean algorithm (`inv 0 = 0`). -/
protected def inv (a : Fp p) : Fp p :=
  ⟨((xgcd a.val p).1 % (p : Int)).toNat, by
    have hp : (0 : Int) < (p : Int) := Int.natCast_pos.mpr a.pos_of
    have h0 := Int.emod_nonneg (xgcd a.val p).1 (Int.ne_of_gt hp)
    have h1 := Int.emod_lt_of_pos (xgcd a.val p).1 hp
    omega⟩

instance [FactPrime p] : Zero (Fp p) := ⟨Fp.zero⟩
instance [FactPrime p] : One (Fp p) := ⟨Fp.one⟩
instance : Add (Fp p) := ⟨Fp.add⟩
instance : Neg (Fp p) := ⟨Fp.neg⟩
instance : Sub (Fp p) := ⟨Fp.sub⟩
instance : Mul (Fp p) := ⟨Fp.mul⟩
instance : Inv (Fp p) := ⟨Fp.inv⟩

@[simp] theorem val_zero [FactPrime p] : (0 : Fp p).val = 0 := rfl
@[simp] theorem val_one [FactPrime p] : (1 : Fp p).val = 1 := rfl
@[simp] theorem val_add (a b : Fp p) : (a + b).val = (a.val + b.val) % p := rfl
@[simp] theorem val_neg (a : Fp p) : (-a).val = (p - a.val) % p := rfl
@[simp] theorem val_sub (a b : Fp p) : (a - b).val = (a.val + (p - b.val)) % p := rfl
@[simp] theorem val_mul (a b : Fp p) : (a * b).val = (a.val * b.val) % p := rfl
theorem val_inv (a : Fp p) : (a⁻¹).val = ((xgcd a.val p).1 % (p : Int)).toNat := rfl

theorem val_lt (a : Fp p) : a.val < p := a.isLt

theorem eq_zero_iff_val [FactPrime p] {a : Fp p} : a = 0 ↔ a.val = 0 :=
  ⟨fun h => by rw [h]; rfl, fun h => Fp.ext h⟩

protected theorem inv_zero [FactPrime p] : (0 : Fp p)⁻¹ = 0 := by
  apply Fp.ext
  rw [val_inv, val_zero, xgcd_zero_left]
  rfl

protected theorem mul_inv_cancel [FactPrime p] (a : Fp p) (ha : a ≠ 0) : a * a⁻¹ = 1 := by
  have hp1 : 1 < p := FactPrime.one_lt p
  have hpz : (p : Int) ≠ 0 := by omega
  have hapos : 0 < a.val := Nat.pos_of_ne_zero (fun h => ha (eq_zero_iff_val.mpr h))
  have hgcd := FactPrime.prime.gcd_eq_one hapos a.isLt
  have hbez := xgcd_bezout a.val p
  rw [hgcd] at hbez
  have hx : (((xgcd a.val p).1 % (p : Int)).toNat : Int) = (xgcd a.val p).1 % (p : Int) :=
    Int.toNat_of_nonneg (Int.emod_nonneg _ hpz)
  apply Fp.ext
  rw [val_mul, val_inv, val_one]
  apply Int.natCast_inj.mp
  rw [Int.natCast_emod, Int.natCast_mul, hx, Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
  have hax : (a.val : Int) * (xgcd a.val p).1
      = ((1 : Nat) : Int) + (-(xgcd a.val p).2) * (p : Int) := by
    rw [← hbez, Int.neg_mul, Int.add_assoc, Int.add_right_neg, Int.add_zero, Int.mul_comm]
  rw [hax, Int.add_mul_emod_self_right]
  exact Int.emod_eq_of_lt (by omega) (by omega)

/-- `Fp p` is a field whenever `p` is prime. -/
instance instPrimeField (p : Nat) [FactPrime p] : PrimeField (Fp p) where
  decEq := inferInstance
  add_assoc a b c := by
    apply Fp.ext
    simp [Nat.mod_add_mod, Nat.add_mod_mod, Nat.add_assoc]
  add_comm a b := by
    apply Fp.ext
    simp [Nat.add_comm]
  zero_add a := by
    apply Fp.ext
    simp [Nat.mod_eq_of_lt a.isLt]
  add_left_neg a := by
    apply Fp.ext
    have := a.isLt
    simp only [val_add, val_neg, val_zero, Nat.mod_add_mod]
    rw [Nat.sub_add_cancel (Nat.le_of_lt this), Nat.mod_self]
  mul_assoc a b c := by
    apply Fp.ext
    simp [Nat.mod_mul_mod, Nat.mul_mod_mod, Nat.mul_assoc]
  mul_comm a b := by
    apply Fp.ext
    simp [Nat.mul_comm]
  one_mul a := by
    apply Fp.ext
    simp [Nat.mod_eq_of_lt a.isLt]
  left_distrib a b c := by
    apply Fp.ext
    simp only [val_add, val_mul, Nat.mul_mod_mod, Nat.mul_add]
    rw [← Nat.add_mod]
  sub_eq_add_neg a b := by
    apply Fp.ext
    simp [Nat.add_mod_mod]
  zero_ne_one := by
    intro h
    have := congrArg Fp.val h
    simp at this
  inv_zero := Fp.inv_zero
  mul_inv_cancel := Fp.mul_inv_cancel

/-! ### Bridge lemmas between `Fp p` and `Nat` -/

section Bridge

variable [FactPrime p]

theorem ofNat_val (x : Fp p) : Fp.ofNat p x.val = x :=
  Fp.ext (Nat.mod_eq_of_lt x.isLt)

@[simp] theorem val_ofNat (n : Nat) : (Fp.ofNat p n).val = n % p := rfl

theorem val_ofNat_of_lt {n : Nat} (h : n < p) : (Fp.ofNat p n).val = n :=
  Nat.mod_eq_of_lt h

theorem ofNat_inj_of_lt {a b : Nat} (ha : a < p) (hb : b < p)
    (h : Fp.ofNat p a = Fp.ofNat p b) : a = b := by
  have h' := congrArg Fp.val h
  rw [val_ofNat_of_lt ha, val_ofNat_of_lt hb] at h'
  exact h'

theorem ofNat_zero : Fp.ofNat p 0 = 0 :=
  Fp.ext (Nat.zero_mod p)

theorem ofNat_one : Fp.ofNat p 1 = 1 :=
  Fp.ext (Nat.mod_eq_of_lt (FactPrime.one_lt p))

theorem ofNat_add (a b : Nat) : Fp.ofNat p (a + b) = Fp.ofNat p a + Fp.ofNat p b :=
  Fp.ext (Nat.add_mod a b p)

theorem ofNat_mul (a b : Nat) : Fp.ofNat p (a * b) = Fp.ofNat p a * Fp.ofNat p b :=
  Fp.ext (Nat.mul_mod a b p)

/-- The concrete reduction map agrees with the abstract `PrimeField.ofNat`. -/
theorem ofNat_eq_primeField_ofNat (n : Nat) : Fp.ofNat p n = PrimeField.ofNat (Fp p) n := by
  induction n with
  | zero => exact ofNat_zero
  | succ n ih => rw [ofNat_add, ofNat_one, ih, PrimeField.ofNat_succ]

theorem ofNat_pow (a n : Nat) :
    Fp.ofNat p (a ^ n) = PrimeField.pow (Fp p) (Fp.ofNat p a) n := by
  rw [ofNat_eq_primeField_ofNat, ofNat_eq_primeField_ofNat, PrimeField.ofNat_pow]

theorem ofNat_eq_zero_iff (n : Nat) : Fp.ofNat p n = 0 ↔ p ∣ n := by
  rw [eq_zero_iff_val, val_ofNat]
  exact (Nat.dvd_iff_mod_eq_zero ..).symm

end Bridge

theorem val_add_of_lt {a b : Fp p} (h : a.val + b.val < p) :
    (a + b).val = a.val + b.val :=
  Nat.mod_eq_of_lt h

theorem val_mul_of_lt {a b : Fp p} (h : a.val * b.val < p) :
    (a * b).val = a.val * b.val :=
  Nat.mod_eq_of_lt h

theorem val_sub_of_le {a b : Fp p} (h : b.val ≤ a.val) :
    (a - b).val = a.val - b.val := by
  have ha := a.isLt
  have hb := b.isLt
  have e : a.val + (p - b.val) = (a.val - b.val) + p := by omega
  rw [val_sub, e, Nat.add_mod_right]
  exact Nat.mod_eq_of_lt (by omega)

end Fp

/-! ### Achronyme prime moduli (see `memory/src/field/prime_id.rs`) -/

/-- BN254 scalar field modulus. -/
def BN254_P : Nat :=
  21888242871839275222246405745257275088548364400416034343698204186575808495617

/-- BLS12-381 scalar field modulus. -/
def BLS12_381_P : Nat :=
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001

/-- Goldilocks modulus `2^64 - 2^32 + 1`. -/
def GOLDILOCKS_P : Nat := 18446744069414584321

theorem goldilocks_eq : GOLDILOCKS_P = 2 ^ 64 - 2 ^ 32 + 1 := by decide

theorem bn254_two_pow_253_lt : 2 ^ 253 < BN254_P := by decide

theorem bls12_381_two_pow_254_lt : 2 ^ 254 < BLS12_381_P := by decide

theorem goldilocks_two_pow_63_lt : 2 ^ 63 < GOLDILOCKS_P := by decide

end Achronyme.Field
