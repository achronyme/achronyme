import Achronyme.Field.PrimeField

/-
  Phase 1A.2a — `Lean.Grind.CommRing` instance for any `PrimeField`.

  This registers the field with `grind`'s commutative-ring solver so that the
  polynomial identities arising in the R1CS proofs are discharged automatically.
  The numeral / scalar-action / power operations required by the `grind` class are
  defined so that `0` and `1` agree *definitionally* with the `PrimeField` ones.
-/

namespace Achronyme.Field

variable {F : Type} [PrimeField F]

open PrimeField

/-- Numeral embedding with `natLit F 0 = 0` and `natLit F 1 = 1` by `rfl`. -/
def natLit (F : Type) [PrimeField F] : Nat → F
  | 0 => 0
  | 1 => 1
  | n + 2 => natLit F (n + 1) + 1

/-- Integer embedding built on `natLit`. -/
def intLit (F : Type) [PrimeField F] : Int → F
  | .ofNat n => natLit F n
  | .negSucc n => -natLit F (n + 1)

/-- Natural-number power used by the `grind` ring instance. -/
def npow (a : F) : Nat → F
  | 0 => 1
  | n + 1 => npow a n * a

theorem natLit_succ (n : Nat) : natLit F (n + 1) = natLit F n + 1 := by
  cases n with
  | zero => show (1 : F) = 0 + 1; rw [zero_add]
  | succ n => rfl

theorem intLit_neg (i : Int) : intLit F (-i) = -intLit F i := by
  cases i with
  | ofNat n =>
    cases n with
    | zero => show (0 : F) = -0; rw [neg_zero]
    | succ n => rfl
  | negSucc n => show natLit F (n + 1) = - -natLit F (n + 1); rw [neg_neg]

/-- Every `PrimeField` is a commutative ring in the sense of `grind`. -/
instance instGrindCommRing : Lean.Grind.CommRing F where
  natCast := ⟨natLit F⟩
  ofNat := fun n => ⟨natLit F n⟩
  nsmul := ⟨fun n a => natLit F n * a⟩
  npow := ⟨npow⟩
  intCast := ⟨intLit F⟩
  zsmul := ⟨fun i a => intLit F i * a⟩
  add_zero := add_zero
  add_comm := add_comm
  add_assoc := add_assoc
  mul_assoc := mul_assoc
  mul_one := mul_one
  one_mul := one_mul
  left_distrib := left_distrib
  right_distrib := right_distrib
  zero_mul := zero_mul
  mul_zero := mul_zero
  pow_zero := fun _ => rfl
  pow_succ := fun _ _ => rfl
  ofNat_succ := natLit_succ
  ofNat_eq_natCast := fun _ => rfl
  nsmul_eq_natCast_mul := fun _ _ => rfl
  neg_add_cancel := add_left_neg
  sub_eq_add_neg := sub_eq_add_neg
  neg_zsmul := by
    intro i a
    show intLit F (-i) * a = -(intLit F i * a)
    rw [intLit_neg, neg_mul]
  zsmul_natCast_eq_nsmul := fun _ _ => rfl
  intCast_ofNat := fun _ => rfl
  intCast_neg := intLit_neg
  mul_comm := mul_comm

end Achronyme.Field
