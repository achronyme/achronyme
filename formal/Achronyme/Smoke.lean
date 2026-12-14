/-
  Phase 0 smoke-test module for Claude Fable + Lake verification loop.
  Will be filled/verified by Fable in Phase 0 and kept as a fast regression check.
-/

namespace Achronyme.Smoke

/-- Simple warm-up: boolean polynomial `b * (1 - b) = 0` over integers implies `b = 0 ∨ b = 1`. -/
theorem int_bool_constraint_iff (b : Int) : b * (1 - b) = 0 ↔ b = 0 ∨ b = 1 := by
  constructor
  · intro h
    cases Int.mul_eq_zero.mp h with
    | inl h0 => exact Or.inl h0
    | inr h1 => exact Or.inr (by omega)
  · intro h
    cases h with
    | inl h0 => subst h0; decide
    | inr h1 => subst h1; decide

end Achronyme.Smoke
