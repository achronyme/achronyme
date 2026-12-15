//! Wire compaction for proving backends.
//!
//! After linear-constraint elimination the system still allocates every
//! wire it ever emitted: substituted-away wires and witness-only
//! intermediates appear in no constraint, but `num_variables` (and the
//! witness vector) keep their slots. Proving backends pay for that
//! directly — a Groth16 proving key holds O(num_variables) group
//! elements, so every unreferenced wire contributes an identity point
//! and a zero QAP column. [`ConstraintSystem::compact_referenced`]
//! produces an equivalent system over only the wires that some
//! constraint references (plus `ONE` and the public inputs), densely
//! renumbered.

use memory::FieldBackend;

use super::linear_combination::{LinearCombination, Variable};
use super::system::{Constraint, ConstraintSystem};

impl<F: FieldBackend> ConstraintSystem<F> {
    /// Build a copy of this system over only the wires referenced by at
    /// least one constraint, plus `ONE` and the public inputs (kept
    /// unconditionally), densely renumbered in ascending order — `ONE`
    /// and the public inputs therefore keep their indices.
    ///
    /// Returns the compacted system and the gather list: `gather[new]`
    /// is the old index of the wire now at `new`, so a witness for the
    /// compacted system is `gather.iter().map(|&old| witness[old])`.
    ///
    /// Constraint count, order, and coefficients are unchanged; only
    /// the `Variable` indices inside the terms are remapped. Dropped
    /// wires appear in no constraint, so a witness satisfies the
    /// original system iff its gathered projection satisfies the
    /// compacted one.
    pub fn compact_referenced(&self) -> (ConstraintSystem<F>, Vec<usize>) {
        let nv = self.num_variables();
        let num_pub = self.num_pub_inputs();
        let mut keep = vec![false; nv];
        for slot in keep.iter_mut().take(num_pub + 1) {
            *slot = true;
        }
        if let Some(ref pool) = self.pool {
            pool.nonlinear.mark_referenced_vars(&mut keep);
            pool.linear.mark_referenced_vars(&mut keep);
        } else {
            for c in self.constraints() {
                for lc in [&c.a, &c.b, &c.c] {
                    for (var, _) in lc.terms() {
                        keep[var.index()] = true;
                    }
                }
            }
        }

        let mut old_to_new = vec![usize::MAX; nv];
        let mut gather = Vec::with_capacity(keep.iter().filter(|k| **k).count());
        for (old, kept) in keep.iter().enumerate() {
            if *kept {
                old_to_new[old] = gather.len();
                gather.push(old);
            }
        }

        let remap_lc = |lc: &LinearCombination<F>| -> LinearCombination<F> {
            LinearCombination {
                terms: lc
                    .terms()
                    .iter()
                    .map(|(var, coeff)| (Variable(old_to_new[var.index()]), *coeff))
                    .collect(),
            }
        };
        let constraints: Vec<Constraint<F>> = if let Some(ref pool) = self.pool {
            let mut out = Vec::with_capacity(pool.len());
            for sub in [&pool.nonlinear, &pool.linear] {
                for idx in 0..sub.len() {
                    let c = sub.row_to_constraint(idx);
                    out.push(Constraint {
                        a: remap_lc(&c.a),
                        b: remap_lc(&c.b),
                        c: remap_lc(&c.c),
                    });
                }
            }
            out
        } else {
            self.constraints()
                .iter()
                .map(|c| Constraint {
                    a: remap_lc(&c.a),
                    b: remap_lc(&c.b),
                    c: remap_lc(&c.c),
                })
                .collect()
        };

        let compacted = ConstraintSystem::from_compacted_parts(gather.len(), num_pub, constraints);
        (compacted, gather)
    }

    /// In-place counterpart of [`Self::compact_referenced`].
    ///
    /// Remaps every `Variable` index inside `self.constraints` in place without
    /// allocating a second constraint vector, updates `self.num_variables` to
    /// `gather.len()`, and returns `gather` (strictly ascending old wire indices).
    ///
    /// Because `gather` is strictly ascending (`new_idx <= gather[new_idx]`), a
    /// witness vector of the original length can also be compacted in place via
    /// `for (new_idx, &old_idx) in gather.iter().enumerate() { w[new_idx] = w[old_idx]; }`.
    pub fn compact_referenced_in_place(&mut self) -> Vec<usize> {
        if self.pool.is_some() {
            let nv = self.num_variables();
            let num_pub = self.num_pub_inputs();
            let mut keep = vec![false; nv];
            for slot in keep.iter_mut().take(num_pub + 1) {
                *slot = true;
            }
            if let Some(ref pool) = self.pool {
                pool.nonlinear.mark_referenced_vars(&mut keep);
                pool.linear.mark_referenced_vars(&mut keep);
            }
            let kept_count = keep.iter().filter(|k| **k).count();
            if kept_count == nv {
                return (0..nv).collect();
            }
            let mut old_to_new = vec![usize::MAX; nv];
            let mut gather = Vec::with_capacity(kept_count);
            for (old, &kept) in keep.iter().enumerate() {
                if kept {
                    old_to_new[old] = gather.len();
                    gather.push(old);
                }
            }
            drop(keep);
            if let Some(ref mut pool) = self.pool {
                pool.nonlinear.remap_vars_in_place(&old_to_new);
                pool.linear.remap_vars_in_place(&old_to_new);
            }
            let (num_variables, _, _) = self.compaction_parts_mut();
            *num_variables = gather.len();
            return gather;
        }
        let (num_variables, num_pub_inputs, constraints) = self.compaction_parts_mut();
        let nv = *num_variables;
        let mut keep = vec![false; nv];
        for slot in keep.iter_mut().take(num_pub_inputs + 1) {
            *slot = true;
        }
        for c in constraints.iter() {
            for lc in [&c.a, &c.b, &c.c] {
                for (var, _) in lc.terms() {
                    keep[var.index()] = true;
                }
            }
        }

        let kept_count = keep.iter().filter(|k| **k).count();
        if kept_count == nv {
            return (0..nv).collect();
        }

        let mut old_to_new = vec![usize::MAX; nv];
        let mut gather = Vec::with_capacity(kept_count);
        for (old, &kept) in keep.iter().enumerate() {
            if kept {
                old_to_new[old] = gather.len();
                gather.push(old);
            }
        }
        drop(keep);

        for c in constraints.iter_mut() {
            for lc in [&mut c.a, &mut c.b, &mut c.c] {
                for (var, _) in &mut lc.terms {
                    *var = Variable(old_to_new[var.index()]);
                }
            }
        }
        *num_variables = gather.len();
        gather
    }
}

#[cfg(test)]
mod tests {
    use memory::{Bn254Fr, FieldElement};

    use crate::r1cs::{ConstraintSystem, LinearCombination};

    type Fe = FieldElement<Bn254Fr>;

    fn lc_var(v: crate::r1cs::Variable) -> LinearCombination<Bn254Fr> {
        LinearCombination::from_variable(v)
    }

    /// One public input, one referenced witness wire, one wire that is
    /// allocated but never referenced: x * x = y with a dead wire in
    /// between.
    fn gappy_system() -> (ConstraintSystem<Bn254Fr>, Vec<Fe>) {
        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        let public = cs.alloc_input();
        let x = cs.alloc_witness();
        let _dead = cs.alloc_witness();
        let y = cs.alloc_witness();
        cs.enforce(lc_var(x), lc_var(x), lc_var(y));
        cs.enforce_equal(lc_var(public), lc_var(y));

        // witness = [1, public=9, x=3, dead=42, y=9]
        let witness = vec![
            Fe::from_u64(1),
            Fe::from_u64(9),
            Fe::from_u64(3),
            Fe::from_u64(42),
            Fe::from_u64(9),
        ];
        cs.verify(&witness).expect("original system satisfied");
        (cs, witness)
    }

    #[test]
    fn drops_unreferenced_wires_and_keeps_publics_identity() {
        let (cs, _witness) = gappy_system();
        let (compacted, gather) = cs.compact_referenced();

        assert_eq!(compacted.num_variables(), 4); // ONE, public, x, y
        assert_eq!(compacted.num_pub_inputs(), cs.num_pub_inputs());
        assert_eq!(compacted.num_constraints(), cs.num_constraints());
        // ONE + publics map to themselves; the dead wire is gone.
        assert_eq!(gather[0], 0);
        assert_eq!(gather[1], 1);
        assert!(!gather.contains(&3));
    }

    #[test]
    fn gathered_witness_satisfies_compacted_system() {
        let (cs, witness) = gappy_system();
        let (compacted, gather) = cs.compact_referenced();

        let gathered: Vec<Fe> = gather.iter().map(|&old| witness[old]).collect();
        assert_eq!(gathered.len(), compacted.num_variables());
        compacted
            .verify(&gathered)
            .expect("compacted system satisfied by gathered witness");
    }

    #[test]
    fn coefficients_and_order_survive_renumbering() {
        let (cs, _witness) = gappy_system();
        let (compacted, gather) = cs.compact_referenced();

        for (original, remapped) in cs.constraints().iter().zip(compacted.constraints()) {
            for (lc_o, lc_r) in [
                (&original.a, &remapped.a),
                (&original.b, &remapped.b),
                (&original.c, &remapped.c),
            ] {
                assert_eq!(lc_o.terms().len(), lc_r.terms().len());
                for ((var_o, coeff_o), (var_r, coeff_r)) in lc_o.terms().iter().zip(lc_r.terms()) {
                    assert_eq!(coeff_o, coeff_r);
                    assert_eq!(gather[var_r.index()], var_o.index());
                }
            }
        }
    }

    #[test]
    fn fully_referenced_system_is_unchanged() {
        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        let x = cs.alloc_witness();
        let y = cs.alloc_witness();
        cs.enforce(lc_var(x), lc_var(x), lc_var(y));

        let (compacted, gather) = cs.compact_referenced();
        assert_eq!(compacted.num_variables(), cs.num_variables());
        assert_eq!(gather, vec![0, 1, 2]);
    }

    #[test]
    fn unreferenced_public_inputs_are_kept() {
        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        let _unused_public = cs.alloc_input();
        let x = cs.alloc_witness();
        cs.enforce(lc_var(x), lc_var(x), lc_var(x));

        let (compacted, gather) = cs.compact_referenced();
        assert_eq!(compacted.num_pub_inputs(), 1);
        assert_eq!(gather[1], 1);
        assert_eq!(compacted.num_variables(), 3);
    }

    #[test]
    fn compact_referenced_in_place_matches_copy_exact() {
        let (mut cs, mut witness) = gappy_system();
        let (expected, expected_gather) = cs.compact_referenced();
        let gather = cs.compact_referenced_in_place();
        assert_eq!(gather, expected_gather);
        assert_eq!(cs.num_variables(), expected.num_variables());
        assert_eq!(cs.num_pub_inputs(), expected.num_pub_inputs());
        assert_eq!(cs.num_constraints(), expected.num_constraints());
        for (a, b) in cs.constraints().iter().zip(expected.constraints().iter()) {
            assert_eq!(a.a.terms(), b.a.terms());
            assert_eq!(a.b.terms(), b.b.terms());
            assert_eq!(a.c.terms(), b.c.terms());
        }
        // In-place witness compaction via ascending `gather` must verify cleanly.
        for (new_idx, &old_idx) in gather.iter().enumerate() {
            witness[new_idx] = witness[old_idx];
        }
        witness.truncate(gather.len());
        assert!(cs.verify(&witness).is_ok());
    }

    #[test]
    fn compact_referenced_preserves_pool_constraints_and_rejects_forged_witness() {
        let mut cs = ConstraintSystem::<Bn254Fr>::new();
        cs.enable_compact_pool();
        let public = cs.alloc_input();
        let x = cs.alloc_witness();
        let _dead = cs.alloc_witness();
        let y = cs.alloc_witness();
        cs.enforce(lc_var(x), lc_var(x), lc_var(y));
        cs.enforce_equal(lc_var(public), lc_var(y));

        let (compacted, gather) = cs.compact_referenced();
        assert_eq!(compacted.num_constraints(), cs.num_constraints());
        assert_eq!(compacted.num_constraints(), 2);
        assert_eq!(compacted.num_variables(), 4);
        assert_eq!(compacted.num_pub_inputs(), 1);
        assert!(!gather.contains(&3));

        let honest = [
            Fe::from_u64(1),
            Fe::from_u64(9),
            Fe::from_u64(3),
            Fe::from_u64(42),
            Fe::from_u64(9),
        ];
        let gathered_honest: Vec<Fe> = gather.iter().map(|&old| honest[old]).collect();
        compacted
            .verify(&gathered_honest)
            .expect("honest witness must satisfy compacted pool system");

        let mut forged = gathered_honest.clone();
        forged[1] = Fe::from_u64(10); // public=10 != 3*3
        assert!(
            compacted.verify(&forged).is_err(),
            "forged public input must be rejected by compacted pool system"
        );
    }
}
