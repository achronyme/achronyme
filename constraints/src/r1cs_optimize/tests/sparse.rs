use super::make_lc_var;
use crate::r1cs::{ConstraintSystem, LinearCombination, Variable};
use memory::FieldElement;

// ========================================================================
// Sparse DEDUCE tests
// ========================================================================

/// Two unrelated constraint sets (disjoint variable indices, disjoint
/// monomials) should be processed as two independent clusters by
/// `optimize_o2_sparse`. The resulting constraint count + variable
/// eliminations must equal the dense `optimize_o2` baseline -- the
/// outer-loop scaffolding is shared, so the only path-dependent
/// difference is whether DEDUCE runs at cluster granularity.
#[test]
fn sparse_cluster_isolation_matches_dense() {
    use crate::r1cs_optimize::{optimize_o2, optimize_o2_sparse};

    fn build_two_disjoint_systems() -> ConstraintSystem<memory::Bn254Fr> {
        let mut cs = ConstraintSystem::new();
        // Cluster A: x*y=z; 1*w=z (linear) -- shares variable z so they
        // do interact in O1, but the quadratic monomial set is {(x,y)}
        // alone.
        let x = cs.alloc_witness();
        let y = cs.alloc_witness();
        let z = cs.alloc_witness();
        let w = cs.alloc_witness();
        cs.enforce(make_lc_var(x), make_lc_var(y), make_lc_var(z));
        cs.enforce_equal(make_lc_var(w), make_lc_var(z));

        // Cluster B: a*b=c; 1*d=c -- separate variable indices, separate
        // monomials. Should not interact with cluster A.
        let a = cs.alloc_witness();
        let b = cs.alloc_witness();
        let c = cs.alloc_witness();
        let d = cs.alloc_witness();
        cs.enforce(make_lc_var(a), make_lc_var(b), make_lc_var(c));
        cs.enforce_equal(make_lc_var(d), make_lc_var(c));

        cs
    }

    let mut dense = build_two_disjoint_systems().constraints().to_vec();
    let mut sparse = build_two_disjoint_systems().constraints().to_vec();

    let (_, dense_stats) = optimize_o2(&mut dense, 0);
    let (_, sparse_stats) = optimize_o2_sparse(&mut sparse, 0);

    assert_eq!(
        dense_stats.constraints_after, sparse_stats.constraints_after,
        "sparse and dense O2 must agree on final constraint count for disjoint systems"
    );
    assert_eq!(
        dense_stats.variables_eliminated, sparse_stats.variables_eliminated,
        "sparse and dense O2 must agree on eliminations for disjoint systems"
    );
}

/// On a tiny boolean-decomposition system (one constraint per bit, all
/// sharing variable `ONE`), sparse and dense O2 must converge to the
/// same constraint count. Boolean checks are the dominant pattern in
/// Num2Bits-style circuits where the sparse path is expected to behave
/// identically to dense at small scale.
#[test]
fn sparse_matches_dense_on_boolean_decomposition() {
    use crate::r1cs_optimize::{optimize_o2, optimize_o2_sparse};

    fn build_bool_decomp(n_bits: usize) -> ConstraintSystem<memory::Bn254Fr> {
        let mut cs = ConstraintSystem::new();
        let mut bits = Vec::with_capacity(n_bits);
        for _ in 0..n_bits {
            bits.push(cs.alloc_witness());
        }
        // Each bit b: b * (1 - b) = 0
        for &b in &bits {
            let one_minus_b = LinearCombination::from_variable(Variable::ONE)
                - LinearCombination::from_variable(b);
            cs.enforce(make_lc_var(b), one_minus_b, LinearCombination::zero());
        }
        cs
    }

    for n_bits in [4usize, 8, 12] {
        let mut dense = build_bool_decomp(n_bits).constraints().to_vec();
        let mut sparse = build_bool_decomp(n_bits).constraints().to_vec();

        let (_, dense_stats) = optimize_o2(&mut dense, 0);
        let (_, sparse_stats) = optimize_o2_sparse(&mut sparse, 0);

        assert_eq!(
            dense_stats.constraints_after, sparse_stats.constraints_after,
            "sparse vs dense disagree on bool decomp(n_bits={n_bits})"
        );
    }
}

/// `optimize_o2_sparse` must be a no-op on a fully linear system (no
/// quadratic constraints). The dense path is already a no-op for
/// DEDUCE in this case; sparse must mirror that exactly so we never
/// fabricate constraints out of thin air on degenerate input.
#[test]
fn sparse_o2_no_op_on_linear_system() {
    use crate::r1cs_optimize::optimize_o2_sparse;

    let mut cs = ConstraintSystem::new();
    let a = cs.alloc_witness();
    let b = cs.alloc_witness();
    let c = cs.alloc_witness();
    cs.enforce_equal(
        make_lc_var::<memory::Bn254Fr>(a) + make_lc_var(b),
        make_lc_var(c),
    );

    let mut constraints = cs.constraints().to_vec();
    let (subs, stats) = optimize_o2_sparse(&mut constraints, cs.num_pub_inputs());

    // O1 alone substitutes c (or one of a,b) and removes the constraint.
    assert_eq!(stats.constraints_after, 0);
    assert_eq!(stats.variables_eliminated, 1);
    assert_eq!(subs.len(), 1);
}

/// A large cluster (above `MAX_CLUSTER_SIZE`) must be skipped without
/// panicking and without losing soundness. The constraints stay in the
/// system unchanged; O1 + decompose around them still runs.
///
/// We construct a synthetic cluster of 400 quadratic constraints that
/// all share one common monomial `x*y` so they end up in the same
/// connected component. After `optimize_o2_sparse`, the constraint
/// count must still bound the system (no spurious deductions), and
/// the original witness must still satisfy what remains.
#[test]
fn sparse_skips_oversized_cluster() {
    use crate::r1cs_optimize::optimize_o2_sparse;

    let mut cs = ConstraintSystem::new();
    let x = cs.alloc_witness();
    let y = cs.alloc_witness();

    // 400 wires z_i, each with x*y = z_i. All 400 constraints share the
    // monomial (x,y), so Union-Find puts them in one cluster of size 400 > 350.
    let mut zs: Vec<Variable> = Vec::with_capacity(400);
    for _ in 0..400 {
        let z = cs.alloc_witness();
        zs.push(z);
        cs.enforce(make_lc_var(x), make_lc_var(y), make_lc_var(z));
    }

    let constraints_before = cs.constraints().len();
    let mut constraints = cs.constraints().to_vec();
    let (_subs, stats) = optimize_o2_sparse(&mut constraints, cs.num_pub_inputs());

    // Sanity: optimize_o2_sparse did not crash and did not blow up the
    // constraint count (skip is supposed to be a no-op for the cluster
    // beyond aux-wire bookkeeping that O1 will sweep).
    assert!(
        stats.constraints_after <= constraints_before,
        "skipped cluster must not grow the system"
    );

    // The 400 constraints share monomial (x,y) and only differ in C.
    // O1 sees them all as 1 * <multi-term LC> = 0 after any deduction
    // would be applied; even without deductions, the system stays
    // satisfiable with x=2, y=3, z_i=6.
    let mut witness = vec![
        FieldElement::ONE,
        FieldElement::from_u64(2),
        FieldElement::from_u64(3),
    ];
    witness.extend(std::iter::repeat_n(FieldElement::from_u64(6), 400));
    for c in &constraints {
        let av = c.a.evaluate(&witness).unwrap();
        let bv = c.b.evaluate(&witness).unwrap();
        let cv = c.c.evaluate(&witness).unwrap();
        assert_eq!(
            av.mul(&bv),
            cv,
            "skipped cluster: witness must still satisfy"
        );
    }
}

/// Regression: O2 auxiliary wires must NEVER collide with higher wire indices
/// already eliminated by O1 into `all_subs` (pre-fix, `decompose_for_deduce_tracked`
/// only scanned surviving constraints for `max_var`, allocated aux wire `6`, and
/// `all_subs.retain(...)` deleted real O1 entry `6`).
#[test]
fn o2_aux_wires_never_collide_with_o1_eliminated_keys() {
    use crate::r1cs_optimize::{optimize_o2, optimize_o2_sparse};

    let build = || {
        let mut cs = ConstraintSystem::<memory::Bn254Fr>::new();
        // Public inputs 1..=3 are protected so O1 MUST eliminate high-index
        // witnesses w6 and w7, leaving surviving constraints only over 1..=5.
        let w1 = cs.alloc_input(); // 1
        let w2 = cs.alloc_input(); // 2
        let w3 = cs.alloc_input(); // 3
        let w4 = cs.alloc_witness(); // 4
        let w5 = cs.alloc_witness(); // 5
                                     // High-index wires that O1 will eliminate before O2 decomposes:
        let w6 = cs.alloc_witness(); // 6
        let w7 = cs.alloc_witness(); // 7

        // Multi-term quadratic constraints that trigger decompose + DEDUCE (deduces w4 == w5):
        let sum12 = make_lc_var(w1) + make_lc_var(w2);
        cs.enforce(sum12.clone(), make_lc_var(w3), make_lc_var(w4));
        cs.enforce(sum12.clone(), make_lc_var(w3), make_lc_var(w5));
        // Linear constraints eliminating high-index wires w6, w7 in terms of protected inputs:
        cs.enforce_equal(make_lc_var(w6), sum12);
        cs.enforce_equal(make_lc_var(w7), make_lc_var(w1) + make_lc_var(w3));
        cs
    };

    for (label, use_sparse) in [("dense", false), ("sparse", true)] {
        let orig = build();
        let mut constraints = orig.constraints().to_vec();
        let (subs, stats) = if use_sparse {
            optimize_o2_sparse(&mut constraints, orig.num_pub_inputs())
        } else {
            optimize_o2(&mut constraints, orig.num_pub_inputs())
        };

        assert_eq!(
            stats.constraints_after, 1,
            "{label}: O2 should deduce w4 == w5 and reduce to 1 quadratic constraint"
        );
        assert!(
            subs.contains_key(&6) && subs.contains_key(&7),
            "{label}: O1-eliminated high-index wires 6 and 7 must survive in all_subs: {subs:?}"
        );

        // Construct a witness with only surviving wires populated (w1=2, w2=3, w3=4,
        // w4/w5 = (2+3)*4 = 20) and zeroed eliminated wires, then reconstruct via subs.
        let mut witness = vec![
            FieldElement::ONE,
            FieldElement::from_u64(2),  // w1
            FieldElement::from_u64(3),  // w2
            FieldElement::from_u64(4),  // w3
            FieldElement::from_u64(20), // w4
            FieldElement::from_u64(20), // w5
            FieldElement::ZERO,         // w6 (to be reconstructed -> 5)
            FieldElement::ZERO,         // w7 (to be reconstructed -> 6)
        ];
        // Clear whichever of w4/w5 was eliminated so reconstruction must fill it too
        for &k in subs.keys() {
            witness[k] = FieldElement::ZERO;
        }
        let snapshot = witness.clone();
        for (&k, expr) in &subs {
            witness[k] = expr.evaluate(&snapshot).unwrap();
        }

        assert_eq!(
            witness[6],
            FieldElement::from_u64(5),
            "{label}: w6 = w1 + w2"
        );
        assert_eq!(
            witness[7],
            FieldElement::from_u64(6),
            "{label}: w7 = w1 + w3"
        );
        orig.verify(&witness)
            .unwrap_or_else(|e| panic!("{label}: reconstructed witness failed original CS: {e:?}"));
    }
}

/// Regression: when DEDUCE derives a linear constraint mentioning a decomposition
/// aux wire (e.g. `(x + y) * (z + 1) = c1`, `(x + y) * z = c2` -> `w_aux - c1 + c2 = 0`),
/// O2 must back-substitute `w_aux := x + y` before O1 so no aux wire leaks into
/// `constraints` (out of bounds of `cs.num_variables`) and no self-loop enters `all_subs`.
#[test]
fn o2_deduced_aux_wire_never_leaks_or_creates_self_loop() {
    for (label, use_sparse) in [("dense", false), ("sparse", true)] {
        let mut cs = ConstraintSystem::<memory::Bn254Fr>::new();
        let x = cs.alloc_witness(); // 1
        let y = cs.alloc_witness(); // 2
        let z = cs.alloc_witness(); // 3
        let c1 = cs.alloc_witness(); // 4
        let c2 = cs.alloc_witness(); // 5

        let x_plus_y = make_lc_var(x) + make_lc_var(y);
        let z_plus_1 = make_lc_var(z) + LinearCombination::from_variable(Variable::ONE);
        // (x + y) * (z + 1) = c1
        cs.enforce(x_plus_y.clone(), z_plus_1, make_lc_var(c1));
        // (x + y) * z = c2
        cs.enforce(x_plus_y, make_lc_var(z), make_lc_var(c2));

        let orig = cs.clone();
        let (subs, _stats) = if use_sparse {
            cs.optimize_o2_sparse()
        } else {
            cs.optimize_o2()
        };

        // Every surviving wire in `cs.constraints()` must stay in-bounds of `cs.num_variables()`.
        for c in cs.constraints() {
            for &(v, _) in
                c.a.terms
                    .iter()
                    .chain(c.b.terms.iter())
                    .chain(c.c.terms.iter())
            {
                assert!(
                    v.index() < cs.num_variables(),
                    "{label}: out-of-bounds aux wire {:?} leaked into constraints (num_variables={})",
                    v,
                    cs.num_variables()
                );
            }
        }
        // No self-loops and no keys appearing in RHS of `subs`.
        for (&k, expr) in &subs {
            for &(v, _) in &expr.terms {
                assert!(
                    v.index() < cs.num_variables(),
                    "{label}: out-of-bounds wire {:?} in subs[{k}]",
                    v
                );
                assert!(
                    !subs.contains_key(&v.index()),
                    "{label}: eliminated key {:?} appears in RHS of subs[{k}]",
                    v
                );
            }
        }

        // Valid assignment: x=2, y=3, z=4 => c1 = 5*5 = 25, c2 = 5*4 = 20.
        let mut witness = vec![
            FieldElement::ONE,
            FieldElement::from_u64(2),
            FieldElement::from_u64(3),
            FieldElement::from_u64(4),
            FieldElement::from_u64(25),
            FieldElement::from_u64(20),
        ];
        for &k in subs.keys() {
            witness[k] = FieldElement::ZERO;
        }
        let snapshot = witness.clone();
        for (&k, expr) in &subs {
            witness[k] = expr.evaluate(&snapshot).unwrap();
        }

        cs.verify(&witness)
            .unwrap_or_else(|e| panic!("{label}: optimized CS verify failed: {e:?}"));
        orig.verify(&witness)
            .unwrap_or_else(|e| panic!("{label}: original CS verify failed: {e:?}"));
    }
}

/// Regression: when a DEDUCE iteration fails to strictly reduce constraint count
/// (e.g. deduced linear relation is over protected public inputs only, or yields
/// `candidate.len() >= count_before`), rollback must leave `constraints`, `all_subs`,
/// AND `stats` completely unchanged from before the rejected iteration.
#[test]
fn o2_rollback_preserves_all_subs_and_stats_atomically() {
    use crate::r1cs_optimize::optimize_linear;

    let build = || {
        let mut cs = ConstraintSystem::<memory::Bn254Fr>::new();
        let p1 = cs.alloc_input(); // 1 (protected)
        let p2 = cs.alloc_input(); // 2 (protected)
        let p3 = cs.alloc_input(); // 3 (protected)
        let w4 = cs.alloc_witness(); // 4
        let w5 = cs.alloc_witness(); // 5 (eliminated by initial O1: w5 = w4)

        // Two quadratic constraints whose DEDUCE difference is `p1 - p2 = 0`
        // (purely public inputs -> O1 cannot eliminate any variable, so candidate
        // has 3 constraints >= 2 -> triggers rollback!).
        cs.enforce(
            make_lc_var(p1) + make_lc_var(p3),
            make_lc_var(w4),
            make_lc_var(p1),
        );
        cs.enforce(
            make_lc_var(p1) + make_lc_var(p3),
            make_lc_var(w4),
            make_lc_var(p2),
        );
        cs.enforce_equal(make_lc_var(w5), make_lc_var(w4));
        cs
    };

    let baseline_cs = build();
    let mut o1_constraints = baseline_cs.constraints().to_vec();
    let (o1_subs, o1_stats) = optimize_linear(&mut o1_constraints, baseline_cs.num_pub_inputs());

    for (label, use_sparse) in [("dense", false), ("sparse", true)] {
        let mut cs = build();
        let (o2_subs, o2_stats) = if use_sparse {
            cs.optimize_o2_sparse()
        } else {
            cs.optimize_o2()
        };

        assert_eq!(
            cs.constraints().len(),
            o1_constraints.len(),
            "{label}: rolled-back O2 must keep O1 constraint count"
        );
        assert_eq!(
            o2_subs.len(),
            o1_subs.len(),
            "{label}: rolled-back O2 must not leak extra entries into all_subs"
        );
        assert_eq!(
            o2_stats.variables_eliminated, o1_stats.variables_eliminated,
            "{label}: rolled-back O2 must not accumulate eliminated-var stats"
        );
    }
}
