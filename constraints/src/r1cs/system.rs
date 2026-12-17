use memory::{Bn254Fr, FieldBackend, FieldElement};
use rayon::prelude::*;

use super::pool::{ArmRef, SplitPool};
use super::{ConstraintError, LinearCombination, Variable};

const PARALLEL_VERIFY_THRESHOLD: usize = 4096;

/// A single R1CS constraint: A * B = C
///
/// Where A, B, C are linear combinations of variables, and * means "the dot
/// product of the LC's evaluation with the witness vector, then multiplied
/// together".
#[derive(Debug, Clone)]
pub struct Constraint<F: FieldBackend = Bn254Fr> {
    pub a: LinearCombination<F>,
    pub b: LinearCombination<F>,
    pub c: LinearCombination<F>,
}

impl<F: FieldBackend> Constraint<F> {
    /// Build a constraint `A * B = C`. `a`, `b`, `c` are linear
    /// combinations evaluated against the witness vector. The three
    /// LCs carry no ordering invariant between them; equality of two
    /// `Constraint`s is not structural - canonicalize via
    /// `LinearCombination::simplify()` before comparing if needed.
    pub fn new(a: LinearCombination<F>, b: LinearCombination<F>, c: LinearCombination<F>) -> Self {
        Self { a, b, c }
    }
}

/// The main R1CS constraint system.
///
/// Manages variable allocation, constraint collection, and
/// witness verification.
///
/// ```
/// use constraints::{ConstraintSystem, LinearCombination, Variable};
/// use memory::FieldElement;
///
/// let mut cs = ConstraintSystem::new();
/// let c = cs.alloc_input();   // public output
/// let a = cs.alloc_witness(); // private input
/// let b = cs.alloc_witness(); // private input
///
/// // Constraint: a * b = c
/// cs.enforce(
///     LinearCombination::from_variable(a),
///     LinearCombination::from_variable(b),
///     LinearCombination::from_variable(c),
///);
///
/// assert_eq!(cs.num_constraints(), 1);
///
/// // Witness: ONE=1, c=42, a=6, b=7
/// let witness = vec![
///     FieldElement::ONE,
///     FieldElement::from_u64(42),
///     FieldElement::from_u64(6),
///     FieldElement::from_u64(7),
/// ];
/// assert!(cs.verify(&witness).is_ok());
/// ```
#[derive(Clone)]
pub struct ConstraintSystem<F: FieldBackend = Bn254Fr> {
    /// Total number of variables (including ONE at index 0).
    num_variables: usize,
    /// Number of public input variables (indices 1..=num_pub_inputs).
    num_pub_inputs: usize,
    /// All constraints: each is (A, B, C) with A * B = C.
    constraints: Vec<Constraint<F>>,
    /// Opt-in segmented SoA CSR split storage (`nonlinear` + `linear` pools).
    /// When `Some`, emitted constraints go directly into the compact pools
    /// instead of `constraints: Vec<Constraint<F>>`, eliminating millions of
    /// per-LC heap allocations and Vec doubling spikes.
    pub(crate) pool: Option<SplitPool<F>>,
    /// Logical number of emitted constraints: `constraints.len()`, or the
    /// compact pool's row count when `pool` is active.
    constraint_count: usize,
}

impl<F: FieldBackend> Default for ConstraintSystem<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: FieldBackend> ConstraintSystem<F> {
    pub fn new() -> Self {
        Self {
            // Variable 0 = ONE (constant wire)
            num_variables: 1,
            num_pub_inputs: 0,
            constraints: Vec::new(),
            pool: None,
            constraint_count: 0,
        }
    }

    /// Enable segmented SoA CSR linear/non-linear split storage for emitted
    /// constraints. Must be called before emitting any constraints.
    pub fn enable_compact_pool(&mut self) {
        debug_assert_eq!(
            self.constraint_count, 0,
            "enable_compact_pool must be called before emission"
        );
        self.pool = Some(SplitPool::new());
    }

    /// True if compact SoA pool storage is active on this constraint system.
    #[inline]
    pub fn uses_compact_pool(&self) -> bool {
        self.pool.is_some()
    }

    /// Materialize split pool rows back into `self.constraints` (used only if a
    /// non-pool pass such as `optimize_o2` is invoked after `enable_compact_pool`).
    fn materialize_pool_if_active(&mut self) {
        if let Some(pool) = self.pool.take() {
            let mut out = Vec::with_capacity(pool.len());
            for i in 0..pool.nonlinear.len() {
                out.push(pool.nonlinear.row_to_constraint(i));
            }
            for i in 0..pool.linear.len() {
                out.push(pool.linear.row_to_constraint(i));
            }
            self.constraints = out;
            self.constraint_count = self.constraints.len();
        }
    }

    /// Visit every constraint's `(A, B, C)` term slices regardless of whether
    /// storage is `Vec<Constraint<F>>` or the compact SoA `ConstraintPool`.
    pub fn try_for_each_constraint_terms<E>(
        &self,
        mut f: impl FnMut(
            &[(Variable, FieldElement<F>)],
            &[(Variable, FieldElement<F>)],
            &[(Variable, FieldElement<F>)],
        ) -> Result<(), E>,
    ) -> Result<(), E> {
        if let Some(ref pool) = self.pool {
            let mut a_buf = Vec::new();
            let mut b_buf = Vec::new();
            let mut c_buf = Vec::new();
            for sub in [&pool.nonlinear, &pool.linear] {
                for idx in 0..sub.len() {
                    let [a, b, c] = sub.row_arms(idx);
                    a_buf.clear();
                    b_buf.clear();
                    c_buf.clear();
                    sub.for_each_arm_term(a, |v, coeff| a_buf.push((Variable(v), coeff)));
                    sub.for_each_arm_term(b, |v, coeff| b_buf.push((Variable(v), coeff)));
                    sub.for_each_arm_term(c, |v, coeff| c_buf.push((Variable(v), coeff)));
                    f(&a_buf, &b_buf, &c_buf)?;
                }
            }
            Ok(())
        } else {
            for c in &self.constraints {
                f(c.a.terms(), c.b.terms(), c.c.terms())?;
            }
            Ok(())
        }
    }

    /// Assemble a system directly from wire-compaction output (see
    /// `compact_referenced`). The caller guarantees every term index is
    /// below `num_variables` and that public inputs occupy
    /// `1..=num_pub_inputs`.
    pub(crate) fn from_compacted_parts(
        num_variables: usize,
        num_pub_inputs: usize,
        constraints: Vec<Constraint<F>>,
    ) -> Self {
        Self {
            num_variables,
            num_pub_inputs,
            constraint_count: constraints.len(),
            constraints,
            pool: None,
        }
    }

    /// Mutable access to stored constraints + variable count for in-place
    /// wire compaction (`compact_referenced_in_place`).
    pub(super) fn compaction_parts_mut(&mut self) -> (&mut usize, usize, &mut [Constraint<F>]) {
        (
            &mut self.num_variables,
            self.num_pub_inputs,
            &mut self.constraints,
        )
    }

    /// Allocate a public input variable.
    /// Public inputs must be allocated before any private/auxiliary variables.
    pub fn alloc_input(&mut self) -> Variable {
        let idx = self.num_variables;
        self.num_variables += 1;
        self.num_pub_inputs += 1;
        Variable(idx)
    }

    /// Allocate a private (witness) or intermediate variable.
    pub fn alloc_witness(&mut self) -> Variable {
        let idx = self.num_variables;
        self.num_variables += 1;
        Variable(idx)
    }

    /// Add a constraint: A * B = C
    pub fn enforce(
        &mut self,
        a: LinearCombination<F>,
        b: LinearCombination<F>,
        c: LinearCombination<F>,
    ) {
        self.constraint_count += 1;
        if let Some(ref mut pool) = self.pool {
            if a.is_constant() || b.is_constant() {
                pool.linear.push_constraint(&a, &b, &c);
            } else {
                pool.nonlinear.push_constraint(&a, &b, &c);
            }
        } else {
            self.constraints.push(Constraint { a, b, c });
        }
    }

    /// Convenience: constrain x = y via x * 1 = y.
    pub fn enforce_equal(&mut self, x: LinearCombination<F>, y: LinearCombination<F>) {
        if let Some(ref mut pool) = self.pool {
            self.constraint_count += 1;
            pool.linear.push_equal(&x, &y);
            return;
        }
        self.enforce(x, LinearCombination::from_variable(Variable::ONE), y);
    }

    /// Total number of variables (including ONE).
    pub fn num_variables(&self) -> usize {
        self.num_variables
    }

    /// Number of public inputs.
    pub fn num_pub_inputs(&self) -> usize {
        self.num_pub_inputs
    }

    /// Number of constraints.
    pub fn num_constraints(&self) -> usize {
        self.constraint_count
    }

    /// Access constraints for serialization or verification.
    pub fn constraints(&self) -> &[Constraint<F>] {
        &self.constraints
    }

    /// Run linear constraint elimination on this constraint system.
    ///
    /// Identifies constraints where one side is a constant (i.e., linear
    /// constraints like `1 * LC = wire`) and substitutes the wire with the
    /// LC, eliminating the constraint. Runs to fixpoint.
    ///
    /// Returns the substitution map (needed for witness generation fixup)
    /// and optimization statistics.
    pub fn optimize_linear(
        &mut self,
    ) -> (
        crate::r1cs_optimize::SubstitutionMap<F>,
        crate::r1cs_optimize::R1CSOptimizeResult,
    ) {
        self.materialize_pool_if_active();
        let result =
            crate::r1cs_optimize::optimize_linear(&mut self.constraints, self.num_pub_inputs);
        self.constraint_count = self.constraints.len();
        // Substitution grows surviving term vectors past their final length;
        // trim them so the retained system (held through proving) matches its
        // live term count instead of the peak substitution shape.
        for c in &mut self.constraints {
            c.a.shrink_to_fit();
            c.b.shrink_to_fit();
            c.c.shrink_to_fit();
        }
        self.constraints.shrink_to_fit();
        result
    }

    /// Run O1 linear-constraint elimination and immediately compact referenced
    /// wires in place, dropping the eliminated-wire substitution map BEFORE
    /// the flattening apply pass expands surviving constraints and BEFORE
    /// deduplication / compaction.
    ///
    /// Returns `(gather, stats)` where `gather[new_idx]` is the pre-compaction
    /// wire index. Because every eliminated wire is absent from `gather`
    /// (`NoDangling`), surviving constraints and compacted witnesses are
    /// bit-identical to `optimize_linear` followed by `compact_referenced`.
    pub fn optimize_linear_and_compact_in_place(
        &mut self,
    ) -> (Vec<usize>, crate::r1cs_optimize::R1CSOptimizeResult) {
        self.optimize_linear_and_compact_inner(None)
    }

    /// [`Self::optimize_linear_and_compact_in_place`] that also returns an
    /// [`EliminatedLinearLog`](crate::r1cs_optimize::EliminatedLinearLog) of
    /// every linear equation the pass eliminated.
    ///
    /// The surviving constraints and `gather` are bit-identical to the
    /// unlogged call. A prover must check the log against its full-width
    /// (pre-compaction) witness before projecting through `gather`: the
    /// reduced system alone never tests the values held for eliminated wires.
    pub fn optimize_linear_and_compact_recording_eliminated(
        &mut self,
    ) -> (
        Vec<usize>,
        crate::r1cs_optimize::R1CSOptimizeResult,
        crate::r1cs_optimize::EliminatedLinearLog<F>,
    ) {
        let mut log = crate::r1cs_optimize::EliminatedLinearLog::new();
        let (gather, stats) = self.optimize_linear_and_compact_recording_into(&mut log);
        (gather, stats, log)
    }

    /// [`Self::optimize_linear_and_compact_recording_eliminated`] appending to
    /// a caller-configured log (e.g. a custom spill threshold). The log is
    /// sealed (`finish`) before returning.
    pub fn optimize_linear_and_compact_recording_into(
        &mut self,
        log: &mut crate::r1cs_optimize::EliminatedLinearLog<F>,
    ) -> (Vec<usize>, crate::r1cs_optimize::R1CSOptimizeResult) {
        let out = self.optimize_linear_and_compact_inner(Some(log));
        log.finish();
        out
    }

    fn optimize_linear_and_compact_inner(
        &mut self,
        log: Option<&mut crate::r1cs_optimize::EliminatedLinearLog<F>>,
    ) -> (Vec<usize>, crate::r1cs_optimize::R1CSOptimizeResult) {
        if let Some(ref mut pool) = self.pool {
            let stats = crate::r1cs_optimize::optimize_linear_pool_drop_subs(
                &mut pool.nonlinear,
                &mut pool.linear,
                self.num_pub_inputs,
                log,
            );
            self.constraint_count = pool.len();
            let gather = self.compact_referenced_in_place();
            return (gather, stats);
        }
        let stats = crate::r1cs_optimize::optimize_linear_drop_subs_logged(
            &mut self.constraints,
            self.num_pub_inputs,
            log,
        );
        self.constraint_count = self.constraints.len();
        for c in &mut self.constraints {
            c.a.shrink_to_fit();
            c.b.shrink_to_fit();
            c.c.shrink_to_fit();
        }
        self.constraints.shrink_to_fit();
        let gather = self.compact_referenced_in_place();
        (gather, stats)
    }

    /// Run O2 constraint simplification on this constraint system.
    ///
    /// First runs O1 (linear constraint elimination) to fixpoint, then
    /// iteratively deduces new linear constraints from quadratic constraints
    /// via Gaussian elimination on the monomial matrix. Matches circom `--O2`.
    pub fn optimize_o2(
        &mut self,
    ) -> (
        crate::r1cs_optimize::SubstitutionMap<F>,
        crate::r1cs_optimize::R1CSOptimizeResult,
    ) {
        self.materialize_pool_if_active();
        let result = crate::r1cs_optimize::optimize_o2(&mut self.constraints, self.num_pub_inputs);
        self.constraint_count = self.constraints.len();
        result
    }

    /// Sparse-row variant of `optimize_o2`.
    ///
    /// Partitions constraints into connected components (Union-Find on
    /// shared quadratic monomials) and runs Gaussian elimination on each
    /// cluster independently using `BTreeMap`-row representation. This
    /// avoids the dense `k x q` monomial matrix that OOMs on bit-heavy
    /// circuits (SHA-256, Keccak) where both dimensions reach 60k+.
    pub fn optimize_o2_sparse(
        &mut self,
    ) -> (
        crate::r1cs_optimize::SubstitutionMap<F>,
        crate::r1cs_optimize::R1CSOptimizeResult,
    ) {
        self.materialize_pool_if_active();
        let result =
            crate::r1cs_optimize::optimize_o2_sparse(&mut self.constraints, self.num_pub_inputs);
        self.constraint_count = self.constraints.len();
        result
    }

    /// Verify that a witness satisfies all constraints.
    ///
    /// witness[0] must be ONE (the multiplicative identity).
    /// witness[1..=num_pub_inputs] = public inputs.
    /// witness[num_pub_inputs+1..] = private/intermediate values.
    ///
    /// Returns Ok(()) if all constraints satisfied, or the index
    /// of the first failing constraint.
    pub fn verify(&self, witness: &[FieldElement<F>]) -> Result<(), ConstraintError> {
        if witness.len() != self.num_variables {
            return Err(ConstraintError::WitnessLengthMismatch {
                expected: self.num_variables,
                got: witness.len(),
            });
        }
        // witness[0] must be 1
        if witness[0] != FieldElement::<F>::one() {
            return Err(ConstraintError::BadConstantWire);
        }

        if let Some(ref pool) = self.pool {
            pool.nonlinear.verify(witness, 0)?;
            pool.linear.verify(witness, pool.nonlinear.len())?;
            return Ok(());
        }

        if self.constraints.len() >= PARALLEL_VERIFY_THRESHOLD {
            const CHUNK: usize = 2048;
            let first_err = self
                .constraints
                .par_chunks(CHUNK)
                .enumerate()
                .filter_map(|(chunk_idx, chunk)| {
                    let base = chunk_idx * CHUNK;
                    for (offset, constraint) in chunk.iter().enumerate() {
                        let i = base + offset;
                        let a_val = match constraint.a.evaluate(witness) {
                            Ok(v) => v,
                            Err(e) => return Some((i, e)),
                        };
                        let b_val = match constraint.b.evaluate(witness) {
                            Ok(v) => v,
                            Err(e) => return Some((i, e)),
                        };
                        let c_val = match constraint.c.evaluate(witness) {
                            Ok(v) => v,
                            Err(e) => return Some((i, e)),
                        };
                        if a_val.mul(&b_val) != c_val {
                            return Some((i, ConstraintError::ConstraintUnsatisfied(i)));
                        }
                    }
                    None
                })
                .reduce_with(|a, b| if a.0 <= b.0 { a } else { b });
            return match first_err {
                Some((_, e)) => Err(e),
                None => Ok(()),
            };
        }

        for (i, constraint) in self.constraints.iter().enumerate() {
            let a_val = constraint.a.evaluate(witness)?;
            let b_val = constraint.b.evaluate(witness)?;
            let c_val = constraint.c.evaluate(witness)?;

            // Check: A * B == C
            let ab = a_val.mul(&b_val);
            if ab != c_val {
                return Err(ConstraintError::ConstraintUnsatisfied(i));
            }
        }

        Ok(())
    }

    /// Allocate a witness variable and constrain it to be the product of two LCs.
    /// Returns the new variable (= a * b in the field).
    ///
    /// ```
    /// use constraints::{ConstraintSystem, LinearCombination};
    /// use memory::FieldElement;
    ///
    /// let mut cs = ConstraintSystem::new();
    /// let a = cs.alloc_witness();
    /// let b = cs.alloc_witness();
    /// let product = cs.mul_lc(
    ///     &LinearCombination::from_variable(a),
    ///     &LinearCombination::from_variable(b),
    ///);
    /// assert_eq!(cs.num_constraints(), 1);
    ///
    /// // Verify: a=6, b=7, product=42
    /// let witness = vec![
    ///     FieldElement::ONE,
    ///     FieldElement::from_u64(6),
    ///     FieldElement::from_u64(7),
    ///     FieldElement::from_u64(42),
    /// ];
    /// assert!(cs.verify(&witness).is_ok());
    /// ```
    pub fn mul_lc(&mut self, a: &LinearCombination<F>, b: &LinearCombination<F>) -> Variable {
        let out = self.alloc_witness();
        if let Some(ref mut pool) = self.pool {
            self.constraint_count += 1;
            let target = if a.is_constant() || b.is_constant() {
                &mut pool.linear
            } else {
                &mut pool.nonlinear
            };
            let ra = target.push_lc(a);
            let rb = target.push_lc(b);
            let rc = ArmRef::unit_var(u32::try_from(out.index()).expect("var > u32"));
            target.push_constraint_arms(ra, rb, rc);
            return out;
        }
        self.enforce(a.clone(), b.clone(), LinearCombination::from_variable(out));
        out
    }

    /// Constrain: out = a + b (linear, no new constraint needed if we track LCs).
    /// This just returns the sum LC. Only use enforce if a multiplication is involved.
    pub fn add_lc(
        &self,
        a: &LinearCombination<F>,
        b: &LinearCombination<F>,
    ) -> LinearCombination<F> {
        a.clone() + b.clone()
    }

    /// Allocate a witness variable constrained to be the inverse of x.
    /// Enforces: x * x_inv = 1
    /// Returns x_inv variable. Caller must assign the correct witness value.
    pub fn inv_lc(&mut self, x: &LinearCombination<F>) -> Variable {
        let x_inv = self.alloc_witness();
        self.enforce(
            x.clone(),
            LinearCombination::from_variable(x_inv),
            LinearCombination::from_constant(FieldElement::<F>::one()),
        );
        x_inv
    }
}
