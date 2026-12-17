//! Differential + soundness tests for `EliminatedLinearLog`.
//!
//! `optimize_linear_and_compact_in_place` drops the substitution map, so the
//! reduced system alone cannot tell whether a prover's values for the
//! eliminated wires satisfy the constraints that were eliminated. These
//! tests pin, for both the pool and the `Vec<Constraint>` paths:
//!
//! 1. Recording is write-only: survivors and `gather` are bit-identical to
//!    the unlogged call.
//! 2. `log.verify(w) && reduced.verify(gather(w))` holds exactly when the
//!    original system accepts `w` — in particular a witness that violates an
//!    eliminated constraint yet satisfies the reduced system is rejected.

use constraints::r1cs::{ConstraintSystem, LinearCombination, Variable};
use constraints::r1cs_optimize::{EliminatedLinearError, EliminatedLinearLog};
use constraints::write_r1cs;
use memory::field::PrimeId;
use memory::{Bn254Fr, FieldElement};

type Fe = FieldElement<Bn254Fr>;
type Cs = ConstraintSystem<Bn254Fr>;
type Lc = LinearCombination<Bn254Fr>;

/// Deterministic xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn small(&mut self) -> Fe {
        Fe::from_i64((self.next() % 9) as i64 - 4)
    }
    fn nonzero_small(&mut self) -> Fe {
        let k = (self.next() % 4) as i64 + 1;
        Fe::from_i64(if self.next() & 1 == 0 { k } else { -k })
    }
    fn value(&mut self) -> Fe {
        Fe::from_u64(self.next() >> 8)
    }
}

/// A system under construction together with an honest witness.
struct Build {
    cs: Cs,
    w: Vec<Fe>,
}

impl Build {
    fn new(pool: bool) -> Self {
        let mut cs = Cs::new();
        if pool {
            cs.enable_compact_pool();
        }
        Self {
            cs,
            w: vec![Fe::one()],
        }
    }
    fn input(&mut self, v: Fe) -> Variable {
        self.w.push(v);
        self.cs.alloc_input()
    }
    fn witness(&mut self, v: Fe) -> Variable {
        self.w.push(v);
        self.cs.alloc_witness()
    }
    fn eval(&self, lc: &Lc) -> Fe {
        lc.evaluate(&self.w).expect("in-bounds LC")
    }
    /// `lc == 0` as a linear row `1 * lc = 0`.
    fn enforce_zero(&mut self, lc: Lc) {
        self.cs
            .enforce(Lc::from_constant(Fe::one()), lc, Lc::zero());
    }
    /// New wire `z = a * b` with its honest value.
    fn mul(&mut self, a: Lc, b: Lc) -> Variable {
        let v = self.eval(&a).mul(&self.eval(&b));
        let z = self.witness(v);
        self.cs.enforce(a, b, Lc::from_variable(z));
        z
    }
}

fn lc_of(terms: &[(Variable, Fe)]) -> Lc {
    Lc::from_terms(terms.to_vec())
}

/// Random linear rows over `vars`, each consistent with the honest witness
/// (the constant term absorbs the row's value). With `chain`, consecutive
/// rows share a wire so they form one connected cluster.
fn random_linear_rows(b: &mut Build, rng: &mut Rng, vars: &[Variable], rows: usize, chain: bool) {
    let mut prev = vars[rng.below(vars.len())];
    for _ in 0..rows {
        let mut terms: Vec<(Variable, Fe)> = Vec::new();
        if chain {
            terms.push((prev, rng.nonzero_small()));
        }
        for _ in 0..(1 + rng.below(3)) {
            terms.push((vars[rng.below(vars.len())], rng.nonzero_small()));
        }
        prev = terms.last().expect("non-empty").0;
        let lc = lc_of(&terms);
        let value = b.eval(&lc);
        b.enforce_zero(lc - Lc::from_constant(value));
    }
}

/// Small mixed system: public inputs, linear chains, products, and
/// multiplications that only become linear after an earlier round pins one
/// factor to a constant (multi-round cascade).
fn build_mixed(seed: u64, pool: bool) -> Build {
    let mut rng = Rng(seed | 1);
    let mut b = Build::new(pool);
    let mut vars: Vec<Variable> = Vec::new();
    for _ in 0..(1 + rng.below(3)) {
        let v = rng.value();
        vars.push(b.input(v));
    }
    for _ in 0..(6 + rng.below(10)) {
        let v = rng.value();
        vars.push(b.witness(v));
    }
    // Derived wires `t = lc` (the `<==` shape).
    for _ in 0..(4 + rng.below(8)) {
        let x = vars[rng.below(vars.len())];
        let y = vars[rng.below(vars.len())];
        let lc =
            lc_of(&[(x, rng.nonzero_small()), (y, rng.small())]) + Lc::from_constant(rng.small());
        let v = b.eval(&lc);
        let t = b.witness(v);
        b.enforce_zero(lc - Lc::from_variable(t));
        vars.push(t);
    }
    // Products.
    for _ in 0..(3 + rng.below(5)) {
        let x = vars[rng.below(vars.len())];
        let y = vars[rng.below(vars.len())];
        let z = b.mul(Lc::from_variable(x), Lc::from_variable(y));
        vars.push(z);
    }
    // Cascade: `k` is pinned to a constant by a linear row, so `k * lc = c`
    // turns linear in round 2, which may expose a further row in round 3.
    for _ in 0..(1 + rng.below(3)) {
        let kv = rng.nonzero_small();
        let k = b.witness(kv);
        b.enforce_zero(Lc::from_variable(k) - Lc::from_constant(kv));
        let x = vars[rng.below(vars.len())];
        let y = vars[rng.below(vars.len())];
        let c = b.mul(
            Lc::from_variable(k),
            lc_of(&[(x, Fe::one()), (y, rng.nonzero_small())]),
        );
        let c2 = b.mul(Lc::from_variable(c), Lc::from_variable(k));
        vars.push(c);
        vars.push(c2);
    }
    // Pure `===` rows between existing wires (redundant, consistent).
    let n = 2 + rng.below(6);
    random_linear_rows(&mut b, &mut rng, &vars, n, false);
    b
}

/// One connected cluster above the 500-row Gauss threshold, so the giant
/// cluster takes the greedy fallback whose batch can chain/cycle wires and
/// goes through cycle resolution. More rows than free wires makes it
/// rank-deficient.
fn build_giant_cluster(seed: u64, pool: bool) -> Build {
    let mut rng = Rng(seed | 1);
    let mut b = Build::new(pool);
    let p = rng.value();
    let mut vars = vec![b.input(p)];
    for _ in 0..520 {
        let v = rng.value();
        vars.push(b.witness(v));
    }
    random_linear_rows(&mut b, &mut rng, &vars, 640, true);
    for _ in 0..24 {
        let x = vars[rng.below(vars.len())];
        let y = vars[rng.below(vars.len())];
        b.mul(Lc::from_variable(x), Lc::from_variable(y));
    }
    b
}

struct Reduced {
    cs: Cs,
    gather: Vec<usize>,
    log: EliminatedLinearLog<Bn254Fr>,
}

/// Optimize with and without the log; assert bit-identity; return the logged
/// result.
fn optimize_both(label: &str, original: &Cs, spill_threshold: usize) -> Reduced {
    let mut plain = original.clone();
    let (gather_plain, stats_plain) = plain.optimize_linear_and_compact_in_place();

    let mut logged = original.clone();
    let mut log = EliminatedLinearLog::with_spill_threshold(spill_threshold);
    let (gather, stats) = logged.optimize_linear_and_compact_recording_into(&mut log);

    assert_eq!(gather, gather_plain, "{label}: gather diverged");
    assert_eq!(
        write_r1cs(&logged, PrimeId::Bn254),
        write_r1cs(&plain, PrimeId::Bn254),
        "{label}: surviving constraints are not bit-identical"
    );
    assert_eq!(stats.constraints_after, stats_plain.constraints_after);
    assert_eq!(stats.variables_eliminated, stats_plain.variables_eliminated);
    assert_eq!(stats.rounds, stats_plain.rounds);
    assert_eq!(stats.round_details, stats_plain.round_details);
    assert!(
        log.len() >= stats.variables_eliminated,
        "{label}: fewer logged equations ({}) than eliminated wires ({})",
        log.len(),
        stats.variables_eliminated
    );
    Reduced {
        cs: logged,
        gather,
        log,
    }
}

fn project(gather: &[usize], w: &[Fe]) -> Vec<Fe> {
    gather.iter().map(|&i| w[i]).collect()
}

/// Outcome counters for the vacuity guards.
#[derive(Default)]
struct Tally {
    accepted: usize,
    rejected_by_log_only: usize,
    rejected_by_reduced: usize,
}

/// `original(w)  <=>  log(w) && reduced(gather(w))`.
fn check_equivalence(label: &str, original: &Cs, reduced: &Reduced, w: &[Fe], tally: &mut Tally) {
    let original_ok = original.verify(w).is_ok();
    let log_result = reduced.log.verify(w);
    let reduced_ok = reduced.cs.verify(&project(&reduced.gather, w)).is_ok();
    assert_eq!(
        original_ok,
        log_result.is_ok() && reduced_ok,
        "{label}: original_ok={original_ok} log={log_result:?} reduced_ok={reduced_ok}"
    );
    if original_ok {
        tally.accepted += 1;
    } else if reduced_ok {
        assert!(matches!(
            log_result,
            Err(EliminatedLinearError::Violated { .. })
        ));
        tally.rejected_by_log_only += 1;
    } else {
        tally.rejected_by_reduced += 1;
    }
}

fn run_system(label: &str, build: &Build, spill_threshold: usize, seed: u64, tally: &mut Tally) {
    let reduced = optimize_both(label, &build.cs, spill_threshold);
    assert_eq!(
        reduced.log.is_spilled(),
        reduced.log.byte_len() as usize >= spill_threshold && !reduced.log.is_empty(),
        "{label}: unexpected spill state"
    );
    build.cs.verify(&build.w).expect("honest witness");
    check_equivalence(label, &build.cs, &reduced, &build.w, tally);

    let mut eliminated = vec![true; build.w.len()];
    for &kept in &reduced.gather {
        eliminated[kept] = false;
    }
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    // Every eliminated wire, corrupted alone: the reduced system cannot see
    // it, so only the log stands between this witness and acceptance.
    for (idx, _) in eliminated.iter().enumerate().filter(|(_, &e)| e) {
        let mut w = build.w.clone();
        w[idx] = w[idx].add(&Fe::from_u64(1 + rng.next() % 1000));
        check_equivalence(label, &build.cs, &reduced, &w, tally);
    }
    // Random single- and double-wire corruptions across all wires.
    for _ in 0..24 {
        let mut w = build.w.clone();
        for _ in 0..(1 + rng.below(2)) {
            let idx = 1 + rng.below(w.len() - 1);
            w[idx] = rng.value();
        }
        check_equivalence(label, &build.cs, &reduced, &w, tally);
    }
}

#[test]
fn log_plus_reduced_system_is_equivalent_to_original_on_mixed_systems() {
    for pool in [false, true] {
        let mut tally = Tally::default();
        for seed in 0..60u64 {
            let build = build_mixed(seed * 7919 + 13, pool);
            // Alternate resident and force-spilled logs.
            let threshold = if seed & 1 == 0 { usize::MAX } else { 64 };
            run_system(
                &format!("mixed pool={pool} seed={seed}"),
                &build,
                threshold,
                seed,
                &mut tally,
            );
        }
        assert!(
            tally.accepted >= 60,
            "pool={pool}: honest witnesses must pass"
        );
        assert!(
            tally.rejected_by_log_only > 100,
            "pool={pool}: expected many witnesses that only the log rejects, got {}",
            tally.rejected_by_log_only
        );
        assert!(
            tally.rejected_by_reduced > 0,
            "pool={pool}: expected some witnesses rejected by the reduced system"
        );
    }
}

#[test]
fn log_plus_reduced_system_is_equivalent_to_original_on_giant_cyclic_clusters() {
    for pool in [false, true] {
        let mut tally = Tally::default();
        for seed in 0..3u64 {
            let build = build_giant_cluster(seed * 104_729 + 5, pool);
            let threshold = if seed & 1 == 0 { 256 } else { usize::MAX };
            run_system(
                &format!("giant pool={pool} seed={seed}"),
                &build,
                threshold,
                seed,
                &mut tally,
            );
        }
        assert!(tally.accepted >= 3);
        assert!(
            tally.rejected_by_log_only > 500,
            "pool={pool}: expected the log to reject eliminated-wire corruptions, got {}",
            tally.rejected_by_log_only
        );
    }
}

/// `z === x; y === z + 1; w === y + 1; o <== d * d` with `w` public: every
/// linear row is eliminated, and a wrong `w` passes the reduced system.
#[test]
fn chained_eliminations_reject_a_wrong_public_value() {
    for pool in [false, true] {
        let mut b = Build::new(pool);
        let w_pub = b.input(Fe::from_u64(9));
        let x = b.witness(Fe::from_u64(7));
        let z = b.witness(Fe::from_u64(7));
        let y = b.witness(Fe::from_u64(8));
        let d = b.witness(Fe::from_u64(3));
        b.enforce_zero(Lc::from_variable(z) - Lc::from_variable(x));
        b.enforce_zero(Lc::from_variable(y) - Lc::from_variable(z) - Lc::from_constant(Fe::one()));
        b.enforce_zero(
            Lc::from_variable(w_pub) - Lc::from_variable(y) - Lc::from_constant(Fe::one()),
        );
        b.mul(Lc::from_variable(d), Lc::from_variable(d));

        let reduced = optimize_both("chain", &b.cs, usize::MAX);
        assert_eq!(reduced.cs.num_constraints(), 1);
        assert_eq!(reduced.log.verify(&b.w), Ok(()));

        let mut bad = b.w.clone();
        bad[w_pub.index()] = Fe::from_u64(10);
        assert!(b.cs.verify(&bad).is_err());
        reduced
            .cs
            .verify(&project(&reduced.gather, &bad))
            .expect("the reduced system alone accepts the wrong public value");
        assert!(matches!(
            reduced.log.verify(&bad),
            Err(EliminatedLinearError::Violated { .. })
        ));
    }
}

/// `k === 1; c === k * (a + b)`: the multiplication only becomes linear (and
/// is only eliminated) in round 2.
#[test]
fn multi_round_cascade_rejects_a_violation_exposed_in_round_two() {
    for pool in [false, true] {
        let mut b = Build::new(pool);
        let c = b.input(Fe::from_u64(5));
        let a = b.witness(Fe::from_u64(2));
        let bb = b.witness(Fe::from_u64(3));
        let k = b.witness(Fe::one());
        let d = b.witness(Fe::from_u64(4));
        b.enforce_zero(Lc::from_variable(k) - Lc::from_constant(Fe::one()));
        b.cs.enforce(
            Lc::from_variable(k),
            Lc::from_variable(a) + Lc::from_variable(bb),
            Lc::from_variable(c),
        );
        b.mul(Lc::from_variable(d), Lc::from_variable(d));

        let mut logged = b.cs.clone();
        let (gather, stats, log) = logged.optimize_linear_and_compact_recording_eliminated();
        assert!(stats.rounds >= 2, "expected a cascade, got {stats:?}");
        assert_eq!(logged.num_constraints(), 1);
        assert_eq!(log.verify(&b.w), Ok(()));

        let mut bad = b.w.clone();
        bad[c.index()] = Fe::from_u64(7);
        assert!(b.cs.verify(&bad).is_err());
        logged
            .verify(&project(&gather, &bad))
            .expect("the reduced system alone accepts c = 7");
        assert!(matches!(
            log.verify(&bad),
            Err(EliminatedLinearError::Violated { .. })
        ));
    }
}
