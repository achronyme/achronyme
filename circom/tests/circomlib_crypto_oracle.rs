//! Independent Cryptographic Reference-Vector Oracle for `circomlib` (P0.2).
//!
//! Every expected digest, curve point, signature, Merkle root, and rejection
//! case in this suite is derived from an **independent** reference
//! implementation — never copied from Achronyme's own output:
//!
//! - **Hashes, BabyJubjub, EdDSA, SMT, Tornado, Semaphore:** generated with
//!   `circomlibjs@0.1.7` (iden3's reference JavaScript implementation).
//! - **SHA-256 (`"a"` and `"abcdefgh"`):** FIPS 180-4 / Python `hashlib.sha256`.
//! - **secp256k1 ECDSA (`ECDSAVerifyNoPubkeyCheck(64, 4)`):** independent pure
//!   secp256k1 elliptic-curve scalar multiplication and ECDSA signing over the
//!   secp256k1 prime `p = 2^256 - 2^32 - 977` and group order `n`.
//! - **BN254 field boundary checks (`AliasCheck`, `Bits2Num_strict`,
//!   `Num2Bits_strict`, `CompConstant`, `Sign`):** derived directly from the
//!   exact BN254 scalar modulus `p` and `(p - 1) / 2`.
//!
//! Every circuit is compiled ONCE into **both**:
//! 1. An unoptimized ground-truth `R1CSCompiler` compiled directly from the
//!    pre-`ir::passes::optimize` `IrProgram` without `proven_boolean` or R1CS
//!    linear elimination, and
//! 2. A production optimized+compacted `R1CSCompiler` compiled from the
//!    post-`ir::passes::optimize` `IrProgram` with `compute_proven_boolean`,
//!    `enable_compact_pool()`, and `optimize_r1cs_and_compact()` (which runs
//!    `EliminatedLinearLog::verify` on the full-width witness before gathering
//!    the compacted witness).
//!
//! Each test verifies that both systems agree on acceptance/rejection and on
//! every output wire value, preventing witness-generation bugs, IR-pass
//! under-constraining bugs, and R1CS optimizer soundness regressions. For every
//! negative vector, `assert_r1cs_rejects` explicitly requires witness hints and
//! `fill_witness` to succeed so that R1CS / `EliminatedLinearLog` constraints
//! are genuinely exercised rather than bypassed by an early hint error.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ir_forge::types::ProveIR;
use memory::{Bn254Fr, FieldElement};
use zkc::r1cs_backend::R1CSCompiler;

/// BN254 scalar field modulus `p`.
const BN254_P_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";
/// `p - 1` (maximum valid BN254 canonical field element).
const BN254_P_MINUS_1_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495616";
/// `(p - 1) / 2` (upper bound of the non-negative half; `Sign == 0`).
const BN254_HALF_DEC: &str =
    "10944121435919637611123202872628637544274182200208017171849102093287904247808";
/// `(p + 1) / 2` (lowest element of the negative half; `Sign == 1`).
const BN254_HALF_PLUS_1_DEC: &str =
    "10944121435919637611123202872628637544274182200208017171849102093287904247809";
/// `(p - 1) / 2 - 1`.
const BN254_HALF_MINUS_1_DEC: &str =
    "10944121435919637611123202872628637544274182200208017171849102093287904247807";

fn fe(dec: &str) -> FieldElement<Bn254Fr> {
    FieldElement::<Bn254Fr>::from_decimal_str(dec)
        .unwrap_or_else(|| panic!("invalid BN254 decimal literal: {dec}"))
}

fn fe_u64(v: u64) -> FieldElement<Bn254Fr> {
    FieldElement::<Bn254Fr>::from_u64(v)
}

fn circomlib_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("test/circomlib")
}

/// Insert `prefix_0 .. prefix_{len-1}` as little-endian bits of `bytes`.
fn insert_le_bytes_as_bits(
    map: &mut HashMap<String, FieldElement<Bn254Fr>>,
    prefix: &str,
    bytes: &[u8],
) {
    for (byte_idx, &b) in bytes.iter().enumerate() {
        for bit_idx in 0..8 {
            let bit = u64::from((b >> bit_idx) & 1);
            map.insert(format!("{prefix}_{}", byte_idx * 8 + bit_idx), fe_u64(bit));
        }
    }
}

/// Insert `prefix_0 .. prefix_{n-1}` as little-endian bits of a decimal integer
/// (supports values up to 254 bits, including `>= p` such as `p` or `2^254 - 1`).
fn insert_decimal_bits_le(
    map: &mut HashMap<String, FieldElement<Bn254Fr>>,
    prefix: &str,
    dec: &str,
    n_bits: usize,
) {
    let val = num_bigint::BigUint::parse_bytes(dec.as_bytes(), 10)
        .unwrap_or_else(|| panic!("invalid decimal integer: {dec}"));
    for i in 0..n_bits {
        let bit = u64::from(val.bit(i as u64));
        map.insert(format!("{prefix}_{i}"), fe_u64(bit));
    }
}

/// Insert `prefix_0 .. prefix_{n-1}` as big-endian bits of `bytes` (SHA-256 bit order).
fn insert_be_bytes_as_bits(
    map: &mut HashMap<String, FieldElement<Bn254Fr>>,
    prefix: &str,
    bytes: &[u8],
) {
    for (byte_idx, &b) in bytes.iter().enumerate() {
        for bit_idx in 0..8 {
            let bit = u64::from((b >> (7 - bit_idx)) & 1);
            map.insert(format!("{prefix}_{}", byte_idx * 8 + bit_idx), fe_u64(bit));
        }
    }
}

struct EvalOutcome {
    unopt_witness: Vec<FieldElement<Bn254Fr>>,
    opt_compact_witness: Vec<FieldElement<Bn254Fr>>,
}

/// Compiled circuit holding both unoptimized ground-truth R1CS and production
/// optimized+compacted R1CS (with `EliminatedLinearLog` + `gather` map),
/// allowing fast repeated witness evaluation across valid, boundary, forged,
/// and malleated vectors.
struct OracleCircuit {
    name: String,
    prove_ir: ProveIR,
    capture_values: HashMap<String, u64>,
    fe_captures: HashMap<String, FieldElement<Bn254Fr>>,
    unopt: R1CSCompiler<Bn254Fr>,
    opt: R1CSCompiler<Bn254Fr>,
    opt_full_num_vars: usize,
    opt_gather: Vec<usize>,
}

impl OracleCircuit {
    fn compile_file(rel_path: &str) -> Self {
        let root = circomlib_root();
        let full = root.join(rel_path);
        assert!(
            full.exists(),
            "missing circomlib fixture: {}",
            full.display()
        );
        Self::compile_path(rel_path, &full, &[root])
    }

    fn compile_inline(name: &str, source: &str) -> Self {
        let root = circomlib_root();
        let td = tempfile::tempdir().expect("create tempdir for inline circom");
        let file = td.path().join("oracle_main.circom");
        std::fs::write(&file, source).expect("write inline circom source");
        Self::compile_path(name, &file, &[root])
    }

    fn compile_path(name: &str, path: &Path, lib_dirs: &[PathBuf]) -> Self {
        let compiled = circom::compile_file(path, lib_dirs)
            .unwrap_or_else(|e| panic!("{name}: circom compilation failed: {e}"));
        let fe_captures: HashMap<String, FieldElement<Bn254Fr>> = compiled
            .capture_values
            .iter()
            .map(|(k, v)| (k.clone(), fe_u64(*v)))
            .collect();

        let mut program = compiled
            .prove_ir
            .instantiate::<Bn254Fr>(&fe_captures, Some(&compiled.output_names))
            .unwrap_or_else(|e| panic!("{name}: instantiation failed: {e}"));

        // 1. Pre-IR-optimize, unoptimized ground-truth R1CS.
        let mut unopt = R1CSCompiler::<Bn254Fr>::new();
        unopt
            .compile_ir(&program)
            .unwrap_or_else(|e| panic!("{name}: unopt R1CS compile failed: {e}"));
        unopt.release_emission_state();

        // 2. Full production pipeline: IR passes + bool_prop + compact pool + O1 compaction.
        ir::passes::optimize(&mut program);
        let proven = ir::passes::bool_prop::compute_proven_boolean(&program);
        let mut opt = R1CSCompiler::<Bn254Fr>::new();
        opt.cs.enable_compact_pool();
        opt.set_proven_boolean(proven);
        opt.compile_ir(&program)
            .unwrap_or_else(|e| panic!("{name}: opt R1CS compile failed: {e}"));
        drop(program);
        let opt_full_num_vars = opt.cs.num_variables();
        let (opt_gather, stats) = opt.optimize_r1cs_and_compact();
        opt.release_emission_state();
        if stats.variables_eliminated > 0 {
            assert!(
                opt.eliminated_linear_log().is_some(),
                "{name}: eliminated {} vars without populating eliminated_linear_log",
                stats.variables_eliminated
            );
        }

        Self {
            name: name.to_string(),
            prove_ir: compiled.prove_ir,
            capture_values: compiled.capture_values,
            fe_captures,
            unopt,
            opt,
            opt_full_num_vars,
            opt_gather,
        }
    }

    fn compute_signals(
        &self,
        inputs: &HashMap<String, FieldElement<Bn254Fr>>,
    ) -> Result<HashMap<String, FieldElement<Bn254Fr>>, String> {
        let mut signals = circom::witness::compute_witness_hints_with_captures(
            &self.prove_ir,
            inputs,
            &self.capture_values,
        )
        .map_err(|e| format!("witness hints: {e}"))?;
        for (k, v) in &self.fe_captures {
            signals.entry(k.clone()).or_insert(*v);
        }
        Ok(signals)
    }

    fn evaluate(
        &mut self,
        inputs: &HashMap<String, FieldElement<Bn254Fr>>,
    ) -> Result<EvalOutcome, String> {
        let signals = self.compute_signals(inputs)?;

        // 1. Ground-truth unoptimized R1CS check.
        let unopt_res: Result<Vec<FieldElement<Bn254Fr>>, String> = self
            .unopt
            .fill_witness(&signals)
            .map_err(|e| format!("{e}"))
            .and_then(|w| {
                self.unopt.cs.verify(&w).map_err(|e| format!("{e}"))?;
                Ok(w)
            });

        // 2. Production optimized + compacted R1CS check:
        //    `fill_witness_seeded_and_compacted` verifies `eliminated_linear_log`
        //    on the full-width witness (H3 invariant) before compacting in place
        //    via `opt_gather`.
        let opt_res: Result<Vec<FieldElement<Bn254Fr>>, String> = self
            .opt
            .fill_witness_seeded_and_compacted(
                self.opt_full_num_vars,
                Some(&self.opt_gather),
                false,
                |name| signals.get(name).copied(),
                || {},
            )
            .map_err(|e| format!("{e}"))
            .and_then(|compact_w| {
                self.opt.cs.verify(&compact_w).map_err(|e| format!("{e}"))?;
                Ok(compact_w)
            });

        match (unopt_res, opt_res) {
            (Ok(unopt_witness), Ok(opt_compact_witness)) => Ok(EvalOutcome {
                unopt_witness,
                opt_compact_witness,
            }),
            (Err(e1), Err(_)) => Err(e1),
            (Ok(_), Err(e2)) => panic!(
                "{}: PARITY BUG — unoptimized R1CS accepted witness, but optimized+compacted R1CS rejected: {e2}",
                self.name
            ),
            (Err(e1), Ok(_)) => panic!(
                "{}: SOUNDNESS BUG — unoptimized R1CS rejected witness ({e1}), but optimized+compacted R1CS ACCEPTED it!",
                self.name
            ),
        }
    }

    /// Assert that `inputs` produce a concrete witness whose R1CS constraints
    /// are genuinely violated in **both** the unoptimized ground-truth system
    /// and the optimized+compacted system (either via `EliminatedLinearLog` or
    /// surviving `cs.verify`). Fails loudly if witness hints or witness fill
    /// error out before constraints are checked.
    fn assert_r1cs_rejects(
        &mut self,
        inputs: &HashMap<String, FieldElement<Bn254Fr>>,
        context: &str,
    ) {
        let signals = self.compute_signals(inputs).unwrap_or_else(|e| {
            panic!(
                "{} ({context}): expected R1CS rejection, but witness hints failed early: {e}",
                self.name
            )
        });

        let u_w = self.unopt.fill_witness(&signals).unwrap_or_else(|e| {
            panic!(
                "{} ({context}): expected unopt cs.verify rejection, but fill_witness failed: {e}",
                self.name
            )
        });
        assert!(
            self.unopt.cs.verify(&u_w).is_err(),
            "{} ({context}): unoptimized R1CS unexpectedly ACCEPTED invalid inputs!",
            self.name
        );

        match self.opt.fill_witness_seeded_and_compacted(
            self.opt_full_num_vars,
            Some(&self.opt_gather),
            false,
            |name| signals.get(name).copied(),
            || {},
        ) {
            // Caught by H3 `EliminatedLinearLog::verify` before compaction.
            Err(zkc::error::R1CSError::WitnessVerification(_)) => {}
            Err(e) => panic!(
                "{} ({context}): expected R1CS/H3 rejection on opt path, got unexpected error: {e}",
                self.name
            ),
            Ok(o_w) => {
                assert!(
                    self.opt.cs.verify(&o_w).is_err(),
                    "{} ({context}): SOUNDNESS BUG — unoptimized R1CS rejected, but optimized+compacted R1CS ACCEPTED!",
                    self.name
                );
            }
        }
    }

    fn compact_index(&self, wire: &str) -> usize {
        let old_idx = self
            .opt
            .bindings
            .get(wire)
            .unwrap_or_else(|| panic!("{}: missing opt wire `{wire}`", self.name))
            .index();
        self.opt_gather
            .iter()
            .position(|&old| old == old_idx)
            .unwrap_or_else(|| {
                panic!(
                    "{}: public/output wire `{wire}` (old idx {old_idx}) missing from compacted gather map",
                    self.name
                )
            })
    }

    fn wire_value(&self, out: &EvalOutcome, wire: &str) -> FieldElement<Bn254Fr> {
        let u_var = self
            .unopt
            .bindings
            .get(wire)
            .unwrap_or_else(|| panic!("{}: missing unopt wire `{wire}`", self.name));
        let u_val = out.unopt_witness[u_var.index()];
        let o_idx = self.compact_index(wire);
        let o_val = out.opt_compact_witness[o_idx];
        assert_eq!(
            u_val, o_val,
            "{}: wire `{wire}` value mismatch between unopt and opt+compact R1CS",
            self.name
        );
        u_val
    }

    fn assert_wire_eq(&self, out: &EvalOutcome, wire: &str, expected: FieldElement<Bn254Fr>) {
        let got = self.wire_value(out, wire);
        assert_eq!(
            got,
            expected,
            "{}: wire `{wire}` mismatch (got {}, expected {})",
            self.name,
            got.to_decimal_string(),
            expected.to_decimal_string()
        );
    }

    fn assert_rejects_forged_wire(
        &self,
        out: &EvalOutcome,
        wire: &str,
        forged_val: FieldElement<Bn254Fr>,
    ) {
        let u_idx = self
            .unopt
            .bindings
            .get(wire)
            .unwrap_or_else(|| panic!("{}: missing unopt wire `{wire}`", self.name))
            .index();
        let mut u_forged = out.unopt_witness.clone();
        u_forged[u_idx] = forged_val;
        assert!(
            self.unopt.cs.verify(&u_forged).is_err(),
            "{}: unopt R1CS failed to reject forged wire `{wire}`",
            self.name
        );

        let o_idx = self.compact_index(wire);
        let mut o_forged = out.opt_compact_witness.clone();
        o_forged[o_idx] = forged_val;
        assert!(
            self.opt.cs.verify(&o_forged).is_err(),
            "{}: opt+compact R1CS failed to reject forged wire `{wire}`",
            self.name
        );
    }
}

// ============================================================================
// 1. Algebraic Hashes: Poseidon(2, 3, 4, 8, 16), MiMC7(91), MiMCSponge(2,220,1)
// ============================================================================

/// Reference: `circomlibjs@0.1.7` `buildPoseidon()([1, 2, ..., N])` for N in {2,3,4,8,16}.
#[test]
fn oracle_poseidon_arities_match_circomlibjs() {
    let cases: &[(usize, &str, &str)] = &[
        (
            2,
            "poseidon_test.circom",
            "7853200120776062878684798364095072458815029376092732009249414926327459813530",
        ),
        (
            3,
            "poseidon_3_test.circom",
            "6542985608222806190361240322586112750744169038454362455181422643027100751666",
        ),
        (
            4,
            "poseidon_4_test.circom",
            "18821383157269793795438455681495246036402687001665670618754263018637548127333",
        ),
        (
            8,
            "poseidon_8_test.circom",
            "18604317144381847857886385684060986177838410221561136253933256952257712543953",
        ),
        (
            16,
            "poseidon_16_test.circom",
            "9989051620750914585850546081941653841776809718687451684622678807385399211877",
        ),
    ];

    for &(arity, fixture, expected_dec) in cases {
        let mut circ = OracleCircuit::compile_file(fixture);
        let mut inputs = HashMap::new();
        for i in 0..arity {
            inputs.insert(format!("inputs_{i}"), fe_u64((i + 1) as u64));
        }
        let out = circ
            .evaluate(&inputs)
            .unwrap_or_else(|e| panic!("Poseidon({arity}) failed: {e}"));
        let expected = fe(expected_dec);
        circ.assert_wire_eq(&out, "out", expected);
        circ.assert_rejects_forged_wire(&out, "out", expected.add(&fe_u64(1)));
    }
}

/// Reference: `circomlibjs@0.1.7` `buildMimc7().hash(12345, 67890)` and
/// `buildMimcSponge().multiHash([1, 2], 0, 1)`.
#[test]
fn oracle_mimc7_and_mimcsponge_match_circomlibjs() {
    let mut mimc7 = OracleCircuit::compile_inline(
        "MiMC7(91)",
        "pragma circom 2.0.0;\ninclude \"circuits/mimc.circom\";\ncomponent main = MiMC7(91);\n",
    );
    let m7_in = HashMap::from([
        ("x_in".to_string(), fe_u64(12345)),
        ("k".to_string(), fe_u64(67890)),
    ]);
    let m7_out = mimc7.evaluate(&m7_in).expect("MiMC7(91) failed");
    let m7_exp =
        fe("21350130878317276230568038338627148757568421571124478718059779379546761103457");
    mimc7.assert_wire_eq(&m7_out, "out", m7_exp);
    mimc7.assert_rejects_forged_wire(&m7_out, "out", m7_exp.add(&fe_u64(1)));

    let mut sponge = OracleCircuit::compile_file("mimcsponge_test.circom");
    let sp_in = HashMap::from([
        ("ins_0".to_string(), fe_u64(1)),
        ("ins_1".to_string(), fe_u64(2)),
        ("k".to_string(), fe_u64(0)),
    ]);
    let sp_out = sponge.evaluate(&sp_in).expect("MiMCSponge(2,220,1) failed");
    let sp_exp =
        fe("19814528709687996974327303300007262407299502847885145507292406548098437687919");
    sponge.assert_wire_eq(&sp_out, "outs_0", sp_exp);
    sponge.assert_rejects_forged_wire(&sp_out, "outs_0", sp_exp.add(&fe_u64(1)));
}

// ============================================================================
// 2. Pedersen Hashes & BabyJubjub Curve Operations
// ============================================================================

/// Reference: `circomlibjs@0.1.7`
/// - `Pedersen(8)` on `[0xA5]`: `babyjub.unpackPoint(pedersen.hash(Buffer.from([0xA5])))`
/// - `Pedersen_old(8)` on `[0xA5]`: `babyjub.mulPointEscalar(PBASE[0], 0xA5n)`
#[test]
fn oracle_pedersen_and_pedersen_old_match_circomlibjs() {
    let mut inputs = HashMap::new();
    insert_le_bytes_as_bits(&mut inputs, "in", &[0xA5]);

    let mut ped = OracleCircuit::compile_file("pedersen_test.circom");
    let out = ped.evaluate(&inputs).expect("Pedersen(8) failed");
    let exp_x = fe("88365198080619491921340266441967459231953569815700927353986816088072968142");
    let exp_y = fe("16411344412860844750522120322194791865068782100138656300888596457623063996484");
    ped.assert_wire_eq(&out, "out_0", exp_x);
    ped.assert_wire_eq(&out, "out_1", exp_y);
    ped.assert_rejects_forged_wire(&out, "out_0", exp_x.add(&fe_u64(1)));

    let mut ped_old = OracleCircuit::compile_file("pedersen_old_test.circom");
    let out_old = ped_old.evaluate(&inputs).expect("Pedersen_old(8) failed");
    ped_old.assert_wire_eq(
        &out_old,
        "out_0",
        fe("9914686884127141644079639622959447629843365233411983409453671269437976857428"),
    );
    ped_old.assert_wire_eq(
        &out_old,
        "out_1",
        fe("17842286702957940777171157133561741474694985563463918782005510197829359707666"),
    );
}

/// Reference: `circomlibjs@0.1.7` `buildBabyjub()`:
/// - `Base8 + 2*Base8 = 3*Base8`
/// - `EscalarMulFix(3, Base8)` with `e = 5` -> `5 * Base8`
/// - `EscalarMulAny(254)` on `2*Base8` with `e = 2^200 + 2^148 + 42` (crosses segment boundary)
/// - `Point2Bits_Strict(5*Base8)` and `Bits2Point_Strict(packPoint(5*Base8))`
#[test]
fn oracle_babyjub_scalar_and_pointbits_match_circomlibjs() {
    let base8_x =
        fe("5299619240641551281634865583518297030282874472190772894086521144482721001553");
    let base8_y =
        fe("16950150798460657717958625567821834550301663161624707787222815936182638968203");
    let p2_x = fe("10031262171927540148667355526369034398030886437092045105752248699557385197826");
    let p2_y = fe("633281375905621697187330766174974863687049529291089048651929454608812697683");
    let p3_x = fe("2763488322167937039616325905516046217694264098671987087929565332380420898366");
    let p3_y = fe("15305195750036305661220525648961313310481046260814497672243197092298550508693");
    let p5_x = fe("11480966271046430430613841218147196773252373073876138147006741179837832100836");
    let p5_y = fe("15148236048131954717802795400425086368006776860859772698778589175317365693546");

    // BabyAdd + BabyDbl + BabyCheck
    let mut bj = OracleCircuit::compile_file("babyjub_test.circom");
    let bj_in = HashMap::from([
        ("x1".to_string(), base8_x),
        ("y1".to_string(), base8_y),
        ("x2".to_string(), p2_x),
        ("y2".to_string(), p2_y),
    ]);
    let bj_out = bj.evaluate(&bj_in).expect("BabyJub failed");
    bj.assert_wire_eq(&bj_out, "xout", p3_x);
    bj.assert_wire_eq(&bj_out, "yout", p3_y);
    // Non-curve point must be rejected by BabyCheck
    let mut bj_bad = bj_in;
    bj_bad.insert("x1".to_string(), base8_x.add(&fe_u64(1)));
    bj.assert_r1cs_rejects(&bj_bad, "off-curve point");

    // EscalarMulFix(3, BASE8) with scalar = 5
    let mut efix = OracleCircuit::compile_file("escalarmulfix_test.circom");
    let efix_in = HashMap::from([
        ("e_0".to_string(), fe_u64(1)),
        ("e_1".to_string(), fe_u64(0)),
        ("e_2".to_string(), fe_u64(1)),
    ]);
    let efix_out = efix.evaluate(&efix_in).expect("EscalarMulFix(3) failed");
    efix.assert_wire_eq(&efix_out, "out_0", p5_x);
    efix.assert_wire_eq(&efix_out, "out_1", p5_y);

    // EscalarMulAny(150): tightest valid 2-segment boundary (148 + 2 bits):
    // (2^149 + 2^148 + 7) * (2*Base8)
    let mut eany150 = OracleCircuit::compile_inline(
        "EscalarMulAny(150)",
        "pragma circom 2.0.0;\ninclude \"circuits/escalarmulany.circom\";\ncomponent main = EscalarMulAny(150);\n",
    );
    let mut eany150_in = HashMap::new();
    // 2^149 + 2^148 + 7 = 1070435769529469910793714477087121352287059975
    insert_decimal_bits_le(
        &mut eany150_in,
        "e",
        "1070435769529469910793714477087121352287059975",
        150,
    );
    eany150_in.insert("p_0".to_string(), p2_x);
    eany150_in.insert("p_1".to_string(), p2_y);
    let eany150_out = eany150
        .evaluate(&eany150_in)
        .expect("EscalarMulAny(150) failed");
    eany150.assert_wire_eq(
        &eany150_out,
        "out_0",
        fe("10986454561342675444820700921607429608713138804532291139963430742903847667866"),
    );
    eany150.assert_wire_eq(
        &eany150_out,
        "out_1",
        fe("1713295717892640420629326965054675387491631408364694947745728115004022423856"),
    );

    // EscalarMulAny(254) crossing the 148-bit segment boundary: (2^200 + 2^148 + 42) * (2*Base8)
    let mut eany = OracleCircuit::compile_file("escalarmulany254_test.circom");
    let mut eany_in = HashMap::new();
    insert_decimal_bits_le(
        &mut eany_in,
        "e",
        "1606938044258990632353885268831132867093695356156576930988074",
        254,
    );
    eany_in.insert("p_0".to_string(), p2_x);
    eany_in.insert("p_1".to_string(), p2_y);
    let eany_out = eany.evaluate(&eany_in).expect("EscalarMulAny(254) failed");
    eany.assert_wire_eq(
        &eany_out,
        "out_0",
        fe("7867849559594368988860522865661639810026005724234429506264804429859936231749"),
    );
    eany.assert_wire_eq(
        &eany_out,
        "out_1",
        fe("20056601703737791975443235150674857359481881083423760708322238090439312933890"),
    );

    // Point2Bits_Strict & Bits2Point_Strict on 5*Base8
    let packed_p5: [u8; 32] = [
        0x6a, 0x9c, 0x2a, 0x10, 0xe7, 0xff, 0xcf, 0xfc, 0x1f, 0xd8, 0xf0, 0x83, 0x67, 0x86, 0x8c,
        0xd9, 0xfd, 0x24, 0x31, 0x97, 0x85, 0x54, 0xdb, 0xe8, 0xef, 0x33, 0xcc, 0x37, 0x07, 0x99,
        0x7d, 0xa1,
    ];
    let mut p2b = OracleCircuit::compile_file("point2bits_test.circom");
    let p2b_in = HashMap::from([("in_0".to_string(), p5_x), ("in_1".to_string(), p5_y)]);
    let p2b_out = p2b.evaluate(&p2b_in).expect("Point2Bits_Strict failed");
    for (byte_idx, &b) in packed_p5.iter().enumerate() {
        for bit_idx in 0..8 {
            let exp_bit = u64::from((b >> bit_idx) & 1);
            p2b.assert_wire_eq(
                &p2b_out,
                &format!("out_{}", byte_idx * 8 + bit_idx),
                fe_u64(exp_bit),
            );
        }
    }
    p2b.assert_rejects_forged_wire(&p2b_out, "out_0", fe_u64(u64::from((packed_p5[0] & 1) ^ 1)));
    p2b.assert_rejects_forged_wire(&p2b_out, "out_254", fe_u64(1));

    let mut b2p = OracleCircuit::compile_file("bits2point_test.circom");
    let mut b2p_in = HashMap::new();
    insert_le_bytes_as_bits(&mut b2p_in, "in", &packed_p5);
    let b2p_out = b2p.evaluate(&b2p_in).expect("Bits2Point_Strict failed");
    b2p.assert_wire_eq(&b2p_out, "out_0", p5_x);
    b2p.assert_wire_eq(&b2p_out, "out_1", p5_y);
    b2p.assert_rejects_forged_wire(&b2p_out, "out_0", p5_x.add(&fe_u64(1)));

    // Bits2Point_Strict negative attack vectors:
    // (a) reserved bit in_254 == 1 (must be 0)
    let mut b2p_bad_254 = b2p_in.clone();
    b2p_bad_254.insert("in_254".to_string(), fe_u64(1));
    b2p.assert_r1cs_rejects(&b2p_bad_254, "in_254 = 1");

    // (b) sign bit in_255 selects between (+x, y) and (-x, y):
    //     - flipping in_255 on packed_p5 yields the negated point (-p5_x, p5_y),
    //     - forging out_0 = -p5_x under the original in_255 is rejected by signCalc.out === in[255],
    //     - identity point (0, 1) with in_255 = 1 is rejected because sign(0) == 0 != 1.
    let mut b2p_neg_sign = b2p_in;
    let flipped_sign = u64::from(((packed_p5[31] >> 7) & 1) ^ 1);
    b2p_neg_sign.insert("in_255".to_string(), fe_u64(flipped_sign));
    let b2p_neg_out = b2p
        .evaluate(&b2p_neg_sign)
        .expect("Bits2Point_Strict(-p5) failed");
    b2p.assert_wire_eq(&b2p_neg_out, "out_0", p5_x.neg());
    b2p.assert_wire_eq(&b2p_neg_out, "out_1", p5_y);
    b2p.assert_rejects_forged_wire(&b2p_out, "out_0", p5_x.neg());

    let mut b2p_id_bad_sign: HashMap<String, FieldElement<Bn254Fr>> =
        (0..256).map(|i| (format!("in_{i}"), fe_u64(0))).collect();
    b2p_id_bad_sign.insert("in_0".to_string(), fe_u64(1)); // y = 1 -> x = 0
    b2p_id_bad_sign.insert("in_255".to_string(), fe_u64(1)); // invalid sign bit for x = 0
    b2p.assert_r1cs_rejects(&b2p_id_bad_sign, "identity (0, 1) with sign bit in_255 = 1");

    // (c) aliased y = p (triggers AliasCheck(in[0..253]) even though p ≡ 0 mod p has a valid sqrt)
    let mut b2p_alias_y = HashMap::new();
    insert_decimal_bits_le(&mut b2p_alias_y, "in", BN254_P_DEC, 254);
    b2p_alias_y.insert("in_254".to_string(), fe_u64(0));
    b2p_alias_y.insert("in_255".to_string(), fe_u64(0));
    b2p.assert_r1cs_rejects(&b2p_alias_y, "aliased y = p");
}

// ============================================================================
// 3. Field Boundary Gadgets: AliasCheck, Bits2Num_strict, Num2Bits_strict,
//    CompConstant((p-1)/2), Sign
// ============================================================================

#[test]
fn oracle_bn254_field_boundary_gadgets() {
    // AliasCheck: p - 1 accepted; p and 2^254 - 1 rejected.
    let mut alias = OracleCircuit::compile_file("aliascheck_test.circom");
    let mut in_pm1 = HashMap::new();
    insert_decimal_bits_le(&mut in_pm1, "in", BN254_P_MINUS_1_DEC, 254);
    assert!(alias.evaluate(&in_pm1).is_ok(), "AliasCheck(p-1) must pass");

    let mut in_p = HashMap::new();
    insert_decimal_bits_le(&mut in_p, "in", BN254_P_DEC, 254);
    alias.assert_r1cs_rejects(&in_p, "AliasCheck(p)");

    let in_all_ones: HashMap<String, FieldElement<Bn254Fr>> =
        (0..254).map(|i| (format!("in_{i}"), fe_u64(1))).collect();
    alias.assert_r1cs_rejects(&in_all_ones, "AliasCheck(2^254 - 1)");

    // Num2Bits_strict(p - 1) & Bits2Num_strict(p - 1 ok, p rejected).
    let mut n2bs = OracleCircuit::compile_inline(
        "Num2Bits_strict",
        "pragma circom 2.0.0;\ninclude \"circuits/bitify.circom\";\ncomponent main = Num2Bits_strict();\n",
    );
    let n2bs_out = n2bs
        .evaluate(&HashMap::from([(
            "in".to_string(),
            fe(BN254_P_MINUS_1_DEC),
        )]))
        .expect("Num2Bits_strict(p-1) failed");
    let pm1_big = num_bigint::BigUint::parse_bytes(BN254_P_MINUS_1_DEC.as_bytes(), 10).unwrap();
    for i in 0..254 {
        n2bs.assert_wire_eq(
            &n2bs_out,
            &format!("out_{i}"),
            fe_u64(u64::from(pm1_big.bit(i as u64))),
        );
    }

    let mut b2ns = OracleCircuit::compile_inline(
        "Bits2Num_strict",
        "pragma circom 2.0.0;\ninclude \"circuits/bitify.circom\";\ncomponent main = Bits2Num_strict();\n",
    );
    let b2ns_out = b2ns.evaluate(&in_pm1).expect("Bits2Num_strict(p-1) failed");
    b2ns.assert_wire_eq(&b2ns_out, "out", fe(BN254_P_MINUS_1_DEC));
    b2ns.assert_r1cs_rejects(&in_p, "Bits2Num_strict(p)");

    // CompConstant((p-1)/2): out == 1 iff in > (p-1)/2.
    let mut cc = OracleCircuit::compile_file("compconstant_test.circom");
    for &(label, val_dec, exp) in &[
        ("0", "0", 0u64),
        ("(p-1)/2 - 1", BN254_HALF_MINUS_1_DEC, 0),
        ("(p-1)/2", BN254_HALF_DEC, 0),
        ("(p+1)/2", BN254_HALF_PLUS_1_DEC, 1),
        ("p - 1", BN254_P_MINUS_1_DEC, 1),
    ] {
        let out = cc
            .evaluate(&HashMap::from([("in".to_string(), fe(val_dec))]))
            .unwrap_or_else(|e| panic!("CompConstant({label}) failed: {e}"));
        cc.assert_wire_eq(&out, "out", fe_u64(exp));
        cc.assert_rejects_forged_wire(&out, "out", fe_u64(exp ^ 1));
    }

    // Sign: 0 for [0, (p-1)/2], 1 for [(p+1)/2, p-1].
    let mut sign = OracleCircuit::compile_file("sign_test.circom");
    for &(label, val_dec, exp) in &[
        ("0", "0", 0u64),
        ("(p-1)/2", BN254_HALF_DEC, 0),
        ("(p+1)/2", BN254_HALF_PLUS_1_DEC, 1),
        ("p - 1", BN254_P_MINUS_1_DEC, 1),
    ] {
        let mut bits = HashMap::new();
        insert_decimal_bits_le(&mut bits, "in", val_dec, 254);
        let out = sign
            .evaluate(&bits)
            .unwrap_or_else(|e| panic!("Sign({label}) failed: {e}"));
        sign.assert_wire_eq(&out, "sign", fe_u64(exp));
        sign.assert_rejects_forged_wire(&out, "sign", fe_u64(exp ^ 1));
    }
}

// ============================================================================
// 4. EdDSA Verifiers (Poseidon, MiMC, MiMCSponge, Pedersen) — valid, forged,
//    and S + l malleability rejections!
// ============================================================================

/// Reference: `circomlibjs@0.1.7` `buildEddsa()` with
/// `prvKey = 0001020304050607080900010203040506070809000102030405060708090001`.
/// Verifies valid signature (`enabled=1`), forged `M`, forged `R8x`, and
/// subgroup-malleated `S + l` (must be rejected by `CompConstant(l - 1)`!).
#[test]
fn oracle_eddsa_field_verifiers_valid_forged_and_malleated() {
    let ax = fe("13277427435165878497778222415993513565335242147425444199013288855685581939618");
    let ay = fe("13622229784656158136036771217484571176836296686641868549125388198837476602820");

    let cases: &[(&str, &str, &str, &str, &str, &str)] = &[
        (
            "eddsaposeidon_test.circom",
            "11599529588639348739633523380529942491468083080528736771120245379051561583997",
            "9944172033799211412749425648933918232521864970785490721859307993816482462043",
            "975197083045656596595279756835671103459848134834030847202846737514572638577",
            "3711227442025565999376080474992830489536662106992598106403062398463020011618",
            "123456789",
        ),
        (
            "eddsamimc_test.circom",
            "5436602944327737803181746281935442892156384474193839589827746670133862926749",
            "21627161642860434339877051057189991492666696685527402777070862945546683735706",
            "414663105691757664953022882142303887078252625502161225267683342631580070047",
            "3150693464671667067733823600299463273155066597660728484467899003580027443088",
            "987654321",
        ),
        (
            "eddsamimcsponge_test.circom",
            "5436602944327737803181746281935442892156384474193839589827746670133862926749",
            "21627161642860434339877051057189991492666696685527402777070862945546683735706",
            "1776854151332565051272346325745773775479213996523011068612369636927474859140",
            "4512884510312474454053147043902933161556027968681578327812585297875922232181",
            "987654321",
        ),
    ];

    for &(fixture, r8x, r8y, s, s_plus_l, msg) in cases {
        let mut circ = OracleCircuit::compile_file(fixture);
        let base = HashMap::from([
            ("enabled".to_string(), fe_u64(1)),
            ("Ax".to_string(), ax),
            ("Ay".to_string(), ay),
            ("R8x".to_string(), fe(r8x)),
            ("R8y".to_string(), fe(r8y)),
            ("S".to_string(), fe(s)),
            ("M".to_string(), fe(msg)),
        ]);

        assert!(
            circ.evaluate(&base).is_ok(),
            "{fixture}: valid circomlibjs signature must verify"
        );

        let mut forged_msg = base.clone();
        forged_msg.insert("M".to_string(), fe(msg).add(&fe_u64(1)));
        circ.assert_r1cs_rejects(&forged_msg, &format!("{fixture}: forged message"));

        let mut forged_r8 = base.clone();
        forged_r8.insert("R8x".to_string(), fe(r8x).add(&fe_u64(1)));
        circ.assert_r1cs_rejects(&forged_r8, &format!("{fixture}: forged R8x"));

        let mut forged_ax = base.clone();
        forged_ax.insert("Ax".to_string(), ax.add(&fe_u64(1)));
        circ.assert_r1cs_rejects(&forged_ax, &format!("{fixture}: forged public key Ax"));

        let mut malleated_s = base;
        malleated_s.insert("S".to_string(), fe(s_plus_l));
        circ.assert_r1cs_rejects(
            &malleated_s,
            &format!("{fixture}: malleated S + l (>= subOrder)"),
        );
    }
}

/// Reference: `circomlibjs@0.1.7` `eddsa.signPedersen(prvKey, Buffer.from([0xA5]))`.
#[test]
fn oracle_eddsa_pedersen_valid_forged_and_malleated() {
    let mut circ = OracleCircuit::compile_inline(
        "EdDSAVerifier(8)",
        "pragma circom 2.0.0;\ninclude \"circuits/eddsa.circom\";\ncomponent main = EdDSAVerifier(8);\n",
    );

    let a_bytes: [u8; 32] = [
        0xc4, 0x33, 0xf7, 0xa6, 0x96, 0xb7, 0xaa, 0x3a, 0x52, 0x24, 0xef, 0xb3, 0x99, 0x3b, 0xaf,
        0x0c, 0xcd, 0x9e, 0x92, 0xee, 0xce, 0xe0, 0xc2, 0x9a, 0x3f, 0x6c, 0x82, 0x08, 0xa9, 0xe8,
        0x1d, 0x9e,
    ];
    let r8_bytes: [u8; 32] = [
        0x8c, 0x0e, 0x08, 0xfe, 0xbf, 0xc4, 0xf6, 0xe9, 0xa6, 0xc6, 0x02, 0xe0, 0x8e, 0xc5, 0x54,
        0x69, 0xb1, 0x39, 0x73, 0x6d, 0xb4, 0x1d, 0xc2, 0x6c, 0x50, 0xad, 0xfa, 0xa6, 0x8f, 0x20,
        0xcc, 0x97,
    ];
    let s_bytes: [u8; 32] = [
        0xfb, 0x37, 0x80, 0x7e, 0xd4, 0x6f, 0x2d, 0xc0, 0x2c, 0xde, 0x68, 0x33, 0x14, 0xa8, 0x40,
        0xbf, 0x09, 0xb5, 0x5c, 0x2d, 0x1b, 0xf0, 0x47, 0xb7, 0xd1, 0x64, 0x61, 0x47, 0xdf, 0xc6,
        0xb5, 0x00,
    ];
    let s_plus_l_bytes: [u8; 32] = [
        0xec, 0x5e, 0xa1, 0xb7, 0xb0, 0x07, 0xa0, 0x27, 0x37, 0xcc, 0x89, 0x6c, 0xcc, 0x95, 0x7f,
        0x6a, 0x15, 0xe0, 0x8c, 0xfd, 0xd1, 0xf8, 0x51, 0xee, 0xd6, 0x98, 0x87, 0xa3, 0xad, 0x50,
        0xc2, 0x06,
    ];

    let mut base = HashMap::new();
    insert_le_bytes_as_bits(&mut base, "msg", &[0xA5]);
    insert_le_bytes_as_bits(&mut base, "A", &a_bytes);
    insert_le_bytes_as_bits(&mut base, "R8", &r8_bytes);
    insert_le_bytes_as_bits(&mut base, "S", &s_bytes);

    assert!(
        circ.evaluate(&base).is_ok(),
        "EdDSAVerifier(8): valid Pedersen signature must verify"
    );

    let mut forged_msg = base.clone();
    forged_msg.insert("msg_0".to_string(), fe_u64(0));
    circ.assert_r1cs_rejects(&forged_msg, "forged message bit");

    let mut forged_r8 = base.clone();
    forged_r8.insert(
        "R8_255".to_string(),
        fe_u64(u64::from(((r8_bytes[31] >> 7) & 1) ^ 1)),
    );
    circ.assert_r1cs_rejects(&forged_r8, "forged R8 sign bit");

    let mut forged_a = base.clone();
    forged_a.insert(
        "A_255".to_string(),
        fe_u64(u64::from(((a_bytes[31] >> 7) & 1) ^ 1)),
    );
    circ.assert_r1cs_rejects(&forged_a, "forged public key A sign bit");

    let mut bad_s254 = base.clone();
    bad_s254.insert("S_254".to_string(), fe_u64(1));
    circ.assert_r1cs_rejects(&bad_s254, "S_254 = 1 high bit set");

    let mut malleated = base;
    insert_le_bytes_as_bits(&mut malleated, "S", &s_plus_l_bytes);
    circ.assert_r1cs_rejects(&malleated, "malleated S + l");
}

// ============================================================================
// 5. Sparse Merkle Tree: SMTVerifier(10) & SMTProcessor(10)
// ============================================================================

/// Reference: `circomlibjs@0.1.7` `newMemEmptyTrie()` after inserting `(7, 77)`,
/// `(8, 88)`, `(32, 3232)`, then verifying inclusion/non-inclusion, inserting
/// `(9, 99)`, updating `(8, 8888)`, and deleting `32`.
#[test]
fn oracle_smt_verifier_and_processor_match_circomlibjs() {
    let root_initial =
        "16797818670491194348249868563697804441293516695295768428725464454437473025192";
    let root_after_ins =
        "3055286564970409596195872932683454212583368092579909142602832156806185352686";
    let root_after_upd =
        "2741207109736900787983822279900811797127766723115200987514717519956925784486";
    let root_after_del =
        "4738412508531117637026705379092138196247933477023139294855428187441938596294";

    let mut verifier = OracleCircuit::compile_file("smtverifier_test.circom");

    // Inclusion of (8, 88)
    let mut inc = HashMap::from([
        ("enabled".to_string(), fe_u64(1)),
        ("root".to_string(), fe(root_initial)),
        ("oldKey".to_string(), fe_u64(0)),
        ("oldValue".to_string(), fe_u64(0)),
        ("isOld0".to_string(), fe_u64(0)),
        ("key".to_string(), fe_u64(8)),
        ("value".to_string(), fe_u64(88)),
        ("fnc".to_string(), fe_u64(0)),
    ]);
    for i in 0..10 {
        inc.insert(format!("siblings_{i}"), fe_u64(0));
    }
    inc.insert(
        "siblings_0".to_string(),
        fe("7623680454338960526645764969964785413027269598530557012829785131842723566171"),
    );
    inc.insert(
        "siblings_3".to_string(),
        fe("13191375861488098868464420135513191848618403718287355402776643336503305836023"),
    );
    assert!(
        verifier.evaluate(&inc).is_ok(),
        "SMTVerifier(10): valid inclusion proof must verify"
    );

    let mut forged_val = inc;
    forged_val.insert("value".to_string(), fe_u64(89));
    verifier.assert_r1cs_rejects(&forged_val, "forged leaf value");

    // Non-inclusion of key 9 (colliding leaf (7, 77))
    let mut non_inc = HashMap::from([
        ("enabled".to_string(), fe_u64(1)),
        ("root".to_string(), fe(root_initial)),
        ("oldKey".to_string(), fe_u64(7)),
        ("oldValue".to_string(), fe_u64(77)),
        ("isOld0".to_string(), fe_u64(0)),
        ("key".to_string(), fe_u64(9)),
        ("value".to_string(), fe_u64(0)),
        ("fnc".to_string(), fe_u64(1)),
    ]);
    for i in 0..10 {
        non_inc.insert(format!("siblings_{i}"), fe_u64(0));
    }
    non_inc.insert(
        "siblings_0".to_string(),
        fe("3175708756784007584835495801424747224482504115070783937148492422993448606467"),
    );
    assert!(
        verifier.evaluate(&non_inc).is_ok(),
        "SMTVerifier(10): valid non-inclusion proof must verify"
    );

    // Forged non-inclusion: claim existing key 8 is absent
    let mut forged_non_inc = non_inc.clone();
    forged_non_inc.insert("key".to_string(), fe_u64(8));
    verifier.assert_r1cs_rejects(&forged_non_inc, "forged non-inclusion for present key 8");

    // Forged non-inclusion with key == oldKey == 7 (exercises keysOk inequality check)
    let mut forged_eq_old = non_inc;
    forged_eq_old.insert("key".to_string(), fe_u64(7));
    verifier.assert_r1cs_rejects(&forged_eq_old, "non-inclusion with key == oldKey == 7");

    // SMTProcessor(10): insert (9, 99), update (8, 88 -> 8888), delete 32.
    let mut proc = OracleCircuit::compile_file("smtprocessor_test.circom");

    let mut ins = HashMap::from([
        ("oldRoot".to_string(), fe(root_initial)),
        ("oldKey".to_string(), fe_u64(7)),
        ("oldValue".to_string(), fe_u64(77)),
        ("isOld0".to_string(), fe_u64(0)),
        ("newKey".to_string(), fe_u64(9)),
        ("newValue".to_string(), fe_u64(99)),
        ("fnc_0".to_string(), fe_u64(1)),
        ("fnc_1".to_string(), fe_u64(0)),
    ]);
    for i in 0..10 {
        ins.insert(format!("siblings_{i}"), fe_u64(0));
    }
    ins.insert(
        "siblings_0".to_string(),
        fe("3175708756784007584835495801424747224482504115070783937148492422993448606467"),
    );
    let ins_out = proc.evaluate(&ins).expect("SMTProcessor insert failed");
    proc.assert_wire_eq(&ins_out, "newRoot", fe(root_after_ins));
    proc.assert_rejects_forged_wire(&ins_out, "newRoot", fe(root_after_ins).add(&fe_u64(1)));

    let mut upd = HashMap::from([
        ("oldRoot".to_string(), fe(root_after_ins)),
        ("oldKey".to_string(), fe_u64(8)),
        ("oldValue".to_string(), fe_u64(88)),
        ("isOld0".to_string(), fe_u64(0)),
        ("newKey".to_string(), fe_u64(8)),
        ("newValue".to_string(), fe_u64(8888)),
        ("fnc_0".to_string(), fe_u64(0)),
        ("fnc_1".to_string(), fe_u64(1)),
    ]);
    for i in 0..10 {
        upd.insert(format!("siblings_{i}"), fe_u64(0));
    }
    upd.insert(
        "siblings_0".to_string(),
        fe("19376287235383415368515078969799301519179531098717983927689107377648066307356"),
    );
    upd.insert(
        "siblings_3".to_string(),
        fe("13191375861488098868464420135513191848618403718287355402776643336503305836023"),
    );
    let upd_out = proc.evaluate(&upd).expect("SMTProcessor update failed");
    proc.assert_wire_eq(&upd_out, "newRoot", fe(root_after_upd));

    // SMTProcessor delete (fnc = [1, 1]): runs insert in reverse (topSwitcher),
    // so newKey/newValue carry the deleted leaf (32, 3232) and oldKey/oldValue
    // carry the remaining sibling leaf (8, 8888).
    let mut del = HashMap::from([
        ("oldRoot".to_string(), fe(root_after_upd)),
        ("oldKey".to_string(), fe_u64(8)),
        ("oldValue".to_string(), fe_u64(8888)),
        ("isOld0".to_string(), fe_u64(0)),
        ("newKey".to_string(), fe_u64(32)),
        ("newValue".to_string(), fe_u64(3232)),
        ("fnc_0".to_string(), fe_u64(1)),
        ("fnc_1".to_string(), fe_u64(1)),
    ]);
    for i in 0..10 {
        del.insert(format!("siblings_{i}"), fe_u64(0));
    }
    del.insert(
        "siblings_0".to_string(),
        fe("19376287235383415368515078969799301519179531098717983927689107377648066307356"),
    );
    let del_out = proc.evaluate(&del).expect("SMTProcessor delete failed");
    proc.assert_wire_eq(&del_out, "newRoot", fe(root_after_del));

    let mut forged_old_root = del;
    forged_old_root.insert("oldRoot".to_string(), fe(root_after_upd).add(&fe_u64(1)));
    proc.assert_r1cs_rejects(&forged_old_root, "forged oldRoot");
}

// ============================================================================
// 6. SHA-256 (FIPS 180-4): Sha256(8) ("a") & Sha256(64) ("abcdefgh")
// ============================================================================

/// Reference: FIPS 180-4 / Python `hashlib.sha256`:
/// - `SHA256("a")        = ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb`
/// - `SHA256("abcdefgh") = 9c56cc51b374c3ba189210d5b6d4bf57790d351c96c47c02190ecf1e430635ab`
/// - `SHA256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")` (448 bits, 2 blocks)
///   `= 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1`
#[test]
fn oracle_sha256_matches_fips180_4() {
    let file_cases: &[(&str, &[u8], [u8; 32])] = &[
        (
            "sha256_8_test.circom",
            b"a",
            [
                0xca, 0x97, 0x81, 0x12, 0xca, 0x1b, 0xbd, 0xca, 0xfa, 0xc2, 0x31, 0xb3, 0x9a, 0x23,
                0xdc, 0x4d, 0xa7, 0x86, 0xef, 0xf8, 0x14, 0x7c, 0x4e, 0x72, 0xb9, 0x80, 0x77, 0x85,
                0xaf, 0xee, 0x48, 0xbb,
            ],
        ),
        (
            "sha256_test.circom",
            b"abcdefgh",
            [
                0x9c, 0x56, 0xcc, 0x51, 0xb3, 0x74, 0xc3, 0xba, 0x18, 0x92, 0x10, 0xd5, 0xb6, 0xd4,
                0xbf, 0x57, 0x79, 0x0d, 0x35, 0x1c, 0x96, 0xc4, 0x7c, 0x02, 0x19, 0x0e, 0xcf, 0x1e,
                0x43, 0x06, 0x35, 0xab,
            ],
        ),
    ];

    for &(fixture, msg, expected_digest) in file_cases {
        let mut circ = OracleCircuit::compile_file(fixture);
        let mut inputs = HashMap::new();
        insert_be_bytes_as_bits(&mut inputs, "in", msg);
        let out = circ
            .evaluate(&inputs)
            .unwrap_or_else(|e| panic!("{fixture} failed: {e}"));
        for (byte_idx, &b) in expected_digest.iter().enumerate() {
            for bit_idx in 0..8 {
                let bit = u64::from((b >> (7 - bit_idx)) & 1);
                circ.assert_wire_eq(
                    &out,
                    &format!("out_{}", byte_idx * 8 + bit_idx),
                    fe_u64(bit),
                );
            }
        }
        let flipped_bit0 = fe_u64(u64::from(((expected_digest[0] >> 7) & 1) ^ 1));
        circ.assert_rejects_forged_wire(&out, "out_0", flipped_bit0);
    }

    // Multi-block NIST FIPS 180-4 vector: 56 bytes (448 bits) spans 2 compression blocks.
    let mut sha448 = OracleCircuit::compile_inline(
        "Sha256(448)",
        "pragma circom 2.0.0;\ninclude \"circuits/sha256/sha256.circom\";\ncomponent main = Sha256(448);\n",
    );
    let mut in448 = HashMap::new();
    insert_be_bytes_as_bits(
        &mut in448,
        "in",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    );
    let exp448: [u8; 32] = [
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60,
        0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb,
        0x06, 0xc1,
    ];
    let out448 = sha448.evaluate(&in448).expect("Sha256(448) failed");
    for (byte_idx, &b) in exp448.iter().enumerate() {
        for bit_idx in 0..8 {
            let bit = u64::from((b >> (7 - bit_idx)) & 1);
            sha448.assert_wire_eq(
                &out448,
                &format!("out_{}", byte_idx * 8 + bit_idx),
                fe_u64(bit),
            );
        }
    }
    sha448.assert_rejects_forged_wire(
        &out448,
        "out_0",
        fe_u64(u64::from(((exp448[0] >> 7) & 1) ^ 1)),
    );
}

// ============================================================================
// 7. End-to-End Applications: Tornado Cash Withdraw(20) & Semaphore v4 (32)
// ============================================================================

/// Reference: `circomlibjs@0.1.7` Pedersen commitment + MiMCSponge depth-20 Merkle path.
#[test]
fn oracle_tornado_cash_withdraw20_valid_and_forged() {
    let mut circ = OracleCircuit::compile_file("tornado_test.circom");
    let mut base = HashMap::from([
        (
            "root".to_string(),
            fe("12971270862801556998331413903573007843285427350047343799203044531421262931281"),
        ),
        (
            "nullifierHash".to_string(),
            fe("4273880790450398080540395718601023820309924039463114986663749913950455505960"),
        ),
        ("recipient".to_string(), fe_u64(42)),
        ("relayer".to_string(), fe_u64(7)),
        ("fee".to_string(), fe_u64(100)),
        ("refund".to_string(), fe_u64(0)),
        ("nullifier".to_string(), fe("123456789012345678901")),
        ("secret".to_string(), fe("987654321098765432109")),
    ]);
    for i in 0..20 {
        base.insert(format!("pathElements_{i}"), fe_u64(100 + i as u64));
        base.insert(format!("pathIndices_{i}"), fe_u64((i % 2) as u64));
    }

    assert!(
        circ.evaluate(&base).is_ok(),
        "Tornado Withdraw(20): valid witness must verify"
    );

    let mut forged_nullifier = base.clone();
    forged_nullifier.insert("nullifierHash".to_string(), fe_u64(123));
    circ.assert_r1cs_rejects(&forged_nullifier, "forged nullifierHash");

    let mut forged_root = base.clone();
    forged_root.insert("root".to_string(), fe_u64(999));
    circ.assert_r1cs_rejects(&forged_root, "forged Merkle root");

    let mut non_bool_path = base;
    non_bool_path.insert("pathIndices_0".to_string(), fe_u64(2));
    circ.assert_r1cs_rejects(&non_bool_path, "non-boolean pathIndices_0 = 2");
}

/// Reference: `circomlibjs@0.1.7` BabyJubjub `Base8 * secret`, Poseidon(2) leaf
/// & depth-4 Merkle inclusion inside `MAX_DEPTH = 32`, Poseidon(2) nullifier.
#[test]
fn oracle_semaphore_v4_32_matches_circomlibjs() {
    let mut circ = OracleCircuit::compile_file("semaphore_test.circom");
    let mut inputs = HashMap::from([
        ("secret".to_string(), fe_u64(123456789)),
        ("merkleProofLength".to_string(), fe_u64(4)),
        ("merkleProofIndex".to_string(), fe_u64(5)),
        ("message".to_string(), fe_u64(999)),
        ("scope".to_string(), fe_u64(777)),
    ]);
    for i in 0..32 {
        let sib = if i < 4 { 1000 + i as u64 } else { 0 };
        inputs.insert(format!("merkleProofSiblings_{i}"), fe_u64(sib));
    }

    let out = circ.evaluate(&inputs).expect("Semaphore(32) failed");
    let exp_root =
        fe("12881494363374767106046157741248603970142345794483461499489990437288093035391");
    let exp_nullifier =
        fe("13517569208081219897495902410521933570348059649938569131739801280877051673212");
    circ.assert_wire_eq(&out, "merkleRoot", exp_root);
    circ.assert_wire_eq(&out, "nullifier", exp_nullifier);
    circ.assert_rejects_forged_wire(&out, "merkleRoot", exp_root.add(&fe_u64(1)));
    circ.assert_rejects_forged_wire(&out, "nullifier", exp_nullifier.add(&fe_u64(1)));

    // Subgroup-order bound: Semaphore requires `secret < l` via `LessThan(251)`.
    let mut secret_ge_l = inputs;
    secret_ge_l.insert(
        "secret".to_string(),
        fe("2736030358979909402780800718157159386076813972158567259200215660948447373041"),
    );
    circ.assert_r1cs_rejects(&secret_ge_l, "secret == BabyJubjub subgroup order l");
}

// ============================================================================
// 8. secp256k1 ECDSA (`ECDSAVerifyNoPubkeyCheck(64, 4)` — 1.5M constraints)
// ============================================================================

/// Reference: independent pure-Python secp256k1 signing with
/// `priv = 0x123456789ABCDEF0...`, `k = 0x0FEDCBA987654321...`,
/// `msghash = 0xCAFEBABEDEADBEEF0123456789ABCDEF...`.
///
/// Marked `#[ignore]` because unoptimized debug builds take ~2 min on 1.5M
/// constraints; run in release with:
/// `cargo test -p circom --release --test circomlib_crypto_oracle -- --ignored`
#[test]
#[ignore = "1.5M-constraint ECDSA circuit; run in --release --ignored"]
fn oracle_ecdsa_secp256k1_valid_and_forged() {
    let mut circ = OracleCircuit::compile_file("ecdsa_verify_test.circom");
    let r = [
        "10999149235467025250",
        "13997698620342475808",
        "11954210322263825589",
        "18238309554646019789",
    ];
    let s = [
        "9205804587579501417",
        "12939721039837176511",
        "7649424796187165215",
        "12632881170922303290",
    ];
    let msghash = [
        "81985529216486895",
        "81985529216486895",
        "81985529216486895",
        "14627333968688430831",
    ];
    let pub_x = [
        "16154774863874786920",
        "4375356606320729412",
        "2879081609714343437",
        "1814245288159466751",
    ];
    let pub_y = [
        "11237530257991872181",
        "2031601318900933460",
        "7415097221346403038",
        "4030952864775161052",
    ];

    let mut base = HashMap::new();
    for i in 0..4 {
        base.insert(format!("r_{i}"), fe(r[i]));
        base.insert(format!("s_{i}"), fe(s[i]));
        base.insert(format!("msghash_{i}"), fe(msghash[i]));
        base.insert(format!("pubkey_{i}"), fe(pub_x[i]));
        base.insert(format!("pubkey_{}", 4 + i), fe(pub_y[i]));
    }

    let valid = circ.evaluate(&base).expect("ECDSA valid signature failed");
    circ.assert_wire_eq(&valid, "result", fe_u64(1));
    circ.assert_rejects_forged_wire(&valid, "result", fe_u64(0));

    let mut forged_msg = base.clone();
    forged_msg.insert("msghash_0".to_string(), fe("81985529216486894"));
    let forged_msg_out = circ
        .evaluate(&forged_msg)
        .expect("ECDSA forged msghash should compute result=0");
    circ.assert_wire_eq(&forged_msg_out, "result", fe_u64(0));

    let mut forged_r = base.clone();
    forged_r.insert("r_0".to_string(), fe("10999149235467025251"));
    let forged_r_out = circ
        .evaluate(&forged_r)
        .expect("ECDSA forged r should compute result=0");
    circ.assert_wire_eq(&forged_r_out, "result", fe_u64(0));

    let mut forged_s = base;
    forged_s.insert("s_0".to_string(), fe("9205804587579501416"));
    let forged_s_out = circ
        .evaluate(&forged_s)
        .expect("ECDSA forged s should compute result=0");
    circ.assert_wire_eq(&forged_s_out, "result", fe_u64(0));
}
