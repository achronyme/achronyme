//! End-to-end CLI regression tests for Pass-2 Part B P0 soundness fixes:
//! - C-B1: Named `circuit` calls dispatch to their own ProveIR handle (not the
//!   first bytes constant in the pool), including across multiple circuits,
//!   prior `prove {}` blocks, calls inside `fn`, and multiple `import circuit`s.
//! - H-B1: Outer host scalar `arr_0` is never hijacked by an unused outer array
//!   `arr`, and colliding `arr` + `arr_0` in the same `prove {}` block fails
//!   closed deterministically at compile time.
//! - H-B2: BLS12-381 and Goldilocks `poseidon(1, 2)` match reference Grain LFSR
//!   round constants + Cauchy MDS (and reject the old buggy digests).
//! - M-B1: Plonkish `--backend plonkish --prove` handles `range_check(x, n)`
//!   for `n > 16` via bit-decomposition fallback in Halo2.
//! - M-B2: Pure block-local `fn` inside `circuit {}` / `prove {}` succeeds under
//!   `ach run`, while impure block-local `fn` is still rejected with `E022`.

use std::process::{Command, Output};

fn ach_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ach")
}

fn run_ach(args: &[&str]) -> Output {
    Command::new(ach_bin())
        .env("AKRON_JIT_CACHE", "0")
        .args(args)
        .output()
        .expect("failed to execute ach")
}

fn run_script(dir: &std::path::Path, name: &str, src: &str, extra_args: &[&str]) -> Output {
    let path = dir.join(name);
    std::fs::write(&path, src).unwrap();
    let mut args = vec!["--no-config", "--insecure-dev-setup", "run"];
    args.push(path.to_str().unwrap());
    args.extend_from_slice(extra_args);
    run_ach(&args)
}

// ── C-B1: named circuit calls prove the called circuit ──────────────

#[test]
fn cb1_second_circuit_proves_second_not_first() {
    let dir = tempfile::tempdir().unwrap();

    // False call to `second` (which satisfies `first`) must be rejected.
    let bad = run_script(
        dir.path(),
        "second_false.ach",
        "circuit first(x: Public) { assert_eq(x, 1) }\n\
         circuit second(x: Public) { assert_eq(x, 2) }\n\
         let p = second(x: 1)\n\
         print(\"UNEXPECTED\")\n",
        &[],
    );
    assert!(
        !bad.status.success(),
        "second(x: 1) must fail when second requires x == 2; stdout={} stderr={}",
        String::from_utf8_lossy(&bad.stdout),
        String::from_utf8_lossy(&bad.stderr),
    );

    // Honest call to both circuits must prove and verify.
    let ok = run_script(
        dir.path(),
        "both_honest.ach",
        "circuit first(x: Public) { assert_eq(x, 1) }\n\
         circuit second(x: Public) { assert_eq(x, 2) }\n\
         let p1 = first(x: 1)\n\
         let p2 = second(x: 2)\n\
         print(\"BOTH_OK\")\n",
        &[],
    );
    assert!(
        ok.status.success(),
        "honest calls must succeed; stderr={}",
        String::from_utf8_lossy(&ok.stderr),
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("BOTH_OK"));
}

#[test]
fn cb1_circuit_after_prove_block_and_called_from_fn() {
    let dir = tempfile::tempdir().unwrap();

    let ok = run_script(
        dir.path(),
        "after_prove_and_in_fn.ach",
        "let y = 10\n\
         let p0 = prove(y: Public) { assert_eq(y, 10) }\n\
         circuit check_three(x: Public) { assert_eq(x, 3) }\n\
         fn invoke(v) { check_three(x: v) }\n\
         let p1 = invoke(3)\n\
         print(\"INVOKE_OK\")\n",
        &[],
    );
    assert!(
        ok.status.success(),
        "circuit after prove block called inside fn must succeed; stderr={}",
        String::from_utf8_lossy(&ok.stderr),
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("INVOKE_OK"));

    let bad = run_script(
        dir.path(),
        "after_prove_and_in_fn_bad.ach",
        "let y = 10\n\
         let p0 = prove(y: Public) { assert_eq(y, 10) }\n\
         circuit check_three(x: Public) { assert_eq(x, 3) }\n\
         fn invoke(v) { check_three(x: v) }\n\
         let p1 = invoke(10)\n",
        &[],
    );
    assert!(
        !bad.status.success(),
        "invoke(10) must fail when check_three requires x == 3",
    );
}

#[test]
fn cb1_two_imported_circuits_dispatch_independently() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("c1.ach"),
        "circuit c1(x: Public) { assert_eq(x, 11) }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("c2.ach"),
        "circuit c2(x: Public) { assert_eq(x, 22) }\n",
    )
    .unwrap();

    let bad = run_script(
        dir.path(),
        "main_bad.ach",
        "import circuit \"./c1.ach\" as C1\n\
         import circuit \"./c2.ach\" as C2\n\
         let p = C2(x: 11)\n",
        &[],
    );
    assert!(
        !bad.status.success(),
        "C2(x: 11) must fail when C2 requires x == 22",
    );

    let ok = run_script(
        dir.path(),
        "main_ok.ach",
        "import circuit \"./c1.ach\" as C1\n\
         import circuit \"./c2.ach\" as C2\n\
         let p1 = C1(x: 11)\n\
         let p2 = C2(x: 22)\n\
         print(\"IMPORTS_OK\")\n",
        &[],
    );
    assert!(
        ok.status.success(),
        "honest calls to both imported circuits must succeed; stderr={}",
        String::from_utf8_lossy(&ok.stderr),
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("IMPORTS_OK"));
}

#[test]
fn cb1_cross_module_same_circuit_name_does_not_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("mod_c.ach"),
        "circuit c(x: Public) { assert_eq(x, 1) }\n\
         export fn run_mod(v) { c(x: v) }\n",
    )
    .unwrap();

    // Main declares its own `circuit c` (x == 2) BEFORE importing `mod_c`
    // (whose `circuit c` requires x == 1). Neither must overwrite the other.
    let ok = run_script(
        dir.path(),
        "main_ok.ach",
        "circuit c(x: Public) { assert_eq(x, 2) }\n\
         import \"./mod_c.ach\" as m\n\
         let p_main = c(x: 2)\n\
         let p_mod = m::run_mod(1)\n\
         print(\"CROSS_MOD_OK\")\n",
        &[],
    );
    assert!(
        ok.status.success(),
        "both main `c(2)` and `m::run_mod(1)` must succeed; stderr={}",
        String::from_utf8_lossy(&ok.stderr),
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("CROSS_MOD_OK"));

    // Main's `c(x: 1)` must FAIL (must not have been overwritten by mod_c's `c`).
    let bad_main = run_script(
        dir.path(),
        "main_bad.ach",
        "circuit c(x: Public) { assert_eq(x, 2) }\n\
         import \"./mod_c.ach\" as m\n\
         let p = c(x: 1)\n",
        &[],
    );
    assert!(
        !bad_main.status.success(),
        "main's c(x: 1) must fail when main's c requires x == 2",
    );

    // Module's `m::run_mod(2)` must FAIL (must not dispatch to main's `c`).
    let bad_mod = run_script(
        dir.path(),
        "mod_bad.ach",
        "circuit c(x: Public) { assert_eq(x, 2) }\n\
         import \"./mod_c.ach\" as m\n\
         let p = m::run_mod(2)\n",
        &[],
    );
    assert!(
        !bad_mod.status.success(),
        "m::run_mod(2) must fail when mod_c's c requires x == 1",
    );
}

#[test]
fn cb1_local_shadowing_and_nested_circuit_decl_rejected() {
    let dir = tempfile::tempdir().unwrap();

    // Parameter shadowing top-level `circuit c` must NOT silently prove global `c`.
    let shadowed_param = run_script(
        dir.path(),
        "shadow_param.ach",
        "circuit c(x: Public) { assert_eq(x, 1) }\n\
         fn f(c) { c(x: 1) }\n\
         let r = f(42)\n",
        &[],
    );
    assert!(
        !shadowed_param.status.success(),
        "shadowed parameter `c` must not dispatch to global circuit `c`",
    );

    // Local let shadowing top-level `circuit c` must NOT silently prove global `c`.
    let shadowed_local = run_script(
        dir.path(),
        "shadow_local.ach",
        "circuit c(x: Public) { assert_eq(x, 1) }\n\
         fn f() { let c = 1; c(x: 1) }\n\
         let r = f()\n",
        &[],
    );
    assert!(
        !shadowed_local.status.success(),
        "shadowed local `c` must not dispatch to global circuit `c`",
    );

    // Nested `circuit` declaration inside a function must be rejected cleanly.
    let nested = run_script(
        dir.path(),
        "nested_circuit.ach",
        "fn f() { circuit c(x: Public) { assert_eq(x, 1) } }\n\
         f()\n",
        &[],
    );
    assert!(
        !nested.status.success(),
        "nested circuit declaration inside fn must be rejected",
    );
}

// ── H-B1: outer scalar arr_0 vs outer array arr in prove {} ─────────

#[test]
fn hb1_unused_outer_array_does_not_hijack_scalar_arr_0() {
    let dir = tempfile::tempdir().unwrap();

    // Host arr_0 == 7, arr == [1, 2, 3]. `assert_eq(arr_0, 7)` must pass.
    let ok = run_script(
        dir.path(),
        "scalar_ok.ach",
        "let arr = [1, 2, 3]\n\
         let arr_0 = 7\n\
         prove() { assert_eq(arr_0, 7) }\n\
         print(\"SCALAR_OK\")\n",
        &[],
    );
    assert!(
        ok.status.success(),
        "arr_0 == 7 must pass when arr is unused; stderr={}",
        String::from_utf8_lossy(&ok.stderr),
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("SCALAR_OK"));

    // Claiming arr_0 == 1 (arr[0]) must be rejected.
    let bad = run_script(
        dir.path(),
        "scalar_bad.ach",
        "let arr = [1, 2, 3]\n\
         let arr_0 = 7\n\
         prove() { assert_eq(arr_0, 1) }\n",
        &[],
    );
    assert!(
        !bad.status.success(),
        "assert_eq(arr_0, 1) must fail when host arr_0 == 7",
    );
}

#[test]
fn hb1_colliding_outer_array_and_arr_0_rejected_deterministically() {
    let dir = tempfile::tempdir().unwrap();

    // Reproducer 2 from audit (previously nondeterministic 9/16 accepted):
    // must ALWAYS fail at compile time with a name collision.
    for i in 0..4 {
        let out = run_script(
            dir.path(),
            &format!("pub_collision_{i}.ach"),
            "let arr = [1, 2, 3]\n\
             let arr_0 = 7\n\
             prove(arr_0: Public) { assert_eq(arr_0 + arr[1], 3) }\n",
            &[],
        );
        assert!(
            !out.status.success(),
            "run {i}: public arr_0 + arr[1] must fail deterministically",
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("arr_0") && stderr.contains("arr"),
            "run {i}: expected collision diagnostic naming arr_0 and arr, got: {stderr}",
        );
    }

    // Reproducer 3 from audit: public a_0 + a[0].
    let out3 = run_script(
        dir.path(),
        "pub_a0_a_idx0.ach",
        "let a = [1, 9]\n\
         let a_0 = 4\n\
         prove { public a_0; assert_eq(a[0], 1); assert_eq(a_0, 4) }\n",
        &[],
    );
    assert!(!out3.status.success());
    let stderr3 = String::from_utf8_lossy(&out3.stderr);
    assert!(
        stderr3.contains("a_0") && stderr3.contains("a"),
        "expected collision diagnostic, got: {stderr3}",
    );

    // `prove(arr: Public)` must NOT silently alias bare outer scalar `arr_0` to `arr[0]`.
    let out4 = run_script(
        dir.path(),
        "pub_arr_plus_scalar_arr0.ach",
        "let arr = [1, 2]\n\
         let arr_0 = 7\n\
         let p = prove(arr: Public) { assert_eq(arr[0] + arr_0, 2) }\n",
        &[],
    );
    assert!(
        !out4.status.success(),
        "prove(arr: Public) reading outer scalar arr_0 must fail closed",
    );
    let stderr4 = String::from_utf8_lossy(&out4.stderr);
    assert!(
        stderr4.contains("arr_0") && stderr4.contains("arr"),
        "expected collision diagnostic for prove(arr: Public) + arr_0, got: {stderr4}",
    );
}

// ── H-B2: BLS12-381 and Goldilocks reference Grain LFSR Poseidon ────

#[test]
fn hb2_bls12_381_and_goldilocks_poseidon_match_reference_grain() {
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("poseidon.ach");
    std::fs::write(
        &src_path,
        "circuit p(h: Public, a: Witness, b: Witness) { assert_eq(poseidon(a, b), h) }\n",
    )
    .unwrap();

    // BLS12-381 reference Grain digest for poseidon(1, 2) passes; old buggy fails.
    let bls_ok = run_ach(&[
        "--no-config",
        "--prime",
        "bls12-381",
        "circuit",
        src_path.to_str().unwrap(),
        "--inputs",
        "h=40041268886046778270784131158597756232170944360194366907394785846593911573735,a=1,b=2",
        "--r1cs",
        dir.path().join("bls.r1cs").to_str().unwrap(),
        "--wtns",
        dir.path().join("bls.wtns").to_str().unwrap(),
    ]);
    assert!(
        bls_ok.status.success(),
        "BLS12-381 reference Poseidon(1,2) must verify; stderr={}",
        String::from_utf8_lossy(&bls_ok.stderr),
    );

    let bls_old = run_ach(&[
        "--no-config",
        "--prime",
        "bls12-381",
        "circuit",
        src_path.to_str().unwrap(),
        "--inputs",
        "h=7615710500706526918659396679049711408568497140833842071798436433531367660902,a=1,b=2",
        "--r1cs",
        dir.path().join("bls_old.r1cs").to_str().unwrap(),
        "--wtns",
        dir.path().join("bls_old.wtns").to_str().unwrap(),
    ]);
    assert!(
        !bls_old.status.success(),
        "old buggy BLS12-381 Poseidon(1,2) digest must be rejected",
    );

    // Goldilocks reference Grain digest for poseidon(1, 2) passes; old buggy fails.
    let gl_ok = run_ach(&[
        "--no-config",
        "--prime",
        "goldilocks",
        "circuit",
        src_path.to_str().unwrap(),
        "--inputs",
        "h=10910106269865233280,a=1,b=2",
        "--r1cs",
        dir.path().join("gl.r1cs").to_str().unwrap(),
        "--wtns",
        dir.path().join("gl.wtns").to_str().unwrap(),
    ]);
    assert!(
        gl_ok.status.success(),
        "Goldilocks reference Poseidon(1,2) must verify; stderr={}",
        String::from_utf8_lossy(&gl_ok.stderr),
    );

    let gl_old = run_ach(&[
        "--no-config",
        "--prime",
        "goldilocks",
        "circuit",
        src_path.to_str().unwrap(),
        "--inputs",
        "h=14704467414280776753,a=1,b=2",
        "--r1cs",
        dir.path().join("gl_old.r1cs").to_str().unwrap(),
        "--wtns",
        dir.path().join("gl_old.wtns").to_str().unwrap(),
    ]);
    assert!(
        !gl_old.status.success(),
        "old buggy Goldilocks Poseidon(1,2) digest must be rejected",
    );
}

// ── M-B1: Plonkish Halo2 proving for range_check > 16 bits ──────────

#[test]
fn mb1_plonkish_halo2_proves_range_check_above_16_bits() {
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("rc32.ach");
    std::fs::write(&src_path, "circuit t(x: Witness) { range_check(x, 32) }\n").unwrap();

    let ok = run_ach(&[
        "--no-config",
        "--insecure-dev-setup",
        "circuit",
        src_path.to_str().unwrap(),
        "--backend",
        "plonkish",
        "--inputs",
        "x=4294967295",
        "--prove",
    ]);
    assert!(
        ok.status.success(),
        "Plonkish 32-bit range_check(2^32 - 1) must prove and verify; stderr={}",
        String::from_utf8_lossy(&ok.stderr),
    );

    let bad = run_ach(&[
        "--no-config",
        "--insecure-dev-setup",
        "circuit",
        src_path.to_str().unwrap(),
        "--backend",
        "plonkish",
        "--inputs",
        "x=4294967296",
        "--prove",
    ]);
    assert!(
        !bad.status.success(),
        "Plonkish 32-bit range_check(2^32) must fail",
    );
}

// ── M-B2: block-local fn inside circuit {} / prove {} under ach run ─

#[test]
fn mb2_block_local_fn_works_in_ach_run_and_rejects_impure() {
    let dir = tempfile::tempdir().unwrap();

    let ok = run_script(
        dir.path(),
        "local_fn_ok.ach",
        "circuit c(x: Public) {\n\
             fn sq(a) { a * a }\n\
             assert_eq(sq(x), 9)\n\
         }\n\
         let p1 = c(x: 3)\n\
         let y = 4\n\
         let p2 = prove(y: Public) {\n\
             fn inc(v) { v + 1 }\n\
             fn dbl(v) { inc(v) * 2 }\n\
             assert_eq(dbl(y), 10)\n\
         }\n\
         print(\"LOCAL_FN_OK\")\n",
        &[],
    );
    assert!(
        ok.status.success(),
        "pure block-local fn inside circuit and prove must succeed under ach run; stderr={}",
        String::from_utf8_lossy(&ok.stderr),
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("LOCAL_FN_OK"));

    let bad = run_script(
        dir.path(),
        "local_fn_impure.ach",
        "circuit c(x: Public) {\n\
             fn bad(a) { print(a); a }\n\
             assert_eq(bad(x), 3)\n\
         }\n\
         let p = c(x: 3)\n",
        &[],
    );
    assert!(
        !bad.status.success(),
        "impure block-local fn inside circuit must be rejected",
    );
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("E022") || stderr.contains("not allowed"),
        "expected E022 diagnostic, got: {stderr}",
    );
}
