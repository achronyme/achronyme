use std::path::Path;
use std::process::{Command, Output};

/// Run `ach --prime <prime> circom` on `source` with a witness.
fn circom_with_prime(dir: &Path, prime: &str, source: &str, inputs: &str) -> Output {
    let src = dir.join("circuit.circom");
    std::fs::write(&src, source).unwrap();
    Command::new(env!("CARGO_BIN_EXE_ach"))
        .args(["--no-config", "--prime", prime, "circom"])
        .arg(&src)
        .args(["--inputs", inputs])
        .arg("--r1cs")
        .arg(dir.join("circuit.r1cs"))
        .arg("--wtns")
        .arg(dir.join("witness.wtns"))
        .output()
        .expect("run ach circom")
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn verified(output: &Output) -> bool {
    output.status.success() && output_text(output).contains("verified OK")
}

/// Compile-time `var` arithmetic is field arithmetic in the *target*
/// field. Pre-fix it was folded modulo BN254 whatever `--prime` said,
/// so on BLS12-381 `1 / 2` and `-1` were emitted as unrelated numbers.
///
/// `e` is a public input tied to the output with `===`: "verified OK"
/// means the constraint system pins exactly that value.
const FIELD_CONSTANTS: &[(&str, &str, &str, &str)] = &[
    // (what, body, honest inputs, forged inputs)
    (
        "var half = 1 / 2",
        "var half = 1 / 2; b <== a * half; b === e;",
        "a=6,e=3",
        "a=6,e=4",
    ),
    (
        // b = -a: `b + a` must vanish in the target field.
        "var k = -1",
        "var k = -1; b <== a * k; b + a === e;",
        "a=6,e=0",
        "a=6,e=1",
    ),
    (
        "var c = 0 - 1",
        "var c = 0 - 1; b <== a * c; b + a === e;",
        "a=6,e=0",
        "a=6,e=1",
    ),
    (
        // A `var` mixing a signal with negative constants: b = -a - 1.
        "negative var mixed with a signal",
        "var k = -1; var s = a; s = s * k; b <== s + k; b + a + 1 === e;",
        "a=6,e=0",
        "a=6,e=1",
    ),
    (
        // (-1) * (1 / 2) * 2 * a = -a.
        "negative half",
        "var h = (0 - 1) / 2; signal t; t <== a * h; b <== t * 2; b + a === e;",
        "a=7,e=0",
        "a=7,e=1",
    ),
];

#[test]
fn circom_var_constants_are_folded_in_the_selected_field() {
    let directory = tempfile::tempdir().unwrap();
    for prime in ["bls12-381", "bn254"] {
        for (what, body, honest, forged) in FIELD_CONSTANTS {
            let source = format!(
                "pragma circom 2.0.0;\n\
                 template T() {{ signal input a; signal input e; signal output b; {body} }}\n\
                 component main {{public [a, e]}} = T();\n"
            );
            let output = circom_with_prime(directory.path(), prime, &source, honest);
            assert!(
                verified(&output),
                "{prime}: `{what}` must verify with {honest}.\n{}",
                output_text(&output)
            );
            let output = circom_with_prime(directory.path(), prime, &source, forged);
            assert!(
                !verified(&output),
                "{prime}: `{what}` must reject {forged}.\n{}",
                output_text(&output)
            );
        }
    }
}

/// The same constants inside a `.circom` template imported from an
/// `.ach` program run with `--prime bls12-381`: both the VM-mode
/// witness evaluation and the template inlined into a `prove` block
/// must fold them in BLS12-381.
#[test]
fn ach_importing_circom_folds_var_constants_on_bls12_381() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("lib.circom"),
        "pragma circom 2.0.0;\n\
         template Half() { signal input a; signal output b; var half = 1 / 2; b <== a * half; }\n\
         template Neg() { signal input a; signal output b; var k = -1; var z = 0 - 1; b <== a * k + z; }\n",
    )
    .unwrap();
    let program = |half: &str| {
        format!(
            "import {{ Half, Neg }} from \"./lib.circom\"\n\
             let a = 0p6\n\
             let h = Half()(a)\n\
             let n = Neg()(a)\n\
             assert(h == {half})\n\
             assert(n + a + 0p1 == 0p0)\n\
             prove(a: Public, h: Public) {{\n\
                 assert_eq(Half()(a), h)\n\
                 assert_eq(Neg()(a) + a + 1, 0)\n\
             }}\n\
             print(\"PASS\")\n"
        )
    };
    let run = |source: &str| {
        let path = directory.path().join("main.ach");
        std::fs::write(&path, source).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ach"))
            .args([
                "--no-config",
                "--prime",
                "bls12-381",
                "--insecure-dev-setup",
                "run",
            ])
            .arg(&path)
            .output()
            .expect("run ach")
    };

    let output = run(&program("0p3"));
    let text = output_text(&output);
    assert!(
        output.status.success() && text.contains("Proof verified") && text.contains("PASS"),
        "BLS12-381 import must evaluate and prove:\n{text}"
    );

    let output = run(&program("0p4"));
    assert!(
        !output.status.success() || !output_text(&output).contains("PASS"),
        "a wrong half must fail:\n{}",
        output_text(&output)
    );
}

#[test]
fn circom_r1cs_proves_and_verifies_on_bls12_381() {
    let directory = tempfile::tempdir().unwrap();
    let source = format!(
        "{}/test/circom/multiplier.circom",
        env!("CARGO_MANIFEST_DIR").trim_end_matches("/cli")
    );
    let r1cs = directory.path().join("circuit.r1cs");
    let wtns = directory.path().join("witness.wtns");
    let prove = Command::new(env!("CARGO_BIN_EXE_ach"))
        .args([
            "--no-config",
            "--prime",
            "bls12-381",
            "--insecure-dev-setup",
            "circom",
            &source,
            "--inputs",
            "a=6,b=7",
            "--r1cs",
            r1cs.to_str().unwrap(),
            "--wtns",
            wtns.to_str().unwrap(),
            "--prove",
        ])
        .output()
        .expect("run BLS12-381 circom prove");
    assert!(
        prove.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&prove.stderr)
    );

    let verify = Command::new(env!("CARGO_BIN_EXE_ach"))
        .args([
            "verify",
            "--proof",
            directory.path().join("proof.json").to_str().unwrap(),
            "--public",
            directory.path().join("public.json").to_str().unwrap(),
            "--vkey",
            directory.path().join("vkey.json").to_str().unwrap(),
            "--curve",
            "bls12-381",
            "--format",
            "json",
        ])
        .output()
        .expect("run detached BLS12-381 verification");
    assert!(
        verify.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(
        result,
        serde_json::json!({"curve": "bls12-381", "valid": true})
    );
}
