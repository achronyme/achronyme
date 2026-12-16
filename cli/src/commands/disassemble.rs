use akron::opcode::{instruction::*, OpCode};
use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;

use achronyme_parser::ast::{Program, Stmt};
use memory::field::PrimeId;
use memory::FieldBackend;

use super::ErrorFormat;

pub fn disassemble_file(path: &str, error_format: ErrorFormat) -> Result<()> {
    disassemble_file_with_options(path, error_format, PrimeId::Bn254, &[])
}

pub fn disassemble_file_with_options(
    path: &str,
    error_format: ErrorFormat,
    prime_id: PrimeId,
    circom_lib_dirs: &[PathBuf],
) -> Result<()> {
    let content = fs::read_to_string(path).context("Failed to read file")?;

    // Parse AST to detect circuit mode
    let (ast, _parse_errors) = achronyme_parser::parse_program(&content);

    if has_circuit_decls(&ast.stmts) {
        // Self-contained circuit: show IR only
        disassemble_circuit(path, &content, &ast, error_format, prime_id)
    } else {
        // VM mode (pure or mixed with prove blocks).
        // Prove blocks are dumped from the compiled bytecode, not re-parsed.
        disassemble_vm(path, &content, error_format, prime_id, circom_lib_dirs)
    }
}

// ---------------------------------------------------------------------------
// Detection helpers
// ---------------------------------------------------------------------------

fn has_circuit_decls(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|s| matches!(s, Stmt::CircuitDecl { .. }))
}

// ---------------------------------------------------------------------------
// Circuit IR disassembly
// ---------------------------------------------------------------------------

fn disassemble_circuit(
    path: &str,
    source: &str,
    ast: &Program,
    error_format: ErrorFormat,
    prime_id: PrimeId,
) -> Result<()> {
    // Dispatch on prime_id: one match at the CLI boundary, generics carry
    // the concrete field type through the rest of the pipeline.
    match prime_id {
        PrimeId::Bn254 => {
            disassemble_circuit_with_field::<memory::Bn254Fr>(path, source, ast, error_format)
        }
        PrimeId::Bls12_381 => {
            disassemble_circuit_with_field::<memory::Bls12_381Fr>(path, source, ast, error_format)
        }
        PrimeId::Goldilocks => {
            disassemble_circuit_with_field::<memory::GoldilocksFr>(path, source, ast, error_format)
        }
        other => anyhow::bail!(
            "prime `{}` is not supported for circuit compilation",
            other.name()
        ),
    }
}

fn disassemble_circuit_with_field<F: FieldBackend>(
    path: &str,
    source: &str,
    ast: &Program,
    error_format: ErrorFormat,
) -> Result<()> {
    let lowered = lower_circuit_decls::<F>(path, source, ast);
    if lowered.is_empty() {
        anyhow::bail!("no circuit declarations found in {path}");
    }
    for (name, result) in lowered {
        match result {
            Ok(circuit) => print_circuit_ir(
                path,
                Some(&name),
                &circuit.pub_names,
                &circuit.wit_names,
                &circuit.program,
            ),
            Err(e) => {
                let rendered = match &e {
                    ir_forge::InstantiateError::Instantiate(inner) => {
                        super::render_diagnostic(&inner.to_diagnostic(), source, error_format)
                    }
                    other => other.to_string(),
                };
                eprintln!("  (failed to lower circuit `{name}`: {rendered})");
            }
        }
    }
    Ok(())
}

/// One lowered + optimized circuit declaration.
struct LoweredCircuit<F: FieldBackend> {
    /// Flattened public input names (`arr` of size 2 → `arr_0, arr_1`).
    pub_names: Vec<String>,
    /// Flattened witness input names.
    wit_names: Vec<String>,
    program: ir::IrProgram<F>,
}

/// Lower every `circuit` declaration in the file through the production
/// pipeline (`ProveIrCompiler::compile_circuit` → `instantiate` →
/// `optimize`), in source order.
///
/// `compile_circuit` accepts exactly one circuit declaration per source,
/// so for a multi-circuit file each declaration is compiled against a
/// copy of the source in which the *other* declarations are blanked out
/// with spaces. Top-level imports and helper `fn`s stay visible to every
/// circuit, and byte offsets / line numbers are unchanged, so diagnostics
/// still render against the original source.
fn lower_circuit_decls<F: FieldBackend>(
    path: &str,
    source: &str,
    ast: &Program,
) -> Vec<(
    String,
    std::result::Result<LoweredCircuit<F>, ir_forge::InstantiateError>,
)> {
    let decls: Vec<(&str, std::ops::Range<usize>)> = ast
        .stmts
        .iter()
        .filter_map(|s| match s {
            Stmt::CircuitDecl { name, span, .. } => {
                Some((name.as_str(), span.byte_start..span.byte_end))
            }
            _ => None,
        })
        .collect();

    decls
        .iter()
        .enumerate()
        .map(|(i, (name, _))| {
            let isolated = if decls.len() == 1 {
                std::borrow::Cow::Borrowed(source)
            } else {
                let others = decls
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, (_, range))| range.clone());
                std::borrow::Cow::Owned(blank_ranges(source, others))
            };
            (name.to_string(), lower_single_circuit(path, &isolated))
        })
        .collect()
}

/// Replace every byte in `ranges` with a space, keeping line breaks so
/// spans in the remaining text are unaffected.
fn blank_ranges(source: &str, ranges: impl Iterator<Item = std::ops::Range<usize>>) -> String {
    let mut bytes = source.as_bytes().to_vec();
    for range in ranges {
        let end = range.end.min(bytes.len());
        let start = range.start.min(end);
        for b in &mut bytes[start..end] {
            if *b != b'\n' && *b != b'\r' {
                *b = b' ';
            }
        }
    }
    // Statement spans start and end on char boundaries and every blanked
    // byte becomes ASCII, so the buffer is still valid UTF-8.
    String::from_utf8(bytes).expect("blanking whole statements preserves UTF-8")
}

fn lower_single_circuit<F: FieldBackend>(
    path: &str,
    source: &str,
) -> std::result::Result<LoweredCircuit<F>, ir_forge::InstantiateError> {
    let prove_ir =
        ir_forge::ProveIrCompiler::<F>::compile_circuit(source, Some(std::path::Path::new(path)))?;
    let mut program = prove_ir.instantiate::<F>(&std::collections::HashMap::new(), None)?;
    ir::passes::optimize(&mut program);
    Ok(LoweredCircuit {
        pub_names: flatten_input_names(&prove_ir.public_inputs),
        wit_names: flatten_input_names(&prove_ir.witness_inputs),
        program,
    })
}

/// Input names as the IR's `Input` instructions carry them: scalars
/// as-is, arrays expanded to `name_0 .. name_{N-1}`.
fn flatten_input_names(decls: &[ir_forge::ProveInputDecl]) -> Vec<String> {
    let mut names = Vec::new();
    for decl in decls {
        match &decl.array_size {
            Some(ir_forge::ArraySize::Literal(n)) => {
                names.extend((0..*n).map(|i| format!("{}_{i}", decl.name)));
            }
            // Capture-sized arrays only exist in prove blocks, never in a
            // standalone circuit declaration.
            Some(ir_forge::ArraySize::Capture(_)) | None => names.push(decl.name.clone()),
        }
    }
    names
}

fn print_circuit_ir<F: FieldBackend>(
    path: &str,
    name: Option<&str>,
    pub_names: &[String],
    wit_names: &[String],
    program: &ir::IrProgram<F>,
) {
    match name {
        Some(n) => println!("== Circuit IR for `{}` ({}) ==", n, path),
        None => println!("== Circuit IR for {} ==", path),
    }
    println!();

    if !pub_names.is_empty() {
        println!("  public:  {}", pub_names.join(", "));
    }
    if !wit_names.is_empty() {
        println!("  witness: {}", wit_names.join(", "));
    }
    println!();

    print!("{program}");

    let n = program.len();
    let n_pub = pub_names.len();
    let n_wit = wit_names.len();
    let n_constraints = program
        .iter()
        .filter(|i| i.has_side_effects() && !matches!(i, ir::Instruction::Input { .. }))
        .count();
    eprintln!(
        "{n} instructions, {} inputs ({n_pub} public, {n_wit} witness), {n_constraints} constraints",
        n_pub + n_wit
    );
    println!();
}

// ---------------------------------------------------------------------------
// VM bytecode disassembly (with prove block IR dump)
// ---------------------------------------------------------------------------

fn disassemble_vm(
    path: &str,
    source: &str,
    error_format: ErrorFormat,
    prime_id: PrimeId,
    circom_lib_dirs: &[PathBuf],
) -> Result<()> {
    let mut compiler = super::new_compiler();
    let options = akronc::CompileOptions::for_source(path)
        .with_prime(prime_id)
        .with_circom_lib_dirs(circom_lib_dirs.to_vec());
    let program = compiler.compile_program(source, &options).map_err(|e| {
        let rendered = super::render_compile_error(&e, source, error_format);
        anyhow::anyhow!("{rendered}")
    })?;
    let bytecode = &program.main.chunk;

    super::print_warnings(&mut compiler, source, error_format);

    let mut inv_globals = std::collections::HashMap::new();
    for (name, entry) in &compiler.global_symbols {
        inv_globals.insert(entry.index, name);
    }

    println!("== Disassembly of {} ==", path);
    for (i, inst) in bytecode.iter().enumerate() {
        let op_byte = decode_opcode(*inst);
        let name = OpCode::from_u8(op_byte)
            .map(|op| op.name())
            .unwrap_or("UNKNOWN");

        let a = decode_a(*inst);
        let b = decode_b(*inst);
        let c = decode_c(*inst);
        let bx = decode_bx(*inst);

        match OpCode::from_u8(op_byte) {
            Some(OpCode::LoadConst) => {
                let val_opt = program.main.constants.get(bx as usize);

                let val_str = if let Some(val) = val_opt {
                    if val.is_string() {
                        let handle = val.as_handle().unwrap();
                        if let Some(s) = compiler.interner.strings.get(handle as usize) {
                            format!("\"{}\"", s)
                        } else {
                            format!("{:?}", val)
                        }
                    } else {
                        format!("{:?}", val)
                    }
                } else {
                    "None".to_string()
                };

                println!("{:04} {:<12} R{}, K[{}] ({})", i, name, a, bx, val_str);
            }
            Some(OpCode::Return) => {
                println!("{:04} {:<12} R{}", i, name, a);
            }
            Some(OpCode::Add) | Some(OpCode::Sub) | Some(OpCode::Mul) | Some(OpCode::Div)
            | Some(OpCode::Pow) => {
                println!("{:04} {:<12} R{}, R{}, R{}", i, name, a, b, c);
            }
            Some(OpCode::Move) | Some(OpCode::Neg) => {
                println!("{:04} {:<12} R{}, R{}", i, name, a, b);
            }
            Some(OpCode::DefGlobalLet)
            | Some(OpCode::DefGlobalVar)
            | Some(OpCode::GetGlobal)
            | Some(OpCode::SetGlobal) => {
                let sym_name = inv_globals.get(&bx).map(|s| s.as_str()).unwrap_or("?");
                println!(
                    "{:04} {:<12} R{}, Name[{}] ('{}')",
                    i, name, a, bx, sym_name
                );
            }
            _ => {
                println!("{:04} {:<12} A={} B={} C={} Bx={}", i, name, a, b, c, bx);
            }
        }
    }

    // Dump ProveIR for each PROVE instruction.
    dump_prove_blocks_from_program(&program);

    Ok(())
}

/// Scan compiled bytecode for PROVE instructions, deserialize the ProveIR
/// from the constant pool, and print it.
fn dump_prove_blocks_from_program(program: &akron::CompiledProgram) {
    let mut block_num = 0u32;
    for (i, &inst) in program.main.chunk.iter().enumerate() {
        if decode_opcode(inst) != OpCode::Prove.as_u8() {
            continue;
        }
        block_num += 1;
        let bx = decode_bx(inst) as usize;

        println!();
        println!("  -- ProveIR block {} (instruction {:04}) --", block_num, i);

        let Some(val) = program.main.constants.get(bx) else {
            println!("  (constant K[{bx}] not found)");
            continue;
        };

        if !val.is_bytes() {
            println!("  (constant K[{bx}] is not bytes)");
            continue;
        }

        let Some(handle) = val.as_handle() else {
            println!("  (could not extract handle from K[{bx}])");
            continue;
        };

        let Some(blob) = program.blobs.get(handle as usize) else {
            println!("  (bytes handle {handle} not found in interner)");
            continue;
        };

        match ir_forge::ProveIR::from_bytes(blob) {
            Ok((prove_ir, prime_id)) => {
                println!("  prime: {prime_id}");
                print!("{prove_ir}");
            }
            Err(e) => println!("  (failed to deserialize ProveIR: {e})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO_CIRCUITS: &str = "\
fn double(v) { v + v }

circuit first(out: Public, a: Witness, b: Witness) {
    assert_eq(a * b, out)
}

circuit second(root: Public, bits: Witness Bool[2], x: Witness) {
    assert_eq(double(x) + bits[0] + bits[1], root)
}
";

    #[test]
    fn lowers_every_circuit_decl_in_a_multi_circuit_file() {
        let (ast, errors) = achronyme_parser::parse_program(TWO_CIRCUITS);
        assert!(errors.is_empty(), "{errors:?}");
        let lowered = lower_circuit_decls::<memory::Bn254Fr>("two.ach", TWO_CIRCUITS, &ast);
        assert_eq!(lowered.len(), 2);

        let (name, first) = &lowered[0];
        let first = first.as_ref().expect("first circuit lowers");
        assert_eq!(name, "first");
        assert_eq!(first.pub_names, ["out"]);
        assert_eq!(first.wit_names, ["a", "b"]);
        assert!(first
            .program
            .iter()
            .any(|i| matches!(i, ir::Instruction::Mul { .. })));

        // The second circuit sees the shared top-level `fn`, keeps its
        // param visibilities, expands the array, and enforces `Bool`.
        let (name, second) = &lowered[1];
        let second = second.as_ref().expect("second circuit lowers");
        assert_eq!(name, "second");
        assert_eq!(second.pub_names, ["root"]);
        assert_eq!(second.wit_names, ["bits_0", "bits_1", "x"]);
        let input_names: Vec<&str> = second
            .program
            .iter()
            .filter_map(|i| match i {
                ir::Instruction::Input { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(input_names, ["root", "bits_0", "bits_1", "x"]);
        let bool_checks = second
            .program
            .iter()
            .filter(|i| matches!(i, ir::Instruction::RangeCheck { bits: 1, .. }))
            .count();
        assert_eq!(bool_checks, 2);
    }

    #[test]
    fn blanking_preserves_offsets_and_lines() {
        let src = "circuit a() {\n  é\n}\ncircuit b() {}";
        let blanked = blank_ranges(src, std::iter::once(0..src.find("circuit b").unwrap() - 1));
        assert_eq!(blanked.len(), src.len());
        assert_eq!(blanked.matches('\n').count(), src.matches('\n').count());
        assert!(blanked.ends_with("circuit b() {}"));
        assert!(!blanked.contains("circuit a"));
    }

    /// Lower a single-circuit source under field `F` and return its
    /// rendered IR.
    fn lowered_ir<F: FieldBackend>(src: &str) -> String {
        let (ast, errors) = achronyme_parser::parse_program(src);
        assert!(errors.is_empty(), "{errors:?}");
        let mut lowered = lower_circuit_decls::<F>("c.ach", src, &ast);
        assert_eq!(lowered.len(), 1);
        let (_, circuit) = lowered.remove(0);
        circuit.expect("circuit lowers").program.to_string()
    }

    const BN254_P_MINUS_1: &str =
        "21888242871839275222246405745257275088548364400416034343698204186575808495616";
    const BLS12_381_P_MINUS_1: &str =
        "52435875175126190479447740508185965837690552500527637822603658699938581184512";
    const GOLDILOCKS_P_MINUS_1: &str = "18446744069414584320";

    /// `0 - 1` folds to `p - 1`, so the printed constant identifies the
    /// field the circuit was actually lowered over.
    #[test]
    fn minus_one_folds_to_the_selected_fields_modulus() {
        let src = "circuit c(out: Public) { assert_eq(0p0 - 0p1, out) }";

        let bn254 = lowered_ir::<memory::Bn254Fr>(src);
        assert!(
            bn254.contains(&format!("Const({BN254_P_MINUS_1})")),
            "{bn254}"
        );

        let bls = lowered_ir::<memory::Bls12_381Fr>(src);
        assert!(
            bls.contains(&format!("Const({BLS12_381_P_MINUS_1})")),
            "{bls}"
        );

        let goldilocks = lowered_ir::<memory::GoldilocksFr>(src);
        assert!(
            goldilocks.contains(&format!("Const({GOLDILOCKS_P_MINUS_1})")),
            "{goldilocks}"
        );
    }

    /// Field literals are reduced modulo the selected prime (not
    /// rejected): `p_goldilocks + 1` stays as written in the 254/255-bit
    /// fields and wraps to `1` under Goldilocks.
    #[test]
    fn literal_above_goldilocks_modulus_reduces_only_under_goldilocks() {
        let src = "circuit c(out: Public) { assert_eq(0p18446744069414584322, out) }";

        let bn254 = lowered_ir::<memory::Bn254Fr>(src);
        assert!(bn254.contains("Const(18446744069414584322)"), "{bn254}");
        let bls = lowered_ir::<memory::Bls12_381Fr>(src);
        assert!(bls.contains("Const(18446744069414584322)"), "{bls}");
        let goldilocks = lowered_ir::<memory::GoldilocksFr>(src);
        assert!(goldilocks.contains("Const(1)"), "{goldilocks}");
    }

    /// A literal between the BN254 and BLS12-381 moduli is canonical
    /// only under BLS12-381; BN254 wraps it.
    #[test]
    fn literal_between_bn254_and_bls12_381_moduli_is_canonical_only_under_bls() {
        const LIT: &str =
            "30000000000000000000000000000000000000000000000000000000000000000000000000000";
        let src = format!("circuit c(out: Public) {{ assert_eq(0p{LIT}, out) }}");

        let bls = lowered_ir::<memory::Bls12_381Fr>(&src);
        assert!(bls.contains(&format!("Const({LIT})")), "{bls}");
        let bn254 = lowered_ir::<memory::Bn254Fr>(&src);
        assert!(!bn254.contains(LIT), "{bn254}");
        assert!(
            bn254.contains(
                "Const(8111757128160724777753594254742724911451635599583965656301795813424191504383)"
            ),
            "{bn254}"
        );
    }

    #[test]
    fn circuit_disassembly_dispatches_on_prime_id() {
        let src = "circuit c(out: Public) { assert_eq(0p0 - 0p1, out) }";
        let (ast, errors) = achronyme_parser::parse_program(src);
        assert!(errors.is_empty(), "{errors:?}");

        for prime in [PrimeId::Bn254, PrimeId::Bls12_381, PrimeId::Goldilocks] {
            let result = disassemble_circuit("c.ach", src, &ast, ErrorFormat::Human, prime);
            assert!(result.is_ok(), "{prime}: {:?}", result.err());
        }

        let err = disassemble_circuit("c.ach", src, &ast, ErrorFormat::Human, PrimeId::Grumpkin)
            .expect_err("unsupported prime is rejected");
        assert!(
            err.to_string()
                .contains("is not supported for circuit compilation"),
            "{err}"
        );
    }
}
