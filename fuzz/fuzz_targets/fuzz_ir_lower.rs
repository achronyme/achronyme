//! Fuzz target: IR Lowering
//!
//! Feeds arbitrary source code through the full parser → ProveIR → Lysis
//! lowering pipeline (`ProveIrCompiler::compile_circuit` +
//! `ProveIR::instantiate_lysis`). No stage should panic on any input.
//!
//! Inputs must carry a `circuit name(...) { ... }` declaration to get past
//! the front door; anything else exercises the parser and the rejection path.
//!
//! This catches:
//! - Panics in AST → ProveIR → SSA IR translation
//! - Unhandled AST node types
//! - Stack overflows from deeply nested circuit expressions
//! - Edge cases in variable resolution and scope handling

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;

fuzz_target!(|data: &[u8]| {
    if let Ok(source) = std::str::from_utf8(data) {
        // Errors are expected and fine, panics are not.
        // The compiler is generic over FieldBackend; BN254 is the
        // default runtime target, so pin the fuzzer to it.
        if let Ok(prove_ir) =
            ir_forge::ProveIrCompiler::<memory::Bn254Fr>::compile_circuit(source, None)
        {
            let _ = prove_ir.instantiate_lysis::<memory::Bn254Fr>(&HashMap::new());
        }
    }
});
