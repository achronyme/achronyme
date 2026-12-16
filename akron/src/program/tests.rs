use std::collections::HashMap;

use memory::field::PrimeId;
use memory::{Function, Value};

use crate::opcode::instruction::encode_abc;
use crate::opcode::instruction::encode_abx;
use crate::opcode::OpCode;
use crate::specs::{CapabilitySet, EffectSet, NativeMeta};
use crate::VM;

use super::{CompiledProgram, ProgramCapabilities, ProgramNativeMetadata};

fn minimal_program() -> CompiledProgram {
    CompiledProgram::new(
        PrimeId::Bn254,
        vec!["hello".to_string()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Function {
            name: "main".to_string(),
            arity: 0,
            max_slots: 1,
            chunk: vec![encode_abc(OpCode::Return.as_u8(), 0, 0, 0)],
            constants: vec![Value::string(0)],
            upvalue_info: Vec::new(),
            line_info: vec![7],
        },
        HashMap::from([(14, "print".to_string())]),
    )
}

fn first_extra_native_index() -> u16 {
    resolve::BuiltinRegistry::default().vm_native_count() as u16
}

#[test]
fn executable_roundtrip_preserves_program() {
    let program = minimal_program();
    let mut bytes = Vec::new();
    program.write_executable(&mut bytes).unwrap();
    assert_eq!(&bytes[..4], b"ACH\x0E");
    assert_eq!(super::EXECUTABLE_FORMAT_VERSION, 0x0E);
    assert_eq!(super::BYTECODE_VERSION, 3);
    // Header: magic + version, prime byte, then the u16 bytecode version.
    assert_eq!(&bytes[5..7], &3u16.to_le_bytes());

    let decoded = CompiledProgram::read_executable(&mut bytes.as_slice()).unwrap();
    assert_eq!(decoded.format_version, 0x0E);
    assert_eq!(decoded.bytecode_version, 3);
    assert_eq!(decoded.main.chunk, program.main.chunk);
    assert_eq!(decoded.main.line_info, vec![7]);
    assert_eq!(decoded.strings, vec!["hello"]);
    assert_eq!(decoded.debug_symbols.get(&14), Some(&"print".to_string()));
    assert_eq!(decoded.native_metadata, program.native_metadata);
}

#[test]
fn trailing_bytes_after_the_image_are_rejected() {
    let mut image = Vec::new();
    minimal_program().write_executable(&mut image).unwrap();
    assert_eq!(image[3], 0x0E);
    assert!(CompiledProgram::read_executable(&mut image.as_slice()).is_ok());

    // A single stray byte, a longer trailer, and a second concatenated
    // image are all "not exactly one executable".
    for trailer in [vec![0x00], vec![0xFF; 16], image.clone()] {
        let mut bytes = image.clone();
        bytes.extend_from_slice(&trailer);
        let error = CompiledProgram::read_executable(&mut bytes.as_slice()).unwrap_err();
        assert!(
            matches!(error, crate::loader::LoaderError::Format(_)),
            "{error}"
        );
        assert!(error.to_string().contains("trailing bytes"), "{error}");

        let mut vm = VM::new();
        let error = vm.load_executable(&mut bytes.as_slice()).unwrap_err();
        assert!(
            matches!(error, crate::loader::LoaderError::Format(_)),
            "{error}"
        );
        assert!(vm.frames.is_empty(), "rejected image must not touch the VM");
    }
}

#[test]
fn older_and_newer_container_versions_are_rejected_with_a_recompile_hint() {
    let mut current = Vec::new();
    minimal_program().write_executable(&mut current).unwrap();

    for version in [0x09u8, 0x0A, 0x0B, 0x0C, 0x0D, 0x0F] {
        // Same body, different version byte: the reader must refuse on the
        // header alone instead of guessing at an older layout.
        let mut bytes = current.clone();
        bytes[3] = version;
        let error = CompiledProgram::read_executable(&mut bytes.as_slice())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("0x{version:02x}")),
            "version 0x{version:02x}: {error}"
        );
        assert!(error.contains("0x0e"), "version 0x{version:02x}: {error}");
        assert!(
            error.contains("recompile"),
            "version 0x{version:02x}: {error}"
        );

        // A bare legacy header with a truncated body is a format error too,
        // never an I/O error from attempting to parse it.
        let header = [b'A', b'C', b'H', version];
        assert!(matches!(
            CompiledProgram::read_executable(&mut header.as_slice()),
            Err(crate::loader::LoaderError::Format(_))
        ));
    }
}

#[test]
fn bytecode_version_other_than_current_is_rejected() {
    let mut current = Vec::new();
    minimal_program().write_executable(&mut current).unwrap();

    for bytecode_version in [0u16, 1, 2, 4] {
        let mut bytes = current.clone();
        bytes[5..7].copy_from_slice(&bytecode_version.to_le_bytes());
        let error = CompiledProgram::read_executable(&mut bytes.as_slice())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unsupported format/bytecode pair"),
            "bytecode {bytecode_version}: {error}"
        );

        let mut program = minimal_program();
        program.bytecode_version = bytecode_version;
        assert!(program.validate().is_err(), "bytecode {bytecode_version}");
        assert!(VM::new().load_program(program).is_err());
    }

    let mut program = minimal_program();
    program.format_version = 0x0D;
    assert!(program.validate().is_err());
    assert!(program.write_executable(&mut Vec::new()).is_err());
}

#[test]
fn validation_rejects_unknown_opcode() {
    let mut program = minimal_program();
    program.main.chunk[0] = 0xFE00_0000;
    let error = program.validate().unwrap_err().to_string();
    assert!(error.contains("unknown opcode"), "{error}");
}

#[test]
fn validation_rejects_reachable_function_fallthrough() {
    let fallthrough = Function {
        name: "fallthrough".to_string(),
        arity: 0,
        max_slots: 1,
        chunk: vec![encode_abx(OpCode::LoadConst.as_u8(), 0, 0)],
        constants: vec![Value::int(99)],
        upvalue_info: Vec::new(),
        line_info: vec![2],
    };
    let mut program = minimal_program();
    program.functions.push(fallthrough);
    program.main.max_slots = 3;
    program.main.chunk = vec![
        encode_abx(OpCode::Closure.as_u8(), 0, 0),
        encode_abx(OpCode::LoadConst.as_u8(), 2, 0),
        encode_abc(OpCode::Call.as_u8(), 2, 0, 0),
        encode_abc(OpCode::Return.as_u8(), 2, 1, 0),
    ];
    program.main.constants = vec![Value::int(7)];
    program.main.line_info = vec![1; 4];
    program.capabilities = program.derived_capabilities();

    let error = program.validate().unwrap_err().to_string();

    assert!(error.contains("prototype 0 (fallthrough)"), "{error}");
    assert!(
        error.contains("reachable path exits without Return"),
        "{error}"
    );
}

#[test]
fn validation_rejects_empty_main() {
    let mut program = minimal_program();
    program.main.chunk.clear();
    program.main.line_info.clear();

    let error = program.validate().unwrap_err().to_string();

    assert!(
        error.contains("main reachable path exits without Return"),
        "{error}"
    );
}

#[test]
fn validation_rejects_conditional_fallthrough_edge() {
    let mut program = minimal_program();
    program.main.chunk = vec![
        encode_abx(OpCode::Jump.as_u8(), 0, 2),
        encode_abc(OpCode::Return.as_u8(), 0, 0, 0),
        encode_abx(OpCode::JumpIfFalse.as_u8(), 0, 1),
        encode_abx(OpCode::LoadConst.as_u8(), 0, 0),
    ];
    program.main.line_info = vec![1; 4];

    let error = program.validate().unwrap_err().to_string();

    assert!(
        error.contains("reachable path exits without Return"),
        "{error}"
    );
}

#[test]
fn validation_allows_unreachable_trailing_fallthrough() {
    let mut program = minimal_program();
    program.main.chunk = vec![
        encode_abx(OpCode::Jump.as_u8(), 0, 1),
        encode_abc(OpCode::Return.as_u8(), 0, 0, 0),
        encode_abx(OpCode::LoadConst.as_u8(), 0, 0),
    ];
    program.main.line_info = vec![1; 3];

    program.validate().unwrap();
}

#[test]
fn validation_allows_reachable_cycle_without_exit() {
    let mut program = minimal_program();
    program.main.chunk = vec![encode_abx(OpCode::Jump.as_u8(), 0, 0)];
    program.main.line_info = vec![1];

    program.validate().unwrap();
}

#[path = "tests/native_metadata.rs"]
mod native_metadata;
#[test]
fn vm_load_program_materializes_main() {
    let mut vm = VM::new();
    vm.load_program(minimal_program()).unwrap();
    assert_eq!(vm.frames.len(), 1);
    vm.interpret().unwrap();
}

#[test]
fn vm_load_program_preallocates_program_global_slots() {
    let mut program = minimal_program();
    program.main.max_slots = 1;
    program.main.chunk = vec![
        encode_abx(OpCode::DefGlobalVar.as_u8(), 0, 20),
        encode_abc(OpCode::Return.as_u8(), 0, 0, 0),
    ];
    program.main.line_info = vec![7; 2];

    let mut vm = VM::new();
    vm.load_program(program).unwrap();

    assert_eq!(vm.globals.len(), 21);
}

#[test]
fn preallocated_global_is_undefined_until_definition_executes() {
    let mut program = minimal_program();
    program.main.max_slots = 1;
    program.main.chunk = vec![
        encode_abx(OpCode::GetGlobal.as_u8(), 0, 20),
        encode_abc(OpCode::Return.as_u8(), 0, 1, 0),
    ];
    program.main.line_info = vec![7; 2];
    program.debug_symbols.insert(20, "future".to_string());

    let mut vm = VM::new();
    vm.load_program(program).unwrap();
    let error = vm.interpret().unwrap_err().to_string();

    assert!(error.contains("undefined global"), "{error}");
    assert!(error.contains("'future'"), "{error}");
}
