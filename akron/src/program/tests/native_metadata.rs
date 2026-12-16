use super::*;

#[test]
fn capabilities_detect_verify_proof_global_usage() {
    let registry = resolve::BuiltinRegistry::default();
    let verify_index = registry
        .lookup("verify_proof")
        .and_then(|entry| entry.vm_fn)
        .unwrap()
        .as_u32() as u16;
    let mut program = minimal_program();
    program.main.chunk = vec![
        encode_abx(OpCode::GetGlobal.as_u8(), 0, verify_index),
        encode_abc(OpCode::Return.as_u8(), 0, 1, 0),
    ];
    program.main.line_info = vec![1; 2];

    assert!(program
        .derived_capabilities()
        .contains(ProgramCapabilities::VERIFY));
}

#[test]
fn executable_roundtrip_preserves_verify_capability() {
    let registry = resolve::BuiltinRegistry::default();
    let verify_index = registry
        .lookup("verify_proof")
        .and_then(|entry| entry.vm_fn)
        .unwrap()
        .as_u32() as u16;
    let mut program = minimal_program();
    program.main.chunk = vec![
        encode_abx(OpCode::GetGlobal.as_u8(), 0, verify_index),
        encode_abc(OpCode::Return.as_u8(), 0, 1, 0),
    ];
    program.main.line_info = vec![1; 2];
    program.capabilities = program.derived_capabilities();
    let mut bytes = Vec::new();
    program.write_executable(&mut bytes).unwrap();

    let decoded = CompiledProgram::read_executable(&mut bytes.as_slice()).unwrap();

    assert!(decoded.capabilities.contains(ProgramCapabilities::VERIFY));
}

#[test]
fn generic_user_call_does_not_request_native_authority() {
    let mut program = minimal_program();
    program.functions.push(Function {
        name: "pure".to_string(),
        arity: 0,
        max_slots: 1,
        chunk: vec![encode_abc(OpCode::Return.as_u8(), 0, 0, 0)],
        constants: Vec::new(),
        upvalue_info: Vec::new(),
        line_info: vec![1],
    });
    program.main.max_slots = 2;
    program.main.chunk = vec![
        encode_abx(OpCode::Closure.as_u8(), 0, 0),
        encode_abc(OpCode::Call.as_u8(), 1, 0, 0),
        encode_abc(OpCode::Return.as_u8(), 1, 1, 0),
    ];
    program.main.line_info = vec![1; 3];

    assert!(!program
        .derived_capabilities()
        .contains(ProgramCapabilities::NATIVE_CALLS));
}

#[test]
fn registered_file_native_derives_precise_capability() {
    let mut program = minimal_program();
    let native_index = first_extra_native_index();
    program.register_extra_natives(
        native_index,
        &[NativeMeta {
            name: "read_file",
            arity: 1,
            effects: EffectSet::IO_FILE,
            capabilities: CapabilitySet::FILE_READ,
        }],
    );
    program.main.max_slots = 2;
    program.main.chunk = vec![
        encode_abx(OpCode::GetGlobal.as_u8(), 0, native_index),
        encode_abc(OpCode::Call.as_u8(), 1, 0, 0),
        encode_abc(OpCode::Return.as_u8(), 1, 1, 0),
    ];
    program.main.line_info = vec![1; 3];

    let capabilities = program.derived_capabilities();
    assert!(capabilities.contains(ProgramCapabilities::NATIVE_CALLS));
    assert!(capabilities.contains(ProgramCapabilities::FILE_IO));
}

#[test]
fn requested_effects_and_host_capabilities_ignore_unused_natives() {
    let mut program = minimal_program();
    program.main.max_slots = 1;
    program.main.chunk = vec![
        encode_abx(OpCode::GetGlobal.as_u8(), 0, 4),
        encode_abc(OpCode::Return.as_u8(), 0, 1, 0),
    ];
    program.native_metadata.insert(
        4,
        ProgramNativeMetadata {
            effects: EffectSet::IO_FILE,
            capabilities: CapabilitySet::FILE_READ,
        },
    );
    program.native_metadata.insert(
        5,
        ProgramNativeMetadata {
            effects: EffectSet::IO_RANDOM,
            capabilities: CapabilitySet::RANDOM,
        },
    );

    assert_eq!(program.requested_effects(), EffectSet::IO_FILE);
    assert_eq!(
        program.requested_host_capabilities(),
        CapabilitySet::FILE_READ
    );
}

#[test]
fn executable_roundtrip_preserves_extra_native_metadata() {
    let mut program = minimal_program();
    let native_index = first_extra_native_index();
    program.register_extra_natives(
        native_index,
        &[NativeMeta {
            name: "read_file",
            arity: 1,
            effects: EffectSet::IO_FILE,
            capabilities: CapabilitySet::FILE_READ,
        }],
    );
    program.main.max_slots = 1;
    program.main.chunk = vec![
        encode_abx(OpCode::GetGlobal.as_u8(), 0, native_index),
        encode_abc(OpCode::Return.as_u8(), 0, 1, 0),
    ];
    program.main.line_info = vec![1; 2];
    program.capabilities = program.derived_capabilities();

    let mut bytes = Vec::new();
    program.write_executable(&mut bytes).unwrap();
    let decoded = CompiledProgram::read_executable(&mut bytes.as_slice()).unwrap();

    assert_eq!(decoded.native_metadata, program.native_metadata);
    assert!(decoded.capabilities.contains(ProgramCapabilities::FILE_IO));
}

#[test]
fn retired_structured_concurrency_opcodes_are_rejected() {
    for byte in 70u8..=77 {
        assert_eq!(OpCode::from_u8(byte), None, "opcode {byte}");

        let mut program = minimal_program();
        program.main.chunk = vec![
            encode_abc(byte, 0, 0, 0),
            encode_abc(OpCode::Return.as_u8(), 0, 0, 0),
        ];
        program.main.line_info = vec![1; 2];

        let error = program.validate().unwrap_err().to_string();
        assert!(error.contains("unknown opcode"), "opcode {byte}: {error}");

        let mut vm = VM::new();
        assert!(vm.load_program(program).is_err(), "opcode {byte}");
    }
}

#[test]
fn retired_program_capability_bits_are_rejected() {
    // Bit 5 was the structured-task service; bit 6 was network I/O.
    for bit in [5u32, 6] {
        assert_eq!(ProgramCapabilities::from_bits(1 << bit), None, "bit {bit}");

        let mut bytes = Vec::new();
        minimal_program().write_executable(&mut bytes).unwrap();
        // Header: "ACH" + version + prime + u16 bytecode version, then the
        // little-endian u64 capability manifest.
        bytes[7] |= 1 << bit;

        let error = CompiledProgram::read_executable(&mut bytes.as_slice())
            .unwrap_err()
            .to_string();
        assert!(error.contains("capabilit"), "bit {bit}: {error}");
    }
    assert!(ProgramCapabilities::from_bits(1 << 7).is_some());
}

#[test]
fn retired_task_effect_bit_in_native_metadata_is_rejected() {
    let mut bytes = Vec::new();
    minimal_program().write_executable(&mut bytes).unwrap();
    // The native metadata table is the final section; each record is
    // exactly u16 index, u32 effects, u32 capabilities.
    let effects = bytes.len() - 8;
    bytes[effects] |= 1;

    let error = CompiledProgram::read_executable(&mut bytes.as_slice())
        .unwrap_err()
        .to_string();
    assert!(error.contains("unknown effect bits"), "{error}");
}

#[test]
fn native_metadata_entries_are_exactly_index_effects_capabilities() {
    let program = minimal_program();
    let mut bytes = Vec::new();
    program.write_executable(&mut bytes).unwrap();

    // Final section: u32 count followed by 10-byte records sorted by index.
    let count = program.native_metadata.len();
    let table = bytes.len() - count * 10;
    assert_eq!(&bytes[table - 4..table], &(count as u32).to_le_bytes());

    let mut indices: Vec<u16> = program.native_metadata.keys().copied().collect();
    indices.sort_unstable();
    for (slot, index) in indices.into_iter().enumerate() {
        let record = &bytes[table + slot * 10..table + (slot + 1) * 10];
        let metadata = program.native_metadata[&index];
        assert_eq!(&record[..2], &index.to_le_bytes());
        assert_eq!(&record[2..6], &metadata.effects.bits().to_le_bytes());
        assert_eq!(&record[6..], &metadata.capabilities.bits().to_le_bytes());
    }
}
