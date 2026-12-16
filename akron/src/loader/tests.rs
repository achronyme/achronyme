use super::*;
use byteorder::{LittleEndian, WriteBytesExt};

use crate::opcode::instruction::encode_abc;
use crate::opcode::OpCode;
use crate::EXECUTABLE_FORMAT_VERSION;
use memory::Function;
use std::collections::HashMap;

fn return_only_program() -> CompiledProgram {
    CompiledProgram::new(
        PrimeId::Bn254,
        Vec::new(),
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
            constants: Vec::new(),
            upvalue_info: Vec::new(),
            line_info: vec![1],
        },
        HashMap::new(),
    )
}

#[test]
fn validate_field_limbs_bn254_zero_ok() {
    assert!(validate_field_limbs([0, 0, 0, 0], PrimeId::Bn254));
}

#[test]
fn validate_field_limbs_bn254_one_ok() {
    assert!(validate_field_limbs([1, 0, 0, 0], PrimeId::Bn254));
}

#[test]
fn validate_field_limbs_bn254_modulus_rejected() {
    // BN254 modulus limbs
    let modulus = [
        0x43e1f593f0000001,
        0x2833e84879b97091,
        0xb85045b68181585d,
        0x30644e72e131a029,
    ];
    assert!(!validate_field_limbs(modulus, PrimeId::Bn254));
}

#[test]
fn validate_field_limbs_bn254_modulus_minus_one_ok() {
    let modulus_minus_1 = [
        0x43e1f593f0000000, // l0 - 1
        0x2833e84879b97091,
        0xb85045b68181585d,
        0x30644e72e131a029,
    ];
    assert!(validate_field_limbs(modulus_minus_1, PrimeId::Bn254));
}

#[test]
fn validate_field_limbs_goldilocks_ok() {
    assert!(validate_field_limbs([42, 0, 0, 0], PrimeId::Goldilocks));
}

#[test]
fn validate_field_limbs_goldilocks_modulus_rejected() {
    // Goldilocks p = 2^64 - 2^32 + 1 = 0xFFFFFFFF00000001
    let p = 0xFFFFFFFF00000001u64;
    assert!(!validate_field_limbs([p, 0, 0, 0], PrimeId::Goldilocks));
}

#[test]
fn validate_field_limbs_goldilocks_nonzero_upper_rejected() {
    // l1 != 0 but l0 < p still exceeds the modulus because total > p.
    assert!(!validate_field_limbs([0, 1, 0, 0], PrimeId::Goldilocks));
}

#[test]
fn current_executable_loads_and_runs() {
    let mut bytes = Vec::new();
    return_only_program().write_executable(&mut bytes).unwrap();
    assert_eq!(bytes[3], EXECUTABLE_FORMAT_VERSION);

    let mut vm = VM::new();
    vm.load_executable(&mut bytes.as_slice()).unwrap();
    vm.interpret().unwrap();
}

#[test]
fn legacy_executable_versions_are_rejected_with_a_recompile_hint() {
    let mut current = Vec::new();
    return_only_program()
        .write_executable(&mut current)
        .unwrap();

    for version in [0x09u8, 0x0A, 0x0B, 0x0C, 0x0D] {
        let mut headers = vec![vec![b'A', b'C', b'H', version]];
        // The pre-canonical 0x0B layout that the removed reader accepted.
        let mut legacy = vec![b'A', b'C', b'H', version];
        legacy.write_u8(PrimeId::Bn254.to_byte()).unwrap();
        legacy.write_u16::<LittleEndian>(1).unwrap();
        for _ in 0..6 {
            legacy.write_u32::<LittleEndian>(0).unwrap();
        }
        legacy.write_u32::<LittleEndian>(1).unwrap();
        legacy
            .write_u32::<LittleEndian>(encode_abc(OpCode::Return.as_u8(), 0, 0, 0))
            .unwrap();
        headers.push(legacy);
        // A current body relabelled with an old version byte.
        let mut relabelled = current.clone();
        relabelled[3] = version;
        headers.push(relabelled);

        for bytes in headers {
            let mut vm = VM::new();
            let error = vm.load_executable(&mut bytes.as_slice()).unwrap_err();
            assert!(
                matches!(error, LoaderError::Format(_)),
                "version 0x{version:02x}: {error}"
            );
            let message = error.to_string();
            assert!(
                message.contains(&format!("0x{version:02x}")),
                "version 0x{version:02x}: {message}"
            );
            assert!(
                message.contains("0x0e"),
                "version 0x{version:02x}: {message}"
            );
            assert!(
                message.contains("recompile"),
                "version 0x{version:02x}: {message}"
            );
            assert!(vm.frames.is_empty(), "rejected image must not touch the VM");
        }
    }
}

#[test]
fn bad_magic_is_rejected() {
    let mut vm = VM::new();
    let error = vm
        .load_executable(&mut b"ELF\x0E".as_slice())
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalid ACHB magic"), "{error}");
}
