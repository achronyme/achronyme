use std::mem::size_of;
use std::ptr;

use memory::Value;

use crate::{RuntimeError, VM};

use super::{
    runtime_api, RuntimeCapabilities, RuntimeContext, ERROR_DIVISION_BY_ZERO, RUNTIME_ABI_SIZE,
    RUNTIME_ABI_VERSION, STATUS_INVALID_ARGUMENT, STATUS_OK, STATUS_RUNTIME_ERROR,
};
use crate::opcode::instruction::{encode_abc, encode_abx};
use crate::{CompiledProgram, OpCode};
use memory::field::PrimeId;
use memory::Function;
use std::collections::HashMap;

mod panic_boundary;
mod poll;
mod runtime_calls;
mod specializations;

#[test]
fn runtime_api_header_is_self_describing() {
    let api = runtime_api();
    assert_eq!(api.magic, *b"AKRTABI\0");
    assert_eq!(api.abi_version, 7);
    assert_eq!(api.abi_version, RUNTIME_ABI_VERSION);
    assert_eq!(api.struct_size as usize, size_of::<super::RuntimeApi>());
    assert_eq!(api.struct_size, RUNTIME_ABI_SIZE);
    // 24-byte header plus 17 runtime entry points; no retired task slots.
    assert_eq!(size_of::<super::RuntimeApi>(), 24 + 17 * size_of::<usize>());
    assert!(api.capabilities.contains(RuntimeCapabilities::CORE));
    // Bit 14 (former structured-task service) is retired and never advertised.
    assert_eq!(api.capabilities, RuntimeCapabilities::LLVM_TIER2);
    assert_eq!(api.capabilities.bits() & (1 << 14), 0);

    for capabilities in [
        RuntimeCapabilities::CORE,
        RuntimeCapabilities::LLVM_BASELINE,
        RuntimeCapabilities::LLVM_TIER1,
        RuntimeCapabilities::LLVM_TIER1 | RuntimeCapabilities::FAST_POLL,
        RuntimeCapabilities::LLVM_TIER2,
    ] {
        assert_eq!(
            api.validate(RUNTIME_ABI_VERSION, RUNTIME_ABI_SIZE, capabilities),
            Ok(())
        );
    }
}

#[test]
fn runtime_api_validation_requires_the_exact_version() {
    let api = runtime_api();
    // Artifacts built against the append-only V1..V6 tables, an unversioned
    // requirement, and a future V8 must all fail against the V7 table.
    for required in [0u32, 1, 2, 3, 4, 5, 6, RUNTIME_ABI_VERSION + 1] {
        assert_eq!(
            api.validate(required, RUNTIME_ABI_SIZE, RuntimeCapabilities::CORE),
            Err(super::RuntimeAbiError::Version {
                required,
                provided: RUNTIME_ABI_VERSION,
            }),
            "required version {required}"
        );
    }

    // A table advertising any other version does not satisfy a V7 artifact.
    for provided in [1u32, 5, 6, RUNTIME_ABI_VERSION + 1] {
        let mut other = *api;
        other.abi_version = provided;
        assert!(matches!(
            other.validate(
                RUNTIME_ABI_VERSION,
                RUNTIME_ABI_SIZE,
                RuntimeCapabilities::CORE
            ),
            Err(super::RuntimeAbiError::Version { .. })
        ));
    }
}

#[test]
fn runtime_api_validation_requires_the_exact_table_size() {
    let api = runtime_api();
    let pointer = size_of::<usize>() as u32;

    // The former V6 table carried four extra task slots; shorter prefixes
    // were V1..V5. None of those sizes describe the fixed V7 layout.
    for required in [
        0,
        RUNTIME_ABI_SIZE - pointer,
        RUNTIME_ABI_SIZE + 4 * pointer,
    ] {
        assert_eq!(
            api.validate(RUNTIME_ABI_VERSION, required, RuntimeCapabilities::CORE),
            Err(super::RuntimeAbiError::TableSize {
                required,
                provided: RUNTIME_ABI_SIZE,
            }),
            "required size {required}"
        );
    }

    let mut too_small = *api;
    too_small.struct_size = RUNTIME_ABI_SIZE - pointer;
    assert!(matches!(
        too_small.validate(
            RUNTIME_ABI_VERSION,
            RUNTIME_ABI_SIZE,
            RuntimeCapabilities::CORE
        ),
        Err(super::RuntimeAbiError::TableSize { .. })
    ));
}

#[test]
fn runtime_api_validation_rejects_missing_capabilities_and_bad_magic() {
    let api = runtime_api();

    let mut baseline_only = *api;
    baseline_only.capabilities = RuntimeCapabilities::LLVM_BASELINE;
    assert!(matches!(
        baseline_only.validate(
            RUNTIME_ABI_VERSION,
            RUNTIME_ABI_SIZE,
            RuntimeCapabilities::LLVM_TIER1,
        ),
        Err(super::RuntimeAbiError::Capabilities { .. })
    ));

    // The retired structured-task capability can never be satisfied.
    assert!(matches!(
        api.validate(
            RUNTIME_ABI_VERSION,
            RUNTIME_ABI_SIZE,
            RuntimeCapabilities::from_bits(RuntimeCapabilities::LLVM_TIER2.bits() | (1 << 14)),
        ),
        Err(super::RuntimeAbiError::Capabilities { .. })
    ));

    let mut bad_magic = *api;
    bad_magic.magic = *b"AKRTABI\x01";
    assert_eq!(
        bad_magic.validate(
            RUNTIME_ABI_VERSION,
            RUNTIME_ABI_SIZE,
            RuntimeCapabilities::CORE
        ),
        Err(super::RuntimeAbiError::InvalidMagic)
    );
}

#[test]
fn register_window_returns_a_stable_checked_stack_pointer() {
    let mut vm = VM::new();
    let expected = unsafe { vm.stack.as_mut_ptr().add(4).cast::<u64>() };
    let value = Value::int(29);

    {
        let mut context = RuntimeContext::new(&mut vm);
        let opaque = context.as_opaque();
        let mut first = ptr::null_mut();
        let mut second = ptr::null_mut();

        assert_eq!(
            unsafe { (runtime_api().register_window)(opaque, 4, 3, &mut first) },
            STATUS_OK
        );
        assert_eq!(
            unsafe { (runtime_api().register_window)(opaque, 4, 3, &mut second) },
            STATUS_OK
        );
        assert_eq!(first, expected);
        assert_eq!(second, first);
        unsafe { first.add(1).write(value.to_abi_bits()) };
        context.finish(STATUS_OK).unwrap();
    }

    assert_eq!(vm.stack[5], value);
}

#[test]
fn execution_window_returns_stable_registers_and_global_entries() {
    let mut vm = VM::new();
    let expected_registers = unsafe { vm.stack.as_mut_ptr().add(4).cast::<u64>() };
    let expected_globals = vm.globals.as_mut_ptr().cast();
    let expected_global_count = vm.globals.len() as u32;

    let mut context = RuntimeContext::new(&mut vm);
    let mut registers = ptr::null_mut();
    let mut globals = ptr::null_mut();
    let mut global_count = 0;
    assert_eq!(
        unsafe {
            (runtime_api().execution_window)(
                context.as_opaque(),
                4,
                3,
                &mut registers,
                &mut globals,
                &mut global_count,
            )
        },
        STATUS_OK
    );

    assert_eq!(registers, expected_registers);
    assert_eq!(globals, expected_globals);
    assert_eq!(global_count, expected_global_count);
}

#[test]
fn register_window_rejects_null_and_out_of_bounds_requests() {
    let mut vm = VM::new();
    let error = {
        let mut context = RuntimeContext::new(&mut vm);
        let mut output = ptr::null_mut();
        let status = unsafe {
            (runtime_api().register_window)(context.as_opaque(), u32::MAX, 2, &mut output)
        };
        assert_eq!(status, STATUS_RUNTIME_ERROR);
        context.finish(status).unwrap_err()
    };
    assert!(matches!(error, RuntimeError::OutOfBounds(_)));

    let mut vm = VM::new();
    let mut context = RuntimeContext::new(&mut vm);
    assert_eq!(
        unsafe { (runtime_api().register_window)(context.as_opaque(), 0, 1, ptr::null_mut()) },
        STATUS_INVALID_ARGUMENT
    );
}

#[test]
fn register_helpers_round_trip_canonical_values() {
    let mut vm = VM::new();
    let value = Value::int(-17);
    let status;
    let loaded;
    {
        let mut context = RuntimeContext::new(&mut vm);
        let opaque = context.as_opaque();
        status = unsafe { (runtime_api().store_register)(opaque, 4, 3, value.to_abi_bits()) };
        let mut bits = 0;
        assert_eq!(
            unsafe { (runtime_api().load_register)(opaque, 4, 3, &mut bits) },
            STATUS_OK
        );
        loaded = Value::from_abi_bits(bits).unwrap();
        context.finish(status).unwrap();
    }

    assert_eq!(status, STATUS_OK);
    assert_eq!(loaded, value);
    assert_eq!(vm.stack[7], value);
}

#[test]
fn register_helpers_reject_invalid_input() {
    let mut vm = VM::new();
    let error = {
        let mut context = RuntimeContext::new(&mut vm);
        let status =
            unsafe { (runtime_api().store_register)(context.as_opaque(), 0, 0, (1u64 << 60) | 1) };
        assert_eq!(status, STATUS_RUNTIME_ERROR);
        context.finish(status).unwrap_err()
    };
    assert!(matches!(error, RuntimeError::InvalidOperand));

    let mut bits = 0;
    assert_eq!(
        unsafe { (runtime_api().load_register)(ptr::null_mut(), 0, 0, &mut bits) },
        STATUS_INVALID_ARGUMENT
    );
}

#[test]
fn raise_error_preserves_runtime_error_kind() {
    let mut vm = VM::new();
    let error = {
        let mut context = RuntimeContext::new(&mut vm);
        let status =
            unsafe { (runtime_api().raise_error)(context.as_opaque(), ERROR_DIVISION_BY_ZERO) };
        assert_eq!(status, STATUS_RUNTIME_ERROR);
        context.finish(status).unwrap_err()
    };
    assert!(matches!(error, RuntimeError::DivisionByZero));
}

#[test]
fn interpreter_bailout_resumes_at_exact_instruction_without_double_fuel() {
    let program = CompiledProgram::new(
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
            chunk: vec![
                encode_abx(OpCode::LoadConst.as_u8(), 0, 0),
                encode_abc(OpCode::Return.as_u8(), 0, 1, 0),
            ],
            constants: vec![Value::int(7)],
            upvalue_info: Vec::new(),
            line_info: vec![1, 2],
        },
        HashMap::new(),
    );
    let mut vm = VM::new();
    vm.load_program(program).unwrap();
    vm.stack[0] = Value::int(7);
    vm.instruction_budget = 1;

    let bailout_ip;
    let mut output = 0;
    {
        let mut context = RuntimeContext::new(&mut vm);
        let status =
            unsafe { (runtime_api().interpreter_bailout)(context.as_opaque(), 0, 1, &mut output) };
        assert_eq!(status, super::STATUS_INTERPRETER_COMPLETED);
        bailout_ip = context.bailout_ip();
        context.finish(status).unwrap();
    }

    assert_eq!(bailout_ip, Some(1));
    assert_eq!(vm.instruction_budget, 0);
    assert!(vm.frames.is_empty());
    assert_eq!(vm.last_result.as_int(), Some(7));
    assert_eq!(Value::from_abi_bits(output), Some(Value::int(7)));
}
