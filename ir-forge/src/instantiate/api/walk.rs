use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use memory::{FieldBackend, FieldElement};
use rustc_hash::{FxHashMap, FxHashSet};

#[cfg(any(test, feature = "test-support"))]
use ir_core::IrProgram;
use ir_core::{SsaVar, Visibility};

use super::super::{InstEnvValue, Instantiator, InstrSink};
use crate::error::ProveIrError;
#[cfg(any(test, feature = "test-support"))]
use crate::extended::ExtendedInstruction;
#[cfg(any(test, feature = "test-support"))]
use crate::extended_program::ExtendedIrProgram;
use crate::types::ProveIR;

/// Shared body of every entry point. Builds an `Instantiator`
/// holding the caller-provided `sink`, runs validate + declare +
/// emit, and lets the sink drop at scope end so the caller's borrowed
/// state is once again exclusively borrowed for assembly into the
/// return value. Returns the walk's [`ir_core::SlotCatalog`] when
/// `use_slot_catalog` is set.
pub(super) fn run_walk<'a, F: FieldBackend>(
    prove_ir: &'a ProveIR,
    captures: &HashMap<String, FieldElement<F>>,
    sink: Box<dyn InstrSink<F> + 'a>,
    output_names: Option<&HashSet<String>>,
    use_slot_catalog: bool,
) -> Result<Option<ir_core::SlotCatalog>, ProveIrError> {
    let mut inst = Instantiator {
        sink,
        env: FxHashMap::default(),
        root_children: FxHashMap::default(),
        comp_stack: Vec::new(),
        active_depth: 0,
        slot_catalog: use_slot_catalog.then(ir_core::SlotCatalog::new),
        captures: captures
            .iter()
            .map(|(name, value)| (name.clone(), *value))
            .collect(),
        input_array_lens: FxHashMap::default(),
        current_span: None,
        output_pub_vars: FxHashMap::default(),
        has_dotted_output_pub: false,
        const_cache: FxHashMap::default(),
        const_values: FxHashMap::default(),
        proven_bool: FxHashSet::default(),
        component_bodies: &prove_ir.component_bodies,
    };

    // 1. Validate all required captures are provided
    inst.validate_captures(prove_ir)?;

    // 2. Declare public inputs. For Circom-frontend callers (output_names
    //    is Some), record element-level SSA vars for outputs so body
    //    nodes reuse them instead of creating duplicate witness wires.
    //    `declared_inputs` spans public and witness inputs: no two of
    //    them may claim the same flattened name.
    let mut declared_inputs = crate::flat_names::FlatNameRegistry::new();
    for input in &prove_ir.public_inputs {
        inst.declare_input(input, Visibility::Public, &mut declared_inputs)?;
        if let Some(array_size) = &input.array_size {
            let size = inst.resolve_array_size(array_size)?;
            inst.input_array_lens.insert(input.name.as_str(), size);
        }

        if let Some(outputs) = output_names {
            if outputs.contains(&input.name) {
                match &input.array_size {
                    Some(array_size) => {
                        let size = inst.resolve_array_size(array_size)?;
                        for i in 0..size {
                            let elem_name = format!("{}_{i}", input.name);
                            if let Some(InstEnvValue::Scalar(v)) = inst.env.get(elem_name.as_str())
                            {
                                if elem_name.contains('.') {
                                    inst.has_dotted_output_pub = true;
                                }
                                inst.output_pub_vars.insert(elem_name, *v);
                            }
                        }
                    }
                    None => {
                        if let Some(InstEnvValue::Scalar(v)) = inst.env.get(input.name.as_str()) {
                            if input.name.contains('.') {
                                inst.has_dotted_output_pub = true;
                            }
                            inst.output_pub_vars.insert(input.name.clone(), *v);
                        }
                    }
                }
            }
        }
    }

    // 3. Declare witness inputs
    for input in &prove_ir.witness_inputs {
        inst.declare_input(input, Visibility::Witness, &mut declared_inputs)?;
        if let Some(array_size) = &input.array_size {
            let size = inst.resolve_array_size(array_size)?;
            inst.input_array_lens.insert(input.name.as_str(), size);
        }
    }

    // 4. Declare captures as circuit inputs or inline constants
    for cap in &prove_ir.captures {
        inst.declare_capture(cap)?;
    }

    // 4b. Reconstruct array env entries from capture_arrays.
    //     Individual element captures (path_0, path_1) were declared above;
    //     now assemble them into InstEnvValue::Array so array-consuming
    //     constructs (e.g. merkle_verify) can resolve the array by name.
    for arr in &prove_ir.capture_arrays {
        let elem_vars: Vec<SsaVar> = (0..arr.size)
            .map(|i| {
                let elem_name = format!("{}_{i}", arr.name);
                match inst.env.get(elem_name.as_str()) {
                    Some(InstEnvValue::Scalar(v)) => Ok(*v),
                    _ => Err(ProveIrError::UnsupportedOperation {
                        description: format!(
                            "missing array element capture `{elem_name}` for array `{}`",
                            arr.name
                        ),
                        span: None,
                    }),
                }
            })
            .collect::<Result<_, _>>()?;
        inst.env.insert(
            Cow::Borrowed(arr.name.as_str()),
            InstEnvValue::Array(elem_vars),
        );
    }

    // 5. Emit all body nodes
    for node in &prove_ir.body {
        inst.emit_node(node)?;
    }

    // `inst` (and the sink it owns) drops here, releasing the
    // borrow on the caller's state.
    Ok(inst.slot_catalog)
}

#[cfg(any(test, feature = "test-support"))]
/// Assemble the `ExtendedSink`'s output (a body Vec + a metadata
/// IrProgram skeleton) into a single [`ExtendedIrProgram<F>`].
pub(super) fn assemble_extended<F: FieldBackend>(
    body: Vec<ExtendedInstruction<F>>,
    metadata: IrProgram<F>,
) -> ExtendedIrProgram<F> {
    ExtendedIrProgram {
        body,
        next_var: metadata.next_var,
        var_names: metadata.var_names,
        var_types: metadata.var_types,
        input_spans: metadata.input_spans,
    }
}
