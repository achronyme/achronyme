use std::collections::HashMap;
use std::fmt;

use memory::{FieldElement, Heap, ProofObject, Value};

use crate::error::RuntimeError;
use crate::opcode::instruction::{decode_a, decode_bx};

use super::stack::StackOps;
use super::vm::VM;

/// Result of executing a `prove { }` block.
pub enum ProveResult {
    /// Verify-only mode (proof generation not requested)
    VerifiedOnly,
    /// Groth16 proof generated
    Proof {
        proof_json: String,
        public_json: String,
        vkey_json: String,
    },
}

/// Typed error for prove block failures, categorized by pipeline phase.
#[derive(Debug, Clone, PartialEq)]
pub enum ProveError {
    /// IR lowering failed (parsing / AST → IR conversion)
    IrLowering(String),
    /// Constraint compilation failed (IR → R1CS/Plonkish)
    Compilation(String),
    /// Constraint verification failed
    Verification(String),
    /// Proof generation failed (Groth16 / halo2)
    ProofGeneration(String),
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProveError::IrLowering(msg) => write!(f, "IR lowering: {msg}"),
            ProveError::Compilation(msg) => write!(f, "compilation: {msg}"),
            ProveError::Verification(msg) => write!(f, "verification: {msg}"),
            ProveError::ProofGeneration(msg) => write!(f, "proof generation: {msg}"),
        }
    }
}

impl std::error::Error for ProveError {}

/// Trait for handling `prove { }` blocks at runtime.
///
/// The VM calls this when it encounters a `Prove` opcode.
/// The implementation receives serialized ProveIR bytes (compiled at
/// compile time) and scope values for captures and inputs.
pub trait ProveHandler {
    fn execute_prove_ir(
        &self,
        prove_ir_bytes: &[u8],
        scope_values: &HashMap<String, FieldElement>,
    ) -> Result<ProveResult, ProveError>;
}

/// Trait for handling `verify_proof()` calls at runtime.
///
/// The VM calls this when the `verify_proof` native is invoked.
/// The implementation is responsible for deserializing the proof JSON
/// and running the verification algorithm.
pub trait VerifyHandler {
    fn verify_proof(&self, proof: &memory::ProofObject) -> Result<bool, String>;
}

/// Convert a VM `Value` to a `FieldElement` for prove block capture.
///
/// Supports:
/// - `field(...)` values → direct copy
/// - integer values → `FieldElement::from_i64`
/// - everything else → `None`
pub fn value_to_field_element(heap: &Heap, val: Value) -> Option<FieldElement> {
    if val.is_field() {
        let handle = val.as_handle()?;
        heap.get_field(handle).copied()
    } else if val.is_int() {
        let i = val.as_int()?;
        Some(FieldElement::from_i64(i))
    } else {
        None
    }
}

impl VM {
    /// Handle the `Prove` opcode: extract capture map + ProveIR bytes, delegate to handler.
    pub fn handle_prove(
        &mut self,
        instruction: u32,
        base: usize,
        closure_idx: u32,
    ) -> Result<(), RuntimeError> {
        // 0. Check handler is configured before doing any work
        if self.prove_handler.is_none() {
            return Err(RuntimeError::ProveHandlerNotConfigured);
        }

        let a = decode_a(instruction) as usize;
        let bx = decode_bx(instruction) as usize;

        // 1. Get the ProveIR bytes from the constant pool
        let prove_ir_bytes = {
            let closure = self
                .heap
                .get_closure(closure_idx)
                .ok_or(RuntimeError::FunctionNotFound)?;
            let func = self
                .heap
                .get_function(closure.function)
                .ok_or(RuntimeError::FunctionNotFound)?;
            let val = func
                .constants
                .get(bx)
                .ok_or(RuntimeError::out_of_bounds("prove ir constant"))?;
            let handle = val.as_handle().ok_or(RuntimeError::type_mismatch(
                "prove constant not a bytes handle",
            ))?;
            self.heap
                .get_bytes(handle)
                .cloned()
                .ok_or(RuntimeError::stale_heap("Bytes", "prove IR"))?
        };

        // 2. Read the capture map from R[A]
        let map_val = self.get_reg(base, a)?;
        let map_handle = map_val
            .as_handle()
            .ok_or(RuntimeError::type_mismatch("prove capture not a map"))?;

        let scope_values = {
            let map = self
                .heap
                .get_map(map_handle)
                .ok_or(RuntimeError::stale_heap("Map", "prove capture"))?;

            // Process entries in deterministic key order and reject any
            // collision between a list's expanded element key `{key}_{i}`
            // and another scalar/expanded key instead of letting HashMap
            // iteration order silently pick a winner.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);

            let mut field_map = HashMap::new();
            for (key, val) in entries {
                if val.is_list() {
                    // Expand list elements into individual scalar captures:
                    // "path" → [a, b] becomes "path_0" → a, "path_1" → b
                    let list_handle = val.as_handle().ok_or_else(|| {
                        RuntimeError::type_mismatch(format!(
                            "prove: `{key}` is a list but has no valid handle"
                        ))
                    })?;
                    let elements: Vec<Value> = self
                        .heap
                        .get_list(list_handle)
                        .ok_or_else(|| {
                            RuntimeError::type_mismatch(format!(
                                "prove: `{key}` list data missing from heap"
                            ))
                        })?
                        .to_vec();
                    for (i, elem) in elements.iter().enumerate() {
                        let fe = value_to_field_element(&self.heap, *elem).ok_or_else(|| {
                            RuntimeError::type_mismatch(format!(
                                "prove: element `{key}[{i}]` is not a numeric/field type"
                            ))
                        })?;
                        let elem_key = format!("{key}_{i}");
                        if field_map.insert(elem_key.clone(), fe).is_some() {
                            return Err(RuntimeError::prove_block_failed(
                                ProveError::IrLowering(format!(
                                    "capture name collision: `{elem_key}` collides with element `{key}[{i}]`"
                                )),
                            ));
                        }
                    }
                } else {
                    let fe = value_to_field_element(&self.heap, *val).ok_or_else(|| {
                        RuntimeError::type_mismatch(format!(
                            "prove: variable `{key}` is not a numeric/field type"
                        ))
                    })?;
                    if field_map.insert(key.clone(), fe).is_some() {
                        return Err(RuntimeError::prove_block_failed(
                            ProveError::IrLowering(format!(
                                "capture name collision: scalar `{key}` collides with an expanded array element"
                            )),
                        ));
                    }
                }
            }
            field_map
        };

        // 3. Delegate to the handler
        let handler = self
            .prove_handler
            .as_ref()
            .ok_or(RuntimeError::ProveHandlerNotConfigured)?;

        let result = handler
            .execute_prove_ir(&prove_ir_bytes, &scope_values)
            .map_err(RuntimeError::prove_block_failed)?;

        // 4. Set result based on handler response
        match result {
            ProveResult::VerifiedOnly => {
                self.set_reg(base, a, Value::nil())?;
            }
            ProveResult::Proof {
                proof_json,
                public_json,
                vkey_json,
            } => {
                let obj = ProofObject {
                    proof_json,
                    public_json,
                    vkey_json,
                };
                let handle = self.heap.alloc_proof(obj)?;
                self.set_reg(base, a, Value::proof(handle))?;
            }
        }

        Ok(())
    }
}
