//! # `ir-forge` — Circuit IR front-half
//!
//! This crate holds the ProveIR layer and its lowering infrastructure.
//!
//! ## Layout
//!
//! - `error` — `ProveIrError`
//! - `types` — ProveIR AST (`CircuitExpr`, `CircuitNode`, `ProveIR`, ...)
//! - `capture`, `circom_interop` — capture defs and circom dispatch types
//! - `ast_lower` — `ProveIrCompiler` and outer scope (language → ProveIR)
//! - `instantiate` — ProveIR → flat SSA: `ProveIR::instantiate`
//!   (materialized `IrProgram`) and `ProveIR::instantiate_sink`
//!   (streaming [`SinkBundle`]), both interning directly into
//!   `ir_core::intern`
//! - `extended` / `extended_program` — `ExtendedInstruction<F>`,
//!   `ExtendedIrProgram<F>`: the rolled (pre-interner) shape of the
//!   instantiate walk, observable through `test_utils`

pub mod ast_lower;
pub mod capture;
pub mod circom_interop;
pub mod error;
pub mod extended;
pub mod extended_program;
pub mod flat_names;
pub mod instantiate;
pub mod module_loader;
pub mod resolver_adapter;
pub mod suggest;
pub mod types;

#[cfg(any(test, feature = "test-support"))]
pub mod test_utils;

pub use ast_lower::{OuterResolverState, OuterScope, OuterScopeEntry, ProveIrCompiler};
pub use circom_interop::{
    CircomCallable, CircomDispatchError, CircomInputLayout, CircomInstantiation,
    CircomLibraryHandle, CircomTemplateOutput, CircomTemplateSignature,
};
pub use error::{CircomDispatchErrorKind, ProveIrError};
pub use extended::{ExtendedInstruction, TemplateId};
pub use extended_program::ExtendedIrProgram;
pub use instantiate::{DirectLowerError, InstantiateError, SinkBundle};
pub use types::{
    ArraySize, CaptureArrayDef, CaptureDef, CaptureUsage, CircuitBinOp, CircuitBoolOp,
    CircuitCmpOp, CircuitExpr, CircuitNode, CircuitUnaryOp, FieldConst, ForRange, ProveIR,
    ProveInputDecl,
};
