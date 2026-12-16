//! Bridge from the interner-side [`InstructionKind<F>`] back to the
//! canonical [`Instruction<F>`], plus the flatteners that turn a
//! populated [`NodeInterner`] / [`InterningSink`] into the
//! `Vec<Instruction<F>>` the backends consume.
//!
//! ## Conversion shape
//!
//! Every `InstructionKind<F>` variant has a 1:1 counterpart in
//! `Instruction<F>` by name and field layout. The only non-trivial bit
//! is [`NodeId`] -> [`SsaVar`]: `NodeId` is a `NonZeroU64` one-based
//! handle with a zero-based `index()` accessor, while `SsaVar` is a
//! plain `u64` newtype. Converting via `SsaVar(id.index() as u64)`
//! maps the interner's insertion order directly onto the SSA var
//! numbering the backend expects.
//!
//! [`Instruction<F>`]: crate::Instruction
//! [`InstructionKind<F>`]: crate::intern::InstructionKind
//! [`NodeId`]: crate::intern::NodeId
//! [`NodeInterner`]: crate::intern::NodeInterner
//! [`InterningSink`]: crate::intern::InterningSink
//! [`SsaVar`]: crate::SsaVar

mod by_ref;
mod materialize;
mod owned;
mod shared;

pub use by_ref::instruction_from_kind;
pub use materialize::{
    materialize_interner, materialize_interner_with_catalog, materialize_interning_sink,
};
pub use owned::instruction_from_kind_owned;
pub use shared::ssa_var_from_node_id;

#[cfg(test)]
mod tests;
