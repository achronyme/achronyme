//! Hash-consing interner: the SSA node vocabulary ([`NodeId`],
//! [`InstructionKind`]), the [`NodeInterner`] itself, and the
//! [`IrSink`] / [`InterningSink`] emission surface the ProveIR
//! instantiate walk feeds.
//!
//! - `node` / `kind` — [`NodeId`], [`NodeIdGen`] and the
//!   [`InstructionKind<F>`] mirror of [`crate::Instruction<F>`] keyed
//!   by `NodeId` instead of `SsaVar`.
//! - `key` — `NodeKey<F>` structural keys for pure nodes.
//! - `effect` — the `SideEffect` / `EffectId` side-channel (never
//!   deduplicated).
//! - `span` — the span-list policy.
//! - `interner` — the `NodeInterner` (eager and streaming-window
//!   storage strategies).
//! - `events` / `materialize` — emission-order replay, either as
//!   borrowed events or as a flat `Vec<InstructionKind<F>>`.
//! - `ir_sink` / `interning_sink` — the emission trait and its
//!   hash-consing implementation.
//! - `bridge` — conversion back to [`crate::Instruction<F>`] and the
//!   interner → `Vec<Instruction<F>>` flatteners.

pub mod bridge;
pub mod effect;
pub mod events;
pub mod hash;
pub mod interner;
pub mod interning_sink;
pub mod ir_sink;
pub mod key;
pub mod kind;
pub mod materialize;
pub mod node;
pub mod span;

pub use crate::slot_catalog::SlotId;
pub use crate::types::Visibility;
pub use bridge::{
    instruction_from_kind, instruction_from_kind_owned, materialize_interner,
    materialize_interner_with_catalog, materialize_interning_sink, ssa_var_from_node_id,
};
pub use effect::{EffectId, SideEffect};
pub use events::{EmissionEvent, EmissionEventRef, IntoEmissionEvents};
pub use hash::{deterministic_hash, DeterministicBuildHasher};
pub use interner::{NodeInterner, NodeMeta};
pub use interning_sink::InterningSink;
pub use ir_sink::IrSink;
pub use key::NodeKey;
pub use kind::{InstructionKind, WitnessCallBody};
pub use node::{NodeId, NodeIdGen};
pub use span::{SpanList, SpanRange, SPAN_LIST_CAP};
