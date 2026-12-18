//! ProveIR instantiation: ProveIR template + capture values → IrProgram (flat IR SSA).
//!
//! This is Phase B of the ProveIR pipeline. Given a pre-compiled circuit template
//! and concrete values for all captured variables, it produces an `IrProgram`
//! compatible with the existing optimize → R1CS/Plonkish pipeline.
//!
//! Key operations:
//! - Resolve captures to constants or witness inputs
//! - Unroll for loops (bounds are now concrete)
//! - Expand array declarations (sizes are now concrete)
//! - Flatten the CircuitNode/CircuitExpr tree into a flat `Vec<Instruction>`
//!
//! ## Submodules
//!
//! - [`api`] — public entry points `ProveIR::instantiate`
//!   (materialized `IrProgram`) and `ProveIR::instantiate_sink`
//!   (streaming `SinkBundle`).
//! - [`scaffold`] — setup methods (capture validation, input/capture
//!   declaration, array-size resolution, span-aware emission).
//! - [`stmts`] — `CircuitNode` walker (`emit_node` / `emit_for` / range
//!   loops) plus the compile-time const evaluator (`eval_const_expr`).
//! - [`exprs`] — `CircuitExpr` walker (`emit_expr`) plus expression
//!   family helpers (`resolve_scalar`, `emit_pow`, arrays, bitwise dispatch).
//! - [`bits`] — bitwise expansion (decompose / recompose / shifts /
//!   bitwise binops) and the indexing utilities `extract_const_index`
//!   / `ensure_array_slot` / `extract_const_u32` / `resolve_const_u32`.
//! - [`utils`] — free helpers: `fe_to_u64` / `fe_to_usize`.
//! - [`tests`] — test suite (only compiled under `#[cfg(test)]`).

mod api;
mod bits;
mod exprs;
mod scaffold;
mod sink;
mod stmts;
mod utils;

use std::borrow::Cow;

use diagnostics::SpanRange;
use memory::{FieldBackend, FieldElement};
use rustc_hash::{FxHashMap, FxHashSet};

use ir_core::{IrType, SsaVar};

use crate::types::{CircuitExpr, CircuitNode};

pub use api::{DirectLowerError, InstantiateError, SinkBundle};
#[cfg(any(test, feature = "test-support"))]
pub(super) use sink::ExtendedSink;
pub(super) use sink::InstrSink;

/// Maximum iterations allowed during instantiation (loop unrolling).
/// The instantiate-time counterpart of the compile-time unroll cap: it
/// applies to capture-bound loops that are only resolved at instantiation time.
pub(super) const MAX_INSTANTIATE_ITERATIONS: u64 = 1_000_000;

/// Bitwise binary operation type (used internally by emit_bitwise_binop).
pub(super) enum BitwiseOp {
    And,
    Or,
    Xor,
}

// ---------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------

/// A resolved value in the instantiation environment.
#[derive(Clone, Debug)]
pub(super) enum InstEnvValue {
    /// A scalar SSA variable.
    Scalar(SsaVar),
    /// An array of SSA variables (one per element).
    Array(Vec<SsaVar>),
}

// ---------------------------------------------------------------------------
// Instantiator
// ---------------------------------------------------------------------------

/// Converts a ProveIR template into a flat IrProgram given concrete capture values.
///
/// Holds an `&'a mut`-borrowed [`InstrSink`] (boxed `dyn` to keep the
/// struct non-generic over the concrete sink type) so the emission
/// walk can target either the production direct-interning sink
/// (`api::direct_sink::InterningDirectSink`) or the test-support
/// `ExtendedSink` that records the rolled `Vec<ExtendedInstruction<F>>`,
/// without re-monomorphising `Instantiator`.
/// Active component-call frame for zero-clone `ComponentCall` traversal.
///
/// Replaces eager `mangle_nodes` cloning on `ComponentCall`: walks the
/// shared `&'a [CircuitNode]` body directly by reference, keeping local
/// bindings in a small frame-local map (borrowed `&'a str` keys) and
/// discarding grandchild bindings as soon as this component returns.
pub(super) struct CompFrame<'a> {
    pub(super) comp_name: &'a str,
    pub(super) full_prefix: String,
    pub(super) comp_id: u32,
    pub(super) param_subs: &'a [(String, CircuitExpr)],
    pub(super) locals: FxHashMap<Cow<'a, str>, InstEnvValue>,
    pub(super) children: FxHashMap<&'a str, FxHashMap<Cow<'a, str>, InstEnvValue>>,
}

pub(super) struct Instantiator<'a, F: FieldBackend> {
    /// The emission target. Constructed by [`super::api`] and
    /// borrowed for the whole instantiation. Sink-internal state
    /// lives behind the `&mut`.
    pub(super) sink: Box<dyn InstrSink<F> + 'a>,
    pub(super) env: FxHashMap<Cow<'a, str>, InstEnvValue>,
    /// Direct component children of root (`main`), storing each child's
    /// exported `locals` for parent-side `comp.out` reads.
    pub(super) root_children: FxHashMap<&'a str, FxHashMap<Cow<'a, str>, InstEnvValue>>,
    /// Active stack of deferred `ComponentCall` frames.
    pub(super) comp_stack: Vec<CompFrame<'a>>,
    /// Active evaluation depth (`0` = root, `k` = `comp_stack[k - 1]`).
    /// Temporarily stepped down to `k - 1` when evaluating a `param_subs`
    /// argument expression in its caller's scope.
    pub(super) active_depth: usize,
    /// Optional run-coalesced `SlotCatalog` enabled on slotted direct-sink
    /// proving paths to emit compact `SlotId(u32)` inputs with zero heap
    /// `String` allocations for internal Circom component signals.
    pub(super) slot_catalog: Option<ir_core::SlotCatalog>,
    /// Concrete capture values (provided by caller).
    pub(super) captures: FxHashMap<String, FieldElement<F>>,
    /// Declared element count of every array-valued public / witness
    /// input. A root-level `WitnessArrayDecl` for one of these names
    /// must agree with it: a different size would mint a second,
    /// private wire family under the same element names and leave the
    /// declared input wires detached from every constraint.
    pub(super) input_array_lens: FxHashMap<&'a str, usize>,
    /// Current source span context — set when entering a CircuitNode,
    /// propagated to all IR instructions emitted within that node.
    pub(super) current_span: Option<SpanRange>,
    /// Maps output signal element names → their public wire SSA vars.
    /// Non-empty only when instantiating Circom circuits with `signal output`.
    /// Used to intercept body nodes (WitnessHint, Let) that would create
    /// duplicate wires for output signals.
    pub(super) output_pub_vars: FxHashMap<String, SsaVar>,
    /// True iff any key in `output_pub_vars` contains `.` (never true for
    /// standard Circom `main` outputs, allowing O(1) skip inside components).
    pub(super) has_dotted_output_pub: bool,
    /// Dedup cache for `Instruction::Const`. Maps the field value's
    /// canonical 32-byte representation to the SSA var of a previously
    /// emitted Const with that value. Repeated emissions of the same
    /// constant reuse the existing var, saving both a push and a
    /// `set_type` call per reuse. Populated exclusively via [`emit_const`].
    ///
    /// Stays on `Instantiator` (not the sink) because the peephole
    /// const-fold in `emit_expr` reads it synchronously between
    /// operand resolution and the next push — moving it onto the
    /// sink would force re-entrant `&mut self` borrow patterns.
    pub(super) const_cache: FxHashMap<FieldElement<F>, SsaVar>,
    /// Reverse lookup: SSA var → field value, for every var known to
    /// be a compile-time constant. Enables peephole const-fold in
    /// `emit_expr` for `BinOp`/`UnaryOp` (e.g., `Add(x, Const(0)) → x`,
    /// `Mul(Const, Const) → Const(fold)`). Populated alongside
    /// [`const_cache`] in [`emit_const`].
    pub(super) const_values: FxHashMap<SsaVar, FieldElement<F>>,
    /// SSA variables proven to be in `{0, 1}` by emitted instructions
    /// (`Const(0|1)`, `IsEq`/`IsLt`, `RangeCheck(_, 1)`, `Decompose` bits,
    /// or prior `enforce_bool`). Used by `emit_unary(Not)` and `emit_boolop`
    /// so desugaring to `Sub`/`Mul`/`Add` never omits boolean enforcement on
    /// unconstrained field witnesses while remaining zero-cost on already-
    /// boolean operands.
    pub(super) proven_bool: FxHashSet<SsaVar>,
    /// Shared, unmangled template bodies borrowed directly from `ProveIR`.
    /// A [`CircuitNode::ComponentCall`] resolves its `body_key` here, mangles
    /// the body with the instance prefix, and emits it transiently — so peak
    /// memory is one mangled body, not one inlined copy per instance. Keyed
    /// by body key; only bodies actually referenced by a `ComponentCall` are
    /// present.
    pub(super) component_bodies: &'a std::collections::HashMap<String, Vec<CircuitNode>>,
}

// ---------------------------------------------------------------------------
// Instantiator delegation helpers — thin pass-through to the sink so
// emission sites in {scaffold, exprs, stmts, bits}.rs read as
// `self.fresh_var()` etc. instead of `self.sink.fresh_var()`.
// ---------------------------------------------------------------------------

impl<'a, F: FieldBackend> Instantiator<'a, F> {
    pub(super) fn fresh_var(&mut self) -> SsaVar {
        self.sink.fresh_var()
    }

    pub(super) fn set_type(&mut self, var: SsaVar, ty: IrType) {
        self.sink.set_type(var, ty);
    }

    pub(super) fn get_type(&self, var: SsaVar) -> Option<IrType> {
        self.sink.get_type(var)
    }

    pub(super) fn set_name(&mut self, var: SsaVar, name: String) {
        self.sink.set_name(var, name);
    }

    pub(super) fn keeps_metadata(&self) -> bool {
        self.sink.keeps_metadata()
    }

    /// Look up `name` in the scoped environment at `depth`.
    pub(super) fn env_get_at(&self, depth: usize, name: &str) -> Option<&InstEnvValue> {
        let (locals, children) = if depth == 0 {
            (&self.env, &self.root_children)
        } else {
            let f = &self.comp_stack[depth - 1];
            (&f.locals, &f.children)
        };
        if !children.is_empty() && name.contains('.') {
            for (dot, _) in name.match_indices('.') {
                if let Some(child_locals) = children.get(&name[..dot]) {
                    if let Some(v) = child_locals.get(&name[dot + 1..]) {
                        return Some(v);
                    }
                }
            }
        }
        if let Some(v) = locals.get(name) {
            return Some(v);
        }
        if depth > 0 {
            let comp_name = self.comp_stack[depth - 1].comp_name;
            let mut qualified = String::with_capacity(comp_name.len() + 1 + name.len());
            qualified.push_str(comp_name);
            qualified.push('.');
            qualified.push_str(name);
            return self.env_get_at(depth - 1, &qualified);
        }
        None
    }

    #[inline]
    pub(super) fn env_get(&self, name: &str) -> Option<&InstEnvValue> {
        self.env_get_at(self.active_depth, name)
    }

    /// Insert a binding into the current active frame's locals.
    pub(super) fn env_insert_local(&mut self, name: Cow<'a, str>, val: InstEnvValue) {
        let (locals, children) = if self.active_depth == 0 {
            (&mut self.env, &mut self.root_children)
        } else {
            let f = &mut self.comp_stack[self.active_depth - 1];
            (&mut f.locals, &mut f.children)
        };
        if !children.is_empty() && name.contains('.') {
            for (dot, _) in name.match_indices('.') {
                if let Some(child_locals) = children.get_mut(&name[..dot]) {
                    child_locals.remove(&name[dot + 1..]);
                }
            }
        }
        locals.insert(name, val);
    }

    /// Remove a binding from the current active frame's locals.
    pub(super) fn env_remove_local(&mut self, name: &str) -> Option<InstEnvValue> {
        let locals = if self.active_depth == 0 {
            &mut self.env
        } else {
            &mut self.comp_stack[self.active_depth - 1].locals
        };
        locals.remove(name)
    }

    /// Get a binding from ONLY the current active frame's locals (for loop save/restore).
    pub(super) fn env_get_local(&self, name: &str) -> Option<&InstEnvValue> {
        let locals = if self.active_depth == 0 {
            &self.env
        } else {
            &self.comp_stack[self.active_depth - 1].locals
        };
        locals.get(name)
    }

    /// Format the fully-qualified mangled name (`full_prefix.name` inside a
    /// component, or `name` at root) for witness `Input` names and metadata.
    pub(super) fn qualify_full_name_at(&self, depth: usize, name: &str) -> String {
        if depth == 0 {
            name.to_string()
        } else {
            let prefix = &self.comp_stack[depth - 1].full_prefix;
            let mut s = String::with_capacity(prefix.len() + 1 + name.len());
            s.push_str(prefix);
            s.push('.');
            s.push_str(name);
            s
        }
    }

    #[inline]
    pub(super) fn active_comp_id(&self) -> u32 {
        if self.active_depth == 0 {
            ir_core::slot_catalog::ROOT_COMP
        } else {
            self.comp_stack[self.active_depth - 1].comp_id
        }
    }

    #[inline]
    pub(super) fn qualify_full_name(&self, name: &str) -> String {
        self.qualify_full_name_at(self.active_depth, name)
    }

    /// Check whether `name` (qualified by active component prefix) maps to a
    /// pre-allocated public output wire in `output_pub_vars`.
    #[inline]
    pub(super) fn output_pub_var(&self, name: &str) -> Option<SsaVar> {
        if self.output_pub_vars.is_empty() {
            return None;
        }
        if self.active_depth == 0 {
            self.output_pub_vars.get(name).copied()
        } else if self.has_dotted_output_pub {
            let full = self.qualify_full_name(name);
            self.output_pub_vars.get(&full).copied()
        } else {
            None
        }
    }

    /// Look up a `CircuitExpr::Capture(name)` parameter substitution in `depth`.
    #[inline]
    pub(super) fn lookup_param_sub_at(
        &self,
        depth: usize,
        name: &str,
    ) -> Option<(usize, &'a CircuitExpr)> {
        if depth == 0 {
            return None;
        }
        let frame = &self.comp_stack[depth - 1];
        frame
            .param_subs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| (depth - 1, v))
    }

    // `set_input_span` and `next_var` are exposed on `InstrSink` for
    // future call sites (input registration in 2.4, canonicaliser in
    // 2.6) but not used by the current instantiation walk.
    #[allow(dead_code)]
    pub(super) fn set_input_span(&mut self, name: String, span: SpanRange) {
        self.sink.set_input_span(name, span);
    }

    #[allow(dead_code)]
    pub(super) fn next_var(&self) -> u64 {
        self.sink.next_var()
    }
}
