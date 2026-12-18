//! ProveIR compiler: AST Block → ProveIR template.
//!
//! Compilation is split per-concern across the submodules below; each
//! one contributes one or more
//! `impl<F: FieldBackend> ProveIrCompiler<F> { ... }` blocks. This
//! file owns the type definitions and the [`ProveIrCompiler`] struct
//! they share.
//!
//! ## Submodules
//!
//! - [`api`] — public entry points (`compile`, `compile_with_trace`,
//!   `compile_circuit`, `compile_prove_block`, plus the internal
//!   `compile_into_instance` backbone).
//! - [`state`] — constructor + resolver-hit tracking + Circom template
//!   registration.
//! - [`stmts`] — 16 statement walkers (`compile_block_stmts`,
//!   `compile_stmt`, declarations, assignments, imports, ...).
//! - [`exprs`] — expression compilation, organised as a submodule
//!   directory: `compile_expr` dispatcher in `exprs/mod.rs`, plus
//!   `atoms` (literal + ident), `control` (if / index / block-as-expr),
//!   `for_loop` (`compile_for_expr` + carry-set detector), `inline`
//!   (user-fn inlining), and `ops` (binop / unary / `extract_const_u64`).
//! - [`calls`] — 21 call-dispatch + builtin-lowering methods (Circom
//!   integration, M2 annotation dispatch, per-builtin lowering).
//! - [`methods`] — 11 dot-access + method-call helpers (arity checks,
//!   assert message extraction, len() carve-out).
//! - [`helpers`] — 4 free utilities (`program_to_block`,
//!   `flat_index_suffix`, `to_span`, `annotation_to_ir_type`).
//! - [`tests`] — 159 tests (only compiled under `#[cfg(test)]`).
//!
//! Cross-submodule calls go through `pub(super)` visibility; the
//! struct fields are also `pub(super)` so each concern can read +
//! mutate the shared compiler state.

mod api;
mod calls;
mod exprs;
mod helpers;
mod methods;
mod scope;
mod state;
mod stmts;
mod typing;

use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;

use achronyme_parser::ast::*;
use memory::{Bn254Fr, FieldBackend};

use crate::circom_interop::CircomCallable;
use crate::types::*;

use resolve::{
    AnnotationKey, Availability, ModuleId, ResolvedProgram, ResolverState, SymbolId, SymbolTable,
};

// ---------------------------------------------------------------------------
// Environment values
// ---------------------------------------------------------------------------

/// A value in the ProveIR compilation environment.
#[derive(Clone, Debug)]
enum CompEnvValue {
    /// A local scalar variable (let-binding or input).
    Scalar(String),
    /// A local array variable.
    Array(Vec<String>),
    /// A captured scalar value from the outer scope.
    Capture(String),
    /// A captured element of an outer-scope array (e.g. `for x in arr`).
    ArrayElemCapture { elem: String, array: String },
}

/// Type information for a variable in the outer (VM) scope.
///
/// Used by the bytecode compiler to tell the ProveIR compiler which
/// outer-scope names are arrays and their sizes. Not serialized.
#[derive(Clone, Debug)]
pub enum OuterScopeEntry {
    Scalar,
    Array(usize),
}

/// Everything the enclosing scope makes available to a prove/circuit block.
///
/// `values` carries captured scalars and arrays from the VM scope.
/// `functions` carries FnDecl AST nodes that should be registered in the
/// ProveIR compiler's `fn_table` before the block body is compiled, so
/// that user-defined functions from the outer scope can be inlined.
/// `circom_imports` carries circom template handles — keyed by their
/// lookup name inside the block (bare template name for selective
/// imports, `"P::T"` for namespaced ones). The `compiler` crate is
/// responsible for flattening namespace imports into `P::T` keys
/// before handing the scope over.
///
/// `resolver_state` forwards the VM compiler's already-built
/// [`ResolvedProgram`] + [`SymbolTable`] + root [`ModuleId`]. When
/// present, the ProveIR compiler consults it to drive
/// annotation-based call dispatch and to record matching hits for
/// tests via `record_resolver_hit`. When absent, dispatch falls back
/// to the legacy `fn_table` / `env` name lookup.
#[derive(Clone, Debug, Default)]
pub struct OuterScope {
    /// Captured values (scalars / arrays) from the VM scope.
    pub values: HashMap<String, OuterScopeEntry>,
    /// Function declarations to register in fn_table before compilation.
    pub functions: Vec<Stmt>,
    /// Circom templates importable into this block. Keys are the
    /// names the ProveIR dispatcher will look up at Call time.
    pub circom_imports: HashMap<String, CircomCallable>,
    /// Optional resolver state forwarded from the caller. None
    /// means "standalone compile" — the ProveIR compiler will
    /// either run without resolver observation, or (future work)
    /// build its own state.
    pub resolver_state: Option<OuterResolverState>,
}

/// Borrow-free bundle of resolver state for prove-block outer scope.
///
/// The VM compiler stores these three pieces in separate `Option`
/// fields; for the prove-block hand-off we repackage them into a
/// single [`Arc`]-shared struct so cloning `OuterScope` is free
/// regardless of how big the symbol table grows. The VM compiler
/// moves its own state into `Arc`s at the hand-off point (see
/// `compile_prove` in the `compiler` crate).
///
/// [`SymbolTable`] and [`ResolvedProgram`] are not `Clone`
/// themselves — the `Arc` indirection is therefore mandatory, not
/// a premature optimisation.
#[derive(Clone, Debug)]
pub struct OuterResolverState {
    /// Symbol table shared by the VM + ProveIR compilers.
    pub table: std::sync::Arc<SymbolTable>,
    /// Annotation map keyed by `(module_id, expr_id)`.
    pub resolved: std::sync::Arc<ResolvedProgram>,
    /// Module id that contains the prove block being compiled.
    ///
    /// This is the graph root for top-level and standalone blocks, but an
    /// imported function's owning module for a block nested in that function.
    /// The historical field name is retained for API compatibility.
    pub root_module: ModuleId,
    /// Precomputed map from [`SymbolId`] to the fn_table key the
    /// ProveIR compiler uses. Built once by walking the resolver's
    /// [`SymbolTable`] + module graph edges (see
    /// `akronc::build_dispatch_maps`). Consumed by
    /// `resolve_dispatch_via_annotation` to translate resolved
    /// user-fn annotations into fn_table lookups without parsing the
    /// resolver's name-mangling convention at dispatch time. Empty
    /// when the compile had no multi-module state — e.g. single-
    /// module programs whose only user fns live in root and need no
    /// alias prefix.
    pub dispatch_key_by_symbol: std::sync::Arc<HashMap<SymbolId, String>>,
    /// Inverse of [`dispatch_key_by_symbol`]: fn_table key to the
    /// owning [`ModuleId`]. Consumed by
    /// [`ProveIrCompiler::compile_user_fn_call`] to push the
    /// definer's module onto the resolver stack before inlining the
    /// body, so bare identifiers inside the inlined body resolve
    /// against the definer's scope. Both the annotation path and the
    /// legacy `StaticAccess` path go through this, so every inlined
    /// body shares that scoping behaviour.
    pub module_by_dispatch_key: std::sync::Arc<HashMap<String, ModuleId>>,
    /// Fn_table key → [`Availability`] for every user function.
    /// `compile_user_fn_call` checks this to reject inlining of
    /// Vm-only functions inside prove blocks.
    pub availability_by_key: std::sync::Arc<HashMap<String, Availability>>,
}

// ---------------------------------------------------------------------------
// Compiler
// ---------------------------------------------------------------------------

/// The lexical scope a function was declared in.
///
/// An inlined body resolves its free identifiers here — never in the
/// scope of the call site — so a caller's parameter, a block-local
/// `let`, or a function declared next to the call cannot capture a
/// name the function meant to read from its own surroundings.
#[derive(Clone, Debug, Default)]
struct FnScope {
    /// Bindings visible where the function was declared.
    env: HashMap<String, CompEnvValue>,
    /// Identity of each of those bindings (see
    /// [`ProveIrCompiler::binding_ids`]).
    binding_ids: HashMap<String, u64>,
    /// The ones declared `mut`. A function reads such a variable at the
    /// value it holds when the function is *called*, so these are
    /// re-resolved by identity on every call instead of being frozen at
    /// their declaration-time value.
    mut_names: Vec<String>,
    /// Number of lexical scopes open at the declaration. Functions
    /// declared in scopes opened later (deeper, or at the call site)
    /// are invisible to the body.
    depth: usize,
}

/// A user-defined function stored for inlining.
#[derive(Clone, Debug)]
struct FnDef {
    params: Vec<TypedParam>,
    body: Block,
    return_type: Option<TypeAnnotation>,
    /// Definition-site scope the body is compiled in.
    scope: std::sync::Arc<FnScope>,
    /// Owning module id — used for resolver module stack push in
    /// `compile_user_fn_call` so bare identifiers inside the inlined
    /// body resolve against the definer's scope. `None` for functions
    /// defined locally inside a prove/circuit block.
    owner_module: Option<ModuleId>,
    /// Availability of this function. `None` for locally defined
    /// functions or when resolver state is not installed.
    /// `compile_user_fn_call` checks this to reject Vm-only functions
    /// inside prove/circuit blocks.
    availability: Option<Availability>,
}

/// The annotation-driven dispatch choice for a call site.
///
/// Returned by [`ProveIrCompiler::resolve_dispatch_via_annotation`].
/// `Builtin` dispatches via [`ProveIrLowerHandle`] into the lowering
/// table; `UserFn` carries the fn_table key for inlining. The legacy
/// name-based path in [`compile_named_call`] handles the
/// `NoAnnotation` fallback.
pub(super) enum DispatchDecision {
    Builtin {
        handle: resolve::builtins::ProveIrLowerHandle,
    },
    UserFn {
        qualified_name: String,
    },
    NoAnnotation,
}

/// The full bundle of resolver state a standalone
/// [`ProveIrCompiler::compile_circuit`] invocation uses.
///
/// Built by [`ProveIrCompiler::try_build_circuit_resolver_state`]
/// from the parsed source + source directory. Short-circuits to
/// `None` on any build error so the caller can fall back to the
/// legacy path. The fields are consumed twice: once by
/// [`ProveIrCompiler::outer_functions_from_graph`] to derive
/// renamed [`Stmt::FnDecl`] entries for the fn_table population,
/// and once by the `OuterResolverState` constructor so the ProveIR
/// compiler can drive annotation-based dispatch.
pub(super) struct CircuitResolverBundle {
    state: ResolverState,
    dispatch_by_symbol: HashMap<SymbolId, String>,
    module_by_key: HashMap<String, ModuleId>,
}

/// Compiles an AST `Block` (from a prove block or circuit file) into a `ProveIR`.
pub struct ProveIrCompiler<F: FieldBackend = Bn254Fr> {
    /// Maps variable names → what they resolve to.
    env: HashMap<String, CompEnvValue>,
    /// Mutable variable SSA versioning: original_name → current version number.
    /// A name in this map means it was declared with `mut`.
    ssa_versions: HashMap<String, u32>,
    /// Declared annotation type of each live `mut` binding (source name →
    /// scalar / element type). Reassignments are checked against it so a
    /// `mut flag: Bool` stays boolean for its whole lifetime. Scoped
    /// together with `env` / `ssa_versions`.
    mut_declared_types: HashMap<String, ir_core::IrType>,
    /// Identity of the declaration each name in `env` currently refers
    /// to (source name → id, unique per declaration). Reassigning a
    /// `mut` variable keeps its id; shadowing it allocates a new one.
    /// Lets an inlined function find the live value of a `mut` variable
    /// it closes over even when the call site shadows that name.
    /// Bindings that never go through [`ProveIrCompiler::declare`]
    /// (outer-scope captures) have no entry; they are never rebound.
    binding_ids: HashMap<String, u64>,
    /// Next id handed out by [`ProveIrCompiler::declare`].
    next_binding_id: u64,
    /// Current value of every live declaration, by binding id. Kept in
    /// step with `env` by [`ProveIrCompiler::declare`] and
    /// [`ProveIrCompiler::rebind`] — the only two ways a binding gets a
    /// value — and independent of what the *name* resolves to, so the
    /// value of a `mut` variable stays reachable after the name is
    /// redeclared in the same scope. Entries are dropped when the
    /// declaring scope is popped.
    live_binding_values: HashMap<u64, CompEnvValue>,
    /// `env` / `binding_ids` of every caller suspended by an inlined
    /// function call in progress, outermost first.
    suspended_envs: Vec<scope::SuspendedEnv>,
    /// Stack of open lexical scopes (blocks, branches, loop bodies,
    /// inlined function bodies). See [`scope`].
    scopes: Vec<scope::ScopeFrame>,
    /// Every binding name already emitted into the ProveIR (inputs,
    /// captures, `Let` / `LetArray` / `Decompose` names and their
    /// `{name}_{i}` elements). The instantiator binds by name in a flat
    /// map, so a name is never emitted twice — see
    /// [`ProveIrCompiler::fresh_ssa_name`].
    emitted_names: HashSet<String>,
    /// Names emitted only as the variable of a rolled `for` loop.
    /// Sequential loops share such a name; see
    /// [`ProveIrCompiler::rolled_loop_var_name`].
    loop_var_names: HashSet<String>,
    /// Emitted variable names of the rolled loops being lowered.
    active_loop_vars: Vec<String>,
    /// Counter for mangled SSA names (`{name}${id}`).
    fresh_name_counter: u32,
    /// Compile-time types keyed by emitted SSA name. Absent = untyped
    /// (gradual typing). Never serialized — `ProveInputDecl` keeps its
    /// own `ir_type`.
    var_types: HashMap<String, ir_core::IrType>,
    /// Result type handed from a callee that knows it better than
    /// structural inference (inlined user fn, `mux`) to the enclosing
    /// [`ProveIrCompiler::compile_expr_typed`].
    result_type_override: Option<Option<ir_core::IrType>>,
    /// Tracks which names are captured from the outer scope.
    captured_names: HashSet<String>,
    /// Tracks outer-scope scalar captures read directly by identifier
    /// (distinct from array element captures `arr[i]` / `for x in arr`).
    captured_scalar_names: HashSet<String>,
    /// Outer-scope array names whose elements were actually captured
    /// during lowering.
    used_outer_arrays: HashSet<String>,
    /// Outer-scope array names explicitly overridden by `public arr[N]`
    /// or `witness arr[N]` inside the block.
    overridden_outer_arrays: HashSet<String>,
    /// Maps each outer-scope array element name (`"arr_0"`) to its owning
    /// outer-scope array name (`"arr"`). Shared via `Arc` for cheap rolled
    /// attempt snapshots.
    outer_array_elem_owner: std::sync::Arc<HashMap<String, String>>,
    /// All outer-scope captured array element names registered at compile
    /// start. Consulted when resolving internal array element names so a
    /// user scalar like `let arr_0 = 999` shadowing `self.env["arr_0"]`
    /// cannot corrupt an array value or hide its capture.
    ///
    /// Shared so a rolled `for` attempt can snapshot it for free; only
    /// an array input declaration ever changes it after setup.
    capture_elements: std::sync::Arc<HashSet<String>>,
    /// Number of `arr[i] = v` assignments lowered so far whose index is
    /// not a constant at lower time (see
    /// [`ProveIrCompiler::is_static_index`]). A `for` body that bumps
    /// it while being lowered once for the rolled path must be unrolled
    /// instead (see `compile_for_expr`).
    dynamic_indexed_assignments: u64,
    /// Emitted name → current value of the variable of every literal
    /// range `for` loop being unrolled here. Such a variable is a
    /// `Let` bound to a constant right before each copy of the body, so
    /// an index built from it is a constant at instantiation too.
    const_loop_vars: HashMap<String, u64>,
    /// Functions available for inlining.
    fn_table: HashMap<String, FnDef>,
    /// Recursion guard: functions currently being inlined.
    call_stack: HashSet<String>,
    /// Monotonic counter for unique function inlining names.
    inline_counter: u32,
    /// Accumulated circuit body nodes.
    body: Vec<CircuitNode>,
    /// Shared, unmangled component bodies merged from inlined circom
    /// template instantiations. Carried into
    /// `ProveIR::component_bodies` so `CircuitNode::ComponentCall`
    /// nodes in `body` resolve at instantiation.
    component_bodies: HashMap<String, Vec<CircuitNode>>,
    /// Public input declarations.
    public_inputs: Vec<ProveInputDecl>,
    /// Witness input declarations.
    witness_inputs: Vec<ProveInputDecl>,
    /// Flattened names of every declared public / witness input. An
    /// array input `a[n]` is bound element-wise as `a_0 .. a_{n-1}`;
    /// this registry rejects a scalar (or array) input whose own name
    /// is spelled like one of those elements.
    input_flat_names: crate::flat_names::FlatNameRegistry,
    /// Directory of the source file being compiled (for resolving relative imports).
    source_dir: Option<std::path::PathBuf>,
    /// Module loader for resolving imports (shared across recursive loads).
    module_loader: crate::module_loader::ModuleLoader,
    /// Tracks modules currently being compiled (for circular import detection).
    compiling_modules: HashSet<std::path::PathBuf>,
    /// Flat table of circom templates callable from this block, keyed
    /// by the name the dispatcher looks up (bare template name for
    /// selective imports, `"P::T"` for namespace imports). Populated
    /// by `register_circom_template` — typically seeded from
    /// [`OuterScope::circom_imports`] before `compile_block_stmts`.
    circom_table: HashMap<String, CircomCallable>,
    /// Monotonic counter used to allocate unique prefixes
    /// (`circom_call_0`, `circom_call_1`, ...) for circom template
    /// instantiations. Bumped on use, not on registration.
    circom_call_counter: usize,
    // ── Resolver state (annotation-driven dispatch) ──────────────
    /// Optional resolver state forwarded from the outer (VM)
    /// compiler via [`OuterScope::resolver_state`]. Installed at
    /// the start of `compile_with_source_dir`. When `None`, every
    /// resolver-driven dispatch hook is a no-op (single-module
    /// prove blocks compiled without a pre-built resolver state).
    resolver_table: Option<std::sync::Arc<SymbolTable>>,
    /// Annotation map mirroring [`resolver_table`]; see the
    /// `compiler` crate's [`Compiler::resolved_program`] doc for
    /// the key semantics.
    resolver_resolved: Option<std::sync::Arc<ResolvedProgram>>,
    /// The [`ModuleId`] annotations are currently being resolved against when
    /// the stack is empty. Installed from the prove block's entry module at
    /// compile-start.
    resolver_root_module: Option<ModuleId>,
    /// Stack of module ids that override [`resolver_root_module`]
    /// while walking inlined user-fn bodies. Every
    /// [`compile_user_fn_call`] looks up its fn_table key in
    /// [`OuterResolverState::module_by_dispatch_key`] and, if
    /// present, pushes the discovered [`ModuleId`] before compiling
    /// the inlined body and pops on exit. The stack top is consulted
    /// by every annotation lookup during the walk so that bare
    /// identifiers inside the inlined body resolve against the
    /// definer's scope, not the caller's.
    resolver_module_stack: Vec<ModuleId>,
    /// Reverse index from [`SymbolId`] to fn_table key, built during
    /// fn_table registration from the dispatch maps in
    /// [`OuterResolverState`]. Consumed by
    /// [`resolve_dispatch_via_annotation`] to translate a resolved
    /// user-fn annotation into the fn_table key.
    fn_symbol_index: HashMap<SymbolId, String>,
    /// Resolver hit trace: every `(module_id, expr_id)` the
    /// annotation table resolved to a [`SymbolId`] during the walk.
    /// Populated by [`record_resolver_hit`]; consumed by tests
    /// under `ir/tests/prove_ir_resolver_dispatch.rs`. Clears per
    /// compile invocation.
    resolver_hits: Vec<(AnnotationKey, SymbolId)>,
    /// The id of the [`Expr`] currently being walked, set at the
    /// top of [`compile_expr`]. Pairs with
    /// [`resolver_root_module`] to form the annotation lookup key.
    /// `None` outside expression contexts.
    current_expr_id: Option<ExprId>,
    /// Phantom data for the field backend type parameter.
    _field: PhantomData<F>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;
