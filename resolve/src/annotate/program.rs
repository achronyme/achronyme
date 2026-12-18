//! Public output types of the resolver pass + the [`annotate_program`]
//! entry point.
//!
//! `AnnotationKey` and `ResolvedProgram` are re-exported at the crate
//! root (`resolve::AnnotationKey`, `resolve::ResolvedProgram`), so any
//! change here has to stay observation-compatible with the two
//! downstream consumers — the VM compiler's shadow dispatch and the
//! ProveIR compiler's annotation-driven resolution.

use std::collections::{HashMap, HashSet};

use achronyme_parser::ast::{ExprId, Stmt};

use super::context::AnnotateCtx;
use super::helpers::module_prefix;
use super::walker::walk_stmt;
use crate::error::ResolveError;
use crate::module_graph::{ModuleGraph, ModuleId};
use crate::symbol::SymbolId;
use crate::table::SymbolTable;

/// Composite key for the annotation map: `(module, expr_id)`.
///
/// [`ExprId`]s are dense *within one parsed [`Program`]*, not across
/// modules — each call to the parser resets its counter to 1. Using
/// the bare `ExprId` as a map key would therefore collide across
/// modules. The resolver prefixes with the owning [`ModuleId`] instead,
/// which keeps the pass cheap (no parser-level id remap) and gives
/// downstream consumers an unambiguous handle: they know which module
/// they are compiling, so supplying the pair is free.
pub type AnnotationKey = (ModuleId, ExprId);

/// Output of the resolver pass: the `(ModuleId, ExprId) → SymbolId`
/// annotation map plus any resolve-time diagnostics accumulated along
/// the way.
///
/// Each resolvable leaf in every module gets an entry. Consumers that
/// only care about resolution (the downstream compilers) read
/// `annotations`; diagnostic pipelines read `diagnostics` and fold each
/// [`ResolveError`] into the session's error report.
#[derive(Debug, Default, Clone)]
pub struct ResolvedProgram {
    /// `(module, expr_id) → symbol` for every successfully resolved
    /// [`Expr::Ident`](achronyme_parser::ast::Expr::Ident),
    /// [`Expr::StaticAccess`](achronyme_parser::ast::Expr::StaticAccess),
    /// and [`Expr::DotAccess`](achronyme_parser::ast::Expr::DotAccess)
    /// node in every module. Unresolved nodes are silently omitted —
    /// downstream consumers fall back to their legacy lookup for
    /// anything not in the map.
    pub annotations: HashMap<AnnotationKey, SymbolId>,
    /// Statically known targets for calls through a dynamic fn-valued local.
    pub call_targets: HashMap<AnnotationKey, Vec<SymbolId>>,
    /// Calls whose callee resolves to a block-local `Stmt::FnDecl`.
    /// Maps `(module, call_expr_id)` to the local function's index in
    /// [`Self::local_fn_names`].
    pub local_fn_calls: HashMap<AnnotationKey, usize>,
    /// Names of block-local `Stmt::FnDecl`s in the exact pre-order walk
    /// produced by [`annotate_program`].
    pub local_fn_names: Vec<String>,
    /// Calls syntactically rooted at a selective or namespace `.circom`
    /// import. Circom libraries are intentionally outside ModuleGraph, so
    /// this side table preserves their compile-time effect classification.
    pub circom_calls: HashSet<AnnotationKey>,
    /// Resolve-time diagnostics accumulated by the walker — currently
    /// only [`ResolveError::ProveBlockUnsupportedShape`] variants
    /// emitted inside `prove {}` / `circuit {}` scopes. Empty for
    /// well-formed programs.
    pub diagnostics: Vec<ResolveError>,
    /// `(module, expr_id) → i64` for every expression that the
    /// compile-time const evaluator proved constant. The VM compiler's
    /// circom template dispatcher reads this to accept
    /// `let n = 4; Num2Bits(n)(x)` — not just `Num2Bits(4)(x)`.
    pub const_values: crate::const_eval::ConstValues,
}

/// Walk every [`Expr`](achronyme_parser::ast::Expr) in every module and
/// emit an annotation map from `(ModuleId, ExprId)` to [`SymbolId`] for
/// each resolvable reference.
///
/// This is the resolver pass proper. For every
/// [`Expr::Ident`](achronyme_parser::ast::Expr::Ident),
/// [`Expr::StaticAccess`](achronyme_parser::ast::Expr::StaticAccess), and
/// [`Expr::DotAccess`](achronyme_parser::ast::Expr::DotAccess) the walker
/// tries to resolve the name against:
///
/// 1. the current lexical scope (params + let/mut bindings inside the
///    enclosing function/block) — a match **skips** annotation so the
///    downstream compilers keep using their local-variable storage.
/// 2. the current module's own symbols in the [`SymbolTable`] (private
///    + exported fns registered by [`register_module`](super::register_module)).
/// 3. selective imports (`import { foo } from "lib"`) — the importer's
///    alias is empty, the name must appear in
///    [`ImportEdgeKind::Selective::names`](crate::module_graph::ImportEdgeKind::Selective).
/// 4. namespace imports (`import "lib" as l`) — only reached for
///    [`Expr::StaticAccess`](achronyme_parser::ast::Expr::StaticAccess)
///    and [`Expr::DotAccess`](achronyme_parser::ast::Expr::DotAccess),
///    where the leading `l` is the import alias and the trailing
///    `::foo` / `.foo` is the exported name.
/// 5. builtins — caught by step 2's bare-name lookup if
///    [`register_builtins`](super::register_builtins) ran before this
///    function.
///
/// Unresolvable names are **silently omitted** from the returned map.
/// Downstream consumers fall back to their legacy lookup for any
/// `ExprId` not present in the map, so the resolver can ship
/// incrementally without breaking existing behaviour.
///
/// ## What this pass deliberately skips
///
/// - `Expr::Call`'s own annotation. The callee is already walked and
///   annotated; the `Call` node itself doesn't need a separate entry
///   (callers follow the callee's id).
/// - [`FnAlias`](crate::symbol::CallableKind::FnAlias) creation —
///   `let a = p::fn` const-folding lives elsewhere.
/// - Static members (`Int::MAX`, `Field::ZERO`). The
///   [`statics::lookup`](crate::statics::lookup) table is currently
///   empty; for now we fall through to the namespace-import check and
///   the compilers keep their legacy static resolution.
/// - `ConstKind` refinement. Exported lets are parked as
///   `ConstKind::Field`; this walker does not touch that.
/// - Module graph audit. The caller should run [`SymbolTable::audit`]
///   separately after registration and annotation finish.
///
/// ## Definer's scope
///
/// The walker annotates each expression **against the module that
/// declares it**, not the module that eventually inlines it at lowering
/// time. That is the whole point of doing this at parse time: a
/// reference to `hash_node` inside `tree::merkle_step` resolves to
/// `hash::hash_node`'s `SymbolId` now, so by the time the ProveIR
/// compiler inlines `merkle_step` into a `prove {}` block in `main.ach`,
/// there are no bare names left for it to re-resolve against the wrong
/// scope.
pub fn annotate_program(graph: &ModuleGraph, table: &SymbolTable) -> ResolvedProgram {
    let mut out = ResolvedProgram::default();
    for module in graph.iter() {
        let prefix = module_prefix(module.id, graph);
        let (circom_namespaces, circom_templates) = circom_imports(&module.program.stmts);
        let mut ctx = AnnotateCtx {
            graph,
            table,
            module,
            prefix,
            annotations: &mut out.annotations,
            call_targets: &mut out.call_targets,
            local_fn_calls: &mut out.local_fn_calls,
            local_fn_names: &mut out.local_fn_names,
            circom_calls: &mut out.circom_calls,
            diagnostics: &mut out.diagnostics,
            circom_namespaces: &circom_namespaces,
            circom_templates: &circom_templates,
            scope: Vec::new(),
            in_prove_depth: 0,
        };
        for stmt in &module.program.stmts {
            walk_stmt(&mut ctx, stmt);
        }
    }
    out
}

fn circom_imports(stmts: &[Stmt]) -> (HashSet<String>, HashSet<String>) {
    fn collect(stmt: &Stmt, namespaces: &mut HashSet<String>, templates: &mut HashSet<String>) {
        match stmt {
            Stmt::Import { path, alias, .. } if path.ends_with(".circom") => {
                namespaces.insert(alias.clone());
            }
            Stmt::SelectiveImport { names, path, .. } if path.ends_with(".circom") => {
                templates.extend(names.iter().cloned());
            }
            Stmt::Export { inner, .. } => collect(inner, namespaces, templates),
            _ => {}
        }
    }

    let mut namespaces = HashSet::new();
    let mut templates = HashSet::new();
    for stmt in stmts {
        collect(stmt, &mut namespaces, &mut templates);
    }
    (namespaces, templates)
}
