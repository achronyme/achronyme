//! Lexical scoping and SSA-name hygiene on [`ProveIrCompiler`].
//!
//! Two independent problems are solved here:
//!
//! 1. **Source-level scoping.** `env` maps a source identifier to the
//!    binding currently visible under that name. Every lexical scope
//!    (block expression, `if` / `else` branch, `for` body, inlined
//!    function body) pushes a [`ScopeFrame`]; the frame is an *undo log*
//!    recording, for each name first declared inside the scope, the
//!    binding that name had just before. Popping the frame replays the
//!    log, which drops scope-local declarations and restores shadowed
//!    bindings. Reassigning an outer `mut` variable is *not* a
//!    declaration, so it is never logged and the updated binding
//!    survives the scope exit — including updates made before the same
//!    name is shadowed later in the scope.
//!
//! 2. **Emitted-name uniqueness.** The instantiator binds
//!    `Let` / `LetArray` / `Decompose` by name in one flat map, so
//!    restoring `env` alone is not enough: a scope-local `let t` would
//!    still overwrite the caller's `t` at instantiation.
//!    [`ProveIrCompiler::fresh_ssa_name`] hands out a name that has
//!    never been emitted; the first use of a source name keeps it
//!    verbatim, later ones get `{name}${id}`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use memory::FieldBackend;

use super::{CompEnvValue, FnDef, FnScope, ProveIrCompiler};
use crate::error::ProveIrError;
use ir_core::IrType;

/// What a source name was bound to before a scope shadowed it.
struct PriorBinding {
    value: Option<CompEnvValue>,
    binding_id: Option<u64>,
    ssa_version: Option<u32>,
    mut_declared_type: Option<IrType>,
}

/// One open lexical scope: the undo log replayed by
/// [`ProveIrCompiler::pop_scope`].
#[derive(Default)]
pub(super) struct ScopeFrame {
    /// Names declared in this scope (each is logged at most once).
    declared: HashSet<String>,
    /// `(name, binding before the first declaration in this scope)`.
    shadowed: Vec<(String, PriorBinding)>,
    /// `(fn name, fn_table entry before the local `fn` declaration)`.
    shadowed_fns: Vec<(String, Option<FnDef>)>,
    /// Binding ids of every declaration made in this scope.
    declared_ids: Vec<u64>,
}

/// `env` and `binding_ids` of a caller whose inlined callee is being
/// compiled.
pub(super) type SuspendedEnv = (HashMap<String, CompEnvValue>, HashMap<String, u64>);

/// `fn_table` entries displaced by [`ProveIrCompiler::enter_fn_view`].
type DisplacedFns = Vec<(String, Option<FnDef>)>;

impl<F: FieldBackend> ProveIrCompiler<F> {
    pub(super) fn push_scope(&mut self) {
        self.scopes.push(ScopeFrame::default());
    }

    pub(super) fn pop_scope(&mut self) {
        let Some(frame) = self.scopes.pop() else {
            return;
        };
        for (name, prior) in frame.shadowed.into_iter().rev() {
            match prior.value {
                Some(v) => {
                    self.env.insert(name.clone(), v);
                }
                None => {
                    self.env.remove(&name);
                }
            }
            match prior.binding_id {
                Some(id) => {
                    self.binding_ids.insert(name.clone(), id);
                }
                None => {
                    self.binding_ids.remove(&name);
                }
            }
            match prior.ssa_version {
                Some(v) => {
                    self.ssa_versions.insert(name.clone(), v);
                }
                None => {
                    self.ssa_versions.remove(&name);
                }
            }
            match prior.mut_declared_type {
                Some(t) => {
                    self.mut_declared_types.insert(name, t);
                }
                None => {
                    self.mut_declared_types.remove(&name);
                }
            }
        }
        for (name, prior) in frame.shadowed_fns.into_iter().rev() {
            match prior {
                Some(def) => {
                    self.fn_table.insert(name, def);
                }
                None => {
                    self.fn_table.remove(&name);
                }
            }
        }
        // The scope's own declarations are gone, and so is every
        // function that could have closed over them (declared in this
        // scope or a deeper one). Outer bindings rebound in here keep
        // their updated value.
        for id in frame.declared_ids {
            self.live_binding_values.remove(&id);
        }
    }

    /// Run `f` inside a fresh lexical scope, popping it on success and
    /// on error alike.
    pub(super) fn scoped<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ProveIrError>,
    ) -> Result<T, ProveIrError> {
        self.push_scope();
        let result = f(self);
        self.pop_scope();
        result
    }

    /// Run `f` inside the scope of an inlined function declared in
    /// `def`. On top of the lexical undo log of [`Self::scoped`]:
    ///
    /// - `env` is replaced by the function's definition-site bindings, so
    ///   the body's free identifiers resolve lexically — a caller's
    ///   parameter or block-local `let` of the same name is invisible.
    ///   A `mut` variable the function closes over is read at the value
    ///   it holds now, found by the identity of its declaration in
    ///   `live_binding_values` — whatever its name resolves to at the
    ///   call site, or after a redeclaration in its own scope;
    /// - `fn_table` is narrowed to the functions visible from the
    ///   definition site (see [`Self::enter_fn_view`]);
    /// - caller `mut` state (`ssa_versions` and `mut_declared_types`) is
    ///   cleared so the callee cannot mutate a caller's mutable bindings
    ///   (nor bypass `for`-loop carry analysis).
    ///
    /// Everything is restored on success and on error alike.
    pub(super) fn scoped_fn<T>(
        &mut self,
        def: &FnScope,
        f: impl FnOnce(&mut Self) -> Result<T, ProveIrError>,
    ) -> Result<T, ProveIrError> {
        let mut callee_env = def.env.clone();
        for name in &def.mut_names {
            let live = def
                .binding_ids
                .get(name)
                .and_then(|id| self.live_binding_values.get(id));
            if let Some(live) = live {
                callee_env.insert(name.clone(), live.clone());
            }
        }
        let displaced_fns = self.enter_fn_view(def.depth);
        let caller_env = std::mem::replace(&mut self.env, callee_env);
        let caller_ids = std::mem::replace(&mut self.binding_ids, def.binding_ids.clone());
        self.suspended_envs.push((caller_env, caller_ids));
        let saved_versions = std::mem::take(&mut self.ssa_versions);
        let saved_mut_types = std::mem::take(&mut self.mut_declared_types);

        // The frame pushed here logs against the callee's `env` and is
        // popped before the caller's is put back, so the caller's `env`
        // and the undo logs of its open scopes never see the swap.
        let result = self.scoped(f);

        self.ssa_versions = saved_versions;
        self.mut_declared_types = saved_mut_types;
        if let Some((env, ids)) = self.suspended_envs.pop() {
            self.env = env;
            self.binding_ids = ids;
        }
        self.leave_fn_view(displaced_fns);
        result
    }

    /// Snapshot the lexical scope a function declared right here closes
    /// over.
    pub(super) fn capture_fn_scope(&self) -> Arc<FnScope> {
        Arc::new(FnScope {
            env: self.env.clone(),
            binding_ids: self.binding_ids.clone(),
            mut_names: self.ssa_versions.keys().cloned().collect(),
            depth: self.scopes.len(),
        })
    }

    /// Narrow `fn_table` to the functions visible from a definition
    /// site with `depth` open scopes: every block-local `fn` declared in
    /// a scope opened after it (at the call site, or in an enclosing
    /// inlined body) is put back to what it shadowed. Functions declared
    /// later in the definition's own or an enclosing scope stay visible,
    /// which keeps forward references between sibling functions working.
    /// Returns the displaced entries for [`Self::leave_fn_view`].
    fn enter_fn_view(&mut self, depth: usize) -> DisplacedFns {
        let mut displaced = Vec::new();
        let hidden = self.scopes.get(depth..).unwrap_or_default();
        for frame in hidden.iter().rev() {
            for (name, prior) in frame.shadowed_fns.iter().rev() {
                let current = match prior {
                    Some(def) => self.fn_table.insert(name.clone(), def.clone()),
                    None => self.fn_table.remove(name),
                };
                displaced.push((name.clone(), current));
            }
        }
        displaced
    }

    fn leave_fn_view(&mut self, displaced: DisplacedFns) {
        for (name, def) in displaced.into_iter().rev() {
            match def {
                Some(def) => {
                    self.fn_table.insert(name, def);
                }
                None => {
                    self.fn_table.remove(&name);
                }
            }
        }
    }

    /// Record `name`'s current binding in the innermost scope's undo log
    /// the first time the scope declares it.
    fn log_declaration(&mut self, name: &str) {
        let Some(frame) = self.scopes.last() else {
            return;
        };
        if frame.declared.contains(name) {
            return;
        }
        let prior = PriorBinding {
            value: self.env.get(name).cloned(),
            binding_id: self.binding_ids.get(name).copied(),
            ssa_version: self.ssa_versions.get(name).copied(),
            mut_declared_type: self.mut_declared_types.get(name).copied(),
        };
        let frame = self.scopes.last_mut().expect("checked above");
        frame.declared.insert(name.to_string());
        frame.shadowed.push((name.to_string(), prior));
    }

    /// Declare an immutable binding for `name` in the innermost scope.
    /// Shadows (and on scope exit restores) any outer binding, including
    /// its mutability.
    pub(super) fn declare(&mut self, name: &str, value: CompEnvValue) {
        self.log_declaration(name);
        self.ssa_versions.remove(name);
        self.mut_declared_types.remove(name);
        let id = self.next_binding_id;
        self.next_binding_id += 1;
        self.binding_ids.insert(name.to_string(), id);
        if let Some(frame) = self.scopes.last_mut() {
            frame.declared_ids.push(id);
        }
        self.live_binding_values.insert(id, value.clone());
        self.env.insert(name.to_string(), value);
    }

    /// Give the binding `name` currently refers to a new value: a
    /// reassignment of a `mut` variable, a branch merge, or a restore
    /// to an earlier value. Not a declaration — the binding keeps its
    /// identity and the update outlives any inner scope it happens in.
    /// Every such write goes through here so `live_binding_values`
    /// never lags behind `env`.
    pub(super) fn rebind(&mut self, name: &str, value: CompEnvValue) {
        if let Some(id) = self.binding_ids.get(name) {
            self.live_binding_values.insert(*id, value.clone());
        }
        self.env.insert(name.to_string(), value);
    }

    /// Turn the binding just declared for `name` into a `mut` one.
    /// `declared_type` is the annotation every later reassignment must
    /// honour.
    pub(super) fn mark_mutable(&mut self, name: &str, declared_type: Option<IrType>) {
        self.ssa_versions.insert(name.to_string(), 0);
        if let Some(ty) = declared_type {
            self.mut_declared_types.insert(name.to_string(), ty);
        }
    }

    /// Declare `name` as an array whose instantiator binding is
    /// `ssa_name` with `len` elements `{ssa_name}_{i}`. Returns the
    /// element names.
    pub(super) fn declare_array(&mut self, name: &str, ssa_name: &str, len: usize) -> Vec<String> {
        let elem_names: Vec<String> = (0..len).map(|i| format!("{ssa_name}_{i}")).collect();
        for ename in &elem_names {
            self.declare(ename, CompEnvValue::Scalar(ename.clone()));
        }
        self.declare(name, CompEnvValue::Array(elem_names.clone()));
        elem_names
    }

    /// Register a block-local `fn`, restoring the previous `fn_table`
    /// entry when the enclosing scope exits.
    pub(super) fn declare_fn(&mut self, name: &str, def: FnDef) {
        let prior = self.fn_table.insert(name.to_string(), def);
        if let Some(frame) = self.scopes.last_mut() {
            frame.shadowed_fns.push((name.to_string(), prior));
        }
    }

    /// Mark `name` as already bound at instantiation (inputs, captures,
    /// loop variables) so no later `Let` reuses it. The name stops
    /// being a loop-only one: `rolled_loop_var_name` re-registers it
    /// right after reserving, every other caller binds something a
    /// later loop variable must not hide.
    pub(super) fn reserve_name(&mut self, name: &str) {
        self.emitted_names.insert(name.to_string());
        self.loop_var_names.remove(name);
    }

    /// The name a rolled `for` loop binds its variable `var` under.
    ///
    /// The instantiator binds a loop variable by name for the duration
    /// of the loop, hiding any other binding of that name. That is
    /// harmless when the hidden binding cannot be named inside the body
    /// — but an inlined function reads the bindings of its *definition*
    /// site, so a `let i` it closes over, or the `i` of an enclosing
    /// loop, stays reachable from a call inside `for i in ..`. The plain
    /// name is therefore kept only while no such binding can exist: it
    /// was never emitted, or only by loops that are already closed
    /// (an input declared since then takes the name back, see
    /// [`Self::reserve_name`]). Otherwise the loop gets a fresh name.
    pub(super) fn rolled_loop_var_name(&mut self, var: &str) -> String {
        let taken = self.emitted_names.contains(var)
            && (!self.loop_var_names.contains(var)
                || self.active_loop_vars.iter().any(|v| v == var));
        if taken {
            return self.fresh_ssa_name(var, 0);
        }
        self.reserve_name(var);
        self.loop_var_names.insert(var.to_string());
        var.to_string()
    }

    /// Allocate a never-before-emitted binding name derived from `base`
    /// for a node that also binds `elems` element names `{name}_{i}`
    /// (0 for scalars). The first request for `base` returns it
    /// unchanged; later ones return `{base}${id}`.
    pub(super) fn fresh_ssa_name(&mut self, base: &str, elems: usize) -> String {
        let mut candidate = base.to_string();
        loop {
            let free = !self.emitted_names.contains(&candidate)
                && (0..elems).all(|i| !self.emitted_names.contains(&format!("{candidate}_{i}")));
            if free {
                break;
            }
            candidate = format!("{base}${}", self.fresh_name_counter);
            self.fresh_name_counter = self.fresh_name_counter.wrapping_add(1);
        }
        for i in 0..elems {
            self.emitted_names.insert(format!("{candidate}_{i}"));
        }
        self.emitted_names.insert(candidate.clone());
        candidate
    }

    /// The name the instantiator knows the array `source_name` by.
    ///
    /// Every array binding names its elements `{ssa}_{i}` (see
    /// [`Self::declare_array`], input declarations and captured arrays),
    /// so the base is recovered from element 0. Captured arrays whose
    /// shape is only known at instantiation resolve to their own name.
    pub(super) fn array_ssa_name(&self, source_name: &str) -> String {
        if let Some(CompEnvValue::Array(elems)) = self.env.get(source_name) {
            if let Some(base) = elems.first().and_then(|e| e.strip_suffix("_0")) {
                return base.to_string();
            }
        }
        source_name.to_string()
    }
}
