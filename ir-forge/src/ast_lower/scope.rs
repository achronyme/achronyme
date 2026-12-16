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

use std::collections::HashSet;

use memory::FieldBackend;

use super::{CompEnvValue, FnDef, ProveIrCompiler};
use crate::error::ProveIrError;
use ir_core::IrType;

/// What a source name was bound to before a scope shadowed it.
struct PriorBinding {
    value: Option<CompEnvValue>,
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
}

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

    /// Run `f` inside a fresh function-call scope: in addition to the
    /// lexical undo log of [`Self::scoped`], caller `mut` state
    /// (`ssa_versions` and `mut_declared_types`) is saved and cleared so
    /// an inlined callee cannot mutate a caller's mutable bindings (nor
    /// bypass `for`-loop carry analysis). Restored on error too.
    pub(super) fn scoped_fn<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ProveIrError>,
    ) -> Result<T, ProveIrError> {
        let saved_versions = std::mem::take(&mut self.ssa_versions);
        let saved_mut_types = std::mem::take(&mut self.mut_declared_types);
        let result = self.scoped(f);
        self.ssa_versions = saved_versions;
        self.mut_declared_types = saved_mut_types;
        result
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
    /// loop variables) so no later `Let` reuses it.
    pub(super) fn reserve_name(&mut self, name: &str) {
        self.emitted_names.insert(name.to_string());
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
