//! Lowering environment — shared identifier resolution state.
//!
//! `LoweringEnv` tracks which identifiers are signal inputs, local
//! bindings, or template captures. It is shared across expression,
//! statement, and template lowering.

use std::collections::{HashMap, HashSet};

use ir_forge::types::FieldConst;

use super::utils::EvalValue;

/// Identifier resolution categories for lowering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarKind {
    /// A public or witness input signal.
    Input,
    /// A local let-binding (intermediate signal, variable, output signal).
    Local,
    /// A template parameter captured from the outer scope.
    Capture,
}

/// Environment for resolving identifiers during lowering.
///
/// Tracks which names are inputs, locals, or captures so that
/// `lower_expr` can emit the correct `CircuitExpr` variant.
#[derive(Clone)]
pub struct LoweringEnv {
    /// Signal inputs (public + witness) — resolve to `CircuitExpr::Input`.
    pub inputs: HashSet<String>,
    /// Local bindings (intermediates, outputs, vars) — resolve to `CircuitExpr::Var`.
    pub locals: HashSet<String>,
    /// Template parameters — resolve to `CircuitExpr::Capture`.
    pub captures: HashSet<String>,
    /// Arrays — maps base name to element count for index resolution.
    /// When `arr` is registered with size 3, `arr[0]` resolves to `arr_0`.
    pub arrays: HashMap<String, usize>,
    /// Multi-dimensional array strides for linearization.
    /// For `signal c[n][2]`, strides["c"] = [2], so c[i][j] → c[i*2+j].
    pub strides: HashMap<String, Vec<usize>>,
    /// Component array names — declared via `component muls[n]`.
    pub component_arrays: HashSet<String>,
    /// Template-local `var` array names — declared via `var prod_val[N];`
    /// (compile-time storage, materialised as per-slot `Let` shadows).
    /// Distinct from `arrays` (which also tracks signal arrays); the
    /// loop classifier consults this set to force lowering-time unroll
    /// for any body that reads or writes a slot, because the per-slot
    /// SSA bindings have no `WitnessArrayDecl` shape at instantiate
    /// time — symbolic-indexed reads cannot be deferred.
    pub local_var_arrays: HashSet<String>,
    /// Known constants — loop variables during manual unrolling.
    /// When set, `lower_expr` for `Ident("i")` emits `Const(val)`.
    pub known_constants: HashMap<String, FieldConst>,
    /// Compile-time-evaluable values seeded from `var name = expr;`
    /// declarations whose RHS folds against the current `param_values
    /// + known_constants` snapshot. Distinct from `known_constants`:
    /// only `all_constants()` consults it (loop bound resolution +
    /// component array sizing), so `lower_expr` keeps emitting the
    /// var as `CircuitExpr::Var(name)` and a subsequent
    /// reassignment (`x += ...`) is not silently folded into a stale
    /// literal. Required for circomlib patterns like `var n1 = n\2;
    ///   for (i = 0; i < n1; i++) ...` (gates.circom MultiAND).
    pub bound_const_vars: HashMap<String, FieldConst>,
    /// Known array constants — compile-time arrays from function calls
    /// like `var C[n] = POSEIDON_C(t)`.  Used to resolve `C[expr]`
    /// to a field constant during lowering.
    pub known_array_values: HashMap<String, EvalValue>,
    /// `var`s of this template declared with a nested (2D+) array
    /// literal that the body also writes element-wise. Fixed for the
    /// whole body (computed once from the AST). Their declaration
    /// materialises per-element slots; every other nested literal
    /// stays a pure `known_array_values` table.
    pub written_nested_literals: HashSet<String>,
    /// `true` if this env is for an inlined sub-template body
    /// (constructed in `components::lower_component_decl`). Sub-template
    /// envs are freshly built without the parent's signal-array
    /// declarations or component bindings in scope; the loop classifier
    /// uses this flag to force unroll for any indexed-assignment loop,
    /// preventing `SymbolicIndexedEffect` emissions that the outer
    /// instantiator can't resolve (the array isn't a `WitnessArrayDecl`
    /// visible across the inline boundary).
    pub is_inlined: bool,
}

impl LoweringEnv {
    pub fn new() -> Self {
        Self {
            inputs: HashSet::new(),
            locals: HashSet::new(),
            captures: HashSet::new(),
            arrays: HashMap::new(),
            strides: HashMap::new(),
            component_arrays: HashSet::new(),
            local_var_arrays: HashSet::new(),
            known_constants: HashMap::new(),
            bound_const_vars: HashMap::new(),
            known_array_values: HashMap::new(),
            written_nested_literals: HashSet::new(),
            is_inlined: false,
        }
    }

    /// Resolve an identifier to its kind, or None if unknown.
    pub fn resolve(&self, name: &str) -> Option<VarKind> {
        if self.inputs.contains(name) {
            Some(VarKind::Input)
        } else if self.locals.contains(name) {
            Some(VarKind::Local)
        } else if self.captures.contains(name) {
            Some(VarKind::Capture)
        } else {
            None
        }
    }

    /// Register an array variable with its element count.
    /// Individual element names (`name_0`, `name_1`, ...) are added as locals.
    pub fn register_array(&mut self, name: String, len: usize) {
        self.arrays.insert(name, len);
    }

    /// Collect all known names in scope (inputs, locals, captures, known constants).
    /// Used for "did you mean?" suggestions.
    pub fn all_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        names.extend(self.inputs.iter().cloned());
        names.extend(self.locals.iter().cloned());
        names.extend(self.captures.iter().cloned());
        names.extend(self.known_constants.keys().cloned());
        names
    }

    /// Resolve an array element access: `arr[idx]` → element name if idx is constant.
    pub fn resolve_array_element(&self, name: &str, index: usize) -> Option<String> {
        let len = self.arrays.get(name)?;
        if index < *len {
            Some(format!("{name}_{index}"))
        } else {
            None
        }
    }
}
