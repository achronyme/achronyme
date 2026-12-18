//! Lowering environment — shared identifier resolution state.
//!
//! `LoweringEnv` tracks which identifiers are signal inputs, local
//! bindings, or template captures. It is shared across expression,
//! statement, and template lowering.

use std::collections::{HashMap, HashSet};

use ir_forge::types::FieldConst;

use super::error::LoweringError;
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
    /// Flattened size of every signal array this template declares, as
    /// evaluated by [`super::signals::compute_signal_shapes`] at the
    /// `signal` statement. The interface (`ProveInputDecl`s, the
    /// parent's view of a component) is sized from the same shapes, so
    /// the body's `SignalDecl` lowering registers exactly this size
    /// and rejects any disagreement.
    pub signal_sizes: HashMap<String, usize>,
    /// Signals, components and `var`s declared in this template scope,
    /// in the flattened namespace they all share: `a[1]` is emitted as
    /// `a_1`, so a separately declared `a_1` would silently replace it
    /// (or be replaced). Every declaration is checked here and the
    /// lowering fails closed on a collision.
    pub flat_names: ir_forge::flat_names::FlatNameRegistry,
    /// `var` names that are spelled like an array element
    /// (`<base>_<index>`). Kept apart from `flat_names`: a `var` is
    /// only ever in conflict with an *element* of a signal / component
    /// array, never with another declaration of its own name (block
    /// scopes legitimately reuse `var` names with different shapes).
    pub element_like_vars: HashSet<String>,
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
            signal_sizes: HashMap::new(),
            flat_names: ir_forge::flat_names::FlatNameRegistry::new(),
            element_like_vars: HashSet::new(),
        }
    }

    /// Declare a scalar signal or component in the flattened namespace.
    pub fn declare_flat_scalar(
        &mut self,
        name: &str,
        span: &diagnostics::Span,
    ) -> Result<(), LoweringError> {
        self.flat_names
            .declare_scalar(name)
            .map_err(|c| flat_name_error(&c, span))
    }

    /// Declare a signal array with `len` flattened elements
    /// (`None`: size not known in this lowering — every `name_<i>` is
    /// then treated as taken).
    pub fn declare_flat_array(
        &mut self,
        name: &str,
        len: Option<usize>,
        span: &diagnostics::Span,
    ) -> Result<(), LoweringError> {
        let len = len.unwrap_or(ir_forge::flat_names::UNKNOWN_ARRAY_LEN);
        self.check_vars_against_array(name, len, span)?;
        self.flat_names
            .declare_array(name, len)
            .map_err(|c| flat_name_error(&c, span))
    }

    /// Declare a component array (elements named `name_i`, `name_i_j`, …).
    ///
    /// A `var` is checked against every level the registry records for
    /// the declaration — `d`, and each row `d_<i>…` — so `var d_0_1`
    /// (an element of the row `d_0` of `component d[2][3]`) is caught
    /// whichever of the two is declared first.
    pub fn declare_flat_component_array(
        &mut self,
        name: &str,
        dims: &[Option<usize>],
        span: &diagnostics::Span,
    ) -> Result<(), LoweringError> {
        if !self.element_like_vars.is_empty() {
            let levels: HashMap<String, usize> =
                ir_forge::flat_names::segmented_array_levels(name, dims)
                    .into_iter()
                    .collect();
            self.check_vars_against_arrays(|base| levels.get(base).copied(), span)?;
        }
        self.flat_names
            .declare_segmented_array(name, dims)
            .map_err(|c| flat_name_error(&c, span))
    }

    /// Join the flattened namespaces of the two branches of a runtime
    /// `if` back into this scope (the branches were lowered against
    /// separate copies of `self`).
    ///
    /// Both branches are emitted into the one flat scope of the
    /// template, so everything either declares is taken from here on,
    /// and a name of one branch that aliases an array element of the
    /// other is a collision. The same declaration in both branches
    /// (`if (c) { var x = 1; } else { var x = 2; }`, `signal s[2]` in
    /// each) is not.
    pub fn merge_branch_flat_names(
        &mut self,
        branches: [&LoweringEnv; 2],
        span: &diagnostics::Span,
    ) -> Result<(), LoweringError> {
        for branch in branches {
            self.flat_names
                .merge(&branch.flat_names)
                .map_err(|c| flat_name_error(&c, span))?;
            self.element_like_vars
                .extend(branch.element_like_vars.iter().cloned());
        }
        // Each branch checked its own vars against its own arrays;
        // what is left is a var of one against an array of the other.
        let arrays = &self.flat_names;
        self.check_vars_against_arrays(|base| arrays.array_len(base), span)
    }

    /// Declare a `var`. Only its spelling as an element of a declared
    /// signal / component array is a conflict.
    pub fn declare_flat_var(
        &mut self,
        name: &str,
        span: &diagnostics::Span,
    ) -> Result<(), LoweringError> {
        let Some((base, index)) = ir_forge::flat_names::split_flat_element_name(name) else {
            return Ok(());
        };
        if let Some(len) = self.flat_names.array_len(base) {
            if index < len {
                return Err(flat_name_error(
                    &ir_forge::flat_names::FlatNameCollision::ElementAlias {
                        name: name.to_string(),
                        array: base.to_string(),
                        len,
                        index,
                    },
                    span,
                ));
            }
        }
        self.element_like_vars.insert(name.to_string());
        Ok(())
    }

    fn check_vars_against_array(
        &self,
        array: &str,
        len: usize,
        span: &diagnostics::Span,
    ) -> Result<(), LoweringError> {
        self.check_vars_against_arrays(|base| (base == array).then_some(len), span)
    }

    /// Reject any element-like `var` spelled as an element of one of
    /// the arrays `array_len` knows (base name → element count).
    fn check_vars_against_arrays(
        &self,
        array_len: impl Fn(&str) -> Option<usize>,
        span: &diagnostics::Span,
    ) -> Result<(), LoweringError> {
        // Sorted: which collision is reported must not depend on hash
        // order.
        let mut vars: Vec<&String> = self.element_like_vars.iter().collect();
        vars.sort();
        for var in vars {
            let Some((base, index)) = ir_forge::flat_names::split_flat_element_name(var) else {
                continue;
            };
            if let Some(len) = array_len(base) {
                if index < len {
                    return Err(flat_name_error(
                        &ir_forge::flat_names::FlatNameCollision::ElementAlias {
                            name: var.clone(),
                            array: base.to_string(),
                            len,
                            index,
                        },
                        span,
                    ));
                }
            }
        }
        Ok(())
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

fn flat_name_error(
    collision: &ir_forge::flat_names::FlatNameCollision,
    span: &diagnostics::Span,
) -> LoweringError {
    LoweringError::with_code(format!("name collision: {collision}"), "E215", span)
}
