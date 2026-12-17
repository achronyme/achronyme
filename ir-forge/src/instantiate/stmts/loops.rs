use std::borrow::Cow;

use memory::{FieldBackend, FieldElement};
use rustc_hash::FxHashMap;

use super::super::utils::fe_to_u64;
use super::super::{InstEnvValue, Instantiator, MAX_INSTANTIATE_ITERATIONS};
use crate::error::ProveIrError;
use crate::types::*;

impl<'a, F: FieldBackend> Instantiator<'a, F> {
    pub(super) fn emit_for(
        &mut self,
        var: &'a str,
        range: &ForRange,
        body: &'a [CircuitNode],
    ) -> Result<(), ProveIrError> {
        match range {
            ForRange::Literal { start, end } => self.emit_range_loop(var, *start, *end, body),
            ForRange::WithCapture { start, end_capture } => {
                let end = if let Some((parent_depth, sub_expr)) =
                    self.lookup_param_sub_at(self.active_depth, end_capture)
                {
                    let fe = self.eval_const_expr_at(parent_depth, sub_expr)?;
                    fe_to_u64(&fe, end_capture)?
                } else {
                    let full = self.qualify_full_name(end_capture);
                    let end_fe = self
                        .captures
                        .get(&full)
                        .or_else(|| self.captures.get(end_capture))
                        .ok_or_else(|| ProveIrError::UnsupportedOperation {
                            description: format!(
                                "missing capture value for loop bound `{end_capture}`"
                            ),
                            span: None,
                        })?;
                    fe_to_u64(end_fe, end_capture)?
                };
                self.emit_range_loop(var, *start, end, body)
            }
            ForRange::WithExpr { start, end_expr } => {
                let end = self.eval_const_expr_u64(end_expr)?;
                self.emit_range_loop(var, *start, end, body)
            }
            ForRange::Array(arr_name) => {
                let elems = match self.env_get(arr_name) {
                    Some(InstEnvValue::Array(elems)) => elems.clone(),
                    _ => {
                        return Err(ProveIrError::UnsupportedOperation {
                            description: format!("for loop iterable `{arr_name}` is not an array"),
                            span: None,
                        });
                    }
                };

                self.with_saved_var(var, |this| {
                    for elem_var in &elems {
                        this.env_insert_local(Cow::Borrowed(var), InstEnvValue::Scalar(*elem_var));
                        for node in body {
                            this.emit_node(node)?;
                        }
                    }
                    Ok(())
                })
            }
        }
    }
    /// Unroll a numeric range loop: `for var in start..end { body }`.
    ///
    /// Two emission strategies:
    ///
    /// 1. **Eager unroll** — when [`Self::body_is_const_tractable`]
    ///    proves every expression in `body` would resolve via
    ///    [`Self::eval_const_expr`] under `var = Const(i)`, the loop
    ///    is fully unrolled at instantiate time. Each iteration binds
    ///    `var` to a fresh `Const(i)` SSA, so downstream fast paths
    ///    in `emit_shift_dispatch` / BitAnd-Or-Xor fold the entire
    ///    iteration body to constants without emitting Decompose /
    ///    SymbolicShift chains. This is the path that closes the
    ///    SHA-256 outer-wrapper +N c-per-input-bit residual.
    ///
    ///    Eager unroll is also **mandatory** — regardless of
    ///    tractability — for two body shapes the symbolic replay
    ///    cannot represent: a body containing `CircuitNode::If`
    ///    (a symbolic `var` would emit both branches), and a body
    ///    with a *loop-carried rebinding* (see
    ///    [`Self::loop_carried_rebinds`]): `Let w = w + 10` over a
    ///    `w` bound before the loop. The replay resets every
    ///    body-defined SSA var to its pre-loop binding before each
    ///    iteration, so a rolled carry would silently compute
    ///    `f(w₀)` instead of `fⁿ(w₀)`.
    ///
    /// 2. **Symbolic loop** (fallback) — allocate one fresh SSA slot
    ///    for `var`, switch the sink to a sub-buffer via
    ///    [`InstrSink::begin_symbolic_loop`], emit body **once** with
    ///    `var` symbolically bound to that slot, then close with
    ///    [`InstrSink::finish_symbolic_loop`] which folds the
    ///    sub-buffer into a single
    ///    [`ExtendedInstruction::LoopUnroll`] in the outer scope.
    ///    The Lysis lifter's executor handles the per-iteration
    ///    value binding at run time — needed for bodies that read
    ///    signal arrays or contain non-const-foldable operations.
    fn emit_range_loop(
        &mut self,
        var: &'a str,
        start: u64,
        end: u64,
        body: &'a [CircuitNode],
    ) -> Result<(), ProveIrError> {
        let iterations = end.saturating_sub(start);
        if iterations > MAX_INSTANTIATE_ITERATIONS {
            return Err(ProveIrError::RangeTooLarge {
                iterations,
                max: MAX_INSTANTIATE_ITERATIONS,
                span: None,
            });
        }

        // Eager-unroll path: bind `var` to Const(i) per iteration so
        // every read inside the body resolves to a constant via
        // env + const_value_of, letting `eval_const_expr` fold the
        // entire iteration body without materialising Decompose /
        // SymbolicShift IR. Also mandatory whenever the body contains
        // `CircuitNode::If`, because a symbolic `iter_var` would fail
        // `eval_const_expr(cond)` and unsoundly emit BOTH branches.
        //
        // Likewise mandatory when the body rebinds an outer binding
        // it also reads before rebinding (a loop carry). ProveIR
        // `Let` is a sequential rebind; only per-iteration emission
        // threads iteration `i`'s value into iteration `i + 1`. The
        // frontends unroll these loops themselves — this guard keeps
        // every producer of ProveIR (Circom, `.ach`, direct builders)
        // sound even if one of them leaves such a loop rolled.
        // Only computed when the cheaper triggers did not already
        // decide for eager unroll.
        //
        // And when a `Mux` in the body selects on the loop variable
        // (`if i == 1 { range_check(arr[i], 4) }` with no statement in
        // either branch lowers to exactly that): against a symbolic
        // `var` the condition is not a constant, so both operands —
        // and the constraints they carry — would be emitted for every
        // iteration instead of the selected one only.
        let eager = self.body_is_const_tractable(body, var)
            || body_contains_if(body)
            || body_muxes_on_loop_var(body, var)
            || {
                let rebinds = self.outer_rebinds(body, var);
                body_reads_before_rebinding(body, &rebinds)
            };
        if eager {
            return self.with_saved_var(var, |this| {
                for i in start..end {
                    let const_v = this.emit_const(FieldElement::<F>::from_u64(i));
                    this.env_insert_local(Cow::Borrowed(var), InstEnvValue::Scalar(const_v));
                    for node in body {
                        this.emit_node(node)?;
                    }
                }
                Ok(())
            });
        }

        // Symbolic-loop fallback. Allocate iter_var BEFORE the body,
        // in the outer scope, so the LoopUnroll node refers to a slot
        // declared in the parent's namespace (the executor's loop
        // machinery binds it per iteration there).
        //
        // A zero-iteration range (`start >= end`) still takes this
        // path — the extended stream keeps its `LoopUnroll(start,
        // start)` node, which every consumer expands to nothing — but
        // the single symbolic emission of a body that never runs must
        // leave no trace in the environment. It would otherwise
        // re-point everything the body binds at SSA vars no iteration
        // defines: outer `Let`s, `LetArray` / `Decompose` element
        // names, const-index array slots, `comp.x` wiring (which also
        // evicts the matching entry from the child table), child
        // component frames, and loop-local scratch that should not
        // exist at all. The whole active frame is snapshotted and put
        // back, so no per-node bookkeeping can fall out of sync with
        // the node set.
        //
        // The same holds for the walk-wide fact tables the body feeds:
        // `const_cache` / `const_values` would keep handing out the
        // SSA var of a `Const` no iteration emits, and `proven_bool`
        // would remember a `RangeCheck` that never reaches the
        // circuit — letting a later `!x` skip its boolean enforcement.
        let empty_range_frame = (iterations == 0).then(|| self.snapshot_active_frame());
        let empty_range_facts = (iterations == 0).then(|| self.proven_bool.clone());
        let iter_var = self.fresh_var();
        if self.keeps_metadata() {
            let full = self.qualify_full_name(var);
            self.set_name(iter_var, full);
        }
        self.sink.begin_symbolic_loop();
        let result = self.with_saved_var(var, |this| {
            this.env_insert_local(Cow::Borrowed(var), InstEnvValue::Scalar(iter_var));
            for node in body {
                this.emit_node(node)?;
            }
            Ok(())
        });
        match result {
            Ok(()) => self
                .sink
                .finish_symbolic_loop(iter_var, start as i64, end as i64),
            // A body that failed mid-emission is truncated: drop it
            // instead of folding (or replaying) the partial stream.
            Err(_) => self.sink.abort_symbolic_loop(),
        }
        // Restored on `Ok` and `Err` alike.
        if let Some(frame) = empty_range_frame {
            self.restore_active_frame(frame);
        }
        if let Some(proven_bool) = empty_range_facts {
            self.proven_bool = proven_bool;
            // Every `Const` the dead body emitted got a var allocated
            // after `iter_var` (`fresh_var` is monotonic); older
            // entries are untouched because `emit_const` never
            // replaces a cached value.
            self.const_values.retain(|var, _| var.0 < iter_var.0);
            self.const_cache.retain(|_, var| var.0 < iter_var.0);
        }
        result
    }

    /// Clone the active frame's bindings: its locals and the exported
    /// locals of its direct child components.
    fn snapshot_active_frame(&self) -> FrameSnapshot<'a> {
        if self.active_depth == 0 {
            (self.env.clone(), self.root_children.clone())
        } else {
            let frame = &self.comp_stack[self.active_depth - 1];
            (frame.locals.clone(), frame.children.clone())
        }
    }

    /// Put back a frame captured by [`Self::snapshot_active_frame`],
    /// dropping every binding made since.
    fn restore_active_frame(&mut self, (locals, children): FrameSnapshot<'a>) {
        if self.active_depth == 0 {
            self.env = locals;
            self.root_children = children;
        } else {
            let frame = &mut self.comp_stack[self.active_depth - 1];
            frame.locals = locals;
            frame.children = children;
        }
    }

    /// Bindings `body` (re)binds, at any nesting depth, that already
    /// exist when the loop starts — the bindings a rolled loop could
    /// carry across iterations. See [`Rebinds`] for what is collected.
    ///
    /// Excluded: the loop's own iteration variable, and scalar writes
    /// onto a public output wire (those emit an `AssertEq` and never
    /// rebind). A name first bound inside the body is loop-local
    /// scratch and is not reported, which keeps two sequential loops
    /// that reuse a scratch name (`tmp`) on the symbolic path as long
    /// as each writes it before reading it.
    fn outer_rebinds(&self, body: &'a [CircuitNode], var: &str) -> Rebinds<'a> {
        let mut rebinds = Rebinds::default();
        collect_rebound_names(body, Some(var), &mut rebinds);
        rebinds.scalars.retain(|name| {
            *name != var && self.output_pub_var(name).is_none() && self.env_get(name).is_some()
        });
        rebinds
            .arrays
            .retain(|name| *name != var && self.env_get(name).is_some());
        rebinds
            .components
            .retain(|name| self.has_child_component(name));
        for names in [
            &mut rebinds.scalars,
            &mut rebinds.arrays,
            &mut rebinds.components,
        ] {
            names.sort_unstable();
            names.dedup();
        }
        rebinds
    }

    /// True iff the active frame already holds the outputs of a
    /// component instance named `comp_name`.
    fn has_child_component(&self, comp_name: &str) -> bool {
        let children = if self.active_depth == 0 {
            &self.root_children
        } else {
            &self.comp_stack[self.active_depth - 1].children
        };
        children.contains_key(comp_name)
    }

    /// True iff `body` would emit only constant SSAs / pure constraint
    /// statements when `iter_var` is bound to a `Const(i)` SSA in env.
    /// Bias is toward false negatives: the predicate may say "no" on a
    /// body that would in fact fold (missing an optimization) but must
    /// never say "yes" on a body that emits Decompose / SymbolicShift /
    /// witness Inputs (which would silently break the symbolic-loop
    /// invariant the walker relies on).
    pub(in crate::instantiate) fn body_is_const_tractable(
        &self,
        body: &[CircuitNode],
        iter_var: &str,
    ) -> bool {
        body.iter()
            .all(|n| self.node_is_const_tractable(n, iter_var))
    }

    fn node_is_const_tractable(&self, node: &CircuitNode, iter_var: &str) -> bool {
        match node {
            CircuitNode::AssertEq { lhs, rhs, .. } => {
                self.expr_is_const_tractable(lhs, iter_var)
                    && self.expr_is_const_tractable(rhs, iter_var)
            }
            CircuitNode::Assert { expr, .. } | CircuitNode::Expr { expr, .. } => {
                self.expr_is_const_tractable(expr, iter_var)
            }
            CircuitNode::LetIndexed { index, value, .. } => {
                self.expr_is_const_tractable(index, iter_var)
                    && self.expr_is_const_tractable(value, iter_var)
            }
            CircuitNode::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.expr_is_const_tractable(cond, iter_var)
                    && self.body_is_const_tractable(then_body, iter_var)
                    && self.body_is_const_tractable(else_body, iter_var)
            }
            // Conservative: nested loops, let-bindings, witness
            // declarations, decomposes, gadget calls — all introduce
            // SSA shapes that intra-iter forward-flow analysis would
            // need to track. Falling back to symbolic for these is
            // safe and covers the wrapper-loop case without the
            // analysis surface.
            CircuitNode::For { .. }
            | CircuitNode::Let { .. }
            | CircuitNode::LetArray { .. }
            | CircuitNode::Decompose { .. }
            | CircuitNode::WitnessHint { .. }
            | CircuitNode::WitnessArrayDecl { .. }
            | CircuitNode::WitnessHintIndexed { .. }
            | CircuitNode::WitnessCall { .. }
            | CircuitNode::ComponentCall { .. } => false,
        }
    }

    fn expr_is_const_tractable(&self, expr: &CircuitExpr, iter_var: &str) -> bool {
        self.expr_is_const_tractable_at(self.active_depth, expr, iter_var, self.active_depth)
    }

    fn expr_is_const_tractable_at(
        &self,
        depth: usize,
        expr: &CircuitExpr,
        iter_var: &str,
        iter_depth: usize,
    ) -> bool {
        match expr {
            CircuitExpr::Const(_) => true,
            CircuitExpr::Capture(name) => {
                if let Some((parent_depth, sub_expr)) = self.lookup_param_sub_at(depth, name) {
                    return self.expr_is_const_tractable_at(
                        parent_depth,
                        sub_expr,
                        iter_var,
                        iter_depth,
                    );
                }
                let full = self.qualify_full_name_at(depth, name);
                self.captures.contains_key(&full) || self.captures.contains_key(name)
            }
            CircuitExpr::Var(name) | CircuitExpr::Input(name) => {
                if depth == iter_depth && name == iter_var {
                    return true;
                }
                matches!(
                    self.env_get_at(depth, name),
                    Some(InstEnvValue::Scalar(ssa)) if self.const_value_of(*ssa).is_some()
                )
            }
            CircuitExpr::BinOp { lhs, rhs, .. }
            | CircuitExpr::IntDiv { lhs, rhs, .. }
            | CircuitExpr::IntMod { lhs, rhs, .. }
            | CircuitExpr::BitAnd { lhs, rhs, .. }
            | CircuitExpr::BitOr { lhs, rhs, .. }
            | CircuitExpr::BitXor { lhs, rhs, .. }
            | CircuitExpr::Comparison { lhs, rhs, .. }
            | CircuitExpr::BoolOp { lhs, rhs, .. } => {
                self.expr_is_const_tractable_at(depth, lhs, iter_var, iter_depth)
                    && self.expr_is_const_tractable_at(depth, rhs, iter_var, iter_depth)
            }
            CircuitExpr::ShiftR { operand, shift, .. }
            | CircuitExpr::ShiftL { operand, shift, .. } => {
                self.expr_is_const_tractable_at(depth, operand, iter_var, iter_depth)
                    && self.expr_is_const_tractable_at(depth, shift, iter_var, iter_depth)
            }
            CircuitExpr::UnaryOp { operand, .. } | CircuitExpr::BitNot { operand, .. } => {
                self.expr_is_const_tractable_at(depth, operand, iter_var, iter_depth)
            }
            CircuitExpr::Mux {
                cond,
                if_true,
                if_false,
            } => {
                self.expr_is_const_tractable_at(depth, cond, iter_var, iter_depth)
                    && self.expr_is_const_tractable_at(depth, if_true, iter_var, iter_depth)
                    && self.expr_is_const_tractable_at(depth, if_false, iter_var, iter_depth)
            }
            CircuitExpr::Pow { base, .. } => {
                self.expr_is_const_tractable_at(depth, base, iter_var, iter_depth)
            }
            CircuitExpr::ArrayLen(name) => {
                matches!(self.env_get_at(depth, name), Some(InstEnvValue::Array(_)))
            }
            CircuitExpr::ArrayIndex { array, index } => {
                if !self.expr_is_const_tractable_at(depth, index, iter_var, iter_depth) {
                    return false;
                }
                match self.env_get_at(depth, array) {
                    Some(InstEnvValue::Array(elems)) => {
                        elems.iter().all(|&ssa| self.const_value_of(ssa).is_some())
                    }
                    _ => false,
                }
            }
            CircuitExpr::PoseidonHash { .. }
            | CircuitExpr::PoseidonMany(_)
            | CircuitExpr::RangeCheck { .. }
            | CircuitExpr::MerkleVerify { .. }
            | CircuitExpr::LoopVar(_) => false,
        }
    }

    /// Save a variable's env binding in the active frame, run a closure, then restore it.
    fn with_saved_var<Func>(&mut self, var: &'a str, f: Func) -> Result<(), ProveIrError>
    where
        Func: FnOnce(&mut Self) -> Result<(), ProveIrError>,
    {
        let saved = self.env_get_local(var).cloned();
        let result = f(self);
        match saved {
            Some(v) => {
                self.env_insert_local(Cow::Borrowed(var), v);
            }
            None => {
                self.env_remove_local(var);
            }
        }
        result
    }
}

type FrameLocals<'a> = FxHashMap<Cow<'a, str>, InstEnvValue>;

/// Locals and direct-children table of one instantiation frame.
type FrameSnapshot<'a> = (FrameLocals<'a>, FxHashMap<&'a str, FrameLocals<'a>>);

fn body_contains_if(body: &[CircuitNode]) -> bool {
    body.iter().any(|node| match node {
        CircuitNode::If { .. } => true,
        CircuitNode::For { body, .. } => body_contains_if(body),
        _ => false,
    })
}

/// True iff `body` evaluates a `Mux` whose condition depends on the
/// loop variable `var` — read directly, or through a binding the body
/// derives from it (`Let $cond = i == 1; Mux($cond, …)`).
///
/// Nested `For` bodies and `If` branches are searched too. Derived
/// bindings are tracked in emission order and never dropped, which can
/// only over-approximate; the cost of a false positive is an eager
/// unroll of a loop that could have stayed rolled.
fn body_muxes_on_loop_var(body: &[CircuitNode], var: &str) -> bool {
    let mut derived = LoopVarDerived {
        scalars: vec![var],
        arrays: Vec::new(),
    };
    seq_muxes_on_loop_var(body, &mut derived)
}

/// Names whose value depends on a loop variable.
struct LoopVarDerived<'n> {
    scalars: Vec<&'n str>,
    /// Arrays with a derived element; covers their element names too.
    arrays: Vec<&'n str>,
}

impl LoopVarDerived<'_> {
    fn covers(&self, name: &str) -> bool {
        self.scalars.contains(&name)
            || self.arrays.contains(&name)
            || array_of_element(name).is_some_and(|base| self.arrays.contains(&base))
    }

    fn reads(&self, expr: &CircuitExpr) -> bool {
        expr_reads_name(expr, &|n| self.covers(n))
    }

    /// True iff `expr` contains a `Mux` whose condition reads one of
    /// these names.
    fn muxed_in(&self, expr: &CircuitExpr) -> bool {
        expr_any(
            expr,
            &|e| matches!(e, CircuitExpr::Mux { cond, .. } if self.reads(cond)),
        )
    }
}

fn seq_muxes_on_loop_var<'n>(body: &'n [CircuitNode], derived: &mut LoopVarDerived<'n>) -> bool {
    body.iter().any(|node| match node {
        CircuitNode::Let { name, value, .. } => {
            if derived.muxed_in(value) {
                return true;
            }
            if derived.reads(value) {
                derived.scalars.push(name.as_str());
            }
            false
        }
        CircuitNode::LetArray { name, elements, .. } => {
            if elements.iter().any(|e| derived.muxed_in(e)) {
                return true;
            }
            if elements.iter().any(|e| derived.reads(e)) {
                derived.arrays.push(name.as_str());
            }
            false
        }
        CircuitNode::Decompose { name, value, .. } => {
            if derived.muxed_in(value) {
                return true;
            }
            if derived.reads(value) {
                derived.arrays.push(name.as_str());
            }
            false
        }
        CircuitNode::LetIndexed {
            array,
            index,
            value,
            ..
        } => {
            if derived.muxed_in(index) || derived.muxed_in(value) {
                return true;
            }
            if derived.reads(value) {
                derived.arrays.push(array.as_str());
            }
            false
        }
        CircuitNode::AssertEq { lhs, rhs, .. } => derived.muxed_in(lhs) || derived.muxed_in(rhs),
        CircuitNode::Assert { expr, .. } | CircuitNode::Expr { expr, .. } => derived.muxed_in(expr),
        CircuitNode::WitnessHint { hint, .. } | CircuitNode::WitnessHintIndexed { hint, .. } => {
            derived.muxed_in(hint)
        }
        CircuitNode::WitnessCall { input_signals, .. } => {
            input_signals.iter().any(|e| derived.muxed_in(e))
        }
        CircuitNode::ComponentCall { param_subs, .. } => {
            param_subs.iter().any(|(_, e)| derived.muxed_in(e))
        }
        CircuitNode::For { body, .. } => seq_muxes_on_loop_var(body, derived),
        CircuitNode::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            derived.muxed_in(cond)
                || seq_muxes_on_loop_var(then_body, derived)
                || seq_muxes_on_loop_var(else_body, derived)
        }
        CircuitNode::WitnessArrayDecl { .. } => false,
    })
}

/// True iff `pred` holds for `expr` or one of its sub-expressions.
fn expr_any(expr: &CircuitExpr, pred: &dyn Fn(&CircuitExpr) -> bool) -> bool {
    if pred(expr) {
        return true;
    }
    match expr {
        CircuitExpr::Const(_)
        | CircuitExpr::Capture(_)
        | CircuitExpr::LoopVar(_)
        | CircuitExpr::Var(_)
        | CircuitExpr::Input(_)
        | CircuitExpr::ArrayLen(_) => false,
        CircuitExpr::ArrayIndex { index, .. } => expr_any(index, pred),
        CircuitExpr::BinOp { lhs, rhs, .. }
        | CircuitExpr::IntDiv { lhs, rhs, .. }
        | CircuitExpr::IntMod { lhs, rhs, .. }
        | CircuitExpr::BitAnd { lhs, rhs, .. }
        | CircuitExpr::BitOr { lhs, rhs, .. }
        | CircuitExpr::BitXor { lhs, rhs, .. }
        | CircuitExpr::Comparison { lhs, rhs, .. }
        | CircuitExpr::BoolOp { lhs, rhs, .. } => expr_any(lhs, pred) || expr_any(rhs, pred),
        CircuitExpr::ShiftR { operand, shift, .. } | CircuitExpr::ShiftL { operand, shift, .. } => {
            expr_any(operand, pred) || expr_any(shift, pred)
        }
        CircuitExpr::UnaryOp { operand, .. } | CircuitExpr::BitNot { operand, .. } => {
            expr_any(operand, pred)
        }
        CircuitExpr::Mux {
            cond,
            if_true,
            if_false,
        } => expr_any(cond, pred) || expr_any(if_true, pred) || expr_any(if_false, pred),
        CircuitExpr::Pow { base, .. } => expr_any(base, pred),
        CircuitExpr::PoseidonHash { left, right } => expr_any(left, pred) || expr_any(right, pred),
        CircuitExpr::PoseidonMany(args) => args.iter().any(|a| expr_any(a, pred)),
        CircuitExpr::RangeCheck { value, .. } => expr_any(value, pred),
        CircuitExpr::MerkleVerify { root, leaf, .. } => {
            expr_any(root, pred) || expr_any(leaf, pred)
        }
    }
}

/// The bindings a loop body writes, by kind.
///
/// - `scalars`: `Let`, `WitnessHint`, and every `WitnessCall` output.
/// - `arrays`: `LetArray`, `Decompose`, `WitnessArrayDecl`, and a
///   `LetIndexed` / `WitnessHintIndexed` whose index does not depend
///   on the loop variable (`a[0] = a[0] + 10` hits the same slot every
///   iteration; `o[i] <== expr` hits a fresh one and is not a
///   rebinding). An array entry also stands for its element names
///   (`a_0`, `a_1`, …), which `LetArray` / `Decompose` / a const-index
///   write bind alongside the array itself.
/// - `components`: `ComponentCall` instance names, standing for every
///   `comp.signal` the call leaves in the parent frame.
#[derive(Default, Clone)]
struct Rebinds<'a> {
    scalars: Vec<&'a str>,
    arrays: Vec<&'a str>,
    components: Vec<&'a str>,
}

impl Rebinds<'_> {
    fn is_empty(&self) -> bool {
        self.scalars.is_empty() && self.arrays.is_empty() && self.components.is_empty()
    }

    /// True iff a read of `name` reads one of these bindings.
    fn covers(&self, name: &str) -> bool {
        self.scalars.contains(&name)
            || self.arrays.contains(&name)
            || array_of_element(name).is_some_and(|base| self.arrays.contains(&base))
            || (!self.components.is_empty()
                && name
                    .match_indices('.')
                    .any(|(dot, _)| self.components.contains(&&name[..dot])))
    }
}

/// `Some("a")` for an element name `a_<digits>` (see `join_indexed`).
fn array_of_element(name: &str) -> Option<&str> {
    let (base, index) = name.rsplit_once('_')?;
    (!index.is_empty() && index.bytes().all(|b| b.is_ascii_digit())).then_some(base)
}

/// Every binding written anywhere in `body`, descending into nested
/// `For` bodies and `If` branches. `var` is the variable of the loop
/// being judged (`None` once a nested loop shadows it): an indexed
/// write only counts as a rebinding when its index does not read it.
///
/// The match is exhaustive on purpose — a new binding-producing node
/// must be classified here before it compiles.
fn collect_rebound_names<'a>(body: &'a [CircuitNode], var: Option<&str>, out: &mut Rebinds<'a>) {
    for node in body {
        match node {
            CircuitNode::Let { name, .. } | CircuitNode::WitnessHint { name, .. } => {
                out.scalars.push(name.as_str());
            }
            CircuitNode::WitnessCall {
                output_bindings, ..
            } => out
                .scalars
                .extend(output_bindings.iter().map(String::as_str)),
            CircuitNode::LetArray { name, .. }
            | CircuitNode::Decompose { name, .. }
            | CircuitNode::WitnessArrayDecl { name, .. } => out.arrays.push(name.as_str()),
            CircuitNode::LetIndexed { array, index, .. }
            | CircuitNode::WitnessHintIndexed { array, index, .. } => {
                let per_iteration_slot = var.is_some_and(|v| expr_reads_name(index, &|n| n == v));
                if !per_iteration_slot {
                    out.arrays.push(array.as_str());
                }
            }
            CircuitNode::ComponentCall { comp_name, .. } => {
                out.components.push(comp_name.as_str());
            }
            CircuitNode::For {
                var: inner, body, ..
            } => {
                let var = var.filter(|v| *v != inner.as_str());
                collect_rebound_names(body, var, out);
            }
            CircuitNode::If {
                then_body,
                else_body,
                ..
            } => {
                collect_rebound_names(then_body, var, out);
                collect_rebound_names(else_body, var, out);
            }
            CircuitNode::AssertEq { .. }
            | CircuitNode::Assert { .. }
            | CircuitNode::Expr { .. } => {}
        }
    }
}

/// True iff `body` reads one of `candidates` before rebinding it on
/// the same straight-line path — a loop-carried use: the value read
/// in iteration `i + 1` is the one iteration `i` bound.
///
/// `candidates` are the outer bindings the body rebinds (see
/// `Instantiator::outer_rebinds`). The walk is sequential:
///
/// - a read of a candidate that no earlier node on the current path
///   has (re)bound is a carry — `Let w = w + 10`, or `Let t = w` ahead
///   of `Let w = …`, or a read inside a nested loop / branch;
/// - a binding made at the current level covers every later read
///   (`Let w = k; AssertEq(w, …)` is not a carry: each iteration
///   overwrites `w` before using it);
/// - only a WHOLE rebinding covers: `LetArray` / `Decompose` replace
///   the array and all its elements, whereas an indexed write
///   (`a[0] = …`) replaces one slot and reads the rest of the array,
///   so it is itself a read of `a` and never covers it. A
///   `WitnessArrayDecl` over an array that already exists is a no-op
///   and covers nothing either;
/// - bindings made inside a nested `For` body or an `If` branch do not
///   cover reads after that node, because the nested body may run
///   zero times / the branch may not be taken.
///
/// The nested loop's own carries are judged when `emit_range_loop`
/// reaches that loop.
fn body_reads_before_rebinding(body: &[CircuitNode], candidates: &Rebinds<'_>) -> bool {
    if candidates.is_empty() {
        return false;
    }
    let mut bound = Rebinds::default();
    seq_reads_before_rebinding(body, candidates, &mut bound)
}

fn seq_reads_before_rebinding<'n>(
    body: &'n [CircuitNode],
    candidates: &Rebinds<'_>,
    bound: &mut Rebinds<'n>,
) -> bool {
    body.iter()
        .any(|node| node_reads_before_rebinding(node, candidates, bound))
}

fn node_reads_before_rebinding<'n>(
    node: &'n CircuitNode,
    candidates: &Rebinds<'_>,
    bound: &mut Rebinds<'n>,
) -> bool {
    // A candidate read that the current path has not rebound yet.
    let carried = |name: &str, bound: &Rebinds<'_>| candidates.covers(name) && !bound.covers(name);
    let reads =
        |expr: &CircuitExpr, bound: &Rebinds<'_>| expr_reads_name(expr, &|n| carried(n, bound));
    match node {
        CircuitNode::Let { name, value, .. } => {
            if reads(value, bound) {
                return true;
            }
            bound.scalars.push(name.as_str());
            false
        }
        CircuitNode::LetArray { name, elements, .. } => {
            if elements.iter().any(|e| reads(e, bound)) {
                return true;
            }
            bound.arrays.push(name.as_str());
            false
        }
        CircuitNode::Decompose { name, value, .. } => {
            if reads(value, bound) {
                return true;
            }
            bound.arrays.push(name.as_str());
            false
        }
        CircuitNode::WitnessHint { name, hint, .. } => {
            if reads(hint, bound) {
                return true;
            }
            bound.scalars.push(name.as_str());
            false
        }
        CircuitNode::WitnessArrayDecl { .. } => false,
        CircuitNode::WitnessCall {
            output_bindings,
            input_signals,
            ..
        } => {
            if input_signals.iter().any(|e| reads(e, bound)) {
                return true;
            }
            bound
                .scalars
                .extend(output_bindings.iter().map(String::as_str));
            false
        }
        CircuitNode::AssertEq { lhs, rhs, .. } => reads(lhs, bound) || reads(rhs, bound),
        CircuitNode::Assert { expr, .. } | CircuitNode::Expr { expr, .. } => reads(expr, bound),
        // An indexed write updates one slot of an existing array, so
        // it reads the array binding as well as its operands — and
        // leaves the array uncovered for later reads.
        CircuitNode::LetIndexed {
            array,
            index,
            value,
            ..
        }
        | CircuitNode::WitnessHintIndexed {
            array,
            index,
            hint: value,
            ..
        } => carried(array, bound) || reads(index, bound) || reads(value, bound),
        // The expanded body reads its input wiring (`comp.in`) from
        // this frame and rebinds every `comp.signal` on return.
        CircuitNode::ComponentCall {
            comp_name,
            param_subs,
            ..
        } => {
            let prefix_len = comp_name.len();
            // Wiring is a scalar (`c.in`) or a whole array (`c.in`
            // bound by `LetArray`).
            let mut wiring = candidates.scalars.iter().chain(candidates.arrays.iter());
            let reads_wiring = wiring.any(|name| {
                name.len() > prefix_len
                    && name.starts_with(comp_name.as_str())
                    && name.as_bytes()[prefix_len] == b'.'
                    && !bound.covers(name)
            });
            if reads_wiring || param_subs.iter().any(|(_, e)| reads(e, bound)) {
                return true;
            }
            bound.components.push(comp_name.as_str());
            false
        }
        CircuitNode::For { range, body, .. } => {
            let range_reads = match range {
                ForRange::WithExpr { end_expr, .. } => reads(end_expr, bound),
                ForRange::Array(name) => carried(name, bound),
                ForRange::Literal { .. } | ForRange::WithCapture { .. } => false,
            };
            if range_reads {
                return true;
            }
            let mut inner = bound.clone();
            seq_reads_before_rebinding(body, candidates, &mut inner)
        }
        CircuitNode::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            if reads(cond, bound) {
                return true;
            }
            let mut then_bound = bound.clone();
            if seq_reads_before_rebinding(then_body, candidates, &mut then_bound) {
                return true;
            }
            let mut else_bound = bound.clone();
            seq_reads_before_rebinding(else_body, candidates, &mut else_bound)
        }
    }
}

/// True iff `expr` references a name for which `hit` returns true —
/// as a scalar (`Var` / `Input`), an array (`ArrayIndex`, `ArrayLen`)
/// or a Merkle path / index array.
fn expr_reads_name(expr: &CircuitExpr, hit: &dyn Fn(&str) -> bool) -> bool {
    match expr {
        CircuitExpr::Const(_) | CircuitExpr::Capture(_) | CircuitExpr::LoopVar(_) => false,
        CircuitExpr::Var(name) | CircuitExpr::Input(name) | CircuitExpr::ArrayLen(name) => {
            hit(name)
        }
        CircuitExpr::ArrayIndex { array, index } => hit(array) || expr_reads_name(index, hit),
        CircuitExpr::BinOp { lhs, rhs, .. }
        | CircuitExpr::IntDiv { lhs, rhs, .. }
        | CircuitExpr::IntMod { lhs, rhs, .. }
        | CircuitExpr::BitAnd { lhs, rhs, .. }
        | CircuitExpr::BitOr { lhs, rhs, .. }
        | CircuitExpr::BitXor { lhs, rhs, .. }
        | CircuitExpr::Comparison { lhs, rhs, .. }
        | CircuitExpr::BoolOp { lhs, rhs, .. } => {
            expr_reads_name(lhs, hit) || expr_reads_name(rhs, hit)
        }
        CircuitExpr::ShiftR { operand, shift, .. } | CircuitExpr::ShiftL { operand, shift, .. } => {
            expr_reads_name(operand, hit) || expr_reads_name(shift, hit)
        }
        CircuitExpr::UnaryOp { operand, .. } | CircuitExpr::BitNot { operand, .. } => {
            expr_reads_name(operand, hit)
        }
        CircuitExpr::Mux {
            cond,
            if_true,
            if_false,
        } => {
            expr_reads_name(cond, hit)
                || expr_reads_name(if_true, hit)
                || expr_reads_name(if_false, hit)
        }
        CircuitExpr::Pow { base, .. } => expr_reads_name(base, hit),
        CircuitExpr::PoseidonHash { left, right } => {
            expr_reads_name(left, hit) || expr_reads_name(right, hit)
        }
        CircuitExpr::PoseidonMany(args) => args.iter().any(|a| expr_reads_name(a, hit)),
        CircuitExpr::RangeCheck { value, .. } => expr_reads_name(value, hit),
        CircuitExpr::MerkleVerify {
            root,
            leaf,
            path,
            indices,
        } => hit(path) || hit(indices) || expr_reads_name(root, hit) || expr_reads_name(leaf, hit),
    }
}
