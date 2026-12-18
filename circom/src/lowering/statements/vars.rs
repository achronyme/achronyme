use diagnostics::SpanRange;
use ir_forge::types::{CircuitExpr, CircuitNode};

use crate::ast::Expr;

use super::super::context::LoweringContext;
use super::super::env::LoweringEnv;
use super::super::error::LoweringError;
use super::super::expressions::lower_expr;
use super::arrays::{expand_eval_value_to_nodes, try_eval_array_init};

/// Lower a variable declaration statement.
pub(super) fn lower_var_decl(
    names: &[String],
    dimensions: &[Expr],
    init: Option<&Expr>,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'_>,
) -> Result<(), LoweringError> {
    // `var X[N1][N2]...;` (no init): allocate zero-initialized
    // per-element Lets when all dimensions are compile-time constants.
    // The polynomial-fingerprint pattern in circomlib's BigMultNoCarry /
    // BigMultShortLong needs this so subsequent `X[i] = expr` writes have
    // a backing slot to land in via the SSA shadow path.
    // A `var` shares the flattened namespace with signals and
    // components: `var t_1` next to `signal t[2]` would rebind `t[1]`.
    //
    // An array `var` owns `name_0 .. name_{len-1}`, with `len` the
    // number of *flattened* slots it is materialised into:
    // - `var a[2][3];` → 6, from the declared dimensions (resolved
    //   here; only a dimension that genuinely does not resolve falls
    //   back to "every `name_<i>` is taken");
    // - `var a = [[1, 2], [3, 4]];` → 4 leaves, not 2 rows.
    // An initialiser that only turns out to be an array further down
    // (a function returning one, at compile time or through the Artik
    // lift) is declared there, before its slots are emitted.
    for name in names {
        if !dimensions.is_empty() {
            let total = try_total_const_dimensions(dimensions, env, ctx);
            env.declare_flat_array(name, total, span)?;
        } else if let (Some(literal @ Expr::ArrayLit { .. }), 1) = (init, names.len()) {
            let leaves = array_literal_leaf_count(literal).ok_or_else(|| {
                LoweringError::new(
                    format!("array literal initialising `{name}` has too many elements"),
                    span,
                )
            })?;
            env.declare_flat_array(name, Some(leaves), span)?;
        } else {
            env.declare_flat_var(name, span)?;
        }
    }

    if init.is_none() && !dimensions.is_empty() {
        return lower_uninit_array_var_decl(names, dimensions, span, env, nodes, ctx);
    }

    if let Some(value) = init {
        if names.len() == 1 {
            // Skip nested (2D+) array literals already resolved by precompute_all
            // (e.g., `var BASE[10][2] = [[...], ...]` in Pedersen). These can't be
            // lowered via lower_expr (ArrayLit unsupported), but their values resolve
            // from known_array_values at compile time. Flat 1D array literals are
            // expanded to Let nodes below for use in circuit expressions.
            //
            // That shortcut is only sound for a table nobody writes: with
            // no per-element slots, `a[0][1] = 9;` had nowhere to land.
            // A nested literal the body writes element-wise is
            // materialised instead.
            if let Expr::ArrayLit { elements, .. } = value {
                if elements.iter().any(|e| matches!(e, Expr::ArrayLit { .. })) {
                    if env.written_nested_literals.contains(&names[0]) {
                        return lower_nested_array_literal_var_decl(
                            &names[0], value, span, env, nodes, ctx,
                        );
                    }
                    if env.known_array_values.contains_key(&names[0]) {
                        return Ok(());
                    }
                }
            }

            // Check for array literal: `var arr = [1, 2, 3]`
            if let Expr::ArrayLit { elements, .. } = value {
                let base = &names[0];
                for (i, elem) in elements.iter().enumerate() {
                    let elem_name = format!("{base}_{i}");
                    let lowered = lower_expr(elem, env, ctx)?;
                    nodes.push(CircuitNode::Let {
                        name: elem_name.clone(),
                        value: lowered,
                        span: Some(SpanRange::from_span(span)),
                    });
                    env.locals.insert(elem_name);
                }
                env.register_array(names[0].clone(), elements.len());
                // NB: array-literal `var X = [1,2,3];` inits are NOT
                // registered in `env.local_var_arrays`. Reads of `X[i]`
                // already resolve at lowering time via the constant
                // expansion above (each slot becomes a const-valued
                // `Let`), and the loop classifier's read-side preempt
                // is only required for the uninit-then-shadowed-write
                // case (`var X[N]; X[i] = expr;`) where slot values
                // can be CircuitExprs that the const-fold path cannot
                // collapse. A later element write (`X[i] = …`,
                // `X[i] += …`) keeps the precomputed
                // `env.known_array_values[X]` in step through
                // `sync_known_array_element`.
            } else if let Some(eval_val) = try_eval_array_init(value, env, ctx) {
                // Function call or expression that evaluates to an array
                // at compile time (e.g. `var C[n] = POSEIDON_C(t)`).
                let base = &names[0];
                // `var a = mk_arr();` binds `a_0 .. a_{n-1}`: claim
                // them before emitting (the declaration above could
                // only see a scalar-looking `var a = <call>`).
                env.declare_flat_array(base, eval_value_flat_len(&eval_val), span)?;
                expand_eval_value_to_nodes(
                    base,
                    &eval_val,
                    nodes,
                    env,
                    &Some(SpanRange::from_span(span)),
                );
                env.known_array_values.insert(base.clone(), eval_val);
            } else {
                // Try compile-time evaluation for var inits that are pure
                // constant expressions. This is critical for patterns like
                // `var b = (1 << 128) - 1` in CompConstant — without this,
                // the expression becomes a circuit-level ShiftL that fails
                // range checks during R1CS compilation.
                //
                // When the eval succeeds, also seed `env.bound_const_vars`
                // with the resolved value so a subsequent loop bound or
                // component-array sizing expression that references this
                // var (e.g. `var n1 = n\2; for (i = 0; i < n1; i++)` in
                // gates.circom MultiAND) can resolve through `all_constants`.
                // The dedicated field — distinct from `known_constants` —
                // avoids folding subsequent mutations of the same name
                // (e.g. `var lc1 = 0; lc1 += ...` in Num2Bits) into a
                // stale literal.
                //
                // `precompute_all` may already have seeded this name in
                // `ctx.param_values` / `env.known_constants`. That pass
                // runs before lowering, over top-level statements only,
                // against the *initial* value of every other var — so
                // for `var w = 5; w = w + 10; var z = w * 2;` it seeds
                // `z = 10`. The value computed here, against the live
                // state at the declaration, is the authoritative one:
                // `resync_precomputed_scalar` overwrites (or evicts)
                // the seeded entries so later reads of the name cannot
                // fold to the stale constant.
                let lowered =
                    if let Some(fc) = crate::lowering::utils::const_eval_ctx(value, ctx, env) {
                        env.bound_const_vars.insert(names[0].clone(), fc);
                        resync_precomputed_scalar(&names[0], Some(fc), env, ctx);
                        CircuitExpr::Const(fc)
                    } else {
                        // `const_eval_ctx` has no function-call or
                        // known-array support, yet `var nout =
                        // nbits(n);` and `var n = tbl[0];` are
                        // compile-time constants all the same. Evaluate
                        // with both against the live state: a value
                        // seeds `bound_const_vars` (so a loop bound or
                        // dimension reading the var resolves even when
                        // `precompute_all` seeded nothing for it — a
                        // var reassigned later is dropped from the
                        // precomputed tables) and corrects any seeded
                        // entry; no value evicts them all.
                        //
                        // `known_constants` is only ever updated in
                        // place, never created: `Ident` folding stays
                        // off for a var that is reassigned.
                        let live = crate::lowering::utils::const_eval_ctx_full(value, ctx, env);
                        if let Some(fc) = live {
                            env.bound_const_vars.insert(names[0].clone(), fc);
                        }
                        resync_precomputed_scalar(&names[0], live, env, ctx);
                        lower_expr(value, env, ctx)?
                    };

                // Array-valued function-call init: when the lift (Artik)
                // returns `LiftedShape::Array`, the call site stages a
                // `LetArray { name: <synth>, elements }` in
                // `ctx.pending_nodes` and returns `Var(<synth>)`. A naive
                // scalar `Let { name: outCalc, value: Var(<synth>) }`
                // would make `outCalc` an alias of the synth *array*
                // binding — which trips a scalar/array type mismatch at
                // instantiate time when the caller reads `outCalc[i]`.
                // Rebind under the destination name as a LetArray so
                // subsequent indexed reads resolve element-wise.
                if let CircuitExpr::Var(source_name) = &lowered {
                    let matching = ctx.pending_nodes.iter().find_map(|node| match node {
                        CircuitNode::LetArray { name, elements, .. } if name == source_name => {
                            Some(elements.clone())
                        }
                        _ => None,
                    });
                    if let Some(elements) = matching {
                        let len = elements.len();
                        // The destination is an array after all: it
                        // owns `name_0 .. name_{len-1}`, and is not the
                        // compile-time scalar the evaluation above
                        // could not have produced anyway.
                        env.declare_flat_array(&names[0], Some(len), span)?;
                        // Multi-dim destination (`var X[R][C] = call(...)`):
                        // the Artik lift flattens 2D returns to a 1D
                        // `LetArray` with `rows*cols` slots, losing the
                        // declared shape. Seed `env.strides` from the
                        // syntactic dimensions so subsequent `X[i][j]`
                        // reads linearise via `linearize_multi_index`
                        // (i * cols + j) instead of falling back to
                        // stride=1 or surfacing E213 when the outer
                        // index lands on a memoization placeholder.
                        if dimensions.len() > 1 {
                            let dim_values = resolve_const_dimensions(dimensions, span, env, ctx)?;
                            let declared_total = checked_dim_product(&dim_values, span)?;
                            if declared_total != len {
                                return Err(LoweringError::new(
                                    format!(
                                        "declared shape of `{}` has {} cells \
                                         (dimensions {:?}) but the initializer \
                                         produced {} elements",
                                        names[0], declared_total, dim_values, len
                                    ),
                                    span,
                                ));
                            }
                            let strides = compute_row_major_strides(&dim_values, span)?;
                            if !strides.is_empty() {
                                env.strides.insert(names[0].clone(), strides);
                            }
                        }
                        nodes.push(CircuitNode::LetArray {
                            name: names[0].clone(),
                            elements,
                            span: Some(SpanRange::from_span(span)),
                        });
                        env.register_array(names[0].clone(), len);
                        env.locals.insert(names[0].clone());
                        return Ok(());
                    }
                }

                nodes.push(CircuitNode::Let {
                    name: names[0].clone(),
                    value: lowered,
                    span: Some(SpanRange::from_span(span)),
                });
                env.locals.insert(names[0].clone());
            }
        } else {
            // Tuple var decl: `var (a, b) = (expr1, expr2)` — element-wise
            if let Expr::Tuple { elements, .. } = value {
                if elements.len() != names.len() {
                    return Err(LoweringError::new(
                        format!(
                            "tuple length mismatch: {} names but {} values",
                            names.len(),
                            elements.len()
                        ),
                        span,
                    ));
                }
                for (name, elem) in names.iter().zip(elements.iter()) {
                    let lowered = lower_expr(elem, env, ctx)?;
                    nodes.push(CircuitNode::Let {
                        name: name.clone(),
                        value: lowered,
                        span: Some(SpanRange::from_span(span)),
                    });
                    env.locals.insert(name.clone());
                }
            } else {
                return Err(LoweringError::new(
                    "tuple variable declaration requires a tuple on the right side",
                    span,
                ));
            }
        }
    } else {
        // Uninitialized scalar var — just register name, will be assigned later.
        for name in names {
            env.locals.insert(name.clone());
        }
    }
    Ok(())
}

/// Bring the entries `precompute_all` seeded for `name` in line with
/// the value its declaration actually evaluates to at this point of
/// the body: overwrite them with `live`, or evict them when the
/// initialiser is no longer a compile-time constant — together with
/// the `bound_const_vars` entry an earlier declaration of the same
/// name may have left (`var z = 1; var z = in;`). Entries that do
/// not exist are never created — a var that was not seeded keeps
/// resolving through `bound_const_vars` / its SSA binding.
fn resync_precomputed_scalar(
    name: &str,
    live: Option<ir_forge::types::FieldConst>,
    env: &mut LoweringEnv,
    ctx: &mut LoweringContext<'_>,
) {
    match live {
        Some(fc) => {
            if let Some(slot) = ctx.param_values.get_mut(name) {
                *slot = fc;
            }
            if let Some(slot) = env.known_constants.get_mut(name) {
                *slot = fc;
            }
        }
        None => {
            ctx.param_values.remove(name);
            env.known_constants.remove(name);
            env.bound_const_vars.remove(name);
        }
    }
}

/// Allocate per-element zero-initialized slots for an uninitialized
/// array var declaration (`var X[N];`, `var X[N][M];`).
///
/// Each leaf slot becomes a `CircuitNode::Let { name: "X_i_..._j", value: Const(0) }`,
/// registered as an array of `total_len` elements with row-major
/// strides. Subsequent indexed writes (`X[i] = expr`, `X[i] += expr`)
/// re-bind these slots under the same flat element name via SSA shadow,
/// and indexed reads resolve through `env.resolve_array_element` →
/// `CircuitExpr::Var("X_i")` exactly like signal-array reads.
///
/// Errors:
/// - any dimension that is not compile-time-foldable
/// - any dimension that exceeds `u32::MAX` (defensive — `Vec` capacity)
/// - a name already registered as an array, input, or capture
fn lower_uninit_array_var_decl(
    names: &[String],
    dimensions: &[Expr],
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'_>,
) -> Result<(), LoweringError> {
    let dim_values = resolve_const_dimensions(dimensions, span, env, ctx)?;
    let total_len = checked_dim_product(&dim_values, span)?;
    let strides = compute_row_major_strides(&dim_values, span)?;
    let sr = Some(SpanRange::from_span(span));

    for base in names {
        // Shadow check: reject collisions against any existing binding
        // that already owns the same flat slot namespace
        // (`<base>_<i>`). Signals (inputs / locals / captures) and
        // pre-existing array registrations all qualify — a silent
        // shadow would let the zero-init `Let`s mask real signal
        // bindings and produce wrong constraints.
        if env.inputs.contains(base)
            || env.captures.contains(base)
            || env.locals.contains(base)
            || env.arrays.contains_key(base)
        {
            return Err(LoweringError::new(
                format!(
                    "var `{base}` shadows an existing signal, capture, or array of the same name"
                ),
                span,
            ));
        }
        for i in 0..total_len {
            let elem_name = format!("{base}_{i}");
            nodes.push(CircuitNode::Let {
                name: elem_name.clone(),
                value: CircuitExpr::Const(ir_forge::types::FieldConst::from_u64(0)),
                span: sr.clone(),
            });
            env.locals.insert(elem_name);
        }
        env.register_array(base.clone(), total_len);
        env.local_var_arrays.insert(base.clone());
        if !strides.is_empty() {
            env.strides.insert(base.clone(), strides.clone());
        }
        env.locals.insert(base.clone());
    }

    Ok(())
}

/// Materialise `var a = [[1, 2], [3, 4]];` as per-element slots, like
/// `var a[2][2];` followed by one write per cell: `Let a_<flat>`
/// bindings in row-major order, registered as a local var array with
/// its strides. Element writes then go through
/// `lower_local_array_element_assign`, which also keeps the
/// precomputed `env.known_array_values[a]` in step.
///
/// Only used for literals the body writes element-wise (see
/// `LoweringEnv::written_nested_literals`).
fn lower_nested_array_literal_var_decl(
    base: &str,
    literal: &Expr,
    span: &diagnostics::Span,
    env: &mut LoweringEnv,
    nodes: &mut Vec<CircuitNode>,
    ctx: &mut LoweringContext<'_>,
) -> Result<(), LoweringError> {
    let mut dims: Vec<usize> = Vec::new();
    let mut leaves: Vec<&Expr> = Vec::new();
    if !flatten_array_literal(literal, 0, &mut dims, &mut leaves) {
        return Err(LoweringError::new(
            format!(
                "array literal initialising `{base}` is not rectangular; a nested \
                 array `var` that is written element-wise must have a uniform shape"
            ),
            span,
        ));
    }
    let sr = Some(SpanRange::from_span(span));
    for (i, leaf) in leaves.iter().enumerate() {
        let elem_name = format!("{base}_{i}");
        let lowered = lower_expr(leaf, env, ctx)?;
        nodes.push(CircuitNode::Let {
            name: elem_name.clone(),
            value: lowered,
            span: sr.clone(),
        });
        env.locals.insert(elem_name);
    }
    env.register_array(base.to_string(), leaves.len());
    env.local_var_arrays.insert(base.to_string());
    let strides = compute_row_major_strides(&dims, span)?;
    if !strides.is_empty() {
        env.strides.insert(base.to_string(), strides);
    }
    env.locals.insert(base.to_string());
    Ok(())
}

/// Row-major leaves and shape of a nested array literal. `false` when
/// the literal is ragged (rows of different length, or a row that
/// mixes scalars and sub-arrays).
fn flatten_array_literal<'e>(
    expr: &'e Expr,
    depth: usize,
    dims: &mut Vec<usize>,
    leaves: &mut Vec<&'e Expr>,
) -> bool {
    let Expr::ArrayLit { elements, .. } = expr else {
        // A scalar leaf is only valid below the deepest dimension.
        if depth != dims.len() {
            return false;
        }
        leaves.push(expr);
        return true;
    };
    match dims.get(depth) {
        Some(&len) if len != elements.len() => return false,
        Some(_) => {}
        // First visit at this depth fixes the dimension; a sub-array
        // where the first row had scalars is caught by the depth check.
        None if depth == dims.len() && leaves.is_empty() => dims.push(elements.len()),
        None => return false,
    }
    elements
        .iter()
        .all(|e| flatten_array_literal(e, depth + 1, dims, leaves))
}

/// Resolve a sequence of array-dimension expressions to `usize` values.
///
/// Each dimension must const-fold against `ctx + env`. Errors loudly on
/// non-const dimensions and on values that exceed `u32::MAX` (defensive
/// — `Vec` capacity).
fn resolve_const_dimensions(
    dimensions: &[Expr],
    span: &diagnostics::Span,
    env: &LoweringEnv,
    ctx: &LoweringContext<'_>,
) -> Result<Vec<usize>, LoweringError> {
    let mut dim_values: Vec<usize> = Vec::with_capacity(dimensions.len());
    for d in dimensions {
        let fc = crate::lowering::utils::const_eval_ctx(d, ctx, env).ok_or_else(|| {
            LoweringError::new(
                "var array dimension must be a compile-time constant in circuit context",
                span,
            )
        })?;
        let v = fc.to_u64().ok_or_else(|| {
            LoweringError::new(
                "var array dimension exceeds u64::MAX in circuit context",
                span,
            )
        })?;
        if v > u32::MAX as u64 {
            return Err(LoweringError::new(
                "var array dimension exceeds u32::MAX in circuit context",
                span,
            ));
        }
        dim_values.push(usize::try_from(v).map_err(|_| dimension_overflow_error(span))?);
    }
    Ok(dim_values)
}

/// Flattened size `prod(dimensions)` of an array `var`, when every
/// dimension is a compile-time constant here and the product fits
/// `usize`. `None` otherwise — the caller then treats the size as
/// unknown (the declaration itself reports a bad dimension).
fn try_total_const_dimensions(
    dimensions: &[Expr],
    env: &LoweringEnv,
    ctx: &LoweringContext<'_>,
) -> Option<usize> {
    let mut total: usize = 1;
    for d in dimensions {
        let v = crate::lowering::utils::const_eval_ctx(d, ctx, env)?.to_u64()?;
        total = total.checked_mul(usize::try_from(v).ok()?)?;
    }
    Some(total)
}

/// Number of scalar leaves of a (possibly nested) array literal:
/// `[[1, 2], [3, 4]]` → 4. This is how many `name_<i>` slots the
/// literal is flattened into. `None` on overflow.
fn array_literal_leaf_count(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::ArrayLit { elements, .. } => elements.iter().try_fold(0usize, |acc, e| {
            acc.checked_add(array_literal_leaf_count(e)?)
        }),
        _ => Some(1),
    }
}

/// Number of `name_<i>` slots `expand_eval_value_to_nodes` binds for a
/// compile-time array value (it flattens two levels, row-major).
/// `None` (size unknown — every `name_<i>` is taken) on overflow.
pub(super) fn eval_value_flat_len(val: &crate::lowering::utils::EvalValue) -> Option<usize> {
    use crate::lowering::utils::EvalValue;
    let EvalValue::Array(elems) = val else {
        return Some(0);
    };
    elems.iter().try_fold(0usize, |acc, e| {
        acc.checked_add(match e {
            EvalValue::Array(cols) => cols.len(),
            _ => 1,
        })
    })
}

fn dimension_overflow_error(span: &diagnostics::Span) -> LoweringError {
    LoweringError::new(
        "var array is too large: the product of its dimensions overflows \
         the addressable size",
        span,
    )
}

/// `prod(dims)`, or an error when it does not fit `usize`.
fn checked_dim_product(dims: &[usize], span: &diagnostics::Span) -> Result<usize, LoweringError> {
    dims.iter()
        .try_fold(1usize, |acc, &d| acc.checked_mul(d))
        .ok_or_else(|| dimension_overflow_error(span))
}

/// Row-major strides for a multi-dimensional array shape.
///
/// `[a, b, c]` → strides `[b*c, c]` (the trailing stride is implicit
/// 1 — `lower_multi_index` already treats the last dim that way).
/// `[a]` → empty vec. Errors when a stride overflows `usize`.
fn compute_row_major_strides(
    dims: &[usize],
    span: &diagnostics::Span,
) -> Result<Vec<usize>, LoweringError> {
    if dims.len() <= 1 {
        return Ok(Vec::new());
    }
    let mut strides = Vec::with_capacity(dims.len() - 1);
    for i in 0..dims.len() - 1 {
        strides.push(checked_dim_product(&dims[i + 1..], span)?);
    }
    Ok(strides)
}
