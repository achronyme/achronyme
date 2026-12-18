use crate::codegen::Compiler;
use crate::error::{span_box, CompilerError};
use crate::expressions::ExpressionCompiler;
use crate::scopes::ScopeCompiler;
use achronyme_parser::ast::*;
use akron::opcode::OpCode;
use memory::Value;

/// Search all compiler scopes (locals and globals) for a variable with the
/// given name that has an array type annotation. Returns the array size if found.
fn find_array_size(compiler: &Compiler, name: &str) -> Option<usize> {
    // Search current function scope first
    if let Ok(func) = compiler.current_ref() {
        for local in func.locals.iter().rev() {
            if local.name == name {
                return local.type_ann.as_ref().and_then(|ta| ta.array_len());
            }
        }
    }
    // Search enclosing scopes (upvalue chain)
    for fc in compiler.compilers.iter().rev().skip(1) {
        for local in fc.locals.iter().rev() {
            if local.name == name {
                return local.type_ann.as_ref().and_then(|ta| ta.array_len());
            }
        }
    }
    // Search globals
    if let Some(entry) = compiler.global_symbols.get(name) {
        return entry.type_ann.as_ref().and_then(|ta| ta.array_len());
    }
    None
}

/// Check if `name` is an element of a captured outer-scope array.
///
/// Returns the parent array name iff `name` splits canonically into
/// `{parent}_{index}` where `parent` is BOTH an `OuterScopeEntry::Array(n)`
/// with `index < n` AND was actually used as an array inside the prove block.
/// This ensures an unused host array `arr` never hijacks a distinct host
/// scalar `arr_0`.
fn find_array_parent(
    name: &str,
    outer_scope: &std::collections::HashMap<String, ir_forge::OuterScopeEntry>,
    used_outer_arrays: &std::collections::HashSet<String>,
) -> Option<String> {
    let (parent, idx) = ir_forge::flat_names::split_flat_element_name(name)?;
    if !used_outer_arrays.contains(parent) {
        return None;
    }
    if let Some(ir_forge::OuterScopeEntry::Array(n)) = outer_scope.get(parent) {
        if idx < *n {
            return Some(parent.to_string());
        }
    }
    None
}

pub(super) fn compile_prove(
    compiler: &mut Compiler,
    body: &Block,
    params: &[TypedParam],
    name: Option<&str>,
) -> Result<u8, CompilerError> {
    // 1. Collect outer scope names for ProveIR capture detection.
    //    Include locals from ALL enclosing function scopes (not just current),
    //    so that upvalue-accessible variables are visible to ProveIR.
    //    Type annotations are propagated so ProveIR knows about arrays.
    let mut outer_values: std::collections::HashMap<String, ir_forge::OuterScopeEntry> =
        std::collections::HashMap::new();
    let to_scope_entry = |ta: &Option<TypeAnnotation>| -> ir_forge::OuterScopeEntry {
        match ta.as_ref().and_then(|t| t.array_len()) {
            Some(n) => ir_forge::OuterScopeEntry::Array(n),
            None => ir_forge::OuterScopeEntry::Scalar,
        }
    };
    if let Ok(func) = compiler.current_ref() {
        for local in &func.locals {
            outer_values.insert(local.name.clone(), to_scope_entry(&local.type_ann));
        }
    }
    for fc in &compiler.compilers[..compiler.compilers.len().saturating_sub(1)] {
        for local in &fc.locals {
            outer_values
                .entry(local.name.clone())
                .or_insert_with(|| to_scope_entry(&local.type_ann));
        }
    }
    // Global symbols — read type annotations from GlobalEntry
    for (gname, gentry) in &compiler.global_symbols {
        if gentry.index >= compiler.native_count && !gname.contains("::") {
            outer_values
                .entry(gname.clone())
                .or_insert_with(|| to_scope_entry(&gentry.type_ann));
        }
    }

    // Forward the VM compiler's already-built resolver state (if
    // any) to ProveIR. SymbolTable and ResolvedProgram move into
    // `Arc`s once per prove block; the dispatch maps are already
    // `Arc`-shared on the VM compiler so the clone is a refcount
    // bump. No-op when the VM compiler didn't auto-build a resolver
    // state — prove blocks in multi-module compiles without
    // `base_path`, for example.
    let resolver_state = match (
        compiler.resolver_symbol_table.as_ref(),
        compiler.resolved_program.as_ref(),
        compiler.resolver_root_module,
        compiler.resolver_dispatch_by_symbol.as_ref(),
        compiler.resolver_module_by_key.as_ref(),
    ) {
        (
            Some(table),
            Some(resolved),
            Some(root_module),
            Some(dispatch_by_symbol),
            Some(module_by_key),
        ) => Some(ir_forge::OuterResolverState {
            table: std::sync::Arc::new(table.clone()),
            resolved: std::sync::Arc::new(resolved.clone()),
            // A prove block embedded in an imported function starts in that
            // function's module. Falling back to the graph root preserves the
            // standalone and top-level behavior.
            root_module: compiler
                .current_ref()
                .ok()
                .and_then(|func| func.resolver_module)
                .unwrap_or(root_module),
            dispatch_key_by_symbol: dispatch_by_symbol.clone(),
            module_by_dispatch_key: module_by_key.clone(),
            availability_by_key: std::sync::Arc::new(
                compiler
                    .resolver_availability_map
                    .clone()
                    .unwrap_or_default(),
            ),
        }),
        _ => None,
    };

    // Prefer graph-derived outer functions when the resolver
    // auto-build succeeded — they capture transitive imports that
    // the incremental fn_decl_asts may miss. Fall back to
    // fn_decl_asts for in-memory compiles without a resolver state.
    let functions = compiler
        .resolver_outer_functions
        .clone()
        .unwrap_or_else(|| compiler.fn_decl_asts.clone());

    let outer_scope = ir_forge::OuterScope {
        values: outer_values,
        functions,
        circom_imports: crate::statements::circom_imports::build_circom_imports_for_outer_scope(
            compiler,
        ),
        resolver_state,
    };

    // 2. If params are provided (new syntax), validate no old-style
    //    declarations in the body and synthesize PublicDecl stmts.
    let compile_body = if !params.is_empty() {
        // Validate: no old-style public/witness declarations in body
        for stmt in &body.stmts {
            if matches!(stmt, Stmt::PublicDecl { .. } | Stmt::WitnessDecl { .. }) {
                return Err(CompilerError::CompileError(
                    "cannot mix prove(...) parameter syntax with explicit \
                     public/witness declarations inside the block"
                        .into(),
                    compiler.cur_span(),
                ));
            }
        }

        // Synthesize PublicDecl stmts from typed params.
        // Read array_size from the param's type_ann, falling back to outer scope.
        let mut stmts = Vec::new();
        for param in params {
            let ta = param.type_ann.as_ref();
            let array_size = ta
                .and_then(|t| t.array_size)
                .or_else(|| find_array_size(compiler, &param.name));
            stmts.push(Stmt::PublicDecl {
                names: vec![InputDecl {
                    name: param.name.clone(),
                    array_size,
                    type_ann: ta.cloned(),
                }],
                span: body.span.clone(),
            });
        }
        stmts.extend(body.stmts.clone());
        Block {
            stmts,
            span: body.span.clone(),
        }
    } else {
        body.clone()
    };

    // 3. Compile AST Block -> ProveIR template in the target prime field.
    let (mut prove_ir, used_outer_arrays) = match compiler.prime_id {
        memory::field::PrimeId::Bn254 => {
            ir_forge::ProveIrCompiler::<memory::Bn254Fr>::compile_with_used_arrays(
                &compile_body,
                &outer_scope,
            )
        }
        memory::field::PrimeId::Bls12_381 => {
            ir_forge::ProveIrCompiler::<memory::Bls12_381Fr>::compile_with_used_arrays(
                &compile_body,
                &outer_scope,
            )
        }
        memory::field::PrimeId::Goldilocks => {
            ir_forge::ProveIrCompiler::<memory::GoldilocksFr>::compile_with_used_arrays(
                &compile_body,
                &outer_scope,
            )
        }
        other => {
            return Err(CompilerError::CompileError(
                format!("unsupported prime `{}` for prove block", other.name()),
                compiler.cur_span(),
            ))
        }
    }
    .map_err(|e| CompilerError::CompileError(format!("{e}"), compiler.cur_span()))?;
    prove_ir.name = name.map(|n| n.to_string());

    // 4. Build capture name list: captures + public inputs + witness inputs.
    //    All values come from the outer scope at runtime.
    //
    //    For array captures/inputs, push the ORIGINAL array name (not
    //    expanded element names) — the VM handler expands TAG_LIST values
    //    into individual scalar entries at runtime.
    let mut capture_names: Vec<String> = Vec::new();
    let mut emitted_names: std::collections::HashSet<String> = std::collections::HashSet::new();

    for cap in &prove_ir.captures {
        if let Some(parent) = find_array_parent(&cap.name, &outer_scope.values, &used_outer_arrays)
        {
            // Array element capture — load the parent array once
            if emitted_names.insert(parent.clone()) {
                capture_names.push(parent);
            }
        } else if emitted_names.insert(cap.name.clone()) {
            capture_names.push(cap.name.clone());
        }
    }
    for input in &prove_ir.public_inputs {
        match &input.array_size {
            Some(ir_forge::ArraySize::Literal(_)) => {
                // Array input from outer scope — load the whole list
                if emitted_names.insert(input.name.clone()) {
                    capture_names.push(input.name.clone());
                }
            }
            None => {
                if emitted_names.insert(input.name.clone()) {
                    capture_names.push(input.name.clone());
                }
            }
            Some(ir_forge::ArraySize::Capture(_)) => {
                return Err(CompilerError::CompileError(
                    "capture-sized arrays in prove blocks are not yet supported".into(),
                    compiler.cur_span(),
                ));
            }
        }
    }
    for input in &prove_ir.witness_inputs {
        match &input.array_size {
            Some(ir_forge::ArraySize::Literal(_)) => {
                if emitted_names.insert(input.name.clone()) {
                    capture_names.push(input.name.clone());
                }
            }
            None => {
                if emitted_names.insert(input.name.clone()) {
                    capture_names.push(input.name.clone());
                }
            }
            Some(ir_forge::ArraySize::Capture(_)) => {
                return Err(CompilerError::CompileError(
                    "capture-sized arrays in prove blocks are not yet supported".into(),
                    compiler.cur_span(),
                ));
            }
        }
    }

    let count = capture_names.len();
    if count > 127 {
        return Err(CompilerError::CompilerLimitation(
            "prove block captures too many variables".into(),
            compiler.cur_span(),
        ));
    }

    // 4. Build capture map from scope values (same codegen as before).
    let map_reg = compiler.alloc_reg()?;

    if count > 0 {
        let start_reg = compiler.alloc_contiguous((count * 2) as u8)?;

        for (i, cap_name) in capture_names.iter().enumerate() {
            let key_reg = start_reg + (i as u8 * 2);
            let val_reg = key_reg + 1;

            let key_handle = compiler.intern_string(cap_name);
            let key_val = Value::string(key_handle);
            let key_idx = compiler.add_constant(key_val)?;
            if key_idx > 0xFFFF {
                return Err(CompilerError::TooManyConstants(compiler.cur_span()));
            }
            compiler.emit_abx(OpCode::LoadConst, key_reg, key_idx as u16)?;

            if let Some((idx, local_reg)) = compiler.resolve_local(cap_name) {
                compiler.current()?.locals[idx].is_read = true;
                compiler.emit_abc(OpCode::Move, val_reg, local_reg, 0)?;
            } else if let Some(upval_idx) =
                compiler.resolve_upvalue(compiler.compilers.len() - 1, cap_name)
            {
                compiler.emit_abx(OpCode::GetUpvalue, val_reg, upval_idx as u16)?;
            } else if let Some(global_entry) = compiler.global_symbols.get(cap_name) {
                let global_idx = global_entry.index;
                if compiler.imported_names.contains_key(cap_name) {
                    compiler.used_imported_names.insert(cap_name.to_string());
                }
                compiler.emit_abx(OpCode::GetGlobal, val_reg, global_idx)?;
            } else {
                return Err(CompilerError::CompileError(
                    format!("prove: variable `{cap_name}` not found in scope"),
                    compiler.cur_span(),
                ));
            }
        }

        compiler.emit_abc(OpCode::BuildMap, map_reg, start_reg, count as u8)?;

        for _ in 0..(count * 2) {
            let top = compiler.current()?.reg_top - 1;
            compiler.free_reg(top)?;
        }
    } else {
        let start = compiler.current()?.reg_top;
        compiler.emit_abc(OpCode::BuildMap, map_reg, start, 0)?;
    }

    // 5. Serialize ProveIR and store as bytes constant.
    let ir_bytes = prove_ir.to_bytes(compiler.prime_id).map_err(|e| {
        CompilerError::CompileError(format!("ProveIR serialization: {e}"), compiler.cur_span())
    })?;
    let ir_handle = compiler.intern_bytes(ir_bytes);
    let ir_val = Value::bytes(ir_handle);
    let ir_idx = compiler.add_constant(ir_val)?;
    if ir_idx > 0xFFFF {
        return Err(CompilerError::TooManyConstants(compiler.cur_span()));
    }

    // 6. Emit Prove R[map_reg], K[ir_idx]
    compiler.emit_abx(OpCode::Prove, map_reg, ir_idx as u16)?;

    Ok(map_reg)
}

pub(super) fn compile_circuit_call(
    compiler: &mut Compiler,
    name: &str,
    args: &[(String, Expr)],
    span: &Span,
) -> Result<u8, CompilerError> {
    // 1. Respect lexical shadowing: a local variable, parameter, or upvalue
    //    named `name` shadows any top-level `circuit` of the same name.
    if compiler.resolve_local(name).is_some()
        || compiler
            .resolve_upvalue(compiler.compilers.len() - 1, name)
            .is_some()
    {
        return Err(CompilerError::CompileError(
            format!("`{name}` is shadowed by a local variable and cannot be called as a circuit"),
            span_box(span),
        ));
    }

    // 2. Resolve the circuit name in the current module first (if compiling
    //    inside an imported module), falling back to unprefixed globals.
    let entry = compiler
        .module_prefix
        .as_ref()
        .and_then(|prefix| compiler.global_symbols.get(&format!("{prefix}::{name}")))
        .or_else(|| compiler.global_symbols.get(name))
        .ok_or_else(|| {
            CompilerError::CompileError(format!("circuit `{name}` not found"), span_box(span))
        })?;
    let ir_handle = entry.circuit_ir_handle.ok_or_else(|| {
        CompilerError::CompileError(
            format!("`{name}` is not a callable circuit (missing ProveIR handle)"),
            span_box(span),
        )
    })?;
    let declared_params = entry.param_names.clone();

    // 3. Locate (or add) this specific circuit's ProveIR bytes constant in the
    //    current function's constant pool so calls inside `fn`s and programs
    //    with multiple circuits or earlier `prove {}` blocks always dispatch to
    //    the exact ProveIR blob of `name`.
    let ir_idx = if let Some(pos) = compiler
        .current()?
        .constants
        .iter()
        .position(|c| c.is_bytes() && c.as_handle() == Some(ir_handle))
    {
        if pos > 0xFFFF {
            return Err(CompilerError::TooManyConstants(span_box(span)));
        }
        pos as u16
    } else {
        let idx = compiler.add_constant(Value::bytes(ir_handle))?;
        if idx > 0xFFFF {
            return Err(CompilerError::TooManyConstants(span_box(span)));
        }
        idx as u16
    };

    // 4. Validate keyword argument names against this circuit's parameter names.
    if let Some(ref declared_params) = declared_params {
        for (arg_name, _) in args {
            if !declared_params.contains(arg_name) {
                let suggestion = crate::suggest::find_similar(
                    arg_name,
                    declared_params.iter().map(|s| s.as_str()),
                    2,
                );
                let mut msg = format!("unknown keyword argument `{arg_name}` in call to `{name}`");
                if let Some(did_you_mean) = suggestion {
                    msg.push_str(&format!("; did you mean `{did_you_mean}`?"));
                }
                return Err(CompilerError::CompileError(msg, span_box(span)));
            }
        }
    }

    // 4. Build the keyword argument map: { "key1": val1, "key2": val2, ... }
    let count = args.len();
    if count > 127 {
        return Err(CompilerError::CompilerLimitation(
            "circuit call has too many arguments".into(),
            span_box(span),
        ));
    }

    let map_reg = compiler.alloc_reg()?;

    if count > 0 {
        let start_reg = compiler.alloc_contiguous((count * 2) as u8)?;

        for (i, (key, val_expr)) in args.iter().enumerate() {
            let key_reg = start_reg + (i as u8 * 2);
            let val_reg = key_reg + 1;

            // Key: string constant
            let key_handle = compiler.intern_string(key);
            let key_val = Value::string(key_handle);
            let key_idx = compiler.add_constant(key_val)?;
            if key_idx > 0xFFFF {
                return Err(CompilerError::TooManyConstants(span_box(span)));
            }
            compiler.emit_abx(OpCode::LoadConst, key_reg, key_idx as u16)?;

            // Value: compile expression
            let compiled_reg = compiler.compile_expr(val_expr)?;
            compiler.emit_abc(OpCode::Move, val_reg, compiled_reg, 0)?;
            compiler.free_reg(compiled_reg)?;
        }

        compiler.emit_abc(OpCode::BuildMap, map_reg, start_reg, count as u8)?;

        for _ in 0..(count * 2) {
            let top = compiler.current()?.reg_top - 1;
            compiler.free_reg(top)?;
        }
    } else {
        let start = compiler.current()?.reg_top;
        compiler.emit_abc(OpCode::BuildMap, map_reg, start, 0)?;
    }

    // 4. Emit Prove R[map_reg], K[ir_idx]
    compiler.emit_abx(OpCode::Prove, map_reg, ir_idx)?;

    Ok(map_reg)
}
