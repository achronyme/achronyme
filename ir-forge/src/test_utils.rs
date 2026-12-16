//! Shared test utilities for ProveIR tests.
//!
//! Wraps flat-format circuit source (top-level `public`/`witness` declarations)
//! into `circuit test(...) { body }` syntax so tests continue to work after
//! the flat format was removed from production code, and exposes
//! `lower_*` helpers that run the production pipeline
//! (`ProveIrCompiler::compile_circuit` → `ProveIR::instantiate`)
//! on such sources.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use ir_core::IrProgram;
use memory::{Bn254Fr, FieldBackend};

use crate::types::{ArraySize, ProveInputDecl};
use crate::{ExtendedIrProgram, LysisInstantiateError, ProveIR, ProveIrCompiler, ProveIrError};

/// Error returned by the `lower_*` test helpers.
///
/// `Display` is transparent over the underlying [`ProveIrError`] so
/// message-substring assertions see the compiler's wording without a
/// pipeline-stage prefix.
#[derive(Debug)]
pub enum LowerError {
    /// AST → ProveIR compilation failed.
    Compile(ProveIrError),
    /// ProveIR → SSA IR instantiation (or the Lysis lowering) failed.
    Instantiate(LysisInstantiateError),
}

impl LowerError {
    /// The underlying [`ProveIrError`], whichever stage raised it.
    /// `None` only for Lysis-side (walker / bytecode / executor) failures.
    pub fn prove_ir_error(&self) -> Option<&ProveIrError> {
        match self {
            Self::Compile(e) | Self::Instantiate(LysisInstantiateError::Instantiate(e)) => Some(e),
            Self::Instantiate(LysisInstantiateError::Lysis(_)) => None,
        }
    }
}

impl LowerError {
    /// Owned counterpart of [`Self::prove_ir_error`], for by-value matches.
    pub fn into_prove_ir_error(self) -> Option<ProveIrError> {
        match self {
            Self::Compile(e) | Self::Instantiate(LysisInstantiateError::Instantiate(e)) => Some(e),
            Self::Instantiate(LysisInstantiateError::Lysis(_)) => None,
        }
    }
}

impl fmt::Display for LowerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Compile(e) | Self::Instantiate(LysisInstantiateError::Instantiate(e)) => {
                write!(f, "{e}")
            }
            Self::Instantiate(e @ LysisInstantiateError::Lysis(_)) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LowerError {}

impl From<ProveIrError> for LowerError {
    fn from(e: ProveIrError) -> Self {
        Self::Compile(e)
    }
}

impl From<LysisInstantiateError> for LowerError {
    fn from(e: LysisInstantiateError) -> Self {
        Self::Instantiate(e)
    }
}

/// Convert a flat declaration to a circuit param. Accepted forms:
/// `"x"`, `"x: Field"`, `"arr[3]"`, `"arr[3]: Bool"`, `"arr: Bool[3]"`.
fn flat_decl_to_param(decl: &str, vis: &str) -> String {
    let decl = decl.trim();
    let (lhs, ty) = match decl.split_once(':') {
        Some((lhs, ty)) => (lhs.trim(), Some(ty.trim())),
        None => (decl, None),
    };
    match (lhs.find('['), ty) {
        // `arr[N]: Type`
        (Some(pos), Some(ty)) => format!("{}: {vis} {ty}{}", lhs[..pos].trim(), lhs[pos..].trim()),
        // `arr[N]`
        (Some(pos), None) => format!("{}: {vis} Field{}", lhs[..pos].trim(), lhs[pos..].trim()),
        // `x: Type` / `arr: Type[N]`
        (None, Some(ty)) => format!("{lhs}: {vis} {ty}"),
        // `x`
        (None, None) => format!("{lhs}: {vis}"),
    }
}

/// Strip a trailing `// ...` comment from a single line. String
/// literals are respected so `"a//b"` survives.
fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_str => i += 1,
            b'"' => in_str = !in_str,
            b'/' if !in_str && bytes.get(i + 1) == Some(&b'/') => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

/// Net `{`/`}` nesting change contributed by one line (comments and
/// string literals excluded).
fn brace_delta(line: &str) -> i32 {
    let mut delta = 0;
    let mut in_str = false;
    let mut prev_backslash = false;
    for c in strip_line_comment(line).chars() {
        match c {
            '"' if !prev_backslash => in_str = !in_str,
            '{' if !in_str => delta += 1,
            '}' if !in_str => delta -= 1,
            _ => {}
        }
        prev_backslash = c == '\\' && !prev_backslash;
    }
    delta
}

/// Does `line` (already trimmed) start with keyword `kw` followed by a
/// non-identifier character?
fn starts_with_keyword<'a>(line: &'a str, kw: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(kw)?;
    match rest.chars().next() {
        Some(c) if c.is_alphanumeric() || c == '_' => None,
        _ => Some(rest),
    }
}

/// Split a flat-format source into (import preamble, hoisted circuit
/// params, body lines). Only declarations at brace depth 0 are hoisted.
fn split_flat_source(source: &str) -> (Vec<&str>, Vec<String>, Vec<&str>) {
    let mut preamble = Vec::new();
    let mut params = Vec::new();
    let mut body = Vec::new();
    let mut depth = 0i32;
    // Inside a multi-line top-level `import { ... } from "..."`.
    let mut import_depth: Option<i32> = None;

    for line in source.lines() {
        let delta = brace_delta(line);
        if let Some(d) = import_depth.as_mut() {
            preamble.push(line);
            *d += delta;
            if *d <= 0 {
                import_depth = None;
            }
            continue;
        }
        let t = line.trim();
        if depth == 0 {
            if starts_with_keyword(t, "import").is_some() {
                preamble.push(line);
                if delta > 0 {
                    import_depth = Some(delta);
                }
                continue;
            }
            let decl = [("public", "Public"), ("witness", "Witness")]
                .into_iter()
                .find_map(|(kw, vis)| {
                    let rest = t.strip_prefix(kw)?;
                    rest.starts_with(char::is_whitespace).then_some((rest, vis))
                });
            if let Some((rest, vis)) = decl {
                let rest = strip_line_comment(rest).trim().trim_end_matches(';');
                for d in rest.split(',').map(str::trim).filter(|d| !d.is_empty()) {
                    params.push(flat_decl_to_param(d, vis));
                }
                // Keep a blank line so body line numbers are unchanged.
                body.push("");
                continue;
            }
        }
        depth += delta;
        body.push(line);
    }
    (preamble, params, body)
}

/// True when the source already carries a top-level `circuit` declaration
/// (possibly after leading comments / imports / helper fns).
fn has_circuit_decl(source: &str) -> bool {
    let mut depth = 0i32;
    for line in source.lines() {
        if depth == 0 && starts_with_keyword(line.trim(), "circuit").is_some() {
            return true;
        }
        depth += brace_delta(line);
    }
    false
}

fn wrap_with_params(source: &str, leading_params: Vec<String>) -> String {
    if has_circuit_decl(source) {
        return source.to_string();
    }
    let (preamble, hoisted, body) = split_flat_source(source);
    let mut params = leading_params;
    params.extend(hoisted);

    let mut out = String::new();
    for line in preamble {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("circuit test(");
    out.push_str(&params.join(", "));
    // The header shares a line with the first body line: without an
    // import preamble, every body line keeps its original line number,
    // so diagnostics point at the caller's source lines.
    out.push_str(") { ");
    out.push_str(&body.join("\n"));
    out.push_str("\n}");
    out
}

/// Wrap flat-format source into circuit syntax for testing.
///
/// - Sources that already contain a top-level `circuit` declaration are
///   returned as-is.
/// - Top-level `public` / `witness` lines (optionally terminated by `;`
///   or followed by a `//` comment) become circuit params.
/// - Top-level `import` statements stay *before* the circuit declaration.
/// - Everything else becomes the circuit body. Line numbers of the body
///   are preserved (hoisted declarations leave a blank line behind) unless
///   the source has an import preamble.
pub fn wrap_flat_to_circuit(source: &str) -> String {
    wrap_with_params(source, Vec::new())
}

/// Like [`wrap_flat_to_circuit`] but with out-of-band input declarations
/// (`"x"`, `"x: Bool"`, `"arr[3]"`, `"arr[3]: Bool"`, `"arr: Bool[3]"`).
/// Publics are declared first, then witnesses, then any in-source
/// declarations.
pub fn wrap_flat_to_circuit_with_inputs(source: &str, pubs: &[&str], wits: &[&str]) -> String {
    let params = pubs
        .iter()
        .map(|d| flat_decl_to_param(d, "Public"))
        .chain(wits.iter().map(|d| flat_decl_to_param(d, "Witness")))
        .collect();
    wrap_with_params(source, params)
}

/// Compile a flat-format or circuit-format source string as a circuit.
pub fn compile_circuit(source: &str) -> Result<ProveIR, ProveIrError> {
    let wrapped = wrap_flat_to_circuit(source);
    ProveIrCompiler::<Bn254Fr>::compile_circuit(&wrapped, None)
}

/// Flattened input names: array `arr` of size 3 expands to
/// `arr_0, arr_1, arr_2` — the names the `Input` instructions carry.
fn expand_input_names(decls: &[ProveInputDecl]) -> Vec<String> {
    let mut names = Vec::new();
    for d in decls {
        match &d.array_size {
            Some(ArraySize::Literal(n)) => names.extend((0..*n).map(|i| format!("{}_{i}", d.name))),
            // Capture-sized arrays cannot occur in a self-contained circuit.
            Some(ArraySize::Capture(_)) | None => names.push(d.name.clone()),
        }
    }
    names
}

/// `ProveIrCompiler::compile_circuit` derives the import base directory
/// from the *parent* of the source path, so synthesize a file name
/// under `base_dir`.
fn compile_wrapped<F: FieldBackend>(
    wrapped: &str,
    base_dir: Option<&Path>,
) -> Result<ProveIR, LowerError> {
    let source_path = base_dir.map(|d| d.join("__test_circuit__.ach"));
    Ok(ProveIrCompiler::<F>::compile_circuit(
        wrapped,
        source_path.as_deref(),
    )?)
}

/// Lower through the materialized Lysis path (`ProveIR::instantiate`), which
/// keeps `var_names` / `input_spans` populated.
fn instantiate<F: FieldBackend>(prove_ir: &ProveIR) -> Result<IrProgram<F>, LowerError> {
    Ok(prove_ir.instantiate::<F>(&HashMap::new(), None)?)
}

/// Declare inputs out-of-band and lower `source` to SSA IR.
/// Names can include array syntax like `"path[3]"` to declare
/// `path_0, path_1, path_2`.
pub fn lower_circuit<F: FieldBackend>(
    source: &str,
    pubs: &[&str],
    wits: &[&str],
) -> Result<IrProgram<F>, LowerError> {
    let wrapped = wrap_flat_to_circuit_with_inputs(source, pubs, wits);
    instantiate(&compile_wrapped::<F>(&wrapped, None)?)
}

/// Like [`lower_circuit`] with a base directory for import resolution.
pub fn lower_circuit_with_base<F: FieldBackend>(
    source: &str,
    pubs: &[&str],
    wits: &[&str],
    base_dir: PathBuf,
) -> Result<IrProgram<F>, LowerError> {
    let wrapped = wrap_flat_to_circuit_with_inputs(source, pubs, wits);
    instantiate(&compile_wrapped::<F>(&wrapped, Some(&base_dir))?)
}

/// Run the instantiate walk and stop *before* the Lysis boundary,
/// returning the [`ExtendedIrProgram<F>`] (rolled `LoopUnroll` nodes,
/// populated `var_names` / `var_types` / `input_spans`) the lifter
/// would consume. Test-only window onto the internal stepping stone
/// behind [`ProveIR::instantiate`]; `output_names` follows the same
/// contract (`None` and an empty set are equivalent).
pub fn instantiate_extended<F: FieldBackend>(
    prove_ir: &ProveIR,
    captures: &HashMap<String, memory::FieldElement<F>>,
    output_names: Option<&std::collections::HashSet<String>>,
) -> Result<ExtendedIrProgram<F>, ProveIrError> {
    prove_ir.instantiate_extended_inner::<F>(captures, output_names, false)
}

/// Extended-IR variant of [`lower_circuit`]: stops before the Lysis
/// boundary, so `var_types` is still populated.
pub fn lower_circuit_extended<F: FieldBackend>(
    source: &str,
    pubs: &[&str],
    wits: &[&str],
) -> Result<ExtendedIrProgram<F>, LowerError> {
    let wrapped = wrap_flat_to_circuit_with_inputs(source, pubs, wits);
    let prove_ir = compile_wrapped::<F>(&wrapped, None)?;
    Ok(instantiate_extended::<F>(&prove_ir, &HashMap::new(), None)
        .map_err(LysisInstantiateError::Instantiate)?)
}

/// Lower a self-contained source (in-source `public` / `witness`
/// declarations, or a full `circuit` declaration). Returns the flattened
/// public names, flattened witness names, and the SSA IR program.
#[allow(clippy::type_complexity)]
pub fn lower_self_contained<F: FieldBackend>(
    source: &str,
) -> Result<(Vec<String>, Vec<String>, IrProgram<F>), LowerError> {
    let prove_ir = compile_wrapped::<F>(&wrap_flat_to_circuit(source), None)?;
    let program = instantiate(&prove_ir)?;
    Ok((
        expand_input_names(&prove_ir.public_inputs),
        expand_input_names(&prove_ir.witness_inputs),
        program,
    ))
}

/// Like [`lower_self_contained`] with a base directory for import resolution.
#[allow(clippy::type_complexity)]
pub fn lower_self_contained_with_base<F: FieldBackend>(
    source: &str,
    base_dir: PathBuf,
) -> Result<(Vec<String>, Vec<String>, IrProgram<F>), LowerError> {
    let prove_ir = compile_wrapped::<F>(&wrap_flat_to_circuit(source), Some(&base_dir))?;
    let program = instantiate(&prove_ir)?;
    Ok((
        expand_input_names(&prove_ir.public_inputs),
        expand_input_names(&prove_ir.witness_inputs),
        program,
    ))
}

/// Extended-IR variant of [`lower_self_contained`]: stops before the
/// Lysis boundary (which intentionally clears `var_types`), so type
/// metadata is observable.
#[allow(clippy::type_complexity)]
pub fn lower_self_contained_extended<F: FieldBackend>(
    source: &str,
) -> Result<(Vec<String>, Vec<String>, ExtendedIrProgram<F>), LowerError> {
    let prove_ir = compile_wrapped::<F>(&wrap_flat_to_circuit(source), None)?;
    let program = instantiate_extended::<F>(&prove_ir, &HashMap::new(), None)
        .map_err(LysisInstantiateError::Instantiate)?;
    Ok((
        expand_input_names(&prove_ir.public_inputs),
        expand_input_names(&prove_ir.witness_inputs),
        program,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decl_forms() {
        assert_eq!(flat_decl_to_param("x", "Public"), "x: Public");
        assert_eq!(flat_decl_to_param("x: Bool", "Witness"), "x: Witness Bool");
        assert_eq!(
            flat_decl_to_param("arr[3]", "Public"),
            "arr: Public Field[3]"
        );
        assert_eq!(
            flat_decl_to_param("arr[3]: Bool", "Witness"),
            "arr: Witness Bool[3]"
        );
        assert_eq!(
            flat_decl_to_param("arr: Bool[3]", "Witness"),
            "arr: Witness Bool[3]"
        );
    }

    #[test]
    fn wrap_keeps_imports_before_circuit_and_strips_decl_noise() {
        let wrapped = wrap_flat_to_circuit(
            "// header\nimport \"./m.ach\" as m\npublic out; // the output\nwitness a, b\nassert_eq(m::f(a, b), out)",
        );
        assert_eq!(
            wrapped,
            "import \"./m.ach\" as m\ncircuit test(out: Public, a: Witness, b: Witness) { // header\n\n\nassert_eq(m::f(a, b), out)\n}"
        );
    }

    #[test]
    fn wrap_preserves_body_line_numbers() {
        let err = lower_self_contained::<Bn254Fr>("public out\nwitness a\nassert_eq(a, nope)")
            .unwrap_err();
        let span = err.prove_ir_error().unwrap().to_diagnostic().primary_span;
        assert_eq!(span.line_start, 3);
    }

    #[test]
    fn wrap_returns_existing_circuit_as_is() {
        let src = "// c\nimport \"./m.ach\" as m\ncircuit c(x: Public) { assert_eq(x, x) }";
        assert_eq!(wrap_flat_to_circuit(src), src);
    }

    #[test]
    fn lower_self_contained_expands_array_names() {
        let (pubs, wits, prog) = lower_self_contained::<Bn254Fr>(
            "public out\nwitness arr[2]\nassert_eq(arr[0] + arr[1], out)",
        )
        .unwrap();
        assert_eq!(pubs, vec!["out"]);
        assert_eq!(wits, vec!["arr_0", "arr_1"]);
        assert!(!prog.is_empty());
    }
}
