use std::collections::HashMap;
use std::path::{Path, PathBuf};

use achronyme_parser::ast::Stmt;
use achronyme_parser::parse_program;

use super::*;
use crate::annotate::{annotate_program, register_all, register_builtins};
use crate::builtins::{BuiltinEntry, BuiltinRegistry, VmFnHandle};
use crate::module_graph::{LoadedModule, ModuleSource};
use crate::symbol::{Arity, Availability};
use crate::CapabilitySet;

#[derive(Default)]
struct MockSource {
    files: HashMap<String, String>,
}

impl MockSource {
    fn with_main(source: &str) -> Self {
        Self {
            files: HashMap::from([("main".to_string(), source.to_string())]),
        }
    }
}

impl ModuleSource for MockSource {
    fn canonicalize(
        &mut self,
        _importer: Option<&Path>,
        relative: &str,
    ) -> Result<PathBuf, String> {
        self.files
            .contains_key(relative)
            .then(|| PathBuf::from(relative))
            .ok_or_else(|| format!("no such module `{relative}`"))
    }

    fn load(&mut self, canonical: &Path) -> Result<LoadedModule, String> {
        let key = canonical.to_string_lossy();
        let source = self.files.get(key.as_ref()).ok_or("missing source")?;
        let (program, errors) = parse_program(source);
        if !errors.is_empty() {
            return Err(errors[0].message.clone());
        }
        let exported_names = program
            .stmts
            .iter()
            .filter_map(|stmt| match stmt {
                Stmt::Export { inner, .. } => match inner.as_ref() {
                    Stmt::FnDecl { name, .. } | Stmt::LetDecl { name, .. } => Some(name.clone()),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        Ok(LoadedModule {
            program,
            exported_names,
        })
    }
}

fn analyze_with_registry(
    source: &str,
    registry: BuiltinRegistry,
) -> (
    SymbolTable,
    ModuleGraph,
    ResolvedProgram,
    EffectInferenceResult,
) {
    let mut source = MockSource::with_main(source);
    let graph = ModuleGraph::build("main", &mut source).unwrap();
    let mut table = SymbolTable::with_registry(registry).unwrap();
    register_builtins(&mut table);
    register_all(&mut table, &graph).unwrap();
    let resolved = annotate_program(&graph, &table);
    let effects = infer_effects(&table, &graph, &resolved);
    (table, graph, resolved, effects)
}

fn analyze(
    source: &str,
) -> (
    SymbolTable,
    ModuleGraph,
    ResolvedProgram,
    EffectInferenceResult,
) {
    analyze_with_registry(source, BuiltinRegistry::default())
}

#[test]
fn effects_propagate_through_calls_and_recursion() {
    let (table, _, _, effects) = analyze(
        "fn first() { second() }\n\
         fn second() { first(); time() }",
    );
    for name in ["first", "second"] {
        let symbol = table.lookup(name).unwrap();
        assert!(effects.functions[&symbol].contains(EffectSet::IO_CLOCK));
    }
}

#[test]
fn dynamic_fn_targets_union_their_effects() {
    let (table, _, _, effects) = analyze(
        "fn clocked() { time() }\n\
         fn pure() { 1 }\n\
         fn choose(flag) { let f = if flag { clocked } else { pure }; f() }",
    );
    assert!(effects.functions[&table.lookup("choose").unwrap()].contains(EffectSet::IO_CLOCK));
    assert!(!effects.functions[&table.lookup("choose").unwrap()].contains(EffectSet::UNKNOWN_HOST));
}

#[test]
fn retired_concurrency_keywords_are_ordinary_function_names() {
    let (table, graph, resolved, effects) = analyze(
        "fn spawn() { time() }\n\
         fn await(value) { value }\n\
         fn concurrent() { await(spawn()) }",
    );
    assert!(effects.functions[&table.lookup("spawn").unwrap()].contains(EffectSet::IO_CLOCK));
    assert!(effects.functions[&table.lookup("await").unwrap()].is_empty());
    assert!(effects.functions[&table.lookup("concurrent").unwrap()].contains(EffectSet::IO_CLOCK));
    assert!(validate_effects(&table, &graph, &resolved, &effects).is_empty());
}

#[test]
fn host_effects_through_retired_keyword_names_stay_forbidden_in_prove() {
    let (table, graph, resolved, effects) = analyze(
        "fn await(value) { value }\n\
         fn work() { prove { await(time()) } }",
    );
    assert!(validate_effects(&table, &graph, &resolved, &effects)
        .iter()
        .any(|error| matches!(
            error,
            ResolveError::RestrictedEffect { context: "prove", effects, .. }
                if effects.contains(EffectSet::IO_CLOCK)
        )));
}

#[test]
fn indirect_host_effect_is_rejected_in_prove() {
    let (table, graph, resolved, effects) = analyze(
        "fn clocked() { time() }\n\
         fn proof() { prove { clocked() } }",
    );
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);
    assert!(matches!(
        diagnostics.as_slice(),
        [ResolveError::RestrictedEffect { context: "prove", effects, effect_path, .. }]
            if effects.contains(EffectSet::IO_CLOCK) && effect_path.iter().any(|step| step.contains("clocked"))
    ));
}

#[test]
fn unknown_dynamic_call_is_rejected_in_circuit() {
    let (table, graph, resolved, effects) = analyze("circuit Bad(cb: Public Field) { cb() }");
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);
    assert!(matches!(
        diagnostics.as_slice(),
        [ResolveError::RestrictedEffect { context: "circuit", effects, .. }]
            if effects.contains(EffectSet::UNKNOWN_HOST)
    ));
}

#[test]
fn selective_circom_template_call_is_not_unknown_host_effect() {
    let (table, graph, resolved, effects) = analyze(
        "import { Square } from \"fixture.circom\"\n\
         prove { Square()(1) }",
    );
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);

    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert!(resolved.circom_calls.len() >= 2);
    assert!(effects
        .expressions
        .values()
        .any(|effect| effect.contains(EffectSet::CIRCUIT)));
    assert!(!effects
        .expressions
        .values()
        .any(|effect| effect.contains(EffectSet::UNKNOWN_HOST)));
}

#[test]
fn namespaced_circom_template_is_a_valid_prove_call_shape() {
    let (table, graph, resolved, effects) = analyze(
        "import \"fixture.circom\" as P\n\
         prove { P.Square()(1) }",
    );
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);

    assert!(
        resolved.diagnostics.is_empty(),
        "{:?}",
        resolved.diagnostics
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert!(resolved.circom_calls.len() >= 2);
}

#[test]
fn effects_propagate_across_namespace_imports() {
    let mut source = MockSource::default();
    source.files.insert(
        "lib".to_string(),
        "export fn clocked() { time() }".to_string(),
    );
    source.files.insert(
        "main".to_string(),
        "import \"lib\" as lib\nfn run() { lib::clocked() }".to_string(),
    );
    let graph = ModuleGraph::build("main", &mut source).unwrap();
    let mut table = SymbolTable::with_registry(BuiltinRegistry::default()).unwrap();
    register_builtins(&mut table);
    register_all(&mut table, &graph).unwrap();
    let resolved = annotate_program(&graph, &table);
    let effects = infer_effects(&table, &graph, &resolved);

    let run = table.lookup("run").unwrap();
    assert!(effects.functions[&run].contains(EffectSet::IO_CLOCK));
}

#[test]
fn resolver_build_appends_effect_diagnostics() {
    let mut source = MockSource::with_main("fn work() { prove { time() } }\nwork()");
    let state = crate::build_resolver_state("main", &mut source).unwrap();

    assert!(matches!(
        state.resolved.diagnostics.as_slice(),
        [ResolveError::RestrictedEffect {
            context: "prove",
            ..
        }]
    ));
    assert!(
        state.effects.functions[&state.table.lookup("work").unwrap()].contains(EffectSet::PROVE)
    );
}

#[test]
fn resolver_build_uses_external_native_metadata() {
    let mut registry = BuiltinRegistry::default();
    registry.push(BuiltinEntry {
        name: "host_clock",
        arity: Arity::Fixed(0),
        availability: Availability::Vm,
        vm_fn: Some(VmFnHandle(15)),
        prove_ir_lower: None,
        effects: EffectSet::IO_CLOCK,
        capabilities: CapabilitySet::CLOCK,
    });
    let mut source = MockSource::with_main("prove { host_clock() }");
    let state = crate::build_resolver_state_with_registry("main", &mut source, registry).unwrap();

    assert!(matches!(
        state.resolved.diagnostics.as_slice(),
        [ResolveError::RestrictedEffect { effects, .. }] if effects.contains(EffectSet::IO_CLOCK)
    ));
}

#[test]
fn pure_local_fn_inside_circuit_and_prove_is_accepted() {
    let (table, graph, resolved, effects) = analyze(
        "circuit c(x: Public) {\n\
             fn sq(a) { a * a }\n\
             fn quad(a) { sq(sq(a)) }\n\
             assert_eq(quad(x), 81)\n\
         }\n\
         prove(y: Public) {\n\
             fn inc(v) { v + 1 }\n\
             assert_eq(inc(y), 4)\n\
         }",
    );
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);
    assert!(
        resolved.diagnostics.is_empty(),
        "{:?}",
        resolved.diagnostics
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(resolved.local_fn_names, vec!["sq", "quad", "inc"]);
    assert!(!effects
        .expressions
        .values()
        .any(|e| e.contains(EffectSet::UNKNOWN_HOST)));
}

#[test]
fn impure_local_fn_inside_or_outside_prove_is_rejected() {
    // Impure local fn declared directly inside a circuit body.
    let (table, graph, resolved, effects) = analyze(
        "circuit c(x: Public) {\n\
             fn bad(a) { print(a); a }\n\
             assert_eq(bad(x), 1)\n\
         }",
    );
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);
    assert!(
        diagnostics.iter().any(|d| matches!(
            d,
            ResolveError::RestrictedEffect {
                context: "circuit",
                effects,
                ..
            } if effects.contains(EffectSet::IO_CONSOLE)
        )),
        "expected IO_CONSOLE RestrictedEffect in circuit, got: {diagnostics:?}"
    );

    // Impure local fn declared in enclosing host fn and called inside prove {}.
    let (table, graph, resolved, effects) = analyze(
        "fn outer(x) {\n\
             fn bad(a) { print(a); a }\n\
             fn wrap(a) { bad(a) }\n\
             prove(x: Public) { assert_eq(wrap(x), 1) }\n\
         }",
    );
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);
    assert!(
        diagnostics.iter().any(|d| matches!(
            d,
            ResolveError::RestrictedEffect {
                context: "prove",
                effects,
                ..
            } if effects.contains(EffectSet::IO_CONSOLE)
        )),
        "expected transitive IO_CONSOLE RestrictedEffect from host local fn, got: {diagnostics:?}"
    );
}

#[test]
fn pure_local_fn_shadowing_impure_outer_fn_is_accepted_and_dynamic_local_still_rejected() {
    let (table, graph, resolved, effects) = analyze(
        "fn helper(a) { print(a); a }\n\
         circuit c(x: Public) {\n\
             fn helper(a) { a * a }\n\
             assert_eq(helper(x), 9)\n\
         }",
    );
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // Plain local variable called as function must STILL produce UNKNOWN_HOST.
    let (table, graph, resolved, effects) = analyze(
        "fn outer(cb) {\n\
             prove { cb(1) }\n\
         }",
    );
    let diagnostics = validate_effects(&table, &graph, &resolved, &effects);
    assert!(
        diagnostics.iter().any(|d| matches!(
            d,
            ResolveError::RestrictedEffect {
                context: "prove",
                effects,
                ..
            } if effects.contains(EffectSet::UNKNOWN_HOST)
        )),
        "dynamic local call must remain UNKNOWN_HOST, got: {diagnostics:?}"
    );
}
