//! `concurrent`, `spawn`, and `await` are ordinary identifiers since 0.2.0;
//! the formatter must treat them like any other name.

use achronyme_parser::{format_program, parse_program};

fn parsed(source: &str) -> achronyme_parser::ast::Program {
    let (program, diagnostics) = parse_program(source);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    program
}

#[test]
fn retired_keywords_format_as_identifiers_and_round_trip() {
    let source = r#"
let concurrent=1
let spawn = 2
fn await(x) { x }
await(concurrent+spawn)
"#;
    let formatted = format_program(&parsed(source)).unwrap();
    assert!(formatted.contains("let concurrent = 1"), "{formatted}");
    assert!(formatted.contains("let spawn = 2"), "{formatted}");
    assert!(formatted.contains("fn await(x)"), "{formatted}");
    assert!(
        formatted.contains("await(concurrent + spawn)"),
        "{formatted}"
    );

    let reparsed = parsed(&formatted);
    assert_eq!(format_program(&reparsed).unwrap(), formatted);
}

#[test]
fn retired_await_modes_do_not_parse() {
    for source in ["await task as outcome", "await [a, b] as race"] {
        let (_, diagnostics) = parse_program(source);
        assert!(!diagnostics.is_empty(), "{source}");
    }
}
