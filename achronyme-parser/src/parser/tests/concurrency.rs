//! `concurrent`, `spawn`, and `await` were reserved keywords in 0.1.x. The
//! structured-concurrency syntax is gone, so they are ordinary identifiers.

use super::*;

#[test]
fn retired_keywords_parse_as_ordinary_identifiers() {
    let program =
        parse_ok("let concurrent = 1; let spawn = 2; fn await(x) { x } await(concurrent + spawn)");
    assert_eq!(program.stmts.len(), 4);

    for (index, expected) in ["concurrent", "spawn"].into_iter().enumerate() {
        let Stmt::LetDecl { name, .. } = &program.stmts[index] else {
            panic!("expected let declaration, got {:?}", program.stmts[index]);
        };
        assert_eq!(name, expected);
    }

    let Stmt::FnDecl { name, .. } = &program.stmts[2] else {
        panic!("expected function declaration, got {:?}", program.stmts[2]);
    };
    assert_eq!(name, "await");

    let Stmt::Expr(Expr::Call { callee, args, .. }) = &program.stmts[3] else {
        panic!("expected call expression, got {:?}", program.stmts[3]);
    };
    assert!(matches!(callee.as_ref(), Expr::Ident { name, .. } if name == "await"));
    assert_eq!(args.len(), 1);
}

#[test]
fn retired_keywords_are_valid_parameter_names() {
    let program = parse_ok("fn run(concurrent, spawn, await) { concurrent + spawn + await }");
    let Stmt::FnDecl { params, .. } = &program.stmts[0] else {
        panic!("expected function declaration");
    };
    let names: Vec<&str> = params.iter().map(|param| param.name.as_str()).collect();
    assert_eq!(names, ["concurrent", "spawn", "await"]);
}

/// The grammar has no mandatory statement terminator, so the retired block
/// form is not a syntax error: it is an identifier expression statement
/// followed by an ordinary block. No concurrency node exists any more; name
/// resolution rejects the program unless `concurrent` is actually bound.
#[test]
fn retired_concurrent_block_is_an_identifier_followed_by_a_block() {
    let program = parse_ok("concurrent { 1 }");
    assert_eq!(program.stmts.len(), 2);
    assert!(matches!(
        &program.stmts[0],
        Stmt::Expr(Expr::Ident { name, .. }) if name == "concurrent"
    ));
    assert!(matches!(&program.stmts[1], Stmt::Expr(Expr::Block { .. })));
}

#[test]
fn retired_spawn_and_await_prefixes_are_plain_identifier_statements() {
    for (source, retired) in [("spawn work()", "spawn"), ("await task", "await")] {
        let program = parse_ok(source);
        assert_eq!(program.stmts.len(), 2, "{source}");
        assert!(
            matches!(
                &program.stmts[0],
                Stmt::Expr(Expr::Ident { name, .. }) if name == retired
            ),
            "{source}: {:?}",
            program.stmts[0]
        );
    }
}

#[test]
fn retired_await_modes_are_syntax_errors() {
    assert!(has_errors("await task as outcome"));
    assert!(has_errors("await [a, b] as race"));
}
