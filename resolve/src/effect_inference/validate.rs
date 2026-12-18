use achronyme_parser::ast::{Block, ElseBranch, Expr, ForIterable, Span, Stmt};

use super::graph::{call_targets, chain, effects_for_symbol, local_chain};
use super::EffectInferenceResult;
use crate::annotate::ResolvedProgram;
use crate::module_graph::{ModuleGraph, ModuleId};
use crate::{EffectSet, ResolveError, SymbolTable};

pub(super) fn validate(
    table: &SymbolTable,
    graph: &ModuleGraph,
    resolved: &ResolvedProgram,
    effects: &EffectInferenceResult,
) -> Vec<ResolveError> {
    let mut diagnostics = Vec::new();
    for module in graph.iter() {
        let mut validator = Validator {
            table,
            resolved,
            effects,
            module: module.id,
            diagnostics: &mut diagnostics,
        };
        for stmt in &module.program.stmts {
            validator.stmt(stmt, None);
        }
    }
    diagnostics
}

struct Validator<'a> {
    table: &'a SymbolTable,
    resolved: &'a ResolvedProgram,
    effects: &'a EffectInferenceResult,
    module: ModuleId,
    diagnostics: &'a mut Vec<ResolveError>,
}

impl Validator<'_> {
    fn stmt(&mut self, stmt: &Stmt, restricted: Option<&'static str>) {
        match stmt {
            Stmt::LetDecl { value, .. } | Stmt::MutDecl { value, .. } => {
                self.expr(value, restricted)
            }
            Stmt::Assignment { target, value, .. } => {
                self.expr(target, restricted);
                self.expr(value, restricted);
            }
            Stmt::FnDecl { body, .. } => self.block(body, restricted),
            Stmt::CircuitDecl { body, .. } => self.block(body, Some("circuit")),
            Stmt::Print { value, span } => {
                self.reject_restricted(
                    span,
                    restricted,
                    EffectSet::IO_CONSOLE,
                    vec!["print statement".to_string()],
                );
                self.expr(value, restricted);
            }
            Stmt::Return {
                value: Some(value), ..
            }
            | Stmt::Expr(value) => self.expr(value, restricted),
            Stmt::Export { inner, .. } => self.stmt(inner, restricted),
            _ => {}
        }
    }

    fn block(&mut self, block: &Block, restricted: Option<&'static str>) {
        for stmt in &block.stmts {
            self.stmt(stmt, restricted);
        }
    }

    fn expr(&mut self, expr: &Expr, restricted: Option<&'static str>) {
        let intrinsic = self
            .effects
            .expressions
            .get(&(self.module, expr.id()))
            .copied()
            .unwrap_or_default();
        let forbidden = intrinsic.intersection(EffectSet::FORBIDDEN_IN_CIRCUIT);
        if !forbidden.is_empty() {
            let path = self.path_for(expr, forbidden);
            self.reject_restricted(expr.span(), restricted, forbidden, path);
        }
        match expr {
            Expr::Number { .. }
            | Expr::FieldLit { .. }
            | Expr::BigIntLit { .. }
            | Expr::Bool { .. }
            | Expr::StringLit { .. }
            | Expr::Nil { .. }
            | Expr::Ident { .. }
            | Expr::StaticAccess { .. }
            | Expr::Error { .. } => {}
            Expr::BinOp { lhs, rhs, .. } => {
                self.expr(lhs, restricted);
                self.expr(rhs, restricted);
            }
            Expr::UnaryOp { operand, .. } => self.expr(operand, restricted),
            Expr::Call { callee, args, .. } => {
                self.expr(callee, restricted);
                for arg in args {
                    self.expr(&arg.value, restricted);
                }
            }
            Expr::Index { object, index, .. } => {
                self.expr(object, restricted);
                self.expr(index, restricted);
            }
            Expr::DotAccess { object, .. } => self.expr(object, restricted),
            Expr::If {
                condition,
                then_block,
                else_branch,
                ..
            } => {
                self.expr(condition, restricted);
                self.block(then_block, restricted);
                match else_branch {
                    Some(ElseBranch::Block(block)) => self.block(block, restricted),
                    Some(ElseBranch::If(expr)) => self.expr(expr, restricted),
                    None => {}
                }
            }
            Expr::For { iterable, body, .. } => {
                match iterable {
                    ForIterable::Range { .. } => {}
                    ForIterable::ExprRange { end, .. } => self.expr(end, restricted),
                    ForIterable::Expr(expr) => self.expr(expr, restricted),
                }
                self.block(body, restricted);
            }
            Expr::While {
                condition, body, ..
            } => {
                self.expr(condition, restricted);
                self.block(body, restricted);
            }
            Expr::Forever { body, .. }
            | Expr::Block { block: body, .. }
            | Expr::FnExpr { body, .. } => self.block(body, restricted),
            Expr::Prove { body, .. } => self.block(body, Some("prove")),
            Expr::Array { elements, .. } => {
                for element in elements {
                    self.expr(element, restricted);
                }
            }
            Expr::Map { pairs, .. } => {
                for (_, value) in pairs {
                    self.expr(value, restricted);
                }
            }
        }
    }

    fn reject_restricted(
        &mut self,
        span: &Span,
        restricted: Option<&'static str>,
        effects: EffectSet,
        effect_path: Vec<String>,
    ) {
        let Some(context) = restricted else {
            return;
        };
        self.diagnostics.push(ResolveError::RestrictedEffect {
            span: span.clone(),
            context,
            effects,
            effect_path,
        });
    }

    fn path_for(&self, expr: &Expr, requested: EffectSet) -> Vec<String> {
        let Expr::Call { id, callee, .. } = expr else {
            return vec!["effectful expression".to_string()];
        };
        let targets = call_targets(self.module, *id, callee, self.resolved);
        if targets.unknown {
            return vec!["unresolved dynamic call".to_string()];
        }
        for symbol in targets.symbols {
            let symbol = self.table.resolve_alias(symbol).unwrap_or(symbol);
            if effects_for_symbol(self.table, &self.effects.functions, symbol).intersects(requested)
            {
                let path = chain(self.effects, self.table, symbol, requested);
                if !path.is_empty() {
                    return path;
                }
            }
        }
        for local_id in targets.local_fns {
            if self
                .effects
                .local_functions
                .get(&local_id)
                .copied()
                .unwrap_or_default()
                .intersects(requested)
            {
                let path =
                    local_chain(self.effects, self.table, self.resolved, local_id, requested);
                if !path.is_empty() {
                    return path;
                }
            }
        }
        Vec::new()
    }
}
