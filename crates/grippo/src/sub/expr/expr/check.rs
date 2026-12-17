// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/check.rs
// Purpose:   Check CEL text the way Program::compile_with takes it, with cel's counts
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`check`]: whether `Program::compile_with` takes a text, the size of cel's
//! tree of it when it does, and every parse error when it doesn't.

use std::ops::Range;

use cel::common::ast::{EntryExpr, Expr, IdedEntryExpr, IdedExpr};

use super::fallback::{self, Fault, Unread};
use super::parse::length_refusal;
use super::program::{Options, Program};

/// What cel's tree of an accepted text weighs, counted as a node budget reads
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Every expression node of the tree after cel's macros expand, and every
    /// map or struct entry. `has(a.b)` is 2, `a == 1` is 3 and `{"k": 1}` is 4.
    pub nodes: usize,
    /// Comprehensions inside one another, most deeply: 1 for
    /// `xs.all(x, x > 0)`, 2 for `xs.all(x, x.all(y, y > 0))`. It stops at 255.
    pub max_comprehension_depth: u8,
}

/// One error of the text, placed in it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Diag {
    /// The bytes of the character the parser stopped at, empty at the end of
    /// the text where it stopped there. `None` where cel gave no position.
    pub span: Option<Range<usize>>,
    /// The line of `span.start` from 1, a `\r\n` being one break. 0 with no
    /// `span`.
    pub line: u32,
    /// The column of `span.start` from 1, counted in characters from the start
    /// of its line. 0 with no `span`.
    pub col: u32,
    /// cel's message, or its cause's text where cel's message is `UNKNOWN`. It
    /// isn't edited, so it keeps a leading `Syntax error: ` and `'<EOF>'`.
    pub msg: String,
}

/// Checks `text` as [`Program::compile_with`] takes it with `options`: `Ok` is
/// exactly where that compiles, with [`Stats`] of cel's tree of the text.
///
/// The count is of the text as the fallback parses it, backtick names and the
/// two-variable comprehensions included, and under `Options::root_presence` a
/// bare `has(name)` is one node. It reads cel's tree whichever engine runs the
/// text, so it covers text the lowering takes too.
///
/// # Errors
///
/// One [`Diag`] for text over 100,000 code points, which neither parser reads.
/// Every parse error cel makes of the text, in its order, or one [`Diag`] for
/// the refusal `compile_with` makes of text that parses, such as a form outside
/// the lowered subset without `Fallback::Cel`, or `matches()` without
/// `Options::allow_regex`.
pub fn check(text: &str, options: &Options) -> Result<Stats, Vec<Diag>> {
    if let Some(refusal) = length_refusal(text) {
        return Err(vec![diag(
            text,
            Fault {
                span: Some(refusal.span()),
                msg: refusal.why().to_owned(),
            },
        )]);
    }
    let root_presence = options.root_presence;
    match Program::compile_with(text, options) {
        Ok(_) => fallback::with_tree(text, root_presence, stats).map_err(|u| diags(text, u)),
        Err(refusal) => Err(match fallback::with_tree(text, root_presence, |_| ()) {
            Err(unread) => diags(text, unread),
            Ok(()) => vec![diag(
                text,
                Fault {
                    span: Some(refusal.span()),
                    msg: refusal.why().to_owned(),
                },
            )],
        }),
    }
}

fn diags(text: &str, unread: Unread) -> Vec<Diag> {
    unread
        .faults(text)
        .into_iter()
        .map(|fault| diag(text, fault))
        .collect()
}

fn diag(text: &str, fault: Fault) -> Diag {
    let (line, col) = fault
        .span
        .as_ref()
        .map_or((0, 0), |span| position(text, span.start));
    Diag {
        span: fault.span,
        line,
        col,
        msg: fault.msg,
    }
}

/// The line and the character column, both from 1, of byte `at` of `text`.
/// Only `\n` breaks a line, so a `\r\n` is one break.
fn position(text: &str, at: usize) -> (u32, u32) {
    let before = &text[..text.floor_char_boundary(at)];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let lines = before.bytes().filter(|&b| b == b'\n').count();
    let cols = before[line_start..].chars().count();
    (
        u32::try_from(lines + 1).unwrap_or(u32::MAX),
        u32::try_from(cols + 1).unwrap_or(u32::MAX),
    )
}

/// The nodes of `root`, and how deeply comprehensions nest in it. The walk
/// keeps its own stack, since a chain of operators in text cel's ANTLR parser
/// takes is a tree as deep as the chain is long.
fn stats(root: &IdedExpr) -> Stats {
    let mut nodes = 0_usize;
    let mut deepest = 0_u8;
    let mut todo: Vec<(&IdedExpr, u8)> = vec![(root, 0)];
    while let Some((expr, depth)) = todo.pop() {
        nodes += 1;
        match &expr.expr {
            Expr::Call(call) => {
                todo.extend(call.target.iter().map(|target| (&**target, depth)));
                todo.extend(call.args.iter().map(|arg| (arg, depth)));
            }
            Expr::Comprehension(c) => {
                let inside = depth.saturating_add(1);
                deepest = deepest.max(inside);
                let parts = [
                    &c.iter_range,
                    &c.accu_init,
                    &c.loop_cond,
                    &c.loop_step,
                    &c.result,
                ];
                todo.extend(parts.map(|part| (part, inside)));
            }
            Expr::List(list) => todo.extend(list.elements.iter().map(|e| (e, depth))),
            Expr::Map(map) => entries(&map.entries, depth, &mut nodes, &mut todo),
            Expr::Struct(s) => entries(&s.entries, depth, &mut nodes, &mut todo),
            Expr::Select(select) => todo.push((&select.operand, depth)),
            Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
        }
    }
    Stats {
        nodes,
        max_comprehension_depth: deepest,
    }
}

/// Counts each of `entries` as a node and queues the expressions in it.
fn entries<'a>(
    entries: &'a [IdedEntryExpr],
    depth: u8,
    nodes: &mut usize,
    todo: &mut Vec<(&'a IdedExpr, u8)>,
) {
    for entry in entries {
        *nodes += 1;
        match &entry.expr {
            EntryExpr::StructField(field) => todo.push((&field.value, depth)),
            EntryExpr::MapEntry(pair) => {
                todo.push((&pair.key, depth));
                todo.push((&pair.value, depth));
            }
        }
    }
}

#[cfg(test)]
mod tests;
