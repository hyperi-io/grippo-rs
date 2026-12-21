// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/fallback.rs
// Purpose:   CEL text outside the lowered subset run on cel-rust over a record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The `expr-cel` fallback: text the lowering refuses, compiled and run by
//! cel-rust. Each field path the text reads, and each `has()` of one, is
//! read by the lowering and handed to cel as a variable, so it means what it
//! means lowered.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::iter::{once, repeat_n};
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use crate::sub::core::{ErrorClass, Value};
use cel::ExecutionError;
use cel::common::ast::{
    EntryExpr, Expr, IdedEntryExpr, IdedExpr, LiteralValue, SourceInfo, operators,
};
use cel::objects::{Key, Map, Opaque};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::sub::expr::record::{Miss, Record};

use super::lex::{self, Lexed, Tok, Token};
use super::names::names;
use super::parse::{Ast, Path, RESERVED, RefusalError, TOO_CHAINED};
use super::program::{FRAME, Frame, Lower, Node, Options, Outcome, Program, parse_class};
use super::value::{EvalError, read_error};

/// The most brackets cel takes inside one another: each opens an `expr`
/// level, and cel's parser takes 96.
pub(super) const MAX_BRACKETS: usize = 96;

/// The most operators cel takes chained on one another, such as `a[0][1]` or
/// `a + b + c`: the cel-rust fork's recursion limit, the same 96 as
/// [`MAX_BRACKETS`], between cel-cpp's 32 and cel-go's 250. cel refuses a
/// chain past it only once ANTLR has built the whole parse tree, about 1,600
/// bytes a byte of text, so one past it is refused before.
pub(super) const MAX_CHAIN: usize = MAX_BRACKETS;

/// The stack cel's parser gets a bracket level: twice what it takes, up to
/// 170 KiB in a debug build and under 11 KiB in a release one.
#[cfg(debug_assertions)]
const LEVEL_STACK: usize = 340 << 10;
#[cfg(not(debug_assertions))]
const LEVEL_STACK: usize = 64 << 10;

/// `f`, which runs cel's recursive parser on text `levels` `expr` levels
/// deep, on a stack of its own sized for that depth when the thread has less
/// left, so it holds on any thread in any build.
fn on_stack<R>(levels: usize, f: impl FnOnce() -> R) -> R {
    let need = LEVEL_STACK * (levels.min(MAX_BRACKETS) + 1);
    stacker::maybe_grow(need, need, f)
}

/// How deep `text` nests, literals and comments aside.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Nesting {
    /// The most brackets of any kind it opens inside one another.
    pub(super) brackets: usize,
    /// At least the most `expr` levels cel's parser is inside at once: the
    /// open brackets, and a ternary's else arm for each `?` still open.
    pub(super) levels: usize,
}

/// The [`Nesting`] of `lexed`.
pub(super) fn nesting(lexed: &Lexed<'_>) -> Nesting {
    // An open `?` runs to the `,` or closing bracket of its own bracket level,
    // so `outer` holds the depth and open `?`s of each enclosing level that
    // has any, and text with no `?` never allocates.
    let mut outer: Vec<(usize, usize)> = Vec::new();
    let (mut depth, mut most, mut here, mut open, mut levels) = (0_usize, 0, 0_usize, 0_usize, 0);
    for t in &lexed.tokens {
        let opens = match t.tok {
            Tok::LParen | Tok::LBracket => true,
            Tok::RParen | Tok::RBracket => false,
            Tok::Comma => {
                open -= here;
                here = 0;
                continue;
            }
            Tok::Question => {
                here += 1;
                open += 1;
                levels = levels.max(depth + open);
                continue;
            }
            Tok::Other => match lexed.text.as_bytes()[t.span.start] {
                b'{' => true,
                b'}' => false,
                _ => continue,
            },
            _ => continue,
        };
        if opens {
            if here > 0 {
                outer.push((depth, here));
                here = 0;
            }
            depth += 1;
            most = most.max(depth);
            if open > 0 {
                levels = levels.max(depth + open);
            }
        } else {
            open -= here;
            depth = depth.saturating_sub(1);
            here = match outer.last() {
                Some(&(at, n)) if at == depth => {
                    outer.pop();
                    n
                }
                _ => 0,
            };
        }
    }
    Nesting {
        brackets: most,
        levels: levels.max(most),
    }
}

/// The operators of each kind chained in a row at one bracket level.
#[derive(Clone, Copy, Default)]
struct Chains {
    /// `.name` and `[index]` after a value.
    post: usize,
    /// `*`, `/` and `%` between two values.
    mul: usize,
    /// `+` and `-` between two values.
    add: usize,
    /// A comparison or `in`.
    rel: usize,
}

impl Chains {
    /// The longest of the four.
    fn longest(self) -> usize {
        self.post.max(self.mul).max(self.add).max(self.rel)
    }
}

/// Whether `lexed` chains more than [`MAX_CHAIN`] operators of one kind on one
/// another: `a.b.c`, `a[0][1]`, `a * b * c`, `a + b + c` or `a == b == c`.
/// Each operator takes the chain before it as its operand, so cel's parser
/// nests it a level deeper however flat the text reads.
///
/// It counts only operators after a value, and a looser operator, `,`, `?`,
/// `:`, `&&` or `||` ends the chains of the tighter ones, so the count is never
/// more than the levels cel nests. The `?` of an optional selection, `a.?b`,
/// is part of the select. The dots of a message's type name, `a.b.c{}`, are
/// not selects. A bracket opens a count of its own, and the text's brackets
/// must already be within [`MAX_BRACKETS`].
pub(super) fn chained_past_limit(lexed: &Lexed<'_>) -> bool {
    let tokens = &lexed.tokens;
    // Each operator is a token of its own.
    if tokens.len() <= MAX_CHAIN {
        return false;
    }
    let bytes = lexed.text.as_bytes();
    let mut outer: Vec<Chains> = Vec::new();
    let mut now = Chains::default();
    let mut value = false;
    // The last token was the `.` of a select, which an optional one's `?` follows.
    let mut selecting = false;
    let mut at = 0;
    while at < tokens.len() {
        let t = &tokens[at];
        at += 1;
        let after_value = std::mem::take(&mut value);
        let was_selecting = std::mem::take(&mut selecting);
        match t.tok {
            Tok::Ident("in") | Tok::EqEq | Tok::Ne | Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge
                if after_value =>
            {
                now = Chains {
                    rel: now.rel + 1,
                    ..Chains::default()
                };
            }
            // A term that starts with `Ident(.Ident)*{` is a message, so jump to its `{`.
            Tok::Ident(_) if !after_value && !was_selecting => {
                match message_brace(tokens, at - 1, bytes) {
                    Some(brace) => at = brace,
                    None => value = true,
                }
            }
            Tok::Ident(_)
            | Tok::Quoted(_)
            | Tok::Str(_)
            | Tok::Bytes
            | Tok::Int(_)
            | Tok::Uint(_)
            | Tok::Double(_) => value = true,
            Tok::Dot if after_value => {
                now.post += 1;
                selecting = true;
            }
            Tok::Question if was_selecting => selecting = true,
            Tok::LBracket | Tok::LParen => {
                if matches!(t.tok, Tok::LBracket) && after_value {
                    now.post += 1;
                    if now.post > MAX_CHAIN {
                        return true;
                    }
                }
                outer.push(now);
                now = Chains::default();
            }
            Tok::RBracket | Tok::RParen => {
                now = outer.pop().unwrap_or_default();
                value = true;
            }
            Tok::Plus | Tok::Minus if after_value => {
                now = Chains {
                    add: now.add + 1,
                    rel: now.rel,
                    ..Chains::default()
                };
            }
            Tok::OrOr | Tok::AndAnd | Tok::Question | Tok::Colon | Tok::Comma => {
                now = Chains::default();
            }
            Tok::Other => match bytes[t.span.start] {
                b'{' => {
                    outer.push(now);
                    now = Chains::default();
                }
                b'}' => {
                    now = outer.pop().unwrap_or_default();
                    value = true;
                }
                b'*' | b'/' | b'%' if after_value => {
                    now = Chains {
                        mul: now.mul + 1,
                        add: now.add,
                        rel: now.rel,
                        post: 0,
                    };
                }
                _ => {}
            },
            _ => {}
        }
        if now.longest() > MAX_CHAIN {
            return true;
        }
    }
    false
}

/// The index of the `{` that follows the tokens from `at` when they are a
/// message's type name, `Ident(.Ident)*`, as in `a.b.c{}`.
fn message_brace(tokens: &[Token<'_>], at: usize, bytes: &[u8]) -> Option<usize> {
    let mut end = at + 1;
    while matches!(
        tokens.get(end..end + 2),
        Some([
            Token { tok: Tok::Dot, .. },
            Token {
                tok: Tok::Ident(_),
                ..
            }
        ])
    ) {
        end += 2;
    }
    let brace = tokens.get(end)?;
    (brace.tok == Tok::Other && bytes[brace.span.start] == b'{').then_some(end)
}

/// Why `lexed` can't go to cel's parser, which builds its whole parse tree
/// before it counts a limit: it nests past [`MAX_BRACKETS`], or chains more
/// than [`MAX_CHAIN`] operators.
fn past_limits(lexed: &Lexed<'_>, nested: Nesting) -> Option<Unread> {
    if nested.brackets > MAX_BRACKETS {
        Some(Unread::TooDeep)
    } else if chained_past_limit(lexed) {
        Some(Unread::TooChained)
    } else {
        None
    }
}

/// `text` parsed as the fallback runs it: cel's standard macros, and
/// backtick-quoted field names, as the lowering reads them.
#[cfg(test)]
pub fn parse(text: &str) -> Result<IdedExpr, cel::ParseErrors> {
    if super::parse::too_long(text) {
        return Err(cel::ParseErrors {
            errors: vec![cel::ParseError {
                source: None,
                pos: (0, 0),
                msg: super::parse::TOO_LONG.to_owned(),
                expr_id: 0,
                source_info: None,
            }],
        });
    }
    let lexed = lex::lex(text);
    on_stack(nesting(&lexed).levels, || {
        routed(&lexed, text, false).map(|(expr, _)| expr)
    })
}

/// Text whose nesting and operators add up past this goes to ANTLR, where the
/// two parsers' limits on deep text differ.
const PRATT_LEVELS: usize = 32;

/// `lexed`'s nesting, and each operator (`in` included), selection and index
/// it holds.
fn pratt_depth(lexed: &Lexed<'_>) -> usize {
    let operators = lexed
        .tokens
        .iter()
        .filter(|t| match t.tok {
            Tok::Ident(name) => name == "in",
            Tok::Quoted(_)
            | Tok::Str(_)
            | Tok::Bytes
            | Tok::Int(_)
            | Tok::Uint(_)
            | Tok::Double(_)
            | Tok::Comma
            | Tok::LParen
            | Tok::RParen
            | Tok::RBracket
            | Tok::Colon => false,
            _ => true,
        })
        .count();
    nesting(lexed).levels + operators
}

/// Whether `tokens` call a macro the fallback's environment adds to cel's
/// standard six: `optMap`, `optFlatMap`, `existsOne`, a `transform` macro, or
/// `all`, `exists` or `exists_one` with three arguments.
#[cfg(not(feature = "expr-cel-pratt"))]
fn extension_macro(tokens: &[Token<'_>]) -> bool {
    tokens.windows(3).enumerate().any(|(i, w)| {
        let (Tok::Dot, Tok::Ident(name), Tok::LParen) = (&w[0].tok, &w[1].tok, &w[2].tok) else {
            return false;
        };
        match *name {
            "optMap" | "optFlatMap" | "existsOne" | "transformList" | "transformMap"
            | "transformMapEntry" => true,
            "all" | "exists" | "exists_one" => {
                let mut depth = 0_usize;
                let mut commas = 0;
                for t in &tokens[i + 3..] {
                    match t.tok {
                        Tok::LParen | Tok::LBracket => depth += 1,
                        Tok::RParen | Tok::RBracket if depth == 0 => break,
                        Tok::RParen | Tok::RBracket => depth -= 1,
                        Tok::Comma if depth == 0 => commas += 1,
                        _ => {}
                    }
                }
                commas >= 2
            }
            _ => false,
        }
    })
}

/// Whether `source` holds text the Pratt parser reads and ANTLR refuses: a
/// `0X` hex prefix, a raw bytes literal written `rb`, or a NUL byte.
fn pratt_only(source: &str) -> bool {
    let b = source.as_bytes();
    b.contains(&0)
        || b.windows(2).any(|w| w == b"0X")
        || b.windows(3).any(|w| {
            w[0].eq_ignore_ascii_case(&b'r')
                && w[1].eq_ignore_ascii_case(&b'b')
                && matches!(w[2], b'\'' | b'"')
        })
}

/// One of cel's two parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Route {
    Pratt,
    Antlr,
}

/// cel's tree of `source` and its source info. The Pratt parser reads what it
/// reads as ANTLR does, and ANTLR the rest, so every error comes from ANTLR
/// and a refusal keeps its spans. `needs_info` is set where the caller reads
/// node offsets.
fn routed(
    lexed: &Lexed<'_>,
    source: &str,
    needs_info: bool,
) -> Result<(IdedExpr, SourceInfo), cel::ParseErrors> {
    routed_via(lexed, source, needs_info).1
}

/// [`routed`], and the parser that gave its result.
fn routed_via(
    lexed: &Lexed<'_>,
    source: &str,
    needs_info: bool,
) -> (Route, Result<(IdedExpr, SourceInfo), cel::ParseErrors>) {
    if lexed.error.is_none()
        && pratt_depth(lexed) <= PRATT_LEVELS
        && !pratt_only(source)
        && let Some(parsed) = pratt(lexed, source, needs_info)
    {
        return (Route::Pratt, Ok(parsed));
    }
    (Route::Antlr, parser().parse_with_source_info(source))
}

/// The Pratt parser with the environment's macros and its source info.
#[cfg(feature = "expr-cel-pratt")]
fn pratt(_: &Lexed<'_>, source: &str, _: bool) -> Option<(IdedExpr, SourceInfo)> {
    env()
        .pratt_parser()
        .enable_optional_syntax(false)
        .enable_ident_escape_syntax(true)
        .parse_with_source_info(source)
        .ok()
}

/// cel's Pratt parser, which expands only the standard macros and keeps no
/// source info: text that calls another macro, quotes a field name in
/// backticks, or needs offsets goes to ANTLR.
#[cfg(not(feature = "expr-cel-pratt"))]
fn pratt(lexed: &Lexed<'_>, source: &str, needs_info: bool) -> Option<(IdedExpr, SourceInfo)> {
    let tokens = &lexed.tokens;
    if needs_info
        || tokens.iter().any(|t| matches!(t.tok, Tok::Quoted(_)))
        || extension_macro(tokens)
    {
        return None;
    }
    cel::parser::PrattParser::new()
        .enable_ident_escape_syntax(true)
        .parse(source)
        .ok()
        .map(|expr| (expr, SourceInfo::default()))
}

/// The parser the fallback reads text with, expanding the environment's
/// macros. cel's optional syntax, `a.?b`, stays off, as cel's own parser has it.
fn parser() -> cel::parser::Parser {
    env()
        .parser()
        .enable_optional_syntax(false)
        .enable_ident_escape_syntax(true)
}

/// The environment every fallback program runs in, built once: cel's
/// standard library, timestamps and durations, and the two-variable
/// comprehensions, such as `m.all(k, v, v > 0)`.
fn env() -> &'static Arc<cel::Env> {
    &built().0
}

/// [`env`], and why grippo's timestamps and durations aren't in it, when
/// they aren't. Then the fallback compiles nothing, since cel's own would
/// answer some text differently.
fn built() -> &'static (Arc<cel::Env>, Option<String>) {
    static ENV: OnceLock<(Arc<cel::Env>, Option<String>)> = OnceLock::new();
    ENV.get_or_init(|| build(cel::Env::stdlib()))
}

/// The fallback's environment from `env`, cel's standard one, and why
/// grippo's timestamps and durations aren't in it, when they aren't.
pub(super) fn build(mut env: cel::Env) -> (Arc<cel::Env>, Option<String>) {
    let fault = if env.function("timestamp").is_some() {
        Some(CHRONO_ON.to_owned())
    } else {
        super::time::register(&mut env)
            .err()
            .map(|e| format!("grippo's timestamp() and duration() didn't register: {e}"))
    };
    // A library added once to a new environment declares nothing twice.
    let _ = env.add_extension(cel::extensions::two_var_comprehensions);
    (Arc::new(env), fault)
}

/// Why the fallback refuses all text when cel's chrono feature is on.
pub(super) const CHRONO_ON: &str = "cel's chrono feature is on in this build, so cel's timestamp() \
    and duration() would replace grippo's and answer differently: turn off cel's default \
    features in the crate that depends on cel";

/// CEL text cel-rust compiled, and the lowering's reads that bind it.
#[derive(Debug)]
pub(super) struct CelProgram {
    /// cel's tree, each field path and `has()` it reads written as a variable.
    expr: IdedExpr,
    /// The lowering's reads of those paths and `has()` tests.
    pub(super) reads: Program,
    /// Each variable, and the read that gives its value.
    vars: Vec<(String, Read)>,
    /// The frame `reads` fills for one record.
    frame: usize,
    text: Box<str>,
}

/// The lowering's read behind one variable.
#[derive(Debug)]
enum Read {
    /// A field path's slot: the variable is the value there.
    Field(usize),
    /// A `has()` test: the variable is its answer.
    Has(Node),
}

impl CelProgram {
    /// Compiles `text` on cel-rust.
    ///
    /// # Errors
    ///
    /// A [`RefusalError`] for text cel doesn't compile, or for a `matches()` call
    /// without `Options::allow_regex`.
    pub(super) fn compile(lexed: &Lexed<'_>, options: &Options) -> Result<Self, RefusalError> {
        let text = lexed.text;
        if let Some(why) = &built().1 {
            return Err(RefusalError::new(
                0..text.len(),
                Cow::Borrowed(why.as_str()),
                ErrorClass::Refused,
            ));
        }
        // cel's parser recurses a level a bracket and builds its whole tree
        // before it counts its limit.
        let nested = nesting(lexed);
        if let Some(why) = past_limits(lexed, nested) {
            return Err(why.refusal(text));
        }
        on_stack(nested.levels, || Self::parsed(lexed, options))
    }

    /// [`CelProgram::compile`] of text no deeper than cel parses.
    fn parsed(lexed: &Lexed<'_>, options: &Options) -> Result<Self, RefusalError> {
        let text = lexed.text;
        let Some((source, written)) = rewrite(lexed, options.root_presence) else {
            return Err(too_many_names(text));
        };
        let relexed = (!written.is_empty()).then(|| lex::lex(&source));
        let read = relexed.as_ref().unwrap_or(lexed);
        let (mut expr, info) =
            routed(read, &source, false).map_err(|e| parse_refusal(text, &source, &e))?;
        let tokens = &read.tokens;
        let mut walk = Walk {
            wants: Vec::new(),
            bound: Vec::new(),
            tokens,
            info: &info,
            written: &written,
            tested: vec![false; written.len()],
            regex: false,
            refused: None,
        };
        walk.expr(&mut expr);
        let untested = walk.tested.iter().position(|t| !t);
        if let Some(span) = walk
            .refused
            .or_else(|| untested.map(|at| written[at].span.clone()))
        {
            return Err(RefusalError::new(
                span,
                Cow::Borrowed("text cel doesn't compile"),
                ErrorClass::Malformed,
            ));
        }
        if walk.regex && !options.allow_regex {
            let span = names(text)
                .ok()
                .and_then(|n| n.calls.into_iter().find(|c| c.name == "matches"))
                .map_or(0..text.len(), |c| c.span);
            return Err(RefusalError::new(
                span,
                Cow::Borrowed("matches(), which runs only with Options::allow_regex"),
                ErrorClass::Refused,
            ));
        }
        // Each path adds at most one slot per segment, and one probe.
        let max = walk
            .wants
            .iter()
            .map(|(_, w)| w.len())
            .sum::<usize>()
            .max(1);
        let mut lower = Lower::new(options, text.len(), max);
        let vars = walk
            .wants
            .into_iter()
            .map(|(name, want)| -> Result<(String, Read), RefusalError> {
                let read = match want {
                    Want::Field(path) => Read::Field(lower.read(&path)?),
                    Want::Has(path) => Read::Has(lower.node(Ast::Has(path, 0..text.len()))?),
                };
                Ok((name, read))
            })
            .collect::<Result<_, RefusalError>>()?;
        Ok(Self {
            expr,
            reads: Program::from_lower(lower),
            vars,
            frame: 2 * max,
            text: text.into(),
        })
    }

    /// The text's result on `record` as a filter: a value that isn't a bool
    /// is a type mismatch.
    pub(super) fn outcome<'a, R: Record<'a>>(&self, record: R) -> Outcome {
        match self.run(record) {
            Ok(cel::Value::Bool(true)) => Outcome::True,
            Ok(cel::Value::Bool(false)) => Outcome::False,
            Ok(_) => Outcome::Error(EvalError::TypeMismatch),
            Err(kind) => Outcome::Error(kind),
        }
    }

    /// The text's value on `record`. A list or map is compact JSON with its
    /// keys sorted.
    pub(super) fn value<'a, R: Record<'a>>(&self, record: R) -> Result<Value<'a>, EvalError> {
        Ok(match self.run(record)? {
            cel::Value::String(s) => Value::Str(Cow::Owned(Arc::unwrap_or_clone(s))),
            cel::Value::Int(n) => Value::Int(n),
            cel::Value::UInt(n) => Value::UInt(n),
            cel::Value::Float(n) => Value::Float(n),
            cel::Value::Bool(b) => Value::Bool(b),
            cel::Value::Null => Value::Null,
            v @ cel::Value::List(_) => {
                let mut out = String::new();
                write_json(&v, &mut out)?;
                Value::List(Cow::Owned(out))
            }
            v @ cel::Value::Map(_) => {
                let mut out = String::new();
                write_json(&v, &mut out)?;
                Value::Map(Cow::Owned(out))
            }
            // A layer's whole record has no value, as the lowering reads one.
            cel::Value::Opaque(_) => return Err(EvalError::Malformed),
            // Bytes, a timestamp, a duration: a value grippo's Value doesn't hold.
            _ => return Err(EvalError::TypeMismatch),
        })
    }

    /// Binds each variable whose read succeeds. One that fails is left
    /// unbound, so it's an error only where cel uses it, and that error is
    /// the read's.
    fn run<'a, R: Record<'a>>(&self, record: R) -> Result<cel::Value, EvalError> {
        let (mut stacked, mut heaped);
        let frame: &mut Frame<R::At> = if self.frame <= FRAME {
            stacked = [None; FRAME];
            &mut stacked[..self.frame]
        } else {
            heaped = vec![None; self.frame];
            &mut heaped
        };
        self.reads.prefill(record, &mut *frame);
        // A root scope, since cel looks an absolute name such as `.a` up there only.
        let mut ctx = cel::Context::with_env(Arc::clone(env()));
        let mut missed: Vec<(&str, EvalError)> = Vec::new();
        let mut src = record;
        for (name, read) in &self.vars {
            let got = match read {
                Read::Field(slot) => self
                    .reads
                    .resolve(*slot, &mut src, &mut *frame)
                    .and_then(|at| whole(record, at)),
                Read::Has(node) => match self.reads.node(node, &mut src, &mut *frame) {
                    Outcome::True => Ok(cel::Value::Bool(true)),
                    Outcome::False => Ok(cel::Value::Bool(false)),
                    Outcome::Error(kind) => Err(kind),
                },
            };
            match got {
                Ok(value) => ctx.add_variable_from_value(name.as_str(), value),
                Err(kind) => missed.push((name.as_str(), kind)),
            }
        }
        ctx.resolve(&self.expr).map_err(|e| error_kind(&e, &missed))
    }
}

/// The [`EvalError`] the lowering gives for the same failure, `missed`
/// holding why each unbound variable is unbound.
fn error_kind(error: &ExecutionError, missed: &[(&str, EvalError)]) -> EvalError {
    match error {
        ExecutionError::UndeclaredReference(name) => {
            let name = name.strip_prefix('.').unwrap_or(name);
            missed
                .iter()
                .find(|(n, _)| *n == name)
                .map_or(EvalError::Undeclared, |&(_, kind)| kind)
        }
        ExecutionError::NoSuchKey(_) => EvalError::MissingField,
        // A field selected, or a string key indexed, below a value that isn't a map.
        ExecutionError::NoSuchOverload(o)
            if o.function() == "_._"
                || (o.function() == "_[_]"
                    && o.argument_types().get(1).is_some_and(|t| t == "string")) =>
        {
            EvalError::MissingField
        }
        ExecutionError::Overflow(..) => EvalError::Overflow,
        ExecutionError::FunctionError { message, .. } if message.ends_with("overflow") => {
            EvalError::Overflow
        }
        ExecutionError::FunctionError { function, message }
            if matches!(function.as_str(), "int" | "uint" | "double")
                && message.contains("parse error") =>
        {
            EvalError::Conversion
        }
        ExecutionError::NoSuchOverload(_)
        | ExecutionError::UnsupportedTargetType { .. }
        | ExecutionError::NotSupportedAsMethod { .. }
        | ExecutionError::UnexpectedType { .. }
        | ExecutionError::ValuesNotComparable(..)
        | ExecutionError::UnsupportedBinaryOperator(..)
        | ExecutionError::UnsupportedIndex(..)
        | ExecutionError::UnsupportedKeyType(_)
        | ExecutionError::InvalidArgumentCount { .. }
        | ExecutionError::MissingArgumentOrTarget => EvalError::TypeMismatch,
        ExecutionError::DivisionByZero(_)
        | ExecutionError::RemainderByZero(_)
        | ExecutionError::IndexOutOfBounds(_) => EvalError::OutOfRange,
        ExecutionError::FunctionError { .. } => EvalError::Function,
        ExecutionError::DuplicateKey(_) => EvalError::DuplicateKey,
        _ => EvalError::Other,
    }
}

impl fmt::Display for CelProgram {
    /// The text cel runs, as `cel(...)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cel({})", self.text)
    }
}

/// The refusal of `text` cel's parser rejects as `source`, the text
/// [`rewrite`] wrote with every byte length kept: each of cel's messages a
/// line of `why`, and the span the character its first error is at.
fn parse_refusal(text: &str, source: &str, errors: &cel::ParseErrors) -> RefusalError {
    let at = errors.errors.first().map_or(0, |e| error_offset(source, e));
    let why: Vec<&str> = errors.errors.iter().map(|e| e.msg.as_str()).collect();
    RefusalError::new(
        char_at(text, at),
        Cow::Owned(why.join("\n")),
        parse_class(errors),
    )
}

/// Where cel's `error` is, as a byte offset into `source`.
fn error_offset(source: &str, error: &cel::ParseError) -> usize {
    // A macro error counts its column in bytes, and grammar and token errors
    // count characters. cel 0.16 gives a token error a non-zero `expr_id` and
    // a grammar error the "Syntax error: " prefix, so a macro error has neither.
    let bytes = error.expr_id == 0 && !error.msg.starts_with("Syntax error: ");
    offset(source, error.pos, bytes)
}

/// The character of `text` at byte `at`, or the empty range at its end. The
/// rewritten text keeps each byte where it was, so its byte offset is the
/// text's, and one inside a character starts at that character.
fn char_at(text: &str, at: usize) -> Range<usize> {
    let at = at.min(text.len());
    let at = (0..=at)
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0);
    let end = text[at..].chars().next().map_or(at, |c| at + c.len_utf8());
    at..end
}

/// Why cel's parser gave no tree for a text.
pub(super) enum Unread {
    /// It nests past [`MAX_BRACKETS`], so the parser wasn't run.
    TooDeep,
    /// It chains past [`MAX_CHAIN`] operators, so the parser wasn't run.
    TooChained,
    /// It holds more names to write as variables than [`rewrite`] has.
    TooMany,
    /// The parser's errors, and the text it read: the text with [`rewrite`]'s
    /// variables written in.
    Errors {
        source: String,
        errors: cel::ParseErrors,
    },
}

/// One error of cel's parser, placed in the text.
pub(super) struct Fault {
    /// The bytes of the character the parser stopped at, or `None` where cel
    /// gave no position.
    pub(super) span: Option<Range<usize>>,
    pub(super) msg: String,
}

impl Unread {
    /// Each error of `text`, in cel's order.
    pub(super) fn faults(self, text: &str) -> Vec<Fault> {
        match self {
            Self::TooDeep | Self::TooChained | Self::TooMany => {
                let limit = self.refusal(text);
                vec![Fault {
                    span: Some(limit.at),
                    msg: limit.reason.into_owned(),
                }]
            }
            Self::Errors { source, errors } => errors
                .errors
                .iter()
                .map(|e| Fault {
                    span: (e.pos.0 > 0 && e.pos.1 > 0)
                        .then(|| char_at(text, error_offset(&source, e))),
                    // The parser's top-level failure carries its cause in `source`.
                    msg: match (&e.source, e.msg.as_str()) {
                        (Some(cause), "UNKNOWN") => cause.to_string(),
                        _ => e.msg.clone(),
                    },
                })
                .collect(),
        }
    }

    /// The refusal of `text` for this, its first error placed in the text.
    /// Text nested past [`MAX_BRACKETS`] or chained past [`MAX_CHAIN`] is
    /// [`ErrorClass::Limit`].
    pub(super) fn refusal(self, text: &str) -> RefusalError {
        match self {
            Self::TooDeep => too_deep(text),
            Self::TooChained => too_chained(text),
            Self::TooMany => too_many_names(text),
            Self::Errors { source, errors } => parse_refusal(text, &source, &errors),
        }
    }
}

/// `f` of cel's tree of `text`, read as the fallback reads it, or why there's
/// none. `f` runs on the stack the parse needs, which also drops the tree.
pub(super) fn with_tree<R>(
    text: &str,
    root_presence: bool,
    f: impl FnOnce(&IdedExpr) -> R,
) -> Result<R, Unread> {
    read_via(
        text,
        root_presence,
        |lexed, source| routed(lexed, source, false),
        f,
    )
}

/// [`with_tree`], reading with `parse` in place of [`routed`].
fn read_via<R>(
    text: &str,
    root_presence: bool,
    parse: impl FnOnce(&Lexed<'_>, &str) -> Result<(IdedExpr, SourceInfo), cel::ParseErrors>,
    f: impl FnOnce(&IdedExpr) -> R,
) -> Result<R, Unread> {
    let lexed = lex::lex(text);
    let nested = nesting(&lexed);
    if let Some(why) = past_limits(&lexed, nested) {
        return Err(why);
    }
    let Some((source, written)) = rewrite(&lexed, root_presence) else {
        return Err(Unread::TooMany);
    };
    let relexed = (!written.is_empty()).then(|| lex::lex(&source));
    let read = relexed.as_ref().unwrap_or(&lexed);
    on_stack(nested.levels, || match parse(read, &source) {
        Ok((tree, _)) => Ok(f(&tree)),
        Err(errors) => Err(Unread::Errors {
            source: source.to_string(),
            errors,
        }),
    })
}

/// What cel's tree of a text is read with: the tree, where each node starts, and the
/// tokens and names [`rewrite`] wrote that place it in the text.
pub(super) struct Source<'a> {
    pub(super) expr: &'a IdedExpr,
    pub(super) info: &'a SourceInfo,
    /// The tokens of the text as it was given, so a quoted name is one token.
    pub(super) tokens: &'a [Token<'a>],
    pub(super) written: &'a [Written],
}

/// `f` of cel's tree of `text` with its [`Source`], or why there's none. The tree
/// is ANTLR's, whichever parser [`with_tree`] would route the text to, as only
/// ANTLR gives every node's offset. `f` runs on the stack the parse needs.
pub(super) fn with_source<R>(
    text: &str,
    root_presence: bool,
    f: impl FnOnce(&Source<'_>) -> R,
) -> Result<R, Unread> {
    let lexed = lex::lex(text);
    let nested = nesting(&lexed);
    if let Some(why) = past_limits(&lexed, nested) {
        return Err(why);
    }
    let Some((source, written)) = rewrite(&lexed, root_presence) else {
        return Err(Unread::TooMany);
    };
    on_stack(nested.levels, || {
        match parser().parse_with_source_info(&source) {
            Ok((expr, info)) => Ok(f(&Source {
                expr: &expr,
                info: &info,
                tokens: &lexed.tokens,
                written: &written,
            })),
            Err(errors) => Err(Unread::Errors {
                source: source.to_string(),
                errors,
            }),
        }
    })
}

/// [`with_tree`], and the parser that read the text.
#[cfg(test)]
pub(super) fn tree_route<R>(
    text: &str,
    root_presence: bool,
    f: impl FnOnce(&IdedExpr) -> R,
) -> (Option<Route>, Result<R, Unread>) {
    let used = std::cell::Cell::new(None);
    let got = read_via(
        text,
        root_presence,
        |lexed, source| {
            let (route, parsed) = routed_via(lexed, source, false);
            used.set(Some(route));
            parsed
        },
        f,
    );
    (used.get(), got)
}

/// [`with_tree`] on `route`'s parser alone. `None` where the Pratt parser
/// gives no tree, as it doesn't for text it refuses.
#[cfg(test)]
pub(super) fn with_tree_on<R>(
    route: Route,
    text: &str,
    root_presence: bool,
    f: impl FnOnce(&IdedExpr) -> R,
) -> Option<Result<R, Unread>> {
    let declined = std::cell::Cell::new(false);
    let got = read_via(
        text,
        root_presence,
        |lexed, source| match route {
            Route::Antlr => parser().parse_with_source_info(source),
            Route::Pratt => pratt(lexed, source, false).ok_or_else(|| {
                declined.set(true);
                cel::ParseErrors { errors: Vec::new() }
            }),
        },
        f,
    );
    (!declined.get()).then_some(got)
}

/// cel's refusal of `text` when its parser rejects it, `None` when it parses.
pub(super) fn cel_refusal(text: &str, root_presence: bool) -> Option<RefusalError> {
    with_tree(text, root_presence, |_| ())
        .err()
        .map(|unread| unread.refusal(text))
}

/// The refusal of `text` nested deeper than [`MAX_BRACKETS`], with or
/// without the fallback.
const fn too_deep(text: &str) -> RefusalError {
    RefusalError::new(
        0..text.len(),
        Cow::Borrowed("nesting deeper than cel compiles"),
        ErrorClass::Limit,
    )
}

/// The refusal of `text` that chains more than [`MAX_CHAIN`] operators.
const fn too_chained(text: &str) -> RefusalError {
    RefusalError::new(0..text.len(), Cow::Borrowed(TOO_CHAINED), ErrorClass::Limit)
}

/// The refusal of `text` with more `has()` tests of a root and backtick-quoted
/// root names than [`rewrite`]'s 1,296 variables.
const fn too_many_names(text: &str) -> RefusalError {
    RefusalError::new(
        0..text.len(),
        Cow::Borrowed("more than 1,296 has() tests of a root and backtick-quoted root names"),
        ErrorClass::Limit,
    )
}

/// The byte offset of cel's 1-based line and column, counted in bytes or
/// in characters.
fn offset(text: &str, (line, column): (isize, isize), bytes: bool) -> usize {
    let (Ok(line), Ok(column)) = (usize::try_from(line), usize::try_from(column)) else {
        return 0;
    };
    let start: usize = text
        .split_inclusive('\n')
        .take(line.saturating_sub(1))
        .map(str::len)
        .sum();
    let rest = &text[start.min(text.len())..];
    let column = column.saturating_sub(1);
    start
        + if bytes {
            column.min(rest.len())
        } else {
            rest.char_indices()
                .nth(column)
                .map_or(rest.len(), |(i, _)| i)
        }
}

/// Text cel doesn't compile, written into the text it compiles as a variable.
pub(super) struct Written {
    pub(super) var: String,
    /// The field it names.
    pub(super) name: String,
    pub(super) span: Range<usize>,
    pub(super) kind: Kind,
}

/// What a [`Written`] variable stands for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// `has(name)` on a bare name, under `Options::root_presence`. `quoted`
    /// when the name is in backticks.
    Has { quoted: bool },
    /// A backtick-quoted name where a field's first name goes.
    Field,
}

/// `text` with each `has(name)` on a bare name, under `root_presence`, and
/// each backtick-quoted root name written as a variable of the same length.
/// Line breaks are kept, so cel's error positions still point into `text`.
/// `None` when it holds more of them than the 1,296 variables of three bytes.
fn rewrite<'a>(lexed: &Lexed<'a>, root_presence: bool) -> Option<(Cow<'a, str>, Vec<Written>)> {
    let (text, tokens) = (lexed.text, &lexed.tokens);
    let mut any_quoted = false;
    let taken: Vec<&str> = tokens
        .iter()
        .filter_map(|t| match t.tok {
            Tok::Ident(w) => Some(w),
            Tok::Quoted(w) => {
                any_quoted = true;
                Some(w)
            }
            _ => None,
        })
        .collect();
    // Three bytes, the length of `has`, that no name in the text spells.
    let mut vars = (0..36 * 36)
        .filter_map(|n| {
            Some(format!(
                "_{}{}",
                char::from_digit(n / 36, 36)?,
                char::from_digit(n % 36, 36)?
            ))
        })
        .filter(|v| !taken.contains(&v.as_str()));
    let tok = |i: usize| tokens.get(i).map(|t| &t.tok);
    let bracket = |i: usize| {
        tokens
            .get(i)
            .filter(|t| t.tok == Tok::Other)
            .map(|t| lexed.text.as_bytes()[t.span.start])
    };
    // Each open `{`, true for a message literal's: `in` is an operator, so a
    // map follows it, and a name before any other `{` is a message's type.
    // Kept only where a quoted name could be a label.
    let mut braces: Vec<bool> = Vec::new();
    let (mut out, mut done, mut written) = (String::new(), 0, Vec::new());
    let mut i = 0;
    while i < tokens.len() {
        if any_quoted {
            match bracket(i) {
                Some(b'{') => braces.push(matches!(
                    i.checked_sub(1).and_then(tok),
                    Some(Tok::Ident(w)) if *w != "in"
                )),
                Some(b'}') => {
                    braces.pop();
                }
                _ => {}
            }
        }
        // A name after a `.` is a field selected, or a method's, never a root.
        let after_dot = i.checked_sub(1).is_some_and(|j| tok(j) == Some(&Tok::Dot));
        let found = match (tok(i), tok(i + 1), tok(i + 2), tok(i + 3)) {
            (
                Some(Tok::Ident("has")),
                Some(Tok::LParen),
                Some(arg @ (Tok::Ident(name) | Tok::Quoted(name))),
                Some(Tok::RParen),
            ) if root_presence
                && !after_dot
                && (matches!(arg, Tok::Quoted(_)) || !RESERVED.contains(name)) =>
            {
                let quoted = matches!(arg, Tok::Quoted(_));
                Some((name, 4, Kind::Has { quoted }))
            }
            // A quoted label of a message literal, `` m{`a-b`: 1} ``, is cel's
            // field name and no variable.
            (Some(Tok::Quoted(_)), Some(Tok::Colon), ..)
                if braces.last() == Some(&true)
                    && i.checked_sub(1).is_some_and(|j| {
                        tok(j) == Some(&Tok::Comma) || bracket(j) == Some(b'{')
                    }) =>
            {
                None
            }
            // A quoted name before `(` is a function's, which cel refuses.
            (Some(Tok::Quoted(name)), next, ..) if !after_dot && next != Some(&Tok::LParen) => {
                Some((name, 1, Kind::Field))
            }
            _ => None,
        };
        let Some((name, len, kind)) = found else {
            i += 1;
            continue;
        };
        let var = vars.next()?;
        let span = tokens[i].span.start..tokens[i + len - 1].span.end;
        out.push_str(&text[done..span.start]);
        out.push_str(&var);
        for c in text[span.start + var.len()..span.end].chars() {
            if c == '\n' {
                out.push('\n');
            } else {
                out.extend(repeat_n(' ', c.len_utf8()));
            }
        }
        done = span.end;
        written.push(Written {
            var,
            name: (*name).to_owned(),
            span,
            kind,
        });
        i += len;
    }
    if written.is_empty() {
        return Some((Cow::Borrowed(text), written));
    }
    out.push_str(&text[done..]);
    Some((Cow::Owned(out), written))
}

/// What a variable holds: a field path's value, or a `has()` of one.
#[derive(PartialEq, Eq)]
enum Want {
    Field(Path),
    Has(Path),
}

impl Want {
    const fn len(&self) -> usize {
        match self {
            Self::Field(path) | Self::Has(path) => path.0.len(),
        }
    }
}

/// Writes each field path cel's tree reads, and each `has()` of one, as a
/// variable, scoped as cel's own reference walk scopes names.
struct Walk<'b> {
    /// Each variable and what it holds, in the order first read.
    wants: Vec<(String, Want)>,
    /// The names the enclosing comprehensions bind.
    bound: Vec<String>,
    /// The tokens of the text cel parsed, and where each expression starts.
    tokens: &'b [Token<'b>],
    info: &'b SourceInfo,
    written: &'b [Written],
    /// Which of `written` cel reads as an expression. One it reads as a name
    /// a macro binds, a function or a field is text cel refuses.
    tested: Vec<bool>,
    regex: bool,
    /// A bare `has()` cel refuses: of a name a comprehension binds, or
    /// written where a macro binds a name.
    refused: Option<Range<usize>>,
}

/// What a field path's root names.
enum Root {
    /// A record field, by its name.
    Field(String),
    /// A `has()` [`rewrite`] wrote, which the walk reads as one variable.
    Has,
    /// A comprehension's variable, or one of cel's own.
    Bound,
}

/// What [`Walk::read`] made of one node.
enum Seen {
    /// No read: walk the node's children.
    Not,
    /// A comprehension's variable, which cel resolves itself.
    Kept,
    /// A read to write as this variable.
    Var(String),
}

impl Walk<'_> {
    fn expr(&mut self, e: &mut IdedExpr) {
        match self.read(e) {
            Seen::Not => {}
            Seen::Kept => return,
            Seen::Var(name) => {
                e.expr = Expr::Ident(name);
                return;
            }
        }
        match &mut e.expr {
            Expr::Ident(name) => {
                let written = self.written;
                let Some(at) = written.iter().position(|w| w.var == *name) else {
                    return;
                };
                let w = &written[at];
                let Kind::Has { quoted } = w.kind else {
                    return;
                };
                self.tested[at] = true;
                // A quoted name is a field even where a comprehension binds it.
                if !quoted && self.bound.contains(&w.name) {
                    self.refused.get_or_insert_with(|| w.span.clone());
                    return;
                }
                *name = self.var(Want::Has(Path(vec![w.name.clone()], 1)));
            }
            Expr::Call(call) => {
                let qualified = call
                    .target
                    .as_deref()
                    .and_then(|t| namespaced(t, &call.func_name));
                // `.matches(a, "x")` calls `matches` too: a leading dot makes
                // the name absolute.
                let name = qualified.as_deref().unwrap_or(&call.func_name);
                self.regex |= name.strip_prefix('.').unwrap_or(name) == "matches";
                if qualified.is_none()
                    && let Some(target) = &mut call.target
                {
                    self.expr(target);
                }
                let typed = typed_against(&call.func_name, &call.args);
                for arg in &mut call.args {
                    if typed && self.type_name(arg) {
                        continue;
                    }
                    match &mut arg.expr {
                        Expr::List(list) if typed && call.func_name == operators::IN => {
                            for item in &mut list.elements {
                                if !self.type_name(item) {
                                    self.expr(item);
                                }
                            }
                        }
                        _ => self.expr(arg),
                    }
                }
            }
            Expr::Comprehension(c) => {
                let binders = once(&c.iter_var)
                    .chain(&c.iter_var2)
                    .chain(once(&c.accu_var));
                for binder in binders {
                    if let Some(w) = self.written.iter().find(|w| w.var == *binder) {
                        self.refused.get_or_insert_with(|| w.span.clone());
                    }
                }
                self.expr(&mut c.iter_range);
                self.expr(&mut c.accu_init);
                let outer = self.bound.len();
                self.bound.push(c.accu_var.clone());
                self.expr(&mut c.result);
                self.bound.push(c.iter_var.clone());
                if let Some(second) = &c.iter_var2 {
                    self.bound.push(second.clone());
                }
                self.expr(&mut c.loop_cond);
                self.expr(&mut c.loop_step);
                self.bound.truncate(outer);
            }
            Expr::List(list) => {
                for item in &mut list.elements {
                    self.expr(item);
                }
            }
            Expr::Map(map) => self.entries(&mut map.entries),
            Expr::Struct(s) => self.entries(&mut s.entries),
            Expr::Select(select) => self.expr(&mut select.operand),
            Expr::Literal(_) | Expr::Unspecified => {}
        }
    }

    fn entries(&mut self, entries: &mut [IdedEntryExpr]) {
        for entry in entries {
            match &mut entry.expr {
                EntryExpr::StructField(field) => self.expr(&mut field.value),
                EntryExpr::MapEntry(pair) => {
                    self.expr(&mut pair.key);
                    self.expr(&mut pair.value);
                }
            }
        }
    }

    /// A field path read from the record at `e`, or a `has()` of one.
    fn read(&mut self, e: &IdedExpr) -> Seen {
        if let Expr::Select(s) = &e.expr
            && s.test
        {
            let Some((root, mut keys, named)) = chain(&s.operand) else {
                return Seen::Not;
            };
            let Root::Field(root) = self.root(root) else {
                return Seen::Not;
            };
            // `has(a.b)` reads `b` as a name when all before it are names.
            let named = named + usize::from(named == keys.len() + 1);
            keys.push(&s.field);
            return Seen::Var(self.var(Want::Has(path(&root, &keys, named))));
        }
        let Some((root, keys, named)) = chain(e) else {
            return Seen::Not;
        };
        match self.root(root) {
            // Every free name is a field, so a field cel would read as a type
            // when it's absent, such as `string`, is still the record's. A
            // type name a `type()` is compared with is the one exception.
            Root::Field(root) => Seen::Var(self.var(Want::Field(path(&root, &keys, named)))),
            Root::Has => Seen::Not,
            Root::Bound => Seen::Kept,
        }
    }

    /// What the name at a field path's root reads. A quoted name [`rewrite`]
    /// wrote is the field it names, as written, and counts as read.
    fn root(&mut self, name: &str) -> Root {
        if let Some(at) = self.written.iter().position(|w| w.var == name) {
            let w = &self.written[at];
            if w.kind != Kind::Field {
                return Root::Has;
            }
            self.tested[at] = true;
            return Root::Field(w.name.clone());
        }
        if name.starts_with('@') || self.bound.iter().any(|b| b == name) {
            return Root::Bound;
        }
        // An unquoted leading dot is cel's absolute form of the name.
        Root::Field(name.strip_prefix('.').unwrap_or(name).to_owned())
    }

    /// Whether `e` names a type the environment registers, `int` or
    /// `google.protobuf.Duration`, by names and dots alone, its root bound by
    /// no comprehension and no segment written in backticks.
    fn type_name(&self, e: &IdedExpr) -> bool {
        let Some((root, keys, named)) = chain(e) else {
            return false;
        };
        if named != keys.len() + 1
            || root.starts_with('@')
            || self.bound.iter().any(|b| b == root)
            || self.written.iter().any(|w| w.var == root)
            || self.quoted_below(e)
        {
            return false;
        }
        let name = once(root.strip_prefix('.').unwrap_or(root))
            .chain(keys)
            .collect::<Vec<&str>>()
            .join(".");
        env().types().find_type(&name).is_some()
    }

    /// Whether a field selected in the chain `e` is written in backticks, as
    /// `` b `` in `` a.`b` ``: the token after the selection's `.`, where cel
    /// keeps its offset, is a quoted name. A selection with no `.` token
    /// there counts as quoted, so it stays a field.
    fn quoted_below(&self, e: &IdedExpr) -> bool {
        if !self.tokens.iter().any(|t| matches!(t.tok, Tok::Quoted(_))) {
            return false;
        }
        let mut at = e;
        while let Expr::Select(s) = &at.expr {
            let field = self
                .info
                .offset_for(at.id)
                .and_then(|(dot, _)| usize::try_from(dot).ok())
                .and_then(|dot| {
                    self.tokens
                        .binary_search_by_key(&dot, |t| t.span.start)
                        .ok()
                })
                .filter(|&i| self.tokens[i].tok == Tok::Dot)
                .and_then(|i| self.tokens.get(i + 1));
            if field.is_none_or(|t| matches!(t.tok, Tok::Quoted(_))) {
                return true;
            }
            at = &s.operand;
        }
        false
    }

    /// The variable holding `want`, named as cel text can't spell a name.
    fn var(&mut self, want: Want) -> String {
        if let Some((n, _)) = self.wants.iter().find(|(_, w)| *w == want) {
            return n.clone();
        }
        let n = format!("@grippo{}", self.wants.len());
        self.wants.push((n.clone(), want));
        n
    }
}

/// Whether the operator `func` compares a `type()` call with its other
/// operand, as `type(x) == int` and `type(x) in [int, uint]` do, so a bare
/// type name there is cel's type and not a field.
fn typed_against(func: &str, args: &[IdedExpr]) -> bool {
    let is_type_call = |e: &IdedExpr| {
        matches!(&e.expr, Expr::Call(c) if c.target.is_none()
            && c.func_name.strip_prefix('.').unwrap_or(&c.func_name) == "type")
    };
    match func {
        operators::EQUALS | operators::NOT_EQUALS => args.iter().any(is_type_call),
        operators::IN => args.first().is_some_and(is_type_call),
        _ => false,
    }
}

/// The qualified name `target.name(..)` calls when the environment registers
/// a function under it, as `optional.of(1)` calls `optional.of`. cel decides
/// that by the name alone, before any variable of the target's name.
fn namespaced(target: &IdedExpr, name: &str) -> Option<String> {
    let (root, keys, named) = chain(target)?;
    if named != keys.len() + 1 {
        return None;
    }
    let mut qualified = root.strip_prefix('.').unwrap_or(root).to_owned();
    for key in keys.iter().chain(once(&name)) {
        qualified.push('.');
        qualified.push_str(key);
    }
    env()
        .function(&qualified)
        .is_some_and(|f| f.overloads().any(|o| !o.is_member_function()))
        .then_some(qualified)
}

/// The path of `keys` below the root field `root`.
fn path(root: &str, keys: &[&str], named: usize) -> Path {
    Path(
        once(root)
            .chain(keys.iter().copied())
            .map(str::to_owned)
            .collect(),
        named,
    )
}

/// An identifier with the fields selected and string keys indexed below it:
/// the identifier, the keys, and how many leading segments are names joined
/// by dots, which cel also reads as one qualified name.
fn chain(e: &IdedExpr) -> Option<(&str, Vec<&str>, usize)> {
    let mut steps: Vec<(&str, bool)> = Vec::new();
    let mut at = e;
    loop {
        match &at.expr {
            Expr::Ident(name) => {
                steps.reverse();
                let named = 1 + steps.iter().take_while(|&&(_, n)| n).count();
                return Some((name, steps.into_iter().map(|(k, _)| k).collect(), named));
            }
            Expr::Select(s) if !s.test => {
                steps.push((&s.field, true));
                at = &s.operand;
            }
            Expr::Call(c) if c.func_name == operators::INDEX && c.target.is_none() => {
                let [operand, key] = c.args.as_slice() else {
                    return None;
                };
                let Expr::Literal(LiteralValue::String(key)) = &key.expr else {
                    return None;
                };
                steps.push((key.inner(), false));
                at = operand;
            }
            _ => return None,
        }
    }
}

/// The value at `at`, typed as grippo types it: an int, then a uint, then a
/// double. A list or an object is read from its text as JSON.
fn whole<'a, R: Record<'a>>(record: R, at: R::At) -> Result<cel::Value, EvalError> {
    Ok(match record.scalar(at).map_err(read_error)? {
        Some(Value::Str(s)) => cel::Value::String(Arc::new(s.into_owned())),
        Some(Value::Int(n)) => cel::Value::Int(n),
        Some(Value::UInt(n)) => cel::Value::UInt(n),
        Some(Value::Float(n)) => cel::Value::Float(n),
        Some(Value::Bool(b)) => cel::Value::Bool(b),
        Some(Value::Null) => cel::Value::Null,
        None => {
            let text = record.text(at).map_err(read_error)?;
            let mut json = serde_json::Deserializer::from_str(&text);
            match Seed
                .deserialize(&mut json)
                .and_then(|v| json.end().map(|()| v))
            {
                Ok(value @ (cel::Value::Map(_) | cel::Value::List(_))) => value,
                _ if matches!(record.value(at), Err(Miss::Refused)) => layer_root(record, at)?,
                Ok(value) => value,
                Err(_) => return Err(EvalError::Malformed),
            }
        }
        // A kind the core crate adds later, which cel has no value for yet.
        Some(_) => return Err(EvalError::TypeMismatch),
    })
}

/// A layer's whole record in a format that isn't a JSON object: a map of the
/// keys its format reads, as the lowering counts them. A field of it is read
/// by path, so each member is [`LayerMember`], and the record as a whole has
/// no value.
fn layer_root<'a, R: Record<'a>>(record: R, at: R::At) -> Result<cel::Value, EvalError> {
    let member = cel::Value::Opaque(Arc::new(LayerMember));
    let mut map: HashMap<Key, cel::Value> = HashMap::new();
    record
        .visit_keys(at, &mut |key| {
            map.insert(Key::from(key.to_owned()), member.clone());
        })
        .map_err(read_error)?;
    Ok(cel::Value::Map(Map { map: Arc::new(map) }))
}

/// What a key of a layer's whole record holds: nothing cel can read.
#[derive(Debug, PartialEq, Eq)]
struct LayerMember;

const LAYER_MEMBER: &str = "grippo.layer_member";

impl Opaque for LayerMember {
    fn runtime_type_name(&self) -> &str {
        LAYER_MEMBER
    }
}

/// JSON read straight into a cel value, numbers by grippo's rule and the
/// first of two equal keys kept, as the record's own reads keep it.
struct CelVisitor;

impl<'de> Visitor<'de> for CelVisitor {
    type Value = cel::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(cel::Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(cel::Value::Int(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(i64::try_from(v).map_or(cel::Value::UInt(v), cel::Value::Int))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Ok(cel::Value::Float(v))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(cel::Value::String(Arc::new(v.to_owned())))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(cel::Value::String(Arc::new(v)))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(cel::Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(item) = seq.next_element_seed(Seed)? {
            items.push(item);
        }
        Ok(cel::Value::List(Arc::new(items)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut map: HashMap<Key, cel::Value> = HashMap::new();
        while let Some(key) = access.next_key::<String>()? {
            let value = access.next_value_seed(Seed)?;
            map.entry(Key::from(key)).or_insert(value);
        }
        Ok(cel::Value::Map(Map { map: Arc::new(map) }))
    }
}

/// [`CelVisitor`] for one value.
struct Seed;

impl<'de> DeserializeSeed<'de> for Seed {
    type Value = cel::Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(CelVisitor)
    }
}

/// `v` as compact JSON, a map's keys sorted. [`EvalError::OutOfRange`] for a
/// double JSON can't hold, [`EvalError::TypeMismatch`] for a value of a type
/// JSON doesn't have, and [`EvalError::DuplicateKey`] for two map keys that
/// spell the same JSON key.
fn write_json(v: &cel::Value, out: &mut String) -> Result<(), EvalError> {
    match v {
        cel::Value::Null => out.push_str("null"),
        cel::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        cel::Value::Int(n) => out.push_str(&n.to_string()),
        cel::Value::UInt(n) => out.push_str(&n.to_string()),
        cel::Value::Float(n) => {
            let n = serde_json::Number::from_f64(*n).ok_or(EvalError::OutOfRange)?;
            out.push_str(&n.to_string());
        }
        cel::Value::String(s) => out.push_str(&quoted(s)?),
        cel::Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out)?;
            }
            out.push(']');
        }
        cel::Value::Map(map) => {
            let mut members: Vec<(String, &cel::Value)> = map
                .map
                .iter()
                .map(|(k, v)| {
                    let key = match k {
                        Key::String(s) => s.as_str().to_owned(),
                        Key::Int(n) => n.to_string(),
                        Key::Uint(n) => n.to_string(),
                        Key::Bool(b) => b.to_string(),
                    };
                    (key, v)
                })
                .collect();
            members.sort_by(|a, b| a.0.cmp(&b.0));
            // Keys `1`, `1u`, `"1"` all spell `"1"`: one JSON member would lose the other.
            if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err(EvalError::DuplicateKey);
            }
            out.push('{');
            for (i, (key, value)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&quoted(key)?);
                out.push(':');
                write_json(value, out)?;
            }
            out.push('}');
        }
        // A layer's whole record: its members have no JSON.
        cel::Value::Opaque(_) => return Err(EvalError::Malformed),
        _ => return Err(EvalError::TypeMismatch),
    }
    Ok(())
}

/// `s` as a JSON string.
fn quoted(s: &str) -> Result<String, EvalError> {
    serde_json::to_string(s).map_err(|_| EvalError::Other)
}

/// What the fallback makes of `text`, rewritten under `root_presence` as
/// [`CelProgram::compile`] rewrites it and walked by the same [`Walk`]: each
/// field path it reads, by its keys, in the order cel's tree reads them, and
/// each named call. `None` when cel doesn't parse the text, or it nests
/// deeper than [`CelProgram::compile`] parses.
pub(super) fn reads(text: &str, root_presence: bool) -> Option<Reads> {
    let lexed = lex::lex(text);
    let nested = nesting(&lexed);
    if past_limits(&lexed, nested).is_some() {
        return None;
    }
    on_stack(nested.levels, || parsed_reads(&lexed, root_presence))
}

/// [`reads`] of text no deeper than cel parses.
fn parsed_reads(lexed: &Lexed<'_>, root_presence: bool) -> Option<Reads> {
    let (source, written) = rewrite(lexed, root_presence)?;
    let relexed = (!written.is_empty()).then(|| lex::lex(&source));
    let read = relexed.as_ref().unwrap_or(lexed);
    let (mut expr, info) = routed(read, &source, true).ok()?;
    let mut out = Reads::default();
    calls(&expr, &info, &mut out);
    let tokens = &read.tokens;
    let mut walk = Walk {
        wants: Vec::new(),
        bound: Vec::new(),
        tokens,
        info: &info,
        written: &written,
        tested: vec![false; written.len()],
        regex: false,
        refused: None,
    };
    walk.expr(&mut expr);
    out.fields = walk
        .wants
        .into_iter()
        .map(|(_, Want::Field(p) | Want::Has(p))| p.0)
        .collect();
    Some(out)
}

/// See [`reads`].
#[derive(Debug, Default)]
pub(super) struct Reads {
    pub(super) fields: Vec<Vec<String>>,
    pub(super) calls: Vec<TreeCall>,
    /// Each name a comprehension binds.
    #[cfg(test)]
    pub(super) bound: Vec<String>,
}

/// A named call in cel's tree.
#[derive(Debug)]
pub(super) struct TreeCall {
    /// The byte offset of its `(` in the text.
    pub(super) open: usize,
    /// The function it resolves to.
    pub(super) function: String,
    /// Whether it's called on a value.
    pub(super) method: bool,
}

/// Each named call in `e`, and in a test each name a comprehension in it
/// binds. An operator's name starts with no letter.
fn calls(e: &IdedExpr, info: &SourceInfo, out: &mut Reads) {
    match &e.expr {
        Expr::Call(call) => {
            let target = call.target.as_deref();
            let named = call
                .func_name
                .trim_start_matches('.')
                .starts_with(|c: char| c.is_ascii_alphabetic());
            if named && let Some((open, _)) = info.offset_for(e.id) {
                let namespace = target.and_then(|t| namespaced(t, &call.func_name));
                out.calls.push(TreeCall {
                    open: open as usize,
                    method: target.is_some() && namespace.is_none(),
                    // A leading dot makes the name absolute.
                    function: namespace.unwrap_or_else(|| {
                        let name = &call.func_name;
                        name.strip_prefix('.').unwrap_or(name).to_owned()
                    }),
                });
            }
            for e in target.into_iter().chain(&call.args) {
                calls(e, info, out);
            }
        }
        Expr::Comprehension(c) => {
            #[cfg(test)]
            {
                out.bound.push(c.iter_var.clone());
                out.bound.extend(c.iter_var2.clone());
            }
            for e in [
                &c.iter_range,
                &c.accu_init,
                &c.loop_cond,
                &c.loop_step,
                &c.result,
            ] {
                calls(e, info, out);
            }
        }
        Expr::List(list) => {
            for e in &list.elements {
                calls(e, info, out);
            }
        }
        Expr::Map(map) => {
            for entry in &map.entries {
                entry_calls(entry, info, out);
            }
        }
        Expr::Struct(s) => {
            for entry in &s.entries {
                entry_calls(entry, info, out);
            }
        }
        Expr::Select(select) => calls(&select.operand, info, out),
        Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
    }
}

fn entry_calls(entry: &IdedEntryExpr, info: &SourceInfo, out: &mut Reads) {
    match &entry.expr {
        EntryExpr::StructField(field) => calls(&field.value, info, out),
        EntryExpr::MapEntry(pair) => {
            calls(&pair.key, info, out);
            calls(&pair.value, info, out);
        }
    }
}

#[cfg(test)]
mod pratt_route_tests {
    use super::*;
    use crate::sub::expr::expr::Fallback;
    use crate::sub::expr::shared_tests::corpus::for_each_record;

    #[test]
    fn a_long_chain_of_any_kind_never_reaches_the_pratt_parser() {
        let n = 2_000;
        let operators = [
            "||", "&&", "==", "!=", "<", "<=", ">", ">=", "in", "+", "-", "*", "/", "%",
        ];
        let mut texts: Vec<String> = operators
            .iter()
            .map(|op| format!("a{}", format!(" {op} a").repeat(n)))
            .collect();
        texts.extend([
            format!("{}a", "!".repeat(n)),
            format!("{}1", "-".repeat(n)),
            format!("a{}", ".b".repeat(n)),
            format!("a{}", "[0]".repeat(n)),
            format!("a{}", ".f()".repeat(n)),
            format!("{}a{}", "f(".repeat(n), ")".repeat(n)),
            format!("a{}", " ? a : a".repeat(n)),
            format!("{}1{}", "[".repeat(n), "]".repeat(n)),
            format!("{}1{}", "{1: ".repeat(n), "}".repeat(n)),
        ]);
        for text in texts {
            let head = text[..24].to_owned();
            assert!(pratt_depth(&lex::lex(&text)) > PRATT_LEVELS, "{head}");
            let options = Options::default().with_fallback(Fallback::Cel);
            std::thread::Builder::new()
                .stack_size(2 << 20)
                .spawn(move || {
                    if let Ok(program) = Program::compile_with(&text, &options) {
                        let _ = program.eval(b"{}");
                    }
                })
                .unwrap()
                .join()
                .unwrap_or_else(|_| panic!("{head}: compile or eval panicked"));
        }
    }

    /// The ids of the selections and calls in `e`, whose starts the lowering
    /// reads.
    fn read_ids(e: &IdedExpr, out: &mut Vec<u64>) {
        match &e.expr {
            Expr::Select(s) => {
                out.push(e.id);
                read_ids(&s.operand, out);
            }
            Expr::Call(c) => {
                out.push(e.id);
                if let Some(target) = &c.target {
                    read_ids(target, out);
                }
                c.args.iter().for_each(|a| read_ids(a, out));
            }
            Expr::List(l) => l.elements.iter().for_each(|x| read_ids(x, out)),
            Expr::Map(m) => {
                for entry in &m.entries {
                    if let EntryExpr::MapEntry(me) = &entry.expr {
                        read_ids(&me.key, out);
                        read_ids(&me.value, out);
                    }
                }
            }
            Expr::Struct(s) => {
                for entry in &s.entries {
                    if let EntryExpr::StructField(f) = &entry.expr {
                        read_ids(&f.value, out);
                    }
                }
            }
            Expr::Comprehension(c) => {
                for x in [
                    &c.iter_range,
                    &c.accu_init,
                    &c.loop_cond,
                    &c.loop_step,
                    &c.result,
                ] {
                    read_ids(x, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn the_pratt_route_reads_the_conformance_lines_as_antlr_does() {
        let mut lines = 0;
        for_each_record("cel", |r| {
            let Ok(text) = std::str::from_utf8(r.bytes) else {
                return;
            };
            let lexed = lex::lex(text);
            let nested = nesting(&lexed);
            if past_limits(&lexed, nested).is_some() {
                return;
            }
            let Some((source, written)) = rewrite(&lexed, true) else {
                return;
            };
            lines += 1;
            let relexed = (!written.is_empty()).then(|| lex::lex(&source));
            let read = relexed.as_ref().unwrap_or(&lexed);
            on_stack(nested.levels, || {
                let antlr = parser().parse_with_source_info(&source);
                for needs_info in [false, true] {
                    match (routed(read, &source, needs_info), &antlr) {
                        (Ok((tree, info)), Ok((want, want_info))) => {
                            assert_eq!(&tree, want, "{text}");
                            let mut ids = Vec::new();
                            if needs_info {
                                read_ids(want, &mut ids);
                            }
                            for id in ids {
                                assert_eq!(
                                    info.offset_for(id).map(|(start, _)| start),
                                    want_info.offset_for(id).map(|(start, _)| start),
                                    "{text}: node {id}"
                                );
                            }
                        }
                        (Err(_), Err(_)) => {}
                        (got, _) => panic!(
                            "{text}: routed ok {}, ANTLR ok {}",
                            got.is_ok(),
                            antlr.is_ok()
                        ),
                    }
                }
            });
        });
        assert!(lines > 2_000, "{lines} cel conformance lines");
    }
}
