// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/parse.rs
// Purpose:   The lowerable CEL subset parsed to a tree, or why it can't be
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The CEL subset grippo lowers, parsed to [`Ast`]. Text outside the subset
//! is a [`RefusalError`] naming the first form that left it.

use std::borrow::Cow;
use std::ops::Range;

use crate::sub::core::{Classify, ErrorClass, brief_message};

use super::lex::{self, Lexed, Tok, Token};
use super::program::Options;

/// A field path, one segment a name: `a.b["c-d"]` is `["a", "b", "c-d"]`,
/// and the count of leading segments written as names and dots, 2 there,
/// which cel also reads as one root name such as `a.b`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Path(pub(super) Vec<String>, pub(super) usize);

impl Path {
    pub(super) fn prefix(&self, len: usize) -> Self {
        Self(self.0[..len].to_vec(), self.1.min(len))
    }

    /// The root name cel reads the whole path as, when it's two or more
    /// segments written as names and dots: `a.b.c` reads root key `a.b.c`.
    pub(super) fn joined(&self) -> Option<String> {
        (self.0.len() >= 2 && self.0.len() <= self.1).then(|| self.0.join("."))
    }

    const fn steps(&self) -> usize {
        self.0.len().saturating_sub(1)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Lit {
    Str(String),
    Int(i64),
    Uint(u64),
    Double(f64),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Cmp {
    /// The comparison with its operands swapped: `3 < f` is `f > 3`.
    const fn flipped(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::Ne => Self::Ne,
            Self::Lt => Self::Gt,
            Self::Le => Self::Ge,
            Self::Gt => Self::Lt,
            Self::Ge => Self::Le,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    StartsWith,
    EndsWith,
    Contains,
    Matches,
    /// `matches(x, "re")`, one operand level shallower to cel's parser.
    GlobalMatches,
}

/// A function cel applies to a field before a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Func {
    /// `size(x)`.
    Size,
    /// `x.size()`, one operand level deeper than `size(x)` to cel's parser.
    SizeMethod,
    /// `int(x)`.
    Int,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Ast {
    Or(Vec<Self>),
    And(Vec<Self>),
    Not(Box<Self>),
    Const(bool),
    /// The path, and the span of the `has` token for a refusal.
    Has(Path, Range<usize>),
    Cmp(Path, Cmp, Lit),
    /// `size()` or `int()` of a field, compared with a literal.
    Call(Func, Path, Cmp, Lit),
    /// The path, the method, its argument, and the span of its name for a refusal.
    Method(Path, Method, String, Range<usize>),
    In(Path, Vec<Lit>),
}

/// The first form outside the subset, or text cel itself rejects.
///
/// With the `expr-cel` feature, text the lowering stopped in goes to cel's
/// parser the first time [`span`](Self::span), [`why`](Self::why) or
/// [`class`](Self::class) is read, so a compile that refuses pays nothing for
/// it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RefusalError {
    /// The lowering's own reading, before cel's parser has a say. Read
    /// through [`RefusalError::span`], [`RefusalError::why`] and [`RefusalError::class`] elsewhere.
    pub(crate) at: Range<usize>,
    pub(crate) reason: Cow<'static, str>,
    pub(crate) kind: ErrorClass,
    #[cfg(feature = "expr-cel")]
    pub(crate) cel: Option<Box<CelCheck>>,
}

/// Text a refusal waits on cel's parser for, and cel's refusal once read.
#[cfg(feature = "expr-cel")]
#[derive(Debug, Clone)]
pub(crate) struct CelCheck {
    text: Box<str>,
    root_presence: bool,
    read: std::sync::OnceLock<Option<RefusalError>>,
}

impl RefusalError {
    pub(crate) const fn new(span: Range<usize>, why: Cow<'static, str>, class: ErrorClass) -> Self {
        Self {
            at: span,
            reason: why,
            kind: class,
            #[cfg(feature = "expr-cel")]
            cel: None,
        }
    }

    /// cel's refusal where its parser rejects the text, else the lowering's.
    #[cfg_attr(
        not(feature = "expr-cel"),
        expect(
            clippy::missing_const_for_fn,
            reason = "runs cel's parser with expr-cel"
        )
    )]
    fn read(&self) -> &Self {
        #[cfg(feature = "expr-cel")]
        if let Some(check) = &self.cel
            && let Some(cel) = check
                .read
                .get_or_init(|| super::fallback::cel_refusal(&check.text, check.root_presence))
        {
            return cel;
        }
        self
    }

    /// Byte range of the form in the expression text.
    #[must_use]
    pub fn span(&self) -> Range<usize> {
        self.read().at.clone()
    }

    /// What the form is. For text cel's parser rejects, cel's messages, one a
    /// line.
    #[must_use]
    pub fn why(&self) -> &str {
        &self.read().reason
    }

    /// [`ErrorClass::Malformed`] for text that isn't an expression,
    /// [`ErrorClass::Limit`] past the nesting limit, and
    /// [`ErrorClass::Refused`] for a form outside what runs.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        self.read().kind
    }

    /// This refusal of `text`, settled by cel's parser when it's read, where the `expr-cel`
    /// feature brings one.
    #[cfg_attr(
        not(feature = "expr-cel"),
        expect(
            unused_mut,
            unused_variables,
            clippy::missing_const_for_fn,
            reason = "no cel parser"
        )
    )]
    pub(super) fn checked_by_cel(mut self, text: &str, options: &Options) -> Self {
        #[cfg(feature = "expr-cel")]
        if matches!(self.kind, ErrorClass::Malformed | ErrorClass::Refused) {
            self.cel = Some(Box::new(CelCheck {
                text: text.into(),
                root_presence: options.root_presence,
                read: std::sync::OnceLock::new(),
            }));
        }
        self
    }

    /// Whether [`Fallback::Cel`](super::Fallback::Cel) runs text the lowering
    /// refused this way: a form outside the subset, or more field paths than
    /// a program holds, which cel has no limit on.
    pub(super) fn cel_runs(&self) -> bool {
        match self.kind {
            ErrorClass::Refused => true,
            ErrorClass::Limit => self.reason == TOO_MANY_FIELDS,
            _ => false,
        }
    }
}

impl Classify for RefusalError {
    fn class(&self) -> ErrorClass {
        Self::class(self)
    }
}

impl PartialEq for RefusalError {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.read(), other.read());
        a.at == b.at && a.reason == b.reason && a.kind == b.kind
    }
}

impl Eq for RefusalError {}

impl std::fmt::Display for RefusalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let read = self.read();
        let why = brief_message(&read.reason);
        write!(f, "{why} at bytes {}..{}", read.at.start, read.at.end)
    }
}

impl std::error::Error for RefusalError {}

/// Whether `word` is one CEL reserves, which can't name a field.
pub(super) fn reserved(word: &str) -> bool {
    matches!(
        word,
        "as" | "break"
            | "const"
            | "continue"
            | "else"
            | "false"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "let"
            | "loop"
            | "package"
            | "namespace"
            | "null"
            | "return"
            | "true"
            | "var"
            | "void"
            | "while"
    )
}

/// Whether `tok` names a field: a name cel doesn't reserve, or any name in
/// backticks.
pub(super) fn is_name(tok: &Tok<'_>) -> bool {
    match tok {
        Tok::Ident(w) => !reserved(w),
        Tok::Quoted(_) => true,
        _ => false,
    }
}

/// The code points a text may hold, cel-cpp's default: cel's parser
/// allocates thousands of bytes a byte of deep text.
pub(super) const MAX_CODE_POINTS: usize = 100_000;

/// Why a text over [`MAX_CODE_POINTS`] is refused.
pub(super) const TOO_LONG: &str = "text longer than 100,000 code points";

/// Why operators chained or nested past cel's recursion limit are refused.
pub(super) const TOO_CHAINED: &str = "operators nested deeper than cel compiles";

/// Why text nested past cel's bracket limit is refused.
pub(super) const TOO_DEEP: &str = "nesting deeper than cel compiles";

pub(super) fn too_long(text: &str) -> bool {
    text.len() > MAX_CODE_POINTS && text.chars().count() > MAX_CODE_POINTS
}

/// The [`ErrorClass::Limit`] refusal of `text` when it holds more than
/// [`MAX_CODE_POINTS`], checked before either parser reads it.
pub(super) fn length_refusal(text: &str) -> Option<RefusalError> {
    too_long(text).then(|| limit(0..text.len(), TOO_LONG))
}

/// `read` of the whole of `lexed`, refused where cel's lexer or its limit on operand levels, which
/// `depth` counts, refuses it.
fn whole<'t, 'a, T>(
    lexed: &'t Lexed<'a>,
    read: impl FnOnce(&mut Parser<'t, 'a>) -> Result<T, RefusalError>,
    depth: impl FnOnce(&T) -> usize,
) -> Result<T, RefusalError> {
    if let Some(refusal) = length_refusal(lexed.text) {
        return Err(refusal);
    }
    if let Some(e) = &lexed.error {
        return Err(RefusalError::new(
            e.span.clone(),
            e.why.into(),
            ErrorClass::Malformed,
        ));
    }
    let mut p = Parser {
        tokens: &lexed.tokens,
        at: 0,
        len: lexed.text.len(),
        depth: 0,
        in_then: false,
    };
    let out = read(&mut p)?;
    if let Some(t) = p.peek() {
        return Err(refuse(t.span.clone(), "a form outside the lowered subset"));
    }
    if depth(&out) > MAX_OPERAND_DEPTH {
        return Err(limit(0..lexed.text.len(), TOO_CHAINED));
    }
    Ok(out)
}

pub(super) fn parse(lexed: &Lexed<'_>) -> Result<Ast, RefusalError> {
    whole(lexed, Parser::or, ast_depth)
}

/// A value expression: a predicate, a ternary, a sum, a literal or a field.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Value {
    Pred(Ast),
    Cond(Ast, Box<Self>, Box<Self>),
    Add(Vec<Self>),
    Lit(Lit),
    Field(Path),
}

pub(super) fn parse_value(lexed: &Lexed<'_>) -> Result<Value, RefusalError> {
    whole(lexed, Parser::value, operand_depth)
}

/// Each field path `text` reads as the subset, as a predicate and as a
/// value, repeats included. Empty when neither parses it.
pub(super) fn paths(text: &str) -> Vec<Path> {
    let mut out = Vec::new();
    let lexed = lex::lex(text);
    if let Ok(ast) = parse(&lexed) {
        ast_paths(&ast, &mut out);
    }
    if let Ok(v) = parse_value(&lexed) {
        value_paths(&v, &mut out);
    }
    out
}

fn ast_paths(ast: &Ast, out: &mut Vec<Path>) {
    match ast {
        Ast::Or(terms) | Ast::And(terms) => terms.iter().for_each(|t| ast_paths(t, out)),
        Ast::Not(inner) => ast_paths(inner, out),
        Ast::Const(_) => {}
        Ast::Has(path, _)
        | Ast::Cmp(path, ..)
        | Ast::Call(_, path, ..)
        | Ast::Method(path, ..)
        | Ast::In(path, _) => out.push(path.clone()),
    }
}

fn value_paths(v: &Value, out: &mut Vec<Path>) {
    match v {
        Value::Pred(ast) => ast_paths(ast, out),
        Value::Cond(cond, then, other) => {
            ast_paths(cond, out);
            value_paths(then, out);
            value_paths(other, out);
        }
        Value::Add(terms) => terms.iter().for_each(|t| value_paths(t, out)),
        Value::Lit(_) => {}
        Value::Field(path) => out.push(path.clone()),
    }
}

/// The most operand levels cel's parser nests before the text fails to compile.
const MAX_OPERAND_DEPTH: usize = 96;

/// The operand levels cel's parser nests to read `v`: one per `+`, per part of
/// a ternary, per path step and per side of a comparison.
fn operand_depth(v: &Value) -> usize {
    match v {
        Value::Pred(ast) => ast_depth(ast),
        Value::Cond(cond, then, other) => {
            1 + ast_depth(cond)
                .max(operand_depth(then))
                .max(operand_depth(other))
        }
        Value::Add(terms) => terms
            .iter()
            .enumerate()
            .map(|(j, term)| terms.len() - j.max(1) + operand_depth(term))
            .max()
            .unwrap_or(0),
        Value::Lit(_) => 0,
        Value::Field(path) => path.steps(),
    }
}

/// [`operand_depth`] of a predicate. cel counts a receiver as an operand and
/// a global call's arguments as none, so `x.size()` is a level deeper than
/// `size(x)`.
fn ast_depth(ast: &Ast) -> usize {
    match ast {
        Ast::Or(terms) | Ast::And(terms) => terms.iter().map(ast_depth).max().unwrap_or(0),
        Ast::Not(inner) => ast_depth(inner),
        Ast::Const(_) => 0,
        Ast::Has(path, _) | Ast::Method(path, Method::GlobalMatches, ..) => path.steps(),
        Ast::Method(path, ..)
        | Ast::Cmp(path, ..)
        | Ast::In(path, _)
        | Ast::Call(Func::Int | Func::Size, path, ..) => 1 + path.steps(),
        Ast::Call(Func::SizeMethod, path, ..) => 2 + path.steps(),
    }
}

/// The `expr` levels cel's grammar opens inside a leaf, past the
/// parentheses around it: one for a global call's arguments, and one for an
/// index's, a method call's or a list's elements.
fn leaf_nesting(ast: &Ast) -> usize {
    match ast {
        Ast::Has(path, _)
        | Ast::Call(Func::Int | Func::Size, path, ..)
        | Ast::Method(path, Method::GlobalMatches, ..) => 1 + indexed(path),
        Ast::Method(..) => 1,
        Ast::In(path, lits) => indexed(path).max(usize::from(!lits.is_empty())),
        Ast::Cmp(path, ..) | Ast::Call(Func::SizeMethod, path, ..) => indexed(path),
        Ast::Not(inner) => leaf_nesting(inner),
        Ast::Or(terms) | Ast::And(terms) => terms.iter().map(leaf_nesting).max().unwrap_or(0),
        Ast::Const(_) => 0,
    }
}

/// 1 when `path` has an index step, `a["b"]`, whose key cel reads as an `expr`.
const fn indexed(path: &Path) -> usize {
    if path.1 < path.0.len() { 1 } else { 0 }
}

fn one_or<T>(mut terms: Vec<T>, many: fn(Vec<T>) -> T) -> T {
    if terms.len() == 1 {
        terms.remove(0)
    } else {
        many(terms)
    }
}

struct Parser<'t, 'a> {
    tokens: &'t [Token<'a>],
    at: usize,
    len: usize,
    /// Parentheses and else-branches open around the parser.
    depth: usize,
    /// Reading a then-branch outside any parentheses.
    in_then: bool,
}

/// The most parentheses and else-branches cel's parser nests below the root.
const MAX_NESTING: usize = 95;

impl<'a> Parser<'_, 'a> {
    fn peek(&self) -> Option<&Token<'a>> {
        self.tokens.get(self.at)
    }

    fn peek_tok(&self, ahead: usize) -> Option<&Tok<'a>> {
        self.tokens.get(self.at + ahead).map(|t| &t.tok)
    }

    fn here(&self) -> Range<usize> {
        self.peek().map_or(self.len..self.len, |t| t.span.clone())
    }

    fn eat(&mut self, tok: &Tok<'_>) -> bool {
        if self.peek_tok(0) == Some(tok) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    /// Runs `step` one level down, refused past [`MAX_NESTING`] so deep text
    /// can't overflow the stack.
    fn nested<T>(
        &mut self,
        step: impl FnOnce(&mut Self) -> Result<T, RefusalError>,
    ) -> Result<T, RefusalError> {
        if self.depth == MAX_NESTING {
            return Err(limit(self.here(), TOO_DEEP));
        }
        let in_then = std::mem::replace(&mut self.in_then, false);
        self.depth += 1;
        let out = step(self);
        self.depth -= 1;
        self.in_then = in_then;
        out
    }

    fn expect(&mut self, tok: &Tok<'_>, why: &'static str) -> Result<(), RefusalError> {
        if self.eat(tok) {
            Ok(())
        } else {
            Err(self.wanted(why))
        }
    }

    /// The refusal where a token is needed: [`ErrorClass::Malformed`] when
    /// the text ends there, since no CEL expression does.
    fn wanted(&self, why: &'static str) -> RefusalError {
        let class = if self.peek().is_none() {
            ErrorClass::Malformed
        } else {
            ErrorClass::Refused
        };
        RefusalError {
            kind: class,
            ..refuse(self.here(), why)
        }
    }

    /// A ternary when a predicate is followed by `?`, a predicate alone, or a
    /// sum of fields and literals.
    fn value(&mut self) -> Result<Value, RefusalError> {
        let start = self.at;
        let pred = self.or();
        if let Err(r) = &pred
            && r.kind != ErrorClass::Refused
        {
            return pred.map(Value::Pred);
        }
        if let Ok(cond) = pred {
            if self.peek_tok(0) == Some(&Tok::Question) {
                if self.in_then {
                    return Err(refuse(
                        self.here(),
                        "a ternary in a then-branch with no parentheses",
                    ));
                }
                self.at += 1;
                self.in_then = true;
                let then = self.value();
                self.in_then = false;
                let then = then?;
                self.expect(&Tok::Colon, "a ternary with no `:`")?;
                let other = self.nested(Self::value)?;
                return Ok(Value::Cond(cond, Box::new(then), Box::new(other)));
            }
            if matches!(self.peek_tok(0), None | Some(Tok::Colon | Tok::RParen)) {
                return Ok(Value::Pred(cond));
            }
        }
        self.at = start;
        let mut terms = vec![self.atom()?];
        while self.eat(&Tok::Plus) {
            terms.push(self.atom()?);
        }
        Ok(one_or(terms, Value::Add))
    }

    fn atom(&mut self) -> Result<Value, RefusalError> {
        if self.eat(&Tok::LParen) {
            let inner = self.nested(Self::value)?;
            self.expect(&Tok::RParen, "an unclosed parenthesis")?;
            return Ok(inner);
        }
        match self.peek_tok(0) {
            Some(tok) if is_name(tok) => {
                let start = self.here();
                let path = self.path()?;
                if self.depth + indexed(&path) > MAX_NESTING {
                    return Err(limit(start, TOO_DEEP));
                }
                if self.peek_tok(0) == Some(&Tok::Dot) {
                    return Err(refuse(
                        self.here(),
                        "a method in a value outside the subset",
                    ));
                }
                Ok(Value::Field(path))
            }
            _ => self.lit().map(Value::Lit),
        }
    }

    fn or(&mut self) -> Result<Ast, RefusalError> {
        let mut terms = vec![self.and()?];
        while self.eat(&Tok::OrOr) {
            terms.push(self.and()?);
        }
        Ok(one_or(terms, Ast::Or))
    }

    fn and(&mut self) -> Result<Ast, RefusalError> {
        let mut terms = vec![self.unary()?];
        while self.eat(&Tok::AndAnd) {
            terms.push(self.unary()?);
        }
        Ok(one_or(terms, Ast::And))
    }

    fn unary(&mut self) -> Result<Ast, RefusalError> {
        // cel reads a run of `!`s as a loop, and `!!x` is `x` for a bool or
        // an error, so only the run's parity is kept.
        let mut negate = false;
        let mut negated = false;
        while self.eat(&Tok::Not) {
            negate = !negate;
            negated = true;
        }
        let bare = self.peek_tok(0) != Some(&Tok::LParen);
        let at = self.here();
        let inner = self.operand_of_not()?;
        // In cel `!` binds tighter than a comparison, a call's comparison and
        // `in`, so `!x == 1` is `(!x) == 1`, which the lowering has no form for.
        if negated && bare && matches!(inner, Ast::Cmp(..) | Ast::Call(..) | Ast::In(..)) {
            return Err(refuse(at, "a `!` before a comparison, which binds looser"));
        }
        Ok(if negate {
            Ast::Not(Box::new(inner))
        } else {
            inner
        })
    }

    fn operand_of_not(&mut self) -> Result<Ast, RefusalError> {
        if self.eat(&Tok::LParen) {
            let inner = self.nested(Self::or)?;
            self.expect(&Tok::RParen, "an unclosed parenthesis")?;
            return Ok(inner);
        }
        self.leaf()
    }

    /// A leaf, refused past cel's nesting limit with the levels its own
    /// calls, indexes and lists open.
    fn leaf(&mut self) -> Result<Ast, RefusalError> {
        let start = self.here();
        let ast = self.leaf_form()?;
        if self.depth + leaf_nesting(&ast) > MAX_NESTING {
            return Err(limit(start, TOO_DEEP));
        }
        Ok(ast)
    }

    fn leaf_form(&mut self) -> Result<Ast, RefusalError> {
        let start = self.here();
        match self.peek_tok(0) {
            Some(Tok::Ident("has")) if self.peek_tok(1) == Some(&Tok::LParen) => {
                self.at += 2;
                let path = self.path()?;
                let named_last =
                    matches!(self.tokens[self.at - 1].tok, Tok::Ident(_) | Tok::Quoted(_));
                let before = &self.tokens[self.at - 2].tok;
                // A bare name is a root field, lowered only with `Options::root_presence`.
                let bare = path.0.len() == 1 && *before == Tok::LParen;
                if !named_last || !(bare || *before == Tok::Dot) {
                    return Err(refuse(start, "has() on an index, which cel refuses"));
                }
                self.expect(&Tok::RParen, "has() takes one field path")?;
                return Ok(Ast::Has(path, start));
            }
            // `matches(field, "re")` is `field.matches("re")`.
            Some(Tok::Ident("matches")) if self.peek_tok(1) == Some(&Tok::LParen) => {
                self.at += 2;
                let path = self.path()?;
                self.expect(
                    &Tok::Comma,
                    "matches() takes a field path and a string literal",
                )?;
                return self.string_call(path, Method::GlobalMatches, start);
            }
            Some(Tok::Ident("true" | "false")) if !matches!(self.peek_tok(1), Some(t) if cmp_of(t).is_some()) =>
            {
                let v = self.peek_tok(0) == Some(&Tok::Ident("true"));
                self.at += 1;
                return Ok(Ast::Const(v));
            }
            Some(tok) if is_name(tok) => {}
            _ => {
                let lit = self.lit()?;
                let Some(cmp) = self.peek_tok(0).and_then(cmp_of) else {
                    return Err(refuse(start, "a literal with no comparison"));
                };
                self.at += 1;
                let (func, path) = self.operand()?;
                return Ok(match func {
                    Some(func) => Ast::Call(func, path, cmp.flipped(), lit),
                    None => Ast::Cmp(path, cmp.flipped(), lit),
                });
            }
        }
        let (func, path) = self.operand()?;
        if let Some(func) = func {
            let Some(cmp) = self.peek_tok(0).and_then(cmp_of) else {
                return Err(refuse(start, "size() or int() with no comparison"));
            };
            self.at += 1;
            return Ok(Ast::Call(func, path, cmp, self.lit()?));
        }
        if self.peek_tok(0) == Some(&Tok::Dot) {
            return self.method(path);
        }
        if self.peek_tok(0) == Some(&Tok::Ident("in")) {
            self.at += 1;
            self.expect(&Tok::LBracket, "`in` over anything but a list literal")?;
            let mut lits = Vec::new();
            if !self.eat(&Tok::RBracket) {
                loop {
                    lits.push(self.lit()?);
                    if self.eat(&Tok::RBracket) {
                        break;
                    }
                    self.expect(&Tok::Comma, "a malformed list literal")?;
                    if self.eat(&Tok::RBracket) {
                        break;
                    }
                }
            }
            return Ok(Ast::In(path, lits));
        }
        let Some(cmp) = self.peek_tok(0).and_then(cmp_of) else {
            if self.peek_tok(0) == Some(&Tok::LParen) {
                return Err(refuse(start, "a function call outside the subset"));
            }
            let span = if self.peek().is_some() {
                self.here()
            } else {
                start
            };
            return Err(refuse(
                span,
                "a bare field, or a field in a form outside the subset",
            ));
        };
        self.at += 1;
        if matches!(self.peek_tok(0), Some(tok) if is_name(tok)) {
            return Err(refuse(self.here(), "a comparison between two fields"));
        }
        let lit = self.lit()?;
        Ok(Ast::Cmp(path, cmp, lit))
    }

    fn method(&mut self, path: Path) -> Result<Ast, RefusalError> {
        self.at += 1;
        let span = self.here();
        let method = match self.peek_tok(0) {
            Some(Tok::Ident("startsWith")) => Method::StartsWith,
            Some(Tok::Ident("endsWith")) => Method::EndsWith,
            Some(Tok::Ident("contains")) => Method::Contains,
            Some(Tok::Ident("matches")) => Method::Matches,
            _ => {
                return Err(RefusalError {
                    at: span,
                    ..self.wanted("a method outside the lowered subset")
                });
            }
        };
        self.at += 1;
        self.expect(&Tok::LParen, "a method name with no call")?;
        self.string_call(path, method, span)
    }

    fn string_call(
        &mut self,
        path: Path,
        method: Method,
        span: Range<usize>,
    ) -> Result<Ast, RefusalError> {
        let Some(Tok::Str(arg)) = self.peek_tok(0).cloned() else {
            return Err(self.wanted("a string method takes one string literal"));
        };
        self.at += 1;
        self.expect(&Tok::RParen, "a string method takes one string literal")?;
        Ok(Ast::Method(path, method, arg.into_owned(), span))
    }

    /// A field, `size(field)`, `field.size()` or `int(field)`.
    fn operand(&mut self) -> Result<(Option<Func>, Path), RefusalError> {
        let func = match (self.peek_tok(0), self.peek_tok(1)) {
            (Some(Tok::Ident("size")), Some(Tok::LParen)) => Some(Func::Size),
            (Some(Tok::Ident("int")), Some(Tok::LParen)) => Some(Func::Int),
            _ => None,
        };
        if func.is_some() {
            self.at += 2;
            let path = self.path()?;
            self.expect(&Tok::RParen, "size() and int() take one field path")?;
            return Ok((func, path));
        }
        let path = self.path()?;
        let size = [Tok::Dot, Tok::Ident("size"), Tok::LParen, Tok::RParen];
        if (0..size.len()).all(|i| self.peek_tok(i) == Some(&size[i])) {
            self.at += size.len();
            return Ok((Some(Func::SizeMethod), path));
        }
        Ok((None, path))
    }

    fn path(&mut self) -> Result<Path, RefusalError> {
        let mut segs = Vec::new();
        let mut named = 1;
        match self.peek_tok(0) {
            Some(tok @ (Tok::Ident(w) | Tok::Quoted(w))) if is_name(tok) => {
                segs.push((*w).to_owned());
                self.at += 1;
            }
            _ => return Err(self.wanted("a field path")),
        }
        loop {
            match (self.peek_tok(0), self.peek_tok(1), self.peek_tok(2)) {
                (Some(Tok::Dot), Some(Tok::Ident(_)), Some(Tok::LParen)) => break,
                // A quoted name, reserved word or not, is cel's only where it
                // selects a field.
                (Some(Tok::Dot), Some(tok @ (Tok::Ident(w) | Tok::Quoted(w))), _)
                    if is_name(tok) =>
                {
                    if named == segs.len() {
                        named += 1;
                    }
                    segs.push((*w).to_owned());
                    self.at += 2;
                }
                (Some(Tok::LBracket), Some(Tok::Str(s)), Some(Tok::RBracket)) => {
                    segs.push(s.to_string());
                    self.at += 3;
                }
                (Some(Tok::Dot | Tok::LBracket), _, _) => {
                    let class = if self.unclosed_step() {
                        ErrorClass::Malformed
                    } else {
                        ErrorClass::Refused
                    };
                    return Err(RefusalError {
                        kind: class,
                        ..refuse(self.here(), "a path step outside the subset")
                    });
                }
                _ => break,
            }
        }
        Ok(Path(segs, named))
    }

    /// The path step at the parser ends the text: a `.` with nothing after
    /// it, or a `[` whose `]` never comes.
    fn unclosed_step(&self) -> bool {
        let rest = &self.tokens[self.at..];
        match rest.first().map(|t| &t.tok) {
            Some(Tok::Dot) => rest.len() == 1,
            Some(Tok::LBracket) => {
                let mut open = 0_usize;
                for t in rest {
                    match t.tok {
                        Tok::LBracket => open += 1,
                        Tok::RBracket => open -= 1,
                        _ => {}
                    }
                    if open == 0 {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn lit(&mut self) -> Result<Lit, RefusalError> {
        let span = self.here();
        let negative = self.eat(&Tok::Minus);
        let lit = match (self.peek_tok(0).cloned(), negative) {
            // `wrapping_neg` keeps `i64::MIN`, which the lexer gives only after a `-`.
            (Some(Tok::Int(n)), _) => Lit::Int(if negative { n.wrapping_neg() } else { n }),
            (Some(Tok::Double(d)), _) => Lit::Double(if negative { -d } else { d }),
            (Some(Tok::Uint(u)), false) => Lit::Uint(u),
            (Some(Tok::Str(s)), false) => Lit::Str(s.into_owned()),
            (Some(Tok::Ident("true")), false) => Lit::Bool(true),
            (Some(Tok::Ident("false")), false) => Lit::Bool(false),
            (Some(Tok::Ident("null")), false) => Lit::Null,
            (Some(Tok::Bytes), false) => {
                return Err(refuse(span, "a bytes literal"));
            }
            _ => {
                return Err(RefusalError {
                    at: span,
                    ..self.wanted("a literal")
                });
            }
        };
        self.at += 1;
        Ok(lit)
    }
}

const fn cmp_of(tok: &Tok<'_>) -> Option<Cmp> {
    Some(match tok {
        Tok::EqEq => Cmp::Eq,
        Tok::Ne => Cmp::Ne,
        Tok::Lt => Cmp::Lt,
        Tok::Le => Cmp::Le,
        Tok::Gt => Cmp::Gt,
        Tok::Ge => Cmp::Ge,
        _ => return None,
    })
}

const fn refuse(span: Range<usize>, why: &'static str) -> RefusalError {
    RefusalError::new(span, Cow::Borrowed(why), ErrorClass::Refused)
}

pub(super) const fn limit(span: Range<usize>, why: &'static str) -> RefusalError {
    RefusalError::new(span, Cow::Borrowed(why), ErrorClass::Limit)
}

/// Why a text that needs more field paths than the program holds is refused.
pub(super) const TOO_MANY_FIELDS: &str = "more field paths than one program holds";

/// The [`ErrorClass::Limit`] refusal of `len` bytes of text for want of field paths.
pub(super) const fn too_many_fields(len: usize) -> RefusalError {
    limit(0..len, TOO_MANY_FIELDS)
}
