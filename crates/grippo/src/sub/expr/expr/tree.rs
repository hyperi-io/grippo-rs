// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/tree.rs
// Purpose:   The syntax tree of CEL text as read-only nodes with no cel type in them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`parse`]: the syntax tree of a CEL text as [`Node`]s.
//!
//! A [`Node`] holds only grippo's own types, so a change of parser behind it
//! breaks no caller. The tree is cel's, read as the fallback reads it, after
//! cel's macros expand: `xs.all(x, x > 0)` is a [`NodeKind::Comprehension`].

use std::borrow::Cow;
use std::ops::Range;

use cel::common::ast::{
    CallExpr, ComprehensionExpr, EntryExpr, Expr, IdedExpr, LiteralValue, SelectExpr, SourceInfo,
    operators,
};

use crate::sub::core::ErrorClass;
use crate::sub::core::path::Path;

use super::fallback::{self, Kind as WrittenKind, Source, Written};
use super::lex::{Tok, Token};
use super::parse::RefusalError;
use super::program::{Fallback, Options, Program};

/// How deeply a tree may nest before it is refused. cel's parser stops far
/// short of it, so only a text the parser takes whole can reach it.
const MAX_DEPTH: usize = 1_024;

/// The stack each level of the build keeps clear, and the size of one it grows by when
/// less is left.
const RED_ZONE: usize = 128 << 10;
const SEGMENT: usize = 1 << 20;

/// One node of the syntax tree of a CEL text.
///
/// The tree is cel's after its macros expand, so `!!a` and `--a` read as `a`
/// and `xs.all(x, x > 0)` is one [`NodeKind::Comprehension`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Node {
    /// What the node is, with the data only that kind has.
    pub kind: NodeKind,
    /// The bytes of the text the node is. A parenthesis that groups the node
    /// is outside it and inside the node that takes it as an operand.
    pub span: Range<usize>,
    /// The operands, as each [`NodeKind`] says.
    pub children: Vec<Self>,
}

/// What a [`Node`] is.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum NodeKind {
    /// A name. A leading dot, which makes a name absolute in CEL, stays in
    /// `name`. A backtick-quoted root is its text without the backticks.
    Ident {
        /// The name as written.
        name: String,
        /// Whether it is a backtick-quoted root, whose leading dot is part of
        /// the name where an unquoted one only makes it absolute.
        quoted: bool,
    },
    /// `target.field`, with the target as its one child.
    Select {
        /// The field selected, a backtick-quoted one without the backticks.
        field: String,
    },
    /// `target[index]`, the target then the index as its children.
    Index,
    /// A call, `f(a)` or `target.f(a)`. The children are the target when
    /// `method`, then each argument. A namespace is not resolved, so
    /// `optional.of(1)` is the method `of` on the ident `optional`.
    Call {
        /// The function as written, with a leading dot where it has one.
        function: String,
        /// Whether it is written `target.function(...)`.
        method: bool,
    },
    /// A literal.
    Literal(Literal),
    /// `[a, b]`, each element a child.
    List,
    /// `{k: v}`, each key then its value a child.
    Map,
    /// `Type{field: v}`, each field's name as a string [`Literal`] then its
    /// value a child, as a map's are.
    Struct {
        /// The type as written.
        type_name: String,
    },
    /// `!a` or `-a`, with its operand as the one child.
    Unary(Operator),
    /// `a == b` and the rest, with the left then the right operand as children.
    Binary(Operator),
    /// `a ? b : c`, the condition, the true arm and the false arm as children.
    Ternary,
    /// A macro that loops, cel's expansion of `all`, `exists`, `exists_one`,
    /// `map`, `filter` and the two-variable forms. The children are the range
    /// looped over, the accumulator's start, the loop condition, the step and
    /// the result. The last four are cel's own pieces of the loop, written
    /// over idents such as `@result` that no text can spell, and each spans
    /// the whole call.
    Comprehension {
        /// The variable a pass binds to the element, or to the key in the
        /// two-variable forms.
        var: String,
        /// The variable of the value in the two-variable forms.
        var2: Option<String>,
    },
    /// `has(a.b)`, with the [`NodeKind::Select`] of `a.b` as its one child. A
    /// bare `has(a)` under `Options::root_presence` has the ident as its child.
    Has,
}

/// An operator of a [`NodeKind::Unary`] or [`NodeKind::Binary`], and `?:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Operator {
    /// `!`.
    Not,
    /// `-` before one operand.
    Neg,
    /// `||`.
    Or,
    /// `&&`.
    And,
    /// `==`.
    Eq,
    /// `!=`.
    Ne,
    /// `<`.
    Lt,
    /// `<=`.
    Le,
    /// `>`.
    Gt,
    /// `>=`.
    Ge,
    /// `+`.
    Add,
    /// `-` between two operands.
    Sub,
    /// `*`.
    Mul,
    /// `/`.
    Div,
    /// `%`.
    Rem,
    /// `in`.
    In,
    /// `?:`, the one a [`NodeKind::Ternary`] has.
    Conditional,
}

/// The value of a literal in a [`NodeKind::Literal`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Literal {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// `1` or `-1`.
    Int(i64),
    /// `1u`.
    Uint(u64),
    /// `1.5`, never NaN or an infinity, which cel refuses.
    Double(f64),
    /// A string, its escapes decoded.
    String(String),
    /// Bytes, `b"ab"`, its escapes decoded.
    Bytes(Vec<u8>),
}

impl NodeKind {
    /// The kind's name: `ident`, `select`, `index`, `call`, `literal`, `list`,
    /// `map`, `struct`, `unary`, `binary`, `ternary`, `comprehension` or
    /// `has`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ident { .. } => "ident",
            Self::Select { .. } => "select",
            Self::Index => "index",
            Self::Call { .. } => "call",
            Self::Literal(_) => "literal",
            Self::List => "list",
            Self::Map => "map",
            Self::Struct { .. } => "struct",
            Self::Unary(_) => "unary",
            Self::Binary(_) => "binary",
            Self::Ternary => "ternary",
            Self::Comprehension { .. } => "comprehension",
            Self::Has => "has",
        }
    }

    /// The operator of a unary, binary or ternary node.
    #[must_use]
    pub const fn operator(&self) -> Option<Operator> {
        match self {
            Self::Unary(op) | Self::Binary(op) => Some(*op),
            Self::Ternary => Some(Operator::Conditional),
            _ => None,
        }
    }

    /// The name an ident, select, call, struct or comprehension carries: the
    /// ident, the field, the function, the type or the loop variable.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Ident { name, .. } => Some(name),
            Self::Select { field } => Some(field),
            Self::Call { function, .. } => Some(function),
            Self::Struct { type_name } => Some(type_name),
            Self::Comprehension { var, .. } => Some(var),
            _ => None,
        }
    }
}

impl Operator {
    /// The operator as CEL writes it: `!`, `-`, `||`, `&&`, `==`, `!=`, `<`,
    /// `<=`, `>`, `>=`, `+`, `-`, `*`, `/`, `%`, `in` or `?:`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Not => "!",
            Self::Neg | Self::Sub => "-",
            Self::Or => "||",
            Self::And => "&&",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Add => "+",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::In => "in",
            Self::Conditional => "?:",
        }
    }
}

impl Literal {
    /// The CEL type: `null`, `bool`, `int`, `uint`, `double`, `string` or
    /// `bytes`.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Uint(_) => "uint",
            Self::Double(_) => "double",
            Self::String(_) => "string",
            Self::Bytes(_) => "bytes",
        }
    }
}

impl Node {
    /// The keys of the name this node spells, root first, when it is an ident
    /// or a chain of selects on one: `["a", "b.c"]` for ``a.`b.c` ``. It is
    /// syntactic: a comprehension's variable or a namespace reads as a path
    /// too. A leading dot is left out, and the accumulator of a loop, which
    /// no text spells, is no path.
    #[must_use]
    pub fn path_segments(&self) -> Option<Vec<&str>> {
        let mut keys = Vec::new();
        let mut at = self;
        loop {
            match &at.kind {
                NodeKind::Ident { name, quoted } => {
                    if name.starts_with('@') {
                        return None;
                    }
                    keys.push(if *quoted {
                        name
                    } else {
                        name.strip_prefix('.').unwrap_or(name)
                    });
                    keys.reverse();
                    return Some(keys);
                }
                NodeKind::Select { field } => {
                    keys.push(field.as_str());
                    at = at.children.first()?;
                }
                _ => return None,
            }
        }
    }

    /// [`Node::path_segments`] in the path grammar of [`crate::path::Path`]:
    /// a key that holds a `.`, `[`, `]` or `"`, or is empty, is written
    /// `["b.c"]`.
    #[must_use]
    pub fn path(&self) -> Option<String> {
        let keys = self.path_segments()?;
        Path::from_keys(keys).ok().map(|path| path.to_string())
    }

    /// This node and every node below it, each before its children.
    pub fn walk(&self) -> impl Iterator<Item = &Self> {
        let mut todo = vec![self];
        std::iter::from_fn(move || {
            let node = todo.pop()?;
            todo.extend(node.children.iter().rev());
            Some(node)
        })
    }
}

/// The syntax tree of `text`.
///
/// `options` decide it as they decide [`Program::compile_with`] with
/// [`Fallback::Cel`]: text cel doesn't parse, a `matches()` without
/// `allow_regex` and text past a limit are refused. `options.fallback` is
/// ignored, since the tree is cel's read of the text whichever engine would
/// run it.
///
/// Under `root_presence` a bare `has(name)` is a [`NodeKind::Has`] over the
/// ident. A backtick-quoted root is its own text in `name`, as written.
///
/// ```
/// use grippo::expr::{NodeKind, Operator, Options, parse};
///
/// let tree = parse(r#"a.b == "x""#, &Options::default())?;
/// assert_eq!(tree.kind, NodeKind::Binary(Operator::Eq));
/// assert_eq!(tree.children[0].path_segments(), Some(vec!["a", "b"]));
/// assert_eq!(&r#"a.b == "x""#[tree.children[1].span.clone()], r#""x""#);
/// # Ok::<(), grippo::expr::RefusalError>(())
/// ```
///
/// # Errors
///
/// A [`RefusalError`] for what [`Program::compile_with`] refuses with
/// [`Fallback::Cel`], and one classed [`ErrorClass::Limit`] for a tree
/// nested past what the walk reads, which cel's own limits keep a text from
/// reaching.
pub fn parse(text: &str, options: &Options) -> Result<Node, RefusalError> {
    let options = options.clone().with_fallback(Fallback::Cel);
    // SHORTCUT: compiles the text and then parses it again, which costs a second parse of a
    // text read once at config load, until a caller reads trees per record.
    Program::compile_with(text, &options)?;
    let built = fallback::with_source(text, options.root_presence, |source| {
        Reader::new(text, source).node(source.expr, None, 0)
    });
    match built {
        Ok(Ok(node)) => Ok(node),
        Ok(Err(Stop::Deep)) => Err(RefusalError::new(
            0..text.len(),
            Cow::Borrowed("nesting deeper than the syntax tree view reads"),
            ErrorClass::Limit,
        )),
        Ok(Err(Stop::Unread)) => Err(RefusalError::new(
            0..text.len(),
            Cow::Borrowed("text cel doesn't compile"),
            ErrorClass::Malformed,
        )),
        Err(unread) => Err(unread.refusal(text)),
    }
}

/// Why a tree wasn't built.
enum Stop {
    /// It nests past [`MAX_DEPTH`].
    Deep,
    /// cel's tree holds a node with no expression.
    Unread,
}

/// The macro call whose expansion is being read: the `(` it opens at, and the
/// text of the whole call. cel places each node it makes for the expansion at
/// that `(`, so those nodes span the call.
struct Scope {
    open: usize,
    span: Range<usize>,
}

/// What an operator's call is, by the function cel names it.
enum Shape {
    Unary(Operator),
    Binary(Operator),
    Ternary,
    Index,
}

/// The shape of `function` called with `arity` arguments, `None` for a plain call.
fn shape(function: &str, arity: usize) -> Option<Shape> {
    let binary = |op| Some(Shape::Binary(op));
    match (function, arity) {
        (operators::CONDITIONAL, 3) => Some(Shape::Ternary),
        (operators::INDEX, 2) => Some(Shape::Index),
        (operators::LOGICAL_NOT, 1) => Some(Shape::Unary(Operator::Not)),
        (operators::NEGATE, 1) => Some(Shape::Unary(Operator::Neg)),
        (operators::LOGICAL_OR, 2) => binary(Operator::Or),
        (operators::LOGICAL_AND, 2) => binary(Operator::And),
        (operators::EQUALS, 2) => binary(Operator::Eq),
        (operators::NOT_EQUALS, 2) => binary(Operator::Ne),
        (operators::LESS, 2) => binary(Operator::Lt),
        (operators::LESS_EQUALS, 2) => binary(Operator::Le),
        (operators::GREATER, 2) => binary(Operator::Gt),
        (operators::GREATER_EQUALS, 2) => binary(Operator::Ge),
        (operators::ADD, 2) => binary(Operator::Add),
        (operators::SUBSTRACT, 2) => binary(Operator::Sub),
        (operators::MULTIPLY, 2) => binary(Operator::Mul),
        (operators::DIVIDE, 2) => binary(Operator::Div),
        (operators::MODULO, 2) => binary(Operator::Rem),
        (operators::IN, 2) => binary(Operator::In),
        _ => None,
    }
}

/// Reads cel's tree into [`Node`]s, placing each in the text by the tokens.
struct Reader<'a> {
    tokens: &'a [Token<'a>],
    info: &'a SourceInfo,
    written: &'a [Written],
    /// The token at the other end of each bracket token.
    partner: Vec<Option<usize>>,
}

/// Whether `token` opens (`true`) or closes (`false`) a bracket.
const fn bracket(text: &str, token: &Token<'_>) -> Option<bool> {
    match &token.tok {
        Tok::LParen | Tok::LBracket => Some(true),
        Tok::RParen | Tok::RBracket => Some(false),
        Tok::Other => match text.as_bytes()[token.span.start] {
            b'{' => Some(true),
            b'}' => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Whether `token` is a name a dotted chain is made of.
fn is_name(token: &Token<'_>) -> bool {
    matches!(&token.tok, Tok::Ident(word) if *word != "in")
}

impl<'a> Reader<'a> {
    fn new(text: &str, source: &Source<'a>) -> Self {
        let mut partner = vec![None; source.tokens.len()];
        let mut open: Vec<usize> = Vec::new();
        for (i, token) in source.tokens.iter().enumerate() {
            match bracket(text, token) {
                Some(true) => open.push(i),
                Some(false) => {
                    if let Some(at) = open.pop() {
                        partner[at] = Some(i);
                        partner[i] = Some(at);
                    }
                }
                None => {}
            }
        }
        Self {
            tokens: source.tokens,
            info: source.info,
            written: source.written,
            partner,
        }
    }

    /// The token that starts at byte `start`.
    fn starting(&self, start: usize) -> Option<usize> {
        self.tokens
            .binary_search_by_key(&start, |t| t.span.start)
            .ok()
    }

    /// The token that ends at byte `end`.
    fn ending(&self, end: usize) -> Option<usize> {
        let at = self.tokens.partition_point(|t| t.span.end < end);
        (self.tokens.get(at)?.span.end == end).then_some(at)
    }

    /// The token cel placed the node `id` at.
    fn own(&self, id: u64) -> Option<usize> {
        let (start, _) = self.info.offset_for(id)?;
        self.starting(usize::try_from(start).ok()?)
    }

    /// The tokens before `i` read as a name and the dots that join it, `i`
    /// moved back to the first.
    fn name_start(&self, mut i: usize) -> usize {
        while i >= 2 && self.tokens[i - 1].tok == Tok::Dot && is_name(&self.tokens[i - 2]) {
            i -= 2;
        }
        if i >= 1 && self.tokens[i - 1].tok == Tok::Dot {
            i -= 1;
        }
        i
    }

    /// Whether the token at `i` ends an operand, so a `-` after it is a subtraction.
    fn ends_operand(&self, i: usize) -> bool {
        match &self.tokens[i].tok {
            Tok::Ident(word) => *word != "in",
            Tok::Quoted(_)
            | Tok::Str(_)
            | Tok::Bytes
            | Tok::Int(_)
            | Tok::Uint(_)
            | Tok::Double(_)
            | Tok::RParen
            | Tok::RBracket => true,
            Tok::Other => self.partner[i].is_some_and(|open| open < i),
            _ => false,
        }
    }

    /// Whether the token at `i` is a `(` that groups an expression, where a
    /// call's `(` follows its name.
    fn groups(&self, i: usize) -> bool {
        self.tokens[i].tok == Tok::LParen
            && i.checked_sub(1)
                .is_none_or(|before| match &self.tokens[before].tok {
                    Tok::Ident(word) => *word == "in",
                    Tok::Quoted(_) => false,
                    _ => true,
                })
    }

    /// `span` with the parentheses that group it, where it is a whole operand.
    fn widen(&self, mut span: Range<usize>) -> Range<usize> {
        while let (Some(first), Some(last)) = (self.starting(span.start), self.ending(span.end)) {
            let (Some(before), after) = (first.checked_sub(1), last + 1) else {
                break;
            };
            if self.tokens.get(after).is_some_and(|t| t.tok == Tok::RParen) && self.groups(before) {
                span = self.tokens[before].span.start..self.tokens[after].span.end;
            } else {
                break;
            }
        }
        span
    }

    /// The span from the start of `first` to the end of `last`, both widened.
    fn between(&self, first: &Node, last: &Node) -> Range<usize> {
        self.widen(first.span.clone()).start..self.widen(last.span.clone()).end
    }

    /// The span of the bracketed node whose open bracket is token `at`.
    fn bracketed(&self, at: Option<usize>, children: &[Node]) -> Range<usize> {
        at.map_or_else(
            || hull(children),
            |open| {
                let end = self.partner[open].map_or(self.tokens[open].span.end, |close| {
                    self.tokens[close].span.end
                });
                self.tokens[open].span.start..end
            },
        )
    }

    /// The span of the call whose `(` is token `open`: from its name, or its
    /// receiver when the receiver starts at `receiver`, to its `)`. A call
    /// whose receiver cel took out of the tree reads back over the names and
    /// dots before the name.
    fn call_span(&self, open: usize, receiver: Option<usize>) -> Range<usize> {
        let end = self.partner[open].map_or(self.tokens[open].span.end, |close| {
            self.tokens[close].span.end
        });
        let Some(name) = open.checked_sub(1) else {
            return self.tokens[open].span.start..end;
        };
        let start = receiver.map_or_else(
            || self.tokens[self.name_start(name)].span.start,
            |at| at.min(self.tokens[name].span.start),
        );
        start..end
    }

    fn node(&self, e: &IdedExpr, scope: Option<&Scope>, depth: usize) -> Result<Node, Stop> {
        if depth > MAX_DEPTH {
            return Err(Stop::Deep);
        }
        stacker::maybe_grow(RED_ZONE, SEGMENT, || self.read_node(e, scope, depth))
    }

    fn read_node(&self, e: &IdedExpr, scope: Option<&Scope>, depth: usize) -> Result<Node, Stop> {
        let own = self.own(e.id);
        let placed = scope.filter(|s| own.is_some_and(|i| self.tokens[i].span.start == s.open));
        let below = depth + 1;
        match &e.expr {
            Expr::Ident(name) => Ok(self.ident(name, own, placed)),
            Expr::Literal(value) => Ok(self.literal(value, own, placed)),
            Expr::Select(select) if select.test => self.has(select, own, below),
            Expr::Select(select) => {
                let operand = self.node(&select.operand, scope, below)?;
                let span = placed.map_or_else(|| self.select_span(&operand), |p| p.span.clone());
                Ok(Node {
                    kind: NodeKind::Select {
                        field: select.field.clone(),
                    },
                    span,
                    children: vec![operand],
                })
            }
            Expr::Call(call) => self.call(call, own, scope, placed, below),
            Expr::List(list) => {
                let children = self.all(&list.elements, scope, below)?;
                let span =
                    placed.map_or_else(|| self.bracketed(own, &children), |p| p.span.clone());
                Ok(Node {
                    kind: NodeKind::List,
                    span,
                    children,
                })
            }
            Expr::Map(map) => {
                let mut children = Vec::with_capacity(map.entries.len() * 2);
                for entry in &map.entries {
                    if let EntryExpr::MapEntry(pair) = &entry.expr {
                        children.push(self.node(&pair.key, scope, below)?);
                        children.push(self.node(&pair.value, scope, below)?);
                    }
                }
                let span =
                    placed.map_or_else(|| self.bracketed(own, &children), |p| p.span.clone());
                Ok(Node {
                    kind: NodeKind::Map,
                    span,
                    children,
                })
            }
            Expr::Struct(s) => {
                let mut children = Vec::with_capacity(s.entries.len() * 2);
                for entry in &s.entries {
                    if let EntryExpr::StructField(field) = &entry.expr {
                        children.push(self.field_name(&field.field, entry.id));
                        children.push(self.node(&field.value, scope, below)?);
                    }
                }
                let span = placed.map_or_else(
                    || {
                        let braces = self.bracketed(own, &children);
                        let name = own.and_then(|open| open.checked_sub(1));
                        name.map_or_else(
                            || braces.clone(),
                            |at| self.tokens[self.name_start(at)].span.start..braces.end,
                        )
                    },
                    |p| p.span.clone(),
                );
                Ok(Node {
                    kind: NodeKind::Struct {
                        type_name: s.type_name.clone(),
                    },
                    span,
                    children,
                })
            }
            Expr::Comprehension(c) => self.comprehension(c, own, scope, below),
            Expr::Unspecified => Err(Stop::Unread),
        }
    }

    fn all(
        &self,
        list: &[IdedExpr],
        scope: Option<&Scope>,
        depth: usize,
    ) -> Result<Vec<Node>, Stop> {
        list.iter().map(|e| self.node(e, scope, depth)).collect()
    }

    fn ident(&self, name: &str, own: Option<usize>, placed: Option<&Scope>) -> Node {
        if let Some(written) = self.written.iter().find(|w| w.var == name) {
            return self.restored(written);
        }
        let span = match (placed, own) {
            (Some(p), _) => p.span.clone(),
            (None, Some(i)) => {
                let dot = i
                    .checked_sub(1)
                    .filter(|&before| name.starts_with('.') && self.tokens[before].tok == Tok::Dot);
                self.tokens[dot.unwrap_or(i)].span.start..self.tokens[i].span.end
            }
            (None, None) => 0..0,
        };
        Node {
            kind: NodeKind::Ident {
                name: name.to_owned(),
                quoted: false,
            },
            span,
            children: Vec::new(),
        }
    }

    /// The node for a name [`fallback`] wrote as a variable, as the text has it.
    fn restored(&self, written: &Written) -> Node {
        let ident = |name: &str, span: Range<usize>, quoted: bool| Node {
            kind: NodeKind::Ident {
                name: name.to_owned(),
                quoted,
            },
            span,
            children: Vec::new(),
        };
        match written.kind {
            WrittenKind::Field => ident(&written.name, written.span.clone(), true),
            WrittenKind::Has { quoted } => {
                let name_at = self
                    .starting(written.span.start)
                    .and_then(|i| self.tokens.get(i + 2))
                    .map_or_else(|| written.span.clone(), |t| t.span.clone());
                Node {
                    kind: NodeKind::Has,
                    span: written.span.clone(),
                    children: vec![ident(&written.name, name_at, quoted)],
                }
            }
        }
    }

    fn literal(&self, value: &LiteralValue, own: Option<usize>, placed: Option<&Scope>) -> Node {
        let literal = match value {
            LiteralValue::Boolean(b) => Literal::Bool(*b.inner()),
            LiteralValue::Bytes(b) => Literal::Bytes(b.inner().to_vec()),
            LiteralValue::Double(d) => Literal::Double(*d.inner()),
            LiteralValue::Int(n) => Literal::Int(*n.inner()),
            LiteralValue::Null => Literal::Null,
            LiteralValue::String(s) => Literal::String(s.inner().to_owned()),
            LiteralValue::UInt(n) => Literal::Uint(*n.inner()),
        };
        let span = match (placed, own) {
            (Some(p), _) => p.span.clone(),
            (None, Some(i)) => {
                // cel folds a `-` that starts an operand into its literal, so `-0` is `0`.
                let negative = |before: usize| match literal {
                    Literal::Int(n) => {
                        n < 0
                            || (n == 0
                                && !before.checked_sub(1).is_some_and(|b| self.ends_operand(b)))
                    }
                    Literal::Double(d) => d.is_sign_negative(),
                    _ => false,
                };
                let sign = i
                    .checked_sub(1)
                    .filter(|&before| self.tokens[before].tok == Tok::Minus && negative(before));
                self.tokens[sign.unwrap_or(i)].span.start..self.tokens[i].span.end
            }
            (None, None) => 0..0,
        };
        Node {
            kind: NodeKind::Literal(literal),
            span,
            children: Vec::new(),
        }
    }

    /// The span of `operand` selected from: its widened span, the `.` and the field.
    fn select_span(&self, operand: &Node) -> Range<usize> {
        let operand = self.widen(operand.span.clone());
        let field = self
            .ending(operand.end)
            .filter(|&last| self.tokens.get(last + 1).is_some_and(|t| t.tok == Tok::Dot))
            .and_then(|last| self.tokens.get(last + 2));
        operand.start..field.map_or(operand.end, |t| t.span.end)
    }

    /// The string literal for the field of a struct whose entry cel placed at
    /// the `:` that follows the name.
    fn field_name(&self, name: &str, entry: u64) -> Node {
        let span = self
            .own(entry)
            .and_then(|colon| colon.checked_sub(1))
            .map_or(0..0, |at| self.tokens[at].span.clone());
        Node {
            kind: NodeKind::Literal(Literal::String(name.to_owned())),
            span,
            children: Vec::new(),
        }
    }

    fn has(&self, select: &SelectExpr, own: Option<usize>, depth: usize) -> Result<Node, Stop> {
        let open = own.filter(|&i| self.tokens[i].tok == Tok::LParen);
        let call = open.map(|i| self.call_span(i, None));
        let scope = open.zip(call.clone()).map(|(i, span)| Scope {
            open: self.tokens[i].span.start,
            span,
        });
        let operand = self.node(&select.operand, scope.as_ref(), depth)?;
        let chosen = Node {
            span: self.select_span(&operand),
            kind: NodeKind::Select {
                field: select.field.clone(),
            },
            children: vec![operand],
        };
        Ok(Node {
            span: call.unwrap_or_else(|| chosen.span.clone()),
            kind: NodeKind::Has,
            children: vec![chosen],
        })
    }

    fn call(
        &self,
        call: &CallExpr,
        own: Option<usize>,
        scope: Option<&Scope>,
        placed: Option<&Scope>,
        depth: usize,
    ) -> Result<Node, Stop> {
        let target = call
            .target
            .as_deref()
            .map(|t| self.node(t, scope, depth))
            .transpose()?;
        let args = self.all(&call.args, scope, depth)?;
        let operator = target
            .is_none()
            .then(|| shape(&call.func_name, args.len()))
            .flatten();
        let (kind, span) = match operator {
            Some(Shape::Unary(op)) => {
                let op_at = own.filter(|&i| matches!(self.tokens[i].tok, Tok::Not | Tok::Minus));
                let end = self.widen(args[0].span.clone()).end;
                let start = op_at.map_or(args[0].span.start, |i| self.tokens[i].span.start);
                (NodeKind::Unary(op), start..end)
            }
            Some(Shape::Binary(op)) => (NodeKind::Binary(op), self.between(&args[0], &args[1])),
            Some(Shape::Ternary) => (NodeKind::Ternary, self.between(&args[0], &args[2])),
            Some(Shape::Index) => {
                let start = self.widen(args[0].span.clone()).start;
                let close = own
                    .filter(|&i| self.tokens[i].tok == Tok::LBracket)
                    .and_then(|i| self.partner[i])
                    .map(|close| self.tokens[close].span.end);
                let end = close.unwrap_or_else(|| self.widen(args[1].span.clone()).end);
                (NodeKind::Index, start..end)
            }
            None => {
                let receiver = target.as_ref().map(|t| self.widen(t.span.clone()).start);
                let span = own
                    .filter(|&i| self.tokens[i].tok == Tok::LParen)
                    .map_or_else(
                        || hull(target.iter().chain(&args)),
                        |open| self.call_span(open, receiver),
                    );
                (
                    NodeKind::Call {
                        function: call.func_name.clone(),
                        method: target.is_some(),
                    },
                    span,
                )
            }
        };
        Ok(Node {
            kind,
            span: placed.map_or(span, |p| p.span.clone()),
            children: target.into_iter().chain(args).collect(),
        })
    }

    fn comprehension(
        &self,
        c: &ComprehensionExpr,
        own: Option<usize>,
        scope: Option<&Scope>,
        depth: usize,
    ) -> Result<Node, Stop> {
        let open = own.filter(|&i| self.tokens[i].tok == Tok::LParen);
        // A range cel placed at the `(` is its own, and the text's receiver is gone.
        let is_written = |id| {
            open.zip(self.own(id))
                .is_some_and(|(o, r)| self.tokens[r].span.start != self.tokens[o].span.start)
        };
        let range = is_written(c.iter_range.id)
            .then(|| self.node(&c.iter_range, scope, depth))
            .transpose()?;
        let receiver = range.as_ref().map(|r| self.widen(r.span.clone()).start);
        let call = open.map(|i| self.call_span(i, receiver));
        let inner = open.zip(call.clone()).map(|(i, span)| Scope {
            open: self.tokens[i].span.start,
            span,
        });
        let scope = inner.as_ref().or(scope);
        let range = match range {
            Some(range) => range,
            None => self.node(&c.iter_range, scope, depth)?,
        };
        let mut children = vec![range];
        for part in [&c.accu_init, &c.loop_cond, &c.loop_step, &c.result] {
            children.push(self.node(part, scope, depth)?);
        }
        // A macro such as `optMap` keeps its receiver inside the expansion, so the text before
        // the `.` is read from the children too, and the nodes placed at the call follow it.
        let span = call.clone().map_or_else(
            || hull(&children),
            |call| {
                children
                    .iter()
                    .map(|child| &child.span)
                    .filter(|span| !span.is_empty())
                    .fold(call, |all, span| {
                        all.start.min(span.start)..all.end.max(span.end)
                    })
            },
        );
        if let Some(call) = call.filter(|call| *call != span) {
            let mut todo: Vec<&mut Node> = children.iter_mut().collect();
            while let Some(node) = todo.pop() {
                if node.span == call {
                    node.span = span.clone();
                }
                todo.extend(node.children.iter_mut());
            }
        }
        Ok(Node {
            span,
            kind: NodeKind::Comprehension {
                var: c.iter_var.clone(),
                var2: c.iter_var2.clone(),
            },
            children,
        })
    }
}

/// The smallest span that holds every node of `nodes`, empty for none.
fn hull<'n>(nodes: impl IntoIterator<Item = &'n Node>) -> Range<usize> {
    nodes
        .into_iter()
        .map(|n| n.span.clone())
        .reduce(|a, b| a.start.min(b.start)..a.end.max(b.end))
        .unwrap_or(0..0)
}

#[cfg(test)]
mod tests;
