// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/valued.rs
// Purpose:   CEL value expressions lowered: ternaries, sums, fields and literals
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A CEL expression that gives a value rather than a filter's answer, such as
//! `risk_score > 80 ? "high" : "low"` or `bytes_in + bytes_out`.

use std::borrow::Cow;
use std::fmt;

use crate::sub::core::Value;

use crate::sub::expr::record::{Json, Miss, ReadsBuilder, Record, Stage};

#[cfg(feature = "expr-cel")]
use super::fallback::CelProgram;
use super::lex::{self, Lexed};
use super::parse::{self, Lit, RefusalError};
#[cfg(not(feature = "expr-cel"))]
use super::program::no_cel;
use super::program::{
    At, Engine, FRAME, Fallback, Frame, Lower, MAX_FIELDS, Options, Outcome, Program, Roots,
    with_parse_errors,
};
use super::value::{EvalError, read_error};

/// A CEL value expression lowered to the checks and reads a filter uses.
#[derive(Debug)]
pub struct ValueProgram {
    filter: Program,
    root: Node,
    /// The interpreter that runs the text in place of `root`.
    #[cfg(feature = "expr-cel")]
    cel: Option<Box<CelProgram>>,
}

#[derive(Debug)]
enum Node {
    Pred(super::program::Node),
    Cond(super::program::Node, Box<Self>, Box<Self>),
    Add(Vec<Self>),
    Lit(Lit),
    Field(usize),
}

impl ValueProgram {
    /// Lowers `text`, or returns the first form outside the lowered subset:
    /// a ternary over a filter, `+` over fields and literals, a field, or a
    /// literal.
    ///
    /// # Errors
    ///
    /// A [`RefusalError`] naming the form, so the caller can run its interpreter.
    pub fn compile(text: &str) -> Result<Self, RefusalError> {
        Self::compile_with(text, &Options::default())
    }

    /// [`ValueProgram::compile`] with `options`. Under [`Fallback::Cel`],
    /// text outside the lowered subset runs on cel.
    ///
    /// # Errors
    ///
    /// A [`RefusalError`] naming the form, so the caller can run its interpreter.
    /// Under [`Fallback::Cel`] it means the text is malformed or over a
    /// limit, cel can't compile it either, it calls `matches()` without
    /// `Options::allow_regex`, or the `expr-cel` feature is off.
    pub fn compile_with(text: &str, options: &Options) -> Result<Self, RefusalError> {
        let lexed = lex::lex(text);
        match (options.fallback, Self::lower(&lexed, options)) {
            (Fallback::Cel, Err(lowered)) if lowered.cel_runs() => {
                Self::cel(&lexed, options, lowered)
            }
            (_, lowered) => lowered.map_err(|r| with_parse_errors(text, options, r)),
        }
    }

    #[cfg(feature = "expr-cel")]
    fn cel(lexed: &Lexed<'_>, options: &Options, _: RefusalError) -> Result<Self, RefusalError> {
        CelProgram::compile(lexed, options).map(|cel| Self::from_cel(cel, options))
    }

    #[cfg(not(feature = "expr-cel"))]
    fn cel(lexed: &Lexed<'_>, _: &Options, lowered: RefusalError) -> Result<Self, RefusalError> {
        Err(no_cel(lexed.text, lowered))
    }

    fn lower(lexed: &Lexed<'_>, options: &Options) -> Result<Self, RefusalError> {
        let ast = parse::parse_value(lexed)?;
        let mut lower = Lower::new(options, lexed.text.len(), MAX_FIELDS);
        let root = node(&mut lower, ast)?;
        Ok(Self {
            filter: Program::from_lower(lower),
            root,
            #[cfg(feature = "expr-cel")]
            cel: None,
        })
    }

    #[cfg(feature = "expr-cel")]
    fn from_cel(cel: CelProgram, options: &Options) -> Self {
        Self {
            filter: Program::from_lower(Lower::new(options, 0, MAX_FIELDS)),
            root: Node::Lit(Lit::Null),
            cel: Some(Box::new(cel)),
        }
    }

    /// Text cel runs whole, never lowered, so a test holds both engines to
    /// one answer.
    #[cfg(all(test, feature = "expr-cel"))]
    pub(super) fn compile_cel(text: &str, options: &Options) -> Result<Self, RefusalError> {
        CelProgram::compile(&lex::lex(text), options).map(|cel| Self::from_cel(cel, options))
    }

    /// Which engine runs this expression.
    #[must_use]
    pub const fn engine(&self) -> Engine {
        #[cfg(feature = "expr-cel")]
        if self.cel.is_some() {
            return Engine::Cel;
        }
        Engine::Lowered
    }

    /// Each field path the expression reads, as [`Program::reads`] lists
    /// them.
    pub fn reads(&self) -> impl ExactSizeIterator<Item = &[String]> {
        #[cfg(feature = "expr-cel")]
        if let Some(cel) = &self.cel {
            return cel.reads.reads();
        }
        self.filter.reads()
    }

    /// The expression's value on the JSON record `json`, or the error cel
    /// would raise. The value borrows from the expression's literals and
    /// from `json`, so it lives as long as the shorter of the two.
    ///
    /// # Errors
    ///
    /// The [`EvalError`] of the first error the evaluation meets. A result
    /// [`Value`] can't hold is one too: [`EvalError::OutOfRange`] for a NaN
    /// or an infinity inside a list or a map, [`EvalError::DuplicateKey`]
    /// for a map whose keys spell one JSON key twice, and
    /// [`EvalError::TypeMismatch`] for a type JSON doesn't have, such as
    /// bytes, a timestamp or a duration.
    pub fn eval<'a>(&'a self, json: &'a [u8]) -> Result<Value<'a>, EvalError> {
        self.eval_record(Json::new(Json::without_bom(json)))
    }

    /// [`ValueProgram::eval`] over `record`: raw JSON, a raw line or the
    /// fields a parser chain wrote. The value borrows from the expression and
    /// from what `record` reads.
    ///
    /// # Errors
    ///
    /// As [`ValueProgram::eval`].
    pub fn eval_record<'a, R: Record<'a>>(&'a self, record: R) -> Result<Value<'a>, EvalError> {
        if self.filter.torn(record) {
            return Err(EvalError::Malformed);
        }
        #[cfg(feature = "expr-cel")]
        if let Some(cel) = &self.cel {
            return cel.value(record);
        }
        let mut frame = [None; FRAME];
        self.filter.prefill(record, &mut frame);
        self.value(&self.root, &mut { record }, &mut frame)
    }

    /// [`ValueProgram::compile_with`], with every path it reads added to
    /// `builder`, as [`Program::compile_in`] adds a filter's.
    ///
    /// # Errors
    ///
    /// As [`ValueProgram::compile_with`].
    pub fn compile_in(
        text: &str,
        options: &Options,
        builder: &mut ReadsBuilder,
    ) -> Result<Self, RefusalError> {
        let mut program = Self::compile_with(text, options)?;
        program.filter.share(builder);
        Ok(program)
    }

    /// [`ValueProgram::eval`] over the record `stage` reads, its fields read
    /// through the stage, as [`Program::eval_in`] reads a filter's.
    ///
    /// # Errors
    ///
    /// As [`ValueProgram::eval`].
    pub fn eval_in<'a, R: Record<'a>>(
        &'a self,
        stage: &mut Stage<'_, 'a, R>,
    ) -> Result<Value<'a>, EvalError> {
        let record = stage.record();
        if self.filter.torn(record) {
            return Err(EvalError::Malformed);
        }
        let Some(mut stage) = self.filter.staged(stage) else {
            return self.eval_record(record);
        };
        let mut frame = [None; FRAME];
        self.filter.fill_staged(&mut stage, &mut frame);
        self.value(&self.root, &mut stage, &mut frame)
    }

    fn value<'a, S: Roots<'a>>(
        &'a self,
        n: &'a Node,
        record: &mut S,
        frame: &mut Frame<At<'a, S>>,
    ) -> Result<Value<'a>, EvalError> {
        match n {
            Node::Pred(p) => match self.filter.node(p, record, frame) {
                Outcome::True => Ok(Value::Bool(true)),
                Outcome::False => Ok(Value::Bool(false)),
                Outcome::Error(kind) => Err(kind),
            },
            Node::Cond(c, then, other) => match self.filter.node(c, record, frame) {
                Outcome::True => self.value(then, record, frame),
                Outcome::False => self.value(other, record, frame),
                Outcome::Error(kind) => Err(kind),
            },
            Node::Lit(lit) => Ok(literal(lit)),
            Node::Field(slot) => {
                let at = self.filter.resolve(*slot, record, frame)?;
                let record = record.record();
                match record.value(at) {
                    // A layer's whole record has no value: its text is read as
                    // the fallback reads it.
                    Err(Miss::Refused) => container(record.text(at).map_err(read_error)?),
                    read => read.map_err(read_error),
                }
            }
            Node::Add(terms) => {
                let mut terms = terms.iter();
                let Some(first) = terms.next() else {
                    return Err(EvalError::TypeMismatch);
                };
                let mut sum = self.value(first, record, frame)?;
                for t in terms {
                    sum = add(sum, self.value(t, record, frame)?)?;
                }
                Ok(sum)
            }
        }
    }
}

/// `text` as a list or an object when it's one in JSON, else `Malformed`.
fn container(text: Cow<'_, str>) -> Result<Value<'_>, EvalError> {
    if serde_json::from_str::<&serde_json::value::RawValue>(&text).is_err() {
        return Err(EvalError::Malformed);
    }
    match text.trim_start().as_bytes().first() {
        Some(b'{') => Ok(Value::Map(text)),
        Some(b'[') => Ok(Value::List(text)),
        _ => Err(EvalError::Malformed),
    }
}

fn literal(lit: &Lit) -> Value<'_> {
    match lit {
        Lit::Str(s) => Value::Str(Cow::Borrowed(s)),
        Lit::Int(n) => Value::Int(*n),
        Lit::Uint(n) => Value::UInt(*n),
        Lit::Double(n) => Value::Float(*n),
        Lit::Bool(b) => Value::Bool(*b),
        Lit::Null => Value::Null,
    }
}

/// cel's `+`: each type adds only its own, ints and uints checked.
fn add<'a>(a: Value<'a>, b: Value<'a>) -> Result<Value<'a>, EvalError> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => {
            x.checked_add(y).map(Value::Int).ok_or(EvalError::Overflow)
        }
        (Value::UInt(x), Value::UInt(y)) => {
            x.checked_add(y).map(Value::UInt).ok_or(EvalError::Overflow)
        }
        (Value::Float(x), Value::Float(y)) => Ok(Value::Float(x + y)),
        (Value::Str(x), Value::Str(y)) => Ok(Value::Str(Cow::Owned(x.into_owned() + &y))),
        (Value::List(x), Value::List(y)) => Ok(Value::List(Cow::Owned(concat_arrays(&x, &y)))),
        _ => Err(EvalError::TypeMismatch),
    }
}

/// Two JSON arrays' text as one array.
fn concat_arrays(a: &str, b: &str) -> String {
    let inner = |s: &str| {
        s.trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    let (x, y) = (inner(a), inner(b));
    match (x.is_empty(), y.is_empty()) {
        (true, _) => format!("[{y}]"),
        (_, true) => format!("[{x}]"),
        _ => format!("[{x},{y}]"),
    }
}

impl fmt::Display for ValueProgram {
    /// One line: the tree, a filter as [`Program`] writes it, or `cel(...)`
    /// around the text the fallback runs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(feature = "expr-cel")]
        if let Some(cel) = &self.cel {
            return write!(f, "{cel}");
        }
        self.write_node(&self.root, f)
    }
}

impl ValueProgram {
    fn write_node(&self, n: &Node, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match n {
            Node::Pred(p) => self.filter.write_node(p, f),
            Node::Cond(c, then, other) => {
                f.write_str("cond(")?;
                self.filter.write_node(c, f)?;
                f.write_str(", ")?;
                self.write_node(then, f)?;
                f.write_str(", ")?;
                self.write_node(other, f)?;
                f.write_str(")")
            }
            Node::Add(terms) => {
                f.write_str("add(")?;
                for (i, t) in terms.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    self.write_node(t, f)?;
                }
                f.write_str(")")
            }
            Node::Lit(lit) => write!(f, "{lit:?}"),
            Node::Field(slot) => f.write_str(&self.filter.path(*slot)),
        }
    }
}

fn node(lower: &mut Lower, v: parse::Value) -> Result<Node, RefusalError> {
    Ok(match v {
        parse::Value::Pred(ast) => Node::Pred(lower.node(ast)?),
        parse::Value::Cond(c, then, other) => Node::Cond(
            lower.node(c)?,
            Box::new(node(lower, *then)?),
            Box::new(node(lower, *other)?),
        ),
        parse::Value::Add(terms) => Node::Add(
            terms
                .into_iter()
                .map(|t| node(lower, t))
                .collect::<Result<_, _>>()?,
        ),
        parse::Value::Lit(lit) => Node::Lit(lit),
        parse::Value::Field(path) => Node::Field(lower.read(&path)?),
    })
}
