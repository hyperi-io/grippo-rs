// Project:   grippo
// File:      crates/grippo/src/sub/grok/compose.rs
// Purpose:   Typed primitives composed into a parser, with no pattern text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Typed primitives composed into a parser, with no pattern text.
//!
//! A [`Part`] is a literal, a field scanner, a run of characters, a run up to
//! a literal, a choice of literals or an anchor, and parts join with
//! [`Part::then`], [`Part::or`] and [`Part::optional`]. [`Part::build`]
//! returns a [`Grok`] parser that answers exactly as the grok pattern the
//! parts spell, on the same native steps, with the same tier and cost.
//!
//! ```
//! # #[cfg(feature = "compose")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use grippo::compose::{field, literal, until};
//! use grippo::parse::{Fields, Parsed, Parser};
//!
//! let parser = literal("<")
//!     .then(field("NONNEGINT").named("pri"))
//!     .then(literal(">"))
//!     .then(until(" ").named("host"))
//!     .then(field("GREEDYDATA").named("msg"))
//!     .build("compose:pri")?;
//! let mut out = Fields::new();
//! assert_eq!(parser.parse(b"<34>web01 disk full", &mut out)?, Parsed::Done);
//! assert_eq!(out.len(), 3);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "compose"))]
//! # fn main() {}
//! ```

use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange};
use thiserror::Error;

use crate::sub::core::Brief;
use crate::sub::grok::grok::{Grok, GrokBuildError, Library};
use crate::sub::grok::parse::Hint;

/// A set of characters for [`run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chars(ClassUnicode);

impl Chars {
    /// These characters.
    #[must_use]
    pub fn of(chars: &str) -> Self {
        Self(ClassUnicode::new(
            chars.chars().map(|c| ClassUnicodeRange::new(c, c)),
        ))
    }

    /// Every character from `first` to `last`, both included.
    #[must_use]
    pub fn range(first: char, last: char) -> Self {
        Self(ClassUnicode::new([ClassUnicodeRange::new(first, last)]))
    }

    /// Every character but these, a newline included unless it's listed.
    #[must_use]
    pub fn but(chars: &str) -> Self {
        let mut set = Self::of(chars);
        set.0.negate();
        set
    }

    /// The characters in either set.
    #[must_use]
    pub fn or(mut self, other: &Self) -> Self {
        self.0.union(&other.0);
        self
    }
}

/// One primitive, or primitives joined. Build it into a parser with
/// [`Part::build`].
#[derive(Debug, Clone)]
pub struct Part {
    node: Node,
    name: Option<String>,
    hint: Hint,
    /// A method called on a part it doesn't apply to, reported at build.
    misuse: Option<&'static str>,
}

#[derive(Debug, Clone)]
enum Node {
    Literal(String),
    Field(String),
    Run {
        chars: Chars,
        min: usize,
        max: Option<usize>,
    },
    /// A lazy run, then this literal when there is one.
    Until(Option<String>),
    OneOf(Vec<String>),
    Seq(Vec<Part>),
    Or(Vec<Part>),
    Optional(Box<Part>),
    Start,
    End,
}

const fn part(node: Node) -> Part {
    Part {
        node,
        name: None,
        hint: Hint::Text,
        misuse: None,
    }
}

/// This text, exactly.
#[must_use]
pub fn literal(text: impl Into<String>) -> Part {
    part(Node::Literal(text.into()))
}

/// The field scanner `name`, such as `IPV4` or `TIMESTAMP_ISO8601`. The
/// scanners are [`crate::sub::grok::field::FIELDS`], and `SEMVER` with the
/// `semver` feature.
#[must_use]
pub fn field(name: impl Into<String>) -> Part {
    part(Node::Field(name.into()))
}

/// The longest run of `chars`, one or more, after which the rest matches: it
/// gives back characters the next part starts with, as the regex does.
/// [`Part::at_least`] and [`Part::at_most`] change the counts.
#[must_use]
pub const fn run(chars: Chars) -> Part {
    part(Node::Run {
        chars,
        min: 1,
        max: None,
    })
}

/// The shortest run of anything but a newline that ends at `literal` with
/// the rest matching after it, then `literal`. A name captures the run.
#[must_use]
pub fn until(literal: impl Into<String>) -> Part {
    part(Node::Until(Some(literal.into())))
}

/// The shortest run of anything but a newline after which the next part,
/// and the rest, match: grok's `%{DATA}`. Use it where the literal that ends
/// the run follows a choice, and [`until`] everywhere else.
#[must_use]
pub const fn until_next() -> Part {
    part(Node::Until(None))
}

/// The first of these literals that matches, in the order given.
#[must_use]
pub fn one_of<I>(literals: I) -> Part
where
    I: IntoIterator,
    I::Item: Into<String>,
{
    part(Node::OneOf(literals.into_iter().map(Into::into).collect()))
}

/// The start of the input. A part with no `start` matches anywhere in it,
/// and the earliest match wins.
#[must_use]
pub const fn start() -> Part {
    part(Node::Start)
}

/// The end of the input.
#[must_use]
pub const fn end() -> Part {
    part(Node::End)
}

impl Part {
    /// This part, then `next`.
    #[must_use]
    pub fn then(self, next: Self) -> Self {
        let mut parts = self.members(Join::Seq);
        parts.extend(next.members(Join::Seq));
        part(Node::Seq(parts))
    }

    /// This part, or else `other` where this one doesn't match.
    #[must_use]
    pub fn or(self, other: Self) -> Self {
        let mut parts = self.members(Join::Or);
        parts.extend(other.members(Join::Or));
        part(Node::Or(parts))
    }

    /// This part where it matches, else nothing. A field inside one that
    /// didn't match isn't written.
    #[must_use]
    pub fn optional(self) -> Self {
        part(Node::Optional(Box::new(self)))
    }

    /// Write what this part matched as the field `name`. `a.b` is a nested
    /// name, as grok's `[a][b]` is.
    #[must_use]
    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Hint the named field's value as `hint`: `Text`, `Int`, `Float` or
    /// `Bool`, as grok's `:int`, `:float` and `:boolean` suffixes do.
    #[must_use]
    pub const fn typed(mut self, hint: Hint) -> Self {
        self.hint = hint;
        self
    }

    /// A [`run`] of at least `count` characters.
    #[must_use]
    pub const fn at_least(mut self, count: usize) -> Self {
        match &mut self.node {
            Node::Run { min, .. } => *min = count,
            _ => self.misuse = Some("at_least on a part that isn't a run"),
        }
        self
    }

    /// A [`run`] of at most `count` characters.
    #[must_use]
    pub const fn at_most(mut self, count: usize) -> Self {
        match &mut self.node {
            Node::Run { max, .. } => *max = Some(count),
            _ => self.misuse = Some("at_most on a part that isn't a run"),
        }
        self
    }

    /// The parser for these parts, registered as `name`, such as
    /// `compose:access`.
    ///
    /// # Errors
    ///
    /// [`ComposeError`] for an unknown field scanner, a field name grok can't
    /// write, a named part or a whole parser that matches nothing, or a
    /// method on a part it doesn't apply to.
    pub fn build(&self, name: impl Into<String>) -> Result<Grok, ComposeError> {
        let mut speller = Speller {
            aliases: Library::empty(),
            count: 0,
        };
        let mut pattern = String::new();
        speller.part(self, &mut pattern)?;
        filled(&pattern)?;
        Ok(Grok::builder(name)
            .pattern(pattern)
            .aliases(speller.aliases)
            .build()?)
    }

    /// A part with no name, no hint and no misuse adds nothing of its own
    /// when it joins another of its kind.
    fn plain(&self) -> bool {
        self.name.is_none() && self.hint == Hint::Text && self.misuse.is_none()
    }

    /// The parts this one adds to a join of `kind`.
    fn members(mut self, kind: Join) -> Vec<Self> {
        if self.plain() {
            match (&mut self.node, kind) {
                (Node::Seq(parts), Join::Seq) | (Node::Or(parts), Join::Or) => {
                    return std::mem::take(parts);
                }
                _ => {}
            }
        }
        vec![self]
    }
}

#[derive(Debug, Clone, Copy)]
enum Join {
    Seq,
    Or,
}

/// Why parts didn't build into a parser.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ComposeError {
    /// [`field`] named no field scanner.
    #[error("no field scanner is named {:?}", Brief(.0))]
    UnknownField(String),
    /// A field name that's empty, or holds `:`, `{`, `}`, `=`, `%` or a
    /// control character, which grok can't write.
    #[error("{:?} can't be a field name", Brief(.0))]
    Name(String),
    /// Parts that can't make a parser, and why.
    #[error("{0}")]
    Shape(&'static str),
    /// The pattern the parts spell didn't build.
    #[error(transparent)]
    Build(#[from] GrokBuildError),
}

/// Writes parts as the grok pattern they mean, each named part with no
/// scanner of its own as an alias.
struct Speller {
    aliases: Library,
    count: usize,
}

impl Speller {
    fn part(&mut self, p: &Part, out: &mut String) -> Result<(), ComposeError> {
        if let Some(misuse) = p.misuse {
            return Err(ComposeError::Shape(misuse));
        }
        let capture = match &p.name {
            Some(name) => Some((checked(name)?, suffix(p.hint)?)),
            None if p.hint == Hint::Text => None,
            None => return Err(ComposeError::Shape("a hint with no name")),
        };
        match (&p.node, capture) {
            (Node::Field(name), capture) => scanner(name, capture, out),
            (Node::Until(literal), capture) => lazy_until(literal.as_deref(), capture, out),
            (Node::Start | Node::End, Some(_)) => Err(ComposeError::Shape("a name on an anchor")),
            (node, None) => self.node(node, out),
            (node, Some(capture)) => {
                let mut definition = String::new();
                self.node(node, &mut definition)?;
                filled(&definition)?;
                let alias = format!("_{}", self.count);
                self.count += 1;
                reference(&alias, Some(capture), out);
                self.aliases.add(alias, definition);
                Ok(())
            }
        }
    }

    fn node(&mut self, node: &Node, out: &mut String) -> Result<(), ComposeError> {
        match node {
            Node::Field(name) => scanner(name, None, out)?,
            Node::Until(literal) => lazy_until(literal.as_deref(), None, out)?,
            Node::Literal(text) => out.push_str(&regex_syntax::escape(text)),
            Node::Run { chars, min, max } => {
                class(chars, out)?;
                quantifier(*min, *max, out)?;
            }
            Node::OneOf(literals) => {
                if literals.is_empty() {
                    return Err(ComposeError::Shape("one_of with no literals"));
                }
                out.push_str("(?:");
                for (i, literal) in literals.iter().enumerate() {
                    if i > 0 {
                        out.push('|');
                    }
                    out.push_str(&regex_syntax::escape(literal));
                }
                out.push(')');
            }
            Node::Seq(parts) => {
                for p in parts {
                    self.part(p, out)?;
                }
            }
            Node::Or(parts) => {
                out.push_str("(?:");
                for (i, p) in parts.iter().enumerate() {
                    if i > 0 {
                        out.push('|');
                    }
                    self.part(p, out)?;
                }
                out.push(')');
            }
            Node::Optional(inner) => {
                out.push_str("(?:");
                self.part(inner, out)?;
                out.push_str(")?");
            }
            Node::Start => out.push('^'),
            Node::End => out.push('$'),
        }
        Ok(())
    }
}

/// A field name and the grok suffix of its hint.
type Capture<'p> = (&'p str, Option<&'static str>);

/// The field scanner `name`, as a reference.
fn scanner(name: &str, capture: Option<Capture<'_>>, out: &mut String) -> Result<(), ComposeError> {
    if crate::sub::grok::field::field(name).is_none() {
        return Err(ComposeError::UnknownField(name.to_owned()));
    }
    reference(name, capture, out);
    Ok(())
}

/// `%{DATA}`, then `literal` when there is one, which grok lowers to a lazy
/// run up to it.
fn lazy_until(
    literal: Option<&str>,
    capture: Option<Capture<'_>>,
    out: &mut String,
) -> Result<(), ComposeError> {
    if literal == Some("") {
        return Err(ComposeError::Shape("an until with an empty literal"));
    }
    reference("DATA", capture, out);
    if let Some(literal) = literal {
        out.push_str(&regex_syntax::escape(literal));
    }
    Ok(())
}

/// `%{NAME}`, or `%{NAME:field}` with the hint's suffix.
fn reference(name: &str, capture: Option<Capture<'_>>, out: &mut String) {
    out.push_str("%{");
    out.push_str(name);
    if let Some((field, suffix)) = capture {
        out.push(':');
        out.push_str(field);
        if let Some(suffix) = suffix {
            out.push(':');
            out.push_str(suffix);
        }
    }
    out.push('}');
}

/// An error where the parts spell no more than empty groups.
fn filled(pattern: &str) -> Result<(), ComposeError> {
    // Text is escaped, so a bare `|`, `)` or `?` groups or repeats it alone.
    let groups = |b| matches!(b, b'|' | b')' | b'?');
    if pattern.replace("(?:", "").bytes().all(groups) {
        return Err(ComposeError::Shape("a part that matches nothing"));
    }
    Ok(())
}

/// `name`, when grok can write it as a field name.
fn checked(name: &str) -> Result<&str, ComposeError> {
    let bad = |c: char| c.is_control() || matches!(c, ':' | '{' | '}' | '=' | '%');
    if name.is_empty() || name.contains(bad) {
        return Err(ComposeError::Name(name.to_owned()));
    }
    Ok(name)
}

/// The grok suffix for `hint`, `None` for text.
const fn suffix(hint: Hint) -> Result<Option<&'static str>, ComposeError> {
    match hint {
        Hint::Text => Ok(None),
        Hint::Int => Ok(Some("int")),
        Hint::Float => Ok(Some("float")),
        Hint::Bool => Ok(Some("boolean")),
        _ => Err(ComposeError::Shape(
            "a hint grok can't write: only Text, Int, Float and Bool",
        )),
    }
}

/// `chars` as a bracket class, every character as a hex escape.
fn class(chars: &Chars, out: &mut String) -> Result<(), ComposeError> {
    use std::fmt::Write as _;
    let ranges = chars.0.ranges();
    if ranges.is_empty() {
        return Err(ComposeError::Shape("a run of an empty set"));
    }
    out.push('[');
    for r in ranges {
        let (first, last) = (u32::from(r.start()), u32::from(r.end()));
        // Writing to a String can't fail.
        let _ = if first == last {
            write!(out, "\\x{{{first:X}}}")
        } else {
            write!(out, "\\x{{{first:X}}}-\\x{{{last:X}}}")
        };
    }
    out.push(']');
    Ok(())
}

/// The repetition a run of `min` to `max` characters is written with.
fn quantifier(min: usize, max: Option<usize>, out: &mut String) -> Result<(), ComposeError> {
    use std::fmt::Write as _;
    // Writing to a String can't fail.
    let _ = match (min, max) {
        (_, Some(0)) => return Err(ComposeError::Shape("a run of at most 0")),
        (min, Some(max)) if max < min => {
            return Err(ComposeError::Shape(
                "a run whose at_most is below its at_least",
            ));
        }
        (1, Some(1)) => Ok(()),
        (0, Some(1)) => out.write_char('?'),
        (0, None) => out.write_char('*'),
        (1, None) => out.write_char('+'),
        (min, None) => write!(out, "{{{min},}}"),
        (min, Some(max)) if min == max => write!(out, "{{{min}}}"),
        (min, Some(max)) => write!(out, "{{{min},{max}}}"),
    };
    Ok(())
}

#[cfg(test)]
mod tests;
