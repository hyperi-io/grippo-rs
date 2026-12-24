// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/tree.rs
// Purpose:   The field writer the tree-shaped formats share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Writes a document of maps, lists and scalars as `ndjson` writes a JSON
//! record: a nested key joins its parents with `.`, a list of two or more
//! scalars writes each element under its own key, and a key holding `.`, `[`,
//! `]` or `"` is quoted. Any other list below the root, and an empty map below
//! it, is one JSON field, since names alone can't keep its elements apart.
//!
//! It holds the bounds `ndjson` holds: 64 containers deep, the root counted,
//! and the name bytes a record writes. A document that fails anywhere leaves
//! the sink as it was.

#[cfg(any(feature = "format-msgpack", feature = "format-protobuf"))]
use std::borrow::Cow;

use super::NameBudget;
use crate::sub::core::escape::push_quoted_lossy;
use crate::sub::core::number::{Number, NumberText, number_from_hint};
use crate::sub::core::path::first_key;
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Scope, SinkMark};

/// Containers a document may nest, the root counted as the first.
pub const MAX_DEPTH: usize = 64;

/// The room a JSON field asks the sink's buffer for before its text is known.
const JSON_ROOM: usize = 128;

/// Whether the list `items` is written element by element: it holds two or
/// more, and `scalar` says each is a scalar that isn't `null`.
pub fn each_scalar<T>(items: &[T], scalar: impl Fn(&T) -> bool) -> bool {
    items.len() >= 2 && items.iter().all(scalar)
}

/// A document's walk into a sink. Each value call takes the name part its
/// value goes under, from `path::key_part`, or `None` for an element of a
/// list at the root, which writes no field.
pub struct Tree<'s, 'a> {
    out: &'s mut dyn FieldSink<'a>,
    /// The document walked, which an error's offset counts from.
    #[cfg_attr(
        not(feature = "format-msgpack"),
        allow(dead_code, reason = "read for a MessagePack key")
    )]
    pub input: &'s [u8],
    mark: SinkMark,
    /// Containers open, the root counted.
    depth: usize,
    /// Bytes of the prefixes this walk has pushed.
    prefix: usize,
    names: NameBudget,
    /// The JSON text a list or map is written as, while one is.
    text: Option<Text<'s>>,
}

/// The container a [`Text`] has open: whether it holds a value, so the next
/// follows a `,`, and whether it is a map, whose values go under their names.
#[derive(Clone, Copy)]
struct Open {
    started: bool,
    keyed: bool,
}

/// JSON text written into the sink's buffer as a document is walked.
struct Text<'b> {
    buf: &'b mut Vec<u8>,
    numbers: NumberText,
    within: Open,
}

impl<'b> Text<'b> {
    const fn new(buf: &'b mut Vec<u8>) -> Self {
        Self {
            buf,
            numbers: NumberText::new(),
            within: Open {
                started: false,
                keyed: false,
            },
        }
    }

    /// Start a value: the `,` after the one before it and, in a map, its key.
    /// A name `key_part` quoted is already the key's JSON string.
    fn begin(&mut self, name: Option<&str>) {
        if std::mem::replace(&mut self.within.started, true) {
            self.buf.push(b',');
        }
        let Some(name) = name.filter(|_| self.within.keyed) else {
            return;
        };
        let quoted = name
            .strip_prefix("[\"")
            .and_then(|rest| rest.strip_suffix("\"]"))
            .and_then(|_| name.get(1..name.len() - 1));
        match quoted {
            // `key_part` writes a control byte as `\u00xx`, where a JSON string has `\n` and the like.
            Some(key) if key.contains('\\') => {
                push_quoted_lossy(self.buf, first_key(name).0.as_bytes());
            }
            Some(key) => self.buf.extend_from_slice(key.as_bytes()),
            None => push_quoted_lossy(self.buf, name.as_bytes()),
        }
        self.buf.push(b':');
    }

    /// A scalar the walk read as `hint`: a number as its number, `true` and
    /// `false` as they are, and everything else as a string.
    #[inline(never)]
    fn scalar(&mut self, name: Option<&str>, bytes: &[u8], hint: Hint) {
        self.begin(name);
        match hint {
            Hint::Json => self.buf.extend_from_slice(bytes),
            Hint::Bool if matches!(bytes, b"true" | b"false") => {
                self.buf.extend_from_slice(bytes);
            }
            _ => match number_from_hint(bytes, hint) {
                Some(number) => self.buf.extend_from_slice(self.numbers.write(number)),
                None => push_quoted_lossy(self.buf, bytes),
            },
        }
    }

    /// [`Self::scalar`] of a value the walk owns, which it drops here so the
    /// caller keeps no drop of its own.
    #[inline(never)]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the drop of the value stays out of the inlined Tree::scalar"
    )]
    fn value(&mut self, name: Option<&str>, value: FieldValue<'_>) {
        self.scalar(name, &value.bytes, value.hint);
    }

    #[inline(never)]
    fn number(&mut self, name: Option<&str>, number: Number) {
        self.begin(name);
        self.buf.extend_from_slice(self.numbers.write(number));
    }

    /// `number` as a string, as protobuf's JSON mapping writes a 64-bit integer.
    #[cfg(feature = "format-protobuf")]
    #[inline(never)]
    fn string_number(&mut self, name: Option<&str>, number: Number) {
        self.begin(name);
        self.buf.push(b'"');
        self.buf.extend_from_slice(self.numbers.write(number));
        self.buf.push(b'"');
    }

    /// The string `fill` appends, which needs no JSON escape.
    #[cfg(any(feature = "format-toml", feature = "format-protobuf"))]
    #[inline(never)]
    fn with(&mut self, name: Option<&str>, fill: &mut dyn FnMut(&mut Vec<u8>)) {
        self.begin(name);
        self.buf.push(b'"');
        let start = self.buf.len();
        fill(self.buf);
        debug_assert!(
            self.buf[start..]
                .iter()
                .all(|b| b.is_ascii() && !b.is_ascii_control() && !matches!(b, b'"' | b'\\')),
            "text that needs escaping"
        );
        self.buf.push(b'"');
    }

    #[cfg(any(feature = "format-yaml", feature = "format-msgpack"))]
    #[inline(never)]
    fn null(&mut self, name: Option<&str>) {
        self.begin(name);
        self.buf.extend_from_slice(b"null");
    }

    /// Open a container with the `bracket` byte under `name`, giving back what
    /// it was inside.
    #[inline(never)]
    fn open(&mut self, name: Option<&str>, bracket: u8, keyed: bool) -> Open {
        self.begin(name);
        self.buf.push(bracket);
        std::mem::replace(
            &mut self.within,
            Open {
                started: false,
                keyed,
            },
        )
    }

    /// Close the container opened last with the `bracket` byte, back inside `outer`.
    fn close(&mut self, outer: Open, bracket: u8) {
        self.buf.push(bracket);
        self.within = outer;
    }
}

/// The sink of a walk that writes text, which gets no field.
struct Discard;

impl<'a> FieldSink<'a> for Discard {
    fn field(&mut self, _name: &str, _value: FieldValue<'a>) {}

    fn push_prefix(&mut self, _prefix: &str) {}

    fn pop_prefix(&mut self) {}

    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }

    fn rollback(&mut self, _mark: SinkMark) {}
}

impl<'s, 'a> Tree<'s, 'a> {
    /// A walk of `input` into `out`.
    pub fn new(out: &'s mut dyn FieldSink<'a>, input: &'s [u8]) -> Self {
        let mark = out.mark();
        Self {
            out,
            input,
            mark,
            depth: 0,
            prefix: 0,
            names: NameBudget::new(input.len()),
            text: None,
        }
    }

    /// The binary value `bytes` as a field holds it. The text of a list or map holds no raw bytes,
    /// so there one that isn't UTF-8 is base64, as protobuf's JSON mapping writes it.
    #[cfg(any(feature = "format-msgpack", feature = "format-protobuf"))]
    pub fn binary<'b>(&self, bytes: &'b [u8]) -> Cow<'b, [u8]> {
        use base64::Engine as _;
        if self.text.is_none() || std::str::from_utf8(bytes).is_ok() {
            return Cow::Borrowed(bytes);
        }
        let text = base64::engine::general_purpose::STANDARD.encode(bytes);
        Cow::Owned(text.into_bytes())
    }

    /// The bytes `name` adds to the prefix it sits under. A quoted name takes the `.` before it.
    fn width(&self, name: &str) -> usize {
        name.len() - usize::from(self.prefix > 0 && name.starts_with("[\""))
    }

    /// `name`, charged to the name budget with the prefix it sits under.
    fn charged<'n>(&mut self, name: Option<&'n str>) -> Result<Option<&'n str>, ParseError> {
        match name {
            Some(name) if !self.names.charge(self.prefix + self.width(name)) => {
                Err(ParseError::Limit {
                    what: "field names longer in total than the document allows",
                })
            }
            _ => Ok(name),
        }
    }

    /// Write `value` under `name`.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[inline]
    pub fn scalar(&mut self, name: Option<&str>, value: FieldValue<'a>) -> Result<(), ParseError> {
        if let Some(text) = &mut self.text {
            text.value(name, value);
        } else if let Some(name) = self.charged(name)? {
            self.out.field(name, value);
        }
        Ok(())
    }

    /// Write `number` under `name`, held as a number.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[inline]
    pub fn number(&mut self, name: Option<&str>, number: Number) -> Result<(), ParseError> {
        if let Some(text) = &mut self.text {
            text.number(name, number);
        } else if let Some(name) = self.charged(name)? {
            self.out.number(name, number);
        }
        Ok(())
    }

    /// Write `f` under `name`: a number, or an infinity or NaN as its text.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(any(
        feature = "format-yaml",
        feature = "format-msgpack",
        feature = "format-protobuf"
    ))]
    pub fn float(&mut self, name: Option<&str>, f: f64) -> Result<(), ParseError> {
        if f.is_finite() {
            self.number(name, Number::Float(f))
        } else {
            let text = f.to_string().into_bytes();
            self.scalar(name, FieldValue::owned(text, Hint::Text))
        }
    }

    /// Write the 64-bit integer `number` under `name`: a number, and in the
    /// text of a list or map the string protobuf's JSON mapping writes it as.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(feature = "format-protobuf")]
    #[inline]
    pub fn wide_number(&mut self, name: Option<&str>, number: Number) -> Result<(), ParseError> {
        if let Some(text) = &mut self.text {
            text.string_number(name, number);
            Ok(())
        } else {
            self.number(name, number)
        }
    }

    /// Write `bytes` under `name`, which the sink copies if it keeps it.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(any(feature = "format-toml", feature = "format-protobuf"))]
    #[inline]
    pub fn copy(&mut self, name: Option<&str>, bytes: &[u8], hint: Hint) -> Result<(), ParseError> {
        if let Some(text) = &mut self.text {
            text.scalar(name, bytes, hint);
        } else if let Some(name) = self.charged(name)? {
            self.out.field_copy(name, bytes, hint);
        }
        Ok(())
    }

    /// Write the value `fill` appends to the sink's buffer under `name`. In
    /// the text of a list or map the value is a string, so what `fill` appends
    /// needs no JSON escape.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(any(feature = "format-toml", feature = "format-protobuf"))]
    #[inline]
    pub fn with(
        &mut self,
        name: Option<&str>,
        hint: Hint,
        len_hint: usize,
        fill: &mut dyn FnMut(&mut Vec<u8>),
    ) -> Result<(), ParseError> {
        if let Some(text) = &mut self.text {
            text.with(name, fill);
        } else if let Some(name) = self.charged(name)? {
            self.out.field_with(name, hint, len_hint, fill);
        }
        Ok(())
    }

    /// A `null` value under `name`, which a field doesn't write and the text
    /// of a list or map does.
    #[cfg(any(feature = "format-yaml", feature = "format-msgpack"))]
    #[inline]
    pub fn null(&mut self, name: Option<&str>) {
        if let Some(text) = &mut self.text {
            text.null(name);
        }
    }

    /// Write a map with no entry, `{}`, as one JSON field under `name`.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past [`MAX_DEPTH`] or the name budget.
    pub fn empty_map(&mut self, name: Option<&str>) -> Result<(), ParseError> {
        self.deeper(|tree| tree.scalar(name, FieldValue::borrowed(b"{}", Hint::Json)))
    }

    /// Run `body` one container deeper.
    fn deeper(
        &mut self,
        body: impl FnOnce(&mut Self) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        if self.depth >= MAX_DEPTH {
            return Err(ParseError::Limit {
                what: "a document nested deeper than 64 levels",
            });
        }
        self.depth += 1;
        let result = body(self);
        self.depth -= 1;
        result
    }

    /// Run `body` for a list of the text being written, between `[` and `]`.
    #[inline(never)]
    fn text_list(
        &mut self,
        name: Option<&str>,
        body: impl FnOnce(&mut Self) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        let outer = self.text.as_mut().map(|text| text.open(name, b'[', false));
        let result = body(self);
        if let (Some(text), Some(outer)) = (&mut self.text, outer) {
            text.close(outer, b']');
        }
        result
    }

    /// Run `body` for a map under `name`: its entries' names join `name` with
    /// `.`, and every prefix it pushes is popped whatever `body` returns. In
    /// the text of a list or map it is an object.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past [`MAX_DEPTH`], or `body`'s error.
    pub fn map(
        &mut self,
        name: Option<&str>,
        body: impl FnOnce(&mut Self) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        self.deeper(|tree| {
            let prefix = tree.prefix;
            let outer = tree.enter_map(name);
            let result = body(tree);
            tree.leave_map(name, outer);
            tree.prefix = prefix;
            result
        })
    }

    /// Open the map `name` holds: an object in the text of a list or map, whose
    /// outer container it gives back, and else the prefix its entries go under.
    fn enter_map(&mut self, name: Option<&str>) -> Option<Open> {
        if let Some(text) = &mut self.text {
            return Some(text.open(name, b'{', true));
        }
        if let Some(name) = name {
            self.out.push_scope(name, Scope::First);
            self.prefix += self.width(name) + 1;
        }
        None
    }

    /// Undo [`Self::enter_map`], `outer` being what it gave back.
    fn leave_map(&mut self, name: Option<&str>, outer: Option<Open>) {
        if let (Some(text), Some(outer)) = (&mut self.text, outer) {
            text.close(outer, b'}');
        } else if name.is_some() {
            self.out.pop_scope();
        }
    }

    /// Run `body` for a list under `name`: each element goes under the list's
    /// own name when `each` or at the root, and else the list is one
    /// [`Hint::Json`] field of its text.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past [`MAX_DEPTH`] or the name budget, or `body`'s
    /// error.
    #[inline(never)]
    pub fn list(
        &mut self,
        name: Option<&str>,
        each: bool,
        body: impl for<'t> FnOnce(&mut Tree<'t, 'a>) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        if self.text.is_some() {
            return self.deeper(|tree| tree.text_list(name, body));
        }
        match name {
            Some(name) if !each => self.json(name, |tree| tree.list(Some(name), each, body)),
            _ => self.deeper(body),
        }
    }

    /// Write the text `body` walks as one [`Hint::Json`] field under `name`, in
    /// the sink's own buffer.
    #[inline(never)]
    fn json(
        &mut self,
        name: &str,
        body: impl for<'t> FnOnce(&mut Tree<'t, 'a>) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        self.charged(Some(name))?;
        let (input, depth, names) = (self.input, self.depth, self.names);
        let mut body = Some(body);
        let mut result = Ok(());
        self.out
            .field_with(name, Hint::Json, JSON_ROOM, &mut |buf| {
                let Some(body) = body.take() else {
                    return;
                };
                let mut discard = Discard;
                let mut tree = Tree {
                    out: &mut discard,
                    input,
                    mark: SinkMark(0),
                    depth,
                    prefix: 0,
                    names,
                    text: Some(Text::new(buf)),
                };
                result = body(&mut tree);
            });
        result
    }

    /// The walk's outcome: on an error the sink is rolled back.
    ///
    /// # Errors
    ///
    /// `result`'s error.
    pub fn finish(self, result: Result<(), ParseError>) -> Result<(), ParseError> {
        if result.is_err() {
            self.out.rollback(self.mark);
        }
        result
    }
}
