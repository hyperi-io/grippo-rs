// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/ndjson/walk.rs
// Purpose:   One read of a JSON record into fields, through grippo's own readers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`walk`] writes each field as it reaches it, with no value tree. [`fault`] finds the offset a
//! record that isn't JSON is reported at.

use std::borrow::Cow;
use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::{
    Arrays, Body, Held, Hint, Keys, MAX_DEPTH, NameBudget, Ndjson, Nulls, Objects, Walk, brackets,
};
use crate::sub::core::path::{escaped, key_part, string_end as closing_quote};
use crate::sub::core::space::past_indent;
use crate::sub::json::json::{Brackets, number_or_literal, whole_end};
use crate::sub::kernel::kernel::ByteClass;
use crate::sub::kernel::kernel::quoted::{stop_or_control, text};
use crate::sub::parser::parse::{FieldSink, FieldValue, ParseError, Scope};

/// The bytes a plain key doesn't hold: a control byte, `"` and `\`, and what [`key_part`] quotes.
static NOT_PLAIN: ByteClass =
    ByteClass::new(0xffff_ffff | 1 << b'"' | 1 << b'\\' | 1 << b'.' | 1 << b'[' | 1 << b']');

/// Why the walk stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fail {
    /// The record isn't JSON from the cursor on, or nests past [`MAX_DEPTH`].
    Json,
    /// A container of the record's JSON holds a number `serde_json` can't write again.
    Rewrite,
    /// The names written passed the record's budget.
    Names,
    /// A one-pass HEC read met names it can't settle without the whole event.
    Slow,
}

/// One record's walk. A step returns `None` where the walk stops.
pub(super) struct Cx<'s, 'a, const DIALECT: bool> {
    pub(super) out: &'s mut dyn FieldSink<'a>,
    text: &'a str,
    at: usize,
    pub(super) fail: Fail,
    /// Bytes of the prefixes this walk has pushed.
    prefix: usize,
    /// Name bytes written so far against what the record may write.
    names: NameBudget,
    how: &'s Ndjson,
    /// A string's bytes once its escapes are undone.
    unescaped: Vec<u8>,
    /// What this walk writes, and which keys of the root it notes.
    pub(super) walk: Walk,
    /// The keys of the dialect the walk has named.
    pub(super) seen: u8,
    /// What a one-pass HEC read has written at the root.
    pub(super) wrote: u8,
    /// Whether the root key being read is the first `host`, the one a
    /// consumer's lookup finds.
    pub(super) first_host: bool,
    /// Whether the value of the key being read is read past, not written.
    pub(super) muted: bool,
    /// What a dialect read keeps from one walk to the next, none for a plain one.
    pub(super) held: Option<&'s mut Held<'a>>,
}

/// Walks `record`, an object that opens at its first byte, as `walk` says, returning which keys of
/// its dialect it held. `DIALECT` is whether the walk is a dialect's, which is the only walk that
/// notes keys and keeps state. A walk that fails leaves `out` as it was.
pub(super) fn walk<'a, const DIALECT: bool>(
    record: &'a [u8],
    out: &mut dyn FieldSink<'a>,
    how: &Ndjson,
    walk: Walk,
    held: Option<&mut Held<'a>>,
) -> Result<u8, ParseError> {
    let mark = out.mark();
    let mut cx: Cx<'_, '_, DIALECT> = Cx {
        out: &mut *out,
        text: text(record).unwrap_or_else(|| valid_prefix(record)),
        at: 1,
        fail: Fail::Json,
        prefix: 0,
        names: NameBudget::new(record.len()),
        how,
        unescaped: Vec::new(),
        walk,
        seen: 0,
        wrote: 0,
        first_host: false,
        muted: false,
        held,
    };
    let read = cx.object(cx.root_keys(), 1);
    if read.is_some() && cx.next().is_none() && cx.at >= record.len() {
        let (seen, text) = (cx.seen, cx.text);
        out.input_text(text);
        return Ok(seen);
    }
    let (fail, offset) = (cx.fail, cx.at);
    if fail == Fail::Slow {
        cx.held().slow = true;
    }
    out.rollback(mark);
    match fail {
        Fail::Slow => Ok(0),
        Fail::Names => Err(ParseError::Limit {
            what: "JSON field names longer in total than the record allows",
        }),
        Fail::Json | Fail::Rewrite => {
            // A container past the bound or a root left open has its own error, and a dialect
            // gives no offset. What follows the root is where the walk stands.
            let named = !DIALECT
                && fail == Fail::Json
                && read.is_none()
                && brackets(record) == Brackets::Closes;
            Err(ParseError::Malformed {
                offset: named
                    .then(|| fault(record))
                    .flatten()
                    .unwrap_or(offset)
                    .min(record.len()),
                reason: "JSON that doesn't parse",
            })
        }
    }
}

/// `record` up to its first byte that isn't UTF-8, which a limit may stop the walk before.
#[cold]
fn valid_prefix(record: &[u8]) -> &str {
    let valid = std::str::from_utf8(record).map_or_else(|e| e.valid_up_to(), str::len);
    std::str::from_utf8(&record[..valid]).unwrap_or_default()
}

impl<'a, const DIALECT: bool> Cx<'_, 'a, DIALECT> {
    /// What a dialect walk keeps from one walk to the next.
    pub(super) fn held(&mut self) -> &mut Held<'a> {
        self.held
            .as_deref_mut()
            .unwrap_or_else(|| unreachable!("invariant: a dialect walk is given its state"))
    }

    /// Stops the walk for a reason other than the record's text.
    #[cold]
    pub(super) const fn stop<T>(&mut self, why: Fail) -> Option<T> {
        self.fail = why;
        None
    }

    /// The next byte that isn't whitespace, with the cursor left on it.
    #[inline]
    fn next(&mut self) -> Option<u8> {
        self.at = past_indent(self.text.as_bytes(), self.at);
        self.text.as_bytes().get(self.at).copied()
    }

    /// Whether the value of the `event` key just read is written by that name, which `fields` can't
    /// write too: a list, a boolean or an empty object. Out of line, since every dialect's key loop
    /// would carry it.
    #[inline(never)]
    pub(super) fn names_event(&self) -> bool {
        let bytes = self.text.as_bytes();
        let from = past_indent(bytes, past_indent(bytes, self.at) + 1);
        match bytes.get(from) {
            Some(b'[' | b't' | b'f') => true,
            Some(b'{') => bytes.get(past_indent(bytes, from + 1)) == Some(&b'}'),
            _ => false,
        }
    }

    /// The string whose opening quote is at the cursor, and whether it holds an escape, which only
    /// [`Self::unescaped`] then reads.
    #[inline]
    fn string(&mut self) -> Option<(&'a str, bool)> {
        let (bytes, from) = (self.text.as_bytes(), self.at + 1);
        let mut end = from + stop_or_control(bytes.get(from..)?)?;
        let holds_one = bytes[end] == b'\\';
        if holds_one {
            self.unescaped.clear();
            let mut run = from;
            while bytes[end] == b'\\' {
                self.unescaped.extend_from_slice(&bytes[run..end]);
                let (c, rest) = escaped(&bytes[end + 1..]).ok()?;
                self.unescaped
                    .extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                run = bytes.len() - rest.len();
                end = run + stop_or_control(rest)?;
            }
            self.unescaped.extend_from_slice(&bytes[run..end]);
        }
        (bytes[end] == b'"').then_some(())?;
        self.at = end + 1;
        Some((self.text.get(from..end)?, holds_one))
    }

    /// The key whose opening quote is at the cursor, and whether it is a part of a field name as it
    /// stands.
    #[inline]
    fn key(&mut self) -> Option<(Cow<'a, str>, bool)> {
        let from = self.at + 1;
        let end = from + NOT_PLAIN.until(self.text.as_bytes().get(from..)?);
        if end > from && self.text.as_bytes().get(end) == Some(&b'"') {
            self.at = end + 1;
            return Some((Cow::Borrowed(self.text.get(from..end)?), true));
        }
        let key = match self.string()? {
            (raw, false) => Cow::Borrowed(raw),
            _ => Cow::Owned(String::from_utf8(self.unescaped.clone()).ok()?),
        };
        Some((key, false))
    }

    /// The members of an object from the cursor, past its `{`, through its `}`, with `depth`
    /// containers open. `keys` says which object it is to a dialect.
    fn object(&mut self, keys: Keys, depth: u8) -> Option<()> {
        if self.next()? == b'}' {
            self.at += 1;
            return Some(());
        }
        loop {
            (self.next()? == b'"').then_some(())?;
            let (mut name, plain) = self.key()?;
            if DIALECT {
                name = self.dialect_key(keys, name)?;
            }
            if !plain {
                name = key_part(name);
            }
            (self.next()? == b':').then(|| self.at += 1)?;
            if DIALECT && std::mem::take(&mut self.muted) {
                self.skip(depth)?;
            } else {
                self.value(&name, depth)?;
            }
            let byte = self.next()?;
            self.at += usize::from(matches!(byte, b',' | b'}'));
            match byte {
                b',' => {}
                b'}' => return Some(()),
                _ => return None,
            }
        }
    }

    /// The value at the cursor, written under `key`, with `depth` containers open around it.
    fn value(&mut self, key: &str, depth: u8) -> Option<()> {
        let (byte, from) = (self.next()?, self.at);
        match byte {
            b'"' => {
                let (raw, escaped) = self.string()?;
                if DIALECT && depth == 1 {
                    if key == "host" && !raw.is_empty() {
                        self.note_host();
                    }
                    if self.hands_on(key, false) {
                        let bytes = escaped.then(|| std::mem::take(&mut self.unescaped));
                        return self.write_body(from + 1..self.at - 1, bytes, Hint::Text);
                    }
                }
                if !escaped {
                    return self.write(key, raw, Hint::Text);
                }
                self.charge(key)?;
                self.out.field_copy(key, &self.unescaped, Hint::Text);
                Some(())
            }
            b'{' if depth < MAX_DEPTH => {
                self.at += 1;
                // An empty object is written whole too, since it has no key to flatten.
                if self.how.objects != Objects::Flatten || self.next()? == b'}' {
                    self.at = from;
                    self.skip(depth)?;
                    return self.write_whole(key, from, self.how.objects == Objects::JsonCompact);
                }
                let keys = if DIALECT {
                    self.nested_keys(key, depth)
                } else {
                    Keys::Plain
                };
                if DIALECT && keys.at_root() {
                    return self.object(keys, depth + 1);
                }
                self.out.push_scope(key, Scope::First);
                let width = NameBudget::width(self.prefix, key) + 1;
                self.prefix += width;
                let read = self.object(keys, depth + 1);
                self.prefix -= width;
                self.out.pop_scope();
                read
            }
            b'[' if depth < MAX_DEPTH => self.array(key, depth),
            _ => {
                self.at = number_or_literal(self.text.as_bytes(), from)?;
                let text = self.text.get(from..self.at)?;
                let hint = match byte {
                    b'n' if self.how.nulls == Nulls::Skip => return Some(()),
                    b'n' => Hint::Json,
                    b't' | b'f' => Hint::Bool,
                    _ if text.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) => Hint::Float,
                    _ => Hint::Int,
                };
                let number = matches!(hint, Hint::Int | Hint::Float);
                if DIALECT && number && depth == 1 && self.hands_on(key, true) {
                    return self.write_body(from..self.at, None, hint);
                }
                self.write(key, text, hint)
            }
        }
    }

    /// The array at the cursor. With [`Arrays::Each`], two or more scalars, or objects
    /// [`Objects::Json`] writes whole, are each a field under `key`. Any other array is one field
    /// of its text, since names alone can't keep its elements apart: the fields its elements wrote
    /// are taken back.
    fn array(&mut self, key: &str, depth: u8) -> Option<()> {
        let (from, mark, names) = (self.at, self.out.mark(), self.names);
        let mut listed = self.how.arrays == Arrays::Each;
        let (mut several, mut object) = (false, false);
        self.at += 1;
        let mut byte = self.next()?;
        while byte != b']' {
            object |= byte == b'{';
            listed &= match byte {
                b'[' | b'n' => false,
                b'{' => self.how.objects != Objects::Flatten,
                _ => true,
            };
            if listed {
                self.value(key, depth + 1)?;
            } else {
                self.skip(depth + 1)?;
            }
            byte = self.next()?;
            if byte == b',' {
                several = true;
                self.at += 1;
                byte = self.next().filter(|&b| b != b']')?;
            } else if byte != b']' {
                return None;
            }
        }
        self.at += 1;
        if listed && several {
            return Some(());
        }
        self.out.rollback(mark);
        // A longer array took the work of writing each name, so it stays charged.
        if !several {
            self.names = names;
        }
        // An array with an object in it is compacted as `Objects::JsonCompact` compacts objects.
        let compacted = match self.how.arrays {
            Arrays::Each => object && self.how.objects == Objects::JsonCompact,
            how => how == Arrays::JsonCompact,
        };
        self.write_whole(key, from, compacted)
    }

    /// Reads past the value at the cursor, which `depth` containers are open around.
    fn skip(&mut self, depth: u8) -> Option<()> {
        let depth = usize::from(MAX_DEPTH - depth);
        self.at = whole_end::<true, false>(self.text.as_bytes(), self.at, depth).ok()?;
        Some(())
    }

    /// Counts `name`, before it is written.
    #[inline]
    fn charge(&mut self, name: &str) -> Option<()> {
        if self
            .names
            .charge(self.prefix + NameBudget::width(self.prefix, name))
        {
            Some(())
        } else {
            self.stop(Fail::Names)
        }
    }

    #[inline]
    fn write(&mut self, key: &str, text: &'a str, hint: Hint) -> Option<()> {
        self.charge(key)?;
        self.out
            .field(key, FieldValue::borrowed(text.as_bytes(), hint));
        Some(())
    }

    /// Writes the root scalar that is the read's body as `message`: `span` of the record, or
    /// `bytes` unescaped from it.
    fn write_body(
        &mut self,
        span: std::ops::Range<usize>,
        bytes: Option<Vec<u8>>,
        hint: Hint,
    ) -> Option<()> {
        self.take_message()?;
        self.charge("message")?;
        let (value, body) = if let Some(bytes) = bytes {
            (FieldValue::owned(bytes.clone(), hint), Body::Owned(bytes))
        } else {
            let text = self.text.get(span.clone())?.as_bytes();
            (FieldValue::borrowed(text, hint), Body::Span(span))
        };
        self.out.body_field("message", value);
        self.held().body.get_or_insert(body);
        Some(())
    }

    /// Writes the container that opened at `from` and ends at the cursor as one [`Hint::Json`]
    /// field, rewritten by `serde_json` when `compacted`.
    fn write_whole(&mut self, key: &str, from: usize, compacted: bool) -> Option<()> {
        let text = self.text.get(from..self.at)?;
        if !compacted {
            return self.write(key, text, Hint::Json);
        }
        let Some(value) = super::reread(text.as_bytes()) else {
            return self.stop(Fail::Rewrite);
        };
        self.charge(key)?;
        let mut written = Ok(());
        self.out
            .field_with(key, Hint::Json, text.len(), &mut |buf| {
                written = serde_json::to_writer(buf, &value);
            });
        written.ok()
    }
}

/// The offset `record` stops being JSON at, as the JSON library counts it, and `None` where that
/// library finds nothing wrong.
#[cold]
fn fault(record: &[u8]) -> Option<usize> {
    let (mut at, mut run_on) = (0, None);
    let read = Fault {
        record,
        at: &mut at,
        run_on: &mut run_on,
        key: false,
    };
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut de = sonic_rs::Deserializer::from_slice(record);
        let read = read.deserialize(&mut de).and_then(|()| de.end());
        let library = read.err().map(|e| e.offset());
        run_on.or(library)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let mut de = serde_json::Deserializer::from_slice(record);
        let e = read.deserialize(&mut de).and_then(|()| de.end()).err()?;
        // serde_json counts lines and columns from 1, and gives 0 for neither.
        let line_start = match e.line() {
            0 | 1 => 0,
            n => memchr::memchr_iter(b'\n', record)
                .nth(n - 2)
                .map_or(0, |i| i + 1),
        };
        run_on.or(Some(line_start + e.column().saturating_sub(1)))
    }
}

/// Reads a value, or a key, through the JSON library and keeps nothing.
struct Fault<'c, 'r> {
    record: &'r [u8],
    /// Past the last token the library read.
    at: &'c mut usize,
    /// Where a number runs on into something else, `1.5.x` say, which is reported past the run.
    run_on: &'c mut Option<usize>,
    key: bool,
}

impl Fault<'_, '_> {
    /// A read of the next key, or of the next value.
    const fn part(&mut self, key: bool) -> Fault<'_, '_> {
        Fault {
            record: self.record,
            at: self.at,
            run_on: self.run_on,
            key,
        }
    }

    /// Steps past the token that closes this container.
    fn close(self) {
        *self.at = past_indent(self.record, *self.at) + 1;
    }
}

impl<'de> DeserializeSeed<'de> for Fault<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        let mut from = past_indent(self.record, *self.at);
        if matches!(self.record.get(from), Some(b',' | b':')) {
            from = past_indent(self.record, from + 1);
        }
        let rest = self.record.get(from..).unwrap_or_default();
        let ends = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}');
        let len = match rest.first() {
            Some(b'"') => closing_quote(rest, 1).map_or(rest.len(), |(quote, _)| quote + 1),
            Some(b'{' | b'[') => 1,
            _ => rest.iter().position(ends).unwrap_or(rest.len()),
        };
        *self.at = from + len;
        match rest.first() {
            _ if self.key => d.deserialize_str(self),
            // Checked and never converted, as a typed number is refused when it overflows.
            Some(b'-' | b'0'..=b'9') => {
                IgnoredAny::deserialize(d)?;
                let run = |b: &u8| !matches!(b, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E');
                let run = rest.iter().position(run).unwrap_or(rest.len());
                if run < len {
                    *self.run_on = Some(from + run);
                    return Err(D::Error::custom("a number that runs on"));
                }
                Ok(())
            }
            _ => d.deserialize_any(self),
        }
    }
}

impl<'de> Visitor<'de> for Fault<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E: Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        while map.next_key_seed(self.part(true))?.is_some() {
            map.next_value_seed(self.part(false))?;
        }
        self.close();
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(self.part(false))?.is_some() {}
        self.close();
        Ok(())
    }
}
