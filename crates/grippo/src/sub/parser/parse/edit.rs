// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/edit.rs
// Purpose:   A field sink that edits each field on its way to another
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`EditSink`] edits each field a parser writes before it reaches another
//! [`FieldSink`]: it trims a key's or a value's ends, drops one pair of
//! brackets around a value, keeps or drops keys by name, and puts a prefix
//! before each key it keeps. Any parser can write through it.

use std::borrow::Cow;
use std::collections::HashSet;

use super::{FieldSink, FieldValue, Hint, Scope, SinkMark};
use crate::sub::parser::number::Number;

/// The edits an [`EditSink`] makes. The default makes none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FieldEdits {
    /// Characters dropped from both ends of each key, such as `" _"`.
    pub trim_key: String,
    /// Characters dropped from both ends of each value.
    pub trim_value: String,
    /// Drop one pair of brackets around a value, `()`, `[]`, `{}` or `<>`,
    /// once `trim_value` has run: `[a b]` is `a b`.
    pub strip_brackets: bool,
    /// Put before each key kept, so `src` is written `kv_src` under `kv_`.
    pub prefix: String,
    /// Keep only these keys, read after `trim_key` and before `prefix`.
    /// Empty keeps every key.
    pub include: HashSet<String>,
    /// Drop these keys, read as `include` is. A key in both is dropped.
    pub exclude: HashSet<String>,
}

impl FieldEdits {
    /// No edits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `name` after `trim_key`, or `None` when `include` or `exclude` drops
    /// it.
    fn key<'n>(&self, name: &'n str) -> Option<&'n str> {
        let key = trim_chars(name, &self.trim_key);
        let kept =
            (self.include.is_empty() || self.include.contains(key)) && !self.exclude.contains(key);
        kept.then_some(key)
    }

    /// The part of `bytes` left after `trim_value` and `strip_brackets`.
    fn span(&self, bytes: &[u8]) -> (usize, usize) {
        let (mut from, mut to) = trim_span(bytes, &self.trim_value);
        if self.strip_brackets && to - from >= 2 {
            let pair = (bytes[from], bytes[to - 1]);
            if matches!(
                pair,
                (b'(', b')') | (b'[', b']') | (b'{', b'}') | (b'<', b'>')
            ) {
                from += 1;
                to -= 1;
            }
        }
        (from, to)
    }

    /// `value` after `trim_value` and `strip_brackets`, borrowed where it was.
    fn value<'a>(&self, value: FieldValue<'a>) -> FieldValue<'a> {
        if self.trim_value.is_empty() && !self.strip_brackets {
            return value;
        }
        let (from, to) = self.span(&value.bytes);
        if (from, to) == (0, value.bytes.len()) {
            return value;
        }
        let hint = value.hint;
        match value.bytes {
            Cow::Borrowed(b) => FieldValue::borrowed(&b[from..to], hint),
            Cow::Owned(mut b) => {
                b.truncate(to);
                b.drain(..from);
                FieldValue::owned(b, hint)
            }
        }
    }
}

/// `text` without the characters of `set` at either end.
fn trim_chars<'t>(text: &'t str, set: &str) -> &'t str {
    if set.is_empty() {
        return text;
    }
    text.trim_matches(|c| set.contains(c))
}

/// Where `bytes` starts and ends without the characters of `set` at its
/// ends: by character on UTF-8, by ASCII byte otherwise.
fn trim_span(bytes: &[u8], set: &str) -> (usize, usize) {
    if set.is_empty() {
        return (0, bytes.len());
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let start = text.trim_start_matches(|c| set.contains(c));
        let from = text.len() - start.len();
        return (from, from + trim_chars(start, set).len());
    }
    let drop = |b: &u8| b.is_ascii() && set.as_bytes().contains(b);
    let from = bytes.iter().take_while(|b| drop(b)).count();
    let to = bytes.len() - bytes[from..].iter().rev().take_while(|b| drop(b)).count();
    (from, to)
}

/// A [`FieldSink`] that writes each field to `inner` as `edits` says.
///
/// A key is trimmed, kept or dropped, then prefixed, and its value trimmed
/// and unbracketed. Prefixes pushed on it, repeats, marks and rollbacks go to
/// `inner` unchanged. A repeat names the prefixes, which no edit touches, and
/// one whose element keeps no field is dropped where it lands.
#[derive(Debug)]
pub struct EditSink<'e, 's, S: ?Sized> {
    edits: &'e FieldEdits,
    inner: &'s mut S,
    /// The prefixed key, its buffer reused from field to field.
    name: String,
}

impl<'e, 's, S: ?Sized> EditSink<'e, 's, S> {
    /// A sink that writes to `inner` as `edits` says.
    pub const fn new(edits: &'e FieldEdits, inner: &'s mut S) -> Self {
        Self {
            edits,
            inner,
            name: String::new(),
        }
    }

    /// `inner` and the key `name` is written under, or `None` when the key
    /// is dropped.
    fn named<'b>(&'b mut self, name: &'b str) -> Option<(&'b mut S, &'b str)> {
        let Self {
            edits,
            inner,
            name: buf,
        } = self;
        let key = edits.key(name)?;
        if edits.prefix.is_empty() {
            return Some((&mut **inner, key));
        }
        buf.clear();
        buf.push_str(&edits.prefix);
        buf.push_str(key);
        Some((&mut **inner, buf.as_str()))
    }
}

/// Every method goes to `inner` with its key edited. A value is edited too,
/// but for a [`Number`], which goes on as it came.
impl<'a, S: FieldSink<'a> + ?Sized> FieldSink<'a> for EditSink<'_, '_, S> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        let edits = self.edits;
        if let Some((inner, name)) = self.named(name) {
            inner.field(name, edits.value(value));
        }
    }

    fn body_field(&mut self, name: &str, value: FieldValue<'a>) {
        let edits = self.edits;
        if let Some((inner, name)) = self.named(name) {
            inner.body_field(name, edits.value(value));
        }
    }

    fn number(&mut self, name: &str, number: Number) {
        if let Some((inner, name)) = self.named(name) {
            inner.number(name, number);
        }
    }

    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        let (from, to) = self.edits.span(bytes);
        if let Some((inner, name)) = self.named(name) {
            inner.field_copy(name, &bytes[from..to], hint);
        }
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.inner.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.inner.pop_prefix();
    }

    fn push_scope(&mut self, name: &str, scope: Scope) {
        self.inner.push_scope(name, scope.unfilled());
    }

    fn pop_scope(&mut self) {
        self.inner.pop_scope();
    }

    fn repeat(&mut self) {
        self.inner.repeat();
    }

    fn input_text(&mut self, text: &'a str) {
        self.inner.input_text(text);
    }

    fn mark(&self) -> SinkMark {
        self.inner.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.inner.rollback(mark);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::{Fields, Hint};

    fn written(edits: &FieldEdits, fields: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut out = Fields::new();
        let mut sink = EditSink::new(edits, &mut out);
        for (name, value) in fields {
            sink.field(name, FieldValue::borrowed(value.as_bytes(), Hint::Text));
        }
        out.iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect()
    }

    #[test]
    fn a_sink_unbrackets_prefixes_and_drops() {
        let mut edits = FieldEdits::new();
        edits.strip_brackets = true;
        edits.prefix = "kv_".into();
        edits.exclude.insert("pid".into());
        let mut fields = Fields::new();
        let mut sink = EditSink::new(&edits, &mut fields);
        sink.field("user", FieldValue::borrowed(b"[alice]", Hint::Text));
        sink.field("pid", FieldValue::borrowed(b"42", Hint::Text));
        assert_eq!(fields.len(), 1);
        assert_eq!(fields.name_at(0), Some("kv_user"));
        assert_eq!(fields.bytes_at(0), Some(&b"alice"[..]));
    }

    /// Each edit alone and together, on fields a firewall line gives, with
    /// the cases that leave a value as it was.
    #[test]
    fn each_edit_changes_the_fields_it_names() {
        let line = [
            (" src_ip", "<10.0.0.5>"),
            ("action", " [allow] "),
            ("msg", "(unbalanced]"),
            ("rule", "()"),
            ("pid", "42"),
        ];
        let set = |keys: &[&str]| keys.iter().map(|&k| k.to_owned()).collect();
        let none = FieldEdits::new();
        let mut trims = FieldEdits::new();
        trims.trim_key = " ".into();
        trims.trim_value = " ".into();
        let mut brackets = trims.clone();
        brackets.strip_brackets = true;
        let mut kept = brackets.clone();
        kept.include = set(&["src_ip", "action", "pid"]);
        kept.exclude = set(&["pid"]);
        kept.prefix = "fw.".into();
        let rows: [(&FieldEdits, &[(&str, &str)]); 4] = [
            (
                &none,
                &[
                    (" src_ip", "<10.0.0.5>"),
                    ("action", " [allow] "),
                    ("msg", "(unbalanced]"),
                    ("rule", "()"),
                    ("pid", "42"),
                ],
            ),
            (
                &trims,
                &[
                    ("src_ip", "<10.0.0.5>"),
                    ("action", "[allow]"),
                    ("msg", "(unbalanced]"),
                    ("rule", "()"),
                    ("pid", "42"),
                ],
            ),
            (
                &brackets,
                &[
                    ("src_ip", "10.0.0.5"),
                    ("action", "allow"),
                    ("msg", "(unbalanced]"),
                    ("rule", ""),
                    ("pid", "42"),
                ],
            ),
            (&kept, &[("fw.src_ip", "10.0.0.5"), ("fw.action", "allow")]),
        ];
        for (edits, want) in rows {
            let want: Vec<(String, String)> = want
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect();
            assert_eq!(written(edits, &line), want, "{edits:?}");
        }
    }

    /// A value that isn't UTF-8 trims its ASCII ends, and a rollback through
    /// the sink drops what it wrote.
    #[test]
    fn bytes_trim_and_a_rollback_reaches_the_inner_sink() {
        let mut edits = FieldEdits::new();
        edits.trim_value = " ".into();
        let mut out = Fields::new();
        let mut sink = EditSink::new(&edits, &mut out);
        let mark = sink.mark();
        sink.field("a", FieldValue::borrowed(b" \xff ", Hint::Text));
        sink.rollback(mark);
        sink.field("b", FieldValue::borrowed(b" \xffx ", Hint::Text));
        assert_eq!(out.len(), 1);
        assert_eq!(out.bytes_at(0), Some(&b"\xffx"[..]));
    }
}
