// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/sink.rs
// Purpose:   Where parsers write fields: the sink trait and a plain sink
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The caller owns the sink, so a receiver can write straight into its own
//! record type. Prefixes are a stack the driver pushes and pops, so a parser
//! costs two calls rather than a string build per field.

use super::{FieldValue, Fields, Hint};
use crate::sub::parser::number::{Number, NumberText};

/// A position in a sink's fields, to roll back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SinkMark(pub usize);

/// Receives fields from parsers.
///
/// A sink that sits between a parser and the caller forwards every method, or
/// says in its docs which one it turns to text. [`FieldSink::field_with`] may
/// keep its default where the sink reads the bytes before it forwards them.
///
/// A name may arrive more than once: the sink collects the values as a list.
/// The full name of a field is every pushed prefix, concatenated, then the
/// name, except that a `.` just before a quoted key, `["a.b"]`, is dropped:
/// `labels.` then `["app.kind"]` is `labels["app.kind"]`, as
/// [`crate::path`] writes a key holding `.`, `[`, `]` or `"`.
/// [`PrefixStack`] does that bookkeeping for an implementation.
pub trait FieldSink<'a> {
    /// Write one field under the current prefix.
    fn field(&mut self, name: &str, value: FieldValue<'a>);

    /// Write a field that holds the input the parser returns as its body, as
    /// syslog's `message` does. `auto*` reads the body and skips this copy.
    fn body_field(&mut self, name: &str, value: FieldValue<'a>) {
        self.field(name, value);
    }

    /// Write a finite number the parser holds as a value, in place of its
    /// text. The default writes the text a parser would have written, under
    /// [`Number::hint`], through [`Self::field_copy`].
    ///
    /// A parser calls this for a value it holds as a number, and never reads
    /// text to make one. A float that isn't finite is text, so it goes through
    /// [`Self::field`].
    fn number(&mut self, name: &str, number: Number) {
        let mut text = NumberText::new();
        self.field_copy(name, text.write(number), number.hint());
    }

    /// Write a value whose bytes live for this call alone. The sink copies
    /// what it keeps, and the default copies them into an owned value.
    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        self.field(name, FieldValue::owned(bytes.to_vec(), hint));
    }

    /// Write a value `fill` builds by appending its bytes to the buffer it is
    /// given, which may hold other fields' bytes: `fill` only appends. A sink
    /// that keeps bytes in a buffer lends it, so the value is made in place,
    /// and `len_hint` is the room to make for it. The default builds an owned
    /// value, which a sink that has to read the bytes before it forwards them
    /// keeps.
    fn field_with(
        &mut self,
        name: &str,
        hint: Hint,
        len_hint: usize,
        fill: &mut dyn FnMut(&mut Vec<u8>),
    ) {
        let mut bytes = Vec::with_capacity(len_hint);
        fill(&mut bytes);
        self.field(name, FieldValue::owned(bytes, hint));
    }

    /// Put later fields under `prefix`, such as `syslog.`, until the matching
    /// [`Self::pop_prefix`].
    fn push_prefix(&mut self, prefix: &str);

    /// Undo the last [`Self::push_prefix`].
    fn pop_prefix(&mut self);

    /// The name the prefixes now spell starts again: the fields from here on
    /// under it are another element of that name, as a repeated XML element
    /// is, up to its next `repeat`. The element's fields must spell the name
    /// as the prefixes do, as [`crate::path`] writes each key: a mark matches
    /// a field name by its text, so `a` and `["a"]` are two names here. The
    /// default keeps nothing.
    fn repeat(&mut self) {}

    /// [`Self::repeat`] from a caller whose next field is in the element:
    /// under the name, or the name itself. A sink that can drop that field
    /// keeps this default.
    fn repeat_filled(&mut self) {
        self.repeat();
    }

    /// The parser's whole input, every byte as it was given, read as UTF-8
    /// `text`. A sink over that input may read a span of it as text with no
    /// check. Bytes the parser made or rewrote lie outside `text` and are
    /// checked as before. The default does nothing.
    fn input_text(&mut self, text: &'a str) {
        let _ = text;
    }

    /// Internal fast path for [`Fields::write_to`] into an empty [`Fields`],
    /// not part of the public API.
    ///
    /// Copies every field of `from` in one step, under its full name and with
    /// its repeats, and returns `true`. A sink that can't do that exactly
    /// writes nothing and returns `false`, and [`Fields::write_to`] then writes
    /// field by field. A sink that rewrites what it receives keeps the default.
    #[doc(hidden)]
    fn copy_record(&mut self, from: &Fields<'a>) -> bool {
        let _ = from;
        false
    }

    /// The current position, for [`Self::rollback`].
    fn mark(&self) -> SinkMark;

    /// Drop every field written since `mark`. The driver calls this when a
    /// parser fails partway.
    fn rollback(&mut self, mark: SinkMark);
}

/// The prefix stack a sink keeps, with one reused buffer for full names.
#[derive(Debug, Clone, Default)]
pub struct PrefixStack {
    joined: String,
    /// The length to go back to for each prefix, and whether pushing it
    /// dropped a `.` that goes back on.
    ends: Vec<(usize, bool)>,
}

impl PrefixStack {
    /// An empty stack.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Push `prefix`.
    pub fn push(&mut self, prefix: &str) {
        let end = self.joined.len();
        let dropped = self.drop_dot(prefix);
        self.ends.push((end, dropped));
        self.joined.push_str(prefix);
    }

    /// Pop the last prefix. Does nothing on an empty stack.
    pub fn pop(&mut self) {
        if let Some((end, dropped)) = self.ends.pop() {
            self.restore(end, dropped);
        }
    }

    /// Drop every prefix, keeping the buffers.
    pub fn clear(&mut self) {
        self.joined.clear();
        self.ends.clear();
    }

    /// Every prefix, concatenated.
    #[must_use]
    pub fn current(&self) -> &str {
        &self.joined
    }

    /// Append the full name of `name` to `out`.
    pub fn push_full(&self, name: &str, out: &mut String) {
        let start = out.len();
        out.push_str(&self.joined);
        if out.len() > start
            && out.ends_with('.')
            && name.starts_with("[\"")
            && crate::sub::parser::path::below(name).is_some()
        {
            out.pop();
        }
        out.push_str(name);
    }

    /// Call `f` with the full name of `name`, built in the stack's buffer.
    pub fn with_full<R>(&mut self, name: &str, f: impl FnOnce(&str) -> R) -> R {
        let base = self.joined.len();
        let dropped = self.drop_dot(name);
        self.joined.push_str(name);
        let out = f(&self.joined);
        self.restore(base, dropped);
        out
    }

    /// Drops the `.` the buffer ends with when `next` opens with a quoted key.
    fn drop_dot(&mut self, next: &str) -> bool {
        let drop = next.starts_with("[\"")
            && self.joined.ends_with('.')
            && crate::sub::parser::path::below(next).is_some();
        if drop {
            self.joined.pop();
        }
        drop
    }

    /// Back to `end` bytes, the `.` put back when it was dropped.
    fn restore(&mut self, end: usize, dropped: bool) {
        if dropped {
            self.joined.truncate(end - 1);
            self.joined.push('.');
        } else {
            self.joined.truncate(end);
        }
    }
}
