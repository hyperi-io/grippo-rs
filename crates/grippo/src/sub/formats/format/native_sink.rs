// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/native_sink.rs
// Purpose:   A test sink that takes numbers natively, to hold a parser's two write paths to each other
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A parser that holds a value as a number writes it through
//! [`FieldSink::number`]. A sink on the default body gets the text, and one
//! that keeps numbers gets the number. [`agree`] holds the two to each other.

use crate::sub::core::number::Number;
use crate::sub::parser::parse::{FieldSink, FieldValue, Fields, Hint, Parser, Scope, SinkMark};

/// A sink that records each number a parser wrote natively, and keeps the
/// text a plain sink would hold beside it.
#[derive(Default)]
pub struct Natives<'a> {
    pub fields: Fields<'a>,
    /// The field each number is, by its place in `fields`, and the number.
    pub numbers: Vec<(usize, Number)>,
}

impl<'a> FieldSink<'a> for Natives<'a> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.fields.field(name, value);
    }

    fn number(&mut self, name: &str, number: Number) {
        self.numbers.push((self.fields.len(), number));
        self.fields.number(name, number);
    }

    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        self.fields.field_copy(name, bytes, hint);
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.fields.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.fields.pop_prefix();
    }

    fn push_scope(&mut self, name: &str, scope: Scope) {
        self.fields.push_scope(name, scope);
    }

    fn pop_scope(&mut self) {
        self.fields.pop_scope();
    }

    fn repeat(&mut self) {
        self.fields.repeat();
    }

    fn repeat_filled(&mut self) {
        self.fields.repeat_filled();
    }

    fn input_text(&mut self, text: &'a str) {
        self.fields.input_text(text);
    }

    fn mark(&self) -> SinkMark {
        self.fields.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.numbers.retain(|(at, _)| *at < mark.0);
        self.fields.rollback(mark);
    }
}

/// A sink on the default `number` and `field_copy` bodies, so it gets a
/// number's text as a parser that writes no numbers would hand it over.
#[derive(Default)]
pub struct Plain<'a>(pub Fields<'a>);

impl<'a> FieldSink<'a> for Plain<'a> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0.field(name, value);
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.0.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.0.pop_prefix();
    }

    fn push_scope(&mut self, name: &str, scope: Scope) {
        self.0.push_scope(name, scope);
    }

    fn pop_scope(&mut self) {
        self.0.pop_scope();
    }

    fn repeat(&mut self) {
        self.0.repeat();
    }

    fn repeat_filled(&mut self) {
        self.0.repeat_filled();
    }

    fn input_text(&mut self, text: &'a str) {
        self.0.input_text(text);
    }

    fn mark(&self) -> SinkMark {
        self.0.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.0.rollback(mark);
    }
}

/// Parse `input` into a sink on the default bodies and into [`Natives`]: the
/// outcome and every field must match, and each native number must be what
/// its text reads as under its hint and what `Fields` keeps beside it.
/// Returns the numbers written natively.
pub fn agree(parser: &dyn Parser, input: &[u8]) -> Vec<Number> {
    let mut plain = Plain::default();
    let plain_out = parser.parse(input, &mut plain);
    let mut native = Natives::default();
    let native_out = parser.parse(input, &mut native);
    assert_eq!(format!("{plain_out:?}"), format!("{native_out:?}"));
    assert_eq!(plain.0, native.fields);
    for (at, number) in &native.numbers {
        let (value, name) = (native.fields.value_at(*at), native.fields.name_at(*at));
        let (Some(value), Some(name)) = (value, name) else {
            unreachable!("invariant: a number's place is one of the fields");
        };
        assert_eq!(value.number(), Some(*number), "{name}: {value:?}");
        assert_eq!(value.hint, number.hint(), "{name}");
        assert_eq!(native.fields.number_at(*at), Some(*number), "{name}");
        assert_eq!(plain.0.number_at(*at), None, "{name}");
    }
    native.numbers.into_iter().map(|(_, n)| n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::{scoped_fields, walk_scopes};

    /// Each sink on `Fields` leaves what a bare `Fields` holds after the same scopes.
    #[test]
    fn natives_and_plain_leave_the_fields_of_a_bare_sink() {
        let bare = scoped_fields(|fields| walk_scopes(fields));
        let natives = scoped_fields(|fields| {
            let mut sink = Natives::default();
            walk_scopes(&mut sink);
            *fields = sink.fields;
        });
        let plain = scoped_fields(|fields| {
            let mut sink = Plain::default();
            walk_scopes(&mut sink);
            *fields = sink.0;
        });
        assert_eq!(natives, bare);
        assert_eq!(plain, bare);
    }
}
