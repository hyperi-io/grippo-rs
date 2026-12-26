// Project:   grippo
// File:      crates/grippo/examples/common/json_text.rs
// Purpose:   JSON text for the lists and empty maps a walk over another crate writes as one field
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A list that isn't two or more scalars, and an empty map, is one field of
//! its JSON text. A walk over another crate writes that text through this,
//! numbers in the form grippo writes them.

#![allow(dead_code, reason = "each workload uses its own part")]

use grippo::number::{Number, NumberText};
use grippo::parse::{FieldSink, FieldValue, Hint};

/// Writes a float as a number, or an infinity or NaN as text.
pub fn float_field(name: &str, f: f64, out: &mut dyn FieldSink<'_>) {
    if f.is_finite() {
        out.number(name, Number::Float(f));
    } else {
        out.field(
            name,
            FieldValue::owned(f.to_string().into_bytes(), Hint::Text),
        );
    }
}

/// JSON text built a value at a time.
#[derive(Default)]
pub struct JsonText {
    bytes: Vec<u8>,
    numbers: NumberText,
}

impl JsonText {
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }

    /// `text` as it is: `true`, `false` or `null`.
    pub fn raw(&mut self, text: &str) {
        self.bytes.extend_from_slice(text.as_bytes());
    }

    /// `bytes` as a string, invalid UTF-8 replaced.
    pub fn string(&mut self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        serde_json::to_writer(&mut self.bytes, &*text).unwrap();
    }

    pub fn number(&mut self, number: Number) {
        let text = self.numbers.write(number);
        self.bytes.extend_from_slice(text);
    }

    /// `number` as a string, as protobuf's JSON mapping writes a 64-bit integer.
    pub fn quoted(&mut self, number: Number) {
        self.bytes.push(b'"');
        self.number(number);
        self.bytes.push(b'"');
    }

    /// A float as a number, or an infinity or NaN as a string.
    pub fn float(&mut self, f: f64) {
        if f.is_finite() {
            self.number(Number::Float(f));
        } else {
            self.string(f.to_string().as_bytes());
        }
    }

    /// `items` as an array, each written by `each`.
    pub fn array<T>(
        &mut self,
        items: impl IntoIterator<Item = T>,
        mut each: impl FnMut(&mut Self, T),
    ) {
        self.bytes.push(b'[');
        for (at, item) in items.into_iter().enumerate() {
            if at > 0 {
                self.bytes.push(b',');
            }
            each(self, item);
        }
        self.bytes.push(b']');
    }

    /// `entries` as an object, each value written by `each`.
    pub fn object<K: AsRef<str>, V>(
        &mut self,
        entries: impl IntoIterator<Item = (K, V)>,
        mut each: impl FnMut(&mut Self, V),
    ) {
        self.bytes.push(b'{');
        for (at, (key, value)) in entries.into_iter().enumerate() {
            if at > 0 {
                self.bytes.push(b',');
            }
            self.string(key.as_ref().as_bytes());
            self.bytes.push(b':');
            each(self, value);
        }
        self.bytes.push(b'}');
    }
}
