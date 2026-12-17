// Project:   grippo
// File:      crates/grippo/examples/common/count.rs
// Purpose:   Field sinks for instruction counts: one sums value bytes, one keeps the fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(dead_code, reason = "each workload uses its own part")]

use grippo::parse::{FieldSink, FieldValue, Hint, SinkMark};

/// Sums the bytes of the fields, so neither side pays to store them.
#[derive(Default)]
pub struct Count(pub u64);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.0 += value.bytes.len() as u64;
    }
    fn field_copy(&mut self, _name: &str, bytes: &[u8], _hint: Hint) {
        self.0 += bytes.len() as u64;
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

/// Keeps each field's whole name, value and hint, so setup can hold two arms to the
/// same fields before either is counted.
#[derive(Default, Debug)]
pub struct Collect(pub Vec<(String, Vec<u8>, Hint)>, Vec<String>);

impl PartialEq for Collect {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<'a> FieldSink<'a> for Collect {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0
            .push((self.1.concat() + name, value.bytes.into_owned(), value.hint));
    }
    fn push_prefix(&mut self, prefix: &str) {
        self.1.push(prefix.to_owned());
    }
    fn pop_prefix(&mut self) {
        self.1.pop();
    }
    fn mark(&self) -> SinkMark {
        SinkMark(self.0.len())
    }
    fn rollback(&mut self, mark: SinkMark) {
        self.0.truncate(mark.0);
    }
}
