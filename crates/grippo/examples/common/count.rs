// Project:   grippo
// File:      crates/grippo/examples/common/count.rs
// Purpose:   Field sinks for instruction counts: one sums value bytes, one keeps the fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(dead_code, reason = "each workload uses its own part")]

use grippo::parse::{FieldSink, FieldValue, SinkMark};

/// Sums the bytes of the fields, so neither side pays to store them.
#[derive(Default)]
pub struct Count(pub u64);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.0 += value.bytes.len() as u64;
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

/// Keeps each field's name and value, so setup can hold two arms to the same
/// fields before either is counted.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Collect(pub Vec<(String, Vec<u8>)>);

impl<'a> FieldSink<'a> for Collect {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0.push((name.to_owned(), value.bytes.into_owned()));
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(self.0.len())
    }
    fn rollback(&mut self, mark: SinkMark) {
        self.0.truncate(mark.0);
    }
}
