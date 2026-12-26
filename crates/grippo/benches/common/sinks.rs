// Project:   grippo
// File:      crates/grippo/benches/common/sinks.rs
// Purpose:   The sinks an application writes: a count, typed rows and a store of owned records
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Shared by `benches/lines.rs` and the instruction-mode examples, each of which
//! includes this file as a module and uses its own part.
//!
//! - [`Count`] adds up field bytes, so a parser's own cost shows alone.
//! - [`RowSink`] writes a typed row as dfe-loader holds one, a `serde_json` map
//!   per record. Each value is the type its [`Schema`] column says: an integer,
//!   a float, a time in microseconds or text.
//! - [`Store`] holds the last 10,000 records as owned copies of their fields.

#![allow(dead_code, reason = "each target uses its own sinks")]

use grippo::parse::{FieldSink, FieldValue, Fields, SinkMark};

/// Counts field bytes so no arm pays for storing them.
#[derive(Default)]
pub struct Count(pub u64);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.0 += value.bytes.len() as u64;
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    /// The count so far, since a count only grows.
    fn mark(&self) -> SinkMark {
        SinkMark(usize::try_from(self.0).unwrap_or(usize::MAX))
    }
    fn rollback(&mut self, mark: SinkMark) {
        self.0 = mark.0 as u64;
    }
}

/// Records a [`Store`] holds, and rows a [`RowSink`] batches before it flushes.
pub const HELD: usize = 10_000;

/// The last [`HELD`] records, each an owned copy of its fields.
pub struct Store {
    records: Vec<Fields<'static>>,
    next: usize,
}

impl Store {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: Vec::new(),
            next: 0,
        }
    }

    /// Copy `fields` in, over the oldest record once the store is full, and say
    /// how many bytes of values it copied.
    pub fn put(&mut self, fields: &Fields<'_>) -> usize {
        let record: Fields<'static> = fields.clone().into_owned();
        let bytes = record.iter().map(|(_, v)| v.bytes.len()).sum();
        if self.records.len() < HELD {
            self.records.push(record);
        } else {
            self.records[self.next] = record;
            self.next = (self.next + 1) % HELD;
        }
        bytes
    }

    /// The record put in last.
    #[must_use]
    pub fn last(&self) -> Option<&Fields<'static>> {
        let len = self.records.len();
        self.records.get((self.next + len).checked_sub(1)? % len)
    }
}

#[cfg(all(feature = "convert", feature = "time"))]
#[allow(unused_imports, reason = "each target uses its own sinks")]
pub use typed::{Kind, RowSink, Schema};

#[cfg(all(feature = "convert", feature = "time"))]
mod typed {
    use std::collections::HashMap;

    use grippo::convert::{self, Width};
    use grippo::number::Number;
    use grippo::parse::{FieldSink, FieldValue, Fields, Hint, PrefixStack, SinkMark};
    use grippo::time::{IsoProfile, TimeDefaults, TimeFormat, parse};
    use serde_json::{Map, Value};

    /// What a column holds.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Kind {
        Int,
        Float,
        Time,
        Text,
    }

    /// Each field's column kind, by name.
    #[derive(Debug, Default, Clone)]
    pub struct Schema(HashMap<String, Kind>);

    fn text<'v>(value: &'v FieldValue<'_>) -> Option<&'v str> {
        std::str::from_utf8(&value.bytes).ok()
    }

    impl Schema {
        /// The kind each name in `samples` can all be read as: an integer, else a
        /// float, else an ISO 8601 time, else text.
        pub fn infer<'a, 'f: 'a>(samples: impl Iterator<Item = &'a Fields<'f>>) -> Self {
            let defaults = TimeDefaults::default();
            // Per name: whether every value so far reads as an int, a float and a time.
            let mut seen: HashMap<String, [bool; 3]> = HashMap::new();
            for fields in samples {
                for (name, value) in fields.iter() {
                    let flags = seen.entry(name.to_owned()).or_insert([true; 3]);
                    let t = text(&value);
                    let plain = value.hint == Hint::Text;
                    flags[0] &= value.hint == Hint::Int
                        || (plain && t.is_some_and(|t| convert::parse_int(t).is_ok()));
                    flags[1] &= matches!(value.hint, Hint::Int | Hint::Float)
                        || (plain
                            && t.is_some_and(|t| convert::parse_float(t, Width::Double).is_ok()));
                    flags[2] &= plain
                        && parse(&TimeFormat::Iso(IsoProfile::GROK), &value.bytes, &defaults)
                            .is_ok();
                }
            }
            Self(
                seen.into_iter()
                    .map(|(name, [int, float, time])| {
                        let kind = if int {
                            Kind::Int
                        } else if float {
                            Kind::Float
                        } else if time {
                            Kind::Time
                        } else {
                            Kind::Text
                        };
                        (name, kind)
                    })
                    .collect(),
            )
        }

        #[must_use]
        pub fn kind(&self, name: &str) -> Kind {
            self.0.get(name).copied().unwrap_or(Kind::Text)
        }
    }

    fn int_of(value: &FieldValue<'_>) -> i64 {
        match value.number() {
            Some(Number::Int(n)) => n,
            Some(Number::UInt(n)) => n.cast_signed(),
            _ => text(value)
                .and_then(|t| convert::parse_int(t).ok())
                .unwrap_or(0),
        }
    }

    fn float_of(value: &FieldValue<'_>) -> f64 {
        match value.number() {
            Some(Number::Float(n)) => n,
            #[allow(clippy::cast_precision_loss, reason = "a column of doubles")]
            Some(Number::Int(n)) => n as f64,
            _ => text(value)
                .and_then(|t| convert::parse_float(t, Width::Double).ok())
                .unwrap_or(f64::NAN),
        }
    }

    /// A typed row a record at a time, held until [`super::HELD`] rows have been
    /// written and then flushed, as a loader's batch is.
    pub struct RowSink<'s> {
        schema: &'s Schema,
        prefix: PrefixStack,
        row: Map<String, Value>,
        written: Vec<String>,
        rows: Vec<Map<String, Value>>,
        defaults: TimeDefaults,
    }

    impl<'s> RowSink<'s> {
        #[must_use]
        pub fn new(schema: &'s Schema) -> Self {
            Self {
                schema,
                prefix: PrefixStack::new(),
                row: Map::new(),
                written: Vec::new(),
                rows: Vec::new(),
                defaults: TimeDefaults::default(),
            }
        }

        /// End the record being written, and say how many cells its row holds.
        pub fn end_row(&mut self) -> usize {
            let cells = self.row.len();
            self.rows.push(std::mem::take(&mut self.row));
            self.written.clear();
            if self.rows.len() == super::HELD {
                self.rows.clear();
            }
            cells
        }

        /// Drop the rows held, and keep their buffer.
        pub fn flush(&mut self) {
            self.rows.clear();
        }

        /// The row ended last, until a flush drops it.
        #[must_use]
        pub fn last(&self) -> Option<&Map<String, Value>> {
            self.rows.last()
        }
    }

    impl<'a> FieldSink<'a> for RowSink<'_> {
        fn field(&mut self, name: &str, value: FieldValue<'a>) {
            let Self {
                schema,
                prefix,
                row,
                written,
                defaults,
                ..
            } = self;
            prefix.with_full(name, |full| {
                let cell = match schema.kind(full) {
                    Kind::Int => Value::from(int_of(&value)),
                    Kind::Float => serde_json::Number::from_f64(float_of(&value))
                        .map_or(Value::Null, Value::Number),
                    Kind::Time => Value::from(
                        parse(&TimeFormat::Iso(IsoProfile::GROK), &value.bytes, defaults)
                            .map_or(0, |stamp| stamp.timestamp.as_microsecond()),
                    ),
                    Kind::Text => Value::String(String::from_utf8_lossy(&value.bytes).into_owned()),
                };
                row.insert(full.to_owned(), cell);
                written.push(full.to_owned());
            });
        }

        fn push_prefix(&mut self, prefix: &str) {
            self.prefix.push(prefix);
        }

        fn pop_prefix(&mut self) {
            self.prefix.pop();
        }

        fn mark(&self) -> SinkMark {
            SinkMark(self.written.len())
        }

        fn rollback(&mut self, mark: SinkMark) {
            while self.written.len() > mark.0 {
                if let Some(name) = self.written.pop() {
                    self.row.remove(&name);
                }
            }
        }
    }
}
