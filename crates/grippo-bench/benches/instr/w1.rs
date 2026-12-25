// Project:   grippo
// File:      crates/grippo-bench/benches/instr/w1.rs
// Purpose:   W1, the loader: JSON records flattened to typed rows, in instructions a record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record of the corpus's JSON through the NDJSON parser and into a loader's sink.
//!
//! `flat15` and `flat30` are flat records of about 15 and 30 fields, `nested15` a
//! nested record of about 15. Each arm is a shape and a sink:
//!
//! - `count`: the parser alone, into a byte count.
//! - `fields`: a fresh `Fields` a record.
//! - `typed`: a typed row a record, a `serde_json` map flushed every 10,000.
//! - `store`: a `Fields`, then an owned copy in a store of the last 10,000.

use std::ops::RangeInclusive;

use grippo::format::ndjson::Ndjson;
use grippo::parse::{FieldSink, Fields, Parser};
use grippo_testkit::json_fields;

use crate::sinks::{Count, HELD, RowSink, Schema, Store};
use crate::sizes::{self, Pass};
use bench_harness::Arm;

/// A shape of JSON record: its name, how many fields it holds and whether any is nested.
pub type Shape = (&'static str, RangeInclusive<usize>, bool);

pub const SHAPES: [Shape; 3] = [
    ("flat15", 12..=20, false),
    ("flat30", 28..=36, false),
    ("nested15", 12..=24, true),
];

/// Each JSON record of the corpus that has the shape.
pub fn records((_, wanted, nested): &Shape) -> Vec<Vec<u8>> {
    sizes::pick(&sizes::JSON, |record| {
        let fields = json_fields::fields(record)?;
        (json_fields::is_flat(&fields) != *nested && wanted.contains(&fields.len()))
            .then(|| record.to_vec())
    })
}

/// A pass of `parse(i, sink)` over `len` records, into the sink named `sink`.
pub fn through(
    sink: &str,
    len: usize,
    parse: impl Fn(usize, &mut dyn FieldSink<'static>) + 'static,
) -> Pass {
    let read = |i: usize| {
        let mut out = Fields::new();
        parse(i, &mut out);
        out
    };
    match sink {
        "count" => {
            let run = move |(): &mut (), i: usize| {
                let mut out = Count::default();
                parse(i, &mut out);
                out.0
            };
            sizes::pass(len, (), run, |(), _, _| {})
        }
        "fields" => {
            let run = move |out: &mut Fields<'static>, i: usize| {
                *out = Fields::new();
                parse(i, out);
                out.len() as u64
            };
            sizes::pass(len, Fields::new(), run, |out, _, shown| shown.fields(out))
        }
        "typed" => {
            let parsed: Vec<Fields<'static>> = (0..len).map(read).collect();
            let schema: &'static Schema = Box::leak(Box::new(Schema::infer(parsed.iter())));
            let run = move |out: &mut RowSink<'static>, i: usize| {
                parse(i, out);
                out.end_row() as u64
            };
            sizes::pass(len, RowSink::new(schema), run, move |out, _, shown| {
                for (name, cell) in out.last().unwrap() {
                    shown.text(name);
                    shown.text(cell.to_string());
                }
                // The count starts with no row held, so its flushes fall where N says.
                *out = RowSink::new(schema);
            })
        }
        _ => {
            let mut held = Store::new();
            for i in 0..HELD {
                held.put(&read(i % len));
            }
            let run = move |held: &mut Store, i: usize| {
                let mut out = Fields::new();
                parse(i, &mut out);
                held.put(&out) as u64
            };
            sizes::pass(len, held, run, |held, _, shown| {
                shown.fields(held.last().unwrap());
            })
        }
    }
}

/// [`through`] with the NDJSON parser.
pub fn json(sink: &str, records: Vec<Vec<u8>>) -> Pass {
    let (records, ndjson) = (sizes::inputs(records), Ndjson::new());
    through(sink, records.len(), move |i, out| {
        ndjson.parse(&records[i], out).unwrap();
    })
}

/// Every shape with every sink.
#[must_use]
pub fn arms() -> Vec<Arm> {
    let mut out = Vec::new();
    for shape in SHAPES {
        for sink in ["count", "fields", "typed", "store"] {
            let shape = shape.clone();
            let name = format!("{}-{sink}", shape.0);
            out.push(sizes::batch("W1", name, move || {
                json(sink, records(&shape))
            }));
        }
    }
    out
}
