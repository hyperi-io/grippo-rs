// Project:   grippo
// File:      crates/grippo/examples/instr_w1.rs
// Purpose:   W1, the loader: JSON records flattened to typed rows, in instructions a record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record of the corpus's JSON through the NDJSON parser and into the sink a
//! loader writes, by shape: `flat15` and `flat30` are flat records of about 15 and
//! 30 fields, `nested15` a nested record of about 15. Each arm is a shape and a
//! sink:
//!
//! - `count`: the parser alone, into a byte count.
//! - `fields`: a fresh `Fields` a record.
//! - `typed`: a typed row a record, a `serde_json` map flushed every 10,000.
//! - `store`: a `Fields`, then an owned copy in a store of the last 10,000.
//!
//! Run `instr_w1 flat15-typed 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_w1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;
#[path = "../benches/common/sinks.rs"]
mod sinks;

use std::process::ExitCode;

use grippo::format::ndjson::Ndjson;
use grippo::parse::{Fields, Parser};
use instr::{Arm, Iteration, leaves};
use sinks::{Count, HELD, RowSink, Schema, Store};

/// A shape of record: how many fields, and flat or nested.
#[derive(Clone)]
struct Shape {
    name: &'static str,
    fields: std::ops::RangeInclusive<usize>,
    nested: bool,
}

const SHAPES: [Shape; 3] = [
    Shape {
        name: "flat15",
        fields: 12..=20,
        nested: false,
    },
    Shape {
        name: "flat30",
        fields: 28..=36,
        nested: false,
    },
    Shape {
        name: "nested15",
        fields: 12..=24,
        nested: true,
    },
];

/// Whether `value` is, or its arrays hold, an object with a value in it.
fn holds_object(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(_) => leaves(value) > 0,
        serde_json::Value::Array(items) => items.iter().any(holds_object),
        _ => false,
    }
}

/// Each JSON record of the corpus that has the shape.
fn records(shape: &Shape) -> Vec<Vec<u8>> {
    let ndjson = Ndjson::new();
    let mut out = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let mut fields = Fields::new();
        if ndjson.parse(r.bytes, &mut fields).is_err() {
            return;
        }
        let Ok(serde_json::Value::Object(members)) = serde_json::from_slice(r.bytes) else {
            return;
        };
        let nested = members.values().any(holds_object);
        if nested == shape.nested
            && shape
                .fields
                .contains(&leaves(&serde_json::Value::Object(members)))
        {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(!out.is_empty(), "the corpus has no {} record", shape.name);
    out
}

fn arm(shape: Shape, sink: &'static str) -> Arm {
    Arm::new(format!("{}-{sink}", shape.name), move || {
        let recs = records(&shape);
        let ndjson = Ndjson::new();
        let n = recs.len();
        let at = move |i: usize| i % n;
        let iteration: Iteration = match sink {
            "count" => Box::new(move |i: usize| {
                let mut out = Count::default();
                ndjson.parse(&recs[at(i)], &mut out).unwrap();
                out.0
            }),
            "fields" => Box::new(move |i: usize| {
                let mut out = Fields::new();
                ndjson.parse(&recs[at(i)], &mut out).unwrap();
                out.len() as u64
            }),
            "typed" => {
                let parsed: Vec<Fields<'_>> = recs
                    .iter()
                    .map(|r| {
                        let mut f = Fields::new();
                        ndjson.parse(r, &mut f).unwrap();
                        f
                    })
                    .collect();
                let schema: &'static Schema = Box::leak(Box::new(Schema::infer(parsed.iter())));
                drop(parsed);
                let mut out = RowSink::new(schema);
                Box::new(move |i: usize| {
                    ndjson.parse(&recs[at(i)], &mut out).unwrap();
                    out.end_row();
                    out.held() as u64
                })
            }
            _ => {
                let mut held = Store::new();
                for i in 0..HELD {
                    let mut f = Fields::new();
                    ndjson.parse(&recs[at(i)], &mut f).unwrap();
                    held.put(&f);
                }
                Box::new(move |i: usize| {
                    let mut f = Fields::new();
                    ndjson.parse(&recs[at(i)], &mut f).unwrap();
                    held.put(&f) as u64
                })
            }
        };
        iteration
    })
}

fn main() -> ExitCode {
    let arms: Vec<Arm> = SHAPES
        .iter()
        .flat_map(|shape| {
            ["count", "fields", "typed", "store"]
                .into_iter()
                .map(move |sink| arm(shape.clone(), sink))
        })
        .collect();
    instr::run("instr_w1", &arms)
}
