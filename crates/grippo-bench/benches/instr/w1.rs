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
//!
use grippo::format::ndjson::Ndjson;
use grippo::parse::{Fields, Parser};
use grippo_testkit::corpus;

use crate::sinks::{Count, HELD, RowSink, Schema, Store};
use grippo_bench_harness::{Arm, Iteration, select, warm_throwaway};

/// Iterations each arm counts.
const N: usize = 200_000;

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

/// Each JSON record of the corpus that has the shape.
fn records(shape: &Shape) -> Vec<Vec<u8>> {
    let ndjson = Ndjson::new();
    let mut out = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let mut fields = Fields::new();
        if ndjson.parse(r.bytes, &mut fields).is_err() {
            return;
        }
        let nested = fields.iter().any(|(name, _)| name.contains('.'));
        if nested == shape.nested && shape.fields.contains(&fields.len()) {
            select(r.bytes);
            out.push(r.bytes.to_vec());
        }
    });
    assert!(!out.is_empty(), "the corpus has no {} record", shape.name);
    out
}

fn arm(shape: Shape, sink: &'static str) -> Arm {
    let arm = Arm::new(format!("{}-{sink}", shape.name), N, move || {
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
                warm_throwaway(|| {
                    let mut spare = RowSink::new(schema);
                    ndjson.parse(&recs[0], &mut spare).unwrap();
                    spare.end_row();
                });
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
                warm_throwaway(|| {
                    let mut f = Fields::new();
                    ndjson.parse(&recs[0], &mut f).unwrap();
                    Store::new().put(&f);
                });
                Box::new(move |i: usize| {
                    let mut f = Fields::new();
                    ndjson.parse(&recs[at(i)], &mut f).unwrap();
                    held.put(&f) as u64
                })
            }
        };
        iteration
    })
    .interference_sensitive(false);
    // The typed and store sinks hold what the iterations put in them, so a warm iteration would
    // move the interval's start. Setup warms their code on a spare sink instead.
    if matches!(sink, "typed" | "store") {
        arm.non_resettable()
    } else {
        arm
    }
}

/// Every shape with every sink.
#[must_use]
pub fn arms() -> Vec<Arm> {
    SHAPES
        .iter()
        .flat_map(|shape| {
            ["count", "fields", "typed", "store"]
                .into_iter()
                .map(move |sink| arm(shape.clone(), sink))
        })
        .collect()
}
