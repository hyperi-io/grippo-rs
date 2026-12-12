// Project:   grippo
// File:      crates/grippo/examples/instr_w5.rs
// Purpose:   W5, hostile records: the numbers-densest and widest corpus records, and 10,000 held
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The worst JSON records the corpus holds, picked by shape:
//!
//! - `numbers-count` and `numbers-typed`: the 16 records with the most numbers for
//!   their bytes, into a byte count and into a typed row.
//! - `wide-fields`: the 16 records with the most fields, parsed into `Fields` and
//!   one value read. `wide-json` reads the same value from the raw JSON, which
//!   parses nothing.
//! - `held-store`: the wide records into a store of the last 10,000.
//!
//! Run `instr_w5 wide-fields 100000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_w5`.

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
use grippo::record::{Json, Record};
use instr::{Arm, Iteration, leaves};
use sinks::{Count, HELD, RowSink, Schema, Store};

/// A corpus JSON record, with what makes it hostile.
struct Rec {
    bytes: Vec<u8>,
    fields: usize,
    numbers: usize,
    /// The path of one value to read: a top-level key.
    key: String,
}

fn corpus_records() -> Vec<Rec> {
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
        let values: Vec<usize> = members.values().map(leaves).collect();
        let total: usize = values.iter().sum();
        let mut seen = 0;
        let key = members.keys().zip(&values).find_map(|(key, n)| {
            seen += n;
            (seen > total / 2).then(|| key.clone())
        });
        if let Some(key) = key {
            out.push(Rec {
                bytes: r.bytes.to_vec(),
                fields: total,
                numbers: members.values().map(numbers_in).sum(),
                key,
            });
        }
    });
    out
}

/// How many numbers `value` holds, through every object and array.
fn numbers_in(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Number(_) => 1,
        serde_json::Value::Array(items) => items.iter().map(numbers_in).sum(),
        serde_json::Value::Object(members) => members.values().map(numbers_in).sum(),
        _ => 0,
    }
}

/// The 16 records ranked first by `score`, as bytes with the key to read.
fn worst(score: impl Fn(&Rec) -> usize, keep: impl Fn(&Rec) -> bool) -> Vec<(Vec<u8>, String)> {
    let mut all: Vec<Rec> = corpus_records().into_iter().filter(|r| keep(r)).collect();
    all.sort_by_key(|r| std::cmp::Reverse(score(r)));
    all.truncate(16);
    assert!(!all.is_empty(), "the corpus has no record for this arm");
    all.into_iter().map(|r| (r.bytes, r.key)).collect()
}

/// Records with the most numbers for their bytes.
fn numbers() -> Vec<(Vec<u8>, String)> {
    worst(
        |r| r.numbers * 100_000 / r.bytes.len().max(1),
        |r| r.numbers > 0,
    )
}

/// Records with the most values. The key read is the top-level key that holds
/// the record's middle value.
fn wide() -> Vec<(Vec<u8>, String)> {
    worst(|r| r.fields, |r| r.fields >= 100)
}

fn arms() -> Vec<Arm> {
    vec![
        Arm::new("numbers-count", || {
            let recs = numbers();
            let ndjson = Ndjson::new();
            Box::new(move |i: usize| {
                let mut out = Count::default();
                ndjson.parse(&recs[i % recs.len()].0, &mut out).unwrap();
                out.0
            }) as Iteration
        }),
        Arm::new("numbers-typed", || {
            let recs = numbers();
            let ndjson = Ndjson::new();
            let parsed: Vec<Fields<'_>> = recs
                .iter()
                .map(|r| {
                    let mut f = Fields::new();
                    ndjson.parse(&r.0, &mut f).unwrap();
                    f
                })
                .collect();
            let schema: &'static Schema = Box::leak(Box::new(Schema::infer(parsed.iter())));
            drop(parsed);
            let mut out = RowSink::new(schema);
            Box::new(move |i: usize| {
                ndjson.parse(&recs[i % recs.len()].0, &mut out).unwrap();
                out.end_row();
                out.held() as u64
            })
        }),
        Arm::new("wide-fields", || {
            let recs = wide();
            let ndjson = Ndjson::new();
            Box::new(move |i: usize| {
                let (bytes, key) = &recs[i % recs.len()];
                let mut fields = Fields::new();
                ndjson.parse(bytes, &mut fields).unwrap();
                let record = &fields;
                let at = record.find(&[key.as_str()]).unwrap();
                u64::from(record.kind(at).is_ok()) + fields.len() as u64
            })
        }),
        Arm::new("wide-json", || {
            let recs = wide();
            Box::new(move |i: usize| {
                let (bytes, key) = &recs[i % recs.len()];
                let record = Json::new(bytes);
                let at = record.find(&[key.as_str()]).unwrap();
                u64::from(record.kind(at).is_ok())
            })
        }),
        Arm::new("held-store", || {
            let recs = wide();
            let ndjson = Ndjson::new();
            let mut held = Store::new();
            for i in 0..HELD {
                let mut f = Fields::new();
                ndjson.parse(&recs[i % recs.len()].0, &mut f).unwrap();
                held.put(&f);
            }
            Box::new(move |i: usize| {
                let mut f = Fields::new();
                ndjson.parse(&recs[i % recs.len()].0, &mut f).unwrap();
                held.put(&f) as u64
            })
        }),
    ]
}

fn main() -> ExitCode {
    instr::run("instr_w5", &arms())
}
