// Project:   grippo
// File:      crates/grippo-bench/benches/instr/w5.rs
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

use grippo::format::ndjson::Ndjson;
use grippo::parse::{Fields, Hint, Parser};
use grippo::record::{Json, Record};
use grippo_testkit::corpus;

use crate::sinks::{Count, HELD, RowSink, Schema, Store};
use grippo_bench_harness::{Arm, Iteration, select_all, warm_throwaway};

/// Iterations each arm counts.
const N: usize = 100_000;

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
        let numbers = fields
            .iter()
            .filter(|(_, v)| matches!(v.hint, Hint::Int | Hint::Float))
            .count();
        let key = fields
            .name_at(fields.len() / 2)
            .map(|name| name.split('.').next().unwrap_or_default().to_owned());
        if let Some(key) = key {
            out.push(Rec {
                bytes: r.bytes.to_vec(),
                fields: fields.len(),
                numbers,
                key,
            });
        }
    });
    out
}

/// The 16 records ranked first by `score`, as bytes with the key to read.
fn worst(score: impl Fn(&Rec) -> usize, keep: impl Fn(&Rec) -> bool) -> Vec<(Vec<u8>, String)> {
    let mut all: Vec<Rec> = corpus_records().into_iter().filter(|r| keep(r)).collect();
    all.sort_by_key(|r| std::cmp::Reverse(score(r)));
    all.truncate(16);
    assert!(!all.is_empty(), "the corpus has no record for this arm");
    select_all(all.iter().map(|r| &r.bytes));
    all.into_iter().map(|r| (r.bytes, r.key)).collect()
}

/// Records with the most numbers for their bytes.
fn numbers() -> Vec<(Vec<u8>, String)> {
    worst(
        |r| r.numbers * 100_000 / r.bytes.len().max(1),
        |r| r.numbers > 0,
    )
}

/// Records with the most fields. Each key read holds an object, so a read
/// asks its kind and builds no text.
fn wide() -> Vec<(Vec<u8>, String)> {
    worst(|r| r.fields, |r| r.fields >= 100)
}

/// The numbers-densest and widest records, through each sink.
#[must_use]
pub fn arms() -> Vec<Arm> {
    vec![
        Arm::new("numbers-count", N, || {
            let recs = numbers();
            let ndjson = Ndjson::new();
            Box::new(move |i: usize| {
                let mut out = Count::default();
                ndjson.parse(&recs[i % recs.len()].0, &mut out).unwrap();
                out.0
            }) as Iteration
        })
        .interference_sensitive(false),
        Arm::new("numbers-typed", N, || {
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
            warm_throwaway(|| {
                let mut spare = RowSink::new(schema);
                ndjson.parse(&recs[0].0, &mut spare).unwrap();
                spare.end_row();
            });
            Box::new(move |i: usize| {
                ndjson.parse(&recs[i % recs.len()].0, &mut out).unwrap();
                out.end_row();
                out.held() as u64
            })
        })
        .non_resettable()
        .interference_sensitive(false),
        Arm::new("wide-fields", N, || {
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
        })
        .interference_sensitive(false),
        Arm::new("wide-json", N, || {
            let recs = wide();
            Box::new(move |i: usize| {
                let (bytes, key) = &recs[i % recs.len()];
                let record = Json::new(bytes);
                let at = record.find(&[key.as_str()]).unwrap();
                u64::from(record.kind(at).is_ok())
            })
        })
        .interference_sensitive(false),
        Arm::new("held-store", N, || {
            let recs = wide();
            let ndjson = Ndjson::new();
            let mut held = Store::new();
            for i in 0..HELD {
                let mut f = Fields::new();
                ndjson.parse(&recs[i % recs.len()].0, &mut f).unwrap();
                held.put(&f);
            }
            warm_throwaway(|| {
                let mut f = Fields::new();
                ndjson.parse(&recs[0].0, &mut f).unwrap();
                Store::new().put(&f);
            });
            Box::new(move |i: usize| {
                let mut f = Fields::new();
                ndjson.parse(&recs[i % recs.len()].0, &mut f).unwrap();
                held.put(&f) as u64
            })
        })
        .non_resettable()
        .interference_sensitive(false),
    ]
}
