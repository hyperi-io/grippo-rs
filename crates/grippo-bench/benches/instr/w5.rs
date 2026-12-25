// Project:   grippo
// File:      crates/grippo-bench/benches/instr/w5.rs
// Purpose:   W5, hostile records: the numbers-densest and widest corpus records, and 10,000 held
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The worst JSON records the corpus holds, counting the fields the NDJSON reader writes by
//! default.
//!
//! - `numbers-count` and `numbers-typed`: the 16 records with the most numbers for
//!   their bytes, into a byte count and into a typed row.
//! - `wide-fields`: the one record of over 100 fields, parsed into `Fields` and one value read.
//!   `wide-json` reads the same value from the raw JSON, which parses nothing.
//! - `held-store`: the wide record into a store of the last 10,000.

use std::cmp::Reverse;
use std::hint::black_box;

use grippo::format::ndjson::Ndjson;
use grippo::parse::{Fields, Parser};
use grippo::record::{self, Json, Record};
use grippo_testkit::json_fields::{self, Field, Kind};

use crate::sizes;
use crate::w1;
use bench_harness::Arm;

/// The 16 records `score` ranks first of the ones it scores over zero, from their fields and their
/// length.
fn worst(score: impl Fn(&[Field], usize) -> usize) -> Vec<Vec<u8>> {
    let mut all = sizes::pick(&sizes::JSON, |record| {
        let score = score(&json_fields::fields(record)?, record.len());
        (score > 0).then(|| (score, record.to_vec()))
    });
    all.sort_by_key(|(score, _)| Reverse(*score));
    all.into_iter().take(16).map(|(_, r)| r).collect()
}

/// Records with the most numbers for their bytes.
pub fn numbers() -> Vec<Vec<u8>> {
    worst(|fields, len| fields.iter().filter(|f| f.kind == Kind::Number).count() * 100_000 / len)
}

/// The one record of 100 fields or more.
pub fn wide() -> Vec<Vec<u8>> {
    worst(|fields, _| fields.len() * usize::from(fields.len() >= 100))
}

/// The key of the wide record that `wide-fields` and `wide-json` read, which holds a list.
pub const KEY: &str = "detail_logonUser";

/// The numbers-densest and widest records, through each sink.
#[must_use]
pub fn arms() -> Vec<Arm> {
    vec![
        sizes::batch("W5", "numbers-count", || w1::json("count", numbers())),
        sizes::batch("W5", "numbers-typed", || w1::json("typed", numbers())),
        sizes::batch("W5", "wide-fields", || {
            let (recs, key) = (sizes::inputs(wide()), black_box(KEY));
            let ndjson = Ndjson::new();
            let run = move |fields: &mut Fields<'static>, i: usize| {
                *fields = Fields::new();
                ndjson.parse(&recs[i], fields).unwrap();
                let read = &*fields;
                let at = read.find(&[key]).unwrap();
                u64::from(read.kind(at).is_ok()) + fields.len() as u64
            };
            sizes::pass(recs.len(), Fields::new(), run, |fields, _, shown| {
                shown.fields(fields);
                let read = &*fields;
                let kind = read.find(&[KEY]).map(|at| read.kind(at).ok());
                shown.text(format!("{kind:?}"));
            })
        }),
        sizes::batch("W5", "wide-json", || {
            let (recs, key) = (sizes::inputs(wide()), black_box(KEY));
            let run = move |kind: &mut Option<record::Kind>, i: usize| {
                let read = Json::new(&recs[i]);
                let at = read.find(&[key]).unwrap();
                *kind = read.kind(at).ok();
                u64::from(kind.is_some())
            };
            sizes::pass(recs.len(), None, run, |kind, _, shown| {
                shown.text(format!("{kind:?}"));
            })
        }),
        sizes::batch("W5", "held-store", || w1::json("store", wide())),
    ]
}
