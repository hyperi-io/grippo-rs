// Project:   grippo
// File:      crates/grippo/benches/xml_walk.rs
// Purpose:   What reading one small XML document costs: the XML parser, XML to JSON to fields, bare events
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One event document a record, laid out as Windows writes them, generated
//! the same way every run at about 500 B, 1 KB and 4 KB. Three ways to read
//! a record:
//!
//! - `parser`: the `xml` parser, writing fields as it reads.
//! - `to_json_then_fields`: `xml::to_json`, then the JSON parser over those
//!   bytes, which copies every value once on the way. It writes the same
//!   values and three `_xml` fields about the record besides.
//! - `events`: quick-xml's borrowed events walked once, each name, attribute
//!   and text counted, which is the least a parser writing fields straight
//!   from the events could cost.
//!
//! With `GRIPPO_XML_RECORDS` set, a file of your own records, one document a
//! line, runs as `real`.
//!
//! Run with `cargo bench --bench xml_walk --features xml,format-ndjson,format-xml`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]
#![allow(
    clippy::significant_drop_tightening,
    reason = "a benchmark group lives for its benches"
)]

#[path = "common/xml_events.rs"]
mod xml_events;

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::format::ndjson::Ndjson;
use grippo::format::xml::Xml;
use grippo::parse::Parser;
use grippo::xml::{XmlConfig, to_json};
use xml_events::{Count, event, events};

fn run(c: &mut Criterion, name: &str, records: &[String]) {
    let config = XmlConfig::default();
    let ndjson = Ndjson::new();
    let parser = Xml::new();
    let total: usize = records.iter().map(String::len).sum();
    let mut g = c.benchmark_group(format!("xml_walk/{name}"));
    g.throughput(Throughput::Bytes(total as u64));
    g.bench_function("parser", |b| {
        b.iter(|| {
            let mut out = Count::default();
            for record in records {
                black_box(
                    parser
                        .parse(black_box(record.as_bytes()), &mut out)
                        .unwrap(),
                );
            }
            black_box(out.0)
        });
    });
    g.bench_function("to_json_then_fields", |b| {
        b.iter(|| {
            let mut out = Count::default();
            for record in records {
                let json = to_json(black_box(record.as_bytes()), &config).unwrap();
                black_box(ndjson.parse(&json, &mut out).is_ok());
            }
            black_box(out.0)
        });
    });
    g.bench_function("events", |b| {
        b.iter(|| {
            records
                .iter()
                .map(|record| events(black_box(record)))
                .sum::<usize>()
        });
    });
    g.finish();
}

fn bench(c: &mut Criterion) {
    for bytes in [500, 1024, 4096] {
        let records: Vec<String> = (0..100).map(|n| event(bytes, n)).collect();
        run(c, &format!("{bytes}B"), &records);
    }
    if let Ok(path) = std::env::var("GRIPPO_XML_RECORDS") {
        let text = std::fs::read_to_string(path).unwrap();
        let records: Vec<String> = text
            .lines()
            .filter(|l| l.starts_with('<'))
            .map(str::to_owned)
            .collect();
        run(c, "real", &records);
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
