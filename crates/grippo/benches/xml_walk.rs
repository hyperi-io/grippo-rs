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

use std::fmt::Write as _;
use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::format::ndjson::Ndjson;
use grippo::format::xml::Xml;
use grippo::parse::{FieldSink, FieldValue, Parser, SinkMark};
use grippo::xml::{XmlConfig, to_json};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

/// Counts field bytes so no arm pays for storing them.
#[derive(Default)]
struct Count(usize);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0 += name.len() + value.bytes.len();
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

/// An event document about `bytes` long: a fixed system block, then data
/// elements until it is full. Every fourth value holds an entity.
fn event(bytes: usize, n: usize) -> String {
    let mut xml = format!(
        r#"<Event xmlns="http://schemas.example.com/2004/08/events/event"><System><Provider Name="Security-Auditing" Guid="{{54849625-5478-4994-A5BA-3E3B0328C30D}}"/><EventID>{}</EventID><TimeCreated SystemTime="2026-11-28T01:02:{:02}.123456789Z"/><Computer>host{:02}.example.com</Computer></System><EventData>"#,
        4624 + n % 9,
        n % 60,
        n % 40
    );
    let tail = "</EventData></Event>";
    let mut i = 0;
    while xml.len() + tail.len() + 44 < bytes {
        let joiner = if i % 4 == 3 { " &amp; " } else { " and " };
        write!(
            xml,
            r#"<Data Name="Field{i}">value {}{joiner}more</Data>"#,
            n * 31 + i
        )
        .unwrap();
        i += 1;
    }
    xml.push_str(tail);
    xml
}

fn element(e: &BytesStart<'_>) -> usize {
    let mut bytes = e.name().as_ref().len();
    for attribute in e.attributes() {
        let attribute = attribute.unwrap();
        bytes += attribute.key.as_ref().len() + attribute.value.len();
    }
    bytes
}

/// Every event of `xml`, with the bytes a field writer would hand on.
fn events(xml: &str) -> usize {
    let mut reader = Reader::from_str(xml);
    let mut bytes = 0;
    loop {
        match reader.read_event().unwrap() {
            Event::Start(e) | Event::Empty(e) => bytes += element(&e),
            Event::Text(t) => bytes += t.into_inner().len(),
            Event::GeneralRef(r) => bytes += r.into_inner().len(),
            Event::Eof => return bytes,
            _ => {}
        }
    }
}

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
