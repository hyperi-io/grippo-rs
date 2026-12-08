// Project:   grippo
// File:      crates/grippo/benches/xml_paths.rs
// Purpose:   Three paths read from small XML documents, against the full XML parser and bare events
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One event document a record, laid out as Windows writes them, generated
//! the same way every run at about 500 B, 1 KB and 4 KB, as `xml_walk` makes
//! them. Each arm reads every record once:
//!
//! - `paths_early`: `xml::Paths` reading `EventID`, `Provider@Name` and the
//!   first `Data` by its `Name`, each slot checked and decoded.
//! - `paths_late`: the same for `Computer`, `TimeCreated@SystemTime` and the
//!   last `Data` every record holds, so the walk passes the rest of the data.
//! - `parser`: the `xml` parser, writing every field as it reads.
//! - `events`: quick-xml's borrowed events walked once, each name, attribute
//!   and text counted, the least a reader of the whole document could cost.
//!
//! With `GRIPPO_XML_RECORDS` set, a file of your own event records, one
//! document a line, runs as `real` with the first `Data` as the late path.
//!
//! Run with `cargo bench --bench xml_paths --features xml,format-xml`.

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
use grippo::format::xml::Xml;
use grippo::parse::{FieldSink, FieldValue, Parser, SinkMark};
use grippo::xml::{Paths, Slot, Slots, XmlPath};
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

/// The bytes of every found slot's decoded string.
fn read(paths: &Paths, record: &[u8], slots: &mut Slots) -> usize {
    paths
        .read_with(record, slots)
        .iter()
        .filter_map(Slot::found)
        .map(|raw| raw.to_str().unwrap().len())
        .sum()
}

fn paths(texts: &[String; 3]) -> Paths {
    Paths::new(texts.iter().map(|t| XmlPath::parse(t).unwrap()))
}

/// Times every arm over `records`, with `data` naming the `Data` the late
/// paths read.
fn run(c: &mut Criterion, name: &str, records: &[String], data: &str) {
    let early = paths(&[
        "Event.System.EventID".to_owned(),
        "Event.System.Provider@Name".to_owned(),
        r#"Event.EventData.Data[@Name="Field0"]"#.to_owned(),
    ]);
    let late = paths(&[
        "Event.System.Computer".to_owned(),
        "Event.System.TimeCreated@SystemTime".to_owned(),
        format!("Event.EventData.{data}"),
    ]);
    // Generated records hold every path, and no record is malformed where read.
    let generated = name != "real";
    let parser = Xml::new();
    let mut slots = Slots::new();
    for record in records {
        for set in [&early, &late] {
            let values = set.read_with(record.as_bytes(), &mut slots);
            let found = values
                .iter()
                .filter(|s| matches!(s, Slot::Found(_)))
                .count();
            assert!(values.iter().all(|s| s != Slot::Malformed), "{record}");
            assert!(!generated || found == 3, "{record}");
        }
    }
    let total: usize = records.iter().map(String::len).sum();
    let mut g = c.benchmark_group(format!("xml_paths/{name}"));
    g.throughput(Throughput::Bytes(total as u64));
    for (arm, set) in [("paths_early", &early), ("paths_late", &late)] {
        g.bench_function(arm, |b| {
            b.iter(|| {
                records
                    .iter()
                    .map(|record| read(set, black_box(record.as_bytes()), &mut slots))
                    .sum::<usize>()
            });
        });
    }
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
        let fields = records
            .iter()
            .map(|r| r.matches("<Data ").count())
            .min()
            .unwrap();
        run(
            c,
            &format!("{bytes}B"),
            &records,
            &format!(r#"Data[@Name="Field{}"]"#, fields - 1),
        );
    }
    if let Ok(path) = std::env::var("GRIPPO_XML_RECORDS") {
        let text = std::fs::read_to_string(path).unwrap();
        let records: Vec<String> = text
            .lines()
            .filter(|l| l.starts_with('<'))
            .map(str::to_owned)
            .collect();
        run(c, "real", &records, "Data");
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
