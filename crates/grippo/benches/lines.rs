// Project:   grippo
// File:      crates/grippo/benches/lines.rs
// Purpose:   The JSON parser on flat, nested and real lines, a framed batch, and chunked CSV
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Flat and nested JSON lines of 64 B to 4 KB, generated the same way every
//! run, nested lines cut short so each one fails to parse, a batch of 2,000
//! nested records framed as one JSON array, and with
//! `GRIPPO_JSON_LINES` set, a file holding a JSON array of your own records,
//! each a string. The `typed` arms read every value as a number where it is
//! one, and `number` times that reading alone. The `csv` arms read a body of
//! 2,000 rows under a header row, fed in chunks of 4 KiB and 64 KiB. With
//! `convert` and `time` the `sinks` arms write what an application does: a
//! `Fields`, typed rows, and a store of the last 10,000 records.
//!
//! Run with `env GRIPPO_JSON_LINES=lines.json cargo bench --bench lines --all-features`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]
#![allow(
    clippy::significant_drop_tightening,
    reason = "a benchmark group lives for its benches"
)]

use std::fmt::Write;
use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::format::csv::{CsvConfig, CsvReader};
use grippo::format::{self, ndjson::Ndjson};
use grippo::framing::FramingConfig;
use grippo::number::Number;
#[cfg(all(feature = "convert", feature = "time"))]
use grippo::parse::Fields;
use grippo::parse::{
    FieldSink, FieldValue, Hint, ParseConfig, ParsePlan, Parsed, Parser, SinkMark,
};

#[path = "common/json_lines.rs"]
mod json_lines;
#[path = "common/sinks.rs"]
mod sinks;

use json_lines::{cut_short, measures, record};
use sinks::Count;

/// A sink an arm makes for each pass and reads back after it.
trait Tally: Default + for<'a> FieldSink<'a> {
    fn total(&self) -> u64;
}

impl Tally for Count {
    fn total(&self) -> u64 {
        self.0
    }
}

/// Reads each value as a number, as a sink with typed columns does, and
/// counts the bytes of the rest.
#[derive(Default)]
struct Typed(u64);

impl<'a> FieldSink<'a> for Typed {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.0 = self.0.wrapping_add(match value.number() {
            Some(Number::Int(n)) => n.cast_unsigned(),
            Some(Number::UInt(n)) => n,
            Some(Number::Float(n)) => n.to_bits(),
            _ => value.bytes.len() as u64,
        });
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

impl Tally for Typed {
    fn total(&self) -> u64 {
        self.0
    }
}

/// Time `lines`, which all parse, or with `cut` none do.
fn run<S: Tally>(c: &mut Criterion, group: &str, name: &str, lines: &[String], cut: bool) {
    let ndjson = Ndjson::new();
    let bytes: usize = lines.iter().map(String::len).sum();
    let parsed = lines
        .iter()
        .filter(|l| {
            matches!(
                ndjson.parse(l.as_bytes(), &mut S::default()),
                Ok(Parsed::Done)
            )
        })
        .count();
    let want = if cut { 0 } else { lines.len() };
    assert_eq!(parsed, want, "{group}/{name}: lines that parse");
    let mut g = c.benchmark_group(group);
    g.throughput(Throughput::Bytes(bytes as u64));
    g.bench_function(name, |b| {
        b.iter(|| {
            let mut out = S::default();
            for line in lines {
                black_box(ndjson.parse(black_box(line.as_bytes()), &mut out).is_ok());
            }
            black_box(out.total())
        });
    });
    g.finish();
}

fn bench(c: &mut Criterion) {
    for nested in [false, true] {
        for bytes in [64, 256, 1024, 4096] {
            if nested && bytes == 64 {
                continue;
            }
            let lines: Vec<String> = (0..100).map(|n| record(bytes, nested, n)).collect();
            let shape = if nested { "nested" } else { "flat" };
            run::<Count>(
                c,
                &format!("lines/{shape}"),
                &format!("{bytes}B"),
                &lines,
                false,
            );
            if bytes == 256 {
                run::<Typed>(c, &format!("typed/{shape}"), "256B", &lines, false);
            }
        }
    }
    let lines: Vec<String> = (0..100).map(measures).collect();
    run::<Count>(c, "lines/measures", "180B", &lines, false);
    run::<Typed>(c, "typed/measures", "180B", &lines, false);
    app_sinks(c);
    let mut g = c.benchmark_group("number");
    for (name, text, hint) in [
        ("int_2", "42", Hint::Int),
        ("int_19", "9223372036854775807", Hint::Int),
        ("int_past_u64", "18446744073709551616", Hint::Int),
        ("float_3", "1.5", Hint::Float),
        ("float_exp", "-2.5E-3", Hint::Float),
        ("float_17", "0.12345678901234567", Hint::Float),
        ("text", "web01", Hint::Text),
    ] {
        let value = FieldValue::borrowed(text.as_bytes(), hint);
        g.bench_function(name, |b| b.iter(|| black_box(&value).number()));
    }
    g.finish();
    run::<Count>(c, "lines/cut_short", "256B", &cut_short(), true);
    let mut config = ParseConfig::from_chain("ndjson").unwrap();
    config.framing = FramingConfig::JsonArray;
    let plan = ParsePlan::compile(&config, &format::Formats::stock()).unwrap();
    let records: Vec<String> = (0..2000).map(|n| record(256, true, n)).collect();
    let batch = format!("[{}]", records.join(","));
    let ndjson = Ndjson::new();
    let mut g = c.benchmark_group("batch");
    g.throughput(Throughput::Bytes(batch.len() as u64));
    let now = std::time::Instant::now();
    g.bench_function("array_2000x256B", |b| {
        b.iter(|| {
            let mut state = grippo::framing::FrameState::default();
            let mut frames = Vec::with_capacity(2000);
            plan.frame(black_box(batch.as_bytes()), &mut state, now, &mut frames)
                .unwrap();
            let mut out = Count::default();
            for f in &frames {
                black_box(ndjson.parse(&f.bytes, &mut out).unwrap());
            }
            black_box(out.0)
        });
    });
    g.finish();
    csv_chunks(c);
    if let Ok(path) = std::env::var("GRIPPO_JSON_LINES") {
        let lines: Vec<String> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        run::<Count>(c, "real", "ndjson", &lines, false);
        run::<Typed>(c, "real", "ndjson_typed", &lines, false);
    }
}

/// The sinks an application writes, on 100 flat 256 B records: a `Fields` a
/// record, typed rows as a loader holds them, and a store of the last 10,000
/// records. grippo-bench's app group (`loader`) counts the same arms in
/// instructions on the corpus's JSON.
#[cfg(all(feature = "convert", feature = "time"))]
fn app_sinks(c: &mut Criterion) {
    let lines: Vec<String> = (0..100).map(|n| record(256, false, n)).collect();
    let ndjson = Ndjson::new();
    let parsed: Vec<Fields<'_>> = lines
        .iter()
        .map(|l| {
            let mut f = Fields::new();
            ndjson.parse(l.as_bytes(), &mut f).unwrap();
            f
        })
        .collect();
    let schema = sinks::Schema::infer(parsed.iter());
    drop(parsed);
    let bytes: usize = lines.iter().map(String::len).sum();
    let mut g = c.benchmark_group("sinks/flat_256B");
    g.throughput(Throughput::Bytes(bytes as u64));
    g.bench_function("fields", |b| {
        b.iter(|| {
            for line in &lines {
                let mut out = Fields::new();
                black_box(ndjson.parse(black_box(line.as_bytes()), &mut out).is_ok());
                black_box(out.len());
            }
        });
    });
    g.bench_function("rows", |b| {
        let mut out = sinks::RowSink::new(&schema);
        b.iter(|| {
            for line in &lines {
                black_box(ndjson.parse(black_box(line.as_bytes()), &mut out).is_ok());
                out.end_row();
            }
            black_box(out.last());
        });
    });
    g.bench_function("store", |b| {
        let mut held = sinks::Store::new();
        b.iter(|| {
            for line in &lines {
                let mut out = Fields::new();
                black_box(ndjson.parse(black_box(line.as_bytes()), &mut out).is_ok());
                black_box(held.put(&out));
            }
            black_box(held.last());
        });
    });
    g.finish();
}

#[cfg(not(all(feature = "convert", feature = "time")))]
fn app_sinks(_: &mut Criterion) {}

/// A CSV body of `rows` rows under a header row. One row in ten has a
/// quoted message holding the delimiter and a newline.
fn csv_body(rows: usize) -> String {
    let mut body = String::from("ts,host,status,bytes,msg\n");
    for n in 0..rows {
        let msg = if n % 10 == 0 {
            "\"served, then\ncached\""
        } else {
            "request served from cache"
        };
        writeln!(
            body,
            "2026-11-28T09:30:{:02}.123Z,web{},{},{},{msg}",
            n % 60,
            n % 7,
            200 + n % 5,
            1000 + n
        )
        .unwrap();
    }
    body
}

/// Feed `body` to `reader` in chunks of `chunk` bytes, parsing each record.
fn read_csv(reader: &mut CsvReader, body: &[u8], chunk: usize) -> (usize, u64) {
    let mut out = Count::default();
    let mut records = Vec::new();
    let mut rows = 0;
    for part in body.chunks(chunk) {
        reader.frame(black_box(part), &mut records).unwrap();
        for r in &records {
            black_box(reader.parse(&r.bytes, &mut out).unwrap());
        }
        rows += records.len();
        records.clear();
    }
    reader.finish(&mut records).unwrap();
    for r in &records {
        black_box(reader.parse(&r.bytes, &mut out).unwrap());
    }
    rows += records.len();
    (rows, out.0)
}

fn csv_chunks(c: &mut Criterion) {
    let body = csv_body(2000);
    let mut config = CsvConfig::default();
    config.header_row = true;
    let mut reader = CsvReader::from_config(&config).unwrap();
    let mut g = c.benchmark_group("csv");
    g.throughput(Throughput::Bytes(body.len() as u64));
    for chunk in [4 << 10, 64 << 10] {
        let (rows, _) = read_csv(&mut reader, body.as_bytes(), chunk);
        assert_eq!(rows, 2000, "every row read at {chunk} bytes a chunk");
        g.bench_function(format!("chunked_{}KiB", chunk >> 10), |b| {
            b.iter(|| black_box(read_csv(&mut reader, body.as_bytes(), chunk)));
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
