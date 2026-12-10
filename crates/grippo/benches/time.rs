// Project:   grippo
// File:      crates/grippo/benches/time.rs
// Purpose:   Timestamps to instants and back: Java-style patterns, epoch numbers, rendering
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One timestamp at a time, a hit and a miss for each format:
//!
//! - `java/iso`: `yyyy-MM-dd'T'HH:mm:ss.SSSXXX`, a strtime run and an offset.
//! - `java/optional`: `[EEE ]MMM [ ]d[ yyyy] HH:mm:ss[.SSS][ z]`, each
//!   section tried where it stands, so its miss backs into each in turn.
//! - `strptime`: the jiff format that reads the same text as `java/iso`, for
//!   what the translation costs.
//! - `strptime/httpdate`: an access log's timestamp, `%d/%b/%Y:%H:%M:%S %z`,
//!   the date step of grippo-bench's app group (`transform`).
//! - `epoch`: `Auto` against the unit named, on a millisecond count.
//! - `render/*`: one instant written as RFC 3339 with milliseconds, through
//!   the Java-style pattern that spells the same text, and through the
//!   strftime format that does, in a fixed zone.
//! - `cache/hit`: a format looked up by its text once it is built.
//!
//! Run with `cargo bench --bench time --features time`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use grippo::time::{
    EpochUnit, FormatCache, Fraction, IsoProfile, RenderFormat, StrptimeDialect, TimeDefaults,
    TimeFormat, parse, parse_any, render_into,
};
use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};

fn bench(c: &mut Criterion) {
    let d = TimeDefaults {
        year: Some(2026),
        ..TimeDefaults::default()
    };
    let java = |p: &str| TimeFormat::strptime(StrptimeDialect::Java, p).unwrap();
    let cases: [(&str, TimeFormat, &[u8], &[u8]); 8] = [
        (
            "iso8601",
            TimeFormat::Iso(IsoProfile::GROK),
            b"2026-11-30T10:00:01.123+11:00",
            b"2026-11-30X10:00:01.123+11:00",
        ),
        (
            "epoch/seconds",
            TimeFormat::Epoch(EpochUnit::Auto),
            b"1764460800",
            b"1764460800x",
        ),
        (
            "java/iso",
            java("yyyy-MM-dd'T'HH:mm:ss.SSSXXX"),
            b"2026-11-30T10:00:01.123+11:00",
            b"2026-11-30 10:00:01.123+11:00",
        ),
        (
            "java/optional",
            java("[EEE ]MMM [ ]d[ yyyy] HH:mm:ss[.SSS][ z]"),
            b"Nov 30 2026 10:00:01",
            b"Nov 30 2026 10-00-01",
        ),
        (
            "strptime",
            TimeFormat::strptime(StrptimeDialect::Jiff, "%Y-%m-%dT%H:%M:%S.%f%:z").unwrap(),
            b"2026-11-30T10:00:01.123+11:00",
            b"2026-11-30 10:00:01.123+11:00",
        ),
        (
            "strptime/httpdate",
            TimeFormat::strptime(StrptimeDialect::Jiff, "%d/%b/%Y:%H:%M:%S %z").unwrap(),
            b"10/Oct/2000:13:55:36 -0700",
            b"10/Oct/2000 13:55:36 -0700",
        ),
        (
            "epoch/auto",
            TimeFormat::Epoch(EpochUnit::Auto),
            b"1764460800123",
            b"1764460800123x",
        ),
        (
            "epoch/millis",
            TimeFormat::Epoch(EpochUnit::Millis),
            b"1764460800123",
            b"1764460800123x",
        ),
    ];
    for (name, format, hit, miss) in &cases {
        assert!(parse(format, hit, &d).is_ok(), "{name} hit");
        assert!(parse(format, miss, &d).is_err(), "{name} miss");
        let mut g = c.benchmark_group(format!("time/{name}"));
        g.bench_function("hit", |b| {
            b.iter(|| black_box(parse(black_box(format), black_box(hit), &d)));
        });
        g.bench_function("miss", |b| {
            b.iter(|| black_box(parse(black_box(format), black_box(miss), &d)));
        });
        g.finish();
    }
    // A list tried in order, as a config that accepts several forms runs it.
    let lists: [(&str, Vec<TimeFormat>); 2] = [
        (
            "iso_then_epoch",
            vec![
                TimeFormat::Iso(IsoProfile::GROK),
                TimeFormat::Epoch(EpochUnit::Auto),
            ],
        ),
        (
            "strptime_then_epoch",
            vec![
                TimeFormat::strptime(StrptimeDialect::Jiff, "%Y-%m-%dT%H:%M:%S%:z").unwrap(),
                TimeFormat::Epoch(EpochUnit::Auto),
            ],
        ),
    ];
    for (name, formats) in &lists {
        let epoch: &[u8] = b"1764460800123";
        assert!(parse_any(formats, epoch, &d).is_ok(), "{name}");
        c.bench_function(&format!("time/any/{name}/epoch"), |b| {
            b.iter(|| black_box(parse_any(black_box(formats), black_box(epoch), &d)));
        });
    }
}

fn bench_render(c: &mut Criterion) {
    let ts: Timestamp = "2026-11-30T00:00:01.123Z".parse().unwrap();
    let zone = TimeZone::fixed(Offset::from_hours(11).unwrap());
    let cases = [
        ("rfc3339", RenderFormat::Rfc3339(Fraction::Digits(3))),
        (
            "java",
            RenderFormat::strftime(StrptimeDialect::Java, "yyyy-MM-dd'T'HH:mm:ss.SSSXXX").unwrap(),
        ),
        (
            "strftime",
            RenderFormat::strftime(StrptimeDialect::Jiff, "%Y-%m-%dT%H:%M:%S%.3f%:z").unwrap(),
        ),
    ];
    let mut out = String::with_capacity(64);
    for (name, format) in &cases {
        out.clear();
        render_into(ts, format, &zone, &mut out).unwrap();
        assert_eq!(out, "2026-11-30T11:00:01.123+11:00", "{name}");
        c.bench_function(&format!("time/render/{name}"), |b| {
            b.iter(|| {
                out.clear();
                render_into(black_box(ts), black_box(format), &zone, &mut out)
            });
        });
    }
    let cache = FormatCache::default();
    let text = "yyyy-MM-dd'T'HH:mm:ss.SSSXXX";
    cache.time_format(StrptimeDialect::Java, text).unwrap();
    c.bench_function("time/cache/hit", |b| {
        b.iter(|| cache.time_format(StrptimeDialect::Java, black_box(text)));
    });
}

criterion_group!(benches, bench, bench_render);
criterion_main!(benches);
