// Project:   grippo
// File:      crates/grippo/benches/macros_compiled.rs
// Purpose:   grok! against the same pattern at run time and the hand-written parser
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One line three ways: the pattern compiled by `grok!`, the same pattern
//! built at run time, and the stock parser written by hand for the format.
//!
//! Run with `cargo bench -p grippo-macros --bench compiled`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok patterns, not format strings"
)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::format::{cri::Cri, syslog::Syslog};
use grippo::grok::Grok;
use grippo::parse::{FieldSink, FieldValue, Parsed, Parser, SinkMark};

/// Counts field bytes so no arm pays for storing them.
#[derive(Default)]
struct Count(usize);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.0 += value.bytes.len();
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

/// `head`, then filler to `n` bytes.
fn line(head: &str, n: usize) -> Vec<u8> {
    let mut l = head.as_bytes().to_vec();
    l.extend(
        b"lorem ipsum "
            .iter()
            .cycle()
            .take(n.saturating_sub(head.len())),
    );
    l
}

const CRI: &str =
    "^%{TIMESTAMP_ISO8601:timestamp} (?<stream>stdout|stderr) (?<flag>[FP]) %{GREEDYDATA:message}$";
const SYSLOG: &str = "^<%{NONNEGINT:pri}>%{NONNEGINT:version} %{TIMESTAMP_ISO8601:timestamp} %{NOTSPACE:hostname} %{NOTSPACE:appname} %{NOTSPACE:procid} %{NOTSPACE:msgid} - %{GREEDYDATA:message}$";

fn bench(c: &mut Criterion) {
    let cases: [(&str, &str, &dyn Parser, &dyn Parser, &dyn Parser); 2] = [
        (
            "cri",
            "2026-11-27T13:55:36.123456789Z stdout F ",
            grippo_macros::grok!(
                "^%{TIMESTAMP_ISO8601:timestamp} (?<stream>stdout|stderr) (?<flag>[FP]) %{GREEDYDATA:message}$"
            ),
            Box::leak(Box::new(Grok::builder("cri").pattern(CRI).build().unwrap())),
            Box::leak(Box::new(Cri::new())),
        ),
        (
            "syslog",
            "<34>1 2026-11-27T13:55:36.123Z web-01 app 1234 ID47 - ",
            grippo_macros::grok!(
                "^<%{NONNEGINT:pri}>%{NONNEGINT:version} %{TIMESTAMP_ISO8601:timestamp} %{NOTSPACE:hostname} %{NOTSPACE:appname} %{NOTSPACE:procid} %{NOTSPACE:msgid} - %{GREEDYDATA:message}$"
            ),
            Box::leak(Box::new(
                Grok::builder("syslog").pattern(SYSLOG).build().unwrap(),
            )),
            Box::leak(Box::new(Syslog::new())),
        ),
    ];
    for (name, head, compiled, runtime, hand) in cases {
        for size in [64, 256, 1024] {
            let hit = line(head, size);
            let miss = line("x", size);
            let mut g = c.benchmark_group(format!("{name}/{size}"));
            g.throughput(Throughput::Bytes(hit.len() as u64));
            for (arm, parser) in [("compiled", compiled), ("runtime", runtime), ("hand", hand)] {
                assert_ne!(
                    parser.parse(&hit, &mut Count::default()).unwrap(),
                    Parsed::NoMatch,
                    "{name} {arm}"
                );
                g.bench_function(format!("hit/{arm}"), |b| {
                    b.iter(|| {
                        let mut out = Count::default();
                        black_box(parser.parse(black_box(&hit), &mut out).unwrap());
                        black_box(out.0)
                    });
                });
                g.bench_function(format!("miss/{arm}"), |b| {
                    b.iter(|| {
                        let mut out = Count::default();
                        black_box(parser.parse(black_box(&miss), &mut out).unwrap());
                        black_box(out.0)
                    });
                });
            }
            g.finish();
        }
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
