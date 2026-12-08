// Project:   grippo
// File:      crates/grippo/benches/prometheus.rs
// Purpose:   Prometheus text lines read by grippo
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A generated scrape of a node and a service, read a line at a time:
//!
//! - `grippo_reader`: [`PrometheusReader::line`] into a sink that counts
//!   bytes, so the reader's own work is what's timed.
//!
//! ```text
//! cargo bench --bench prometheus --features format-prometheus
//! ```

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]

use std::fmt::Write as _;
use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::format::prometheus::{PrometheusLine, PrometheusReader};
use grippo::parse::{FieldSink, FieldValue, SinkMark};

/// Counts the bytes written, so nothing is kept.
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

/// A scrape of 40 counters, 20 gauges and 10 histograms of 12 buckets, each
/// with 2 to 4 labels.
fn scrape() -> String {
    let mut text = String::new();
    for m in 0..40 {
        let _ = writeln!(text, "# HELP svc_requests_{m}_total Requests handled.");
        let _ = writeln!(text, "# TYPE svc_requests_{m}_total counter");
        for code in ["200", "404", "500"] {
            let _ = writeln!(
                text,
                r#"svc_requests_{m}_total{{method="get",code="{code}",handler="/api/v1/items"}} {} 1764547200000"#,
                m * 1000 + 17
            );
        }
    }
    for m in 0..20 {
        let _ = writeln!(text, "# TYPE node_filesystem_{m}_bytes gauge");
        let _ = writeln!(
            text,
            r#"node_filesystem_{m}_bytes{{device="/dev/nvme0n1p{m}",fstype="ext4"}} 4.9152e+11"#
        );
    }
    for m in 0..10 {
        let _ = writeln!(text, "# TYPE rpc_{m}_seconds histogram");
        for le in [
            "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "+Inf",
        ] {
            let _ = writeln!(
                text,
                r#"rpc_{m}_seconds_bucket{{service="checkout",le="{le}"}} {}"#,
                m * 31 + 7
            );
        }
        let _ = writeln!(text, r#"rpc_{m}_seconds_sum{{service="checkout"}} 53.25"#);
        let _ = writeln!(text, r#"rpc_{m}_seconds_count{{service="checkout"}} 1007"#);
    }
    text
}

fn benches(c: &mut Criterion) {
    let text = scrape();
    let lines: Vec<&str> = text.lines().collect();
    let samples = lines.iter().filter(|l| !l.starts_with('#')).count();
    eprintln!(
        "{} lines, {samples} samples, {} bytes",
        lines.len(),
        text.len()
    );

    let mut reader = PrometheusReader::new();
    let read = lines
        .iter()
        .filter(|l| {
            matches!(
                reader.line(l.as_bytes(), &mut Count(0)),
                Ok(PrometheusLine::Sample(_))
            )
        })
        .count();
    assert_eq!(read, samples);

    let mut group = c.benchmark_group("prometheus/scrape");
    group.throughput(Throughput::Bytes(text.len() as u64));
    group.bench_function("grippo_reader", |b| {
        b.iter(|| {
            let mut reader = PrometheusReader::new();
            let mut sink = Count(0);
            for line in &lines {
                let _ = reader.line(black_box(line.as_bytes()), &mut sink);
            }
            sink.0
        });
    });
    group.finish();
}

criterion_group!(prometheus, benches);
criterion_main!(prometheus);
