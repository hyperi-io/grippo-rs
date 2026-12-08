// Project:   grippo
// File:      crates/grippo/benches/validators.rs
// Purpose:   Criterion benchmarks of the field validators on top of their scans
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A field scan alone, and the same scan with its `validator` on the match.
//!
//! Run with `cargo bench --bench validators`.

#![allow(
    clippy::unwrap_used,
    reason = "a field missing from the table is a bench bug"
)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use grippo::field::{Scan, field, validator};

fn bench(c: &mut Criterion) {
    let mut g = c.benchmark_group("validators");
    for (name, value) in [
        ("IPV4", "10.1.2.3"),
        ("IP", "192.168.100.200"),
        ("PORT", "8443"),
    ] {
        let scan = field(name).unwrap().scan;
        let check = validator(name).unwrap();
        g.bench_function(format!("{name}_scan"), |b| {
            b.iter(|| black_box(scan(black_box(value.as_bytes()), 0)));
        });
        g.bench_function(format!("{name}_scan_validate"), |b| {
            b.iter(|| {
                let v = black_box(value.as_bytes());
                black_box(match scan(v, 0) {
                    Scan::Match(end) => check(&v[..end]),
                    _ => false,
                })
            });
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
