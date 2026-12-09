// Project:   grippo
// File:      crates/grippo/benches/time_vs_crates.rs
// Purpose:   Timestamps against the crates a developer would use: the time a call takes, per row and arm
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The rows of `common/time_rows.rs` in Criterion, one group a row and one function an arm. Every
//! arm of a row reads the same sample slice, one sample a call in order, and each is held to
//! jiff's instant on every sample before it is timed. A call goes through one boxed closure in
//! every arm, so the cost of that is the same in each.
//!
//! `examples/instr_time.rs` counts the instructions of the same rows. Run with
//! `cargo bench --bench time_vs_crates --features time-tz -- --output-format bencher`, which
//! prints each arm's median.

use std::hint::black_box;
use std::time::Duration;

use criterion::Criterion;

#[path = "common/time_rows.rs"]
mod rows;

fn bench(c: &mut Criterion) {
    for row in rows::rows() {
        rows::assert_row(&row);
        let samples = row.samples;
        let mut group = c.benchmark_group(format!("time/{}", row.name));
        for arm in &row.arms {
            group.bench_function(&arm.name, |b| {
                let mut call = arm.make();
                let mut k = 0;
                b.iter(|| {
                    let at = k;
                    k = if k + 1 == samples.len() { 0 } else { k + 1 };
                    black_box(call(black_box(samples[at]), at))
                });
            });
        }
        group.finish();
    }
}

fn main() {
    let mut c = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
        .configure_from_args();
    bench(&mut c);
    c.final_summary();
}
