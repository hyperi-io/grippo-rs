// Project:   grippo
// File:      crates/grippo-bench/benches/part/main.rs
// Purpose:   The worked bench of one part, to copy for your own
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `cargo bench -p grippo-bench --bench part -- --default-tool=perf --nocapture`
//! counts the instructions of each side in `part.rs`. The rival's divided by
//! the part's is the faster figure of its score.
//!
//! For a part in your own crate:
//!
//! - put this file and `part.rs` in `benches/part/`, and delete the `#[path]` line above `mod part;`
//! - in `part.rs`, set `PART` to your part and `VALUES` to text from your own data
//! - add `grippo` from crates.io with its `grok` feature, unless you have it
//! - add the dev-dependency `bench-harness`, from git at the `rev` in grippo's `crates/grippo-bench/Cargo.toml`
//! - add the dev-dependency `regex` from crates.io, unless you have it, and copy the `regex` line under `[patch.crates-io]` in grippo's root `Cargo.toml` to yours. The crates.io `regex` shares grippo's `regex-automata`, which turns on a full DFA that `regex` leaves off, so you'd race another engine
//! - add a `[[bench]]` entry with `name = "part"` and `harness = false`
//! - `cargo install gungraun-runner --version V`, where `V` is the `gungraun` version in your `Cargo.lock`
//! - run the command above without `-p grippo-bench`
//!
//! It runs on Linux with `perf`.

#![allow(missing_docs, reason = "the bench macros generate the items")]
#![allow(
    clippy::expect_used,
    reason = "a side that fails to build is a bench bug"
)]
#![allow(
    clippy::significant_drop_tightening,
    reason = "Gungraun's library_benchmark macro holds a lock to its end"
)]

#[cfg(target_os = "linux")]
use std::hint::black_box;

#[cfg(target_os = "linux")]
#[path = "../../../grippo/benches/common/part.rs"]
mod part;

#[cfg(target_os = "linux")]
use bench_harness::{
    Allocator, Arm, Case, Done, case, config, gungraun, run, select_all, teardown,
};
#[cfg(target_os = "linux")]
use gungraun::{library_benchmark, library_benchmark_group, main};

/// Passes over the values an iteration, so the little the harness does after each one doesn't show.
#[cfg(target_os = "linux")]
const PASSES: usize = 1_000;

/// The arm `name`, which reads each value where the rival does or stops before it counts.
#[cfg(target_os = "linux")]
fn arm<S: Fn(&str) -> usize + 'static>(name: &'static str, side: fn() -> S) -> Arm {
    let records = PASSES * part::VALUES.len();
    let rival = part::rival();
    let ends: usize = part::VALUES.iter().map(|value| rival(value)).sum();
    Arm::batch(name, 10_000, records, move || {
        select_all(part::VALUES);
        let (side, rival) = (side(), part::rival());
        for value in part::VALUES {
            assert_eq!(side(value), rival(value), "{name} on {value:?}");
        }
        Box::new(move |_| {
            let mut sum = 0;
            for _ in 0..PASSES {
                for value in black_box(part::VALUES) {
                    sum += side(value) as u64;
                }
            }
            (sum, records as u64)
        })
    })
    .expect((PASSES * ends) as u64)
}

#[cfg(target_os = "linux")]
fn arms() -> Vec<Arm> {
    vec![
        arm("part-grippo", || part::part(&part::PART)),
        // A change to your scan leaves the rival alone, so a move in its count is the build's.
        arm("part-regex", part::rival).control(),
    ]
}

#[cfg(target_os = "linux")]
fn setup(name: &str) -> Case {
    case("part", &arms(), name)
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup, teardown = teardown)]
#[bench::part_grippo("part-grippo")]
#[bench::part_regex("part-regex")]
fn part_bench(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
library_benchmark_group!(name = app, benchmarks = [part_bench]);
#[cfg(target_os = "linux")]
main!(
    config = config(
        Allocator::glibc(),
        "part::app",
        &[("part", "part_bench", arms())],
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
    ),
    library_benchmark_groups = app
);

#[cfg(not(target_os = "linux"))]
fn main() {}
