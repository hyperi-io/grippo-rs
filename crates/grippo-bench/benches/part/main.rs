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
//! - put this file and `part.rs` in `benches/part/`, and make the `#[path]` line a plain `mod part;`
//! - add the dev-dependencies `grippo` (features `grok` and `check`), `regex`, and `bench-harness` from git at the `rev` in grippo's `crates/grippo-bench/Cargo.toml`
//! - add a `[[bench]]` entry with `name = "part"` and `harness = false`
//! - `cargo install gungraun-runner --version V`, where `V` is the `gungraun` version in your `Cargo.lock`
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
#[path = "../../../grippo/benches/common/part.rs"]
mod part;

#[cfg(target_os = "linux")]
use bench_harness::{Allocator, Arm, Case, Done, case, config, gungraun, run, select, teardown};
#[cfg(target_os = "linux")]
use gungraun::{library_benchmark, library_benchmark_group, main};

/// Passes an iteration, enough that setup doesn't show.
#[cfg(target_os = "linux")]
const PASSES: usize = 10_000;

#[cfg(target_os = "linux")]
fn arm(name: &'static str, side: fn() -> Box<dyn Fn() -> u64>) -> Arm {
    Arm::new(name, PASSES, move || {
        select(part::VALUES.join("\n").as_bytes());
        let pass = side();
        Box::new(move |_| pass())
    })
    .expect(part::DIGEST)
}

#[cfg(target_os = "linux")]
fn arms() -> Vec<Arm> {
    vec![
        arm("part-grippo", || Box::new(part::part())).control(),
        arm("part-regex", || Box::new(part::rival())),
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
    std::hint::black_box(run(arm))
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
