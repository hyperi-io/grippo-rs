// Project:   grippo
// File:      crates/grippo-bench-harness/benches/proof.rs
// Purpose:   The harness's own bench: teardown outside the count, a declared thread set, the inventory
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `cargo bench -p grippo-bench-harness --bench proof -- --default-tool=perf --nocapture`.
//! `plain::sum` and `busy::sum` are one arm under two workloads, and `busy`'s teardown also burns a
//! known number of instructions, so equal counts show teardown is outside the count. `plain::threads`
//! starts two named threads in setup, the set `strace -f -e trace=clone,clone3` must show.

#![allow(missing_docs, reason = "the bench macros generate the items")]
#![allow(
    clippy::expect_used,
    reason = "a proof thread that fails to start is a bench bug"
)]
#![allow(
    clippy::significant_drop_tightening,
    reason = "Gungraun's library_benchmark macro holds a lock to its end"
)]

use std::hint::black_box;
use std::sync::mpsc;
use std::thread;

use grippo_bench_harness::gungraun;
use grippo_bench_harness::{Allocator, Arm, Case, Done, case, config, run, select, teardown};
use gungraun::{library_benchmark, library_benchmark_group, main};

const N: usize = 100_000;
const BURN: u64 = 1_000_000;

/// Two threads that wait on their channel, named and started before setup returns.
fn parked_threads() -> Vec<mpsc::Sender<()>> {
    let (ready_tx, ready_rx) = mpsc::channel();
    let senders: Vec<_> = ["proof-a", "proof-b"]
        .map(|name| {
            let (tx, rx) = mpsc::channel::<()>();
            let ready = ready_tx.clone();
            let started = thread::Builder::new().name(name.into()).spawn(move || {
                ready.send(()).ok();
                rx.recv().ok();
            });
            started.expect("a proof thread");
            tx
        })
        .into();
    ready_rx.iter().take(2).for_each(drop);
    senders
}

/// Iteration i makes 3 * i, so the digest is 3 * (0 + 1 + ... + N - 1).
const DIGEST: u64 = 3 * (N as u64) * (N as u64 - 1) / 2;

fn sum_arm() -> Arm {
    Arm::new("sum", N, || {
        select(b"proof");
        Box::new(|i| 3 * i as u64)
    })
    .expect(DIGEST)
    .control()
}

fn arms() -> Vec<Arm> {
    vec![
        sum_arm(),
        Arm::new("threads", N, || {
            select(b"proof");
            let held = parked_threads();
            Box::new(move |i| {
                let _parked = &held;
                3 * i as u64
            })
        })
        .threads(["proof-a", "proof-b"])
        .expect(DIGEST),
    ]
}

fn prepare(name: &str) -> Case {
    case("P1", &arms(), name)
}

fn prepare_busy(name: &str) -> Case {
    case("P2", &[sum_arm()], name)
}

fn busy_teardown(done: Done) {
    teardown(done);
    let burnt = (0..BURN).fold(0_u64, |acc, x| black_box(acc ^ x));
    println!("BURN {BURN} {burnt}");
}

#[library_benchmark(setup = prepare, teardown = teardown)]
#[bench::sum("sum")]
#[bench::threads("threads")]
fn plain(case: Case) -> Done {
    black_box(run(case))
}

#[library_benchmark(setup = prepare_busy, teardown = busy_teardown)]
#[bench::sum("sum")]
fn busy(case: Case) -> Done {
    black_box(run(case))
}

library_benchmark_group!(name = proof, benchmarks = [plain, busy]);
main!(
    config = config(
        Allocator::Glibc,
        "proof::proof",
        &[("P1", "plain", arms()), ("P2", "busy", vec![sum_arm()])],
        std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/corpus"))
    ),
    library_benchmark_groups = proof
);
