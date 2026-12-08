// Project:   grippo
// File:      crates/grippo/examples/tokio_handoff.rs
// Purpose:   A big scrub in place or through grippo::tokio::sized: its own time, and a ticker's lateness beside it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Two runs on a 4-worker runtime, over real corpus lines joined into one
//! record, scrubbed with `Scrubber::gitleaks()`:
//!
//! - `elapsed`: one scrub at 1, 2 and 10 times `Work::Scrub.inline_bytes()`,
//!   in place and through `sized`, with the runtime otherwise idle and then
//!   beside four tasks that scrub a 2 KiB record and yield, in a loop.
//!   Prints the median and p99 in us.
//! - `ticker`: a 1 ms `interval` beside four tasks scrubbing 1 MiB records, in
//!   place and through `sized`. Prints the ticker's lateness, median, p99 and
//!   worst, in us.
//!
//! `cargo run --release --example tokio_handoff --features tokio,scrub -- elapsed|ticker`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness that fails to build is a bench bug"
)]

use std::hint::black_box;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use grippo::scrub::{Report, ScrubScratch, Scrubber};
use grippo::tokio::{Work, sized};
use grippo_testkit::corpus;
use tokio::runtime::{Builder, Runtime};

const WORKERS: usize = 4;

/// Real corpus lines joined by LF to at least `bytes`, cut to `bytes`.
fn record(bytes: usize) -> Arc<Vec<u8>> {
    let mut lines = Vec::new();
    corpus::for_each_record_of(&["syslog", "mixed"], |r| lines.push(r.bytes.to_vec()));
    assert!(!lines.is_empty(), "the corpus has no text line");
    let mut out = Vec::with_capacity(bytes + 4096);
    for line in lines.iter().cycle() {
        if out.len() >= bytes {
            break;
        }
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.truncate(bytes);
    Arc::new(out)
}

/// One scrub of `text`, in place or through `sized`.
fn scrub(
    scrubber: &Scrubber,
    text: &[u8],
    through_sized: bool,
    kept: &mut (ScrubScratch, Report),
) -> usize {
    let (scratch, report) = kept;
    report.clear();
    let mut run = || {
        scrubber
            .scrub_text_with(text, scratch, report)
            .map_or(0, |v| v.len())
    };
    if through_sized {
        sized(Work::Scrub, text.len(), run)
    } else {
        run()
    }
}

fn runtime() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_time()
        .build()
        .unwrap()
}

/// Median, p99 and worst of `samples`, in us.
fn summary(mut samples: Vec<f64>) -> (f64, f64, f64) {
    samples.sort_by(f64::total_cmp);
    let n = samples.len();
    (samples[n / 2], samples[n * 99 / 100], samples[n - 1])
}

/// Spawn `WORKERS` tasks that scrub `text` in a loop, through `sized` when
/// asked, yielding after each, until `stop` is set.
fn load(
    rt: &Runtime,
    scrubber: &Arc<Scrubber>,
    text: &Arc<Vec<u8>>,
    through_sized: bool,
    stop: &Arc<AtomicBool>,
) -> Vec<tokio::task::JoinHandle<u64>> {
    (0..WORKERS)
        .map(|_| {
            let (scrubber, text, stop) = (Arc::clone(scrubber), Arc::clone(text), Arc::clone(stop));
            rt.spawn(async move {
                let mut kept = (scrubber.scratch(), scrubber.report());
                let mut runs = 0_u64;
                while !stop.load(Ordering::Relaxed) {
                    black_box(scrub(&scrubber, &text, through_sized, &mut kept));
                    runs += 1;
                    tokio::task::yield_now().await;
                }
                runs
            })
        })
        .collect()
}

fn elapsed(scrubber: &Arc<Scrubber>) {
    println!("load\tbytes\tmode\tmedian_us\tp99_us\tn");
    let rt = runtime();
    let busy_text = record(2 << 10);
    for busy in [false, true] {
        let stop = Arc::new(AtomicBool::new(false));
        let loaders = if busy {
            load(&rt, scrubber, &busy_text, false, &stop)
        } else {
            Vec::new()
        };
        for times in [1, 2, 10] {
            let text = record(Work::Scrub.inline_bytes() * times);
            for through_sized in [false, true] {
                let n = if times == 10 { 200 } else { 1000 };
                let bytes = text.len();
                let (scrubber, text) = (Arc::clone(scrubber), Arc::clone(&text));
                let samples = rt
                    .block_on(rt.spawn(async move {
                        let mut kept = (scrubber.scratch(), scrubber.report());
                        let mut samples = Vec::with_capacity(n);
                        for _ in 0..n {
                            let start = Instant::now();
                            black_box(scrub(&scrubber, &text, through_sized, &mut kept));
                            samples.push(start.elapsed().as_secs_f64() * 1e6);
                            tokio::task::yield_now().await;
                        }
                        samples
                    }))
                    .unwrap();
                let (median, p99, _) = summary(samples);
                let load = if busy { "busy" } else { "quiet" };
                let mode = if through_sized { "sized" } else { "inline" };
                println!("{load}\t{bytes}\t{mode}\t{median:.1}\t{p99:.1}\t{n}");
            }
        }
        stop.store(true, Ordering::Relaxed);
        for loader in loaders {
            rt.block_on(loader).unwrap();
        }
    }
}

fn ticker(scrubber: &Arc<Scrubber>) {
    println!("mode\tticks\tmedian_us\tp99_us\tworst_us\tscrubs");
    let text = record(1 << 20);
    for through_sized in [false, true] {
        let rt = runtime();
        let stop = Arc::new(AtomicBool::new(false));
        let loaders = load(&rt, scrubber, &text, through_sized, &stop);
        let lateness = rt
            .block_on(rt.spawn(async {
                let mut interval = tokio::time::interval(Duration::from_millis(1));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
                let mut late = Vec::with_capacity(3000);
                for _ in 0..3000 {
                    let due = interval.tick().await;
                    late.push(due.elapsed().as_secs_f64() * 1e6);
                }
                late
            }))
            .unwrap();
        stop.store(true, Ordering::Relaxed);
        let scrubs: u64 = loaders.into_iter().map(|l| rt.block_on(l).unwrap()).sum();
        let ticks = lateness.len();
        let (median, p99, worst) = summary(lateness);
        let mode = if through_sized { "sized" } else { "inline" };
        println!("{mode}\t{ticks}\t{median:.1}\t{p99:.1}\t{worst:.1}\t{scrubs}");
    }
}

fn main() -> ExitCode {
    let scrubber = Arc::new(Scrubber::gitleaks().unwrap());
    match std::env::args().nth(1).as_deref() {
        Some("elapsed") => elapsed(&scrubber),
        Some("ticker") => ticker(&scrubber),
        _ => {
            eprintln!("usage: tokio_handoff elapsed|ticker");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
