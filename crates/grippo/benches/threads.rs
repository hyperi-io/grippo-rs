// Project:   grippo
// File:      crates/grippo/benches/threads.rs
// Purpose:   One engine shared by many threads: the time a record as threads grow
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every thread parses or scrubs the same record in a loop, with its own
//! sink and scratch, and the figure is the slowest thread's time a record.
//! The threads live for the whole bench, as an application's workers do.
//!
//! Each case runs twice at every thread count: `shared`, one engine built
//! once for all the threads, and `own`, an engine a thread. Cores slow each
//! other down whatever the code does (shared caches, turbo, slower cores),
//! and `own` measures that. What sharing an engine costs is `shared` over
//! `own` at the same count.
//!
//! With the `metrics` feature the parse cases run again as `_counted`, with
//! a recorder installed that keeps each counter as one shared atomic, as an
//! exporter does. `batched` is the shared plan through `ParsePlan::batch`,
//! which adds to those counters once in 64 records. `fresh` is a shared grok
//! parser the bench's own thread never parsed with, so a worker owns the
//! fast slot of each pool inside it. `plain` is the shared scrubber's
//! `scrub_text`, its buffers from the rules' pool.
//!
//! Run with `cargo bench --bench threads --all-features`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a bench case that fails to build or run is a bench bug"
)]
#![allow(
    clippy::significant_drop_tightening,
    reason = "a benchmark group lives for its benches"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok pattern names its captures in braces"
)]

use std::hint::black_box;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, criterion_group, criterion_main};
use grippo::format::Formats;
use grippo::grok::Grok;
use grippo::parse::{
    FieldSink, FieldValue, ParsePlan, ParseStatus, Parsed, Parser, ScanScratch, SinkMark,
};
use grippo::scrub::{Report, ScrubScratch, Scrubber};
use grippo::strmatch::{StrMatcher, Tier};

type Group<'a> = BenchmarkGroup<'a, WallTime>;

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

/// Keeps each counter as one atomic every thread adds to.
#[cfg(feature = "metrics")]
struct Atomics;

#[cfg(feature = "metrics")]
impl metrics::Recorder for Atomics {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        metrics::Counter::from_arc(count)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

const SYSLOG_CEF: &[u8] = b"<34>1 2026-11-27T13:55:36.123Z web-01 app 1234 ID47 - \
    CEF:0|Acme|Gate|1.0|100|Login|5|src=10.0.0.1 dst=10.0.0.2 suser=alice msg=ok";

const ACCESS: &[u8] = br#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)""#;

const FLOW: &[u8] = b"10.0.0.1:443 -> 10.0.0.2:51234 tcp";

const FLOW_PATTERN: &str = "%{IP:src}:%{INT:sport} -> %{IP:dst}:%{INT:dport} %{WORD:proto}";

const WORDS: &[u8] = b"alpha beta gamma delta 42";

/// 1, 2, 4, 8 and 16 threads, as far as the host has cores, and then all of
/// them.
fn thread_counts() -> Vec<usize> {
    let cores = thread::available_parallelism().map_or(1, usize::from);
    let mut counts: Vec<usize> = [1, 2, 4, 8, 16]
        .into_iter()
        .filter(|&n| n < cores)
        .collect();
    counts.push(cores);
    counts
}

/// How far ahead a batch's start is set, so every worker has its order
/// before the start comes.
const HEAD_START: Duration = Duration::from_millis(2);

/// One bench at `threads` threads, kept alive for all of it, so a worker
/// that owns a pool's fast slot keeps it as a long-lived thread would. Each
/// sample runs `iters` records on every worker from one start time, and
/// takes the slowest worker's time. `worker` builds one thread's record
/// routine, with the scratch it keeps.
///
/// A worker waits on a clock and never on a peer, and answers on a channel
/// of its own, so one that panics fails the bench: its channel closes, and
/// the rest stop when theirs do.
fn scaled<W, R>(g: &mut Group<'_>, id: &str, threads: usize, worker: W)
where
    W: Fn() -> R + Sync,
    R: FnMut(),
{
    let worker = &worker;
    thread::scope(|scope| {
        let crew: Vec<(mpsc::Sender<(u64, Instant)>, mpsc::Receiver<Duration>)> = (0..threads)
            .map(|_| {
                let (order, batches) = mpsc::channel::<(u64, Instant)>();
                let (done, time) = mpsc::channel::<Duration>();
                scope.spawn(move || {
                    let mut record = worker();
                    while let Ok((iters, start)) = batches.recv() {
                        while Instant::now() < start {
                            std::hint::spin_loop();
                        }
                        let began = Instant::now();
                        for _ in 0..iters {
                            record();
                        }
                        if done.send(began.elapsed()).is_err() {
                            return;
                        }
                    }
                });
                (order, time)
            })
            .collect();
        g.bench_function(format!("{id}/{threads}"), |b| {
            b.iter_custom(|iters| {
                let start = Instant::now() + HEAD_START;
                for (order, _) in &crew {
                    order.send((iters, start)).expect("a bench worker died");
                }
                crew.iter()
                    .map(|(_, time)| time.recv().expect("a bench worker died"))
                    .max()
                    .unwrap_or(Duration::ZERO)
            });
        });
        // Each worker's queue closes here, and the scope waits for them.
        drop(crew);
    });
}

fn grok(name: &str, pattern: &str, line: &[u8]) -> Grok {
    let grok = Grok::builder(name).pattern(pattern).build().unwrap();
    let mut fields = Count::default();
    assert_eq!(
        grok.parse(line, &mut fields).unwrap(),
        Parsed::Done,
        "{name}"
    );
    assert!(fields.0 > 0, "{name} wrote nothing");
    grok
}

/// The plan for `chain`, which parses `line` through `layers` parsers. The
/// registry holds the stock parsers and the flow pattern as `grok:flow`.
fn plan(chain: &str, line: &[u8], layers: usize) -> ParsePlan {
    let mut parsers = Formats::stock();
    let flow = Grok::builder("grok:flow")
        .pattern(FLOW_PATTERN)
        .build()
        .unwrap();
    parsers.register(std::sync::Arc::new(flow)).unwrap();
    let plan = ParsePlan::from_chain(chain, &parsers).unwrap();
    let mut fields = Count::default();
    let outcome = plan.parse(line, &mut fields);
    assert_eq!(
        (outcome.status(), outcome.layers()),
        (ParseStatus::Parsed, layers),
        "{chain}"
    );
    assert!(fields.0 > 0, "{chain} wrote nothing");
    plan
}

fn scrubber(text: &str, redacts: bool) -> Scrubber {
    let scrubber = Scrubber::bundled().unwrap();
    let redacted = scrubber
        .scrub_text_with(
            text.as_bytes(),
            &mut scrubber.scratch(),
            &mut scrubber.report(),
        )
        .is_some();
    assert_eq!(redacted, redacts);
    scrubber
}

/// The grok and plan cases. A shared engine is built for each thread count,
/// so it holds the counters of whichever recorder is installed and no pool
/// slot owned by a thread that has gone.
fn parse_arms(c: &mut Criterion, counts: &[usize], suffix: &str) {
    for (name, pattern, line) in [
        ("combined_access", "%{COMBINEDAPACHELOG}", ACCESS),
        ("flow_pair", FLOW_PATTERN, FLOW),
        // A repeated group with a capture stays on the regex.
        ("repeated_words", "^(?:%{WORD:w} )+%{INT:n}$", WORDS),
    ] {
        let record = |grok: &Grok| {
            let mut out = Count::default();
            let parsed = grok.parse(black_box(line), &mut out).unwrap();
            black_box((parsed, out.0));
        };
        let mut g = c.benchmark_group(format!("threads/grok_{name}{suffix}"));
        for &threads in counts {
            let shared = grok(name, pattern, line);
            scaled(&mut g, "shared", threads, || || record(&shared));
            scaled(&mut g, "own", threads, || {
                let own = grok(name, pattern, line);
                move || record(&own)
            });
            // The shared parser never parsed on this thread: the first worker
            // to use each of its pools owns that pool's fast slot.
            let fresh = Grok::builder(name).pattern(pattern).build().unwrap();
            scaled(&mut g, "fresh", threads, || || record(&fresh));
        }
        g.finish();
    }

    // The last is a grok parser as the whole chain: its own tier counts are
    // the ones a batch holds.
    for (name, chain, line, layers) in [
        ("named", "syslog > cef", SYSLOG_CEF, 2),
        ("auto", "syslog > auto", SYSLOG_CEF, 2),
        ("grok", "grok:flow", FLOW, 1),
    ] {
        let record = |plan: &ParsePlan, scratch: &mut ScanScratch| {
            let mut out = Count::default();
            let outcome = plan.parse_with(black_box(line), scratch, &mut out);
            black_box((outcome.layers(), out.0));
        };
        let mut g = c.benchmark_group(format!("threads/plan_{name}{suffix}"));
        for &threads in counts {
            let shared = plan(chain, line, layers);
            scaled(&mut g, "shared", threads, || {
                let mut scratch = shared.scratch();
                let shared = &shared;
                move || record(shared, &mut scratch)
            });
            scaled(&mut g, "own", threads, || {
                let own = plan(chain, line, layers);
                let mut scratch = own.scratch();
                move || record(&own, &mut scratch)
            });
            // The shared plan again, its counts held for 64 records at a time.
            scaled(&mut g, "batched", threads, || {
                let mut batch = shared.batch();
                let mut held = 0_u32;
                move || {
                    let mut out = Count::default();
                    let outcome = batch.parse(black_box(line), &mut out);
                    black_box((outcome.layers(), out.0));
                    held += 1;
                    if held == 64 {
                        batch.publish();
                        held = 0;
                    }
                }
            });
        }
        g.finish();
    }
}

fn scrub_arms(c: &mut Criterion, counts: &[usize]) {
    // Made at run time, so the source holds nothing a scanner would flag.
    let run: String = (0..36_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
    let mut clean = String::from("2026-11-28T11:02:07.123Z INFO web03 request served ");
    while clean.len() < 250 {
        clean.push_str("upstream ok cache hit retry none ");
    }
    let secret = format!("{clean}used ghp_{run} once");
    for (name, text) in [("clean", &clean), ("secret", &secret)] {
        let record = |scrubber: &Scrubber, scratch: &mut ScrubScratch, report: &mut Report| {
            report.clear();
            black_box(scrubber.scrub_text_with(black_box(text.as_bytes()), scratch, report));
        };
        let mut g = c.benchmark_group(format!("threads/scrub_{name}"));
        for &threads in counts {
            let shared = scrubber(text, name == "secret");
            scaled(&mut g, "shared", threads, || {
                let (mut scratch, mut report) = (shared.scratch(), shared.report());
                let shared = &shared;
                move || record(shared, &mut scratch, &mut report)
            });
            scaled(&mut g, "own", threads, || {
                let own = scrubber(text, name == "secret");
                let (mut scratch, mut report) = (own.scratch(), own.report());
                move || record(&own, &mut scratch, &mut report)
            });
            // The plain call: buffers from the rules' pool, against `shared`.
            scaled(&mut g, "plain", threads, || {
                let shared = &shared;
                move || {
                    black_box(shared.scrub_text(black_box(text.as_bytes())));
                }
            });
        }
        g.finish();
    }
}

/// A Regex-tier matcher's `is_match` and `find` on a hit, the per-record test
/// a rules engine runs.
fn strmatch_arms(c: &mut Criterion, counts: &[usize]) {
    let pattern = r"user=\w+ action=(login|logout)";
    let line: &[u8] = b"2026-11-28T11:02:07.123Z INFO web03 request_id=req_abc123 user=alice action=login src=10.0.0.1";
    // A matcher no thread has searched, checked on a twin, so the first worker
    // to search it owns its pool's fast slot as an application's would.
    let matcher = || {
        let twin = StrMatcher::new(pattern).unwrap();
        assert_eq!(twin.tier(), Tier::Regex);
        assert!(twin.is_match(line));
        StrMatcher::new(pattern).unwrap()
    };
    for (name, find) in [("is_match", false), ("find", true)] {
        let record = move |m: &StrMatcher| {
            if find {
                black_box(m.find(black_box(line)));
            } else {
                black_box(m.is_match(black_box(line)));
            }
        };
        let mut g = c.benchmark_group(format!("threads/strmatch_{name}"));
        for &threads in counts {
            let shared = matcher();
            scaled(&mut g, "shared", threads, || || record(&shared));
            // Searched first on this thread, which then owns the fast slot.
            let warm = matcher();
            record(&warm);
            scaled(&mut g, "shared_warm", threads, || || record(&warm));
            scaled(&mut g, "own", threads, || {
                let own = matcher();
                move || record(&own)
            });
            // The regex crate's own pool, the control.
            let regex = &regex::bytes::Regex::new(pattern).unwrap();
            scaled(&mut g, "regex", threads, move || {
                move || {
                    if find {
                        black_box(regex.find(black_box(line)));
                    } else {
                        black_box(regex.is_match(black_box(line)));
                    }
                }
            });
        }
        g.finish();
    }
}

fn bench(c: &mut Criterion) {
    let counts = thread_counts();
    strmatch_arms(c, &counts);
    parse_arms(c, &counts, "");
    scrub_arms(c, &counts);
    #[cfg(feature = "metrics")]
    {
        metrics::set_global_recorder(Atomics).unwrap();
        parse_arms(c, &counts, "_counted");
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
