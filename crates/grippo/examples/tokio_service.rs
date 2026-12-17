// Project:   grippo
// File:      crates/grippo/examples/tokio_service.rs
// Purpose:   A receiver on tokio: engines built off the runtime, records framed, parsed and scrubbed
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A receiver on a multi-thread tokio runtime, over the corpus's syslog lines
//! and one 64 KiB line made of them:
//!
//! - the plan and the scrubber built on the blocking pool with `build`,
//! - records framed off a reader with `framing::tokio::frames`,
//! - each record parsed inline, and scrubbed through `sized`, so the big one
//!   hands its worker off, holding one of `BIG_CALLS` permits so a burst of
//!   big scrubs takes at most that many blocking threads (builds and other
//!   blocking work need their own room in the pool),
//! - `consume_budget().await` once a record, so the loop yields.
//!
//! `cargo run --release --example tokio_service --features tokio,scrub,format-syslog`

use std::error::Error;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;

use futures_core::Stream;
use grippo::format::Formats;
use grippo::framing::{StreamConfig, StreamFrame};
use grippo::parse::{Fields, ParsePlan, ParseStatus};
use grippo::scrub::{Scrubber, TextBytes};
use grippo::tokio::{Work, build, sized};
use grippo_testkit::corpus;
use tokio::runtime::Builder;
use tokio::sync::Semaphore;

/// The big records scrubbed at once.
const BIG_CALLS: usize = 2;

type Failure = Box<dyn Error + Send + Sync>;

/// What the receiver saw.
#[derive(Debug, Default)]
struct Tally {
    records: usize,
    parsed: usize,
    scrubbed: usize,
    biggest: usize,
}

/// The corpus's syslog lines, then one line of them joined to 64 KiB, each
/// ending in LF: the bytes a socket would carry.
fn stream() -> Vec<u8> {
    let mut lines = Vec::new();
    corpus::for_each_record("syslog", |r| lines.push(r.bytes.to_vec()));
    let mut out = Vec::new();
    for line in &lines {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    let mut big = Vec::new();
    for line in lines.iter().cycle() {
        if big.len() >= 64 << 10 {
            break;
        }
        big.extend_from_slice(line);
        big.push(b' ');
    }
    out.extend_from_slice(&big);
    out.push(b'\n');
    out
}

async fn receive(
    reader: &[u8],
    plan: Arc<ParsePlan>,
    scrubber: Arc<Scrubber>,
    big_calls: Arc<Semaphore>,
) -> Result<Tally, Failure> {
    let mut frames = grippo::framing::tokio::frames(reader, &StreamConfig::default());
    let mut scan = plan.scratch();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    let mut tally = Tally::default();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut frames).poll_next(cx)).await {
        tokio::task::coop::consume_budget().await;
        let StreamFrame::Record(record) = frame? else {
            continue;
        };
        tally.records += 1;
        tally.biggest = tally.biggest.max(record.len());
        let mut fields = Fields::new();
        if plan.parse_with(&record, &mut scan, &mut fields).status() == ParseStatus::Parsed {
            tally.parsed += 1;
        }
        let mut text = TextBytes(record.to_vec());
        report.clear();
        let permit = if text.0.len() > Work::Scrub.inline_bytes() {
            Some(big_calls.acquire().await?)
        } else {
            None
        };
        let changed = sized(Work::Scrub, text.0.len(), || {
            scrubber.scrub_in_place_with(&mut text, &mut scratch, &mut report)
        });
        drop(permit);
        tally.scrubbed += usize::from(changed);
    }
    Ok(tally)
}

async fn serve() -> Result<Tally, Failure> {
    let scrubber = Arc::new(build(Scrubber::bundled).await??);
    let plan = build(|| ParsePlan::from_chain("syslog", &Formats::stock()));
    let plan = Arc::new(plan.await??);
    let input: &'static [u8] = Vec::leak(stream());
    let big_calls = Arc::new(Semaphore::new(BIG_CALLS));
    tokio::spawn(receive(input, plan, scrubber, big_calls)).await?
}

fn main() -> Result<(), Failure> {
    let runtime = Builder::new_multi_thread().worker_threads(2).build()?;
    let tally = runtime.block_on(serve())?;
    println!("{tally:?}");
    if tally.parsed == 0 || tally.biggest < 64 << 10 {
        return Err(format!("expected parsed records and a 64 KiB one: {tally:?}").into());
    }
    Ok(())
}
