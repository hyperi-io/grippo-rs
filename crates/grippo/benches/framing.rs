// Project:   grippo
// File:      crates/grippo/benches/framing.rs
// Purpose:   Each stream, container and JSON framer against a plain memchr split
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! 2,000 records of about 200 bytes, ours whole by each framer, beside a
//! memchr split of the same records one a line. A `memchr` arm is the floor
//! for its framer, not a rival: it finds the delimiters and does nothing
//! else.
//!
//! Run with `cargo bench --bench framing --features framing,format-cri`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]
#![allow(
    clippy::significant_drop_tightening,
    reason = "a benchmark group lives for its benches"
)]

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Instant;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::format;
use grippo::framing::{
    ContainerConfig, ContainerFormat, FrameState, FramingConfig, JsonPointerConfig, StreamConfig,
    StreamSplit,
};
use grippo::parse::{ParseConfig, ParsePlan};

const RECORDS: usize = 2000;

/// A JSON record of about 200 bytes, different for each `n`.
fn record(n: usize) -> String {
    format!(
        r#"{{"time":"2026-11-30T21:{:02}:{:02}.123Z","host":"web{:02}","level":"info","msg":"request {n} served in {} ms","path":"/api/v1/items/{n}","status":200}}"#,
        n % 60,
        (n / 60) % 60,
        n % 17,
        n % 997
    )
}

/// A syslog message of about 200 bytes.
fn message(n: usize) -> String {
    format!(
        "<134>1 2026-11-30T21:{:02}:{:02}Z web{:02} app {n} - - request {n} served in {} ms for /api/v1/items/{n} by a client somewhere out there on the network",
        n % 60,
        (n / 60) % 60,
        n % 17,
        n % 997
    )
}

fn plan(framing: FramingConfig) -> ParsePlan {
    let mut config = ParseConfig::from_chain("cri").unwrap();
    config.framing = framing;
    ParsePlan::compile(&config, &format::Formats::stock()).unwrap()
}

fn stream(split: StreamSplit) -> FramingConfig {
    let mut c = StreamConfig::default();
    c.split = split;
    FramingConfig::Stream(c)
}

fn container(format: ContainerFormat) -> FramingConfig {
    let mut c = ContainerConfig::default();
    c.format = format;
    FramingConfig::Container(c)
}

/// One arm pair: the framer on `body`, and memchr splitting `lines` at
/// `delimiter`.
fn pair(c: &mut Criterion, name: &str, framing: FramingConfig, body: &[u8], lines: &[u8]) {
    let container = matches!(framing, FramingConfig::Container(_));
    let plan = plan(framing);
    let now = Instant::now();
    let delimiter = if name == "nul" { 0 } else { b'\n' };
    let mut state = FrameState::default();
    let (mut frames, mut last) = (Vec::new(), Vec::new());
    plan.frame(body, &mut state, now, &mut frames).unwrap();
    plan.finish(&mut state, &mut last).unwrap();
    assert!(last.is_empty(), "{name}: a frame held to the end");
    let ours: Vec<&[u8]> = frames.iter().map(|f| f.bytes.as_ref()).collect();
    let same = if container {
        // A frame is a line of the same format, and every fourth message runs on into the next.
        let texts = (0..RECORDS).filter(|n| n % 4 != 0).map(|n| {
            (n - usize::from(n % 4 == 1)..=n)
                .map(message)
                .collect::<String>()
        });
        let holds = |(ours, text): (&&[u8], String)| memchr::memmem::find(ours, text.as_bytes());
        ours.len() == texts.clone().count()
            && ours.iter().zip(texts).all(|one| holds(one).is_some())
    } else {
        lines.split(|&b| b == delimiter).take(RECORDS).eq(ours)
    };
    assert!(same, "{name}: the framer gives other frames");
    let mut g = c.benchmark_group(format!("framing/{name}"));
    g.throughput(Throughput::Bytes(body.len() as u64));
    g.bench_function("framer", |b| {
        b.iter(|| {
            let mut state = FrameState::default();
            let mut frames = Vec::with_capacity(RECORDS);
            plan.frame(black_box(body), &mut state, now, &mut frames)
                .unwrap();
            plan.finish(&mut state, &mut Vec::new()).unwrap();
            black_box(frames.len())
        });
    });
    g.throughput(Throughput::Bytes(lines.len() as u64));
    g.bench_function("memchr", |b| {
        b.iter(|| {
            let mut frames: Vec<&[u8]> = Vec::with_capacity(RECORDS);
            let mut at = 0;
            for end in memchr::memchr_iter(delimiter, black_box(lines)) {
                frames.push(&lines[at..end]);
                at = end + 1;
            }
            black_box(frames.len())
        });
    });
    g.finish();
}

fn joined(records: &[String], before: &str, after: &str) -> Vec<u8> {
    records
        .iter()
        .flat_map(|r| [before, r.as_str(), after])
        .collect::<String>()
        .into_bytes()
}

fn bench(c: &mut Criterion) {
    let json: Vec<String> = (0..RECORDS).map(record).collect();
    let syslog: Vec<String> = (0..RECORDS).map(message).collect();
    let ndjson = joined(&json, "", "\n");
    let lf = joined(&syslog, "", "\n");

    pair(c, "lf", stream(StreamSplit::Lf), &lf, &lf);
    let mut counted = String::new();
    for m in &syslog {
        write!(counted, "{} {m}", m.len()).unwrap();
    }
    let counted = counted.into_bytes();
    pair(
        c,
        "octet_counted",
        stream(StreamSplit::OctetCounted),
        &counted,
        &lf,
    );
    let nul = joined(&json, "", "\0");
    pair(c, "nul", stream(StreamSplit::Nul), &nul, &nul);
    let concat = joined(&json, "", "");
    pair(
        c,
        "json_concat",
        stream(StreamSplit::JsonConcat),
        &concat,
        &ndjson,
    );
    let seq = joined(&json, "\x1e", "\n");
    pair(c, "json_seq", stream(StreamSplit::JsonSeq), &seq, &ndjson);

    let cri: Vec<String> = syslog
        .iter()
        .enumerate()
        .map(|(n, m)| {
            let tag = if n % 4 == 0 { "P" } else { "F" };
            format!("2026-11-30T21:00:00.123456789Z stdout {tag} {m}")
        })
        .collect();
    let cri_body = joined(&cri, "", "\n");
    pair(
        c,
        "cri",
        container(ContainerFormat::Cri),
        &cri_body,
        &cri_body,
    );
    let docker: Vec<String> = syslog
        .iter()
        .enumerate()
        .map(|(n, m)| {
            let end = if n % 4 == 0 { "" } else { "\\n" };
            format!(
                r#"{{"log":"{m}{end}","stream":"stdout","time":"2026-11-30T21:00:00.123456789Z"}}"#
            )
        })
        .collect();
    let docker_body = joined(&docker, "", "\n");
    pair(
        c,
        "json_file",
        container(ContainerFormat::JsonFile),
        &docker_body,
        &docker_body,
    );

    let mut pointer = JsonPointerConfig::default();
    pointer.pointer = "/items".parse().unwrap();
    let document = format!(r#"{{"next":null,"items":[{}]}}"#, json.join(",")).into_bytes();
    pair(
        c,
        "json_pointer",
        FramingConfig::JsonPointer(pointer),
        &document,
        &ndjson,
    );
}

criterion_group!(benches, bench);
criterion_main!(benches);
