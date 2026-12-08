// Project:   grippo
// File:      crates/grippo/examples/instr_json_frame.rs
// Purpose:   The JSON stream framers' cost: the corpus's JSON records cut from a stream
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The corpus's JSON records through the JSON stream framers, one record an
//! iteration:
//!
//! - `concat`: each record as `json_concat` frames it.
//! - `seq`: each record behind an RS byte, as `json_seq` frames it.
//! - `array`: the records of one document as `json_array` frames them, an
//!   iteration a record.
//! - `pointer`: each record as the one element of `/records` in a document
//!   with a field before it, as `json_pointer` frames it.
//! - `file`: each record as the `log` string of a json-file line, as the
//!   `json_file` container frames it.
//!
//! Run `instr_json_frame concat 200000` under `perf stat -e instructions:u`,
//! or `scripts/bench_optimised.py --instructions instr_json_frame`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;
use std::time::Instant;

use grippo::format::ndjson::Ndjson;
use grippo::framing::{
    ContainerConfig, ContainerFormat, FrameState, FramingConfig, FramingPlan, JsonPointerConfig,
    StreamConfig, StreamSplit,
};
use grippo::parse::{Fields, Parser};
use instr::{Arm, Iteration};

/// Each JSON object of the corpus.
fn records() -> &'static [Vec<u8>] {
    let ndjson = Ndjson::new();
    let mut out = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        if r.bytes.first() == Some(&b'{') && ndjson.parse(r.bytes, &mut Fields::new()).is_ok() {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(!out.is_empty(), "the corpus has no JSON record");
    Vec::leak(out)
}

fn stream(split: StreamSplit) -> FramingConfig {
    let mut config = StreamConfig::default();
    config.split = split;
    FramingConfig::Stream(config)
}

fn pointer() -> FramingConfig {
    let mut config = JsonPointerConfig::default();
    config.pointer = "/records".parse().unwrap();
    FramingConfig::JsonPointer(config)
}

fn json_file() -> FramingConfig {
    let mut config = ContainerConfig::default();
    config.format = ContainerFormat::JsonFile;
    FramingConfig::Container(config)
}

/// `record` as one json-file line. Some corpus records span lines, so control
/// bytes are escaped as `\u00XX`.
fn json_file_line(record: &[u8]) -> Vec<u8> {
    let mut line = b"{\"log\":\"".to_vec();
    for &b in record {
        match b {
            b'\\' | b'"' => line.extend_from_slice(&[b'\\', b]),
            0..0x20 => line.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
            _ => line.push(b),
        }
    }
    line.extend_from_slice(
        b"\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-08T09:00:00.000000000Z\"}\n",
    );
    line
}

/// An arm that frames one record a call, each under `wrap`.
fn arm(name: &'static str, config: fn() -> FramingConfig, wrap: fn(&[u8]) -> Vec<u8>) -> Arm {
    Arm::new(name, move || {
        let recs: &'static [Vec<u8>] = Vec::leak(records().iter().map(|r| wrap(r)).collect());
        let plan = FramingPlan::new(config()).unwrap();
        let now = Instant::now();
        let mut frames = Vec::new();
        let iteration: Iteration = Box::new(move |i: usize| {
            frames.clear();
            let mut state = FrameState::default();
            plan.frame(&recs[i % recs.len()], &mut state, now, &mut frames)
                .unwrap();
            frames.len() as u64
        });
        iteration
    })
}

fn main() -> ExitCode {
    let arms = vec![
        arm("concat", || stream(StreamSplit::JsonConcat), <[u8]>::to_vec),
        arm(
            "seq",
            || stream(StreamSplit::JsonSeq),
            |r| [&[0x1e][..], r, b"\n"].concat(),
        ),
        arm(
            "array",
            || stream(StreamSplit::JsonArray),
            |r| [b"[", r, b"]"].concat(),
        ),
        arm("pointer", pointer, |r| {
            [&b"{\"count\":1,\"records\":["[..], r, b"]}"].concat()
        }),
        arm("file", json_file, json_file_line),
    ];
    instr::run("instr_json_frame", &arms)
}
