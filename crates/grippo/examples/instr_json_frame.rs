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
//! - `file-many`: the same line read by hand, `log` raw and `stream` in one
//!   sonic-rs `get_many` pass, with the checks the container makes.
//! - `file-struct`: the same line deserialised by sonic-rs into a struct
//!   holding `log` and `stream`, the escapes in `log` decoded.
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

use std::borrow::Cow;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use grippo::format::ndjson::Ndjson;
use grippo::framing::{
    ContainerConfig, ContainerFormat, FrameState, FramingConfig, FramingPlan, JsonPointerConfig,
    StreamConfig, StreamSplit,
};
use grippo::parse::{Fields, Parser};
use instr::{Arm, Iteration};
use serde::Deserialize;
use sonic_rs::JsonValueTrait;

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

/// Each record as a json-file line.
fn json_file_lines() -> &'static [Vec<u8>] {
    Vec::leak(records().iter().map(|r| json_file_line(r)).collect())
}

/// Whether a json-file line's `stream` names one the container joins on.
fn known_stream(stream: Option<&str>) -> bool {
    matches!(stream, Some("stdout" | "stderr"))
}

fn file_many() -> Arm {
    Arm::new("file-many", || -> Iteration {
        let lines = json_file_lines();
        let mut tree = sonic_rs::PointerTree::new();
        tree.add_path(["log"]);
        tree.add_path(["stream"]);
        Box::new(move |i: usize| {
            let line = black_box(lines[i % lines.len()].as_slice());
            let Ok(got) = sonic_rs::get_many(line, &tree) else {
                return 0;
            };
            let last = got[0]
                .as_ref()
                .is_some_and(|log| log.as_raw_str().ends_with("\\n\""));
            u64::from(last && known_stream(got[1].as_ref().and_then(|s| s.as_str())))
        })
    })
}

#[derive(Deserialize)]
struct Line<'a> {
    #[serde(borrow)]
    log: Cow<'a, str>,
    #[serde(borrow)]
    stream: Cow<'a, str>,
}

fn file_struct() -> Arm {
    Arm::new("file-struct", || -> Iteration {
        let lines = json_file_lines();
        Box::new(move |i: usize| {
            let line = black_box(lines[i % lines.len()].as_slice());
            let Ok(read) = sonic_rs::from_slice::<Line<'_>>(line) else {
                return 0;
            };
            u64::from(read.log.ends_with('\n') && known_stream(Some(&read.stream)))
        })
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
        file_many(),
        file_struct(),
    ];
    instr::run("instr_json_frame", &arms)
}
