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
use grippo::framing::{FrameState, FramingConfig, FramingPlan, StreamConfig, StreamSplit};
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

fn plan(split: StreamSplit) -> FramingPlan {
    let mut config = StreamConfig::default();
    config.split = split;
    FramingPlan::new(FramingConfig::Stream(config)).unwrap()
}

/// An arm that frames one record a call, each under `wrap`.
fn arm(name: &'static str, split: StreamSplit, wrap: fn(&[u8]) -> Vec<u8>) -> Arm {
    Arm::new(name, move || {
        let recs: &'static [Vec<u8>] = Vec::leak(records().iter().map(|r| wrap(r)).collect());
        let plan = plan(split);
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
        arm("concat", StreamSplit::JsonConcat, <[u8]>::to_vec),
        arm("seq", StreamSplit::JsonSeq, |r| {
            [&[0x1e][..], r, b"\n"].concat()
        }),
        arm("array", StreamSplit::JsonArray, |r| {
            [b"[", r, b"]"].concat()
        }),
    ];
    instr::run("instr_json_frame", &arms)
}
