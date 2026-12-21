// Project:   grippo
// File:      crates/grippo/examples/instr_msgpack_frame.rs
// Purpose:   The MessagePack stream split's cost against finding value ends by hand
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Fluent Bit's 10,000 `[EventTime, {log}]` records, each arm returning the
//! bytes of the values it ends:
//!
//! - `split`: one record a call as `StreamSplit::Msgpack` frames it, a new
//!   `FrameState` each call.
//! - `split-reuse`: the same with one `FrameState` for the run.
//! - `split-each-reuse`, `split-each-chunk`: `split-reuse` and `split-chunk`
//!   through `frame_each`, each record summed in place as `marker` sums it.
//! - `rmp-serde`: one record a call read by rmp-serde into `IgnoredAny`.
//! - `marker`: one record a call walked marker by marker with rmp's
//!   `read_marker`, skipping each body by its length.
//! - `split-chunk`, `rmp-serde-chunk`, `marker-chunk`: 320 whole records a
//!   call, about 31 KiB, one `FrameState` for the run. An iteration is 320
//!   records.
//! - `split-cut`, `rmp-serde-cut`: the stream in reads of 4,096 bytes that cut
//!   records. rmp-serde holds the bytes it hasn't read and reads again from
//!   the cut record's start when the next read arrives. An iteration is a
//!   read.
//!
//! Setup holds every split arm of grippo's to the stream's records, in order, byte for
//! byte.
//!
//! Run `instr_msgpack_frame split 200000` under `perf stat -e instructions:u`,
//! or `scripts/bench_optimised.py --instructions instr_msgpack_frame`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use grippo::framing::{FrameState, FramingConfig, FramingPlan, StreamConfig, StreamSplit};
use instr::{Arm, Iteration};
use rmp::Marker;
use serde::Deserialize;
use serde::de::IgnoredAny;

/// Records a chunk arm takes a call.
const CHUNK: usize = 320;
/// Bytes a cut arm reads a call.
const READ: usize = 4096;

/// Takes `n` bytes off the front of `rd`.
fn take<'a>(rd: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = rd.split_at_checked(n)?;
    *rd = rest;
    Some(head)
}

/// A big-endian length of `n` bytes off the front of `rd`.
fn len(rd: &mut &[u8], n: usize) -> Option<usize> {
    let bytes = take(rd, n)?;
    Some(bytes.iter().fold(0, |acc, &b| (acc << 8) | usize::from(b)))
}

/// Skips one value off the front of `rd`, the way a developer walks markers
/// with rmp.
fn skip(rd: &mut &[u8]) -> Option<()> {
    let marker = rmp::decode::read_marker(rd).ok()?;
    let (body, items) = match marker {
        Marker::FixPos(_) | Marker::FixNeg(_) | Marker::Null | Marker::True | Marker::False => {
            (0, 0)
        }
        Marker::U8 | Marker::I8 => (1, 0),
        Marker::U16 | Marker::I16 => (2, 0),
        Marker::U32 | Marker::I32 | Marker::F32 => (4, 0),
        Marker::U64 | Marker::I64 | Marker::F64 => (8, 0),
        Marker::FixStr(n) => (usize::from(n), 0),
        Marker::Str8 | Marker::Bin8 => (len(rd, 1)?, 0),
        Marker::Str16 | Marker::Bin16 => (len(rd, 2)?, 0),
        Marker::Str32 | Marker::Bin32 => (len(rd, 4)?, 0),
        // An ext body is its type byte, then its data.
        Marker::FixExt1
        | Marker::FixExt2
        | Marker::FixExt4
        | Marker::FixExt8
        | Marker::FixExt16 => {
            let data = match marker {
                Marker::FixExt1 => 1,
                Marker::FixExt2 => 2,
                Marker::FixExt4 => 4,
                Marker::FixExt8 => 8,
                _ => 16,
            };
            (1 + data, 0)
        }
        Marker::Ext8 => (len(rd, 1)? + 1, 0),
        Marker::Ext16 => (len(rd, 2)? + 1, 0),
        Marker::Ext32 => (len(rd, 4)? + 1, 0),
        Marker::FixArray(n) => (0, usize::from(n)),
        Marker::Array16 => (0, len(rd, 2)?),
        Marker::Array32 => (0, len(rd, 4)?),
        Marker::FixMap(n) => (0, 2 * usize::from(n)),
        Marker::Map16 => (0, 2 * len(rd, 2)?),
        Marker::Map32 => (0, 2 * len(rd, 4)?),
        Marker::Reserved => return None,
    };
    take(rd, body)?;
    for _ in 0..items {
        skip(rd)?;
    }
    Some(())
}

/// The Fluent Bit stream.
fn stream() -> &'static [u8] {
    Vec::leak(corpus::file_bytes(
        "fluent-bit-msgpack",
        "tests/internal/data/mp/apache_10k.mp",
    ))
}

/// Each record of the Fluent Bit stream.
fn records() -> &'static [Vec<u8>] {
    let mut rd = stream();
    let mut out = Vec::new();
    while !rd.is_empty() {
        let before = rd;
        skip(&mut rd).unwrap();
        out.push(before[..before.len() - rd.len()].to_vec());
    }
    assert_eq!(
        out.len(),
        10_000,
        "the Fluent Bit stream holds 10,000 records"
    );
    Vec::leak(out)
}

/// The records `CHUNK` at a time, the last part chunk dropped.
fn chunks() -> &'static [Vec<u8>] {
    Vec::leak(
        records()
            .as_chunks::<CHUNK>()
            .0
            .iter()
            .map(|chunk| chunk.concat())
            .collect(),
    )
}

/// The stream in reads of `READ` bytes.
fn reads() -> &'static [&'static [u8]] {
    Vec::leak(stream().chunks(READ).collect())
}

fn plan() -> FramingPlan {
    let mut config = StreamConfig::default();
    config.split = StreamSplit::Msgpack;
    FramingPlan::new(FramingConfig::Stream(config)).unwrap()
}

/// Panics unless `got` is the stream's records in order, as many as `inputs` hold.
fn same_records(name: &str, inputs: &[&[u8]], got: &[Vec<u8>]) {
    let fed: usize = inputs.iter().map(|input| input.len()).sum();
    let held: usize = got.iter().map(Vec::len).sum();
    assert!(
        held == fed && got.iter().eq(records().iter().take(got.len())),
        "{name} cuts other records"
    );
}

/// The split over `inputs`, one a call, with a new state each call when
/// `fresh`.
fn split(name: &'static str, inputs: fn() -> Vec<&'static [u8]>, fresh: bool) -> Arm {
    Arm::new(name, move || -> Iteration {
        let inputs = inputs();
        let plan = plan();
        let now = Instant::now();
        let mut frames = Vec::new();
        let mut state = FrameState::default();
        let mut got = Vec::new();
        for &input in &inputs {
            plan.frame(input, &mut state, now, &mut frames).unwrap();
            got.extend(frames.iter().map(|f| f.bytes.to_vec()));
            frames.clear();
        }
        same_records(name, &inputs, &got);
        state = FrameState::default();
        Box::new(move |i: usize| {
            frames.clear();
            if fresh {
                state = FrameState::default();
            }
            plan.frame(
                black_box(inputs[i % inputs.len()]),
                &mut state,
                now,
                &mut frames,
            )
            .unwrap();
            frames.iter().map(|f| f.bytes.len() as u64).sum()
        })
    })
}

/// [`split`] through `frame_each`, summing each record in place as the
/// marker walk does.
fn split_each(name: &'static str, inputs: fn() -> Vec<&'static [u8]>) -> Arm {
    Arm::new(name, move || -> Iteration {
        let inputs = inputs();
        let plan = plan();
        let now = Instant::now();
        let mut state = FrameState::default();
        let mut got = Vec::new();
        for &input in &inputs {
            plan.frame_each(input, &mut state, now, |f| got.push(f.bytes.to_vec()))
                .unwrap();
        }
        same_records(name, &inputs, &got);
        state = FrameState::default();
        Box::new(move |i: usize| {
            let mut sum = 0;
            plan.frame_each(black_box(inputs[i % inputs.len()]), &mut state, now, |f| {
                sum += f.bytes.len() as u64;
            })
            .unwrap();
            sum
        })
    })
}

fn each_record() -> Vec<&'static [u8]> {
    records().iter().map(Vec::as_slice).collect()
}

fn each_chunk() -> Vec<&'static [u8]> {
    chunks().iter().map(Vec::as_slice).collect()
}

/// The bytes of every value rmp-serde reads from the front of `rd`, which it
/// leaves at the first value it can't finish.
fn rmp_serde_values(rd: &mut &[u8]) -> u64 {
    let mut sum = 0;
    while !rd.is_empty() {
        let before = *rd;
        let mut de = rmp_serde::Deserializer::new(&mut *rd);
        if IgnoredAny::deserialize(&mut de).is_err() {
            *rd = before;
            break;
        }
        sum += (before.len() - rd.len()) as u64;
    }
    sum
}

/// The bytes of every value the marker walk ends at the front of `rd`.
fn marker_values(mut rd: &[u8]) -> u64 {
    let mut sum = 0;
    while !rd.is_empty() {
        let before = rd;
        skip(&mut rd).unwrap();
        sum += (before.len() - rd.len()) as u64;
    }
    sum
}

fn rmp_serde(name: &'static str, inputs: fn() -> Vec<&'static [u8]>) -> Arm {
    Arm::new(name, move || -> Iteration {
        let inputs = inputs();
        Box::new(move |i: usize| {
            let mut rd = black_box(inputs[i % inputs.len()]);
            rmp_serde_values(&mut rd)
        })
    })
}

fn marker(name: &'static str, inputs: fn() -> Vec<&'static [u8]>) -> Arm {
    Arm::new(name, move || -> Iteration {
        let inputs = inputs();
        Box::new(move |i: usize| marker_values(black_box(inputs[i % inputs.len()])))
    })
}

/// rmp-serde over the stream's reads, holding a cut record's bytes until the
/// read that ends it, as a decoder on a socket does.
fn rmp_serde_cut() -> Arm {
    Arm::new("rmp-serde-cut", || -> Iteration {
        let reads = reads();
        let mut held: Vec<u8> = Vec::new();
        Box::new(move |i: usize| {
            held.extend_from_slice(black_box(reads[i % reads.len()]));
            let mut rd = held.as_slice();
            let sum = rmp_serde_values(&mut rd);
            let used = held.len() - rd.len();
            held.drain(..used);
            sum
        })
    })
}

fn main() -> ExitCode {
    instr::run(
        "instr_msgpack_frame",
        &[
            split("split", each_record, true),
            split("split-reuse", each_record, false),
            split_each("split-each-reuse", each_record),
            rmp_serde("rmp-serde", each_record),
            marker("marker", each_record),
            split("split-chunk", each_chunk, false),
            split_each("split-each-chunk", each_chunk),
            rmp_serde("rmp-serde-chunk", each_chunk),
            marker("marker-chunk", each_chunk),
            split("split-cut", || reads().to_vec(), false),
            rmp_serde_cut(),
        ],
    )
}
