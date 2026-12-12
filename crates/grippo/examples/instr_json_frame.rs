// Project:   grippo
// File:      crates/grippo/examples/instr_json_frame.rs
// Purpose:   The stream framers' cost: the corpus's records cut from a stream, beside a hand split
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The corpus's records through each stream split, returning the bytes of the
//! records each arm ends. The syslog lines go through `lf`, `nul` and
//! `counted` (octet counting), and the JSON objects through `concat`, `seq`
//! (each behind an RS) and `array`. Each split has three arms:
//!
//! - `<split>`: a record a call, a new `FrameState` each call.
//! - `<split>-reuse`: a record a call, one `FrameState` for the run.
//! - `<split>-chunk`: 320 records a call, one `FrameState` for the run. An
//!   iteration is 320 records, the corpus repeated where it holds fewer.
//!
//! An `array` input is a document of its own, so `array-reuse` and
//! `array-chunk` end the stream after each call. Beside each split, a hand
//! split of the same inputs, a record and 320 records a call:
//! `lf-memchr` and `nul-memchr` a `memchr` loop, `counted-hand` a digit parse
//! and a slice, `concat-serde` `serde_json`'s stream reader into `IgnoredAny`,
//! `concat-hand` a bracket count outside strings, `seq-hand` a `memchr` split at RS
//! and `array-serde` a `serde_json` sequence visitor over `RawValue`s.
//!
//! The other arms read one record an iteration:
//!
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
use serde::de::{IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer as _};
use serde_json::value::RawValue;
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

/// Records a chunk arm takes a call.
const CHUNK: usize = 320;

/// The corpus's syslog lines that start with a priority and hold no LF, CR
/// or NUL, so each is one LF, NUL or octet-counted frame.
fn lines() -> &'static [Vec<u8>] {
    let mut out = Vec::new();
    corpus::for_each_record("syslog", |r| {
        if r.bytes.first() == Some(&b'<') && !r.bytes.iter().any(|b| b"\n\r\0".contains(b)) {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(
        out.len() >= CHUNK,
        "the corpus has {} syslog lines",
        out.len()
    );
    Vec::leak(out)
}

/// A stream split, the records it reads and how a stream holds each.
#[derive(Clone, Copy)]
struct Kind {
    name: &'static str,
    split: StreamSplit,
    records: fn() -> &'static [Vec<u8>],
    /// A record as the stream holds it.
    wrap: fn(&[u8]) -> Vec<u8>,
    /// Whether each input is a stream of its own, ended after it: a JSON
    /// array, whose chunk is one array of `CHUNK` elements.
    ends: bool,
}

const KINDS: [Kind; 6] = [
    Kind {
        name: "lf",
        split: StreamSplit::Lf,
        records: lines,
        wrap: |r| [r, b"\n"].concat(),
        ends: false,
    },
    Kind {
        name: "nul",
        split: StreamSplit::Nul,
        records: lines,
        wrap: |r| [r, b"\0"].concat(),
        ends: false,
    },
    Kind {
        name: "counted",
        split: StreamSplit::OctetCounted,
        records: lines,
        wrap: counted,
        ends: false,
    },
    Kind {
        name: "concat",
        split: StreamSplit::JsonConcat,
        records,
        wrap: <[u8]>::to_vec,
        ends: false,
    },
    Kind {
        name: "seq",
        split: StreamSplit::JsonSeq,
        records,
        wrap: |r| [&[0x1e][..], r, b"\n"].concat(),
        ends: false,
    },
    Kind {
        name: "array",
        split: StreamSplit::JsonArray,
        records,
        wrap: |r| [b"[", r, b"]"].concat(),
        ends: true,
    },
];

/// `record` behind its octet count.
fn counted(record: &[u8]) -> Vec<u8> {
    [format!("{} ", record.len()).as_bytes(), record].concat()
}

/// How a split arm is fed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Feed {
    /// A record a call, a new `FrameState` each call.
    Fresh,
    /// A record a call, one `FrameState` for the run.
    Reuse,
    /// `CHUNK` records a call, one `FrameState` for the run.
    Chunk,
}

/// What `kind`'s arms read for `feed`: a record or a chunk an input.
fn inputs(kind: Kind, feed: Feed) -> &'static [Vec<u8>] {
    let records = (kind.records)();
    // A corpus of fewer than `CHUNK` records repeats to fill one chunk.
    let cycled: Vec<&[u8]> = records
        .iter()
        .cycle()
        .take(records.len().max(CHUNK) / CHUNK * CHUNK)
        .map(Vec::as_slice)
        .collect();
    let inputs: Vec<Vec<u8>> = if feed == Feed::Chunk && kind.ends {
        cycled
            .as_chunks::<CHUNK>()
            .0
            .iter()
            .map(|rs| [&b"["[..], &rs.join(&b","[..]), b"]"].concat())
            .collect()
    } else if feed == Feed::Chunk {
        cycled
            .as_chunks::<CHUNK>()
            .0
            .iter()
            .map(|rs| rs.iter().flat_map(|r| (kind.wrap)(r)).collect())
            .collect()
    } else {
        records.iter().map(|r| (kind.wrap)(r)).collect()
    };
    Vec::leak(inputs)
}

/// `kind`'s split fed as `feed`, returning the bytes of the records.
fn framed(name: String, kind: Kind, feed: Feed) -> Arm {
    Arm::new(name, move || -> Iteration {
        let inputs = inputs(kind, feed);
        let plan = FramingPlan::new(stream(kind.split)).unwrap();
        let now = Instant::now();
        let mut frames = Vec::new();
        let mut ended = Vec::new();
        let mut state = FrameState::default();
        Box::new(move |i: usize| {
            frames.clear();
            if feed == Feed::Fresh {
                state = FrameState::default();
            }
            plan.frame(
                black_box(&inputs[i % inputs.len()]),
                &mut state,
                now,
                &mut frames,
            )
            .unwrap();
            if kind.ends && feed != Feed::Fresh {
                plan.finish(&mut state, &mut ended).unwrap();
            }
            frames.iter().map(|f| f.bytes.len() as u64).sum()
        })
    })
}

/// A hand split of `kind`'s inputs, a record and a chunk a call.
fn by_hand(kind: Kind, name: &str, split: fn(&[u8]) -> u64) -> [Arm; 2] {
    [Feed::Reuse, Feed::Chunk].map(|feed| {
        let suffix = if feed == Feed::Chunk { "-chunk" } else { "" };
        Arm::new(
            format!("{}-{name}{suffix}", kind.name),
            move || -> Iteration {
                let inputs = inputs(kind, feed);
                Box::new(move |i: usize| split(black_box(&inputs[i % inputs.len()])))
            },
        )
    })
}

/// The bytes of the records between `delimiter`s.
fn delimited(input: &[u8], delimiter: u8) -> u64 {
    let mut at = 0;
    let mut sum = 0;
    for end in memchr::memchr_iter(delimiter, input) {
        sum += (end - at) as u64;
        at = end + 1;
    }
    sum
}

/// The bytes of each `<count> <record>` frame's record.
fn counted_by_hand(input: &[u8]) -> u64 {
    let mut rest = input;
    let mut sum = 0;
    while let Some(space) = rest.iter().position(|&b| b == b' ') {
        let count = rest[..space]
            .iter()
            .fold(0, |n, &d| n * 10 + usize::from(d - b'0'));
        sum += count as u64;
        rest = &rest[space + 1 + count..];
    }
    sum
}

/// The bytes of each JSON value `serde_json`'s stream reader reads, from the
/// offset it ends at.
fn concat_by_serde(input: &[u8]) -> u64 {
    let mut values = serde_json::Deserializer::from_slice(input).into_iter::<IgnoredAny>();
    let mut at = 0;
    while let Some(Ok(_)) = values.next() {
        at = values.byte_offset();
    }
    at as u64
}

/// The bytes of each JSON object or array, ended by counting brackets outside
/// strings.
fn concat_by_hand(input: &[u8]) -> u64 {
    let (mut depth, mut text, mut escaped) = (0_usize, false, false);
    let (mut start, mut sum) = (0, 0);
    for (i, &b) in input.iter().enumerate() {
        if text {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => text = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => text = true,
            b'{' | b'[' => {
                if depth == 0 {
                    start = i;
                }
                depth += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    sum += (i + 1 - start) as u64;
                }
            }
            _ => {}
        }
    }
    sum
}

/// The bytes of each text between RSs, found with `memchr`, its white space
/// trimmed.
fn seq_by_hand(input: &[u8]) -> u64 {
    let (mut at, mut sum) = (0, 0);
    for end in memchr::memchr_iter(0x1e, input).chain([input.len()]) {
        sum += input[at..end].trim_ascii().len() as u64;
        at = end + 1;
    }
    sum
}

/// The bytes of each element of a JSON array, read by `serde_json`.
fn array_by_serde(input: &[u8]) -> u64 {
    struct Elements;
    impl<'de> Visitor<'de> for Elements {
        type Value = u64;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an array")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<u64, A::Error> {
            let mut sum = 0;
            while let Some(element) = seq.next_element::<&'de RawValue>()? {
                sum += element.get().len() as u64;
            }
            Ok(sum)
        }
    }
    let mut de = serde_json::Deserializer::from_slice(input);
    (&mut de).deserialize_seq(Elements).unwrap()
}

/// Every stream split's arms: fed fresh, reused and in chunks, and split by
/// hand beside it.
fn splits() -> Vec<Arm> {
    let mut arms = Vec::new();
    for kind in KINDS {
        for (feed, suffix) in [
            (Feed::Fresh, ""),
            (Feed::Reuse, "-reuse"),
            (Feed::Chunk, "-chunk"),
        ] {
            arms.push(framed(format!("{}{suffix}", kind.name), kind, feed));
        }
        let hand: &[(&str, fn(&[u8]) -> u64)] = match kind.split {
            StreamSplit::Lf => &[("memchr", |i| delimited(i, b'\n'))],
            StreamSplit::Nul => &[("memchr", |i| delimited(i, 0))],
            StreamSplit::OctetCounted => &[("hand", counted_by_hand)],
            StreamSplit::JsonConcat => &[("serde", concat_by_serde), ("hand", concat_by_hand)],
            StreamSplit::JsonSeq => &[("hand", seq_by_hand)],
            _ => &[("serde", array_by_serde)],
        };
        for &(name, split) in hand {
            arms.extend(by_hand(kind, name, split));
        }
    }
    arms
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
    let mut arms = splits();
    arms.extend([
        arm("pointer", pointer, |r| {
            [&b"{\"count\":1,\"records\":["[..], r, b"]}"].concat()
        }),
        arm("file", json_file, json_file_line),
        file_many(),
        file_struct(),
    ]);
    instr::run("instr_json_frame", &arms)
}
