// Project:   grippo
// File:      crates/grippo/examples/instr_json_frame.rs
// Purpose:   The stream framers' cost: the corpus's records cut from a stream, beside a hand split
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The corpus's records through each stream split, returning the bytes of the
//! records each arm ends. The syslog lines go through `lf`, `nul` and
//! `counted` (octet counting), the NDJSON lines through `lf-ndjson`, the
//! Prometheus lines under 64 bytes through `lf-dense`, and the JSON objects
//! through `concat`, `seq` (each behind an RS) and `array`. Each split has
//! three arms, and the same three as `<split>-each` through `frame_each`:
//!
//! - `<split>`: a record a call, a new `FrameState` each call.
//! - `<split>-reuse`: a record a call, one `FrameState` for the run.
//! - `<split>-chunk`: 320 records a call, one `FrameState` for the run. An
//!   iteration is 320 records, the corpus repeated where it holds fewer.
//!
//! `lf@syslog`, `concat@<source>` and `array@<source>` are the same splits over real logs
//! alone, a record a line of them, `mixed` for every source.
//!
//! An `array` input is a document of its own, so `array-reuse` and
//! `array-chunk` end the stream after each call. Beside each split, a hand
//! split of the same inputs, a record and 320 records a call, each checked to
//! end the bytes grippo ends: `lf-memchr` and `nul-memchr` a `memchr` loop,
//! `-memchr-vec` the same into a reused `Vec`, `-scanner` the step machine's
//! `each`, `counted-hand` a digit parse and a slice, `counted-hand-checked`
//! the same with grippo's limits, `counted-parse` `str::parse`,
//! `concat-serde` `serde_json`'s stream reader into `IgnoredAny`,
//! `concat-sonic` and `array-sonic` sonic-rs's stream and lazy array readers,
//! `concat-hand` a bracket count outside strings, `seq-hand` a `memchr` split
//! at RS, `seq-split-serde` and `seq-split-sonic` that split with each value
//! read through `serde_json` or `sonic_rs`, and `array-serde` a `serde_json`
//! sequence visitor over `RawValue`s.
//!
//! Setup holds every split arm of grippo's to the records its streams were made of,
//! in order, byte for byte.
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
    Scanner, StreamConfig, StreamFrame, StreamSplit,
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

/// The corpus's JSON objects that hold no LF, CR or NUL, so each is one LF
/// line: the long-line case.
fn json_lines() -> &'static [Vec<u8>] {
    Vec::leak(
        records()
            .iter()
            .filter(|r| !r.iter().any(|b| b"\n\r\0".contains(b)))
            .cloned()
            .collect(),
    )
}

/// The corpus's Prometheus exposition lines under 64 bytes that hold no LF,
/// CR or NUL: the dense-line case, many lines to a 64-byte block.
fn dense_lines() -> &'static [Vec<u8>] {
    let mut out = Vec::new();
    corpus::for_each_record("prometheus", |r| {
        if !r.bytes.is_empty()
            && r.bytes.len() < 64
            && !r.bytes.iter().any(|b| b"\n\r\0".contains(b))
        {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(
        out.len() >= CHUNK,
        "the corpus has {} short Prometheus lines",
        out.len()
    );
    Vec::leak(out)
}

/// The real log lines of `tag`, or of one of its sources.
fn real(tag: &str, source: Option<&str>) -> &'static [Vec<u8>] {
    let lines = corpus::mixed(tag, source);
    eprintln!("{tag}: {} lines", lines.len());
    Vec::leak(lines.iter().map(|line| line.to_vec()).collect())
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

const KINDS: [Kind; 15] = [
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
        name: "lf-ndjson",
        split: StreamSplit::Lf,
        records: json_lines,
        wrap: |r| [r, b"\n"].concat(),
        ends: false,
    },
    Kind {
        name: "lf-dense",
        split: StreamSplit::Lf,
        records: dense_lines,
        wrap: |r| [r, b"\n"].concat(),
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
    Kind {
        name: "lf@syslog",
        split: StreamSplit::Lf,
        records: || real("real-syslog", None),
        wrap: |r| [r, b"\n"].concat(),
        ends: false,
    },
    Kind {
        name: "concat@mixed",
        split: StreamSplit::JsonConcat,
        records: || real("real-json", None),
        wrap: <[u8]>::to_vec,
        ends: false,
    },
    Kind {
        name: "array@mixed",
        split: StreamSplit::JsonArray,
        records: || real("real-json", None),
        wrap: |r| [b"[", r, b"]"].concat(),
        ends: true,
    },
    Kind {
        name: "concat@suricata",
        split: StreamSplit::JsonConcat,
        records: || real("real-json", Some("bots-v1")),
        wrap: <[u8]>::to_vec,
        ends: false,
    },
    Kind {
        name: "array@suricata",
        split: StreamSplit::JsonArray,
        records: || real("real-json", Some("bots-v1")),
        wrap: |r| [b"[", r, b"]"].concat(),
        ends: true,
    },
    Kind {
        name: "concat@flypaper",
        split: StreamSplit::JsonConcat,
        records: || real("real-json", Some("flypaper")),
        wrap: <[u8]>::to_vec,
        ends: false,
    },
    Kind {
        name: "array@flypaper",
        split: StreamSplit::JsonArray,
        records: || real("real-json", Some("flypaper")),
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

/// The records `inputs` of `kind` hold for `feed`, in order. A JSON split's record is the
/// value, so the white space around it is not part of it.
fn held_records(kind: Kind, feed: Feed) -> impl Iterator<Item = &'static [u8]> {
    let records = (kind.records)();
    let count = match feed {
        Feed::Chunk => records.len().max(CHUNK) / CHUNK * CHUNK,
        Feed::Fresh | Feed::Reuse => records.len(),
    };
    let value = matches!(
        kind.split,
        StreamSplit::JsonConcat | StreamSplit::JsonSeq | StreamSplit::JsonArray
    );
    records
        .iter()
        .cycle()
        .take(count)
        .map(move |r| if value { r.trim_ascii() } else { r.as_slice() })
}

/// Panics unless `got`, what an arm of grippo's cut from `kind`'s streams fed as `feed`, is
/// each record in order.
fn same_records(name: &str, kind: Kind, feed: Feed, got: &[Vec<u8>]) {
    let mut want = held_records(kind, feed);
    for (at, record) in got.iter().enumerate() {
        let held = want.next().map(String::from_utf8_lossy);
        let cut = String::from_utf8_lossy(record);
        assert_eq!(Some(cut), held, "{name}: record {at}");
    }
    assert_eq!(want.next(), None, "{name} cuts {} records", got.len());
}

/// The records `plan` cuts from `kind`'s inputs for `feed`, through `frame_each` when `each`.
fn cut(kind: Kind, feed: Feed, each: bool) -> Vec<Vec<u8>> {
    let plan = FramingPlan::new(stream(kind.split)).unwrap();
    let now = Instant::now();
    let mut state = FrameState::default();
    let mut got = Vec::new();
    for input in inputs(kind, feed) {
        if feed == Feed::Fresh {
            state = FrameState::default();
        }
        if each {
            plan.frame_each(input, &mut state, now, |f| got.push(f.bytes.to_vec()))
                .unwrap();
        } else {
            let mut frames = Vec::new();
            plan.frame(input, &mut state, now, &mut frames).unwrap();
            got.extend(frames.iter().map(|f| f.bytes.to_vec()));
        }
        // A stream of its own ends after the call, and so does the last of a shared one.
        if kind.ends || feed == Feed::Fresh {
            let mut last = Vec::new();
            plan.finish(&mut state, &mut last).unwrap();
            got.extend(last.iter().map(|f| f.bytes.to_vec()));
        }
    }
    let mut last = Vec::new();
    plan.finish(&mut state, &mut last).unwrap();
    got.extend(last.iter().map(|f| f.bytes.to_vec()));
    got
}

/// `kind`'s split fed as `feed` through `FramingPlan::frame_each`, summing
/// each record in place.
fn framed_each(name: String, kind: Kind, feed: Feed) -> Arm {
    Arm::new(name.clone(), move || -> Iteration {
        same_records(&name, kind, feed, &cut(kind, feed, true));
        let inputs = inputs(kind, feed);
        let plan = FramingPlan::new(stream(kind.split)).unwrap();
        let now = Instant::now();
        let mut ended = Vec::new();
        let mut state = FrameState::default();
        Box::new(move |i: usize| {
            if feed == Feed::Fresh {
                state = FrameState::default();
            }
            let mut sum = 0;
            plan.frame_each(black_box(&inputs[i % inputs.len()]), &mut state, now, |f| {
                sum += f.bytes.len() as u64;
            })
            .unwrap();
            if kind.ends && feed != Feed::Fresh {
                ended.clear();
                plan.finish(&mut state, &mut ended).unwrap();
            }
            sum
        })
    })
}

/// `kind`'s split fed as `feed`, returning the bytes of the records.
fn framed(name: String, kind: Kind, feed: Feed) -> Arm {
    Arm::new(name.clone(), move || -> Iteration {
        same_records(&name, kind, feed, &cut(kind, feed, false));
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
                ended.clear();
                plan.finish(&mut state, &mut ended).unwrap();
            }
            frames.iter().map(|f| f.bytes.len() as u64).sum()
        })
    })
}

/// The bytes of the records `kind`'s split frames from `input`, a stream of
/// its own.
fn framed_sum(kind: Kind, input: &[u8]) -> u64 {
    let plan = FramingPlan::new(stream(kind.split)).unwrap();
    let mut state = FrameState::default();
    let mut frames = Vec::new();
    plan.frame(input, &mut state, Instant::now(), &mut frames)
        .unwrap();
    let mut last = Vec::new();
    plan.finish(&mut state, &mut last).unwrap();
    let bytes = |f: &grippo::framing::Frame<'_>| f.bytes.len() as u64;
    frames.iter().map(bytes).sum::<u64>() + last.iter().map(bytes).sum::<u64>()
}

/// A hand split of `kind`'s inputs, a record and a chunk a call, checked to
/// end the bytes the split ends.
fn by_hand(kind: Kind, name: &str, split: fn(&[u8]) -> u64) -> [Arm; 2] {
    [Feed::Reuse, Feed::Chunk].map(|feed| {
        let suffix = if feed == Feed::Chunk { "-chunk" } else { "" };
        let name = format!("{}-{name}{suffix}", kind.name);
        Arm::new(name.clone(), move || -> Iteration {
            let inputs = inputs(kind, feed);
            for input in inputs {
                assert_eq!(
                    split(input),
                    framed_sum(kind, input),
                    "{name} ends other bytes"
                );
            }
            Box::new(move |i: usize| split(black_box(&inputs[i % inputs.len()])))
        })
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

/// The most bytes a counted frame takes, `StreamConfig::default().max_bytes`.
const MAX_BYTES: usize = 1 << 20;

/// [`counted_by_hand`] with the checks a receiver makes: a count of digits
/// only, a space after it, a cap, and a frame cut short left unread.
fn counted_checked(input: &[u8]) -> u64 {
    let mut rest = input;
    let mut sum = 0;
    loop {
        let digits = rest
            .iter()
            .take(19)
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 || rest.get(digits) != Some(&b' ') {
            return sum;
        }
        let count = rest[..digits]
            .iter()
            .fold(0, |n, &d| n * 10 + usize::from(d - b'0'));
        let from = digits + 1;
        if count > MAX_BYTES {
            return sum;
        }
        let Some(record) = rest.get(from..from + count) else {
            return sum;
        };
        sum += record.len() as u64;
        rest = &rest[from + count..];
    }
}

/// Each count read as text and parsed, as a production decoder reads it.
fn counted_parse(input: &[u8]) -> u64 {
    let mut rest = input;
    let mut sum = 0;
    while let Some(space) = rest.iter().position(|&b| b == b' ') {
        let Some(count) = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|text| text.parse::<usize>().ok())
            .filter(|&count| count <= MAX_BYTES)
        else {
            return sum;
        };
        let Some(record) = rest.get(space + 1..space + 1 + count) else {
            return sum;
        };
        sum += record.len() as u64;
        rest = &rest[space + 1 + count..];
    }
    sum
}

/// The bytes of each text between RSs that `read` takes as one JSON value.
fn seq_split(input: &[u8], read: fn(&[u8]) -> bool) -> u64 {
    let (mut at, mut sum) = (0, 0);
    for end in memchr::memchr_iter(0x1e, input).chain([input.len()]) {
        let text = input[at..end].trim_ascii();
        if !text.is_empty() && read(text) {
            sum += text.len() as u64;
        }
        at = end + 1;
    }
    sum
}

/// The records between `delimiter`s pushed to a reused `Vec`, then summed.
fn delimited_vec(name: String, kind: Kind, feed: Feed, delimiter: u8) -> Arm {
    Arm::new(name, move || -> Iteration {
        let inputs = inputs(kind, feed);
        let mut records: Vec<&[u8]> = Vec::new();
        Box::new(move |i: usize| {
            let input = black_box(inputs[i % inputs.len()].as_slice());
            records.clear();
            let mut at = 0;
            for end in memchr::memchr_iter(delimiter, input) {
                records.push(&input[at..end]);
                at = end + 1;
            }
            records.iter().map(|r| r.len() as u64).sum()
        })
    })
}

/// The scanner's batch form over `kind`'s chunks, summing each record in
/// place, checked to end the bytes the split ends.
fn scanned(name: String, kind: Kind) -> Arm {
    Arm::new(name.clone(), move || -> Iteration {
        let inputs = inputs(kind, Feed::Chunk);
        let mut config = StreamConfig::default();
        config.split = kind.split;
        let mut scanner = Scanner::new(&config);
        let mut scan = move |input: &[u8]| {
            let mut sum = 0;
            scanner.each(input, false, |frame| {
                if let StreamFrame::Record(record) = frame {
                    sum += record.len() as u64;
                }
            });
            sum
        };
        let mut got = Vec::new();
        let mut checker = Scanner::new(&config);
        for input in inputs {
            checker.each(input, false, |frame| {
                if let StreamFrame::Record(record) = frame {
                    got.push(record.to_vec());
                }
            });
        }
        same_records(&name, kind, Feed::Chunk, &got);
        Box::new(move |i: usize| scan(black_box(&inputs[i % inputs.len()])))
    })
}

/// The bytes of each JSON value `serde_json`'s stream reader reads, the white
/// space before each value left out, as the other splits sum a record.
fn concat_by_serde(input: &[u8]) -> u64 {
    let mut values = serde_json::Deserializer::from_slice(input).into_iter::<IgnoredAny>();
    let (mut at, mut sum) = (0, 0);
    while let Some(Ok(_)) = values.next() {
        let end = values.byte_offset();
        sum += input[at..end].trim_ascii_start().len() as u64;
        at = end;
    }
    sum
}

/// The bytes of each JSON value sonic-rs's stream reader reads.
fn concat_by_sonic(input: &[u8]) -> u64 {
    let values = sonic_rs::Deserializer::from_slice(input).into_stream::<sonic_rs::LazyValue<'_>>();
    let read = values.map_while(Result::ok);
    read.map(|v| v.as_raw_str().len() as u64).sum()
}

/// The bytes of each element of a JSON array, read by sonic-rs.
fn array_by_sonic(input: &[u8]) -> u64 {
    let read = sonic_rs::to_array_iter(input).map(Result::unwrap);
    read.map(|v| v.as_raw_str().len() as u64).sum()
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
            arms.push(framed_each(
                format!("{}-each{suffix}", kind.name),
                kind,
                feed,
            ));
        }
        let hand: &[(&str, fn(&[u8]) -> u64)] = match kind.split {
            StreamSplit::Lf => &[("memchr", |i| delimited(i, b'\n'))],
            StreamSplit::Nul => &[("memchr", |i| delimited(i, 0))],
            StreamSplit::OctetCounted => &[
                ("hand", counted_by_hand),
                ("hand-checked", counted_checked),
                ("parse", counted_parse),
            ],
            StreamSplit::JsonConcat => &[
                ("serde", concat_by_serde),
                ("sonic", concat_by_sonic),
                ("hand", concat_by_hand),
            ],
            StreamSplit::JsonSeq => &[
                ("hand", seq_by_hand),
                ("split-serde", |i| {
                    seq_split(i, |t| serde_json::from_slice::<IgnoredAny>(t).is_ok())
                }),
                ("split-sonic", |i| {
                    seq_split(i, |t| sonic_rs::from_slice::<IgnoredAny>(t).is_ok())
                }),
            ],
            _ => &[("serde", array_by_serde), ("sonic", array_by_sonic)],
        };
        for &(name, split) in hand {
            arms.extend(by_hand(kind, name, split));
        }
        if let Some(delimiter) = match kind.split {
            StreamSplit::Lf => Some(b'\n'),
            StreamSplit::Nul => Some(0),
            _ => None,
        } {
            for (feed, suffix) in [(Feed::Reuse, ""), (Feed::Chunk, "-chunk")] {
                let name = format!("{}-memchr-vec{suffix}", kind.name);
                arms.push(delimited_vec(name, kind, feed, delimiter));
            }
            arms.push(scanned(format!("{}-scanner-chunk", kind.name), kind));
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
