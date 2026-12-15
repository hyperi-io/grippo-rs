// Project:   grippo
// File:      fuzz/fuzz_targets/framers.rs
// Purpose:   Fuzz each framing, and a stream's records against its read size
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The first byte picks a framing and the second a read size, and the rest is
//! the input. A frame or finish must not panic. A stream framing gives the
//! same records and the same first error whether the input comes whole or in
//! reads of that size, as `docs/framing.md` says it does. Any other framing
//! gets the input whole and then a line at a time. Seed it with
//! `python3 fuzz/seed_from_corpus.py`, then run `cargo +nightly fuzz run framers`.

#![no_main]

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use grippo::framing::{Frame, FrameError, FrameState, FramingConfig, FramingPlan, StreamEncoding};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

/// Each framing's config, in the order the first byte picks by.
fn table() -> Vec<Value> {
    let stream = |extra: Value| {
        let mut config = json!({"kind": "stream", "max_bytes": 256, "keep_head": 8});
        if let (Some(c), Value::Object(e)) = (config.as_object_mut(), extra) {
            c.extend(e);
        }
        config
    };
    vec![
        json!({"kind": "none"}),
        json!({"kind": "none", "trim_cr": true}),
        json!({"kind": "json_array"}),
        json!({"kind": "otlp_json"}),
        json!({"kind": "auto"}),
        json!({"kind": "otlp_protobuf"}),
        json!({"kind": "w3c"}),
        json!({"kind": "multi_line", "continuation": [" ", "\t", "at "], "max_lines": 8, "max_bytes": 512}),
        json!({"kind": "multi_line", "start": "^\\d{4}-", "max_lines": 8, "max_bytes": 512, "timeout_ms": 1}),
        json!({"kind": "container", "format": "cri", "max_bytes": 512}),
        json!({"kind": "container", "format": "json_file", "max_bytes": 512, "timeout_ms": 1}),
        json!({"kind": "json_pointer", "pointer": "/records"}),
        json!({"kind": "json_pointer", "pointer": ""}),
        stream(json!({"split": "lf"})),
        stream(json!({"split": "lf", "carriage_returns": "keep", "strip_bom": false})),
        stream(json!({"split": "octet_counted", "max_frame_bytes": 1024})),
        stream(json!({"split": "nul"})),
        stream(json!({"split": "json_concat"})),
        stream(json!({"split": "json_seq"})),
        stream(json!({"split": "msgpack"})),
        stream(json!({"split": "json_array"})),
        stream(json!({"split": "lf", "encoding": "utf16le"})),
        stream(json!({"split": "lf", "encoding": "utf16be"})),
        stream(json!({"split": "json_concat", "encoding": "bom"})),
    ]
}

/// The plans built from [`table`], in its order.
static PLANS: LazyLock<Vec<FramingPlan>> = LazyLock::new(|| {
    table()
        .into_iter()
        .map(|value| {
            let config: FramingConfig =
                serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{value}: {e}"));
            FramingPlan::new(config).unwrap_or_else(|e| panic!("{value}: {e}"))
        })
        .collect()
});

/// A first error, and the stream offset of the read it came from.
type First = Option<(FrameError, usize)>;

/// The records and the first error of `input` fed in `reads`, then finished.
fn framed<'a>(plan: &FramingPlan, reads: impl Iterator<Item = &'a [u8]>) -> (Vec<Vec<u8>>, First) {
    let (mut state, start) = (FrameState::default(), Instant::now());
    let (mut records, mut first, mut at) = (Vec::new(), None, 0);
    let mut out = Vec::new();
    for (i, read) in reads.enumerate() {
        let now = start + Duration::from_millis(u64::try_from(i).unwrap_or(u64::MAX));
        let result = plan.frame(read, &mut state, now, &mut out);
        records.extend(out.drain(..).map(|f: Frame<'_>| f.bytes.into_owned()));
        if let Err(e) = result {
            first.get_or_insert((e, at));
        }
        at += read.len();
    }
    let mut end = Vec::new();
    let result = plan.finish(&mut state, &mut end);
    records.extend(end.into_iter().map(|f| f.bytes.into_owned()));
    if let Err(e) = result {
        first.get_or_insert((e, at));
    }
    (records, first)
}

/// Whether two first errors are one. A `Malformed` offset counts from the
/// start of its read, a decoded stream's in UTF-8 text, and one in bytes held
/// from an earlier read is 0.
fn same(whole: &First, chunked: &First, decoded: bool) -> bool {
    match (whole, chunked) {
        (
            Some((
                FrameError::Malformed {
                    offset: w,
                    reason: a,
                },
                _,
            )),
            Some((
                FrameError::Malformed {
                    offset: c,
                    reason: b,
                },
                at,
            )),
        ) => a == b && (decoded || *w == c + at || (*c == 0 && w <= at)),
        (Some((w, _)), Some((c, _))) => w == c,
        (w, c) => w.is_none() && c.is_none(),
    }
}

fuzz_target!(|data: &[u8]| {
    let [pick, size, input @ ..] = data else {
        return;
    };
    let plan = &PLANS[usize::from(*pick) % PLANS.len()];
    let whole = framed(plan, std::iter::once(input));
    if let FramingConfig::Stream(c) = plan.config() {
        let read = usize::from(*size).max(1);
        let chunked = framed(plan, input.chunks(read));
        let decoded = c.encoding != StreamEncoding::Utf8;
        assert!(
            whole.0 == chunked.0 && same(&whole.1, &chunked.1, decoded),
            "whole {whole:?} against reads of {read} {chunked:?}"
        );
    } else {
        let _ = framed(plan, input.split_inclusive(|&b| b == b'\n'));
    }
});
