// Project:   grippo
// File:      crates/grippo/tests/framing_record_cap.rs
// Purpose:   Bytes a capped whole-document framing allocates, read through a counting allocator
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `[0,0,...]` is two bytes an element against a 48-byte frame, so a
//! whole-document framing with no record cap holds about 24 times its input.
//! A document past the cap is refused before it is held.

#![cfg(any(feature = "format-ndjson", feature = "format-otlp"))]
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::num::NonZeroUsize;
use std::time::Instant;

use grippo::framing::{FrameError, FrameState, FramingConfig, FramingPlan};
use grippo_testkit::alloc::{self, Counting};

#[global_allocator]
static COUNTING: Counting = Counting;

/// `n` copies of `item` joined by commas, between `open` and `close`.
#[cfg(feature = "format-ndjson")]
fn list(open: &str, item: &str, n: usize, close: &str) -> Vec<u8> {
    let mut text = open.as_bytes().to_vec();
    for i in 0..n {
        if i > 0 {
            text.push(b',');
        }
        text.extend_from_slice(item.as_bytes());
    }
    text.extend_from_slice(close.as_bytes());
    text
}

/// The bytes `plan` allocates framing `input`, and its result.
fn framed(plan: &FramingPlan, input: &[u8]) -> (usize, Result<usize, FrameError>) {
    let mut out = Vec::new();
    let (got, used) = alloc::requested_by(|| {
        plan.frame(input, &mut FrameState::default(), Instant::now(), &mut out)
            .map(|()| out.len())
    });
    (used, got)
}

/// The cap every refusal below is read against.
const MAX: usize = 1000;

fn capped(config: FramingConfig, max: usize) -> FramingPlan {
    FramingPlan::new(config)
        .unwrap()
        .with_max_records(NonZeroUsize::new(max).unwrap())
        .with_max_groups(NonZeroUsize::new(max).unwrap())
}

/// `input` under `config` and caps of [`MAX`] fails with `want`, allocating
/// in proportion to the cap and not to the input.
fn refused_within_the_cap(config: FramingConfig, input: &[u8], want: &FrameError) {
    let (used, got) = framed(&capped(config, MAX), input);
    assert_eq!(got.as_ref(), Err(want));
    assert!(
        used < 1024 * MAX,
        "{used} bytes for a cap of {MAX} over {} bytes of input",
        input.len()
    );
}

/// A plan starts with a cap, and an array one element past it is refused.
#[cfg(feature = "format-ndjson")]
#[test]
fn an_array_one_past_the_default_cap_is_refused() {
    let plan = FramingPlan::new(FramingConfig::JsonArray).unwrap();
    let (_, got) = framed(&plan, &list("[", "0", 1_000_001, "]"));
    assert_eq!(got, Err(FrameError::TooMany { max: 1_000_000 }));
    let (_, got) = framed(&plan, &list("[", "0", 1_000_000, "]"));
    assert_eq!(got, Ok(1_000_000));
}

/// A million zeros, and a million empty OTLP/JSON log records, resources and
/// scopes: each list past the cap is refused without being held.
#[cfg(feature = "format-ndjson")]
#[test]
fn a_json_document_past_the_cap_is_refused_before_it_is_held() {
    let n = 1_000_000;
    let records = FrameError::TooMany { max: MAX };
    let groups = FrameError::TooManyGroups { max: MAX };
    refused_within_the_cap(FramingConfig::JsonArray, &list("[", "0", n, "]"), &records);
    let many = list(
        r#"{"resourceLogs":[{"scopeLogs":[{"logRecords":["#,
        "{}",
        n,
        "]}]}]}",
    );
    refused_within_the_cap(FramingConfig::OtlpJson, &many, &records);
    let resources = list(r#"{"resourceLogs":["#, "{}", n, "]}");
    refused_within_the_cap(FramingConfig::OtlpJson, &resources, &groups);
    let scopes = list(r#"{"resourceLogs":[{"scopeLogs":["#, "{}", n, "]}]}");
    refused_within_the_cap(FramingConfig::OtlpJson, &scopes, &groups);
}

/// `body` as protobuf field `field`, length-delimited.
#[cfg(feature = "format-otlp")]
fn field(field: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![(field << 3) | 2];
    let mut len = body.len();
    while len >= 0x80 {
        out.push(u8::try_from(len & 0x7f).unwrap() | 0x80);
        len >>= 7;
    }
    out.push(u8::try_from(len).unwrap());
    out.extend_from_slice(body);
    out
}

/// A group of field `number` holding `body`, as start and end tags.
#[cfg(feature = "format-otlp")]
fn group(number: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![(number << 3) | 3];
    out.extend_from_slice(body);
    out.push((number << 3) | 4);
    out
}

/// A million empty log records under one scope, and a million empty
/// resources, as an OTLP logs export in protobuf: refused before decoding,
/// with unknown groups before them or not. A group that doesn't close is
/// refused without decoding.
#[cfg(feature = "format-otlp")]
#[test]
fn a_protobuf_export_past_the_cap_is_refused_before_it_is_decoded() {
    let n = 1_000_000;
    let records = FrameError::TooMany { max: MAX };
    let unknown = group(9, &[group(10, &[0x58, 1]), group(11, &[])].concat());
    let scope = field(2, &field(2, &[]).repeat(n));
    let export = field(1, &scope);
    refused_within_the_cap(FramingConfig::OtlpProtobuf, &export, &records);
    let hidden = [
        unknown.clone(),
        field(1, &[unknown.clone(), scope].concat()),
    ]
    .concat();
    refused_within_the_cap(FramingConfig::OtlpProtobuf, &hidden, &records);
    let resources = field(1, &[]).repeat(n);
    let groups = FrameError::TooManyGroups { max: MAX };
    refused_within_the_cap(FramingConfig::OtlpProtobuf, &resources, &groups);
    let open = [vec![(9 << 3) | 3], export].concat();
    let (used, got) = framed(&capped(FramingConfig::OtlpProtobuf, MAX), &open);
    assert!(matches!(got, Err(FrameError::Malformed { .. })), "{got:?}");
    assert!(used < 1024 * MAX, "{used} bytes for an unclosed group");
    // One record under one resource and one scope frames at a record cap of
    // 1, and three at a record cap of 3, unknown groups and all.
    let records_only = |max| {
        FramingPlan::new(FramingConfig::OtlpProtobuf)
            .unwrap()
            .with_max_records(NonZeroUsize::new(max).unwrap())
    };
    let one = field(1, &field(2, &field(2, &[])));
    assert_eq!(framed(&records_only(1), &one).1, Ok(1));
    let three = [unknown, field(1, &field(2, &field(2, &[]).repeat(3)))].concat();
    assert_eq!(framed(&records_only(3), &three).1, Ok(3));
}
