// Project:   grippo
// File:      crates/grippo/examples/instr_msgpack_sniff.rs
// Purpose:   What Msgpack::looks_like costs a payload, against a hand-written check
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Whether each Fluent Bit record (`array`) or JSON line (`json`) is
//! `MessagePack`, through `Msgpack::looks_like` and through a marker byte and
//! `from_utf8`, held to one answer before an arm runs.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::format::msgpack::Msgpack;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

type Records = fn() -> Vec<Vec<u8>>;

/// What a developer writes for the same question.
const fn hand(p: &[u8]) -> bool {
    matches!(p.first(), Some(0x80..=0x9f | 0xdc..=0xdf)) && std::str::from_utf8(p).is_err()
}

/// Fluent Bit's 10,000 records, each an `[EventTime, {..}]` array.
fn arrays() -> Vec<Vec<u8>> {
    let stream = corpus::file_bytes("fluent-bit-msgpack", "tests/internal/data/mp/apache_10k.mp");
    let (mut rest, mut out) = (stream.as_slice(), Vec::new());
    while !rest.is_empty() {
        let whole = rest;
        rmpv::decode::read_value_ref(&mut rest).unwrap();
        out.push(whole[..whole.len() - rest.len()].to_vec());
    }
    out
}

/// The corpus's JSON objects, one a record.
fn json() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        if r.bytes.first() == Some(&b'{') {
            out.push(r.bytes.to_vec());
        }
    });
    out
}

fn sniff(name: String, looks_like: bool, recs: Records) -> Arm {
    Arm::new(name, move || {
        let recs = recs();
        for p in &recs {
            assert_eq!(Msgpack::looks_like(p), hand(p), "{p:x?}");
        }
        let iteration: Iteration = Box::new(move |i: usize| {
            let p = &recs[i % recs.len()];
            u64::from(if looks_like {
                Msgpack::looks_like(p)
            } else {
                hand(p)
            })
        });
        iteration
    })
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for (kind, recs) in [("array", arrays as Records), ("json", json)] {
        arms.push(sniff(format!("looks-like-{kind}"), true, recs));
        arms.push(sniff(format!("hand-{kind}"), false, recs));
    }
    instr::run("instr_msgpack_sniff", &arms)
}
