// Project:   grippo
// File:      crates/grippo/examples/instr_msgpack_detect.rs
// Purpose:   What detecting MessagePack costs a registry that holds it, and the sniff against a hand check
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record an iteration through `auto` over the stock formats, with and
//! without `msgpack` registered: `miss-` lines no stock format takes, `json-`
//! lines `ndjson` takes and `array-` Fluent Bit's records, which `msgpack` is
//! offered and declines. `-stock` against `-with` is what holding `msgpack`
//! costs a record that isn't one.
//!
//! `sniff-signature-` and `sniff-hand-` ask whether each Fluent Bit record or
//! JSON line is `MessagePack`, through the signature and through a marker byte
//! and `from_utf8`, held to one answer before an arm runs.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;
use std::sync::Arc;

use grippo::format::{Formats, msgpack::Msgpack};
use grippo::parse::{Fields, ParsePlan, ParseStatus, Parser};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

type Records = fn() -> Vec<Vec<u8>>;

/// What a developer writes for the same question.
const fn hand(p: &[u8]) -> bool {
    matches!(p.first(), Some(0x80..=0x9f | 0xdc..=0xdf)) && std::str::from_utf8(p).is_err()
}

fn auto(with: bool) -> ParsePlan {
    let mut formats = Formats::stock();
    if with {
        formats.register(Arc::new(Msgpack::new())).unwrap();
    }
    ParsePlan::from_chain("auto", &formats).unwrap()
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

/// The records of `tags` that plain `auto` reads as the format `want`, or none.
fn read_as(tags: &[&str], want: Option<&str>) -> Vec<Vec<u8>> {
    let (plan, mut out) = (auto(false), Vec::new());
    corpus::for_each_record_of(tags, |r| {
        let o = plan.parse(r.bytes, &mut Fields::new());
        if o.format().filter(|_| o.status() == ParseStatus::Parsed) == want {
            out.push(r.bytes.to_vec());
        }
    });
    out
}

fn through(name: String, with: bool, recs: Records) -> Arm {
    Arm::new(name, move || {
        let (recs, plan) = (recs(), auto(with));
        let mut scratch = plan.scratch();
        let iteration: Iteration = Box::new(move |i: usize| {
            let mut fields: Fields<'_> = Fields::new();
            plan.parse_with(&recs[i % recs.len()], &mut scratch, &mut fields);
            fields.len() as u64
        });
        iteration
    })
}

fn sniff(name: String, signature: bool, recs: Records) -> Arm {
    Arm::new(name, move || {
        let (recs, parser) = (recs(), Msgpack::new());
        for p in &recs {
            assert_eq!(parser.signature().may_match(p), hand(p), "{p:x?}");
        }
        let iteration: Iteration = Box::new(move |i: usize| {
            let p = &recs[i % recs.len()];
            u64::from(if signature {
                parser.signature().may_match(p)
            } else {
                hand(p)
            })
        });
        iteration
    })
}

fn main() -> ExitCode {
    let miss: Records = || read_as(&["text", "mixed", "syslog"], None);
    let json: Records = || read_as(&["json", "ndjson"], Some("ndjson"));
    let mut arms = Vec::new();
    for (kind, recs) in [("miss", miss), ("json", json), ("array", arrays as Records)] {
        arms.push(through(format!("{kind}-stock"), false, recs));
        arms.push(through(format!("{kind}-with"), true, recs));
    }
    for (kind, recs) in [("array", arrays as Records), ("json", json)] {
        arms.push(sniff(format!("sniff-signature-{kind}"), true, recs));
        arms.push(sniff(format!("sniff-hand-{kind}"), false, recs));
    }
    instr::run("instr_msgpack_detect", &arms)
}
