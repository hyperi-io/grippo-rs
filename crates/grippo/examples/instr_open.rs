// Project:   grippo
// File:      crates/grippo/examples/instr_open.rs
// Purpose:   What checking a whole layer document at open adds to a lookup
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `json-*-find` reads one key of a record in place, and `json-*-valid` checks
//! the whole record first. `xml-find` reads one value of a Sysmon event, and
//! `xml-walk` is the walk that checks the whole event.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::ops::RangeInclusive;
use std::process::ExitCode;

use grippo::format::ndjson::Ndjson;
use grippo::parse::{Fields, Parser};
use grippo::record::{Json, Record, Walk, Xml};
use instr::{Arm, Iteration};

/// The widest corpus JSON records with `range` fields, each with the
/// top-level key of its middle field.
fn records(range: &RangeInclusive<usize>) -> Vec<(Vec<u8>, String)> {
    let ndjson = Ndjson::new();
    let mut all: Vec<(usize, Vec<u8>, String)> = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let mut fields = Fields::new();
        if ndjson.parse(r.bytes, &mut fields).is_err() || !range.contains(&fields.len()) {
            return;
        }
        let name = fields.name_at(fields.len() / 2);
        let key = name.map(|n| n.split('.').next().unwrap_or_default().to_owned());
        all.extend(key.map(|k| (fields.len(), r.bytes.to_vec(), k)));
    });
    all.sort_by_key(|r| std::cmp::Reverse(r.0));
    all.truncate(16);
    all.into_iter().map(|(_, b, k)| (b, k)).collect()
}

fn json_arm(name: &'static str, range: RangeInclusive<usize>, valid: bool) -> Arm {
    Arm::new(name, move || {
        let recs = records(&range);
        Box::new(move |i: usize| {
            let (bytes, key) = &recs[i % recs.len()];
            if valid && !Json::is_valid(bytes) {
                return 0;
            }
            let record = Json::new(bytes);
            let at = record.find(&[key.as_str()]).unwrap();
            u64::from(record.kind(at).is_ok())
        }) as Iteration
    })
}

fn xml_arm(name: &'static str, walk: bool) -> Arm {
    Arm::new(name, move || {
        let mut events = Vec::new();
        corpus::for_each_record("xml-lines", |r| {
            if r.bytes.starts_with(b"<Event") {
                events.push(r.bytes.to_vec());
            }
        });
        Box::new(move |i: usize| {
            let event = Xml::new(&events[i % events.len()]);
            if walk {
                let mut nodes = 0_u64;
                event.walk(|_| nodes += 1).unwrap();
                return nodes;
            }
            let at = event.find(&["Event", "System", "EventID"]).unwrap();
            u64::from(event.kind(at).is_ok())
        }) as Iteration
    })
}

fn main() -> ExitCode {
    let arms = vec![
        json_arm("json-wide-find", 100..=usize::MAX, false),
        json_arm("json-wide-valid", 100..=usize::MAX, true),
        json_arm("json-mid-find", 12..=18, false),
        json_arm("json-mid-valid", 12..=18, true),
        xml_arm("xml-find", false),
        xml_arm("xml-walk", true),
    ];
    instr::run("instr_open", &arms)
}
