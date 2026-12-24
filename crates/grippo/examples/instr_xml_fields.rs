// Project:   grippo
// File:      crates/grippo/examples/instr_xml_fields.rs
// Purpose:   XML into Fields and out as JSON, against the same JSON written by hand
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `{set}-parse` reads each record of a corpus set into `Fields` with the `xml`
//! parser, and `{set}-json` writes it with `Fields::write_json` too. `{set}-hand`
//! builds a `serde_json::Value` tree from quick-xml's events, as a developer
//! would, and writes it with `to_string`. `{set}-hand-sonic` does the same with a
//! `sonic_rs::Value` tree. `{set}-tojson` is `grippo::xml::to_json`,
//! `{set}-records` `grippo::xml::to_records`, and `{set}-hand-records` splits
//! the hand-built document into the same records. `{set}-hand-stream` writes
//! quick-xml's events straight to JSON text with no tree, a repeated name as a
//! second member. `tests/xml_hand_equal.rs` holds the hand arms to the JSON the
//! grippo arms write, `hand-stream` only where no name repeats.
//! `events` is the Sysmon events tagged `xml-lines`, `docs` the whole files
//! tagged `xml` that the parser reads. Each set is its first 64 records.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;
#[path = "common/xml_hand.rs"]
mod xml_hand;

use std::process::ExitCode;

use grippo::format::xml::Xml;
use grippo::number::NumberReading::Exact;
use grippo::parse::{FieldBuffers, Parsed, Parser};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use serde_json::Value;

fn records(tag: &str) -> Vec<Vec<u8>> {
    let (xml, mut all) = (Xml::new(), Vec::new());
    corpus::for_each_record(tag, |r| {
        let mut fields = FieldBuffers::new().open(r.bytes);
        let whole = tag == "xml-lines" || r.line == 0;
        if all.len() < 64
            && whole
            && xml
                .parse(r.bytes, &mut fields)
                .is_ok_and(|p| p == Parsed::Done)
        {
            all.push(r.bytes.to_vec());
        }
    });
    assert!(!all.is_empty(), "{tag}");
    all
}

/// `value` with each list cut to its last item, as a reader takes a member written twice.
fn last(value: Value) -> Value {
    match value {
        Value::Array(mut list) => list.pop().map_or(Value::Null, last),
        Value::Object(map) => map.into_iter().map(|(k, v)| (k, last(v))).collect(),
        value => value,
    }
}

/// Holds what arm `how` makes of each record, the grippo arms and the hand arms to each other.
fn held(name: &str, how: &str, records: &[Vec<u8>]) {
    let cfg = xml_hand::to_json_config();
    let value = |text: &[u8]| serde_json::from_slice::<Value>(text).unwrap();
    for (at, input) in records.iter().enumerate() {
        let hand = value(xml_hand::by_hand::<Value>(input).as_bytes());
        let (got, want) = match how {
            "tojson" => {
                let root = hand.as_object().and_then(|o| o.values().next()).unwrap();
                let got = value(&grippo::xml::to_json(input, &cfg).unwrap());
                (got, xml_hand::as_to_json(root.clone()))
            }
            "records" | "hand-records" => {
                let got = grippo::xml::to_records(input, &cfg).unwrap();
                let want = xml_hand::records_by_hand(input);
                (
                    got.iter().map(|r| value(r)).collect(),
                    want.iter().map(|r| value(r.as_bytes())).collect(),
                )
            }
            "hand-stream" => (value(&xml_hand::by_stream(input)), last(hand)),
            "hand-sonic" => {
                let got = xml_hand::by_hand::<sonic_rs::Value>(input);
                (value(got.as_bytes()), hand)
            }
            _ => {
                let mut fields = FieldBuffers::new().open(input);
                Xml::new().parse(input, &mut fields).unwrap();
                let mut out = String::new();
                fields.write_json(Exact, &mut out).unwrap();
                (value(out.as_bytes()), hand)
            }
        };
        assert!(got == want, "{name}: record {at} gives {got}, not {want}");
    }
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for (set, tag) in [("events", "xml-lines"), ("docs", "xml")] {
        for how in [
            "parse",
            "json",
            "hand",
            "tojson",
            "records",
            "hand-sonic",
            "hand-records",
            "hand-stream",
        ] {
            arms.push(Arm::new(format!("{set}-{how}"), move || -> Iteration {
                let records = records(tag);
                held(&format!("{set}-{how}"), how, &records);
                let xml = Xml::new();
                let cfg = xml_hand::to_json_config();
                let mut spare = FieldBuffers::new();
                let mut out = String::new();
                Box::new(move |i| {
                    let input = &records[i % records.len()];
                    match how {
                        "hand" => {
                            return xml_hand::by_hand::<serde_json::Value>(input).len() as u64;
                        }
                        "hand-stream" => {
                            return xml_hand::by_stream(input).len() as u64;
                        }
                        "hand-sonic" => {
                            return xml_hand::by_hand::<sonic_rs::Value>(input).len() as u64;
                        }
                        "hand-records" => {
                            return xml_hand::records_by_hand(input)
                                .iter()
                                .map(|j| j.len() as u64)
                                .sum();
                        }
                        "tojson" => {
                            return grippo::xml::to_json(input, &cfg).map_or(0, |j| j.len() as u64);
                        }
                        "records" => {
                            return grippo::xml::to_records(input, &cfg)
                                .map_or(0, |r| r.iter().map(|j| j.len() as u64).sum());
                        }
                        _ => {}
                    }
                    let mut fields = std::mem::take(&mut spare).open(input);
                    let parsed = xml.parse(input, &mut fields).is_ok();
                    let mut n = fields.len() as u64 + u64::from(parsed);
                    if how == "json" {
                        out.clear();
                        n += u64::from(fields.write_json(Exact, &mut out).is_ok());
                        n += out.len() as u64;
                    }
                    spare = fields.close();
                    n
                })
            }));
        }
    }
    instr::run("instr_xml_fields", &arms)
}
