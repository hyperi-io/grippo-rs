// Project:   grippo
// File:      crates/grippo/tests/xml_hand_equal.rs
// Purpose:   The hand XML arm writes the JSON grippo writes, so its rows count equal work
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Over every corpus record tagged `xml-lines` or `xml` that grippo's `xml`
//! parser reads, the `hand` and `hand-sonic` arms of `instr_xml_fields` write
//! the value `Fields::write_json` writes. Under its root key `hand` holds the
//! value `xml::to_json` writes with the config `instr_xml_fields` gives it, and
//! `hand-records` writes the records `xml::to_records` writes, one for one.
//! `hand-stream` writes what `hand` writes wherever no name repeats.

#![cfg(all(feature = "format-xml", feature = "record"))]
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "a test")]

#[path = "../examples/common/xml_hand.rs"]
mod xml_hand;

use grippo::format::xml::Xml;
use grippo::number::NumberReading::Exact;
use grippo::parse::{FieldBuffers, Parsed, Parser};
use grippo_testkit::corpus;
use serde_json::Value;

/// Where `a` and `b` first differ under `at`, one line each.
fn differ(at: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, value) in a {
                match b.get(key) {
                    Some(other) => differ(&format!("{at}.{key}"), value, other, out),
                    None => out.push(format!("{at}.{key}: hand {value}, grippo none")),
                }
            }
            for (key, value) in b {
                if !a.contains_key(key) {
                    out.push(format!("{at}.{key}: hand none, grippo {value}"));
                }
            }
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            for (i, (a, b)) in a.iter().zip(b).enumerate() {
                differ(&format!("{at}[{i}]"), a, b, out);
            }
        }
        _ if a != b => out.push(format!("{at}: hand {a}, grippo {b}")),
        _ => {}
    }
}

/// Whether a name repeats anywhere in `value`, which the hand tree shows as a list.
fn repeats(value: &Value) -> bool {
    match value {
        Value::Array(_) => true,
        Value::Object(map) => map.values().any(repeats),
        _ => false,
    }
}

#[test]
fn the_hand_arm_writes_what_grippo_writes() {
    let (xml, cfg) = (Xml::new(), xml_hand::to_json_config());
    let (mut read, mut diffs) = (0, Vec::new());
    let mut streamed = (0, 0);
    corpus::for_each_record_of(&["xml-lines", "xml"], |r| {
        let mut fields = FieldBuffers::new().open(r.bytes);
        if !xml
            .parse(r.bytes, &mut fields)
            .is_ok_and(|p| p == Parsed::Done)
        {
            return;
        }
        read += 1;
        let at = format!("{}:{}", r.file, r.line);
        let hand: Value = serde_json::from_str(&xml_hand::by_hand::<Value>(r.bytes)).unwrap();
        let mut json = String::new();
        fields.write_json(Exact, &mut json).expect(&at);
        let json: Value = serde_json::from_str(&json).unwrap();
        differ(&format!("{at} json"), &hand, &json, &mut diffs);
        // sonic-rs is a dev-dependency on these targets only.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        differ(
            &format!("{at} sonic"),
            &serde_json::from_str(&xml_hand::by_hand::<sonic_rs::Value>(r.bytes)).unwrap(),
            &json,
            &mut diffs,
        );
        // `hand-stream` writes a repeated name as a second member, so it is held
        // to the others only where no name repeats.
        if repeats(&hand) {
            streamed.1 += 1;
        } else {
            streamed.0 += 1;
            let stream: Value = serde_json::from_slice(&xml_hand::by_stream(r.bytes)).unwrap();
            differ(&format!("{at} stream"), &hand, &stream, &mut diffs);
        }
        match grippo::xml::to_json(r.bytes, &cfg) {
            Ok(tojson) => {
                let root = hand
                    .as_object()
                    .and_then(|root| root.values().next())
                    .unwrap();
                let tojson = serde_json::from_slice(&tojson).unwrap();
                differ(
                    &format!("{at} tojson"),
                    &xml_hand::as_to_json(root.clone()),
                    &tojson,
                    &mut diffs,
                );
            }
            Err(error) => diffs.push(format!("{at} tojson: {error}")),
        }
        match grippo::xml::to_records(r.bytes, &cfg) {
            Ok(records) => {
                let hand = xml_hand::records_by_hand(r.bytes);
                if hand.len() != records.len() {
                    diffs.push(format!(
                        "{at} records: hand {}, grippo {}",
                        hand.len(),
                        records.len()
                    ));
                }
                for (i, (hand, record)) in hand.iter().zip(&records).enumerate() {
                    differ(
                        &format!("{at} records[{i}]"),
                        &serde_json::from_str(hand).unwrap(),
                        &serde_json::from_slice(record).unwrap(),
                        &mut diffs,
                    );
                }
            }
            Err(error) => diffs.push(format!("{at} records: {error}")),
        }
    });
    assert!(read > 100, "{read} records read");
    assert!(
        streamed.0 > 0,
        "hand-stream held to none, {} skipped",
        streamed.1
    );
    let shown: Vec<_> = diffs.iter().take(40).collect();
    let mut kinds = std::collections::BTreeMap::<String, (usize, &String)>::new();
    for diff in &diffs {
        let kind = diff.split_once(' ').map_or(diff.as_str(), |(_, rest)| rest);
        let kind: String = kind
            .split(": hand")
            .next()
            .unwrap()
            .chars()
            .filter(|c| !c.is_ascii_digit())
            .collect();
        kinds.entry(kind).or_insert((0, diff)).0 += 1;
    }
    assert!(
        diffs.is_empty(),
        "{} differences over {read} records:\n{kinds:#?}\n{shown:#?}",
        diffs.len()
    );
}
