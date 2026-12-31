// Project:   grippo
// File:      crates/grippo/examples/instr_open.rs
// Purpose:   What checking a whole layer document at open adds to a lookup
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `json-*-find` reads one key of a record in place, and `json-*-valid` checks
//! the whole record first. `xml-find` reads one value of a Sysmon event, and
//! `xml-walk` is the walk that checks the whole event. `xml-paths` reads two
//! values with `xml::Paths`, each step in the event's namespace, and
//! `xml-paths-strict` does with the names checked.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::{corpus, json_fields};
#[path = "common/answers.rs"]
mod answers;
#[path = "common/instr.rs"]
mod instr;

use std::ops::RangeInclusive;
use std::process::ExitCode;

use answers::Answers;
use grippo::record::{Json, Record, Walk, Xml};
use grippo::xml::{Paths, Slot, Slots, XmlPath};
use instr::{Arm, Iteration};
use serde_json::Value;

/// The widest corpus JSON records with `range` fields, each with the
/// top-level key of its middle field.
fn records(range: &RangeInclusive<usize>) -> Vec<(Vec<u8>, String)> {
    let mut all: Vec<(usize, Vec<u8>, String)> = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let Some(fields) = json_fields::fields(r.bytes) else {
            return;
        };
        if let Some(middle) = fields.get(fields.len() / 2)
            && range.contains(&fields.len())
        {
            all.push((fields.len(), r.bytes.to_vec(), middle.top().to_owned()));
        }
    });
    all.sort_by_key(|r| std::cmp::Reverse(r.0));
    all.truncate(16);
    all.into_iter().map(|(_, b, k)| (b, k)).collect()
}

fn json_arm(name: &'static str, range: RangeInclusive<usize>, valid: bool) -> Arm {
    Arm::new(name, move || {
        let recs = records(&range);
        for (bytes, key) in &recs {
            let at = Json::new(bytes).find(&[key.as_str()]).unwrap();
            let tree: Value = serde_json::from_slice(bytes).unwrap();
            let got = serde_json::from_str::<Value>(at).ok();
            assert_eq!(got.as_ref(), tree.get(key), "{name}: {key} reads as {at}");
            assert!(
                !valid || Json::is_valid(bytes),
                "{name}: refuses {key}'s record"
            );
        }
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

/// Each node of every event: its depth, key and text.
const WALKED: u64 = 0x8fc8_99b7_3b9e_efd8;

fn held_walk(events: &[Vec<u8>]) {
    let mut answers = Answers::default();
    for event in events {
        let xml = Xml::new(event);
        xml.walk(|node| {
            let text = xml.text(node.at).unwrap();
            answers.add(format!("{} {:?} {text:?}", node.depth, node.key).as_bytes());
        })
        .unwrap();
    }
    answers.held("xml-walk", WALKED);
}

fn held_find(events: &[Vec<u8>]) {
    for event in events {
        let xml = Xml::new(event);
        let at = xml.find(&["Event", "System", "EventID"]).unwrap();
        let got = xml.text(at).unwrap();
        let source = String::from_utf8_lossy(event);
        let written = source.split_once("<EventID").and_then(|(_, rest)| {
            let (_, rest) = rest.split_once('>')?;
            Some(rest.split_once('<')?.0)
        });
        assert_eq!(Some(&*got), written, "xml-find: {source}");
    }
}

fn xml_events() -> Vec<Vec<u8>> {
    let mut events = Vec::new();
    corpus::for_each_record("xml-lines", |r| {
        if r.bytes.starts_with(b"<Event") {
            events.push(r.bytes.to_vec());
        }
    });
    events
}

fn xml_paths_arm(name: &'static str, strict: bool) -> Arm {
    Arm::new(name, move || {
        let events = xml_events();
        let ns = [("e", "http://schemas.microsoft.com/win/2004/08/events/event")];
        let paths = Paths::new(
            [
                "e:Event.e:System.e:EventID",
                "e:Event.e:EventData.e:Data[1]",
            ]
            .map(|p| XmlPath::parse_prefixed(p, &ns).unwrap()),
        );
        let paths = if strict {
            paths.checking_names()
        } else {
            paths
        };
        let mut slots = Slots::new();
        held_find(&events);
        for event in &events {
            let xml = Xml::new(event);
            let values = paths.read_with(event, &mut slots);
            for (i, path) in [["System", "EventID"], ["EventData", "Data[1]"]]
                .iter()
                .enumerate()
            {
                let at = xml.find(&["Event", path[0], path[1]]).unwrap();
                let got = match values.get(i) {
                    Some(Slot::Found(raw)) => raw.to_str(),
                    _ => None,
                };
                let want = Some(xml.text(at).unwrap());
                assert_eq!(got, want, "{name}: {path:?}");
            }
        }
        Box::new(move |i: usize| {
            let values = paths.read_with(&events[i % events.len()], &mut slots);
            values
                .iter()
                .map(|s| u64::from(matches!(s, Slot::Found(_))))
                .sum()
        }) as Iteration
    })
}

fn xml_arm(name: &'static str, walk: bool) -> Arm {
    Arm::new(name, move || {
        let events = xml_events();
        if walk {
            held_walk(&events);
        } else {
            held_find(&events);
        }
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
        xml_paths_arm("xml-paths", false),
        xml_paths_arm("xml-paths-strict", true),
    ];
    instr::run("instr_open", &arms)
}
