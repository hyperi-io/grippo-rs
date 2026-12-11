// Project:   grippo
// File:      crates/grippo/examples/instr_fields_json.rs
// Purpose:   A parsed record written as JSON, against the serde_json Value a developer builds
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `{size}-grippo` is `Fields::write_json`. `{size}-hand` builds a `serde_json::Value` from the
//! names, nested as `grippo::path::keys` splits them and typed by hint, and writes it with
//! `to_string`. Each runs over the corpus JSON records of that many fields.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use std::process::ExitCode;

use grippo::format::ndjson::Ndjson;
use grippo::number::NumberReading::Exact;
use grippo::parse::{Fields, Hint, Parser};
use instr::{Arm, Iteration};
use serde_json::{Map, Value};

/// Whether the writer and the hand build write one JSON value for `fields`.
fn agree(fields: &Fields<'_>) -> bool {
    let mut out = String::new();
    let written = fields.write_json(Exact, &mut out).is_ok();
    written && serde_json::from_str::<Value>(&out).ok() == serde_json::from_str(&hand(fields)).ok()
}

/// Up to 16 corpus records of `range` fields that both arms write alike.
fn records(range: &RangeInclusive<usize>) -> Vec<Fields<'static>> {
    let (ndjson, mut all) = (Ndjson::new(), Vec::new());
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let mut fields = Fields::new();
        let read = ndjson.parse(r.bytes, &mut fields).is_ok();
        if read && range.contains(&fields.len()) && all.len() < 16 && agree(&fields) {
            all.push(fields.into_owned());
        }
    });
    all
}

/// The fields as a `Value`: dotted names nest, a name written twice is a list.
fn hand(fields: &Fields<'_>) -> String {
    let (mut root, mut listed) = (Map::new(), BTreeSet::new());
    for (name, v) in fields.iter() {
        let text = String::from_utf8_lossy(&v.bytes);
        let text: &str = &text;
        let value = match v.hint {
            Hint::Int => text
                .parse::<i64>()
                .map_or_else(|_| text.into(), Value::from),
            Hint::Float => text
                .parse::<f64>()
                .map_or_else(|_| text.into(), Value::from),
            Hint::Bool => Value::Bool(text == "true"),
            Hint::Json => serde_json::from_str(text).unwrap(),
            _ => text.into(),
        };
        let mut at = &mut root;
        let mut keys = grippo::path::keys(name).peekable();
        while let Some(key) = keys.next() {
            if keys.peek().is_some() {
                at = at
                    .entry(key)
                    .or_insert_with(|| Map::new().into())
                    .as_object_mut()
                    .unwrap();
                continue;
            }
            match at.get_mut(&*key) {
                None => {
                    at.insert(key.into_owned(), value);
                }
                Some(Value::Array(list)) if listed.contains(name) => list.push(value),
                Some(old) => {
                    *old = Value::Array(vec![old.take(), value]);
                    listed.insert(name.to_owned());
                }
            }
            break;
        }
    }
    serde_json::to_string(&root).unwrap()
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for (size, range) in [
        ("small", 3..=11),
        ("mid", 12..=18),
        ("wide", 100..=usize::MAX),
    ] {
        for by_hand in [false, true] {
            let name = format!("{size}-{}", if by_hand { "hand" } else { "grippo" });
            let range = range.clone();
            arms.push(Arm::new(name, move || -> Iteration {
                let records = records(&range);
                let mut out = String::new();
                Box::new(move |i| {
                    let fields = &records[i % records.len()];
                    if by_hand {
                        return hand(fields).len() as u64;
                    }
                    out.clear();
                    fields.write_json(Exact, &mut out).unwrap();
                    out.len() as u64
                })
            }));
        }
    }
    instr::run("instr_fields_json", &arms)
}
