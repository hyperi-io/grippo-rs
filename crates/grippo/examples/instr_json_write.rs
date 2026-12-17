// Project:   grippo
// File:      crates/grippo/examples/instr_json_write.rs
// Purpose:   Fields written as JSON, against a serde_json and a sonic-rs tree of the same JSON
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `{set}-write` is `Fields::write_json` over records already read. `{set}-serde`,
//! `{set}-serde-reuse` and `{set}-sonic` write the tree of that same JSON with
//! `serde_json::to_string`, `to_writer` into a reused buffer and `sonic_rs::to_string`.
//! `{set}-parse` reads each record into `Fields` and `{set}-json` also writes it.
//! `{set}-serde-rt` and `{set}-sonic-rt` are the round trip a developer writes for JSON
//! input: parse the text into a tree, write the tree.
//!
//! The sets are the records of the corpus that a parser reads, written as one JSON value that
//! `serde_json` reads back, up to 64 of each: the Sysmon events tagged `xml-lines`, the whole
//! files tagged `xml`, the JSON records of 3 to 11 fields (`json-small`), 12 to 18
//! (`json-mid`) and over 100 (`json-wide`), and the logfmt records.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::ops::RangeInclusive;
use std::process::ExitCode;

use grippo::format::kv::Kv;
use grippo::format::ndjson::Ndjson;
use grippo::format::xml::Xml;
use grippo::number::NumberReading::Exact;
use grippo::parse::{FieldBuffers, Fields, ParseError, Parsed, Parser};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Xml,
    Json,
    Kv,
}

#[derive(Clone)]
struct Set {
    name: &'static str,
    kind: Kind,
    tags: &'static [&'static str],
    fields: RangeInclusive<usize>,
    whole_files: bool,
}

fn sets() -> Vec<Set> {
    let set = |name, kind, tags, fields, whole_files| Set {
        name,
        kind,
        tags,
        fields,
        whole_files,
    };
    vec![
        set(
            "xml-events",
            Kind::Xml,
            &["xml-lines"][..],
            0..=usize::MAX,
            false,
        ),
        set("xml-docs", Kind::Xml, &["xml"][..], 0..=usize::MAX, true),
        set(
            "json-small",
            Kind::Json,
            &["json", "ndjson"][..],
            3..=11,
            false,
        ),
        set(
            "json-mid",
            Kind::Json,
            &["json", "ndjson"][..],
            12..=18,
            false,
        ),
        set(
            "json-wide",
            Kind::Json,
            &["json", "ndjson"][..],
            100..=usize::MAX,
            false,
        ),
        set("logfmt", Kind::Kv, &["logfmt"][..], 3..=usize::MAX, false),
    ]
}

fn parser(kind: Kind) -> Box<dyn Parser> {
    match kind {
        Kind::Xml => Box::new(Xml::new()),
        Kind::Json => Box::new(Ndjson::new()),
        Kind::Kv => Box::new(Kv::logfmt()),
    }
}

const fn read_whole(kind: Kind, parsed: &Result<Parsed, ParseError>) -> bool {
    match kind {
        Kind::Xml => matches!(parsed, Ok(Parsed::Done)),
        _ => parsed.is_ok(),
    }
}

/// Up to 64 records of `set` that parse whole, hold a field count in range and write as JSON.
fn inputs(set: &Set) -> Vec<&'static [u8]> {
    let p = parser(set.kind);
    let mut all: Vec<&'static [u8]> = Vec::new();
    corpus::for_each_record_of(set.tags, |r| {
        if all.len() >= 64 || (set.whole_files && r.line != 0) {
            return;
        }
        let mut fields = FieldBuffers::new().open(r.bytes);
        let parsed = p.parse(r.bytes, &mut fields);
        let mut out = String::new();
        if read_whole(set.kind, &parsed)
            && set.fields.contains(&fields.len())
            && fields.write_json(Exact, &mut out).is_ok()
            && serde_json::from_str::<serde_json::Value>(&out).is_ok()
        {
            all.push(Box::leak(r.bytes.to_vec().into_boxed_slice()));
        }
    });
    assert!(!all.is_empty(), "{}", set.name);
    all
}

fn parsed(set: &Set) -> Vec<Fields<'static>> {
    let p = parser(set.kind);
    inputs(set)
        .into_iter()
        .map(|input| {
            let mut fields = FieldBuffers::new().open(input);
            p.parse(input, &mut fields).unwrap();
            fields
        })
        .collect()
}

/// The JSON `Fields::write_json` writes for each record, read back into a tree by `read`.
fn trees<T>(set: &Set, read: fn(&str) -> T) -> Vec<T> {
    parsed(set)
        .iter()
        .map(|fields| {
            let mut out = String::new();
            fields.write_json(Exact, &mut out).unwrap();
            read(&out)
        })
        .collect()
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for set in sets() {
        let arm = |how: &'static str, make: fn(&Set) -> Iteration| {
            let set = set.clone();
            Arm::new(format!("{}-{how}", set.name), move || make(&set))
        };
        arms.push(arm("write", |set| {
            let records = parsed(set);
            let mut out = String::new();
            Box::new(move |i| {
                out.clear();
                records[i % records.len()]
                    .write_json(Exact, &mut out)
                    .unwrap();
                out.len() as u64
            })
        }));
        arms.push(arm("serde", |set| {
            let trees = trees(set, |j| {
                serde_json::from_str::<serde_json::Value>(j).unwrap()
            });
            Box::new(move |i| {
                serde_json::to_string(&trees[i % trees.len()])
                    .unwrap()
                    .len() as u64
            })
        }));
        arms.push(arm("serde-reuse", |set| {
            let trees = trees(set, |j| {
                serde_json::from_str::<serde_json::Value>(j).unwrap()
            });
            let mut out = Vec::new();
            Box::new(move |i| {
                out.clear();
                serde_json::to_writer(&mut out, &trees[i % trees.len()]).unwrap();
                out.len() as u64
            })
        }));
        arms.push(arm("sonic", |set| {
            let trees = trees(set, |j| sonic_rs::from_str::<sonic_rs::Value>(j).unwrap());
            Box::new(move |i| sonic_rs::to_string(&trees[i % trees.len()]).unwrap().len() as u64)
        }));
        arms.push(arm("parse", |set| {
            let (p, inputs) = (parser(set.kind), inputs(set));
            let mut spare = FieldBuffers::new();
            Box::new(move |i| {
                let input = inputs[i % inputs.len()];
                let mut fields = std::mem::take(&mut spare).open(input);
                let ok = p.parse(input, &mut fields).is_ok();
                let n = fields.len() as u64 + u64::from(ok);
                spare = fields.close();
                n
            })
        }));
        arms.push(arm("json", |set| {
            let (p, inputs) = (parser(set.kind), inputs(set));
            let mut spare = FieldBuffers::new();
            let mut out = String::new();
            Box::new(move |i| {
                let input = inputs[i % inputs.len()];
                let mut fields = std::mem::take(&mut spare).open(input);
                let ok = p.parse(input, &mut fields).is_ok();
                out.clear();
                let wrote = fields.write_json(Exact, &mut out).is_ok();
                let n = fields.len() as u64 + u64::from(ok) + u64::from(wrote) + out.len() as u64;
                spare = fields.close();
                n
            })
        }));
        if set.kind == Kind::Json {
            arms.push(arm("serde-rt", |set| {
                let inputs = inputs(set);
                Box::new(move |i| {
                    let input = inputs[i % inputs.len()];
                    let tree: serde_json::Value = serde_json::from_slice(input).unwrap();
                    serde_json::to_string(&tree).unwrap().len() as u64
                })
            }));
            arms.push(arm("sonic-rt", |set| {
                let inputs = inputs(set);
                Box::new(move |i| {
                    let input = inputs[i % inputs.len()];
                    let tree: sonic_rs::Value = sonic_rs::from_slice(input).unwrap();
                    sonic_rs::to_string(&tree).unwrap().len() as u64
                })
            }));
        }
    }
    instr::run("instr_json_write", &arms)
}
