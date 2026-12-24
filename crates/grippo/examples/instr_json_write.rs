// Project:   grippo
// File:      crates/grippo/examples/instr_json_write.rs
// Purpose:   Fields written as JSON, against a serde_json and a sonic-rs tree of the same JSON
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `{set}-write` is `Fields::write_json` over records already read, each in buffers no other record
//! was in, which keep no list of names.
//! `{set}-serde`, `{set}-serde-reuse` and `{set}-sonic` write the tree of that same JSON with
//! `serde_json::to_string`, `to_writer` into a reused buffer and `sonic_rs::to_string`.
//! `{set}-parse` reads each record into `Fields` through one set of buffers and `{set}-json` also
//! writes it, so `{set}-json` less `{set}-parse` is a write over a stream, whose names repeat
//! as the set's do.
//! `{set}-serde-rt` and `{set}-sonic-rt` are the round trip a developer writes for JSON
//! input: parse the text into a tree, write the tree.
//!
//! The sets are the records of the corpus that a parser reads, written as one JSON value that
//! `serde_json` reads back, up to 64 of each. The buffers keep 8 lists of names, so how many a
//! set holds says how often its stream finds one:
//!
//! - `xml-events`: 64 Sysmon events tagged `xml-lines`, 5 lists.
//! - `xml-docs`: the 17 whole files tagged `xml`, 16 lists.
//! - `json-small`: 64 records of 3 to 11 fields, 9 lists.
//! - `json-mid`: 64 records of 12 to 18 fields, 55 lists.
//! - `json-wide`: 19 records of over 100 fields, 19 lists, so its stream finds none.
//! - `logfmt`: 25 records, 11 lists.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/answers.rs"]
mod answers;
#[path = "common/instr.rs"]
mod instr;

use std::ops::RangeInclusive;
use std::process::ExitCode;

use answers::Answers;
use grippo::format::kv::Kv;
use grippo::format::ndjson::{Ndjson, Nulls};
use grippo::format::xml::Xml;
use grippo::number::NumberReading::Exact;
use grippo::parse::{FieldBuffers, Fields, ParseError, Parsed, Parser};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use serde_json::Value;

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
            &["json", "ndjson", "json-wide"][..],
            100..=usize::MAX,
            false,
        ),
        set("logfmt", Kind::Kv, &["logfmt"][..], 3..=usize::MAX, false),
    ]
}

fn parser(kind: Kind) -> Box<dyn Parser> {
    match kind {
        Kind::Xml => Box::new(Xml::new()),
        // A `null` is written, as serde_json and sonic-rs write it from the input.
        Kind::Json => Box::new(Ndjson::new().nulls(Nulls::Keep)),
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
    // The default reader picks the records, so a `null` doesn't move one to another set.
    let p: Box<dyn Parser> = match set.kind {
        Kind::Json => Box::new(Ndjson::new()),
        kind => parser(kind),
    };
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

/// What `write_json` writes over each set.
const WRITTEN: [(&str, u64); 6] = [
    ("xml-events", 0x40cf_9091_8cbd_abf9),
    ("xml-docs", 0x50dd_7770_4f35_1cc5),
    ("json-small", 0x641a_5748_6caf_d3df),
    ("json-mid", 0xc33d_8f34_0796_6a56),
    ("json-wide", 0xfb25_c1ea_6f77_af3d),
    ("logfmt", 0x761e_84a2_6b5a_5fdf),
];

/// The value of each record `write_json` writes, held to a frozen figure, and for a JSON set
/// to the input's own value.
fn written(set: &Set) -> Vec<Value> {
    let mut answers = Answers::default();
    let values = inputs(set)
        .into_iter()
        .zip(parsed(set))
        .map(|(input, fields)| {
            let mut text = String::new();
            fields.write_json(Exact, &mut text).unwrap();
            answers.add(text.as_bytes());
            let value: Value = serde_json::from_str(&text).unwrap();
            if set.kind == Kind::Json {
                let source: Value = serde_json::from_slice(input).unwrap();
                assert!(
                    value == source,
                    "{}: write_json writes {text} from {}",
                    set.name,
                    String::from_utf8_lossy(input)
                );
            }
            value
        })
        .collect();
    let want = WRITTEN.iter().find(|(name, _)| *name == set.name);
    answers.held(set.name, want.map_or(0, |&(_, figure)| figure));
    values
}

/// Holds each text an arm writes to the value wanted of its record.
fn same(how: &str, set: &Set, want: Vec<Value>, texts: impl IntoIterator<Item = String>) {
    let texts: Vec<String> = texts.into_iter().collect();
    assert_eq!(texts.len(), want.len(), "{}-{how}: records", set.name);
    for (at, (text, want)) in texts.into_iter().zip(want).enumerate() {
        let got = serde_json::from_str::<Value>(&text).ok();
        assert!(
            got == Some(want),
            "{}-{how}: record {at} writes {text}",
            set.name
        );
    }
}

/// Each record read into reused buffers and written, as the `parse` and `json` arms read it.
fn reread(set: &Set) -> Vec<String> {
    let (p, mut spare) = (parser(set.kind), FieldBuffers::new());
    let texts = inputs(set).into_iter().map(|input| {
        let mut fields = std::mem::take(&mut spare).open(input);
        p.parse(input, &mut fields).unwrap();
        let mut out = String::new();
        fields.write_json(Exact, &mut out).unwrap();
        spare = fields.close();
        out
    });
    texts.collect()
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for set in sets() {
        let arm = |how: &'static str, make: fn(&Set) -> Iteration| {
            let set = set.clone();
            Arm::new(format!("{}-{how}", set.name), move || make(&set))
        };
        arms.push(arm("write", |set| {
            written(set);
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
            same(
                "serde",
                set,
                written(set),
                trees.iter().map(|t| serde_json::to_string(t).unwrap()),
            );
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
            let texts = trees.iter().map(|tree| {
                let mut out = Vec::new();
                serde_json::to_writer(&mut out, tree).unwrap();
                String::from_utf8(out).unwrap()
            });
            same("serde-reuse", set, written(set), texts);
            Box::new(move |i| {
                out.clear();
                serde_json::to_writer(&mut out, &trees[i % trees.len()]).unwrap();
                out.len() as u64
            })
        }));
        arms.push(arm("sonic", |set| {
            let trees = trees(set, |j| sonic_rs::from_str::<sonic_rs::Value>(j).unwrap());
            same(
                "sonic",
                set,
                written(set),
                trees.iter().map(|t| sonic_rs::to_string(t).unwrap()),
            );
            Box::new(move |i| sonic_rs::to_string(&trees[i % trees.len()]).unwrap().len() as u64)
        }));
        arms.push(arm("parse", |set| {
            same("parse", set, written(set), reread(set));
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
            same("json", set, written(set), reread(set));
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
                let texts = inputs.iter().map(|input| {
                    let tree: Value = serde_json::from_slice(input).unwrap();
                    serde_json::to_string(&tree).unwrap()
                });
                let whole = inputs.iter().map(|i| serde_json::from_slice(i).unwrap());
                same("serde-rt", set, whole.collect(), texts);
                Box::new(move |i| {
                    let input = inputs[i % inputs.len()];
                    let tree: serde_json::Value = serde_json::from_slice(input).unwrap();
                    serde_json::to_string(&tree).unwrap().len() as u64
                })
            }));
            arms.push(arm("sonic-rt", |set| {
                let inputs = inputs(set);
                let texts = inputs.iter().map(|input| {
                    let tree: sonic_rs::Value = sonic_rs::from_slice(input).unwrap();
                    sonic_rs::to_string(&tree).unwrap()
                });
                let whole = inputs.iter().map(|i| serde_json::from_slice(i).unwrap());
                same("sonic-rt", set, whole.collect(), texts);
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
