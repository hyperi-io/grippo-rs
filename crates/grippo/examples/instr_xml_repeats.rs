// Project:   grippo
// File:      crates/grippo/examples/instr_xml_repeats.rs
// Purpose:   Repeated XML elements written from Fields, with and without their repeats renamed out
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `events-json` writes each Sysmon event of the corpus, parsed once, with
//! `Fields::write_json`, and `events-write-to` copies it with `Fields::write_to`.
//! `events-parse` parses each event into reused buffers and writes nothing.
//! `events-clone-pairs`, `renamed-clone-pairs-N` and `deep-clone-pairs-N` clone
//! the same fields as a `Vec` of name and text `String`s, the copy a developer
//! holding the record that way makes. `events-out-bytes` and `renamed-out-bytes-N`
//! return the name and value bytes `write_to` copies.
//! `events-retain` parses an event, drops its `Keywords` and writes it.
//! `renamed-json-N` and `renamed-write-to-N` do the same over `N` sibling
//! elements each repeated once, with every repeat renamed out of its element.
//! `deep-write-to-N` copies a record whose repeat waits, with a field named by
//! `N` keys. Each count at `8N` is about 8 times the count at `N` when the
//! work is linear.
//!
//! Run `scripts/bench_optimised.py --instructions instr_xml_repeats --features format-xml,record`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::fmt::Write as _;
use std::process::ExitCode;

use grippo::format::xml::Xml;
use grippo::number::NumberReading::Exact;
use grippo::parse::{FieldBuffers, Fields, Parser};
use instr::{Arm, Iteration};

/// The sizes the renamed arms run at, the second 8 times the first.
const SIZES: [usize; 2] = [256, 2_048];

/// Each Sysmon event of the corpus.
fn events() -> &'static [Vec<u8>] {
    let mut out = Vec::new();
    corpus::for_each_record("xml-lines", |r| {
        if r.bytes.starts_with(b"<Event") {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(!out.is_empty(), "the corpus has no Sysmon event");
    Vec::leak(out)
}

/// `doc` parsed into fields.
fn parsed(doc: &'static [u8]) -> Fields<'static> {
    let mut fields = Fields::new();
    Xml::new().parse(doc, &mut fields).unwrap();
    fields
}

/// Every Sysmon event of the corpus, parsed.
fn all_events() -> Vec<Fields<'static>> {
    events().iter().map(|doc| parsed(doc)).collect()
}

/// `n` sibling elements each repeated once, every repeat renamed out of its element.
fn renamed(n: usize) -> Vec<Fields<'static>> {
    let mut doc = String::from("<r>");
    for i in (0..n).chain(0..n) {
        write!(doc, "<n{i:05}>v</n{i:05}>").unwrap();
    }
    doc.push_str("</r>");
    let mut fields = parsed(String::leak(doc).as_bytes());
    let names: Vec<String> = fields
        .names()
        .skip(n)
        .map(|name| format!("q{}", &name[1..]))
        .collect();
    for (i, name) in names.iter().enumerate() {
        fields.rename(n + i, name);
    }
    vec![fields]
}

/// A repeat renamed out of its element, so it waits, then a field renamed to a
/// name of `n` keys.
fn deep(n: usize) -> Vec<Fields<'static>> {
    let mut fields = parsed(b"<r><a>1</a><a>2</a><c>3</c></r>");
    fields.rename(1, "q.a");
    fields.rename(2, &format!("q{}", ".d".repeat(n)));
    vec![fields]
}

/// `write_json` over each record, the arm's own String kept between them.
fn json(name: String, records: impl Fn() -> Vec<Fields<'static>> + 'static) -> Arm {
    Arm::new(name, move || {
        let records = records();
        let mut out = String::new();
        Box::new(move |i: usize| {
            out.clear();
            records[i % records.len()]
                .write_json(Exact, &mut out)
                .unwrap();
            out.len() as u64
        }) as Iteration
    })
}

/// `write_to` over each record, into a new `Fields`.
fn write_to(name: String, records: impl Fn() -> Vec<Fields<'static>> + 'static) -> Arm {
    Arm::new(name, move || {
        let records = records();
        Box::new(move |i: usize| {
            let mut copy = Fields::new();
            records[i % records.len()].write_to(&mut copy);
            std::hint::black_box(&copy).len() as u64
        }) as Iteration
    })
}

/// The fields of each record as the `(name, text)` pairs a developer holds,
/// cloned each time.
fn clone_pairs(name: String, records: impl Fn() -> Vec<Fields<'static>> + 'static) -> Arm {
    Arm::new(name, move || {
        let held: Vec<Vec<(String, String)>> = records()
            .iter()
            .map(|fields| {
                fields
                    .iter()
                    .map(|(name, v)| {
                        (
                            name.to_owned(),
                            String::from_utf8_lossy(&v.bytes).into_owned(),
                        )
                    })
                    .collect()
            })
            .collect();
        Box::new(move |i: usize| std::hint::black_box(held[i % held.len()].clone()).len() as u64)
            as Iteration
    })
}

/// The name and value bytes `write_to` copies of each record.
fn out_bytes(name: String, records: impl Fn() -> Vec<Fields<'static>> + 'static) -> Arm {
    Arm::new(name, move || {
        let records = records();
        Box::new(move |i: usize| {
            let mut copy = Fields::new();
            records[i % records.len()].write_to(&mut copy);
            std::hint::black_box(&copy)
                .iter()
                .map(|(name, v)| (name.len() + v.bytes.len()) as u64)
                .sum()
        }) as Iteration
    })
}

fn main() -> ExitCode {
    let mut arms = vec![
        json("events-json".into(), all_events),
        write_to("events-write-to".into(), all_events),
        Arm::new("events-parse", || {
            let recs = events();
            let mut buffers = FieldBuffers::new();
            Box::new(move |i: usize| {
                let doc = &recs[i % recs.len()];
                let mut fields = std::mem::take(&mut buffers).open(doc);
                Xml::new().parse(doc, &mut fields).unwrap();
                let n = fields.len() as u64;
                buffers = fields.close();
                n
            }) as Iteration
        }),
        clone_pairs("events-clone-pairs".into(), all_events),
        out_bytes("events-out-bytes".into(), all_events),
        Arm::new("events-retain", || {
            let recs = events();
            let mut out = String::new();
            Box::new(move |i: usize| {
                let mut fields = parsed(&recs[i % recs.len()]);
                fields.retain(|name, _| !name.ends_with(".Keywords"));
                out.clear();
                fields.write_json(Exact, &mut out).unwrap();
                out.len() as u64
            }) as Iteration
        }),
    ];
    for n in SIZES {
        arms.push(json(format!("renamed-json-{n}"), move || renamed(n)));
        arms.push(write_to(format!("renamed-write-to-{n}"), move || {
            renamed(n)
        }));
        arms.push(write_to(format!("deep-write-to-{n}"), move || deep(n)));
        arms.push(clone_pairs(format!("renamed-clone-pairs-{n}"), move || {
            renamed(n)
        }));
        arms.push(clone_pairs(format!("deep-clone-pairs-{n}"), move || {
            deep(n)
        }));
        arms.push(out_bytes(format!("renamed-out-bytes-{n}"), move || {
            renamed(n)
        }));
    }
    instr::run("instr_xml_repeats", &arms)
}
