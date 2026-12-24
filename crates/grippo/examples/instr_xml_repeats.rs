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
#[path = "common/answers.rs"]
mod answers;
#[path = "common/instr.rs"]
mod instr;

use std::fmt::Write as _;
use std::process::ExitCode;

use answers::Answers;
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

/// What `write_json` writes over the records of each `json` arm.
const WRITTEN: [(&str, u64); 3] = [
    ("events-json", 0xbed2_7ce1_6e87_a2ce),
    ("renamed-json-256", 0x1fc8_20e1_d479_6b91),
    ("renamed-json-2048", 0x5146_0f4a_84a0_b853),
];

/// Each field's name and text.
fn pairs(fields: &Fields<'_>) -> Vec<(String, String)> {
    fields
        .iter()
        .map(|(name, v)| {
            (
                name.to_owned(),
                String::from_utf8_lossy(&v.bytes).into_owned(),
            )
        })
        .collect()
}

/// Holds a `write_to` copy of each record to the record, names and text in order.
fn held_copies(name: &str, records: &[Fields<'_>]) {
    for (at, fields) in records.iter().enumerate() {
        let mut copy = Fields::new();
        fields.write_to(&mut copy);
        assert_eq!(pairs(&copy), pairs(fields), "{name}: record {at}");
    }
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
    let want: Vec<_> = ["r", "q"]
        .iter()
        .flat_map(|top| (0..n).map(move |i| (format!("{top}.n{i:05}"), "v".to_owned())))
        .collect();
    assert_eq!(pairs(&fields), want, "renamed-{n}: the renamed record");
    vec![fields]
}

/// A repeat renamed out of its element, so it waits, then a field renamed to a
/// name of `n` keys.
fn deep(n: usize) -> Vec<Fields<'static>> {
    let mut fields = parsed(b"<r><a>1</a><a>2</a><c>3</c></r>");
    fields.rename(1, "q.a");
    fields.rename(2, &format!("q{}", ".d".repeat(n)));
    let deepest = format!("q{}", ".d".repeat(n));
    let want = [("r.a", "1"), ("q.a", "2"), (deepest.as_str(), "3")];
    let want = want.map(|(name, v)| (name.to_owned(), v.to_owned()));
    assert_eq!(pairs(&fields), want, "deep-{n}: the renamed record");
    vec![fields]
}

/// `write_json` over each record, the arm's own String kept between them.
fn json(name: String, records: impl Fn() -> Vec<Fields<'static>> + 'static) -> Arm {
    Arm::new(name.clone(), move || {
        let records = records();
        let mut answers = Answers::default();
        for fields in &records {
            let mut out = String::new();
            fields.write_json(Exact, &mut out).unwrap();
            answers.add(out.as_bytes());
        }
        let arm = WRITTEN.iter().find(|(arm, _)| *arm == name);
        answers.held(&name, arm.map_or(0, |&(_, figure)| figure));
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
    Arm::new(name.clone(), move || {
        let records = records();
        held_copies(&name, &records);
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
    Arm::new(name.clone(), move || {
        let records = records();
        held_copies(&name, &records);
        let held: Vec<Vec<(String, String)>> = records.iter().map(pairs).collect();
        Box::new(move |i: usize| std::hint::black_box(held[i % held.len()].clone()).len() as u64)
            as Iteration
    })
}

/// The name and value bytes `write_to` copies of each record.
fn out_bytes(name: String, records: impl Fn() -> Vec<Fields<'static>> + 'static) -> Arm {
    Arm::new(name.clone(), move || {
        let records = records();
        held_copies(&name, &records);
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
            let mut reused = FieldBuffers::new();
            for (doc, want) in recs.iter().zip(all_events()) {
                let mut fields = std::mem::take(&mut reused).open(doc);
                Xml::new().parse(doc, &mut fields).unwrap();
                assert_eq!(pairs(&fields), pairs(&want), "events-parse");
                reused = fields.close();
            }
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
            for doc in recs {
                let mut fields = parsed(doc);
                let mut want = pairs(&fields);
                want.retain(|(name, _)| !name.ends_with(".Keywords"));
                fields.retain(|name, _| !name.ends_with(".Keywords"));
                assert_eq!(pairs(&fields), want, "events-retain");
            }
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
