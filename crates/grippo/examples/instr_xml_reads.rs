// Project:   grippo
// File:      crates/grippo/examples/instr_xml_reads.rs
// Purpose:   Many paths of an XML record read in one pass against a find each
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The corpus's Sysmon events, as W4 reads them, at the paths W4's filters
//! read. `batchN` reads the first `N` paths with one `Record::find_all`, and
//! `aloneN` reads the same `N` with a `find` each. Some paths an event doesn't
//! hold, such as `TargetImage` outside event 10. `-hits4` reads four paths
//! every event holds. `sparseN-stage` asks a stage over `N` paths for one,
//! which it finds on demand, against `sparse-find`'s one `find`.
//! `fill10-stage` fills a stage over all ten, then asks for each.
//!
//! Run `scripts/bench_optimised.py --instructions instr_xml_reads --features xml,record`.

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

use std::process::ExitCode;

use answers::Answers;
use grippo::record::{Found, Reads, Record, Xml, XmlAt};
use instr::{Arm, Iteration};

/// The paths W4's twelve filters read, in the order they first read them.
const PATHS: [&[&str]; 10] = [
    &["Event", "System", "EventID"],
    &["Event", "EventData", r#"Data[@Name="Image"]"#],
    &["Event", "EventData", r#"Data[@Name="CommandLine"]"#],
    &["Event", "EventData", r#"Data[@Name="ParentImage"]"#],
    &["Event", "EventData", r#"Data[@Name="TargetImage"]"#],
    &["Event", "EventData", r#"Data[@Name="GrantedAccess"]"#],
    &["Event", "EventData", r#"Data[@Name="User"]"#],
    &["Event", "System", "Computer"],
    &["Event", "EventData"],
    &["Event", "System", "Channel"],
];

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

/// Paths every Sysmon event holds.
const HITS: [&[&str]; 4] = [
    &["Event", "System", "EventID"],
    &["Event", "System", "Provider", "@Name"],
    &["Event", "System", "Computer"],
    &["Event", "System", "Channel"],
];

/// What `find` reads for every path of `PATHS` and `HITS` in each event.
const FOUND: u64 = 0x289e_7971_a480_bcc2;

/// What a `find` of `path` gives, as text, which every other read here is held to.
fn found_at(xml: Xml<'_>, path: &[&str]) -> Option<String> {
    let at = xml.find(path).ok()?;
    Some(xml.text(at).unwrap().into_owned())
}

/// Holds `find` itself to the frozen figure.
fn held_finds() {
    let mut answers = Answers::default();
    for event in events() {
        for path in PATHS.iter().chain(&HITS) {
            answers.add(format!("{:?}", found_at(Xml::new(event), path)).as_bytes());
        }
    }
    answers.held("find", FOUND);
}

/// Holds one read of each of `paths`, by slot, to `find`'s.
fn held(
    name: &str,
    paths: &[&[&str]],
    mut read: impl FnMut(Xml<'static>) -> Vec<(usize, Option<XmlAt>)>,
) {
    for event in events() {
        let xml = Xml::new(event);
        for (slot, at) in read(xml) {
            let got = at.map(|at| xml.text(at).unwrap().into_owned());
            assert_eq!(got, found_at(xml, paths[slot]), "{name}: {:?}", paths[slot]);
        }
    }
}

/// `paths`, read with one `find_all` where `batch` is set and with a `find`
/// each where it isn't.
fn arm(name: &'static str, paths: &'static [&'static [&'static str]], batch: bool) -> Arm {
    Arm::new(name, move || {
        let recs = events();
        let mut builder = Reads::builder();
        for path in paths {
            builder.path(path);
        }
        let reads = builder.build();
        held_finds();
        if batch {
            held(name, paths, |xml| {
                let mut all = Vec::new();
                xml.find_all(&reads, |slot, got| all.push((slot, got.ok())));
                assert_eq!(all.len(), paths.len(), "{name}: paths read");
                all
            });
        }
        Box::new(move |i: usize| {
            let xml = Xml::new(&recs[i % recs.len()]);
            let mut found = 0;
            if batch {
                xml.find_all(&reads, |_, got| found += u64::from(got.is_ok()));
            } else {
                for path in paths {
                    found += u64::from(xml.find(path).is_ok());
                }
            }
            found
        }) as Iteration
    })
}

/// A set of `n` paths, W4's first and then `Data` elements no event holds,
/// through a stage that asks for the first alone.
fn sparse(name: &'static str, n: usize) -> Arm {
    Arm::new(name, move || {
        let recs = events();
        let mut builder = Reads::builder();
        let first = builder.path(PATHS[0]);
        for k in 1..n {
            let key = format!(r#"Data[@Name="Field{k}"]"#);
            builder.path(&["Event", "EventData", key.as_str()]);
        }
        let reads = builder.build();
        let mut frame: Vec<Found<XmlAt>> = vec![None; n];
        held_finds();
        held(name, &PATHS[..1], |xml| {
            let mut frame = vec![None; n];
            vec![(0, reads.stage(xml, &mut frame).at(first).ok())]
        });
        Box::new(move |i: usize| {
            let xml = Xml::new(&recs[i % recs.len()]);
            let mut stage = reads.stage(xml, &mut frame);
            u64::from(stage.at(first).is_ok())
        }) as Iteration
    })
}

/// All of W4's paths through a stage that is filled, then asked for each.
fn fill(name: &'static str) -> Arm {
    Arm::new(name, move || {
        let recs = events();
        let mut builder = Reads::builder();
        let slots: Vec<_> = PATHS.iter().map(|path| builder.path(path)).collect();
        let reads = builder.build();
        let mut frame: Vec<Found<XmlAt>> = vec![None; PATHS.len()];
        held_finds();
        held(name, &PATHS, |xml| {
            let mut frame = vec![None; PATHS.len()];
            let mut stage = reads.stage(xml, &mut frame);
            stage.fill();
            let at = slots.iter().map(|&slot| stage.at(slot).ok());
            at.enumerate().collect()
        });
        Box::new(move |i: usize| {
            let xml = Xml::new(&recs[i % recs.len()]);
            let mut stage = reads.stage(xml, &mut frame);
            stage.fill();
            slots
                .iter()
                .map(|&slot| u64::from(stage.at(slot).is_ok()))
                .sum()
        }) as Iteration
    })
}

/// The first of W4's paths with one `find`.
fn find_one(name: &'static str) -> Arm {
    Arm::new(name, move || {
        let recs = events();
        held_finds();
        Box::new(move |i: usize| {
            let xml = Xml::new(&recs[i % recs.len()]);
            u64::from(xml.find(PATHS[0]).is_ok())
        }) as Iteration
    })
}

fn main() -> ExitCode {
    let mut arms = vec![
        find_one("sparse-find"),
        sparse("sparse8-stage", 8),
        sparse("sparse64-stage", 64),
    ];
    for n in [2, 3, 5, PATHS.len()] {
        for (label, batch) in [("alone", false), ("batch", true)] {
            let name: &'static str = Box::leak(format!("{label}{n}").into_boxed_str());
            arms.push(arm(name, &PATHS[..n], batch));
        }
    }
    arms.push(arm("alone-hits4", &HITS, false));
    arms.push(arm("batch-hits4", &HITS, true));
    arms.push(fill("fill10-stage"));
    instr::run("instr_xml_reads", &arms)
}
