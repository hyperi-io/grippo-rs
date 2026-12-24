// Project:   grippo
// File:      crates/grippo/tests/scrub_labels/kept_scratch.rs
// Purpose:   A scrub's answer never depends on the records its scratch read before
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One scratch and one report, kept over many records of every kind, give each
//! record the bytes, the `bool` and the counts a new scratch and report give it.

use std::collections::BTreeSet;

use grippo::format::Formats;
use grippo::parse::{Fields, ParsePlan};
use grippo::scrub::{
    JsonBytes, Report, RuleConfig, ScrubRules, ScrubScratch, Scrubber, TextBytes, XmlBytes,
};
use grippo_testkit::corpus;
use serde_json::Value;

/// Corpus tags whose records between them read as JSON, XML, fields and text.
const TAGS: [&str; 12] = [
    "audit-json",
    "beats",
    "cef",
    "commands",
    "docker-json",
    "hec",
    "held-json",
    "http-headers",
    "kv",
    "name-value",
    "syslog",
    "xml-lines",
];
/// Records read of each tag, spread evenly over it.
const OF_TAG: usize = 64;
/// The longest record read.
const LONGEST: usize = 16 * 1024;

#[derive(Clone)]
enum Record<'a> {
    Text(TextBytes),
    Json(JsonBytes),
    Xml(XmlBytes),
    Value(Value),
    Fields(Box<Fields<'a>>),
}

impl<'a> Record<'a> {
    /// `bytes` as every kind of record, those that don't read as it included.
    fn every(bytes: &'a [u8], plan: &ParsePlan) -> Vec<Self> {
        let mut fields = Fields::new();
        plan.parse(bytes, &mut fields);
        let mut out = vec![
            Self::Text(TextBytes(bytes.to_vec())),
            Self::Json(JsonBytes(bytes.to_vec())),
            Self::Xml(XmlBytes(bytes.to_vec())),
            Self::Fields(Box::new(fields)),
        ];
        out.extend(serde_json::from_slice(bytes).map(Self::Value));
        out
    }

    const fn kind(&self) -> &'static str {
        match self {
            Self::Text(_) => "text",
            Self::Json(_) => "JSON",
            Self::Xml(_) => "XML",
            Self::Value(_) => "a Value",
            Self::Fields(_) => "Fields",
        }
    }
}

/// What a scrub made of a record: its `bool`, its bytes and its counts.
#[derive(Debug, PartialEq, Eq)]
struct Answer(bool, String, Vec<String>);

fn answer(
    s: &Scrubber,
    record: &Record<'_>,
    scratch: &mut ScrubScratch,
    report: &mut Report,
) -> Answer {
    report.clear();
    let (changed, out) = match record.clone() {
        Record::Text(mut r) => (s.scrub_in_place_with(&mut r, scratch, report), r.0),
        Record::Json(mut r) => (s.scrub_in_place_with(&mut r, scratch, report), r.0),
        Record::Xml(mut r) => (s.scrub_in_place_with(&mut r, scratch, report), r.0),
        Record::Value(mut r) => (
            s.scrub_in_place_with(&mut r, scratch, report),
            r.to_string().into_bytes(),
        ),
        Record::Fields(mut r) => (
            s.scrub_in_place_with(&mut *r, scratch, report),
            super::written(&r),
        ),
    };
    assert_eq!(
        changed,
        report.changed(),
        "the report and the bool disagree"
    );
    let counts = report.entries().map(|e| format!("{e:?}")).collect();
    Answer(changed, String::from_utf8_lossy(&out).into_owned(), counts)
}

/// Every labelled record and a slice of the corpus.
fn records() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = super::labels()
        .iter()
        .map(|row| row.record().unwrap())
        .collect();
    for tag in TAGS {
        let mut of_tag = Vec::new();
        corpus::for_each_record(tag, |r| of_tag.push(r.bytes.to_vec()));
        assert!(!of_tag.is_empty(), "no record is tagged {tag}");
        let step = of_tag.len().div_ceil(OF_TAG);
        out.extend(of_tag.into_iter().step_by(step));
    }
    out.retain(|r| r.len() <= LONGEST);
    out
}

/// In order, then in reverse, then each record twice in a row.
fn orders(n: usize) -> impl Iterator<Item = usize> {
    (0..n)
        .chain((0..n).rev())
        .chain((0..n).flat_map(|i| [i, i]))
}

fn holds(s: &Scrubber) {
    let bytes = records();
    let plan = ParsePlan::from_chain("auto", &Formats::stock()).unwrap();
    let records: Vec<Record<'_>> = bytes.iter().flat_map(|b| Record::every(b, &plan)).collect();
    let alone: Vec<Answer> = records
        .iter()
        .map(|r| answer(s, r, &mut s.scratch(), &mut s.report()))
        .collect();
    let changed = alone.iter().filter(|a| a.0).count();
    assert!(
        changed >= 200,
        "{changed} records change, too few to leave anything behind"
    );
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (step, i) in orders(records.len()).enumerate() {
        let kept = answer(s, &records[i], &mut scratch, &mut report);
        let kind = records[i].kind();
        assert_eq!(kept, alone[i], "record {i} as {kind}, scrub {step}");
    }
}

#[test]
fn every_rule_answers_alike_from_a_kept_scratch() {
    let on: BTreeSet<String> = super::labels().into_iter().flat_map(|row| row.on).collect();
    holds(&super::scrubber(&Vec::from_iter(on)));
}

#[test]
fn a_scope_answers_alike_from_a_kept_scratch() {
    let rules = ScrubRules::new(&RuleConfig::bundled().unwrap()).unwrap();
    let policy = rules
        .policy()
        .except_fields(["password", "Event.System", "log"]);
    holds(&policy.build().unwrap());
}
