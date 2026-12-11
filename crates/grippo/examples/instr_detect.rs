// Project:   grippo
// File:      crates/grippo/examples/instr_detect.rs
// Purpose:   The cost of detecting a record's format, on a hit and on a miss
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Two costs of detection.
//!
//! A syslog message's format, over the corpus's syslog lines whose message no
//! other format takes, through the bare `syslog` chain:
//!
//! - `off`: `detect_bodies: false`, the syslog parser alone.
//! - `on`: the default, the message tried against the detectable formats.
//!
//! The owner's gate is `on` within 5% of `off`.
//!
//! A whole record's format, through the chain `auto` over the machine formats
//! in [`CANDIDATES`] with the default `fallback: raw`:
//!
//! - `miss`: corpus lines no candidate takes, such as plain text and syslog
//!   with no `<PRI>`. Each ends `Fallback` with nothing written.
//! - `<format>-auto` and `<format>-named`: the lines of that format's corpus
//!   files that its named chain parses, through `auto` and through the named
//!   chain. The gap is what detection costs on a hit.
//!
//! Run `instr_detect miss 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_detect --features format-syslog,format-cef,format-leef,format-ndjson,format-gelf,format-xml`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::format;
use grippo::parse::{Fields, ParseConfig, ParsePlan, ParseStatus};
use instr::{Arm, Iteration};

/// The formats `auto` tries, in order, and the corpus tags their hits come
/// from.
const CANDIDATES: [(&str, &[&str]); 6] = [
    ("syslog", &["syslog"]),
    ("cef", &["cef"]),
    ("leef", &["leef"]),
    ("gelf", &["ndjson", "json"]),
    ("ndjson", &["ndjson", "json"]),
    ("xml", &["xml"]),
];

/// The corpus tags read for misses.
const MISS_TAGS: [&str; 3] = ["text", "mixed", "syslog"];

fn compile(config: &ParseConfig) -> ParsePlan {
    ParsePlan::compile(config, &format::Formats::stock()).unwrap()
}

fn syslog(detect_bodies: bool) -> ParsePlan {
    let mut config = ParseConfig::from_chain("syslog").unwrap();
    config.detect_bodies = detect_bodies;
    compile(&config)
}

fn auto() -> ParsePlan {
    let mut config = ParseConfig::from_chain("auto").unwrap();
    config.candidates = Some(CANDIDATES.iter().map(|(f, _)| (*f).to_owned()).collect());
    compile(&config)
}

fn named(format: &str) -> ParsePlan {
    compile(&ParseConfig::from_chain(format).unwrap())
}

/// The records of `tags` that `keep` holds.
fn records(tags: &[&str], keep: impl Fn(&[u8]) -> bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for tag in tags {
        corpus::for_each_record(tag, |r| {
            if keep(r.bytes) {
                out.push(r.bytes.to_vec());
            }
        });
    }
    out
}

/// The syslog lines that parse as syslog alone, with detection on.
fn plain_syslog() -> Vec<Vec<u8>> {
    let plan = syslog(true);
    records(&["syslog"], |bytes| {
        let outcome = plan.parse(bytes, &mut Fields::new());
        outcome.status == ParseStatus::Parsed && outcome.layers() == 1
    })
}

/// The lines no candidate takes.
fn misses() -> Vec<Vec<u8>> {
    let plan = auto();
    records(&MISS_TAGS, |bytes| {
        let outcome = plan.parse(bytes, &mut Fields::new());
        outcome.status == ParseStatus::Fallback && outcome.layers() == 0
    })
}

/// The lines of `tags` that the chain `format` parses. The corpus LEEF lines
/// open with a syslog header that has no `<PRI>`, so each is read from `LEEF:`.
fn hits(format: &str, tags: &[&str]) -> Vec<Vec<u8>> {
    let plan = named(format);
    let mut lines = records(tags, |_| true);
    if format == "leef" {
        lines = lines
            .into_iter()
            .filter_map(|line| {
                let at = line.windows(5).position(|w| w == b"LEEF:")?;
                Some(line[at..].to_vec())
            })
            .collect();
    }
    lines.retain(|line| plan.parse(line, &mut Fields::new()).status == ParseStatus::Parsed);
    lines
}

/// An arm that runs `plan` over `recs`, a record an iteration.
fn arm(
    name: String,
    plan: impl Fn() -> ParsePlan + 'static,
    recs: impl Fn() -> Vec<Vec<u8>> + 'static,
) -> Arm {
    Arm::new(name.clone(), move || {
        let recs = recs();
        assert!(!recs.is_empty(), "{name}: the corpus has no line for it");
        let plan = plan();
        let mut scratch = plan.scratch();
        let iteration: Iteration = Box::new(move |i: usize| {
            let mut fields: Fields<'_> = Fields::new();
            plan.parse_with(&recs[i % recs.len()], &mut scratch, &mut fields);
            fields.len() as u64
        });
        iteration
    })
}

fn main() -> ExitCode {
    let mut arms = vec![
        arm("off".to_owned(), || syslog(false), plain_syslog),
        arm("on".to_owned(), || syslog(true), plain_syslog),
        arm("miss".to_owned(), auto, misses),
    ];
    for (format, tags) in CANDIDATES {
        if hits(format, tags).is_empty() {
            eprintln!("instr_detect: the corpus has no {format} line, so no {format} arms");
            continue;
        }
        arms.push(arm(format!("{format}-auto"), auto, move || {
            hits(format, tags)
        }));
        arms.push(arm(
            format!("{format}-named"),
            move || named(format),
            move || hits(format, tags),
        ));
    }
    instr::run("instr_detect", &arms)
}
