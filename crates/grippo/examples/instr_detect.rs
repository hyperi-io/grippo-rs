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
//! - `json-miss-gelf`: plain JSON lines GELF doesn't claim, through `auto` over
//!   the formats a log loader lists, GELF among them and plain NDJSON not.
//!   Each ends `Fallback` with nothing written.
//! - `json-miss-dialects`: the same lines, with `hec` and `beats` listed too.
//!   The gap to `json-miss-gelf` is what a plan pays to have them.
//! - `hec-auto`, `hec-named`, `beats-auto` and `beats-named`: as the
//!   `<format>` arms, with `auto` listing the dialects.
//!
//! The CEF lines also run without a chain, so the parser's own cost shows
//! against the loop a developer writes:
//!
//! - `cef-parser`: `Cef::parse` on each line, into a sink that sums value bytes.
//! - `cef-split`: the header split on `|` and the extension split on the space
//!   before each `key=`, each value unescaped, into the same sink. Before any
//!   arm runs it is held to `cef-parser`'s names and values on every line.
//!
//! Run `instr_detect miss 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_detect --features format-syslog,format-cef,format-leef,format-ndjson,format-gelf,format-hec,format-beats,format-xml`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::borrow::Cow;
use std::process::ExitCode;

use count::{Collect, Count};
use grippo::format;
use grippo::format::cef::{Cef, HEADER};
use grippo::parse::{FieldSink, Fields, Hint, ParseConfig, ParsePlan, ParseStatus, Parser};
use grippo::path::key_part;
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

/// The formats a log loader lists for `auto`: the machine formats and GELF,
/// with no plain NDJSON.
const LOADER: [&str; 5] = ["syslog", "cef", "leef", "gelf", "xml"];

/// The JSON dialects a plan lists for `auto` to take, and the corpus tags
/// their hits come from.
const DIALECTS: [(&str, &[&str]); 2] = [("hec", &["hec"]), ("beats", &["beats"])];

/// The corpus sources whose JSON lines are HEC or beats events.
const DIALECT_SOURCES: [&str; 3] = ["lab-hec", "lab-beats", "otel-hec-events"];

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

fn loader() -> ParsePlan {
    let mut config = ParseConfig::from_chain("auto").unwrap();
    config.candidates = Some(LOADER.iter().map(|f| (*f).to_owned()).collect());
    compile(&config)
}

/// `auto` over `names` and the JSON dialects.
fn listing_dialects(names: impl Iterator<Item = &'static str>) -> ParsePlan {
    let mut config = ParseConfig::from_chain("auto").unwrap();
    config.candidates = Some(
        names
            .chain(DIALECTS.iter().map(|(f, _)| *f))
            .map(str::to_owned)
            .collect(),
    );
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

/// The corpus `json` and `ndjson` lines outside the HEC and beats sources that
/// no format of [`LOADER`] takes.
fn json_misses() -> Vec<Vec<u8>> {
    let plan = loader();
    let mut out = Vec::new();
    for tag in ["json", "ndjson"] {
        corpus::for_each_record(tag, |r| {
            if DIALECT_SOURCES.contains(&r.source) {
                return;
            }
            let outcome = plan.parse(r.bytes, &mut Fields::new());
            if outcome.status == ParseStatus::Fallback && outcome.layers() == 0 {
                out.push(r.bytes.to_vec());
            }
        });
    }
    out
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
        eprintln!("{name} reads {} records", recs.len());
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

/// `bytes` with `\x` read as `x` for each `x` that `map` gives a byte for.
fn undo(bytes: &[u8], map: fn(u8) -> Option<u8>) -> Cow<'_, [u8]> {
    if !bytes.contains(&b'\\') {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (bytes[i], bytes.get(i + 1).and_then(|&next| map(next))) {
            (b'\\', Some(plain)) => {
                out.push(plain);
                i += 2;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

/// A CEF key byte.
const fn key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'[' | b']')
}

/// The fields of the CEF `line` as a developer splits it: the header on
/// unescaped `|`, then each `key=` that starts the extension or follows a
/// space opens a value that runs to the space before the next key.
fn split_cef(line: &[u8], mut field: impl FnMut(&str, Cow<'_, [u8]>)) {
    let line = line.trim_ascii_end();
    let mut at = 4;
    for name in HEADER {
        let mut end = at;
        while end < line.len() && line[end] != b'|' {
            end += if line[end] == b'\\' { 2 } else { 1 };
        }
        let end = end.min(line.len());
        field(
            name,
            undo(&line[at..end], |b| matches!(b, b'|' | b'\\').then_some(b)),
        );
        at = end + 1;
    }
    let ext = &line[at.min(line.len())..];
    let mut pair = |key: usize, eq: usize, end: usize| {
        let name = std::str::from_utf8(&ext[key..eq]).unwrap();
        let mut value = &ext[eq + 1..end];
        while let [rest @ .., b' '] = value {
            value = rest;
        }
        let unescaped = undo(value, |b| match b {
            b'=' | b'\\' => Some(b),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            _ => None,
        });
        field(&key_part(Cow::Borrowed(name)), unescaped);
    };
    let mut open: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < ext.len() {
        match ext[i] {
            b'\\' => i += 2,
            b'=' => {
                let key = ext[..i]
                    .iter()
                    .rposition(|&b| !key_byte(b))
                    .map_or(0, |p| p + 1);
                if key < i && (key == 0 || ext[key - 1] == b' ') {
                    if let Some((k, eq)) = open {
                        pair(k, eq, key - 1);
                    }
                    open = Some((key, i));
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    if let Some((k, eq)) = open {
        pair(k, eq, ext.len());
    }
}

/// The lines both CEF arms read: those the named chain parses.
fn cef_lines() -> Vec<Vec<u8>> {
    let lines = hits("cef", &["cef"]);
    assert!(!lines.is_empty(), "cef: the corpus has no line for it");
    lines
}

/// Holds [`split_cef`] to `Cef::parse`'s names and values on every line.
fn same_cef_fields(lines: &[Vec<u8>]) {
    let cef = Cef::new();
    for line in lines {
        let mut ours = Collect::default();
        cef.parse(line, &mut ours).unwrap();
        let mut split = Vec::new();
        split_cef(line, |name, value| {
            split.push((name.to_owned(), value.into_owned(), Hint::Text));
        });
        assert_eq!(ours.0, split, "{}", String::from_utf8_lossy(line));
    }
}

/// `Cef::parse` over [`cef_lines`], a line an iteration.
fn cef_parser() -> Arm {
    Arm::new("cef-parser", || {
        let (lines, cef) = (cef_lines(), Cef::new());
        let iteration: Iteration = Box::new(move |i: usize| {
            let mut sink = Count::default();
            cef.parse(&lines[i % lines.len()], &mut sink).unwrap();
            sink.0
        });
        iteration
    })
}

/// [`split_cef`] over [`cef_lines`], a line an iteration.
fn cef_split() -> Arm {
    Arm::new("cef-split", || {
        let lines = cef_lines();
        same_cef_fields(&lines);
        let iteration: Iteration = Box::new(move |i: usize| {
            let mut sink = Count::default();
            let out: &mut dyn FieldSink<'_> = &mut sink;
            split_cef(&lines[i % lines.len()], |name, value| {
                out.field_copy(name, &value, Hint::Text);
            });
            sink.0
        });
        iteration
    })
}

fn main() -> ExitCode {
    let mut arms = vec![
        arm("off".to_owned(), || syslog(false), plain_syslog),
        arm("on".to_owned(), || syslog(true), plain_syslog),
        arm("miss".to_owned(), auto, misses),
        arm("json-miss-gelf".to_owned(), loader, json_misses),
        arm(
            "json-miss-dialects".to_owned(),
            || listing_dialects(LOADER.into_iter()),
            json_misses,
        ),
    ];
    for (format, tags) in DIALECTS {
        arms.push(arm(
            format!("{format}-auto"),
            || listing_dialects(CANDIDATES.into_iter().map(|(f, _)| f)),
            move || hits(format, tags),
        ));
        arms.push(arm(
            format!("{format}-named"),
            move || named(format),
            move || hits(format, tags),
        ));
    }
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
        if format == "cef" {
            arms.push(cef_parser());
            arms.push(cef_split());
        }
    }
    instr::run("instr_detect", &arms)
}
