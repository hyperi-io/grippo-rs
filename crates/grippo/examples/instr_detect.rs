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
//! The CEF and LEEF lines also run without a chain, so a parser's own cost
//! shows against the loop a developer writes:
//!
//! - `<format>-parser`: the format's parser on each line, into a sink that sums
//!   value bytes.
//! - `<format>-split`: for CEF, the header split on `|` and the extension split
//!   on the space before each `key=`, each value unescaped. For LEEF, the header
//!   split on `|`, the attributes split on the separator and each at its first
//!   `=`. Both go into the same sink. Before any arm runs the split is held to
//!   the parser's names and values on every line.
//!
//! The corpus LEEF lines also run as LEEF 2.0, through the same three arms, so
//! the header's sixth field is read:
//!
//! - `leef2-<arm>`: the separator field left out, which an `=` in the sixth
//!   field says, with a tab between the attributes as before.
//! - `leef2x-<arm>`: the field present, naming the tab as `x09`.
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
use grippo::format::cef::{self, Cef};
use grippo::format::leef::{self, Leef};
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
        outcome.status() == ParseStatus::Parsed && outcome.layers() == 1
    })
}

/// The lines no candidate takes.
fn misses() -> Vec<Vec<u8>> {
    let plan = auto();
    records(&MISS_TAGS, |bytes| {
        let outcome = plan.parse(bytes, &mut Fields::new());
        outcome.status() == ParseStatus::Fallback && outcome.layers() == 0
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
            if outcome.status() == ParseStatus::Fallback && outcome.layers() == 0 {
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
    lines.retain(|line| plan.parse(line, &mut Fields::new()).status() == ParseStatus::Parsed);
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
fn split_cef(line: &[u8], out: &mut dyn FieldSink<'_>) {
    let line = line.trim_ascii_end();
    let mut at = 4;
    for name in cef::HEADER {
        let mut end = at;
        while end < line.len() && line[end] != b'|' {
            end += if line[end] == b'\\' { 2 } else { 1 };
        }
        let end = end.min(line.len());
        let value = undo(&line[at..end], |b| matches!(b, b'|' | b'\\').then_some(b));
        out.field_copy(name, &value, Hint::Text);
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
        out.field_copy(&key_part(Cow::Borrowed(name)), &unescaped, Hint::Text);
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

/// The fields of the LEEF `line` as a developer splits it: the header on
/// unescaped `|`, a 2.0 header's separator field read as a character or a code
/// point, then the attributes split on that separator, each at its first `=`.
fn split_leef(line: &[u8], out: &mut dyn FieldSink<'_>) {
    let mut ends = [0; 6];
    let (mut n, mut i, mut want) = (0, 5, 5);
    while n < want && i < line.len() {
        match line[i] {
            b'\\' => i += 2,
            b'|' => {
                ends[n] = i;
                n += 1;
                i += 1;
                if n == 5 && line[5..ends[0]].starts_with(b"2") {
                    want = 6;
                }
            }
            _ => i += 1,
        }
    }
    let mut start = 5;
    for (name, &end) in leef::HEADER.iter().zip(&ends) {
        out.field_copy(name, &line[start..end], Hint::Text);
        start = end + 1;
    }
    let (mut sep, mut from) = ('\t', ends[4] + 1);
    if line[5..ends[0]].starts_with(b"2") {
        let field = &line[from..ends[5]];
        if !field.contains(&b'=') {
            let text = std::str::from_utf8(field).unwrap();
            let code = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix('x'))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok());
            sep = code
                .and_then(char::from_u32)
                .or_else(|| text.chars().next())
                .unwrap_or('\t');
            from = ends[5] + 1;
        }
    }
    let end = line
        .iter()
        .rposition(|&b| !matches!(b, b'\n' | b'\r'))
        .map_or(0, |p| p + 1);
    let attrs = std::str::from_utf8(&line[from.min(end)..end]).unwrap();
    for pair in attrs.split(sep) {
        if let Some((key, value)) = pair.split_once('=')
            && !key.is_empty()
        {
            out.field_copy(&key_part(Cow::Borrowed(key)), value.as_bytes(), Hint::Text);
        }
    }
}

/// A hand split: a line's fields written to a sink.
type Split = fn(&[u8], &mut dyn FieldSink<'_>);

/// The lines the parser and split arms of `format` read: those its named chain
/// parses.
fn lines_of(format: &str) -> Vec<Vec<u8>> {
    let tags = CANDIDATES.iter().find(|(f, _)| *f == format).unwrap().1;
    let lines = hits(format, tags);
    assert!(!lines.is_empty(), "{format}: the corpus has no line for it");
    lines
}

/// Holds `split` to `parser`'s names and values on every line.
fn same_fields(parser: &impl Parser, split: Split, lines: &[Vec<u8>]) {
    for line in lines {
        let (mut ours, mut theirs) = (Collect::default(), Collect::default());
        parser.parse(line, &mut ours).unwrap();
        split(line, &mut theirs);
        assert_eq!(ours.0, theirs.0, "{}", String::from_utf8_lossy(line));
    }
}

/// The corpus LEEF 1.0 lines as LEEF 2.0: with the separator field left out,
/// or naming the tab they already use as `x09`.
fn leef_two(named_separator: bool) -> Vec<Vec<u8>> {
    let plan = named("leef");
    let mut lines = Vec::new();
    for line in lines_of("leef") {
        let Some(rest) = line.strip_prefix(b"LEEF:1.0|") else {
            continue;
        };
        let Some(fifth) = rest
            .iter()
            .enumerate()
            .filter(|&(_, &b)| b == b'|')
            .nth(3)
            .map(|(at, _)| at)
        else {
            continue;
        };
        let mut two = b"LEEF:2.0|".to_vec();
        two.extend_from_slice(&rest[..=fifth]);
        if named_separator {
            two.extend_from_slice(b"x09|");
        }
        two.extend_from_slice(&rest[fifth + 1..]);
        if plan.parse(&two, &mut Fields::new()).status() == ParseStatus::Parsed {
            lines.push(two);
        }
    }
    assert!(!lines.is_empty(), "the corpus has no LEEF line to make 2.0");
    lines
}

/// `format`'s parser over its lines, a line an iteration.
fn parser_arm<P: Parser + 'static>(
    format: &'static str,
    lines: impl Fn() -> Vec<Vec<u8>> + 'static,
    parser: fn() -> P,
) -> Arm {
    Arm::new(format!("{format}-parser"), move || {
        let (lines, parser) = (lines(), parser());
        let iteration: Iteration = Box::new(move |i: usize| {
            let mut sink = Count::default();
            parser.parse(&lines[i % lines.len()], &mut sink).unwrap();
            sink.0
        });
        iteration
    })
}

/// `split` over `format`'s lines, a line an iteration.
fn split_arm<P: Parser + 'static>(format: &'static str, parser: fn() -> P, split: Split) -> Arm {
    Arm::new(format!("{format}-split"), move || {
        let lines = lines_of(format);
        same_fields(&parser(), split, &lines);
        let iteration: Iteration = Box::new(move |i: usize| {
            let mut sink = Count::default();
            split(&lines[i % lines.len()], &mut sink);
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
        match format {
            "cef" => {
                arms.push(parser_arm("cef", || lines_of("cef"), Cef::new));
                arms.push(split_arm("cef", Cef::new, split_cef));
            }
            "leef" => {
                arms.push(parser_arm("leef", || lines_of("leef"), Leef::new));
                arms.push(split_arm("leef", Leef::new, split_leef));
                for (name, separator) in [("leef2", false), ("leef2x", true)] {
                    arms.push(arm(format!("{name}-auto"), auto, move || {
                        leef_two(separator)
                    }));
                    arms.push(arm(
                        format!("{name}-named"),
                        || named("leef"),
                        move || leef_two(separator),
                    ));
                    arms.push(parser_arm(name, move || leef_two(separator), Leef::new));
                }
            }
            _ => {}
        }
    }
    instr::run("instr_detect", &arms)
}
