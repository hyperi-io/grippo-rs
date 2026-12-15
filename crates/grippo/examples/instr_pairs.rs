// Project:   grippo
// File:      crates/grippo/examples/instr_pairs.rs
// Purpose:   Key=value pair walks a call: syslog structured data, query strings and a grok key=value rule, each beside what a developer writes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads one line and sums the bytes of the values written.
//!
//! RFC 5424 lines from the corpus whose STRUCTURED-DATA holds an element:
//!
//! - `sd`: `Syslog` on the line.
//! - `sd-none`: `Syslog` on the same line with its structured data as `-`,
//!   so `sd` less `sd-none` is what the structured data costs.
//! - `sd-split`: the walk a developer writes, on the structured data alone:
//!   an id to a space or `]`, each `name="value"` found by memchr with `\"`,
//!   `\\` and `\]` undone, written under `structured_data.<id>.`.
//! - `sd-long` and `sd-long-split`: the same two on the one line past 4 KiB,
//!   a 20 KB param name, kept out of the others' mean.
//!
//! Query strings, as `instr_logfmt` reads them:
//!
//! - `query`: `Query`.
//! - `query-form`: `form_urlencoded::parse`, each pair written.
//! - `query-split`: `&` and `=` found by memchr, a part borrowed unless it
//!   holds `%` or `+`, else decoded and read as UTF-8 lossily.
//!
//! The corpus's `FortiGate` lines, `key=value` pairs after a BSD date:
//!
//! - `forti-grok`: the `vs_crates` key=value rule, six `key=%{X}` captures.
//! - `forti-pairs`: the default `Kv`, every pair on the line.
//! - `forti-logfmt`: `Kv::logfmt`, every pair on the line.
//! - `forti-body-pairs` and `forti-body-logfmt`: the same two from the first
//!   `key=` on, with no bare words before it.
//! - `forti-regex`: `instr_logfmt`'s `regex` arm, `captures_iter` over
//!   `key=value` pairs, bare words skipped and escapes left in.
//!
//! Before any arm runs, `sd-split` is held to `sd`'s structured data fields
//! and the two query alternatives to `query`'s values, on every line. Run
//! `instr_pairs sd 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py instr_pairs --instructions --features format-kv,format-query,format-syslog,grok`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::borrow::Cow;
use std::ops::Range;
use std::process::ExitCode;

use count::{Collect, Count};
use grippo::format::kv::Kv;
use grippo::format::query::Query;
use grippo::format::syslog::Syslog;
use grippo::grok::Grok;
use grippo::parse::{FieldSink, FieldValue, Hint, Parser};
use grippo::path::key_part;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use regex::bytes::Regex;

/// Corpus files with RFC 5424 lines that carry structured data.
const SD_FILES: &[(&str, &str)] = &[
    ("jc", "tests/fixtures/generic/syslog-5424.out"),
    ("jc", "tests/fixtures/generic/syslog-5424-long-sd.out"),
    (
        "jc",
        "tests/fixtures/generic/syslog-5424-escaped-backslash.out",
    ),
    ("logtriage", "samples/syslog/malicious/syslog_port_scan.log"),
];

/// The `FortiGate` files `vs_crates` reads its key=value rule on.
const FORTIGATE_FILES: &[(&str, &str)] = &[
    ("logtriage", "samples/fortigate/benign/fortigate_normal.log"),
    (
        "logtriage",
        "samples/fortigate/malicious/fortigate_attack.log",
    ),
];

/// The `vs_crates` key=value rule.
const KV_RULE: &str = r#"srcip=%{IP:srcip} srcport=%{INT:srcport} dstip=%{IP:dstip} dstport=%{INT:dstport} proto=%{INT:proto} action="%{WORD:action}""#;

fn file_lines(files: &[(&str, &str)]) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for &(source, path) in files {
        let bytes = corpus::file_bytes(source, path);
        all.extend(corpus::lines(&bytes).map(|(_, line)| line.to_vec()));
    }
    all
}

fn forti_lines() -> Vec<Vec<u8>> {
    file_lines(FORTIGATE_FILES)
}

/// [`forti_lines`] from the first `key=` on, with no bare words before it.
fn forti_body_lines() -> Vec<Vec<u8>> {
    forti_lines()
        .into_iter()
        .map(|line| {
            let eq = memchr::memchr(b'=', &line).unwrap();
            let start = memchr::memrchr(b' ', &line[..eq]).map_or(0, |at| at + 1);
            line[start..].to_vec()
        })
        .collect()
}

/// Where the STRUCTURED-DATA of an RFC 5424 line starts and ends, when it
/// holds an element: past `<PRI>1` and five header fields, to the `]` of the
/// last element.
fn sd_span(line: &[u8]) -> Option<Range<usize>> {
    let digits = line
        .get(1..)?
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if line.first() != Some(&b'<') || digits == 0 || line.get(digits + 1) != Some(&b'>') {
        return None;
    }
    let mut at = 0;
    for _ in 0..6 {
        at += memchr::memchr(b' ', &line[at..])? + 1;
    }
    if line.get(at) != Some(&b'[') {
        return None;
    }
    let start = at;
    while line.get(at) == Some(&b'[') {
        let mut quoted = false;
        at += 1;
        loop {
            match *line.get(at)? {
                b'\\' if quoted => at += 1,
                b'"' => quoted = !quoted,
                b']' if !quoted => break,
                _ => {}
            }
            at += 1;
        }
        at += 1;
    }
    Some(start..at)
}

/// Past this a line is the long-SD fixture, which would swamp a mean of the
/// rest.
const LONG: usize = 4096;

fn sd_lines() -> Vec<Vec<u8>> {
    let mut lines = file_lines(SD_FILES);
    lines.retain(|line| line.len() <= LONG && sd_span(line).is_some());
    lines
}

fn sd_long_lines() -> Vec<Vec<u8>> {
    let mut lines = file_lines(SD_FILES);
    lines.retain(|line| line.len() > LONG && sd_span(line).is_some());
    lines
}

/// [`sd_lines`] with the structured data written as `-`.
fn sd_none_lines() -> Vec<Vec<u8>> {
    sd_lines()
        .into_iter()
        .map(|line| {
            let span = sd_span(&line).unwrap();
            [&line[..span.start], b"-", &line[span.end..]].concat()
        })
        .collect()
}

/// The structured data alone of each of `lines`, so the split arms count no
/// header.
fn sd_alone(lines: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    lines
        .into_iter()
        .map(|line| line[sd_span(&line).unwrap()].to_vec())
        .collect()
}

/// [`sd_split`] over a line that is all structured data.
fn sd_split_all(sd: &[u8], out: &mut Count) {
    sd_split(sd, 0..sd.len(), out);
}

/// A param value with `\"`, `\\` and `\]` undone.
fn sd_unescape(raw: &[u8]) -> Cow<'_, [u8]> {
    if !raw.contains(&b'\\') {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match (raw[i], raw.get(i + 1)) {
            (b'\\', Some(&c @ (b'"' | b'\\' | b']'))) => {
                out.push(c);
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

/// The structured data at `span` of `line`, each param written under
/// `structured_data.<id>.`, an element with none as `structured_data.<id>`.
fn sd_split<'a>(line: &'a [u8], span: Range<usize>, out: &mut dyn FieldSink<'a>) {
    let sd = &line[..span.end];
    let mut at = span.start;
    while sd.get(at) == Some(&b'[') {
        let id_end = at
            + 1
            + sd[at + 1..]
                .iter()
                .position(|&b| b == b' ' || b == b']')
                .unwrap();
        let Ok(id) = std::str::from_utf8(&sd[at + 1..id_end]) else {
            return;
        };
        at = id_end;
        out.push_prefix("structured_data.");
        if sd[at] == b']' {
            out.field(id, FieldValue::borrowed(b"", Hint::Text));
        } else {
            out.push_prefix(id);
            out.push_prefix(".");
            while sd[at] == b' ' {
                let eq = at + 1 + memchr::memchr(b'=', &sd[at + 1..]).unwrap();
                let name = std::str::from_utf8(&sd[at + 1..eq]).unwrap();
                let mut end = eq + 2;
                while let Some(next) = memchr::memchr2(b'"', b'\\', &sd[end..]) {
                    end += next;
                    if sd[end] == b'"' {
                        break;
                    }
                    end += 2;
                }
                let value = FieldValue {
                    bytes: sd_unescape(&sd[eq + 2..end]),
                    hint: Hint::Text,
                };
                out.field(name, value);
                at = end + 1;
            }
            out.pop_prefix();
            out.pop_prefix();
        }
        out.pop_prefix();
        at += 1;
    }
}

/// The query strings `instr_logfmt` reads: the WPT URL data's and the
/// corpus's access logs'.
fn queries() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let wpt = corpus::file_bytes("wpt-url", "url/resources/urltestdata.json");
    let cases: serde_json::Value = serde_json::from_slice(&wpt).unwrap();
    for case in cases.as_array().unwrap() {
        if let Some(query) = case
            .get("search")
            .and_then(|s| s.as_str())
            .and_then(|s| s.strip_prefix('?'))
            && query.contains('=')
        {
            all.push(query.as_bytes().to_vec());
        }
    }
    corpus::for_each_record("access", |r| {
        let Some(at) = r.bytes.iter().position(|&b| b == b'?') else {
            return;
        };
        let rest = &r.bytes[at + 1..];
        let end = rest.iter().position(|&b| b == b' ' || b == b'"');
        let query = &rest[..end.unwrap_or(rest.len())];
        if query.contains(&b'=') {
            all.push(query.to_vec());
        }
    });
    all
}

/// Each pair of `query` by `form_urlencoded`, an empty name skipped.
fn query_form<'a>(query: &'a [u8], out: &mut dyn FieldSink<'a>) {
    for (name, value) in form_urlencoded::parse(query) {
        if !name.is_empty() {
            out.field(&name, FieldValue::text(value));
        }
    }
}

const fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `part` with `+` as a space and `%XX` undone, read as UTF-8 lossily,
/// borrowed when it holds neither.
fn form_decode(part: &[u8]) -> Cow<'_, str> {
    if !part.iter().any(|&b| b == b'%' || b == b'+')
        && let Ok(text) = std::str::from_utf8(part)
    {
        return Cow::Borrowed(text);
    }
    let mut bytes = Vec::with_capacity(part.len());
    let mut i = 0;
    while i < part.len() {
        let escaped = part
            .get(i + 1)
            .copied()
            .and_then(hex)
            .zip(part.get(i + 2).copied().and_then(hex));
        match (part[i], escaped) {
            (b'+', _) => bytes.push(b' '),
            (b'%', Some((high, low))) => {
                bytes.push(high << 4 | low);
                i += 2;
            }
            (b, _) => bytes.push(b),
        }
        i += 1;
    }
    match String::from_utf8(bytes) {
        Ok(text) => Cow::Owned(text),
        Err(bad) => Cow::Owned(String::from_utf8_lossy(bad.as_bytes()).into_owned()),
    }
}

/// `query` split on `&` and its first `=` by memchr, each part decoded.
fn query_split<'a>(query: &'a [u8], out: &mut dyn FieldSink<'a>) {
    for pair in query.split(|&b| b == b'&') {
        let eq = memchr::memchr(b'=', pair).unwrap_or(pair.len());
        let name = form_decode(&pair[..eq]);
        if !name.is_empty() {
            let value = form_decode(pair.get(eq + 1..).unwrap_or_default());
            out.field(&name, FieldValue::text(value));
        }
    }
}

/// What `parser` writes from a line, counted.
fn counted(parser: impl Parser + 'static) -> Box<dyn Fn(&[u8]) -> u64> {
    Box::new(move |line| {
        let mut out = Count::default();
        let _ = parser.parse(line, &mut out);
        out.0
    })
}

/// `instr_logfmt`'s `key=value` pattern.
const PAIR: &str = r#"([^\s=]+)=(?:"((?:[^"\\]|\\.)*)"|(\S*))"#;

/// The value bytes of each pair `re` finds on `line`.
fn by_regex(re: &Regex, line: &[u8]) -> u64 {
    re.captures_iter(line)
        .map(|c| c.get(2).or_else(|| c.get(3)).map_or(0, |m| m.len() as u64))
        .sum()
}

/// What `read` writes from a line, counted.
fn written(read: fn(&[u8], &mut Count)) -> Box<dyn Fn(&[u8]) -> u64> {
    Box::new(move |line| {
        let mut out = Count::default();
        read(line, &mut out);
        out.0
    })
}

/// An arm reading the lines `lines` gives, one an iteration.
fn arm(
    name: &'static str,
    lines: fn() -> Vec<Vec<u8>>,
    read: impl Fn() -> Box<dyn Fn(&[u8]) -> u64> + 'static,
) -> Arm {
    Arm::new(name, move || {
        let (lines, read) = (lines(), read());
        let total: u64 = lines.iter().map(|line| read(line)).sum();
        eprintln!("{name} reads {} lines, {total} value bytes", lines.len());
        let iteration: Iteration = Box::new(move |i| read(&lines[i % lines.len()]));
        iteration
    })
}

fn named(c: Collect) -> Vec<(String, Vec<u8>)> {
    c.0.into_iter()
        .map(|(name, value, _)| (name, value))
        .collect()
}

/// Holds `sd-split` to `sd`'s structured data fields, and the two query
/// alternatives to `query`'s fields, on every line. `Query` writes each name
/// as a path part, so theirs are held to it through `key_part` here, outside
/// the counted arm.
fn same_fields() {
    let syslog = Syslog::new();
    for line in sd_lines().into_iter().chain(sd_long_lines()) {
        let mut ours = Collect::default();
        syslog.parse(&line, &mut ours).unwrap();
        let mut ours = named(ours);
        ours.retain(|(name, _)| name.starts_with("structured_data."));
        let mut theirs = Collect::default();
        sd_split(&line, sd_span(&line).unwrap(), &mut theirs);
        assert_eq!(ours, named(theirs), "{}", String::from_utf8_lossy(&line));
    }
    let query = Query::new();
    for line in queries() {
        let mut ours = Collect::default();
        query.parse(&line, &mut ours).unwrap();
        let ours = named(ours);
        for split in [query_form, query_split] {
            let mut theirs = Collect::default();
            split(&line, &mut theirs);
            let theirs: Vec<_> = named(theirs)
                .into_iter()
                .map(|(name, value)| (key_part(Cow::Owned(name)).into_owned(), value))
                .collect();
            assert_eq!(ours, theirs, "{}", String::from_utf8_lossy(&line));
        }
    }
}

fn main() -> ExitCode {
    same_fields();
    let arms = vec![
        arm("sd", sd_lines, || counted(Syslog::new())),
        arm("sd-none", sd_none_lines, || counted(Syslog::new())),
        arm(
            "sd-split",
            || sd_alone(sd_lines()),
            || written(sd_split_all),
        ),
        arm("sd-long", sd_long_lines, || counted(Syslog::new())),
        arm(
            "sd-long-split",
            || sd_alone(sd_long_lines()),
            || written(sd_split_all),
        ),
        arm("query", queries, || counted(Query::new())),
        arm("query-form", queries, || {
            written(|line, out| query_form(line, out))
        }),
        arm("query-split", queries, || {
            written(|line, out| query_split(line, out))
        }),
        arm("forti-grok", forti_lines, || {
            counted(Grok::builder("kv").pattern(KV_RULE).build().unwrap())
        }),
        arm("forti-pairs", forti_lines, || counted(Kv::default())),
        arm("forti-logfmt", forti_lines, || counted(Kv::logfmt())),
        arm("forti-body-pairs", forti_body_lines, || {
            counted(Kv::default())
        }),
        arm("forti-body-logfmt", forti_body_lines, || {
            counted(Kv::logfmt())
        }),
        arm("forti-regex", forti_lines, || {
            let re = Regex::new(PAIR).unwrap();
            Box::new(move |line| by_regex(&re, line))
        }),
    ];
    instr::run("instr_pairs", &arms)
}
