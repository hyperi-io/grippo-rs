// Project:   grippo
// File:      crates/grippo/examples/instr_logfmt.rs
// Purpose:   The logfmt parser against a hand-written split and a regex, and the query and Prometheus parsers, a line a call
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads one corpus line tagged `logfmt` and sums the bytes of
//! its values:
//!
//! - `grippo`: `Kv::logfmt`, quotes undone.
//! - `pairs`: the default `Kv`, which reads each pair where it sits.
//! - `split`: the byte loop a developer writes: pairs on spaces, a key or
//!   value in `"` or `'` ending at the same quote no backslash escapes, quotes
//!   kept out, escapes left in.
//! - `split-sink`: the same split doing the parser's work, each field named
//!   and written to a sink, quoted escapes undone.
//! - `regex`: the regex crate's `captures_iter` over `key=value` pairs, bare
//!   keys skipped and escapes left in.
//!
//! Two more arms read other lines through their parser, one a call, and sum
//! the bytes of the values it writes:
//!
//! - `query`: `Query` on each query string in the WPT URL data and in the
//!   corpus's access logs.
//! - `prometheus`: `Prometheus` on each line of the corpus's Prometheus and
//!   `OpenMetrics` files.
//!
//! Before any arm runs, `split-sink` is held to grippo's names and values on
//! every line, and on five written for both quotes, quoted keys and tabs. The
//! `grippo`, `pairs`, `query` and `prometheus` arms are held to a frozen digest
//! of each line's result and every field written, in order. Setup prints the
//! value bytes each arm reads. Run `instr_logfmt grippo 200000`
//! under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_logfmt --features format-kv,format-query,format-prometheus`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/answers.rs"]
mod answers;
#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::borrow::Cow;
use std::process::ExitCode;

use answers::Answers;
use count::{Collect, Count};
use grippo::format::kv::Kv;
use grippo::format::prometheus::Prometheus;
use grippo::format::query::Query;
use grippo::parse::{FieldSink, FieldValue, Hint, Parsed, Parser};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use regex::bytes::Regex;

fn lines() -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    corpus::for_each_record("logfmt", |r| lines.push(r.bytes.to_vec()));
    lines
}

/// The query strings, `name=value` pairs after a `?`, of the WPT URL data and
/// of the corpus's access logs.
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

fn prometheus_lines() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    corpus::for_each_record("prometheus", |r| {
        all.extend(corpus::lines(r.bytes).map(|(_, line)| line.to_vec()));
    });
    all
}

/// A key or value as written, and whether it was quoted.
type Part<'a> = (&'a [u8], bool);

/// The part at `*i`, moving `*i` past it. It's quoted when `"` or `'` closes
/// at the same quote no backslash escapes, followed by `after`, a space or
/// blanks to the line's end. Otherwise it's plain to `after` or a space,
/// ASCII whitespace trimmed.
fn part<'a>(line: &'a [u8], i: &mut usize, after: u8) -> Part<'a> {
    if let Some(&q @ (b'"' | b'\'')) = line.get(*i) {
        let mut end = *i + 1;
        while end < line.len() && line[end] != q {
            end += if line[end] == b'\\' { 2 } else { 1 };
        }
        if end < line.len()
            && (matches!(line.get(end + 1), Some(&b) if b == after || b == b' ')
                || line[end + 1..].iter().all(|&b| is_blank(b)))
        {
            let inside = &line[*i + 1..end];
            *i = end + 1;
            return (inside, true);
        }
    }
    let start = *i;
    while *i < line.len() && line[*i] != after && line[*i] != b' ' {
        *i += 1;
    }
    (line[start..*i].trim_ascii(), false)
}

const fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// Each pair of `line` as a developer splits it: its key, and its value or
/// `None` for a bare key.
fn pairs<'a>(line: &'a [u8], mut pair: impl FnMut(Part<'a>, Option<Part<'a>>)) {
    let mut i = 0;
    while i < line.len() {
        if is_blank(line[i]) {
            i += 1;
            continue;
        }
        let key = part(line, &mut i, b'=');
        if line.get(i) != Some(&b'=') {
            pair(key, None);
            continue;
        }
        i += 1;
        pair(key, Some(part(line, &mut i, b' ')));
    }
}

/// The bytes of each value in `line`, escapes left in: a bare key counts as `true`.
fn split(line: &[u8]) -> u64 {
    let mut sum = 0;
    pairs(line, |_, value| {
        sum += value.map_or(4, |(bytes, _)| bytes.len()) as u64;
    });
    sum
}

/// A quoted part with `\n`, `\\` and `\"` undone, any other backslash kept.
fn undo(part: Part<'_>) -> Cow<'_, [u8]> {
    let (bytes, quoted) = part;
    if !quoted || !bytes.contains(&b'\\') {
        return Cow::Borrowed(bytes);
    }
    let mut owned = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let undone = match (bytes[i], bytes.get(i + 1)) {
            (b'\\', Some(b'n')) => Some(b'\n'),
            (b'\\', Some(&c @ (b'\\' | b'"'))) => Some(c),
            _ => None,
        };
        owned.push(undone.unwrap_or(bytes[i]));
        i += if undone.is_some() { 2 } else { 1 };
    }
    Cow::Owned(owned)
}

/// [`split`] doing the parser's work: each field named and sent to a sink,
/// quoted keys and values with their escapes undone.
fn split_into<'a>(line: &'a [u8], out: &mut dyn FieldSink<'a>) {
    pairs(line, |key, value| {
        let name = undo(key);
        let Ok(name) = std::str::from_utf8(&name) else {
            return;
        };
        let value = value.map_or_else(
            || FieldValue::borrowed(b"true", Hint::Bool),
            |v| FieldValue::new(undo(v), Hint::Text),
        );
        out.field(name, value);
    });
}

fn by_regex(re: &Regex, line: &[u8]) -> u64 {
    re.captures_iter(line)
        .map(|c| c.get(2).or_else(|| c.get(3)).map_or(0, |m| m.len() as u64))
        .sum()
}

/// What `parser` writes from a line, counted: a line it refuses counts what it wrote first.
fn counted(parser: impl Parser + 'static) -> Box<dyn Fn(&[u8]) -> u64> {
    Box::new(move |line| {
        let mut out = Count::default();
        let _ = parser.parse(line, &mut out);
        out.0
    })
}

fn arm(name: &'static str, read: impl Fn() -> Box<dyn Fn(&[u8]) -> u64> + 'static) -> Arm {
    arm_on(name, lines, read)
}

/// An arm reading the lines `lines` gives, one an iteration.
fn arm_on(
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

/// Holds `split-sink` to grippo's fields on every line, names and values,
/// before either arm is counted.
fn same_fields() {
    let kv = Kv::logfmt();
    let quoting = [
        &b"msg='hello world' n=1"[..],
        br#""a b"=c 'k'='v x' bare"#,
        br#"q="say \"hi\"" path="C:\\x" nl="a\nb" s='it\'s'"#,
        b"\tk=v a=b\t c=d e=\"f\"\t",
        br#""a b" c=1"#,
    ];
    for line in lines().iter().map(Vec::as_slice).chain(quoting) {
        let (mut ours, mut theirs) = (Collect::default(), Collect::default());
        kv.parse(line, &mut ours).unwrap();
        split_into(line, &mut theirs);
        // The parser writes bare keys after the values, so order is set aside.
        ours.0.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        theirs.0.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        assert_eq!(ours, theirs, "{}", String::from_utf8_lossy(line));
    }
}

/// Lines `parser` reads, lines that aren't its input, lines it refuses, and the
/// digest of each line's result and fields.
fn tally(parser: &impl Parser, lines: &[Vec<u8>]) -> [u64; 4] {
    let mut seen = [0; 3];
    let mut answers = Answers::default();
    for line in lines {
        let mut out = Collect::default();
        let result = parser.parse(line, &mut out);
        match result {
            Ok(Parsed::NoMatch) => seen[1] += 1,
            Ok(_) => seen[0] += 1,
            Err(_) => seen[2] += 1,
        }
        answers.add(format!("{result:?}").as_bytes());
        for (name, value, hint) in &out.0 {
            answers.add(name.as_bytes());
            answers.add(value);
            answers.add(format!("{hint:?}").as_bytes());
        }
    }
    [seen[0], seen[1], seen[2], answers.figure()]
}

/// [`tally`] of the `grippo`, `pairs`, `query` and `prometheus` arms.
const OUTCOMES: [[u64; 4]; 4] = [
    [25, 0, 0, 0x63fa_a4af_9b67_334a],
    [25, 0, 0, 0x63fa_a4af_9b67_334a],
    [3_922, 0, 0, 0xe5ce_f499_302b_73b2],
    [2_606, 218, 66, 0xadbd_1cf8_424a_117c],
];

/// Holds grippo's arms to [`OUTCOMES`], so a changed answer can't read as fewer
/// instructions.
fn same_outcomes() {
    let seen = [
        tally(&Kv::logfmt(), &lines()),
        tally(&Kv::default(), &lines()),
        tally(&Query::new(), &queries()),
        tally(&Prometheus::new(), &prometheus_lines()),
    ];
    assert_eq!(seen, OUTCOMES, "grippo, pairs, query and prometheus moved");
}

fn main() -> ExitCode {
    same_fields();
    same_outcomes();
    let arms = vec![
        arm("grippo", || {
            let kv = Kv::logfmt();
            Box::new(move |line| {
                let mut out = Count::default();
                kv.parse(line, &mut out).unwrap();
                out.0
            })
        }),
        arm("pairs", || counted(Kv::default())),
        arm("split", || Box::new(split)),
        arm("split-sink", || {
            Box::new(|line| {
                let mut out = Count::default();
                split_into(line, &mut out);
                out.0
            })
        }),
        arm("regex", || {
            let re = Regex::new(r#"([^\s=]+)=(?:"((?:[^"\\]|\\.)*)"|(\S*))"#).unwrap();
            Box::new(move |line| by_regex(&re, line))
        }),
        arm_on("query", queries, || counted(Query::new())),
        arm_on(
            "prometheus",
            prometheus_lines,
            || counted(Prometheus::new()),
        ),
    ];
    instr::run("instr_logfmt", &arms)
}
