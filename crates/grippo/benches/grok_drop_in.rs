// Project:   grippo
// File:      crates/grippo/benches/grok_drop_in.rs
// Purpose:   grippo::grok_crate against the grok crate on the same patterns and corpus lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Stock grok patterns over real logs on the `grok` crate, on `grippo::grok_crate`, which is the
//! same calls with the import changed, and on grippo's own grok. Each set of lines is run as it
//! is, and behind the text a collector or a stray quote puts in front of it.
//!
//! The arms run as those of `vs_crates` do, by `scripts/bench_vs_crates.py`. `check` compares
//! every name and value the grok crate and the stand-in give on every line.
//!
//! `cargo bench --bench grok_drop_in --features grok` runs `check`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a bench pattern that fails to build is a bench bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok pattern names its captures in braces"
)]

use std::hint::black_box;
use std::process::ExitCode;

use grippo::grok::Grok;
use grippo::grok_crate as stand_in;
use grippo::parse::{FieldSink, FieldValue, Parsed, Parser, SinkMark};
use grippo_testkit::corpus;

/// The most lines a file gives a set, taken evenly.
const FILE_CAP: usize = 4_000;

/// The corpus file `(source, path)` pairs a pattern reads.
type Files = &'static [(&'static str, &'static str)];

const SYSLOG: Files = &[
    ("sotm34", "messages"),
    ("sotm34", "secure"),
    ("zenodo-20001206-x", "auth.log"),
    ("zenodo-20001206-y", "syslog.3"),
    ("secrepo", "auth.log.gz"),
];

const ACCESS: Files = &[
    ("zenodo-20001206-x", "web-access.log"),
    ("zenodo-20001206-y", "sub8.access_log"),
    ("sotm34", "access_log"),
];

/// The common log format, which ends where the combined one goes on.
const COMMON: Files = &[("nasa-http", "NASA_access_log_Jul95.gz")];

const ASA: Files = &[("bots-v3", "cisco-asa-106023")];

/// Nothing, a stray quote, a syslog priority, a syslog header and a container runtime's stamp.
const PREFIXES: [&str; 5] = ["none", "quote", "priority", "header", "container"];

/// Each pattern's name, text, lines and what goes in front of them.
const RULES: &[(&str, &str, Files, &[&str])] = &[
    ("syslog", "%{SYSLOGLINE}", SYSLOG, &PREFIXES),
    ("access", "%{COMBINEDAPACHELOG}", ACCESS, &PREFIXES),
    ("access_miss", "%{COMBINEDAPACHELOG}", COMMON, &["none"]),
    ("firewall", "%{CISCOFW106023}", ASA, &PREFIXES),
    ("syslog_anchored", "^%{SYSLOGLINE}$", SYSLOG, &["none"]),
    (
        "access_anchored",
        "^%{COMBINEDAPACHELOG}$",
        ACCESS,
        &["none"],
    ),
    ("common", "%{COMMONAPACHELOG}", COMMON, &["none"]),
    ("word", "%{WORD:w}", COMMON, &["none"]),
    ("host", "%{IPORHOST:h}", COMMON, &["none"]),
    ("number", "%{NUMBER:n}", COMMON, &["none"]),
    ("date", "%{HTTPDATE:when}", COMMON, &["none"]),
    ("status", "\" %{INT:status} %{INT:bytes}", COMMON, &["none"]),
    ("quoted", "%{QS:q}", COMMON, &["none"]),
    ("month", "%{MONTH:m}", COMMON, &["none"]),
    ("iso_miss", "%{TIMESTAMP_ISO8601:t}", COMMON, &["none"]),
    ("uuid_miss", "%{UUID:u}", COMMON, &["none"]),
];

/// `line`, the `n`th of its file, behind `prefix`. The times and numbers move with `n`, so no two
/// lines open alike.
fn behind(prefix: &str, n: usize, line: &str) -> String {
    let (day, hour, minute, second) = (1 + n % 28, n % 24, n % 60, n * 7 % 60);
    match prefix {
        "none" => line.to_owned(),
        "quote" => format!("\"{line}"),
        "priority" => format!("<{}>{line}", n % 192),
        "header" => format!(
            "Mar {day:2} {hour:02}:{minute:02}:{second:02} web-{} httpd[{n}]: {line}",
            n % 9
        ),
        "container" => format!(
            "2024-03-{day:02}T{hour:02}:{minute:02}:{second:02}.{:09}Z stdout F {line}",
            n * 7_919 % 1_000_000_000
        ),
        _ => unreachable!("invariant: PREFIXES holds every prefix"),
    }
}

/// The lines of `files` behind `prefix`, mixed so a run of any length reads every file.
fn lines(files: Files, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (source, path) in files {
        let bytes = corpus::file_bytes(source, path);
        let held: Vec<&str> = corpus::lines(&bytes)
            .filter_map(|(_, line)| std::str::from_utf8(line).ok())
            .collect();
        let step = held.len().div_ceil(FILE_CAP).max(1);
        let picked = held.into_iter().step_by(step);
        out.extend(picked.enumerate().map(|(n, l)| behind(prefix, n, l)));
    }
    assert!(!out.is_empty(), "no lines: fetch the corpus first");
    let mut order: Vec<usize> = (0..out.len()).collect();
    corpus::mix(&mut order);
    order.iter().map(|&i| std::mem::take(&mut out[i])).collect()
}

/// Counts the bytes of every field.
#[derive(Default)]
struct Count(u64);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.0 += value.bytes.len() as u64 + 1;
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

/// Reads one line: the bytes of its fields, 0 for a miss.
type Run = Box<dyn FnMut(&str) -> u64>;

/// An engine's [`Run`] for a pattern.
type Build = fn(&str) -> Run;

const ENGINES: [(&str, Build); 3] = [
    ("grok_crate", |text| {
        let grok = grok_crate::Grok::default().compile(text, true).unwrap();
        Box::new(move |line| {
            let found = grok.match_against(line);
            found.map_or(0, |m| m.iter().map(|(_, v)| v.len() as u64 + 1).sum())
        })
    }),
    ("drop_in", |text| {
        let grok = stand_in::Grok::default().compile(text, true).unwrap();
        Box::new(move |line| {
            let found = grok.match_against(line);
            found.map_or(0, |m| m.iter().map(|(_, v)| v.len() as u64 + 1).sum())
        })
    }),
    ("grippo", |text| {
        let grok = Grok::builder("own").pattern(text).build().unwrap();
        Box::new(move |line| {
            let mut out = Count::default();
            let parsed = grok.parse(line.as_bytes(), &mut out).unwrap();
            u64::from(parsed == Parsed::Done) * out.0
        })
    }),
];

/// An arm's pattern, files, prefix and engine.
type Arm = (&'static str, Files, &'static str, Build);

/// Every arm by name, `PATTERN.ENGINE.PREFIX`.
fn arms() -> Vec<(String, Arm)> {
    let mut out = Vec::new();
    for (name, text, files, prefixes) in RULES {
        for (engine, build) in ENGINES {
            for prefix in *prefixes {
                let arm = (*text, *files, *prefix, build);
                out.push((format!("{name}.{engine}.{prefix}"), arm));
            }
        }
    }
    out
}

/// Run `n` records of the arm `name`, and print what they summed to.
fn run(name: &str, n: usize) -> ExitCode {
    let Some((_, (text, files, prefix, build))) = arms().into_iter().find(|(arm, _)| arm == name)
    else {
        eprintln!("grok_drop_in has no arm {name}, try `list`");
        return ExitCode::FAILURE;
    };
    let (lines, mut engine) = (lines(files, prefix), build(text));
    let mut sum = 0_u64;
    for i in 0..n {
        sum = sum.wrapping_add(engine(black_box(&lines[i % lines.len()])));
    }
    eprintln!("grok_drop_in {name} {n} {sum}");
    ExitCode::SUCCESS
}

/// The grok crate and the stand-in on every line, with a row a pattern and prefix.
fn check() -> ExitCode {
    println!("pattern\tprefix\tlines\ttook\tsame");
    let mut clean = true;
    for (name, text, files, prefixes) in RULES {
        let theirs = grok_crate::Grok::default().compile(text, true).unwrap();
        let ours = stand_in::Grok::default().compile(text, true).unwrap();
        for prefix in *prefixes {
            let lines = lines(files, prefix);
            let (mut took, mut same) = (0, 0);
            for line in &lines {
                let want = theirs.match_against(line);
                let got = ours.match_against(line);
                let want: Option<Vec<_>> = want.as_ref().map(|m| m.iter().collect());
                let got: Option<Vec<_>> = got.as_ref().map(|m| m.iter().collect());
                took += usize::from(want.is_some());
                same += usize::from(want == got);
            }
            println!("{name}\t{prefix}\t{}\t{took}\t{same}", lines.len());
            clean &= same == lines.len();
        }
    }
    if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["list"] => {
            for (name, _) in arms() {
                println!("{name}");
            }
            ExitCode::SUCCESS
        }
        // `cargo bench` passes `--bench`.
        ["check" | "--bench"] => check(),
        [arm, n] if let Ok(n) = n.parse() => run(arm, n),
        _ => {
            eprintln!("usage: grok_drop_in list | check | ARM N");
            ExitCode::FAILURE
        }
    }
}
