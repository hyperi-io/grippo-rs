// Project:   grippo
// File:      crates/grippo/examples/instr_grok_list.rs
// Purpose:   An unanchored grok list against the regex crate tried pattern by pattern, on sshd lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The three sshd patterns a fail2ban-style filter lists, none anchored, over
//! loghub's OpenSSH sample (a local corpus file, `scripts/corpus_fetch.py`):
//!
//! - `grippo`: one `Grok` holding the list, every line.
//! - `each`: one `Grok` a pattern, tried in list order, every line.
//! - `regex`: each pattern's regex in list order until one matches, every line.
//! - `grippo-miss`, `each-miss` and `regex-miss`: the same over the lines none
//!   matches.
//!
//! Run `instr_grok_list grippo 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_grok_list`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok pattern names its captures in braces"
)]

use grippo::field::Edge;
use grippo::grok::{Dialect, Grok, Library, expand};
use grippo::parse::{FieldSink, FieldValue, SinkMark};
use grippo_testkit::corpus;
use regex_automata::Input;
use regex_automata::meta::Regex;
use regex_automata::util::captures::Captures;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use instr::{Arm, Iteration};

const PATTERNS: [&str; 3] = [
    "Accepted %{WORD:method} for %{USER:user} from %{IP:src} port %{INT:port}",
    "Invalid user %{USER:user} from %{IP:src}",
    "Failed password for (?:invalid user )?%{USER:user} from %{IP:src} port %{INT:port}",
];

/// Sums the bytes of the fields, so neither side pays to store them.
#[derive(Default)]
struct Count(u64);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.0 += value.bytes.len() as u64;
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

fn grok() -> Grok {
    PATTERNS
        .iter()
        .fold(Grok::builder("sshd"), |b, p| b.pattern(*p))
        .build()
        .unwrap()
}

/// Each pattern as the regex crate runs it, with its captures.
fn regexes() -> Vec<(Regex, Captures)> {
    let library = Library::default();
    PATTERNS
        .iter()
        .map(|p| {
            let expanded = expand(p, &library, Dialect::Rust).unwrap();
            let regex = Regex::new(&Edge::relaxed(&expanded.regex)).unwrap();
            let caps = regex.create_captures();
            (regex, caps)
        })
        .collect()
}

/// The sample's lines, or those no pattern matches when `misses` is set.
fn lines(misses: bool) -> &'static [Vec<u8>] {
    let bytes = corpus::file_bytes("loghub-2k", "OpenSSH/OpenSSH_2k.log");
    let grok = grok();
    let out: Vec<Vec<u8>> = corpus::lines(&bytes)
        .map(|(_, l)| l)
        .filter(|l| {
            !misses
                || grok
                    .parse_indexed(l, &mut Count::default())
                    .unwrap()
                    .is_none()
        })
        .map(<[u8]>::to_vec)
        .collect();
    assert!(!out.is_empty(), "no sshd line to run");
    Vec::leak(out)
}

fn grippo(misses: bool) -> Iteration {
    let grok = grok();
    let lines = lines(misses);
    Box::new(move |i| {
        let mut out = Count::default();
        let won = grok
            .parse_indexed(&lines[i % lines.len()], &mut out)
            .unwrap();
        out.0 + won.map_or(0, |w| w as u64 + 1)
    })
}

fn each(misses: bool) -> Iteration {
    let groks: Vec<Grok> = PATTERNS
        .iter()
        .map(|p| Grok::builder("sshd").pattern(*p).build().unwrap())
        .collect();
    let lines = lines(misses);
    Box::new(move |i| {
        let line = &lines[i % lines.len()];
        for (n, grok) in groks.iter().enumerate() {
            let mut out = Count::default();
            if grok.parse_indexed(line, &mut out).unwrap().is_some() {
                return out.0 + n as u64 + 1;
            }
        }
        0
    })
}

fn regex(misses: bool) -> Iteration {
    let mut regexes = regexes();
    let lines = lines(misses);
    Box::new(move |i| {
        let line = &lines[i % lines.len()];
        for (n, (regex, caps)) in regexes.iter_mut().enumerate() {
            regex.search_captures(&Input::new(line), caps);
            if caps.is_match() {
                let bytes: usize = (1..caps.group_len())
                    .filter_map(|g| caps.get_group(g))
                    .map(|s| s.len())
                    .sum();
                return bytes as u64 + n as u64 + 1;
            }
        }
        0
    })
}

fn main() -> ExitCode {
    let arms = [
        Arm::new("grippo", || grippo(false)),
        Arm::new("each", || each(false)),
        Arm::new("regex", || regex(false)),
        Arm::new("grippo-miss", || grippo(true)),
        Arm::new("each-miss", || each(true)),
        Arm::new("regex-miss", || regex(true)),
    ];
    instr::run("instr_grok_list", &arms)
}
