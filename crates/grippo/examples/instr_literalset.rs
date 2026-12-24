// Project:   grippo
// File:      crates/grippo/examples/instr_literalset.rs
// Purpose:   LiteralSet against the aho-corasick loop it replaced, on log lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each workload runs as `old/NAME` (aho-corasick driven directly, as the
//! Python binding did) and `new/NAME` (`grippo::LiteralSet`). Both sum what
//! they find, so the two sums agree.
//!
//! Run `scripts/bench_optimised.py --instructions instr_literalset`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::cmp::Reverse;
use std::hint::black_box;
use std::process::ExitCode;

use aho_corasick::{AhoCorasick, MatchKind};
use grippo::LiteralSet;
use instr::{Arm, Iteration};

const LINES: [&str; 6] = [
    "2026-12-06T10:00:00Z web-1 sshd[411]: Failed password for invalid user admin from 10.1.2.3 port 52144 ssh2",
    "2026-12-06T10:00:01Z web-1 sshd[411]: Accepted publickey for deploy from 10.1.2.9 port 40022 ssh2: RSA SHA256:abc",
    "[Mon Oct 26 11:47:20.442915 2026] [auth_basic:error] [pid 1104:tid 140244888684096] [client 192.0.2.44:58001] AH01617: user editor: authentication failure for \"/admin/\": Password Mismatch",
    "192.0.2.7 - - [26/Oct/2026:06:25:01 +0000] \"GET /index.html HTTP/1.1\" 200 5120 \"-\" \"curl/8.5.0\"",
    "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8 mac 00:1b:63:84:45:e6 never",
    "CEF:0|Security|threatmanager|1.0|100|worm successfully stopped|10|src=10.0.0.1 dst=2.1.2.2 spt=1232",
];

fn words(n: usize) -> Vec<String> {
    let mut all: Vec<String> = LINES
        .iter()
        .flat_map(|l| l.split(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c)))
        .filter(|w| w.len() >= 3)
        .map(str::to_owned)
        .collect();
    all.sort();
    all.dedup();
    all.truncate(n);
    all
}

fn set(name: &str) -> Option<(Vec<String>, bool, bool)> {
    let few = || {
        ["sshd", "mac", "never", "error"]
            .map(str::to_owned)
            .to_vec()
    };
    Some(match name {
        "few" => (few(), false, false),
        "few_boundary" => (few(), true, false),
        "few_fold" => (few(), false, true),
        "w64" => (words(64), false, false),
        "w64_boundary" => (words(64), true, false),
        "w64_fold" => (words(64), false, true),
        _ => return None,
    })
}

/// What the Python binding ran on aho-corasick before `LiteralSet`.
fn old(literals: &[String], boundary: bool, fold: bool) -> Box<dyn Fn(&[u8]) -> u64> {
    let kind = if boundary {
        MatchKind::Standard
    } else {
        MatchKind::LeftmostLongest
    };
    let search = AhoCorasick::builder()
        .match_kind(kind)
        .ascii_case_insensitive(fold)
        .build(literals)
        .unwrap();
    Box::new(move |hay| {
        if !boundary {
            return search
                .find_iter(hay)
                .map(|m| (m.start() + m.end() + m.pattern().as_usize()) as u64)
                .sum();
        }
        let alnum = |i: usize| hay.get(i).is_some_and(u8::is_ascii_alphanumeric);
        let mut hits: Vec<(usize, usize, usize)> = search
            .find_overlapping_iter(hay)
            .filter(|m| !(m.start().checked_sub(1).is_some_and(alnum) || alnum(m.end())))
            .map(|m| (m.start(), m.end(), m.pattern().as_usize()))
            .collect();
        hits.sort_unstable_by_key(|&(s, e, i)| (s, Reverse(e), i));
        let mut from = 0;
        let mut sum = 0;
        for (s, e, i) in hits {
            if s >= from {
                sum += (s + e + i) as u64;
                from = e;
            }
        }
        sum
    })
}

/// Each literal tried at each position: leftmost, then longest, then first listed.
fn naive(
    literals: &[String],
    boundary: bool,
    fold: bool,
    hay: &[u8],
) -> Vec<(usize, usize, usize)> {
    let alnum = |i: usize| hay.get(i).is_some_and(u8::is_ascii_alphanumeric);
    let (mut out, mut at) = (Vec::new(), 0);
    while at < hay.len() {
        let best = literals.iter().enumerate().filter_map(|(i, literal)| {
            let end = at + literal.len();
            let text = hay.get(at..end)?;
            let equal =
                text == literal.as_bytes() || fold && text.eq_ignore_ascii_case(literal.as_bytes());
            let inside = boundary && (at.checked_sub(1).is_some_and(alnum) || alnum(end));
            (equal && !inside).then_some((end, Reverse(i)))
        });
        match best.max() {
            Some((end, Reverse(i))) => {
                out.push((at, end, i));
                at = end;
            }
            None => at += 1,
        }
    }
    out
}

fn main() -> ExitCode {
    let names = [
        "few",
        "few_boundary",
        "few_fold",
        "w64",
        "w64_boundary",
        "w64_fold",
    ];
    let mut arms = Vec::new();
    for name in names {
        arms.push(Arm::new(format!("old/{name}"), move || -> Iteration {
            let (literals, boundary, fold) = set(name).expect("a listed workload");
            let find = old(&literals, boundary, fold);
            for line in LINES {
                let found = naive(&literals, boundary, fold, line.as_bytes());
                let want: u64 = found.iter().map(|&(s, e, i)| (s + e + i) as u64).sum();
                assert_eq!(find(line.as_bytes()), want, "old/{name} on {line:?}");
            }
            Box::new(move |i| find(black_box(LINES[i % LINES.len()].as_bytes())))
        }));
        arms.push(Arm::new(format!("new/{name}"), move || -> Iteration {
            let (literals, boundary, fold) = set(name).expect("a listed workload");
            let found = LiteralSet::builder()
                .boundary(boundary)
                .ascii_case_insensitive(fold)
                .build(&literals)
                .unwrap();
            let want: Vec<u64> = LINES
                .iter()
                .map(|line| naive(&literals, boundary, fold, line.as_bytes()))
                .map(|found| found.iter().map(|&(s, e, i)| (s + e + i) as u64).sum())
                .collect();
            let mut iteration: Iteration = Box::new(move |i| {
                found
                    .find_iter(black_box(LINES[i % LINES.len()].as_bytes()))
                    .map(|m| (m.start + m.end + m.index) as u64)
                    .sum()
            });
            // Asked of the counted closure, as a second find_iter call changes its inlining.
            for (i, want) in want.into_iter().enumerate() {
                assert_eq!(iteration(i), want, "new/{name} on {:?}", LINES[i]);
            }
            iteration
        }));
    }
    instr::run("instr_literalset", &arms)
}
