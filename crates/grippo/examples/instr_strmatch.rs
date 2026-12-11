// Project:   grippo
// File:      crates/grippo/examples/instr_strmatch.rs
// Purpose:   strmatch searches, captures and replace_all in instructions or time a call, beside the regex crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One arm a call, each beside the regex crate's on the same pattern and line:
//!
//! - `split`, `find-iter`: the `[ =]` byte set on a 94 B log line, counted.
//! - `split-long`, `find-iter-long`: the same on the longest line of a real
//!   key=value firewall log.
//! - `is-match`: a Regex-tier pattern on a hit.
//! - `find-ci-secret`, `find-ci-password`: `(?i)` keywords on a real sshd
//!   line, a miss and a hit. Their `s` folds to U+017F, so both run on the
//!   Regex tier.
//! - `find-ascii-ci-secret`, `find-ascii-ci-password`: the same keywords
//!   built with ASCII case folding, beside the regex crate's with Unicode off.
//! - `find-iter-literal-dense`: a two-byte literal on every quoted value of
//!   the firewall line.
//! - `next-past-end`: a literal matched once at the start of a real 21 KB
//!   sshd log, then `next` called on past its last match.
//! - `is-match-short`: the `is-match` pattern on a field of the line shorter
//!   than any match.
//! - `captures-regex-tier`: the `is-match` pattern's group 1, into a kept
//!   buffer.
//! - `find-regex-tier`, `find-iter-regex-tier`, `captures-iter-regex-tier`,
//!   `replace-all-regex-tier`: a Regex-tier key=value pattern on the firewall
//!   line.
//! - `x-find-for`, `x-captures-fold`, `x-split-count-regex-tier`,
//!   `x-split-for-regex-tier`: the key=value pattern's matches read in a
//!   `for` loop or a fold, and its split counted and looped.
//! - `x-empty-*`: a Regex-tier pattern with an empty match on the short line.
//! - `x-byte-*`: one byte or the `[ =]` byte set counted and looped.
//! - `x-java-empty-for`, `x-line-end-for`: Java's rules for empty matches and
//!   `$`, against the regex crate stepping past an empty match by hand.
//! - `x-line-end-find`, `x-line-end-crlf-for`: Java's `$` in one `find`, and
//!   before a final `\r\n`, against the regex crate on the line stripped by
//!   hand.
//! - `x-line-end-class-for`: Java's `$` after a class that takes the
//!   terminator, against the regex crate's `captures_iter` on the pattern
//!   rewritten to mark the terminator in group 1, and `-strip` against the
//!   regex crate on the line stripped by hand.
//! - `x-pcre-line-end-for`, `x-pcre-line-end-3-for`: PCRE2's `$` after a
//!   class that takes the terminator, on the firewall line and on three of
//!   it, each ending in `\n`, against the regex crate on the haystack
//!   stripped by hand, which ends its match before the `\n` PCRE2's takes.
//! - `x-pcre-line-end-lazy-for`: the same with a lazy repeat, `[^ ]+?$`.
//! - `x-once-end-for`, `x-once-start-for`: an end- and a start-anchored
//!   pattern, which match once at most, in a `for` loop.
//! - `x-start-digit-find`, `x-start-class-find`: `^\d` and `^[0-7]` on the
//!   short line, one byte compared.
//! - `x-floor`: an iteration that runs no search, the harness's cost a call.
//!   Read every arm net of it.
//!
//! An arm ending `-regex` is the regex crate's. It builds against any tree with
//! `StrMatcher`, so one file measures a branch against its base. Run
//! `scripts/bench_optimised.py instr_strmatch --instructions`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::strmatch::{Dialect, ReplaceSyntax, StrMatcher, Tier};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

const SHORT: &[u8] =
    b"2026-05-13T11:00:00.123+11:00 INFO request_id=req_abc123 user=alice action=login src=10.0.0.1";

const SPLIT: &str = "[ =]";

const REGEX: &str = r"user=\w+ action=(login|logout)";

/// The longest line of a real key=value firewall log.
fn long_line() -> &'static [u8] {
    let log = corpus::file_bytes("logtriage", "samples/fortigate/benign/fortigate_normal.log");
    let line = corpus::lines(&log)
        .map(|(_, l)| l)
        .max_by_key(|l| l.len())
        .unwrap()
        .to_vec();
    Vec::leak(line)
}

/// An arm's iteration. Each op is a closure of its own, so one op's stack
/// frame doesn't size every other's.
fn ours(name: &str, pattern: &'static str, line: fn() -> &'static [u8], op: Op) -> Arm {
    Arm::new(name, move || -> Iteration {
        let m = StrMatcher::new(pattern).unwrap();
        let hay = line();
        match op {
            Op::Split => Box::new(move |_| m.split(hay).count() as u64),
            Op::FindIter => Box::new(move |_| m.find_iter(hay).count() as u64),
            Op::IsMatch => Box::new(move |_| u64::from(m.is_match(hay))),
            Op::Find => Box::new(move |_| m.find(hay).map_or(0, |f| f.end as u64)),
            Op::NextPastEnd => Box::new(move |_| {
                let mut it = m.find_iter(hay);
                (0..NEXT_CALLS).filter(|_| it.next().is_some()).count() as u64
            }),
            Op::Captures => {
                let mut caps = m.create_captures();
                Box::new(move |_| {
                    m.captures_into(hay, &mut caps);
                    caps.get(1).map_or(0, |g| g.end as u64)
                })
            }
            Op::CapturesIter => Box::new(move |_| m.captures_iter(hay).count() as u64),
            Op::ReplaceAll => {
                let rep = m.replacement("$1", ReplaceSyntax::Rust);
                Box::new(move |_| m.replace_all(hay, &rep).len() as u64)
            }
            Op::FindFor => Box::new(move |_| {
                let mut sum = 0;
                for f in m.find_iter(hay) {
                    sum += f.end as u64;
                }
                sum
            }),
            Op::CapturesFold => Box::new(move |_| {
                m.captures_iter(hay)
                    .fold(0, |a, c| a + c.get(1).map_or(0, |g| g.end as u64))
            }),
            Op::SplitFor => Box::new(move |_| {
                let mut sum = 0;
                for piece in m.split(hay) {
                    sum += piece.len() as u64 + 1;
                }
                sum
            }),
        }
    })
}

/// [`ours`] built with Java's rules for `$` and empty matches.
fn ours_java(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let m = StrMatcher::builder()
            .java_line_end(true)
            .java_empty_matches(true)
            .build(pattern)
            .unwrap();
        let hay = line();
        Box::new(move |_| {
            let mut sum = 0;
            for f in m.find_iter(hay) {
                sum += f.end as u64;
            }
            sum
        })
    })
}

/// The regex crate searched with Java's rules by hand: `$` before a final
/// `\n` read as the end, and the search after an empty match a byte on.
fn theirs_java(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = regex::bytes::Regex::new(pattern).unwrap();
        let hay = strip_terminator(line());
        Box::new(move |_| {
            let (mut sum, mut at) = (0, 0);
            while at <= hay.len() {
                let Some(f) = re.find_at(hay, at) else { break };
                sum += f.end() as u64;
                at = if f.is_empty() { f.end() + 1 } else { f.end() };
            }
            sum
        })
    })
}

/// `line` without the `\r\n` or `\n` that ends it.
fn strip_terminator(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line)
}

/// [`ours`] built in the PCRE dialect, whose `$` also holds before a final
/// `\n`.
fn ours_pcre(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let m = StrMatcher::builder()
            .dialect(Dialect::Pcre)
            .build(pattern)
            .unwrap();
        let hay = line();
        Box::new(move |_| {
            let mut sum = 0;
            for f in m.find_iter(hay) {
                sum += f.end as u64;
            }
            sum
        })
    })
}

/// One `find` under Java's `$` on the line with its `\n`.
fn ours_java_find(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let m = StrMatcher::builder()
            .java_line_end(true)
            .java_empty_matches(true)
            .build(pattern)
            .unwrap();
        let hay = line();
        Box::new(move |_| m.find(hay).map_or(0, |f| f.end as u64))
    })
}

/// One `find` built with ASCII case folding.
fn ours_ascii_ci(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let m = StrMatcher::builder()
            .ascii_case_insensitive(true)
            .build(pattern)
            .unwrap();
        let hay = line();
        Box::new(move |_| m.find(hay).map_or(0, |f| f.end as u64))
    })
}

/// The regex crate's `find` folding ASCII case only.
fn theirs_ascii_ci(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = regex::bytes::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .unicode(false)
            .build()
            .unwrap();
        let hay = line();
        Box::new(move |_| re.find(hay).map_or(0, |f| f.end() as u64))
    })
}

/// The regex crate's `find` on the line stripped of its terminator by hand.
fn theirs_java_find(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = regex::bytes::Regex::new(pattern).unwrap();
        let hay = strip_terminator(line());
        Box::new(move |_| re.find(hay).map_or(0, |f| f.end() as u64))
    })
}

/// The regex crate's `captures_iter` in a `for` loop on `rewritten`, a `$`
/// pattern rewritten to mark in group 1 a terminator the `$` stepped over:
/// each match ends where that group starts.
fn theirs_rewritten(name: &str, rewritten: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = regex::bytes::Regex::new(rewritten).unwrap();
        let hay = line();
        Box::new(move |_| {
            let mut sum = 0;
            for caps in re.captures_iter(hay) {
                let end = caps
                    .get(1)
                    .map_or_else(|| caps.get(0).unwrap().end(), |t| t.start());
                sum += end as u64;
            }
            sum
        })
    })
}

fn theirs(name: &str, pattern: &'static str, line: fn() -> &'static [u8], op: Op) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = regex::bytes::Regex::new(pattern).unwrap();
        let hay = line();
        match op {
            Op::Split => Box::new(move |_| re.split(hay).count() as u64),
            Op::FindIter => Box::new(move |_| re.find_iter(hay).count() as u64),
            Op::IsMatch => Box::new(move |_| u64::from(re.is_match(hay))),
            Op::Find => Box::new(move |_| re.find(hay).map_or(0, |f| f.end() as u64)),
            Op::NextPastEnd => Box::new(move |_| {
                let mut it = re.find_iter(hay);
                (0..NEXT_CALLS).filter(|_| it.next().is_some()).count() as u64
            }),
            Op::Captures => {
                let mut locs = re.capture_locations();
                Box::new(move |_| {
                    re.captures_read(&mut locs, hay);
                    locs.get(1).map_or(0, |(_, end)| end as u64)
                })
            }
            Op::CapturesIter => Box::new(move |_| re.captures_iter(hay).count() as u64),
            Op::ReplaceAll => Box::new(move |_| re.replace_all(hay, b"$1".as_slice()).len() as u64),
            Op::FindFor => Box::new(move |_| {
                let mut sum = 0;
                for f in re.find_iter(hay) {
                    sum += f.end() as u64;
                }
                sum
            }),
            Op::CapturesFold => Box::new(move |_| {
                re.captures_iter(hay)
                    .fold(0, |a, c| a + c.get(1).map_or(0, |g| g.end() as u64))
            }),
            Op::SplitFor => Box::new(move |_| {
                let mut sum = 0;
                for piece in re.split(hay) {
                    sum += piece.len() as u64 + 1;
                }
                sum
            }),
        }
    })
}

#[derive(Clone, Copy)]
enum Op {
    Split,
    FindIter,
    IsMatch,
    Find,
    /// `next` called `NEXT_CALLS` times on one `find_iter`, most of them
    /// after the last match.
    NextPastEnd,
    /// Group 1 of the first match, into a buffer kept between calls.
    Captures,
    CapturesIter,
    /// Each match replaced with its group 1.
    ReplaceAll,
    /// `find_iter` read in a `for` loop.
    FindFor,
    /// `captures_iter` folded, reading group 1 of each match.
    CapturesFold,
    /// `split` read in a `for` loop.
    SplitFor,
}

/// A pattern with an empty match, so its iterators keep the regex crate's
/// rule for empty matches.
const EMPTY: &str = r"[a-z]*\d*";

/// [`EMPTY`] with its two parts as groups.
const EMPTY_GROUP: &str = r"([a-z]*)(\d*)";

/// The last key=value pair of a line, with a Java `$`.
const LAST_PAIR: &str = r"\w+=\S+$";

/// A `$` pattern whose class can take the terminator.
const LAST_FIELD: &str = r"[^ ]+$";

/// [`LAST_FIELD`] as strmatch rewrites it to read `$` as Java's: the
/// terminator in group 1, then the end.
const LAST_FIELD_REWRITTEN: &str = r"[^ ]+(\r\n|\r|(?mR:$)\n|\x{85}|\x{2028}|\x{2029})?\z";

/// A start-anchored pattern, which matches once at most.
const FIRST_FIELD: &str = r"^\S+";

/// The firewall line with its `\n`.
fn long_line_nl() -> &'static [u8] {
    let mut line = long_line().to_vec();
    line.push(b'\n');
    Vec::leak(line)
}

/// Three firewall lines, each ending in `\n`.
fn three_lines_nl() -> &'static [u8] {
    Vec::leak(long_line_nl().repeat(3))
}

/// The firewall line with a `\r\n`.
fn long_line_crlf() -> &'static [u8] {
    let mut line = long_line().to_vec();
    line.extend_from_slice(b"\r\n");
    Vec::leak(line)
}

/// A key, `=` and a value up to the next space: a Regex-tier pattern that
/// matches many times on a key=value line.
const KEY_VALUE: &str = r"(\w+)=(\S+)";

/// The `user=` field of the short line, shorter than `REGEX` can match.
fn too_short() -> &'static [u8] {
    SHORT
        .split(|&b| b == b' ')
        .find(|field| field.starts_with(b"user="))
        .unwrap()
}

const NEXT_CALLS: usize = 16;

/// A real sshd log, whose first line alone says it is listening on `::`.
fn sshd_file() -> &'static [u8] {
    Vec::leak(corpus::file_bytes("own-syslog", "3164/sshd.log"))
}

/// The first line of a real sshd log that holds `password`.
fn sshd_line() -> &'static [u8] {
    let log = corpus::file_bytes("own-syslog", "3164/sshd.log");
    let line = corpus::lines(&log)
        .map(|(_, l)| l)
        .find(|l| l.windows(8).any(|w| w.eq_ignore_ascii_case(b"password")))
        .unwrap()
        .to_vec();
    Vec::leak(line)
}

const fn short() -> &'static [u8] {
    SHORT
}

fn main() -> ExitCode {
    for pattern in [REGEX, KEY_VALUE] {
        let tier = StrMatcher::new(pattern).unwrap().tier();
        assert_eq!(tier, Tier::Regex, "{pattern}");
    }
    let mut arms = Vec::new();
    for (name, pattern, line, op) in [
        ("split", SPLIT, short as fn() -> &'static [u8], Op::Split),
        ("find-iter", SPLIT, short, Op::FindIter),
        ("split-long", SPLIT, long_line, Op::Split),
        ("find-iter-long", SPLIT, long_line, Op::FindIter),
        ("is-match", REGEX, short, Op::IsMatch),
        ("find-ci-secret", "(?i)secret", sshd_line, Op::Find),
        ("find-ci-password", "(?i)password", sshd_line, Op::Find),
        ("find-iter-literal-dense", "=\"", long_line, Op::FindIter),
        (
            "next-past-end",
            "listening on ::",
            sshd_file,
            Op::NextPastEnd,
        ),
        ("is-match-short", REGEX, too_short, Op::IsMatch),
        ("find-regex-tier", KEY_VALUE, long_line, Op::Find),
        ("find-iter-regex-tier", KEY_VALUE, long_line, Op::FindIter),
        ("captures-regex-tier", REGEX, short, Op::Captures),
        (
            "captures-iter-regex-tier",
            KEY_VALUE,
            long_line,
            Op::CapturesIter,
        ),
        (
            "replace-all-regex-tier",
            KEY_VALUE,
            long_line,
            Op::ReplaceAll,
        ),
        ("x-find-for", KEY_VALUE, long_line, Op::FindFor),
        ("x-captures-fold", KEY_VALUE, long_line, Op::CapturesFold),
        ("x-split-count-regex-tier", KEY_VALUE, long_line, Op::Split),
        ("x-split-for-regex-tier", KEY_VALUE, long_line, Op::SplitFor),
        ("x-empty-count", EMPTY, short, Op::FindIter),
        ("x-empty-for", EMPTY, short, Op::FindFor),
        (
            "x-empty-captures-count",
            EMPTY_GROUP,
            short,
            Op::CapturesIter,
        ),
        (
            "x-empty-captures-fold",
            EMPTY_GROUP,
            short,
            Op::CapturesFold,
        ),
        ("x-byte-count", "=", long_line, Op::FindIter),
        ("x-byte-for", SPLIT, short, Op::FindFor),
        ("x-byte-for-long", SPLIT, long_line, Op::FindFor),
        ("x-byte-split-for", SPLIT, short, Op::SplitFor),
        ("x-once-end-for", LAST_PAIR, long_line, Op::FindFor),
        ("x-once-start-for", FIRST_FIELD, long_line, Op::FindFor),
        ("x-start-digit-find", r"^\d", short, Op::Find),
        ("x-start-class-find", "^[0-7]", short, Op::Find),
    ] {
        arms.push(ours(name, pattern, line, op));
        arms.push(theirs(&format!("{name}-regex"), pattern, line, op));
    }
    for (name, pattern) in [
        ("find-ascii-ci-secret", "secret"),
        ("find-ascii-ci-password", "password"),
    ] {
        arms.push(ours_ascii_ci(name, pattern, sshd_line));
        arms.push(theirs_ascii_ci(
            &format!("{name}-regex"),
            pattern,
            sshd_line,
        ));
    }
    for (name, pattern, line) in [
        ("x-java-empty-for", EMPTY, short as fn() -> &'static [u8]),
        ("x-line-end-for", LAST_PAIR, long_line_nl),
        ("x-line-end-crlf-for", LAST_PAIR, long_line_crlf),
    ] {
        arms.push(ours_java(name, pattern, line));
        arms.push(theirs_java(&format!("{name}-regex"), pattern, line));
    }
    arms.push(ours_java_find("x-line-end-find", LAST_PAIR, long_line_nl));
    arms.push(theirs_java_find(
        "x-line-end-find-regex",
        LAST_PAIR,
        long_line_nl,
    ));
    arms.push(ours_java("x-line-end-class-for", LAST_FIELD, long_line_nl));
    arms.push(theirs_rewritten(
        "x-line-end-class-for-regex",
        LAST_FIELD_REWRITTEN,
        long_line_nl,
    ));
    arms.push(theirs_java(
        "x-line-end-class-for-strip",
        LAST_FIELD,
        long_line_nl,
    ));
    for (name, line) in [
        ("x-pcre-line-end-for", long_line_nl as fn() -> &'static [u8]),
        ("x-pcre-line-end-3-for", three_lines_nl),
    ] {
        arms.push(ours_pcre(name, LAST_FIELD, line));
        arms.push(theirs_java(&format!("{name}-regex"), LAST_FIELD, line));
    }
    arms.push(ours_pcre(
        "x-pcre-line-end-lazy-for",
        r"[^ ]+?$",
        long_line_nl,
    ));
    arms.push(theirs_java(
        "x-pcre-line-end-lazy-for-regex",
        r"[^ ]+?$",
        long_line_nl,
    ));
    arms.push(Arm::new("x-floor", || -> Iteration {
        let hay = short();
        Box::new(move |_| hay.len() as u64)
    }));
    instr::run("instr_strmatch", &arms)
}
