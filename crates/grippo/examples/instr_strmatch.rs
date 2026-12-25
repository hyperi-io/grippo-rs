// Project:   grippo
// File:      crates/grippo/examples/instr_strmatch.rs
// Purpose:   strmatch searches, captures and replace_all in instructions or time a call, beside the regex crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One arm a call, each beside the regex crate's on the same pattern and line.
//! Setup holds a warm grippo arm's every span, piece or byte to the regex
//! crate's, under Java's `$` where the arm reads it that way.
//!
//! - `split`, `find-iter`: the `[ =]` byte set on a 94 B log line, counted.
//! - `split-long`, `find-iter-long`: the same on the longest line of a made-up
//!   key=value firewall log.
//! - `is-match`: a Regex-tier pattern on a hit.
//! - `find-ci-secret`, `find-ci-password`: `(?i)` keywords on a real sshd
//!   line, a miss and a hit. Their `s` folds to U+017F, so both run on the
//!   Regex tier.
//! - `find-ascii-ci-secret`, `find-ascii-ci-password`: the same keywords
//!   built with ASCII case folding, beside the regex crate's with Unicode off.
//! - `s0-<needle>-<line>-<scan>`: those two folded keywords on the sshd line,
//!   a long line and a short field, through grippo's current route, the regex
//!   crate, a scan for the rarest byte's two cases, and Teddy over the case
//!   variants of the first four bytes, each candidate then compared.
//! - `find-set-error`, `find-set-accepted`: case-sensitive literal sets on the
//!   sshd line, a miss with one common start byte and a hit with two.
//! - `find-set-lower`, `-3`, `-prefix`, `-prefix-rev`, `-2byte`, `-17`: more
//!   sets on the sshd line: lower case, three phrases, one literal starting
//!   the other in both orders, 2-byte literals, and 17 words.
//! - `find-iter-set-17-hit` to `-64-miss`: every match of 17, 32 or 64 words in
//!   the first 4 KiB of the sshd log, sshd words that hit on most lines or
//!   firewall-log words that never hit. Each also runs `-reversed`, `-sorted`
//!   and `-shuffle1` to `-shuffle3`: the same words in other orders, which
//!   move only which words share a Teddy bucket. The given order also runs
//!   aho-corasick at its defaults (`-ac`) and leftmost-first (`-ac-lf`), each
//!   checked in setup to find grippo's spans.
//! - `find-iter-set-17-hit-lines` to `-64-hit-lines`, `-32-miss-lines`: the
//!   same searched a line at a time.
//! - `find-iter-set-32-sparse`, `-clustered`, `-pairs`, and each `-lines`: 3
//!   sshd words that match about twice a line, 4 that match in a run of 4 a
//!   line, or 2 that match side by side, with firewall words to make 32.
//! - `find-iter-set-32-hit-for`, `-32-sparse-for`, `-17-miss-nginx-for`: the
//!   same rows read in a `for` loop, which takes each match from `next`.
//! - `find-iter-set-8-hit` and its `-proto-walk`: 8 sshd words, a set Teddy
//!   searches a bucket a pattern.
//! - `find-iter-set-12-hit` and `-12-hit-lines`: 12 sshd words, one of the
//!   sets of 9 to 16 that walk.
//! - `find-iter-set-32-hit-256k`: the 32 sshd words on 256 KiB whose matches
//!   all sit in its first 4 KiB.
//! - `find-iter-set-17-hit-proto-walk` to `-64-hit-lines-proto-walk`: the hit
//!   sets walked a byte at a time through aho-corasick's leftmost-first DFA
//!   with no prefilter, whole and a line at a time, each checked in setup to
//!   find grippo's spans.
//!
//! - `find-iter-set-16-stream`: 16 words an alert list holds (`error`, `denied`, `timeout`)
//!   over the corpus's syslog lines in turn, a line an iteration, with `-regex`, `-ac` and
//!   `-ac-lf`. Nothing is searched before the count but the check of every line's spans.
//!
//! Every arm of ours but `-stream` searches 2 MiB in setup, past the last rung at which a
//! literal set's Teddy replans, so its row reads the steady state.
//! - `find-iter-set-17-miss-nginx` to `-64-miss-fwline`: the firewall words on
//!   the head of a real nginx access log and on the firewall line.
//! - `find-iter-ci-set-*`: folded sets in `find_iter` on the sshd head.
//! - `find-iter-merged-32-given` to `-64-sorted`: a `StrMatcherSet` of one
//!   firewall word a pattern, as given and sorted.
//! - `find-iter-set-32-regex-tier`: the 32 firewall words then `=\d+`, a
//!   Regex-tier pattern whose prefixes reach Teddy.
//! - `find-iter-set-32-2byte`: 31 firewall words and `OK`, so Teddy reads two
//!   bytes.
//! - `build-set-17` to `-64`: `StrMatcher::new` of the firewall words, and
//!   `build-set-256` of 256 words of the firewall and named logs, each with
//!   `regex::Regex::new` of the same alternation (`-regex`) and aho-corasick
//!   of the words under both kinds (`-ac`, `-ac-lf`). `build-set-256-parse`
//!   is regex-syntax's parse of the 256 alone.
//! - `cold-set-17` to `-64`: the firewall words built, then 256 KiB of sshd
//!   heads searched, beside the same by the regex crate and aho-corasick.
//! - `cold-early-32`, `-64`: the sshd words built, then one `find` over 2 MiB
//!   of sshd heads, which hits in its first line.
//! - `cold-line-17` to `-256`: the sshd words (256 firewall and named-log words
//!   for `-256`) built, then one `find` on one sshd line, beside the same by the
//!   regex crate (`-regex`) and aho-corasick under both kinds (`-ac`, `-ac-lf`).
//!   Setup holds grippo to the regex crate's end, the regex crate and `-ac-lf` to
//!   grippo's, and `-ac` to the earliest-ending word of a plain scan.
//! - `cold-pcre-kv`, `cold-pcre-list`: the PCRE kv and comma-list patterns built,
//!   then one `captures` on the firewall line, beside the regex crate (`-regex`)
//!   built and run on the same bytes, `\n` included. Setup holds every group's
//!   span, on each side, to the other's.
//! - `cold-*-first`: a `cold-*` arm with nothing run in setup, and no other arm's
//!   inputs built. Read at `N` of 1 it is the first call of a fresh process, a
//!   static's one-time init included.
//! - `cold-hit-17` to `-64`, each with `-16k`, `-64k` and `-256k`: the sshd
//!   words built, then every match on the sshd head or on it repeated to that
//!   size, beside the regex crate and aho-corasick. `build-walker-17` to `-64`
//!   build the walk's DFA alone, and `build-sshd-17` to `-64` the matcher.
//! - `find-ascii-ci-set`: `error|exception` built with ASCII case folding.
//! - `x-set-find`, `x-set-ci-find`: the unanchored sets
//!   `(bundle|controller)_` and `(?i)and |or ` on the short line, no match.
//! - `find-iter-literal-dense`: a two-byte literal on every quoted value of
//!   the firewall line.
//! - `next-past-end`: a literal matched once at the start of a real 21 KB
//!   sshd log, then `next` called on past its last match.
//! - `build-word-80`, `-word-20`, `-slug-16`, and `is-match-` of each: a check of a whole field, over
//!   the words of the sshd lines and over words with accents.
//! - `is-match-dotted-quad-lines`, `find-dotted-quad-lines`: a dotted-quad pattern over the
//!   first 1,000 lines of a real web access log, counting the lines it matches.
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
//!   `-stepped` is the like-for-like control: the regex crate on the
//!   rewritten pattern, stepping on from each match's end as PCRE2 does, so
//!   it finds both the last field and the `\n`.
//! - `x-pcre-line-end-kv-for`, `x-pcre-line-end-list-for`: a key, `=` and a
//!   value ended by `;` or `$`, and a comma list, under PCRE2's `$`.
//!   `-regex` is the regex crate on the stripped line and `-fancy`, built
//!   with `backtracking`, fancy-regex on the line as it is.
//! - `x-pcre-line-end-kv-caps`: the kv pattern's `captures_iter`.
//! - `build-pcre-kv`, `build-pcre-list`: one build of each, where the kv
//!   pattern's three groups raise its dense DFA state limit.
//! - `probe-kv-*`: the kv pattern on regex-automata's `meta::Regex` with
//!   capture states on, implicit or off, its state limit at 36, and capture
//!   free with no DFA, so a change in that crate shows apart from grippo's.
//! - `x-once-end-for`, `x-once-start-for`: an end- and a start-anchored
//!   pattern, which match once at most, in a `for` loop.
//! - `x-start-digit-find`, `x-start-class-find`: `^\d` and `^[0-7]` on the
//!   short line, one byte compared.
//! - `x-start-digits-find`, `x-start-run-find`: an ASCII `^\d\d` and
//!   `^[A-Z]{2}-`, one class test a byte.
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

#[path = "common/cold.rs"]
mod cold;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use aho_corasick::Anchored;
use aho_corasick::automaton::{Automaton, StateID};
use aho_corasick::dfa::DFA;
use grippo::strmatch::{Dialect, ReplaceSyntax, StrMatcher, StrMatcherSet, Tier};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

const SHORT: &[u8] =
    b"2026-05-13T11:00:00.123+11:00 INFO request_id=req_abc123 user=alice action=login src=10.0.0.1";

const SPLIT: &str = "[ =]";

/// 17 sshd words.
const SET_17: &str = "error|exception|denied|refused|timeout|invalid|closed|reset|session|\
                      accepted|disconnect|password|preauth|publickey|kex|cipher|banner";

const REGEX: &str = r"user=\w+ action=(login|logout)";

/// The longest line of a made-up key=value firewall log.
fn long_line() -> &'static [u8] {
    let log = corpus::file_bytes("logtriage", "samples/fortigate/benign/fortigate_normal.log");
    let line = corpus::lines(&log)
        .map(|(_, l)| l)
        .max_by_key(|l| l.len())
        .unwrap()
        .to_vec();
    Vec::leak(line)
}

/// Bytes an arm of ours searches in setup, past the byte count at which a
/// literal set's Teddy plans its last rung, so a row reads the steady state.
const WARM_BYTES: usize = 2 << 20;

/// Runs `plan` on [`WARM_BYTES`] of NUL, one search that plans every Teddy
/// rung, then `pass`, a search of `hay_len` bytes, until [`WARM_BYTES`] are
/// searched, which builds any walk the row's matches call for.
fn warm(hay_len: usize, plan: impl FnOnce(&[u8]) -> bool, mut pass: impl FnMut() -> usize) {
    static NUL: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    std::hint::black_box(plan(NUL.get_or_init(|| vec![0; WARM_BYTES])));
    for _ in 0..=WARM_BYTES / hay_len.max(1) {
        std::hint::black_box(pass());
    }
}

/// [`warm`] for `m`'s `find_iter` over `hay`.
fn warm_iter(m: &StrMatcher, hay: &[u8]) {
    warm(
        hay.len(),
        |nul| m.find(nul).is_some(),
        || m.find_iter(hay).count(),
    );
}

/// The start and end of every match of `m` on `hay`.
fn spans(m: &StrMatcher, hay: &[u8]) -> Vec<(usize, usize)> {
    m.find_iter(hay).map(|f| (f.start, f.end)).collect()
}

/// [`spans`] by the regex crate.
fn regex_spans(re: &regex::bytes::Regex, hay: &[u8]) -> Vec<(usize, usize)> {
    re.find_iter(hay).map(|f| (f.start(), f.end())).collect()
}

/// Java's matches of `pattern` on `line`: its `$` rewritten to step over a final
/// terminator, which ends the match where the terminator starts.
fn java_spans(pattern: &str, line: &[u8]) -> Vec<(usize, usize)> {
    let rewritten = pattern.replace('$', r"(?<term>\r\n|\n)?\z");
    let re = regex::bytes::Regex::new(&rewritten).unwrap();
    let (mut found, mut at) = (Vec::new(), 0);
    while at <= line.len() {
        let Some(caps) = re.captures_at(line, at) else {
            break;
        };
        let whole = caps.get(0).unwrap();
        let end = caps.name("term").map_or_else(|| whole.end(), |t| t.start());
        found.push((whole.start(), end));
        at = if end > whole.start() { end } else { end + 1 };
    }
    found
}

/// Panics unless a matcher of `pattern` answers `op` on `hay` as the regex crate does.
fn same_answer(pattern: &str, hay: &[u8], op: Op) {
    let m = StrMatcher::new(pattern).unwrap();
    let re = regex::bytes::Regex::new(pattern).unwrap();
    match op {
        Op::Split | Op::SplitFor => assert!(m.split(hay).eq(re.split(hay)), "{pattern}"),
        Op::IsMatch => assert_eq!(m.is_match(hay), re.is_match(hay), "{pattern}"),
        Op::Find => assert_eq!(
            m.find(hay).map(|f| (f.start, f.end)),
            re.find(hay).map(|f| (f.start(), f.end())),
            "{pattern}"
        ),
        Op::FindIter | Op::FindFor | Op::NextPastEnd => {
            assert_eq!(spans(&m, hay), regex_spans(&re, hay), "{pattern}");
        }
        Op::Captures | Op::CapturesIter | Op::CapturesFold => {
            let ours: Vec<Vec<Option<(usize, usize)>>> = m
                .captures_iter(hay)
                .map(|c| {
                    (0..c.group_len())
                        .map(|g| c.get(g).map(|f| (f.start, f.end)))
                        .collect()
                })
                .collect();
            let theirs: Vec<Vec<Option<(usize, usize)>>> = re
                .captures_iter(hay)
                .map(|c| c.iter().map(|g| g.map(|f| (f.start(), f.end()))).collect())
                .collect();
            assert_eq!(ours, theirs, "{pattern}");
        }
        Op::ReplaceAll => {
            let rep = m.replacement("$1", ReplaceSyntax::Rust);
            assert_eq!(
                m.replace_all(hay, &rep),
                re.replace_all(hay, b"$1".as_slice()),
                "{pattern}"
            );
        }
    }
}

/// An arm's iteration. Each op is a closure of its own, so one op's stack
/// frame doesn't size every other's.
fn ours(name: &str, pattern: &'static str, line: fn() -> &'static [u8], op: Op) -> Arm {
    Arm::new(name, move || -> Iteration {
        same_answer(pattern, line(), op);
        let m = StrMatcher::new(pattern).unwrap();
        let hay = line();
        warm_iter(&m, hay);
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
        assert_eq!(spans(&m, hay), java_spans(pattern, hay), "{pattern}");
        warm_iter(&m, hay);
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
        assert_eq!(spans(&m, hay), java_spans(pattern, hay), "{pattern}");
        warm_iter(&m, hay);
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
        let found = m.find(hay).map(|f| (f.start, f.end));
        assert_eq!(
            found,
            java_spans(pattern, hay).first().copied(),
            "{pattern}"
        );
        warm_iter(&m, hay);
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
        let re = regex::bytes::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .unicode(false)
            .build()
            .unwrap();
        assert_eq!(spans(&m, hay), regex_spans(&re, hay), "{pattern}");
        warm_iter(&m, hay);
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

/// Panics unless `got` is where the regex crate's folded `find` ends.
fn same_as_regex(pattern: &str, hay: &[u8], got: u64) {
    let re = regex::bytes::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .unicode(false)
        .build()
        .unwrap();
    assert_eq!(got, re.find(hay).map_or(0, |f| f.end() as u64), "{pattern}");
}

/// The position of the byte whose commoner case is rarest by the regex crate's
/// byte ranks, so a scan for both its cases stops least often.
fn rarest(needle: &[u8]) -> usize {
    let rank = regex_syntax::hir::literal::rank;
    (0..needle.len())
        .min_by_key(|&i| {
            let b = needle[i];
            rank(b.to_ascii_lowercase()).max(rank(b.to_ascii_uppercase()))
        })
        .unwrap()
}

/// A folded `find` that scans for both cases of the needle's rarest byte and
/// compares at each candidate.
fn proto_rare(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let needle = pattern.as_bytes();
        let at = rarest(needle);
        let (lower, upper) = (
            needle[at].to_ascii_lowercase(),
            needle[at].to_ascii_uppercase(),
        );
        let hay = line();
        let find = move || {
            let mut from = at;
            while from < hay.len() {
                let Some(i) = memchr::memchr2(lower, upper, &hay[from..]) else {
                    return 0;
                };
                let start = from + i - at;
                if let Some(cand) = hay.get(start..start + needle.len())
                    && cand.eq_ignore_ascii_case(needle)
                {
                    return (start + needle.len()) as u64;
                }
                from += i + 1;
            }
            0
        };
        same_as_regex(pattern, hay, find());
        Box::new(move |_| find())
    })
}

/// A folded `find` that runs Teddy over every case variant of the needle's
/// first four bytes and compares the whole needle at each hit.
fn proto_window(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let needle = pattern.as_bytes();
        let mut variants: Vec<Vec<u8>> = vec![Vec::new()];
        for &b in &needle[..needle.len().min(4)] {
            let cases = [b.to_ascii_lowercase(), b.to_ascii_uppercase()];
            let cases = if cases[0] == cases[1] {
                &cases[..1]
            } else {
                &cases[..]
            };
            variants = variants
                .iter()
                .flat_map(|v| cases.iter().map(move |&c| [v.as_slice(), &[c]].concat()))
                .collect();
        }
        let packed = aho_corasick::packed::Config::new()
            .match_kind(aho_corasick::packed::MatchKind::LeftmostFirst)
            .builder()
            .extend(&variants)
            .build()
            .unwrap();
        let hay = line();
        let find = move || {
            let mut from = 0;
            while let Some(m) = packed.find_in(
                hay,
                aho_corasick::Span {
                    start: from,
                    end: hay.len(),
                },
            ) {
                let start = m.start();
                if let Some(cand) = hay.get(start..start + needle.len())
                    && cand.eq_ignore_ascii_case(needle)
                {
                    return (start + needle.len()) as u64;
                }
                from = start + 1;
            }
            0
        };
        same_as_regex(pattern, hay, find());
        Box::new(move |_| find())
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

/// aho-corasick at its defaults, `Standard`, or leftmost-first as grippo
/// matches. Setup asserts it finds grippo's spans.
fn ac_of(words: &[String], kind: aho_corasick::MatchKind) -> aho_corasick::AhoCorasick {
    aho_corasick::AhoCorasick::builder()
        .match_kind(kind)
        .build(words)
        .unwrap()
}

/// The `-ac` and `-ac-lf` names and match kinds.
const AC_KINDS: [(&str, aho_corasick::MatchKind); 2] = [
    ("ac", aho_corasick::MatchKind::Standard),
    ("ac-lf", aho_corasick::MatchKind::LeftmostFirst),
];

/// Asserts aho-corasick finds on each of `hays` the spans grippo does for
/// the alternation of `words`.
fn same_as_ours(ac: &aho_corasick::AhoCorasick, words: &[String], hays: &[&[u8]]) {
    let m = StrMatcher::new(&words.join("|")).unwrap();
    for hay in hays {
        let theirs: Vec<(usize, usize)> =
            ac.find_iter(*hay).map(|f| (f.start(), f.end())).collect();
        let ours: Vec<(usize, usize)> = m.find_iter(hay).map(|f| (f.start, f.end)).collect();
        assert_eq!(theirs, ours, "{:?}", ac.match_kind());
    }
}

/// Every match of `words` by aho-corasick under `kind`.
fn theirs_ac(
    name: &str,
    words: Vec<String>,
    line: fn() -> &'static [u8],
    kind: aho_corasick::MatchKind,
) -> Arm {
    Arm::new(name, move || -> Iteration {
        let ac = ac_of(&words, kind);
        let hay = line();
        same_as_ours(&ac, &words, &[hay]);
        Box::new(move |_| ac.find_iter(hay).count() as u64)
    })
}

/// `hay`'s lines, without their `\n`.
fn lines_of(hay: &'static [u8]) -> Vec<&'static [u8]> {
    hay.split(|&b| b == b'\n').collect()
}

/// Every match of `pattern` on each line of `line()` in turn.
fn ours_lines(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let m = StrMatcher::new(pattern).unwrap();
        let hay = line();
        let re = regex::bytes::Regex::new(pattern).unwrap();
        for l in lines_of(hay) {
            assert_eq!(spans(&m, l), regex_spans(&re, l), "{pattern}");
        }
        warm_iter(&m, hay);
        let lines = lines_of(hay);
        Box::new(move |_| lines.iter().map(|l| m.find_iter(l).count() as u64).sum())
    })
}

/// [`ours_lines`] by the regex crate.
fn theirs_lines(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = regex::bytes::Regex::new(pattern).unwrap();
        let lines = lines_of(line());
        Box::new(move |_| lines.iter().map(|l| re.find_iter(l).count() as u64).sum())
    })
}

/// [`ours_lines`] by aho-corasick under `kind`.
fn theirs_ac_lines(
    name: &str,
    words: Vec<String>,
    line: fn() -> &'static [u8],
    kind: aho_corasick::MatchKind,
) -> Arm {
    Arm::new(name, move || -> Iteration {
        let ac = ac_of(&words, kind);
        let lines = lines_of(line());
        same_as_ours(&ac, &words, &lines);
        Box::new(move |_| lines.iter().map(|l| ac.find_iter(*l).count() as u64).sum())
    })
}

/// The words of `find-iter-set-16-stream`.
const ALERT: &str = "error|failed|failure|denied|refused|invalid|timeout|warning|accepted|closed|\
                     connection|session|authentication|disconnected|reset|unable";

/// The corpus's syslog lines.
fn syslog_lines() -> &'static [Vec<u8>] {
    let mut out = Vec::new();
    corpus::for_each_record("syslog", |r| out.push(r.bytes.to_vec()));
    assert!(!out.is_empty(), "no syslog line to run");
    Vec::leak(out)
}

/// The `find-iter-set-16-stream` arms.
fn push_stream_arms(arms: &mut Vec<Arm>) {
    const NAME: &str = "find-iter-set-16-stream";
    let words = || ALERT.split('|').map(str::to_owned).collect::<Vec<_>>();
    arms.push(Arm::new(NAME, || -> Iteration {
        let lines = syslog_lines();
        let re = regex::bytes::Regex::new(ALERT).unwrap();
        let check = StrMatcher::new(ALERT).unwrap();
        let mut hits = 0;
        for line in lines {
            let found = spans(&check, line);
            assert_eq!(found, regex_spans(&re, line));
            hits += usize::from(!found.is_empty());
        }
        eprintln!("{NAME}: {hits} of {} lines hit", lines.len());
        let m = StrMatcher::new(ALERT).unwrap();
        Box::new(move |i| m.find_iter(&lines[i % lines.len()]).count() as u64)
    }));
    arms.push(Arm::new(format!("{NAME}-regex"), || -> Iteration {
        let lines = syslog_lines();
        let re = regex::bytes::Regex::new(ALERT).unwrap();
        Box::new(move |i| re.find_iter(&lines[i % lines.len()]).count() as u64)
    }));
    for (tag, kind) in AC_KINDS {
        arms.push(Arm::new(format!("{NAME}-{tag}"), move || -> Iteration {
            let lines = syslog_lines();
            let ac = ac_of(&words(), kind);
            let hays: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
            same_as_ours(&ac, &words(), &hays);
            Box::new(move |i| ac.find_iter(&lines[i % lines.len()]).count() as u64)
        }));
    }
}

/// [`theirs_rewritten`] stepping on from where each match ends, the
/// terminator in group 1 left out, as the dialect's `find_iter` does.
fn theirs_rewritten_stepped(
    name: &str,
    rewritten: &'static str,
    line: fn() -> &'static [u8],
) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = regex::bytes::Regex::new(rewritten).unwrap();
        let hay = line();
        let mut locs = re.capture_locations();
        Box::new(move |_| {
            let (mut sum, mut at) = (0, 0);
            while at <= hay.len() {
                let Some(m) = re.captures_read_at(&mut locs, hay, at) else {
                    break;
                };
                let end = locs.get(1).map_or_else(|| m.end(), |(start, _)| start);
                sum += end as u64;
                at = if end == m.start() { end + 1 } else { end };
            }
            sum
        })
    })
}

/// fancy-regex's `find_iter` on `line` as it is, its `$` holding at the end
/// alone.
#[cfg(feature = "backtracking")]
fn theirs_fancy(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = fancy_regex::Regex::new(pattern).unwrap();
        let hay = std::str::from_utf8(line()).unwrap();
        Box::new(move |_| re.find_iter(hay).map(|f| f.unwrap().end() as u64).sum())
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

/// A key, `=` and a value up to the next space, which matches many times on a
/// key=value line. The `regex-tier` arms on it ran on the regex engine before
/// chains did.
const KEY_VALUE: &str = r"(\w+)=(\S+)";

/// A dotted quad, a pattern meta searches by its inner `.`.
const DOTTED_QUAD: &str = r"\d{1,3}(?:\.\d{1,3}){3}";

/// The first 1,000 lines of a real web access log. Their many distinct bytes are what a pattern
/// with a large Unicode class is slow on, which one line repeated never shows.
fn access_lines() -> &'static [&'static [u8]] {
    static LINES: std::sync::OnceLock<Vec<&'static [u8]>> = std::sync::OnceLock::new();
    LINES.get_or_init(|| {
        let log: &'static [u8] =
            Vec::leak(corpus::file_bytes("nasa-http", "NASA_access_log_Jul95.gz"));
        corpus::lines(log).map(|(_, l)| l).take(1000).collect()
    })
}

/// `is_match` and `find` of [`DOTTED_QUAD`] over [`access_lines`], each beside the regex crate's,
/// counting the lines that match.
fn push_dotted_quad_arms(arms: &mut Vec<Arm>) {
    for find in [false, true] {
        let op = if find { "find" } else { "is-match" };
        arms.push(Arm::new(
            format!("{op}-dotted-quad-lines"),
            move || -> Iteration {
                let m = StrMatcher::new(DOTTED_QUAD).unwrap();
                let lines = access_lines();
                if find {
                    Box::new(move |_| lines.iter().filter(|l| m.find(l).is_some()).count() as u64)
                } else {
                    Box::new(move |_| lines.iter().filter(|l| m.is_match(l)).count() as u64)
                }
            },
        ));
        arms.push(Arm::new(
            format!("{op}-dotted-quad-lines-regex"),
            move || -> Iteration {
                let re = regex::bytes::Regex::new(DOTTED_QUAD).unwrap();
                let lines = access_lines();
                if find {
                    Box::new(move |_| lines.iter().filter(|l| re.find(l).is_some()).count() as u64)
                } else {
                    Box::new(move |_| lines.iter().filter(|l| re.is_match(l)).count() as u64)
                }
            },
        ));
    }
}

/// The first 1,000 lines of a real sshd log.
fn sshd_lines() -> &'static [&'static [u8]] {
    static LINES: std::sync::OnceLock<Vec<&'static [u8]>> = std::sync::OnceLock::new();
    LINES.get_or_init(|| {
        corpus::lines(sshd_file())
            .map(|(_, l)| l)
            .take(1000)
            .collect()
    })
}

/// Each line through one call, summing what it found: a pattern loose at its ends in `is_match`,
/// and the text between two markers in `find` and `captures`.
fn push_gap_arms(arms: &mut Vec<Arm>) {
    type Lines = fn() -> &'static [&'static [u8]];
    let lines: [(&str, Lines); 2] = [("access", access_lines), ("sshd", sshd_lines)];
    for (name, of, pattern, op) in [
        ("loose-hit", 1, ".*password.*", Op::IsMatch),
        ("loose-miss", 1, ".*segfault.*", Op::IsMatch),
        ("loose-hit", 0, ".*GET.*", Op::IsMatch),
        ("loose-either", 1, ".*(password|segfault).*", Op::IsMatch),
        ("after-class", 0, r"\d+/.*?GET", Op::Find),
        ("quoted-lazy", 0, "\"(.*?)\"", Op::Captures),
        ("quoted-lazy", 0, "\"(.*?)\"", Op::Find),
        ("quoted-greedy", 0, "\"(.*)\"", Op::Captures),
        ("bracket-lazy", 0, r"\[(.*?)\]", Op::Captures),
        ("two-lazy", 0, "\\[(.*?)\\] \"(.+?)\"", Op::Captures),
        ("text-lazy", 1, "for (.*?) from", Op::Captures),
        ("words", 1, "Failed.*port", Op::IsMatch),
        ("words", 1, "Failed.*port", Op::Find),
    ] {
        let (hay, lines) = lines[of];
        let call = match op {
            Op::IsMatch => "is-match",
            Op::Captures => "captures",
            _ => "find",
        };
        let name = format!("gap-{call}-{name}-{hay}");
        let ours = move || -> Iteration {
            let m = StrMatcher::new(pattern).unwrap();
            let lines = lines();
            for line in lines {
                for op in [Op::IsMatch, Op::Find, Op::Captures] {
                    same_answer(pattern, line, op);
                }
            }
            let mut caps = m.create_captures();
            Box::new(move |_| match op {
                Op::IsMatch => lines.iter().filter(|l| m.is_match(l)).count() as u64,
                Op::Captures => lines
                    .iter()
                    .filter_map(|l| m.captures_into(l, &mut caps).then(|| caps.get(1)).flatten())
                    .map(|g| g.end as u64)
                    .sum(),
                _ => lines
                    .iter()
                    .filter_map(|l| m.find(l))
                    .map(|f| f.end as u64)
                    .sum(),
            })
        };
        let theirs = move || -> Iteration {
            let re = regex::bytes::Regex::new(pattern).unwrap();
            let lines = lines();
            let mut locs = re.capture_locations();
            Box::new(move |_| match op {
                Op::IsMatch => lines.iter().filter(|l| re.is_match(l)).count() as u64,
                Op::Captures => lines
                    .iter()
                    .filter_map(|l| re.captures_read(&mut locs, l).and_then(|_| locs.get(1)))
                    .map(|(_, end)| end as u64)
                    .sum(),
                _ => lines
                    .iter()
                    .filter_map(|l| re.find(l))
                    .map(|f| f.end() as u64)
                    .sum(),
            })
        };
        arms.push(Arm::new(name.clone(), move || {
            let mut one = ours();
            assert_eq!(one(0), theirs()(0), "{pattern}");
            one
        }));
        arms.push(Arm::new(format!("{name}-regex"), theirs));
    }
}

/// A check of a whole field: its compile, and `is_match` over each word of the sshd lines and over
/// words with letters of two bytes.
fn push_check_arms(arms: &mut Vec<Arm>) {
    const ACCENTED: &str =
        "pr\u{e9}nom gr\u{f6}\u{df}e \u{17c}\u{f3}\u{142}ty na\u{ef}ve h\u{f4}te-2 \u{fc}ber";
    for (name, pattern) in [
        ("word-80", r"^[\w-]{1,80}$"),
        ("word-20", r"^\w{3,20}$"),
        ("slug-16", "^[a-z0-9_-]{3,16}$"),
    ] {
        arms.push(Arm::new(format!("build-{name}"), move || -> Iteration {
            Box::new(move |_| {
                StrMatcher::new(std::hint::black_box(pattern))
                    .unwrap()
                    .group_len() as u64
            })
        }));
        arms.push(Arm::new(format!("build-{name}-regex"), move || {
            let new = move || regex::bytes::Regex::new(std::hint::black_box(pattern)).unwrap();
            Box::new(move |_| new().captures_len() as u64)
        }));
        for hay in ["sshd", "accented"] {
            let words = move || -> Vec<&'static [u8]> {
                let split = |l: &'static [u8]| l.split(|b| *b == b' ');
                match hay {
                    "sshd" => sshd_lines().iter().copied().flat_map(split).collect(),
                    _ => split(ACCENTED.as_bytes()).collect(),
                }
            };
            arms.push(Arm::new(format!("is-match-{name}-{hay}"), move || {
                let (m, words) = (StrMatcher::new(pattern).unwrap(), words());
                let re = regex::bytes::Regex::new(pattern).unwrap();
                assert!(words.iter().all(|w| m.is_match(w) == re.is_match(w)));
                Box::new(move |_| words.iter().filter(|w| m.is_match(w)).count() as u64)
            }));
            arms.push(Arm::new(
                format!("is-match-{name}-{hay}-regex"),
                move || {
                    let (re, words) = (regex::bytes::Regex::new(pattern).unwrap(), words());
                    Box::new(move |_| words.iter().filter(|w| re.is_match(w)).count() as u64)
                },
            ));
        }
    }
}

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

/// The first 4 KiB of the sshd log, cut at a line end.
fn sshd_head() -> &'static [u8] {
    let log = corpus::file_bytes("own-syslog", "3164/sshd.log");
    let end = log[..log.len().min(4096)]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(log.len(), |i| i + 1);
    Vec::leak(log[..end].to_vec())
}

/// `n` words of the sshd log: most lines of [`sshd_head`] hold one.
fn sshd_words(n: usize) -> Vec<String> {
    let log = corpus::file_bytes("own-syslog", "3164/sshd.log");
    let words = corpus::words(&log, n);
    assert_eq!(words.len(), n);
    words
}

/// `n` words of a web firewall log that [`sshd_head`] never holds: every
/// hit Teddy reports there is false.
fn firewall_words(n: usize) -> Vec<String> {
    let head = sshd_head();
    let log = corpus::file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
    let words: Vec<String> = corpus::words(&log, usize::MAX)
        .into_iter()
        .filter(|w| !head.windows(w.len()).any(|h| h == w.as_bytes()))
        .take(n)
        .collect();
    assert_eq!(words.len(), n);
    words
}

/// The first 4 KiB of a real nginx access log, cut at a line end.
fn nginx_head() -> &'static [u8] {
    let log = corpus::file_bytes("own-nginx", "access.log");
    let end = log[..log.len().min(4096)]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(log.len(), |i| i + 1);
    Vec::leak(log[..end].to_vec())
}

/// `words` in an order that moves only which words share a Teddy bucket:
/// as given, reversed, sorted, and three shuffles with fixed seeds.
fn orders(words: &[String]) -> Vec<(&'static str, Vec<String>)> {
    let mut reversed = words.to_vec();
    reversed.reverse();
    let mut sorted = words.to_vec();
    sorted.sort_unstable();
    let mut out = vec![
        ("given", words.to_vec()),
        ("reversed", reversed),
        ("sorted", sorted),
    ];
    for (name, seed) in [("shuffle1", 1_u64), ("shuffle2", 2), ("shuffle3", 3)] {
        let mut shuffled = words.to_vec();
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for i in (1..shuffled.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            #[allow(clippy::cast_possible_truncation, reason = "under 64 words")]
            shuffled.swap(i, (state % (i as u64 + 1)) as usize);
        }
        out.push((name, shuffled));
    }
    out
}

/// The `find-iter-set-*` arms, each with its regex arm: 17, 32 and 64 words
/// that hit or miss on the sshd head in every order of [`orders`], and the
/// missing words as given on two more haystacks.
fn push_set_arms(arms: &mut Vec<Arm>) {
    for n in [17, 32, 64] {
        for (hits, words) in [("hit", sshd_words(n)), ("miss", firewall_words(n))] {
            for (order, words) in orders(&words) {
                let pattern: &'static str = String::leak(words.join("|"));
                let name = if order == "given" {
                    format!("find-iter-set-{n}-{hits}")
                } else {
                    format!("find-iter-set-{n}-{hits}-{order}")
                };
                arms.push(ours(&name, pattern, sshd_head, Op::FindIter));
                arms.push(theirs(
                    &format!("{name}-regex"),
                    pattern,
                    sshd_head,
                    Op::FindIter,
                ));
                if order == "given" {
                    for (tag, kind) in AC_KINDS {
                        let ac = format!("{name}-{tag}");
                        arms.push(theirs_ac(&ac, words.clone(), sshd_head, kind));
                    }
                }
            }
        }
        let pattern: &'static str = String::leak(firewall_words(n).join("|"));
        for (hay, line) in [
            ("nginx", nginx_head as fn() -> &'static [u8]),
            ("fwline", long_line),
        ] {
            let name = format!("find-iter-set-{n}-miss-{hay}");
            arms.push(ours(&name, pattern, line, Op::FindIter));
            arms.push(theirs(
                &format!("{name}-regex"),
                pattern,
                line,
                Op::FindIter,
            ));
        }
    }
    push_line_arms(arms);
    push_stream_arms(arms);
    push_walk_arms(arms);
    push_for_arms(arms);
    push_planner_arms(arms);
}

/// `for` loops over `find_iter`, which take each match from `next`.
fn push_for_arms(arms: &mut Vec<Arm>) {
    for (name, words, line) in [
        (
            "find-iter-set-32-hit-for",
            sshd_words(32),
            sshd_head as fn() -> &'static [u8],
        ),
        (
            "find-iter-set-32-sparse-for",
            with_misses(&["Dec", "port", "user"], 32),
            sshd_head,
        ),
        (
            "find-iter-set-17-miss-nginx-for",
            firewall_words(17),
            nginx_head,
        ),
    ] {
        let pattern: &'static str = String::leak(words.join("|"));
        arms.push(ours(name, pattern, line, Op::FindFor));
        arms.push(theirs(&format!("{name}-regex"), pattern, line, Op::FindFor));
    }
}

/// aho-corasick's DFA of `words`, leftmost-first with no prefilter, and its
/// unanchored start state.
fn walk_dfa(words: &[String]) -> (DFA, StateID) {
    let dfa = DFA::builder()
        .match_kind(aho_corasick::MatchKind::LeftmostFirst)
        .prefilter(false)
        .build(words)
        .unwrap();
    let start = dfa.start_state(Anchored::No).unwrap();
    (dfa, start)
}

/// The first match in `hay[from..]`: a match state records it and the dead
/// state ends the walk.
#[inline]
fn walk_find(dfa: &DFA, start: StateID, hay: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut sid = start;
    let mut found = None;
    for (at, &b) in (from..).zip(&hay[from..]) {
        sid = dfa.next_state(Anchored::No, sid, b);
        if dfa.is_special(sid) {
            if dfa.is_dead(sid) {
                break;
            }
            if dfa.is_match(sid) {
                let len = dfa.pattern_len(dfa.match_pattern(sid, 0));
                found = Some((at + 1 - len, at + 1));
            }
        }
    }
    found
}

/// Every match on `hay`, each walk starting at the last match's end.
fn walk_spans<'a>(
    dfa: &'a DFA,
    start: StateID,
    hay: &'a [u8],
) -> impl Iterator<Item = (usize, usize)> + 'a {
    let mut from = 0;
    std::iter::from_fn(move || {
        let (s, e) = walk_find(dfa, start, hay, from)?;
        from = e;
        Some((s, e))
    })
}

/// Every match of `words` on the sshd head, or on each of its lines when
/// `lines`, by [`walk_spans`].
fn proto_walk(name: &str, words: Vec<String>, lines: bool) -> Arm {
    let label = name.to_owned();
    Arm::new(name, move || -> Iteration {
        let (dfa, start) = walk_dfa(&words);
        let hay = sshd_head();
        let hays = if lines { lines_of(hay) } else { vec![hay] };
        let m = StrMatcher::new(&words.join("|")).unwrap();
        for h in &hays {
            let ours: Vec<(usize, usize)> = m.find_iter(h).map(|f| (f.start, f.end)).collect();
            let walked: Vec<(usize, usize)> = walk_spans(&dfa, start, h).collect();
            assert_eq!(walked, ours, "{label}");
        }
        Box::new(move |_| {
            hays.iter()
                .map(|h| walk_spans(&dfa, start, h).count() as u64)
                .sum()
        })
    })
}

/// The hit sets by [`proto_walk`], whole and a line at a time.
fn push_walk_arms(arms: &mut Vec<Arm>) {
    for n in [17, 32, 64] {
        for (suffix, lines) in [("hit", false), ("hit-lines", true)] {
            let name = format!("find-iter-set-{n}-{suffix}-proto-walk");
            arms.push(proto_walk(&name, sshd_words(n), lines));
        }
    }
    push_four(
        arms,
        "find-iter-set-8-hit",
        &sshd_words(8),
        sshd_head,
        false,
    );
    for (suffix, lines) in [("hit", false), ("hit-lines", true)] {
        let name = format!("find-iter-set-12-{suffix}");
        push_four(arms, &name, &sshd_words(12), sshd_head, lines);
    }
    // 48 words and 32 that each extend an earlier one, which leftmost-first never reports.
    let mut dominated = sshd_words(48);
    dominated.extend(sshd_words(32).iter().map(|w| format!("{w}s")));
    push_four(
        arms,
        "find-iter-set-80-dominated",
        &dominated,
        sshd_head,
        false,
    );
    arms.push(proto_walk(
        "find-iter-set-8-hit-proto-walk",
        sshd_words(8),
        false,
    ));
}

/// An arm of ours, the regex crate's and aho-corasick's under both kinds,
/// every match of `words` on `line()`, or on each of its lines when `lines`.
fn push_four(
    arms: &mut Vec<Arm>,
    name: &str,
    words: &[String],
    line: fn() -> &'static [u8],
    lines: bool,
) {
    let pattern: &'static str = String::leak(words.join("|"));
    if lines {
        arms.push(ours_lines(name, pattern, line));
        arms.push(theirs_lines(&format!("{name}-regex"), pattern, line));
    } else {
        arms.push(ours(name, pattern, line, Op::FindIter));
        arms.push(theirs(
            &format!("{name}-regex"),
            pattern,
            line,
            Op::FindIter,
        ));
    }
    for (tag, kind) in AC_KINDS {
        let ac = format!("{name}-{tag}");
        arms.push(if lines {
            theirs_ac_lines(&ac, words.to_vec(), line, kind)
        } else {
            theirs_ac(&ac, words.to_vec(), line, kind)
        });
    }
}

/// `hits`, then firewall words that neither start nor are started by one of
/// them, `n` words in all: the set matches where `hits` do.
fn with_misses(hits: &[&str], n: usize) -> Vec<String> {
    let mut words: Vec<String> = hits.iter().map(|&w| w.to_owned()).collect();
    for w in firewall_words(64) {
        if words.len() == n {
            break;
        }
        if !hits.iter().any(|h| h.starts_with(&*w) || w.starts_with(h)) {
            words.push(w);
        }
    }
    assert_eq!(words.len(), n);
    words
}

/// The sshd head, then firewall-log lines with every match of `words`
/// blanked to 256 KiB: dense for 4 KiB and quiet after.
fn dense_then_quiet(words: &[String]) -> &'static [u8] {
    let mut hay = sshd_head().to_vec();
    let log = corpus::file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
    let filler: Vec<u8> = log
        .iter()
        .copied()
        .cycle()
        .take((256 << 10) - hay.len())
        .collect();
    let ac = ac_of(words, aho_corasick::MatchKind::Standard);
    ac.replace_all_with_bytes(&filler, &mut hay, |m, _, dst| {
        dst.extend(std::iter::repeat_n(b'_', m.len()));
        true
    });
    let m = StrMatcher::new(&words.join("|")).unwrap();
    assert!(
        m.find_iter(&hay).all(|f| f.end <= sshd_head().len()),
        "the filler holds a match"
    );
    Vec::leak(hay)
}

/// The sshd head 64 times, 256 KiB.
fn sshd_head_256k() -> &'static [u8] {
    Vec::leak(sshd_head().repeat(64))
}

/// The sshd head 512 times, 2 MiB, past the last rung.
fn sshd_head_2m() -> &'static [u8] {
    static HAY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    HAY.get_or_init(|| sshd_head().repeat(512))
}

/// Line-by-line rows, a sparse and a clustered set, and a long haystack
/// whose matches all sit in its first 4 KiB.
fn push_line_arms(arms: &mut Vec<Arm>) {
    for n in [17, 32, 64] {
        push_four(
            arms,
            &format!("find-iter-set-{n}-hit-lines"),
            &sshd_words(n),
            sshd_head,
            true,
        );
    }
    push_four(
        arms,
        "find-iter-set-32-miss-lines",
        &firewall_words(32),
        sshd_head,
        true,
    );
    for (name, hits) in [
        ("sparse", &["Dec", "port", "user"][..]),
        ("clustered", &["mail", "example", "com", "sshd"]),
        ("pairs", &["example", "com"]),
    ] {
        let words = with_misses(hits, 32);
        push_four(
            arms,
            &format!("find-iter-set-32-{name}"),
            &words,
            sshd_head,
            false,
        );
        push_four(
            arms,
            &format!("find-iter-set-32-{name}-lines"),
            &words,
            sshd_head,
            true,
        );
    }
    push_four(
        arms,
        "find-iter-set-32-hit-256k",
        &sshd_words(32),
        quiet_256k,
        false,
    );
}

/// [`dense_then_quiet`] for the 32 sshd words.
fn quiet_256k() -> &'static [u8] {
    static HAY: std::sync::OnceLock<&'static [u8]> = std::sync::OnceLock::new();
    HAY.get_or_init(|| dense_then_quiet(&sshd_words(32)))
}

/// A set of 32 firewall words ahead of a number: a Regex-tier pattern.
fn regex_tier_set() -> &'static str {
    String::leak(format!("({})=\\d+", firewall_words(32).join("|")))
}

/// Asserts the patterns the arms read as Regex tier are. A `-first` arm skips it, because
/// it builds a matcher ahead of the count.
fn check_tiers() {
    for pattern in [REGEX, regex_tier_set(), KEY_VALUE] {
        let tier = StrMatcher::new(pattern).unwrap().tier();
        assert_eq!(tier, Tier::Regex, "{pattern}");
    }
}

/// Folded sets, a merged set, a Regex-tier set, a 2-byte literal and the
/// build, the other routes a literal set's Teddy order reaches.
fn push_planner_arms(arms: &mut Vec<Arm>) {
    let sshd_8: &'static str = String::leak(sshd_words(8).join("|"));
    for (name, pattern) in [
        ("find-iter-ci-set-2-miss", "error|exception"),
        ("find-iter-ci-set-and-or", "and |or "),
        ("find-iter-ci-set-8-hit", sshd_8),
        (
            "find-iter-ci-set-8-miss",
            "error|warn|fatal|panic|denied|failed|refused|timeout",
        ),
    ] {
        arms.push(ours_ci_iter(name, pattern, sshd_head));
        arms.push(theirs_ci_iter(&format!("{name}-regex"), pattern, sshd_head));
    }
    for n in [32, 64] {
        let words = firewall_words(n);
        let mut sorted = words.clone();
        sorted.sort_unstable();
        for (order, words) in [("given", words), ("sorted", sorted)] {
            let pattern: &'static str = String::leak(words.join("|"));
            let name = format!("find-iter-merged-{n}-{order}");
            arms.push(ours_set(&name, words, sshd_head));
            arms.push(theirs(
                &format!("{name}-regex"),
                pattern,
                sshd_head,
                Op::FindIter,
            ));
        }
    }
    let regex_tier = regex_tier_set();
    arms.push(ours(
        "find-iter-set-32-regex-tier",
        regex_tier,
        sshd_head,
        Op::FindIter,
    ));
    arms.push(theirs(
        "find-iter-set-32-regex-tier-regex",
        regex_tier,
        sshd_head,
        Op::FindIter,
    ));
    let mut two_byte = firewall_words(31);
    two_byte.push("OK".to_owned());
    let two_byte: &'static str = String::leak(two_byte.join("|"));
    arms.push(ours(
        "find-iter-set-32-2byte",
        two_byte,
        sshd_head,
        Op::FindIter,
    ));
    arms.push(theirs(
        "find-iter-set-32-2byte-regex",
        two_byte,
        sshd_head,
        Op::FindIter,
    ));
    push_build_arms(arms);
    push_cold_arms(arms, None);
}

/// 256 words of the firewall log and a named log, past Teddy's 64.
fn wide_words() -> Vec<String> {
    let mut log = corpus::file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
    log.push(b'\n');
    log.extend(corpus::file_bytes("own-syslog", "3164/named.log"));
    let words = corpus::words(&log, 256);
    assert_eq!(words.len(), 256);
    words
}

/// The `build-set-*` arms: grippo, the regex crate and aho-corasick under
/// both kinds, each building the same set, and the 256-word parse alone.
/// The `cold-set-*` arms build the set and scan 256 KiB of sshd heads with
/// it, the short job a rung's plan has to pay back in.
fn push_build_arms(arms: &mut Vec<Arm>) {
    let sets = [17, 32, 64].map(|n| (n, firewall_words(n)));
    for (n, words) in sets.into_iter().chain([(256, wide_words())]) {
        let pattern: &'static str = String::leak(words.join("|"));
        arms.push(Arm::new(format!("build-set-{n}"), move || -> Iteration {
            Box::new(move |_| StrMatcher::new(pattern).unwrap().pattern().len() as u64)
        }));
        arms.push(Arm::new(
            format!("build-set-{n}-regex"),
            move || -> Iteration {
                Box::new(move |_| regex::Regex::new(pattern).unwrap().as_str().len() as u64)
            },
        ));
        for (tag, kind) in AC_KINDS {
            let words = words.clone();
            arms.push(Arm::new(
                format!("build-set-{n}-{tag}"),
                move || -> Iteration {
                    let words = words.clone();
                    Box::new(move |_| ac_of(&words, kind).patterns_len() as u64)
                },
            ));
        }
        if n == 256 {
            arms.push(Arm::new("build-set-256-parse", move || -> Iteration {
                Box::new(move |_| {
                    let hir = regex_syntax::Parser::new().parse(pattern).unwrap();
                    u64::from(hir.properties().minimum_len().is_some())
                })
            }));
        }
    }
    for n in [17, 32, 64] {
        let words = firewall_words(n);
        let pattern: &'static str = String::leak(words.join("|"));
        arms.push(Arm::new(format!("cold-set-{n}"), move || -> Iteration {
            let hay = sshd_head_256k();
            Box::new(move |_| StrMatcher::new(pattern).unwrap().find_iter(hay).count() as u64)
        }));
        arms.push(Arm::new(
            format!("cold-set-{n}-regex"),
            move || -> Iteration {
                let hay = sshd_head_256k();
                Box::new(move |_| {
                    regex::bytes::Regex::new(pattern)
                        .unwrap()
                        .find_iter(hay)
                        .count() as u64
                })
            },
        ));
        for (tag, kind) in AC_KINDS {
            let words = words.clone();
            arms.push(Arm::new(
                format!("cold-set-{n}-{tag}"),
                move || -> Iteration {
                    let hay = sshd_head_256k();
                    let words = words.clone();
                    Box::new(move |_| ac_of(&words, kind).find_iter(hay).count() as u64)
                },
            ));
        }
    }
    push_cold_hit_arms(arms);
    for n in [32, 64] {
        let words = sshd_words(n);
        let pattern: &'static str = String::leak(words.join("|"));
        let end = |f: Option<usize>| f.map_or(0, |e| e as u64);
        arms.push(Arm::new(format!("cold-early-{n}"), move || -> Iteration {
            let hay = sshd_head_2m();
            Box::new(move |_| end(StrMatcher::new(pattern).unwrap().find(hay).map(|f| f.end)))
        }));
        arms.push(Arm::new(
            format!("cold-early-{n}-regex"),
            move || -> Iteration {
                let hay = sshd_head_2m();
                Box::new(move |_| {
                    end(regex::bytes::Regex::new(pattern)
                        .unwrap()
                        .find(hay)
                        .map(|f| f.end()))
                })
            },
        ));
        for (tag, kind) in AC_KINDS {
            let words = words.clone();
            arms.push(Arm::new(
                format!("cold-early-{n}-{tag}"),
                move || -> Iteration {
                    let hay = sshd_head_2m();
                    let words = words.clone();
                    Box::new(move |_| end(ac_of(&words, kind).find(hay).map(|f| f.end())))
                },
            ));
        }
    }
}

/// The end of the earliest-ending occurrence of any of `words` in `hay`, 0 for none: what
/// aho-corasick's standard kind finds first, from a plain scan with no engine.
fn earliest_end(words: &[String], hay: &[u8]) -> u64 {
    let ends = words.iter().filter_map(|w| {
        let at = hay.windows(w.len()).position(|h| h == w.as_bytes())?;
        Some(at + w.len())
    });
    ends.min().map_or(0, |e| e as u64)
}

/// `true` when `mode` is every arm or one of the arms of `group`, whose names start `group` and
/// a `-`.
fn in_group(mode: Option<&str>, group: &str) -> bool {
    mode.is_none_or(|m| {
        m == group
            || m.strip_prefix(group)
                .is_some_and(|rest| rest.starts_with('-'))
    })
}

/// The `cold-line-*` and `cold-pcre-*` arms: a matcher built from its source text and one `find`
/// on the sshd line, or one `captures` on the firewall line, each beside the regex crate and,
/// for the word sets, aho-corasick at both match kinds. Setup holds grippo's arm to the regex
/// crate's answer and the regex crate's to grippo's. It holds aho-corasick's leftmost-first kind
/// to grippo's and its standard kind to [`earliest_end`]. A `mode` that names an arm builds the
/// inputs of its group alone.
fn push_cold_arms(arms: &mut Vec<Arm>, mode: Option<&str>) {
    let end = |f: Option<usize>| f.map_or(0, |e| e as u64);
    for n in [17, 32, 64, 256] {
        let name = format!("cold-line-{n}");
        if !in_group(mode, &name) {
            continue;
        }
        let line = sshd_line();
        let words = if n == 256 {
            wide_words()
        } else {
            sshd_words(n)
        };
        let pattern: &'static str = String::leak(words.join("|"));
        let ours = move || end(StrMatcher::new(pattern).unwrap().find(line).map(|f| f.end));
        let theirs = move || {
            end(regex::bytes::Regex::new(pattern)
                .unwrap()
                .find(line)
                .map(|f| f.end()))
        };
        cold::push(arms, &name, Some(cold::want(theirs)), ours);
        cold::push(
            arms,
            &format!("{name}-regex"),
            Some(cold::want(ours)),
            theirs,
        );
        for (tag, kind) in AC_KINDS {
            let agree = if kind == aho_corasick::MatchKind::LeftmostFirst {
                cold::want(ours)
            } else {
                let words = words.clone();
                cold::want(move || earliest_end(&words, line))
            };
            let words = words.clone();
            cold::push(arms, &format!("{name}-{tag}"), Some(agree), move || {
                end(ac_of(&words, kind).find(line).map(|f| f.end()))
            });
        }
    }
    let list = r"^[^,]+(?:,[^,]+)*$";
    for (tag, pattern) in [("kv", PCRE_KV), ("list", list)] {
        let name = format!("cold-pcre-{tag}");
        if !in_group(mode, &name) {
            continue;
        }
        let hay = long_line_nl();
        let ours = move || {
            let m = StrMatcher::builder()
                .dialect(Dialect::Pcre)
                .build(pattern)
                .unwrap();
            let caps = m.captures(hay).unwrap();
            group_spans((0..caps.group_len()).map(|i| caps.get(i).map(|g| (g.start, g.end))))
        };
        let theirs = move || {
            let caps = regex::bytes::Regex::new(pattern)
                .unwrap()
                .captures(hay)
                .unwrap();
            group_spans((0..caps.len()).map(|i| caps.get(i).map(|g| (g.start(), g.end()))))
        };
        cold::push(arms, &name, Some(cold::want(theirs)), ours);
        cold::push(
            arms,
            &format!("{name}-regex"),
            Some(cold::want(ours)),
            theirs,
        );
    }
}

/// The spans of a match's groups as one number, so two engines agree only where every group does.
fn group_spans(groups: impl Iterator<Item = Option<(usize, usize)>>) -> u64 {
    groups.fold(0, |hash, group| {
        let (start, end) = group.map_or((u64::MAX, u64::MAX), |(s, e)| (s as u64, e as u64));
        hash.wrapping_mul(0x0100_0000_01b3)
            .wrapping_add(start.wrapping_mul(31))
            .wrapping_add(end)
    })
}

/// The `cold-hit-*` arms: the sshd words built, then every match counted on
/// the sshd head or on it repeated to 16, 64 or 256 KiB, a one-off dense
/// job. The `build-walker-*` arms build the walk's DFA alone, and the
/// `build-sshd-*` arms the matcher alone.
fn push_cold_hit_arms(arms: &mut Vec<Arm>) {
    let heads: [(&str, fn() -> &'static [u8]); 4] = [
        ("", sshd_head),
        ("-16k", sshd_head_16k),
        ("-64k", sshd_head_64k),
        ("-256k", sshd_head_256k),
    ];
    for (n, (tag, hay)) in [17, 32, 64].into_iter().flat_map(|n| heads.map(|h| (n, h))) {
        let words = sshd_words(n);
        let pattern: &'static str = String::leak(words.join("|"));
        let name = format!("cold-hit-{n}{tag}");
        arms.push(Arm::new(name.clone(), move || -> Iteration {
            let hay = hay();
            Box::new(move |_| StrMatcher::new(pattern).unwrap().find_iter(hay).count() as u64)
        }));
        arms.push(Arm::new(format!("{name}-regex"), move || -> Iteration {
            let hay = hay();
            Box::new(move |_| {
                regex::bytes::Regex::new(pattern)
                    .unwrap()
                    .find_iter(hay)
                    .count() as u64
            })
        }));
        for (kind_tag, kind) in AC_KINDS {
            let words = words.clone();
            arms.push(Arm::new(
                format!("{name}-{kind_tag}"),
                move || -> Iteration {
                    let hay = hay();
                    let words = words.clone();
                    Box::new(move |_| ac_of(&words, kind).find_iter(hay).count() as u64)
                },
            ));
        }
    }
    for n in [17, 32, 64] {
        let words = sshd_words(n);
        let pattern: &'static str = String::leak(words.join("|"));
        arms.push(Arm::new(format!("build-sshd-{n}"), move || -> Iteration {
            Box::new(move |_| StrMatcher::new(pattern).unwrap().pattern().len() as u64)
        }));
        arms.push(Arm::new(
            format!("build-walker-{n}"),
            move || -> Iteration {
                let words = words.clone();
                Box::new(move |_| u64::from(walk_dfa(&words).1.as_u32()))
            },
        ));
    }
}

/// The sshd head repeated to 16 KiB.
fn sshd_head_16k() -> &'static [u8] {
    Vec::leak(sshd_head().repeat(4))
}

/// The sshd head repeated to 64 KiB.
fn sshd_head_64k() -> &'static [u8] {
    Vec::leak(sshd_head().repeat(16))
}

/// Every match of `pattern` built with ASCII case folding.
fn ours_ci_iter(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let m = StrMatcher::builder()
            .ascii_case_insensitive(true)
            .build(pattern)
            .unwrap();
        let hay = line();
        let re = regex::bytes::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .unicode(false)
            .build()
            .unwrap();
        assert_eq!(spans(&m, hay), regex_spans(&re, hay), "{pattern}");
        warm_iter(&m, hay);
        Box::new(move |_| m.find_iter(hay).count() as u64)
    })
}

/// The regex crate's every match, folding ASCII case only.
fn theirs_ci_iter(name: &str, pattern: &'static str, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let re = regex::bytes::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .unicode(false)
            .build()
            .unwrap();
        let hay = line();
        Box::new(move |_| re.find_iter(hay).count() as u64)
    })
}

/// Every match of a `StrMatcherSet` of `words`, one pattern a word.
fn ours_set(name: &str, words: Vec<String>, line: fn() -> &'static [u8]) -> Arm {
    Arm::new(name, move || -> Iteration {
        let set = StrMatcherSet::new(&words).unwrap();
        let hay = line();
        // The merged set takes the longest word at a place.
        let longest = ac_of(&words, aho_corasick::MatchKind::LeftmostLongest);
        let theirs: Vec<(usize, usize)> = longest
            .find_iter(hay)
            .map(|f| (f.start(), f.end()))
            .collect();
        let found: Vec<(usize, usize)> = set.find_iter(hay).map(|f| (f.start, f.end)).collect();
        assert_eq!(found, theirs, "{words:?}");
        warm(
            hay.len(),
            |nul| set.find(nul).is_some(),
            || set.find_iter(hay).count(),
        );
        Box::new(move |_| set.find_iter(hay).count() as u64)
    })
}

const fn short() -> &'static [u8] {
    SHORT
}

/// The arms that end a match at a line end, Java's and PCRE2's.
fn line_end_arms(arms: &mut Vec<Arm>) {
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
    for (name, pattern) in [
        ("x-pcre-line-end-kv-for", PCRE_KV),
        ("x-pcre-line-end-list-for", r"^[^,]+(?:,[^,]+)*$"),
    ] {
        arms.push(ours_pcre(name, pattern, long_line_nl));
        arms.push(theirs_java(&format!("{name}-regex"), pattern, long_line_nl));
        #[cfg(feature = "backtracking")]
        arms.push(theirs_fancy(
            &format!("{name}-fancy"),
            pattern,
            long_line_nl,
        ));
    }
    let kv = PCRE_KV;
    arms.push(Arm::new("x-pcre-line-end-kv-caps", move || -> Iteration {
        let m = StrMatcher::builder()
            .dialect(Dialect::Pcre)
            .build(kv)
            .unwrap();
        let hay = long_line_nl();
        warm_iter(&m, hay);
        Box::new(move |_| {
            m.captures_iter(hay)
                .map(|c| c.get(0).map_or(0, |f| f.end as u64))
                .sum()
        })
    }));
    arms.push(Arm::new(
        "x-pcre-line-end-kv-caps-regex",
        move || -> Iteration {
            let re = regex::bytes::Regex::new(kv).unwrap();
            let hay = strip_terminator(long_line_nl());
            Box::new(move |_| {
                re.captures_iter(hay)
                    .map(|c| c.get(0).map_or(0, |f| f.end() as u64))
                    .sum()
            })
        },
    ));
    for (name, pattern) in [
        ("build-pcre-kv", kv),
        ("build-pcre-list", r"^[^,]+(?:,[^,]+)*$"),
    ] {
        arms.push(Arm::new(name, move || -> Iteration {
            Box::new(move |_| {
                let m = StrMatcher::builder()
                    .dialect(Dialect::Pcre)
                    .build(pattern)
                    .unwrap();
                m.group_len() as u64
            })
        }));
        arms.push(Arm::new(format!("{name}-regex"), move || -> Iteration {
            Box::new(move |_| regex::bytes::Regex::new(pattern).unwrap().captures_len() as u64)
        }));
    }
    probe_arms(arms);
    arms.push(theirs_rewritten_stepped(
        "x-pcre-line-end-lazy-for-stepped",
        r"[^ ]+?(\n)?\z",
        long_line_nl,
    ));
}

/// A key, `=` and a value ended by `;` or `$`, built in the PCRE dialect.
const PCRE_KV: &str = r"([^=]+)=([^;]+)(;|$)";

/// The kv pattern through the regex crate's own settings, to find what its
/// cost on a long line depends on.
fn probe_arms(arms: &mut Vec<Arm>) {
    for (name, pattern) in [
        ("probe-kv-nc", r"[^=]+=[^;]+(?:;|$)"),
        ("probe-kv-m", r"([^=]+)=([^;]+)(;|(?m:$))"),
        ("probe-kv-m-nc", r"[^=]+=[^;]+(?:;|(?m:$))"),
    ] {
        arms.push(theirs_java(name, pattern, long_line_nl));
    }
    {
        use regex_automata::nfa::thompson::WhichCaptures;
        for (tag, which, caps) in [
            ("all-find", WhichCaptures::All, false),
            ("implicit-find", WhichCaptures::Implicit, false),
            ("none-find", WhichCaptures::None, false),
            ("all-caps", WhichCaptures::All, true),
        ] {
            arms.push(Arm::new(
                format!("probe-kv-meta-{tag}"),
                move || -> Iteration {
                    let re = regex_automata::meta::Regex::builder()
                        .configure(regex_automata::meta::Config::new().which_captures(which))
                        .build(r"([^=]+)=([^;]+)(;|$)")
                        .unwrap();
                    let hay = strip_terminator(long_line_nl());
                    Box::new(move |_| {
                        let mut sum = 0;
                        if caps {
                            for c in re.captures_iter(hay) {
                                sum += c.get_match().unwrap().end() as u64;
                            }
                        } else {
                            for f in re.find_iter(hay) {
                                sum += f.end() as u64;
                            }
                        }
                        sum
                    })
                },
            ));
        }
        for (name, pattern, config) in [
            (
                "probe-kv-meta-limit36-find",
                r"([^=]+)=([^;]+)(;|$)",
                regex_automata::meta::Config::new().dfa_state_limit(Some(36)),
            ),
            (
                "probe-kv-meta-nc-nodfa-find",
                r"[^=]+=[^;]+(?:;|$)",
                regex_automata::meta::Config::new().dfa(false),
            ),
        ] {
            arms.push(Arm::new(name, move || -> Iteration {
                let re = regex_automata::meta::Regex::builder()
                    .configure(config.clone())
                    .build(pattern)
                    .unwrap();
                let hay = strip_terminator(long_line_nl());
                Box::new(move |_| re.find_iter(hay).map(|f| f.end() as u64).sum())
            }));
        }
    }
}

fn main() -> ExitCode {
    instr::run_lazy("instr_strmatch", arms)
}

/// Every arm. A `-first` arm reads the first call of a fresh process, so nothing that builds a
/// matcher runs before it, and a `cold-line-*` or `cold-pcre-*` mode builds the inputs of its
/// own group alone.
fn arms(mode: Option<&str>) -> Vec<Arm> {
    let mut arms = Vec::new();
    if mode.is_some_and(|m| m.starts_with("cold-line-") || m.starts_with("cold-pcre-")) {
        push_cold_arms(&mut arms, mode);
        return arms;
    }
    check_tiers();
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
        ("x-start-digits-find", r"(?-u)^\d\d", short, Op::Find),
        ("x-start-run-find", "^[A-Z]{2}-", short, Op::Find),
        ("x-set-find", "(bundle|controller)_", short, Op::Find),
        ("x-set-ci-find", "(?i)and |or ", short, Op::Find),
    ] {
        arms.push(ours(name, pattern, line, op));
        arms.push(theirs(&format!("{name}-regex"), pattern, line, op));
    }
    for (name, pattern) in [
        ("find-ascii-ci-secret", "secret"),
        ("find-ascii-ci-password", "password"),
        ("find-ascii-ci-set", "error|exception"),
    ] {
        arms.push(ours_ascii_ci(name, pattern, sshd_line));
        arms.push(theirs_ascii_ci(
            &format!("{name}-regex"),
            pattern,
            sshd_line,
        ));
    }
    for (needle, pattern) in [("secret", "secret"), ("password", "password")] {
        for (hay, line) in [
            ("sshd", sshd_line as fn() -> &'static [u8]),
            ("long", long_line),
            ("short", too_short),
        ] {
            let name = format!("s0-{needle}-{hay}");
            arms.push(ours_ascii_ci(&format!("{name}-current"), pattern, line));
            arms.push(theirs_ascii_ci(&format!("{name}-regex"), pattern, line));
            arms.push(proto_rare(&format!("{name}-rare"), pattern, line));
            arms.push(proto_window(&format!("{name}-window"), pattern, line));
        }
    }
    for (name, pattern) in [
        ("find-set-error", "error|exception"),
        ("find-set-accepted", "Accepted|Failed"),
        ("find-set-lower", "accepted|failed"),
        ("find-set-3", "Failed password|Invalid user|Disconnected"),
        ("find-set-prefix", "fail|failed"),
        ("find-set-prefix-rev", "failed|fail"),
        ("find-set-2byte", "id|ok"),
        ("find-set-17", SET_17),
    ] {
        arms.push(ours(name, pattern, sshd_line, Op::Find));
        arms.push(theirs(
            &format!("{name}-regex"),
            pattern,
            sshd_line,
            Op::Find,
        ));
    }
    push_set_arms(&mut arms);
    push_dotted_quad_arms(&mut arms);
    push_gap_arms(&mut arms);
    push_check_arms(&mut arms);
    line_end_arms(&mut arms);
    arms.push(Arm::new("x-floor", || -> Iteration {
        let hay = short();
        Box::new(move |_| hay.len() as u64)
    }));
    arms
}
