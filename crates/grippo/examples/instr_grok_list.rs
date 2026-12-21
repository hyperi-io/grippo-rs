// Project:   grippo
// File:      crates/grippo/examples/instr_grok_list.rs
// Purpose:   Grok against the regex crate: an unanchored list on sshd lines, and the stock RFC 5424 line, and stock repeated groups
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
//! And the stock `^%{SYSLOG5424LINE}$`, against its regex:
//!
//! - `rfc5424` and `regex-5424`: the own-syslog RFC 5424 lines, every one
//!   with no structured data.
//! - `rfc5424-sd` and `regex-5424-sd`: the corpus lines with structured data,
//!   escapes in values among them.
//!
//! And `rfc5424-stray` and `regex-5424-stray`: the own-syslog lines with a byte on the end
//! that isn't UTF-8, as a log written in a legacy code page leaves them. The steps answer only
//! for text the regex reads the same way, so every one of these lines goes to the regex.
//!
//! And `held`: stock formats with a repeated group, on the tests' sample
//! lines, as no corpus holds them.
//!
//! And each pattern of `benches/grok.rs` alone on one line, as its Criterion
//! rows run it: `<case>-hit`, `<case>-late_miss` and `<case>-other`, with
//! `-regex` the regex crate on the expanded text.
//!
//! And the cold arms, each a build from the pattern text and one line, as a
//! short-lived job runs it. `cold-list` builds the three sshd patterns and parses
//! a failed-password line, `cold-5424` builds the RFC 5424 pattern and parses a
//! line of the own-syslog sshd log, and `-regex` is each as the regex crate gets it,
//! built from the expanded text with no expansion in the count. Setup holds each `-regex`
//! arm to grok's field names, bytes and winning pattern. `cold-*-first` is the first call of a
//! fresh process, the stock library's one-time load included: read it at `N` of 1.
//! `cold-5424-stray` builds the RFC 5424 pattern and reads 64 stray lines, a short job over
//! text that only the regex can answer, and `-regex` is the regex crate on the same lines.
//! `cold-foreign-syslogline`, `cold-foreign-combinedapache` and `cold-foreign-httpderrorlog`,
//! with an anchored form of the last two, build one big stock pattern and read 128 real lines
//! of other products' logs, none of which it matches, with `-regex` as above.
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
use grippo::parse::{Parsed, Parser};
use grippo_testkit::corpus;
use regex_automata::meta::Regex;
use regex_automata::util::captures::Captures;
use regex_automata::{Input, PatternID};
#[path = "common/cold.rs"]
mod cold;
#[path = "common/count.rs"]
mod count;
#[path = "../benches/common/grok_cases.rs"]
mod grok_cases;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use count::{Collect, Count};
use grok_cases::{CASES, OTHER};
use instr::{Arm, Iteration};

const PATTERNS: [&str; 3] = [
    "Accepted %{WORD:method} for %{USER:user} from %{IP:src} port %{INT:port}",
    "Invalid user %{USER:user} from %{IP:src}",
    "Failed password for (?:invalid user )?%{USER:user} from %{IP:src} port %{INT:port}",
];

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

const RFC5424: &str = "^%{SYSLOG5424LINE}$";

/// The corpus RFC 5424 lines `^%{SYSLOG5424LINE}$` matches, those with
/// structured data when `sd` is set, else the own-syslog ones.
fn rfc5424_lines(sd: bool) -> &'static [Vec<u8>] {
    let files: &[(&str, &str)] = if sd {
        &[
            ("jc", "tests/fixtures/generic/syslog-5424.out"),
            (
                "jc",
                "tests/fixtures/generic/syslog-5424-escaped-backslash.out",
            ),
            ("jc", "tests/fixtures/generic/syslog-5424-long-sd.out"),
            ("logtriage", "samples/syslog/malicious/syslog_port_scan.log"),
        ]
    } else {
        &[
            ("own-syslog", "5424/dovecot.log"),
            ("own-syslog", "5424/named.log"),
            ("own-syslog", "5424/postfix.log"),
            ("own-syslog", "5424/sshd.log"),
            ("own-syslog", "5424/system.log"),
            ("own-syslog", "5424/vsftpd.log"),
        ]
    };
    let grok = Grok::builder("rfc5424").pattern(RFC5424).build().unwrap();
    let mut out = Vec::new();
    for (id, path) in files {
        let bytes = corpus::file_bytes(id, path);
        for (_, line) in corpus::lines(&bytes) {
            let hit = grok
                .parse_indexed(line, &mut Count::default())
                .unwrap()
                .is_some();
            let has_sd = line.windows(2).any(|w| w == b" [");
            if hit && (!sd || has_sd) {
                out.push(line.to_vec());
            }
        }
    }
    assert!(!out.is_empty(), "no RFC 5424 line to run");
    Vec::leak(out)
}

fn rfc5424(sd: bool) -> Iteration {
    rfc5424_on(rfc5424_lines(sd))
}

/// `^%{SYSLOG5424LINE}$` over `lines`, one a call.
fn rfc5424_on(lines: &'static [Vec<u8>]) -> Iteration {
    let grok = Grok::builder("rfc5424").pattern(RFC5424).build().unwrap();
    Box::new(move |i| {
        let mut out = Count::default();
        let won = grok
            .parse_indexed(&lines[i % lines.len()], &mut out)
            .unwrap();
        out.0 + won.map_or(0, |w| w as u64 + 1)
    })
}

fn regex_5424(sd: bool) -> Iteration {
    regex_5424_on(rfc5424_lines(sd))
}

/// The regex crate on the same pattern, over `lines`.
fn regex_5424_on(lines: &'static [Vec<u8>]) -> Iteration {
    let expanded = expand(RFC5424, &Library::default(), Dialect::Rust).unwrap();
    let regex = Regex::new(&Edge::relaxed(&expanded.regex)).unwrap();
    let mut caps = regex.create_captures();
    Box::new(move |i| {
        regex.search_captures(&Input::new(&lines[i % lines.len()]), &mut caps);
        let bytes: usize = (1..caps.group_len())
            .filter_map(|g| caps.get_group(g))
            .map(|s| s.len())
            .sum();
        bytes as u64 + u64::from(caps.is_match())
    })
}

/// The own-syslog RFC 5424 lines with one byte on the end that isn't UTF-8. Setup holds the
/// parser to the regex crate on each: neither matches, so what grok and the regex read agree.
fn stray_lines() -> &'static [Vec<u8>] {
    let grok = Grok::builder("rfc5424").pattern(RFC5424).build().unwrap();
    let expanded = expand(RFC5424, &Library::default(), Dialect::Rust).unwrap();
    let regex = Regex::new(&Edge::relaxed(&expanded.regex)).unwrap();
    let lines: Vec<Vec<u8>> = rfc5424_lines(false)
        .iter()
        .map(|line| {
            let mut stray = line.clone();
            stray.push(0xE9);
            stray
        })
        .inspect(|line| {
            let ours = grok
                .parse_indexed(line, &mut Count::default())
                .unwrap()
                .is_some();
            assert_eq!(ours, regex.is_match(line.as_slice()), "a stray line");
        })
        .collect();
    Vec::leak(lines)
}

/// Stock formats with a repeated group, each beside a line it matches.
const HELD: [(&str, &str); 6] = [
    (
        "^%{INGRESS_NGINX}$",
        concat!(
            "10.0.0.7 - - [27/Nov/2026:13:55:36 +1100] \"GET /a HTTP/1.1\" 200 612 \"-\" \"curl/8.0\" ",
            "78 0.004 [default-web-80] [] 10.1.0.5:80, 10.1.0.6:80 612, 612 0.003, 0.001 502, 200 ",
            "2c5e7e1f0b2d4e9a",
        ),
    ),
    (
        "^%{CISCOFW106006_106007_106010}$",
        "Deny inbound UDP from 10.1.1.1/137 to 10.2.2.2/137 on interface outside",
    ),
    (
        "^%{CISCOFW106006_106007_106010}$",
        "Deny inbound TCP from 10.1.1.1/1(bob) to 10.2.2.2/80(alice) on interface dmz",
    ),
    (
        "^%{BACULA_LOG_END_VOLUME}$",
        r#"End of medium on Volume "Vol-0001" Bytes=1,234 Blocks=5 at 09-Jan-2013 14:05."#,
    ),
    (
        "^%{BACULA_LOG_MAX_CAPACITY}$",
        r#"User defined maximum volume capacity 1,000,000 exceeded on device "FileStorage" (/var/bacula)"#,
    ),
    (
        "^%{BACULA_LOGLINE}$",
        r#"09-Jan 14:05 backup-dir JobId 12: End of medium on Volume "Vol-0001" Bytes=1,234 Blocks=5 at 09-Jan-2013 14:05."#,
    ),
];

fn held() -> Iteration {
    let groks: Vec<(Grok, &[u8])> = HELD
        .iter()
        .map(|(p, line)| {
            let grok = Grok::builder("held").pattern(*p).build().unwrap();
            assert!(
                grok.parse_indexed(line.as_bytes(), &mut Count::default())
                    .unwrap()
                    .is_some(),
                "{p} misses {line}"
            );
            (grok, line.as_bytes())
        })
        .collect();
    Box::new(move |i| {
        let (grok, line) = &groks[i % groks.len()];
        let mut out = Count::default();
        let won = grok.parse_indexed(line, &mut out).unwrap();
        out.0 + won.map_or(0, |w| w as u64 + 1)
    })
}

/// `pattern` alone on `line`, through `Grok::parse`.
fn single(pattern: &'static str, line: &'static [u8]) -> Iteration {
    let grok = Grok::builder("single").pattern(pattern).build().unwrap();
    Box::new(move |_| {
        let mut out = Count::default();
        let done = grok.parse(line, &mut out).unwrap() == Parsed::Done;
        out.0 + u64::from(done)
    })
}

/// The bytes of `regex`'s `named` groups on `line`, and whether it matched.
fn named_bytes(regex: &Regex, named: &[usize], caps: &mut Captures, line: &[u8]) -> (bool, u64) {
    regex.search_captures(&Input::new(line), caps);
    let bytes: usize = named
        .iter()
        .filter_map(|&g| caps.get_group(g))
        .map(|s| s.len())
        .sum();
    (caps.is_match(), bytes as u64)
}

/// [`single`] on the regex crate: the bytes of every named group, and one for a match.
/// Setup holds [`single`]'s match or miss and its fields to the regex crate's.
fn single_regex(pattern: &'static str, line: &'static [u8]) -> Iteration {
    let expanded = expand(pattern, &Library::default(), Dialect::Rust).unwrap();
    let regex = Regex::new(&Edge::relaxed(&expanded.regex)).unwrap();
    let mut caps = regex.create_captures();
    let info = caps.group_info().clone();
    let named: Vec<usize> = (1..info.group_len(PatternID::ZERO))
        .filter(|&g| info.to_name(PatternID::ZERO, g).is_some())
        .collect();
    let grok = Grok::builder("single").pattern(pattern).build().unwrap();
    let mut out = Collect::default();
    let done = grok.parse(line, &mut out).unwrap() == Parsed::Done;
    let mut ours: Vec<(String, Vec<u8>)> = out.0.into_iter().map(|(n, v, _)| (n, v)).collect();
    ours.sort();
    let theirs = regex_fields(&[pattern], line).map(|(fields, _)| fields);
    assert_eq!(
        done.then_some(ours),
        theirs,
        "{pattern}: grok and the regex crate disagree"
    );
    Box::new(move |_| {
        let (matched, bytes) = named_bytes(&regex, &named, &mut caps, line);
        bytes + u64::from(matched)
    })
}

/// Every case of `benches/grok.rs` on each of its lines, on grok and the regex crate.
fn single_arms(arms: &mut Vec<Arm>) {
    for case in CASES {
        for (line, input) in [
            ("hit", case.hit),
            ("late_miss", case.late_miss),
            ("other", OTHER),
        ] {
            let name = format!("{}-{line}", case.name);
            arms.push(Arm::new(&*name, move || single(case.pattern, input)));
            arms.push(Arm::new(format!("{name}-regex"), move || {
                single_regex(case.pattern, input)
            }));
        }
    }
}

/// The first line of a corpus file that holds every one of `needles`.
fn line_with(id: &str, path: &str, needles: &[&[u8]]) -> &'static [u8] {
    let bytes = corpus::file_bytes(id, path);
    let line = corpus::lines(&bytes)
        .map(|(_, l)| l)
        .find(|l| needles.iter().all(|n| l.windows(n.len()).any(|w| w == *n)))
        .expect("no line holds the needles")
        .to_vec();
    Vec::leak(line)
}

/// The regex text each of `patterns` expands to, as a developer would paste it in.
fn expanded(patterns: &[&str]) -> Vec<&'static str> {
    let library = Library::default();
    patterns
        .iter()
        .map(|p| {
            let expanded = expand(p, &library, Dialect::Rust).unwrap();
            &*String::leak(Edge::relaxed(&expanded.regex).into_owned())
        })
        .collect()
}

/// Every regex of `texts` built, then each searched in turn until one matches `line`: the bytes
/// of its named groups and the place of the pattern that matched, as grok's fields and win sum.
fn build_and_search(texts: &[&str], line: &[u8]) -> Option<u64> {
    let mut regexes: Vec<(Regex, Captures)> = texts
        .iter()
        .map(|t| {
            let regex = Regex::new(t).unwrap();
            let caps = regex.create_captures();
            (regex, caps)
        })
        .collect();
    for (n, (regex, caps)) in regexes.iter_mut().enumerate() {
        regex.search_captures(&Input::new(line), caps);
        if caps.is_match() {
            let bytes: usize = (1..caps.group_len())
                .filter(|&g| caps.group_info().to_name(PatternID::ZERO, g).is_some())
                .filter_map(|g| caps.get_group(g))
                .map(|s| s.len())
                .sum();
            return Some(bytes as u64 + n as u64 + 1);
        }
    }
    None
}

/// Grok's fields on `line` as (name, bytes) pairs in name order, and the pattern that won.
fn grok_fields(grok: &Grok, line: &[u8]) -> (Vec<(String, Vec<u8>)>, usize) {
    let mut got = Collect::default();
    let won = grok
        .parse_indexed(line, &mut got)
        .unwrap()
        .expect("a pattern matches");
    let mut fields: Vec<(String, Vec<u8>)> = got.0.into_iter().map(|(n, v, _)| (n, v)).collect();
    fields.sort();
    (fields, won)
}

/// The first of `patterns`, expanded for the regex crate, that matches `line`: its named groups
/// as (field name, bytes) pairs in name order, and its place in `patterns`.
fn regex_fields(patterns: &[&str], line: &[u8]) -> Option<(Vec<(String, Vec<u8>)>, usize)> {
    let library = Library::default();
    patterns.iter().enumerate().find_map(|(n, pattern)| {
        let expanded = expand(pattern, &library, Dialect::Rust).unwrap();
        let regex = Regex::new(&Edge::relaxed(&expanded.regex)).unwrap();
        let mut caps = regex.create_captures();
        regex.search_captures(&Input::new(line), &mut caps);
        if !caps.is_match() {
            return None;
        }
        let mut fields: Vec<(String, Vec<u8>)> = (1..caps.group_len())
            .filter_map(|g| {
                let name = caps.group_info().to_name(PatternID::ZERO, g)?;
                let capture = &expanded.captures[name.strip_prefix('g')?.parse::<usize>().ok()?];
                Some((
                    capture.field.clone(),
                    line[caps.get_group(g)?.range()].to_vec(),
                ))
            })
            .collect();
        fields.sort();
        Some((fields, n))
    })
}

/// The `cold-*` arms: the pattern list and the RFC 5424 pattern each built from its text and
/// run on one line, beside the regex crate on the expanded text. A regex job holds regex text
/// as its config, so the expansion is not in the count, and setup holds each `-regex` arm to
/// grok's field names and bytes. Setup holds each grok arm to its regex arm's answer.
fn cold_arms(arms: &mut Vec<Arm>) {
    let sshd = line_with(
        "loghub-2k",
        "OpenSSH/OpenSSH_2k.log",
        &[b"Failed password for", b" port "],
    );
    let syslog = line_with("own-syslog", "5424/sshd.log", &[b"sshd"]);
    let list = move || {
        let mut out = Count::default();
        let won = grok().parse_indexed(sshd, &mut out).unwrap();
        out.0 + won.expect("a pattern matches") as u64 + 1
    };
    let stock = move || {
        let grok = Grok::builder("rfc5424").pattern(RFC5424).build().unwrap();
        let mut out = Count::default();
        let won = grok.parse_indexed(syslog, &mut out).unwrap();
        out.0 + won.expect("the line matches") as u64 + 1
    };
    let want = cold::want(move || {
        let ours = grok_fields(&grok(), sshd);
        let theirs = regex_fields(&PATTERNS, sshd).expect("a pattern matches the line");
        assert_eq!(ours, theirs, "cold-list");
        list()
    });
    let theirs = cold::want(move || {
        let texts = expanded(&PATTERNS);
        build_and_search(&texts, sshd).expect("a pattern matches the line")
    });
    cold::push(arms, "cold-list", Some(theirs), list);
    cold::push_with(arms, "cold-list-regex", Some(want), move || {
        let texts = expanded(&PATTERNS);
        Box::new(move || build_and_search(&texts, sshd).expect("a pattern matches the line"))
    });
    let want = cold::want(move || {
        let grok = Grok::builder("rfc5424").pattern(RFC5424).build().unwrap();
        let ours = grok_fields(&grok, syslog);
        let theirs = regex_fields(&[RFC5424], syslog).expect("the pattern matches the line");
        assert_eq!(ours, theirs, "cold-5424");
        stock()
    });
    let theirs = cold::want(move || {
        let texts = expanded(&[RFC5424]);
        build_and_search(&texts, syslog).expect("the pattern matches the line")
    });
    cold::push(arms, "cold-5424", Some(theirs), stock);
    cold::push_with(arms, "cold-5424-regex", Some(want), move || {
        let texts = expanded(&[RFC5424]);
        Box::new(move || build_and_search(&texts, syslog).expect("the pattern matches the line"))
    });
}

/// How many stray lines a short job reads in `cold-5424-stray`.
const COLD_STRAY: usize = 64;

/// `cold-5424-stray`: the RFC 5424 pattern built, then [`COLD_STRAY`] lines that only the
/// regex can answer, one job's worth, and the regex crate on the same text and lines.
fn cold_stray_arms(arms: &mut Vec<Arm>) {
    let lines = &stray_lines()[..COLD_STRAY];
    cold::push(arms, "cold-5424-stray", None, move || {
        let grok = Grok::builder("rfc5424").pattern(RFC5424).build().unwrap();
        lines
            .iter()
            .map(|line| {
                let mut out = Count::default();
                let won = grok.parse_indexed(line, &mut out).unwrap();
                out.0 + won.map_or(0, |w| w as u64 + 1) + 1
            })
            .sum::<u64>()
    });
    cold::push_with(arms, "cold-5424-stray-regex", None, move || {
        let texts = expanded(&[RFC5424]);
        Box::new(move || {
            let regex = Regex::new(texts[0]).unwrap();
            let mut caps = regex.create_captures();
            lines
                .iter()
                .map(|line| {
                    regex.search_captures(&Input::new(line), &mut caps);
                    u64::from(caps.is_match()) + 1
                })
                .sum::<u64>()
        })
    });
}

/// A corpus file and how many of its first lines a `cold-foreign-*` arm reads.
type Feed = (&'static str, &'static str, usize);

const ACCESS: Feed = ("own-httpd", "access.log", 32);
const COMMON: Feed = ("own-httpd", "access-common.log", 32);
const ERROR: Feed = ("own-httpd", "error.log", 32);
const SSHD: Feed = ("own-syslog", "file/sshd.log", 32);
const NAMED: Feed = ("own-syslog", "file/named.log", 32);
const JSON: Feed = ("own-nginx", "access.json", 32);

/// Big stock patterns, each over 128 real lines of other products' logs, none of which it
/// matches. The first try runs for the first 32 misses, the 33rd line is the first its regex is
/// asked about, and the needs tables are built once 40 lines have asked, at the 73rd.
const FOREIGN: [(&str, &str, [Feed; 4]); 5] = [
    (
        "cold-foreign-syslogline",
        "^%{SYSLOGLINE}$",
        [ACCESS, ERROR, JSON, COMMON],
    ),
    (
        "cold-foreign-combinedapache",
        "%{COMBINEDAPACHELOG}",
        [ERROR, SSHD, JSON, NAMED],
    ),
    (
        "cold-foreign-combinedapache-anchored",
        "^%{COMBINEDAPACHELOG}$",
        [ERROR, SSHD, JSON, NAMED],
    ),
    (
        "cold-foreign-httpderrorlog",
        "%{HTTPD_ERRORLOG}",
        [ACCESS, SSHD, JSON, NAMED],
    ),
    (
        "cold-foreign-httpderrorlog-anchored",
        "^%{HTTPD_ERRORLOG}$",
        [ACCESS, SSHD, JSON, NAMED],
    ),
];

/// The first lines of each of `feeds`, in order.
fn foreign_lines(feeds: &[Feed]) -> &'static [Vec<u8>] {
    let lines: Vec<Vec<u8>> = feeds
        .iter()
        .flat_map(|&(id, path, take)| {
            let bytes = corpus::file_bytes(id, path);
            let lines: Vec<Vec<u8>> = corpus::lines(&bytes)
                .map(|(_, l)| l.to_vec())
                .take(take)
                .collect();
            assert_eq!(lines.len(), take, "{path} holds fewer than {take} lines");
            lines
        })
        .collect();
    Vec::leak(lines)
}

/// The `cold-foreign-*` arms: each pattern of [`FOREIGN`] built from its text and run over its
/// lines, as a job that reads a log of other products once runs it, and the regex crate on
/// the expanded text and the same lines. A line's number is the bytes of its fields, and one
/// for a match, so setup holds each side to the other's.
fn foreign_arms(arms: &mut Vec<Arm>) {
    for (name, pattern, feeds) in FOREIGN {
        let lines = foreign_lines(&feeds);
        let ours = move || {
            let grok = Grok::builder("foreign").pattern(pattern).build().unwrap();
            lines
                .iter()
                .map(|line| {
                    let mut out = Count::default();
                    let won = grok.parse_indexed(line, &mut out).unwrap();
                    out.0 + won.map_or(0, |w| w as u64 + 1)
                })
                .sum::<u64>()
        };
        let search = move |text: &'static str| {
            let regex = Regex::new(text).unwrap();
            let mut caps = regex.create_captures();
            let info = caps.group_info().clone();
            let named: Vec<usize> = (1..info.group_len(PatternID::ZERO))
                .filter(|&g| info.to_name(PatternID::ZERO, g).is_some())
                .collect();
            lines
                .iter()
                .map(|line| {
                    let (matched, bytes) = named_bytes(&regex, &named, &mut caps, line);
                    bytes + u64::from(matched)
                })
                .sum::<u64>()
        };
        let theirs = move || search(expanded(&[pattern])[0]);
        cold::push(arms, name, Some(cold::want(theirs)), ours);
        cold::push_with(
            arms,
            &format!("{name}-regex"),
            Some(cold::want(ours)),
            move || {
                let text = expanded(&[pattern])[0];
                Box::new(move || search(text))
            },
        );
    }
}

fn main() -> ExitCode {
    let mut arms = vec![
        Arm::new("grippo", || grippo(false)),
        Arm::new("each", || each(false)),
        Arm::new("regex", || regex(false)),
        Arm::new("grippo-miss", || grippo(true)),
        Arm::new("each-miss", || each(true)),
        Arm::new("regex-miss", || regex(true)),
        Arm::new("rfc5424", || rfc5424(false)),
        Arm::new("regex-5424", || regex_5424(false)),
        Arm::new("rfc5424-sd", || rfc5424(true)),
        Arm::new("regex-5424-sd", || regex_5424(true)),
        Arm::new("rfc5424-stray", || rfc5424_on(stray_lines())),
        Arm::new("regex-5424-stray", || regex_5424_on(stray_lines())),
        Arm::new("held", held),
    ];
    cold_arms(&mut arms);
    cold_stray_arms(&mut arms);
    foreign_arms(&mut arms);
    single_arms(&mut arms);
    instr::run("instr_grok_list", &arms)
}
