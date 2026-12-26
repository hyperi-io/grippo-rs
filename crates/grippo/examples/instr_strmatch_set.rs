// Project:   grippo
// File:      crates/grippo/examples/instr_strmatch_set.rs
// Purpose:   A StrMatcherSet of words and regexes, in instructions a line, beside the regex crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `<op>-<set>-<lines>`: one op on one web access log line a call.
//!
//! - The op is `is-match`, `find` or `find-iter`, which counts the matches.
//! - The set is `agents-2`, `-5`, `-20` or `-100`, where each regex starts with a literal,
//!   `open-5`, `-20` or `-100`, where some start with a class and one ends in `$`, or `wide-1000`,
//!   1,000 words and four regexes.
//! - The lines are the `hit` ones some pattern of the set matches, or the `miss` ones.
//!
//! Beside each, on the same patterns and lines:
//!
//! - `-joined`: the patterns as one `regex::bytes::Regex`, joined with `|`. Its `find_iter` leaves
//!   out a match that overlaps an earlier one, so it has less to find.
//! - `-each`: a `regex::bytes::Regex` a pattern.
//! - `-regexset`: `regex::bytes::RegexSet::is_match`, `is-match` alone.
//!
//! `build-<set>` builds the set, and `-joined`, `-each` and `-regexset` are as above.
//!
//! Setup holds every match of the set to `-each`, and reads 2 MiB before the count.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::strmatch::{SetMatch, StrMatcher, StrMatcherSet, Tier};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use regex::bytes::{Regex, RegexSet};

/// Scanners and crawlers by the names they send.
const TOOLS: &str = "sqlmap nikto nmap masscan zgrab gobuster dirbuster wpscan acunetix nessus \
    openvas havij zmeu arachni skipfish whatweb nuclei feroxbuster ffuf wfuzz jaeles xsser \
    commix w3af burpcollaborator netsparker appscan webinspect qualys detectify rapid7 zaproxy \
    paros vega grabber jorgee morfeus libwww-perl lwp-trivial webshag dirsearch joomscan \
    droopescan cmsmap fimap uniscan golismero blackwidow darkjumper safexplorer httprint \
    nsauditor bsqlbf sqlninja pangolin absinthe brutus webtrends mj12bot ahrefsbot semrushbot \
    petalbot dotbot blexbot seekport censys shodan internetmeasurement expanse zoominfobot \
    dataforseo headlesschrome phantomjs slimerjs puppeteer playwright scrapy colly";

/// Clients and requests, each a regex that starts with a literal.
const CLIENTS: [&str; 24] = [
    r"python-requests/\d+\.\d+",
    r"curl/[78]\.\d+",
    r"Go-http-client/\d",
    r"\.\./\.\./",
    r"Wget/\d+\.\d+",
    r"aiohttp/\d+\.\d+",
    r"python-httpx/\d+\.\d+",
    r"axios/\d+\.\d+",
    r"okhttp/\d+\.\d+",
    r"Java/1\.\d+",
    r"Ruby/\d+",
    r"/wp-(?:admin|login|content)",
    r"/\.(?:env|git|svn|aws)\b",
    r"/actuator/(?:env|health|beans|heapdump)",
    r"/cgi-bin/\w+\.(?:cgi|sh|pl)",
    r"/phpmyadmin/?\w*",
    r"%27(?:%20)*(?:OR|AND)",
    r"UNION(?:%20|\+| )+SELECT",
    r"ORDER%20BY%20\d+",
    r"<script[^>]*>",
    r"/etc/(?:passwd|shadow)",
    r"cmd=\w+",
    r"exec\([^)]*\)",
    r"base64_decode\(\w+",
];

/// Regexes that start with a class or a common byte, or end the line.
const OPEN: [&str; 12] = [
    r"\d+\.\d+\.\d+\.\d+ - admin ",
    r"[?&]id=\d+(?:%20|\+)(?:AND|OR|UNION)",
    r"\w+\.php\?\w+=",
    r"(?i)\b(?:bot|crawler|spider)/\d",
    r"[\w.+-]+@[\w-]+\.\w+",
    r#"" 50\d \d+ "#,
    r"\.(?:bak|old|swp|sql) HTTP",
    r#"(?i)"[^"]*scanner[^"]*"$"#,
    r"[A-Z]+ /api/v\d/auth",
    r"\d{3,}%20",
    r"(?:etc|proc|sys)/\w+/\w+ HTTP",
    r"\S{200,} HTTP",
];

/// The set `name`'s patterns.
fn patterns(name: &str) -> Vec<&'static str> {
    let tools = |n: usize| TOOLS.split_whitespace().take(n);
    match name {
        "agents-2" => CLIENTS[..2].to_vec(),
        "agents-5" => tools(2).chain(CLIENTS[..3].iter().copied()).collect(),
        "agents-20" => tools(16).chain(CLIENTS[..4].iter().copied()).collect(),
        "agents-100" => tools(76).chain(CLIENTS).collect(),
        "open-5" => OPEN[..5].to_vec(),
        "open-20" => tools(10).chain(OPEN[..10].iter().copied()).collect(),
        "open-100" => tools(64).chain(CLIENTS).chain(OPEN).collect(),
        "wide-1000" => (0..1000)
            .map(|i| &*Box::leak(format!("tool{i}-scan").into_boxed_str()))
            .chain(CLIENTS[..4].iter().copied())
            .collect(),
        _ => unreachable!("invariant: every name is in SETS"),
    }
}

const SETS: [&str; 8] = [
    "agents-2",
    "agents-5",
    "agents-20",
    "agents-100",
    "open-5",
    "open-20",
    "open-100",
    "wide-1000",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    IsMatch,
    Find,
    FindIter,
}

const OPS: [(&str, Op); 3] = [
    ("is-match", Op::IsMatch),
    ("find", Op::Find),
    ("find-iter", Op::FindIter),
];

/// What an arm runs.
#[allow(clippy::large_enum_variant, reason = "one is made an arm")]
enum Runs {
    Ours(StrMatcherSet),
    Joined(Regex),
    Each(Vec<Regex>),
    Set(RegexSet),
}

const RIVALS: [&str; 4] = ["", "-joined", "-each", "-regexset"];

fn build(rival: &str, patterns: &[&str]) -> Runs {
    match rival {
        "" => Runs::Ours(StrMatcherSet::new(patterns).unwrap()),
        "-joined" => {
            let parts: Vec<String> = patterns.iter().map(|p| format!("(?:{p})")).collect();
            Runs::Joined(Regex::new(&parts.join("|")).unwrap())
        }
        "-each" => Runs::Each(each(patterns)),
        _ => Runs::Set(RegexSet::new(patterns).unwrap()),
    }
}

fn each(patterns: &[&str]) -> Vec<Regex> {
    patterns.iter().map(|p| Regex::new(p).unwrap()).collect()
}

/// The start, pattern and end of every match of `each` on `line`, by start then pattern.
fn found(each: &[Regex], line: &[u8]) -> Vec<(usize, usize, usize)> {
    let mut all: Vec<_> = each
        .iter()
        .enumerate()
        .flat_map(|(i, re)| re.find_iter(line).map(move |m| (m.start(), i, m.end())))
        .collect();
    all.sort_unstable();
    all
}

/// Real access log lines: those a pattern matches when `hit` is set, else the rest. Holds the set's
/// matches to a regex a pattern on every line.
fn lines(patterns: &[&str], hit: bool) -> Vec<Vec<u8>> {
    let (set, each) = (StrMatcherSet::new(patterns).unwrap(), each(patterns));
    let word = |p: &&str| StrMatcher::new(p).unwrap().tier() != Tier::Regex;
    let words: Vec<bool> = patterns.iter().map(word).collect();
    let files = [
        ("own-httpd", "access.log"),
        (
            "logtriage",
            "samples/nginx/benign/nginx_normal_browsing.log",
        ),
        (
            "logtriage",
            "samples/nginx/malicious/nginx_credential_stuffing.log",
        ),
        ("logtriage", "samples/nginx/malicious/nginx_recon_sweep.log"),
        (
            "logtriage",
            "samples/nginx/malicious/nginx_sqli_exfiltration.log",
        ),
    ];
    let mut out = Vec::new();
    for (id, path) in files {
        for (_, line) in corpus::lines(&corpus::file_bytes(id, path)) {
            let mut want = found(&each, line);
            let shown = String::from_utf8_lossy(line);
            let any = !want.is_empty();
            // One scan reads the words, each from the end of the last.
            let mut last = 0;
            want.retain(|&(start, i, end)| {
                let kept = !words[i] || start >= last;
                last = if kept && words[i] { end } else { last };
                kept
            });
            let read = |m: SetMatch| (m.start, m.index, m.end);
            let got: Vec<_> = set.find_iter(line).map(read).collect();
            assert_eq!(got, want, "{shown}");
            assert_eq!(set.find(line).map(read), want.first().copied(), "{shown}");
            assert_eq!(set.is_match(line), any, "{shown}");
            if any == hit {
                out.push(line.to_vec());
            }
        }
    }
    assert!(!out.is_empty(), "no line to run");
    out
}

fn one(runs: &Runs, op: Op, line: &[u8]) -> u64 {
    let at = |start: Option<usize>| start.map_or(0, |at| at as u64 + 1);
    match (runs, op) {
        (Runs::Ours(s), Op::IsMatch) => u64::from(s.is_match(line)),
        (Runs::Ours(s), Op::Find) => at(s.find(line).map(|m| m.start)),
        (Runs::Ours(s), Op::FindIter) => s.find_iter(line).count() as u64,
        (Runs::Joined(r), Op::IsMatch) => u64::from(r.is_match(line)),
        (Runs::Joined(r), Op::Find) => at(r.find(line).map(|m| m.start())),
        (Runs::Joined(r), Op::FindIter) => r.find_iter(line).count() as u64,
        (Runs::Each(e), Op::IsMatch) => u64::from(e.iter().any(|r| r.is_match(line))),
        (Runs::Each(e), Op::Find) => at(e
            .iter()
            .filter_map(|r| r.find(line))
            .map(|m| m.start())
            .min()),
        (Runs::Each(e), Op::FindIter) => e.iter().map(|r| r.find_iter(line).count() as u64).sum(),
        (Runs::Set(s), _) => u64::from(s.is_match(line)),
    }
}

/// Bytes an arm reads in setup, past where a set's scan and its regexes settle.
const WARM_BYTES: usize = 2 << 20;

fn arms() -> Vec<Arm> {
    let mut arms = Vec::new();
    for set in SETS {
        for rival in RIVALS {
            arms.push(Arm::new(
                format!("build-{set}{rival}"),
                move || -> Iteration {
                    let patterns = patterns(set);
                    Box::new(move |_| {
                        std::hint::black_box(build(rival, &patterns));
                        1
                    })
                },
            ));
        }
        for (op_name, op) in OPS {
            for on in ["hit", "miss"] {
                for rival in RIVALS {
                    if rival == "-regexset" && op != Op::IsMatch {
                        continue;
                    }
                    let name = format!("{op_name}-{set}-{on}{rival}");
                    arms.push(Arm::new(name, move || -> Iteration {
                        let patterns = patterns(set);
                        let lines = lines(&patterns, on == "hit");
                        let runs = build(rival, &patterns);
                        let bytes: usize = lines.iter().map(Vec::len).sum();
                        for _ in 0..=WARM_BYTES / bytes {
                            for line in &lines {
                                std::hint::black_box(one(&runs, op, line));
                            }
                        }
                        Box::new(move |i| one(&runs, op, &lines[i % lines.len()]))
                    }));
                }
            }
        }
    }
    arms
}

fn main() -> ExitCode {
    instr::run("instr_strmatch_set", &arms())
}
