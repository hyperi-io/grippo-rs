// Project:   grippo
// File:      crates/grippo/examples/instr_real.rs
// Purpose:   Public regexes, word lists and a grok list over real logs, against the crates a developer would use
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every rule is one another project publishes and runs, whole and in its own order, and every
//! record is a line of a log anyone can fetch (`scripts/corpus_fetch.py --tag real-syslog` and
//! the other `real-` tags). An iteration is one line, the files mixed.
//!
//! - `regex/<pattern>/<log>/<side>`: every match of each of logalize's 15 patterns, which it
//!   colours logs with, on `syslog`, `access` and `firewall` lines.
//! - `words/<list>/<log>/<side>`: every match of logalize's four word lists on `syslog` lines,
//!   and of two of the OWASP Core Rule Set's file-name lists on `access` lines, ignoring case as
//!   its rules do.
//! - `sshd/<hit|miss>/<side>`: `CrowdSec`'s 16 sshd patterns, in its order, on the text of
//!   `sshd` lines that one of them takes, and on those none takes.
//!
//! `list` leaves out a pattern or a word list that matches no line of a log, and every arm
//! where the logs aren't fetched.
//!
//! `<log>` is a kind of log with every source of it mixed, or `<kind>@<source>` for one
//! source's lines alone, and so is `hit@<source>`.
//!
//! The sides are `grippo`, `regex` (the regex crate, captures into reused locations), `set` (its
//! `RegexSet`, then the captures of the first pattern it names), and `ac` and `ac-lf`
//! (aho-corasick at its default match kind and leftmost first). The setup of a `grippo` arm holds
//! the regex crate to its answer on every line.
//!
//! Run `scripts/bench_optimised.py --instructions instr_real --features grok`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok pattern names its captures in braces"
)]

#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use aho_corasick::{AhoCorasick, MatchKind};
use count::Count;
use grippo::field::Edge;
use grippo::grok::{Dialect, Grok, Library, expand};
use grippo::strmatch::StrMatcher;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use regex::bytes::{CaptureLocations, Regex, RegexBuilder, RegexSet};

type Lines = &'static [&'static [u8]];

/// The rules, each with the project and commit it is from.
const RULES: &str = include_str!("../benches/common/public_rules.tsv");

/// The name and text of each rule of `kind`, in the order its project has them.
fn rules(kind: &str) -> impl Iterator<Item = (&'static str, &'static str)> {
    RULES.lines().filter_map(move |line| {
        line.strip_prefix(kind)?
            .strip_prefix('\t')?
            .split_once('\t')
    })
}

/// A kind of log: every source of it, or one.
#[derive(Clone, Copy)]
struct Log {
    kind: &'static str,
    source: Option<&'static str>,
}

impl Log {
    /// The kind whole, then each of its sources.
    fn each(kind: &'static str) -> Vec<Self> {
        let sources = corpus::sources(&format!("real-{kind}"));
        let one = sources.into_iter().map(Some);
        std::iter::once(None)
            .chain(one)
            .map(|source| Self { kind, source })
            .collect()
    }

    fn name(self) -> String {
        self.source
            .map_or_else(|| self.kind.to_owned(), |id| format!("{}@{id}", self.kind))
    }

    fn lines(self) -> Lines {
        corpus::mixed(&format!("real-{}", self.kind), self.source)
    }
}

/// Whether a pattern's letters match either case.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Letters {
    AsWritten,
    AnyCase,
}

fn ours(pattern: &str, letters: Letters) -> StrMatcher {
    StrMatcher::builder()
        .ascii_case_insensitive(letters == Letters::AnyCase)
        .build(pattern)
        .unwrap()
}

fn theirs(pattern: &str, letters: Letters) -> Regex {
    let any = letters == Letters::AnyCase;
    RegexBuilder::new(pattern)
        .case_insensitive(any)
        .unicode(!any)
        .build()
        .unwrap()
}

/// Whether `pattern` matches a line of `log`.
fn matches(pattern: &str, letters: Letters, log: Log) -> bool {
    let regex = theirs(pattern, letters);
    log.lines().iter().any(|line| regex.is_match(line))
}

/// An arm's iteration: `one` on each line in turn.
fn over(lines: Lines, mut one: impl FnMut(&[u8]) -> u64 + 'static) -> Iteration {
    Box::new(move |i| one(lines[i % lines.len()]))
}

/// The `grippo` and `regex` arms of `pattern`, every match of it on each of `lines`.
fn pattern_arms(arms: &mut Vec<Arm>, name: &str, pattern: &str, letters: Letters, log: Log) {
    let (text, case) = (pattern.to_owned(), name.to_owned());
    arms.push(Arm::new(format!("{name}/grippo"), move || {
        let (matcher, regex) = (ours(&text, letters), theirs(&text, letters));
        let lines = log.lines();
        let mut hits = 0;
        for line in lines {
            let found: Vec<_> = matcher.find_iter(line).map(|f| f.start..f.end).collect();
            let want: Vec<_> = regex.find_iter(line).map(|f| f.range()).collect();
            assert_eq!(found, want, "{case}: {}", String::from_utf8_lossy(line));
            hits += usize::from(!found.is_empty());
        }
        eprintln!("{case}: {hits} of {} lines hit", lines.len());
        // The rival starts with no line read, so ours does too.
        let matcher = ours(&text, letters);
        over(lines, move |line| matcher.find_iter(line).count() as u64)
    }));
    let text = pattern.to_owned();
    arms.push(Arm::new(format!("{name}/regex"), move || {
        let regex = theirs(&text, letters);
        over(log.lines(), move |line| {
            regex.find_iter(line).count() as u64
        })
    }));
}

/// [`pattern_arms`] of an alternation of `words`, and aho-corasick's.
fn word_arms(arms: &mut Vec<Arm>, name: &str, words: &[String], letters: Letters, log: Log) {
    let escaped: Vec<String> = words.iter().map(|w| regex::escape(w)).collect();
    if !matches(&escaped.join("|"), letters, log) {
        return;
    }
    pattern_arms(arms, name, &escaped.join("|"), letters, log);
    for (side, kind) in [
        ("ac", MatchKind::Standard),
        ("ac-lf", MatchKind::LeftmostFirst),
    ] {
        let (words, text) = (words.to_vec(), escaped.join("|"));
        let case = format!("{name}/{side}");
        arms.push(Arm::new(case.clone(), move || {
            let ac = AhoCorasick::builder()
                .match_kind(kind)
                .ascii_case_insensitive(letters == Letters::AnyCase)
                .build(&words)
                .unwrap();
            let (regex, lines) = (theirs(&text, letters), log.lines());
            let differ = lines
                .iter()
                .filter(|line| {
                    let found = ac.find_iter(line).map(|f| f.range());
                    !found.eq(regex.find_iter(line).map(|f| f.range()))
                })
                .count();
            // The default kind ends at the shortest word at a place, so its spans can differ.
            eprintln!("{case}: other spans on {differ} of {} lines", lines.len());
            assert!(differ == 0 || kind == MatchKind::Standard, "{case}");
            over(lines, move |line| ac.find_iter(line).count() as u64)
        }));
    }
}

fn library() -> Library {
    let mut library = Library::default();
    for (name, definition) in rules("sshd-name") {
        library.add(name, definition);
    }
    library
}

/// A pattern's regex, the groups that hold its captures and the locations it reuses.
type Read = (Regex, Vec<usize>, CaptureLocations);

fn sshd_regexes() -> Vec<Read> {
    let library = library();
    rules("sshd")
        .map(|(_, pattern)| {
            let expanded = expand(pattern, &library, Dialect::Rust).unwrap();
            let regex = Regex::new(&Edge::relaxed(&expanded.regex)).unwrap();
            let names = regex.capture_names().enumerate();
            let groups = names.filter_map(|(g, name)| name.map(|_| g)).collect();
            let locations = regex.capture_locations();
            (regex, groups, locations)
        })
        .collect()
}

/// The bytes of the captures of the pattern at `at` and its place, or 0 for no match.
fn read(at: usize, (regex, named, locations): &mut Read, line: &[u8]) -> u64 {
    if regex.captures_read(locations, line).is_none() {
        return 0;
    }
    let spans = named.iter().filter_map(|&g| locations.get(g));
    let bytes: usize = spans.map(|(start, end)| end - start).sum();
    (bytes + at + 1) as u64
}

/// [`read`] of the first pattern that matches.
fn read_first(regexes: &mut [Read], line: &[u8]) -> u64 {
    for (at, one) in regexes.iter_mut().enumerate() {
        let sum = read(at, one, line);
        if sum != 0 {
            return sum;
        }
    }
    0
}

/// What a line of `sshd`'s says, after its `sshd[pid]: `.
fn sshd_text(line: &'static [u8]) -> Option<&'static [u8]> {
    let line = std::str::from_utf8(line).ok()?;
    let (_, rest) = line.split_once(" sshd[")?;
    Some(rest.split_once("]: ")?.1.as_bytes())
}

/// The `sshd` texts of `log` that one of the patterns takes, or those none does.
fn sshd_lines(log: Log, hit: bool) -> Lines {
    let mut regexes = sshd_regexes();
    let lines: Vec<&[u8]> = log
        .lines()
        .iter()
        .filter_map(|line| sshd_text(line))
        .filter(|text| (read_first(&mut regexes, text) != 0) == hit)
        .collect();
    assert!(!lines.is_empty(), "{} has no such line", log.name());
    Vec::leak(lines)
}

fn sshd_arms(arms: &mut Vec<Arm>, log: Log, hit: bool) {
    let mut name = if hit { "sshd/hit" } else { "sshd/miss" }.to_owned();
    if let Some(source) = log.source {
        name = format!("{name}@{source}");
    }
    let case = name.clone();
    arms.push(Arm::new(format!("{name}/grippo"), move || {
        let parser = || {
            let builder = Grok::builder("sshd").library(library());
            let builder = rules("sshd").fold(builder, |b, (_, p)| b.pattern(p));
            let grok = builder.build().unwrap();
            move |line: &[u8]| {
                let mut out = Count::default();
                let won = grok.parse_indexed(line, &mut out).unwrap();
                out.0 + won.map_or(0, |at| at as u64 + 1)
            }
        };
        let parse = parser();
        let (lines, mut regexes) = (sshd_lines(log, hit), sshd_regexes());
        for line in lines {
            let want = read_first(&mut regexes, line);
            assert_eq!(parse(line), want, "{}", String::from_utf8_lossy(line));
        }
        eprintln!("{case}: {} lines", lines.len());
        over(lines, parser())
    }));
    arms.push(Arm::new(format!("{name}/regex"), move || {
        let mut regexes = sshd_regexes();
        over(sshd_lines(log, hit), move |line| {
            read_first(&mut regexes, line)
        })
    }));
    arms.push(Arm::new(format!("{name}/set"), move || {
        let mut regexes = sshd_regexes();
        let set = RegexSet::new(regexes.iter().map(|(regex, ..)| regex.as_str())).unwrap();
        over(sshd_lines(log, hit), move |line| {
            let first = set.matches(line).iter().next();
            first.map_or(0, |at| read(at, &mut regexes[at], line))
        })
    }));
}

/// The words of a Core Rule Set list, its comments dropped.
fn rule_set_words(file: &str) -> Vec<String> {
    let bytes = corpus::file_bytes("coreruleset-lists", file);
    corpus::lines(&bytes)
        .filter(|(_, line)| line[0] != b'#')
        .map(|(_, line)| String::from_utf8(line.to_vec()).unwrap())
        .collect()
}

/// The arms of every rule on every log, or where `mode` names an arm, of its rule and log alone.
fn arms(mode: Option<&str>) -> Vec<Arm> {
    let wants =
        |case: &str| mode.is_none_or(|m| m.rsplit_once('/').is_some_and(|(c, _)| c == case));
    let mut arms = Vec::new();
    let tags = ["real-syslog", "real-access", "real-firewall", "word-list"];
    if mode.is_none() && !corpus::fetched(&tags) {
        return arms;
    }
    let (syslog, access) = (Log::each("syslog"), Log::each("access"));
    let logs = [&syslog[..], &access, &Log::each("firewall")].concat();
    for (name, pattern) in rules("pattern") {
        for &log in &logs {
            let case = format!("regex/{name}/{}", log.name());
            if wants(&case) && matches(pattern, Letters::AsWritten, log) {
                pattern_arms(&mut arms, &case, pattern, Letters::AsWritten, log);
            }
        }
    }
    for (name, words) in rules("words") {
        let words: Vec<String> = words.split('|').map(str::to_owned).collect();
        for &log in &syslog {
            let case = format!("words/{name}/{}", log.name());
            if wants(&case) {
                word_arms(&mut arms, &case, &words, Letters::AsWritten, log);
            }
        }
    }
    for name in ["restricted-files", "lfi-os-files"] {
        let words = rule_set_words(&format!("{name}.data"));
        for &log in &access {
            let case = format!("words/{name}/{}", log.name());
            if wants(&case) {
                word_arms(&mut arms, &case, &words, Letters::AnyCase, log);
            }
        }
    }
    for &log in &syslog {
        // Organisation X's sshd logs nothing the list takes.
        if log.source != Some("zenodo-20001206-x") {
            sshd_arms(&mut arms, log, true);
        }
        sshd_arms(&mut arms, log, false);
    }
    arms
}

fn main() -> ExitCode {
    instr::run_lazy("instr_real", arms)
}
