// Project:   grippo
// File:      crates/grippo/benches/vs_crates.rs
// Purpose:   grippo against the regex crate and the grok crate on the same rules and real lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Four grok rules and the stock spellings of three, each run by grippo, by the `regex` crate on the regex the rule expands to
//! (`captures`, and `captures_read` with reused locations), and by the `grok` crate on its own
//! pattern library, over real corpus lines: a hit, a miss that shares the rule's opening, and a
//! miss that shares nothing. The `_anchored` rules are `^%{NAME}$`, the one spelling grippo has
//! compiled code for.
//!
//! The binary is a counter, not a timer: `vs_crates ARM N` runs `N` records of one arm and
//! exits, so `scripts/bench_vs_crates.py` reads time, CPU time and instructions from the
//! difference between two run lengths. `vs_crates list` prints the arms and `vs_crates check`
//! compares every engine's captures on every line.
//!
//! Run with `cargo bench --bench vs_crates --features grok`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a bench rule that fails to build is a bench bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "a grok pattern names its captures in braces"
)]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::process::ExitCode;

use grippo::field::Edge;
use grippo::grok::{Dialect, Grok, Library, expand};
use grippo::parse::{FieldSink, FieldValue, Parsed, Parser, SinkMark};
use grippo_testkit::corpus;
use grok_crate::{Grok as GrokCrate, Pattern as GrokCratePattern};
use regex::{CaptureLocations, Regex};

/// The most lines a set keeps, taken evenly from what the corpus gives.
const SET_CAP: usize = 128;

/// The longest line a set keeps.
const LINE_CAP: usize = 2048;

/// The corpus file `(source, path)` pairs a rule reads, as the manifest names them.
type Files = &'static [(&'static str, &'static str)];

/// A grok rule and where its real lines come from.
struct Rule {
    name: &'static str,
    pattern: &'static str,
    /// Lines the rule takes.
    hits: Files,
    /// Lines that start like the rule and fail partway.
    late: Files,
    /// What of a corpus line the rule is run on. The stock spellings are anchored, so they see
    /// the line the way the stage before them leaves it.
    view: fn(&'static str) -> &'static str,
}

/// The whole line.
const fn whole(line: &'static str) -> &'static str {
    line
}

/// The line without a leading `<NN>` syslog priority, as a syslog stage hands it on.
fn without_priority(line: &'static str) -> &'static str {
    line.strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .filter(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .map_or(line, |(_, tail)| tail)
}

/// A Cisco ASA line from the text after its `%ASA-n-nnnnnn: ` tag, as `CISCO_TAGGED_SYSLOG`
/// leaves it.
fn asa_body(line: &'static str) -> &'static str {
    line.find("%ASA-")
        .and_then(|at| line[at..].split_once(": "))
        .map_or(line, |(_, body)| body)
}

const SYSLOG_FILES: Files = &[
    ("own-syslog", "3164/dovecot.log"),
    ("own-syslog", "3164/named.log"),
    ("own-syslog", "3164/postfix.log"),
    ("own-syslog", "3164/sshd.log"),
    ("own-syslog", "3164/system.log"),
    ("own-syslog", "3164/vsftpd.log"),
];

const ASA_FILES: Files = &[
    (
        "logtriage",
        "samples/cisco-asa/malicious/cisco_asa_attack.log",
    ),
    ("logtriage", "samples/cisco-asa/benign/cisco_asa_normal.log"),
];

const FORTIGATE_FILES: Files = &[
    ("logtriage", "samples/fortigate/benign/fortigate_normal.log"),
    (
        "logtriage",
        "samples/fortigate/malicious/fortigate_attack.log",
    ),
];

/// ASA and `FortiGate` lines open with a month and a day, then a year where the syslog rule
/// wants a time.
const SYSLOG_LATE: Files = &[
    (
        "logtriage",
        "samples/cisco-asa/malicious/cisco_asa_attack.log",
    ),
    ("logtriage", "samples/cisco-asa/benign/cisco_asa_normal.log"),
    ("logtriage", "samples/fortigate/benign/fortigate_normal.log"),
    (
        "logtriage",
        "samples/fortigate/malicious/fortigate_attack.log",
    ),
];

const ACCESS_FILES: Files = &[
    ("own-httpd", "access.log"),
    ("own-nginx", "access.log"),
    ("apache-http-logs", "w3af.txt"),
];

/// The common log format ends at the byte count, where the combined one goes on.
const ACCESS_LATE: Files = &[
    ("own-httpd", "access-common.log"),
    ("apache-http-logs", "acunetix.txt"),
    ("apache-http-logs", "netsparker.txt"),
];

const RULES: &[Rule] = &[
    Rule {
        name: "syslog",
        pattern: "%{SYSLOGLINE}",
        hits: SYSLOG_FILES,
        late: SYSLOG_LATE,
        view: whole,
    },
    Rule {
        name: "access",
        pattern: "%{COMBINEDAPACHELOG}",
        hits: ACCESS_FILES,
        late: ACCESS_LATE,
        view: whole,
    },
    Rule {
        name: "firewall",
        pattern: "%{CISCOFW106023}",
        hits: ASA_FILES,
        // Every other ASA message in the corpus.
        late: ASA_FILES,
        view: whole,
    },
    Rule {
        name: "kv",
        pattern: r#"srcip=%{IP:srcip} srcport=%{INT:srcport} dstip=%{IP:dstip} dstport=%{INT:dstport} proto=%{INT:proto} action="%{WORD:action}""#,
        hits: FORTIGATE_FILES,
        // The event and UTM lines carry a srcip= and no srcport=.
        late: FORTIGATE_FILES,
        view: whole,
    },
    // The stock spellings. Compiled code is keyed on `^%{NAME}$` alone, so these three run it
    // and the rules above run the step interpreter and the lazy DFA. The key=value rule has no
    // stock spelling.
    Rule {
        name: "syslog_anchored",
        pattern: "^%{SYSLOGLINE}$",
        hits: SYSLOG_FILES,
        late: SYSLOG_LATE,
        view: without_priority,
    },
    Rule {
        name: "access_anchored",
        pattern: "^%{COMBINEDAPACHELOG}$",
        hits: ACCESS_FILES,
        late: ACCESS_LATE,
        view: whole,
    },
    Rule {
        name: "firewall_anchored",
        pattern: "^%{CISCOFW106023}$",
        hits: ASA_FILES,
        late: ASA_FILES,
        view: asa_body,
    },
];

/// Real JSON lines, which share nothing with any rule.
const EARLY: Files = &[("own-nginx", "access.json")];

/// The three line sets an arm cycles through.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Hit,
    LateMiss,
    EarlyMiss,
}

impl Kind {
    const ALL: [Self; 3] = [Self::Hit, Self::LateMiss, Self::EarlyMiss];

    const fn name(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::LateMiss => "late_miss",
            Self::EarlyMiss => "early_miss",
        }
    }
}

/// How an arm's engine is built: the four a developer can reach for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Grippo,
    Regex,
    RegexReuse,
    GrokCrate,
}

impl Which {
    const ALL: [Self; 4] = [Self::Grippo, Self::Regex, Self::RegexReuse, Self::GrokCrate];

    const fn name(self) -> &'static str {
        match self {
            Self::Grippo => "grippo",
            Self::Regex => "regex",
            Self::RegexReuse => "regex_reuse",
            Self::GrokCrate => "grok_crate",
        }
    }
}

/// Counts the bytes of every field, so no engine pays to store them.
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

/// Keeps every field, for the check.
#[derive(Default)]
struct Collect(Vec<(String, Vec<u8>)>);

impl<'a> FieldSink<'a> for Collect {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0.push((name.to_owned(), value.bytes.to_vec()));
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(self.0.len())
    }
    fn rollback(&mut self, mark: SinkMark) {
        self.0.truncate(mark.0);
    }
}

/// One rule on one engine.
#[allow(
    clippy::large_enum_variant,
    reason = "one value lives a run, and a box would add a pointer read to grippo's arms alone"
)]
enum Engine {
    Grippo(Grok),
    Regex(Regex, Vec<(usize, String)>),
    RegexReuse(Regex, Vec<(usize, String)>, CaptureLocations),
    GrokCrate(GrokCratePattern),
}

impl Engine {
    /// The engine for `rule`, or why it can't take it.
    fn build(which: Which, rule: &Rule) -> Result<Self, String> {
        match which {
            Which::Grippo => Grok::builder(rule.name)
                .pattern(rule.pattern)
                .build()
                .map(Self::Grippo)
                .map_err(|e| e.to_string()),
            Which::Regex | Which::RegexReuse => {
                // The regex crate has no lookaround, so each field's is dropped, as the
                // grok bench does. They hold on every line timed here.
                let expanded = expand(rule.pattern, &Library::default(), Dialect::Rust)
                    .map_err(|e| e.to_string())?;
                let regex =
                    Regex::new(&Edge::relaxed(&expanded.regex)).map_err(|e| e.to_string())?;
                let groups: Vec<(usize, String)> = expanded
                    .captures
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        let name = format!("g{i}");
                        let at = regex.capture_names().position(|n| n == Some(&name));
                        (at.expect("a capture's group exists"), c.field.clone())
                    })
                    .collect();
                if which == Which::Regex {
                    Ok(Self::Regex(regex, groups))
                } else {
                    let locs = regex.capture_locations();
                    Ok(Self::RegexReuse(regex, groups, locs))
                }
            }
            Which::GrokCrate => GrokCrate::with_default_patterns()
                .compile(rule.pattern, true)
                .map(Self::GrokCrate)
                .map_err(|e| e.to_string()),
        }
    }

    /// The bytes of the fields one line gives, 0 for a miss.
    fn run(&mut self, line: &str) -> u64 {
        match self {
            Self::Grippo(grok) => {
                let mut out = Count::default();
                let parsed = grok.parse(line.as_bytes(), &mut out).unwrap();
                u64::from(parsed == Parsed::Done) * out.0
            }
            Self::Regex(regex, groups) => regex.captures(line).map_or(0, |caps| {
                groups
                    .iter()
                    .filter_map(|(at, _)| caps.get(*at))
                    .map(|m| m.len() as u64 + 1)
                    .sum()
            }),
            Self::RegexReuse(regex, groups, locs) => {
                if regex.captures_read(locs, line).is_none() {
                    return 0;
                }
                groups
                    .iter()
                    .filter_map(|(at, _)| locs.get(*at))
                    .map(|(s, e)| (e - s) as u64 + 1)
                    .sum()
            }
            Self::GrokCrate(pattern) => pattern
                .match_against(line)
                .map_or(0, |m| m.iter().map(|(_, v)| v.len() as u64 + 1).sum()),
        }
    }

    /// Every field of one line by name, or `None` for a miss.
    fn fields(&mut self, line: &str) -> Option<BTreeMap<String, Vec<u8>>> {
        match self {
            Self::Grippo(grok) => {
                let mut out = Collect::default();
                (grok.parse(line.as_bytes(), &mut out).unwrap() == Parsed::Done)
                    .then(|| out.0.into_iter().collect())
            }
            Self::Regex(regex, groups) => regex.captures(line).map(|caps| {
                groups
                    .iter()
                    .filter_map(|(at, name)| {
                        caps.get(*at)
                            .map(|m| (name.clone(), m.as_str().as_bytes().to_vec()))
                    })
                    .collect()
            }),
            Self::RegexReuse(regex, groups, locs) => regex.captures_read(locs, line).map(|_| {
                groups
                    .iter()
                    .filter_map(|(at, name)| {
                        locs.get(*at)
                            .map(|(s, e)| (name.clone(), line.as_bytes()[s..e].to_vec()))
                    })
                    .collect()
            }),
            Self::GrokCrate(pattern) => pattern.match_against(line).map(|m| {
                m.iter()
                    .map(|(k, v)| (k.to_owned(), v.as_bytes().to_vec()))
                    .collect()
            }),
        }
    }
}

/// The lines of `files` that hold UTF-8, fit [`LINE_CAP`] and that `keep` accepts. Past
/// [`SET_CAP`] lines each file gives its share of the cap, evenly spaced, so a large file
/// can't stand for the rest.
fn lines(
    files: Files,
    view: fn(&'static str) -> &'static str,
    mut keep: impl FnMut(&str) -> bool,
) -> Vec<&'static str> {
    let mut per_file: Vec<Vec<&'static str>> = Vec::new();
    for (source, path) in files {
        let bytes: &'static [u8] = Vec::leak(corpus::file_bytes(source, path));
        per_file.push(
            corpus::lines(bytes)
                .map(|(_, line)| line)
                .filter(|line| line.len() <= LINE_CAP)
                .filter_map(|line| std::str::from_utf8(line).ok())
                .map(view)
                .filter(|text| keep(text))
                .collect(),
        );
    }
    let total: usize = per_file.iter().map(Vec::len).sum();
    if total <= SET_CAP {
        return per_file.into_iter().flatten().collect();
    }
    let share = SET_CAP.div_ceil(per_file.len());
    per_file
        .into_iter()
        .flat_map(|file| {
            let step = file.len().div_ceil(share).max(1);
            file.into_iter().step_by(step)
        })
        .collect()
}

/// Whether grippo takes `line`: the answer the other engines are held to.
fn takes(grok: &Grok, line: &str) -> bool {
    grok.parse(line.as_bytes(), &mut Count::default()).unwrap() == Parsed::Done
}

/// The lines of one set for `rule`.
fn set(rule: &Rule, kind: Kind) -> Vec<&'static str> {
    let reference = Grok::builder(rule.name)
        .pattern(rule.pattern)
        .build()
        .unwrap();
    let files = match kind {
        Kind::Hit => rule.hits,
        Kind::LateMiss => rule.late,
        Kind::EarlyMiss => EARLY,
    };
    let out = lines(files, rule.view, |l| {
        takes(&reference, l) == (kind == Kind::Hit)
    });
    assert!(!out.is_empty(), "{} has no {} line", rule.name, kind.name());
    out
}

fn arm_name(rule: &Rule, which: Which, kind: Kind) -> String {
    format!("{}.{}.{}", rule.name, which.name(), kind.name())
}

fn list() {
    for rule in RULES {
        for which in Which::ALL {
            for kind in Kind::ALL {
                println!("{}", arm_name(rule, which, kind));
            }
        }
    }
}

/// Run `n` records of the arm `name`, and print what they summed to.
fn run(name: &str, n: usize) -> ExitCode {
    for rule in RULES {
        for which in Which::ALL {
            for kind in Kind::ALL {
                if arm_name(rule, which, kind) != name {
                    continue;
                }
                let lines = set(rule, kind);
                let mut engine = match Engine::build(which, rule) {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("{name}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let mut sum = 0_u64;
                for i in 0..n {
                    let line = black_box(lines[i % lines.len()]);
                    sum = sum.wrapping_add(black_box(engine.run(line)));
                }
                eprintln!("vs_crates {name} {n} {sum}");
                return ExitCode::SUCCESS;
            }
        }
    }
    eprintln!("vs_crates has no arm {name}, try `list`");
    ExitCode::FAILURE
}

/// Every engine on every line of every set: do they take and refuse the same lines, and write the
/// same fields? Prints one row per rule, engine and set, and the first lines that differ. An
/// engine that fails to build or differs on any line fails the check.
fn check() -> ExitCode {
    let mut clean = true;
    println!("rule\tengine\tset\tlines\tmean_bytes\ttook_same\tfields_same\tnote");
    for rule in RULES {
        let sets: Vec<(Kind, Vec<&str>)> = Kind::ALL.iter().map(|k| (*k, set(rule, *k))).collect();
        let mut grippo = Engine::build(Which::Grippo, rule).unwrap();
        let tier = match &grippo {
            Engine::Grippo(g) => format!("{:?}", g.tier()),
            _ => String::new(),
        };
        for which in Which::ALL {
            let mut engine = match Engine::build(which, rule) {
                Ok(e) => e,
                Err(e) => {
                    println!(
                        "{}\t{}\t-\t-\t-\t-\t-\tdoes not build: {e}",
                        rule.name,
                        which.name()
                    );
                    clean = false;
                    continue;
                }
            };
            for (kind, lines) in &sets {
                let (mut same_take, mut same_fields) = (0, 0);
                let mut shown = 0;
                for line in lines {
                    let want = grippo.fields(line);
                    let got = engine.fields(line);
                    same_take += usize::from(want.is_some() == got.is_some());
                    if want == got {
                        same_fields += 1;
                    } else if shown < 3 {
                        shown += 1;
                        println!(
                            "DIFF\t{}\t{}\t{}\t{line:?}\n\tgrippo {want:?}\n\tother  {got:?}",
                            rule.name,
                            which.name(),
                            kind.name()
                        );
                    }
                }
                let mean = lines.iter().map(|l| l.len()).sum::<usize>() / lines.len();
                let note = if which == Which::Grippo {
                    tier.as_str()
                } else {
                    ""
                };
                println!(
                    "{}\t{}\t{}\t{}\t{mean}\t{same_take}\t{same_fields}\t{note}",
                    rule.name,
                    which.name(),
                    kind.name(),
                    lines.len()
                );
                clean &= same_take == lines.len() && same_fields == lines.len();
            }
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
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["list"] => {
            list();
            ExitCode::SUCCESS
        }
        ["check"] => check(),
        [arm, n] if n.parse::<usize>().is_ok() => run(arm, n.parse().unwrap()),
        // `cargo bench` passes `--bench`, which has nothing to run here.
        ["--bench", ..] => {
            eprintln!("usage: vs_crates list | check | ARM N");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: vs_crates list | check | ARM N");
            ExitCode::FAILURE
        }
    }
}
