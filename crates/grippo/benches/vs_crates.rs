// Project:   grippo
// File:      crates/grippo/benches/vs_crates.rs
// Purpose:   grippo against the regex crate and the grok crate on the same rules and corpus lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Five grok rules and the stock spellings of three over real logs, each run by grippo, by the
//! `regex` crate on the regex the rule expands to (`captures`, and `captures_read` with reused
//! locations), and by the `grok` crate on its own pattern library. A line is a hit, a miss that
//! shares the rule's opening or a miss that shares nothing. The `_anchored` rules are
//! `^%{NAME}$`, the one spelling grippo has compiled code for.
//!
//! The binary is a counter, not a timer: `vs_crates ARM N` runs `N` records of one arm and
//! exits, so `scripts/bench_vs_crates.py` reads time, CPU time and instructions from the
//! difference between two run lengths. `vs_crates list` prints the arms and `vs_crates check`
//! compares every engine's captures on every line, after a count of the lines each rule takes of
//! each file it reads.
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

use std::collections::{BTreeMap, HashSet};
use std::hint::black_box;
use std::process::ExitCode;

use grippo::field::Edge;
use grippo::grok::{Dialect, Grok, Library, expand};
use grippo::parse::{FieldSink, FieldValue, Parsed, Parser, SinkMark};
use grippo_testkit::corpus;
use grok_crate::{Grok as GrokCrate, Pattern as GrokCratePattern};
use regex::{CaptureLocations, Regex};

/// The most lines a file gives a set, taken evenly from those that fit it.
const FILE_CAP: usize = 4_000;

/// The longest line a set keeps.
const LINE_CAP: usize = 2048;

/// The corpus file `(source, path)` pairs a rule reads, as the manifest names them.
type Files = &'static [(&'static str, &'static str)];

/// A grok rule and where its lines come from.
struct Rule {
    name: &'static str,
    pattern: &'static str,
    /// Lines the rule takes.
    hits: Files,
    /// Lines that start like the rule and fail partway, none for a rule that takes every line
    /// of its kind.
    late: Files,
    /// What of a corpus line the rule is run on. The stock spellings are anchored, so they see
    /// the line the way the stage before them leaves it.
    view: fn(&'static str) -> &'static str,
}

/// The whole line.
const fn whole(line: &'static str) -> &'static str {
    line
}

/// A Cisco ASA line from the text after its `%ASA-n-nnnnnn: ` tag, as `CISCO_TAGGED_SYSLOG`
/// leaves it.
fn asa_body(line: &'static str) -> &'static str {
    line.find("%ASA-")
        .and_then(|at| line[at..].split_once(": "))
        .map_or(line, |(_, body)| body)
}

/// Eight log files, each as rsyslog or syslogd wrote it.
const SYSLOG_FILES: Files = &[
    ("sotm34", "messages"),
    ("sotm34", "secure"),
    ("sotm34", "maillog"),
    ("zenodo-20001206-x", "auth.log"),
    ("zenodo-20001206-x", "syslog"),
    ("zenodo-20001206-y", "auth.log.4"),
    ("zenodo-20001206-y", "syslog.3"),
    ("secrepo", "auth.log.gz"),
];

const ASA_FILES: Files = &[("bots-v3", "cisco-asa-106023")];

/// Every other message of the same firewalls.
const ASA_LATE: Files = &[("bots-v3", "cisco-asa-other")];

const FORTIGATE_FILES: Files = &[("bots-v1", "fgt_traffic")];

const IPTABLES_FILES: Files = &[("sotm34", "iptablesyslog")];

const ACCESS_FILES: Files = &[
    ("zenodo-20001206-x", "web-access.log"),
    ("zenodo-20001206-y", "sub8.access_log"),
    ("zenodo-20001206-y", "sub14.access_log"),
    ("zenodo-20001206-y", "sub22.access_log"),
    ("sotm34", "access_log"),
];

/// The common log format ends at the byte count, where the combined one goes on.
const ACCESS_LATE: Files = &[("nasa-http", "NASA_access_log_Jul95.gz")];

const RULES: &[Rule] = &[
    Rule {
        name: "syslog",
        pattern: "%{SYSLOGLINE}",
        hits: SYSLOG_FILES,
        late: &[],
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
        late: ASA_LATE,
        view: whole,
    },
    Rule {
        name: "kv",
        pattern: r#"srcip=%{IP:srcip} srcport=%{INT:srcport} srcintf="%{DATA:srcintf}" dstip=%{IP:dstip} dstport=%{INT:dstport} dstintf="%{DATA:dstintf}""#,
        hits: FORTIGATE_FILES,
        // An interface with no quotes round it, or no port.
        late: FORTIGATE_FILES,
        view: whole,
    },
    Rule {
        name: "iptables",
        pattern: "IN=%{WORD:in} .*SRC=%{IP:src} DST=%{IP:dst} LEN=%{INT:len} .*PROTO=%{WORD:proto} SPT=%{INT:spt} DPT=%{INT:dpt}",
        hits: IPTABLES_FILES,
        // ICMP has no ports.
        late: IPTABLES_FILES,
        view: whole,
    },
    // The stock spellings. Compiled code is keyed on `^%{NAME}$` alone, so these three run it
    // and the rules above run the step interpreter and the lazy DFA. The key=value rule has no
    // stock spelling.
    Rule {
        name: "syslog_anchored",
        pattern: "^%{SYSLOGLINE}$",
        hits: SYSLOG_FILES,
        late: &[],
        view: whole,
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
        late: ASA_LATE,
        view: asa_body,
    },
];

/// Real JSON lines, which share nothing with any rule.
const EARLY: Files = &[("bots-v1", "suricata")];

/// The lines an arm cycles through.
struct Set {
    /// `hit`, `late_miss`, `early_miss`, or `hit@` and the one source it reads.
    name: String,
    files: Vec<(&'static str, &'static str)>,
    /// Whether the rule takes these lines or refuses them.
    hit: bool,
}

/// The sets of `rule`: its hits from every source mixed, its misses, and each source's hits where
/// it has more than one.
fn sets(rule: &Rule) -> Vec<Set> {
    let set = |name: &str, files: Files, hit| Set {
        name: name.to_owned(),
        files: files.to_vec(),
        hit,
    };
    let mut out = vec![
        set("hit", rule.hits, true),
        set("late_miss", rule.late, false),
        set("early_miss", EARLY, false),
    ];
    out.retain(|set| !set.files.is_empty());
    let mut by_source: Vec<(&str, Vec<_>)> = Vec::new();
    for file in rule.hits {
        match by_source.iter_mut().find(|(id, _)| *id == file.0) {
            Some((_, files)) => files.push(*file),
            None => by_source.push((file.0, vec![*file])),
        }
    }
    if by_source.len() > 1 {
        out.extend(by_source.into_iter().map(|(id, files)| Set {
            name: format!("hit@{id}"),
            files,
            hit: true,
        }));
    }
    out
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

/// The lines of `files` that hold UTF-8, fit [`LINE_CAP`] and that `keep` accepts, at most
/// [`FILE_CAP`] a file. They come mixed, so a run of any length reads every file.
fn lines(
    files: &[(&str, &str)],
    view: fn(&'static str) -> &'static str,
    mut keep: impl FnMut(&str) -> bool,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (source, path) in files {
        let bytes: &'static [u8] = Vec::leak(corpus::file_bytes(source, path));
        let file: Vec<&'static str> = corpus::lines(bytes)
            .map(|(_, line)| line)
            .filter(|line| line.len() <= LINE_CAP)
            .filter_map(|line| std::str::from_utf8(line).ok())
            .map(view)
            .filter(|text| keep(text))
            .collect();
        let step = file.len().div_ceil(FILE_CAP).max(1);
        out.extend(file.into_iter().step_by(step));
    }
    corpus::mix(&mut out);
    out
}

/// Whether grippo takes `line`: the answer the other engines are held to.
fn takes(grok: &Grok, line: &str) -> bool {
    grok.parse(line.as_bytes(), &mut Count::default()).unwrap() == Parsed::Done
}

/// The lines of `set` for `rule`.
fn lines_of(rule: &Rule, set: &Set) -> Vec<&'static str> {
    let reference = Grok::builder(rule.name)
        .pattern(rule.pattern)
        .build()
        .unwrap();
    let out = lines(&set.files, rule.view, |l| takes(&reference, l) == set.hit);
    assert!(!out.is_empty(), "{} has no {} line", rule.name, set.name);
    out
}

fn arm_name(rule: &Rule, which: Which, set: &Set) -> String {
    format!("{}.{}.{}", rule.name, which.name(), set.name)
}

fn list() {
    for rule in RULES {
        for which in Which::ALL {
            for set in sets(rule) {
                println!("{}", arm_name(rule, which, &set));
            }
        }
    }
}

/// Run `n` records of the arm `name`, and print what they summed to.
fn run(name: &str, n: usize) -> ExitCode {
    for rule in RULES {
        for which in Which::ALL {
            for set in sets(rule) {
                if arm_name(rule, which, &set) != name {
                    continue;
                }
                let lines = lines_of(rule, &set);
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

/// How many lines of each file `rule` takes, of all it holds.
fn coverage(rule: &Rule) {
    let grok = Grok::builder(rule.name)
        .pattern(rule.pattern)
        .build()
        .unwrap();
    for (source, path) in rule.hits {
        let bytes: &'static [u8] = Vec::leak(corpus::file_bytes(source, path));
        let held = corpus::lines(bytes).count();
        let took = corpus::lines(bytes)
            .filter_map(|(_, line)| std::str::from_utf8(line).ok())
            .filter(|line| takes(&grok, (rule.view)(line)))
            .count();
        println!("{}\t{source}/{path}\t{held}\t{took}", rule.name);
    }
}

/// Every engine on every line of every set: do they take and refuse the same lines, and write the
/// same fields? Prints one row per rule, engine and set, and the first lines that differ. An
/// engine that fails to build or differs on any line fails the check.
fn check() -> ExitCode {
    println!("rule\tfile\tlines\ttook");
    RULES.iter().for_each(coverage);
    let mut clean = true;
    println!("rule\tengine\tset\tlines\tmean_bytes\ttook_same\tfields_same\tnote\tdifferent_lines");
    for rule in RULES {
        let sets: Vec<(Set, Vec<&str>)> = sets(rule)
            .into_iter()
            .map(|set| {
                let lines = lines_of(rule, &set);
                (set, lines)
            })
            .collect();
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
            for (set, lines) in &sets {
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
                            set.name
                        );
                    }
                }
                let mean = lines.iter().map(|l| l.len()).sum::<usize>() / lines.len();
                let different = lines.iter().collect::<HashSet<_>>().len();
                let note = if which == Which::Grippo {
                    tier.as_str()
                } else {
                    ""
                };
                println!(
                    "{}\t{}\t{}\t{}\t{mean}\t{same_take}\t{same_fields}\t{note}\t{different}",
                    rule.name,
                    which.name(),
                    set.name,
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
