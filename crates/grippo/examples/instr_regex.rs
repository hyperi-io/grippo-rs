// Project:   grippo
// File:      crates/grippo/examples/instr_regex.rs
// Purpose:   grippo::regex on short texts, for an instruction count
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One arm a pattern, a call, a text length and whether the text matches:
//! `find-kv-32-hit`. `new-kv` compiles the pattern and `cold-kv` compiles it
//! and makes one search. `-regex` on the end is the same on the regex crate.
//! `list` prints the few that [`held`] picks, and the rest run by name.

#![allow(
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;

use instr::{Arm, Iteration};

const LENS: [usize; 8] = [0, 1, 4, 8, 16, 32, 64, 256];

#[derive(Clone, Copy)]
enum At {
    Start,
    End,
}

/// A pattern, and how a text that matches it and one that doesn't are made.
#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    pattern: &'static str,
    /// Repeated to the length wanted. It never matches.
    filler: &'static str,
    /// What a text that matches holds, and where.
    hit: &'static str,
    at: At,
    /// What a text that doesn't match ends in.
    miss: &'static str,
}

const PROSE: &str = "lorem ipsum dolor sit amet ";

const fn case(name: &'static str, pattern: &'static str, hit: &'static str, at: At) -> Case {
    Case {
        name,
        pattern,
        filler: PROSE,
        hit,
        at,
        miss: "",
    }
}

const CASES: [Case; 15] = [
    case("byte", ",", ",", At::End),
    case("start-classes", "^[0-9]{4}-", "2026-", At::Start),
    Case {
        miss: " ",
        ..case("end-run", "[^ ]+$", "disk", At::End)
    },
    case("literal", "ERROR", "ERROR", At::End),
    case("folded", "(?i)error", "Error", At::End),
    case("set", "error|warn|fatal", "warn", At::End),
    case("set-group", "(error|warn|fatal):", "warn:", At::End),
    case("kv", r"(\w+)=(\d+)", "k=42", At::End),
    case("ipv4", r"\d{1,3}(?:\.\d{1,3}){3}", "10.0.0.1", At::End),
    case("date", r"^(\d{4})-(\d\d)-(\d\d)", "2026-12-22", At::Start),
    case("date-only", r"^\d{4}-\d\d-\d\d$", "2026-12-22", At::Start),
    case("folded-unicode", "(?i)disk", "Disk", At::End),
    // The space ends the filler's last word.
    case("word", r"\bfoo\b", " foo", At::End),
    Case {
        filler: "-- .. ",
        ..case("words", r"\w+", "disk", At::End)
    },
    case("empty", "x*", "", At::End),
];

const SET: [&str; 3] = ["ERROR", r"disk \w+", r"code=\d+"];

impl Case {
    /// A text of `len` bytes, `None` when what it must hold doesn't fit.
    fn text(&self, len: usize, hit: bool) -> Option<String> {
        let held = if hit { self.hit } else { self.miss };
        let fill = len.checked_sub(held.len())?;
        let filler: String = self.filler.chars().cycle().take(fill).collect();
        let text = match self.at {
            At::Start => format!("{held}{filler}"),
            At::End => format!("{filler}{held}"),
        };
        (regex::Regex::new(self.pattern).ok()?.is_match(&text) == hit).then_some(text)
    }
}

type Call<R> = fn(&R, &str) -> u64;

/// One crate's side of every arm.
struct Side<R> {
    suffix: &'static str,
    compile: fn(&str) -> R,
    calls: Vec<(&'static str, Call<R>)>,
    /// Every span, group, piece and replacement the calls read, which a sum
    /// could hide.
    answer: fn(&R, &str) -> String,
    /// Which of [`SET`] match, and the first of them on the `bytes` module.
    set: fn(String) -> Iteration,
    bytes: fn(String) -> Iteration,
}

/// The two crates share every name and no trait, so the calls are written once
/// for whichever `$krate` is.
macro_rules! side {
    ($krate:path, $suffix:literal) => {{
        use $krate as krate;
        Side::<krate::Regex> {
            suffix: $suffix,
            compile: |pattern| krate::Regex::new(pattern).expect("a pattern that compiles"),
            set: |hay| {
                let set = krate::RegexSet::new(SET).expect("patterns that compile");
                Box::new(move |_| {
                    let matched = set.matches(black_box(&hay));
                    matched.iter().map(|i| 1 << i).sum()
                })
            },
            bytes: |hay| {
                let re = krate::bytes::Regex::new(SET[0]).expect("a pattern that compiles");
                Box::new(move |_| {
                    let hay = black_box(hay.as_bytes());
                    re.find(hay).map_or(0, |m| m.end() as u64)
                })
            },
            answer: |re, hay| {
                let found: Vec<_> = re.find_iter(hay).map(|m| m.range()).collect();
                let groups: Vec<Vec<_>> = re
                    .captures_iter(hay)
                    .map(|c| c.iter().map(|g| g.map(|g| g.range())).collect())
                    .collect();
                let pieces: Vec<&str> = re.split(hay).collect();
                let gone = [re.replace_all(hay, "<gone>"), re.replace_all(hay, "<$0>")];
                format!("{found:?} {groups:?} {pieces:?} {gone:?}")
            },
            calls: vec![
                ("is-match", |re, hay| u64::from(re.is_match(hay))),
                ("find", |re, hay| re.find(hay).map_or(0, |m| m.end() as u64)),
                ("iter", |re, hay| {
                    re.find_iter(hay).map(|m| m.end() as u64).sum()
                }),
                ("count", |re, hay| re.find_iter(hay).count() as u64),
                ("captures", |re, hay| {
                    re.captures(hay).map_or(0, |c| c[0].len() as u64)
                }),
                ("captures-iter", |re, hay| {
                    re.captures_iter(hay).map(|c| c[0].len() as u64).sum()
                }),
                ("split", |re, hay| {
                    re.split(hay).map(|piece| piece.len() as u64).sum()
                }),
                ("replace-all", |re, hay| {
                    re.replace_all(hay, "<gone>").len() as u64
                }),
                ("replace-groups", |re, hay| {
                    re.replace_all(hay, "<$0>").len() as u64
                }),
            ],
        }
    }};
}

/// Whether an arm is one the speed gate counts: every call on one pattern with
/// a plan and on one without.
fn held(arm: &str) -> bool {
    let compile = arm.strip_prefix("new-");
    let search = ["-64-hit", "-64-miss"]
        .iter()
        .find_map(|end| arm.strip_suffix(end));
    let case = compile.or(search).unwrap_or_default();
    arm.starts_with("set-matches-")
        || arm.starts_with("bytes-find-")
        || case.ends_with("kv")
        || case.ends_with("set-group")
}

/// The [`held`] arms, or with `mode` those of the case it names.
fn arms(mode: Option<&str>) -> Vec<Arm> {
    let mut arms = Vec::new();
    let stock = side!(regex, "-regex");
    side!(grippo::regex, "").arms(mode, &stock, &mut arms);
    if mode.is_none() {
        arms.retain(|arm| held(&arm.name));
    } else {
        stock.arms(mode, &stock, &mut arms);
    }
    arms
}

impl<R: 'static> Side<R> {
    /// This crate's arms, each held to the answer `stock` gives.
    fn arms(&self, mode: Option<&str>, stock: &Side<regex::Regex>, arms: &mut Vec<Arm>) {
        if mode.is_some_and(|mode| mode.ends_with("-regex") == self.suffix.is_empty()) {
            return;
        }
        let (suffix, compile) = (self.suffix, self.compile);
        let (answer, stock_answer) = (self.answer, stock.answer);
        for (name, setup, theirs) in [
            ("set-matches", self.set, stock.set),
            ("bytes-find", self.bytes, stock.bytes),
        ] {
            for (end, held) in [("hit", "ERROR disk full code=5"), ("miss", "")] {
                arms.push(Arm::new(format!("{name}-{end}{suffix}"), move || {
                    let hay = format!("{PROSE}{held}");
                    let mut one = setup(hay.clone());
                    assert_eq!(one(0), theirs(hay)(0), "{name} on {held:?}");
                    one
                }));
            }
        }
        for case in CASES {
            if mode.is_some_and(|mode| !mode.contains(case.name)) {
                continue;
            }
            // A pattern held at both ends matches a text of its own length alone.
            let whole = (case.name == "date-only").then_some(case.hit.len());
            let lens = || LENS.into_iter().chain(whole);
            let hits = lens().any(|len| case.text(len, true).is_some());
            assert!(hits, "{} has no hit arm", case.name);
            for len in lens() {
                for hit in [true, false] {
                    let Some(text) = case.text(len, hit) else {
                        continue;
                    };
                    let end = if hit { "hit" } else { "miss" };
                    for (&(call, search), &(_, theirs)) in self.calls.iter().zip(&stock.calls) {
                        let text = text.clone();
                        arms.push(Arm::new(
                            format!("{call}-{}-{len}-{end}{suffix}", case.name),
                            move || {
                                let re = compile(case.pattern);
                                let text = text.clone();
                                let stock = regex::Regex::new(case.pattern)
                                    .expect("a pattern that compiles");
                                let want = theirs(&stock, &text);
                                assert_eq!(answer(&re, &text), stock_answer(&stock, &text));
                                // The first search builds the cache the others reuse too.
                                assert_eq!(search(&re, &text), want, "{call} {}", case.name);
                                Box::new(move |_| search(&re, black_box(&text)))
                            },
                        ));
                    }
                }
            }
            arms.push(Arm::new(format!("new-{}{suffix}", case.name), move || {
                Box::new(move |_| {
                    black_box(compile(black_box(case.pattern)));
                    0
                })
            }));
            let (find, theirs) = (self.calls[1].1, stock.calls[1].1);
            arms.push(Arm::new(format!("cold-{}{suffix}", case.name), move || {
                // A pattern that takes the whole text has no longer one that matches.
                let text = case
                    .text(PROSE.len() + case.hit.len(), true)
                    .unwrap_or_else(|| case.hit.to_owned());
                let stock = regex::Regex::new(case.pattern).expect("a pattern that compiles");
                assert!(stock.is_match(&text), "cold {}", case.name);
                assert_eq!(
                    find(&compile(case.pattern), &text),
                    theirs(&stock, &text),
                    "cold {}",
                    case.name
                );
                Box::new(move |_| find(&compile(black_box(case.pattern)), black_box(&text)))
            }));
        }
    }
}

fn main() -> ExitCode {
    instr::run_lazy("instr_regex", arms)
}
