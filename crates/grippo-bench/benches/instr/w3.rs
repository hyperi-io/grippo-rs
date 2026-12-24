// Project:   grippo
// File:      crates/grippo-bench/benches/instr/w3.rs
// Purpose:   W3, a receiver: frame, syslog, a 1,008-row literal set, five has() rules, scrub defaults
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The corpus's syslog lines through what a receiver runs on each record, each
//! arm adding a step to the last:
//!
//! - `frame`: the line cut from a stream at its LF.
//! - `parse`: then the `syslog` parser, into a reused `Fields`.
//! - `literals`: then the message against a set of 1,008 literals, the words of
//!   other corpus sources, so a hit is the exception.
//! - `has`: then five `has()` rules over the fields.
//! - `scrub`: then `Scrubber::bundled()` over the fields, in place.
//!
//! And `scrub-coloured`, A/B against `scrub`: the same steps on the same lines,
//! each message opening with a level and target in terminal colour codes.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::time::Instant;

use grippo::expr::{Options, ProgramSet};
use grippo::format;
use grippo::framing::{FrameState, FramingConfig, StreamConfig};
use grippo::parse::{Fields, ParseConfig, ParsePlan, ParseStatus};
use grippo::scrub::Scrubber;
use grippo::strmatch::StrMatcherSet;
use grippo_testkit::corpus;

use crate::sizes;
use bench_harness::{Arm, select};

const LITERALS: usize = 1008;

fn plan(framed: bool) -> ParsePlan {
    let mut config = ParseConfig::from_chain("syslog").unwrap();
    if framed {
        config.framing = FramingConfig::Stream(StreamConfig::default());
    }
    ParsePlan::compile(&config, &format::Formats::stock()).unwrap()
}

/// The level and target tracing-subscriber writes in colour before a message.
pub const COLOURED: &[u8] = b"\x1b[32m INFO\x1b[0m \x1b[2mapp::serve\x1b[0m\x1b[2m:\x1b[0m ";

/// The corpus's syslog lines the parser reads whole, each ending in the LF a
/// stream holds between records. A `coloured` line's message, where it ends the
/// line, opens with [`COLOURED`], as an app logging to a terminal writes it. A line that is
/// syslog only for the nested format its message opens with stays plain.
pub fn lines(coloured: bool) -> &'static [Vec<u8>] {
    let plan = plan(false);
    sizes::pick(&["syslog"], [1_123, 34], |record| {
        let read = |line: &[u8]| {
            let mut fields = Fields::new();
            let status = plan.parse(line, &mut fields).status();
            let message = fields.get("message").map(|m| m.bytes.to_vec());
            (status == ParseStatus::Parsed).then(|| message.unwrap_or_default())
        };
        let message = read(record)?;
        let mut line = record.to_vec();
        if coloured && !message.is_empty() && record.ends_with(&message) {
            let at = line.len() - message.len();
            line.splice(at..at, COLOURED.iter().copied());
            if read(&line).is_none() {
                line = record.to_vec();
            }
        }
        line.push(b'\n');
        Some(line)
    })
}

/// `LITERALS` words from corpus sources that aren't syslog, spread evenly over
/// the sorted distinct words.
pub fn literals() -> Vec<String> {
    let mut words = BTreeSet::new();
    corpus::for_each_record("mixed", |r| {
        let text = String::from_utf8_lossy(r.bytes);
        for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
            if (6..=24).contains(&word.len()) {
                words.insert(word.to_owned());
            }
        }
    });
    assert!(
        words.len() >= LITERALS,
        "{} words in the corpus",
        words.len()
    );
    let step = words.len() / LITERALS;
    words
        .into_iter()
        .step_by(step)
        .take(LITERALS)
        .map(|w| {
            select(w.as_bytes());
            regex::escape(&w)
        })
        .collect()
}

/// The five rules of `has`.
const RULES: [&str; 5] = [
    "has(appname)",
    "has(procid)",
    "has(msgid)",
    "has(hostname)",
    "has(message)",
];

/// The arms, each adding a step to the last.
const ARMS: [&str; 5] = ["frame", "parse", "literals", "has", "scrub"];

/// Each step's machinery is built for the arms that run it only, since compiling
/// it varies by a few instructions in a million and would blur the arms before it.
fn arm(level: usize, name: &str, coloured: bool) -> Arm {
    sizes::batch("W3", name, move || {
        let recs = lines(coloured);
        let plan = plan(true);
        let now = Instant::now();
        let set = (level >= 2).then(|| StrMatcherSet::new(literals()).unwrap());
        let rules = (level >= 3).then(|| {
            let options = Options::default().with_root_presence(true);
            let rules = ProgramSet::compile(&RULES, &options).unwrap();
            assert!(rules.refused().is_empty(), "{:?}", rules.refused());
            rules
        });
        let scrubber = (level >= 4).then(|| Scrubber::bundled().unwrap());
        // The frame state, frames and scratch each line reuses, and what the steps made of the last.
        let seen = (
            (FrameState::default(), Vec::new(), plan.scratch()),
            (Fields::new(), false, Vec::new()),
            scrubber.as_ref().map(|s| (s.scratch(), s.report())),
        );
        sizes::pass(
            recs.len(),
            seen,
            move |seen, i| {
                let ((state, frames, scratch), (fields, literal, matched), kept) = seen;
                frames.clear();
                plan.frame(&recs[i], state, now, frames).unwrap();
                let mut sum = frames.len() as u64;
                for frame in &*frames {
                    let Cow::Borrowed(bytes) = &frame.bytes else {
                        panic!(
                            "an owned frame: each line arrives whole, so the stream holds none back"
                        );
                    };
                    if level == 0 {
                        continue;
                    }
                    *fields = std::mem::take(fields).close().open(bytes);
                    plan.parse_with(bytes, scratch, fields);
                    sum += fields.len() as u64;
                    if let Some(set) = &set {
                        let message = fields.get("message");
                        let text = message.as_ref().map_or(&[][..], |m| &*m.bytes);
                        *literal = set.is_match(text);
                        sum += u64::from(*literal);
                    }
                    if let Some(rules) = &rules {
                        rules.matching_record(&*fields, matched);
                        sum += matched.len() as u64;
                    }
                    if let (Some(scrubber), Some((scratch, report))) = (&scrubber, &mut *kept) {
                        report.clear();
                        sum += u64::from(scrubber.scrub_in_place_with(fields, scratch, report));
                    }
                }
                sum
            },
            |(reused, made, _), _, shown| {
                for frame in &reused.1 {
                    shown.text(&frame.bytes);
                }
                shown.fields(&made.0);
                shown.text(format!("{} {:?}", made.1, made.2));
            },
        )
    })
}

/// Each step added to the last, then `scrub` again on the coloured lines.
#[must_use]
pub fn arms() -> Vec<Arm> {
    let mut out: Vec<Arm> = (0..ARMS.len())
        .map(|level| arm(level, ARMS[level], false))
        .collect();
    out.push(arm(ARMS.len() - 1, "scrub-coloured", true));
    out
}
