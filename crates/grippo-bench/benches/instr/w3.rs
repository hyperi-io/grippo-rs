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
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::time::Instant;

use grippo::expr::{Options, ProgramSet};
use grippo::format;
use grippo::framing::{FrameState, FramingConfig, StreamConfig};
use grippo::parse::{FieldBuffers, Fields, ParseConfig, ParsePlan, ParseStatus};
use grippo::scrub::Scrubber;
use grippo::strmatch::StrMatcherSet;
use grippo_testkit::corpus;

use crate::sizes;
use bench_harness::{Arm, declare_reset, declare_state, digest_of, select};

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
/// line, opens with [`COLOURED`], as an app logging to a terminal writes it.
fn lines(coloured: bool) -> &'static [Vec<u8>] {
    let plan = plan(false);
    let mut out = Vec::new();
    corpus::for_each_record("syslog", |r| {
        let mut fields = Fields::new();
        if plan.parse(r.bytes, &mut fields).status() == ParseStatus::Parsed {
            let mut line = r.bytes.to_vec();
            if coloured
                && let Some(message) = fields.get("message")
                && !message.bytes.is_empty()
                && r.bytes.ends_with(&message.bytes)
            {
                let at = line.len() - message.bytes.len();
                line.splice(at..at, COLOURED.iter().copied());
            }
            select(&line);
            line.push(b'\n');
            out.push(line);
        }
    });
    assert!(!out.is_empty(), "the corpus has no syslog line");
    Vec::leak(out)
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

/// The arms, each adding a step to the last.
const ARMS: [&str; 5] = ["frame", "parse", "literals", "has", "scrub"];

/// Each step's machinery is built for the arms that run it only, since compiling
/// it varies by a few instructions in a million and would blur the arms before it.
fn arm(level: usize, name: &str, coloured: bool) -> Arm {
    sizes::batch("W3", name, move || {
        let recs = lines(coloured);
        let plan = plan(true);
        let state = Rc::new(RefCell::new(FrameState::default()));
        let view = Rc::clone(&state);
        declare_state(move || digest_of(format!("{:?}", view.borrow()).as_bytes()));
        let rewind = Rc::clone(&state);
        declare_reset(move || *rewind.borrow_mut() = FrameState::default());
        let mut scratch = plan.scratch();
        let now = Instant::now();
        let set = (level >= 2).then(|| StrMatcherSet::new(literals()).unwrap());
        let rules = (level >= 3).then(|| {
            let mut options = Options::default();
            options.root_presence = true;
            let rules = ProgramSet::compile(
                &[
                    "has(appname)",
                    "has(procid)",
                    "has(msgid)",
                    "has(hostname)",
                    "has(message)",
                ],
                &options,
            )
            .unwrap();
            assert!(rules.refused().is_empty(), "{:?}", rules.refused());
            rules
        });
        let scrubber = (level >= 4).then(|| Scrubber::bundled().unwrap());
        let mut kept = scrubber.as_ref().map(|s| (s.scratch(), s.report()));
        let mut frames = Vec::new();
        let mut matched = Vec::new();
        let mut buffers = FieldBuffers::new();
        sizes::pass(recs.len(), move |i| {
            frames.clear();
            plan.frame(&recs[i], &mut state.borrow_mut(), now, &mut frames)
                .unwrap();
            let mut sum = frames.len() as u64;
            for frame in &frames {
                let Cow::Borrowed(bytes) = &frame.bytes else {
                    panic!(
                        "an owned frame: each line arrives whole, so the stream holds none back"
                    );
                };
                if level == 0 {
                    continue;
                }
                let mut fields: Fields<'static> = std::mem::take(&mut buffers).open(bytes);
                plan.parse_with(bytes, &mut scratch, &mut fields);
                sum += fields.len() as u64;
                if let Some(set) = &set {
                    let message = fields.get("message");
                    let text = message.as_ref().map_or(&[][..], |m| &*m.bytes);
                    sum += u64::from(set.is_match(text));
                }
                if let Some(rules) = &rules {
                    rules.matching_record(&fields, &mut matched);
                    sum += matched.len() as u64;
                }
                if let (Some(scrubber), Some((scratch, report))) = (&scrubber, &mut kept) {
                    report.clear();
                    sum += u64::from(scrubber.scrub_in_place_with(&mut fields, scratch, report));
                }
                buffers = fields.close();
            }
            sum
        })
    })
    .interference_sensitive(false)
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
