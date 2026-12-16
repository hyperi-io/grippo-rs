// Project:   grippo
// File:      crates/grippo/examples/instr_tokio.rs
// Purpose:   W3's parse and scrub, bare and through grippo::tokio::sized, for an instruction count
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The corpus's syslog lines through W3's `parse` and `scrub` steps, each
//! bare and through `sized`, which a record under its size calls in place:
//!
//! - `parse`: the `syslog` parser into a fresh `Fields` a record.
//! - `parse_sized`: the same through `sized(Work::Json, ..)`.
//! - `scrub`: then `Scrubber::bundled()` over the fields, in place.
//! - `scrub_sized`: the scrub through `sized(Work::Scrub, ..)`.
//!
//! Run `scripts/bench_optimised.py --instructions instr_tokio`. A sized arm
//! within 2% of its bare arm is the gate.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::format;
use grippo::parse::{Fields, ParsePlan, ParseStatus};
use grippo::scrub::Scrubber;
use grippo::tokio::{Work, sized};
use instr::{Arm, Iteration};

fn plan() -> ParsePlan {
    ParsePlan::from_chain("syslog", &format::Formats::stock()).unwrap()
}

/// The corpus's syslog lines the parser reads whole.
fn lines() -> &'static [Vec<u8>] {
    let plan = plan();
    let mut out = Vec::new();
    corpus::for_each_record("syslog", |r| {
        let mut fields = Fields::new();
        if plan.parse(r.bytes, &mut fields).status() == ParseStatus::Parsed {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(!out.is_empty(), "the corpus has no syslog line");
    Vec::leak(out)
}

/// The arms: whether it scrubs, and whether each step goes through `sized`.
const ARMS: [(&str, bool, bool); 4] = [
    ("parse", false, false),
    ("parse_sized", false, true),
    ("scrub", true, false),
    ("scrub_sized", true, true),
];

fn arm((name, scrubs, through_sized): (&'static str, bool, bool)) -> Arm {
    Arm::new(name, move || {
        let recs = lines();
        let plan = plan();
        let mut scratch = plan.scratch();
        let scrubber = scrubs.then(|| Scrubber::bundled().unwrap());
        let mut kept = scrubber.as_ref().map(|s| (s.scratch(), s.report()));
        let iteration: Iteration = Box::new(move |i: usize| {
            let line = &recs[i % recs.len()];
            let mut fields: Fields<'static> = Fields::new();
            if through_sized {
                sized(Work::Json, line.len(), || {
                    plan.parse_with(line, &mut scratch, &mut fields);
                });
            } else {
                plan.parse_with(line, &mut scratch, &mut fields);
            }
            let mut sum = fields.len() as u64;
            if let (Some(scrubber), Some((scrub_scratch, report))) = (&scrubber, &mut kept) {
                report.clear();
                let changed = if through_sized {
                    sized(Work::Scrub, line.len(), || {
                        scrubber.scrub_in_place_with(&mut fields, scrub_scratch, report)
                    })
                } else {
                    scrubber.scrub_in_place_with(&mut fields, scrub_scratch, report)
                };
                sum += u64::from(changed);
            }
            sum
        });
        iteration
    })
}

fn main() -> ExitCode {
    let arms: Vec<Arm> = ARMS.into_iter().map(arm).collect();
    instr::run("instr_tokio", &arms)
}
