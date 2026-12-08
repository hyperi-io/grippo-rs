// Project:   grippo
// File:      crates/grippo/examples/instr_detect.rs
// Purpose:   The cost of detecting a syslog message's format, on messages that are plain text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The corpus's syslog lines whose message no other format takes, through the
//! bare `syslog` chain with body detection off and on:
//!
//! - `off`: `detect_bodies: false`, the syslog parser alone.
//! - `on`: the default, the message tried against the detectable formats.
//!
//! The owner's gate is `on` within 5% of `off`. Run `instr_detect on 200000`
//! under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_detect`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

use grippo_testkit::corpus;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::format;
use grippo::parse::{Fields, ParseConfig, ParsePlan, ParseStatus};
use instr::{Arm, Iteration};

fn plan(detect_bodies: bool) -> ParsePlan {
    let mut config = ParseConfig::from_chain("syslog").unwrap();
    config.detect_bodies = detect_bodies;
    ParsePlan::compile(&config, &format::Formats::stock()).unwrap()
}

/// The syslog lines that parse as syslog alone, with detection on.
fn lines() -> &'static [Vec<u8>] {
    let plan = plan(true);
    let mut out = Vec::new();
    corpus::for_each_record("syslog", |r| {
        let mut fields = Fields::new();
        let outcome = plan.parse(r.bytes, &mut fields);
        if outcome.status == ParseStatus::Parsed && outcome.layers == 1 {
            out.push(r.bytes.to_vec());
        }
    });
    assert!(!out.is_empty(), "the corpus has no plain syslog line");
    Vec::leak(out)
}

const ARMS: [&str; 2] = ["off", "on"];

fn arm(level: usize) -> Arm {
    Arm::new(ARMS[level], move || {
        let recs = lines();
        let plan = plan(level == 1);
        let mut scratch = plan.scratch();
        let iteration: Iteration = Box::new(move |i: usize| {
            let mut fields: Fields<'_> = Fields::new();
            plan.parse_with(&recs[i % recs.len()], &mut scratch, &mut fields);
            fields.len() as u64
        });
        iteration
    })
}

fn main() -> ExitCode {
    let arms: Vec<Arm> = (0..ARMS.len()).map(arm).collect();
    instr::run("instr_detect", &arms)
}
