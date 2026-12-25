// Project:   grippo
// File:      crates/grippo/examples/instr_time.rs
// Purpose:   Timestamps against the crates a developer would use: instructions a call, per row and arm
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each row of `benches/common/time_rows.rs` is a set of real stamps and the arms that read
//! them: grippo's reader for the row, and the crates a developer would otherwise reach for. An
//! arm is named `row/arm`, and every arm of a row reads the same sample slice.
//!
//! `<row>@mixed` and `<row>@<source>` are the row on every stamp of its form in the
//! real logs `scripts/corpus_fetch.py` fetches. `list` and `check` leave them out where the
//! logs aren't fetched.
//!
//! An arm's setup holds its whole row to jiff's instant on every sample before a call is
//! counted, so an arm that reads a stamp differently stops the run. `instr_time check` prints
//! each row, the grippo reader it runs and which arms agree.
//!
//! Run `scripts/bench_optimised.py instr_time --instructions --features time-tz`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

use std::process::ExitCode;
use std::rc::Rc;

#[path = "common/instr.rs"]
mod instr;
#[path = "../benches/common/time_rows.rs"]
mod rows;

use grippo_testkit::corpus;
use instr::{Arm, Iteration};

/// The rows real logs hold stamps for, the kinds of log that do and where a line has one.
const REAL: [(&str, &[&str], &str); 3] = [
    ("clf", &["real-access"], r"\[([^\]]+)\]"),
    (
        "syslog_noyear",
        &["real-syslog", "real-firewall"],
        r"^(\w{3} [ \d]\d \d\d:\d\d:\d\d) ",
    ),
    (
        "iso_z",
        &["real-json", "real-syslog"],
        r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)",
    ),
];

/// The stamp `form` reads out of each line of `tags`, or of one source's.
fn stamps(tags: &[&str], form: &str, source: Option<&str>) -> Vec<&'static str> {
    let form = regex::Regex::new(form).unwrap();
    let mut out = Vec::new();
    for tag in tags {
        corpus::for_each_record(tag, |r| {
            let ours = source.is_none_or(|id| id == r.source);
            if let Some(line) = std::str::from_utf8(r.bytes).ok().filter(|_| ours)
                && let Some(found) = form.captures(line)
            {
                out.push(found[1].to_owned());
            }
        });
    }
    let mut out = out.into_iter().map(|s| &*s.leak()).collect();
    corpus::mix(&mut out);
    out
}

/// The real rows `mode` names, or all of them: each source's stamps, then every source's.
fn real_rows(mode: Option<&str>) -> Vec<rows::Row> {
    let mut out = Vec::new();
    for (name, tags, form) in REAL {
        if mode.is_none() && !corpus::fetched(tags) {
            continue;
        }
        let mut sources: Vec<&str> = tags.iter().flat_map(|tag| corpus::sources(tag)).collect();
        sources.sort_unstable();
        sources.dedup();
        sources.push("mixed");
        for source in sources {
            let full = format!("{name}@{source}");
            if mode.is_some_and(|m| m.split_once('/').map_or(m, |(row, _)| row) != full) {
                continue;
            }
            let samples = stamps(tags, form, Some(source).filter(|&s| s != "mixed"));
            if samples.is_empty() {
                continue;
            }
            let mut row = rows::rows_for(rows::Want::Row(name)).pop().unwrap();
            row.name = full.leak();
            eprintln!("{}: {} lines", row.name, samples.len());
            row.samples = samples.leak();
            out.push(row);
        }
    }
    out
}

/// The arms of every row, or where `mode` names an arm, of its row alone.
fn arms(mode: Option<&str>) -> Vec<Arm> {
    let want = mode.map_or(rows::Want::All, |mode| {
        rows::Want::Row(mode.split_once('/').map_or(mode, |(row, _)| row))
    });
    let mut arms = Vec::new();
    for row in rows::rows_for(want).into_iter().chain(real_rows(mode)) {
        let row = Rc::new(row);
        for index in 0..row.arms.len() {
            let name = format!("{}/{}", row.name, row.arms[index].name);
            let row = Rc::clone(&row);
            arms.push(Arm::new(name, move || {
                rows::assert_row(&row);
                let mut call = row.arms[index].make();
                let (row, len) = (Rc::clone(&row), row.samples.len());
                let iteration: Iteration = Box::new(move |i: usize| {
                    let k = i % len;
                    rows::digest(call(row.samples[k], k))
                });
                iteration
            }));
        }
    }
    arms
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("check") {
        // The arms named `-abort` read as this build does where it is `abort`.
        println!(
            "panic {}",
            if cfg!(panic = "abort") {
                "abort"
            } else {
                "unwind"
            }
        );
        let mut all = rows::rows();
        all.extend(real_rows(None));
        return if rows::report(&all) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    instr::run_lazy("instr_time", arms)
}
