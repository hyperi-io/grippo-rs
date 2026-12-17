// Project:   grippo
// File:      crates/grippo/examples/instr_text.rs
// Purpose:   The HTML stripper and the domain splitter over real inputs, in instructions
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads one input:
//!
//! - `html-strip`: `strip_html` on a row of the Elastic `html_strip` parity table, the rows
//!   with no escape in them.
//! - `domain-split`: `domain::split`, case folded, on an input name of the web-platform-tests IDNA
//!   data.
//!
//! Run `instr_text html-strip 200000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_text --features html,domain`.

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::domain::{Case, split};
use grippo::html::strip_html;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use serde_json::Value;

fn pages() -> Vec<String> {
    let table = include_str!("../../../tests/fixtures/parity/html_strip/elastic.tsv");
    let rows = table.lines().filter(|r| !r.starts_with('#')).skip(1);
    let cells = rows.filter_map(|r| r.split('\t').next());
    let plain = cells.filter(|c| !c.contains('\\'));
    plain.map(String::from).collect()
}

fn hosts() -> Vec<String> {
    let files = corpus::files("domain");
    let cases = files.filter_map(|(_, _, b)| serde_json::from_slice::<Vec<Value>>(&b).ok());
    let name = |c: Value| c["input"].as_str().map(String::from);
    cases.flatten().filter_map(name).collect()
}

fn arm(name: &'static str, inputs: fn() -> Vec<String>, read: fn(&str) -> u64) -> Arm {
    Arm::new(name, move || {
        let inputs = inputs();
        let iteration: Iteration = Box::new(move |i| read(&inputs[i % inputs.len()]));
        iteration
    })
}

fn main() -> ExitCode {
    let arms = vec![
        arm("html-strip", pages, |page| strip_html(page).len() as u64),
        arm("domain-split", hosts, |name| {
            split(name, Case::Fold).map_or(0, |d| d.suffix.len() as u64)
        }),
    ];
    instr::run("instr_text", &arms)
}
