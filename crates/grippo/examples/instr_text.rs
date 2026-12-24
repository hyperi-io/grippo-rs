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

#[path = "common/answers.rs"]
mod answers;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use answers::Answers;
use grippo::domain::{Case, split};
use grippo::html::strip_html;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use serde_json::Value;

/// The table's rows whose input has no escape, as cells.
fn rows() -> impl Iterator<Item = Vec<&'static str>> {
    let table = include_str!("../../../tests/fixtures/parity/html_strip/elastic.tsv");
    let rows = table.lines().filter(|r| !r.starts_with('#')).skip(1);
    let cells = rows.map(|r| r.split('\t').collect::<Vec<_>>());
    cells.filter(|c| !c[0].contains('\\'))
}

fn pages() -> Vec<String> {
    rows().map(|cells| cells[0].to_owned()).collect()
}

/// Holds `strip_html` to the table: the consumer's output on a `same` row, else grippo's.
fn held_pages() {
    for (page, cells) in pages().iter().zip(rows()) {
        let want = cells[if cells[3] == "same" { 1 } else { 4 }];
        let got = strip_html(page)
            .replace('\\', r"\\")
            .replace('\t', r"\t")
            .replace('\n', r"\n")
            .replace('\r', r"\r");
        assert_eq!(got, want, "html-strip on {page:?}");
    }
}

/// Every part of each host's split.
const SPLITS: u64 = 0xfdfb_3204_e57e_cd6a;

fn held_hosts() {
    let mut answers = Answers::default();
    for name in hosts() {
        answers.add(format!("{:?}", split(&name, Case::Fold)).as_bytes());
    }
    answers.held("domain-split", SPLITS);
}

fn hosts() -> Vec<String> {
    let files = corpus::files("domain");
    let cases = files.filter_map(|(_, _, b)| serde_json::from_slice::<Vec<Value>>(&b).ok());
    let name = |c: Value| c["input"].as_str().map(String::from);
    cases.flatten().filter_map(name).collect()
}

fn arm(name: &'static str, held: fn(), inputs: fn() -> Vec<String>, read: fn(&str) -> u64) -> Arm {
    Arm::new(name, move || {
        held();
        let inputs = inputs();
        let iteration: Iteration = Box::new(move |i| read(&inputs[i % inputs.len()]));
        iteration
    })
}

fn main() -> ExitCode {
    let arms = vec![
        arm("html-strip", held_pages, pages, |page| {
            strip_html(page).len() as u64
        }),
        arm("domain-split", held_hosts, hosts, |name| {
            split(name, Case::Fold).map_or(0, |d| d.suffix.len() as u64)
        }),
    ];
    instr::run("instr_text", &arms)
}
