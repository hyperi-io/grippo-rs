// Project:   grippo
// File:      crates/grippo/examples/instr_text.rs
// Purpose:   The HTML stripper and the domain splitter over real inputs, in instructions
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads one input:
//!
//! - `html-strip`: `strip_html` on one of four whole pages, 2 KB to 12 KB: three chapters of a
//!   novel and a script test page from web-platform-tests.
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

const PAGES: [(&str, &str); 4] = [
    (
        "standardebooks-pride-and-prejudice",
        "src/epub/text/chapter-1.xhtml",
    ),
    (
        "standardebooks-pride-and-prejudice",
        "src/epub/text/chapter-2.xhtml",
    ),
    (
        "standardebooks-pride-and-prejudice",
        "src/epub/text/chapter-3.xhtml",
    ),
    (
        "wpt-url",
        "html/semantics/forms/constraints/form-validation-validity-typeMismatch.html",
    ),
];

fn pages() -> Vec<String> {
    let page = |(source, path)| String::from_utf8_lossy(&corpus::file_bytes(source, path)).into();
    PAGES.map(page).into()
}

/// Every page's text.
const TEXTS: u64 = 0x47f6_4cb2_092f_3110;

/// A page's words as roxmltree reads its text. The page that isn't XML shows its title alone.
fn words(page: &str) -> Vec<String> {
    let split = |text: &str| text.split_whitespace().map(str::to_owned).collect();
    roxmltree::Document::parse(page).map_or_else(
        |_| split("The constraint validation API Test: element.validity.typeMismatch"),
        |page| {
            let texts = page.descendants().filter(roxmltree::Node::is_text);
            split(&texts.filter_map(|n| n.text()).collect::<String>())
        },
    )
}

fn held_pages() {
    let mut answers = Answers::default();
    for page in pages() {
        let text = strip_html(&page);
        assert!(text.split_whitespace().eq(words(&page)), "{text}");
        answers.add(text.as_bytes());
    }
    answers.held("html-strip", TEXTS);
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
