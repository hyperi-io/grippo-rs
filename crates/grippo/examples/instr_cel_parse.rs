// Project:   grippo
// File:      crates/grippo/examples/instr_cel_parse.rs
// Purpose:   Compiling the CEL conformance lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration compiles every line of the CEL conformance corpus.
//!
//! - `grippo`: `Program::compile_with` under `Fallback::Cel`.
//! - `refuse`: the same under `Fallback::Refuse`, each refusal left unread.
//! - `refuse-span`: `refuse` reading each refusal's span, which runs cel's
//!   parser for the diagnostic.
//! - `cel`: `cel::Program::compile`, cel's ANTLR parser.
//!
//! One iteration is 2,609 compiles, so give it a small `--n`:
//! `scripts/bench_optimised.py instr_cel_parse --instructions --features expr-cel --n 5`,
//! with `expr-cel-pratt` added for the environment's Pratt parser.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/answers.rs"]
mod answers;
#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;

use answers::Answers;
use grippo::expr::{Fallback, Options, Outcome, Program};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

fn lines() -> Vec<String> {
    let mut out = Vec::new();
    corpus::for_each_record("cel", |r| {
        if let Ok(text) = std::str::from_utf8(r.bytes) {
            out.push(text.to_owned());
        }
    });
    out
}

fn options(fallback: Fallback) -> Options {
    Options::default()
        .with_allow_regex(true)
        .with_fallback(fallback)
}

/// Grippo's answer to each line cel gives no bool, and each refusal with its span. Cel
/// errors or can't compile those lines, so it can't judge them.
const REST: [(Fallback, u64); 2] = [
    (Fallback::Cel, 0x5cbb_8991_93a1_3b8c),
    (Fallback::Refuse, 0x6f50_472d_ee8c_286f),
];

/// Holds what each line compiles to: its answer on an empty record to cel's bool where cel
/// gives one, and the rest to a frozen figure.
fn held(name: &str, fallback: Fallback) {
    let options = options(fallback);
    let (mut rest, mut differ) = (Answers::default(), Vec::new());
    for text in lines() {
        let cel = cel::Program::compile(&text).ok();
        let theirs = cel.and_then(|p| match p.execute(&cel::Context::default()) {
            Ok(cel::Value::Bool(b)) => Some(b),
            _ => None,
        });
        match Program::compile_with(&text, &options) {
            Ok(program) => {
                let ours = program.eval(b"{}");
                match theirs {
                    Some(true) if ours == Outcome::True => {}
                    Some(false) if ours == Outcome::False => {}
                    Some(b) => differ.push(format!("{text:?}: grippo {ours:?}, cel {b}")),
                    None => rest.add(format!("{text} {ours:?}").as_bytes()),
                }
            }
            Err(e) => {
                rest.add(format!("{text} {:?}", e.span()).as_bytes());
                if fallback == Fallback::Cel && theirs.is_some() {
                    differ.push(format!("{text:?}: grippo refuses it, cel {theirs:?}"));
                }
            }
        }
    }
    assert!(
        differ.is_empty(),
        "{name}: {} lines differ from cel, such as {:?}",
        differ.len(),
        &differ[..differ.len().min(5)]
    );
    let want = REST.iter().find(|(f, _)| *f == fallback);
    rest.held(name, want.map_or(0, |&(_, figure)| figure));
}

fn grippo(name: &'static str, fallback: Fallback, read_span: bool) -> Arm {
    Arm::new(name, move || -> Iteration {
        held(name, fallback);
        let lines = lines();
        let options = options(fallback);
        Box::new(move |_| {
            let mut compiled = 0;
            for text in &lines {
                match Program::compile_with(black_box(text), &options) {
                    Ok(p) => {
                        black_box(p);
                        compiled += 1;
                    }
                    Err(e) if read_span => {
                        black_box(e.span());
                    }
                    Err(e) => {
                        black_box(e);
                    }
                }
            }
            compiled
        })
    })
}

fn main() -> ExitCode {
    instr::run(
        "instr_cel_parse",
        &[
            grippo("grippo", Fallback::Cel, true),
            grippo("refuse", Fallback::Refuse, false),
            grippo("refuse-span", Fallback::Refuse, true),
            Arm::new("cel", || -> Iteration {
                held("cel", Fallback::Cel);
                let lines = lines();
                Box::new(move |_| {
                    let compiled = lines
                        .iter()
                        .filter(|t| black_box(cel::Program::compile(black_box(t))).is_ok())
                        .count();
                    compiled as u64
                })
            }),
        ],
    )
}
