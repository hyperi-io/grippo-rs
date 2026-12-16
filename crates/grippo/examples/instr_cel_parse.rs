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

#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;

use grippo::expr::{Fallback, Options, Program};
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

fn grippo(name: &'static str, fallback: Fallback, read_span: bool) -> Arm {
    Arm::new(name, move || -> Iteration {
        let lines = lines();
        let options = Options::default()
            .with_allow_regex(true)
            .with_fallback(fallback);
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
