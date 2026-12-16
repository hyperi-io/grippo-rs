// Project:   grippo
// File:      crates/grippo/examples/instr_cri.rs
// Purpose:   The CRI reader over container log lines, instructions a line
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads one line with `Cri::parse` into a sink that sums the value bytes:
//!
//! - `full`: `F` lines, a JSON record or plain text after the marker.
//! - `partial`: `P` lines and lines with tags after the flag.
//! - `miss`: lines that open with a timestamp and aren't CRI.
//!
//! No corpus holds CRI lines, so they are built here, as `benches/framing.rs` builds its own.
//! Run `scripts/bench_optimised.py --instructions instr_cri --features format-cri`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use count::Count;
use grippo::format::cri::Cri;
use grippo::parse::{Parsed, Parser};
use instr::{Arm, Iteration};

/// 64 lines of `kind`, each with its own clock and body.
fn lines(kind: &str) -> Vec<Vec<u8>> {
    (0..64)
        .map(|n| {
            let clock = format!("2026-11-30T21:{:02}:{:02}.{:09}Z", n % 60, n / 2, n * 7919);
            let line = match kind {
                "full" if n % 2 == 0 => format!(
                    r#"{clock} stdout F {{"level":"info","msg":"request {n} served","status":200}}"#
                ),
                "full" => format!("{clock} stderr F worker {n} finished in {} ms", n * 13),
                "partial" if n % 2 == 0 => format!("{clock} stdout P chunk {n} of a long line"),
                "partial" => format!("{clock} stdout F:t{n}:tail line {n} with tags"),
                _ => format!("{clock} INFO worker {n} started"),
            };
            line.into_bytes()
        })
        .collect()
}

fn arms() -> Vec<Arm> {
    ["full", "partial", "miss"]
        .into_iter()
        .map(|kind| {
            Arm::new(kind, move || -> Iteration {
                let lines = lines(kind);
                let parser = Cri::new();
                let read = parser.parse(&lines[0], &mut Count::default()).unwrap();
                assert_eq!(kind == "miss", read == Parsed::NoMatch, "{kind}");
                Box::new(move |i: usize| {
                    let mut sink = Count::default();
                    let _ = parser.parse(&lines[i % lines.len()], &mut sink);
                    sink.0
                })
            })
        })
        .collect()
}

fn main() -> ExitCode {
    instr::run("instr_cri", &arms())
}
