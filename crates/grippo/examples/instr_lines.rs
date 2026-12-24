// Project:   grippo
// File:      crates/grippo/examples/instr_lines.rs
// Purpose:   The lines bench's JSON lines through the ndjson parser, for an instruction count
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The JSON lines `cargo bench --bench lines` reads, one line an iteration,
//! through the `ndjson` parser into a counting sink: `flat-N` and `nested-N`
//! for lines of N bytes (87 for `flat-64`, what its members take with no
//! message), `measures` for the metrics lines, and `cut` for the
//! nested 256-byte lines cut to 192 bytes, which fail to parse.
//!
//! `cut-sonic` and `nested-256-sonic` read the cut and whole lines with
//! sonic-rs alone, skipping every value, so a failed parse's cost splits into
//! the JSON library's and the parser's. `depth-` arms run `json::depth_within`
//! over the same lines.
//!
//! Run `scripts/bench_optimised.py --instructions instr_lines --features format-ndjson,json`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;
#[path = "../benches/common/json_lines.rs"]
mod json_lines;
#[path = "../benches/common/sinks.rs"]
mod sinks;

use std::process::ExitCode;

use grippo::format::ndjson::Ndjson;
use grippo::json::{MAX_DEPTH, depth_within};
use grippo::parse::Parser;
use instr::{Arm, Iteration};
use json_lines::{cut_short, measures, record};
use sinks::Count;

/// The lines an arm reads, and whether they all parse.
fn lines(name: &str) -> (Vec<String>, bool) {
    let generated =
        |bytes: usize, nested: bool| (0..100).map(|n| record(bytes, nested, n)).collect();
    match name {
        "flat-64" => (generated(64, false), true),
        "flat-256" => (generated(256, false), true),
        "flat-1024" => (generated(1024, false), true),
        "flat-4096" => (generated(4096, false), true),
        "nested-256" | "nested-256-sonic" => (generated(256, true), true),
        "nested-1024" => (generated(1024, true), true),
        "nested-4096" => (generated(4096, true), true),
        "measures" => ((0..100).map(measures).collect(), true),
        "cut" | "cut-sonic" => (cut_short(), false),
        _ => unreachable!("{name}"),
    }
}

/// Reads `line` with sonic-rs alone, skipping every value.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn sonic(line: &[u8]) -> bool {
    sonic_rs::from_slice::<serde::de::IgnoredAny>(line).is_ok()
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn sonic(_line: &[u8]) -> bool {
    unreachable!("sonic-rs builds on x86_64 and aarch64 alone")
}

fn arm(name: &'static str) -> Arm {
    Arm::new(name, move || {
        let depth = name.starts_with("depth-");
        let (lines, parse) = lines(name.trim_start_matches("depth-"));
        let ndjson = Ndjson::new();
        let alone = name.ends_with("-sonic");
        // A depth check that always says yes would clear these lines alone.
        let deep = "[".repeat(MAX_DEPTH + 1);
        assert!(!depth_within(deep.as_bytes(), MAX_DEPTH), "{name}");
        for line in &lines {
            let got = if depth {
                assert!(depth_within(line.as_bytes(), MAX_DEPTH), "{name}: {line}");
                parse
            } else if alone {
                sonic(line.as_bytes())
            } else {
                ndjson
                    .parse(line.as_bytes(), &mut Count::default())
                    .is_ok_and(|p| p == grippo::parse::Parsed::Done)
            };
            assert_eq!(got, parse, "{name}: {line}");
        }
        Box::new(move |i: usize| {
            let line = lines[i % lines.len()].as_bytes();
            if alone {
                return u64::from(sonic(line));
            }
            if depth {
                return u64::from(depth_within(line, MAX_DEPTH));
            }
            let mut out = Count::default();
            let parsed = ndjson.parse(line, &mut out).is_ok();
            out.0 + u64::from(parsed)
        }) as Iteration
    })
}

fn main() -> ExitCode {
    let arms: Vec<Arm> = [
        "flat-64",
        "flat-256",
        "flat-1024",
        "flat-4096",
        "nested-256",
        "nested-1024",
        "nested-4096",
        "measures",
        "cut",
        "cut-sonic",
        "nested-256-sonic",
        "depth-flat-4096",
        "depth-nested-4096",
        "depth-cut",
    ]
    .into_iter()
    .map(arm)
    .collect();
    instr::run("instr_lines", &arms)
}
