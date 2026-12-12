// Project:   grippo
// File:      crates/grippo/examples/instr_hostile.rs
// Purpose:   Hostile inputs at two sizes, 8x apart, so a count that grows faster than the input shows
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each workload has an arm at `n` and at `8n`. Linear work costs about 8 times as many
//! instructions at `8n`, and work that rereads its input from each position about 64.
//!
//! - `fields-walk-{n}`: a `kv` line of `n` distinct keys, opened as a layered record and walked.
//! - `octet-digits-{n}`: `n` ASCII digits pushed one byte at a time through an octet-counted
//!   scanner, the way a slow sender delivers a count that never ends.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::format::Formats;
use grippo::framing::{ScanStep, Scanner, StreamConfig, StreamSplit};
use grippo::record::{LayerCache, LayerPlan, Walk};
use instr::{Arm, Iteration};

fn many_keys(n: usize) -> Vec<u8> {
    let keys: Vec<String> = (0..n).map(|k| format!("k{k}=1")).collect();
    keys.join(" ").into_bytes()
}

fn fields_walk(n: usize) -> Arm {
    Arm::new(format!("fields-walk-{n}"), move || -> Iteration {
        let line = many_keys(n);
        let layers = LayerPlan::from_chain("kv", &Formats::stock()).unwrap();
        Box::new(move |_| {
            let cache = LayerCache::new();
            let layered = layers.open(&line, &cache).unwrap();
            let mut visited = 0_u64;
            layered.walk(|_| visited += 1).unwrap();
            visited
        })
    })
}

fn octet_digits(n: usize) -> Arm {
    Arm::new(format!("octet-digits-{n}"), move || -> Iteration {
        let digits = vec![b'7'; n];
        let mut config = StreamConfig::default();
        config.split = StreamSplit::OctetCounted;
        Box::new(move |_| {
            let mut scanner = Scanner::new(&config);
            let (mut start, mut steps) = (0, 0_u64);
            for end in 1..=digits.len() {
                let buf = &digits[start..end];
                let step = scanner.next(buf, false);
                if step != ScanStep::Need {
                    start += step.consume(buf);
                    steps += 1;
                }
            }
            steps
        })
    })
}

fn main() -> ExitCode {
    let arms = vec![
        fields_walk(50_000),
        fields_walk(400_000),
        octet_digits(16_384),
        octet_digits(131_072),
    ];
    instr::run("instr_hostile", &arms)
}
