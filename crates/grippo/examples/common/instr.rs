// Project:   grippo
// File:      crates/grippo/examples/common/instr.rs
// Purpose:   One arm of a workload run N times, for an instruction count
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `example MODE N` runs one iteration of the arm `MODE`, `N` times. `N` of 0
//! does the setup alone, so the instructions at `N` less those at 0, over `N`,
//! are one iteration's. `example list` prints the arms.
//!
//! `scripts/bench_optimised.py --instructions` runs this under
//! `perf stat -e instructions:u`.

#![allow(dead_code, reason = "each workload uses its own part")]

use std::hint::black_box;
use std::process::ExitCode;

/// How many values `value` holds that aren't `null`, through every object and
/// array. Workloads pick corpus records by this rather than by a parse, so
/// every build of the parser benches the same records.
pub fn leaves(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Null => 0,
        serde_json::Value::Array(items) => items.iter().map(leaves).sum(),
        serde_json::Value::Object(members) => members.values().map(leaves).sum(),
        _ => 1,
    }
}

/// One iteration: a record through the arm's work, and a sum of what it made.
pub type Iteration = Box<dyn FnMut(usize) -> u64>;

/// An arm's name and its setup, which reads the corpus and builds the plans.
pub struct Arm {
    pub name: String,
    pub setup: Box<dyn Fn() -> Iteration>,
}

impl Arm {
    pub fn new(name: impl Into<String>, setup: impl Fn() -> Iteration + 'static) -> Self {
        Self {
            name: name.into(),
            setup: Box::new(setup),
        }
    }
}

pub fn run(workload: &str, arms: &[Arm]) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("list") {
        for arm in arms {
            println!("{}", arm.name);
        }
        return ExitCode::SUCCESS;
    }
    let (Some(mode), Some(n)) = (
        args.first(),
        args.get(1).and_then(|n| n.parse::<usize>().ok()),
    ) else {
        eprintln!("usage: {workload} MODE N, or {workload} list");
        return ExitCode::FAILURE;
    };
    let Some(arm) = arms.iter().find(|arm| &arm.name == mode) else {
        eprintln!("{workload} has no arm {mode}, try `list`");
        return ExitCode::FAILURE;
    };
    let mut one = (arm.setup)();
    let mut sum = 0_u64;
    for i in 0..n {
        sum = sum.wrapping_add(black_box(one(black_box(i))));
    }
    eprintln!("{workload} {mode} {n} {sum}");
    ExitCode::SUCCESS
}
