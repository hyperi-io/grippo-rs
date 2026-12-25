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

/// More iterations than any arm has inputs, so a run past it has read each of them.
const EVERY_INPUT: usize = 30_000;

/// One iteration: a record through the arm's work, and a sum of what it made.
pub type Iteration = Box<dyn FnMut(usize) -> u64>;

/// An arm's name and its setup, which reads the corpus and builds the plans.
pub struct Arm {
    pub name: String,
    pub setup: Box<dyn Fn() -> Iteration>,
    /// Whether every iteration ends with nothing found, so it sums to 0.
    misses: bool,
}

impl Arm {
    pub fn new(name: impl Into<String>, setup: impl Fn() -> Iteration + 'static) -> Self {
        Self {
            name: name.into(),
            setup: Box::new(setup),
            misses: false,
        }
    }

    /// An arm that finds nothing, such as a filter no record passes.
    pub fn miss(name: impl Into<String>, setup: impl Fn() -> Iteration + 'static) -> Self {
        Self {
            misses: true,
            ..Self::new(name, setup)
        }
    }
}

pub fn run(workload: &str, arms: &[Arm]) -> ExitCode {
    drive(workload, |_| arms)
}

/// [`run`] for arms whose data costs to build: `arms(None)` lists every arm, and
/// `arms(Some(mode))` need only build the arm `mode` names. An arm's count then doesn't move
/// when another arm is added, as it does when the other arms' data shapes the heap first.
pub fn run_lazy(workload: &str, arms: impl FnOnce(Option<&str>) -> Vec<Arm>) -> ExitCode {
    drive(workload, arms)
}

fn drive<A: AsRef<[Arm]>>(workload: &str, arms: impl FnOnce(Option<&str>) -> A) -> ExitCode {
    // A local corpus file would add records to an arm on the hosts whose cache holds it.
    grippo_testkit::corpus::committed_only();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("list") {
        for arm in arms(None).as_ref() {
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
    let built = arms(Some(mode));
    let Some(arm) = built.as_ref().iter().find(|arm| &arm.name == mode) else {
        eprintln!("{workload} has no arm {mode}, try `list`");
        return ExitCode::FAILURE;
    };
    let mut one = (arm.setup)();
    let mut sum = 0_u64;
    for i in 0..n {
        sum = sum.wrapping_add(black_box(one(black_box(i))));
    }
    eprintln!("{workload} {mode} {n} {sum}");
    let whole = n > EVERY_INPUT;
    if (arm.misses && sum != 0) || (whole && !arm.misses && sum == 0) {
        let wanted = if arm.misses { "nothing" } else { "something" };
        eprintln!("{workload} {mode} was to find {wanted} and made {sum}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
