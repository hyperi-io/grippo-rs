// Project:   grippo
// File:      crates/grippo-bench/src/lib.rs
// Purpose:   What every group bench shares: arms, their iterations and the run loop
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A case's setup reads the corpus and builds its plans outside the measured
//! region, and returns an [`Iteration`] the bench calls N times. Gungraun counts
//! only the bench call, and [`run`] hands the iteration back, so neither building
//! nor freeing the setup reaches the count. Each group's cases live beside its
//! bench, so the corpus reader is a dev-dependency packaging drops.

use std::hint::black_box;

use gungraun::LibraryBenchmarkConfig;

/// glibc's malloc cache raised to 4,096 entries, as every published A/B ran with it.
pub const TCACHE: &str = "glibc.malloc.tcache_count=4096";

/// One iteration: a record through the case's work, and a sum of what it made.
pub type Iteration = Box<dyn FnMut(usize) -> u64>;

/// An arm's name and its setup, which reads the corpus and builds the plans.
pub struct Arm {
    /// The name a bench id passes to [`case`].
    pub name: String,
    /// Builds the arm's data and returns its iteration.
    pub setup: Box<dyn Fn() -> Iteration>,
}

impl Arm {
    /// An arm that builds nothing until its setup runs.
    pub fn new(name: impl Into<String>, setup: impl Fn() -> Iteration + 'static) -> Self {
        Self {
            name: name.into(),
            setup: Box::new(setup),
        }
    }
}

/// The config every group's `main!` takes: [`TCACHE`] in Gungraun's cleared environment.
/// The corpus is the repo's own unless the run sets `GRIPPO_CORPUS`, never a host's `$HOME` cache.
#[must_use]
pub fn config() -> LibraryBenchmarkConfig {
    let mut config = LibraryBenchmarkConfig::default();
    config.env("GLIBC_TUNABLES", TCACHE);
    config.pass_through_env("GRIPPO_CORPUS");
    config
}

/// Build the arm `name` of `arms`, the setup a bench id names.
///
/// # Panics
///
/// When `arms` has no arm `name`, or the run's `GLIBC_TUNABLES` lacks [`TCACHE`], so no
/// count is taken without it.
#[track_caller]
#[allow(clippy::panic, reason = "a bench id with no arm is a bench bug")]
pub fn case(arms: &[Arm], name: &str) -> Iteration {
    let tunables = std::env::var("GLIBC_TUNABLES").unwrap_or_default();
    assert!(
        tunables.contains(TCACHE),
        "GLIBC_TUNABLES lacks {TCACHE}: {tunables:?}"
    );
    let Some(arm) = arms.iter().find(|arm| arm.name == name) else {
        panic!("no arm {name}");
    };
    (arm.setup)()
}

/// Run `one` for `n` iterations and return the sum, so nothing is optimised away.
///
/// `one` comes back with it: Gungraun drops a bench's result after the count
/// stops, so the setup data `one` holds is freed outside the count.
pub fn run(mut one: Iteration, n: usize) -> (u64, Iteration) {
    let mut sum = 0_u64;
    for i in 0..n {
        sum = sum.wrapping_add(black_box(one(black_box(i))));
    }
    (sum, one)
}
