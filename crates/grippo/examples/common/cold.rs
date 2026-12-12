// Project:   grippo
// File:      crates/grippo/examples/common/cold.rs
// Purpose:   Cold arms: a build from source text and one call, as a short-lived job runs them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `push` adds `name` and `name-first`. Each iteration builds a matcher and makes one call
//! on it, so the count an iteration is the cost of a job that runs once.
//!
//! `name` runs the call once in setup, so a static's one-time init stays out of its count.
//! `name-first` doesn't, and at `N` of 1 it reads the first call of a fresh process: that
//! init and the call.

#![allow(dead_code, reason = "each workload uses its own part")]

use std::hint::black_box;

use crate::instr::{Arm, Iteration};

/// One call: a build from source text, then one use of what it built.
pub type Call = Box<dyn Fn() -> u64>;

/// The arms `name` and `name-first`, each an iteration of `call`. `agree`, when set, is the
/// result `call` must give in setup, the one the alternative it is read against gives.
pub fn push(
    arms: &mut Vec<Arm>,
    name: &str,
    agree: Option<u64>,
    call: impl Fn() -> u64 + Clone + 'static,
) {
    push_with(arms, name, agree, move || Box::new(call.clone()));
}

/// [`push`] for a call that reads data a setup prepares, which `make` returns it over. Each
/// arm's setup runs `make`, so what it prepares is outside the count.
pub fn push_with(
    arms: &mut Vec<Arm>,
    name: &str,
    agree: Option<u64>,
    make: impl Fn() -> Call + Clone + 'static,
) {
    let first = make.clone();
    arms.push(Arm::new(name, {
        let name = name.to_owned();
        move || -> Iteration {
            let call = make();
            let got = black_box(call());
            if let Some(want) = agree {
                assert_eq!(got, want, "{name}");
            }
            Box::new(move |_| call())
        }
    }));
    arms.push(Arm::new(format!("{name}-first"), move || -> Iteration {
        let call = first();
        Box::new(move |_| call())
    }));
}
