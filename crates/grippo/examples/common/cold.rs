// Project:   grippo
// File:      crates/grippo/examples/common/cold.rs
// Purpose:   Cold arms: a build from source text and one call, as a short-lived job runs them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `push` adds `name` and `name-first`. Each iteration does what a fresh process does from
//! its text to its first result: parses the config, builds the matcher and makes one call
//! on it, so the count an iteration is the cost of a job that runs once. A reference arm is
//! held to the same, from its own text.
//!
//! `name` runs the call once in setup, so a static's one-time init stays out of its count.
//! `name-first` runs nothing in setup, and at `N` of 1 it reads the first call of a fresh
//! process: that init and the call.
//!
//! What a call must give is a [`Want`], which only a `name` arm's setup runs, so a
//! `name-first` arm starts with no matcher built or used. It makes the call its `name` arm
//! has held to that answer. Every `name` arm, grippo's and its reference's, takes its answer
//! from the other side of the comparison, or from an independent std computation.

#![allow(dead_code, reason = "each workload uses its own part")]

use std::hint::black_box;
use std::rc::Rc;

use crate::instr::{Arm, Iteration};

/// One call: a build from source text, then one use of what it built.
pub type Call = Box<dyn Fn() -> u64>;

/// What a call must give, worked out on the other side of the comparison.
pub type Want = Rc<dyn Fn() -> u64>;

/// A [`Want`] from `f`.
pub fn want(f: impl Fn() -> u64 + 'static) -> Want {
    Rc::new(f)
}

/// The bytes of an output as one number, so two sides agree only on the same bytes.
pub fn digest(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &b| {
        (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The arms `name` and `name-first`, each an iteration of `call`. `agree`, when set, is
/// the [`Want`] `call` must give in setup, the answer of the side it is read against.
pub fn push(
    arms: &mut Vec<Arm>,
    name: &str,
    agree: Option<Want>,
    call: impl Fn() -> u64 + Clone + 'static,
) {
    push_with(arms, name, agree, move || Box::new(call.clone()));
}

/// [`push`] for a call that reads data a setup prepares, which `make` returns it over. Each
/// arm's setup runs `make`, so what it prepares is outside the count.
pub fn push_with(
    arms: &mut Vec<Arm>,
    name: &str,
    agree: Option<Want>,
    make: impl Fn() -> Call + Clone + 'static,
) {
    let first = make.clone();
    arms.push(Arm::new(name, {
        let name = name.to_owned();
        move || -> Iteration {
            let call = make();
            let got = black_box(call());
            if let Some(want) = &agree {
                assert_eq!(got, want(), "{name}");
            }
            Box::new(move |_| call())
        }
    }));
    let mut first = Arm::new(format!("{name}-first"), move || -> Iteration {
        let call = first();
        Box::new(move |_| call())
    });
    first.first = true;
    arms.push(first);
}
