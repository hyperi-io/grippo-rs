// Project:   grippo
// File:      crates/grippo/examples/instr_digits.rs
// Purpose:   The digit kernel against the standard library's parse, by digit count
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A number of N digits, read by the digit kernel (`kernel/N`) and by
//! `str::parse::<u64>` (`std/N`), over 256 numbers of that length. `floor` is the
//! loop with no read, which every arm pays. `http/N` and `http-std/N` read the
//! number as a Content-Length value is: trimmed, as a `usize`, with the
//! standard library's parse where the kernel doesn't take the text.
//!
//! The kernel's source is included as it is, so the arms count the code the
//! crate runs. Each arm is held to the standard library's answer on every number
//! before it is counted. Run `scripts/bench_optimised.py instr_digits --instructions`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "../src/sub/kernel/kernel/digits.rs"]
#[allow(dead_code, reason = "each arm reads part of the module")]
mod digits;
#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;

use instr::{Arm, Iteration};

/// The lengths the arms read.
const LENGTHS: [usize; 8] = [1, 2, 3, 4, 8, 13, 18, 19];

/// The lengths of a Content-Length value the arms read.
const SHORT: [usize; 4] = [1, 2, 3, 4];

/// 256 numbers of `len` digits with no leading zero, from a fixed generator.
fn numbers(len: usize) -> Vec<String> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64 ^ len as u64;
    (0..256)
        .map(|_| {
            (0..len)
                .map(|at| {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let r = u8::try_from((state >> 33) % 10).unwrap();
                    char::from(b'0' + if at == 0 { 1 + r % 9 } else { r })
                })
                .collect()
        })
        .collect()
}

/// An arm that reads each of `numbers(len)` in turn with `read`, after holding
/// `read` to the standard library's answer on all of them.
fn arm(name: String, len: usize, read: fn(&str) -> u64) -> Arm {
    Arm::new(name, move || -> Iteration {
        let texts = numbers(len);
        for text in &texts {
            assert_eq!(read(text), text.parse::<u64>().unwrap(), "{text}");
        }
        Box::new(move |i| read(black_box(&texts[i % texts.len()])))
    })
}

fn kernel(text: &str) -> u64 {
    digits::read(text.as_bytes()).unwrap_or(0)
}

fn standard(text: &str) -> u64 {
    text.parse().unwrap_or(0)
}

/// A Content-Length value the way the HTTP parser reads it.
fn http(text: &str) -> u64 {
    let value = text.as_bytes().trim_ascii();
    digits::read(value)
        .map_or_else(
            || std::str::from_utf8(value).ok()?.parse().ok(),
            |n| usize::try_from(n).ok(),
        )
        .unwrap_or(0) as u64
}

fn http_standard(text: &str) -> u64 {
    std::str::from_utf8(text.as_bytes().trim_ascii())
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0) as u64
}

fn main() -> ExitCode {
    let mut arms = vec![Arm::new("floor", || -> Iteration {
        let texts = numbers(4);
        Box::new(move |i| black_box(&texts[i % texts.len()]).len() as u64)
    })];
    for len in LENGTHS {
        arms.push(arm(format!("kernel/{len}"), len, kernel));
        arms.push(arm(format!("std/{len}"), len, standard));
    }
    for len in SHORT {
        arms.push(arm(format!("http/{len}"), len, http));
        arms.push(arm(format!("http-std/{len}"), len, http_standard));
    }
    instr::run("instr_digits", &arms)
}
