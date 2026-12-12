// Project:   grippo
// File:      crates/grippo/examples/instr_int.rs
// Purpose:   int() on a string of N digits, through a compiled program
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `int(v) > 5` over 64 JSON records whose `v` is a string of N digits (`int/N`), and
//! `floor`, a string compare on the same records, which every arm pays.
//!
//! Run `scripts/bench_optimised.py instr_int --instructions --features expr`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;

use grippo::expr::Program;
use instr::{Arm, Iteration};

/// The digit counts the arms read.
const LENGTHS: [usize; 11] = [1, 2, 3, 4, 6, 7, 8, 10, 13, 16, 18];

/// 64 records with `len` digits and no leading zero, from a fixed generator.
fn records(len: usize) -> Vec<Vec<u8>> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64 ^ len as u64;
    (0..64)
        .map(|_| {
            let digits: String = (0..len)
                .map(|at| {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let r = u8::try_from((state >> 33) % 10).unwrap();
                    char::from(b'0' + if at == 0 { 1 + r % 9 } else { r })
                })
                .collect();
            format!("{{\"v\":\"{digits}\",\"w\":1}}").into_bytes()
        })
        .collect()
}

fn arm(name: String, filter: &'static str, len: usize) -> Arm {
    Arm::new(name, move || -> Iteration {
        let program = Program::compile(filter).unwrap();
        let rows = records(len);
        Box::new(move |i| u64::from(program.matches(black_box(&rows[i % rows.len()]))))
    })
}

fn main() -> ExitCode {
    let mut arms = vec![arm("floor".into(), r#"v == "x""#, 4)];
    for len in LENGTHS {
        arms.push(arm(format!("int/{len}"), "int(v) > 5", len));
    }
    instr::run("instr_int", &arms)
}
