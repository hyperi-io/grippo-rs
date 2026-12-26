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
#[path = "common/numbers.rs"]
mod numbers;

use std::hint::black_box;
use std::process::ExitCode;

use grippo::expr::Program;
use instr::{Arm, Iteration};
use numbers::numbers;

/// The digit counts the arms read.
const LENGTHS: [usize; 11] = [1, 2, 3, 4, 6, 7, 8, 10, 13, 16, 18];

/// 64 records with `len` digits and no leading zero, from a fixed generator.
fn records(len: usize) -> Vec<Vec<u8>> {
    numbers(64, len)
        .iter()
        .map(|digits| format!("{{\"v\":\"{digits}\",\"w\":1}}").into_bytes())
        .collect()
}

fn arm(name: String, filter: &'static str, len: usize) -> Arm {
    Arm::new(name, move || -> Iteration {
        let program = Program::compile(filter).unwrap();
        let rows = records(len);
        // std reads the digits, so a number misread on the same side of 5 still shows.
        for row in &rows {
            let digits = std::str::from_utf8(&row[6..6 + len]).unwrap();
            let want = filter.starts_with("int") && digits.parse::<i64>().unwrap() > 5;
            assert_eq!(
                program.matches(row),
                want,
                "instr_int: {filter} on {digits}"
            );
            let same = Program::compile(&format!("int(v) == {digits}")).unwrap();
            assert!(same.matches(row), "instr_int: int(v) doesn't read {digits}");
        }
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
