// Project:   grippo
// File:      crates/grippo/examples/instr_time.rs
// Purpose:   Timestamps against the crates a developer would use: instructions a call, per row and arm
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each row of `benches/common/time_rows.rs` is a set of real stamps and the arms that read
//! them: grippo's reader for the row, and the crates a developer would otherwise reach for. An
//! arm is named `row/arm`, and every arm of a row reads the same sample slice.
//!
//! An arm's setup holds its whole row to jiff's instant on every sample before a call is
//! counted, so an arm that reads a stamp differently stops the run. `instr_time check` prints
//! each row, the grippo reader it runs and which arms agree.
//!
//! Run `scripts/bench_optimised.py instr_time --instructions --features time-tz`.

use std::process::ExitCode;
use std::rc::Rc;

#[path = "common/instr.rs"]
mod instr;
#[path = "../benches/common/time_rows.rs"]
mod rows;

use instr::{Arm, Iteration};

/// The arms of every row, or where `mode` names an arm, of its row alone.
fn arms(mode: Option<&str>) -> Vec<Arm> {
    let want = mode.map_or(rows::Want::All, |mode| {
        rows::Want::Row(mode.split_once('/').map_or(mode, |(row, _)| row))
    });
    let mut arms = Vec::new();
    for row in rows::rows_for(want) {
        let row = Rc::new(row);
        for index in 0..row.arms.len() {
            let name = format!("{}/{}", row.name, row.arms[index].name);
            let row = Rc::clone(&row);
            arms.push(Arm::new(name, move || {
                rows::assert_row(&row);
                let mut call = row.arms[index].make();
                let (row, len) = (Rc::clone(&row), row.samples.len());
                let iteration: Iteration = Box::new(move |i: usize| {
                    let k = i % len;
                    rows::digest(call(row.samples[k], k))
                });
                iteration
            }));
        }
    }
    arms
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("check") {
        // The arms named `-abort` read as this build does where it is `abort`.
        println!(
            "panic {}",
            if cfg!(panic = "abort") {
                "abort"
            } else {
                "unwind"
            }
        );
        return if rows::report(&rows::rows()) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    instr::run_lazy("instr_time", arms)
}
