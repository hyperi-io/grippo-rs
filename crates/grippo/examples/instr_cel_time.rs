// Project:   grippo
// File:      crates/grippo/examples/instr_cel_time.rs
// Purpose:   CEL timestamp and duration filters on the fallback, and other filters beside them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A transport filter's 195-byte record, from `benches/expr.rs`, through
//! filters and values on the cel fallback. The `ts_` and `dur_` arms read
//! timestamps and durations. The `cel_` arms run other fallback text, and the
//! `low_` arms lowered text, for what the timestamp work must leave alone.
//!
//! Run `scripts/bench_optimised.py instr_cel_time --instructions --features expr-cel`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;

use grippo::expr::{Fallback, Options, Program, Value, ValueProgram};
use instr::{Arm, Iteration};

const RECORD: &[u8] = br#"{"_table":"events","host":"prod-web01","source_type":"syslog","severity":3,"id":12345,"timestamp":"2026-04-10T12:00:00Z","message":"Sample log event with some realistic padding for benchmarking"}"#;

/// Each arm's name and its filter.
const FILTERS: [(&str, &str); 14] = [
    (
        "ts_compare",
        r#"timestamp(timestamp) > timestamp("2026-01-01T00:00:00Z")"#,
    ),
    ("ts_year", "timestamp(timestamp).getFullYear() == 2026"),
    (
        "ts_hours_named",
        r#"timestamp(timestamp).getHours("America/New_York") == 8"#,
    ),
    (
        "ts_hours_fixed",
        r#"timestamp(timestamp).getHours("+05:30") == 17"#,
    ),
    ("ts_day_of_week", "timestamp(timestamp).getDayOfWeek() == 5"),
    (
        "ts_plus_duration",
        r#"timestamp(timestamp) + duration("1h30m") < timestamp("2026-04-10T14:00:00Z")"#,
    ),
    (
        "ts_minus_ts",
        r#"timestamp(timestamp) - timestamp("2026-04-10T00:00:00Z") > duration("6h")"#,
    ),
    ("ts_int", "int(timestamp(timestamp)) > 1700000000"),
    ("dur_compare", r#"duration("1h30m15.5s") > duration("90m")"#),
    ("dur_hours", r#"duration("5400s").getHours() == 1"#),
    (
        "cel_exists",
        r#"[host, source_type].exists(t, t == "syslog")"#,
    ),
    ("cel_arith", "severity * 2 > 5"),
    ("low_eq", r#"host == "prod-web01""#),
    ("low_and", r#"severity < 5 && source_type == "syslog""#),
];

fn fallback() -> Options {
    let mut options = Options::default();
    options.fallback = Fallback::Cel;
    options
}

fn main() -> ExitCode {
    let mut arms: Vec<Arm> = FILTERS
        .iter()
        .map(|&(name, text)| {
            Arm::new(name, move || -> Iteration {
                let program = Program::compile_with(text, &fallback()).expect("compiles");
                assert!(program.matches(RECORD), "{name} holds");
                Box::new(move |_| u64::from(program.matches(black_box(RECORD))))
            })
        })
        .collect();
    arms.push(Arm::new("ts_string", || -> Iteration {
        let program = ValueProgram::compile_with("string(timestamp(timestamp))", &fallback())
            .expect("compiles");
        Box::new(move |_| match program.eval(black_box(RECORD)) {
            Ok(Value::Str(s)) => s.len() as u64,
            _ => 0,
        })
    }));
    instr::run("instr_cel_time", &arms)
}
