// Project:   grippo
// File:      crates/grippo/examples/instr_one.rs
// Purpose:   One lowered `==` on records its path misses, against the hand-written read and cel's interpreter
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `data_stream.dataset == "x"` on records where the path isn't there: the
//! key below a root that is the first member (`below_first`) or the second
//! (`below_second`), a root that holds a string (`wrong`), no root at all
//! (`absent`), and the same misses on a 300-byte record (`wide_below`,
//! `wide_absent`). Each runs lowered, as a sonic-rs read and compare, and
//! through the cel crate's interpreter (`cel`).
//!
//! Run `scripts/bench_optimised.py --instructions instr_one --features expr`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "../benches/common/cel_interp.rs"]
mod cel_interp;
#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;

use cel_interp::Interp;
use grippo::expr::Program;
use instr::{Arm, Iteration};
use sonic_rs::JsonValueTrait;

const FILTER: &str = r#"data_stream.dataset == "x""#;

/// A record `FILTER` holds on. Every record below misses, so an interpreter arm that
/// failed on every record would read the same as one that ran.
const HIT: &[u8] = br#"{"data_stream":{"dataset":"x"},"_source":"x"}"#;

const RECORDS: [(&str, &[u8]); 6] = [
    (
        "below_first",
        br#"{"data_stream":{"namespace":"default"},"_source":"x"}"#,
    ),
    (
        "below_second",
        br#"{"_source":"x","data_stream":{"namespace":"default"}}"#,
    ),
    ("wrong", br#"{"data_stream":"flat","_source":"x"}"#),
    ("absent", br#"{"_source":"x","event":{"kind":"event"}}"#),
    (
        "wide_below",
        br#"{"@timestamp":"2026-12-06T10:00:00Z","agent":{"name":"web01","type":"filebeat","version":"8.17.0"},"host":{"name":"web01","os":{"family":"linux","kernel":"7.0.0"}},"event":{"kind":"event","module":"nginx","dataset":"nginx.access"},"data_stream":{"type":"logs","namespace":"default"},"_source":"source_136"}"#,
    ),
    (
        "wide_absent",
        br#"{"@timestamp":"2026-12-06T10:00:00Z","agent":{"name":"web01","type":"filebeat","version":"8.17.0"},"host":{"name":"web01","os":{"family":"linux","kernel":"7.0.0"}},"event":{"kind":"event","module":"nginx","dataset":"nginx.access"},"stream":{"type":"logs","namespace":"default"},"_source":"source_136"}"#,
    ),
];

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for (name, json) in RECORDS {
        arms.push(Arm::new(format!("{name}/lowered"), move || -> Iteration {
            let program = Program::compile(FILTER).expect("lowers");
            Box::new(move |_| u64::from(program.matches(black_box(json))))
        }));
        arms.push(Arm::new(format!("{name}/cel"), move || -> Iteration {
            let interp = Interp::new(FILTER);
            assert!(interp.matches(HIT), "the interpreter reads the hit record");
            Box::new(move |_| u64::from(interp.matches(black_box(json))))
        }));
        arms.push(Arm::new(format!("{name}/hand"), move || -> Iteration {
            Box::new(move |_| {
                u64::from(
                    sonic_rs::get_from_slice(black_box(json), &["data_stream", "dataset"])
                        .is_ok_and(|v| v.as_str() == Some("x")),
                )
            })
        }));
    }
    instr::run("instr_one", &arms)
}
