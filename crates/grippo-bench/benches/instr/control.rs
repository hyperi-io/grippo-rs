// Project:   grippo
// File:      crates/grippo-bench/benches/instr/control.rs
// Purpose:   The control arm every workload carries: a clone of one parsed record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A copy of a parsed record, which no parser, scrub or filter change touches, so a move
//! in it is layout and not code.

use grippo::format::ndjson::Ndjson;
use grippo::parse::{Fields, Parser};
use grippo_bench_harness::{Arm, select};

/// Iterations the control counts.
const N: usize = 200_000;

/// A flat record of 15 fields.
const RECORD: &[u8] = br#"{"ts":"2026-12-01T10:00:00Z","host":"web-01","level":"info","msg":"request served","method":"GET","path":"/api/items","status":200,"bytes":5120,"ms":12.5,"user":"alice","ip":"10.1.2.3","agent":"curl/8.4","trace":"4bf92f3577b34da6","region":"ap-southeast-2","ok":true}"#;

/// The fields of [`RECORD`], counted by hand from the record above.
const FIELDS: u64 = 15;

/// The control arm, named `control` in every workload.
pub fn arm() -> Arm {
    Arm::new("control", N, || {
        select(RECORD);
        let mut template = Fields::new();
        Ndjson::new().parse(RECORD, &mut template).unwrap();
        Box::new(move |_: usize| template.clone().len() as u64)
    })
    .expect(FIELDS)
    .control()
    .interference_sensitive(false)
}
