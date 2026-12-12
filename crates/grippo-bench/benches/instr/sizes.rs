// Project:   grippo
// File:      crates/grippo-bench/benches/instr/sizes.rs
// Purpose:   The iterations each arm counts
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each count puts the arm's counted run at 8 s or more on the build host, twice the 400-tick
//! floor, so a bench host up to twice as fast still spans 400 ticks. An arm that already ran past
//! 8 s keeps its count.

use grippo_bench_harness::{Arm, Iteration, row_id};

/// Iterations of the control arm every workload carries.
pub const CONTROL: usize = 87_000_000;

/// Row id and iterations of every other arm.
const SIZES: [(&str, usize); 71] = [
    ("W1/flat15_count", 4_900_000),
    ("W1/flat15_fields", 3_000_000),
    ("W1/flat15_typed", 790_000),
    ("W1/flat15_store", 1_700_000),
    ("W1/flat30_count", 2_800_000),
    ("W1/flat30_fields", 1_700_000),
    ("W1/flat30_typed", 500_000),
    ("W1/flat30_store", 1_200_000),
    ("W1/nested15_count", 3_800_000),
    ("W1/nested15_fields", 2_300_000),
    ("W1/nested15_typed", 600_000),
    ("W1/nested15_store", 1_400_000),
    ("W2/grok", 12_000_000),
    ("W2/gsub", 7_200_000),
    ("W2/convert", 5_500_000),
    ("W2/date", 8_100_000),
    ("W2/conditions", 5_900_000),
    ("W2/all", 4_100_000),
    ("W3/frame", 86_000_000),
    ("W3/parse", 12_000_000),
    ("W3/literals", 7_400_000),
    ("W3/has", 4_900_000),
    ("W3/scrub", 490_000),
    ("W4/copy", 110_000_000),
    ("W4/filters", 570_000),
    ("W4/mask", 200_000),
    ("W4/scrub", 200_000),
    ("W4/scoped", 200_000),
    ("W4/all", 200_000),
    ("W5/numbers_count", 14_000_000),
    ("W5/numbers_typed", 2_900_000),
    ("W5/wide_fields", 310_000),
    ("W5/wide_json", 1_800_000),
    ("W5/held_store", 250_000),
    ("W6/msgpack_typed", 640_000),
    ("W6/msgpack_fields", 2_500_000),
    ("W6/otlp_typed", 520_000),
    ("W6/otlp_fields", 650_000),
    ("W7/firstset_json", 8_000_000),
    ("W7/firstset_xml", 380_000),
    ("W7/firstset_fields", 4_700_000),
    ("W7/firstcall_json", 9_600_000),
    ("W7/firstcall_xml", 17_000_000),
    ("W7/firstcall_fields", 32_000_000),
    ("W7/firstloop_json", 69_000_000),
    ("W7/firstloop_xml", 22_000_000),
    ("W7/firstloop_fields", 34_000_000),
    ("W7/numeric12_json", 9_800_000),
    ("W7/numeric12_xml", 4_300_000),
    ("W7/numeric12_fields", 7_800_000),
    ("W7/sep1_json", 37_000_000),
    ("W7/sep1_xml", 18_000_000),
    ("W7/sep1_fields", 30_000_000),
    ("W7/sep2_json", 19_000_000),
    ("W7/sep2_xml", 9_000_000),
    ("W7/sep2_fields", 16_000_000),
    ("W7/sep4_json", 8_700_000),
    ("W7/sep4_xml", 5_500_000),
    ("W7/sep4_fields", 8_000_000),
    ("W7/sep8_json", 5_500_000),
    ("W7/sep8_xml", 2_600_000),
    ("W7/sep8_fields", 3_900_000),
    ("W7/rowsfirst_json", 15_000_000),
    ("W7/rowsfirst_fields", 12_000_000),
    ("W7/rowslast_json", 5_300_000),
    ("W7/rowslast_fields", 9_800_000),
    ("W7/big_syslog", 16_000_000),
    ("W7/gzip_ndjson30", 620_000),
    ("W7/short_count", 12_000_000),
    ("W7/short_fields", 6_500_000),
    ("W7/compile_routing", 4_300),
];

/// The iteration count in the table for the row id `id`.
fn lookup(id: &str) -> Option<usize> {
    SIZES.iter().find(|(have, _)| *have == id).map(|&(_, n)| n)
}

/// The arm `name` of `workload`, counting its entry in the table.
///
/// # Panics
///
/// When the arm has no entry.
pub fn arm(
    workload: &str,
    name: impl Into<String>,
    setup: impl Fn() -> Iteration + 'static,
) -> Arm {
    let name = name.into();
    let id = row_id(workload, &name);
    let n = lookup(&id).unwrap_or_else(|| panic!("{id} has no iteration count in sizes.rs"));
    Arm::new(name, n, setup)
}

/// The table and the arms agree both ways: no entry repeats or names no arm, and every arm counts
/// its entry, the control's being [`CONTROL`]. `arms` holds each arm's row id and declared count.
///
/// # Panics
///
/// When an entry repeats or names no arm, or an arm has no entry or counts something else.
pub fn check(arms: &[(String, usize)]) {
    for (at, (id, _)) in SIZES.iter().enumerate() {
        assert!(
            !SIZES[..at].iter().any(|(earlier, _)| earlier == id),
            "{id} is in the size table twice"
        );
        assert!(
            arms.iter().any(|(have, _)| have == id),
            "{id} has an iteration count but names no arm"
        );
    }
    for (id, n) in arms {
        let control = id.ends_with("/control").then_some(CONTROL);
        let Some(want) = lookup(id).or(control) else {
            panic!("{id} has no iteration count in sizes.rs");
        };
        assert_eq!(*n, want, "{id} counts {n}, and sizes.rs says {want}");
    }
}
