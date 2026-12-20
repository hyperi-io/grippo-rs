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
//!
//! A batch arm runs one ordered pass over its fixture an iteration, so its count is the records it
//! ran before over the records in the pass, rounded up. `PASSES` commits the pass's size and its
//! digest, the sum of what each record returns: the field and cell counts and value bytes of the JSON
//! arms from the JSON itself, the access-log arms from a regex and jiff, the numeric filter arms
//! (`numeric12` and `sepN`) from the filters each record's column value clears, counted outside
//! the bench, and the rest as the bench returned them before the arms were reshaped.

use bench_harness::{Arm, BatchIteration, Iteration, row_id};

/// Iterations of the control arm every workload carries.
pub const CONTROL: usize = 87_000_000;

/// Row id and iterations of every record and prepare arm but the control.
const SIZES: [(&str, usize); 10] = [
    ("W7/firstset_json", 8_000_000),
    ("W7/firstset_fields", 4_700_000),
    ("W7/firstcall_json", 9_600_000),
    ("W7/firstcall_xml", 17_000_000),
    ("W7/firstcall_fields", 32_000_000),
    ("W7/firstloop_json", 69_000_000),
    ("W7/firstloop_xml", 22_000_000),
    ("W7/firstloop_fields", 34_000_000),
    ("W7/big_syslog", 16_000_000),
    ("W7/compile_routing", 4_300),
];

/// Row id, iterations, records a pass and the pass's digest of every batch arm. An iteration is one
/// ordered pass over the arm's fixture.
const PASSES: [(&str, usize, usize, u64); 62] = [
    ("W1/flat15_count", 980_000, 5, 1_626),
    ("W1/flat15_fields", 600_000, 5, 85),
    ("W1/flat15_typed", 158_000, 5, 85),
    ("W1/flat15_store", 340_000, 5, 1_626),
    ("W1/flat30_count", 560_000, 5, 2_355),
    ("W1/flat30_fields", 340_000, 5, 160),
    ("W1/flat30_typed", 100_000, 5, 160),
    ("W1/flat30_store", 240_000, 5, 2_355),
    ("W1/nested15_count", 4_065, 935, 373_241),
    ("W1/nested15_fields", 2_460, 935, 17_609),
    ("W1/nested15_typed", 642, 935, 17_564),
    ("W1/nested15_store", 1_498, 935, 373_241),
    ("W2/grok", 599, 20_050, 20_050),
    ("W2/gsub", 360, 20_050, 647_919),
    ("W2/convert", 275, 20_050, 11_555_955_169_351_226_503),
    ("W2/date", 404, 20_050, 501_250),
    ("W2/conditions", 295, 20_050, 40_181),
    ("W2/all", 205, 20_050, 11_555_955_169_351_689_759),
    ("W3/frame", 76_581, 1_123, 1_123),
    ("W3/parse", 10_686, 1_123, 10_186),
    ("W3/literals", 6_590, 1_123, 10_810),
    ("W3/has", 4_364, 1_123, 15_128),
    ("W3/scrub", 437, 1_123, 15_206),
    ("W3/scrub_coloured", 437, 1_123, 15_150),
    ("W4/copy", 27_350, 4_022, 7_195_112),
    ("W4/filters", 142, 4_022, 7_208_192),
    ("W4/mask", 50, 4_022, 7_199_134),
    ("W4/scrub", 50, 4_022, 7_195_323),
    ("W4/scoped", 50, 4_022, 7_195_323),
    ("W4/all", 50, 4_022, 7_212_214),
    ("W5/numbers_count", 875_000, 16, 1_212),
    ("W5/numbers_typed", 181_250, 16, 128),
    ("W5/wide_fields", 310_000, 1, 195),
    ("W5/wide_json", 1_800_000, 1, 1),
    ("W5/held_store", 250_000, 1, 3_266),
    ("W6/msgpack_typed", 128_000, 5, 85),
    ("W6/msgpack_fields", 500_000, 5, 86),
    ("W6/otlp_typed", 260_000, 2, 15),
    ("W6/otlp_fields", 325_000, 2, 15),
    ("W7/firstset_xml", 1_801, 211, 799),
    ("W7/numeric12_json", 283_500, 15, 89),
    ("W7/numeric12_xml", 20_380, 211, 211),
    ("W7/numeric12_fields", 378_000, 15, 89),
    ("W7/sep1_json", 511_000, 15, 14),
    ("W7/sep1_xml", 85_309, 211, 211),
    ("W7/sep1_fields", 2_073_000, 15, 14),
    ("W7/sep2_json", 256_000, 15, 27),
    ("W7/sep2_xml", 42_655, 211, 211),
    ("W7/sep2_fields", 1_026_000, 15, 27),
    ("W7/sep4_json", 130_000, 15, 48),
    ("W7/sep4_xml", 26_067, 211, 211),
    ("W7/sep4_fields", 514_000, 15, 48),
    ("W7/sep8_json", 65_000, 15, 79),
    ("W7/sep8_xml", 12_323, 211, 211),
    ("W7/sep8_fields", 252_000, 15, 79),
    ("W7/rowsfirst_json", 3_750_000, 4, 4),
    ("W7/rowsfirst_fields", 3_000_000, 4, 4),
    ("W7/rowslast_json", 1_325_000, 4, 1),
    ("W7/rowslast_fields", 2_450_000, 4, 1),
    ("W7/gzip_ndjson30", 124_000, 5, 160),
    ("W7/short_count", 196_722, 61, 15_389),
    ("W7/short_fields", 106_558, 61, 488),
];

/// The iteration count in either table for the row id `id`.
fn lookup(id: &str) -> Option<usize> {
    let record = SIZES.iter().find(|(have, _)| *have == id);
    let pass = || PASSES.iter().find(|(have, ..)| *have == id);
    record
        .map(|&(_, n)| n)
        .or_else(|| pass().map(|&(_, n, ..)| n))
}

/// The record or prepare arm `name` of `workload`, counting its entry in the table.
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
    let n = SIZES.iter().find(|(have, _)| *have == id).map(|&(_, n)| n);
    let n = n.unwrap_or_else(|| panic!("{id} has no iteration count in sizes.rs"));
    Arm::new(name, n, setup)
}

/// The batch arm `name` of `workload`, counting its entry in the pass table and expecting its digest.
///
/// # Panics
///
/// When the arm has no entry.
pub fn batch(
    workload: &str,
    name: impl Into<String>,
    setup: impl Fn() -> BatchIteration + 'static,
) -> Arm {
    let name = name.into();
    let id = row_id(workload, &name);
    let row = PASSES.iter().find(|(have, ..)| *have == id);
    let &(_, n, b, digest) = row.unwrap_or_else(|| panic!("{id} has no pass entry in sizes.rs"));
    Arm::batch(name, n, b, setup).expect(digest)
}

/// One iteration of a batch arm: `record(i)` for each of the `len` records in order, summed, and
/// the number done.
pub fn pass(len: usize, mut record: impl FnMut(usize) -> u64 + 'static) -> BatchIteration {
    Box::new(move |_| {
        let digest = (0..len).fold(0_u64, |sum, i| sum.wrapping_add(record(i)));
        (digest, len as u64)
    })
}

/// The tables and the arms agree both ways: no entry repeats or names no arm, and every arm counts
/// its entry, the control's being [`CONTROL`]. `arms` holds each arm's row id and declared count.
///
/// # Panics
///
/// When an entry repeats or names no arm, or an arm has no entry or counts something else.
pub fn check(arms: &[(String, usize)]) {
    let ids: Vec<&str> = SIZES
        .iter()
        .map(|(id, _)| *id)
        .chain(PASSES.iter().map(|(id, ..)| *id))
        .collect();
    for (at, id) in ids.iter().enumerate() {
        assert!(!ids[..at].contains(id), "{id} is in the size table twice");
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
