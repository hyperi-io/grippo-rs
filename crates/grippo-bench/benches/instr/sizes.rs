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
//! digest: each record's outcome folded in order, so a swapped or offsetting pair of errors
//! changes it. `tests/arm_digests.rs` rebuilds every digest from the fixture with a reader outside
//! grippo.

use bench_harness::{Arm, BatchIteration, Iteration, digest_of, row_id};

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
    ("W1/flat15_count", 980_000, 5, 0x5fc3_6bd0_6ec9_1a32),
    ("W1/flat15_fields", 600_000, 5, 0xb5b9_9394_c7e6_9938),
    ("W1/flat15_typed", 158_000, 5, 0xb5b9_9394_c7e6_9938),
    ("W1/flat15_store", 340_000, 5, 0x5fc3_6bd0_6ec9_1a32),
    ("W1/flat30_count", 560_000, 5, 0xea2e_4e82_ce94_8d51),
    ("W1/flat30_fields", 340_000, 5, 0x714e_a3da_5694_8b9c),
    ("W1/flat30_typed", 100_000, 5, 0x714e_a3da_5694_8b9c),
    ("W1/flat30_store", 240_000, 5, 0xea2e_4e82_ce94_8d51),
    ("W1/nested15_count", 4_065, 935, 0xde21_dd09_fec8_ee76),
    ("W1/nested15_fields", 2_460, 935, 0x4375_c056_ae16_c869),
    ("W1/nested15_typed", 642, 935, 0xc187_f33e_1ec8_7d9a),
    ("W1/nested15_store", 1_498, 935, 0xde21_dd09_fec8_ee76),
    ("W2/grok", 599, 20_050, 0x6812_5477_3336_44f2),
    ("W2/gsub", 360, 20_050, 0xcb82_b767_856f_3d2d),
    ("W2/convert", 275, 20_050, 0x7dcd_354a_b65e_d6a4),
    ("W2/date", 404, 20_050, 0x39f8_60f9_f191_beca),
    ("W2/conditions", 295, 20_050, 0x3797_0eaa_f131_a2d1),
    ("W2/all", 205, 20_050, 0x3f3b_a6a2_bde9_2f0f),
    ("W3/frame", 76_581, 1_123, 0x377e_f009_f1a5_d471),
    ("W3/parse", 10_686, 1_123, 0x2d2f_2885_98f2_030a),
    ("W3/literals", 6_590, 1_123, 0x48e4_7bd2_2a36_cefb),
    ("W3/has", 4_364, 1_123, 0xcdae_1e9e_a541_4176),
    ("W3/scrub", 437, 1_123, 0xdd72_c56c_edf4_90e8),
    ("W3/scrub_coloured", 437, 1_123, 0xfe4a_1554_eca9_c508),
    ("W4/copy", 27_350, 4_022, 0xd837_8e6a_fe64_1bae),
    ("W4/filters", 142, 4_022, 0xe72d_909f_4978_51a9),
    ("W4/mask", 50, 4_022, 0xb8a5_19f6_15ff_1d11),
    ("W4/scrub", 50, 4_022, 0xb195_9777_15fd_b83b),
    ("W4/scoped", 50, 4_022, 0xb195_9777_15fd_b83b),
    ("W4/all", 50, 4_022, 0x2af7_6312_2cc0_93d0),
    ("W5/numbers_count", 875_000, 16, 0xb7eb_669d_e7e7_ab6e),
    ("W5/numbers_typed", 181_250, 16, 0xf51a_8dd5_8641_a3bc),
    ("W5/wide_fields", 310_000, 1, 0x695e_0064_7afa_ea3a),
    ("W5/wide_json", 1_800_000, 1, 0x0cfb_aea7_4a8c_c0e5),
    ("W5/held_store", 250_000, 1, 0x0520_f708_1e26_0afc),
    ("W6/msgpack_typed", 128_000, 5, 0xb5b9_9394_c7e6_9938),
    ("W6/msgpack_fields", 500_000, 5, 0x1a47_483a_cea5_bea8),
    ("W6/otlp_typed", 260_000, 2, 0xfd04_489d_22f3_831f),
    ("W6/otlp_fields", 325_000, 2, 0xfd04_489d_22f3_831f),
    ("W7/firstset_xml", 1_801, 211, 0xd906_e1fb_ff58_165c),
    ("W7/numeric12_json", 283_500, 15, 0xf82a_3644_cf1c_ce9b),
    ("W7/numeric12_xml", 1_026, 4_022, 0x3b03_d4c4_fac9_ef69),
    ("W7/numeric12_fields", 378_000, 15, 0xf82a_3644_cf1c_ce9b),
    ("W7/sep1_json", 511_000, 15, 0x4627_357a_8fa9_7a3c),
    ("W7/sep1_xml", 4_451, 4_022, 0x86bb_3dd9_7c96_23c3),
    ("W7/sep1_fields", 2_073_000, 15, 0x4627_357a_8fa9_7a3c),
    ("W7/sep2_json", 256_000, 15, 0xf3d5_23ca_ad9b_4441),
    ("W7/sep2_xml", 2_218, 4_022, 0xdc53_327c_3887_9c74),
    ("W7/sep2_fields", 1_026_000, 15, 0xf3d5_23ca_ad9b_4441),
    ("W7/sep4_json", 130_000, 15, 0xc9e3_02b1_6417_e34b),
    ("W7/sep4_xml", 1_354, 4_022, 0x283d_d1f8_18f2_0927),
    ("W7/sep4_fields", 514_000, 15, 0xc9e3_02b1_6417_e34b),
    ("W7/sep8_json", 65_000, 15, 0xb3b9_e629_3565_5be4),
    ("W7/sep8_xml", 639, 4_022, 0x8faa_b2e4_1f1c_93e6),
    ("W7/sep8_fields", 252_000, 15, 0xb3b9_e629_3565_5be4),
    ("W7/rowsfirst_json", 3_750_000, 4, 0x4483_a353_3008_efc1),
    ("W7/rowsfirst_fields", 3_000_000, 4, 0x4483_a353_3008_efc1),
    ("W7/rowslast_json", 1_325_000, 4, 0x02b6_7b23_fca1_16dc),
    ("W7/rowslast_fields", 2_450_000, 4, 0x02b6_7b23_fca1_16dc),
    ("W7/gzip_ndjson30", 124_000, 5, 0x714e_a3da_5694_8b9c),
    ("W7/short_count", 196_722, 61, 0xfa37_3a48_525e_d1d7),
    ("W7/short_fields", 106_558, 61, 0xd772_89c7_9f3a_c0b2),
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

/// The pass's digest once one more record returns `outcome`: xxh3-64 over the digest so far and the
/// outcome, so the same outcomes in another order give another digest.
#[must_use]
pub fn chain(digest: u64, outcome: u64) -> u64 {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&digest.to_le_bytes());
    bytes[8..].copy_from_slice(&outcome.to_le_bytes());
    digest_of(&bytes)
}

/// The digest of a pass whose records return `outcomes` in order.
#[must_use]
#[allow(
    dead_code,
    reason = "tests/arm_digests.rs rebuilds each digest with it"
)]
pub fn digest(outcomes: impl IntoIterator<Item = u64>) -> u64 {
    outcomes.into_iter().fold(0, chain)
}

/// Every batch arm's row id, records in a pass and committed digest.
#[allow(
    dead_code,
    reason = "tests/arm_digests.rs rebuilds each digest from it"
)]
pub fn passes() -> impl Iterator<Item = (&'static str, usize, u64)> {
    PASSES
        .iter()
        .map(|&(id, _, records, digest)| (id, records, digest))
}

/// One iteration of a batch arm: `record(i)` for each of the `len` records in order, folded into
/// the pass's digest, and the number done.
pub fn pass(len: usize, mut record: impl FnMut(usize) -> u64 + 'static) -> BatchIteration {
    Box::new(move |_| {
        let digest = (0..len).fold(0_u64, |digest, i| chain(digest, record(i)));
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
