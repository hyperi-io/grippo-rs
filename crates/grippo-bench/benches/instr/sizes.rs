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
    ("W1/flat15_count", 980_000, 5, 0x00a9_e61c_892a_d4af),
    ("W1/flat15_fields", 600_000, 5, 0x9c5b_e33d_907c_ae7a),
    ("W1/flat15_typed", 158_000, 5, 0x9c5b_e33d_907c_ae7a),
    ("W1/flat15_store", 340_000, 5, 0x00a9_e61c_892a_d4af),
    ("W1/flat30_count", 560_000, 5, 0x4cdf_0cfd_48e5_1672),
    ("W1/flat30_fields", 340_000, 5, 0x9019_4b1f_cd4d_f8a3),
    ("W1/flat30_typed", 100_000, 5, 0x9019_4b1f_cd4d_f8a3),
    ("W1/flat30_store", 240_000, 5, 0x4cdf_0cfd_48e5_1672),
    ("W1/nested15_count", 4_065, 935, 0x3691_8d26_4e64_57d4),
    ("W1/nested15_fields", 2_460, 935, 0x68b6_9a2f_75e2_8ed6),
    ("W1/nested15_typed", 642, 935, 0xb564_c179_9f36_d11d),
    ("W1/nested15_store", 1_498, 935, 0x3691_8d26_4e64_57d4),
    ("W2/grok", 599, 20_050, 0x714c_8e5f_b177_49fc),
    ("W2/gsub", 360, 20_050, 0xcc13_fc6d_8a16_2804),
    ("W2/convert", 275, 20_050, 0xc1ae_6ec1_031d_c34b),
    ("W2/date", 404, 20_050, 0x8b57_84ea_7e88_33ce),
    ("W2/conditions", 295, 20_050, 0x0b9d_fcb7_6bd4_898a),
    ("W2/all", 205, 20_050, 0x7f47_f90c_ad1f_4473),
    ("W3/frame", 76_581, 1_123, 0xdb4c_07e4_35f1_34bc),
    ("W3/parse", 10_686, 1_123, 0xfeb3_b7c2_8068_2966),
    ("W3/literals", 6_590, 1_123, 0xd037_f6cd_82ed_90e5),
    ("W3/has", 4_364, 1_123, 0x182e_f5e7_e636_d9f8),
    ("W3/scrub", 437, 1_123, 0xcfcd_b705_7cb1_c49a),
    ("W3/scrub_coloured", 437, 1_123, 0x4fde_ab21_a0a4_ee58),
    ("W4/copy", 27_350, 4_022, 0x769d_2c53_3cbc_8e8c),
    ("W4/filters", 142, 4_022, 0x590b_56b6_671a_6654),
    ("W4/mask", 50, 4_022, 0xbd08_64f8_10f7_626b),
    ("W4/scrub", 50, 4_022, 0x667d_4616_ce5e_dd86),
    ("W4/scoped", 50, 4_022, 0x667d_4616_ce5e_dd86),
    ("W4/all", 50, 4_022, 0xd644_1715_dca7_d727),
    ("W5/numbers_count", 875_000, 16, 0x991d_e832_5199_4ed4),
    ("W5/numbers_typed", 181_250, 16, 0xf645_bc8d_f1c1_fd3c),
    ("W5/wide_fields", 310_000, 1, 0x5c98_3a6d_582f_111d),
    ("W5/wide_json", 1_800_000, 1, 0x5ec2_2ba5_6ef5_cb87),
    ("W5/held_store", 250_000, 1, 0xe430_0e8b_c98c_0288),
    ("W6/msgpack_typed", 128_000, 5, 0x9c5b_e33d_907c_ae7a),
    ("W6/msgpack_fields", 500_000, 5, 0xa8e2_6b6b_ba46_b71a),
    ("W6/otlp_typed", 260_000, 2, 0xa4ca_e150_bdac_55a3),
    ("W6/otlp_fields", 325_000, 2, 0xa4ca_e150_bdac_55a3),
    ("W7/firstset_xml", 1_801, 211, 0xf5cc_3a96_3b19_d788),
    ("W7/numeric12_json", 283_500, 15, 0x23cf_e953_7dd1_6f67),
    ("W7/numeric12_xml", 1_025, 4_022, 0x8697_b48c_b744_69d5),
    ("W7/numeric12_fields", 378_000, 15, 0x23cf_e953_7dd1_6f67),
    ("W7/sep1_json", 511_000, 15, 0x07f1_40f4_81d5_d134),
    ("W7/sep1_xml", 4_422, 4_022, 0x0be5_da44_2e8b_1261),
    ("W7/sep1_fields", 2_073_000, 15, 0x07f1_40f4_81d5_d134),
    ("W7/sep2_json", 256_000, 15, 0xf2f0_8494_0d13_6205),
    ("W7/sep2_xml", 2_209, 4_022, 0x378a_3c75_bd06_84f0),
    ("W7/sep2_fields", 1_026_000, 15, 0xf2f0_8494_0d13_6205),
    ("W7/sep4_json", 130_000, 15, 0x4948_29a9_cbd9_b393),
    ("W7/sep4_xml", 1_351, 4_022, 0xf105_46e1_2243_8333),
    ("W7/sep4_fields", 514_000, 15, 0x4948_29a9_cbd9_b393),
    ("W7/sep8_json", 65_000, 15, 0x7a7f_1030_e903_7008),
    ("W7/sep8_xml", 639, 4_022, 0xadde_3176_3859_4536),
    ("W7/sep8_fields", 252_000, 15, 0x7a7f_1030_e903_7008),
    ("W7/rowsfirst_json", 3_750_000, 4, 0xa57c_6c12_bf14_2499),
    ("W7/rowsfirst_fields", 3_000_000, 4, 0xa57c_6c12_bf14_2499),
    ("W7/rowslast_json", 1_325_000, 4, 0xddfb_4236_b4d8_7ee7),
    ("W7/rowslast_fields", 2_450_000, 4, 0xddfb_4236_b4d8_7ee7),
    ("W7/gzip_ndjson30", 124_000, 5, 0x9019_4b1f_cd4d_f8a3),
    ("W7/short_count", 196_722, 61, 0xd143_9c7f_df8d_2d5b),
    ("W7/short_fields", 106_558, 61, 0x2fae_a2d6_118e_8c92),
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

/// The multiplier of the `FxHash` step, and the digest of a pass before its first record, so a record
/// that returns zero still moves it.
const STEP: u64 = 0x517c_c1b7_2722_0a95;

/// The pass's digest once one more record returns `outcome`: a rotate, an xor and a multiply, so
/// the same outcomes in another order give another digest and the count costs a few instructions.
#[must_use]
#[inline]
pub const fn chain(digest: u64, outcome: u64) -> u64 {
    (digest.rotate_left(5) ^ outcome).wrapping_mul(STEP)
}

/// The digest of a pass whose records return `outcomes` in order.
#[must_use]
#[allow(
    dead_code,
    reason = "tests/arm_digests.rs rebuilds each digest with it"
)]
pub fn digest(outcomes: impl IntoIterator<Item = u64>) -> u64 {
    outcomes.into_iter().fold(STEP, chain)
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
        let digest = (0..len).fold(STEP, |digest, i| chain(digest, record(i)));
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
