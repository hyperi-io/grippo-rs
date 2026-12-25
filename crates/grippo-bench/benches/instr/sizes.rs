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
//! ran before over the records in the pass, rounded up. `PASSES` commits the pass's size and two
//! digests. The counted one folds each record's outcome, a length or a count, in order. The other is
//! [`Shown`], the values themselves, taken once in setup. `tests/arm_digests.rs` rebuilds both from
//! the fixture with a reader outside grippo.

use std::cell::RefCell;
use std::hint::black_box;
use std::ops::Range;
use std::rc::Rc;

use bench_harness::{
    Arm, BatchIteration, Iteration, digest_of, row_id, select_all, warm_throwaway,
};
use grippo::parse::Fields;
use grippo_testkit::corpus;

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

/// Row id, iterations, records a pass, the pass's digest and its [`Shown`] of every batch arm. An
/// iteration is one ordered pass over the arm's fixture.
#[rustfmt::skip]
const PASSES: [(&str, usize, usize, u64, u64); 62] = [
    ("W1/flat15_count", 980_000, 5, 0x00a9_e61c_892a_d4af, 0),
    ("W1/flat15_fields", 600_000, 5, 0x9c5b_e33d_907c_ae7a, 0x9bc4_e303_e357_cb9f),
    ("W1/flat15_typed", 158_000, 5, 0x9c5b_e33d_907c_ae7a, 0xa6fe_875d_68ec_7cd8),
    ("W1/flat15_store", 340_000, 5, 0x00a9_e61c_892a_d4af, 0x9bc4_e303_e357_cb9f),
    ("W1/flat30_count", 560_000, 5, 0x4cdf_0cfd_48e5_1672, 0),
    ("W1/flat30_fields", 340_000, 5, 0x9019_4b1f_cd4d_f8a3, 0x301f_1e3e_422d_386a),
    ("W1/flat30_typed", 100_000, 5, 0x9019_4b1f_cd4d_f8a3, 0xe3b0_58e7_3546_5f80),
    ("W1/flat30_store", 240_000, 5, 0x4cdf_0cfd_48e5_1672, 0x301f_1e3e_422d_386a),
    ("W1/nested15_count", 4_065, 935, 0x3691_8d26_4e64_57d4, 0),
    ("W1/nested15_fields", 2_460, 935, 0x68b6_9a2f_75e2_8ed6, 0xb987_a619_48f4_91f8),
    ("W1/nested15_typed", 642, 935, 0xb564_c179_9f36_d11d, 0xfb41_cffe_d634_0c86),
    ("W1/nested15_store", 1_498, 935, 0x3691_8d26_4e64_57d4, 0xb987_a619_48f4_91f8),
    ("W2/grok", 599, 20_050, 0x714c_8e5f_b177_49fc, 0x8417_956f_f452_7bd5),
    ("W2/gsub", 360, 20_050, 0xcc13_fc6d_8a16_2804, 0xd981_8c9a_cbbc_7466),
    ("W2/convert", 275, 20_050, 0xc1ae_6ec1_031d_c34b, 0x8417_956f_f452_7bd5),
    ("W2/date", 404, 20_050, 0x8b57_84ea_7e88_33ce, 0x9a1d_9fea_dc29_1d01),
    ("W2/conditions", 295, 20_050, 0x0b9d_fcb7_6bd4_898a, 0x8417_956f_f452_7bd5),
    ("W2/all", 205, 20_050, 0x7f47_f90c_ad1f_4473, 0x9a1d_9fea_dc29_1d01),
    ("W3/frame", 76_581, 1_123, 0xdb4c_07e4_35f1_34bc, 0x631c_0b58_8036_bf69),
    ("W3/parse", 10_686, 1_123, 0xfeb3_b7c2_8068_2966, 0xd118_78f5_bf14_2aaa),
    ("W3/literals", 6_590, 1_123, 0xd037_f6cd_82ed_90e5, 0x2ad2_3e1f_933f_1a69),
    ("W3/has", 4_364, 1_123, 0x182e_f5e7_e636_d9f8, 0x8d7c_0d10_cd2f_91e3),
    ("W3/scrub", 437, 1_123, 0xcfcd_b705_7cb1_c49a, 0xd578_3c01_78e7_ce59),
    ("W3/scrub_coloured", 437, 1_123, 0xcfcd_b705_7cb1_c49a, 0xeaa6_00c5_1895_3f8e),
    ("W4/copy", 27_350, 4_022, 0x769d_2c53_3cbc_8e8c, 0xa1c6_2f7f_f983_b964),
    ("W4/filters", 142, 4_022, 0x590b_56b6_671a_6654, 0xdcfa_53ec_a153_52cd),
    ("W4/mask", 50, 4_022, 0x4dd6_87e9_8dd7_21eb, 0x68d0_887b_2e21_4d76),
    ("W4/scrub", 50, 4_022, 0xcf89_f233_bb7b_db86, 0x9b97_f509_f468_c78d),
    ("W4/scoped", 50, 4_022, 0xcf89_f233_bb7b_db86, 0x9b97_f509_f468_c78d),
    ("W4/all", 50, 4_022, 0xd536_f0fc_e04c_d8e4, 0xfe06_7022_f374_11c7),
    ("W5/numbers_count", 875_000, 16, 0x991d_e832_5199_4ed4, 0),
    ("W5/numbers_typed", 181_250, 16, 0xf645_bc8d_f1c1_fd3c, 0x24fa_8b8a_7519_83fc),
    ("W5/wide_fields", 310_000, 1, 0x5c98_3a6d_582f_111d, 0xb29e_dc36_f222_ce40),
    ("W5/wide_json", 1_800_000, 1, 0x5ec2_2ba5_6ef5_cb87, 0x6bad_e5d3_37d4_7ccb),
    ("W5/held_store", 250_000, 1, 0xe430_0e8b_c98c_0288, 0x6e15_6fab_6d01_cbf9),
    ("W6/msgpack_typed", 128_000, 5, 0x9c5b_e33d_907c_ae7a, 0xa6fe_875d_68ec_7cd8),
    ("W6/msgpack_fields", 500_000, 5, 0xa8e2_6b6b_ba46_b71a, 0xe105_d24e_3072_9648),
    ("W6/otlp_typed", 260_000, 2, 0xa4ca_e150_bdac_55a3, 0x06a2_e8fa_0cdd_d81e),
    ("W6/otlp_fields", 325_000, 2, 0x6c1d_4462_68f7_ec41, 0xc81b_3eb5_5367_c1a8),
    ("W7/firstset_xml", 1_801, 211, 0xf5cc_3a96_3b19_d788, 0x24cb_85d1_5cf9_9d9d),
    ("W7/numeric12_json", 283_500, 15, 0x23cf_e953_7dd1_6f67, 0xb321_f40b_369d_21ef),
    ("W7/numeric12_xml", 1_025, 4_022, 0x8697_b48c_b744_69d5, 0x1543_f78d_f290_6c2f),
    ("W7/numeric12_fields", 378_000, 15, 0x23cf_e953_7dd1_6f67, 0xb321_f40b_369d_21ef),
    ("W7/sep1_json", 511_000, 15, 0x07f1_40f4_81d5_d134, 0xa038_202d_aeba_f540),
    ("W7/sep1_xml", 4_422, 4_022, 0x0be5_da44_2e8b_1261, 0x127d_5a8c_6f0a_022f),
    ("W7/sep1_fields", 2_073_000, 15, 0x07f1_40f4_81d5_d134, 0xa038_202d_aeba_f540),
    ("W7/sep2_json", 256_000, 15, 0xf2f0_8494_0d13_6205, 0xc867_38be_39f3_4061),
    ("W7/sep2_xml", 2_209, 4_022, 0x378a_3c75_bd06_84f0, 0x176f_b133_b59c_8f6b),
    ("W7/sep2_fields", 1_026_000, 15, 0xf2f0_8494_0d13_6205, 0xc867_38be_39f3_4061),
    ("W7/sep4_json", 130_000, 15, 0x4948_29a9_cbd9_b393, 0x633a_07eb_3bbc_a272),
    ("W7/sep4_xml", 1_351, 4_022, 0xf105_46e1_2243_8333, 0xfabd_9652_ce29_e2c8),
    ("W7/sep4_fields", 514_000, 15, 0x4948_29a9_cbd9_b393, 0x633a_07eb_3bbc_a272),
    ("W7/sep8_json", 65_000, 15, 0x7a7f_1030_e903_7008, 0x45c1_a44d_f3ac_e483),
    ("W7/sep8_xml", 639, 4_022, 0xadde_3176_3859_4536, 0x99b4_e0e1_1a4a_7088),
    ("W7/sep8_fields", 252_000, 15, 0x7a7f_1030_e903_7008, 0x45c1_a44d_f3ac_e483),
    ("W7/rowsfirst_json", 3_750_000, 4, 0xfc71_0c84_8a48_eab4, 0x7176_8135_46b7_9e6b),
    ("W7/rowsfirst_fields", 3_000_000, 4, 0xfc71_0c84_8a48_eab4, 0x7176_8135_46b7_9e6b),
    ("W7/rowslast_json", 1_325_000, 4, 0x924f_8fe1_1956_027a, 0x4d17_2ca3_15eb_9e1d),
    ("W7/rowslast_fields", 2_450_000, 4, 0x924f_8fe1_1956_027a, 0x4d17_2ca3_15eb_9e1d),
    ("W7/gzip_ndjson30", 124_000, 5, 0x9019_4b1f_cd4d_f8a3, 0x4aa5_54d4_6e41_c8c1),
    ("W7/short_count", 196_722, 61, 0xd143_9c7f_df8d_2d5b, 0),
    ("W7/short_fields", 106_558, 61, 0x2fae_a2d6_118e_8c92, 0x2613_45e0_77af_5503),
];

/// The iteration count in either table for the row id `id`.
fn lookup(id: &str) -> Option<usize> {
    let record = SIZES.iter().find(|(have, _)| *have == id);
    let pass = || PASSES.iter().find(|(have, ..)| *have == id);
    record
        .map(|&(_, n)| n)
        .or_else(|| pass().map(|&(_, n, ..)| n))
}

thread_local! {
    /// For each arm declared on this thread, its setup and one iteration held to what it commits,
    /// which `tests/arm_digests.rs` runs.
    pub static CHECKS: RefCell<Vec<Box<dyn Fn()>>> = const { RefCell::new(Vec::new()) };
}

/// The record or prepare arm `name` of `workload`, counting its entry in the table and expecting
/// `digest` of every iteration.
///
/// # Panics
///
/// When the arm has no entry.
pub fn arm(
    workload: &str,
    name: impl Into<String>,
    digest: u64,
    setup: impl Fn() -> Iteration + 'static,
) -> Arm {
    let name = name.into();
    let id = row_id(workload, &name);
    let n = SIZES.iter().find(|(have, _)| *have == id).map(|&(_, n)| n);
    let n = n.unwrap_or_else(|| panic!("{id} has no iteration count in sizes.rs"));
    let setup = Rc::new(setup);
    let check = Rc::clone(&setup);
    CHECKS.with_borrow_mut(|checks| {
        checks.push(Box::new(move || assert_eq!(check()(0), digest, "{id}")));
    });
    Arm::new(name, n, move || setup())
        .expect(digest)
        .interference_sensitive(false)
}

/// The batch arm `name` of `workload`, counting its entry in the pass table and expecting its digest.
///
/// # Panics
///
/// When the arm has no entry.
pub fn batch(workload: &str, name: impl Into<String>, setup: impl Fn() -> Pass + 'static) -> Arm {
    let name = name.into();
    let id = row_id(workload, &name);
    let row = PASSES.iter().find(|(have, ..)| *have == id);
    let &(_, n, b, digest, want) =
        row.unwrap_or_else(|| panic!("{id} has no pass entry in sizes.rs"));
    let checked = Rc::new(move |warmer: Warmer| {
        let (one, shown) = setup()(warmer);
        assert_eq!(
            shown, want,
            "{id}: the values differ from the ones sizes.rs commits"
        );
        one
    });
    let (check, label) = (Rc::clone(&checked), row_id(workload, &name));
    CHECKS.with_borrow_mut(|checks| {
        checks.push(Box::new(move || {
            let done = check(|warm| warm())(0);
            assert_eq!(done, (digest, b as u64), "{label}: the digest and records");
        }));
    });
    Arm::batch(name, n, b, move || checked(|warm| warm_throwaway(warm)))
        .expect(digest)
        .non_resettable()
        .interference_sensitive(false)
}

/// The tags of the corpus's JSON records.
pub const JSON: [&str; 2] = ["json", "ndjson"];

/// What `take` makes of the corpus's records under `tags`, in order.
pub fn pick<T>(tags: &[&str], mut take: impl FnMut(&[u8]) -> Option<T>) -> Vec<T> {
    let mut out = Vec::new();
    corpus::for_each_record_of(tags, |r| out.extend(take(r.bytes)));
    out
}

/// The records an arm reads, in the order it reads them, each folded into its row's fingerprint.
pub fn inputs(records: Vec<Vec<u8>>) -> &'static [Vec<u8>] {
    select_all(&records);
    Vec::leak(records)
}

/// A hash of the values a pass produced, each framed by its length.
#[derive(Default)]
pub struct Shown(pub u64);

impl Shown {
    pub fn text(&mut self, item: impl AsRef<[u8]>) {
        let item = item.as_ref();
        let len = (item.len() as u64).to_le_bytes();
        self.0 = digest_of(&[&self.0.to_le_bytes(), &len, item].concat());
    }

    /// Each field's name and value, in order.
    pub fn fields(&mut self, fields: &Fields<'_>) {
        for (name, value) in fields.iter() {
            self.text(name);
            self.text(&value.bytes);
        }
    }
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

/// Every batch arm's row id, records in a pass and two committed digests.
#[allow(
    dead_code,
    reason = "tests/arm_digests.rs rebuilds each digest from it"
)]
pub fn passes() -> impl Iterator<Item = (&'static str, usize, [u64; 2])> {
    PASSES
        .iter()
        .map(|&(id, _, records, digest, shown)| (id, records, [digest, shown]))
}

/// What runs an arm's warming pass: the harness's own counter in the bench, a plain call in a test.
pub type Warmer = fn(&mut dyn FnMut());

/// A batch arm once built: it warms, then gives its iteration and the [`Shown`] of one pass.
pub type Pass = Box<dyn FnOnce(Warmer) -> (BatchIteration, u64)>;

/// One iteration of a batch arm: `run` on each of the `len` records in order, its outcomes folded
/// into the pass's digest, and the number done.
///
/// Two uncounted passes run first. One warms the arm. In the other `show` hashes what `run` left in
/// `state` after each record, and drops anything there that the count must not start with.
pub fn pass<S: 'static>(
    len: usize,
    mut state: S,
    run: impl Fn(&mut S, usize) -> u64 + 'static,
    show: impl Fn(&mut S, usize, &mut Shown) + 'static,
) -> Pass {
    // The check and the count share this one copy of the loop, so the check costs the count nothing.
    let fold = move |state: &mut S, records: Range<usize>| {
        records.fold(STEP, |digest, i| chain(digest, run(state, i)))
    };
    Box::new(move |warmer| {
        warmer(&mut || {
            black_box(fold(&mut state, 0..len));
        });
        let mut shown = Shown::default();
        for i in 0..len {
            fold(&mut state, i..i + 1);
            show(&mut state, i, &mut shown);
        }
        let one = move |_| (fold(&mut state, 0..len), len as u64);
        (Box::new(one), shown.0)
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
