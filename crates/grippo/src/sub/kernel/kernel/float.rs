// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/float.rs
// Purpose:   A float of epoch seconds or milliseconds as a whole count of a decimal unit
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A float as a count of `1 / pow` of its unit, where the float is the decimal `{}` prints for it.
//!
//! The count is the float times `pow`, rounded to the nearest integer by the one instruction every
//! x86-64 processor has for it. The size test on the count is the range test of the constructor
//! that follows, and the division back is the test that the float is that decimal.

/// A count of millionths [`micros`] gives is below this in size: 2^33 whole units, which is the
/// year 2242 for seconds and inside jiff's range (3.7e17).
const MICROS: i64 = 8_589_934_592_000_000;

/// A count of thousandths [`thousandths`] gives is below this in size: 2^43 whole units, which is
/// inside jiff's range for milliseconds and past it for seconds.
const THOUSANDTHS: i64 = 8_796_093_022_208_000;

/// A whole count [`whole`] gives is below this in size: 2^53, where doubles stop holding every
/// integer.
const WHOLE: i64 = 9_007_199_254_740_992;

/// `x` as the nearest integer, ties to even, by the instruction C's `llrint` compiles to on x86-64
/// (`cvtsd2si`). A NaN and an `x` past `i64` give `i64::MIN`, which every caller's size test
/// refuses.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[allow(
    unsafe_code,
    clippy::inline_always,
    reason = "one instruction, and a call that stays costs more"
)]
#[inline(always)]
#[must_use]
pub fn nearest(x: f64) -> i64 {
    use core::arch::x86_64::{_mm_cvtsd_si64, _mm_set_sd};
    // SAFETY: the cfg compiles this only for a target with SSE2, which the instruction needs.
    unsafe { _mm_cvtsd_si64(_mm_set_sd(x)) }
}

/// `x` as the nearest integer, ties to even, where an `x` of 2^63 or more in size gives `i64::MIN`,
/// as the x86-64 instruction gives it. The comparison is false for a NaN, which takes the same
/// branch, so every target refuses a NaN and an out-of-range `x` the same way. Every target but
/// x86-64 with SSE2 reads it, and the tests hold it to the instruction there.
#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse2"))))]
#[allow(
    clippy::cast_possible_truncation,
    clippy::inline_always,
    reason = "the cast is exact below 2^63 in size, and a call that stays costs more"
)]
#[inline(always)]
#[must_use]
pub fn nearest_portable(x: f64) -> i64 {
    let rounded = x.round_ties_even();
    if rounded.abs() < 9_223_372_036_854_775_808.0 {
        rounded as i64
    } else {
        i64::MIN
    }
}

/// [`nearest_portable`], on the targets that have no instruction for it.
#[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
#[allow(
    clippy::inline_always,
    reason = "a call that stays costs more than the helper it wraps"
)]
#[inline(always)]
#[must_use]
pub fn nearest(x: f64) -> i64 {
    nearest_portable(x)
}

/// `f` as a count of millionths, where `f` is below 2^33 in size and is the decimal of six places
/// or fewer that `{}` prints for it. None for any other `f`, NaN included.
#[allow(
    clippy::inline_always,
    reason = "the test is a few instructions, and a call that stays costs more"
)]
#[inline(always)]
#[must_use]
pub fn micros(f: f64) -> Option<i64> {
    scaled(f, 1e6, MICROS)
}

/// [`micros`] for thousandths: `f` is below 2^43 in size and has three places or fewer.
#[allow(
    clippy::inline_always,
    reason = "the test is a few instructions, and a call that stays costs more"
)]
#[inline(always)]
#[must_use]
pub fn thousandths(f: f64) -> Option<i64> {
    scaled(f, 1e3, THOUSANDTHS)
}

/// [`micros`] for whole units: `f` is below 2^53 in size and a whole number.
#[allow(
    clippy::inline_always,
    reason = "the test is a few instructions, and a call that stays costs more"
)]
#[inline(always)]
#[must_use]
pub fn whole(f: f64) -> Option<i64> {
    scaled(f, 1.0, WHOLE)
}

/// `f` as a count of `1 / pow`, where the count is below `bound` in size and reads back as `f`.
/// The caller picks `bound` so doubles that size are closer together than `1 / pow`, and then at
/// most one count reads back as `f`.
///
/// The product of `f` and `pow` is rounded to a double of its own size, which from 2^52 is a whole
/// step, so `m` can be one count from the decimal the float is. The refusal branch tries the counts
/// either side, in line, so the size test holds for every count returned and the caller's range
/// test on it folds away.
#[allow(
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::inline_always,
    reason = "the comparison is the test, and a call that stays costs more than the helper"
)]
#[inline(always)]
#[must_use]
pub fn scaled(f: f64, pow: f64, bound: i64) -> Option<i64> {
    let m = nearest(f * pow);
    if m <= -bound || m >= bound {
        return None;
    }
    if m as f64 / pow == f {
        return Some(m);
    }
    std::hint::cold_path();
    let below = m - 1;
    if below > -bound && below as f64 / pow == f {
        return Some(below);
    }
    let above = m + 1;
    if above < bound && above as f64 / pow == f {
        return Some(above);
    }
    None
}
