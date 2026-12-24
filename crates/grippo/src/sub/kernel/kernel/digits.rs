// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/digits.rs
// Purpose:   ASCII digits read as a number, eight to a word
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! ASCII digits read as a number, eight to a `u64`.
//!
//! A digit's byte XOR 0x30 is 0 to 9 and no other byte is, so one add and one
//! OR find a lane that isn't a digit ([`not_digits`]). A multiply by
//! 10 * 256 + 1 leaves each pair's value in its second byte, then one by
//! 100 * 2^16 + 1 each quad's, then one by 10,000 * 2^32 + 1 the number
//! ([`value`]). [`read`] chains eight at a time to 19 digits, where the
//! standard library's parse is an out-of-line call. There is no table and no
//! `unsafe`.

#![allow(
    clippy::inline_always,
    reason = "each helper is a few instructions, and a call that stays costs more than the helper"
)]

/// The lanes of eight ASCII digits XOR this are the digits' values.
pub const ZEROS: u64 = 0x3030_3030_3030_3030;

/// A multiplier that leaves each digit pair's value, tens digit first, in the pair's second byte.
pub const PAIR: u64 = (10 << 8) | 1;

/// The most digits [`read`] takes: 19 of them always fit a `u64`.
pub const MAX_DIGITS: usize = 19;

/// A set bit in the high nibble of each lane of `lanes` that isn't 0 to 9, and
/// zero when every lane is. Only a lane of 0xFA or more carries into its
/// neighbour, and that lane is flagged itself.
#[inline(always)]
#[must_use]
pub const fn not_digits(lanes: u64) -> u64 {
    (lanes.wrapping_add(0x0606_0606_0606_0606) | lanes) & 0xF0F0_F0F0_F0F0_F0F0
}

/// The number eight digit values spell, the first in the lowest byte. Each lane
/// must be 0 to 9, as [`not_digits`] says.
#[inline(always)]
#[must_use]
pub const fn value(lanes: u64) -> u64 {
    let pairs = (lanes.wrapping_mul(PAIR) >> 8) & 0x00FF_00FF_00FF_00FF;
    let quads = (pairs.wrapping_mul((100 << 16) | 1) >> 16) & 0x0000_FFFF_0000_FFFF;
    quads.wrapping_mul((10_000 << 32) | 1) >> 32
}

/// `n` shifted left by eight digits and `word`'s eight digits added, or `None` when a byte of
/// `word` isn't a digit.
#[inline(always)]
const fn step(n: u64, word: &[u8; 8]) -> Option<u64> {
    let lanes = u64::from_le_bytes(*word) ^ ZEROS;
    if not_digits(lanes) != 0 {
        return None;
    }
    Some(n * 100_000_000 + value(lanes))
}

/// `n` shifted left by the digits of `rest` and those digits added, or `None` for a byte that
/// isn't one.
#[inline(always)]
fn bytes(mut n: u64, rest: &[u8]) -> Option<u64> {
    for &byte in rest {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        n = n * 10 + u64::from(digit);
    }
    Some(n)
}

/// The number `text` spells with an optional sign, or `None` for any other
/// text and for more than 18 digits, which may pass `i64`.
#[inline]
#[must_use]
pub fn signed(text: &[u8]) -> Option<i64> {
    if matches!(text.len(), 1..8)
        && let Some(n) = bytes(0, text)
    {
        return Some(n.cast_signed());
    }
    signed_or_long(text)
}

/// [`signed`] for any text, out of line as the word constants take registers its caller would save.
#[inline(never)]
fn signed_or_long(text: &[u8]) -> Option<i64> {
    let (negative, digits) = match text {
        [b'-', digits @ ..] => (true, digits),
        [b'+', digits @ ..] | digits => (false, digits),
    };
    if digits.len() >= MAX_DIGITS {
        return None;
    }
    let n = read(digits)?.cast_signed();
    Some(if negative { -n } else { n })
}

/// The number `digits` spells, or `None` for no digits, a byte that isn't an
/// ASCII digit, or more than [`MAX_DIGITS`] of them.
#[inline(always)]
#[must_use]
pub fn read(digits: &[u8]) -> Option<u64> {
    if digits.len().wrapping_sub(1) >= MAX_DIGITS {
        return None;
    }
    let mut n: u64 = 0;
    let mut rest = digits;
    // 19 digits hold at most two words.
    if let Some((word, after)) = rest.split_first_chunk::<8>() {
        n = step(n, word)?;
        rest = after;
        if let Some((word, after)) = rest.split_first_chunk::<8>() {
            n = step(n, word)?;
            rest = after;
        }
    }
    bytes(n, rest)
}
