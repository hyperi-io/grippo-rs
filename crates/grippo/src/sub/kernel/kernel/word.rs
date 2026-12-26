// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/word.rs
// Purpose:   Where a value ends, found eight bytes at a time in a word
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where a value ends, found a `u64` of eight bytes at a time.
//!
//! [`low`] and [`equal`] each mark the first byte of a word that is a space
//! or control byte, or is one given byte. [`until`] reads a slice by words,
//! takes the marked byte, and tests it against the exact stop. There is no
//! table and no `unsafe`, and the bytes after the last whole word are read one
//! at a time.

const ONES: u64 = 0x0101_0101_0101_0101;
/// The top bit of each lane, which a byte past ASCII has set.
pub const TOPS: u64 = 0x8080_8080_8080_8080;

/// A set top bit for the first byte of `word` that is 0x20 or less. A byte
/// after it may be set when it isn't, because the borrow runs up the word.
///
/// A byte under 0x21 borrows into its top bit when 0x21 comes off it, and a
/// byte from 0x80 up is dropped by `!word`.
#[inline]
#[must_use]
pub const fn low(word: u64) -> u64 {
    word.wrapping_sub(0x21 * ONES) & !word & TOPS
}

/// A set top bit for each byte of `word` under `n`, 1 to 128. Every lane is exact, because the sum
/// is of seven bits a lane and never carries.
#[inline]
#[must_use]
pub const fn below(word: u64, n: u8) -> u64 {
    !(((word & !TOPS) + (0x80 - n as u64) * ONES) | word) & TOPS
}

/// A set top bit for the first byte of `word` equal to `byte`, with the
/// same caveat as [`low`] for the bytes after it.
#[inline]
#[must_use]
pub const fn equal(word: u64, byte: u8) -> u64 {
    let diff = word ^ (byte as u64 * ONES);
    diff.wrapping_sub(ONES) & !diff & TOPS
}

/// Bytes at the start of `h` before the first one `stop` holds for.
///
/// `near` marks, as [`low`] does, the first byte of a word that `stop` holds
/// for, and may mark others. A marked byte `stop` rejects is passed over.
#[inline]
pub fn until(h: &[u8], near: impl Fn(u64) -> u64, stop: impl Fn(u8) -> bool) -> usize {
    let mut at = 0;
    while let Some(chunk) = h[at..].first_chunk::<8>() {
        let marks = near(u64::from_le_bytes(*chunk));
        if marks == 0 {
            at += 8;
            continue;
        }
        at += (marks.trailing_zeros() / 8) as usize;
        if stop(h[at]) {
            return at;
        }
        at += 1;
    }
    at + h[at..]
        .iter()
        .position(|&b| stop(b))
        .unwrap_or(h.len() - at)
}
