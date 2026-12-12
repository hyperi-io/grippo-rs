// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/quoted.rs
// Purpose:   Where a quoted string's text stops: a quote, a backslash or a control byte
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where the text of a quoted string stops.
//!
//! [`stop`] finds the first `"` or `\`. [`stop_or_control`] stops at a byte
//! below 0x20 too, which JSON bars from a string, in the same pass: the three
//! tests make one mask a step, after sonic-rs's `skip_string`. A step is 32
//! bytes where AVX2 is compiled in, and past the first step a long string is
//! read 128 bytes to a test, as memchr does. Any other x86-64 steps 16. Every other
//! target reads a word of 8. The bytes after the last whole step are read one
//! at a time, so no read passes the end of the slice.

/// The first `"` or `\` in `h`.
#[inline]
#[must_use]
pub fn stop(h: &[u8]) -> Option<usize> {
    scan::<false>(h)
}

/// The first `"`, `\` or byte below 0x20 in `h`.
#[inline]
#[must_use]
pub fn stop_or_control(h: &[u8]) -> Option<usize> {
    scan::<true>(h)
}

/// `h` as text, checked as UTF-8 only where it holds a byte past ASCII.
#[allow(unsafe_code, reason = "bytes that are all ASCII are UTF-8")]
#[inline]
#[must_use]
pub fn text(h: &[u8]) -> Option<&str> {
    if h.is_ascii() {
        // SAFETY: bytes that are all ASCII are UTF-8.
        Some(unsafe { std::str::from_utf8_unchecked(h) })
    } else {
        std::str::from_utf8(h).ok()
    }
}

/// What the whole steps of a slice found.
enum Steps {
    /// A stop byte at this offset.
    Stop(usize),
    /// No stop byte in the whole steps, which end at this offset.
    Through(usize),
}

#[inline]
fn scan<const CONTROL: bool>(h: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    let steps = x86::steps::<CONTROL>(h);
    #[cfg(not(target_arch = "x86_64"))]
    let steps = words::<CONTROL>(h);
    match steps {
        Steps::Stop(at) => Some(at),
        Steps::Through(at) => by_byte::<CONTROL>(h, at),
    }
}

/// The first stop byte at or after `at`, a byte at a time.
#[inline]
fn by_byte<const CONTROL: bool>(h: &[u8], at: usize) -> Option<usize> {
    h.get(at..)?
        .iter()
        .position(|&b| b == b'"' || b == b'\\' || (CONTROL && b < 0x20))
        .map(|i| at + i)
}

/// Whole words of 8 bytes, tested with word arithmetic.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
fn words<const CONTROL: bool>(h: &[u8]) -> Steps {
    const ONES: u64 = u64::from_le_bytes([1; 8]);
    const HIGH: u64 = u64::from_le_bytes([0x80; 8]);
    let (chunks, _) = h.as_chunks::<8>();
    for (n, chunk) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(*chunk);
        let quote = w ^ (ONES * u64::from(b'"'));
        let backslash = w ^ (ONES * u64::from(b'\\'));
        // The high bit of the first stop byte is set. A later byte's may be
        // set too and is never read.
        let mut hit = quote.wrapping_sub(ONES) & !quote | backslash.wrapping_sub(ONES) & !backslash;
        if CONTROL {
            hit |= w.wrapping_sub(ONES * 0x20) & !w;
        }
        hit &= HIGH;
        if hit != 0 {
            return Steps::Stop(n * 8 + (hit.trailing_zeros() / 8) as usize);
        }
    }
    Steps::Through(chunks.len() * 8)
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    #[cfg(target_feature = "avx2")]
    use std::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_max_epu8, _mm256_min_epu8, _mm256_movemask_epi8,
        _mm256_or_si256, _mm256_set1_epi8,
    };
    use std::arch::x86_64::{
        _mm_cmpeq_epi8, _mm_max_epu8, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    };

    use super::Steps;
    use crate::sub::kernel::kernel::x86::load16;
    #[cfg(target_feature = "avx2")]
    use crate::sub::kernel::kernel::x86::load32;

    const QUOTE: i8 = 0x22;
    const BACKSLASH: i8 = 0x5C;
    /// The highest control byte.
    const CONTROL_TOP: i8 = 0x1F;

    /// The whole steps of `h`, at the widest this build has.
    #[cfg(target_feature = "avx2")]
    #[allow(
        unsafe_code,
        reason = "a #[target_feature] function is called only where its feature is compiled in"
    )]
    #[inline]
    pub(super) fn steps<const CONTROL: bool>(h: &[u8]) -> Steps {
        // SAFETY: this function builds only with `target_feature = "avx2"`, so
        // every CPU this binary runs on has AVX2.
        unsafe { avx2::<CONTROL>(h) }
    }

    /// The whole steps of `h`, at the widest this build has.
    #[cfg(not(target_feature = "avx2"))]
    #[allow(
        unsafe_code,
        reason = "a #[target_feature] function is called only where its feature is compiled in"
    )]
    #[inline]
    pub(super) fn steps<const CONTROL: bool>(h: &[u8]) -> Steps {
        // SAFETY: SSE2 is part of x86-64, so every CPU this binary runs on has it.
        unsafe { sse2::<CONTROL>(h, 0) }
    }

    /// One step of 32 bytes, blocks of 128 while none holds a stop, steps of
    /// 32 to place one, then one of 16.
    #[cfg(target_feature = "avx2")]
    #[inline]
    #[target_feature(enable = "avx2")]
    fn avx2<const CONTROL: bool>(h: &[u8]) -> Steps {
        let quote = _mm256_set1_epi8(QUOTE);
        let backslash = _mm256_set1_epi8(BACKSLASH);
        let top = _mm256_set1_epi8(CONTROL_TOP);
        // The larger of a byte and 0x1F, unsigned, is 0x1F only where the byte
        // isn't above it.
        let control = |bytes: __m256i| _mm256_cmpeq_epi8(_mm256_max_epu8(bytes, top), top);
        let either = |bytes: __m256i| {
            _mm256_or_si256(
                _mm256_cmpeq_epi8(bytes, quote),
                _mm256_cmpeq_epi8(bytes, backslash),
            )
        };
        let stops = |bytes: __m256i| {
            if CONTROL {
                _mm256_or_si256(either(bytes), control(bytes))
            } else {
                either(bytes)
            }
        };
        let step = |at: usize| -> Option<u32> {
            let bytes = load32(h.get(at..)?.first_chunk::<32>()?);
            Some(_mm256_movemask_epi8(stops(bytes)).cast_unsigned())
        };
        let mut at = 0;
        // Most strings are short, so the first step runs before any block.
        match step(at) {
            Some(0) => at += 32,
            Some(mask) => return Steps::Stop(mask.trailing_zeros() as usize),
            None => return sse2::<CONTROL>(h, at),
        }
        while let Some(block) = h.get(at..).and_then(<[u8]>::first_chunk::<128>) {
            let (vectors, _) = block.as_chunks::<32>();
            let lanes: [__m256i; 4] = std::array::from_fn(|i| load32(&vectors[i]));
            let mut any = _mm256_or_si256(
                _mm256_or_si256(either(lanes[0]), either(lanes[1])),
                _mm256_or_si256(either(lanes[2]), either(lanes[3])),
            );
            if CONTROL {
                // The least of the four bytes at a place is a control byte only
                // where one of them is.
                let least = _mm256_min_epu8(
                    _mm256_min_epu8(lanes[0], lanes[1]),
                    _mm256_min_epu8(lanes[2], lanes[3]),
                );
                any = _mm256_or_si256(any, control(least));
            }
            if _mm256_movemask_epi8(any) != 0 {
                break;
            }
            at += 128;
        }
        while let Some(mask) = step(at) {
            if mask != 0 {
                return Steps::Stop(at + mask.trailing_zeros() as usize);
            }
            at += 32;
        }
        sse2::<CONTROL>(h, at)
    }

    /// Steps of 16 bytes from `at`.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn sse2<const CONTROL: bool>(h: &[u8], mut at: usize) -> Steps {
        let quote = _mm_set1_epi8(QUOTE);
        let backslash = _mm_set1_epi8(BACKSLASH);
        let top = _mm_set1_epi8(CONTROL_TOP);
        while let Some(step) = h.get(at..).and_then(<[u8]>::first_chunk::<16>) {
            let bytes = load16(step);
            let mut stops = _mm_or_si128(
                _mm_cmpeq_epi8(bytes, quote),
                _mm_cmpeq_epi8(bytes, backslash),
            );
            if CONTROL {
                let control = _mm_cmpeq_epi8(_mm_max_epu8(bytes, top), top);
                stops = _mm_or_si128(stops, control);
            }
            let mask = _mm_movemask_epi8(stops).cast_unsigned();
            if mask != 0 {
                return Steps::Stop(at + mask.trailing_zeros() as usize);
            }
            at += 16;
        }
        Steps::Through(at)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{stop, stop_or_control, text};

    fn reference(h: &[u8], control: bool) -> Option<usize> {
        h.iter()
            .position(|&b| b == b'"' || b == b'\\' || (control && b < 0x20))
    }

    /// Every byte value at every place of a 32-byte step, two 128-byte blocks,
    /// 32-byte steps, a 16-byte step and the bytes after them, in text that
    /// holds no other stop.
    #[test]
    fn every_byte_at_every_place_of_a_step_and_its_tail() {
        for len in [
            1, 7, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 159, 160, 161, 287, 288, 289, 401,
        ] {
            for at in 0..len {
                for byte in 0..=u8::MAX {
                    let mut h = vec![b'a'; len];
                    h[at] = byte;
                    assert_eq!(
                        stop(&h),
                        reference(&h, false),
                        "{byte:#04x} at {at} of {len}"
                    );
                    assert_eq!(
                        stop_or_control(&h),
                        reference(&h, true),
                        "{byte:#04x} at {at} of {len}"
                    );
                }
            }
        }
    }

    /// Text is what std reads it as, at each length around a vector step and for each kind of byte
    /// past ASCII: a lead with no continuation, a stray continuation, an overlong form, a
    /// surrogate, a character cut short, and a whole one.
    #[test]
    fn text_is_what_std_reads_as_utf8() {
        let cases: &[&[u8]] = &[
            b"",
            b"plain ascii",
            "caf\u{e9}".as_bytes(),
            "\u{20ac}\u{1F600}".as_bytes(),
            b"\xc3",
            b"\x80",
            b"\xc0\x80",
            b"\xed\xa0\x80",
            b"\xf0\x9f\x98",
            b"\xff",
            b"a\x00b",
        ];
        for &case in cases {
            assert_eq!(text(case), std::str::from_utf8(case).ok(), "{case:?}");
        }
        for len in [1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 300] {
            for tail in ["", "\u{e9}", "\u{1F600}"] {
                let mut bytes = vec![b'a'; len];
                bytes.extend_from_slice(tail.as_bytes());
                assert_eq!(
                    text(&bytes),
                    std::str::from_utf8(&bytes).ok(),
                    "{len} {tail:?}"
                );
                if !tail.is_empty() {
                    bytes.pop();
                    assert_eq!(text(&bytes), None, "{len} {tail:?} cut");
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn text_is_std_from_utf8_on_any_bytes(
            h in prop::collection::vec(
                prop::sample::select(b"ab \x00\x7f\x80\xbf\xc2\xc3\xe2\xed\xf0\xf4\xff".to_vec()),
                0..200,
            ),
        ) {
            prop_assert_eq!(text(&h), std::str::from_utf8(&h).ok());
        }

        #[test]
        fn a_stop_is_the_byte_loops_stop(
            h in prop::collection::vec(prop::sample::select(b"ab \"\\\x00\x1f\x20\x7f\x80\xff".to_vec()), 0..200),
        ) {
            prop_assert_eq!(stop(&h), reference(&h, false));
            prop_assert_eq!(stop_or_control(&h), reference(&h, true));
        }
    }
}
