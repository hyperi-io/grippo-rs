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
//! read 128 bytes to a test, as memchr does. Any other x86-64 steps 16. NEON steps
//! 16 and reads 64 bytes to a test past the first step. Every other target reads a
//! word of 8. The bytes after the last whole step are read one
//! at a time, so no read passes the end of the slice.

/// The first `"` or `\` in `h`.
#[cfg(test)]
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

/// What the backslashes of a string are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escapes {
    /// The string holds no backslash.
    None,
    /// Every escape is `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` or `\u` with four hex digits
    /// that don't open a surrogate, so each reads as one character.
    Plain,
    /// Some escape isn't one of those, or the string ends inside it. The offset is its first
    /// backslash, where a full check of the escapes starts.
    From(usize),
}

/// Where the string whose text starts at `h[0]` ends: the offset of its closing quote, and what
/// its escapes are. A backslash passes the byte after it unread. `None` where a byte below 0x20
/// or the end of `h` comes first.
#[inline]
#[must_use]
pub fn string_end(h: &[u8]) -> Option<(usize, Escapes)> {
    let (mut from, mut first, mut plain) = (0, None, true);
    loop {
        let at = from + scan::<true>(h.get(from..)?)?;
        match h[at] {
            b'"' => {
                let escapes = match first {
                    None => Escapes::None,
                    Some(_) if plain => Escapes::Plain,
                    Some(first) => Escapes::From(first),
                };
                return Some((at, escapes));
            }
            b'\\' => {
                first.get_or_insert(at);
                plain &= plain_escape(h, at + 1);
                from = at + 2;
            }
            _ => return None,
        }
    }
}

/// Whether the escape whose backslash sits before `h[at]` is one of [`Escapes::Plain`]'s.
#[inline]
fn plain_escape(h: &[u8], at: usize) -> bool {
    match h.get(at) {
        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => true,
        // A hex digit D opens 0xD800..=0xDFFF, the surrogates, which need a pair.
        Some(b'u') => h
            .get(at + 1..)
            .and_then(<[u8]>::first_chunk::<4>)
            .is_some_and(|digits| {
                let [lead, ..] = digits;
                lead | 0x20 != b'd' && digits.iter().all(u8::is_ascii_hexdigit)
            }),
        _ => false,
    }
}

/// `h` as text, checked as UTF-8 only where it holds a byte past ASCII.
#[allow(unsafe_code, reason = "bytes that are all ASCII are UTF-8")]
#[inline]
#[must_use]
pub fn text(h: &[u8]) -> Option<&str> {
    if ascii(h) {
        // SAFETY: bytes that are all ASCII are UTF-8.
        Some(unsafe { std::str::from_utf8_unchecked(h) })
    } else {
        std::str::from_utf8(h).ok()
    }
}

/// Whether every byte of `h` is ASCII: two overlapping loads under 16 bytes, then steps of 16, or of
/// 32 from 32 bytes where AVX2 is compiled in, the last step read again for the tail.
#[inline]
#[cfg_attr(
    not(target_arch = "x86_64"),
    expect(
        clippy::missing_const_for_fn,
        reason = "the x86_64 build calls SIMD loads, which aren't const"
    )
)]
fn ascii(h: &[u8]) -> bool {
    if h.len() >= 16 {
        return cfg_select! {
            all(target_arch = "x86_64", target_feature = "avx2") => {
                if h.len() >= 32 { x86::ascii32(h) } else { x86::ascii(h) }
            }
            all(target_arch = "x86_64", target_feature = "sse2") => x86::ascii(h),
            _ => h.is_ascii(),
        };
    }
    if let (Some(a), Some(b)) = (h.first_chunk::<8>(), h.last_chunk::<8>()) {
        return (u64::from_ne_bytes(*a) | u64::from_ne_bytes(*b)) & 0x8080_8080_8080_8080 == 0;
    }
    if let (Some(a), Some(b)) = (h.first_chunk::<4>(), h.last_chunk::<4>()) {
        return (u32::from_ne_bytes(*a) | u32::from_ne_bytes(*b)) & 0x8080_8080 == 0;
    }
    h.is_ascii()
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
    let steps = cfg_select! {
        all(target_arch = "x86_64", target_feature = "sse2") => x86::steps::<CONTROL>(h),
        all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => {
            neon::steps::<CONTROL>(h)
        }
        _ => words::<CONTROL>(h),
    };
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
#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
)))]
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

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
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

    /// Whether every byte of `h`, 16 or more, is ASCII.
    #[allow(
        unsafe_code,
        reason = "a #[target_feature] function is called only where its feature is compiled in"
    )]
    #[inline]
    pub(super) fn ascii(h: &[u8]) -> bool {
        // SAFETY: SSE2 is part of x86-64, so every CPU this binary runs on has it.
        unsafe { ascii_sse2(h) }
    }

    /// Whether every byte of `h`, 32 or more, is ASCII, in steps of 32 with the last 32 read again.
    #[cfg(target_feature = "avx2")]
    #[allow(
        unsafe_code,
        reason = "a #[target_feature] function is called only where its feature is compiled in"
    )]
    #[inline]
    pub(super) fn ascii32(h: &[u8]) -> bool {
        // SAFETY: this function builds only with `target_feature = "avx2"`, so
        // every CPU this binary runs on has AVX2.
        unsafe { ascii_avx2(h) }
    }

    #[cfg(target_feature = "avx2")]
    #[inline]
    #[target_feature(enable = "avx2")]
    fn ascii_avx2(h: &[u8]) -> bool {
        let Some(last) = h.last_chunk::<32>() else {
            return h.is_ascii();
        };
        let mut any = load32(last);
        for chunk in h.as_chunks::<32>().0 {
            any = _mm256_or_si256(any, load32(chunk));
        }
        _mm256_movemask_epi8(any) == 0
    }

    /// The sign bits of every 16 bytes of `h` and of its last 16, so a tail is read twice, not alone.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn ascii_sse2(h: &[u8]) -> bool {
        let Some(last) = h.last_chunk::<16>() else {
            return h.is_ascii();
        };
        let mut any = load16(last);
        for chunk in h.as_chunks::<16>().0 {
            any = _mm_or_si128(any, load16(chunk));
        }
        _mm_movemask_epi8(any) == 0
    }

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

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod neon {
    use std::arch::aarch64::{
        uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vminq_u8, vorrq_u8,
        vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    };

    use super::Steps;
    use crate::sub::kernel::kernel::neon::load16;

    /// [`whole_steps`], from a caller that has NEON only by this build's `cfg`.
    #[allow(
        unsafe_code,
        reason = "a #[target_feature] function is called only where its feature is compiled in"
    )]
    #[inline]
    pub(super) fn steps<const CONTROL: bool>(h: &[u8]) -> Steps {
        // SAFETY: this module builds only with `target_feature = "neon"`, so
        // every CPU this binary runs on has NEON.
        unsafe { whole_steps::<CONTROL>(h) }
    }

    /// Four bits a lane, as memchr's aarch64 code does in place of a movemask.
    #[inline]
    #[target_feature(enable = "neon")]
    fn nibbles(lanes: uint8x16_t) -> u64 {
        vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(vreinterpretq_u16_u8(
            lanes,
        ))))
    }

    /// One step of 16 bytes, blocks of 64 while none holds a stop, then steps
    /// of 16 to place one.
    #[inline]
    #[target_feature(enable = "neon")]
    fn whole_steps<const CONTROL: bool>(h: &[u8]) -> Steps {
        let quote = vdupq_n_u8(b'"');
        let backslash = vdupq_n_u8(b'\\');
        let space = vdupq_n_u8(0x20);
        let either = |bytes| vorrq_u8(vceqq_u8(bytes, quote), vceqq_u8(bytes, backslash));
        let step = |at: usize| -> Option<u64> {
            let bytes = load16(h.get(at..)?.first_chunk::<16>()?);
            let mut stops = either(bytes);
            if CONTROL {
                stops = vorrq_u8(stops, vcltq_u8(bytes, space));
            }
            Some(nibbles(stops))
        };
        let mut at = 0;
        // Most strings are short, so the first step runs before any block.
        match step(at) {
            Some(0) => at += 16,
            Some(mask) => return Steps::Stop((mask.trailing_zeros() / 4) as usize),
            None => return Steps::Through(0),
        }
        while let Some(block) = h.get(at..).and_then(<[u8]>::first_chunk::<64>) {
            let (vectors, _) = block.as_chunks::<16>();
            let lanes: [uint8x16_t; 4] = std::array::from_fn(|i| load16(&vectors[i]));
            let mut any = vorrq_u8(
                vorrq_u8(either(lanes[0]), either(lanes[1])),
                vorrq_u8(either(lanes[2]), either(lanes[3])),
            );
            if CONTROL {
                // The least of the four bytes at a place is a control byte only
                // where one of them is.
                let least = vminq_u8(vminq_u8(lanes[0], lanes[1]), vminq_u8(lanes[2], lanes[3]));
                any = vorrq_u8(any, vcltq_u8(least, space));
            }
            if nibbles(any) != 0 {
                break;
            }
            at += 64;
        }
        while let Some(mask) = step(at) {
            if mask != 0 {
                return Steps::Stop(at + (mask.trailing_zeros() / 4) as usize);
            }
            at += 16;
        }
        Steps::Through(at)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Escapes, stop, stop_or_control, string_end, text};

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

    /// The string's end by the byte loop: the closing quote and what its escapes are.
    fn reference_end(h: &[u8]) -> Option<(usize, Escapes)> {
        let (mut at, mut first, mut plain) = (0, None, true);
        while let Some(&b) = h.get(at) {
            match b {
                b'"' => {
                    let escapes = match first {
                        None => Escapes::None,
                        Some(_) if plain => Escapes::Plain,
                        Some(first) => Escapes::From(first),
                    };
                    return Some((at, escapes));
                }
                b'\\' => {
                    first.get_or_insert(at);
                    plain &= match h.get(at + 1) {
                        Some(e) if b"\"\\/bfnrt".contains(e) => true,
                        Some(b'u') => h.get(at + 2..at + 6).is_some_and(|d| {
                            d.iter().all(u8::is_ascii_hexdigit) && !matches!(d[0], b'd' | b'D')
                        }),
                        _ => false,
                    };
                    at += 2;
                }
                0..0x20 => return None,
                _ => at += 1,
            }
        }
        None
    }

    /// Every byte at every place of a string that ends in a quote, with each length around a
    /// step, a block and the tail, and a second break after the first.
    #[test]
    fn a_string_ends_where_the_byte_loop_ends_it() {
        for len in [
            0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 160, 161, 287, 288, 289,
            401,
        ] {
            for at in 0..=len {
                for byte in 0..=u8::MAX {
                    let mut h = vec![b'a'; len];
                    h.push(b'"');
                    h.extend_from_slice(b"tail");
                    if at < h.len() {
                        h[at] = byte;
                    }
                    assert_eq!(
                        string_end(&h),
                        reference_end(&h),
                        "{byte:#04x} at {at} of {len}"
                    );
                    // A backslash first, so the byte after it is passed and the next stop is read.
                    let mut e = h.clone();
                    e.insert(0, b'\\');
                    assert_eq!(
                        string_end(&e),
                        reference_end(&e),
                        "\\ then {byte:#04x} at {at} of {len}"
                    );
                }
            }
        }
        assert_eq!(string_end(b""), None);
        assert_eq!(string_end(b"\\"), None);
        assert_eq!(string_end(b"\\\""), None);
        assert_eq!(string_end(b"\\\"\""), Some((2, Escapes::Plain)));
        assert_eq!(string_end(b"ab\""), Some((2, Escapes::None)));
        assert_eq!(string_end(b"a\\u00e9\\n\""), Some((9, Escapes::Plain)));
        assert_eq!(
            string_end(b"a\\ud83d\\ude00\""),
            Some((13, Escapes::From(1)))
        );
        assert_eq!(string_end(b"\\n\\q\""), Some((4, Escapes::From(0))));
        assert_eq!(string_end(b"\\u12\""), Some((4, Escapes::From(0))));
    }

    /// A byte past ASCII at each place of text from 0 to 70 bytes, and none, is told as std tells it.
    #[test]
    fn text_finds_a_byte_past_ascii_at_every_place() {
        for len in 0..=70 {
            let plain = vec![b'a'; len];
            assert_eq!(
                text(&plain),
                Some(std::str::from_utf8(&plain).unwrap()),
                "{len}"
            );
            for at in 0..len {
                for byte in [0x80, 0xc3, 0xff] {
                    let mut h = plain.clone();
                    h[at] = byte;
                    assert_eq!(
                        text(&h),
                        std::str::from_utf8(&h).ok(),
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
        fn a_string_end_is_the_byte_loops_end(
            h in prop::collection::vec(prop::sample::select(b"ab \"\\\x00\x1f\x20\x7f\x80\xffu0dDn".to_vec()), 0..200),
        ) {
            prop_assert_eq!(string_end(&h), reference_end(&h));
        }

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
            h in prop::collection::vec(prop::sample::select(b"ab \"\\\x00\x1f\x20\x7f\x80\xffu0dDn".to_vec()), 0..200),
        ) {
            prop_assert_eq!(stop(&h), reference(&h, false));
            prop_assert_eq!(stop_or_control(&h), reference(&h, true));
        }
    }
}
