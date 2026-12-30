// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/json.rs
// Purpose:   A byte string written as a JSON string, copied a vector at a time and checked as it goes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A string written into a buffer as JSON, after sonic-rs's `format_string`.
//!
//! The bytes are copied 16 at a time and the same 16 are tested for a `"`, a `\` or a byte below
//! 0x20, so a string with nothing to escape is one pass that ends on the closing quote. A string
//! under 16 bytes is two or three loads, which may overlap. The first byte that needs an escape
//! sends the rest down a cold path that reserves the worst case, 6 bytes for each byte, once.
//! Every store lands in room reserved first and no load reads past the end of the string.
//!
//! The same loads report whether the string held a byte past ASCII, so a caller that needs UTF-8
//! checks only a string that has one.

use std::mem::DropGuard;

use crate::sub::core::hex;

/// The letter after the `\` of a byte's escape: `u` for `\u00XX`, 0 for a byte written as it is.
const fn letters(named: bool) -> [u8; 256] {
    let mut table = [0_u8; 256];
    let mut byte = 0;
    while byte < 0x20 {
        table[byte] = b'u';
        byte += 1;
    }
    if named {
        table[0x08] = b'b';
        table[0x0c] = b'f';
    }
    table[0x09] = b't';
    table[0x0a] = b'n';
    table[0x0d] = b'r';
    table[b'"' as usize] = b'"';
    table[b'\\' as usize] = b'\\';
    table
}

/// The escapes `serde_json` writes: U+0008 as `\b` and U+000C as `\f`.
static NAMED: [u8; 256] = letters(true);
/// The escapes with U+0008 as `\u0008` and U+000C as `\u000c`.
static HEXED: [u8; 256] = letters(false);

#[inline]
const fn table<const NAMED_ESCAPES: bool>() -> &'static [u8; 256] {
    if NAMED_ESCAPES { &NAMED } else { &HEXED }
}

/// Appends `s` to `out` as a JSON string, quotes included, and tells whether `s` held a byte past
/// ASCII. `NAMED_ESCAPES` writes U+0008 and U+000C as `\b` and `\f`, else as `\u0008` and
/// `\u000c`. The bytes aren't checked as UTF-8.
#[inline]
pub fn quote<const NAMED_ESCAPES: bool>(out: &mut Vec<u8>, s: &[u8]) -> bool {
    put::<NAMED_ESCAPES, true>(out, s)
}

/// [`quote`] with no quotes.
#[inline]
pub fn escape<const NAMED_ESCAPES: bool>(out: &mut Vec<u8>, s: &[u8]) -> bool {
    put::<NAMED_ESCAPES, false>(out, s)
}

/// Appends `s` to `out` as a JSON string, quotes included.
#[inline]
pub fn quote_str(out: &mut String, s: &str) {
    // Nothing can read `out` before this call returns.
    let bytes = trust_me!(
        "an escape swaps one ASCII byte of `s` for ASCII, so what is appended is UTF-8 whole",
        out.as_mut_vec()
    );
    quote::<true>(bytes, s.as_bytes());
}

/// Appends `s` to `out` as a JSON string, quotes included. `false` where `s` isn't UTF-8, with
/// `out` as it was.
#[inline]
pub fn quote_utf8(out: &mut String, s: &[u8]) -> bool {
    utf8_or_cut(out, s, |out| quote::<true>(out, s))
}

/// Appends `"s":` to `out`, the key of an object's member, after a `,` where `comma` asks for one.
/// `false` where `s` isn't UTF-8, with `out` as it was.
#[inline]
pub fn quote_key(out: &mut String, comma: bool, s: &[u8]) -> bool {
    utf8_or_cut(out, s, |out| {
        cfg_select! {
            all(target_arch = "x86_64", target_feature = "sse2") => {
                x86::put::<true, true, true>(out, comma, s)
            }
            _ => {
                out.extend(comma.then_some(b','));
                let high = portable::<true, true>(out, s);
                out.push(b':');
                high
            }
        }
    })
}

/// Runs `put`, which appends `s` with ASCII around and inside it and tells whether `s` held a byte
/// past ASCII. `false` where `s` isn't UTF-8, with `out` as it was.
#[inline]
fn utf8_or_cut(out: &mut String, s: &[u8], put: impl FnOnce(&mut Vec<u8>) -> bool) -> bool {
    // `cut` takes the bytes off on an unwind out of `put` too.
    let bytes = trust_me!(
        "`s` with ASCII escapes is UTF-8 when `s` is, and `cut` takes any other bytes off again",
        out.as_mut_vec()
    );
    let len = bytes.len();
    let mut cut = DropGuard::new(bytes, |bytes| bytes.truncate(len));
    let utf8 = !put(&mut cut) || std::str::from_utf8(s).is_ok();
    if utf8 {
        DropGuard::dismiss(cut);
    }
    utf8
}

#[inline]
fn put<const NAMED_ESCAPES: bool, const QUOTED: bool>(out: &mut Vec<u8>, s: &[u8]) -> bool {
    cfg_select! {
        all(target_arch = "x86_64", target_feature = "sse2") => {
            x86::put::<NAMED_ESCAPES, QUOTED, false>(out, false, s)
        }
        _ => portable::<NAMED_ESCAPES, QUOTED>(out, s),
    }
}

/// One byte at a time, from the first stop to the next, for a target with no vector step.
#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse2"))))]
fn portable<const NAMED_ESCAPES: bool, const QUOTED: bool>(out: &mut Vec<u8>, s: &[u8]) -> bool {
    use super::quoted::stop_or_control;

    let letters = table::<NAMED_ESCAPES>();
    out.reserve(s.len() + 2);
    if QUOTED {
        out.push(b'"');
    }
    let mut rest = s;
    while let Some(at) = stop_or_control(rest) {
        out.extend_from_slice(&rest[..at]);
        let byte = rest[at];
        let letter = letters[usize::from(byte)];
        out.extend_from_slice(&[b'\\', letter]);
        if letter == b'u' {
            let [hi, lo] = hex::lower(byte);
            out.extend_from_slice(&[b'0', b'0', hi, lo]);
        }
        rest = &rest[at + 1..];
    }
    out.extend_from_slice(rest);
    if QUOTED {
        out.push(b'"');
    }
    !s.is_ascii()
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86 {
    use std::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_cvtsi64_si128, _mm_loadu_si128, _mm_min_epu8,
        _mm_movemask_epi8, _mm_or_si128, _mm_set_epi64x, _mm_set1_epi8, _mm_setzero_si128,
        _mm_storeu_si128,
    };

    use super::{hex, table};

    /// One bit for each of the 16 bytes of `v` that needs an escape: a `"`, a `\` or a byte below
    /// 0x20, which is a byte equal to the smaller of itself and 0x1F.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn stops(v: __m128i) -> u32 {
        let control = _mm_cmpeq_epi8(_mm_min_epu8(v, _mm_set1_epi8(0x1f)), v);
        let quote = _mm_cmpeq_epi8(v, _mm_set1_epi8(b'"'.cast_signed()));
        let backslash = _mm_cmpeq_epi8(v, _mm_set1_epi8(b'\\'.cast_signed()));
        _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(quote, backslash), control)).cast_unsigned()
    }

    /// Whether any of the 16 bytes of `v` is past ASCII.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn high(v: __m128i) -> bool {
        _mm_movemask_epi8(v) != 0
    }

    /// Writes the escape of `byte`, which needs one, at `dst` and returns its length.
    ///
    /// # Safety
    ///
    /// `dst` is valid for 6 bytes of writes.
    #[allow(
        unsafe_code,
        reason = "a store through the pointer the caller reserved room for"
    )]
    #[inline]
    unsafe fn put_escape<const NAMED_ESCAPES: bool>(dst: *mut u8, byte: u8) -> usize {
        let letter = table::<NAMED_ESCAPES>()[usize::from(byte)];
        trust_me!(
            "the caller gives 6 bytes at `dst` and this writes at most 6",
            {
                *dst = b'\\';
                *dst.add(1) = letter;
                if letter != b'u' {
                    return 2;
                }
                *dst.add(2) = b'0';
                *dst.add(3) = b'0';
                let [hi, lo] = hex::lower(byte);
                *dst.add(4) = hi;
                *dst.add(5) = lo;
                6
            }
        )
    }

    /// Copies `s` to `dst` from its start to the first byte that needs an escape, or to its end,
    /// and returns that place, which is `s.len()` where there is none, and whether the bytes it
    /// loaded held one past ASCII.
    ///
    /// # Safety
    ///
    /// `dst` is valid for `s.len()` bytes of writes.
    #[allow(
        unsafe_code,
        reason = "unaligned loads and stores through pointers have no safe form that compiles to one instruction"
    )]
    #[inline]
    #[target_feature(enable = "sse2")]
    unsafe fn first(s: &[u8], dst: *mut u8) -> (usize, bool) {
        let n = s.len();
        let src = s.as_ptr();
        // Counted by `instr_json_write`'s `write` arms.
        trust_me!(
            "each load is inside `s`, and each store in the `n` bytes at `dst`",
            {
                if n >= 16 {
                    let mut seen = _mm_setzero_si128();
                    let mut i = 0;
                    while i + 16 <= n {
                        let v = _mm_loadu_si128(src.add(i).cast());
                        _mm_storeu_si128(dst.add(i).cast(), v);
                        seen = _mm_or_si128(seen, v);
                        let mask = stops(v);
                        if mask != 0 {
                            return (i + mask.trailing_zeros() as usize, high(seen));
                        }
                        i += 16;
                    }
                    if i < n {
                        // The last 16 bytes again, which holds the tail and some bytes already seen.
                        let v = _mm_loadu_si128(src.add(n - 16).cast());
                        _mm_storeu_si128(dst.add(n - 16).cast(), v);
                        seen = _mm_or_si128(seen, v);
                        let mask = stops(v);
                        if mask != 0 {
                            return (n - 16 + mask.trailing_zeros() as usize, high(seen));
                        }
                    }
                    return (n, high(seen));
                }
                if n >= 8 {
                    let lo = src.cast::<u64>().read_unaligned();
                    let hi = src.add(n - 8).cast::<u64>().read_unaligned();
                    dst.cast::<u64>().write_unaligned(lo);
                    dst.add(n - 8).cast::<u64>().write_unaligned(hi);
                    let v = _mm_set_epi64x(hi.cast_signed(), lo.cast_signed());
                    let mask = stops(v);
                    let at = match mask.trailing_zeros() as usize {
                        // No bit set.
                        32 => n,
                        // A bit of `lo`, the first 8 bytes.
                        k @ ..8 => k,
                        // A bit of `hi`, the last 8 bytes.
                        k => n + k - 16,
                    };
                    return (at, high(v));
                }
                // Under 8 bytes, one vector and how many of its lanes are filled. Of 1 to 3 bytes the
                // first lane that stops is its byte's place in `s`.
                let (word, lanes) = if n >= 4 {
                    let lo = src.cast::<u32>().read_unaligned();
                    let hi = src.add(n - 4).cast::<u32>().read_unaligned();
                    dst.cast::<u32>().write_unaligned(lo);
                    dst.add(n - 4).cast::<u32>().write_unaligned(hi);
                    (u64::from(hi) << 32 | u64::from(lo), 8)
                } else if n > 0 {
                    let mut word = 0;
                    for (lane, place) in [0, n / 2, n - 1].into_iter().enumerate() {
                        let byte = *src.add(place);
                        *dst.add(place) = byte;
                        word |= u64::from(byte) << (8 * lane);
                    }
                    (word, 3)
                } else {
                    return (0, false);
                };
                let v = _mm_cvtsi64_si128(word.cast_signed());
                let mask = stops(v) & ((1 << lanes) - 1);
                let at = match mask.trailing_zeros() as usize {
                    32 => n,
                    k @ ..4 => k,
                    k => n + k - 8,
                };
                (at, high(v))
            }
        )
    }

    /// Appends `bytes`, which starts at a byte that needs an escape, as the rest of a string, and
    /// tells whether it held a byte past ASCII.
    #[cold]
    #[inline(never)]
    #[target_feature(enable = "sse2")]
    fn rest<const NAMED_ESCAPES: bool, const QUOTED: bool>(
        out: &mut Vec<u8>,
        bytes: &[u8],
    ) -> bool {
        let total = bytes.len();
        // Each byte takes at most 6 and a vector store writes 16, so `6 * total + 17` holds the
        // escapes of every byte, the last vector store and the closing quote.
        out.reserve(total.saturating_mul(6).saturating_add(17));
        let len = out.len();
        let letters = table::<NAMED_ESCAPES>();
        let src = bytes.as_ptr();
        let mut seen = _mm_setzero_si128();
        let mut byte_seen = 0_u8;
        // A load reads 16 bytes inside `bytes`. The output is at most 6 bytes on for each byte
        // read, so a store of 16 at `put_at` ends before `6 * total + 17`, and an escape for a byte
        // not yet read ends before `6 * total`.
        let written = trust_me!(
            "`start` has `6 * total + 17` bytes of room",
            out.capacity() - len >= 6 * total + 17,
            {
                let start = out.as_mut_ptr().add(len);
                let mut put_at = 0;
                let mut at = 0;
                'escape: loop {
                    put_at += put_escape::<NAMED_ESCAPES>(start.add(put_at), *src.add(at));
                    at += 1;
                    loop {
                        if at + 16 <= total {
                            let vector = _mm_loadu_si128(src.add(at).cast());
                            _mm_storeu_si128(start.add(put_at).cast(), vector);
                            seen = _mm_or_si128(seen, vector);
                            let mask = stops(vector);
                            if mask == 0 {
                                at += 16;
                                put_at += 16;
                                continue;
                            }
                            let skip = mask.trailing_zeros() as usize;
                            at += skip;
                            put_at += skip;
                            continue 'escape;
                        }
                        while at < total {
                            let byte = *src.add(at);
                            if letters[usize::from(byte)] != 0 {
                                continue 'escape;
                            }
                            byte_seen |= byte;
                            *start.add(put_at) = byte;
                            put_at += 1;
                            at += 1;
                        }
                        break 'escape;
                    }
                }
                if QUOTED {
                    *start.add(put_at) = b'"';
                    put_at += 1;
                }
                put_at
            }
        );
        trust_me!(
            "the `written` bytes after `len` were just stored",
            len + written <= out.capacity(),
            out.set_len(len + written)
        );
        high(seen) || byte_seen >= 0x80
    }

    /// Appends `s` to `out` as a JSON string, and tells whether it held a byte past ASCII. A `KEY`
    /// has a `:` after it, and a `,` before it where `comma` asks for one.
    #[inline]
    pub(super) fn put<const NAMED_ESCAPES: bool, const QUOTED: bool, const KEY: bool>(
        out: &mut Vec<u8>,
        comma: bool,
        s: &[u8],
    ) -> bool {
        trust_me!(
            "SSE2 is part of x86-64",
            put_sse2::<NAMED_ESCAPES, QUOTED, KEY>(out, comma, s)
        )
    }

    #[inline]
    #[target_feature(enable = "sse2")]
    fn put_sse2<const NAMED_ESCAPES: bool, const QUOTED: bool, const KEY: bool>(
        out: &mut Vec<u8>,
        comma: bool,
        s: &[u8],
    ) -> bool {
        const { assert!(!KEY || QUOTED) }
        let n = s.len();
        let quote = usize::from(QUOTED);
        let around = if KEY { 4 } else { 2 };
        out.reserve(n + around);
        let mut len = out.len();
        // A comma is one byte, the opening quote the next, `first` writes `n` after it, then the
        // closing quote and a colon. Counted by `instr_json_write`'s `write` arms.
        let (at, high) = trust_me!(
            "`n + around` bytes are reserved after `len`",
            out.capacity() - len >= n + around,
            {
                if KEY {
                    *out.as_mut_ptr().add(len) = b',';
                    len += usize::from(comma);
                }
                let base = out.as_mut_ptr().add(len);
                if QUOTED {
                    *base = b'"';
                }
                let (at, high) = first(s, base.add(quote));
                if at == n {
                    if QUOTED {
                        *base.add(n + 1) = b'"';
                    }
                    if KEY {
                        *base.add(n + 2) = b':';
                    }
                    out.set_len(len + n + 2 * quote + usize::from(KEY));
                    return high;
                }
                // The bytes before the first escape are written and are the only ones kept.
                out.set_len(len + quote + at);
                (at, high)
            }
        );
        let high = rest::<NAMED_ESCAPES, QUOTED>(out, &s[at..]) || high;
        if KEY {
            out.push(b':');
        }
        high
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{escape, portable, quote, quote_key, quote_str, quote_utf8};

    /// A path that writes a string into a buffer.
    type Put = fn(&mut Vec<u8>, &[u8]) -> bool;

    /// The string byte by byte, the reference every path must match.
    fn reference(s: &[u8], named: bool, quoted: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if quoted {
            out.push(b'"');
        }
        for &b in s {
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0x08 if named => out.extend_from_slice(b"\\b"),
                0x0c if named => out.extend_from_slice(b"\\f"),
                0..=0x1f => out.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
                _ => out.push(b),
            }
        }
        if quoted {
            out.push(b'"');
        }
        out
    }

    /// What every path writes after `prefix` for `s`, held to the reference.
    fn same(prefix: &[u8], s: &[u8], context: &str) {
        let high = !s.is_ascii();
        for named in [true, false] {
            for quoted in [true, false] {
                let mut want = prefix.to_vec();
                want.extend_from_slice(&reference(s, named, quoted));
                let paths: [(&str, Put); 2] = match (named, quoted) {
                    (true, true) => [
                        ("kernel", quote::<true>),
                        ("portable", portable::<true, true>),
                    ],
                    (true, false) => [
                        ("kernel", escape::<true>),
                        ("portable", portable::<true, false>),
                    ],
                    (false, true) => [
                        ("kernel", quote::<false>),
                        ("portable", portable::<false, true>),
                    ],
                    (false, false) => [
                        ("kernel", escape::<false>),
                        ("portable", portable::<false, false>),
                    ],
                };
                for (path, put) in paths {
                    let mut got = prefix.to_vec();
                    assert_eq!(put(&mut got, s), high, "{path} high, {context}");
                    assert_eq!(got, want, "{path} named={named} quoted={quoted}, {context}");
                }
            }
        }
        for comma in [true, false] {
            let mut got = String::from("{");
            let wrote = quote_key(&mut got, comma, s);
            let mut want = b"{,".to_vec();
            want.truncate(1 + usize::from(comma));
            want.extend_from_slice(&reference(s, true, true));
            want.push(b':');
            if std::str::from_utf8(s).is_err() {
                want.truncate(1);
            }
            assert_eq!(wrote, want.len() > 1, "key, {context}");
            assert_eq!(got.as_bytes(), want, "key, {context}");
        }
    }

    /// Every byte value at every place of strings around a vector step, in text that holds no
    /// other byte that needs an escape, and then in text with a second one behind it.
    #[test]
    fn every_byte_at_every_place_of_a_string() {
        for len in (0..=70).chain([95, 96, 97, 127, 128, 129, 200]) {
            for at in 0..len {
                for byte in 0..=u8::MAX {
                    let mut s = vec![b'a'; len];
                    s[at] = byte;
                    same(b"", &s, &format!("{byte:#04x} at {at} of {len}"));
                    if at + 1 < len {
                        s[len - 1] = b'"';
                        same(
                            b"ab",
                            &s,
                            &format!("{byte:#04x} at {at} of {len}, quote last"),
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn short_and_whole_strings() {
        for s in [
            &b""[..],
            b"a",
            b"\"",
            b"\\",
            b"\x00",
            b"plain ascii text",
            "caf\u{e9}".as_bytes(),
            "\u{1f600} emoji and \"quotes\" and \\ and \n".as_bytes(),
            &[0xff, 0xfe, b'"'],
        ] {
            same(b"", s, "a fixed string");
            same(b"{\"k\":", s, "a fixed string after a prefix");
        }
    }

    /// A string written after text that fills the buffer to its capacity grows it.
    #[test]
    fn grows_a_full_buffer() {
        for len in [0, 1, 15, 16, 17, 31, 32, 33, 100] {
            let s: Vec<u8> = (0..len)
                .map(|i| if i % 3 == 0 { b'"' } else { b'x' })
                .collect();
            let mut out = Vec::with_capacity(4);
            out.extend_from_slice(b"abcd");
            quote::<true>(&mut out, &s);
            let mut want = b"abcd".to_vec();
            want.extend_from_slice(&reference(&s, true, true));
            assert_eq!(out, want, "{len}");
        }
    }

    /// A byte that no UTF-8 holds, at every place of strings around a vector step, leaves the
    /// text as it was and says so.
    #[test]
    fn invalid_utf8_at_every_place_is_refused() {
        for len in (1..=70).chain([128, 129]) {
            for at in 0..len {
                for bad in [0xff_u8, 0xc3, 0x80] {
                    let mut s = vec![b'a'; len];
                    s[at] = bad;
                    // A lead byte before a `"` is cut short, and a stray `\x80` stands alone.
                    if bad == 0xc3 && at + 1 < len {
                        s[at + 1] = b'"';
                    }
                    let mut out = String::from("{\"k\":");
                    assert!(!quote_utf8(&mut out, &s), "{bad:#04x} at {at} of {len}");
                    assert_eq!(out, "{\"k\":", "{bad:#04x} at {at} of {len}");
                }
            }
        }
    }

    #[test]
    fn strings_in_a_buffer_of_text() {
        let mut out = String::from("{");
        quote_str(&mut out, "caf\u{e9}\n\"");
        out.push(':');
        assert!(quote_utf8(&mut out, "tab\t\u{1f600}".as_bytes()));
        assert_eq!(out, "{\"caf\u{e9}\\n\\\"\":\"tab\\t\u{1f600}\"");
        let len = out.len();
        assert!(!quote_utf8(&mut out, b"ok \xff \"bad\""));
        assert!(!quote_utf8(
            &mut out,
            &[b'a'; 40]
                .iter()
                .chain(b"\xc3")
                .copied()
                .collect::<Vec<_>>()
        ));
        assert_eq!(
            out.len(),
            len,
            "a string that isn't UTF-8 leaves the text as it was"
        );
        assert!(std::str::from_utf8(out.as_bytes()).is_ok());
    }

    proptest! {
        #[test]
        fn any_bytes_after_any_prefix(
            prefix in proptest::collection::vec(any::<u8>(), 0..8),
            s in proptest::collection::vec(
                prop_oneof![
                    3 => any::<u8>(),
                    5 => proptest::sample::select(b"abc \"\\\n\t\x01\x08\x0c".to_vec()),
                ],
                0..300,
            ),
        ) {
            same(&prefix, &s, "proptest");
        }

        #[test]
        fn text_is_utf8_where_the_input_is(s in any::<String>()) {
            let mut out = String::new();
            quote_str(&mut out, &s);
            let want = reference(s.as_bytes(), true, true);
            prop_assert_eq!(out.as_bytes(), want.as_slice());
        }
    }
}
