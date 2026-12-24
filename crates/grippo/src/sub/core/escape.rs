// Project:   grippo
// File:      crates/grippo/src/sub/core/escape.rs
// Purpose:   Bytes written into a JSON string, and a format's own escapes undone
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The one JSON string escape every writer here shares. [`push_quoted`] and
//! [`push_escaped`] write into a buffer through the kernel's [`json`], which
//! copies and looks for a stop byte in the same step.
//!
//! Text a format quotes its own way is read back by [`quote_end`], which finds its closing quote,
//! and [`undo_by`], which undoes its backslash escapes, both from the format's one table of them.

use memchr::{memchr, memchr2};

use crate::sub::kernel::kernel::json;

/// How a writer spells U+0008 and U+000C.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Spelling {
    /// `\b` and `\f`, as `serde_json` writes them.
    Named,
    /// `\u0008` and `\u000c`.
    Hex,
}

/// Appends `bytes` to `out` as the inside of a JSON string, quotes excluded, and tells whether
/// `bytes` held a byte past ASCII.
#[inline]
pub(crate) fn push_escaped(out: &mut Vec<u8>, bytes: &[u8], spelling: Spelling) -> bool {
    match spelling {
        Spelling::Named => json::escape::<true>(out, bytes),
        Spelling::Hex => json::escape::<false>(out, bytes),
    }
}

/// Appends `bytes` to `out` as a JSON string, and tells whether `bytes` held a byte past ASCII.
#[inline]
pub(crate) fn push_quoted(out: &mut Vec<u8>, bytes: &[u8], spelling: Spelling) -> bool {
    match spelling {
        Spelling::Named => json::quote::<true>(out, bytes),
        Spelling::Hex => json::quote::<false>(out, bytes),
    }
}

/// [`push_quoted`] with the named escapes, bytes that aren't UTF-8 as U+FFFD.
pub(crate) fn push_quoted_lossy(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = out.len();
    if push_quoted(out, bytes, Spelling::Named) && std::str::from_utf8(bytes).is_err() {
        out.truncate(start);
        let text = String::from_utf8_lossy(bytes);
        push_quoted(out, text.as_bytes(), Spelling::Named);
    }
}

/// How many `\` end `text`. After an odd run of them the next byte is escaped.
#[inline]
pub(crate) fn backslash_run(text: &[u8]) -> usize {
    text.iter().rev().take_while(|&&b| b == b'\\').count()
}

/// The offset of the `quote` that closes text starting at `at`, and whether that text holds an
/// escape `map` has a byte for. A backslash passes the byte after it unread. `None` when nothing
/// closes the text.
#[inline]
pub(crate) fn quote_end(
    bytes: &[u8],
    mut at: usize,
    quote: u8,
    map: impl Fn(u8) -> Option<u8>,
) -> Option<(usize, bool)> {
    let mut escaped = false;
    loop {
        at += memchr2(quote, b'\\', bytes.get(at..)?)?;
        if bytes[at] == quote {
            return Some((at, escaped));
        }
        escaped |= bytes.get(at + 1).is_some_and(|&next| map(next).is_some());
        at += 2;
    }
}

/// Appends `bytes` to `out` with each `\x` read as the byte `map` gives for `x`. A backslash before
/// a byte `map` has none for stays with that byte, the pair [`quote_end`] passes.
#[inline]
pub(crate) fn undo_by(bytes: &[u8], map: impl Fn(u8) -> Option<u8>, out: &mut Vec<u8>) {
    let mut rest = bytes;
    while let Some(at) = memchr(b'\\', rest) {
        let (text, escape) = rest.split_at(at);
        out.extend_from_slice(text);
        let (pair, after) = escape.split_at(escape.len().min(2));
        match pair.get(1).and_then(|&next| map(next)) {
            Some(byte) => out.push(byte),
            None => out.extend_from_slice(pair),
        }
        rest = after;
    }
    out.extend_from_slice(rest);
}

#[cfg(test)]
mod tests {
    use super::{Spelling, backslash_run, push_quoted, push_quoted_lossy, quote_end, undo_by};

    /// The escape byte by byte, the reference the writer must match.
    fn slow(bytes: &[u8], spelling: Spelling) -> Vec<u8> {
        let mut out = vec![b'"'];
        for &b in bytes {
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0x08 if spelling == Spelling::Named => out.extend_from_slice(b"\\b"),
                0x0c if spelling == Spelling::Named => out.extend_from_slice(b"\\f"),
                0..=0x1f => out.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
                _ => out.push(b),
            }
        }
        out.push(b'"');
        out
    }

    #[test]
    fn matches_the_byte_loop() {
        let long_ascii = "plain ascii text with no escape at all, ".repeat(5);
        let cases = [
            "",
            "a",
            "\"",
            "\\",
            long_ascii.as_str(),
            "tab\there, line\nend\r",
            "\u{8}\u{c}\u{0}\u{1f}",
            "caf\u{e9} \u{1f600} \"quoted\" \\ back",
            "0123456789abcdef0123456789abcdef\"0123456789abcdef0123456789abcdef\u{1}",
        ];
        for text in cases {
            for spelling in [Spelling::Named, Spelling::Hex] {
                let want = slow(text.as_bytes(), spelling);
                let mut bytes = Vec::new();
                push_quoted(&mut bytes, text.as_bytes(), spelling);
                assert_eq!(bytes, want, "{text:?} {spelling:?}");
            }
        }
    }

    /// Bytes that aren't UTF-8 are written as `serde_json` writes their lossy text.
    #[test]
    fn a_broken_character_is_written_as_the_replacement() {
        let cases: [&[u8]; 8] = [
            b"",
            b"plain \" \\ \x08\x0c\n\x01\x7f",
            "caf\u{e9}\t".as_bytes(),
            b"\xff",
            b"a\xc3",
            b"a\xc3\"b",
            b"\xf0\x9f\x98 \xe2\x82\n",
            b"\xed\xa0\x80",
        ];
        for bytes in cases {
            let mut out = b"[".to_vec();
            push_quoted_lossy(&mut out, bytes);
            let want = serde_json::to_string(&String::from_utf8_lossy(bytes)).unwrap();
            assert_eq!(
                out,
                [b"[", want.as_bytes()].concat(),
                "{}",
                bytes.escape_ascii()
            );
        }
    }

    #[test]
    fn a_run_is_the_backslashes_at_the_end() {
        for (text, run) in [(r"", 0), (r"\a", 0), (r"\", 1), (r"\a\\", 2)] {
            assert_eq!(backslash_run(text.as_bytes()), run, "{text}");
        }
    }

    #[test]
    fn a_quote_closes_unless_a_backslash_passes_it() {
        let quote_only = |b| (b == b'"').then_some(b);
        let cases: [(&[u8], usize, u8, Option<(usize, bool)>); 12] = [
            (b"\"", 0, b'"', Some((0, false))),
            (b"ab\" c\"", 0, b'"', Some((2, false))),
            (b"ab\" c\"", 3, b'"', Some((5, false))),
            (b"ab'\"", 0, b'\'', Some((2, false))),
            (br#"a\"b""#, 0, b'"', Some((4, true))),
            (br#"C:\x""#, 0, b'"', Some((4, false))),
            (br#"a\\""#, 0, b'"', Some((3, false))),
            (br#"a\""#, 0, b'"', None),
            (br"a\", 0, b'"', None),
            (b"", 0, b'"', None),
            (b"\"", 2, b'"', None),
            (br"ab\c", 0, b'\\', Some((2, false))),
        ];
        for (bytes, at, quote, want) in cases {
            let shown = bytes.escape_ascii();
            assert_eq!(quote_end(bytes, at, quote, quote_only), want, "{shown}");
            let any = want.map(|(end, _)| (end, bytes[at..end].contains(&b'\\')));
            assert_eq!(quote_end(bytes, at, quote, Some), any, "{shown}");
        }
    }

    /// `\n` is a newline, a backslash before a quote or a backslash takes it, and any other stays.
    #[test]
    fn a_tables_escapes_are_undone_and_no_others() {
        let map = |b| match b {
            b'n' => Some(b'\n'),
            b'"' | b'\\' => Some(b),
            _ => None,
        };
        let cases: [(&[u8], &[u8]); 12] = [
            (b"", b""),
            (b"plain", b"plain"),
            (br"\n", b"\n"),
            (br"a\nb", b"a\nb"),
            (br"\\n", br"\n"),
            (br#"say \"hi\""#, br#"say "hi""#),
            (br"C:\x", br"C:\x"),
            (br"\q\n", b"\\q\n"),
            (br"ends\", br"ends\"),
            (br"ends\\", br"ends\"),
            (b"\\\xc3\xa9\\n", b"\\\xc3\xa9\n"),
            (b"\\\xff", b"\\\xff"),
        ];
        for (bytes, want) in cases {
            let mut out = b"kept ".to_vec();
            undo_by(bytes, map, &mut out);
            assert_eq!(out, [b"kept ", want].concat(), "{}", bytes.escape_ascii());
        }
        let mut unmapped = Vec::new();
        undo_by(br"\\n\n", n_or_quote, &mut unmapped);
        assert_eq!(unmapped, b"\\\\n\n");
        let mut any = Vec::new();
        undo_by(br"\a\\\", Some, &mut any);
        assert_eq!(any, br"a\\");
    }

    fn n_or_quote(b: u8) -> Option<u8> {
        match b {
            b'n' => Some(b'\n'),
            b'"' => Some(b),
            _ => None,
        }
    }

    /// [`quote_end`] and [`undo_by`] one byte at a time: the closing quote with whether an escape
    /// came before it, and the text with its escapes undone.
    fn by_byte(
        text: &[u8],
        mut at: usize,
        quote: u8,
        map: fn(u8) -> Option<u8>,
    ) -> (Option<(usize, bool)>, Vec<u8>) {
        let (mut end, mut escaped) = (None, false);
        while at < text.len() && end.is_none() {
            let (byte, next) = (text[at], text.get(at + 1).copied());
            if byte == quote {
                end = Some((at, escaped));
            }
            escaped |= byte == b'\\' && next.and_then(map).is_some();
            at += if byte == b'\\' { 2 } else { 1 };
        }
        let (mut undone, mut i) = (Vec::new(), 0);
        while i < text.len() {
            let mapped = text.get(i + 1).copied().and_then(map);
            let escape = mapped.filter(|_| text[i] == b'\\');
            let taken = if text[i] == b'\\' { 2 } else { 1 };
            match escape {
                Some(byte) => undone.push(byte),
                None => undone.extend(text[i..].iter().take(taken)),
            }
            i += taken;
        }
        (end, undone)
    }

    proptest::proptest! {
        /// Quotes, backslashes and plain text in any order, from any start.
        #[test]
        fn quotes_and_escapes_agree_with_a_byte_walk(
            text in r#"[an"'\\= é]{0,48}"#,
            at in 0_usize..50,
            quote in proptest::sample::select(vec![b'"', b'\'', b'\\']),
            all in proptest::bool::ANY,
        ) {
            let map = if all { Some } else { n_or_quote };
            let (end, undone) = by_byte(text.as_bytes(), at, quote, map);
            proptest::prop_assert_eq!(quote_end(text.as_bytes(), at, quote, map), end);
            if let Some((end, false)) = end {
                let inner = &text.as_bytes()[at..end];
                let mut same = Vec::new();
                undo_by(inner, map, &mut same);
                proptest::prop_assert_eq!(same, inner);
            }
            let mut out = Vec::new();
            undo_by(text.as_bytes(), map, &mut out);
            proptest::prop_assert_eq!(out, undone);
        }
    }
}
