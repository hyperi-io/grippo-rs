// Project:   grippo
// File:      crates/grippo/src/sub/core/escape.rs
// Purpose:   Bytes written into a JSON string, the runs that need no escape copied whole
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The one JSON string escape every writer here shares. [`push_quoted`] and
//! [`push_escaped`] write into a buffer through the kernel's [`json`], which
//! copies and looks for a stop byte in the same step. [`escape_pieces`] hands its
//! caller the runs and the escapes apart, found by the kernel's
//! [`stop_or_control`] 32 bytes a step.

use crate::sub::kernel::kernel::json;
use crate::sub::kernel::kernel::quoted::stop_or_control;

/// The escape for each byte below U+0020: `\t`, `\n` and `\r` by name, the
/// rest as `\u00XX`.
const CONTROL: [&str; 32] = [
    "\\u0000", "\\u0001", "\\u0002", "\\u0003", "\\u0004", "\\u0005", "\\u0006", "\\u0007",
    "\\u0008", "\\t", "\\n", "\\u000b", "\\u000c", "\\r", "\\u000e", "\\u000f", "\\u0010",
    "\\u0011", "\\u0012", "\\u0013", "\\u0014", "\\u0015", "\\u0016", "\\u0017", "\\u0018",
    "\\u0019", "\\u001a", "\\u001b", "\\u001c", "\\u001d", "\\u001e", "\\u001f",
];

/// How a writer spells U+0008 and U+000C.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Spelling {
    /// `\b` and `\f`, as `serde_json` writes them.
    Named,
    /// `\u0008` and `\u000c`.
    Hex,
}

/// The escape for `byte`, which [`stop_or_control`] stopped at.
#[inline]
fn escape(byte: u8, spelling: Spelling) -> &'static str {
    match (byte, spelling) {
        (b'"', _) => "\\\"",
        (b'\\', _) => "\\\\",
        (0x08, Spelling::Named) => "\\b",
        (0x0c, Spelling::Named) => "\\f",
        _ => CONTROL[usize::from(byte & 0x1f)],
    }
}

/// Calls `put` with the pieces of `text` written as a JSON string, quotes
/// excluded: each run that needs no escape as it is, then each escape.
#[inline]
pub(crate) fn escape_pieces(text: &str, spelling: Spelling, mut put: impl FnMut(&str)) {
    let mut from = 0;
    while let Some(at) = stop_or_control(&text.as_bytes()[from..]) {
        let at = from + at;
        // A stop byte is ASCII, so `at` and `at + 1` are character boundaries.
        if at > from {
            put(&text[from..at]);
        }
        put(escape(text.as_bytes()[at], spelling));
        from = at + 1;
    }
    put(&text[from..]);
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

#[cfg(test)]
mod tests {
    use super::{Spelling, escape_pieces, push_quoted};

    /// The escape byte by byte, the reference both writers must match.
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
                let mut pieces = String::from("\"");
                escape_pieces(text, spelling, |p| pieces.push_str(p));
                pieces.push('"');
                assert_eq!(pieces.as_bytes(), want.as_slice(), "{text:?} {spelling:?}");
            }
        }
    }
}
