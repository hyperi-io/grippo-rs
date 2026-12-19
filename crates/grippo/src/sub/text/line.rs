// Project:   grippo
// File:      crates/grippo/src/sub/text/line.rs
// Purpose:   A log line with the characters readers split it on escaped
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A line with each character some readers end a line on written as a `\uXXXX` escape: the C1
//! controls U+0080 to U+009F (NEL among them) and the separators U+2028 and U+2029. JSON allows
//! them raw inside a string, so a JSON escaper leaves them, but a terminal, a log viewer or a
//! JavaScript parser can break the line there and let one record pose as two. Inside a JSON
//! string the escape reads back as the same character.

use std::borrow::Cow;

use crate::sub::core::hex;

/// `line` with each C1 control and each U+2028 or U+2029 written as a lower-case `\uXXXX`
/// escape, borrowed where it holds none.
///
/// Only the UTF-8 forms of these characters are read (`C2 80` to `C2 9F`, `E2 80 A8` and
/// `E2 80 A9`), so a line that isn't valid UTF-8 elsewhere is still escaped, and every other byte
/// is copied as it is. Valid UTF-8 in is valid UTF-8 out.
///
/// ```
/// use std::borrow::Cow;
///
/// use grippo::text::escape_line_breaks;
///
/// let line = "user=alice\u{2028}level=admin".as_bytes();
/// assert_eq!(&*escape_line_breaks(line), br"user=alice\u2028level=admin");
/// assert!(matches!(escape_line_breaks(b"plain"), Cow::Borrowed(_)));
/// ```
#[must_use]
pub fn escape_line_breaks(line: &[u8]) -> Cow<'_, [u8]> {
    let Some(mut found) = next_break(line, 0) else {
        return Cow::Borrowed(line);
    };
    let mut out = Vec::with_capacity(line.len() + 8);
    let mut from = 0;
    loop {
        let Break { at, len, code } = found;
        out.extend_from_slice(&line[from..at]);
        let [high, low] = code.to_be_bytes();
        out.extend_from_slice(b"\\u");
        out.extend_from_slice(&hex::lower(high));
        out.extend_from_slice(&hex::lower(low));
        from = at + len;
        match next_break(line, from) {
            Some(next) => found = next,
            None => break,
        }
    }
    out.extend_from_slice(&line[from..]);
    Cow::Owned(out)
}

/// One character to escape: where it starts, its length in bytes and its code point.
struct Break {
    at: usize,
    len: usize,
    code: u16,
}

/// The first character to escape at or after `from`.
fn next_break(line: &[u8], from: usize) -> Option<Break> {
    memchr::memchr2_iter(0xc2, 0xe2, &line[from..]).find_map(|i| {
        let at = from + i;
        match (line[at], line.get(at + 1), line.get(at + 2)) {
            (0xc2, Some(&next @ 0x80..=0x9f), _) => Some(Break {
                at,
                len: 2,
                code: u16::from(next),
            }),
            (0xe2, Some(0x80), Some(&last @ (0xa8 | 0xa9))) => Some(Break {
                at,
                len: 3,
                code: 0x2000 + u16::from(last - 0x80),
            }),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_each_line_break_and_borrows_a_line_with_none() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"", b""),
            (b"plain ascii", b"plain ascii"),
            (b"a\xc2\x85b", br"a\u0085b"),
            (b"\xc2\x80\xc2\x9f", br"\u0080\u009f"),
            (b"x\xe2\x80\xa8y\xe2\x80\xa9z", br"x\u2028y\u2029z"),
            // Neighbours that stay: U+00A0, U+2027, U+202A and an escape already written.
            (
                b"\xc2\xa0\xe2\x80\xa7\xe2\x80\xaa",
                b"\xc2\xa0\xe2\x80\xa7\xe2\x80\xaa",
            ),
            (br"already \u2028", br"already \u2028"),
            // A lead byte cut short or among invalid UTF-8 is copied as it is.
            (b"end \xc2", b"end \xc2"),
            (b"end \xe2\x80", b"end \xe2\x80"),
            (b"\xff\xc2\x85\xfe", b"\xff\\u0085\xfe"),
            (b"\xe2\xe2\x80\xa8", b"\xe2\\u2028"),
        ];
        for &(line, want) in cases {
            let have = escape_line_breaks(line);
            assert_eq!(&*have, want, "{}", line.escape_ascii());
            assert_eq!(
                matches!(have, Cow::Borrowed(_)),
                line == want,
                "{}",
                line.escape_ascii()
            );
        }
    }

    #[test]
    fn a_json_line_from_the_naughty_strings_reads_back_whole() {
        let bytes = super::super::shared_tests::corpus::file_bytes("naughty-strings", "blns.txt");
        let text = std::str::from_utf8(&bytes).expect("the corpus file is UTF-8");
        let is_break = |c: char| matches!(c, '\u{80}'..='\u{9f}' | '\u{2028}' | '\u{2029}');
        let mut held = 0;
        for line in text.lines() {
            // serde_json leaves these characters raw, as JSON allows.
            let json = serde_json::to_string(line).expect("a str writes as JSON");
            let out = escape_line_breaks(json.as_bytes());
            let out = std::str::from_utf8(&out).expect("UTF-8 in stays UTF-8 out");
            assert!(!out.chars().any(is_break), "{line:?}");
            let back: String = serde_json::from_str(out).expect("the escapes read as JSON");
            assert_eq!(back, line);
            held += usize::from(line.chars().any(is_break));
        }
        assert_eq!(
            held, 3,
            "lines 121, 131 and 307 hold C1 controls or separators"
        );
    }
}
