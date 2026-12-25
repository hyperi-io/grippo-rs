// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/w3c.rs
// Purpose:   The one reader of a W3C extended log's directives and data lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the W3C `#Fields:` parser and the W3C framer both read lines with, so
//! one file reads the same through either.
//!
//! A data line's values are split on ASCII whitespace, a run counting as one
//! separator. A value that opens with `"` runs to the closing `"` and may hold
//! whitespace, with `""` inside it for one `"`. An unquoted `-` is a missing
//! value and reads as empty. A quote that never closes, or closes with more
//! text after it, is no quote: that value is the plain run up to the next
//! whitespace. IIS and the Windows HTTP Server API quote nothing and write a
//! space as `+`, so a quote in their files is a byte the client sent, and
//! stays. A line is a record only when it
//! has as many values as the `#Fields:` line has names.

use std::borrow::Cow;

use crate::sub::kernel::kernel::word::{low, until};

/// How IIS and the HTTP Server API under it name themselves in `#Software:`, ahead of a version.
const IIS: [&[u8]; 2] = [
    b"Microsoft Internet Information Services",
    b"Microsoft HTTP Server API",
];

/// What a file's directives have said so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    /// The names of the last `#Fields:` line.
    pub names: Option<Vec<String>>,
    /// Whether IIS wrote the block that line closed.
    pub iis: bool,
    /// Whether IIS opened the block being read.
    pub opened_by_iis: bool,
}

impl Header {
    /// Reads a directive, the bytes after its `#`, and says whether it set the names.
    ///
    /// IIS opens each block with `#Software:`. So a `#Fields:` line with none ahead of it is
    /// another writer's, as where two files are joined.
    pub fn directive(&mut self, directive: &[u8]) -> bool {
        if let Some(software) = directive.strip_prefix(b"Software:") {
            let software = software.trim_ascii_start();
            self.opened_by_iis = IIS.iter().any(|name| software.starts_with(name));
        }
        let Some(fields) = directive.strip_prefix(b"Fields:") else {
            return false;
        };
        self.names = Some(names(fields));
        self.iis = std::mem::take(&mut self.opened_by_iis);
        true
    }
}

/// The names a `#Fields:` directive gives, from the bytes after its colon.
fn names(fields: &[u8]) -> Vec<String> {
    // A name and its separator come to about 8 bytes.
    let mut names = Vec::with_capacity(fields.len() / 8);
    names.extend(
        fields
            .split(u8::is_ascii_whitespace)
            .filter(|name| !name.is_empty())
            .map(|name| {
                std::str::from_utf8(name).map_or_else(
                    |_| String::from_utf8_lossy(name).into_owned(),
                    str::to_owned,
                )
            }),
    );
    names
}

/// The values of one data line, in order.
#[derive(Debug, Clone)]
pub struct Row<'a> {
    /// What is left of the line, without its line end.
    pub rest: &'a [u8],
    /// Whether its writer quotes values, which all but IIS may.
    pub quotes: bool,
}

impl<'a> Iterator for Row<'a> {
    type Item = Cow<'a, [u8]>;

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.rest.iter().position(|b| !b.is_ascii_whitespace())?;
        let rest = &self.rest[start..];
        if rest[0] == b'"'
            && self.quotes
            && let Some((value, after)) = quoted(rest)
        {
            self.rest = after;
            return Some(value);
        }
        let end = until_whitespace(rest);
        self.rest = &rest[end..];
        let value = &rest[..end];
        Some(Cow::Borrowed(if value == b"-" { b"" } else { value }))
    }
}

/// Bytes at the start of `h` before its first ASCII whitespace byte. Every
/// other control byte is part of the value.
fn until_whitespace(h: &[u8]) -> usize {
    until(h, low, |b| b.is_ascii_whitespace())
}

/// The quoted value `rest` opens with, and what follows it. `None` for a
/// quote that never closes, or closes with more text after it.
fn quoted(rest: &[u8]) -> Option<(Cow<'_, [u8]>, &[u8])> {
    let mut value: Vec<u8> = Vec::new();
    let mut escaped = false;
    let mut from = 1;
    loop {
        let close = from + rest[from..].iter().position(|&b| b == b'"')?;
        if rest.get(close + 1) == Some(&b'"') {
            value.extend_from_slice(&rest[from..=close]);
            escaped = true;
            from = close + 2;
            continue;
        }
        if rest
            .get(close + 1)
            .is_some_and(|b| !b.is_ascii_whitespace())
        {
            return None;
        }
        let after = &rest[close + 1..];
        return Some(if escaped {
            value.extend_from_slice(&rest[from..close]);
            (Cow::Owned(value), after)
        } else {
            (Cow::Borrowed(&rest[1..close]), after)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(line: &str, quotes: bool) -> Vec<String> {
        let rest = line.as_bytes();
        Row { rest, quotes }
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .collect()
    }

    fn row(line: &str) -> Vec<String> {
        read(line, true)
    }

    /// The eight-byte scan finds the first `u8::is_ascii_whitespace` byte wherever it
    /// sits, past other control bytes and bytes above ASCII, at every length and offset.
    #[test]
    fn a_values_end_is_the_first_ascii_whitespace_byte() {
        for byte in 0..=u8::MAX {
            for len in [0, 1, 7, 8, 9, 15, 16, 17, 31] {
                for at in 0..=len {
                    let mut h = vec![b'x'; len + 1];
                    h[at] = byte;
                    let want = h
                        .iter()
                        .position(u8::is_ascii_whitespace)
                        .unwrap_or(h.len());
                    assert_eq!(
                        until_whitespace(&h),
                        want,
                        "{byte:#x} at {at} of {}",
                        h.len()
                    );
                }
            }
        }
        assert_eq!(
            row("a\x0cb\rc\nd\x0be\x01 f"),
            ["a", "b", "c", "d\x0be\x01", "f"]
        );
        assert_eq!(
            row("caf\u{e9}\u{e9}\u{e9} \u{a0}x"),
            ["caf\u{e9}\u{e9}\u{e9}", "\u{a0}x"]
        );
    }

    #[test]
    fn values_split_on_white_space_and_a_dash_is_missing() {
        assert_eq!(row("a b\tc  - -- d"), ["a", "b", "c", "", "--", "d"]);
        assert_eq!(row(""), Vec::<String>::new());
        assert_eq!(row(" \t "), Vec::<String>::new());
    }

    #[test]
    fn a_quoted_value_holds_white_space_and_doubled_quotes() {
        let cases: &[(&str, &[&str])] = &[
            (
                r#"12:00:00 "Mozilla/5.0 (X11; Linux)" 200"#,
                &["12:00:00", "Mozilla/5.0 (X11; Linux)", "200"],
            ),
            (r#""" x"#, &["", "x"]),
            (r#""a ""quoted"" word" y"#, &[r#"a "quoted" word"#, "y"]),
            (r#""""""#, &["\""]),
            (r#""-" -"#, &["-", ""]),
            // Not quotes: one that never closes, and one with text after it.
            (r#"a "b c"#, &["a", "\"b", "c"]),
            (r#""ab"c d"#, &["\"ab\"c", "d"]),
            (r#"x"y z"#, &["x\"y", "z"]),
        ];
        for (line, want) in cases {
            assert_eq!(&row(line), want, "{line}");
        }
    }

    /// A quote stays in a value only under a block IIS opened.
    #[test]
    fn a_quote_in_an_iis_file_is_the_clients_own() {
        const SOFTWARE: &str = "Software: Microsoft Internet Information Services 10.0";
        let blocks: &[(&[&str], bool)] = &[
            (&[SOFTWARE, "Version: 1.0", "Fields: a b"], true),
            // A restart writes the whole block again.
            (&[SOFTWARE, "Fields: a b"], true),
            (
                &["Software: Microsoft HTTP Server API 2.0", "Fields: a b"],
                true,
            ),
            // Another writer's file joined on, with its name and without.
            (&["Software: SGOS 6.7.5.3", "Fields: a b"], false),
            (&[SOFTWARE, "Fields: a b"], true),
            (&["Version: 1.0", "Fields: a b"], false),
            (&[SOFTWARE, "Software: SGOS 6.7.5.3", "Fields: a b"], false),
        ];
        let mut header = Header::default();
        for (block, iis) in blocks {
            for line in *block {
                let named = header.directive(line.as_bytes());
                assert_eq!(named, line.starts_with("Fields:"), "{line}");
            }
            let want: [&[&str]; 2] = if *iis {
                [&["\"x\"", "y"], &["\"x", "y\""]]
            } else {
                [&["x", "y"], &["x y"]]
            };
            assert_eq!(read(r#""x" y"#, !header.iis), want[0], "{block:?}");
            assert_eq!(read(r#""x y""#, !header.iis), want[1], "{block:?}");
        }
    }

    #[test]
    fn a_quoted_value_borrows_unless_it_holds_a_doubled_quote() {
        let line = br#""a b" "c ""d""""#;
        let got: Vec<Cow<'_, [u8]>> = Row {
            rest: line,
            quotes: true,
        }
        .collect();
        assert!(matches!(got[0], Cow::Borrowed(_)));
        assert!(matches!(got[1], Cow::Owned(_)));
    }

    #[test]
    fn names_split_on_white_space() {
        assert_eq!(
            names(b" date  time\tcs(User-Agent) "),
            ["date", "time", "cs(User-Agent)"]
        );
        assert_eq!(names(b""), Vec::<String>::new());
    }
}
