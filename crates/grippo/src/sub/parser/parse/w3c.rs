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
//! whitespace. A line is a record only when it has as many values as the
//! `#Fields:` line has names.

use std::borrow::Cow;

/// The names a `#Fields:` directive gives, from the bytes after its colon.
#[must_use]
pub fn names(fields: &[u8]) -> Vec<String> {
    fields
        .split(u8::is_ascii_whitespace)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

/// The values of one data line, in order.
#[derive(Debug, Clone)]
pub struct Row<'a> {
    rest: &'a [u8],
}

impl<'a> Row<'a> {
    /// The values of `line`, without its line end.
    #[must_use]
    pub const fn new(line: &'a [u8]) -> Self {
        Self { rest: line }
    }
}

impl<'a> Iterator for Row<'a> {
    type Item = Cow<'a, [u8]>;

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.rest.iter().position(|b| !b.is_ascii_whitespace())?;
        let rest = &self.rest[start..];
        if rest[0] == b'"'
            && let Some((value, after)) = quoted(rest)
        {
            self.rest = after;
            return Some(value);
        }
        let end = rest
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(rest.len());
        self.rest = &rest[end..];
        let value = &rest[..end];
        Some(Cow::Borrowed(if value == b"-" { b"" } else { value }))
    }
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

    fn row(line: &str) -> Vec<String> {
        Row::new(line.as_bytes())
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .collect()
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

    #[test]
    fn a_quoted_value_borrows_unless_it_holds_a_doubled_quote() {
        let line = br#""a b" "c ""d""""#;
        let got: Vec<Cow<'_, [u8]>> = Row::new(line).collect();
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
