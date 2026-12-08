// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/cri.rs
// Purpose:   The one reader of a CRI log line's tag field
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the CRI parser and the container framer both read a tag field with,
//! so a line reads the same through either.
//!
//! The field comes after the stream name and runs to the next space: a
//! `:`-separated list whose first tag is `P` or `F`, as cri-api's `LogTag`
//! has it. Any text after the first `:` is the later tags, kept as written,
//! empty parts included. A line with no space after the field has no message
//! separator, so it has no tag field.

/// A CRI tag field read from the bytes that start it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag<'a> {
    /// Whether the first tag is `P`, a piece of a longer line.
    pub partial: bool,
    /// The text after the first `:`, as written. `None` when the field has no
    /// `:`, and empty for `P:`.
    pub tags: Option<&'a [u8]>,
    /// Where the field ends, at the space after it.
    pub end: usize,
}

/// The tag field at the start of `rest`, or `None` when its first tag isn't `P`
/// or `F` or no space follows it.
#[must_use]
pub fn tag(rest: &[u8]) -> Option<Tag<'_>> {
    let end = rest.iter().position(|&b| b == b' ')?;
    let field = &rest[..end];
    let (first, tags) = field
        .iter()
        .position(|&b| b == b':')
        .map_or((field, None), |at| (&field[..at], Some(&field[at + 1..])));
    let partial = match first {
        b"F" => false,
        b"P" => true,
        _ => return None,
    };
    Some(Tag { partial, tags, end })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_reads_by_its_first_tag_and_keeps_the_rest_as_written() {
        type Row = (&'static [u8], Option<(bool, Option<&'static [u8]>, usize)>);
        let rows: [Row; 9] = [
            (b"F x", Some((false, None, 1))),
            (b"P x", Some((true, None, 1))),
            (b"P:a x", Some((true, Some(b"a"), 3))),
            (b"F:a:b x", Some((false, Some(b"a:b"), 5))),
            (b"P: x", Some((true, Some(b""), 2))),
            (b"P:a::b x", Some((true, Some(b"a::b"), 6))),
            (b"P:tag", None),
            (b"X:a x", None),
            (b"FP:a x", None),
        ];
        for (rest, want) in rows {
            let got = tag(rest).map(|t| (t.partial, t.tags, t.end));
            assert_eq!(got, want, "{}", String::from_utf8_lossy(rest));
        }
    }
}
