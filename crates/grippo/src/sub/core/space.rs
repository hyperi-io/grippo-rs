// Project:   grippo
// File:      crates/grippo/src/sub/core/space.rs
// Purpose:   JSON's whitespace bytes, read the one way every raw JSON reader reads them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! JSON's whitespace: space, tab, LF and CR (RFC 8259, section 2). Form feed
//! and vertical tab, which [`u8::is_ascii_whitespace`] takes, aren't.

#[cfg(any(
    feature = "format-ndjson",
    feature = "framing",
    feature = "json",
    feature = "record"
))]
pub(crate) use raw::*;

#[inline]
pub(crate) const fn json_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// The first offset at or after `at` whose byte isn't JSON whitespace: the
/// length when the rest is all whitespace, and `at` itself when it is past
/// the end.
#[inline]
pub(crate) fn skip_space(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at).copied().is_some_and(json_space) {
        at += 1;
    }
    at
}

/// The reads only a raw JSON reader makes.
#[cfg(any(
    feature = "format-ndjson",
    feature = "framing",
    feature = "json",
    feature = "record"
))]
mod raw {
    use super::json_space;
    use crate::sub::kernel::kernel::ByteClass;

    /// JSON whitespace, for a run of it such as an indent.
    static SPACE: ByteClass = ByteClass::new(1 << b' ' | 1 << b'\t' | 1 << b'\n' | 1 << b'\r');

    /// [`skip_space`](super::skip_space) with a run of two bytes or more, such as an indent, by
    /// vector.
    #[inline]
    pub(crate) fn skip_indent(json: &[u8], mut at: usize) -> usize {
        for _ in 0..2 {
            if !json.get(at).copied().is_some_and(json_space) {
                return at;
            }
            at += 1;
        }
        at + SPACE.run(&json[at..])
    }

    /// [`skip_indent`] for a byte most often not whitespace.
    #[inline]
    pub(crate) fn past_indent(json: &[u8], at: usize) -> usize {
        if json.get(at).is_some_and(|&b| b > b' ') {
            at
        } else {
            skip_indent(json, at)
        }
    }

    /// Whether `b` can go on a number or a literal.
    #[inline]
    pub(crate) const fn scalar_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_space_is_the_four_bytes_rfc_8259_names() {
        let spaces: Vec<u8> = (0..=u8::MAX).filter(|&b| json_space(b)).collect();
        assert_eq!(spaces, b"\t\n\r ");
        for (bytes, at, want) in [
            (&b" \t\r\n{"[..], 0, 4),
            (b"\x0c{", 0, 0),
            (b"\x0b{", 0, 0),
            (b"{ ", 1, 2),
            (b"  ", 0, 2),
            (&[b' '; 70], 1, 70),
            (b"\n                  \t\x0b", 0, 20),
            (b"", 0, 0),
            (b"{", 3, 3),
        ] {
            assert_eq!(skip_space(bytes, at), want, "{bytes:?} from {at}");
            #[cfg(any(
                feature = "format-ndjson",
                feature = "framing",
                feature = "json",
                feature = "record"
            ))]
            assert_eq!(
                (skip_indent(bytes, at), past_indent(bytes, at)),
                (want, want),
                "{bytes:?} from {at}"
            );
        }
    }
}
