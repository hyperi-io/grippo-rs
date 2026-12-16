// Project:   grippo
// File:      crates/grippo/src/sub/core/space.rs
// Purpose:   JSON's whitespace bytes, read the one way every raw JSON reader reads them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! JSON's whitespace: space, tab, LF and CR (RFC 8259, section 2). Form feed
//! and vertical tab, which [`u8::is_ascii_whitespace`] takes, aren't.

/// Whether `b` is JSON whitespace.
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
            (b"", 0, 0),
            (b"{", 3, 3),
        ] {
            assert_eq!(skip_space(bytes, at), want, "{bytes:?} from {at}");
        }
    }
}
