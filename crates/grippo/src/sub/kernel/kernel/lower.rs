// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/lower.rs
// Purpose:   A short name in ASCII lower case on the stack
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A short name in ASCII lower case with no heap copy, as the http crate lowers a header
//! name into a 64-byte buffer.

use std::borrow::Cow;

use wide::u8x16;

use crate::sub::core::path::needs_quotes;

/// Bytes of a name that [`lower_part`] lowers on the stack.
pub const FOLD_BYTES: usize = 64;

/// `name` in ASCII lower case, and whether it is a plain field-name part (not
/// empty, and holding none of `.`, `[`, `]`, `"`), in one pass.
///
/// The name is borrowed as it is when it has no capital, held in `buf` when it
/// fits and an owned `String` past [`FOLD_BYTES`].
pub fn lower_part<'b>(name: &'b str, buf: &'b mut [u8; FOLD_BYTES]) -> (Cow<'b, str>, bool) {
    let bytes = name.as_bytes();
    if bytes.len() > FOLD_BYTES {
        return (Cow::Owned(name.to_ascii_lowercase()), !needs_quotes(name));
    }
    let (mut at, mut upper, mut special) = (0, u8x16::ZERO, u8x16::ZERO);
    while at < bytes.len() {
        // The last step of a longer name reads back over the one before it.
        let from = at.min(bytes.len().saturating_sub(16));
        let v = u8x16::from(
            bytes[from..]
                .first_chunk()
                .map_or_else(|| short(bytes), |step| *step),
        );
        let from_a = v - u8x16::splat(b'A');
        let capital = from_a.min(u8x16::splat(25)).simd_eq(from_a);
        // One store a step, so a reader's 8-byte loads don't wait on narrower ones.
        buf[from..from + 16].copy_from_slice(&(v | capital & u8x16::splat(0x20)).to_array());
        upper |= capital;
        special |= b".[]\""
            .iter()
            .fold(u8x16::ZERO, |hit, &b| hit | v.simd_eq(u8x16::splat(b)));
        at = from + 16;
    }
    let plain = !special.any() && !bytes.is_empty();
    if !upper.any() {
        return (Cow::Borrowed(name), plain);
    }
    (Cow::Borrowed(text_of(&buf[..bytes.len()])), plain)
}

/// `bytes`, under 16 of them, with zeros after, put together in registers.
fn short(bytes: &[u8]) -> [u8; 16] {
    let word = |eight: &[u8; 8]| u64::from_le_bytes(*eight);
    let (low, high) = match (bytes.first_chunk(), bytes.last_chunk()) {
        (Some(head), Some(last)) => (word(head), word(last) >> 1 >> (127 - 8 * bytes.len())),
        _ => (bytes.iter().rev().fold(0, |w, &b| w << 8 | u64::from(b)), 0),
    };
    (u128::from(high) << 64 | u128::from(low)).to_le_bytes()
}

/// The text of `lowered`, which is a `&str`'s bytes with `A` to `Z` changed to `a` to `z`.
#[allow(
    unsafe_code,
    reason = "the lower-cased copy of valid text is valid text, and checking it again cost 14% of an HTTP message"
)]
fn text_of(lowered: &[u8]) -> &str {
    debug_assert!(std::str::from_utf8(lowered).is_ok());
    // SAFETY: only the bytes `A` to `Z` change, so every byte past ASCII, and so every multi-byte
    // sequence of the valid text, is as it was.
    unsafe { std::str::from_utf8_unchecked(lowered) }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::sub::core::path::key_part;

    fn check(name: &str) {
        let mut buf = [0_u8; FOLD_BYTES];
        let (got, plain) = lower_part(name, &mut buf);
        let want = name.to_ascii_lowercase();
        assert_eq!(got, want, "{name:?}");
        assert_eq!(plain, !needs_quotes(&want), "{name:?}");
        let part = if plain { got } else { key_part(got) };
        assert_eq!(part, key_part(Cow::Owned(want)), "{name:?}");
    }

    #[test]
    fn names_at_the_buffer_edge_read_as_a_heap_copy_does() {
        for len in [0, 1, 2, 63, 64, 65, 200] {
            for name in [
                "a".repeat(len),
                "A".repeat(len),
                "Ab-".repeat(len).chars().take(len).collect(),
                format!("{}.", "X".repeat(len.saturating_sub(1))),
                format!("{}\"", "x".repeat(len.saturating_sub(1))),
                format!("\u{e9}{}", "Z".repeat(len.saturating_sub(2))),
            ] {
                check(&name);
            }
        }
        for name in ["", ".", "[", "]", "\"", "Content-Type", "x.Custom", "a[0]"] {
            check(name);
        }
    }

    #[test]
    fn a_name_with_no_capital_is_borrowed_and_a_long_one_is_owned() {
        let mut buf = [0_u8; FOLD_BYTES];
        assert!(matches!(lower_part("host", &mut buf).0, Cow::Borrowed(_)));
        let long = "H".repeat(FOLD_BYTES + 1);
        assert!(matches!(lower_part(&long, &mut buf).0, Cow::Owned(_)));
    }

    proptest! {
        #[test]
        fn any_text_reads_as_a_heap_copy_does(name in "\\PC{0,200}") {
            check(&name);
        }

        #[test]
        fn ascii_at_the_edge_reads_as_a_heap_copy_does(name in "[ -~]{0,70}") {
            check(&name);
        }

        #[test]
        fn the_edge_lengths_read_as_a_heap_copy_does(
            len in proptest::sample::select(vec![0_usize, 1, 63, 64, 65, 200]),
            text in "[ -~]{200}",
        ) {
            check(&text[..len]);
        }
    }
}
