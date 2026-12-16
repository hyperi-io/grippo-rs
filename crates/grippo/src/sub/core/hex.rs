// Project:   grippo
// File:      crates/grippo/src/sub/core/hex.rs
// Purpose:   Hex digits read as a number
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Hex digits read as a number, for every escape and stamp that spells one,
//! and a byte written as two.

/// The lower-case hex digits of `byte`, high first.
#[inline]
pub(crate) fn lower(byte: u8) -> [u8; 2] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    [
        DIGITS[usize::from(byte >> 4)],
        DIGITS[usize::from(byte & 15)],
    ]
}

/// The value of the ASCII hex digit `byte`.
#[inline]
pub(crate) const fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The value of `digits`, `None` when one isn't a hex digit or there are more
/// than 16.
#[inline]
pub(crate) fn value(digits: &[u8]) -> Option<u64> {
    if digits.len() > 16 {
        return None;
    }
    digits
        .iter()
        .try_fold(0, |n, &d| Some(n << 4 | u64::from(digit(d)?)))
}

#[cfg(test)]
mod tests {
    use super::{digit, lower, value};

    #[test]
    fn hex_digits_read_as_their_value() {
        for byte in 0..=u8::MAX {
            let [hi, lo] = lower(byte);
            assert_eq!(value(&[hi, lo]), Some(u64::from(byte)));
            assert!(!hi.is_ascii_uppercase() && !lo.is_ascii_uppercase());
        }
        let cases: [(&[u8], Option<u64>); 8] = [
            (b"", Some(0)),
            (b"0", Some(0)),
            (b"aF", Some(0xAF)),
            (b"D83d", Some(0xD83D)),
            (b"ffffffffffffffff", Some(u64::MAX)),
            (b"10000000000000000", None),
            (b"12g4", None),
            (b"1 ", None),
        ];
        for (digits, want) in cases {
            assert_eq!(value(digits), want, "{digits:?}");
        }
        let all: Vec<u8> = (0..=u8::MAX).filter_map(digit).collect();
        assert_eq!(
            all,
            [
                (0..10).collect::<Vec<u8>>(),
                (10..16).collect(),
                (10..16).collect()
            ]
            .concat()
        );
    }
}
