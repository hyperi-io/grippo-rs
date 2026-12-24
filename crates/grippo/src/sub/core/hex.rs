// Project:   grippo
// File:      crates/grippo/src/sub/core/hex.rs
// Purpose:   Hex digits read as a number
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Hex digits read as a number, for every escape and stamp that spells one, a
//! byte written as two, and a GUID's five groups.

#[inline]
pub(crate) fn lower(byte: u8) -> [u8; 2] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    [
        DIGITS[usize::from(byte >> 4)],
        DIGITS[usize::from(byte & 15)],
    ]
}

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

#[inline]
pub(crate) fn pair(text: &[u8]) -> Option<u8> {
    let &[high, low] = text.first_chunk()?;
    Some(digit(high)? << 4 | digit(low)?)
}

/// A GUID's length: 8, 4, 4, 4 and 12 hex digits joined by `-`.
pub(crate) const GUID: usize = 36;

/// How many bytes at the start of `text` read as a GUID, [`GUID`] when it opens with a whole one.
/// Nothing past the first byte that doesn't fit changes the count.
#[inline]
pub(crate) fn guid(text: &[u8]) -> usize {
    let fits = |(at, &b): (usize, &u8)| {
        if matches!(at, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    };
    // With no early exit the compiler checks a whole GUID in vector steps.
    if let Some(whole) = text.first_chunk::<GUID>()
        && whole[8] == b'-'
        && whole.iter().enumerate().fold(true, |all, b| all & fits(b))
    {
        return GUID;
    }
    let text = &text[..text.len().min(GUID)];
    let wrong = text.iter().enumerate().position(|b| !fits(b));
    wrong.unwrap_or(text.len())
}

#[cfg(test)]
mod tests {
    use super::{GUID, digit, guid, lower, pair, value};

    #[test]
    fn a_guid_reads_to_its_first_wrong_byte() {
        let whole = b"6e8bc430-9C3a-11d9-9669-0800200c9a66";
        assert_eq!(guid(whole), GUID);
        assert_eq!(guid(&[whole, &b"f-"[..]].concat()), GUID);
        for at in 0..GUID {
            assert_eq!(guid(&whole[..at]), at);
            for byte in *b"g -0" {
                let mut text = whole.to_vec();
                text[at] = byte;
                let fits = if whole[at] == b'-' {
                    byte == b'-'
                } else {
                    byte == b'0'
                };
                assert_eq!(guid(&text), if fits { GUID } else { at }, "{at} {byte}");
            }
        }
    }

    #[test]
    fn hex_digits_read_as_their_value() {
        for byte in 0..=u8::MAX {
            let [hi, lo] = lower(byte);
            assert_eq!(value(&[hi, lo]), Some(u64::from(byte)));
            assert_eq!(pair(&[hi, lo, b'z']), Some(byte));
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
