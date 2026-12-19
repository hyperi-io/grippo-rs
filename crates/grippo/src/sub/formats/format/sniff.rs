// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/sniff.rs
// Purpose:   The MessagePack sniff, which needs no parser feature
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A check on a payload's first byte, for a transport that chooses a decoder
//! before it has a chain. It reads no `MessagePack`, so it builds without the
//! `format-msgpack` feature and its `rmp` and `rmpv` crates.

/// Whether `payload` opens as a `MessagePack` map or array and isn't UTF-8
/// text: the sniff for a transport that chooses a decoder, not detection.
///
/// The first byte is a fixmap or fixarray (0x80 to 0x9f), or an array or map
/// 16 or 32 marker (0xdc to 0xdf). A 0x80 to 0xbf byte can't start UTF-8, so
/// those leads need no scan. A 0xdc to 0xdf byte also starts a two-byte
/// character, so those leads are text unless the bytes fail UTF-8 later.
#[must_use]
pub const fn msgpack_looks_like(payload: &[u8]) -> bool {
    match payload.first() {
        Some(0x80..=0x9f) => true,
        Some(0xdc..=0xdf) => std::str::from_utf8(payload).is_err(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A map or array marker opens `MessagePack` unless the bytes are UTF-8
    /// text, which a 0xdc to 0xdf marker can also open.
    #[test]
    fn a_map_or_array_marker_on_bytes_that_arent_text_looks_like_messagepack() {
        for first in 0..=u8::MAX {
            assert_eq!(
                msgpack_looks_like(&[first, 0xff]),
                matches!(first, 0x80..=0x9f | 0xdc..=0xdf),
                "{first:#04x}"
            );
        }
        let cases: &[(&[u8], bool)] = &[
            (b"", false),
            (br#"{"a":1}"#, false),
            (b"[", false),
            (&[0x81, 0xa1, b'a', 0x01], true),
            (&[0x90], true),
            (&[0x92, 0x01, 0x02], true),
            (&[0xde, 0x00, 0x01, 0xa1, b'a', 0x01], true),
            (&[0xdc, 0x00, 0x01, 0x01], true),
            (&[0xdf, 0, 0, 0, 1, 0xa1, b'a', 0x01], true),
            (&[0xdd, 0, 0, 0, 1, 0x01], true),
            (&[0xc0], false),
            (&[0xa1, b'a'], false),
            (&[0x01], false),
            // Syriac, Arabic supplement, Thaana and N'Ko, one for each of 0xdc to 0xdf.
            ("\u{710}\u{720}\u{717}".as_bytes(), false),
            ("\u{750}\u{751}".as_bytes(), false),
            ("\u{78b}\u{7a8}".as_bytes(), false),
            ("\u{7ca}\u{7cb}".as_bytes(), false),
            // Opens as 0xdc text does, then holds a byte that no UTF-8 does.
            (&[0xdc, 0x90, b'a', 0xff], true),
        ];
        for &(bytes, want) in cases {
            assert_eq!(msgpack_looks_like(bytes), want, "{bytes:x?}");
        }
    }
}
