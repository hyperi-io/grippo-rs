// Project:   grippo
// File:      crates/grippo/src/sub/formats/decode/header.rs
// Purpose:   The header checks of the compressed formats that have no marker to scan for
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a span must open with to be a zlib stream or a raw snappy block.
//!
//! Neither format starts with a marker, so a signature can't scan for one.
//! A decoder's signature asks these checks instead, and a span that fails
//! them is ruled out before any decoding.

/// A zlib stream's two header bytes, RFC 1950 section 2.2, and the first byte
/// of its deflate data: method 8 with a window of at most 32K, a check that
/// makes the two bytes a multiple of 31, and no preset dictionary, which the
/// decoder doesn't take. The first deflate block's type, RFC 1951 section
/// 3.2.3, isn't the reserved one.
#[cfg(feature = "decode-zlib")]
pub(super) fn zlib(span: &[u8], _limit: usize) -> bool {
    let [cmf, flg, first, ..] = *span else {
        return false;
    };
    cmf & 0x0f == 8
        && cmf >> 4 <= 7
        && flg & 0x20 == 0
        && ((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0
        && (first >> 1) & 3 != 3
}

/// Most elements of a raw snappy block the signature walks before it stops
/// asking and accepts the span.
#[cfg(feature = "decode-snappy")]
const MAX_ELEMENTS: usize = 64;

/// A raw snappy block, from the format description: a little-endian varint of
/// at most 5 bytes giving the uncompressed length, then elements that make
/// exactly that many bytes and end with the span. A literal's bytes are in
/// the span, and a copy reaches back no further than the bytes made so far,
/// which is why the first element is a literal.
///
/// The work is bounded however long the span is. A block that declares more
/// than `cap` bytes is accepted from its length alone, because the decoder
/// reports that as its limit error, and a block longer than [`MAX_ELEMENTS`]
/// elements is accepted at the last one checked. The bytes are counted, never
/// written.
#[cfg(feature = "decode-snappy")]
pub(super) fn snappy_block(span: &[u8], cap: usize) -> bool {
    block_made(span, cap).is_some()
}

#[cfg(feature = "decode-snappy")]
fn block_made(span: &[u8], cap: usize) -> Option<()> {
    let mut want = 0_u64;
    let mut at = 0;
    loop {
        let byte = *span.get(at)?;
        want |= u64::from(byte & 0x7f) << (7 * at);
        at += 1;
        if byte < 0x80 {
            break;
        }
        if at == 5 {
            return None;
        }
    }
    if want > u64::from(u32::MAX) {
        return None;
    }
    if usize::try_from(want).is_ok_and(|want| want > cap) {
        return Some(());
    }
    let mut made = 0_u64;
    let mut elements = 0;
    while at < span.len() {
        if elements == MAX_ELEMENTS {
            return Some(());
        }
        elements += 1;
        let tag = span[at];
        at += 1;
        let (len, back) = match tag & 3 {
            0 => {
                let code = usize::from(tag >> 2);
                let len = if code < 60 {
                    code + 1
                } else {
                    let width = code - 59;
                    let bytes = span.get(at..at + width)?;
                    at += width;
                    bytes
                        .iter()
                        .rev()
                        .fold(0_usize, |n, &b| (n << 8) | usize::from(b))
                        .checked_add(1)?
                };
                span.get(at..at.checked_add(len)?)?;
                at += len;
                (u64::try_from(len).ok()?, None)
            }
            1 => {
                let low = *span.get(at)?;
                at += 1;
                let back = (u64::from(tag >> 5) << 8) | u64::from(low);
                (4 + u64::from((tag >> 2) & 7), Some(back))
            }
            2 => {
                let bytes = span.get(at..at + 2)?;
                at += 2;
                let back = u64::from(u16::from_le_bytes([bytes[0], bytes[1]]));
                (1 + u64::from(tag >> 2), Some(back))
            }
            _ => {
                let bytes = span.get(at..at + 4)?;
                at += 4;
                let back = u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                (1 + u64::from(tag >> 2), Some(back))
            }
        };
        if back.is_some_and(|back| back == 0 || back > made) {
            return None;
        }
        made += len;
        if made > want {
            return None;
        }
    }
    (made == want).then_some(())
}
