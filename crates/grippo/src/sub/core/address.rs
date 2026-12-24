// Project:   grippo
// File:      crates/grippo/src/sub/core/address.rs
// Purpose:   An IPv4 address read from its text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An IPv4 address read from its text in one pass.

use std::net::Ipv4Addr;

/// An address [`leading_ipv4`] read.
pub(crate) struct Leading {
    addr: u32,
    /// Where it ends in the text.
    pub(crate) end: usize,
    /// A number is written with a leading zero.
    padded: bool,
}

/// The IPv4 address `text` starts with: four numbers up to 255, of 1 to 3 digits each, with a dot
/// between and no digit after. It takes at most 16 bytes, and none past the first that rules an
/// address out.
#[inline]
pub(crate) fn leading_ipv4(mut text: impl Iterator<Item = u8>) -> Option<Leading> {
    let mut read = 0;
    // The end of the text reads as a NUL, which ends a number as any other byte does.
    let mut next = || {
        read += 1;
        text.next().unwrap_or(0)
    };
    let digit = |b: u8| Some(u32::from(b.wrapping_sub(b'0'))).filter(|&d| d <= 9);
    let (mut addr, mut padded) = (0, false);
    for octet in 0..4 {
        let mut n = digit(next())?;
        let mut b = next();
        if let Some(d) = digit(b) {
            padded |= n == 0;
            n = n * 10 + d;
            b = next();
            if let Some(d) = digit(b) {
                n = n * 10 + d;
                b = next();
                if n > 255 || digit(b).is_some() {
                    return None;
                }
            }
        }
        if octet < 3 && b != b'.' {
            return None;
        }
        addr = addr << 8 | n;
    }
    let end = read - 1;
    Some(Leading { addr, end, padded })
}

/// `text` as `str::parse` reads an [`Ipv4Addr`]: the whole of it, and no number with a leading
/// zero.
#[inline]
pub(crate) fn ipv4(text: &[u8]) -> Option<Ipv4Addr> {
    let read = leading_ipv4(text.iter().copied())?;
    (read.end == text.len() && !read.padded).then(|| Ipv4Addr::from(read.addr))
}
