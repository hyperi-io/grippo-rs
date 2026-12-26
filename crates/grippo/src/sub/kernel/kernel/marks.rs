// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/marks.rs
// Purpose:   The places of a few bytes in a text, 64 bytes at a time
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A search for each field's end is a call a field. One mask holds every end in the next 64
//! bytes, so most fields take a count of zeros.

use super::block::{BLOCK, masks};

/// The places of any of `N` bytes in `text`, taken in order.
#[derive(Debug)]
pub struct Marks<'t, const N: usize> {
    text: &'t [u8],
    bytes: [u8; N],
    /// Where the block `bits` holds starts, and where the next one does.
    base: usize,
    next: usize,
    /// The places left in the block.
    bits: u64,
}

impl<'t, const N: usize> Marks<'t, N> {
    #[inline]
    pub const fn new(text: &'t [u8], bytes: [u8; N]) -> Self {
        Self {
            text,
            bytes,
            base: 0,
            next: 0,
            bits: 0,
        }
    }

    /// The text the places are in.
    #[inline]
    pub const fn text(&self) -> &'t [u8] {
        self.text
    }

    /// Takes the next place.
    #[inline]
    pub fn next(&mut self) -> Option<usize> {
        if self.bits == 0 {
            // By value, so the places stay in registers across the caller's loop.
            (self.base, self.next, self.bits) = load(self.text, self.bytes, self.next);
            if self.bits == 0 {
                return None;
            }
        }
        let at = self.base + self.bits.trailing_zeros() as usize;
        self.bits &= self.bits - 1;
        Some(at)
    }

    /// Drops the places before `to`.
    #[inline]
    pub const fn skip(&mut self, to: usize) {
        if to >= self.next {
            (self.next, self.bits) = (to, 0);
        } else if to > self.base {
            self.bits &= u64::MAX << (to - self.base);
        }
    }
}

/// The next block of `text` from `from` with one of `bytes` in it: where it starts, where
/// the one after it does, and its places. No places at the text's end.
#[inline(never)]
fn load<const N: usize>(text: &[u8], bytes: [u8; N], from: usize) -> (usize, usize, u64) {
    let mask = |block: &[u8; BLOCK]| {
        let bits = masks(block, bytes, [0; N]);
        bits.iter().fold(0, |all, bits| all | bits)
    };
    let (blocks, tail) = text.get(from..).unwrap_or_default().as_chunks::<BLOCK>();
    let mut base = from;
    for block in blocks {
        let bits = mask(block);
        if bits != 0 {
            return (base, base + BLOCK, bits);
        }
        base += BLOCK;
    }
    let bits = match text.last_chunk::<BLOCK>() {
        _ if tail.is_empty() => 0,
        Some(last) => mask(last) >> (BLOCK - tail.len()),
        None => ends::<32>(tail, mask)
            .or_else(|| ends::<16>(tail, mask))
            .or_else(|| ends::<8>(tail, mask))
            .or_else(|| ends::<4>(tail, mask))
            .unwrap_or_else(|| {
                let mut block = [0; BLOCK];
                block[..tail.len()].copy_from_slice(tail);
                mask(&block) & !(u64::MAX << tail.len())
            }),
    };
    (base, text.len(), bits)
}

/// The places in a text of `H` to `2 * H` bytes, read as its first and last `H`. A copy of
/// it to a block stalls the block's load until every byte copied is written.
#[inline]
fn ends<const H: usize>(text: &[u8], mask: impl Fn(&[u8; BLOCK]) -> u64) -> Option<u64> {
    let (first, last) = (text.first_chunk::<H>()?, text.last_chunk::<H>()?);
    let mut block = [0; BLOCK];
    block[..H].copy_from_slice(first);
    block[H..2 * H].copy_from_slice(last);
    let (bits, half) = (mask(&block), u64::MAX >> (BLOCK - H));
    Some(bits & half | (bits >> H & half) << (text.len() - H))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Marks;

    proptest! {
        /// Places taken and skipped are those a search from the same point finds.
        #[test]
        fn marks_are_memchrs(
            text in prop::collection::vec(prop_oneof![1 => Just(b','), 1 => Just(0), 6 => Just(b'a')], 0..300),
            skips in prop::collection::vec(prop::option::of(0..90_usize), 0..60),
        ) {
            let mut marks = Marks::new(&text, [b',', 0]);
            let mut from = 0;
            for skip in skips {
                if let Some(skip) = skip {
                    from += skip;
                    marks.skip(from);
                }
                let want = text.get(from..).and_then(|t| memchr::memchr2(b',', 0, t)).map(|n| from + n);
                prop_assert_eq!(marks.next(), want);
                from = want.map_or(text.len(), |at| at + 1);
            }
        }
    }
}
