// Project:   grippo
// File:      crates/grippo/src/sub/json/json/closer.rs
// Purpose:   A resumable scan for the end of one JSON container, 64 bytes a step
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where one JSON container ends, found 64 bytes a step on json.rs's byte
//! classes and resumable from where an earlier scan stopped, for a value cut
//! across inputs.

use wide::u8x32;

use super::{BLOCK, Classes, ODD_BITS, prefix_xor};

/// The most containers a scan counts open. A framer counts in a `u32` that
/// saturates, and this scan stops at the same bound.
const CEILING: usize = u32::MAX as usize;

/// What [`Closer::blocks`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The bracket that closes the container is at this offset.
    At(usize),
    /// The cut byte is at this offset, outside an escape.
    Cut(usize),
    /// This many bytes, all whole blocks, were read and the container is still
    /// open. The scan's state is past them.
    Through(usize),
    /// A backslash outside a string, which the masks can't express, is in the
    /// block at this offset. The scan's state is as at the start of that block.
    Irregular(usize),
}

/// A scan inside a container: its depth, and whether a string or an escape is
/// open at the next byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closer {
    depth: usize,
    in_string: bool,
    escaped: bool,
}

impl Closer {
    /// A scan `depth` containers deep, at least 1 and at most `u32::MAX`,
    /// inside a string or not, with the next byte escaped or not. The depth
    /// saturates at `u32::MAX`, as a byte scan's does.
    #[must_use]
    pub const fn new(depth: usize, in_string: bool, escaped: bool) -> Self {
        Self {
            depth: if depth > CEILING { CEILING } else { depth },
            in_string,
            escaped,
        }
    }

    /// Containers open at the next byte.
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// Whether a string is open at the next byte.
    #[must_use]
    pub const fn in_string(&self) -> bool {
        self.in_string
    }

    /// Whether a backslash just before the next byte escapes it.
    #[must_use]
    pub const fn escaped(&self) -> bool {
        self.escaped
    }

    /// Read the whole 64-byte blocks of `bytes` until the container closes, or
    /// `cut` appears outside an escape. A bracket pair isn't matched by type.
    /// The bytes past the last whole block are left to the caller.
    #[must_use]
    pub fn blocks(&mut self, bytes: &[u8], cut: Option<u8>) -> Closed {
        let (blocks, _) = bytes.as_chunks::<BLOCK>();
        for (i, block) in blocks.iter().enumerate() {
            match self.block(block, cut) {
                Ok(None) => {}
                Ok(Some(Stop::Close(bit))) => return Closed::At(i * BLOCK + bit),
                Ok(Some(Stop::Cut(bit))) => return Closed::Cut(i * BLOCK + bit),
                Err(Irregular) => return Closed::Irregular(i * BLOCK),
            }
        }
        Closed::Through(blocks.len() * BLOCK)
    }

    /// Read the whole 64-byte blocks of `bytes`, inside a string, until its
    /// closing quote or `cut` outside an escape. The depth is left alone, and
    /// the bytes past the last whole block are left to the caller.
    #[must_use]
    pub fn string_end(&mut self, bytes: &[u8], cut: Option<u8>) -> Closed {
        let (blocks, _) = bytes.as_chunks::<BLOCK>();
        for (i, block) in blocks.iter().enumerate() {
            let Classes {
                quotes,
                backslashes,
                ..
            } = Classes::of(block);
            let (escaped, next_escaped) = escapes(backslashes, self.escaped);
            let shut = quotes & !escaped;
            let cut_at = cut.map_or(0, |byte| mask(block, byte) & !escaped);
            if shut | cut_at != 0 {
                let bit = (shut | cut_at).trailing_zeros() as usize;
                return if shut >> bit & 1 != 0 {
                    Closed::At(i * BLOCK + bit)
                } else {
                    Closed::Cut(i * BLOCK + bit)
                };
            }
            self.escaped = next_escaped != 0;
        }
        Closed::Through(blocks.len() * BLOCK)
    }

    /// One block. The scan changes only when the block is regular and doesn't
    /// stop.
    #[inline]
    fn block(&mut self, block: &[u8; BLOCK], cut: Option<u8>) -> Result<Option<Stop>, Irregular> {
        let Classes {
            quotes,
            backslashes,
            opens,
            closes,
        } = Classes::of(block);
        let (escaped, next_escaped) = escapes(backslashes, self.escaped);
        let before = 0_u64.wrapping_sub(u64::from(self.in_string));
        let strings = prefix_xor(quotes & !escaped) ^ before;
        let mut depth = self.depth;
        let shut = walk(&mut depth, opens & !strings, closes & !strings);
        let cut_at = cut.map_or(0, |byte| mask(block, byte) & !escaped);
        let cut_bit = (cut_at != 0).then(|| cut_at.trailing_zeros() as usize);
        let stop = match (shut, cut_bit) {
            (Some(shut), Some(cut)) if cut < shut => Some(Stop::Cut(cut)),
            (Some(shut), _) => Some(Stop::Close(shut)),
            (None, Some(cut)) => Some(Stop::Cut(cut)),
            (None, None) => None,
        };
        let read = stop.map_or(u64::MAX, |stop| u64::MAX >> (63 - stop.bit()));
        if backslashes & !strings & read != 0 {
            return Err(Irregular);
        }
        if stop.is_none() {
            self.depth = depth;
            self.in_string = strings >> 63 != 0;
            self.escaped = next_escaped != 0;
        }
        Ok(stop)
    }
}

/// The bytes of a block a backslash escapes, given its backslashes and
/// whether the block opens escaped, and whether the next block opens escaped.
/// A byte is escaped when an odd run of backslashes precedes it.
#[inline]
fn escapes(backslashes: u64, carried: bool) -> (u64, u64) {
    let carried = u64::from(carried);
    if backslashes == 0 {
        return (carried, 0);
    }
    let potential = backslashes & !carried;
    let codes = ((potential << 1) | ODD_BITS).wrapping_sub(potential) ^ ODD_BITS;
    (codes ^ (backslashes | carried), (codes & backslashes) >> 63)
}

/// Why a block can't be read on the masks.
struct Irregular;

/// What ended a scan inside a block, and at which byte of it.
#[derive(Debug, Clone, Copy)]
enum Stop {
    Close(usize),
    Cut(usize),
}

impl Stop {
    const fn bit(self) -> usize {
        match self {
            Self::Close(bit) | Self::Cut(bit) => bit,
        }
    }
}

/// The bytes of `block` equal to `byte`, one bit each.
#[inline]
fn mask(block: &[u8; BLOCK], byte: u8) -> u64 {
    let wanted = u8x32::splat(byte);
    let (halves, _) = block.as_chunks::<32>();
    halves
        .iter()
        .zip([0_u32, 32])
        .fold(0, |bits, (half, shift)| {
            bits | u64::from(u8x32::new(*half).simd_eq(wanted).to_bitmask()) << shift
        })
}

/// Apply one block's brackets in order to `depth`, and give the bit where it
/// reaches zero. The counts decide a block that can neither close nor reach
/// the ceiling. Any other is walked bracket by bracket, saturating there.
#[inline]
const fn walk(depth: &mut usize, opens: u64, closes: u64) -> Option<usize> {
    let n_open = opens.count_ones() as usize;
    let n_close = closes.count_ones() as usize;
    if n_close < *depth && n_open <= CEILING - *depth {
        *depth = *depth + n_open - n_close;
        return None;
    }
    let mut marks = opens | closes;
    while marks != 0 {
        let bit = marks.trailing_zeros();
        if (closes >> bit) & 1 == 1 {
            *depth -= 1;
            if *depth == 0 {
                return Some(bit as usize);
            }
        } else if *depth < CEILING {
            *depth += 1;
        }
        marks &= marks - 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `body` padded with spaces, then a string holding a brace and the brace
    /// that closes the container, which is the last of three blocks' bytes.
    fn document(body: &[u8]) -> Vec<u8> {
        const END: &[u8] = br#""end":"}"}"#;
        let mut json = body.to_vec();
        json.resize(3 * BLOCK - END.len(), b' ');
        json.extend_from_slice(END);
        json
    }

    #[test]
    fn a_container_closes_past_strings_that_hold_its_brackets() {
        let json = document(br#""a":"x\"}]","b":[1,{"c":"\\"}],"#);
        let mut closer = Closer::new(1, false, false);
        assert_eq!(closer.blocks(&json, None), Closed::At(json.len() - 1));
        let mut closer = Closer::new(1, false, false);
        assert_eq!(closer.blocks(&json[..128], None), Closed::Through(128));
        assert_eq!(closer, Closer::new(1, false, false));
    }

    #[test]
    fn the_cut_byte_stops_a_scan_in_a_string_and_out_of_one_but_not_after_a_backslash() {
        let mut outside = document(br#""a":1,"#);
        outside[20] = 0x1e;
        let mut inside = br#""a":""#.to_vec();
        inside.resize(120, b'x');
        inside.extend_from_slice(br#"","k":1}"#);
        inside[20] = 0x1e;
        for json in [&outside, &inside] {
            let mut closer = Closer::new(1, false, false);
            assert_eq!(closer.blocks(json, Some(0x1e)), Closed::Cut(20));
        }
        inside[19] = b'\\';
        let mut closer = Closer::new(1, false, false);
        assert_eq!(
            closer.blocks(&inside, Some(0x1e)),
            Closed::At(inside.len() - 1)
        );
    }

    #[test]
    fn a_backslash_outside_a_string_is_left_to_the_byte_scan() {
        let json = document(b"\\");
        let mut closer = Closer::new(1, false, false);
        assert_eq!(closer.blocks(&json, None), Closed::Irregular(0));
        assert_eq!(closer, Closer::new(1, false, false));
    }

    #[test]
    fn the_depth_saturates_at_the_ceiling_in_bracket_order() {
        // Opens past the ceiling are lost and the closes after them count.
        let mut block = [b' '; BLOCK];
        block[..4].copy_from_slice(b"{{{{");
        block[4..7].copy_from_slice(b"}}}");
        let mut closer = Closer::new(CEILING - 2, false, false);
        assert_eq!(closer.blocks(&block, None), Closed::Through(BLOCK));
        assert_eq!(closer.depth(), CEILING - 3);
        // Closes reach zero from the ceiling in as many steps as they say.
        let mut block = [b' '; BLOCK];
        block[0] = b'}';
        let mut closer = Closer::new(1, false, false);
        assert_eq!(closer.blocks(&block, None), Closed::At(0));
        assert_eq!(Closer::new(usize::MAX, false, false).depth(), CEILING);
    }

    /// A string ends at its first unescaped quote, whichever block a run of
    /// backslashes before a quote ends in.
    #[test]
    fn a_string_ends_at_its_first_unescaped_quote() {
        for run in 1..=4 {
            for at in 60..68 {
                let mut text = vec![b'a'; at];
                text.extend(std::iter::repeat_n(b'\\', run));
                text.extend(b"\"xx\"");
                text.resize(192, b' ');
                let close = at + run + if run % 2 == 1 { 3 } else { 0 };
                let mut closer = Closer::new(1, true, false);
                assert_eq!(
                    closer.string_end(&text, None),
                    Closed::At(close),
                    "{run} at {at}"
                );
            }
        }
    }

    #[test]
    fn the_state_carries_across_a_block_boundary() {
        // A string opens in the first block and a backslash ends the second.
        let mut json = [b' '; 128];
        json[60] = b'"';
        json[127] = b'\\';
        let mut closer = Closer::new(1, false, false);
        assert_eq!(closer.blocks(&json[..64], None), Closed::Through(64));
        assert_eq!(closer, Closer::new(1, true, false));
        assert_eq!(closer.blocks(&json[64..], None), Closed::Through(64));
        assert_eq!(closer, Closer::new(1, true, true));
    }
}
