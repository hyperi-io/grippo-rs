// Project:   grippo
// File:      crates/grippo/src/sub/framing/frame/msgpack.rs
// Purpose:   Where a MessagePack value ends, read as markers and lengths and never decoded
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where a `MessagePack` value ends, found by reading each marker and length
//! from a table built from `rmp`'s markers and skipping the bodies. Nothing is
//! decoded: a string isn't checked as UTF-8 and an extension's type isn't
//! looked at.
//!
//! The reserved marker `0xc1` and nesting past [`MAX_DEPTH`] containers fail.
//! Every other byte starts a value, so the parser that runs next judges what
//! the values hold.

use rmp::Marker;

use crate::sub::json::json::MAX_DEPTH;

/// Where a scan stands inside one value, so a value cut across reads is
/// scanned on from where the last read ended.
#[derive(Debug, Clone)]
pub struct Pack {
    /// Items still to read in each open array and map, the innermost at
    /// `depth - 1`, each at least 1. A map holds two items a pair.
    open: [u64; MAX_DEPTH],
    /// How many containers are open.
    depth: usize,
    /// Bytes of a string, binary or extension body still to skip.
    body: u64,
    /// Whether the stream met what can't be framed, and no byte says where
    /// the next value starts.
    spent: bool,
}

impl Default for Pack {
    fn default() -> Self {
        Self {
            open: [0; MAX_DEPTH],
            depth: 0,
            body: 0,
            spent: false,
        }
    }
}

/// What a scan came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackStep {
    /// The value ends just before this offset.
    End(usize),
    /// The input ended first. The next scan starts at this offset: the front
    /// of a marker or length the input cut, or the end of the input.
    More(usize),
    /// What can't be framed starts at this offset.
    Bad {
        /// Its offset.
        at: usize,
        /// What is wrong there.
        reason: &'static str,
    },
}

/// What follows a marker and its length bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Nothing: the marker and any fixed-size number are the whole value.
    Whole,
    /// A string, binary or extension body of the length.
    Body,
    /// An array of the length's items.
    Items,
    /// A map of the length's pairs.
    Pairs,
    /// The reserved marker.
    Reserved,
}

/// How a value starting with one marker byte is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Head {
    /// Bytes of the marker, its length and an extension's type, or of the
    /// whole value for a number.
    len: u8,
    /// Bytes of the big-endian length after the marker, or 0 when the marker
    /// holds it.
    width: u8,
    /// The length a fix marker holds.
    fix: u8,
    kind: Kind,
}

impl Head {
    const fn new(len: u8, width: u8, fix: u8, kind: Kind) -> Self {
        Self {
            len,
            width,
            fix,
            kind,
        }
    }

    /// How the value starting with `byte` is read, as `rmp` names its marker.
    const fn of(byte: u8) -> Self {
        use Kind::{Body, Items, Pairs, Reserved, Whole};
        match Marker::from_u8(byte) {
            Marker::FixPos(_) | Marker::FixNeg(_) | Marker::Null | Marker::False | Marker::True => {
                Self::new(1, 0, 0, Whole)
            }
            Marker::Reserved => Self::new(1, 0, 0, Reserved),
            Marker::U8 | Marker::I8 => Self::new(2, 0, 0, Whole),
            Marker::U16 | Marker::I16 => Self::new(3, 0, 0, Whole),
            Marker::U32 | Marker::I32 | Marker::F32 => Self::new(5, 0, 0, Whole),
            Marker::U64 | Marker::I64 | Marker::F64 => Self::new(9, 0, 0, Whole),
            Marker::FixStr(len) => Self::new(1, 0, len, Body),
            Marker::Str8 | Marker::Bin8 => Self::new(2, 1, 0, Body),
            Marker::Str16 | Marker::Bin16 => Self::new(3, 2, 0, Body),
            Marker::Str32 | Marker::Bin32 => Self::new(5, 4, 0, Body),
            // An extension's type byte follows its length.
            Marker::FixExt1 => Self::new(2, 0, 1, Body),
            Marker::FixExt2 => Self::new(2, 0, 2, Body),
            Marker::FixExt4 => Self::new(2, 0, 4, Body),
            Marker::FixExt8 => Self::new(2, 0, 8, Body),
            Marker::FixExt16 => Self::new(2, 0, 16, Body),
            Marker::Ext8 => Self::new(3, 1, 0, Body),
            Marker::Ext16 => Self::new(4, 2, 0, Body),
            Marker::Ext32 => Self::new(6, 4, 0, Body),
            Marker::FixArray(len) => Self::new(1, 0, len, Items),
            Marker::Array16 => Self::new(3, 2, 0, Items),
            Marker::Array32 => Self::new(5, 4, 0, Items),
            Marker::FixMap(len) => Self::new(1, 0, len, Pairs),
            Marker::Map16 => Self::new(3, 2, 0, Pairs),
            Marker::Map32 => Self::new(5, 4, 0, Pairs),
        }
    }

    /// The length in `bytes`, this head's bytes from its marker on.
    fn length(self, bytes: &[u8]) -> u64 {
        match (self.width, bytes) {
            (1, [_, n, ..]) => u64::from(*n),
            (2, [_, a, b, ..]) => u64::from(u16::from_be_bytes([*a, *b])),
            (4, [_, a, b, c, d, ..]) => u64::from(u32::from_be_bytes([*a, *b, *c, *d])),
            _ => u64::from(self.fix),
        }
    }
}

/// [`Head::of`] for every byte.
static HEADS: [Head; 256] = {
    let mut heads = [Head::new(1, 0, 0, Kind::Whole); 256];
    let mut byte = 0;
    while byte < heads.len() {
        #[allow(
            clippy::cast_possible_truncation,
            reason = "the loop stops at 255, and From isn't const"
        )]
        let marker = byte as u8;
        heads[byte] = Head::of(marker);
        byte += 1;
    }
    heads
};

const RESERVED: &str = "the reserved MessagePack marker 0xc1";
const TOO_DEEP: &str = "MessagePack nested past 64 containers";

/// A length as the wider type the counts use.
fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl Pack {
    /// Forget the value in progress, and a stream that was spent.
    pub const fn reset(&mut self) {
        self.depth = 0;
        self.body = 0;
        self.spent = false;
    }

    /// Give up the stream: no value is in progress, and none will be read.
    pub const fn spend(&mut self) {
        self.reset();
        self.spent = true;
    }

    /// Whether the stream was given up.
    pub const fn spent(&self) -> bool {
        self.spent
    }

    /// Whether no value is in progress and the stream wasn't given up.
    pub const fn idle(&self) -> bool {
        self.depth == 0 && self.body == 0 && !self.spent
    }

    /// Scan `buf` from `at` for the end of the value that starts at its
    /// front. `at` is 0 for a new value, or the offset a [`PackStep::More`]
    /// gave for the same front.
    #[inline]
    pub fn run(&mut self, buf: &[u8], at: usize) -> PackStep {
        // The depth is a local so the walk keeps it in a register, and goes back to `self` on exit.
        let mut depth = self.depth;
        let step = self.walk(buf, at, &mut depth);
        self.depth = depth;
        step
    }

    #[allow(
        clippy::inline_always,
        reason = "`depth` stays in a register only where the walk inlines into `run`"
    )]
    #[inline(always)]
    fn walk(&mut self, buf: &[u8], mut at: usize, depth: &mut usize) -> PackStep {
        if self.body > 0 {
            let left = buf.len().saturating_sub(at);
            match usize::try_from(self.body) {
                Ok(body) if body <= left => at += body,
                _ => {
                    self.body -= wide(left);
                    return PackStep::More(buf.len());
                }
            }
            self.body = 0;
            if close(&mut self.open, depth) {
                return PackStep::End(at);
            }
        }
        loop {
            let Some(&first) = buf.get(at) else {
                return PackStep::More(buf.len());
            };
            let head = HEADS[usize::from(first)];
            let Some(bytes) = buf.get(at..at + usize::from(head.len)) else {
                return PackStep::More(at);
            };
            let next = at + bytes.len();
            let done = match head.kind {
                Kind::Whole => {
                    at = next;
                    close(&mut self.open, depth)
                }
                Kind::Body => {
                    let len = head.length(bytes);
                    let left = buf.len() - next;
                    match usize::try_from(len) {
                        // A body the buffer holds is skipped here, never stored.
                        Ok(len) if len <= left => {
                            at = next + len;
                            close(&mut self.open, depth)
                        }
                        _ => {
                            self.body = len - wide(left);
                            return PackStep::More(buf.len());
                        }
                    }
                }
                Kind::Items | Kind::Pairs => {
                    if *depth >= MAX_DEPTH {
                        return PackStep::Bad {
                            at,
                            reason: TOO_DEEP,
                        };
                    }
                    at = next;
                    let len = head.length(bytes);
                    let count = if head.kind == Kind::Pairs {
                        2 * len
                    } else {
                        len
                    };
                    if count == 0 {
                        close(&mut self.open, depth)
                    } else {
                        self.open[*depth] = count;
                        *depth += 1;
                        false
                    }
                }
                Kind::Reserved => {
                    return PackStep::Bad {
                        at,
                        reason: RESERVED,
                    };
                }
            };
            if done {
                return PackStep::End(at);
            }
        }
    }

    /// The items still to read in each open container, the innermost last.
    #[cfg(test)]
    fn open(&self) -> &[u64] {
        &self.open[..self.depth]
    }
}

/// Count one item complete in the innermost of the `depth` open containers,
/// and each container that completes in turn as an item of the one around it.
/// Whether that completes the value.
#[allow(
    clippy::inline_always,
    reason = "a call would take `depth` out of its register for every value"
)]
#[inline(always)]
fn close(open: &mut [u64; MAX_DEPTH], depth: &mut usize) -> bool {
    while let Some(left) = depth.checked_sub(1).and_then(|i| open.get_mut(i)) {
        // An open container's count is at least 1: one of zero items closes as it opens.
        *left -= 1;
        if *left > 0 {
            return false;
        }
        *depth -= 1;
    }
    true
}
#[cfg(test)]
mod tests {
    use super::*;

    const fn end(n: usize) -> PackStep {
        PackStep::End(n)
    }

    const fn more(at: usize) -> PackStep {
        PackStep::More(at)
    }

    const fn bad(at: usize, reason: &'static str) -> PackStep {
        PackStep::Bad { at, reason }
    }

    /// `depth` one-item arrays around nil.
    fn nested(depth: usize) -> Vec<u8> {
        let mut bytes = vec![0x91; depth];
        bytes.push(0xc0);
        bytes
    }

    /// Where the first value of `bytes` ends, scanned whole.
    fn whole(bytes: &[u8]) -> PackStep {
        Pack::default().run(bytes, 0)
    }

    /// The same value with its bytes arriving as `first` and then the rest,
    /// the scan resumed at the offset the first read gave.
    fn split(bytes: &[u8], first: usize) -> PackStep {
        let mut pack = Pack::default();
        match pack.run(&bytes[..first], 0) {
            PackStep::More(at) => pack.run(bytes, at),
            done => done,
        }
    }

    #[test]
    fn a_value_ends_where_its_markers_and_lengths_say() {
        // Each value is followed by a 0xff the scan must not reach.
        let cases: Vec<(&str, Vec<u8>, usize)> = vec![
            ("positive fixint", vec![0x7f, 0xff], 1),
            ("negative fixint", vec![0xe0, 0xff], 1),
            ("nil", vec![0xc0, 0xff], 1),
            ("false", vec![0xc2, 0xff], 1),
            ("true", vec![0xc3, 0xff], 1),
            ("u8", vec![0xcc, 0x80, 0xff], 2),
            ("u16", vec![0xcd, 0x01, 0x00, 0xff], 3),
            ("u32", vec![0xce, 0, 0, 1, 0, 0xff], 5),
            ("u64", vec![0xcf, 0, 0, 0, 0, 0, 0, 1, 0, 0xff], 9),
            ("i8", vec![0xd0, 0x80, 0xff], 2),
            ("i16", vec![0xd1, 0x80, 0, 0xff], 3),
            ("i32", vec![0xd2, 0x80, 0, 0, 0, 0xff], 5),
            ("i64", vec![0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0, 0xff], 9),
            ("f32", vec![0xca, 0x3f, 0x80, 0, 0, 0xff], 5),
            ("f64", vec![0xcb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0, 0xff], 9),
            ("empty fixstr", vec![0xa0, 0xff], 1),
            ("fixstr", vec![0xa3, b'a', b'b', b'c', 0xff], 4),
            ("str8", vec![0xd9, 2, b'a', b'b', 0xff], 4),
            ("str16", vec![0xda, 0, 1, b'a', 0xff], 4),
            ("str32", vec![0xdb, 0, 0, 0, 1, b'a', 0xff], 6),
            ("empty str8", vec![0xd9, 0, 0xff], 2),
            ("bin8", vec![0xc4, 2, 0xc1, 0xc1, 0xff], 4),
            ("bin16", vec![0xc5, 0, 1, 0xc1, 0xff], 4),
            ("bin32", vec![0xc6, 0, 0, 0, 1, 0xc1, 0xff], 6),
            ("empty bin8", vec![0xc4, 0, 0xff], 2),
            ("fixext1", vec![0xd4, 1, 9, 0xff], 3),
            ("fixext2", vec![0xd5, 1, 9, 9, 0xff], 4),
            ("fixext4", vec![0xd6, 1, 9, 9, 9, 9, 0xff], 6),
            (
                "fixext8, the Fluent event time",
                vec![0xd7, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0xff],
                10,
            ),
            ("fixext16", [&[0xd8, 1][..], &[9; 16], &[0xff]].concat(), 18),
            ("ext8", vec![0xc7, 3, 1, 9, 9, 9, 0xff], 6),
            ("ext16", vec![0xc8, 0, 1, 1, 9, 0xff], 5),
            ("ext32", vec![0xc9, 0, 0, 0, 1, 1, 9, 0xff], 7),
            ("empty ext8", vec![0xc7, 0, 5, 0xff], 3),
            ("empty fixarray", vec![0x90, 0xff], 1),
            ("empty fixmap", vec![0x80, 0xff], 1),
            ("empty array16", vec![0xdc, 0, 0, 0xff], 3),
            ("empty map32", vec![0xdf, 0, 0, 0, 0, 0xff], 5),
            ("fixarray", vec![0x92, 0x01, 0x02, 0xff], 3),
            ("array16", vec![0xdc, 0, 2, 0x01, 0x02, 0xff], 5),
            ("array32", vec![0xdd, 0, 0, 0, 2, 0xc0, 0xc0, 0xff], 7),
            (
                "fixmap, a pair being two items",
                vec![0x81, 0x01, 0x02, 0xff],
                3,
            ),
            ("map16", vec![0xde, 0, 1, 0x01, 0x02, 0xff], 5),
            ("map32", vec![0xdf, 0, 0, 0, 1, 0x01, 0x02, 0xff], 7),
            (
                "a Forward entry: an event time and a map holding an array",
                vec![
                    0x92, 0xd7, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x81, 0xa1, b'k', 0x92, 0xa1, b'v',
                    0xc0, 0xff,
                ],
                18,
            ),
            (
                "an item that closes two containers at once",
                vec![0x92, 0x01, 0x91, 0x91, 0x02, 0xff],
                5,
            ),
            (
                "marker bytes inside a string are text",
                vec![0xa2, 0xc1, 0x92, 0xff],
                3,
            ),
        ];
        for (name, bytes, len) in cases {
            assert_eq!(whole(&bytes), end(len), "{name}");
            for first in 0..bytes.len() {
                assert_eq!(
                    split(&bytes, first),
                    end(len),
                    "{name} read in two at {first}"
                );
            }
        }
    }

    #[test]
    fn a_value_cut_anywhere_needs_more() {
        let value = vec![
            0x93, 0xd7, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x82, 0xa1, b'a', 0xcd, 1, 2, 0xa1, b'b', 0xdc,
            0, 1, 0xc5, 0, 2, 9, 9, 0xdb, 0, 0, 0, 2, b'x', b'y',
        ];
        assert_eq!(whole(&value), end(value.len()));
        for cut in 0..value.len() {
            let got = whole(&value[..cut]);
            assert!(
                matches!(got, PackStep::More(at) if at <= cut),
                "cut at {cut}: {got:?}"
            );
        }
    }

    #[test]
    fn a_cut_scan_resumes_at_the_front_of_what_it_couldnt_read() {
        let cases: [(&str, &[u8], PackStep); 8] = [
            ("a u16 cut after its marker", &[0xcd], more(0)),
            ("a u64 cut inside its number", &[0xcf, 0, 0, 0], more(0)),
            ("a str16 cut inside its length", &[0xda, 0], more(0)),
            ("an ext32 cut before its type", &[0xc9, 0, 0, 0, 1], more(0)),
            ("a fixext8 cut inside its body", &[0xd7, 0, 1], more(3)),
            (
                "an array cut inside its second item",
                &[0x92, 1, 0xcd, 1],
                more(2),
            ),
            ("a string cut inside its body", &[0xa3, b'a'], more(2)),
            (
                "a map cut after its first key",
                &[0x81, 0xa1, b'k'],
                more(3),
            ),
        ];
        for (name, bytes, want) in cases {
            assert_eq!(whole(bytes), want, "{name}");
        }
    }

    #[test]
    fn the_reserved_marker_fails_wherever_it_stands() {
        let cases: [(&str, &[u8], PackStep); 5] = [
            ("alone", &[0xc1], bad(0, RESERVED)),
            ("before a value", &[0xc1, 0xc0], bad(0, RESERVED)),
            ("inside an array", &[0x92, 0x01, 0xc1], bad(2, RESERVED)),
            ("as a map key", &[0x81, 0xc1, 0x01], bad(1, RESERVED)),
            (
                "inside a nested value",
                &[0x81, 0x01, 0x91, 0xc1],
                bad(3, RESERVED),
            ),
        ];
        for (name, bytes, want) in cases {
            assert_eq!(whole(bytes), want, "{name}");
        }
        // Inside a body it is a byte of the text.
        assert_eq!(whole(&[0xa1, 0xc1]), end(2));
    }

    #[test]
    fn nesting_is_bounded_at_the_depth_the_parsers_hold() {
        assert_eq!(whole(&nested(MAX_DEPTH)), end(MAX_DEPTH + 1));
        assert_eq!(whole(&nested(MAX_DEPTH + 1)), bad(MAX_DEPTH, TOO_DEEP));
        // An empty container is a level too.
        let mut empty = vec![0x91; MAX_DEPTH];
        empty.push(0x90);
        assert_eq!(whole(&empty), bad(MAX_DEPTH, TOO_DEEP));
        // So is a map's value.
        let pairs: Vec<u8> = [0x81, 0x01]
            .into_iter()
            .cycle()
            .take(2 * (MAX_DEPTH + 1))
            .collect();
        assert_eq!(whole(&pairs), bad(2 * MAX_DEPTH, TOO_DEEP));
        // A run of openers holds no more than the bound however long it is.
        let mut pack = Pack::default();
        assert!(matches!(
            pack.run(&vec![0x91; 1 << 20], 0),
            PackStep::Bad { .. }
        ));
        assert!(pack.open().len() <= MAX_DEPTH);
    }

    #[test]
    fn the_largest_counts_are_counted_down_and_never_reserved() {
        let largest = [0xff, 0xff, 0xff, 0xff];
        let mut array = Pack::default();
        assert_eq!(array.run(&[&[0xdd][..], &largest].concat(), 0), more(5));
        assert_eq!(array.open(), [u64::from(u32::MAX)]);
        let mut map = Pack::default();
        assert_eq!(map.run(&[&[0xdf][..], &largest].concat(), 0), more(5));
        assert_eq!(map.open(), [2 * u64::from(u32::MAX)]);
        let mut text = Pack::default();
        assert_eq!(text.run(&[&[0xdb][..], &largest].concat(), 0), more(5));
        assert_eq!(text.body, u64::from(u32::MAX));
        assert_eq!(text.run(&vec![0; 1 << 16], 0), more(1 << 16));
        assert_eq!(text.body, u64::from(u32::MAX) - (1 << 16));
    }

    #[test]
    fn a_reset_forgets_the_value_in_progress_and_a_spent_stream() {
        let mut pack = Pack::default();
        assert!(matches!(pack.run(&[0x92, 0x01], 0), PackStep::More(_)));
        pack.reset();
        assert_eq!(pack.run(&[0xc0], 0), end(1));
        pack.spend();
        assert!(pack.spent());
        pack.reset();
        assert!(!pack.spent());
    }
}
