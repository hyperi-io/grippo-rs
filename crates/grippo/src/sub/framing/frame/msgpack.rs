// Project:   grippo
// File:      crates/grippo/src/sub/framing/frame/msgpack.rs
// Purpose:   Where a MessagePack value ends, read as markers and lengths and never decoded
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where a `MessagePack` value ends, found by reading each marker and length
//! through `rmp` and skipping the bodies. Nothing is decoded: a string isn't
//! checked as UTF-8 and an extension's type isn't looked at.
//!
//! The reserved marker `0xc1` and nesting past [`MAX_DEPTH`] containers fail.
//! Every other byte starts a value, so the parser that runs next judges what
//! the values hold.

use std::io;

use rmp::Marker;
use rmp::decode::{self, ValueReadError};

use crate::sub::json::json::MAX_DEPTH;

/// Where a scan stands inside one value, so a value cut across reads is
/// scanned on from where the last read ended.
#[derive(Debug, Clone, Default)]
pub struct Pack {
    /// Items still to read in each open array and map, the innermost last,
    /// each at least 1. A map holds two items a pair.
    open: Vec<u64>,
    /// Bytes of a string, binary or extension body still to skip.
    body: u64,
    /// Whether the stream met what can't be framed, and no byte says where
    /// the next value starts.
    spent: bool,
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
enum Next {
    /// Nothing: the marker and any fixed-size number are the whole value.
    Whole,
    /// A string, binary or extension body of this many bytes.
    Body(u64),
    /// An array or map holding this many items.
    Items(u64),
}

/// Why no marker was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The input ends inside the marker or its length.
    Cut,
    /// The byte isn't a marker.
    Bad(&'static str),
}

const RESERVED: &str = "the reserved MessagePack marker 0xc1";
const NO_MARKER: &str = "a byte MessagePack reads as no marker";
const TOO_DEEP: &str = "MessagePack nested past 64 containers";

/// The bytes of the marker and length at the front of `bytes`, and what
/// follows them.
fn head(bytes: &[u8]) -> Result<(usize, Next), Fault> {
    let Some(&first) = bytes.first() else {
        return Err(Fault::Cut);
    };
    // A `&[u8]` is `io::Read`, and each reader below drops the bytes it takes.
    let mut rd = bytes;
    let after = &bytes[1..];
    let next: Result<Next, ValueReadError<io::Error>> = match Marker::from_u8(first) {
        Marker::FixPos(_) | Marker::FixNeg(_) | Marker::Null | Marker::False | Marker::True => {
            rd = after;
            Ok(Next::Whole)
        }
        Marker::Reserved => return Err(Fault::Bad(RESERVED)),
        Marker::FixStr(len) => {
            rd = after;
            Ok(Next::Body(len.into()))
        }
        Marker::FixArray(len) => {
            rd = after;
            Ok(Next::Items(len.into()))
        }
        Marker::FixMap(len) => {
            rd = after;
            Ok(Next::Items(2 * u64::from(len)))
        }
        Marker::U8 => decode::read_u8(&mut rd).map(|_| Next::Whole),
        Marker::U16 => decode::read_u16(&mut rd).map(|_| Next::Whole),
        Marker::U32 => decode::read_u32(&mut rd).map(|_| Next::Whole),
        Marker::U64 => decode::read_u64(&mut rd).map(|_| Next::Whole),
        Marker::I8 => decode::read_i8(&mut rd).map(|_| Next::Whole),
        Marker::I16 => decode::read_i16(&mut rd).map(|_| Next::Whole),
        Marker::I32 => decode::read_i32(&mut rd).map(|_| Next::Whole),
        Marker::I64 => decode::read_i64(&mut rd).map(|_| Next::Whole),
        Marker::F32 => decode::read_f32(&mut rd).map(|_| Next::Whole),
        Marker::F64 => decode::read_f64(&mut rd).map(|_| Next::Whole),
        Marker::Str8 | Marker::Str16 | Marker::Str32 => {
            decode::read_str_len(&mut rd).map(|len| Next::Body(len.into()))
        }
        Marker::Bin8 | Marker::Bin16 | Marker::Bin32 => {
            decode::read_bin_len(&mut rd).map(|len| Next::Body(len.into()))
        }
        Marker::FixExt1
        | Marker::FixExt2
        | Marker::FixExt4
        | Marker::FixExt8
        | Marker::FixExt16
        | Marker::Ext8
        | Marker::Ext16
        | Marker::Ext32 => decode::read_ext_meta(&mut rd).map(|meta| Next::Body(meta.size.into())),
        Marker::Array16 | Marker::Array32 => {
            decode::read_array_len(&mut rd).map(|len| Next::Items(len.into()))
        }
        Marker::Map16 | Marker::Map32 => {
            decode::read_map_len(&mut rd).map(|len| Next::Items(2 * u64::from(len)))
        }
    };
    match next {
        Ok(next) => Ok((bytes.len() - rd.len(), next)),
        // A slice reader fails only at its end, and each marker was matched before its read.
        Err(ValueReadError::TypeMismatch(_)) => Err(Fault::Bad(NO_MARKER)),
        Err(_) => Err(Fault::Cut),
    }
}

/// A length as the wider type the counts use.
fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl Pack {
    /// Forget the value in progress, and a stream that was spent.
    pub fn reset(&mut self) {
        self.open.clear();
        self.body = 0;
        self.spent = false;
    }

    /// Give up the stream: no value is in progress, and none will be read.
    pub fn spend(&mut self) {
        self.reset();
        self.spent = true;
    }

    /// Whether the stream was given up.
    pub const fn spent(&self) -> bool {
        self.spent
    }

    /// Scan `buf` from `at` for the end of the value that starts at its
    /// front. `at` is 0 for a new value, or the offset a [`PackStep::More`]
    /// gave for the same front.
    pub fn run(&mut self, buf: &[u8], mut at: usize) -> PackStep {
        loop {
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
                if self.close() {
                    return PackStep::End(at);
                }
            }
            let Some(rest) = buf.get(at..) else {
                return PackStep::More(buf.len());
            };
            let (used, next) = match head(rest) {
                Ok(found) => found,
                Err(Fault::Cut) => return PackStep::More(at),
                Err(Fault::Bad(reason)) => return PackStep::Bad { at, reason },
            };
            let done = match next {
                Next::Whole | Next::Body(0) => self.close(),
                Next::Body(len) => {
                    self.body = len;
                    false
                }
                Next::Items(count) => {
                    if self.open.len() >= MAX_DEPTH {
                        return PackStep::Bad {
                            at,
                            reason: TOO_DEEP,
                        };
                    }
                    if count == 0 {
                        self.close()
                    } else {
                        self.open.push(count);
                        false
                    }
                }
            };
            at += used;
            if done {
                return PackStep::End(at);
            }
        }
    }

    /// Count one item complete in the innermost open container, and each
    /// container that completes in turn as an item of the one around it.
    /// Whether that completes the value.
    fn close(&mut self) -> bool {
        while let Some(left) = self.open.last_mut() {
            *left = left.saturating_sub(1);
            if *left > 0 {
                return false;
            }
            self.open.pop();
        }
        true
    }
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
        assert!(pack.open.len() <= MAX_DEPTH);
    }

    #[test]
    fn the_largest_counts_are_counted_down_and_never_reserved() {
        let largest = [0xff, 0xff, 0xff, 0xff];
        let mut array = Pack::default();
        assert_eq!(array.run(&[&[0xdd][..], &largest].concat(), 0), more(5));
        assert_eq!(array.open, [u64::from(u32::MAX)]);
        let mut map = Pack::default();
        assert_eq!(map.run(&[&[0xdf][..], &largest].concat(), 0), more(5));
        assert_eq!(map.open, [2 * u64::from(u32::MAX)]);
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
