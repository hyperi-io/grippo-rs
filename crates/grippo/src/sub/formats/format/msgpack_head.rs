// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/msgpack_head.rs
// Purpose:   How a MessagePack value is read from its marker byte
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The marker table the stream split and the parser's reserved-marker check
//! read `MessagePack` by: from its first byte, how long its head is, what
//! length follows and what comes after it. Nothing is decoded.

use rmp::Marker;

/// What follows a marker and its length bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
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
pub(crate) struct Head {
    /// Bytes of the marker, its length and an extension's type, or of the
    /// whole value for a number.
    pub(crate) len: u8,
    /// Bytes of the big-endian length after the marker, or 0 when the marker
    /// holds it.
    width: u8,
    /// The length a fix marker holds.
    fix: u8,
    pub(crate) kind: Kind,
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
    pub(crate) fn length(self, bytes: &[u8]) -> u64 {
        match (self.width, bytes) {
            (1, [_, n, ..]) => u64::from(*n),
            (2, [_, a, b, ..]) => u64::from(u16::from_be_bytes([*a, *b])),
            (4, [_, a, b, c, d, ..]) => u64::from(u32::from_be_bytes([*a, *b, *c, *d])),
            _ => u64::from(self.fix),
        }
    }
}

/// [`Head::of`] for every byte.
pub(crate) static HEADS: [Head; 256] = {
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

pub(crate) const RESERVED: &str = "the reserved MessagePack marker 0xc1";
