// Project:   grippo
// File:      crates/grippo/src/sub/framing/frame/stream.rs
// Purpose:   Records split from a byte stream fed a read at a time
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Records split from a stream fed a read at a time: LF lines, RFC 6587
//! octet-counted frames mixed with LF lines, NUL-delimited frames, and JSON
//! values back to back, as an RFC 7464 sequence or as one array.
//!
//! [`crate::sub::framing::io::Scanner`] does the splitting. A record an input holds whole is
//! a slice of it. One cut across inputs is held, never past `max_bytes`, and
//! owned once its end arrives. A record over `max_bytes` is reported as it
//! passes the cap and passed without being held.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use super::{Frame, Held};
use crate::sub::framing::io::{self, Emit, Feed};
use crate::sub::json::json::MAX_DEPTH;
use crate::sub::parser::parse::FrameError;

/// Where [`StreamConfig`] ends one record and starts the next.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum StreamSplit {
    /// Each record then `\n`. The `\r`s before the `\n` are dropped or kept as
    /// [`CarriageReturns`] says, and an empty line is no record.
    #[default]
    Lf,
    /// RFC 6587 octet counting, `<length> <record>`, as RFC 5425 sends
    /// syslog over TLS, mixed with LF lines: a frame that starts with a
    /// count of 1 to 9 then digits, one space and `<` is counted, and any
    /// other is an LF line. A count over `max_frame_bytes` isn't trusted and
    /// reads as an LF line too.
    OctetCounted,
    /// Each record then a NUL byte, as GELF goes over TCP. An empty frame is
    /// no record.
    Nul,
    /// JSON values back to back, with or without whitespace between them. A
    /// number needs some before a literal: `1true` reads as one record.
    JsonConcat,
    /// RFC 7464 JSON text sequences: an RS byte (0x1E) before each value
    /// and an LF after it. A text an RS cuts short, one with no RS before it,
    /// and a top-level number or literal with no whitespace after it, is
    /// dropped as RFC 7464 says.
    JsonSeq,
    /// One top-level JSON array, each element a record the moment it is
    /// complete. The `[`, the `]`, whitespace and the commas between elements
    /// are consumed. Bytes before the `[` or after the `]`, a missing comma and
    /// a stray comma are malformed, and the end of input before the `]` is a
    /// cut.
    JsonArray,
    /// `MessagePack` values back to back, as the Fluent forward protocol
    /// sends them. No byte frames a value: it ends where its markers and
    /// lengths say, and one cut across inputs waits for the rest. The reserved
    /// marker 0xc1, nesting past `max_depth` containers and a value of more
    /// than `max_values` values are malformed, and as no byte says where the
    /// next value starts, the rest of the stream is dropped. The bytes aren't
    /// text, so no byte order mark is looked for and `encoding` must be UTF-8.
    #[cfg(feature = "format-msgpack")]
    Msgpack,
}

impl StreamSplit {
    /// Whether the split reads bytes that aren't text.
    #[cfg(feature = "format-msgpack")]
    pub(crate) const fn binary(self) -> bool {
        matches!(self, Self::Msgpack)
    }

    /// Whether the split reads bytes that aren't text.
    #[cfg(not(feature = "format-msgpack"))]
    pub(crate) const fn binary(self) -> bool {
        let _ = self;
        false
    }
}

/// What an LF line keeps of the `\r`s before its `\n`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum CarriageReturns {
    /// Drop every one: `a\r\n` is the record `a`, and a line of only `\r`s is
    /// no record.
    #[default]
    Strip,
    /// Keep them: `a\r\n` is the record `a\r`, and `\r\n` is the record `\r`.
    Keep,
}

/// The text encoding of a stream's bytes, read as UTF-8 before it is split.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum StreamEncoding {
    /// UTF-8, or anything ASCII-compatible: no decoding.
    #[default]
    Utf8,
    /// UTF-16 little-endian, as PowerShell 5.1's `>` and `Out-File` write
    /// it. A byte order mark at the start is dropped.
    Utf16Le,
    /// UTF-16 big-endian. A byte order mark at the start is dropped.
    Utf16Be,
    /// Whatever a byte order mark at the start names, UTF-8, UTF-16LE or
    /// UTF-16BE, the mark dropped. UTF-8 with no mark.
    Bom,
}

/// Settings for [`FramingConfig::Stream`](super::FramingConfig::Stream) and
/// for the readers and writers in [`crate::framing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct StreamConfig {
    /// Where one record ends and the next begins.
    pub split: StreamSplit,
    /// Most bytes one record holds. A longer one is reported as oversize and
    /// is skipped without being held.
    pub max_bytes: usize,
    /// Whether an LF line keeps the `\r`s before its `\n`. Nul and JSON
    /// splits ignore it.
    pub carriage_returns: CarriageReturns,
    /// Octet counting only: the largest count taken as a frame, read as at
    /// least `max_bytes`. A frame between `max_bytes` and this is skipped
    /// whole, and a count over it isn't trusted: the bytes from the count to
    /// the next `\n` read as an LF line.
    pub max_frame_bytes: usize,
    /// Whether a UTF-8 byte order mark (EF BB BF) at the start of the stream
    /// is dropped, as a Windows tool often writes one. One anywhere else is
    /// part of a record. A `MessagePack` stream drops none: 0xef is a value.
    pub strip_bom: bool,
    /// The bytes' text encoding. Anything but UTF-8 is decoded to UTF-8
    /// before the split, so offsets and lengths count the UTF-8 text and a
    /// record is owned. [`crate::sub::framing::io::frames`], the plan's framing and the
    /// tokio codec decode. [`crate::sub::framing::io::Scanner`] and [`crate::sub::framing::io::Writer`]
    /// read and write UTF-8 only.
    pub encoding: StreamEncoding,
    /// Oversize frames only: how many of a frame's first bytes the scanner
    /// copies and reports as its `head`, at most `max_bytes`. 0 keeps none and
    /// holds nothing. A frame's head is the same at any read size, so a
    /// receiver can write an oversize line to a dead-letter file as its head.
    pub keep_head: usize,
    /// `MessagePack` only: the most arrays and maps one value nests, at least
    /// 1. Past 64 the scanner holds 8 bytes for each level it has seen.
    #[serde(skip_serializing_if = "is_default_depth")]
    pub max_depth: usize,
    /// `MessagePack` only: the most values one value holds, at least 1. It
    /// counts the value itself and every item of every array and map in it, as
    /// each array or map opens, so a header that declares more is rejected
    /// before its items arrive. The default sets no bound beyond `max_bytes`.
    #[serde(skip_serializing_if = "is_unbounded")]
    pub max_values: usize,
}

/// `serde`'s `skip_serializing_if` takes a function of the field's reference.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde needs"
)]
const fn is_default_depth(depth: &usize) -> bool {
    *depth == MAX_DEPTH
}

/// As [`is_default_depth`], for a budget no value can pass.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde needs"
)]
const fn is_unbounded(values: &usize) -> bool {
    *values == usize::MAX
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            split: StreamSplit::Lf,
            max_bytes: 1 << 20,
            carriage_returns: CarriageReturns::Strip,
            max_frame_bytes: 16 << 20,
            strip_bom: true,
            encoding: StreamEncoding::Utf8,
            keep_head: 0,
            max_depth: MAX_DEPTH,
            max_values: usize::MAX,
        }
    }
}

/// What a plan's stream split reads on every call, copied from its config
/// when the plan is built.
#[derive(Debug, Clone, Copy)]
pub(super) struct Fast {
    kernel: Kernel,
    /// An LF or NUL split's delimiter.
    delimiter: u8,
    /// Whether a line drops the `\r`s before its `\n`.
    strip: bool,
    max: usize,
    /// The largest octet count taken as a frame.
    limit: u64,
    /// Whether a byte order mark may start the stream.
    bom: bool,
}

/// How a call at rest ends its records before the step machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kernel {
    /// LF or NUL, as UTF-8.
    Delimited,
    /// Octet counting.
    Counted,
    /// Through the feed's scanner every call.
    Scanner,
}

impl Fast {
    pub(super) fn new(c: &StreamConfig) -> Self {
        let utf8 = c.encoding == StreamEncoding::Utf8;
        let kernel = match c.split {
            StreamSplit::Lf | StreamSplit::Nul if utf8 => Kernel::Delimited,
            StreamSplit::OctetCounted if utf8 => Kernel::Counted,
            _ => Kernel::Scanner,
        };
        Self {
            kernel,
            delimiter: if c.split == StreamSplit::Nul {
                0
            } else {
                b'\n'
            },
            strip: c.split != StreamSplit::Nul && c.carriage_returns == CarriageReturns::Strip,
            max: c.max_bytes,
            limit: u64::try_from(c.max_frame_bytes.max(c.max_bytes)).unwrap_or(u64::MAX),
            bom: c.strip_bom,
        }
    }
}

/// The error `frame` stands for, when it stands for one. A malformed offset
/// counts from the stream's start, as only splits with no kernel raise one and
/// their feed sees every byte.
#[cold]
#[inline(never)]
fn error<B>(frame: &io::StreamFrame<B>, max: usize) -> Option<FrameError> {
    if let Some(len) = ended_inside(frame) {
        return Some(FrameError::Truncated { len });
    }
    match *frame {
        io::StreamFrame::Oversize { len, .. } => Some(FrameError::TooLong { len, max }),
        io::StreamFrame::Malformed { offset, reason } => Some(FrameError::Malformed {
            offset: usize::try_from(offset).unwrap_or(usize::MAX),
            reason,
        }),
        io::StreamFrame::Cut { .. } | io::StreamFrame::Record(_) => None,
    }
}

/// The length of the frame the stream ended inside, when `frame` reports
/// one: a cut, or an oversize frame the end of input truncated.
const fn ended_inside<B>(frame: &io::StreamFrame<B>) -> Option<u64> {
    match *frame {
        io::StreamFrame::Cut { len } | io::StreamFrame::Oversize { len, cut: true, .. } => {
            Some(len)
        }
        _ => None,
    }
}

/// The records an input gave, its first error, and the frame the end of the
/// stream came inside.
struct Records<'o, F> {
    each: &'o mut F,
    first: Option<FrameError>,
    truncated: Option<u64>,
    max: usize,
}

impl<'a, F: FnMut(Cow<'a, [u8]>)> Emit<'a> for Records<'_, F> {
    #[inline]
    fn borrowed(&mut self, record: &'a [u8]) {
        (self.each)(Cow::Borrowed(record));
    }

    fn frame(&mut self, frame: io::StreamFrame<Cow<'a, [u8]>>) {
        match frame {
            io::StreamFrame::Record(bytes) => (self.each)(bytes),
            other => {
                self.truncated = self.truncated.or_else(|| ended_inside(&other));
                if self.first.is_none() {
                    self.first = error(&other, self.max);
                }
            }
        }
    }
}

/// Split `input`, the next bytes of the stream, giving `each` the bytes of every
/// finished record, and return the input's first error. A call that starts and ends at
/// rest runs the split's kernel over `input` and nothing else.
#[inline]
pub(super) fn frame<'a>(
    c: &StreamConfig,
    fast: Fast,
    input: &'a [u8],
    held: &mut Held,
    mut each: impl FnMut(Cow<'a, [u8]>),
) -> Result<(), FrameError> {
    if fast.kernel == Kernel::Scanner {
        return scanned(c, input, held, &mut each);
    }
    let at = match held {
        Held::New if fast.bom && input.first() == Some(&crate::sub::core::UTF8_BOM[0]) => 0,
        Held::New | Held::Rest => kernel(fast, input, &mut each),
        Held::Stream(feed) if feed.idle() => kernel(fast, input, &mut each),
        _ => 0,
    };
    if at < input.len() {
        return slow(c, input, at, held, &mut each);
    }
    if matches!(held, Held::New) && at > 0 {
        // A new state holds nothing, so it is replaced without a call to its drop glue.
        std::mem::forget(std::mem::replace(held, Held::Rest));
    }
    Ok(())
}

/// The bytes of the whole records `kernel` ends at the front of `input`.
#[inline]
fn kernel<'a>(fast: Fast, input: &'a [u8], each: &mut impl FnMut(Cow<'a, [u8]>)) -> usize {
    let each = |record| each(Cow::Borrowed(record));
    match fast.kernel {
        Kernel::Delimited => {
            io::split::delimited(input, fast.delimiter, fast.strip, fast.max, each).0
        }
        Kernel::Counted => io::split::counted(input, fast.strip, fast.max, fast.limit, each).0,
        Kernel::Scanner => 0,
    }
}

/// Frame `input` from `at` through the source's feed, built for `c` when the
/// state has none.
#[inline(never)]
fn slow<'a>(
    c: &StreamConfig,
    input: &'a [u8],
    at: usize,
    held: &mut Held,
    each: &mut impl FnMut(Cow<'a, [u8]>),
) -> Result<(), FrameError> {
    let feed = feed(c, held, at > 0);
    let mut records = Records {
        each,
        first: None,
        truncated: None,
        max: c.max_bytes,
    };
    feed.push(&input[at..], false, &mut records);
    feed.note_idle();
    records.first.map_or(Ok(()), Err)
}

/// Frame `input` through the source's feed, for a split with no kernel.
#[inline(never)]
fn scanned<'a>(
    c: &StreamConfig,
    input: &'a [u8],
    held: &mut Held,
    each: &mut impl FnMut(Cow<'a, [u8]>),
) -> Result<(), FrameError> {
    let feed = feed(c, held, false);
    let at = feed.whole(input, |record| each(Cow::Borrowed(record)));
    if at == input.len() {
        return Ok(());
    }
    let mut records = Records {
        each,
        first: None,
        truncated: None,
        max: c.max_bytes,
    };
    feed.push(&input[at..], false, &mut records);
    records.first.map_or(Ok(()), Err)
}

/// The source's feed, built in place for `c` when the state has none, its
/// byte order mark ruled out when bytes were framed before it.
#[inline]
fn feed<'h>(c: &StreamConfig, held: &'h mut Held, framed: bool) -> &'h mut Feed {
    if !matches!(held, Held::Stream(_)) {
        let ruled = framed || matches!(held, Held::Rest);
        *held = Held::Stream(Feed::new(c));
        if ruled && let Held::Stream(feed) = held {
            feed.rule_bom();
        }
    }
    let Held::Stream(feed) = held else {
        unreachable!("invariant: a stream feed was set above")
    };
    feed
}

/// End the stream. A last record with no delimiter after it goes to `out`.
/// One cut short, a counted frame or a JSON value, is dropped. The error is
/// [`FrameError::Truncated`] when the stream ended inside a frame, over
/// `max_bytes` or not, and otherwise the first the end of the stream raised,
/// such as a last record over `max_bytes`.
pub(super) fn finish(
    c: &StreamConfig,
    held: &mut Held,
    out: &mut Vec<Frame<'static>>,
) -> Result<(), FrameError> {
    let Held::Stream(feed) = held else {
        return Ok(());
    };
    let mut each = |bytes| Frame::append(bytes, out);
    let mut records = Records {
        each: &mut each,
        first: None,
        truncated: None,
        max: c.max_bytes,
    };
    feed.push(&[], true, &mut records);
    let truncated = records.truncated.map(|len| FrameError::Truncated { len });
    truncated.or(records.first).map_or(Ok(()), Err)
}
