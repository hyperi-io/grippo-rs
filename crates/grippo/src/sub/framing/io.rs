// Project:   grippo
// File:      crates/grippo/src/sub/framing/io.rs
// Purpose:   Stream framing at the I/O edge: a sans-IO scanner and writer, and sync helpers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Records framed in and out of a byte stream, with no I/O of grippo's own.
//!
//! [`Scanner`] finds frames in a buffer the caller owns and [`Writer`] frames
//! records for the same [`StreamConfig`] split. [`frames`] reads frames from
//! any [`BufRead`] and [`write_frames`] writes records to any [`Write`].
//! With the `tokio` feature, [`tokio`](mod@tokio) has the same two helpers
//! and a tokio-util codec, for a socket on a tokio runtime.
//!
//! A frame over `max_bytes`, bytes that don't frame and the end of input
//! inside a frame are items of the stream, never errors, so one bad frame
//! never ends a long-running reader.

mod scan;
pub(crate) mod split;
#[cfg(test)]
mod tests;
mod text;
#[cfg(feature = "tokio")]
pub mod tokio;
mod write;

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::{self, BufRead, Write};
use std::marker::PhantomData;

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::framing::frame::StreamConfig;
use text::Text;

pub use scan::{ScanStep, Scanner};
pub use write::{WriteError, Writer};

/// One item of a framed stream, its bytes held as `B`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamFrame<B> {
    /// One record.
    Record(B),
    /// A frame over `max_bytes`, left out and reported once, where it ends.
    Oversize {
        /// Its length in the stream, as [`ScanStep::Oversize`] gives it.
        len: u64,
        /// Whether the frame was also truncated at the end of input, as
        /// [`ScanStep::Oversize`] gives it.
        cut: bool,
        /// Its first bytes, when [`StreamConfig::keep_head`] asks for any.
        head: Option<Box<[u8]>>,
    },
    /// Bytes a JSON or `MessagePack` split couldn't read.
    Malformed {
        /// Where, as a stream offset.
        offset: u64,
        /// What is wrong there.
        reason: &'static str,
    },
    /// The end of input came inside a frame or an open JSON array. A stream
    /// with no `[`, empty or white space only, opened no array and gets none.
    Cut {
        /// The bytes seen of the frame, as [`ScanStep::Cut`] gives it. An open
        /// array's Cut len is the bytes of the unfinished element that no
        /// earlier event reported. The array's own `[`, commas and the white
        /// space between elements never count. The unfinished element's bytes
        /// count in full, nested punctuation included.
        len: u64,
    },
}

impl<B> StreamFrame<B> {
    /// The same frame with its bytes held as `C`.
    pub(crate) fn map<C>(self, mut f: impl FnMut(B) -> C) -> StreamFrame<C> {
        match self {
            Self::Record(bytes) => StreamFrame::Record(f(bytes)),
            Self::Oversize { len, cut, head } => StreamFrame::Oversize { len, cut, head },
            Self::Malformed { offset, reason } => StreamFrame::Malformed { offset, reason },
            Self::Cut { len } => StreamFrame::Cut { len },
        }
    }
}

/// The frame a step read from `buf`, with its bytes as `wrap` makes them and
/// an oversize head moved, or `None` for a step with nothing to report.
pub(crate) fn frame_of<'b, B>(
    step: ScanStep,
    buf: &'b [u8],
    wrap: impl Fn(&'b [u8]) -> B,
) -> Option<StreamFrame<B>> {
    match step {
        ScanStep::Record { record, .. } => Some(StreamFrame::Record(wrap(&buf[record]))),
        ScanStep::Oversize { len, cut, head, .. } => Some(StreamFrame::Oversize { len, cut, head }),
        ScanStep::Malformed { offset, reason, .. } => {
            Some(StreamFrame::Malformed { offset, reason })
        }
        ScanStep::Cut { len } => Some(StreamFrame::Cut { len }),
        ScanStep::Skip { .. } | ScanStep::Need => None,
    }
}

/// The scanner for `config`, and the decoder that comes before it when the
/// stream isn't UTF-8, which then drops the one byte order mark at the start.
fn readers(config: &StreamConfig) -> (Scanner, Option<Text>) {
    let mut scanner = Scanner::new(config);
    let text = Text::new(config.encoding);
    if text.is_some() {
        scanner.rule_bom();
    }
    (scanner, text)
}

/// [`StreamConfig::check`], its refusal an [`io::ErrorKind::InvalidInput`].
fn readable(config: &StreamConfig) -> io::Result<()> {
    config
        .check()
        .map_err(|refused| io::Error::new(io::ErrorKind::InvalidInput, refused))
}

/// Where a [`Feed`] puts what it frames.
pub(crate) trait Emit<'a> {
    /// A record the input held whole.
    fn borrowed(&mut self, record: &'a [u8]);
    /// Any other frame, a record joined across inputs included.
    fn frame(&mut self, frame: StreamFrame<Cow<'a, [u8]>>);
}

impl<'a, F: FnMut(StreamFrame<Cow<'a, [u8]>>)> Emit<'a> for F {
    fn borrowed(&mut self, record: &'a [u8]) {
        self(StreamFrame::Record(Cow::Borrowed(record)));
    }

    fn frame(&mut self, frame: StreamFrame<Cow<'a, [u8]>>) {
        self(frame);
    }
}

/// A scanner fed inputs it doesn't keep: the bytes of a frame cut across
/// inputs are held here, and a record an input holds whole is borrowed.
#[derive(Debug, Clone)]
pub(crate) struct Feed {
    scanner: Scanner,
    held: Vec<u8>,
    /// The decoder of a stream that isn't UTF-8.
    text: Option<Text>,
    /// An input decoded to UTF-8, kept for its capacity.
    decoded: Vec<u8>,
    /// Whether the last input left nothing held and the scanner at rest, as
    /// [`Self::note_idle`] found it.
    idle: bool,
}

/// An [`Emit`] that owns every frame's bytes, for text decoded into a
/// buffer the frames can't borrow.
struct Owned<'e, 'a, E>(&'e mut E, PhantomData<&'a ()>);

impl<'t, 'a, E: Emit<'a>> Emit<'t> for Owned<'_, 'a, E> {
    fn borrowed(&mut self, record: &'t [u8]) {
        self.0
            .frame(StreamFrame::Record(Cow::Owned(record.to_vec())));
    }

    fn frame(&mut self, frame: StreamFrame<Cow<'t, [u8]>>) {
        self.0
            .frame(frame.map(|bytes| Cow::Owned(bytes.into_owned())));
    }
}

/// The first bytes of an input a held frame takes on before it is scanned
/// again, doubling while it finds no end.
const JOIN_STEP: usize = 256;

impl Feed {
    #[inline]
    pub(crate) fn new(config: &StreamConfig) -> Self {
        let (scanner, text) = readers(config);
        Self {
            scanner,
            held: Vec::new(),
            text,
            decoded: Vec::new(),
            idle: false,
        }
    }

    /// Whether the feed frames the next input as a new one would, once a byte
    /// order mark is ruled out, as of the last [`Self::note_idle`].
    #[inline]
    pub(crate) const fn idle(&self) -> bool {
        self.idle
    }

    /// Record whether the feed holds nothing and its scanner is at rest.
    pub(crate) const fn note_idle(&mut self) {
        self.idle = self.held.is_empty() && self.scanner.idle();
    }

    /// Rule out a byte order mark, as bytes framed before this feed did.
    pub(crate) const fn rule_bom(&mut self) {
        self.scanner.rule_bom();
    }

    /// Bytes held of a frame cut across inputs.
    #[doc(hidden)]
    pub const fn held(&self) -> usize {
        self.held.len()
    }

    /// Give `each` the whole records at the front of `input` and return the
    /// bytes they took, none when the feed holds or decodes bytes.
    #[inline]
    pub(crate) fn whole<'a>(&mut self, input: &'a [u8], each: impl FnMut(&'a [u8])) -> usize {
        if self.held.is_empty() && self.text.is_none() {
            self.scanner.records(input, each)
        } else {
            0
        }
    }

    /// Frame `input`, the next bytes of the stream, `eof` when it is the
    /// last, giving each frame to `emit`.
    #[inline]
    pub(crate) fn push<'a>(&mut self, input: &'a [u8], eof: bool, emit: &mut impl Emit<'a>) {
        if self.text.is_some() {
            self.push_decoded(input, eof, emit);
        } else {
            self.push_utf8(input, eof, emit);
        }
    }

    /// Decode `input` to UTF-8, then frame it with each frame owned. A stream
    /// that settles on UTF-8 drops its decoder, so later inputs are borrowed.
    #[inline(never)]
    fn push_decoded<'a>(&mut self, input: &[u8], eof: bool, emit: &mut impl Emit<'a>) {
        let mut decoded = std::mem::take(&mut self.decoded);
        decoded.clear();
        if let Some(text) = &mut self.text {
            text.push(input, eof, |bytes| decoded.extend_from_slice(bytes));
        }
        self.push_utf8(&decoded, eof, &mut Owned(emit, PhantomData));
        if self.text.as_ref().is_some_and(Text::is_utf8) {
            self.text = None;
        } else {
            self.decoded = decoded;
        }
    }

    /// Frame `input`, UTF-8 the scanner reads as it is.
    #[allow(
        clippy::inline_always,
        reason = "with #[inline] alone the plan driver's UTF-8 path took 1% more instructions"
    )]
    #[inline(always)]
    fn push_utf8<'a>(&mut self, input: &'a [u8], eof: bool, emit: &mut impl Emit<'a>) {
        let mut at = 0;
        if !self.held.is_empty() {
            match self.join(input, eof, emit) {
                Some(next) => at = next,
                None => return,
            }
        }
        // A borrowed record goes out as a bare slice, so the caller builds its frame in place.
        at += self.scanner.each(&input[at..], eof, |frame| match frame {
            StreamFrame::Record(record) => emit.borrowed(record),
            other => emit.frame(other.map(Cow::Borrowed)),
        });
        self.held.extend_from_slice(&input[at..]);
    }

    /// Frame the held bytes with as much of `input` as it takes to end them,
    /// returning where in `input` the scan goes on, or `None` when `input`
    /// is spent.
    #[cold]
    #[inline(never)]
    fn join<'a>(&mut self, input: &'a [u8], eof: bool, emit: &mut impl Emit<'a>) -> Option<usize> {
        let base = self.held.len();
        let mut front = 0;
        let mut taken = 0;
        loop {
            let last = eof && taken == input.len();
            let buf = &self.held[front..];
            let step = self.scanner.next(buf, last);
            match step {
                ScanStep::Need => {
                    if taken == input.len() {
                        self.held.drain(..front);
                        return None;
                    }
                    let n = buf.len().max(JOIN_STEP).min(input.len() - taken);
                    self.held.extend_from_slice(&input[taken..taken + n]);
                    taken += n;
                    continue;
                }
                ScanStep::Cut { len } => {
                    self.held.clear();
                    emit.frame(StreamFrame::Cut { len });
                    return None;
                }
                _ => {}
            }
            front += step.consume(buf);
            if let Some(frame) = frame_of(step, buf, |b| Cow::Owned(b.to_vec())) {
                emit.frame(frame);
            }
            // Past the bytes held before this input, the rest of the buffer is a copy of the input's.
            if front >= base {
                self.held.clear();
                return Some(front - base);
            }
        }
    }
}

/// Read the frames of `config`'s split from `reader`, each one owned.
///
/// A split [`FramingPlan::new`](crate::framing::FramingPlan::new) refuses under the
/// config's encoding gives one [`io::ErrorKind::InvalidInput`] error holding
/// the [`FramingConfigError`](crate::framing::FramingConfigError), and no frame.
///
/// ```
/// use grippo::framing::{StreamFrame, frames};
/// use grippo::framing::{StreamConfig, StreamSplit};
///
/// let mut config = StreamConfig::default();
/// config.split = StreamSplit::Nul;
/// let got: Vec<StreamFrame<Vec<u8>>> = frames(&b"a\0b\0"[..], &config).collect::<Result<_, _>>()?;
/// assert_eq!(got, [StreamFrame::Record(b"a".to_vec()), StreamFrame::Record(b"b".to_vec())]);
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn frames<R: BufRead>(reader: R, config: &StreamConfig) -> Frames<R> {
    Frames {
        reader,
        feed: Feed::new(config),
        ready: VecDeque::new(),
        done: false,
        refused: readable(config).err(),
        failed: None,
    }
}

/// The frames [`frames`] reads, in order.
///
/// A read error is an item, and the next read tries again. A second error of
/// the same kind in a row ends the stream as the end of input does, so a
/// reader that keeps failing doesn't keep the iterator going. A read that would
/// block or timed out never ends it, as what the reader waits for may still come.
#[derive(Debug)]
pub struct Frames<R> {
    reader: R,
    feed: Feed,
    ready: VecDeque<StreamFrame<Vec<u8>>>,
    done: bool,
    /// Why the config can't be read, until it is given out.
    refused: Option<io::Error>,
    /// The kind of the read error just before, until a read succeeds.
    failed: Option<io::ErrorKind>,
}

impl<R> Frames<R> {
    /// The scanner's state, for [`Scanner::consumed`] and the other queries.
    #[must_use]
    pub const fn scanner(&self) -> &Scanner {
        &self.feed.scanner
    }

    /// The reader, given back.
    pub fn into_inner(self) -> R {
        self.reader
    }
}

impl<R: BufRead> Iterator for Frames<R> {
    type Item = io::Result<StreamFrame<Vec<u8>>>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(refused) = self.refused.take() {
            self.done = true;
            return Some(Err(refused));
        }
        loop {
            if let Some(frame) = self.ready.pop_front() {
                return Some(Ok(frame));
            }
            if self.done {
                return None;
            }
            let input = match self.reader.fill_buf() {
                Ok(input) => input,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if self.failed != Some(e.kind())
                        || matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                {
                    self.failed = Some(e.kind());
                    return Some(Err(e));
                }
                // The same error twice: the end of what this reader will give.
                Err(_) => &[],
            };
            self.failed = None;
            let n = input.len();
            self.done = n == 0;
            let ready = &mut self.ready;
            self.feed.push(input, self.done, &mut |frame: StreamFrame<
                Cow<'_, [u8]>,
            >| {
                ready.push_back(frame.map(Cow::into_owned));
            });
            self.reader.consume(n);
        }
    }
}

/// Write `records` to `writer`, each framed for `config`'s split, then close
/// the stream and flush.
///
/// # Errors
///
/// The writer's error, or [`io::ErrorKind::InvalidInput`] holding the
/// [`WriteError`] for a record that wouldn't read back as itself. The records
/// before it are written. [`write_error_class`] tells the two apart.
pub fn write_frames<W, I>(mut writer: W, config: &StreamConfig, records: I) -> io::Result<()>
where
    W: Write,
    I: IntoIterator,
    I::Item: AsRef<[u8]>,
{
    const BATCH: usize = 64 * 1024;
    let mut framer = Writer::new(config);
    let mut out = Vec::with_capacity(BATCH);
    for record in records {
        if let Err(refused) = framer.frame(record.as_ref(), &mut out) {
            writer.write_all(&out)?;
            return Err(io::Error::new(io::ErrorKind::InvalidInput, refused));
        }
        if out.len() >= BATCH {
            writer.write_all(&out)?;
            out.clear();
        }
    }
    framer.finish(&mut out);
    writer.write_all(&out)?;
    writer.flush()
}

/// The class of an error from [`write_frames`] or the tokio helpers: the
/// [`WriteError`] class for a record they refused, and
/// [`ErrorClass::External`] for the writer's own error.
#[must_use]
pub fn write_error_class(error: &io::Error) -> ErrorClass {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<WriteError>())
        .map_or(ErrorClass::External, Classify::class)
}
