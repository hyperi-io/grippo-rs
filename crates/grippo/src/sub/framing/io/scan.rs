// Project:   grippo
// File:      crates/grippo/src/sub/framing/io/scan.rs
// Purpose:   The sans-IO scanner that finds frames in a buffer the caller owns
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Scanner`] reads the front of a buffer the caller owns and says what the
//! next frame is and how many bytes to drop. It never copies and never holds
//! bytes: a frame cut across reads stays in the caller's buffer until its end
//! arrives, and one over `max_bytes` is reported and then dropped as it
//! arrives.

use std::ops::Range;

use memchr::memchr;

use super::{StreamFrame, frame_of, split};
use crate::sub::core::space::json_space;
use crate::sub::framing::frame::{CarriageReturns, JsonStep, RS, Scan, StreamConfig, StreamSplit};
#[cfg(feature = "format-msgpack")]
use crate::sub::framing::frame::{Limits, Pack, PackStep};

/// What [`Scanner::next`] found at the front of the buffer.
///
/// Each variant with a `consume` says how many bytes to drop from the front
/// of the buffer before the next call. Ranges index the buffer that call
/// was given.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanStep {
    /// One record, at `record`. `consume` covers it, its delimiter and any
    /// blank lines or whitespace before it.
    Record {
        /// Bytes to drop.
        consume: usize,
        /// Where the record is.
        record: Range<usize>,
    },
    /// A frame over `max_bytes`, left out. It is reported once, when it
    /// ends: at its delimiter, at the end of its count or value, or at the end
    /// of input. The bytes before that are dropped as they arrive, so
    /// [`discarding`](Scanner::discarding) is true until then.
    Oversize {
        /// Bytes to drop.
        consume: usize,
        /// Its length in the stream, a counted frame's header and a line's
        /// delimiter included. A counted frame's is its count, however much
        /// of it arrived.
        len: u64,
        /// Whether the frame was also truncated: the end of input came before
        /// its own end. An LF or NUL line and a `json_concat` number end at
        /// the end of input, as they do under the cap. This step is the
        /// frame's one event: only an open array's own [`Cut`](Self::Cut)
        /// follows it.
        cut: bool,
        /// The first `min(keep_head, max_bytes)` bytes of the frame, a counted
        /// frame's after its header, or `None` with `keep_head` at 0.
        head: Option<Box<[u8]>>,
    },
    /// Bytes a JSON or `MessagePack` split couldn't read.
    Malformed {
        /// Bytes to drop.
        consume: usize,
        /// Where, as a stream offset.
        offset: u64,
        /// What is wrong there.
        reason: &'static str,
    },
    /// Bytes to drop with nothing to report: blank lines, whitespace, a run
    /// of junk already reported or the rest of an oversize frame.
    Skip {
        /// Bytes to drop.
        consume: usize,
    },
    /// The end of input came inside a counted frame, a JSON or `MessagePack`
    /// value, a sequence text or a JSON array before its `]`. The last step
    /// of a stream: drop the buffer. No bytes an earlier step reported as
    /// oversize or malformed are counted again. An open array always gets
    /// one, after its last element's own step. A stream with no `[`, empty or
    /// white space only, opened no array and gets none.
    Cut {
        /// The bytes seen of it. An open array's Cut len is the bytes of the
        /// unfinished element that no earlier event reported. The array's own
        /// `[`, commas and the white space between elements never count. The
        /// unfinished element's bytes count in full, nested punctuation
        /// included. So `[123456` at a cap of 4 gives an `Oversize` of 6 with
        /// `cut` set, then a `Cut` of 0.
        len: u64,
    },
    /// No frame ends in the buffer. Call again with more bytes after the
    /// same front, or with `eof` at the end of input.
    Need,
}

impl ScanStep {
    /// The bytes to drop from the front of `buf`, the buffer the step was
    /// read from: all of it for [`Cut`](Self::Cut), none for
    /// [`Need`](Self::Need).
    #[must_use]
    #[inline]
    pub const fn consume(&self, buf: &[u8]) -> usize {
        match *self {
            Self::Record { consume, .. }
            | Self::Oversize { consume, .. }
            | Self::Malformed { consume, .. }
            | Self::Skip { consume } => consume,
            Self::Cut { .. } => buf.len(),
            Self::Need => 0,
        }
    }
}

/// Finds the frames of a [`StreamConfig`] split in a buffer the caller owns.
///
/// Call [`next`](Self::next) with the buffer, drop the step's bytes from its
/// front, and call again. On [`ScanStep::Need`] read more bytes onto the end of
/// the buffer first. Pass `eof` once the input has ended. The scanner
/// remembers how far it searched, so a frame cut across many reads is
/// searched once.
///
/// ```
/// use grippo::framing::{Scanner, ScanStep};
/// use grippo::framing::{StreamConfig, StreamSplit};
///
/// let mut config = StreamConfig::default();
/// config.split = StreamSplit::OctetCounted;
/// let mut scanner = Scanner::new(&config);
/// let mut buf = b"15 <13>hello w".to_vec();
/// assert_eq!(scanner.next(&buf, false), ScanStep::Need);
/// buf.extend_from_slice(b"orld<14>bye\n");
/// let mut records = Vec::new();
/// loop {
///     let step = scanner.next(&buf, false);
///     if let ScanStep::Record { record, .. } = &step {
///         records.push(buf[record.clone()].to_vec());
///     }
///     if step == ScanStep::Need {
///         break;
///     }
///     buf.drain(..step.consume(&buf));
/// }
/// assert_eq!(records, [&b"<13>hello world"[..], b"<14>bye"]);
/// assert_eq!(scanner.consumed(), 26);
/// assert_eq!(scanner.partial_len(), 0);
/// ```
#[derive(Debug, Clone)]
pub struct Scanner {
    split: StreamSplit,
    /// An LF or NUL split's delimiter and whether it strips `\r`s, for the
    /// inlined path. `None` until the stream's start has ruled a byte order
    /// mark in or out, so that path needs no check of its own.
    line: Option<(u8, bool)>,
    /// What `line` becomes once the start is settled.
    line_split: Option<(u8, bool)>,
    /// Where the stream's start stands on a byte order mark.
    bom: Bom,
    max: usize,
    /// How many of an oversize frame's first bytes are kept: `keep_head`, at
    /// most `max`.
    keep: usize,
    /// Whether an LF line drops the `\r`s before its `\n`.
    strip: bool,
    /// The largest octet count taken as a frame.
    limit: u64,
    consumed: u64,
    partial: usize,
    /// Bytes at the front of the buffer already searched for the frame's end.
    seen: usize,
    skip: Skip,
    /// The oversize frame being skipped, whose end reports it.
    over: Option<Over>,
    /// The JSON value at the front of the buffer, when it has no end yet.
    value: Option<Value>,
    array: ArrayAt,
    /// The `MessagePack` value at the front of the buffer, when it has no end
    /// yet, and whether the stream met bytes it can't frame, so the rest is
    /// dropped unread.
    #[cfg(feature = "format-msgpack")]
    pack: Pack,
    /// The `MessagePack` depth limit and value budget, when either isn't the
    /// default.
    #[cfg(feature = "format-msgpack")]
    limits: Option<Box<Limits>>,
    /// Whether the last bytes read were a run of junk already reported.
    junk: bool,
    /// Whether an RS came after the last text of a sequence, so another may
    /// start.
    introduced: bool,
}

/// What the scanner drops before it frames again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Skip {
    Off,
    /// Up to and including this byte.
    To(u8),
    /// This many bytes.
    Count(u64),
    /// To the end of this JSON value.
    Value(Value),
    /// To the end of the `MessagePack` value the scanner's `pack` has read to.
    #[cfg(feature = "format-msgpack")]
    Pack,
}

/// An oversize frame being skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Over {
    /// Its length so far, or all of it when `counted`.
    len: u64,
    /// Whether `len` is a count the frame's header gave.
    counted: bool,
    /// Its first bytes, when the scanner keeps any.
    head: Option<Box<[u8]>>,
}

/// A JSON value being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Value {
    scan: Scan,
    /// Whether it began as a number or a literal.
    scalar: bool,
}

impl Value {
    const fn new(scan: Scan) -> Self {
        Self {
            scan,
            scalar: scan.scalar(),
        }
    }
}

/// Where the stream stands in the one JSON array a `json_array` split reads.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ArrayAt {
    /// Before the `[`.
    #[default]
    Open,
    /// After the `[`: an element or the `]`.
    First,
    /// After a comma: an element.
    Next,
    /// After an element: a comma or the `]`.
    After,
    /// After the `]`.
    Done,
    /// After bytes that aren't an array, which the rest of the stream is.
    Spent,
}

/// How the frame at the front of an octet-counted stream is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Head {
    /// Counted: `count` record bytes after a header of `body` bytes.
    Counted { count: u64, body: usize },
    /// Not known until more bytes arrive.
    More,
    /// An LF line.
    Line,
}

/// Where a stream's start stands on a byte order mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bom {
    /// The stream looks for none.
    Never,
    /// One may still be at the start.
    Maybe,
    /// The start has ruled one in or out.
    Ruled,
}

/// What a split's run loop found at the front of the bytes it was given,
/// offsets from there.
enum Front<'b> {
    /// A record, and where the next frame starts.
    Record(&'b [u8], usize),
    /// Bytes before the next frame that hold no record.
    Pass(usize),
    /// The step [`Scanner::next`] takes starts at this offset.
    Stop(usize),
}

impl Front<'_> {
    /// Pass `n` bytes, or stop at none.
    const fn pass(n: usize) -> Self {
        if n > 0 { Self::Pass(n) } else { Self::Stop(0) }
    }
}

const NO_VALUE: &str = "a byte no JSON value starts with";
const NO_RS: &str = "a sequence text with no RS before it";

/// The UTF-8 byte order mark.
use crate::sub::core::UTF8_BOM as BOM;

#[inline]
fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl Scanner {
    /// A scanner for `config`.
    #[must_use]
    pub fn new(config: &StreamConfig) -> Self {
        let strip = config.carriage_returns == CarriageReturns::Strip;
        let line_split = match config.split {
            StreamSplit::Lf => Some((b'\n', strip)),
            StreamSplit::Nul => Some((0, false)),
            _ => None,
        };
        let bom = if config.strip_bom && !config.split.binary() {
            Bom::Maybe
        } else {
            Bom::Never
        };
        Self {
            split: config.split,
            line: if bom == Bom::Maybe { None } else { line_split },
            line_split,
            bom,
            max: config.max_bytes,
            keep: config.keep_head.min(config.max_bytes),
            strip,
            limit: wide(config.max_frame_bytes.max(config.max_bytes)),
            consumed: 0,
            partial: 0,
            seen: 0,
            skip: Skip::Off,
            over: None,
            value: None,
            array: ArrayAt::Open,
            #[cfg(feature = "format-msgpack")]
            pack: Pack::default(),
            #[cfg(feature = "format-msgpack")]
            limits: Limits::of(config.max_depth, config.max_values),
            junk: false,
            introduced: false,
        }
    }

    /// Read the front of `buf`, the stream's bytes not yet dropped, for the
    /// next frame. `eof` says no bytes follow `buf`.
    ///
    /// The caller drops the step's [`consume`](ScanStep::consume) bytes from the
    /// front of `buf` before the next call, and keeps the rest.
    #[inline]
    pub fn next(&mut self, buf: &[u8], eof: bool) -> ScanStep {
        // A whole LF or NUL line at the front is the common step, so it inlines into the caller's loop.
        if let Some((delimiter, strip)) = self.line
            && matches!(self.skip, Skip::Off)
            && let Some(unseen) = buf.get(self.seen..)
            && let Some(i) = memchr(delimiter, unseen)
        {
            let end = self.seen + i;
            let stop = if strip && end > 0 && buf[end - 1] == b'\r' {
                before_crs(buf, 0, end)
            } else {
                end
            };
            if stop > 0 && end <= self.max {
                self.seen = 0;
                self.partial = 0;
                self.consumed += wide(end + 1);
                return ScanStep::Record {
                    consume: end + 1,
                    record: 0..stop,
                };
            }
        }
        self.slow(buf, eof)
    }

    /// Give `f` every frame `buf` holds, in order, and return how many bytes
    /// to drop from its front: the steps [`next`](Self::next) would take,
    /// run until it would say [`ScanStep::Need`]. A [`StreamFrame::Cut`] ends the
    /// stream and drops all of `buf`.
    ///
    /// The batch form of `next`: whole records go through one loop a split
    /// with the scanner's state in locals, which costs less per frame than a
    /// call each.
    ///
    /// ```
    /// use grippo::framing::{StreamFrame, Scanner};
    /// use grippo::framing::StreamConfig;
    ///
    /// let mut scanner = Scanner::new(&StreamConfig::default());
    /// let mut buf = b"a\nb\r\n\nc".to_vec();
    /// let mut records = Vec::new();
    /// let used = scanner.each(&buf, false, |frame| {
    ///     if let StreamFrame::Record(line) = frame {
    ///         records.push(line.to_vec());
    ///     }
    /// });
    /// buf.drain(..used);
    /// assert_eq!(records, [b"a".to_vec(), b"b".to_vec()]);
    /// assert_eq!(buf, b"c");
    /// ```
    #[inline]
    pub fn each<'b>(
        &mut self,
        buf: &'b [u8],
        eof: bool,
        mut f: impl FnMut(StreamFrame<&'b [u8]>),
    ) -> usize {
        let mut at = 0;
        loop {
            // The one inlined call of `f`, so the caller's closure builds its frame in place.
            at += self.records(&buf[at..], |record| f(StreamFrame::Record(record)));
            let rest = &buf[at..];
            // An input that ends where a record ends needs no step to say so.
            if rest.is_empty() && !eof {
                self.partial = 0;
                return at;
            }
            let step = self.next(rest, eof);
            if step == ScanStep::Need {
                return at;
            }
            if matches!(step, ScanStep::Cut { .. }) {
                give(step, rest, &mut f);
                return buf.len();
            }
            at += give(step, rest, &mut f);
        }
    }

    /// Give `each` every whole record at the front of `buf` and return the
    /// bytes they took, blank lines, white space and an array's punctuation
    /// before them included. It stops at the first frame that needs
    /// [`next`](Self::next): one over the cap, cut short, malformed or not
    /// yet ended. A frame not yet ended is left searched, as a `Need` step
    /// leaves it, so `next` goes on from where the search stopped.
    #[inline]
    pub(crate) fn records<'b>(&mut self, buf: &'b [u8], each: impl FnMut(&'b [u8])) -> usize {
        if !self.at_rest() {
            return 0;
        }
        let Some(mark) = self.drop_bom(buf) else {
            return 0;
        };
        let at = match self.split {
            StreamSplit::Lf => self.ended(
                mark,
                split::delimited(&buf[mark..], b'\n', self.strip, self.max, each),
            ),
            StreamSplit::Nul => self.ended(
                mark,
                split::delimited(&buf[mark..], 0, false, self.max, each),
            ),
            StreamSplit::OctetCounted => self.ended(
                mark,
                split::counted(&buf[mark..], self.strip, self.max, self.limit, each),
            ),
            StreamSplit::JsonConcat => {
                self.run(buf, mark, each, |s, rest| s.json_front(false, rest))
            }
            StreamSplit::JsonSeq => self.run(buf, mark, each, |s, rest| s.json_front(true, rest)),
            StreamSplit::JsonArray => self.run(buf, mark, each, Self::array_front),
            #[cfg(feature = "format-msgpack")]
            StreamSplit::Msgpack if self.limits.is_some() => {
                self.run(buf, mark, each, Self::limited_front)
            }
            #[cfg(feature = "format-msgpack")]
            StreamSplit::Msgpack => self.run(buf, mark, each, Self::pack_front),
        };
        self.partial = 0;
        self.consumed += wide(at);
        at
    }

    /// Whether no frame is in progress, so the front of the buffer starts
    /// one.
    #[inline]
    const fn at_rest(&self) -> bool {
        #[cfg(feature = "format-msgpack")]
        if !self.pack.idle() {
            return false;
        }
        matches!(self.skip, Skip::Off)
            && self.seen == 0
            && self.value.is_none()
            && self.over.is_none()
    }

    /// The bytes of a byte order mark to drop from the front of `buf`, once
    /// the stream's start rules one in or out, or `None` while it can't.
    #[inline]
    fn drop_bom(&mut self, buf: &[u8]) -> Option<usize> {
        if self.bom != Bom::Maybe {
            return Some(0);
        }
        if buf.starts_with(BOM) {
            self.settle();
            return Some(BOM.len());
        }
        if BOM.starts_with(buf) {
            return None;
        }
        self.settle();
        Some(0)
    }

    /// Run `front` from `at` in `buf` until it stops, giving `each` the
    /// records it finds, and return where it stopped.
    #[inline]
    fn run<'b>(
        &mut self,
        buf: &'b [u8],
        mut at: usize,
        mut each: impl FnMut(&'b [u8]),
        mut front: impl FnMut(&mut Self, &'b [u8]) -> Front<'b>,
    ) -> usize {
        while at < buf.len() {
            let rest = &buf[at..];
            match front(self, rest) {
                Front::Record(record, end) => {
                    each(record);
                    at += end;
                }
                Front::Pass(end) => at += end,
                Front::Stop(end) => return at + end,
            }
        }
        at
    }

    /// Where a split's run from `mark` stopped, keeping the search past its
    /// last record for the next step.
    #[inline]
    const fn ended(&mut self, mark: usize, (at, seen): split::Stop) -> usize {
        self.seen = seen;
        mark + at
    }

    /// The JSON value at the front of `rest`, after the white space, and
    /// under `seq` the RSs, before it.
    fn json_front<'b>(&mut self, seq: bool, rest: &'b [u8]) -> Front<'b> {
        let start = between(rest, 0, seq);
        self.introduced |= seq && rest[..start].contains(&RS);
        let Some(&byte) = rest.get(start) else {
            return Front::pass(start);
        };
        let Some(scan) = Scan::open(byte).filter(|_| !seq || self.introduced) else {
            return Front::Stop(start);
        };
        let mut value = Value::new(scan);
        match value.scan.run(rest, start + 1, seq) {
            // RFC 7464 drops a number with no whitespace after it up to the next RS.
            JsonStep::End(end)
                if end - start <= self.max && !(seq && value.scalar && !ends_well(rest, end)) =>
            {
                self.junk = false;
                self.introduced = false;
                Front::Record(&rest[start..end], end)
            }
            JsonStep::End(_) | JsonStep::Cut(_) => Front::Stop(start),
            JsonStep::More => self.hold(value, start, rest.len()),
        }
    }

    /// The `json_array` element at the front of `rest`, or the punctuation
    /// before it.
    fn array_front<'b>(&mut self, rest: &'b [u8]) -> Front<'b> {
        let at = between(rest, 0, false);
        let Some(&byte) = rest.get(at) else {
            return Front::pass(at);
        };
        match (self.array, byte) {
            (ArrayAt::Open, b'[') => {
                self.array = ArrayAt::First;
                Front::Pass(at + 1)
            }
            (ArrayAt::After, b',') => {
                self.junk = false;
                self.array = ArrayAt::Next;
                Front::Pass(at + 1)
            }
            (ArrayAt::First | ArrayAt::After, b']') => {
                self.junk = false;
                self.array = ArrayAt::Done;
                Front::Pass(at + 1)
            }
            (ArrayAt::First | ArrayAt::Next, _) => {
                let Some(scan) = Scan::open(byte) else {
                    return Front::Stop(at);
                };
                let mut value = Value::new(scan);
                // Outside a sequence no RS cuts a value, so a cut is read as its end.
                match value.scan.run(rest, at + 1, false) {
                    JsonStep::End(end) | JsonStep::Cut(end) if end - at <= self.max => {
                        self.junk = false;
                        self.array = ArrayAt::After;
                        Front::Record(&rest[at..end], end)
                    }
                    JsonStep::End(_) | JsonStep::Cut(_) => Front::Stop(at),
                    JsonStep::More => self.hold(value, at, rest.len()),
                }
            }
            _ => Front::Stop(at),
        }
    }

    /// Stop at a JSON value that starts at `start` and has no end in the
    /// `len` bytes searched, keeping the search for the next step.
    const fn hold(&mut self, value: Value, start: usize, len: usize) -> Front<'static> {
        self.junk = false;
        self.introduced = false;
        self.value = Some(value);
        self.seen = len - start;
        Front::Stop(start)
    }

    /// The `MessagePack` value at the front of `rest`.
    #[cfg(feature = "format-msgpack")]
    #[inline]
    fn pack_front<'b>(&mut self, rest: &'b [u8]) -> Front<'b> {
        match self.pack.run(rest, 0) {
            PackStep::End(end) if end <= self.max => Front::Record(&rest[..end], end),
            PackStep::End(_) => Front::Stop(0),
            // The step goes on from where the scan stopped.
            PackStep::More(at) => {
                self.seen = at;
                Front::Stop(0)
            }
            // A scan that fails leaves containers open, and the step scans again from the front.
            PackStep::Bad { .. } => {
                self.pack.reset();
                Front::Stop(0)
            }
        }
    }

    /// [`pack_front`](Self::pack_front) under the stream's limits.
    #[cfg(feature = "format-msgpack")]
    fn limited_front<'b>(&mut self, rest: &'b [u8]) -> Front<'b> {
        match self.pack_run(rest, 0) {
            PackStep::End(end) if end <= self.max => Front::Record(&rest[..end], end),
            PackStep::End(_) => Front::Stop(0),
            PackStep::More(at) => {
                self.seen = at;
                Front::Stop(0)
            }
            PackStep::Bad { .. } => {
                self.forget_pack();
                Front::Stop(0)
            }
        }
    }

    /// Scan `buf` from `at` for the end of the `MessagePack` value in progress,
    /// under the stream's limits.
    #[cfg(feature = "format-msgpack")]
    fn pack_run(&mut self, buf: &[u8], at: usize) -> PackStep {
        match &mut self.limits {
            None => self.pack.run(buf, at),
            Some(limits) => self.pack.run_within(limits, buf, at),
        }
    }

    /// Forget the `MessagePack` value in progress, and the budget it spent.
    #[cfg(feature = "format-msgpack")]
    fn forget_pack(&mut self) {
        self.pack.reset();
        if let Some(limits) = &mut self.limits {
            limits.rewind();
        }
    }

    /// Every step the inlined path in [`next`](Self::next) doesn't take.
    #[inline(never)]
    fn slow(&mut self, buf: &[u8], eof: bool) -> ScanStep {
        let step = self.step(buf, eof);
        self.partial = 0;
        match &step {
            ScanStep::Need => self.partial = buf.len(),
            ScanStep::Cut { .. } => {
                self.consumed += wide(buf.len());
                self.restart();
            }
            ScanStep::Record { consume, .. }
            | ScanStep::Skip { consume }
            | ScanStep::Oversize { consume, .. }
            | ScanStep::Malformed { consume, .. } => {
                self.consumed += wide(*consume);
            }
        }
        step
    }

    /// Stream bytes the steps so far have dropped: the stream offset of the
    /// buffer's front.
    #[must_use]
    pub const fn consumed(&self) -> u64 {
        self.consumed
    }

    /// Bytes at the front of the buffer the last step left there: the start
    /// of a frame whose end hasn't arrived. Zero after any step but
    /// [`ScanStep::Need`].
    #[must_use]
    pub const fn partial_len(&self) -> usize {
        self.partial
    }

    /// Whether the scanner is dropping an oversize frame, which it reports
    /// where it ends, or the rest of a sequence text that isn't well formed.
    #[must_use]
    pub const fn discarding(&self) -> bool {
        !matches!(self.skip, Skip::Off)
    }

    /// Whether a new scanner whose start has ruled out a byte order mark
    /// would frame the next bytes as this one does.
    pub(crate) const fn idle(&self) -> bool {
        self.at_rest() && !self.junk && !self.introduced && !matches!(self.bom, Bom::Maybe)
    }

    /// Rule out a byte order mark at the stream's start, as bytes before the
    /// next ones did.
    pub(crate) const fn rule_bom(&mut self) {
        if matches!(self.bom, Bom::Maybe) {
            self.settle();
        }
    }

    /// The stream's start has ruled a byte order mark in or out.
    const fn settle(&mut self) {
        self.bom = Bom::Ruled;
        self.line = self.line_split;
    }

    /// Forget the frame in progress after a cut, keeping the count.
    fn restart(&mut self) {
        self.seen = 0;
        self.skip = Skip::Off;
        self.over = None;
        self.value = None;
        self.array = ArrayAt::Open;
        #[cfg(feature = "format-msgpack")]
        self.forget_pack();
        self.junk = false;
        self.introduced = false;
    }

    fn step(&mut self, buf: &[u8], eof: bool) -> ScanStep {
        if self.bom == Bom::Maybe {
            if buf.starts_with(BOM) {
                self.settle();
                return ScanStep::Skip { consume: BOM.len() };
            }
            // A start that may yet be a mark is held, and one that can't be frames as it is.
            if BOM.starts_with(buf) && !eof {
                return ScanStep::Need;
            }
            self.settle();
        }
        if !matches!(self.skip, Skip::Off) {
            if let Some(step) = self.pass(buf) {
                return step;
            }
            // Still skipping here means `buf` is empty, or holds a `MessagePack` marker cut short.
            if !matches!(self.skip, Skip::Off) {
                if !eof {
                    return ScanStep::Need;
                }
                let cut = !self.ends_at_eof(self.skip);
                self.skip = Skip::Off;
                if let Some(over) = self.over.take() {
                    return ScanStep::Oversize {
                        consume: buf.len(),
                        len: over.len + wide(buf.len()),
                        cut,
                        head: over.head,
                    };
                }
            }
        }
        match self.split {
            StreamSplit::Lf => self.delimited(b'\n', self.strip, buf, eof),
            StreamSplit::Nul => self.delimited(0, false, buf, eof),
            StreamSplit::OctetCounted => self.counted(buf, eof),
            StreamSplit::JsonConcat => self.json(false, buf, eof),
            StreamSplit::JsonSeq => self.json(true, buf, eof),
            StreamSplit::JsonArray => self.array(buf, eof),
            #[cfg(feature = "format-msgpack")]
            StreamSplit::Msgpack => self.msgpack(buf, eof),
        }
    }

    /// Whether the end of input ends a frame being read as `frame` reads it,
    /// for frames under the cap and over it alike: an LF or NUL line and a
    /// `json_concat` number or literal end there, and anything else is cut.
    const fn ends_at_eof(&self, frame: Skip) -> bool {
        match frame {
            Skip::Off | Skip::To(_) => true,
            Skip::Count(_) => false,
            #[cfg(feature = "format-msgpack")]
            Skip::Pack => false,
            Skip::Value(value) => value.scalar && matches!(self.split, StreamSplit::JsonConcat),
        }
    }

    /// Drop what `buf` holds of the frame being skipped, or `None` when the
    /// skip ends at its front or `buf` is empty.
    fn pass(&mut self, buf: &[u8]) -> Option<ScanStep> {
        while !buf.is_empty() {
            let (consume, ended) = match self.skip {
                Skip::Off => return None,
                Skip::To(delimiter) => memchr(delimiter, buf).map_or((buf.len(), false), |i| {
                    self.skip = Skip::Off;
                    self.introduced = delimiter == RS;
                    (i + 1, true)
                }),
                Skip::Count(n) => {
                    let take = usize::try_from(n).map_or(buf.len(), |n| n.min(buf.len()));
                    let left = n - wide(take);
                    self.skip = if left == 0 {
                        Skip::Off
                    } else {
                        Skip::Count(left)
                    };
                    (take, left == 0)
                }
                Skip::Value(mut value) => {
                    let seq = self.split == StreamSplit::JsonSeq;
                    match value.scan.run(buf, 0, seq) {
                        JsonStep::End(end) => {
                            // RFC 7464 drops a number with no whitespace after it up to the next RS.
                            let bad = seq && value.scalar && !ends_well(buf, end);
                            self.skip = if bad { Skip::To(RS) } else { Skip::Off };
                            if self.split == StreamSplit::JsonArray {
                                self.array = ArrayAt::After;
                            }
                            (end, true)
                        }
                        JsonStep::Cut(at) => {
                            self.skip = Skip::Off;
                            (at, true)
                        }
                        JsonStep::More => {
                            self.skip = Skip::Value(value);
                            (buf.len(), false)
                        }
                    }
                }
                #[cfg(feature = "format-msgpack")]
                Skip::Pack => match self.pack_run(buf, 0) {
                    PackStep::End(end) => {
                        self.skip = Skip::Off;
                        (end, true)
                    }
                    // A marker or length the buffer cut stays at its front until the rest arrives.
                    PackStep::More(0) => return None,
                    PackStep::More(at) => (at, false),
                    PackStep::Bad { at, reason } => {
                        self.skip = Skip::Off;
                        self.over = None;
                        return Some(self.spend(buf, at, reason));
                    }
                },
            };
            if let Some(over) = &mut self.over
                && !over.counted
            {
                over.len += wide(consume);
            }
            if ended && let Some(over) = self.over.take() {
                return Some(ScanStep::Oversize {
                    consume,
                    len: over.len,
                    cut: false,
                    head: over.head,
                });
            }
            if consume > 0 {
                return Some(ScanStep::Skip { consume });
            }
        }
        None
    }

    /// Wait for more bytes after a frame that starts at `start`, searched to
    /// `searched`, dropping what comes before it first.
    const fn wait(&mut self, start: usize, searched: usize) -> ScanStep {
        self.seen = searched - start;
        if start > 0 {
            ScanStep::Skip { consume: start }
        } else {
            ScanStep::Need
        }
    }

    /// The head to keep of a frame whose bytes begin `bytes`, when any are
    /// kept: the first `keep` of them, or all there are.
    fn head_of(&self, bytes: &[u8]) -> Option<Box<[u8]>> {
        (self.keep > 0).then(|| bytes[..self.keep.min(bytes.len())].into())
    }

    /// Report a frame that ended in the buffer as oversize, `consume` bytes
    /// dropped. `bytes` begin the frame.
    fn oversize(&mut self, consume: usize, len: u64, bytes: &[u8]) -> ScanStep {
        self.seen = 0;
        ScanStep::Oversize {
            consume,
            len,
            cut: false,
            head: self.head_of(bytes),
        }
    }

    /// Start skipping a frame that passed the cap before its end: drop
    /// `consume` bytes, `len` of them the frame's, and report it where it
    /// ends. `counted` says `len` is the whole frame's, and `bytes` begin the
    /// frame.
    fn overflow(
        &mut self,
        skip: Skip,
        consume: usize,
        len: u64,
        counted: bool,
        bytes: &[u8],
    ) -> ScanStep {
        self.seen = 0;
        self.skip = skip;
        self.over = Some(Over {
            len,
            counted,
            head: self.head_of(bytes),
        });
        ScanStep::Skip { consume }
    }

    fn bad(&self, consume: usize, at: usize, reason: &'static str) -> ScanStep {
        ScanStep::Malformed {
            consume,
            offset: self.consumed + wide(at),
            reason,
        }
    }

    /// The last line, from `start` to the end of input, read as a delimiter
    /// followed it: `strip` drops its `\r`s as it does a line's, and nothing
    /// is a record when nothing is left.
    const fn last(&mut self, buf: &[u8], start: usize, strip: bool) -> ScanStep {
        self.seen = 0;
        let stop = if strip {
            before_crs(buf, start, buf.len())
        } else {
            buf.len()
        };
        if stop > start {
            ScanStep::Record {
                consume: buf.len(),
                record: start..stop,
            }
        } else if buf.is_empty() {
            ScanStep::Need
        } else {
            ScanStep::Skip { consume: buf.len() }
        }
    }

    fn delimited(&mut self, delimiter: u8, strip: bool, buf: &[u8], eof: bool) -> ScanStep {
        let mut start = 0;
        let mut from = self.seen.min(buf.len());
        while let Some(i) = memchr(delimiter, &buf[from..]) {
            let end = from + i;
            let consume = end + 1;
            if end - start > self.max {
                return self.oversize(consume, wide(consume - start), &buf[start..end]);
            }
            let stop = if strip {
                before_crs(buf, start, end)
            } else {
                end
            };
            if stop > start {
                self.seen = 0;
                return ScanStep::Record {
                    consume,
                    record: start..stop,
                };
            }
            start = consume;
            from = consume;
        }
        self.tail(delimiter, strip, buf, start, eof)
    }

    /// The bytes from `start`, a line with no delimiter in `buf`.
    fn tail(
        &mut self,
        delimiter: u8,
        strip: bool,
        buf: &[u8],
        start: usize,
        eof: bool,
    ) -> ScanStep {
        let len = buf.len() - start;
        if len > self.max {
            return self.overflow(
                Skip::To(delimiter),
                buf.len(),
                wide(len),
                false,
                &buf[start..],
            );
        }
        if eof {
            return self.last(buf, start, strip);
        }
        self.wait(start, buf.len())
    }

    fn counted(&mut self, buf: &[u8], eof: bool) -> ScanStep {
        let mut start = 0;
        loop {
            match head(&buf[start..], self.limit) {
                Head::Counted { count, body } => return self.frame(buf, start, body, count, eof),
                Head::More if eof => return self.tail(b'\n', self.strip, buf, start, eof),
                Head::More => return self.wait(start, start),
                Head::Line => {
                    let from = if start == 0 {
                        self.seen.min(buf.len())
                    } else {
                        start
                    };
                    let Some(i) = memchr(b'\n', &buf[from..]) else {
                        return self.tail(b'\n', self.strip, buf, start, eof);
                    };
                    let end = from + i;
                    let consume = end + 1;
                    if end - start > self.max {
                        return self.oversize(consume, wide(consume - start), &buf[start..end]);
                    }
                    let stop = if self.strip {
                        before_crs(buf, start, end)
                    } else {
                        end
                    };
                    self.seen = 0;
                    if stop > start {
                        return ScanStep::Record {
                            consume,
                            record: start..stop,
                        };
                    }
                    start = consume;
                }
            }
        }
    }

    /// The counted frame of `count` bytes after a `body`-byte header at
    /// `start`.
    fn frame(&mut self, buf: &[u8], start: usize, body: usize, count: u64, eof: bool) -> ScanStep {
        let have = buf.len() - start - body;
        let Some(len) = usize::try_from(count).ok().filter(|&len| len <= self.max) else {
            // A head of `keep` bytes is the frame's whatever the reads, so
            // the count's first `keep` bytes are in the buffer first.
            if have < self.keep && !eof {
                return self.wait(start, start);
            }
            let total = wide(body).saturating_add(count);
            let in_buf = buf.len() - start;
            let take = usize::try_from(total).map_or(in_buf, |total| total.min(in_buf));
            let left = total - wide(take);
            let bytes = &buf[start + body..];
            if left > 0 {
                return self.overflow(Skip::Count(left), start + take, total, true, bytes);
            }
            return self.oversize(start + take, total, bytes);
        };
        if have < len {
            if eof {
                return ScanStep::Cut {
                    len: wide(buf.len() - start),
                };
            }
            return self.wait(start, start);
        }
        self.seen = 0;
        let from = start + body;
        ScanStep::Record {
            consume: from + len,
            record: from..from + len,
        }
    }

    fn json(&mut self, seq: bool, buf: &[u8], eof: bool) -> ScanStep {
        let (start, value, from) = match self.value.take() {
            Some(value) => (0, value, self.seen.min(buf.len())),
            None => match self.open(seq, buf) {
                Ok(found) => found,
                Err(step) => return step,
            },
        };
        self.read(seq, buf, eof, start, value, from)
    }

    /// Find where the next JSON value starts, or the step to take first.
    fn open(&mut self, seq: bool, buf: &[u8]) -> Result<(usize, Value, usize), ScanStep> {
        let mut at = 0;
        loop {
            let from = at;
            at = between(buf, from, seq);
            self.introduced |= seq && buf[from..at].contains(&RS);
            let Some(&byte) = buf.get(at) else {
                self.seen = 0;
                return Err(if at > 0 {
                    ScanStep::Skip { consume: at }
                } else {
                    ScanStep::Need
                });
            };
            let scan = Scan::open(byte);
            if let Some(scan) = scan.filter(|_| !seq || self.introduced) {
                self.junk = false;
                self.introduced = false;
                return Ok((at, Value::new(scan), at + 1));
            }
            if seq {
                let consume = memchr(RS, &buf[at..]).map_or_else(
                    || {
                        self.skip = Skip::To(RS);
                        buf.len()
                    },
                    |i| at + i,
                );
                let reason = if scan.is_some() { NO_RS } else { NO_VALUE };
                return Err(self.bad(consume, at, reason));
            }
            // A run of junk is one event however it is cut, whitespace inside it included.
            let end = buf[at..]
                .iter()
                .position(|&b| Scan::open(b).is_some())
                .map_or(buf.len(), |i| at + i);
            if !self.junk {
                self.junk = true;
                return Err(self.bad(end, at, NO_VALUE));
            }
            at = end;
        }
    }

    /// Read the JSON value that starts at `start`, scanned to `from`.
    fn read(
        &mut self,
        seq: bool,
        buf: &[u8],
        eof: bool,
        start: usize,
        mut value: Value,
        from: usize,
    ) -> ScanStep {
        match value.scan.run(buf, from, seq) {
            JsonStep::End(end) => {
                // RFC 7464 drops a number with no whitespace after it up to the next RS.
                let bad = seq && value.scalar && !ends_well(buf, end);
                if bad {
                    self.skip = Skip::To(RS);
                }
                if end - start > self.max {
                    return self.oversize(end, wide(end - start), &buf[start..end]);
                }
                self.seen = 0;
                if bad {
                    return self.bad(end, end, "a number or literal with no whitespace after it");
                }
                ScanStep::Record {
                    consume: end,
                    record: start..end,
                }
            }
            JsonStep::Cut(at) => {
                if at - start > self.max {
                    return self.oversize(at, wide(at - start), &buf[start..at]);
                }
                self.seen = 0;
                self.bad(at, at, "a sequence text cut short by an RS")
            }
            JsonStep::More => {
                let len = buf.len() - start;
                if len > self.max {
                    return self.overflow(
                        Skip::Value(value),
                        buf.len(),
                        wide(len),
                        false,
                        &buf[start..],
                    );
                }
                if eof {
                    self.seen = 0;
                    if self.ends_at_eof(Skip::Value(value)) {
                        return ScanStep::Record {
                            consume: buf.len(),
                            record: start..buf.len(),
                        };
                    }
                    return ScanStep::Cut { len: wide(len) };
                }
                self.value = Some(value);
                self.wait(start, buf.len())
            }
        }
    }

    fn array(&mut self, buf: &[u8], eof: bool) -> ScanStep {
        if let Some(value) = self.value.take() {
            let from = self.seen.min(buf.len());
            return self.element(buf, eof, 0, value, from);
        }
        let mut at = 0;
        loop {
            at = between(buf, at, false);
            let Some(&byte) = buf.get(at) else {
                if eof {
                    return self.close(buf, 0);
                }
                return self.wait(at, at);
            };
            match (self.array, byte) {
                (ArrayAt::Spent, _) => {
                    self.seen = 0;
                    return ScanStep::Skip { consume: buf.len() };
                }
                (ArrayAt::Open, b'[') => {
                    self.array = ArrayAt::First;
                    at += 1;
                }
                (ArrayAt::Open, _) => {
                    self.array = ArrayAt::Spent;
                    return self.bad(buf.len(), at, "bytes before the `[` of a JSON array");
                }
                (ArrayAt::Done, _) => {
                    self.array = ArrayAt::Spent;
                    return self.bad(buf.len(), at, "bytes after the `]` of a JSON array");
                }
                (ArrayAt::First | ArrayAt::Next | ArrayAt::After, b']') => {
                    self.junk = false;
                    let comma = self.array == ArrayAt::Next;
                    self.array = ArrayAt::Done;
                    at += 1;
                    if comma {
                        return self.bad(at, at - 1, "a comma before the `]`");
                    }
                }
                (ArrayAt::After, b',') => {
                    self.junk = false;
                    self.array = ArrayAt::Next;
                    at += 1;
                }
                (ArrayAt::First | ArrayAt::Next, b',') => {
                    at += 1;
                    if !self.junk {
                        self.junk = true;
                        return self.bad(at, at - 1, "a comma with no element before it");
                    }
                }
                (state, _) => {
                    if state == ArrayAt::After {
                        self.array = ArrayAt::Next;
                        return self.bad(at, at, "no comma between elements");
                    }
                    let Some(scan) = Scan::open(byte) else {
                        at += 1;
                        if !self.junk {
                            self.junk = true;
                            return self.bad(at, at - 1, NO_VALUE);
                        }
                        continue;
                    };
                    self.junk = false;
                    return self.element(buf, eof, at, Value::new(scan), at + 1);
                }
            }
        }
    }

    /// Read the array element that starts at `start`, scanned to `from`.
    fn element(
        &mut self,
        buf: &[u8],
        eof: bool,
        start: usize,
        mut value: Value,
        from: usize,
    ) -> ScanStep {
        // Outside a sequence no RS cuts a value, so a cut is read as its end.
        let (JsonStep::End(end) | JsonStep::Cut(end)) = value.scan.run(buf, from, false) else {
            let len = buf.len() - start;
            if len > self.max {
                return self.overflow(
                    Skip::Value(value),
                    buf.len(),
                    wide(len),
                    false,
                    &buf[start..],
                );
            }
            if eof {
                return self.close(buf, len);
            }
            self.value = Some(value);
            return self.wait(start, buf.len());
        };
        self.array = ArrayAt::After;
        if end - start > self.max {
            return self.oversize(end, wide(end - start), &buf[start..end]);
        }
        self.seen = 0;
        ScanStep::Record {
            consume: end,
            record: start..end,
        }
    }

    /// Read the `MessagePack` value at the front of `buf`.
    #[cfg(feature = "format-msgpack")]
    fn msgpack(&mut self, buf: &[u8], eof: bool) -> ScanStep {
        if buf.is_empty() {
            self.seen = 0;
            return ScanStep::Need;
        }
        if self.pack.spent() {
            self.seen = 0;
            return ScanStep::Skip { consume: buf.len() };
        }
        match self.pack_run(buf, self.seen.min(buf.len())) {
            PackStep::End(end) => {
                self.seen = 0;
                if end > self.max {
                    return self.oversize(end, wide(end), &buf[..end]);
                }
                ScanStep::Record {
                    consume: end,
                    record: 0..end,
                }
            }
            PackStep::Bad { at, reason } => self.spend(buf, at, reason),
            PackStep::More(at) => {
                // `buf` is all one value, so the input ending in it past the cap is
                // that value's oversize event, a header cut at `at` included.
                if eof && buf.len() > self.max {
                    self.seen = 0;
                    self.forget_pack();
                    return ScanStep::Oversize {
                        consume: buf.len(),
                        len: wide(buf.len()),
                        cut: true,
                        head: self.head_of(buf),
                    };
                }
                if at > self.max {
                    return self.overflow(Skip::Pack, at, wide(at), false, buf);
                }
                if eof {
                    self.seen = 0;
                    return ScanStep::Cut {
                        len: wide(buf.len()),
                    };
                }
                self.wait(0, at)
            }
        }
    }

    /// Report bytes a `MessagePack` stream can't frame, at `at` in `buf`, and
    /// drop `buf` and the rest of the stream unread.
    #[cfg(feature = "format-msgpack")]
    fn spend(&mut self, buf: &[u8], at: usize, reason: &'static str) -> ScanStep {
        self.seen = 0;
        self.pack.spend();
        self.bad(buf.len(), at, reason)
    }

    /// The end of input in a `json_array` stream: a cut whenever the array is
    /// open, its `]` missing, its length `element`: the bytes of the
    /// unfinished element no earlier step reported.
    fn close(&mut self, buf: &[u8], element: usize) -> ScanStep {
        self.seen = 0;
        if matches!(self.array, ArrayAt::First | ArrayAt::Next | ArrayAt::After) {
            return ScanStep::Cut { len: wide(element) };
        }
        if buf.is_empty() {
            ScanStep::Need
        } else {
            ScanStep::Skip { consume: buf.len() }
        }
    }
}

/// The end of the line from `start` to `end` before its `\r`s.
#[inline]
const fn before_crs(buf: &[u8], start: usize, end: usize) -> usize {
    let mut stop = end;
    while stop > start && buf[stop - 1] == b'\r' {
        stop -= 1;
    }
    stop
}

/// Give `f` the frame `step` read from `buf`, when it has one, and return
/// the bytes the step drops.
#[inline(never)]
fn give<'b>(step: ScanStep, buf: &'b [u8], f: &mut impl FnMut(StreamFrame<&'b [u8]>)) -> usize {
    let consume = step.consume(buf);
    if let Some(frame) = frame_of(step, buf, |bytes| bytes) {
        f(frame);
    }
    consume
}

/// Whether a number or literal that ended at `end` has whitespace after it.
fn ends_well(buf: &[u8], end: usize) -> bool {
    buf.get(end).copied().is_some_and(json_space)
}

/// The first byte at or after `at` that isn't between two values: JSON
/// whitespace, and in a sequence, RS.
fn between(buf: &[u8], at: usize, seq: bool) -> usize {
    buf.get(at..)
        .and_then(|rest| {
            rest.iter()
                .position(|&b| !(json_space(b) || (seq && b == RS)))
        })
        .map_or(buf.len(), |i| at + i)
}

/// How the frame at the front of `bytes` is framed, trusting a count up to
/// `limit`: a count of 1 to 9 then digits, one space and `<` is counted.
fn head(bytes: &[u8], limit: u64) -> Head {
    match bytes.first() {
        None => return Head::More,
        Some(b'1'..=b'9') => {}
        Some(_) => return Head::Line,
    }
    // One pass that stops at the first digit past `limit`, so a run of digits
    // that never ends is read only as far as a count could go.
    let (mut count, mut digits) = (0_u64, 0);
    for &b in bytes {
        if !b.is_ascii_digit() {
            break;
        }
        let Some(next) = count
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(b - b'0')))
            .filter(|&n| n <= limit)
        else {
            return Head::Line;
        };
        (count, digits) = (next, digits + 1);
    }
    match (bytes.get(digits), bytes.get(digits + 1)) {
        (Some(b' '), Some(b'<')) => Head::Counted {
            count,
            body: digits + 1,
        },
        (None, _) | (Some(b' '), None) => Head::More,
        _ => Head::Line,
    }
}
