// Project:   grippo
// File:      crates/grippo/src/sub/framing/frame.rs
// Purpose:   Framing: one input to many records, or many inputs to one
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A framer runs before parsing. It splits an input that holds many records,
//! such as a JSON array, and joins inputs that make one, such as the lines of
//! a stack trace. A frame borrows its bytes when the input holds them whole
//! and owns them when it was joined.

#[cfg(feature = "framing")]
mod container;
#[cfg(feature = "framing")]
mod json;
#[cfg(all(feature = "framing", feature = "format-msgpack"))]
mod msgpack;
#[cfg(feature = "format-otlp")]
mod otlp_protobuf;
#[cfg(all(test, feature = "format-otlp", feature = "format-ndjson"))]
pub(crate) use otlp_protobuf::scan;
#[cfg(feature = "format-otlp")]
#[doc(hidden)]
pub use otlp_protobuf::{OTLP_LOGS, otlp_pool};
#[cfg(feature = "framing")]
mod stream;

use std::borrow::Cow;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sub::core::escape::push_quoted_lossy;
use crate::sub::framing::strmatch::{BuildError, StrMatcher};
pub use crate::sub::parser::parse::FrameError;

#[cfg(feature = "framing")]
pub use container::{ContainerConfig, ContainerFormat};
#[cfg(feature = "framing")]
pub use json::{JsonPointer, JsonPointerConfig, PointerError};
#[cfg(feature = "framing")]
pub use json::{RS, Scan, Step as JsonStep};
#[cfg(all(feature = "framing", feature = "format-msgpack"))]
pub(crate) use msgpack::{Limits, Pack, PackStep};
#[cfg(feature = "framing")]
pub use stream::{CarriageReturns, StreamConfig, StreamEncoding, StreamSplit};

/// Bytes a frame's context holds: borrowed from the input, or one buffer
/// shared by every frame cut from the same envelope, so a thousand records
/// under one resource hold it once.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Shared<'a> {
    /// A slice of the input.
    Borrowed(&'a [u8]),
    /// A buffer the frames of one envelope share.
    Shared(Arc<[u8]>),
}

impl std::ops::Deref for Shared<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Shared(bytes) => bytes,
        }
    }
}

impl AsRef<[u8]> for Shared<'_> {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl<'a> From<&'a [u8]> for Shared<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self::Borrowed(bytes)
    }
}

impl From<Arc<[u8]>> for Shared<'_> {
    fn from(bytes: Arc<[u8]>) -> Self {
        Self::Shared(bytes)
    }
}

/// One record a framer made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Frame<'a> {
    /// The record's bytes, for the parser.
    pub bytes: Cow<'a, [u8]>,
    /// What the record sits inside, by name: an OTLP record's `resource` and
    /// `scope`, raw JSON under `otlp_json` and protobuf under
    /// `otlp_protobuf`, and the `resource_schema_url` and `scope_schema_url`
    /// of the same export as plain text, each present when it is set. Under
    /// `otlp_protobuf` the frames of one resource or scope share one buffer.
    /// Empty for every other framing.
    pub context: FrameContext<'a>,
}

/// What a frame sits inside, by name. Empty for every framing but OTLP's, and
/// the records of one scope share one context, so a clone allocates nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameContext<'a>(Option<Arc<[(&'static str, Shared<'a>)]>>);

impl<'a> std::ops::Deref for FrameContext<'a> {
    type Target = [(&'static str, Shared<'a>)];

    fn deref(&self) -> &Self::Target {
        self.0.as_deref().unwrap_or(&[])
    }
}

impl<'a> FromIterator<(&'static str, Shared<'a>)> for FrameContext<'a> {
    fn from_iter<I: IntoIterator<Item = (&'static str, Shared<'a>)>>(items: I) -> Self {
        let items: Arc<[_]> = items.into_iter().collect();
        Self((!items.is_empty()).then_some(items))
    }
}

impl<'s, 'a> IntoIterator for &'s FrameContext<'a> {
    type Item = &'s (&'static str, Shared<'a>);
    type IntoIter = std::slice::Iter<'s, (&'static str, Shared<'a>)>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> Frame<'a> {
    /// A record of `bytes` with no context.
    #[must_use]
    pub fn new(bytes: impl Into<Cow<'a, [u8]>>) -> Self {
        Self {
            bytes: bytes.into(),
            context: FrameContext::default(),
        }
    }

    /// Appends a record of `bytes` to `out`, making the room first so the frame is written
    /// in place. One made before it is stored, then read back wider than it was stored.
    #[inline]
    pub(crate) fn append(bytes: impl Into<Cow<'a, [u8]>>, out: &mut Vec<Self>) {
        out.extend(std::iter::once_with(|| Self::new(bytes)));
    }
}

/// What a framer keeps between inputs from one source.
///
/// It holds a record still being joined. Keep one state for each source and
/// plan. After [`FramingPlan::finish`], failed or not, it starts a new stream
/// and can go to any plan. A state at rest is one tag, so a new one costs
/// nothing to make or drop.
#[derive(Debug, Default, Clone)]
pub struct FrameState(Held);

/// What a source has in flight, by the framing that keeps it.
#[derive(Debug, Default, Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "a boxed feed costs an allocation for every new state a source makes"
)]
enum Held {
    /// Nothing seen: a stream's byte order mark may come.
    #[default]
    New,
    /// A stream at rest, its byte order mark ruled out.
    #[cfg(feature = "framing")]
    Rest,
    /// A stream's scanner and the bytes of a frame cut across inputs.
    #[cfg(feature = "framing")]
    Stream(crate::sub::framing::io::Feed),
    /// A multi-line record being joined.
    MultiLine(Joining),
    /// What the W3C directives have said.
    W3c(crate::sub::parser::parse::w3c::Header),
    /// A container line's pieces, one run per stream.
    #[cfg(feature = "framing")]
    Container(container::Joins),
}

/// A multi-line record and when its latest line arrived.
#[derive(Debug, Clone)]
struct Joining {
    pending: Vec<u8>,
    lines: usize,
    latest: Instant,
}

impl FrameState {
    /// Bytes held of a stream frame cut across inputs.
    #[cfg(feature = "framing")]
    #[doc(hidden)]
    pub const fn stream_held(&self) -> usize {
        match &self.0 {
            Held::Stream(feed) => feed.held(),
            _ => 0,
        }
    }

    /// The container joins, started new when the state holds another framing's.
    #[cfg(feature = "framing")]
    fn joins(&mut self) -> &mut container::Joins {
        if !matches!(self.0, Held::Container(_)) {
            self.0 = Held::Container(container::Joins::default());
        }
        let Held::Container(joins) = &mut self.0 else {
            unreachable!("invariant: container joins were set above")
        };
        joins
    }
}

/// How a source's inputs become records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", tag = "kind")]
#[non_exhaustive]
pub enum FramingConfig {
    /// Each input is one record, as it came.
    None {
        /// Drop the `\r`s that end each record, as a reader that splits at
        /// `\n` leaves them: `a=1\r` is the record `a=1`. Off by default,
        /// so the parser sees them.
        #[serde(default, skip_serializing_if = "is_false")]
        trim_cr: bool,
    },
    /// Each input is a JSON array, and each element a record. A lone object
    /// is one record.
    #[cfg(feature = "format-ndjson")]
    JsonArray,
    /// Each input is an OTLP/JSON logs export, and each `logRecords`
    /// entry a record, with its `resource` and `scope` as context.
    #[cfg(feature = "format-ndjson")]
    OtlpJson,
    /// Each input whose first key is `resourceLogs` is framed as `otlp_json`,
    /// and any other input is one record, as it came.
    #[cfg(feature = "format-ndjson")]
    Auto,
    /// Each input is an OTLP logs export in protobuf, and each log record a
    /// record of its own protobuf bytes, with its `resource` and `scope` as
    /// context. `format::protobuf::Protobuf::otlp` reads them.
    #[cfg(feature = "format-otlp")]
    OtlpProtobuf,
    /// Each input is one line of a W3C extended log (IIS, many proxies): a
    /// `#Fields:` line names the columns, and each data line becomes a JSON
    /// object of those names, in column order, for the NDJSON parser. Values
    /// are read as the `w3c` parser reads them, a quoted one as a whole and a
    /// `-` as empty, and a data line with another number of values than names,
    /// or one before any `#Fields:` line, is a [`FrameError::Malformed`].
    W3c,
    /// Each input is one line. A line that starts with a continuation prefix
    /// joins the record before it, as a stack trace's lines do, and so does
    /// one the start pattern doesn't match.
    MultiLine(MultiLineConfig),
    /// Each input is the next bytes of a stream, cut wherever a read ended.
    /// Records split at LF, at an RFC 6587 octet count, at NUL or at the end
    /// of a JSON or `MessagePack` value, and one cut across inputs waits for
    /// the rest.
    #[cfg(feature = "framing")]
    Stream(StreamConfig),
    /// Each input holds whole lines of a container log. The pieces of a line
    /// the runtime split, CRI `P` lines or json-file lines whose `log` has no
    /// trailing newline, join into one line per stream.
    #[cfg(feature = "framing")]
    Container(ContainerConfig),
    /// Each input is one JSON document, and the value at an RFC 6901 pointer
    /// holds the records: each element of an array, or the value alone.
    #[cfg(feature = "framing")]
    JsonPointer(JsonPointerConfig),
}

impl Default for FramingConfig {
    fn default() -> Self {
        Self::None { trim_cr: false }
    }
}

/// `serde`'s `skip_serializing_if` takes a function of the field's reference.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde needs"
)]
const fn is_false(flag: &bool) -> bool {
    !*flag
}

/// Settings for [`FramingConfig::MultiLine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct MultiLineConfig {
    /// A line starting with one of these continues the record, a `start`
    /// match or not. An empty list turns the prefixes off, so only `start`
    /// joins lines, or with no `start` nothing does.
    pub continuation: Vec<String>,
    /// A regex a line must match at its start to begin a record, such as a
    /// timestamp. Any other line continues the record before it.
    pub start: Option<String>,
    /// Most lines one record joins before it's released.
    pub max_lines: usize,
    /// Most bytes one record joins before it's released.
    pub max_bytes: usize,
    /// How long a record waits for its next line, in milliseconds. The
    /// next input or a flush releases one that has waited this long.
    pub timeout_ms: u64,
}

impl Default for MultiLineConfig {
    fn default() -> Self {
        Self {
            continuation: vec![" ".into(), "\t".into(), "Caused by:".into()],
            start: None,
            max_lines: 500,
            max_bytes: 1 << 20,
            timeout_ms: 1000,
        }
    }
}

impl FramingConfig {
    /// Each bound the framing has, by its config key.
    fn limits(&self) -> Vec<(&'static str, usize)> {
        match self {
            Self::MultiLine(c) => vec![
                ("framing.max_lines", c.max_lines),
                ("framing.max_bytes", c.max_bytes),
                ("framing.timeout_ms", millis(c.timeout_ms)),
            ],
            #[cfg(all(feature = "framing", feature = "format-msgpack"))]
            Self::Stream(c) if c.split == StreamSplit::Msgpack => vec![
                ("framing.max_bytes", c.max_bytes),
                ("framing.max_depth", c.max_depth),
                ("framing.max_values", c.max_values),
            ],
            #[cfg(feature = "framing")]
            Self::Stream(c) => vec![("framing.max_bytes", c.max_bytes)],
            #[cfg(feature = "framing")]
            Self::Container(c) => vec![
                ("framing.max_bytes", c.max_bytes),
                ("framing.timeout_ms", millis(c.timeout_ms)),
            ],
            _ => Vec::new(),
        }
    }
}

/// Why a [`FramingConfig`] didn't build into a [`FramingPlan`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FramingConfigError {
    /// The multi-line `start` regex didn't build.
    #[error("the multi-line start pattern: {0}")]
    Start(BuildError),
    /// A bound set to 0, at which every record would be refused or released
    /// alone.
    #[error("{key} must be at least 1")]
    ZeroLimit {
        /// The config key, such as `framing.max_bytes`.
        key: &'static str,
    },
    /// Octet counting over a stream that isn't UTF-8. A count is of the
    /// bytes on the wire, and the stream is decoded to UTF-8 before it is
    /// read, so the count would be of other bytes.
    #[cfg(feature = "framing")]
    #[error("octet_counted can't split a stream whose encoding isn't utf8")]
    OctetCountedEncoding,
    /// A `MessagePack` stream whose encoding isn't UTF-8. The stream is
    /// decoded to UTF-8 before it is read, which would change its bytes.
    #[cfg(all(feature = "framing", feature = "format-msgpack"))]
    #[error("msgpack can't split a stream whose encoding isn't utf8")]
    MsgpackEncoding,
}

#[cfg(feature = "framing")]
impl StreamConfig {
    /// Refuses a split over bytes that decoding the stream would change.
    pub(crate) fn check(&self) -> Result<(), FramingConfigError> {
        match self.split {
            _ if self.encoding == StreamEncoding::Utf8 => Ok(()),
            StreamSplit::OctetCounted => Err(FramingConfigError::OctetCountedEncoding),
            #[cfg(feature = "format-msgpack")]
            StreamSplit::Msgpack => Err(FramingConfigError::MsgpackEncoding),
            _ => Ok(()),
        }
    }
}

/// A [`FramingConfig`] built once and shared: it splits or joins each
/// source's inputs into records, with a [`FrameState`] per source.
///
/// ```
/// use std::time::Instant;
/// use grippo::framing::{FrameState, FramingConfig, FramingPlan};
///
/// let config: FramingConfig = serde_json::from_str(r#"{"kind": "multi_line"}"#)?;
/// let plan = FramingPlan::new(config)?;
/// let mut state = FrameState::default();
/// let mut records = Vec::new();
/// for line in [&b"ERROR boom"[..], b"\tat a.B.c(B.java:1)", b"INFO next"] {
///     plan.frame(line, &mut state, Instant::now(), &mut records)?;
/// }
/// assert_eq!(records[0].bytes.as_ref(), b"ERROR boom\n\tat a.B.c(B.java:1)");
/// let mut last = Vec::new();
/// plan.finish(&mut state, &mut last)?;
/// assert_eq!(last[0].bytes.as_ref(), b"INFO next");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct FramingPlan {
    config: FramingConfig,
    /// The multi-line start pattern, anchored at the line's start.
    start: Option<StrMatcher>,
    /// The most records one input of a whole-document framing makes.
    max_records: NonZeroUsize,
    /// The most OTLP resources and scopes, together, one export holds.
    max_groups: NonZeroUsize,
    /// A stream split's settings for a call at rest.
    #[cfg(feature = "framing")]
    fast: Option<stream::Fast>,
}

impl Default for FramingPlan {
    fn default() -> Self {
        Self {
            config: FramingConfig::default(),
            start: None,
            max_records: Self::DEFAULT_MAX_RECORDS,
            max_groups: Self::DEFAULT_MAX_GROUPS,
            #[cfg(feature = "framing")]
            fast: None,
        }
    }
}

/// A closure that takes each record a framer appends, in place of a `Vec`.
#[cfg(feature = "framing")]
struct Each<F>(F);

#[cfg(feature = "framing")]
impl<'a, F: FnMut(Frame<'a>)> Extend<Frame<'a>> for Each<F> {
    fn extend<I: IntoIterator<Item = Frame<'a>>>(&mut self, frames: I) {
        frames.into_iter().for_each(&mut self.0);
    }
}

impl FramingPlan {
    /// The `max_records` a plan starts with: 1,000,000, about 48 MB of
    /// frames.
    pub const DEFAULT_MAX_RECORDS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(999_999);

    /// The `max_groups` a plan starts with: 1,000,000.
    pub const DEFAULT_MAX_GROUPS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(999_999);

    /// Build `config`, compiling its multi-line `start` regex once.
    ///
    /// # Errors
    ///
    /// [`FramingConfigError::Start`] for a `start` regex that doesn't build,
    /// [`FramingConfigError::ZeroLimit`] for a bound set to 0,
    /// `FramingConfigError::OctetCountedEncoding` for octet counting over a
    /// stream that isn't UTF-8, and `FramingConfigError::MsgpackEncoding` for
    /// a `MessagePack` one. Both variants need the `framing` feature, and the
    /// second `format-msgpack` too.
    pub fn new(config: FramingConfig) -> Result<Self, FramingConfigError> {
        if let Some((key, _)) = config.limits().into_iter().find(|&(_, value)| value == 0) {
            return Err(FramingConfigError::ZeroLimit { key });
        }
        #[cfg(feature = "framing")]
        if let FramingConfig::Stream(c) = &config {
            c.check()?;
        }
        let start = match &config {
            FramingConfig::MultiLine(MultiLineConfig {
                start: Some(start), ..
            }) => {
                Some(StrMatcher::new(&format!("^(?:{start})")).map_err(FramingConfigError::Start)?)
            }
            _ => None,
        };
        Ok(Self {
            #[cfg(feature = "framing")]
            fast: match &config {
                FramingConfig::Stream(c) => Some(stream::Fast::new(c)),
                _ => None,
            },
            config,
            start,
            max_records: Self::DEFAULT_MAX_RECORDS,
            max_groups: Self::DEFAULT_MAX_GROUPS,
        })
    }

    /// The config the plan was built from.
    #[must_use]
    pub const fn config(&self) -> &FramingConfig {
        &self.config
    }

    /// The plan with `max` as its `max_records`: the most records one input
    /// makes under `json_array`, `json_pointer`, `otlp_json` and
    /// `otlp_protobuf`. An input with more is refused whole with
    /// [`FrameError::TooMany`] at the first record past `max`, so a document
    /// of tiny elements can't grow `out` without bound. Other framings make
    /// a record an input, or bound theirs with `max_bytes`.
    #[must_use]
    pub const fn with_max_records(mut self, max: NonZeroUsize) -> Self {
        self.max_records = max;
        self
    }

    /// The most records one input of a whole-document framing makes.
    #[must_use]
    pub const fn max_records(&self) -> NonZeroUsize {
        self.max_records
    }

    /// The plan with `max` as its `max_groups`: the most resources and
    /// scopes, counted together, one export holds under `otlp_json` and
    /// `otlp_protobuf`. They make no frames, so `max_records` doesn't count
    /// them, but each costs memory as the export is read. An export with
    /// more is refused whole with [`FrameError::TooManyGroups`].
    #[must_use]
    pub const fn with_max_groups(mut self, max: NonZeroUsize) -> Self {
        self.max_groups = max;
        self
    }

    /// The most OTLP resources and scopes, together, one export holds.
    #[must_use]
    pub const fn max_groups(&self) -> NonZeroUsize {
        self.max_groups
    }

    /// Split or join `input` into records, appending each finished one to
    /// `out`. With framing `none` it's one record, borrowed.
    ///
    /// `state` is what the framing keeps between one source's inputs: keep a
    /// [`FrameState`] per connection, partition or other stream.
    ///
    /// `now` is when the input arrived, which a joined record's wait for its
    /// next line counts from. The plan never reads a clock, so one read can
    /// serve a batch, and a test or a paused runtime clock sets the time.
    /// Pass times that never go back, here and to [`Self::flush`]: an earlier
    /// one reads as no time passed.
    ///
    /// # Errors
    ///
    /// [`FrameError::Malformed`] when the input doesn't fit the framing,
    /// [`FrameError::TooLong`] for a record over the framing's cap,
    /// [`FrameError::TooMany`] for a document of more than
    /// [`Self::max_records`] records, and [`FrameError::TooManyGroups`] for
    /// an OTLP export of more than [`Self::max_groups`] resources and scopes.
    /// A stream framing skips the bad record
    /// and frames the rest of the input, so `out` still gets the records
    /// after it, and the error is the input's first. A `MessagePack` stream
    /// has no byte to start again at, so it drops the rest of the stream. A
    /// whole-document framing that fails leaves `out` as it was.
    #[inline]
    pub fn frame<'a>(
        &self,
        input: &'a [u8],
        state: &mut FrameState,
        now: Instant,
        out: &mut Vec<Frame<'a>>,
    ) -> Result<(), FrameError> {
        #[cfg(feature = "framing")]
        if let (Some(fast), FramingConfig::Stream(c)) = (self.fast, &self.config) {
            return stream::frame(c, fast, input, &mut state.0, |bytes| {
                Frame::append(bytes, out);
            });
        }
        self.frame_whole(input, state, now, out)
    }

    /// [`Self::frame`], giving `each` every record in place of appending it to
    /// a `Vec`, so a caller that reads each record as it comes keeps no batch.
    /// `each` gets the records [`Self::frame`] would append, in order: a
    /// stream framing's as each ends, and a whole-document framing's once the
    /// input has framed whole.
    ///
    /// ```
    /// # #[cfg(feature = "framing")] {
    /// use std::time::Instant;
    /// use grippo::framing::{FrameState, FramingConfig, FramingPlan};
    ///
    /// let config: FramingConfig = serde_json::from_str(r#"{"kind": "stream"}"#)?;
    /// let plan = FramingPlan::new(config)?;
    /// let mut state = FrameState::default();
    /// let mut bytes = 0;
    /// plan.frame_each(b"a=1\nb=22\n", &mut state, Instant::now(), |frame| {
    ///     bytes += frame.bytes.len();
    /// })?;
    /// assert_eq!(bytes, 7);
    /// # }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// As [`Self::frame`].
    #[inline]
    pub fn frame_each<'a>(
        &self,
        input: &'a [u8],
        state: &mut FrameState,
        now: Instant,
        mut each: impl FnMut(Frame<'a>),
    ) -> Result<(), FrameError> {
        #[cfg(feature = "framing")]
        if let (Some(fast), FramingConfig::Stream(c)) = (self.fast, &self.config) {
            return stream::frame(c, fast, input, &mut state.0, move |bytes| {
                each(Frame::new(bytes));
            });
        }
        if let Some(frame) = self.as_it_came(input) {
            each(frame);
            return Ok(());
        }
        self.frame_each_whole(input, state, now, each)
    }

    /// [`Self::frame_each`] for the framings that join or read a document, a call of its own so
    /// a stream's caller saves no registers for them.
    #[inline(never)]
    fn frame_each_whole<'a>(
        &self,
        input: &'a [u8],
        state: &mut FrameState,
        now: Instant,
        each: impl FnMut(Frame<'a>),
    ) -> Result<(), FrameError> {
        #[cfg(feature = "framing")]
        if let FramingConfig::Container(c) = &self.config {
            let mut each = each;
            container::frame(c, input, state.joins(), now, &mut Each(&mut each));
            return Ok(());
        }
        // W3C and multi-line records are built owned, and a document framing
        // takes back its records on an error, so these fill a batch first.
        let mut out = Vec::new();
        let framed = self.frame_whole(input, state, now, &mut out);
        out.into_iter().for_each(each);
        framed
    }

    /// The one record `input` is under a framing that takes each input as it
    /// came, or `None` when the framing reads it.
    fn as_it_came<'a>(&self, input: &'a [u8]) -> Option<Frame<'a>> {
        match &self.config {
            FramingConfig::None { trim_cr: true } => Some(Frame::new(
                crate::sub::parser::parse::without_trailing_cr(input),
            )),
            FramingConfig::None { trim_cr: false } => Some(Frame::new(input)),
            #[cfg(feature = "format-ndjson")]
            FramingConfig::Auto if !opens_otlp_json(input) => Some(Frame::new(input)),
            _ => None,
        }
    }

    /// [`Self::frame`] for every framing but a stream's.
    fn frame_whole<'a>(
        &self,
        input: &'a [u8],
        state: &mut FrameState,
        now: Instant,
        out: &mut Vec<Frame<'a>>,
    ) -> Result<(), FrameError> {
        #[cfg(any(
            feature = "format-ndjson",
            feature = "format-otlp",
            feature = "framing"
        ))]
        let max = self.max_records.get();
        match &self.config {
            FramingConfig::None { .. } => out.extend(self.as_it_came(input)),
            #[cfg(feature = "format-ndjson")]
            FramingConfig::JsonArray => json_array(input, max, out)?,
            #[cfg(feature = "format-ndjson")]
            FramingConfig::OtlpJson => otlp_json(input, max, self.max_groups.get(), out)?,
            #[cfg(feature = "format-ndjson")]
            FramingConfig::Auto => match self.as_it_came(input) {
                Some(frame) => out.push(frame),
                None => otlp_json(input, max, self.max_groups.get(), out)?,
            },
            #[cfg(feature = "format-otlp")]
            FramingConfig::OtlpProtobuf => {
                otlp_protobuf::frame(input, max, self.max_groups.get(), out)?;
            }
            FramingConfig::W3c => w3c(input, state, out)?,
            FramingConfig::MultiLine(c) => {
                multi_line(c, self.start.as_ref(), input, state, now, out);
            }
            #[cfg(feature = "framing")]
            FramingConfig::Stream(_) => {
                unreachable!(
                    "invariant: a stream plan frames through `frame` with its fast settings"
                )
            }
            #[cfg(feature = "framing")]
            FramingConfig::Container(c) => {
                container::frame(c, input, state.joins(), now, out);
            }
            #[cfg(feature = "framing")]
            FramingConfig::JsonPointer(c) => return json::at_pointer(c, input, max, out),
        }
        Ok(())
    }

    /// Release a record the framing holds once it has waited its timeout for
    /// a next line at `now`. Call it on a timer.
    pub fn flush(&self, state: &mut FrameState, now: Instant, out: &mut Vec<Frame<'static>>) {
        self.release_due(state, Some(now), out);
    }

    /// Release every record the framing holds, at the end of a stream.
    ///
    /// Failed or not, `state` then starts a new stream: no joined line, W3C
    /// header, stream feed or byte order mark choice is kept.
    ///
    /// # Errors
    ///
    /// [`FrameError`] when the end of a stream framing raises one:
    /// [`FrameError::Truncated`] when the stream ended inside a frame, over
    /// the cap or not, and otherwise such as a last record over the cap. The
    /// records released before it stay in `out`.
    #[cfg_attr(
        not(feature = "framing"),
        allow(clippy::unnecessary_wraps, reason = "only stream framing fails here")
    )]
    pub fn finish(
        &self,
        state: &mut FrameState,
        out: &mut Vec<Frame<'static>>,
    ) -> Result<(), FrameError> {
        #[cfg(feature = "framing")]
        let result = if let FramingConfig::Stream(c) = &self.config {
            stream::finish(c, &mut state.0, out)
        } else {
            Ok(())
        };
        #[cfg(not(feature = "framing"))]
        let result = Ok(());
        self.release_due(state, None, out);
        // A container plan keeps its runs' buffers, and their lines were released.
        #[cfg(feature = "framing")]
        if matches!(
            (&self.config, &state.0),
            (FramingConfig::Container(_), Held::Container(_))
        ) {
            return result;
        }
        state.0 = Held::New;
        result
    }

    /// Release the held records due at `now`, or every one when `now` is
    /// `None`.
    fn release_due(
        &self,
        state: &mut FrameState,
        now: Option<Instant>,
        out: &mut Vec<Frame<'static>>,
    ) {
        #[cfg(feature = "framing")]
        if let (FramingConfig::Container(c), Held::Container(joins)) = (&self.config, &mut state.0)
        {
            container::flush(c, joins, now, out);
        }
        let (FramingConfig::MultiLine(c), Held::MultiLine(held)) = (&self.config, &state.0) else {
            return;
        };
        if now.is_none_or(|now| waited_out(c, held.latest, now)) {
            out.push(release(state));
        }
    }
}

/// A wait in milliseconds as a bound, saturating where `usize` is narrower.
fn millis(ms: u64) -> usize {
    usize::try_from(ms).unwrap_or(usize::MAX)
}

/// Whether a record whose latest line arrived at `latest` has waited
/// `timeout_ms` for its next line.
fn waited_out(c: &MultiLineConfig, latest: Instant, now: Instant) -> bool {
    now.duration_since(latest) >= Duration::from_millis(c.timeout_ms)
}

/// The multi-line record `state` holds, leaving it new.
fn release(state: &mut FrameState) -> Frame<'static> {
    let Held::MultiLine(held) = std::mem::take(&mut state.0) else {
        unreachable!("invariant: called only on a state holding a multi-line record")
    };
    Frame::new(held.pending)
}

/// A data line of a W3C extended log as a JSON object of its `#Fields:`
/// names, in column order, read as the `w3c` parser reads it.
fn w3c(line: &[u8], state: &mut FrameState, out: &mut Vec<Frame<'_>>) -> Result<(), FrameError> {
    use crate::sub::parser::parse::w3c::{Header, Row};
    let malformed = |reason| FrameError::Malformed { offset: 0, reason };
    let mut end = line.len();
    while end > 0 && matches!(line[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    let line = &line[..end];
    if let Some(directive) = line.strip_prefix(b"#") {
        let mut header = match std::mem::take(&mut state.0) {
            Held::W3c(header) => header,
            _ => Header::default(),
        };
        header.directive(directive);
        state.0 = Held::W3c(header);
        return Ok(());
    }
    if line.trim_ascii().is_empty() {
        return Ok(());
    }
    let Held::W3c(Header {
        names: Some(columns),
        iis,
        ..
    }) = &state.0
    else {
        return Err(malformed("a W3C record before any #Fields line"));
    };
    let wrong = || malformed("a W3C record with another number of values than #Fields has names");
    let mut json = Vec::with_capacity(line.len() + 8 * columns.len());
    json.push(b'{');
    let mut got = 0;
    for value in (Row {
        rest: line,
        quotes: !iis,
    }) {
        let name = columns.get(got).ok_or_else(wrong)?;
        if got > 0 {
            json.push(b',');
        }
        push_quoted_lossy(&mut json, name.as_bytes());
        json.push(b':');
        push_quoted_lossy(&mut json, &value);
        got += 1;
    }
    if got != columns.len() {
        return Err(wrong());
    }
    json.push(b'}');
    out.push(Frame::new(json));
    Ok(())
}

fn multi_line(
    c: &MultiLineConfig,
    start: Option<&StrMatcher>,
    line: &[u8],
    state: &mut FrameState,
    now: Instant,
    out: &mut Vec<Frame<'_>>,
) {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let continues = c
        .continuation
        .iter()
        .any(|p| line.starts_with(p.as_bytes()))
        || start.is_some_and(|s| !s.is_match(line));
    if let Held::MultiLine(held) = &state.0 {
        let full = held.lines >= c.max_lines || held.pending.len() + line.len() + 1 > c.max_bytes;
        // A line that arrives after the timeout finds the record released, as
        // it would had a flush run first, so the result doesn't turn on timers.
        if !continues || full || waited_out(c, held.latest, now) {
            out.push(release(state));
        }
    }
    if let Held::MultiLine(held) = &mut state.0 {
        held.pending.push(b'\n');
        held.pending.extend_from_slice(line);
        held.lines += 1;
        held.latest = now;
    } else {
        state.0 = Held::MultiLine(Joining {
            pending: line.to_vec(),
            lines: 1,
            latest: now,
        });
    }
}

/// JSON read for its raw values: sonic-rs on `x86_64` and `aarch64`,
/// `serde_json` elsewhere.
#[cfg(feature = "format-ndjson")]
mod read {
    use std::borrow::Cow;

    use serde::Deserialize;
    use serde::de::DeserializeSeed;

    /// A value held as its raw JSON text.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) type Raw<'a> = sonic_rs::LazyValue<'a>;
    /// A value held as its raw JSON text.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) type Raw<'a> = &'a serde_json::value::RawValue;

    /// `text` as a `T`, or `None` when it isn't JSON or doesn't fit.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) fn parse<'a, T: Deserialize<'a>>(text: &'a str) -> Option<T> {
        sonic_rs::from_slice(text.as_bytes()).ok()
    }

    /// `text` as a `T`, or `None` when it isn't JSON or doesn't fit.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn parse<'a, T: Deserialize<'a>>(text: &'a str) -> Option<T> {
        serde_json::from_str(text).ok()
    }

    /// `text` read by `seed`, then checked for text after the document.
    /// `None` when it isn't JSON or `seed` refuses it. sonic-rs reads no
    /// document past 4 GiB.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) fn parse_seed<'a, S: DeserializeSeed<'a>>(
        text: &'a str,
        seed: S,
    ) -> Option<S::Value> {
        if u32::try_from(text.len()).is_err() {
            return None;
        }
        let mut de = sonic_rs::Deserializer::from_str(text);
        let value = seed.deserialize(&mut de).ok()?;
        de.end().ok()?;
        Some(value)
    }

    /// `text` read by `seed`, then checked for text after the document.
    /// `None` when it isn't JSON or `seed` refuses it.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn parse_seed<'a, S: DeserializeSeed<'a>>(
        text: &'a str,
        seed: S,
    ) -> Option<S::Value> {
        let mut de = serde_json::Deserializer::from_str(text);
        let value = seed.deserialize(&mut de).ok()?;
        de.end().ok()?;
        Some(value)
    }

    /// The JSON text of `raw`, borrowed from the document.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) fn text<'a>(raw: &Raw<'a>) -> Cow<'a, str> {
        raw.as_raw_cow()
    }

    /// The JSON text of `raw`, borrowed from the document.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn text<'a>(raw: &Raw<'a>) -> Cow<'a, str> {
        Cow::Borrowed(raw.get())
    }
}

/// The text of a JSON string holding a schema URL, borrowed when it holds no
/// escape. `None` for an empty string and for any other value.
#[cfg(feature = "format-ndjson")]
fn schema_url<'a>(raw: &read::Raw<'a>) -> Option<Shared<'a>> {
    let text = read::text(raw);
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    if inner.is_empty() {
        return None;
    }
    match &text {
        Cow::Borrowed(whole) if !inner.contains('\\') => {
            let whole: &'a str = whole;
            Some(Shared::Borrowed(&whole.as_bytes()[1..whole.len() - 1]))
        }
        _ => {
            let decoded: String = serde_json::from_str(&text).ok()?;
            Some(Shared::Shared(Arc::from(decoded.as_bytes())))
        }
    }
}

/// `text` as bytes, owned only when it was.
#[cfg(feature = "format-ndjson")]
fn bytes_of(text: Cow<'_, str>) -> Cow<'_, [u8]> {
    match text {
        Cow::Borrowed(text) => Cow::Borrowed(text.as_bytes()),
        Cow::Owned(text) => Cow::Owned(text.into_bytes()),
    }
}

/// A JSON array's elements pushed to `out` as they are read, refused at the
/// first element past `max`, which sets `over`.
#[cfg(feature = "format-ndjson")]
struct Elements<'o, 'a> {
    out: &'o mut Vec<Frame<'a>>,
    max: usize,
    over: &'o mut bool,
}

#[cfg(feature = "format-ndjson")]
impl<'a> serde::de::DeserializeSeed<'a> for Elements<'_, 'a> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'a>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

#[cfg(feature = "format-ndjson")]
impl<'a> serde::de::Visitor<'a> for Elements<'_, 'a> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON array")
    }

    fn visit_seq<A: serde::de::SeqAccess<'a>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut n = 0;
        while let Some(raw) = seq.next_element::<read::Raw<'a>>()? {
            if n == self.max {
                *self.over = true;
                return Err(serde::de::Error::custom("more elements than max_records"));
            }
            n += 1;
            self.out.push(Frame {
                bytes: bytes_of(read::text(&raw)),
                context: FrameContext::default(),
            });
        }
        Ok(())
    }
}

#[cfg(feature = "format-ndjson")]
fn json_array<'a>(input: &'a [u8], max: usize, out: &mut Vec<Frame<'a>>) -> Result<(), FrameError> {
    let malformed = |reason| FrameError::Malformed { offset: 0, reason };
    // A UTF-8 byte order mark before the document isn't JSON, and a Windows tool often writes one.
    let input = input
        .strip_prefix(crate::sub::core::UTF8_BOM)
        .unwrap_or(input);
    let text = std::str::from_utf8(input).map_err(|_| malformed("JSON that isn't UTF-8"))?;
    let start = crate::sub::core::space::skip_space(input, 0);
    match input.get(start) {
        Some(b'[') => {
            let mark = out.len();
            let mut over = false;
            let elements = Elements {
                out,
                max,
                over: &mut over,
            };
            if read::parse_seed(text, elements).is_none() {
                out.truncate(mark);
                return Err(if over {
                    FrameError::TooMany { max }
                } else {
                    malformed("a JSON array that doesn't parse")
                });
            }
        }
        // A lone object is the record, without the white space before it.
        Some(b'{') => out.push(Frame::new(&input[start..])),
        _ => return Err(malformed("neither a JSON array nor an object")),
    }
    Ok(())
}

#[cfg(feature = "format-ndjson")]
mod otlp {
    use std::cell::Cell;
    use std::marker::PhantomData;
    use std::mem::DropGuard;

    use serde::Deserialize;
    use serde::de::{DeserializeSeed, Deserializer, Error as _, SeqAccess, Visitor};

    use super::read::Raw;

    thread_local! {
        /// Log records the export being read may still hold.
        static RECORDS: Cell<usize> = const { Cell::new(usize::MAX) };
        /// Resources and scopes it may still hold, together.
        static GROUPS: Cell<usize> = const { Cell::new(usize::MAX) };
        /// The budget a list passed, if one did.
        static OVER: Cell<Option<Over>> = const { Cell::new(None) };
    }

    /// The budget an export passed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Over {
        Records,
        Groups,
    }

    /// Run `parse` with at most `records` log records and at most `groups`
    /// resources and scopes together, each list refused at its first item
    /// past its budget. Returns what `parse` gave and the budget it passed.
    pub(super) fn within<T>(
        records: usize,
        groups: usize,
        parse: impl FnOnce() -> T,
    ) -> (T, Option<Over>) {
        RECORDS.set(records);
        GROUPS.set(groups);
        OVER.set(None);
        // Puts the budgets back however `parse` ends.
        let _reset = DropGuard::new((), |()| {
            RECORDS.set(usize::MAX);
            GROUPS.set(usize::MAX);
            OVER.set(None);
        });
        let got = parse();
        (got, OVER.get())
    }

    /// A JSON array read an item at a time against a budget: log records
    /// when `RECORDS_LIST`, else resources and scopes.
    pub(super) struct Capped<T, const RECORDS_LIST: bool>(Vec<T>);

    impl<T, const R: bool> Default for Capped<T, R> {
        fn default() -> Self {
            Self(Vec::new())
        }
    }

    impl<'c, T, const R: bool> IntoIterator for &'c Capped<T, R> {
        type Item = &'c T;
        type IntoIter = std::slice::Iter<'c, T>;

        fn into_iter(self) -> Self::IntoIter {
            self.0.iter()
        }
    }

    impl<'de, T: Deserialize<'de>, const R: bool> Deserialize<'de> for Capped<T, R> {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Items<T, const R: bool>(PhantomData<T>);

            /// Counts an item against its budget before reading it.
            impl<'de, T: Deserialize<'de>, const R: bool> DeserializeSeed<'de> for Items<T, R> {
                type Value = T;

                fn deserialize<D: Deserializer<'de>>(self, item: D) -> Result<T, D::Error> {
                    let (budget, over) = if R {
                        (&RECORDS, Over::Records)
                    } else {
                        (&GROUPS, Over::Groups)
                    };
                    let Some(left) = budget.get().checked_sub(1) else {
                        OVER.set(Some(over));
                        return Err(D::Error::custom("more items than the export's budget"));
                    };
                    budget.set(left);
                    T::deserialize(item)
                }
            }

            impl<'de, T: Deserialize<'de>, const R: bool> Visitor<'de> for Items<T, R> {
                type Value = Capped<T, R>;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON array")
                }

                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut items = Vec::new();
                    while let Some(item) = seq.next_element_seed(Self(PhantomData))? {
                        items.push(item);
                    }
                    Ok(Capped(items))
                }
            }

            deserializer.deserialize_seq(Items(PhantomData))
        }
    }

    #[derive(Deserialize)]
    pub(super) struct Export<'a> {
        #[serde(rename = "resourceLogs", borrow, default)]
        pub resource_logs: Capped<ResourceLogs<'a>, false>,
    }

    #[derive(Deserialize)]
    pub(super) struct ResourceLogs<'a> {
        #[serde(borrow)]
        pub resource: Option<Raw<'a>>,
        #[serde(rename = "schemaUrl", borrow, default)]
        pub schema_url: Option<Raw<'a>>,
        #[serde(rename = "scopeLogs", borrow, default)]
        pub scope_logs: Capped<ScopeLogs<'a>, false>,
    }

    #[derive(Deserialize)]
    pub(super) struct ScopeLogs<'a> {
        #[serde(borrow)]
        pub scope: Option<Raw<'a>>,
        #[serde(rename = "schemaUrl", borrow, default)]
        pub schema_url: Option<Raw<'a>>,
        #[serde(rename = "logRecords", borrow, default)]
        pub log_records: Capped<Raw<'a>, true>,
    }
}

/// Whether `input` opens as an OTLP/JSON logs export, `{` then the key
/// `resourceLogs`, its only key in every exporter's output.
#[cfg(feature = "format-ndjson")]
fn opens_otlp_json(input: &[u8]) -> bool {
    let rest = input.trim_ascii_start();
    rest.strip_prefix(b"{")
        .is_some_and(|rest| rest.trim_ascii_start().starts_with(br#""resourceLogs""#))
}

#[cfg(feature = "format-ndjson")]
fn otlp_json<'a>(
    input: &'a [u8],
    max: usize,
    max_groups: usize,
    out: &mut Vec<Frame<'a>>,
) -> Result<(), FrameError> {
    let malformed = |reason| FrameError::Malformed { offset: 0, reason };
    let text = std::str::from_utf8(input).map_err(|_| malformed("JSON that isn't UTF-8"))?;
    let (export, over) = otlp::within(max, max_groups, || read::parse::<otlp::Export<'a>>(text));
    match over {
        Some(otlp::Over::Records) => return Err(FrameError::TooMany { max }),
        Some(otlp::Over::Groups) => return Err(FrameError::TooManyGroups { max: max_groups }),
        None => {}
    }
    let export = export.ok_or_else(|| malformed("an OTLP/JSON logs export that doesn't parse"))?;
    // The raw text of a value, and a schema URL's own text when it isn't empty.
    let raw = |raw: &read::Raw<'a>| match read::text(raw) {
        Cow::Borrowed(text) => Shared::Borrowed(text.as_bytes()),
        Cow::Owned(text) => Shared::Shared(Arc::from(text.into_bytes())),
    };
    let url = |url: &Option<read::Raw<'a>>| url.as_ref().and_then(schema_url);
    // A context is built once a scope, and each of its records takes a handle to it.
    for r in &export.resource_logs {
        let mut resource = Vec::new();
        if let Some(v) = &r.resource {
            resource.push(("resource", raw(v)));
        }
        if let Some(v) = url(&r.schema_url) {
            resource.push(("resource_schema_url", v));
        }
        for s in &r.scope_logs {
            let mut scope = Vec::new();
            if let Some(v) = &s.scope {
                scope.push(("scope", raw(v)));
            }
            if let Some(v) = url(&s.schema_url) {
                scope.push(("scope_schema_url", v));
            }
            let context: FrameContext<'a> = resource.iter().chain(&scope).cloned().collect();
            for record in &s.log_records {
                out.push(Frame {
                    bytes: bytes_of(lowercase_ids(read::text(record))),
                    context: context.clone(),
                });
            }
        }
    }
    Ok(())
}

/// The log record `record` with its own `traceId` and `spanId` properties in
/// lower-case hex. OTLP/JSON writes them as case-insensitive hex, so
/// `5B8E...` and `5b8e...` are one id, and the protobuf reading writes it
/// lower case. An id spelled with `\u` escapes is decoded first and written
/// as plain lower-case text, so the same id spelled either way is one value.
/// A property of the same name anywhere deeper, and any other value, is left
/// as written. The record is borrowed unless an id changes.
#[cfg(feature = "format-ndjson")]
fn lowercase_ids(record: Cow<'_, str>) -> Cow<'_, str> {
    use crate::sub::json::json::read_keys;

    let text = &*record;
    let (mut out, mut done) = (String::new(), 0);
    // A record that doesn't index as an object keeps its ids as written.
    let _ = read_keys(text.as_bytes(), |members| {
        for member in members.iter() {
            if !matches!(&*member.name(), "traceId" | "spanId") {
                continue;
            }
            let Some((at, id)) = member.value().and_then(|v| Some((v.span(), v.to_str()?))) else {
                continue;
            };
            // `to_str` copies an id written with escapes.
            let changes = matches!(id, Cow::Owned(_)) || id.bytes().any(|b| b.is_ascii_uppercase());
            if !changes || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            // An id is never longer than it was written, so one allocation holds the record.
            out.reserve(text.len() - done);
            out.push_str(&text[done..=at.start]);
            let from = out.len();
            out.push_str(&id);
            out[from..].make_ascii_lowercase();
            done = at.end - 1;
        }
    });
    if done == 0 {
        return record;
    }
    out.push_str(&text[done..]);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(config: FramingConfig) -> FramingPlan {
        FramingPlan::new(config).unwrap()
    }

    fn frames(c: &FramingPlan, inputs: &[&str], state: &mut FrameState) -> Vec<String> {
        let now = Instant::now();
        let mut out = Vec::new();
        for i in inputs {
            c.frame(i.as_bytes(), state, now, &mut out).unwrap();
        }
        out.iter()
            .map(|f| String::from_utf8_lossy(&f.bytes).into_owned())
            .collect()
    }

    #[cfg(feature = "framing")]
    #[test]
    fn finish_under_another_framing_starts_a_held_container_new() {
        let c = plan(FramingConfig::Stream(StreamConfig::default()));
        let mut state = FrameState(Held::Container(container::Joins::default()));
        c.frame(b"", &mut state, Instant::now(), &mut Vec::new())
            .unwrap();
        c.finish(&mut state, &mut Vec::new()).unwrap();
        assert!(matches!(state.0, Held::New), "{:?}", state.0);
    }

    #[test]
    fn a_stack_trace_joins_until_the_next_record_starts() {
        let c = plan(FramingConfig::MultiLine(MultiLineConfig::default()));
        let mut state = FrameState::default();
        let lines = [
            "ERROR boom\n",
            "java.lang.IllegalStateException: x\n",
            "\tat a.B.c(B.java:1)\n",
            "Caused by: y\n",
            "  ... 3 more\n",
            "INFO next\r\n",
        ];
        let got = frames(&c, &lines, &mut state);
        assert_eq!(
            got,
            [
                "ERROR boom",
                "java.lang.IllegalStateException: x\n\tat a.B.c(B.java:1)\nCaused by: y\n  ... 3 more"
            ]
        );
        // The last record waits for its next line, or for a flush.
        let mut out = Vec::new();
        c.flush(&mut state, Instant::now(), &mut out);
        assert!(out.is_empty(), "not yet due");
        c.finish(&mut state, &mut out).unwrap();
        assert_eq!(out[0].bytes.as_ref(), b"INFO next");
        c.finish(&mut state, &mut out).unwrap();
        assert_eq!(out.len(), 1, "nothing left to release");
    }

    /// With a start pattern, a line it doesn't match continues the record,
    /// whatever it starts with. Without one, only the prefixes decide.
    #[test]
    fn a_start_pattern_decides_where_a_record_begins() {
        let lines = [
            "2026-11-28 09:30:01 ERROR boom\n",
            "java.lang.IllegalStateException: x\n",
            "\tat a.B.c(B.java:1)\n",
            "2026-11-28 09:30:02 INFO next\n",
            "2026-11-28 09:30:03 INFO last\n",
        ];
        for (start, want) in [
            (
                Some(r"\d{4}-\d{2}-\d{2} "),
                vec![
                    "2026-11-28 09:30:01 ERROR boom\njava.lang.IllegalStateException: x\n\tat a.B.c(B.java:1)",
                    "2026-11-28 09:30:02 INFO next",
                ],
            ),
            (
                None,
                vec![
                    "2026-11-28 09:30:01 ERROR boom",
                    "java.lang.IllegalStateException: x\n\tat a.B.c(B.java:1)",
                    "2026-11-28 09:30:02 INFO next",
                ],
            ),
        ] {
            let c = plan(FramingConfig::MultiLine(MultiLineConfig {
                start: start.map(str::to_owned),
                ..MultiLineConfig::default()
            }));
            assert_eq!(
                frames(&c, &lines, &mut FrameState::default()),
                want,
                "{start:?}"
            );
        }
        let bad = FramingConfig::MultiLine(MultiLineConfig {
            start: Some("(".into()),
            ..MultiLineConfig::default()
        });
        assert!(matches!(
            FramingPlan::new(bad),
            Err(FramingConfigError::Start(_))
        ));
    }

    /// The default prefixes join an indented line even to a `start` that it
    /// matches, and an empty `continuation` leaves the decision to `start`.
    #[test]
    fn an_empty_continuation_list_turns_the_prefixes_off() {
        let lines = [
            "2026-11-28 ERROR a\n",
            "  2026-11-28 INFO indented\n",
            "\tat x\n",
            "Caused by: y\n",
            "2026-11-28 INFO b\n",
            "2026-11-28 INFO c\n",
        ];
        let run = |continuation: Vec<String>, start: Option<&str>| {
            let c = plan(FramingConfig::MultiLine(MultiLineConfig {
                continuation,
                start: start.map(str::to_owned),
                ..MultiLineConfig::default()
            }));
            frames(&c, &lines, &mut FrameState::default())
        };
        let start = Some(r"\s*\d{4}-\d{2}-\d{2} ");
        // The defaults join the tab and `Caused by:` lines, and the indented
        // one matches `start` yet is joined by its space.
        assert_eq!(
            run(MultiLineConfig::default().continuation, start),
            [
                "2026-11-28 ERROR a\n  2026-11-28 INFO indented\n\tat x\nCaused by: y",
                "2026-11-28 INFO b"
            ]
        );
        // With none, `start` begins a record at the indented line, and the
        // two lines that don't match it still join.
        assert_eq!(
            run(Vec::new(), start),
            [
                "2026-11-28 ERROR a",
                "  2026-11-28 INFO indented\n\tat x\nCaused by: y",
                "2026-11-28 INFO b"
            ]
        );
        // With no `start` either, every line is a record.
        assert_eq!(run(Vec::new(), None).len(), lines.len() - 1);
    }

    #[test]
    fn a_record_past_its_limit_or_timeout_is_released() {
        let c = plan(FramingConfig::MultiLine(MultiLineConfig {
            max_lines: 2,
            timeout_ms: 5,
            ..MultiLineConfig::default()
        }));
        let mut state = FrameState::default();
        let got = frames(&c, &["a", " 1", " 2", " 3"], &mut state);
        assert_eq!(got, ["a\n 1"]);
        let mut out = Vec::new();
        c.flush(
            &mut state,
            Instant::now() + Duration::from_millis(5),
            &mut out,
        );
        assert_eq!(out[0].bytes.as_ref(), b" 2\n 3");
    }

    #[test]
    fn a_line_longer_than_max_bytes_is_a_record_alone() {
        let c = plan(FramingConfig::MultiLine(MultiLineConfig {
            max_bytes: 8,
            ..MultiLineConfig::default()
        }));
        let mut state = FrameState::default();
        let got = frames(&c, &["a long first line", " tail", "next"], &mut state);
        assert_eq!(got, ["a long first line", " tail"]);
    }

    #[test]
    fn a_line_that_arrives_after_the_timeout_starts_a_record() {
        let c = plan(FramingConfig::MultiLine(MultiLineConfig {
            timeout_ms: 1000,
            ..MultiLineConfig::default()
        }));
        let at = |ms: u64, base: Instant| base + Duration::from_millis(ms);
        let base = Instant::now();
        let mut state = FrameState::default();
        let mut out = Vec::new();
        // Each line counts from the one before it, so a slow trace still joins.
        for (ms, line) in [(0, "a"), (900, " 1"), (1800, " 2"), (2800, " late")] {
            c.frame(line.as_bytes(), &mut state, at(ms, base), &mut out)
                .unwrap();
        }
        let got: Vec<&[u8]> = out.iter().map(|f| f.bytes.as_ref()).collect();
        assert_eq!(got, [&b"a\n 1\n 2"[..]]);
        let mut held = Vec::new();
        c.flush(&mut state, at(3799, base), &mut held);
        assert_eq!(held.len(), 0);
        c.flush(&mut state, at(3800, base), &mut held);
        assert_eq!(held[0].bytes.as_ref(), b" late");
    }

    #[test]
    fn one_input_is_one_record_unless_framing_says() {
        let mut state = FrameState::default();
        let got = frames(&FramingPlan::default(), &["x\ny"], &mut state);
        assert_eq!(got, ["x\ny"]);
    }

    #[test]
    fn none_drops_the_ending_crs_only_when_asked() {
        // A PowerShell `Set-Content` line split at `\n`, then the edge cases.
        let inputs = [
            "user=svc_backup host=WS01.example.com result=ok\r",
            "a\r\r",
            "a\r\nb\r",
            "a\rb",
            "\r",
            "",
            "x",
        ];
        let kept = frames(&FramingPlan::default(), &inputs, &mut FrameState::default());
        assert_eq!(kept, inputs);
        let trim = plan(FramingConfig::None { trim_cr: true });
        let got = frames(&trim, &inputs, &mut FrameState::default());
        let want = [
            "user=svc_backup host=WS01.example.com result=ok",
            "a",
            "a\r\nb",
            "a\rb",
            "",
            "",
            "x",
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn none_loads_with_or_without_trim_cr_and_writes_the_default_as_it_was() {
        let load = |text: &str| serde_json::from_str::<FramingConfig>(text).unwrap();
        assert_eq!(load(r#"{"kind": "none"}"#), FramingConfig::default());
        assert_eq!(
            load(r#"{"kind": "none", "trim_cr": true}"#),
            FramingConfig::None { trim_cr: true }
        );
        assert!(
            serde_json::from_str::<FramingConfig>(r#"{"kind": "none", "trim_cr": 1}"#).is_err()
        );
        let text = |c: &FramingConfig| serde_json::to_string(c).unwrap();
        assert_eq!(text(&FramingConfig::default()), r#"{"kind":"none"}"#);
        assert_eq!(
            text(&FramingConfig::None { trim_cr: true }),
            r#"{"kind":"none","trim_cr":true}"#
        );
    }

    #[cfg(feature = "framing")]
    #[test]
    fn a_finished_state_frames_by_the_next_plans_settings() {
        let mut lines = Vec::new();
        crate::sub::framing::shared_tests::corpus::for_each_record("syslog", |r| {
            if lines.len() < 64 && !r.bytes.iter().any(|b| b"\n\r\0".contains(b)) {
                lines.push(r.bytes.to_vec());
            }
        });
        assert_eq!(lines.len(), 64, "the corpus holds 64 syslog lines");
        // Each line twice, ended once by LF and once by NUL, so the splits differ.
        let input: Vec<u8> = lines
            .iter()
            .flat_map(|l| [&l[..], b"\n", l, b"\0"].concat())
            .collect();
        let stream = |split, max_bytes| {
            plan(FramingConfig::Stream(StreamConfig {
                split,
                max_bytes,
                ..StreamConfig::default()
            }))
        };
        let short = lines.iter().map(Vec::len).min().unwrap_or(0) + 8;
        let lf = stream(StreamSplit::Lf, 1 << 20);
        let nul = stream(StreamSplit::Nul, 1 << 20);
        let lf_short = stream(StreamSplit::Lf, short);
        // Each byte of a syslog line is a whole value to a MessagePack split.
        #[cfg(feature = "format-msgpack")]
        let pack = stream(StreamSplit::Msgpack, 1 << 20);
        let run = |c: &FramingPlan, state: &mut FrameState| {
            let (mut out, mut ended) = (Vec::new(), Vec::new());
            let framed = c.frame(&input, state, Instant::now(), &mut out);
            let finished = c.finish(state, &mut ended);
            let records: Vec<Vec<u8>> =
                out.iter().chain(&ended).map(|f| f.bytes.to_vec()).collect();
            (records, framed, finished)
        };
        let pairs = [(&lf, &nul), (&nul, &lf), (&lf, &lf_short), (&lf_short, &lf)];
        #[cfg(feature = "format-msgpack")]
        let pairs = [
            &pairs[..],
            &[(&lf, &pack), (&pack, &lf), (&pack, &pack)][..],
        ]
        .concat();
        for (first, next) in pairs {
            let mut state = FrameState::default();
            let _ended_with = run(first, &mut state);
            assert_eq!(run(next, &mut state), run(next, &mut FrameState::default()));
        }
        // A second finish with another plan and no frame between restarts the
        // stream it has, so the plan after it still frames by its own settings.
        for (first, again, next) in [(&lf, &nul, &nul), (&lf, &nul, &lf_short)] {
            let mut state = FrameState::default();
            let _ended_with = run(first, &mut state);
            again.finish(&mut state, &mut Vec::new()).unwrap();
            assert_eq!(run(next, &mut state), run(next, &mut FrameState::default()));
        }
        let fresh = |c| run(c, &mut FrameState::default());
        assert_ne!(fresh(&lf), fresh(&nul));
        assert_ne!(fresh(&lf), fresh(&lf_short));
        #[cfg(feature = "format-msgpack")]
        assert_ne!(fresh(&lf), fresh(&pack));
    }

    #[cfg(feature = "format-ndjson")]
    #[test]
    fn a_json_array_splits_into_borrowed_records() {
        let c = plan(FramingConfig::JsonArray);
        let input = br#" [ {"a":1}, {"b":[2,3]} ,"s" ] "#;
        let mut out = Vec::new();
        c.frame(input, &mut FrameState::default(), Instant::now(), &mut out)
            .unwrap();
        let got: Vec<&[u8]> = out.iter().map(|f| f.bytes.as_ref()).collect();
        assert_eq!(got, [&br#"{"a":1}"#[..], br#"{"b":[2,3]}"#, br#""s""#]);
        assert!(out.iter().all(|f| matches!(f.bytes, Cow::Borrowed(_))));
        let mut one = Vec::new();
        c.frame(
            br#"{"a":1}"#,
            &mut FrameState::default(),
            Instant::now(),
            &mut one,
        )
        .unwrap();
        assert_eq!(one.len(), 1);
        // A real document a Windows tool wrote, its byte order mark before the JSON.
        let marked = crate::sub::framing::shared_tests::corpus::file_bytes(
            "jsontestsuite",
            "test_parsing/i_structure_UTF-8_BOM_empty_object.json",
        );
        let marked_array = [&marked[..3], b"[", &marked[3..], b",2]"].concat();
        for (input, want) in [
            (&marked[..], &[&b"{}"[..]][..]),
            (&marked_array, &[&b"{}"[..], b"2"]),
        ] {
            let mut got = Vec::new();
            c.frame(input, &mut FrameState::default(), Instant::now(), &mut got)
                .unwrap();
            let got: Vec<&[u8]> = got.iter().map(|f| f.bytes.trim_ascii()).collect();
            assert_eq!(got, want);
        }
        for bad in [&b"nope"[..], b"[1,", b"\xff", b"[1]\xef\xbb\xbf"] {
            assert!(matches!(
                c.frame(
                    bad,
                    &mut FrameState::default(),
                    Instant::now(),
                    &mut Vec::new()
                ),
                Err(FrameError::Malformed { .. })
            ));
        }
    }

    #[cfg(feature = "format-ndjson")]
    #[test]
    fn an_otlp_export_splits_into_records_with_their_resource_and_scope() {
        let input = br#"{"resourceLogs":[
            {"resource":{"attributes":[{"key":"host","value":{"stringValue":"web01"}}]},
             "scopeLogs":[{"scope":{"name":"app"},"logRecords":[{"body":{"stringValue":"a"}},{"body":{"stringValue":"b"}}]}]},
            {"scopeLogs":[{"logRecords":[{"body":{"stringValue":"c"}}]}]}
        ]}"#;
        let c = plan(FramingConfig::OtlpJson);
        let mut out = Vec::new();
        c.frame(input, &mut FrameState::default(), Instant::now(), &mut out)
            .unwrap();
        let bodies: Vec<&[u8]> = out.iter().map(|f| f.bytes.as_ref()).collect();
        assert_eq!(
            bodies,
            [
                &br#"{"body":{"stringValue":"a"}}"#[..],
                br#"{"body":{"stringValue":"b"}}"#,
                br#"{"body":{"stringValue":"c"}}"#
            ]
        );
        let names: Vec<Vec<&str>> = out
            .iter()
            .map(|f| f.context.iter().map(|(n, _)| *n).collect())
            .collect();
        assert_eq!(
            names,
            [vec!["resource", "scope"], vec!["resource", "scope"], vec![]]
        );
        assert_eq!(out[0].context[1].1.as_ref(), br#"{"name":"app"}"#);
        assert!(matches!(
            c.frame(
                b"[1]",
                &mut FrameState::default(),
                Instant::now(),
                &mut Vec::new()
            ),
            Err(FrameError::Malformed { .. })
        ));
    }

    /// OTLP/JSON ids are case-insensitive hex, and a frame writes them lower
    /// case, borrowing the record when there is nothing to change.
    #[cfg(feature = "format-ndjson")]
    #[test]
    fn an_otlp_id_is_written_in_lower_case_hex() {
        let upper = r#""traceId":"5B8EFFF798038103D269B633813FC60C","spanId":"EEE19B7EC3C1B174""#;
        let lower = r#""traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174""#;
        // The record as given, the record a frame holds, and whether it is a copy.
        let cases: &[(&str, &str, bool)] = &[
            (upper, lower, true),
            (lower, lower, false),
            (
                r#""traceId":"5b8EFFf798038103D269b633813fc60c""#,
                r#""traceId":"5b8efff798038103d269b633813fc60c""#,
                true,
            ),
            (r#""spanId" : "AB12""#, r#""spanId" : "ab12""#, true),
            (r#""spanId":"""#, r#""spanId":"""#, false),
            (r#""spanId":"XYZ-AB""#, r#""spanId":"XYZ-AB""#, false),
            // A key that is only an attribute's name, and text that holds the key.
            (
                r#""attributes":[{"key":"traceId","value":{"stringValue":"ABCD"}}]"#,
                r#""attributes":[{"key":"traceId","value":{"stringValue":"ABCD"}}]"#,
                false,
            ),
            (
                r#""body":{"stringValue":"a \"traceId\": \"ABCD\""}"#,
                r#""body":{"stringValue":"a \"traceId\": \"ABCD\""}"#,
                false,
            ),
            // An id property deeper in the record is another value, and an
            // escaped spelling of the name is the name.
            (
                r#""attributes":{"traceId":"ABCDEF","spanId":"AB"}"#,
                r#""attributes":{"traceId":"ABCDEF","spanId":"AB"}"#,
                false,
            ),
            (
                r#""body":{"kvlistValue":{"traceId":"ABCD"}},"traceId":"AB12""#,
                r#""body":{"kvlistValue":{"traceId":"ABCD"}},"traceId":"ab12""#,
                true,
            ),
            (r#""trace\u0049d":"AB12""#, r#""trace\u0049d":"ab12""#, true),
            // An id written with escapes reads as the one it spells.
            (r#""traceId":"\u0041B12""#, r#""traceId":"ab12""#, true),
            (
                r#""spanId":"\u0061b12","traceId":"AB""#,
                r#""spanId":"ab12","traceId":"ab""#,
                true,
            ),
            (r#""spanId":"\u0058Y""#, r#""spanId":"\u0058Y""#, false),
        ];
        let c = plan(FramingConfig::OtlpJson);
        for &(given, want, copied) in cases {
            let input =
                format!(r#"{{"resourceLogs":[{{"scopeLogs":[{{"logRecords":[{{{given}}}]}}]}}]}}"#);
            let mut out = Vec::new();
            c.frame(
                input.as_bytes(),
                &mut FrameState::default(),
                Instant::now(),
                &mut out,
            )
            .unwrap();
            assert_eq!(out.len(), 1, "{given}");
            assert_eq!(
                String::from_utf8_lossy(&out[0].bytes),
                format!("{{{want}}}"),
                "{given}"
            );
            assert_eq!(matches!(out[0].bytes, Cow::Owned(_)), copied, "{given}");
        }
    }

    /// `auto` frames an export as `otlp_json` does and passes any other input
    /// through as one record, a malformed export still an error.
    #[cfg(feature = "format-ndjson")]
    #[test]
    fn auto_framing_splits_an_otlp_export_and_passes_anything_else_through() {
        let export = r#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"a"}},{"body":{"stringValue":"b"}}]}]}]}"#;
        let auto = plan(FramingConfig::Auto);
        let frame = |input: &str| {
            let mut out = Vec::new();
            auto.frame(
                input.as_bytes(),
                &mut FrameState::default(),
                Instant::now(),
                &mut out,
            )
            .map(|()| {
                out.iter()
                    .map(|f| String::from_utf8_lossy(&f.bytes).into_owned())
                    .collect::<Vec<_>>()
            })
        };
        let split = vec![
            r#"{"body":{"stringValue":"a"}}"#.to_owned(),
            r#"{"body":{"stringValue":"b"}}"#.to_owned(),
        ];
        let spaced = format!(" \n{{ \t{}", &export[1..]);
        for (input, want) in [
            (export, split.clone()),
            (spaced.as_str(), split),
            (r#"{"a":1}"#, vec![r#"{"a":1}"#.to_owned()]),
            (
                r#"{"resourceLogsX":[]}"#,
                vec![r#"{"resourceLogsX":[]}"#.to_owned()],
            ),
            (
                r#"{"x":1,"resourceLogs":[]}"#,
                vec![r#"{"x":1,"resourceLogs":[]}"#.to_owned()],
            ),
            (
                "<134>Oct 30 16:05:54 fw01 up",
                vec!["<134>Oct 30 16:05:54 fw01 up".to_owned()],
            ),
        ] {
            assert_eq!(frame(input).unwrap(), want, "{input}");
        }
        assert!(matches!(
            frame(r#"{"resourceLogs":[1,"#),
            Err(FrameError::Malformed { .. })
        ));
    }

    #[test]
    fn a_w3c_header_names_the_columns_of_the_lines_after_it() {
        let mut state = FrameState::default();
        let lines = [
            "#Software: Microsoft Internet Information Services 10.0\r\n",
            "#Fields: date time c-ip cs-method\r\n",
            "2026-11-26 11:22:33 10.0.0.1 GET\r\n",
            "\n",
            "2026-11-26 11:22:34 10.0.0.2 -\n",
            "#Fields: time\n",
            "11:22:35\n",
        ];
        let got = frames(&plan(FramingConfig::W3c), &lines, &mut state);
        assert_eq!(
            got,
            [
                r#"{"date":"2026-11-26","time":"11:22:33","c-ip":"10.0.0.1","cs-method":"GET"}"#,
                r#"{"date":"2026-11-26","time":"11:22:34","c-ip":"10.0.0.2","cs-method":""}"#,
                r#"{"time":"11:22:35"}"#,
            ],
            "columns stay in order, and a `-` is empty"
        );
    }

    /// The framer and the `w3c` parser read a line the same way: a quoted
    /// value whole, `""` a quote, `-` empty, and a short or long line an error.
    #[test]
    fn a_w3c_line_reads_as_the_parser_reads_it() {
        let c = plan(FramingConfig::W3c);
        let mut state = FrameState::default();
        let mut out = Vec::new();
        let header = "#Fields: time cs(User-Agent) sc-status cs-uri-query\n";
        let lines = [
            r#"12:00:00 "Mozilla/5.0 (X11; Linux)" 200 -"#,
            r#"12:00:01 "a ""quoted"" agent" 404 q=1"#,
            r#"12:00:02 "-" 500 x"#,
        ];
        for line in std::iter::once(header).chain(lines) {
            c.frame(line.as_bytes(), &mut state, Instant::now(), &mut out)
                .unwrap();
        }
        let got: Vec<serde_json::Value> = out
            .iter()
            .map(|f| serde_json::from_slice(&f.bytes).unwrap())
            .collect();
        assert_eq!(got[0]["cs(User-Agent)"], "Mozilla/5.0 (X11; Linux)");
        assert_eq!(got[0]["sc-status"], "200");
        assert_eq!(got[0]["cs-uri-query"], "");
        assert_eq!(got[1]["cs(User-Agent)"], r#"a "quoted" agent"#);
        assert_eq!(got[2]["cs(User-Agent)"], "-", "a quoted dash is a dash");
        for bad in ["12:00:03 a b", "12:00:03 a b c d", r#"12:00:03 "a b" 200"#] {
            let got = c.frame(bad.as_bytes(), &mut state, Instant::now(), &mut out);
            assert!(matches!(got, Err(FrameError::Malformed { .. })), "{bad}");
        }
        let got = c.frame(
            b"12:00:03 a b c",
            &mut FrameState::default(),
            Instant::now(),
            &mut out,
        );
        assert!(
            matches!(got, Err(FrameError::Malformed { .. })),
            "a record before any #Fields line"
        );
        assert_eq!(out.len(), 3, "an error writes nothing");
    }

    #[cfg(feature = "format-ndjson")]
    #[test]
    fn json_twin_keeps_the_schema_urls_and_borrows() {
        let input = br#"{"resourceLogs":[{"resource":{"a":1},"schemaUrl":"https://x/1","scopeLogs":[{"scope":{"n":"s"},"schemaUrl":"https://x/2","logRecords":[{"body":1},{"body":2}]},{"schemaUrl":"","logRecords":[{"body":3}]}]}]}"#;
        let mut out = Vec::new();
        plan(FramingConfig::OtlpJson)
            .frame(input, &mut FrameState::default(), Instant::now(), &mut out)
            .unwrap();
        let names = |f: &Frame<'_>| f.context.iter().map(|(n, _)| *n).collect::<Vec<_>>();
        assert_eq!(
            names(&out[0]),
            [
                "resource",
                "resource_schema_url",
                "scope",
                "scope_schema_url"
            ]
        );
        assert_eq!(names(&out[2]), ["resource", "resource_schema_url"]);
        assert_eq!(&*out[1].context[1].1, b"https://x/1");
        assert_eq!(&*out[1].context[3].1, b"https://x/2");
        for (name, c) in out.iter().flat_map(|f| &f.context) {
            assert!(matches!(c, Shared::Borrowed(_)), "{name}: {c:?}");
        }
    }

    /// A schema URL with an escape is decoded, and an empty or null one is none.
    #[cfg(feature = "format-ndjson")]
    #[test]
    fn an_escaped_schema_url_reads_as_its_text() {
        let input = br#"{"resourceLogs":[{"schemaUrl":"https:\/\/x\/3","scopeLogs":[{"schemaUrl":null,"logRecords":[{"body":1}]},{"schemaUrl":"","logRecords":[{"body":2}]}]}]}"#;
        let mut out = Vec::new();
        plan(FramingConfig::OtlpJson)
            .frame(input, &mut FrameState::default(), Instant::now(), &mut out)
            .unwrap();
        assert_eq!(out.len(), 2);
        for f in &out {
            assert_eq!(f.context.len(), 1);
            assert_eq!(f.context[0].0, "resource_schema_url");
            assert_eq!(&*f.context[0].1, b"https://x/3");
        }
    }

    /// An escaped schema URL is decoded once a resource or a scope, and every
    /// record under it holds the same allocation.
    #[cfg(feature = "format-ndjson")]
    #[test]
    fn records_share_the_context_built_for_their_resource_and_scope() {
        let input = br#"{"resourceLogs":[{"schemaUrl":"https:\/\/r","scopeLogs":[{"schemaUrl":"https:\/\/s1","logRecords":[{"body":1},{"body":2},{"body":3}]},{"schemaUrl":"https:\/\/s2","logRecords":[{"body":4}]}]}]}"#;
        let mut out = Vec::new();
        plan(FramingConfig::OtlpJson)
            .frame(input, &mut FrameState::default(), Instant::now(), &mut out)
            .unwrap();
        assert_eq!(out.len(), 4);
        let held = |f: &Frame<'_>, key: &str| match f.context.iter().find(|(k, _)| *k == key) {
            Some((_, Shared::Shared(arc))) => Arc::clone(arc),
            other => panic!("{key}: {other:?}"),
        };
        let resource = held(&out[0], "resource_schema_url");
        let scope = held(&out[0], "scope_schema_url");
        for f in &out[1..3] {
            assert!(Arc::ptr_eq(&resource, &held(f, "resource_schema_url")));
            assert!(Arc::ptr_eq(&scope, &held(f, "scope_schema_url")));
        }
        assert!(Arc::ptr_eq(
            &resource,
            &held(&out[3], "resource_schema_url")
        ));
        assert!(!Arc::ptr_eq(&scope, &held(&out[3], "scope_schema_url")));
        assert_eq!(&*held(&out[3], "scope_schema_url"), b"https://s2");
    }

    #[test]
    fn a_multi_line_config_with_an_unknown_key_is_refused() {
        let load = |text: &str| serde_json::from_str::<FramingConfig>(text);
        assert!(load(r#"{"kind":"multi_line","max_lines":3}"#).is_ok());
        assert!(load(r#"{"kind":"multi_line","max_line":3}"#).is_err());
    }

    #[cfg(feature = "framing")]
    #[test]
    fn octet_counting_over_a_decoded_stream_is_refused() {
        for encoding in [
            StreamEncoding::Utf16Le,
            StreamEncoding::Utf16Be,
            StreamEncoding::Bom,
        ] {
            let config = FramingConfig::Stream(StreamConfig {
                split: StreamSplit::OctetCounted,
                encoding,
                ..StreamConfig::default()
            });
            assert!(
                matches!(
                    FramingPlan::new(config),
                    Err(FramingConfigError::OctetCountedEncoding)
                ),
                "{encoding:?}"
            );
        }
        for (split, encoding) in [
            (StreamSplit::OctetCounted, StreamEncoding::Utf8),
            (StreamSplit::Lf, StreamEncoding::Utf16Le),
        ] {
            let config = FramingConfig::Stream(StreamConfig {
                split,
                encoding,
                ..StreamConfig::default()
            });
            assert!(FramingPlan::new(config).is_ok(), "{split:?} {encoding:?}");
        }
    }

    #[cfg(all(feature = "framing", feature = "format-msgpack"))]
    #[test]
    fn msgpack_over_a_decoded_stream_is_refused() {
        for encoding in [
            StreamEncoding::Utf16Le,
            StreamEncoding::Utf16Be,
            StreamEncoding::Bom,
        ] {
            let config = FramingConfig::Stream(StreamConfig {
                split: StreamSplit::Msgpack,
                encoding,
                ..StreamConfig::default()
            });
            assert!(
                matches!(
                    FramingPlan::new(config),
                    Err(FramingConfigError::MsgpackEncoding)
                ),
                "{encoding:?}"
            );
        }
        let config = FramingConfig::Stream(StreamConfig {
            split: StreamSplit::Msgpack,
            ..StreamConfig::default()
        });
        assert!(FramingPlan::new(config).is_ok());
    }

    /// A lone object keeps its place whatever white space is before it, and a
    /// parser that follows reads it.
    #[cfg(feature = "format-ndjson")]
    #[test]
    fn a_lone_object_loses_the_white_space_before_it() {
        let c = plan(FramingConfig::JsonArray);
        for (input, want) in [
            (&b"  \n{\"a\":1}"[..], &br#"{"a":1}"#[..]),
            (b"{\"a\":1} ", b"{\"a\":1} "),
        ] {
            let mut out = Vec::new();
            c.frame(input, &mut FrameState::default(), Instant::now(), &mut out)
                .unwrap();
            assert_eq!(out[0].bytes.as_ref(), want);
        }
        let mut out = Vec::new();
        let got = c.frame(
            "\u{a0}{}".as_bytes(),
            &mut FrameState::default(),
            Instant::now(),
            &mut out,
        );
        assert!(matches!(got, Err(FrameError::Malformed { .. })));
    }
}
