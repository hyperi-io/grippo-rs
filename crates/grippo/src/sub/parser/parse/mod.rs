// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/mod.rs
// Purpose:   The Parser trait, its output contract and parser lookup
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The protocol every parser keeps: the [`Parser`] trait, the
//! [`FieldSink`] it writes into, the values and errors it hands back, and
//! [`Resolve`], which turns a name into a parser.

#[doc(hidden)]
pub mod columns;
#[doc(hidden)]
pub mod cri;
#[doc(hidden)]
pub mod edit;
#[doc(hidden)]
pub mod fields;
#[doc(hidden)]
pub mod number;
#[doc(hidden)]
pub mod sink;
#[doc(hidden)]
pub mod w3c;

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use thiserror::Error;

use crate::sub::core::{Brief, ErrorClass, Tier, brief_message, cost};
use crate::sub::signature::signature::Signature;

pub use edit::{EditSink, FieldEdits};
#[cfg(test)]
pub(crate) use fields::tests::{scoped_fields, walk_scopes};
pub use fields::{FieldBuffers, Fields};
pub use sink::{FieldSink, PrefixStack, Scope, SinkMark};

/// Format names a parser can't take: the chain's own words.
#[doc(hidden)]
pub const RESERVED: [&str; 5] = ["auto", "each", "field", "raw", "reject"];

/// Whether `name` is of a format `auto` takes only where a plan's `candidates`
/// lists it. These signatures read every JSON record for a key that few hold,
/// so a plan that doesn't ask for them doesn't pay it.
pub(crate) fn opt_in(name: &str) -> bool {
    matches!(format_of(name), "beats" | "hec")
}

/// Whether counters reach a recorder. Batching keys off this, not a
/// dependent crate's own `metrics` feature, so it holds in any mix of them.
#[doc(hidden)]
pub const METRICS: bool = cfg!(feature = "metrics");

#[cfg(feature = "metrics")]
#[doc(hidden)]
pub type Counter = metrics::Counter;

#[cfg(feature = "metrics")]
#[doc(hidden)]
pub fn counter(name: &'static str, labels: &[(&'static str, String)]) -> Counter {
    let labels: Vec<metrics::Label> = labels
        .iter()
        .map(|(k, v)| metrics::Label::new(*k, v.clone()))
        .collect();
    metrics::counter!(name, labels)
}

#[cfg(not(feature = "metrics"))]
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct Counter;

#[cfg(not(feature = "metrics"))]
impl Counter {
    #[allow(clippy::unused_self, reason = "mirrors metrics::Counter::increment")]
    pub const fn increment(&self, _: u64) {}
}

#[cfg(not(feature = "metrics"))]
#[doc(hidden)]
pub const fn counter(_: &'static str, _: &[(&'static str, String)]) -> Counter {
    Counter
}

/// A parser's own counters, held back for a `Batch`.
///
/// [`Parser::parse_counted`] hands a parser one. What the parser adds here
/// reaches its counters when the batch publishes. Only a batch makes one,
/// so nothing a parser adds can be dropped unpublished.
#[doc(hidden)]
#[derive(Debug)]
pub struct ParserCounts {
    /// By the parser's own slot number: the counter, and the adds it is owed.
    held: Vec<Option<(Counter, u64)>>,
}

impl ParserCounts {
    /// Owe `n` to the counter in `slot`, which is `counter` from its first use.
    #[doc(hidden)]
    pub fn add(&mut self, slot: usize, counter: &Counter, n: u64) {
        if self.held.len() <= slot {
            self.held.resize_with(slot + 1, || None);
        }
        match &mut self.held[slot] {
            Some((_, owed)) => *owed = owed.saturating_add(n),
            empty => *empty = Some((counter.clone(), n)),
        }
    }

    /// Counts that owe nothing yet.
    #[doc(hidden)]
    #[must_use]
    pub const fn new() -> Self {
        Self { held: Vec::new() }
    }

    /// Add what each counter is owed, and owe nothing.
    #[doc(hidden)]
    pub fn publish(&mut self) {
        for (counter, owed) in self.held.iter_mut().flatten() {
            if *owed > 0 {
                counter.increment(std::mem::take(owed));
            }
        }
    }
}

pub use crate::sub::core::Hint;

/// One field value: bytes from the input, or owned when the parser had to
/// unescape them, plus how the parser saw them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FieldValue<'a> {
    /// The value's bytes.
    pub bytes: Cow<'a, [u8]>,
    /// How the parser saw them.
    pub hint: Hint,
}

impl<'a> FieldValue<'a> {
    /// A value of `bytes`, borrowed or owned.
    #[must_use]
    pub const fn new(bytes: Cow<'a, [u8]>, hint: Hint) -> Self {
        Self { bytes, hint }
    }

    /// A borrowed value.
    #[must_use]
    pub const fn borrowed(bytes: &'a [u8], hint: Hint) -> Self {
        Self {
            bytes: Cow::Borrowed(bytes),
            hint,
        }
    }

    /// An owned value, for bytes the parser had to rewrite.
    #[must_use]
    pub const fn owned(bytes: Vec<u8>, hint: Hint) -> Self {
        Self {
            bytes: Cow::Owned(bytes),
            hint,
        }
    }

    /// A [`Hint::Text`] value of `text`, borrowed or owned as it is.
    #[must_use]
    pub fn text(text: Cow<'a, str>) -> Self {
        match text {
            Cow::Borrowed(text) => Self::borrowed(text.as_bytes(), Hint::Text),
            Cow::Owned(text) => Self::owned(text.into_bytes(), Hint::Text),
        }
    }

    /// The same value with its bytes owned, so it outlives the input.
    #[must_use]
    pub fn into_owned(self) -> FieldValue<'static> {
        FieldValue {
            bytes: Cow::Owned(self.bytes.into_owned()),
            hint: self.hint,
        }
    }
}

/// The most bytes a stock decoding parser writes for one input, unless built
/// with another cap: 16 MiB.
pub const DECODE_MAX_BYTES: usize = 16 << 20;

/// Bytes a decoding parser made from its input, for the next hop to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    bytes: Vec<u8>,
    format: Option<&'static str>,
}

impl Decoded {
    /// `bytes`, with no format named for them.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            format: None,
        }
    }

    /// The same bytes, with the format they hold named.
    #[must_use]
    pub const fn with_format(mut self, format: &'static str) -> Self {
        self.format = Some(format);
        self
    }

    /// The decoded bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Their format, when the decoder knows it.
    #[must_use]
    pub const fn format(&self) -> Option<&'static str> {
        self.format
    }

    /// The decoded bytes, owned.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.bytes
    }
}

/// What a parser made of its input.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// Not this parser's input. It wrote no field.
    NoMatch,
    /// Consumed it all. Nothing nested.
    Done,
    /// Read an envelope. `span` is the next hop's input, a range of the same
    /// buffer. `format` names its format when the envelope says, for a caller
    /// running the parser itself: the driver picks by the chain alone.
    Body {
        /// The body's range within this parser's input.
        span: Range<usize>,
        /// The body's format, when the envelope says.
        format: Option<&'static str>,
    },
    /// Decoded its input into bytes it owns, such as base64 text or a gzip
    /// stream: they are the next hop's input. Where [`Parser::decodes`] is
    /// false it wrote its fields too, as HEC does for an escaped `event`.
    Decoded(Decoded),
}

/// A parser that accepted its input and then found it broken.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ParseError {
    /// The input breaks the format at `offset`.
    #[error("malformed at byte {offset}: {reason}")]
    Malformed {
        /// Byte offset into the parser's input.
        offset: usize,
        /// What is wrong there.
        reason: &'static str,
    },
    /// The input ends, `len` bytes in, before the record it opens can close.
    /// No break before the end is looked for, so it names none.
    #[error("incomplete: the record ends at byte {len} before it closes")]
    Incomplete {
        /// The input's length.
        len: usize,
    },
    /// A bound was hit: a nesting depth, a field count, a work budget.
    #[error("limit reached: {what}")]
    Limit {
        /// Which bound.
        what: &'static str,
    },
    /// The framing couldn't make records of the input.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// Any other failure, such as one from a parser outside grippo, with the
    /// class its parser gave it.
    #[error("{source}")]
    Other {
        /// What kind of failure it is.
        class: ErrorClass,
        /// The parser's own error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// Why a framer couldn't make records of its input. It is
/// `grippo::framing::FrameError`, and sits here so [`ParseError`] can hold it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FrameError {
    /// The input breaks the framing at `offset`.
    #[error("malformed at byte {offset}: {reason}")]
    Malformed {
        /// Byte offset into the input, or for a stream framing into the stream.
        offset: usize,
        /// What is wrong there.
        reason: &'static str,
    },
    /// The stream ended inside a counted frame, a JSON value, a sequence text
    /// or an open array. The frame is dropped, and what came before it is
    /// out.
    #[error("the stream ended inside a frame of {len} bytes")]
    Truncated {
        /// The bytes of the frame read before the end, or for a frame over
        /// `max_bytes` the length [`Self::TooLong`] would give: a counted
        /// frame's count.
        len: u64,
    },
    /// A record over its framing's `max_bytes`, skipped without being held.
    #[error("a frame of {len} bytes is over max_bytes {max}")]
    TooLong {
        /// Its length in the stream, a counted frame's header and a line's
        /// delimiter included. It is raised when the frame ends, or at the
        /// end of input with the bytes read.
        len: u64,
        /// The cap.
        max: usize,
    },
    /// A whole document with more records than its plan's `max_records`. It
    /// is refused whole, and no record of it is out.
    #[error("a document of more than max_records {max} records")]
    TooMany {
        /// The cap.
        max: usize,
    },
    /// An OTLP export with more resources and scopes, together, than its
    /// plan's `max_groups`. It is refused whole, and no record of it is out.
    #[error("an OTLP export of more than max_groups {max} resources and scopes")]
    TooManyGroups {
        /// The cap.
        max: usize,
    },
}

/// A format parser.
///
/// The contract every implementation keeps, and the driver relies on:
/// - `NoMatch` means nothing was written to the sink.
/// - A span the parser accepts is never one its signature rules out, unless
///   [`Parser::gated_by_signature`] is `false`.
/// - A `Body` span lies within the input. A `Decoded` body is bytes it owns.
/// - Every prefix it pushes is popped before it returns, on an error too.
/// - Its work is at most proportional to its input, or for a decoder to its
///   output, which its cap bounds.
pub trait Parser: Send + Sync {
    /// Registry name: a format (`syslog`), or a format and an instance
    /// (`grok:firewall`). See [`valid_parser_name`].
    fn name(&self) -> &str;

    /// The slowest tier anything in this parser runs on.
    fn tier(&self) -> Tier;

    /// The cheapest test that rules a span out.
    fn signature(&self) -> &Signature;

    /// The test that rules out a body a chain detects with no hop naming it.
    /// Such a body is taken only by the marker it opens with, so a format
    /// whose record can open with plain text, as syslog's month can, gives a
    /// narrower signature here. The default is [`Parser::signature`].
    fn body_signature(&self) -> &Signature {
        self.signature()
    }

    /// What a line costs, measured on the reference host, or `None` where
    /// nothing was. A stock parser has its own row in the table.
    fn cost(&self) -> Option<cost::Cost> {
        cost::of(&format!("parser.{}", self.name()))
    }

    /// Whether this instance has the settings its estimate was counted on, as
    /// the stock parser of its name has. A parser of the caller's, or one
    /// built from other settings under a stock name, returns `false`.
    fn is_stock(&self) -> bool {
        false
    }

    /// How often the parser accepts a line of another format, on our corpus,
    /// or `None` where nothing was counted for this configuration, as for a
    /// parser built from other settings. `docs/false-positives.md` has how it
    /// was found.
    fn fp_estimate(&self) -> Option<crate::sub::core::fp::FpEstimate> {
        if self.is_stock() {
            crate::sub::core::fp::of_in("parser", self.name())
        } else {
            None
        }
    }

    /// [`Parser::parse`] for a plan's `Batch`: the parser's own counts go to
    /// `counts`, and the batch adds them when it publishes. The default
    /// counts at once, as `parse` does.
    ///
    /// # Errors
    ///
    /// As [`Parser::parse`].
    #[doc(hidden)]
    fn parse_counted<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        counts: &mut ParserCounts,
    ) -> Result<Parsed, ParseError> {
        let _ = counts;
        self.parse(input, out)
    }

    /// Whether this parser decodes its input and hands on bytes it owns, as
    /// [`Parsed::Decoded`], in place of writing fields. A layered record puts
    /// what such a layer hands on at its own place, with no key of its own.
    fn decodes(&self) -> bool {
        false
    }

    /// Whether `auto` may pick this parser by its signature. A parser whose
    /// signature has no literal is never detected, whatever this returns.
    fn detectable(&self) -> bool {
        !self.signature().is_literal_free()
    }

    /// Whether a chain that names this parser skips a span its signature rules
    /// out. A parser whose signature is a prefilter for `auto` alone, and rules
    /// out spans the parser accepts, returns `false`.
    fn gated_by_signature(&self) -> bool {
        true
    }

    /// Whether [`Parser::parse`] can return [`Parsed::Body`]. A parser that
    /// says `false` never hands on a body, so a layer plan rejects a body hop
    /// after it. The default is `true`, which rejects nothing.
    fn hands_on_body(&self) -> bool {
        true
    }

    /// Where each field of `input` was read from, in the order they were
    /// written, for a format whose owned value can't be found again by its
    /// escaped form, such as one that reads a stray backslash as itself. The
    /// write-back calls it once a record, however many values it replaces.
    /// `None`, the default, leaves it to look for the escaped form after the
    /// last field it can place.
    fn locate_all(&self, input: &[u8]) -> Option<Vec<Range<usize>>> {
        let _ = input;
        None
    }

    /// Appends `value` to `out` as this format writes field `field` of
    /// `input`, a record it read, in place of `at`: the bytes it lent for
    /// that field's value, or ones this method wrote for its old value.
    /// Returns the range of `input` the appended bytes replace, `at` or a
    /// range around it such as `at` with its quotes. An empty `input` asks
    /// for the value as written with no record around it.
    ///
    /// `None`, with `out` as it was, when the format can't hold `value`
    /// there. The default writes `value` as it is over `at`, for a format
    /// with no escape, and leaves the write-back's re-parse to refuse a value
    /// that doesn't read back.
    fn escape_value(
        &self,
        input: &[u8],
        field: usize,
        at: Range<usize>,
        value: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let _ = (input, field);
        out.extend_from_slice(value);
        Some(at)
    }

    /// Parse `input`, writing fields into `out`.
    ///
    /// # Errors
    ///
    /// [`ParseError`] when the input is this parser's but is broken. Fields
    /// written before the error are rolled back by the driver.
    fn parse<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>)
    -> Result<Parsed, ParseError>;
}

/// `bytes` without the `\r`s that end it, as a record split at `\n` leaves
/// them.
#[inline]
#[doc(hidden)]
pub fn without_trailing_cr(bytes: &[u8]) -> &[u8] {
    trim_end_by(bytes, b"\r")
}

/// `bytes` without the run of bytes in `strip` that ends it: the line end a
/// record split at `\n` leaves, or a frame's NUL.
#[inline]
#[doc(hidden)]
#[must_use]
pub fn trim_end_by<'b>(bytes: &'b [u8], strip: &[u8]) -> &'b [u8] {
    &bytes[..bytes
        .iter()
        .rposition(|b| !strip.contains(b))
        .map_or(0, |i| i + 1)]
}

/// The format of a parser name, `kv` for `kv:app`: the name up to its `:`.
#[must_use]
pub fn format_of(name: &str) -> &str {
    name.split_once(':').map_or(name, |(format, _)| format)
}

/// Whether `auto` can pick `parser`: it says it's detectable, and its
/// signature has a literal to scan for.
pub(crate) fn detects(parser: &dyn Parser) -> bool {
    parser.detectable() && !parser.signature().is_literal_free()
}

/// `at` widened over its quotes, when a byte `quote` accepts sits on each
/// side of it and both are the same.
#[doc(hidden)]
pub fn quoted_span(
    input: &[u8],
    at: &Range<usize>,
    quote: impl Fn(u8) -> bool,
) -> Option<Range<usize>> {
    let open = *input.get(at.start.checked_sub(1)?)?;
    (quote(open) && input.get(at.end) == Some(&open)).then(|| at.start - 1..at.end + 1)
}

/// Why a parser could not be built from its name and settings.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ResolveError {
    /// No parser has this name.
    #[error("no parser named {:?}", Brief(.0))]
    Unknown(String),
    /// A grippo format this build has, which the registry asked doesn't hold.
    #[error("{:?} is a grippo format this build has, which this registry doesn't hold", Brief(.0))]
    NotRegistered(String),
    /// A grippo format whose feature this build left out.
    #[error("{:?} needs grippo's `{feature}` feature, which this build left out", Brief(.name))]
    FeatureOff {
        /// The name asked for.
        name: String,
        /// The feature that builds it.
        feature: &'static str,
    },
    /// A parser name that breaks [`valid_parser_name`].
    #[error("parser name {:?} is not `format` or `format:instance` in lower case", Brief(.0))]
    BadName(String),
    /// An instance name with a dot, which would split the field path its name
    /// prefixes.
    #[error("parser name {:?}: an instance name has no `.`, as it prefixes field paths", Brief(.0))]
    DottedInstance(String),
    /// A parser `auto` can't detect, registered in place of one it detects,
    /// so `auto` would drop the format without a word.
    #[error("parser {:?}: auto detects the one it replaces and can't detect this one", Brief(.0))]
    Undetectable(String),
    /// The settings do not fit the parser.
    #[error("parser {:?}: {}", Brief(.name), brief_message(.reason))]
    Settings {
        /// The parser's name.
        name: String,
        /// What is wrong with the settings.
        reason: String,
    },
}

impl ResolveError {
    /// The error for a name no registry holds.
    #[must_use]
    pub fn unknown(name: &str) -> Self {
        Self::Unknown(name.to_owned())
    }

    /// The error for a name that breaks [`valid_parser_name`]:
    /// [`ResolveError::DottedInstance`] when only the instance's dot does,
    /// else [`ResolveError::BadName`].
    #[must_use]
    pub fn bad_name(name: &str) -> Self {
        match name.split_once(':') {
            Some((format, instance))
                if instance.contains('.')
                    && valid_parser_name(&format!("{format}:{}", instance.replace('.', ""))) =>
            {
                Self::DottedInstance(name.to_owned())
            }
            _ => Self::BadName(name.to_owned()),
        }
    }
}

/// Turns a format name and its settings into a parser.
///
/// An application's registry implements this. [`Parsers`] is the plain
/// in-memory one.
pub trait Resolve {
    /// The parser named `name`, built with `settings` when it takes any.
    ///
    /// It may build a new parser on every call. The plan keeps each `Arc` it
    /// gets, so a configured instance and a candidate can share a name, and
    /// their counters, which carry the same labels, add up.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] when there is no such parser or the settings don't fit.
    fn resolve(
        &self,
        name: &str,
        settings: Option<&serde_json::Value>,
    ) -> Result<Arc<dyn Parser>, ResolveError>;

    /// The parsers `auto` and `auto*` choose from, in registration order.
    fn candidates(&self) -> Vec<Arc<dyn Parser>>;
}

/// Ready-built parsers by name. Settings are refused, since nothing here
/// builds a parser.
#[derive(Default, Clone)]
pub struct Parsers {
    by_name: HashMap<String, Arc<dyn Parser>>,
    order: Vec<Arc<dyn Parser>>,
}

impl std::fmt::Debug for Parsers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.order.iter().map(|p| p.name()))
            .finish()
    }
}

impl Parsers {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `parser` under its own name, replacing any parser of that name. A
    /// new name joins the end of the candidates `auto` chooses from, and a
    /// replaced one keeps its place, as [`Formats::register`] does.
    ///
    /// [`Formats::register`]: crate::format::Formats::register
    ///
    /// # Errors
    ///
    /// [`ResolveError::BadName`] or [`ResolveError::DottedInstance`] when the
    /// name breaks [`valid_parser_name`]. [`ResolveError::Undetectable`] when
    /// `auto` detects the parser it replaces and can't detect `parser`.
    pub fn register(&mut self, parser: Arc<dyn Parser>) -> Result<(), ResolveError> {
        let name = parser.name().to_owned();
        if !valid_parser_name(&name) {
            return Err(ResolveError::bad_name(&name));
        }
        if self
            .by_name
            .get(&name)
            .is_some_and(|old| detects(old.as_ref()))
            && !detects(parser.as_ref())
        {
            return Err(ResolveError::Undetectable(name));
        }
        let old = self.by_name.insert(name, Arc::clone(&parser));
        match old.and_then(|old| self.order.iter().position(|p| Arc::ptr_eq(p, &old))) {
            Some(at) => self.order[at] = parser,
            None => self.order.push(parser),
        }
        Ok(())
    }

    /// Add `parser` under its own name, left out of the candidates `auto`
    /// chooses from, so a chain names it and a plan's `candidates` lists it.
    ///
    /// # Errors
    ///
    /// [`ResolveError::BadName`] or [`ResolveError::DottedInstance`] when the
    /// name breaks [`valid_parser_name`].
    #[cfg(test)]
    pub(crate) fn register_unlisted(
        &mut self,
        parser: Arc<dyn Parser>,
    ) -> Result<(), ResolveError> {
        let name = parser.name().to_owned();
        if !valid_parser_name(&name) {
            return Err(ResolveError::bad_name(&name));
        }
        self.by_name.insert(name, parser);
        Ok(())
    }
}

/// `true` for `format` or `format:instance`.
///
/// A format is `[a-z][a-z0-9_]*`. An instance is `[a-z0-9_-]+` with no dot, as
/// the name prefixes field paths. The chain's own words, `auto`, `each`,
/// `field`, `raw` and `reject`, are no format.
#[must_use]
pub fn valid_parser_name(name: &str) -> bool {
    let (format, instance) = match name.split_once(':') {
        Some((f, i)) => (f, Some(i)),
        None => (name, None),
    };
    let mut fb = format.bytes();
    let format_ok = fb.next().is_some_and(|b| b.is_ascii_lowercase())
        && fb.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !RESERVED.contains(&format);
    let instance_ok = instance.is_none_or(|i| {
        !i.is_empty()
            && i.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    });
    format_ok && instance_ok
}

impl Resolve for Parsers {
    fn resolve(
        &self,
        name: &str,
        settings: Option<&serde_json::Value>,
    ) -> Result<Arc<dyn Parser>, ResolveError> {
        let parser = self
            .by_name
            .get(name)
            .ok_or_else(|| ResolveError::unknown(name))?;
        if settings.is_some() {
            return Err(ResolveError::Settings {
                name: name.to_owned(),
                reason: "this parser takes no settings".to_owned(),
            });
        }
        Ok(Arc::clone(parser))
    }

    fn candidates(&self) -> Vec<Arc<dyn Parser>> {
        self.order.clone()
    }
}
