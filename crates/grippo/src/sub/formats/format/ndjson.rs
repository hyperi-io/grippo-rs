// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/ndjson.rs
// Purpose:   The NDJSON parser: one JSON object per record into fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One JSON object per record. Nested keys join with `.` and `null` writes
//! nothing.
//!
//! An array of two or more scalars writes each under its key as a list. Any
//! other array, and an empty object below the root, is one [`Hint::Json`]
//! field of its text, so its elements stay apart.
//!
//! A key holding `.`, `[`, `]` or `"` is written quoted, as [`crate::path`]
//! reads it: `{"a.b":1}` writes `["a.b"]`, and `{"a":{"b":1}}` writes `a.b`.
//!
//! [`Arrays::Json`] writes an array as its JSON text instead, [`Objects::Json`]
//! does the same for an object below the root, and [`Nulls::Keep`] writes
//! `null`.
//!
//! The record is read once: a serde visitor writes each field as the JSON
//! library reaches it, with no value tree. A number keeps its exact spelling
//! and a string is copied only when it holds an escape. A record that fails
//! anywhere leaves the sink as it was.
//!
//! sonic-rs reads the record on `x86_64` and `aarch64`, `serde_json` elsewhere.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::ops::Range;

use memchr::memchr2;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use super::NameBudget;
use crate::sub::core::path::key_part;
use crate::sub::core::space::{json_space, skip_space};
use crate::sub::core::tier::Tier;
use crate::sub::json::json::Brackets;
use crate::sub::parser::parse::{
    Decoded, FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, Scope, SinkMark,
};
use crate::sub::signature::signature::{Signature, Specificity};

/// Containers a record may nest, the root object counted as the first.
const MAX_DEPTH: u8 = 64;

/// The limit error for nesting past [`MAX_DEPTH`].
const TOO_DEEP: &str = "JSON nested deeper than 64 levels";

/// The fields a GELF message names itself by, which an additional field of
/// the same name keeps its `_` to stay apart from.
const GELF_FIELDS: [&str; 9] = [
    "version",
    "host",
    "short_message",
    "full_message",
    "timestamp",
    "level",
    "facility",
    "line",
    "file",
];

/// What a GELF read found among the root's keys: the two names, and a
/// `host` that is a string with something in it.
const SEEN_VERSION: u8 = 1;
const SEEN_SHORT_MESSAGE: u8 = 2;
const SEEN_HOST: u8 = 4;
const SEEN_HOST_KEY: u8 = 8;

/// The root keys a HEC read has met: the five of the metadata, `fields`,
/// `event`, and any other.
const HEC_TIME: u8 = 1;
const HEC_HOST: u8 = 2;
const HEC_SOURCE: u8 = 4;
const HEC_SOURCETYPE: u8 = 8;
const HEC_INDEX: u8 = 16;
const HEC_FIELDS: u8 = 32;
const HEC_EVENT: u8 = 64;
const HEC_FOREIGN: u8 = 128;

/// The five metadata keys, and the envelope keys beside `event`.
const HEC_METADATA: u8 = HEC_TIME | HEC_HOST | HEC_SOURCE | HEC_SOURCETYPE | HEC_INDEX;
const HEC_ENVELOPE: u8 = HEC_METADATA | HEC_FIELDS;

/// What a one-pass HEC read has written at the root: the five metadata names
/// by their bits above, `message` by its own, whether the event object
/// wrote a key, and whether `fields` wrote one before the event.
const WROTE_MESSAGE: u8 = 32;
const WROTE_EVENT_KEY: u8 = 64;
const WROTE_FIELDS_KEY: u8 = 128;

/// The bit of a HEC root key.
fn hec_bit(name: &str) -> u8 {
    match name {
        "time" => HEC_TIME,
        "host" => HEC_HOST,
        "source" => HEC_SOURCE,
        "sourcetype" => HEC_SOURCETYPE,
        "index" => HEC_INDEX,
        "fields" => HEC_FIELDS,
        "event" => HEC_EVENT,
        _ => HEC_FOREIGN,
    }
}

/// The bit of a name a one-pass HEC read tracks as written: the five
/// metadata names and `message`. Any other name is `0`.
fn tracked(name: &str) -> u8 {
    match name {
        "message" => WROTE_MESSAGE,
        _ => hec_bit(name) & HEC_METADATA,
    }
}

/// What a beats read found: a `beat` key in the root's `@metadata` object.
const SEEN_BEAT: u8 = 128;

/// A JSON dialect, confirmed by the keys of the record's root once the walk
/// has read them all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    /// Any JSON object.
    Plain,
    /// A GELF message: `version` and `short_message`, and a `host` that is a
    /// string with something in it when `host_required`.
    #[cfg_attr(
        not(feature = "format-gelf"),
        allow(dead_code, reason = "built by `Ndjson::gelf`")
    )]
    Gelf { host_required: bool },
    /// A Splunk HEC event: `event` and at least one more key, every key one
    /// of the envelope's. When `lenient`, `event` alone is enough and any
    /// other key is read past without writing it.
    #[cfg_attr(
        not(feature = "format-hec"),
        allow(dead_code, reason = "built by `Ndjson::hec`")
    )]
    Hec { lenient: bool },
    /// A Beats event: an `@metadata` object holding `beat`.
    #[cfg_attr(
        not(feature = "format-beats"),
        allow(dead_code, reason = "built by `Ndjson::beats`")
    )]
    Beats,
}

impl Dialect {
    /// The walk that reads the record first.
    const fn first_walk(self) -> Walk {
        match self {
            Self::Plain => Walk::Plain,
            Self::Gelf { .. } => Walk::Gelf,
            Self::Hec { .. } => Walk::Hec,
            Self::Beats => Walk::Beats,
        }
    }

    /// Whether what the walk saw among the root's keys is this dialect.
    const fn confirmed(self, seen: u8) -> bool {
        match self {
            Self::Plain => true,
            Self::Gelf { host_required } => {
                let need =
                    SEEN_VERSION | SEEN_SHORT_MESSAGE | if host_required { SEEN_HOST } else { 0 };
                seen & need == need
            }
            Self::Hec { lenient } => {
                seen & HEC_EVENT != 0
                    && (lenient || (seen & HEC_FOREIGN == 0 && seen & HEC_ENVELOPE != 0))
            }
            Self::Beats => seen & SEEN_BEAT != 0,
        }
    }
}

/// What one walk of a record writes and notes. A HEC read is one walk, in
/// the record's order. It falls back to two for a record whose names it can't
/// settle in one: the event first, so a name it writes is taken before the
/// envelope's keys are written where the names are free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walk {
    /// Every field, as written.
    Plain,
    /// Every field, noting the keys of a GELF message.
    Gelf,
    /// Every field, noting `@metadata`'s `beat`.
    Beats,
    /// The event at the root and the envelope's keys, as the record holds
    /// them, noting HEC's keys.
    Hec,
    /// Only the `event`, at the root, noting HEC's keys.
    HecEvent,
    /// Only `time`, `host`, `source`, `sourcetype`, `index` and `fields`, at
    /// the root, where the event left the name free.
    HecRest,
}

/// Which object's keys a walk watches as it reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keys {
    /// None.
    Plain,
    /// The root's.
    Root,
    /// An object the two-walk HEC read writes at the root, with no prefix of
    /// its own.
    Hoisted,
    /// The `event` object of a one-pass HEC read, written at the root.
    Event,
    /// The `fields` object of a one-pass HEC read, written at the root.
    Fields,
    /// A beats event's `@metadata`.
    Meta,
}

impl Keys {
    /// Whether the object's keys are written at the root, with no prefix.
    const fn at_root(self) -> bool {
        matches!(self, Self::Hoisted | Self::Event | Self::Fields)
    }
}

/// The input a read hands on as its body.
#[derive(Debug)]
enum Body {
    /// A range of the record.
    Span(Range<usize>),
    /// Bytes unescaped from a string, so no range of the record holds them.
    Owned(Vec<u8>),
}

/// What a read carries out of a walk.
#[derive(Debug, Default)]
struct Held<'de> {
    /// The names a two-walk HEC read has written at the root, which no later
    /// walk writes again.
    taken: BTreeSet<Cow<'de, str>>,
    /// The `message` the event wrote as a string or number, as the body it
    /// hands on.
    body: Option<Body>,
    /// Whether a one-pass HEC read met a record whose names it can't settle,
    /// and wrote nothing.
    slow: bool,
}

/// The NDJSON parser, registered as `ndjson`.
#[derive(Debug, Clone)]
pub struct Ndjson {
    signature: Signature,
    arrays: Arrays,
    objects: Objects,
    nulls: Nulls,
    /// What the root must hold, and how its keys are written.
    dialect: Dialect,
}

/// An NDJSON parser's settings, as a chain's `settings` holds them:
///
/// ```yaml
/// ndjson:events:
///   arrays: json
///   objects: json
///   nulls: keep
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct NdjsonConfig {
    /// How arrays are written. Default `each`.
    pub arrays: Arrays,
    /// How objects below the root are written. Default `flatten`.
    pub objects: Objects,
    /// How `null` values are written. Default `skip`.
    pub nulls: Nulls,
}

/// How a record's arrays are written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Arrays {
    /// Two or more scalars, or objects [`Objects::Json`] writes whole, each
    /// under the array's key. Any other array, with an array or a `null` in
    /// it, an object [`Objects::Flatten`] would flatten, or fewer than two
    /// elements, as [`Arrays::Json`] writes it.
    #[default]
    Each,
    /// The whole array as one [`Hint::Json`] field: its text as the record
    /// writes it, for a store that keeps an array in one column.
    Json,
    /// As [`Arrays::Json`], with the text as `serde_json` writes the parsed
    /// array: no whitespace, its number and escape forms, and object keys in
    /// its map's order. Each array is parsed again and copied.
    JsonCompact,
}

/// How a record's objects below the root are written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Objects {
    /// Each key under the object's key, joined with `.`.
    #[default]
    Flatten,
    /// The whole object as one [`Hint::Json`] field: its text as the record
    /// writes it, for a store that keeps an object in one column. An empty
    /// object is written too.
    Json,
    /// As [`Objects::Json`], with the text as `serde_json` writes the parsed
    /// object: no whitespace, its number and escape forms, and keys in its
    /// map's order. Each object is parsed again and copied.
    JsonCompact,
}

/// How a record's `null` values are written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Nulls {
    /// A `null` writes nothing.
    #[default]
    Skip,
    /// A `null` writes the field `null` as [`Hint::Json`].
    Keep,
}

impl Default for Ndjson {
    fn default() -> Self {
        Self::new()
    }
}

impl Ndjson {
    /// An NDJSON parser.
    ///
    /// # Panics
    ///
    /// Never: the signature's literal is fixed and non-empty.
    #[must_use]
    pub fn new() -> Self {
        let signature = Signature::builder()
            .anchored(["{", "\u{feff}{"])
            .specificity(Specificity::Generic)
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: `{{` is a non-empty literal"));
        Self {
            signature,
            arrays: Arrays::Each,
            objects: Objects::Flatten,
            nulls: Nulls::Skip,
            dialect: Dialect::Plain,
        }
    }

    /// A reader of GELF messages, which [`crate::sub::formats::format::gelf::Gelf`] drives
    /// through [`Ndjson::read_dialect`]. `host_required` asks for the `host`
    /// GELF 1.1 makes mandatory.
    #[cfg(feature = "format-gelf")]
    pub(super) fn gelf(host_required: bool) -> Self {
        Self {
            dialect: Dialect::Gelf { host_required },
            ..Self::new()
        }
    }

    /// A reader of Splunk HEC events, which [`crate::sub::formats::format::hec::Hec`]
    /// drives through [`Ndjson::read_dialect`]. `lenient` takes any object
    /// with an `event`, and reads past a key outside the envelope.
    #[cfg(feature = "format-hec")]
    pub(super) fn hec(lenient: bool) -> Self {
        Self {
            dialect: Dialect::Hec { lenient },
            ..Self::new()
        }
    }

    /// A reader of Beats events, which [`crate::sub::formats::format::beats::Beats`]
    /// drives through [`Ndjson::read_dialect`].
    #[cfg(feature = "format-beats")]
    pub(super) fn beats() -> Self {
        Self {
            dialect: Dialect::Beats,
            ..Self::new()
        }
    }

    /// The parser `config` describes.
    #[must_use]
    pub fn from_config(config: &NdjsonConfig) -> Self {
        Self::new()
            .arrays(config.arrays)
            .objects(config.objects)
            .nulls(config.nulls)
    }

    /// How arrays are written. [`Arrays::Each`] by default.
    #[must_use]
    pub const fn arrays(mut self, arrays: Arrays) -> Self {
        self.arrays = arrays;
        self
    }

    /// How objects below the root are written. [`Objects::Flatten`] by default.
    #[must_use]
    pub const fn objects(mut self, objects: Objects) -> Self {
        self.objects = objects;
        self
    }

    /// How `null` values are written. [`Nulls::Skip`] by default.
    #[must_use]
    pub const fn nulls(mut self, nulls: Nulls) -> Self {
        self.nulls = nulls;
        self
    }
}

/// Why the walk stopped, when the JSON library isn't the one that said so.
#[derive(Debug, Clone, Copy)]
enum Fail {
    /// Nested past [`MAX_DEPTH`].
    Depth,
    /// The names written passed the record's budget.
    Names,
    /// The cursor and the JSON library disagree about the record's structure.
    Desync,
    /// A one-pass HEC read met names it can't settle without the whole event.
    Slow,
}

/// What the array being read has met in its own elements.
#[derive(Debug, Clone, Copy, Default)]
struct Elements {
    /// An element came after a `,`, so the array holds two or more.
    several: bool,
    /// An element the array can't be written element by element with.
    stopped: bool,
    /// An element is an object.
    object: bool,
}

/// One record's walk: the sink, and a cursor that shadows the JSON library
/// through the record so number text and literals can be borrowed from it.
struct Cx<'s, 'de, const DIALECT: bool> {
    out: &'s mut dyn FieldSink<'de>,
    input: &'de [u8],
    pos: usize,
    fail: Option<Fail>,
    mark: SinkMark,
    /// Bytes of the prefixes this walk has pushed.
    prefix: usize,
    /// Name bytes written so far against what the record may write.
    names: NameBudget,
    arrays: Arrays,
    objects: Objects,
    nulls: Nulls,
    /// Open arrays and objects written whole, inside which nothing is written.
    quiet: u8,
    /// What the innermost open array has met in its elements.
    elements: Elements,
    /// What this walk writes, and which keys of the root it notes.
    walk: Walk,
    /// The keys of the dialect the walk has named.
    seen: u8,
    /// What a one-pass HEC read has written at the root.
    wrote: u8,
    /// Whether the root key being read is the first `host`, the one a
    /// consumer's lookup finds.
    first_host: bool,
    /// Whether the key being read holds `quiet` up for its value alone.
    muted: bool,
    /// What a dialect read keeps from one walk to the next, none for a plain one.
    held: Option<&'s mut Held<'de>>,
}

impl<'s, 'de, const DIALECT: bool> Cx<'s, 'de, DIALECT> {
    fn new(
        input: &'de [u8],
        out: &'s mut dyn FieldSink<'de>,
        how: &Ndjson,
        walk: Walk,
        held: Option<&'s mut Held<'de>>,
    ) -> Self {
        let mark = out.mark();
        Self {
            out,
            input,
            pos: 0,
            fail: None,
            mark,
            prefix: 0,
            names: NameBudget::new(input.len()),
            arrays: how.arrays,
            objects: how.objects,
            nulls: how.nulls,
            quiet: 0,
            elements: Elements::default(),
            walk,
            seen: 0,
            wrote: 0,
            first_host: false,
            muted: false,
            held,
        }
    }

    /// What a dialect walk keeps from one walk to the next.
    fn held(&mut self) -> &mut Held<'de> {
        self.held
            .as_deref_mut()
            .unwrap_or_else(|| unreachable!("invariant: a dialect walk is given its state"))
    }

    /// A key of the object `keys` names, as a dialect walk reads it. The walk
    /// stops when the key leaves a name it can't settle.
    fn dialect_key<E: Error>(
        &mut self,
        keys: Keys,
        name: Cow<'de, str>,
    ) -> Result<Cow<'de, str>, E> {
        let name = match keys {
            Keys::Plain => name,
            Keys::Root => self.root_key(name),
            Keys::Hoisted => self.hoisted_key(name),
            Keys::Event => self.event_key(name),
            Keys::Fields => self.fields_key(name),
            Keys::Meta => {
                self.meta_key(&name);
                name
            }
        };
        if keys != Keys::Plain && self.fail.is_some() {
            return Err(self.stop(Fail::Slow));
        }
        Ok(name)
    }

    /// A root key as the walk writes it. Every dialect notes the keys it
    /// confirms by, and a HEC walk holds `quiet` up over the keys it leaves to
    /// the other walk. A GELF message loses the `_` of an additional field
    /// unless the rest is one of GELF's own names.
    fn root_key(&mut self, name: Cow<'de, str>) -> Cow<'de, str> {
        match self.walk {
            Walk::Plain | Walk::Beats => name,
            Walk::Gelf => self.gelf_key(name),
            Walk::Hec | Walk::HecEvent | Walk::HecRest => self.hec_key(name),
        }
    }

    /// Which keys the root's walk watches as it reads them.
    const fn root_keys(&self) -> Keys {
        match self.walk {
            Walk::Plain | Walk::Beats => Keys::Plain,
            _ => Keys::Root,
        }
    }

    /// Hold `quiet` up until [`Cx::unmute`], so the value of the key being read
    /// writes nothing.
    const fn mute(&mut self) {
        self.quiet += 1;
        self.muted = true;
    }

    /// Let the next value write again, when the key before it held `quiet` up.
    const fn unmute(&mut self) {
        if self.muted {
            self.quiet -= 1;
            self.muted = false;
        }
    }

    /// Note an element the array holding it can't be written element by
    /// element with, and write nothing after it. The array takes back what its
    /// earlier elements wrote when it ends.
    const fn stop_array(&mut self) {
        if self.quiet == 0 {
            self.quiet += 1;
            self.elements.stopped = true;
        }
    }

    /// Note a HEC root key and mute its value when it isn't written. A one-pass
    /// read writes the first of a metadata name unless the event or `fields`
    /// took it. The event walk of a two-walk read writes `event` alone, and
    /// the other walk the envelope's keys, each while no earlier name has
    /// taken it.
    fn hec_key(&mut self, name: Cow<'de, str>) -> Cow<'de, str> {
        let bit = hec_bit(&name);
        let again = self.seen & bit != 0;
        self.seen |= bit;
        let writes = match (self.walk, bit) {
            (Walk::Hec, HEC_EVENT) => {
                if again {
                    self.fail.get_or_insert(Fail::Slow);
                }
                true
            }
            (Walk::Hec, HEC_FIELDS) => true,
            (Walk::Hec, HEC_FOREIGN) => false,
            (Walk::Hec, metadata) => {
                let free = self.wrote & metadata == 0;
                self.wrote |= metadata;
                free
            }
            (Walk::HecEvent, bit) => bit == HEC_EVENT,
            (_, HEC_EVENT | HEC_FOREIGN) => false,
            (_, HEC_FIELDS) => true,
            (_, _) => self.held().taken.insert(name.clone()),
        };
        if !writes {
            self.mute();
        }
        name
    }

    /// A key of the `event` object in a one-pass read. The event's names win
    /// over the envelope's, so one that an earlier key wrote can't be settled
    /// here.
    fn event_key(&mut self, name: Cow<'de, str>) -> Cow<'de, str> {
        let bit = tracked(&name);
        let taken = if bit == 0 {
            self.wrote & WROTE_FIELDS_KEY != 0
        } else {
            self.wrote & bit != 0
        };
        if taken {
            self.fail.get_or_insert(Fail::Slow);
        }
        self.wrote |= bit | WROTE_EVENT_KEY;
        name
    }

    /// A key of the `fields` object in a one-pass read. One that the event
    /// or an earlier key wrote is dropped. A name the walk doesn't track can
    /// only be checked against an event that is a scalar or hasn't come.
    fn fields_key(&mut self, name: Cow<'de, str>) -> Cow<'de, str> {
        let bit = tracked(&name);
        if bit != 0 {
            if self.wrote & bit != 0 {
                self.mute();
            }
            self.wrote |= bit;
        } else if self.wrote & WROTE_EVENT_KEY != 0 {
            self.fail.get_or_insert(Fail::Slow);
        } else if self.seen & HEC_EVENT == 0 {
            self.wrote |= WROTE_FIELDS_KEY;
        }
        name
    }

    /// A key of an object a two-walk read writes at the root: the event's names
    /// are taken in the event walk, and the other walk drops the value of one
    /// that is.
    fn hoisted_key(&mut self, name: Cow<'de, str>) -> Cow<'de, str> {
        let fresh = self.held().taken.insert(name.clone());
        if self.walk == Walk::HecRest && !fresh {
            self.mute();
        }
        name
    }

    /// A key of a beats event's `@metadata`.
    fn meta_key(&mut self, name: &str) {
        if name == "beat" {
            self.seen |= SEEN_BEAT;
        }
    }

    /// Which keys the object under `key` has the walk watch, for an object
    /// that isn't the root.
    fn nested_keys(&self, key: &str, lead: Lead, depth: u8) -> Keys {
        if lead != Lead::Colon || depth != 1 {
            return Keys::Plain;
        }
        match (self.walk, key) {
            (Walk::Hec, "event") => Keys::Event,
            (Walk::Hec, "fields") => Keys::Fields,
            (Walk::HecEvent, "event") | (Walk::HecRest, "fields") => Keys::Hoisted,
            (Walk::Beats, "@metadata") => Keys::Meta,
            _ => Keys::Plain,
        }
    }

    /// Whether the string or number under the root key `key` is the body the
    /// read hands on, written as `message`: a HEC `event` of either kind, and a
    /// beats `message` that is a string.
    fn hands_on(&self, key: &str, number: bool) -> bool {
        match self.walk {
            Walk::Hec | Walk::HecEvent => key == "event",
            Walk::Beats => !number && key == "message",
            _ => false,
        }
    }

    /// Write the root scalar that is the read's body as `message`, and keep
    /// where the body is.
    fn write_body<E: Error>(&mut self, value: FieldValue<'de>, body: Body) -> Result<(), E> {
        if self.quiet > 0 {
            return Ok(());
        }
        if self.walk == Walk::Hec {
            if self.wrote & WROTE_MESSAGE != 0 {
                return Err(self.stop(Fail::Slow));
            }
            self.wrote |= WROTE_MESSAGE;
        }
        if !self.names.charge(self.prefix + "message".len()) {
            return Err(self.stop(Fail::Names));
        }
        self.out.body_field("message", value);
        if self.walk == Walk::HecEvent {
            self.held().taken.insert(Cow::Borrowed("message"));
        }
        self.held().body.get_or_insert(body);
        Ok(())
    }

    /// A GELF root key: note `version`, `short_message` and `host`, and drop
    /// the `_` of an additional field unless the rest is one of GELF's own
    /// names.
    fn gelf_key(&mut self, name: Cow<'de, str>) -> Cow<'de, str> {
        self.first_host = false;
        match &*name {
            "version" => self.seen |= SEEN_VERSION,
            "short_message" => self.seen |= SEEN_SHORT_MESSAGE,
            "host" => {
                self.first_host = self.seen & SEEN_HOST_KEY == 0;
                self.seen |= SEEN_HOST_KEY;
            }
            _ => {}
        }
        let keeps = name
            .strip_prefix('_')
            .is_none_or(|rest| rest.is_empty() || GELF_FIELDS.contains(&rest));
        if keeps {
            return name;
        }
        match name {
            Cow::Borrowed(text) => Cow::Borrowed(&text[1..]),
            Cow::Owned(mut text) => {
                text.remove(0);
                Cow::Owned(text)
            }
        }
    }

    /// A string at the root's first `host` key, which a GELF message needs
    /// when its reader asks for one. A later `host` doesn't count, because a
    /// lookup finds the first.
    const fn note_host(&mut self) {
        if matches!(self.walk, Walk::Gelf) && self.quiet == 0 && self.first_host {
            self.seen |= SEEN_HOST;
        }
    }

    /// Whether a field under `key` is written: not while quiet, and never
    /// past the record's name budget.
    fn admit<E: Error>(&mut self, key: &str) -> Result<bool, E> {
        if self.quiet > 0 {
            return Ok(false);
        }
        if !self.names.charge(self.prefix + key.len()) {
            return Err(self.stop(Fail::Names));
        }
        Ok(true)
    }

    /// Write one field, unless its name takes the record past its budget.
    /// The check is spelled out here: through [`Self::admit`] this call costs
    /// 17 more instructions a field.
    fn write<E: Error>(&mut self, key: &str, value: FieldValue<'de>) -> Result<(), E> {
        if self.quiet > 0 {
            return Ok(());
        }
        if !self.names.charge(self.prefix + key.len()) {
            return Err(self.stop(Fail::Names));
        }
        self.out.field(key, value);
        Ok(())
    }

    /// [`Self::write`] of text that lives for this call alone, which the sink
    /// copies.
    fn write_copy<E: Error>(&mut self, key: &str, text: &str) -> Result<(), E> {
        if self.admit(key)? {
            self.out.field_copy(key, text.as_bytes(), Hint::Text);
        }
        Ok(())
    }

    /// Write a container's `text` whole as one [`Hint::Json`] field, rewritten
    /// by `serde_json` when `compacted`.
    fn write_whole<E: Error>(
        &mut self,
        key: &str,
        text: &'de [u8],
        compacted: bool,
    ) -> Result<(), E> {
        if !compacted {
            return self.write(key, FieldValue::borrowed(text, Hint::Json));
        }
        let Some(value) = reread(text) else {
            return Err(self.stop(Fail::Desync));
        };
        if self.admit(key)? {
            let mut written = Ok(());
            self.out
                .field_with(key, Hint::Json, text.len(), &mut |buf| {
                    written = serde_json::to_writer(buf, &value);
                });
            if written.is_err() {
                return Err(self.stop(Fail::Desync));
            }
        }
        Ok(())
    }

    /// The next byte after any whitespace, with the cursor left on it.
    fn peek(&mut self) -> Option<u8> {
        // Whitespace is at most a space, so a larger byte is the answer at once.
        if let Some(&byte) = self.input.get(self.pos)
            && byte > b' '
        {
            return Some(byte);
        }
        while self.input.get(self.pos).copied().is_some_and(json_space) {
            self.pos += 1;
        }
        self.input.get(self.pos).copied()
    }

    /// Step past `byte` when it is next.
    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.pos += usize::from(found);
        found
    }

    /// Step past the string that opens at the cursor, by scanning for its
    /// closing quote: the way past a string the JSON library had to unescape.
    fn escaped(&mut self) -> bool {
        if self.peek() != Some(b'"') {
            return false;
        }
        let mut i = self.pos + 1;
        loop {
            let Some(j) = self
                .input
                .get(i..)
                .and_then(|rest| memchr2(b'"', b'\\', rest))
            else {
                return false;
            };
            if self.input[i + j] == b'"' {
                self.pos = i + j + 1;
                return true;
            }
            i += j + 2;
        }
    }

    /// Step past a string the JSON library borrowed from the record, which
    /// must be the bytes between the quotes at the cursor.
    fn borrowed(&mut self, s: &str) -> bool {
        if self.peek() != Some(b'"') {
            return false;
        }
        let start = self.pos + 1;
        let end = start + s.len();
        let fits = self.input.get(end) == Some(&b'"')
            && (s.is_empty() || self.input[start..end].as_ptr() == s.as_ptr());
        if fits {
            self.pos = end + 1;
        }
        fits
    }

    /// Step past the number at the cursor, which the JSON library has just
    /// validated, returning its text. `None` unless a value can end there.
    fn number(&mut self) -> Option<(&'de [u8], Hint)> {
        let start = self.pos;
        let mut hint = Hint::Int;
        loop {
            match self.input.get(self.pos) {
                Some(b'0'..=b'9' | b'+' | b'-') => {}
                Some(b'.' | b'e' | b'E') => hint = Hint::Float,
                Some(b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}') | None => break,
                Some(_) => return None,
            }
            self.pos += 1;
        }
        Some((&self.input[start..self.pos], hint))
    }

    /// Step past `text` when it is next, returning it as input bytes.
    fn literal(&mut self, text: &[u8]) -> Option<&'de [u8]> {
        self.peek();
        let found = self.input.get(self.pos..self.pos + text.len())?;
        (found == text).then(|| {
            self.pos += text.len();
            found
        })
    }

    /// Record why the walk stops and build the error that unwinds it.
    #[cold]
    fn stop<E: Error>(&mut self, why: Fail) -> E {
        self.fail.get_or_insert(why);
        E::custom("the record can't be read as fields")
    }

    /// The walk's outcome, with the sink rolled back when it failed. `walked`
    /// carries the JSON library's error offset.
    fn finish(mut self, walked: Result<(), usize>) -> Result<(), ParseError> {
        if DIALECT && matches!(self.fail, Some(Fail::Slow)) {
            self.out.rollback(self.mark);
            self.held().slow = true;
            return Ok(());
        }
        let offset = match (self.fail, walked) {
            (Some(limit @ (Fail::Depth | Fail::Names)), _) => {
                self.out.rollback(self.mark);
                return Err(ParseError::Limit {
                    what: match limit {
                        Fail::Depth => TOO_DEEP,
                        _ => "JSON field names longer in total than the record allows",
                    },
                });
            }
            (None, Ok(())) if self.peek().is_none() => return Ok(()),
            (None, Err(offset)) => offset,
            (Some(Fail::Desync | Fail::Slow), _) | (None, Ok(())) => self.pos,
        };
        self.out.rollback(self.mark);
        Err(ParseError::Malformed {
            offset: offset.min(self.input.len()),
            reason: "JSON that doesn't parse",
        })
    }
}

/// Run `body` with later fields under `key.`, whatever `body` returns.
fn nested<'s, 'de, const DIALECT: bool, R>(
    cx: &mut Cx<'s, 'de, DIALECT>,
    key: &str,
    body: impl FnOnce(&mut Cx<'s, 'de, DIALECT>) -> R,
) -> R {
    if cx.quiet > 0 {
        return body(cx);
    }
    cx.out.push_scope(key, Scope::First);
    cx.prefix += key.len() + 1;
    let result = body(cx);
    cx.prefix -= key.len() + 1;
    cx.out.pop_scope();
    result
}

/// What the cursor steps past before a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lead {
    /// Nothing: the record's root.
    Top,
    /// The `:` after a key.
    Colon,
    /// The `,` before every array element but the first.
    Element,
}

/// One value, written under `key`, a name part.
struct Val<'c, 's, 'de, const DIALECT: bool> {
    cx: &'c mut Cx<'s, 'de, DIALECT>,
    key: &'c str,
    lead: Lead,
    /// Containers already open around this value.
    depth: u8,
}

impl<'de, const DIALECT: bool> DeserializeSeed<'de> for Val<'_, '_, 'de, DIALECT> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(mut self, d: D) -> Result<(), D::Error> {
        match self.lead {
            Lead::Top => {}
            Lead::Colon => {
                if !self.cx.eat(b':') {
                    return Err(self.cx.stop(Fail::Desync));
                }
            }
            Lead::Element => {
                let comma = self.cx.eat(b',');
                self.cx.elements.several |= comma;
            }
        }
        if !matches!(self.cx.peek(), Some(b'-' | b'0'..=b'9')) {
            return d.deserialize_any(self);
        }
        // Validated but never converted: a typed number is rejected when it
        // overflows, and loses its spelling when it doesn't.
        IgnoredAny::deserialize(d)?;
        let Some((text, hint)) = self.cx.number() else {
            return Err(self.cx.stop(Fail::Desync));
        };
        let value = FieldValue::borrowed(text, hint);
        self.put(value, true, |cx| Body::Span(cx.pos - text.len()..cx.pos))
    }
}

impl<'de, const DIALECT: bool> Val<'_, '_, 'de, DIALECT> {
    /// Note `s` when it is the root's `host`, a string with something in it:
    /// not an array's element, and not under another key.
    fn host(&mut self, s: &str) {
        if DIALECT
            && self.lead == Lead::Colon
            && self.depth == 1
            && self.key == "host"
            && !s.is_empty()
        {
            self.cx.note_host();
        }
    }

    /// Whether the scalar under the value's key is the body the read hands on,
    /// which the root's `event` or `message` can be.
    fn is_body(&self, number: bool) -> bool {
        DIALECT && self.lead == Lead::Colon && self.depth == 1 && self.cx.hands_on(self.key, number)
    }

    /// Write a scalar under the value's key, or as the body the read hands
    /// on when it is the root's `event` or `message` that says so. `body`
    /// says where the scalar is, and is called only then.
    fn put<E: Error>(
        &mut self,
        value: FieldValue<'de>,
        number: bool,
        body: impl FnOnce(&Cx<'_, 'de, DIALECT>) -> Body,
    ) -> Result<(), E> {
        if self.is_body(number) {
            let body = body(self.cx);
            return self.cx.write_body(value, body);
        }
        self.cx.write(self.key, value)
    }
}

impl<'s, 'de, const DIALECT: bool> Visitor<'de> for Val<'_, 's, 'de, DIALECT> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_borrowed_str<E: Error>(mut self, s: &'de str) -> Result<(), E> {
        if !self.cx.borrowed(s) {
            return Err(self.cx.stop(Fail::Desync));
        }
        self.host(s);
        let value = FieldValue::borrowed(s.as_bytes(), Hint::Text);
        self.put(value, false, |cx| {
            Body::Span(cx.pos - 1 - s.len()..cx.pos - 1)
        })
    }

    fn visit_str<E: Error>(mut self, s: &str) -> Result<(), E> {
        if !self.cx.escaped() {
            return Err(self.cx.stop(Fail::Desync));
        }
        self.host(s);
        if !self.is_body(false) {
            return self.cx.write_copy(self.key, s);
        }
        let value = FieldValue::owned(s.as_bytes().to_vec(), Hint::Text);
        self.put(value, false, |_| Body::Owned(s.as_bytes().to_vec()))
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<(), E> {
        let text: &[u8] = if v { b"true" } else { b"false" };
        let Some(found) = self.cx.literal(text) else {
            return Err(self.cx.stop(Fail::Desync));
        };
        self.cx
            .write(self.key, FieldValue::borrowed(found, Hint::Bool))
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        if self.lead == Lead::Element {
            self.cx.stop_array();
        }
        match self.cx.literal(b"null") {
            Some(found) if self.cx.nulls == Nulls::Keep => self
                .cx
                .write(self.key, FieldValue::borrowed(found, Hint::Json)),
            Some(_) => Ok(()),
            None => Err(self.cx.stop(Fail::Desync)),
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Self {
            cx,
            key,
            lead,
            depth,
        } = self;
        if depth == MAX_DEPTH {
            return Err(cx.stop(Fail::Depth));
        }
        if lead == Lead::Element {
            cx.elements.object = true;
            if cx.objects == Objects::Flatten {
                cx.stop_array();
            }
        }
        let below = lead != Lead::Top && cx.quiet == 0;
        let keys = if !DIALECT {
            Keys::Plain
        } else if lead == Lead::Top {
            cx.root_keys()
        } else {
            cx.nested_keys(key, lead, depth)
        };
        let start = cx.peek().map(|_| cx.pos);
        if !cx.eat(b'{') {
            return Err(cx.stop(Fail::Desync));
        }
        let whole = below && cx.objects != Objects::Flatten;
        let opened = cx.pos;
        cx.quiet += u8::from(whole);
        let mut entries = |cx: &mut Cx<'s, 'de, DIALECT>| -> Result<(), A::Error> {
            while let Some(name) = map.next_key_seed(KeySeed { cx: &mut *cx })? {
                let name = if DIALECT {
                    cx.dialect_key(keys, name)?
                } else {
                    name
                };
                let name = key_part(name);
                map.next_value_seed(Val {
                    cx: &mut *cx,
                    key: &name,
                    lead: Lead::Colon,
                    depth: depth + 1,
                })?;
                if DIALECT && keys != Keys::Plain {
                    cx.unmute();
                }
            }
            Ok(())
        };
        let walked = if lead == Lead::Top || (DIALECT && keys.at_root()) {
            entries(cx)
        } else {
            nested(cx, key, entries)
        };
        cx.quiet -= u8::from(whole);
        walked?;
        // An empty object is written whole too, since it has no key to flatten.
        let empty = below && cx.pos == opened;
        if !cx.eat(b'}') {
            return Err(cx.stop(Fail::Desync));
        }
        match start {
            Some(start) if whole || empty => {
                let text = &cx.input[start..cx.pos];
                cx.write_whole(key, text, cx.objects == Objects::JsonCompact)
            }
            _ => Ok(()),
        }
    }

    /// With [`Arrays::Each`], two or more scalars, or objects [`Objects::Json`]
    /// writes whole, are written element by element, as a list under `key`.
    /// Any other array is written whole, as [`Arrays::Json`] writes it, since
    /// names alone can't keep its elements apart: the fields its elements
    /// wrote are taken back when it ends.
    // Out of line, so the array's state stays out of the frame every value is read in.
    #[inline(never)]
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Self {
            cx,
            key,
            lead,
            depth,
        } = self;
        if depth == MAX_DEPTH {
            return Err(cx.stop(Fail::Depth));
        }
        if lead == Lead::Element {
            cx.stop_array();
        }
        let as_json = cx.arrays != Arrays::Each && cx.quiet == 0;
        let start = cx.peek().map(|_| cx.pos);
        if !cx.eat(b'[') {
            return Err(cx.stop(Fail::Desync));
        }
        cx.quiet += u8::from(as_json);
        // Where the fields of the elements start, while they may be written one by one.
        let list = (cx.quiet == 0).then(|| (cx.out.mark(), cx.names));
        let outer = std::mem::take(&mut cx.elements);
        let walked: Result<(), A::Error> = (|| {
            while seq
                .next_element_seed(Val {
                    cx: &mut *cx,
                    key,
                    lead: Lead::Element,
                    depth: depth + 1,
                })?
                .is_some()
            {}
            Ok(())
        })();
        let met = std::mem::replace(&mut cx.elements, outer);
        cx.quiet -= u8::from(as_json || met.stopped);
        walked?;
        if !cx.eat(b']') {
            return Err(cx.stop(Fail::Desync));
        }
        let taken_back = list.filter(|_| met.stopped || !met.several);
        if let Some((mark, names)) = taken_back {
            cx.out.rollback(mark);
            cx.names = names;
        }
        match start {
            Some(start) if as_json || taken_back.is_some() => {
                let text = &cx.input[start..cx.pos];
                // An array with an object in it is compacted as
                // `Objects::JsonCompact` compacts its objects.
                let compacted = cx.arrays == Arrays::JsonCompact
                    || (met.object
                        && cx.arrays == Arrays::Each
                        && cx.objects == Objects::JsonCompact);
                cx.write_whole(key, text, compacted)
            }
            _ => Ok(()),
        }
    }
}

/// `text` read by the JSON library the parser reads records with, to be written
/// again by `serde_json`.
fn reread(text: &[u8]) -> Option<serde_json::Value> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let value: serde_json::Value = sonic_rs::from_slice(text).ok()?;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let value: serde_json::Value = serde_json::from_slice(text).ok()?;
    Some(value)
}

/// An object key, borrowed when it holds no escape.
struct KeySeed<'c, 's, 'de, const DIALECT: bool> {
    cx: &'c mut Cx<'s, 'de, DIALECT>,
}

impl<'de, const DIALECT: bool> DeserializeSeed<'de> for KeySeed<'_, '_, 'de, DIALECT> {
    type Value = Cow<'de, str>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.cx.eat(b',');
        d.deserialize_str(self)
    }
}

impl<'de, const DIALECT: bool> Visitor<'de> for KeySeed<'_, '_, 'de, DIALECT> {
    type Value = Cow<'de, str>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }

    fn visit_borrowed_str<E: Error>(self, s: &'de str) -> Result<Self::Value, E> {
        if self.cx.borrowed(s) {
            Ok(Cow::Borrowed(s))
        } else {
            Err(self.cx.stop(Fail::Desync))
        }
    }

    fn visit_str<E: Error>(self, s: &str) -> Result<Self::Value, E> {
        if self.cx.escaped() {
            Ok(Cow::Owned(s.to_owned()))
        } else {
            Err(self.cx.stop(Fail::Desync))
        }
    }
}

/// The root seed for a record's walk.
const fn root<'c, 's, 'de, const DIALECT: bool>(
    cx: &'c mut Cx<'s, 'de, DIALECT>,
) -> Val<'c, 's, 'de, DIALECT> {
    Val {
        cx,
        key: "",
        lead: Lead::Top,
        depth: 0,
    }
}

/// Walk `record` on sonic-rs as `how` reads it, returning which keys of its
/// dialect it held. A plain reader's walk has no dialect to note.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn parse_sonic<'a>(
    record: &'a [u8],
    out: &mut dyn FieldSink<'a>,
    how: &Ndjson,
) -> Result<u8, ParseError> {
    if how.dialect == Dialect::Plain {
        walk_sonic::<false>(record, out, how, Walk::Plain, None)
    } else {
        let walk = how.dialect.first_walk();
        walk_sonic::<true>(record, out, how, walk, Some(&mut Held::default()))
    }
}

/// Walk `record` on sonic-rs as `walk` says, returning which keys of its
/// dialect it held. `DIALECT` is whether the walk is a dialect's, which is the only
/// walk that notes keys and keeps state.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn walk_sonic<'a, const DIALECT: bool>(
    record: &'a [u8],
    out: &mut dyn FieldSink<'a>,
    how: &Ndjson,
    walk: Walk,
    held: Option<&mut Held<'a>>,
) -> Result<u8, ParseError> {
    let mut cx: Cx<'_, '_, DIALECT> = Cx::new(record, out, how, walk, held);
    let mut de = sonic_rs::Deserializer::from_slice(record);
    let walked = root(&mut cx)
        .deserialize(&mut de)
        .and_then(|()| de.end())
        .map_err(|e| e.offset());
    let seen = cx.seen;
    cx.finish(walked).map(|()| seen)
}

/// Walk `record` on `serde_json` as `how` reads it, returning which keys of
/// its dialect it held.
#[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
fn parse_serde<'a>(
    record: &'a [u8],
    out: &mut dyn FieldSink<'a>,
    how: &Ndjson,
) -> Result<u8, ParseError> {
    if how.dialect == Dialect::Plain {
        walk_serde::<false>(record, out, how, Walk::Plain, None)
    } else {
        let walk = how.dialect.first_walk();
        walk_serde::<true>(record, out, how, walk, Some(&mut Held::default()))
    }
}

/// Walk `record` on `serde_json` as `walk` says, returning which keys of its
/// dialect it held. `DIALECT` is whether the walk is a dialect's.
#[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
fn walk_serde<'a, const DIALECT: bool>(
    record: &'a [u8],
    out: &mut dyn FieldSink<'a>,
    how: &Ndjson,
    walk: Walk,
    held: Option<&mut Held<'a>>,
) -> Result<u8, ParseError> {
    let mut cx: Cx<'_, '_, DIALECT> = Cx::new(record, out, how, walk, held);
    let mut de = serde_json::Deserializer::from_slice(record);
    let walked = root(&mut cx)
        .deserialize(&mut de)
        .and_then(|()| de.end())
        .map_err(|e| {
            // serde_json counts lines and columns from 1, and gives 0 for neither.
            let line_start = match e.line() {
                0 | 1 => 0,
                n => memchr::memchr_iter(b'\n', record)
                    .nth(n - 2)
                    .map_or(0, |i| i + 1),
            };
            line_start + e.column().saturating_sub(1)
        });
    let seen = cx.seen;
    cx.finish(walked).map(|()| seen)
}

/// Walk `record` as a dialect reads it, on the JSON library this target reads
/// records with.
#[allow(dead_code, reason = "a build with no dialect reads a record this way")]
fn walk_dialect<'a>(
    record: &'a [u8],
    out: &mut dyn FieldSink<'a>,
    how: &Ndjson,
    walk: Walk,
    held: &mut Held<'a>,
) -> Result<u8, ParseError> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    return walk_sonic::<true>(record, out, how, walk, Some(held));
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return walk_serde::<true>(record, out, how, walk, Some(held));
}

impl Parser for Ndjson {
    fn name(&self) -> &'static str {
        "ndjson"
    }

    /// The stock settings: arrays element by element, objects flattened,
    /// nulls skipped.
    fn is_stock(&self) -> bool {
        self.arrays == Arrays::Each
            && self.objects == Objects::Flatten
            && self.nulls == Nulls::Skip
            && self.dialect == Dialect::Plain
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn hands_on_body(&self) -> bool {
        false
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        past_bom(input, |record| self.read(record, out))
    }
}

use crate::sub::core::UTF8_BOM as BOM;

/// `read` over `input` without a UTF-8 byte order mark, which isn't JSON and a
/// Windows tool often writes before a stream's first record. The offsets and
/// the body span it gives are `input`'s.
fn past_bom<'a>(
    input: &'a [u8],
    read: impl FnOnce(&'a [u8]) -> Result<Parsed, ParseError>,
) -> Result<Parsed, ParseError> {
    let mark = if input.starts_with(BOM) { BOM.len() } else { 0 };
    match read(&input[mark..]) {
        Ok(Parsed::Body { span, format }) => Ok(Parsed::Body {
            span: span.start + mark..span.end + mark,
            format,
        }),
        Err(ParseError::Malformed { offset, reason }) => Err(ParseError::Malformed {
            offset: offset + mark,
            reason,
        }),
        Err(ParseError::Incomplete { len }) => Err(ParseError::Incomplete { len: len + mark }),
        other => other,
    }
}

/// Whether `record`, an object opened at its first byte, never closes and
/// can't pass a limit the walk would report first. A record cut short stops
/// here, before the walk writes fields it then takes back and the JSON library
/// builds its error. A limit beats a cut, so a record that might pass one is
/// walked, and so is one whose root closes, as the walk finds where it
/// breaks.
fn cut_short(record: &[u8]) -> bool {
    let last = record.iter().rev().find(|&&b| !json_space(b));
    last != Some(&b'}') && never_closes(record)
}

/// Whether the root of `record` never closes, read by its brackets and
/// quotes as the JSON library reads them, with no container past the nesting
/// bound and too few values to pass the name budget. A field follows a `:`,
/// `,` or `[`, counted in strings too, and its name writes each key above it
/// in at most 3 times its bytes, an escaped line end as `\u000a`, and 5 more.
fn never_closes(record: &[u8]) -> bool {
    let len = record.len().max(1);
    let name = 3 * len + 5 * (usize::from(MAX_DEPTH) + 1);
    let fields = NameBudget::new(len).max / name;
    brackets(record) == Brackets::Open
        && (len / 2 < fields || count(record, |b| matches!(b, b':' | b',' | b'[')) <= fields)
}

/// `record`'s brackets outside strings, up to the nesting bound.
fn brackets(record: &[u8]) -> Brackets {
    crate::sub::json::json::brackets(record, usize::from(MAX_DEPTH))
}

/// What a walk's `Malformed` on `record` stands for, highest first: the
/// nesting bound when a container passes it, `Incomplete` when the root
/// never closes, and else `error`.
fn reclassify(record: &[u8], error: ParseError) -> ParseError {
    match brackets(record) {
        Brackets::TooDeep => ParseError::Limit { what: TOO_DEEP },
        Brackets::Open => ParseError::Incomplete { len: record.len() },
        Brackets::Closes => error,
    }
}

/// The bytes of `bytes` that `hit` takes, counted in runs a byte counter
/// holds, so the compiler counts many bytes an instruction.
fn count(bytes: &[u8], hit: impl Fn(u8) -> bool) -> usize {
    bytes
        .chunks(255)
        .map(|run| usize::from(run.iter().fold(0_u8, |n, &b| n + u8::from(hit(b)))))
        .sum()
}

impl Ndjson {
    /// Read `input`, a record with no byte order mark before it.
    fn read<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        // `{` then a key or `}`, or it isn't a JSON object at all.
        let opens = input.get(skip_space(input, 1));
        if input.first() != Some(&b'{') || !matches!(opens, Some(b'"' | b'}')) {
            return Ok(Parsed::NoMatch);
        }
        if cut_short(input) {
            return Err(ParseError::Incomplete { len: input.len() });
        }
        let record = input;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let walked = parse_sonic(record, out, self);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let walked = parse_serde(record, out, self);
        match walked {
            Ok(_) => Ok(Parsed::Done),
            Err(error @ ParseError::Malformed { .. }) => Err(reclassify(record, error)),
            Err(error) => Err(error),
        }
    }

    /// Read `record` as the dialect this reader is for: a JSON object whose
    /// root keys the dialect confirms, a GELF message with `version` and
    /// `short_message` and a `host` that is a string with something in it
    /// when the reader asks for one, a HEC event, or a Beats event. Anything
    /// else, JSON that doesn't parse included, is [`Parsed::NoMatch`] with
    /// nothing written, and a record nested past the bounds is the limit error.
    ///
    /// A HEC event writes the fields of its `event` object at the root, a
    /// string or number `event` as `message`, then `time`, `host`, `source`,
    /// `sourcetype`, `index` and the fields of `fields` where no earlier name
    /// has taken theirs. A beats event writes as `ndjson` does. A `message`
    /// that is the HEC event's string or number, or a beats event's string,
    /// is the body the read hands on. A byte order mark before the record is
    /// dropped, as `parse` drops it.
    #[cfg_attr(
        not(any(
            feature = "format-gelf",
            feature = "format-hec",
            feature = "format-beats"
        )),
        allow(dead_code, reason = "a build with no dialect")
    )]
    pub(super) fn read_dialect<'a>(
        &self,
        record: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        past_bom(record, |record| self.read_dialect_record(record, out))
    }

    /// [`Self::read_dialect`] for a record with no byte order mark before it.
    #[cfg_attr(
        not(any(
            feature = "format-gelf",
            feature = "format-hec",
            feature = "format-beats"
        )),
        allow(dead_code, reason = "a build with no dialect")
    )]
    fn read_dialect_record<'a>(
        &self,
        record: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let opens = record.get(skip_space(record, 1));
        if record.first() != Some(&b'{') || !matches!(opens, Some(b'"' | b'}')) || cut_short(record)
        {
            return Ok(Parsed::NoMatch);
        }
        let mark = out.mark();
        let mut held = Held::default();
        let seen = match walk_dialect(record, out, self, self.dialect.first_walk(), &mut held) {
            Ok(seen) => seen,
            Err(error) => return unreadable(record, error),
        };
        if held.slow {
            return self.read_hec_exact(record, out);
        }
        if !self.dialect.confirmed(seen) {
            out.rollback(mark);
            return Ok(Parsed::NoMatch);
        }
        Ok(held.body.map_or(Parsed::Done, Body::handed_on))
    }

    /// Read `record` as a HEC event in two walks: the event, then the envelope's
    /// keys where the event left the names free. The one-pass read hands over
    /// a record whose names it can't settle: the event writes a name that
    /// `fields` or an earlier key wrote, or `fields` writes a name beside an
    /// event that is an object.
    #[cfg_attr(
        not(feature = "format-hec"),
        allow(dead_code, reason = "read by the HEC dialect")
    )]
    pub(super) fn read_hec_exact<'a>(
        &self,
        record: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let mark = out.mark();
        let mut held = Held::default();
        let seen = match walk_dialect(record, out, self, Walk::HecEvent, &mut held) {
            Ok(seen) => seen,
            Err(error) => return unreadable(record, error),
        };
        if !self.dialect.confirmed(seen) {
            out.rollback(mark);
            return Ok(Parsed::NoMatch);
        }
        if let Err(error) = walk_dialect(record, out, self, Walk::HecRest, &mut held) {
            out.rollback(mark);
            return unreadable(record, error);
        }
        Ok(held.body.map_or(Parsed::Done, Body::handed_on))
    }
}

/// What a dialect read makes of a walk's error: the limit error, and no match
/// for a record the JSON library can't read.
fn unreadable(record: &[u8], error: ParseError) -> Result<Parsed, ParseError> {
    match error {
        error @ ParseError::Malformed { .. } => match reclassify(record, error) {
            limit @ ParseError::Limit { .. } => Err(limit),
            _ => Ok(Parsed::NoMatch),
        },
        other => Err(other),
    }
}

impl Body {
    /// The result of a read that hands this body on.
    fn handed_on(self) -> Parsed {
        match self {
            Self::Span(span) => Parsed::Body { span, format: None },
            Self::Owned(bytes) => Parsed::Decoded(Decoded::new(bytes)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;
    use crate::sub::parser::parse::Fields;

    /// What the parser takes and refuses at its edges, as docs/formats.md says.
    #[test]
    fn limits_are_as_documented() {
        let deep = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
        let kept = [
            r#"{"a":"\ud83d\ude00"}"#.to_owned(),
            r#"{"a":1e400}"#.to_owned(),
            r#"{"a":123456789012345678901234567890}"#.to_owned(),
            deep(64),
        ];
        for line in &kept {
            assert!(matches!(parse(line).0, Ok(Parsed::Done)), "{line}");
        }
        assert!(matches!(
            parse(r#"{"a":"\ud800"}"#).0,
            Err(ParseError::Malformed { .. })
        ));
        assert!(matches!(parse(&deep(65)).0, Err(ParseError::Limit { .. })));
    }

    fn parse(line: &str) -> (Result<Parsed, ParseError>, Fields<'_>) {
        let mut out = Fields::new();
        let p = Ndjson::new().parse(line.as_bytes(), &mut out);
        (p, out)
    }

    fn text<'f>(out: &'f Fields<'_>, name: &str) -> &'f [u8] {
        let i = (0..out.len()).find(|&i| out.name_at(i) == Some(name));
        i.and_then(|i| out.bytes_at(i)).unwrap()
    }

    #[test]
    fn nested_objects_arrays_and_scalars() {
        let line = r#"{"host":{"name":"web01","ip":["10.0.0.1","fe80::1"]},"level":"info","n":1.0,"ok":true,"gone":null,"msg":"a \"quoted\" word"}"#;
        let (p, out) = parse(line);
        assert!(matches!(p, Ok(Parsed::Done)));
        assert_eq!(text(&out, "host.name"), b"web01");
        assert_eq!(out.get_all("host.ip").count(), 2);
        assert_eq!(text(&out, "n"), b"1.0", "a number keeps its spelling");
        assert_eq!(out.get("n").unwrap().hint, Hint::Float);
        assert_eq!(out.get("ok").unwrap().hint, Hint::Bool);
        assert!(out.get("gone").is_none(), "null writes nothing");
        assert_eq!(text(&out, "msg"), br#"a "quoted" word"#);
        let lent =
            |name: &str| (0..out.len()).any(|i| out.name_at(i) == Some(name) && out.lent_at(i));
        assert!(!lent("msg"));
        assert!(lent("level"));
    }

    #[test]
    fn broken_or_non_object_records() {
        assert!(matches!(parse("[1,2]").0, Ok(Parsed::NoMatch)));
        assert!(matches!(
            parse(r#"{"a":"#).0,
            Err(ParseError::Incomplete { len: 5 })
        ));
        let (p, out) = parse("{}\n");
        assert!(matches!(p, Ok(Parsed::Done)));
        assert!(out.is_empty());
        assert!(matches!(parse("{\"a\":1} \t\r\n").0, Ok(Parsed::Done)));
        for braces in ["{Key=value, Other=1}", "{", "{ x"] {
            assert!(matches!(parse(braces).0, Ok(Parsed::NoMatch)), "{braces}");
        }
        assert!(
            matches!(parse("{\"a\":1}\x0c").0, Err(ParseError::Malformed { .. })),
            "a form feed isn't JSON whitespace"
        );
    }

    /// A byte order mark before the record, as a Windows tool writes one: a
    /// real document reads, an offset counts the mark, and a mark anywhere
    /// else isn't JSON.
    #[test]
    fn a_byte_order_mark_before_the_record_is_dropped() {
        let marked = grippo_testkit::corpus::file_bytes(
            "jsontestsuite",
            "test_parsing/i_structure_UTF-8_BOM_empty_object.json",
        );
        assert!(marked.starts_with(BOM));
        let mut out = Fields::new();
        assert!(matches!(
            Ndjson::new().parse(&marked, &mut out),
            Ok(Parsed::Done)
        ));
        let (p, out) = parse("\u{feff}{\"a\":\"x\"}");
        assert!(matches!(p, Ok(Parsed::Done)));
        assert_eq!(text(&out, "a"), b"x");
        let offset = |line: &str| match parse(line).0 {
            Err(ParseError::Malformed { offset, .. }) => offset,
            other => panic!("{line:?}: {other:?}"),
        };
        assert_eq!(offset("\u{feff}{\"a\":}"), offset("{\"a\":}") + 3);
        assert!(matches!(parse("\u{feff}\u{feff}{}").0, Ok(Parsed::NoMatch)));
        assert!(Ndjson::new().signature().may_match("\u{feff}{}".as_bytes()));
    }

    /// One long key over a long array: a sink that keeps a full name per
    /// field would hold fields x name length without the budget.
    #[test]
    fn the_names_a_record_writes_are_bounded() {
        let long = "k".repeat(32 * 1024);
        let greedy = format!("{{\"{long}\":[{}1]}}", "1,".repeat(16 * 1024));
        let path = "p".repeat(100);
        let plain = format!("{{\"{path}\":[{}1]}}", "1,".repeat(1000));
        for (name, backend) in backends() {
            let mut out = Fields::new();
            let got = backend(greedy.as_bytes(), &mut out);
            assert!(
                matches!(got, Err(ParseError::Limit { .. })),
                "{name}: {got:?}"
            );
            assert!(out.is_empty(), "{name}");

            let mut out = Fields::new();
            let got = backend(plain.as_bytes(), &mut out);
            assert!(got.is_ok(), "{name}: {got:?}");
            assert_eq!(out.len(), 1001, "{name}");
        }
    }

    #[test]
    fn a_number_reads_the_same_from_each_backend() {
        use crate::sub::core::number::Number;
        let record = br#"{"a":-0,"b":1E+5,"c":18446744073709551615,"d":18446744073709551617,"e":1e309,"f":0.1,"g":-9223372036854775808,"s":"42","z":-0.0,"u":-1e-9999}"#;
        let want = [
            ("a", Some(Number::Int(0))),
            ("b", Some(Number::Float(1e5))),
            ("c", Some(Number::UInt(u64::MAX))),
            ("d", None),
            ("e", None),
            ("f", Some(Number::Float(0.1))),
            ("g", Some(Number::Int(i64::MIN))),
            ("s", None),
            ("z", Some(Number::Float(-0.0))),
            ("u", Some(Number::Float(-0.0))),
        ];
        for (name, backend) in backends() {
            let mut out = Fields::new();
            backend(record, &mut out).unwrap();
            for (field, number) in &want {
                // As text, so `-0.0` isn't taken for `0.0`.
                let got = format!("{:?}", out.get(field).unwrap().number());
                assert_eq!(got, format!("{number:?}"), "{name} {field}");
            }
        }
    }

    type Backend = for<'a, 'o> fn(&'a [u8], &'o mut dyn FieldSink<'a>) -> Result<(), ParseError>;

    fn production<'a>(record: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<(), ParseError> {
        match Ndjson::new().parse(record, out)? {
            Parsed::NoMatch => Err(ParseError::Malformed {
                offset: 0,
                reason: "not a JSON object",
            }),
            _ => Ok(()),
        }
    }

    fn serde_json<'a>(record: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<(), ParseError> {
        parse_serde(record, out, &Ndjson::new()).map(|_| ())
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn sonic<'a>(record: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<(), ParseError> {
        parse_sonic(record, out, &Ndjson::new()).map(|_| ())
    }

    /// Every way a record is read: each JSON library, then the parser itself.
    fn backends() -> Vec<(&'static str, Backend)> {
        let mut all: Vec<(&'static str, Backend)> = vec![("serde_json", serde_json)];
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        all.push(("sonic-rs", sonic));
        all.push(("parser", production));
        all
    }

    #[test]
    fn objects_below_the_root_as_json_text() {
        type Row<'r> = (&'r str, &'r str, Hint);
        let cases: &[(Ndjson, &str, &[Row<'_>])] = &[
            (
                Ndjson::new().objects(Objects::Json),
                r#"{"h":{"a":1,"b":{"c":[1]}},"t":"x"}"#,
                &[
                    ("h", r#"{"a":1,"b":{"c":[1]}}"#, Hint::Json),
                    ("t", "x", Hint::Text),
                ],
            ),
            (
                Ndjson::new().objects(Objects::Json),
                r#"{"o":{},"p":[{"x":1},{"y":2}]}"#,
                &[
                    ("o", "{}", Hint::Json),
                    ("p", r#"{"x":1}"#, Hint::Json),
                    ("p", r#"{"y":2}"#, Hint::Json),
                ],
            ),
            (
                Ndjson::new().objects(Objects::Json).arrays(Arrays::Json),
                r#"{"p":[ {"x":1} ],"q":{"r":[1]}}"#,
                &[
                    ("p", r#"[ {"x":1} ]"#, Hint::Json),
                    ("q", r#"{"r":[1]}"#, Hint::Json),
                ],
            ),
            (
                Ndjson::new().objects(Objects::JsonCompact),
                r#"{"p":[ {"z": 1} ],"q":[ {"y": 2}, {"x": 3} ],"r":[ 1.50, null ],"s":[1e400]}"#,
                &[
                    ("p", r#"[{"z":1}]"#, Hint::Json),
                    ("q", r#"{"y":2}"#, Hint::Json),
                    ("q", r#"{"x":3}"#, Hint::Json),
                    ("r", "[ 1.50, null ]", Hint::Json),
                    ("s", "[1e400]", Hint::Json),
                ],
            ),
            (
                Ndjson::new().objects(Objects::JsonCompact),
                r#"{"o":{ "z":1, "b":[ ] },"s":{"k":"\u00e9"}}"#,
                &[
                    ("o", r#"{"b":[],"z":1}"#, Hint::Json),
                    ("s", "{\"k\":\"\u{e9}\"}", Hint::Json),
                ],
            ),
            (
                Ndjson::new(),
                r#"{"o":{"a":1,"b":{"c":2}}}"#,
                &[("o.a", "1", Hint::Int), ("o.b.c", "2", Hint::Int)],
            ),
            (
                Ndjson::new(),
                r#"{"o":{ },"p":[ 1 , 2 ],"q":[ ],"r":[ 3 ],"s":[ "x" , null ]}"#,
                &[
                    ("o", "{ }", Hint::Json),
                    ("p", "1", Hint::Int),
                    ("p", "2", Hint::Int),
                    ("q", "[ ]", Hint::Json),
                    ("r", "[ 3 ]", Hint::Json),
                    ("s", r#"[ "x" , null ]"#, Hint::Json),
                ],
            ),
            (
                Ndjson::new(),
                "{\"o\":{\n},\"p\":{\"q\":{ \t\r\n },\"r\":1}}",
                &[
                    ("o", "{\n}", Hint::Json),
                    ("p.q", "{ \t\r\n }", Hint::Json),
                    ("p.r", "1", Hint::Int),
                ],
            ),
        ];
        for (how, record, want) in cases {
            let want: Vec<(&str, &[u8], Hint)> =
                want.iter().map(|&(k, v, h)| (k, v.as_bytes(), h)).collect();
            let mut readers: Vec<(&str, Fields<'_>, Result<(), ParseError>)> = Vec::new();
            let mut out = Fields::new();
            let got = parse_serde(record.as_bytes(), &mut out, how).map(|_| ());
            readers.push(("serde_json", out, got));
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                let mut out = Fields::new();
                let got = parse_sonic(record.as_bytes(), &mut out, how).map(|_| ());
                readers.push(("sonic-rs", out, got));
            }
            let mut out = Fields::new();
            let got = how.parse(record.as_bytes(), &mut out).map(|_| ());
            readers.push(("parser", out, got));
            for (name, out, got) in readers {
                assert!(got.is_ok(), "{name} {record}: {got:?}");
                let rows: Vec<(&str, &[u8], Hint)> = (0..out.len())
                    .map(|i| {
                        let (k, v) = (out.name_at(i).unwrap(), out.bytes_at(i).unwrap());
                        (k, v, out.hint_at(i).unwrap())
                    })
                    .collect();
                assert_eq!(rows, want, "{name} {record}");
            }
        }
        let deep = format!(r#"{{"a":{}1{}}}"#, r#"{"b":"#.repeat(70), "}".repeat(70));
        let mut out = Fields::new();
        let how = Ndjson::new().objects(Objects::Json);
        assert!(matches!(
            how.parse(deep.as_bytes(), &mut out),
            Err(ParseError::Limit { .. })
        ));
        assert!(out.is_empty());
    }

    #[test]
    fn arrays_as_json_text_and_nulls_kept() {
        let how = Ndjson::new().arrays(Arrays::Json).nulls(Nulls::Keep);
        let cases: &[(&str, &[(&str, &str, Hint)])] = &[
            (
                r#"{"a":[1,2],"n":null,"o":{}}"#,
                &[
                    ("a", "[1,2]", Hint::Json),
                    ("n", "null", Hint::Json),
                    ("o", "{}", Hint::Json),
                ],
            ),
            (
                r#"{"h":{"ip":[ "10.0.0.1" , {"x":[null]} ],"z":null},"t":"x"}"#,
                &[
                    ("h.ip", r#"[ "10.0.0.1" , {"x":[null]} ]"#, Hint::Json),
                    ("h.z", "null", Hint::Json),
                    ("t", "x", Hint::Text),
                ],
            ),
            (
                r#"{"e":[],"s":"[1]"}"#,
                &[("e", "[]", Hint::Json), ("s", "[1]", Hint::Text)],
            ),
            (
                "{\"q\":[\"\\\"]\\\\\",\"1.50\"]}",
                &[("q", "[\"\\\"]\\\\\",\"1.50\"]", Hint::Json)],
            ),
        ];
        for &(record, want) in cases {
            let mut readers: Vec<(&str, Fields<'_>, Result<(), ParseError>)> = Vec::new();
            let mut out = Fields::new();
            let got = parse_serde(record.as_bytes(), &mut out, &how).map(|_| ());
            readers.push(("serde_json", out, got));
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                let mut out = Fields::new();
                let got = parse_sonic(record.as_bytes(), &mut out, &how).map(|_| ());
                readers.push(("sonic-rs", out, got));
            }
            let mut out = Fields::new();
            let got = how.parse(record.as_bytes(), &mut out).map(|_| ());
            readers.push(("parser", out, got));
            for (name, out, got) in readers {
                assert!(got.is_ok(), "{name} {record}: {got:?}");
                let rows: Vec<(&str, &[u8], Hint)> = (0..out.len())
                    .map(|i| {
                        let (k, v) = (out.name_at(i).unwrap(), out.bytes_at(i).unwrap());
                        (k, v, out.hint_at(i).unwrap())
                    })
                    .collect();
                let want: Vec<(&str, &[u8], Hint)> =
                    want.iter().map(|&(k, v, h)| (k, v.as_bytes(), h)).collect();
                assert_eq!(rows, want, "{name} {record}");
            }
        }
        let compact = Ndjson::new().arrays(Arrays::JsonCompact);
        for (record, want) in [
            (
                r#"{"a":[1, 2.50, 1E+3,"\/\u00e9"]}"#,
                "[1,2.5,1000.0,\"/\u{e9}\"]",
            ),
            (r#"{"a":[ {"z":1, "b":[ ]} ],"t":1}"#, r#"[{"b":[],"z":1}]"#),
            (
                r#"{"a":[18446744073709551616]}"#,
                "[1.8446744073709552e+19]",
            ),
        ] {
            let mut out = Fields::new();
            assert!(
                compact.parse(record.as_bytes(), &mut out).is_ok(),
                "{record}"
            );
            let row = out.get("a").unwrap();
            let theirs: serde_json::Value =
                serde_json::from_str::<serde_json::Value>(record).unwrap()["a"].clone();
            assert_eq!(
                row.bytes.as_ref(),
                serde_json::to_string(&theirs).unwrap().as_bytes(),
                "{record}"
            );
            assert_eq!(
                (row.bytes.as_ref(), row.hint),
                (want.as_bytes(), Hint::Json),
                "{record}"
            );
        }
        let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(70), "]".repeat(70));
        let mut out = Fields::new();
        assert!(matches!(
            how.parse(deep.as_bytes(), &mut out),
            Err(ParseError::Limit { .. })
        ));
        assert!(out.is_empty());
    }

    /// A key, borrowed when it holds no escape.
    #[derive(Deserialize)]
    struct Key<'a>(#[serde(borrow)] Cow<'a, str>);

    /// An object's entries in document order.
    struct Entries<'a>(Vec<(Key<'a>, &'a serde_json::value::RawValue)>);

    impl<'de> Deserialize<'de> for Entries<'de> {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Visit;
            impl<'de> Visitor<'de> for Visit {
                type Value = Entries<'de>;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a JSON object")
                }
                fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                    let mut entries = Vec::new();
                    while let Some(entry) = map.next_entry()? {
                        entries.push(entry);
                    }
                    Ok(Entries(entries))
                }
            }
            d.deserialize_map(Visit)
        }
    }

    /// Write `key`'s value from its raw text, parsing nested text again: a
    /// scalar as a field, an object under `key.`, an array of two or more
    /// non-null scalars element by element, and any other array or an empty
    /// object as its own text.
    fn walk<'a>(
        key: &str,
        raw: &'a serde_json::value::RawValue,
        out: &mut dyn FieldSink<'a>,
    ) -> Result<(), serde_json::Error> {
        walk_part(&key_part(Cow::Borrowed(key)), raw, out)
    }

    fn walk_part<'a>(
        key: &str,
        raw: &'a serde_json::value::RawValue,
        out: &mut dyn FieldSink<'a>,
    ) -> Result<(), serde_json::Error> {
        use serde_json::value::RawValue;
        let text = raw.get();
        match text.as_bytes().first() {
            Some(b'{') => {
                let Entries(entries) = serde_json::from_str(text)?;
                if entries.is_empty() {
                    out.field(key, FieldValue::borrowed(text.as_bytes(), Hint::Json));
                    return Ok(());
                }
                out.push_prefix(key);
                out.push_prefix(".");
                for (k, v) in entries {
                    walk(&k.0, v, out)?;
                }
                out.pop_prefix();
                out.pop_prefix();
            }
            Some(b'[') => {
                let items: Vec<&RawValue> = serde_json::from_str(text)?;
                let scalar =
                    |item: &&RawValue| !matches!(item.get().as_bytes()[0], b'{' | b'[' | b'n');
                if items.len() < 2 || !items.iter().all(scalar) {
                    out.field(key, FieldValue::borrowed(text.as_bytes(), Hint::Json));
                    return Ok(());
                }
                for item in items {
                    walk_part(key, item, out)?;
                }
            }
            Some(b'"') => {
                let inner = &text[1..text.len() - 1];
                let value = if inner.contains('\\') {
                    let decoded: String = serde_json::from_str(text)?;
                    FieldValue::owned(decoded.into_bytes(), Hint::Text)
                } else {
                    FieldValue::borrowed(inner.as_bytes(), Hint::Text)
                };
                out.field(key, value);
            }
            Some(b'n') | None => {}
            Some(b't' | b'f') => out.field(key, FieldValue::borrowed(text.as_bytes(), Hint::Bool)),
            Some(_) => {
                let hint = if text.contains(['.', 'e', 'E']) {
                    Hint::Float
                } else {
                    Hint::Int
                };
                out.field(key, FieldValue::borrowed(text.as_bytes(), hint));
            }
        }
        Ok(())
    }

    /// The reference: raw values, with nested text parsed again.
    fn two_pass<'a>(
        record: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<(), serde_json::Error> {
        let Entries(entries) = serde_json::from_slice(record)?;
        for (k, v) in entries {
            walk(&k.0, v, out)?;
        }
        Ok(())
    }

    /// A field as written: name, bytes, borrowed or copied, hint.
    type Row = (String, Vec<u8>, bool, Hint);

    fn rows(out: &Fields<'_>) -> Vec<Row> {
        out.iter()
            .enumerate()
            .map(|(i, (name, v))| (name.to_owned(), v.bytes.to_vec(), out.lent_at(i), v.hint))
            .collect()
    }

    /// What the reference writes for a record it accepts.
    fn reference(record: &[u8]) -> Option<Vec<Row>> {
        let mut out = Fields::new();
        two_pass(record, &mut out).ok().map(|()| rows(&out))
    }

    fn assert_matches_reference(record: &[u8]) {
        let want = reference(record);
        for (name, backend) in backends() {
            let mut out = Fields::new();
            let got = backend(record, &mut out).ok().map(|()| rows(&out));
            assert_eq!(got, want, "{name} on {}", String::from_utf8_lossy(record));
        }
    }

    const VALID: &[&str] = &[
        r"{}",
        r#"{"a":[{},[],1]}"#,
        r#"{"a":["123",456]}"#,
        r#"{"a":["true","false","null",null,1,true,false]}"#,
        r#"{"a":{},"a":2}"#,
        r#"{"a1":-0,"b":1E+5}"#,
        r#"{"a":"ends with a backslash\\","b":42}"#,
        r#"{"a":"escaped quote: \"123\"","b":456}"#,
        r#"{"a":"","b":0,"":1}"#,
        r#"{"n":1e309,"m":-1e309,"k":1e999999}"#,
        r#"{"n":18446744073709551617,"u":1e-9999,"d":0.12345678901234567890123456789}"#,
        r#"{"n":1.50,"m":1.0,"z":-0.0}"#,
        r#"{ "a" : [ 1 , 2 ] , "b" : { "c" : null } }"#,
        r#"{"s":"\ud83d\ude00 \u00e9 \t\/"}"#,
        "{\"s\":\"\u{1F600} \u{e9}\",\"\u{e9}\":1}",
        r#"{"a\"b":{"c\\":1},"A":[true]}"#,
        r#"{"a":{"b":{"c":[{"d":1},{"d":"x"}]}}}"#,
        "{\"a\":1,\r\n\t\"b\":[\n1\n]}",
    ];

    #[test]
    fn every_backend_writes_what_the_reference_writes() {
        for record in VALID {
            assert!(reference(record.as_bytes()).is_some(), "{record}");
            assert_matches_reference(record.as_bytes());
        }
    }

    const MALFORMED: &[&[u8]] = &[
        br#"{"a":1,}"#,
        br#"{"a":[1,]}"#,
        br#"{"a":01}"#,
        br#"{"a":NaN}"#,
        br#"{"a":1} {}"#,
        br#"{"a":"\uD800"}"#,
        br#"{"a":1,"b":{"c":2,"d":}}"#,
        br#"{"a":1.}"#,
        br#"{"a":-}"#,
        br#"{"a":1+2}"#,
        br#"{"a":1e}"#,
        br#"{"a":.5}"#,
        br#"{"a":--1}"#,
        br#"{"a":1 2}"#,
        br#"{"a" 1}"#,
        br#"{"a":tru}"#,
        br#"{"a":nul}"#,
        br"{a:1}",
        br#"{"a":"x}"#,
        br#"{"a":[1,2}"#,
        br#"{"a":{"b":1]}"#,
        br#"{"a":1"#,
        br"{",
        br#"{"a":1}}"#,
        br#"{"a":1}x"#,
        b"{\"a\":\"line\nbreak\"}",
        br#"{"a":"bad \x escape"}"#,
        br#"{"a":1,"a"}"#,
        b"{\"a\":\"\xff\"}",
        b"{\"\xc3\":1}",
        br#"{"k":{"deep":[1,{"x":"y"},2,]}}"#,
    ];

    #[test]
    fn a_malformed_record_leaves_the_sink_as_it_was() {
        for record in MALFORMED {
            let shown = String::from_utf8_lossy(record);
            assert!(reference(record).is_none(), "the reference took {shown}");
            for (name, backend) in backends() {
                let mut out = Fields::new();
                out.field("kept", FieldValue::borrowed(b"1", Hint::Int));
                out.push_prefix("outer.");
                let before = rows(&out);
                match backend(record, &mut out) {
                    Err(ParseError::Malformed { offset, .. }) => {
                        assert!(offset <= record.len(), "{name} on {shown}");
                    }
                    Err(ParseError::Incomplete { len }) => {
                        assert_eq!(len, record.len(), "{name} on {shown}");
                    }
                    other => panic!("{name} on {shown}: {other:?}"),
                }
                assert_eq!(rows(&out), before, "{name} on {shown}");
                out.field("x", FieldValue::borrowed(b"2", Hint::Int));
                let last = out.len().checked_sub(1).and_then(|i| out.name_at(i));
                assert_eq!(last, Some("outer.x"), "{name} on {shown}");
            }
        }
    }

    /// A sink that counts every field written, kept or taken back.
    #[derive(Default)]
    struct Writes(usize);

    impl FieldSink<'_> for Writes {
        fn field(&mut self, _name: &str, _value: FieldValue<'_>) {
            self.0 += 1;
        }
        fn push_prefix(&mut self, _prefix: &str) {}
        fn pop_prefix(&mut self) {}
        fn mark(&self) -> SinkMark {
            SinkMark(0)
        }
        fn rollback(&mut self, _mark: SinkMark) {}
    }

    /// The corpus's JSON records cut short where they never close are
    /// incomplete, at their length, before the walk writes a field. A cut at a
    /// `}` is walked.
    #[test]
    fn a_record_cut_short_is_refused_before_the_walk() {
        let mut refused = 0;
        grippo_testkit::corpus::for_each_record_of(&["json", "ndjson"], |r| {
            let len = r.bytes.len();
            for end in [len / 4, len / 2, len * 3 / 4, len.saturating_sub(1)] {
                let line = &r.bytes[..end];
                let mut out = Writes::default();
                let got = Ndjson::new().parse(line, &mut out);
                let shown = String::from_utf8_lossy(line);
                if !line.starts_with(b"{") || !cut_short(line) {
                    continue;
                }
                match got {
                    Err(ParseError::Incomplete { len }) => assert_eq!(len, end, "{shown}"),
                    Ok(Parsed::NoMatch) => continue,
                    other => panic!("{other:?} on {shown}"),
                }
                assert_eq!(out.0, 0, "{shown}");
                refused += 1;
            }
        });
        assert!(refused > 100, "{refused} cut records");
        let mut out = Writes::default();
        let got = Ndjson::new().parse(br#"{"a":{"b":1}"#, &mut out);
        assert!(
            matches!(got, Err(ParseError::Incomplete { len: 12 })),
            "{got:?}"
        );
        assert_eq!(out.0, 1, "a cut at a `}}` is walked");
    }

    /// A limit beats a cut: a record past the nesting bound or the name
    /// budget before it ends is the limit error, cut short or whole, from
    /// both readers. One within both bounds cut short is incomplete.
    #[test]
    fn a_limit_beats_a_cut() {
        let deep = |levels: usize| "{\"a\":".repeat(levels) + "1";
        let closed = |record: String, levels: usize| record + &"}".repeat(levels);
        let long = "k".repeat(32 * 1024);
        let greedy = format!("{{\"{long}\":[{}1", "1,".repeat(16 * 1024));
        let cases = [
            (deep(70), true),
            (closed(deep(70), 70), true),
            (greedy.clone(), true),
            (greedy + "]}", true),
            (deep(64), false),
            (deep(3), false),
        ];
        on_worker_stack(move || {
            for (record, limit) in &cases {
                let shown = &record[..record.len().min(40)];
                let mut out = Fields::new();
                let got = Ndjson::new().parse(record.as_bytes(), &mut out);
                let want_limit = matches!(got, Err(ParseError::Limit { .. }));
                assert_eq!(want_limit, *limit, "ndjson {shown}: {got:?}");
                if !limit {
                    assert!(matches!(got, Err(ParseError::Incomplete { .. })), "{shown}");
                }
                assert!(out.is_empty(), "ndjson {shown}");
                #[cfg(feature = "format-gelf")]
                {
                    let mut out = Fields::new();
                    let got = Ndjson::gelf(true).read_dialect(record.as_bytes(), &mut out);
                    let gelf_limit = matches!(got, Err(ParseError::Limit { .. }));
                    assert_eq!(gelf_limit, *limit, "gelf {shown}: {got:?}");
                    if !limit {
                        assert!(matches!(got, Ok(Parsed::NoMatch)), "gelf {shown}");
                    }
                    assert!(out.is_empty(), "gelf {shown}");
                }
            }
        });
    }

    /// One error, one meaning: a record that never closes is incomplete at
    /// its length, a mark counted, whatever breaks before its end. One that
    /// closes and goes on is malformed where the JSON library stopped. GELF
    /// takes neither.
    #[test]
    fn a_record_that_never_closes_is_incomplete_and_one_that_breaks_is_malformed() {
        // A string cut short with more commas than the name budget lets the
        // early check rule out, so the walk reads it.
        let commas = format!(r#"{{"a":"{}"#, ",".repeat(100_000));
        let cases: [(&[u8], Result<usize, usize>); 8] = [
            (br#"{"a":!"#, Ok(6)),
            (br#"{"a":1x,"b":"cut"#, Ok(16)),
            (b"\xef\xbb\xbf{\"a\":\"cut", Ok(12)),
            (br#"{"a":"cut"#, Ok(9)),
            (br#"{"a":{"b":1}"#, Ok(12)),
            (commas.as_bytes(), Ok(commas.len())),
            (br#"{"a":1} x"#, Err(8)),
            (br#"{"a":"{"} x"#, Err(10)),
        ];
        for (record, want) in cases {
            let shown = String::from_utf8_lossy(&record[..record.len().min(40)]);
            let mut out = Fields::new();
            let got = Ndjson::new().parse(record, &mut out);
            match (got, want) {
                (Err(ParseError::Incomplete { len }), Ok(at))
                | (Err(ParseError::Malformed { offset: len, .. }), Err(at)) => {
                    assert_eq!(len, at, "ndjson {shown}");
                }
                (got, _) => panic!("ndjson {shown}: {got:?}, want {want:?}"),
            }
            assert!(out.is_empty(), "ndjson {shown}");
            #[cfg(feature = "format-gelf")]
            {
                let mut out = Fields::new();
                let got = Ndjson::gelf(true).read_dialect(record, &mut out);
                assert!(matches!(got, Ok(Parsed::NoMatch)), "gelf {shown}: {got:?}");
                assert!(out.is_empty(), "gelf {shown}");
            }
        }
    }

    /// Two records cut short that pass a limit the walk reports: a long key of
    /// escaped line ends over an array, whose names grow threefold as written,
    /// and nesting past the bound after a break. Each is the limit error from
    /// both readers.
    #[test]
    fn a_cut_record_past_a_limit_is_the_limit() {
        // The `.` makes the name quoted, which writes each line end in 6 bytes.
        let key = "\\n".repeat(20_000) + ".";
        let escaped = format!(r#"{{"{key}":[{}1"#, "1,".repeat(20));
        let deep = format!(r#"{{"a":! {}"#, "[".repeat(70));
        on_worker_stack(move || {
            let mut wrong = Vec::new();
            for record in [escaped.as_bytes(), deep.as_bytes()] {
                let shown = String::from_utf8_lossy(&record[..40]);
                let mut out = Fields::new();
                let got = Ndjson::new().parse(record, &mut out);
                if !matches!(got, Err(ParseError::Limit { .. })) || !out.is_empty() {
                    wrong.push(format!("ndjson {shown}: {got:?}"));
                }
                #[cfg(feature = "format-gelf")]
                {
                    let mut out = Fields::new();
                    let got = Ndjson::gelf(true).read_dialect(record, &mut out);
                    if !matches!(got, Err(ParseError::Limit { .. })) || !out.is_empty() {
                        wrong.push(format!("gelf {shown}: {got:?}"));
                    }
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
        });
    }

    /// Tokio's default worker stack.
    const WORKER_STACK: usize = 2 * 1024 * 1024;

    fn on_worker_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(WORKER_STACK)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    /// A record `levels` containers deep: objects, or arrays under the root.
    fn nest(levels: usize, arrays: bool) -> Vec<u8> {
        let (open, close) = if arrays {
            ("[", "]")
        } else {
            (r#"{"a":"#, "}")
        };
        let mut text = String::from(r#"{"a":"#);
        text.push_str(&open.repeat(levels - 1));
        text.push('1');
        text.push_str(&close.repeat(levels - 1));
        text.push('}');
        text.into_bytes()
    }

    #[test]
    fn nesting_past_the_bound_is_a_limit() {
        on_worker_stack(|| {
            for arrays in [false, true] {
                for levels in [1, 2, 63, 64] {
                    let record = nest(levels, arrays);
                    for (name, backend) in backends() {
                        let mut out = Fields::new();
                        let got = backend(&record, &mut out);
                        assert!(got.is_ok(), "{name} at {levels}: {got:?}");
                        assert_eq!(out.len(), 1, "{name} at {levels}");
                    }
                }
                for levels in [65, 127, 128, 129, 300, 100_000] {
                    let record = nest(levels, arrays);
                    for (name, backend) in backends() {
                        let mut out = Fields::new();
                        let got = backend(&record, &mut out);
                        assert!(
                            matches!(got, Err(ParseError::Limit { .. })),
                            "{name} at {levels}: {got:?}"
                        );
                        assert!(out.is_empty(), "{name} at {levels}");
                    }
                }
            }
        });
    }

    #[test]
    fn long_numbers_keep_their_text_at_any_offset() {
        let mut numbers: Vec<String> = Vec::new();
        for digits in [1, 15, 16, 17, 31, 32, 33, 63, 64, 65] {
            let run = "7".repeat(digits);
            numbers.push(run.clone());
            numbers.push(format!("-{run}"));
            numbers.push(format!("{run}.{run}"));
            numbers.push(format!("{run}e+{digits}"));
            numbers.push(format!("-{run}.5E-{run}"));
        }
        for pad in [0, 1, 7, 15, 16, 17, 31, 32, 33] {
            let pad = "x".repeat(pad);
            for n in &numbers {
                let record =
                    format!(r#"{{"p":"{pad}","n":{n},"l":[{n},{n} ,{n}],"o":{{"n":{n}}}}}"#);
                let want = reference(record.as_bytes());
                assert!(want.is_some(), "{record}");
                assert_matches_reference(record.as_bytes());
            }
        }
    }

    #[test]
    fn a_large_record_that_fails_late_writes_nothing() {
        let mut record = String::from(r#"{"a":["#);
        record.push_str(&"1,".repeat(200_000));
        for (name, backend) in backends() {
            let mut out = Fields::new();
            let got = backend(record.as_bytes(), &mut out);
            // The JSON libraries alone say where it broke, and the parser that
            // its root never closes.
            assert!(
                matches!(
                    got,
                    Err(ParseError::Malformed { .. } | ParseError::Incomplete { .. })
                ),
                "{name}: {got:?}"
            );
            assert!(out.is_empty(), "{name}");
        }
    }

    #[test]
    fn one_parser_serves_many_threads() {
        const fn shared<T: Send + Sync>(_: &T) {}
        let parser = Ndjson::new();
        shared(&parser);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for record in VALID {
                        let mut out = Fields::new();
                        let got = parser.parse(record.as_bytes(), &mut out);
                        assert!(matches!(got, Ok(Parsed::Done)), "{record}");
                        assert_eq!(Some(rows(&out)), reference(record.as_bytes()));
                    }
                });
            }
        });
    }

    /// With `GRIPPO_LINES` naming a JSON Lines file whose records each hold a
    /// `line` string: every JSON object in those lines, a whole line or the
    /// tail of one from its first ` {`, reads the same on every backend as on
    /// the reference.
    #[test]
    #[ignore = "needs GRIPPO_LINES, a local file of real log lines"]
    fn by_hand_real_lines_match_the_reference() {
        let path = std::env::var_os("GRIPPO_LINES").unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        let (mut objects, mut valid) = (0_usize, 0_usize);
        for record in text.lines() {
            let Ok(record) = serde_json::from_str::<serde_json::Value>(record) else {
                continue;
            };
            let Some(line) = record.get("line").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let line = line.trim_end();
            let object = if line.starts_with('{') {
                Some(line)
            } else {
                line.find(" {").map(|at| &line[at + 1..])
            };
            let Some(object) = object else {
                continue;
            };
            objects += 1;
            valid += usize::from(reference(object.as_bytes()).is_some());
            assert_matches_reference(object.as_bytes());
        }
        println!("{objects} JSON candidates, {valid} of them valid JSON objects");
        assert!(valid > 0);
    }

    mod generated {
        use proptest::prelude::*;

        use super::{assert_matches_reference, backends, reference, rows};
        use crate::sub::parser::parse::Fields;

        /// JSON text written from the grammar, so spellings no value tree
        /// would print are covered: `-0`, `1E+5`, long digit runs, escapes.
        fn scalar() -> impl Strategy<Value = String> {
            prop_oneof![
                Just("null".to_owned()),
                Just("true".to_owned()),
                Just("false".to_owned()),
                r"-?(0|[1-9][0-9]{0,40})(\.[0-9]{1,40})?([eE][+-]?[0-9]{1,5})?",
                string(),
            ]
        }

        fn string() -> impl Strategy<Value = String> {
            r#""([a-z0-9 :,{}\[\]\u{e9}]|\\["\\/bfnrt]|\\u00[2-7][0-9a-f]){0,40}""#
        }

        fn value() -> impl Strategy<Value = String> {
            scalar().prop_recursive(4, 48, 6, |inner| {
                prop_oneof![
                    (prop::collection::vec(inner.clone(), 0..6), "[ \t\r\n]{0,2}").prop_map(
                        |(items, ws)| format!("[{ws}{}{ws}]", items.join(&format!("{ws},")))
                    ),
                    object(inner),
                ]
            })
        }

        fn object(inner: impl Strategy<Value = String>) -> impl Strategy<Value = String> {
            (
                prop::collection::vec((string(), inner), 0..6),
                "[ \t\r\n]{0,2}",
            )
                .prop_map(|(entries, ws)| {
                    let entries: Vec<String> = entries
                        .into_iter()
                        .map(|(k, v)| format!("{k}{ws}:{ws}{v}"))
                        .collect();
                    format!("{{{ws}{}{ws}}}", entries.join(&format!(",{ws}")))
                })
        }

        proptest! {
            #[test]
            fn valid_records_match_the_reference(record in object(value())) {
                prop_assert!(reference(record.as_bytes()).is_some(), "{}", record);
                assert_matches_reference(record.as_bytes());
            }

            /// One byte changed or dropped: every backend still agrees with
            /// the reference on whether the record parses, and on its fields.
            #[test]
            fn damaged_records_match_the_reference(
                record in object(value()),
                at in any::<prop::sample::Index>(),
                byte in prop::sample::select(br#""\{}[],:019eE.+- xu"#.to_vec()),
                drop in any::<bool>(),
            ) {
                let mut damaged = record.into_bytes();
                let at = at.index(damaged.len());
                if drop {
                    damaged.remove(at);
                } else {
                    damaged[at] = byte;
                }
                prop_assume!(damaged.first() == Some(&b'{'));
                let want = reference(&damaged);
                for (name, backend) in backends() {
                    let mut out = Fields::new();
                    let got = backend(&damaged, &mut out).ok().map(|()| rows(&out));
                    prop_assert_eq!(
                        &got,
                        &want,
                        "{} on {}",
                        name,
                        String::from_utf8_lossy(&damaged)
                    );
                }
            }
        }
    }

    /// The early cut check and the read of a failed walk give what the walk
    /// alone gives under the documented order: the walk's `Limit`, then a
    /// container past the bound as `Limit`, then a root that never closes as
    /// `Incomplete`, then the walk's `Malformed`. GELF maps the last two to
    /// no match. Cases are `PROPTEST_CASES`, 256 by default.
    #[cfg(all(
        feature = "format-gelf",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod precedence {
        use proptest::prelude::*;

        use super::super::{MAX_DEPTH, cut_short, parse_serde, parse_sonic, reclassify};
        use super::Ndjson;
        use crate::sub::parser::parse::{FieldSink, Fields, ParseError, Parsed, Parser};
        use serde::Deserialize;
        use serde::de::{Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
        use std::fmt;

        /// One reader's answer, with what a test compares of each.
        #[derive(Debug, PartialEq, Eq)]
        enum Outcome {
            Done,
            NoMatch,
            Limit,
            Incomplete(usize),
            Malformed(usize),
        }

        /// A byte-at-a-time reading of the brackets outside strings: `None`
        /// when the root closes, `Some(true)` when a container passes the
        /// bound first, `Some(false)` when neither happens.
        fn brackets(record: &[u8]) -> Option<bool> {
            let (mut depth, mut in_string, mut escaped) = (0_usize, false, false);
            for &b in record {
                if in_string {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_string = false;
                    }
                    continue;
                }
                match b {
                    b'"' => in_string = true,
                    b'{' | b'[' => {
                        depth += 1;
                        if depth > usize::from(MAX_DEPTH) {
                            return Some(true);
                        }
                    }
                    b'}' | b']' if depth == 1 => return None,
                    b'}' | b']' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            Some(false)
        }

        /// How a reader takes a record: `None` as plain JSON, `Some(host)` as
        /// a GELF message that does (`true`) or doesn't (`false`) need a
        /// `host`.
        type Mode = Option<bool>;

        /// Every way to read a record.
        const MODES: [Mode; 3] = [None, Some(false), Some(true)];

        /// The reader for `mode`.
        fn reader(mode: Mode) -> Ndjson {
            mode.map_or_else(Ndjson::new, Ndjson::gelf)
        }

        /// What `serde_json` finds in a record's root members, read apart
        /// from the walks under test: whether `version` and `short_message`
        /// are keys, and whether the first `host` key holds a string with
        /// something in it.
        struct Root {
            version: bool,
            short_message: bool,
            host: bool,
        }

        /// A value, kept only as whether it is a string with something in it.
        struct Text(bool);

        impl<'de> Deserialize<'de> for Text {
            fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                struct Seen;
                impl<'de> Visitor<'de> for Seen {
                    type Value = Text;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("any JSON value")
                    }

                    fn visit_str<E: Error>(self, text: &str) -> Result<Text, E> {
                        Ok(Text(!text.is_empty()))
                    }

                    fn visit_bool<E: Error>(self, _: bool) -> Result<Text, E> {
                        Ok(Text(false))
                    }

                    fn visit_i64<E: Error>(self, _: i64) -> Result<Text, E> {
                        Ok(Text(false))
                    }

                    fn visit_u64<E: Error>(self, _: u64) -> Result<Text, E> {
                        Ok(Text(false))
                    }

                    fn visit_f64<E: Error>(self, _: f64) -> Result<Text, E> {
                        Ok(Text(false))
                    }

                    fn visit_unit<E: Error>(self) -> Result<Text, E> {
                        Ok(Text(false))
                    }

                    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Text, A::Error> {
                        while seq.next_element::<IgnoredAny>()?.is_some() {}
                        Ok(Text(false))
                    }

                    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Text, A::Error> {
                        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                        Ok(Text(false))
                    }
                }
                de.deserialize_any(Seen)
            }
        }

        impl<'de> Deserialize<'de> for Root {
            fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                struct Members;
                impl<'de> Visitor<'de> for Members {
                    type Value = Root;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a JSON object")
                    }

                    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Root, A::Error> {
                        let mut root = Root {
                            version: false,
                            short_message: false,
                            host: false,
                        };
                        let mut host_seen = false;
                        while let Some(name) = map.next_key::<String>()? {
                            match name.as_str() {
                                "version" => root.version = true,
                                "short_message" => root.short_message = true,
                                "host" if !host_seen => {
                                    host_seen = true;
                                    root.host = map.next_value::<Text>()?.0;
                                    continue;
                                }
                                _ => {}
                            }
                            map.next_value::<IgnoredAny>()?;
                        }
                        Ok(root)
                    }
                }
                de.deserialize_map(Members)
            }
        }

        /// Whether a record that walks to the end is a GELF message in `mode`,
        /// by [`Root`] and not by the walks under test.
        fn is_gelf(record: &[u8], mode: Mode) -> bool {
            let Some(host_required) = mode else {
                return true;
            };
            let root: Root = serde_json::from_slice(record)
                .unwrap_or_else(|error| panic!("{error} on {}", String::from_utf8_lossy(record)));
            root.version && root.short_message && (root.host || !host_required)
        }

        /// One JSON library's walk of a record.
        type Walker =
            for<'a, 'o> fn(&'a [u8], &'o mut dyn FieldSink<'a>, &Ndjson) -> Result<u8, ParseError>;

        /// Whether `record` opens as an object the readers walk.
        fn opens(record: &[u8]) -> bool {
            let next = record.get(crate::sub::core::space::skip_space(record, 1));
            record.first() == Some(&b'{') && matches!(next, Some(b'"' | b'}'))
        }

        /// What the documented order makes of the walk alone on `record`.
        fn documented(record: &[u8], mode: Mode) -> Outcome {
            documented_with(record, mode, parse_sonic)
        }

        /// [`documented`] on the JSON library `walk`.
        fn documented_with(record: &[u8], mode: Mode, walk: Walker) -> Outcome {
            if !opens(record) {
                return Outcome::NoMatch;
            }
            let gelf = mode.is_some();
            let walked = walk(record, &mut Fields::new(), &reader(mode));
            match (walked, brackets(record), gelf) {
                (Ok(_), _, true) if !is_gelf(record, mode) => Outcome::NoMatch,
                (Ok(_), _, _) => Outcome::Done,
                (Err(ParseError::Limit { .. }), _, _)
                | (Err(ParseError::Malformed { .. }), Some(true), _) => Outcome::Limit,
                (Err(ParseError::Malformed { .. }), _, true) => Outcome::NoMatch,
                (Err(ParseError::Malformed { .. }), Some(false), false) => {
                    Outcome::Incomplete(record.len())
                }
                (Err(ParseError::Malformed { offset, .. }), None, false) => {
                    Outcome::Malformed(offset)
                }
                (Err(other), ..) => panic!("{other:?}"),
            }
        }

        /// What a reader gives on `record`, with nothing left in its sink on
        /// an error.
        fn read(record: &[u8], mode: Mode) -> Outcome {
            let mut out = Fields::new();
            let got = if mode.is_some() {
                reader(mode).read_dialect(record, &mut out)
            } else {
                reader(mode).parse(record, &mut out)
            };
            let outcome = match got {
                Ok(Parsed::NoMatch) => Outcome::NoMatch,
                Ok(_) => Outcome::Done,
                Err(ParseError::Limit { .. }) => Outcome::Limit,
                Err(ParseError::Incomplete { len }) => Outcome::Incomplete(len),
                Err(ParseError::Malformed { offset, .. }) => Outcome::Malformed(offset),
                Err(other) => panic!("{other:?}"),
            };
            assert!(
                matches!(outcome, Outcome::Done) || out.is_empty(),
                "{outcome:?} left fields"
            );
            outcome
        }

        /// A key: plain, dotted, empty, escaped quotes, backslashes and
        /// control characters, or a long run of escaped line ends.
        fn key() -> impl Strategy<Value = String> {
            prop_oneof![
                6 => r#""[a-z_]{1,8}""#,
                2 => r#""[a-z]{1,3}\.[a-z]{1,3}""#,
                1 => Just(r#""""#.to_owned()),
                3 => r#""([a-z]|\\n|\\u0001|\\"|\\\\|\\t){1,12}""#,
                1 => (1_usize..3000, any::<bool>()).prop_map(|(n, dot)| {
                    format!("\"{}{}\"", "\\n".repeat(n), if dot { "." } else { "" })
                }),
            ]
        }

        /// A scalar, or a string holding brackets, commas and quotes.
        fn scalar() -> impl Strategy<Value = String> {
            prop_oneof![
                Just("1".to_owned()),
                Just("null".to_owned()),
                Just("true".to_owned()),
                r#""([a-z ,:{}\[\]]|\\"|\\\\){0,16}""#,
            ]
        }

        /// A value up to a few levels deep, an array of many values under one
        /// key, or a chain of arrays near the nesting bound.
        fn value() -> impl Strategy<Value = String> {
            let nested = scalar().prop_recursive(4, 64, 6, |inner| {
                prop_oneof![
                    prop::collection::vec(inner.clone(), 0..6)
                        .prop_map(|items| format!("[{}]", items.join(","))),
                    prop::collection::vec((key(), inner), 0..5).prop_map(|members| {
                        let body: Vec<String> = members
                            .into_iter()
                            .map(|(k, v)| format!("{k}:{v}"))
                            .collect();
                        format!("{{{}}}", body.join(","))
                    }),
                ]
            });
            prop_oneof![
                8 => nested,
                1 => (1_usize..400).prop_map(|n| format!("[{}1]", "1,".repeat(n))),
                1 => (55_usize..75).prop_map(|n| format!("{}1{}", "[".repeat(n), "]".repeat(n))),
            ]
        }

        /// A record: an object of members, then a fault, a cut and junk as
        /// the case picks.
        fn record() -> impl Strategy<Value = Vec<u8>> {
            (
                prop::collection::vec((key(), value()), 1..6),
                any::<prop::sample::Index>(),
                prop::sample::select(vec!["", "!", "]", "}", "\"", "[[[", "x", ",,"]),
                any::<prop::sample::Index>(),
                any::<bool>(),
                prop::sample::select(vec!["", " x", "}", " {\"a\":1}"]),
            )
                .prop_map(|(members, fault_at, fault, cut_at, cut, junk)| {
                    let body: Vec<String> = members
                        .into_iter()
                        .map(|(k, v)| format!("{k}:{v}"))
                        .collect();
                    let mut bytes = format!("{{{}}}", body.join(",")).into_bytes();
                    let at = 1 + fault_at.index(bytes.len() - 1);
                    bytes.splice(at..at, fault.bytes());
                    if cut {
                        bytes.truncate(1 + cut_at.index(bytes.len()));
                    }
                    bytes.extend_from_slice(junk.as_bytes());
                    bytes
                })
        }

        /// What a generated GELF-shaped record holds, worked out from its
        /// members before they are written.
        #[derive(Debug, Clone, Copy)]
        struct Held {
            version: bool,
            short_message: bool,
            /// The first `host` member's value is a string with something in it.
            host: bool,
        }

        impl Held {
            /// What a reader in `mode` makes of a record that parses.
            fn outcome(self, mode: Mode) -> Outcome {
                let gelf = self.version && self.short_message && (self.host || mode != Some(true));
                if mode.is_none() || gelf {
                    Outcome::Done
                } else {
                    Outcome::NoMatch
                }
            }
        }

        /// One generated member and what it adds to [`Held`].
        #[derive(Debug, Clone)]
        enum Member {
            Version,
            ShortMessage,
            /// A member whose key reads as `host`, and whether its value is
            /// a string with something in it.
            Host(String, bool),
            /// Anything else, including keys that only look like `host`.
            Other(String),
        }

        /// A GELF-shaped record: `version`, `short_message` and `host` members
        /// each present or not, `host` repeated, empty, not a string or
        /// nested, with other members, in any order. It comes with what its
        /// members hold.
        fn gelf_record() -> impl Strategy<Value = (Vec<u8>, Held)> {
            let host_key = prop::sample::select(vec!["host", "h\\u006fst"]);
            let lookalike = prop::sample::select(vec!["_host", "Host", "hosts"]);
            let host_value = prop::sample::select(vec![
                ("\"h\"", true),
                ("\"\"", false),
                ("1", false),
                ("null", false),
                ("{\"a\":1}", false),
                ("{\"host\":\"h\"}", false),
                ("[\"h\"]", false),
                ("\"\\u0000\"", true),
                ("\"\\u00e9\"", true),
            ]);
            // Nested shallow enough to walk to the end, with keys that don't read as
            // GELF's own.
            let small = prop_oneof![
                scalar(),
                Just("[1,[2]]".to_owned()),
                Just(r#"{"a":[1]}"#.to_owned())
            ];
            let other = (key(), small).prop_filter("a GELF key", |(k, _)| {
                !matches!(k.as_str(), "\"version\"" | "\"short_message\"" | "\"host\"")
            });
            (
                any::<bool>(),
                any::<bool>(),
                prop::collection::vec((host_key, host_value.clone()), 0..4),
                prop::collection::vec((lookalike, host_value), 0..3),
                prop::collection::vec(other, 0..3),
            )
                .prop_map(|(version, short, hosts, lookalikes, extra)| {
                    let mut members = Vec::new();
                    if version {
                        members.push(Member::Version);
                    }
                    if short {
                        members.push(Member::ShortMessage);
                    }
                    members.extend(
                        hosts
                            .into_iter()
                            .map(|(k, (v, holds))| Member::Host(format!("\"{k}\":{v}"), holds)),
                    );
                    members.extend(
                        lookalikes
                            .into_iter()
                            .map(|(k, (v, _))| Member::Other(format!("\"{k}\":{v}"))),
                    );
                    members.extend(
                        extra
                            .into_iter()
                            .map(|(k, v)| Member::Other(format!("{k}:{v}"))),
                    );
                    members
                })
                .prop_shuffle()
                .prop_map(|members| {
                    let held = Held {
                        version: members.iter().any(|m| matches!(m, Member::Version)),
                        short_message: members.iter().any(|m| matches!(m, Member::ShortMessage)),
                        host: members
                            .iter()
                            .find_map(|m| match m {
                                Member::Host(_, holds) => Some(*holds),
                                _ => None,
                            })
                            .unwrap_or(false),
                    };
                    let text: Vec<&str> = members
                        .iter()
                        .map(|m| match m {
                            Member::Version => r#""version":"1.1""#,
                            Member::ShortMessage => r#""short_message":"m""#,
                            Member::Host(text, _) | Member::Other(text) => text.as_str(),
                        })
                        .collect();
                    (format!("{{{}}}", text.join(",")).into_bytes(), held)
                })
        }

        /// Members the JSON grammar refuses, none of which leaves a bracket or
        /// a quote open.
        const FAULTS: [&str; 7] = [
            r#""f":!"#,
            r#""f" 1"#,
            r#""f":"\q""#,
            r#""f":"\ud800""#,
            r#""f":tru"#,
            "x",
            r#""f":1,,"#,
        ];

        /// One member of a generated record that may be damaged.
        #[derive(Debug, Clone)]
        enum Piece {
            Version,
            ShortMessage,
            /// `host`, and whether its value is a string with something in it.
            Host(bool),
            Fault(&'static str),
            /// A value nested this many arrays deep under the root.
            Nested(usize),
        }

        impl Piece {
            fn text(&self) -> String {
                match self {
                    Self::Version => r#""version":"1.1""#.to_owned(),
                    Self::ShortMessage => r#""short_message":"m""#.to_owned(),
                    Self::Host(true) => r#""host":"h""#.to_owned(),
                    Self::Host(false) => r#""host":"""#.to_owned(),
                    Self::Fault(text) => (*text).to_owned(),
                    Self::Nested(n) => format!(r#""d":{}1{}"#, "[".repeat(*n), "]".repeat(*n)),
                }
            }
        }

        /// What docs/parse.md's table reads from a damaged record: its
        /// causes in order, applied to what the record holds and never to a
        /// walk.
        #[derive(Debug, Clone, Copy)]
        #[allow(
            clippy::struct_excessive_bools,
            reason = "one flag per cause in the table"
        )]
        struct Damage {
            /// A `{` then a key: anything else isn't JSON.
            opens: bool,
            /// A container past 64 levels, the root counted.
            deep: bool,
            /// The root never closes.
            cut: bool,
            /// A member the grammar refuses.
            fault: bool,
            /// The first `host` holds a string with something in it.
            host: bool,
            /// Where the first fault starts in the record.
            fault_at: usize,
        }

        /// What a read gives, apart from where it stopped.
        #[derive(Debug, PartialEq, Eq)]
        enum Class {
            Done,
            NoMatch,
            Limit,
            Incomplete,
            Malformed,
        }

        impl Class {
            const fn of(outcome: &Outcome) -> Self {
                match outcome {
                    Outcome::Done => Self::Done,
                    Outcome::NoMatch => Self::NoMatch,
                    Outcome::Limit => Self::Limit,
                    Outcome::Incomplete(_) => Self::Incomplete,
                    Outcome::Malformed(_) => Self::Malformed,
                }
            }
        }

        impl Damage {
            /// The documented class in `mode`, by the order the table gives.
            fn class(self, mode: Mode) -> Class {
                let gelf = mode.is_some();
                if !self.opens {
                    Class::NoMatch
                } else if self.deep {
                    Class::Limit
                } else if self.cut {
                    if gelf {
                        Class::NoMatch
                    } else {
                        Class::Incomplete
                    }
                } else if self.fault {
                    if gelf {
                        Class::NoMatch
                    } else {
                        Class::Malformed
                    }
                } else if mode == Some(true) && !self.host {
                    Class::NoMatch
                } else {
                    Class::Done
                }
            }
        }

        /// A GELF-shaped record with `version`, `short_message` and `host`
        /// among faults and values nested past or just inside the bound, in
        /// any order so each falls before or after `host`, then cut after any
        /// member or left closed. It comes with what its members hold.
        fn damaged_gelf() -> impl Strategy<Value = (Vec<u8>, Damage)> {
            let extra = prop_oneof![
                prop::sample::select(FAULTS.to_vec()).prop_map(Piece::Fault),
                (60_usize..72).prop_map(Piece::Nested),
            ];
            (
                any::<bool>(),
                prop::collection::vec(extra, 0..4),
                any::<prop::sample::Index>(),
                any::<bool>(),
            )
                .prop_flat_map(|(host, extras, at, cut)| {
                    let mut pieces = vec![Piece::Version, Piece::ShortMessage, Piece::Host(host)];
                    pieces.extend(extras);
                    Just(pieces)
                        .prop_shuffle()
                        .prop_map(move |pieces| (pieces, at, cut))
                })
                .prop_map(|(mut pieces, at, cut)| {
                    if cut {
                        pieces.truncate(1 + at.index(pieces.len()));
                    }
                    let mut record = String::from("{");
                    let mut fault_at = None;
                    for (i, piece) in pieces.iter().enumerate() {
                        if i > 0 {
                            record.push(',');
                        }
                        if matches!(piece, Piece::Fault(_)) && fault_at.is_none() {
                            fault_at = Some(record.len());
                        }
                        record.push_str(&piece.text());
                    }
                    if !cut {
                        record.push('}');
                    }
                    let nested_past =
                        |p: &Piece| matches!(p, Piece::Nested(n) if 1 + n > usize::from(MAX_DEPTH));
                    let damage = Damage {
                        opens: record.as_bytes().get(1) == Some(&b'"'),
                        deep: pieces.iter().any(nested_past),
                        cut,
                        fault: fault_at.is_some(),
                        host: pieces
                            .iter()
                            .find_map(|p| match p {
                                Piece::Host(holds) => Some(*holds),
                                _ => None,
                            })
                            .unwrap_or(false),
                        fault_at: fault_at.unwrap_or(0),
                    };
                    (record.into_bytes(), damage)
                })
        }

        /// The readers' cut check and their read of a failed walk, on the JSON
        /// library `walk`.
        fn checked_with(record: &[u8], mode: Mode, walk: Walker) -> Outcome {
            if !opens(record) {
                return Outcome::NoMatch;
            }
            let gelf = mode.is_some();
            if cut_short(record) {
                return if gelf {
                    Outcome::NoMatch
                } else {
                    Outcome::Incomplete(record.len())
                };
            }
            let walked = walk(record, &mut Fields::new(), &reader(mode));
            let failed = match walked {
                Ok(_) if gelf && !is_gelf(record, mode) => {
                    return Outcome::NoMatch;
                }
                Ok(_) => return Outcome::Done,
                Err(error @ ParseError::Malformed { .. }) => reclassify(record, error),
                Err(error) => error,
            };
            match failed {
                ParseError::Limit { .. } => Outcome::Limit,
                _ if gelf => Outcome::NoMatch,
                ParseError::Incomplete { len } => Outcome::Incomplete(len),
                ParseError::Malformed { offset, .. } => Outcome::Malformed(offset),
                other => panic!("{other:?}"),
            }
        }

        /// A key's text between its quotes: units that decode to more or
        /// fewer bytes than they take, or force the name into quotes, each
        /// repeated.
        fn long_key() -> impl Strategy<Value = String> {
            let slash = '\\';
            let unit = prop::sample::select(vec![
                "k".to_owned(),
                format!("{slash}n"),
                format!("{slash}u002e"),
                format!("{slash}u00e9"),
                format!("{slash}ud83d{slash}ude00"),
                ".".to_owned(),
                format!("{slash}\""),
                "\u{e9}".to_owned(),
                format!("{slash}t"),
            ]);
            let mixed = prop::collection::vec((unit, 1_usize..400), 1..4)
                .prop_map(|parts| parts.into_iter().map(|(unit, n)| unit.repeat(n)).collect());
            // Line ends a `.` puts in quotes, each written in 6 bytes for its 2.
            let grows = (1_usize..600).prop_map(move |n| format!("{slash}n").repeat(n) + ".");
            prop_oneof![3 => mixed, 1 => grows]
        }

        /// A record whose names charge near the budget: objects nested under
        /// long keys, then an array of leaves under one more, with as many
        /// leaves as bring the charge to `scale` times what the budget takes,
        /// as the keys' text estimates it, then cut anywhere or in its last
        /// few bytes, faulted, closed, or nested past the bound.
        fn near_budget() -> impl Strategy<Value = Vec<u8>> {
            (
                prop::collection::vec(long_key(), 1..8),
                1_usize..60,
                // `scale` in hundredths.
                prop::sample::select(vec![
                    30_usize, 40, 50, 60, 80, 90, 99, 100, 101, 110, 200, 350,
                ]),
                prop::sample::select(vec!["1", "\"v\"", "null", "{\"x\":1}", "[1,2]"]),
                prop::sample::select(vec!["cut", "tail", "tail", "fault", "close", "cut-deep"]),
                any::<prop::sample::Index>(),
            )
                .prop_map(|(keys, depth, scale, leaf, end, at)| {
                    let mut head = String::from("{");
                    for k in 0..=depth {
                        head.push('"');
                        head.push_str(&keys[k % keys.len()]);
                        head.push_str(if k < depth { "\":{" } else { "\":[" });
                    }
                    let name: usize = (0..=depth).map(|k| keys[k % keys.len()].len() + 1).sum();
                    let budget = (16 * head.len()).max(1 << 20);
                    let leaves = (budget * scale).div_ceil(100 * name).clamp(1, 4_000);
                    let mut body = head;
                    body.push_str(&vec![leaf; leaves].join(","));
                    let mut bytes = body.into_bytes();
                    match end {
                        "close" => {
                            bytes.push(b']');
                            bytes.extend(std::iter::repeat_n(b'}', depth + 1));
                        }
                        "fault" => {
                            let at = 1 + at.index(bytes.len() - 1);
                            bytes.insert(at, b'!');
                        }
                        "cut-deep" => bytes.extend_from_slice(&b"[".repeat(70)),
                        "tail" => bytes.truncate(bytes.len() - at.index(8.min(bytes.len() - 1))),
                        _ => bytes.truncate(1 + at.index(bytes.len())),
                    }
                    bytes
                })
        }

        /// A `host` counts when the reader asks for one and its first root
        /// `host` key holds a string with something in it, whatever follows.
        #[test]
        fn a_gelf_host_counts_as_documented() {
            let message = |tail: &str| format!(r#"{{"version":"1.1","short_message":"m"{tail}}}"#);
            // (tail, with a host required, without one)
            let cases = [
                (r#","host":"h""#, Outcome::Done, Outcome::Done),
                (r#","h\u006fst":"h""#, Outcome::Done, Outcome::Done),
                ("", Outcome::NoMatch, Outcome::Done),
                (r#","host":"""#, Outcome::NoMatch, Outcome::Done),
                (r#","host":1"#, Outcome::NoMatch, Outcome::Done),
                (r#","host":null"#, Outcome::NoMatch, Outcome::Done),
                (r#","x":{"host":"h"}"#, Outcome::NoMatch, Outcome::Done),
                (r#","_host":"h""#, Outcome::NoMatch, Outcome::Done),
                (r#","host":"h","host":"""#, Outcome::Done, Outcome::Done),
                (r#","host":"","host":"h""#, Outcome::NoMatch, Outcome::Done),
                (r#","host":"h","host":1"#, Outcome::Done, Outcome::Done),
                (r#","host":1,"host":"h""#, Outcome::NoMatch, Outcome::Done),
            ];
            for (tail, required, optional) in cases {
                let record = message(tail).into_bytes();
                for (mode, want) in [(Some(true), required), (Some(false), optional)] {
                    assert_eq!(read(&record, mode), want, "{mode:?} {tail}");
                    assert_eq!(documented(&record, mode), want, "oracle {mode:?} {tail}");
                }
                assert_eq!(read(&record, None), Outcome::Done, "plain {tail}");
            }
        }

        /// A fault, a cut or a value past the bound anywhere in a record
        /// decides its outcome, and a valid `host` before or after it
        /// doesn't change that. Each row is `(record, ndjson, gelf)` with the
        /// class docs/parse.md's table gives, and a rejected read writes
        /// nothing.
        #[test]
        fn a_valid_host_does_not_rescue_a_damaged_record() {
            use Class::{Done, Incomplete, Limit, Malformed, NoMatch};
            let head = r#""version":"1.1","short_message":"m""#;
            let host = r#""host":"h""#;
            let deep = |n: usize| format!(r#""d":{}1{}"#, "[".repeat(n), "]".repeat(n));
            let rows = [
                (format!(r#"{{{head},"x":!,{host}}}"#), Malformed, NoMatch),
                (format!(r#"{{{head},{host},"x":!}}"#), Malformed, NoMatch),
                (format!(r#"{{"x":!,{head},{host}}}"#), Malformed, NoMatch),
                (format!("{{x,{head},{host}}}"), NoMatch, NoMatch),
                (
                    format!(r#"{{"version":"1.1","x" 1,"short_message":"m",{host}}}"#),
                    Malformed,
                    NoMatch,
                ),
                (
                    format!(r#"{{{head},{host},"x":"\ud800"}}"#),
                    Malformed,
                    NoMatch,
                ),
                (format!("{{{head},{},{host}}}", deep(64)), Limit, Limit),
                (format!("{{{head},{host},{}}}", deep(64)), Limit, Limit),
                (format!("{{{head},{},{host}}}", deep(63)), Done, Done),
                (
                    format!(r#"{{{head},"x":!,{host},{}}}"#, deep(64)),
                    Limit,
                    Limit,
                ),
                (
                    format!(r#"{{{head},{},{host},"x":!}}"#, deep(64)),
                    Limit,
                    Limit,
                ),
                (format!("{{{head},{host}"), Incomplete, NoMatch),
                (format!("{{{head}"), Incomplete, NoMatch),
                (format!(r#"{{{head},"x":!,{host}"#), Incomplete, NoMatch),
                (format!("{{{head},{host},{}", deep(64)), Limit, Limit),
            ];
            for (record, plain, gelf) in rows {
                let bytes = record.as_bytes();
                assert_eq!(Class::of(&read(bytes, None)), plain, "plain {record}");
                for mode in [Some(false), Some(true)] {
                    assert_eq!(Class::of(&read(bytes, mode)), gelf, "{mode:?} {record}");
                }
            }
        }

        proptest! {
            #[test]
            fn every_reader_gives_the_documented_order(record in record()) {
                for mode in MODES {
                    prop_assert_eq!(
                        read(&record, mode),
                        documented(&record, mode),
                        "{:?} on {}",
                        mode,
                        String::from_utf8_lossy(&record[..record.len().min(300)])
                    );
                }
            }

            /// A GELF reader's verdict on a record is what its members hold, in
            /// each mode and on each JSON library.
            #[test]
            fn a_gelf_host_is_read_as_documented((record, held) in gelf_record()) {
                let walks: [(&str, Walker); 2] = [("sonic", parse_sonic), ("serde_json", parse_serde)];
                for mode in MODES {
                    let want = held.outcome(mode);
                    prop_assert_eq!(
                        read(&record, mode),
                        want,
                        "{:?} {:?} on {}",
                        mode,
                        held,
                        String::from_utf8_lossy(&record)
                    );
                    for (name, walk) in walks {
                        prop_assert_eq!(
                            checked_with(&record, mode, walk),
                            held.outcome(mode),
                            "{} {:?} {:?} on {}",
                            name,
                            mode,
                            held,
                            String::from_utf8_lossy(&record)
                        );
                    }
                }
            }

            /// A fault, a cut or a value past the bound before or after
            /// `host` gives the class the documented order gives for what the
            /// record holds, on each JSON library, and a rejected read
            /// writes nothing.
            #[test]
            fn a_damaged_gelf_record_is_read_as_documented((record, damage) in damaged_gelf()) {
                let walks: [(&str, Walker); 2] = [("sonic", parse_sonic), ("serde_json", parse_serde)];
                let shown = String::from_utf8_lossy(&record);
                for mode in MODES {
                    let got = read(&record, mode);
                    prop_assert_eq!(Class::of(&got), damage.class(mode), "{:?} {:?} on {}", mode, damage, shown);
                    match got {
                        Outcome::Incomplete(len) => prop_assert_eq!(len, record.len()),
                        Outcome::Malformed(offset) => prop_assert!(
                            (damage.fault_at..=record.len()).contains(&offset),
                            "offset {} outside {}..={} on {}",
                            offset,
                            damage.fault_at,
                            record.len(),
                            shown
                        ),
                        _ => {}
                    }
                    for (name, walk) in walks {
                        prop_assert_eq!(
                            Class::of(&checked_with(&record, mode, walk)),
                            damage.class(mode),
                            "{} {:?} {:?} on {}",
                            name,
                            mode,
                            damage,
                            shown
                        );
                    }
                }
            }

            /// Near the name budget the readers match their copy here, and on
            /// each JSON library the cut check and the read of a failed walk
            /// give what the walk alone gives.
            #[test]
            fn the_cut_check_holds_near_the_name_budget(record in near_budget()) {
                for mode in MODES {
                    prop_assert_eq!(read(&record, mode), checked_with(&record, mode, parse_sonic));
                }
                let walks: [(&str, Walker); 2] = [("sonic", parse_sonic), ("serde_json", parse_serde)];
                for (name, walk) in walks {
                    for mode in MODES {
                        prop_assert_eq!(
                            checked_with(&record, mode, walk),
                            documented_with(&record, mode, walk),
                            "{} {:?} on {} bytes: {}",
                            name,
                            mode,
                            record.len(),
                            String::from_utf8_lossy(&record[..record.len().min(200)])
                        );
                    }
                }
            }
        }
    }
}
