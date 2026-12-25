// Project:   grippo
// File:      crates/grippo/src/sub/record/record.rs
// Purpose:   One record abstraction: the value at a field path, typed, or which miss
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record read by field path, whatever holds it: raw JSON bytes, a raw text
//! line, the fields a parser chain wrote, or raw XML bytes with `xml`.
//!
//! With `parse`, a [`LayerPlan`] reads a field or a body inside one as another
//! format, up to [`MAX_LAYERS`] deep.
//!
//! [`Record`] finds the value at a path, reads below a value found once, and
//! reads a value as a [`Value`] the way a cel context built from JSON types
//! it. A path that finds nothing says why, as a [`Miss`]. Each source is a
//! small `Copy` handle over borrowed data, and a reader generic over
//! [`Record`] is monomorphised per source, so the JSON path costs what a
//! JSON-only reader costs.
//!
//! ```
//! use grippo::Value;
//! use grippo::record::{Json, Kind, Line, Miss, Record};
//!
//! let json = Json::new(br#"{"event":{"dns":{"type":"query"}}}"#);
//! let at = json.find(&["event", "dns", "type"])?;
//! assert_eq!(json.value(at)?, Value::from("query"));
//! assert_eq!(json.kind(json.find(&["event"])?)?, Kind::Map);
//! assert_eq!(json.find(&["host"]), Err(Miss::MissingRoot));
//!
//! let line = Line::new(b"login denied for bob");
//! let at = line.find(&["message"])?;
//! assert_eq!(line.value(at)?, Value::from("login denied for bob"));
//! # Ok::<(), Miss>(())
//! ```

use std::borrow::Cow;
use std::ops::ControlFlow;

use crate::sub::core::Value;

#[cfg(feature = "parse")]
pub(crate) mod fields;
mod json;
mod line;
mod literal_rows;
#[cfg(feature = "parse")]
pub(crate) mod name_lists;
#[cfg(feature = "parse")]
mod nested;
mod reads;
#[cfg(feature = "xml")]
mod xml;

#[doc(hidden)]
pub use crate::sub::record::json::Wanted;
#[cfg(feature = "parse")]
pub use fields::{FieldsAt, FieldsJsonError};
#[cfg(feature = "parse")]
#[doc(hidden)]
pub use fields::{NamesAfter, Spot, names_after, spot, write_strings};
pub use json::Json;
#[doc(hidden)]
pub use json::ReadPlan;
#[doc(hidden)]
pub use json::{WalkBufs, Walked};
pub use line::Line;
pub use literal_rows::LiteralRowSet;
#[cfg(feature = "parse")]
#[doc(hidden)]
pub use nested::FirstRead;
#[cfg(feature = "parse")]
pub(in crate::sub::record) use nested::LIMITS;
#[cfg(feature = "parse")]
pub use nested::{
    LayerCache, LayerError, LayerPlan, Layered, LayeredAt, MAX_LAYERS, Source, SourceAt,
};
pub use reads::{Found, Reads, ReadsBuilder, Slot, Stage};
#[cfg(feature = "xml")]
pub use xml::{Xml, XmlAt};

pub use crate::sub::core::{Kind, Miss};

/// A string literal as [`Record::is_plain_str`] is given it, holding no `"`,
/// `\` or byte below 0x20.
///
/// A JSON string spelling it byte for byte between its quotes is its text with
/// no decode. JSON bars a raw byte below 0x20 from a string.
///
/// ```
/// use grippo::record::PlainLiteral;
///
/// assert_eq!(PlainLiteral::new("web-1").unwrap().as_str(), "web-1");
/// assert!(PlainLiteral::new("a\"b").is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainLiteral(Box<str>);

impl PlainLiteral {
    /// `text` as a plain literal, `None` when it holds a `"`, `\` or byte
    /// below 0x20.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        (!text.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20)).then(|| Self(text.into()))
    }

    /// The literal's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A record whose values are read by field path.
///
/// A path is a slice of keys from the record's root, one key a step: `event`,
/// `dns`, `type` for cel's `event.dns.type`. A key is never split at a dot.
///
/// [`Record::kind`] is what the source holds, and [`Record::value`] and
/// [`Record::value_exact`] read it. Where `value` is `Ok`, its kind is
/// `kind`'s. Where `value_exact` is `Ok`, its kind is `kind`'s too, but for a
/// number it keeps as its text, a [`Value::Str`] where `kind` says
/// [`Kind::Number`].
pub trait Record<'a>: Copy {
    /// Where a value sits, cheap to copy, so a path found once serves every
    /// read at or below it.
    type At: Copy;

    /// The value at `path` from the record's root.
    ///
    /// # Errors
    ///
    /// The [`Miss`] that stopped the read. An empty path is
    /// [`Miss::MissingRoot`].
    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<Self::At, Miss>;

    /// The value at `path` below `at`. An empty path is `at`.
    ///
    /// # Errors
    ///
    /// [`Miss::WrongParentType`] when a step reads into a value that isn't
    /// an object, [`Miss::MissingField`] when a key isn't there, and
    /// [`Miss::Malformed`] when the record is broken where it was read.
    fn find_below<K: AsRef<str>>(self, at: Self::At, path: &[K]) -> Result<Self::At, Miss>;

    /// What the value at `at` is in the source, read without building a
    /// list's or an object's text. Each of grippo's records answers with no
    /// allocation, so a reader asks this before [`Record::value`].
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when the value can't be read.
    fn kind(self, at: Self::At) -> Result<Kind, Miss>;

    /// The value at `at`, read as a cel context built from JSON reads it.
    ///
    /// A number is an int when it fits `i64`, then a uint, then the nearest
    /// double: [`NumberReading::Cel`](crate::number::NumberReading::Cel). A whole number past `u64` is rounded,
    /// so a store that must keep the digits reads [`Record::value_exact`].
    /// A list or an object is its JSON text, which this builds where the
    /// source doesn't hold it as JSON, and checks where it does, so the text
    /// of a [`Value::List`] or [`Value::Map`] is valid JSON. [`Record::text`]
    /// is the raw fragment, with no such promise.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when the value can't be read or a list's or
    /// object's text isn't valid JSON, and [`Miss::Refused`] for a value with
    /// none, a layer's whole record.
    fn value(self, at: Self::At) -> Result<Value<'a>, Miss>;

    /// The value at `at`, read without rounding an integer:
    /// [`NumberReading::Exact`](crate::number::NumberReading::Exact).
    ///
    /// A number is an int when it fits `i64`, then a uint, and a float is a
    /// double. A number outside those, a whole number past `u64` or a float
    /// past `f64`, is a [`Value::Str`] holding its text as written. Every
    /// other value reads as [`Record::value`] reads it. A `Fields` value
    /// reads under its hint, as `number_from_hint` does: `Int` is whole and
    /// `Float` is a double. A list or an object is JSON text that keeps its
    /// numbers as written: a JSON source's own text, or one built from a
    /// parser's fields, where an `Int` field is written from its digits and a
    /// `Float` field spelled as a JSON number as spelled. A number in it past
    /// `f64` is a string holding its text, so the text stays JSON that
    /// `serde_json` reads.
    ///
    /// An implementation has to say what it reads, so a source can't hand a
    /// store a rounded integer by leaving it out. A source whose values are
    /// all strings returns `value`.
    ///
    /// # Errors
    ///
    /// As [`Record::value`].
    fn value_exact(self, at: Self::At) -> Result<Value<'a>, Miss>;

    /// [`Record::value`] for a value that isn't a list or an object, and
    /// `None` for one that is, with no text built, in one read where the
    /// source can. grippo's engines read a compared value through it.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when the value can't be read.
    #[doc(hidden)]
    fn scalar(self, at: Self::At) -> Result<Option<Value<'a>>, Miss> {
        match self.kind(at)? {
            Kind::List | Kind::Map => Ok(None),
            _ => self.value(at).map(Some),
        }
    }

    /// The value at path `i` of `reads`, found on its own: what [`Record::find`]
    /// gives for it. A source that holds the set in a compiled form reads
    /// through that. The default is `find`.
    #[doc(hidden)]
    fn find_in(self, reads: &Reads, i: usize) -> Result<Self::At, Miss> {
        reads
            .path_at(i)
            .map_or(Err(Miss::MissingRoot), |path| self.find(path))
    }

    /// Whether the value at `at` is a string whose text is `plain`, seen with
    /// no decode. `None` when the caller reads the value to know, which a
    /// record may always answer.
    fn is_plain_str(self, at: Self::At, plain: &PlainLiteral) -> Option<bool> {
        let _ = (at, plain);
        None
    }

    /// The text of the string at `at` where it reads with no decode. `None`
    /// for any other value, which the caller reads.
    #[doc(hidden)]
    fn plain_str(self, at: Self::At) -> Option<&'a str> {
        let _ = at;
        None
    }

    /// The value at `at` as text: a string decoded, a number or bool as the
    /// record writes it, a list or object as JSON. A list's or object's text
    /// is the record's own fragment, read by its brackets and quotes alone,
    /// so it isn't checked as [`Record::value`] checks it.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when the value can't be read.
    fn text(self, at: Self::At) -> Result<Cow<'a, str>, Miss>;

    /// Calls `visit` once with each distinct key of the object at `at`, in no
    /// set order. `at` is an object: [`Record::kind`] says [`Kind::Map`].
    ///
    /// The default reads the keys of [`Record::text`] as JSON, the text of an
    /// object in every source but a layer's whole record in a format that
    /// isn't JSON. That record reads its keys from its own format, the ones
    /// [`Record::find`] reaches below it.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when the keys can't be read.
    fn visit_keys(self, at: Self::At, visit: &mut dyn FnMut(&str)) -> Result<(), Miss> {
        json_keys(&self.text(at)?, visit)
    }

    /// Whether [`Record::find_some`] and [`Record::find_all`] read the set
    /// together for less than a [`Record::find`] of each path. A [`Stage`]
    /// calls `find_some` only then, and else finds each slot it fills or is
    /// asked for, one `find` for a path.
    const ONE_PASS: bool = false;

    /// The size of set from which a [`Stage`] over a [`Record::ONE_PASS`]
    /// source reads every path with [`Record::find_all`] on its first ask, once
    /// for the record. A stage can't know how many paths will be asked, and the
    /// pass reads all of them, so a source sets it only where a pass costs about
    /// what one [`Record::find`] does. The default finds each path asked for.
    const EAGER_MIN: usize = usize::MAX;

    /// Every path of `reads`, in one pass where the source can: `out(i, found)`
    /// is called once for each path `i`, with what [`Record::find`] gives for
    /// it. The default finds each path in turn.
    ///
    /// Raw JSON and XML give what `find` gives for each path alone, whatever
    /// else the record holds: whole, cut short, broken anywhere or not UTF-8.
    fn find_all<F: FnMut(usize, Result<Self::At, Miss>)>(self, reads: &Reads, mut out: F) {
        for (i, path) in reads.paths().enumerate() {
            out(i, self.find(path));
        }
    }

    /// The paths of `reads` that `wanted` names, in one pass where the source
    /// can: `out(i, found)` is called once for each such path `i`, and for no
    /// other, with what [`Record::find`] gives for it. A source that reads the
    /// set together skips the paths not wanted where that saves a read. The
    /// default is [`Record::find_all`] where every path is wanted, and a
    /// [`Record::find_in`] for each path wanted otherwise.
    ///
    /// Returns `true` where a wanted path `out` got no call for is
    /// [`Miss::MissingRoot`], so the caller fills those in one pass. The
    /// default calls `out` for every wanted path and returns `false`.
    #[doc(hidden)]
    fn find_some<F: FnMut(usize, Result<Self::At, Miss>)>(
        self,
        reads: &Reads,
        wanted: &Wanted,
        mut out: F,
    ) -> bool {
        if wanted.is_all() {
            self.find_all(reads, out);
            return false;
        }
        for i in (0..reads.len()).filter(|&i| wanted.has(i)) {
            out(i, self.find_in(reads, i));
        }
        false
    }

    /// [`Record::find_all`] for a caller that may need no more once it has some
    /// of the values: past a call of `out` that breaks, a source that can stop
    /// reads no further. It may still call `out`, which ignores it. The default
    /// reads every path.
    #[doc(hidden)]
    fn find_until<F>(self, reads: &Reads, mut out: F)
    where
        F: FnMut(usize, Result<Self::At, Miss>) -> ControlFlow<()>,
    {
        self.find_all(reads, |i, got| _ = out(i, got));
    }

    /// The raw JSON bytes this record reads, and how a value's JSON text in
    /// them becomes an `At`, for a reader that finds many paths in one pass.
    #[doc(hidden)]
    #[allow(
        clippy::type_complexity,
        reason = "a byte slice and a converter, named once here"
    )]
    fn raw_json(self) -> Option<(&'a [u8], fn(&'a str) -> Self::At)> {
        None
    }
}

/// A name [`Walk::walk_named`] hands over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Name<'n> {
    /// A name as written, such as an XML element's.
    Literal(&'n [u8]),
    /// A field's name: a path of keys, each read on its own.
    Path(&'n [u8]),
    /// Text the record holds that is neither a name nor a node's value, such
    /// as an XML namespace declaration's URI, decoded.
    Context(&'n [u8]),
}

/// What a [`KeyPath`] hands each key to: `Break` once it needs no more.
#[doc(hidden)]
pub type KeyVisit<'v> = &'v mut dyn FnMut(&str) -> ControlFlow<()>;

/// Visits the keys of a node's path, root first, as a walk's nodes are keyed,
/// until the visit breaks.
#[doc(hidden)]
pub type KeyPath<'k> = &'k dyn Fn(KeyVisit<'_>) -> ControlFlow<()>;

/// The [`KeyPath`] of the value a [`Name`] belongs to: a scrub reads the name
/// where it reads that value. `None` where the walk can't place the name.
#[doc(hidden)]
pub type NameKeys<'k> = Option<KeyPath<'k>>;

/// One value a walk reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Node<'a, At> {
    /// How many containers hold it below the record's root: 0 for a root
    /// member.
    pub depth: usize,
    /// Its key in an object, `None` for a list element.
    pub key: Option<Cow<'a, str>>,
    /// What it is.
    pub kind: Kind,
    /// Where it sits, for [`Record::text`] and a write-back.
    pub at: At,
    /// Whether its key is a value the record holds, as an XML element a
    /// keyed rule names by its attribute's value is keyed.
    key_is_value: bool,
    /// Where its key is written, when a write-back can put text there.
    key_at: Option<At>,
}

impl<'a, At> Node<'a, At> {
    /// A node `depth` containers below the root, with its `key` in an object
    /// (`None` for a list element), what it is, and where it sits.
    ///
    /// A [`Walk`] of a record of your own builds each node it visits with
    /// this.
    #[must_use]
    pub const fn new(depth: usize, key: Option<Cow<'a, str>>, kind: Kind, at: At) -> Self {
        Self {
            depth,
            key,
            kind,
            at,
            key_is_value: false,
            key_at: None,
        }
    }

    /// The node with its key a value the record holds, as an XML element a
    /// keyed rule names by its attribute's value is keyed.
    #[doc(hidden)]
    #[must_use]
    pub const fn keyed_by_value(mut self) -> Self {
        self.key_is_value = true;
        self
    }

    /// Whether the node's key is a value the record holds, as an XML
    /// element a keyed rule names by its attribute's value is keyed.
    #[doc(hidden)]
    #[must_use]
    pub const fn key_is_value(&self) -> bool {
        self.key_is_value
    }
}

impl<At: Copy> Node<'_, At> {
    /// Where the node's key is written, for a write-back to replace it as it
    /// replaces a string: a JSON key with its quotes, or the attribute value
    /// a keyed rule names an XML element by. `None` for a key no write-back
    /// can hold text in: an XML name, or a field's name.
    #[doc(hidden)]
    #[must_use]
    pub const fn key_at(&self) -> Option<At> {
        self.key_at
    }
}

/// A record whose every value can be reached.
///
/// A node's path is the keys of the nodes above it, then its own. A list
/// element adds no key, so it takes its list's path.
pub trait Walk<'a>: Record<'a> {
    /// Calls `visit` with every value in document order, a container before
    /// its members. The root's members are at depth 0. A JSON root that
    /// isn't an object is one keyless node at depth 0.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when the record is broken anywhere, found before
    /// `visit` is first called.
    fn walk<F: FnMut(Node<'a, Self::At>)>(self, visit: F) -> Result<(), Miss>;

    /// [`Walk::walk`], handing `names` each name the record holds that no
    /// value does and no write-back can replace: an XML element's or
    /// attribute's name, whole and each part split at its `:`, and a
    /// processing instruction's target, as [`Name::Literal`], and a field's
    /// name as [`Name::Path`]. An XML namespace declaration's value, which
    /// is no node, goes as [`Name::Context`]. A JSON object's key is its
    /// node's, at [`Node::key_at`]. Each name comes with the path of the
    /// value it belongs to, [`NameKeys`].
    #[doc(hidden)]
    fn walk_named<F: FnMut(Node<'a, Self::At>)>(
        self,
        visit: F,
        _names: &dyn Fn(Name<'_>, NameKeys<'_>),
    ) -> Result<(), Miss> {
        self.walk(visit)
    }

    /// Whether every part the last walk visited read as its format. `false`
    /// when a walk read a part as plain text instead: a `Hint::Json` field
    /// that doesn't parse, a layer that opened and didn't walk, or a layer
    /// its parser's hint or its format's own marker named that the format
    /// then refused. A scrub fails closed on a record that didn't read whole.
    fn read_whole(self) -> bool {
        true
    }

    /// The value at `at` as [`Record::text`] gives it, as bytes. A source
    /// that holds a string's bytes gives them as they are, UTF-8 or not.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when the value can't be read.
    fn bytes(self, at: Self::At) -> Result<Cow<'a, [u8]>, Miss> {
        self.text(at).map(text_bytes)
    }

    /// Whether `a` and `b` are one place in the record, by position, so two
    /// equal values at two places are two places. A source that gives one
    /// place two `At`s, such as a field and the root of the JSON it holds,
    /// says so here.
    #[doc(hidden)]
    fn same_place(self, a: Self::At, b: Self::At) -> bool
    where
        Self::At: PartialEq,
    {
        a == b
    }

    /// The bytes a layer mounted at `at` opens from: [`Walk::bytes`] where
    /// they hold all of the value, every value the walk visits below it and
    /// any text beside them. [`Miss::Malformed`] where they don't, so the
    /// layer stays shut and the record reads as unread.
    #[doc(hidden)]
    fn mount_bytes(self, at: Self::At) -> Result<Cow<'a, [u8]>, Miss> {
        self.bytes(at)
    }

    /// Whether the value at `at` is text beside a child element, which makes
    /// its element read as one string holding the text inside it.
    #[doc(hidden)]
    fn mixed_text(self, _at: Self::At) -> bool {
        false
    }

    /// `false` only where the string at `at` opens no JSON object or array,
    /// told without decoding it.
    #[doc(hidden)]
    fn may_open_json(self, _at: Self::At) -> bool {
        true
    }

    /// Calls `visit` with each key a walk passed over without visiting it
    /// that is a value the record holds: a keyed XML element's key below a
    /// mount whose layer was walked in its place.
    #[doc(hidden)]
    fn passed_keys(self, _visit: &mut dyn FnMut(&str)) {}

    /// Whether the value at `at` is character data a reader joins with the
    /// character data beside it in document order, as an XML element's
    /// string value holds all the text inside it.
    #[doc(hidden)]
    fn character_data(self, _at: Self::At) -> bool {
        false
    }

    /// Appends to `out` the character data a reader joins between `before`
    /// and `at`, two [`Walk::character_data`] values in document order, that
    /// no value holds: the white space between XML elements.
    #[doc(hidden)]
    fn character_data_between(self, _before: Self::At, _at: Self::At, _out: &mut Vec<u8>) {}

    /// Whether the value at `at` is left out of the bytes
    /// [`Walk::mount_bytes`] gives for a list or object holding it, so a walk
    /// that reads that list or object as a layer visits it beside the layer:
    /// an XML comment or processing instruction.
    #[doc(hidden)]
    fn outside_mount(self, _at: Self::At) -> bool {
        false
    }
}

fn text_bytes(text: Cow<'_, str>) -> Cow<'_, [u8]> {
    match text {
        Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
        Cow::Owned(s) => Cow::Owned(s.into_bytes()),
    }
}

fn json_keys(obj: &str, visit: &mut dyn FnMut(&str)) -> Result<(), Miss> {
    let (mut keys, mut object) = (Vec::new(), false);
    json::values_once(obj, |level, key, kind| match level {
        0 => object = kind == Kind::Map,
        1 => keys.extend(key.map(|(name, _)| name)),
        _ => {}
    })?;
    if !object {
        return Err(Miss::Malformed);
    }
    keys.sort_unstable();
    keys.dedup();
    for key in &keys {
        visit(key);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
