// Project:   grippo
// File:      crates/grippo/src/sub/record/record/nested.rs
// Purpose:   A record whose fields and bodies read as other formats, layer on layer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Layers named with the chain grammar, read lazily as one record.
//!
//! `ndjson > field("doc"):xml` reads the record as JSON and its field `doc`
//! as an XML document, so `doc.Event.ID` is the element `ID` in that
//! document. A field hop's layer sits at its field. A hop with no selector
//! reads the body the parser before it handed on, and sits at the key its
//! prefix names, the parser's name by default, as a parse writes it:
//! `syslog > cef` puts the CEF fields at `cef`. `ndjson` and `xml` are read
//! in place as [`Json`] and [`Xml`]. Any other name is a parser from the
//! registry, and its fields are read as [`Fields`] are.
//!
//! A layer opens the first time a path reaches into it, once a record, into
//! the [`LayerCache`] the caller holds for that record. Its bytes are
//! borrowed when the value holds no escape, and decoded once otherwise. A
//! value that isn't the layer's format reads as the plain value it is.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::sub::core::Value;
use thiserror::Error;

use crate::sub::plan::plan::{Chain, ChainError, FallbackConfig, FormatChoice, HopConfig};
use crate::sub::record::parse::{FieldBuffers, Fields, Parsed, Parser, Resolve, ResolveError};
use crate::sub::record::path::keys;

use super::fields::{json_unread, root_keys};
use super::{
    FieldsAt, Json, KeyPath, KeyVisit, Kind, Miss, Name, NameKeys, Node, Record, Walk, json_keys,
};
#[cfg(feature = "xml")]
use super::{Xml, XmlAt};

/// The most hops a chain of layers may have.
pub const MAX_LAYERS: usize = 8;

/// The most keys a field hop's path may have.
const MAX_MOUNT_KEYS: usize = 64;

/// A mount progress meaning the path left the next layer's mount.
const OFF: u8 = u8::MAX;

/// Why a chain can't be read as layers.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LayerError {
    /// The chain string doesn't read.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// A parser it names can't be built.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    /// A hop a record can't be read through.
    #[error("hop {hop}: {reason}")]
    Unsupported {
        /// The hop, from 0.
        hop: usize,
        /// Why.
        reason: &'static str,
    },
}

/// The layers a chain names, compiled once and shared across records.
pub struct LayerPlan {
    layers: Vec<Layer>,
}

struct Layer {
    /// Tried in order: the first that reads the bytes opens the layer.
    formats: Vec<Format>,
    /// Keys from the layer before's root: its field, or the body's one key.
    /// Empty for a body a decoder handed on, which sits where the decoder does.
    mount: Vec<String>,
    /// Whether it reads the body the layer before handed on.
    body: bool,
    /// Whether every format it names decodes, so it writes no field and hands
    /// on bytes of its own.
    decodes: bool,
}

struct Format {
    name: String,
    read: Read,
}

enum Read {
    Json,
    #[cfg(feature = "xml")]
    Xml,
    Parser(Arc<dyn Parser>),
}

impl fmt::Debug for LayerPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.layers.iter().map(|l| {
                let names: Vec<&str> = l.formats.iter().map(|f| f.name.as_str()).collect();
                (names, &l.mount, l.body)
            }))
            .finish()
    }
}

impl LayerPlan {
    /// The layers a chain string names, its parsers from `resolve`.
    ///
    /// # Errors
    ///
    /// [`LayerError`] when the chain doesn't read, a parser can't be built,
    /// or a hop has no one place in the record: `each`, `auto`, a fallback
    /// other than `raw`, a prefix on the first hop or a field hop, a body
    /// hop after formats that hand none on, or a field in XML named by an
    /// index, a predicate, a namespace prefix or a wildcard.
    pub fn from_chain(text: &str, resolve: &dyn Resolve) -> Result<Self, LayerError> {
        let chain: Chain = text.parse()?;
        Self::compile(&chain, resolve)
    }

    /// The layers a list of hops names, as [`LayerPlan::from_chain`].
    ///
    /// # Errors
    ///
    /// As [`LayerPlan::from_chain`].
    pub fn compile(hops: &[HopConfig], resolve: &dyn Resolve) -> Result<Self, LayerError> {
        let unsupported = |hop, reason| Err(LayerError::Unsupported { hop, reason });
        if hops.is_empty() {
            return unsupported(0, "a chain names at least one hop");
        }
        if hops.len() > MAX_LAYERS {
            return unsupported(MAX_LAYERS, "more hops than MAX_LAYERS");
        }
        let mut layers: Vec<Layer> = Vec::with_capacity(hops.len());
        for (i, hop) in hops.iter().enumerate() {
            if hop.reads_many() {
                return unsupported(
                    i,
                    "`each`, a list or a glob of fields reads many values, so its layer has no one place",
                );
            }
            if !matches!(hop.fallback, None | Some(FallbackConfig::Raw)) {
                return unsupported(
                    i,
                    "a layer that doesn't open reads as its value: only `raw`",
                );
            }
            let FormatChoice::Named(names) = &hop.format else {
                return unsupported(i, "`auto` picks a format per record: name the formats");
            };
            let Some(first) = names.first() else {
                return unsupported(i, "a hop names at least one format");
            };
            let formats = names
                .iter()
                .map(|name| Format::resolve(name, hop, resolve))
                .collect::<Result<Vec<Format>, ResolveError>>()?;
            let (mount, body) = match (i, &hop.field, &hop.prefix) {
                (0, Some(_), _) => return unsupported(0, "the first hop reads the record"),
                (0, None, Some(p)) if !p.is_empty() => {
                    return unsupported(0, "the first hop's layer is the record's root");
                }
                (0, None, _) => (Vec::new(), false),
                (_, Some(_), Some(_)) => {
                    return unsupported(i, "a field hop's layer sits at its field");
                }
                (_, Some(_), None) => {
                    let field = hop.field_name().unwrap_or_default();
                    let mount: Vec<String> = keys(&field).map(Cow::into_owned).collect();
                    if mount.len() > MAX_MOUNT_KEYS {
                        return unsupported(i, "the field has too many keys");
                    }
                    #[cfg(feature = "xml")]
                    if layers[i - 1]
                        .formats
                        .iter()
                        .any(|f| matches!(f.read, Read::Xml))
                        && !mount.iter().all(|key| xml_name(key))
                    {
                        return unsupported(
                            i,
                            "a field in XML is local names, with no index, predicate, prefix or wildcard",
                        );
                    }
                    (mount, false)
                }
                (_, None, prefix) => {
                    let key = prefix
                        .as_deref()
                        .map_or(first.as_str(), |p| p.strip_suffix('.').unwrap_or(p));
                    let mut mount = keys(key);
                    let (Some(key), None) = (mount.next(), mount.next()) else {
                        return unsupported(i, "a body's prefix is one key");
                    };
                    if key.is_empty() {
                        return unsupported(i, "a body's prefix is one key");
                    }
                    let before = &layers[i - 1];
                    let parser_before = before
                        .formats
                        .iter()
                        .any(|f| matches!(&f.read, Read::Parser(p) if p.hands_on_body()));
                    if !parser_before {
                        return unsupported(i, "no format of the hop before hands on a body");
                    }
                    if before.decodes {
                        (Vec::new(), true)
                    } else {
                        (vec![key.into_owned()], true)
                    }
                }
            };
            let decodes = formats
                .iter()
                .all(|f| matches!(&f.read, Read::Parser(p) if p.decodes()));
            layers.push(Layer {
                formats,
                mount,
                body,
                decodes,
            });
        }
        Ok(Self { layers })
    }

    /// The record in `record`, read through these layers. The first hop's
    /// format reads it at once, and the rest open as a path reaches them.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when no format of the first hop reads `record`.
    pub fn open<'a>(
        &'a self,
        record: &'a [u8],
        cache: &'a LayerCache<'a>,
    ) -> Result<Layered<'a, Source<'a>>, Miss> {
        let slot = &cache.slots[0];
        let opened = *slot.open.get_or_init(|| {
            cache.opened.fetch_add(1, Ordering::Relaxed);
            open_bytes(&self.layers[0].formats, record, slot, None, cache.whole).ok()
        });
        let base = opened.filter(|o| !o.torn).ok_or(Miss::Malformed)?;
        Ok(Layered {
            base: Source(base.source),
            layers: self,
            cache,
            torn: false,
        })
    }

    /// `base`, a record the caller already holds in the first hop's format,
    /// read through these layers: a [`Json`] for `ndjson` keeps JSON's own
    /// reads for every path that stays in it. A body the first hop hands on
    /// isn't known this way, so a body hop after it reads nothing.
    ///
    /// A JSON `base` is held to what [`LayerPlan::open`] holds a JSON first
    /// layer to: a record that opens with a byte order mark, doesn't end as it
    /// began, or under [`LayerCache::checked`] isn't one whole document,
    /// answers every read with [`Miss::Malformed`].
    #[must_use]
    pub fn over<'a, R: Walk<'a>>(&'a self, base: R, cache: &'a LayerCache<'a>) -> Layered<'a, R> {
        let torn = base.raw_json().is_some_and(|(bytes, _)| {
            bytes.starts_with(b"\xEF\xBB\xBF")
                || !if cache.whole {
                    Json::is_valid(bytes)
                } else {
                    Json::is_closed(bytes)
                }
        });
        Layered {
            base,
            layers: self,
            cache,
            torn,
        }
    }

    /// How many layers there are, the record's own included.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.layers.len()
    }

    /// Never: a chain names at least one layer.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }
}

impl Format {
    fn resolve(name: &str, hop: &HopConfig, resolve: &dyn Resolve) -> Result<Self, ResolveError> {
        let read = match name {
            "ndjson" => Read::Json,
            #[cfg(feature = "xml")]
            "xml" => Read::Xml,
            _ => Read::Parser(resolve.resolve(name, hop.settings.get(name))?),
        };
        Ok(Self {
            name: name.to_owned(),
            read,
        })
    }
}

/// The layers one record opened. Hold one per record: it is filled as paths
/// reach into layers, and borrowed by everything read from them.
#[derive(Debug, Default)]
pub struct LayerCache<'a> {
    slots: [Slot<'a>; MAX_LAYERS],
    opened: AtomicUsize,
    /// A layer read as a plain value although its format named it: it opened
    /// and didn't walk, or its hint or marker named a format that refused it.
    unread: AtomicBool,
    /// Keys a walk passed over below a mount, where a layer was walked in
    /// their values' place, that are values the record holds, each once
    /// however often the record is walked.
    passed: Mutex<BTreeSet<Cow<'a, str>>>,
    /// Check each JSON layer is one whole document when it opens, which costs
    /// a scan of it.
    whole: bool,
}

impl<'a> LayerCache<'a> {
    /// Keeps `key`, a value the record holds, that a walk passed over.
    fn pass(&self, key: Cow<'a, str>) {
        let mut passed = self.passed.lock().unwrap_or_else(PoisonError::into_inner);
        passed.insert(key);
    }

    /// The keys walks passed over, copied so no lock is held while they're read.
    fn passed(&self) -> Vec<Cow<'a, str>> {
        let passed = self.passed.lock().unwrap_or_else(PoisonError::into_inner);
        passed.iter().cloned().collect()
    }
}

impl LayerCache<'_> {
    /// An empty cache. A JSON layer opens if it ends as it began, as an
    /// object, so a lookup into one cut short or with text after it is
    /// [`Miss::Malformed`], as its walk is.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty cache that also checks each JSON layer is one whole
    /// document, so a stray comma or any fault after a value found is
    /// [`Miss::Malformed`] too. It scans the layer when it opens: 13,981
    /// instructions on a record of 15 fields, where a lookup of one key in
    /// it costs 4,928.
    #[must_use]
    pub fn checked() -> Self {
        Self {
            whole: true,
            ..Self::default()
        }
    }

    /// How many times a layer was opened, each layer at most once.
    #[must_use]
    pub fn opened(&self) -> usize {
        self.opened.load(Ordering::Relaxed)
    }

    /// Whether no layer was read as a plain value although its format named
    /// it, and no parser's layer holds a `Hint::Json` field that doesn't parse.
    fn read_whole(&self) -> bool {
        !self.unread.load(Ordering::Relaxed)
            && self
                .slots
                .iter()
                .all(|s| s.fields.get().is_none_or(|f| !json_unread(f)))
    }

    /// What the record's first layer opened as, `None` when it didn't open.
    #[doc(hidden)]
    pub fn first_read(&self) -> Option<FirstRead> {
        let opened = self.slots[0].open.get().copied().flatten()?;
        Some(match opened.source {
            Src::Json(_) => FirstRead::Json,
            #[cfg(feature = "xml")]
            Src::Xml(_) => FirstRead::Xml,
            Src::Fields(_) => FirstRead::Fields,
        })
    }
}

/// What a record's first layer opened as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstRead {
    /// Raw JSON.
    Json,
    /// Raw XML.
    #[cfg(feature = "xml")]
    Xml,
    /// A parser's fields.
    Fields,
}

#[derive(Debug, Default)]
struct Slot<'a> {
    /// The layer's bytes, when its value had to be decoded.
    decoded: OnceLock<Vec<u8>>,
    /// The body its parser handed on, when it decoded one.
    body: OnceLock<Vec<u8>>,
    /// The fields its parser wrote.
    fields: OnceLock<Fields<'a>>,
    /// `None` when no format read it.
    open: OnceLock<Option<Opened<'a>>>,
}

#[derive(Debug, Clone, Copy)]
struct Opened<'a> {
    bytes: &'a [u8],
    source: Src<'a>,
    /// Which of the hop's formats read it.
    format: usize,
    /// The body its parser handed on: a span of `bytes`, or decoded bytes.
    body: Option<&'a [u8]>,
    /// The body's format, when the parser named it.
    hint: Option<&'static str>,
    /// A JSON document that isn't whole, so no read of it is answered.
    torn: bool,
}

/// Why no format of a layer read its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unopened {
    /// Nothing named them as a format: they are a plain value.
    Plain,
    /// The hint before them, or a format's own marker, named them as a
    /// format, and that format refused them.
    Broken,
}

/// Opens `bytes` with the first of `formats` that reads them. `hint` is the
/// format the layer before's parser named for them.
fn open_bytes<'a>(
    formats: &[Format],
    bytes: &'a [u8],
    slot: &'a Slot<'a>,
    hint: Option<&str>,
    whole: bool,
) -> Result<Opened<'a>, Unopened> {
    // A byte order mark ahead of JSON opens the layer torn, as a first layer with one is.
    let bom = bytes.starts_with(b"\xEF\xBB\xBF");
    let first = Json::without_bom(bytes)
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .copied();
    let mut named = false;
    for (format, f) in formats.iter().enumerate() {
        let read = match &f.read {
            Read::Json => matches!(first, Some(b'{' | b'[')).then_some((
                Src::Json(Json::new(bytes)),
                None,
                None,
            )),
            #[cfg(feature = "xml")]
            Read::Xml => (first == Some(b'<')).then_some((Src::Xml(Xml::new(bytes)), None, None)),
            Read::Parser(parser) => {
                let mut fields = FieldBuffers::new().open(bytes);
                let read = match parser.parse(bytes, &mut fields) {
                    Ok(Parsed::Done) => Some((None, None)),
                    Ok(Parsed::Body { span, format }) => bytes.get(span).map(|b| (Some(b), format)),
                    Ok(Parsed::Decoded(decoded)) => {
                        let hint = decoded.format();
                        let body = slot.body.get_or_init(|| decoded.into_vec()).as_slice();
                        Some((Some(body), hint))
                    }
                    _ => None,
                };
                named |= read.is_none() && parser.signature().marks(bytes);
                read.map(|(body, hint)| {
                    (Src::Fields(slot.fields.get_or_init(|| fields)), body, hint)
                })
            }
        };
        let Some((source, body, body_hint)) = read else {
            named |= hint == Some(f.name.as_str());
            continue;
        };
        return Ok(Opened {
            bytes,
            source,
            format,
            body,
            hint: body_hint,
            torn: matches!(source, Src::Json(_))
                && (bom
                    || !if whole {
                        Json::is_valid(bytes)
                    } else {
                        Json::is_closed(bytes) && (first != Some(b'[') || list_closed(bytes))
                    }),
        });
    }
    Err(if named {
        Unopened::Broken
    } else {
        Unopened::Plain
    })
}

/// Whether a JSON list ends with its `]`, ignoring white space.
fn list_closed(bytes: &[u8]) -> bool {
    let last = bytes
        .iter()
        .rev()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    last == Some(&b']')
}

impl Opened<'_> {
    /// What the layer's whole record is: a JSON list, or an object.
    fn root_kind(&self) -> Kind {
        let first = Json::without_bom(self.bytes)
            .iter()
            .find(|b| !b.is_ascii_whitespace());
        if matches!(self.source, Src::Json(_)) && first == Some(&b'[') {
            Kind::List
        } else {
            Kind::Map
        }
    }
}

/// One layer's record: JSON, XML or a parser's fields.
#[derive(Debug, Clone, Copy)]
pub struct Source<'a>(Src<'a>);

#[derive(Debug, Clone, Copy)]
enum Src<'a> {
    Json(Json<'a>),
    #[cfg(feature = "xml")]
    Xml(Xml<'a>),
    Fields(&'a Fields<'a>),
}

/// Where a value sits in a [`Source`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceAt<'a>(SrcAt<'a>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SrcAt<'a> {
    Json(&'a str),
    #[cfg(feature = "xml")]
    Xml(XmlAt),
    Fields(FieldsAt<'a>),
}

impl<'a> Record<'a> for Source<'a> {
    type At = SourceAt<'a>;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<SourceAt<'a>, Miss> {
        Ok(SourceAt(match self.0 {
            Src::Json(r) => SrcAt::Json(r.find(path)?),
            #[cfg(feature = "xml")]
            Src::Xml(r) => SrcAt::Xml(r.find(path)?),
            Src::Fields(r) => SrcAt::Fields(r.find(path)?),
        }))
    }

    fn find_below<K: AsRef<str>>(self, at: SourceAt<'a>, path: &[K]) -> Result<SourceAt<'a>, Miss> {
        Ok(SourceAt(match (self.0, at.0) {
            (Src::Json(r), SrcAt::Json(at)) => SrcAt::Json(r.find_below(at, path)?),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => SrcAt::Xml(r.find_below(at, path)?),
            (Src::Fields(r), SrcAt::Fields(at)) => SrcAt::Fields(r.find_below(at, path)?),
            _ => return Err(Miss::Malformed),
        }))
    }

    fn kind(self, at: SourceAt<'a>) -> Result<Kind, Miss> {
        match (self.0, at.0) {
            (Src::Json(r), SrcAt::Json(at)) => r.kind(at),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.kind(at),
            (Src::Fields(r), SrcAt::Fields(at)) => r.kind(at),
            _ => Err(Miss::Malformed),
        }
    }

    fn value(self, at: SourceAt<'a>) -> Result<Value<'a>, Miss> {
        match (self.0, at.0) {
            (Src::Json(r), SrcAt::Json(at)) => r.value(at),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.value(at),
            (Src::Fields(r), SrcAt::Fields(at)) => r.value(at),
            _ => Err(Miss::Malformed),
        }
    }

    fn value_exact(self, at: SourceAt<'a>) -> Result<Value<'a>, Miss> {
        match (self.0, at.0) {
            (Src::Json(r), SrcAt::Json(at)) => r.value_exact(at),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.value_exact(at),
            (Src::Fields(r), SrcAt::Fields(at)) => r.value_exact(at),
            _ => Err(Miss::Malformed),
        }
    }

    fn scalar(self, at: SourceAt<'a>) -> Result<Option<Value<'a>>, Miss> {
        match (self.0, at.0) {
            (Src::Json(r), SrcAt::Json(at)) => r.scalar(at),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.scalar(at),
            (Src::Fields(r), SrcAt::Fields(at)) => r.scalar(at),
            _ => Err(Miss::Malformed),
        }
    }

    fn text(self, at: SourceAt<'a>) -> Result<Cow<'a, str>, Miss> {
        match (self.0, at.0) {
            (Src::Json(r), SrcAt::Json(at)) => r.text(at),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.text(at),
            (Src::Fields(r), SrcAt::Fields(at)) => r.text(at),
            _ => Err(Miss::Malformed),
        }
    }
}

impl<'a> Walk<'a> for Source<'a> {
    fn walk<F: FnMut(Node<'a, SourceAt<'a>>)>(self, mut visit: F) -> Result<(), Miss> {
        match self.0 {
            Src::Json(r) => r.walk(|n| visit(retag(n, |at| SourceAt(SrcAt::Json(at))))),
            #[cfg(feature = "xml")]
            Src::Xml(r) => r.walk(|n| visit(retag(n, |at| SourceAt(SrcAt::Xml(at))))),
            Src::Fields(r) => r.walk(|n| visit(retag(n, |at| SourceAt(SrcAt::Fields(at))))),
        }
    }

    fn walk_named<F: FnMut(Node<'a, SourceAt<'a>>)>(
        self,
        mut visit: F,
        names: &dyn Fn(Name<'_>, NameKeys<'_>),
    ) -> Result<(), Miss> {
        match self.0 {
            Src::Json(r) => {
                r.walk_named(|n| visit(retag(n, |at| SourceAt(SrcAt::Json(at)))), names)
            }
            #[cfg(feature = "xml")]
            Src::Xml(r) => r.walk_named(|n| visit(retag(n, |at| SourceAt(SrcAt::Xml(at)))), names),
            Src::Fields(r) => {
                r.walk_named(|n| visit(retag(n, |at| SourceAt(SrcAt::Fields(at)))), names)
            }
        }
    }

    fn read_whole(self) -> bool {
        match self.0 {
            Src::Fields(r) => r.read_whole(),
            Src::Json(_) => true,
            #[cfg(feature = "xml")]
            Src::Xml(_) => true,
        }
    }

    fn bytes(self, at: SourceAt<'a>) -> Result<Cow<'a, [u8]>, Miss> {
        match (self.0, at.0) {
            (Src::Json(r), SrcAt::Json(at)) => r.bytes(at),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.bytes(at),
            (Src::Fields(r), SrcAt::Fields(at)) => r.bytes(at),
            _ => Err(Miss::Malformed),
        }
    }

    fn same_place(self, a: SourceAt<'a>, b: SourceAt<'a>) -> bool {
        match (self.0, a.0, b.0) {
            (Src::Json(r), SrcAt::Json(a), SrcAt::Json(b)) => r.same_place(a, b),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(a), SrcAt::Xml(b)) => r.same_place(a, b),
            (Src::Fields(r), SrcAt::Fields(a), SrcAt::Fields(b)) => r.same_place(a, b),
            _ => false,
        }
    }

    fn mount_bytes(self, at: SourceAt<'a>) -> Result<Cow<'a, [u8]>, Miss> {
        match (self.0, at.0) {
            (Src::Json(r), SrcAt::Json(at)) => r.mount_bytes(at),
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.mount_bytes(at),
            (Src::Fields(r), SrcAt::Fields(at)) => r.mount_bytes(at),
            _ => Err(Miss::Malformed),
        }
    }

    fn mixed_text(self, at: SourceAt<'a>) -> bool {
        match (self.0, at.0) {
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.mixed_text(at),
            _ => false,
        }
    }

    fn outside_mount(self, at: SourceAt<'a>) -> bool {
        match (self.0, at.0) {
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.outside_mount(at),
            _ => false,
        }
    }

    fn character_data(self, at: SourceAt<'a>) -> bool {
        match (self.0, at.0) {
            #[cfg(feature = "xml")]
            (Src::Xml(r), SrcAt::Xml(at)) => r.character_data(at),
            _ => false,
        }
    }

    #[cfg_attr(
        not(feature = "xml"),
        allow(unused_variables, reason = "XML alone has character data")
    )]
    fn character_data_between(self, before: SourceAt<'a>, at: SourceAt<'a>, out: &mut Vec<u8>) {
        #[cfg(feature = "xml")]
        if let (Src::Xml(r), SrcAt::Xml(before), SrcAt::Xml(at)) = (self.0, before.0, at.0) {
            r.character_data_between(before, at, out);
        }
    }
}

/// A node with its places in another type.
fn retag<A, B>(n: Node<'_, A>, place: impl Fn(A) -> B) -> Node<'_, B> {
    Node {
        depth: n.depth,
        key: n.key,
        kind: n.kind,
        at: place(n.at),
        key_is_value: n.key_is_value,
        key_at: n.key_at.map(&place),
    }
}

/// A record read through a [`LayerPlan`]: `R` is the first layer, read with its
/// own reads, and the rest are [`Source`]s, dispatched at the layer's edge.
#[derive(Debug, Clone, Copy)]
pub struct Layered<'a, R> {
    base: R,
    layers: &'a LayerPlan,
    cache: &'a LayerCache<'a>,
    /// The first layer is a JSON document that isn't whole, so none of it is read.
    torn: bool,
}

/// Where a value sits in a [`Layered`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayeredAt<'a, A> {
    place: Place<'a, A>,
    /// How many keys of the next layer's mount the path to here matched, or
    /// [`OFF`] once it left it.
    toward: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place<'a, A> {
    Base(A),
    /// A layer's whole record, at its mount.
    Root(u8),
    Inner(u8, SourceAt<'a>),
}

/// Where a read starts.
#[derive(Clone, Copy)]
enum Start<'a, A> {
    BaseRoot,
    At(Place<'a, A>),
}

impl<A> Start<'_, A> {
    const fn layer(&self) -> usize {
        match self {
            Self::BaseRoot | Self::At(Place::Base(_)) => 0,
            Self::At(Place::Root(k) | Place::Inner(k, _)) => *k as usize,
        }
    }
}

/// Where layer `k`'s record starts.
const fn layer_root<'a, A>(k: usize) -> Start<'a, A> {
    if k == 0 {
        Start::BaseRoot
    } else {
        Start::At(Place::Root(index(k)))
    }
}

/// `k` as a layer index. Every index is below [`MAX_LAYERS`].
#[allow(
    clippy::cast_possible_truncation,
    reason = "a layer index is below MAX_LAYERS"
)]
const fn index(k: usize) -> u8 {
    k as u8
}

impl<'a, R: Walk<'a>> Layered<'a, R>
where
    R::At: PartialEq,
{
    /// Layer `k`, when it opened.
    fn opened(self, k: usize) -> Option<Opened<'a>> {
        self.cache.slots.get(k)?.open.get().copied().flatten()
    }

    fn source(self, k: u8) -> Result<Source<'a>, Miss> {
        self.opened(usize::from(k))
            .filter(|o| !o.torn)
            .map(|o| Source(o.source))
            .ok_or(Miss::Malformed)
    }

    /// What layer `k`'s whole record is, when it opened whole.
    fn root_kind(self, k: u8) -> Result<Kind, Miss> {
        self.opened(usize::from(k))
            .filter(|o| !o.torn)
            .map(|o| o.root_kind())
            .ok_or(Miss::Malformed)
    }

    /// The value layer `k` was read from, `None` for a body layer.
    fn anchor(self, k: u8) -> Option<LayeredAt<'a, R::At>> {
        let k = usize::from(k);
        let layer = self.layers.layers.get(k).filter(|l| !l.body)?;
        self.read(layer_root(k.checked_sub(1)?), OFF, &layer.mount)
            .ok()
    }

    /// Layer `j`, opened over the body the layer before handed on.
    fn open_body(self, j: usize) -> Option<Opened<'a>> {
        self.open_from(j, |_| {
            let before = self.opened(j.checked_sub(1)?)?;
            Some((before.body?, before.hint))
        })
    }

    /// Layer `j`, opened over a value of the layer before, its bytes as
    /// `read` gives them. A value `read` can't give leaves the record unread.
    fn open_value(
        self,
        j: usize,
        read: impl FnOnce() -> Result<Cow<'a, [u8]>, Miss>,
    ) -> Option<Opened<'a>> {
        self.open_from(j, |slot| match read() {
            Ok(Cow::Borrowed(bytes)) => Some((bytes, None)),
            Ok(Cow::Owned(bytes)) => Some((slot.decoded.get_or_init(|| bytes).as_slice(), None)),
            Err(_) => {
                self.cache.unread.store(true, Ordering::Relaxed);
                None
            }
        })
    }

    /// Layer `j`, opened once over the bytes `bytes` gives with the format
    /// the layer before named for them.
    fn open_from(
        self,
        j: usize,
        bytes: impl FnOnce(&'a Slot<'a>) -> Option<(&'a [u8], Option<&'static str>)>,
    ) -> Option<Opened<'a>> {
        let slot = self.cache.slots.get(j)?;
        let layer = self.layers.layers.get(j)?;
        *slot.open.get_or_init(|| {
            self.cache.opened.fetch_add(1, Ordering::Relaxed);
            let (bytes, hint) = bytes(slot)?;
            let opened = open_bytes(&layer.formats, bytes, slot, hint, self.cache.whole);
            if matches!(opened, Err(Unopened::Broken)) || opened.is_ok_and(|o| o.torn) {
                self.cache.unread.store(true, Ordering::Relaxed);
            }
            opened.ok()
        })
    }

    /// The value at `path` from `from` in its layer, which matched `toward`
    /// keys of the next layer's mount, stepping into that layer where the
    /// path reaches it.
    fn descend<K: AsRef<str>>(
        self,
        from: Start<'a, R::At>,
        toward: u8,
        path: &[K],
    ) -> Result<LayeredAt<'a, R::At>, Miss> {
        if let Start::At(Place::Root(j)) = from
            && let Some(at) = self.mounted_attribute(usize::from(j), path)
        {
            return Ok(at);
        }
        let k = from.layer();
        let Some(next) = self.layers.layers.get(k + 1).filter(|_| toward != OFF) else {
            return self.read(from, OFF, path);
        };
        let matched = usize::from(toward);
        let rest = next.mount.get(matched..).unwrap_or_default();
        let n = rest
            .iter()
            .zip(path)
            .take_while(|(m, key)| m.as_str() == key.as_ref())
            .count();
        if n < rest.len() {
            let toward = if n == path.len() {
                index(matched + n)
            } else {
                OFF
            };
            return self.read(from, toward, path);
        }
        let opened = if next.body {
            self.open_body(k + 1)
        } else {
            let anchor = self.read(from, OFF, &path[..n])?;
            if let Some(at) = self.attribute(anchor, &path[n..]) {
                return Ok(at);
            }
            // Only the value the mount finds from the layer's root opens it,
            // from the bytes the walk opens it from.
            let at_mount = matched == 0
                || self
                    .read(layer_root(k), OFF, &next.mount)
                    .is_ok_and(|at| self.same_place(at, anchor));
            if at_mount {
                self.open_value(k + 1, || self.mount_bytes(anchor))
            } else {
                None
            }
        };
        if opened.is_none() {
            return self.read(from, OFF, path);
        }
        self.descend(Start::At(Place::Root(index(k + 1))), 0, &path[n..])
    }

    /// The attribute `path` names on `anchor`, a scalar a layer is mounted
    /// on. Its attributes sit beside the layer, where the walk visits them,
    /// so a lookup reads them there too.
    fn attribute<K: AsRef<str>>(
        self,
        anchor: LayeredAt<'a, R::At>,
        path: &[K],
    ) -> Option<LayeredAt<'a, R::At>> {
        let named = path
            .first()
            .is_some_and(|key| key.as_ref().starts_with('@'));
        if !named || matches!(self.kind(anchor), Ok(Kind::Map | Kind::List)) {
            return None;
        }
        self.read(Start::At(anchor.place), OFF, path).ok()
    }

    /// [`Layered::attribute`] for a path from layer `j`'s root.
    fn mounted_attribute<K: AsRef<str>>(
        self,
        j: usize,
        path: &[K],
    ) -> Option<LayeredAt<'a, R::At>> {
        if !path
            .first()
            .is_some_and(|key| key.as_ref().starts_with('@'))
        {
            return None;
        }
        self.attribute(self.anchor(index(j))?, path)
    }

    /// The value at `path` from `from`, within its layer.
    fn read<K: AsRef<str>>(
        self,
        from: Start<'a, R::At>,
        toward: u8,
        path: &[K],
    ) -> Result<LayeredAt<'a, R::At>, Miss> {
        let place = match from {
            Start::BaseRoot if self.torn => return Err(Miss::Malformed),
            Start::BaseRoot => Place::Base(self.base.find(path)?),
            Start::At(Place::Base(at)) => Place::Base(self.base.find_below(at, path)?),
            Start::At(Place::Root(k)) if path.is_empty() => {
                self.source(k)?;
                Place::Root(k)
            }
            // A layer's root sits below the record's, so a key it lacks is a missing field.
            Start::At(Place::Root(k)) => match self.source(k)?.find(path) {
                Ok(at) => Place::Inner(k, at),
                Err(Miss::MissingRoot) => return Err(Miss::MissingField),
                Err(miss) => return Err(miss),
            },
            Start::At(Place::Inner(k, at)) => {
                Place::Inner(k, self.source(k)?.find_below(at, path)?)
            }
        };
        Ok(LayeredAt { place, toward })
    }
}

/// A layer opens over a value's bytes, so the first layer has to give them,
/// and only at the value its mount finds, so its places have to compare.
impl<'a, R: Walk<'a>> Record<'a> for Layered<'a, R>
where
    R::At: PartialEq,
{
    /// A value in the first layer, a layer's whole record, or a value in it.
    type At = LayeredAt<'a, R::At>;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<Self::At, Miss> {
        if path.is_empty() {
            return Err(Miss::MissingRoot);
        }
        self.descend(Start::BaseRoot, 0, path)
    }

    fn find_below<K: AsRef<str>>(self, at: Self::At, path: &[K]) -> Result<Self::At, Miss> {
        if path.is_empty() {
            return Ok(at);
        }
        self.descend(Start::At(at.place), at.toward, path)
    }

    /// A layer's whole record is a list when it is a JSON list, else an object.
    fn kind(self, at: Self::At) -> Result<Kind, Miss> {
        match at.place {
            Place::Base(at) => self.base.kind(at),
            Place::Root(k) => self.root_kind(k),
            Place::Inner(k, at) => self.source(k)?.kind(at),
        }
    }

    /// A layer's whole record is [`Miss::Refused`]: read its type with
    /// [`Record::kind`].
    fn value(self, at: Self::At) -> Result<Value<'a>, Miss> {
        match at.place {
            Place::Base(at) => self.base.value(at),
            Place::Root(k) => self.source(k).and(Err(Miss::Refused)),
            Place::Inner(k, at) => self.source(k)?.value(at),
        }
    }

    /// A layer's whole record is [`Miss::Refused`].
    fn value_exact(self, at: Self::At) -> Result<Value<'a>, Miss> {
        match at.place {
            Place::Base(at) => self.base.value_exact(at),
            Place::Root(k) => self.source(k).and(Err(Miss::Refused)),
            Place::Inner(k, at) => self.source(k)?.value_exact(at),
        }
    }

    fn scalar(self, at: Self::At) -> Result<Option<Value<'a>>, Miss> {
        match at.place {
            Place::Base(at) => self.base.scalar(at),
            Place::Root(k) => self.source(k).map(|_| None),
            Place::Inner(k, at) => self.source(k)?.scalar(at),
        }
    }

    /// A layer's whole record is its text as written.
    fn text(self, at: Self::At) -> Result<Cow<'a, str>, Miss> {
        match at.place {
            Place::Base(at) => self.base.text(at),
            Place::Root(k) => {
                self.source(k)?;
                let bytes = self.opened(usize::from(k)).ok_or(Miss::Malformed)?.bytes;
                std::str::from_utf8(bytes)
                    .map(Cow::Borrowed)
                    .map_err(|_| Miss::Malformed)
            }
            Place::Inner(k, at) => self.source(k)?.text(at),
        }
    }

    /// A layer's whole record in XML or key=value form has the keys its
    /// format reads, since its text as written isn't JSON.
    fn visit_keys(self, at: Self::At, visit: &mut dyn FnMut(&str)) -> Result<(), Miss> {
        match at.place {
            Place::Base(at) => self.base.visit_keys(at, visit),
            Place::Root(k) => match self.source(k)?.0 {
                Src::Json(_) => json_keys(&self.text(at)?, visit),
                #[cfg(feature = "xml")]
                Src::Xml(xml) => xml.root_keys(visit),
                Src::Fields(fields) => {
                    root_keys(fields, visit);
                    Ok(())
                }
            },
            Place::Inner(k, at) => self.source(k)?.visit_keys(at, visit),
        }
    }
}

/// A walk's visit over a [`Layered`] record's places.
type Visit<'v, 'a, A> = dyn FnMut(Node<'a, LayeredAt<'a, A>>) + 'v;

impl<'a, R: Walk<'a>> Walk<'a> for Layered<'a, R>
where
    R::At: PartialEq,
{
    /// The first layer's values, with a layer that opens at a field visited
    /// as an object, or a list for a JSON list, in the field's place and its
    /// values below it, then any attributes of an element whose text it
    /// read, and any comment or
    /// processing instruction in an element it read as JSON. A body's
    /// layer comes after the values of the layer that handed it on, under
    /// its key, and the field that copied the body is left out. A value its
    /// layer's format doesn't read is visited as the value it is, and so is
    /// a value at a field's path that [`Record::find`] doesn't name: a
    /// repeated element, a duplicate key, or a name that is also an object.
    /// So is a list or object whose bytes don't hold all of it, an element
    /// with text beside a child or two attributes of one local name.
    fn walk<F: FnMut(Node<'a, Self::At>)>(self, visit: F) -> Result<(), Miss> {
        self.walk_named(visit, &|_, _| {})
    }

    /// Each layer the walk reads hands on its own names.
    fn walk_named<F: FnMut(Node<'a, Self::At>)>(
        self,
        mut visit: F,
        names: &dyn Fn(Name<'_>, NameKeys<'_>),
    ) -> Result<(), Miss> {
        if self.torn {
            return Err(Miss::Malformed);
        }
        self.walk_layer(self.base, 0, 0, Place::Base, &mut visit, names)
    }

    /// `false` once a walk met a layer that opened and didn't walk, or one
    /// that its parser's hint or its format's marker named and the format
    /// refused, or a field's path holding a value `find` doesn't name or a
    /// list or object its bytes don't hold whole, or a value `find` names at
    /// a field's path that the walk names otherwise, or when the first layer
    /// or a parser's layer holds a `Hint::Json` field that doesn't parse. A
    /// layer nothing named reads as its plain value and counts as read.
    fn read_whole(self) -> bool {
        self.base.read_whole() && self.cache.read_whole()
    }

    fn bytes(self, at: Self::At) -> Result<Cow<'a, [u8]>, Miss> {
        match at.place {
            Place::Base(at) => self.base.bytes(at),
            Place::Root(k) => self
                .opened(usize::from(k))
                .filter(|o| !o.torn)
                .map(|o| Cow::Borrowed(o.bytes))
                .ok_or(Miss::Malformed),
            Place::Inner(k, at) => self.source(k)?.bytes(at),
        }
    }

    fn same_place(self, a: Self::At, b: Self::At) -> bool {
        match (a.place, b.place) {
            (Place::Base(a), Place::Base(b)) => self.base.same_place(a, b),
            (Place::Root(j), Place::Root(k)) => j == k,
            (Place::Inner(j, a), Place::Inner(k, b)) => {
                j == k && self.source(k).is_ok_and(|s| s.same_place(a, b))
            }
            _ => false,
        }
    }

    fn mount_bytes(self, at: Self::At) -> Result<Cow<'a, [u8]>, Miss> {
        match at.place {
            Place::Base(at) => self.base.mount_bytes(at),
            Place::Root(_) => self.bytes(at),
            Place::Inner(k, at) => self.source(k)?.mount_bytes(at),
        }
    }

    fn outside_mount(self, at: Self::At) -> bool {
        match at.place {
            Place::Base(at) => self.base.outside_mount(at),
            Place::Root(_) => false,
            Place::Inner(k, at) => self.source(k).is_ok_and(|s| s.outside_mount(at)),
        }
    }

    /// A layer's whole record is mixed text where the value it was read
    /// from is.
    fn mixed_text(self, at: Self::At) -> bool {
        match at.place {
            Place::Base(at) => self.base.mixed_text(at),
            Place::Root(k) => self.anchor(k).is_some_and(|at| self.mixed_text(at)),
            Place::Inner(k, at) => self.source(k).is_ok_and(|s| s.mixed_text(at)),
        }
    }

    /// The first layer's own, as when it is a layered record itself, then
    /// this record's.
    fn passed_keys(self, visit: &mut dyn FnMut(&str)) {
        self.base.passed_keys(visit);
        for key in &self.cache.passed() {
            visit(key);
        }
    }

    /// A layer's whole record is character data where the value it was
    /// read from is.
    fn character_data(self, at: Self::At) -> bool {
        match at.place {
            Place::Base(at) => self.base.character_data(at),
            Place::Root(k) => self.anchor(k).is_some_and(|at| self.character_data(at)),
            Place::Inner(k, at) => self.source(k).is_ok_and(|s| s.character_data(at)),
        }
    }

    /// A layer's whole record stands where the value it was read from is,
    /// and two values in different layers have none between them.
    fn character_data_between(self, before: Self::At, at: Self::At, out: &mut Vec<u8>) {
        match (before.place, at.place) {
            (Place::Root(k), _) => {
                if let Some(before) = self.anchor(k) {
                    self.character_data_between(before, at, out);
                }
            }
            (_, Place::Root(k)) => {
                if let Some(at) = self.anchor(k) {
                    self.character_data_between(before, at, out);
                }
            }
            (Place::Base(before), Place::Base(at)) => {
                self.base.character_data_between(before, at, out);
            }
            (Place::Inner(j, before), Place::Inner(k, at)) if j == k => {
                if let Ok(source) = self.source(k) {
                    source.character_data_between(before, at, out);
                }
            }
            _ => {}
        }
    }
}

impl<'a, R: Walk<'a>> Layered<'a, R>
where
    R::At: PartialEq,
{
    /// Walks `record`, layer `k`, its root members at depth `offset`, and
    /// hands `names` the names each layer it reads holds outside its values.
    fn walk_layer<S: Walk<'a>>(
        self,
        record: S,
        k: usize,
        offset: usize,
        wrap: impl Fn(S::At) -> Place<'a, R::At>,
        visit: &mut Visit<'_, 'a, R::At>,
        names: &dyn Fn(Name<'_>, NameKeys<'_>),
    ) -> Result<(), Miss>
    where
        S::At: PartialEq,
    {
        let next = self.layers.layers.get(k + 1);
        let mount = next.filter(|l| !l.body).map(|l| l.mount.as_slice());
        // A body layer is walked first, so a body that doesn't walk keeps its copy.
        let mut body_nodes = Vec::new();
        let body = match next
            .filter(|l| l.body)
            .and_then(|l| Some((l, self.open_body(k + 1)?)))
        {
            Some((layer, opened)) => {
                let walked = if layer.mount.is_empty() {
                    // A decoded body's values sit beside this layer's, with no key.
                    let mut nodes = Vec::new();
                    let mut push = |n| nodes.push(n);
                    let walked = self.walk_beside(k + 1, offset, opened, &mut push, names);
                    if walked {
                        body_nodes = nodes;
                    }
                    walked
                } else {
                    let key = layer.mount.first().cloned().map(Cow::Owned);
                    let root = root_node(k + 1, offset, key, false, None);
                    let mut push = |n| body_nodes.push(n);
                    let prefix = |visit: KeyVisit<'_>| -> ControlFlow<()> {
                        layer
                            .mount
                            .first()
                            .into_iter()
                            .try_for_each(|key| visit(key))
                    };
                    let inner = |name: Name<'_>, keys: NameKeys<'_>| {
                        name_under(names, &prefix, name, keys);
                    };
                    self.walk_inner(k + 1, offset + 1, root, &mut push, &inner)
                };
                self.opened(k).and_then(|o| o.body).filter(|_| walked)
            }
            None => None,
        };
        let mut path: Vec<Option<Cow<'a, str>>> = Vec::new();
        let mut skip: Option<usize> = None;
        let mut met = false;
        record.walk_named(
            |node| {
                if let Some(depth) = skip {
                    if node.depth > depth {
                        // The layer's bytes leave out a comment or instruction,
                        // so it's walked here.
                        if record.outside_mount(node.at) {
                            visit(Node {
                                depth: offset + node.depth,
                                key: node.key,
                                kind: node.kind,
                                at: placed(&wrap, node.at),
                                key_is_value: node.key_is_value,
                                key_at: node.key_at.map(|at| placed(&wrap, at)),
                            });
                        } else if node.key_is_value
                            && let Some(key) = node.key
                        {
                            // The layer holds this key as a name, never a value.
                            self.cache.pass(key);
                        }
                        return;
                    }
                    skip = None;
                }
                if let Some(body) = body
                    && node.kind == Kind::Str
                    && record
                        .bytes(node.at)
                        .is_ok_and(|b| matches!(b, Cow::Borrowed(b) if overlaps(b, body)))
                {
                    return;
                }
                path.truncate(node.depth);
                path.push(node.key.clone());
                let at = placed(&wrap, node.at);
                let key_at = node.key_at.map(|at| placed(&wrap, at));
                let mounted = mount.filter(|m| {
                    m.len() == path.len()
                        && path
                            .iter()
                            .zip(*m)
                            .all(|(key, m)| key.as_deref() == Some(m.as_str()))
                });
                // The layer has one place, the value a lookup's find names, so
                // any other value at its path leaves the record unread.
                let found = mounted.is_some_and(|m| {
                    let first = !std::mem::replace(&mut met, true);
                    let at_find = first
                        && record
                            .find(m)
                            .is_ok_and(|at| record.same_place(at, node.at));
                    if !at_find {
                        self.cache.unread.store(true, Ordering::Relaxed);
                    }
                    at_find
                });
                // The value's bytes, UTF-8 or not, so a marker is seen in either.
                if found
                    && self
                        .open_value(k + 1, || record.mount_bytes(node.at))
                        .is_some()
                {
                    let key = node.key.clone();
                    let depth = offset + node.depth;
                    let root = root_node(k + 1, depth, key, node.key_is_value, key_at);
                    let prefix = |visit: KeyVisit<'_>| -> ControlFlow<()> {
                        path.iter().flatten().try_for_each(|key| visit(key))
                    };
                    let inner = |name: Name<'_>, keys: NameKeys<'_>| {
                        name_under(names, &prefix, name, keys);
                    };
                    if self.walk_inner(k + 1, offset + node.depth + 1, root, visit, &inner) {
                        // A list's or object's bytes hold all below it, but an
                        // element's text leaves out its attributes, walked on here.
                        if matches!(node.kind, Kind::Map | Kind::List) {
                            skip = Some(node.depth);
                        }
                        return;
                    }
                }
                visit(Node {
                    depth: offset + node.depth,
                    key: node.key,
                    kind: node.kind,
                    at,
                    key_is_value: node.key_is_value,
                    key_at,
                });
            },
            names,
        )?;
        // A value a lookup finds at the mount but the walk names otherwise,
        // as a keyed element is, leaves the layer unwalked.
        if let Some(m) = mount
            && !met
            && record.find(m).is_ok()
        {
            self.cache.unread.store(true, Ordering::Relaxed);
        }
        for n in body_nodes {
            visit(n);
        }
        Ok(())
    }

    /// Visits layer `j`'s values at `offset`, beside the layer before's.
    /// `false` when the layer doesn't walk.
    fn walk_beside(
        self,
        j: usize,
        offset: usize,
        opened: Opened<'a>,
        visit: &mut Visit<'_, 'a, R::At>,
        names: &dyn Fn(Name<'_>, NameKeys<'_>),
    ) -> bool {
        // A layer that isn't whole was marked unread when it opened.
        if opened.torn {
            return false;
        }
        let place = move |at| Place::Inner(index(j), at);
        let walked = self
            .walk_layer(Source(opened.source), j, offset, place, visit, names)
            .is_ok();
        if !walked {
            self.cache.unread.store(true, Ordering::Relaxed);
        }
        walked
    }

    /// Visits `root`, then layer `j`'s values below it. `false`, with
    /// nothing visited, when the layer doesn't walk.
    fn walk_inner(
        self,
        j: usize,
        offset: usize,
        root: Node<'a, LayeredAt<'a, R::At>>,
        visit: &mut Visit<'_, 'a, R::At>,
        names: &dyn Fn(Name<'_>, NameKeys<'_>),
    ) -> bool {
        // A layer that isn't whole was marked unread when it opened.
        let Some(opened) = self.opened(j).filter(|o| !o.torn) else {
            return false;
        };
        let kind = opened.root_kind();
        // A list's walk visits the list itself at its depth 0, which `root` stands for.
        let offset = if kind == Kind::List {
            offset.saturating_sub(1)
        } else {
            offset
        };
        let mut root = Some(Node { kind, ..root });
        let mut first = |n: Node<'a, LayeredAt<'a, R::At>>| {
            if kind == Kind::List && n.depth == offset {
                return;
            }
            if let Some(root) = root.take() {
                visit(root);
            }
            visit(n);
        };
        let place = move |at| Place::Inner(index(j), at);
        let walked = self.walk_layer(Source(opened.source), j, offset, place, &mut first, names);
        if walked.is_err() {
            self.cache.unread.store(true, Ordering::Relaxed);
        }
        match (walked, root) {
            (Ok(()), Some(root)) => {
                visit(root);
                true
            }
            (Ok(()) | Err(_), None) => true,
            (Err(_), Some(_)) => false,
        }
    }
}

/// Hands `names` the name `name` of a layer read from the value at `prefix`,
/// its path that value's keys before its own.
fn name_under(
    names: &dyn Fn(Name<'_>, NameKeys<'_>),
    prefix: KeyPath<'_>,
    name: Name<'_>,
    keys: NameKeys<'_>,
) {
    let Some(keys) = keys else {
        return names(name, None);
    };
    let full = |visit: KeyVisit<'_>| {
        prefix(visit)?;
        keys(visit)
    };
    names(name, Some(&full));
}

/// The node for layer `j`'s whole record, under `key`, with whether that key
/// is a value the record holds and where it is written.
const fn root_node<'a, A>(
    j: usize,
    depth: usize,
    key: Option<Cow<'a, str>>,
    key_is_value: bool,
    key_at: Option<LayeredAt<'a, A>>,
) -> Node<'a, LayeredAt<'a, A>> {
    Node {
        depth,
        key,
        kind: Kind::Map,
        at: LayeredAt {
            place: Place::Root(index(j)),
            toward: 0,
        },
        key_is_value,
        key_at,
    }
}

/// A place of one layer's record as a place of the layered record.
fn placed<'a, A, S>(wrap: &impl Fn(S) -> Place<'a, A>, at: S) -> LayeredAt<'a, A> {
    LayeredAt {
        place: wrap(at),
        toward: OFF,
    }
}

/// Whether `key` names an XML element or `@attribute` by its local name
/// alone, as the walk names them.
#[cfg(feature = "xml")]
fn xml_name(key: &str) -> bool {
    let name = key.strip_prefix('@').unwrap_or(key);
    !name.is_empty() && !name.contains(['[', ']', ':', '*'])
}

/// Whether `a` shares any byte in memory with `b`.
fn overlaps(a: &[u8], b: &[u8]) -> bool {
    let (a, b) = (a.as_ptr_range(), b.as_ptr_range());
    a.start.addr() < b.end.addr() && b.start.addr() < a.end.addr()
}

mod write;
