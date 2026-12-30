// Project:   grippo
// File:      crates/grippo/src/sub/xml/xml/stream.rs
// Purpose:   Push XML in chunks, take JSON records out, memory bounded by record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`XmlRecords`]: a chunk may end anywhere. Each feed reads the unread bytes
//! with a fresh pull reader, so the element and namespace stacks live here,
//! and an event the chunk cut short waits for the next one. Until the record
//! element is known, the document is held, up to `detect_bytes`, and replayed.
//!
//! What a reader holds is bounded by `max_record_bytes`: the open record's
//! tape, a SOAP header or fault being read, the context carried into each
//! record, and text or an event the chunk cut short. The bytes of a chunk
//! being read are the caller's.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;

use memchr::{memchr2, memchr3, memmem};
use quick_xml::events::{BytesStart, Event};
use quick_xml::parser::{ElementParser, Parser as _};
use quick_xml::{Reader, XmlVersion};

use crate::sub::core::UTF8_BOM;

use super::input::{Input, sniff};
use super::paths::{decoded_attribute, utf8_label};
use super::tape::{Meta, Tape, named, string};
use super::{
    EnvelopeSpec, Envelopes, Namespaces, RecordSpec, SoapFault, XmlConfig, XmlError, dialect,
};

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Which elements are records, once known.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// The document element.
    Root,
    /// The document element, taken before all it holds was known, so a fault
    /// inside it is still an error.
    Unsplit,
    /// Elements at this path of local names, an empty one being any.
    Path(Vec<String>),
}

/// Bytes of a reader's name buffer.
#[derive(Debug, Clone, Copy)]
struct Name {
    start: usize,
    end: usize,
}

/// Appends `s` to `buf`, returning where it went.
fn put(buf: &mut String, s: &str) -> Name {
    let start = buf.len();
    buf.push_str(s);
    Name {
        start,
        end: buf.len(),
    }
}

/// The text of `name` in `buf`.
fn text_of(buf: &str, name: Name) -> &str {
    &buf[name.start..name.end]
}

#[derive(Debug)]
struct Open {
    /// Its names in the reader's name buffer, which is cut back as it closes.
    qname: Name,
    local: Name,
    display: Name,
    /// The namespace stack's length before this element's declarations.
    ns_len: usize,
    /// The bytes of this element's names and namespace declarations, which
    /// count against `max_record_bytes` until it closes.
    charged: usize,
}

/// One carry entry, its path split.
#[derive(Debug)]
struct Carry {
    key: String,
    /// The element holding the value.
    element: Vec<String>,
    /// The attribute, for a path ending `/@name`.
    attr: Option<String>,
    /// The element whose re-opening clears the entry.
    scope: Vec<String>,
}

impl Carry {
    fn new(key: &str, path: &str) -> Self {
        let mut element = super::local_steps(path);
        let attr = element
            .last()
            .and_then(|s| s.strip_prefix('@'))
            .map(str::to_owned);
        if attr.is_some() {
            element.pop();
        }
        let scope = if attr.is_some() {
            element.clone()
        } else {
            element[..element.len().saturating_sub(1)].to_vec()
        };
        Self {
            key: key.to_owned(),
            element,
            attr,
            scope,
        }
    }
}

/// What a carry entry holds.
#[derive(Debug)]
enum Carried {
    Attr(String),
    Values(Vec<Vec<u8>>),
}

/// The bytes a carry entry holds.
fn carried_len(slot: Option<&Carried>) -> usize {
    match slot {
        None => 0,
        Some(Carried::Attr(s)) => s.len(),
        Some(Carried::Values(values)) => values.iter().map(Vec::len).sum(),
    }
}

/// An element being read for carry, outside any record.
#[derive(Debug)]
struct Building {
    spec: usize,
    tree: Tape,
    local_path: String,
}

#[derive(Debug)]
struct Current {
    tree: Tape,
    /// Where the record started, from the start of the document.
    start: u64,
}

/// A document fed in chunks, its records taken out as JSON.
#[derive(Debug)]
pub struct XmlRecords(Option<Records<'static>>);

impl XmlRecords {
    /// Records as `cfg.record` says.
    #[must_use]
    pub fn new(cfg: Arc<XmlConfig>) -> Self {
        Self(Some(Records::new(Cfg::Shared(cfg))))
    }

    /// The whole document as one record.
    #[cfg(test)]
    pub(super) fn whole(cfg: Arc<XmlConfig>) -> Self {
        Self(Some(Records::with_target(
            Cfg::Shared(cfg),
            Some(Target::Root),
        )))
    }

    /// Read `chunk`, appending each record it completes to `out`.
    ///
    /// # Errors
    ///
    /// [`XmlError`] when the document is malformed or breaks a cap. The
    /// stream is unusable after an error.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), XmlError> {
        self.step(|records| records.feed(chunk, out))
    }

    /// The document has ended: read what is left.
    ///
    /// # Errors
    ///
    /// [`XmlError`] as for [`XmlRecords::feed`], and when the document ends
    /// inside an element or holds none.
    pub fn finish(&mut self, out: &mut Vec<Vec<u8>>) -> Result<(), XmlError> {
        self.step(|records| records.finish(out))
    }

    /// One call on the reader, which any error ends.
    fn step(
        &mut self,
        call: impl FnOnce(&mut Records<'static>) -> Result<(), XmlError>,
    ) -> Result<(), XmlError> {
        let read = call(self.0.as_mut().ok_or(XmlError::Finished)?);
        if read.is_err() {
            self.0 = None;
        }
        read
    }
}

/// The config a reader holds: shared by a stream, borrowed for one document,
/// or owned once its `single` paths are rewritten.
#[derive(Debug)]
enum Cfg<'c> {
    Shared(Arc<XmlConfig>),
    Borrowed(&'c XmlConfig),
    Owned(Box<XmlConfig>),
}

impl Deref for Cfg<'_> {
    type Target = XmlConfig;

    fn deref(&self) -> &XmlConfig {
        match self {
            Self::Shared(cfg) => cfg,
            Self::Borrowed(cfg) => cfg,
            Self::Owned(cfg) => cfg,
        }
    }
}

/// The reader behind [`XmlRecords`], and behind one whole document read with
/// a borrowed config.
#[derive(Debug)]
pub(super) struct Records<'c> {
    cfg: Cfg<'c>,
    target: Option<Target>,
    /// Bytes not yet read, `base` being the document offset of the first.
    buf: Vec<u8>,
    base: u64,
    stack: Vec<Open>,
    /// The open elements' names.
    names: String,
    ns: Vec<(String, String)>,
    /// The element being opened's attributes as written, then as shown, in
    /// `attr_text`.
    pub(super) attr_text: String,
    raw_attrs: Vec<(Name, Name)>,
    shown_attrs: Vec<(Name, Name)>,
    record: Option<Current>,
    /// The open record's element, path and path of local names.
    element: String,
    path: String,
    local_path: String,
    /// A tape the last record released, kept for the next.
    spare: Tape,
    /// The length of the last record's JSON, which sizes the next.
    last_len: usize,
    index: usize,
    seen_root: bool,
    carry: Vec<Carry>,
    carried: Vec<Option<Carried>>,
    building: Option<Building>,
    input: Input,
    /// The envelope dialect the document element matched.
    soap: Option<EnvelopeSpec>,
    /// The SOAP header as JSON, written into the first record and then dropped.
    soap_header: Option<Vec<u8>>,
    /// A SOAP Header or Fault being read.
    soap_part: Option<(SoapPart, Tape)>,
    /// The bytes `carried` holds.
    carried_bytes: usize,
    /// The bytes the open elements and namespace declarations hold.
    open_bytes: usize,
    /// The document offset the event being read ends at.
    event_end: u64,
    /// Finding the record element, until it is known.
    spine: Option<Spine>,
    /// The event the last chunk cut short.
    cut: Option<Cut>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SoapPart {
    Header,
    Fault,
}

impl<'c> Records<'c> {
    fn new(cfg: Cfg<'c>) -> Self {
        let target = match &cfg.record {
            RecordSpec::Auto => None,
            RecordSpec::Path(p) => Some(Target::Path(p.clone())),
        };
        Self::with_target(cfg, target)
    }

    /// Records of one document, as `cfg.record` says.
    pub(super) fn borrowed(cfg: &'c XmlConfig) -> Self {
        Self::new(Cfg::Borrowed(cfg))
    }

    /// One document as one record.
    pub(super) fn whole(cfg: &'c XmlConfig) -> Self {
        Self::with_target(Cfg::Borrowed(cfg), Some(Target::Root))
    }

    fn with_target(cfg: Cfg<'c>, target: Option<Target>) -> Self {
        let cfg = if cfg.single.iter().any(|s| !s.starts_with('/')) {
            let single = cfg
                .single
                .iter()
                .map(|s| super::slash_path(s).into_owned())
                .collect();
            Cfg::Owned(Box::new(XmlConfig {
                single,
                ..XmlConfig::clone(&cfg)
            }))
        } else {
            cfg
        };
        let carry: Vec<Carry> = cfg.carry.iter().map(|(k, p)| Carry::new(k, p)).collect();
        let carried = carry.iter().map(|_| None).collect();
        Self {
            carry,
            carried,
            building: None,
            input: Input::Sniff(Vec::new()),
            soap: None,
            soap_header: None,
            soap_part: None,
            carried_bytes: 0,
            spine: target.is_none().then(Spine::new),
            cut: None,
            cfg,
            target,
            buf: Vec::new(),
            base: 0,
            stack: Vec::new(),
            names: String::new(),
            ns: Vec::new(),
            attr_text: String::new(),
            raw_attrs: Vec::new(),
            shown_attrs: Vec::new(),
            element: String::new(),
            path: String::new(),
            local_path: String::new(),
            spare: Tape::default(),
            last_len: 0,
            open_bytes: 0,
            event_end: 0,
            record: None,
            index: 0,
            seen_root: false,
        }
    }

    pub(super) fn feed(&mut self, chunk: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), XmlError> {
        let max = self.cfg.limits.max_record_bytes;
        let decoded = self.input.push(chunk, false, &mut self.buf, max);
        // A declaration still to be dropped is held, never read.
        if matches!(self.input, Input::Decode { strip: true, .. }) {
            decoded?;
            return self.guard(0, self.buf.len());
        }
        // What decoded before a bad byte is read before its error.
        self.pump(false, out)?;
        decoded
    }

    fn finish(&mut self, out: &mut Vec<Vec<u8>>) -> Result<(), XmlError> {
        let max = self.cfg.limits.max_record_bytes;
        self.input.push(&[], true, &mut self.buf, max)?;
        self.pump(true, out)?;
        self.ended(self.base + self.buf.len() as u64)
    }

    /// Read all of `doc`, appending its records to `out`. A UTF-8 document is
    /// read where it lies, with no copy.
    pub(super) fn read_all(&mut self, doc: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), XmlError> {
        if !matches!(sniff(doc, true)?, Some(Input::Utf8)) {
            self.feed(doc, out)?;
            return self.finish(out);
        }
        self.input = Input::Utf8;
        self.take(doc, true, out)?;
        self.ended(doc.len() as u64)
    }

    /// The checks once the document has ended at offset `end`.
    fn ended(&self, end: u64) -> Result<(), XmlError> {
        if let Some(open) = self.stack.last() {
            return Err(malformed(
                end,
                format!(
                    "the document ends inside <{}>",
                    text_of(&self.names, open.qname)
                ),
            ));
        }
        if !self.seen_root {
            return Err(malformed(end, "no element".to_owned()));
        }
        Ok(())
    }

    fn pump(&mut self, last: bool, out: &mut Vec<Vec<u8>>) -> Result<(), XmlError> {
        let buf = std::mem::take(&mut self.buf);
        let read = self.take(&buf, last, out);
        self.buf = buf;
        let consumed = read?;
        self.buf.drain(..consumed);
        self.base += consumed as u64;
        Ok(())
    }

    /// Find the record element if it isn't known, then read `buf`, returning
    /// how many bytes were consumed whole.
    fn take(&mut self, buf: &[u8], last: bool, out: &mut Vec<Vec<u8>>) -> Result<usize, XmlError> {
        if let Some(spine) = &mut self.spine {
            let budget = buf.len() >= self.cfg.limits.detect_bytes;
            match spine.find(buf, last, last || budget, &self.cfg)? {
                Some(t) => {
                    self.target = Some(t);
                    self.spine = None;
                }
                None => return Ok(0),
            }
        }
        if !last && self.cut.as_mut().is_some_and(|cut| !cut.ends(buf)) {
            self.guard(self.base + buf.len() as u64, buf.len())?;
            return Ok(0);
        }
        let consumed = self.read(buf, last, out)?;
        self.cut = Cut::after(self.cut.take(), consumed, buf.len());
        Ok(consumed)
    }

    /// Read events from `buf`, returning how many bytes were consumed whole.
    fn read(&mut self, buf: &[u8], last: bool, out: &mut Vec<Vec<u8>>) -> Result<usize, XmlError> {
        let from = marks(buf);
        // The document's own mark goes, and any other is text.
        for _ in usize::from(self.base == 0)..from / UTF8_BOM.len() {
            self.text("\u{feff}");
        }
        self.guard(self.base + from as u64, 0)?;
        let mut reader = reader(&buf[from..]);
        let mut consumed = from;
        loop {
            let at = from + position(&reader);
            let event = match reader.read_event() {
                Ok(Event::Eof) => break,
                Ok(event) => event,
                Err(_) if doctype(&buf[at..]) => return Err(XmlError::Doctype),
                Err(e) => {
                    if last || stray_bang(&buf[at..]) {
                        return Err(malformed(self.base + at as u64, e.to_string()));
                    }
                    // An event the chunk cut short waits for the rest, held
                    // within the cap.
                    self.guard(self.base + buf.len() as u64, buf.len() - at)?;
                    break;
                }
            };
            let end = from + position(&reader);
            // Text running to the end of the chunk may go on in the next, and
            // waits, held within the cap, until it ends.
            if !last && end == buf.len() && matches!(event, Event::Text(_)) {
                self.guard(self.base + end as u64, buf.len() - at)?;
                break;
            }
            self.event_end = self.base + end as u64;
            self.event(event, self.base + at as u64, out)?;
            self.guard(self.event_end, 0)?;
            consumed = end;
        }
        Ok(consumed)
    }

    /// The bytes held outside the chunk: the tapes being read, the context
    /// carried, the SOAP header, and the open elements with their namespaces.
    fn retained(&self) -> usize {
        let tree = |t: Option<&Tape>| t.map_or(0, Tape::bytes);
        [
            tree(self.record.as_ref().map(|c| &c.tree)),
            tree(self.soap_part.as_ref().map(|(_, t)| t)),
            tree(self.building.as_ref().map(|b| &b.tree)),
            self.carried_bytes,
            self.open_bytes,
            self.soap_header.as_ref().map_or(0, Vec::len),
        ]
        .into_iter()
        .fold(0, usize::saturating_add)
    }

    /// Refuse a read that has passed `max_record_bytes`: the open record's
    /// span up to the document offset `end`, or what is retained with `held`
    /// bytes of the chunk waiting for the rest of an event.
    fn guard(&self, end: u64, held: usize) -> Result<(), XmlError> {
        let max = self.cfg.limits.max_record_bytes;
        let span = self.record.as_ref().map_or(0, |c| end - c.start);
        if span > max as u64 || self.retained().saturating_add(held) > max {
            return Err(XmlError::RecordTooLarge { max });
        }
        Ok(())
    }

    fn event(&mut self, event: Event<'_>, at: u64, out: &mut Vec<Vec<u8>>) -> Result<(), XmlError> {
        match event {
            Event::Decl(d) => check_encoding(
                d.encoding()
                    .transpose()
                    .map_err(|e| malformed(at, e.to_string()))?
                    .as_deref(),
            ),
            Event::DocType(_) => Err(XmlError::Doctype),
            Event::Start(e) => self.open(&e, at),
            Event::Empty(e) => {
                self.open(&e, at)?;
                self.close(None, at, out)
            }
            Event::End(e) => {
                let qname = e.name();
                self.close(Some(qname.as_ref()), at, out)
            }
            Event::Text(t) => {
                self.text(&t.xml10_content());
                Ok(())
            }
            Event::CData(c) => {
                self.text(&c.xml10_content());
                Ok(())
            }
            Event::GeneralRef(r) => {
                let resolved = resolve_ref(&r.into_inner(), at)?;
                self.text(resolved.encode_utf8(&mut [0; 4]));
                Ok(())
            }
            Event::Comment(_) | Event::PI(_) | Event::Eof => Ok(()),
        }
    }

    /// Text for the open record, else for an element being read for carry.
    fn text(&mut self, s: &str) {
        let s = s.as_bytes();
        if let Some(current) = &mut self.record {
            current.tree.text(s);
        } else if let Some((_, tree)) = &mut self.soap_part {
            tree.text(s);
        } else if let Some(building) = &mut self.building {
            building.tree.text(s);
        }
    }

    fn open(&mut self, e: &BytesStart<'_>, at: u64) -> Result<(), XmlError> {
        let limits = &self.cfg.limits;
        if self.stack.len() >= limits.max_depth {
            return Err(XmlError::TooDeep {
                max: limits.max_depth,
            });
        }
        if self.stack.is_empty() && self.seen_root {
            return Err(malformed(at, "a second document element".to_owned()));
        }
        self.seen_root = true;
        let ns_len = self.ns.len();
        self.attr_text.clear();
        self.raw_attrs.clear();
        for attr in e.attributes().with_checks(true) {
            let attr = attr.map_err(|err| malformed(at, err.to_string()))?;
            if self.raw_attrs.len() >= limits.max_attributes {
                return Err(XmlError::TooManyAttributes {
                    max: limits.max_attributes,
                });
            }
            let key = attr.key.as_ref();
            let value = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|err| malformed(at, err.to_string()))?;
            // quick-xml lets a reference name these two, which XML doesn't.
            let odd = |s: &str| s.matches(['\u{FFFE}', '\u{FFFF}']).count();
            if matches!(&value, Cow::Owned(v) if odd(v) > odd(&attr.value)) {
                return Err(malformed(at, "a bad character reference".to_owned()));
            }
            if key == "xmlns" {
                self.ns.push((String::new(), value.clone().into_owned()));
            } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                self.ns
                    .push((prefix.to_owned(), value.clone().into_owned()));
            }
            let key = put(&mut self.attr_text, key);
            let value = put(&mut self.attr_text, &value);
            self.raw_attrs.push((key, value));
        }
        let qname = e.name();
        let qname: &str = qname.as_ref();
        let (prefix, local) = split(qname);
        let display = self.display(qname, prefix, local, true);
        let (mark, text) = (&self.cfg.attr_prefix, &self.cfg.text_key);
        if !named(&display) && (*display == **text || display.starts_with(mark)) {
            let reason = format!("<{qname}> is named as an attribute or the text");
            return Err(malformed(at, reason));
        }
        let charged = qname.len()
            + local.len()
            + display.len()
            + self.ns[ns_len..]
                .iter()
                .map(|(p, u)| p.len() + u.len())
                .sum::<usize>();
        self.open_bytes = self.open_bytes.saturating_add(charged);
        let qname_at = put(&mut self.names, qname);
        let local_at = Name {
            start: qname_at.end - local.len(),
            end: qname_at.end,
        };
        let display_at = if *display == *local {
            local_at
        } else if *display == *qname {
            qname_at
        } else {
            put(&mut self.names, &display)
        };
        self.stack.push(Open {
            qname: qname_at,
            local: local_at,
            display: display_at,
            ns_len,
            charged,
        });
        if self.stack.len() == 1 && self.cfg.dialects == Envelopes::Auto {
            self.soap = self
                .uri(prefix.unwrap_or_default())
                .and_then(|uri| dialect(&self.cfg.envelopes, uri, local))
                .cloned();
        }
        let outside = self.record.is_none();
        let starts = outside && self.starts_record();
        self.shown_attrs.clear();
        if !outside || starts || self.soap.is_some() || !self.carry.is_empty() {
            self.show_attrs();
        }
        let attrs = (&self.attr_text, &self.shown_attrs[..]);
        if let Some((_, tree)) = &mut self.soap_part {
            fill(tree, &display, local, attrs);
            return Ok(());
        }
        if let Some(d) = &self.soap
            && (outside || self.target == Some(Target::Unsplit))
        {
            let (stack, names) = (&self.stack, &self.names);
            let here = |path: &Option<String>| {
                path.as_ref().is_some_and(|p| {
                    let steps = p.split('/');
                    steps.clone().count() + 1 == stack.len()
                        && steps
                            .zip(&stack[1..])
                            .all(|(s, o)| s == text_of(names, o.local))
                })
            };
            let part = if outside && here(&d.header) {
                Some(SoapPart::Header)
            } else if here(&d.fault) {
                Some(SoapPart::Fault)
            } else {
                None
            };
            if let Some(part) = part {
                let mut tree = Tape::default();
                fill(&mut tree, &display, local, attrs);
                self.soap_part = Some((part, tree));
                // A fault ends the read, so a record open around it goes.
                self.record = None;
                return Ok(());
            }
        }
        if let Some(current) = &mut self.record {
            fill(&mut current.tree, &display, local, attrs);
        } else if starts {
            self.building = None;
            let mut tree = std::mem::take(&mut self.spare);
            tree.clear();
            fill(&mut tree, &display, local, attrs);
            self.element.clear();
            self.element.push_str(&display);
            let names = &self.names;
            join(
                &mut self.path,
                self.stack.iter().map(|o| text_of(names, o.display)),
            );
            join(
                &mut self.local_path,
                self.stack.iter().map(|o| text_of(names, o.local)),
            );
            self.record = Some(Current { tree, start: at });
        } else if !self.carry.is_empty() {
            self.carry_open(&display, local);
        }
        Ok(())
    }

    /// The attributes as the namespace mode shows them, in `shown_attrs`:
    /// `Strip` drops declarations and prefixes, `Keep` shows each as written.
    /// One declaration can lengthen every name `Expand` writes, so past
    /// `max_record_bytes` of them it charges every byte there is and stops,
    /// and the next guard refuses the read.
    fn show_attrs(&mut self) {
        let written = self.attr_text.len();
        let max = self.cfg.limits.max_record_bytes;
        let qualified = if self.cfg.namespaces == Namespaces::Strip {
            let (text, raw) = (&self.attr_text, &self.raw_attrs);
            qualified(raw.len(), &|i| text_of(text, raw[i].0))
        } else {
            Kept::Bits(0)
        };
        for i in 0..self.raw_attrs.len() {
            let (key, value) = self.raw_attrs[i];
            let raw = text_of(&self.attr_text, key);
            let shown = match self.cfg.namespaces {
                Namespaces::Keep => key,
                Namespaces::Strip => {
                    if is_xmlns(raw) {
                        continue;
                    }
                    if qualified.has(i) {
                        key
                    } else {
                        raw.find(':').map_or(key, |colon| Name {
                            start: key.start + colon + 1,
                            end: key.end,
                        })
                    }
                }
                Namespaces::Expand => {
                    if is_xmlns(raw) {
                        key
                    } else {
                        let (p, l) = split(raw);
                        let shown = self.display(raw, p, l, false).into_owned();
                        if self.attr_text.len() - written + shown.len() > max {
                            self.open_bytes = usize::MAX;
                            return;
                        }
                        put(&mut self.attr_text, &shown)
                    }
                }
            };
            self.shown_attrs.push((shown, value));
        }
        let name = |key: Name| text_of(&self.attr_text, key);
        let raw = |i: usize| name(self.raw_attrs[i].0);
        if self.cfg.namespaces == Namespaces::Expand && repeats(self.raw_attrs.len(), &raw) {
            // Two prefixes of one namespace spell one key. Its values go side
            // by side, each past the first with no name, as the tape lists them.
            let mut first: HashMap<&str, usize> = HashMap::new();
            self.shown_attrs.sort_by_cached_key(|&(key, _)| {
                let next = first.len();
                *first.entry(name(key)).or_insert(next)
            });
            for values in self.shown_attrs.chunk_by_mut(|a, b| name(a.0) == name(b.0)) {
                values[1..].iter_mut().for_each(|v| v.0.end = v.0.start);
            }
        }
    }

    /// An element outside any record: clear the entries it scopes, take the
    /// attributes carry names, and start or extend an element being carried.
    fn carry_open(&mut self, display: &str, local: &str) {
        let (stack, names) = (&self.stack, &self.names);
        let here = |path: &[String]| {
            path.len() == stack.len()
                && path
                    .iter()
                    .zip(stack)
                    .all(|(a, o)| *a == text_of(names, o.local))
        };
        let (text, raw) = (&self.attr_text, &self.raw_attrs);
        for (spec, slot) in self.carry.iter().zip(self.carried.iter_mut()) {
            if here(&spec.scope) {
                self.carried_bytes -= carried_len(slot.as_ref());
                *slot = None;
            }
            if let Some(name) = &spec.attr
                && here(&spec.element)
                && let Some(&(_, value)) = raw.iter().find(|(k, _)| {
                    let key = text_of(text, *k);
                    !is_xmlns(key) && split(key).1 == name
                })
            {
                let value = text_of(text, value);
                self.carried_bytes = self.carried_bytes - carried_len(slot.as_ref()) + value.len();
                *slot = Some(Carried::Attr(value.to_owned()));
            }
        }
        let attrs = (&self.attr_text, &self.shown_attrs[..]);
        if let Some(building) = &mut self.building {
            fill(&mut building.tree, display, local, attrs);
        } else if let Some(spec) = self
            .carry
            .iter()
            .position(|c| c.attr.is_none() && here(&c.element))
        {
            let mut tree = Tape::default();
            fill(&mut tree, display, local, attrs);
            let mut local_path = String::new();
            join(
                &mut local_path,
                stack.iter().map(|o| text_of(names, o.local)),
            );
            self.building = Some(Building {
                spec,
                tree,
                local_path,
            });
        }
    }

    /// A Fault element's fields, by its version's names.
    fn fault(&self, tree: &Tape) -> SoapFault {
        let local = |s: String| s.rsplit(':').next().unwrap_or_default().to_owned();
        let fields = self
            .soap
            .as_ref()
            .map_or_default(|d| d.fault_fields.clone());
        let text = |path: &Option<String>| {
            path.as_ref()
                .and_then(|p| tree.text_at(&self.cfg, &p.split('/').collect::<Vec<_>>()))
        };
        SoapFault {
            version: self.soap.as_ref().map_or_default(|d| d.version.clone()),
            code: text(&fields.code).map_or_default(local),
            subcode: text(&fields.subcode).map(local),
            reason: text(&fields.reason).unwrap_or_default(),
            node: text(&fields.node),
            role: text(&fields.role),
            detail: fields.detail.as_ref().and_then(|p| {
                tree.value_at(&self.cfg, &p.split('/').collect::<Vec<_>>())
                    .map(String::from_utf8_lossy_owned)
            }),
        }
    }

    /// `_xml.soap` as a JSON object, `None` outside an envelope. The header
    /// goes into the first record only, so a document of many small records
    /// doesn't copy it into each.
    fn soap_meta(&mut self) -> Option<Vec<u8>> {
        let d = self.soap.as_ref()?;
        let mut out = b"{\"version\":".to_vec();
        string(&mut out, d.version.as_bytes());
        if let Some(header) = self.soap_header.take() {
            out.extend_from_slice(b",\"header\":");
            out.extend_from_slice(&header);
        }
        out.push(b'}');
        Some(out)
    }

    /// `_xml.context` as a JSON object, `None` when carry holds nothing.
    fn context(&self) -> Option<Vec<u8>> {
        if self.carried.iter().all(Option::is_none) {
            return None;
        }
        let mut out = vec![b'{'];
        for (spec, slot) in self.carry.iter().zip(&self.carried) {
            let Some(value) = slot else { continue };
            if out.len() > 1 {
                out.push(b',');
            }
            string(&mut out, spec.key.as_bytes());
            out.push(b':');
            match value {
                Carried::Attr(s) => string(&mut out, s.as_bytes()),
                Carried::Values(values) => {
                    out.push(b'[');
                    out.extend_from_slice(&values.join(&b","[..]));
                    out.push(b']');
                }
            }
        }
        out.push(b'}');
        Some(out)
    }

    fn close(
        &mut self,
        qname: Option<&str>,
        at: u64,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), XmlError> {
        // Before the record's tape and the element's charge are released: an
        // empty element opens and closes in one event, and a closing tag is
        // part of the record's span.
        self.guard(self.event_end, 0)?;
        let open = self
            .stack
            .pop()
            .ok_or_else(|| malformed(at, "a closing tag with nothing open".to_owned()))?;
        if let Some(q) = qname
            && q != text_of(&self.names, open.qname)
        {
            let open = text_of(&self.names, open.qname);
            return Err(malformed(at, format!("</{q}> closes <{open}>")));
        }
        self.names.truncate(open.qname.start);
        self.ns.truncate(open.ns_len);
        self.open_bytes = self.open_bytes.saturating_sub(open.charged);
        if let Some((part, tree)) = &mut self.soap_part {
            if !tree.close() {
                return Ok(());
            }
            let part = *part;
            let Some((_, tree)) = self.soap_part.take() else {
                return Ok(());
            };
            return match part {
                SoapPart::Header => {
                    let mut header = Vec::new();
                    tree.write_value(&self.cfg, "", &mut header);
                    self.soap_header = Some(header);
                    Ok(())
                }
                SoapPart::Fault => Err(XmlError::SoapFault(Box::new(self.fault(&tree)))),
            };
        }
        if self.record.is_none() {
            let carried = self.building.as_mut().is_some_and(|b| b.tree.close());
            if carried && let Some(b) = self.building.take() {
                let mut value = Vec::new();
                b.tree.write_value(&self.cfg, &b.local_path, &mut value);
                match &mut self.carried[b.spec] {
                    Some(Carried::Values(values)) => {
                        self.carried_bytes += value.len();
                        values.push(value);
                    }
                    slot => {
                        self.carried_bytes =
                            self.carried_bytes - carried_len(slot.as_ref()) + value.len();
                        *slot = Some(Carried::Values(vec![value]));
                    }
                }
            }
            return Ok(());
        }
        let done = self.record.as_mut().is_some_and(|c| c.tree.close());
        if done && let Some(current) = self.record.take() {
            let context = self.context();
            let soap = self.soap_meta();
            let mut json = Vec::with_capacity(self.last_len + self.last_len / 4);
            current.tree.write(
                &self.cfg,
                &Meta {
                    element: &self.element,
                    path: &self.path,
                    index: self.index,
                    local_path: &self.local_path,
                    context: context.as_deref(),
                    soap: soap.as_deref(),
                },
                &mut json,
            );
            self.index += 1;
            self.last_len = json.len();
            out.push(json);
            self.spare = current.tree;
            self.spare.settle();
        }
        Ok(())
    }

    fn starts_record(&self) -> bool {
        match &self.target {
            Some(Target::Root | Target::Unsplit) => self.stack.len() == 1,
            Some(Target::Path(p)) => {
                p.len() == self.stack.len()
                    && p.iter()
                        .zip(&self.stack)
                        .all(|(a, o)| a.is_empty() || *a == text_of(&self.names, o.local))
            }
            None => false,
        }
    }

    /// A name as the namespace mode writes it. An unprefixed attribute has no
    /// namespace, an unprefixed element the default one.
    fn display<'a>(
        &self,
        qname: &'a str,
        prefix: Option<&str>,
        local: &'a str,
        element: bool,
    ) -> Cow<'a, str> {
        match self.cfg.namespaces {
            Namespaces::Strip => Cow::Borrowed(local),
            Namespaces::Keep => Cow::Borrowed(qname),
            Namespaces::Expand => {
                let uri = match prefix {
                    Some("xml") => Some(XML_NS),
                    Some(p) => self.uri(p),
                    None if element => self.uri(""),
                    None => None,
                };
                match uri {
                    Some(u) if !u.is_empty() => Cow::Owned(format!("{{{u}}}{local}")),
                    _ => Cow::Borrowed(local),
                }
            }
        }
    }

    fn uri(&self, prefix: &str) -> Option<&str> {
        self.ns
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, u)| u.as_str())
    }
}

#[cfg(test)]
thread_local! {
    /// The bytes handed to a reader, each time one is.
    pub(super) static READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The bytes of byte order marks `buf` starts with. A [`reader`] would drop one
/// from the front of any chunk and leave it out of its position.
fn marks(buf: &[u8]) -> usize {
    let mark = UTF8_BOM.len();
    let count = buf.chunks_exact(mark).take_while(|c| c == UTF8_BOM);
    count.count() * mark
}

/// How far an event a chunk cut short has been looked through for its end, so
/// each byte is looked at once, where every [`reader`] starts it again.
#[derive(Debug, Default)]
struct Cut {
    seen: usize,
    tag: ElementParser,
}

impl Cut {
    /// What is cut short once `consumed` of `len` bytes are read, `held` being
    /// what was before.
    fn after(held: Option<Self>, consumed: usize, len: usize) -> Option<Self> {
        (consumed < len).then(|| held.filter(|_| consumed == 0).unwrap_or_default())
    }

    /// Whether the event `buf` starts with may end in the bytes not yet seen.
    fn ends(&mut self, buf: &[u8]) -> bool {
        let from = std::mem::replace(&mut self.seen, buf.len());
        let close = |end: &[u8]| {
            let tail = &buf[from.saturating_sub(2)..];
            #[cfg(test)]
            READ.set(READ.get() + tail.len());
            memmem::find(tail, end).is_some()
        };
        match buf {
            // Read at once, to be refused.
            _ if stray_bang(buf) => true,
            [b'<', b'!', b'-', ..] => close(b"-->"),
            [b'<', b'!', b'[', ..] => close(b"]]>"),
            [b'<', b'?', ..] => close(b"?>"),
            // A DOCTYPE, refused without its end.
            [b'<', b'!', ..] => true,
            [b'<', ..] => self.tag.feed(&buf[from..]).is_some(),
            [b'&', ..] => memchr3(b';', b'&', b'<', &buf[from.max(1)..]).is_some(),
            _ => memchr2(b'<', b'&', &buf[from..]).is_some(),
        }
    }
}

/// Whether `buf` starts with a DOCTYPE, whole or not.
fn doctype(buf: &[u8]) -> bool {
    buf.len() > 8 && buf[..9].eq_ignore_ascii_case(b"<!DOCTYPE")
}

/// Whether `buf` starts with a `<!` that opens no comment, CDATA section or
/// DOCTYPE, however many more bytes come.
fn stray_bang(buf: &[u8]) -> bool {
    let opens = |open: &[u8]| {
        let n = open.len().min(buf.len());
        buf[..n].eq_ignore_ascii_case(&open[..n])
    };
    buf.starts_with(b"<!")
        && ![&b"<!--"[..], b"<![CDATA[", b"<!DOCTYPE"]
            .into_iter()
            .any(opens)
}

fn reader(buf: &[u8]) -> Reader<&[u8]> {
    #[cfg(test)]
    READ.set(READ.get() + buf.len());
    let mut reader = Reader::from_reader(buf);
    let config = reader.config_mut();
    // A chunk can close elements an earlier chunk opened: `close` checks each
    // end tag against the reader's own stack.
    config.allow_unmatched_ends = true;
    config.check_end_names = false;
    config.expand_empty_elements = false;
    config.trim_text_start = false;
    config.trim_text_end = false;
    reader
}

fn position(reader: &Reader<&[u8]>) -> usize {
    usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX)
}

const fn malformed(offset: u64, reason: String) -> XmlError {
    XmlError::Malformed { offset, reason }
}

fn check_encoding(label: Option<&str>) -> Result<(), XmlError> {
    match label {
        Some(l) if !utf8_label(l.as_bytes()) => Err(XmlError::Encoding {
            label: l.to_string(),
        }),
        _ => Ok(()),
    }
}

/// A character or predefined entity reference's text. No other entity exists,
/// because a DOCTYPE is refused.
fn resolve_ref(name: &str, at: u64) -> Result<char, XmlError> {
    super::paths::reference(name.as_bytes()).ok_or_else(|| {
        malformed(
            at,
            if name.starts_with('#') {
                format!("a bad character reference &{name};")
            } else {
                format!("an unknown entity &{name};")
            },
        )
    })
}

fn split(qname: &str) -> (Option<&str>, &str) {
    match qname.split_once(':') {
        Some((p, l)) => (Some(p), l),
        None => (None, qname),
    }
}

fn is_xmlns(key: &str) -> bool {
    key == "xmlns" || key.starts_with("xmlns:")
}

/// Which of an element's `n` attributes, named by `key`, `Strip` keys by
/// their qualified names so no key repeats. Every prefixed attribute holding
/// a repeated key moves to its qualified name, which can repeat another key
/// in turn, until no key repeats. Allocates only past [`PAIRWISE_MAX`]
/// attributes when a key repeats.
pub(crate) fn qualified<'a>(n: usize, key: &impl Fn(usize) -> &'a str) -> Kept {
    if !(0..n).any(|i| movable(key(i))) {
        return Kept::Bits(0);
    }
    if n <= PAIRWISE_MAX {
        return Kept::Bits(qualified_pairwise(n, key));
    }
    if !repeats(n, key) {
        return Kept::Bits(0);
    }
    Kept::Flags(qualified_indexed(n, key))
}

/// The attributes [`qualified`] keys by their qualified names.
pub(crate) enum Kept {
    /// A bit for each attribute of an element of at most [`PAIRWISE_MAX`].
    Bits(u16),
    /// A flag for each attribute of a larger element.
    Flags(Vec<bool>),
}

impl Kept {
    pub(crate) fn has(&self, i: usize) -> bool {
        match self {
            Self::Bits(bits) => i < PAIRWISE_MAX && bits & (1 << i) != 0,
            Self::Flags(flags) => flags.get(i) == Some(&true),
        }
    }
}

/// Attributes an element can have for [`qualified`] to compare its keys pair
/// by pair, and prefixed attributes for [`repeats`] to. A [`Kept::Bits`]
/// holds this many.
const PAIRWISE_MAX: usize = 16;

/// [`qualified`] in rounds of pairwise compares, a bit for each attribute
/// moved. A round that moves none ends it, so at most [`PAIRWISE_MAX`] + 1
/// rounds run.
fn qualified_pairwise<'a>(n: usize, key: &impl Fn(usize) -> &'a str) -> u16 {
    let shown = |keep: u16, i: usize| {
        if keep & (1 << i) != 0 {
            key(i)
        } else {
            split(key(i)).1
        }
    };
    let mut keep = 0_u16;
    loop {
        let mut moving = 0_u16;
        let can_move = |x: usize| keep & (1 << x) == 0 && key(x).contains(':');
        for i in 0..n {
            if is_xmlns(key(i)) {
                continue;
            }
            for j in i + 1..n {
                if is_xmlns(key(j))
                    || !(can_move(i) || can_move(j))
                    || shown(keep, i) != shown(keep, j)
                {
                    continue;
                }
                for x in [i, j] {
                    if can_move(x) {
                        moving |= 1 << x;
                    }
                }
            }
        }
        if moving == 0 {
            return keep;
        }
        keep |= moving;
    }
}

/// Whether `Strip` could key an attribute by its qualified name: it has a
/// prefix and doesn't declare one.
fn movable(key: &str) -> bool {
    key.contains(':') && !is_xmlns(key)
}

/// [`qualified`] through an index of the attributes holding each key. Each
/// attribute moves at most once, and qualified names are unique, so the work
/// is linear in the attributes.
fn qualified_indexed<'a>(n: usize, key: &impl Fn(usize) -> &'a str) -> Vec<bool> {
    // SipHash, because an element's attribute names are untrusted input.
    let mut holders: HashMap<&str, Vec<usize>> = HashMap::new();
    for i in 0..n {
        if !is_xmlns(key(i)) {
            holders.entry(split(key(i)).1).or_default().push(i);
        }
    }
    let mut repeated: Vec<&str> = holders
        .iter()
        .filter(|(_, held)| held.len() > 1)
        .map(|(k, _)| *k)
        .collect();
    let mut keep = vec![false; n];
    while let Some(k) = repeated.pop() {
        let Some(held) = holders.get_mut(k) else {
            continue;
        };
        let moving: Vec<usize> = held
            .iter()
            .copied()
            .filter(|&i| !keep[i] && key(i).contains(':'))
            .collect();
        held.retain(|&i| keep[i] || !key(i).contains(':'));
        for i in moving {
            keep[i] = true;
            let to = holders.entry(key(i)).or_default();
            to.push(i);
            if to.len() == 2 {
                repeated.push(key(i));
            }
        }
    }
    keep
}

/// Whether a prefixed attribute's local name repeats another attribute's,
/// compared pair by pair. True past [`PAIRWISE_MAX`] prefixed attributes
/// without comparing further, so the work stays linear in the attributes.
fn repeats<'a>(n: usize, key: &impl Fn(usize) -> &'a str) -> bool {
    let mut prefixed = 0;
    for i in 0..n {
        let k = key(i);
        let (Some(_), local) = split(k) else {
            continue;
        };
        if is_xmlns(k) {
            continue;
        }
        prefixed += 1;
        if prefixed > PAIRWISE_MAX {
            return true;
        }
        if (0..n).any(|j| j != i && !is_xmlns(key(j)) && split(key(j)).1 == local) {
            return true;
        }
    }
    false
}

/// `parts` as a slash path in `s`, which is cleared first.
fn join<'a>(s: &mut String, parts: impl Iterator<Item = &'a str>) {
    s.clear();
    for p in parts {
        s.push('/');
        s.push_str(p);
    }
}

/// An element and its shown attributes, opened on `tape`.
fn fill(tape: &mut Tape, display: &str, local: &str, (text, attrs): (&String, &[(Name, Name)])) {
    tape.open(display.as_bytes(), local.as_bytes());
    for &(key, value) in attrs {
        tape.attr(
            text_of(text, key).as_bytes(),
            text_of(text, value).as_bytes(),
        );
    }
}

/// Finding the record element by a walk down the document's spine: the
/// element holding the repeated name. It keeps its place between feeds, so each
/// held byte is read once for each level of the spine, not once for each feed.
#[derive(Debug)]
struct Spine {
    /// Local names from the document element down to where the walk has got.
    path: Vec<String>,
    /// What a document with no repeated name comes out as: the whole of it,
    /// or inside a SOAP envelope the whole of the Body's content.
    whole: Target,
    stage: Stage,
    scan: Children,
}

#[derive(Debug, Clone, Copy)]
enum Stage {
    /// Looking for the document element.
    Root,
    /// Looking for the first element inside an envelope's content.
    Content,
    /// Counting the children at the end of the path.
    Level,
}

impl Spine {
    fn new() -> Self {
        Self {
            path: Vec::new(),
            whole: Target::Root,
            stage: Stage::Root,
            scan: Children::new(Vec::new()),
        }
    }

    /// The record element, found from the bytes held so far. `None` asks for
    /// more bytes. `complete` decides on what is there: the document has
    /// ended, which `last` says, or `detect_bytes` are held.
    fn find(
        &mut self,
        buf: &[u8],
        last: bool,
        complete: bool,
        cfg: &XmlConfig,
    ) -> Result<Option<Target>, XmlError> {
        loop {
            self.scan.read(buf, last, cfg)?;
            match self.stage {
                Stage::Root => {
                    let Some((root, _)) = self.scan.counts.first() else {
                        return Ok((complete || self.scan.ended).then_some(Target::Unsplit));
                    };
                    self.path.push(root.clone());
                    self.stage = Stage::Level;
                    if cfg.dialects == Envelopes::Auto
                        && let Some(d) = envelope(buf, &cfg.envelopes)
                    {
                        self.path.extend(d.content.split('/').map(str::to_owned));
                        self.stage = Stage::Content;
                    }
                }
                Stage::Content => {
                    if !self.scan.inside {
                        return Ok(complete.then_some(Target::Unsplit));
                    }
                    if let Some((content, _)) = self.scan.counts.first() {
                        self.path.push(content.clone());
                        self.whole = Target::Path(self.path.clone());
                        self.stage = Stage::Level;
                    } else if self.scan.ended || complete {
                        self.path.push(String::new());
                        return Ok(Some(Target::Path(std::mem::take(&mut self.path))));
                    } else {
                        return Ok(None);
                    }
                }
                Stage::Level => {
                    if !self.scan.inside {
                        return Ok(complete.then(|| self.whole.clone()));
                    }
                    if !self.scan.ended && !complete {
                        return Ok(None);
                    }
                    match self.scan.counts.most() {
                        Some((name, n)) if *n >= 2 => {
                            self.path.push(name.clone());
                            return Ok(Some(Target::Path(std::mem::take(&mut self.path))));
                        }
                        Some((name, _)) if self.scan.counts.len() == 1 => {
                            self.path.push(name.clone());
                        }
                        _ => return Ok(Some(self.whole.clone())),
                    }
                }
            }
            self.scan = Children::new(self.path.clone());
        }
    }
}

/// The dialect whose root the document element is, when one matches.
fn envelope<'d>(buf: &[u8], dialects: &'d [EnvelopeSpec]) -> Option<&'d EnvelopeSpec> {
    let mut reader = reader(buf);
    loop {
        match reader.read_event().ok()? {
            Event::Start(e) | Event::Empty(e) => {
                let qname = e.name().as_ref().to_owned();
                let (prefix, local) = split(&qname);
                let decl = prefix.map_or_else(|| "xmlns".to_owned(), |p| format!("xmlns:{p}"));
                let uri = e
                    .attributes()
                    .with_checks(false)
                    .flatten()
                    .find(|a| a.key.as_ref() == decl)
                    .map(|a| a.value)?;
                let decoded = decoded_attribute(uri.as_bytes()).ok()?;
                let uri = decoded.map_or(uri, Cow::Owned);
                return dialect(dialects, &uri, local);
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

/// Child names and how often each occurs, in first-seen order.
#[derive(Debug, Default)]
struct Counts {
    order: Vec<(String, usize)>,
    index: HashMap<String, usize>,
}

impl Counts {
    fn add(&mut self, name: &str) {
        if let Some(&slot) = self.index.get(name) {
            self.order[slot].1 += 1;
        } else {
            self.index.insert(name.to_owned(), self.order.len());
            self.order.push((name.to_owned(), 1));
        }
    }

    fn first(&self) -> Option<&(String, usize)> {
        self.order.first()
    }

    const fn len(&self) -> usize {
        self.order.len()
    }

    /// The first name with the highest count.
    fn most(&self) -> Option<&(String, usize)> {
        self.order
            .iter()
            .fold(None, |best: Option<&(String, usize)>, c| match best {
                Some(b) if b.1 >= c.1 => Some(b),
                _ => Some(c),
            })
    }
}

/// The children of the element at `path` (the document's top level when
/// empty), counted as the held bytes arrive. A read resumes at the end of the
/// last whole event, so a feed reads only what it added.
#[derive(Debug)]
struct Children {
    path: Vec<String>,
    /// Where the next read starts in the held bytes: the end of a whole event.
    at: usize,
    /// Local names open at `at`.
    stack: Vec<String>,
    /// The element at `path` has opened.
    inside: bool,
    counts: Counts,
    /// The element at `path` has closed, or bytes no more can mend follow. For
    /// the top level, its first element has opened, which is all the walk needs.
    ended: bool,
    /// The event the held bytes stop in, from `at`.
    cut: Option<Cut>,
}

impl Children {
    fn new(path: Vec<String>) -> Self {
        Self {
            inside: path.is_empty(),
            path,
            at: 0,
            stack: Vec::new(),
            counts: Counts::default(),
            ended: false,
            cut: None,
        }
    }

    /// Read what has arrived since the last read. `last` when no more will
    /// come, so a bad event is an error and not a cut one.
    fn read(&mut self, buf: &[u8], last: bool, cfg: &XmlConfig) -> Result<(), XmlError> {
        let (start, held) = (self.at, &buf[self.at..]);
        if self.ended || (!last && self.cut.as_mut().is_some_and(|cut| !cut.ends(held))) {
            return Ok(());
        }
        let from = start + marks(held);
        self.at = from;
        let mut reader = reader(&buf[from..]);
        loop {
            let at = from + position(&reader);
            let event = match reader.read_event() {
                Ok(Event::Eof) => break,
                Ok(event) => event,
                Err(_) if doctype(&buf[at..]) => return Err(XmlError::Doctype),
                Err(e) => {
                    let stray = stray_bang(&buf[at..]);
                    if (last || stray) && !self.inside {
                        return Err(malformed(at as u64, e.to_string()));
                    }
                    self.ended = stray;
                    break;
                }
            };
            let is_start = matches!(event, Event::Start(_));
            match event {
                Event::DocType(_) => return Err(XmlError::Doctype),
                Event::Decl(d) => check_encoding(
                    d.encoding()
                        .transpose()
                        .map_err(|e| malformed(at as u64, e.to_string()))?
                        .as_deref(),
                )?,
                Event::Start(e) | Event::Empty(e) => {
                    let local = e.local_name().as_ref().to_owned();
                    if self.inside && self.stack.len() == self.path.len() {
                        self.counts.add(&local);
                        if self.path.is_empty() {
                            self.ended = true;
                            self.at = from + position(&reader);
                            return Ok(());
                        }
                    }
                    if is_start {
                        if self.stack.len() >= cfg.limits.max_depth {
                            return Err(XmlError::TooDeep {
                                max: cfg.limits.max_depth,
                            });
                        }
                        self.stack.push(local);
                        if !self.inside && self.stack == self.path {
                            self.inside = true;
                        }
                    } else if !self.inside
                        && self.stack.len() + 1 == self.path.len()
                        && self.path.last() == Some(&local)
                        && self.stack[..] == self.path[..self.stack.len()]
                    {
                        // The element at `path` is empty: it has no children.
                        self.inside = true;
                        self.ended = true;
                        self.at = from + position(&reader);
                        return Ok(());
                    }
                }
                Event::End(_) => {
                    self.stack.pop();
                    if self.inside && !self.path.is_empty() && self.stack.len() < self.path.len() {
                        self.ended = true;
                        self.at = from + position(&reader);
                        return Ok(());
                    }
                }
                _ => {}
            }
            self.at = from + position(&reader);
        }
        self.cut = Cut::after(self.cut.take(), self.at - start, held.len());
        Ok(())
    }
}
