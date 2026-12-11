// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/xml.rs
// Purpose:   One XML document read into fields, in one pass
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One XML document a record, each field written as it is reached.
//!
//! A name is the path of local element names joined with `.`, the root
//! included, so two documents can write the same name, as two JSON records
//! can. An attribute is `<path>.@<name>`. A name holding `.`, as `<a.b>` or
//! a keyed value can, is written quoted, `["a.b"]`, as [`crate::path`] reads
//! it. An element's own text is one value under its path, written when the
//! element closes. Namespace prefixes and declarations are dropped.
//!
//! An element whose name its parent already holds is a repeat, and
//! [`FieldSink::repeat`] marks where it starts. A sink that drops the mark
//! loses which attribute went with which value when one repeat lacks either.
//! Text either side of a child element is joined into one value. A carriage
//! return, line feed or tab stays as written, where XML would normalise it.
//!
//! It reads what a log line or a field holds, and is no validating XML
//! parser. Checked: UTF-8, matching end tags, comments, one attribute name
//! an element, one root, nothing but white space outside it, every
//! reference. A `<!DOCTYPE>` is refused, so no entity is ever defined. Not
//! checked: the characters of a name, characters XML forbids in text, and a
//! `<` inside an attribute value.

use std::borrow::Cow;
use std::hash::BuildHasher as _;

use hashbrown::HashTable;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::NameBudget;
use crate::sub::core::path::{canonical, key_part, keys, needs_quotes, push_key};
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser};
use crate::sub::signature::signature::{Signature, Specificity};

/// Most elements open at once, the root counted.
const MAX_DEPTH: usize = 64;

/// Most attributes on one element.
const MAX_ATTRIBUTES: usize = 256;

use crate::sub::core::UTF8_BOM as BOM;

pub use crate::sub::xml::xml::Keyed;

/// Settings for a configured [`Xml`] parser.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct XmlParserConfig {
    /// Elements named by an attribute's value.
    pub keyed: Vec<Keyed>,
}

/// Why an [`XmlParserConfig`] didn't build.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum XmlConfigError {
    /// A rule's path or attribute is empty, or its path has an empty part.
    #[error("keyed rule {path:?} by {attribute:?}: a path part or the attribute is empty")]
    Empty {
        /// The rule's path.
        path: String,
        /// The rule's attribute.
        attribute: String,
    },
    /// Two rules for one path.
    #[error("two keyed rules for {0:?}")]
    Twice(String),
    /// The name isn't `xml` or `xml:<instance>`.
    #[error("parser name {0:?} is not `xml` or `xml:<instance>`")]
    Name(String),
}

/// The XML parser, registered as `xml`.
#[derive(Debug, Clone)]
pub struct Xml {
    name: String,
    signature: Signature,
    keyed: Vec<Keyed>,
}

impl Default for Xml {
    fn default() -> Self {
        Self::new()
    }
}

impl Xml {
    /// The parser with no keyed rules.
    ///
    /// # Panics
    ///
    /// Never: the signature's literals are fixed and non-empty.
    #[must_use]
    pub fn new() -> Self {
        let signature = Signature::builder()
            .anchored([&b"<"[..], b"\xEF\xBB\xBF<"])
            .verify(|span, _| opens_a_document(span))
            .specificity(Specificity::Generic)
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: the XML literals are non-empty"));
        Self {
            name: "xml".to_owned(),
            signature,
            keyed: Vec::new(),
        }
    }

    /// A configured parser, named `xml` or `xml:<instance>`.
    ///
    /// # Errors
    ///
    /// [`XmlConfigError`] for a name of another format or a rule that can't apply.
    pub fn from_config(name: &str, config: &XmlParserConfig) -> Result<Self, XmlConfigError> {
        let format = crate::sub::parser::parse::format_of(name);
        if format != "xml" || !crate::sub::parser::parse::valid_parser_name(name) {
            return Err(XmlConfigError::Name(name.to_owned()));
        }
        let mut keyed: Vec<Keyed> = Vec::with_capacity(config.keyed.len());
        for rule in &config.keyed {
            if rule.attribute.is_empty() || keys(&rule.path).any(|k| k.is_empty()) {
                return Err(XmlConfigError::Empty {
                    path: rule.path.clone(),
                    attribute: rule.attribute.clone(),
                });
            }
            let path = canonical(&rule.path).into_owned();
            if keyed.iter().any(|r| r.path == path) {
                return Err(XmlConfigError::Twice(rule.path.clone()));
            }
            keyed.push(Keyed::new(path, rule.attribute.clone()));
        }
        Ok(Self {
            name: name.to_owned(),
            keyed,
            ..Self::new()
        })
    }
}

/// `<` then a byte that can start a tag, a declaration or a comment, after
/// an optional byte order mark.
fn opens_a_document(span: &[u8]) -> bool {
    let rest = span.strip_prefix(BOM).unwrap_or(span);
    matches!(
        rest,
        [
            b'<',
            b'_' | b':' | b'?' | b'!' | b'a'..=b'z' | b'A'..=b'Z' | 0x80..,
            ..,
        ]
    )
}

impl Parser for Xml {
    fn name(&self) -> &str {
        &self.name
    }

    /// The stock settings: named `xml`, with no keyed rules.
    fn is_stock(&self) -> bool {
        self.name == "xml" && self.keyed.is_empty()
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
        if !opens_a_document(input) {
            return Ok(Parsed::NoMatch);
        }
        let text = std::str::from_utf8(input).map_err(|e| ParseError::Malformed {
            offset: e.valid_up_to(),
            reason: "XML that isn't UTF-8",
        })?;
        let skipped = input.len() - input.strip_prefix(BOM).unwrap_or(input).len();
        let mark = out.mark();
        let mut walk = Walk {
            rules: &self.keyed,
            text,
            out,
            stack: Vec::new(),
            seen: Vec::with_capacity(32),
            wide: HashTable::new(),
            hasher: None,
            path: String::new(),
            pushed: 0,
            names: NameBudget::new(input.len()),
            prefix_len: 0,
            rooted: false,
        };
        match walk.document(&text[skipped..], skipped) {
            Ok(()) => Ok(Parsed::Done),
            Err(error) => {
                for _ in 0..walk.pushed {
                    walk.out.pop_prefix();
                }
                walk.out.rollback(mark);
                Err(error)
            }
        }
    }
}

/// The text an element holds itself, between and around its children.
#[derive(Debug, Default)]
enum Text<'a> {
    #[default]
    None,
    /// One unbroken run of the input.
    Run(&'a str),
    /// Several runs, or a resolved reference.
    Joined(String),
}

impl<'a> Text<'a> {
    fn push(&mut self, piece: Cow<'a, str>) {
        *self = match (std::mem::take(self), piece) {
            (Self::None, Cow::Borrowed(run)) => Self::Run(run),
            (Self::None, Cow::Owned(made)) => Self::Joined(made),
            (Self::Run(first), piece) => Self::Joined([first, &piece].concat()),
            (Self::Joined(mut all), piece) => {
                all.push_str(&piece);
                Self::Joined(all)
            }
        };
    }

    fn into_value(self) -> FieldValue<'a> {
        match self {
            Self::None => FieldValue::borrowed(b"", Hint::Text),
            Self::Run(run) => FieldValue::borrowed(run.as_bytes(), Hint::Text),
            Self::Joined(all) => FieldValue::owned(all.into_bytes(), Hint::Text),
        }
    }
}

/// An open element.
#[derive(Debug)]
struct Frame<'a> {
    /// The name part it writes under: its local name, or a keyed value.
    name: Cow<'a, str>,
    /// How much of the walk's rule path its own name added.
    path_len: usize,
    text: Text<'a>,
    has_child: bool,
    /// Its text holds more than white space between children.
    counts: bool,
    /// Where its children's names start in the walk's `seen`.
    seen: usize,
    /// Each child name's [`bit`], so a name with its bit clear is new without
    /// a look through `seen`.
    children: u64,
    /// Its children's names are in the walk's `wide` table, past [`WIDE`].
    wide: bool,
}

/// How many child names a frame looks through one by one before it keeps them
/// in a table, so an element with many children costs linear work.
const WIDE: usize = 16;

#[cfg(test)]
thread_local! {
    /// Child names compared on this thread, so a test can bound the work.
    static NAME_COMPARES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a child name already seen is `name`.
fn same(seen: &str, name: &str) -> bool {
    #[cfg(test)]
    NAME_COMPARES.with(|n| n.set(n.get() + 1));
    seen == name
}

struct Walk<'s, 'a, 'o> {
    rules: &'s [Keyed],
    text: &'a str,
    out: &'o mut dyn FieldSink<'a>,
    stack: Vec<Frame<'a>>,
    /// The names of each open element's children so far, so a repeat is told
    /// to the sink.
    seen: Vec<Cow<'a, str>>,
    /// For each wide frame, by where its children start in `seen`, each
    /// child name's place there.
    wide: HashTable<(usize, usize)>,
    hasher: Option<ahash::RandomState>,
    /// Local names of the open elements as a field name, kept only when
    /// there are keyed rules to match it against.
    path: String,
    /// Prefixes pushed on the sink and not yet popped.
    pushed: usize,
    names: NameBudget,
    prefix_len: usize,
    rooted: bool,
}

const fn malformed(offset: usize, reason: &'static str) -> ParseError {
    ParseError::Malformed { offset, reason }
}

/// `piece` as a slice of `text`, when it is one.
fn within<'a>(text: &'a str, piece: &str) -> Option<&'a str> {
    let start = piece.as_ptr().addr().checked_sub(text.as_ptr().addr())?;
    text.get(start..start.checked_add(piece.len())?)
}

/// One bit of 64 for `name`, from its length and end bytes, which tells most
/// sibling names apart without comparing them.
fn bit(name: &str) -> u64 {
    let bytes = name.as_bytes();
    let first = u64::from(bytes.first().copied().unwrap_or(0));
    let last = u64::from(bytes.last().copied().unwrap_or(0));
    let mixed =
        ((bytes.len() as u64) ^ (first << 8) ^ (last << 16)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    1 << (mixed >> 58)
}

/// `piece` borrowed from `text` when it lies in it, copied when it doesn't.
fn kept<'a>(text: &'a str, piece: &str) -> Cow<'a, str> {
    within(text, piece).map_or_else(|| Cow::Owned(piece.to_owned()), Cow::Borrowed)
}

/// The character a reference names, as every XML reader here resolves one.
fn resolve(name: &str) -> Option<char> {
    crate::sub::xml::xml::paths::reference(name.as_bytes())
}

/// `raw` with every reference resolved, or `None` for one that doesn't.
fn resolved(raw: &str) -> Option<String> {
    let mut made = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        made.push_str(&rest[..amp]);
        let end = rest[amp..].find(';')?;
        made.push(resolve(&rest[amp + 1..amp + end])?);
        rest = &rest[amp + end + 1..];
    }
    made.push_str(rest);
    Some(made)
}

impl<'s, 'a> Walk<'s, 'a, '_> {
    /// Add `local` to the rule path: how much it grew by, and the attribute
    /// that names an element there, when a rule says one does.
    fn enter(&mut self, local: &str) -> (usize, Option<&'s str>) {
        let rules: &'s [Keyed] = self.rules;
        if rules.is_empty() {
            return (0, None);
        }
        let before = self.path.len();
        push_key(&mut self.path, local);
        let rule = rules.iter().find(|rule| rule.path == self.path);
        (
            self.path.len() - before,
            rule.map(|rule| rule.attribute.as_str()),
        )
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.out.push_prefix(prefix);
        self.pushed += 1;
        self.prefix_len += prefix.len();
    }

    fn pop_prefix(&mut self, len: usize) {
        self.out.pop_prefix();
        self.pushed -= 1;
        self.prefix_len -= len;
    }

    fn field(&mut self, name: &str, value: FieldValue<'a>) -> Result<(), ParseError> {
        if !self
            .names
            .charge(self.prefix_len.saturating_add(name.len()))
        {
            return Err(ParseError::Limit {
                what: "XML field name bytes",
            });
        }
        self.out.field(name, value);
        Ok(())
    }

    /// An attribute's value: borrowed when it is the input's own bytes.
    fn value(&self, raw: &str, at: usize) -> Result<Cow<'a, str>, ParseError> {
        if raw.contains('&') {
            let made =
                resolved(raw).ok_or_else(|| malformed(at, "a reference XML doesn't define"))?;
            return Ok(Cow::Owned(made));
        }
        Ok(kept(self.text, raw))
    }

    /// Open an element: its prefix, then its attributes.
    fn open(&mut self, start: &BytesStart<'a>, at: usize) -> Result<(), ParseError> {
        if self.rooted && self.stack.is_empty() {
            return Err(malformed(at, "a second root element"));
        }
        if self.stack.len() == MAX_DEPTH {
            return Err(ParseError::Limit {
                what: "XML nesting depth",
            });
        }
        self.rooted = true;
        if let Some(parent) = self.stack.last_mut() {
            parent.has_child = true;
        }
        let local = start.local_name().into_inner();
        let (path_len, mut key_by) = self.enter(local);
        let unreadable = |_| malformed(at, "an attribute XML can't read");
        let mut name = kept(self.text, local);
        // The qualified name of the attribute that named the element.
        let mut named_by = None;
        if let Some(attribute) = key_by.take() {
            for (seen, candidate) in start.attributes().enumerate() {
                if seen == MAX_ATTRIBUTES {
                    return Err(ParseError::Limit {
                        what: "XML attributes on one element",
                    });
                }
                let candidate = candidate.map_err(unreadable)?;
                if candidate.key.as_namespace_binding().is_none()
                    && candidate.key.local_name().into_inner() == attribute
                {
                    let key = self.value(&candidate.value, at)?;
                    if !key.trim_ascii().is_empty() {
                        name = key;
                        named_by = Some(candidate.key.into_inner());
                    }
                    break;
                }
            }
        }
        let name = key_part(name);
        self.push_prefix(&name);
        if self.repeats(&name) {
            self.out.repeat_filled();
        }
        self.push_prefix(".");
        let mut count = 0;
        for attribute in start.attributes() {
            let attribute = attribute.map_err(unreadable)?;
            count += 1;
            if count > MAX_ATTRIBUTES {
                return Err(ParseError::Limit {
                    what: "XML attributes on one element",
                });
            }
            // A declaration's value is checked like any other, then dropped.
            let value = self.value(&attribute.value, at)?;
            let declares = attribute.key.as_namespace_binding().is_some();
            if declares || Some(attribute.key.into_inner()) == named_by {
                continue;
            }
            let local = attribute.key.local_name().into_inner();
            let value = FieldValue::text(value);
            if needs_quotes(local) {
                let key = key_part(Cow::Owned(format!("@{local}")));
                self.field(&key, value)?;
            } else {
                self.push_prefix("@");
                let wrote = self.field(local, value);
                self.pop_prefix(1);
                wrote?;
            }
        }
        self.stack.push(Frame {
            name,
            path_len,
            text: Text::None,
            has_child: false,
            counts: false,
            seen: self.seen.len(),
            children: 0,
            wide: false,
        });
        Ok(())
    }

    /// Whether the innermost open element already holds a child `name`. A
    /// new name is kept for the next child.
    #[allow(
        clippy::ptr_arg,
        reason = "a borrowed name is kept in `seen` without a copy"
    )]
    fn repeats(&mut self, name: &Cow<'a, str>) -> bool {
        let Some(parent) = self.stack.last_mut() else {
            return false;
        };
        let start = parent.seen;
        if parent.wide {
            return self.repeats_wide(start, name);
        }
        let bit = bit(name);
        if parent.children & bit != 0 && self.seen[start..].iter().any(|seen| same(seen, name)) {
            return true;
        }
        parent.children |= bit;
        self.seen.push(name.clone());
        if self.seen.len() - start > WIDE {
            self.widen(start);
        }
        false
    }

    /// [`Walk::repeats`] for a frame whose child names, from `start` in
    /// `seen`, are in `wide`.
    #[allow(
        clippy::ptr_arg,
        reason = "a borrowed name is kept in `seen` without a copy"
    )]
    #[cold]
    fn repeats_wide(&mut self, start: usize, name: &Cow<'a, str>) -> bool {
        let Self {
            seen, wide, hasher, ..
        } = self;
        let hasher = hasher.get_or_insert_with(ahash::RandomState::new);
        let hash = hasher.hash_one((start, &**name));
        if wide
            .find(hash, |&(s, i)| s == start && same(&seen[i], name))
            .is_some()
        {
            return true;
        }
        let at = seen.len();
        wide.insert_unique(hash, (start, at), |&(s, i)| hasher.hash_one((s, &*seen[i])));
        seen.push(name.clone());
        false
    }

    /// Moves the innermost frame's child names, from `start` in `seen`, into
    /// `wide`.
    #[cold]
    fn widen(&mut self, start: usize) {
        let Self {
            stack,
            seen,
            wide,
            hasher,
            ..
        } = self;
        if let Some(parent) = stack.last_mut() {
            parent.wide = true;
        }
        let hasher = hasher.get_or_insert_with(ahash::RandomState::new);
        for i in start..seen.len() {
            let hash = hasher.hash_one((start, &*seen[i]));
            wide.insert_unique(hash, (start, i), |&(s, j)| hasher.hash_one((s, &*seen[j])));
        }
    }

    /// Drops from `wide` the child names of the frame whose children start at
    /// `start` in `seen`.
    fn forget(&mut self, start: usize) {
        let Some(hasher) = &self.hasher else {
            return;
        };
        for i in start..self.seen.len() {
            let hash = hasher.hash_one((start, &*self.seen[i]));
            if let Ok(entry) = self.wide.find_entry(hash, |&(s, j)| s == start && j == i) {
                entry.remove();
            }
        }
    }

    /// Close the innermost element: write its own text under its path.
    fn close(&mut self, at: usize) -> Result<(), ParseError> {
        let frame = self
            .stack
            .pop()
            .ok_or_else(|| malformed(at, "an end tag with no element open"))?;
        self.path.truncate(self.path.len() - frame.path_len);
        if frame.wide {
            self.forget(frame.seen);
        }
        self.seen.truncate(frame.seen);
        self.pop_prefix(1);
        self.pop_prefix(frame.name.len());
        if frame.has_child && !frame.counts {
            return Ok(());
        }
        self.field(&frame.name, frame.text.into_value())
    }

    /// Add `piece` to the open element's text. Outside the root only white
    /// space is allowed, and only as plain text.
    fn text(&mut self, piece: Cow<'a, str>, plain: bool, at: usize) -> Result<(), ParseError> {
        let blank = plain
            && piece
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
        let Some(frame) = self.stack.last_mut() else {
            return if blank {
                Ok(())
            } else {
                Err(malformed(at, "text outside the root element"))
            };
        };
        frame.counts |= !blank;
        frame.text.push(piece);
        Ok(())
    }

    fn document(&mut self, body: &'a str, skipped: usize) -> Result<(), ParseError> {
        let mut reader = Reader::from_str(body);
        reader.config_mut().check_comments = true;
        let mut first = true;
        loop {
            let at = skipped + usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
            let event = reader.read_event().map_err(|_| {
                let at = usize::try_from(reader.error_position()).unwrap_or(usize::MAX);
                malformed(skipped.saturating_add(at), "XML that isn't well formed")
            })?;
            match event {
                Event::Decl(decl) => {
                    let version = decl.version().ok();
                    let utf8 = match decl.encoding() {
                        None => true,
                        Some(Ok(name)) => name.eq_ignore_ascii_case("utf-8"),
                        Some(Err(_)) => false,
                    };
                    if !first || version.as_deref() != Some("1.0") || !utf8 {
                        return Err(malformed(at, "an XML declaration this parser doesn't read"));
                    }
                }
                Event::DocType(_) => return Err(malformed(at, "a DOCTYPE, which is refused")),
                Event::PI(_) | Event::Comment(_) => {}
                Event::Start(start) => self.open(&start, at)?,
                Event::Empty(start) => {
                    self.open(&start, at)?;
                    self.close(at)?;
                }
                Event::End(_) => self.close(at)?,
                Event::Text(run) => self.text(run.into_inner(), true, at)?,
                Event::CData(run) => self.text(run.into_inner(), false, at)?,
                Event::GeneralRef(name) => {
                    let named = resolve(&name.into_inner())
                        .ok_or_else(|| malformed(at, "a reference XML doesn't define"))?;
                    self.text(Cow::Owned(named.to_string()), false, at)?;
                }
                Event::Eof if !self.stack.is_empty() => {
                    return Err(malformed(at, "an element that is never closed"));
                }
                Event::Eof if !self.rooted => {
                    return Err(malformed(at, "no root element"));
                }
                Event::Eof => return Ok(()),
            }
            first = false;
        }
    }
}

/// Whether `written`, the JSON `Fields::write_json` wrote of what this parser
/// read from `doc`, holds under its one key what `xml::to_json` writes of
/// `doc` with arrays only for a repeat. A document `to_json` refuses agrees.
/// An empty `#text`, which this parser writes and `to_json` leaves out, is
/// left out. Two attributes of one local name, such as `p:name` and `name`,
/// are a list here and a duplicate key in `to_json`, which reads as the last.
#[cfg(test)]
pub(crate) fn agrees_with_to_json(doc: &[u8], written: &str) -> Result<(), String> {
    use crate::sub::xml::xml::{Arrays, Envelopes, XmlConfig, to_json};
    let cfg = XmlConfig {
        arrays: Arrays::Auto,
        meta_key: None,
        trim_text: false,
        dialects: Envelopes::Off,
        ..XmlConfig::default()
    };
    let Ok(theirs) = to_json(doc, &cfg) else {
        return Ok(());
    };
    let theirs: serde_json::Value = serde_json::from_slice(&theirs).map_err(|e| e.to_string())?;
    let ours: serde_json::Value = serde_json::from_str(written).map_err(|e| e.to_string())?;
    let ours = match ours
        .as_object()
        .map(|root| root.values().collect::<Vec<_>>())
    {
        Some(root) if root.len() == 1 => root[0].clone(),
        _ => return Err(format!("{written} is not one root")),
    };
    // A root with no attribute or child is its text, which to_json writes under `#text`.
    let mut ours = match ours {
        serde_json::Value::String(text) if text.is_empty() => serde_json::json!({}),
        serde_json::Value::String(text) => serde_json::json!({ "#text": text }),
        ours => ours,
    };
    as_to_json_reads(&mut ours);
    if ours == theirs {
        Ok(())
    } else {
        Err(format!("{ours} where xml::to_json writes {theirs}"))
    }
}

#[cfg(test)]
fn as_to_json_reads(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(object) => {
            if object.get("#text").and_then(serde_json::Value::as_str) == Some("") {
                object.remove("#text");
            }
            for (key, value) in object.iter_mut() {
                if key.starts_with('@')
                    && let serde_json::Value::Array(values) = value
                    && let Some(last) = values.pop()
                {
                    *value = last;
                }
                as_to_json_reads(value);
            }
        }
        serde_json::Value::Array(values) => values.iter_mut().for_each(as_to_json_reads),
        _ => {}
    }
}

#[cfg(test)]
mod tests;
