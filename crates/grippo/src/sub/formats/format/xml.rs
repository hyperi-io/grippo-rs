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

use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use thiserror::Error;

use super::NameBudget;
use crate::sub::core::path::{canonical, key_part, keys, needs_quotes, push_key};
use crate::sub::core::siblings::{Names, WIDE, Wide};
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, Scope};
use crate::sub::signature::signature::{Signature, Specificity};
use crate::sub::xml::xml::{Kept, qualified};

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
        out.input_text(text);
        let skipped = input.len() - input.strip_prefix(BOM).unwrap_or(input).len();
        let mark = out.mark();
        let mut walk = Walk {
            rules: &self.keyed,
            text,
            out,
            stack: Vec::new(),
            seen: Vec::with_capacity(32),
            wide: Wide::default(),
            path: String::new(),
            joined: String::new(),
            pushed: 0,
            names: NameBudget::new(input.len()),
            prefix_len: 0,
            rooted: false,
        };
        match walk.document(&text[skipped..], skipped) {
            Ok(()) => Ok(Parsed::Done),
            Err(error) => {
                for _ in 0..walk.pushed {
                    walk.out.pop_scope();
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
    /// Several runs, or a resolved reference, from this offset in the walk's
    /// `joined` to its end.
    Joined(usize),
}

impl<'a> Text<'a> {
    /// A text that holds no pieces made outside the input.
    const fn into_value(self) -> FieldValue<'a> {
        match self {
            Self::Run(run) => FieldValue::borrowed(run.as_bytes(), Hint::Text),
            Self::None | Self::Joined(_) => FieldValue::borrowed(b"", Hint::Text),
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
    /// Its children's names.
    names: Names,
}

#[cfg(test)]
thread_local! {
    /// Child names compared on this thread, so a test can bound the work.
    static NAME_COMPARES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A child name in `seen` by its place, each read counted under test.
fn seen_name<'s>(seen: &'s [Cow<'_, str>], i: u32) -> &'s [u8] {
    #[cfg(test)]
    NAME_COMPARES.with(|n| n.set(n.get() + 1));
    seen[i as usize].as_bytes()
}

/// `i` as a sibling id, `None` past the ids a `u32` holds.
fn sibling(i: usize) -> Option<u32> {
    u32::try_from(i).ok().filter(|&id| id != u32::MAX)
}

struct Walk<'s, 'a, 'o> {
    rules: &'s [Keyed],
    text: &'a str,
    out: &'o mut dyn FieldSink<'a>,
    stack: Vec<Frame<'a>>,
    /// The names of each open element's children so far, so a repeat is told
    /// to the sink.
    seen: Vec<Cow<'a, str>>,
    /// The child names of every frame past [`WIDE`], by where its children
    /// start in `seen`.
    wide: Wide,
    /// Local names of the open elements as a field name, kept only when
    /// there are keyed rules to match it against.
    path: String,
    /// The joined text of the open elements, innermost last: an element's text
    /// starts where its first piece was added and ends where the buffer does,
    /// as each closed element takes its own back off the end.
    joined: String,
    /// Scopes pushed on the sink and not yet popped.
    pushed: usize,
    names: NameBudget,
    prefix_len: usize,
    rooted: bool,
}

const fn malformed(offset: usize, reason: &'static str) -> ParseError {
    ParseError::Malformed { offset, reason }
}

/// `piece` as a slice of `text`, when it is one.
#[inline]
fn within<'a>(text: &'a str, piece: &str) -> Option<&'a str> {
    text.get(text.substr_range(piece)?)
}

/// `piece` borrowed from `text` when it lies in it, copied when it doesn't.
#[inline]
fn kept<'a>(text: &'a str, piece: &str) -> Cow<'a, str> {
    within(text, piece).map_or_else(|| Cow::Owned(piece.to_owned()), Cow::Borrowed)
}

/// The character a reference names, as every XML reader here resolves one.
fn resolve(name: &str) -> Option<char> {
    crate::sub::xml::xml::paths::reference(name.as_bytes())
}

/// Calls `put` with each piece of `raw` with its references resolved, and
/// returns `None` at a reference that doesn't.
fn each_resolved(raw: &str, mut put: impl FnMut(&str)) -> Option<()> {
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        put(&rest[..amp]);
        let end = rest[amp..].find(';')?;
        let mut utf8 = [0; 4];
        put(resolve(&rest[amp + 1..amp + end])?.encode_utf8(&mut utf8));
        rest = &rest[amp + end + 1..];
    }
    put(rest);
    Some(())
}

/// `raw` with every reference resolved, or `None` for one that doesn't.
fn resolved(raw: &str) -> Option<String> {
    let mut made = String::with_capacity(raw.len());
    each_resolved(raw, |piece| made.push_str(piece))?;
    Some(made)
}

/// Which of `start`'s attributes are keyed by their qualified names, so no two
/// share a key. `named_by` named the element and writes no key. The names are
/// read again only when one holds a colon.
fn qualified_attributes(start: &BytesStart<'_>, named_by: Option<&str>) -> Kept {
    if !colon_outside_values(start.attributes_raw().as_bytes()) {
        return Kept::Bits(0);
    }
    let names: Vec<&str> = start
        .attributes()
        .take(MAX_ATTRIBUTES)
        .map_while(Result::ok)
        .map(|a| a.key.into_inner())
        .collect();
    // Read as a declaration, which `qualified` leaves out.
    qualified(names.len(), &|i| {
        if Some(names[i]) == named_by {
            "xmlns"
        } else {
            names[i]
        }
    })
}

/// Whether a tag's attribute text holds a `:` outside its quoted values, as a prefixed name does.
/// A URL or a time in a value holds one and says nothing about the names.
fn colon_outside_values(raw: &[u8]) -> bool {
    // Most tags hold no colon at all, and one search settles those.
    if memchr::memchr(b':', raw).is_none() {
        return false;
    }
    let mut rest = raw;
    while let Some(at) = memchr::memchr3(b':', b'"', b'\'', rest) {
        let found = rest[at];
        if found == b':' {
            return true;
        }
        let Some(close) = memchr::memchr(found, &rest[at + 1..]) else {
            return false;
        };
        rest = &rest[at + close + 2..];
    }
    false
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

    fn push_scope(&mut self, name: &str, scope: Scope) {
        self.out.push_scope(name, scope);
        self.pushed += 1;
        self.prefix_len += name.len() + 1;
    }

    fn pop_scope(&mut self, name_len: usize) {
        self.out.pop_scope();
        self.pushed -= 1;
        self.prefix_len -= name_len + 1;
    }

    const fn charge(&mut self, name: &str) -> Result<(), ParseError> {
        if !self
            .names
            .charge(self.prefix_len.saturating_add(name.len()))
        {
            return Err(ParseError::Limit {
                what: "XML field name bytes",
            });
        }
        Ok(())
    }

    fn field(&mut self, name: &str, value: FieldValue<'a>) -> Result<(), ParseError> {
        self.charge(name)?;
        self.out.field(name, value);
        Ok(())
    }

    /// An attribute's value `raw`, written under `name`: borrowed from the
    /// input, or with its references resolved in the sink's buffer.
    fn attribute(&mut self, name: &str, raw: &str, has_refs: bool) -> Result<(), ParseError> {
        if !has_refs {
            return self.field(name, FieldValue::text(kept(self.text, raw)));
        }
        self.charge(name)?;
        self.out
            .field_with(name, Hint::Text, raw.len(), &mut |buf| {
                let _ = each_resolved(raw, |piece| buf.extend_from_slice(piece.as_bytes()));
            });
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
        let scope = if self.repeats(&name)? {
            Scope::Filled
        } else {
            Scope::First
        };
        self.push_scope(&name, scope);
        let qualified = qualified_attributes(start, named_by);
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
            let raw: &str = &attribute.value;
            let has_refs = raw.contains('&');
            if has_refs && each_resolved(raw, |_: &str| {}).is_none() {
                return Err(malformed(at, "a reference XML doesn't define"));
            }
            let declares = attribute.key.as_namespace_binding().is_some();
            if declares || Some(attribute.key.into_inner()) == named_by {
                continue;
            }
            let local = if qualified.has(count - 1) {
                attribute.key.into_inner()
            } else {
                attribute.key.local_name().into_inner()
            };
            if needs_quotes(local) {
                let key = key_part(Cow::Owned(format!("@{local}")));
                self.attribute(&key, raw, has_refs)?;
            } else {
                self.out.push_prefix("@");
                self.prefix_len += 1;
                let wrote = self.attribute(local, raw, has_refs);
                self.prefix_len -= 1;
                self.out.pop_prefix();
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
            names: Names::default(),
        });
        Ok(())
    }

    /// Whether the innermost open element already holds a child `name`. A
    /// new name is kept for the next child.
    #[allow(
        clippy::ptr_arg,
        reason = "a borrowed name is kept in `seen` without a copy"
    )]
    fn repeats(&mut self, name: &Cow<'a, str>) -> Result<bool, ParseError> {
        let Some(parent) = self.stack.last_mut() else {
            return Ok(false);
        };
        let (start, seen) = (parent.seen, &self.seen);
        let (Some(first), Some(child)) = (sibling(start), sibling(seen.len())) else {
            return Err(ParseError::Limit {
                what: "XML element names in one document",
            });
        };
        let ids = (start..seen.len()).filter_map(sibling);
        let name_of = |i| seen_name(seen, i);
        if parent
            .names
            .find_or_add(first, name.as_bytes(), child, &mut self.wide, ids, name_of)
            .is_some()
        {
            return Ok(true);
        }
        self.seen.push(name.clone());
        Ok(false)
    }

    /// Close the innermost element: write its own text under its path.
    fn close(&mut self, at: usize) -> Result<(), ParseError> {
        let frame = self
            .stack
            .pop()
            .ok_or_else(|| malformed(at, "an end tag with no element open"))?;
        self.path.truncate(self.path.len() - frame.path_len);
        if frame.names.len() > WIDE
            && let Some(first) = sibling(frame.seen)
        {
            let seen = &self.seen;
            let ids = (frame.seen..seen.len()).filter_map(sibling);
            let name_of = |i: u32| seen[i as usize].as_bytes();
            self.wide.forget(first, ids, name_of);
        }
        self.seen.truncate(frame.seen);
        self.pop_scope(frame.name.len());
        let Text::Joined(start) = frame.text else {
            if frame.has_child && !frame.counts {
                return Ok(());
            }
            return self.field(&frame.name, frame.text.into_value());
        };
        let wrote = if frame.has_child && !frame.counts {
            Ok(())
        } else {
            self.charge(&frame.name).inspect(|()| {
                let bytes = &self.joined.as_bytes()[start..];
                self.out.field_copy(&frame.name, bytes, Hint::Text);
            })
        };
        self.joined.truncate(start);
        wrote
    }

    /// Add `piece` to the open element's text. Outside the root only white
    /// space is allowed, and only as plain text.
    fn text(&mut self, piece: Cow<'a, str>, plain: bool, at: usize) -> Result<(), ParseError> {
        let blank = plain
            && piece
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
        match piece {
            Cow::Borrowed(run) => self.join(run, Some(run), blank, at),
            Cow::Owned(made) => self.join(&made, None, blank, at),
        }
    }

    /// Add the text a reference names to the open element's text.
    fn reference(&mut self, named: &str, at: usize) -> Result<(), ParseError> {
        self.join(named, None, false, at)
    }

    /// Add `piece` to the open element's text, where `run` is `piece` as a
    /// slice of the input if it is one.
    fn join(
        &mut self,
        piece: &str,
        run: Option<&'a str>,
        blank: bool,
        at: usize,
    ) -> Result<(), ParseError> {
        let Some(frame) = self.stack.last_mut() else {
            return if blank {
                Ok(())
            } else {
                Err(malformed(at, "text outside the root element"))
            };
        };
        frame.counts |= !blank;
        frame.text = match (std::mem::take(&mut frame.text), run) {
            (Text::None, Some(run)) => Text::Run(run),
            (Text::None, None) => {
                let start = self.joined.len();
                self.joined.push_str(piece);
                Text::Joined(start)
            }
            (Text::Run(first), _) => {
                let start = self.joined.len();
                self.joined.push_str(first);
                self.joined.push_str(piece);
                Text::Joined(start)
            }
            (Text::Joined(start), _) => {
                self.joined.push_str(piece);
                Text::Joined(start)
            }
        };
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
                    let mut utf8 = [0; 4];
                    self.reference(named.encode_utf8(&mut utf8), at)?;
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
