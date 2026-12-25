// Project:   grippo
// File:      crates/grippo/src/sub/record/record/xml.rs
// Purpose:   Raw XML bytes as a record: element and attribute paths, a walk and a write-back
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An XML document's bytes as a [`Record`], read with `xml::Paths`' scanner
//! and no tree.
//!
//! The record has one root member, the root element by its local name. A
//! child step is a local name, `name[n]` the nth child with it from 0, and
//! `name[@attr="v"]` the first whose attribute decodes to `v`. `@name` is an
//! attribute. An element with no child elements is its text, a string, and
//! one with child elements is an object.
//!
//! [`Xml::with_keyed`] names an element by an attribute's value, as the `xml`
//! parser's keyed rules do: under `Event.EventData.Data` by `Name`,
//! `<Data Name="Password">x</Data>` is the member `Password` and walks as
//! the JSON `{"Password":"x"}` does.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashSet;
use std::iter::once;
use std::ops::{ControlFlow, Range};

use super::{KeyPath as Path, KeyVisit, Kind, Miss, Node, Reads, Record, Walk, Wanted};
use crate::sub::core::UTF8_BOM;
use crate::sub::core::path::index;
use crate::sub::core::space::{json_space, skip_space};
use crate::sub::record::xml::Keyed;
use crate::sub::record::xml::paths::{
    Malformed, Passed, TagPart, ascii_label, close_tag, decode_attribute, decode_text,
    decoded_attribute, decoded_text, equal_decoded, find_byte, local_name, markup, name_end, pass,
    pass_from, prolog, tag_end, tag_part, utf8_label,
};

/// The deepest element [`Record::text`] writes as JSON.
const MAX_JSON_DEPTH: usize = 128;

/// The attributes of one tag checked for a repeat by a scan of a list.
const SCAN_ATTRIBUTES: usize = 16;

/// The paths of one element whose child is looked up by a scan. More are kept
/// in the order of their next step's name.
const SCAN_PATHS: usize = 16;

/// Raw XML bytes, read as a record.
///
/// ```
/// use grippo::Value;
/// use grippo::record::{Miss, Record, Xml};
///
/// let xml = Xml::new(br#"<Event><Data Name="User">bob</Data><Data>3</Data></Event>"#);
/// let at = xml.find(&["Event", "Data[1]"])?;
/// assert_eq!(xml.value(at)?, Value::from("3"));
/// let at = xml.find(&["Event", r#"Data[@Name="User"]"#])?;
/// assert_eq!(xml.text(at)?, "bob");
/// assert_eq!(xml.find(&["Event", "Data", "@Name", "x"]), Err(Miss::WrongParentType));
/// # Ok::<(), Miss>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Xml<'a> {
    bytes: &'a [u8],
    keyed: &'a [Keyed],
}

/// Where a value sits in an [`Xml`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XmlAt(Place);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Place {
    /// An element: its `<`, the offset past its start tag, and what names it
    /// and the elements in it.
    Element {
        lt: usize,
        content: usize,
        above: Above,
    },
    /// An attribute's value, between its quotes.
    Attribute { start: usize, end: usize },
    /// Text beside a child element up to the next tag, its CDATA, comments
    /// and instructions included. Its value is the text joined, and a write
    /// replaces all of it.
    Text { start: usize, end: usize },
    /// A comment's text, between `<!--` and `-->`.
    Comment { start: usize, end: usize },
    /// A processing instruction's data, past its target, up to `?>`.
    Instruction { start: usize, end: usize },
}

/// A keyed rule whose path starts with the local names above an element, and
/// how many names those are, so the rules that can name the element or one in
/// it are found with no walk back to the root. `None` where no rule can, and
/// no rule past the first 65,536 does.
type Above = Option<(u16, u16)>;

/// An open element: its name, its slot in the list of parents, its `<`, and
/// what is above it.
type Open = (Range<usize>, usize, usize, Above);

/// One step of a path.
enum Step<'k> {
    Attribute(&'k str),
    Child(&'k str, Select<'k>),
}

/// Which of the children with a step's name it takes.
#[derive(Clone, Copy)]
enum Select<'k> {
    Nth(usize),
    /// The first whose attribute, by local name, decodes to the value.
    Where(&'k str, &'k str),
}

/// A value as the record reads it.
enum Content<'a> {
    Text(Cow<'a, str>),
    /// An element with child elements, by its `<` and what is above it.
    Element(usize, Above),
}

/// How an edit is written over its span.
enum Write {
    /// Escaped for an attribute value in this quote.
    Attribute(u8),
    /// Escaped as element text.
    Text,
    /// A self-closed element's `/>` written as `>`, the text, and a close tag.
    Opened(Range<usize>),
    /// An element with child elements written again from just past its name:
    /// its namespace declarations kept, then the text as its only content.
    Element(Range<usize>),
    /// A comment's text, with no `--` and no `-` at its end.
    Comment,
    /// A processing instruction's data, with no `?>`.
    Instruction,
}

impl<'a> Xml<'a> {
    /// The record in `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, keyed: &[] }
    }

    /// The record with each element a rule names keyed by its attribute's
    /// value, when that value isn't blank, and that attribute left out of
    /// the walk and of the element's JSON. A step reaches the element by
    /// that value or by its local name. A step that also spells an attribute
    /// or an index, `@id` or `a[1]`, tries that first. The first rule for a
    /// path applies.
    ///
    /// ```
    /// use grippo::record::{Miss, Record, Xml};
    /// use grippo::xml::Keyed;
    ///
    /// let rules = [Keyed::new("Event.EventData.Data", "Name")];
    /// let doc = br#"<Event><EventData><Data Name="User">bob</Data></EventData></Event>"#;
    /// let xml = Xml::new(doc).with_keyed(&rules);
    /// let at = xml.find(&["Event", "EventData", "User"])?;
    /// assert_eq!(xml.text(at)?, "bob");
    /// # Ok::<(), Miss>(())
    /// ```
    #[must_use]
    pub const fn with_keyed(self, keyed: &'a [Keyed]) -> Self {
        Self {
            bytes: self.bytes,
            keyed,
        }
    }

    /// What is above the root element.
    const fn top(self) -> Above {
        if self.keyed.is_empty() {
            None
        } else {
            Some((0, 0))
        }
    }

    /// What is above the children of the element named `qname`.
    fn below(self, above: Above, qname: &[u8]) -> Above {
        let (rule, depth) = above?;
        let held = self.keyed.get(usize::from(rule))?;
        let local = local_name(qname);
        let mut rules = self.keyed.iter();
        let rule = rules.position(|r| r.follows(held, depth.into(), local).is_some())?;
        Some((u16::try_from(rule).ok()?, depth.checked_add(1)?))
    }

    /// The name a keyed rule gives the element at `lt`, and the span of the
    /// attribute value that names it.
    fn keyed_name(
        self,
        above: Above,
        lt: usize,
    ) -> Result<Option<(Cow<'a, str>, Range<usize>)>, Malformed> {
        let held =
            above.and_then(|(rule, depth)| Some((self.keyed.get(usize::from(rule))?, depth)));
        let Some((held, depth)) = held else {
            return Ok(None);
        };
        let doc = self.bytes;
        let local = local_name(&doc[lt + 1..name_end(doc, lt + 1)?]);
        let mut rules = self.keyed.iter();
        let rule = rules.find(|r| r.follows(held, depth.into(), local) == Some(true));
        let Some(rule) = rule else {
            return Ok(None);
        };
        let Some(range) = self.attribute(lt, &rule.attribute)? else {
            return Ok(None);
        };
        let value = attribute_text(&doc[range.clone()])?;
        Ok((!blank(value.as_bytes())).then_some((value, range)))
    }

    /// Calls `visit` with the record's one root member, the root element by
    /// the name its JSON gives it.
    pub(super) fn root_keys(self, visit: &mut dyn FnMut(&str)) -> Result<(), Miss> {
        let doc = self.bytes;
        let lt = prolog(doc).map_err(malformed)?;
        self.element(lt).map_err(malformed)?;
        let name = &doc[lt + 1..name_end(doc, lt + 1).map_err(malformed)?];
        let key = match self.keyed_name(self.top(), lt).map_err(malformed)? {
            Some((keyed, _)) => keyed,
            None => Cow::Borrowed(utf8(local_name(name)).map_err(malformed)?),
        };
        visit(&key);
        Ok(())
    }

    /// Writes the record to `out` with each value in `edits` replaced by the
    /// bytes given for it, escaped as element text or for the attribute's
    /// quote, invalid UTF-8 and characters XML can't hold as U+FFFD. A
    /// comment or processing instruction takes the bytes as they are, with a
    /// space breaking each `--` or `?>` that would end it. Where the document
    /// declares US-ASCII, ISO-8859-1 or windows-1252, a character past ASCII
    /// is written as its reference.
    ///
    /// An element with child elements keeps its name and namespace
    /// declarations and loses its other attributes and its children: the
    /// text is its only content. A self-closed element gets a close tag.
    /// Each `At` is from this record, in any order, none inside another but
    /// a comment or instruction inside text written back, which goes with
    /// that text, and an attribute, comment or instruction anywhere inside an
    /// element written as its text alone, which goes with that element.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when an `At` isn't from this record, two overlap, or
    /// a comment or instruction would hold a character the document's declared
    /// encoding can't, with `out` left as it was.
    pub fn splice_text<B: AsRef<[u8]>>(
        self,
        edits: &[(XmlAt, B)],
        out: &mut Vec<u8>,
    ) -> Result<(), Miss> {
        let mark = out.len();
        self.splice(edits, out).map_err(|Malformed| {
            out.truncate(mark);
            Miss::Malformed
        })
    }

    fn splice<B: AsRef<[u8]>>(
        self,
        edits: &[(XmlAt, B)],
        out: &mut Vec<u8>,
    ) -> Result<(), Malformed> {
        let doc = self.bytes;
        let ascii = ascii_declared(doc);
        let mut plans = edits
            .iter()
            .enumerate()
            .map(|(i, (at, _))| self.plan(*at).map(|(span, write)| (span, write, i)))
            .collect::<Result<Vec<(Range<usize>, Write, usize)>, Malformed>>()?;
        plans.sort_unstable_by_key(|(span, _, _)| (span.start, std::cmp::Reverse(span.end)));
        let mut copied = 0;
        let mut last: Option<Range<usize>> = None;
        for (span, write, i) in plans {
            // Two edits of one value overlap, an empty one included.
            if last.as_ref() == Some(&span) {
                return Err(Malformed);
            }
            // A comment or instruction inside text went with that text, and an
            // attribute inside an element written as its text alone went with
            // that element.
            let gone = matches!(
                write,
                Write::Comment | Write::Instruction | Write::Attribute(_)
            );
            if gone && span.start < copied && span.end <= copied {
                continue;
            }
            if span.start < copied {
                return Err(Malformed);
            }
            last = Some(span.clone());
            out.extend_from_slice(&doc[copied..span.start]);
            let (value, wrote) = (edits[i].1.as_ref(), out.len());
            match write {
                Write::Attribute(quote) => push_escaped(out, value, Some(quote), ascii),
                Write::Text => push_escaped(out, value, None, ascii),
                Write::Comment => push_markup(out, value, *b"--"),
                Write::Instruction => push_markup(out, value, *b"?>"),
                Write::Opened(qname) => {
                    out.push(b'>');
                    push_escaped(out, value, None, ascii);
                    push_close(out, &doc[qname]);
                }
                Write::Element(qname) => {
                    let mut at = qname.end;
                    while let TagPart::Attribute(a) = tag_part(doc, &mut at)? {
                        if declaration(&doc[a.name.clone()]) {
                            out.push(b' ');
                            out.extend_from_slice(&doc[a.name.start..=a.value.end]);
                        }
                    }
                    out.push(b'>');
                    push_escaped(out, value, None, ascii);
                    push_close(out, &doc[qname]);
                }
            }
            // No reference spells a character in a comment or an instruction.
            if ascii && !out[wrote..].is_ascii() {
                return Err(Malformed);
            }
            copied = span.end;
        }
        out.extend_from_slice(&doc[copied..]);
        Ok(())
    }

    /// The bytes an edit at `at` replaces.
    #[doc(hidden)]
    pub fn plan_span(self, at: XmlAt) -> Option<Range<usize>> {
        self.plan(at).ok().map(|(span, _)| span)
    }

    /// The attributes an edit at `at` leaves as they are: those of an
    /// element written as its text alone, namespace declarations aside.
    #[cfg(feature = "parse")]
    pub(crate) fn attributes_kept(self, at: XmlAt) -> Result<Vec<XmlAt>, Miss> {
        let Place::Element { lt, .. } = at.0 else {
            return Ok(Vec::new());
        };
        if matches!(self.plan(at).map_err(malformed)?.1, Write::Element(_)) {
            return Ok(Vec::new());
        }
        let doc = self.bytes;
        let mut part = name_end(doc, lt + 1).map_err(malformed)?;
        let mut kept = Vec::new();
        while let TagPart::Attribute(a) = tag_part(doc, &mut part).map_err(malformed)? {
            if !declaration(&doc[a.name.clone()]) {
                kept.push(attribute_at(&a.value));
            }
        }
        Ok(kept)
    }

    /// The bytes an edit at `at` replaces, and how it writes them.
    fn plan(self, at: XmlAt) -> Result<(Range<usize>, Write), Malformed> {
        let doc = self.bytes;
        match at.0 {
            Place::Attribute { start, end } => {
                let quote = *doc
                    .get(start.checked_sub(1).ok_or(Malformed)?)
                    .ok_or(Malformed)?;
                let inner = doc.get(start..end).ok_or(Malformed)?;
                let quoted = matches!(quote, b'"' | b'\'') && doc.get(end) == Some(&quote);
                if !quoted || memchr::memchr(quote, inner).is_some() {
                    return Err(Malformed);
                }
                Ok((start..end, Write::Attribute(quote)))
            }
            Place::Element { lt, content, .. } => {
                let qname = self.qname(lt, content)?;
                if self_closed(doc, content) {
                    return Ok((content - 2..content, Write::Opened(qname)));
                }
                let passed = pass(doc, content, Some(&doc[qname.clone()]), true)?;
                if passed.child {
                    Ok((qname.end..passed.after, Write::Element(qname)))
                } else {
                    Ok((content..passed.end, Write::Text))
                }
            }
            Place::Text { start, end } => {
                let before = doc.get(..start).ok_or(Malformed)?;
                decode_text(doc.get(start..end).ok_or(Malformed)?, |_| {})?;
                if !before.ends_with(b">") || doc.get(end) != Some(&b'<') {
                    return Err(Malformed);
                }
                Ok((start..end, Write::Text))
            }
            Place::Comment { start, end } => {
                markup_held(doc, b"<!--", start, at.0)?;
                Ok((start..end, Write::Comment))
            }
            Place::Instruction { start, end } => {
                markup_held(doc, b"<?", start, at.0)?;
                Ok((start..end, Write::Instruction))
            }
        }
    }

    /// The name of the element whose `<` is at `lt`, once its tag is checked
    /// to end at `content`.
    fn qname(self, lt: usize, content: usize) -> Result<Range<usize>, Malformed> {
        let doc = self.bytes;
        if doc.get(lt) != Some(&b'<') {
            return Err(Malformed);
        }
        let qname = lt + 1..name_end(doc, lt + 1)?;
        if tag_end(doc, qname.end)?.0 != content {
            return Err(Malformed);
        }
        Ok(qname)
    }

    /// The root element, whose `<` is at `lt`.
    fn element(self, lt: usize) -> Result<XmlAt, Malformed> {
        let end = name_end(self.bytes, lt + 1)?;
        let (content, _) = tag_end(self.bytes, end)?;
        let above = self.top();
        Ok(XmlAt(Place::Element { lt, content, above }))
    }

    /// Whether the element at `lt`, the `n`th with its name among its
    /// siblings, is the one `select` takes. `n` counts it.
    fn selects(self, lt: usize, select: &Select<'_>, n: &mut usize) -> Result<bool, Malformed> {
        match select {
            Select::Nth(k) => {
                let hit = *n == *k;
                *n += 1;
                Ok(hit)
            }
            Select::Where(name, value) => self.attribute(lt, name)?.map_or(Ok(false), |range| {
                equal_decoded(&self.bytes[range], value.as_bytes())
            }),
        }
    }

    /// The value of the first attribute of the element at `lt` whose local
    /// name is `name`, namespace declarations aside.
    fn attribute(self, lt: usize, name: &str) -> Result<Option<Range<usize>>, Malformed> {
        let doc = self.bytes;
        let mut at = name_end(doc, lt + 1)?;
        while let TagPart::Attribute(a) = tag_part(doc, &mut at)? {
            let qname = &doc[a.name.clone()];
            if !declaration(qname) && local_name(qname) == name.as_bytes() {
                return Ok(Some(a.value));
            }
        }
        Ok(None)
    }

    /// The child of the element at `lt` that `local` and `select` take.
    fn child(
        self,
        (lt, content, above): (usize, usize, Above),
        local: &str,
        select: &Select<'_>,
    ) -> Result<XmlAt, Miss> {
        let doc = self.bytes;
        if self_closed(doc, content) {
            return Err(Miss::WrongParentType);
        }
        let name = &doc[lt + 1..name_end(doc, lt + 1).map_err(malformed)?];
        let above = self.below(above, name);
        let mut n = 0;
        let mut children = false;
        let mut at = content;
        loop {
            let next = find_byte(doc, at, b'<').map_err(malformed)?;
            match doc.get(next + 1) {
                Some(b'/') => {
                    close_tag(doc, next, name).map_err(malformed)?;
                    // An element with no child element is a string.
                    return Err(if children {
                        Miss::MissingField
                    } else {
                        Miss::WrongParentType
                    });
                }
                Some(b'!' | b'?') => at = markup(doc, next).map_err(malformed)?.0,
                Some(_) => {
                    children = true;
                    let end = name_end(doc, next + 1).map_err(malformed)?;
                    let (inner, closed) = tag_end(doc, end).map_err(malformed)?;
                    if self.named(above, next, local).map_err(malformed)?
                        && self.selects(next, select, &mut n).map_err(malformed)?
                    {
                        return Ok(XmlAt(Place::Element {
                            lt: next,
                            content: inner,
                            above,
                        }));
                    }
                    at = if closed {
                        inner
                    } else {
                        pass(doc, inner, Some(&doc[next + 1..end]), false)
                            .map_err(malformed)?
                            .after
                    };
                }
                None => return Err(Miss::Malformed),
            }
        }
    }

    /// The value `path` reaches from `at`.
    fn descend<K: AsRef<str>>(self, mut at: XmlAt, path: &[K]) -> Result<XmlAt, Miss> {
        for key in path.iter().map(AsRef::as_ref) {
            let Place::Element { lt, content, above } = at.0 else {
                return Err(Miss::WrongParentType);
            };
            let within = (lt, content, above);
            let found = match step(key) {
                Step::Attribute(name) => {
                    let range = self.attribute(lt, name).map_err(malformed)?;
                    range.map(|r| attribute_at(&r)).ok_or(Miss::MissingField)
                }
                Step::Child(local, select) => self.child(within, local, &select),
            };
            at = match found {
                Err(Miss::MissingField) if above.is_some() && key.contains(['@', '[']) => {
                    let keyed = self.child(within, key, &Select::Nth(0));
                    keyed.map_err(|miss| match miss {
                        Miss::WrongParentType => Miss::MissingField,
                        miss => miss,
                    })?
                }
                found => found?,
            };
        }
        Ok(at)
    }

    /// Whether a step's `local` name takes the element at `lt`, by its local
    /// name or by the name a keyed rule gives it.
    fn named(self, above: Above, lt: usize, local: &str) -> Result<bool, Malformed> {
        let doc = self.bytes;
        if local_name(&doc[lt + 1..name_end(doc, lt + 1)?]) == local.as_bytes() {
            return Ok(true);
        }
        let keyed = self.keyed_name(above, lt)?;
        Ok(keyed.is_some_and(|(name, _)| name == local))
    }

    /// The value at `at`: an attribute's or a text element's string decoded,
    /// or an element with child elements.
    fn value(self, at: XmlAt) -> Result<Content<'a>, Malformed> {
        let doc = self.bytes;
        match at.0 {
            Place::Attribute { start, end } => {
                attribute_text(doc.get(start..end).ok_or(Malformed)?).map(Content::Text)
            }
            Place::Element { lt, content, above } => {
                let qname = self.qname(lt, content)?;
                if self_closed(doc, content) {
                    return Ok(Content::Text(Cow::Borrowed("")));
                }
                let Passed { end, child, .. } = pass(doc, content, Some(&doc[qname]), true)?;
                if child {
                    Ok(Content::Element(lt, above))
                } else {
                    element_text(&doc[content..end]).map(Content::Text)
                }
            }
            Place::Text { start, end } => {
                element_text(doc.get(start..end).ok_or(Malformed)?).map(Content::Text)
            }
            Place::Comment { start, end } | Place::Instruction { start, end } => {
                utf8(doc.get(start..end).ok_or(Malformed)?).map(|t| Content::Text(Cow::Borrowed(t)))
            }
        }
    }

    /// What [`Xml::value`] reads at `at`, with no text decoded: an element
    /// with child elements is an object, and anything else a string.
    fn kind_at(self, at: XmlAt) -> Result<Kind, Malformed> {
        let doc = self.bytes;
        let Place::Element { lt, content, .. } = at.0 else {
            return Ok(Kind::Str);
        };
        let qname = self.qname(lt, content)?;
        if self_closed(doc, content) {
            return Ok(Kind::Str);
        }
        let Passed { child, .. } = pass(doc, content, Some(&doc[qname]), true)?;
        Ok(if child { Kind::Map } else { Kind::Str })
    }

    /// [`Walk::walk`], handing `names` the document's names as
    /// [`Walk::walk_named`] says.
    fn walk_names<F: FnMut(Node<'a, XmlAt>)>(
        self,
        mut visit: F,
        names: Option<Parts<'_>>,
    ) -> Result<(), Miss> {
        let text = std::str::from_utf8(self.bytes).map_err(|_| Miss::Malformed)?;
        let mut parents = Vec::new();
        scan(self, text, &mut parents, None::<&mut F>, names).map_err(malformed)?;
        scan(self, text, &mut parents, Some(&mut visit), None).map_err(malformed)
    }

    /// Whether [`Xml::json`] keeps all of the element at `lt` but its comments
    /// and processing instructions, which a walk visits beside it: no element
    /// in it holds two attributes of one local name, which share a key, or
    /// text beside a child element, which is left out.
    fn json_whole(self, lt: usize) -> Result<bool, Malformed> {
        let doc = self.bytes;
        // Each open element: its name, and whether it holds a child and text.
        let mut open: Vec<(Range<usize>, bool, bool)> = Vec::new();
        let mut locals = TagNames::default();
        let mut at = lt;
        loop {
            let qname = at + 1..name_end(doc, at + 1)?;
            let mut part = qname.end;
            locals.clear();
            let (content, closed) = loop {
                match tag_part(doc, &mut part)? {
                    TagPart::Attribute(a) => {
                        let name = &doc[a.name];
                        if declaration(name) {
                            continue;
                        }
                        if locals.repeats(local_name(name)) {
                            return Ok(false);
                        }
                    }
                    TagPart::End { after, closed } => break (after, closed),
                }
            };
            if let Some((_, child, _)) = open.last_mut() {
                *child = true;
            }
            if !closed {
                open.push((qname, false, false));
            }
            at = content;
            loop {
                let Some((name, child, text)) = open.last_mut() else {
                    return Ok(true);
                };
                let next = find_byte(doc, at, b'<')?;
                *text |= !blank(&doc[at..next]);
                match doc.get(next + 1) {
                    Some(b'/') => {
                        if *child && *text {
                            return Ok(false);
                        }
                        at = close_tag(doc, next, &doc[name.clone()])?;
                        open.pop();
                    }
                    Some(b'!' | b'?') => {
                        let (after, cdata) = markup(doc, next)?;
                        *text |= cdata.is_some_and(|c| !c.is_empty());
                        at = after;
                    }
                    Some(_) => {
                        at = next;
                        break;
                    }
                    None => return Err(Malformed),
                }
            }
        }
    }

    /// The element at `lt` as JSON, and the offset past it: attributes as
    /// `@name`, child elements by local name, a repeated name as a list, and
    /// text as a string, or as `#text` beside attributes when it isn't empty.
    /// Text beside child elements is left out, unread.
    fn json(
        self,
        lt: usize,
        depth: usize,
        above: Above,
    ) -> Result<(serde_json::Value, usize), Malformed> {
        use serde_json::{Map, Value as Json};

        if depth > MAX_JSON_DEPTH {
            return Err(Malformed);
        }
        let doc = self.bytes;
        let qname = lt + 1..name_end(doc, lt + 1)?;
        let named_by = self.keyed_name(above, lt)?;
        let above = self.below(above, &doc[qname.clone()]);
        let named_by = named_by.map(|(_, span)| span.start);
        let mut map = Map::new();
        let mut at = qname.end;
        let (content, closed) = loop {
            match tag_part(doc, &mut at)? {
                TagPart::Attribute(a) => {
                    let name = &doc[a.name.clone()];
                    if !declaration(name) && named_by != Some(a.value.start) {
                        let key = format!("@{}", utf8(local_name(name))?);
                        let text = attribute_text(&doc[a.value])?;
                        map.insert(key, Json::String(text.into_owned()));
                    }
                }
                TagPart::End { after, closed } => break (after, closed),
            }
        };
        let leaf = |mut map: Map<String, Json>, text: Cow<'_, str>| {
            if map.is_empty() {
                return Json::String(text.into_owned());
            }
            if !text.is_empty() {
                map.insert("#text".to_owned(), Json::String(text.into_owned()));
            }
            Json::Object(map)
        };
        if closed {
            return Ok((leaf(map, Cow::Borrowed("")), content));
        }
        let mut children = false;
        let mut at = content;
        loop {
            let next = find_byte(doc, at, b'<')?;
            match doc.get(next + 1) {
                Some(b'/') => {
                    let after = close_tag(doc, next, &doc[qname])?;
                    let value = if children {
                        Json::Object(map)
                    } else {
                        leaf(map, element_text(&doc[content..next])?)
                    };
                    return Ok((value, after));
                }
                Some(b'!' | b'?') => at = markup(doc, next)?.0,
                Some(_) => {
                    children = true;
                    let end = name_end(doc, next + 1)?;
                    let key = match self.keyed_name(above, next)? {
                        Some((name, _)) => name.into_owned(),
                        None => utf8(local_name(&doc[next + 1..end]))?.to_owned(),
                    };
                    let (value, after) = self.json(next, depth + 1, above)?;
                    match map.get_mut(&key) {
                        Some(Json::Array(list)) => list.push(value),
                        Some(first) => {
                            let first = std::mem::take(first);
                            map.insert(key, Json::Array(vec![first, value]));
                        }
                        None => {
                            map.insert(key, value);
                        }
                    }
                    at = after;
                }
                None => return Err(Malformed),
            }
        }
    }
}

impl<'a> Record<'a> for Xml<'a> {
    /// An element or an attribute value, by its offsets in the document.
    type At = XmlAt;

    const ONE_PASS: bool = true;

    fn find_all<F: FnMut(usize, Result<XmlAt, Miss>)>(self, reads: &Reads, out: F) {
        self.find_some(reads, &Wanted::all(), out);
    }

    /// The paths are read in one walk built from `find`'s own steps: the
    /// children of each element on a path are scanned once for every wanted
    /// path below it, and each path's answer is fixed where `find` would stop
    /// for it, by the reads `find` makes up to there. No element is entered
    /// that no wanted path takes. A record with keyed rules finds each path
    /// alone.
    fn find_some<F: FnMut(usize, Result<XmlAt, Miss>)>(
        self,
        reads: &Reads,
        wanted: &Wanted,
        mut out: F,
    ) -> bool {
        if !self.keyed.is_empty() {
            for (i, path) in reads.paths().enumerate().filter(|&(i, _)| wanted.has(i)) {
                out(i, self.find(path));
            }
            return false;
        }
        self.walk_paths(reads, wanted, &mut out);
        false
    }

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<XmlAt, Miss> {
        let Some((first, rest)) = path.split_first() else {
            return Err(Miss::MissingRoot);
        };
        let lt = prolog(self.bytes).map_err(malformed)?;
        let root = self.element(lt).map_err(malformed)?;
        let (key, top) = (first.as_ref(), self.top());
        let taken = match step(key) {
            Step::Child(local, select) => self
                .named(top, lt, local)
                .and_then(|named| Ok(named && self.selects(lt, &select, &mut 0)?)),
            Step::Attribute(_) => Ok(false),
        };
        let taken = taken
            .and_then(|taken| Ok(taken || (!self.keyed.is_empty() && self.named(top, lt, key)?)));
        if !taken.map_err(malformed)? {
            return Err(Miss::MissingRoot);
        }
        self.descend(root, rest)
    }

    fn find_below<K: AsRef<str>>(self, at: XmlAt, path: &[K]) -> Result<XmlAt, Miss> {
        if let Place::Element { lt, content, .. } = at.0
            && !path.is_empty()
        {
            self.qname(lt, content).map_err(malformed)?;
        }
        self.descend(at, path)
    }

    fn kind(self, at: XmlAt) -> Result<Kind, Miss> {
        self.kind_at(at).map_err(malformed)
    }

    /// An element with child elements is an object, as JSON.
    fn value(self, at: XmlAt) -> Result<crate::sub::core::Value<'a>, Miss> {
        self.scalar(at)?
            .map_or_else(|| self.text(at).map(crate::sub::core::Value::Map), Ok)
    }

    fn value_exact(self, at: XmlAt) -> Result<crate::sub::core::Value<'a>, Miss> {
        Record::value(self, at)
    }

    fn scalar(self, at: XmlAt) -> Result<Option<crate::sub::core::Value<'a>>, Miss> {
        Ok(match Self::value(self, at).map_err(malformed)? {
            Content::Text(text) => Some(crate::sub::core::Value::Str(text)),
            Content::Element(..) => None,
        })
    }

    fn text(self, at: XmlAt) -> Result<Cow<'a, str>, Miss> {
        match self.value(at).map_err(malformed)? {
            Content::Text(text) => Ok(text),
            Content::Element(lt, above) => {
                let (json, _) = self.json(lt, 0, above).map_err(malformed)?;
                Ok(Cow::Owned(json.to_string()))
            }
        }
    }
}

impl<'a> Walk<'a> for Xml<'a> {
    /// Each element, then its attributes as `@name` one level below it, then
    /// its content. An element with child elements is a [`Kind::Map`] and
    /// any other a [`Kind::Str`], its attributes below it either way. A
    /// repeated name is keyed by its local name each time, and an element a
    /// keyed rule names by its attribute's value, with that attribute left
    /// out.
    ///
    /// Text no element or attribute holds is a [`Kind::Str`] below the
    /// element it sits in, or at the root's depth before and after it: text
    /// and CDATA beside a child element, joined across comments and
    /// instructions up to the next tag, as `#text`, a comment as `#comment`
    /// and a processing instruction's data as `#pi`. Markup with only white
    /// space in it, and the XML declaration, is left out.
    fn walk<F: FnMut(Node<'a, XmlAt>)>(self, visit: F) -> Result<(), Miss> {
        self.walk_names(visit, None)
    }

    /// The names come from the pass that checks the document, before the
    /// first node.
    fn walk_named<F: FnMut(Node<'a, XmlAt>)>(
        self,
        visit: F,
        names: &dyn Fn(super::Name<'_>, super::NameKeys<'_>),
    ) -> Result<(), Miss> {
        let literal = |part: &[u8], path: Path<'_>| names(super::Name::Literal(part), Some(path));
        let context = |part: &[u8], path: Path<'_>| names(super::Name::Context(part), Some(path));
        self.walk_names(visit, Some((&literal, &context)))
    }

    /// A reference or a CDATA section can write the first byte too.
    fn may_open_json(self, at: XmlAt) -> bool {
        let (Place::Element { content: start, .. }
        | Place::Attribute { start, .. }
        | Place::Text { start, .. }
        | Place::Comment { start, .. }
        | Place::Instruction { start, .. }) = at.0;
        let first = self.bytes.get(skip_space(self.bytes, start));
        matches!(first, Some(b'{' | b'[' | b'&' | b'<'))
    }

    fn mixed_text(self, at: XmlAt) -> bool {
        matches!(at.0, Place::Text { .. })
    }

    fn outside_mount(self, at: XmlAt) -> bool {
        matches!(at.0, Place::Comment { .. } | Place::Instruction { .. })
    }

    /// An element, its text or what replaces it, and text beside a child
    /// element. Attributes, comments and instructions aren't.
    fn character_data(self, at: XmlAt) -> bool {
        matches!(at.0, Place::Element { .. } | Place::Text { .. })
    }

    /// The text and CDATA between the end of `before`'s content and the
    /// start of `at`, past the tags, comments and instructions there.
    fn character_data_between(self, before: XmlAt, at: XmlAt, out: &mut Vec<u8>) {
        let doc = self.bytes;
        let end = match before.0 {
            Place::Text { end, .. } => Ok(end),
            Place::Element { content, .. } if self_closed(doc, content) => Ok(content),
            Place::Element { content, .. } => pass(doc, content, None, false).map(|p| p.end),
            _ => Err(Malformed),
        };
        let start = match at.0 {
            Place::Text { start, .. } => Ok(start),
            Place::Element { lt, .. } => Ok(lt),
            _ => Err(Malformed),
        };
        let mark = out.len();
        if let (Ok(end), Ok(start)) = (end, start)
            && text_between(doc, end, start, out).is_err()
        {
            out.truncate(mark);
        }
    }

    /// An element with child elements is read as JSON, which leaves out text
    /// beside a child and keeps one of two attributes with the same local
    /// name, so such an element opens no layer. Its comments and processing
    /// instructions are walked beside the layer.
    fn mount_bytes(self, at: XmlAt) -> Result<Cow<'a, [u8]>, Miss> {
        let whole = match self.value(at) {
            Ok(Content::Element(lt, _)) => self.json_whole(lt).unwrap_or(false),
            Ok(Content::Text(_)) => true,
            Err(_) => false,
        };
        if whole {
            self.bytes(at)
        } else {
            Err(Miss::Malformed)
        }
    }
}

/// What [`scan`] hands a document's names to, and its namespace
/// declarations' values, decoded, each with the path of the node it belongs to.
type Parts<'p> = (&'p dyn Fn(&[u8], Path<'_>), &'p dyn Fn(&[u8], Path<'_>));

/// One pass over the document `text`. The first, with no `visit`, checks it
/// and records, for each element in the order they open, whether it has a
/// child element, handing `parts` each name it holds as
/// [`Walk::walk_named`] says. The second calls `visit`, each element's kind
/// known when it opens.
fn scan<'a, F: FnMut(Node<'a, XmlAt>)>(
    xml: Xml<'a>,
    text: &'a str,
    parents: &mut Vec<bool>,
    mut visit: Option<&mut F>,
    parts: Option<Parts<'_>>,
) -> Result<(), Malformed> {
    let (parts, declared) = (
        parts.map(|(names, _)| names),
        parts.map(|(_, values)| values),
    );
    let doc = text.as_bytes();
    let mut open: Vec<Open> = Vec::new();
    // Right in the second pass alone, which knows the parents.
    let mut above = xml.top();
    let keys = Keys::default();
    let mut names = TagNames::default();
    let mut opened = 0;
    // Where the text beside a child element the walk is in began.
    let mut run: Option<usize> = None;
    let mut at = prolog(doc)?;
    let bom = 3 * usize::from(doc.starts_with(UTF8_BOM));
    outside(doc, bom, Some(bom), &mut visit, parts)?;
    loop {
        let lt = at;
        let qname = lt + 1..name_end(doc, lt + 1)?;
        let slot = opened;
        opened += 1;
        let own: Open = (qname.clone(), slot, lt, above);
        // Reads nothing until a name's path is read.
        let element: Path<'_> =
            &|visit| keys_of(xml, text, open.iter().chain(once(&own)), &keys, visit);
        if parts.is_some() {
            name_parts(parts, &doc[qname.clone()], element);
        }
        let mut part = qname.end;
        let (content, closed) = loop {
            match tag_part(doc, &mut part)? {
                TagPart::Attribute(a) if visit.is_none() => {
                    let name = &doc[a.name];
                    if names.repeats(name) {
                        return Err(Malformed);
                    }
                    attribute_parts(doc, (name, a.value), parts, declared, element)?;
                }
                TagPart::Attribute(_) => {}
                TagPart::End { after, closed } => break (after, closed),
            }
        };
        names.clear();
        match visit.as_deref_mut() {
            None => {
                if let Some(&(_, parent, ..)) = open.last() {
                    parents[parent] = true;
                }
                parents.push(false);
            }
            Some(visit) => {
                let depth = open.len();
                let kind = if *parents.get(slot).ok_or(Malformed)? {
                    Kind::Map
                } else {
                    Kind::Str
                };
                let (key, named_by) = match xml.keyed_name(above, lt)? {
                    Some((name, span)) => (name, Some(attribute_at(&span))),
                    None => (Cow::Borrowed(local(text, qname.clone())), None),
                };
                visit(Node {
                    depth,
                    key: Some(key),
                    kind,
                    at: XmlAt(Place::Element { lt, content, above }),
                    key_is_value: named_by.is_some(),
                    key_at: named_by,
                });
                let mut part = qname.end;
                while let TagPart::Attribute(a) = tag_part(doc, &mut part)? {
                    let at = attribute_at(&a.value);
                    if declaration(&doc[a.name.clone()]) || named_by == Some(at) {
                        continue;
                    }
                    visit(Node {
                        depth: depth + 1,
                        key: Some(Cow::Owned(format!("@{}", local(text, a.name)))),
                        kind: Kind::Str,
                        at,
                        key_is_value: false,
                        key_at: None,
                    });
                }
            }
        }
        if !closed {
            if parents.get(slot) == Some(&true) {
                above = xml.below(above, &doc[qname]);
            }
            open.push(own);
        }
        at = content;
        // Content up to the next element's start, closing elements on the way.
        loop {
            let Some(&(ref qname, slot, _, outer)) = open.last() else {
                let end = outside(doc, at, None, &mut visit, parts)?;
                return if end == doc.len() {
                    Ok(())
                } else {
                    Err(Malformed)
                };
            };
            let (depth, qname) = (open.len(), &doc[qname.clone()]);
            let children = parents.get(slot).copied().unwrap_or(false);
            let next = find_byte(doc, at, b'<')?;
            match visit.as_deref_mut() {
                None => decode_text(&doc[at..next], |_| {})?,
                // Text and CDATA beside a child element run together across
                // comments and instructions up to the next tag, one value as
                // a reader joins it. A text element's content is its own.
                Some(visit) if children => {
                    let start = *run.get_or_insert(at);
                    if !matches!(doc.get(next + 1), Some(b'!' | b'?')) {
                        run = None;
                        if !blank_text(&doc[start..next]) {
                            let place = Place::Text { start, end: next };
                            visit(markup_node(depth, "#text", place));
                        }
                    }
                }
                Some(_) => {}
            }
            match doc.get(next + 1) {
                Some(b'/') => {
                    at = close_tag(doc, next, qname)?;
                    open.pop();
                    above = outer;
                }
                Some(b'!' | b'?') => {
                    let (after, cdata) = markup(doc, next)?;
                    reserved(doc, next, after, None)?;
                    let pi = |visit: KeyVisit<'_>| {
                        keys_of(xml, text, open.iter(), &keys, visit)?;
                        visit("#pi")
                    };
                    target_part(parts, doc, (next, after), &pi);
                    if cdata.is_none()
                        && let Some(visit) = visit.as_deref_mut()
                        && let Some((key, place)) = markup_text(doc, next, after)
                    {
                        visit(markup_node(depth, key, place));
                    }
                    at = after;
                }
                Some(_) => {
                    at = next;
                    break;
                }
                None => return Err(Malformed),
            }
        }
    }
}

/// An open tag's attribute names, read in a list until there are
/// `SCAN_ATTRIBUTES`, then in a set, so a repeat is found in linear time.
#[derive(Default)]
struct TagNames<'d> {
    few: Vec<&'d [u8]>,
    many: HashSet<&'d [u8]>,
}

impl<'d> TagNames<'d> {
    /// Adds `name`, and says whether the tag already held it.
    fn repeats(&mut self, name: &'d [u8]) -> bool {
        if self.few.len() < SCAN_ATTRIBUTES {
            let seen = self.few.contains(&name);
            self.few.push(name);
            return seen;
        }
        if self.many.is_empty() {
            self.many.extend(self.few.iter().copied());
        }
        !self.many.insert(name)
    }

    /// Empties the names for the next tag.
    fn clear(&mut self) {
        self.few.clear();
        // Clearing costs the set's capacity, so a tag after a wide one gets a new set.
        if !self.many.is_empty() {
            self.many = HashSet::new();
        }
    }
}

/// Passes the white space, comments and processing instructions from `at`,
/// visiting each comment and instruction that holds text at depth 0, and
/// gives the offset of the first other byte, or the document's end. An XML
/// declaration may sit at `declaration` alone. Each instruction's target
/// goes to `parts`.
fn outside<'a, F: FnMut(Node<'a, XmlAt>)>(
    doc: &[u8],
    mut at: usize,
    declaration: Option<usize>,
    visit: &mut Option<&mut F>,
    parts: Option<&dyn Fn(&[u8], Path<'_>)>,
) -> Result<usize, Malformed> {
    loop {
        at = skip_space(doc, at);
        let rest = doc.get(at..).ok_or(Malformed)?;
        if !(rest.starts_with(b"<?") || rest.starts_with(b"<!--")) {
            return Ok(at);
        }
        let (after, _) = markup(doc, at)?;
        reserved(doc, at, after, declaration)?;
        target_part(parts, doc, (at, after), &|visit: KeyVisit<'_>| visit("#pi"));
        if let Some(visit) = visit.as_deref_mut()
            && let Some((key, place)) = markup_text(doc, at, after)
        {
            visit(markup_node(0, key, place));
        }
        at = after;
    }
}

/// The target of the processing instruction from `lt` to `after`, `None`
/// for other markup.
fn target(doc: &[u8], lt: usize, after: usize) -> Option<&[u8]> {
    if !doc.get(lt..)?.starts_with(b"<?") {
        return None;
    }
    let data = doc.get(lt + 2..after.checked_sub(2)?)?;
    let end = data.iter().position(|&b| json_space(b));
    Some(end.map_or(data, |n| &data[..n]))
}

/// Hands `parts` the target of the processing instruction from `lt` to
/// `after` whole, as a target is one name with no prefix, at `path`. The XML
/// declaration's reserved `xml`, which [`reserved`] has checked, names nothing.
fn target_part(
    parts: Option<&dyn Fn(&[u8], Path<'_>)>,
    doc: &[u8],
    (lt, after): (usize, usize),
    path: Path<'_>,
) {
    if let Some(parts) = parts
        && let Some(target) = target(doc, lt, after)
        && !target.is_empty()
        && target != b"xml"
    {
        parts(target, path);
    }
}

/// Checks that the attribute `name` holds a value at `value` that decodes,
/// and hands `parts` its name, at its `@` key below `element`, and
/// `declared` a namespace declaration's value, decoded, at `element`.
fn attribute_parts(
    doc: &[u8],
    (name, value): (&[u8], Range<usize>),
    parts: Option<&dyn Fn(&[u8], Path<'_>)>,
    declared: Option<&dyn Fn(&[u8], Path<'_>)>,
    element: Path<'_>,
) -> Result<(), Malformed> {
    let declared = declared.filter(|_| declaration(name));
    let mut decoded = Vec::new();
    decode_attribute(&doc[value], |chunk| {
        if declared.is_some() {
            decoded.extend_from_slice(chunk);
        }
    })
    .map_err(|_| Malformed)?;
    if parts.is_some() {
        let attribute = |visit: KeyVisit<'_>| {
            element(visit)?;
            attribute_key(name, visit)
        };
        name_parts(parts, name, &attribute);
    }
    if let Some(declared) = declared {
        declared(&decoded, element);
    }
    Ok(())
}

/// Hands `parts` `qname` whole and, when it holds a `:`, each part split at
/// it, so a rule reads the prefix and the local name together and apart,
/// each at `path`.
fn name_parts(parts: Option<&dyn Fn(&[u8], Path<'_>)>, qname: &[u8], path: Path<'_>) {
    if let Some(parts) = parts {
        parts(qname, path);
        if qname.contains(&b':') {
            qname
                .split(|&b| b == b':')
                .filter(|p| !p.is_empty())
                .for_each(|part| parts(part, path));
        }
    }
}

/// The keys [`scan`] read for a name's path, root first, each with its
/// element's `<` and what is above that element's children.
type Keys<'a> = RefCell<Vec<(usize, Cow<'a, str>, Above)>>;

/// Visits the key of each element in `open`, root first: the name a keyed rule
/// gives it, else its local name. Each is read once while its element stays
/// open, and only when a name's path is, so an unscoped scrub reads no keyed
/// rule here. A keyed name that doesn't read is the walk's pass to refuse.
fn keys_of<'a, 'o>(
    xml: Xml<'a>,
    text: &'a str,
    open: impl Iterator<Item = &'o Open>,
    read: &Keys<'a>,
    visit: KeyVisit<'_>,
) -> ControlFlow<()> {
    open.enumerate().try_for_each(|(i, (qname, _, lt, _))| {
        // Let go before `visit`, which can read the path again.
        let mut keys = read.borrow_mut();
        if keys.get(i).is_none_or(|(at, ..)| at != lt) {
            keys.truncate(i);
            let above = keys.last().map_or_else(|| xml.top(), |k| k.2);
            let key = match xml.keyed_name(above, *lt) {
                Ok(Some((name, _))) => name,
                _ => Cow::Borrowed(local(text, qname.clone())),
            };
            keys.push((*lt, key, xml.below(above, &text.as_bytes()[qname.clone()])));
        }
        let key = keys[i].1.clone();
        drop(keys);
        visit(&key)
    })
}

/// Visits the key of the attribute `name`: `@` and its local name, in one
/// string.
fn attribute_key(name: &[u8], visit: KeyVisit<'_>) -> ControlFlow<()> {
    let local = String::from_utf8_lossy(local_name(name));
    let mut key = [b'@'; 64];
    if let Some(room) = key.get_mut(1..=local.len()) {
        room.copy_from_slice(local.as_bytes());
        if let Some(Ok(joined)) = key.get(..=local.len()).map(std::str::from_utf8) {
            return visit(joined);
        }
    }
    visit(&format!("@{local}"))
}

/// Checks that the processing instruction from `lt` to `after`, when its
/// target is `xml` in any case, is a well-formed XML declaration at
/// `declaration`, as a reader refuses any other.
fn reserved(
    doc: &[u8],
    lt: usize,
    after: usize,
    declaration: Option<usize>,
) -> Result<(), Malformed> {
    let Some(target) = target(doc, lt, after) else {
        return Ok(());
    };
    if !target.eq_ignore_ascii_case(b"xml") {
        return Ok(());
    }
    let body = doc.get(lt + 5..after.saturating_sub(2)).ok_or(Malformed)?;
    let declared = declaration == Some(lt) && target == b"xml" && declares(body, || doc.is_ascii());
    if declared { Ok(()) } else { Err(Malformed) }
}

/// Whether `body`, an XML declaration past `<?xml`, is `version`, then
/// `encoding` and `standalone` when given, in that order, each quoted after
/// white space and an `=`. Each value is one the reader takes, so the
/// declaration holds no free text: version 1.0 or 1.1, yes or no, and
/// UTF-8, or US-ASCII, ISO-8859-1 or windows-1252 where `ascii` says every
/// byte of the document is ASCII.
fn declares(body: &[u8], ascii: impl Fn() -> bool) -> bool {
    let mut rest = body;
    let mut fields = [
        ("version", true),
        ("encoding", false),
        ("standalone", false),
    ]
    .into_iter();
    loop {
        let trimmed = &rest[skip_space(rest, 0)..];
        if trimmed.is_empty() {
            return fields.all(|(_, required)| !required);
        }
        if trimmed.len() == rest.len() {
            return false;
        }
        let name_end = trimmed
            .iter()
            .position(|&b| b == b'=' || json_space(b))
            .unwrap_or(trimmed.len());
        let name = &trimmed[..name_end];
        let Some((field, _)) = fields
            .by_ref()
            .find(|&(f, required)| f.as_bytes() == name || required)
        else {
            return false;
        };
        if field.as_bytes() != name {
            return false;
        }
        let Some(eq) = trimmed[skip_space(trimmed, name_end)..].strip_prefix(b"=") else {
            return false;
        };
        let value = &eq[skip_space(eq, 0)..];
        let Some(&quote) = value.first().filter(|q| matches!(q, b'"' | b'\'')) else {
            return false;
        };
        let Some(close) = value[1..].iter().position(|&b| b == quote) else {
            return false;
        };
        let text = &value[1..=close];
        let good = match field {
            "version" => matches!(text, b"1.0" | b"1.1"),
            "encoding" => utf8_label(text) || (ascii_label(text) && ascii()),
            _ => matches!(text, b"yes" | b"no"),
        };
        if !good {
            return false;
        }
        rest = &value[close + 2..];
    }
}

/// The key and place of the comment or processing instruction from `lt` to
/// `after`, when it holds more than white space. `None` for the XML
/// declaration and a CDATA section.
fn markup_text(doc: &[u8], lt: usize, after: usize) -> Option<(&'static str, Place)> {
    let markup = doc.get(lt..after)?;
    let (key, start, end) = if markup.starts_with(b"<!--") {
        ("#comment", lt + 4, after.checked_sub(3)?)
    } else if markup.starts_with(b"<?") {
        let target = target(doc, lt, after)?;
        if target.eq_ignore_ascii_case(b"xml") {
            return None;
        }
        let end = after.checked_sub(2)?;
        ("#pi", skip_space(&doc[..end], lt + 2 + target.len()), end)
    } else {
        return None;
    };
    if start > end || blank(doc.get(start..end)?) {
        return None;
    }
    let place = if key == "#comment" {
        Place::Comment { start, end }
    } else {
        Place::Instruction { start, end }
    };
    Some((key, place))
}

/// The place of the attribute value at `span`.
const fn attribute_at(span: &Range<usize>) -> XmlAt {
    XmlAt(Place::Attribute {
        start: span.start,
        end: span.end,
    })
}

/// A node for text that no element or attribute holds.
const fn markup_node<'a>(depth: usize, key: &'static str, place: Place) -> Node<'a, XmlAt> {
    Node {
        depth,
        key: Some(Cow::Borrowed(key)),
        kind: Kind::Str,
        at: XmlAt(place),
        key_is_value: false,
        key_at: None,
    }
}

/// Whether `raw` is all white space.
fn blank(raw: &[u8]) -> bool {
    raw.iter().all(|&b| json_space(b))
}

/// Appends the decoded text and CDATA from `at` to `to`, passing tags,
/// comments and instructions.
fn text_between(doc: &[u8], mut at: usize, to: usize, out: &mut Vec<u8>) -> Result<(), Malformed> {
    let mut push = |part: &[u8]| out.extend_from_slice(part);
    while at < to {
        let rest = doc.get(at..to).ok_or(Malformed)?;
        let Some(lt) = memchr::memchr(b'<', rest).map(|i| at + i) else {
            return decode_text(rest, push);
        };
        if matches!(doc.get(lt + 1), Some(b'!' | b'?')) {
            let (after, _) = markup(doc, lt)?;
            decode_text(&doc[at..after], &mut push)?;
            at = after;
        } else {
            decode_text(&doc[at..lt], &mut push)?;
            at = tag_end(doc, lt + 1)?.0;
        }
    }
    Ok(())
}

/// Whether text and CDATA beside a child element read as white space alone.
fn blank_text(raw: &[u8]) -> bool {
    if memchr::memchr2(b'<', b'&', raw).is_none() {
        return blank(raw);
    }
    element_text(raw).is_ok_and(|text| blank(text.as_bytes()))
}

/// A path a walk of many paths still has to answer, at a child step of the
/// element the walk is in.
struct Pending<'k> {
    /// The path's place in the set.
    path: usize,
    /// The keys after this step.
    rest: &'k [String],
    local: &'k str,
    select: Select<'k>,
    /// The children named by the step passed so far, as `find` counts them.
    passed: usize,
    open: bool,
}

/// An element whose children a walk of many paths is scanning, for the paths
/// `pending[range]`.
struct Frame {
    /// The element's name in the document.
    name: Range<usize>,
    range: Range<usize>,
    /// How many of the paths have no answer yet.
    open: usize,
    /// Whether a child element has been seen.
    children: bool,
    /// Where the scan goes on from.
    at: usize,
    /// Whether `pass` from the element's content reaches `at` at depth 1:
    /// false once a child's name holds a quote, which `pass` reads otherwise.
    exact: bool,
    /// Whether a frame above passes on from where this one stops.
    used: bool,
    /// The child being walked into, while it is.
    below: Option<Below>,
}

impl Frame {
    /// Answers each open path of the frame with `miss`, and gives the stop at
    /// `at`, in the element's content.
    fn stopped<F: FnMut(usize, Result<XmlAt, Miss>)>(
        &self,
        at: usize,
        miss: Miss,
        pending: &mut [Pending<'_>],
        out: &mut F,
    ) -> Stop {
        settle(&mut pending[self.range.clone()], miss, out);
        Stop {
            at,
            depth: 1,
            exact: self.exact,
        }
    }
}

/// The frames a walk is in, root first: the first few in place, so a walk of
/// a shallow document allocates none.
#[derive(Default)]
struct Frames {
    near: [Option<Frame>; NEAR_FRAMES],
    deep: Vec<Frame>,
    len: usize,
}

/// How many frames [`Frames`] holds in place.
const NEAR_FRAMES: usize = 4;

impl Frames {
    fn push(&mut self, frame: Frame) {
        match self.near.get_mut(self.len) {
            Some(slot) => *slot = Some(frame),
            None => self.deep.push(frame),
        }
        self.len += 1;
    }

    fn last_mut(&mut self) -> Option<&mut Frame> {
        let at = self.len.checked_sub(1)?;
        match self.near.get_mut(at) {
            Some(slot) => slot.as_mut(),
            None => self.deep.last_mut(),
        }
    }

    fn pop(&mut self) {
        let Some(at) = self.len.checked_sub(1) else {
            return;
        };
        self.len = at;
        match self.near.get_mut(at) {
            Some(slot) => *slot = None,
            None => {
                self.deep.pop();
            }
        }
    }
}

/// A child element a frame's paths took.
struct Below {
    lt: usize,
    /// Its name in the document.
    name: Range<usize>,
    /// Its content.
    inner: usize,
    closed: bool,
    /// Where its own pending paths start.
    mark: usize,
}

impl Below {
    /// Where `frame` stops just after taking this child, when the walk below
    /// it stopped at `below`, or never went into it.
    const fn stop(&self, frame: &Frame, below: Option<Stop>) -> Stop {
        let exact = frame.exact;
        match below {
            _ if self.closed => Stop {
                at: self.inner,
                depth: 1,
                exact,
            },
            None => Stop {
                at: self.inner,
                depth: 2,
                exact,
            },
            Some(stop) => Stop {
                at: stop.at,
                depth: stop.depth + 1,
                exact: exact && stop.exact,
            },
        }
    }

    /// The offset past the child's close tag, as `find` passes it: from where
    /// the walk below it stopped, when `pass` reaches the same place.
    fn pass(&self, doc: &[u8], below: Option<Stop>) -> Result<usize, Malformed> {
        if self.closed {
            return Ok(self.inner);
        }
        let name = &doc[self.name.clone()];
        match below {
            Some(stop) if stop.exact => passed(doc, stop.at, stop.depth, name),
            _ => passed(doc, self.inner, 1, name),
        }
    }
}

/// The offset past `name`'s close tag, passing from `at` with `depth`
/// elements open.
#[inline]
fn passed(doc: &[u8], at: usize, depth: usize, name: &[u8]) -> Result<usize, Malformed> {
    let after = pass_from(doc, at, depth, Some(name), false)?.after;
    #[cfg(test)]
    tests::PASSED.with(|n| n.set(n.get() + (after - at)));
    Ok(after)
}

/// Where a frame's scan stopped: `at`, with `depth` elements open, its
/// element's content at depth 1.
#[derive(Debug, Clone, Copy)]
struct Stop {
    at: usize,
    depth: usize,
    /// Whether `pass` from the content reaches `at` with that depth.
    exact: bool,
}

/// What a frame's scan came to.
enum Ran {
    Stopped(Stop),
    /// A child its paths take into its own children.
    Into(Below),
}

impl Xml<'_> {
    /// [`Record::find_some`] on a record with no keyed rules: `find` for every
    /// wanted path at once. A read `find` makes for one path fails that path alone,
    /// and a read every path below an element makes fails each still open.
    fn walk_paths<F: FnMut(usize, Result<XmlAt, Miss>)>(
        self,
        reads: &Reads,
        wanted: &Wanted,
        out: &mut F,
    ) {
        let root = prolog(self.bytes)
            .and_then(|lt| self.element(lt).map(|at| (lt, at)))
            .ok();
        let mut pending: Vec<Pending<'_>> = Vec::with_capacity(reads.len());
        for (i, path) in reads.paths().enumerate().filter(|&(i, _)| wanted.has(i)) {
            let Some((first, rest)) = path.split_first() else {
                out(i, Err(Miss::MissingRoot));
                continue;
            };
            let Some((lt, at)) = root else {
                out(i, Err(Miss::Malformed));
                continue;
            };
            let Step::Child(local, select) = step(first) else {
                out(i, Err(Miss::MissingRoot));
                continue;
            };
            let taken = self
                .named(None, lt, local)
                .and_then(|named| Ok(named && self.selects(lt, &select, &mut 0)?));
            match taken {
                Ok(true) => self.reach(at, i, rest, &mut pending, out),
                Ok(false) => out(i, Err(Miss::MissingRoot)),
                Err(Malformed) => out(i, Err(Miss::Malformed)),
            }
        }
        if let Some((_, XmlAt(Place::Element { lt, content, .. }))) = root
            && !pending.is_empty()
        {
            let all = 0..pending.len();
            self.scan(lt, content, all, &mut pending, out);
        }
    }

    /// Path `i` at the element `at` with `rest` to go: answered by
    /// [`Xml::descend`] when that's empty or opens on an attribute, and else
    /// pending on a child of `at`.
    fn reach<'k, F: FnMut(usize, Result<XmlAt, Miss>)>(
        self,
        at: XmlAt,
        i: usize,
        rest: &'k [String],
        pending: &mut Vec<Pending<'k>>,
        out: &mut F,
    ) {
        let Some((key, after)) = rest.split_first() else {
            return out(i, Ok(at));
        };
        match step(key) {
            Step::Attribute(_) => out(i, self.descend(at, rest)),
            Step::Child(local, select) => pending.push(Pending {
                path: i,
                rest: after,
                local,
                select,
                passed: 0,
                open: true,
            }),
        }
    }

    /// Scans the children of the element at `lt` once for the paths
    /// `pending[range]`, each at a child step of it, as [`Xml::child`] scans
    /// them for one, and walks into each child a path takes. The elements
    /// walked into are a stack, so the walk goes as deep as `find` does, and
    /// an element that still has a path open past a child it walked into
    /// passes on from where the walk below it stopped.
    fn scan<F: FnMut(usize, Result<XmlAt, Miss>)>(
        self,
        lt: usize,
        content: usize,
        range: Range<usize>,
        pending: &mut Vec<Pending<'_>>,
        out: &mut F,
    ) {
        let mut frames = Frames::default();
        let mut done = self.enter(lt, content, range, false, pending, out, &mut frames);
        loop {
            let Some(frame) = frames.last_mut() else {
                return;
            };
            if let Some(stop) = done.take() {
                let Some(below) = frame.below.take() else {
                    return;
                };
                pending.truncate(below.mark);
                done = self.after(frame, &below, stop, pending, out);
            } else {
                match self.run(frame, pending, out) {
                    Ran::Stopped(stop) => done = Some(stop),
                    Ran::Into(below) => {
                        let range = below.mark..pending.len();
                        let (lt, inner) = (below.lt, below.inner);
                        let used = frame.open > 0 || frame.used;
                        frame.below = Some(below);
                        done = self.enter(lt, inner, range, used, pending, out, &mut frames);
                        continue;
                    }
                }
            }
            if done.is_some() {
                frames.pop();
            }
        }
    }

    /// Opens a frame on the element at `lt` for `pending[range]`, or settles
    /// them where it has no children to scan and gives where it stopped.
    /// `used` says whether a frame above passes on from where this one stops.
    #[expect(clippy::too_many_arguments, reason = "one frame's whole start")]
    fn enter<F: FnMut(usize, Result<XmlAt, Miss>)>(
        self,
        lt: usize,
        content: usize,
        range: Range<usize>,
        used: bool,
        pending: &mut [Pending<'_>],
        out: &mut F,
        frames: &mut Frames,
    ) -> Option<Stop> {
        let doc = self.bytes;
        let stop = Stop {
            at: content,
            depth: 1,
            exact: true,
        };
        if self_closed(doc, content) {
            settle(&mut pending[range], Miss::WrongParentType, out);
            return Some(stop);
        }
        let Ok(end) = name_end(doc, lt + 1) else {
            settle(&mut pending[range], Miss::Malformed, out);
            return Some(stop);
        };
        if range.len() > SCAN_PATHS {
            pending[range.clone()].sort_unstable_by_key(|p| (p.local, p.path));
        }
        frames.push(Frame {
            name: lt + 1..end,
            open: range.len(),
            range,
            children: false,
            at: content,
            exact: true,
            used,
            below: None,
        });
        None
    }

    /// Scans `frame`'s children from where it is, up to a child a path
    /// takes into its own children, or to where the frame stops.
    fn run<F: FnMut(usize, Result<XmlAt, Miss>)>(
        self,
        frame: &mut Frame,
        pending: &mut Vec<Pending<'_>>,
        out: &mut F,
    ) -> Ran {
        let doc = self.bytes;
        let (range, used) = (frame.range.clone(), frame.used);
        let (mut at, mut open, mut children, mut exact) =
            (frame.at, frame.open, frame.children, frame.exact);
        // A child to go into or stop after, or where and why the frame fails.
        let ran = loop {
            let Ok(next) = find_byte(doc, at, b'<') else {
                break Err((at, Miss::Malformed));
            };
            match doc.get(next + 1) {
                Some(b'/') => {
                    let miss = match close_tag(doc, next, &doc[frame.name.clone()]) {
                        Err(Malformed) => Miss::Malformed,
                        Ok(_) if children => Miss::MissingField,
                        Ok(_) => Miss::WrongParentType,
                    };
                    break Err((next, miss));
                }
                Some(b'!' | b'?') => match markup(doc, next) {
                    Ok((after, _)) => at = after,
                    Err(Malformed) => break Err((next, Miss::Malformed)),
                },
                Some(_) => {
                    children = true;
                    let tag = name_end(doc, next + 1)
                        .and_then(|end| tag_end(doc, end).map(|tag| (end, tag)));
                    let Ok((end, (inner, closed))) = tag else {
                        break Err((next, Miss::Malformed));
                    };
                    let name = next + 1..end;
                    // `pass` reads a tag by its quotes from the name's start.
                    // Only a stop some frame above passes on from needs it.
                    if used && doc[name.clone()].iter().any(|&b| matches!(b, b'"' | b'\'')) {
                        exact &= tag_end(doc, next + 1).ok() == Some((inner, closed));
                    }
                    let child = XmlAt(Place::Element {
                        lt: next,
                        content: inner,
                        above: None,
                    });
                    let mark = pending.len();
                    let local = local_name(&doc[name.clone()]);
                    open -= self.take(child, local, range.clone(), pending, out);
                    if pending.len() > mark || open == 0 {
                        break Ok(Below {
                            lt: next,
                            name,
                            inner,
                            closed,
                            mark,
                        });
                    }
                    if closed {
                        at = inner;
                    } else {
                        match passed(doc, inner, 1, &doc[name]) {
                            Ok(after) => at = after,
                            Err(Malformed) => break Err((next, Miss::Malformed)),
                        }
                    }
                }
                None => break Err((next, Miss::Malformed)),
            }
        };
        (frame.at, frame.open, frame.children, frame.exact) = (at, open, children, exact);
        match ran {
            Err((at, miss)) => Ran::Stopped(frame.stopped(at, miss, pending, out)),
            Ok(below) if pending.len() > below.mark => Ran::Into(below),
            Ok(below) => Ran::Stopped(below.stop(frame, None)),
        }
    }

    /// `frame` once the walk below its child `below` stopped at `stop`:
    /// where the frame stops, or `None` when it scans on past the child.
    fn after<F: FnMut(usize, Result<XmlAt, Miss>)>(
        self,
        frame: &mut Frame,
        below: &Below,
        stop: Stop,
        pending: &mut [Pending<'_>],
        out: &mut F,
    ) -> Option<Stop> {
        if frame.open == 0 {
            return Some(below.stop(frame, Some(stop)));
        }
        match below.pass(self.bytes, Some(stop)) {
            Ok(after) => {
                frame.at = after;
                None
            }
            Err(Malformed) => Some(frame.stopped(below.lt, Miss::Malformed, pending, out)),
        }
    }

    /// Settles each open path of `pending[range]` that the child element at
    /// `child`, named `local`, ends for: one whose step takes it, as
    /// [`Xml::selects`] takes it, goes on from it, and one whose attribute
    /// read fails is malformed. Gives the number settled.
    fn take<F: FnMut(usize, Result<XmlAt, Miss>)>(
        self,
        child: XmlAt,
        local: &[u8],
        mut range: Range<usize>,
        pending: &mut Vec<Pending<'_>>,
        out: &mut F,
    ) -> usize {
        let Place::Element { lt, .. } = child.0 else {
            return 0;
        };
        if range.len() > SCAN_PATHS {
            let sorted = &pending[range.clone()];
            let from = sorted.partition_point(|p| p.local.as_bytes() < local);
            let named = sorted[from..].partition_point(|p| p.local.as_bytes() == local);
            range = range.start + from..range.start + from + named;
        }
        // Paths that select by one attribute read it once.
        let mut read: Option<(&str, Result<Option<Range<usize>>, ()>)> = None;
        let mut settled = 0;
        for k in range {
            let p = &mut pending[k];
            if !p.open || p.local.as_bytes() != local {
                continue;
            }
            let taken = match p.select {
                Select::Nth(n) => {
                    p.passed += 1;
                    Ok(p.passed - 1 == n)
                }
                Select::Where(name, value) => {
                    let range = match &read {
                        Some((last, range)) if *last == name => range.clone(),
                        _ => {
                            let range = self.attribute(lt, name).map_err(|Malformed| ());
                            read = Some((name, range.clone()));
                            range
                        }
                    };
                    range.and_then(|range| {
                        range.map_or(Ok(false), |r| {
                            equal_decoded(&self.bytes[r], value.as_bytes()).map_err(|Malformed| ())
                        })
                    })
                }
            };
            match taken {
                Ok(false) => continue,
                Ok(true) => {
                    p.open = false;
                    let (path, rest) = (p.path, p.rest);
                    self.reach(child, path, rest, pending, out);
                }
                Err(()) => {
                    p.open = false;
                    out(p.path, Err(Miss::Malformed));
                }
            }
            settled += 1;
        }
        settled
    }
}

/// Answers each open path of `pending` with `miss`.
fn settle<F: FnMut(usize, Result<XmlAt, Miss>)>(
    pending: &mut [Pending<'_>],
    miss: Miss,
    out: &mut F,
) {
    for p in pending.iter_mut().filter(|p| p.open) {
        p.open = false;
        out(p.path, Err(miss));
    }
}

/// A path key as a step. A key whose brackets don't read is never an XML
/// name, so it matches nothing.
fn step(key: &str) -> Step<'_> {
    if let Some(name) = key.strip_prefix('@') {
        return Step::Attribute(name);
    }
    let (name, select) = key
        .strip_suffix(']')
        .and_then(|k| k.split_once('['))
        .filter(|(name, _)| !name.is_empty())
        .and_then(|(name, inside)| select(inside).map(|select| (name, select)))
        .unwrap_or((key, Select::Nth(0)));
    Step::Child(name, select)
}

/// The inside of a step's brackets: `n`, or `@attr="v"` in either quote.
fn select(inside: &str) -> Option<Select<'_>> {
    if let Some(predicate) = inside.strip_prefix('@') {
        let (attribute, value) = predicate.split_once('=')?;
        let quote = value.chars().next().filter(|q| matches!(q, '"' | '\''))?;
        let value = value.strip_prefix(quote)?.strip_suffix(quote)?;
        let plain = !attribute.is_empty() && !value.contains(quote);
        return plain.then_some(Select::Where(attribute, value));
    }
    index(inside).map(Select::Nth)
}

/// Checks that `place`, whose text starts at `start`, is where the walk finds a
/// comment or an instruction in `doc`, by the `open` before it.
fn markup_held(doc: &[u8], open: &[u8], start: usize, place: Place) -> Result<(), Malformed> {
    let before = doc.get(..start).ok_or(Malformed)?;
    let lt = memchr::memmem::rfind(before, open).ok_or(Malformed)?;
    let (after, _) = markup(doc, lt)?;
    match markup_text(doc, lt, after) {
        Some((_, held)) if held == place => Ok(()),
        _ => Err(Malformed),
    }
}

/// Whether `doc` declares an encoding that reads as UTF-8 only while every
/// byte is ASCII.
fn ascii_declared(doc: &[u8]) -> bool {
    let body = doc
        .strip_prefix(b"<?xml")
        .and_then(|rest| rest.get(..memchr::memmem::find(rest, b"?>")?));
    body.is_some_and(|body| declares(body, || true) && !declares(body, || false))
}

/// Whether a self-closed tag ends just before `content`.
fn self_closed(doc: &[u8], content: usize) -> bool {
    content >= 2 && doc.get(content - 2) == Some(&b'/')
}

/// Whether an attribute's qualified name is a namespace declaration.
fn declaration(qname: &[u8]) -> bool {
    qname == b"xmlns" || qname.starts_with(b"xmlns:")
}

/// The local part of the name at `range` in `text`.
fn local(text: &str, range: Range<usize>) -> &str {
    let name = &text[range];
    &name[name.len() - local_name(name.as_bytes()).len()..]
}

fn utf8(bytes: &[u8]) -> Result<&str, Malformed> {
    std::str::from_utf8(bytes).map_err(|_| Malformed)
}

const fn malformed(_: Malformed) -> Miss {
    Miss::Malformed
}

/// An element's content with no child elements, decoded, borrowed when it
/// needs no decoding.
fn element_text(raw: &[u8]) -> Result<Cow<'_, str>, Malformed> {
    decoded_text(raw)?.map_or_else(|| utf8(raw).map(Cow::Borrowed), |made| Ok(Cow::Owned(made)))
}

/// An attribute value decoded, borrowed when it needs no decoding.
fn attribute_text(raw: &[u8]) -> Result<Cow<'_, str>, Malformed> {
    decoded_attribute(raw)?
        .map_or_else(|| utf8(raw).map(Cow::Borrowed), |made| Ok(Cow::Owned(made)))
}

/// Appends `</qname>`.
fn push_close(out: &mut Vec<u8>, qname: &[u8]) {
    out.extend_from_slice(b"</");
    out.extend_from_slice(qname);
    out.push(b'>');
}

/// Appends `value` escaped as element text, or as an attribute value in
/// `quote`, so it reads back as it is: invalid UTF-8 and characters XML can't
/// hold as U+FFFD, and under `ascii` a character past ASCII as its reference.
fn push_escaped(out: &mut Vec<u8>, value: &[u8], quote: Option<u8>, ascii: bool) {
    use std::io::Write as _;

    for c in String::from_utf8_lossy(value).chars().map(held) {
        let entity: Option<&[u8]> = match c {
            '&' => Some(b"&amp;"),
            '<' => Some(b"&lt;"),
            '>' if quote.is_none() => Some(b"&gt;"),
            '"' if quote == Some(b'"') => Some(b"&quot;"),
            '\'' if quote == Some(b'\'') => Some(b"&apos;"),
            // Read back, a raw CR is a line end, and a tab or LF in an
            // attribute a space.
            '\r' => Some(b"&#13;"),
            '\t' if quote.is_some() => Some(b"&#9;"),
            '\n' if quote.is_some() => Some(b"&#10;"),
            _ => None,
        };
        match entity {
            Some(entity) => out.extend_from_slice(entity),
            None if ascii && !c.is_ascii() => {
                let _ = write!(out, "&#{};", u32::from(c));
            }
            None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
}

/// `c`, or U+FFFD where XML can't hold it.
const fn held(c: char) -> char {
    match c {
        '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\u{FFFE}' | '\u{FFFF}' => '\u{FFFD}',
        c => c,
    }
}

/// Appends `value` as a comment's text or an instruction's data, which
/// `close` ends: characters XML can't hold as U+FFFD, and a space between
/// the two bytes of each `close` and after a comment's final `-`.
fn push_markup(out: &mut Vec<u8>, value: &[u8], close: [u8; 2]) {
    let [first, second] = close.map(char::from);
    let mut last = None;
    for c in String::from_utf8_lossy(value).chars().map(held) {
        if last == Some(first) && c == second {
            out.push(b' ');
        }
        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        last = Some(c);
    }
    if second == '-' && last == Some('-') {
        out.push(b' ');
    }
}

#[cfg(test)]
mod tests;
