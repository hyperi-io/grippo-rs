// Project:   grippo
// File:      crates/grippo/src/sub/xml/xml/tape.rs
// Purpose:   One XML record as an element tape over one byte arena, written as JSON in one pass
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record's elements held as ranges into one byte arena, siblings linked,
//! until the record closes. Every buffer is kept across records, so an
//! element costs a few index writes and no allocation once they have grown.
//!
//! The record is held because `<a/><b/><a/>` must group both `a` under one
//! key. A child whose name a sibling already has is linked to that sibling as
//! it opens, so the write needs no map: the sibling before answers a run of
//! one name, and the parent's sibling set the rest.
//!
//! Each element, attribute and run of text is charged as it arrives, so a
//! caller can hold the tape to a byte budget: an element costs [`NODE_BYTES`]
//! on top of its name, attributes and text.

use std::collections::HashSet;
use std::io::Write as _;

use crate::sub::core::escape::{Spelling, push_escaped, push_quoted};
use crate::sub::core::lease::settle;
use crate::sub::core::siblings::{Names, Wide, linked};
use crate::sub::core::space::{json_space, skip_space};

use super::{Arrays, XmlConfig};

/// What an element is charged beyond its strings.
const NODE_BYTES: usize = 128;

/// What an attribute is charged beyond its name and value.
const ATTRIBUTE_BYTES: usize = 48;

/// No node, piece or attribute.
const NONE: u32 = u32::MAX;

/// Bytes of the arena.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Span {
    start: usize,
    end: usize,
}

#[derive(Debug, Clone, Copy)]
struct Node {
    /// The name as the namespace mode writes it.
    name: Span,
    /// The local name, for `single` paths.
    local: Span,
    /// The node's attributes in the tape's list.
    attrs: (u32, u32),
    /// The first and last piece of its text.
    text: u32,
    text_last: u32,
    first_child: u32,
    last_child: u32,
    next: u32,
    /// The first sibling of this name, itself when it is the first.
    first: u32,
    /// The next sibling of this name, and on the first, the last.
    again: u32,
    last_again: u32,
    /// Its children's names.
    names: Names,
}

/// Where a record sits in its document.
pub(super) struct Meta<'a> {
    pub element: &'a str,
    pub path: &'a str,
    pub index: usize,
    /// The record element's slash path of local names.
    pub local_path: &'a str,
    /// `_xml.context`, rendered, when carry copied anything.
    pub context: Option<&'a [u8]>,
    /// `_xml.soap`, rendered, inside a SOAP envelope.
    pub soap: Option<&'a [u8]>,
}

/// One record being read, kept and cleared between records.
#[derive(Debug, Default)]
pub(super) struct Tape {
    nodes: Vec<Node>,
    open: Vec<u32>,
    arena: Vec<u8>,
    attrs: Vec<(Span, Span)>,
    /// Text pieces, each with the next piece of its element.
    pieces: Vec<(Span, u32)>,
    /// The child names of every element past the sibling set's scan.
    wide: Wide,
    /// The bytes charged, as the elements and text arrived.
    bytes: usize,
}

/// `n` as an id, `None` where it would reach [`NONE`].
fn checked(n: usize) -> Option<u32> {
    u32::try_from(n).ok().filter(|&i| i != NONE)
}

/// The entries a tape's buffer shrinks to once records narrow.
const RETAINED_ENTRIES: usize = 2048;

/// The name and text bytes a tape's arena shrinks to once records narrow.
const RETAINED_BYTES: usize = 64 << 10;

impl Tape {
    /// `n` as a node, piece or attribute id. Past the ids a `u32` holds the
    /// tape charges every byte there is, so the reader refuses the record.
    fn id(&mut self, n: usize) -> Option<u32> {
        let id = checked(n);
        if id.is_none() {
            self.bytes = usize::MAX;
        }
        id
    }

    /// Empty, each buffer settled as [`crate::sub::core::lease::settle`]
    /// leaves it.
    pub fn settle(&mut self) {
        settle(&mut self.nodes, RETAINED_ENTRIES);
        settle(&mut self.open, RETAINED_ENTRIES);
        settle(&mut self.arena, RETAINED_BYTES);
        settle(&mut self.attrs, RETAINED_ENTRIES);
        settle(&mut self.pieces, RETAINED_ENTRIES);
        self.wide.settle(RETAINED_ENTRIES);
        self.bytes = 0;
    }

    /// Empty, keeping what the buffers have grown to.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.open.clear();
        self.arena.clear();
        self.attrs.clear();
        self.pieces.clear();
        self.wide.clear();
        self.bytes = 0;
    }

    fn push(&mut self, bytes: &[u8]) -> Span {
        let start = self.arena.len();
        self.arena.extend_from_slice(bytes);
        Span {
            start,
            end: self.arena.len(),
        }
    }

    fn name(&self, at: u32) -> &[u8] {
        let span = self.nodes[at as usize].name;
        &self.arena[span.start..span.end]
    }

    /// Open an element inside the record, or the record element itself.
    /// Its attributes follow with [`Tape::attr`].
    pub fn open(&mut self, name: &[u8], local: &[u8]) {
        let (Some(at), Some(attrs)) = (self.id(self.nodes.len()), self.id(self.attrs.len())) else {
            return;
        };
        self.bytes = self
            .bytes
            .saturating_add(NODE_BYTES + name.len() + local.len());
        let name_span = self.push(name);
        let local_span = if name.ends_with(local) {
            Span {
                start: name_span.end - local.len(),
                end: name_span.end,
            }
        } else {
            self.push(local)
        };
        let parent = self.open.last().copied().unwrap_or(NONE);
        self.nodes.push(Node {
            name: name_span,
            local: local_span,
            attrs: (attrs, attrs),
            text: NONE,
            text_last: NONE,
            first_child: NONE,
            last_child: NONE,
            next: NONE,
            first: at,
            again: NONE,
            last_again: at,
            names: Names::default(),
        });
        if parent != NONE {
            self.link(parent, at);
        }
        self.open.push(at);
    }

    /// Link `at` as the last child of `parent`, after the first sibling of
    /// its name when it has one.
    fn link(&mut self, parent: u32, at: u32) {
        let up = self.nodes[parent as usize];
        let mut first = None;
        if up.last_child != NONE {
            let before = self.nodes[up.last_child as usize].first;
            if self.name(before) == self.name(at) {
                first = Some(before);
            }
        }
        let mut names = up.names;
        if first.is_none() {
            let (nodes, arena) = (&self.nodes, &self.arena);
            let name_of = |n: u32| {
                let span = nodes[n as usize].name;
                &arena[span.start..span.end]
            };
            let firsts = linked(up.first_child, |c| nodes[c as usize].next)
                .filter(|&c| nodes[c as usize].first == c);
            first = names.find_or_add(name_of(at), at, &mut self.wide, firsts, name_of);
        }
        if let Some(first) = first {
            let last = std::mem::replace(&mut self.nodes[first as usize].last_again, at);
            self.nodes[last as usize].again = at;
            self.nodes[at as usize].first = first;
        }
        let up = &mut self.nodes[parent as usize];
        up.names = names;
        let last = std::mem::replace(&mut up.last_child, at);
        if last == NONE {
            up.first_child = at;
        } else {
            self.nodes[last as usize].next = at;
        }
    }

    /// An attribute of the element opened last, before any child or text.
    pub fn attr(&mut self, key: &[u8], value: &[u8]) {
        let Some(end) = self.id(self.attrs.len() + 1) else {
            return;
        };
        self.bytes = self
            .bytes
            .saturating_add(ATTRIBUTE_BYTES + key.len() + value.len());
        let key = self.push(key);
        let value = self.push(value);
        self.attrs.push((key, value));
        if let Some(node) = self.nodes.last_mut() {
            node.attrs.1 = end;
        }
    }

    /// Text, CDATA or a resolved reference inside the innermost open element.
    pub fn text(&mut self, s: &[u8]) {
        let Some(&top) = self.open.last() else {
            return;
        };
        self.bytes = self.bytes.saturating_add(s.len());
        let span = self.push(s);
        let node = &mut self.nodes[top as usize];
        if node.text_last != NONE {
            let last = &mut self.pieces[node.text_last as usize];
            if last.0.end == span.start {
                last.0.end = span.end;
                return;
            }
        }
        let Some(piece) = checked(self.pieces.len()) else {
            self.bytes = usize::MAX;
            return;
        };
        self.pieces.push((span, NONE));
        if node.text_last == NONE {
            node.text = piece;
        } else {
            self.pieces[node.text_last as usize].1 = piece;
        }
        node.text_last = piece;
    }

    /// The names of `node`'s children, each once.
    fn child_names(&self, node: &Node) -> impl Iterator<Item = &[u8]> {
        linked(node.first_child, |c| self.nodes[c as usize].next)
            .filter(|&c| self.nodes[c as usize].first == c)
            .map(|c| self.name(c))
    }

    /// The bytes charged so far.
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// Close the innermost element. `true` when that closes the record.
    pub fn close(&mut self) -> bool {
        self.open.pop();
        self.open.is_empty()
    }

    /// The record as one JSON object.
    pub fn write(&self, cfg: &XmlConfig, meta: &Meta<'_>, out: &mut Vec<u8>) {
        let mut w = Writer::new(self, cfg, meta.local_path);
        w.object(0, Some(meta), out);
    }

    /// The element as a value, not a record: a string or an object.
    pub fn write_value(&self, cfg: &XmlConfig, local_path: &str, out: &mut Vec<u8>) {
        let mut w = Writer::new(self, cfg, local_path);
        w.value(0, out);
    }

    /// The node at `path` of local names below the root, first match each step.
    fn find(&self, path: &[&str]) -> Option<u32> {
        let mut at = 0;
        for step in path {
            let mut child = self.nodes.get(at as usize)?.first_child;
            loop {
                if child == NONE {
                    return None;
                }
                let node = &self.nodes[child as usize];
                if &self.arena[node.local.start..node.local.end] == step.as_bytes() {
                    break;
                }
                child = node.next;
            }
            at = child;
        }
        Some(at)
    }

    /// The text at `path` as `cfg` writes it, `None` when no such element.
    pub fn text_at(&self, cfg: &XmlConfig, path: &[&str]) -> Option<String> {
        let at = self.find(path)?;
        let mut join = Vec::new();
        let text = self.element_text(cfg, at, &mut join);
        Some(String::from_utf8_lossy(text).into_owned())
    }

    /// The value at `path` as JSON, `None` when no such element.
    pub fn value_at(&self, cfg: &XmlConfig, path: &[&str]) -> Option<Vec<u8>> {
        let at = self.find(path)?;
        let mut out = Vec::new();
        Writer::new(self, cfg, "").value(at, &mut out);
        Some(out)
    }

    /// The text node `at` writes: trimmed, or as written under `trim_text:
    /// false`, where white space alone beside child elements is indentation
    /// and goes. Text cut by a child is joined in `join`.
    fn element_text<'a>(&'a self, cfg: &XmlConfig, at: u32, join: &'a mut Vec<u8>) -> &'a [u8] {
        let node = &self.nodes[at as usize];
        let raw: &[u8] = if node.text == NONE {
            b""
        } else {
            let (span, next) = self.pieces[node.text as usize];
            if next == NONE {
                &self.arena[span.start..span.end]
            } else {
                join.clear();
                let mut piece = node.text;
                while piece != NONE {
                    let (span, next) = self.pieces[piece as usize];
                    join.extend_from_slice(&self.arena[span.start..span.end]);
                    piece = next;
                }
                join
            }
        };
        if cfg.trim_text || (node.first_child != NONE && trim(raw).is_empty()) {
            trim(raw)
        } else {
            raw
        }
    }
}

/// One write of a tape.
struct Writer<'t> {
    tape: &'t Tape,
    cfg: &'t XmlConfig,
    /// The slash path of local names to the node being written, kept only
    /// where `single` can match it.
    path: Option<Vec<u8>>,
    /// Whether an attribute's key or the text's can be another key's name.
    clash: bool,
}

/// Whether an XML name can start as `key` does.
pub(super) fn named(key: &str) -> bool {
    let first = key.as_bytes().first();
    first.is_some_and(|&b| b.is_ascii_alphabetic() || matches!(b, b'_' | b':') || !b.is_ascii())
}

impl<'t> Writer<'t> {
    fn new(tape: &'t Tape, cfg: &'t XmlConfig, local_path: &str) -> Self {
        let path = (cfg.arrays == Arrays::Always && !cfg.single.is_empty())
            .then(|| local_path.as_bytes().to_vec());
        let clash = named(&cfg.attr_prefix)
            || named(&cfg.text_key)
            || cfg.text_key.starts_with(&cfg.attr_prefix);
        Self {
            tape,
            cfg,
            path,
            clash,
        }
    }

    fn value(&mut self, at: u32, out: &mut Vec<u8>) {
        let node = &self.tape.nodes[at as usize];
        if node.attrs.0 == node.attrs.1 && node.first_child == NONE {
            let mut join = Vec::new();
            string(out, self.tape.element_text(self.cfg, at, &mut join));
        } else {
            self.object(at, None, out);
        }
    }

    /// Whether two keys of the object at `at` are the same, `meta` being its
    /// metadata key.
    fn clashes(&self, at: u32, text: &[u8], meta: Option<&str>) -> bool {
        let (tape, cfg) = (self.tape, self.cfg);
        let node = &tape.nodes[at as usize];
        let attrs = &tape.attrs[node.attrs.0 as usize..node.attrs.1 as usize];
        let text_key = (!text.is_empty()).then_some(cfg.text_key.as_str());
        let attr = |key: &[u8]| {
            key.strip_prefix(cfg.attr_prefix.as_bytes())
                .is_some_and(|name| {
                    attrs
                        .iter()
                        .any(|(k, _)| &tape.arena[k.start..k.end] == name)
                })
        };
        let set = || meta.into_iter().chain(text_key).map(str::as_bytes);
        (meta.is_some() && meta == text_key)
            || set().any(attr)
            || tape
                .child_names(node)
                .any(|name| attr(name) || set().any(|key| key == name))
    }

    /// The name each key of the object is written under, in order, where two
    /// are the same: the metadata key keeps its own, then the first written
    /// does, and any other takes the fewest `_` before it that no key has.
    #[cold]
    fn names(&self, at: u32, text: &[u8], meta: Option<&str>) -> Vec<Vec<u8>> {
        let (tape, cfg) = (self.tape, self.cfg);
        let node = &tape.nodes[at as usize];
        let attrs = &tape.attrs[node.attrs.0 as usize..node.attrs.1 as usize];
        let mut names: Vec<Vec<u8>> = attrs
            .iter()
            .filter(|(k, _)| k.start < k.end)
            .map(|(k, _)| [cfg.attr_prefix.as_bytes(), &tape.arena[k.start..k.end]].concat())
            .chain(tape.child_names(node).map(<[u8]>::to_vec))
            .chain((!text.is_empty()).then(|| cfg.text_key.clone().into_bytes()))
            .collect();
        let mut kept: HashSet<Vec<u8>> = meta.map(|m| m.as_bytes().to_vec()).into_iter().collect();
        let mut taken: HashSet<Vec<u8>> = names.iter().chain(&kept).cloned().collect();
        for name in &mut names {
            if !kept.insert(name.clone()) {
                while !taken.insert(name.clone()) {
                    name.insert(0, b'_');
                }
            }
        }
        names
    }

    fn object(&mut self, at: u32, meta: Option<&Meta<'_>>, out: &mut Vec<u8>) {
        let (tape, cfg) = (self.tape, self.cfg);
        let node = &tape.nodes[at as usize];
        let mut join = Vec::new();
        let text = tape.element_text(cfg, at, &mut join);
        let meta_key = meta.and(cfg.meta_key.as_deref());
        // Two keys of one name stay apart, so a reader that keeps one value a
        // key loses neither.
        let mut names = ((self.clash || meta_key.is_some()) && self.clashes(at, text, meta_key))
            .then(|| self.names(at, text, meta_key).into_iter());
        let mut first = true;
        let mut key = |out: &mut Vec<u8>, prefix: &[u8], name: &[u8]| {
            if !first {
                out.push(b',');
            }
            first = false;
            match names.as_mut().and_then(Iterator::next) {
                Some(name) => string(out, &name),
                None => string2(out, prefix, name),
            }
            out.push(b':');
        };
        out.push(b'{');
        let mut value = 0;
        for (k, v) in &tape.attrs[node.attrs.0 as usize..node.attrs.1 as usize] {
            if k.start == k.end {
                // One more value of the key before it, as a list.
                if out.pop_if(|b| *b == b']').is_none() {
                    out.insert(value, b'[');
                }
                out.push(b',');
                string(out, &tape.arena[v.start..v.end]);
                out.push(b']');
                continue;
            }
            key(out, cfg.attr_prefix.as_bytes(), &tape.arena[k.start..k.end]);
            value = out.len();
            string(out, &tape.arena[v.start..v.end]);
        }
        let mut child = node.first_child;
        while child != NONE {
            let one = &tape.nodes[child as usize];
            if one.first == child {
                key(out, b"", tape.name(child));
                self.group(child, out);
            }
            child = one.next;
        }
        if !text.is_empty() {
            key(out, b"", cfg.text_key.as_bytes());
            string(out, text);
        }
        if let (Some(meta), Some(name)) = (meta, cfg.meta_key.as_deref()) {
            if !first {
                out.push(b',');
            }
            string(out, name.as_bytes());
            out.extend_from_slice(b":{\"element\":");
            string(out, meta.element.as_bytes());
            out.extend_from_slice(b",\"path\":");
            string(out, meta.path.as_bytes());
            out.extend_from_slice(b",\"index\":");
            let _ = write!(out, "{}", meta.index);
            if let Some(context) = meta.context {
                out.extend_from_slice(b",\"context\":");
                out.extend_from_slice(context);
            }
            if let Some(soap) = meta.soap {
                out.extend_from_slice(b",\"soap\":");
                out.extend_from_slice(soap);
            }
            out.push(b'}');
        }
        out.push(b'}');
    }

    /// The children of `first`'s name: a list, or its one value.
    fn group(&mut self, first: u32, out: &mut Vec<u8>) {
        let tape = self.tape;
        let node = &tape.nodes[first as usize];
        let len = self.path.as_ref().map_or(0, Vec::len);
        let single = self.path.as_mut().is_some_and(|path| {
            path.push(b'/');
            path.extend_from_slice(&tape.arena[node.local.start..node.local.end]);
            self.cfg
                .single
                .iter()
                .any(|s| s.as_bytes() == path.as_slice())
        });
        let as_array = node.again != NONE || (self.cfg.arrays == Arrays::Always && !single);
        if as_array {
            out.push(b'[');
            let mut each = first;
            while each != NONE {
                if each != first {
                    out.push(b',');
                }
                self.value(each, out);
                each = tape.nodes[each as usize].again;
            }
            out.push(b']');
        } else {
            self.value(first, out);
        }
        if let Some(path) = &mut self.path {
            path.truncate(len);
        }
    }
}

/// `s` without XML white space at either end.
fn trim(s: &[u8]) -> &[u8] {
    let start = skip_space(s, 0);
    let end = s.iter().rposition(|&b| !json_space(b));
    &s[start..end.map_or(start, |i| i + 1)]
}

fn escaped(out: &mut Vec<u8>, s: &[u8]) {
    push_escaped(out, s, Spelling::Hex);
}

/// `s` as a JSON string.
pub(super) fn string(out: &mut Vec<u8>, s: &[u8]) {
    push_quoted(out, s, Spelling::Hex);
}

/// `a` then `b` as one JSON string.
fn string2(out: &mut Vec<u8>, a: &[u8], b: &[u8]) {
    out.push(b'"');
    escaped(out, a);
    escaped(out, b);
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::{NONE, Tape};

    #[test]
    fn an_id_past_u32_charges_every_byte() {
        let mut tape = Tape::default();
        assert_eq!(tape.id(7), Some(7));
        assert_eq!(tape.bytes(), 0);
        assert_eq!(tape.id(NONE as usize), None);
        assert_eq!(tape.bytes(), usize::MAX);
    }
}
