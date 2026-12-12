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
//! it opens, so the write needs no map: one 64-bit mask of name bits answers
//! most children with no compare, the sibling before answers a run of one
//! name, and past [`WIDE`] names a table does.
//!
//! Each element, attribute and run of text is charged as it arrives, so a
//! caller can hold the tape to a byte budget: an element costs [`NODE_BYTES`]
//! on top of its name, attributes and text.

use std::hash::BuildHasher as _;
use std::io::Write as _;

use hashbrown::HashTable;

use crate::sub::core::escape::{Spelling, push_escaped};

use super::{Arrays, XmlConfig};

/// What an element is charged beyond its strings.
const NODE_BYTES: usize = 128;

/// What an attribute is charged beyond its name and value.
const ATTRIBUTE_BYTES: usize = 48;

/// No node, piece or attribute.
const NONE: u32 = u32::MAX;

/// How many child names an element looks through one by one before they go
/// in the table, so an element with many children costs linear work.
const WIDE: u32 = 16;

/// Bytes of the arena.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Span {
    start: usize,
    end: usize,
}

impl Span {
    const fn len(self) -> usize {
        self.end - self.start
    }
}

#[derive(Debug, Clone)]
struct Node {
    /// The name as the namespace mode writes it.
    name: Span,
    /// The local name, for `single` paths.
    local: Span,
    parent: u32,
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
    /// A bit for each child name, from [`bit`].
    bits: u64,
    /// How many child names it has.
    names: u32,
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
    /// The first child of each name below an element past [`WIDE`] names.
    wide: HashTable<u32>,
    hasher: Option<ahash::RandomState>,
    /// The bytes charged, as the elements and text arrived.
    bytes: usize,
}

/// One bit of 64 for `name`, from its length and end bytes.
fn bit(name: &[u8]) -> u64 {
    let first = u64::from(name.first().copied().unwrap_or(0));
    let last = u64::from(name.last().copied().unwrap_or(0));
    let mixed =
        ((name.len() as u64) ^ (first << 8) ^ (last << 16)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    1 << (mixed >> 58)
}

/// `n` as a node, piece or attribute id. The tape is bounded by the record cap
/// long before this.
fn id(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(NONE)
}

impl Tape {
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

    /// Whether nothing has opened since the last clear.
    pub const fn is_empty(&self) -> bool {
        self.nodes.is_empty()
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
        self.bytes += NODE_BYTES + name.len() + local.len();
        let name_span = self.push(name);
        let local_span = if name.ends_with(local) {
            Span {
                start: name_span.end - local.len(),
                end: name_span.end,
            }
        } else {
            self.push(local)
        };
        let at = id(self.nodes.len());
        let parent = self.open.last().copied().unwrap_or(NONE);
        let attrs = id(self.attrs.len());
        self.nodes.push(Node {
            name: name_span,
            local: local_span,
            parent,
            attrs: (attrs, attrs),
            text: NONE,
            text_last: NONE,
            first_child: NONE,
            last_child: NONE,
            next: NONE,
            first: at,
            again: NONE,
            last_again: at,
            bits: 0,
            names: 0,
        });
        if parent != NONE {
            self.link(parent, at);
        }
        self.open.push(at);
    }

    /// Link `at` as the last child of `parent`, after the first sibling of
    /// its name when it has one.
    fn link(&mut self, parent: u32, at: u32) {
        let mask = bit(self.name(at));
        let first = if self.nodes[parent as usize].bits & mask == 0 {
            None
        } else {
            self.first_named(parent, at)
        };
        if let Some(first) = first {
            let last = std::mem::replace(&mut self.nodes[first as usize].last_again, at);
            self.nodes[last as usize].again = at;
            self.nodes[at as usize].first = first;
        } else {
            let up = &mut self.nodes[parent as usize];
            up.bits |= mask;
            up.names += 1;
            if up.names > WIDE {
                self.widen(parent, at);
            }
        }
        let up = &mut self.nodes[parent as usize];
        let last = std::mem::replace(&mut up.last_child, at);
        if last == NONE {
            up.first_child = at;
        } else {
            self.nodes[last as usize].next = at;
        }
    }

    /// The first child of `parent` with the name of `at`, which isn't linked yet.
    fn first_named(&self, parent: u32, at: u32) -> Option<u32> {
        let up = &self.nodes[parent as usize];
        if up.last_child != NONE {
            let first = self.nodes[up.last_child as usize].first;
            if self.name(first) == self.name(at) {
                return Some(first);
            }
        }
        if up.names > WIDE {
            return self.first_wide(parent, at);
        }
        let mut child = up.first_child;
        while child != NONE {
            let node = &self.nodes[child as usize];
            if node.first == child && self.name(child) == self.name(at) {
                return Some(child);
            }
            child = node.next;
        }
        None
    }

    fn hash(&self, parent: u32, name: &[u8]) -> u64 {
        self.hasher
            .as_ref()
            .map_or(0, |hasher| hasher.hash_one((parent, name)))
    }

    /// [`Tape::first_named`] for an element past [`WIDE`] names.
    #[cold]
    fn first_wide(&self, parent: u32, at: u32) -> Option<u32> {
        let name = self.name(at);
        let (nodes, arena) = (&self.nodes, &self.arena);
        self.wide
            .find(self.hash(parent, name), |&first| {
                let node = &nodes[first as usize];
                node.parent == parent && &arena[node.name.start..node.name.end] == name
            })
            .copied()
    }

    /// Put `at`, a new name of `parent`, in the table, and every name before it
    /// the first time `parent` passes [`WIDE`].
    #[cold]
    fn widen(&mut self, parent: u32, at: u32) {
        let hasher = self
            .hasher
            .get_or_insert_with(ahash::RandomState::new)
            .clone();
        let (nodes, arena) = (&self.nodes, &self.arena);
        let rehash = |&first: &u32| {
            let node = &nodes[first as usize];
            hasher.hash_one((node.parent, &arena[node.name.start..node.name.end]))
        };
        let mut add = |first: u32| {
            let hash = rehash(&first);
            self.wide.insert_unique(hash, first, rehash);
        };
        if nodes[parent as usize].names == WIDE + 1 {
            let mut child = nodes[parent as usize].first_child;
            while child != NONE {
                if nodes[child as usize].first == child {
                    add(child);
                }
                child = nodes[child as usize].next;
            }
        }
        add(at);
    }

    /// An attribute of the element opened last, before any child or text.
    pub fn attr(&mut self, key: &[u8], value: &[u8]) {
        self.bytes += ATTRIBUTE_BYTES + key.len() + value.len();
        let key = self.push(key);
        let value = self.push(value);
        self.attrs.push((key, value));
        if let Some(node) = self.nodes.last_mut() {
            node.attrs.1 = id(self.attrs.len());
        }
    }

    /// Text, CDATA or a resolved reference inside the innermost open element.
    pub fn text(&mut self, s: &[u8]) {
        let Some(&top) = self.open.last() else {
            return;
        };
        self.bytes += s.len();
        let span = self.push(s);
        let node = &mut self.nodes[top as usize];
        if node.text_last != NONE {
            let last = &mut self.pieces[node.text_last as usize];
            if last.0.end == span.start {
                last.0.end = span.end;
                return;
            }
        }
        let piece = id(self.pieces.len());
        self.pieces.push((span, NONE));
        if node.text_last == NONE {
            node.text = piece;
        } else {
            self.pieces[node.text_last as usize].1 = piece;
        }
        node.text_last = piece;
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

/// The record's key for its metadata, and what another key of that name is
/// written as instead.
struct Renamed<'a> {
    taken: &'a str,
    to: String,
}

/// One write of a tape.
struct Writer<'t> {
    tape: &'t Tape,
    cfg: &'t XmlConfig,
    /// The slash path of local names to the node being written, kept only
    /// where `single` can match it.
    path: Option<Vec<u8>>,
}

impl<'t> Writer<'t> {
    fn new(tape: &'t Tape, cfg: &'t XmlConfig, local_path: &str) -> Self {
        let path = (cfg.arrays == Arrays::Always && !cfg.single.is_empty())
            .then(|| local_path.as_bytes().to_vec());
        Self { tape, cfg, path }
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

    /// Whether `key` is one of the object's keys.
    fn holds(&self, at: u32, text: &[u8], key: &str) -> bool {
        let (tape, cfg) = (self.tape, self.cfg);
        let node = &tape.nodes[at as usize];
        let attr = key
            .strip_prefix(cfg.attr_prefix.as_str())
            .is_some_and(|name| {
                tape.attrs[node.attrs.0 as usize..node.attrs.1 as usize]
                    .iter()
                    .any(|(k, _)| &tape.arena[k.start..k.end] == name.as_bytes())
            });
        attr || (!text.is_empty() && cfg.text_key == key) || {
            let mut child = node.first_child;
            let mut found = false;
            while child != NONE && !found {
                found =
                    tape.nodes[child as usize].first == child && tape.name(child) == key.as_bytes();
                child = tape.nodes[child as usize].next;
            }
            found
        }
    }

    /// The name the record's metadata key `taken` moves another key to: the
    /// name with the fewest `_` before it that no other key of the object uses.
    #[cold]
    fn rename(&self, at: u32, text: &[u8], taken: &str) -> String {
        // One more name than the object has keys always leaves one free.
        let node = &self.tape.nodes[at as usize];
        let keys = (node.attrs.1 - node.attrs.0 + node.names) as usize + 1;
        (1..=keys + 1)
            .map(|n| format!("{}{taken}", "_".repeat(n)))
            .find(|candidate| !self.holds(at, text, candidate))
            .unwrap_or_default()
    }

    fn object(&mut self, at: u32, meta: Option<&Meta<'_>>, out: &mut Vec<u8>) {
        let (tape, cfg) = (self.tape, self.cfg);
        let node = &tape.nodes[at as usize];
        let mut join = Vec::new();
        let text = tape.element_text(cfg, at, &mut join);
        // An attribute, element or text key of the record's metadata key's name
        // is written under another name, so the two stay apart under a reader
        // that keeps one value a key.
        let renamed = meta
            .and(cfg.meta_key.as_deref())
            .filter(|taken| self.holds(at, text, taken))
            .map(|taken| Renamed {
                taken,
                to: self.rename(at, text, taken),
            });
        let mut first = true;
        let mut key = |out: &mut Vec<u8>, prefix: &[u8], name: &[u8]| {
            if !first {
                out.push(b',');
            }
            first = false;
            match &renamed {
                Some(r)
                    if r.taken.len() == prefix.len() + name.len()
                        && r.taken.as_bytes().starts_with(prefix)
                        && r.taken.as_bytes().ends_with(name) =>
                {
                    string(out, r.to.as_bytes());
                }
                _ => string2(out, prefix, name),
            }
            out.push(b':');
        };
        out.push(b'{');
        for (k, v) in &tape.attrs[node.attrs.0 as usize..node.attrs.1 as usize] {
            key(out, cfg.attr_prefix.as_bytes(), &tape.arena[k.start..k.end]);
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
    let blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let start = s.iter().position(|b| !blank(b)).unwrap_or(s.len());
    let end = s.iter().rposition(|b| !blank(b)).map_or(start, |i| i + 1);
    &s[start..end]
}

fn escaped(out: &mut Vec<u8>, s: &[u8]) {
    push_escaped(out, s, Spelling::Hex);
}

/// `s` as a JSON string.
pub(super) fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.reserve(s.len() + 2);
    out.push(b'"');
    escaped(out, s);
    out.push(b'"');
}

/// `a` then `b` as one JSON string.
fn string2(out: &mut Vec<u8>, a: &[u8], b: &[u8]) {
    out.push(b'"');
    escaped(out, a);
    escaped(out, b);
    out.push(b'"');
}
