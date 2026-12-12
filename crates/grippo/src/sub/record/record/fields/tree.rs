// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/tree.rs
// Purpose:   A record's names indexed by key path in one pass, and the JSON written over them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`NameTree`]: each key path the names spell is one node, made by the first
//! name that reaches it, so a node's children come in first-written order. One
//! table of `(parent, key)` finds a node for every name with one hash, so a
//! record is grouped once and not again at each level.
//!
//! The nodes, their keys and the table are kept on the thread between writes,
//! so a write of a record whose shape the thread has seen allocates nothing.

use std::cell::Cell;
use std::hash::{BuildHasher as _, Hasher as _};

use hashbrown::HashTable;
use hashbrown::hash_table::Entry;

use crate::sub::parser::parse::fields::within;

use super::{
    Fields, FieldsJsonError, Form, MAX_NESTING, Miss, TEXT_KEY, keys, separate, value,
    write_string, write_text, write_value,
};

/// No node, and no field.
const NONE: u32 = u32::MAX;

/// How many keys deep a node may sit. A write stops with `TooDeep` at a node
/// this deep, so a longer name adds no node past it.
const MAX_KEYS: usize = MAX_NESTING + 1;

#[cfg(test)]
thread_local! {
    /// Sibling lookups on this thread, so a test can bound a build's work.
    pub(super) static LOOKUPS: Cell<usize> = const { Cell::new(0) };
}

thread_local! {
    /// The last tree's buffers, for the next write on this thread.
    static SPARE: Cell<Option<Scratch>> = const { Cell::new(None) };
}

/// One key below its parent.
#[derive(Clone, Copy)]
struct Node {
    /// The key's bytes in the tree's `keys`.
    key: (u32, u32),
    parent: u32,
    /// The parent's next child, in first-written order.
    next: u32,
    first_child: u32,
    last_child: u32,
    /// The first and last field written under exactly this path.
    field: u32,
    last_field: u32,
    /// The field that made the node, which places a `#text` value among its siblings.
    born: u32,
    /// The next element of this name below the same parent, after a repeat.
    again: u32,
    /// On the first element of a name, its last.
    last_again: u32,
}

impl Node {
    const fn new(key: (u32, u32), parent: u32, born: u32, at: u32) -> Self {
        Self {
            key,
            parent,
            next: NONE,
            first_child: NONE,
            last_child: NONE,
            field: NONE,
            last_field: NONE,
            born,
            again: NONE,
            last_again: at,
        }
    }
}

/// A tree's buffers, cleared and kept between writes.
#[derive(Default)]
struct Scratch {
    nodes: Vec<Node>,
    /// Every node's key, back to back.
    keys: String,
    /// Each field's next field under the same node, sized when a node first
    /// holds two.
    same: Vec<u32>,
    /// The nodes of the name before, each with that name's bytes through its key.
    open: Vec<(u32, usize)>,
    /// The first element of each `(parent, key)`.
    table: HashTable<u32>,
    hasher: ahash::RandomState,
}

/// The hash `(parent, key)` is kept under.
fn hash(hasher: &ahash::RandomState, parent: u32, key: &[u8]) -> u64 {
    let mut h = hasher.build_hasher();
    h.write_u32(parent);
    h.write(key);
    h.finish()
}

impl Scratch {
    fn clear(&mut self) {
        self.nodes.clear();
        self.keys.clear();
        self.same.clear();
        self.open.clear();
        self.table.clear();
    }

    fn key(&self, at: u32) -> &str {
        let (start, end) = self.nodes[at as usize].key;
        &self.keys[start as usize..end as usize]
    }

    /// The first element of `key` below `parent`.
    fn first(&self, parent: u32, key: &str) -> Option<u32> {
        #[cfg(test)]
        LOOKUPS.with(|n| n.set(n.get() + 1));
        let (nodes, keys) = (&self.nodes, self.keys.as_bytes());
        let key = key.as_bytes();
        self.table
            .find(hash(&self.hasher, parent, key), |&at| {
                let node = &nodes[at as usize];
                node.parent == parent && &keys[node.key.0 as usize..node.key.1 as usize] == key
            })
            .copied()
    }

    /// The node of `key` below `parent`, made by field `born` if it is new.
    fn child(&mut self, parent: u32, key: &str, born: u32) -> Result<u32, FieldsJsonError> {
        #[cfg(test)]
        LOOKUPS.with(|n| n.set(n.get() + 1));
        let at = id(self.nodes.len())?;
        let Self {
            nodes,
            keys,
            table,
            hasher,
            ..
        } = self;
        let bytes = key.as_bytes();
        let entry = {
            let (nodes, held) = (&*nodes, keys.as_bytes());
            let key_of = |at: u32| {
                let node = &nodes[at as usize];
                (node.parent, &held[node.key.0 as usize..node.key.1 as usize])
            };
            table.entry(
                hash(hasher, parent, bytes),
                |&at| key_of(at) == (parent, bytes),
                |&at| {
                    let (up, key) = key_of(at);
                    hash(hasher, up, key)
                },
            )
        };
        let vacant = match entry {
            Entry::Occupied(first) => return Ok(nodes[*first.get() as usize].last_again),
            Entry::Vacant(vacant) => vacant,
        };
        let start = id(keys.len())?;
        vacant.insert(at);
        keys.push_str(key);
        let span = (start, id(keys.len())?);
        nodes.push(Node::new(span, parent, born, at));
        let up = &mut nodes[parent as usize];
        let last = std::mem::replace(&mut up.last_child, at);
        if last == NONE {
            up.first_child = at;
        } else {
            nodes[last as usize].next = at;
        }
        Ok(at)
    }

    /// Starts another element of the name `repeated`, made by field `born`,
    /// so that name's later keys land in it. `false` when the tree holds no
    /// such name yet. Where `repeated` is plain keys between dots, `open`
    /// becomes its path, the new element last.
    fn again(&mut self, repeated: &str, born: u32) -> Result<bool, FieldsJsonError> {
        let plain = memchr::memchr(b'[', repeated.as_bytes()).is_none();
        self.open.clear();
        let (mut at, mut first, mut end) = (0, 0, 0);
        for key in keys(repeated) {
            let Some(found) = self.first(at, &key) else {
                self.open.clear();
                return Ok(false);
            };
            first = found;
            at = self.nodes[found as usize].last_again;
            end += key.len() + usize::from(end > 0);
            self.open.push((at, end));
        }
        let next = id(self.nodes.len())?;
        let node = self.nodes[at as usize];
        self.nodes
            .push(Node::new(node.key, node.parent, born, next));
        self.nodes[at as usize].again = next;
        self.nodes[first as usize].last_again = next;
        if plain {
            if let Some(last) = self.open.last_mut() {
                last.0 = next;
            }
        } else {
            self.open.clear();
        }
        Ok(true)
    }
}

/// A record's names indexed by key path, node 0 the root.
pub(super) struct NameTree {
    s: Scratch,
}

impl Drop for NameTree {
    fn drop(&mut self) {
        let s = std::mem::take(&mut self.s);
        SPARE.with(|spare| spare.set(Some(s)));
    }
}

/// `n` as a node or field id, `Malformed` past what a `u32` holds.
fn id(n: usize) -> Result<u32, FieldsJsonError> {
    u32::try_from(n)
        .ok()
        .filter(|&n| n != NONE)
        .ok_or(FieldsJsonError::Read(Miss::Malformed))
}

impl NameTree {
    /// The tree of `names`: each a field's position and its name below the
    /// root, or `None` for a field at the root. `fields` is how many fields the
    /// record holds, and `nodes` how many nodes to make room for. `repeat(k)`
    /// is the `k`th repeat: it starts another element of its name before the
    /// field it names, where that field is under the name.
    pub(super) fn new<'f>(
        fields: usize,
        nodes: usize,
        names: impl Iterator<Item = (usize, Option<&'f str>)>,
        repeat: impl Fn(usize) -> Option<(usize, &'f str)>,
    ) -> Result<Self, FieldsJsonError> {
        let mut s = SPARE.with(Cell::take).unwrap_or_default();
        s.clear();
        s.nodes.reserve(nodes + 1);
        s.nodes.push(Node::new((0, 0), NONE, 0, 0));
        let mut tree = Self { s };
        let s = &mut tree.s;
        let mut prev: &[u8] = &[];
        let mut k = 0;
        let mut next = repeat(0);
        for (i, name) in names {
            while let Some((at, repeated)) = next
                && at <= i
            {
                k += 1;
                next = repeat(k);
                if name.is_some_and(|name| within(name, repeated)) && s.again(repeated, id(i)?)? {
                    prev = repeated.as_bytes();
                }
            }
            let i = id(i)?;
            let Some(name) = name else {
                attach(&mut s.nodes, &mut s.same, 0, i, fields);
                continue;
            };
            let bytes = name.as_bytes();
            let (mut at, mut start) = (0, 0);
            while let Some(&(node, end)) = s.open.last() {
                if bytes.get(end) == Some(&b'.') && bytes[..end] == prev[..end] {
                    at = node;
                    start = end + 1;
                    break;
                }
                s.open.pop();
            }
            let mut depth = s.open.len();
            let mut whole = true;
            if memchr::memchr(b'[', &bytes[start..]).is_none() {
                // With no quoted part, a name's keys are its text between dots.
                loop {
                    if depth == MAX_KEYS {
                        whole = false;
                        break;
                    }
                    let end =
                        memchr::memchr(b'.', &bytes[start..]).map_or(bytes.len(), |j| start + j);
                    at = s.child(at, &name[start..end], i)?;
                    depth += 1;
                    s.open.push((at, end));
                    if end == bytes.len() {
                        break;
                    }
                    start = end + 1;
                }
            } else {
                for key in keys(&name[start..]) {
                    if depth == MAX_KEYS {
                        whole = false;
                        break;
                    }
                    at = s.child(at, &key, i)?;
                    depth += 1;
                }
            }
            if whole {
                attach(&mut s.nodes, &mut s.same, at, i, fields);
            }
            prev = bytes;
        }
        Ok(tree)
    }

    /// Appends the object of node `at`'s children, inside `depth` containers.
    /// The value of field `text`, where there is one, is a member of it under
    /// [`TEXT_KEY`], before the first child a later field made.
    pub(super) fn write_object(
        &self,
        fields: &Fields<'_>,
        at: u32,
        depth: usize,
        form: Form,
        text: Option<u32>,
        out: &mut String,
    ) -> Result<(), FieldsJsonError> {
        if depth > MAX_NESTING {
            return Err(FieldsJsonError::TooDeep);
        }
        let mut pending = text;
        let mut written = 0_usize;
        out.push('{');
        let mut child = self.s.nodes[at as usize].first_child;
        while child != NONE {
            let node = &self.s.nodes[child as usize];
            let key = self.s.key(child);
            if let Some(field) = text
                && key == TEXT_KEY
            {
                return Err(FieldsJsonError::Clash {
                    field: field as usize,
                });
            }
            if let Some(field) = pending.filter(|&field| field < node.born) {
                separate(&mut written, out);
                write_text(fields, field as usize, depth, form, out)?;
                pending = None;
            }
            separate(&mut written, out);
            write_string(key, out);
            out.push(':');
            if node.again == NONE {
                self.write_child(fields, child, depth + 1, form, out)?;
            } else {
                self.write_elements(fields, child, depth + 1, form, out)?;
            }
            child = node.next;
        }
        if let Some(field) = pending {
            separate(&mut written, out);
            write_text(fields, field as usize, depth, form, out)?;
        }
        out.push('}');
        Ok(())
    }

    /// Appends the elements of node `at`'s repeated name as a list inside
    /// `depth` containers, one member's value each.
    #[cold]
    #[inline(never)]
    fn write_elements(
        &self,
        fields: &Fields<'_>,
        at: u32,
        depth: usize,
        form: Form,
        out: &mut String,
    ) -> Result<(), FieldsJsonError> {
        let (mut each, mut written) = (at, 0_usize);
        out.push('[');
        while each != NONE {
            separate(&mut written, out);
            self.write_child(fields, each, depth + 1, form, out)?;
            each = self.s.nodes[each as usize].again;
        }
        out.push(']');
        Ok(())
    }

    /// Appends node `at` as a member's value, inside `depth` containers: its
    /// one value, a list of its values, or the object of its children. Where it
    /// has both, a record writes the value beside the children and a value
    /// leaves the children out.
    #[allow(
        clippy::inline_always,
        reason = "called from two places, it isn't inlined, which adds 3% to a small record's write_json"
    )]
    #[inline(always)]
    fn write_child(
        &self,
        fields: &Fields<'_>,
        at: u32,
        depth: usize,
        form: Form,
        out: &mut String,
    ) -> Result<(), FieldsJsonError> {
        if depth > MAX_NESTING {
            return Err(FieldsJsonError::TooDeep);
        }
        let node = &self.s.nodes[at as usize];
        let beside = matches!(form, Form::Record(_)) && node.first_child != NONE;
        match (node.field, node.field == node.last_field) {
            (NONE, _) => self.write_object(fields, at, depth, form, None, out),
            (field, true) if beside => self.write_object(fields, at, depth, form, Some(field), out),
            (field, true) => {
                write_value(value(fields, field as usize)?, depth, form.reading(), out)
            }
            (field, false) if beside => Err(FieldsJsonError::Clash {
                field: field as usize,
            }),
            (_, false) => self.write_list(fields, at, depth, form, out),
        }
    }

    /// Appends the values written under node `at`, in write order, as a list
    /// inside `depth` containers.
    pub(super) fn write_list(
        &self,
        fields: &Fields<'_>,
        at: u32,
        depth: usize,
        form: Form,
        out: &mut String,
    ) -> Result<(), FieldsJsonError> {
        let mut next = self.s.nodes[at as usize].field;
        let mut written = 0_usize;
        out.push('[');
        while next != NONE {
            separate(&mut written, out);
            write_value(
                value(fields, next as usize)?,
                depth + 1,
                form.reading(),
                out,
            )?;
            next = self.s.same.get(next as usize).copied().unwrap_or(NONE);
        }
        out.push(']');
        Ok(())
    }
}

/// Adds field `i` to node `at`, linked after the node's last field in `same`.
fn attach(nodes: &mut [Node], same: &mut Vec<u32>, at: u32, i: u32, fields: usize) {
    let node = &mut nodes[at as usize];
    if node.field == NONE {
        node.field = i;
    } else {
        if same.is_empty() {
            same.resize(fields, NONE);
        }
        same[node.last_field as usize] = i;
    }
    node.last_field = i;
}
