// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/tree.rs
// Purpose:   A record's names indexed by key path in one pass, and the JSON written over them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`NameTree`]: each key path the names spell is one node, made by the first
//! name that reaches it, so a node's children come in first-written order. A
//! node scans its first [`SCAN`] children for a key, past a 64-bit mask of
//! their bits. Past that one table of `(parent, key)` finds the child with one
//! hash. A record is grouped once and not again at each level.
//!
//! A key borrows the field name it came from, and only a quoted key is
//! copied. The nodes and the table are kept on the thread between writes, so
//! a write of a record whose shape the thread has seen allocates nothing.

use std::borrow::Cow;
use std::cell::Cell;
use std::hash::BuildHasher as _;

use hashbrown::HashTable;
use hashbrown::hash_table::Entry;

use crate::sub::core::siblings::{bit, linked};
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

/// How many children a node scans for a key before they go in the table.
const SCAN: u32 = 16;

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
struct Node<'f> {
    key: Cow<'f, str>,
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
    /// The bits of its children's keys, and how many children it has.
    bits: u64,
    children: u32,
}

impl<'f> Node<'f> {
    const fn new(key: Cow<'f, str>, parent: u32, born: u32, at: u32) -> Self {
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
            bits: 0,
            children: 0,
        }
    }
}

/// A tree's buffers, cleared and kept between writes.
#[derive(Default)]
struct Scratch {
    /// Empty between writes: only its room is kept.
    nodes: Vec<Node<'static>>,
    /// Each field's next field under the same node, sized when a node first
    /// holds two.
    same: Vec<u32>,
    /// The nodes of the name before, each with that name's bytes through its key.
    open: Vec<(u32, usize)>,
    /// The first element of each `(parent, key)` below a parent past [`SCAN`].
    table: HashTable<u32>,
    hasher: ahash::RandomState,
}

/// The nodes, fields and table entries a thread keeps room for between
/// writes, so one large record doesn't hold its size on the thread.
const RETAINED_ENTRIES: usize = 2048;

impl Scratch {
    /// Empty, with room kept for a record of ordinary size only.
    fn trim(&mut self) {
        self.nodes.clear();
        self.nodes.shrink_to(RETAINED_ENTRIES);
        self.same.clear();
        self.same.shrink_to(RETAINED_ENTRIES);
        self.open.clear();
        self.open.shrink_to(RETAINED_ENTRIES);
        self.table.clear();
        // An empty table rehashes nothing as it shrinks.
        self.table.shrink_to(RETAINED_ENTRIES, |_| 0);
    }
}

/// The entries the thread's kept buffers have room for, the largest of them.
#[cfg(test)]
pub(super) fn spare_room() -> usize {
    SPARE.with(|spare| {
        let s = spare.take().unwrap_or_default();
        let room = [
            s.nodes.capacity(),
            s.same.capacity(),
            s.open.capacity(),
            s.table.capacity(),
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        spare.set(Some(s));
        room
    })
}

/// An empty `Vec` of another borrow's lifetime on the same allocation.
#[allow(
    clippy::unnecessary_filter_map,
    reason = "the item's lifetime changes, which filter can't do"
)]
fn recycle<'b>(mut nodes: Vec<Node<'_>>) -> Vec<Node<'b>> {
    nodes.clear();
    // An empty source collects in place: the allocation moves across.
    nodes.into_iter().filter_map(|_| None).collect()
}

/// A record's names indexed by key path, node 0 the root.
pub(super) struct NameTree<'f> {
    nodes: Vec<Node<'f>>,
    s: Scratch,
}

impl Drop for NameTree<'_> {
    fn drop(&mut self) {
        let mut s = std::mem::take(&mut self.s);
        s.nodes = recycle(std::mem::take(&mut self.nodes));
        s.trim();
        // During thread teardown the buffers are dropped instead.
        let _ = SPARE.try_with(|spare| spare.set(Some(s)));
    }
}

/// `n` as a node or field id, `Malformed` past what a `u32` holds.
fn id(n: usize) -> Result<u32, FieldsJsonError> {
    u32::try_from(n)
        .ok()
        .filter(|&n| n != NONE)
        .ok_or(FieldsJsonError::Read(Miss::Malformed))
}

impl<'f> NameTree<'f> {
    /// The first element of `key` below `parent`.
    fn first(&self, parent: u32, key: &str) -> Option<u32> {
        #[cfg(test)]
        LOOKUPS.with(|n| n.set(n.get() + 1));
        let nodes = &self.nodes;
        let up = &nodes[parent as usize];
        if up.children > SCAN {
            let hash = self.s.hasher.hash_one((parent, key));
            return self
                .s
                .table
                .find(hash, |&at| {
                    let node = &nodes[at as usize];
                    node.parent == parent && node.key == key
                })
                .copied();
        }
        if up.bits & bit(key.as_bytes()) == 0 {
            return None;
        }
        linked(up.first_child, |c| nodes[c as usize].next).find(|&c| nodes[c as usize].key == key)
    }

    /// The node of `key` below `parent`, made by field `born` if it is new.
    fn child(&mut self, parent: u32, key: Cow<'f, str>, born: u32) -> Result<u32, FieldsJsonError> {
        #[cfg(test)]
        LOOKUPS.with(|n| n.set(n.get() + 1));
        let at = id(self.nodes.len())?;
        let Self { nodes, s } = self;
        let up = &nodes[parent as usize];
        let hashed = up.children > SCAN;
        if hashed {
            let entry = s.table.entry(
                s.hasher.hash_one((parent, &*key)),
                |&c| {
                    let node = &nodes[c as usize];
                    node.parent == parent && node.key == key
                },
                |&c| {
                    let node = &nodes[c as usize];
                    s.hasher.hash_one((node.parent, &*node.key))
                },
            );
            match entry {
                Entry::Occupied(first) => return Ok(nodes[*first.get() as usize].last_again),
                Entry::Vacant(vacant) => {
                    vacant.insert(at);
                }
            }
        } else {
            let b = bit(key.as_bytes());
            if up.bits & b != 0
                && let Some(first) = linked(up.first_child, |c| nodes[c as usize].next)
                    .find(|&c| nodes[c as usize].key == key)
            {
                return Ok(nodes[first as usize].last_again);
            }
            nodes[parent as usize].bits |= b;
        }
        nodes.push(Node::new(key, parent, born, at));
        let up = &mut nodes[parent as usize];
        up.children += 1;
        let last = std::mem::replace(&mut up.last_child, at);
        if last == NONE {
            up.first_child = at;
        } else {
            nodes[last as usize].next = at;
        }
        if !hashed && nodes[parent as usize].children > SCAN {
            to_table(nodes, s, parent);
        }
        Ok(at)
    }

    /// Starts another element of the name `repeated`, made by field `born`,
    /// so that name's later keys land in it. `false` when the tree holds no
    /// such name yet. Where `repeated` is plain keys between dots, `open`
    /// becomes its path, the new element last.
    fn again(&mut self, repeated: &str, born: u32) -> Result<bool, FieldsJsonError> {
        let plain = memchr::memchr(b'[', repeated.as_bytes()).is_none();
        self.s.open.clear();
        let (mut at, mut first, mut end) = (0, 0, 0);
        for key in keys(repeated) {
            let Some(found) = self.first(at, &key) else {
                self.s.open.clear();
                return Ok(false);
            };
            first = found;
            at = self.nodes[found as usize].last_again;
            end += key.len() + usize::from(end > 0);
            self.s.open.push((at, end));
        }
        let next = id(self.nodes.len())?;
        let node = &self.nodes[at as usize];
        let element = Node::new(node.key.clone(), node.parent, born, next);
        self.nodes.push(element);
        self.nodes[at as usize].again = next;
        self.nodes[first as usize].last_again = next;
        if plain {
            if let Some(last) = self.s.open.last_mut() {
                last.0 = next;
            }
        } else {
            self.s.open.clear();
        }
        Ok(true)
    }

    /// The tree of `names`: each a field's position and its name below the
    /// root, or `None` for a field at the root. `fields` is how many fields the
    /// record holds, and `nodes` how many nodes to make room for. `repeat(k)`
    /// is the `k`th repeat: it starts another element of its name before the
    /// field it names, where that field is under the name.
    pub(super) fn new(
        fields: usize,
        nodes: usize,
        names: impl Iterator<Item = (usize, Option<&'f str>)>,
        repeat: impl Fn(usize) -> Option<(usize, &'f str)>,
    ) -> Result<Self, FieldsJsonError> {
        let mut s = SPARE
            .try_with(Cell::take)
            .ok()
            .flatten()
            .unwrap_or_default();
        let mut tree = Self {
            nodes: recycle(std::mem::take(&mut s.nodes)),
            s,
        };
        tree.nodes.reserve(nodes + 1);
        tree.nodes.push(Node::new(Cow::Borrowed(""), NONE, 0, 0));
        let mut prev: &[u8] = &[];
        let mut k = 0;
        let mut next = repeat(0);
        for (i, name) in names {
            while let Some((at, repeated)) = next
                && at <= i
            {
                k += 1;
                next = repeat(k);
                if name.is_some_and(|name| within(name, repeated))
                    && tree.again(repeated, id(i)?)?
                {
                    prev = repeated.as_bytes();
                }
            }
            let i = id(i)?;
            let Some(name) = name else {
                attach(&mut tree.nodes, &mut tree.s.same, 0, i, fields);
                continue;
            };
            let bytes = name.as_bytes();
            let (mut at, mut start) = (0, 0);
            while let Some(&(node, end)) = tree.s.open.last() {
                if bytes.get(end) == Some(&b'.') && bytes[..end] == prev[..end] {
                    at = node;
                    start = end + 1;
                    break;
                }
                tree.s.open.pop();
            }
            let mut depth = tree.s.open.len();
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
                    at = tree.child(at, Cow::Borrowed(&name[start..end]), i)?;
                    depth += 1;
                    tree.s.open.push((at, end));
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
                    at = tree.child(at, key, i)?;
                    depth += 1;
                }
            }
            if whole {
                attach(&mut tree.nodes, &mut tree.s.same, at, i, fields);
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
        let mut child = self.nodes[at as usize].first_child;
        while child != NONE {
            let node = &self.nodes[child as usize];
            let key = &*node.key;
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
            each = self.nodes[each as usize].again;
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
        let node = &self.nodes[at as usize];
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
        let mut next = self.nodes[at as usize].field;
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
fn attach(nodes: &mut [Node<'_>], same: &mut Vec<u32>, at: u32, i: u32, fields: usize) {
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

/// Files every child of `parent` in the table, once it has more than [`SCAN`].
#[cold]
#[inline(never)]
fn to_table(nodes: &[Node<'_>], s: &mut Scratch, parent: u32) {
    let rehash = |&c: &u32| {
        let node = &nodes[c as usize];
        s.hasher.hash_one((node.parent, &*node.key))
    };
    for c in linked(nodes[parent as usize].first_child, |c| {
        nodes[c as usize].next
    }) {
        let hash = s.hasher.hash_one((parent, &*nodes[c as usize].key));
        s.table.insert_unique(hash, c, rehash);
    }
}
