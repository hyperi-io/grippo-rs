// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/tree.rs
// Purpose:   A record's names indexed by key path in one pass, and the JSON written over them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`NameTree`]: each key path the names spell is one node, made by the first
//! name that reaches it, so a node's children come in first-written order. One
//! table of `(parent, key)` finds a node for every name, so a record is grouped
//! once and not again at each level.

use std::borrow::Cow;
use std::hash::BuildHasher as _;

use hashbrown::HashTable;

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
    /// Table lookups on this thread, so a test can bound a build's work.
    pub(super) static LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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
}

impl<'f> Node<'f> {
    const fn new(key: Cow<'f, str>, parent: u32, born: u32) -> Self {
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
        }
    }
}

/// A record's names indexed by key path, node 0 the root.
pub(super) struct NameTree<'f> {
    nodes: Vec<Node<'f>>,
    /// Each field's next field under the same node, sized when a node first
    /// holds two.
    same: Vec<u32>,
}

/// `n` as a node or field id, `Malformed` past what a `u32` holds.
fn id(n: usize) -> Result<u32, FieldsJsonError> {
    u32::try_from(n)
        .ok()
        .filter(|&n| n != NONE)
        .ok_or(FieldsJsonError::Read(Miss::Malformed))
}

/// The nodes and the table that finds them while the tree is built.
struct Build<'f> {
    nodes: Vec<Node<'f>>,
    table: HashTable<u32>,
    hasher: ahash::RandomState,
}

impl<'f> Build<'f> {
    /// The node of `key` below `parent`, and the hash it is kept under.
    #[allow(
        clippy::inline_always,
        reason = "called from two places, it isn't inlined, which adds 3% to a small record's write_json"
    )]
    #[inline(always)]
    fn find(&self, parent: u32, key: &str) -> (Option<u32>, u64) {
        #[cfg(test)]
        LOOKUPS.with(|n| n.set(n.get() + 1));
        let hash = self.hasher.hash_one((parent, key));
        let nodes = &self.nodes;
        let found = self.table.find(hash, |&at| {
            let node = &nodes[at as usize];
            node.parent == parent && node.key == key
        });
        (found.copied(), hash)
    }

    /// The node of `key` below `parent`, made by field `born` if it is new.
    fn child(&mut self, parent: u32, key: Cow<'f, str>, born: u32) -> Result<u32, FieldsJsonError> {
        let (found, hash) = self.find(parent, &key);
        if let Some(at) = found {
            return Ok(at);
        }
        let at = id(self.nodes.len())?;
        self.nodes.push(Node::new(key, parent, born));
        let up = &mut self.nodes[parent as usize];
        let last = std::mem::replace(&mut up.last_child, at);
        if last == NONE {
            up.first_child = at;
        } else {
            self.nodes[last as usize].next = at;
        }
        let (nodes, hasher) = (&self.nodes, &self.hasher);
        self.table.insert_unique(hash, at, |&at| {
            let node = &nodes[at as usize];
            hasher.hash_one((node.parent, &*node.key))
        });
        Ok(at)
    }

    /// Starts another element of the name `repeated`, made by field `born`,
    /// so that name's later keys land in it. `false` when the tree holds no
    /// such name yet.
    fn again(&mut self, repeated: &str, born: u32) -> Result<bool, FieldsJsonError> {
        let (mut at, mut hash) = (0, 0);
        for key in keys(repeated) {
            let (found, kept) = self.find(at, &key);
            let Some(node) = found else {
                return Ok(false);
            };
            (at, hash) = (node, kept);
        }
        let next = id(self.nodes.len())?;
        let node = &self.nodes[at as usize];
        let element = Node::new(node.key.clone(), node.parent, born);
        self.nodes[at as usize].again = next;
        self.nodes.push(element);
        if let Some(slot) = self.table.find_mut(hash, |&n| n == at) {
            *slot = next;
        }
        Ok(true)
    }
}

impl<'f> NameTree<'f> {
    /// The tree of `names`: each a field's position and its name below the
    /// root, or `None` for a field at the root. `fields` is how many fields the
    /// record holds, and `nodes` how many nodes to make room for. `repeat(k)`
    /// is the `k`th repeat: it starts another element of its name at the first
    /// field under the name from the field it names, unless the next repeat
    /// comes first.
    pub(super) fn new(
        fields: usize,
        nodes: usize,
        names: impl Iterator<Item = (usize, Option<&'f str>)>,
        repeat: impl Fn(usize) -> Option<(usize, &'f str)>,
    ) -> Result<Self, FieldsJsonError> {
        let mut build = Build {
            nodes: Vec::with_capacity(nodes + 1),
            table: HashTable::with_capacity(nodes),
            hasher: ahash::RandomState::new(),
        };
        build.nodes.push(Node::new(Cow::Borrowed(""), NONE, 0));
        let mut same = Vec::new();
        // The nodes of the name before, each with that name's bytes through its key.
        let mut open: Vec<(u32, usize)> = Vec::new();
        let mut prev: &[u8] = &[];
        let mut k = 0;
        let mut next = repeat(0);
        for (i, name) in names {
            while let Some((at, repeated)) = next
                && at <= i
            {
                let under = name.is_some_and(|name| within(name, repeated));
                // A field renamed out of the element passes its start on to the next one in it.
                if !under && repeat(k + 1).is_none_or(|(after, _)| after > i) {
                    break;
                }
                k += 1;
                next = repeat(k);
                if under && build.again(repeated, id(i)?)? {
                    open.clear();
                }
            }
            let i = id(i)?;
            let Some(name) = name else {
                attach(&mut build.nodes, &mut same, 0, i, fields);
                continue;
            };
            let bytes = name.as_bytes();
            let (mut at, mut start) = (0, 0);
            while let Some(&(node, end)) = open.last() {
                if bytes.get(end) == Some(&b'.') && bytes[..end] == prev[..end] {
                    at = node;
                    start = end + 1;
                    break;
                }
                open.pop();
            }
            let mut depth = open.len();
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
                    at = build.child(at, Cow::Borrowed(&name[start..end]), i)?;
                    depth += 1;
                    open.push((at, end));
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
                    at = build.child(at, key, i)?;
                    depth += 1;
                }
            }
            if whole {
                attach(&mut build.nodes, &mut same, at, i, fields);
            }
            prev = bytes;
        }
        Ok(Self {
            nodes: build.nodes,
            same,
        })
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
            if let Some(field) = text
                && node.key == TEXT_KEY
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
            write_string(&node.key, out);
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
            next = self.same.get(next as usize).copied().unwrap_or(NONE);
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
