// Project:   grippo
// File:      crates/grippo/src/sub/record/record/json/keyed.rs
// Purpose:   One strict forward read of a JSON record for a set of key paths
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One strict read of a JSON object record, front to back, for a set of key
//! paths. It descends into the objects a wanted path runs through and passes
//! over every other value checked to JSON's grammar. It only accepts: a path
//! it can't settle as [`Record::find`](crate::sub::record::record::Record::find) would is
//! left to `find`.

use super::{Miss, first_bad_unicode_escape, number_end, plain, same_bytes, space};
use crate::sub::record::path::unescape;

/// The most paths and the most nodes a tree holds, one bit each.
const MAX: usize = 64;

/// The deepest object a wanted path runs through.
const MAX_DEPTH: usize = 16;

/// The most containers open at once, wanted or passed over. `find` reads a
/// record nested this deep, so a scan that stops here never outruns it.
const MAX_OPEN: u32 = 120;

/// The longest escaped member key decoded to compare with a wanted one.
const KEY_ROOM: usize = 64;

/// The most children a node compares one by one. A node with more finds
/// them through a hash table of their keys.
const LINEAR: usize = 8;

/// Why a scan stopped, as far as its caller needs telling.
trait Halt: Copy {
    /// `find` may read on past here.
    const UNSURE: Self;
    /// A control byte at `at` in a string the scan passed over, which a
    /// strict lookup that passes the same string refuses.
    fn control(at: usize) -> Self;
    /// Bytes a strict lookup that passes them refuses, with no control byte
    /// to place.
    fn fault() -> Self;
}

/// The scan can't show `find` agrees with what it would say next.
#[derive(Debug, Clone, Copy)]
struct Stuck;

impl Halt for Stuck {
    const UNSURE: Self = Self;

    #[inline]
    fn control(_: usize) -> Self {
        Self
    }

    #[inline]
    fn fault() -> Self {
        Self
    }
}

/// [`Stuck`] with a control byte and other bytes a strict lookup refuses told
/// apart, for a scan run again once the first stopped: a stop the first can't
/// name leaves its hot path as fast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    Unsure,
    Control(usize),
    Fault,
}

impl Halt for Why {
    const UNSURE: Self = Self::Unsure;

    fn control(at: usize) -> Self {
        Self::Control(at)
    }

    fn fault() -> Self {
        Self::Fault
    }
}

#[derive(Debug)]
struct KeyNode {
    /// The key between its quotes, as a record spells it with no escape.
    quoted: Box<[u8]>,
    /// The path that ends here.
    path: Option<u8>,
    /// The nodes below it, which follow it.
    size: u8,
    /// The paths that end at or below it, one bit each.
    under: u64,
    /// Its children by [`key_hash`] of their keys, open addressed, 0 for an
    /// empty slot. Empty where it has [`LINEAR`] children or fewer.
    table: Box<[u8]>,
}

impl KeyNode {
    /// The key, unquoted.
    fn key(&self) -> &[u8] {
        &self.quoted[1..self.quoted.len() - 1]
    }
}

/// A hash of a member key's text, for a node's table.
#[inline]
fn key_hash(key: &[u8]) -> usize {
    const MIX: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut h = u64::try_from(key.len()).unwrap_or_default();
    for chunk in key.chunks(8) {
        let mut word = [0; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        h = (h.rotate_left(5) ^ u64::from_le_bytes(word)).wrapping_mul(MIX);
    }
    usize::try_from(h >> 32).unwrap_or_default()
}

/// The wanted paths as a tree of keys, each node's subtree after it. Node 0
/// is the record's root.
#[derive(Debug)]
pub(super) struct KeyTree {
    nodes: Box<[KeyNode]>,
    /// Each path's root key, as a node. A path with no keys has none.
    root_of: Box<[u8]>,
    /// The paths in the tree, one bit each: every path with a key.
    paths: u64,
    /// The paths of each of the plan's root keys, by the root's position.
    by_root: Box<[u64]>,
    /// The plan's root keys with a path in the tree, one bit a root.
    roots: u128,
    /// Whether each root key has one path in the tree.
    one_each: bool,
}

impl KeyTree {
    /// The tree of `paths`, by position, with `root_of` each path's root
    /// key as the plan numbers them. `None` where it needs more than [`MAX`]
    /// paths or nodes or [`MAX_DEPTH`] keys, two paths are equal, or a key
    /// holds a byte no record can spell without an escape.
    pub(super) fn new(paths: &[Box<[String]>], root_of: &[usize]) -> Option<Self> {
        let items: Vec<(usize, &[String])> = paths
            .iter()
            .enumerate()
            .map(|(i, p)| (i, &**p))
            .filter(|(_, keys)| !keys.is_empty())
            .collect();
        let spelt = |key: &String| !key.bytes().any(|b| b < 0x20 || matches!(b, b'"' | b'\\'));
        if paths.len() > MAX
            || items.len() < 2
            || items
                .iter()
                .any(|(_, keys)| keys.len() > MAX_DEPTH || !keys.iter().all(spelt))
        {
            return None;
        }
        let mut nodes = Vec::new();
        add(&mut nodes, "", &items);
        let ended = nodes.iter().filter(|n| n.path.is_some()).count();
        if nodes.len() > MAX || ended != items.len() {
            return None;
        }
        for parent in 0..nodes.len() {
            let table = table_of(&nodes, parent);
            nodes[parent].table = table;
        }
        let mut node_of = vec![0; paths.len()];
        let mut at = 1;
        while at < nodes.len() {
            for (p, root) in node_of.iter_mut().enumerate() {
                if nodes[at].under & 1 << p != 0 {
                    *root = u8::try_from(at).ok()?;
                }
            }
            at += usize::from(nodes[at].size) + 1;
        }
        let roots = root_of.iter().filter(|&&r| r != usize::MAX).max();
        let mut by_root = vec![0_u64; roots.map_or(0, |r| r + 1)];
        for &(p, _) in &items {
            *by_root.get_mut(*root_of.get(p)?)? |= 1 << p;
        }
        let roots = by_root
            .iter()
            .enumerate()
            .filter(|(_, paths)| **paths != 0)
            .fold(0_u128, |roots, (r, _)| roots | 1 << r);
        Some(Self {
            paths: nodes[0].under,
            nodes: nodes.into(),
            root_of: node_of.into(),
            one_each: by_root.iter().all(|paths| paths.count_ones() <= 1),
            by_root: by_root.into(),
            roots,
        })
    }

    /// The paths in the tree, one bit each.
    pub(super) const fn paths(&self) -> u64 {
        self.paths
    }

    /// Whether a node finds its children through a table.
    #[cfg(test)]
    pub(super) fn hashes(&self) -> bool {
        self.nodes.iter().any(|node| !node.table.is_empty())
    }

    /// Whether the root keys `absent` rules out, one bit a root, leave one
    /// path of the tree at most.
    #[inline]
    pub(super) const fn one_left(&self, absent: u128) -> bool {
        let open = self.roots & !absent;
        open == 0 || self.one_each && open.is_power_of_two()
    }

    /// The paths of the root keys in `roots`, one bit a root.
    pub(super) fn under_roots(&self, mut roots: u128) -> u64 {
        let mut paths = 0;
        while roots != 0 {
            let r = roots.trailing_zeros() as usize;
            paths |= self.by_root.get(r).copied().unwrap_or(0);
            roots &= roots - 1;
        }
        paths
    }

    /// The child of `parent` whose key is spelt at `at`, a member's opening
    /// quote, and its closing quote. A key with no `"` or `\` in it is spelt
    /// one way without an escape, so its quoted text there is that key.
    #[allow(
        clippy::inline_always,
        reason = "with a scan compiled for each `Halt`, #[inline] left it a call per member"
    )]
    #[inline(always)]
    fn child_at(&self, parent: usize, json: &[u8], at: usize) -> Option<(usize, usize)> {
        let end = parent + usize::from(self.nodes[parent].size);
        let mut c = parent + 1;
        while c <= end {
            let node = &self.nodes[c];
            let len = node.quoted.len();
            if json
                .get(at..at + len)
                .is_some_and(|head| same_bytes(head, &node.quoted))
            {
                return Some((c, at + len - 1));
            }
            c += usize::from(node.size) + 1;
        }
        None
    }

    /// The child whose key is `key`, a member key's text with no escape in
    /// it, through `table`, its parent's.
    #[inline]
    fn child_hashed(&self, table: &[u8], key: &[u8]) -> Option<usize> {
        let mask = table.len() - 1;
        let mut slot = key_hash(key) & mask;
        loop {
            let c = usize::from(table[slot]);
            if c == 0 {
                return None;
            }
            if same_bytes(self.nodes[c].key(), key) {
                return Some(c);
            }
            slot = (slot + 1) & mask;
        }
    }

    /// The child of `parent` whose key `escaped`, a member key's text with an
    /// escape in it, decodes to. `Stuck` where it doesn't decode or is too
    /// long to compare.
    #[cold]
    fn child_named<H: Halt>(&self, parent: usize, escaped: &[u8]) -> Result<Option<usize>, H> {
        let mut key = [0_u8; KEY_ROOM];
        let mut len = 0;
        let mut room = true;
        unescape(escaped, |piece| {
            match key.get_mut(len..len + piece.len()) {
                Some(to) => to.copy_from_slice(piece),
                None => room = false,
            }
            len += piece.len();
        })
        .map_err(|_| H::UNSURE)?;
        if !room {
            return Err(H::UNSURE);
        }
        let end = parent + usize::from(self.nodes[parent].size);
        let mut c = parent + 1;
        while c <= end {
            let node = &self.nodes[c];
            if same_bytes(node.key(), &key[..len]) {
                return Ok(Some(c));
            }
            c += usize::from(node.size) + 1;
        }
        Ok(None)
    }

    /// Reads `json` for the paths of `live`, one bit a position, and gives
    /// `out` each one it settles: the value `find` gives, or its miss. The
    /// paths it couldn't settle come back, for the caller to find on their own.
    pub(super) fn scan<'a>(
        &self,
        json: &'a [u8],
        live: u64,
        out: &mut dyn FnMut(usize, Result<&'a str, Miss>),
    ) -> u64 {
        let mut left = live;
        if self.run::<Stuck>(json, &mut left, out).is_err() {
            self.faulted(json, live, &mut left, out);
        }
        left
    }

    /// Each path of `left` whose root key is first spelt past the control
    /// byte in a string the scan of `live` stopped on: the lookup for it
    /// passes that string, so `find` gives `Malformed`. The scan runs again
    /// to tell where it stopped.
    #[cold]
    #[inline(never)]
    fn faulted<'a>(
        &self,
        json: &'a [u8],
        live: u64,
        left: &mut u64,
        out: &mut dyn FnMut(usize, Result<&'a str, Miss>),
    ) {
        let mut again = live;
        let Err(Why::Control(at)) = self.run::<Why>(json, &mut again, &mut |_, _| {}) else {
            return;
        };
        let ahead = &json[..at];
        // An escaped key ahead may spell a root key the search can't see.
        if memchr::memchr(b'\\', ahead).is_some() {
            return;
        }
        let mut bits = *left;
        while bits != 0 {
            let p = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let root = &self.nodes[usize::from(self.root_of[p])].quoted;
            if memchr::memmem::find(ahead, root).is_none() {
                *left &= !(1 << p);
                out(p, Err(Miss::Malformed));
            }
        }
    }

    // One compiled copy for every caller, so no caller's closure reshapes it.
    #[inline(never)]
    fn run<'a, H: Halt>(
        &self,
        json: &'a [u8],
        left: &mut u64,
        out: &mut dyn FnMut(usize, Result<&'a str, Miss>),
    ) -> Result<(), H> {
        let mut at = skip(json, 0);
        if json.get(at) != Some(&b'{') {
            return Err(H::UNSURE);
        }
        // The wanted objects open, by node and the offset of their `{`.
        let mut open = [(0_u8, 0_usize); MAX_DEPTH];
        let mut depth = 0;
        open[0] = (0, at);
        // The nodes whose key has been read.
        let mut seen = 0_u64;
        // The paths that ran into a value that isn't an object.
        let mut wrong = 0_u64;
        let mut valid_to = 0;
        at = skip(json, at + 1);
        let mut member = json.get(at) != Some(&b'}');
        loop {
            if member {
                if json.get(at) != Some(&b'"') {
                    return Err(H::UNSURE);
                }
                let parent = usize::from(open[depth].0);
                let table = &self.nodes[parent].table;
                let found = if table.is_empty() {
                    self.child_at(parent, json, at)
                } else {
                    None
                };
                let (child, key_end) = if let Some((c, end)) = found {
                    (Some(c), end)
                } else {
                    let (end, escaped) = string_end::<H>(json, at + 1)?;
                    let key = &json[at + 1..end];
                    if escaped {
                        (self.child_named::<H>(parent, key)?, end)
                    } else if table.is_empty() {
                        (None, end)
                    } else {
                        (self.child_hashed(table, key), end)
                    }
                };
                let mut colon = key_end + 1;
                if json.get(colon) != Some(&b':') {
                    colon = space(json, colon);
                    if json.get(colon) != Some(&b':') {
                        return Err(H::UNSURE);
                    }
                }
                let start = skip(json, colon + 1);
                let used = u32::try_from(depth + 1).map_err(|_| H::UNSURE)?;
                match child {
                    Some(c) if seen & 1 << c == 0 => {
                        seen |= 1 << c;
                        let node = &self.nodes[c];
                        let own = node.path.map_or(0, |p| 1_u64 << p);
                        if (node.under & !own) & *left != 0 && json.get(start) == Some(&b'{') {
                            if depth + 1 == MAX_DEPTH {
                                return Err(H::UNSURE);
                            }
                            depth += 1;
                            open[depth] = (u8::try_from(c).map_err(|_| H::UNSURE)?, start);
                            at = skip(json, start + 1);
                            member = json.get(at) != Some(&b'}');
                            continue;
                        }
                        let end = value_end::<H>(json, start, used)?;
                        if own & *left != 0 {
                            let raw = whole::<H>(json, start, end, &mut valid_to)?;
                            *left &= !own;
                            out(own.trailing_zeros() as usize, Ok(raw));
                        }
                        wrong |= node.under & !own & *left;
                        at = end;
                    }
                    // A second member with a wanted key that still has a path to give.
                    Some(c) => {
                        if self.nodes[c].under & *left != 0 {
                            return Err(H::UNSURE);
                        }
                        at = value_end::<H>(json, start, used)?;
                    }
                    None => at = value_end::<H>(json, start, used)?,
                }
                if *left == 0 {
                    return Ok(());
                }
            }
            // After a value, or in an empty object: a `,` or the object's `}`.
            at = skip(json, at);
            match json.get(at) {
                Some(b',') if member => {
                    at = skip(json, at + 1);
                }
                Some(b'}') => {
                    let (node, start) = open[depth];
                    if depth == 0 {
                        return self.misses::<H>(json, at + 1, left, wrong, seen, out);
                    }
                    depth -= 1;
                    at += 1;
                    let own = self.nodes[usize::from(node)].path.map_or(0, |p| 1_u64 << p);
                    if own & *left != 0 {
                        let raw = whole::<H>(json, start, at, &mut valid_to)?;
                        *left &= !own;
                        out(own.trailing_zeros() as usize, Ok(raw));
                        if *left == 0 {
                            return Ok(());
                        }
                    }
                    // The object closed is a member's value.
                    member = true;
                    continue_after_value::<H>(json, &mut at, &mut member)?;
                }
                _ => return Err(H::UNSURE),
            }
        }
    }

    /// The root object closed just before `after` with paths not given: each
    /// whose key was never there is a miss, named as `find` names it, once
    /// the record is UTF-8 throughout with only white space after the root.
    /// A path that ran into a value that isn't an object is left to `find`,
    /// which reads that value its own way before it names the miss.
    #[cold]
    fn misses<'a, H: Halt>(
        &self,
        json: &'a [u8],
        after: usize,
        left: &mut u64,
        wrong: u64,
        seen: u64,
        out: &mut dyn FnMut(usize, Result<&'a str, Miss>),
    ) -> Result<(), H> {
        if space(json, after) != json.len()
            || !json.is_ascii() && std::str::from_utf8(json).is_err()
        {
            return Err(H::UNSURE);
        }
        let mut absent = *left & !wrong;
        while absent != 0 {
            let p = absent.trailing_zeros() as usize;
            let root = usize::from(self.root_of[p]);
            let below_root = self.nodes[root].path != u8::try_from(p).ok();
            let miss = if seen & 1 << root != 0 && below_root {
                Miss::MissingField
            } else {
                Miss::MissingRoot
            };
            absent &= absent - 1;
            *left &= !(1 << p);
            out(p, Err(miss));
        }
        Ok(())
    }
}

/// Whether [`lone`] takes a path whose keys below its root are `below`: fewer
/// than [`MAX_DEPTH`] of them, each spelt with no escape. The caller holds the
/// same of the root key.
pub(super) fn lone_takes(below: &[String]) -> bool {
    below.len() < MAX_DEPTH && below.iter().all(|k| plain(k.as_bytes()))
}

/// What `find` gives for one path of `keys` in `json`, its value or its miss,
/// where `hit` is the first match of the root key's quoted spelling.
/// `Malformed` past bytes a strict lookup refuses in a member the read passes
/// over, which only a strict lookup gives. `None` for a fault in the value
/// read, one the lookup reads on past, or an escaped key.
#[inline]
pub(super) fn lone<'a>(
    keys: &[String],
    json: &'a [u8],
    hit: usize,
) -> Option<Result<&'a str, Miss>> {
    match lone_read::<Stuck>(keys, json, hit) {
        Ok(settled) => settled,
        Err(Stuck) => lone_passed(keys, json, hit),
    }
}

/// What [`lone`] gives once its read stopped on a member it passes over:
/// `Malformed` where the lookup passes the same bytes and refuses them.
#[cold]
#[inline(never)]
fn lone_passed<'a>(keys: &[String], json: &'a [u8], hit: usize) -> Option<Result<&'a str, Miss>> {
    matches!(
        lone_read::<Why>(keys, json, hit),
        Err(Why::Control(_) | Why::Fault)
    )
    .then_some(Err(Miss::Malformed))
}

/// [`lone`]'s read, `Err` where it stopped on a member it passes over.
#[inline]
fn lone_read<'a, H: Halt>(
    keys: &[String],
    json: &'a [u8],
    hit: usize,
) -> Result<Option<Result<&'a str, Miss>>, H> {
    let mut at = skip(json, 0);
    if json.get(at) != Some(&b'{') {
        return Ok(None);
    }
    at = skip(json, at + 1);
    let mut level = 0;
    // Where the object being read closed with no member of the wanted name.
    let close = loop {
        if json.get(at) != Some(&b'"') {
            return key_missing(json, at);
        }
        let key = keys[level].as_bytes();
        // The key's closing quote, were this member the wanted one.
        let shut = at + key.len() + 1;
        let wanted = if level == 0 && at <= hit {
            at == hit
        } else {
            json.get(shut) == Some(&b'"') && same_bytes(&json[at + 1..shut], key)
        };
        let close = if wanted {
            shut
        } else {
            let (close, escaped) = string_end::<H>(json, at + 1)?;
            // An escaped key may spell the wanted one.
            if escaped {
                return Ok(None);
            }
            close
        };
        let mut colon = close + 1;
        if json.get(colon) != Some(&b':') {
            colon = space(json, colon);
            if json.get(colon) != Some(&b':') {
                return Err(H::fault());
            }
        }
        let start = skip(json, colon + 1);
        let Ok(used) = u32::try_from(level + 1) else {
            return Ok(None);
        };
        if wanted {
            level += 1;
            if level == keys.len() {
                let Ok(end) = value_end::<Stuck>(json, start, used) else {
                    return Ok(None);
                };
                return Ok(whole::<Stuck>(json, start, end, &mut 0).ok().map(Ok));
            }
            if json.get(start) != Some(&b'{') {
                return Ok(lone_wrong(keys, json, level, start));
            }
            at = skip(json, start + 1);
            // An object with no member holds no key.
            if json.get(at) == Some(&b'}') {
                break at;
            }
            continue;
        }
        at = skip(json, value_end::<H>(json, start, used)?);
        match json.get(at) {
            Some(b',') => at = skip(json, at + 1),
            Some(b'}') => break at,
            _ => return Err(H::fault()),
        }
    };
    let miss = if level == 0 {
        Miss::MissingRoot
    } else {
        Miss::MissingField
    };
    Ok(lone_missed(keys, json, level, close, miss))
}

/// A byte at `at` that opens no member key: past a comma the lookup refuses
/// it, and past an opening brace it reads on.
#[cold]
#[inline(never)]
fn key_missing<'a, H: Halt>(json: &[u8], at: usize) -> Result<Option<Result<&'a str, Miss>>, H> {
    let after_comma = json[..at]
        .iter()
        .rev()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        == Some(&b',');
    if after_comma {
        Err(H::fault())
    } else {
        Ok(None)
    }
}

/// The miss `find` names where the value at `start`, `level` keys down, isn't
/// the object the path reads into.
#[cold]
#[inline(never)]
fn lone_wrong<'a>(
    keys: &[String],
    json: &'a [u8],
    level: usize,
    start: usize,
) -> Option<Result<&'a str, Miss>> {
    let used = u32::try_from(level).ok()?;
    let end = value_end::<Stuck>(json, start, used).ok()?;
    lone_missed(keys, json, level, end - 1, Miss::WrongParentType)
}

/// `miss`, as `find` names it once the value `level` keys down has ended at
/// `close`: an object with no member named `keys[level]`, or a value that
/// isn't an object. The rest of the record is read to the root's close, and
/// the miss stands when no later member repeats a key read into, only white
/// space follows the root and the record is UTF-8.
#[inline(never)]
fn lone_missed<'a>(
    keys: &[String],
    json: &'a [u8],
    level: usize,
    close: usize,
    miss: Miss,
) -> Option<Result<&'a str, Miss>> {
    let mut depth = level;
    let mut at = close + 1;
    while depth > 0 {
        at = skip(json, at);
        match json.get(at) {
            Some(b'}') => {
                depth -= 1;
                at += 1;
            }
            Some(b',') => {
                at = skip(json, at + 1);
                if json.get(at) != Some(&b'"') {
                    return None;
                }
                let (end, escaped) = string_end::<Stuck>(json, at + 1).ok()?;
                if escaped || same_bytes(&json[at + 1..end], keys[depth - 1].as_bytes()) {
                    return None;
                }
                let mut colon = end + 1;
                if json.get(colon) != Some(&b':') {
                    colon = space(json, colon);
                    if json.get(colon) != Some(&b':') {
                        return None;
                    }
                }
                let start = skip(json, colon + 1);
                let used = u32::try_from(depth).ok()?;
                at = value_end::<Stuck>(json, start, used).ok()?;
            }
            _ => return None,
        }
    }
    if space(json, at) != json.len() || !json.is_ascii() && std::str::from_utf8(json).is_err() {
        return None;
    }
    Some(Err(miss))
}

/// JSON white space from `at` on, skipped, with the byte at `at` tested
/// first: most structural bytes have none before them.
#[inline]
fn skip(json: &[u8], at: usize) -> usize {
    if json.get(at).is_some_and(|&b| b > b' ') {
        at
    } else {
        space(json, at)
    }
}

/// After an object closed as a member's value at `at`: a `,` moves on to the
/// next member, and a `}` is left for the caller's close.
#[inline]
fn continue_after_value<H: Halt>(json: &[u8], at: &mut usize, member: &mut bool) -> Result<(), H> {
    *at = skip(json, *at);
    match json.get(*at) {
        Some(b',') => {
            *at = skip(json, *at + 1);
            *member = true;
            Ok(())
        }
        Some(b'}') => {
            *member = false;
            Ok(())
        }
        _ => Err(H::UNSURE),
    }
}

/// Adds the node for `key` over `items`, each a path and its keys below it,
/// then its children in the order each first appears.
fn add(nodes: &mut Vec<KeyNode>, key: &str, items: &[(usize, &[String])]) {
    let at = nodes.len();
    let path = items
        .iter()
        .find(|(_, rest)| rest.is_empty())
        .and_then(|&(i, _)| u8::try_from(i).ok());
    nodes.push(KeyNode {
        quoted: super::quote(key),
        path,
        size: 0,
        under: path.map_or(0, |p| 1 << p),
        table: Box::default(),
    });
    let mut firsts: Vec<&str> = Vec::new();
    for (_, rest) in items {
        if let Some(first) = rest.first().map(String::as_str)
            && !firsts.contains(&first)
        {
            firsts.push(first);
        }
    }
    for first in firsts {
        let below: Vec<(usize, &[String])> = items
            .iter()
            .filter(|(_, rest)| rest.first().map(String::as_str) == Some(first))
            .map(|&(i, rest)| (i, &rest[1..]))
            .collect();
        let child = nodes.len();
        add(nodes, first, &below);
        let under = nodes[child].under;
        nodes[at].under |= under;
    }
    nodes[at].size = u8::try_from(nodes.len() - at - 1).unwrap_or(u8::MAX);
}

/// The table of `parent`'s children, at least twice their number in slots,
/// or none where it has [`LINEAR`] children or fewer.
fn table_of(nodes: &[KeyNode], parent: usize) -> Box<[u8]> {
    let end = parent + usize::from(nodes[parent].size);
    let mut children = Vec::new();
    let mut c = parent + 1;
    while c <= end {
        children.push(c);
        c += usize::from(nodes[c].size) + 1;
    }
    if children.len() <= LINEAR {
        return Box::default();
    }
    let mut table = vec![0_u8; (children.len() * 2).next_power_of_two()];
    let mask = table.len() - 1;
    for c in children {
        let mut slot = key_hash(nodes[c].key()) & mask;
        while table[slot] != 0 {
            slot = (slot + 1) & mask;
        }
        // A node's position is under `MAX`, so it fits.
        table[slot] = u8::try_from(c).unwrap_or_default();
    }
    table.into()
}

/// The value at `start..end`, once the byte past it ends it as `find` asks
/// and the record is UTF-8 up to its end.
#[inline]
fn whole<'a, H: Halt>(
    json: &'a [u8],
    start: usize,
    end: usize,
    valid_to: &mut usize,
) -> Result<&'a str, H> {
    let next = skip(json, end);
    if !matches!(json.get(next), Some(b',' | b'}')) {
        return Err(H::UNSURE);
    }
    // The gap starts just past an ASCII byte and ends at one, so no character
    // is split. The value is checked once, as it is cut.
    if *valid_to < start {
        let gap = &json[*valid_to..start];
        if !gap.is_ascii() && std::str::from_utf8(gap).is_err() {
            return Err(H::UNSURE);
        }
    }
    let raw = crate::sub::kernel::kernel::quoted::text(&json[start..end]).ok_or(H::UNSURE)?;
    *valid_to = (*valid_to).max(end);
    Ok(raw)
}

/// The end of the value at `at`, checked as strictly as JSON's grammar, with
/// `used` containers open around it.
#[allow(
    clippy::inline_always,
    reason = "made generic over `Halt`, #[inline] left it a call that cost a lone read 22 instructions"
)]
#[inline(always)]
fn value_end<H: Halt>(json: &[u8], at: usize, used: u32) -> Result<usize, H> {
    match json.get(at) {
        Some(b'"') => Ok(string_end::<H>(json, at + 1)?.0 + 1),
        Some(b'{' | b'[') => container_end::<H>(json, at, used),
        _ => literal_end::<H>(json, at),
    }
}

/// The end of the number or literal at `at`, with a byte after it that can
/// end it.
#[inline]
fn literal_end<H: Halt>(json: &[u8], at: usize) -> Result<usize, H> {
    let end = match json.get(at) {
        Some(b'-' | b'0'..=b'9') => number_end(json, at).map_err(|_| H::fault())?,
        Some(b't') if json[at..].starts_with(b"true") => at + 4,
        Some(b'f') if json[at..].starts_with(b"false") => at + 5,
        Some(b'n') if json[at..].starts_with(b"null") => at + 4,
        _ => return Err(H::fault()),
    };
    match json.get(end) {
        Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') => Ok(end),
        _ => Err(H::fault()),
    }
}

/// The end of the object or array opening at `open`, every member, element,
/// separator and nested container in it checked. Each container open is one
/// bit, set for an object.
fn container_end<H: Halt>(json: &[u8], open: usize, used: u32) -> Result<usize, H> {
    let mut objects = 0_u128;
    let mut depth = 0_u32;
    let mut at = open;
    loop {
        // `at` is a container's opening byte.
        if used + depth >= MAX_OPEN {
            return Err(H::UNSURE);
        }
        let object = json[at] == b'{';
        objects = objects << 1 | u128::from(object);
        depth += 1;
        at = skip(json, at + 1);
        // An empty container goes straight to its close.
        let mut after_value = json.get(at) == Some(if object { &b'}' } else { &b']' });
        loop {
            if !after_value {
                if objects & 1 == 1 {
                    if json.get(at) != Some(&b'"') {
                        return Err(H::fault());
                    }
                    at = string_end::<H>(json, at + 1)?.0 + 1;
                    if json.get(at) != Some(&b':') {
                        at = space(json, at);
                        if json.get(at) != Some(&b':') {
                            return Err(H::fault());
                        }
                    }
                    at = skip(json, at + 1);
                }
                at = match json.get(at) {
                    Some(b'{' | b'[') => break,
                    Some(b'"') => string_end::<H>(json, at + 1)?.0 + 1,
                    _ => literal_end::<H>(json, at)?,
                };
                at = skip(json, at);
            }
            after_value = false;
            let closer = if objects & 1 == 1 { b'}' } else { b']' };
            match json.get(at) {
                Some(b',') => at = skip(json, at + 1),
                Some(&b) if b == closer => {
                    depth -= 1;
                    objects >>= 1;
                    if depth == 0 {
                        return Ok(at + 1);
                    }
                    at = skip(json, at + 1);
                    after_value = true;
                }
                _ => return Err(H::fault()),
            }
        }
    }
}

/// The string whose text starts at `from`, read to its closing quote: the
/// quote's offset, and whether the string holds an escape. A control
/// character, an escape JSON doesn't have and a `\u` escape `find` refuses
/// stop the read.
#[allow(
    clippy::inline_always,
    reason = "made generic over `Halt`, #[inline] left it a call in the scans' loops"
)]
#[inline(always)]
fn string_end<H: Halt>(json: &[u8], from: usize) -> Result<(usize, bool), H> {
    let at = quote_or_backslash::<H>(json, from)?;
    if json[at] == b'"' {
        return Ok((at, false));
    }
    escaped_end::<H>(json, from, at)
}

/// [`string_end`] for a string whose text starts at `from` and holds a
/// backslash at `at`.
#[inline(never)]
fn escaped_end<H: Halt>(json: &[u8], from: usize, mut at: usize) -> Result<(usize, bool), H> {
    let mut unicode = false;
    loop {
        at += match json.get(at + 1) {
            Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => 2,
            Some(b'u')
                if json
                    .get(at + 2..at + 6)
                    .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit)) =>
            {
                unicode = true;
                6
            }
            _ => return Err(H::fault()),
        };
        at = quote_or_backslash::<H>(json, at)?;
        if json[at] == b'"' {
            break;
        }
    }
    // `find` refuses a bad `\u` anywhere before the value it reads, so every
    // string the scan passes is checked, not only a wanted one. Only a string
    // holding a `\u` escape can hold a bad one.
    if unicode && first_bad_unicode_escape(&json[from..at]).is_some() {
        return Err(H::fault());
    }
    Ok((at, true))
}

/// The offset of the first `"` or `\` at or after `from`, with no control
/// character before it.
#[inline]
fn quote_or_backslash<H: Halt>(json: &[u8], from: usize) -> Result<usize, H> {
    let rest = json.get(from..).ok_or_else(H::fault)?;
    let i = crate::sub::kernel::kernel::quoted::stop_or_control(rest).ok_or_else(H::fault)?;
    if rest[i] < 0x20 {
        Err(H::control(from + i))
    } else {
        Ok(from + i)
    }
}
