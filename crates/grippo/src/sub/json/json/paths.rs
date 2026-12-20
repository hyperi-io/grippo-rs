// Project:   grippo
// File:      crates/grippo/src/sub/json/json/paths.rs
// Purpose:   Many JSON field paths read from a raw record in one pass, with no value tree
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Many field paths read from a raw JSON record in one pass.
//!
//! [`Paths`] compiles a set of [`Path`]s into a tree of wanted keys. A read
//! walks the record once: each object on a wanted path has its keys looked
//! up in that tree, every other value is skipped by its brackets and quotes,
//! and the walk stops once every wanted key has been seen. Each path gets a
//! [`Slot`]: the value's exact text and its [`Kind`], or why there's none.
//!
//! ```
//! use grippo::json::{Kind, Path, Paths, Slot, Slots};
//!
//! let paths = Paths::new([
//!     Path::parse("event.dns.type")?,
//!     Path::parse(r#"labels["app.kind"]"#)?,
//!     Path::whole_key_first("tags.event_type")?,
//!     Path::parse("host.name")?,
//! ]);
//! let mut slots = Slots::new();
//! let record = br#"{"event":{"dns":{"type":"query"}},"labels":{"app.kind":"web"},"tags.event_type":"auth","host":"h1"}"#;
//! let values = paths.read_with(record, &mut slots);
//!
//! let dns = values.get(0).and_then(Slot::found);
//! assert_eq!(dns.map(|v| (v.text(), v.kind())), Some((r#""query""#, Kind::Str)));
//! let app = values.get(1).and_then(Slot::found).and_then(|v| v.to_str());
//! assert_eq!(app.as_deref(), Some("web"));
//! assert!(values.get(2).and_then(Slot::found).is_some());
//! assert_eq!(values.get(3), Some(Slot::WrongParentType(1)));
//! # Ok::<(), grippo::json::PathError>(())
//! ```

use std::borrow::Cow;
use std::cell::Cell;
use std::ops::Range;

use crate::sub::core::lease::{Lease, Scratch};
use crate::sub::core::space::skip_space;
use crate::sub::kernel::kernel::quoted::{self, Escapes};
use memchr::memchr;

use super::{BLOCK, Classes, escapes, prefix_xor};
pub use crate::sub::core::Kind;
pub(super) use crate::sub::json::path::{Malformed, string_end, unescape};
use crate::sub::json::path::{Path, Step, escapes_ok, same_bytes};

/// The type of value a step reads into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holder {
    Object,
    Array,
    Either,
}

impl Holder {
    const fn of(step: &Step) -> Self {
        match step {
            Step::Key(_) => Self::Object,
            Step::Index(_) => Self::Array,
            Step::Either(..) => Self::Either,
        }
    }

    const fn holds(self, kind: Kind) -> bool {
        matches!(
            (self, kind),
            (Self::Object | Self::Either, Kind::Map) | (Self::Array | Self::Either, Kind::List)
        )
    }
}

/// The type a value starting with `byte` has, if any.
pub(super) const fn kind_of(byte: u8) -> Option<Kind> {
    match byte {
        b'{' => Some(Kind::Map),
        b'[' => Some(Kind::List),
        b'"' => Some(Kind::Str),
        b't' | b'f' => Some(Kind::Bool),
        b'n' => Some(Kind::Null),
        b'-' | b'0'..=b'9' => Some(Kind::Number),
        _ => None,
    }
}

/// A value found in the record: its exact text and its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raw<'a> {
    text: &'a str,
    kind: Kind,
    /// The value's first byte in the record.
    start: usize,
}

impl<'a> Raw<'a> {
    /// A value at `start` in its record whose text has been through
    /// [`checked`] as `kind`.
    pub(super) const fn new(text: &'a str, kind: Kind, start: usize) -> Self {
        Self { text, kind, start }
    }

    /// The value's offsets in the record it was read from.
    #[must_use]
    pub const fn span(self) -> Range<usize> {
        self.start..self.start + self.text.len()
    }

    /// The value as the record spells it: a string with its quotes and
    /// escapes, a number as written, an object or array with its insides.
    #[must_use]
    pub const fn text(self) -> &'a str {
        self.text
    }

    /// The value's type.
    #[must_use]
    pub const fn kind(self) -> Kind {
        self.kind
    }

    /// A string's contents with its escapes decoded, borrowed when it holds
    /// none. `None` for any other type.
    #[must_use]
    pub fn to_str(self) -> Option<Cow<'a, str>> {
        if self.kind != Kind::Str {
            return None;
        }
        let inner = self.text.strip_prefix('"')?.strip_suffix('"')?;
        if memchr(b'\\', inner.as_bytes()).is_none() {
            return Some(Cow::Borrowed(inner));
        }
        let mut out = Vec::with_capacity(inner.len());
        unescape(inner.as_bytes(), |part| out.extend_from_slice(part)).ok()?;
        String::from_utf8(out).ok().map(Cow::Owned)
    }
}

/// What the record holds at one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Slot<'a> {
    /// The value at the path.
    Found(Raw<'a>),
    /// The path's first key isn't in the record, or its first index is past
    /// the end of a root array.
    MissingRoot,
    /// The key or array index at this index of the path, after the first,
    /// isn't in its parent: the last step's key is absent, or its index is
    /// past the end of its array, or an earlier step is.
    MissingField(usize),
    /// The value that should hold the step at this index of the path isn't
    /// an object for a key or an array for an index. 0 is the record itself.
    WrongParentType(usize),
    /// The record is malformed where the path was read.
    Malformed,
}

impl<'a> Slot<'a> {
    /// The value, when one was found.
    #[must_use]
    pub const fn found(self) -> Option<Raw<'a>> {
        match self {
            Self::Found(raw) => Some(raw),
            _ => None,
        }
    }
}

/// A compiled set of paths, read together from each record. `Send + Sync`,
/// so one set serves every worker.
#[derive(Debug, Clone, Default)]
pub struct Paths {
    /// Node 0 is the record, and an empty set has none. Every other node is
    /// a key or an index below its parent.
    nodes: Vec<Node>,
    /// Each node's children by key, sorted by key length and then bytes.
    edges: Vec<Edge>,
    /// Each node's children by index, sorted by index: the index and the child.
    items: Vec<(usize, usize)>,
    slots: Vec<Plan>,
    /// The longest wanted key in bytes, as far as an escaped key is decoded.
    longest: usize,
    /// The slots each node leads to, itself included, for a read of some slots.
    under: Vec<Wanted>,
    /// The slots a reading ends at each node.
    ends: Vec<Wanted>,
}

/// The slots of a [`Paths`] a read is wanted for, by position: the first 128 as
/// the bits of a word and any more in a list.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Wanted {
    all: bool,
    low: u128,
    high: Vec<u128>,
}

impl Wanted {
    /// Every slot.
    #[must_use]
    pub fn all() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    /// Whether every slot is wanted.
    #[must_use]
    pub const fn is_all(&self) -> bool {
        self.all
    }

    /// Whether no slot is wanted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.all && self.low == 0 && self.high.iter().all(|&word| word == 0)
    }

    /// Whether slot `i` is wanted.
    #[must_use]
    pub fn has(&self, i: usize) -> bool {
        self.all
            || i.checked_sub(128).map_or_else(
                || self.low >> i & 1 == 1,
                |at| {
                    self.high
                        .get(at / 128)
                        .is_some_and(|w| w >> (at % 128) & 1 == 1)
                },
            )
    }

    /// Wants slot `i`.
    pub fn insert(&mut self, i: usize) {
        match i.checked_sub(128) {
            None => self.low |= 1 << i,
            Some(at) => {
                if self.high.len() <= at / 128 {
                    self.high.resize(at / 128 + 1, 0);
                }
                self.high[at / 128] |= 1 << (at % 128);
            }
        }
    }

    /// Whether the two share a slot, neither being every slot.
    fn meets(&self, other: &Self) -> bool {
        self.low & other.low != 0 || self.high.iter().zip(&other.high).any(|(a, b)| a & b != 0)
    }
}

#[derive(Debug, Clone, Copy)]
struct Node {
    first: usize,
    count: usize,
    items_first: usize,
    items_count: usize,
    /// A reading ends here, so the value's end is wanted.
    wanted: bool,
    /// Its keys are few and spelt in a record with no escape, so a member is matched by
    /// comparing its quoted bytes with each, and no other member key needs a search.
    linear: bool,
}

#[derive(Debug, Clone)]
struct Edge {
    key: Box<str>,
    node: usize,
    /// The key holds a control character, which a record can only escape.
    control: bool,
}

#[derive(Debug, Clone)]
struct Plan {
    /// Each reading's chain of nodes from the record down, with the type of
    /// value each is read from, in the order tried.
    readings: Box<[Box<[(usize, Holder)]>]>,
    /// The reading whose miss the slot reports when none finds a value.
    plain: usize,
}

impl Paths {
    /// Compiles `paths`, one slot each in the order given. The root path,
    /// `Path::from_pointer("")`, reads the whole record's first value, which
    /// the walk reads to its end, and is [`Slot::Malformed`] when that value
    /// is cut short.
    #[must_use]
    pub fn new<I: IntoIterator<Item = Path>>(paths: I) -> Self {
        let mut paths = paths.into_iter().peekable();
        if paths.peek().is_none() {
            // No walk runs without a slot, so an empty set needs no key tree.
            return Self::default();
        }
        let mut tree = Tree::default();
        let slots = paths
            .map(|path| {
                let (readings, plain) = path.readings();
                Plan {
                    readings: readings.iter().map(|steps| tree.insert(steps)).collect(),
                    plain,
                }
            })
            .collect();
        tree.finish(slots)
    }

    /// The number of paths.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the set has no paths.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Reads every path from the record `json` in one pass, in the order the
    /// set was built, and gives them to `f`: [`Paths::read_with`] in the
    /// thread's own [`Slots`].
    ///
    /// A call that runs inside `f` gets scratch of its own. A reader that
    /// reads in a hot loop keeps a [`Slots`] and calls [`Paths::read_with`].
    pub fn read<'a, T>(&self, json: &'a [u8], f: impl FnOnce(Values<'_, 'a>) -> T) -> T {
        let mut slots = Lease::take(&SLOTS);
        f(self.read_with(json, &mut slots))
    }

    /// Reads every path from the record `json` in one pass, into `slots`.
    ///
    /// `slots` is scratch reused from one record to the next, so a read
    /// allocates nothing once it has grown to this set's size. The record is
    /// read only as far as the last wanted key, and its bytes are checked as
    /// [`Values::get`] says.
    pub fn read_with<'s, 'a>(&'s self, json: &'a [u8], slots: &'s mut Slots) -> Values<'s, 'a> {
        self.read_some_with(json, slots, &Wanted::all())
    }

    /// Reads the paths `wanted` names from the record `json` in one pass, into
    /// `slots`, as [`Paths::read_with`] reads them all. The walk enters no key
    /// that leads to no wanted slot, and the other slots are left unread.
    pub fn read_some_with<'s, 'a>(
        &'s self,
        json: &'a [u8],
        slots: &'s mut Slots,
        wanted: &Wanted,
    ) -> Values<'s, 'a> {
        let Slots { visits, key } = slots;
        visits.clear();
        visits.resize(self.nodes.len(), Visit::default());
        if !self.slots.is_empty() {
            if wanted.is_all() {
                Walk::<false> {
                    paths: self,
                    json,
                    at: 0,
                    visits: visits.as_mut_slice(),
                    key,
                    depth: 0,
                    mask: None,
                }
                .record();
            } else if !wanted.is_empty() {
                Walk::<true> {
                    paths: self,
                    json,
                    at: 0,
                    visits: visits.as_mut_slice(),
                    key,
                    depth: 0,
                    mask: Some(wanted),
                }
                .record();
            }
        }
        Values {
            paths: self,
            visits: visits.as_slice(),
            json,
        }
    }

    /// [`Paths::read_some_with`] in the thread's own [`Slots`].
    pub fn read_some<'a, T>(
        &self,
        json: &'a [u8],
        wanted: &Wanted,
        f: impl FnOnce(Values<'_, 'a>) -> T,
    ) -> T {
        let mut slots = Lease::take(&SLOTS);
        f(self.read_some_with(json, &mut slots, wanted))
    }
}

/// The key tree as it's built.
struct Tree {
    /// Each node's children by key, kept in [`by_length`] order.
    children: Vec<Vec<(Box<str>, usize)>>,
    items: Vec<Vec<(usize, usize)>>,
    wanted: Vec<bool>,
    /// Whether each node is reached by index alone, not by key.
    element: Vec<bool>,
}

impl Default for Tree {
    fn default() -> Self {
        Self {
            children: vec![Vec::new()],
            items: vec![Vec::new()],
            wanted: vec![false],
            element: vec![false],
        }
    }
}

impl Tree {
    /// The chain of nodes `steps` goes through, adding the ones that are new.
    /// An `Either` step's node is its key's, and is the child at its index too.
    fn insert(&mut self, steps: &[Step]) -> Box<[(usize, Holder)]> {
        let mut at = 0;
        let mut chain = Vec::with_capacity(steps.len());
        for step in steps {
            let node = match step {
                Step::Key(key) => self.key(at, key),
                Step::Index(i) => self.index(at, *i),
                Step::Either(key, i) => {
                    let node = self.key(at, key);
                    if !self.items[at].contains(&(*i, node)) {
                        self.items[at].push((*i, node));
                    }
                    node
                }
            };
            chain.push((node, Holder::of(step)));
            at = node;
        }
        self.wanted[at] = true;
        chain.into_boxed_slice()
    }

    /// The child of `at` at `key`, added when it's new.
    fn key(&mut self, at: usize, key: &str) -> usize {
        let children = &self.children[at];
        match children.binary_search_by(|(k, _)| by_length(k.as_bytes(), key.as_bytes())) {
            Ok(found) => children[found].1,
            Err(place) => {
                let node = self.push(false);
                self.children[at].insert(place, (key.into(), node));
                node
            }
        }
    }

    /// The child of `at` at index `i`, added when it's new.
    fn index(&mut self, at: usize, i: usize) -> usize {
        let element = &self.element;
        if let Some(&(_, node)) = self.items[at].iter().find(|&&(j, n)| j == i && element[n]) {
            return node;
        }
        let node = self.push(true);
        self.items[at].push((i, node));
        node
    }

    fn push(&mut self, element: bool) -> usize {
        self.children.push(Vec::new());
        self.items.push(Vec::new());
        self.wanted.push(false);
        self.element.push(element);
        self.children.len() - 1
    }

    fn finish(self, slots: Vec<Plan>) -> Paths {
        let mut nodes = Vec::with_capacity(self.children.len());
        let mut edges = Vec::new();
        let mut all_items = Vec::new();
        let mut longest = 0;
        for ((children, mut items), wanted) in
            self.children.into_iter().zip(self.items).zip(self.wanted)
        {
            items.sort_unstable();
            let direct = |key: &str| !key.bytes().any(|b| b < 0x20 || matches!(b, b'"' | b'\\'));
            nodes.push(Node {
                first: edges.len(),
                count: children.len(),
                items_first: all_items.len(),
                items_count: items.len(),
                wanted,
                linear: children.len() <= LINEAR && children.iter().all(|(key, _)| direct(key)),
            });
            all_items.extend(items);
            for (key, node) in children {
                longest = longest.max(key.len());
                edges.push(Edge {
                    control: key.bytes().any(|b| b < 0x20),
                    key,
                    node,
                });
            }
        }
        let mut under = vec![Wanted::default(); nodes.len()];
        let mut ends = under.clone();
        for (k, plan) in slots.iter().enumerate() {
            for chain in &plan.readings {
                under[0].insert(k);
                for &(node, _) in chain {
                    under[node].insert(k);
                }
                ends[chain.last().map_or(0, |&(node, _)| node)].insert(k);
            }
        }
        Paths {
            nodes,
            edges,
            items: all_items,
            slots,
            longest,
            under,
            ends,
        }
    }
}

/// Orders keys by length, then by bytes.
fn by_length(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Scratch for [`Paths::read_with`], reused from one record to the next. One
/// `Slots` serves any set, and grows to the largest it has read.
#[derive(Debug, Clone, Default)]
pub struct Slots {
    visits: Vec<Visit>,
    /// An escaped key, decoded to compare.
    key: Vec<u8>,
}

impl Slots {
    /// Empty scratch. The first read sizes it.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            visits: Vec::new(),
            key: Vec::new(),
        }
    }
}

impl Scratch for Slots {
    fn clear(&mut self) {
        self.visits.clear();
        self.key.clear();
    }

    fn room(&self) -> usize {
        self.visits.capacity() * size_of::<Visit>() + self.key.capacity()
    }
}

thread_local! {
    /// The thread's [`Slots`], lent to the plain reads.
    pub(super) static SLOTS: Cell<Slots> = const { Cell::new(Slots::new()) };
}

/// What a read found at one node.
#[derive(Debug, Clone, Copy, Default)]
struct Visit {
    start: usize,
    /// Set, never 0, once the whole value has been passed.
    end: usize,
    /// Set once the value has been passed, or as an object's walk starts.
    kind: Option<Kind>,
    /// The walk reached the object's closing brace.
    closed: bool,
    /// The value is a string the walk scanned in full: it holds no control byte.
    whole: bool,
    /// Where a scanned string's first backslash sits from its opening quote, where its escapes
    /// still need a check, else [`PLAIN_ESCAPES`] or [`NO_ESCAPE`].
    escape: u32,
}

/// A scanned string with no backslash.
const NO_ESCAPE: u32 = u32::MAX;

/// A scanned string whose escapes the scan checked.
const PLAIN_ESCAPES: u32 = u32::MAX - 1;

/// One record's slots, from [`Paths::read_with`].
#[derive(Debug, Clone, Copy)]
pub struct Values<'s, 'a> {
    paths: &'s Paths,
    visits: &'s [Visit],
    json: &'a [u8],
}

impl<'a> Values<'_, 'a> {
    /// The slot for path `i`, in the order the set was built, or `None` past
    /// the last.
    ///
    /// A found value is checked in full here: its UTF-8, and a number's
    /// grammar, a literal's spelling, or a string's escapes and control
    /// characters, so a bad one is [`Slot::Malformed`]. The read checks the
    /// colons, commas and braces of each object it walks, and the escapes of
    /// any key that has one. A value it passes over, and the inside of a found
    /// object or array, is read by its brackets and quotes only.
    #[must_use]
    #[inline]
    pub fn get(&self, i: usize) -> Option<Slot<'a>> {
        self.paths.slots.get(i).map(|plan| self.slot(plan))
    }

    /// Every slot, in path order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Slot<'a>> {
        self.paths.slots.iter().map(|plan| self.slot(plan))
    }

    /// The number of slots.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.paths.slots.len()
    }

    /// Whether there are no slots.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.paths.slots.is_empty()
    }

    /// How many nodes of the key tree the read entered, the record's own
    /// included: a measure of the walk.
    #[doc(hidden)]
    #[must_use]
    pub fn visited(&self) -> usize {
        self.visits
            .iter()
            .filter(|visit| visit.kind.is_some())
            .count()
    }

    fn slot(&self, plan: &Plan) -> Slot<'a> {
        // One reading's miss is the slot's.
        if let [chain] = &*plan.readings {
            return self.reading(chain);
        }
        let mut miss = Slot::Malformed;
        for (i, chain) in plan.readings.iter().enumerate() {
            match self.reading(chain) {
                Slot::Malformed => return Slot::Malformed,
                found @ Slot::Found(_) => return found,
                other if i == plan.plain => miss = other,
                _ => {}
            }
        }
        miss
    }

    fn reading(&self, chain: &[(usize, Holder)]) -> Slot<'a> {
        let json = self.json;
        let mut parent = self.visits[0];
        if chain.is_empty() {
            return match parent.kind {
                Some(kind) if parent.end != 0 => checked(kind, &json[parent.start..parent.end])
                    .map_or(Slot::Malformed, |text| {
                        Slot::Found(Raw::new(text, kind, parent.start))
                    }),
                _ => Slot::Malformed,
            };
        }
        for (i, &(node, holder)) in chain.iter().enumerate() {
            match parent.kind {
                Some(kind) if holder.holds(kind) => {}
                Some(_) => return Slot::WrongParentType(i),
                None => return Slot::Malformed,
            }
            let visit = self.visits[node];
            let last = i + 1 == chain.len();
            let Some(kind) = visit.kind else {
                return match (parent.closed, i) {
                    (false, _) => Slot::Malformed,
                    (true, 0) => Slot::MissingRoot,
                    (true, _) => Slot::MissingField(i),
                };
            };
            if last {
                if visit.end == 0 {
                    return Slot::Malformed;
                }
                let bytes = &json[visit.start..visit.end];
                let text = if visit.whole {
                    scanned(bytes, visit.escape)
                } else {
                    checked(kind, bytes)
                };
                return text.map_or(Slot::Malformed, |text| {
                    Slot::Found(Raw::new(text, kind, visit.start))
                });
            }
            parent = visit;
        }
        Slot::Malformed
    }
}

/// The text of a found value, once it's checked as its type.
pub(super) fn checked(kind: Kind, text: &[u8]) -> Option<&str> {
    let well_formed = match kind {
        Kind::Map | Kind::List => true,
        Kind::Str => text
            .strip_prefix(b"\"")
            .and_then(|t| t.strip_suffix(b"\""))
            .is_some_and(string_ok),
        Kind::Number => number(text),
        Kind::Bool => text == b"true" || text == b"false",
        Kind::Null => text == b"null",
    };
    if !well_formed {
        return None;
    }
    quoted::text(text)
}

/// Whether a string's contents hold no control byte and only escapes JSON has.
fn string_ok(mut inner: &[u8]) -> bool {
    loop {
        match quoted::stop_or_control(inner) {
            None => return true,
            Some(i) => match inner[i] {
                b'\\' => {
                    let rest = &inner[i..];
                    return escapes_ok(rest) && rest.iter().all(|&b| b >= b' ');
                }
                b'"' => inner = &inner[i + 1..],
                _ => return false,
            },
        }
    }
}

/// The text of a string the walk scanned, once its escapes are checked from the first backslash
/// where the scan left them unchecked.
fn scanned(bytes: &[u8], escape: u32) -> Option<&str> {
    if escape < PLAIN_ESCAPES {
        let from = usize::try_from(escape).ok()?;
        if !escapes_ok(bytes.get(from..bytes.len().checked_sub(1)?)?) {
            return None;
        }
    }
    quoted::text(bytes)
}

/// The offset just past the string opening at `at` and what its escapes need, where the string
/// holds no control byte.
#[allow(
    clippy::inline_always,
    reason = "the walk has one call site, so inlining drops a call frame per string"
)]
#[inline(always)]
fn scan_string(json: &[u8], at: usize) -> Option<(usize, u32)> {
    let (quote, escapes) = quoted::string_end(json.get(at + 1..)?)?;
    let escape = match escapes {
        Escapes::None => NO_ESCAPE,
        Escapes::Plain => PLAIN_ESCAPES,
        Escapes::From(first) => u32::try_from(first + 1)
            .ok()
            .filter(|&from| from < PLAIN_ESCAPES)?,
    };
    Some((at + quote + 2, escape))
}

/// Checks that `json[from..to]` is one JSON value read in full: each string's
/// escapes and UTF-8, each number and literal, and containers nested no more
/// than `depth` deep. Gives the offset of the first token that fails.
pub(super) fn valid(json: &[u8], from: usize, to: usize, depth: usize) -> Result<(), usize> {
    let json = &json[..to];
    let space = |at: usize| skip_space(json, at);
    // One bit per open container, set for an object, innermost lowest.
    let mut open: u128 = 0;
    let mut n = 0;
    let mut at = from;
    loop {
        at = space(at);
        match json.get(at) {
            Some(b'"') => at = valid_string(json, at)?,
            Some(&b @ (b'{' | b'[')) => {
                if n >= depth.min(128) {
                    return Err(at);
                }
                let object = b == b'{';
                open = (open << 1) | u128::from(object);
                n += 1;
                at = space(at + 1);
                let empty = json.get(at) == Some(if object { &b'}' } else { &b']' });
                if !empty {
                    if object {
                        at = valid_key(json, at, space)?;
                    }
                    continue;
                }
                at += 1;
                open >>= 1;
                n -= 1;
            }
            Some(b't') if json[at..].starts_with(b"true") => at += 4,
            Some(b'f') if json[at..].starts_with(b"false") => at += 5,
            Some(b'n') if json[at..].starts_with(b"null") => at += 4,
            Some(b'-' | b'0'..=b'9') => {
                let len = json[at..]
                    .iter()
                    .position(|&b| {
                        !(b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'e' | b'E'))
                    })
                    .unwrap_or(json.len() - at);
                let text = &json[at..at + len];
                if !number(text) || !in_range(text) {
                    return Err(at);
                }
                at += len;
            }
            _ => return Err(at),
        }
        // Past a value: close what it ends, or take the comma to the next.
        loop {
            if n == 0 {
                return if at == json.len() { Ok(()) } else { Err(at) };
            }
            at = space(at);
            let object = open & 1 == 1;
            match json.get(at) {
                Some(b',') => {
                    at = space(at + 1);
                    if object {
                        at = valid_key(json, at, space)?;
                    }
                    break;
                }
                Some(b'}') if object => {}
                Some(b']') if !object => {}
                _ => return Err(at),
            }
            at += 1;
            open >>= 1;
            n -= 1;
        }
    }
}

/// Whether a number `serde_json` reads as an f64 stays finite. An integer
/// short of 309 digits is finite whatever type it lands in.
pub fn in_range(text: &[u8]) -> bool {
    let float = text.len() > 308 || text.iter().any(|&b| matches!(b, b'e' | b'E'));
    !float
        || std::str::from_utf8(text)
            .ok()
            .and_then(|t| t.parse::<f64>().ok())
            .is_some_and(f64::is_finite)
}

/// Past a checked key and its colon, from the key's opening quote.
fn valid_key(json: &[u8], at: usize, space: impl Fn(usize) -> usize) -> Result<usize, usize> {
    if json.get(at) != Some(&b'"') {
        return Err(at);
    }
    let colon = space(valid_string(json, at)?);
    if json.get(colon) != Some(&b':') {
        return Err(colon);
    }
    Ok(colon + 1)
}

/// Past a checked string, from its opening quote.
fn valid_string(json: &[u8], at: usize) -> Result<usize, usize> {
    let (end, _) = string_end(json, at + 1).map_err(|_| at)?;
    let inner = &json[at + 1..end];
    if std::str::from_utf8(inner).is_err() || unescape(inner, |_| {}).is_err() {
        return Err(at);
    }
    Ok(end + 1)
}

/// Whether `text` is a number by JSON's grammar.
fn number(text: &[u8]) -> bool {
    let digits = |from: usize| {
        text.get(from..)
            .map_or(0, |t| t.iter().take_while(|b| b.is_ascii_digit()).count())
    };
    let mut at = usize::from(text.first() == Some(&b'-'));
    match text.get(at) {
        Some(b'0') => at += 1,
        Some(b'1'..=b'9') => at += digits(at),
        _ => return false,
    }
    if text.get(at) == Some(&b'.') {
        let n = digits(at + 1);
        if n == 0 {
            return false;
        }
        at += 1 + n;
    }
    if matches!(text.get(at), Some(b'e' | b'E')) {
        at += 1;
        if matches!(text.get(at), Some(b'+' | b'-')) {
            at += 1;
        }
        let n = digits(at);
        if n == 0 {
            return false;
        }
        at += n;
    }
    at == text.len()
}

/// A read in progress, of some slots where `MASKED` is set.
struct Walk<'p, 'a, 'v, const MASKED: bool> {
    paths: &'p Paths,
    json: &'a [u8],
    at: usize,
    visits: &'v mut [Visit],
    key: &'v mut Vec<u8>,
    /// The containers the walk is inside, so a path deeper than
    /// [`WALK_DEPTH`] can't run the stack out.
    depth: usize,
    /// The slots wanted where `MASKED` is set.
    mask: Option<&'p Wanted>,
}

/// The deepest container a walk enters, as deep as [`valid`] reads.
const WALK_DEPTH: usize = 128;

/// The most keys below a node that a member is matched against one by one.
const LINEAR: usize = 8;

impl<const MASKED: bool> Walk<'_, '_, '_, MASKED> {
    fn record(&mut self) {
        self.space();
        let start = self.at;
        let (count, items_count, wanted) =
            (self.live_edges(0), self.live_items(0), self.ends_at(0));
        match self.json.get(start) {
            // A malformed record keeps what was read before the fault. A set of
            // the root alone has no key to walk to, so its value is passed whole.
            Some(b'{') if !wanted || count > 0 || items_count > 0 => {
                self.visits[0].kind = Some(Kind::Map);
                self.at += 1;
                self.depth = 1;
                if matches!(self.object(0, wanted), Ok(true)) && wanted {
                    self.set_root(start, self.at);
                }
            }
            Some(b'[') if items_count > 0 => {
                self.visits[0].kind = Some(Kind::List);
                self.at += 1;
                self.depth = 1;
                if matches!(self.array(0, wanted), Ok(true)) && wanted {
                    self.set_root(start, self.at);
                }
            }
            Some(&b) => {
                let kind = kind_of(b);
                self.visits[0].kind = kind;
                if wanted
                    && let Some(kind) = kind
                    && let Ok(end) = root_end(self.json, start, kind)
                {
                    self.set_root(start, end);
                }
            }
            None => {}
        }
    }

    /// Notes where the whole record lies, for the root path.
    const fn set_root(&mut self, start: usize, end: usize) {
        self.visits[0].start = start;
        self.visits[0].end = end;
    }

    /// Whether `node` leads to a slot that is wanted.
    #[inline]
    fn live(&self, node: usize) -> bool {
        !MASKED
            || self
                .mask
                .is_some_and(|mask| self.paths.under[node].meets(mask))
    }

    /// Whether a wanted slot's reading ends at `node`, so its value's end is wanted.
    #[inline]
    fn ends_at(&self, node: usize) -> bool {
        self.paths.nodes[node].wanted
            && (!MASKED
                || self
                    .mask
                    .is_some_and(|mask| self.paths.ends[node].meets(mask)))
    }

    /// How many keys below `node` lead to a wanted slot.
    #[inline]
    fn live_edges(&self, node: usize) -> usize {
        let Node { first, count, .. } = self.paths.nodes[node];
        if !MASKED {
            return count;
        }
        self.paths.edges[first..first + count]
            .iter()
            .filter(|edge| self.live(edge.node))
            .count()
    }

    /// How many indexes below `node` lead to a wanted slot.
    #[inline]
    fn live_items(&self, node: usize) -> usize {
        let Node {
            items_first,
            items_count,
            ..
        } = self.paths.nodes[node];
        if !MASKED {
            return items_count;
        }
        self.paths.items[items_first..items_first + items_count]
            .iter()
            .filter(|&&(_, child)| self.live(child))
            .count()
    }

    /// Walks the object at `node` from just past its `{` until every child of
    /// `node` has been seen, then skips to its end when `to_end` is set. `true`
    /// once past the closing brace, `false` when it stopped short of it because
    /// nothing later in the record is wanted.
    fn object(&mut self, node: usize, to_end: bool) -> Result<bool, Malformed> {
        let Node {
            first,
            count,
            linear,
            ..
        } = self.paths.nodes[node];
        let mut left = self.live_edges(node);
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            self.visits[node].closed = true;
            return Ok(true);
        }
        loop {
            if self.byte()? != b'"' {
                return Err(Malformed);
            }
            let child = self.key(first, count, linear)?;
            // A colon straight after the key is the usual spelling.
            if self.peek() != Some(b':') {
                self.space();
                if self.peek() != Some(b':') {
                    return Err(Malformed);
                }
            }
            self.at += 1;
            self.space();
            if let Some(child) = child {
                // The child's end is needed for its own text, a later sibling, or this object's end.
                let need = to_end || left > 1 || self.ends_at(child);
                let ended = self.value(child, need)?;
                left -= 1;
                if left == 0 || !ended {
                    if to_end {
                        self.at = close(self.json, self.at)?;
                    }
                    return Ok(to_end);
                }
            } else {
                self.skip()?;
            }
            self.space();
            match self.byte()? {
                b',' => self.space(),
                b'}' => {
                    self.visits[node].closed = true;
                    return Ok(true);
                }
                _ => return Err(Malformed),
            }
        }
    }

    /// Reads a key from just past its opening quote to just past its closing
    /// one, and gives the child among `edges[first..first + count]` it names,
    /// unless that child was seen before: the first of two equal keys wins.
    fn key(
        &mut self,
        first: usize,
        count: usize,
        linear: bool,
    ) -> Result<Option<usize>, Malformed> {
        let json = self.json;
        let paths = self.paths;
        let start = self.at;
        let edges = &paths.edges[first..first + count];
        if linear {
            for edge in edges {
                let len = edge.key.len();
                // The closing quote sits where the key would end, which a key of another length
                // rarely has there.
                if let Some((&b'"', head)) =
                    json.get(start..=start + len).and_then(<[u8]>::split_last)
                    && same_bytes(head, edge.key.as_bytes())
                {
                    self.at = start + len + 1;
                    return Ok(Some(edge.node)
                        .filter(|&node| self.visits[node].kind.is_none() && self.live(node)));
                }
            }
        }
        let (end, escaped) = string_end(json, start)?;
        self.at = end + 1;
        let edge = if escaped {
            let limit = paths.longest;
            let decoded = &mut *self.key;
            decoded.clear();
            let mut over = false;
            unescape(&json[start..end], |part| {
                if over || decoded.len() + part.len() > limit {
                    over = true;
                } else {
                    decoded.extend_from_slice(part);
                }
            })?;
            if over {
                None
            } else {
                find(edges, decoded.as_slice())
            }
        } else if linear {
            // Every key below the node is spelt one way, and none matched it.
            None
        } else {
            match find(edges, &json[start..end]) {
                Some(edge) if edge.control && self.live(edge.node) => return Err(Malformed),
                found => found,
            }
        };
        Ok(edge
            .map(|edge| edge.node)
            .filter(|&node| self.visits[node].kind.is_none() && self.live(node)))
    }

    /// Passes the value at `node`, walking into it when it's an object holding
    /// wanted keys, and records where it lies. `false` when the walk stopped
    /// inside it, as [`Self::object`] does when `to_end` is unset.
    fn value(&mut self, node: usize, to_end: bool) -> Result<bool, Malformed> {
        let start = self.at;
        let kind = self.peek().and_then(kind_of).ok_or(Malformed)?;
        let (count, items_count) = (self.live_edges(node), self.live_items(node));
        let walk = match kind {
            Kind::Map => count > 0,
            Kind::List => items_count > 0,
            _ => false,
        };
        let mut scan = None;
        if walk {
            if self.depth == WALK_DEPTH {
                return Err(Malformed);
            }
            // Set before the walk, so a key found inside keeps its answer past a later fault.
            self.visits[node].kind = Some(kind);
            self.at += 1;
            self.depth += 1;
            let passed = if kind == Kind::Map {
                self.object(node, to_end)?
            } else {
                self.array(node, to_end)?
            };
            self.depth -= 1;
            if !passed {
                return Ok(false);
            }
        } else if kind == Kind::Str
            && self.ends_at(node)
            && let Some((end, escape)) = scan_string(self.json, start)
        {
            self.at = end;
            scan = Some(escape);
        } else {
            self.pass(kind)?;
        }
        let visit = &mut self.visits[node];
        visit.start = start;
        visit.end = self.at;
        visit.kind = Some(kind);
        visit.whole = scan.is_some();
        visit.escape = scan.unwrap_or(NO_ESCAPE);
        Ok(true)
    }

    /// Walks the array at `node` from just past its `[` as [`Self::object`]
    /// walks an object, reading the elements at its children's indexes. Two
    /// children at one index each read that element.
    fn array(&mut self, node: usize, to_end: bool) -> Result<bool, Malformed> {
        let paths = self.paths;
        let Node {
            items_first,
            items_count,
            ..
        } = paths.nodes[node];
        let items = &paths.items[items_first..items_first + items_count];
        // The last child that is read: past its index, the array's elements are passed over.
        let last = items.iter().rposition(|&(_, child)| self.live(child));
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            self.visits[node].closed = true;
            return Ok(true);
        }
        let mut next = 0;
        let mut i = 0;
        loop {
            let from = next;
            while items.get(next).is_some_and(|&(index, _)| index == i) {
                next += 1;
            }
            let start = self.at;
            let mut read = false;
            let mut ended = true;
            for (k, &(_, child)) in items.iter().enumerate().take(next).skip(from) {
                if !self.live(child) {
                    continue;
                }
                read = true;
                self.at = start;
                // As in an object: the end is needed for its text, a later child, or this array's end.
                let need = to_end || last.is_some_and(|last| k < last) || self.ends_at(child);
                ended = self.value(child, need)?;
            }
            if !read {
                self.skip()?;
            } else if last.is_none_or(|last| next > last) || !ended {
                if to_end {
                    self.at = close(self.json, self.at)?;
                }
                return Ok(to_end);
            }
            self.space();
            match self.byte()? {
                b',' => self.space(),
                b']' => {
                    self.visits[node].closed = true;
                    return Ok(true);
                }
                _ => return Err(Malformed),
            }
            i += 1;
        }
    }

    /// Passes a value nothing wants.
    fn skip(&mut self) -> Result<(), Malformed> {
        let kind = self.peek().and_then(kind_of).ok_or(Malformed)?;
        self.pass(kind)
    }

    /// Moves past the value of type `kind` that starts here, as [`value_end`] does.
    fn pass(&mut self, kind: Kind) -> Result<(), Malformed> {
        self.at = value_end(self.json, self.at, kind)?;
        Ok(())
    }

    #[inline]
    fn space(&mut self) {
        // Most structural bytes have no white space before them.
        if self.json.get(self.at).is_some_and(|&b| b > b' ') {
            return;
        }
        self.at = skip_space(self.json, self.at);
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.json.get(self.at).copied()
    }

    #[inline]
    fn byte(&mut self) -> Result<u8, Malformed> {
        let b = self.peek().ok_or(Malformed)?;
        self.at += 1;
        Ok(b)
    }
}

/// The offset just past the value of type `kind` at `at`, found by its
/// brackets and quotes. A number or literal must be followed by a byte that
/// can end it, so a record cut short never yields a shortened one.
pub(super) fn value_end(json: &[u8], at: usize, kind: Kind) -> Result<usize, Malformed> {
    match kind {
        Kind::Map | Kind::List => close(json, at + 1),
        Kind::Str => Ok(quote_at(json, at + 1)? + 1),
        Kind::Number | Kind::Bool | Kind::Null => scalar_end(json, at),
    }
}

/// The offset just past the number or literal at `at`, which a comma, a closing bracket or white
/// space must follow.
#[inline]
pub(super) fn scalar_end(json: &[u8], at: usize) -> Result<usize, Malformed> {
    let rest = json.get(at..).ok_or(Malformed)?;
    let len = rest
        .iter()
        .position(|&b| SCALAR[usize::from(b)] != IN_SCALAR)
        .ok_or(Malformed)?;
    if SCALAR[usize::from(rest[len])] != ENDS_SCALAR {
        return Err(Malformed);
    }
    Ok(at + len)
}

/// The offset of the quote closing the string whose contents start at `from`. A backslash passes
/// the byte after it, and a control byte is no stop: a string is read by its extent only.
#[inline]
pub(super) fn quote_at(json: &[u8], from: usize) -> Result<usize, Malformed> {
    let rest = json.get(from..).ok_or(Malformed)?;
    let i = quoted::stop(rest).ok_or(Malformed)?;
    if rest[i] == b'"' {
        return Ok(from + i);
    }
    quote_past_backslash(json, from + i + 2)
}

/// [`quote_at`] from `at`, the byte after the one a backslash passed.
#[inline(never)]
fn quote_past_backslash(json: &[u8], mut at: usize) -> Result<usize, Malformed> {
    loop {
        let rest = json.get(at..).ok_or(Malformed)?;
        let i = quoted::stop(rest).ok_or(Malformed)?;
        if rest[i] == b'"' {
            return Ok(at + i);
        }
        at += i + 2;
    }
}

/// A byte of a number or literal.
const IN_SCALAR: u8 = 0;
/// A byte that can end a number or literal: a comma, a closing bracket or white space.
const ENDS_SCALAR: u8 = 1;

/// What each byte is to the end of a number or literal.
static SCALAR: [u8; 256] = {
    let mut table = [2; 256];
    let mut byte = 0_u8;
    loop {
        let at = byte as usize;
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.') {
            table[at] = IN_SCALAR;
        } else if matches!(byte, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') {
            table[at] = ENDS_SCALAR;
        }
        if byte == u8::MAX {
            break table;
        }
        byte += 1;
    }
};

/// As [`value_end`], for a record that is the one value: a number or literal
/// may run to the end of the input.
fn root_end(json: &[u8], at: usize, kind: Kind) -> Result<usize, Malformed> {
    value_end(json, at, kind).or_else(|e| {
        let scalar = matches!(kind, Kind::Number | Kind::Bool | Kind::Null);
        let bare = json[at..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if scalar && bare {
            Ok(json.len())
        } else {
            Err(e)
        }
    })
}

/// The edge for `key`, by binary search on length and then bytes.
#[inline]
fn find<'e>(edges: &'e [Edge], key: &[u8]) -> Option<&'e Edge> {
    edges
        .binary_search_by(|edge| by_length(edge.key.as_bytes(), key))
        .ok()
        .map(|i| &edges[i])
}

/// The offset just past the bracket closing the container whose contents
/// start at `from`, found 64 bytes a step on json.rs's byte classes. Bracket
/// pairs aren't matched by type, and a backslash outside a string is malformed.
pub(super) fn close(json: &[u8], from: usize) -> Result<usize, Malformed> {
    let rest = json.get(from..).ok_or(Malformed)?;
    let (blocks, tail) = rest.as_chunks::<BLOCK>();
    let mut skip = Skip::default();
    for (i, block) in blocks.iter().enumerate() {
        if let Some(bit) = skip.block(Classes::of(block))? {
            return Ok(from + i * BLOCK + bit + 1);
        }
    }
    if tail.is_empty() {
        return Err(Malformed);
    }
    let classes = json.last_chunk::<BLOCK>().map_or_else(
        || {
            // A zero byte is in no class, so the padding changes nothing.
            let mut padded = [0; BLOCK];
            padded[..tail.len()].copy_from_slice(tail);
            Classes::of(&padded)
        },
        // Re-read the last 64 bytes and shift out the ones before the tail.
        |last| Classes::of(last).skip(BLOCK - tail.len()),
    );
    let bit = skip.block(classes)?.ok_or(Malformed)?;
    Ok(from + blocks.len() * BLOCK + bit + 1)
}

/// Container skip state carried from one block to the next.
struct Skip {
    depth: usize,
    /// All ones while a string is open across a block boundary.
    in_string: u64,
    /// 1 when a backslash ending the last block escapes this block's first byte.
    escaped: u64,
}

impl Default for Skip {
    fn default() -> Self {
        Self {
            depth: 1,
            in_string: 0,
            escaped: 0,
        }
    }
}

impl Skip {
    /// The bit of the byte in this block that closes the container, if one does.
    #[inline]
    fn block(&mut self, classes: Classes) -> Result<Option<usize>, Malformed> {
        let Classes {
            quotes,
            backslashes,
            opens,
            closes,
        } = classes;
        // The escape and string masks are depth_within's.
        let (escaped, next_escaped) = escapes(backslashes, self.escaped);
        let strings = prefix_xor(quotes & !escaped) ^ self.in_string;
        let shut = self.walk(opens & !strings, closes & !strings);
        let read = shut.map_or(u64::MAX, |bit| u64::MAX >> (63 - bit));
        if backslashes & !strings & read != 0 {
            return Err(Malformed);
        }
        self.in_string = 0_u64.wrapping_sub(strings >> 63);
        self.escaped = next_escaped;
        Ok(shut)
    }

    /// Applies one block's brackets in order, and gives the bit where the
    /// depth reaches zero.
    #[inline]
    const fn walk(&mut self, opens: u64, closes: u64) -> Option<usize> {
        let n_close = closes.count_ones() as usize;
        if n_close < self.depth {
            self.depth = self.depth + opens.count_ones() as usize - n_close;
            return None;
        }
        let mut marks = opens | closes;
        while marks != 0 {
            let bit = marks.trailing_zeros();
            if (closes >> bit) & 1 == 1 {
                self.depth -= 1;
                if self.depth == 0 {
                    return Some(bit as usize);
                }
            } else {
                self.depth += 1;
            }
            marks &= marks - 1;
        }
        None
    }
}

#[cfg(test)]
pub(super) mod tests;
