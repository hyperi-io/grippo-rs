// Project:   grippo
// File:      crates/grippo/src/sub/record/record/json.rs
// Purpose:   Raw JSON bytes as a record, read lazily with no value tree
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A JSON object's bytes as a [`Record`]. On x86-64 and aarch64 each read is
//! a sonic-rs lookup on the bytes, with UTF-8 checked only up to the value
//! read. sonic-rs builds nowhere else, so there the lookup is the compiled
//! path reader, [`Paths`], which stops at the value in the same way. A miss
//! reads each object on the path with `serde_json` to name where it missed, and
//! a fault anywhere in that object is `Malformed`.
//! A walk reads the whole record in two passes of its own on every target:
//! one checks it and finds where each container ends, one visits.

use std::borrow::Cow;
use std::cell::Cell;
use std::ops::Range;
use std::sync::OnceLock;

use wide::u8x16;

use crate::sub::core::Value;
use crate::sub::core::escape::{Spelling, push_quoted};
use crate::sub::core::hex;
use crate::sub::core::lease::{Lease, Scratch};
use crate::sub::core::path::same_bytes;
use crate::sub::core::space::{json_space, skip_space};
use crate::sub::kernel::kernel::ByteClass;
use crate::sub::kernel::kernel::route::{Pick, Routes, Way};

use super::{
    Kind, Miss, Node, PlainLiteral, Reads as PathSet, Record, Walk, Wanted, find_or_add, number,
};
use crate::sub::record::json::{
    MAX_DEPTH, Path as JsonPath, Paths, Slot, Slots, Values, in_range, string_pieces,
};
use crate::sub::record::number::NumberReading;
use crate::sub::record::path::unescape;

mod keyed;
mod roots;

use roots::{Absent, Roots};

/// Raw JSON bytes, read as a record. A record with duplicate keys is outside
/// what's defined.
#[derive(Debug, Clone, Copy)]
pub struct Json<'a> {
    bytes: &'a [u8],
}

impl<'a> Json<'a> {
    /// [`Record::find`] on the backend `B`: a root key the record surely
    /// lacks is ruled out unread, then the lookup.
    fn find_filtered<B: Reads, K: AsRef<str>>(self, path: &[K]) -> Result<&'a str, Miss> {
        let Some(first) = path.first() else {
            return Err(Miss::MissingRoot);
        };
        let key = first.as_ref().as_bytes();
        if plain(key)
            && root_absent(
                self.bytes,
                key,
                memchr::memmem::find_iter(self.bytes, key),
                &mut None,
            )
        {
            return Err(Miss::MissingRoot);
        }
        self.broken(self.find_on::<B, K>(path))
    }

    /// A miss of a read as [`Record::find_all`] gives it on a broken record:
    /// `Malformed` where an object record isn't UTF-8, and where a path read
    /// into a value of the wrong type in a record that doesn't end as an
    /// object does.
    fn broken(self, got: Result<&'a str, Miss>) -> Result<&'a str, Miss> {
        match got {
            Err(Miss::MissingRoot | Miss::MissingField)
                if is_object_record(self.bytes) && !is_utf8(self.bytes) =>
            {
                Err(Miss::Malformed)
            }
            Err(Miss::WrongParentType) if !is_utf8(self.bytes) || !Json::is_closed(self.bytes) => {
                Err(Miss::Malformed)
            }
            got => got,
        }
    }

    /// [`Record::find`] on the backend `B`, with no root key ruled out unread.
    fn find_on<B: Reads, K: AsRef<str>>(self, path: &[K]) -> Result<&'a str, Miss> {
        self.find_on_with::<B, K>(path, None)
    }

    /// [`Self::find_on`], naming a miss with `named`, the one-path set a
    /// [`ReadPlan`] keeps for the path, where there is one.
    fn find_on_with<B: Reads, K: AsRef<str>>(
        self,
        path: &[K],
        named: Option<&NamedPaths>,
    ) -> Result<&'a str, Miss> {
        if path.is_empty() {
            return Err(Miss::MissingRoot);
        }
        if path.len() > MAX_DEPTH {
            return self.too_deep::<B, K>(path);
        }
        let lookup = match B::lookup_class(self.bytes, path) {
            Lookup::Fault => self
                .into_number::<B, K>(path, named)
                .unwrap_or(Lookup::Fault),
            lookup => lookup,
        };
        if let Lookup::Found(raw) = lookup {
            // Neither backend reads a `\u` escape's digits, so the bytes before
            // the value are checked here. The value's own text is checked when
            // it is read as a value.
            let before = span_in(self.bytes, raw).map_or(self.bytes, |s| &self.bytes[..s.start]);
            if bad_unicode_escape(before) {
                return Err(Miss::Malformed);
            }
            return finished(self.bytes, raw);
        }
        if !is_object_record(self.bytes) {
            return Err(Miss::MissingRoot);
        }
        // A fault the lookup met stays one. The compiled reader passes over
        // faults, so it names only a miss the lookup found clean.
        let read = match lookup {
            Lookup::Missed(end) => &self.bytes[..end.min(self.bytes.len())],
            _ => self.bytes,
        };
        if lookup == Lookup::Fault || bad_unicode_escape(read) {
            return Err(Miss::Malformed);
        }
        // A value the compiled reader finds anyway is one the lookup refused.
        match self.miss_of::<B, K>(path, named) {
            Ok(_) => Err(Miss::Malformed),
            miss => miss,
        }
    }

    /// A lookup that faulted stepping into a number, read as the miss it
    /// gives on a number in a double's range: sonic-rs refuses one past that
    /// range as it steps into it. The compiled reader names the step that read
    /// into a value that isn't an object, and one lookup checks that value is
    /// a number. `None` for any other fault.
    #[cold]
    fn into_number<B: Reads, K: AsRef<str>>(
        self,
        path: &[K],
        named: Option<&NamedPaths>,
    ) -> Option<Lookup<'a>> {
        let local = NamedPaths::new();
        let paths = named.unwrap_or(&local).get_or_init(|| one_path(path));
        let step = paths
            .as_ref()?
            .read(self.bytes, |values| match values.get(0) {
                Some(Slot::WrongParentType(step @ 1..)) => Some(step),
                _ => None,
            })?;
        match B::lookup_class(self.bytes, &path[..step]) {
            Lookup::Found(raw) if matches!(raw.as_bytes().first(), Some(b'-' | b'0'..=b'9')) => {
                span_in(self.bytes, raw).map(|s| Lookup::Missed(s.start + 1))
            }
            _ => None,
        }
    }

    /// A path of more than [`MAX_DEPTH`] keys, read no deeper than a record
    /// grippo accepts nests: what its first [`MAX_DEPTH`] keys give when they
    /// miss, a step into a list or a whole scalar there, and `Malformed` for an
    /// object nested past that depth or a scalar cut short.
    #[cold]
    #[inline(never)]
    fn too_deep<B: Reads, K: AsRef<str>>(self, path: &[K]) -> Result<&'a str, Miss> {
        let raw = self.find_on_with::<B, K>(&path[..MAX_DEPTH], None)?;
        Err(match raw.as_bytes().first() {
            Some(b'[') => Miss::WrongParentType,
            Some(b'{') => Miss::Malformed,
            _ if scalar_whole(raw) => Miss::WrongParentType,
            _ => Miss::Malformed,
        })
    }

    /// Why a lookup of `path` found nothing, as the compiled path reader says
    /// it for the whole path at every depth: the batched read of the same path
    /// answers alike, on either backend. The one-path set is `named` where a
    /// plan holds it, and built here where not.
    fn miss_of<B: Reads, K: AsRef<str>>(
        self,
        path: &[K],
        named: Option<&NamedPaths>,
    ) -> Result<&'a str, Miss> {
        let local = NamedPaths::new();
        let paths = named.unwrap_or(&local).get_or_init(|| one_path(path));
        let Some(paths) = paths else {
            return Err(Miss::MissingRoot);
        };
        paths.read(self.bytes, |values| {
            let Some(slot) = values.get(0) else {
                return Err(Miss::MissingRoot);
            };
            // The value a step read into is checked in full, as it is the last
            // thing the walk read.
            if let Slot::WrongParentType(step @ 1..) = slot {
                let parent = &path[..step];
                if B::lookup_class(self.bytes, parent) == Lookup::Fault
                    || !self.parent_whole(parent)
                {
                    return Err(Miss::Malformed);
                }
            }
            // As the batched read checks UTF-8: to the end of the value found,
            // or to the end of the record where there is none.
            let end = slot.found().map_or(self.bytes.len(), |raw| raw.span().end);
            let head = &self.bytes[..end];
            if !head.is_ascii() && std::str::from_utf8(head).is_err() {
                return Err(Miss::Malformed);
            }
            from_slot(slot)
        })
    }

    /// Whether the value at `parent`, the one a path reads into, is whole: a
    /// scalar in its grammar, with a `,`, `}` or `]` after it. A list or an
    /// object is whole once it's found.
    fn parent_whole<K: AsRef<str>>(self, parent: &[K]) -> bool {
        let Ok(path) = JsonPath::from_keys(parent.iter().map(|k| k.as_ref().to_owned())) else {
            return false;
        };
        let paths = Paths::new([path]);
        let mut slots = Slots::new();
        match paths.read_with(self.bytes, &mut slots).get(0) {
            Some(Slot::Found(raw)) => {
                scalar_whole(raw.text()) && finished(self.bytes, raw.text()).is_ok()
            }
            _ => false,
        }
    }

    /// The record in `bytes`. A byte order mark first is a fault of the
    /// record: [`Json::without_bom`] drops it for a caller that reads a file.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// `bytes` less a byte order mark at the start. A [`Json`] over what this
    /// gives reads the record behind the mark, and its spans are offsets in
    /// that slice, not in `bytes`.
    #[must_use]
    pub const fn without_bom(bytes: &[u8]) -> &[u8] {
        match bytes {
            [0xEF, 0xBB, 0xBF, rest @ ..] => rest,
            _ => bytes,
        }
    }

    /// Whether a record that opens as an object has the `}` last, ignoring
    /// white space. It reads the two ends alone, so it costs a few
    /// instructions, where [`Json::is_valid`] reads the whole record.
    ///
    /// It refuses a record cut short before its last byte is a `}`, and text
    /// after the record that doesn't end in one. It passes a record cut short
    /// at an inner value's `}`, text that ends in `}`, two objects in a row and
    /// a trailing comma. A record that doesn't open as an object is closed,
    /// since a read of it finds no key.
    #[must_use]
    pub fn is_closed(bytes: &[u8]) -> bool {
        let bytes = Json::without_bom(bytes);
        match bytes.iter().find(|&&b| !json_space(b)) {
            Some(b'{') => bytes.iter().rev().find(|&&b| !json_space(b)) == Some(&b'}'),
            _ => true,
        }
    }

    /// Whether `bytes` is one JSON value in UTF-8, after an optional byte
    /// order mark, with nothing after it but white space. Each number reads
    /// as a finite double, so `1e999` is refused, as `serde_json` refuses it.
    ///
    /// The reads of a [`Json`] stop at the value they find, so a record cut
    /// short, or with a stray comma or text after that value, reads in part.
    /// A filter that must not pass what a parser rejects checks first.
    #[must_use]
    pub fn is_valid(bytes: &[u8]) -> bool {
        std::str::from_utf8(Json::without_bom(bytes)).is_ok_and(valid)
    }
}

impl<'a> Record<'a> for Json<'a> {
    /// The value's JSON text.
    type At = &'a str;
    const ONE_PASS: bool = true;

    fn find_all<F: FnMut(usize, Result<&'a str, Miss>)>(self, reads: &PathSet, out: F) {
        self.find_all_leased(reads.plan(), out);
    }

    fn find_some<F: FnMut(usize, Result<&'a str, Miss>)>(
        self,
        reads: &PathSet,
        wanted: &Wanted,
        out: F,
    ) -> bool {
        self.find_some_on(reads.plan(), wanted, true, out)
    }

    /// Through the set's compiled form, which holds each root key's finder.
    fn find_in(self, reads: &PathSet, i: usize) -> Result<&'a str, Miss> {
        self.find_planned(reads.plan(), i)
    }

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<&'a str, Miss> {
        self.find_filtered::<Active, K>(path)
    }

    fn find_below<K: AsRef<str>>(self, at: &'a str, path: &[K]) -> Result<&'a str, Miss> {
        below(at, path)
    }

    fn kind(self, at: &'a str) -> Result<Kind, Miss> {
        kind(at)
    }

    /// A list or an object is the record's own text, borrowed.
    fn value(self, at: &'a str) -> Result<Value<'a>, Miss> {
        value(at, NumberReading::Cel)
    }

    fn value_exact(self, at: &'a str) -> Result<Value<'a>, Miss> {
        value(at, NumberReading::Exact)
    }

    fn scalar(self, at: &'a str) -> Result<Option<Value<'a>>, Miss> {
        scalar(at, NumberReading::Cel)
    }

    fn text(self, at: &'a str) -> Result<Cow<'a, str>, Miss> {
        text(at)
    }

    /// A string whose bytes between its quotes are `plain`'s is `plain`, and
    /// one with other bytes and no backslash or control byte isn't. A string
    /// holding a backslash may spell `plain` with an escape, and one holding a
    /// control byte is `Malformed`, so the caller reads both.
    fn is_plain_str(self, at: &'a str, plain: &PlainLiteral) -> Option<bool> {
        let inner = between_quotes(at)?.as_bytes();
        if same_bytes(inner, plain.as_str().as_bytes()) {
            return Some(true);
        }
        (!has_escape_or_control(inner)).then_some(false)
    }

    /// With no backslash or control byte a string's text is the bytes between
    /// its quotes.
    fn plain_str(self, at: &'a str) -> Option<&'a str> {
        between_quotes(at).filter(|inner| !has_escape_or_control(inner.as_bytes()))
    }

    #[allow(clippy::type_complexity, reason = "the trait's signature")]
    fn raw_json(self) -> Option<(&'a [u8], fn(&'a str) -> &'a str)> {
        Some((self.bytes, |at| at))
    }
}

impl<'a> Walk<'a> for Json<'a> {
    fn walk<F: FnMut(Node<'a, &'a str>)>(self, visit: F) -> Result<(), Miss> {
        self.walk_in(&mut Lease::take(&WALK), visit)
    }

    /// None: each key is a node's, at its [`Node::key_at`].
    fn walk_named<F: FnMut(Node<'a, &'a str>)>(
        self,
        visit: F,
        _names: &dyn Fn(super::Name<'_>, super::NameKeys<'_>),
    ) -> Result<(), Miss> {
        self.walk(visit)
    }

    /// One place when the two texts are the same span of the record.
    fn same_place(self, a: &'a str, b: &'a str) -> bool {
        std::ptr::eq(a, b)
    }
}

/// One step of [`Json::walk_once_in`].
pub enum Walked<'a> {
    /// A value, a list's or object's text still empty.
    Value(Node<'a, &'a str>),
    /// The innermost list or object still open closes, with this text.
    Closed(&'a str),
}

/// The buffers a walk of raw JSON uses, kept to reuse across records.
#[derive(Debug, Default)]
pub struct WalkBufs {
    ends: Vec<usize>,
    open: Vec<(bool, usize)>,
}

impl Scratch for WalkBufs {
    fn clear(&mut self) {
        self.ends.clear();
        self.open.clear();
    }

    fn room(&self) -> usize {
        self.ends.capacity() * size_of::<usize>()
            + self.open.capacity() * size_of::<(bool, usize)>()
    }
}

#[cfg(test)]
thread_local! {
    /// The paths the last keyed scan settled, one bit each.
    static KEYED: Cell<u64> = const { Cell::new(0) };
    /// The route a test sends each strict read down, `None` for the pick.
    static ROUTE: Cell<Option<Way>> = const { Cell::new(None) };
}

/// The route `routes` picks for the next strict read.
#[inline]
fn route_pick(routes: &Routes) -> Pick {
    #[cfg(test)]
    if let Some(way) = ROUTE.get() {
        return Pick { way, learn: false };
    }
    routes.pick()
}

thread_local! {
    /// The thread's [`WalkBufs`], lent to a walk that is given none.
    static WALK: Cell<WalkBufs> = const {
        Cell::new(WalkBufs { ends: Vec::new(), open: Vec::new() })
    };
}

impl<'a> Json<'a> {
    /// As [`Walk::walk`], in `bufs`' buffers.
    #[doc(hidden)]
    pub fn walk_in<F: FnMut(Node<'a, &'a str>)>(
        self,
        bufs: &mut WalkBufs,
        mut visit: F,
    ) -> Result<(), Miss> {
        let text = std::str::from_utf8(self.bytes).map_err(|_| Miss::Malformed)?;
        let object = text.as_bytes().get(space(text.as_bytes(), 0)) == Some(&b'{');
        values_in(text, bufs, |level, key, kind, at| {
            // An object root is the record itself, so its members are at depth 0.
            let depth = if object {
                level.checked_sub(1)
            } else {
                Some(level)
            };
            if let Some(depth) = depth {
                visit(node(depth, key, kind, at));
            }
        })
    }

    /// As [`Self::walk_in`] in one pass, which visits before it has checked
    /// the whole record. A list's or object's `at` is empty when it's
    /// visited, and its whole text follows as [`Walked::Closed`] when it
    /// closes, innermost first, the root's included.
    #[doc(hidden)]
    pub fn walk_once_in(
        self,
        bufs: &mut WalkBufs,
        mut visit: impl FnMut(Walked<'a>),
    ) -> Result<(), Miss> {
        let text = std::str::from_utf8(self.bytes).map_err(|_| Miss::Malformed)?;
        let object = text.as_bytes().get(space(text.as_bytes(), 0)) == Some(&b'{');
        bufs.ends.clear();
        let mut step = |s: Step<'a>| match s {
            Step::Value(level, key, kind, at) => {
                let depth = if object {
                    level.checked_sub(1)
                } else {
                    Some(level)
                };
                if let Some(depth) = depth {
                    visit(Walked::Value(node(depth, key, kind, at)));
                }
            }
            Step::Closed(at) => visit(Walked::Closed(at)),
        };
        scan(text, &mut bufs.ends, &mut bufs.open, Pass::Once, &mut step)
    }

    /// Writes the record to `out` with each value in `strings` replaced by a
    /// JSON string of the bytes given for it, invalid UTF-8 as U+FFFD.
    ///
    /// Each value is an `At` from this record, in document order, none
    /// inside another, as [`Walk::walk`] gives them.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when an `At` isn't from this record or comes
    /// before the end of the last one, with `out` left as it was.
    pub fn splice_strings<B: AsRef<[u8]>>(
        self,
        strings: &[(&'a str, B)],
        out: &mut Vec<u8>,
    ) -> Result<(), Miss> {
        let mark = out.len();
        let mut copied = 0;
        for (at, value) in strings {
            let Some(span) = span_in(self.bytes, at).filter(|s| s.start >= copied) else {
                out.truncate(mark);
                return Err(Miss::Malformed);
            };
            out.extend_from_slice(&self.bytes[copied..span.start]);
            push_string(out, value.as_ref());
            copied = span.end;
        }
        out.extend_from_slice(&self.bytes[copied..]);
        Ok(())
    }
}

impl<'a> Json<'a> {
    /// Reads every path of `read`, giving `out` each path's position and what
    /// [`Record::find`] gives for it alone, whatever else the record holds.
    ///
    /// Where one read of the paths beats a lookup of each ([`Json::batch_pays`])
    /// the paths are read in one pass and the read is checked as
    /// [`Json::find_all_values`] says, and else each is found alone. A root
    /// key [`Record::find`] rules out with no read is `MissingRoot`. A plan of
    /// one path is read as [`Json::find_planned`] reads it.
    #[doc(hidden)]
    pub fn find_all_with(
        self,
        read: &ReadPlan,
        scratch: &mut Slots,
        out: impl FnMut(usize, Result<&'a str, Miss>),
    ) {
        self.find_all_on::<Active>(read, scratch, false, out);
    }

    /// [`Json::find_all_with`] on the backend `B`, with one read of the paths
    /// where `batch` is set, whatever it costs.
    fn find_all_on<B: Reads>(
        self,
        read: &ReadPlan,
        scratch: &mut Slots,
        batch: bool,
        mut out: impl FnMut(usize, Result<&'a str, Miss>),
    ) {
        let wanted = Wanted::all();
        if self.find_unread::<B>(read, &wanted, &mut out) {
            return;
        }
        let Some(absent) = self.find_ruled_out(read, &wanted, &mut out) else {
            return;
        };
        if !batch && !self.batch_pays::<B>(read, &absent, &wanted) {
            return self.find_all_alone::<B>(read, &absent, &wanted, out);
        }
        let values = read.paths.read_with(self.bytes, scratch);
        self.find_all_values::<B>(read, &values, &absent, &wanted, out);
    }

    /// [`Json::find_all_with`] in the thread's own [`Slots`].
    pub(super) fn find_all_leased(
        self,
        read: &ReadPlan,
        out: impl FnMut(usize, Result<&'a str, Miss>),
    ) {
        self.find_some_leased(read, &Wanted::all(), out);
    }

    /// [`Json::find_all_leased`] for the paths `wanted` names alone: no other
    /// path is found, checked or given to `out`.
    pub(super) fn find_some_leased(
        self,
        read: &ReadPlan,
        wanted: &Wanted,
        out: impl FnMut(usize, Result<&'a str, Miss>),
    ) {
        self.find_some_on(read, wanted, false, out);
    }

    /// [`Json::find_some_leased`], which with `skip` may give `out` no call
    /// for a path that is `MissingRoot`, and then returns `true`.
    fn find_some_on(
        self,
        read: &ReadPlan,
        wanted: &Wanted,
        skip: bool,
        mut out: impl FnMut(usize, Result<&'a str, Miss>),
    ) -> bool {
        if self.find_unread::<Active>(read, wanted, &mut out) {
            return false;
        }
        if Active::STRICT
            && let Some(tree) = read.keyed()
            && let Some(live) = tree.live(0, wanted)
        {
            return self.find_routed(read, tree, wanted, live, skip, out);
        }
        // Ruling roots out only shrinks the live paths, so no scan pays now.
        let Some(absent) = self.find_ruled_out(read, wanted, &mut out) else {
            return false;
        };
        if !self.batch_pays::<Active>(read, &absent, wanted) {
            self.find_all_alone::<Active>(read, &absent, wanted, out);
            return false;
        }
        read.paths
            .read_some(self.bytes, &read.slots_of(wanted), |values| {
                self.find_all_values::<Active>(read, &values, &absent, wanted, out);
            });
        false
    }

    /// Path `i` of `read` found on its own, as [`Record::find`] finds it.
    #[cold]
    #[inline(never)]
    fn find_left(self, read: &ReadPlan, i: usize) -> Result<&'a str, Miss> {
        self.find_planned_on::<Active>(read, i)
    }

    /// The paths `wanted` names, `live` of them in the tree, read by the
    /// route [`ReadPlan::routes`] picks: the keyed scan, or a search for each
    /// root key and then a scan of the roots the record holds, which stops
    /// once it has them, or a find of the one path left.
    fn find_routed(
        self,
        read: &ReadPlan,
        tree: &keyed::KeyTree,
        wanted: &Wanted,
        live: (u64, u64),
        skip: bool,
        mut out: impl FnMut(usize, Result<&'a str, Miss>),
    ) -> bool {
        let pick = route_pick(&read.routes);
        let len = self.bytes.len();
        if pick.way == SCAN {
            let (skipped, walked) = self.find_keyed(read, tree, wanted, live, 0, skip, out);
            if pick.learn {
                read.routes.learn(SCAN, walk_cost(tree, walked), len);
            }
            return skipped;
        }
        let searched = read.search_cost(len);
        let Some(absent) = self.find_ruled_out(read, wanted, &mut out) else {
            if pick.learn {
                read.routes.learn(SEARCH, searched, len);
            }
            return false;
        };
        let Some(live) = tree.live(absent.low, wanted) else {
            if pick.learn {
                read.routes
                    .learn(SEARCH, searched + key_search_cost(len), len);
            }
            return self.find_one_left(read, tree, wanted, &absent, skip, out);
        };
        let (skipped, walked) = self.find_keyed(read, tree, wanted, live, absent.low, skip, out);
        if pick.learn {
            read.routes
                .learn(SEARCH, searched + walk_cost(tree, walked), len);
        }
        skipped
    }

    /// The paths `wanted` names where the roots `absent` rules out leave a
    /// keyed scan one tree path at most, so `tree` has no leaves: that path
    /// found alone at its root's hit, and the rest `MissingRoot`, which with
    /// `skip` `out` isn't given. Gives `skip`.
    fn find_one_left(
        self,
        read: &ReadPlan,
        tree: &keyed::KeyTree,
        wanted: &Wanted,
        absent: &Absent,
        skip: bool,
        mut out: impl FnMut(usize, Result<&'a str, Miss>),
    ) -> bool {
        let want = tree.want(wanted);
        let gone = want & tree.ruled_out(absent.low);
        for i in tree.plan_paths(want & !gone) {
            out(
                i,
                self.find_planned_at::<Active>(read, i, absent.hit(read.root_of[i])),
            );
        }
        if !skip {
            tree.missing_roots(gone, wanted, &mut out);
        }
        skip
    }

    /// The paths `wanted` names read in one strict pass with `tree`: the tree
    /// paths of `live` and the leaves, with the tree paths of `want` not in
    /// `live`, the leaves of the roots `absent` rules out, one bit a root,
    /// and every path with no keys given `MissingRoot`. What the scan leaves
    /// is found alone. Gives what the scan walked.
    #[allow(
        clippy::too_many_arguments,
        reason = "the read, its tree and its sink, and the route's rule-out"
    )]
    fn find_keyed(
        self,
        read: &ReadPlan,
        tree: &keyed::KeyTree,
        wanted: &Wanted,
        (want, live): (u64, u64),
        absent: u128,
        skip: bool,
        mut out: impl FnMut(usize, Result<&'a str, Miss>),
    ) -> (bool, keyed::Walked) {
        let mut hits = tree.hits(wanted, absent, |i| {
            if !skip {
                out(i, Err(Miss::MissingRoot));
            }
        });
        let (left, walked) = tree.scan(self.bytes, live, &mut hits, &mut out);
        #[cfg(test)]
        KEYED.set(live & !left);
        if !skip {
            tree.missing_roots(want & !live, wanted, &mut out);
        }
        for i in tree.plan_paths(left) {
            std::hint::cold_path();
            out(i, self.find_left(read, i));
        }
        if hits.any_left() && !(skip && hits.closed()) {
            tree.leaves_left(&hits, |i| self.find_left(read, i), out);
        }
        (skip, walked)
    }

    /// Whether one read of the paths beats a lookup of each. A strict backend
    /// checks the read with a lookup of its own, which only a set of
    /// [`BATCH_PATHS`] paths or more in a record of [`BATCH_BYTES`] bytes pays
    /// for, in `instr_find_agree`.
    fn batch_pays<B: Reads>(self, read: &ReadPlan, absent: &Absent, wanted: &Wanted) -> bool {
        !B::STRICT
            || (BATCH_BYTES.contains(&self.bytes.len())
                && (0..read.paths_keys.len())
                    .filter(|&i| wanted.has(i) && !read.is_absent(i, absent))
                    .count()
                    >= BATCH_PATHS)
    }

    /// Each path found on its own, as [`Record::find`] finds it. The roots
    /// `absent` rules out are `MissingRoot` already, as `find` rules them out
    /// before its lookup.
    fn find_all_alone<B: Reads>(
        self,
        read: &ReadPlan,
        absent: &Absent,
        wanted: &Wanted,
        mut out: impl FnMut(usize, Result<&'a str, Miss>),
    ) {
        for i in (0..read.paths_keys.len()).filter(|&i| wanted.has(i)) {
            out(
                i,
                if read.is_absent(i, absent) {
                    Err(Miss::MissingRoot)
                } else {
                    self.find_planned_at::<B>(read, i, absent.hit(read.root_of[i]))
                },
            );
        }
    }

    /// What [`Json::find_all_with`] answers with no read of the set: a lone
    /// path, and each path of a record that isn't an object, found with
    /// [`Record::find`]. `true` when it has answered them all.
    fn find_unread<B: Reads>(
        self,
        read: &ReadPlan,
        wanted: &Wanted,
        out: &mut impl FnMut(usize, Result<&'a str, Miss>),
    ) -> bool {
        if read.single {
            if wanted.has(0) {
                out(0, self.find_planned_on::<B>(read, 0));
            }
            return true;
        }
        if !is_object_record(self.bytes) {
            (0..read.paths_keys.len())
                .filter(|&i| wanted.has(i))
                .for_each(|i| out(i, self.find_filtered::<B, _>(&read.paths_keys[i])));
            return true;
        }
        false
    }

    /// The roots the record rules out unread, one bit each, or `None` when
    /// every path `wanted` names is ruled out and given `MissingRoot`.
    fn find_ruled_out(
        self,
        read: &ReadPlan,
        wanted: &Wanted,
        out: &mut impl FnMut(usize, Result<&'a str, Miss>),
    ) -> Option<Absent> {
        let n = read.paths_keys.len();
        let absent = read.roots.absent(self.bytes);
        if (0..n)
            .filter(|&i| wanted.has(i))
            .all(|i| read.is_absent(i, &absent))
        {
            (0..n)
                .filter(|&i| wanted.has(i))
                .for_each(|i| out(i, Err(Miss::MissingRoot)));
            return None;
        }
        Some(absent)
    }

    /// What [`Json::find_all_with`] answers from `values`, the read of the record,
    /// where `absent` has the roots [`Json::find_ruled_out`] ruled out.
    ///
    /// A path's answer is what `B`'s `find` gives it alone. The compiled reader
    /// skips what no path reads by its brackets and quotes, so a read of a
    /// record with a fault there finds a value `B` may refuse. Where `B` is
    /// strict, the answers are taken from the read only when `B` finds the
    /// value ending last by itself and gets the same value, which shows the
    /// bytes before every other value to be sound. Otherwise each path is read
    /// again on its own.
    fn find_all_values<B: Reads>(
        self,
        read: &ReadPlan,
        values: &Values<'_, 'a>,
        absent: &Absent,
        wanted: &Wanted,
        mut out: impl FnMut(usize, Result<&'a str, Miss>),
    ) {
        let n = read.paths_keys.len();
        let paths = || (0..n).filter(|&i| wanted.has(i));
        let is_absent = |i: usize| read.is_absent(i, absent);
        let read_slot = |i: usize| read.slot_of[i].and_then(|at| values.get(at));
        let end_of = |slot: Option<Slot<'_>>| {
            slot.and_then(Slot::found)
                .map_or(self.bytes.len(), |raw| raw.span().end)
        };
        // What `slot` gives for path `i`, before the check that the record is
        // UTF-8 as far as the value ends.
        let settle = |slot: Slot<'a>| match from_slot(slot) {
            Err(Miss::WrongParentType) if !Json::is_closed(self.bytes) => Err(Miss::Malformed),
            got => got.and_then(|raw| finished(self.bytes, raw)),
        };
        let mut limit = 0;
        // The value that ends last, as its end and path, and the furthest start
        // of a value. They stand as `answer` gives them where the record is
        // UTF-8 to the end of every value.
        let (mut last_value, mut furthest_start) = (None, 0);
        // A path with no slot is found alone, so its read bounds nothing here.
        for i in paths().filter(|&i| !is_absent(i) && read.slot_of[i].is_some()) {
            let slot = read_slot(i);
            limit = limit.max(end_of(slot));
            if let Some(slot) = slot
                && let Ok(raw) = settle(slot)
                && let Some(span) = span_in(self.bytes, raw)
            {
                last_value = last_value.max(Some((span.end, i)));
                furthest_start = furthest_start.max(span.start);
            }
        }
        let head = &self.bytes[..limit];
        let valid = if head.is_ascii() {
            limit
        } else {
            std::str::from_utf8(head).map_or_else(|e| e.valid_up_to(), str::len)
        };
        // A root ruled out is `MissingRoot` with no slot read, so a set of many
        // paths over a record that holds few of them reads only the slots it holds.
        let answer = |i: usize| {
            let Some(slot) = Some(i).filter(|&i| !is_absent(i)).and_then(read_slot) else {
                return Err(Miss::MissingRoot);
            };
            if end_of(Some(slot)) > valid {
                return Err(Miss::Malformed);
            }
            settle(slot)
        };
        let whole = valid == limit;
        let last = if !B::STRICT {
            None
        } else if whole {
            last_value
        } else {
            paths()
                .filter_map(|i| {
                    let raw = answer(i).ok()?;
                    Some((span_in(self.bytes, raw)?.end, i))
                })
                .max()
        };
        let sound =
            last.is_none_or(|(_, i)| self.find_filtered::<B, _>(&read.paths_keys[i]) == answer(i));
        // Neither backend reads a `\u` escape's digits, so each value taken from
        // the read needs the bytes before its own start free of a bad one.
        let first_bad = if sound {
            let furthest = if whole {
                furthest_start
            } else {
                paths()
                    .filter_map(|i| span_in(self.bytes, answer(i).ok()?).map(|s| s.start))
                    .max()
                    .unwrap_or(0)
            };
            first_bad_unicode_escape(&self.bytes[..furthest])
        } else {
            None
        };
        let before_bad = |i: usize| {
            first_bad.is_none_or(|bad| {
                answer(i)
                    .ok()
                    .and_then(|raw| span_in(self.bytes, raw))
                    .is_some_and(|s| bad >= s.start)
            })
        };
        for i in paths() {
            let got = answer(i);
            let trusted = is_absent(i) || sound && got.is_ok() && before_bad(i);
            // A fault the read met may lie past what this path reads, so the
            // path is read again on its own, and no other path's fault changes
            // its answer.
            out(
                i,
                if trusted {
                    got
                } else {
                    self.find_filtered::<B, _>(&read.paths_keys[i])
                },
            );
        }
    }

    /// What [`Record::find`] gives for path `i` of `read`, its root key ruled
    /// out with the finder `read` built once. A path of plain keys whose root
    /// key first matches is read in one strict pass.
    #[doc(hidden)]
    pub fn find_planned(self, read: &ReadPlan, i: usize) -> Result<&'a str, Miss> {
        self.find_planned_on::<Active>(read, i)
    }

    /// [`Json::find_planned`] on the backend `B`.
    #[inline]
    fn find_planned_on<B: Reads>(self, read: &ReadPlan, i: usize) -> Result<&'a str, Miss> {
        self.find_planned_at::<B>(read, i, None)
    }

    /// [`Json::find_planned_on`], with `known` where the root key's quoted
    /// spelling first sits when a search of this record has found it.
    #[inline]
    fn find_planned_at<B: Reads>(
        self,
        read: &ReadPlan,
        i: usize,
        known: Option<usize>,
    ) -> Result<&'a str, Miss> {
        let Some(path) = read.paths_keys.get(i).filter(|p| !p.is_empty()) else {
            return Err(Miss::MissingRoot);
        };
        let named = read.named.get(i);
        let root = read.roots.get(read.root_of[i]);
        let Some(root) = root.filter(|r| r.plain) else {
            return self.broken(self.find_on_with::<B, _>(path, named));
        };
        let hit = known.or_else(|| root.find(self.bytes));
        if hit.is_none() && !has_unicode_escape(self.bytes, &mut None) {
            return Err(Miss::MissingRoot);
        }
        // The lone read only accepts: anything it can't settle goes to `find`.
        if let Some(h) = hit
            && read.lone[i]
            && let Some(settled) = keyed::lone(path, self.bytes, h)
            && (B::STRICT || settled != Err(Miss::Malformed))
        {
            return settled;
        }
        self.broken(self.find_on_with::<B, _>(path, named))
    }
}

/// The one-path set a [`ReadPlan`] builds once for a path, `None` for a path
/// the compiled reader can't hold.
type NamedPaths = std::sync::OnceLock<Option<Paths>>;

/// The set of the one path `path`, `None` for a path the compiled reader can't
/// hold.
fn one_path<K: AsRef<str>>(path: &[K]) -> Option<Paths> {
    let path = JsonPath::from_keys(path.iter().map(|k| k.as_ref().to_owned())).ok()?;
    Some(Paths::new([path]))
}

/// Whether `bytes` is UTF-8 throughout.
const fn is_utf8(bytes: &[u8]) -> bool {
    bytes.is_ascii() || std::str::from_utf8(bytes).is_ok()
}

/// The value `raw` a lookup found in `json`, or `Malformed` where it isn't
/// finished: the next byte past white space is none of `,`, `}` and `]`, or a
/// number or literal ends the record, since it may be cut short. A string or a
/// container that ends the record is whole, and so is a number or literal with
/// white space after it.
fn finished<'a>(json: &[u8], raw: &'a str) -> Result<&'a str, Miss> {
    let Some(span) = span_in(json, raw) else {
        return Ok(raw);
    };
    let after = &json[span.end..];
    if matches!(after.first(), Some(b',' | b'}' | b']')) {
        return Ok(raw);
    }
    let next = after.iter().find(|&&b| !json_space(b));
    let ends_whole =
        !after.is_empty() || matches!(raw.as_bytes().first(), Some(b'"' | b'{' | b'['));
    match next {
        Some(b',' | b'}' | b']') => Ok(raw),
        None if ends_whole => Ok(raw),
        _ => Err(Miss::Malformed),
    }
}

/// The fewest paths one read of a record beats a lookup of each for.
const BATCH_PATHS: usize = 8;

/// The sizes of record in which one read of [`BATCH_PATHS`] paths beats a
/// lookup of each.
const BATCH_BYTES: std::ops::Range<usize> = 1024..4096;

/// A compiled set of paths for [`Json::find_all_with`], with each root key's
/// prefilter.
#[derive(Debug, Default)]
pub struct ReadPlan {
    paths: Paths,
    /// Each path's slot in `paths`, `None` for a path with no keys, which
    /// [`Record::find`] reads as `MissingRoot`, and for one of more than
    /// [`MAX_DEPTH`] keys, which is found alone.
    slot_of: Box<[Option<usize>]>,
    /// Each path's root key, by position in `roots`, `usize::MAX` for none.
    root_of: Box<[usize]>,
    roots: Roots,
    /// Each path's keys.
    paths_keys: Box<[Box<[String]>]>,
    /// The one-path set of each path, built when a lookup of it first fails.
    named: Box<[NamedPaths]>,
    /// There's only one path: a single lookup beats the walk.
    single: bool,
    /// The paths as a tree of keys, for one strict read of them all, built
    /// on the first such read.
    keyed: OnceLock<Option<keyed::KeyTree>>,
    /// Whether each path is read alone by [`keyed::lone`].
    lone: Box<[bool]>,
    /// Which route reads a record of a strict plan for less of late.
    routes: Routes,
}

/// The instructions a member the keyed scan walks costs, and a byte it
/// passes: least squares over `instr_find_agree`'s scans, within 13%.
const WALK_MEMBER: u64 = 261;
const WALK_BYTE: u64 = 2;

/// What a scan to the root's close adds a byte, for the record's check, and
/// a member, where the root's keys are hashed: callgrind of W7's filter sets.
const WALK_CHECKED: u64 = 1;
const WALK_HASHED: u64 = 75;

/// The instructions a root key's search for its quoted spelling costs, and
/// the bytes of record it searches an instruction: callgrind of W7's filter
/// sets, 323 a root of a 591-byte record.
const SEARCH_ROOT: u64 = 100;
const SEARCHED_AN_INSTRUCTION: u64 = 3;

/// The routes of a strict read: the keyed scan of every wanted root, or a
/// search for each root key first, which lets the scan stop at the last
/// root the record holds.
const SCAN: Way = Way::First;
const SEARCH: Way = Way::Second;

/// What a search of a record of `len` bytes for one key costs, in
/// instructions, which a lone find of one path costs too.
fn key_search_cost(len: usize) -> u64 {
    SEARCH_ROOT + u64::try_from(len).unwrap_or(u64::MAX) / SEARCHED_AN_INSTRUCTION
}

/// What a keyed scan of `tree` that walked `walked` costs, in instructions.
fn walk_cost(tree: &keyed::KeyTree, walked: keyed::Walked) -> u64 {
    let (members, bytes) = (u64::from(walked.members), u64::from(walked.bytes));
    let per_member = WALK_MEMBER + if tree.hashed() { WALK_HASHED } else { 0 };
    let per_byte = WALK_BYTE + if walked.closed { WALK_CHECKED } else { 0 };
    per_member * members + per_byte * bytes
}

impl ReadPlan {
    /// What a search for each root key of a record of `len` bytes costs, in
    /// instructions.
    fn search_cost(&self, len: usize) -> u64 {
        let roots = u64::try_from(self.roots.len()).unwrap_or(u64::MAX);
        roots.saturating_mul(key_search_cost(len))
    }

    /// Whether path `i` is ruled out with no read: it has no keys, or its
    /// root is in `absent`.
    #[inline]
    fn is_absent(&self, i: usize, absent: &Absent) -> bool {
        self.root_of[i] == usize::MAX || absent.has(self.root_of[i])
    }

    /// `wanted`, a set of this plan's paths, as the set of compiled slots they
    /// read: a path with no keys has none, so each later path's slot is one
    /// lower.
    fn slots_of<'w>(&self, wanted: &'w Wanted) -> Cow<'w, Wanted> {
        if wanted.is_all() || self.paths.len() == self.paths_keys.len() {
            return Cow::Borrowed(wanted);
        }
        let mut slots = Wanted::default();
        for (i, slot) in self.slot_of.iter().enumerate() {
            if let &Some(slot) = slot
                && wanted.has(i)
            {
                slots.insert(slot);
            }
        }
        Cow::Owned(slots)
    }

    /// The plan for `paths`, each a list of keys, in order.
    pub fn new(paths: &[&[String]]) -> Self {
        Self::owning(paths.iter().map(|&keys| Box::from(keys)).collect())
    }

    /// The plan for `paths`, each a list of keys, in order, kept by the plan.
    pub(super) fn owning(paths: Box<[Box<[String]>]>) -> Self {
        if paths.is_empty() {
            return Self::default();
        }
        let mut names: Vec<&str> = Vec::new();
        let mut sorted = Vec::new();
        let mut root_of = Vec::with_capacity(paths.len());
        let mut slot_of = Vec::with_capacity(paths.len());
        let mut compiled = Vec::with_capacity(paths.len());
        for keys in &paths {
            let Some(first) = keys.first().map(String::as_str) else {
                root_of.push(usize::MAX);
                slot_of.push(None);
                continue;
            };
            let at = find_or_add(&mut names, &mut sorted, |name| name.cmp(&first), || first);
            root_of.push(at);
            let path = (keys.len() <= MAX_DEPTH)
                .then(|| JsonPath::from_keys(keys.iter().cloned()).ok())
                .flatten();
            slot_of.push(path.is_some().then_some(compiled.len()));
            compiled.extend(path);
        }
        let roots = Roots::new(&names);
        let lone = paths
            .iter()
            .zip(&root_of)
            .map(|(keys, &r)| {
                roots.get(r).is_some_and(|root| root.plain)
                    && keys
                        .split_first()
                        .is_some_and(|(_, below)| keyed::lone_takes(below))
            })
            .collect();
        Self {
            keyed: OnceLock::new(),
            paths: Paths::new(compiled),
            slot_of: slot_of.into_boxed_slice(),
            root_of: root_of.into_boxed_slice(),
            roots,
            lone,
            routes: Routes::default(),
            named: paths.iter().map(|_| NamedPaths::new()).collect(),
            single: paths.len() == 1,
            paths_keys: paths,
        }
    }

    /// Each path's keys, in order.
    pub(super) fn paths_keys(&self) -> &[Box<[String]>] {
        &self.paths_keys
    }

    /// The paths as a tree of keys, built on the first call.
    fn keyed(&self) -> Option<&keyed::KeyTree> {
        self.keyed
            .get_or_init(|| keyed::KeyTree::new(&self.paths_keys, &self.root_of))
            .as_ref()
    }
}

/// `key` between double quotes, as a record spells a key with no escape.
fn quote(key: &str) -> Box<[u8]> {
    [b"\"", key.as_bytes(), b"\""].concat().into()
}

/// Whether a key may be ruled out by its spelling: it isn't empty and holds
/// no `"`, `\`, `/` or control character, the bytes an escape other than
/// `\u` can spell.
fn plain(key: &[u8]) -> bool {
    !key.is_empty()
        && !key
            .iter()
            .any(|&b| b < 0x20 || matches!(b, b'"' | b'\\' | b'/'))
}

/// Whether the root key `key`, found in `json` at `hits`, is surely not in
/// it: no hit sits between quotes and `json` holds no `\u` escape, cached in
/// `escape`.
fn root_absent(
    json: &[u8],
    key: &[u8],
    mut hits: impl Iterator<Item = usize>,
    escape: &mut Option<bool>,
) -> bool {
    let quoted =
        hits.any(|at| at > 0 && json[at - 1] == b'"' && json.get(at + key.len()) == Some(&b'"'));
    !quoted && !has_unicode_escape(json, escape)
}

/// Whether the string, number or literal `raw` is whole by JSON's grammar:
/// escapes decode, no control character, a number in its grammar. A list or an
/// object isn't checked here.
fn scalar_whole(raw: &str) -> bool {
    let b = raw.as_bytes();
    match b.first() {
        Some(b'"') => {
            b.len() >= 2 && b[b.len() - 1] == b'"' && unescape(&b[1..b.len() - 1], |_| {}).is_ok()
        }
        Some(b'-' | b'0'..=b'9') => number_end(b, 0) == Ok(b.len()),
        Some(b't') => b == b"true",
        Some(b'f') => b == b"false",
        Some(b'n') => b == b"null",
        _ => true,
    }
}

/// Where the first `\u` escape in `json` that isn't four hex digits, or a
/// surrogate half with no other half beside it, starts. A skip over a string
/// passes them, and a parser refuses them.
fn first_bad_unicode_escape(json: &[u8]) -> Option<usize> {
    static ESCAPE: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
        std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"\\u"));
    let hex4 = |at: usize| json.get(at..at + 4).and_then(hex::value);
    // Most records hold no backslash, and one byte search shows it.
    let mut from = memchr::memchr(b'\\', json)?;
    while let Some(i) = json.get(from..).and_then(|rest| ESCAPE.find(rest)) {
        let at = from + i;
        from = at + 2;
        // A backslash after an odd run of them is itself escaped: the `u` is text.
        let before = json[..at].iter().rev().take_while(|&&b| b == b'\\').count();
        if before % 2 == 1 {
            continue;
        }
        let Some(code) = hex4(at + 2) else {
            return Some(at);
        };
        from = at + 6;
        match code {
            0xD800..=0xDBFF => {
                let mate = json.get(from..from + 2) == Some(b"\\u")
                    && hex4(from + 2).is_some_and(|low| (0xDC00..=0xDFFF).contains(&low));
                if !mate {
                    return Some(at);
                }
                from += 6;
            }
            0xDC00..=0xDFFF => return Some(at),
            _ => {}
        }
    }
    None
}

/// Whether [`first_bad_unicode_escape`] finds one in `json`.
fn bad_unicode_escape(json: &[u8]) -> bool {
    first_bad_unicode_escape(json).is_some()
}

/// Whether `json` holds a `\u` escape, found once and kept in `escape`.
fn has_unicode_escape(json: &[u8], escape: &mut Option<bool>) -> bool {
    !*escape.get_or_insert_with(|| {
        !memchr::memchr_iter(b'\\', json).any(|at| json.get(at + 1) == Some(&b'u'))
    })
}

/// What [`Record::find`] gives for a path, from its slot in a [`Paths`] read
/// of an object record.
const fn from_slot(slot: Slot<'_>) -> Result<&str, Miss> {
    match slot {
        Slot::Found(raw) => Ok(raw.text()),
        Slot::MissingRoot | Slot::WrongParentType(0) => Err(Miss::MissingRoot),
        Slot::MissingField(_) => Err(Miss::MissingField),
        Slot::WrongParentType(_) => Err(Miss::WrongParentType),
        // A fault, and a slot a later release adds: the read fails closed.
        _ => Err(Miss::Malformed),
    }
}

/// Whether the record's first byte past whitespace opens an object.
fn is_object_record(json: &[u8]) -> bool {
    json.get(skip_space(json, 0)) == Some(&b'{')
}

/// A member's key decoded, and its raw text with its quotes.
pub(super) type Key<'a> = (Cow<'a, str>, &'a str);

/// The node for a value, its key placed at the key's raw text.
fn node<'a>(depth: usize, key: Option<Key<'a>>, kind: Kind, at: &'a str) -> Node<'a, &'a str> {
    let (key, key_at) = match key {
        Some((name, raw)) => (Some(name), Some(raw)),
        None => (None, None),
    };
    Node {
        depth,
        key,
        kind,
        at,
        key_is_value: false,
        key_at,
    }
}

/// Where `at` sits in `bytes`, `None` when it isn't inside them.
pub(super) fn span_in(bytes: &[u8], at: &str) -> Option<Range<usize>> {
    bytes.subslice_range(at.as_bytes()).map(Range::from)
}

/// Appends `value` as a JSON string, invalid UTF-8 as U+FFFD.
pub(super) fn push_string(out: &mut Vec<u8>, value: &[u8]) {
    let len = out.len();
    if push_quoted(out, value, Spelling::Named) && std::str::from_utf8(value).is_err() {
        out.truncate(len);
        string_pieces(&String::from_utf8_lossy(value), |piece| {
            out.extend_from_slice(piece.as_bytes());
        });
    }
}

/// JSON whitespace.
static SPACE: ByteClass = ByteClass::new(1 << b' ' | 1 << b'\t' | 1 << b'\n' | 1 << b'\r');

/// JSON whitespace from `at` on, skipped. A run of two bytes or more, such as
/// an indent, goes to the vector run of [`ByteClass`].
#[inline]
fn space(bytes: &[u8], mut at: usize) -> usize {
    for _ in 0..2 {
        if !bytes.get(at).copied().is_some_and(json_space) {
            return at;
        }
        at += 1;
    }
    at + SPACE.run(&bytes[at..])
}

/// Calls `visit` with each value in the JSON text `text`: its nesting level,
/// 0 for the root, its key in an object, its kind and its raw text, in
/// document order. The whole text is checked before the first call.
#[cfg(feature = "parse")]
pub(super) fn values<'a>(
    text: &'a str,
    visit: impl FnMut(usize, Option<Key<'a>>, Kind, &'a str),
) -> Result<(), Miss> {
    values_in(text, &mut Lease::take(&WALK), visit)
}

/// Whether `text` is one JSON value, [`values`]' check without its visit, with
/// each number one `serde_json` reads.
pub(super) fn valid(text: &str) -> bool {
    valid_within(text, 0)
}

/// As [`valid`], for text written inside `outer` containers of other JSON.
pub(super) fn valid_within(text: &str, outer: usize) -> bool {
    let Some(depth) = VALID_DEPTH.checked_sub(outer) else {
        return false;
    };
    let mut lease = Lease::take(&WALK);
    let bufs: &mut WalkBufs = &mut lease;
    scan(
        text,
        &mut bufs.ends,
        &mut bufs.open,
        Pass::Valid(depth),
        &mut |_| {},
    )
    .is_ok()
}

/// As [`values`], in `bufs`' buffers.
fn values_in<'a>(
    text: &'a str,
    bufs: &mut WalkBufs,
    mut visit: impl FnMut(usize, Option<Key<'a>>, Kind, &'a str),
) -> Result<(), Miss> {
    let mut step = |s: Step<'a>| {
        if let Step::Value(level, key, kind, raw) = s {
            visit(level, key, kind, raw);
        }
    };
    bufs.ends.clear();
    scan(text, &mut bufs.ends, &mut bufs.open, Pass::Check, &mut step)?;
    scan(text, &mut bufs.ends, &mut bufs.open, Pass::Visit, &mut step)
}

/// The most containers nested in a value `serde_json` reads: its recursion
/// limit is 128, and the 128th open container is the one it refuses.
const VALID_DEPTH: usize = 127;

/// What a pass over the text does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Check the grammar and record where each container ends, in the order
    /// they open.
    Check,
    /// Visit each value, a container's raw text known from `Check` when it
    /// opens.
    Visit,
    /// As `Check`, and a number must also read as a finite double and the
    /// containers nest no deeper than this, as `serde_json` reads it.
    Valid(usize),
    /// Check and visit together: a container's text is empty when it opens,
    /// and given whole as it closes.
    Once,
}

/// One step of a pass that visits.
enum Step<'a> {
    /// A value: its nesting level, its key in an object, its kind and its raw
    /// text.
    Value(usize, Option<Key<'a>>, Kind, &'a str),
    /// The innermost container still open closes, with this raw text.
    Closed(&'a str),
}

/// One pass over `text`, as `pass` says.
fn scan<'a, F: FnMut(Step<'a>)>(
    text: &'a str,
    ends: &mut Vec<usize>,
    open: &mut Vec<(bool, usize)>,
    pass: Pass,
    step: &mut F,
) -> Result<(), Miss> {
    let b = text.as_bytes();
    let emit = !matches!(pass, Pass::Check | Pass::Valid(_));
    // Each open container: whether it is an object, and its slot in `ends`.
    open.clear();
    let mut opened = 0;
    let mut key: Option<Key<'a>> = None;
    let mut at = space(b, 0);
    loop {
        let start = at;
        let kind = match b.get(at) {
            Some(b'{') => Kind::Map,
            Some(b'[') => Kind::List,
            Some(b'"') => Kind::Str,
            Some(b't' | b'f') => Kind::Bool,
            Some(b'n') => Kind::Null,
            Some(b'-' | b'0'..=b'9') => Kind::Number,
            _ => return Err(Miss::Malformed),
        };
        if let Kind::Map | Kind::List = kind {
            if let Pass::Valid(depth) = pass
                && open.len() >= depth
            {
                return Err(Miss::Malformed);
            }
            let slot = opened;
            opened += 1;
            let raw = match pass {
                Pass::Check | Pass::Valid(_) => {
                    ends.push(0);
                    None
                }
                Pass::Visit => {
                    let end = *ends.get(slot).ok_or(Miss::Malformed)?;
                    Some(text.get(start..end).ok_or(Miss::Malformed)?)
                }
                Pass::Once => {
                    // Here a slot holds where its container starts.
                    ends.push(start);
                    Some(&text[start..start])
                }
            };
            if let Some(raw) = raw {
                step(Step::Value(open.len(), key.take(), kind, raw));
            }
            let object = kind == Kind::Map;
            open.push((object, slot));
            at = space(b, at + 1);
            let close = if object { b'}' } else { b']' };
            if b.get(at) != Some(&close) {
                if object {
                    key = Some(member_key(text, &mut at, emit)?);
                }
                continue;
            }
        } else {
            let end = match kind {
                Kind::Str => string_end(b, at)?.0,
                Kind::Number => number_end(b, at)?,
                _ => {
                    let word: &[u8] = match b[at] {
                        b't' => b"true",
                        b'f' => b"false",
                        _ => b"null",
                    };
                    if !b[at..].starts_with(word) {
                        return Err(Miss::Malformed);
                    }
                    at + word.len()
                }
            };
            let raw = &text[start..end];
            if matches!(pass, Pass::Valid(_)) && kind == Kind::Number && !in_range(raw.as_bytes()) {
                return Err(Miss::Malformed);
            }
            if emit {
                step(Step::Value(open.len(), key.take(), kind, raw));
            }
            at = space(b, end);
        }
        // After a value: a comma before the next, or the closes that follow.
        loop {
            let Some(&(object, slot)) = open.last() else {
                return if at == b.len() {
                    Ok(())
                } else {
                    Err(Miss::Malformed)
                };
            };
            match b.get(at) {
                Some(b',') => {
                    at = space(b, at + 1);
                    if object {
                        key = Some(member_key(text, &mut at, emit)?);
                    }
                    break;
                }
                Some(b'}') if object => {}
                Some(b']') if !object => {}
                _ => return Err(Miss::Malformed),
            }
            match pass {
                Pass::Check | Pass::Valid(_) => ends[slot] = at + 1,
                Pass::Visit => {}
                Pass::Once => step(Step::Closed(&text[ends[slot]..=at])),
            }
            open.pop();
            at = space(b, at + 1);
        }
    }
}

/// The member key at `at`, decoded when `emit` is on and checked either way,
/// with `at` moved past its colon.
fn member_key<'a>(text: &'a str, at: &mut usize, emit: bool) -> Result<Key<'a>, Miss> {
    let b = text.as_bytes();
    if b.get(*at) != Some(&b'"') {
        return Err(Miss::Malformed);
    }
    let (end, escaped) = string_end(b, *at)?;
    let raw = &text[*at..end];
    let key = match (emit, escaped) {
        (false, _) => Cow::Borrowed(""),
        (true, true) => string(raw)?,
        (true, false) => Cow::Borrowed(&text[*at + 1..end - 1]),
    };
    *at = space(b, end);
    if b.get(*at) != Some(&b':') {
        return Err(Miss::Malformed);
    }
    *at = space(b, *at + 1);
    Ok((key, raw))
}

/// The end of the JSON string opening at `at`, its escapes checked as the
/// decoder checks them, and whether it holds one. A `\u` high surrogate must
/// be followed by a `\u` low surrogate, and a low surrogate can't stand alone.
fn string_end(b: &[u8], at: usize) -> Result<(usize, bool), Miss> {
    let mut i = at + 1;
    let mut escaped = false;
    loop {
        i += quote_or_backslash(b.get(i..).unwrap_or_default())?;
        if b[i] == b'"' {
            return Ok((i + 1, escaped));
        }
        escaped = true;
        i += match b.get(i + 1) {
            Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => 2,
            Some(b'u') => match b.get(i + 2..i + 6).and_then(hex::value) {
                Some(0xD800..=0xDBFF)
                    if b.get(i + 6..i + 8) == Some(b"\\u")
                        && matches!(
                            b.get(i + 8..i + 12).and_then(hex::value),
                            Some(0xDC00..=0xDFFF)
                        ) =>
                {
                    12
                }
                Some(0xD800..=0xDFFF) | None => return Err(Miss::Malformed),
                Some(_) => 6,
            },
            _ => return Err(Miss::Malformed),
        };
    }
}

/// Where the first `"` or `\` in `rest` sits. Malformed when a control byte
/// comes first or neither is there.
#[inline]
fn quote_or_backslash(rest: &[u8]) -> Result<usize, Miss> {
    match crate::sub::kernel::kernel::quoted::stop_or_control(rest) {
        Some(i) if rest[i] >= 0x20 => Ok(i),
        _ => Err(Miss::Malformed),
    }
}

/// The end of the JSON number starting at `at`, held to JSON's grammar.
pub(super) fn number_end(b: &[u8], at: usize) -> Result<usize, Miss> {
    let digits = |mut i: usize| {
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        i
    };
    let mut i = at + usize::from(b.get(at) == Some(&b'-'));
    i = match b.get(i) {
        Some(b'0') => i + 1,
        Some(b'1'..=b'9') => digits(i + 1),
        _ => return Err(Miss::Malformed),
    };
    if b.get(i) == Some(&b'.') {
        let after = digits(i + 1);
        if after == i + 1 {
            return Err(Miss::Malformed);
        }
        i = after;
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1 + usize::from(matches!(b.get(i + 1), Some(b'+' | b'-')));
        let after = digits(i);
        if after == i {
            return Err(Miss::Malformed);
        }
        i = after;
    }
    Ok(i)
}

/// Whether `text` is one JSON number, and one that reads as a finite double,
/// as `serde_json` reads it.
pub(super) fn is_number(text: &str) -> bool {
    number_end(text.as_bytes(), 0) == Ok(text.len()) && in_range(text.as_bytes())
}

/// A list's or an object's text under [`NumberReading::Exact`]: as written
/// when it is valid JSON, else with each number past `f64` written as a string
/// of its text, as the exact reading reads that number alone.
fn exact_text(raw: &str) -> Result<Cow<'_, str>, Miss> {
    if valid(raw) {
        return Ok(Cow::Borrowed(raw));
    }
    let mut out = String::with_capacity(raw.len() + 8);
    let mut from = 0;
    {
        let mut lease = Lease::take(&WALK);
        values_in(raw, &mut lease, |_, _, kind, value| {
            if kind == Kind::Number
                && !in_range(value.as_bytes())
                && let Some(span) = raw.substr_range(value)
            {
                out.push_str(&raw[from..span.start]);
                out.push('"');
                out.push_str(value);
                out.push('"');
                from = span.end;
            }
        })?;
    }
    out.push_str(&raw[from..]);
    if valid(&out) {
        Ok(Cow::Owned(out))
    } else {
        Err(Miss::Malformed)
    }
}

/// Whether raw JSON text is an object.
fn is_object(raw: &str) -> bool {
    raw.as_bytes().first() == Some(&b'{')
}

/// The raw text at `path` below the JSON value `obj`, one lookup when it's
/// there.
pub(super) fn below<'a, K: AsRef<str>>(obj: &'a str, path: &[K]) -> Result<&'a str, Miss> {
    if path.is_empty() {
        return Ok(obj);
    }
    if !is_object(obj) {
        return Err(Miss::WrongParentType);
    }
    if let Some(raw) = backend::lookup_str(obj, path) {
        return Ok(raw);
    }
    walk::<Active, K>(obj, path)
}

/// Each key of `path` read in turn from `at`, naming the first miss.
fn walk<'a, B: Reads, K: AsRef<str>>(mut at: &'a str, path: &[K]) -> Result<&'a str, Miss> {
    for key in path {
        if !is_object(at) {
            return Err(Miss::WrongParentType);
        }
        at = B::member(at, key.as_ref())?.ok_or(Miss::MissingField)?;
    }
    Ok(at)
}

/// What the raw JSON text of a value is, by its first byte.
pub(super) const fn kind(raw: &str) -> Result<Kind, Miss> {
    kind_of(raw.as_bytes().first())
}

/// What a JSON value whose first byte is `first` is.
pub(super) const fn kind_of(first: Option<&u8>) -> Result<Kind, Miss> {
    Ok(match first {
        Some(b'"') => Kind::Str,
        Some(b't' | b'f') => Kind::Bool,
        Some(b'n') => Kind::Null,
        Some(b'[') => Kind::List,
        Some(b'{') => Kind::Map,
        Some(b'-' | b'0'..=b'9') => Kind::Number,
        _ => return Err(Miss::Malformed),
    })
}

/// The raw JSON text of a value as a [`Value`], a list or an object as that
/// text once it checks as JSON, and a number under `reading`. Under
/// [`NumberReading::Exact`] a list or an object holding a number past `f64`
/// holds it as a string, as [`exact_text`] writes it.
pub(super) fn value(raw: &str, reading: NumberReading) -> Result<Value<'_>, Miss> {
    let kind = kind(raw)?;
    let text = match kind {
        Kind::List | Kind::Map if reading == NumberReading::Exact => exact_text(raw)?,
        Kind::List | Kind::Map if valid(raw) => Cow::Borrowed(raw),
        Kind::List | Kind::Map => return Err(Miss::Malformed),
        _ => return scalar(raw, reading)?.ok_or(Miss::Malformed),
    };
    Ok(if kind == Kind::List {
        Value::List(text)
    } else {
        Value::Map(text)
    })
}

/// The raw JSON text of a value as a [`Value`] when it isn't a list or an
/// object, `None` when it is.
pub(super) fn scalar(raw: &str, reading: NumberReading) -> Result<Option<Value<'_>>, Miss> {
    Ok(Some(match raw.as_bytes().first() {
        Some(b'"') => Value::Str(string(raw)?),
        Some(b't') => Value::Bool(true),
        Some(b'f') => Value::Bool(false),
        Some(b'n') => Value::Null,
        Some(b'[' | b'{') => return Ok(None),
        Some(b'-' | b'0'..=b'9') => number(raw, reading)?,
        _ => return Err(Miss::Malformed),
    }))
}

/// The raw JSON text of a value as text: a string decoded, anything else as
/// written.
pub(super) fn text(raw: &str) -> Result<Cow<'_, str>, Miss> {
    if raw.as_bytes().first() == Some(&b'"') {
        string(raw)
    } else {
        Ok(Cow::Borrowed(raw))
    }
}

/// A JSON string's text decoded, borrowed when it holds no escape. A raw
/// control byte is `Malformed` with or without an escape: `decode` refuses it.
fn string(raw: &str) -> Result<Cow<'_, str>, Miss> {
    let inner = between_quotes(raw).ok_or(Miss::Malformed)?;
    if has_escape_or_control(inner.as_bytes()) {
        decode(inner).map(Cow::Owned)
    } else {
        Ok(Cow::Borrowed(inner))
    }
}

/// A JSON string's text between its quotes, holding an escape, decoded into
/// one allocation: decoding never makes the text longer.
fn decode(inner: &str) -> Result<String, Miss> {
    let mut out = Vec::with_capacity(inner.len());
    crate::sub::core::path::unescape(inner.as_bytes(), |piece| out.extend_from_slice(piece))
        .map_err(|_| Miss::Malformed)?;
    String::from_utf8(out).map_err(|_| Miss::Malformed)
}

/// The text between a JSON string's quotes, `None` for any other value.
#[inline]
fn between_quotes(raw: &str) -> Option<&str> {
    let b = raw.as_bytes();
    if b.len() < 2 || b[0] != b'"' || b[b.len() - 1] != b'"' {
        return None;
    }
    raw.get(1..raw.len() - 1)
}

/// Whether `bytes` holds a `\` or a byte below 0x20, the two a string's text
/// is not lent for. A field value is short, where memchr's dispatch and
/// core's search cost more: under 16 bytes it is read as words of 8, a pair
/// of loads that overlap, and from 16 as blocks of 16 bytes.
#[inline]
fn has_escape_or_control(bytes: &[u8]) -> bool {
    match bytes {
        [] => false,
        &[b] => b == b'\\' || b < 0x20,
        _ => has_stop(bytes),
    }
}

/// [`has_escape_or_control`] for two bytes or more, out of line: inlined, it
/// added 16 instructions to an `==` that matched, where it never runs.
#[inline(never)]
fn has_stop(bytes: &[u8]) -> bool {
    let Some(last) = bytes.last_chunk::<16>() else {
        return words_stop(bytes, may_stop) && words_stop(bytes, stops);
    };
    let (blocks, _) = bytes.as_chunks::<16>();
    blocks
        .iter()
        .fold(block_stops(last), |found, block| found | block_stops(block))
        .any()
}

/// The lanes of `block` that are a `\` or below 0x20.
#[inline]
fn block_stops(block: &[u8; 16]) -> u8x16 {
    let v = u8x16::from(*block);
    v.simd_eq(u8x16::splat(b'\\')) | v.min(u8x16::splat(0x1f)).simd_eq(v)
}

const ONES: u64 = u64::from_le_bytes([1; 8]);
const HIGH: u64 = ONES << 7;

/// The high bit of each byte of `w` is set where it is a `\` or below 0x20,
/// or from 0x80 up, and the other bits mean nothing.
#[inline]
const fn may_stop(w: u64) -> u64 {
    (w ^ (ONES * b'\\' as u64)).wrapping_sub(ONES) | w.wrapping_sub(ONES * 0x20)
}

/// As [`may_stop`], and set only where the byte is a `\` or below 0x20.
#[inline]
const fn stops(w: u64) -> u64 {
    let slash = w ^ (ONES * b'\\' as u64);
    slash.wrapping_sub(ONES) & !slash | w.wrapping_sub(ONES * 0x20) & !w
}

/// Whether `hits` sets a high bit for `bytes`, of 2 to 15 bytes, read as two
/// loads that overlap: the first and the last 2, 4 or 8 bytes.
#[inline]
fn words_stop(bytes: &[u8], hits: impl Fn(u64) -> u64) -> bool {
    let n = bytes.len();
    let found = match n {
        2..=3 => {
            let pair = |at: usize| u64::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
            hits((pair(0) | pair(n - 2) << 16) * 0x0000_0001_0000_0001)
        }
        4..=7 => {
            let quad = |at: usize| {
                let four = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
                u64::from(u32::from_le_bytes(four))
            };
            hits(quad(0) | quad(n - 4) << 32)
        }
        _ => {
            let word = |at: usize| {
                let mut w = [0; 8];
                w.copy_from_slice(&bytes[at..at + 8]);
                u64::from_le_bytes(w)
            };
            hits(word(0)) | hits(word(n - 8))
        }
    };
    found & HIGH != 0
}

/// A JSON object's keys, decoded, in document order where sonic-rs builds
/// and in key order elsewhere.
pub(super) fn object_keys(obj: &str) -> Result<Vec<String>, Miss> {
    backend::object_keys(obj)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use simd as backend;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
use portable as backend;

/// The backend this target reads with.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
type Active = simd::Sonic;

/// The backend this target reads with.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
type Active = portable::Serde;

/// What a lookup of a path came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lookup<'a> {
    /// The raw text of the value.
    Found(&'a str),
    /// Nothing there: a key the object lacks, or a step into a value that
    /// isn't an object. The compiled reader says which. The lookup read up to
    /// the offset it holds.
    Missed(usize),
    /// The record is broken where the lookup read, or the lookup can't tell.
    Fault,
}

/// The reads of a lookup: one in place, then the reads by key that name a miss.
trait Reads {
    /// The lookup refuses a fault in a value it skips that the compiled path
    /// reader passes over.
    const STRICT: bool;

    /// The raw text at `path` in `json`, when one lookup finds it in place.
    fn lookup<'a, K: AsRef<str>>(json: &'a [u8], path: &[K]) -> Option<&'a str>;

    /// What [`Reads::lookup`] came to. A backend that can tell a fault from a
    /// miss says so, and the default reads every failure as a miss.
    fn lookup_class<'a, K: AsRef<str>>(json: &'a [u8], path: &[K]) -> Lookup<'a> {
        Self::lookup(json, path).map_or(Lookup::Missed(json.len()), Lookup::Found)
    }

    /// The raw text of the value at `key` in the object `obj`.
    fn member<'a>(obj: &'a str, key: &str) -> Result<Option<&'a str>, Miss>;
}

/// The reads on sonic-rs, which builds only for x86-64 and aarch64.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod simd {
    use std::borrow::Cow;

    use super::{Lookup, Miss, Reads};

    /// The sonic-rs backend.
    pub(super) struct Sonic;

    impl Reads for Sonic {
        const STRICT: bool = true;

        fn lookup<'a, K: AsRef<str>>(json: &'a [u8], path: &[K]) -> Option<&'a str> {
            lookup(json, path)
        }

        fn lookup_class<'a, K: AsRef<str>>(json: &'a [u8], path: &[K]) -> Lookup<'a> {
            match sonic_rs::get_from_slice(json, path.iter().map(AsRef::as_ref)) {
                Ok(v) => borrowed(&v).map_or(Lookup::Fault, Lookup::Found),
                Err(e) if e.is_not_found() || e.is_unmatched_type() => {
                    Lookup::Missed(e.offset() + 1)
                }
                Err(_) => Lookup::Fault,
            }
        }

        fn member<'a>(obj: &'a str, key: &str) -> Result<Option<&'a str>, Miss> {
            member(obj, key)
        }
    }

    /// The raw text at `path` in `json`, when one lookup finds it in place.
    pub(super) fn lookup<'a, K: AsRef<str>>(json: &'a [u8], path: &[K]) -> Option<&'a str> {
        sonic_rs::get_from_slice(json, path.iter().map(AsRef::as_ref))
            .ok()
            .and_then(|v| borrowed(&v))
    }

    /// As [`lookup`] on text, with no UTF-8 check.
    pub(super) fn lookup_str<'a, K: AsRef<str>>(obj: &'a str, path: &[K]) -> Option<&'a str> {
        sonic_rs::get_from_str(obj, path.iter().map(AsRef::as_ref))
            .ok()
            .and_then(|v| borrowed(&v))
    }

    /// The value's raw text, when sonic-rs could hand it back in place.
    fn borrowed<'a>(v: &sonic_rs::LazyValue<'a>) -> Option<&'a str> {
        match v.as_raw_cow() {
            Cow::Borrowed(raw) => Some(raw),
            Cow::Owned(_) => None,
        }
    }

    /// The raw text of the value at `key` in the object `obj`.
    pub(super) fn member<'a>(obj: &'a str, key: &str) -> Result<Option<&'a str>, Miss> {
        found(sonic_rs::get_from_str(obj, [key]))
    }

    fn found(got: sonic_rs::Result<sonic_rs::LazyValue<'_>>) -> Result<Option<&str>, Miss> {
        match got {
            Ok(v) => match v.as_raw_cow() {
                Cow::Borrowed(raw) => Ok(Some(raw)),
                Cow::Owned(_) => Err(Miss::Malformed),
            },
            Err(e) if e.is_not_found() => Ok(None),
            Err(_) => Err(Miss::Malformed),
        }
    }

    pub(super) fn object_keys(obj: &str) -> Result<Vec<String>, Miss> {
        sonic_rs::to_object_iter(obj)
            .map(|pair| {
                pair.map(|(key, _)| key.into_owned())
                    .map_err(|_| Miss::Malformed)
            })
            .collect()
    }
}

/// The reads on `serde_json`, for every target sonic-rs doesn't build on.
#[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
mod portable {
    use std::borrow::Cow;
    use std::collections::BTreeMap;

    use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
    use serde_json::value::RawValue;

    use super::{JsonPath, Miss, Paths, Reads, Slot, Slots};

    /// The `serde_json` backend, with the compiled path reader for a lookup.
    pub(super) struct Serde;

    impl Reads for Serde {
        const STRICT: bool = false;

        fn lookup<'a, K: AsRef<str>>(json: &'a [u8], path: &[K]) -> Option<&'a str> {
            lookup(json, path)
        }

        fn member<'a>(obj: &'a str, key: &str) -> Result<Option<&'a str>, Miss> {
            member(obj, key)
        }
    }

    /// Members by key, each value's raw text borrowed. A key repeated keeps its
    /// first member, as the sonic-rs lookup does.
    struct Members<'a>(BTreeMap<Cow<'a, str>, &'a RawValue>);

    impl<'de> Deserialize<'de> for Members<'de> {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Read;

            impl<'de> Visitor<'de> for Read {
                type Value = Members<'de>;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object")
                }

                fn visit_map<A: MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Members<'de>, A::Error> {
                    let mut members = BTreeMap::new();
                    while let Some((key, value)) =
                        map.next_entry::<Cow<'de, str>, &'de RawValue>()?
                    {
                        members.entry(key).or_insert(value);
                    }
                    Ok(Members(members))
                }
            }

            deserializer.deserialize_map(Read)
        }
    }

    /// The raw text at `path` in `json`, when the compiled path reader finds
    /// it: it stops at the value, as sonic-rs does, so a value that is whole
    /// reads in a record cut short after it. A miss, a fault, or a record that
    /// isn't UTF-8 up to the value's end is `None`.
    pub(super) fn lookup<'a, K: AsRef<str>>(json: &'a [u8], path: &[K]) -> Option<&'a str> {
        let path = JsonPath::from_keys(path.iter().map(|key| key.as_ref().to_owned())).ok()?;
        let paths = Paths::new([path]);
        let mut slots = Slots::new();
        match paths.read_with(json, &mut slots).get(0)? {
            // The reader skips the strings before the value unchecked, so the
            // record is checked to the value's end. Past that it reads as
            // sonic-rs does.
            Slot::Found(raw) => {
                std::str::from_utf8(json.get(..raw.span().end)?).ok()?;
                Some(raw.text())
            }
            _ => None,
        }
    }

    /// As [`lookup`] on text.
    pub(super) fn lookup_str<'a, K: AsRef<str>>(obj: &'a str, path: &[K]) -> Option<&'a str> {
        lookup(obj.as_bytes(), path)
    }

    /// The raw text of the value at `key` in the object `obj`, `None` when it
    /// is absent. The compiled path reader stops at the value, as sonic-rs
    /// does, so an object cut short after the value reads, and a miss is told
    /// from a fault by whether the object closed without the key.
    pub(super) fn member<'a>(obj: &'a str, key: &str) -> Result<Option<&'a str>, Miss> {
        let json = obj.as_bytes();
        let path = JsonPath::from_keys([key.to_owned()]).map_err(|_| Miss::Malformed)?;
        let paths = Paths::new([path]);
        let mut slots = Slots::new();
        match paths.read_with(json, &mut slots).get(0) {
            Some(Slot::Found(raw)) => Ok(Some(raw.text())),
            Some(Slot::MissingRoot) => Ok(None),
            _ => Err(Miss::Malformed),
        }
    }

    pub(super) fn object_keys(obj: &str) -> Result<Vec<String>, Miss> {
        let members: Members<'_> = serde_json::from_str(obj).map_err(|_| Miss::Malformed)?;
        Ok(members.0.into_keys().map(Cow::into_owned).collect())
    }
}

#[cfg(test)]
mod planned_tests {
    use super::{Json, Miss, ReadPlan, same_bytes};
    use crate::sub::record::record::Record;

    /// The root keys of `json`, and for each object one key below it, a key it
    /// lacks, and that key below read as a root, as paths.
    fn paths_of(json: &[u8]) -> Vec<Vec<String>> {
        let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(json) else {
            return Vec::new();
        };
        let mut paths = Vec::new();
        for (key, value) in &map {
            paths.push(vec![key.clone()]);
            if let Some(object) = value.as_object() {
                paths.push(vec![key.clone(), "no_such_key".to_owned()]);
                if let Some(below) = object.keys().next() {
                    paths.push(vec![key.clone(), below.clone()]);
                    if !map.contains_key(below) {
                        paths.push(vec![below.clone()]);
                    }
                }
            }
        }
        paths.push(vec!["no_such_key".to_owned()]);
        paths
    }

    /// What the lone read settles path `i` of `plan` to on `bytes`, where the
    /// plan hands the path to it: `None` where `find` answers.
    fn lone_of<'a>(plan: &ReadPlan, i: usize, bytes: &'a [u8]) -> Option<Result<&'a str, Miss>> {
        let hit = plan.roots.get(plan.root_of[i])?.find(bytes)?;
        plan.lone[i]
            .then(|| super::keyed::lone(&plan.paths_keys[i], bytes, hit))
            .flatten()
    }

    /// A planned read of `path` gives what `find` gives on `bytes`, on the
    /// active backend and on each one, and so does the lone read where it
    /// settles the path.
    fn agrees_on_both_backends(bytes: &[u8], path: &[&str]) {
        let keys: Vec<String> = path.iter().map(|k| (*k).to_owned()).collect();
        let plan = ReadPlan::new(&[&keys]);
        let json = Json::new(bytes);
        let on = String::from_utf8_lossy(bytes);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(settled) = lone_of(&plan, 0, bytes) {
            use super::{portable, simd};
            assert_eq!(
                settled,
                json.find_filtered::<simd::Sonic, _>(&keys),
                "lone {path:?} on {on}"
            );
            if settled != Err(Miss::Malformed) {
                assert_eq!(
                    settled,
                    json.find_filtered::<portable::Serde, _>(&keys),
                    "lone, portable {path:?} on {on}"
                );
            }
        }
        assert_eq!(
            json.find_planned(&plan, 0),
            json.find(&keys),
            "{path:?} on {on}"
        );
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            use super::{portable, simd};
            assert_eq!(
                json.find_planned_on::<simd::Sonic>(&plan, 0),
                json.find_filtered::<simd::Sonic, _>(&keys),
                "sonic {path:?} on {on}"
            );
            assert_eq!(
                json.find_planned_on::<portable::Serde>(&plan, 0),
                json.find_filtered::<portable::Serde, _>(&keys),
                "portable {path:?} on {on}"
            );
        }
    }

    /// A planned read of each path gives what `Record::find` gives, on each
    /// JSON record of the corpus and on each one cut at 64 places, and the
    /// lone read settles values and names misses there.
    #[test]
    fn a_planned_read_is_what_find_gives_on_the_corpus() {
        let (mut checked, mut first_member) = (0, 0);
        let (mut values, mut misses) = (0, 0);
        grippo_testkit::corpus::for_each_record_of(&["json", "ndjson", "json-suite"], |r| {
            let mut records = vec![r.bytes.to_vec()];
            records.extend(object_first(r.bytes));
            for bytes in &records {
                let paths = paths_of(bytes);
                // A path into the first member's object, which one lookup below it reads.
                first_member += paths
                    .iter()
                    .filter(|p| {
                        let head =
                            format!("{{{}:{{", serde_json::to_string(&p[0]).unwrap_or_default());
                        p.len() == 2 && bytes.starts_with(head.as_bytes())
                    })
                    .count();
                let keys: Vec<&[String]> = paths.iter().map(Vec::as_slice).collect();
                let plan = ReadPlan::new(&keys);
                let step = bytes.len().div_ceil(64).max(1);
                for cut in (0..=bytes.len()).rev().step_by(step) {
                    let json = Json::new(&bytes[..cut]);
                    for (i, path) in paths.iter().enumerate() {
                        let on = String::from_utf8_lossy(&bytes[..cut]);
                        let want = json.find(path);
                        assert_eq!(json.find_planned(&plan, i), want, "{path:?} on {on}");
                        if let Some(lone) = lone_of(&plan, i, &bytes[..cut]) {
                            assert_eq!(lone, want, "lone {path:?} on {on}");
                            match lone {
                                Ok(_) => values += 1,
                                Err(_) => misses += 1,
                            }
                        }
                        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                        assert_eq!(
                            json.find_planned_on::<super::portable::Serde>(&plan, i),
                            json.find_filtered::<super::portable::Serde, _>(path),
                            "portable {path:?} on {on}"
                        );
                        checked += 1;
                    }
                }
            }
        });
        assert!(checked > 10_000, "{checked} reads");
        assert!(
            first_member > 20,
            "{first_member} paths into a first member"
        );
        assert!(values > 1_000, "{values} values the lone read settled");
        assert!(misses > 50, "{misses} misses the lone read named");
    }

    /// A set read gives what `find` gives each path alone whichever route
    /// each record takes: the keyed scan, or the root keys ruled out first.
    /// One plan reads each record cut at 16 places, its route flipped from
    /// read to read, so a wrong pick costs only time. A read that may skip a
    /// missing root gives the same answers once the skipped are filled in.
    #[test]
    fn a_route_flip_between_records_changes_no_answer() {
        use super::{ROUTE, SCAN, SEARCH, Wanted};

        let mut reads = 0;
        grippo_testkit::corpus::for_each_record_of(&["json", "ndjson", "json-suite"], |r| {
            let mut paths = paths_of(r.bytes);
            let mut roots: Vec<String> = Vec::new();
            paths.retain(|p| {
                if !roots.contains(&p[0]) && roots.len() < 6 {
                    roots.push(p[0].clone());
                }
                roots.contains(&p[0])
            });
            let absent = vec!["no_such_key".to_owned()];
            if !paths.contains(&absent) {
                paths.push(absent);
            }
            if paths.len() < 2 {
                return;
            }
            let keys: Vec<&[String]> = paths.iter().map(Vec::as_slice).collect();
            let plan = ReadPlan::new(&keys);
            let step = r.bytes.len().div_ceil(16).max(1);
            for cut in (0..=r.bytes.len()).step_by(step) {
                let json = Json::new(&r.bytes[..cut]);
                let mut by_route = Vec::new();
                // (the route, whether the read may skip a missing root)
                let routes = [
                    (Some(SCAN), false),
                    (Some(SEARCH), true),
                    (None, true),
                    (Some(SEARCH), false),
                    (Some(SCAN), true),
                ];
                for (route, skip) in routes {
                    ROUTE.set(route);
                    let mut got = vec![None; paths.len()];
                    let skipped = json.find_some_on(&plan, &Wanted::all(), skip, |i, found| {
                        assert!(got[i].is_none(), "slot {i} given twice");
                        got[i] = Some(found);
                    });
                    assert!(skip || !skipped, "a read that may not skip skipped");
                    if skipped {
                        got.iter_mut()
                            .filter(|g| g.is_none())
                            .for_each(|g| *g = Some(Err(Miss::MissingRoot)));
                    }
                    by_route.push(got);
                }
                ROUTE.set(None);
                for (i, path) in paths.iter().enumerate() {
                    let want = json.find(path);
                    for got in &by_route {
                        assert_eq!(
                            got[i],
                            Some(want),
                            "{path:?} on {}",
                            String::from_utf8_lossy(&r.bytes[..cut])
                        );
                    }
                    reads += 1;
                }
            }
        });
        assert!(reads > 10_000, "{reads} reads");
    }

    /// A search that rules out all roots but one finds the path left as
    /// `find` does where its key repeats, or is spelt with an escape, or
    /// shows up quoted inside another key or a value.
    #[test]
    fn a_search_leaving_one_root_reads_repeated_and_escaped_keys_as_find_does() {
        use super::{ROUTE, SEARCH, Wanted};

        let plans: [&[&[&str]]; 2] = [
            &[&["a"], &["zz1"], &["zz2"], &["zz3"]],
            &[&["a", "k"], &["zz1"], &["zz2"], &["zz3"]],
        ];
        let records = [
            r#"{"a":1,"a":2}"#,
            r#"{"b":0,"a":"x","a":"y","a":3}"#,
            r#"{"a":{"k":1},"a":{"k":2}}"#,
            r#"{"a":{"j":0},"a":{"k":2}}"#,
            r#"{"\u0061":1,"a":2}"#,
            r#"{"\u0061":{"k":1},"a":{"\u006b":2,"k":3}}"#,
            r#"{"a":{"k":1},"a":{"k":2,"k":3}}"#,
            r#"{"x\"a":1,"a":2}"#,
            r#"{"x\"a":{"k":1},"a":{"k":2,"k":3}}"#,
            r#"{"b":"\"a\"","a":{"k":"\"k\""}}"#,
            r#"{"b":"\"zz1\"","a":{"k":4}}"#,
        ];
        let mut one_left = 0;
        for paths in plans {
            let paths: Vec<Vec<String>> = paths
                .iter()
                .map(|p| p.iter().map(|&k| k.to_owned()).collect())
                .collect();
            let keys: Vec<&[String]> = paths.iter().map(Vec::as_slice).collect();
            let plan = ReadPlan::new(&keys);
            let tree = plan.keyed().expect("a keyed plan");
            for record in records {
                let json = Json::new(record.as_bytes());
                one_left += usize::from(tree.one_left(plan.roots.absent(json.bytes).low));
                for skip in [false, true] {
                    ROUTE.set(Some(SEARCH));
                    let mut got = vec![None; paths.len()];
                    let skipped = json.find_some_on(&plan, &Wanted::all(), skip, |i, found| {
                        assert!(got[i].is_none(), "slot {i} given twice");
                        got[i] = Some(found);
                    });
                    ROUTE.set(None);
                    for (i, path) in paths.iter().enumerate() {
                        let want = json.find(path);
                        let got = got[i].or_else(|| skipped.then_some(Err(Miss::MissingRoot)));
                        assert_eq!(got, Some(want), "{path:?} on {record}, skip {skip}");
                    }
                }
            }
        }
        assert!(one_left >= 16, "{one_left} reads left one root");
    }

    /// A plan's reads settle on the route that walks less, and give `find`'s
    /// answers whichever it is: a search where all the roots or all but one
    /// are missing, a scan where they come first in a narrow record.
    #[test]
    fn reads_settle_on_the_cheaper_route_and_no_answer_changes() {
        use crate::sub::kernel::kernel::route::SAMPLE;

        use super::{SCAN, SEARCH, Wanted};

        /// A record of the first `present` of the plan's keys, then `pads`
        /// other members.
        fn record(present: usize, pads: usize) -> Vec<u8> {
            let keys = (0..present).map(|i| format!(r#""k{i}":{i}"#));
            let pads = (0..pads).map(|i| format!(r#""p{i}":0"#));
            format!("{{{}}}", keys.chain(pads).collect::<Vec<_>>().join(",")).into_bytes()
        }

        // (root keys the plan wants, how many the record holds, other
        // members, the route reads settle on)
        let cases = [
            (2, 0, 300, SEARCH),
            (8, 0, 300, SEARCH),
            (16, 0, 50, SEARCH),
            (12, 1, 14, SEARCH),
            (12, 1, 300, SEARCH),
            (2, 2, 400, SCAN),
            (8, 8, 2, SCAN),
            (16, 16, 2, SCAN),
        ];
        for (roots, present, pads, settled) in cases {
            let paths: Vec<Vec<String>> = (0..roots).map(|i| vec![format!("k{i}")]).collect();
            let keys: Vec<&[String]> = paths.iter().map(Vec::as_slice).collect();
            let plan = ReadPlan::new(&keys);
            let bytes = record(present, pads);
            let json = Json::new(&bytes);
            for read in 0..SAMPLE * 3 {
                let mut got = vec![None; roots];
                // A read that may skip a missing root gives it no answer.
                let skip = read % 2 == 1;
                if json.find_some_on(&plan, &Wanted::all(), skip, |i, found| got[i] = Some(found)) {
                    got.iter_mut()
                        .filter(|g| g.is_none())
                        .for_each(|g| *g = Some(Err(Miss::MissingRoot)));
                }
                for (i, path) in paths.iter().enumerate() {
                    assert_eq!(got[i], Some(json.find(path)), "{path:?} of {roots}");
                }
            }
            assert_eq!(
                plan.routes.on(),
                settled,
                "{roots} roots, present {present}, {pads} other members"
            );
        }
    }

    /// A plan too wide for the tree, root keys in a table beside paths below
    /// a root, reads as `find` reads each path: a repeated key, an escaped
    /// spelling, a record cut inside a container it passes over, bytes after
    /// the root, bytes that aren't UTF-8 past the last value, and containers
    /// nested either side of the cap.
    #[test]
    fn a_wide_plan_reads_as_find_on_each_edge() {
        use crate::sub::record::record::Reads;

        let mut paths: Vec<Vec<String>> = (0..70).map(|i| vec![format!("r{i}")]).collect();
        paths.extend([
            vec!["a".to_owned(), "b".to_owned()],
            vec!["r3".into(), "x".into()],
        ]);
        let nest = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
        let mut records: Vec<Vec<u8>> = [
            r#"{"r1":1,"r1":2,"a":{"b":3},"r2":4}"#.to_owned(),
            r#"{"r2":4,"r1":1,"r1":2}"#.to_owned(),
            r#"{"r\u0031":5,"r2":6}"#.to_owned(),
            r#"{"r\u00":5,"r2":6}"#.to_owned(),
            r#"{"r1":1,"r2":"#.to_owned(),
            r#"{"r1":[1,{"x":"#.to_owned(),
            r#"{"r1":1} x"#.to_owned(),
            r#"{"r1":1}  "#.to_owned(),
            r#"{"r3":{"x":1},"r3":{"x":2},"r4":3}"#.to_owned(),
            r#"{"r3":2,"r4":3}"#.to_owned(),
            r#"{"a":{"c":1},"r69":[]}"#.to_owned(),
            "{}".to_owned(),
        ]
        .map(String::into_bytes)
        .to_vec();
        records.push(b"{\"r1\":1,\"r2\":\"\xff\"}".to_vec());
        records.push(b"{\"r1\":1,\"r2\":2}\xff".to_vec());
        records.push(b"{\"r1\":\"\x01\",\"r2\":2}".to_vec());
        for n in [118, 119, 120, 121, 122] {
            records.push(format!(r#"{{"r1":1,"zz":{},"r2":2}}"#, nest(n)).into_bytes());
        }
        let mut builder = Reads::builder();
        let slots: Vec<_> = paths.iter().map(|p| builder.path(p)).collect();
        let reads = builder.build();
        assert!(reads.plan().keyed().is_some(), "the plan keeps a tree");
        for bytes in &records {
            let json = Json::new(bytes);
            let mut frame = vec![None; paths.len()];
            let mut stage = reads.stage(json, &mut frame);
            stage.fill();
            for (path, slot) in paths.iter().zip(&slots) {
                assert_eq!(
                    stage.at(*slot),
                    json.find(path),
                    "{path:?} on {}",
                    String::from_utf8_lossy(bytes)
                );
            }
        }
    }

    /// The lone read gives what `find` gives at each rule's edge: repeated and
    /// escaped keys, a match of the key's spelling that isn't its member,
    /// empty objects, the nesting cap, members of every length and white space at
    /// every separator.
    #[test]
    fn a_lone_read_gives_what_find_gives_at_each_rule() {
        let paths: &[&[&str]] = &[&["a"], &["a", "b"], &["a", "c"], &["a", "b", "c"]];
        let pad = |n: usize| "x".repeat(n);
        let mut texts: Vec<String> = [
            r#"{"a":{"x":1},"a":{"b":2}}"#,
            r#"{"a":{"b":1,"b":2}}"#,
            r#"{"a":{"x":1,"b":2},"a":3}"#,
            r#"{"a":{"x":1},"y":2,"a":{"b":3}}"#,
            r#"{"\u0061":1,"a":2}"#,
            r#"{"a":{"\u0062":1,"b":2}}"#,
            r#"{"\u0078":1,"a":{"b":2}}"#,
            r#"{"a":{"\u0078":1,"b":2}}"#,
            r#"{"a":{"\u0078":1}}"#,
            r#"{"x":"a","a":{"b":1}}"#,
            r#"{"x":"\"a\"","a":{"b":1}}"#,
            r#"{"x":{"a":1},"a":{"b":2}}"#,
            r#"{"x":{"a":{"b":1}}}"#,
            "{}",
            r#"{"a":{}}"#,
            r#"{"a":{"b":{}}}"#,
            r#"{"a":{},"x":1}"#,
            r#"{"a":[],"x":1}"#,
            r#"{"a":"s"}"#,
            r#"{"a":1}"#,
            r#"{"a":null,"b":1}"#,
            r#"{"a":{"b":[1,{"c":2}]}}"#,
            r#"{"a":{"b":{"c":"d"}}}"#,
            " { \"a\" : { \"b\" : 1 , \"c\" : [ 1 , 2 ] } , \"d\" : 2 } ",
            "{\n\t\"a\"\r\n:\n{\"x\"\t:\ttrue\n,\n\"b\"\n:\nfalse\n}\n}\n",
        ]
        .map(str::to_owned)
        .to_vec();
        // The root key's first match, a value and a passed member of 240 to 262 bytes.
        for n in 244..=248 {
            texts.push(format!(r#"{{"pad":"{}","a":{{"b":1}}}}"#, pad(n)));
        }
        for n in 240..=262 {
            texts.push(format!(r#"{{"a":{{"x":"{}","b":1}}}}"#, pad(n)));
            texts.push(format!(r#"{{"a":{{"b":["{}"]}},"c":1}}"#, pad(n)));
            texts.push(format!(r#"{{"a":{{"x":["{}"],"b":2}}}}"#, pad(n)));
        }
        // Containers nested up to and past the cap, before and as the value.
        for depth in 117..=122 {
            let (open, close) = ("[".repeat(depth), "]".repeat(depth));
            texts.push(format!(r#"{{"x":{open}1{close},"a":1}}"#));
            texts.push(format!(r#"{{"a":{{"x":{open}1{close},"b":2}}}}"#));
            texts.push(format!(r#"{{"a":{{"b":{open}1{close}}}}}"#));
            texts.push(format!(r#"{{"a":{{"c":1}},"x":{open}1{close}}}"#));
        }
        // The same read starting past 4,096 bytes and 65,536, and running across them.
        for n in [4_090, 4_100, 65_530, 65_540] {
            texts.push(format!(r#"{{"pad":"{}","a":{{"b":1}}}}"#, pad(n)));
            texts.push(format!(r#"{{"pad":"{}","a":{{"x":1}}}}"#, pad(n)));
            texts.push(format!(r#"{{"a":{{"x":"{}","b":1}}}}"#, pad(n)));
            texts.push(format!(r#"{{"a":{{"b":["{}"]}},"c":1}}"#, pad(n)));
            texts.push(format!(r#"{{"a":{{"x":["{}"],"b":2}}}}"#, pad(n)));
            // A repeated key after the pad, where the first member lacks the key below it.
            texts.push(format!(
                r#"{{"a":{{"x":1}},"pad":"{}","a":{{"b":2}}}}"#,
                pad(n)
            ));
            texts.push(format!(
                r#"{{"pad":"{}","a":{{"x":1}},"a":{{"b":2}}}}"#,
                pad(n)
            ));
            texts.push(format!(
                r#"{{"a":{{"b":1}},"pad":"{}","a":{{"b":2}}}}"#,
                pad(n)
            ));
            texts.push(format!(r#"{{"pad":"{}","a":{{"b":1,"b":2}}}}"#, pad(n)));
            // The key's text in a string, an escaped spelling of it and a byte order mark.
            texts.push(format!(r#"{{"pad":"{} \"a\" ","a":{{"b":1}}}}"#, pad(n)));
            texts.push(format!(
                r#"{{"pad":"{}","a":{{"b":1}},"a":{{"b":2}}}}"#,
                pad(n)
            ));
            texts.push(format!(
                "\u{feff}{{\"pad\":\"{}\",\"a\":{{\"b\":1}}}}",
                pad(n)
            ));
        }
        for depth in 119..=121 {
            let (open, close) = ("[".repeat(depth), "]".repeat(depth));
            let wide = pad(5_000);
            texts.push(format!(r#"{{"pad":"{wide}","x":{open}1{close},"a":1}}"#));
            texts.push(format!(
                r#"{{"pad":"{wide}","a":{{"x":{open}1{close},"b":2}}}}"#
            ));
            texts.push(format!(
                r#"{{"a":{{"c":1}},"pad":"{wide}","x":{open}1{close}}}"#
            ));
        }
        // A container that never closes, 1 MB long, before and after the key.
        let open = "1,".repeat(500_000);
        texts.push(format!(r#"{{"a":{{"x":[{open}"#));
        texts.push(format!(r#"{{"pad":"{}","a":{{"x":[{open}"#, pad(5_000)));
        for text in &texts {
            for path in paths {
                agrees_on_both_backends(text.as_bytes(), path);
            }
        }
    }

    /// Past 4,096 bytes the lone read settles a hit and a miss, and leaves a miss below a
    /// repeated parent key to `find`, which reads the first member of the key.
    #[test]
    fn a_lone_read_settles_a_wide_record_and_leaves_a_repeated_parent() {
        fn settle<'a>(
            text: &'a str,
            path: &[&str],
        ) -> (Option<Result<&'a str, Miss>>, Result<&'a str, Miss>) {
            let keys: Vec<String> = path.iter().map(|k| (*k).to_owned()).collect();
            let plan = ReadPlan::new(&[&keys]);
            (
                lone_of(&plan, 0, text.as_bytes()),
                Json::new(text.as_bytes()).find(&keys),
            )
        }
        let pad = "x".repeat(5_000);
        let hit: [(String, &[&str], &str); 4] = [
            (
                format!(r#"{{"pad":"{pad}","a":{{"b":1}}}}"#),
                &["a", "b"],
                "1",
            ),
            (
                format!(r#"{{"a":{{"x":"{pad}","b":2}}}}"#),
                &["a", "b"],
                "2",
            ),
            (
                format!(r#"{{"a":{{"b":3}},"pad":"{pad}","c":4}}"#),
                &["a", "b"],
                "3",
            ),
            (
                format!(r#"{{"pad":"{pad}","a":{{"b":5,"b":6}}}}"#),
                &["a", "b"],
                "5",
            ),
        ];
        let miss: [(String, &[&str]); 3] = [
            (format!(r#"{{"pad":"{pad}","a":{{"x":1}}}}"#), &["a", "b"]),
            (
                format!(r#"{{"a":{{"x":1}},"pad":"{pad}","c":2}}"#),
                &["a", "b"],
            ),
            (format!(r#"{{"a":{{"x":"{pad}"}}}}"#), &["a", "b"]),
        ];
        // A repeated parent key reads as its first member, so a later one that holds the key
        // changes nothing, and the lone read leaves the miss to `find` where one repeats.
        let repeated: [(String, bool, Result<&str, Miss>); 6] = [
            (
                format!(r#"{{"a":{{"x":1}},"pad":"{pad}","a":{{"b":2}}}}"#),
                false,
                Err(Miss::MissingField),
            ),
            (
                format!(r#"{{"pad":"{pad}","a":{{"x":1}},"a":{{"b":2}}}}"#),
                false,
                Err(Miss::MissingField),
            ),
            (
                format!(r#"{{"a":{{"x":1}},"pad":"{pad}","a":1}}"#),
                false,
                Err(Miss::MissingField),
            ),
            (
                format!(r#"{{"a":1,"pad":"{pad}","a":{{"b":2}}}}"#),
                false,
                Err(Miss::WrongParentType),
            ),
            (
                format!(r#"{{"a":{{"x":1}},"pad":"{pad}","a":{{"x":2}}}}"#),
                false,
                Err(Miss::MissingField),
            ),
            (
                format!(r#"{{"a":{{"b":1}},"pad":"{pad}","a":{{"b":2}}}}"#),
                true,
                Ok("1"),
            ),
        ];
        for (text, path, want) in &hit {
            let (lone, found) = settle(text, path);
            assert_eq!(lone, Some(Ok(*want)), "lone {path:?} on {}", &text[..40]);
            assert_eq!(found, Ok(*want), "find {path:?} on {}", &text[..40]);
        }
        for (text, path) in &miss {
            let (lone, found) = settle(text, path);
            assert!(
                matches!(lone, Some(Err(_))),
                "lone {path:?} on {}",
                &text[..40]
            );
            assert_eq!(lone, Some(found), "{path:?} on {}", &text[..40]);
        }
        for (text, settled, want) in &repeated {
            let (lone, found) = settle(text, &["a", "b"]);
            assert_eq!(lone.is_some(), *settled, "lone on {}", &text[..40]);
            assert_eq!(found, *want, "find on {}", &text[..40]);
        }
    }

    /// The lone read gives what `find` gives with a fault before the value, in
    /// it, after it and after a miss, on a torn record, and with bytes after
    /// the root, each with the key and the fault near the front and past 4,096
    /// bytes. A byte where a key, a colon or a separator belongs fails closed
    /// in a member it passes over, and is read on past after an opening brace.
    #[test]
    fn a_lone_read_fails_closed_as_find_does() {
        let faults: [&[u8]; 20] = [
            b"\"\x01\"",
            br#""\q""#,
            br#""\u12""#,
            br#""\uGGGG""#,
            br#""\ud800""#,
            br#""\udc00x""#,
            b"01",
            b"1.",
            b"-",
            b"1e",
            b"1e999",
            b"[1,]",
            br#"{"k" 1}"#,
            br#"{"k":1,}"#,
            b"tru",
            b"\"\xff\"",
            b"\"\xc3\"",
            br#"{,"k":1}"#,
            b"{\x01\"k\":1}",
            b"[,1]",
        ];
        let near: [(&[u8], &[u8]); 5] = [
            (br#"{"p":"#, br#","a":{"b":1}}"#),
            (br#"{"a":{"p":"#, br#","b":1}}"#),
            (br#"{"a":{"b":"#, b"}}"),
            (br#"{"a":{"b":1},"q":"#, b"}"),
            (br#"{"a":{"c":1},"q":"#, b"}"),
        ];
        // The same shapes with 5 KB of string ahead of them, and with the key's
        // value or the fault 5 KB on from it.
        let pad = "x".repeat(5_000);
        let ahead = format!(r#"{{"pad":"{pad}","#);
        let mut shapes: Vec<(Vec<u8>, &[u8])> = near
            .iter()
            .map(|&(head, tail)| (head.to_vec(), tail))
            .collect();
        shapes.extend(
            near.iter()
                .map(|&(head, tail)| ([ahead.as_bytes(), &head[1..]].concat(), tail)),
        );
        let far: [(Vec<u8>, &[u8]); 3] = [
            (format!(r#"{{"a":{{"pad":"{pad}","b":"#).into_bytes(), b"}}"),
            (
                format!(r#"{{"a":{{"b":1}},"pad":"{pad}","q":"#).into_bytes(),
                b"}",
            ),
            (
                format!(r#"{{"a":{{"c":1}},"pad":"{pad}","q":"#).into_bytes(),
                b"}",
            ),
        ];
        shapes.extend(far);
        let paths: &[&[&str]] = &[&["a"], &["a", "b"], &["a", "c"], &["q"]];
        for (head, tail) in &shapes {
            for fault in faults {
                let bytes = [head.as_slice(), fault, tail].concat();
                for path in paths {
                    agrees_on_both_backends(&bytes, path);
                }
            }
            let whole = [head.as_slice(), b"1".as_slice(), tail].concat();
            // Every cut of a short record, and of a long one every 97th and each
            // byte around the head and the end.
            let step = if whole.len() > 256 { 97 } else { 1 };
            for cut in 0..whole.len() {
                if !cut.is_multiple_of(step)
                    && cut.abs_diff(head.len()) > 3
                    && cut + 40 < whole.len()
                {
                    continue;
                }
                for path in paths {
                    agrees_on_both_backends(&whole[..cut], path);
                }
            }
            for after in [b" x".as_slice(), b"{}", b",", b"\xff", b"\n\t "] {
                let bytes = [whole.as_slice(), after].concat();
                for path in paths {
                    agrees_on_both_backends(&bytes, path);
                }
            }
        }
        // A byte where a key belongs, in the root and in the wanted object, past a comma and
        // past the opening brace, then a key with no colon, a value with no separator and a
        // passed container that opens on a comma. The path is the one read on past the fault.
        let junk: [&[u8]; 5] = [b"\x01", b",", b"}", b"x", b"1"];
        let slots: [(&[u8], &[u8], &[&str], bool); 4] = [
            (br#"{"p":1,"#, br#""a":{"b":1}}"#, &["a"], true),
            (br#"{"a":{"p":1,"#, br#""b":1}}"#, &["a", "b"], true),
            (b"{", br#""a":{"b":1}}"#, &["a"], false),
            (br#"{"a":{"#, br#""b":1}}"#, &["a", "b"], false),
        ];
        let torn: [(&[u8], &[&str]); 7] = [
            (br#"{"p":{,"k":1},"a":{"b":1}}"#, &["a"]),
            (br#"{"p":[,1],"a":{"b":1}}"#, &["a"]),
            (br#"{"p" 1,"a":{"b":1}}"#, &["a"]),
            (br#"{"a" {"b":1}}"#, &["a"]),
            (br#"{"a":{"b" 1}}"#, &["a", "b"]),
            (br#"{"p":1 "a":{"b":1}}"#, &["a"]),
            (br#"{"a":{"p":1 "b":1}}"#, &["a", "b"]),
        ];
        let mut records: Vec<(Vec<u8>, &[&str], bool)> = Vec::new();
        for (head, tail, path, fails) in slots {
            records.extend(
                junk.iter()
                    .map(|bad| ([head, bad, tail].concat(), path, fails)),
            );
        }
        records.extend(torn.iter().map(|&(text, path)| (text.to_vec(), path, true)));
        for (record, read, fails) in &records {
            // Past a comma the byte after the root's brace is one more to refuse.
            let widened = [ahead.as_bytes(), &record[1..]].concat();
            let mut texts = vec![record.as_slice()];
            if record[1] == b'"' {
                texts.push(&widened);
            }
            for bytes in texts {
                for path in paths {
                    agrees_on_both_backends(bytes, path);
                }
                let keys: Vec<String> = read.iter().map(|k| (*k).to_owned()).collect();
                assert_eq!(
                    lone_of(&ReadPlan::new(&[&keys]), 0, bytes),
                    fails.then_some(Err(Miss::Malformed)),
                    "{read:?} on {}",
                    String::from_utf8_lossy(&bytes[..bytes.len().min(60)])
                );
            }
        }
    }

    /// The record written again with each member that holds an object moved
    /// to the front, one record a member.
    fn object_first(json: &[u8]) -> Vec<Vec<u8>> {
        let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(json) else {
            return Vec::new();
        };
        let member = |k: &String, v: &serde_json::Value| {
            format!("{}:{v}", serde_json::to_string(k).unwrap_or_default())
        };
        map.iter()
            .filter(|(_, v)| v.is_object())
            .map(|(key, value)| {
                let rest = map
                    .iter()
                    .filter(|(k, _)| *k != key)
                    .map(|(k, v)| member(k, v));
                let members: Vec<String> =
                    std::iter::once(member(key, value)).chain(rest).collect();
                format!("{{{}}}", members.join(",")).into_bytes()
            })
            .collect()
    }

    /// A planned read gives what `find` gives on each backend where the first
    /// member holds a bad `\u` escape below the root key, and for a scalar
    /// parent with a bad suffix.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn a_planned_read_fails_closed_as_find_does_on_both_backends() {
        use super::{portable, simd};

        let rows: &[(&[u8], &[&str])] = &[
            (br#"{"a":{"x":"\ud800","b":1}}"#, &["a", "b"]),
            (br#"{"a":{"x":"\uGGGG","b":1}}"#, &["a", "b"]),
            (b"{\"a\":{\"x\":\"\xf0\x9f\x98\x80\",\"b\":1}}", &["a", "b"]),
            (br#"{"a":truex}"#, &["a", "b"]),
            (br#"{"a":"s"x}"#, &["a", "b"]),
            (br#"{"x":"\ud800","a":1}"#, &["a"]),
            (br#"{"a":1}"#, &["a"]),
        ];
        for (bytes, path) in rows {
            let keys: Vec<String> = path.iter().map(|k| (*k).to_owned()).collect();
            let plan = ReadPlan::new(&[&keys]);
            let json = Json::new(bytes);
            let on = String::from_utf8_lossy(bytes);
            assert_eq!(
                json.find_planned_on::<simd::Sonic>(&plan, 0),
                json.find_filtered::<simd::Sonic, _>(path),
                "sonic {path:?} on {on}"
            );
            assert_eq!(
                json.find_planned_on::<portable::Serde>(&plan, 0),
                json.find_filtered::<portable::Serde, _>(path),
                "portable {path:?} on {on}"
            );
        }
    }

    /// A planned read starts below the root, and holds the depth `find` has:
    /// at every nesting around the 128-level cap it gives what `find` gives.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn a_planned_read_holds_the_depth_find_has() {
        use super::{portable, simd};

        let nest = |depth: usize| {
            let (open, close) = ("[".repeat(depth), "]".repeat(depth));
            [
                format!(r#"{{"a":{{"x":{open}1{close},"b":2}}}}"#),
                format!(r#"{{"a":{{"b":{open}1{close}}}}}"#),
                format!(r#"{{"a":{{"x":{open}1{close}}},"b":2}}"#),
            ]
        };
        let keys: Vec<String> = ["a", "b"].map(str::to_owned).to_vec();
        let plan = ReadPlan::new(&[&keys]);
        // A path as deep as the record: objects nested `depth` levels, one key a level.
        for depth in 120..=135 {
            let text = format!("{}1{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
            let chain: Vec<String> = vec!["a".to_owned(); depth];
            let plan = ReadPlan::new(&[&chain]);
            let json = Json::new(text.as_bytes());
            assert_eq!(
                json.find_planned_on::<simd::Sonic>(&plan, 0),
                json.find_filtered::<simd::Sonic, _>(&chain),
                "sonic chain at {depth}"
            );
            assert_eq!(
                json.find_planned_on::<portable::Serde>(&plan, 0),
                json.find_filtered::<portable::Serde, _>(&chain),
                "portable chain at {depth}"
            );
            // The stage's and the trait's entry points, on the active backend.
            let names: Vec<&str> = vec!["a"; depth];
            let (reads, slots) = crate::sub::record::record::tests::reads_and_slots(&[&names]);
            let want = json.find_filtered::<simd::Sonic, _>(&chain);
            assert_eq!(
                Record::find_in(json, &reads, 0),
                want,
                "find_in chain at {depth}"
            );
            let mut frame = [None; 1];
            assert_eq!(
                reads.stage(json, &mut frame).at_alone(slots[0]),
                want,
                "at_alone chain at {depth}"
            );
        }
        for depth in 120..=135 {
            for text in nest(depth) {
                let json = Json::new(text.as_bytes());
                assert_eq!(
                    json.find_planned_on::<simd::Sonic>(&plan, 0),
                    json.find_filtered::<simd::Sonic, _>(&keys),
                    "sonic at {depth} on {text}"
                );
                assert_eq!(
                    json.find_planned_on::<portable::Serde>(&plan, 0),
                    json.find_filtered::<portable::Serde, _>(&keys),
                    "portable at {depth} on {text}"
                );
            }
        }
    }

    /// The word compare agrees with `==`, and the word test for a backslash or
    /// a control byte with core's, on spans of corpus records, as they are and
    /// with one byte changed at each place.
    #[test]
    fn word_tests_agree_with_core() {
        let by_byte = |s: &[u8]| s.iter().any(|&b| b == b'\\' || b < 0x20);
        let mut checked = 0;
        grippo_testkit::corpus::for_each_record("json", |r| {
            let bytes = &r.bytes[..r.bytes.len().min(48)];
            for len in 0..=bytes.len() {
                let a = &bytes[..len];
                let mut b = a.to_vec();
                assert!(same_bytes(a, &b), "{a:?}");
                assert_eq!(super::has_escape_or_control(a), by_byte(a), "{a:?}");
                for at in 0..len {
                    b[at] ^= 0x20;
                    assert!(!same_bytes(a, &b), "{a:?} at {at}");
                    assert_eq!(
                        super::has_escape_or_control(&b),
                        by_byte(&b),
                        "{b:?} at {at}"
                    );
                    for stop in [b'\\', 0x00, 0x1f] {
                        b[at] = stop;
                        assert!(super::has_escape_or_control(&b), "{b:?} at {at}");
                    }
                    for pass in [0x20, 0x7f, 0x80, 0x9f, 0xa0, 0xc3, 0xdc, 0xff, b'[', b']'] {
                        b[at] = pass;
                        let others = a.iter().enumerate().any(|(i, &x)| i != at && by_byte(&[x]));
                        assert_eq!(super::has_escape_or_control(&b), others, "{b:?} at {at}");
                    }
                    b[at] = a[at];
                    checked += 1;
                }
            }
        });
        assert!(checked > 1_000, "{checked} checks");
    }

    /// A key repeated in an object reads as its first member at every step
    /// of a path, through every read of a `Json` and through a `Paths` read,
    /// so no two routes disagree on which copy a record holds.
    #[test]
    fn a_repeated_key_reads_as_its_first_member_through_every_read() {
        use crate::sub::record::json::{Path as JsonPath, Paths, Slot, Slots};
        use crate::sub::record::record::Reads;

        let found = |v: &'static str| Ok::<&str, Miss>(v);
        let cases: [(&str, &[&str], Result<&str, Miss>); 9] = [
            (
                r#"{"user":"guest","user":"admin"}"#,
                &["user"],
                found(r#""guest""#),
            ),
            (r#"{"a":{"x":1,"x":2}}"#, &["a", "x"], found("1")),
            (r#"{"a":{"x":1},"a":{"x":2}}"#, &["a", "x"], found("1")),
            (
                r#"{"msg":"\"user\" set","user":"a"}"#,
                &["user"],
                found(r#""a""#),
            ),
            (
                r#"{"user":"a","\u0075ser":"b"}"#,
                &["user"],
                found(r#""a""#),
            ),
            (r#"{"k":1,"k":2,"k":3}"#, &["k"], found("1")),
            (r#"{"k":1,"z":{"k":9},"k":3}"#, &["k"], found("1")),
            (r#"{"a":{"x":1},"a":{"y":2}}"#, &["a", "x"], found("1")),
            (
                r#"{"a":1,"a":{"x":2}}"#,
                &["a", "x"],
                Err(Miss::WrongParentType),
            ),
        ];
        let mut wrong = Vec::new();
        for (record, path, want) in cases {
            let bytes = record.as_bytes();
            let json = Json::new(bytes);
            let keys: Vec<String> = path.iter().map(|k| (*k).to_owned()).collect();
            let mut check = |how: &str, got: Option<Result<&str, Miss>>| {
                if got != Some(want) {
                    wrong.push(format!("{how} {path:?} on {record}: {got:?}, not {want:?}"));
                }
            };
            check("find", Some(json.find(&keys)));
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                use super::{portable, simd};
                check("sonic", Some(json.find_filtered::<simd::Sonic, _>(&keys)));
                check(
                    "portable",
                    Some(json.find_filtered::<portable::Serde, _>(&keys)),
                );
            }
            let plan = ReadPlan::new(&[&keys]);
            check("planned", Some(json.find_planned(&plan, 0)));
            // A set of several paths takes the keyed scan, the batched read and
            // the lone read.
            let many: Vec<Vec<String>> = (0..9)
                .map(|n| vec![format!("pad{n}")])
                .chain([keys.clone(), vec!["no_such_key".to_owned()]])
                .collect();
            let refs: Vec<&[String]> = many.iter().map(Vec::as_slice).collect();
            let plan = ReadPlan::new(&refs);
            let at = refs.len() - 2;
            let mut got = None;
            json.find_all_with(&plan, &mut Slots::new(), |i, r| {
                if i == at {
                    got = Some(r);
                }
            });
            check("find_all_with", got);
            let mut builder = Reads::builder();
            let slot = builder.path(&keys);
            builder.path(&["no_such_key"]);
            let reads = builder.build();
            let mut got = None;
            json.find_all(&reads, |i, r| {
                if i == slot.index() {
                    got = Some(r);
                }
            });
            check("find_all", got);
            let paths = Paths::new([JsonPath::from_keys(keys.iter().cloned()).unwrap()]);
            let got = match paths.read_with(bytes, &mut Slots::new()).get(0) {
                Some(Slot::Found(raw)) => Ok(raw.text()),
                Some(Slot::MissingRoot) => Err(Miss::MissingRoot),
                Some(Slot::MissingField(_)) => Err(Miss::MissingField),
                Some(Slot::WrongParentType(_)) => Err(Miss::WrongParentType),
                _ => Err(Miss::Malformed),
            };
            check("paths", Some(got));
        }
        assert!(
            wrong.is_empty(),
            "{} wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }
}

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod tests {
    use super::{Json, KEYED, MAX_DEPTH, Miss, ReadPlan, Slots, Wanted, portable, simd};

    /// The first `"` or `\` at or after `from` with no control byte before
    /// it, read a word of 8 bytes at a time, then by memchr past 64 bytes.
    fn quote_or_backslash_by_words(json: &[u8], from: usize) -> Option<usize> {
        const ONES: u64 = u64::from_le_bytes([1; 8]);
        const HIGH: u64 = u64::from_le_bytes([0x80; 8]);
        let mut at = from;
        while let Some(word) = json.get(at..at + 8) {
            let w = u64::from_le_bytes(word.try_into().ok()?);
            let quote = w ^ (ONES * u64::from(b'"'));
            let slash = w ^ (ONES * u64::from(b'\\'));
            let hit = (quote.wrapping_sub(ONES) & !quote
                | slash.wrapping_sub(ONES) & !slash
                | w.wrapping_sub(ONES * 0x20) & !w)
                & HIGH;
            if hit != 0 {
                let i = at + (hit.trailing_zeros() / 8) as usize;
                return (json[i] >= 0x20).then_some(i);
            }
            at += 8;
            if at - from >= 64 {
                let i = at + memchr::memchr2(b'"', b'\\', &json[at..])?;
                return json[at..i].iter().all(|&b| b >= 0x20).then_some(i);
            }
        }
        let i = at
            + json
                .get(at..)?
                .iter()
                .position(|&b| b == b'"' || b == b'\\' || b < 0x20)?;
        (json[i] >= 0x20).then_some(i)
    }

    /// The kernel's scan stops where the word loop stops, from every byte
    /// after a quote of every JSON record in the corpus.
    #[test]
    fn a_string_stops_where_the_word_loop_stops_on_the_corpus() {
        let mut strings = 0;
        grippo_testkit::corpus::for_each_record_of(&["json", "ndjson", "json-suite"], |r| {
            let bytes = r.bytes;
            for from in memchr::memchr_iter(b'"', bytes).map(|q| q + 1) {
                let want = quote_or_backslash_by_words(bytes, from);
                let got = super::quote_or_backslash(&bytes[from..])
                    .ok()
                    .map(|i| from + i);
                assert_eq!(
                    got,
                    want,
                    "from {from} of {}",
                    String::from_utf8_lossy(bytes)
                );
                strings += 1;
            }
        });
        assert!(strings > 10_000, "{strings} strings");
    }

    /// A fill after one slot is resolved reads the nine slots left in one
    /// keyed scan.
    #[test]
    fn a_fill_after_a_slot_is_resolved_walks_only_the_branches_left() {
        use std::fmt::Write as _;

        use crate::sub::record::record::Reads;

        let mut text = String::from("{");
        for i in 0..10 {
            let comma = if i == 0 { "" } else { "," };
            let pad = "x".repeat(100);
            write!(text, r#"{comma}"k{i}":{{"v":{i},"pad":"{pad}"}}"#).unwrap();
        }
        text.push('}');
        let mut builder = Reads::builder();
        let slots: Vec<_> = (0..10)
            .map(|i| builder.path(&[format!("k{i}"), "v".into()]))
            .collect();
        let reads = builder.build();
        let json = Json::new(text.as_bytes());

        let mut frame = [None; 10];
        let mut stage = reads.stage(json, &mut frame);
        KEYED.set(0);
        stage.fill();
        assert_eq!(KEYED.get().count_ones(), 10);

        let mut frame = [None; 10];
        let mut stage = reads.stage(json, &mut frame);
        assert_eq!(stage.at(slots[0]), Ok("0"));
        KEYED.set(0);
        stage.fill();
        assert_eq!(KEYED.get().count_ones(), 9);
        assert_eq!(stage.at(slots[9]), Ok("9"));
    }

    /// Paths with no keys, before and between the others, leave the keyed scan
    /// reading each wanted path and no other.
    #[test]
    fn empty_paths_in_a_set_leave_the_wanted_branches_walked() {
        use std::fmt::Write as _;

        const DIGITS: [&str; 8] = ["0", "1", "2", "3", "4", "5", "6", "7"];
        let mut text = String::from("{");
        for i in 0..8 {
            let comma = if i == 0 { "" } else { "," };
            let pad = "x".repeat(150);
            write!(text, r#"{comma}"k{i}":{{"v":{i},"pad":"{pad}"}}"#).unwrap();
        }
        text.push('}');
        let keys = |branch: Option<usize>| -> Vec<String> {
            branch.map_or_else(Vec::new, |i| vec![format!("k{i}"), "v".into()])
        };
        let order = [
            None,
            Some(0),
            Some(1),
            None,
            Some(2),
            Some(3),
            Some(4),
            Some(5),
            Some(6),
            Some(7),
        ];
        let paths: Vec<Vec<String>> = order.iter().map(|&branch| keys(branch)).collect();
        let slices: Vec<&[String]> = paths.iter().map(Vec::as_slice).collect();
        let plan = ReadPlan::new(&slices);
        let mut wanted = Wanted::default();
        for (i, branch) in order.iter().enumerate() {
            if branch.is_some() {
                wanted.insert(i);
            }
        }

        let mut found = vec![None; order.len()];
        KEYED.set(0);
        Json::new(text.as_bytes()).find_some_leased(&plan, &wanted, |i, got| {
            found[i] = Some(got);
        });
        assert_eq!(KEYED.get().count_ones(), 8);
        for (i, branch) in order.iter().enumerate() {
            let want: Option<Result<&str, Miss>> = branch.map(|b| Ok(DIGITS[b]));
            assert_eq!(found[i], want, "path {i}");
        }
    }

    /// A plan holds one root for each distinct first key, in the order they
    /// first appear, however many there are.
    #[test]
    fn a_plan_has_one_root_for_each_distinct_first_key() {
        let paths: Vec<Vec<String>> = (0..1000)
            .map(|i| vec![format!("root{}", i % 400), format!("leaf{i}")])
            .collect();
        let slices: Vec<&[String]> = paths.iter().map(Vec::as_slice).collect();
        let plan = ReadPlan::new(&slices);
        assert_eq!(plan.roots.len(), 400);
        assert_eq!(plan.root_of.len(), paths.len());
        for (i, root) in plan.root_of.iter().enumerate() {
            assert_eq!(*root, i % 400, "path {i}");
        }
    }

    /// The `serde_json` reads give what the sonic-rs reads give, misses included.
    #[test]
    fn the_portable_reads_agree_with_sonic() {
        let objects = [
            r#"{"a":1,"b":{"c":"x"},"d":[1,2],"e":null}"#,
            r#" { "a" : "q\"r" , "b" : true } "#,
            "{}",
            r#"{"a":}"#,
            r#"{"a":1"#,
            "[1]",
            r#"{"a":1,"b":2,"a":3}"#,
        ];
        for obj in objects {
            for key in ["a", "b", "d", "e", "z"] {
                let want = simd::member(obj, key);
                let got = portable::member(obj, key);
                let malformed = Err(Miss::Malformed);
                // sonic-rs reads lazily, so a fault past the key it found is never seen.
                assert!(
                    got == want || got == malformed,
                    "{obj} {key}: {got:?} {want:?}"
                );
            }
            if simd::object_keys(obj).is_ok() {
                let mut want = simd::object_keys(obj);
                if let Ok(keys) = want.as_mut() {
                    keys.sort();
                    keys.dedup();
                }
                assert_eq!(portable::object_keys(obj), want, "{obj}");
            }
        }
        for raw in [
            r#""a\nb""#,
            r#""\u00e9""#,
            r#""\q""#,
            r#""\ud83d\ude00""#,
            r#""\ud83d\ude00x""#,
            r#""\udbff\udfff""#,
            r#""\ud800""#,
            r#""\ud800x""#,
            r#""\ud800A""#,
            r#""\ud800\ud800""#,
            r#""\ud800\n""#,
            r#""\udc00""#,
            r#""a\udfffb""#,
            r#""\ud7ff\ue000""#,
            r#""\u12g4""#,
            r#""\u12""#,
            r#""\ud800\udc0""#,
        ] {
            let decoded = super::text(raw);
            let checked = super::string_end(raw.as_bytes(), 0).map(|(end, _)| end);
            assert_eq!(checked.is_ok(), decoded.is_ok(), "{raw}");
            assert!(checked.is_err() || checked == Ok(raw.len()), "{raw}");
        }
        for raw in [
            r#""\ud83d\ude00 \/ \"\\""#,
            r#""\ud83d""#,
            r#""\ude00x""#,
            "\"a\\tb\u{1}\"",
            r#""\u12""#,
            r#""\""#,
            r#""\tat com.example.billing.Invoice.verify(Invoice.java:88)""#,
        ] {
            let want = serde_json::from_str::<String>(raw).ok();
            assert_eq!(
                super::text(raw).ok().map(std::borrow::Cow::into_owned),
                want,
                "{raw}"
            );
        }
        assert_eq!(portable::lookup(b"{}", &["a"]), None);
        assert_eq!(portable::lookup_str("{}", &["a"]), None);
    }

    /// A value that is whole reads in a record cut short after it, and a number
    /// or literal that ends the record is `Malformed`, on both backends.
    #[test]
    fn a_whole_value_reads_in_a_cut_record_alike_on_both_backends() {
        use super::Json;

        let cases: &[(&[u8], Result<&str, Miss>)] = &[
            (br#"{"a":12"#, Err(Miss::Malformed)),
            (br#"{"a":-3"#, Err(Miss::Malformed)),
            (br#"{"a":1.5e3"#, Err(Miss::Malformed)),
            (br#"{"a":true"#, Err(Miss::Malformed)),
            (br#"{"a":null"#, Err(Miss::Malformed)),
            (br#"{"x":1,"a":12"#, Err(Miss::Malformed)),
            (br#"{"a":12 "#, Ok("12")),
            (br#"{"a":12,"#, Ok("12")),
            (br#"{"a":true "#, Ok("true")),
            (br#"{"a":"x""#, Ok(r#""x""#)),
            (br#"{"a":[1,2]"#, Ok("[1,2]")),
            (br#"{"a":{"b":1}"#, Ok(r#"{"b":1}"#)),
            (br#"{"x":[1],"a":"y","#, Ok(r#""y""#)),
            (br#"{"a":12}"#, Ok("12")),
        ];
        for (bytes, want) in cases {
            let json = Json::new(bytes);
            let text = String::from_utf8_lossy(bytes);
            assert_eq!(
                json.find_on::<simd::Sonic, _>(&["a"]),
                *want,
                "sonic {text}"
            );
            assert_eq!(
                json.find_on::<portable::Serde, _>(&["a"]),
                *want,
                "portable {text}"
            );
        }
    }

    /// A record that isn't UTF-8 anywhere up to the end of the value found is
    /// `Malformed`, and one that is only past it reads, for a lookup alone and
    /// among several, on both backends.
    #[test]
    fn invalid_utf8_up_to_the_value_is_malformed_on_both_backends() {
        use super::{Json, ReadPlan};
        use crate::sub::record::json::Slots;

        let cases: &[(&[u8], &[&str], Result<&str, Miss>)] = &[
            (
                b"{\"ignored\":\"\xff\",\"a\":12}",
                &["a"],
                Err(Miss::Malformed),
            ),
            (b"{\"a\":12,\"ignored\":\"\xff\"}", &["a"], Ok("12")),
            (b"{\"a\":\"\xff\"}", &["a"], Err(Miss::Malformed)),
            (b"{\"\xff\":1,\"a\":2}", &["a"], Err(Miss::Malformed)),
            (b"{\"x\":\"\xe9\",\"a\":12}", &["a"], Err(Miss::Malformed)),
            (b"{\"x\":\"\xc3\xa9\",\"a\":12}", &["a"], Ok("12")),
            (
                b"{\"x\":\"\xff\",\"a\":12,\"b\":13}",
                &["b"],
                Err(Miss::Malformed),
            ),
            (
                b"{\"o\":{\"x\":\"\xff\",\"a\":1},\"z\":0}",
                &["o", "a"],
                Err(Miss::Malformed),
            ),
            (b"{\"o\":{\"a\":1,\"x\":\"\xff\"}}", &["o", "a"], Ok("1")),
            (b"{\"a\":{\"b\":1},\"x\":\"\xff\"}", &["a"], Ok("{\"b\":1}")),
        ];
        for (bytes, path, want) in cases {
            let json = Json::new(bytes);
            let text = String::from_utf8_lossy(bytes);
            assert_eq!(json.find_on::<simd::Sonic, _>(path), *want, "sonic {text}");
            assert_eq!(
                json.find_on::<portable::Serde, _>(path),
                *want,
                "portable {text}"
            );
            // The path alone, then with a second path that is never there.
            let keys: Vec<String> = path.iter().map(|k| (*k).to_owned()).collect();
            let other = vec!["zz".to_owned()];
            let mut slots = Slots::new();
            for plan in [ReadPlan::new(&[&keys]), ReadPlan::new(&[&keys, &other])] {
                let mut got = None;
                json.find_all_with(&plan, &mut slots, |i, r| {
                    if i == 0 {
                        got = Some(r);
                    }
                });
                assert_eq!(got, Some(*want), "find_all {text}");
            }
        }
    }

    /// What `find_all` and each backend's `find` give for each path of `reads`
    /// on `bytes`, less the differences a record cut short or not UTF-8 has,
    /// which `Record::find_all` lists.
    fn differ(bytes: &[u8], reads: &crate::sub::record::record::Reads) -> Vec<String> {
        differ_on(bytes, reads, true)
    }

    /// As [`differ`], on sonic-rs alone where `both` is off: its reads refuse
    /// a bad escape or a punctuation fault in a value no path reads, which the
    /// portable reader passes over, so the two backends differ there.
    fn differ_on(
        bytes: &[u8],
        reads: &crate::sub::record::record::Reads,
        both: bool,
    ) -> Vec<String> {
        use super::{Json, Record};
        use crate::sub::record::record::tests::into_a_cut_value;

        let json = Json::new(bytes);
        let mut all = vec![None; reads.len()];
        Record::find_all(json, reads, |i, found| {
            assert!(all[i].is_none(), "slot {i} given twice");
            all[i] = Some(found);
        });
        let mut differ = Vec::new();
        for (i, path) in reads.paths().enumerate() {
            let Some(got) = all[i] else {
                differ.push(format!("{path:?}: find_all never gave the slot"));
                continue;
            };
            for (backend, want) in [
                ("sonic", Some(json.find_filtered::<simd::Sonic, _>(path))),
                (
                    "serde",
                    both.then(|| json.find_filtered::<portable::Serde, _>(path)),
                ),
            ] {
                let Some(want) = want else { continue };
                let excused = into_a_cut_value(&got, &want);
                if got != want && !excused {
                    differ.push(format!("{path:?}: find_all {got:?}, {backend} {want:?}"));
                }
            }
        }
        differ
    }

    /// `find_all` and both backends read each path alike, on records whole and
    /// cut at every byte.
    #[test]
    fn find_all_reads_as_both_backends_do() {
        use crate::sub::record::record::tests::{PATHS, RECORDS, reads_of};

        let reads = reads_of(PATHS);
        let whole = RECORDS[0];
        let cuts: Vec<&[u8]> = (0..=whole.len()).map(|end| &whole[..end]).collect();
        let mut differ_all = Vec::new();
        for bytes in RECORDS.iter().chain(&cuts) {
            let text = String::from_utf8_lossy(bytes);
            differ_all.extend(
                differ(bytes, &reads)
                    .into_iter()
                    .map(|d| format!("{text}: {d}")),
            );
        }
        assert!(differ_all.is_empty(), "{differ_all:#?}");
        // The cut that left an object whole beside a missing key: a.x is a
        // missing field on both backends, as the compiled reader says.
        let cut = reads_of(&[&["a", "x"]]);
        assert_eq!(differ(br#"{"a":{}"#, &cut), Vec::<String>::new());
        // A path below a scalar in a record cut after it is `Malformed` from
        // all three: the batched read, sonic-rs and the portable reader.
        for bytes in [&br#"{"a":1,"#[..], br#"{"a":1"#, br#"{"a":"s","#] {
            assert_eq!(differ(bytes, &cut), Vec::<String>::new());
            let json = super::Json::new(bytes);
            for want in [
                json.find_filtered::<simd::Sonic, _>(&["a", "x"]),
                json.find_filtered::<portable::Serde, _>(&["a", "x"]),
            ] {
                assert_eq!(
                    want,
                    Err(Miss::Malformed),
                    "{}",
                    String::from_utf8_lossy(bytes)
                );
            }
        }
    }

    /// The same over the corpus's JSON records, whole and cut at seven points.
    #[test]
    fn find_all_reads_as_both_backends_do_on_real_records() {
        use crate::sub::record::record::{Reads, Walk};

        let mut records = 0;
        let mut settled = 0;
        let mut through_table = 0;
        grippo_testkit::corpus::for_each_record_of(
            &["json", "ndjson", "json-suite", "naughty"],
            |r| {
                let mut stack: Vec<String> = Vec::new();
                let mut paths: Vec<Vec<String>> = Vec::new();
                let _ = super::Json::new(r.bytes).walk(|node| {
                    stack.truncate(node.depth);
                    stack.push(node.key.as_deref().unwrap_or("0").to_owned());
                    if stack.len() <= 3 && paths.len() < 48 && !paths.contains(&stack) {
                        paths.push(stack.clone());
                    }
                });
                paths.push(vec!["no".to_owned(), "such".to_owned()]);
                let mut builder = Reads::builder();
                for path in &paths {
                    builder.path(path);
                }
                let reads = builder.build();
                // Three paths in walk order: siblings under one parent, a
                // parent beside its child, and paths under one root.
                let small: Vec<_> = paths
                    .windows(3)
                    .map(|set| {
                        let mut builder = Reads::builder();
                        for path in set {
                            builder.path(path);
                        }
                        builder.build()
                    })
                    .collect();
                let hashed = reads
                    .plan()
                    .keyed()
                    .is_some_and(super::keyed::KeyTree::hashes);
                let mut found = Vec::new();
                for k in 1..=8 {
                    let bytes = &r.bytes[..r.bytes.len() * k / 8];
                    super::KEYED.set(0);
                    found.extend(differ(bytes, &reads));
                    if hashed {
                        through_table += super::KEYED.get().count_ones();
                    }
                    for reads in &small {
                        super::KEYED.set(0);
                        found.extend(differ(bytes, reads));
                        settled += super::KEYED.get().count_ones();
                    }
                }
                assert!(found.is_empty(), "{}: {found:#?}", r.at());
                records += 1;
            },
        );
        assert!(records > 100, "{records} records");
        assert!(settled > 1000, "{settled} paths settled in one pass");
        assert!(
            through_table > 100,
            "{through_table} paths settled through a table"
        );
    }

    /// A key missing below a value that closed is a missing field, whether or
    /// not the record goes on, on both backends.
    #[test]
    fn a_missing_key_below_a_closed_value_is_a_missing_field_on_both_backends() {
        use super::Json;

        for bytes in [&br#"{"a":{}"#[..], br#"{"a":{}}"#, br#"{"a":{},"b":1"#] {
            let json = Json::new(bytes);
            let text = String::from_utf8_lossy(bytes);
            assert_eq!(
                json.find_on::<simd::Sonic, _>(&["a", "x"]),
                Err(Miss::MissingField),
                "sonic {text}"
            );
            assert_eq!(
                json.find_on::<portable::Serde, _>(&["a", "x"]),
                Err(Miss::MissingField),
                "portable {text}"
            );
        }
    }

    /// A miss below a value that closed is named alike at every depth, on both
    /// backends and in the batched read, whether the path is alone in its set
    /// or beside others, and whether or not the record goes on.
    #[test]
    fn a_miss_below_a_closed_value_is_named_alike_at_every_depth() {
        use crate::sub::record::record::tests::reads_of;

        let records: [&[u8]; 8] = [
            br#"{"a":{"b":{}"#,
            br#"{"a":{"b":{"c":1}"#,
            br#"{"a":[{}"#,
            br#"{"a":{"b":{}}"#,
            br#"{"a":{"b":{}},"z":1"#,
            br#"{"a":{"b":{"c":1}}}"#,
            br#"{"a":[{}]}"#,
            br#"{"a":{"b":[1,{"x":"#,
        ];
        let sets: [&[&[&str]]; 5] = [
            &[&["a", "b", "x"]],
            &[&["a", "b", "c", "d"]],
            &[&["a", "0", "x"]],
            &[&["a", "b", "x"], &["a", "b", "c"], &["z"]],
            &[&["z"], &["a", "0", "x"], &["a", "b", "c", "x"], &["a", "b"]],
        ];
        for bytes in records {
            for set in sets {
                let reads = reads_of(set);
                let found = differ(bytes, &reads);
                assert!(
                    found.is_empty(),
                    "{}: {set:?}: {found:#?}",
                    String::from_utf8_lossy(bytes)
                );
                for path in set {
                    let alone = reads_of(&[*path]);
                    let found = differ(bytes, &alone);
                    assert!(
                        found.is_empty(),
                        "{}: {path:?}: {found:#?}",
                        String::from_utf8_lossy(bytes)
                    );
                }
            }
        }
    }

    /// A fault met reading one path of a set never changes another path's
    /// answer: each is what `find` gives it alone, whatever sits before or
    /// after the fault, in a set of one path, two or several, on both backends.
    #[test]
    fn a_fault_in_one_path_leaves_the_others_as_find_gives_them() {
        use crate::sub::record::record::tests::reads_of;

        let records: [&[u8]; 6] = [
            br#"{"a":{"b":},"z":1}"#,
            br#"{"y":1,"a":{"b":},"z":2}"#,
            br#"{"y":1,"a":{"b":},"z":2,"w":{"c":[}"#,
            br#"{"a":{"b":,},"z":{"k":1},"m":[1,,2]}"#,
            br#"{"a":{"b"},"z":"s","a2":{"b":1}}"#,
            br#"{"a":{"b":}"#,
        ];
        let sets: [&[&[&str]]; 5] = [
            &[&["a", "b"], &["z"]],
            &[&["z"], &["a", "b"]],
            &[&["z"]],
            &[&["a", "b"]],
            &[
                &["y"],
                &["a", "b"],
                &["z"],
                &["w", "c"],
                &["m"],
                &["a2", "b"],
            ],
        ];
        for bytes in records {
            for set in sets {
                let found = differ_on(bytes, &reads_of(set), false);
                assert!(
                    found.is_empty(),
                    "{}: {set:?}: {found:#?}",
                    String::from_utf8_lossy(bytes)
                );
            }
        }
    }

    /// An empty path is `MissingRoot` alone, in a set of one and in a set of
    /// several, on a record that isn't UTF-8, on both backends.
    #[test]
    fn an_empty_path_is_missing_alone_and_in_a_set() {
        use crate::sub::record::record::tests::reads_of;

        let none: &[&str] = &[];
        for bytes in [&b"{\"a\":1,\"\xff\":2}"[..], br#"{"a":1}"#, b"", b"[1]"] {
            for set in [&[none][..], &[none, &["a"]], &[&["a"], none, &["zz"]]] {
                let found = differ(bytes, &reads_of(set));
                assert!(found.is_empty(), "{bytes:?}: {set:?}: {found:#?}");
            }
        }
    }

    /// A batch holds each path to what `find` gives it alone: a path inside
    /// another path's container, a bad escape skipped on the way to it, a
    /// scalar parent with a bad suffix. Every row runs forced and as
    /// production runs it: 8 paths or more in 1,024 to 4,095 bytes.
    #[test]
    fn a_batch_holds_ancestors_and_descendants_to_find_alone() {
        use crate::sub::record::json::Slots;
        use crate::sub::record::record::Record;
        use crate::sub::record::record::tests::reads_of;

        let pad = "x".repeat(1100);
        let records = [
            // A lone surrogate inside an ancestor's container, skipped on the
            // way to its member.
            format!(
                r#"{{"pad":"{pad}","c":2,"d":3,"e":4,"f":5,"g":6,"a":{{"bad":"\ud800","b":1}}}}"#
            ),
            format!(
                r#"{{"pad":"{pad}","c":2,"d":3,"e":4,"f":5,"g":6,"a":{{"bad":"\uGGGG","b":1}}}}"#
            ),
            // A scalar parent with a bad suffix.
            format!(r#"{{"pad":"{pad}","c":2,"d":3,"e":4,"f":5,"g":6,"a":truex}}"#),
            format!(r#"{{"pad":"{pad}","c":2,"d":3,"e":4,"f":5,"g":6,"a":12x}}"#),
            format!(r#"{{"pad":"{pad}","c":2,"d":3,"e":4,"f":5,"g":6,"a":"s"x}}"#),
        ];
        let paths: &[&[&str]] = &[
            &["a"],
            &["a", "b"],
            &["pad"],
            &["c"],
            &["d"],
            &["e"],
            &["f"],
            &["g"],
            &["zz"],
        ];
        for (at, record) in records.iter().enumerate() {
            let bytes = record.as_bytes();
            let json = super::Json::new(bytes);
            // The class each row has alone, fixed here and not read from a batch.
            assert_eq!(json.find(&["a", "b"]), Err(Miss::Malformed), "row {at}");
            assert_eq!(
                json.find(&["a"]).is_err(),
                at >= 2,
                "row {at}: the container is found, a scalar with a bad suffix is not"
            );
            let reads = reads_of(paths);
            let mut forced = vec![None; paths.len()];
            json.find_all_on::<simd::Sonic>(reads.plan(), &mut Slots::new(), true, |i, got| {
                forced[i] = Some(got);
            });
            let mut made = vec![None; paths.len()];
            Record::find_all(json, &reads, |i, got| made[i] = Some(got));
            for (i, path) in paths.iter().enumerate() {
                let alone = json.find(path);
                let on = &record[1100..].chars().take(40).collect::<String>();
                assert_eq!(forced[i], Some(alone), "forced {path:?} on {on}");
                assert_eq!(made[i], Some(alone), "production {path:?} on {on}");
            }
        }
    }

    /// Both backends give the same class for what they cross: a bad `\u`
    /// escape skipped on the way, a scalar parent with a bad suffix. Alone, in
    /// a batch of the paths and in a batch of one.
    #[test]
    fn both_backends_fail_closed_on_what_they_cross() {
        use crate::sub::record::json::Slots;
        use crate::sub::record::record::tests::reads_of;

        const BAD: Result<&str, Miss> = Err(Miss::Malformed);
        let rows: &[(&[u8], &[&str], Result<&str, Miss>)] = &[
            (br#"{"x":"\ud800","a":1,"b":2}"#, &["a"], BAD),
            (br#"{"x":"\ud800","a":1,"b":2}"#, &["b"], BAD),
            (br#"{"x":"\uGGGG","a":1,"b":2}"#, &["a"], BAD),
            (br#"{"x":"\uGGGG","a":1,"b":2}"#, &["b"], BAD),
            (br#"{"a":truex}"#, &["a", "b"], BAD),
            (br#"{"a":"s"x}"#, &["a", "b"], BAD),
            (br#"{"a":12x}"#, &["a", "b"], BAD),
            (br#"{"a":nullx}"#, &["a", "b"], BAD),
            (br#"{"a":{"bad":"\ud800","b":1}}"#, &["a", "b"], BAD),
            (br#"{"a":1,"b":2}"#, &["a"], Ok("1")),
            (br#"{"a":true}"#, &["a", "b"], Err(Miss::WrongParentType)),
            (b"{\"x\":\"\xc3\xa9\",\"a\":1}", &["a"], Ok("1")),
            // A number past a double's range is still a number.
            (br#"{"a":1e5}"#, &["a", "x"], Err(Miss::WrongParentType)),
            (br#"{"a":1e999}"#, &["a", "x"], Err(Miss::WrongParentType)),
            (br#"{"a":-1e999,"b":1}"#, &["a", "x"], Err(Miss::WrongParentType)),
            (
                br#"{"o":{"a":1e999}}"#,
                &["o", "a", "x", "y"],
                Err(Miss::WrongParentType),
            ),
            (br#"{"a":1e999}"#, &["a"], Ok("1e999")),
            (
                b"{\r\n    \"when\":  \"\\/Date(1796176984567)\\/\",\r\n    \"lastLogon\":  1344061e999505845670000\r\n}\r\n",
                &["lastLogon", "x"],
                Err(Miss::WrongParentType),
            ),
        ];
        for (bytes, path, want) in rows {
            let on = String::from_utf8_lossy(bytes);
            let json = super::Json::new(bytes);
            assert_eq!(
                json.find_filtered::<simd::Sonic, _>(path),
                *want,
                "sonic {path:?} on {on}"
            );
            assert_eq!(
                json.find_filtered::<portable::Serde, _>(path),
                *want,
                "portable {path:?} on {on}"
            );
            // The same path in a batch, with a second path beside it.
            let set: &[&[&str]] = &[path, &["c"]];
            let reads = reads_of(set);
            let alone = |backend: &str, i: usize| match backend {
                "sonic" => json.find_filtered::<simd::Sonic, _>(set[i]),
                _ => json.find_filtered::<portable::Serde, _>(set[i]),
            };
            for backend in ["sonic", "portable"] {
                let mut got = [None; 2];
                if backend == "sonic" {
                    json.find_all_on::<simd::Sonic>(
                        reads.plan(),
                        &mut Slots::new(),
                        true,
                        |i, f| {
                            got[i] = Some(f);
                        },
                    );
                } else {
                    json.find_all_on::<portable::Serde>(
                        reads.plan(),
                        &mut Slots::new(),
                        true,
                        |i, f| got[i] = Some(f),
                    );
                }
                for (i, found) in got.into_iter().enumerate() {
                    assert_eq!(
                        found,
                        Some(alone(backend, i)),
                        "{backend} batch {i} on {on}"
                    );
                }
            }
        }
    }

    /// A shortcut only accepts. A fault or text past what it inspects, or a
    /// record that ends before the key, is `find`'s to answer: every entry
    /// point gives what `find` gives, on each backend.
    #[test]
    fn a_shortcut_only_accepts_so_every_entry_point_gives_find() {
        use crate::sub::record::json::Slots;
        use crate::sub::record::record::Record;
        use crate::sub::record::record::tests::reads_and_slots;

        let records: &[&[u8]] = &[
            br#"{} "\uGGGG""#,
            br#"{"x":1} "\uGGGG""#,
            br#"{} "\ud800""#,
            br#"{"x":1} garbage"#,
            br#"{"a":1} "\uGGGG""#,
            br#"{"a":1,"x":"\ud800"}"#,
            br#"{"x":"a","a":1,"y":"\uGGGG"}"#,
            br#"{"a":1"#,
            br#"{"a":"#,
            br#"{"x":"\uGGGG","a":1}"#,
        ];
        let path: &[&str] = &["a"];
        for bytes in records {
            let on = String::from_utf8_lossy(bytes);
            let json = super::Json::new(bytes);
            let alone = |portable: bool| {
                if portable {
                    json.find_filtered::<portable::Serde, _>(path)
                } else {
                    json.find_filtered::<simd::Sonic, _>(path)
                }
            };
            let (one, slots) = reads_and_slots(&[path]);
            for (portable, name) in [(false, "sonic"), (true, "portable")] {
                for forced in [false, true] {
                    let mut got = None;
                    if portable {
                        json.find_all_on::<portable::Serde>(
                            one.plan(),
                            &mut Slots::new(),
                            forced,
                            |_, f| got = Some(f),
                        );
                    } else {
                        json.find_all_on::<simd::Sonic>(
                            one.plan(),
                            &mut Slots::new(),
                            forced,
                            |_, f| got = Some(f),
                        );
                    }
                    assert_eq!(got, Some(alone(portable)), "{name} find_all on {on}");
                }
            }
            // A stage reads through the active backend.
            let mut frame = [None; 1];
            let mut stage = one.stage(json, &mut frame);
            assert_eq!(stage.at(slots[0]), alone(false), "stage on {on}");
            assert_eq!(json.find(path), alone(false), "find on {on}");
        }
        // A path as deep as its record, either side of the 128-level cap.
        for depth in 120..=135 {
            let text = format!("{}1{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
            let chain: Vec<&str> = vec!["a"; depth];
            let json = super::Json::new(text.as_bytes());
            let (reads, slots) = reads_and_slots(&[&chain]);
            for (portable, name) in [(false, "sonic"), (true, "portable")] {
                let want = if portable {
                    json.find_filtered::<portable::Serde, _>(&chain)
                } else {
                    json.find_filtered::<simd::Sonic, _>(&chain)
                };
                let mut got = None;
                if portable {
                    json.find_all_on::<portable::Serde>(
                        reads.plan(),
                        &mut Slots::new(),
                        false,
                        |_, f| got = Some(f),
                    );
                } else {
                    json.find_all_on::<simd::Sonic>(
                        reads.plan(),
                        &mut Slots::new(),
                        false,
                        |_, f| got = Some(f),
                    );
                }
                assert_eq!(got, Some(want), "{name} find_all at depth {depth}");
            }
            let mut frame = [None; 1];
            let mut stage = reads.stage(json, &mut frame);
            assert_eq!(
                stage.at(slots[0]),
                json.find_filtered::<simd::Sonic, _>(&chain),
                "stage at depth {depth}"
            );
        }
        // The class each backend gives text after a closed root, pinned.
        let json = super::Json::new(br#"{} "\uGGGG""#);
        assert_eq!(
            json.find_filtered::<simd::Sonic, _>(path),
            Err(Miss::MissingRoot)
        );
        assert_eq!(
            json.find_filtered::<portable::Serde, _>(path),
            Err(Miss::Malformed)
        );
    }

    /// A value is finished when the next byte past white space is `,`, `}` or
    /// `]`: a value with anything else after it is `Malformed` to every read.
    #[test]
    fn a_value_with_no_continuation_after_it_is_malformed_to_every_read() {
        use crate::sub::record::json::Slots;
        use crate::sub::record::record::Record;
        use crate::sub::record::record::tests::reads_of;

        let cases = [
            (
                r#"{"a":true"b":{"x":-2.5},"c":["query"]}"#,
                Err(Miss::Malformed),
            ),
            (r#"{"a":"s""b":1}"#, Err(Miss::Malformed)),
            (r#"{"a":{"x":1}"b":1}"#, Err(Miss::Malformed)),
            (r#"{"a":1 "b":2}"#, Err(Miss::Malformed)),
            (r#"{"a":[1]x}"#, Err(Miss::Malformed)),
            (r#"{"a":true ,"b":1}"#, Ok("true")),
            ("{\"a\":true\n}", Ok("true")),
            (r#"{"a":"s""#, Ok(r#""s""#)),
            (r#"{"a":{"x":1}"#, Ok(r#"{"x":1}"#)),
        ];
        for (text, want) in cases {
            let bytes = text.as_bytes();
            assert_eq!(super::Json::new(bytes).find(&["a"]), want, "find {text}");
            for (set, at) in [
                (&[&["a"][..]][..], 0),
                (&[&["a"], &["c"]], 0),
                (&[&["c"], &["a"]], 1),
            ] {
                let reads = reads_of(set);
                let found = differ(bytes, &reads);
                assert!(found.is_empty(), "{text}: {set:?}: {found:#?}");
                assert_eq!(
                    Record::find_in(super::Json::new(bytes), &reads, at),
                    want,
                    "find_in {set:?} {text}"
                );
            }
            let reads = reads_of(&[&["a"], &["c"]]);
            let mut got = None;
            super::Json::new(bytes).find_all_on::<simd::Sonic>(
                reads.plan(),
                &mut Slots::new(),
                true,
                |i, found| {
                    if i == 0 {
                        got = Some(found);
                    }
                },
            );
            assert_eq!(got, Some(want), "batch {text}");
        }
    }

    /// A fault a lookup crosses is `Malformed` and a miss is named for what it
    /// is, whatever the compiled reader would pass over. The classes are fixed
    /// here, not read from either read.
    #[test]
    fn a_fault_a_lookup_crosses_is_malformed_and_a_miss_is_named() {
        use crate::sub::record::record::Record;

        const BAD: Result<&str, Miss> = Err(Miss::Malformed);
        // A root key that is nowhere in the bytes is `MissingRoot` with no read.
        const NONE: Result<&str, Miss> = Err(Miss::MissingRoot);
        let cases: &[(&[u8], &[&str], Result<&str, Miss>)] = &[
            (br#"{"x":"\q","a":1}"#, &["a"], BAD),
            (br#"{"x":"\q","a":1}"#, &["a", "b"], BAD),
            (br#"{"x":"\q","a":1}"#, &["z"], NONE),
            (br#"{"x":"\u12","a":1}"#, &["a"], BAD),
            (b"{\"x\":\"a\x01\",\"a\":1}", &["a"], BAD),
            (b"{\"x\":\"a\x01\",\"a\":1}", &["z"], NONE),
            // A control byte in a key, an array, a nested object and the
            // wanted object, each passed on the way to the value.
            (b"{\"x\x01\":1,\"a\":1}", &["a"], BAD),
            (b"{\"t\":[\"n\x01\"],\"a\":{\"b\":1}}", &["a", "b"], BAD),
            (b"{\"x\":{\"y\":\"\x1f\"},\"a\":1}", &["a"], BAD),
            (b"{\"a\":{\"x\":\"\x01\",\"b\":1}}", &["a", "b"], BAD),
            (b"{\"a\":{\"x\":\"\x01\"}}", &["a", "b"], BAD),
            (b"{\"a\":1,\"x\":\"\x01\"}", &["a"], Ok("1")),
            (b"{\"\x5cu0061\":1,\"x\":\"\x01\"}", &["a"], Ok("1")),
            (b"{\"x\":[\"a\"],\"y\":\"\x01\",\"a\":1}", &["a"], BAD),
            (br#"{"x":1 "y":2,"a":1}"#, &["a"], BAD),
            (br#"{"x":{"c":},"a":1}"#, &["a"], BAD),
            (br#"{"x":{"c":},"a":1}"#, &["a", "b"], BAD),
            (br#"{"x":01,"a":1}"#, &["a"], BAD),
            (
                br#"{"a":1,"x":"\q"}"#,
                &["a", "z"],
                Err(Miss::WrongParentType),
            ),
            (br#"{"a":1,"b":"#, &["b"], BAD),
            (br#"{"a":1,"x":"#, &["x", "z"], BAD),
            (br#"{"x":"\uG41f","a":1}"#, &["a"], BAD),
            (br#"{"x":"\ud800","a":1}"#, &["a"], BAD),
            (br#"{"x":"\\u","a":1}"#, &["a"], Ok("1")),
            // A stray comma sonic-rs reads past. The fuzz leaves it out, and
            // `Json::is_valid` refuses these records.
            (br#"{,"k":1}"#, &["k"], Ok("1")),
            (br#"{"k":1,}"#, &["k"], Ok("1")),
            (b"{\"x\":\"\xc3\xa9\",\"a\":1}", &["a"], Ok("1")),
            (
                br#"{"a":{"c":1},"x":"\q"}"#,
                &["a", "b"],
                Err(Miss::MissingField),
            ),
            (br#"{"a":1,"x":"\q"}"#, &["a"], Ok("1")),
            (br#"{"x":1}"#, &["a"], Err(Miss::MissingRoot)),
            (br#"{"a":{"c":1}}"#, &["a", "b"], Err(Miss::MissingField)),
            (br#"{"a":1}"#, &["a", "b"], Err(Miss::WrongParentType)),
            // A number past a double's range reads as any other number.
            (br#"{"x":"\q","a":1e999}"#, &["a", "b"], BAD),
            (
                br#"{"a":1e5,"x":"\uGGGG"}"#,
                &["a", "b"],
                Err(Miss::WrongParentType),
            ),
            (
                br#"{"a":1e999,"x":"\uGGGG"}"#,
                &["a", "b"],
                Err(Miss::WrongParentType),
            ),
            (
                br#"{"a":1e999}"#,
                &["a", "b", "c"],
                Err(Miss::WrongParentType),
            ),
            (
                br#"{"a":{"b":1e999}}"#,
                &["a", "b", "c"],
                Err(Miss::WrongParentType),
            ),
            (br#"{"a":{}}"#, &["a", "b"], Err(Miss::MissingField)),
            (br"{}", &["a"], Err(Miss::MissingRoot)),
            (br"[1]", &["a"], Err(Miss::MissingRoot)),
            // A repeated key reads as its first member.
            (br#"{"a":1,"x":2,"a":3}"#, &["a"], Ok("1")),
            (
                br#"{"a":1,"x":2,"a":{"b":3}}"#,
                &["a", "b"],
                Err(Miss::WrongParentType),
            ),
            (
                br#"{"x":{"o":1},"x":{"b":2}}"#,
                &["x", "b"],
                Err(Miss::MissingField),
            ),
            // An escaped key that spells a wanted one.
            (b"{\"x\":2,\"\x5cu0061\":1}", &["a"], Ok("1")),
            (b"{\"\x5cu0061\":{\"b\":1},\"x\":2}", &["a", "b"], Ok("1")),
            (b"{\"a\":1,\"\x5cu0061\":2,\"x\":3}", &["a"], Ok("1")),
            (b"{\"\x5cu0061\":1,\"a\":2,\"x\":3}", &["a"], Ok("1")),
            (br#"{"x\n":1,"a":2}"#, &["a"], Ok("2")),
            (b"{\"\x5cu0078\":{\"b\":5},\"a\":2}", &["x", "b"], Ok("5")),
            // A value with no continuation after it.
            (br#"{"x":1,"a":2 "o":3}"#, &["a"], BAD),
            (br#"{"x":1,"a":{"b":2} "o":3}"#, &["a", "b"], Ok("2")),
            // Not UTF-8 after the last wanted value, and before it.
            (b"{\"a\":1,\"x\":2,\"z\":\"\xff\"}", &["a"], Ok("1")),
            (b"{\"z\":\"\xff\",\"x\":2,\"a\":1}", &["a"], BAD),
            (
                b"{\"x\":2,\"a\":{\"o\":1},\"z\":\"\xff\"}",
                &["a", "b"],
                BAD,
            ),
        ];
        // Arrays nested around the most containers one pass holds open.
        let deep: Vec<String> = [119, 121]
            .map(|n| format!(r#"{{"x":{}1{},"a":1}}"#, "[".repeat(n), "]".repeat(n)))
            .into();
        let mut deep: Vec<(&[u8], &[&str], Result<&str, Miss>)> = deep
            .iter()
            .map(|text| (text.as_bytes(), &["a"][..], Ok("1")))
            .collect();
        // A control byte in a string 1,000 bytes ahead of the wanted root key.
        let far = format!(
            "{{\"p\":\"{}\",\"t\":[\"n\x01\"],\"a\":{{\"b\":1}}}}",
            "w".repeat(1000)
        );
        deep.push((far.as_bytes(), &["a", "b"], BAD));
        deep.push((far.as_bytes(), &["a"], BAD));
        for (bytes, path, want) in cases.iter().chain(&deep) {
            let on = String::from_utf8_lossy(bytes);
            assert_eq!(
                super::Json::new(bytes).find(path),
                *want,
                "{path:?} on {on}"
            );
            // The same path in one pass beside other paths the record may hold.
            let mut set: Vec<&[&str]> = vec![path];
            set.extend(
                [&["x"][..], &["a"], &["o"]]
                    .into_iter()
                    .filter(|other| other != path),
            );
            let found = differ_on(
                bytes,
                &crate::sub::record::record::tests::reads_of(&set),
                false,
            );
            assert!(found.is_empty(), "{set:?} on {on}: {found:#?}");
        }
    }

    /// A key repeated in an object reads as its first member on both backends.
    #[test]
    fn a_repeated_key_reads_as_its_first_member_on_both_backends() {
        let cases = [
            (r#"{"a":1,"a":2}"#, "1"),
            (r#"{"b":0,"a":"x","a":"y","a":3}"#, r#""x""#),
            (r#"{"a":{"k":1},"a":{"k":2}}"#, r#"{"k":1}"#),
            (r#"{"a":null,"a":[1]}"#, "null"),
        ];
        for (obj, first) in cases {
            assert_eq!(simd::member(obj, "a"), Ok(Some(first)), "simd {obj}");
            assert_eq!(
                portable::member(obj, "a"),
                Ok(Some(first)),
                "portable {obj}"
            );
        }
    }

    /// A path of more than `MAX_DEPTH` keys is read no deeper than that, alone
    /// or in a set, so a long one costs no read of its own length.
    #[test]
    fn a_path_past_the_depth_limit_is_read_to_the_limit_alone() {
        use grippo_testkit::alloc::requested_by;

        let deep = format!("{}1{}", r#"{"a":"#.repeat(1_000), "}".repeat(1_000));
        let long = vec!["a".to_owned(); 100_001];
        let plan = ReadPlan::new(&[&long, &["b".to_owned()]]);
        let rows: [(&[u8], Result<&str, Miss>); 3] = [
            (deep.as_bytes(), Err(Miss::Malformed)),
            (br#"{"a":{"a":1}}"#, Err(Miss::WrongParentType)),
            (br#"{"b":1}"#, Err(Miss::MissingRoot)),
        ];
        for (bytes, want) in rows {
            let json = Json::new(bytes);
            let (alone, asked) = requested_by(|| json.find_filtered::<simd::Sonic, _>(&long));
            assert_eq!(alone, want);
            assert!(asked < 64 << 10, "alone asked {asked} bytes");
            json.find_all_with(&plan, &mut Slots::new(), |_, _| {});
            let mut set = [None; 2];
            let ((), asked) = requested_by(|| {
                json.find_all_with(&plan, &mut Slots::new(), |i, got| set[i] = Some(got));
            });
            assert_eq!(set[0], Some(want));
            assert!(asked < 64 << 10, "set asked {asked} bytes");
        }
    }

    /// A chain 100,000 objects deep that never closes is read a few times for a
    /// path into it, however long the path: each read that skips the chain
    /// holds a stack as deep as it.
    #[test]
    fn a_never_closed_record_is_read_a_few_times_for_a_path_into_it() {
        use grippo_testkit::alloc::requested_by;

        let record = r#"{"a":"#.repeat(100_000);
        let json = Json::new(record.as_bytes());
        for keys in [8, MAX_DEPTH, 1_000] {
            let path = vec!["a".to_owned(); keys];
            let (got, asked) = requested_by(|| json.find_filtered::<simd::Sonic, _>(&path));
            assert_eq!(got, Err(Miss::Malformed), "{keys} keys");
            assert!(asked < 4 << 20, "{keys} keys asked {asked} bytes");
        }
    }
}

/// Every way to read a path of a raw JSON record gives what `find` gives for
/// that path alone, on mutations of the corpus's records: cut, flipped bytes,
/// bad escapes, control characters, stray punctuation, bytes that aren't UTF-8,
/// deep nesting. The case count is `PROPTEST_CASES`, 256 by default.
#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod differential {
    use std::sync::LazyLock;

    use proptest::prelude::*;

    use super::{Json, Miss, Record, portable, simd};
    use crate::sub::record::json::Slots;
    use crate::sub::record::record::Reads;

    /// The corpus's JSON records short enough to mutate by the thousand.
    static CORPUS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
        let mut records = Vec::new();
        grippo_testkit::corpus::for_each_record_of(&["json", "ndjson", "json-suite"], |r| {
            if r.bytes.len() <= 4096 {
                records.push(r.bytes.to_vec());
            }
        });
        // Small records a shortcut answers whole, and objects nested around
        // the depth cap that `serde_json` and the path reader enforce.
        for seed in [
            &br"{}"[..],
            br#"{"a":1}"#,
            br#"{"x":"y","a":2}"#,
            br#"{"a":{"b":1}}"#,
            br#"{"x":1,"a":{"x":2,"b":3}}"#,
        ] {
            records.push(seed.to_vec());
        }
        for depth in CAP_DEPTHS {
            records.push(chain(depth));
        }
        records
    });

    /// Nesting depths on both sides of the 128-level cap.
    const CAP_DEPTHS: [usize; 8] = [1, 64, 125, 126, 127, 128, 129, 135];

    /// `{"a":{"a":...1...}}`, `depth` objects deep.
    fn chain(depth: usize) -> Vec<u8> {
        let mut bytes = br#"{"a":"#.repeat(depth);
        bytes.push(b'1');
        bytes.extend(std::iter::repeat_n(b'}', depth));
        bytes
    }

    /// What a mutation puts in a record.
    const SNIPPETS: &[&[u8]] = &[
        b"\\q",
        b"\\u12",
        b"\x01",
        b"\x1f",
        b"\xff",
        b"\xc3",
        b",",
        b":",
        b"{",
        b"}",
        b"[",
        b"]",
        b"\"",
        b",,",
        b"01",
        b"tru",
        b"1e999",
        b"-",
        b"\\",
        b"{\"a\":",
        b"[1,",
        b"}}",
        b"null",
        b"\\ud800",
        b"\\uGGGG",
        b"\\udc00\\ud800",
        b"x",
        b"tr",
        b"1x",
        b"e5",
        b"\"x\"x",
        b"\\u00e9",
        b" ",
        b"\n",
        b"\xef\xbb\xbf",
        b"\"k\":1,",
        b"\\/",
        b"\\n",
        b"1.",
        b".5",
        b"+1",
        b"NaN",
        b"'",
        b"\x7f",
        b"\x00",
        b"\"\":1,",
        b"\\\"",
    ];

    #[derive(Debug, Clone)]
    enum Op {
        Cut(usize),
        Flip(usize, u8),
        Insert(usize, usize),
        Delete(usize, usize),
        Deep(usize),
        /// A snippet after the last byte: text after a closed root.
        Append(usize),
        /// A snippet in the last half, past what a shortcut inspects.
        Late(usize, usize),
        /// A member `n` levels deep, first in the root.
        NestFirst(usize),
        /// A member `n` levels deep, last in the root.
        NestLast(usize),
        /// A string member `n` bytes long, first in the root, which pushes the rest of the
        /// record past the 4,096 and 65,536 bytes a read once stopped at.
        PadFirst(usize),
        /// A string member `n` bytes long, last in the root.
        PadLast(usize),
    }

    /// A pad length either side of 4,096 and of 65,536.
    fn pad_len() -> impl Strategy<Value = usize> {
        prop_oneof![4_090usize..4_106, 65_530usize..65_545]
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            any::<usize>().prop_map(Op::Cut),
            (any::<usize>(), 1usize..4).prop_map(|(at, n)| Op::Delete(at, n)),
            (any::<usize>(), any::<u8>()).prop_map(|(at, b)| Op::Flip(at, b)),
            (any::<usize>(), 0..SNIPPETS.len()).prop_map(|(at, k)| Op::Insert(at, k)),
            (100usize..140).prop_map(Op::Deep),
            (0..SNIPPETS.len()).prop_map(Op::Append),
            (any::<usize>(), 0..SNIPPETS.len()).prop_map(|(at, k)| Op::Late(at, k)),
            (120usize..140).prop_map(Op::NestFirst),
            (120usize..140).prop_map(Op::NestLast),
            pad_len().prop_map(Op::PadFirst),
            pad_len().prop_map(Op::PadLast),
        ]
    }

    fn apply(mut bytes: Vec<u8>, op: &Op) -> Vec<u8> {
        match *op {
            Op::Cut(at) => bytes.truncate(at % (bytes.len() + 1)),
            Op::Flip(at, b) if !bytes.is_empty() => {
                let len = bytes.len();
                bytes[at % len] = b;
            }
            Op::Flip(..) => {}
            Op::Delete(at, n) => {
                let at = at % (bytes.len() + 1);
                bytes.drain(at..(at + n).min(bytes.len()));
            }
            Op::Insert(at, k) => {
                let at = at % (bytes.len() + 1);
                bytes.splice(at..at, SNIPPETS[k].iter().copied());
            }
            Op::Deep(n) => {
                let mut deep = b"[".repeat(n);
                deep.extend_from_slice(&bytes);
                bytes = deep;
            }
            Op::Append(k) => bytes.extend_from_slice(SNIPPETS[k]),
            Op::Late(at, k) => {
                let half = bytes.len() / 2;
                let at = half + at % (bytes.len() - half + 1);
                bytes.splice(at..at, SNIPPETS[k].iter().copied());
            }
            Op::NestFirst(n) => {
                if let Some(open) = bytes.iter().position(|&b| b == b'{') {
                    let mut member = br#""zz":"#.to_vec();
                    member.extend(std::iter::repeat_n(b'[', n));
                    member.push(b'1');
                    member.extend(std::iter::repeat_n(b']', n));
                    member.push(b',');
                    bytes.splice(open + 1..=open, member);
                }
            }
            Op::NestLast(n) => {
                if let Some(close) = bytes.iter().rposition(|&b| b == b'}') {
                    let mut member = br#","zz":"#.to_vec();
                    member.extend(std::iter::repeat_n(b'[', n));
                    member.push(b'1');
                    member.extend(std::iter::repeat_n(b']', n));
                    bytes.splice(close..close, member);
                }
            }
            Op::PadFirst(n) => {
                if let Some(open) = bytes.iter().position(|&b| b == b'{') {
                    let mut member = br#""pad":""#.to_vec();
                    member.extend(std::iter::repeat_n(b'x', n));
                    member.extend_from_slice(br#"","#);
                    let at = open + 1;
                    bytes.splice(at..at, member);
                }
            }
            Op::PadLast(n) => {
                if let Some(close) = bytes.iter().rposition(|&b| b == b'}') {
                    let mut member = br#","pad":""#.to_vec();
                    member.extend(std::iter::repeat_n(b'x', n));
                    member.push(b'"');
                    bytes.splice(close..close, member);
                }
            }
        }
        bytes
    }

    /// What a strict walk down a path comes to.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Walked {
        /// The value is there and is whole.
        Found,
        /// An object on the path lacks the key.
        Absent,
        /// A step reads into a value that isn't an object.
        NotAnObject,
        /// `serde_json` refuses the bytes the walk reads, and says why.
        Fault(String),
    }

    /// The walk of `path` through `bytes` with `serde_json`, which refuses a bad
    /// escape, a control character, stray punctuation or bytes that aren't
    /// UTF-8 in whatever it reads. It stops at the value, as a lookup does.
    fn walked(bytes: &[u8], path: &[String]) -> Walked {
        use std::borrow::Cow;
        use std::cell::RefCell;

        use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, Visitor};

        struct Seek<'p> {
            path: &'p [String],
            out: &'p RefCell<Option<Walked>>,
        }

        impl Seek<'_> {
            fn stop<T, E: Error>(&self, walked: Walked) -> Result<T, E> {
                *self.out.borrow_mut() = Some(walked);
                Err(E::custom("walk done"))
            }
        }

        impl<'de> DeserializeSeed<'de> for Seek<'_> {
            type Value = ();

            fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
                d.deserialize_any(self)
            }
        }

        impl<'de> Visitor<'de> for Seek<'_> {
            type Value = ();

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
                self.stop(Walked::NotAnObject)
            }

            fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
                self.stop(Walked::NotAnObject)
            }

            fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
                self.stop(Walked::NotAnObject)
            }

            fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
                self.stop(Walked::NotAnObject)
            }

            fn visit_str<E: Error>(self, _: &str) -> Result<(), E> {
                self.stop(Walked::NotAnObject)
            }

            fn visit_unit<E: Error>(self) -> Result<(), E> {
                self.stop(Walked::NotAnObject)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<(), A::Error> {
                self.stop(Walked::NotAnObject)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                let Some((first, rest)) = self.path.split_first() else {
                    return self.stop(Walked::NotAnObject);
                };
                while let Some(key) = map.next_key::<Cow<str>>()? {
                    if key == first.as_str() {
                        if rest.is_empty() {
                            map.next_value::<IgnoredAny>()?;
                            return self.stop(Walked::Found);
                        }
                        // The step below records what it comes to, then stops.
                        return map.next_value_seed(Seek {
                            path: rest,
                            out: self.out,
                        });
                    }
                    map.next_value::<IgnoredAny>()?;
                }
                self.stop(Walked::Absent)
            }
        }

        let out = RefCell::new(None);
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let got = Seek { path, out: &out }.deserialize(&mut de);
        let walked = out.into_inner();
        walked.unwrap_or_else(|| Walked::Fault(got.err().map_or_default(|e| e.to_string())))
    }

    /// Whether a fault is stray punctuation sonic-rs reads past: a comma where
    /// a key or a value belongs.
    fn stray_comma(fault: &str) -> bool {
        fault.contains("key must be a string") || fault.contains("trailing comma")
    }

    /// Whether a fault is `serde_json`'s 128-level cap, which sonic-rs sets at 255.
    fn too_deep(fault: &str) -> bool {
        fault.contains("recursion limit")
    }

    /// Whether a fault is a step into a number past a double's range, which
    /// JSON's grammar allows and `find` steps into as any other number.
    fn out_of_range(fault: &str) -> bool {
        fault.contains("number out of range")
    }

    /// The root keys of `bytes` and one key below each, as paths, and an absent one.
    fn paths_of(base: &[u8]) -> Vec<Vec<String>> {
        let mut paths = vec![
            vec!["no_such_key".to_owned()],
            vec![String::new()],
            vec!["k".to_owned()],
            vec!["\u{e9}".to_owned()],
            vec!["zz".to_owned()],
            vec!["zz".to_owned(), "x".to_owned()],
            Vec::new(),
        ];
        // A chain's keys, to every depth `serde_json` can't read back.
        let chained = base.starts_with(br#"{"a":{"a":"#);
        let links = if chained { 1..=137 } else { 1..=3 };
        paths.extend(links.map(|k| vec!["a".to_owned(); k]));
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(base) {
            for (key, value) in &map {
                paths.push(vec![key.clone()]);
                if let Some(below) = value.as_object().and_then(|m| m.keys().next()) {
                    paths.push(vec![key.clone(), below.clone()]);
                    paths.push(vec![key.clone(), below.clone(), "x".to_owned()]);
                }
                paths.push(vec![key.clone(), "x".to_owned()]);
            }
        }
        paths
    }

    /// A mutated record and a set of paths of the record it came from, picked
    /// and ordered at random, with a frame length and a call order.
    fn case() -> impl Strategy<Value = (Vec<u8>, Vec<Vec<String>>, usize, Vec<usize>)> {
        (
            0..CORPUS.len(),
            prop::collection::vec(op(), 0..4),
            prop::collection::vec(any::<usize>(), 1..12),
            0usize..8,
            prop::collection::vec(any::<usize>(), 0..8),
            prop_oneof![3 => Just(false), 1 => Just(true)],
        )
            .prop_map(|(at, ops, picks, frame, order, every)| {
                let base = &CORPUS[at];
                let bytes = ops.iter().fold(base.clone(), apply);
                let pool = paths_of(base);
                // Every path of the record at once, ancestors beside their
                // descendants, reaches the sizes a production batch reads.
                let paths = if every {
                    pool
                } else {
                    picks.iter().map(|p| pool[p % pool.len()].clone()).collect()
                };
                (bytes, paths, frame, order)
            })
    }

    proptest! {
        /// The batched read, and a stage's `at` in any order and any frame, give
        /// what `find` gives for each path alone, on sonic-rs and on serde_json.
        #[test]
        fn every_read_gives_what_find_gives_for_the_path_alone(
            (bytes, paths, frame_len, order) in case()
        ) {
            let json = Json::new(&bytes);
            let mut builder = Reads::builder();
            let slots: Vec<_> = paths.iter().map(|p| builder.path(p)).collect();
            let reads = builder.build();
            let mut auto = vec![None; reads.len()];
            Record::find_all(json, &reads, |i, found| auto[i] = Some(found));
            let mut batch = vec![None; reads.len()];
            json.find_all_on::<simd::Sonic>(
                reads.plan(),
                &mut Slots::new(),
                true,
                |i, found| batch[i] = Some(found),
            );
            let mut portable_batch = vec![None; reads.len()];
            json.find_all_on::<portable::Serde>(
                reads.plan(),
                &mut Slots::new(),
                true,
                |i, found| portable_batch[i] = Some(found),
            );
            let mut frame = vec![None; frame_len];
            let mut stage = reads.stage(json, &mut frame);
            for (path, slot) in paths.iter().zip(&slots) {
                let (sonic, serde) = (
                    json.find_filtered::<simd::Sonic, _>(path),
                    json.find_filtered::<portable::Serde, _>(path),
                );
                // A walk serde_json refuses never gives a value or a miss below
                // the root. A root key that is nowhere in the bytes is
                // `MissingRoot` with no read.
                if !path.is_empty()
                    && super::is_object_record(&bytes)
                    && matches!(
                        walked(&bytes, path),
                        Walked::Fault(f) if !stray_comma(&f) && !too_deep(&f) && !out_of_range(&f)
                    )
                {
                    let key = path[0].as_bytes();
                    let unread = super::plain(key)
                        && super::root_absent(
                            &bytes,
                            key,
                            memchr::memmem::find_iter(&bytes, key),
                            &mut None,
                        );
                    // A value bad in itself is `Ok` to `find` and fails when read.
                    // The portable reader skips what serde_json refuses, by design.
                    let own = matches!(
                        sonic,
                        Ok(raw) if serde_json::from_str::<serde::de::IgnoredAny>(raw).is_err()
                    );
                    prop_assert!(
                        sonic == Err(Miss::Malformed)
                            || unread && sonic == Err(Miss::MissingRoot)
                            || own,
                        "fail closed, {:?} on {:?}: {:?}",
                        path,
                        String::from_utf8_lossy(&bytes),
                        sonic
                    );
                }
                let i = slot.index();
                for (what, got, want) in [
                    ("auto", &auto, sonic),
                    ("sonic batch", &batch, sonic),
                    ("portable batch", &portable_batch, serde),
                ] {
                    prop_assert_eq!(
                        got[i].unwrap_or(Err(Miss::MissingRoot)),
                        want,
                        "{}, {:?} on {:?}",
                        what,
                        path,
                        String::from_utf8_lossy(&bytes)
                    );
                }
                for (what, got, want) in [
                    ("find_in", Record::find_in(json, &reads, i), sonic),
                    (
                        "planned sonic",
                        json.find_planned_on::<simd::Sonic>(reads.plan(), i),
                        sonic,
                    ),
                    (
                        "planned portable",
                        json.find_planned_on::<portable::Serde>(reads.plan(), i),
                        serde,
                    ),
                ] {
                    prop_assert_eq!(
                        got,
                        want,
                        "{}, {:?} on {:?}",
                        what,
                        path,
                        String::from_utf8_lossy(&bytes)
                    );
                }
            }
            let ask = order.iter().map(|o| o % slots.len()).chain(0..slots.len());
            for (n, k) in ask.enumerate() {
                let path = &paths[k];
                let want = json.find_filtered::<simd::Sonic, _>(path);
                let alone = (n ^ k) & 1 == 1;
                let got = if alone {
                    stage.at_alone(slots[k])
                } else {
                    stage.at(slots[k])
                };
                prop_assert_eq!(
                    got,
                    want,
                    "stage {}, {:?} on {:?}",
                    if alone { "at_alone" } else { "at" },
                    path,
                    String::from_utf8_lossy(&bytes)
                );
            }
        }

        /// A set of the record's paths widened with absent root keys to 8, 65,
        /// 129 or 513 paths fills each slot with what `find` gives it alone.
        #[test]
        fn a_wide_fill_gives_what_find_gives_for_each_path(
            (bytes, mut paths, _, _) in case(),
            width in prop::sample::select(vec![8_usize, 65, 129, 513]),
        ) {
            for i in 0..width.saturating_sub(paths.len()) {
                paths.push(vec![format!("zz_absent_{i}")]);
            }
            let json = Json::new(&bytes);
            let mut builder = Reads::builder();
            let slots: Vec<_> = paths.iter().map(|p| builder.path(p)).collect();
            let reads = builder.build();
            let mut frame = vec![None; reads.len()];
            let mut stage = reads.stage(json, &mut frame);
            stage.fill();
            for (path, slot) in paths.iter().zip(&slots) {
                prop_assert_eq!(
                    stage.at(*slot),
                    json.find(path),
                    "{:?} of {} on {:?}",
                    path,
                    width,
                    String::from_utf8_lossy(&bytes)
                );
            }
        }
    }

    /// The same, for raw XML: the corpus's XML records under the same
    /// mutations, with XML's own snippets inserted and its own nesting.
    #[cfg(feature = "xml")]
    mod xml {
        use std::sync::LazyLock;

        use proptest::prelude::*;

        use super::{Op, apply, op};
        use crate::sub::record::record::{Reads, Record, Walk, Xml};
        use crate::sub::record::xml::paths::prolog;

        /// The corpus's XML records short enough to mutate by the thousand.
        static CORPUS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
            let mut records = Vec::new();
            grippo_testkit::corpus::for_each_record_of(&["xml", "xml-lines"], |r| {
                if r.bytes.len() <= 4096 {
                    records.push(r.bytes.to_vec());
                }
            });
            // Small records a pass reads whole.
            for seed in [
                &b"<r/>"[..],
                b"<r><a>1</a></r>",
                br#"<r a="1"><b n="x">2</b><b>3</b></r>"#,
                b"<r><a><b>1</b></a><c/></r>",
            ] {
                records.push(seed.to_vec());
            }
            records
        });

        /// What an XML mutation puts in a record.
        const SNIPPETS: &[&[u8]] = &[
            b"<",
            b">",
            b"/>",
            b"</x>",
            b"</Data>",
            b"<a>",
            b"<a/>",
            b"<Data Name=\"x\">1</Data>",
            b"&amp;",
            b"&bogus;",
            b"&#0;",
            b"&#x1;",
            b"&",
            b"\"",
            b"'",
            b"=",
            b" a=\"1\"",
            b" a=1",
            b"<!--",
            b"-->",
            b"<!-- c -->",
            b"<![CDATA[",
            b"]]>",
            b"<![CDATA[x]]>",
            b"<?pi x?>",
            b"<?xml version=\"1.0\"?>",
            b"<!DOCTYPE x>",
            b"\xff",
            b"\xc3",
            b"\xef\xbb\xbf",
            b" ",
            b"\n",
            b"\r",
            b"\t",
            b"\x00",
            b"xmlns:e=\"urn:e\"",
            b"e:",
            b":",
            b"text",
        ];

        /// `op` on an XML record: a snippet is an XML one, depth is unclosed
        /// elements opened inside the root element, and a deep member is a
        /// chain of `zz` elements first or last in the root.
        fn apply_xml(mut bytes: Vec<u8>, op: &Op) -> Vec<u8> {
            let snippet = |k: usize| SNIPPETS[k % SNIPPETS.len()].iter().copied();
            // Just past the root's start tag.
            let inside = |bytes: &[u8]| {
                prolog(bytes)
                    .ok()
                    .and_then(|lt| memchr::memchr(b'>', &bytes[lt..]).map(|i| lt + i + 1))
                    .unwrap_or(0)
            };
            let chain = |n: usize| {
                let mut member = b"<zz>".repeat(n);
                member.push(b'1');
                member.extend(b"</zz>".repeat(n));
                member
            };
            match *op {
                Op::Insert(at, k) => {
                    let at = at % (bytes.len() + 1);
                    bytes.splice(at..at, snippet(k));
                }
                Op::Append(k) => bytes.extend(snippet(k)),
                Op::Late(at, k) => {
                    let half = bytes.len() / 2;
                    let at = half + at % (bytes.len() - half + 1);
                    bytes.splice(at..at, snippet(k));
                }
                Op::Deep(n) => {
                    let at = inside(&bytes);
                    bytes.splice(at..at, b"<d>".repeat(n));
                }
                Op::NestFirst(n) => {
                    let at = inside(&bytes);
                    bytes.splice(at..at, chain(n));
                }
                Op::NestLast(n) => {
                    let at = memchr::memmem::rfind(&bytes, b"</").unwrap_or(bytes.len());
                    bytes.splice(at..at, chain(n));
                }
                _ => return apply(bytes, op),
            }
            bytes
        }

        /// Paths of the record `base`: every element and attribute a walk
        /// reaches, each element by index and by an attribute's value, one
        /// step past each, and paths that read nothing or can't be spelled.
        fn paths_of(base: &[u8]) -> Vec<Vec<String>> {
            let mut paths: Vec<Vec<String>> = vec![
                Vec::new(),
                vec!["no_such".to_owned()],
                vec!["@x".to_owned()],
                vec!["e:Event".to_owned()],
            ];
            let xml = Xml::new(base);
            let mut above: Vec<String> = Vec::new();
            let mut found: Vec<Vec<String>> = Vec::new();
            let walked = xml.walk(|node| {
                let Some(key) = node.key.as_deref() else {
                    return;
                };
                if key.starts_with('#') {
                    return;
                }
                above.truncate(node.depth);
                let mut path = above.clone();
                path.push(key.to_owned());
                if let Some(name) = key.strip_prefix('@')
                    && let Some(element) = above.last()
                    && let Ok(value) = xml.text(node.at)
                    && !value.contains('"')
                {
                    let mut by_value = above.clone();
                    by_value.pop();
                    by_value.push(format!("{element}[@{name}=\"{value}\"]"));
                    found.push(by_value);
                } else if !key.starts_with('@') {
                    above.push(key.to_owned());
                }
                found.push(path);
            });
            if walked.is_err() {
                return paths;
            }
            // Into a chain of `zz` elements a nesting op puts in the root.
            if let Some(root) = found.first().and_then(|p| p.first()) {
                for depth in [1, 2, 3, 119, 120, 139, 140] {
                    let mut chain = vec![root.clone()];
                    chain.extend(std::iter::repeat_n("zz".to_owned(), depth));
                    paths.push(chain);
                }
            }
            for path in found {
                let last = path.last().cloned().unwrap_or_default();
                if !last.starts_with('@') {
                    let mut second = path.clone();
                    second.pop();
                    second.push(format!("{last}[1]"));
                    paths.push(second);
                    let mut below = path.clone();
                    below.push("x".to_owned());
                    paths.push(below);
                    let mut after = path.clone();
                    after.push("@x".to_owned());
                    after.push("y".to_owned());
                    paths.push(after);
                }
                paths.push(path);
            }
            paths
        }

        /// A mutated record and a set of paths of the record it came from,
        /// with a frame length and a call order.
        fn case() -> impl Strategy<Value = (Vec<u8>, Vec<Vec<String>>, usize, Vec<usize>)> {
            (
                0..CORPUS.len(),
                prop::collection::vec(op(), 0..4),
                prop::collection::vec(any::<usize>(), 1..12),
                0usize..8,
                prop::collection::vec(any::<usize>(), 0..8),
                prop_oneof![3 => Just(false), 1 => Just(true)],
            )
                .prop_map(|(at, ops, picks, frame, order, every)| {
                    let base = &CORPUS[at];
                    let bytes = ops.iter().fold(base.clone(), apply_xml);
                    let pool = paths_of(base);
                    let paths = if every {
                        pool
                    } else {
                        picks.iter().map(|p| pool[p % pool.len()].clone()).collect()
                    };
                    (bytes, paths, frame, order)
                })
        }

        proptest! {
            /// The batched read, a stage's `at` in any order and any frame,
            /// and a filled stage give what `find` gives for each path alone.
            #[test]
            fn every_read_gives_what_find_gives_for_the_path_alone(
                (bytes, paths, frame_len, order) in case()
            ) {
                let xml = Xml::new(&bytes);
                let mut builder = Reads::builder();
                let slots: Vec<_> = paths.iter().map(|p| builder.path(p)).collect();
                let reads = builder.build();
                let mut batch = vec![None; reads.len()];
                Record::find_all(xml, &reads, |i, found| {
                    assert!(batch[i].is_none(), "slot {i} given twice");
                    batch[i] = Some(found);
                });
                for (path, slot) in paths.iter().zip(&slots) {
                    prop_assert_eq!(
                        batch[slot.index()],
                        Some(xml.find(path)),
                        "batch, {:?} on {:?}",
                        path,
                        String::from_utf8_lossy(&bytes)
                    );
                }
                let mut frame = vec![None; frame_len];
                let mut stage = reads.stage(xml, &mut frame);
                let mut ask: Vec<usize> = order.iter().map(|o| o % slots.len()).collect();
                ask.extend(0..slots.len());
                for k in ask {
                    prop_assert_eq!(
                        stage.at(slots[k]),
                        xml.find(&paths[k]),
                        "stage at, {:?} on {:?}",
                        &paths[k],
                        String::from_utf8_lossy(&bytes)
                    );
                }
                let mut frame = vec![None; frame_len];
                let mut stage = reads.stage(xml, &mut frame);
                stage.fill();
                for (path, slot) in paths.iter().zip(&slots) {
                    prop_assert_eq!(
                        stage.at(*slot),
                        xml.find(path),
                        "stage after fill, {:?} on {:?}",
                        path,
                        String::from_utf8_lossy(&bytes)
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod decode_tests {
    use std::borrow::Cow;

    use proptest::prelude::*;

    use super::{Json, Miss, PlainLiteral, Record, Walk, WalkBufs};
    use crate::sub::record::number::NumberReading;

    /// The decoded text of `raw`, `None` where it's malformed.
    fn ours(raw: &str) -> Option<String> {
        super::text(raw).ok().map(Cow::into_owned)
    }

    /// Every escaped string in the JSON corpora decodes as `serde_json` decodes it.
    #[test]
    fn escaped_corpus_strings_decode_as_serde_json_does() {
        let mut checked = 0;
        grippo_testkit::corpus::for_each_record_of(&["json", "ndjson", "json-suite"], |record| {
            let bytes = record.bytes;
            let mut at = 0;
            while let Some(i) = memchr::memchr(b'"', &bytes[at..]) {
                let start = at + i;
                let Ok((end, escaped)) = crate::sub::core::path::string_end(bytes, start + 1)
                else {
                    break;
                };
                at = end + 1;
                let Ok(raw) = std::str::from_utf8(&bytes[start..=end]) else {
                    continue;
                };
                if escaped {
                    let want = serde_json::from_str::<String>(raw).ok();
                    assert_eq!(ours(raw), want, "{raw}");
                    checked += 1;
                }
            }
        });
        assert!(checked > 100, "{checked} escaped strings in the corpora");
    }

    proptest! {
        #[test]
        fn any_string_decodes_back(s in any::<String>()) {
            let raw = serde_json::to_string(&s).unwrap();
            prop_assert_eq!(ours(&raw), Some(s));
        }

        /// Text with or without an escape, and with a raw control byte put in
        /// at a random place half the time, reads as `serde_json` reads it.
        #[test]
        fn text_decodes_as_serde_json_does(
            inner in r#"(\\(["\\/bfnrtq]|u[0-9a-fA-FdD]{0,4})|[^"\\])*"#,
            control in prop::option::of(0u8..0x20),
            place in any::<prop::sample::Index>(),
        ) {
            let mut inner = inner;
            if let Some(byte) = control {
                let at: Vec<usize> = inner.char_indices().map(|(i, _)| i).chain([inner.len()]).collect();
                inner.insert(at[place.index(at.len())], char::from(byte));
            }
            let raw = format!("\"{inner}\"");
            prop_assert_eq!(ours(&raw), serde_json::from_str::<String>(&raw).ok());
        }
    }

    /// A string with no closing quote is malformed, with or without an escape.
    #[test]
    fn an_unclosed_string_is_malformed() {
        for raw in ["\"", "\"abc", "\"a\u{1}", "\"\\na", "\"\\n\u{1}", "\"\\\""] {
            assert_eq!(ours(raw), None, "{raw:?}");
            assert!(serde_json::from_str::<String>(raw).is_err(), "{raw:?}");
        }
    }

    /// `JSONTestSuite`'s strings that hold a raw control byte and no escape are
    /// refused as a document, in a walk and as the text of the string.
    #[test]
    fn a_raw_control_byte_in_a_suite_string_is_malformed() {
        for name in [
            "n_string_unescaped_tab",
            "n_string_unescaped_ctrl_char",
            "n_string_unescaped_newline",
        ] {
            let path = format!("test_parsing/{name}.json");
            let bytes = grippo_testkit::corpus::file_bytes("jsontestsuite", &path);
            assert!(serde_json::from_slice::<serde_json::Value>(&bytes).is_err());
            assert!(!Json::is_valid(&bytes), "{name}");
            assert_eq!(
                Json::new(&bytes).walk(|_| {}),
                Err(Miss::Malformed),
                "{name}"
            );
            let from = bytes.iter().position(|&b| b == b'"').unwrap();
            let to = bytes.iter().rposition(|&b| b == b'"').unwrap();
            assert_refused(std::str::from_utf8(&bytes[from..=to]).unwrap());
        }
    }

    /// Every read that hands out or checks a string's text refuses `raw`.
    fn assert_refused(raw: &str) {
        let json = Json::new(raw.as_bytes());
        let lit = PlainLiteral::new("xy").unwrap();
        let on = raw.escape_debug();
        assert_eq!(super::text(raw).err(), Some(Miss::Malformed), "text {on}");
        assert_eq!(
            super::scalar(raw, NumberReading::Cel).err(),
            Some(Miss::Malformed),
            "scalar {on}"
        );
        assert_eq!(
            json.text(raw).err(),
            Some(Miss::Malformed),
            "Record::text {on}"
        );
        assert_eq!(
            json.value(raw).err(),
            Some(Miss::Malformed),
            "Record::value {on}"
        );
        assert_eq!(json.plain_str(raw), None, "plain_str {on}");
        assert_eq!(json.is_plain_str(raw, &lit), None, "is_plain_str {on}");
    }

    /// A raw control byte in a value or a key is `Malformed` to every read of
    /// the record, with an escape before it, after it or none in the string.
    #[test]
    fn a_raw_control_byte_is_malformed_with_or_without_an_escape() {
        let mut strings: Vec<String> = [
            "x\u{1}y",
            "x\ty",
            "x\ny",
            "\u{0}",
            "x\u{1f}",
            "\u{1}\\n",
            "\\nx\u{1f}y",
            "\\u00e9\t",
            "a\\\"\u{1}b\\\\",
            "\u{e9}\u{1}",
        ]
        .map(String::from)
        .into();
        // A control byte at each place in strings that run past one word, so a
        // word and the bytes left after the last word are both read.
        for len in 1..=26 {
            for at in 0..len {
                let mut s = "a".repeat(len);
                s.replace_range(at..=at, "\u{1}");
                strings.push(s);
            }
        }
        for text in &strings {
            let value = format!("\"{text}\"");
            let record = format!("{{\"a\":{value}}}");
            let key = format!("{{{value}:1}}");
            for (record, is_value) in [(&key, false), (&record, true)] {
                let on = record.escape_debug();
                let json = Json::new(record.as_bytes());
                assert!(!Json::is_valid(record.as_bytes()), "is_valid {on}");
                assert_eq!(json.walk(|_| {}), Err(Miss::Malformed), "walk {on}");
                let mut bufs = WalkBufs::default();
                let once = json.walk_once_in(&mut bufs, |_| {});
                assert_eq!(once, Err(Miss::Malformed), "walk_once_in {on}");
                assert!(serde_json::from_str::<serde_json::Value>(record).is_err());
                if is_value {
                    assert_refused(&value);
                    let read = json.find(&["a"]).and_then(|at| json.text(at));
                    assert_eq!(read.err(), Some(Miss::Malformed), "find, text {on}");
                } else {
                    let keys = super::object_keys(record);
                    assert_eq!(keys.err(), Some(Miss::Malformed), "object_keys {on}");
                }
            }
        }
    }

    /// What a string may hold stays readable: a delete, an escaped control
    /// byte, and every byte from the space up.
    #[test]
    fn text_with_no_raw_control_byte_reads_as_serde_json_does() {
        let all: String = (0x20u8..0x7f)
            .filter(|b| !matches!(b, b'"' | b'\\'))
            .map(char::from)
            .collect();
        for inner in [
            "x\u{7f}y",
            "x\\u0001y",
            "x\\u001fy\\n",
            "\u{e9}\u{1f600}",
            "",
            &all,
        ] {
            let raw = format!("\"{inner}\"");
            let want = serde_json::from_str::<String>(&raw).ok();
            assert!(want.is_some(), "{inner}");
            assert_eq!(ours(&raw), want, "{inner}");
            if !inner.contains('\\') {
                assert_eq!(Json::new(raw.as_bytes()).plain_str(&raw), Some(inner));
            }
        }
    }
}
