// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/fields.rs
// Purpose:   The parsed-field record: one name buffer, value spans, one arena
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Fields`] keeps every field in a few flat arrays, one entry a field in
//! write order: the full names back to back in one `String`, and each value as
//! a span of the input, of an arena of bytes the parser rewrote, or of a borrow
//! kept whole. [`FieldBuffers`] holds the arrays between records, so a worker
//! that opens and closes the same buffers allocates nothing once they've grown.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;
use std::hash::{BuildHasher as _, BuildHasherDefault, Hasher};
use std::ops::Range;
use std::str::Utf8Error;

use super::sink::{FieldSink, PrefixStack, Scope, SinkMark};
use super::{FieldValue, Hint};
use crate::sub::core::lease::{Lease, recycle};
use crate::sub::parser::number::{Number, NumberText};
#[cfg(feature = "record")]
use crate::sub::record::record::{
    fields::stream::Written,
    name_lists::{Carried, NameList},
};

/// The room the first field takes for the names and the values, so a record
/// of up to this many fields grows no buffer.
const FIRST_FIELDS: usize = 16;
/// The room the first field takes for the names, in bytes.
const FIRST_NAMES: usize = 256;
/// The room the first value copied takes in the arena, in bytes.
const FIRST_ARENA: usize = 256;
/// The dead bytes a record holds before it compacts, on top of one dead byte
/// a live one: a fixed floor and a little a field, so a compaction's pass over
/// every field is paid for by the bytes that died since the last one.
const DEAD_FLOOR: usize = 256;
const DEAD_A_FIELD: usize = 8;
/// What one far borrow costs the record: its entry in the far list.
const FAR_BYTES: usize = size_of::<&[u8]>();

/// Where a value's bytes are, in the low bits of its `home` byte.
const IN_INPUT: u8 = 0;
const IN_ARENA: u8 = 1;
const IN_FAR: u8 = 2;
const WHERE: u8 = 0b11;
/// The value was written by [`FieldSink::number`], and its `Number` is kept.
const NATIVE: u8 = 0b100;
/// The parser lent the value, wherever it's kept now.
const LENT: u8 = 0b1000;

/// Where one value is kept.
#[derive(Debug, Clone, Copy)]
struct Slot {
    /// The start in its home. A borrow kept whole is its index in `far`.
    start: usize,
    len: usize,
    /// Which home, and whether the value is native or lent.
    home: u8,
    hint: Hint,
}

/// Where each repeated element starts, in write order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Repeats {
    marks: Vec<Mark>,
    /// Names copied for marks whose field may not be in their element.
    names: String,
    /// The length of `names` after the last copy a rename made, which any mark
    /// may read, so a rollback cuts no lower.
    names_floor: usize,
    /// The fields a one-step copy brought with the marks before them. An
    /// element among those that holds none of them gets no later field.
    closed: usize,
}

/// A repeated element: the field it starts at and its name's length. The
/// name is copied to `names` from `copy`, or is the start of field `at`'s
/// own name when `copy` is [`IN_FIELD`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mark {
    at: usize,
    len: usize,
    copy: usize,
}

const IN_FIELD: usize = usize::MAX;

impl Repeats {
    /// How many marks it holds and the bytes of their names.
    #[cfg(feature = "record")]
    pub(crate) const fn size(&self) -> usize {
        self.marks.len() + self.names.len()
    }

    /// Becomes `other`, or empty, in the buffers it has.
    #[cfg(feature = "record")]
    pub(crate) fn copy(&mut self, other: Option<&Self>) {
        self.clear();
        if let Some(other) = other {
            self.marks.extend_from_slice(&other.marks);
            self.names.push_str(&other.names);
            self.names_floor = other.names_floor;
            self.closed = other.closed;
        }
    }

    fn clear(&mut self) {
        self.marks.clear();
        self.names.clear();
        self.names_floor = 0;
        self.closed = 0;
    }

    /// The copied name of mark `m`, `None` for one read from its field.
    fn copied(&self, m: Mark) -> Option<&str> {
        (m.copy != IN_FIELD).then(|| &self.names[m.copy..m.copy + m.len])
    }

    /// Drops the copied marks at field `at` whose name is `name` or below
    /// it: each element held no field.
    fn drop_empty(&mut self, at: usize, name: &str) {
        while let Some(&m) = self.marks.last()
            && m.at == at
            && self.copied(m).is_some_and(|copied| within(copied, name))
        {
            self.marks.pop();
        }
    }

    /// Starts an element of `name` before field `at`, with the name copied.
    fn push(&mut self, at: usize, name: &str) {
        self.drop_empty(at, name);
        let copy = self.names.len();
        self.names.push_str(name);
        self.marks.push(Mark {
            at,
            len: name.len(),
            copy,
        });
    }

    /// Starts an element of `name` before field `at`, a field in it.
    fn push_filled(&mut self, at: usize, name: &str) {
        if self.marks.last().is_some_and(|m| m.at == at) {
            self.drop_empty(at, name);
        }
        self.marks.push(Mark {
            at,
            len: name.len(),
            copy: IN_FIELD,
        });
    }

    /// Drops each mark written at `position` or after, which counts the fields
    /// and marks before it, and the names only they read.
    fn truncate(&mut self, position: usize) {
        while let Some(m) = self.marks.last()
            && m.at + self.marks.len() > position
        {
            if m.copy != IN_FIELD {
                self.names.truncate(m.copy.max(self.names_floor));
            }
            self.marks.pop();
        }
        if self.marks.is_empty() {
            self.clear();
        }
    }
}

/// Whether the field name `field` is `name` or a name below it.
pub(crate) fn within(field: &str, name: &str) -> bool {
    // A name sliced from the field's own start is its prefix without a compare.
    let rest = if field.as_ptr() == name.as_ptr() {
        field.get(name.len()..)
    } else {
        field.strip_prefix(name)
    };
    rest.is_some_and(|rest| rest.is_empty() || crate::sub::parser::path::below(rest).is_some())
}

/// Where each name above `name` ends, then where `name` ends: each `.` and
/// each quoted part a key starts at, as [`within`] reads them.
fn ends(name: &str) -> impl Iterator<Item = usize> + '_ {
    memchr::memchr2_iter(b'.', b'[', name.as_bytes())
        .filter(|&end| {
            let rest = &name[end..];
            #[cfg(test)]
            REPEAT_WORK.with(|work| {
                let read = if rest.starts_with('.') {
                    1
                } else {
                    rest.find("\"]").map_or(rest.len(), |j| j + 2)
                };
                work.set(work.get() + read);
            });
            crate::sub::parser::path::below(rest).is_some()
        })
        .chain([name.len()])
}

/// A name's key, which stands for the name: its hash under a seed drawn for
/// each walk, and its length.
type Key = (u64, usize);

/// Hashes a [`Key`] as its hash half, which is already a seeded hash.
#[derive(Default)]
struct KeyHash(u64);

impl Hasher for KeyHash {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }

    fn write_u64(&mut self, hash: u64) {
        self.0 = hash;
    }

    fn write_usize(&mut self, _len: usize) {}
}

/// The most names [`Waiting::below`] keeps room for once nothing waits.
const KEPT_BELOW: usize = 64;

type Keyed<V> = hashbrown::HashMap<Key, V, BuildHasherDefault<KeyHash>>;

/// The repeat marks waiting for a field in their element. A name is known by
/// its [`Key`], and a name's prefixes are hashed as one pass over its bytes
/// reaches each, so finding every name above a field costs its length once.
#[derive(Default)]
struct Waiting {
    seed: ahash::RandomState,
    /// The mark each name waits on.
    open: Keyed<usize>,
    /// The marks waiting below each name, each with its own name's key.
    below: Keyed<Vec<(usize, Key)>>,
    /// The keys of a name's prefixes, kept between calls.
    keys: Vec<Key>,
    /// No open name is longer, so a prefix past it can't settle a mark.
    longest: usize,
}

impl Waiting {
    fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// Calls `each` with the key of every prefix `ends` gives of `name`, up to
    /// `limit` bytes.
    fn prefixes(seed: &ahash::RandomState, name: &str, limit: usize, mut each: impl FnMut(Key)) {
        let mut hash = seed.build_hasher();
        let mut from = 0;
        for end in ends(name).take_while(|&end| end <= limit) {
            hash.write(&name.as_bytes()[from..end]);
            #[cfg(test)]
            REPEAT_WORK.with(|work| work.set(work.get() + end - from));
            from = end;
            each((hash.finish(), end));
        }
    }

    /// Mark `k` of `name` waits. It ends the element of each mark waiting on
    /// `name` or a name below it.
    fn wait(&mut self, name: &str, k: usize) {
        Self::prefixes(&self.seed, name, usize::MAX, |prefix| {
            self.keys.push(prefix);
        });
        let Some(key) = self.keys.pop() else {
            return;
        };
        self.longest = self.longest.max(name.len());
        self.open.insert(key, k);
        for (j, of) in self.below.remove(&key).unwrap_or_default() {
            if self.open.get(&of) == Some(&j) {
                self.open.remove(&of);
            }
        }
        for prefix in self.keys.drain(..) {
            self.below.entry(prefix).or_default().push((k, key));
        }
    }

    /// Calls `found` with each mark waiting on a name `field` is under, which
    /// stops waiting.
    fn settle(&mut self, field: &str, mut found: impl FnMut(usize)) {
        Self::prefixes(&self.seed, field, self.longest, |prefix| {
            if let Some(k) = self.open.remove(&prefix) {
                found(k);
            }
        });
        if self.open.is_empty() {
            #[cfg(test)]
            REPEAT_WORK.with(|work| work.set(work.get() + self.below.capacity()));
            // A clear passes over the whole table, so one long name's table is not kept.
            if self.below.capacity() > KEPT_BELOW {
                self.below = Keyed::default();
            }
            self.below.clear();
            self.longest = 0;
        }
    }
}

/// The buffers of a [`Fields`], held between records.
///
/// [`FieldBuffers::open`] lends them to a record over an input, and
/// [`Fields::close`] hands them back cleared, their capacity kept.
#[derive(Debug, Default, Clone)]
pub struct FieldBuffers {
    /// Every full name, back to back.
    names: String,
    /// Where each name ends in `names`, apart from the values so a scan of
    /// the names reads nothing else.
    name_end: Vec<usize>,
    values: Vec<Slot>,
    /// Bytes a parser rewrote, copied or wrote as a number, and values set
    /// after the parse.
    arena: Vec<u8>,
    /// The arena's length after the last [`Fields::set`]. A rollback cuts the
    /// arena no lower, since a set value can sit past a later field's bytes.
    arena_floor: usize,
    /// Arena bytes no field reads any more.
    dead: usize,
    /// Far entries no field reads any more.
    dead_far: usize,
    /// Each native value's `Number`, by field, in write order.
    numbers: Vec<(usize, Number)>,
    /// Each [`FieldSink::repeat`] that still starts an element, boxed so a
    /// format that never repeats doesn't move it with the buffers.
    repeats: Option<Box<Repeats>>,
    prefixes: PrefixStack,
    /// The far list's allocation while no record holds it.
    far: Vec<&'static [u8]>,
    /// How the JSON writer wrote the lists of names it saw last.
    #[cfg(feature = "record")]
    written: Carried<Written>,
}

impl FieldBuffers {
    /// Empty buffers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A record over `input`. A value that lies inside `input` is kept as a
    /// span of it, so a parse of `input` copies none of its values.
    #[must_use]
    pub fn open(mut self, input: &[u8]) -> Fields<'_> {
        let far = recycle(std::mem::take(&mut self.far));
        Fields {
            input,
            text: None,
            far,
            b: self,
        }
    }

    /// [`FieldBuffers::open`] over text, so a read of a value that lies inside
    /// it is a `str` with no UTF-8 check.
    #[must_use]
    pub fn open_str(self, input: &str) -> Fields<'_> {
        let mut fields = self.open(input.as_bytes());
        fields.text = Some(input);
        fields
    }

    fn clear(&mut self) {
        self.names.clear();
        self.name_end.clear();
        self.values.clear();
        self.arena.clear();
        self.arena_floor = 0;
        self.dead = 0;
        self.dead_far = 0;
        self.numbers.clear();
        if let Some(repeats) = &mut self.repeats {
            repeats.clear();
        }
        self.prefixes.clear();
        #[cfg(feature = "record")]
        self.written.next_record();
    }

    /// Counts the bytes or far entry of a value no field reads any more.
    const fn drop_value(&mut self, v: Slot) {
        match v.home & WHERE {
            IN_ARENA => self.dead += v.len,
            IN_FAR => self.dead_far += 1,
            _ => {}
        }
    }
}

/// The fields a parser chain wrote, in write order, each under its full name.
///
/// A value is kept where it lies: a span of the input the record was opened
/// over, bytes copied into one arena, or a borrow kept as it is when it lies
/// outside the input. [`Fields::new`] declares no input, so it keeps every
/// borrow as it is.
#[derive(Clone, Default)]
pub struct Fields<'a> {
    input: &'a [u8],
    /// The input, when the record was opened over text.
    text: Option<&'a str>,
    far: Vec<&'a [u8]>,
    b: FieldBuffers,
}

impl<'a> Fields<'a> {
    /// An empty record over no input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The buffers back, cleared, their capacity kept.
    #[must_use]
    pub fn close(mut self) -> FieldBuffers {
        self.b.clear();
        self.b.far = recycle(self.far);
        self.b
    }

    /// Drop every field and prefix, keeping the buffers.
    pub fn clear(&mut self) {
        self.b.clear();
        self.far.clear();
    }

    /// Number of fields written.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.b.name_end.len()
    }

    /// `true` when nothing was written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.b.name_end.is_empty()
    }

    /// The full name of field `i`, `None` past the end.
    #[must_use]
    pub fn name_at(&self, i: usize) -> Option<&str> {
        let end = *self.b.name_end.get(i)?;
        self.b.names.get(self.name_start(i)..end)
    }

    /// The bytes of field `i`, `None` past the end.
    #[must_use]
    pub fn bytes_at(&self, i: usize) -> Option<&[u8]> {
        self.b.values.get(i).map(|&v| self.slot_bytes(v))
    }

    /// The hint of field `i`, `None` past the end.
    #[must_use]
    pub fn hint_at(&self, i: usize) -> Option<Hint> {
        self.b.values.get(i).map(|v| v.hint)
    }

    /// Field `i`'s value, borrowed from this `Fields` and no longer, `None`
    /// past the end. Every value reads this way, lent or copied, and
    /// [`Fields::lent_at`] says which.
    #[must_use]
    pub fn value_at(&self, i: usize) -> Option<FieldValue<'_>> {
        let v = *self.b.values.get(i)?;
        Some(FieldValue::borrowed(self.slot_bytes(v), v.hint))
    }

    /// The number a parser wrote to field `i` through [`FieldSink::number`],
    /// `None` for a value written as text.
    #[must_use]
    pub fn number_at(&self, i: usize) -> Option<Number> {
        if self.b.values.get(i)?.home & NATIVE == 0 {
            return None;
        }
        let at = self.b.numbers.binary_search_by_key(&i, |(f, _)| *f).ok()?;
        Some(self.b.numbers[at].1)
    }

    /// How many [`FieldSink::repeat`]s still start an element.
    #[cfg(test)]
    pub(crate) fn repeat_count(&self) -> usize {
        self.b.repeats.as_ref().map_or(0, |r| r.marks.len())
    }

    /// Each repeat in write order: the field its element starts at, the name it
    /// repeats, and whether the element holds a field. See [`Fields::starts`].
    #[cfg(test)]
    pub(crate) fn repeat_starts(&self) -> Vec<(usize, &str, bool)> {
        let Some(repeats) = self.b.repeats.as_deref() else {
            return Vec::new();
        };
        let mut starts = Vec::new();
        self.starts(repeats, 0, |_| true, &mut starts);
        let mut all: Vec<(usize, &str, bool)> = (0..starts.len())
            .filter_map(|k| {
                let (_, name) = self.mark_of(repeats, k)?;
                Some((starts[k].0, name, starts[k].1))
            })
            .collect();
        all.sort_by_key(|&(at, ..)| at);
        all
    }

    /// Each repeat in write order: the field its element starts at and the
    /// name it repeats.
    pub(crate) fn repeats(&self) -> RepeatStarts<'_, 'a> {
        RepeatStarts {
            fields: self,
            repeats: self.b.repeats.as_deref(),
            k: 0,
            moved: None,
        }
    }

    /// Mark `k` of `repeats`, its name read from field `at` unless copied.
    fn mark_of<'s>(&'s self, repeats: &'s Repeats, k: usize) -> Option<(usize, &'s str)> {
        let m = *repeats.marks.get(k)?;
        let name = match repeats.copied(m) {
            Some(copied) => copied,
            None => self.name_at(m.at)?.get(..m.len)?,
        };
        Some((m.at, name))
    }

    /// Copies the name of each mark that reads it from field `i`, before that
    /// field is renamed.
    fn copy_repeat_names(&mut self, i: usize) {
        if self.b.repeats.is_none() || i >= self.len() {
            return;
        }
        let start = self.name_start(i);
        let Some(repeats) = self.b.repeats.as_deref_mut() else {
            return;
        };
        let from = repeats.marks.partition_point(|m| m.at < i);
        for m in repeats.marks[from..].iter_mut().take_while(|m| m.at == i) {
            if m.copy == IN_FIELD {
                m.copy = repeats.names.len();
                repeats.names.push_str(&self.b.names[start..start + m.len]);
                repeats.names_floor = repeats.names.len();
            }
        }
    }

    /// Field `i`'s bytes as text, `None` past the end. A span of an input
    /// opened with [`FieldBuffers::open_str`] isn't checked again.
    ///
    /// # Errors
    ///
    /// The bytes aren't UTF-8.
    pub fn text_at(&self, i: usize) -> Option<Result<&str, Utf8Error>> {
        let v = *self.b.values.get(i)?;
        if v.home & WHERE == IN_INPUT
            && let Some(text) = self.text
            && let Some(text) = text.get(v.start..v.start + v.len)
        {
            return Some(Ok(text));
        }
        Some(std::str::from_utf8(self.slot_bytes(v)))
    }

    /// Whether the parser lent field `i`'s value, a span of the input or
    /// another borrow, rather than handing over bytes it made. This is where
    /// the value came from, so it stays `true` after [`Fields::into_owned`]
    /// copies the value into the arena. `false` past the end and after
    /// [`Fields::set`].
    #[must_use]
    pub fn lent_at(&self, i: usize) -> bool {
        self.b.values.get(i).is_some_and(|v| v.home & LENT != 0)
    }

    /// Where field `i`'s value lies in the input, `None` when it lies elsewhere.
    #[must_use]
    pub fn span_at(&self, i: usize) -> Option<Range<usize>> {
        let v = self.b.values.get(i)?;
        // An empty borrow can share its address with the input a record never had.
        let inside = v.home & WHERE == IN_INPUT && !self.input.is_empty();
        inside.then_some(v.start..v.start + v.len)
    }

    /// The first value written under `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<FieldValue<'_>> {
        let i = self.named(name).next()?;
        self.value_at(i)
    }

    /// Every value written under `name`, in write order.
    pub fn get_all<'s>(&'s self, name: &'s str) -> impl Iterator<Item = FieldValue<'s>> {
        self.named(name).filter_map(|i| self.value_at(i))
    }

    /// The positions of the fields written under `name`, the names compared
    /// as bytes and by length first.
    fn named<'s>(&'s self, name: &'s str) -> impl Iterator<Item = usize> + 's {
        let names = self.b.names.as_bytes();
        let want = name.as_bytes();
        let mut start = 0;
        self.b
            .name_end
            .iter()
            .enumerate()
            .filter_map(move |(i, &end)| {
                let at = start;
                start = end;
                (end - at == want.len() && names.get(at..end) == Some(want)).then_some(i)
            })
    }

    /// Every full name, in write order.
    pub fn names(&self) -> impl ExactSizeIterator<Item = &str> {
        let mut start = 0;
        self.b.name_end.iter().map(move |&end| {
            let name = self.b.names.get(start..end).unwrap_or_default();
            start = end;
            name
        })
    }

    /// A copy whose buffers held two records before.
    #[cfg(all(test, feature = "record"))]
    pub(crate) fn reused(&self) -> Self {
        let mut copy = self.clone();
        copy.b.written.next_record();
        copy.b.written.next_record();
        copy
    }

    /// The names as one list, and how the JSON writer wrote the lists it saw last.
    #[cfg(feature = "record")]
    pub(crate) fn name_list(&self) -> (NameList<'_>, &Carried<Written>) {
        let list = NameList {
            names: &self.b.names,
            ends: &self.b.name_end,
            repeats: self.b.repeats.as_deref().filter(|r| !r.marks.is_empty()),
        };
        (list, &self.b.written)
    }

    /// Every field in write order, by full name.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&str, FieldValue<'_>)> {
        Iter {
            fields: self,
            at: 0,
            name_start: 0,
        }
    }

    fn slot_bytes(&self, v: Slot) -> &[u8] {
        match v.home & WHERE {
            IN_ARENA => self.b.arena.get(v.start..v.start + v.len),
            _ => self.lent_slot(v),
        }
        .unwrap_or_default()
    }

    /// Write every field into `out` under its full name, in write order: a
    /// value that lies in the input or a borrow kept as it is as a borrow, a native
    /// value as its number, and any other through [`FieldSink::field_copy`].
    /// A lent value that [`Fields::into_owned`] copied is no longer a borrow,
    /// so it goes through `field_copy` too, whatever [`Fields::lent_at`] says.
    /// Each [`FieldSink::repeat`] goes before the first field of its element.
    ///
    /// A [`Fields`] that holds nothing takes the record in one step through
    /// [`FieldSink::copy_record`], and any other sink gets it field by field.
    pub fn write_to<S: FieldSink<'a> + ?Sized>(&self, out: &mut S) {
        if out.copy_record(self) {
            return;
        }
        // Each element's start, in write order.
        let mut next = self.repeats().peekable();
        for i in 0..self.len() {
            let (Some(name), Some(hint)) = (self.name_at(i), self.hint_at(i)) else {
                continue;
            };
            while let Some((at, repeated, under)) = next.next_if(|&(at, ..)| at <= i) {
                if (under && at == i) || within(name, repeated) {
                    out.push_prefix(repeated);
                    out.repeat_filled();
                    out.pop_prefix();
                }
            }
            if let Some(number) = self.number_at(i) {
                out.number(name, number);
            } else if let Some(bytes) = self.lent(i) {
                out.field(name, FieldValue::borrowed(bytes, hint));
            } else {
                out.field_copy(name, self.bytes_at(i).unwrap_or_default(), hint);
            }
        }
    }

    /// Set field `i`'s value to a copy of `bytes`. Does nothing past the end.
    pub fn set(&mut self, i: usize, bytes: &[u8], hint: Hint) {
        if i >= self.len() {
            return;
        }
        let old = self.b.values[i];
        self.b.drop_value(old);
        let start = self.b.arena.len();
        self.b.arena.extend_from_slice(bytes);
        self.b.arena_floor = self.b.arena.len();
        self.b.values[i] = Slot {
            start,
            len: bytes.len(),
            home: IN_ARENA,
            hint,
        };
        self.compact_if_dead();
    }

    /// Rename field `i`. Does nothing past the end. A name of the same length
    /// is written in place, and any other moves every name after it, so
    /// renaming many fields is [`Fields::rename_each`]'s job.
    pub fn rename(&mut self, i: usize, name: &str) {
        let Some(&end) = self.b.name_end.get(i) else {
            return;
        };
        self.copy_repeat_names(i);
        let start = self.name_start(i);
        #[cfg(test)]
        let trailing = self.b.names.len() - end;
        self.b.names.replace_range(start..end, name);
        #[cfg(test)]
        NAME_WORK.with(|work| work.set(work.get() + name.len()));
        if end - start == name.len() {
            return;
        }
        #[cfg(test)]
        NAME_WORK.with(|work| work.set(work.get() + trailing));
        let new_end = start + name.len();
        for later in &mut self.b.name_end[i..] {
            *later = *later - end + new_end;
        }
    }

    /// Rename each field `rename` gives a name, in one pass over the names.
    /// `rename` sees each field's position and name in write order.
    pub fn rename_each<N: AsRef<str>>(&mut self, mut rename: impl FnMut(usize, &str) -> Option<N>) {
        let (mut renamed, mut new) = (Lease::take(&RENAMED), Lease::take(&NEW_NAMES));
        let mut moves = false;
        for (i, name) in self.names().enumerate() {
            if let Some(to) = rename(i, name) {
                let to = to.as_ref();
                moves |= to.len() != name.len();
                new.push_str(to);
                renamed.push((i, new.len()));
            }
        }
        if !moves {
            let mut from = 0;
            for &(i, to) in &*renamed {
                self.rename(i, &new[from..to]);
                from = to;
            }
            return;
        }
        for &(i, _) in &*renamed {
            self.copy_repeat_names(i);
        }
        let old = std::mem::take(&mut self.b.names);
        let mut names = String::with_capacity(old.len() + new.len());
        let mut renamed = renamed.iter().peekable();
        let (mut start, mut from) = (0, 0);
        for (i, end) in self.b.name_end.iter_mut().enumerate() {
            match renamed.next_if(|(at, _)| *at == i) {
                Some(&(_, to)) => {
                    names.push_str(&new[from..to]);
                    from = to;
                }
                None => names.push_str(old.get(start..*end).unwrap_or_default()),
            }
            start = *end;
            *end = names.len();
        }
        #[cfg(test)]
        NAME_WORK.with(|work| work.set(work.get() + names.len()));
        self.b.names = names;
    }

    /// Keep only the fields `keep` accepts, in write order.
    pub fn retain(&mut self, mut keep: impl FnMut(&str, FieldValue<'_>) -> bool) {
        let mut kept = Lease::take(&KEPT);
        kept.extend(self.iter().map(|(name, value)| keep(name, value)));
        if kept.iter().all(|&k| k) {
            return;
        }
        self.retain_repeats(&kept);
        let mut names = std::mem::take(&mut self.b.names).into_bytes();
        let (mut to, mut name_to, mut from_name) = (0, 0, 0);
        let mut numbers = 0;
        let mut n = 0;
        for (i, &keep) in kept.iter().enumerate() {
            let end = self.b.name_end[i];
            if keep {
                names.copy_within(from_name..end, name_to);
                name_to += end - from_name;
                self.b.name_end[to] = name_to;
                self.b.values[to] = self.b.values[i];
                while let Some(&(f, number)) = self.b.numbers.get(n)
                    && f <= i
                {
                    if f == i {
                        self.b.numbers[numbers] = (to, number);
                        numbers += 1;
                    }
                    n += 1;
                }
                to += 1;
            } else {
                let v = self.b.values[i];
                self.b.drop_value(v);
            }
            from_name = end;
        }
        names.truncate(name_to);
        self.b.names = String::from_utf8(names)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        self.b.name_end.truncate(to);
        self.b.values.truncate(to);
        self.b.numbers.truncate(numbers);
        self.compact_if_dead();
    }

    /// Moves each repeat to the first field its element keeps, and drops one
    /// whose element keeps none. An element ends where the next element of its
    /// name or above it starts, and a field outside its name, such as one
    /// renamed, doesn't end it.
    fn retain_repeats(&mut self, kept: &[bool]) {
        let Some(mut old) = self.b.repeats.take_if(|r| !r.marks.is_empty()) else {
            return;
        };
        let before: Vec<usize> = kept
            .iter()
            .scan(0, |n, &k| {
                let at = *n;
                *n += usize::from(k);
                Some(at)
            })
            .collect();
        let mut new = Repeats::default();
        let mut starts = Vec::new();
        self.starts(&old, 0, |i| kept.get(i) == Some(&true), &mut starts);
        // A mark that waited past a later one's field starts after it, so the marks go in by start.
        let mut order: Vec<usize> = (0..starts.len()).filter(|&k| starts[k].1).collect();
        order.sort_by_key(|&k| starts[k].0);
        for k in order {
            let i = starts[k].0;
            let Some((_, name)) = self.mark_of(&old, k) else {
                continue;
            };
            // Field `i` is in the element, so its name still holds the element's.
            if old.marks[k].copy == IN_FIELD {
                new.push_filled(before[i], name);
            } else {
                new.push(before[i], name);
            }
        }
        *old = new;
        self.b.repeats = Some(old);
    }

    /// Whether mark `k` of `repeats`, with nothing waiting, holds its own
    /// field: the next mark starts past it and the field is under its name.
    /// `None` where its name can't be read.
    #[inline]
    fn holds<'s>(&'s self, repeats: &'s Repeats, k: usize) -> Option<(usize, &'s str, bool)> {
        let (m, after) = repeats.marks.get(k..)?.split_first()?;
        let alone = after.first().is_none_or(|next| next.at > m.at);
        if let Some(copied) = repeats.copied(*m) {
            let under = self.name_at(m.at).is_some_and(|f| within(f, copied));
            return Some((m.at, copied, alone && under));
        }
        let (start, end) = (self.name_start(m.at), *self.b.name_end.get(m.at)?);
        let cut = start + m.len;
        let name = self.b.names.get(start..cut).filter(|_| cut <= end)?;
        // A name ends the field or stops at a key's `.` or quoted part.
        let under = cut == end
            || match self.b.names.as_bytes()[cut] {
                b'.' => true,
                b'[' => self
                    .b
                    .names
                    .get(cut..end)
                    .and_then(crate::sub::parser::path::below)
                    .is_some(),
                _ => false,
            };
        Some((m.at, name, alone && under))
    }

    /// Appends to `starts`, for each mark of `repeats` from mark `first` in
    /// write order up to the first whose name can't be read: the field its
    /// element starts at, and whether the element holds a field `kept` keeps.
    /// That is the first such field under the name, from the mark to the next
    /// mark of the name or one above it, and the mark's own field where none
    /// is. No mark before `first` may still wait.
    ///
    /// One walk over the fields and marks. A mark not settled at its own field
    /// waits in [`Waiting`], and each later field settles the marks waiting on
    /// the names it's under, so the work is linear in the names' bytes.
    fn starts(
        &self,
        repeats: &Repeats,
        first: usize,
        kept: impl Fn(usize) -> bool,
        starts: &mut Vec<(usize, bool)>,
    ) {
        let marks = repeats.marks.get(first..).unwrap_or_default();
        let mut waiting: Option<Waiting> = None;
        let mut i = marks.first().map_or(0, |m| m.at);
        while i < self.len() {
            if i == repeats.closed {
                waiting = None;
            }
            while marks.get(starts.len()).is_some_and(|m| m.at <= i) {
                let k = first + starts.len();
                let Some((at, name, alone_held)) = self.holds(repeats, k) else {
                    return;
                };
                let held = alone_held && waiting.as_ref().is_none_or(Waiting::is_empty) && kept(i);
                starts.push((at, held));
                if !held {
                    waiting.get_or_insert_with(Waiting::default).wait(name, k);
                }
            }
            let Some(waits) = waiting.as_mut().filter(|w| !w.is_empty()) else {
                // Nothing waits, so no field before the next mark settles one.
                match marks.get(starts.len()) {
                    Some(next) => i = next.at,
                    None => break,
                }
                continue;
            };
            if let Some(field) = self.name_at(i).filter(|_| kept(i)) {
                waits.settle(field, |k| starts[k - first] = (i, true));
            }
            i += 1;
        }
        while let Some((at, _)) = self.mark_of(repeats, first + starts.len()) {
            starts.push((at, false));
        }
    }

    /// Compact once the dead bytes pass the live ones and the slack a record
    /// keeps, so the arena and far list stay under twice what the fields read,
    /// plus that slack.
    fn compact_if_dead(&mut self) {
        let held = self.b.arena.len() + self.far.len() * FAR_BYTES;
        let dead = self.b.dead + self.b.dead_far * FAR_BYTES;
        if dead > held - dead + DEAD_FLOOR + DEAD_A_FIELD * self.len() {
            self.compact();
        }
    }

    /// Copy every live arena value and far borrow into fresh buffers in field
    /// order, dropping the dead ones.
    fn compact(&mut self) {
        let mut arena = Vec::with_capacity(self.b.arena.len() - self.b.dead);
        let mut far = Vec::with_capacity(self.far.len() - self.b.dead_far);
        for v in &mut self.b.values {
            match v.home & WHERE {
                IN_ARENA => {
                    let start = arena.len();
                    let bytes = self.b.arena.get(v.start..v.start + v.len);
                    arena.extend_from_slice(bytes.unwrap_or_default());
                    v.start = start;
                }
                IN_FAR => {
                    let start = far.len();
                    far.push(self.far.get(v.start).copied().unwrap_or_default());
                    v.start = start;
                }
                _ => {}
            }
        }
        self.b.arena = arena;
        self.far = far;
        self.b.arena_floor = 0;
        self.b.dead = 0;
        self.b.dead_far = 0;
    }

    /// The same fields with every value in the arena, so they outlive the input.
    #[must_use]
    pub fn into_owned(mut self) -> Fields<'static> {
        let lent: usize = (0..self.len())
            .filter_map(|i| self.lent(i))
            .map(<[u8]>::len)
            .sum();
        self.b.arena.reserve(lent);
        for i in 0..self.len() {
            if let Some(bytes) = self.lent(i) {
                let start = self.b.arena.len();
                self.b.arena.extend_from_slice(bytes);
                let v = &mut self.b.values[i];
                v.start = start;
                v.home = (v.home & !WHERE) | IN_ARENA;
            }
        }
        self.b.arena_floor = self.b.arena.len();
        self.b.dead_far = 0;
        Fields {
            input: &[],
            text: None,
            far: recycle(self.far),
            b: self.b,
        }
    }

    /// Field `i`'s bytes when they're borrowed rather than in the arena.
    fn lent(&self, i: usize) -> Option<&'a [u8]> {
        self.lent_slot(*self.b.values.get(i)?)
    }

    /// The bytes `v` borrows, `None` for one in the arena.
    fn lent_slot(&self, v: Slot) -> Option<&'a [u8]> {
        match v.home & WHERE {
            IN_INPUT => self.input.get(v.start..v.start + v.len),
            IN_FAR => self.far.get(v.start).copied(),
            _ => None,
        }
    }

    /// Appends the names, values and repeats of `from` as
    /// [`Fields::write_to`] writes them field by field: a borrowed value stays
    /// a borrow, kept in the far list, and a value that lies in the arena stays
    /// there. Returns `false`, with nothing written, where this record already
    /// holds a field, a prefix, an input or a borrow, or `from` holds bytes no
    /// field reads, which that path leaves out.
    fn adopt(&mut self, from: &Self) -> bool {
        let empty = self.input.is_empty()
            && self.far.is_empty()
            && self.b.names.is_empty()
            && self.b.name_end.is_empty()
            && self.b.values.is_empty()
            && self.b.arena.is_empty()
            && self.b.numbers.is_empty()
            && self.b.dead == 0
            && self.b.dead_far == 0
            && self.b.prefixes.current().is_empty()
            && self
                .b
                .repeats
                .as_deref()
                .is_none_or(|r| r.marks.is_empty() && r.names.is_empty());
        // A copy written to since holds two sets of marks, and this record keeps where one closes.
        let two = from
            .b
            .repeats
            .as_deref()
            .is_some_and(|r| (1..from.len()).contains(&r.closed));
        if !empty || from.b.dead != 0 || two {
            return false;
        }
        let borrows = from
            .b
            .values
            .iter()
            .filter(|v| v.home & WHERE != IN_ARENA)
            .count();
        self.far.reserve(borrows);
        self.b.values.reserve(from.len());
        for &v in &from.b.values {
            let slot = if v.home & WHERE == IN_ARENA {
                Slot {
                    home: v.home & !LENT,
                    ..v
                }
            } else if let Some(bytes) = from.lent_slot(v) {
                self.far.push(bytes);
                Slot {
                    start: self.far.len() - 1,
                    home: (v.home & !WHERE) | IN_FAR,
                    ..v
                }
            } else {
                self.clear();
                return false;
            };
            self.b.values.push(slot);
        }
        let (b, src) = (&mut self.b, &from.b);
        b.names.push_str(&src.names);
        b.name_end.extend_from_slice(&src.name_end);
        b.numbers.extend_from_slice(&src.numbers);
        b.arena.extend_from_slice(&src.arena);
        b.arena_floor = src.arena_floor;
        if let Some(marks) = src.repeats.as_deref().filter(|r| !r.marks.is_empty()) {
            let to = b.repeats.get_or_insert_with(Box::default);
            let started = marks.marks.partition_point(|m| m.at < src.name_end.len());
            to.marks.extend_from_slice(&marks.marks[..started]);
            to.names.push_str(&marks.names);
            to.names_floor = marks.names_floor;
            to.closed = src.name_end.len();
        }
        true
    }

    #[cfg(feature = "format-csv")]
    pub(crate) const fn name_bytes(&self) -> usize {
        self.b.names.len()
    }

    fn name_start(&self, i: usize) -> usize {
        i.checked_sub(1)
            .and_then(|before| self.b.name_end.get(before))
            .copied()
            .unwrap_or_default()
    }

    /// Appends `name` under the current prefix to the names.
    fn push_name(&mut self, name: &str) {
        if self.b.name_end.capacity() == 0 {
            self.b.names.reserve(FIRST_NAMES);
            self.b.name_end.reserve(FIRST_FIELDS);
            self.b.values.reserve(FIRST_FIELDS);
        }
        self.b.prefixes.push_full(name, &mut self.b.names);
        self.b.name_end.push(self.b.names.len());
    }

    fn push_value(&mut self, start: usize, len: usize, home: u8, hint: Hint) {
        self.b.values.push(Slot {
            start,
            len,
            home,
            hint,
        });
    }

    fn push_arena(&mut self, bytes: &[u8], home: u8, hint: Hint) {
        self.push_arena_with(bytes.len(), home, hint, |arena| {
            arena.extend_from_slice(bytes);
        });
    }

    /// A value `fill` appends to the arena, in place.
    fn push_arena_with(
        &mut self,
        len_hint: usize,
        home: u8,
        hint: Hint,
        fill: impl FnOnce(&mut Vec<u8>),
    ) {
        if self.b.arena.capacity() == 0 {
            self.b.arena.reserve(FIRST_ARENA.max(len_hint));
        }
        let start = self.b.arena.len();
        fill(&mut self.b.arena);
        let len = self.b.arena.len().saturating_sub(start);
        self.push_value(start, len, home, hint);
    }

    /// A borrow inside the input is a span of it, and any other is kept as
    /// it is: a copy costs more to write than the borrow costs to read.
    fn push_borrowed(&mut self, bytes: &'a [u8], hint: Hint) {
        let len = bytes.len();
        // Two compares on the offset, which cost less than `subslice_range` here.
        let start = bytes
            .as_ptr()
            .addr()
            .wrapping_sub(self.input.as_ptr().addr());
        if start <= self.input.len() && len <= self.input.len() - start {
            self.push_value(start, len, IN_INPUT | LENT, hint);
        } else {
            if self.far.capacity() == 0 {
                self.far.reserve(FIRST_FIELDS);
            }
            self.push_value(self.far.len(), len, IN_FAR | LENT, hint);
            self.far.push(bytes);
        }
    }
}

impl<'a> FieldSink<'a> for Fields<'a> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.push_name(name);
        match value.bytes {
            Cow::Borrowed(bytes) => self.push_borrowed(bytes, value.hint),
            Cow::Owned(bytes) => self.push_arena(&bytes, IN_ARENA, value.hint),
        }
    }

    /// The number's text goes into the arena and the `Number` beside it, so a
    /// read of it as a number parses nothing.
    fn number(&mut self, name: &str, number: Number) {
        self.b.numbers.push((self.len(), number));
        self.push_name(name);
        let mut text = NumberText::new();
        self.push_arena(text.write(number), IN_ARENA | NATIVE, number.hint());
    }

    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        self.push_name(name);
        self.push_arena(bytes, IN_ARENA, hint);
    }

    /// `fill` appends straight to the arena, so the value is never a `Vec` of
    /// its own.
    fn field_with(
        &mut self,
        name: &str,
        hint: Hint,
        len_hint: usize,
        fill: &mut dyn FnMut(&mut Vec<u8>),
    ) {
        self.push_name(name);
        self.push_arena_with(len_hint, IN_ARENA, hint, fill);
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.b.prefixes.push(prefix);
    }

    fn pop_prefix(&mut self) {
        self.b.prefixes.pop();
    }

    fn push_scope(&mut self, name: &str, scope: Scope) {
        self.b.prefixes.push(name);
        match scope {
            Scope::First => {}
            Scope::Repeat => self.repeat(),
            Scope::Filled => self.repeat_filled(),
        }
        self.b.prefixes.dot();
    }

    fn pop_scope(&mut self) {
        self.b.prefixes.pop();
    }

    fn copy_record(&mut self, from: &Self) -> bool {
        self.adopt(from)
    }

    fn repeat(&mut self) {
        let (at, b) = (self.len(), &mut self.b);
        let repeats = b.repeats.get_or_insert_default();
        repeats.push(at, b.prefixes.current());
    }

    fn repeat_filled(&mut self) {
        let (at, b) = (self.len(), &mut self.b);
        let repeats = b.repeats.get_or_insert_default();
        repeats.push_filled(at, b.prefixes.current());
    }

    /// Kept only when `text` is the input the record was opened over.
    fn input_text(&mut self, text: &'a str) {
        if text.as_bytes().as_ptr_range() == self.input.as_ptr_range() {
            self.text = Some(text);
        }
    }

    /// The fields and the repeats written so far, so a repeat before the mark
    /// is told from one after it at the same field.
    fn mark(&self) -> SinkMark {
        let repeats = self.b.repeats.as_ref().map_or(0, |r| r.marks.len());
        SinkMark(self.len() + repeats)
    }

    fn rollback(&mut self, mark: SinkMark) {
        let mut keep = mark.0;
        if let Some(repeats) = &mut self.b.repeats {
            repeats.truncate(mark.0);
            keep -= repeats.marks.len();
            repeats.closed = repeats.closed.min(keep);
        }
        if keep >= self.len() {
            return;
        }
        // The dropped values' bytes from the lowest one up are cut, short of a
        // set value a kept field reads, and any left below are counted dead.
        let (mut arena_cut, mut arena_dropped) = (usize::MAX, 0);
        let (mut far_cut, mut far_dropped) = (usize::MAX, 0);
        for v in &self.b.values[keep..] {
            match v.home & WHERE {
                IN_ARENA => {
                    arena_cut = arena_cut.min(v.start);
                    arena_dropped += v.len;
                }
                IN_FAR => {
                    far_cut = far_cut.min(v.start);
                    far_dropped += 1;
                }
                _ => {}
            }
        }
        if arena_cut != usize::MAX {
            let held = self.b.arena.len();
            let cut = arena_cut.max(self.b.arena_floor).min(held);
            self.b.arena.truncate(cut);
            self.b.dead = (self.b.dead + arena_dropped).saturating_sub(held - cut);
            if self.b.dead == cut {
                self.b.arena.clear();
                self.b.arena_floor = 0;
                self.b.dead = 0;
            }
        }
        if far_cut != usize::MAX {
            let held = self.far.len();
            let cut = far_cut.min(held);
            self.far.truncate(cut);
            self.b.dead_far = (self.b.dead_far + far_dropped).saturating_sub(held - cut);
        }
        let names = self.name_start(keep);
        self.b.names.truncate(names);
        self.b.name_end.truncate(keep);
        self.b.values.truncate(keep);
        let numbers = self.b.numbers.partition_point(|&(f, _)| f < keep);
        self.b.numbers.truncate(numbers);
        self.compact_if_dead();
    }
}

/// [`Fields::iter`]: each name read where the one before it ended.
struct Iter<'s, 'a> {
    fields: &'s Fields<'a>,
    at: usize,
    name_start: usize,
}

impl<'s> Iterator for Iter<'s, '_> {
    type Item = (&'s str, FieldValue<'s>);

    fn next(&mut self) -> Option<Self::Item> {
        let b = &self.fields.b;
        let (&end, &v) = (b.name_end.get(self.at)?, b.values.get(self.at)?);
        let name = b.names.get(self.name_start..end).unwrap_or_default();
        self.at += 1;
        self.name_start = end;
        Some((
            name,
            FieldValue::borrowed(self.fields.slot_bytes(v), v.hint),
        ))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.fields.len().saturating_sub(self.at);
        (left, Some(left))
    }
}

impl ExactSizeIterator for Iter<'_, '_> {}

thread_local! {
    /// The starts [`RepeatStarts`] works out once a mark waits, kept for the
    /// thread's next record.
    static MOVED: Cell<Vec<(usize, bool)>> = const { Cell::new(Vec::new()) };
    /// The order [`RepeatStarts`] gives those starts in.
    static MOVED_ORDER: Cell<Vec<usize>> = const { Cell::new(Vec::new()) };
    /// Each field [`Fields::retain`] keeps.
    static KEPT: Cell<Vec<bool>> = const { Cell::new(Vec::new()) };
    /// Each field [`Fields::rename_each`] renames, and where its name ends in
    /// [`NEW_NAMES`].
    static RENAMED: Cell<Vec<(usize, usize)>> = const { Cell::new(Vec::new()) };
    /// The names [`Fields::rename_each`] gives, back to back.
    static NEW_NAMES: Cell<String> = const { Cell::new(String::new()) };
}

/// [`Fields::repeats`]: each mark read as the write reaches it while every
/// mark so far holds its own field, then from [`Fields::starts`] once one
/// doesn't, as no mark before it waits.
pub(crate) struct RepeatStarts<'s, 'a> {
    fields: &'s Fields<'a>,
    repeats: Option<&'s Repeats>,
    /// The next mark.
    k: usize,
    /// The marks from the first that didn't hold its field, by start.
    moved: Option<Moved>,
}

/// The marks [`RepeatStarts`] gives once one didn't hold its field.
struct Moved {
    /// That mark.
    first: usize,
    /// Each mark's start and whether its field is under its name, from `first`.
    starts: Lease<Vec<(usize, bool)>>,
    /// The marks by start, as offsets from `first`, and the next one to give.
    order: Lease<Vec<usize>>,
    next: usize,
}

impl<'s> Iterator for RepeatStarts<'s, '_> {
    /// The field the element starts at, the name it repeats, and whether that
    /// field is known to be under the name.
    type Item = (usize, &'s str, bool);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.moved.is_none() {
            let (at, name, held) = self.fields.holds(self.repeats?, self.k)?;
            self.k += 1;
            if held {
                return Some((at, name, true));
            }
        }
        self.moved()
    }
}

impl<'s> RepeatStarts<'s, '_> {
    /// The next mark by start once mark `self.k - 1` hasn't held its field.
    /// One that waited past a later mark's field comes after that mark.
    #[cold]
    #[inline(never)]
    fn moved(&mut self) -> Option<(usize, &'s str, bool)> {
        let repeats = self.repeats?;
        if self.moved.is_none() {
            let first = self.k - 1;
            let mut starts = Lease::take(&MOVED);
            self.fields.starts(repeats, first, |_| true, &mut starts);
            let mut order = Lease::take(&MOVED_ORDER);
            order.extend(0..starts.len());
            order.sort_by_key(|&j| starts[j].0);
            self.moved = Some(Moved {
                first,
                starts,
                order,
                next: 0,
            });
        }
        let moved = self.moved.as_mut()?;
        let j = *moved.order.get(moved.next)?;
        moved.next += 1;
        let (start, held) = moved.starts[j];
        let (_, name) = self.fields.mark_of(repeats, moved.first + j)?;
        Some((start, name, held))
    }
}

impl PartialEq for Fields<'_> {
    /// The same names, bytes and hints, in the same order, wherever the
    /// bytes are kept.
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for Fields<'_> {}

impl fmt::Debug for Fields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

#[cfg(test)]
thread_local! {
    /// Name bytes a rename wrote or moved on this thread, so a test can bound
    /// how renaming many fields grows.
    static NAME_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Name bytes hashed or read for a key's start while repeats wait, on this
    /// thread, so a test can bound how the work grows.
    pub(crate) static REPEAT_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) mod tests;
