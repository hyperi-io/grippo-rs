// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/stream.rs
// Purpose:   A record written as JSON in one pass over its names, where they arrive grouped
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`write()`] writes a record's JSON straight from its flat names, with no tree. A parser writes
//! names in document order, so the names that share a prefix are next to each other, and the
//! writer checks that as it goes: it keeps the objects the previous name left open, closes those
//! the next name isn't under, and opens the rest. A record that needs more than that is left to
//! the [`NameTree`](super::tree::NameTree) writer, which writes the same bytes and raises the
//! errors. [`Why`] names each reason it gives up.
//!
//! A key an object already holds that isn't its last member means the names aren't grouped. A
//! key equal to the last member is a list: a second value, or an element after a repeat mark,
//! puts a `[` where the first one started. A value that names are then written below takes
//! `{"#text":` there. Both are one `insert` in `out`.
//!
//! What it writes around the values depends on the names alone, so the text for a list of names
//! seen twice is kept with the record's buffers as [`Written`], and a record that holds the list
//! again writes that text and its own values.
//!
//! The scratch is kept on the thread between writes, so a record of a shape the thread has seen
//! allocates nothing, past a float the parser wrote as a number.

use std::cell::Cell;
use std::fmt::NumBuffer;
use std::mem::DropGuard;
use std::ops::Range;

use crate::sub::core::lease::{recycle, settle};
use crate::sub::core::number::is_plain_int;
use crate::sub::core::path::same_bytes;
use crate::sub::core::siblings::{Names, Wide, bit};
use crate::sub::kernel::kernel::json::{quote_key, quote_utf8};
use crate::sub::kernel::kernel::quoted::text;
use crate::sub::parser::parse::fields::within;
use crate::sub::record::number::{Number, NumberReading};
use crate::sub::record::parse::{Fields, Hint};
use crate::sub::record::record::name_lists::{Known, NameList};

use super::{MAX_NESTING, TEXT_KEY, json, value, write_value};

/// The entries the thread's kept buffers shrink to once writes narrow.
const RETAINED_ENTRIES: usize = 2048;

const TEXT: &[u8] = TEXT_KEY.as_bytes();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// A name has a part the writer doesn't read: a `[` that isn't a quoted key, or a quoted key
    /// that holds an escape or a control character.
    Name,
    /// An object is given a key it already holds, other than its last member.
    Revisit,
    /// A closed object's key is written again with no repeat mark between.
    Reopen,
    /// A repeat mark the writer can't place, or one that mixes a list of values with a list of
    /// elements.
    Mark,
    /// A value and names below it that don't make one `#text`: the value twice, or a `#text` key.
    Text,
    /// The nesting may pass the limit, which the tree writer counts exactly.
    Deep,
    /// A value that isn't UTF-8, or a `Hint::Json` value that isn't JSON.
    Value,
}

type Step = Result<(), Why>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    Nothing,
    Leaf,
    Object,
}

/// How an object's last member is a list.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Listed {
    No,
    /// Values written under the same name with no mark between.
    Values,
    /// Elements, each started by a repeat mark.
    Elements,
}

/// One open object.
#[derive(Clone, Copy)]
struct Level {
    /// Where its path ends in the previous name, which is also the start of its first key's
    /// separator.
    end: usize,
    /// Where its keys start in `seen`.
    first: u32,
    names: Names,
    last: Last,
    listed: Listed,
    /// Where the last member's value starts in `out`.
    value: usize,
    /// Whether the object holds the `#text` of its own path, which no other `#text` key may join.
    text: bool,
}

impl Level {
    const fn new(end: usize, first: u32) -> Self {
        Self {
            end,
            first,
            names: Names::EMPTY,
            last: Last::Nothing,
            listed: Listed::No,
            value: 0,
            text: false,
        }
    }
}

#[derive(Default)]
struct Stream<'f> {
    /// The objects the previous name left open, the root first.
    open: Vec<Level>,
    /// The keys of every open object, a run each, in the order they were written.
    seen: Vec<&'f [u8]>,
    wide: Wide,
    /// The previous field's name, which a repeat mark cuts to the name it repeats.
    prev: &'f [u8],
    /// A repeat mark closed an element, so the next member of that key is the next element.
    again: bool,
    /// Each value's span in `out` and the deepest it can sit, where `keep` asks for them.
    values: Vec<(Range<usize>, usize)>,
    keep: bool,
}

/// How a list of names is written, whatever its values are: the text around them, and for each
/// where the text before it ends and the deepest it can sit.
#[derive(Default)]
pub(crate) struct Written {
    pub(super) text: String,
    values: Vec<(usize, usize)>,
    by_tree: Option<Why>,
}

thread_local! {
    /// The last write's buffers, for the next write on this thread.
    static SPARE: Cell<Option<Stream<'static>>> = const { Cell::new(None) };
}

impl Stream<'_> {
    fn take() -> Self {
        let spare = SPARE
            .try_with(Cell::take)
            .ok()
            .flatten()
            .unwrap_or_default();
        Self {
            open: spare.open,
            seen: recycle(spare.seen),
            wide: spare.wide,
            prev: b"",
            again: false,
            values: spare.values,
            keep: false,
        }
    }

    /// Gives the buffers back to the thread, as [`settle`] leaves them.
    fn give(mut self) {
        settle(&mut self.open, RETAINED_ENTRIES);
        settle(&mut self.seen, RETAINED_ENTRIES);
        settle(&mut self.values, RETAINED_ENTRIES);
        self.wide.settle(RETAINED_ENTRIES);
        let spare = Stream {
            open: self.open,
            seen: recycle(self.seen),
            wide: self.wide,
            prev: b"",
            again: false,
            values: self.values,
            keep: false,
        };
        // During thread teardown the buffers are dropped instead.
        let _ = SPARE.try_with(|cell| cell.set(Some(spare)));
    }
}

#[cfg(test)]
pub(super) fn spare_room() -> usize {
    SPARE.with(|cell| {
        let s = cell.take().unwrap_or_default();
        let room = s.open.capacity().max(s.seen.capacity());
        cell.set(Some(s));
        room
    })
}

/// Appends the record to `out` as JSON, or says why it needs the tree writer, with `out` as it
/// was.
pub(super) fn write(fields: &Fields<'_>, reading: NumberReading, out: &mut String) -> Step {
    let start = out.len();
    let mut guard = DropGuard::new(out, |out| out.truncate(start));
    let (list, written) = fields.name_list();
    let wrote = written.with(|mut lists| {
        let keep = match lists.as_mut().map(|lists| lists.look(list)) {
            Some(Known::Kept(written)) => {
                return written.write(fields, reading, &mut guard);
            }
            Some(Known::Again) => true,
            Some(Known::New) | None => false,
        };
        let mut stream = Stream::take();
        stream.keep = keep;
        let wrote = stream.run(fields, list, reading, &mut guard);
        // A value that can't be written says nothing of the names.
        if let Some(lists) = lists.filter(|_| keep && wrote != Err(Why::Value)) {
            lists.keep(list, |written| {
                written.by_tree = wrote.err();
                if wrote.is_ok() {
                    written.fill(&stream.values, start, &guard);
                }
            });
        }
        stream.give();
        wrote
    });
    if wrote.is_ok() {
        DropGuard::dismiss(guard);
    }
    wrote
}

impl Written {
    fn fill(&mut self, values: &[(Range<usize>, usize)], mut from: usize, out: &str) {
        self.text.clear();
        self.values.clear();
        let inside: usize = values.iter().map(|(value, _)| value.len()).sum();
        self.text.reserve(out.len() - from - inside);
        self.values.reserve(values.len());
        for (value, outer) in values {
            self.text.push_str(&out[from..value.start]);
            self.values.push((self.text.len(), *outer));
            from = value.end;
        }
        self.text.push_str(&out[from..]);
    }

    fn write(&self, fields: &Fields<'_>, reading: NumberReading, out: &mut String) -> Step {
        if let Some(why) = self.by_tree {
            return Err(why);
        }
        let mut from = 0;
        for (i, &(end, outer)) in self.values.iter().enumerate() {
            out.push_str(&self.text[from..end]);
            write_leaf(fields, i, outer, reading, out)?;
            from = end;
        }
        out.push_str(&self.text[from..]);
        Ok(())
    }
}

impl<'f> Stream<'f> {
    fn run(
        &mut self,
        fields: &'f Fields<'_>,
        list: NameList<'f>,
        reading: NumberReading,
        out: &mut String,
    ) -> Step {
        self.open.clear();
        self.seen.clear();
        self.values.clear();
        self.open.push(Level::new(0, 0));
        out.push('{');
        let mut repeats = fields.repeats();
        let mut next = repeats.next();
        let mut start = 0;
        for (i, &end) in list.ends.iter().enumerate() {
            let name = list.names.as_bytes().get(start..end).ok_or(Why::Name)?;
            start = end;
            while let Some((at, repeated, under)) = next
                && at <= i
            {
                next = repeats.next();
                if (under && at == i)
                    || fields.name_at(i).is_some_and(|name| within(name, repeated))
                {
                    self.repeat(repeated, i == 0, out)?;
                }
            }
            self.field(fields, i, name, reading, out)?;
            self.prev = name;
        }
        if self.again {
            return Err(Why::Mark);
        }
        while self.open.len() > 1 {
            self.close_top(out);
        }
        self.close_object(out);
        Ok(())
    }

    /// Closes the innermost object, which isn't the root.
    fn close_top(&mut self, out: &mut String) {
        self.close_object(out);
        let Some(level) = self.open.pop() else {
            return;
        };
        self.seen.truncate(level.first as usize);
        self.wide.close(level.names);
    }

    /// Writes the end of the innermost object, and of the list its last member is.
    fn close_object(&self, out: &mut String) {
        if self.open.last().is_some_and(|l| l.listed != Listed::No) {
            out.push(']');
        }
        out.push('}');
    }

    /// A repeat mark for the name `repeated`: the previous name runs through it, so the objects at
    /// and below it close and the next member of its key starts the next element.
    fn repeat(&mut self, repeated: &'f str, first: bool, out: &mut String) -> Step {
        if first {
            // Nothing is written yet, so the tree has no such name and takes no element.
            return Ok(());
        }
        let r = repeated.len();
        if r == 0 || self.again || !self.prev.starts_with(repeated.as_bytes()) {
            return Err(Why::Mark);
        }
        let mut exact = self.prev.len() == r;
        while self.open.len() > 1 && self.open.last().is_some_and(|l| l.end >= r) {
            exact |= self.open.last().is_some_and(|l| l.end == r);
            self.close_top(out);
        }
        if !exact {
            return Err(Why::Mark);
        }
        self.prev = repeated.as_bytes();
        self.again = true;
        Ok(())
    }

    fn field(
        &mut self,
        fields: &'f Fields<'_>,
        i: usize,
        name: &'f [u8],
        reading: NumberReading,
        out: &mut String,
    ) -> Step {
        let mut at = 0;
        while self.open.len() > 1 {
            let end = self.open.last().map_or(0, |l| l.end);
            let same = self
                .prev
                .get(..end)
                .zip(name.get(..end))
                .is_some_and(|(p, n)| same_bytes(p, n));
            // A quoted part after a `.` is the next key, with no empty key between.
            let quoted = || name[end] == b'[' && end > 0 && name[end - 1] != b'.';
            if same && name.len() > end && (name[end] == b'.' || quoted()) {
                at = end + usize::from(name[end] == b'.');
                break;
            }
            if same && name.len() == end {
                return self.member(TEXT, Member::Text(i), fields, reading, out);
            }
            self.close_top(out);
        }
        loop {
            let (key, end) = next_key(name, at).ok_or(Why::Name)?;
            if end == name.len() {
                return self.member(key, Member::Value(i), fields, reading, out);
            }
            self.member(key, Member::Object(end), fields, reading, out)?;
            at = end + usize::from(name[end] == b'.');
        }
    }

    fn member(
        &mut self,
        key: &'f [u8],
        member: Member,
        fields: &'f Fields<'_>,
        reading: NumberReading,
        out: &mut String,
    ) -> Step {
        let top = self.open.len() - 1;
        let new = !self.again && self.open[top].names.add_new(bit(key));
        let held = if new {
            self.seen.push(key);
            Held::New
        } else {
            match self.file(top, key) {
                None if !self.again => Held::New,
                at => self.held(top, at, key, member, out)?,
            }
        };
        let level = &mut self.open[top];
        match held {
            Held::New => {
                if level.listed != Listed::No {
                    level.listed = Listed::No;
                    out.push(']');
                }
                if !quote_key(out, level.last != Last::Nothing, key) {
                    return Err(Why::Name);
                }
                level.value = out.len();
            }
            Held::Listed => out.push(','),
            Held::Opened => return Ok(()),
        }
        match member {
            Member::Value(i) | Member::Text(i) => {
                level.last = Last::Leaf;
                level.text |= matches!(member, Member::Text(_));
                // The deepest a value in this object can sit: an object counts for two where it
                // may turn out to be an element of a list, and the value may become the `#text`
                // of one.
                let (start, outer) = (out.len(), 2 * top + 3);
                write_leaf(fields, i, outer, reading, out)?;
                if self.keep {
                    self.values.push((start..out.len(), outer));
                }
                Ok(())
            }
            Member::Object(end) => {
                level.last = Last::Object;
                out.push('{');
                self.open_object(end)
            }
        }
    }

    fn open_object(&mut self, end: usize) -> Step {
        if 2 * self.open.len() + 4 > MAX_NESTING {
            return Err(Why::Deep);
        }
        self.open.push(Level::new(end, self.seen_len()));
        Ok(())
    }

    /// Where `member` goes when object `top` holds `key` as key `at`, or a repeat mark came before.
    #[inline(never)]
    fn held(
        &mut self,
        top: usize,
        at: Option<u32>,
        key: &'f [u8],
        member: Member,
        out: &mut String,
    ) -> Result<Held, Why> {
        let again = std::mem::take(&mut self.again);
        let level = self.open[top];
        let is_text = matches!(member, Member::Text(_));
        if is_text || at.is_none_or(|at| at + 1 != self.seen_len()) {
            return Err(if again {
                Why::Mark
            } else if is_text || key == TEXT {
                Why::Text
            } else {
                Why::Revisit
            });
        }
        if level.text && key == TEXT {
            return Err(Why::Text);
        }
        match (level.last, member, again) {
            // A value after a value, or an element after either: a list.
            (Last::Leaf, Member::Value(_), _) | (_, _, true) => {
                self.list(top, again, out)?;
                Ok(Held::Listed)
            }
            // A value, then names below it: its object, the value under `#text`.
            (Last::Leaf, _, false) => {
                if level.listed != Listed::No {
                    return Err(Why::Text);
                }
                self.insert(level.value, "{\"#text\":", out);
                self.open[top].last = Last::Object;
                self.open_object(member.end())?;
                self.file(top + 1, TEXT);
                let inner = &mut self.open[top + 1];
                inner.last = Last::Leaf;
                inner.value = level.value + 9;
                inner.text = true;
                Ok(Held::Opened)
            }
            (Last::Object | Last::Nothing, _, false) => Err(Why::Reopen),
        }
    }

    /// Makes the last member of object `top` a list, if it isn't one, by writing a `[` where its
    /// first value starts. `elements` says whether this value follows a repeat mark, and a list
    /// takes only values of the kind it started with.
    fn list(&mut self, top: usize, elements: bool, out: &mut String) -> Step {
        let level = self.open[top];
        let kind = if elements {
            Listed::Elements
        } else {
            Listed::Values
        };
        if level.listed == Listed::No {
            self.insert(level.value, "[", out);
            self.open[top].listed = kind;
        } else if level.listed != kind {
            return Err(Why::Mark);
        }
        Ok(())
    }

    fn insert(&mut self, at: usize, text: &str, out: &mut String) {
        out.insert_str(at, text);
        for (value, _) in self.values.iter_mut().rev() {
            if value.start < at {
                break;
            }
            *value = value.start + text.len()..value.end + text.len();
        }
    }

    fn seen_len(&self) -> u32 {
        u32::try_from(self.seen.len()).unwrap_or(u32::MAX)
    }

    /// The key of object `top` that is `key`, or `None` after filing it as the next.
    #[inline(never)]
    fn file(&mut self, top: usize, key: &'f [u8]) -> Option<u32> {
        let (at, seen) = (self.seen_len(), &self.seen);
        let level = &mut self.open[top];
        let children = level.first..at;
        let name_of = |c: u32| seen[c as usize];
        let found = level
            .names
            .find_or_add(key, at, &mut self.wide, children, name_of);
        if found.is_none() {
            self.seen.push(key);
        }
        found
    }
}

enum Held {
    /// A key of its own.
    New,
    /// The last member's key again: the next value of its list.
    Listed,
    /// The last member's key, its value moved into the object just opened there.
    Opened,
}

#[derive(Clone, Copy)]
enum Member {
    Value(usize),
    /// Field `i`'s value, the name being the object's own path: its `#text`.
    Text(usize),
    /// An object whose path ends at this offset of the name.
    Object(usize),
}

impl Member {
    /// Where the object's path ends, `0` for a value.
    const fn end(self) -> usize {
        match self {
            Self::Object(end) => end,
            Self::Value(_) | Self::Text(_) => 0,
        }
    }
}

/// The key that starts at `at` in `name`, and where it ends: a quoted `["..."]` holding no escape,
/// or the text up to the next `.` or quoted part. `None` where the name needs the tree's reading.
fn next_key(name: &[u8], at: usize) -> Option<(&[u8], usize)> {
    if name.get(at) == Some(&b'[') {
        return quoted_key(name, at);
    }
    let j = separator(name, at);
    if name.get(j) == Some(&b'[') {
        quoted_key(name, j)?;
    }
    Some((name.get(at..j)?, j))
}

/// Where the first `.` or `[` at or after `from` in `bytes` is, or the end of `bytes`. Words of 8
/// bytes are tested for both, as `memchr` does, since a call to it costs more than a key is long.
fn separator(bytes: &[u8], from: usize) -> usize {
    const ONES: u64 = u64::from_le_bytes([1; 8]);
    const HIGH: u64 = u64::from_le_bytes([0x80; 8]);
    let find = |w: u64| {
        let (dot, bracket) = (w ^ (ONES * u64::from(b'.')), w ^ (ONES * u64::from(b'[')));
        // The high bit of the first byte that equals either is set. A later byte's may be
        // set too and is never read.
        let hit = (dot.wrapping_sub(ONES) & !dot | bracket.wrapping_sub(ONES) & !bracket) & HIGH;
        (hit != 0).then_some((hit.trailing_zeros() / 8) as usize)
    };
    let mut at = from;
    while let Some(word) = bytes.get(at..).and_then(<[u8]>::first_chunk) {
        if let Some(i) = find(u64::from_le_bytes(*word)) {
            return at + i;
        }
        at += 8;
    }
    let left = bytes.get(at..).unwrap_or_default();
    let found = match bytes.last_chunk() {
        _ if left.is_empty() => None,
        // The bytes left, at the bottom of a word whose other bytes are 0.
        Some(word) => find(u64::from_le_bytes(*word) >> (64 - 8 * left.len())),
        None => left.iter().position(|&c| c == b'.' || c == b'['),
    };
    found.map_or(bytes.len(), |i| at + i)
}

/// The key of the `["..."]` that starts at `at`, which must hold no escape and be followed by the
/// end of the name, a `.` or another `[`, and the offset just past its `]`.
fn quoted_key(b: &[u8], at: usize) -> Option<(&[u8], usize)> {
    if b.get(at + 1) != Some(&b'"') {
        return None;
    }
    let inner = at + 2;
    // A key is shorter than the vector scan's setup.
    let stop = |&c: &u8| c == b'"' || c == b'\\' || c < 0x20;
    let close = inner + b.get(inner..)?.iter().position(stop)?;
    if b[close] != b'"' || b.get(close + 1) != Some(&b']') {
        return None;
    }
    let end = close + 2;
    matches!(b.get(end), None | Some(b'.' | b'['))
        .then(|| b.get(inner..close).map(|key| (key, end)))?
}

/// Appends field `i`'s value, as the tree writer writes it. `outer` is the deepest it can sit.
fn write_leaf(
    fields: &Fields<'_>,
    i: usize,
    outer: usize,
    reading: NumberReading,
    out: &mut String,
) -> Step {
    let slow = |out: &mut String| {
        let v = value(fields, i).map_err(|_| Why::Value)?;
        write_value(v, outer, Some(reading), out).map_err(|_| Why::Value)
    };
    let hint = fields.hint_at(i).ok_or(Why::Value)?;
    let bytes = fields.bytes_at(i).ok_or(Why::Value)?;
    if !matches!(hint, Hint::Int | Hint::Float | Hint::Bool | Hint::Json) {
        return if quote_utf8(out, bytes) {
            Ok(())
        } else {
            Err(Why::Value)
        };
    }
    match fields.number_at(i) {
        Some(Number::Int(n)) => out.push_str(n.format_into(&mut NumBuffer::new())),
        Some(Number::UInt(n)) => out.push_str(n.format_into(&mut NumBuffer::new())),
        Some(_) => return slow(out),
        None => match hint {
            Hint::Int if is_plain_int(bytes) => out.push_str(text(bytes).ok_or(Why::Value)?),
            Hint::Float if reading == NumberReading::Exact => {
                match text(bytes).filter(|t| json::is_number(t)) {
                    Some(t) => out.push_str(t),
                    None => return slow(out),
                }
            }
            Hint::Bool if bytes == b"true" => out.push_str("true"),
            Hint::Bool if bytes == b"false" => out.push_str("false"),
            _ => return slow(out),
        },
    }
    Ok(())
}
