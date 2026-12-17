// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/stream.rs
// Purpose:   A record written as JSON in one pass over its names, where they arrive grouped
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`write`] writes a record's JSON straight from its flat names, with no tree. A parser writes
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
//! The scratch is kept on the thread between writes, so a record of a shape the thread has seen
//! allocates nothing.

use std::cell::Cell;
use std::fmt::NumBuffer;
use std::mem::DropGuard;

use crate::sub::core::lease::settle;
use crate::sub::core::path::same_bytes;
use crate::sub::core::siblings::{Names, WIDE, Wide, bit};
use crate::sub::kernel::kernel::json::{quote_str, quote_utf8};
use crate::sub::kernel::kernel::quoted::text;
use crate::sub::parser::parse::fields::within;
use crate::sub::record::number::{Number, NumberReading};
use crate::sub::record::parse::{Fields, Hint};

use super::{MAX_NESTING, TEXT_KEY, json, value, write_value};

/// The entries the thread's kept buffers shrink to once writes narrow.
const RETAINED_ENTRIES: usize = 2048;

/// Why a record is left to the tree writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Why {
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

/// What an object's last member is.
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
    /// The bits of its keys, which say most keys are new with no compare, up to [`WIDE`] keys.
    bits: u64,
    /// Whether its keys are in `names` and the shared table, which they are from its [`WIDE`]th.
    wide: bool,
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
            bits: 0,
            wide: false,
            names: Names::EMPTY,
            last: Last::Nothing,
            listed: Listed::No,
            value: 0,
            text: false,
        }
    }
}

/// The writer's state and the buffers it keeps between records.
#[derive(Default)]
struct Stream<'f> {
    /// The objects the previous name left open, the root first.
    open: Vec<Level>,
    /// The keys of every open object, a run each, in the order they were written.
    seen: Vec<&'f str>,
    wide: Wide,
    /// The previous field's name, and how much of it is still a path: a repeat mark cuts it to
    /// the name it repeats.
    prev: &'f str,
    plen: usize,
    /// A repeat mark closed an element, so the next member of that key is the next element.
    again: bool,
}

thread_local! {
    /// The last write's buffers, for the next write on this thread.
    static SPARE: Cell<Option<Stream<'static>>> = const { Cell::new(None) };
}

/// An empty `Vec` of another borrow's lifetime on the same allocation.
#[allow(
    clippy::unnecessary_filter_map,
    reason = "the item's lifetime changes, which filter can't do"
)]
fn recycle<'b>(mut keys: Vec<&str>) -> Vec<&'b str> {
    keys.clear();
    // An empty source collects in place: the allocation moves across.
    keys.into_iter().filter_map(|_| None).collect()
}

impl Stream<'_> {
    /// The thread's buffers, or new ones.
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
            prev: "",
            plen: 0,
            again: false,
        }
    }

    /// Gives the buffers back to the thread, as [`settle`] leaves them.
    fn give(mut self) {
        settle(&mut self.open, RETAINED_ENTRIES);
        settle(&mut self.seen, RETAINED_ENTRIES);
        self.wide.settle(RETAINED_ENTRIES);
        let spare = Stream {
            open: self.open,
            seen: recycle(self.seen),
            wide: self.wide,
            prev: "",
            plen: 0,
            again: false,
        };
        // During thread teardown the buffers are dropped instead.
        let _ = SPARE.try_with(|cell| cell.set(Some(spare)));
    }
}

/// The room, in entries, of the thread's kept buffers.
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
    let mut stream = Stream::take();
    let mut guard = DropGuard::new(out, |out| out.truncate(start));
    let wrote = stream.run(fields, reading, &mut guard);
    if wrote.is_ok() {
        DropGuard::dismiss(guard);
    }
    stream.give();
    wrote
}

impl<'f> Stream<'f> {
    fn run(&mut self, fields: &'f Fields<'_>, reading: NumberReading, out: &mut String) -> Step {
        self.open.clear();
        self.seen.clear();
        self.open.push(Level::new(0, 0));
        out.push('{');
        let mut repeats = fields.repeats();
        let mut next = repeats.next();
        for (i, name) in fields.names().enumerate() {
            while let Some((at, repeated, under)) = next
                && at <= i
            {
                next = repeats.next();
                if (under && at == i) || within(name, repeated) {
                    self.repeat(repeated, i == 0, out)?;
                }
            }
            self.field(fields, i, name, reading, out)?;
            self.prev = name;
            self.plen = name.len();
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
        let Self {
            open, seen, wide, ..
        } = self;
        if level.wide {
            let parent = u32::try_from(open.len()).unwrap_or(u32::MAX);
            wide.forget(
                parent,
                level.first..u32::try_from(seen.len()).unwrap_or(u32::MAX),
                |c| seen[c as usize].as_bytes(),
            );
        }
        seen.truncate(level.first as usize);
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
        let through = self
            .prev
            .as_bytes()
            .get(..self.plen)
            .is_some_and(|p| r > 0 && p.starts_with(repeated.as_bytes()));
        if !through || self.again {
            return Err(Why::Mark);
        }
        let mut exact = self.plen == r;
        while self.open.len() > 1 && self.open.last().is_some_and(|l| l.end >= r) {
            exact |= self.open.last().is_some_and(|l| l.end == r);
            self.close_top(out);
        }
        if !exact {
            return Err(Why::Mark);
        }
        self.plen = r;
        self.again = true;
        Ok(())
    }

    /// Writes field `i`, named `name`.
    fn field(
        &mut self,
        fields: &'f Fields<'_>,
        i: usize,
        name: &'f str,
        reading: NumberReading,
        out: &mut String,
    ) -> Step {
        let nb = name.as_bytes();
        let prev = self.prev.as_bytes();
        let mut start = 0;
        while self.open.len() > 1 {
            let end = self.open.last().map_or(0, |l| l.end);
            let same = prev
                .get(..end)
                .zip(nb.get(..end))
                .is_some_and(|(p, n)| same_bytes(p, n));
            if same && nb.len() > end && (nb[end] == b'.' || (nb[end] == b'[' && end > 0)) {
                start = end + usize::from(nb[end] == b'.');
                break;
            }
            if same && nb.len() == end {
                return self.member(TEXT_KEY, Member::Text(i), fields, reading, out);
            }
            self.close_top(out);
        }
        let mut at = start;
        loop {
            let (key, end) = next_key(name, at).ok_or(Why::Name)?;
            if end == nb.len() {
                return self.member(key, Member::Value(i), fields, reading, out);
            }
            self.member(key, Member::Object(end), fields, reading, out)?;
            at = end + usize::from(nb[end] == b'.');
        }
    }

    /// Writes `member` under `key` in the innermost object.
    fn member(
        &mut self,
        key: &'f str,
        member: Member,
        fields: &'f Fields<'_>,
        reading: NumberReading,
        out: &mut String,
    ) -> Step {
        let top = self.open.len() - 1;
        // The deepest a value in this object can sit: an object counts for two where it may turn
        // out to be an element of a list.
        let depth = 2 * top;
        if depth + 4 > MAX_NESTING {
            return Err(Why::Deep);
        }
        let Level {
            last: last_member,
            listed,
            value: member_at,
            text,
            ..
        } = self.open[top];
        let again = std::mem::take(&mut self.again);
        let last = !matches!(member, Member::Text(_))
            && last_member != Last::Nothing
            && self
                .seen
                .last()
                .is_some_and(|last| same_bytes(last.as_bytes(), key.as_bytes()));
        if last && text && key == TEXT_KEY {
            return Err(Why::Text);
        }
        if last {
            match (last_member, matches!(member, Member::Value(_)), again) {
                // A value after a value: a list.
                (Last::Leaf, true, again) => {
                    self.list(top, again, out)?;
                    out.push(',');
                }
                // A value, then names below it: its object, the value under `#text`.
                (Last::Leaf, false, false) => {
                    if listed != Listed::No {
                        return Err(Why::Text);
                    }
                    out.insert_str(member_at, "{\"#text\":");
                    self.open[top].last = Last::Object;
                    let mut inner = Level::new(member.end(), self.seen_len());
                    inner.last = Last::Leaf;
                    inner.value = member_at + 9;
                    inner.text = true;
                    self.open.push(inner);
                    self.new_key(top + 1, TEXT_KEY)?;
                    return Ok(());
                }
                // An element after a value or an object.
                (_, _, true) => {
                    self.list(top, true, out)?;
                    out.push(',');
                }
                (Last::Object | Last::Nothing, _, false) => return Err(Why::Reopen),
            }
        } else {
            if again {
                return Err(Why::Mark);
            }
            if !self.new_key(top, key)? {
                return Err(if matches!(member, Member::Text(_)) || key == TEXT_KEY {
                    Why::Text
                } else {
                    Why::Revisit
                });
            }
            let level = &mut self.open[top];
            level.text |= matches!(member, Member::Text(_));
            if level.listed != Listed::No {
                level.listed = Listed::No;
                out.push(']');
            }
            if level.last != Last::Nothing {
                out.push(',');
            }
            quote_str(out, key);
            out.push(':');
            level.value = out.len();
        }
        self.open[top].last = match member {
            Member::Object(_) => Last::Object,
            Member::Value(_) | Member::Text(_) => Last::Leaf,
        };
        match member {
            Member::Value(i) | Member::Text(i) => write_leaf(fields, i, depth + 2, reading, out),
            Member::Object(end) => {
                out.push('{');
                self.open.push(Level::new(end, self.seen_len()));
                Ok(())
            }
        }
    }

    /// Makes the last member of object `top` a list, if it isn't one, by writing a `[` where its
    /// first value starts. `elements` says whether this value follows a repeat mark, and a list
    /// takes only values of the kind it started with.
    fn list(&mut self, top: usize, elements: bool, out: &mut String) -> Step {
        let level = &mut self.open[top];
        let kind = if elements {
            Listed::Elements
        } else {
            Listed::Values
        };
        if level.listed == Listed::No {
            out.insert(level.value, '[');
            level.listed = kind;
        } else if level.listed != kind {
            return Err(Why::Mark);
        }
        Ok(())
    }

    fn seen_len(&self) -> u32 {
        u32::try_from(self.seen.len()).unwrap_or(u32::MAX)
    }

    /// Files `key` as a key of object `top`, and says whether it was new. An object scans its
    /// first [`WIDE`] keys behind a mask of their bits. From the next it keeps them in the shared
    /// table, as `siblings` does for the names of a tree.
    fn new_key(&mut self, top: usize, key: &'f str) -> Result<bool, Why> {
        let Self {
            open, seen, wide, ..
        } = self;
        let level = &mut open[top];
        let first = level.first as usize;
        let key_bytes = key.as_bytes();
        if seen.len() - first < WIDE as usize {
            let mask = bit(key_bytes);
            if level.bits & mask != 0
                && seen[first..]
                    .iter()
                    .any(|k| same_bytes(k.as_bytes(), key_bytes))
            {
                return Ok(false);
            }
            level.bits |= mask;
            seen.push(key);
            return Ok(true);
        }
        let parent = u32::try_from(top).map_err(|_| Why::Deep)?;
        if !level.wide {
            level.wide = true;
            for at in first..seen.len() {
                let at = u32::try_from(at).map_err(|_| Why::Deep)?;
                level.names.find_or_add(
                    parent,
                    seen[at as usize].as_bytes(),
                    at,
                    wide,
                    level.first..at,
                    |c| seen[c as usize].as_bytes(),
                );
            }
        }
        let at = u32::try_from(seen.len()).map_err(|_| Why::Deep)?;
        let found = level
            .names
            .find_or_add(parent, key_bytes, at, wide, level.first..at, |c| {
                seen[c as usize].as_bytes()
            });
        if found.is_none() {
            seen.push(key);
        }
        Ok(found.is_none())
    }
}

/// What one name part writes into an object.
#[derive(Clone, Copy)]
enum Member {
    /// Field `i`'s value.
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
fn next_key(name: &str, at: usize) -> Option<(&str, usize)> {
    let b = name.as_bytes();
    if b.get(at) == Some(&b'[') {
        return quoted_key(name, at);
    }
    let j = separator(b, at);
    if b.get(j) == Some(&b'[') {
        quoted_key(name, j)?;
    }
    Some((name.get(at..j)?, j))
}

/// Where the first `.` or `[` at or after `from` in `bytes` is, or the end of `bytes`. Words of 8
/// bytes are tested for both, as `memchr` does, since a call to it costs more than a key is long.
fn separator(bytes: &[u8], from: usize) -> usize {
    const ONES: u64 = u64::from_le_bytes([1; 8]);
    const HIGH: u64 = u64::from_le_bytes([0x80; 8]);
    let mut at = from;
    while let Some(word) = bytes.get(at..).and_then(<[u8]>::first_chunk::<8>) {
        let w = u64::from_le_bytes(*word);
        let (dot, bracket) = (w ^ (ONES * u64::from(b'.')), w ^ (ONES * u64::from(b'[')));
        // The high bit of the first byte that equals either is set. A later byte's may be
        // set too and is never read.
        let hit = (dot.wrapping_sub(ONES) & !dot | bracket.wrapping_sub(ONES) & !bracket) & HIGH;
        if hit != 0 {
            return at + (hit.trailing_zeros() / 8) as usize;
        }
        at += 8;
    }
    bytes
        .get(at..)
        .and_then(|rest| rest.iter().position(|&c| c == b'.' || c == b'['))
        .map_or(bytes.len(), |i| at + i)
}

/// The key of the `["..."]` that starts at `at`, which must hold no escape and be followed by the
/// end of the name, a `.` or another `[`, and the offset just past its `]`.
fn quoted_key(name: &str, at: usize) -> Option<(&str, usize)> {
    let b = name.as_bytes();
    if b.get(at + 1) != Some(&b'"') {
        return None;
    }
    let inner = at + 2;
    let len = b
        .get(inner..)?
        .iter()
        .position(|&c| c == b'"' || c == b'\\' || c < 0x20)?;
    let close = inner + len;
    if b[close] != b'"' || b.get(close + 1) != Some(&b']') {
        return None;
    }
    let end = close + 2;
    matches!(b.get(end), None | Some(b'.' | b'['))
        .then(|| name.get(inner..close).map(|key| (key, end)))?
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
    if hint != Hint::Json
        && let Some(number) = fields.number_at(i)
    {
        match number {
            Number::Int(n) => out.push_str(n.format_into(&mut NumBuffer::new())),
            Number::UInt(n) => out.push_str(n.format_into(&mut NumBuffer::new())),
            _ => return slow(out),
        }
        return Ok(());
    }
    let bytes = fields.bytes_at(i).ok_or(Why::Value)?;
    match hint {
        Hint::Int if plain_int(bytes) => push_ascii(out, bytes),
        Hint::Float if reading == NumberReading::Exact => {
            match text(bytes).filter(|t| json::is_number(t)) {
                Some(t) => {
                    out.push_str(t);
                    Ok(())
                }
                None => slow(out),
            }
        }
        Hint::Bool if bytes == b"true" => {
            out.push_str("true");
            Ok(())
        }
        Hint::Bool if bytes == b"false" => {
            out.push_str("false");
            Ok(())
        }
        Hint::Int | Hint::Float | Hint::Bool | Hint::Json => slow(out),
        _ => {
            if quote_utf8(out, bytes) {
                Ok(())
            } else {
                Err(Why::Value)
            }
        }
    }
}

/// Appends `bytes`, which `plain_int` has found to be ASCII digits.
fn push_ascii(out: &mut String, bytes: &[u8]) -> Step {
    out.push_str(text(bytes).ok_or(Why::Value)?);
    Ok(())
}

/// An optional `-` and up to 18 digits with no leading zero, and not `-0`: a whole number that
/// `i64` holds, written as it is spelled.
fn plain_int(bytes: &[u8]) -> bool {
    let digits = bytes.strip_prefix(b"-").unwrap_or(bytes);
    let Some((&first, _)) = digits.split_first() else {
        return false;
    };
    digits.len() <= 18
        && digits.iter().all(u8::is_ascii_digit)
        && (first != b'0' || (digits.len() == 1 && digits.len() == bytes.len()))
}
