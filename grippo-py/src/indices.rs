// Project:   grippo
// File:      grippo-py/src/indices.rs
// Purpose:   Python string indices for byte offsets into one text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A Rust span is bytes and a Python `str` index is characters. [`Indices`]
//! walks one text with a cursor, which suits offsets that come in order or near
//! it, and [`Marks`] reads a set of offsets in any order in one pass. [`byte_of`]
//! goes the other way, and keeps the places last asked about. A thread holds the last two texts
//! it searched past their ends for that, each until two others replace it.

use std::cell::{Cell, RefCell};
use std::ops::Range;

use pyo3::types::{PyAnyMethods, PyString, PyStringMethods};
use pyo3::{Bound, Py, PyResult, intern, pyfunction};

/// Whether `byte` is the first of its character.
const fn is_start(byte: u8) -> bool {
    byte & 0xC0 != 0x80
}

/// The characters that start in `bytes`, whatever the ends of `bytes` fall on.
pub fn starts(bytes: &[u8]) -> usize {
    let (blocks, rest) = bytes.as_chunks::<64>();
    let count = |some: &[u8]| some.iter().map(|&b| u8::from(is_start(b))).sum::<u8>();
    blocks
        .iter()
        .map(|block| usize::from(count(block)))
        .sum::<usize>()
        + usize::from(count(rest))
}

/// The characters of `gap`. Most are short, and a look at one costs less than a count.
pub fn chars_of(gap: &[u8]) -> usize {
    if gap.is_ascii() {
        gap.len()
    } else {
        starts(gap)
    }
}

/// The characters of `text`, whose UTF-8 is `bytes`: as many only where each index is a byte
/// offset.
#[inline]
pub fn len_of(text: &Bound<'_, PyString>, bytes: &[u8]) -> PyResult<usize> {
    // On a short text a look costs less than the question.
    if bytes.len() <= 2 * NEAR && bytes.is_ascii() {
        return Ok(bytes.len());
    }
    chars(text)
}

/// The characters of `text`, where a subclass may give another length.
pub fn chars(text: &Bound<'_, PyString>) -> PyResult<usize> {
    if text.is_exact_instance_of::<PyString>() {
        return text.len();
    }
    let py = text.py();
    py.get_type::<PyString>()
        .call_method1(intern!(py, "__len__"), (text,))?
        .extract()
}

/// The characters a place may be from an index to count from it, and from an end of the text to
/// not be kept.
const NEAR: usize = 128;

/// A character of a text, as the byte it starts at and its index.
type Place = (usize, usize);

/// A text and the places last found in it.
///
/// It is held, so no other text can be at its address while a place of it is kept.
struct Held {
    text: Py<PyString>,
    /// The latest first, enough for the two ends of a window and the last two before them.
    places: [Place; 4],
}

thread_local! {
    /// The texts last searched, the latest first.
    static HELD: RefCell<[Option<Held>; 2]> = const { RefCell::new([None, None]) };
    /// The characters [`byte_of`] and [`Indices::of`] have counted.
    static COUNTED: Cell<usize> = const { Cell::new(0) };
}

impl Held {
    /// The byte character `index` starts at, counted from the nearest of the places and `end`.
    fn byte_of(&mut self, bytes: &[u8], end: Place, index: usize) -> usize {
        let last = self.places.len() - 1;
        let (mut from, mut slot) = (end, last);
        for (at, &place) in self.places.iter().enumerate() {
            if place.1.abs_diff(index) <= from.1.abs_diff(index) {
                (from, slot) = (place, at);
            }
        }
        // A place far off may be another reader's, so it stays and the oldest goes.
        if from.1.abs_diff(index) > NEAR {
            slot = last;
        }
        let byte = seek(bytes, from, index);
        self.places[..=slot].rotate_right(1);
        self.places[0] = (byte, index);
        byte
    }
}

/// How many characters this thread has counted to find the byte of an index or the index of a
/// byte, which a test reads before and after a call.
#[pyfunction]
#[pyo3(name = "_counted_characters")]
pub fn counted_characters() -> usize {
    COUNTED.get()
}

/// The byte character `index` of `text` starts at, its length where `index` is past its `len`
/// characters. `bytes` are the text's UTF-8.
///
/// Reads one after the other through a text each count from the last one's place, so reading it
/// all takes time in proportion to its length.
#[inline]
pub fn byte_of(text: &Bound<'_, PyString>, bytes: &[u8], len: usize, index: usize) -> usize {
    if index >= len {
        return bytes.len();
    }
    if len == bytes.len() {
        return index;
    }
    placed(text, bytes, len, index)
}

/// [`byte_of`] an index inside a text that isn't ASCII.
fn placed(text: &Bound<'_, PyString>, bytes: &[u8], len: usize, index: usize) -> usize {
    let end = if len - index < index {
        (bytes.len(), len)
    } else {
        (0, 0)
    };
    if end.1.abs_diff(index) <= NEAR {
        return seek(bytes, end, index);
    }
    let known = HELD.with_borrow_mut(|held| {
        let at = held
            .iter()
            .position(|one| one.as_ref().is_some_and(|one| one.text.is(text)))?;
        held.swap(0, at);
        Some(held[0].as_mut()?.byte_of(bytes, end, index))
    });
    if let Some(byte) = known {
        return byte;
    }
    let byte = seek(bytes, end, index);
    // A subclass can run its own code when it is freed, and the UTF-8 of a text with a lone
    // surrogate is made for the call, so neither is held.
    if text.is_exact_instance_of::<PyString>() && text.to_str().is_ok() {
        let held = Held {
            text: text.clone().unbind(),
            places: [(byte, index), (0, 0), (0, 0), (0, 0)],
        };
        let replaced = HELD.with_borrow_mut(|all| {
            all.swap(0, 1);
            all[0].replace(held)
        });
        // The text is let go here, with no borrow held.
        drop(replaced);
    }
    byte
}

/// The byte character `index` starts at, counted from the character `known` gives the byte and
/// the index of.
fn seek(bytes: &[u8], known: Place, index: usize) -> usize {
    let (byte, at) = known;
    if index == at {
        return byte;
    }
    COUNTED.set(COUNTED.get().wrapping_add(at.abs_diff(index)));
    if index >= at {
        let (mut left, mut from) = (index - at, byte);
        for block in bytes[byte..].as_chunks::<64>().0 {
            let here = starts(block);
            if here > left {
                break;
            }
            left -= here;
            from += block.len();
        }
        let mut heads = (from..bytes.len()).filter(|&i| is_start(bytes[i]));
        return heads.nth(left).unwrap_or(bytes.len());
    }
    let (mut left, mut end) = (at - index, byte);
    for block in bytes[..byte].as_rchunks::<64>().1.iter().rev() {
        let here = starts(block);
        if here >= left {
            break;
        }
        left -= here;
        end -= block.len();
    }
    let mut heads = (0..end).rev().filter(|&i| is_start(bytes[i]));
    heads.nth(left - 1).unwrap_or(0)
}

/// `str` indices for byte offsets into the bytes of one text, counted from where the last call
/// stopped.
pub struct Indices<'a> {
    text: &'a [u8],
    ascii: bool,
    byte: usize,
    char: usize,
}

impl<'a> Indices<'a> {
    pub const fn new(text: &'a [u8]) -> Self {
        Self {
            text,
            ascii: text.is_ascii(),
            byte: 0,
            char: 0,
        }
    }

    /// A cursor for offsets no further than `limit`, from the character whose byte and index
    /// are `known`. Only the bytes between are checked for ASCII.
    pub fn between(text: &'a [u8], known: (usize, usize), limit: usize) -> Self {
        let (byte, char) = known;
        let read = text.get(byte..limit);
        Self {
            text,
            ascii: byte == char && read.is_some_and(<[u8]>::is_ascii),
            byte,
            char,
        }
    }

    /// The cursor over `bytes` when `is_str` and they are UTF-8, else `None`, where an offset is
    /// its own index.
    pub fn over(bytes: &'a [u8], is_str: bool) -> Option<Self> {
        (is_str && std::str::from_utf8(bytes).is_ok()).then(|| Self::new(bytes))
    }

    /// The index of `byte`, the end of the text for an offset past it. An offset inside a
    /// character is the index after that character.
    pub fn of(&mut self, byte: usize) -> usize {
        let byte = byte.min(self.text.len());
        if self.ascii {
            return byte;
        }
        let known = self.char;
        if byte >= self.byte {
            self.char += chars_of(&self.text[self.byte..byte]);
        } else {
            self.char -= chars_of(&self.text[byte..self.byte]);
        }
        COUNTED.set(COUNTED.get().wrapping_add(known.abs_diff(self.char)));
        self.byte = byte;
        self.char
    }
}

/// `str` indices for a set of byte offsets taken in any order, counted in one pass.
pub struct Marks {
    /// Each offset, its index rounded up and the same rounded down.
    marks: Vec<(usize, usize, usize)>,
}

impl Marks {
    /// The marks of `offsets` into `bytes`, which needn't be valid UTF-8, as those of a `str` with a
    /// lone surrogate aren't.
    pub fn new(bytes: &[u8], offsets: impl IntoIterator<Item = usize>) -> Self {
        let mut offsets: Vec<usize> = offsets.into_iter().collect();
        offsets.sort_unstable();
        offsets.dedup();
        let mut cursor = Indices::new(bytes);
        let marks = offsets
            .into_iter()
            .map(|byte| {
                let up = cursor.of(byte);
                let inside = bytes.get(byte).is_some_and(|&b| (b as i8) < -0x40);
                (byte, up, up.saturating_sub(usize::from(inside)))
            })
            .collect();
        Self { marks }
    }

    fn find(&self, byte: usize) -> Option<&(usize, usize, usize)> {
        let at = self
            .marks
            .binary_search_by_key(&byte, |&(at, ..)| at)
            .ok()?;
        self.marks.get(at)
    }

    /// The index of `byte`, an offset inside a character rounded up to the next one.
    /// An offset the set was not made with is itself.
    pub fn up(&self, byte: usize) -> usize {
        self.find(byte).map_or(byte, |&(_, up, _)| up)
    }

    /// The indices of `bytes`, widened to the characters its ends are in.
    pub fn span(&self, bytes: &Range<usize>) -> (usize, usize) {
        (self.down(bytes.start), self.up(bytes.end))
    }

    /// The index of `byte`, an offset inside a character rounded down to its start.
    pub fn down(&self, byte: usize) -> usize {
        self.find(byte).map_or(byte, |&(_, _, down)| down)
    }
}
