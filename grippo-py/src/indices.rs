// Project:   grippo
// File:      grippo-py/src/indices.rs
// Purpose:   Python string indices for byte offsets into one text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A Rust span is bytes and a Python `str` index is characters. [`Indices`]
//! walks one text with a cursor, which suits offsets that come in order or near
//! it, and [`Marks`] reads a set of offsets in any order in one pass.

/// The characters that start in `bytes`, whatever the ends of `bytes` fall on.
fn starts(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&b| (b as i8) >= -0x40).count()
}

/// `str` indices for byte offsets into one text, counted from where the last call stopped.
pub struct Indices<'a> {
    text: &'a str,
    ascii: bool,
    byte: usize,
    char: usize,
}

impl<'a> Indices<'a> {
    pub const fn new(text: &'a str) -> Self {
        Self {
            text,
            ascii: text.is_ascii(),
            byte: 0,
            char: 0,
        }
    }

    /// A cursor for offsets no further than `limit`, which checks only the bytes up to it for ASCII.
    pub fn upto(text: &'a str, limit: usize) -> Self {
        let head = text.as_bytes().get(..limit).unwrap_or(text.as_bytes());
        Self {
            text,
            ascii: head.is_ascii(),
            byte: 0,
            char: 0,
        }
    }

    /// The cursor over `bytes` when `is_str` and they are UTF-8, else `None`, where an offset is
    /// its own index.
    pub fn over(bytes: &'a [u8], is_str: bool) -> Option<Self> {
        if !is_str {
            return None;
        }
        std::str::from_utf8(bytes).ok().map(Self::new)
    }

    /// The index of `byte`, the end of the text for an offset past it. An offset inside a
    /// character is the index after that character.
    pub fn of(&mut self, byte: usize) -> usize {
        let byte = byte.min(self.text.len());
        if self.ascii {
            return byte;
        }
        if byte >= self.byte {
            self.char += self.between(self.byte, byte);
        } else {
            self.char -= self.between(byte, self.byte);
        }
        self.byte = byte;
        self.char
    }

    /// The characters that start from byte `from` up to byte `to`.
    fn between(&self, from: usize, to: usize) -> usize {
        self.text.get(from..to).map_or_else(
            || starts(&self.text.as_bytes()[from..to]),
            |run| run.chars().count(),
        )
    }
}

/// `str` indices for a set of byte offsets taken in any order, counted in one pass.
pub struct Marks {
    /// Each offset, its index rounded up and the same rounded down.
    marks: Vec<(usize, usize, usize)>,
}

impl Marks {
    /// The marks of `offsets` into `bytes`, which count the same where they aren't valid UTF-8,
    /// as the bytes of a `str` with a lone surrogate aren't.
    pub fn new(bytes: &[u8], offsets: impl IntoIterator<Item = usize>) -> Self {
        let mut offsets: Vec<usize> = offsets.into_iter().collect();
        offsets.sort_unstable();
        offsets.dedup();
        let mut cursor = std::str::from_utf8(bytes).ok().map(Indices::new);
        let (mut seen, mut chars) = (0, 0);
        let marks = offsets
            .into_iter()
            .map(|byte| {
                let up = match cursor.as_mut() {
                    Some(cursor) => cursor.of(byte),
                    None => {
                        let end = byte.min(bytes.len());
                        chars += starts(&bytes[seen..end]);
                        seen = end;
                        chars
                    }
                };
                let inside = bytes.get(byte).is_some_and(|&b| (b as i8) < -0x40);
                (byte, up, up - usize::from(inside))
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

    /// The index of `byte`, an offset inside a character rounded down to its start.
    pub fn down(&self, byte: usize) -> usize {
        self.find(byte).map_or(byte, |&(_, _, down)| down)
    }
}
