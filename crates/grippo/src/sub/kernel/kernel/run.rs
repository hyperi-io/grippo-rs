// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/run.rs
// Purpose:   A run of one class that can end in one place, read either way
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A run of `min..=max` characters of one class ends in one place where what
//! follows can't start with one of its members, or where its length is fixed.
//! It is read once, with nothing to give back.

use super::ByteClass;

/// Bytes a run is read back by table before its vector steps, and the bytes in each.
const BACK: usize = 32;

/// Why a run wasn't read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// It holds this many characters, fewer than its fewest.
    Miss(usize),
    /// It stopped at a byte past ASCII that its class may hold.
    Wide,
}

/// A run of `min..=max` characters of one class, read as ASCII.
#[derive(Debug, Clone)]
pub struct Run {
    pub class: ByteClass,
    /// The class has a member past ASCII.
    pub wide: bool,
    /// The members whose text is two bytes, in bits, for a run that may read them.
    pub pairs: Option<Box<[u128; 16]>>,
    /// Every character of three bytes or more is a member, where `pairs` has the others.
    pub long: bool,
    pub min: usize,
    /// `usize::MAX` when nothing bounds it.
    pub max: usize,
}

impl Run {
    /// Whether a run of `min..=max` members of `class` ends in one place before a byte of `next`.
    pub const fn one_end(class: u128, min: usize, max: usize, next: u128) -> bool {
        min == max || class & next == 0
    }

    /// The length of the run that starts `h`.
    #[inline]
    pub fn read(&self, h: &[u8]) -> Result<usize, Stop> {
        let room = &h[..h.len().min(self.max)];
        let len = self.class.run_near(room);
        if len == self.max {
            return Ok(len);
        }
        match room.get(len) {
            Some(b) if self.wide && !b.is_ascii() => self.read_past(h, len),
            _ => self.whole(len),
        }
    }

    /// The length of the run that ends `h`.
    #[expect(
        clippy::inline_always,
        reason = "a call for each start costs a list of dotted quads 6% more"
    )]
    #[inline(always)]
    pub fn read_back(&self, h: &[u8]) -> Result<usize, Stop> {
        let room = &h[h.len() - h.len().min(self.max)..];
        let mut len = self.back(&room[room.len() - room.len().min(BACK)..]);
        if len == BACK {
            len += self.back_far(&room[..room.len() - BACK]);
        }
        match room[..room.len() - len].last() {
            Some(b) if self.wide && !b.is_ascii() => self.read_back_past(h, len),
            _ => self.whole(len),
        }
    }

    /// Whether the two-byte character `two` is a member, `None` where it isn't one or only the
    /// regex engine can say.
    #[inline]
    pub fn has_pair(&self, two: Option<&[u8; 2]>) -> Option<bool> {
        let &[lead @ 0xC2..=0xDF, next @ 0x80..=0xBF] = two? else {
            return None;
        };
        let at = usize::from(lead & 0x1F) << 6 | usize::from(next & 0x3F);
        Some(self.pairs.as_ref()?[at / 128] >> (at % 128) & 1 == 1)
    }

    /// The length of the run that starts `h`, whose first `len` bytes end at one past ASCII.
    #[inline(never)]
    fn read_past(&self, h: &[u8], mut len: usize) -> Result<usize, Stop> {
        let mut count = len;
        while count < self.max && h.get(len).is_some_and(|b| !b.is_ascii()) {
            len += match self.has_pair(h[len..].first_chunk()) {
                Some(true) => 2,
                Some(false) => break,
                None if self.long => long_char(&h[len..]).ok_or(Stop::Wide)?,
                None => return Err(Stop::Wide),
            };
            count += 1;
            if h.get(len).is_some_and(u8::is_ascii) {
                let left = &h[len..];
                let more = self
                    .class
                    .run_near(&left[..left.len().min(self.max - count)]);
                (len, count) = (len + more, count + more);
            }
        }
        self.whole(count).map(|_| len)
    }

    /// The length of the run that ends `h`, whose last `len` bytes start after one past ASCII.
    #[inline(never)]
    fn read_back_past(&self, h: &[u8], len: usize) -> Result<usize, Stop> {
        let (mut rest, mut count) = (&h[..h.len() - len], len);
        while count < self.max
            && rest.last().is_some_and(|b| !b.is_ascii())
            && self.has_pair(rest.last_chunk()).ok_or(Stop::Wide)?
        {
            rest = &rest[..rest.len() - 2];
            count += 1;
            let more = self.back(&rest[rest.len() - rest.len().min(self.max - count)..]);
            (rest, count) = (&rest[..rest.len() - more], count + more);
        }
        self.whole(count).map(|_| h.len() - rest.len())
    }

    /// The members that end `h`, however few, `None` where a byte before them may be one too.
    #[inline]
    pub fn held_back(&self, h: &[u8]) -> Option<usize> {
        let len = self.back(h);
        let stop = h[..h.len() - len].last();
        (!self.wide || stop.is_none_or(u8::is_ascii)).then_some(len)
    }

    #[inline]
    fn back(&self, h: &[u8]) -> usize {
        h.iter().rev().take_while(|&&b| self.class.has(b)).count()
    }

    /// The members that end `h`, by vector steps.
    #[inline(never)]
    fn back_far(&self, h: &[u8]) -> usize {
        let mut rest = h;
        while let Some((before, step)) = rest.split_last_chunk::<BACK>()
            && self.class.run(step) == BACK
        {
            rest = before;
        }
        h.len() - rest.len() + self.back(rest)
    }

    /// `len` unless it is too short.
    #[inline]
    const fn whole(&self, len: usize) -> Result<usize, Stop> {
        if len < self.min {
            Err(Stop::Miss(len))
        } else {
            Ok(len)
        }
    }
}

/// The length of the character of three bytes or more that starts `h`.
#[inline]
fn long_char(h: &[u8]) -> Option<usize> {
    // Most of them, told by three bytes.
    if let [0xE1..=0xEC | 0xEE | 0xEF, 0x80..=0xBF, 0x80..=0xBF, ..] = h {
        return Some(3);
    }
    let len = if h[0] < 0xF0 { 3 } else { 4 };
    str::from_utf8(h.get(..len)?).ok().map(str::len)
}

/// Whether each of the first bytes of `h` is in its place's class.
#[inline]
pub fn each_in(classes: &[ByteClass], h: &[u8]) -> bool {
    h.len() >= classes.len() && classes.iter().zip(h).all(|(class, &b)| class.has(b))
}
