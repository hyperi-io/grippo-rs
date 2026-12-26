// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/matches.rs
// Purpose:   What a search on a drop-in Regex gives back
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the regex crate's methods take &self, and `Match::start` is passed by name"
)]

use std::fmt;
use std::iter::FusedIterator;
use std::ops::{Index, Range};

use regex_automata::util::captures::{
    Captures as Slots, CapturesPatternIter, GroupInfoPatternNames,
};
use regex_automata::util::primitives::PatternID;

use super::haystack::Haystack;

/// One match: its offsets in the haystack, and the text there.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct Match<T> {
    haystack: T,
    start: usize,
    end: usize,
}

impl<T> Match<T> {
    #[inline]
    pub(super) const fn new(haystack: T, start: usize, end: usize) -> Self {
        Self {
            haystack,
            start,
            end,
        }
    }

    /// The offset of the first byte.
    #[inline]
    #[must_use]
    pub const fn start(&self) -> usize {
        self.start
    }

    /// The offset one past the last byte.
    #[inline]
    #[must_use]
    pub const fn end(&self) -> usize {
        self.end
    }

    /// Whether the match holds no text, as `a*` gives before a `b`.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// The match's length in bytes.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.end - self.start
    }

    /// The match's offsets, to slice the haystack with.
    #[inline]
    #[must_use]
    pub const fn range(&self) -> Range<usize> {
        self.start..self.end
    }
}

impl<'h, H: Haystack + ?Sized> Match<&'h H> {
    #[inline]
    fn text(&self) -> &'h H {
        &self.haystack[self.range()]
    }
}

impl<'h> Match<&'h str> {
    /// The text matched.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &'h str {
        self.text()
    }
}

impl<'h> Match<&'h [u8]> {
    /// The bytes matched.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &'h [u8] {
        self.text()
    }
}

impl<H: Haystack + ?Sized> fmt::Debug for Match<&H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Match")
            .field("start", &self.start)
            .field("end", &self.end)
            .field(H::FIELD, &self.text().shown())
            .finish()
    }
}

impl From<Match<Self>> for &str {
    fn from(m: Match<Self>) -> Self {
        m.as_str()
    }
}

impl From<Match<Self>> for &[u8] {
    fn from(m: Match<Self>) -> Self {
        m.as_bytes()
    }
}

impl<T> From<Match<T>> for Range<usize> {
    fn from(m: Match<T>) -> Self {
        m.range()
    }
}

/// The groups of one match.
///
/// `caps[1]` and `caps["name"]` give text that lives as long as `caps`. The
/// text [`Self::get`] and [`Self::name`] give lives as long as the haystack.
pub struct Captures<T> {
    pub(super) haystack: T,
    pub(super) slots: Slots,
    pub(super) static_len: Option<usize>,
}

#[allow(
    clippy::len_without_is_empty,
    clippy::iter_without_into_iter,
    reason = "the regex crate has neither, and group 0 is always there"
)]
impl<'h, H: Haystack + ?Sized> Captures<&'h H> {
    /// Group `i`, 0 being the whole match. `None` when the pattern has no
    /// such group or it took no part.
    #[inline]
    #[must_use]
    pub fn get(&self, i: usize) -> Option<Match<&'h H>> {
        self.slots
            .get_group(i)
            .map(|s| Match::new(self.haystack, s.start, s.end))
    }

    /// The whole match.
    #[inline]
    #[must_use]
    pub fn get_match(&self) -> Match<&'h H> {
        let Some(whole) = self.get(0) else {
            unreachable!("invariant: a `Captures` is made only from a match")
        };
        whole
    }

    /// The group called `name`. `None` when the pattern has no such group or
    /// it took no part.
    #[inline]
    #[must_use]
    pub fn name(&self, name: &str) -> Option<Match<&'h H>> {
        self.slots
            .get_group_by_name(name)
            .map(|s| Match::new(self.haystack, s.start, s.end))
    }

    /// The whole match's text, then the text of each of the `N` groups that
    /// took part.
    ///
    /// # Panics
    ///
    /// Unless every match of the pattern sets `N` groups besides group 0:
    /// [`Regex::static_captures_len`](super::generic::Regex::static_captures_len)
    /// less one.
    #[must_use]
    #[allow(clippy::panic, reason = "the regex crate's contract")]
    pub fn extract<const N: usize>(&self) -> (&'h H, [&'h H; N]) {
        let Some(len) = self.static_len.and_then(|len| len.checked_sub(1)) else {
            panic!("number of capture groups can vary in a match")
        };
        assert_eq!(N, len, "asked for {N} groups, but must ask for {len}");
        self.haystack.extract(&self.slots)
    }

    /// Append `replacement` to `dst` with each `$1`, `$name` and `${name}`
    /// written as that group's text, and `$$` as a dollar. An unbraced name
    /// is the longest run of letters, digits and `_`. A group that took no
    /// part, or isn't there, writes nothing.
    #[inline]
    pub fn expand(&self, replacement: &H, dst: &mut H::Owned) {
        self.haystack.expand(&self.slots, replacement, dst);
    }

    /// Every group in order, `None` for one that took no part.
    #[inline]
    #[must_use]
    pub fn iter<'c>(&'c self) -> SubCaptureMatches<'c, &'h H> {
        SubCaptureMatches {
            haystack: self.haystack,
            groups: self.slots.iter(),
        }
    }

    /// How many groups the pattern has, counting group 0.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.group_len()
    }
}

impl<H: Haystack + ?Sized> fmt::Debug for Captures<&H> {
    /// `Captures({0: 0..2/"ab", 1/"name": None})`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let groups = fmt::from_fn(|f| {
            let names = self.slots.group_info().pattern_names(PatternID::ZERO);
            f.debug_map()
                .entries(names.enumerate().map(|(i, name)| {
                    let key = fmt::from_fn(move |f| match name {
                        Some(name) => write!(f, "{i}/{name:?}"),
                        None => write!(f, "{i}"),
                    });
                    let group = fmt::from_fn(move |f| match self.get(i) {
                        Some(m) => write!(f, "{}..{}/{:?}", m.start, m.end, m.text().shown()),
                        None => f.write_str("None"),
                    });
                    (key, group)
                }))
                .finish()
        });
        f.debug_tuple("Captures").field(&groups).finish()
    }
}

/// Group `i`'s text.
///
/// # Panics
///
/// When group `i` isn't there or took no part.
impl<H: Haystack + ?Sized> Index<usize> for Captures<&H> {
    type Output = H;

    #[allow(clippy::panic, reason = "the regex crate's contract")]
    fn index(&self, i: usize) -> &H {
        self.get(i)
            .map_or_else(|| panic!("no group at index '{i}'"), |m| m.text())
    }
}

/// The text of the group called `name`.
///
/// # Panics
///
/// When no group has that name or it took no part.
impl<'n, H: Haystack + ?Sized> Index<&'n str> for Captures<&H> {
    type Output = H;

    #[allow(clippy::panic, reason = "the regex crate's contract")]
    fn index<'a>(&'a self, name: &'n str) -> &'a H {
        self.name(name)
            .map_or_else(|| panic!("no group named '{name}'"), |m| m.text())
    }
}

/// The group offsets of one match, for
/// [`Regex::captures_read`](super::generic::Regex::captures_read) to write.
#[derive(Clone, Debug)]
pub struct CaptureLocations(pub(super) Slots);

#[doc(hidden)]
pub type Locations = CaptureLocations;

#[allow(
    clippy::len_without_is_empty,
    reason = "group 0 is always there, and the regex crate has no `is_empty`"
)]
impl CaptureLocations {
    /// The start and end of group `i`. `None` when the pattern has no such
    /// group, it took no part or the last search found no match.
    #[inline]
    #[must_use]
    pub fn get(&self, i: usize) -> Option<(usize, usize)> {
        self.0.get_group(i).map(|s| (s.start, s.end))
    }

    #[doc(hidden)]
    #[must_use]
    pub fn pos(&self, i: usize) -> Option<(usize, usize)> {
        self.get(i)
    }

    /// How many groups the pattern has, counting group 0.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.group_info().group_len(PatternID::ZERO)
    }
}

/// The names [`Regex::capture_names`](super::generic::Regex::capture_names)
/// gives.
#[derive(Clone, Debug)]
pub struct CaptureNames<'r>(pub(super) GroupInfoPatternNames<'r>);

impl<'r> Iterator for CaptureNames<'r> {
    type Item = Option<&'r str>;

    #[inline]
    fn next(&mut self) -> Option<Option<&'r str>> {
        self.0.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }

    #[inline]
    fn count(self) -> usize {
        self.0.count()
    }
}

impl ExactSizeIterator for CaptureNames<'_> {}

impl FusedIterator for CaptureNames<'_> {}

/// The groups [`Captures::iter`] gives.
#[derive(Clone, Debug)]
pub struct SubCaptureMatches<'c, T> {
    haystack: T,
    groups: CapturesPatternIter<'c>,
}

impl<T: Copy> Iterator for SubCaptureMatches<'_, T> {
    type Item = Option<Match<T>>;

    #[inline]
    fn next(&mut self) -> Option<Option<Match<T>>> {
        let haystack = self.haystack;
        self.groups
            .next()
            .map(|group| group.map(|s| Match::new(haystack, s.start, s.end)))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.groups.size_hint()
    }

    #[inline]
    fn count(self) -> usize {
        self.groups.count()
    }
}

impl<T: Copy> ExactSizeIterator for SubCaptureMatches<'_, T> {}

impl<T: Copy> FusedIterator for SubCaptureMatches<'_, T> {}
