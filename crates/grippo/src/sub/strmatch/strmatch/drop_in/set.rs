// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/set.rs
// Purpose:   Which of many patterns match, on the regex engine
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt;
use std::iter::FusedIterator;
use std::marker::PhantomData;
use std::ops::Range;
use std::sync::Arc;

use regex_automata::{Input, PatternID, PatternSet, PatternSetIter, meta};

use super::Error;
use super::generic::Builder;
use super::haystack::Haystack;

/// Many patterns compiled into one search, which says which of them match and
/// not where.
///
/// Every set runs on the regex engine, as the regex crate's does.
pub struct RegexSet<H: ?Sized> {
    pub(super) engine: meta::Regex,
    pub(super) patterns: Arc<[String]>,
    pub(super) haystack: PhantomData<fn(&H)>,
}

impl<H: Haystack + ?Sized> RegexSet<H> {
    /// Compiles `patterns`. A pattern's place in them is the number a match
    /// gives.
    ///
    /// # Errors
    ///
    /// [`Error::Syntax`] when a pattern isn't a valid regex, and
    /// [`Error::CompiledTooBig`] when they compile past the size limit.
    pub fn new<I, S>(patterns: I) -> Result<Self, Error>
    where
        S: AsRef<str>,
        I: IntoIterator<Item = S>,
    {
        Builder::<Self>::new(patterns).build()
    }

    /// A set with no patterns, which matches nothing.
    #[must_use]
    pub fn empty() -> Self {
        let Ok(empty) = Self::new::<[&str; 0], &str>([]) else {
            unreachable!("invariant: a set with no patterns compiles")
        };
        empty
    }

    /// Whether any pattern matches in `haystack`.
    #[inline]
    #[must_use]
    pub fn is_match(&self, haystack: &H) -> bool {
        self.is_match_at(haystack, 0)
    }

    /// [`Self::is_match`] from `start` on, with the text before it in view of
    /// `^` and `\b`.
    ///
    /// # Panics
    ///
    /// When `start` is more than one past the end of `haystack`.
    #[inline]
    #[must_use]
    pub fn is_match_at(&self, haystack: &H, start: usize) -> bool {
        self.engine.is_match(haystack.input(start))
    }

    /// Which patterns match in `haystack`.
    #[inline]
    #[must_use]
    pub fn matches(&self, haystack: &H) -> SetMatches {
        self.matches_at(haystack, 0)
    }

    /// [`Self::matches`] from `start` on, with the text before it in view of
    /// `^` and `\b`.
    ///
    /// # Panics
    ///
    /// When `start` is more than one past the end of `haystack`.
    #[inline]
    #[must_use]
    pub fn matches_at(&self, haystack: &H, start: usize) -> SetMatches {
        let input: Input<'_> = haystack.input(start);
        let mut found = PatternSet::new(self.engine.pattern_len());
        self.engine.which_overlapping_matches(&input, &mut found);
        SetMatches(found)
    }

    /// Sets `matches[i]` for each pattern `i` that matches from `start` on, and
    /// says whether any did.
    #[doc(hidden)]
    pub fn matches_read_at(&self, matches: &mut [bool], haystack: &H, start: usize) -> bool {
        let found = self.matches_at(haystack, start);
        for i in &found {
            matches[i] = true;
        }
        found.matched_any()
    }

    #[doc(hidden)]
    pub fn read_matches_at(&self, matches: &mut [bool], haystack: &H, start: usize) -> bool {
        self.matches_read_at(matches, haystack, start)
    }

    /// How many patterns the set has.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.engine.pattern_len()
    }

    /// Whether the set has no patterns.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The patterns as given, in order.
    #[inline]
    #[must_use]
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }
}

impl<H: ?Sized> Clone for RegexSet<H> {
    fn clone(&self) -> Self {
        Self {
            engine: self.engine.clone(),
            patterns: Arc::clone(&self.patterns),
            haystack: PhantomData,
        }
    }
}

impl<H: Haystack + ?Sized> Default for RegexSet<H> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<H: ?Sized> fmt::Debug for RegexSet<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RegexSet({:?})", self.patterns)
    }
}

/// Which patterns of a [`RegexSet`] matched.
#[derive(Clone, Debug)]
pub struct SetMatches(PatternSet);

impl SetMatches {
    /// Whether any pattern matched.
    #[inline]
    #[must_use]
    pub fn matched_any(&self) -> bool {
        !self.0.is_empty()
    }

    /// Whether every pattern matched.
    #[inline]
    #[must_use]
    pub fn matched_all(&self) -> bool {
        self.0.is_full()
    }

    /// Whether pattern `index` matched.
    ///
    /// # Panics
    ///
    /// When the set has no pattern `index`.
    #[inline]
    #[must_use]
    pub fn matched(&self, index: usize) -> bool {
        self.0.contains(PatternID::new_unchecked(index))
    }

    /// How many patterns the set has, matched or not.
    #[inline]
    #[must_use]
    #[allow(
        clippy::len_without_is_empty,
        reason = "the regex crate has no `is_empty`"
    )]
    pub fn len(&self) -> usize {
        self.0.capacity()
    }

    /// The patterns that matched, lowest first.
    #[inline]
    #[must_use]
    pub fn iter(&self) -> SetMatchesIter<'_> {
        SetMatchesIter(self.0.iter())
    }
}

impl IntoIterator for SetMatches {
    type IntoIter = SetMatchesIntoIter;
    type Item = usize;

    fn into_iter(self) -> SetMatchesIntoIter {
        let ids = 0..self.len();
        SetMatchesIntoIter { matches: self, ids }
    }
}

impl<'a> IntoIterator for &'a SetMatches {
    type IntoIter = SetMatchesIter<'a>;
    type Item = usize;

    fn into_iter(self) -> SetMatchesIter<'a> {
        self.iter()
    }
}

/// The patterns that matched, from a [`SetMatches`] it owns.
#[derive(Debug)]
pub struct SetMatchesIntoIter {
    matches: SetMatches,
    ids: Range<usize>,
}

impl Iterator for SetMatchesIntoIter {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        self.ids.find(|&id| self.matches.matched(id))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.ids.size_hint()
    }
}

impl DoubleEndedIterator for SetMatchesIntoIter {
    fn next_back(&mut self) -> Option<usize> {
        self.ids.rfind(|&id| self.matches.matched(id))
    }
}

impl FusedIterator for SetMatchesIntoIter {}

/// The patterns [`SetMatches::iter`] gives.
#[derive(Clone, Debug)]
pub struct SetMatchesIter<'a>(PatternSetIter<'a>);

impl Iterator for SetMatchesIter<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        self.0.next().map(|id| id.as_usize())
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl DoubleEndedIterator for SetMatchesIter<'_> {
    fn next_back(&mut self) -> Option<usize> {
        self.0.next_back().map(|id| id.as_usize())
    }
}

impl FusedIterator for SetMatchesIter<'_> {}
