// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/iter.rs
// Purpose:   The iterators a search on a drop-in Regex gives
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt;
use std::iter::FusedIterator;

use regex_automata::meta;
use regex_automata::util::captures::Captures as Slots;

use super::generic::{Captures, Match};
use super::haystack::Haystack;
use super::plan::{self, Plan};
use super::regex::{Planned, Shared};
use crate::sub::strmatch::strmatch::Match as Span;
use crate::sub::strmatch::strmatch::ops::AllCuts;

/// How an iterator finds its next item: on the regex engine as the regex crate
/// does, or on a plan.
#[derive(Debug)]
pub(super) enum Run<E, P> {
    Engine(E),
    Plan(P),
}

/// Where the matches are that [`Regex::find_iter`](super::generic::Regex::find_iter) finds.
pub(super) type Spans<'r, 'h> = Run<meta::FindMatches<'r, 'h>, Walk<'r, 'h>>;

impl Iterator for Spans<'_, '_> {
    type Item = Span;

    #[inline]
    fn next(&mut self) -> Option<Span> {
        match self {
            Self::Engine(it) => it.next().map(|m| Span {
                start: m.start(),
                end: m.end(),
            }),
            Self::Plan(walk) => walk.next(),
        }
    }

    #[inline]
    fn count(self) -> usize {
        match self {
            Self::Engine(it) => it.count(),
            Self::Plan(walk) => walk.count(),
        }
    }
}

/// The matches [`Regex::find_iter`](super::generic::Regex::find_iter) finds.
#[derive(Debug)]
pub struct Matches<'r, 'h, H: ?Sized> {
    pub(super) haystack: &'h H,
    pub(super) run: Spans<'r, 'h>,
}

/// The searches a [`Walk`] makes on its own. Setting up the plan's own run
/// over a text costs about as much as this many short searches.
const WALK_SEARCHES: u8 = 3;

/// The matches of a plan with no regex engine, none of them empty: a search
/// for each of the first few, then the plan's own run over the rest.
pub(super) struct Walk<'r, 'h> {
    plan: &'r Plan,
    hay: &'h [u8],
    /// Where the next search starts, and once `spans` is set where it does.
    at: usize,
    shortest: usize,
    searches: u8,
    /// Boxed so an iterator that never gets here moves few bytes.
    spans: Option<Box<plan::Matches<'r, 'h>>>,
}

impl fmt::Debug for Walk<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Walk")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

impl<'r, 'h> Walk<'r, 'h> {
    #[inline]
    pub(super) const fn new(shared: &'r Shared, hay: &'h [u8]) -> Self {
        let too_long = hay.len() > shared.longest;
        Self {
            plan: &shared.plan,
            hay,
            at: if too_long { hay.len() } else { 0 },
            shortest: shared.shortest,
            searches: WALK_SEARCHES,
            spans: None,
        }
    }

    /// Hands what is left to the plan's own run, unless it is too short for a
    /// match. Out of line: in [`Self::next`] the check cost each piece of a
    /// `split` 3 instructions.
    #[inline(never)]
    fn start_run(&mut self) {
        let rest = &self.hay[self.at..];
        if rest.len() >= self.shortest {
            self.spans = Some(Box::new(self.plan.matches(rest, true)));
        }
    }
}

impl Iterator for Walk<'_, '_> {
    type Item = Span;

    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "as a call it cost each iterator 20 to 75 instructions over a short text"
    )]
    fn next(&mut self) -> Option<Span> {
        if let Some(spans) = &mut self.spans {
            return spans.next().map(|m| Span {
                start: self.at + m.start,
                end: self.at + m.end,
            });
        }
        if self.hay.len() - self.at < self.shortest {
            return None;
        }
        let found = self.plan.find_next(self.hay, self.at);
        self.at = found.map_or(self.hay.len(), |m| m.end);
        self.searches -= 1;
        if self.searches == 0 {
            self.start_run();
        }
        found
    }

    #[inline]
    fn count(mut self) -> usize {
        let mut n = 0;
        while self.spans.is_none() {
            if self.next().is_none() {
                return n;
            }
            n += 1;
        }
        // Called on what's in the box, as a `Box` counts one `next` at a time.
        n + self.spans.map_or(0, |spans| (*spans).count())
    }
}

impl<'h, H: Haystack + ?Sized> Iterator for Matches<'_, 'h, H> {
    type Item = Match<&'h H>;

    #[inline]
    fn next(&mut self) -> Option<Match<&'h H>> {
        let m = self.run.next()?;
        Some(Match::new(self.haystack, m.start, m.end))
    }

    /// Finds each match's end alone, which costs less than its span.
    #[inline]
    fn count(self) -> usize {
        self.run.count()
    }
}

impl<H: Haystack + ?Sized> FusedIterator for Matches<'_, '_, H> {}

/// The groups of the matches
/// [`Regex::captures_iter`](super::generic::Regex::captures_iter) finds.
#[derive(Debug)]
pub struct CaptureMatches<'r, 'h, H: ?Sized> {
    pub(super) haystack: &'h H,
    pub(super) run: Run<meta::CapturesMatches<'r, 'h>, (&'r Planned, Walk<'r, 'h>)>,
}

impl<'h, H: Haystack + ?Sized> Iterator for CaptureMatches<'_, 'h, H> {
    type Item = Captures<&'h H>;

    #[inline]
    fn next(&mut self) -> Option<Captures<&'h H>> {
        let (slots, static_len) = match &mut self.run {
            Run::Engine(it) => (it.next()?, it.regex().static_captures_len()),
            Run::Plan((planned, walk)) => {
                let m = walk.next()?;
                let mut slots = Slots::all(planned.shared.info.clone());
                planned.read_at(walk.hay, m, &mut slots);
                (slots, planned.shared.static_len)
            }
        };
        Some(Captures {
            haystack: self.haystack,
            slots,
            static_len,
        })
    }

    /// Finds each match's end alone, and reads no groups.
    #[inline]
    fn count(self) -> usize {
        match self.run {
            Run::Engine(it) => it.count(),
            Run::Plan((_, walk)) => walk.count(),
        }
    }
}

impl<H: Haystack + ?Sized> FusedIterator for CaptureMatches<'_, '_, H> {}

/// The text between matches, which
/// [`Regex::split`](super::generic::Regex::split) gives.
#[derive(Debug)]
pub struct Split<'r, 'h, H: ?Sized> {
    pub(super) haystack: &'h H,
    pub(super) cuts: AllCuts<Spans<'r, 'h>>,
}

impl<'h, H: Haystack + ?Sized> Iterator for Split<'_, 'h, H> {
    type Item = &'h H;

    #[inline]
    fn next(&mut self) -> Option<&'h H> {
        self.cuts.next().map(|cut| &self.haystack[cut])
    }
}

impl<H: Haystack + ?Sized> FusedIterator for Split<'_, '_, H> {}

/// The text between matches up to a limit, which
/// [`Regex::splitn`](super::generic::Regex::splitn) gives.
#[derive(Debug)]
pub struct SplitN<'r, 'h, H: ?Sized> {
    pub(super) split: Split<'r, 'h, H>,
    /// The most pieces still to give.
    pub(super) limit: usize,
}

impl<'h, H: Haystack + ?Sized> Iterator for SplitN<'_, 'h, H> {
    type Item = &'h H;

    #[inline]
    fn next(&mut self) -> Option<&'h H> {
        self.limit = self.limit.checked_sub(1)?;
        if self.limit > 0 {
            return self.split.next();
        }
        self.split.cuts.rest().map(|cut| &self.split.haystack[cut])
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.limit))
    }
}

impl<H: Haystack + ?Sized> FusedIterator for SplitN<'_, '_, H> {}
