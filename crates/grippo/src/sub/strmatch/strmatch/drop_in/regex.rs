// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/regex.rs
// Purpose:   The drop-in Regex and its searches
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;
use std::sync::{Arc, LazyLock, OnceLock};

use regex_automata::util::captures::{Captures as Slots, GroupInfo};
use regex_automata::util::primitives::PatternID;
use regex_automata::{Anchored, Input, meta};

use super::builder::Settings;
use super::generic::{CaptureMatches, Captures, Match, Matches, Split, SplitN};
use super::haystack::Haystack;
use super::iter::{Run, Walk};
use super::plan::{Plan, REGEX_COST_ROW, ShapeOp};
use super::{CaptureLocations, CaptureNames, Error};
use crate::sub::strmatch::cost::{self, Cost};
use crate::sub::strmatch::strmatch::chain::Chain;
use crate::sub::strmatch::strmatch::ops::{AllCuts, set_whole};
use crate::sub::strmatch::strmatch::{Match as Span, Tier};

/// A compiled pattern that searches an `H`: `str` or `[u8]`.
///
/// On `str` every offset it gives is on a character boundary. A clone shares
/// the compiled pattern and has search caches of its own.
pub struct Regex<H: ?Sized> {
    pub(super) search: Search,
    pub(super) pattern: Arc<str>,
    pub(super) haystack: PhantomData<fn(&H)>,
}

/// What answers a pattern's searches. A clone of either has search caches of its own.
#[derive(Clone)]
pub enum Search {
    /// The regex engine, called as the regex crate calls it.
    Engine(meta::Regex),
    Plan(Planned),
}

/// A plan with no regex engine in its search. No match of one is empty.
#[derive(Debug)]
pub struct Planned {
    pub(super) shared: Arc<Shared>,
    /// Reads the groups of a match inside its span, for a pattern that has any.
    pub(super) groups: Option<meta::Regex>,
    /// The regex engine on this pattern, built by the first call of [`Regex::shortest_match`] on
    /// a set of literals or a chain. Boxed because a cell in the [`Regex`] itself has `captures` read its
    /// fields again after each write, 10 instructions a call.
    pub(super) engine: Box<OnceLock<Option<meta::Regex>>>,
}

impl Clone for Planned {
    fn clone(&self) -> Self {
        let shared = &self.shared;
        // The one plan with caches in it.
        let shared = shared.plan.chain().map_or_else(
            || Arc::clone(shared),
            |chain| {
                let first = Arc::clone(shared.first.as_ref().unwrap_or(shared));
                let from = Arc::clone(&first);
                let own = move || {
                    let chain = from.plan.chain().map(Chain::own_regex);
                    chain.unwrap_or_else(|| unreachable!("invariant: the plan is a chain"))
                };
                let chain = chain.with_regex(LazyLock::new(Box::new(own)));
                Arc::new(Shared {
                    plan: Plan::Shape(ShapeOp::Chain(Box::new(chain))),
                    info: shared.info.clone(),
                    settings: shared.settings.clone(),
                    first: Some(first),
                    ..**shared
                })
            },
        );
        Self {
            shared,
            groups: self.groups.clone(),
            engine: self.engine.clone(),
        }
    }
}

/// What the clones of a [`Planned`] share when its plan has no caches.
pub struct Shared {
    pub(super) plan: Plan,
    pub(super) info: GroupInfo,
    pub(super) tier: Tier,
    /// Groups every match sets, counting group 0. `None` when it varies.
    pub(super) static_len: Option<usize>,
    /// The fewest bytes a match spans.
    pub(super) shortest: usize,
    /// The most bytes a text can have and match, for a pattern that takes all of it.
    pub(super) longest: usize,
    pub(super) settings: Settings,
    /// What a clone copies its regex from, never another clone, so none keeps a line of them alive.
    pub(super) first: Option<Arc<Self>>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared")
            .field("tier", &self.tier)
            .finish_non_exhaustive()
    }
}

impl Shared {
    /// The first match in `input`, which runs to its haystack's end.
    #[inline]
    fn find(&self, input: &Input<'_>) -> Option<Span> {
        if self.rules_out(input) {
            None
        } else if input.start() == 0 {
            self.plan.find_other(input.haystack())
        } else {
            self.plan
                .find_from(input.haystack(), input.start())
                .ok()
                .flatten()
        }
    }

    #[inline]
    fn is_match(&self, input: &Input<'_>) -> bool {
        if input.start() == 0 {
            !self.rules_out(input) && self.plan.is_match_other(input.haystack())
        } else {
            self.find(input).is_some()
        }
    }

    /// Whether no match fits in `input`, which costs less to ask than a search does to start.
    #[inline]
    fn rules_out(&self, input: &Input<'_>) -> bool {
        let len = input.get_span().len();
        len < self.shortest || len > self.longest
    }
}

impl Planned {
    /// The groups of the first match in `input`, in `slots`.
    #[inline]
    fn read(&self, input: &Input<'_>, slots: &mut Slots) {
        match self.shared.find(input) {
            Some(m) => self.read_at(input.haystack(), m, slots),
            None => slots.set_pattern(None),
        }
    }

    /// The groups of the match at `m`, in `slots`.
    #[inline]
    pub(super) fn read_at(&self, hay: &[u8], m: Span, slots: &mut Slots) {
        if let Some(regex) = &self.groups {
            let input = Input::new(hay).span(m.start..m.end).anchored(Anchored::Yes);
            regex.search_captures(&input, slots);
            if slots.is_match() {
                return;
            }
        } else if let Some(chain) = self.shared.plan.chain() {
            return chain.read_groups(hay, m, slots);
        }
        set_whole(m, &self.shared.info, slots);
    }
}

impl<H: Haystack + ?Sized> Regex<H> {
    /// Compiles `pattern`.
    ///
    /// # Errors
    ///
    /// [`Error::Syntax`] when the pattern isn't a valid regex, and
    /// [`Error::CompiledTooBig`] when it compiles past 10 MB.
    pub fn new(pattern: &str) -> Result<Self, Error> {
        Settings::new::<H>().one(pattern)
    }

    /// The tier the pattern's plan runs on, which the regex crate doesn't have.
    #[must_use]
    pub fn tier(&self) -> Tier {
        match &self.search {
            Search::Engine(_) => Tier::Regex,
            Search::Plan(planned) => planned.shared.tier,
        }
    }

    /// What a search costs on the reference host, which the regex crate
    /// doesn't have. `None` for a plan with no measured row.
    #[must_use]
    pub fn cost(&self) -> Option<Cost> {
        match &self.search {
            Search::Engine(_) => cost::of(REGEX_COST_ROW),
            Search::Plan(planned) => planned.shared.plan.cost_row().and_then(cost::of),
        }
    }

    /// Whether `haystack` holds a match.
    #[inline]
    #[must_use]
    pub fn is_match(&self, haystack: &H) -> bool {
        self.is_match_at(haystack, 0)
    }

    /// The first match in `haystack`.
    #[inline]
    #[must_use]
    pub fn find<'h>(&self, haystack: &'h H) -> Option<Match<&'h H>> {
        self.find_at(haystack, 0)
    }

    /// Every match in order, none overlapping, each found as the iterator is
    /// advanced.
    #[inline]
    #[must_use]
    pub fn find_iter<'r, 'h>(&'r self, haystack: &'h H) -> Matches<'r, 'h, H> {
        let hay: &'h [u8] = haystack.as_ref();
        Matches {
            haystack,
            run: match &self.search {
                Search::Engine(regex) => Run::Engine(regex.find_iter(hay)),
                Search::Plan(planned) => Run::Plan(Walk::new(&planned.shared, hay)),
            },
        }
    }

    /// The first match's groups.
    #[inline]
    #[must_use]
    pub fn captures<'h>(&self, haystack: &'h H) -> Option<Captures<&'h H>> {
        self.captures_at(haystack, 0)
    }

    /// Every match's groups in order, each found as the iterator is advanced.
    #[inline]
    #[must_use]
    pub fn captures_iter<'r, 'h>(&'r self, haystack: &'h H) -> CaptureMatches<'r, 'h, H> {
        let hay: &'h [u8] = haystack.as_ref();
        CaptureMatches {
            haystack,
            run: match &self.search {
                Search::Engine(regex) => Run::Engine(regex.captures_iter(hay)),
                Search::Plan(planned) => Run::Plan((planned, Walk::new(&planned.shared, hay))),
            },
        }
    }

    /// The text between matches, in order. A match at either end of
    /// `haystack`, or beside another, gives an empty piece.
    #[inline]
    #[must_use]
    pub fn split<'r, 'h>(&'r self, haystack: &'h H) -> Split<'r, 'h, H> {
        let matches = self.find_iter(haystack).run;
        let cuts = AllCuts::new(matches, haystack.as_ref().len());
        Split { haystack, cuts }
    }

    /// [`Self::split`] into `limit` pieces at most, the last holding all that
    /// is left.
    #[inline]
    #[must_use]
    pub fn splitn<'r, 'h>(&'r self, haystack: &'h H, limit: usize) -> SplitN<'r, 'h, H> {
        let split = self.split(haystack);
        SplitN { split, limit }
    }

    /// Where the search knew there was a match, at or before the end
    /// [`Self::find`] gives. The offset can change with the engine that runs.
    #[inline]
    #[must_use]
    pub fn shortest_match(&self, haystack: &H) -> Option<usize> {
        self.shortest_match_at(haystack, 0)
    }

    /// [`Self::shortest_match`] from `start` on, with the text before it in
    /// view of `^` and `\b`.
    ///
    /// # Panics
    ///
    /// When `start` is more than one past the end of `haystack`.
    #[inline]
    #[must_use]
    pub fn shortest_match_at(&self, haystack: &H, start: usize) -> Option<usize> {
        let input = haystack.input(start).earliest(true);
        match &self.search {
            Search::Engine(regex) => regex.search_half(&input).map(|m| m.offset()),
            Search::Plan(planned) => {
                let shared = &planned.shared;
                // In a set of literals or a chain the engine knows of a match before the leftmost
                // one ends, and where depends on the engine.
                if (matches!(shared.plan, Plan::LiteralOnly { .. })
                    || shared.plan.chain().is_some())
                    && let Some(engine) = planned
                        .engine
                        .get_or_init(|| shared.settings.engine(&self.pattern).ok())
                {
                    return engine.search_half(&input).map(|m| m.offset());
                }
                shared.find(&input).map(|m| m.end)
            }
        }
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
        let input = haystack.input(start);
        match &self.search {
            Search::Engine(regex) => regex.is_match(input),
            Search::Plan(planned) => planned.shared.is_match(&input),
        }
    }

    /// [`Self::find`] from `start` on, with the text before it in view of `^`
    /// and `\b`.
    ///
    /// # Panics
    ///
    /// When `start` is more than one past the end of `haystack`.
    #[inline]
    #[must_use]
    pub fn find_at<'h>(&self, haystack: &'h H, start: usize) -> Option<Match<&'h H>> {
        let input = haystack.input(start);
        match &self.search {
            Search::Engine(regex) => regex
                .search(&input)
                .map(|m| Match::new(haystack, m.start(), m.end())),
            Search::Plan(planned) => planned
                .shared
                .find(&input)
                .map(|m| Match::new(haystack, m.start, m.end)),
        }
    }

    /// Room for one match's groups.
    #[inline]
    fn slots(&self) -> Slots {
        match &self.search {
            Search::Engine(regex) => regex.create_captures(),
            Search::Plan(planned) => Slots::all(planned.shared.info.clone()),
        }
    }

    /// The pattern's groups.
    #[inline]
    fn info(&self) -> &GroupInfo {
        match &self.search {
            Search::Engine(regex) => regex.group_info(),
            Search::Plan(planned) => &planned.shared.info,
        }
    }

    /// The groups of the first match that starts at `start` or later, in `slots`.
    #[inline]
    fn read(&self, haystack: &H, start: usize, slots: &mut Slots) {
        let input = haystack.input(start);
        match &self.search {
            Search::Engine(regex) => regex.search_captures(&input, slots),
            Search::Plan(planned) => planned.read(&input, slots),
        }
    }

    /// [`Self::captures`] from `start` on, with the text before it in view of
    /// `^` and `\b`.
    ///
    /// # Panics
    ///
    /// When `start` is more than one past the end of `haystack`.
    #[inline]
    #[must_use]
    pub fn captures_at<'h>(&self, haystack: &'h H, start: usize) -> Option<Captures<&'h H>> {
        let slots = if let Search::Plan(planned) = &self.search {
            // The search runs first, so a miss makes no slots.
            let input = haystack.input(start);
            let found = planned.shared.find(&input)?;
            let mut slots = self.slots();
            planned.read_at(input.haystack(), found, &mut slots);
            slots
        } else {
            let mut slots = self.slots();
            self.read(haystack, start, &mut slots);
            slots.is_match().then_some(slots)?
        };
        Some(Captures {
            haystack,
            slots,
            static_len: self.static_captures_len(),
        })
    }

    /// The first match, its groups' offsets written to `locs`. Reusing one
    /// `locs` saves the allocation each [`Captures`] makes.
    ///
    /// # Panics
    ///
    /// It can panic when `locs` came from another regex.
    #[inline]
    pub fn captures_read<'h>(
        &self,
        locs: &mut CaptureLocations,
        haystack: &'h H,
    ) -> Option<Match<&'h H>> {
        self.captures_read_at(locs, haystack, 0)
    }

    /// [`Self::captures_read`] from `start` on, with the text before it in
    /// view of `^` and `\b`.
    ///
    /// # Panics
    ///
    /// When `start` is more than one past the end of `haystack`. It can panic
    /// when `locs` came from another regex.
    #[inline]
    pub fn captures_read_at<'h>(
        &self,
        locs: &mut CaptureLocations,
        haystack: &'h H,
        start: usize,
    ) -> Option<Match<&'h H>> {
        self.read(haystack, start, &mut locs.0);
        locs.0
            .get_match()
            .map(|m| Match::new(haystack, m.start(), m.end()))
    }

    #[doc(hidden)]
    pub fn read_captures_at<'h>(
        &self,
        locs: &mut CaptureLocations,
        haystack: &'h H,
        start: usize,
    ) -> Option<Match<&'h H>> {
        self.captures_read_at(locs, haystack, start)
    }

    /// The pattern as given.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// Each group's name in order, `None` for one without. The first is group
    /// 0, the whole match, which has no name.
    #[inline]
    #[must_use]
    pub fn capture_names(&self) -> CaptureNames<'_> {
        CaptureNames(self.info().pattern_names(PatternID::ZERO))
    }

    /// How many groups the pattern has, counting group 0.
    #[inline]
    #[must_use]
    pub fn captures_len(&self) -> usize {
        self.info().group_len(PatternID::ZERO)
    }

    /// How many groups every match sets, counting group 0. `None` when it
    /// depends on the match.
    #[inline]
    #[must_use]
    pub fn static_captures_len(&self) -> Option<usize> {
        match &self.search {
            Search::Engine(regex) => regex.static_captures_len(),
            Search::Plan(planned) => planned.shared.static_len,
        }
    }

    /// Room for this regex's group offsets, for [`Self::captures_read`].
    #[inline]
    #[must_use]
    pub fn capture_locations(&self) -> CaptureLocations {
        CaptureLocations(self.slots())
    }

    #[doc(hidden)]
    #[must_use]
    pub fn locations(&self) -> CaptureLocations {
        self.capture_locations()
    }
}

impl<H: ?Sized> Clone for Regex<H> {
    fn clone(&self) -> Self {
        Self {
            search: self.search.clone(),
            pattern: Arc::clone(&self.pattern),
            haystack: PhantomData,
        }
    }
}

impl<H: ?Sized> fmt::Display for Regex<H> {
    /// The pattern as given.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pattern)
    }
}

impl<H: ?Sized> fmt::Debug for Regex<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Regex").field(&&*self.pattern).finish()
    }
}

impl<H: Haystack + ?Sized> FromStr for Regex<H> {
    type Err = Error;

    fn from_str(pattern: &str) -> Result<Self, Error> {
        Self::new(pattern)
    }
}

impl<H: Haystack + ?Sized> TryFrom<&str> for Regex<H> {
    type Error = Error;

    fn try_from(pattern: &str) -> Result<Self, Error> {
        Self::new(pattern)
    }
}

impl<H: Haystack + ?Sized> TryFrom<String> for Regex<H> {
    type Error = Error;

    fn try_from(pattern: String) -> Result<Self, Error> {
        Self::new(&pattern)
    }
}
