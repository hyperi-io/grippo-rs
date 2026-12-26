// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/backtrack.rs
// Purpose:   Grok patterns on fancy-regex: those the linear engine refuses, and lookaround reads
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use fancy_regex::{Expr, Regex};
use regex_automata::util::primitives::NonMaxUsize;

use super::plan::keeps_repeats;
use super::scratch;
use super::{Capture, Expanded};
use crate::sub::core::lease::Lease;
use crate::sub::grok::parse::{FieldSink, ParseError};
use crate::sub::grok::strmatch::broken::{self, Reader};
use crate::sub::grok::strmatch::repeats_rewritten;

#[cfg(test)]
thread_local! {
    /// fancy-regex searches this thread has run.
    pub(super) static SEARCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The patterns a list opted into backtracking, each searched on its own.
#[cfg(feature = "backtracking")]
pub(super) struct Backtracking {
    patterns: Vec<Pattern>,
}

/// One pattern on fancy-regex, expanded with its lookarounds as written.
pub(super) struct Pattern {
    /// Its place in the list, which breaks a tie between equal starts.
    index: usize,
    regex: Regex,
    /// The capture behind each group index, `None` for one that names no field.
    groups: Vec<Option<Capture>>,
}

/// The earliest match of a pattern, or of the backtracking patterns.
pub(super) struct Hit<'p> {
    pub(super) start: usize,
    pub(super) index: usize,
    /// Each group's start and end.
    slots: Lease<Vec<Option<NonMaxUsize>>>,
    groups: &'p [Option<Capture>],
}

/// The error of a record that ran out of backtracks.
pub(super) const fn spent() -> ParseError {
    ParseError::Limit {
        what: "the backtracking budget",
    }
}

impl Pattern {
    /// Compile `expanded`, pattern `index`, with `limit` backtracks a search.
    pub(super) fn new(
        index: usize,
        expanded: &Expanded,
        limit: usize,
    ) -> Result<Self, Box<fancy_regex::Error>> {
        let regex = &expanded.regex;
        let optimize = keeps_repeats(regex).is_some()
            || Expr::parse_tree(regex).is_ok_and(|t| !repeats_rewritten(&t.expr));
        let regex = broken::builder(regex)
            .backtrack_limit(limit)
            .optimize(optimize)
            .build()
            .map_err(Box::new)?;
        let groups = regex
            .capture_names()
            .map(|name| expanded.capture(name))
            .collect();
        Ok(Self {
            index,
            regex,
            groups,
        })
    }

    /// The leftmost match that starts at `from` or later, in one search, so
    /// the backtrack limit covers every start it tries.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] when the search passes the limit.
    pub(super) fn search_from(
        &self,
        input: &[u8],
        from: usize,
    ) -> Result<Option<Hit<'_>>, ParseError> {
        #[cfg(test)]
        SEARCHES.with(|n| n.set(n.get() + 1));
        let mut slots = scratch::slots(2 * self.groups.len());
        // `run` checks the line first, so one that isn't UTF-8 is searched once.
        let found = Reader::run(&self.regex, input).captures::<false>(from, |i, m| {
            slots[2 * i] = m.and_then(|m| NonMaxUsize::new(m.start));
            slots[2 * i + 1] = m.and_then(|m| NonMaxUsize::new(m.end));
        });
        if !found.map_err(|_| spent())? {
            return Ok(None);
        }
        Ok(Some(Hit {
            start: slots[0].map_or(from, NonMaxUsize::get),
            index: self.index,
            slots,
            groups: &self.groups,
        }))
    }
}

#[cfg(feature = "backtracking")]
impl Backtracking {
    /// The patterns at places `slow` in the list, from their expansions with
    /// the lookarounds as written, `limit` backtracks a search. `None` for
    /// no pattern.
    pub(super) fn new(
        slow: &[usize],
        rendered: &[Option<Expanded>],
        limit: usize,
    ) -> Result<Option<Self>, Box<fancy_regex::Error>> {
        let patterns = slow
            .iter()
            .filter_map(|&i| Some((i, rendered.get(i)?.as_ref()?)))
            .map(|(i, e)| Pattern::new(i, e, limit))
            .collect::<Result<Vec<Pattern>, Box<fancy_regex::Error>>>()?;
        Ok((!patterns.is_empty()).then_some(Self { patterns }))
    }

    /// Whether the pattern at `index` in the list runs here.
    pub(super) fn holds(&self, index: usize) -> bool {
        self.patterns.iter().any(|p| p.index == index)
    }

    /// The match that starts earliest, a tie going to the pattern listed
    /// first, where it beats `rival`, the other tier's start and place in the
    /// list. A pattern that can't beat it isn't searched.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] when a search passes its backtrack limit.
    pub(super) fn search(
        &self,
        input: &[u8],
        rival: Option<(usize, usize)>,
    ) -> Result<Option<Hit<'_>>, ParseError> {
        let mut best: Option<Hit<'_>> = None;
        for p in &self.patterns {
            // Nothing starts before 0, and a tie goes to the earlier pattern.
            let bound = best.as_ref().map(|b| (b.start, b.index)).or(rival);
            if bound.is_some_and(|(start, index)| start == 0 && index < p.index) {
                continue;
            }
            let Some(hit) = p.search_from(input, 0)? else {
                continue;
            };
            if bound.is_none_or(|first| (hit.start, hit.index) < first) {
                best = Some(hit);
            }
        }
        Ok(best)
    }
}

impl Hit<'_> {
    /// Write the match's fields to `out`.
    pub(super) fn write<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>) {
        for (capture, span) in self.groups.iter().zip(self.slots.as_chunks().0) {
            if let (Some(c), &[Some(start), Some(end)]) = (capture, span) {
                c.write(&input[start.get()..end.get()], out);
            }
        }
    }
}
