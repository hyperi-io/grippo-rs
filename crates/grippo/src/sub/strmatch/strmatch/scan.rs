// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/scan.rs
// Purpose:   The one place a literal set's scan is chosen
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! How a set of literals is searched, picked once when the set is built.
//!
//! strmatch's literal plans and merged sets, the signature automata and
//! scrub's stopwords and keywords build here. [`LiteralScan::with_kind`]
//! takes the first rule that holds, and each caller keeps the match kind and
//! automaton it asked for.

use aho_corasick::{
    AhoCorasick, AhoCorasickKind, Anchored, BuildError, FindOverlappingIter, Input, Match,
    MatchKind, StartKind,
};

/// A set of literals, searched the way [`Rule`] picked for it.
#[derive(Debug, Clone)]
pub(crate) enum LiteralScan {
    /// aho-corasick with the prefilter it picks.
    Automaton(AhoCorasick),
}

/// The scan a set takes, by the first rule that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rule {
    /// Rule 0: literals matched as written. aho-corasick keeps memmem, Teddy
    /// and its byte scans for them.
    Exact,
    /// Rule 3: literals matched without ASCII case, on aho-corasick's fold.
    Folded,
}

/// The rule for a set, matched without ASCII case when `fold` holds.
pub(super) const fn rule(fold: bool) -> Rule {
    if fold { Rule::Folded } else { Rule::Exact }
}

impl LiteralScan {
    /// The leftmost-first scan for `literals`, matched without ASCII case when
    /// `fold`. `None` when the automaton refuses them.
    pub(crate) fn new<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Option<Self> {
        Self::with_kind(literals, fold, MatchKind::LeftmostFirst, None).ok()
    }

    /// The leftmost-first scan for `literals` at the start of a haystack
    /// alone, searched by [`Self::find_at_start`]. `None` when the automaton
    /// refuses them.
    pub(crate) fn anchored<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Option<Self> {
        AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .ascii_case_insensitive(fold)
            .start_kind(StartKind::Anchored)
            .build(literals)
            .ok()
            .map(Self::Automaton)
    }

    /// The literal `hay` starts with that the scan prefers, in one anchored
    /// walk. The scan is one [`Self::anchored`] built.
    pub(crate) fn find_at_start(&self, hay: &[u8]) -> Option<Match> {
        match self {
            Self::Automaton(ac) => ac.find(Input::new(hay).anchored(Anchored::Yes)),
        }
    }

    /// The scan for `literals` under `kind`, on the automaton `automaton`
    /// names, or the one aho-corasick picks when it is `None`.
    ///
    /// # Errors
    ///
    /// The automaton refuses the literals.
    pub(crate) fn with_kind<P: AsRef<[u8]>>(
        literals: &[P],
        fold: bool,
        kind: MatchKind,
        automaton: Option<AhoCorasickKind>,
    ) -> Result<Self, BuildError> {
        let build = |folded: bool| {
            AhoCorasick::builder()
                .match_kind(kind)
                .kind(automaton)
                .ascii_case_insensitive(folded)
                .build(literals)
        };
        Ok(match rule(fold) {
            Rule::Exact => Self::Automaton(build(false)?),
            Rule::Folded => Self::Automaton(build(true)?),
        })
    }

    /// The first match lying wholly inside `hay[from..to]`, by the kind the
    /// scan was built with. `literals` and `fold` are the ones it was built
    /// from. `None` when `from > to`.
    #[inline]
    #[expect(
        unused_variables,
        reason = "only a scan that verifies its candidates reads them"
    )]
    pub(crate) fn find_in(
        &self,
        literals: &[Box<[u8]>],
        fold: bool,
        hay: &[u8],
        from: usize,
        to: usize,
    ) -> Option<Match> {
        if from > to {
            return None;
        }
        match self {
            Self::Automaton(ac) => ac.find(Input::new(hay).span(from..to)),
        }
    }

    /// Every non-overlapping match in `hay` in order, as [`Self::find_in`]
    /// finds each.
    pub(crate) const fn find_iter<'m, 'h>(
        &'m self,
        literals: &'m [Box<[u8]>],
        fold: bool,
        hay: &'h [u8],
    ) -> ScanIter<'m, 'h> {
        ScanIter {
            scan: self,
            literals,
            fold,
            hay,
            at: 0,
            last: None,
        }
    }

    /// Whether `hay` holds a match.
    pub(crate) fn is_match(&self, hay: &[u8]) -> bool {
        match self {
            Self::Automaton(ac) => ac.is_match(hay),
        }
    }

    /// Every match in `hay`, overlapping ones included, by end. The scan has
    /// to be built with [`MatchKind::Standard`].
    pub(crate) fn find_overlapping_iter<'a, 'h>(
        &'a self,
        hay: &'h [u8],
    ) -> FindOverlappingIter<'a, 'h> {
        match self {
            Self::Automaton(ac) => ac.find_overlapping_iter(hay),
        }
    }

    /// The heap the scan holds, in bytes.
    pub(crate) fn memory_usage(&self) -> usize {
        match self {
            Self::Automaton(ac) => ac.memory_usage(),
        }
    }

    /// The automaton aho-corasick built.
    #[cfg(test)]
    pub(crate) fn automaton_kind(&self) -> AhoCorasickKind {
        match self {
            Self::Automaton(ac) => ac.kind(),
        }
    }
}

/// Every non-overlapping match of a [`LiteralScan`], each search run from the
/// last match's end. An empty match where the last one ended doesn't count,
/// and the search runs again a byte on, as aho-corasick's own iterator does.
pub(crate) struct ScanIter<'m, 'h> {
    scan: &'m LiteralScan,
    literals: &'m [Box<[u8]>],
    fold: bool,
    hay: &'h [u8],
    at: usize,
    last: Option<usize>,
}

impl Iterator for ScanIter<'_, '_> {
    type Item = Match;

    #[inline]
    fn next(&mut self) -> Option<Match> {
        let len = self.hay.len();
        let mut m = self
            .scan
            .find_in(self.literals, self.fold, self.hay, self.at, len)?;
        if m.is_empty() && self.last == Some(m.end()) {
            self.at = m.end() + 1;
            m = self
                .scan
                .find_in(self.literals, self.fold, self.hay, self.at, len)?;
        }
        self.at = m.end();
        self.last = Some(m.end());
        Some(m)
    }
}
