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

use aho_corasick::packed;
use aho_corasick::{
    AhoCorasick, AhoCorasickKind, Anchored, BuildError, FindOverlappingIter, Input, Match,
    MatchKind, Span, StartKind,
};

/// A set of literals, searched the way [`Rule`] picked for it.
#[derive(Debug, Clone)]
pub(crate) enum LiteralScan {
    /// One literal matched as written, on memmem.
    One(memchr::memmem::Finder<'static>),
    /// Teddy over the whole literals, leftmost-first: a hit is the match.
    Whole(packed::Searcher),
    /// One folded literal: memchr for both cases of its rarest byte, then a
    /// compare.
    Rare(Box<Rare>),
    /// Teddy over every ASCII case of each literal's first bytes, a hit
    /// checked against the literals in order.
    Window(Box<Window>),
    /// aho-corasick with the prefilter it picks.
    Automaton(AhoCorasick),
}

/// The folded literals behind a [`LiteralScan::Window`].
#[derive(Debug, Clone)]
pub(crate) struct Window {
    teddy: packed::Searcher,
    /// The literal each Teddy pattern is a case of.
    owner: Box<[usize]>,
    literals: Box<[Box<[u8]>]>,
    /// Each window is its whole literal, so a hit is the match.
    whole: bool,
}

/// The folded literal behind a [`LiteralScan::Rare`].
#[derive(Debug, Clone)]
pub(crate) struct Rare {
    needle: Box<[u8]>,
    /// Where the scanned byte sits in `needle`.
    at: usize,
    lower: u8,
    upper: u8,
}

/// Teddy's most patterns, where packed Teddy and regex-automata stop: rule 0's
/// most literals and rule 2's most window cases.
const TEDDY_PATTERNS: usize = 64;

/// Rule 1's rank line: a byte ranked under it is rare enough to scan for,
/// where regex-syntax draws its own (`hir/literal.rs`).
const RARE_RANK: u8 = 200;

/// The scan a set takes, by the first rule that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rule {
    /// One literal of 1 byte or more, matched as written, on memmem.
    One,
    /// Rule 0: 2 to 64 literals of 2 bytes or more, matched as written, on
    /// Teddy as the regex crate searches them. aho-corasick picks Teddy only
    /// for 3 or more start bytes, and a byte scan otherwise.
    Whole,
    /// Literals matched as written that rule 0 doesn't take, on aho-corasick.
    Exact,
    /// Rule 1: one folded literal whose rarest byte ranks under 200 in both
    /// cases, on memchr for that byte.
    Rare,
    /// Rule 2: 1 to 8 folded literals of 3 bytes or more, on Teddy over the
    /// cases of their first 4 bytes, or 3 when 4 give more than 64. Folded,
    /// aho-corasick scans for single bytes.
    Window,
    /// Rule 3: folded literals rule 2 doesn't take, on aho-corasick's fold.
    Folded,
}

/// The rule for `literals`, matched without ASCII case when `fold` holds.
/// [`Rule::Whole`] and [`Rule::Window`] fall to [`Rule::Exact`] and
/// [`Rule::Folded`] where Teddy can't run, as on wasm32.
pub(super) fn rule<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Rule {
    if fold {
        if let [needle] = literals
            && rarest(needle.as_ref()).is_some()
        {
            Rule::Rare
        } else if window_width(literals).is_some() {
            Rule::Window
        } else {
            Rule::Folded
        }
    } else if let [one] = literals
        && !one.as_ref().is_empty()
    {
        Rule::One
    } else if (2..=TEDDY_PATTERNS).contains(&literals.len())
        && literals.iter().all(|l| l.as_ref().len() >= 2)
    {
        Rule::Whole
    } else {
        Rule::Exact
    }
}

/// `literals` less each that starts with an earlier one, ASCII case aside
/// when `fold`. Leftmost-first takes the earlier at any start both match, so
/// the later never matches.
pub(super) fn undominated<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Vec<&[u8]> {
    let mut kept: Vec<&[u8]> = Vec::with_capacity(literals.len());
    for l in literals {
        let l = l.as_ref();
        let dominated = kept.iter().any(|k| {
            l.get(..k.len()).is_some_and(|head| {
                if fold {
                    head.eq_ignore_ascii_case(k)
                } else {
                    head == *k
                }
            })
        });
        if !dominated {
            kept.push(l);
        }
    }
    kept
}

/// The position of `needle`'s rarest byte, counting the commoner of its two
/// cases. `None` when that byte ranks [`RARE_RANK`] or more.
fn rarest(needle: &[u8]) -> Option<usize> {
    let rank = |b: u8| -> u8 {
        let rank = regex_syntax::hir::literal::rank;
        rank(b.to_ascii_lowercase()).max(rank(b.to_ascii_uppercase()))
    };
    let at = (0..needle.len()).min_by_key(|&i| rank(needle[i]))?;
    (rank(needle[at]) < RARE_RANK).then_some(at)
}

impl Rare {
    /// Rule 1's scan for `needle`, `None` when it doesn't hold.
    fn new(needle: &[u8]) -> Option<Self> {
        let at = rarest(needle)?;
        Some(Self {
            needle: needle.into(),
            at,
            lower: needle[at].to_ascii_lowercase(),
            upper: needle[at].to_ascii_uppercase(),
        })
    }

    /// The first match lying wholly inside `hay[from..to]`, with `from <= to`.
    /// Candidates come in start order, so the first that compares is it.
    /// Out of line, so [`LiteralScan::find_in`] stays small enough to inline.
    #[inline(never)]
    fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let mut scan = from + self.at;
        while scan < to {
            let window = &hay[scan..to];
            let found = if self.lower == self.upper {
                memchr::memchr(self.lower, window)
            } else {
                memchr::memchr2(self.lower, self.upper, window)
            }?;
            let start = scan + found - self.at;
            let end = start + self.needle.len();
            if end <= to && hay[start..end].eq_ignore_ascii_case(&self.needle) {
                return Some(Match::must(0, start..end));
            }
            scan += found + 1;
        }
        None
    }
}

/// Rule 2's window width for `literals`, 4 else 3, `None` when it doesn't hold.
fn window_width<P: AsRef<[u8]>>(literals: &[P]) -> Option<usize> {
    if !(1..=8).contains(&literals.len()) || literals.iter().any(|l| l.as_ref().len() < 3) {
        return None;
    }
    let cases = |width: usize| -> usize {
        literals
            .iter()
            .map(|l| {
                let l = l.as_ref();
                let letters = l[..width.min(l.len())]
                    .iter()
                    .filter(|b| b.is_ascii_alphabetic())
                    .count();
                1_usize << letters
            })
            .sum()
    };
    [4, 3].into_iter().find(|&w| cases(w) <= TEDDY_PATTERNS)
}

/// One literal's search, out of line so [`LiteralScan::find_in`] stays small
/// enough to inline.
#[inline(never)]
fn one_find(
    finder: &memchr::memmem::Finder<'static>,
    hay: &[u8],
    from: usize,
    to: usize,
) -> Option<Match> {
    finder.find(&hay[from..to]).map(|at| {
        let start = from + at;
        Match::must(0, start..start + finder.needle().len())
    })
}

/// Rule 0's search, out of line so [`LiteralScan::find_in`] stays small
/// enough to inline.
#[inline(never)]
fn whole_find(teddy: &packed::Searcher, hay: &[u8], from: usize, to: usize) -> Option<Match> {
    teddy.find_in(
        hay,
        Span {
            start: from,
            end: to,
        },
    )
}

/// Every ASCII case of `bytes`.
fn cases_of(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![Vec::with_capacity(bytes.len())];
    for &b in bytes {
        if b.is_ascii_alphabetic() {
            let upper: Vec<Vec<u8>> = out
                .iter()
                .map(|v| {
                    let mut v = v.clone();
                    v.push(b.to_ascii_uppercase());
                    v
                })
                .collect();
            for v in &mut out {
                v.push(b.to_ascii_lowercase());
            }
            out.extend(upper);
        } else {
            for v in &mut out {
                v.push(b);
            }
        }
    }
    out
}

impl Window {
    /// Rule 2's scan for `literals`, `None` when it doesn't hold or Teddy
    /// can't run.
    fn new<P: AsRef<[u8]>>(literals: &[P]) -> Option<Self> {
        let width = window_width(literals)?;
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut owner: Vec<usize> = Vec::new();
        for (i, l) in literals.iter().enumerate() {
            let l = l.as_ref();
            for case in cases_of(&l[..width.min(l.len())]) {
                if !patterns.contains(&case) {
                    patterns.push(case);
                    owner.push(i);
                }
            }
        }
        let teddy = packed::Config::new()
            .match_kind(packed::MatchKind::LeftmostFirst)
            .builder()
            .extend(&patterns)
            .build()?;
        Some(Self {
            teddy,
            owner: owner.into(),
            literals: literals.iter().map(|l| l.as_ref().into()).collect(),
            whole: literals.iter().all(|l| l.as_ref().len() <= width),
        })
    }

    /// The leftmost-first match lying wholly inside `hay[from..to]`, with
    /// `from <= to`. Every match starts with a window case and Teddy reports
    /// them by start, so the first hit a literal verifies is the leftmost.
    /// Out of line, so [`LiteralScan::find_in`] stays small enough to inline.
    #[inline(never)]
    fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let mut at = from;
        loop {
            let hit = self.teddy.find_in(hay, Span { start: at, end: to })?;
            let start = hit.start();
            if self.whole {
                return Some(Match::must(
                    self.owner[hit.pattern().as_usize()],
                    hit.span(),
                ));
            }
            for (i, l) in self.literals.iter().enumerate() {
                let end = start + l.len();
                if end <= to && hay[start..end].eq_ignore_ascii_case(l) {
                    return Some(Match::must(i, start..end));
                }
            }
            at = start + 1;
        }
    }

    fn memory_usage(&self) -> usize {
        self.teddy.memory_usage()
            + size_of_val::<[usize]>(&self.owner)
            + self
                .literals
                .iter()
                .map(|l| l.len() + size_of::<Box<[u8]>>())
                .sum::<usize>()
    }
}

impl LiteralScan {
    /// The leftmost-first scan for `literals`, matched without ASCII case when
    /// `fold`. `None` when the automaton refuses them.
    pub(crate) fn new<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Option<Self> {
        match rule(literals, fold) {
            Rule::One => {
                if let [one] = literals {
                    let finder = memchr::memmem::Finder::new(one.as_ref()).into_owned();
                    return Some(Self::One(finder));
                }
            }
            Rule::Whole => {
                if let Some(teddy) = packed::Config::new()
                    .match_kind(packed::MatchKind::LeftmostFirst)
                    .builder()
                    .extend(literals)
                    .build()
                {
                    return Some(Self::Whole(teddy));
                }
            }
            Rule::Rare => {
                if let [needle] = literals
                    && let Some(rare) = Rare::new(needle.as_ref())
                {
                    return Some(Self::Rare(Box::new(rare)));
                }
            }
            Rule::Window => {
                if let Some(window) = Window::new(literals) {
                    return Some(Self::Window(Box::new(window)));
                }
            }
            Rule::Exact | Rule::Folded => {}
        }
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
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) => {
                unreachable!("invariant: anchored builds an automaton alone")
            }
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
        Ok(Self::Automaton(build(fold)?))
    }

    /// The first match lying wholly inside `hay[from..to]`, by the kind the
    /// scan was built with. `None` when `from > to`.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "left to the compiler it stays a call, 38 instructions a search on find-set-17"
    )]
    pub(crate) fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        if from > to {
            return None;
        }
        match self {
            Self::One(finder) => one_find(finder, hay, from, to),
            Self::Whole(teddy) => whole_find(teddy, hay, from, to),
            Self::Rare(rare) => rare.find_in(hay, from, to),
            Self::Window(window) => window.find_in(hay, from, to),
            Self::Automaton(ac) => ac.find(Input::new(hay).span(from..to)),
        }
    }

    /// Every non-overlapping match in `hay` in order, as [`Self::find_in`]
    /// finds each.
    pub(crate) const fn find_iter<'m, 'h>(&'m self, hay: &'h [u8]) -> ScanIter<'m, 'h> {
        ScanIter {
            scan: self,
            hay,
            at: 0,
            last: None,
        }
    }

    /// Whether `hay` holds a match.
    pub(crate) fn is_match(&self, hay: &[u8]) -> bool {
        match self {
            Self::One(finder) => finder.find(hay).is_some(),
            Self::Whole(teddy) => teddy.find(hay).is_some(),
            Self::Rare(rare) => rare.find_in(hay, 0, hay.len()).is_some(),
            Self::Window(window) => window.find_in(hay, 0, hay.len()).is_some(),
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
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) => {
                unreachable!("invariant: with_kind builds an automaton alone")
            }
        }
    }

    /// The heap the scan holds, in bytes.
    pub(crate) fn memory_usage(&self) -> usize {
        match self {
            Self::One(finder) => finder.needle().len(),
            Self::Whole(teddy) => teddy.memory_usage(),
            Self::Rare(rare) => size_of::<Rare>() + rare.needle.len(),
            Self::Window(window) => window.memory_usage(),
            Self::Automaton(ac) => ac.memory_usage(),
        }
    }

    /// The automaton aho-corasick built, `None` for Teddy.
    #[cfg(test)]
    pub(crate) fn automaton_kind(&self) -> Option<AhoCorasickKind> {
        match self {
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) => None,
            Self::Automaton(ac) => Some(ac.kind()),
        }
    }
}

/// Every non-overlapping match of a [`LiteralScan`], each search run from the
/// last match's end. An empty match where the last one ended doesn't count,
/// and the search runs again a byte on, as aho-corasick's own iterator does.
pub(crate) struct ScanIter<'m, 'h> {
    scan: &'m LiteralScan,
    hay: &'h [u8],
    at: usize,
    last: Option<usize>,
}

impl Iterator for ScanIter<'_, '_> {
    type Item = Match;

    #[inline]
    fn next(&mut self) -> Option<Match> {
        let len = self.hay.len();
        let mut m = self.scan.find_in(self.hay, self.at, len)?;
        if m.is_empty() && self.last == Some(m.end()) {
            self.at = m.end() + 1;
            m = self.scan.find_in(self.hay, self.at, len)?;
        }
        self.at = m.end();
        self.last = Some(m.end());
        Some(m)
    }
}
