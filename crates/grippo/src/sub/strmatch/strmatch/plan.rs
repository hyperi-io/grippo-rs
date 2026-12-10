// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/plan.rs
// Purpose:   Plan enum + match-time dispatch for strmatch
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The `Plan` chosen by the classifier and the match dispatch
//! that fires it on a haystack.
//!
//! The variants -- `LiteralOnly` / `Shape` / `Meta` / `Backtrack` -- map to
//! the public [`super::Tier`]. `LineEnd` wraps one of the first three
//! to read `$` as Java's. Match-time dispatch is a single `match` per call.
//! Each arm is one or two instructions for the literal and shape tiers.

use aho_corasick::AhoCorasick;
use regex_automata::Input;
use regex_automata::util::captures::GroupInfo;
use regex_automata::util::iter::Searcher;
use regex_automata::util::primitives::{NonMaxUsize, PatternID};

use super::Match;
use super::cached::{CachedRegex, Lease};
use super::dialect::Terminators;
use crate::sub::kernel::kernel::ByteClass;

/// Where in the haystack a match must occur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Anchor {
    /// `/foo/` -- anywhere in the haystack.
    Anywhere,
    /// `/^foo/` -- match must start at byte 0.
    AtStart,
    /// `/foo$/` -- match must end at `hay.len()`.
    AtEnd,
    /// `/^foo$/` -- match must cover the whole haystack.
    Exact,
}

/// Up-to-3-byte set, for `[xy]` and `[xyz]` on the shape tier. `n` is the
/// live count, and bytes past it are zero.
#[derive(Debug, Clone, Copy)]
pub(super) struct SmallByteSet {
    bytes: [u8; 3],
    n: u8,
}

impl SmallByteSet {
    /// `None` unless `src` holds 1 to 3 bytes.
    pub(super) fn new(src: &[u8]) -> Option<Self> {
        let n = match src.len() {
            1 => 1,
            2 => 2,
            3 => 3,
            _ => return None,
        };
        let mut bytes = [0_u8; 3];
        bytes[..src.len()].copy_from_slice(src);
        Some(Self { bytes, n })
    }

    #[inline]
    pub(super) fn contains_any_in(self, hay: &[u8]) -> Option<usize> {
        match self.n {
            1 => memchr::memchr(self.bytes[0], hay),
            2 => memchr::memchr2(self.bytes[0], self.bytes[1], hay),
            3 => memchr::memchr3(self.bytes[0], self.bytes[1], self.bytes[2], hay),
            _ => None,
        }
    }

    #[inline]
    pub(super) const fn n(self) -> u8 {
        self.n
    }

    #[inline]
    pub(super) const fn byte(self, i: usize) -> u8 {
        self.bytes[i]
    }
}

/// A shape-tier pattern, dispatched with byte ops and no regex engine.
///
/// `Contains(Finder)` is boxed because the `memmem::Finder` carries
/// pre-computed search tables that can be hundreds of bytes. The other
/// variants are small. Boxing keeps `ShapeOp` itself one cache line so
/// dispatch doesn't pay for cold variant data.
#[derive(Debug, Clone)]
pub(super) enum ShapeOp {
    /// `/x/` -- single byte, anywhere.
    ContainsByte(u8),
    /// `/[xy]/` or `/[xyz]/`.
    ByteSet(SmallByteSet),
    /// `/foo/` -- multi-byte literal, anywhere. Pre-compiled needle.
    Contains(Box<memchr::memmem::Finder<'static>>),
    /// `/^foo/` -- anchored at start.
    StartsWith(Box<[u8]>),
    /// `/^[0-7]/`, `/^[A-Z]{2}-/` -- one ASCII class per byte from the start.
    StartClasses(Box<[ByteClass]>),
    /// `/foo$/` -- anchored at end.
    EndsWith(Box<[u8]>),
    /// `/^foo$/` -- must cover the whole haystack.
    ExactMatch(Box<[u8]>),
}

/// The dispatch plan picked by the classifier.
///
/// `AhoCorasick` and `meta::Regex` are large structures (each carries
/// internal heap allocations + several enums in the hundreds of bytes).
/// Boxing them keeps `Plan` itself one cache line -- the Shape variant
/// stays inline because it's used directly on the hottest path.
pub(super) enum Plan {
    /// AC over a finite literal set with optional uniform anchor.
    /// Regex engine never runs at match time.
    ///
    /// `literals` + `case_insensitive` are kept so `StrMatcherSet`
    /// can fold them into a cross-pattern merged AC without
    /// re-parsing.
    LiteralOnly {
        ac: Box<AhoCorasick>,
        anchor: Anchor,
        literals: Box<[Box<[u8]>]>,
        case_insensitive: bool,
    },

    /// Shape tier: single-pattern direct byte dispatch.
    Shape(ShapeOp),

    /// Fall-through: the regex-automata meta engine handles
    /// everything we couldn't reduce. Boxed to keep `Plan` small.
    Meta(Box<CachedRegex>),

    /// A pattern the linear engine refuses, lookaround or a backreference.
    /// A search that passes fancy-regex's backtracking limit is no match.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    Backtrack(Box<Backtrack>),

    /// A pattern with a `$` read as Java's.
    LineEnd(Box<LineEnd>),
}

/// fancy-regex's build of a pattern. With `java_line_end`, `java_end` is the
/// build with each `$` read as Java's, which only a haystack ending in a line
/// terminator needs.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
pub(super) struct Backtrack {
    pub(super) plain: fancy_regex::Regex,
    pub(super) java_end: Option<fancy_regex::Regex>,
    pub(super) terminators: Terminators,
}

#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
impl Backtrack {
    /// The build that reads `$` right on `hay`.
    pub(super) fn on(&self, hay: &[u8]) -> &fancy_regex::Regex {
        match &self.java_end {
            Some(java) if self.terminators.final_in(hay).is_some() => java,
            _ => &self.plain,
        }
    }
}

/// Java's `$`: the end of the haystack, or just before a line terminator that
/// ends it. A haystack that ends in none runs `inner`, where `$` is the end.
pub(super) struct LineEnd {
    pub(super) inner: Plan,
    pub(super) java: JavaEnd,
    pub(super) terminators: Terminators,
    /// No match takes a byte of a final terminator, so `inner` finds on the
    /// haystack cut before it what `java` finds on all of it.
    pub(super) cut: bool,
}

/// How a haystack that ends in a line terminator is searched.
pub(super) enum JavaEnd {
    /// An end-anchored literal or literal set, tried at both places `$`
    /// holds. `exact` also anchors it at the start.
    Literals {
        literals: Box<[Box<[u8]>]>,
        case_insensitive: bool,
        exact: bool,
    },
    /// The pattern with each `$` rewritten. `find` drops the pattern's groups
    /// and marks the terminator a `$` stepped over in group 1. `groups` keeps
    /// them and marks it in a last group the user never sees, `None` when
    /// `find` has the same layout. `layout` is the room a `Captures` needs.
    Regex {
        find: Box<CachedRegex>,
        groups: Option<Box<CachedRegex>>,
        layout: GroupInfo,
    },
}

impl Plan {
    /// True if the haystack contains a match per this plan.
    #[inline]
    pub(super) fn is_match(&self, hay: &[u8]) -> bool {
        if let Self::Meta(r) = self {
            return r.is_match(hay);
        }
        self.is_match_other(hay)
    }

    /// Every plan's `is_match`, behind the `Meta` test in [`Self::is_match`].
    #[inline]
    fn is_match_other(&self, hay: &[u8]) -> bool {
        match self {
            Self::LiteralOnly {
                ac,
                anchor,
                literals,
                case_insensitive,
            } => match_set_is(ac, *anchor, literals, *case_insensitive, hay),
            Self::Shape(op) => match_shape_is(op, hay),
            Self::Meta(r) => r.is_match(hay),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.on(hay).is_match(hay).unwrap_or(false),
            Self::LineEnd(le) => le.is_match(hay),
        }
    }

    /// [`Self::is_match`], `Err` where the backtracking tier gave up.
    pub(super) fn try_is_match(&self, hay: &[u8]) -> Result<bool, BacktrackLimit> {
        match self {
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.on(hay).is_match(hay).map_err(|_| BacktrackLimit),
            Self::LineEnd(le) if le.terminators.final_in(hay).is_none() => {
                le.inner.try_is_match(hay)
            }
            _ => Ok(self.is_match(hay)),
        }
    }

    /// [`Self::find`], `Err` where the backtracking tier gave up.
    pub(super) fn try_find(&self, hay: &[u8]) -> Result<Option<Match>, BacktrackLimit> {
        match self {
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => {
                Ok(r.on(hay)
                    .find(hay)
                    .map_err(|_| BacktrackLimit)?
                    .map(|m| Match {
                        start: m.start(),
                        end: m.end(),
                    }))
            }
            Self::LineEnd(le) if le.terminators.final_in(hay).is_none() => le.inner.try_find(hay),
            _ => Ok(self.find(hay)),
        }
    }

    /// Find the first match per this plan, returning byte offsets.
    #[inline]
    pub(super) fn find(&self, hay: &[u8]) -> Option<Match> {
        if let Self::Meta(r) = self {
            return r.find(hay).map(|m| Match {
                start: m.start(),
                end: m.end(),
            });
        }
        if let Self::LineEnd(le) = self
            && let Ok(hay) = le.plain(hay)
            && let Self::Meta(r) = &le.inner
        {
            return r.find(hay).map(|m| Match {
                start: m.start(),
                end: m.end(),
            });
        }
        self.find_other(hay)
    }

    /// Every plan's find, out of line so the `Meta` fast path in [`Self::find`]
    /// stays small enough for the regex search to inline.
    #[inline(never)]
    fn find_other(&self, hay: &[u8]) -> Option<Match> {
        match self {
            Self::LiteralOnly {
                ac,
                anchor,
                literals,
                case_insensitive,
            } => match_set_find(ac, *anchor, literals, *case_insensitive, hay),
            Self::Shape(op) => match_shape_find(op, hay),
            Self::Meta(r) => r.find(hay).map(|m| Match {
                start: m.start(),
                end: m.end(),
            }),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.on(hay).find(hay).ok().flatten().map(|m| Match {
                start: m.start(),
                end: m.end(),
            }),
            Self::LineEnd(le) => le.find(hay),
        }
    }

    /// The leftmost match that starts at `from` or later. The haystack before
    /// `from` is still read by `^`, `\b` and lookbehind.
    pub(super) fn find_from(
        &self,
        hay: &[u8],
        from: usize,
    ) -> Result<Option<Match>, BacktrackLimit> {
        if from > hay.len() {
            return Ok(None);
        }
        let found = match self {
            Self::LiteralOnly {
                ac,
                anchor,
                literals,
                case_insensitive,
            } => match anchor {
                Anchor::Anywhere => ac
                    .find(aho_corasick::Input::new(hay).span(from..hay.len()))
                    .map(|m| Match {
                        start: m.start(),
                        end: m.end(),
                    }),
                Anchor::AtStart => (from == 0)
                    .then(|| match_set_find(ac, *anchor, literals, *case_insensitive, hay))
                    .flatten(),
                Anchor::AtEnd | Anchor::Exact => {
                    match_set_end(literals, *case_insensitive, *anchor, hay, from)
                }
            },
            Self::Shape(op) => match op {
                ShapeOp::StartsWith(_) | ShapeOp::StartClasses(_) | ShapeOp::ExactMatch(_)
                    if from > 0 =>
                {
                    None
                }
                ShapeOp::StartsWith(_)
                | ShapeOp::StartClasses(_)
                | ShapeOp::ExactMatch(_)
                | ShapeOp::EndsWith(_) => match_shape_find(op, hay).filter(|m| m.start >= from),
                ShapeOp::ContainsByte(_) | ShapeOp::ByteSet(_) | ShapeOp::Contains(_) => {
                    match_shape_find(op, &hay[from..]).map(|m| Match {
                        start: m.start + from,
                        end: m.end + from,
                    })
                }
            },
            Self::Meta(r) => r
                .search(&Input::new(hay).span(from..hay.len()))
                .map(|m| Match {
                    start: m.start(),
                    end: m.end(),
                }),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r
                .on(hay)
                .find_from_pos(hay, from)
                .map_err(|_| BacktrackLimit)?
                .map(|m| Match {
                    start: m.start(),
                    end: m.end(),
                }),
            Self::LineEnd(le) => match le.plain(hay) {
                Ok(hay) => le.inner.find_from(hay, from)?,
                Err(t) => le.find_at(hay, t, from),
            },
        };
        Ok(found)
    }

    /// See [`super::StrMatcher::match_overhead`].
    pub(super) fn match_overhead(&self) -> Option<usize> {
        match self {
            Self::LiteralOnly {
                anchor, literals, ..
            } => {
                let longest = literals.iter().map(|l| l.len()).max().unwrap_or(0);
                Some(match anchor {
                    Anchor::Anywhere => longest.saturating_sub(1),
                    _ => literals.len().saturating_mul(longest),
                })
            }
            Self::Shape(ShapeOp::ContainsByte(_) | ShapeOp::ByteSet(_)) => Some(0),
            Self::Shape(ShapeOp::Contains(f)) => Some(f.needle().len()),
            Self::Shape(
                ShapeOp::StartsWith(lit) | ShapeOp::EndsWith(lit) | ShapeOp::ExactMatch(lit),
            ) => Some(lit.len()),
            Self::Shape(ShapeOp::StartClasses(run)) => Some(run.len()),
            _ => None,
        }
    }

    /// The leftmost match lying wholly inside `hay[from..to]`, read with all
    /// of `hay` in view of `^`, `$` and `\b`. `None` on the backtracking
    /// tier, whose lookaround a span would cut short.
    pub(super) fn find_within(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let to = to.min(hay.len());
        if from > to {
            return None;
        }
        match self {
            Self::LiteralOnly {
                ac,
                anchor: Anchor::Anywhere,
                ..
            } => ac
                .find(aho_corasick::Input::new(hay).span(from..to))
                .map(|m| Match {
                    start: m.start(),
                    end: m.end(),
                }),
            Self::Meta(r) => r.search(&Input::new(hay).span(from..to)).map(|m| Match {
                start: m.start(),
                end: m.end(),
            }),
            Self::Shape(
                op @ (ShapeOp::ContainsByte(_) | ShapeOp::ByteSet(_) | ShapeOp::Contains(_)),
            ) => match_shape_find(op, &hay[from..to]).map(|m| Match {
                start: m.start + from,
                end: m.end + from,
            }),
            // Anchored at the start, these read only `hay[..to]`, and a set
            // keeps its first literal that fits.
            Self::Shape(op @ (ShapeOp::StartsWith(_) | ShapeOp::StartClasses(_))) => (from == 0)
                .then(|| match_shape_find(op, &hay[..to]))
                .flatten(),
            Self::LiteralOnly {
                ac,
                anchor: Anchor::AtStart,
                ..
            } => (from == 0)
                .then(|| match_set_start(ac, &hay[..to]))
                .flatten(),
            Self::Shape(op @ ShapeOp::ExactMatch(_)) => (from == 0 && to == hay.len())
                .then(|| match_shape_find(op, hay))
                .flatten(),
            Self::Shape(ShapeOp::EndsWith(_))
            | Self::LiteralOnly {
                anchor: Anchor::AtEnd | Anchor::Exact,
                ..
            } => (to == hay.len())
                .then(|| self.find_from(hay, from).ok().flatten())
                .flatten(),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(_) => None,
            // A Java `$` reads to the haystack's end, and keeps its leftmost
            // match when it ends by `to`.
            Self::LineEnd(_) => self
                .find_from(hay, from)
                .ok()
                .flatten()
                .filter(|m| m.end <= to),
        }
    }

    /// As [`Self::for_each_match`], with Java's `Matcher.find` rule for empty
    /// matches: one may start where the last match ended, and the search after
    /// one resumes a character on.
    pub(super) fn for_each_match_java(&self, hay: &[u8], f: impl FnMut(Match) -> bool) -> bool {
        if let Self::Meta(r) = self {
            let mut lease = r.lease();
            return each_java(
                hay,
                |at| {
                    Ok(lease
                        .search(&Input::new(hay).span(at..hay.len()))
                        .map(|m| Match {
                            start: m.start(),
                            end: m.end(),
                        }))
                },
                f,
            );
        }
        each_java(hay, |at| self.find_from(hay, at), f)
    }

    /// Call `f` on every non-overlapping match in order until it returns
    /// `false`. Returns `false` when the engine gave up part way, which only
    /// the backtracking tier does.
    pub(super) fn for_each_match(&self, hay: &[u8], mut f: impl FnMut(Match) -> bool) -> bool {
        match self {
            Self::LiteralOnly {
                ac,
                anchor,
                literals,
                case_insensitive,
            } => {
                if *anchor == Anchor::Anywhere {
                    each_set(ac, hay, &mut f);
                } else if let Some(m) =
                    match_set_find(ac, *anchor, literals, *case_insensitive, hay)
                {
                    f(m);
                }
            }
            Self::Shape(op) => each_shape(op, hay, &mut f),
            Self::Meta(r) => {
                let mut lease = r.lease();
                let (mut input, mut last) = (Input::new(hay), None);
                while let Some(m) = next_regex(&mut lease, &mut input, &mut last) {
                    if !f(m) {
                        break;
                    }
                }
            }
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => {
                for m in r.on(hay).find_iter(hay) {
                    let Ok(m) = m else { return false };
                    if !f(Match {
                        start: m.start(),
                        end: m.end(),
                    }) {
                        break;
                    }
                }
            }
            Self::LineEnd(le) => match le.terminators.final_in(hay) {
                None => return le.inner.for_each_match(hay, f),
                Some(t) => le.each_at(hay, t, &mut f),
            },
        }
        true
    }

    /// As [`Self::for_each_match`] for a pattern with no empty match. The regex
    /// engine is searched from the end of each match, with none of the
    /// iterator's handling of empty matches, and no search follows a match
    /// that ends `hay`, as none can start there.
    pub(super) fn for_each_match_non_empty(
        &self,
        hay: &[u8],
        mut f: impl FnMut(Match) -> bool,
    ) -> bool {
        match self {
            Self::Meta(r) => {
                let (mut lease, mut input) = (r.lease(), Input::new(hay));
                while let Some(m) = lease.search(&input) {
                    let end = m.end();
                    if !f(Match {
                        start: m.start(),
                        end,
                    }) || end == hay.len()
                    {
                        break;
                    }
                    input.set_start(end);
                }
                true
            }
            Self::LineEnd(le) if le.terminators.final_in(hay).is_none() => {
                le.inner.for_each_match_non_empty(hay, f)
            }
            _ => self.for_each_match_to_end(hay, f),
        }
    }

    /// [`Self::for_each_match`] for a pattern with no empty match, stopping
    /// after a match that ends `hay`.
    #[inline(never)]
    fn for_each_match_to_end(&self, hay: &[u8], mut f: impl FnMut(Match) -> bool) -> bool {
        let len = hay.len();
        self.for_each_match(hay, |m| {
            let last = m.end == len;
            f(m) && !last
        })
    }

    /// `true` for the backtracking tier, the one plan whose search can give up
    /// part way.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    pub(super) const fn backtracks(&self) -> bool {
        matches!(self, Self::Backtrack(_))
    }

    /// As [`Self::matches`], with Java's `Matcher.find` rule for empty matches,
    /// as [`Self::for_each_match_java`] finds them.
    pub(super) fn java_matches<'m, 'h>(&'m self, hay: &'h [u8]) -> Matches<'m, 'h> {
        let kind = match self {
            Self::Meta(regex) => Kind::JavaAt { regex, hay },
            _ => Kind::Java {
                plan: self,
                hay,
                at: 0,
            },
        };
        Matches {
            kind,
            end: usize::MAX,
        }
    }

    /// Every non-overlapping match of `hay` in order, found one search at a
    /// time, as [`Self::for_each_match`] finds them, or as
    /// [`Self::for_each_match_non_empty`] does when `non_empty` holds. A
    /// backtracking search that gives up yields no match.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "built in the caller's frame, the 120-byte iterator isn't returned through memory"
    )]
    pub(super) fn matches<'m, 'h>(&'m self, hay: &'h [u8], non_empty: bool) -> Matches<'m, 'h> {
        let (plan, hay) = match self {
            Self::LineEnd(le) => match le.plain(hay) {
                Ok(hay) => (&le.inner, hay),
                Err(_) => return self.matches_other(hay, non_empty),
            },
            plan => (plan, hay),
        };
        let kind = match plan {
            Self::Meta(regex) if regex.is_once() => {
                let found = regex.find(hay).map(|m| Match {
                    start: m.start(),
                    end: m.end(),
                });
                // One match needs no end test.
                return Matches {
                    kind: Kind::Once(found),
                    end: usize::MAX,
                };
            }
            Self::Meta(regex) => Kind::RegexAt { regex, hay },
            Self::Shape(ShapeOp::ContainsByte(b)) => Kind::Byte(memchr::memchr_iter(*b, hay)),
            Self::Shape(ShapeOp::Contains(finder)) => Kind::Literal { finder, hay, at: 0 },
            _ => return plan.matches_other(hay, non_empty),
        };
        Matches {
            kind,
            end: if non_empty { hay.len() } else { usize::MAX },
        }
    }

    /// [`Self::matches`] on the plans it doesn't build inline.
    #[inline(never)]
    fn matches_other<'m, 'h>(&'m self, hay: &'h [u8], non_empty: bool) -> Matches<'m, 'h> {
        let kind = match self {
            Self::LiteralOnly {
                ac,
                anchor: Anchor::Anywhere,
                ..
            } => Kind::Set(ac.find_iter(hay)),
            Self::LiteralOnly { .. } => Kind::Once(self.find(hay)),
            Self::Shape(ShapeOp::ContainsByte(b)) => Kind::Byte(memchr::memchr_iter(*b, hay)),
            Self::Shape(ShapeOp::ByteSet(s)) => match s.n() {
                2 => Kind::Byte2(memchr::memchr2_iter(s.byte(0), s.byte(1), hay)),
                3 => Kind::Byte3(memchr::memchr3_iter(s.byte(0), s.byte(1), s.byte(2), hay)),
                _ => Kind::Byte(memchr::memchr_iter(s.byte(0), hay)),
            },
            Self::Shape(ShapeOp::Contains(finder)) => Kind::Literal { finder, hay, at: 0 },
            Self::Shape(op) => Kind::Once(match_shape_find(op, hay)),
            Self::Meta(regex) if regex.is_once() => Kind::Once(self.find(hay)),
            Self::Meta(regex) => Kind::RegexAt { regex, hay },
            Self::LineEnd(le) => match le.plain(hay) {
                Ok(hay) => return le.inner.matches_other(hay, non_empty),
                Err(_) => Kind::Search {
                    plan: self,
                    hay,
                    it: Searcher::new(Input::new(hay)),
                },
            },
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(_) => {
                let mut found: Vec<Match> = Vec::new();
                if !self.for_each_match(hay, |m| {
                    found.push(m);
                    true
                }) {
                    found.clear();
                }
                Kind::Eager(found.into_iter())
            }
        };
        Matches {
            kind,
            end: if non_empty { hay.len() } else { usize::MAX },
        }
    }

    /// Literals + case flag for [`super::StrMatcherSet`] AC-merge.
    /// `None` for anchored, regex, or any other plan that depends on
    /// position.
    pub(super) fn merge_literals(&self) -> Option<(Vec<Vec<u8>>, bool)> {
        match self {
            Self::LiteralOnly {
                anchor: Anchor::Anywhere,
                literals,
                case_insensitive,
                ..
            } => Some((
                literals.iter().map(|l| l.to_vec()).collect(),
                *case_insensitive,
            )),
            Self::Shape(ShapeOp::ContainsByte(b)) => Some((vec![vec![*b]], false)),
            Self::Shape(ShapeOp::ByteSet(s)) => {
                let n = s.n() as usize;
                Some(((0..n).map(|i| vec![s.byte(i)]).collect(), false))
            }
            Self::Shape(ShapeOp::Contains(f)) => Some((vec![f.needle().to_vec()], false)),
            Self::LiteralOnly { .. } | Self::Shape(_) | Self::Meta(_) | Self::LineEnd(_) => None,
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(_) => None,
        }
    }

    /// The literals of a plan anchored at the end, with its case flag and
    /// whether it's anchored at the start too. `None` for any other plan.
    pub(super) fn end_literals(&self) -> Option<(Box<[Box<[u8]>]>, bool, bool)> {
        match self {
            Self::Shape(ShapeOp::EndsWith(lit)) => Some((Box::new([lit.clone()]), false, false)),
            Self::Shape(ShapeOp::ExactMatch(lit)) => Some((Box::new([lit.clone()]), false, true)),
            Self::LiteralOnly {
                anchor: anchor @ (Anchor::AtEnd | Anchor::Exact),
                literals,
                case_insensitive,
                ..
            } => Some((
                literals.clone(),
                *case_insensitive,
                *anchor == Anchor::Exact,
            )),
            _ => None,
        }
    }

    /// The room a [`super::Captures`] for this plan needs, when it isn't the
    /// pattern's own group table.
    pub(super) fn layout(&self) -> Option<&GroupInfo> {
        match self {
            Self::LineEnd(le) => match &le.java {
                JavaEnd::Regex { layout, .. } => Some(layout),
                JavaEnd::Literals { .. } => None,
            },
            _ => None,
        }
    }
}

/// The matches [`Plan::matches`] and [`Plan::java_matches`] find, each search
/// run as the next one is asked for. On the Regex tier an iterator takes a
/// cache from the regex's pool at its first `next` and gives it back at its
/// first `None`, so iterators part way through at once each hold one. A
/// pattern anchored at the start or the end, under the regex crate's rule,
/// is searched when the iterator is built and holds none.
pub(super) struct Matches<'m, 'h> {
    kind: Kind<'m, 'h>,
    /// The haystack's length when no match is empty: a match that ends there
    /// is the last, so no search runs after it. `usize::MAX` otherwise.
    end: usize,
}

/// A byte tag, so `next` reads it with one load where a niche costs a
/// subtraction and a conditional move.
#[repr(u8)]
enum Kind<'m, 'h> {
    Byte(memchr::Memchr<'h>),
    Byte2(memchr::Memchr2<'h>),
    Byte3(memchr::Memchr3<'h>),
    /// A search from `at` for each match, as memmem's own iterator is 328
    /// bytes and would size every iterator here to it.
    Literal {
        finder: &'m memchr::memmem::Finder<'static>,
        hay: &'h [u8],
        at: usize,
    },
    Set(aho_corasick::FindIter<'m, 'h>),
    /// The Regex tier before its first search.
    RegexAt {
        regex: &'m CachedRegex,
        hay: &'h [u8],
    },
    /// The Regex tier on a leased cache, with the regex crate's rule for
    /// empty matches.
    Regex {
        lease: Lease<'m>,
        input: Input<'h>,
        /// Where the last match ended.
        last: Option<usize>,
    },
    /// The Regex tier with Java's rule for empty matches, before its first
    /// search.
    JavaAt {
        regex: &'m CachedRegex,
        hay: &'h [u8],
    },
    /// The Regex tier on a leased cache, with Java's rule for empty matches.
    JavaRun {
        lease: Lease<'m>,
        input: Input<'h>,
    },
    /// The Regex tier on a leased cache for a pattern with no empty match,
    /// each search run from the last match's end.
    RegexRun {
        lease: Lease<'m>,
        input: Input<'h>,
    },
    /// One [`Plan::find_from`] a match, with the regex crate's rule for empty
    /// matches.
    Search {
        plan: &'m Plan,
        hay: &'h [u8],
        it: Searcher<'h>,
    },
    /// One [`Plan::find_from`] a match, with Java's rule for empty matches,
    /// on every plan but `Meta`.
    Java {
        plan: &'m Plan,
        hay: &'h [u8],
        at: usize,
    },
    /// An anchored plan, which matches once at most.
    Once(Option<Match>),
    /// The backtracking tier, searched in full up front so a search that gives
    /// up yields nothing rather than part of the answer.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    Eager(std::vec::IntoIter<Match>),
    Done,
}

/// The next match from `input`'s start on `lease`'s cache, by the regex
/// crate's rule: an empty match where the `last` match ended doesn't count,
/// and the search runs again a byte on.
#[inline(always)]
#[allow(
    clippy::inline_always,
    reason = "with #[inline] each step was a call that saved six registers"
)]
fn next_regex(
    lease: &mut Lease<'_>,
    input: &mut Input<'_>,
    last: &mut Option<usize>,
) -> Option<Match> {
    loop {
        let m = lease.search(input)?;
        if m.is_empty() && *last == Some(m.end()) {
            input.set_start(input.start() + 1);
            continue;
        }
        input.set_start(m.end());
        *last = Some(m.end());
        return Some(Match {
            start: m.start(),
            end: m.end(),
        });
    }
}

/// The next match from `input`'s start on `lease`'s cache, by Java's rule:
/// the search after an empty match starts a character on.
#[inline(always)]
#[allow(
    clippy::inline_always,
    reason = "with #[inline] each step was a call that saved six registers"
)]
fn next_java(lease: &mut Lease<'_>, input: &mut Input<'_>) -> Option<Match> {
    let m = lease.search(input)?;
    let m = Match {
        start: m.start(),
        end: m.end(),
    };
    input.set_start(resume(input.haystack(), m));
    Some(m)
}

/// How many matches are left from `input`'s start, stepped as [`next_regex`]
/// steps, each search asked for the match's end alone.
#[inline]
fn count_stepped(mut lease: Lease<'_>, mut input: Input<'_>, mut last: Option<usize>) -> usize {
    let (regex, cache) = lease.parts();
    let mut n = 0;
    while let Some(m) = regex.search_half_with(cache, &input) {
        if last == Some(m.offset()) {
            input.set_start(input.start() + 1);
            continue;
        }
        input.set_start(m.offset());
        last = Some(m.offset());
        n += 1;
    }
    n
}

/// The next match from `input`'s start on `lease`'s cache, for a pattern with
/// no empty match: the search after it starts at its end.
#[inline(always)]
#[allow(
    clippy::inline_always,
    reason = "with #[inline] each step was a call that saved six registers"
)]
fn next_run(lease: &mut Lease<'_>, input: &mut Input<'_>) -> Option<Match> {
    let m = lease.search(input)?;
    input.set_start(m.end());
    Some(Match {
        start: m.start(),
        end: m.end(),
    })
}

/// How many matches `it` has left on `lease`'s cache, each search asked for
/// the match's end alone.
#[inline]
pub(super) fn count_regex(mut lease: Lease<'_>, mut it: Searcher<'_>) -> usize {
    let (regex, cache) = lease.parts();
    let mut n = 0;
    while it
        .advance_half(|input| Ok(regex.search_half_with(cache, input)))
        .is_some()
    {
        n += 1;
    }
    n
}

/// How many matches a pattern with no empty match has from `input`'s start
/// on, each search asked for the match's end alone.
#[inline]
pub(super) fn count_run(mut lease: Lease<'_>, mut input: Input<'_>) -> usize {
    let len = input.haystack().len();
    let (regex, cache) = lease.parts();
    let mut n = 0;
    while let Some(m) = regex.search_half_with(cache, &input) {
        n += 1;
        if m.offset() == len {
            break;
        }
        input.set_start(m.offset());
    }
    n
}

impl<'m, 'h> Matches<'m, 'h> {
    /// The first search on the Regex tier, which takes the cache, out of line
    /// so `next` stays small enough to inline on the other tiers.
    #[cold]
    #[inline(never)]
    fn start_regex(&mut self, regex: &'m CachedRegex, hay: &'h [u8]) -> Option<Match> {
        let mut lease = regex.lease();
        if self.end != usize::MAX {
            let mut input = Input::new(hay);
            let first = next_run(&mut lease, &mut input);
            self.kind = Kind::RegexRun { lease, input };
            return first;
        }
        let (mut input, mut last) = (Input::new(hay), None);
        let first = next_regex(&mut lease, &mut input, &mut last);
        self.kind = Kind::Regex { lease, input, last };
        first
    }

    /// The first search on the Regex tier by Java's rule, which takes the
    /// cache.
    #[cold]
    #[inline(never)]
    fn start_java(&mut self, regex: &'m CachedRegex, hay: &'h [u8]) -> Option<Match> {
        let mut lease = regex.lease();
        let mut input = Input::new(hay);
        let first = next_java(&mut lease, &mut input);
        self.kind = Kind::JavaRun { lease, input };
        first
    }

    /// No match.
    pub(super) const fn none() -> Self {
        Self {
            kind: Kind::Done,
            end: usize::MAX,
        }
    }

    /// Yields nothing more, and gives back a regex cache it holds. Out of line
    /// so an inlined `next`, or a split's, holds no tier's drop.
    #[cold]
    #[inline(never)]
    pub(super) fn finish(&mut self) {
        self.kind = Kind::Done;
    }

    /// `next` on the tiers [`Iterator::next`] doesn't run inline.
    #[inline(never)]
    fn next_other(&mut self) -> Option<Match> {
        let found = match &mut self.kind {
            Kind::RegexAt { regex, hay } => {
                let (regex, hay) = (*regex, *hay);
                self.start_regex(regex, hay)
            }
            Kind::JavaAt { regex, hay } => {
                let (regex, hay) = (*regex, *hay);
                self.start_java(regex, hay)
            }
            Kind::Search { plan, hay, it } => it
                .advance(|input| {
                    Ok(plan
                        .find_from(hay, input.start())
                        .ok()
                        .flatten()
                        .map(|m| regex_automata::Match::new(PatternID::ZERO, m.start..m.end)))
                })
                .map(|m| Match {
                    start: m.start(),
                    end: m.end(),
                }),
            Kind::Java { plan, hay, at } => {
                let found = plan.find_from(hay, *at).ok().flatten();
                if let Some(m) = found {
                    *at = resume(hay, m);
                }
                found
            }
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Kind::Eager(found) => found.next(),
            Kind::Byte(_)
            | Kind::Byte2(_)
            | Kind::Byte3(_)
            | Kind::Literal { .. }
            | Kind::Set(_)
            | Kind::Regex { .. }
            | Kind::JavaRun { .. }
            | Kind::RegexRun { .. }
            | Kind::Once(_)
            | Kind::Done => unreachable!("invariant: `next` runs these tiers inline"),
        };
        match found {
            Some(m) if self.end != m.end => Some(m),
            found => {
                self.finish();
                found
            }
        }
    }

    /// The matches `found` holds, in order.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    pub(super) fn of(found: Vec<Match>) -> Self {
        Self {
            kind: Kind::Eager(found.into_iter()),
            end: usize::MAX,
        }
    }
}

impl Iterator for Matches<'_, '_> {
    type Item = Match;

    /// Once a search finds nothing the iterator is done, so a further call
    /// runs no search and the regex's cache goes back to its pool.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline], `next` stayed a call at 22 sites of one closure"
    )]
    fn next(&mut self) -> Option<Match> {
        let found = match &mut self.kind {
            Kind::RegexRun { lease, input } => next_run(lease, input),
            Kind::Regex { lease, input, last } => {
                let found = next_regex(lease, input, last);
                if found.is_none() {
                    self.finish();
                }
                return found;
            }
            Kind::JavaRun { lease, input } => {
                let found = next_java(lease, input);
                if found.is_none() {
                    self.finish();
                }
                return found;
            }
            Kind::Byte(hits) => hits.next().map(|i| Match {
                start: i,
                end: i + 1,
            }),
            Kind::Byte2(hits) => hits.next().map(|i| Match {
                start: i,
                end: i + 1,
            }),
            Kind::Byte3(hits) => hits.next().map(|i| Match {
                start: i,
                end: i + 1,
            }),
            Kind::Literal { finder, hay, at } => {
                hay.get(*at..).and_then(|rest| finder.find(rest)).map(|i| {
                    let start = *at + i;
                    *at = start + finder.needle().len();
                    Match { start, end: *at }
                })
            }
            Kind::Set(hits) => hits.next().map(|m| Match {
                start: m.start(),
                end: m.end(),
            }),
            Kind::Once(found) => {
                let found = found.take();
                // `Once` holds no lease, so the kind it leaves needs no drop.
                std::mem::forget(std::mem::replace(&mut self.kind, Kind::Done));
                found
            }
            Kind::Done => return None,
            _ => return self.next_other(),
        };
        match found {
            Some(m) if self.end != m.end => Some(m),
            found => {
                self.finish();
                found
            }
        }
    }

    /// On the Regex tier with no empty match, one loop on the cache, read once.
    #[inline]
    fn fold<B, F: FnMut(B, Match) -> B>(mut self, init: B, mut f: F) -> B {
        if self.end != usize::MAX
            && let Kind::RegexAt { regex, hay } = &self.kind
        {
            let (regex, hay) = (*regex, *hay);
            self.kind = Kind::RegexRun {
                lease: regex.lease(),
                input: Input::new(hay),
            };
        }
        let mut acc = init;
        if let Kind::RegexRun { lease, input } = &mut self.kind {
            let len = input.haystack().len();
            let (regex, cache) = lease.parts();
            while let Some(m) = regex.search_with(cache, input) {
                acc = f(
                    acc,
                    Match {
                        start: m.start(),
                        end: m.end(),
                    },
                );
                if m.end() == len {
                    break;
                }
                input.set_start(m.end());
            }
            return acc;
        }
        for m in self {
            acc = f(acc, m);
        }
        acc
    }

    /// The matches left. The Regex tier asks for each match's end alone, and
    /// memchr and Aho-Corasick count on their own.
    #[inline]
    fn count(self) -> usize {
        let Self { kind, end } = self;
        match kind {
            Kind::Byte(hits) => hits.count(),
            Kind::Byte2(hits) => hits.count(),
            Kind::Byte3(hits) => hits.count(),
            Kind::Set(hits) => hits.count(),
            Kind::Literal {
                finder,
                hay,
                mut at,
            } => {
                let step = finder.needle().len();
                let mut n = 0;
                while let Some(i) = hay.get(at..).and_then(|rest| finder.find(rest)) {
                    at += i + step;
                    n += 1;
                }
                n
            }
            Kind::RegexAt { regex, hay } => match end {
                usize::MAX => count_stepped(regex.lease(), Input::new(hay), None),
                _ => count_run(regex.lease(), Input::new(hay)),
            },
            Kind::Regex { lease, input, last } => count_stepped(lease, input, last),
            Kind::RegexRun { lease, input } => count_run(lease, input),
            kind => {
                let mut rest = Self { kind, end };
                let mut n = 0;
                while rest.next().is_some() {
                    n += 1;
                }
                n
            }
        }
    }
}

impl LineEnd {
    /// The haystack `inner` searches, or `Err` with where the final
    /// terminator starts when `java` has to.
    #[inline]
    fn plain<'h>(&self, hay: &'h [u8]) -> Result<&'h [u8], usize> {
        match self.terminators.final_in(hay) {
            None => Ok(hay),
            Some(t) if self.cut => Ok(&hay[..t]),
            Some(t) => Err(t),
        }
    }

    /// The first match in `hay`.
    #[inline(never)]
    fn find(&self, hay: &[u8]) -> Option<Match> {
        match self.plain(hay) {
            Ok(hay) => self.inner.find(hay),
            Err(t) => self.find_at(hay, t, 0),
        }
    }

    fn is_match(&self, hay: &[u8]) -> bool {
        match (self.terminators.final_in(hay), &self.java) {
            (None, _) => self.inner.is_match(hay),
            (Some(_), JavaEnd::Regex { find, .. }) => find.is_match(hay),
            (Some(t), JavaEnd::Literals { .. }) => self.find_at(hay, t, 0).is_some(),
        }
    }

    /// The first match starting at `from` or later in `hay`, whose final line
    /// terminator starts at `t`.
    pub(super) fn find_at(&self, hay: &[u8], t: usize, from: usize) -> Option<Match> {
        match &self.java {
            JavaEnd::Literals {
                literals,
                case_insensitive,
                exact,
            } => end_literal(literals, *case_insensitive, *exact, hay, t, from),
            JavaEnd::Regex { find, .. } => {
                java_end(|slots| find.search_slots(&Input::new(hay).span(from..hay.len()), slots))
            }
        }
    }

    /// Every non-overlapping match in `hay`, whose final line terminator
    /// starts at `t`, with the regex crate's rule for empty matches.
    pub(super) fn each_at(&self, hay: &[u8], t: usize, f: &mut impl FnMut(Match) -> bool) {
        let mut lease = match &self.java {
            JavaEnd::Regex { find, .. } => Some(find.lease()),
            JavaEnd::Literals { .. } => None,
        };
        let mut it = Searcher::new(Input::new(hay));
        while let Some(m) = it.advance(|input| {
            let found = lease.as_mut().map_or_else(
                || self.find_at(hay, t, input.start()),
                |lease| java_end(|slots| lease.search_slots(input, slots)),
            );
            Ok(found.map(|m| regex_automata::Match::new(PatternID::ZERO, m.start..m.end)))
        }) {
            if !f(Match {
                start: m.start(),
                end: m.end(),
            }) {
                break;
            }
        }
    }
}

/// Call `f` on each match `find` finds from where the last one left off, by
/// Java's rule for empty matches, until it returns `false`. Returns `false`
/// when `find` gave up.
fn each_java(
    hay: &[u8],
    mut find: impl FnMut(usize) -> Result<Option<Match>, BacktrackLimit>,
    mut f: impl FnMut(Match) -> bool,
) -> bool {
    let mut at = 0;
    while at <= hay.len() {
        let Ok(found) = find(at) else {
            return false;
        };
        let Some(m) = found else { break };
        if !f(m) {
            break;
        }
        at = resume(hay, m);
    }
    true
}

/// The match a search on a [`JavaEnd::Regex`] `find` writes with `search`:
/// it ends where the terminator a `$` stepped over starts, if it stepped over
/// one.
fn java_end(search: impl FnOnce(&mut [Option<NonMaxUsize>]) -> Option<PatternID>) -> Option<Match> {
    let mut slots = [None; 4];
    search(&mut slots)?;
    let [Some(start), Some(end), marker, _] = slots else {
        return None;
    };
    Some(Match {
        start: start.get(),
        end: marker.unwrap_or(end).get(),
    })
}

/// The backtracking tier passed its limit before a search finished, so what
/// it found so far is not the answer. The `try_` searches give this where the
/// others read it as no match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the backtracking limit was reached before the search finished")]
pub struct BacktrackLimit;

/// Where Java's next search starts after `m`: its end, or one character past
/// an empty match. A UTF-8 lead byte takes the continuation bytes after it, up
/// to its width, and any other byte is a character.
#[inline]
pub(super) fn resume(hay: &[u8], m: Match) -> usize {
    if m.start < m.end {
        return m.end;
    }
    match hay.get(m.end) {
        Some(0xC2..=0xF4) => resume_wide(hay, m),
        _ => m.end + 1,
    }
}

/// [`resume`] after an empty match that stands before a UTF-8 lead byte.
#[cold]
#[inline(never)]
fn resume_wide(hay: &[u8], m: Match) -> usize {
    let tail = match hay.get(m.end) {
        Some(0xC2..=0xDF) => 1,
        Some(0xE0..=0xEF) => 2,
        Some(0xF0..=0xF4) => 3,
        _ => 0,
    };
    let rest = hay.get(m.end + 1..).unwrap_or_default();
    let tail = rest
        .iter()
        .take(tail)
        .take_while(|b| (0x80..=0xBF).contains(*b))
        .count();
    m.end + 1 + tail
}

/// The leftmost of `literals` that ends where `$` holds, at `t` or at the end
/// of `hay`, and starts at `from` or later. On a tie the earlier literal wins,
/// as a leftmost-first search tries them. `exact` needs a start of 0.
fn end_literal(
    literals: &[Box<[u8]>],
    case_insensitive: bool,
    exact: bool,
    hay: &[u8],
    t: usize,
    from: usize,
) -> Option<Match> {
    literals
        .iter()
        .enumerate()
        .flat_map(|(i, lit)| [t, hay.len()].map(|end| (i, lit, end)))
        .filter_map(|(i, lit, end)| {
            let start = end.checked_sub(lit.len())?;
            let tail = &hay[start..end];
            let hit = if case_insensitive {
                tail.eq_ignore_ascii_case(lit)
            } else {
                tail == lit.as_ref()
            };
            (hit && start >= from && (!exact || start == 0)).then_some((start, i, end))
        })
        .min()
        .map(|(start, _, end)| Match { start, end })
}

// ---------------------------------------------------------------------------
// LiteralOnly dispatch -- one AC scan, then optional position check
// ---------------------------------------------------------------------------

#[inline]
fn match_set_is(
    ac: &AhoCorasick,
    anchor: Anchor,
    literals: &[Box<[u8]>],
    case_insensitive: bool,
    hay: &[u8],
) -> bool {
    match anchor {
        Anchor::Anywhere => ac.find(hay).is_some(),
        Anchor::AtStart => match_set_start(ac, hay).is_some(),
        Anchor::AtEnd | Anchor::Exact => {
            match_set_end(literals, case_insensitive, anchor, hay, 0).is_some()
        }
    }
}

#[inline]
fn match_set_find(
    ac: &AhoCorasick,
    anchor: Anchor,
    literals: &[Box<[u8]>],
    case_insensitive: bool,
    hay: &[u8],
) -> Option<Match> {
    match anchor {
        Anchor::Anywhere => ac.find(hay).map(|m| Match {
            start: m.start(),
            end: m.end(),
        }),
        Anchor::AtStart => match_set_start(ac, hay),
        Anchor::AtEnd | Anchor::Exact => match_set_end(literals, case_insensitive, anchor, hay, 0),
    }
}

/// A set anchored at the start matches the literal `hay` starts with that
/// the automaton prefers, in one anchored walk. The plan builds the automaton
/// for anchored searches.
fn match_set_start(ac: &AhoCorasick, hay: &[u8]) -> Option<Match> {
    let input = aho_corasick::Input::new(hay).anchored(aho_corasick::Anchored::Yes);
    ac.find(input).map(|m| Match {
        start: 0,
        end: m.end(),
    })
}

/// A set anchored at the end matches the longest literal `hay` ends with that
/// starts at `from` or later, as leftmost-first search does. A scan of
/// non-overlapping hits steps over it when one literal is a prefix of another,
/// `(?:a|ab)$` on `ab`.
fn match_set_end(
    literals: &[Box<[u8]>],
    case_insensitive: bool,
    anchor: Anchor,
    hay: &[u8],
    from: usize,
) -> Option<Match> {
    let room = hay.len().checked_sub(from)?;
    let longest = literals
        .iter()
        .filter(|l| {
            if anchor == Anchor::Exact {
                l.len() == hay.len() && from == 0
            } else {
                l.len() <= room
            }
        })
        .filter(|l| {
            let tail = &hay[hay.len() - l.len()..];
            if case_insensitive {
                tail.eq_ignore_ascii_case(l)
            } else {
                tail == l.as_ref()
            }
        })
        .map(|l| l.len())
        .max()?;
    Some(Match {
        start: hay.len() - longest,
        end: hay.len(),
    })
}

// ---------------------------------------------------------------------------
// Shape dispatch -- one match arm per op, 1-3 instructions each
// ---------------------------------------------------------------------------

/// Whether each byte of `hay`'s start is in its position's class.
#[inline]
fn starts_in(run: &[ByteClass], hay: &[u8]) -> bool {
    hay.len() >= run.len() && run.iter().zip(hay).all(|(class, b)| class.has(*b))
}

#[inline]
fn match_shape_is(op: &ShapeOp, hay: &[u8]) -> bool {
    match op {
        ShapeOp::ContainsByte(b) => memchr::memchr(*b, hay).is_some(),
        ShapeOp::ByteSet(s) => s.contains_any_in(hay).is_some(),
        ShapeOp::Contains(f) => f.find(hay).is_some(),
        ShapeOp::StartsWith(lit) => hay.starts_with(lit),
        ShapeOp::StartClasses(run) => starts_in(run, hay),
        ShapeOp::EndsWith(lit) => hay.ends_with(lit),
        ShapeOp::ExactMatch(lit) => hay == lit.as_ref(),
    }
}

#[inline]
fn match_shape_find(op: &ShapeOp, hay: &[u8]) -> Option<Match> {
    match op {
        ShapeOp::ContainsByte(b) => memchr::memchr(*b, hay).map(|i| Match {
            start: i,
            end: i + 1,
        }),
        ShapeOp::ByteSet(s) => s.contains_any_in(hay).map(|i| Match {
            start: i,
            end: i + 1,
        }),
        ShapeOp::Contains(f) => f.find(hay).map(|i| Match {
            start: i,
            end: i + f.needle().len(),
        }),
        ShapeOp::StartsWith(lit) => hay.starts_with(lit).then_some(Match {
            start: 0,
            end: lit.len(),
        }),
        ShapeOp::StartClasses(run) => starts_in(run, hay).then_some(Match {
            start: 0,
            end: run.len(),
        }),
        // `then_some` eagerly evaluates the Match struct, so the subtraction
        // `hay.len() - lit.len()` underflows (panics in debug, wraps in release)
        // when the haystack is shorter than the literal -- even though
        // `ends_with` returns false. `then(closure)` defers evaluation.
        ShapeOp::EndsWith(lit) => hay.ends_with(lit).then(|| Match {
            start: hay.len() - lit.len(),
            end: hay.len(),
        }),
        ShapeOp::ExactMatch(lit) => (hay == lit.as_ref()).then_some(Match {
            start: 0,
            end: hay.len(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Iteration dispatch -- non-overlapping matches handed to a callback
// ---------------------------------------------------------------------------

/// Every non-overlapping leftmost-first hit of an unanchored set.
fn each_set(ac: &AhoCorasick, hay: &[u8], f: &mut impl FnMut(Match) -> bool) {
    for m in ac.find_iter(hay) {
        if !f(Match {
            start: m.start(),
            end: m.end(),
        }) {
            break;
        }
    }
}

fn each_byte(hits: impl Iterator<Item = usize>, f: &mut impl FnMut(Match) -> bool) {
    for i in hits {
        if !f(Match {
            start: i,
            end: i + 1,
        }) {
            break;
        }
    }
}

fn each_shape(op: &ShapeOp, hay: &[u8], f: &mut impl FnMut(Match) -> bool) {
    match op {
        ShapeOp::ContainsByte(b) => each_byte(memchr::memchr_iter(*b, hay), f),
        ShapeOp::ByteSet(s) => match s.n() {
            1 => each_byte(memchr::memchr_iter(s.byte(0), hay), f),
            2 => each_byte(memchr::memchr2_iter(s.byte(0), s.byte(1), hay), f),
            3 => each_byte(
                memchr::memchr3_iter(s.byte(0), s.byte(1), s.byte(2), hay),
                f,
            ),
            _ => {}
        },
        ShapeOp::Contains(finder) => {
            for i in finder.find_iter(hay) {
                if !f(Match {
                    start: i,
                    end: i + finder.needle().len(),
                }) {
                    break;
                }
            }
        }
        // An anchored op has at most one match, so the single find covers it.
        ShapeOp::StartsWith(_)
        | ShapeOp::StartClasses(_)
        | ShapeOp::EndsWith(_)
        | ShapeOp::ExactMatch(_) => {
            if let Some(m) = match_shape_find(op, hay) {
                f(m);
            }
        }
    }
}
