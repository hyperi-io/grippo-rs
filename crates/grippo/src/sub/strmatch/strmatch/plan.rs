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

use std::ops::ControlFlow;

use regex_automata::Input;
use regex_automata::util::captures::GroupInfo;
use regex_automata::util::iter::Searcher;
use regex_automata::util::primitives::{NonMaxUsize, PatternID};

#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
use super::broken::{Reader, Run};
use super::cached::{CachedRegex, LateRegex, Lease, at_char};
use super::chain::Chain;
use super::dialect::{KINDS, Terminators};
use super::scan::{LiteralScan, ScanIter};
use super::{Match, Tier};
use crate::sub::kernel::kernel::ByteClass;
use crate::sub::kernel::kernel::run::each_in;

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

/// The literals of a pattern anchored at the end, its case flag, and whether
/// it's anchored at the start too.
pub(super) type EndLiterals = (Box<[Box<[u8]>]>, bool, bool);

/// Where a literal set's match may start. A set anchored at the end runs on
/// the regex engine, whose search back from the end beats a scan of the
/// literals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SetStart {
    /// Anywhere in the haystack.
    Anywhere,
    /// At byte 0.
    AtStart,
}

/// A set of two or three bytes, for `[xy]` and `[xyz]` on the shape tier. The third byte is zero
/// where `n` is 2.
#[derive(Debug, Clone, Copy)]
pub(super) struct SmallByteSet {
    bytes: [u8; 3],
    n: u8,
}

impl SmallByteSet {
    /// `None` unless `src` holds two or three bytes.
    pub(super) const fn new(src: &[u8]) -> Option<Self> {
        match *src {
            [a, b] => Some(Self {
                bytes: [a, b, 0],
                n: 2,
            }),
            [a, b, c] => Some(Self {
                bytes: [a, b, c],
                n: 3,
            }),
            _ => None,
        }
    }

    #[inline]
    fn find(self, hay: &[u8]) -> Option<usize> {
        let [a, b, c] = self.bytes;
        if self.n == 2 {
            memchr::memchr2(a, b, hay)
        } else {
            memchr::memchr3(a, b, c, hay)
        }
    }

    #[inline]
    fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.n)]
    }
}

/// A shape-tier pattern, dispatched with byte ops and no regex engine.
///
/// `Contains(Finder)` is boxed because the `memmem::Finder` carries
/// pre-computed search tables that can be hundreds of bytes. The other
/// variants are small. Boxing keeps `ShapeOp` itself one cache line so
/// dispatch doesn't pay for cold variant data.
#[derive(Debug)]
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
    /// `/([a-z]+)=([0-9]+)/`, `/\w+=\S+$/` -- literals and class runs with one way to match.
    Chain(Box<Chain>),
    /// `/^foo$/` -- must cover the whole haystack.
    ExactMatch(Box<[u8]>),
}

/// The dispatch plan picked by the classifier.
///
/// `LiteralScan` and `meta::Regex` are large structures (each carries
/// internal heap allocations + several enums in the hundreds of bytes).
/// Boxing them keeps `Plan` itself one cache line -- the Shape variant
/// stays inline because it's used directly on the hottest path.
pub(super) enum Plan {
    /// A scan over a finite literal set, optionally anchored at the start.
    /// Regex engine never runs at match time.
    ///
    /// `literals` + `case_insensitive` are kept whole so `StrMatcherSet`
    /// can fold them into a cross-pattern merged AC without re-parsing.
    LiteralOnly {
        scan: Box<LiteralScan>,
        start: SetStart,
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

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Plan")
    }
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
    /// The build that reads `$` right on `hay`, for one search of it.
    pub(super) fn read<'h>(&self, hay: &'h [u8]) -> Reader<'_, 'h> {
        Reader::new(self.regex(hay), hay)
    }

    /// One search from `from`, out of line so the other tiers' ops stay small.
    #[inline(never)]
    fn find(&self, hay: &[u8], from: usize) -> Result<Option<Match>, BacktrackLimitError> {
        self.read(hay).find(from)
    }

    /// [`Self::find`]'s reason, for one `is_match`.
    #[inline(never)]
    fn is_match(&self, hay: &[u8]) -> bool {
        self.read(hay).is_match().unwrap_or(false)
    }

    /// [`Self::read`] of a `str`.
    pub(super) fn read_str<'h>(&self, hay: &'h str) -> Reader<'_, 'h> {
        Reader::text(self.regex(hay.as_bytes()), hay.as_bytes())
    }

    /// [`Self::find`] in a `str`.
    #[inline(never)]
    fn find_str(&self, hay: &str, from: usize) -> Result<Option<Match>, BacktrackLimitError> {
        self.read_str(hay).find(from)
    }

    /// [`Self::read`], for every match from `from` on, by Java's rule for empty ones when `java`.
    /// `text` is `hay` where it came as a `str`.
    pub(super) fn read_all<'h>(
        &self,
        hay: &'h [u8],
        text: Option<&'h str>,
        from: usize,
        java: bool,
    ) -> Run<'_, 'h> {
        let checked = || Reader::run(self.regex(hay), hay);
        let reader = text.map_or_else(checked, |text| self.read_str(text));
        Run::new(reader, from, java)
    }

    fn regex(&self, hay: &[u8]) -> &fancy_regex::Regex {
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
    /// How a final terminator is answered when every kind gets the same
    /// rule, else [`EndRule::PerKind`].
    pub(super) rule: EndRule,
    /// How each kind of final terminator is answered, indexed by
    /// [`Terminators::kind`], under [`EndRule::PerKind`].
    pub(super) per_kind: Option<Box<[EndRule; KINDS]>>,
}

/// How [`LineEnd`] answers a haystack that ends in a line terminator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum EndRule {
    /// `java` searches it.
    Marked,
    /// Every `$` is reached only after a taker of the whole terminator, so it
    /// holds at the end alone and `inner` searches all of the haystack. Only
    /// a kind in `per_kind` has it: a pattern whole for every kind is no
    /// [`LineEnd`].
    Whole,
    /// No match takes a byte of the final terminator, so `inner` finds on
    /// the haystack cut before it what `java` finds on all of it.
    Cut,
    /// The pattern ends in a class loop after a prefix of one length, so a
    /// match from one start ends at the terminator or at the end. `inner`
    /// searches the cut haystack, then the whole one: the cut match wins
    /// unless `tie_long` and the whole match starts no later.
    Ordered { tie_long: bool },
    /// The kinds of terminator have different rules, which `per_kind` lists.
    PerKind,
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
    /// `eol`, under [`Terminators::Lf`] for a plan that isn't cut and that
    /// meta can't search back from the end, reads each `$` as `Look::EndLF`:
    /// one search settles every match but one that ends before an interior
    /// `\n`.
    Regex {
        find: Box<LateRegex>,
        groups: Option<Box<LateRegex>>,
        layout: GroupInfo,
        eol: Option<Box<LateRegex>>,
    },
}

/// The cost table's row for the regex engine.
pub(super) const REGEX_COST_ROW: &str = "lazy_dfa_find";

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
    pub(super) fn is_match_other(&self, hay: &[u8]) -> bool {
        match self {
            Self::LiteralOnly { scan, start, .. } => match_set_is(scan, *start, hay),
            Self::Shape(op) => match_shape_is(op, hay),
            Self::Meta(r) => r.is_match(hay),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.is_match(hay),
            Self::LineEnd(le) => le.is_match(hay),
        }
    }

    /// [`Self::is_match`] for the plan another one asks. A call back into `is_match` would keep it
    /// from inlining, 10 instructions a call.
    #[inline(never)]
    pub(super) fn is_match_asked(&self, hay: &[u8]) -> bool {
        self.is_match_other(hay)
    }

    /// [`Self::is_match`], `Err` where the backtracking tier gave up.
    pub(super) fn try_is_match(&self, hay: &[u8]) -> Result<bool, BacktrackLimitError> {
        match self {
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.read(hay).is_match(),
            Self::LineEnd(le) if le.terminators.final_in(hay).is_none() => {
                le.inner.try_is_match(hay)
            }
            _ => Ok(self.is_match(hay)),
        }
    }

    /// [`Self::try_is_match`] in a `str`.
    pub(super) fn try_is_match_str(&self, hay: &str) -> Result<bool, BacktrackLimitError> {
        match self {
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.read_str(hay).is_match(),
            _ => self.try_is_match(hay.as_bytes()),
        }
    }

    /// [`Self::find`], `Err` where the backtracking tier gave up.
    pub(super) fn try_find(&self, hay: &[u8]) -> Result<Option<Match>, BacktrackLimitError> {
        match self {
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.find(hay, 0),
            Self::LineEnd(le) if le.terminators.final_in(hay).is_none() => le.inner.try_find(hay),
            _ => Ok(self.find(hay)),
        }
    }

    /// [`Self::try_find`] in a `str`.
    pub(super) fn try_find_str(&self, hay: &str) -> Result<Option<Match>, BacktrackLimitError> {
        match self {
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.find_str(hay, 0),
            _ => self.try_find(hay.as_bytes()),
        }
    }

    /// Find the first match per this plan, returning byte offsets.
    #[inline]
    pub(super) fn find(&self, hay: &[u8]) -> Option<Match> {
        // The engine is picked here, so the search inlines at its size with no upgrade.
        if let Self::Meta(r) = self {
            return r.find_text(hay);
        }
        if let Self::LineEnd(le) = self
            && let Ok(hay) = le.plain(hay)
            && let Self::Meta(r) = &le.inner
        {
            return r.find_text(hay);
        }
        self.find_other(hay)
    }

    /// Every plan's find, out of line so the `Meta` fast path in [`Self::find`]
    /// stays small enough for the regex search to inline.
    #[inline(never)]
    pub(super) fn find_other(&self, hay: &[u8]) -> Option<Match> {
        match self {
            Self::LiteralOnly { scan, start, .. } => match_set_find(scan, *start, hay),
            Self::Shape(op) => match_shape_find(op, hay),
            Self::Meta(r) => r.find_text(hay),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.find(hay, 0).ok().flatten(),
            Self::LineEnd(le) => le.find(hay),
        }
    }

    /// The leftmost match that starts at `from` or later. The haystack before
    /// `from` is still read by `^`, `\b` and lookbehind.
    pub(super) fn find_from(
        &self,
        hay: &[u8],
        from: usize,
    ) -> Result<Option<Match>, BacktrackLimitError> {
        Ok(match self {
            _ if from > hay.len() => None,
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) => r.find(hay, from)?,
            Self::LineEnd(le) => match le.plain(hay) {
                Ok(hay) => le.inner.find_from(hay, from)?,
                Err(t) => le.find_at(hay, t, from),
            },
            _ => self.find_within(hay, from, hay.len()),
        })
    }

    /// [`Self::find_from`] in a `str`.
    pub(super) fn find_from_str(
        &self,
        hay: &str,
        from: usize,
    ) -> Result<Option<Match>, BacktrackLimitError> {
        match self {
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(r) if from <= hay.len() => {
                r.find_str(hay, hay.ceil_char_boundary(from))
            }
            _ => self.find_from(hay.as_bytes(), from),
        }
    }

    /// Whether each start has one way to match, so where it ends is the only place it can.
    pub(super) fn one_way(&self) -> bool {
        matches!(self, Self::Shape(ShapeOp::Chain(chain)) if chain.one_way())
    }

    /// The match that starts at `from`, for a literal or shape plan.
    #[inline]
    pub(super) fn find_held(&self, hay: &[u8], from: usize) -> Option<Match> {
        let rest = hay.get(from..)?;
        let len = match self {
            Self::LiteralOnly {
                start: SetStart::Anywhere,
                literals,
                case_insensitive: fold,
                ..
            } => {
                if *fold {
                    literals.iter().find(|lit| folds(rest, lit))?.len()
                } else {
                    let first = rest.first();
                    // Two bytes rule most literals out without a call to compare. An empty one, as
                    // in `a|`, is always there.
                    let heads = |lit: &[u8]| {
                        lit.is_empty()
                            || lit.first() == first
                                && lit.last() == rest.get(lit.len() - 1)
                                && rest.starts_with(lit)
                    };
                    literals.iter().find(|lit| heads(lit))?.len()
                }
            }
            Self::Shape(ShapeOp::Contains(f)) => {
                rest.starts_with(f.needle()).then(|| f.needle().len())?
            }
            Self::Shape(ShapeOp::ContainsByte(b)) => (rest.first() == Some(b)).then_some(1)?,
            Self::Shape(ShapeOp::ByteSet(set)) => {
                set.bytes().contains(rest.first()?).then_some(1)?
            }
            Self::Shape(ShapeOp::Chain(chain)) => return chain.find_held(hay, from),
            _ => {
                let found = self.find_from(hay, from).ok().flatten();
                return found.filter(|m| m.start == from);
            }
        };
        Some(Match::over(from..from + len))
    }

    /// Whether `text` is one of a literal set's own, `None` for any other plan.
    pub(super) fn is_literal(&self, text: &[u8]) -> Option<bool> {
        let Self::LiteralOnly {
            literals,
            start: SetStart::Anywhere,
            case_insensitive: fold,
            ..
        } = self
        else {
            return None;
        };
        let same = |lit: &[u8]| lit == text || *fold && lit.eq_ignore_ascii_case(text);
        Some(literals.iter().any(|lit| same(lit)))
    }

    /// [`Self::find_from`] for a run of searches, no match where one gives up.
    #[cfg(feature = "regex")]
    #[inline]
    pub(super) fn find_next(&self, hay: &[u8], from: usize) -> Option<Match> {
        if let Self::Shape(ShapeOp::Chain(chain)) = self {
            return chain.find_in(hay, from, hay.len());
        }
        self.find_from(hay, from).ok().flatten()
    }

    /// See [`super::StrMatcher::match_overhead`].
    pub(super) fn match_overhead(&self) -> Option<usize> {
        match self {
            Self::LiteralOnly {
                start, literals, ..
            } => {
                let longest = literals.iter().map(|l| l.len()).max().unwrap_or(0);
                Some(match start {
                    SetStart::Anywhere => longest.saturating_sub(1),
                    SetStart::AtStart => literals.len().saturating_mul(longest),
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
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline] each `find_from` made a call of 9 instructions"
    )]
    pub(super) fn find_within(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let to = to.min(hay.len());
        if from > to {
            return None;
        }
        match self {
            Self::LiteralOnly {
                scan,
                start: SetStart::Anywhere,
                ..
            } => scan.find_span_in(hay, from, to),
            Self::Meta(r) => r
                .search(&Input::new(hay).span(from..to))
                .map(|m| Match::over(m.range())),
            Self::Shape(
                op @ (ShapeOp::ContainsByte(_) | ShapeOp::ByteSet(_) | ShapeOp::Contains(_)),
            ) => match_shape_find(op, &hay[from..to])
                .map(|m| Match::over(m.start + from..m.end + from)),
            // Anchored at the start, these read only `hay[..to]`, and a set
            // keeps its first literal that fits.
            Self::Shape(op @ (ShapeOp::StartsWith(_) | ShapeOp::StartClasses(_))) if from == 0 => {
                match_shape_find(op, &hay[..to])
            }
            Self::LiteralOnly { scan, .. } if from == 0 => match_set_start(scan, &hay[..to]),
            Self::Shape(op @ (ShapeOp::EndsWith(_) | ShapeOp::ExactMatch(_)))
                if to == hay.len() =>
            {
                match_shape_find(op, hay).filter(|m| m.start >= from)
            }
            Self::Shape(ShapeOp::Chain(chain)) => chain.find_in(hay, from, to),
            Self::LineEnd(le) => le.find_within(hay, from, to),
            _ => None,
        }
    }

    /// The plan that reads each `$` as the end alone.
    pub(super) fn inner(&self) -> &Self {
        match self {
            Self::LineEnd(le) => &le.inner,
            plan => plan,
        }
    }

    /// As [`Self::matches`], with Java's `Matcher.find` rule for empty matches:
    /// one may start where the last match ended, and the search after one
    /// resumes a character on.
    pub(super) fn java_matches<'m, 'h>(&'m self, hay: &'h [u8]) -> Matches<'m, 'h> {
        let kind = match self {
            Self::Meta(regex) => Kind::JavaRun {
                lease: regex.lease(hay),
                input: Input::new(hay),
            },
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
    /// time by the regex crate's rule for empty matches, of which `non_empty`
    /// says there are none. Not for a backtracking plan, whose search can give
    /// up.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "built in the caller's frame, the 120-byte iterator isn't returned through memory"
    )]
    pub(super) fn matches<'m, 'h>(&'m self, hay: &'h [u8], non_empty: bool) -> Matches<'m, 'h> {
        let (plan, hay) = match self {
            Self::LineEnd(le) => match le.plain(hay) {
                Ok(hay) => (&le.inner, hay),
                Err(_) => return self.matches_other(hay),
            },
            plan => (plan, hay),
        };
        let kind = match plan {
            Self::Meta(regex) if regex.is_once() => {
                let found = regex.find_text(hay);
                // One match needs no end test.
                return Matches {
                    kind: Kind::Once(found),
                    end: usize::MAX,
                };
            }
            Self::Meta(regex) => return Matches::regex(regex, hay, non_empty),
            Self::Shape(ShapeOp::ContainsByte(b)) => Kind::Byte(memchr::memchr_iter(*b, hay)),
            Self::Shape(ShapeOp::Contains(finder)) => Kind::Literal { finder, hay, at: 0 },
            _ => return plan.matches_other(hay),
        };
        Matches {
            kind,
            end: hay.len(),
        }
    }

    /// [`Self::matches`] on the plans it doesn't build inline.
    #[inline(never)]
    fn matches_other<'m, 'h>(&'m self, hay: &'h [u8]) -> Matches<'m, 'h> {
        // Each arm builds the iterator in place, as a `Kind` moved into it cost 13 instructions.
        let all = |kind| Matches {
            kind,
            end: hay.len(),
        };
        match self {
            Self::Meta(_) | Self::Shape(ShapeOp::ContainsByte(_) | ShapeOp::Contains(_)) => {
                unreachable!("invariant: `matches` builds these")
            }
            Self::LiteralOnly {
                scan,
                start: SetStart::Anywhere,
                ..
            } => match &**scan {
                LiteralScan::Automaton(ac) => all(Kind::Set(ac.find_iter(hay))),
                scan => all(Kind::Scan(scan.spans(hay))),
            },
            Self::LiteralOnly { .. } => all(Kind::Once(self.find(hay))),
            Self::Shape(ShapeOp::ByteSet(set)) => match *set.bytes() {
                [a, b] => all(Kind::Byte2(memchr::memchr2_iter(a, b, hay))),
                [a, b, c] => all(Kind::Byte3(memchr::memchr3_iter(a, b, c, hay))),
                _ => Matches::none(),
            },
            Self::Shape(op) if !matches!(op, ShapeOp::Chain(chain) if !chain.is_once()) => {
                all(Kind::Once(match_shape_find(op, hay)))
            }
            Self::Shape(_) | Self::LineEnd(_) => self.matches_from(hay, 0),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(_) => unreachable!("invariant: the matcher searches it in full"),
        }
    }

    /// The matches from `from` on, each a [`Self::find_from`] after the last.
    pub(super) fn matches_from<'m, 'h>(&'m self, hay: &'h [u8], from: usize) -> Matches<'m, 'h> {
        Matches {
            kind: Kind::Search {
                plan: self,
                hay,
                it: Searcher::new(Input::new(hay).span(from..hay.len())),
            },
            end: hay.len(),
        }
    }

    /// Literals + case flag for [`super::StrMatcherSet`] AC-merge.
    /// `None` for anchored, regex, or any other plan that depends on
    /// position.
    pub(super) fn merge_literals(&self) -> Option<(Vec<Vec<u8>>, bool)> {
        match self {
            Self::LiteralOnly {
                start: SetStart::Anywhere,
                literals,
                case_insensitive,
                ..
            } => Some((
                literals.iter().map(|l| l.to_vec()).collect(),
                *case_insensitive,
            )),
            Self::Shape(ShapeOp::ContainsByte(b)) => Some((vec![vec![*b]], false)),
            Self::Shape(ShapeOp::ByteSet(s)) => {
                Some((s.bytes().iter().map(|&b| vec![b]).collect(), false))
            }
            Self::Shape(ShapeOp::Contains(f)) => Some((vec![f.needle().to_vec()], false)),
            Self::LiteralOnly { .. } | Self::Shape(_) | Self::Meta(_) | Self::LineEnd(_) => None,
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(_) => None,
        }
    }

    /// The literal of a shape anchored at the end. `None` for any other plan.
    pub(super) fn end_literals(&self) -> Option<EndLiterals> {
        match self {
            Self::Shape(ShapeOp::EndsWith(lit)) => Some((Box::new([lit.clone()]), false, false)),
            Self::Shape(ShapeOp::ExactMatch(lit)) => Some((Box::new([lit.clone()]), false, true)),
            _ => None,
        }
    }

    /// The cost table's row for the engine that runs the search. A chain of
    /// literals and class runs and fancy-regex have none.
    pub(super) fn cost_row(&self) -> Option<&'static str> {
        match self {
            Self::Shape(ShapeOp::ContainsByte(_) | ShapeOp::ByteSet(_)) => Some("memchr"),
            Self::Shape(ShapeOp::Contains(_)) => Some("memmem"),
            Self::Shape(
                ShapeOp::StartsWith(_)
                | ShapeOp::EndsWith(_)
                | ShapeOp::ExactMatch(_)
                | ShapeOp::StartClasses(_),
            ) => Some("literal"),
            Self::Shape(ShapeOp::Chain(chain)) => {
                (chain.tier() == Tier::Regex).then_some(REGEX_COST_ROW)
            }
            Self::LiteralOnly { .. } => Some("aho_corasick"),
            Self::Meta(_) => Some(REGEX_COST_ROW),
            Self::LineEnd(le) => le.inner.cost_row(),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Self::Backtrack(_) => None,
        }
    }

    /// The chain that reads the groups of a match itself.
    #[inline]
    pub(super) fn chain(&self) -> Option<&Chain> {
        match self {
            Self::Shape(ShapeOp::Chain(chain)) => Some(chain),
            Self::LineEnd(le) => le.inner.chain(),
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
/// cache from the regex's pool when it is made and gives it back at its first
/// `None` or its drop, so iterators alive at once each hold one. A pattern
/// anchored at the start or the end, under the regex crate's rule, is searched
/// when the iterator is built and holds none.
pub(super) struct Matches<'m, 'h> {
    kind: Kind<'m, 'h>,
    /// Where a match that ends is the last, so no search runs after it: the
    /// haystack's end, `usize::MAX` where an empty match may follow one there.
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
    /// The Regex tier on a leased cache, with the regex crate's rule for
    /// empty matches.
    Regex {
        lease: Lease<'m>,
        input: Input<'h>,
        /// Where the last match ended.
        last: Option<usize>,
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
    /// A literal set on a packed or rare-byte scan, appended after `Done` so
    /// the arms `next` runs inline keep their layout.
    Scan(ScanIter<'m, 'h, false>),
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
        return Some(Match::over(m.range()));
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
    let m = Match::over(m.range());
    input.set_start(resume(input.haystack(), m));
    Some(m)
}

/// How many matches are left from `input`'s start, stepped as [`next_regex`]
/// steps, each search asked for the match's end alone.
#[inline]
fn count_stepped(lease: &mut Lease<'_>, input: &mut Input<'_>, last: &mut Option<usize>) -> usize {
    let (regex, chars, cache) = lease.parts();
    let mut n = 0;
    while let Some(m) = regex.search_half_with(cache, &at_char(chars, input)) {
        if *last == Some(m.offset()) {
            input.set_start(input.start() + 1);
            continue;
        }
        input.set_start(m.offset());
        *last = Some(m.offset());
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
    let (regex, _, cache) = lease.parts();
    let m = regex.search_with(cache, input)?;
    input.set_start(m.end());
    Some(Match::over(m.range()))
}

/// How many matches `it` has left on `lease`'s cache, each search asked for
/// the match's end alone.
#[inline]
pub(super) fn count_regex(lease: &mut Lease<'_>, it: &mut Searcher<'_>) -> usize {
    let (regex, chars, cache) = lease.parts();
    let mut n = 0;
    while it
        .advance_half(|input| Ok(regex.search_half_with(cache, &at_char(chars, input))))
        .is_some()
    {
        n += 1;
    }
    n
}

/// How many matches a pattern with no empty match has from `input`'s start
/// on, each search asked for the match's end alone.
#[inline]
pub(super) fn count_run(lease: &mut Lease<'_>, input: &Input<'_>) -> usize {
    let len = input.haystack().len();
    // Built from its parts, which stay in registers across the loop.
    let mut input = Input::new(input.haystack()).range(input.get_range());
    let (regex, _, cache) = lease.parts();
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
    /// The Regex tier on `hay`, its cache taken here so its first `next` runs
    /// inline as the others do. Out of line, as inlined it cost a once-only
    /// plan's caller 22 instructions a search.
    #[inline(never)]
    fn regex(regex: &'m CachedRegex, hay: &'h [u8], non_empty: bool) -> Self {
        let (lease, input) = (regex.lease(hay), Input::new(hay));
        if non_empty {
            Self {
                kind: Kind::RegexRun { lease, input },
                end: hay.len(),
            }
        } else {
            Self {
                kind: Kind::Regex {
                    lease,
                    input,
                    last: None,
                },
                end: usize::MAX,
            }
        }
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
            Kind::Search { plan, hay, it } => it
                .advance(|input| {
                    Ok(plan
                        .find_from(hay, input.start())
                        .ok()
                        .flatten()
                        .map(|m| regex_automata::Match::new(PatternID::ZERO, m.start..m.end)))
                })
                .map(|m| Match::over(m.range())),
            Kind::Java { plan, hay, at } => {
                let found = plan.find_from(hay, *at).ok().flatten();
                if let Some(m) = found {
                    *at = resume(hay, m);
                }
                found
            }
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Kind::Eager(found) => found.next(),
            Kind::Scan(hits) => hits.next().map(|m| Match::over(m.range())),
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
            Kind::Byte(hits) => hits.next().map(|i| Match::over(i..i + 1)),
            Kind::Byte2(hits) => hits.next().map(|i| Match::over(i..i + 1)),
            Kind::Byte3(hits) => hits.next().map(|i| Match::over(i..i + 1)),
            Kind::Literal { finder, hay, at } => {
                hay.get(*at..).and_then(|rest| finder.find(rest)).map(|i| {
                    let start = *at + i;
                    *at = start + finder.needle().len();
                    Match { start, end: *at }
                })
            }
            Kind::Set(hits) => hits.next().map(|m| Match::over(m.range())),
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
        let mut acc = init;
        if let Kind::RegexRun { lease, input } = &mut self.kind {
            let len = input.haystack().len();
            let (regex, _, cache) = lease.parts();
            while let Some(m) = regex.search_with(cache, input) {
                acc = f(acc, Match::over(m.range()));
                if m.end() == len {
                    break;
                }
                input.set_start(m.end());
            }
            return acc;
        }
        if let Kind::Scan(hits) = &mut self.kind {
            return hits.fold_on(acc, |acc, m| f(acc, Match::over(m.range())));
        }
        for m in self {
            acc = f(acc, m);
        }
        acc
    }

    /// The matches left. The Regex tier asks for each match's end alone, and
    /// memchr counts on its own. Counted in place, as a moved iterator is loaded
    /// wider than it was just stored, and each such load waits about 17 cycles.
    #[inline]
    fn count(mut self) -> usize {
        match &mut self.kind {
            Kind::Byte(hits) => hits.clone().count(),
            Kind::Byte2(hits) => hits.clone().count(),
            Kind::Byte3(hits) => hits.clone().count(),
            Kind::Set(hits) => hits.count(),
            Kind::Scan(hits) => hits.fold_on(0, |n, _| n + 1),
            Kind::Literal { finder, hay, at } => {
                let (mut at, step) = (*at, finder.needle().len());
                let mut n = 0;
                while let Some(i) = hay.get(at..).and_then(|rest| finder.find(rest)) {
                    at += i + step;
                    n += 1;
                }
                n
            }
            Kind::Regex { lease, input, last } => count_stepped(lease, input, last),
            Kind::RegexRun { lease, input } => count_run(lease, input),
            _ => {
                let mut n = 0;
                while self.next().is_some() {
                    n += 1;
                }
                n
            }
        }
    }
}

impl LineEnd {
    /// The rule of each kind of final terminator.
    #[cfg(test)]
    pub(super) fn rules(&self) -> [EndRule; KINDS] {
        self.per_kind
            .as_deref()
            .copied()
            .unwrap_or([self.rule; KINDS])
    }

    /// The haystack `inner` searches, or `Err` with where the final
    /// terminator starts when `java` has to.
    #[allow(
        clippy::inline_always,
        reason = "called, it gave `Plan::find` two more saved registers and x-start-class-find 3.8% more instructions"
    )]
    #[inline(always)]
    fn plain<'h>(&self, hay: &'h [u8]) -> Result<&'h [u8], usize> {
        match self.terminators.final_in(hay) {
            None => Ok(hay),
            Some(t) if matches!(self.rule, EndRule::Cut) => Ok(&hay[..t]),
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
            (Some(t), JavaEnd::Regex { find, .. }) => match self.rule_at(hay, t) {
                EndRule::Whole => self.inner.is_match(hay),
                EndRule::Cut => self.inner.is_match(&hay[..t]),
                _ => find.is_match(hay),
            },
            (Some(t), JavaEnd::Literals { .. }) => self.find_at(hay, t, 0).is_some(),
        }
    }

    /// The rule for the terminator that starts at `t` in `hay`, whichever
    /// kind it is.
    fn rule_at(&self, hay: &[u8], t: usize) -> EndRule {
        self.per_kind
            .as_ref()
            .map_or(self.rule, |rules| rules[self.terminators.kind(hay, t)])
    }

    /// [`Plan::find_within`] for a Java `$`: each `$` reads all of `hay`, and
    /// the match is searched within `from..to` rather than cut at `to`. Out of line, so
    /// [`Plan::find_within`] stays small enough to inline.
    #[inline(never)]
    fn find_within(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let Some(t) = self.terminators.final_in(hay) else {
            return self.inner.find_within(hay, from, to);
        };
        match &self.java {
            JavaEnd::Literals { .. } => self.find_at(hay, t, from).filter(|m| m.end <= to),
            JavaEnd::Regex { find, .. } => {
                let within = |to| {
                    let input = Input::new(hay).span(from..to);
                    java_end(|slots| find.search_slots(&input, slots))
                };
                // A `$` at `t` reads the terminator past `to`, and a first match inside the bound
                // is the first of those inside it.
                let past = || within(hay.len()).filter(|m| m.end <= to);
                let past = (t..hay.len()).contains(&to).then(past).flatten();
                past.or_else(|| within(to))
            }
        }
    }

    /// The first match starting at `from` or later in `hay`, whose final line
    /// terminator starts at `t`.
    pub(super) fn find_at(&self, hay: &[u8], t: usize, from: usize) -> Option<Match> {
        if let EndRule::Ordered { tie_long } = self.rule
            && let Ok(found) = self.ordered(hay, t, from, tie_long)
        {
            return found;
        }
        if matches!(self.rule, EndRule::PerKind | EndRule::Cut)
            && let Ok(found) = self.by_kind(hay, t, from)
        {
            return found;
        }
        match &self.java {
            JavaEnd::Literals {
                literals,
                case_insensitive,
                exact,
            } => end_literal(literals, *case_insensitive, *exact, hay, t, from),
            JavaEnd::Regex { find, eol, .. } => {
                let input = Input::new(hay).span(from..hay.len());
                if let Some(eol) = eol
                    && let ControlFlow::Break(answer) = settled(eol.search(&input), hay, t)
                {
                    return answer;
                }
                java_end(|slots| find.search_slots(&input, slots))
            }
        }
    }

    /// [`Self::find_at`] under [`EndRule::PerKind`] or [`EndRule::Cut`]: the
    /// rule of the final terminator's kind. `Err` when `inner` gave up or the rule is the marked
    /// search, which answers.
    #[inline(never)]
    fn by_kind(
        &self,
        hay: &[u8],
        t: usize,
        from: usize,
    ) -> Result<Option<Match>, BacktrackLimitError> {
        match self.rule_at(hay, t) {
            EndRule::Ordered { tie_long } => self.ordered(hay, t, from, tie_long),
            EndRule::Whole => self.inner.find_from(hay, from),
            EndRule::Cut => match hay.get(..t) {
                Some(cut) if from <= t => self.inner.find_from(cut, from),
                _ => Ok(None),
            },
            EndRule::Marked | EndRule::PerKind => Err(BacktrackLimitError),
        }
    }

    /// [`Self::find_at`] under [`EndRule::Ordered`]: `inner` from `from` on
    /// the haystack cut at `t`, then on all of it. `Err` when `inner` gave
    /// up, for the marked search to answer. Out of line, as it calls back
    /// into [`Plan::find_from`].
    #[inline(never)]
    fn ordered(
        &self,
        hay: &[u8],
        t: usize,
        from: usize,
        tie_long: bool,
    ) -> Result<Option<Match>, BacktrackLimitError> {
        let short = match hay.get(..t) {
            Some(cut) if from <= t => self.inner.find_from(cut, from)?,
            _ => None,
        };
        if short.is_some() && !tie_long {
            return Ok(short);
        }
        let long = self.inner.find_from(hay, from)?;
        Ok(match (short, long) {
            (Some(short), Some(long)) if short.start < long.start => Some(short),
            (short, long) => long.or(short),
        })
    }
}

/// `Break` with the answer a search on a [`JavaEnd::Regex`] `eol` gives
/// alone, its best match `found` in `hay` whose final `\n` starts at `t`: no
/// match, or one that ends at `t` or later or before no `\n`. `Continue` for
/// one that ends before an interior `\n`, which only the slot search settles.
fn settled(
    found: Option<regex_automata::Match>,
    hay: &[u8],
    t: usize,
) -> ControlFlow<Option<Match>> {
    let Some(m) = found else {
        return ControlFlow::Break(None);
    };
    if m.end() < t && hay.get(m.end()) == Some(&b'\n') {
        return ControlFlow::Continue(());
    }
    ControlFlow::Break(Some(Match::over(m.range())))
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
    Some(Match::over(start.get()..marker.unwrap_or(end).get()))
}

/// The backtracking tier passed its limit before a search finished, so what
/// it found so far is not the answer. The `try_` searches give this where the
/// others read it as no match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the backtracking limit was reached before the search finished")]
pub struct BacktrackLimitError;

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
fn match_set_is(scan: &LiteralScan, start: SetStart, hay: &[u8]) -> bool {
    match start {
        SetStart::Anywhere => scan.is_match(hay),
        SetStart::AtStart => match_set_start(scan, hay).is_some(),
    }
}

// Kept out of `find_other`, so the scan's dispatch doesn't crowd its shape arm.
#[inline(never)]
fn match_set_find(scan: &LiteralScan, start: SetStart, hay: &[u8]) -> Option<Match> {
    match start {
        SetStart::Anywhere => scan.find_span_in(hay, 0, hay.len()),
        SetStart::AtStart => match_set_start(scan, hay),
    }
}

/// A set anchored at the start matches the literal `hay` starts with that
/// the scan prefers, in one anchored walk. The plan builds the scan with
/// [`LiteralScan::anchored`].
fn match_set_start(scan: &LiteralScan, hay: &[u8]) -> Option<Match> {
    scan.find_at_start(hay).map(|m| Match::over(0..m.end()))
}

// ---------------------------------------------------------------------------
// Shape dispatch -- one match arm per op, 1-3 instructions each
// ---------------------------------------------------------------------------

#[inline]
fn match_shape_is(op: &ShapeOp, hay: &[u8]) -> bool {
    match op {
        ShapeOp::ContainsByte(b) => memchr::memchr(*b, hay).is_some(),
        ShapeOp::ByteSet(s) => s.find(hay).is_some(),
        ShapeOp::Contains(f) => f.find(hay).is_some(),
        ShapeOp::StartsWith(lit) => hay.starts_with(lit),
        ShapeOp::StartClasses(run) => each_in(run, hay),
        ShapeOp::EndsWith(lit) => hay.ends_with(lit),
        ShapeOp::Chain(chain) => chain.is_match(hay),
        ShapeOp::ExactMatch(lit) => hay == lit.as_ref(),
    }
}

/// Whether `hay` starts with `lit` without ASCII case.
fn folds(hay: &[u8], lit: &[u8]) -> bool {
    hay.get(..lit.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(lit))
}

#[allow(
    clippy::inline_always,
    reason = "a start-class find is under 100 instructions, so a call shows"
)]
#[inline(always)]
fn match_shape_find(op: &ShapeOp, hay: &[u8]) -> Option<Match> {
    match op {
        ShapeOp::ContainsByte(b) => memchr::memchr(*b, hay).map(|i| Match::over(i..i + 1)),
        ShapeOp::ByteSet(s) => s.find(hay).map(|i| Match::over(i..i + 1)),
        ShapeOp::Contains(f) => f.find(hay).map(|i| Match::over(i..i + f.needle().len())),
        ShapeOp::StartsWith(lit) => hay.starts_with(lit).then_some(Match::over(0..lit.len())),
        ShapeOp::StartClasses(run) => each_in(run, hay).then_some(Match::over(0..run.len())),
        // `then_some` eagerly evaluates the Match struct, so the subtraction
        // `hay.len() - lit.len()` underflows (panics in debug, wraps in release)
        // when the haystack is shorter than the literal -- even though
        // `ends_with` returns false. `then(closure)` defers evaluation.
        ShapeOp::EndsWith(lit) => hay
            .ends_with(lit)
            .then(|| Match::over(hay.len() - lit.len()..hay.len())),
        ShapeOp::Chain(chain) => chain.find_in(hay, 0, hay.len()),
        ShapeOp::ExactMatch(lit) => (hay == lit.as_ref()).then_some(Match::over(0..hay.len())),
    }
}
