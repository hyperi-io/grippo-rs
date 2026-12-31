// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/mod.rs
// Purpose:   Public API for the strmatch regex->fast-path matcher
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Regex patterns, run on the cheapest engine that gives the same answer.
//!
//! Operators write a regex. `strmatch` classifies it into a tier at build
//! time and dispatches to that tier's engine at match time:
//!
//! - **Byte** (<= 30 ns) -- direct byte ops: `memchr` / `memchr2` /
//!   `memchr3` / single-byte `starts_with` / `ends_with` / `==`, and a walk
//!   along a chain of literals and class runs (`^\d\d`, `([a-z]+)=([0-9]+)`).
//! - **Literal** (<= 200 ns) -- single multi-byte literal:
//!   `memmem::Finder` / multi-byte `starts_with` / `ends_with` / `==`.
//! - **`LiteralSet`** (<= 500 ns) -- `aho-corasick` over >= 2 literals,
//!   optionally anchored at the start. A set anchored at the end searches
//!   on the regex engine, which beat a reverse literal scan there.
//! - **Regex** (engine-bounded) -- fall through to
//!   `regex-automata::meta::Regex`. Has its own internal prefilter
//!   pipeline. Cost depends on pattern and haystack. A matcher keeps at most
//!   one spare search cache per core, up to 64, and one for the first thread
//!   to search it, which the next thread takes once that one exits: 1,000 matchers each searched once by 64 threads at once
//!   hold 397,568 KiB, against 410,132 KiB on the regex crate's own pool.
//! - **Backtracking** (exponential) -- lookaround and backreferences on
//!   fancy-regex, with the `backtracking` feature and
//!   `StrMatcherBuilder::backtracking`.
//!
//! Captures, replace and split run on the same tier: see
//! [`StrMatcher::captures`], [`StrMatcher::replace_all`] and
//! [`StrMatcher::split`].
//!
//! Budgets are typical for a modern x86 server on a ~200-byte
//! haystack. See `cost::of` and `crates/grippo/benches/strmatch.rs`.
//!
//! ## Fall-through logging
//!
//! When a pattern compiles to [`Tier::Regex`] (the engine
//! fall-back), `strmatch` emits **one** WARN per distinct pattern per
//! process, capped at 10 distinct WARNs total. After the cap, further
//! fall-through patterns log at DEBUG. A counter
//! `grippo_strmatch_regex_fallback_total` increments on every
//! fall-through whatever the log level, so operators can scrape that
//! rather than read logs.
//!
//! ## Quality gates
//!
//! Use [`StrMatcher::builder`] with [`StrMatcherBuilder::min_tier`] to
//! reject (or loudly warn about) patterns that fall below an
//! operator-chosen tier, for hot-path configs that can't take a regex
//! fall-through.
//!
//! ## Example
//!
//! ```
//! use grippo::strmatch::{Tier, OnBelowMin, StrMatcher};
//!
//! // Byte tier -- anchored single byte, dispatches to hay.first() == Some(b)
//! let m = StrMatcher::new(r"^/")?;
//! assert_eq!(m.tier(), Tier::Byte);
//! assert!(m.is_match(b"/api/v1/orders"));
//!
//! // Literal tier -- multi-byte literal, dispatches to memmem
//! let m = StrMatcher::new(r"AKIA")?;
//! assert_eq!(m.tier(), Tier::Literal);
//! assert!(m.is_match(b"... AKIA1234 ..."));
//!
//! // LiteralSet tier -- alternation, dispatches to AhoCorasick
//! let m = StrMatcher::new(r"AKIA|ghp_|sk_live_")?;
//! assert_eq!(m.tier(), Tier::LiteralSet);
//! assert!(m.is_match(b"github token: ghp_abcdef"));
//!
//! // Regex tier -- falls through to engine; refuse the build instead
//! let err = StrMatcher::builder()
//!     .min_tier(Tier::LiteralSet)
//!     .on_below_min(OnBelowMin::Reject)
//!     .build(r"\berror\b")
//!     .unwrap_err();
//! assert!(err.to_string().contains("tier"));
//! # Ok::<(), grippo::strmatch::BuildError>(())
//! ```

#[cfg(any(
    feature = "backtracking",
    feature = "format-kv-patterns",
    feature = "grok"
))]
pub(crate) mod broken;
mod cached;
mod chain;
mod charset;
mod classify;
pub(crate) mod dense;
mod dialect;
mod direct;
#[cfg(feature = "regex")]
pub mod drop_in;
#[cfg(feature = "glob")]
mod glob;
mod joined;
mod js;
mod literals;
mod ops;
mod pcre;
mod plan;
mod py;
mod python_tables;
mod replace;
pub(crate) mod scan;

use thiserror::Error;

#[cfg(feature = "grok")]
pub(crate) use classify::repeats_rewritten;
use classify::{Classified, Groups, Options};
use dialect::Terminators;
#[doc(hidden)]
pub use dialect::ascii_set;
use joined::Joined;
use plan::{Matches, Plan};
use regex_syntax::hir::Hir;

pub use crate::sub::core::Dialect;
pub use crate::sub::core::Tier;
pub use crate::sub::core::TierCounts;
pub use crate::sub::signature::signature::{
    MAX_ALL_OF, MAX_VERIFY, Signature, SignatureBuilder, SignatureError, SignatureMatch,
    SignatureScratch, SignatureSet, Specificity, Verify,
};
#[cfg(test)]
pub(crate) use direct::WIDE;
/// A regex's lazy DFA pair searched without meta's front door, for the crates
/// whose regex tiers reject on the hot path.
#[doc(hidden)]
pub use direct::{Direct, DirectPlan};
#[cfg(feature = "glob")]
pub use glob::{GlobBuilder, GlobMatcher};
pub use literals::{FindIter, LiteralSet, LiteralSetBuilder};
pub use ops::{Captures, Hold, ReplaceError, ReplaceSyntax};
pub use plan::BacktrackLimitError;
pub use replace::Replacement;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Byte offsets of a match. End is exclusive: `&hay[start..end]` is the
/// matched slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Match {
    /// First byte of the match.
    pub start: usize,
    /// One past the last byte of the match.
    pub end: usize,
}

impl Match {
    const fn over(at: std::ops::Range<usize>) -> Self {
        Self {
            start: at.start,
            end: at.end,
        }
    }
}

/// Like [`Match`] but also identifies which input pattern matched in a
/// [`StrMatcherSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetMatch {
    /// First byte of the match.
    pub start: usize,
    /// One past the last byte of the match.
    pub end: usize,
    /// Position of the matching pattern in the set's input order.
    pub index: usize,
}

/// [`StrMatcherSet::find_iter`]'s matches: one source's as it finds them, or
/// several sources' merged and sorted.
enum SetIter<M, O> {
    Merged(M),
    One(O),
    Sorted(std::vec::IntoIter<SetMatch>),
}

impl<M: Iterator<Item = SetMatch>, O: Iterator<Item = SetMatch>> Iterator for SetIter<M, O> {
    type Item = SetMatch;

    #[inline]
    fn next(&mut self) -> Option<SetMatch> {
        match self {
            Self::Merged(m) => m.next(),
            Self::One(o) => o.next(),
            Self::Sorted(s) => s.next(),
        }
    }
}

/// Failure modes during construction.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BuildError {
    /// The pattern is empty.
    #[error(
        "an empty pattern matches every position: pass a non-empty literal, \
         or wrap the matcher in an Option for an absent-matcher slot"
    )]
    Empty,

    /// The regex parser rejected the pattern.
    #[error("regex syntax error in pattern {pattern:?}: {hint}")]
    Syntax {
        /// The pattern as given.
        pattern: String,
        /// The parser's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
        /// What to change.
        hint: &'static str,
    },

    /// The pattern parsed, but the regex engine refused to compile it, most
    /// often because it is over the engine's size limit.
    #[error("pattern {pattern:?} does not compile: {hint}")]
    Compile {
        /// The pattern as given.
        pattern: String,
        /// The engine's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
        /// What to change.
        hint: &'static str,
    },

    /// The pattern can't be read in the dialect the builder asked for.
    #[error("pattern {pattern:?} can't be read in the dialect the builder asked for: {hint}")]
    Dialect {
        /// The pattern as given.
        pattern: String,
        /// What to change.
        hint: &'static str,
    },

    /// The capture group table doesn't build, most often because the pattern
    /// has too many groups.
    #[error("the capture groups of {pattern:?} don't build: {hint}")]
    Groups {
        /// The pattern as given.
        pattern: String,
        /// The group table's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
        /// What to change.
        hint: &'static str,
    },

    /// The literal automaton refused the literal set, most often because it is
    /// over the automaton's size limit.
    #[error("the literal automaton does not build: {hint}")]
    Automaton {
        /// The automaton's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
        /// What to change.
        hint: &'static str,
    },

    /// The glob does not parse.
    #[cfg(feature = "glob")]
    #[error("glob {pattern:?} does not parse: {hint}")]
    Glob {
        /// The glob as given.
        pattern: String,
        /// The glob parser's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
        /// What to change.
        hint: &'static str,
    },

    /// A glob read with glob 0.3's options doesn't parse, or asks for
    /// options that don't combine.
    #[cfg(feature = "glob")]
    #[error("glob {pattern:?} does not parse at byte {offset}: {hint}")]
    GlobSyntax {
        /// The glob as given.
        pattern: String,
        /// The byte offset where reading stopped.
        offset: usize,
        /// What to change.
        hint: &'static str,
    },

    /// The pattern compiled to a tier below the builder's minimum.
    #[error(
        "pattern {pattern:?} compiles to tier {got}, but the builder requires \
         at least {wanted} ({reason}): {hint}"
    )]
    TierTooLow {
        /// The pattern as given.
        pattern: String,
        /// The builder's minimum.
        wanted: Tier,
        /// The tier the pattern compiled to.
        got: Tier,
        /// Machine-readable name of the feature that set the tier.
        reason: &'static str,
        /// What to change.
        hint: &'static str,
    },
}

/// What to do when a pattern's classification falls below the
/// builder's `min_tier`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnBelowMin {
    /// Default -- proceed quietly. The WARN cap still lets up to ten
    /// WARNs per process through for fall-through patterns.
    #[default]
    Allow,
    /// Proceed, but log a WARN now that skips the WARN cap, for a caller
    /// that wants every fall-through logged whatever the process-wide
    /// dedup state.
    Warn,
    /// Refuse to build. Returns [`BuildError::TierTooLow`].
    Reject,
}

// ---------------------------------------------------------------------------
// StrMatcher
// ---------------------------------------------------------------------------

/// Compiled pattern with tier-aware dispatch.
pub struct StrMatcher {
    plan: Plan,
    groups: Groups,
    tier: Tier,
    pattern: String,
    /// Short machine-readable reason (e.g. `"literal:starts-with"`,
    /// `"literal-only:alternation"`, `"unbounded-quantifier"`).
    reason: &'static str,
    /// What to change to reach a faster tier. Empty on the fast tiers.
    hint: &'static str,
    /// Iterate with Java's rule for empty matches.
    java_empty: bool,
    /// See [`Classified::line_end`].
    line_end: Option<Terminators>,
    dialect: Dialect,
    /// No match is empty, so a match that ends the haystack is the last.
    non_empty: bool,
    /// Every match of valid UTF-8 starts and ends on a character boundary.
    boundary_safe: bool,
    /// Groups in the pattern, counting group 0.
    group_count: usize,
    /// Slots a [`Captures`] for this matcher holds, which is more than the
    /// groups need when the plan reads a Java `$` with a hidden group.
    slot_count: usize,
    /// This matcher's number, unique in the process, stamped on the
    /// [`Captures`] it makes so `captures_into` knows them in one compare.
    id: u64,
    /// What this matcher was built with, to build `whole`.
    builder: StrMatcherBuilder,
    /// The matcher for [`Hold::Whole`], `None` when it can't be built.
    whole: std::sync::OnceLock<Option<Box<Self>>>,
}

/// The number the next [`StrMatcher`] built takes. 0 stamps no matcher.
static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// `m` starts and ends on character boundaries of `hay`.
const fn on_boundaries(hay: &str, m: Match) -> bool {
    hay.is_char_boundary(m.start) && hay.is_char_boundary(m.end)
}

impl std::fmt::Debug for StrMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StrMatcher")
            .field("tier", &self.tier)
            .field("pattern", &self.pattern)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

impl StrMatcher {
    /// Compile `pattern` with default options (no minimum tier, no
    /// case-insensitivity).
    ///
    /// # Errors
    ///
    /// Returns `Err` if the pattern is empty or fails to parse. See
    /// [`BuildError`] for the structured variants.
    pub fn new(pattern: &str) -> Result<Self, BuildError> {
        Self::builder().build(pattern)
    }

    /// Start a builder.
    #[must_use]
    pub fn builder() -> StrMatcherBuilder {
        StrMatcherBuilder::new()
    }

    /// `true` if the haystack contains a match.
    #[inline]
    #[must_use]
    pub fn is_match(&self, hay: &[u8]) -> bool {
        self.plan.is_match(hay)
    }

    /// Find the first match, returning byte offsets.
    #[inline]
    #[must_use]
    pub fn find(&self, hay: &[u8]) -> Option<Match> {
        self.plan.find(hay)
    }

    /// [`Self::is_match`], `Err` where the backtracking tier passed its limit
    /// before the search finished. Every other tier gives `Ok`, and so does a
    /// backtracking search that finishes. `is_match` reads the same limit as
    /// no match.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_is_match(&self, hay: &[u8]) -> Result<bool, BacktrackLimitError> {
        self.plan.try_is_match(hay)
    }

    /// [`Self::find`], `Err` where the backtracking tier passed its limit
    /// before the search finished.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_find(&self, hay: &[u8]) -> Result<Option<Match>, BacktrackLimitError> {
        self.plan.try_find(hay)
    }

    /// The leftmost match that starts at `from` or later, `None` past the
    /// end. `^`, `\b` and lookbehind still read the bytes before `from`, so
    /// `(?<!\\),` at `from` sees a backslash just before it.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_find_from(
        &self,
        hay: &[u8],
        from: usize,
    ) -> Result<Option<Match>, BacktrackLimitError> {
        self.plan.find_from(hay, from)
    }

    /// [`Self::try_find_from`] in a `str`, with the matches [`Self::find_str`] keeps. A `from`
    /// inside a character is read as the next one's start.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    #[doc(hidden)]
    pub fn try_find_from_str(
        &self,
        hay: &str,
        from: usize,
    ) -> Result<Option<Match>, BacktrackLimitError> {
        let mut from = hay.ceil_char_boundary(from).max(from);
        let mut skipped = None;
        loop {
            match self.plan.find_from_str(hay, from)? {
                // As in the iterators, no empty match stands at the end of the match before it.
                Some(m) if m.start == m.end && skipped == Some(m.end) && !self.java_empty => {
                    from = m.end + 1;
                }
                Some(m) if !on_boundaries(hay, m) => {
                    from = m.end.max(m.start + 1);
                    skipped = Some(m.end);
                }
                found => return Ok(found),
            }
        }
    }

    /// The leftmost match lying wholly inside `hay[from..to]`. Unlike a
    /// search of that slice, `^`, `$` and `\b` read the bytes around it. A
    /// pattern on the backtracking tier finds none: build it without
    /// backtracking to search a span.
    #[must_use]
    pub fn find_within(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let end = self.line_end.filter(|_| to < hay.len());
        let Some(t) = end.and_then(|end| end.final_in(hay)) else {
            return self.plan.find_within(hay, from, to);
        };
        let cut = self.plan.inner().find_within(&hay[..t], from, to);
        if to <= t {
            return cut;
        }
        // The bound splits the terminator, and a match may take the part before it.
        let split = self.plan.find_within(hay, from, to);
        split.into_iter().chain(cut).min_by_key(|m| m.start)
    }

    /// The most bytes a literal search that finds a match may read besides
    /// those up to the match's end: the reach past it that rules out a
    /// longer literal, and an anchored set's compares of each literal.
    /// `None` where a regex engine runs the search, which may read its whole
    /// span.
    #[must_use]
    pub fn match_overhead(&self) -> Option<usize> {
        self.plan.match_overhead()
    }

    /// Every match is at least one byte long. Lookaround and backreferences
    /// count no length, so `(?=,)` reads `false`.
    #[must_use]
    pub const fn never_empty(&self) -> bool {
        self.non_empty
    }

    /// Every non-overlapping match in order, each found as the iterator is
    /// advanced. On the Regex tier an iterator holds a search cache from when
    /// it is made to its first `None` or its drop, so iterators alive at once
    /// each take one from the regex's pool. A count reads only match ends, so
    /// the first span read after count-only searches may grow that cache once.
    /// A pattern anchored at the start or the end matches once at most, and
    /// on the Regex tier, under the regex crate's rule for empty matches, it is
    /// searched when the iterator is built. Anchored shape-tier ops
    /// (`StartsWith`/`EndsWith`/`ExactMatch`) yield at most one match. The
    /// backtracking tier searches the whole haystack first, and passing its
    /// limit gives no match, where [`Self::try_find_iter`] gives the error.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "inlined with the plan's builder, so a loop builds its iterator in place"
    )]
    pub fn find_iter(&self, hay: &[u8]) -> impl Iterator<Item = Match> {
        self.matches_all(hay)
    }

    /// Every match of `hay`, for the ops that give no error: no `Result`
    /// stands between the plan's iterator and the caller's.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "as `find_iter`, which it builds in place"
    )]
    fn matches_all<'h>(&self, hay: &'h [u8]) -> Matches<'_, 'h> {
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        if matches!(self.plan, Plan::Backtrack(_)) {
            return self
                .matches(hay, None, usize::MAX)
                .unwrap_or_else(|_| Matches::none());
        }
        if self.java_empty {
            self.plan.java_matches(hay)
        } else {
            self.plan.matches(hay, self.non_empty)
        }
    }

    /// [`Self::find_iter`], `Err` where the backtracking tier passed its
    /// limit before the last match was found.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_find_iter(
        &self,
        hay: &[u8],
    ) -> Result<impl Iterator<Item = Match>, BacktrackLimitError> {
        self.matches(hay, None, usize::MAX)
    }

    /// The matches of `hay` in order, by the iteration rule the builder chose.
    /// `text` is `hay` as UTF-8 for the `str` ops, which skip a match that
    /// splits a character. A `cap` of 0 runs no search. The backtracking tier
    /// finds the first `cap` matches up front, and gives `Err` where it passed
    /// its limit before it found them.
    #[cfg_attr(
        not(any(feature = "backtracking", feature = "format-kv-patterns")),
        expect(unused_variables, reason = "text feeds only the backtracking tier")
    )]
    #[allow(
        clippy::unnecessary_wraps,
        reason = "only the backtracking tier, behind its feature, gives an error"
    )]
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "inlined `Plan::matches` alone grows the ops that call this past the inliner's limit"
    )]
    fn matches<'h>(
        &self,
        hay: &'h [u8],
        text: Option<&'h str>,
        cap: usize,
    ) -> Result<Matches<'_, 'h>, BacktrackLimitError> {
        if cap == 0 {
            return Ok(Matches::none());
        }
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        if matches!(self.plan, Plan::Backtrack(_)) {
            let mut found: Vec<Match> = Vec::new();
            let complete = self.each_match(hay, text, |m| {
                if text.is_none_or(|t| on_boundaries(t, m)) {
                    found.push(m);
                }
                found.len() < cap
            });
            return if complete {
                Ok(Matches::of(found))
            } else {
                Err(BacktrackLimitError)
            };
        }
        Ok(if self.java_empty {
            self.plan.java_matches(hay)
        } else {
            self.plan.matches(hay, self.non_empty)
        })
    }

    /// [`Self::is_match`] over UTF-8 text. A match that doesn't start and end
    /// on character boundaries doesn't count, as in the regex crate's `str`
    /// search, so `\B` finds no match in the bytes of one character.
    #[must_use]
    pub fn is_match_str(&self, hay: &str) -> bool {
        let found = if self.tier == Tier::Backtracking {
            self.plan.try_is_match_str(hay).unwrap_or(false)
        } else {
            self.is_match(hay.as_bytes())
        };
        found && (self.boundary_safe || hay.is_ascii() || self.find_str(hay).is_some())
    }

    /// [`Self::find`] over UTF-8 text, skipping every match that doesn't start
    /// and end on a character boundary. The regex crate's `str` search skips
    /// an empty match inside a character, which `a*` gives in the middle of
    /// `\u{e9}`. A longer match that splits one, which only a pattern read as
    /// bytes can give, is skipped too, so the offsets always cut `hay` into
    /// `&str`.
    #[must_use]
    pub fn find_str(&self, hay: &str) -> Option<Match> {
        self.try_find_str(hay).ok().flatten()
    }

    /// [`Self::is_match_str`], `Err` where the backtracking tier passed its
    /// limit before the search finished.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_is_match_str(&self, hay: &str) -> Result<bool, BacktrackLimitError> {
        Ok(self.plan.try_is_match_str(hay)?
            && (self.boundary_safe || hay.is_ascii() || self.try_find_str(hay)?.is_some()))
    }

    /// [`Self::find_str`], `Err` where the backtracking tier passed its limit
    /// before the search finished.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_find_str(&self, hay: &str) -> Result<Option<Match>, BacktrackLimitError> {
        match self.plan.try_find_str(hay)? {
            Some(m) if !on_boundaries(hay, m) => {
                let mut first = None;
                let done = self.each_match_str(hay, |m| {
                    first = Some(m);
                    false
                });
                done.then_some(first).ok_or(BacktrackLimitError)
            }
            found => Ok(found),
        }
    }

    /// [`Self::find_iter`] over UTF-8 text, with the matches
    /// [`Self::find_str`] keeps.
    pub fn find_iter_str(&self, hay: &str) -> impl Iterator<Item = Match> {
        self.on_boundaries(hay, usize::MAX)
    }

    /// [`Self::find_iter_str`], `Err` where the backtracking tier passed its
    /// limit before the last match was found.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_find_iter_str(
        &self,
        hay: &str,
    ) -> Result<impl Iterator<Item = Match>, BacktrackLimitError> {
        let all = self.matches(hay.as_bytes(), Some(hay), usize::MAX)?;
        Ok(all.filter(move |m| on_boundaries(hay, *m)))
    }

    /// [`Self::each_match`] over UTF-8 text, passing on only the matches that
    /// start and end on a character boundary.
    fn each_match_str(&self, hay: &str, mut f: impl FnMut(Match) -> bool) -> bool {
        self.each_match(hay.as_bytes(), Some(hay), |m| {
            !on_boundaries(hay, m) || f(m)
        })
    }

    /// Call `f` on every non-overlapping match in order until it returns
    /// `false`, by the iteration rule the builder chose. Returns `false` when
    /// the backtracking tier passed its limit. `text` is `hay` where it came as a `str`.
    #[cfg_attr(
        not(any(feature = "backtracking", feature = "format-kv-patterns")),
        expect(unused_variables, reason = "text feeds only the backtracking tier")
    )]
    fn each_match(&self, hay: &[u8], text: Option<&str>, mut f: impl FnMut(Match) -> bool) -> bool {
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        if let Plan::Backtrack(plan) = &self.plan {
            let mut run = plan.read_all(hay, text, 0, self.java_empty);
            loop {
                match run.next(broken::Reader::find) {
                    Ok(Some(m)) if f(m) => {}
                    done => return done.is_ok(),
                }
            }
        }
        for m in self.matches_all(hay) {
            if !f(m) {
                break;
            }
        }
        true
    }

    /// The tier this matcher dispatches to. Useful for telemetry and
    /// assertions in tests.
    #[must_use]
    pub const fn tier(&self) -> Tier {
        self.tier
    }

    /// What a match costs on the reference host: the measured row of the
    /// engine that runs the search. `None` for a plan with no row.
    #[must_use]
    pub fn cost(&self) -> Option<crate::sub::strmatch::cost::Cost> {
        self.plan
            .cost_row()
            .and_then(crate::sub::strmatch::cost::of)
    }

    /// The original pattern string passed to [`Self::new`] (or the
    /// builder).
    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Short machine-readable reason for the tier choice. For the
    /// fast-path tiers this is a "success" reason (e.g.
    /// `"literal:starts-with"`). For Regex fall-through it names the
    /// disqualifying feature (`"unbounded-quantifier"`,
    /// `"word-boundary"`, ...).
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        self.reason
    }

    /// What to change to reach a faster tier, empty when there is nothing to
    /// change.
    #[must_use]
    pub const fn hint(&self) -> &'static str {
        self.hint
    }

    /// The dialect the builder read the pattern in. A matcher built with
    /// [`Dialect::Java`] and a Java setting turned off after it reads that
    /// setting the Rust way.
    #[must_use]
    pub const fn dialect(&self) -> Dialect {
        self.dialect
    }
}

// ---------------------------------------------------------------------------
// StrMatcherBuilder
// ---------------------------------------------------------------------------

/// Builder for [`StrMatcher`]. Carries minimum-tier policy and the
/// case-insensitivity flag.
#[derive(Debug, Clone, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches, each set by its own method"
)]
pub struct StrMatcherBuilder {
    min_tier: Option<Tier>,
    on_below_min: OnBelowMin,
    ascii_case_insensitive: bool,
    ascii_classes: Option<bool>,
    java_line_end: Option<bool>,
    java_dot: Option<bool>,
    java_empty_matches: Option<bool>,
    dialect: Dialect,
    crlf: bool,
    short_texts: bool,
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    backtracking: bool,
}

impl StrMatcherBuilder {
    /// Create a builder with default options (no minimum tier, no
    /// case-insensitivity).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Never build a dense DFA, for one of many patterns that read a short text each.
    #[cfg(feature = "ua")]
    #[must_use]
    pub(crate) const fn short_texts(mut self) -> Self {
        self.short_texts = true;
        self
    }

    /// Reject (or warn about) patterns that classify below this tier.
    ///
    /// Tiers rank as [`Tier::rank`] orders them, fastest first:
    /// `Fixed > Byte > Literal > LiteralSet > Field > Regex > Backtracking`. Setting
    /// `min_tier(LiteralSet)` allows the first four and triggers
    /// `on_below_min` for the last three.
    #[must_use]
    pub const fn min_tier(mut self, tier: Tier) -> Self {
        self.min_tier = Some(tier);
        self
    }

    /// What to do when a pattern falls below `min_tier`.
    #[must_use]
    pub const fn on_below_min(mut self, policy: OnBelowMin) -> Self {
        self.on_below_min = policy;
        self
    }

    /// Build a case-insensitive matcher that folds ASCII letters only.
    ///
    /// The literal tiers honour the flag via
    /// `aho_corasick::AhoCorasickBuilder::ascii_case_insensitive`, and
    /// shape-tier dispatch downgrades to the literal tier when this flag is
    /// set, since `memchr` does not fold case. The regex tier and the capture
    /// engine run on the pattern with each ASCII letter folded, so every tier
    /// gives the same answer. The backtracking tier folds Unicode.
    #[must_use]
    pub const fn ascii_case_insensitive(mut self, enabled: bool) -> Self {
        self.ascii_case_insensitive = enabled;
        self
    }

    /// Read `\d`, `\w` and `\s` (and `\D`, `\W`, `\S`) as their ASCII sets,
    /// `[0-9]`, `[0-9A-Za-z_]` and `[\t\n\x0B\x0C\r ]`, as Java's regex does
    /// by default. `\b` stays Unicode. A pattern that turns on verbose mode
    /// fails with [`BuildError::Dialect`].
    #[must_use]
    pub const fn ascii_classes(mut self, enabled: bool) -> Self {
        self.ascii_classes = Some(enabled);
        self
    }

    /// Read `$` as Java's regex does without the MULTILINE flag: the end of
    /// the haystack, or just before a line terminator that ends it, `\n`,
    /// `\r\n`, `\r`, U+0085, U+2028 or U+2029. `\d+$` finds `12` in `12\n`.
    /// Off by default, when `$` is the end only. `\z` stays the end.
    ///
    /// A pattern with no `$` builds as it would without the option. One with
    /// a `$` runs its own tier on a haystack that ends in no terminator. On
    /// one that does, a literal pattern checks both places `$` holds, and any
    /// other runs a rewritten regex with its capture engine. A `$` followed
    /// by more pattern that can match text or test a position, `a$\b` say,
    /// or a multi-line `$`, fails with [`BuildError::Dialect`]. With
    /// `backtracking` on, the first runs on that tier.
    #[must_use]
    pub const fn java_line_end(mut self, enabled: bool) -> Self {
        self.java_line_end = Some(enabled);
        self
    }

    /// Read `.` as Java's regex does without the DOTALL flag: any character
    /// but a line terminator, `\n`, `\r`, U+0085, U+2028 or U+2029. `a.b`
    /// misses `a\rb`. Off by default, when `.` leaves out `\n` only. With the
    /// s flag on, `(?s)` or `(?s:...)`, `.` matches anything as before, and a
    /// byte-level `.` under `(?-u)` leaves out `\n` and `\r`. A pattern with
    /// no `.` builds as it would without the option.
    #[must_use]
    pub const fn java_dot(mut self, enabled: bool) -> Self {
        self.java_dot = Some(enabled);
        self
    }

    /// Iterate as Java's `Matcher.find` does: a match may be empty where the
    /// last one ended, and the search after an empty match resumes one
    /// character on. Replacing `.*` with `X` in `ab\n` gives `XX\nX`, where
    /// the regex crate's rule, the default, skips that empty match and gives
    /// `X\nX`. It holds for `find_iter`, `captures_iter`, `replace`,
    /// `replacen`, `replace_all`, `split` and `splitn`, and changes nothing
    /// for a pattern that can't match empty. `split` still gives every piece
    /// between the matches, where Java's drops some empty ones.
    #[must_use]
    pub const fn java_empty_matches(mut self, enabled: bool) -> Self {
        self.java_empty_matches = Some(enabled);
        self
    }

    /// Read `\r\n`, `\n` and a lone `\r` as line terminators, as the regex
    /// crate's `(?R)` flag does, so text from Windows reads as its LF twin.
    /// `.` leaves out `\r` and `\n`, `(?m)^` holds after a terminator and
    /// `(?m)$` before one, and neither holds between the `\r` and `\n` of a
    /// pair. Off by default, when `.` leaves out `\n` only, so `(.*)` takes
    /// the `\r` of a CRLF line and `(?m)$` fails before it.
    ///
    /// A `$` without the m flag still holds at the end of the haystack only:
    /// [`Self::java_line_end`] holds it before a final terminator. A pattern
    /// with no `.` and no multi-line anchor builds as it would without the
    /// option. With [`Self::java_dot`] on, `.` also leaves out Java's other
    /// terminators.
    #[must_use]
    pub const fn crlf(mut self, enabled: bool) -> Self {
        self.crlf = enabled;
        self
    }

    /// Build a pattern the linear engines refuse, lookaround or a
    /// backreference, on fancy-regex at [`Tier::Backtracking`]. Off by
    /// default, when such a pattern fails with [`BuildError::Syntax`]. A
    /// search that passes fancy-regex's backtracking limit counts as no match.
    #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
    #[must_use]
    pub const fn backtracking(mut self, enabled: bool) -> Self {
        self.backtracking = enabled;
        self
    }

    /// Read patterns as `dialect` writes them.
    ///
    /// [`Dialect::Java`] turns on [`Self::ascii_classes`],
    /// [`Self::java_line_end`], [`Self::java_dot`] and
    /// [`Self::java_empty_matches`], and reads Java's own syntax through an
    /// allowlist: `\Q...\E`, `\h`, `\v`, `\R`, `\Z`, `\e`, `\a`, `\xhh`,
    /// `\uhhhh`, octal `\0nn`, `\cX`, `\b` and `\B` as ASCII word
    /// boundaries, the POSIX `\p{Alpha}` names as ASCII, general categories
    /// and `Is` scripts, Java's group names, and a leading `(?i)` alone as
    /// ASCII case folding. Possessive quantifiers, atomic groups,
    /// lookaround and backreferences run on the backtracking tier when
    /// `backtracking(true)` is set, with the backtracking feature. Anything else, `(?U)`, `(?iu)` or a
    /// `(?i)` after the start among them, fails with
    /// [`BuildError::Dialect`] naming the construct. A setter called after
    /// this one changes that setting alone, and the matcher then reads it
    /// the Rust way. [`Dialect::Rust`] changes no setting.
    ///
    /// [`Dialect::Pcre`] reads PCRE2 as pcre2test reads it in UTF mode:
    /// ASCII classes, `$` before a final `\n`, PCRE2's flags, classes,
    /// properties and escapes, and the same iteration after an empty match
    /// as Java's. [`Dialect::JavaScript`] reads a `/source/flags` literal, or a
    /// bare source, as `RegExp` does, `\s` and `.` by JavaScript's own sets.
    /// It counts a character past U+FFFF as one, where JavaScript without the
    /// `u` flag counts two, so `/^.$/` matches an emoji here and not there.
    /// Both read an allowlist and fail with [`BuildError::Dialect`] on the
    /// rest, and both run the constructs that need backtracking, such as
    /// lookaround, on the backtracking tier alone.
    ///
    /// [`Dialect::Python`] reads a `re` str pattern as `CPython` does: Unicode
    /// `\w`, `\d`, `\s` and case folding from `CPython`'s own tables, ASCII
    /// under `(?a)`, `$` before a final `\n`, and Python's iteration after an
    /// empty match. The same refusal and tier rules apply.
    /// [`Dialect::Oniguruma`] isn't read here yet and fails every build.
    #[must_use]
    pub const fn dialect(mut self, dialect: Dialect) -> Self {
        self.dialect = dialect;
        self
    }

    /// The class, line-end, dot and empty-match settings in force: each
    /// the builder's own where one was set, else the dialect's.
    fn effective(&self) -> (bool, bool, bool, bool) {
        let java = matches!(self.dialect, Dialect::Java);
        let line_end = java || matches!(self.dialect, Dialect::Pcre | Dialect::Python);
        let empty = line_end || matches!(self.dialect, Dialect::JavaScript);
        (
            self.ascii_classes.unwrap_or(java),
            self.java_line_end.unwrap_or(line_end),
            self.java_dot.unwrap_or(java),
            self.java_empty_matches.unwrap_or(empty),
        )
    }

    /// Build the matcher.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the pattern fails to parse or violates the
    /// `min_tier` policy with `on_below_min = Reject`.
    pub fn build(&self, pattern: &str) -> Result<StrMatcher, BuildError> {
        self.build_parsed(pattern, false).map(|(m, _, _)| m)
    }

    /// [`Self::build`], for a matcher whose every match ends the haystack.
    fn build_whole(&self, pattern: &str) -> Result<StrMatcher, BuildError> {
        self.build_parsed(pattern, true).map(|(m, _, _)| m)
    }

    /// [`Self::build`], whether an option folds the pattern: the builder's
    /// own, or the leading `(?i)` a dialect turns into it, and
    /// [`Classified::hir`].
    fn build_parsed(
        &self,
        pattern: &str,
        whole: bool,
    ) -> Result<(StrMatcher, bool, Option<Box<Hir>>), BuildError> {
        let refuse = |hint| BuildError::Dialect {
            pattern: pattern.to_owned(),
            hint,
        };
        let java;
        let read;
        // Neither fancy-regex nor a fold of the text reads a class kept apart from it.
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let apart = !self.backtracking && !self.ascii_case_insensitive;
        #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
        let apart = !self.ascii_case_insensitive;
        let mut sets: &[_] = &[];
        let (text, fold, backtrack, empty_retry) = match self.dialect {
            Dialect::Rust => (pattern, false, None, false),
            Dialect::Java => {
                java = dialect::java_syntax(pattern).map_err(refuse)?;
                (java.text.as_str(), java.fold, java.backtrack, false)
            }
            Dialect::Pcre => {
                read = pcre::syntax(pattern, self.crlf, apart).map_err(refuse)?;
                sets = &read.sets;
                (read.text.as_str(), false, read.backtrack, read.empty_retry)
            }
            Dialect::JavaScript => {
                read = js::syntax(pattern, apart).map_err(refuse)?;
                sets = &read.sets;
                (read.text.as_str(), false, read.backtrack, false)
            }
            Dialect::Python => {
                read = py::syntax(pattern, apart, self.effective().0).map_err(refuse)?;
                sets = &read.sets;
                (read.text.as_str(), false, read.backtrack, read.empty_retry)
            }
            _ => {
                return Err(refuse(
                    "strmatch reads the Rust, Java, PCRE2, JavaScript and Python dialects",
                ));
            }
        };
        #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
        let require_backtracking = match backtrack {
            Some(why) if !self.backtracking => return Err(refuse(why)),
            found => found.is_some(),
        };
        #[cfg(not(any(feature = "backtracking", feature = "format-kv-patterns")))]
        if let Some(why) = backtrack {
            return Err(refuse(why));
        }
        // An ASCII class rewrite comes ahead of the engine's parse, so the
        // empty-retry refusal can't wait for it.
        if empty_retry && self.effective().0 {
            pcre::refuse_empty_retry(text).map_err(refuse)?;
        }
        let (ascii_classes, java_line_end, java_dot, java_empty_matches) = self.effective();
        let folds = self.ascii_case_insensitive || fold;
        let opts = Options {
            empty_retry: empty_retry && !ascii_classes,
            case_insensitive: folds,
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            ascii_fold_only: self.dialect == Dialect::Java,
            ascii_classes,
            java_line_end,
            java_dot,
            java_empty_matches,
            terminators: match self.dialect {
                Dialect::Pcre | Dialect::Python => dialect::Terminators::Lf,
                _ => dialect::Terminators::Java,
            },
            char_boundaries: self.dialect != Dialect::Rust,
            short_texts: self.short_texts,
            crlf: self.crlf,
            whole,
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            backtracking: self.backtracking,
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            require_backtracking,
        };
        let mut classified = classify::classify(pattern, text, sets, opts)?;
        let hir = classified.hir.take();
        let tier = classified.descriptor.tier;

        // The first build applied the tier policy and logged a fallback.
        if whole {
            return Ok((
                StrMatcher::from_classified(pattern, self, classified),
                folds,
                hir,
            ));
        }
        if let Some(min) = self.min_tier
            && tier.rank() < min.rank()
        {
            return self
                .apply_below_min(pattern, min, classified)
                .map(|m| (m, folds, hir));
        }

        if is_fallback(tier) {
            warn::on_regex_fallback(
                pattern,
                classified.descriptor.reason,
                classified.descriptor.hint,
                /*force=*/ false,
            );
            metrics_inc_fallback();
        }
        Ok((
            StrMatcher::from_classified(pattern, self, classified),
            folds,
            hir,
        ))
    }

    fn apply_below_min(
        &self,
        pattern: &str,
        wanted: Tier,
        classified: Classified,
    ) -> Result<StrMatcher, BuildError> {
        let got = classified.descriptor.tier;
        let reason = classified.descriptor.reason;
        let hint = classified.descriptor.hint;

        let (warn_always, reported) = match self.on_below_min {
            OnBelowMin::Reject => {
                return Err(BuildError::TierTooLow {
                    pattern: pattern.to_string(),
                    wanted,
                    got,
                    reason,
                    hint,
                });
            }
            OnBelowMin::Warn => (true, true),
            OnBelowMin::Allow => (false, is_fallback(got)),
        };
        if reported {
            warn::on_regex_fallback(pattern, reason, hint, warn_always);
        }
        if is_fallback(got) {
            metrics_inc_fallback();
        }
        Ok(StrMatcher::from_classified(pattern, self, classified))
    }
}

/// A tier that runs a regex engine, which the WARN and the counter report.
const fn is_fallback(tier: Tier) -> bool {
    matches!(tier, Tier::Regex | Tier::Backtracking)
}

impl StrMatcher {
    fn from_classified(pattern: &str, builder: &StrMatcherBuilder, classified: Classified) -> Self {
        let group_count = classified
            .groups
            .info
            .group_len(regex_automata::util::primitives::PatternID::ZERO);
        let slot_count = classified
            .plan
            .layout()
            .unwrap_or(&classified.groups.info)
            .slot_len();
        Self {
            dialect: builder.dialect,
            plan: classified.plan,
            groups: classified.groups,
            tier: classified.descriptor.tier,
            pattern: pattern.to_string(),
            reason: classified.descriptor.reason,
            hint: classified.descriptor.hint,
            java_empty: classified.java_empty,
            line_end: classified.line_end,
            non_empty: classified.non_empty,
            boundary_safe: classified.boundary_safe,
            group_count,
            slot_count,
            id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            builder: builder.clone(),
            whole: std::sync::OnceLock::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// StrMatcherSet -- multi-pattern, single AC scan where possible
// ---------------------------------------------------------------------------

/// Multi-pattern matcher.
///
/// Build-time partition:
///
/// - Unanchored `Byte` / `Literal` / `LiteralSet` patterns fold into
///   one shared aho-corasick. One linear scan covers them all --
///   `O(M + total_matches)`.
/// - Anchored patterns (`^foo`, `bar$`, `^baz$`) and `Regex` fall-
///   throughs stay as per-pattern matchers.
/// - With two or more `Regex` patterns, one engine reads the haystack for
///   every pattern at once, and `find_iter` runs only the matchers it finds.
///   `Backtracking` patterns stay apart.
///
/// The merged AC runs `MatchKind::LeftmostLongest` -- overlapping
/// literals like `AKIA` vs `AKIA1234` resolve to the longer match.
/// Pattern indices survive the merge: `SetMatch.index`
/// always matches the caller's input order.
pub struct StrMatcherSet {
    merged: Option<MergedAc>,
    /// Every pattern but those of `individual`, where several need a regex.
    joined: Option<Joined>,
    /// Anchored / regex-tier patterns, paired with input index.
    individual: Vec<(usize, StrMatcher)>,
    /// Tier per input pattern, in input order. Used for `tier_counts`.
    tiers: Vec<Tier>,
}

/// Cross-pattern AC. `pattern_indices[ac_id]` maps an AC pattern ID
/// back to the caller's input index -- one input pattern can
/// contribute multiple literals (alternation, byte-set), so indices
/// repeat.
struct MergedAc {
    scan: scan::LiteralScan,
    pattern_indices: Vec<usize>,
    /// Two of the literals may start at one place.
    nested: bool,
}

impl MergedAc {
    /// The first match at or after `from`, named by the caller's pattern index.
    fn find(&self, hay: &[u8], from: usize) -> Option<SetMatch> {
        let hit = self.scan.find_in(hay, from, hay.len())?;
        Some(self.named(hit))
    }

    /// `hit` with its pattern's index in the set.
    fn named(&self, hit: aho_corasick::Match) -> SetMatch {
        SetMatch {
            start: hit.start(),
            end: hit.end(),
            index: self.pattern_indices[hit.pattern().as_usize()],
        }
    }

    /// Every match in `hay`, named by the caller's pattern index. None is
    /// before `from`.
    fn hits<'m, 'h>(
        &'m self,
        hay: &'h [u8],
        from: usize,
    ) -> impl Iterator<Item = SetMatch> + use<'m, 'h> {
        let hits = self.scan.find_iter(hay).starting(from);
        hits.map(|hit| self.named(hit))
    }
}

/// Every match of `matcher` in `hay`, named by its pattern `index`.
fn hits_of<'m, 'h>(
    index: usize,
    matcher: &'m StrMatcher,
    hay: &'h [u8],
) -> impl Iterator<Item = SetMatch> + use<'m, 'h> {
    matcher.find_iter(hay).map(move |hit| SetMatch {
        start: hit.start,
        end: hit.end,
        index,
    })
}

impl StrMatcherSet {
    /// Compile every pattern. Patterns that violate the builder's
    /// `min_tier` policy with `OnBelowMin::Reject` fail the build for
    /// the entire set -- returning the first failing pattern's error.
    ///
    /// # Errors
    ///
    /// As [`StrMatcherBuilder::build`].
    pub fn new<I, S>(patterns: I) -> Result<Self, BuildError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::builder().build_set(patterns)
    }

    /// Start a builder.
    #[must_use]
    pub fn builder() -> StrMatcherBuilder {
        StrMatcherBuilder::new()
    }

    /// `true` if any pattern matches anywhere in the haystack.
    #[must_use]
    pub fn is_match(&self, hay: &[u8]) -> bool {
        let apart = |all: &[(usize, StrMatcher)]| all.iter().any(|(_, m)| m.is_match(hay));
        let words = || {
            let words = self.merged.as_ref();
            words.is_some_and(|m| m.scan.find_in(hay, 0, hay.len()).is_some())
        };
        let shared = self.joined.as_ref().map_or_else(words, |joined| {
            let one_by_one = |_| words() || apart(&joined.matchers);
            let read = || joined.first.is_match(hay);
            joined.ask(read).unwrap_or_else(one_by_one)
        });
        shared || apart(&self.individual)
    }

    /// Find the earliest match across all patterns.
    ///
    /// Order:
    /// - Lower `start` wins.
    /// - At the same `start`, the merged AC applies
    ///   `MatchKind::LeftmostLongest` *within* its literal set, so
    ///   the longer literal wins among merged patterns (e.g.
    ///   `AKIA1234` over `AKIA`).
    /// - Across the merge boundary (merged-AC hit vs an individual
    ///   anchored / regex matcher at the same `start`), the
    ///   lower `index` wins -- input-order preserved.
    #[must_use]
    pub fn find(&self, hay: &[u8]) -> Option<SetMatch> {
        let words = self.merged.as_ref();
        let joined = self.joined.as_ref();
        let found = joined.and_then(|joined| joined.find(hay, words).ok());
        let mut best = found.unwrap_or_else(|| words.and_then(|m| m.find(hay, 0)));
        let apart = joined.filter(|_| found.is_none());
        let apart = apart.map_or(&[][..], |joined| &joined.matchers);
        for (idx, matcher) in self.individual.iter().chain(apart) {
            if let Some(found) = matcher.find(hay) {
                let cand = SetMatch {
                    start: found.start,
                    end: found.end,
                    index: *idx,
                };
                best = match best {
                    None => Some(cand),
                    Some(b) if cand.start < b.start => Some(cand),
                    Some(b) if cand.start == b.start && cand.index < b.index => Some(cand),
                    Some(b) => Some(b),
                };
            }
        }
        best
    }

    /// Collect every non-overlapping match across all patterns,
    /// sorted by `(start, index)`.
    ///
    /// The merged AC runs `MatchKind::LeftmostLongest` internally,
    /// so when two literals overlap within the merged set, the
    /// longer one wins. Across the merge boundary the sort key
    /// gives input-order tie-breaking.
    ///
    /// When multiple patterns match at the same position, the
    /// lower-indexed pattern wins (consistent with the input order).
    /// Matches across different patterns may overlap.
    pub fn find_iter(&self, hay: &[u8]) -> impl Iterator<Item = SetMatch> {
        // One source alone yields in `(start, index)` order already.
        match (&self.merged, &self.joined, self.individual.as_slice()) {
            (Some(m), None, []) => SetIter::Merged(m.hits(hay, 0)),
            (None, None, [(index, lone)]) => SetIter::One(hits_of(*index, lone, hay)),
            (m, joined, individual) => {
                let mut all: Vec<SetMatch> = joined.as_ref().map_or_else(
                    || m.iter().flat_map(|m| m.hits(hay, 0)).collect(),
                    |joined| joined.hits(hay, m.as_ref()),
                );
                all.extend(
                    individual
                        .iter()
                        .flat_map(|(index, matcher)| hits_of(*index, matcher, hay)),
                );
                all.sort_by_key(|m| (m.start, m.index));
                SetIter::Sorted(all.into_iter())
            }
        }
    }

    /// How many patterns landed in each tier: `set.tier_counts()[Tier::Regex]`.
    #[must_use]
    pub fn tier_counts(&self) -> TierCounts {
        let mut counts = TierCounts::default();
        for &t in &self.tiers {
            counts.add(t);
        }
        counts
    }

    /// Number of patterns in the set.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.tiers.len()
    }

    /// `true` if the set has no patterns.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.tiers.is_empty()
    }
}

impl StrMatcherBuilder {
    /// Build a [`StrMatcherSet`] from an iterator of patterns.
    ///
    /// `min_tier` + `on_below_min` apply per pattern. First failure
    /// short-circuits the build. Unanchored literals fold into a
    /// merged AC. Two or more regex patterns build one engine over the
    /// whole set, or stay individual where that engine is too big.
    ///
    /// # Errors
    ///
    /// As [`StrMatcherBuilder::build`].
    pub fn build_set<I, S>(&self, patterns: I) -> Result<StrMatcherSet, BuildError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut individual: Vec<(usize, StrMatcher)> = Vec::new();
        let mut merge_lits: Vec<Vec<u8>> = Vec::new();
        let mut pattern_indices: Vec<usize> = Vec::new();
        let mut tiers: Vec<Tier> = Vec::new();
        // What one engine can read: every pattern with a parsed form, and the
        // matchers of those that aren't words.
        let (mut hirs, mut indices) = (Vec::new(), Vec::new());
        let mut joins: Vec<(usize, StrMatcher)> = Vec::new();

        for (idx, pat) in patterns.into_iter().enumerate() {
            let (m, option_folds, hir) = self.build_parsed(pat.as_ref(), false)?;
            tiers.push(m.tier);
            let literals = m.plan.merge_literals();
            // A pattern the shared engine could match inside a character stays out.
            let out = |hir: &Hir| self.dialect != Dialect::Rust && classify::splits(hir);
            let hir = hir.map(|hir| *hir).filter(|hir| !out(hir)).or_else(|| {
                let words = literals.as_ref()?.0.iter();
                let words = words.map(|w| Hir::literal(w.as_slice()));
                Some(Hir::alternation(words.collect()))
            });
            let merged = match literals {
                // The merged automaton follows the regex crate's iteration.
                Some(_) if m.java_empty => None,
                Some((lits, ci)) if ci == self.ascii_case_insensitive => Some(lits),
                // A fold read from the pattern's own classes merges as the
                // case variants they stand for.
                Some((lits, true)) if !option_folds => case_variants(&lits),
                _ => None,
            }
            // The merged automaton takes the longest literal at a start, so a
            // pattern whose own literals nest, as `a|ab` does, keeps its order alone.
            .filter(|lits| !nested(lits));
            match merged {
                Some(lits) => {
                    for lit in lits {
                        pattern_indices.push(idx);
                        merge_lits.push(lit);
                    }
                }
                None if hir.is_some() => joins.push((idx, m)),
                None => individual.push((idx, m)),
            }
            if let Some(hir) = hir {
                hirs.push(hir);
                indices.push(idx);
            }
        }

        // A chain searches as far as a regex does, unless it is fixed at an end.
        let far = |m: &StrMatcher| m.plan.chain().map(|chain| !chain.is_once());
        let regexes = joins
            .iter()
            .filter(|(_, m)| far(m).unwrap_or(m.tier == Tier::Regex));
        let joined = if regexes.count() < 2 {
            Err(joins)
        } else {
            Joined::new(&hirs, indices, joins)
        };
        let joined = joined
            .map_err(|apart| {
                individual.extend(apart);
                individual.sort_by_key(|(idx, _)| *idx);
            })
            .ok();

        // Each pattern's literals passed LITERAL_SET_CAP alone, but the merged
        // set has no cap, so the automaton can still refuse it.
        let merged = if merge_lits.is_empty() {
            None
        } else {
            let scan = scan::LiteralScan::longest(&merge_lits, self.ascii_case_insensitive)
                .map_err(|e| BuildError::Automaton {
                    source: Box::new(e),
                    hint: "split the set into smaller sets",
                })?;
            Some(MergedAc {
                nested: self.ascii_case_insensitive || nested(&merge_lits),
                scan,
                pattern_indices,
            })
        };

        Ok(StrMatcherSet {
            merged,
            joined,
            individual,
            tiers,
        })
    }
}

/// Whether one of `literals` is a proper prefix of another.
fn nested(literals: &[Vec<u8>]) -> bool {
    let mut sorted: Vec<&[u8]> = literals.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    sorted
        .windows(2)
        .any(|pair| pair[0].len() < pair[1].len() && pair[1].starts_with(pair[0]))
}

/// Every ASCII case of each of `literals`, or `None` when they number more
/// than [`classify::LITERAL_SET_CAP`].
fn case_variants(literals: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let letters = |lit: &[u8]| lit.iter().filter(|b| b.is_ascii_alphabetic()).count();
    let mut total: usize = 0;
    for lit in literals {
        let n = 1_usize.checked_shl(u32::try_from(letters(lit)).ok()?)?;
        total = total
            .checked_add(n)
            .filter(|&t| t <= classify::LITERAL_SET_CAP)?;
    }
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(total);
    for lit in literals {
        out.extend(scan::cases_of(lit));
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Anti-spam log helper
// ---------------------------------------------------------------------------

/// Without `tracing` there is nothing to log, so nothing is remembered.
#[cfg(not(feature = "tracing"))]
mod warn {
    pub(super) const fn on_regex_fallback(_: &str, _: &'static str, _: &'static str, _: bool) {}
}

#[cfg(feature = "tracing")]
mod warn {
    use std::collections::HashSet;
    use std::sync::{LazyLock, Mutex};

    /// Distinct patterns that log a WARN before later ones drop to DEBUG.
    pub(super) const WARN_CAP: usize = 10;

    /// The hashes of the patterns counted, behind one lock so the cap holds when patterns build on
    /// many threads at once. Past the cap nothing is added, so it holds at most `WARN_CAP` + 1.
    static COUNTED: LazyLock<Mutex<HashSet<u64>>> = LazyLock::new(Mutex::default);

    fn counted() -> std::sync::MutexGuard<'static, HashSet<u64>> {
        COUNTED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn hash_pattern(pattern: &str) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        pattern.hash(&mut h);
        h.finish()
    }

    /// Counts `pattern` under the lock, and says whether to log it as a WARN
    /// and whether the summary goes with it. `None` for a pattern counted
    /// before.
    fn count(pattern: &str) -> Option<(bool, bool)> {
        let mut seen = counted();
        if seen.len() > WARN_CAP {
            return Some((false, false));
        }
        if !seen.insert(hash_pattern(pattern)) {
            return None;
        }
        Some((seen.len() <= WARN_CAP, seen.len() > WARN_CAP))
    }

    /// Log a regex fall-through once per distinct pattern, up to
    /// [`WARN_CAP`]. `force` always logs and is neither counted nor
    /// remembered. Past the cap a pattern logs at DEBUG each time it is
    /// built.
    pub(super) fn on_regex_fallback(
        pattern: &str,
        reason: &'static str,
        hint: &'static str,
        force: bool,
    ) {
        if force {
            emit(pattern, reason, hint, true, false);
            return;
        }
        let Some((warn, summary)) = count(pattern) else {
            return;
        };
        emit(pattern, reason, hint, warn, summary);
    }

    fn emit(pattern: &str, reason: &'static str, hint: &'static str, warn: bool, summary: bool) {
        if warn {
            tracing::warn!(
                target: "grippo::strmatch",
                pattern,
                reason,
                hint,
                "pattern runs on the regex engine or below the tier asked for"
            );
        } else {
            tracing::debug!(
                target: "grippo::strmatch",
                pattern,
                reason,
                hint,
                "regex fallback (WARN suppressed past cap)"
            );
        }
        if summary {
            tracing::info!(
                target: "grippo::strmatch",
                cap = WARN_CAP,
                "{}+ distinct patterns have fallen through to the regex engine; \
                 further fall-throughs log at DEBUG. Inspect StrMatcher::tier() / \
                 StrMatcherSet::tier_counts() at runtime, or scrape the \
                 grippo_strmatch_regex_fallback_total metric.",
                WARN_CAP,
            );
        }
    }

    #[cfg(test)]
    pub(super) fn reset_for_tests() {
        counted().clear();
    }

    /// The patterns counted.
    #[cfg(test)]
    pub(super) fn distinct_for_tests() -> usize {
        counted().len()
    }
}

#[cfg(feature = "metrics")]
fn metrics_inc_fallback() {
    metrics::counter!("grippo_strmatch_regex_fallback_total").increment(1);
}

#[cfg(not(feature = "metrics"))]
const fn metrics_inc_fallback() {}

#[cfg(all(test, feature = "tracing"))]
pub(crate) fn reset_warn_state_for_tests() {
    warn::reset_for_tests();
}

#[cfg(all(test, not(feature = "tracing")))]
pub(crate) const fn reset_warn_state_for_tests() {}

#[cfg(test)]
mod tests;
