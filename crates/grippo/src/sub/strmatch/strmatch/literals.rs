// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/literals.rs
// Purpose:   A set of literals found in one pass, with ASCII case folding and a word boundary
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `LiteralSet`: literal strings searched on the same tuned scan a
//! `StrMatcherSet` runs its literals on.

use std::cmp::Reverse;

use aho_corasick::{Match, MatchKind};

use super::scan::{LiteralScan, ScanIter};
use super::{BuildError, SetMatch};

/// Literals found in one pass over a haystack.
///
/// A match is the leftmost, and the longest at its start, and none overlap.
/// Of two equal literals the first in the set is reported.
#[derive(Debug, Clone)]
pub struct LiteralSet {
    scan: LiteralScan,
    boundary: bool,
    count: usize,
}

/// Builder for [`LiteralSet`].
#[derive(Debug, Clone, Copy, Default)]
pub struct LiteralSetBuilder {
    boundary: bool,
    ascii_case_insensitive: bool,
}

impl LiteralSetBuilder {
    /// A match needs no ASCII letter or digit on either side of it. A literal
    /// that fails the check gives way to a shorter one at the same start.
    #[must_use]
    pub const fn boundary(mut self, on: bool) -> Self {
        self.boundary = on;
        self
    }

    /// `A-Z` and `a-z` match each other and no other letter folds.
    #[must_use]
    pub const fn ascii_case_insensitive(mut self, on: bool) -> Self {
        self.ascii_case_insensitive = on;
        self
    }

    /// Build the set over `literals`, indexed in the order given.
    ///
    /// # Errors
    ///
    /// [`BuildError::Empty`] for an empty literal, and [`BuildError::Automaton`]
    /// when the set is over the automaton's size limit.
    pub fn build<I, S>(&self, literals: I) -> Result<LiteralSet, BuildError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let literals: Vec<S> = literals.into_iter().collect();
        if literals.iter().any(|l| l.as_ref().is_empty()) {
            return Err(BuildError::Empty);
        }
        let fold = self.ascii_case_insensitive;
        // A boundary can reject the longest match at a start, so every
        // overlapping candidate is read and the answer picked from them.
        let scan = if self.boundary {
            LiteralScan::with_kind(&literals, fold, MatchKind::Standard, None)
        } else {
            LiteralScan::longest(&literals, fold)
        }
        .map_err(|e| BuildError::Automaton {
            source: Box::new(e),
            hint: "use fewer or shorter literals",
        })?;
        Ok(LiteralSet {
            scan,
            boundary: self.boundary,
            count: literals.len(),
        })
    }
}

/// Whether `m` has no ASCII letter or digit beside it in `hay`.
fn on_boundary(hay: &[u8], m: &Match) -> bool {
    let alnum = |i: usize| hay.get(i).is_some_and(u8::is_ascii_alphanumeric);
    !(m.start().checked_sub(1).is_some_and(alnum) || alnum(m.end()))
}

impl LiteralSet {
    /// A set over `literals` with no boundary and ASCII case kept.
    ///
    /// # Errors
    ///
    /// As [`LiteralSetBuilder::build`].
    pub fn new<I, S>(literals: I) -> Result<Self, BuildError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        Self::builder().build(literals)
    }

    /// Start a builder.
    #[must_use]
    pub const fn builder() -> LiteralSetBuilder {
        LiteralSetBuilder {
            boundary: false,
            ascii_case_insensitive: false,
        }
    }

    /// How many literals the set holds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether the set holds no literal.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// `true` when `hay` holds a literal that passes the boundary.
    #[must_use]
    pub fn is_match(&self, hay: &[u8]) -> bool {
        if self.boundary {
            self.scan
                .find_overlapping_iter(hay)
                .any(|m| on_boundary(hay, &m))
        } else {
            self.scan.is_match(hay)
        }
    }

    /// Each literal found in `hay`, in order, as [`SetMatch`] byte offsets
    /// with `index` the literal's place in the set. A set with a boundary
    /// reads every overlapping candidate when the iterator is made.
    #[must_use]
    pub fn find_iter<'m, 'h>(&'m self, hay: &'h [u8]) -> FindIter<'m, 'h> {
        let inner = if self.boundary {
            Inner::Sorted(self.chosen(hay).into_iter())
        } else {
            Inner::Scan(self.scan.find_iter(hay))
        };
        FindIter { inner }
    }

    /// The boundary-passing candidates, leftmost first and the longest at a
    /// start, with none overlapping an earlier one.
    fn chosen(&self, hay: &[u8]) -> Vec<SetMatch> {
        let mut hits: Vec<SetMatch> = self
            .scan
            .find_overlapping_iter(hay)
            .filter(|m| on_boundary(hay, m))
            .map(|m| SetMatch {
                start: m.start(),
                end: m.end(),
                index: m.pattern().as_usize(),
            })
            .collect();
        hits.sort_unstable_by_key(|m| (m.start, Reverse(m.end), m.index));
        let mut from = 0;
        hits.retain(|m| {
            let keep = m.start >= from;
            if keep {
                from = m.end;
            }
            keep
        });
        hits
    }
}

/// The matches of [`LiteralSet::find_iter`].
pub struct FindIter<'m, 'h> {
    inner: Inner<'m, 'h>,
}

enum Inner<'m, 'h> {
    Scan(ScanIter<'m, 'h>),
    Sorted(std::vec::IntoIter<SetMatch>),
}

impl Iterator for FindIter<'_, '_> {
    type Item = SetMatch;

    fn next(&mut self) -> Option<SetMatch> {
        match &mut self.inner {
            Inner::Scan(it) => it.next().map(|m| SetMatch {
                start: m.start(),
                end: m.end(),
                index: m.pattern().as_usize(),
            }),
            Inner::Sorted(it) => it.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(set: &LiteralSet, hay: &str) -> Vec<(usize, usize, usize)> {
        set.find_iter(hay.as_bytes())
            .map(|m| (m.start, m.end, m.index))
            .collect()
    }

    #[test]
    fn longest_at_a_start_and_the_first_of_equals() {
        let set = LiteralSet::new(["host", "host1", "host", "ho"]).unwrap();
        assert_eq!(found(&set, "host1 host"), vec![(0, 5, 1), (6, 10, 0)]);
        assert_eq!((set.len(), set.is_empty()), (4, false));
    }

    #[test]
    fn a_boundary_gives_way_to_a_shorter_literal() {
        let set = LiteralSet::builder()
            .boundary(true)
            .build(["db", "db-1"])
            .unwrap();
        assert_eq!(found(&set, "db-12 db-1"), vec![(0, 2, 0), (6, 10, 1)]);
        assert!(set.is_match(b"xx db"));
        assert!(!set.is_match(b"xdb"));
    }

    #[test]
    fn folding_is_ascii_only() {
        let set = LiteralSet::builder()
            .ascii_case_insensitive(true)
            .build(["error"])
            .unwrap();
        assert_eq!(found(&set, "an ERROR"), vec![(3, 8, 0)]);
        let sharp = LiteralSet::builder()
            .ascii_case_insensitive(true)
            .build(["stra\u{df}e"])
            .unwrap();
        assert!(!sharp.is_match(b"STRASSE"));
    }

    #[test]
    fn an_empty_literal_and_an_empty_set() {
        assert!(matches!(LiteralSet::new(["a", ""]), Err(BuildError::Empty)));
        let none = LiteralSet::new(Vec::<&str>::new()).unwrap();
        assert!(none.is_empty());
        assert_eq!(found(&none, "anything"), Vec::new());
    }
}
