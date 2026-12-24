// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/literals.rs
// Purpose:   A set of literals found in one pass, with ASCII case folding and a word boundary
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `LiteralSet`: literal strings searched on the same tuned scan a
//! `StrMatcherSet` runs its literals on.

use aho_corasick::{FindOverlappingIter, Match, MatchKind};

use super::scan::{DFA_BYTES, LiteralScan, ScanIter};
use super::{BuildError, SetMatch};

/// Literals found in one pass over a haystack.
///
/// A match is the leftmost, and the longest at its start, and none overlap.
/// Of two equal literals the first in the set is reported.
///
/// The set runs on a full DFA of up to 4 MiB. A set that needs more runs on an
/// automaton that takes several steps a byte, with the same matches.
#[derive(Debug, Clone)]
pub struct LiteralSet {
    scan: LiteralScan,
    boundary: bool,
    count: usize,
    longest: usize,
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
        let kind = if self.boundary {
            MatchKind::Standard
        } else {
            MatchKind::LeftmostLongest
        };
        let scan = LiteralScan::limited(&literals, fold, kind, DFA_BYTES).map_err(|e| {
            BuildError::Automaton {
                source: Box::new(e),
                hint: "use fewer or shorter literals",
            }
        })?;
        Ok(LiteralSet {
            scan,
            boundary: self.boundary,
            count: literals.len(),
            longest: literals.iter().map(|l| l.as_ref().len()).max().unwrap_or(0),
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
    /// with `index` the literal's place in the set.
    #[must_use]
    pub fn find_iter<'m, 'h>(&'m self, hay: &'h [u8]) -> FindIter<'m, 'h> {
        let inner = if self.boundary {
            Inner::Boundary(Chosen {
                hits: self.scan.find_overlapping_iter(hay),
                hay,
                longest: self.longest,
                pending: Vec::new(),
                done: 0,
                from: 0,
            })
        } else {
            Inner::Scan(self.scan.find_iter(hay))
        };
        FindIter { inner }
    }
}

/// The matches of [`LiteralSet::find_iter`].
pub struct FindIter<'m, 'h> {
    inner: Inner<'m, 'h>,
}

enum Inner<'m, 'h> {
    Scan(ScanIter<'m, 'h>),
    Boundary(Chosen<'m, 'h>),
}

/// How many candidates cost little to move to the front.
const FEW: usize = 16;

/// The matches of a set with a boundary, holding only the candidates a longer literal could still
/// beat.
struct Chosen<'m, 'h> {
    hits: FindOverlappingIter<'m, 'h>,
    hay: &'h [u8],
    longest: usize,
    /// The best candidate at each start, by start, after `done` that are over.
    pending: Vec<SetMatch>,
    done: usize,
    /// Where the last match ended.
    from: usize,
}

impl Iterator for Chosen<'_, '_> {
    type Item = SetMatch;

    // Inlined, it slows the sets with no boundary.
    #[inline(never)]
    fn next(&mut self) -> Option<SetMatch> {
        loop {
            let hit = self.hits.next();
            if let Some(m) = &hit
                && m.start() >= self.from
                && on_boundary(self.hay, m)
            {
                let (start, end, index) = (m.start(), m.end(), m.pattern().as_usize());
                let at = self.pending.partition_point(|p| p.start < start);
                match self.pending.get_mut(at) {
                    Some(best) if best.start == start => {
                        if end > best.end || index < best.index {
                            (best.end, best.index) = (end, index);
                        }
                    }
                    _ => self.pending.insert(at, SetMatch { start, end, index }),
                }
            }
            // The hits come by their ends, so no later one starts before this.
            let open = hit.map_or(usize::MAX, |m| m.end().saturating_sub(self.longest));
            if let Some(&first) = self.pending.get(self.done)
                && first.start < open
            {
                self.from = first.end;
                while let Some(over) = self.pending.get(self.done)
                    && over.start < first.end
                {
                    self.done += 1;
                }
                if self.done == self.pending.len() {
                    self.pending.clear();
                    self.done = 0;
                } else if self.pending.len() - self.done <= self.done.max(FEW) {
                    self.pending.drain(..self.done);
                    self.done = 0;
                }
                return Some(first);
            }
            hit?;
        }
    }
}

impl Iterator for FindIter<'_, '_> {
    type Item = SetMatch;

    #[inline]
    fn next(&mut self) -> Option<SetMatch> {
        match &mut self.inner {
            Inner::Scan(it) => it.next().map(|m| SetMatch {
                start: m.start(),
                end: m.end(),
                index: m.pattern().as_usize(),
            }),
            Inner::Boundary(it) => it.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Reverse;

    use aho_corasick::AhoCorasickKind;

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
    fn a_long_set_answers_as_a_loop_over_its_literals() {
        // 40 have a longer one at the same start, and `pad` more bytes go over the DFA's budget.
        let hay = "a W7 w7x w70 xw7 W149x9 w1499 w14 149w";
        for (pad, is_dfa) in [(1, true), (DFA_BYTES / 64, false)] {
            let words: Vec<String> = (0..150)
                .map(|i| format!("w{i}{}", if i < 40 { "x" } else { "" }))
                .chain((0..40).map(|i| format!("w{i}")))
                .chain([format!("w{}", "z".repeat(pad))])
                .collect();
            for (boundary, fold) in [(false, false), (false, true), (true, false), (true, true)] {
                let set = LiteralSet::builder()
                    .boundary(boundary)
                    .ascii_case_insensitive(fold)
                    .build(&words)
                    .unwrap();
                let LiteralScan::Automaton(ac) = &set.scan else {
                    panic!("{pad}: not on aho-corasick")
                };
                assert_eq!(ac.kind() == AhoCorasickKind::DFA, is_dfa, "{pad}");
                let mut want = Vec::new();
                let mut at = 0;
                while at < hay.len() {
                    let beside = |i: usize| hay.as_bytes()[i].is_ascii_alphanumeric();
                    let best = (0..words.len())
                        .filter(|&i| {
                            let end = at + words[i].len();
                            hay.get(at..end).is_some_and(|t| {
                                t == words[i] || fold && t.eq_ignore_ascii_case(&words[i])
                            }) && !(boundary
                                && (at > 0 && beside(at - 1) || end < hay.len() && beside(end)))
                        })
                        .max_by_key(|&i| (words[i].len(), Reverse(i)));
                    match best {
                        Some(i) => {
                            want.push((at, at + words[i].len(), i));
                            at += words[i].len();
                        }
                        None => at += 1,
                    }
                }
                assert!(want.len() > 2);
                assert_eq!(found(&set, hay), want, "{pad} {boundary} {fold}");
                assert_eq!(set.is_match(hay.as_bytes()), !want.is_empty());
            }
        }
    }

    #[test]
    fn a_few_long_literals_keep_to_the_limit() {
        let long = ["ab", "cd"].map(|l| l.repeat(DFA_BYTES / 64));
        let builder = LiteralSet::builder().ascii_case_insensitive(true);
        let set = builder.build(&long).unwrap();
        let LiteralScan::Automaton(ac) = &set.scan else {
            panic!("not on aho-corasick")
        };
        assert_ne!(ac.kind(), AhoCorasickKind::DFA);
        let hay = format!("x{}", long[1].to_uppercase());
        assert_eq!(found(&set, &hay), vec![(1, hay.len(), 1)]);
    }

    #[test]
    fn an_empty_literal_and_an_empty_set() {
        assert!(matches!(LiteralSet::new(["a", ""]), Err(BuildError::Empty)));
        let none = LiteralSet::new(Vec::<&str>::new()).unwrap();
        assert!(none.is_empty());
        assert_eq!(found(&none, "anything"), Vec::new());
    }
}
