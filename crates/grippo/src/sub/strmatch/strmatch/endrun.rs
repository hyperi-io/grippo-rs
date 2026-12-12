// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/endrun.rs
// Purpose:   A chain of ASCII class runs that ends the haystack, found with no regex engine
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `[^ ]+$` and `\w+=\S+$` are chains of class runs that end the haystack.
//! Every class of the chain sits inside the last one, so a match lies in the
//! run of the last class's bytes that ends the haystack. One scan back finds
//! where that run starts and a walk along the chain finds the match's start,
//! which costs a fraction of the regex engine's reverse scan.
//!
//! The scan reads ASCII. A byte past ASCII that the last class may hold
//! ends it unread, and the regex engine answers for that haystack.

use regex_automata::Input;

use super::Match;
use super::cached::CachedRegex;
use crate::sub::kernel::kernel::ByteClass;

/// A leading run of one class, at least `min` bytes long.
#[derive(Debug)]
pub(super) struct Lead {
    pub(super) class: ByteClass,
    pub(super) min: usize,
}

/// What `classify` reads from a pattern before its regex is built.
///
/// An optional run, `rest` fixed bytes, then `tail_min` bytes or more of
/// `tail`. Every class sits inside `tail`, and the lead shares no byte with
/// the class after it, so each run ends where the next class starts and no
/// backtracking is left to try.
#[derive(Debug)]
pub(super) struct Chain {
    /// The class of the last run, which every byte of a match belongs to.
    pub(super) tail: ByteClass,
    /// A byte past ASCII may belong to `tail`.
    pub(super) wide: bool,
    /// The fewest bytes in the last run, at least 1.
    pub(super) tail_min: usize,
    pub(super) lead: Option<Lead>,
    /// One class for each fixed byte between the lead and the last run.
    pub(super) rest: Box<[ByteClass]>,
}

/// A chain of ASCII class runs that ends at the haystack's end.
#[derive(Debug)]
pub(super) struct EndRun {
    chain: Chain,
    /// Answers for a haystack with a byte past ASCII where `tail` may hold one.
    regex: CachedRegex,
}

/// A byte past ASCII that `tail` may hold stopped the scan.
struct Wide;

impl EndRun {
    pub(super) const fn new(chain: Chain, regex: CachedRegex) -> Self {
        Self { chain, regex }
    }

    /// The regex that answers for a byte past ASCII.
    #[cfg(test)]
    pub(super) fn into_regex(self) -> CachedRegex {
        self.regex
    }

    /// `self` with a regex that finds nothing, so a search that reaches it
    /// shows as a missing match.
    #[cfg(test)]
    pub(super) fn with_failing_fallback(mut self) -> Self {
        self.regex = CachedRegex::new(regex_automata::meta::Regex::new(r"\b\B").unwrap());
        self
    }

    /// Where the run of tail bytes that ends `hay` starts, not before `from`.
    #[inline]
    fn window(&self, hay: &[u8], from: usize) -> Result<usize, Wide> {
        let tail = &self.chain.tail;
        let held = hay[from..]
            .iter()
            .rev()
            .take_while(|&&b| tail.has(b))
            .count();
        let lo = hay.len() - held;
        if lo > from && self.chain.wide && hay[lo - 1] >= 0x80 {
            return Err(Wide);
        }
        Ok(lo)
    }

    /// The leftmost start in `lo..` of the chain that ends `hay`, where every
    /// byte of `hay[lo..]` is in `tail`.
    fn chain_start(&self, hay: &[u8], lo: usize) -> Option<usize> {
        let chain = &self.chain;
        let end = hay.len();
        // The bytes the chain needs after its lead run.
        let after = chain.rest.len() + chain.tail_min;
        let fixed_at = |at: usize| chain.rest.iter().zip(&hay[at..]).all(|(c, &b)| c.has(b));
        let Some(lead) = &chain.lead else {
            return (lo..=end.checked_sub(after)?).find(|&at| fixed_at(at));
        };
        let mut at = lo;
        while at < end {
            if !lead.class.has(hay[at]) {
                at += 1;
                continue;
            }
            // Every start inside this run ends it in one place, so a run that
            // fails here fails for all of them.
            let stop = at + lead.class.run_by_table(&hay[at..]);
            if stop - at >= lead.min && stop + after <= end && fixed_at(stop) {
                return Some(at);
            }
            at = stop;
        }
        None
    }

    /// The regex's answer for `hay` from `from` on.
    #[cold]
    #[inline(never)]
    fn by_regex(&self, hay: &[u8], from: usize) -> Option<Match> {
        self.regex
            .search(&Input::new(hay).span(from..hay.len()))
            .map(|m| Match {
                start: m.start(),
                end: m.end(),
            })
    }

    /// The leftmost match starting at `from` or later, `$` the end of `hay`.
    ///
    /// Out of line: inlined into `Plan::find_other` it adds two instructions
    /// to every other plan's find.
    #[inline(never)]
    pub(super) fn find_from(&self, hay: &[u8], from: usize) -> Option<Match> {
        if from >= hay.len() {
            return None;
        }
        match self.window(hay, from) {
            Ok(lo) => self.chain_start(hay, lo).map(|start| Match {
                start,
                end: hay.len(),
            }),
            Err(Wide) => self.by_regex(hay, from),
        }
    }
}
