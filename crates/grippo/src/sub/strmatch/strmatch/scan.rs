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
//!
//! A walker declined because the text searched was too sparse to pay for it
//! isn't tried again, and the scan stays on Teddy.

use std::ops::{ControlFlow, Range};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use aho_corasick::automaton::{Automaton as _, StateID};
use aho_corasick::dfa::DFA;
use aho_corasick::nfa::{contiguous, noncontiguous};
use aho_corasick::packed;
use aho_corasick::{
    AhoCorasick, AhoCorasickKind, Anchored, BuildError, FindOverlappingIter, Input, Match,
    MatchKind, PatternID, Span, StartKind,
};

use crate::sub::core::rare::{Case, rarest};
use crate::sub::kernel::kernel::payback::{Payback, State, Terms};

/// A set of literals, searched the way [`Rule`] picked for it.
#[derive(Debug, Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "memmem's finder stays inline, so one literal's search reads no pointer first"
)]
pub(crate) enum LiteralScan {
    /// One literal matched as written, on memmem.
    One(memchr::memmem::Finder<'static>),
    /// Teddy over the whole literals, or every ASCII case of folded literals
    /// that fit their window, leftmost-first, or leftmost-longest for a
    /// merged set: a hit is the match.
    Whole(Box<Tuned>),
    /// One folded literal: memchr for both cases of its rarest byte, then a
    /// compare.
    Rare(Box<Rare>),
    /// Teddy over every ASCII case of each literal's first bytes, a hit
    /// checked against the literals in order.
    Window(Box<Window>),
    /// aho-corasick with the prefilter it picks. Built by [`Self::new`] for
    /// literals as written, pattern ids are [`teddy_order`]'s, not the
    /// caller's.
    Automaton(AhoCorasick),
    /// Past Teddy's patterns, aho-corasick's noncontiguous NFA, its quickest
    /// build, and the automaton aho-corasick would pick bought once it pays.
    Nfa(Box<Upgrading>),
}

/// A leftmost-first noncontiguous NFA, and a DFA over it, else a contiguous
/// NFA where the DFA is past [`DFA_BYTES`], bought through [`Payback`].
#[derive(Debug, Clone)]
pub(crate) struct Upgrading {
    nfa: noncontiguous::NFA,
    /// Whether the DFA is worth a build.
    dfa: bool,
    terms: Terms,
    fast: Payback<Fast>,
}

/// The automaton an [`Upgrading`] buys.
#[derive(Debug, Clone)]
enum Fast {
    Dfa(DFA),
    Nfa(contiguous::NFA),
}

/// What a contiguous NFA or a DFA costs a byte of the noncontiguous NFA's
/// heap to build, and saves a byte searched.
const FAST_COST_PER_HEAP_BYTE: u64 = 4;
const FAST_SAVING: u32 = 2;

/// Patterns aho-corasick builds a DFA for, whatever it takes.
const AC_DFA_PATTERNS: usize = 100;

impl Upgrading {
    /// The noncontiguous NFA for `literals`, matched without ASCII case when
    /// `fold`.
    fn new<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Result<Self, BuildError> {
        let nfa = noncontiguous::Builder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .ascii_case_insensitive(fold)
            .build(literals)?;
        let heap = u64::try_from(nfa.memory_usage()).unwrap_or(u64::MAX);
        Ok(Self {
            nfa,
            dfa: literals.len() <= AC_DFA_PATTERNS || dfa_fits(literals, fold, DFA_BYTES),
            terms: Terms {
                cost: heap.saturating_mul(FAST_COST_PER_HEAP_BYTE),
                saving: FAST_SAVING,
            },
            fast: Payback::default(),
        })
    }

    /// The leftmost-first match in `input`. Until the fast automaton is
    /// bought, the bytes up to the match's end count toward it.
    #[inline]
    fn find(&self, input: &Input<'_>) -> Option<Match> {
        let found = match self.fast() {
            Some(Fast::Dfa(dfa)) => dfa.try_find(input),
            Some(Fast::Nfa(nfa)) => nfa.try_find(input),
            None => {
                let found = self.nfa.try_find(input).ok().flatten();
                let end = found.map_or_else(|| input.end(), |m| m.end());
                if !self.fast.settled() {
                    self.settle(end - input.start());
                }
                return found;
            }
        };
        found.ok().flatten()
    }

    #[inline]
    fn fast(&self) -> Option<&Fast> {
        self.fast.get()
    }

    #[cold]
    #[inline(never)]
    fn settle(&self, bytes: usize) {
        let done = u64::try_from(bytes).unwrap_or(u64::MAX);
        let build = || {
            if self.dfa
                && let Ok(dfa) = aho_corasick::dfa::Builder::new()
                    .match_kind(MatchKind::LeftmostFirst)
                    .build_from_noncontiguous(&self.nfa)
                && (self.nfa.patterns_len() <= AC_DFA_PATTERNS || dfa.memory_usage() <= DFA_BYTES)
            {
                return Some(Fast::Dfa(dfa));
            }
            contiguous::Builder::new()
                .match_kind(MatchKind::LeftmostFirst)
                .build_from_noncontiguous(&self.nfa)
                .ok()
                .map(Fast::Nfa)
        };
        self.fast.settle(self.terms, done, || 0, build);
    }

    fn memory_usage(&self) -> usize {
        self.nfa.memory_usage()
            + self.fast().map_or(0, |fast| match fast {
                Fast::Dfa(dfa) => dfa.memory_usage(),
                Fast::Nfa(nfa) => nfa.memory_usage(),
            })
    }
}

/// The folded literals behind a [`LiteralScan::Window`].
#[derive(Debug, Clone)]
pub(crate) struct Window {
    /// Teddy over every ASCII case of each literal's window.
    teddy: Tuned,
    literals: Box<[Box<[u8]>]>,
    /// The folded walk over `literals`.
    walks: Payback<Walker>,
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

/// Which pattern aho-corasick prefers at one start, which sets the order its
/// Teddy reads patterns in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Prefer {
    /// The earliest added: Teddy reads patterns by id.
    First,
    /// The longest: Teddy reads patterns longest first, ties by id.
    Longest,
}

/// The order to add `patterns` to aho-corasick in, so its Teddy shares a
/// bucket among patterns whose first bytes are alike. `order[id]` is the
/// caller's index of the pattern added `id`-th.
///
/// aho-corasick 1.1.5 (`packed/teddy/generic.rs` `Teddy::new`) puts a
/// pattern in the bucket of the first one read with the same low nybbles
/// over the mask bytes, else in bucket `(BUCKETS - 1) - (id % BUCKETS)`. So
/// the caller's order picks which patterns share a bucket, and a bucket of
/// unlike first bytes raises a candidate on most bytes of a haystack.
///
/// Patterns with the same low nybbles share a bucket. That covers every pair
/// where one starts the other, the only pairs that can match at one start.
/// Under [`Prefer::First`] they keep the caller's order, and under
/// [`Prefer::Longest`] equal ones do, so the match a search reports doesn't
/// change. The rest go in buckets by Hyperscan's Teddy score
/// (`src/fdr/teddy_compile.cpp` `pack`) over byte frequencies, each bucket
/// holding as many patterns' first ids as its ids allow. `None` keeps the
/// caller's order: Teddy can't take the set, or the plan scores no better.
/// `passes` is how many passes of moves and swaps follow the greedy
/// placement.
pub(super) fn teddy_order<P: AsRef<[u8]>>(
    patterns: &[P],
    prefer: Prefer,
    passes: usize,
) -> Option<Vec<usize>> {
    if !(2..=TEDDY_PATTERNS).contains(&patterns.len()) {
        return None;
    }
    let mask = patterns.iter().map(|p| p.as_ref().len().min(4)).min()?;
    if mask == 0 {
        return None;
    }
    let pats: Vec<&[u8]> = patterns.iter().map(AsRef::as_ref).collect();
    let buckets = teddy_buckets(pats.len());
    let planned = TeddyPlan::new(&pats, mask, buckets, prefer, passes).order()?;
    let given: Vec<usize> = (0..pats.len()).collect();
    let cost = |order: &[usize]| -> f64 {
        let ids = bucket_ids(&pats, order, mask, buckets, prefer);
        (0..buckets)
            .map(|b| {
                let members = ids.iter().zip(order).filter(|&(&id, _)| id == b);
                Nybbles::of(members.map(|(_, &i)| pats[i]), mask).cost()
            })
            .sum()
    };
    (cost(&planned) < cost(&given)).then_some(planned)
}

/// When a [`Tuned`] plans its Teddy order: once `after` bytes are searched
/// or asked for, with `passes` passes of moves and swaps. Each `after` is the plan's build
/// cost over the instructions a byte it saves on a 64-word miss.
struct Rung {
    after: usize,
    passes: usize,
}

const RUNGS: [Rung; 2] = [
    Rung {
        after: 32 * 1024,
        passes: 0,
    },
    Rung {
        after: 1024 * 1024,
        passes: 2,
    },
];

/// [`Tuned::claimed`]'s bit for a scan that counts nothing, past the rungs'.
const SETTLED: u8 = 1 << 7;

/// Bytes a search that would plan a rung on its own searches first on the
/// engine in place, so a match near its start costs no plan.
const PROBE: usize = 4 * 1024;

/// A set this small takes a bucket a pattern, so no order beats the caller's.
const UNPLANNED: usize = 8;

/// When a [`ScanIter`] leaves Teddy for its scan's [`Walker`] and when it
/// hands back, in bytes.
///
/// On Teddy, a match starting `g < gap` bytes into its search adds `gap - g`
/// to a fill that a match further in empties, and the scan walks once the
/// fill reaches `fill`. The walk hands back at the first start-state byte
/// past a deadline: `trial` bytes after its last match, `step` more for each
/// match it has found, up to `quiet`. A walk that finds nothing doubles the
/// fill the iterator needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Density {
    pub(crate) gap: u32,
    pub(crate) fill: u32,
    pub(crate) trial: u32,
    pub(crate) step: u32,
    pub(crate) quiet: u32,
}

/// `gap` is where a walk to a 5-byte literal breaks even with a Teddy find
/// on 17 words, and `quiet` where a walk that finds nothing has cost one.
pub(crate) const DENSITY: Density = Density {
    gap: 16,
    fill: 24,
    trial: 4,
    step: 4,
    quiet: 32,
};

/// What a scan's [`Walker`] costs and saves a dense byte, fitted to the
/// sshd words: its DFA builds in about 4,400 instructions a literal byte and
/// 40K more (454K for 17 words of 95 bytes, 1.72M for 64 of 385), and a
/// dense byte walked saves 5 on 17 Teddy patterns, 33 on 32 and 51 on 64.
fn walk_terms(literal_bytes: usize, patterns: usize) -> Terms {
    let n = u32::try_from(patterns.clamp(17, 64)).unwrap_or(64);
    let saving = if n < 32 {
        5 + 28 * (n - 17) / 15
    } else {
        33 + 18 * (n - 32) / 32
    };
    let bytes = u64::try_from(literal_bytes).unwrap_or(u64::MAX);
    Terms {
        cost: bytes.saturating_mul(4_400).saturating_add(40_000),
        saving,
    }
}

/// A [`ScanIter`]'s `need` once its scan can't walk, which stops its count.
const NEVER: u32 = u32::MAX;

/// The most Teddy patterns a scan searches without walking: 8 or fewer take
/// a bucket each and raise no false candidates, and 12 sshd words took 8.4%
/// more instructions walked than on Teddy.
const WALK_PATTERNS: usize = 16;

/// The most bytes a set's automaton takes as a DFA, which reads a byte in one
/// step where a contiguous NFA takes several.
pub(crate) const DFA_BYTES: usize = 4 << 20;

/// Whether aho-corasick's DFA over `literals` takes `most` bytes or fewer, by [`dfa_estimate`]
/// where a row of 1 KiB, its widest, for each literal byte would pass it.
fn dfa_fits<P: AsRef<[u8]>>(literals: &[P], fold: bool, most: usize) -> bool {
    let rows: usize = literals.iter().map(|l| l.as_ref().len()).sum();
    rows < most / 1024 || dfa_estimate(literals, fold) <= most
}

/// About the bytes aho-corasick's DFA over `literals` takes: a state for each
/// node of their trie, each a row of 4-byte ids as wide as the byte classes
/// they make, rounded up to a power of 2.
pub(crate) fn dfa_estimate<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> usize {
    let mut seen = [false; 256];
    let read = |b: &u8| if fold { b.to_ascii_lowercase() } else { *b };
    let mut sorted: Vec<&[u8]> = literals.iter().map(AsRef::as_ref).collect();
    for b in sorted.iter().copied().flatten().map(read) {
        seen[usize::from(b)] = true;
        seen[usize::from(b.to_ascii_uppercase())] |= fold;
    }
    sorted.sort_unstable_by(|a, b| a.iter().map(read).cmp(b.iter().map(read)));
    let mut states = 1_usize;
    let mut before: &[u8] = &[];
    for literal in sorted {
        let both = before.iter().map(read).zip(literal.iter().map(read));
        let shared = both.take_while(|(a, b)| a == b).count();
        states = states.saturating_add(literal.len() - shared);
        before = literal;
    }
    // aho-corasick starts a class at each byte seen and at the byte after it.
    let classes = 1 + seen.windows(2).filter(|w| w[0] || w[1]).count();
    states.saturating_mul(classes.next_power_of_two() * size_of::<StateID>())
}

/// aho-corasick's DFA over a set's literals in the caller's order, walked a
/// byte at a time where a search's set-up costs more than the text it
/// covers: where matches come too dense for Teddy to skip text, and over
/// text too short for a search to pay off.
#[derive(Clone)]
pub(crate) struct Walker {
    dfa: DFA,
    start: StateID,
    /// The caller's label of each DFA pattern id.
    owner: Box<[PatternID]>,
}

/// How one [`Walker::walk`] ended.
enum Walk {
    Found(Match),
    /// No match, and the DFA sat in its start state at this byte.
    Quiet(usize),
    Done,
}

impl std::fmt::Debug for Walker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Walker").finish_non_exhaustive()
    }
}

impl Walker {
    /// The walk over `literals` under `kind`, `None` when the DFA refuses them.
    fn new<P: AsRef<[u8]>>(
        literals: impl IntoIterator<Item = P>,
        owner: Box<[PatternID]>,
        kind: MatchKind,
        fold: bool,
    ) -> Option<Self> {
        let dfa = DFA::builder()
            .match_kind(kind)
            .ascii_case_insensitive(fold)
            .prefilter(false)
            .build(literals)
            .ok()?;
        let start = dfa.start_state(Anchored::No).ok()?;
        Some(Self { dfa, start, owner })
    }

    /// [`Self::new`] for a scan, `None` past [`DFA_BYTES`].
    fn bounded<P: AsRef<[u8]>>(
        literals: &[P],
        owner: Box<[PatternID]>,
        kind: MatchKind,
        fold: bool,
    ) -> Option<Self> {
        if !dfa_fits(literals, fold, DFA_BYTES) {
            return None;
        }
        Self::new(literals, owner, kind, fold).filter(|w| w.dfa.memory_usage() <= DFA_BYTES)
    }

    /// Every match of `words` in any ASCII case, overlapping ones included,
    /// for [`Self::each_overlapping`], which reads no owner. `None` when the
    /// DFA refuses them.
    pub(crate) fn words<P: AsRef<[u8]>>(words: impl IntoIterator<Item = P>) -> Option<Self> {
        Self::new(words, Box::default(), MatchKind::Standard, true)
    }

    /// Calls `on` with each word in `text`, overlapping ones included, as
    /// its index and span, by end, until `on` returns `false`. The walker
    /// has to come from [`Self::words`].
    pub(crate) fn each_overlapping(
        &self,
        text: &[u8],
        mut on: impl FnMut(usize, Range<usize>) -> bool,
    ) {
        let mut sid = self.start;
        let mut end = 0;
        loop {
            if self.dfa.is_special(sid) && self.dfa.is_match(sid) {
                for i in 0..self.dfa.match_len(sid) {
                    let word = self.dfa.match_pattern(sid, i);
                    if !on(word.as_usize(), end - self.dfa.pattern_len(word)..end) {
                        return;
                    }
                }
            }
            let Some(&b) = text.get(end) else {
                return;
            };
            sid = self.dfa.next_state(Anchored::No, sid, b);
            end += 1;
        }
    }

    /// Whether the letters and digits of `text`, lower-cased, hold a word of a walker from
    /// [`Self::words`]. `ascii` says the text is.
    pub(crate) fn any_in(&self, text: &str, ascii: bool) -> bool {
        let mut sid = self.start;
        let mut ends = |b| {
            sid = self.dfa.next_state(Anchored::No, sid, b);
            self.dfa.is_special(sid) && self.dfa.is_match(sid)
        };
        if ascii {
            return text.bytes().any(|b| b.is_ascii_alphanumeric() && ends(b));
        }
        text.chars().any(|c| match u8::try_from(c) {
            Ok(b) if b.is_ascii() => b.is_ascii_alphanumeric() && ends(b),
            _ if !c.is_alphanumeric() => false,
            _ => c
                .to_lowercase()
                .any(|c| c.encode_utf8(&mut [0; 4]).bytes().any(&mut ends)),
        })
    }

    /// The first match lying wholly inside `hay[from..to]`.
    #[cfg(test)]
    pub(crate) fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        if from > to {
            return None;
        }
        match self.walk::<true>(hay, from, to, usize::MAX) {
            Walk::Found(m) => Some(m),
            Walk::Quiet(_) | Walk::Done => None,
        }
    }

    /// The first match inside `hay[from..to]`, or the first byte `near` or
    /// more past `from` where the DFA is in its start state with none found.
    /// The start state holds no part of a literal, so a search resumed there
    /// finds what the walk would.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "a call a match cost 81 instructions over the walk's loop on find-iter-set-32-hit"
    )]
    fn walk<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize, near: usize) -> Walk {
        let mut sid = self.start;
        let mut found: Option<(StateID, usize)> = None;
        let split = from.saturating_add(near).min(to);
        for (at, &b) in (from..).zip(&hay[from..split]) {
            sid = self.dfa.next_state(Anchored::No, sid, b);
            if self.dfa.is_special(sid) {
                if self.dfa.is_dead(sid) {
                    return self.found::<IDS>(found);
                }
                if self.dfa.is_match(sid) {
                    found = Some((sid, at + 1));
                }
            }
        }
        for (at, &b) in (split..).zip(&hay[split..to]) {
            sid = self.dfa.next_state(Anchored::No, sid, b);
            if self.dfa.is_special(sid) {
                if self.dfa.is_dead(sid) {
                    return self.found::<IDS>(found);
                }
                if self.dfa.is_match(sid) {
                    found = Some((sid, at + 1));
                }
            } else if sid == self.start && found.is_none() {
                return Walk::Quiet(at + 1);
            }
        }
        self.found::<IDS>(found)
    }

    #[inline(always)]
    #[allow(clippy::inline_always, reason = "as for walk")]
    fn found<const IDS: bool>(&self, found: Option<(StateID, usize)>) -> Walk {
        let Some((sid, end)) = found else {
            return Walk::Done;
        };
        let pid = self.dfa.match_pattern(sid, 0);
        let id = if IDS { self.owner[pid.as_usize()] } else { pid };
        Walk::Found(Match::new(id, end - self.dfa.pattern_len(pid)..end))
    }

    /// The heap the walker holds.
    pub(crate) fn memory_usage(&self) -> usize {
        self.dfa.memory_usage() + size_of_val::<[PatternID]>(&self.owner)
    }

    /// Every byte past a match's end where [`Self::walk`] could hand back,
    /// each walk starting at the last match's end as the iterator's does.
    #[cfg(test)]
    pub(crate) fn start_states(&self, hay: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut from = 0;
        while from < hay.len() {
            let mut sid = self.start;
            for (at, &b) in (from..).zip(&hay[from..]) {
                sid = self.dfa.next_state(Anchored::No, sid, b);
                if self.dfa.is_special(sid) {
                    break;
                }
                if sid == self.start {
                    out.push(at + 1);
                }
            }
            match self.find_in(hay, from, hay.len()) {
                Some(m) => from = m.end(),
                None => break,
            }
        }
        out
    }
}

/// Packed Teddy over whole literals or their cases, built in the caller's
/// order. Each [`RUNGS`] entry replans it once the bytes searched pay for
/// the plan. One thread plans, and the rest search on the engine in place.
#[derive(Debug)]
pub(crate) struct Tuned {
    given: Planned,
    /// Each rung's engine, set once the bytes searched pass its entry in `afters`.
    rungs: [OnceLock<Planned>; RUNGS.len()],
    /// The bytes each rung waits for on this many patterns: a plan saves
    /// less a byte on fewer, and each [`Rung::after`] is priced on 64.
    afters: [usize; RUNGS.len()],
    /// Bytes searched, not written once the last rung is set.
    searched: AtomicUsize,
    /// A bit a rung, set by the one thread that plans it, and [`SETTLED`]
    /// once a scan over this Teddy counts nothing.
    claimed: AtomicU8,
    /// Every literal's bytes end to end, two allocations where a box each
    /// took one a literal.
    bytes: Box<[u8]>,
    /// Where each literal ends in `bytes`.
    ends: Box<[usize]>,
    /// The longest literal's length.
    longest: usize,
    prefer: Prefer,
    walks: Payback<Walker>,
}

/// A packed Teddy and the caller's label of each of its patterns.
#[derive(Debug, Clone)]
struct Planned {
    teddy: packed::Searcher,
    /// The caller's label of each engine pattern id.
    owner: Box<[PatternID]>,
}

impl Planned {
    /// Teddy over `patterns` in their order, engine id `id` reported as
    /// `owner[id]`. `None` when packed can't build them.
    fn new<P: AsRef<[u8]>>(
        patterns: impl IntoIterator<Item = P>,
        owner: Box<[PatternID]>,
        prefer: Prefer,
    ) -> Option<Self> {
        let kind = match prefer {
            Prefer::First => packed::MatchKind::LeftmostFirst,
            Prefer::Longest => packed::MatchKind::LeftmostLongest,
        };
        let teddy = packed::Config::new()
            .match_kind(kind)
            .builder()
            .extend(patterns)
            .build()?;
        Some(Self { teddy, owner })
    }

    /// The first match inside `hay[from..to]`, by the caller's label when
    /// `IDS`, else by the engine's pattern id, which costs nothing to return.
    #[inline]
    fn find_in<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let span = Span {
            start: from,
            end: to,
        };
        if !IDS {
            return self.teddy.find_in(hay, span);
        }
        let m = self.teddy.find_in(hay, span)?;
        Some(Match::new(self.owner[m.pattern().as_usize()], m.span()))
    }
}

impl Tuned {
    /// Teddy over `literals` in their order, `None` when packed can't build
    /// them.
    fn new<P: AsRef<[u8]>>(literals: &[P], prefer: Prefer) -> Option<Self> {
        let labels = (0..literals.len()).map(PatternID::must).collect();
        Self::labelled(literals, labels, prefer)
    }

    /// [`Self::new`], each match reported by `labels` of its literal's index.
    fn labelled<P: AsRef<[u8]>>(
        literals: &[P],
        labels: Box<[PatternID]>,
        prefer: Prefer,
    ) -> Option<Self> {
        let given = Planned::new(literals, labels, prefer)?;
        let mut bytes = Vec::with_capacity(literals.iter().map(|l| l.as_ref().len()).sum());
        let mut ends = Vec::with_capacity(literals.len());
        let mut longest = 0;
        for l in literals.iter().map(AsRef::as_ref) {
            bytes.extend_from_slice(l);
            ends.push(bytes.len());
            longest = longest.max(l.len());
        }
        let patterns = ends.len().clamp(UNPLANNED + 1, 64);
        let tuned = Self {
            rungs: Default::default(),
            afters: std::array::from_fn(|k| RUNGS[k].after.saturating_mul(64) / patterns),
            searched: AtomicUsize::new(0),
            claimed: AtomicU8::new(0),
            given,
            bytes: bytes.into(),
            ends: ends.into(),
            longest,
            prefer,
            walks: Payback::default(),
        };
        if tuned.ends.len() <= UNPLANNED {
            for rung in &tuned.rungs {
                let _ = rung.set(tuned.given.clone());
            }
        }
        Some(tuned)
    }

    /// The first match lying wholly inside `hay[from..to]`, with `from <= to`,
    /// as [`Planned::find_in`] gives it.
    // Out of line costs a find 1 instruction and saves plan.rs's dispatch 6 on x-byte-count.
    #[inline(never)]
    fn find_in<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        self.rungs[RUNGS.len() - 1].get().map_or_else(
            || self.find_counted::<IDS>(hay, from, to),
            |last| last.find_in::<IDS>(hay, from, to),
        )
    }

    /// [`Self::find_in`] before the last rung. It first plans the highest
    /// rung whose `after` the bytes searched and the span asked for reach, so
    /// one long search runs on the plan it pays for, then counts the bytes
    /// searched. A span reaching it on its own first searches [`PROBE`] bytes
    /// on the engine in place, and a match there pays for no plan.
    #[inline(never)]
    fn find_counted<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let before = self.searched.load(Ordering::Relaxed);
        if let Some(rung) = self.due(before + (to - from)) {
            if before < self.afters[rung]
                && let Some(m) = self.probe::<IDS>(hay, from, to)
            {
                self.searched.fetch_add(m.end() - from, Ordering::Relaxed);
                return Some(m);
            }
            self.claim(rung);
        }
        let found = self.current().find_in::<IDS>(hay, from, to);
        let bytes = found.map_or(to, |m| m.end()) - from;
        self.searched.fetch_add(bytes, Ordering::Relaxed);
        found
    }

    /// The first match in `hay[from..to]` when it lies in the first [`PROBE`]
    /// bytes and no longer literal starting at or before it can cross their
    /// end, so it is the match the whole span holds.
    #[cold]
    #[inline(never)]
    fn probe<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let end = from.checked_add(PROBE).filter(|&end| end < to)?;
        self.current()
            .find_in::<IDS>(hay, from, end)
            .filter(|m| m.start() + self.longest <= end)
    }

    /// Whether the last rung is planned.
    fn planned(&self) -> bool {
        self.rungs[RUNGS.len() - 1].get().is_some()
    }

    /// Whether a scan over this Teddy was marked as counting nothing.
    #[inline]
    fn settled(&self) -> bool {
        self.claimed.load(Ordering::Relaxed) & SETTLED != 0
    }

    /// Marks scans over this Teddy as counting nothing: the last rung is
    /// planned and the walker's purchase decided.
    fn mark_settled(&self) {
        self.claimed.fetch_or(SETTLED, Ordering::Relaxed);
    }

    /// Adds `bytes` a metered search ran on Teddy, plans the highest rung
    /// they reach, and returns the engine to search on next, `None` once the
    /// last rung is planned and [`Self::find_in`] counts nothing.
    #[cold]
    #[inline(never)]
    fn settle(&self, bytes: usize) -> Option<&Planned> {
        if self.planned() {
            return None;
        }
        let searched = self.searched.fetch_add(bytes, Ordering::Relaxed) + bytes;
        if let Some(rung) = self.due(searched) {
            self.claim(rung);
        }
        (!self.planned()).then(|| self.current())
    }

    /// The highest rung `bytes` searched pay for, where it isn't set yet.
    fn due(&self, bytes: usize) -> Option<usize> {
        (0..RUNGS.len())
            .rev()
            .find(|&i| bytes >= self.afters[i] && self.rungs[i].get().is_none())
    }

    /// Plans `rung`, on the first thread to ask.
    fn claim(&self, rung: usize) {
        if self.claimed.fetch_or(1 << rung, Ordering::Relaxed) & (1 << rung) == 0 {
            self.plan(rung);
        }
    }

    /// Sets `rung` to its plan, or the best engine below it when the plan
    /// scores no better than the caller's order.
    #[cold]
    #[inline(never)]
    fn plan(&self, rung: usize) {
        let literals = self.literals();
        let order = teddy_order(&literals, self.prefer, RUNGS[rung].passes);
        let planned = order.and_then(|order| {
            let owner = order.iter().map(|&i| self.given.owner[i]).collect();
            Planned::new(order.iter().map(|&i| literals[i]), owner, self.prefer)
        });
        let _ = self.rungs[rung].set(planned.unwrap_or_else(|| self.current().clone()));
    }

    /// The literals in the caller's order.
    fn literals(&self) -> Vec<&[u8]> {
        let starts = std::iter::once(0).chain(self.ends.iter().copied());
        starts
            .zip(&self.ends)
            .map(|(start, &end)| &self.bytes[start..end])
            .collect()
    }

    /// Whether a [`ScanIter`] can walk the scan: more than
    /// [`WALK_PATTERNS`] patterns.
    const fn dense(&self) -> bool {
        self.ends.len() > WALK_PATTERNS
    }

    /// The highest rung set, else the caller's order.
    fn current(&self) -> &Planned {
        self.rungs
            .iter()
            .rev()
            .find_map(OnceLock::get)
            .unwrap_or(&self.given)
    }

    /// Plans every rung up to `rung` now, as if the bytes had been searched.
    #[cfg(test)]
    pub(crate) fn force(&self, rung: usize) {
        (0..rung.min(RUNGS.len())).for_each(|r| self.plan(r));
    }

    fn memory_usage(&self) -> usize {
        let planned = |p: &Planned| p.teddy.memory_usage() + size_of_val::<[PatternID]>(&p.owner);
        planned(&self.given)
            + self
                .rungs
                .iter()
                .filter_map(OnceLock::get)
                .map(planned)
                .sum::<usize>()
            + self.bytes.len()
            + size_of_val::<[usize]>(&self.ends)
            + self.walks.get().map_or(0, Walker::memory_usage)
    }
}

impl Clone for Tuned {
    fn clone(&self) -> Self {
        Self {
            given: self.given.clone(),
            rungs: self.rungs.clone(),
            afters: self.afters,
            searched: AtomicUsize::new(self.searched.load(Ordering::Relaxed)),
            claimed: AtomicU8::new(0),
            bytes: self.bytes.clone(),
            ends: self.ends.clone(),
            longest: self.longest,
            prefer: self.prefer,
            walks: self.walks.clone(),
        }
    }
}

/// A Teddy scan a [`ScanIter`] can hand to its [`Walker`].
trait Skip {
    /// The first match lying wholly inside `hay[from..to]`, with `from <= to`.
    fn skip<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match>;

    /// [`Self::skip`] on `engine`, counting nothing.
    fn skip_on<const IDS: bool>(
        &self,
        engine: &Planned,
        hay: &[u8],
        from: usize,
        to: usize,
    ) -> Option<Match>;

    /// The Teddy whose rungs the scan's searches count towards.
    fn teddy(&self) -> &Tuned;

    /// [`Payback::settle`] for the scan's walker, `done` dense bytes counted
    /// since the last and `ahead()` expected in what is left.
    fn ready(&self, done: u64, ahead: impl FnOnce() -> u64) -> State<'_, Walker> {
        if let Some(walker) = self.walks().get() {
            return State::Built(walker);
        }
        self.walks()
            .settle(self.walk_terms(), done, ahead, || self.build_walker())
    }

    /// The walk over the scan's literals, `None` when the DFA refuses them.
    fn build_walker(&self) -> Option<Walker>;

    /// The scan's walker, bought or not.
    fn walks(&self) -> &Payback<Walker>;

    /// What the scan's walker costs and saves a dense byte.
    fn walk_terms(&self) -> Terms;

    /// [`Self::ready`] for `done` bytes searched, dense or not, which settles
    /// a walker the scan's density can't pay for.
    fn decline(&self, done: u64) -> State<'_, Walker> {
        self.walks().decline(self.walk_terms(), done)
    }
}

impl Skip for Tuned {
    #[inline(always)]
    #[allow(clippy::inline_always, reason = "a call to a call")]
    fn skip<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        self.find_in::<IDS>(hay, from, to)
    }

    #[inline(always)]
    #[allow(clippy::inline_always, reason = "a call to a call")]
    fn skip_on<const IDS: bool>(
        &self,
        engine: &Planned,
        hay: &[u8],
        from: usize,
        to: usize,
    ) -> Option<Match> {
        engine.find_in::<IDS>(hay, from, to)
    }

    fn teddy(&self) -> &Tuned {
        self
    }

    fn walks(&self) -> &Payback<Walker> {
        &self.walks
    }

    fn walk_terms(&self) -> Terms {
        walk_terms(self.bytes.len(), self.ends.len())
    }

    /// The walk over the literals in the caller's order, labelled as Teddy's
    /// matches are.
    fn build_walker(&self) -> Option<Walker> {
        let kind = match self.prefer {
            Prefer::First => MatchKind::LeftmostFirst,
            Prefer::Longest => MatchKind::LeftmostLongest,
        };
        Walker::bounded(&self.literals(), self.given.owner.clone(), kind, false)
    }
}

impl Skip for Window {
    #[inline(always)]
    #[allow(clippy::inline_always, reason = "a call to a call")]
    fn skip<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        self.find_in(hay, from, to)
    }

    #[inline(always)]
    #[allow(clippy::inline_always, reason = "a call to a call")]
    fn skip_on<const IDS: bool>(
        &self,
        engine: &Planned,
        hay: &[u8],
        from: usize,
        to: usize,
    ) -> Option<Match> {
        self.find_on(engine, hay, from, to)
    }

    fn teddy(&self) -> &Tuned {
        &self.teddy
    }

    fn walks(&self) -> &Payback<Walker> {
        &self.walks
    }

    fn walk_terms(&self) -> Terms {
        let bytes = self.literals.iter().map(|l| l.len()).sum();
        walk_terms(bytes, self.teddy.ends.len())
    }

    /// The walk over the whole literals, ASCII case folded.
    fn build_walker(&self) -> Option<Walker> {
        let owner = (0..self.literals.len()).map(PatternID::must).collect();
        Walker::bounded(&self.literals, owner, MatchKind::LeftmostFirst, true)
    }
}

/// Whether packed Teddy runs here: SSSE3 on `x86_64` and NEON on little-endian
/// aarch64 (aho-corasick 1.1.5 `packed/teddy/builder.rs`).
#[cfg(target_arch = "x86_64")]
fn teddy_runs() -> bool {
    std::arch::is_x86_feature_detected!("ssse3")
}

/// Whether packed Teddy runs here: SSSE3 on `x86_64` and NEON on little-endian
/// aarch64 (aho-corasick 1.1.5 `packed/teddy/builder.rs`).
#[cfg(not(target_arch = "x86_64"))]
const fn teddy_runs() -> bool {
    cfg!(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))
}

/// The buckets packed Teddy uses for `n` patterns: 16 with AVX2 past 32
/// patterns, else 8 (aho-corasick 1.1.5 `packed/teddy/builder.rs`).
#[cfg(target_arch = "x86_64")]
fn teddy_buckets(n: usize) -> usize {
    if n > 32 && std::arch::is_x86_feature_detected!("avx2") {
        16
    } else {
        8
    }
}

/// The buckets packed Teddy uses for `n` patterns: always 8, because fat
/// Teddy's 16 buckets need AVX2.
#[cfg(not(target_arch = "x86_64"))]
const fn teddy_buckets(_n: usize) -> usize {
    8
}

/// The low nybbles of `p`'s first `mask` bytes, the key Teddy shares a
/// bucket by.
fn low_nybbles(p: &[u8], mask: usize) -> [u8; 4] {
    let mut key = [0; 4];
    for (k, b) in key.iter_mut().zip(&p[..mask]) {
        *k = b & 0xF;
    }
    key
}

/// The bucket aho-corasick gives each pattern of `pats` added in `order`,
/// by engine id.
fn bucket_ids(
    pats: &[&[u8]],
    order: &[usize],
    mask: usize,
    buckets: usize,
    prefer: Prefer,
) -> Vec<usize> {
    let mut read: Vec<usize> = (0..order.len()).collect();
    if prefer == Prefer::Longest {
        read.sort_by_key(|&id| std::cmp::Reverse(pats[order[id]].len()));
    }
    let mut seen: Vec<([u8; 4], usize)> = Vec::new();
    let mut out = vec![0; order.len()];
    for id in read {
        let key = low_nybbles(pats[order[id]], mask);
        out[id] = if let Some(&(_, b)) = seen.iter().find(|(k, _)| *k == key) {
            b
        } else {
            let b = (buckets - 1) - (id % buckets);
            seen.push((key, b));
            b
        };
    }
    out
}

/// The nybbles a bucket's masks pass at each mask byte, and its patterns.
#[derive(Debug, Clone, Copy, Default)]
struct Nybbles {
    low: [u16; 4],
    high: [u16; 4],
    mask: usize,
    patterns: usize,
}

impl Nybbles {
    fn of<'p>(pats: impl IntoIterator<Item = &'p [u8]>, mask: usize) -> Self {
        let mut n = Self {
            mask,
            ..Self::default()
        };
        for p in pats {
            n.add_pattern(p);
        }
        n
    }

    fn add_pattern(&mut self, p: &[u8]) {
        for (j, &b) in p[..self.mask].iter().enumerate() {
            self.low[j] |= 1 << (b & 0xF);
            self.high[j] |= 1 << (b >> 4);
        }
        self.patterns += 1;
    }

    fn union(mut self, other: Self) -> Self {
        for j in 0..4 {
            self.low[j] |= other.low[j];
            self.high[j] |= other.high[j];
        }
        self.patterns += other.patterns;
        self
    }

    /// Hyperscan's bucket cost, the share of a haystack's bytes the masks
    /// pass times two plus the patterns verified on each, with each byte
    /// weighed by how common it is in text.
    fn cost(&self) -> f64 {
        if self.patterns == 0 {
            return 0.0;
        }
        let rows = &*WEIGHT_ROWS;
        let pass: f64 = (0..self.mask)
            .map(|j| {
                let low = usize::from(self.low[j]);
                bits(self.high[j])
                    .map(|high| {
                        let row = &rows[high];
                        row[0][low & 0xF]
                            + row[1][(low >> 4) & 0xF]
                            + row[2][(low >> 8) & 0xF]
                            + row[3][low >> 12]
                    })
                    .sum::<f64>()
            })
            .product();
        #[allow(clippy::cast_precision_loss, reason = "at most 64 patterns")]
        let verify = 2.0 + self.patterns as f64;
        pass * verify
    }
}

/// The set bits of `set`, low first.
fn bits(mut set: u16) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        let b = set.trailing_zeros() as usize;
        set &= set.wrapping_sub(1);
        (b < 16).then_some(b)
    })
}

/// How common each byte is in text, from regex-syntax's byte ranks: each 8
/// ranks down halves it. Summed by high nybble and by each quarter of a low
/// nybble set, so a mask byte takes 4 reads a high nybble.
static WEIGHT_ROWS: std::sync::LazyLock<[[[f64; 16]; 4]; 16]> = std::sync::LazyLock::new(|| {
    let weight = |b: usize| {
        let rank = u8::try_from(b).map_or(0, regex_syntax::hir::literal::rank);
        f64::exp2((f64::from(rank) - 255.0) / 8.0)
    };
    let mut rows = [[[0.0; 16]; 4]; 16];
    for (high, row) in rows.iter_mut().enumerate() {
        for (quarter, sums) in row.iter_mut().enumerate() {
            for (set, sum) in sums.iter_mut().enumerate() {
                *sum = bits(u16::try_from(set).unwrap_or(0))
                    .map(|bit| weight((high << 4) | (quarter * 4 + bit)))
                    .sum();
            }
        }
    }
    rows
});

/// Patterns that share low nybbles, which Teddy puts in one bucket.
#[derive(Debug)]
struct Class {
    /// Caller indices, the one Teddy reads first leading.
    members: Vec<usize>,
    nybbles: Nybbles,
}

/// Classes placed in groups, one a bucket. Group `g` holds at most as many
/// classes as there are ids under `n` that are `g` mod the bucket count, the
/// ids its classes' leading patterns can take.
struct TeddyPlan {
    n: usize,
    mask: usize,
    buckets: usize,
    classes: Vec<Class>,
    /// The group of each class.
    group: Vec<usize>,
    /// The classes of each group, a bit a class: a plan has 64 at most.
    members: Vec<u64>,
    /// Each group's cost.
    cost: Vec<f64>,
    /// Bumped each time a group changes.
    version: Vec<u32>,
    /// The versions of a class's group and of group `b` when moving the
    /// class to `b` last found nothing, at `class * buckets + b`. A pair
    /// that still matches would find nothing again.
    tried: Vec<(u32, u32)>,
}

impl TeddyPlan {
    fn new(pats: &[&[u8]], mask: usize, buckets: usize, prefer: Prefer, passes: usize) -> Self {
        let mut classes: Vec<Class> = Vec::new();
        let mut keys: Vec<[u8; 4]> = Vec::new();
        for (i, p) in pats.iter().enumerate() {
            let key = low_nybbles(p, mask);
            if let Some(c) = keys.iter().position(|k| *k == key) {
                classes[c].members.push(i);
                classes[c].nybbles.add_pattern(p);
            } else {
                keys.push(key);
                classes.push(Class {
                    members: vec![i],
                    nybbles: Nybbles::of([*p], mask),
                });
            }
        }
        // By key, so the plan for a set doesn't hang on the caller's order.
        let mut by_key: Vec<([u8; 4], Class)> = keys.into_iter().zip(classes).collect();
        by_key.sort_unstable_by_key(|(key, _)| *key);
        let mut classes: Vec<Class> = by_key.into_iter().map(|(_, c)| c).collect();
        if prefer == Prefer::Longest {
            for c in &mut classes {
                let lead = (0..c.members.len())
                    .min_by_key(|&k| std::cmp::Reverse(pats[c.members[k]].len()))
                    .unwrap_or(0);
                let lead = c.members.remove(lead);
                c.members.insert(0, lead);
            }
        }
        let mut plan = Self {
            n: pats.len(),
            mask,
            buckets,
            group: Vec::new(),
            members: vec![0; buckets],
            cost: vec![0.0; buckets],
            version: vec![0; buckets],
            tried: vec![(u32::MAX, u32::MAX); classes.len() * buckets],
            classes,
        };
        plan.assign(passes);
        plan
    }

    fn slots(&self, g: usize) -> usize {
        self.n / self.buckets + usize::from(g < self.n % self.buckets)
    }

    /// Group `g`'s nybbles less class `without` and with class `with`.
    fn nybbles(&self, g: usize, without: Option<usize>, with: Option<usize>) -> Nybbles {
        let mut n = Nybbles {
            mask: self.mask,
            ..Nybbles::default()
        };
        let mut set = self.members[g];
        if let Some(c) = without {
            set &= !(1 << c);
        }
        while set != 0 {
            n = n.union(self.classes[set.trailing_zeros() as usize].nybbles);
            set &= set - 1;
        }
        if let Some(c) = with {
            n = n.union(self.classes[c].nybbles);
        }
        n
    }

    /// Biggest class first into the group its cost rises least in, then up
    /// to `passes` passes of moves and swaps that lower the total. Eight
    /// passes build a 64-word set at 1.8 times the cost of two, for scans no
    /// cheaper overall (`docs/benchmarks.md`).
    fn assign(&mut self, passes: usize) {
        let mut by_size: Vec<usize> = (0..self.classes.len()).collect();
        by_size.sort_by_key(|&c| std::cmp::Reverse(self.classes[c].members.len()));
        self.group = vec![usize::MAX; self.classes.len()];
        for c in by_size {
            let rise = |g: usize| self.nybbles(g, None, Some(c)).cost() - self.cost[g];
            let Some(g) = (0..self.buckets)
                .filter(|&g| self.has_room(g))
                .min_by(|&a, &b| rise(a).total_cmp(&rise(b)))
            else {
                return;
            };
            self.place(c, g);
        }
        for _ in 0..passes {
            if !self.improve() {
                break;
            }
        }
    }

    fn has_room(&self, g: usize) -> bool {
        (self.members[g].count_ones() as usize) < self.slots(g)
    }

    /// Puts class `c` in group `g`, out of the one it was in.
    fn place(&mut self, c: usize, g: usize) {
        let old = self.group[c];
        self.group[c] = g;
        self.members[g] |= 1 << c;
        self.cost[g] = self.nybbles(g, None, None).cost();
        self.version[g] += 1;
        if old < self.buckets {
            self.members[old] &= !(1 << c);
            self.cost[old] = self.nybbles(old, None, None).cost();
            self.version[old] += 1;
        }
    }

    /// One pass of moves and swaps, true when one lowered the total.
    fn improve(&mut self) -> bool {
        let mut better = false;
        for c in 0..self.classes.len() {
            let a = self.group[c];
            let rest = self.nybbles(a, Some(c), None);
            let mut left = None;
            for b in (0..self.buckets).filter(|&b| b != a) {
                let stamp = (self.version[a], self.version[b]);
                if self.tried[c * self.buckets + b] == stamp {
                    continue;
                }
                self.tried[c * self.buckets + b] = stamp;
                let before = self.cost[a] + self.cost[b];
                if self.has_room(b) {
                    let left = *left.get_or_insert_with(|| rest.cost());
                    let after = left + self.nybbles(b, None, Some(c)).cost();
                    if after < before - 1e-12 {
                        self.place(c, b);
                        better = true;
                        break;
                    }
                }
                let mut others = self.members[b];
                let mut swap = None;
                while others != 0 {
                    let d = others.trailing_zeros() as usize;
                    others &= others - 1;
                    let after = rest.union(self.classes[d].nybbles).cost()
                        + self.nybbles(b, Some(d), Some(c)).cost();
                    if after < before - 1e-12 {
                        swap = Some(d);
                        break;
                    }
                }
                if let Some(d) = swap {
                    self.place(c, b);
                    self.place(d, a);
                    better = true;
                    break;
                }
            }
        }
        better
    }

    /// The engine order that puts each group in one bucket, `None` when a
    /// class's other patterns can't follow its leading one. Groups with
    /// more classes take the lower residues, which have as many ids or more.
    fn order(&self) -> Option<Vec<usize>> {
        if self.group.contains(&usize::MAX) {
            return None;
        }
        let mut groups: Vec<Vec<&Class>> = (0..self.buckets)
            .map(|g| {
                let mut mine: Vec<&Class> = (0..self.classes.len())
                    .filter(|&c| self.members[g] >> c & 1 == 1)
                    .map(|c| &self.classes[c])
                    .collect();
                mine.sort_by_key(|c| std::cmp::Reverse(c.members.len()));
                mine
            })
            .collect();
        groups.sort_by_key(|g| std::cmp::Reverse(g.len()));
        let mut order: Vec<Option<usize>> = vec![None; self.n];
        let mut followers: Vec<(usize, usize)> = Vec::new();
        for (residue, classes) in groups.into_iter().enumerate() {
            for (row, class) in classes.into_iter().enumerate() {
                let id = residue + row * self.buckets;
                *order.get_mut(id)? = Some(class.members[0]);
                followers.extend(class.members[1..].iter().map(|&i| (id, i)));
            }
        }
        followers.sort_unstable();
        let free: Vec<usize> = (0..self.n).filter(|&id| order[id].is_none()).collect();
        for (&id, (lead, i)) in free.iter().zip(followers) {
            if id < lead {
                return None;
            }
            order[id] = Some(i);
        }
        order.into_iter().collect()
    }
}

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
            && rarest(needle.as_ref(), Case::Either).is_some()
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
/// the later never matches. Past Teddy's patterns every literal stays unless
/// dropping them brings the set onto Teddy, since aho-corasick's
/// leftmost-first skips them itself.
pub(super) fn undominated<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Vec<&[u8]> {
    if literals.len() <= TEDDY_PATTERNS {
        return pairwise(literals, fold);
    }
    let kept = sorted_walk(literals, fold);
    if kept.len() <= TEDDY_PATTERNS {
        kept
    } else {
        literals.iter().map(AsRef::as_ref).collect()
    }
}

/// Whether `l` starts with `head`, ASCII case aside when `fold`. Most pairs
/// differ in their first byte, so the loop leaves there.
fn starts(head: &[u8], l: &[u8], fold: bool) -> bool {
    let fold_byte = |b: &u8| if fold { b.to_ascii_lowercase() } else { *b };
    l.len() >= head.len()
        && head
            .iter()
            .zip(l)
            .all(|(h, b)| fold_byte(h) == fold_byte(b))
}

/// [`undominated`] by checking each literal against those kept before it,
/// which takes one allocation and up to 2016 pairs on Teddy's 64.
fn pairwise<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Vec<&[u8]> {
    let mut kept: Vec<&[u8]> = Vec::with_capacity(literals.len());
    for l in literals.iter().map(AsRef::as_ref) {
        if !kept.iter().any(|k| starts(k, l, fold)) {
            kept.push(l);
        }
    }
    kept
}

/// [`undominated`] in O(n log n). Sorted, the literals a literal starts follow
/// it, so a walk keeps a stack of the literals that start the current one.
/// Each entry holds the lowest index in the stack up to it, and a literal is
/// dominated when that index is lower than its own.
fn sorted_walk<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Vec<&[u8]> {
    let key = |i: usize| -> &[u8] { literals[i].as_ref() };
    let fold_byte = |b: &u8| if fold { b.to_ascii_lowercase() } else { *b };
    let mut sorted: Vec<usize> = (0..literals.len()).collect();
    sorted.sort_by(|&a, &b| {
        key(a)
            .iter()
            .map(fold_byte)
            .cmp(key(b).iter().map(fold_byte))
            .then(a.cmp(&b))
    });
    let mut dominated = vec![false; literals.len()];
    let mut stack: Vec<(usize, usize)> = Vec::new();
    for i in sorted {
        while stack
            .last()
            .is_some_and(|&(top, _)| !starts(key(top), key(i), fold))
        {
            stack.pop();
        }
        let lowest = stack.last().map_or(i, |&(_, low)| low.min(i));
        dominated[i] = lowest < i;
        stack.push((i, lowest));
    }
    (0..literals.len())
        .filter(|&i| !dominated[i])
        .map(key)
        .collect()
}

impl Rare {
    /// Rule 1's scan for `needle`, `None` when it doesn't hold.
    fn new(needle: &[u8]) -> Option<Self> {
        let (at, _) = rarest(needle, Case::Either)?;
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

/// Every ASCII case of `bytes`.
pub(super) fn cases_of(bytes: &[u8]) -> Vec<Vec<u8>> {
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
    /// can't run. Where every literal fits its window, a case hit is the
    /// match, so the scan is [`LiteralScan::Whole`] over the cases.
    fn scan<P: AsRef<[u8]>>(literals: &[P]) -> Option<LiteralScan> {
        let width = window_width(literals)?;
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut owner: Vec<PatternID> = Vec::new();
        for (i, l) in literals.iter().enumerate() {
            let l = l.as_ref();
            for case in cases_of(&l[..width.min(l.len())]) {
                if !patterns.contains(&case) {
                    patterns.push(case);
                    owner.push(PatternID::must(i));
                }
            }
        }
        let teddy = Tuned::labelled(&patterns, owner.into(), Prefer::First)?;
        if literals.iter().all(|l| l.as_ref().len() <= width) {
            return Some(LiteralScan::Whole(Box::new(teddy)));
        }
        Some(LiteralScan::Window(Box::new(Self {
            teddy,
            literals: literals.iter().map(|l| l.as_ref().into()).collect(),
            walks: Payback::default(),
        })))
    }

    /// The leftmost-first match lying wholly inside `hay[from..to]`, with
    /// `from <= to`. Every match starts with a window case and Teddy reports
    /// them by start, so the first hit a literal verifies is the leftmost.
    /// Out of line, so [`LiteralScan::find_in`] stays small enough to inline.
    #[inline(never)]
    fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        self.verified(hay, from, to, |at| self.teddy.find_in::<false>(hay, at, to))
    }

    /// [`Self::find_in`] on `engine`, counting nothing.
    #[inline(never)]
    fn find_on(&self, engine: &Planned, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        self.verified(hay, from, to, |at| engine.find_in::<false>(hay, at, to))
    }

    /// The first literal, in order, matching at a start `next` gives and
    /// ending by `to`.
    #[inline]
    fn verified(
        &self,
        hay: &[u8],
        mut at: usize,
        to: usize,
        next: impl Fn(usize) -> Option<Match>,
    ) -> Option<Match> {
        loop {
            let start = next(at)?.start();
            let whole = self.literals.iter().enumerate().find_map(|(i, l)| {
                let end = start + l.len();
                (end <= to && hay[start..end].eq_ignore_ascii_case(l))
                    .then(|| Match::must(i, start..end))
            });
            if whole.is_some() {
                return whole;
            }
            at = start + 1;
        }
    }

    fn memory_usage(&self) -> usize {
        self.teddy.memory_usage()
            + self
                .literals
                .iter()
                .map(|l| l.len() + size_of::<Box<[u8]>>())
                .sum::<usize>()
            + self.walks.get().map_or(0, Walker::memory_usage)
    }
}

impl LiteralScan {
    /// The leftmost-first scan for `literals`, matched without ASCII case when
    /// `fold`. `None` when the automaton refuses them.
    pub(crate) fn new<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Option<Self> {
        let picked = rule(literals, fold);
        match picked {
            Rule::One => {
                if let [one] = literals {
                    let finder = memchr::memmem::Finder::new(one.as_ref()).into_owned();
                    return Some(Self::One(finder));
                }
            }
            Rule::Whole => {
                if let Some(tuned) = Tuned::new(literals, Prefer::First) {
                    return Some(Self::Whole(Box::new(tuned)));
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
                if let Some(scan) = Window::scan(literals) {
                    return Some(scan);
                }
            }
            Rule::Exact | Rule::Folded => {}
        }
        if literals.len() > TEDDY_PATTERNS {
            return Upgrading::new(literals, fold)
                .ok()
                .map(|nfa| Self::Nfa(Box::new(nfa)));
        }
        if fold {
            return Self::with_kind(literals, fold, MatchKind::LeftmostFirst, None).ok();
        }
        // aho-corasick may pick packed Teddy as its prefilter. Rule 0 lands
        // here only when packed refused the set, so Teddy can't run.
        if picked == Rule::Exact
            && teddy_runs()
            && let Some(order) = teddy_order(literals, Prefer::First, RUNGS[RUNGS.len() - 1].passes)
        {
            let planned: Vec<&[u8]> = order.iter().map(|&i| literals[i].as_ref()).collect();
            return Self::with_kind(&planned, fold, MatchKind::LeftmostFirst, None).ok();
        }
        Self::with_kind(literals, fold, MatchKind::LeftmostFirst, None).ok()
    }

    /// The leftmost-longest scan for `literals`, matched without ASCII case
    /// when `fold`, with the caller's pattern ids: Teddy where rule 0 holds,
    /// else aho-corasick.
    ///
    /// # Errors
    ///
    /// The automaton refuses the literals.
    pub(crate) fn longest<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Result<Self, BuildError> {
        if let Some(teddy) = Self::longest_teddy(literals, fold) {
            return Ok(teddy);
        }
        Self::with_kind(literals, fold, MatchKind::LeftmostLongest, None)
    }

    fn longest_teddy<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Option<Self> {
        if rule(literals, fold) != Rule::Whole {
            return None;
        }
        Some(Self::Whole(Box::new(Tuned::new(
            literals,
            Prefer::Longest,
        )?)))
    }

    /// The scan for `literals` under `kind`: Teddy as in [`Self::longest`], a
    /// DFA of at most `dfa_bytes`, else a contiguous NFA.
    ///
    /// # Errors
    ///
    /// The automaton refuses the literals.
    pub(crate) fn limited<P: AsRef<[u8]>>(
        literals: &[P],
        fold: bool,
        kind: MatchKind,
        dfa_bytes: usize,
    ) -> Result<Self, BuildError> {
        if kind == MatchKind::LeftmostLongest
            && let Some(teddy) = Self::longest_teddy(literals, fold)
        {
            return Ok(teddy);
        }
        let build = |automaton| Self::with_kind(literals, fold, kind, automaton);
        // The DFA has no size limit to set, so its table is sized first.
        dfa_fits(literals, fold, dfa_bytes)
            .then(|| build(Some(AhoCorasickKind::DFA)))
            .and_then(Result::ok)
            .filter(|dfa| dfa.memory_usage() <= dfa_bytes)
            .map_or_else(|| build(Some(AhoCorasickKind::ContiguousNFA)), Ok)
            .or_else(|_| build(None))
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
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) | Self::Nfa(_) => {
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
        self.search::<true>(hay, from, to)
    }

    /// [`Self::find_in`] without its pattern id, which skips mapping a planned
    /// Teddy's back to the caller's.
    #[inline(always)]
    #[allow(clippy::inline_always, reason = "as for find_in")]
    pub(super) fn find_span_in(&self, hay: &[u8], from: usize, to: usize) -> Option<super::Match> {
        let found = self.search::<false>(hay, from, to);
        found.map(|m| super::Match::over(m.range()))
    }

    /// [`Self::find_in`], with the pattern id the caller's only when `IDS`.
    #[inline(always)]
    #[allow(clippy::inline_always, reason = "as for find_in")]
    fn search<const IDS: bool>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        if from > to {
            return None;
        }
        match self {
            Self::One(finder) => one_find(finder, hay, from, to),
            Self::Whole(tuned) => tuned.find_in::<IDS>(hay, from, to),
            Self::Rare(rare) => rare.find_in(hay, from, to),
            Self::Window(window) => window.find_in(hay, from, to),
            Self::Automaton(ac) => ac.find(Input::new(hay).span(from..to)),
            Self::Nfa(nfa) => nfa.find(&Input::new(hay).span(from..to)),
        }
    }

    /// Every non-overlapping match in `hay` in order, as [`Self::find_in`]
    /// finds each.
    pub(crate) const fn find_iter<'m, 'h>(&'m self, hay: &'h [u8]) -> ScanIter<'m, 'h> {
        ScanIter::new(self, hay)
    }

    /// The span of every match [`Self::find_iter`] finds.
    pub(crate) const fn spans<'m, 'h>(&'m self, hay: &'h [u8]) -> ScanIter<'m, 'h, false> {
        ScanIter::new(self, hay)
    }

    /// Whether `hay` holds a match.
    pub(crate) fn is_match(&self, hay: &[u8]) -> bool {
        match self {
            Self::One(finder) => finder.find(hay).is_some(),
            Self::Whole(tuned) => tuned.find_in::<false>(hay, 0, hay.len()).is_some(),
            Self::Rare(rare) => rare.find_in(hay, 0, hay.len()).is_some(),
            Self::Window(window) => window.find_in(hay, 0, hay.len()).is_some(),
            Self::Automaton(ac) => ac.is_match(hay),
            Self::Nfa(nfa) => nfa.find(&Input::new(hay)).is_some(),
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
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) | Self::Nfa(_) => {
                unreachable!("invariant: with_kind builds an automaton alone")
            }
        }
    }

    /// The heap the scan holds, in bytes.
    pub(crate) fn memory_usage(&self) -> usize {
        match self {
            Self::One(finder) => finder.needle().len(),
            Self::Whole(tuned) => tuned.memory_usage(),
            Self::Rare(rare) => size_of::<Rare>() + rare.needle.len(),
            Self::Window(window) => window.memory_usage(),
            Self::Automaton(ac) => ac.memory_usage(),
            Self::Nfa(nfa) => nfa.memory_usage(),
        }
    }

    /// The walk a [`ScanIter`] switches to, built now. `None` for a scan
    /// that doesn't switch or a set the DFA refuses.
    #[cfg(test)]
    pub(crate) fn walker(&self) -> Option<&Walker> {
        if !self.tuned()?.dense() {
            return None;
        }
        match self {
            Self::Window(window) => window.walks.force(|| window.build_walker()),
            _ => self
                .tuned()
                .and_then(|t| t.walks.force(|| t.build_walker())),
        }
    }

    /// Whether the scan has built its walker.
    #[cfg(test)]
    pub(crate) fn walker_built(&self) -> bool {
        match self {
            Self::Whole(tuned) => tuned.walks.settled(),
            Self::Window(window) => window.walks.settled(),
            Self::One(_) | Self::Rare(_) | Self::Automaton(_) | Self::Nfa(_) => false,
        }
    }

    #[cfg(test)]
    fn tuned(&self) -> Option<&Tuned> {
        match self {
            Self::Whole(tuned) => Some(tuned),
            Self::Window(window) => Some(&window.teddy),
            Self::One(_) | Self::Rare(_) | Self::Automaton(_) | Self::Nfa(_) => None,
        }
    }

    /// Plans every rung of the scan's Teddy up to `rung` now.
    #[cfg(test)]
    pub(crate) fn force_rungs(&self, rung: usize) {
        if let Some(tuned) = self.tuned() {
            tuned.force(rung);
        }
    }

    /// How many rungs of the scan's Teddy are planned, `None` without one.
    #[cfg(test)]
    pub(crate) fn rungs_planned(&self) -> Option<usize> {
        let set = |t: &Tuned| t.rungs.iter().filter(|r| r.get().is_some()).count();
        self.tuned().map(set)
    }

    /// The automaton aho-corasick built, `None` for Teddy.
    #[cfg(test)]
    pub(crate) fn automaton_kind(&self) -> Option<AhoCorasickKind> {
        match self {
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) => None,
            Self::Automaton(ac) => Some(ac.kind()),
            Self::Nfa(nfa) => Some(match nfa.fast() {
                None => AhoCorasickKind::NoncontiguousNFA,
                Some(Fast::Dfa(_)) => AhoCorasickKind::DFA,
                Some(Fast::Nfa(_)) => AhoCorasickKind::ContiguousNFA,
            }),
        }
    }
}

/// Every non-overlapping match of a [`LiteralScan`], each search run from the
/// last match's end. An empty match where the last one ended doesn't count,
/// and the search runs again a byte on, as aho-corasick's own iterator does.
/// Yields each [`Match`] when `IDS`, else each [`Span`].
///
/// A Teddy scan moves to its [`Walker`] and back by [`DENSITY`], where it
/// has more than [`WALK_PATTERNS`] patterns. Its literals are never empty, so it
/// skips the empty-match test.
pub(crate) struct ScanIter<'m, 'h, const IDS: bool = true> {
    scan: &'m LiteralScan,
    hay: &'h [u8],
    at: usize,
    /// The last match's end, `usize::MAX` before the first, read where a
    /// match can be empty.
    last: usize,
    /// The walk while matches come dense, else `None`.
    walker: Option<&'m Walker>,
    /// The fill on Teddy, the quiet deadline on the walk.
    count: u32,
    /// The fill at which Teddy hands to the walk, [`NEVER`] once it can't.
    need: u32,
    /// Dense bytes on Teddy not yet settled with the scan's walker.
    dense: u64,
    /// Dense bytes settled so far.
    seen: u64,
    /// Teddy's engine from the iterator's first fill until the last rung is
    /// planned, searched with no count a match: the bytes go in `metered`,
    /// settled every [`PROBE`] bytes.
    engine: Option<&'m Planned>,
    metered: usize,
    #[cfg(test)]
    rule: Density,
    #[cfg(test)]
    trace: Trace,
}

/// What a [`ScanIter`] has done, for tests.
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Trace {
    /// Times Teddy handed to the walk.
    pub(crate) switches: usize,
    /// Walks that handed back having found no match.
    pub(crate) failed: usize,
    /// Matches the walk found.
    pub(crate) walked: usize,
}

impl<'m, 'h, const IDS: bool> ScanIter<'m, 'h, IDS> {
    const fn new(scan: &'m LiteralScan, hay: &'h [u8]) -> Self {
        Self {
            scan,
            hay,
            at: 0,
            last: usize::MAX,
            walker: None,
            count: 0,
            need: DENSITY.fill,
            dense: 0,
            seen: 0,
            engine: None,
            metered: 0,
            #[cfg(test)]
            rule: DENSITY,
            #[cfg(test)]
            trace: Trace {
                switches: 0,
                failed: 0,
                walked: 0,
            },
        }
    }

    /// `self` searching from `at`, which no match is before.
    pub(crate) const fn starting(mut self, at: usize) -> Self {
        self.at = at;
        self
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self, reason = "tests set the rule on the iterator")]
    const fn rule(&self) -> Density {
        DENSITY
    }

    #[cfg(test)]
    const fn rule(&self) -> Density {
        self.rule
    }

    /// Runs `f` on each match from here until it breaks: the one loop
    /// `next` and `fold` share.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "each caller's closure has to land in the loop, or a match costs a call"
    )]
    fn drive<B>(&mut self, acc: B, f: impl FnMut(B, Match) -> ControlFlow<B, B>) -> B {
        // Read here rather than kept per iterator, as setting up a scan of a short line costs as much as running it.
        match self.scan {
            LiteralScan::Whole(tuned) if tuned.dense() => {
                if tuned.settled() {
                    self.walking::<_, _, true>(&**tuned, acc, f)
                } else {
                    self.walking::<_, _, false>(&**tuned, acc, f)
                }
            }
            LiteralScan::Window(window) if window.teddy.dense() => {
                if window.teddy.settled() {
                    self.walking::<_, _, true>(&**window, acc, f)
                } else {
                    self.walking::<_, _, false>(&**window, acc, f)
                }
            }
            scan => self.plain(scan, acc, f),
        }
    }

    #[inline(always)]
    #[allow(clippy::inline_always, reason = "as for drive")]
    fn plain<B>(
        &mut self,
        scan: &LiteralScan,
        mut acc: B,
        mut f: impl FnMut(B, Match) -> ControlFlow<B, B>,
    ) -> B {
        let len = self.hay.len();
        loop {
            let Some(mut m) = scan.search::<IDS>(self.hay, self.at, len) else {
                return acc;
            };
            if m.is_empty() && self.last == m.end() {
                self.at = m.end() + 1;
                let Some(next) = scan.search::<IDS>(self.hay, self.at, len) else {
                    return acc;
                };
                m = next;
            }
            self.at = m.end();
            self.last = m.end();
            match f(acc, m) {
                ControlFlow::Continue(a) => acc = a,
                ControlFlow::Break(a) => return a,
            }
        }
    }

    /// [`Self::drive`] on Teddy and the walk, each handing to the other. A
    /// `SETTLED` drive counts nothing, and an unsettled one hands over to it
    /// at the fill that settles the scan.
    #[inline(always)]
    #[allow(clippy::inline_always, reason = "as for drive")]
    fn walking<S: Skip, B, const SETTLED: bool>(
        &mut self,
        s: &'m S,
        mut acc: B,
        mut f: impl FnMut(B, Match) -> ControlFlow<B, B>,
    ) -> B {
        let rule = self.rule();
        let (hay, len) = (self.hay, self.hay.len());
        loop {
            if let Some(w) = self.walker {
                match self.walk_on(w, acc, &mut f) {
                    ControlFlow::Continue(a) => acc = a,
                    ControlFlow::Break(a) => return a,
                }
            }
            let mut at = self.at;
            loop {
                let found = match self.engine {
                    _ if SETTLED => s.skip::<IDS>(hay, at, len),
                    None => s.skip::<IDS>(hay, at, len),
                    Some(engine) => {
                        let found = s.skip_on::<IDS>(engine, hay, at, len);
                        self.metered += found.map_or(len, |m| m.end()) - at;
                        if self.metered >= PROBE || found.is_none() {
                            std::hint::cold_path();
                            let bytes = std::mem::take(&mut self.metered);
                            self.engine = s.teddy().settle(bytes);
                        }
                        found
                    }
                };
                let Some(m) = found else {
                    self.at = len;
                    if !SETTLED {
                        Self::retire(s, len);
                    }
                    return acc;
                };
                let (gap, run) = (m.start() - at, m.end() - at);
                at = m.end();
                let mut settles = false;
                if gap >= rule.gap as usize {
                    self.count = 0;
                    match f(acc, m) {
                        ControlFlow::Continue(a) => acc = a,
                        ControlFlow::Break(a) => {
                            self.at = at;
                            return a;
                        }
                    }
                    continue;
                }
                std::hint::cold_path();
                if self.need != NEVER {
                    self.count = self
                        .count
                        .saturating_add(rule.gap - u32::try_from(gap).unwrap_or(0));
                    if !SETTLED {
                        self.dense += run as u64;
                    }
                }
                if self.count >= self.need {
                    self.count = 0;
                    let state = if SETTLED {
                        s.walks().get().map_or(State::Never, State::Built)
                    } else {
                        let bytes = std::mem::take(&mut self.metered);
                        self.engine = s.teddy().settle(bytes);
                        let done = std::mem::take(&mut self.dense);
                        self.seen += done;
                        let seen = self.seen;
                        let ahead = move || ((len - at) as u64).saturating_mul(seen) / at as u64;
                        let state = s.ready(done, ahead);
                        settles = self.engine.is_none() && !matches!(state, State::Wait);
                        if settles {
                            s.teddy().mark_settled();
                        }
                        state
                    };
                    match state {
                        State::Built(w) => {
                            (self.walker, self.count) = (Some(w), rule.trial);
                            #[cfg(test)]
                            {
                                self.trace.switches += 1;
                            }
                        }
                        State::Wait => {}
                        State::Never => self.need = NEVER,
                    }
                }
                self.at = at;
                match f(acc, m) {
                    ControlFlow::Continue(a) => acc = a,
                    ControlFlow::Break(a) => return a,
                }
                if !SETTLED && settles {
                    return self.walking::<S, B, true>(s, acc, f);
                }
                if self.walker.is_some() {
                    break;
                }
            }
        }
    }

    /// Counts the `len` bytes an unsettled scan searched to their end towards
    /// declining its walker, and marks the scan settled once that and its last
    /// rung are decided.
    #[cold]
    #[inline(never)]
    fn retire<S: Skip>(s: &S, len: usize) {
        let done = u64::try_from(len).unwrap_or(u64::MAX);
        if !matches!(s.decline(done), State::Wait) && s.teddy().planned() {
            s.teddy().mark_settled();
        }
    }

    /// The walk from `self.at` until it hands back to Teddy (`Continue`),
    /// `f` breaks, or the text ends. One call runs every match of a dense
    /// run, and a scan that never walks keeps the walk's registers out of
    /// its loop.
    #[inline(never)]
    fn walk_on<B>(
        &mut self,
        w: &Walker,
        mut acc: B,
        f: &mut impl FnMut(B, Match) -> ControlFlow<B, B>,
    ) -> ControlFlow<B, B> {
        let rule = self.rule();
        let (hay, len) = (self.hay, self.hay.len());
        let (mut at, mut deadline) = (self.at, self.count);
        loop {
            match w.walk::<IDS>(hay, at, len, deadline as usize) {
                Walk::Found(m) => {
                    at = m.end();
                    deadline = (deadline + rule.step).min(rule.quiet);
                    #[cfg(test)]
                    {
                        self.trace.walked += 1;
                    }
                    match f(acc, m) {
                        ControlFlow::Continue(a) => acc = a,
                        ControlFlow::Break(a) => {
                            (self.at, self.count) = (at, deadline);
                            return ControlFlow::Break(a);
                        }
                    }
                }
                Walk::Quiet(quiet) => {
                    if deadline == rule.trial {
                        self.need = self.need.saturating_mul(2);
                        #[cfg(test)]
                        {
                            self.trace.failed += 1;
                        }
                    }
                    (self.at, self.count, self.walker) = (quiet, 0, None);
                    return ControlFlow::Continue(acc);
                }
                Walk::Done => {
                    self.at = len;
                    return ControlFlow::Break(acc);
                }
            }
        }
    }

    /// [`Iterator::fold`] through a borrow.
    #[inline]
    pub(crate) fn fold_on<B>(&mut self, init: B, mut f: impl FnMut(B, Match) -> B) -> B {
        self.drive(init, |acc, m| ControlFlow::Continue(f(acc, m)))
    }

    /// Walks from here on, where the scan has a walker.
    #[cfg(test)]
    pub(crate) fn switch(&mut self) {
        self.walker = self.scan.walker();
        self.count = self.rule.trial;
    }

    /// Searches from `at` on with Teddy. `at` has to be a byte no match
    /// crosses and none starts before.
    #[cfg(test)]
    pub(crate) const fn hand_back(&mut self, at: usize) {
        self.at = at;
        self.walker = None;
        self.count = 0;
    }

    /// The iterator on `rule` in place of [`DENSITY`].
    #[cfg(test)]
    pub(crate) const fn with_rule(mut self, rule: Density) -> Self {
        self.rule = rule;
        self.need = rule.fill;
        self
    }

    #[cfg(test)]
    pub(crate) const fn trace(&self) -> Trace {
        self.trace
    }
}

impl Iterator for ScanIter<'_, '_> {
    type Item = Match;

    #[inline]
    fn next(&mut self) -> Option<Match> {
        self.drive(None, |_, m| ControlFlow::Break(Some(m)))
    }

    #[inline]
    fn fold<B, F: FnMut(B, Match) -> B>(mut self, init: B, f: F) -> B {
        self.fold_on(init, f)
    }
}

impl Iterator for ScanIter<'_, '_, false> {
    type Item = Span;

    #[inline]
    fn next(&mut self) -> Option<Span> {
        self.drive(None, |_, m| ControlFlow::Break(Some(m.span())))
    }

    #[inline]
    fn fold<B, F: FnMut(B, Span) -> B>(mut self, init: B, mut f: F) -> B {
        self.fold_on(init, |acc, m| f(acc, m.span()))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::strmatch::{StrMatcher, StrMatcherSet};
    use crate::sub::strmatch::shared_tests::corpus::{file_bytes, words};

    /// `n` words of a made-up web firewall log, as the strmatch bench takes them.
    fn firewall_words(n: usize) -> Vec<String> {
        let log = file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
        let got = words(&log, n);
        assert_eq!(got.len(), n);
        got
    }

    /// The buckets packed Teddy built, read from its `Debug`, by engine id.
    /// `None` where it built no Teddy.
    fn teddy_buckets_of(searcher: &packed::Searcher, n: usize) -> Option<Vec<usize>> {
        let dbg = format!("{searcher:?}");
        let mut rest = dbg.as_str();
        while let Some(at) = rest.find("buckets: [[") {
            let tail = &rest[at + "buckets: [".len()..];
            let end = tail.find("]]").map_or(tail.len(), |e| e + 1);
            let body = &tail[..end];
            rest = &tail[end..];
            if body.contains("[(") {
                continue;
            }
            let mut out = vec![usize::MAX; n];
            for (b, bucket) in body.split("], [").enumerate() {
                for id in bucket.split("PatternID(").skip(1) {
                    let id: usize = id.split(')').next()?.parse().ok()?;
                    out[id] = b;
                }
            }
            return Some(out);
        }
        None
    }

    /// aho-corasick buckets patterns as [`bucket_ids`] predicts, in the
    /// caller's order and in the planned one, so a crate bump that changes
    /// its rule fails here and not only in a bench.
    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn packed_teddy_buckets_as_the_plan_predicts() {
        for (n, prefer) in [
            (17, Prefer::First),
            (32, Prefer::First),
            (64, Prefer::First),
            (32, Prefer::Longest),
            (64, Prefer::Longest),
        ] {
            let words = firewall_words(n);
            let pats: Vec<&[u8]> = words.iter().map(String::as_bytes).collect();
            let mask = pats.iter().map(|p| p.len().min(4)).min().unwrap();
            let kind = match prefer {
                Prefer::First => packed::MatchKind::LeftmostFirst,
                Prefer::Longest => packed::MatchKind::LeftmostLongest,
            };
            let planned = teddy_order(&pats, prefer, 2).expect("a plan");
            for order in [(0..n).collect::<Vec<usize>>(), planned] {
                let searcher = packed::Config::new()
                    .match_kind(kind)
                    .builder()
                    .extend(order.iter().map(|&i| pats[i]))
                    .build()
                    .unwrap();
                let built = teddy_buckets_of(&searcher, n).unwrap();
                let want = bucket_ids(&pats, &order, mask, teddy_buckets(n), prefer);
                assert_eq!(built, want, "{n} words, {prefer:?}");
            }
        }
    }

    /// Words from a small alphabet, so many start one another and many share
    /// low nybbles (`a` and `q`, `1` and `A`).
    fn word() -> impl Strategy<Value = String> {
        "[aqbr1A]{1,6}"
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        /// A literal set finds what the regex crate finds, matched as written
        /// and with ASCII case folded, whatever order its Teddy is fed in.
        #[test]
        fn planned_literal_sets_agree_with_the_regex_crate(
            words in prop::collection::vec(word(), 2..48),
            picks in prop::collection::vec((0..48usize, prop::sample::select(vec!["", " ", "q", "A1"])), 0..40),
            fold in any::<bool>(),
        ) {
            let mut hay: Vec<u8> = Vec::new();
            for (i, filler) in picks {
                hay.extend_from_slice(words[i % words.len()].as_bytes());
                hay.extend_from_slice(filler.as_bytes());
            }
            let set = words.join("|");
            for pattern in [set.clone(), format!("({set})=1")] {
                let re = regex::bytes::RegexBuilder::new(&pattern)
                    .case_insensitive(fold)
                    .unicode(false)
                    .build()
                    .unwrap();
                let want: Vec<(usize, usize)> =
                    re.find_iter(&hay).map(|g| (g.start(), g.end())).collect();
                let m = StrMatcher::builder()
                    .ascii_case_insensitive(fold)
                    .build(&pattern)
                    .unwrap();
                let got: Vec<(usize, usize)> = m.find_iter(&hay).map(|g| (g.start, g.end)).collect();
                prop_assert_eq!(&got, &want, "{}", pattern);
            }
        }

        /// A merged set reports each match's own pattern, as an automaton
        /// built in the caller's order does.
        #[test]
        fn planned_merged_sets_keep_their_pattern_indices(
            words in prop::collection::vec(word(), 2..48),
            picks in prop::collection::vec((0..48usize, prop::sample::select(vec!["", " ", "q"])), 0..40),
        ) {
            let mut hay: Vec<u8> = Vec::new();
            for (i, filler) in picks {
                hay.extend_from_slice(words[i % words.len()].as_bytes());
                hay.extend_from_slice(filler.as_bytes());
            }
            let reference = AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&words)
                .unwrap();
            let want: Vec<(usize, usize, usize)> = reference
                .find_iter(&hay)
                .map(|m| (m.start(), m.end(), m.pattern().as_usize()))
                .collect();
            for rung in 0..=RUNGS.len() {
                let set = StrMatcherSet::new(&words).unwrap();
                if let Some(merged) = &set.merged {
                    merged.scan.force_rungs(rung);
                }
                let got: Vec<(usize, usize, usize)> =
                    set.find_iter(&hay).map(|m| (m.start, m.end, m.index)).collect();
                prop_assert_eq!(&got, &want, "rung {}", rung);
            }
        }

        /// Teddy in the caller's order and at each rung finds what the
        /// regex crate finds, with the pattern ids aho-corasick reports,
        /// leftmost-first with and without ASCII case and leftmost-longest.
        #[test]
        fn every_rung_agrees_with_the_references(
            words in prop::collection::vec(word(), 2..48),
            picks in prop::collection::vec((0..48usize, prop::sample::select(vec!["", " ", "q", "A1"])), 0..40),
            fold in any::<bool>(),
        ) {
            let mut hay: Vec<u8> = Vec::new();
            for (i, filler) in picks {
                hay.extend_from_slice(words[i % words.len()].as_bytes());
                hay.extend_from_slice(filler.as_bytes());
            }
            for (kind, msg) in engines_agree(&words, fold, &hay) {
                prop_assert!(kind, "{}", msg);
            }
        }

        /// A match lies wholly inside the span searched, and is the one
        /// aho-corasick finds there, at every rung.
        #[test]
        fn every_rung_keeps_inside_its_span(
            words in prop::collection::vec(word(), 2..12),
            picks in prop::collection::vec((0..12usize, prop::sample::select(vec!["", " ", "q"])), 0..8),
        ) {
            let mut hay: Vec<u8> = Vec::new();
            for (i, filler) in picks {
                hay.extend_from_slice(words[i % words.len()].as_bytes());
                hay.extend_from_slice(filler.as_bytes());
            }
            let Some(scan) = LiteralScan::new(&words, false) else { return Ok(()) };
            let ac = AhoCorasick::builder().match_kind(MatchKind::LeftmostFirst).build(&words).unwrap();
            for rung in 0..=RUNGS.len() {
                scan.force_rungs(rung);
                for from in 0..=hay.len() {
                    for to in from..=hay.len() {
                        let got = scan.find_in(&hay, from, to).map(|m| (m.start(), m.end()));
                        let want = ac.find(Input::new(&hay).span(from..to)).map(|m| (m.start(), m.end()));
                        prop_assert_eq!(got, want, "rung {} {}..{}", rung, from, to);
                    }
                }
            }
        }
    }

    /// Each engine's matches against the references on `hay`, as a pass flag
    /// and a message: Teddy cold and at each rung, leftmost-first under
    /// `fold`, and leftmost-longest as a merged set builds it.
    fn engines_agree(words: &[String], fold: bool, hay: &[u8]) -> Vec<(bool, String)> {
        let spans = |it: &mut dyn Iterator<Item = Match>| -> Vec<(usize, usize, usize)> {
            it.map(|m| (m.start(), m.end(), m.pattern().as_usize()))
                .collect()
        };
        let re = regex::bytes::RegexBuilder::new(
            &words
                .iter()
                .map(|w| regex::escape(w))
                .collect::<Vec<_>>()
                .join("|"),
        )
        .case_insensitive(fold)
        .unicode(false)
        .build()
        .unwrap();
        let first: Vec<(usize, usize)> = re.find_iter(hay).map(|g| (g.start(), g.end())).collect();
        let first_ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .ascii_case_insensitive(fold)
            .build(words)
            .unwrap();
        let first_ids = spans(&mut first_ac.find_iter(hay));
        let longest_ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(words)
            .unwrap();
        let longest_ids = spans(&mut longest_ac.find_iter(hay));
        let mut out = Vec::new();
        for rung in 0..=RUNGS.len() {
            if let Some(scan) = LiteralScan::new(words, fold) {
                scan.force_rungs(rung);
                let got = spans(&mut scan.find_iter(hay));
                let at: Vec<(usize, usize)> = got.iter().map(|&(s, e, _)| (s, e)).collect();
                out.push((
                    at == first,
                    format!("first rung {rung} fold {fold}: {at:?} vs {first:?}"),
                ));
                let bare: Vec<(usize, usize)> = scan.spans(hay).map(|s| (s.start, s.end)).collect();
                out.push((
                    bare == first,
                    format!("spans rung {rung} fold {fold}: {bare:?} vs {first:?}"),
                ));
                if matches!(scan, LiteralScan::Whole(_) | LiteralScan::Window(_)) {
                    out.push((
                        got == first_ids,
                        format!("first ids rung {rung} fold {fold}: {got:?} vs {first_ids:?}"),
                    ));
                }
            }
            if !fold {
                let scan = LiteralScan::longest(words, false).unwrap();
                scan.force_rungs(rung);
                let got = spans(&mut scan.find_iter(hay));
                out.push((
                    got == longest_ids,
                    format!("longest rung {rung}: {got:?} vs {longest_ids:?}"),
                ));
            }
        }
        out
    }

    /// The first 4 KiB of a corpus file, cut at a line end.
    fn head(source: &str, path: &str) -> Vec<u8> {
        let log = file_bytes(source, path);
        let end = log[..log.len().min(4096)]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(log.len(), |i| i + 1);
        log[..end].to_vec()
    }

    /// The sshd, nginx and made-up firewall heads, searched for words of each.
    fn corpus_heads() -> Vec<(Vec<String>, Vec<u8>)> {
        let mut out = Vec::new();
        for (source, path) in [
            ("own-syslog", "3164/sshd.log"),
            ("own-nginx", "access.log"),
            ("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log"),
        ] {
            let log = file_bytes(source, path);
            for n in [6, 17, 32, 64] {
                let w = words(&log, n);
                for (_, h) in [
                    ("sshd", head("own-syslog", "3164/sshd.log")),
                    ("own", head(source, path)),
                ] {
                    out.push((w.clone(), h));
                }
            }
        }
        out
    }

    /// [`every_rung_agrees_with_the_references`] on the corpus heads.
    #[test]
    fn every_rung_agrees_on_the_corpus_heads() {
        for (words, hay) in corpus_heads() {
            for fold in [false, true] {
                for (ok, msg) in engines_agree(&words, fold, &hay) {
                    assert!(ok, "{} words: {msg}", words.len());
                }
            }
        }
    }

    /// 8 threads search one matcher past both rungs' byte counts and each
    /// finds the regex crate's matches on every pass, cold, mid-plan and
    /// planned.
    #[test]
    fn threads_search_one_matcher_across_the_rungs() {
        let log = file_bytes("own-syslog", "3164/sshd.log");
        let pattern = words(&log, 32).join("|");
        let re = regex::bytes::Regex::new(&pattern).unwrap();
        let want: Vec<(usize, usize)> = re.find_iter(&log).map(|g| (g.start(), g.end())).collect();
        assert_ne!(want, []);
        let m = StrMatcher::new(&pattern).unwrap();
        // The last rung waits twice its 64-word bytes on 32 words.
        let passes = RUNGS[RUNGS.len() - 1].after * 2 / log.len() / 8 + 2;
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..passes {
                        let got: Vec<(usize, usize)> =
                            m.find_iter(&log).map(|g| (g.start, g.end)).collect();
                        assert_eq!(got, want);
                    }
                });
            }
        });
        // Walked bytes don't count toward a rung, so these passes stay on Teddy.
        let scan = LiteralScan::new(&words(&log, 32), false).unwrap();
        let teddy = Density {
            fill: u32::MAX,
            ..DENSITY
        };
        assert_eq!(scan.rungs_planned(), Some(0));
        for _ in 0..passes * 8 {
            assert_eq!(scan.find_iter(&log).with_rule(teddy).count(), want.len());
        }
        assert_eq!(scan.rungs_planned(), Some(RUNGS.len()));
    }

    /// A set of 8 or fewer starts planned, a bucket a pattern, and counts
    /// no bytes.
    #[test]
    fn small_sets_start_planned() {
        let scan = LiteralScan::new(&["alpha", "bravo", "charlie"], false).unwrap();
        assert_eq!(scan.rungs_planned(), Some(RUNGS.len()));
        let scan = LiteralScan::new(&firewall_words(17), false).unwrap();
        assert_eq!(scan.rungs_planned(), Some(0));
    }

    /// A search asked to cover the last rung's `after` plans it before it
    /// starts, unless the span's match lies in its first [`PROBE`] bytes. A
    /// match crossing their end still comes from the whole span.
    #[test]
    fn one_long_search_plans_first_unless_it_hits_early() {
        let log = file_bytes("own-syslog", "3164/sshd.log");
        let sshd = words(&log, 32);
        let alternation: Vec<String> = sshd.iter().map(|w| regex::escape(w)).collect();
        let re = regex::bytes::Regex::new(&alternation.join("|")).unwrap();
        let repeated = log.repeat(RUNGS[RUNGS.len() - 1].after / log.len() + 1);
        let first = re.find(&log).unwrap();
        let mut crossing = vec![b' '; PROBE + 1 - first.end()];
        crossing.extend_from_slice(&repeated);
        for (hay, planned) in [(&repeated, 0), (&crossing, 1)] {
            let scan = LiteralScan::new(&sshd, false).unwrap();
            let want = re.find(hay).map(|g| (g.start(), g.end()));
            let got = scan
                .find_in(hay, 0, hay.len())
                .map(|m| (m.start(), m.end()));
            assert_eq!(got, want);
            assert_eq!(scan.rungs_planned(), Some(planned));
        }
    }

    /// The Exact fallback plans for Teddy only where packed Teddy builds.
    #[test]
    fn teddy_runs_where_packed_builds() {
        let built = packed::Config::new()
            .builder()
            .extend(firewall_words(17))
            .build();
        assert_eq!(teddy_runs(), built.is_some());
    }

    /// Past Teddy's 64 patterns the scan keeps every literal, and finds the
    /// spans the scan of the undominated ones finds, on the noncontiguous NFA
    /// and on the automaton it buys, over firewall words mixed with their
    /// 3-byte heads, every other head upper case. A set whose undominated
    /// literals fit Teddy drops the rest and leaves the NFA.
    #[test]
    fn a_dominated_literal_is_never_reported_past_teddy() {
        let mut literals: Vec<Vec<u8>> = Vec::new();
        for (i, w) in firewall_words(80).into_iter().enumerate() {
            let head = &w.as_bytes()[..w.len().min(3)];
            literals.push(if i % 2 == 0 {
                head.to_vec()
            } else {
                head.to_ascii_uppercase()
            });
            literals.push(w.into_bytes());
        }
        literals.rotate_left(7);
        let hay = file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
        let spans = |scan: &LiteralScan| -> Vec<(usize, usize)> {
            scan.find_iter(&hay).map(|m| (m.start(), m.end())).collect()
        };
        for fold in [false, true] {
            let kept = pairwise(&literals, fold);
            assert!(kept.len() < literals.len());
            assert_eq!(sorted_walk(&literals, fold), kept, "fold {fold}");
            let want = spans(&LiteralScan::new(&kept, fold).unwrap());
            assert_ne!(want, [], "fold {fold}");
            let scan = LiteralScan::new(&literals, fold).unwrap();
            let LiteralScan::Nfa(nfa) = &scan else {
                panic!("fold {fold}: {:?}", scan.automaton_kind());
            };
            assert_eq!(spans(&scan), want, "fold {fold}, noncontiguous");
            nfa.settle(usize::MAX);
            assert_ne!(
                scan.automaton_kind(),
                Some(AhoCorasickKind::NoncontiguousNFA)
            );
            assert_eq!(spans(&scan), want, "fold {fold}, bought");
        }
        let mut plurals = firewall_words(48);
        plurals.extend(firewall_words(32).iter().map(|w| format!("{w}s")));
        let kept = undominated(&plurals, false);
        assert!(kept.len() <= TEDDY_PATTERNS, "{} kept", kept.len());
        assert!(!matches!(
            LiteralScan::new(&kept, false),
            Some(LiteralScan::Nfa(_)) | None
        ));
    }

    /// A dense scan over text it never matches declines its walker and
    /// settles once its last rung is planned, then still finds nothing.
    #[test]
    fn a_scan_with_no_matches_settles() {
        let words = firewall_words(17);
        let scan = LiteralScan::new(&words, false).unwrap();
        let LiteralScan::Whole(tuned) = &scan else {
            assert!(!teddy_runs());
            return;
        };
        let hay = vec![b'#'; 64 * 1024];
        let mut passes = 0;
        while !tuned.settled() {
            assert_eq!(scan.find_iter(&hay).count(), 0);
            passes += 1;
            assert!(passes < 100, "not settled after {passes} passes");
        }
        assert!(tuned.planned());
        assert!(tuned.walks.settled() && tuned.walks.get().is_none());
        assert_eq!(scan.find_iter(&hay).count(), 0);
    }

    /// A set past Teddy's patterns stays on the noncontiguous NFA until the
    /// bytes searched repay the build, then buys a DFA, or a contiguous NFA
    /// where the DFA would pass [`DFA_BYTES`].
    #[test]
    fn a_long_set_buys_its_automaton_once_it_pays() {
        let hay = file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
        // The last word is every byte past ASCII, so a row of the DFA is 1 KiB.
        let wide = Vec::from_iter(0x80..=0xFF);
        for (n, wides, bought) in [
            (80, 0, AhoCorasickKind::DFA),
            (109, 0, AhoCorasickKind::DFA),
            (109, DFA_BYTES / 1024 / 128, AhoCorasickKind::ContiguousNFA),
        ] {
            let mut words: Vec<Vec<u8>> = firewall_words(n).into_iter().map(Vec::from).collect();
            words.push(wide.repeat(wides));
            words[n].push(b'z');
            let scan = LiteralScan::new(&words, false).unwrap();
            if let LiteralScan::Nfa(set) = &scan {
                assert_eq!(
                    set.dfa,
                    bought == AhoCorasickKind::DFA,
                    "{n}: built to be dropped"
                );
            }
            assert_eq!(
                scan.automaton_kind(),
                Some(AhoCorasickKind::NoncontiguousNFA),
                "{n}"
            );
            let want = scan.find_iter(&hay).count();
            let mut passes = 0;
            while scan.automaton_kind() == Some(AhoCorasickKind::NoncontiguousNFA) {
                assert_eq!(scan.find_iter(&hay).count(), want, "{n}");
                passes += 1;
                assert!(passes < 10_000, "{n}: not bought");
            }
            assert!(passes > 1, "{n}: bought on the first pass");
            assert_eq!(scan.automaton_kind(), Some(bought), "{n}");
            assert_eq!(scan.find_iter(&hay).count(), want, "{n}");
        }
    }

    /// A set past Teddy's 64 patterns keeps the caller's order, and a merged
    /// set of it still reports each match's own pattern.
    #[test]
    fn sets_past_teddy_keep_their_order() {
        let words = firewall_words(80);
        assert_eq!(teddy_order(&words, Prefer::First, 2), None);
        assert_eq!(teddy_order(&words, Prefer::Longest, 2), None);
        let hay = file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
        let reference = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&words)
            .unwrap();
        let want: Vec<(usize, usize, usize)> = reference
            .find_iter(&hay)
            .map(|m| (m.start(), m.end(), m.pattern().as_usize()))
            .collect();
        let set = StrMatcherSet::new(&words).unwrap();
        let got: Vec<(usize, usize, usize)> = set
            .find_iter(&hay)
            .map(|m| (m.start, m.end, m.index))
            .collect();
        assert_ne!(want, []);
        assert_eq!(got, want);
    }
}
