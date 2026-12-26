// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/needs.rs
// Purpose:   The bytes every match of a pattern holds, tested before an engine runs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The literals every match of one pattern holds, in the pattern's order, the
//! bytes it ends with, and the first and last bytes a list of anchored patterns
//! admits. A line that lacks them can't match on any tier.
//!
//! The chain costs a line that holds every literal more than the DFA's own no
//! on a stream it never rejects, so a score switches it off while it isn't
//! turning lines away, and one line in [`PROBE_EVERY`] of the pattern's own
//! runs it anyway.

use std::cmp::Reverse;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use memchr::memmem;
use regex_syntax::hir::{Hir, HirKind, Look};

#[cfg(test)]
use super::ondemand::AT_ONCE;
use super::ondemand::OnDemand;
use super::parser::{SCORE_HIT, SCORE_MAX};
use super::tables::Tables;
use crate::sub::core::rare::{Case, rarest};
use crate::sub::kernel::kernel::payback::Terms;

/// While the chain is off, one line in this many runs it, so it comes back on
/// once it rejects again.
const PROBE_EVERY: u32 = 32;

/// What a table's refusal earns, in bytes of walk: about what the engine it
/// spares costs.
const TABLE_SAVES: i32 = 12;

/// What a line the tables refuse spares the engines, in instructions: a JSON
/// line against `^%{TIMESTAMP_ISO8601}` takes 461 on the regex and 180 on the
/// table.
const TABLE_SAVING: u32 = 280;

/// What the lines that ask must owe before the tables are built: 40 lines.
/// The parse, the two NFAs and the first rows cost 0.6M to 3M instructions, which
/// a short job over lines the tables can't refuse never repays, and the first
/// try runs 32 lines before the tables are asked. The wait stays short because
/// the lines that wait run the regex, and about 60 of them buy its DFA, which a
/// table then leaves idle.
const TABLES: Terms = Terms {
    cost: 40 * 280,
    saving: TABLE_SAVING,
};

/// Set in [`Needs::pivot`] while the literal that last turned a line away is
/// tried alone, ahead of the chain.
const ALONE: u32 = 1 << 31;

/// One literal a match holds.
enum Lit {
    One(u8),
    Many(Box<memmem::Finder<'static>>, usize),
}

impl Lit {
    fn new(bytes: &[u8]) -> Self {
        match bytes {
            [b] => Self::One(*b),
            _ => Self::Many(
                Box::new(memmem::Finder::new(bytes).into_owned()),
                bytes.len(),
            ),
        }
    }

    /// The literal's bytes.
    fn bytes(&self) -> &[u8] {
        match self {
            Self::One(b) => std::slice::from_ref(b),
            Self::Many(finder, _) => finder.needle(),
        }
    }

    /// Where the literal starts in `h`, and how long it is.
    #[inline]
    fn find(&self, h: &[u8]) -> Option<(usize, usize)> {
        match self {
            Self::One(b) => memchr::memchr(*b, h).map(|at| (at, 1)),
            Self::Many(finder, len) => finder.find(h).map(|at| (at, *len)),
        }
    }
}

/// How one test has been doing on the stream, from `-SCORE_MAX` to
/// `SCORE_MAX`: up when it turned a line away, down when it didn't. Off
/// at zero, and then one line in [`PROBE_EVERY`] of the pattern's own runs it
/// anyway so it comes back on once it rejects again.
pub(super) struct Score {
    paying: AtomicI32,
    /// Lines seen while off, to find the probe line.
    off_lines: AtomicU32,
}

impl Score {
    pub(super) const fn new() -> Self {
        Self {
            paying: AtomicI32::new(SCORE_MAX),
            off_lines: AtomicU32::new(0),
        }
    }

    /// The score when this line runs the test: while it pays, and on one
    /// probe line in [`PROBE_EVERY`] after.
    pub(super) fn due(&self) -> Option<i32> {
        let now = self.paying.load(Ordering::Relaxed);
        if now > 0 {
            return Some(now);
        }
        let seen = self
            .off_lines
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        seen.is_multiple_of(PROBE_EVERY).then_some(now)
    }

    /// Score a line the test ran on from `now`: a reject earns `gain`, and a
    /// line it didn't turn away costs `cost`.
    pub(super) fn record(&self, now: i32, rejected: bool) {
        self.score(now, rejected, SCORE_HIT, 1);
    }

    /// [`Score::record`] with the gain and the cost given.
    fn score(&self, now: i32, rejected: bool, gain: i32, cost: i32) {
        // `now` says only whether this line was a probe. The result applies
        // to the value as it stands, and retries until it lands, so a probe
        // that rejects turns the test back on whatever moved it meanwhile.
        let probe = now <= 0;
        let _ = self
            .paying
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                let next = match (rejected, probe) {
                    (true, true) => SCORE_MAX,
                    (true, false) => (cur + gain - cost).clamp(-SCORE_MAX, SCORE_MAX),
                    (false, _) => (cur - cost).max(-SCORE_MAX),
                };
                (next != cur).then_some(next)
            });
    }

    /// Move the score to `to`, as another thread's line would, for a test.
    #[cfg(test)]
    fn set(&self, to: i32) {
        self.paying.store(to, Ordering::Relaxed);
    }

    /// The score, for a test.
    #[cfg(test)]
    fn value(&self) -> i32 {
        self.paying.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn off(&self) -> bool {
        self.paying.load(Ordering::Relaxed) <= 0
    }
}

/// Bytes every match of a parser's patterns holds.
pub(super) struct Needs {
    /// What a match ends with, when the pattern ends `literal$`.
    suffix: Option<Box<[u8]>>,
    /// Every required literal, in the pattern's order.
    chain: Box<[Lit]>,
    /// Whether each chain literal holds a rare byte.
    has_rare: Box<[bool]>,
    /// The place in the chain of the literal with the rarest byte, tried
    /// first: `None` when the chain has one literal or every byte is common.
    rare: Option<u32>,
    /// How the rare literal's own find has been doing, so a stream whose
    /// lines hold it stops paying for it.
    rare_score: Score,
    chain_score: Score,
    /// The place in the chain of the literal that last turned a line away
    /// (`!ALONE` before any has), and [`ALONE`] while a line may be turned
    /// away by that literal alone.
    pivot: AtomicU32,
    /// The finds of the lone pivot literal, for a test.
    #[cfg(test)]
    lone_finds: AtomicU32,
    /// Every literal find, for a test.
    #[cfg(test)]
    finds: AtomicU32,
    /// The parser's own regex text, when every pattern is anchored at an end
    /// the tables may read and the list is small enough to parse for them.
    anchored: Option<Arc<[String]>>,
    /// The tables of `anchored`, built once the lines that ask have repaid them.
    tables: OnDemand<Tables>,
    table_score: Score,
}

impl Needs {
    /// The needs of the pattern `regex`, or `None` when it has no suffix and no
    /// literal of two bytes or more.
    #[cfg(test)]
    pub(super) fn new(regex: &str) -> Option<Self> {
        let hir = regex_syntax::parse(regex).ok();
        Self::of(&[regex], &[hir.as_ref()], None)
    }

    /// The needs of the pattern list `regexes`, `hirs` each one parsed, `None`
    /// where it doesn't parse. A lone pattern has literals and a suffix. Given
    /// the parser's `source` text of the same list, patterns that all start `^`
    /// or end `$` have tables, built once enough lines have asked. `None` when
    /// there's nothing.
    pub(super) fn of(
        regexes: &[&str],
        hirs: &[Option<&Hir>],
        source: Option<&Arc<[String]>>,
    ) -> Option<Self> {
        let (mut suffix, mut chain): (Option<Box<[u8]>>, Box<[Lit]>) = (None, Box::default());
        if let [hir] = hirs {
            let hir = (*hir)?;
            let mut literals = Vec::new();
            required(hir, &mut literals);
            suffix = self::suffix(hir);
            if literals.iter().any(|l| l.len() >= 2) {
                chain = literals.iter().map(|l| Lit::new(l)).collect();
            }
        }
        // A cheap read of the text, so a long list pays no parse here.
        let ends =
            regexes.iter().all(|r| r.starts_with('^')) || regexes.iter().all(|r| r.ends_with('$'));
        let anchored = source
            .filter(|_| ends && Tables::small_enough(regexes))
            .cloned();
        if suffix.is_none() && chain.is_empty() && anchored.is_none() {
            return None;
        }
        // A chain literal is found byte for byte, so its letters rank as written.
        let ranks: Vec<Option<u8>> = chain
            .iter()
            .map(|lit| rarest(lit.bytes(), Case::Exact).map(|(_, rank)| rank))
            .collect();
        // The lowest rank wins, then the longer literal, then the earlier.
        let rare = chain
            .iter()
            .zip(&ranks)
            .enumerate()
            .filter_map(|(place, (lit, rank))| Some(((*rank)?, Reverse(lit.bytes().len()), place)))
            .min()
            .filter(|_| chain.len() > 1)
            .and_then(|(.., place)| u32::try_from(place).ok());
        Some(Self {
            suffix,
            chain,
            has_rare: ranks.iter().map(Option::is_some).collect(),
            rare,
            rare_score: Score::new(),
            chain_score: Score::new(),
            pivot: AtomicU32::new(!ALONE),
            #[cfg(test)]
            lone_finds: AtomicU32::new(0),
            #[cfg(test)]
            finds: AtomicU32::new(0),
            anchored,
            tables: OnDemand::new(),
            table_score: Score::new(),
        })
    }

    /// Set the lines to let pass and count them down from threads, for a test.
    #[cfg(test)]
    pub(super) fn count_down_from(&self, lines: u32, threads: usize) -> (u32, u32) {
        self.tables.count_down_from(lines, threads)
    }

    /// The tables once built, by the line whose ask brings what the lines
    /// that asked owe to [`TABLES`]. A line that gets `None` takes the
    /// parser's engines.
    fn ready(&self) -> Option<&Tables> {
        self.ready_on(TABLES)
    }

    /// [`Needs::ready`] on the `terms` given.
    fn ready_on(&self, terms: Terms) -> Option<&Tables> {
        self.tables.get_or_build(terms, || {
            let regexes: Vec<&str> = self
                .anchored
                .iter()
                .flat_map(|source| source.iter().map(String::as_str))
                .collect();
            Tables::build(&regexes)
        })
    }

    /// Whether the first or last bytes of `h` rule out every pattern. The
    /// tables are built after the first 40 lines that ask, so a stream that
    /// never asks, or a short one, pays nothing for them.
    #[inline]
    pub(super) fn refuses(&self, h: &[u8]) -> bool {
        self.anchored.is_some() && self.tables_refuse(h)
    }

    /// [`Needs::refuses`] for a parser whose patterns the tables may read.
    fn tables_refuse(&self, h: &[u8]) -> bool {
        let Some(tables) = self.ready() else {
            return false;
        };
        self.table_score.due().is_some_and(|now| {
            let (refused, walked) = tables.refuses(h);
            // The engine reads what a refusal walked too, so only a line let through cost the walk.
            let cost = if refused {
                0
            } else {
                i32::try_from(walked).unwrap_or(0)
            };
            self.table_score.score(now, refused, TABLE_SAVES, cost);
            refused
        })
    }

    /// Whether the tables are switched off, for a test.
    #[cfg(test)]
    pub(super) fn tables_off(&self) -> bool {
        self.table_score.off()
    }

    /// Whether the tables have been built, for a test.
    #[cfg(test)]
    pub(super) fn tables_built(&self) -> bool {
        self.tables.built()
    }

    /// The regex text the tables are built from, for a test.
    #[cfg(test)]
    pub(super) fn source(&self) -> Option<&[String]> {
        self.anchored.as_deref()
    }

    /// Pretend another thread is building the tables, for a test.
    #[cfg(test)]
    pub(super) fn pretend_building(&self) {
        self.tables.pretend_building();
    }

    /// The tables, built now, for a test.
    #[cfg(test)]
    pub(super) fn tables(&self) -> Option<&Tables> {
        self.anchored.as_ref()?;
        self.ready_on(AT_ONCE)
    }

    /// Whether `h` holds every literal in order and ends as a match does.
    /// Scores nothing, so the lines before `h` change nothing.
    pub(super) fn holds(&self, h: &[u8]) -> bool {
        self.suffix.as_ref().is_none_or(|s| h.ends_with(s)) && self.chain_holds(h)
    }

    /// Whether no match is possible in `h`. The chain runs while it has been
    /// turning lines away, and for one probe line in [`PROBE_EVERY`] after.
    pub(super) fn rejects(&self, h: &[u8]) -> bool {
        if self.suffix.as_ref().is_some_and(|s| !h.ends_with(s)) {
            return true;
        }
        if self.chain.is_empty() {
            return false;
        }
        let Some(now) = self.chain_score.due() else {
            return false;
        };
        let mut hint = self.pivot.load(Ordering::Relaxed);
        let place = (hint & !ALONE) as usize;
        // The rarest literal is the likeliest to be missing anywhere in the
        // line, so one find of it goes first, while it turns lines away,
        // unless the pivot is that find.
        if let Some(rare) = self.rare
            && hint != rare | ALONE
            && let Some(lit) = self.chain.get(rare as usize)
            && let Some(due) = self.rare_score.due()
        {
            let absent = self.find(lit, h).is_none();
            self.rare_score.record(due, absent);
            if absent {
                self.chain_score.record(now, true);
                self.settle(rare as usize, place, hint);
                return true;
            }
        }
        // The literal that turned the last line away is the likeliest to
        // turn this one away, and one find on its own decides it.
        if hint & ALONE != 0
            && let Some(lit) = self.chain.get(place)
        {
            #[cfg(test)]
            self.lone_finds.fetch_add(1, Ordering::Relaxed);
            if self.find(lit, h).is_none() {
                self.chain_score.record(now, true);
                return true;
            }
            hint &= !ALONE;
            self.pivot.store(hint, Ordering::Relaxed);
        }
        let Err(failed) = self.walk(h) else {
            self.chain_score.record(now, false);
            return false;
        };
        self.chain_score.record(now, true);
        self.settle(failed, place, hint);
        true
    }

    /// Point the pivot at `failed`, the literal that just turned a line
    /// away, from `hint` at `place`. It goes alone on a move to a literal
    /// with a rare byte: one find of a common byte, a space say, almost
    /// always hits.
    fn settle(&self, failed: usize, place: usize, hint: u32) {
        let flag = if failed == place {
            hint & ALONE
        } else if self.has_rare.get(failed).copied().unwrap_or(false) {
            ALONE
        } else {
            0
        };
        let next = u32::try_from(failed).unwrap_or(0) | flag;
        if next != hint {
            self.pivot.store(next, Ordering::Relaxed);
        }
    }

    /// [`Lit::find`], counted for a test.
    #[inline]
    #[cfg_attr(not(test), expect(clippy::unused_self, reason = "only a test counts"))]
    fn find(&self, lit: &Lit, h: &[u8]) -> Option<(usize, usize)> {
        #[cfg(test)]
        self.finds.fetch_add(1, Ordering::Relaxed);
        lit.find(h)
    }

    /// Seed the pivot, for a test.
    #[cfg(test)]
    pub(super) fn seed_pivot(&self, place: usize) {
        self.pivot
            .store(u32::try_from(place).unwrap_or(0) | ALONE, Ordering::Relaxed);
    }

    /// The finds of the lone pivot literal so far, for a test.
    #[cfg(test)]
    pub(super) fn lone_finds(&self) -> u32 {
        self.lone_finds.load(Ordering::Relaxed)
    }

    /// Every literal find so far, for a test.
    #[cfg(test)]
    pub(super) fn finds(&self) -> u32 {
        self.finds.load(Ordering::Relaxed)
    }

    /// How many literals the chain has, for a test.
    #[cfg(test)]
    pub(super) fn chain_len(&self) -> usize {
        self.chain.len()
    }

    /// Whether the chain is switched off, for a test.
    #[cfg(test)]
    pub(super) fn off(&self) -> bool {
        self.chain_score.off()
    }

    /// Each literal is found at or after the end of the one before it, or
    /// the place of the first that isn't.
    fn walk(&self, h: &[u8]) -> Result<(), usize> {
        let mut at = 0;
        for (place, lit) in self.chain.iter().enumerate() {
            let Some((start, len)) = self.find(lit, &h[at..]) else {
                return Err(place);
            };
            at += start + len;
        }
        Ok(())
    }

    /// Whether every literal is found in order.
    fn chain_holds(&self, h: &[u8]) -> bool {
        self.walk(h).is_ok()
    }
}

/// The literals every match holds, in order: those of the top-level sequence,
/// through groups and repeats of one or more. A literal under `(?i)` is a class
/// in the HIR and is left out.
fn required(hir: &Hir, out: &mut Vec<Vec<u8>>) {
    match hir.kind() {
        HirKind::Literal(l) => out.push(l.0.to_vec()),
        HirKind::Concat(subs) => {
            for sub in subs {
                required(sub, out);
            }
        }
        HirKind::Capture(c) => required(&c.sub, out),
        HirKind::Repetition(r) if r.min >= 1 => required(&r.sub, out),
        _ => {}
    }
}

/// What a match ends with, when the pattern ends `literal$` and `$` is the end
/// of the input.
fn suffix(hir: &Hir) -> Option<Box<[u8]>> {
    let HirKind::Concat(subs) = hir.kind() else {
        return None;
    };
    match subs.as_slice() {
        [.., last, end] if matches!(end.kind(), HirKind::Look(Look::End)) => {
            let HirKind::Literal(l) = last.kind() else {
                return None;
            };
            Some(l.0.clone())
        }
        _ => None,
    }
}

#[cfg(test)]
mod score_tests {
    use super::*;

    /// A probe that turns a test away turns it back on whatever another line
    /// moved the score to between the probe's read and its update, from 16
    /// threads, and a shared score stays inside its bounds.
    #[test]
    fn a_rejecting_probe_restores_the_score_whatever_moved_it() {
        let shared = Score::new();
        std::thread::scope(|scope| {
            for t in 0..16_i32 {
                let shared = &shared;
                scope.spawn(move || {
                    let own = Score::new();
                    for step in 0..200_i32 {
                        let between = (t * 7 + step) % (2 * SCORE_MAX + 1) - SCORE_MAX;
                        own.set(0);
                        let now = own.due().unwrap_or(0);
                        own.set(between);
                        own.record(now, true);
                        assert_eq!(own.value(), SCORE_MAX, "moved to {between}");
                        shared.set(between);
                        shared.record(0, true);
                        shared.record(SCORE_MAX, false);
                        assert!((-SCORE_MAX..=SCORE_MAX).contains(&shared.value()));
                    }
                });
            }
        });
        shared.set(-SCORE_MAX);
        shared.record(0, true);
        assert_eq!(shared.value(), SCORE_MAX);
    }
}
