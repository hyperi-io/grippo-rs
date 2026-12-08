// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/tables.rs
// Purpose:   The first and last bytes of a line, read from the regex's anchored DFA
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A pattern anchored at `^` and `$` refuses a line of another product within
//! its first or last few bytes. A table is the first states of the regex's
//! anchored DFA as a dense array, so that refusal costs a few instructions a
//! byte instead of a call into the regex.

use std::collections::HashMap;

use regex_automata::hybrid::dfa::DFA;
use regex_automata::nfa::thompson;
use regex_automata::util::alphabet::Unit;
use regex_automata::{Anchored, Input, MatchKind};
use regex_syntax::hir::{Hir, HirKind, Look};

use super::budget::Budget;

/// The most bytes of a line a table reads.
const DEPTH: usize = 16;

/// The most states a table holds.
const STATES: usize = 128;

/// The fewest byte values the start row must refuse, or the table turns
/// away too little to repay its walk. A pattern with `\b` reads a byte past
/// ASCII as a quit state, so half of the 128 ASCII values is a majority.
const MIN_REFUSED: usize = 64;

/// The most memory the DFA may use while a table is read from it.
const CACHE: usize = 16 << 20;

/// The most memory the NFA a table is read from may use. A list over it gets
/// no table, and its lines go to the parser's own engines.
const NFA: usize = 4 << 20;

/// The most pattern text, and the most alternations and counted repeats in
/// it, a list may hold and still be parsed for tables. These are read off
/// the text, before any parse, so a large list costs a scan and nothing more.
const MAX_SOURCE: usize = 256 << 10;
const MAX_ALTERNATIONS: usize = 8192;
const MAX_REPEATS: usize = 2048;

/// The most work a table build may spend: one unit for each NFA state a
/// transition may have to read, so a list that determinises slowly is given
/// up on, whatever its cache holds.
const BUILD_WORK: usize = 1 << 28;

/// An entry for a byte after which no match is possible.
const DEAD: u8 = u8::MAX;

/// An entry for a byte after which a match is still possible, or the table
/// doesn't say.
const OPEN: u8 = u8::MAX - 1;

/// The first states of one anchored DFA.
struct Table {
    /// A row a state, an entry a byte class: the next state, [`DEAD`] or
    /// [`OPEN`].
    rows: Box<[u8]>,
    /// The DFA's class of each byte.
    classes: [u8; 256],
    /// Entries in a row.
    stride: usize,
}

impl Table {
    /// The table of `nfa`, read from the first byte of what it matches (or
    /// the last, for a reverse NFA), with `cache` bytes for the DFA and the
    /// units of `work` to build in. `None` when the DFA gives no useful table,
    /// its cache fills or the work runs out: a lazy DFA that clears its cache
    /// invalidates the state ids read so far, so the build gives up at the
    /// first clear.
    fn build(nfa: &thompson::NFA, reverse: bool, cache: usize, work: &mut Budget) -> Option<Self> {
        let dfa = DFA::builder()
            .configure(
                DFA::config()
                    .match_kind(MatchKind::All)
                    .unicode_word_boundary(true)
                    .cache_capacity(cache)
                    .minimum_cache_clear_count(Some(0))
                    .minimum_bytes_per_state(Some(usize::MAX)),
            )
            .build_from_nfa(nfa.clone())
            .ok()?;
        let per_transition = nfa.states().len().max(1);
        let mut scratch = dfa.create_cache();
        let empty = Input::new(b"").anchored(Anchored::Yes);
        let start = if reverse {
            dfa.start_state_reverse(&mut scratch, &empty)
        } else {
            dfa.start_state_forward(&mut scratch, &empty)
        }
        .ok()?;
        if start.is_dead() || start.is_quit() || start.is_match() {
            return None;
        }
        let classes = dfa.byte_classes();
        let stride = classes.alphabet_len() - 1;
        let mut by_class = [0_u8; 256];
        for b in 0..=u8::MAX {
            by_class[usize::from(b)] = classes.get(b);
        }
        let reps: Vec<u8> = classes
            .representatives(..)
            .filter_map(Unit::as_u8)
            .collect();
        let mut ids = HashMap::from([(start, 0_u8)]);
        let mut level = vec![start];
        let mut rows: Vec<u8> = Vec::new();
        for depth in 0..DEPTH {
            let mut next_level = Vec::new();
            for state in std::mem::take(&mut level) {
                let mut row = vec![OPEN; stride];
                for &b in &reps {
                    if !work.spend(per_transition) {
                        return None;
                    }
                    let to = dfa.next_state(&mut scratch, state, b).ok()?;
                    if scratch.clear_count() > 0 {
                        return None;
                    }
                    let entry = if to.is_dead() {
                        DEAD
                    } else if to.is_quit() || to.is_match() || depth + 1 == DEPTH {
                        OPEN
                    } else if let Some(&id) = ids.get(&to) {
                        id
                    } else if ids.len() < STATES {
                        let id = u8::try_from(ids.len()).ok()?;
                        ids.insert(to, id);
                        next_level.push(to);
                        id
                    } else {
                        OPEN
                    };
                    row[usize::from(classes.get(b))] = entry;
                }
                rows.extend_from_slice(&row);
            }
            level = next_level;
            if level.is_empty() {
                break;
            }
        }
        // A state of the last level that was never expanded reads as open.
        rows.resize(ids.len() * stride, OPEN);
        let refused = (0..=u8::MAX)
            .filter(|&b| rows[usize::from(by_class[usize::from(b)])] == DEAD)
            .count();
        (refused >= MIN_REFUSED).then(|| Self {
            rows: rows.into_boxed_slice(),
            classes: by_class,
            stride,
        })
    }

    /// The state after `b` from `state`: [`DEAD`], [`OPEN`] or the next row.
    #[inline]
    fn step(&self, state: usize, b: u8) -> u8 {
        self.rows[state * self.stride + usize::from(self.classes[usize::from(b)])]
    }

    /// Whether `bytes`, read in order, end in a dead state within [`DEPTH`],
    /// and how many it read.
    #[inline]
    fn walk<'a>(&self, bytes: impl Iterator<Item = &'a u8>) -> (bool, usize) {
        let mut state = 0_usize;
        let mut walked = 0;
        for &b in bytes.take(DEPTH) {
            walked += 1;
            match self.step(state, b) {
                DEAD => return (true, walked),
                OPEN => return (false, walked),
                next => state = usize::from(next),
            }
        }
        (false, walked)
    }
}

/// What a parser's patterns admit at the two ends of a line.
pub(super) struct Tables {
    /// From byte 0 forward, when every pattern starts `^`.
    open: Option<Table>,
    /// From the last byte backward, when every pattern ends `$`.
    close: Option<Table>,
}

impl Tables {
    /// The tables of `regexes`, one for each end every pattern is anchored
    /// at. `None` when neither end gives one.
    pub(super) fn build(regexes: &[&str]) -> Option<Self> {
        Self::build_within(regexes, CACHE, NFA, BUILD_WORK)
    }

    /// [`Tables::build`] with the limits given: DFA cache bytes, NFA bytes
    /// and build work.
    fn build_within(regexes: &[&str], cache: usize, nfa: usize, work: usize) -> Option<Self> {
        if !Self::small_enough(regexes) {
            return None;
        }
        let mut work = Budget::new(work);
        // Each pattern is parsed once, for its anchors and both directions.
        let mut hirs = Vec::with_capacity(regexes.len());
        let (mut starts, mut ends) = (true, true);
        for regex in regexes {
            let hir = regex_syntax::parse(regex).ok()?;
            let (start, end) = anchors(&hir);
            starts &= start;
            ends &= end;
            hirs.push(hir);
        }
        let compile = |reverse: bool| {
            thompson::Compiler::new()
                .configure(
                    thompson::Config::new()
                        .reverse(reverse)
                        .which_captures(thompson::WhichCaptures::None)
                        .nfa_size_limit(Some(nfa)),
                )
                .build_many_from_hir(&hirs)
                .ok()
        };
        let open = starts
            .then(|| compile(false))
            .flatten()
            .and_then(|n| Table::build(&n, false, cache, &mut work));
        let close = ends
            .then(|| compile(true))
            .flatten()
            .and_then(|n| Table::build(&n, true, cache, &mut work));
        (open.is_some() || close.is_some()).then_some(Self { open, close })
    }

    /// Whether `regexes` are few and short enough to be parsed for tables.
    /// Read off the text, so a large list costs a scan and no copy.
    pub(super) fn small_enough(regexes: &[&str]) -> bool {
        let text: usize = regexes.iter().map(|r| r.len()).sum();
        let count = |c: char| regexes.iter().map(|r| r.matches(c).count()).sum::<usize>();
        text <= MAX_SOURCE && count('|') <= MAX_ALTERNATIONS && count('{') <= MAX_REPEATS
    }

    /// [`Tables::refuses`] without the byte count, for a test.
    #[cfg(test)]
    pub(super) fn refuses_line(&self, h: &[u8]) -> bool {
        self.refuses(h).0
    }

    /// Whether there is a table read from the first byte.
    #[cfg(test)]
    pub(super) const fn has_open(&self) -> bool {
        self.open.is_some()
    }

    /// Whether there is a table read from the last byte.
    #[cfg(test)]
    pub(super) const fn has_close(&self) -> bool {
        self.close.is_some()
    }

    /// Whether the first or last bytes of `h` rule out every pattern, and
    /// how many bytes were read. With both tables the walk takes a byte from
    /// each in turn, so it costs twice the shallower refusal.
    #[inline]
    pub(super) fn refuses(&self, h: &[u8]) -> (bool, usize) {
        match (&self.open, &self.close) {
            (Some(open), None) => open.walk(h.iter()),
            (None, Some(close)) => close.walk(h.iter().rev()),
            (Some(open), Some(close)) => {
                let (mut a, mut z) = (Some(0_usize), Some(0_usize));
                let n = DEPTH.min(h.len());
                for k in 0..n {
                    if let Some(state) = a {
                        match open.step(state, h[k]) {
                            DEAD => return (true, 2 * k + 1),
                            OPEN => a = None,
                            next => a = Some(usize::from(next)),
                        }
                    }
                    if let Some(state) = z {
                        match close.step(state, h[h.len() - 1 - k]) {
                            DEAD => return (true, 2 * k + 2),
                            OPEN => z = None,
                            next => z = Some(usize::from(next)),
                        }
                    }
                    if a.is_none() && z.is_none() {
                        return (false, 2 * k + 2);
                    }
                }
                (false, 2 * n)
            }
            (None, None) => (false, 0),
        }
    }
}

/// Whether a pattern starts with `^` and ends with `$`, as the end and start
/// of the input.
fn anchors(hir: &Hir) -> (bool, bool) {
    let HirKind::Concat(subs) = hir.kind() else {
        return (false, false);
    };
    let look = |h: Option<&Hir>, which: Look| {
        h.is_some_and(|h| matches!(h.kind(), HirKind::Look(l) if *l == which))
    };
    (
        look(subs.first(), Look::Start),
        look(subs.last(), Look::End),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two timestamp fields with a word between: a list with a table at each
    /// end, small enough for the limits.
    fn list() -> String {
        let field =
            crate::sub::grok::field::field("TIMESTAMP_ISO8601").unwrap_or_else(|| unreachable!());
        format!("^(?:{0}) [a-z]+ (?:{0})$", field.regex)
    }

    /// A DFA whose cache is too small to hold the states read gives no table
    /// and doesn't panic, however small the cache is.
    #[test]
    fn a_cache_that_fills_gives_no_table() {
        let regex = list();
        let regexes = [regex.as_str()];
        assert!(Tables::build_within(&regexes, CACHE, NFA, BUILD_WORK).is_some());
        let mut gave_up = 0;
        for bytes in (0..24).map(|k| 1_usize << k) {
            let built = Tables::build_within(&regexes, bytes, NFA, BUILD_WORK);
            gave_up += usize::from(built.is_none());
        }
        assert!(gave_up > 5, "{gave_up} builds gave up");
    }

    /// A list whose NFA is over the limit gets no table, where the same list
    /// under it gets one.
    #[test]
    fn a_list_over_the_nfa_limit_gets_no_table() {
        let regex = list();
        let regexes = [regex.as_str()];
        assert!(Tables::build_within(&regexes, CACHE, NFA, BUILD_WORK).is_some());
        assert!(Tables::build_within(&regexes, CACHE, 1 << 10, BUILD_WORK).is_none());
    }

    /// A build that spends its work budget gives up, and the same list with
    /// room builds.
    #[test]
    fn a_build_over_its_work_budget_gives_no_table() {
        let regex = list();
        let regexes = [regex.as_str()];
        assert!(Tables::build_within(&regexes, CACHE, NFA, BUILD_WORK).is_some());
        assert!(Tables::build_within(&regexes, CACHE, NFA, 1 << 12).is_none());
    }

    /// A list over the size, alternation or repeat limits is refused from its
    /// text, with no parse: each is far past what a parse would finish in a
    /// test's time if it read it.
    #[test]
    fn a_large_list_is_refused_before_it_is_parsed() {
        let wide = format!("^(?:{})$", "a|".repeat(MAX_ALTERNATIONS + 1));
        let long = format!("^{}$", "a".repeat(MAX_SOURCE + 1));
        let counted = format!("^{}$", "a{2}".repeat(MAX_REPEATS + 1));
        for text in [wide, long, counted] {
            assert!(Tables::build(&[text.as_str()]).is_none(), "{}", text.len());
        }
    }

    /// The stock formats sit well inside the limits, so they keep their tables.
    #[test]
    fn the_stock_formats_are_inside_the_limits() {
        let library = crate::sub::grok::grok::Library::default();
        let mut longest = 0;
        for &(pattern, _) in crate::sub::grok::grok::stock::STOCK {
            let expanded = crate::sub::grok::grok::expand(
                pattern,
                &library,
                crate::sub::grok::grok::Dialect::Rust,
            )
            .unwrap();
            longest = longest.max(expanded.regex.len());
            assert!(expanded.regex.matches('|').count() <= MAX_ALTERNATIONS / 4);
            assert!(expanded.regex.matches('{').count() <= MAX_REPEATS / 4);
        }
        assert!(longest <= MAX_SOURCE / 4, "{longest} bytes");
    }
}
