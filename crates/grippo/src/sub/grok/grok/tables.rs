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
//!
//! The first row is read from the DFA when the table is built and every other
//! entry by the first line that reaches it, so a table costs what the lines it
//! has seen need, where reading every state a line could reach costs 4M to 35M
//! instructions on the stock formats.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, TryLockError};

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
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

/// An entry no line has read from the DFA yet.
const UNKNOWN: u8 = u8::MAX - 2;

/// The first states of one anchored DFA, each entry read from the DFA by the
/// first line that reaches it.
struct Table {
    /// A row a state, an entry a byte class: the next state, [`DEAD`],
    /// [`OPEN`], or [`UNKNOWN`] until a line reads it.
    rows: Box<[AtomicU8]>,
    /// The DFA's class of each byte.
    classes: [u8; 256],
    /// Entries in a row.
    stride: usize,
    /// The DFA the unknown entries are read from.
    grow: Mutex<Grow>,
}

/// What reads the entries of one table from its DFA.
struct Grow {
    dfa: DFA,
    cache: Cache,
    /// A byte of each class.
    reps: Box<[u8]>,
    /// The DFA state of each row.
    states: Vec<LazyStateID>,
    /// The row of each DFA state a row leads to.
    ids: HashMap<LazyStateID, u8>,
    /// Units one transition costs: the NFA's states.
    per_transition: usize,
    work: Budget,
    /// Set once the work runs out or the cache clears, which invalidates
    /// the state ids held. An entry read after is [`OPEN`].
    spent: bool,
}

impl Grow {
    /// The entry for class `class` of row `state`, read from the DFA.
    fn read(&mut self, state: usize, class: usize) -> u8 {
        if self.spent {
            return OPEN;
        }
        let (Some(&from), Some(&byte)) = (self.states.get(state), self.reps.get(class)) else {
            return OPEN;
        };
        if !self.work.spend(self.per_transition) {
            self.spent = true;
            return OPEN;
        }
        let Ok(to) = self.dfa.next_state(&mut self.cache, from, byte) else {
            self.spent = true;
            return OPEN;
        };
        if self.cache.clear_count() > 0 {
            self.spent = true;
            return OPEN;
        }
        if to.is_dead() {
            DEAD
        } else if to.is_quit() || to.is_match() {
            OPEN
        } else if let Some(&id) = self.ids.get(&to) {
            id
        } else if let Some(id) = u8::try_from(self.ids.len())
            .ok()
            .filter(|_| self.ids.len() < STATES)
        {
            self.ids.insert(to, id);
            self.states.push(to);
            id
        } else {
            OPEN
        }
    }
}

impl Table {
    /// The table of `nfa`, read from the first byte of what it matches (or
    /// the last, for a reverse NFA), with `cache` bytes for the DFA and
    /// `work` to read entries with. Only the first row is read here, and the
    /// rest as lines reach it. `None` when the DFA gives no useful table, its
    /// cache fills or the work runs out: a lazy DFA that clears its cache
    /// invalidates the state ids read so far, so a table stops reading at the
    /// first clear.
    fn build(nfa: &thompson::NFA, reverse: bool, cache: usize, work: Budget) -> Option<Self> {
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
        let mut cache = dfa.create_cache();
        let empty = Input::new(b"").anchored(Anchored::Yes);
        let start = if reverse {
            dfa.start_state_reverse(&mut cache, &empty)
        } else {
            dfa.start_state_forward(&mut cache, &empty)
        }
        .ok()?;
        if start.is_dead() || start.is_quit() || start.is_match() {
            return None;
        }
        let classes = dfa.byte_classes();
        let stride = classes.alphabet_len() - 1;
        let mut by_class = [0_u8; 256];
        let mut reps = vec![0_u8; stride];
        for b in 0..=u8::MAX {
            by_class[usize::from(b)] = classes.get(b);
        }
        for b in classes.representatives(..).filter_map(Unit::as_u8) {
            *reps.get_mut(usize::from(by_class[usize::from(b)]))? = b;
        }
        let mut grow = Grow {
            per_transition: nfa.states().len().max(1),
            dfa,
            cache,
            reps: reps.into_boxed_slice(),
            states: vec![start],
            ids: HashMap::from([(start, 0_u8)]),
            work,
            spent: false,
        };
        let rows: Box<[AtomicU8]> = (0..STATES * stride)
            .map(|_| AtomicU8::new(UNKNOWN))
            .collect();
        for class in 0..stride {
            rows[class].store(grow.read(0, class), Ordering::Relaxed);
        }
        let refused = (0..=u8::MAX)
            .filter(|&b| {
                rows[usize::from(by_class[usize::from(b)])].load(Ordering::Relaxed) == DEAD
            })
            .count();
        (!grow.spent && refused >= MIN_REFUSED).then(|| Self {
            rows,
            classes: by_class,
            stride,
            grow: Mutex::new(grow),
        })
    }

    /// The state after `b` from `state`: [`DEAD`], [`OPEN`] or the next row.
    /// An entry no line has reached is read from the DFA now.
    #[inline]
    fn step(&self, state: usize, b: u8) -> u8 {
        let class = usize::from(self.classes[usize::from(b)]);
        match self.rows[state * self.stride + class].load(Ordering::Relaxed) {
            UNKNOWN => self.read(state, class),
            entry => entry,
        }
    }

    /// Reads the entry of `class` at row `state` from the DFA and keeps it. A
    /// line that finds another thread reading, or the DFA given up on, takes
    /// [`OPEN`] and leaves the entry for a later line.
    #[cold]
    #[inline(never)]
    fn read(&self, state: usize, class: usize) -> u8 {
        let entry = match self.grow.try_lock() {
            Ok(mut grow) => grow.read(state, class),
            Err(TryLockError::Poisoned(_) | TryLockError::WouldBlock) => return OPEN,
        };
        self.rows[state * self.stride + class].store(entry, Ordering::Relaxed);
        entry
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
            .and_then(|n| Table::build(&n, false, cache, work.grant(work.left() / 2)));
        let close = ends
            .then(|| compile(true))
            .flatten()
            .and_then(|n| Table::build(&n, true, cache, work.grant(work.left())));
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

    /// Entries read from the DFA so far, for a test.
    #[cfg(test)]
    fn known(&self) -> usize {
        [&self.open, &self.close]
            .into_iter()
            .flatten()
            .map(|t| {
                t.rows
                    .iter()
                    .filter(|e| e.load(Ordering::Relaxed) != UNKNOWN)
                    .count()
            })
            .sum()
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

    /// A table is built from its first row, and a line reads only the entries
    /// it walks: a line refused at its first byte reads none past it.
    #[test]
    fn a_line_reads_only_the_entries_it_walks() {
        let regex = list();
        let tables = Tables::build(&[regex.as_str()]).unwrap();
        let first_rows: usize = [&tables.open, &tables.close]
            .into_iter()
            .flatten()
            .map(|t| t.stride)
            .sum();
        assert_eq!(tables.known(), first_rows, "the first row of each table");
        assert!(tables.refuses_line(br#"{"time":"2016-12-22"}"#));
        assert_eq!(tables.known(), first_rows, "a refusal at the first byte");
        let line = b"2016-12-22T16:30:52.123Z word 2016-12-22T16:30:52.123Z";
        assert!(!tables.refuses_line(line));
        let walked = tables.known() - first_rows;
        assert!(
            (1..=2 * DEPTH).contains(&walked),
            "{walked} entries read for one line"
        );
        assert!(!tables.refuses_line(line));
        assert_eq!(
            tables.known() - first_rows,
            walked,
            "a second walk reads none"
        );
    }

    /// Threads that read a table's entries at once, a line that finds another
    /// thread reading taking the engines, leave the table giving the answers
    /// one thread's table gives.
    #[test]
    fn threads_filling_a_table_leave_it_as_one_thread_does() {
        let regex = list();
        let regexes = [regex.as_str()];
        let lines: Vec<&[u8]> = vec![
            b"2016-12-22T16:30:52.123Z word 2016-12-22T16:30:52.123Z",
            b"2016-12-22T16:30:52.123Z word 2016-12-22T16:30:52.123",
            b"2016-12-22T16:30:52.123Z 12 2016-12-22T16:30:52.123Z",
            b"2016-12-22T16:30:5",
            b"2016-12-22 16:30:52 word 2016-12-22 16:30:52",
            br#"{"time":"2016-12-22","level":"info"}"#,
            b"Nov 27 08:00:01 host01 sshd[1234]: Accepted publickey",
            b"x",
            b"",
        ];
        let shared = Tables::build(&regexes).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..50 {
                        for line in &lines {
                            std::hint::black_box(shared.refuses(line));
                        }
                    }
                });
            }
        });
        let alone = Tables::build(&regexes).unwrap();
        for _ in 0..2 {
            for line in &lines {
                assert_eq!(
                    shared.refuses(line).0,
                    alone.refuses(line).0,
                    "{}",
                    String::from_utf8_lossy(line)
                );
            }
        }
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
