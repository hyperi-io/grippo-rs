// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/dense.rs
// Purpose:   A meta regex built on its cheapest engines, each faster one bought once it pays
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A meta regex built on its cheapest engines, and a faster build of the
//! same patterns bought through [`Payback`] once the bytes searched would
//! have repaid it.
//!
//! The floor is meta with neither DFA: no reverse NFA and no DFA cache, its
//! searches run by onepass, the bounded backtracker or the `PikeVM`. The rung
//! above is meta with its dense DFA where its NFA fits the dense state limit,
//! else with its lazy DFA, so a regex makes one purchase and allocates for
//! one. A caller that starts on the lazy DFA buys the dense DFA the same way.
//! A short job never pays for the engines a long one needs. Both builds use
//! the same patterns and settings, so they find the same matches.

use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::{Arc, OnceLock};

use regex_automata::meta;
use regex_automata::nfa::thompson::{self, NFA};
use regex_syntax::hir::{Class, ClassUnicode, Hir, HirKind, Look};

use crate::sub::kernel::kernel::payback::{Payback, State, Terms};

/// What buying the lazy DFA costs over the floor, a rebuild with its reverse
/// NFA and first cache fill: 290K and 400K on the list and kv regexes, 3M on
/// a Unicode digit pattern whose floor holds 330K of heap.
const LAZY_COST_BASE: u64 = 280_000;
const LAZY_COST_PER_BYTE: u64 = 8;

/// What the lazy DFA saves the floor a byte searched, where the floor has no
/// fast prefilter: 75 a byte to a match on the kv regex's 355-byte line, 97
/// on the list regex's, and on a miss 399 and 218 on the kv and digit
/// regexes. A search counted before it runs takes a rate between.
const LAZY_SAVING: u32 = 128;
const LAZY_MATCH_SAVING: u32 = 75;
const LAZY_MISS_SAVING: u32 = 300;

/// What it saves where a fast prefilter skips to each candidate either way:
/// 2 to 4 a byte on three such patterns.
const LAZY_SAVING_PREFILTERED: u32 = 3;

/// What it saves there on a text the prefilter skips little of. It is under what is measured, as
/// the build costs up to 5 times its price on a pattern with a `.` or a Unicode class.
const LAZY_SAVING_CROWDED: u32 = 64;

/// What the dense DFA's build costs an NFA state, and the meta build around
/// it: the PCRE kv regex's 33 states cost 1,984,281.
const DENSE_COST_PER_STATE: u64 = 55_000;
const DENSE_COST_BASE: u64 = 100_000;

/// What the dense DFA saves the lazy one a byte searched, fitted to the kv
/// regex: 3,322 on a 355-byte line.
const DENSE_SAVING: u32 = 9;

/// Bytes of NFA a state at most, past which counting stops.
const NFA_BYTES_A_STATE: usize = 256;

/// Bytes of the floor's heap a state of its NFA, to price the rung above
/// before the count: the kv regex's floor holds 6,852 for 33 states.
const FLOOR_BYTES_A_STATE: usize = 200;

/// The engine a regex's first build runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Floor {
    /// meta with neither DFA.
    Nfa,
    /// meta with its lazy DFA, for a caller that reads the strategy meta
    /// picks with it.
    Lazy,
}

/// The rung above the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rung {
    /// Over the NFA floor: the dense DFA where the NFA fits meta's dense
    /// state limit, counted at the purchase, else the lazy DFA. `dense` is
    /// whether the syntax tree lets it fit.
    Top { dense: bool },
    /// Over the lazy floor: the dense DFA.
    Dense,
}

impl Rung {
    /// What the top rung costs to build over `below`, priced as the dense
    /// DFA where `dense` and the floor's heap put its NFA within `limit`, and
    /// saves a byte searched. The NFA count at the purchase decides what is
    /// built, so a wrong estimate moves only when it is bought.
    fn top_terms(below: &meta::Regex, dense: bool, limit: usize) -> (Terms, Savings) {
        let (terms, savings) = Self::lazy_terms(below);
        let states = below.memory_usage() / FLOOR_BYTES_A_STATE;
        if !dense || states > limit {
            return (terms, savings);
        }
        let cost = Self::dense_terms(states).0.cost.max(terms.cost);
        (Terms { cost, ..terms }, savings)
    }

    /// What the lazy rung costs to build over `below`, and saves a byte
    /// searched.
    fn lazy_terms(below: &meta::Regex) -> (Terms, Savings) {
        let heap = u64::try_from(below.memory_usage()).unwrap_or(u64::MAX);
        let cost = heap
            .saturating_mul(LAZY_COST_PER_BYTE)
            .saturating_add(LAZY_COST_BASE);
        let savings = if below.is_accelerated() {
            Savings::flat(LAZY_SAVING_PREFILTERED)
        } else {
            Savings {
                read: LAZY_SAVING,
                matched: LAZY_MATCH_SAVING,
                missed: LAZY_MISS_SAVING,
            }
        };
        let terms = Terms {
            cost,
            saving: savings.read,
        };
        (terms, savings)
    }

    /// What the dense rung costs to build from an NFA of `states`, and saves
    /// a byte searched.
    fn dense_terms(states: usize) -> (Terms, Savings) {
        let states = u64::try_from(states).unwrap_or(u64::MAX);
        let cost = states
            .saturating_mul(DENSE_COST_PER_STATE)
            .saturating_add(DENSE_COST_BASE);
        let terms = Terms {
            cost,
            saving: DENSE_SAVING,
        };
        (terms, Savings::flat(DENSE_SAVING))
    }
}

/// What a rung saves a byte searched, by what the search found.
#[derive(Debug, Clone, Copy)]
struct Savings {
    /// Counted before the search, its outcome unknown.
    read: u32,
    matched: u32,
    missed: u32,
}

impl Savings {
    const fn flat(saving: u32) -> Self {
        Self {
            read: saving,
            matched: saving,
            missed: saving,
        }
    }
}

/// What a counted search found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Found {
    /// Counted before the search ran.
    Unknown,
    /// The same, on a text the floor's prefilter skips little of.
    Crowded,
    Match,
    Nothing,
}

/// The next rung of a regex, bought once it pays.
pub(crate) struct Upgrade<R> {
    terms: Terms,
    savings: Savings,
    build: Box<dyn Fn() -> Option<R> + Send + Sync + RefUnwindSafe + UnwindSafe>,
    built: Payback<R>,
}

impl<R> fmt::Debug for Upgrade<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upgrade")
            .field("terms", &self.terms)
            .field("savings", &self.savings)
            .field("settled", &self.built.settled())
            .finish_non_exhaustive()
    }
}

impl<R> Upgrade<R> {
    /// The next rung once bought, counting `bytes` searched until then.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "one read of the state on every search"
    )]
    pub(crate) fn engine(&self, bytes: usize) -> Option<&R> {
        self.engine_saving(bytes, self.terms.saving)
    }

    /// [`Self::engine`] for a search of `bytes` that `found` what it says.
    pub(crate) fn engine_found(&self, bytes: usize, found: Found) -> Option<&R> {
        let saving = match found {
            Found::Unknown => self.savings.read,
            Found::Crowded => LAZY_SAVING_CROWDED,
            Found::Match => self.savings.matched,
            Found::Nothing => self.savings.missed,
        };
        self.engine_saving(bytes, saving)
    }

    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "one read of the state on every search"
    )]
    fn engine_saving(&self, bytes: usize, saving: u32) -> Option<&R> {
        match self.built.state() {
            State::Built(next) => Some(next),
            State::Never => None,
            State::Wait => self.settle(bytes, saving),
        }
    }

    #[cold]
    #[inline(never)]
    fn settle(&self, bytes: usize, saving: u32) -> Option<&R> {
        #[cfg(test)]
        if HOLD.with(std::cell::Cell::get) {
            return None;
        }
        let done = u64::try_from(bytes).unwrap_or(u64::MAX);
        let terms = Terms {
            saving,
            ..self.terms
        };
        match self.built.settle(terms, done, || 0, || (self.build)()) {
            State::Built(r) => Some(r),
            State::Wait | State::Never => None,
        }
    }

    /// The next rung if it is built.
    pub(crate) fn get(&self) -> Option<&R> {
        self.built.get()
    }

    /// Whether the purchase is decided against, which never changes once true.
    pub(crate) fn declined(&self) -> bool {
        matches!(self.built.state(), State::Never)
    }

    /// What the next rung costs and saves.
    #[cfg(test)]
    pub(crate) const fn terms(&self) -> Terms {
        self.terms
    }

    /// The next rung, built now if it isn't.
    #[cfg(test)]
    pub(crate) fn force(&self) -> Option<&R> {
        self.built.force(|| (self.build)())
    }
}

#[cfg(test)]
thread_local! {
    /// Keeps every rung waiting where it stands, counting nothing.
    pub(crate) static HOLD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether the last rung this thread built asked meta for a dense DFA.
    pub(crate) static BUILT_DENSE: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

/// What a rung built later may hold.
pub(crate) trait Held: Send + Sync + RefUnwindSafe + UnwindSafe + 'static {}

impl<T: Send + Sync + RefUnwindSafe + UnwindSafe + 'static> Held for T {}

/// `build` with `config` on its `floor`, wrapped by `wrap` with the rung
/// above it. `own` gives what builds the rung from owned patterns: a meta
/// build, and the NFA meta would compile, counted before a dense DFA is
/// built or offered. `states` is at most the NFA's states, from
/// [`fewest_states`], so the count runs only where it may fit `config`'s
/// dense state limit. A `config` with no lazy DFA starts without its dense
/// DFA, and one with a dense DFA but no state limit builds as given.
///
/// # Errors
///
/// The floor's build error. A rung whose build fails is never bought, nor a
/// dense rung over the lazy floor that holds no more than it.
pub(crate) fn lazy_first<R, E, B, N>(
    config: &meta::Config,
    floor: Floor,
    states: usize,
    build: impl FnOnce(meta::Config) -> Result<meta::Regex, E>,
    own: impl FnOnce() -> (B, N),
    wrap: impl Fn(meta::Regex, Option<Box<Upgrade<R>>>) -> R + Clone + Held,
) -> Result<R, E>
where
    R: 'static,
    E: 'static,
    B: Fn(meta::Config) -> Result<meta::Regex, E> + Held,
    N: Fn(&mut thompson::Compiler) -> Option<NFA> + Held,
{
    let limit = config.get_dfa_state_limit();
    if config.get_dfa() && limit.is_none() {
        return build(config.clone()).map(|r| wrap(r, None));
    }
    let nfa_floor = floor == Floor::Nfa && config.get_hybrid();
    let dense = config.get_dfa() && limit.is_some_and(|limit| states <= limit);
    let rung = if nfa_floor {
        Rung::Top { dense }
    } else {
        Rung::Dense
    };
    let floor_config = if nfa_floor {
        config.clone().dfa(false).hybrid(false)
    } else {
        config.clone().dfa(false)
    };
    let regex = build(floor_config)?;
    if rung == Rung::Dense && !dense {
        return Ok(wrap(regex, None));
    }
    let (own, nfa) = own();
    let ladder = Ladder {
        config: config.clone(),
        own: Arc::new(own),
        nfa: Arc::new(nfa),
        wrap,
    };
    let next = ladder.rung(rung, &regex);
    Ok((ladder.wrap)(regex, next))
}

/// What every rung of one regex is built from.
struct Ladder<B, N, W> {
    config: meta::Config,
    own: Arc<B>,
    /// The NFA meta compiles, counted before the dense rung is offered.
    nfa: Arc<N>,
    wrap: W,
}

impl<B, N, W: Clone> Clone for Ladder<B, N, W> {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            own: Arc::clone(&self.own),
            nfa: Arc::clone(&self.nfa),
            wrap: self.wrap.clone(),
        }
    }
}

impl<B, N, W> Ladder<B, N, W> {
    /// The states of the NFA meta compiles where they are within its dense
    /// state limit, past which it builds no dense DFA.
    fn dense_states(&self) -> Option<usize>
    where
        N: Fn(&mut thompson::Compiler) -> Option<NFA>,
    {
        let limit = self.config.get_dfa_state_limit()?;
        let mut compiler = thompson::Compiler::new();
        compiler.configure(
            thompson::Config::new()
                .utf8(self.config.get_utf8_empty())
                .which_captures(self.config.get_which_captures())
                .nfa_size_limit(Some(limit.saturating_mul(NFA_BYTES_A_STATE))),
        );
        let states = (self.nfa)(&mut compiler)?.states().len();
        (states <= limit).then_some(states)
    }

    /// `rung`, over the regex `below`.
    fn rung<R, E>(&self, rung: Rung, below: &meta::Regex) -> Option<Box<Upgrade<R>>>
    where
        R: 'static,
        E: 'static,
        B: Fn(meta::Config) -> Result<meta::Regex, E> + Held,
        N: Fn(&mut thompson::Compiler) -> Option<NFA> + Held,
        W: Fn(meta::Regex, Option<Box<Upgrade<R>>>) -> R + Clone + Held,
    {
        let (terms, savings) = match rung {
            Rung::Top { dense } => {
                let limit = self.config.get_dfa_state_limit().unwrap_or(0);
                Rung::top_terms(below, dense, limit)
            }
            Rung::Dense => Rung::dense_terms(self.dense_states()?),
        };
        let ladder = self.clone();
        let heap = below.memory_usage();
        Some(Box::new(Upgrade {
            terms,
            savings,
            build: Box::new(move || {
                let config = match rung {
                    Rung::Top { dense } if dense && ladder.dense_states().is_some() => {
                        ladder.config.clone()
                    }
                    Rung::Top { .. } => ladder.config.clone().dfa(false),
                    Rung::Dense => ladder.config.clone(),
                };
                #[cfg(test)]
                BUILT_DENSE.with(|built| built.set(Some(config.get_dfa())));
                let regex = (ladder.own)(config).ok()?;
                // meta builds no dense DFA past its state limit.
                if rung == Rung::Dense && regex.memory_usage() <= heap {
                    return None;
                }
                Some((ladder.wrap)(regex, None))
            }),
            built: Payback::default(),
        }))
    }
}

/// The fewest NFA states `hir` compiles to: a byte of a literal, a class or
/// an assertion takes at least one, a bounded repeat its sub once a count up
/// to its most, an open one once a count it needs, and branches of literals
/// may share a prefix.
pub(crate) fn fewest_states(hir: &Hir) -> usize {
    match hir.kind() {
        HirKind::Empty => 0,
        HirKind::Literal(literal) => literal.0.len(),
        HirKind::Class(_) | HirKind::Look(_) => 1,
        HirKind::Repetition(r) if r.max == Some(0) => 0,
        HirKind::Repetition(r) => {
            let copies =
                usize::try_from(r.max.unwrap_or_else(|| r.min.max(1))).unwrap_or(usize::MAX);
            fewest_states(&r.sub).saturating_mul(copies)
        }
        HirKind::Capture(c) => fewest_states(&c.sub),
        HirKind::Concat(parts) => parts
            .iter()
            .map(fewest_states)
            .fold(0, usize::saturating_add),
        HirKind::Alternation(branches) => branches.iter().map(fewest_states).max().unwrap_or(0),
    }
}

/// The bytes of an NFA's state and of one place it goes.
const STATE: usize = 40;

/// Whether regex-automata may refuse `hir` an NFA of `limit` bytes: the one that reads forward, or
/// with `both` the one that reads back as well.
pub(crate) fn may_pass(hir: &Hir, limit: usize, both: bool) -> bool {
    // The first count reads no range, and is enough for a few `\w`.
    most_nfa_bytes(hir, &by_count) > limit
        && most_nfa_bytes(hir, &|class| by_texts(class, both)) > limit
}

/// The most bytes regex-automata counts for an NFA of `hir`, with `of_class` those of a class.
pub(crate) fn most_nfa_bytes(hir: &Hir, of_class: &impl Fn(&ClassUnicode) -> usize) -> usize {
    // The search ahead of a match adds a few states.
    most_bytes(hir, of_class).saturating_add(8 * STATE)
}

/// The most bytes a class's own states take, by how many ranges it has, each 21 texts of 4 bytes.
pub(crate) fn by_count(class: &ClassUnicode) -> usize {
    STATE * (5 + 21 * 4 * class.ranges().len())
}

/// The same by the class's texts of byte ranges in UTF-8, each of which leaves the states of the
/// one before it where the two part.
pub(crate) fn by_texts(class: &ClassUnicode, both: bool) -> usize {
    // Two texts of different lengths may part a byte sooner than they do here, which happens twice.
    let (mut texts, mut bytes, mut edges) = (0, 0, 2);
    let mut last = u32::MAX;
    // Written out, as `len_utf8` doubles what a range takes.
    let len_of = |c| 1 + u32::from(c > 0x7F) + u32::from(c > 0x7FF) + u32::from(c > 0xFFFF);
    for range in class.iter() {
        let (from, to) = (u32::from(range.start()), u32::from(range.end()));
        let len = len_of(to);
        let past = last ^ from;
        edges += 1 + u32::from(past > 0x3F) + u32::from(past > 0xFFF) + u32::from(past > 0x3_FFFF);
        (texts, bytes, last) = (texts + 1, bytes + len, to);
        let across = from ^ to;
        if across > 0x3F {
            let more = match across {
                // Texts of every length.
                _ if len_of(from) != len => 20,
                // The first and last 64 characters, and the whole ones between.
                0..0x1000 => 2,
                // The same for 4,096 and up, twice for a range over the surrogates.
                _ => 9,
            };
            (texts, bytes, edges) = (texts + more, bytes + more * len, edges + more * len);
        }
    }
    let forward = 32 * (edges - texts + 3) + 8 * edges;
    // Each byte read back may have a state of its own.
    let back = 32 * (bytes + 3) + 4 * texts;
    let most = if both { forward.max(back) } else { forward };
    usize::try_from(most).unwrap_or(usize::MAX)
}

fn most_bytes(hir: &Hir, of_class: &impl Fn(&ClassUnicode) -> usize) -> usize {
    let subs = hir.kind().subs().iter();
    let subs = subs.map(|sub| most_bytes(sub, of_class).saturating_add(3 * STATE));
    let subs = subs.fold(3 * STATE, usize::saturating_add);
    match hir.kind() {
        // A build may refuse any other, by the features it has.
        HirKind::Look(look) if !matches!(look, Look::Start | Look::End) => usize::MAX,
        HirKind::Literal(literal) => STATE * literal.0.len(),
        HirKind::Class(Class::Bytes(class)) => STATE * (2 + class.ranges().len()),
        HirKind::Class(Class::Unicode(class)) => of_class(class),
        HirKind::Repetition(r) => {
            let copies = usize::try_from(r.max.unwrap_or_else(|| r.min.max(1)));
            subs.saturating_mul(copies.unwrap_or(usize::MAX))
        }
        HirKind::Alternation(_) => subs.saturating_mul(3),
        _ => subs,
    }
}

/// A meta regex and the rungs above it, for a caller that searches meta
/// directly. A clone shares the rungs.
#[derive(Debug, Clone)]
pub(crate) struct Deferred {
    regex: meta::Regex,
    next: Option<Arc<Upgrade<Self>>>,
    /// The top rung's regex once no rung above it can be bought.
    top: OnceLock<meta::Regex>,
}

impl Deferred {
    /// `regex`, searching with the rung `next` once it is bought.
    pub(crate) fn new(regex: meta::Regex, next: Option<Box<Upgrade<Self>>>) -> Self {
        Self {
            regex,
            next: next.map(Arc::from),
            top: OnceLock::new(),
        }
    }

    /// The regex a search of `bytes` runs on: the top rung bought.
    #[inline]
    pub(crate) fn engine(&self, bytes: usize) -> &meta::Regex {
        if self.next.is_none() {
            return &self.regex;
        }
        self.top.get().unwrap_or_else(|| self.climb(bytes))
    }

    /// [`Self::engine`] while a rung above waits, counting `bytes` towards it.
    #[cold]
    #[inline(never)]
    fn climb(&self, bytes: usize) -> &meta::Regex {
        let Some(next) = self.next.as_deref() else {
            return &self.regex;
        };
        match next.engine(bytes) {
            Some(up) => self.top.get_or_init(|| up.regex.clone()),
            None if next.declined() => self.top.get_or_init(|| self.regex.clone()),
            None => &self.regex,
        }
    }

    /// The floor's regex, for what doesn't search: its groups and captures.
    pub(crate) const fn lazy(&self) -> &meta::Regex {
        &self.regex
    }

    /// The heap every built rung holds.
    pub(crate) fn memory_usage(&self) -> usize {
        self.regex.memory_usage()
            + self
                .next
                .as_ref()
                .and_then(|next| next.get())
                .map_or(0, Self::memory_usage)
    }
}
