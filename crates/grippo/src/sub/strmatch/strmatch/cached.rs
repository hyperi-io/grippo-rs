// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/cached.rs
// Purpose:   A regex with a bounded pool of search caches, a slot per core
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A regex whose search caches come from the kernel module's bounded [`Pool`].
//!
//! `meta::Regex` keeps its caches in a pool with a permanent owner thread and
//! eight stacks behind a lock, picked by thread id. Past eight threads, two
//! threads share a stack, and a search that finds it locked builds a cache
//! and drops it. The owner's cache stays after its thread exits. Here a
//! search borrows a cache from a pool with a slot per core for the call, and
//! a run of searches takes a [`Lease`] for the run. The pool's owner cache
//! goes to the next thread once its owner exits.

use super::dense::{Found, Upgrade};
use super::plan::Plan;
use crate::sub::kernel::kernel::pool::{Guard, Pool};
use regex_automata::meta::{self, Cache};
use regex_automata::util::captures::{Captures, GroupInfo};
use regex_automata::util::primitives::{NonMaxUsize, PatternID};
use regex_automata::{Input, Match};
use regex_syntax::hir::Hir;
use regex_syntax::hir::literal::{Extractor, Seq};
use std::borrow::Cow;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};

/// [`CachedRegex::pick`]: search the top rung bought, this regex, or count
/// towards the rungs above.
const TOP: u8 = 0;
const OWN: u8 = 1;
const WAIT: u8 = 2;

/// The shortest text that may buy a rung because it is [`Found::Crowded`], and the bytes at its
/// start that say so: the literals that open a match turn up more than once in [`APART`] of them.
const LONG: usize = 4096;
const SAMPLE: usize = 1024;
const APART: usize = 64;

/// A [`meta::Regex`] whose searches take a cache from its pool and give it
/// back after.
#[derive(Debug)]
pub struct CachedRegex {
    regex: meta::Regex,
    pool: Pool<Cache>,
    /// The fewest bytes a match spans. A shorter span finds none without a
    /// cache, as `meta::Regex` checks before it takes one from its own pool.
    shortest: usize,
    /// It can match empty, and not inside a character.
    chars: bool,
    /// Every match starts the haystack or ends it, so a run finds one at most.
    once: bool,
    /// meta may search by a literal inside the pattern, where its `is_match` is slower than a
    /// search that stops at the first match.
    by_inner: bool,
    /// Which regex a search runs on, written once no rung above can be
    /// bought.
    pick: AtomicU8,
    /// The top rung bought, read with one check where reaching it through
    /// the rungs takes several.
    bought: OnceLock<Box<Self>>,
    /// The rung above this one, where there is one.
    next: Option<Box<Upgrade<Self>>>,
    /// The pattern, and whether the first long text searched was crowded.
    hir: Option<Arc<Hir>>,
    crowded: OnceLock<bool>,
    /// The plan that answers `is_match`, where a shorter pattern is in the same haystacks.
    ask: Option<Arc<Plan>>,
}

/// A [`CachedRegex`] built by the first search that needs it, which any other then waits for.
pub type LateRegex =
    LazyLock<CachedRegex, Box<dyn FnOnce() -> CachedRegex + Send + RefUnwindSafe + UnwindSafe>>;

/// A cache from a regex's pool, for one search or one iterator's run, given
/// back when this drops.
#[derive(Debug)]
pub struct Lease<'r> {
    regex: &'r meta::Regex,
    chars: bool,
    cache: Guard<'r, Cache>,
}

impl Lease<'_> {
    /// The regex, whether to pass its inputs through [`at_char`], and this
    /// lease's cache, for a loop that reads the guard once.
    #[inline]
    pub fn parts(&mut self) -> (&meta::Regex, bool, &mut Cache) {
        (self.regex, self.chars, &mut *self.cache)
    }

    /// [`meta::Regex::search`] on this lease's cache.
    #[inline]
    pub fn search(&mut self, input: &Input<'_>) -> Option<Match> {
        self.regex
            .search_with(&mut self.cache, &at_char(self.chars, input))
    }

    /// [`meta::Regex::search_captures`] on this lease's cache.
    #[inline]
    pub fn search_captures(&mut self, input: &Input<'_>, caps: &mut Captures) {
        self.regex
            .search_captures_with(&mut self.cache, &at_char(self.chars, input), caps);
    }

    /// [`meta::Regex::search_slots`] on this lease's cache.
    #[inline]
    pub fn search_slots(
        &mut self,
        input: &Input<'_>,
        slots: &mut [Option<NonMaxUsize>],
    ) -> Option<PatternID> {
        self.regex
            .search_slots_with(&mut self.cache, &at_char(self.chars, input), slots)
    }
}

/// `input`, past the rest of a character it starts inside where `chars` says an
/// empty match there is none. One that ends inside that character finds nothing.
#[inline]
pub(super) fn at_char<'a, 'h>(chars: bool, input: &'a Input<'h>) -> Cow<'a, Input<'h>> {
    if !chars || input.start() == 0 {
        return Cow::Borrowed(input);
    }
    let (hay, end) = (input.haystack(), input.end());
    let inside = |at: &usize| hay.get(*at).is_some_and(|b| b & 0xC0 == 0x80);
    let start = (input.start()..=end).find(|at| !inside(at));
    Cow::Owned(input.clone().range(start.unwrap_or(end + 1)..end))
}

/// The bytes a search of `input` reads, none past the haystack's end.
#[inline]
fn read<'h>(input: &Input<'h>) -> &'h [u8] {
    input.haystack().get(input.get_range()).unwrap_or_default()
}

impl CachedRegex {
    /// `regex`, with no cache made yet.
    #[must_use]
    pub const fn new(regex: meta::Regex) -> Self {
        Self {
            by_inner: false,
            regex,
            pool: Pool::new(),
            shortest: 0,
            chars: false,
            once: false,
            pick: AtomicU8::new(OWN),
            bought: OnceLock::new(),
            next: None,
            hir: None,
            crowded: OnceLock::new(),
            ask: None,
        }
    }

    /// This rung alone, sharing its regex and starting a pool of its own.
    pub(super) fn with_own_pool(&self) -> Self {
        Self::new(self.regex.clone())
            .shortest(self.shortest, self.chars)
            .once(self.once)
            .by_inner(self.by_inner)
    }

    /// `self`, built from `hir` and searching with the rung `next` once it is bought.
    #[must_use]
    pub(super) fn next(mut self, next: Option<Box<Upgrade<Self>>>, hir: Option<Arc<Hir>>) -> Self {
        self.hir = hir;
        self.pick = AtomicU8::new(if next.is_some() { WAIT } else { OWN });
        self.next = next;
        self
    }

    /// Has `ask` answer [`Self::is_match`].
    pub(super) fn ask_by(&mut self, ask: Option<Arc<Plan>>) {
        self.ask = ask;
    }

    /// The rung above, where there is one.
    #[cfg(test)]
    pub(super) fn upgrade(&self) -> Option<&Upgrade<Self>> {
        self.next.as_deref()
    }

    /// The regex a search of `hay` runs on: the top rung bought.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "one read before the search, which must inline as it did with no upgrade"
    )]
    pub(super) fn engine(&self, hay: &[u8]) -> &Self {
        self.settled().unwrap_or_else(|| self.picked_unknown(hay))
    }

    /// [`Self::engine`] for a search of `input`.
    #[inline(always)]
    #[allow(clippy::inline_always, reason = "as `engine`")]
    fn engine_in(&self, input: &Input<'_>) -> &Self {
        self.settled()
            .unwrap_or_else(|| self.picked_unknown(read(input)))
    }

    /// [`Self::picked`] for a search counted before it runs.
    #[cold]
    #[inline(never)]
    fn picked_unknown(&self, hay: &[u8]) -> &Self {
        let crowded = self.is_crowded(hay);
        self.picked(
            hay.len(),
            if crowded {
                Found::Crowded
            } else {
                Found::Unknown
            },
        )
    }

    /// Whether the floor's prefilter skips little of `hay`, asked of a long text alone.
    fn is_crowded(&self, hay: &[u8]) -> bool {
        if hay.len() < LONG || !self.regex.is_accelerated() {
            return false;
        }
        *self.crowded.get_or_init(|| {
            let starts = self.hir.as_deref().map(|hir| Extractor::new().extract(hir));
            let starts = starts.as_ref().and_then(Seq::literals).unwrap_or_default();
            // The first byte settles most places, and a compare of any length is a call.
            let opens = |at: &usize| {
                let hay = &hay[*at..];
                let opens = |s: &[u8]| s.first() == hay.first() && hay.starts_with(s);
                starts.iter().any(|s| opens(s.as_bytes()))
            };
            (0..SAMPLE).filter(opens).count() * APART > SAMPLE
        })
    }

    /// The regex a search runs on once no rung above can be bought, `None`
    /// while one waits.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "one read before the search, which must inline as it did with no upgrade"
    )]
    fn settled(&self) -> Option<&Self> {
        // Set once the ladder settles on a rung above this one, and read
        // first because most regexes settle there.
        if let Some(bought) = self.bought.get() {
            return Some(bought);
        }
        (self.pick.load(Ordering::Relaxed) == OWN).then_some(self)
    }

    /// The top rung bought, counting nothing.
    fn current(&self) -> &Self {
        let above = || self.next.as_deref().and_then(Upgrade::get);
        self.settled().or_else(above).unwrap_or(self)
    }

    /// Whether a rung above may still be bought.
    fn waiting(&self) -> bool {
        self.pick.load(Ordering::Relaxed) == WAIT
    }

    /// Whether a search of `hay` runs on the lowest rung, with one above it to buy.
    pub(super) fn is_nfa(&self, hay: &[u8]) -> bool {
        let on_nfa = |rung: &Self| std::ptr::eq(rung, self);
        // Asked first, as the pick counts the bytes and so does the search that follows.
        self.waiting() && on_nfa(self.current()) && on_nfa(self.engine(hay))
    }

    /// [`Self::engine`] while a rung above waits: a search of `bytes` that
    /// `found` what it says counted towards it, and `pick` written once the
    /// ladder settles.
    #[cold]
    #[inline(never)]
    fn picked(&self, bytes: usize, found: Found) -> &Self {
        let Some(next) = self.next.as_deref() else {
            return self;
        };
        self.settle_pick(next.engine_found(bytes, found))
    }

    /// The regex to search with, given the rung `above` once built, and
    /// `pick` written once no rung above it can be bought. `OWN` is written
    /// only for a declined purchase, so a build another thread finished
    /// after `found` was read still gets picked.
    pub(super) fn settle_pick(&self, above: Option<&Self>) -> &Self {
        if let Some(top) = above {
            let bought = self.bought.get_or_init(|| Box::new(top.with_own_pool()));
            self.pick.store(TOP, Ordering::Relaxed);
            return bought;
        }
        if self.next.as_deref().is_some_and(Upgrade::declined) {
            self.pick.store(OWN, Ordering::Relaxed);
        }
        self
    }

    /// `self`, finding no match in a span shorter than `shortest` bytes
    /// before it takes a cache. `shortest` must be at most the fewest bytes
    /// any match of the regex spans. With `chars` an empty match is never
    /// inside a character.
    #[must_use]
    pub(super) const fn shortest(mut self, shortest: usize, chars: bool) -> Self {
        self.shortest = shortest;
        self.chars = chars && shortest == 0;
        self
    }

    /// `self`, marked as finding one match at most in a run when every match
    /// starts the haystack or ends it.
    #[must_use]
    pub(super) const fn once(mut self, once: bool) -> Self {
        self.once = once;
        self
    }

    /// `self`, marked as a pattern meta may search by a literal inside it, which `is_match` then
    /// answers with a search that stops at the first match.
    #[must_use]
    pub(super) const fn by_inner(mut self, by_inner: bool) -> Self {
        self.by_inner = by_inner;
        self
    }

    /// Whether `is_match` runs a search that stops at the first match.
    #[cfg(test)]
    pub(super) const fn is_by_inner(&self) -> bool {
        self.by_inner
    }

    /// Whether a run of non-overlapping matches holds one at most.
    #[inline]
    pub(super) const fn is_once(&self) -> bool {
        self.once
    }

    /// The regex alone, which has a pool of its own.
    #[cfg(feature = "regex")]
    pub(super) const fn meta(&self) -> &meta::Regex {
        &self.regex
    }

    /// `regex` with `slots` slots, rounded up to a power of two.
    #[cfg(test)]
    fn with_slots(regex: meta::Regex, slots: usize) -> Self {
        Self {
            pool: Pool::with_slots(slots),
            ..Self::new(regex)
        }
    }

    /// Caches the pool has made.
    #[cfg(test)]
    pub(super) fn made(&self) -> usize {
        self.pool.made()
    }

    /// Whether `input`'s span is too short for any match.
    #[inline]
    fn too_short(&self, input: &Input<'_>) -> bool {
        input.get_span().len() < self.shortest
    }

    /// A cache for this thread, for a run over `hay`.
    #[inline]
    pub fn lease(&self, hay: &[u8]) -> Lease<'_> {
        let this = self.engine(hay);
        Lease {
            regex: &this.regex,
            chars: this.chars,
            cache: this.pool.get(|| this.regex.create_cache()),
        }
    }

    /// `f` on a cache from the pool, given back when it returns.
    #[inline]
    pub(super) fn with<R>(&self, f: impl FnOnce(&meta::Regex, &mut Cache) -> R) -> R {
        self.pool
            .with(|| self.regex.create_cache(), |cache| f(&self.regex, cache))
    }

    /// [`meta::Regex::is_match`].
    #[inline]
    #[must_use]
    pub fn is_match<'h>(&self, input: impl Into<Input<'h>>) -> bool {
        let input = input.into();
        if self.too_short(&input) {
            return false;
        }
        if let Some(plan) = self.ask.as_deref()
            && input.get_span().len() == input.haystack().len()
            && !input.get_anchored().is_anchored()
        {
            return plan.is_match_asked(input.haystack());
        }
        // The whole span counts before the search, as counting after it cost 6 instructions a call.
        let this = self.engine_in(&input);
        if this.by_inner {
            // meta's `is_match` is 635 ns on a dotted-quad pattern over access lines, where a search
            // that stops at the first match is 99.
            let input = input.earliest(true);
            return this.pool.with_inline(
                || this.regex.create_cache(),
                |cache| this.regex.search_with(cache, &input).is_some(),
            );
        }
        // Inlined into `Plan::is_match`: with the take outlined, `input` is
        // stored for it ahead of the owner's check, 6 instructions a call.
        this.pool.with_inline(
            || this.regex.create_cache(),
            |cache| this.regex.is_match_with(cache, &input),
        )
    }

    /// [`meta::Regex::find`].
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub fn find<'h>(&self, input: impl Into<Input<'h>>) -> Option<Match> {
        self.search(&input.into())
    }

    /// [`meta::Regex::search`].
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline], picking the engine left it out of line in `Plan::find`, 14 instructions a call"
    )]
    #[must_use]
    pub fn search(&self, input: &Input<'_>) -> Option<Match> {
        if self.too_short(input) {
            return None;
        }
        let input = &at_char(self.chars, input);
        let Some(this) = self.settled() else {
            return self.search_waiting(input);
        };
        this.with(|regex, cache| regex.search_with(cache, input))
    }

    /// [`Self::search`] while a rung above waits, counting the bytes it
    /// read: to the match's end, else the whole span at a miss's saving.
    #[cold]
    #[inline(never)]
    fn search_waiting(&self, input: &Input<'_>) -> Option<Match> {
        if self.is_crowded(read(input)) {
            let this = self.engine_in(input);
            return this.with(|regex, cache| regex.search_with(cache, input));
        }
        let found = self
            .current()
            .with(|regex, cache| regex.search_with(cache, input));
        let span = input.get_span();
        let _ = found.map_or_else(
            || self.picked(span.len(), Found::Nothing),
            |m| self.picked(m.end().saturating_sub(span.start), Found::Match),
        );
        found
    }

    /// [`meta::Regex::find`], its pool take kept apart from [`Self::search`]'s
    /// so it inlines into `Plan`'s finds. The whole haystack counts before the
    /// search, as a count after it put the pool take out of line.
    #[inline]
    #[must_use]
    pub(super) fn find_text(&self, hay: &[u8]) -> Option<super::Match> {
        let this = self.engine(hay);
        let input = Input::new(hay);
        if this.too_short(&input) {
            return None;
        }
        this.with(|regex, cache| regex.search_with(cache, &input))
            .map(|m| super::Match::over(m.range()))
    }

    /// [`meta::Regex::search_captures`].
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline], `captures_into` called it and stored its input for the call"
    )]
    pub fn search_captures(&self, input: &Input<'_>, caps: &mut Captures) {
        let this = self.engine_in(input);
        this.with(|regex, cache| {
            regex.search_captures_with(cache, &at_char(this.chars, input), caps);
        });
    }

    /// [`meta::Regex::search_slots`].
    #[inline]
    pub fn search_slots(
        &self,
        input: &Input<'_>,
        slots: &mut [Option<NonMaxUsize>],
    ) -> Option<PatternID> {
        let mut lease = self.lease(read(input));
        lease.search_slots(input, slots)
    }

    /// [`meta::Regex::group_info`].
    #[must_use]
    pub fn group_info(&self) -> &GroupInfo {
        self.regex.group_info()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use super::*;

    /// Threads searching at once, half of them through iterators held part
    /// way, each take a cache from the pool, and no more than one per slot
    /// and the owner's stay.
    #[test]
    fn single_and_iterator_searches_keep_one_cache_per_slot_at_most() {
        for threads in [1, 8, 70] {
            let cached = CachedRegex::new(meta::Regex::new(r"(\d+)-(\d+)").unwrap());
            let hay = "port 10-20 then 30-40";
            let all = Barrier::new(threads);
            thread::scope(|scope| {
                for t in 0..threads {
                    let (cached, all) = (&cached, &all);
                    scope.spawn(move || {
                        assert!(cached.is_match(hay));
                        all.wait();
                        for _ in 0..100 {
                            if t % 2 == 1 {
                                let mut lease = cached.lease(hay.as_bytes());
                                let input = Input::new(hay);
                                assert_eq!(lease.search(&input).map(|m| m.range()), Some(5..10));
                                assert!(cached.is_match(hay));
                                continue;
                            }
                            assert_eq!(cached.find(hay).map(|m| m.range()), Some(5..10));
                            let input = Input::new(hay).span(10..hay.len());
                            assert_eq!(cached.search(&input).map(|m| m.range()), Some(16..21));
                            let mut caps = Captures::all(cached.group_info().clone());
                            cached.search_captures(&input, &mut caps);
                            assert_eq!(caps.get_group(2).map(|s| s.range()), Some(19..21));
                        }
                    });
                }
            });
            let (slots, spares) = (cached.pool.slots(), cached.pool.spares());
            assert!(
                spares <= slots,
                "{spares} spares in {slots} slots after {threads} threads"
            );
        }
    }

    /// The first thread to search exits, and a quiet run of searches on
    /// another thread takes its cache and builds none.
    #[test]
    fn a_quiet_thread_after_the_first_caller_exits_builds_no_cache() {
        let cached = CachedRegex::new(meta::Regex::new(r"\d+").unwrap());
        let before = thread::scope(|scope| {
            scope
                .spawn(|| assert!(cached.is_match("port 22")))
                .join()
                .unwrap();
            let before = cached.pool.made();
            scope
                .spawn(|| {
                    for _ in 0..100 {
                        assert!(cached.is_match("port 22"));
                    }
                })
                .join()
                .unwrap();
            before
        });
        assert_eq!(cached.pool.made() - before, 0);
    }

    /// A span shorter than any match finds none without taking a cache, and
    /// one long enough searches.
    #[test]
    fn a_span_shorter_than_any_match_takes_no_cache() {
        let cached = CachedRegex::new(meta::Regex::new(r"\d{3}").unwrap()).shortest(3, false);
        assert!(!cached.is_match("12"));
        assert_eq!(cached.search(&Input::new("1234").span(2..4)), None);
        assert_eq!(cached.pool.made(), 0);
        assert_eq!(cached.find("x123").map(|m| m.range()), Some(1..4));
        assert_eq!(cached.pool.made(), 1);
    }

    /// `is_match` says what a search finds, with the earliest search on and off, over haystacks
    /// that hold a literal with no match, a match at either end and nothing.
    #[test]
    fn is_match_agrees_with_a_search_whatever_strategy_meta_picks() {
        let patterns = [
            r"\d{1,3}(?:\.\d{1,3}){3}",
            r"\w+@\w+\.com",
            r"[a-z]+=\d+;",
            r"\d+",
            r"^\S+ \S+ \[\d\d/",
            r"(?i)select\b.+\bfrom",
            "",
        ];
        let hays = [
            "",
            "1.2.3.4",
            "x 10.0.0.255 y",
            "1.2.3",
            "1.2.3.",
            "1..2.3.4",
            "a.b.c.d",
            "version 1.0 and 2.0.1 and 255.255.255.255",
            "no dots here at all",
            "user@host.com",
            "user@host.org",
            "@.com",
            "k=12;",
            "k=;",
            "199.72.81.55 - - [01/Jul/1995:00:00:01",
            "unicomp6.unicomp.net - - [01/Jul/1995",
            "SELECT a FROM t",
            "\u{e9}1.2.3.4\u{e9}",
        ];
        for pattern in patterns {
            for by_inner in [false, true] {
                let cached =
                    CachedRegex::new(meta::Regex::new(pattern).unwrap()).by_inner(by_inner);
                for hay in hays {
                    for _ in 0..2 {
                        assert_eq!(
                            cached.is_match(hay),
                            cached.find(hay).is_some(),
                            "{pattern:?} on {hay:?}, by_inner {by_inner}"
                        );
                    }
                }
            }
        }
    }

    /// Beside a byte that isn't UTF-8, a pattern that can match empty finds the
    /// matches it finds beside a byte it can't match.
    #[test]
    fn a_pattern_that_can_match_empty_hides_no_match() {
        use crate::sub::strmatch::strmatch::{Dialect, Match, StrMatcher};
        const PATTERNS: [&str; 7] = [
            r"\d*",
            r"(\d+)?,?",
            r"(?:1|\d,)*",
            r"[a-z]?\d*?,?",
            r"1*|x",
            r"(?:\d+,?|)",
            r"(?:b1)?\d*",
        ];
        let lines = [
            "1@1,",
            "a1,@",
            "@22@b1",
            "\u{e9}1@\u{20ac}2,@\u{1f600}",
            "x@",
        ];
        let broken: [&[u8]; 6] = [
            b"\x80",
            b"\xbf\x80",
            b"\xff",
            b"\xc3",
            b"\xe2\x82",
            b"\xf0\x9f",
        ];
        let mut read = 0;
        for (pattern, dialect) in PATTERNS.iter().flat_map(|p| {
            use Dialect::{Java, JavaScript, Pcre, Python, Rust};
            [Rust, Java, JavaScript, Python, Pcre].map(|d| (p, d))
        }) {
            // Python and PCRE refuse some patterns that can match empty.
            let Ok(m) = StrMatcher::builder().dialect(dialect).build(pattern) else {
                continue;
            };
            read += 1;
            // Each call's matches, with the searches from inside a character left out.
            let answers = |hay: &[u8], froms: &[usize]| {
                let whole = |c: crate::sub::strmatch::strmatch::Captures| c.get(0);
                let found: Vec<Match> = m.find_iter(hay).collect();
                assert_eq!(m.find_iter(hay).count(), found.len());
                assert_eq!(m.find(hay), found.first().copied());
                assert_eq!(m.is_match(hay), !found.is_empty());
                let from = |at: &usize| {
                    let within = m.find_within(hay, *at, hay.len());
                    assert_eq!(m.try_find_from(hay, *at), Ok(within));
                    assert_eq!(m.captures_at(hay, *at).and_then(whole), within);
                    within
                };
                let groups = m.captures_iter(hay).filter_map(whole).collect();
                [found, groups, froms.iter().filter_map(from).collect()]
            };
            for (line, byte) in lines.iter().flat_map(|l| broken.map(|b| (l, b))) {
                let parts: Vec<&[u8]> = line.as_bytes().split(|&b| b == b'@').collect();
                let (hay, plain) = (parts.join(byte), parts.join(&*vec![1; byte.len()]));
                let shown = format!("{pattern} in {dialect:?} on {}", hay.escape_ascii());
                let froms: Vec<usize> = (0..=hay.len())
                    .filter(|&at| hay.get(at).is_none_or(|b| b & 0xC0 != 0x80))
                    .collect();
                for (got, want) in answers(&hay, &froms).iter().zip(answers(&plain, &froms)) {
                    let full = |all: &[Match]| -> Vec<Match> {
                        all.iter().copied().filter(|m| m.start < m.end).collect()
                    };
                    assert_eq!(full(got), full(&want), "{shown}");
                    // An empty match is before no continuation byte, but in Rust.
                    let split =
                        |m: &&Match| m.start == m.end && m.start > 0 && !froms.contains(&m.start);
                    let split = got.iter().find(split);
                    assert!(
                        split.is_none() || dialect == Dialect::Rust,
                        "{shown}: {split:?}"
                    );
                }
            }
        }
        assert!(read >= 25, "{read} matchers");
        // Where each empty match stands after a broken byte, in Rust and in a dialect that reads characters.
        for (hay, rust, java) in [
            (&b"a1,\xff"[..], &[0, 3, 4][..], &[0, 2, 3, 4][..]),
            (b"\xe2\x82", &[0, 1, 2], &[0, 2]),
            (b"\xff\xc3\xa9", &[0, 1, 2, 3], &[0, 1, 3]),
        ] {
            for (dialect, want) in [(Dialect::Rust, rust), (Dialect::Java, java)] {
                let m = StrMatcher::builder()
                    .dialect(dialect)
                    .build(r"\d*")
                    .unwrap();
                let empty = |m: &Match| m.start == m.end;
                let found: Vec<_> = m.find_iter(hay).filter(empty).map(|m| m.start).collect();
                let whole = |c: crate::sub::strmatch::strmatch::Captures| c.get(0);
                let groups = m.captures_iter(hay).filter_map(whole).filter(empty);
                assert_eq!(found, want, "{dialect:?} on {}", hay.escape_ascii());
                assert!(groups.map(|m| m.start).eq(found), "{dialect:?} groups");
                let within = m.find_within(hay, hay.len(), hay.len());
                assert_eq!(within.map(|m| m.start), Some(hay.len()));
            }
        }
        let m = StrMatcher::builder()
            .dialect(Dialect::Java)
            .build(r"\d*")
            .unwrap();
        let found = m.try_find_from("1\u{e9}1".as_bytes(), 2).unwrap().unwrap();
        assert_eq!((found.start, found.end), (3, 4));
    }

    static TORN: std::sync::LazyLock<CachedRegex> =
        std::sync::LazyLock::new(|| CachedRegex::new(meta::Regex::new("a+").unwrap()));

    static FOUND_IN_TEARDOWN: AtomicUsize = AtomicUsize::new(0);

    /// Searches `TORN` when its thread's thread-locals drop.
    struct SearchOnDrop;

    impl Drop for SearchOnDrop {
        fn drop(&mut self) {
            if let Some(m) = TORN.find("baaa") {
                FOUND_IN_TEARDOWN.store(m.end(), Ordering::SeqCst);
            }
        }
    }

    thread_local! {
        static SEARCH_ON_DROP: SearchOnDrop = const { SearchOnDrop };
    }

    /// A search from a thread-local destructor, whichever order the thread's
    /// thread-locals drop in, finds its match.
    #[test]
    fn a_search_from_a_thread_local_destructor_finds_its_match() {
        thread::spawn(|| {
            SEARCH_ON_DROP.with(|_| ());
            assert!(TORN.is_match("a"));
        })
        .join()
        .unwrap();
        assert_eq!(FOUND_IN_TEARDOWN.load(Ordering::SeqCst), 4);
    }

    /// A search inside an iterator's run takes a second cache, and both go
    /// back: the owner's, and one to the slot.
    #[test]
    fn a_search_inside_a_search_takes_another_cache() {
        for slots in [1, 2] {
            let cached = CachedRegex::with_slots(meta::Regex::new("a+").unwrap(), slots);
            let mut outer = cached.lease(b"ab");
            let inner = cached.find("baaa");
            assert_eq!(inner.map(|m| m.range()), Some(1..4));
            assert_eq!(
                outer.search(&Input::new("ba")).map(|m| m.range()),
                Some(1..2)
            );
            drop(outer);
            assert_eq!(cached.pool.made(), 2, "{slots} slots");
            assert_eq!(cached.pool.spares(), 1, "{slots} slots");
        }
    }
}
