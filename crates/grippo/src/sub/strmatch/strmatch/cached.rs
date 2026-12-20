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
use crate::sub::kernel::kernel::pool::{Guard, Pool};
use regex_automata::meta::{self, Cache};
use regex_automata::util::captures::{Captures, GroupInfo};
use regex_automata::util::primitives::{NonMaxUsize, PatternID};
use regex_automata::{Input, Match};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

/// [`CachedRegex::pick`]: search the top rung bought, this regex, or count
/// towards the rungs above.
const TOP: u8 = 0;
const OWN: u8 = 1;
const WAIT: u8 = 2;

/// A [`meta::Regex`] whose searches take a cache from its pool and give it
/// back after.
#[derive(Debug)]
pub struct CachedRegex {
    regex: meta::Regex,
    pool: Pool<Cache>,
    /// The fewest bytes a match spans. A shorter span finds none without a
    /// cache, as `meta::Regex` checks before it takes one from its own pool.
    shortest: usize,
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
}

/// A cache from a regex's pool, for one search or one iterator's run, given
/// back when this drops.
#[derive(Debug)]
pub struct Lease<'r> {
    regex: &'r meta::Regex,
    cache: Guard<'r, Cache>,
}

impl Lease<'_> {
    /// The regex and this lease's cache, for a loop that reads the guard once.
    #[inline]
    pub fn parts(&mut self) -> (&meta::Regex, &mut Cache) {
        (self.regex, &mut *self.cache)
    }

    /// [`meta::Regex::search`] on this lease's cache.
    #[inline]
    pub fn search(&mut self, input: &Input<'_>) -> Option<Match> {
        self.regex.search_with(&mut self.cache, input)
    }

    /// [`meta::Regex::search_captures`] on this lease's cache.
    #[inline]
    pub fn search_captures(&mut self, input: &Input<'_>, caps: &mut Captures) {
        self.regex
            .search_captures_with(&mut self.cache, input, caps);
    }

    /// [`meta::Regex::search_slots`] on this lease's cache.
    #[inline]
    pub fn search_slots(
        &mut self,
        input: &Input<'_>,
        slots: &mut [Option<NonMaxUsize>],
    ) -> Option<PatternID> {
        self.regex.search_slots_with(&mut self.cache, input, slots)
    }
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
            once: false,
            pick: AtomicU8::new(OWN),
            bought: OnceLock::new(),
            next: None,
        }
    }

    /// `self`, searching with the rung `next` once it is bought.
    #[must_use]
    pub(super) fn next(mut self, next: Option<Box<Upgrade<Self>>>) -> Self {
        self.pick = AtomicU8::new(if next.is_some() { WAIT } else { OWN });
        self.next = next;
        self
    }

    /// The rung above, where there is one.
    #[cfg(test)]
    pub(super) fn upgrade(&self) -> Option<&Upgrade<Self>> {
        self.next.as_deref()
    }

    /// The regex a search of `bytes` runs on: the top rung bought.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "one read before the search, which must inline as it did with no upgrade"
    )]
    pub(super) fn engine(&self, bytes: usize) -> &Self {
        self.settled().unwrap_or_else(|| self.picked_unknown(bytes))
    }

    /// [`Self::picked`] for a search counted before it runs.
    #[cold]
    #[inline(never)]
    fn picked_unknown(&self, bytes: usize) -> &Self {
        self.picked(bytes, Found::Unknown)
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
        if let Some(this) = self.settled() {
            return this;
        }
        self.next
            .as_deref()
            .and_then(Upgrade::get)
            .map_or(self, Self::current)
    }

    /// Whether a rung above may still be bought.
    fn waiting(&self) -> bool {
        self.pick.load(Ordering::Relaxed) == WAIT
    }

    /// The top rung once no rung above can be bought and this thread sees
    /// it, `None` before.
    fn top(&self) -> Option<&Self> {
        match self.pick.load(Ordering::Acquire) {
            TOP => self.bought.get().map(|bought| &**bought),
            OWN => Some(self),
            _ => None,
        }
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
        self.settle_pick(next.engine_found(bytes, found), bytes, found)
    }

    /// The regex to search with, given the rung `above` once built, and
    /// `pick` written once no rung above it can be bought. `OWN` is written
    /// only for a declined purchase, so a build another thread finished
    /// after `found` was read still gets picked.
    pub(super) fn settle_pick<'a>(
        &'a self,
        above: Option<&'a Self>,
        bytes: usize,
        found: Found,
    ) -> &'a Self {
        if let Some(up) = above {
            let search = if up.waiting() {
                up.picked(bytes, found)
            } else {
                up.current()
            };
            let Some(top) = up.top() else {
                return search;
            };
            // The copy shares the top rung's regex and starts its own pool.
            let bought = self.bought.get_or_init(|| {
                Box::new(
                    Self::new(top.regex.clone())
                        .shortest(top.shortest)
                        .once(top.once)
                        .by_inner(top.by_inner),
                )
            });
            // Release, so a thread that reads `TOP` in `top` sees `bought`.
            self.pick.store(TOP, Ordering::Release);
            return bought;
        }
        if self.next.as_deref().is_some_and(Upgrade::declined) {
            self.pick.store(OWN, Ordering::Relaxed);
        }
        self
    }

    /// `self`, finding no match in a span shorter than `shortest` bytes
    /// before it takes a cache. `shortest` must be at most the fewest bytes
    /// any match of the regex spans.
    #[must_use]
    pub(super) const fn shortest(mut self, shortest: usize) -> Self {
        self.shortest = shortest;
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

    /// `regex` with `slots` slots, rounded up to a power of two.
    #[cfg(test)]
    const fn with_slots(regex: meta::Regex, slots: usize) -> Self {
        Self {
            by_inner: false,
            regex,
            pool: Pool::with_slots(slots),
            shortest: 0,
            once: false,
            pick: AtomicU8::new(OWN),
            bought: OnceLock::new(),
            next: None,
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

    /// A cache for this thread, for a run over `bytes` bytes.
    #[inline]
    pub fn lease(&self, bytes: usize) -> Lease<'_> {
        let this = self.engine(bytes);
        Lease {
            regex: &this.regex,
            cache: this.pool.get(|| this.regex.create_cache()),
        }
    }

    /// `f` on a cache from the pool, given back when it returns.
    #[inline]
    fn with<R>(&self, f: impl FnOnce(&meta::Regex, &mut Cache) -> R) -> R {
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
        // The whole span counts before the search, as counting after it cost 6 instructions a call.
        let this = self.engine(input.get_span().len());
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

    /// [`meta::Regex::find`] on this regex as it stands, its pool take kept
    /// apart from [`Self::search`]'s so it inlines into `Plan`'s finds.
    /// `Plan` picks it with [`Self::engine`], counting the whole haystack
    /// before the search, as a count after it put the pool take out of line.
    #[inline]
    #[must_use]
    pub(super) fn find_picked(&self, hay: &[u8]) -> Option<Match> {
        let input = Input::new(hay);
        if self.too_short(&input) {
            return None;
        }
        self.with(|regex, cache| regex.search_with(cache, &input))
    }

    /// [`meta::Regex::search_captures`].
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline], `captures_into` called it and stored its input for the call"
    )]
    pub fn search_captures(&self, input: &Input<'_>, caps: &mut Captures) {
        let this = self.engine(input.get_span().len());
        let mut cache = this.pool.get(|| this.regex.create_cache());
        this.regex.search_captures_with(&mut cache, input, caps);
    }

    /// [`meta::Regex::search_slots`].
    #[inline]
    pub fn search_slots(
        &self,
        input: &Input<'_>,
        slots: &mut [Option<NonMaxUsize>],
    ) -> Option<PatternID> {
        self.engine(input.get_span().len())
            .with(|regex, cache| regex.search_slots_with(cache, input, slots))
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
                                let mut lease = cached.lease(hay.len());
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
        let cached = CachedRegex::new(meta::Regex::new(r"\d{3}").unwrap()).shortest(3);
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
            let mut outer = cached.lease(2);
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
