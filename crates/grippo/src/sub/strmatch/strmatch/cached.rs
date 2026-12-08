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

use crate::sub::kernel::kernel::pool::{Guard, Pool};
use regex_automata::meta::{self, Cache};
use regex_automata::util::captures::{Captures, GroupInfo};
use regex_automata::util::primitives::{NonMaxUsize, PatternID};
use regex_automata::{Input, Match};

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
            regex,
            pool: Pool::new(),
            shortest: 0,
            once: false,
        }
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

    /// Whether a run of non-overlapping matches holds one at most.
    #[inline]
    pub(super) const fn is_once(&self) -> bool {
        self.once
    }

    /// `regex` with `slots` slots, rounded up to a power of two.
    #[cfg(test)]
    const fn with_slots(regex: meta::Regex, slots: usize) -> Self {
        Self {
            regex,
            pool: Pool::with_slots(slots),
            shortest: 0,
            once: false,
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

    /// A cache for this thread.
    #[inline]
    pub fn lease(&self) -> Lease<'_> {
        Lease {
            regex: &self.regex,
            cache: self.pool.get(|| self.regex.create_cache()),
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
        // Inlined into `Plan::is_match`: with the take outlined, `input` is
        // stored for it ahead of the owner's check, 6 instructions a call.
        self.pool.with_inline(
            || self.regex.create_cache(),
            |cache| self.regex.is_match_with(cache, &input),
        )
    }

    /// [`meta::Regex::find`].
    #[inline]
    #[must_use]
    pub fn find<'h>(&self, input: impl Into<Input<'h>>) -> Option<Match> {
        self.search(&input.into())
    }

    /// [`meta::Regex::search`].
    #[inline]
    #[must_use]
    pub fn search(&self, input: &Input<'_>) -> Option<Match> {
        if self.too_short(input) {
            return None;
        }
        self.with(|regex, cache| regex.search_with(cache, input))
    }

    /// [`meta::Regex::search_captures`].
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline], `captures_into` called it and stored its input for the call"
    )]
    pub fn search_captures(&self, input: &Input<'_>, caps: &mut Captures) {
        let mut cache = self.pool.get(|| self.regex.create_cache());
        self.regex.search_captures_with(&mut cache, input, caps);
    }

    /// [`meta::Regex::search_slots`].
    #[inline]
    pub fn search_slots(
        &self,
        input: &Input<'_>,
        slots: &mut [Option<NonMaxUsize>],
    ) -> Option<PatternID> {
        self.with(|regex, cache| regex.search_slots_with(cache, input, slots))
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
                                let mut lease = cached.lease();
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
            let mut outer = cached.lease();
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
