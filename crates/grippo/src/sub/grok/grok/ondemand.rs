// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/ondemand.rs
// Purpose:   A parser's optional engine, built once the lines that ask have repaid it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An optional engine a parser builds once the lines that asked for it have
//! repaid the build, under a cap on builds running at once across every
//! parser. No line waits on a build: one that finds it running, done with
//! none, or the builders full takes the parser's other engines.
//!
//! This is the kernel's `Payback` rent-or-buy over a build that has to hold a
//! slot: the lines that ask before the build pays run the engines the parser
//! has, so a short job never pays for an engine only a long one repays.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::sub::kernel::kernel::payback::Terms;

/// The build has not started, is running on a thread, or is over, with a
/// value or none.
const IDLE: u8 = 0;
const BUILDING: u8 = 1;
const DONE: u8 = 2;

/// The most builds running at once across every parser. A table build holds
/// a DFA cache of up to 16 MiB beside its NFA and parsed patterns, so first
/// use of many parsers at once would grow memory and CPU with their count.
pub(super) const MAX_BUILDERS: usize = 2;

/// Lines a parser that was refused a build slot lets pass before it asks again.
const RETRY_AFTER: u32 = 64;

/// Builds running now.
static BUILDERS: AtomicUsize = AtomicUsize::new(0);

/// The most builds that ran at once, for a test.
#[cfg(test)]
pub(super) static PEAK_BUILDERS: AtomicUsize = AtomicUsize::new(0);

/// Terms of a build that needs no repaying: the first line that asks builds.
pub(super) const AT_ONCE: Terms = Terms { cost: 0, saving: 0 };

/// A build slot, given back when it drops.
struct Slot;

impl Slot {
    /// A slot, or `None` while [`MAX_BUILDERS`] builds are running. Never waits.
    fn take() -> Option<Self> {
        let before = BUILDERS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_BUILDERS).then_some(n + 1)
            })
            .ok()?;
        #[cfg(test)]
        PEAK_BUILDERS.fetch_max(before + 1, Ordering::Relaxed);
        #[cfg(not(test))]
        let _ = before;
        Some(Self)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        BUILDERS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A value built once the lines that ask for it have repaid the build.
pub(super) struct OnDemand<T> {
    value: OnceLock<T>,
    /// Where the build is: [`IDLE`], [`BUILDING`] or [`DONE`].
    build: AtomicU8,
    /// Lines to let pass before asking for a build slot again.
    wait: AtomicU32,
    /// Instructions the value would have saved the lines that asked so far.
    owed: AtomicU64,
}

impl<T> OnDemand<T> {
    pub(super) const fn new() -> Self {
        Self {
            value: OnceLock::new(),
            build: AtomicU8::new(IDLE),
            wait: AtomicU32::new(0),
            owed: AtomicU64::new(0),
        }
    }

    /// The value once built. Each line that asks owes `terms.saving`, and the
    /// first to find `terms.cost` owed builds it with `make`. A line that asks
    /// before that, while the build runs, after `make` gave none, or while
    /// [`MAX_BUILDERS`] builds are running elsewhere gets `None`. A parser
    /// refused a slot asks again after [`RETRY_AFTER`] lines.
    #[inline]
    pub(super) fn get_or_build(
        &self,
        terms: Terms,
        make: impl FnOnce() -> Option<T>,
    ) -> Option<&T> {
        if let Some(value) = self.value.get() {
            return Some(value);
        }
        if self.build.load(Ordering::Acquire) != IDLE {
            return None;
        }
        self.build_now(terms, make)
    }

    /// Whether the lines that have asked, this one included, would have saved
    /// `terms.cost`.
    fn paid(&self, terms: Terms) -> bool {
        if terms.cost == 0 {
            return true;
        }
        let add = u64::from(terms.saving);
        self.owed
            .fetch_add(add, Ordering::Relaxed)
            .saturating_add(add)
            >= terms.cost
    }

    #[cold]
    #[inline(never)]
    fn build_now(&self, terms: Terms, make: impl FnOnce() -> Option<T>) -> Option<&T> {
        if !self.paid(terms) || self.skip_line() {
            return None;
        }
        let Some(slot) = Slot::take() else {
            self.wait.store(RETRY_AFTER, Ordering::Relaxed);
            return None;
        };
        let starts = self
            .build
            .compare_exchange(IDLE, BUILDING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if !starts {
            return None;
        }
        if let Some(value) = make() {
            let _ = self.value.set(value);
        }
        self.build.store(DONE, Ordering::Release);
        drop(slot);
        self.value.get()
    }

    /// Whether this line is one a refused parser lets pass. One conditional
    /// update, so threads at zero can't wrap the count round.
    fn skip_line(&self) -> bool {
        self.wait
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }

    /// Whether the value has been built, for a test.
    #[cfg(test)]
    pub(super) fn built(&self) -> bool {
        self.value.get().is_some()
    }

    /// Pretend another thread is building, for a test.
    #[cfg(test)]
    pub(super) fn pretend_building(&self) {
        self.build.store(BUILDING, Ordering::Release);
    }

    /// Set the lines to let pass and count them down from threads, for a test.
    #[cfg(test)]
    pub(super) fn count_down_from(&self, lines: u32, threads: usize) -> (u32, u32)
    where
        T: Send + Sync,
    {
        self.wait.store(lines, Ordering::Relaxed);
        let passed = AtomicU32::new(0);
        let barrier = std::sync::Barrier::new(threads);
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    barrier.wait();
                    while self.skip_line() {
                        passed.fetch_add(1, Ordering::Relaxed);
                    }
                    // Past zero, a line passes nothing.
                    for _ in 0..1000 {
                        assert!(!self.skip_line());
                    }
                });
            }
        });
        (
            passed.load(Ordering::Relaxed),
            self.wait.load(Ordering::Relaxed),
        )
    }
}
