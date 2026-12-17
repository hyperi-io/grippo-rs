// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/payback.rs
// Purpose:   An engine upgrade bought once the work it would have saved covers its build
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An engine upgrade, a DFA or a replanned search, bought once the work it
//! would have saved covers its build.
//!
//! This is rent-or-buy: rent the cheap engine until the rent paid equals the
//! price, then buy, which never pays more than twice the best choice made
//! knowing the future. Work a caller knows is still ahead counts as well,
//! once `cost / TRIAL` is owed, so a job that will clearly pay buys early
//! and one dense line ahead of a long quiet text buys nothing.
//!
//! A matcher holds one [`Payback`] an upgrade, shared by every thread that
//! searches with it. One thread builds, and the rest stay on the cheap
//! engine until the build is set.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// What is owed, as a share `1 / TRIAL` of the cost, before work ahead counts.
pub(crate) const TRIAL: u64 = 8;

/// What an upgrade costs to build and saves a unit of work, in instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Terms {
    pub(crate) cost: u64,
    pub(crate) saving: u32,
}

/// What a caller finds of an upgrade.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum State<'a, T> {
    Built(&'a T),
    /// Not paid for yet, or another thread is building it.
    Wait,
    /// The build gave nothing, so it never comes.
    Never,
}

/// An engine upgrade, bought once its saving covers its build.
#[derive(Debug)]
pub(crate) struct Payback<T> {
    /// Instructions the upgrade would have saved so far.
    owed: AtomicU64,
    /// Instructions it would have saved had all the work counted, saving or not.
    whole: AtomicU64,
    /// Set by the one thread that builds.
    claimed: AtomicBool,
    built: OnceLock<Option<T>>,
}

impl<T> Default for Payback<T> {
    fn default() -> Self {
        Self {
            owed: AtomicU64::new(0),
            whole: AtomicU64::new(0),
            claimed: AtomicBool::new(false),
            built: OnceLock::new(),
        }
    }
}

impl<T> Payback<T> {
    /// The upgrade if it is built.
    #[inline]
    pub(crate) fn get(&self) -> Option<&T> {
        self.built.get().and_then(Option::as_ref)
    }

    /// Whether the build has run, whatever it gave.
    pub(crate) fn settled(&self) -> bool {
        self.built.get().is_some()
    }

    /// Counts `done` units of work on the cheap engine, and builds on the
    /// call where what is owed, plus `ahead()` units once `cost / TRIAL` is
    /// owed, covers `terms.cost`. `ahead` gives the work the caller knows is
    /// left, and runs only past the trial.
    #[cold]
    #[inline(never)]
    pub(crate) fn settle(
        &self,
        terms: Terms,
        done: u64,
        ahead: impl FnOnce() -> u64,
        build: impl FnOnce() -> Option<T>,
    ) -> State<'_, T> {
        if self.built.get().is_none() {
            let add = u64::from(terms.saving).saturating_mul(done);
            let before = self.owed.fetch_add(add, Ordering::Relaxed);
            let owed = before.checked_add(add).unwrap_or_else(|| {
                self.owed.store(u64::MAX, Ordering::Relaxed);
                u64::MAX
            });
            let coming = if owed >= terms.cost / TRIAL {
                u64::from(terms.saving).saturating_mul(ahead())
            } else {
                0
            };
            if owed.saturating_add(coming) >= terms.cost
                && !self.claimed.swap(true, Ordering::Relaxed)
            {
                let _ = self.built.set(build());
            }
        }
        self.state()
    }

    /// Counts `done` units of all work, saving or not, and settles on no build
    /// once that work, had it all saved, would have paid the cost `TRIAL`
    /// times over: the share that did save is then under `1 / TRIAL`.
    #[cold]
    #[inline(never)]
    pub(crate) fn decline(&self, terms: Terms, done: u64) -> State<'_, T> {
        if self.built.get().is_none() {
            let add = u64::from(terms.saving).saturating_mul(done);
            let whole = self
                .whole
                .fetch_add(add, Ordering::Relaxed)
                .saturating_add(add);
            if whole >= terms.cost.saturating_mul(TRIAL)
                && !self.claimed.swap(true, Ordering::Relaxed)
            {
                let _ = self.built.set(None);
            }
        }
        self.state()
    }

    /// The upgrade, built now if it isn't.
    #[cfg(test)]
    pub(crate) fn force(&self, build: impl FnOnce() -> Option<T>) -> Option<&T> {
        self.built.get_or_init(build).as_ref()
    }

    /// What a caller finds of the upgrade, with one read.
    #[inline]
    pub(crate) fn state(&self) -> State<'_, T> {
        match self.built.get() {
            None => State::Wait,
            Some(None) => State::Never,
            Some(Some(t)) => State::Built(t),
        }
    }
}

impl<T: Clone> Clone for Payback<T> {
    /// A clone taken while another thread builds keeps what is owed and no
    /// claim, so its next settle builds its own.
    fn clone(&self) -> Self {
        Self {
            owed: AtomicU64::new(self.owed.load(Ordering::Relaxed)),
            whole: AtomicU64::new(self.whole.load(Ordering::Relaxed)),
            claimed: AtomicBool::new(false),
            built: self.built.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Payback, State, Terms};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn it_builds_once_the_saving_covers_the_cost() {
        // (cost, saving, done, ahead, built after one settle)
        let cases: [(u64, u32, u64, u64, bool); 9] = [
            (0, 0, 0, 0, true),
            (100, 0, u64::MAX, u64::MAX, false),
            (100, 10, 9, 0, false),
            (100, 10, 10, 0, true),
            (800, 10, 9, 1_000, false),
            (800, 10, 10, 70, true),
            (800, 10, 10, 69, false),
            (u64::MAX, u32::MAX, 1, u64::MAX, false),
            (u64::MAX, u32::MAX, u64::MAX, 0, true),
        ];
        for (cost, saving, done, ahead, built) in cases {
            let p = Payback::<u8>::default();
            let state = p.settle(Terms { cost, saving }, done, || ahead, || Some(1));
            assert_eq!(
                matches!(state, State::Built(&1)),
                built,
                "{cost} {saving} {done} {ahead}"
            );
        }
    }

    #[test]
    fn owed_work_adds_up_across_settles() {
        let p = Payback::<u8>::default();
        let terms = Terms {
            cost: 100,
            saving: 10,
        };
        for _ in 0..9 {
            assert_eq!(p.settle(terms, 1, || 0, || Some(1)), State::Wait);
        }
        assert_eq!(p.settle(terms, 1, || 0, || Some(1)), State::Built(&1));
        assert_eq!(p.get(), Some(&1));
    }

    #[test]
    fn a_build_that_gives_nothing_is_never_tried_again() {
        let p = Payback::<u8>::default();
        let terms = Terms { cost: 0, saving: 1 };
        assert_eq!(p.settle(terms, 1, || 0, || None), State::Never);
        assert_eq!(p.settle(terms, 1, || 0, || Some(1)), State::Never);
        assert!(p.settled());
        assert_eq!(p.get(), None);
    }

    #[test]
    fn eight_threads_build_once() {
        let p = Payback::<u8>::default();
        let builds = AtomicUsize::new(0);
        let terms = Terms {
            cost: 1_000,
            saving: 1,
        };
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..1_000 {
                        let _ = p.settle(
                            terms,
                            1,
                            || 0,
                            || {
                                builds.fetch_add(1, Ordering::Relaxed);
                                Some(1)
                            },
                        );
                    }
                });
            }
        });
        assert_eq!(builds.load(Ordering::Relaxed), 1);
        assert_eq!(p.get(), Some(&1));
    }

    #[test]
    fn a_clone_mid_build_builds_its_own() {
        let p = Payback::<u8>::default();
        p.claimed.store(true, Ordering::Relaxed);
        let terms = Terms { cost: 1, saving: 1 };
        assert_eq!(p.settle(terms, 1, || 0, || Some(1)), State::Wait);
        let copy = p.clone();
        assert_eq!(copy.settle(terms, 0, || 0, || Some(2)), State::Built(&2));
        assert_eq!(p.get(), None);
    }
}
