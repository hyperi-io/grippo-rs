// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/route.rs
// Purpose:   Two ways to do one job, picked from what each has cost of late
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Two ways to do one job, picked from what each has cost of late.
//!
//! A [`Routes`] keeps a running estimate of each way's cost a KiB of input,
//! from work its caller counts. Jobs take the way that costs less, a switch
//! waits until the other way costs [`MARGIN`] less, and every [`SAMPLE`]th
//! job on a thread takes the other way so its estimate follows the stream.
//! Estimates move only on a sample and the job before it, so threads sharing
//! a [`Routes`] rarely write to it. memchr's prefilter state, which turns a
//! prefilter off once it stops paying, is the prior art.

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed};

/// Jobs a thread runs between samples: a prime, so a thread taking turns
/// over several choosers samples each in turn, and rare enough that the
/// dearest sample in `instr_find_agree`, a search at 3.7 times the scan,
/// adds 0.3%.
pub(crate) const SAMPLE: u32 = 1021;

/// How much less, as a shift, the other way must cost before jobs switch:
/// 1/32, since ways within 3% cost the same and either gives the same answer.
const MARGIN: u32 = 5;

/// An estimate's weight on the job it learns from, as a shift. At 1/4 an
/// endpoint agent's log of mixed records took the dearer way 2 reads in 5.
const LEARN: u32 = 3;

/// An estimate before its way has run.
const UNTRIED: u32 = 0;

thread_local! {
    /// The thread's jobs left before its next sample.
    static TICK: Cell<u32> = const { Cell::new(SAMPLE) };
}

/// Which of two ways a job takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    First,
    Second,
}

impl Way {
    const fn index(self) -> usize {
        match self {
            Self::First => 0,
            Self::Second => 1,
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::First => Self::Second,
            Self::Second => Self::First,
        }
    }
}

/// The way a job takes, and whether its cost goes back with [`Routes::learn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pick {
    pub(crate) way: Way,
    pub(crate) learn: bool,
}

/// Two ways to do one job and what each has cost of late, shared by every
/// thread that does it.
#[derive(Debug)]
pub(crate) struct Routes {
    /// Each way's cost in instructions a KiB, [`UNTRIED`] before it runs.
    cost: [AtomicU32; 2],
    /// The way jobs take, as [`Way::index`].
    on: AtomicU8,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            cost: [AtomicU32::new(UNTRIED), AtomicU32::new(UNTRIED)],
            on: AtomicU8::new(0),
        }
    }
}

impl Clone for Routes {
    fn clone(&self) -> Self {
        Self {
            cost: [
                AtomicU32::new(self.cost[0].load(Relaxed)),
                AtomicU32::new(self.cost[1].load(Relaxed)),
            ],
            on: AtomicU8::new(self.on.load(Relaxed)),
        }
    }
}

impl Routes {
    #[inline]
    pub(crate) fn pick(&self) -> Pick {
        let on = self.on();
        let tick = TICK.with(|t| {
            let left = t.get() - 1;
            t.set(if left == 0 { SAMPLE } else { left });
            left
        });
        let untried = self.cost[on.index()].load(Relaxed) == UNTRIED;
        if tick > 1 && !untried && self.cost[on.other().index()].load(Relaxed) != UNTRIED {
            return Pick {
                way: on,
                learn: false,
            };
        }
        std::hint::cold_path();
        // The first job and the job before a sample learn for the way jobs
        // take, so a one-job stream never pays for the other way.
        let way = if tick == 1 || untried { on } else { on.other() };
        Pick { way, learn: true }
    }

    /// Notes that a job of `bytes` bytes cost `cost` taking `way`, and moves
    /// jobs to the other way once it costs [`MARGIN`] less.
    #[cold]
    #[inline(never)]
    pub(crate) fn learn(&self, way: Way, cost: u64, bytes: usize) {
        let kib = u64::try_from(bytes.max(1)).unwrap_or(u64::MAX);
        let rate = u32::try_from(cost.saturating_mul(1024) / kib)
            .unwrap_or(u32::MAX)
            .max(1);
        let slot = &self.cost[way.index()];
        let was = slot.load(Relaxed);
        let now = if was == UNTRIED {
            rate
        } else {
            let (was, rate) = (u64::from(was), u64::from(rate));
            let mixed = was - (was >> LEARN) + (rate >> LEARN);
            u32::try_from(mixed).unwrap_or(u32::MAX).max(1)
        };
        slot.store(now, Relaxed);
        let on = self.on();
        let mine = self.cost[on.index()].load(Relaxed);
        let theirs = self.cost[on.other().index()].load(Relaxed);
        if mine != UNTRIED && theirs != UNTRIED && theirs < mine - (mine >> MARGIN) {
            self.on.store(u8::from(on == Way::First), Relaxed);
        }
    }

    #[inline]
    pub(crate) fn on(&self) -> Way {
        if self.on.load(Relaxed) == 0 {
            Way::First
        } else {
            Way::Second
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Routes, SAMPLE, Way};

    /// Runs `jobs` jobs of 512 bytes that cost `first` or `second`, and gives
    /// the share that took the dearer way.
    fn run(routes: &Routes, jobs: u32, (first, second): (u64, u64)) -> f64 {
        let mut dear = 0;
        for _ in 0..jobs {
            let pick = routes.pick();
            let cost = if pick.way == Way::First {
                first
            } else {
                second
            };
            dear += u32::from(cost > first.min(second));
            if pick.learn {
                routes.learn(pick.way, cost, 512);
            }
        }
        f64::from(dear) / f64::from(jobs)
    }

    #[test]
    fn jobs_settle_on_the_cheaper_way() {
        // (first's cost, second's cost, the way jobs settle on)
        let cases = [
            (100, 1_000, Way::First),
            (1_000, 100, Way::Second),
            (1_000, 900, Way::Second),
            (u64::MAX, 1, Way::Second),
            (0, 1, Way::First),
            (0, 0, Way::First),
        ];
        for (first, second, settled) in cases {
            let routes = Routes::default();
            let dear = run(&routes, SAMPLE * 8, (first, second));
            assert_eq!(routes.on(), settled, "{first} {second}");
            assert!(
                dear < 0.01,
                "{first} {second}: {dear} of jobs took the dearer way"
            );
        }
    }

    #[test]
    fn jobs_follow_a_stream_whose_costs_turn_over() {
        let routes = Routes::default();
        run(&routes, SAMPLE * 4, (100, 1_000));
        assert_eq!(routes.on(), Way::First);
        run(&routes, SAMPLE * 8, (1_000, 100));
        assert_eq!(routes.on(), Way::Second);
    }

    #[test]
    fn ways_within_the_margin_stay_put() {
        let routes = Routes::default();
        run(&routes, SAMPLE * 2, (1_000, 1_000));
        let on = routes.on();
        run(&routes, SAMPLE * 8, (1_000, 990));
        run(&routes, SAMPLE * 8, (990, 1_000));
        assert_eq!(routes.on(), on);
    }

    #[test]
    fn eight_threads_share_one_chooser() {
        let routes = Routes::default();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| run(&routes, SAMPLE * 4, (1_000, 100)));
            }
        });
        assert_eq!(routes.on(), Way::Second);
    }
}
