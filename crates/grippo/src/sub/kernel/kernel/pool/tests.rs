// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/pool/tests.rs
// Purpose:   Tests for the bounded pool: owner hand-on, slot probing, the cap
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Barrier, mpsc};
use std::thread;

use super::*;

fn value() -> Vec<u8> {
    vec![0; 8]
}

/// Which value a guard holds.
fn addr(guard: &Guard<'_, Vec<u8>>) -> usize {
    std::ptr::from_ref::<Vec<u8>>(guard).addr()
}

/// The ways to take a value: a guard, or a borrow for a closure.
#[derive(Clone, Copy, Debug)]
enum Take {
    Get,
    With,
    WithInline,
}

const TAKES: [Take; 3] = [Take::Get, Take::With, Take::WithInline];

impl Take {
    /// Which value a take from `pool` gets, with `during` run while it's out.
    fn addr<R>(self, pool: &Pool<Vec<u8>>, during: impl FnOnce() -> R) -> usize {
        match self {
            Self::Get => {
                let guard = pool.get(value);
                during();
                addr(&guard)
            }
            Self::With => pool.with(value, |v| {
                during();
                std::ptr::from_ref::<Vec<u8>>(v).addr()
            }),
            Self::WithInline => pool.with_inline(value, |v| {
                during();
                std::ptr::from_ref::<Vec<u8>>(v).addr()
            }),
        }
    }
}

/// Runs `f` on a new thread and waits for its thread-locals to drop.
fn on_a_thread_that_exits<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    thread::scope(|scope| scope.spawn(f).join().unwrap())
}

/// Ids run out with a panic, on every allocation after the last, and never
/// wrap onto the reserved values.
#[test]
fn thread_ids_run_out_without_wrapping() {
    let counter = AtomicUsize::new(usize::MAX - 1);
    assert_eq!(next_id(&counter), usize::MAX - 1);
    for _ in 0..2 {
        assert!(catch_unwind(|| next_id(&counter)).is_err());
    }
    assert_eq!(counter.load(Ordering::Relaxed), usize::MAX);
    let fresh = AtomicUsize::new(IN_USE + 1);
    assert!((0..1000).all(|_| next_id(&fresh) > IN_USE));
}

/// A slot count rounds up to a power of two and stops at `MAX_SLOTS`, however
/// many are asked for.
#[test]
fn a_slot_count_rounds_up_and_stops_at_the_cap() {
    // (slots asked for, slots made)
    for (asked, made) in [
        (1, 1),
        (3, 4),
        (MAX_SLOTS, MAX_SLOTS),
        (MAX_SLOTS + 1, MAX_SLOTS),
        (1000, MAX_SLOTS),
        (usize::MAX, MAX_SLOTS),
    ] {
        let pool: Pool<Vec<u8>> = Pool::with_slots(asked);
        assert_eq!(pool.shards().len(), made, "{asked} slots asked for");
    }
}

/// A take inside the owner's `make` gets a value of its own from the slots.
#[test]
fn a_take_inside_make_gets_its_own_value() {
    let pool = Pool::with_slots(2);
    let outer = pool.get(|| {
        let inner = pool.get(value);
        assert_eq!(inner.len(), 8);
        vec![1; 8]
    });
    assert_eq!(outer[0], 1);
    let first = addr(&outer);
    drop(outer);
    assert_eq!((pool.made(), pool.spares()), (2, 1));
    let again = pool.get(value);
    assert_eq!((addr(&again), again[0]), (first, 1));
    assert_eq!(pool.made(), 2);
}

/// A claim whose `make` panics leaves the owner path unused: later takes, on
/// the thread and after it exits, get values from the slots.
#[test]
fn a_make_that_panics_leaves_no_empty_value() {
    let pool = Pool::with_slots(2);
    on_a_thread_that_exits(|| {
        let failed = catch_unwind(AssertUnwindSafe(|| {
            drop(pool.get(|| -> Vec<u8> { panic!("make fails") }));
        }));
        assert!(failed.is_err());
        assert_eq!(pool.get(value).len(), 8);
    });
    on_a_thread_that_exits(|| assert_eq!(pool.get(value).len(), 8));
    assert_eq!((pool.made(), pool.spares()), (2, 1));
}

/// A panic while the owner's value is out gives it back: the next take gets
/// the same value and makes none.
#[test]
fn a_panic_while_the_owners_value_is_out_gives_it_back() {
    for take in TAKES {
        let pool = Pool::with_slots(2);
        on_a_thread_that_exits(|| {
            let first = take.addr(&pool, || ());
            let failed = catch_unwind(AssertUnwindSafe(|| {
                take.addr(&pool, || panic!("the search fails"));
            }));
            assert!(failed.is_err());
            assert_eq!(take.addr(&pool, || ()), first, "{take:?}");
        });
        assert_eq!((pool.made(), pool.spares()), (1, 0), "{take:?}");
    }
}

/// Threads racing to take an exited owner's value: one gets it and the others
/// make their own.
#[test]
fn one_of_many_racing_takes_gets_an_exited_owners_value() {
    let threads = 8;
    let pool = Pool::with_slots(16);
    let first = on_a_thread_that_exits(|| addr(&pool.get(value)));
    let (start, held) = (Barrier::new(threads), Barrier::new(threads));
    let got: Vec<usize> = thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    let guard = pool.get(value);
                    held.wait();
                    addr(&guard)
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    assert_eq!(got.iter().filter(|&&a| a == first).count(), 1);
    assert_eq!(pool.made(), threads);
}

/// A guard sent to another thread keeps the owner's value out while its owner
/// thread exits, and the value goes to the next caller once it drops.
#[test]
fn a_guard_sent_away_holds_the_value_past_its_owners_exit() {
    let pool = Pool::with_slots(4);
    let (send, receive) = mpsc::channel();
    let pool = &pool;
    let first = on_a_thread_that_exits(move || {
        let guard = pool.get(value);
        let first = addr(&guard);
        send.send(guard).unwrap();
        first
    });
    let held = receive.recv().unwrap();
    let other = pool.get(value);
    assert_ne!(addr(&other), first);
    drop(held);
    let reclaimed = pool.get(value);
    assert_eq!(addr(&reclaimed), first);
    drop((other, reclaimed));
    assert_eq!(pool.made(), 2);
}

/// A pool for each way to take and order of thread-local registration.
static TORN: [Pool<Vec<u8>>; 6] = [const { Pool::with_slots(2) }; 6];

static PHASE: AtomicUsize = AtomicUsize::new(0);

static FIRST: AtomicUsize = AtomicUsize::new(0);

static IN_TEARDOWN: AtomicUsize = AtomicUsize::new(0);

/// Takes from this phase's pool when its thread's thread-locals drop.
struct TakeOnDrop;

impl Drop for TakeOnDrop {
    fn drop(&mut self) {
        let phase = PHASE.load(Ordering::SeqCst);
        let at = TAKES[phase / 2].addr(&TORN[phase], || ());
        IN_TEARDOWN.store(at, Ordering::SeqCst);
    }
}

thread_local! {
    static TAKE_ON_DROP: TakeOnDrop = const { TakeOnDrop };
}

/// A take from a thread-local destructor gets the thread's own value and
/// makes none, whether it runs before the thread's id is retired or after.
#[test]
fn a_take_in_thread_teardown_gets_the_threads_value() {
    let phases = TAKES
        .into_iter()
        .flat_map(|take| [(take, true), (take, false)]);
    for (phase, (take, before)) in phases.enumerate() {
        PHASE.store(phase, Ordering::SeqCst);
        let pool = &TORN[phase];
        thread::spawn(move || {
            if before {
                TAKE_ON_DROP.with(|_| ());
            }
            FIRST.store(take.addr(pool, || ()), Ordering::SeqCst);
            if !before {
                TAKE_ON_DROP.with(|_| ());
            }
        })
        .join()
        .unwrap();
        let (first, last) = (
            FIRST.load(Ordering::SeqCst),
            IN_TEARDOWN.load(Ordering::SeqCst),
        );
        let case = format!("{take:?}, registered before the first take: {before}");
        assert_eq!(last, first, "{case}");
        assert_eq!(pool.made(), 1, "{case}");
    }
}

/// Once the owner thread exits, a quiet caller on another thread takes its
/// value and makes none, for a thread that can own and one that can't.
#[test]
fn an_exited_owners_value_goes_to_the_next_caller() {
    // (the next caller can own, spares left)
    for take in TAKES {
        for (can_own, spares) in [(true, 0), (false, 1)] {
            let pool = Pool::with_slots(4);
            let first = on_a_thread_that_exits(|| take.addr(&pool, || ()));
            assert_eq!(pool.made(), 1);
            on_a_thread_that_exits(|| {
                let _ = id();
                CAN_OWN.set(can_own);
                for _ in 0..100 {
                    assert_eq!(take.addr(&pool, || ()), first);
                }
            });
            let case = format!("{take:?}, can own: {can_own}");
            assert_eq!(pool.made(), 1, "{case}");
            assert_eq!(pool.spares(), spares, "{case}");
        }
    }
}

/// Short-lived threads, far past the slot count, each find the value of the
/// one before.
#[test]
fn threads_that_come_and_go_reuse_one_value() {
    for take in TAKES {
        let pool = Pool::new();
        for _ in 0..(MAX_SLOTS * 3) {
            on_a_thread_that_exits(|| {
                for _ in 0..10 {
                    take.addr(&pool, || ());
                }
            });
        }
        assert_eq!((pool.made(), pool.spares()), (1, 0), "{take:?}");
    }
}

/// A value made because a probed slot was locked is dropped after use, even
/// when the slots are free again by then.
#[test]
fn values_made_while_slots_are_locked_are_dropped() {
    let pool = Pool::with_slots(4);
    on_a_thread_that_exits(|| {
        let at = id() & 3;
        CAN_OWN.set(false);
        drop(pool.get(value));
        assert_eq!(pool.spares(), 1);
        let shards = pool.shards();
        for _ in 0..100 {
            let held: Vec<_> = (0..2)
                .map(|i| shards[(at + i) & 3].0.try_lock().ok())
                .collect();
            assert!(held[0].is_some());
            let guard = pool.get(value);
            drop(held);
            drop(guard);
        }
    });
    assert_eq!(pool.made(), 101);
    assert_eq!(pool.spares(), 1);
}

/// A caller whose slot is locked takes the spare from a slot after it, makes
/// none, and puts it back in the first free slot from its own.
#[test]
fn a_caller_whose_slot_is_locked_takes_a_spare_from_the_slots_after() {
    let pool = Pool::with_slots(8);
    let shards = pool.shards();
    *shards[3].0.lock().unwrap() = Some(Box::new(value()));
    on_a_thread_that_exits(|| {
        ID.set(16);
        let held = shards[0].0.lock().unwrap();
        let guard = pool.get(value);
        drop(held);
        drop(guard);
    });
    assert_eq!(pool.made(), 0);
    assert!(shards[0].0.lock().unwrap().is_some());
    assert!(shards[3].0.lock().unwrap().is_none());
}

/// Takes inside a take get a value each, and at most one per slot and the
/// owner's stay: with one slot, the third is dropped on its way back.
#[test]
fn nested_takes_keep_one_value_per_slot_and_the_owners() {
    // (slots, values made by each round of three nested takes)
    for (take, (slots, rounds)) in TAKES
        .into_iter()
        .flat_map(|take| [(take, (2, [3, 0])), (take, (1, [3, 1]))])
    {
        let pool = Pool::with_slots(slots);
        for (round, made) in rounds.into_iter().enumerate() {
            let before = pool.made();
            take.addr(&pool, || {
                let second = pool.get(value);
                let third = pool.get(value);
                assert_eq!(second.len() + third.len(), 16);
            });
            let case = format!("{take:?}, {slots} slots, round {round}");
            assert_eq!(pool.made() - before, made, "{case}");
            assert_eq!(pool.spares(), slots.min(2), "{case}");
        }
    }
}
