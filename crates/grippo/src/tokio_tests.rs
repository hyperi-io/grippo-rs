// Project:   grippo
// File:      crates/grippo/src/tokio_tests.rs
// Purpose:   grippo::tokio on both runtime flavours, in a LocalSet, with no runtime, and on a blocking thread
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ::tokio::runtime::{Builder, Runtime, worker_index};
use ::tokio::task::{LocalSet, block_in_place};

use crate::format::Formats;
use crate::tokio::{Work, build, off_worker, sized};

/// Longer than any hand-off takes, so a hand-off that happened is never missed.
const HANDED_OFF: Duration = Duration::from_secs(10);
/// A call in place blocks every free worker for good, so any wait shows it.
const IN_PLACE: Duration = Duration::from_millis(20);

fn one_worker() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap()
}

fn two_workers() -> Builder {
    let mut builder = Builder::new_multi_thread();
    builder.worker_threads(2);
    builder
}

fn current_thread() -> Runtime {
    Builder::new_current_thread().build().unwrap()
}

/// Runs `call` in a task on worker 1 of `runtime`, a two-worker runtime,
/// while a task holds worker 0, so nothing else runs unless `call` hands
/// worker 1 off.
fn on_worker_one<T: Send + 'static>(
    runtime: &Runtime,
    call: impl FnOnce() -> T + Send + 'static,
) -> T {
    let mut held = Vec::new();
    let worker_zero = loop {
        let (landed, on) = mpsc::channel();
        let (release, wait) = mpsc::channel::<()>();
        runtime.spawn(async move {
            landed.send(worker_index()).unwrap();
            wait.recv().ok();
        });
        let index = on.recv().unwrap();
        if index == Some(0) {
            break release;
        }
        assert!(held.len() < 2, "two workers, so worker 0 is held by now");
        held.push(release);
    };
    drop(held);
    let task = runtime.spawn(async move {
        assert_eq!(worker_index(), Some(1));
        call()
    });
    let out = runtime.block_on(task).unwrap();
    drop(worker_zero);
    out
}

/// Whether a task spawned beside `call` on worker 1 runs while `call` waits
/// `wait` for it: true only when `call` handed the worker off.
fn ran_beside(
    runtime: &Runtime,
    call: impl FnOnce(&dyn Fn() -> bool) -> bool + Send + 'static,
    wait: Duration,
) -> bool {
    on_worker_one(runtime, move || {
        let (tx, rx) = mpsc::channel();
        ::tokio::spawn(async move { tx.send(()) });
        call(&|| rx.recv_timeout(wait).is_ok())
    })
}

#[test]
fn off_worker_hands_worker_one_off() {
    let runtime = two_workers().build().unwrap();
    assert!(ran_beside(&runtime, |waits| off_worker(waits), HANDED_OFF));
    assert!(
        ran_beside(
            &runtime,
            |waits| off_worker(|| off_worker(waits)),
            HANDED_OFF
        ),
        "nested"
    );
    assert!(
        ran_beside(
            &runtime,
            |waits| block_in_place(|| off_worker(waits)),
            HANDED_OFF
        ),
        "inside an outer block_in_place"
    );
}

#[test]
fn a_worker_with_a_current_thread_handle_entered_runs_in_place() {
    // Declared first so it drops last: a hand-off would have moved worker 1
    // onto its blocking pool, and dropping it first would hang the test.
    let current = current_thread();
    let runtime = two_workers().build().unwrap();
    let entered = current.handle().clone();
    let ran = ran_beside(
        &runtime,
        move |waits| {
            let _current = entered.enter();
            off_worker(waits)
        },
        IN_PLACE,
    );
    assert!(!ran);
}

#[test]
fn a_local_set_on_worker_one_hands_it_off() {
    let runtime = two_workers().build().unwrap();
    let ran = ran_beside(
        &runtime,
        |waits| {
            let local = LocalSet::new();
            let mut once = pin!(local.run_until(async {
                let big = sized(Work::Scrub, usize::MAX, || 1);
                off_worker(waits) && big == 1
            }));
            let polled = once.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            matches!(polled, Poll::Ready(true))
        },
        HANDED_OFF,
    );
    assert!(ran);
}

#[test]
fn a_local_set_sibling_waits_for_the_call() {
    let runtime = two_workers().build().unwrap();
    let polled = on_worker_one(&runtime, || {
        let local = LocalSet::new();
        let mut once = pin!(local.run_until(async {
            let (tx, rx) = mpsc::channel();
            ::tokio::task::spawn_local(async move { tx.send(()) });
            off_worker(|| rx.recv_timeout(IN_PLACE).is_ok())
        }));
        once.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    });
    assert_eq!(polled, Poll::Ready(false));
}

#[test]
fn a_full_blocking_pool_holds_the_worker() {
    let runtime = two_workers().max_blocking_threads(1).build().unwrap();
    let (release, held) = mpsc::channel::<()>();
    let pool_busy = runtime.spawn_blocking(move || held.recv());
    let ran = ran_beside(&runtime, |waits| off_worker(waits), IN_PLACE);
    release.send(()).unwrap();
    runtime.block_on(pool_busy).unwrap().unwrap();
    assert!(!ran, "the new worker thread waits for room in the pool");
}

#[test]
fn a_plain_call_holds_the_worker() {
    let runtime = two_workers().build().unwrap();
    assert!(!ran_beside(&runtime, |waits| waits(), IN_PLACE));
}

/// Whether a task spawned beside `call` on a fresh 1-worker runtime runs
/// while `call` waits `wait` for it.
fn ran_beside_the_only_worker(
    call: impl FnOnce(&dyn Fn() -> bool) -> bool + Send + 'static,
    wait: Duration,
) -> bool {
    let one = one_worker();
    let on_zero = one.spawn(async move {
        assert_eq!(worker_index(), Some(0));
        let (tx, rx) = mpsc::channel();
        ::tokio::spawn(async move { tx.send(()) });
        call(&|| rx.recv_timeout(wait).is_ok())
    });
    one.block_on(on_zero).unwrap()
}

#[test]
fn a_one_worker_runtime_keeps_its_other_tasks_running() {
    let limit = Work::Scrub.inline_bytes();
    assert!(ran_beside_the_only_worker(
        |waits| off_worker(waits),
        HANDED_OFF
    ));
    assert!(ran_beside_the_only_worker(
        move |waits| sized(Work::Scrub, limit + 1, waits),
        HANDED_OFF
    ));
    assert!(!ran_beside_the_only_worker(
        move |waits| sized(Work::Scrub, limit, waits),
        IN_PLACE
    ));
}

#[test]
fn sized_runs_in_place_up_to_inline_bytes() {
    let runtime = two_workers().build().unwrap();
    for (kind, kib) in [
        (Work::Scrub, 4),
        (Work::Xml, 8),
        (Work::Json, 32),
        (Work::Decode, 8),
    ] {
        let limit = kind.inline_bytes();
        assert_eq!(limit, kib << 10, "{kind:?}");
        for (bytes, handed_off) in [
            (0, false),
            (limit, false),
            (limit + 1, true),
            (usize::MAX, true),
        ] {
            let wait = if handed_off { HANDED_OFF } else { IN_PLACE };
            let ran = ran_beside(&runtime, move |waits| sized(kind, bytes, waits), wait);
            assert_eq!(ran, handed_off, "{kind:?} at {bytes} bytes");
        }
    }
}

#[test]
fn off_worker_never_panics_where_block_in_place_would() {
    assert_eq!(off_worker(|| 1), 1, "no runtime");
    let current = current_thread();
    assert_eq!(current.block_on(async { off_worker(|| 2) }), 2);
    let spawned = current.block_on(current.spawn(async { sized(Work::Scrub, usize::MAX, || 3) }));
    assert_eq!(spawned.unwrap(), 3, "a task on a current-thread runtime");
    let multi = one_worker();
    for (name, runtime) in [("current-thread", &current), ("multi-thread", &multi)] {
        let local = LocalSet::new();
        let ran = runtime.block_on(local.run_until(async {
            let task = ::tokio::task::spawn_local(async { off_worker(|| 4) });
            off_worker(|| 4) + task.await.unwrap()
        }));
        assert_eq!(ran, 8, "a LocalSet driven by {name} block_on");
    }
    let current_entered = {
        let _current = current.handle().enter();
        off_worker(|| 7)
    };
    assert_eq!(
        current_entered, 7,
        "a current-thread handle entered off any runtime"
    );
    assert_eq!(
        multi.block_on(async { off_worker(|| off_worker(|| 5)) }),
        5,
        "block_on's own thread, nested"
    );
    let blocking = multi.block_on(multi.spawn_blocking(|| off_worker(|| 6)));
    assert_eq!(blocking.unwrap(), 6, "the blocking pool");
}

#[test]
#[should_panic(expected = "can call blocking only when running on the multi-threaded runtime")]
fn a_current_thread_with_a_multi_thread_handle_entered_panics() {
    let multi = one_worker();
    current_thread().block_on(async {
        let _multi = multi.handle().enter();
        off_worker(|| 1)
    });
}

#[test]
fn build_returns_on_both_flavours() {
    let stock = Formats::stock();
    for runtime in [current_thread(), one_worker()] {
        let built = runtime.block_on(build(Formats::stock)).unwrap();
        assert_eq!(built.formats(), stock.formats());
    }
}

#[test]
fn build_on_a_runtime_shut_down_is_cancelled() {
    let runtime = one_worker();
    let handle = runtime.handle().clone();
    runtime.shutdown_background();
    let built = current_thread().block_on(async {
        let _entered = handle.enter();
        build(|| 1).await
    });
    assert!(built.unwrap_err().is_cancelled());
}

#[test]
fn a_build_dropped_before_it_starts_is_skipped() {
    let runtime = Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (release, held) = mpsc::channel::<()>();
    let pool_busy = runtime.spawn_blocking(move || held.recv());
    let ran = Arc::new(AtomicBool::new(false));
    let made = Arc::clone(&ran);
    runtime.block_on(async {
        let mut queued = pin!(build(move || made.store(true, Ordering::SeqCst)));
        let polled = queued
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(polled.is_pending(), "the one blocking thread is busy");
    });
    release.send(()).unwrap();
    runtime.block_on(pool_busy).unwrap().unwrap();
    let after = runtime.block_on(build(|| 1)).unwrap();
    assert_eq!(after, 1);
    assert!(!ran.load(Ordering::SeqCst));
}

#[test]
#[should_panic(expected = "the build failed")]
fn build_resumes_a_panic() {
    let _ = current_thread().block_on(build(|| -> u8 { panic!("the build failed") }));
}
