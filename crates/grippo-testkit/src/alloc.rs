// Project:   grippo
// File:      crates/grippo-testkit/src/alloc.rs
// Purpose:   A counting global allocator the allocation tests share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Counting`] passes every call to [`System`] and counts, for the calling
//! thread alone, the bytes asked for, the calls made, the bytes held and the
//! most held.
//!
//! A test binary installs it with
//! `#[global_allocator] static COUNTING: Counting = Counting;` and reads the
//! counts with the functions here. Another thread's allocations, the test
//! harness's included, never reach them.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// Every byte this thread has asked for, a reallocation's new size included.
    static REQUESTED: Cell<usize> = const { Cell::new(0) };
    /// Calls to allocate, allocate zeroed or reallocate.
    static CALLS: Cell<usize> = const { Cell::new(0) };
    /// Bytes this thread holds: its allocations less its frees.
    static LIVE: Cell<isize> = const { Cell::new(0) };
    /// The most [`LIVE`] has been since the last [`reset_peak`].
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

/// [`System`], counting each thread's requests, calls, live and peak bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct Counting;

/// Adds a call that asked for `grew` bytes and gave back `shrank`.
fn count(grew: usize, shrank: usize, call: bool) {
    let _ = REQUESTED.try_with(|n| n.set(n.get().saturating_add(grew)));
    if call {
        let _ = CALLS.try_with(|n| n.set(n.get() + 1));
    }
    let Ok(live) = LIVE.try_with(|live| {
        let now = live
            .get()
            .saturating_add_unsigned(grew)
            .saturating_sub_unsigned(shrank);
        live.set(now);
        now
    }) else {
        return;
    };
    let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live)));
}

// SAFETY: every call goes to `System` unchanged, and counting touches only
// const-initialised thread-locals, which never allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size(), 0, true);
        // SAFETY: the caller's contract for `alloc` is passed on as it came.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size(), 0, true);
        // SAFETY: the caller's contract for `alloc_zeroed` is passed on as it came.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(0, layout.size(), false);
        // SAFETY: `ptr` came from `System`, as every allocation here does.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size, layout.size(), true);
        // SAFETY: the caller's contract for `realloc` is passed on as it came.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Bytes this thread has asked for so far.
pub fn requested() -> usize {
    REQUESTED.with(Cell::get)
}

/// Allocation calls this thread has made so far.
pub fn calls() -> usize {
    CALLS.with(Cell::get)
}

/// Bytes this thread holds now. A thread that frees what another allocated
/// can go below zero.
pub fn live() -> isize {
    LIVE.with(Cell::get)
}

/// The most this thread has held since its last [`reset_peak`].
pub fn peak() -> isize {
    PEAK.with(Cell::get)
}

/// Starts the peak again from what this thread holds now.
pub fn reset_peak() {
    PEAK.with(|peak| peak.set(live()));
}

/// What `f` returned and the bytes it asked for on this thread.
pub fn requested_by<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = requested();
    let out = f();
    (out, requested() - before)
}

/// What `f` returned and the allocation calls it made on this thread.
pub fn calls_by<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = calls();
    let out = f();
    (out, calls() - before)
}

/// What `f` returned and the most bytes it held at once on this thread, over
/// what the thread held before it.
pub fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = live();
    reset_peak();
    let out = f();
    (out, (peak() - before).unsigned_abs())
}
