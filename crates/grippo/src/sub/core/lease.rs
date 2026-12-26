// Project:   grippo
// File:      crates/grippo/src/sub/core/lease.rs
// Purpose:   A thread's own buffer, lent for one call
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One buffer a thread holds for each kind of scratch, lent for a call and put
//! back when the call is done.
//!
//! A buffer of offsets serves any engine, so no engine owns it and the thread
//! holds one of each kind however many engines it has run. A pool inside each
//! engine would make every thread but its first user take a lock for each
//! record. A crate declares the `thread_local!` of its own buffer type and
//! takes it with [`Lease::take`].
//!
//! A call that runs while a buffer of its kind is out, a sink that parses
//! again, gets an empty buffer of its own, and so does a thread that is
//! ending. The thread keeps the larger of the two that come back.

use std::cell::Cell;
use std::ops::{Deref, DerefMut};
use std::thread::LocalKey;

/// A buffer whose room has grown past this many bytes isn't kept for the thread.
pub const KEEP_BYTES: usize = 64 * 1024;

/// A buffer a thread can lend: one that empties and says how much room it holds.
pub trait Scratch: Default + 'static {
    /// Empties the buffer and keeps its room.
    fn clear(&mut self);

    /// The bytes of room the buffer holds.
    fn room(&self) -> usize;
}

impl<T: 'static> Scratch for Vec<T> {
    fn clear(&mut self) {
        // The inherent `Vec::clear`, which a method call finds before this trait's.
        self.clear();
    }

    fn room(&self) -> usize {
        self.capacity() * size_of::<T>()
    }
}

impl Scratch for String {
    fn clear(&mut self) {
        self.clear();
    }

    fn room(&self) -> usize {
        self.capacity()
    }
}

/// Drops `buf`'s room once it has grown past [`KEEP_BYTES`], so a pooled
/// buffer keeps no more than a lent one.
pub fn trim<B: Scratch>(buf: &mut B) {
    if buf.room() > KEEP_BYTES {
        *buf = B::default();
    }
}

/// Empties `buf` after a write and gives its room back down to `ceiling`
/// items when the write used under a quarter of it, so a run of wide writes
/// keeps its room and a wide write followed by narrow ones doesn't.
pub fn settle<T>(buf: &mut Vec<T>, ceiling: usize) {
    let used = buf.len();
    buf.clear();
    if used < buf.capacity() / 4 {
        buf.shrink_to(ceiling);
    }
}

/// An empty `Vec` on the allocation of `v`, whose item differs from `T` only in
/// what it borrows.
#[must_use]
pub fn recycle<T, U>(mut v: Vec<T>) -> Vec<U> {
    const {
        assert!(size_of::<T>() == size_of::<U>() && align_of::<T>() == align_of::<U>());
    }
    v.clear();
    // An empty source collects in place: the allocation moves across.
    v.into_iter().filter_map(|_| None).collect()
}

/// A thread's buffer, taken out for one call and put back when this drops.
#[derive(Debug)]
pub struct Lease<B: Scratch> {
    buf: B,
    home: &'static LocalKey<Cell<B>>,
}

impl<B: Scratch> Lease<B> {
    /// The buffer in `home`, which the thread is left without until this drops.
    #[must_use]
    pub fn take(home: &'static LocalKey<Cell<B>>) -> Self {
        let buf = home.try_with(Cell::take).unwrap_or_default();
        Self { buf, home }
    }
}

impl<B: Scratch> Deref for Lease<B> {
    type Target = B;

    fn deref(&self) -> &B {
        &self.buf
    }
}

impl<B: Scratch> DerefMut for Lease<B> {
    fn deref_mut(&mut self) -> &mut B {
        &mut self.buf
    }
}

impl<B: Scratch> Drop for Lease<B> {
    fn drop(&mut self) {
        self.buf.clear();
        if self.buf.room() > KEEP_BYTES {
            return;
        }
        let mine = std::mem::take(&mut self.buf);
        // A thread that is ending has no home left: the buffer is dropped.
        let _ = self.home.try_with(|kept| {
            let theirs = kept.take();
            kept.set(if theirs.room() >= mine.room() {
                theirs
            } else {
                mine
            });
        });
    }
}

#[cfg(test)]
mod tests;
