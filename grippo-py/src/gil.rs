// Project:   grippo
// File:      grippo-py/src/gil.rs
// Purpose:   The one place the binding lets go of the GIL, and a count of how often it does
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every call that releases the GIL goes through [`detached`], which counts it,
//! so a test reads `_detached_calls()` before and after a call and knows whether
//! the call let go, with no clock involved.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

use pyo3::{Python, pyfunction};

/// Calls run through [`detached`] since the module loaded.
static DETACHED: AtomicU64 = AtomicU64::new(0);

/// Text of at least this many bytes is worth the release for a call whose work is
/// bounded by the text.
pub const DETACH_MIN: usize = 4096;

/// `f` with the GIL released, counted once.
pub fn detached<T: Send>(py: Python<'_>, f: impl FnOnce() -> T + Send) -> T {
    DETACHED.fetch_add(1, Ordering::Relaxed);
    py.detach(f)
}

/// [`detached`] when `len` bytes of text are long enough to repay it, else `f` as it is.
///
/// For a call whose work grows no faster than the text, such as a match test.
pub fn detached_over<T: Send>(py: Python<'_>, len: usize, f: impl FnOnce() -> T + Send) -> T {
    if len >= DETACH_MIN {
        detached(py, f)
    } else {
        f()
    }
}

/// A value that one call at a time works on.
pub struct Serial<T>(Mutex<T>);

impl<T: Send> Serial<T> {
    pub const fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    /// `work` on the value once no other call has it, with the GIL released where `len` bytes of
    /// text repay it.
    ///
    /// A thread never waits here with the GIL held, as the call it waits for may need it to finish.
    /// `work` must not run Python, which could ask for the same value.
    pub fn with<R: Send>(
        &self,
        py: Python<'_>,
        len: usize,
        work: impl FnOnce(&mut T) -> R + Send,
    ) -> R {
        if len < DETACH_MIN
            && let Some(mut value) = self.free()
        {
            return work(&mut value);
        }
        detached(py, || {
            work(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
        })
    }

    /// The value, or `None` while another call has it.
    fn free(&self) -> Option<MutexGuard<'_, T>> {
        match self.0.try_lock() {
            Ok(value) => Some(value),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }
}

/// How many calls have released the GIL so far.
#[pyfunction]
#[pyo3(name = "_detached_calls")]
pub fn detached_calls() -> u64 {
    DETACHED.load(Ordering::Relaxed)
}
