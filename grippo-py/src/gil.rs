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

/// How many calls have released the GIL so far.
#[pyfunction]
#[pyo3(name = "_detached_calls")]
pub fn detached_calls() -> u64 {
    DETACHED.load(Ordering::Relaxed)
}
