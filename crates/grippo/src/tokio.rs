// Project:   grippo
// File:      crates/grippo/src/tokio.rs
// Purpose:   Size a call on a tokio worker, and move a big one or a build off it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Size a call on a tokio worker, hand a big one's worker off where tokio
//! allows it, and build engines on the blocking pool. Built with the `tokio`
//! feature.
//!
//! A record under its [`Work::inline_bytes`] measured under tokio's 10 to
//! 100 us between `.await` points, so [`sized`] calls it in place. Past that it
//! goes through [`off_worker`]. On a multi-thread runtime's worker, that hands
//! the worker's other tasks to another thread while the call runs, when the
//! blocking pool has room for one. A current-thread runtime runs the call in
//! place, so a caller that must never hold a thread wraps it in
//! `tokio::task::spawn_blocking`. The closure borrows the record,
//! the sink and the scratch, so nothing is copied or sent. [`build`] runs a
//! long, owned engine build on tokio's blocking pool. docs/async.md has the
//! costs behind each size.
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use grippo::tokio::{Work, sized};
//!
//! let record = vec![b'a'; 100 << 10];
//! // Past 32 KiB, so the read runs through `off_worker`.
//! let words = sized(Work::Json, record.len(), || record.len() / 5);
//! assert_eq!(words, 20_480);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ::tokio::task::JoinError;

/// The kind of work a call does, which sets the size it runs in place under.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Work {
    /// A record scrubbed for secrets.
    Scrub,
    /// An XML record parsed or read by path.
    Xml,
    /// A JSON record parsed or read by path.
    Json,
    /// A compressed or encoded input decoded, sized by its expected output
    /// over 10: its input bytes at 10 times compression.
    Decode,
}

impl Work {
    /// The largest record, in bytes, that [`sized`] runs in place.
    ///
    /// A heuristic, not a latency bound: the input size where this kind's
    /// work measured under 100 us, on one host, rounded down. A dense record
    /// costs more a byte. A decode's output is unbounded, so call
    /// [`off_worker`] for every decode, or, with the output bounded, size it
    /// as `Work::Decode` on the expected output over 10.
    #[must_use]
    pub const fn inline_bytes(self) -> usize {
        match self {
            Self::Scrub => 4 << 10,
            Self::Xml | Self::Decode => 8 << 10,
            Self::Json => 32 << 10,
        }
    }
}

/// Run `work`, handing the worker's other tasks to another thread on a
/// multi-thread runtime's worker, including the only worker of a 1-worker
/// runtime.
///
/// There `off_worker` is
/// [`block_in_place`](::tokio::task::block_in_place), which hands the
/// worker's other tasks to a new worker thread. tokio starts that thread on
/// the blocking pool, so with the pool full the other tasks wait as if `work`
/// ran in place: bound how many big calls run at once, such as with a
/// semaphore around [`sized`]. Tasks of a `LocalSet` and the other branches of
/// the calling task, such as `join!` and `select!`, stay where they are and
/// wait for `work`.
///
/// Everywhere else `work` runs in place and holds the thread it's on: a
/// current-thread runtime, a `LocalSet` driven by `block_on`, `block_on`'s own
/// thread, the blocking pool, no runtime, and a worker with a current-thread
/// runtime's handle entered, where `block_in_place` would move the worker
/// onto that runtime's blocking pool and a drop of that runtime would wait on
/// it for ever. A caller that must never hold a
/// worker moves the call with `spawn_blocking`:
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let runtime = tokio::runtime::Builder::new_multi_thread()
///     .worker_threads(1)
///     .build()?;
/// let record = vec![b'a'; 100 << 10];
/// let words = runtime.block_on(async {
///     tokio::task::spawn_blocking(move || record.len() / 5).await
/// })?;
/// assert_eq!(words, 20_480);
/// # Ok(())
/// # }
/// ```
///
/// tokio can't tell which runtime owns the worker, so a worker with another
/// multi-thread runtime's handle entered hands off onto that runtime's
/// blocking pool. Drop that runtime after the worker's own.
///
/// # Panics
///
/// On a current-thread runtime's thread with a multi-thread runtime's handle
/// entered, where `block_in_place` panics. tokio can't tell that thread from
/// a multi-thread worker.
pub fn off_worker<T>(work: impl FnOnce() -> T) -> T {
    // A current-thread thread reports worker 0 too, and `block_in_place`
    // starts its replacement worker on the entered handle's blocking pool.
    let on_worker = ::tokio::runtime::worker_index().is_some();
    let multi_thread = ::tokio::runtime::Handle::try_current().is_ok_and(|handle| {
        handle.runtime_flavor() == ::tokio::runtime::RuntimeFlavor::MultiThread
    });
    if on_worker && multi_thread {
        ::tokio::task::block_in_place(work)
    } else {
        work()
    }
}

/// Run `work` on `bytes` of input of the kind `kind`: in place up to
/// [`Work::inline_bytes`], and through [`off_worker`] past it.
pub fn sized<T>(kind: Work, bytes: usize, work: impl FnOnce() -> T) -> T {
    if bytes <= kind.inline_bytes() {
        work()
    } else {
        off_worker(work)
    }
}

/// Build an engine on tokio's blocking pool and wait for it, such as
/// `build(Scrubber::bundled).await`, about 130 ms.
///
/// Dropping the future before the pool starts `make` skips it. Once started,
/// `make` runs to the end and its result is dropped, so bound how many builds
/// run and don't overlap a retry with the build it replaces.
///
/// # Errors
///
/// A [`JoinError`] when the runtime shut down before `make` ran.
///
/// # Panics
///
/// Outside a tokio runtime, and with `make`'s own panic, resumed here.
pub async fn build<T, F>(make: F) -> Result<T, JoinError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let wanted = Wanted(Arc::new(AtomicBool::new(true)));
    let still_wanted = Arc::clone(&wanted.0);
    let built =
        ::tokio::task::spawn_blocking(move || still_wanted.load(Ordering::Acquire).then(make))
            .await
            .map_err(|error| match error.try_into_panic() {
                Ok(payload) => std::panic::resume_unwind(payload),
                Err(cancelled) => cancelled,
            })?;
    let Some(engine) = built else {
        unreachable!("invariant: `make` is skipped only after this future is dropped")
    };
    Ok(engine)
}

/// Cleared when a [`build`] future is dropped, so a build not yet started is skipped.
struct Wanted(Arc<AtomicBool>);

impl Drop for Wanted {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
