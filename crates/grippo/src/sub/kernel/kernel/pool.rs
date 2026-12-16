// Project:   grippo
// File:      crates/grippo/src/sub/kernel/kernel/pool.rs
// Purpose:   A bounded pool of values that any thread can take one from
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A pool of values, a regex search cache or a parser's scratch, that a call
//! takes one from and gives back when done.
//!
//! The first thread to take one owns a value it takes and gives back without
//! a lock. Every other take looks at a few of the pool's locked slots, one per
//! core up to [`MAX_SLOTS`], from the thread's own on. It follows
//! regex-automata's `util/pool.rs` (MIT OR Apache-2.0): its owner protocol
//! as it stands, a slot on a cache line of its own, one `try_lock` to take,
//! and a value made because a slot was locked dropped after use.
//!
//! A pool keeps at most one value per slot and the owner's. Once the owner
//! thread has exited, the next take that would make a value takes the owner's
//! instead, so no value stays where no thread can reach it.

use std::cell::{Cell, UnsafeCell};
use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

/// The most slots one pool keeps.
pub const MAX_SLOTS: usize = 64;

/// Slots, from the thread's own on, that a take or a give-back looks at.
const PROBE: usize = 6;

/// Tries to put a value into a slot before the next, as regex-automata's pool.
const PUT_TRIES: usize = 10;

/// `owner` before any thread has claimed the owner's value.
const UNOWNED: usize = 0;

/// `owner` while the owner's value is out, or being made. A claim whose
/// `make` panicked leaves it here for good, so the owner path goes unused.
const IN_USE: usize = 1;

/// A guard's owner id once it has given its value back, and a thread's id
/// before its first take. No pool's `owner` holds it.
const DROPPED: usize = 2;

/// Thread ids, above `DROPPED`, never given out twice.
static NEXT_ID: AtomicUsize = AtomicUsize::new(DROPPED + 1);

/// A new thread id from `counter`.
///
/// # Panics
///
/// When the ids run out: a reused id would let two threads reach one owner's
/// value. The check is regex-automata 0.4.19 src/util/pool.rs:385-401, with
/// the counter stopping at its last value rather than wrapping onto `UNOWNED`.
#[allow(
    clippy::panic,
    reason = "regex-automata's pool panics here, as a wrapped id is unsound"
)]
fn next_id(counter: &AtomicUsize) -> usize {
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .unwrap_or_else(|_| panic!("grippo: thread ID allocation space exhausted"))
}

/// Ids of the threads that can own a pool and haven't exited.
static LIVE: Mutex<BTreeSet<usize>> = Mutex::new(BTreeSet::new());

thread_local! {
    /// This thread's id, `DROPPED` until its first take, so the owner test
    /// fails without a test of its own. A `Cell` with no destructor reads the
    /// same while the thread's thread-locals drop.
    static ID: Cell<usize> = const { Cell::new(DROPPED) };

    /// Whether this thread's id is in `LIVE`, so it can own a pool.
    static CAN_OWN: Cell<bool> = const { Cell::new(false) };

    /// Takes this thread's id out of `LIVE` when the thread exits.
    static ALIVE: Alive = Alive::register();
}

/// A thread's id in `LIVE`, there until the thread's thread-locals drop.
struct Alive(usize);

impl Alive {
    fn register() -> Self {
        let id = next_id(&NEXT_ID);
        LIVE.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id);
        Self(id)
    }
}

impl Drop for Alive {
    fn drop(&mut self) {
        // Takes from later destructors use a new id, so no call on this thread
        // holds this one once another thread can take its owner's value.
        ID.set(next_id(&NEXT_ID));
        CAN_OWN.set(false);
        LIVE.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// This thread's id, or `caller` once it's past its first take.
#[inline]
fn id_of(caller: usize) -> usize {
    if caller == DROPPED {
        first_id()
    } else {
        caller
    }
}

/// This thread's id.
#[cfg(test)]
fn id() -> usize {
    id_of(ID.get())
}

#[cold]
#[inline(never)]
fn first_id() -> usize {
    let id = ALIVE.try_with(|alive| alive.0).map_or_else(
        |_| next_id(&NEXT_ID),
        |id| {
            CAN_OWN.set(true);
            id
        },
    );
    ID.set(id);
    id
}

/// Whether the thread with `id` has exited.
fn exited(id: usize) -> bool {
    !LIVE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&id)
}

/// Slots a pool keeps: the cores, as a power of two, up to `MAX_SLOTS`.
fn slot_count() -> usize {
    static COUNT: OnceLock<usize> = OnceLock::new();
    *COUNT.get_or_init(|| {
        std::thread::available_parallelism()
            .map_or(1, usize::from)
            .next_power_of_two()
            .min(MAX_SLOTS)
    })
}

/// A bounded pool of `T`, taken from with [`Pool::get`].
#[derive(Debug)]
pub struct Pool<T> {
    /// The owner thread's id, `UNOWNED` or `IN_USE`.
    owner: AtomicUsize,
    /// The owner's value, reached only by the caller that moved `owner` to
    /// `IN_USE`.
    owned: UnsafeCell<Option<Box<T>>>,
    /// Slots to make, 0 for one per core.
    slots: usize,
    /// Made at the first take off the owner.
    shards: OnceLock<Box<[Slot<T>]>>,
    /// Values made.
    made: AtomicUsize,
}

#[allow(
    unsafe_code,
    reason = "the owner's value is behind an atomic, as in regex-automata's pool"
)]
// SAFETY: only the caller that moved `owner` to `IN_USE` reaches `owned`, and
// it hands the value on with a `Release` store, so `T: Send` covers it.
unsafe impl<T: Send> Sync for Pool<T> {}

impl<T: UnwindSafe> RefUnwindSafe for Pool<T> {}

/// One spare value, on 128-byte line pairs of its own, as threads lock their
/// slots side by side.
#[derive(Debug)]
#[repr(align(128))]
struct Slot<T>(Mutex<Option<Box<T>>>);

/// What a `try_lock` on a slot found.
enum Got<T> {
    Spare(Box<T>),
    Empty,
    Locked,
}

impl<T> Default for Pool<T> {
    fn default() -> Self {
        Self::new()
    }
}

// The owner protocol is regex-automata 0.4.19 src/util/pool.rs:572-632 and
// 804-833, and `reclaim` is the one addition.
#[allow(unsafe_code, reason = "the owner's value, as in regex-automata's pool")]
impl<T> Pool<T> {
    /// A pool with a slot per core, none made yet.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_slots(0)
    }

    /// A pool with `slots` slots, rounded up to a power of two and at most
    /// [`MAX_SLOTS`], 0 for one per core.
    #[must_use]
    pub const fn with_slots(slots: usize) -> Self {
        Self {
            owner: AtomicUsize::new(UNOWNED),
            owned: UnsafeCell::new(None),
            slots,
            shards: OnceLock::new(),
            made: AtomicUsize::new(0),
        }
    }

    /// Values `make` has made for this pool.
    #[cfg(test)]
    pub fn made(&self) -> usize {
        self.made.load(Ordering::Relaxed)
    }

    /// Slots made so far, 0 before the first take off the owner.
    #[cfg(test)]
    pub fn slots(&self) -> usize {
        self.shards.get().map_or(0, |slots| slots.len())
    }

    /// Spare values in the slots, not counting the owner's.
    #[cfg(test)]
    pub fn spares(&self) -> usize {
        self.shards.get().map_or(0, |slots| {
            slots
                .iter()
                .filter(|slot| slot.0.lock().is_ok_and(|v| v.is_some()))
                .count()
        })
    }

    /// A value for this call: the owner's on the owner thread, else the first
    /// spare in this thread's slot or the few after, else one from `make`.
    #[inline]
    pub fn get(&self, make: impl FnOnce() -> T) -> Guard<'_, T> {
        let caller = ID.get();
        let owner = self.owner.load(Ordering::Acquire);
        if owner == caller {
            self.owner.store(IN_USE, Ordering::Release);
            return self.owner_guard(caller);
        }
        self.get_slow(caller, owner, make)
    }

    /// `f` on a value from this pool, taken as [`Pool::get`] takes one. On
    /// the owner thread no guard is made: one store gives the value back,
    /// after `f` returns or panics.
    #[inline]
    pub fn with<R>(&self, make: impl FnOnce() -> T, f: impl FnOnce(&mut T) -> R) -> R {
        let caller = ID.get();
        if self.owner.load(Ordering::Acquire) == caller {
            self.owner.store(IN_USE, Ordering::Release);
            let _back = GiveBack {
                owner: &self.owner,
                id: caller,
            };
            let owned = &self.owned;
            // SAFETY: this caller moved `owner` from its id to `IN_USE`, and
            // an owner's id is stored only once `owned` holds a value, so only
            // this caller reaches the value until `_back` drops.
            let value = unsafe { owned.as_mut_unchecked().as_deref_mut().unwrap_unchecked() };
            return f(value);
        }
        self.with_slow(caller, make, f)
    }

    /// [`Pool::with`] with the take off the owner thread inline too, so `f`'s
    /// captures stay in registers rather than being stored for an outlined
    /// call. `f` compiles twice: use it where the caller is inlined into a
    /// larger function. The owner's path is written out in both: shared
    /// through a helper that hands `f` back, it cost [`Pool::with`] 26
    /// instructions a search.
    #[inline]
    pub fn with_inline<R>(&self, make: impl FnOnce() -> T, f: impl FnOnce(&mut T) -> R) -> R {
        let caller = ID.get();
        if self.owner.load(Ordering::Acquire) == caller {
            self.owner.store(IN_USE, Ordering::Release);
            let _back = GiveBack {
                owner: &self.owner,
                id: caller,
            };
            let owned = &self.owned;
            // SAFETY: as in `with`.
            let value = unsafe { owned.as_mut_unchecked().as_deref_mut().unwrap_unchecked() };
            return f(value);
        }
        let owner = self.owner.load(Ordering::Acquire);
        f(&mut self.get_slow(caller, owner, make))
    }

    #[inline(never)]
    fn with_slow<R>(
        &self,
        caller: usize,
        make: impl FnOnce() -> T,
        f: impl FnOnce(&mut T) -> R,
    ) -> R {
        let owner = self.owner.load(Ordering::Acquire);
        f(&mut self.get_slow(caller, owner, make))
    }

    #[inline(never)]
    fn get_slow(&self, caller: usize, owner: usize, make: impl FnOnce() -> T) -> Guard<'_, T> {
        let caller = id_of(caller);
        if owner == UNOWNED
            && CAN_OWN.get()
            && self
                .owner
                .compare_exchange(UNOWNED, IN_USE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            // A take inside `make` finds `IN_USE` and goes to the slots.
            let value = Box::new(self.make(make));
            // SAFETY: this thread's exchange set `IN_USE`, so no other caller
            // reaches `owned` until the guard stores an id back.
            unsafe { *self.owned.get() = Some(value) };
            return self.owner_guard(caller);
        }
        let shards = self.shards();
        let mask = shards.len() - 1;
        let mut locked = false;
        for i in 0..PROBE.min(shards.len()) {
            match take(&shards[(caller + i) & mask]) {
                Got::Spare(value) => return self.slot_guard(value, true),
                Got::Locked => locked = true,
                Got::Empty => {}
            }
        }
        if let Some(guard) = self.reclaim(caller) {
            return guard;
        }
        self.slot_guard(Box::new(self.make(make)), !locked)
    }

    /// The owner's value, once its thread has exited: this thread becomes the
    /// owner, or takes the value as a slot's when it can't own.
    #[cold]
    fn reclaim(&self, caller: usize) -> Option<Guard<'_, T>> {
        let owner = self.owner.load(Ordering::Acquire);
        if owner <= DROPPED || !exited(owner) {
            return None;
        }
        self.owner
            .compare_exchange(owner, IN_USE, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        // SAFETY: an owner's id is stored only by a guard that has given the
        // value back, and this exchange moved `owner` off it to `IN_USE`, so
        // no other caller reaches `owned`.
        let kept = unsafe { self.owned.as_mut_unchecked() };
        if kept.is_none() {
            self.owner.store(UNOWNED, Ordering::Release);
            return None;
        }
        if CAN_OWN.get() {
            return Some(self.owner_guard(caller));
        }
        let value = kept.take();
        self.owner.store(UNOWNED, Ordering::Release);
        value.map(|value| self.slot_guard(value, true))
    }

    const fn owner_guard(&self, caller: usize) -> Guard<'_, T> {
        Guard {
            pool: self,
            value: Err(caller),
            discard: false,
        }
    }

    const fn slot_guard(&self, value: Box<T>, keep: bool) -> Guard<'_, T> {
        Guard {
            pool: self,
            value: Ok(value),
            discard: !keep,
        }
    }

    #[cold]
    #[inline(never)]
    fn make(&self, make: impl FnOnce() -> T) -> T {
        self.made.fetch_add(1, Ordering::Relaxed);
        make()
    }

    fn shards(&self) -> &[Slot<T>] {
        self.shards.get_or_init(|| {
            let n = if self.slots == 0 {
                slot_count()
            } else {
                self.slots.min(MAX_SLOTS).next_power_of_two()
            };
            (0..n).map(|_| Slot(Mutex::new(None))).collect()
        })
    }
}

/// The spare in `slot`, if it can be locked at once and holds one.
#[inline]
fn take<T>(slot: &Slot<T>) -> Got<T> {
    slot.0.try_lock().map_or(Got::Locked, |mut slot| {
        slot.take().map_or(Got::Empty, Got::Spare)
    })
}

/// A slot's `value` back into the first empty slot from this thread's on,
/// among the few `take` looks at, or dropped when they are full or `discard`
/// holds. Out of line, so the owner's give-back inlines as one store, as
/// regex-automata's `put_value` (src/util/pool.rs:791-835).
#[cold]
#[inline(never)]
fn give_back<T>(pool: &Pool<T>, value: Box<T>, discard: bool) {
    if discard {
        return;
    }
    let shards = pool.shards();
    let (home, mask) = (ID.get(), shards.len() - 1);
    for i in 0..PROBE.min(shards.len()) {
        for _ in 0..PUT_TRIES {
            if let Ok(mut slot) = shards[(home + i) & mask].0.try_lock() {
                if slot.is_none() {
                    *slot = Some(value);
                    return;
                }
                break;
            }
        }
    }
}

/// A value from a [`Pool`], given back when this drops. Laid out as
/// regex-automata's `PoolGuard` (src/util/pool.rs:700-840).
#[derive(Debug)]
pub struct Guard<'p, T> {
    pool: &'p Pool<T>,
    /// A slot's value, or the owner's id for the owner's value. `DROPPED`
    /// once given back.
    value: Result<Box<T>, usize>,
    /// Whether a slot's value is dropped rather than given back.
    discard: bool,
}

/// Gives the owner's value back to `owner` as `id` when this drops, after
/// [`Pool::with`]'s `f` returns or panics.
struct GiveBack<'p> {
    owner: &'p AtomicUsize,
    id: usize,
}

impl Drop for GiveBack<'_> {
    #[allow(
        clippy::inline_always,
        reason = "the owner's give-back is one store, and an outlined drop is a call"
    )]
    #[inline(always)]
    fn drop(&mut self) {
        self.owner.store(self.id, Ordering::Release);
    }
}

#[allow(unsafe_code, reason = "the owner's value, as in regex-automata's pool")]
impl<T> Deref for Guard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        match &self.value {
            Ok(value) => value,
            Err(id) => {
                debug_assert_ne!(*id, DROPPED);
                let owned = &self.pool.owned;
                // SAFETY: this guard's caller set `owner` to `IN_USE` after
                // `owned` held a value, so only it reaches the value until the
                // guard drops.
                unsafe { owned.as_ref_unchecked().as_deref().unwrap_unchecked() }
            }
        }
    }
}

#[allow(unsafe_code, reason = "the owner's value, as in regex-automata's pool")]
impl<T> DerefMut for Guard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        match &mut self.value {
            Ok(value) => value,
            Err(id) => {
                debug_assert_ne!(*id, DROPPED);
                let owned = &self.pool.owned;
                // SAFETY: as for `deref`.
                unsafe { owned.as_mut_unchecked().as_deref_mut().unwrap_unchecked() }
            }
        }
    }
}

impl<T> Drop for Guard<'_, T> {
    #[allow(
        clippy::inline_always,
        reason = "with #[inline] the drop glue was a 2640-byte call, 23 instructions a search"
    )]
    #[inline(always)]
    fn drop(&mut self) {
        match std::mem::replace(&mut self.value, Err(DROPPED)) {
            Ok(value) => give_back(self.pool, value, self.discard),
            Err(owner) => {
                assert_ne!(owner, DROPPED);
                self.pool.owner.store(owner, Ordering::Release);
            }
        }
    }
}

#[cfg(test)]
mod tests;
