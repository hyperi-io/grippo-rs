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
//! regex-automata's `util/pool.rs` (MIT OR Apache-2.0): a value for one owner
//! thread, a slot on a cache line of its own, one `try_lock` to take, and a
//! value made because a slot was locked dropped after use. There the owner
//! writes the word that holds its id twice a take, and every other thread
//! reads that word first. Here the id is written once, and what the owner writes
//! a take is in [`Owned`], away from the pool.
//!
//! A pool keeps at most one value per slot and the owner's. Once the owner
//! thread has exited, the next take that would make a value makes its thread
//! the owner instead, so no value stays where no thread can reach it.
//!
//! # Who may touch the owner's value
//!
//! One caller at a time reaches the value in [`Owned`]:
//!
//! - The owner thread, while `out` is false. Only it sets `out` for a take, so
//!   a take inside a take finds it set and goes to the slots.
//! - The holder of its [`Guard`], on any thread, until the drop clears `out`.
//!   The clear is a `Release` and each look at `out` an `Acquire`, so the next
//!   caller sees what the holder wrote.
//!
//! A thread becomes the owner once: the first to move `owner` off `UNOWNED`, or
//! one that found the owner gone from `LIVE` and then `out` false. The lock on
//! `LIVE` puts the owner's last take before that look, and an id is never used
//! twice, so one caller at most makes each move.
//!
//! A `make` that panics during a claim leaves `owner` at `IN_USE` and `owned`
//! empty, and no caller looks there again. A guard borrows its pool, so the
//! pool can't drop first. A leaked guard leaves `out` set: the value isn't used
//! again, and drops with the pool.

use std::cell::{Cell, UnsafeCell};
use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

/// The most slots one pool keeps.
pub const MAX_SLOTS: usize = 64;

/// Slots, from the thread's own on, that a take or a give-back looks at.
const PROBE: usize = 6;

/// Tries to put a value into a slot before the next, as regex-automata's pool.
const PUT_TRIES: usize = 10;

/// `owner` before any thread has claimed the owner's value.
const UNOWNED: usize = 0;

/// `owner` while the owner's value is made or handed on. A claim whose
/// `make` panicked leaves it here for good, so the owner path goes unused.
const IN_USE: usize = 1;

/// A thread's id before its first take. No pool's `owner` holds it.
const NO_ID: usize = 2;

/// Thread ids, above `NO_ID`, never given out twice.
static NEXT_ID: AtomicUsize = AtomicUsize::new(NO_ID + 1);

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
    /// This thread's id, `NO_ID` until its first take, so the owner test
    /// fails without a test of its own. A `Cell` with no destructor reads the
    /// same while the thread's thread-locals drop.
    static ID: Cell<usize> = const { Cell::new(NO_ID) };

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
    if caller == NO_ID { first_id() } else { caller }
}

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
    /// The owner's value, there whenever `owner` holds an id. In a box, so its
    /// alignment isn't the pool's.
    owned: OnceLock<Box<Line<Owned<T>>>>,
    /// Slots to make, 0 for one per core.
    slots: usize,
    /// Made at the first take off the owner.
    shards: OnceLock<Box<[Line<Slot<T>>]>>,
    made: AtomicUsize,
}

/// A value and its flag. The owner writes its flag twice a take, so its value
/// is apart from the pool, whose `owner` every other thread reads.
#[derive(Debug)]
struct Owned<T> {
    /// The owner's: whether the value is out. A slot's: whether its guard
    /// drops the value rather than giving it back.
    out: AtomicBool,
    value: UnsafeCell<T>,
}

#[allow(
    unsafe_code,
    reason = "the owner's value is behind an atomic, as in regex-automata's pool"
)]
// SAFETY: one caller at a time reaches `value`, each ordered after the last, as
// the module docs say, so `T: Send` covers it.
unsafe impl<T: Send> Sync for Owned<T> {}

impl<T: UnwindSafe> RefUnwindSafe for Owned<T> {}

impl<T> Owned<T> {
    const fn new(value: T, out: bool) -> Self {
        Self {
            out: AtomicBool::new(out),
            value: UnsafeCell::new(value),
        }
    }
}

/// One spare value.
type Slot<T> = Mutex<Option<Box<Owned<T>>>>;

/// A `T` on 128-byte line pairs of its own, as threads write these side by side.
#[derive(Debug)]
#[repr(align(128))]
struct Line<T>(T);

// Python aligns an object to 16 bytes, and a matcher in one holds a pool.
const _: () = assert!(align_of::<Pool<Line<u8>>>() <= 16);

/// What a `try_lock` on a slot found.
enum Got<T> {
    Spare(Box<Owned<T>>),
    Empty,
    Locked,
}

impl<T> Default for Pool<T> {
    fn default() -> Self {
        Self::new()
    }
}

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
            owned: OnceLock::new(),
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
        if let Some(owned) = self.take_owned(caller) {
            return Guard::owned(owned);
        }
        self.get_slow(caller, make)
    }

    /// The owner's value, now out, when `caller` owns the pool and it was in.
    #[inline]
    fn take_owned(&self, caller: usize) -> Option<&Owned<T>> {
        // A thread stores its own id, so `Relaxed` is enough to find it.
        if self.owner.load(Ordering::Relaxed) != caller {
            return None;
        }
        let owned = &self.owned.get()?.0;
        if owned.out.load(Ordering::Acquire) {
            return None;
        }
        owned.out.store(true, Ordering::Relaxed);
        Some(owned)
    }

    /// `f` on a value from this pool, taken as [`Pool::get`] takes one. On
    /// the owner thread no guard is made: one store gives the value back,
    /// after `f` returns or panics.
    #[inline]
    pub fn with<R>(&self, make: impl FnOnce() -> T, f: impl FnOnce(&mut T) -> R) -> R {
        let caller = ID.get();
        if let Some(owned) = self.take_owned(caller) {
            let _back = GiveBack(&owned.out);
            return f(trust_me!(
                "this caller set `out`, so only it reaches the value until `_back` drops",
                owned.out.load(Ordering::Relaxed),
                owned.value.as_mut_unchecked()
            ));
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
        if let Some(owned) = self.take_owned(caller) {
            let _back = GiveBack(&owned.out);
            return f(trust_me!(
                "this caller set `out`, so only it reaches the value until `_back` drops",
                owned.out.load(Ordering::Relaxed),
                owned.value.as_mut_unchecked()
            ));
        }
        f(&mut self.get_slow(caller, make))
    }

    #[inline(never)]
    fn with_slow<R>(
        &self,
        caller: usize,
        make: impl FnOnce() -> T,
        f: impl FnOnce(&mut T) -> R,
    ) -> R {
        f(&mut self.get_slow(caller, make))
    }

    #[inline(never)]
    fn get_slow(&self, caller: usize, make: impl FnOnce() -> T) -> Guard<'_, T> {
        let caller = id_of(caller);
        if self.owner.load(Ordering::Relaxed) == UNOWNED
            && CAN_OWN.get()
            && self
                .owner
                .compare_exchange(UNOWNED, IN_USE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            // A take inside `make` finds `IN_USE` and goes to the slots.
            let owned = Owned::new(self.make(make), true);
            let owned = self.owned.get_or_init(|| Box::new(Line(owned)));
            self.owner.store(caller, Ordering::Release);
            return Guard::owned(&owned.0);
        }
        let shards = self.shards();
        let mask = shards.len() - 1;
        let mut locked = false;
        for i in 0..PROBE.min(shards.len()) {
            match take(&shards[(caller + i) & mask].0) {
                Got::Spare(value) => return Guard::spare(self, value),
                Got::Locked => locked = true,
                Got::Empty => {}
            }
        }
        if let Some(guard) = self.reclaim(caller) {
            return guard;
        }
        Guard::spare(self, Box::new(Owned::new(self.make(make), locked)))
    }

    /// The owner's value, once its thread has exited, where this thread can be
    /// the owner.
    #[cold]
    fn reclaim(&self, caller: usize) -> Option<Guard<'_, T>> {
        let owner = self.owner.load(Ordering::Acquire);
        if owner <= NO_ID || !CAN_OWN.get() {
            return None;
        }
        let out = &self.owned.get()?.0.out;
        // The first look only saves the lock on `LIVE`, which every pool shares.
        if out.load(Ordering::Relaxed) || !exited(owner) || out.load(Ordering::Acquire) {
            return None;
        }
        self.owner
            .compare_exchange(owner, caller, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        self.take_owned(caller).map(Guard::owned)
    }

    #[cold]
    #[inline(never)]
    fn make(&self, make: impl FnOnce() -> T) -> T {
        self.made.fetch_add(1, Ordering::Relaxed);
        make()
    }

    fn shards(&self) -> &[Line<Slot<T>>] {
        self.shards.get_or_init(|| {
            let n = if self.slots == 0 {
                slot_count()
            } else {
                self.slots.min(MAX_SLOTS).next_power_of_two()
            };
            (0..n).map(|_| Line(Mutex::new(None))).collect()
        })
    }
}

/// The spare in `slot`, if it can be locked at once and holds one.
#[inline]
fn take<T>(slot: &Slot<T>) -> Got<T> {
    slot.try_lock().map_or(Got::Locked, |mut slot| {
        slot.take().map_or(Got::Empty, Got::Spare)
    })
}

/// A slot's `value` back into the first empty slot from this thread's on,
/// among the few `take` looks at, or dropped when they are full or its flag
/// says so. Out of line, so the owner's give-back inlines as one store, as
/// regex-automata's `put_value` (src/util/pool.rs:791-835).
#[cold]
#[inline(never)]
fn give_back<T>(pool: &Pool<T>, value: Box<Owned<T>>) {
    if value.out.load(Ordering::Relaxed) {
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

/// A value from a [`Pool`], given back when this drops. After
/// regex-automata's `PoolGuard` (src/util/pool.rs:700-840).
///
/// Two words, so it moves in registers. As an enum it went through memory, where a
/// 16-byte load of the tag's byte store waited 50 cycles a search.
#[derive(Debug)]
pub struct Guard<'p, T> {
    /// The owner's value, whose `out` this guard's take set, or a leaked box.
    held: NonNull<Owned<T>>,
    /// The pool a box goes back to, `None` for the owner's value.
    pool: Option<&'p Pool<T>>,
}

#[allow(unsafe_code, reason = "a guard holds its value alone")]
// SAFETY: a guard is the one way to its value, as a `Box<T>` is, and gives it
// back through atomics or a lock.
unsafe impl<T: Send> Send for Guard<'_, T> {}

#[allow(unsafe_code, reason = "a guard holds its value alone")]
// SAFETY: a shared guard gives out only `&T`. `T: Send` is for the pool in it.
unsafe impl<T: Send + Sync> Sync for Guard<'_, T> {}

impl<'p, T> Guard<'p, T> {
    #[inline]
    const fn owned(owned: &'p Owned<T>) -> Self {
        Self {
            held: NonNull::from_ref(owned),
            pool: None,
        }
    }

    fn spare(pool: &'p Pool<T>, value: Box<Owned<T>>) -> Self {
        Self {
            held: NonNull::from_mut(Box::leak(value)),
            pool: Some(pool),
        }
    }
}

/// Gives the owner's value back when this drops, after [`Pool::with`]'s `f`
/// returns or panics.
struct GiveBack<'p>(&'p AtomicBool);

impl Drop for GiveBack<'_> {
    #[allow(
        clippy::inline_always,
        reason = "the owner's give-back is one store, and an outlined drop is a call"
    )]
    #[inline(always)]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        trust_me!(
            "`held` is live until this guard drops, and only its holder reaches the value",
            self.held.as_ref().value.as_ref_unchecked()
        )
    }
}

impl<T> DerefMut for Guard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        trust_me!(
            "`held` is live until this guard drops, and only its holder reaches the value",
            self.held.as_ref().value.as_mut_unchecked()
        )
    }
}

impl<T> Drop for Guard<'_, T> {
    #[allow(
        clippy::inline_always,
        reason = "with #[inline] the drop glue was a 2640-byte call, 23 instructions a search"
    )]
    #[inline(always)]
    fn drop(&mut self) {
        match self.pool {
            None => trust_me!(
                "the owner's value lives as long as the pool",
                self.held.as_ref()
            )
            .out
            .store(false, Ordering::Release),
            Some(pool) => give_back(
                pool,
                trust_me!(
                    "`spare` leaked this box, and only this drop takes it back",
                    Box::from_raw(self.held.as_ptr())
                ),
            ),
        }
    }
}

#[cfg(test)]
mod tests;
