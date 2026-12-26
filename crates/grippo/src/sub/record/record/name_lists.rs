// Project:   grippo
// File:      crates/grippo/src/sub/record/record/name_lists.rs
// Purpose:   The lists of names recent records held, each with what a reader worked out from it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Records from one source hold the same names in the same order, so what depends on the names
//! alone is worked out once and kept beside them in [`NameLists`].

use std::fmt;
use std::sync::Mutex;

use crate::sub::parser::parse::fields::Repeats;

/// The lists kept. Of 446,576 Windows events, 90% held the names of one of the 8 before.
const KEPT: usize = 8;
/// The misses in a row after which only one record in [`RETRY`] is looked up, a prime so that a
/// source that takes turns isn't sampled at one of them.
const STOP: u32 = 32;
const RETRY: u32 = 61;
/// The fields, repeats and bytes of names past which a record isn't looked up, so the lists stay
/// small.
const MOST: usize = 1 << 16;

/// A record's names back to back, where each ends, and where its repeated elements start.
#[derive(Clone, Copy)]
pub(crate) struct NameList<'f> {
    pub(crate) names: &'f str,
    pub(crate) ends: &'f [usize],
    pub(crate) repeats: Option<&'f Repeats>,
}

/// One list, whose buffers the next list in its place writes over.
#[derive(Default)]
struct Slot<T> {
    /// Its lengths, where two names inside it end and 8 of its bytes from two places, mixed into a
    /// number that is most often its own.
    key: u64,
    /// When a record last had this key, by [`NameLists::records`].
    used: u32,
    names: String,
    ends: Vec<usize>,
    repeats: Repeats,
    made: T,
}

/// What [`NameLists`] knows of a record's names.
pub(crate) enum Known<'l, T> {
    /// What was worked out from these same names.
    Kept(&'l T),
    /// A record before may have held them, so a `T` for them is worth [`NameLists::keep`].
    Again,
    New,
}

/// The last lists of names seen, each with its names once it was seen again.
#[derive(Default)]
pub(crate) struct NameLists<T> {
    slots: Vec<Slot<T>>,
    at: usize,
    records: u32,
    missed: u32,
}

impl<T: Default> NameLists<T> {
    pub(crate) fn look(&mut self, list: NameList<'_>) -> Known<'_, T> {
        let n = list.ends.len();
        self.records = self.records.wrapping_add(1);
        self.missed = self.missed.wrapping_add(1);
        let rest = self.missed > STOP && !self.missed.is_multiple_of(RETRY);
        let names = list.names.as_bytes();
        let size = n + names.len() + list.repeats.map_or(0, Repeats::size);
        if rest || n == 0 || size > MOST {
            return Known::New;
        }
        let word = |at: usize| {
            let word = names.get(at..).and_then(<[u8]>::first_chunk);
            word.map_or(0, |w| u64::from_le_bytes(*w))
        };
        let mut key = size as u64;
        for part in [
            n as u64,
            list.ends[n / 2] as u64,
            list.ends[n / 4] as u64,
            word(names.len() / 2),
            word(names.len().saturating_sub(8)),
        ] {
            key = (key ^ part).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        let mut oldest = 0;
        let mut found = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.key == key {
                found = Some(i);
                break;
            }
            if slot.used < self.slots[oldest].used {
                oldest = i;
            }
        }
        if found.is_none() && self.slots.len() < KEPT {
            oldest = self.slots.len();
            self.slots.push(Slot::default());
        }
        self.at = found.unwrap_or(oldest);
        let slot = &mut self.slots[self.at];
        slot.used = self.records;
        if found.is_none() {
            slot.key = key;
            return Known::New;
        }
        let same = slot.names == list.names
            && slot.ends == list.ends
            && list
                .repeats
                .map_or_else(|| slot.repeats.size() == 0, |r| *r == slot.repeats);
        if !same {
            return Known::Again;
        }
        self.missed = 0;
        Known::Kept(&slot.made)
    }

    /// Keeps what `make` leaves for `list`, which [`NameLists::look`] just called
    /// [`Known::Again`]. `make` gets what an older list left, for its buffers.
    pub(crate) fn keep(&mut self, list: NameList<'_>, make: impl FnOnce(&mut T)) {
        let slot = &mut self.slots[self.at];
        slot.names.clear();
        slot.names.push_str(list.names);
        slot.ends.clear();
        slot.ends.extend_from_slice(list.ends);
        slot.repeats.copy(list.repeats);
        make(&mut slot.made);
    }
}

/// The lists a record's buffers carry from one record to the next. A copy of the buffers starts
/// afresh.
#[derive(Default)]
pub(crate) struct Carried<T> {
    reused: bool,
    /// Boxed, as a lock held in the fields themselves makes the compiler read each of their
    /// buffers' pointers again at every name.
    lists: Option<Box<Mutex<NameLists<T>>>>,
}

impl<T: Default> Carried<T> {
    /// The buffers are cleared for another record. They get lists the second time, so buffers used
    /// for one record are never charged for them.
    pub(crate) fn next_record(&mut self) {
        if self.reused {
            self.lists.get_or_insert_default();
        }
        self.reused = true;
    }

    /// Runs `with` on the lists, or on `None` where there are none yet and while another thread
    /// holds them.
    pub(crate) fn with<R>(&self, with: impl FnOnce(Option<&mut NameLists<T>>) -> R) -> R {
        let mut held = self.lists.as_ref().and_then(|lists| lists.try_lock().ok());
        with(held.as_deref_mut())
    }
}

/// Says nothing of the names, which are other records'.
impl<T> fmt::Debug for Carried<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Carried")
    }
}

impl<T: Default> Clone for Carried<T> {
    fn clone(&self) -> Self {
        Self::default()
    }
}
