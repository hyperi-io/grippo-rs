// Project:   grippo
// File:      crates/grippo/src/sub/record/record/reads.rs
// Purpose:   A compiled set of paths and a stage that reads them from one record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Many paths read from one record, found once each.
//!
//! [`Reads`] is a set of paths compiled once and shared. A [`Stage`] is one
//! record's read of it: the record, the set and a frame the caller holds, where
//! each path is found the first time it is asked for and kept. A stage finds
//! the paths asked for, one at a time, unless its source reads the set in one
//! pass ([`Record::ONE_PASS`]) and sets [`Record::EAGER_MIN`]. Raw JSON
//! doesn't set it: a stage asked for one path of many would pay for them all. A
//! caller that will ask for every path calls [`Stage::fill`] first.
//!
//! A stage borrows the record, so nothing can write the record while one is
//! open: the write ends the stage.
//!
//! ```
//! use grippo::Value;
//! use grippo::record::{Found, Json, Reads, Record};
//!
//! let mut builder = Reads::builder();
//! let host = builder.path(&["host", "name"]);
//! let user = builder.path(&["user"]);
//! assert_eq!(builder.path(&["user"]), user);
//! let reads = builder.build();
//!
//! let json = Json::new(br#"{"host":{"name":"h1"},"user":"bob"}"#);
//! let mut frame: [Found<&str>; 2] = [None; 2];
//! let mut stage = reads.stage(json, &mut frame);
//! assert_eq!(json.text(stage.at(host)?)?, "h1");
//! assert_eq!(stage.scalar(user)?, Some(Value::from("bob")));
//! # Ok::<(), grippo::record::Miss>(())
//! ```

use std::hash::{BuildHasher, Hash, Hasher};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};

use hashbrown::HashTable;

use crate::sub::core::Value;

use super::{Miss, ReadPlan, Record, Wanted};

/// The id the next set takes. It only tells two sets apart, so a slot of one
/// isn't read as a slot of another.
static NEXT_SET: AtomicU64 = AtomicU64::new(1);

/// One path of a [`Reads`]: its place in the set, and which set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Slot {
    index: usize,
    set: u64,
}

impl Slot {
    /// The path's place in the set, from 0 in the order the paths were added.
    #[must_use]
    pub const fn index(self) -> usize {
        self.index
    }
}

/// What a [`Stage`] has found for a path: `None` before it is asked for.
pub type Found<At> = Option<Result<At, Miss>>;

/// The paths of a [`Reads`], as they are added.
#[derive(Debug)]
pub struct ReadsBuilder {
    set: u64,
    paths: Vec<Box<[String]>>,
    places: HashTable<usize>,
    hasher: ahash::RandomState,
}

impl Default for ReadsBuilder {
    fn default() -> Self {
        Self {
            set: NEXT_SET.fetch_add(1, Ordering::Relaxed),
            paths: Vec::new(),
            places: HashTable::new(),
            hasher: ahash::RandomState::new(),
        }
    }
}

fn hashed<'k>(hasher: &ahash::RandomState, keys: impl Iterator<Item = &'k str>) -> u64 {
    let mut hash = hasher.build_hasher();
    keys.for_each(|key| key.hash(&mut hash));
    hash.finish()
}

impl ReadsBuilder {
    /// The slot of `path`, a list of keys from the record's root, adding it
    /// when it is new. The same path gives the same slot.
    pub fn path<K: AsRef<str>>(&mut self, path: &[K]) -> Slot {
        let (paths, hasher) = (&mut self.paths, &self.hasher);
        let new = paths.len();
        let index = *self
            .places
            .entry(
                hashed(hasher, path.iter().map(AsRef::as_ref)),
                |&at| {
                    let keys = paths[at].iter().map(String::as_str);
                    keys.eq(path.iter().map(AsRef::as_ref))
                },
                |&at| hashed(hasher, paths[at].iter().map(String::as_str)),
            )
            .or_insert(new)
            .get();
        if index == new {
            paths.push(path.iter().map(|k| k.as_ref().to_owned()).collect());
        }
        Slot {
            index,
            set: self.set,
        }
    }

    /// The set of the paths added.
    #[must_use]
    pub fn build(self) -> Reads {
        Reads {
            set: self.set,
            plan: ReadPlan::owning(self.paths.into()),
        }
    }
}

/// A compiled set of paths, read together from each record. `Send + Sync`, so
/// one set serves every worker.
#[derive(Debug)]
pub struct Reads {
    set: u64,
    plan: ReadPlan,
}

impl Reads {
    /// An empty builder.
    #[must_use]
    pub fn builder() -> ReadsBuilder {
        ReadsBuilder::default()
    }

    /// The number of paths.
    #[must_use]
    pub fn len(&self) -> usize {
        self.plan.paths_keys().len()
    }

    /// Whether the set has no paths.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plan.paths_keys().is_empty()
    }

    /// The paths, in slot order.
    pub fn paths(&self) -> impl ExactSizeIterator<Item = &[String]> {
        self.plan.paths_keys().iter().map(|p| &**p)
    }

    pub(super) fn path_at(&self, i: usize) -> Option<&[String]> {
        self.plan.paths_keys().get(i).map(|p| &**p)
    }

    /// The path at `slot`, `None` for a slot of another set.
    #[must_use]
    pub fn path(&self, slot: Slot) -> Option<&[String]> {
        if slot.set != self.set {
            return None;
        }
        self.path_at(slot.index)
    }

    /// A stage over `record`, with `frame` for what it finds. The frame is
    /// emptied here. A path whose slot is past the end of the frame is found
    /// each time it is asked for and not kept, so a short frame costs time and
    /// never changes an answer.
    pub fn stage<'f, 'a, R: Record<'a>>(
        &'f self,
        record: R,
        frame: &'f mut [Found<R::At>],
    ) -> Stage<'f, 'a, R> {
        frame.fill(None);
        Stage {
            record,
            reads: self,
            frame,
            filled: false,
            record_lifetime: PhantomData,
        }
    }

    pub(super) const fn plan(&self) -> &ReadPlan {
        &self.plan
    }
}

/// One record's read of a [`Reads`]: each path found the first time it is
/// asked for, and kept in the frame.
pub struct Stage<'f, 'a, R: Record<'a>> {
    record: R,
    reads: &'f Reads,
    frame: &'f mut [Found<R::At>],
    /// The set has been read by [`Stage::fill`] or an eager first ask.
    filled: bool,
    record_lifetime: PhantomData<fn() -> &'a ()>,
}

impl<'a, R: Record<'a>> std::fmt::Debug for Stage<'_, 'a, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stage")
            .field("paths", &self.reads.len())
            .field("frame", &self.frame.len())
            .field("filled", &self.filled)
            .finish()
    }
}

impl<'f, 'a, R: Record<'a>> Stage<'f, 'a, R> {
    /// The record the stage reads.
    #[must_use]
    pub const fn record(&self) -> R {
        self.record
    }

    /// Where the value at `slot` sits: what [`Record::find`] gives for the
    /// slot's path, and what [`Record::find_some`] gives for it where the stage
    /// has read the set. Found once and kept.
    ///
    /// A set of [`Record::EAGER_MIN`] paths or more over a [`Record::ONE_PASS`]
    /// source is read with the first ask, the slots the frame holds no answer
    /// for and this one, and [`Stage::fill`] does so on request. That read runs
    /// once for a stage. Any other slot, and one the frame has no room for, is
    /// found as [`Record::find`] finds it each time it is asked for, so the
    /// frame's length never changes an answer and the work
    /// stays linear in the asks. An answer the frame holds is final: nothing
    /// reads the path again or writes the cell.
    ///
    /// # Errors
    ///
    /// The [`Miss`] the read gives, and [`Miss::MissingRoot`] for a slot of
    /// another set.
    pub fn at(&mut self, slot: Slot) -> Result<R::At, Miss> {
        if self.reads.path(slot).is_none() {
            return Err(Miss::MissingRoot);
        }
        let i = slot.index();
        if let Some(Some(found)) = self.frame.get(i) {
            return *found;
        }
        if R::ONE_PASS && self.reads.len() >= R::EAGER_MIN && !self.filled {
            return self.read_some(Some(i)).unwrap_or(Err(Miss::MissingRoot));
        }
        let found = self.record.find_in(self.reads, i);
        if let Some(cell) = self.frame.get_mut(i) {
            *cell = Some(found);
        }
        found
    }

    /// Reads the set, for a caller that will ask for every slot: one
    /// [`Record::find_some`] for the slots the frame holds no answer for over a
    /// [`Record::ONE_PASS`] source, and one [`Record::find`] for each such slot
    /// over any other. A slot the frame holds is left as it is and never read
    /// again, and one it has no room for is found when it is asked for. Raw JSON
    /// finds only the slots asked for otherwise, and a pass costs more than a
    /// `find` each when few are. A stage that has read the set already does
    /// nothing.
    pub fn fill(&mut self) {
        if self.filled {
            return;
        }
        if R::ONE_PASS {
            let _ = self.read_some(None);
        } else {
            self.filled = true;
            let (record, reads) = (self.record, self.reads);
            for (i, cell) in self.frame.iter_mut().enumerate().take(reads.len()) {
                if cell.is_none() {
                    *cell = Some(record.find_in(reads, i));
                }
            }
        }
    }

    /// The set the stage reads, to tell it from another set.
    #[must_use]
    pub const fn reads(&self) -> &'f Reads {
        self.reads
    }

    /// Where the value at `slot` sits, found on its own as [`Record::find`]
    /// finds it, with no one-pass read of the set. Found once and kept in the
    /// frame, so [`Stage::at`] on the same slot answers the same.
    ///
    /// # Errors
    ///
    /// The [`Miss`] [`Record::find`] gives, and [`Miss::MissingRoot`] for a
    /// slot of another set.
    pub fn at_alone(&mut self, slot: Slot) -> Result<R::At, Miss> {
        if self.reads.path(slot).is_none() {
            return Err(Miss::MissingRoot);
        }
        let i = slot.index();
        if let Some(Some(found)) = self.frame.get(i) {
            return *found;
        }
        let found = self.record.find_in(self.reads, i);
        if let Some(cell) = self.frame.get_mut(i) {
            *cell = Some(found);
        }
        found
    }

    /// The value at `slot` as [`Record::scalar`] reads it: `None` for a list
    /// or an object.
    ///
    /// # Errors
    ///
    /// As [`Stage::at`], and [`Miss::Malformed`] when the value can't be read.
    pub fn scalar(&mut self, slot: Slot) -> Result<Option<Value<'a>>, Miss> {
        let at = self.at(slot)?;
        self.record.scalar(at)
    }

    /// One [`Record::find_some`] for each slot the frame holds no answer for
    /// and for `extra`, which keeps the answers the frame has room for: a slot
    /// [`Stage::at_alone`] filled keeps its own. It gives the answer for
    /// `extra`, and makes no call where there is no such slot.
    fn read_some(&mut self, extra: Option<usize>) -> Option<Result<R::At, Miss>> {
        self.filled = true;
        let reads = self.reads;
        let room = self.frame.len().min(reads.len());
        let empty = self.frame[..room]
            .iter()
            .filter(|cell| cell.is_none())
            .count();
        // A slot with no room in the frame is read only where it is asked for.
        let past = extra.filter(|&i| (room..reads.len()).contains(&i));
        let count = empty + usize::from(past.is_some());
        if count == 0 {
            return None;
        }
        let wanted = if count == reads.len() {
            Wanted::all()
        } else {
            let mut wanted = Wanted::default();
            for (j, cell) in self.frame[..room].iter().enumerate() {
                if cell.is_none() {
                    wanted.insert(j);
                }
            }
            if let Some(i) = past {
                wanted.insert(i);
            }
            wanted
        };
        let frame = &mut *self.frame;
        let mut found_extra = None;
        let skipped = self.record.find_some(reads, &wanted, |j, found| {
            if let Some(cell) = frame.get_mut(j)
                && cell.is_none()
            {
                *cell = Some(found);
            }
            if Some(j) == extra {
                found_extra = Some(found);
            }
        });
        if skipped {
            for cell in frame[..room].iter_mut().filter(|cell| cell.is_none()) {
                *cell = Some(Err(Miss::MissingRoot));
            }
        }
        found_extra
    }
}
