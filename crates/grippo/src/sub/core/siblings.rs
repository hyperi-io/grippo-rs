// Project:   grippo
// File:      crates/grippo/src/sub/core/siblings.rs
// Purpose:   Whether a parent already has a child of a name, in about one compare
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The child names of each parent in a tree being built, so a repeated name
//! is found as it arrives. Every XML and nested-name writer asks this once a
//! child, so the common answers cost no compare: a 64-bit mask of name bits
//! says most names are new, and a scan of the names before settles the rest.
//! Past [`WIDE`] names one table, shared by every parent, holds them, so a
//! parent of many children costs linear work.
//!
//! The caller keeps the names and each parent's child ids: this module keeps
//! a [`Names`] a parent and the one [`Wide`] table.

use hashbrown::HashTable;
use hashbrown::hash_table::Entry::{Occupied, Vacant};

use crate::sub::core::path::same_bytes;

/// How many child names a parent scans before they go in the table.
pub(crate) const WIDE: u32 = 16;

/// One bit of 64 for `name`, from its length and end bytes.
#[inline]
#[must_use]
pub(crate) fn bit(name: &[u8]) -> u64 {
    let first = u64::from(name.first().copied().unwrap_or(0));
    let last = u64::from(name.last().copied().unwrap_or(0));
    let mixed =
        ((name.len() as u64) ^ (first << 8) ^ (last << 16)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    1 << (mixed >> 58)
}

/// One parent's child names: their bits, how many there are, and past [`WIDE`] the number its
/// names are in the table under.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Names {
    bits: u64,
    len: u32,
    /// `0` until then.
    table: u32,
}

/// The ids of a linked list from `first`, `next` giving each one's successor
/// and `u32::MAX` ending it.
pub(crate) fn linked(
    first: u32,
    next: impl Fn(u32) -> u32 + Clone,
) -> impl Iterator<Item = u32> + Clone {
    std::iter::successors((first != u32::MAX).then_some(first), move |&c| {
        Some(next(c)).filter(|&n| n != u32::MAX)
    })
}

impl Names {
    pub(crate) const EMPTY: Self = Self {
        bits: 0,
        len: 0,
        table: 0,
    };
}

/// A name in the table: its hash, the number of the parent it is under and its child id.
type Entry = (u64, u32, u32);

/// The child names of every parent past [`WIDE`]. Each parent takes a number of its own as it
/// passes, so one that is done with leaves names no later parent finds.
#[derive(Debug, Default)]
pub(crate) struct Wide {
    table: HashTable<Entry>,
    hasher: Option<ahash::RandomState>,
    parents: u32,
    /// The parents in the table that aren't closed.
    open: u32,
    /// The most names it held when it emptied, as [`Self::settle`] needs what the record used.
    most: usize,
}

impl Wide {
    /// Empty, keeping the table's room and its hasher.
    pub(crate) fn clear(&mut self) {
        self.parents = 0;
        self.open = 0;
        self.most = 0;
        self.table.clear();
    }

    pub(crate) fn settle(&mut self, entries: usize) {
        let used = self.most.max(self.table.len());
        self.clear();
        if used < self.table.capacity() / 4 {
            // An empty table rehashes nothing as it shrinks.
            self.table.shrink_to(entries, |_| 0);
        }
    }

    /// Closes the parent of `names`. The table empties as its last open parent closes, since
    /// taking out each parent's names costs more than leaving them. Emptying costs its whole room,
    /// so it waits until a quarter of that is used.
    #[inline]
    pub(crate) fn close(&mut self, names: Names) {
        if names.table != 0 {
            self.open -= 1;
            if self.open == 0 && self.table.len() >= self.table.capacity() / 4 {
                self.most = self.most.max(self.table.len());
                self.table.clear();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn room(&self) -> usize {
        self.table.capacity()
    }

    /// The child filed as `name` under parent `table`, or `None` after filing `child` there.
    #[inline]
    fn find_or_add<'n>(
        &mut self,
        table: u32,
        name: &[u8],
        child: u32,
        name_of: impl Fn(u32) -> &'n [u8],
    ) -> Option<u32> {
        let hasher = self.hasher.get_or_insert_with(ahash::RandomState::new);
        let hash = hasher.hash_one((table, name));
        let same = |&(h, t, c): &Entry| h == hash && t == table && same_bytes(name_of(c), name);
        match self.table.entry(hash, same, |e| e.0) {
            Occupied(found) => Some(found.get().2),
            Vacant(slot) => {
                slot.insert((hash, table, child));
                None
            }
        }
    }
}

impl Names {
    /// Takes a name of bit `b` where the bits alone say it is new.
    #[inline]
    pub(crate) const fn add_new(&mut self, b: u64) -> bool {
        let new = self.bits & b == 0 && self.len < WIDE;
        if new {
            self.bits |= b;
            self.len += 1;
        }
        new
    }

    #[cfg(test)]
    pub(crate) const fn len(self) -> u32 {
        self.len
    }

    /// The child named `name`. `children` lists the parent's child ids, one a
    /// name, and is read only at or under [`WIDE`] names.
    #[cfg(any(test, all(feature = "parse", feature = "record")))]
    pub(crate) fn find<'n>(
        self,
        name: &[u8],
        wide: &Wide,
        mut children: impl Iterator<Item = u32>,
        name_of: impl Fn(u32) -> &'n [u8],
    ) -> Option<u32> {
        if self.table != 0 {
            let hash = wide.hasher.as_ref()?.hash_one((self.table, name));
            let same =
                |e: &Entry| e.0 == hash && e.1 == self.table && same_bytes(name_of(e.2), name);
            return wide.table.find(hash, same).map(|e| e.2);
        }
        if self.bits & bit(name) == 0 {
            return None;
        }
        children.find(|&child| name_of(child) == name)
    }

    /// The child named `name`, or `None` after taking `child` as that name's
    /// first. `children` lists the parent's child ids, one a name, and is read
    /// only at or under [`WIDE`] names.
    #[inline]
    pub(crate) fn find_or_add<'n>(
        &mut self,
        name: &[u8],
        child: u32,
        wide: &mut Wide,
        children: impl Iterator<Item = u32> + Clone,
        name_of: impl Fn(u32) -> &'n [u8],
    ) -> Option<u32> {
        if self.table == 0 {
            if self.add_new(bit(name)) {
                return None;
            }
            let found = children.clone().find(|&c| same_bytes(name_of(c), name));
            if found.is_some() || self.len < WIDE {
                self.len += u32::from(found.is_none());
                return found;
            }
            self.widen(wide, children, &name_of);
        }
        let found = wide.find_or_add(self.table, name, child, name_of);
        self.len += u32::from(found.is_none());
        found
    }

    /// Files the parent's scanned `children` in the table, under the next number, as its names
    /// pass [`WIDE`].
    #[cold]
    #[inline(never)]
    fn widen<'n>(
        &mut self,
        wide: &mut Wide,
        children: impl Iterator<Item = u32>,
        name_of: &impl Fn(u32) -> &'n [u8],
    ) {
        wide.parents = wide.parents.wrapping_add(1);
        wide.open += 1;
        self.table = wide.parents;
        for child in children {
            wide.find_or_add(self.table, name_of(child), child, name_of);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Names, WIDE, Wide};

    /// Each of `names` found or added under one parent, held to a scan.
    fn run(names: &[&str]) {
        let (mut wide, mut set, mut ids) = (Wide::default(), Names::default(), Vec::<u32>::new());
        let name_of = |c: u32| names[c as usize].as_bytes();
        for (i, name) in names.iter().enumerate() {
            let i = u32::try_from(i).unwrap();
            let want = ids.iter().copied().find(|&c| names[c as usize] == *name);
            let found = set.find(name.as_bytes(), &wide, ids.iter().copied(), name_of);
            assert_eq!(found, want, "{name}");
            let added =
                set.find_or_add(name.as_bytes(), i, &mut wide, ids.iter().copied(), name_of);
            assert_eq!(added, want, "{name}");
            if added.is_none() {
                ids.push(i);
            }
        }
        assert_eq!(set.len() as usize, ids.len());
    }

    #[test]
    fn finds_each_repeat_below_and_past_wide() {
        run(&["a", "b", "a", "ab", "ba", "b", ""]);
        let many: Vec<String> = (0..3 * WIDE)
            .map(|i| format!("n{}", i % (WIDE + 5)))
            .collect();
        run(&many.iter().map(String::as_str).collect::<Vec<_>>());
    }

    /// A caller keeps the names it gave only when one is added, so a name found must leave the
    /// table as it was.
    #[test]
    fn a_name_found_again_adds_nothing_to_the_table() {
        for n in WIDE - 1..=WIDE + 2 {
            let names: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
            let name_of = |c: u32| names[c as usize].as_bytes();
            let (mut wide, mut set) = (Wide::default(), Names::default());
            for i in 0..n {
                let added = set.find_or_add(name_of(i), i, &mut wide, 0..i, name_of);
                assert_eq!(added, None);
            }
            let held = wide.table.len();
            for i in (0..n).cycle().take(10_000) {
                let mut dropped = set;
                let found = dropped.find_or_add(name_of(i), n, &mut wide, 0..n, name_of);
                assert_eq!(found, Some(i), "{n} names");
            }
            assert_eq!(wide.table.len(), held, "{n} names");
        }
    }

    #[test]
    fn the_table_empties_as_its_last_open_parent_closes() {
        let names: Vec<String> = (0..2 * WIDE).map(|i| format!("k{i}")).collect();
        let name_of = |c: u32| names[c as usize].as_bytes();
        let mut wide = Wide::default();
        let fill = |wide: &mut Wide| {
            let mut set = Names::default();
            for i in 0..2 * WIDE {
                set.find_or_add(name_of(i), i, wide, 0..i, name_of);
            }
            set
        };
        for _ in 0..1_000 {
            let outer = fill(&mut wide);
            let inner = fill(&mut wide);
            wide.close(inner);
            let found = outer.find(b"k3", &wide, 0..2 * WIDE, name_of);
            assert_eq!(found, Some(3));
            wide.close(outer);
            wide.close(Names::EMPTY);
        }
        let room = wide.room();
        assert!(room < 256, "{room}");
        wide.settle(0);
        assert_eq!(wide.room(), room, "the next record is as wide");
        wide.settle(0);
        assert_eq!(wide.room(), 0);
    }

    /// One wide parent leaves room that each narrow one after it must not pay to empty.
    #[test]
    fn emptying_costs_work_linear_in_the_names() {
        let names: Vec<String> = (0..20_000).map(|i| format!("k{i}")).collect();
        let name_of = |c: u32| names[c as usize].as_bytes();
        let mut wide = Wide::default();
        let (mut filed, mut emptied) = (0, 0);
        for n in std::iter::once(20_000).chain([WIDE + 1; 2_000]) {
            let mut set = Names::default();
            for i in 0..n {
                let added = set.find_or_add(name_of(i), i, &mut wide, 0..i, name_of);
                assert_eq!(added, None);
            }
            filed += n as usize;
            wide.close(set);
            emptied += if wide.table.is_empty() {
                wide.room()
            } else {
                0
            };
        }
        assert!(emptied <= 4 * filed, "{emptied} of room for {filed} names");
    }

    #[test]
    fn a_name_is_found_under_its_own_parent_alone() {
        let names: Vec<String> = (0..2 * WIDE).map(|i| format!("k{i}")).collect();
        let name_of = |c: u32| names[c as usize].as_bytes();
        let mut wide = Wide::default();
        for parent in 0..3 {
            let mut set = Names::default();
            for i in 0..2 * WIDE {
                let name = names[i as usize].as_bytes();
                let added = set.find_or_add(name, i, &mut wide, 0..i, name_of);
                assert_eq!(added, None, "parent {parent}, {i}");
            }
            assert_eq!(set.find(b"k3", &wide, 0..2 * WIDE, name_of), Some(3));
        }
    }
}
