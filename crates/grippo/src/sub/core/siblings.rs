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

use std::hash::BuildHasher as _;

use hashbrown::HashTable;
use hashbrown::hash_table::Entry;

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

/// One parent's child names: their bits, and how many there are.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Names {
    bits: u64,
    len: u32,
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
    /// No names yet.
    pub(crate) const EMPTY: Self = Self { bits: 0, len: 0 };
}

/// Empties `table` after a write and gives its room back down to `ceiling`
/// entries when the write used under a quarter of it, as
/// [`crate::sub::core::lease::settle`] does for a `Vec`.
pub(crate) fn settle<T>(table: &mut HashTable<T>, ceiling: usize) {
    let used = table.len();
    table.clear();
    if used < table.capacity() / 4 {
        // An empty table rehashes nothing as it shrinks.
        table.shrink_to(ceiling, |_| 0);
    }
}

/// The child names of every parent past [`WIDE`], by parent and child id.
#[derive(Debug, Default)]
pub(crate) struct Wide {
    table: HashTable<(u32, u32)>,
    hasher: Option<ahash::RandomState>,
}

fn hash(hasher: &ahash::RandomState, parent: u32, name: &[u8]) -> u64 {
    hasher.hash_one((parent, name))
}

impl Wide {
    /// Empty, keeping the table's room and its hasher.
    pub(crate) fn clear(&mut self) {
        self.table.clear();
    }

    /// Empty, as [`settle`] leaves a table.
    pub(crate) fn settle(&mut self, entries: usize) {
        settle(&mut self.table, entries);
    }

    /// Drops `parent`'s names, given each child id it holds.
    pub(crate) fn forget<'n>(
        &mut self,
        parent: u32,
        children: impl Iterator<Item = u32>,
        name_of: impl Fn(u32) -> &'n [u8],
    ) {
        let Some(hasher) = &self.hasher else {
            return;
        };
        for child in children {
            let found = self
                .table
                .find_entry(hash(hasher, parent, name_of(child)), |&(p, c)| {
                    p == parent && c == child
                });
            if let Ok(entry) = found {
                entry.remove();
            }
        }
    }
}

impl Names {
    /// How many names the parent has.
    #[must_use]
    pub(crate) const fn len(self) -> u32 {
        self.len
    }

    /// The child of `parent` named `name`. `children` lists the parent's child
    /// ids, one a name, and is read only at or under [`WIDE`] names.
    #[inline]
    pub(crate) fn find<'n>(
        self,
        parent: u32,
        name: &[u8],
        wide: &Wide,
        mut children: impl Iterator<Item = u32>,
        name_of: impl Fn(u32) -> &'n [u8],
    ) -> Option<u32> {
        if self.bits & bit(name) == 0 {
            return None;
        }
        if self.len > WIDE {
            return find_wide(parent, name, wide, name_of);
        }
        children.find(|&child| name_of(child) == name)
    }

    /// The child of `parent` named `name`, or `None` after taking `child`
    /// as that name's first. `children` lists the parent's child ids, one a
    /// name, and is read only at or under [`WIDE`] names.
    #[inline]
    pub(crate) fn find_or_add<'n>(
        &mut self,
        parent: u32,
        name: &[u8],
        child: u32,
        wide: &mut Wide,
        children: impl Iterator<Item = u32> + Clone,
        name_of: impl Fn(u32) -> &'n [u8],
    ) -> Option<u32> {
        let b = bit(name);
        if self.len > WIDE {
            self.bits |= b;
            let found = find_or_add_wide(parent, name, child, wide, name_of);
            self.len += u32::from(found.is_none());
            return found;
        }
        if self.bits & b != 0
            && let Some(found) = children.clone().find(|&c| name_of(c) == name)
        {
            return Some(found);
        }
        self.bits |= b;
        self.len += 1;
        if self.len > WIDE {
            to_wide(parent, name, child, wide, children, name_of);
        }
        None
    }
}

#[cold]
#[inline(never)]
fn find_wide<'n>(
    parent: u32,
    name: &[u8],
    wide: &Wide,
    name_of: impl Fn(u32) -> &'n [u8],
) -> Option<u32> {
    let hasher = wide.hasher.as_ref()?;
    wide.table
        .find(hash(hasher, parent, name), |&(p, c)| {
            p == parent && name_of(c) == name
        })
        .map(|&(_, c)| c)
}

/// Past [`WIDE`] names: one hash finds `name` below `parent` or files
/// `child` under it.
#[inline(never)]
fn find_or_add_wide<'n>(
    parent: u32,
    name: &[u8],
    child: u32,
    wide: &mut Wide,
    name_of: impl Fn(u32) -> &'n [u8],
) -> Option<u32> {
    let Wide { table, hasher } = wide;
    let hasher = &*hasher.get_or_insert_with(ahash::RandomState::new);
    let entry = table.entry(
        hash(hasher, parent, name),
        |&(p, c)| p == parent && name_of(c) == name,
        |&(p, c)| hash(hasher, p, name_of(c)),
    );
    match entry {
        Entry::Occupied(found) => Some(found.get().1),
        Entry::Vacant(slot) => {
            slot.insert((parent, child));
            None
        }
    }
}

/// Moves `parent`'s scanned `children` into the table as its names pass
/// [`WIDE`], with `child` as the first of `name`.
#[cold]
#[inline(never)]
fn to_wide<'n>(
    parent: u32,
    name: &[u8],
    child: u32,
    wide: &mut Wide,
    children: impl Iterator<Item = u32>,
    name_of: impl Fn(u32) -> &'n [u8],
) {
    let Wide { table, hasher } = wide;
    let hasher = &*hasher.get_or_insert_with(ahash::RandomState::new);
    let rehash = |&(p, c): &(u32, u32)| hash(hasher, p, name_of(c));
    for c in children {
        table.insert_unique(rehash(&(parent, c)), (parent, c), rehash);
    }
    table.insert_unique(hash(hasher, parent, name), (parent, child), rehash);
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
            let found = set.find(0, name.as_bytes(), &wide, ids.iter().copied(), name_of);
            assert_eq!(found, want, "{name}");
            let added = set.find_or_add(
                0,
                name.as_bytes(),
                i,
                &mut wide,
                ids.iter().copied(),
                name_of,
            );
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

    #[test]
    fn a_forgotten_parent_finds_nothing() {
        let names: Vec<String> = (0..2 * WIDE).map(|i| format!("k{i}")).collect();
        let name_of = |c: u32| names[c as usize].as_bytes();
        let (mut wide, mut set, mut ids) = (Wide::default(), Names::default(), Vec::new());
        for i in 0..2 * WIDE {
            let name = names[i as usize].as_bytes();
            assert_eq!(
                set.find_or_add(7, name, i, &mut wide, ids.iter().copied(), name_of),
                None
            );
            ids.push(i);
        }
        let find = |wide: &Wide| set.find(7, b"k3", wide, ids.iter().copied(), name_of);
        assert_eq!(find(&wide), Some(3));
        wide.forget(7, ids.iter().copied(), name_of);
        assert_eq!(find(&wide), None);
    }
}
