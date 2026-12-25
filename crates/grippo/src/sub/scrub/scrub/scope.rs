// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/scope.rs
// Purpose:   A path's keys placed against a scrubber's scope a level at a time
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where each key of a path sits against a scrubber's scope and exceptions,
//! found from the key above it, so a key is placed once for every name below
//! it and no path is read whole. Below a key no scope path or exception can
//! still change, no key is placed at all.

use std::ops::ControlFlow;

use super::{KeyPath, Scrubber};
use crate::sub::core::lease;

/// A path's keys, root first, each placed against one policy's scope and
/// exceptions, down to the first settled one. Reading a path keeps every
/// level whose key repeats the last path's.
#[derive(Debug, Default)]
pub(super) struct ScopeLevels {
    /// The policy the levels were placed for, 0 for none, which no policy is.
    owner: u64,
    /// The words of `alive` a level takes.
    stride: usize,
    /// The keys, end to end.
    text: String,
    levels: Vec<Level>,
    /// For the root and each level, a bit for each scope path then each
    /// exception still matching that far.
    alive: Vec<u64>,
}

impl lease::Scratch for ScopeLevels {
    fn clear(&mut self) {
        self.owner = 0;
        self.text.clear();
        self.levels.clear();
        self.alive.clear();
    }

    fn room(&self) -> usize {
        lease::Scratch::room(&self.text)
            + lease::Scratch::room(&self.levels)
            + lease::Scratch::room(&self.alive)
    }
}

#[cfg(test)]
impl ScopeLevels {
    /// Levels holding `bytes` of room, to see the scratch trim them.
    pub(super) fn with_room(bytes: usize) -> Self {
        Self {
            text: String::with_capacity(bytes),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Level {
    /// Where its key ends in `text`.
    end: usize,
    /// It and every level below it are in scope.
    within: bool,
    /// A name whose value sits here is read.
    reads: bool,
    /// No scope path or exception is left to match below it, so every level
    /// below reads as `within` says.
    settled: bool,
}

impl ScopeLevels {
    /// The levels placed.
    pub(super) const fn len(&self) -> usize {
        self.levels.len()
    }

    /// Whether a name whose value sits at level `i` is read: a level past
    /// the last placed is below a settled one.
    pub(super) fn reads(&self, i: usize) -> bool {
        self.levels.get(i).map_or_else(
            || self.levels.last().is_some_and(|level| level.within),
            |level| level.reads,
        )
    }

    /// Whether the last level placed is settled.
    pub(super) fn settled(&self) -> bool {
        self.levels.last().is_some_and(|level| level.settled)
    }

    /// The key of level `i`.
    fn key(&self, i: usize) -> Option<&str> {
        let end = self.levels.get(i)?.end;
        let start = i.checked_sub(1).map_or(0, |up| self.levels[up].end);
        self.text.get(start..end)
    }

    /// Keeps the first `n` levels.
    pub(super) fn truncate(&mut self, n: usize) {
        if n >= self.levels.len() {
            return;
        }
        self.levels.truncate(n);
        self.text
            .truncate(self.levels.last().map_or(0, |level| level.end));
        self.alive.truncate((n + 1) * self.stride);
    }
}

/// Visits each set bit of `words` by index, clearing it where `keep` says no.
fn each_bit(words: &mut [u64], mut keep: impl FnMut(usize) -> bool) {
    for (w, word) in words.iter_mut().enumerate() {
        let mut bits = *word;
        while bits != 0 {
            let bit = bits.trailing_zeros();
            bits &= bits - 1;
            if !keep(w * 64 + bit as usize) {
                *word &= !(1 << bit);
            }
        }
    }
}

/// `count` set bits in `words` words.
fn all_bits(count: usize, words: usize, out: &mut Vec<u64>) {
    out.extend((0..words).map(|w| match count.saturating_sub(w * 64) {
        0 => 0,
        n if n >= 64 => u64::MAX,
        n => (1 << n) - 1,
    }));
}

impl Scrubber {
    /// Empties `at` for this policy, unless this policy placed it.
    pub(super) fn own_levels(&self, at: &mut ScopeLevels) {
        if at.owner == self.policy {
            return;
        }
        let scope = self.scope.len().div_ceil(64);
        let except = self.exceptions.len().div_ceil(64);
        at.owner = self.policy;
        at.stride = scope + except;
        at.text.clear();
        at.levels.clear();
        at.alive.clear();
        all_bits(self.scope.len(), scope, &mut at.alive);
        all_bits(self.exceptions.len(), except, &mut at.alive);
    }

    /// Places the path `keys` visits down to its first settled level,
    /// keeping the levels it shares with the last, and gives its length. With
    /// `stop`, the visit breaks as soon as every key left reads as the last
    /// one counted, and the length counts to that key.
    pub(super) fn place(&self, keys: KeyPath<'_>, at: &mut ScopeLevels, stop: bool) -> usize {
        self.own_levels(at);
        let (mut len, mut placed, mut shared, mut settled) = (0, 0, true, false);
        let _ = keys(&mut |key| {
            len += 1;
            if settled {
                return if stop {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                };
            }
            if !shared || at.key(placed) != Some(key) {
                if shared {
                    at.truncate(placed);
                    shared = false;
                }
                self.descend(at, key);
            }
            placed += 1;
            let level = at.levels[placed - 1];
            settled = level.settled;
            // An exception naming this level alone leaves it unread above
            // levels that are read, so the visit goes one key further.
            if stop && settled && level.reads == level.within {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        });
        at.truncate(placed);
        len
    }

    /// Whether a name whose value sits at `key`, below the last level, is
    /// read, placing `key` unless that level is settled.
    pub(super) fn enter(&self, at: &mut ScopeLevels, key: &str) -> bool {
        if at.settled() {
            return at.reads(at.levels.len());
        }
        self.descend(at, key);
        at.reads(at.levels.len() - 1)
    }

    /// Adds a level for `key` below the last, placed from the one above.
    fn descend(&self, at: &mut ScopeLevels, key: &str) {
        let depth = at.levels.len();
        let len = depth + 1;
        let from = depth * at.stride;
        at.alive.extend_from_within(from..from + at.stride);
        let below = &mut at.alive[from + at.stride..];
        let (scope, except) = below.split_at_mut(self.scope.len().div_ceil(64));
        let mut within =
            self.scope.is_empty() || at.levels.last().is_some_and(|level| level.within);
        if !within {
            each_bit(scope, |i| {
                let s = &self.scope[i];
                let n = s.segments.len();
                let held = depth >= n || s.segments[depth] == key;
                within |= held && (len > n || (len == n && !s.below));
                held
            });
        }
        // A level in scope keeps every level below it there.
        if within {
            scope.fill(0);
        }
        // By an exception, or named in the path of one that matches this far.
        let (mut covered, mut shut) = (false, false);
        each_bit(except, |i| {
            let x = &self.exceptions[i];
            let n = x.segments.len();
            let held = depth >= n || x.segments[depth] == key;
            covered |= held;
            shut |= held && x.below && len > n;
            // An exact exception covers no path longer than its own.
            held && (x.below || len < n)
        });
        // Below an exception's `.*` no name is read however deep, as outside the scope.
        if shut {
            within = false;
            scope.fill(0);
        }
        let settled = if within {
            except.iter().all(|&word| word == 0)
        } else {
            scope.iter().all(|&word| word == 0)
        };
        at.text.push_str(key);
        at.levels.push(Level {
            end: at.text.len(),
            within,
            reads: within && !covered,
            settled,
        });
    }
}
