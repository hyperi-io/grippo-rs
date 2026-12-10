// Project:   grippo
// File:      crates/grippo/src/sub/core/tier.rs
// Purpose:   The cost tier every matcher and parser reports
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One tier enum for matching and parsing, ranked by worst-case complexity
//! class rather than by a nanosecond figure.

/// The engine class a matcher or parser runs on.
///
/// Variants are ordered fastest first. [`Self::class`] groups them by
/// worst-case complexity, and [`Self::rank`] orders them for `min_tier`
/// gates.
///
/// | Variant | Class | Worst case |
/// |---|---|---|
/// | `Fixed` | 0 | O(1) per field: fixed offsets, length-prefixed frames |
/// | `Byte`, `Literal`, `LiteralSet` | 1 | O(n) scan: memchr, memmem, aho-corasick |
/// | `Field` | 2 | O(field): anchored field parsers that never backtrack |
/// | `Regex` | 3 | O(n * pattern): the linear-time regex engine |
/// | `Backtracking` | 4 | exponential: lookaround and backreferences |
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tier {
    /// Fixed offsets or a length-prefixed frame.
    Fixed,
    /// `memchr` / `memchr2/3` / single-byte `starts_with` / `ends_with` / `==`,
    /// or one ASCII class test per byte from the start.
    Byte,
    /// One multi-byte literal through `memmem::Finder` / `starts_with` /
    /// `ends_with` / `==`.
    Literal,
    /// `aho-corasick` over two or more literals, with an optional uniform
    /// anchor at the start or the end.
    LiteralSet,
    /// An anchored field parser: an address, a number, a timestamp.
    Field,
    /// The linear-time `regex-automata` meta engine.
    Regex,
    /// A backtracking engine. Has no worst-case bound.
    Backtracking,
}

impl Tier {
    /// Every tier, fastest first. [`Self::index`] is the position in this slice.
    pub const ALL: &'static [Self] = &[
        Self::Fixed,
        Self::Byte,
        Self::Literal,
        Self::LiteralSet,
        Self::Field,
        Self::Regex,
        Self::Backtracking,
    ];

    /// Position in [`Self::ALL`], for per-tier count arrays.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Fixed => 0,
            Self::Byte => 1,
            Self::Literal => 2,
            Self::LiteralSet => 3,
            Self::Field => 4,
            Self::Regex => 5,
            Self::Backtracking => 6,
        }
    }

    /// Worst-case complexity class, 0 to 4. See the table on [`Tier`].
    #[must_use]
    pub const fn class(self) -> u8 {
        match self {
            Self::Fixed => 0,
            Self::Byte | Self::Literal | Self::LiteralSet => 1,
            Self::Field => 2,
            Self::Regex => 3,
            Self::Backtracking => 4,
        }
    }

    /// Cost rank, higher is faster: `Fixed` 7 down to `Backtracking` 1.
    ///
    /// Compare ranks, never the numbers themselves: a later tier can shift them.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        reason = "there are seven tiers, and a u8 holds 255"
    )]
    pub const fn rank(self) -> u8 {
        (Self::ALL.len() - self.index()) as u8
    }
}

/// How many matchers run on each tier, read by [`Tier`]: `counts[Tier::Regex]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TierCounts([usize; Tier::ALL.len()]);

impl TierCounts {
    /// Count one more on `tier`.
    #[doc(hidden)]
    pub const fn add(&mut self, tier: Tier) {
        self.0[tier.index()] += 1;
    }

    /// Each tier and its count, fastest first.
    pub fn iter(&self) -> impl Iterator<Item = (Tier, usize)> + '_ {
        Tier::ALL.iter().map(|&tier| (tier, self.0[tier.index()]))
    }

    /// The count over every tier.
    #[must_use]
    pub fn total(&self) -> usize {
        self.0.iter().sum()
    }
}

impl std::ops::Index<Tier> for TierCounts {
    type Output = usize;

    fn index(&self, tier: Tier) -> &usize {
        &self.0[tier.index()]
    }
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Fixed => "Fixed",
            Self::Byte => "Byte",
            Self::Literal => "Literal",
            Self::LiteralSet => "LiteralSet",
            Self::Field => "Field",
            Self::Regex => "Regex",
            Self::Backtracking => "Backtracking",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Tier;

    #[test]
    fn all_is_in_index_order_and_ranks_fall() {
        for (i, tier) in Tier::ALL.iter().enumerate() {
            assert_eq!(tier.index(), i, "{tier}");
        }
        for pair in Tier::ALL.windows(2) {
            assert!(
                pair[0].rank() > pair[1].rank(),
                "{} vs {}",
                pair[0],
                pair[1]
            );
            assert!(
                pair[0].class() <= pair[1].class(),
                "{} vs {}",
                pair[0],
                pair[1]
            );
        }
        assert_eq!(Tier::Fixed.rank(), 7);
        assert_eq!(Tier::Backtracking.rank(), 1);
    }

    #[test]
    fn classes_match_the_design_table() {
        let classes: Vec<u8> = Tier::ALL.iter().map(|t| t.class()).collect();
        assert_eq!(classes, [0, 1, 1, 1, 2, 3, 4]);
    }
}
