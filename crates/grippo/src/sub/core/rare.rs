// Project:   grippo
// File:      crates/grippo/src/sub/core/rare.rs
// Purpose:   How rare a literal's rarest byte is in text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! How rare a literal's rarest byte is in text, from regex-syntax's byte
//! ranks, so a scan picks the literal or byte likeliest to be absent.

/// A byte ranked under this is rare enough to scan for, where regex-syntax
/// draws its own line (`hir/literal.rs`).
pub(crate) const RARE_RANK: u8 = 200;

/// Where `needle`'s rarest byte sits and its rank, counting the commoner of
/// its two ASCII cases. `None` when that byte ranks [`RARE_RANK`] or more.
pub(crate) fn rarest(needle: &[u8]) -> Option<(usize, u8)> {
    let rank = |b: u8| -> u8 {
        let rank = regex_syntax::hir::literal::rank;
        rank(b.to_ascii_lowercase()).max(rank(b.to_ascii_uppercase()))
    };
    let at = (0..needle.len()).min_by_key(|&i| rank(needle[i]))?;
    let least = rank(needle[at]);
    (least < RARE_RANK).then_some((at, least))
}
