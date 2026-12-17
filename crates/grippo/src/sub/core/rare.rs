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

/// How a scan matches a literal's ASCII letters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Case {
    /// Byte for byte, so a byte ranks as itself.
    Exact,
    /// In either case, so a letter ranks as the commoner of its two.
    Either,
}

/// Where `needle`'s rarest byte sits and its rank, read as `case` says.
/// `None` when that byte ranks [`RARE_RANK`] or more.
pub(crate) fn rarest(needle: &[u8], case: Case) -> Option<(usize, u8)> {
    let rank = |b: u8| -> u8 {
        let rank = regex_syntax::hir::literal::rank;
        match case {
            Case::Exact => rank(b),
            Case::Either => rank(b.to_ascii_lowercase()).max(rank(b.to_ascii_uppercase())),
        }
    };
    let at = (0..needle.len()).min_by_key(|&i| rank(needle[i]))?;
    let least = rank(needle[at]);
    (least < RARE_RANK).then_some((at, least))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rarest_ranks_letters_by_the_case_the_scan_reads() {
        for (needle, case, want) in [
            (&b"CEF:"[..], Case::Exact, Some((2, 162))),
            (b"CEF:", Case::Either, None),
            (b"cef:", Case::Exact, None),
            (b"a{b", Case::Either, Some((1, 182))),
            (b"", Case::Exact, None),
        ] {
            assert_eq!(rarest(needle, case), want, "{needle:?} {case:?}");
        }
    }
}
