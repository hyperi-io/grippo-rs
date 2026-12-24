// Project:   grippo
// File:      crates/grippo/benches/common/part.rs
// Purpose:   The two sides of the worked bench: a part and what people use today
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the worked bench counts, held to one answer by a test.

use std::hint::black_box;

use grippo::field::{Field, Scan};
use regex::Regex;

/// The part being measured: swap it for a `use` of yours.
pub static PART: Field = Field::new("TICKET", "#[0-9]", |line, at| match &line[at..] {
    [b'#', b'0'..=b'9', ..] => Scan::Match(at + 2),
    _ => Scan::NoMatch,
});

/// Values from your own data, each starting where the part is asked, with
/// some it must turn down.
pub const VALUES: &[&str] = &["#7", "#9, reopened", "#x", "7"];

/// What each side gives on [`VALUES`]. A test prints the new one when they move.
pub const DIGEST: u64 = 2 * 31 * 31 * 31 + 2 * 31 * 31;

/// Folds where each value ends, 0 for none, so a side that reads other text shows.
fn fold(ends: impl Iterator<Item = usize>) -> u64 {
    ends.fold(0, |d, end| d.wrapping_mul(31).wrapping_add(end as u64))
}

/// One pass of the part over the values.
pub fn part() -> impl Fn() -> u64 {
    || {
        let ends = black_box(VALUES).iter().map(|v| {
            let Scan::Match(end) = (PART.scan)(v.as_bytes(), 0) else {
                return 0;
            };
            end
        });
        fold(ends)
    }
}

/// One pass of the rival: the part's regex on the `regex` crate, built once.
/// That crate reads no lookaround, so take out any yours has.
pub fn rival() -> impl Fn() -> u64 {
    let regex = Regex::new(&format!("^(?:{})", PART.regex)).expect("the regex crate reads it");
    move || {
        let ends = black_box(VALUES)
            .iter()
            .map(|v| regex.find(v).map_or(0, |found| found.end()));
        fold(ends)
    }
}
