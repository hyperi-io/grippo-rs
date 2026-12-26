// Project:   grippo
// File:      crates/grippo/benches/common/part.rs
// Purpose:   The two sides of the worked bench: a part and what people use today
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the worked bench counts, held to one answer on each value.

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

/// The part's regex on the `regex` crate, held to the start as the scan is. That crate reads no
/// lookaround, so take out any yours has.
fn regex(part: &Field) -> Regex {
    Regex::new(&format!("^(?:{})", part.regex)).expect("the regex crate reads it")
}

/// Where `regex` ends in `value`, 0 for no match.
fn end(regex: &Regex, value: &str) -> usize {
    regex.find(value).map_or(0, |found| found.end())
}

/// Where `part` ends in a value, 0 for no match.
pub fn part(part: &Field) -> impl Fn(&str) -> usize {
    let (scan, regex) = (part.scan, regex(part));
    move |value| match scan(value.as_bytes(), 0) {
        Scan::Match(end) => end,
        // A grok pattern runs the regex here too, so the part pays for it.
        Scan::Defer => end(&regex, value),
        _ => 0,
    }
}

/// Where the rival ends in a value, 0 for no match.
pub fn rival() -> impl Fn(&str) -> usize {
    let regex = regex(&PART);
    move |value| end(&regex, value)
}
