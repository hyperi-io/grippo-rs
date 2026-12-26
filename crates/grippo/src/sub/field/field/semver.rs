// Project:   grippo
// File:      crates/grippo/src/sub/field/field/semver.rs
// Purpose:   The grok field for a semantic version, read by the semver crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::{Edge, Field, Scan, byte, slice, some_if};

/// Past the most a number of a version is, as 20 digits can pass `u64`.
const LIMIT: u64 = 10_u64.pow(19);

/// The most parts a pre-release or a build has, so that a run of versions
/// joined by `-` isn't read to its end from each of them.
const PARTS: usize = 8;

macro_rules! number_re {
    () => {
        "(?:0|[1-9][0-9]{0,18})"
    };
}

macro_rules! identifier_re {
    () => {
        "(?:[0-9]*[A-Za-z-][0-9A-Za-z-]*|0|[1-9][0-9]*)"
    };
}

/// `SEMVER`, a version as [Semantic Versioning 2.0](https://semver.org) writes
/// one, with its pre-release and build.
///
/// Text may stand in front, so `v1.2.3` and `app-1.2.3` hold `1.2.3`. Four
/// numbers, an IP address, aren't a version. A number has at most 19 digits,
/// and a pre-release or a build at most 8 parts. It isn't in
/// [`FIELDS`](super::FIELDS), so that list is the same in every build.
///
/// ```
/// use grippo::field::{SEMVER, Scan};
///
/// assert_eq!((SEMVER.scan)(b"v1.2.3-rc.1+5 up", 1), Scan::Match(13));
/// assert_eq!((SEMVER.scan)(b"10.0.0.1", 0), Scan::NoMatch);
/// ```
pub static SEMVER: Field = Field::new(
    "SEMVER",
    concat!(
        semver_before!(),
        number_re!(),
        r"(?:\.",
        number_re!(),
        "){2}(?:-",
        identifier_re!(),
        r"(?:\.",
        identifier_re!(),
        r"){0,7})?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+){0,7})?",
        semver_after!(),
    ),
    scan,
);

fn scan(h: &[u8], at: usize) -> Scan {
    if !Edge::SemverBefore.holds(h, at) {
        return Scan::NoMatch;
    }
    let (mut end, numbers) = joined(h, at, |b| b.is_ascii_digit());
    if numbers != 3 {
        return Scan::NoMatch;
    }
    for mark in *b"-+" {
        if byte(h, end) == Some(mark) {
            end = joined(h, end + 1, |b| b.is_ascii_alphanumeric() || b == b'-').0;
        }
    }
    if !Edge::SemverAfter.holds(h, end) {
        return Scan::NoMatch;
    }
    let text = std::str::from_utf8(slice(h, at, end)).unwrap_or_default();
    let read = semver::Version::parse(text);
    let short = |v: semver::Version| v.major.max(v.minor).max(v.patch) < LIMIT;
    some_if(read.is_ok_and(short), end)
}

/// The end of at most `PARTS` runs of `keep` that single dots join, from `at`,
/// and how many there are.
fn joined(h: &[u8], at: usize, keep: impl Fn(u8) -> bool) -> (usize, usize) {
    let (mut end, mut parts) = (at, 1);
    while let Some(b) = byte(h, end) {
        let dot = b == b'.' && parts < PARTS && byte(h, end + 1).is_some_and(&keep);
        if !dot && !keep(b) {
            break;
        }
        parts += usize::from(dot);
        end += 1;
    }
    (end, parts)
}
