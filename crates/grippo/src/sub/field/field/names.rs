// Project:   grippo
// File:      crates/grippo/src/sub/field/field/names.rs
// Purpose:   The English month and weekday names every timestamp reader shares
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The names the field scanners, the timestamp dialects and the date matchers
//! all read. The abbreviation of each is its first three letters.

/// Month names, January first.
#[doc(hidden)]
pub const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Day names, Sunday first.
#[doc(hidden)]
pub const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// The three-letter abbreviation of `name`, one of [`MONTHS`] or [`WEEKDAYS`].
#[doc(hidden)]
#[must_use]
pub fn abbreviation(name: &str) -> &str {
    name.get(..3).unwrap_or(name)
}

/// What follows the abbreviation in `name`: `uary` for January, empty for May.
#[doc(hidden)]
#[must_use]
pub fn ending(name: &str) -> &str {
    name.get(3..).unwrap_or_default()
}
