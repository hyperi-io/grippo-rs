// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/bytes.rs
// Purpose:   The regex crate's bytes module on strmatch's plans
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`grippo::regex`](super) for a haystack of bytes, which needn't be UTF-8.
//!
//! ```
//! use grippo::regex::bytes::Regex;
//!
//! let re = Regex::new(r"(?-u)(?<name>[^\x00]+)\x00")?;
//! let names: Vec<&[u8]> = re
//!     .captures_iter(b"foo\x00qu\xFFux\x00")
//!     .map(|caps| caps.name("name").unwrap().as_bytes())
//!     .collect();
//! assert_eq!(names, [&b"foo"[..], b"qu\xFFux"]);
//! # Ok::<(), grippo::regex::Error>(())
//! ```
//!
//! With the flag `u` off a class or `.` can match part of a character, which a
//! [`super::Regex`] rejects.

use super::generic;

#[doc(hidden)]
pub use super::Locations;
pub use super::replace::bytes::{NoExpand, Replacer, ReplacerRef};
pub use super::{CaptureLocations, CaptureNames, SetMatches, SetMatchesIntoIter, SetMatchesIter};
#[doc(inline)]
pub use crate::__bytes_regex as regex;

/// A [`Regex`] compiled at its first use and kept, as `&'static Regex`.
///
/// ```
/// use grippo::regex::bytes::regex;
///
/// assert!(regex!("[a-z]").is_match(b"a"));
/// ```
///
/// A pattern that isn't valid panics there.
#[macro_export]
#[doc(hidden)]
macro_rules! __bytes_regex {
    ($re:literal) => {{
        static REGEX: ::std::sync::LazyLock<$crate::regex::bytes::Regex> =
            ::std::sync::LazyLock::new(|| {
                $crate::regex::bytes::Regex::new($re).expect("invalid regex pattern")
            });
        let re: &$crate::regex::bytes::Regex = &REGEX;
        re
    }};
}

names!([u8]);
