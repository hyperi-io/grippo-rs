// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/generic.rs
// Purpose:   The drop-in types over the kind of haystack they search
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The types behind [`grippo::regex`](super) and
//! [`grippo::regex::bytes`](super::bytes), over the kind of haystack they
//! search: `str` for the first and `[u8]` for the second.

pub use super::builder::Builder;
pub use super::iter::{CaptureMatches, Matches, Split, SplitN};
pub use super::matches::{Captures, Match, SubCaptureMatches};
pub use super::regex::Regex;
pub use super::set::RegexSet;
