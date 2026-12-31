// Project:   grippo
// File:      crates/grippo/src/sub/core/mod.rs
// Purpose:   Module root of grippo's vocabulary module
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The words every grippo module shares, with no engine: the matcher
//! tier, the regex dialect, number readings, the one value type, field
//! paths, the cost table, a parser's value hint and the error class every
//! failure reports.

#![forbid(unsafe_code)]

pub(crate) mod address;
pub mod cost;
#[doc(hidden)]
pub mod dialect;
mod error;
pub(crate) mod escape;
pub mod fold;
pub mod fp;
pub(crate) mod hex;
mod hint;
#[doc(hidden)]
pub mod lease;
mod miss;
pub mod number;
mod own;
pub mod path;
#[cfg(feature = "strmatch")]
pub(crate) mod rare;
pub mod score;
#[cfg(any(feature = "record", feature = "xml"))]
pub(crate) mod siblings;
#[cfg(any(
    feature = "format-ndjson",
    feature = "framing",
    feature = "json",
    feature = "record",
    feature = "xml"
))]
pub(crate) mod space;
#[cfg(feature = "strmatch")]
pub(crate) mod terminal;
#[doc(hidden)]
pub mod tier;
pub(crate) mod value;

pub use dialect::Dialect;
#[doc(hidden)]
pub use error::{Brief, brief_message, whole_names};
pub use error::{Classify, ErrorClass};
pub use hint::Hint;
pub use miss::Miss;
pub use own::CustomPart;
pub use tier::{Tier, TierCounts};
pub use value::{Kind, Value};

/// The UTF-8 byte order mark, `EF BB BF`, which some writers put first in a
/// file and which no JSON or XML reader counts as text.
pub const UTF8_BOM: &[u8; 3] = b"\xEF\xBB\xBF";
