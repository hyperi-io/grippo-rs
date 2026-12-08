// Project:   grippo
// File:      crates/grippo/src/sub/scrub/mod.rs
// Purpose:   Module root of secret, credential and PII redaction
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Secret, credential and PII redaction over text, JSON, XML and parsed
//! records.

#![forbid(unsafe_code)]

use crate::sub::core::path;
use crate::sub::record::record;
use crate::sub::strmatch::strmatch;

mod classify;
pub mod scrub;

#[cfg(all(test, feature = "parse"))]
#[allow(unused_imports, reason = "a feature set whose tests read none of it")]
use crate::sub::formats::format;
#[cfg(test)]
use grippo_testkit as shared_tests;

/// The parser protocol and the plan, where scrub and its tests read them.
#[cfg(feature = "parse")]
mod parse {
    pub use crate::sub::parser::parse::*;
    #[cfg(test)]
    #[allow(unused_imports, reason = "a feature set whose tests read none of it")]
    pub use crate::sub::plan::plan::*;
}
