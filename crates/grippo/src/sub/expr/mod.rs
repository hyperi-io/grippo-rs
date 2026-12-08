// Project:   grippo
// File:      crates/grippo/src/sub/expr/mod.rs
// Purpose:   Module root of CEL lowered to grippo's checks
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CEL lowered to grippo's own checks over a record read by field path.

#![forbid(unsafe_code)]

use crate::sub::core::path;
use crate::sub::json::json;
use crate::sub::record::record;
use crate::sub::strmatch::strmatch;

mod classify;
pub mod expr;

#[cfg(all(test, feature = "parse"))]
use crate::sub::formats::format;
#[cfg(test)]
use grippo_testkit as shared_tests;

/// The parser protocol and the plan, where the tests read them.
#[cfg(all(test, feature = "parse"))]
mod parse {
    pub use crate::sub::parser::parse::*;
    pub use crate::sub::plan::plan::*;
}
