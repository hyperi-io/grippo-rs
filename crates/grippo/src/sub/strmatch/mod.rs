// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/mod.rs
// Purpose:   Module root of the regex, glob and signature matchers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Regex, glob and signature sets on the cheapest engine that agrees with
//! the pattern.

#![forbid(unsafe_code)]

#[allow(
    unused_imports,
    reason = "the matcher reads the core module at its old paths"
)]
use crate::sub::core::{Dialect, cost, tier};

mod classify;
pub mod strmatch;

#[doc(hidden)]
pub use classify::regex_error_class;

#[cfg(test)]
use grippo_testkit as shared_tests;
