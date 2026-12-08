// Project:   grippo
// File:      crates/grippo/src/sub/ua/mod.rs
// Purpose:   Module root of the user agent reader
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! User agents, operating systems and devices read with a uap-core style
//! rule table.

#![forbid(unsafe_code)]

use crate::sub::strmatch::strmatch;

mod classify;
pub mod ua;

#[cfg(test)]
use grippo_testkit as shared_tests;
