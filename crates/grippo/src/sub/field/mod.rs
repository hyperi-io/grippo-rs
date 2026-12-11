// Project:   grippo
// File:      crates/grippo/src/sub/field/mod.rs
// Purpose:   Module root of the field scanners and timestamps
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Field scanners, IP networks, and the timestamps read with them under
//! the `time` feature.

#![forbid(unsafe_code)]

use crate::sub::kernel::kernel;

#[cfg(feature = "time")]
mod classify;
pub mod field;
pub mod ip;
pub(crate) mod steps;
#[cfg(feature = "time")]
pub mod time;

#[cfg(test)]
use grippo_testkit as shared_tests;
