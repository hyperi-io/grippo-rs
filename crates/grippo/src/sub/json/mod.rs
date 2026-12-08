// Project:   grippo
// File:      crates/grippo/src/sub/json/mod.rs
// Purpose:   Module root of the raw JSON reads
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Raw JSON bytes read with no value tree: a depth guard, many field
//! paths in one pass, top-level key edits and a literal index.

#![forbid(unsafe_code)]

use crate::sub::core::path;

mod classify;
pub mod json;
