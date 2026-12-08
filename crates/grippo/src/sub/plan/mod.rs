// Project:   grippo
// File:      crates/grippo/src/sub/plan/mod.rs
// Purpose:   Module root of the plan driver
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The driver that runs a chain of parsers, from a config or a chain
//! string.

#![forbid(unsafe_code)]

mod classify;
pub mod plan;
