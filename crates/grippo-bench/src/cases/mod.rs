// Project:   grippo
// File:      crates/grippo-bench/src/cases/mod.rs
// Purpose:   The bench cases, one module a group
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each group's arms, by the group bench that runs them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "a case that fails to build is a bench bug"
)]

pub mod app;
