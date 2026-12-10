// Project:   grippo
// File:      crates/grippo-testkit/src/lib.rs
// Purpose:   Test helpers the grippo crates share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The real-world corpus every area's tests read, what the false-positive
//! counts share, and the Windows lab text.
//! A dev-dependency alone: no published crate links it.

#![forbid(unsafe_code)]
#![allow(
    missing_docs,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::unnecessary_debug_formatting,
    reason = "test helpers, where a panic is the failing check"
)]

use std::path::{Path, PathBuf};

pub mod corpus;
pub mod fp;
pub mod instructions;
pub mod windows_text;
pub mod xml_docs;

/// The repository root, which holds `tests/corpus`, `tests/fixtures` and `docs`.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
