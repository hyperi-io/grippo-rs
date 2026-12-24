// Project:   grippo
// File:      crates/grippo-testkit/src/lib.rs
// Purpose:   Test helpers the grippo crates share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The real-world corpus every area's tests read, what the false-positive
//! counts share, the Windows lab text, and the counting allocator the
//! allocation tests install.
//! A dev-dependency alone: no published crate links it.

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

#[allow(unsafe_code, reason = "a global allocator implements an unsafe trait")]
pub mod alloc;
pub mod cel_int;
pub mod corpus;
pub mod fp;
pub mod instructions;
pub mod json_fields;
pub mod windows_text;
pub mod xml_docs;

#[cfg(test)]
#[global_allocator]
static COUNTING: alloc::Counting = alloc::Counting;

/// The repository root, which holds `crates/grippo-bench` (the corpus), `tests/fixtures` and `docs`.
///
/// The workspace holding the crate cargo is running wins over the one this
/// crate was built in, because a shared build directory can reuse a build
/// from another checkout.
pub fn repo() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .and_then(|dir| {
            Path::new(&dir)
                .ancestors()
                .find(|d| d.join("Cargo.lock").is_file())
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
}
