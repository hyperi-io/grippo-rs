// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/columns.rs
// Purpose:   A header's column names, each written once as a field-name part
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The names a header line gives, each quoted once where a field name needs
//! it, so a record reads its names without scanning them again.

use std::borrow::Cow;

use crate::sub::core::path::key_part;

/// `names` as field-name parts: each quoted when it holds `.`, `[`, `]` or `"`.
#[must_use]
pub fn parts<'n>(names: impl IntoIterator<Item = Cow<'n, str>>) -> Vec<String> {
    let part = |name| key_part(name).into_owned();
    names.into_iter().map(part).collect()
}
