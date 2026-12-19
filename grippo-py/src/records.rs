// Project:   grippo
// File:      grippo-py/src/records.rs
// Purpose:   Field paths, raw JSON key reads and edits, literal rows and layered records
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The record reads beyond `read_path`: grippo's path type and text helpers
//! (`grippo.path`), top-level key reads and edits on raw JSON and literal rows
//! (`grippo.json`), and a text line and layered records (`grippo.record`).

mod keys;
mod layers;
mod path;
mod rows;

use pyo3::types::PyModule;
use pyo3::{Bound, PyResult};

pub(crate) use path::Path;

/// Add the record reads to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    path::register(m)?;
    keys::register(m)?;
    rows::register(m)?;
    layers::register(m)
}

/// `str` indices for byte offsets into one text, taken in ascending order.
///
/// A `bytes` record keeps its byte offsets.
pub(crate) enum Offsets<'a> {
    Bytes,
    Ascii,
    Text {
        text: &'a str,
        byte: usize,
        chars: usize,
    },
}

impl<'a> Offsets<'a> {
    /// The offsets of `bytes`, which are `str` indices when `is_str`.
    pub(crate) fn new(bytes: &'a [u8], is_str: bool) -> Self {
        if !is_str {
            return Self::Bytes;
        }
        match std::str::from_utf8(bytes) {
            Ok(text) if !text.is_ascii() => Self::Text {
                text,
                byte: 0,
                chars: 0,
            },
            _ => Self::Ascii,
        }
    }

    /// The index of byte offset `at`, which is no lower than the last one asked.
    pub(crate) fn of(&mut self, at: usize) -> usize {
        match self {
            Self::Bytes | Self::Ascii => at,
            Self::Text { text, byte, chars } => {
                let at = at.min(text.len());
                *chars += text.get(*byte..at).map_or(0, |run| run.chars().count());
                *byte = at;
                *chars
            }
        }
    }
}
