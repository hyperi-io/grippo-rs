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

pub(crate) use layers::LayerPlan;
pub(crate) use path::{Path, path_of};

/// Add the record reads to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    path::register(m)?;
    keys::register(m)?;
    rows::register(m)?;
    layers::register(m)
}
