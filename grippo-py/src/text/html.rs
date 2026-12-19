// Project:   grippo
// File:      grippo-py/src/text/html.rs
// Purpose:   The text of an HTML fragment with its markup removed
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.html`: `strip_html`.

use std::borrow::Cow;

use pyo3::types::{PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyResult, Python, pyfunction, wrap_pyfunction};

use crate::errors::guarded;
use crate::fields::readable;
use crate::gil::detached_over;

/// Add `strip_html` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(strip_html, m)?)
}

/// `text` with its markup removed and its character references decoded, as a search index's
/// HTML character filter reads it.
#[pyfunction(name = "html_strip_html")]
fn strip_html<'py>(py: Python<'py>, text: &Bound<'py, PyString>) -> PyResult<Bound<'py, PyString>> {
    guarded(|| {
        let hay = readable(text)?;
        let stripped = detached_over(py, hay.len(), || grippo::html::strip_html(&hay));
        Ok(match stripped {
            Cow::Borrowed(_) => text.clone(),
            Cow::Owned(owned) => PyString::new(py, &owned),
        })
    })
}
