// Project:   grippo
// File:      grippo-py/src/text/line.rs
// Purpose:   A log line with the characters readers split it on escaped
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.text`: `escape_line_breaks`.

use std::borrow::Cow;

use pyo3::types::{PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyResult, Python, pyfunction, wrap_pyfunction};

use crate::errors::guarded;
use crate::fields::readable;
use crate::gil::detached_over;

/// Add `escape_line_breaks` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(escape_line_breaks, m)?)
}

/// `line` with each C1 control and each U+2028 or U+2029 written as a `\uXXXX` escape.
#[pyfunction(name = "text_escape_line_breaks")]
fn escape_line_breaks<'py>(
    py: Python<'py>,
    line: &Bound<'py, PyString>,
) -> PyResult<Bound<'py, PyString>> {
    guarded(|| {
        let hay = readable(line)?;
        let escaped = detached_over(py, hay.len(), || {
            grippo::text::escape_line_breaks(hay.as_bytes())
        });
        Ok(match escaped {
            Cow::Borrowed(_) => line.clone(),
            // Every escape is ASCII written over whole characters of UTF-8 text.
            Cow::Owned(bytes) => PyString::new(py, &String::from_utf8_lossy(&bytes)),
        })
    })
}
