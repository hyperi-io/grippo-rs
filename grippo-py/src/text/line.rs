// Project:   grippo
// File:      grippo-py/src/text/line.rs
// Purpose:   A log line with the characters readers split it on escaped
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.text`: `escape_line_breaks`.

use std::borrow::Cow;

use pyo3::types::{PyAny, PyModule, PyModuleMethods};
use pyo3::{Bound, PyResult, Python, pyfunction, wrap_pyfunction};

use crate::errors::guarded;
use crate::gil::detached_over;
use crate::scrub_more::Text;

/// Add `escape_line_breaks` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(escape_line_breaks, m)?)
}

/// `line` with each C1 control and each U+2028 or U+2029 written as a `\uXXXX` escape, in the
/// type it came in.
#[pyfunction(name = "text_escape_line_breaks")]
fn escape_line_breaks<'py>(
    py: Python<'py>,
    line: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let text = Text::of(line)?;
        let bytes = text.bytes()?;
        let escaped = detached_over(py, bytes.len(), || {
            match grippo::text::escape_line_breaks(&bytes) {
                Cow::Borrowed(_) => None,
                Cow::Owned(out) => Some(out),
            }
        });
        text.answer(escaped)
    })
}
