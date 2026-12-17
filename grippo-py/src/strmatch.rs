// Project:   grippo
// File:      grippo-py/src/strmatch.rs
// Purpose:   strmatch's matcher for regex patterns, which runs a regex only where no faster check fits
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `StrMatcher`: a regex read as Rust's regex reads it, run on the cheapest
//! check that gives the same answer.

use grippo::strmatch::StrMatcher as RustMatcher;
use pyo3::exceptions::PyValueError;
use pyo3::types::{PyAnyMethods, PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyResult, Python, pyclass, pymethods};

use crate::errors::guarded;
use crate::fields::{hand_over, resolve};
use crate::gil::{detached, detached_over};

/// Add `StrMatcher` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<StrMatcher>()
}

/// A regex pattern, built once.
#[pyclass(frozen, module = "grippo")]
struct StrMatcher {
    inner: RustMatcher,
}

#[pymethods]
impl StrMatcher {
    #[new]
    fn new(py: Python<'_>, pattern: &str) -> PyResult<Self> {
        guarded(|| {
            detached(py, || RustMatcher::new(pattern))
                .map(|inner| Self { inner })
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    /// `True` when the pattern matches anywhere in `text`.
    fn is_match(&self, text: &Bound<'_, PyString>) -> PyResult<bool> {
        guarded(|| {
            let raw = hand_over(text)?;
            let (valid, bytes) = (raw.valid(), raw.bytes());
            detached_over(text.py(), bytes.len(), || {
                let hay = resolve(valid, bytes)?;
                Ok(self.inner.is_match(hay.as_bytes()))
            })
        })
    }

    /// The pattern as given.
    #[getter]
    fn pattern(&self) -> &str {
        self.inner.pattern()
    }

    /// The check a match runs: `Byte`, `Literal`, `LiteralSet` or `Regex`.
    #[getter]
    fn tier(&self) -> PyResult<String> {
        guarded(|| Ok(self.inner.tier().to_string()))
    }

    /// What to change to reach a faster tier, empty when there's nothing to change.
    #[getter]
    const fn hint(&self) -> &'static str {
        self.inner.hint()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let pattern = PyString::new(py, self.inner.pattern()).repr()?;
        Ok(format!("StrMatcher({pattern})"))
    }
}
