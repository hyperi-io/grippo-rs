// Project:   grippo
// File:      grippo-py/src/text/mod.rs
// Purpose:   The text modules: conversions, domains, HTML, URIs, Windows command lines, user agents and IP sets
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One file for each text module of grippo. Each is registered flat on
//! `grippo._grippo` under a prefixed name, and `grippo.<module>` re-exports it
//! under the module's own name.

mod convert;
mod domain;
mod html;
mod ip;
mod ua;
mod uri;
mod windows;

use pyo3::sync::PyOnceLock;
use pyo3::types::{PyAnyMethods, PyModule};
use pyo3::{Bound, Py, PyAny, PyResult, Python};

pyo3::import_exception!(grippo._text_types, ConvertError);
pyo3::import_exception!(grippo._text_types, IpNetworkError);
pyo3::import_exception!(grippo._text_types, IpSetError);
pyo3::import_exception!(grippo._text_types, PercentError);
pyo3::import_exception!(grippo._text_types, UaError);

/// Add every text module to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    convert::register(m)?;
    domain::register(m)?;
    html::register(m)?;
    ip::register(m)?;
    ua::register(m)?;
    uri::register(m)?;
    windows::register(m)
}

/// The named tuple `name` from `grippo._text_types`.
pub fn row<'py>(py: Python<'py>, name: &str) -> PyResult<Bound<'py, PyAny>> {
    static TYPES: PyOnceLock<Py<PyModule>> = PyOnceLock::new();
    TYPES
        .get_or_try_init(py, || {
            PyResult::Ok(py.import("grippo._text_types")?.unbind())
        })?
        .bind(py)
        .getattr(name)
}

/// `str` indices for ascending byte offsets into one text.
pub struct Indices<'a> {
    text: &'a str,
    ascii: bool,
    byte: usize,
    char: usize,
}

impl<'a> Indices<'a> {
    pub const fn new(text: &'a str) -> Self {
        Self {
            text,
            ascii: text.is_ascii(),
            byte: 0,
            char: 0,
        }
    }

    /// The index of `byte`, which must not be before the last one asked for.
    pub fn of(&mut self, byte: usize) -> usize {
        if self.ascii {
            return byte;
        }
        self.char += self.text[self.byte..byte].chars().count();
        self.byte = byte;
        self.char
    }
}

/// The index of `word` among `allowed`, or a `ValueError` naming the choices.
pub fn choice(name: &str, word: &str, allowed: &[&str]) -> PyResult<usize> {
    allowed.iter().position(|&a| a == word).ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "{name} is one of {}, not {word:?}",
            allowed.join(", ")
        ))
    })
}
