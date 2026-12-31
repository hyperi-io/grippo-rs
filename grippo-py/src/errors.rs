// Project:   grippo
// File:      grippo-py/src/errors.rs
// Purpose:   The exceptions the binding raises, and a panic raised as PanicError
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `PanicError` and `Refusal` from `grippo._errors`, and [`guarded`], which
//! raises a panic as `PanicError`.

use std::any::Any;
use std::fmt::Display;
use std::panic::{AssertUnwindSafe, catch_unwind};

use grippo::__private::brief_message;
use grippo::Classify;
use pyo3::exceptions::PyValueError;
use pyo3::types::PyAnyMethods;
#[cfg(debug_assertions)]
use pyo3::types::{PyModule, PyModuleMethods};
use pyo3::{Bound, PyAny, PyErr, PyResult, Python, intern};
#[cfg(debug_assertions)]
use pyo3::{pyfunction, wrap_pyfunction};

pyo3::import_exception!(grippo._errors, PanicError);
pyo3::import_exception!(grippo._errors, Refusal);
pyo3::import_exception!(grippo._errors, BacktrackLimitError);

/// Add `_panic`, the debug build's test hook, to the module.
#[cfg(debug_assertions)]
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(panic_hook, m)?)
}

/// `f`'s result, or `PanicError` when it panics. Every entry point that runs
/// grippo's code, or the binding's own on caller input, goes through it:
/// pyo3 raises a panic as `PanicException`, which `except Exception` misses.
pub fn guarded<T>(f: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|payload| Err(PanicError::new_err(message(payload.as_ref()))))
}

/// `error` as a `ValueError`, each long name it quotes cut.
pub fn value_error(error: impl Display) -> PyErr {
    PyValueError::new_err(brief_message(error))
}

/// `object` with its `error_class` set to the class grippo gives `source`.
pub fn set_class(object: &Bound<'_, PyAny>, source: &dyn Classify) -> PyResult<()> {
    object.setattr(intern!(object.py(), "error_class"), source.class().as_str())
}

/// `error` with its `error_class` set to the class grippo gives `source`.
pub fn classed(error: PyErr, source: &dyn Classify) -> PyErr {
    Python::attach(|py| match set_class(error.value(py).as_any(), source) {
        Ok(()) => error,
        Err(failed) => failed,
    })
}

/// The panic's message, read as pyo3 reads it.
fn message(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        return (*text).to_owned();
    }
    if let Some(text) = payload.downcast_ref::<String>() {
        return text.clone();
    }
    "panic from Rust code".to_owned()
}

/// Panics with `message`, so a test can see a panic raised as `PanicError`.
#[cfg(debug_assertions)]
#[pyfunction]
#[pyo3(name = "_panic")]
#[allow(clippy::panic, reason = "a test hook, in debug builds only")]
fn panic_hook(message: &str) -> PyResult<()> {
    guarded(|| panic!("{message}"))
}
