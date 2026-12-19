// Project:   grippo
// File:      grippo-py/src/compose.rs
// Purpose:   Typed primitives composed into a grok parser with no pattern text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.compose`: a `Part` is a literal, a field scanner, a run of
//! characters, a run up to a literal, a choice of literals or an anchor, and
//! parts join into a `Grok`.

use grippo::compose as rust;
use grippo::compose::{Chars as RustChars, ComposeError as RustComposeError, Part as RustPart};
use pyo3::exceptions::PyValueError;
use pyo3::types::{PyAnyMethods, PyModule, PyModuleMethods, PyString};
use pyo3::{
    Bound, Py, PyAny, PyErr, PyResult, Python, pyclass, pyfunction, pymethods, wrap_pyfunction,
};

use crate::errors::{classed, guarded};
use crate::gil::detached;
use crate::grok::{Grok, build_error, hint_of};

pyo3::import_exception!(grippo._grok, ComposeError);

/// Add `Part`, `Chars` and the part functions to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Part>()?;
    m.add_class::<Chars>()?;
    m.add_function(wrap_pyfunction!(compose_literal, m)?)?;
    m.add_function(wrap_pyfunction!(compose_field, m)?)?;
    m.add_function(wrap_pyfunction!(compose_run, m)?)?;
    m.add_function(wrap_pyfunction!(compose_until, m)?)?;
    m.add_function(wrap_pyfunction!(compose_until_next, m)?)?;
    m.add_function(wrap_pyfunction!(compose_one_of, m)?)?;
    m.add_function(wrap_pyfunction!(compose_start, m)?)?;
    m.add_function(wrap_pyfunction!(compose_end, m)?)
}

/// A set of characters for `run`.
#[pyclass(frozen, module = "grippo.compose")]
pub struct Chars {
    inner: RustChars,
}

/// The one character of `text`.
fn one_char(text: &str) -> PyResult<char> {
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Ok(c),
        _ => Err(PyValueError::new_err(format!(
            "{text:?} is not one character"
        ))),
    }
}

#[pymethods]
impl Chars {
    /// These characters.
    #[staticmethod]
    fn of(chars: &str) -> Self {
        Self {
            inner: RustChars::of(chars),
        }
    }

    /// Every character from `first` to `last`, both included, each one character.
    #[staticmethod]
    fn range(first: &str, last: &str) -> PyResult<Self> {
        Ok(Self {
            inner: RustChars::range(one_char(first)?, one_char(last)?),
        })
    }

    /// Every character but these, a newline included unless it's listed.
    #[staticmethod]
    fn but(chars: &str) -> Self {
        Self {
            inner: RustChars::but(chars),
        }
    }

    /// The characters in either set.
    fn or_(&self, other: &Self) -> Self {
        Self {
            inner: self.inner.clone().or(&other.inner),
        }
    }
}

/// One primitive, or primitives joined.
#[pyclass(frozen, module = "grippo.compose")]
pub struct Part {
    inner: RustPart,
}

const fn part(inner: RustPart) -> Part {
    Part { inner }
}

fn compose_error(py: Python<'_>, e: &RustComposeError) -> PyErr {
    match e {
        RustComposeError::Build(source) => build_error(py, source),
        other => classed(ComposeError::new_err(other.to_string()), other),
    }
}

#[pymethods]
impl Part {
    /// This part, then `next`.
    fn then(&self, next: &Self) -> Self {
        part(self.inner.clone().then(next.inner.clone()))
    }

    /// This part, or else `other` where this one doesn't match.
    fn or_(&self, other: &Self) -> Self {
        part(self.inner.clone().or(other.inner.clone()))
    }

    /// This part where it matches, else nothing. A field inside one that didn't match isn't written.
    fn optional(&self) -> Self {
        part(self.inner.clone().optional())
    }

    /// Write what this part matched as the field `name`. `a.b` is a nested name.
    fn named(&self, name: String) -> Self {
        part(self.inner.clone().named(name))
    }

    /// Hint the named field's value as `hint`: `text`, `int`, `float` or `bool`.
    fn typed(&self, hint: &str) -> PyResult<Self> {
        Ok(part(self.inner.clone().typed(hint_of(hint)?)))
    }

    /// A `run` of at least `count` characters.
    fn at_least(&self, count: usize) -> Self {
        part(self.inner.clone().at_least(count))
    }

    /// A `run` of at most `count` characters.
    fn at_most(&self, count: usize) -> Self {
        part(self.inner.clone().at_most(count))
    }

    /// The parser for these parts, registered as `name`, such as `compose:access`.
    fn build(&self, py: Python<'_>, name: String) -> PyResult<Py<Grok>> {
        guarded(|| {
            let built = detached(py, || self.inner.build(name));
            let parser = built.map_err(|e| compose_error(py, &e))?;
            Py::new(py, Grok::of(parser))
        })
    }

    fn __repr__(&self) -> String {
        "Part(...)".to_owned()
    }
}

/// This text, exactly.
#[pyfunction]
fn compose_literal(text: String) -> Part {
    part(rust::literal(text))
}

/// The field scanner `name`, such as `IPV4` or `TIMESTAMP_ISO8601`.
#[pyfunction]
fn compose_field(name: String) -> Part {
    part(rust::field(name))
}

/// The longest run of `chars`, one or more, after which the rest matches.
#[pyfunction]
fn compose_run(chars: &Chars) -> Part {
    part(rust::run(chars.inner.clone()))
}

/// The shortest run of anything but a newline that ends at `literal`, then `literal`.
#[pyfunction]
fn compose_until(literal: String) -> Part {
    part(rust::until(literal))
}

/// The shortest run of anything but a newline after which the next part, and the rest, match.
#[pyfunction]
const fn compose_until_next() -> Part {
    part(rust::until_next())
}

/// The first of these literals that matches, in the order given.
#[pyfunction]
fn compose_one_of(literals: &Bound<'_, PyAny>) -> PyResult<Part> {
    if literals.is_instance_of::<PyString>() {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "literals is an iterable of str, not one str",
        ));
    }
    let mut all: Vec<String> = Vec::new();
    for literal in literals.try_iter()? {
        all.push(literal?.extract()?);
    }
    Ok(part(rust::one_of(all)))
}

/// The start of the input.
#[pyfunction]
const fn compose_start() -> Part {
    part(rust::start())
}

/// The end of the input.
#[pyfunction]
const fn compose_end() -> Part {
    part(rust::end())
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Chars>() <= 16);
const _: () = assert!(std::mem::align_of::<Part>() <= 16);
