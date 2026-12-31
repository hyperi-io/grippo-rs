// Project:   grippo
// File:      grippo-py/src/records/path.rs
// Purpose:   grippo's field path type and the helpers that read a field name's keys
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.path`: a field path in grippo's grammar, and the helpers a parser's
//! field names are read with.

use grippo::__private::Brief;
use grippo::path::{
    MAX_DOTTED_PARTS, Path as RustPath, PathError, PathStep, after_key, below, canonical,
    first_key, key_part, keys, needs_quotes, push_key,
};
use pyo3::exceptions::PyValueError;
use pyo3::types::{PyAnyMethods, PyModule, PyModuleMethods, PyString, PyTuple};
use pyo3::{
    Bound, IntoPyObject, PyAny, PyErr, PyResult, Python, pyclass, pyfunction, pymethods,
    wrap_pyfunction,
};

use crate::arguments::strings;
use crate::errors::guarded;

/// Add `Path` and the path helpers to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Path>()?;
    m.add("PATH_MAX_DOTTED_PARTS", MAX_DOTTED_PARTS)?;
    m.add_function(wrap_pyfunction!(path_canonical, m)?)?;
    m.add_function(wrap_pyfunction!(path_keys, m)?)?;
    m.add_function(wrap_pyfunction!(path_first_key, m)?)?;
    m.add_function(wrap_pyfunction!(path_after_key, m)?)?;
    m.add_function(wrap_pyfunction!(path_below, m)?)?;
    m.add_function(wrap_pyfunction!(path_needs_quotes, m)?)?;
    m.add_function(wrap_pyfunction!(path_key_part, m)?)?;
    m.add_function(wrap_pyfunction!(path_push_key, m)?)
}

fn invalid(error: &PathError) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// The path `text` spells in grippo's grammar, or split at each `.` when `dots_only`.
pub(crate) fn path_of(text: &str, dots_only: bool) -> PyResult<RustPath> {
    let bad = |why: &dyn std::fmt::Display| {
        PyValueError::new_err(format!("path {:?}: {why}", Brief(text)))
    };
    if !dots_only {
        return RustPath::parse(text).map_err(|e| bad(&e));
    }
    if text.split('.').any(str::is_empty) {
        return Err(bad(&"an empty segment"));
    }
    RustPath::from_keys(text.split('.')).map_err(|e| bad(&e))
}

/// One field path.
#[pyclass(frozen, eq, hash, module = "grippo.path")]
#[derive(PartialEq, Eq, Hash)]
pub struct Path {
    inner: RustPath,
}

impl Path {
    /// A path from grippo.
    pub(crate) const fn new(inner: RustPath) -> Self {
        Self { inner }
    }

    /// The path as grippo holds it.
    pub(crate) const fn inner(&self) -> &RustPath {
        &self.inner
    }
}

#[pymethods]
impl Path {
    /// The path `text` spells: `a.b.c` is three keys, `["a.b"]` one key with a
    /// dot in it, `a[0]` the first element of the array at `a`, and
    /// `a["b.c"][2].d` mixes them.
    ///
    /// Raises `ValueError` for empty text, an empty name, a bracket that holds
    /// neither one JSON string nor an index, and text after a `]` that isn't
    /// `.` or `[`.
    #[staticmethod]
    fn parse(text: &str) -> PyResult<Self> {
        guarded(|| {
            let inner = RustPath::parse(text).map_err(|e| invalid(&e))?;
            Ok(Self { inner })
        })
    }

    /// The path of `keys`, one step each, with no reading of dots or brackets.
    ///
    /// Raises `ValueError` for no keys and `TypeError` for one `str` in place
    /// of a sequence.
    #[staticmethod]
    fn from_keys(keys: &Bound<'_, PyAny>) -> PyResult<Self> {
        guarded(|| {
            let keys = strings(keys, "keys is a sequence of str, not one str")?;
            let inner = RustPath::from_keys(keys).map_err(|e| invalid(&e))?;
            Ok(Self { inner })
        })
    }

    /// The path of a JSON Pointer (RFC 6901): `/data/0/message` steps through
    /// `data`, `0` and `message`, with `~1` read as `/` and `~0` as `~`. A
    /// segment that is an index reads as a key of an object and as a position
    /// in an array, so such a path has no `steps`. `""` is the root.
    ///
    /// Raises `ValueError` for text that doesn't start with `/`, or a `~` not
    /// followed by `0` or `1`.
    #[staticmethod]
    fn from_pointer(text: &str) -> PyResult<Self> {
        guarded(|| {
            let inner = RustPath::from_pointer(text).map_err(|e| invalid(&e))?;
            Ok(Self { inner })
        })
    }

    /// Dotted text read whole key first: `a.b.c` is tried as the one key
    /// `a.b.c`, then with each dot from the left as a step. The first reading
    /// that finds a value wins, so `a`, `b.c` comes before `a`, `b`, `c`. Such
    /// a path has no `steps`.
    ///
    /// Raises `ValueError` past `MAX_DOTTED_PARTS` parts.
    #[staticmethod]
    fn whole_key_first(text: &str) -> PyResult<Self> {
        guarded(|| {
            let inner = RustPath::whole_key_first(text).map_err(|e| invalid(&e))?;
            Ok(Self { inner })
        })
    }

    /// The steps in order, a key as a `str` and a position in an array as an
    /// `int`, or `None` for a path with no one list of steps.
    fn steps<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyTuple>>> {
        guarded(|| {
            let Some(steps) = self.inner.to_steps() else {
                return Ok(None);
            };
            let items = steps
                .into_iter()
                .map(|step| -> PyResult<Bound<'py, PyAny>> {
                    Ok(match step {
                        PathStep::Key(key) => PyString::new(py, key).into_any(),
                        PathStep::Index(at) => at.into_pyobject(py)?.into_any(),
                        _ => {
                            return Err(PyValueError::new_err("a step this binding can't read"));
                        }
                    })
                })
                .collect::<PyResult<Vec<_>>>()?;
            PyTuple::new(py, items).map(Some)
        })
    }

    /// The path as text in the grammar `parse` reads: keys joined by `.`, a key
    /// that is empty or holds `.`, `[`, `]` or `"` quoted, an index as `[n]`.
    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let text = PyString::new(py, &self.inner.to_string()).repr()?;
        Ok(format!("Path({text})"))
    }
}

/// `name` with every quoted key that needs no quotes written plain, so two
/// spellings of one name compare equal.
#[pyfunction]
fn path_canonical(name: &str) -> String {
    canonical(name).into_owned()
}

/// Every key of a field name a parser wrote, decoded: a name with no quoted
/// part splits at every `.`, and a quoted part is one key with its JSON
/// escapes undone.
#[pyfunction]
fn path_keys(name: &str) -> Vec<String> {
    keys(name).map(std::borrow::Cow::into_owned).collect()
}

/// The first key of a field name, decoded, and what follows it.
#[pyfunction]
fn path_first_key(name: &str) -> (String, String) {
    let (key, rest) = first_key(name);
    (key.into_owned(), rest.to_owned())
}

/// The text after a key's separator, `None` when the name ends there.
#[pyfunction]
fn path_after_key(rest: &str) -> Option<String> {
    after_key(rest).map(str::to_owned)
}

/// The text of a key below a name's prefix, `None` when `rest` starts no key.
#[pyfunction]
fn path_below(rest: &str) -> Option<String> {
    below(rest).map(str::to_owned)
}

/// Whether `key` is written quoted in a field name: it is empty or holds `.`,
/// `[`, `]` or `"`.
#[pyfunction]
fn path_needs_quotes(key: &str) -> bool {
    needs_quotes(key)
}

/// `key` as one part of a field name: as it is, or `["..."]` when it needs
/// quotes.
#[pyfunction]
fn path_key_part(key: &str) -> String {
    key_part(key.into()).into_owned()
}

/// The field name `name` with `key` added: after a `.`, or quoted.
#[pyfunction]
fn path_push_key(name: &str, key: &str) -> String {
    let mut out = name.to_owned();
    push_key(&mut out, key);
    out
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Path>() <= 16);
