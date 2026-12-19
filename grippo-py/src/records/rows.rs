// Project:   grippo
// File:      grippo-py/src/records/rows.rs
// Purpose:   Many path-equals-literal rows answered together on one record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.json.LiteralRowSet`: rows of `path equals literal`, each path read
//! once and each value looked up in a hash.

use std::borrow::Cow;

use grippo::json::{Compare, MAX_DEPTH, Scalar, depth_within};
use grippo::path::Path as RustPath;
use grippo::record::LiteralRowSet as RustRows;
use pyo3::exceptions::{PyIndexError, PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBool, PyBoolMethods, PyFloat, PyInt, PyMapping, PyModule, PyModuleMethods,
    PyString,
};
use pyo3::{Bound, Py, PyAny, PyResult, Python, pyclass, pymethods};

use super::Path;
use super::layers::Line;
use crate::errors::guarded;
use crate::expr::json_bytes;
use crate::fields::readable;
use crate::gil::detached_over;
use crate::mapping::{mapping_json, read_leaf};
use crate::paths::{Fault, Read};

/// Add `LiteralRowSet` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<LiteralRowSet>()
}

/// How a row compares the value at its path with its literal, by name.
fn compare(name: &str) -> PyResult<Compare> {
    match name {
        "text" => Ok(Compare::Text),
        "str" => Ok(Compare::Str),
        "number" => Ok(Compare::Number),
        other => Err(PyValueError::new_err(format!(
            "compare is text, str or number, not {other:?}"
        ))),
    }
}

/// The path `item` is: a `Path`, or text read in grippo's grammar, or split at each `.`.
fn path_of(item: &Bound<'_, PyAny>, dots_only: bool) -> PyResult<RustPath> {
    if let Ok(path) = item.cast::<Path>() {
        return Ok(path.get().inner().clone());
    }
    let text = readable(
        item.cast::<PyString>()
            .map_err(|_| PyTypeError::new_err("a row's path is a str or a grippo.path.Path"))?,
    )?;
    let bad = |why: String| PyValueError::new_err(format!("path {text:?}: {why}"));
    if dots_only {
        if text.split('.').any(str::is_empty) {
            return Err(bad("an empty segment".to_owned()));
        }
        return RustPath::from_keys(text.split('.')).map_err(|e| bad(e.to_string()));
    }
    RustPath::parse(&text).map_err(|e| bad(e.to_string()))
}

/// A value a caller read, owned.
enum Value {
    Str(String),
    Number(String),
    Bool(bool),
}

impl Value {
    fn scalar(&self) -> Scalar<'_> {
        match self {
            Self::Str(text) => Scalar::Str(text),
            Self::Number(text) => Scalar::Number(text),
            Self::Bool(flag) => Scalar::Bool(*flag),
        }
    }
}

/// The scalar a Python value is, `None` for `None` and for a value that holds none.
fn value_of(value: &Bound<'_, PyAny>) -> PyResult<Option<Value>> {
    if value.is_none() {
        return Ok(None);
    }
    // A bool is an int, so it is read first.
    if let Ok(flag) = value.cast::<PyBool>() {
        return Ok(Some(Value::Bool(flag.is_true())));
    }
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(Some(Value::Str(readable(text)?.into_owned())));
    }
    if value.is_instance_of::<PyInt>() || value.is_instance_of::<PyFloat>() {
        return Ok(match read_leaf(value)? {
            Read::Number(text) => Some(Value::Number(text)),
            _ => None,
        });
    }
    Ok(None)
}

/// Rows of `path equals literal`, answered together on one record.
///
/// Built once and shared by threads.
#[pyclass(frozen, module = "grippo.json")]
struct LiteralRowSet {
    inner: RustRows,
}

impl LiteralRowSet {
    /// The row ids that hold on `record`, every one or only the first.
    fn run(&self, record: &Bound<'_, PyAny>, first: bool) -> PyResult<Vec<usize>> {
        let py = record.py();
        let mut out: Vec<usize> = Vec::new();
        if let Ok(line) = record.cast::<Line>() {
            let line = line.get();
            if first {
                out.extend(self.inner.first_record(line.record()));
            } else {
                self.inner.matching_record(line.record(), &mut out);
            }
            return Ok(out);
        }
        let bytes: Cow<'_, [u8]> = match json_bytes(record) {
            Ok(bytes) => bytes,
            Err(_) if record.cast::<PyMapping>().is_ok() => mapping_json(record)?,
            Err(_) => {
                return Err(PyTypeError::new_err(
                    "a record is bytes or str, a Mapping or a grippo.record.Line",
                ));
            }
        };
        let rows = self.inner.json();
        let held = detached_over(py, bytes.len(), || {
            if !depth_within(&bytes, MAX_DEPTH) {
                return Err(Fault::TooDeep);
            }
            if first {
                out.extend(rows.first(&bytes));
            } else {
                rows.matching(&bytes, &mut out);
            }
            Ok(out)
        });
        held.map_err(|fault| PyValueError::new_err(fault.message().into_owned()))
    }

    /// The values of `values`, one a path of `paths()`.
    fn values(values: &Bound<'_, PyAny>) -> PyResult<Vec<Option<Value>>> {
        // One `str` would read as its characters.
        if values.is_instance_of::<PyString>() {
            return Err(PyTypeError::new_err("values is a sequence, not one str"));
        }
        values.try_iter()?.map(|value| value_of(&value?)).collect()
    }
}

#[pymethods]
impl LiteralRowSet {
    /// Indexes `rows`, each `(path, literal, compare)`. A row's id is its
    /// position in `rows`, and rows with equal paths share one read.
    ///
    /// `path` is a `str` in grippo's grammar (`a.b`, `a["b.c"]`, `a[0]`) or a
    /// `grippo.path.Path`, and with `dots_only` a `str` is split at each `.`
    /// as `parse_path` does. `compare` is `text`, `str` or `number`:
    ///
    /// - `text` compares the value's text as the record writes it, so `"123"`
    ///   matches `123` and `"123"`, and `"1.50"` matches `1.50` but not `1.5`.
    /// - `str` matches a JSON string only, decoded, as CEL's `==` does.
    /// - `number` reads a number as `normalised_number` prints it, so `"1.50"`
    ///   matches `1.5` and `1.50`. A string or a bool matches its text.
    ///
    /// Raises `ValueError` for a path that doesn't parse or a `compare` that
    /// isn't one of the three, and `TypeError` for a row that isn't three
    /// items.
    #[new]
    #[pyo3(signature = (rows, *, dots_only=false))]
    fn new(rows: &Bound<'_, PyAny>, dots_only: bool) -> PyResult<Self> {
        guarded(|| {
            let mut parsed: Vec<(RustPath, String, Compare)> = Vec::new();
            for row in rows.try_iter()? {
                let items: Vec<Bound<'_, PyAny>> = row?.try_iter()?.collect::<PyResult<_>>()?;
                let [path, literal, how] = items.as_slice() else {
                    return Err(PyTypeError::new_err("a row is (path, literal, compare)"));
                };
                let literal = readable(
                    literal
                        .cast::<PyString>()
                        .map_err(|_| PyTypeError::new_err("a row's literal is a str"))?,
                )?
                .into_owned();
                let how =
                    compare(&readable(how.cast::<PyString>().map_err(|_| {
                        PyTypeError::new_err("a row's compare is a str")
                    })?)?)?;
                parsed.push((path_of(path, dots_only)?, literal, how));
            }
            Ok(Self {
                inner: RustRows::new(parsed),
            })
        })
    }

    /// The number of rows.
    fn __len__(&self) -> usize {
        self.inner.json().len()
    }

    /// The distinct paths the rows read, in the order `matching_values` takes
    /// their values.
    fn paths(&self, py: Python<'_>) -> PyResult<Vec<Py<Path>>> {
        guarded(|| {
            self.inner
                .json()
                .paths()
                .iter()
                .map(|path| Py::new(py, Path::new(path.clone())))
                .collect()
        })
    }

    /// The id of every row that holds on the record, in order. A path that is
    /// missing, null, an object or an array, or malformed where it was read,
    /// matches no row. A repeated key reads as its first copy, which
    /// `grippo.json.repeated_key` finds.
    ///
    /// `record` is `bytes` or `str` JSON, a `Mapping` read as `Program.eval`
    /// reads one, or a `grippo.record.Line`, whose one field is its text.
    ///
    /// Raises `TypeError` for a record of another type and `ValueError` for
    /// one nested past 64 levels.
    fn matching(&self, record: &Bound<'_, PyAny>) -> PyResult<Vec<usize>> {
        guarded(|| self.run(record, false))
    }

    /// The first row that holds, as `matching` lists it first, or `None`.
    fn first(&self, record: &Bound<'_, PyAny>) -> PyResult<Option<usize>> {
        guarded(|| Ok(self.run(record, true)?.first().copied()))
    }

    /// As `matching`, on values the caller has read: one for each path of
    /// `paths()`, in order. A `str` is a string, a `bool` a bool, and an `int`
    /// or `float` a number, as `read_path` would print it. `None`, and any
    /// other type, is a path with no scalar and matches no row.
    fn matching_values(&self, values: &Bound<'_, PyAny>) -> PyResult<Vec<usize>> {
        guarded(|| {
            let held = Self::values(values)?;
            let mut out: Vec<usize> = Vec::new();
            self.inner
                .json()
                .matching_values(held.iter().map(|v| v.as_ref().map(Value::scalar)), &mut out);
            Ok(out)
        })
    }

    /// The first row that `matching_values` lists, or `None`.
    fn first_value(&self, values: &Bound<'_, PyAny>) -> PyResult<Option<usize>> {
        guarded(|| {
            let held = Self::values(values)?;
            Ok(self
                .inner
                .json()
                .first_value(held.iter().map(|v| v.as_ref().map(Value::scalar))))
        })
    }

    /// The rows on path `path` of `paths()` that `value` matches, in row order.
    /// `value` converts as in `matching_values`.
    ///
    /// Raises `IndexError` for a `path` outside `paths()`.
    fn rows_for(&self, path: isize, value: &Bound<'_, PyAny>) -> PyResult<Vec<usize>> {
        guarded(|| {
            let at = usize::try_from(path)
                .ok()
                .filter(|&at| at < self.inner.json().paths().len())
                .ok_or_else(|| PyIndexError::new_err("path index out of range"))?;
            let mut out: Vec<usize> = Vec::new();
            if let Some(value) = value_of(value)? {
                self.inner
                    .json()
                    .rows_for(at, value.scalar(), |ids| out.extend_from_slice(ids));
            }
            Ok(out)
        })
    }

    fn __repr__(&self) -> String {
        format!("LiteralRowSet({} rows)", self.inner.json().len())
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<LiteralRowSet>() <= 16);
