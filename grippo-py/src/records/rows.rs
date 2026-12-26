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
    PyAnyMethods, PyBool, PyBoolMethods, PyFloat, PyFloatMethods, PyInt, PyMapping, PyModule,
    PyModuleMethods, PyString,
};
use pyo3::{Bound, Py, PyAny, PyResult, Python, pyclass, pymethods};

use super::layers::Line;
use super::{Path, path_of};
use crate::arguments::{as_kind, each, named, read_each, text};
use crate::errors::guarded;
use crate::fields::readable;
use crate::gil::detached_over;
use crate::mapping::{mapping_json, non_finite, read_leaf};
use crate::paths::{Fault, Read};

/// Add `LiteralRowSet` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<LiteralRowSet>()
}

/// How a row compares the value at its path with its literal, by name.
const COMPARES: [(&str, Compare); 3] = [
    ("text", Compare::Text),
    ("str", Compare::Str),
    ("number", Compare::Number),
];

/// The path `item` is: a `Path`, or text [`path_of`] reads.
fn row_path(item: &Bound<'_, PyAny>, dots_only: bool) -> PyResult<RustPath> {
    if let Some(path) = as_kind::<Path>(item) {
        return Ok(path.get().inner().clone());
    }
    let wanted = "a row's path is a str or a grippo.path.Path";
    path_of(&text_of(item, wanted)?, dots_only)
}

/// `item`, a `str`, or a `TypeError` saying `wanted`.
fn text_of<'a>(item: &'a Bound<'_, PyAny>, wanted: &'static str) -> PyResult<Cow<'a, str>> {
    let text = item
        .cast::<PyString>()
        .map_err(|_| PyTypeError::new_err(wanted))?;
    readable(text)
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
    if let Some(flag) = as_kind::<PyBool>(value) {
        return Ok(Some(Value::Bool(flag.is_true())));
    }
    if let Some(text) = as_kind::<PyString>(value) {
        return Ok(Some(Value::Str(readable(text)?.into_owned())));
    }
    // A `Mapping`'s float that JSON has no number for is a string, so it is one here.
    if let Some(float) = as_kind::<PyFloat>(value).filter(|float| !float.value().is_finite()) {
        return Ok(Some(Value::Str(non_finite(float.value()).to_owned())));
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
        if let Some(line) = as_kind::<Line>(record) {
            let line = line.get();
            if first {
                out.extend(self.inner.first_record(line.record()));
            } else {
                self.inner.matching_record(line.record(), &mut out);
            }
            return Ok(out);
        }
        let bytes = match text(record)? {
            Some(bytes) => bytes,
            None if record.cast::<PyMapping>().is_ok() => mapping_json(record)?,
            None => {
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
        let values = each(values, "values is a sequence, not one str")?;
        read_each(values, |value| value_of(&value))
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
                let items = read_each(row?.try_iter()?, Ok)?;
                let [path, literal, how] = items.as_slice() else {
                    return Err(PyTypeError::new_err("a row is (path, literal, compare)"));
                };
                let literal = text_of(literal, "a row's literal is a str")?.into_owned();
                let how = text_of(how, "a row's compare is a str")?;
                let how = named(&COMPARES, "compare", &how)?;
                parsed.push((row_path(path, dots_only)?, literal, how));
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
