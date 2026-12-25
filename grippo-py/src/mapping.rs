// Project:   grippo
// File:      grippo-py/src/mapping.rs
// Purpose:   A Python Mapping read as a record: a value by path, or the whole as JSON for a program
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A parsed record held as Python objects, read the way a JSON record is.
//!
//! A step looks a key up through `Mapping` semantics at every level, so a
//! `dict`, a `MappingProxyType` and a `ChainMap` read alike and a
//! `defaultdict` never inserts. A value converts by its Python type, `bool`
//! before `int`.

use std::borrow::Cow;

use grippo::json::{MAX_DEPTH, number_form};
use pyo3::exceptions::PyValueError;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyAnyMethods, PyBool, PyBoolMethods, PyDict, PyDictMethods, PyFloat, PyFloatMethods, PyInt,
    PyList, PyListMethods, PyMapping, PyString, PyTuple, PyTupleMethods, PyType,
};
use pyo3::{Bound, Py, PyAny, PyErr, PyResult, Python, intern};

use crate::arguments::{as_kind, class, entries, once, wrong_type};
use crate::fields::readable;
use crate::paths::{Read, into_found};

mod record;

pub use record::{InPlace, Keys, in_place};

/// One step of a path: a key of a `Mapping`, held as the `str` it is looked up by, or a
/// position in a list.
pub enum Step {
    Key(Py<PyString>),
    Index(usize),
}

/// An object no value of a record is, which `get` returns for an absent key.
fn absent(py: Python<'_>) -> PyResult<&Py<PyAny>> {
    static ABSENT: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
    once(&ABSENT, py, || {
        Ok(py.import("builtins")?.getattr("object")?.call0()?.unbind())
    })
}

/// Whether `value` is a `Mapping`, by the ABC.
pub fn is_mapping(value: &Bound<'_, PyAny>) -> bool {
    value.cast::<PyMapping>().is_ok()
}

/// `collections.ChainMap`, which indexes each of its layers in turn, so a `defaultdict` layer
/// that lacks a key runs its `__missing__` and answers for the layers below it.
fn chain_map(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    static CHAIN_MAP: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    class(&CHAIN_MAP, py, "collections", "ChainMap")
}

/// The layers of `value` when it is a `ChainMap`.
fn layers<'py>(value: &Bound<'py, PyAny>) -> PyResult<Option<Bound<'py, PyAny>>> {
    if value.is_instance(chain_map(value.py())?)? {
        return value.getattr(intern!(value.py(), "maps")).map(Some);
    }
    Ok(None)
}

/// The error for a record that holds itself, or nests past what a path reads.
fn too_deep() -> PyErr {
    PyValueError::new_err(format!("the record nests deeper than {MAX_DEPTH} levels"))
}

/// The value one step below `parent`, `None` where `parent` is no `Mapping`
/// for a key or no list for an index, the key is absent, or the index is past
/// the end. An error the lookup itself raises is raised. `depth` counts the
/// `ChainMap`s the lookup has passed through.
fn below<'py>(
    parent: &Bound<'py, PyAny>,
    step: &Step,
    depth: usize,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    match step {
        Step::Key(key) => {
            // A dict's own lookup never calls `__missing__`.
            if let Ok(dict) = parent.cast_exact::<PyDict>() {
                return dict.get_item(key);
            }
            if let Some(layers) = layers(parent)? {
                if depth >= MAX_DEPTH {
                    return Err(too_deep());
                }
                for layer in layers.try_iter()? {
                    if let Some(found) = below(&layer?, step, depth + 1)? {
                        return Ok(Some(found));
                    }
                }
                return Ok(None);
            }
            if !is_mapping(parent) {
                return Ok(None);
            }
            let py = parent.py();
            let missing = absent(py)?.bind(py);
            let got = parent.call_method1(intern!(py, "get"), (key, missing))?;
            Ok((!got.is(missing)).then_some(got))
        }
        Step::Index(at) => {
            if let Ok(list) = parent.cast::<PyList>() {
                return (*at < list.len()).then(|| list.get_item(*at)).transpose();
            }
            if let Ok(tuple) = parent.cast::<PyTuple>() {
                return (*at < tuple.len()).then(|| tuple.get_item(*at)).transpose();
            }
            Ok(None)
        }
    }
}

/// The value of `root` at `steps`, `None` where the path finds nothing.
pub fn walk<'py>(root: &Bound<'py, PyAny>, steps: &[Step]) -> PyResult<Option<Bound<'py, PyAny>>> {
    let mut at = root.clone();
    for step in steps {
        match below(&at, step, 0)? {
            Some(next) => at = next,
            None => return Ok(None),
        }
    }
    Ok(Some(at))
}

/// `root`, checked to be a `Mapping`.
pub fn mapping_root<'a, 'py>(root: &'a Bound<'py, PyAny>) -> PyResult<&'a Bound<'py, PyAny>> {
    if is_mapping(root) {
        Ok(root)
    } else {
        Err(wrong_type(root, "a record is a Mapping"))
    }
}

/// What the value at a path reads as: text, a number's text, or a marker. A value of a type
/// that is none of the scalars is composite, a list, tuple and `Mapping` among them.
pub fn read_leaf(value: &Bound<'_, PyAny>) -> PyResult<Read> {
    if value.is_none() {
        return Ok(Read::Null);
    }
    // A bool is an int, so it is read first.
    if let Some(flag) = as_kind::<PyBool>(value) {
        return Ok(Read::Text(flag.is_true().to_string()));
    }
    if let Some(text) = as_kind::<PyString>(value) {
        return Ok(Read::Text(readable(text)?.into_owned()));
    }
    if value.is_instance_of::<PyInt>() {
        return Ok(Read::Number(int_text(value)?));
    }
    if let Some(float) = as_kind::<PyFloat>(value) {
        return Ok(Read::Number(float_text(float.value())));
    }
    Ok(Read::Composite)
}

/// What a read of `value` is as Python holds it: `MISSING` for none.
pub fn found_leaf<'py>(
    py: Python<'py>,
    value: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    into_found(
        py,
        match value {
            Some(value) => read_leaf(value)?,
            None => Read::Missing,
        },
    )
}

/// An int's text as `normalised_number` prints the JSON number of its digits: the digits
/// to 64 bits, past that the `f64` text, and the digits again past what an `f64` holds.
///
/// # Errors
///
/// `ValueError` for an int of more digits than `sys.get_int_max_str_digits()` allows.
fn int_text(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(n) = value.extract::<i64>() {
        return Ok(n.to_string());
    }
    if let Ok(n) = value.extract::<u64>() {
        return Ok(n.to_string());
    }
    Ok(number_form(&int_digits(value)?).into_owned())
}

/// The text of an int's or a float's own value, whatever its class prints, or `None` for any other.
///
/// # Errors
///
/// As [`int_text`].
pub fn own_text(value: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    if value.is_instance_of::<PyInt>() {
        let small = value.extract::<i64>().ok().map(|n| n.to_string());
        return small.map_or_else(|| int_digits(value), Ok).map(Some);
    }
    let Some(float) = as_kind::<PyFloat>(value) else {
        return Ok(None);
    };
    let float = PyFloat::new(value.py(), float.value());
    Ok(Some(float.repr()?.to_string()))
}

/// An int's decimal digits, which a subclass's own `str` leaves alone.
///
/// # Errors
///
/// As [`int_text`].
pub fn int_digits(value: &Bound<'_, PyAny>) -> PyResult<String> {
    let py = value.py();
    py.get_type::<PyInt>()
        .call_method1(intern!(py, "__repr__"), (value,))?
        .extract()
}

/// A float's text as `normalised_number` prints the JSON text of it, and `nan`, `inf` or `-inf`
/// for one that has none.
fn float_text(value: f64) -> String {
    match serde_json::Number::from_f64(value) {
        Some(number) => number_form(&number.to_string()).into_owned(),
        None => non_finite(value).to_owned(),
    }
}

/// The text a float that isn't finite reads as.
pub const fn non_finite(value: f64) -> &'static str {
    if value.is_nan() {
        "nan"
    } else if value.is_sign_positive() {
        "inf"
    } else {
        "-inf"
    }
}

/// `text` written into `out` as a JSON string.
fn write_string(out: &mut Vec<u8>, text: &Bound<'_, PyString>) -> PyResult<()> {
    serde_json::to_writer(&mut *out, &*readable(text)?)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// `value` written as JSON into `out`, read as a path reads it, `depth`
/// containers down. A float that isn't finite is written as the string it reads as, since JSON
/// has no number for it and a bare `NaN` or `Infinity` would make the whole record malformed.
fn write_json(out: &mut Vec<u8>, value: &Bound<'_, PyAny>, depth: usize) -> PyResult<()> {
    if let Some(string) = as_kind::<PyString>(value) {
        return write_string(out, string);
    }
    if let Some(float) = as_kind::<PyFloat>(value)
        && !float.value().is_finite()
    {
        out.push(b'"');
        out.extend_from_slice(non_finite(float.value()).as_bytes());
        out.push(b'"');
        return Ok(());
    }
    match read_leaf(value)? {
        Read::Null | Read::Missing => out.extend_from_slice(b"null"),
        Read::Text(text) => out.extend_from_slice(text.as_bytes()),
        Read::Number(text) => out.extend_from_slice(text.as_bytes()),
        Read::Composite => write_composite(out, value, depth)?,
    }
    Ok(())
}

/// The members of the `Mapping` `value`, each key a `str` looked up as a path looks it up,
/// with `get` and a `ChainMap` layer by layer, so `__getitem__` is never the way in.
#[allow(
    clippy::type_complexity,
    reason = "a key and its value, as Python holds them"
)]
fn members<'py>(
    value: &Bound<'py, PyAny>,
) -> PyResult<Vec<(Bound<'py, PyString>, Bound<'py, PyAny>)>> {
    let text = |key: Bound<'py, PyAny>| {
        key.cast_into::<PyString>()
            .map_err(|e| wrong_type(&e.into_inner(), "a record's keys are str"))
    };
    // No key is looked up here, as the `__hash__` of a `str` subclass is Python code.
    if let Ok(dict) = value.cast_exact::<PyDict>() {
        let held = entries(dict, usize::MAX).0.into_iter();
        return held.map(|(key, member)| Ok((text(key)?, member))).collect();
    }
    let mut out = Vec::new();
    for key in value.try_iter()? {
        let text = text(key?)?;
        if let Some(member) = below(value, &Step::Key(text.clone().unbind()), 0)? {
            out.push((text, member));
        }
    }
    Ok(out)
}

fn write_composite(out: &mut Vec<u8>, value: &Bound<'_, PyAny>, depth: usize) -> PyResult<()> {
    if depth >= MAX_DEPTH {
        return Err(too_deep());
    }
    if is_mapping(value) {
        out.push(b'{');
        for (i, (key, member)) in members(value)?.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            write_string(out, key)?;
            out.push(b':');
            write_json(out, member, depth + 1)?;
        }
        out.push(b'}');
        return Ok(());
    }
    // A value of a type no JSON holds has no members to write.
    if !value.is_instance_of::<PyList>() && !value.is_instance_of::<PyTuple>() {
        out.extend_from_slice(b"{}");
        return Ok(());
    }
    out.push(b'[');
    for (i, member) in value.try_iter()?.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_json(out, &member?, depth + 1)?;
    }
    out.push(b']');
    Ok(())
}

/// The JSON bytes of a `Mapping` record, each value converted as a path reads
/// it: a `str` as text, a `bool`, an `int` and a `float` as the number a path
/// reads, `None` as null, a list or tuple as an array, a `Mapping` as an
/// object, and a value of any other type as an object with no members.
///
/// A float that isn't finite is written as the string `"nan"`, `"inf"` or
/// `"-inf"`, as `read_mapping` reads it, so a comparison on that field fails for
/// its own expression and every other field still reads.
///
/// # Errors
///
/// `TypeError` for a root that isn't a `Mapping` and a key that isn't a `str`.
/// `ValueError` for a record nested past the depth `read_path` reads and an
/// int of more digits than Python converts.
pub fn mapping_json(root: &Bound<'_, PyAny>) -> PyResult<Cow<'static, [u8]>> {
    let mut out = Vec::new();
    write_json(&mut out, mapping_root(root)?, 0)?;
    Ok(Cow::Owned(out))
}
