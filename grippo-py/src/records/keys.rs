// Project:   grippo
// File:      grippo-py/src/records/keys.rs
// Purpose:   The depth guard, the top-level keys and the key edits of a raw JSON record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.json`: reads of a JSON record's bytes that build no value tree.

use grippo::json::{
    Edit as RustEdit, KeyError, Kind, MAX_DEPTH, Park, Spliced, Text, depth_within, read_keys,
    repeated_key, unwrap_strings,
};
use grippo::record::Json;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{PyAnyMethods, PyBytes, PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyAny, PyErr, PyResult, pyclass, pyfunction, pymethods, wrap_pyfunction};

use crate::arguments::{Row, items_of, read_each};
use crate::errors::guarded;
use crate::expr::json_bytes;
use crate::gil::detached_over;
use crate::indices::Indices;
use crate::paths::{Fault, Read, into_found, read_raw};

/// Add the JSON key reads and edits to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Edit>()?;
    m.add("JSON_MAX_DEPTH", MAX_DEPTH)?;
    m.add_function(wrap_pyfunction!(json_depth_within, m)?)?;
    m.add_function(wrap_pyfunction!(json_is_valid, m)?)?;
    m.add_function(wrap_pyfunction!(json_is_closed, m)?)?;
    m.add_function(wrap_pyfunction!(json_without_bom, m)?)?;
    m.add_function(wrap_pyfunction!(json_repeated_key, m)?)?;
    m.add_function(wrap_pyfunction!(json_read_keys, m)?)?;
    m.add_function(wrap_pyfunction!(json_edit_keys, m)?)?;
    m.add_function(wrap_pyfunction!(json_unwrap_strings, m)?)
}

fn key_error(error: &KeyError) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// The name a value's type has in JSON.
const fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Str => "string",
        Kind::Number => "number",
        Kind::Bool => "bool",
        Kind::Null => "null",
        Kind::List => "array",
        Kind::Map => "object",
        _ => "unknown",
    }
}

/// Whether the record nests no deeper than `limit` levels.
///
/// An untrusted record is checked first, since a read of one that nests
/// without end costs its depth in stack. A hostile record is refused after
/// the first blocks of `limit` levels, whatever its length.
#[pyfunction]
#[pyo3(signature = (record, limit=MAX_DEPTH))]
fn json_depth_within(record: &Bound<'_, PyAny>, limit: usize) -> PyResult<bool> {
    guarded(|| {
        let bytes = json_bytes(record)?;
        Ok(detached_over(record.py(), bytes.len(), || {
            depth_within(&bytes, limit)
        }))
    })
}

/// Whether `record` is one JSON value in UTF-8 after an optional byte order
/// mark, with nothing after it but white space. Each number reads as a finite
/// double, so `1e999` is refused.
#[pyfunction]
fn json_is_valid(record: &Bound<'_, PyAny>) -> PyResult<bool> {
    guarded(|| {
        let bytes = json_bytes(record)?;
        Ok(detached_over(record.py(), bytes.len(), || {
            Json::is_valid(&bytes)
        }))
    })
}

/// Whether a record that opens as an object has the `}` last, ignoring white
/// space. It reads the two ends alone, and a record that doesn't open as an
/// object is closed, since a read of it finds no key.
#[pyfunction]
fn json_is_closed(record: &Bound<'_, PyAny>) -> PyResult<bool> {
    guarded(|| Ok(Json::is_closed(&json_bytes(record)?)))
}

/// The record less a byte order mark at the start, of the type it came in.
#[pyfunction]
fn json_without_bom<'py>(record: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let bytes = json_bytes(record)?;
        let rest = Json::without_bom(&bytes);
        if rest.len() == bytes.len() {
            return Ok(record.clone());
        }
        if record.is_instance_of::<PyString>() {
            let text =
                std::str::from_utf8(rest).map_err(|e| PyValueError::new_err(e.to_string()))?;
            return Ok(PyString::new(record.py(), text).into_any());
        }
        Ok(PyBytes::new(record.py(), rest).into_any())
    })
}

/// The first key an object of the record holds twice, at any depth, compared
/// decoded, as `RepeatedKey(name, offset)` with the offset of its second
/// copy's opening quote, or `None`. `bytes` give byte offsets and `str` gives
/// `str` indices.
///
/// Raises `ValueError` for a record that isn't JSON where it was read.
#[pyfunction]
fn json_repeated_key<'py>(record: &Bound<'py, PyAny>) -> PyResult<Option<Bound<'py, PyAny>>> {
    guarded(|| {
        let py = record.py();
        let bytes = json_bytes(record)?;
        let found =
            detached_over(py, bytes.len(), || repeated_key(&bytes)).map_err(|e| key_error(&e))?;
        let Some(repeated) = found else {
            return Ok(None);
        };
        let mut offsets = Indices::over(&bytes, record.is_instance_of::<PyString>());
        let at = offsets
            .as_mut()
            .map_or(repeated.offset, |o| o.of(repeated.offset));
        static REPEATED_KEY: Row = Row::new("grippo._rows", "RepeatedKey");
        REPEATED_KEY.of(py, (repeated.name, at)).map(Some)
    })
}

/// One top-level member read from a record, owned.
struct Member {
    name: String,
    kind: &'static str,
    value: Read,
    key_start: usize,
    value_start: usize,
    end: usize,
}

/// Why the members of a record can't be read.
enum Unread {
    Keys(KeyError),
    Value(Fault),
}

impl From<Unread> for PyErr {
    fn from(error: Unread) -> Self {
        match error {
            Unread::Keys(error) => key_error(&error),
            Unread::Value(fault) => PyValueError::new_err(fault.message().into_owned()),
        }
    }
}

/// Every top-level member of the object `bytes`, in record order.
fn members(bytes: &[u8], check: bool) -> Result<Vec<Member>, Unread> {
    read_keys(bytes, |members| {
        if check {
            members.check().map_err(Unread::Keys)?;
        }
        members
            .iter()
            .map(|member| {
                let value = member.value().ok_or(Unread::Value(Fault::Malformed))?;
                Ok(Member {
                    name: member.name().into_owned(),
                    kind: kind_name(member.kind()),
                    value: read_raw(value).map_err(Unread::Value)?,
                    key_start: member.span().start,
                    value_start: member.value_span().start,
                    end: member.span().end,
                })
            })
            .collect()
    })
    .map_err(Unread::Keys)?
}

/// Each top-level member of the JSON object `record`, in record order, as
/// `Member(name, kind, value, span, value_span)`.
///
/// `value` is what `read_path` returns for the member, and `kind` is
/// `string`, `number`, `bool`, `null`, `array` or `object`. `span` runs from
/// the key's opening quote to the end of the value and `value_span` covers the
/// value, each as `(start, end)`, in byte offsets for `bytes` and `str`
/// indices for `str`. With `check` every member's value is checked in full,
/// so the record reads with `json.loads` when the call returns.
///
/// Raises `ValueError` for a record that isn't an object, malformed where a
/// member was read, or holding a member whose value is.
#[pyfunction]
#[pyo3(signature = (record, *, check=false))]
fn json_read_keys<'py>(
    record: &Bound<'py, PyAny>,
    check: bool,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    guarded(|| {
        let py = record.py();
        let bytes = json_bytes(record)?;
        let found = detached_over(py, bytes.len(), || members(&bytes, check))?;
        static MEMBER: Row = Row::new("grippo._rows", "Member");
        let mut offsets = Indices::over(&bytes, record.is_instance_of::<PyString>());
        let mut index = |at: usize| offsets.as_mut().map_or(at, |o| o.of(at));
        found
            .into_iter()
            .map(|member| {
                let key_start = index(member.key_start);
                let value_start = index(member.value_start);
                let end = index(member.end);
                let fields = (
                    member.name,
                    member.kind,
                    into_found(py, member.value)?,
                    (key_start, end),
                    (value_start, end),
                );
                MEMBER.of(py, fields)
            })
            .collect()
    })
}

/// What an edit does to the members of one name.
enum Op {
    Strip,
    Set {
        value: String,
        raw: bool,
        /// The suffix, and whether a value equal to the new one is dropped.
        park: Option<(String, bool)>,
    },
}

/// One change to the top-level members of a JSON object that a decoded name names.
#[pyclass(frozen, module = "grippo.json")]
struct Edit {
    name: String,
    op: Op,
}

#[pymethods]
impl Edit {
    /// Removes every member named `name`.
    #[staticmethod]
    const fn strip(name: String) -> Self {
        Self {
            name,
            op: Op::Strip,
        }
    }

    /// Gives `name` the value `value`: in place of the first member of that
    /// name, every later one removed, or added at the end when there is none.
    ///
    /// `value` is written as a JSON string, or with `raw` as one JSON value
    /// with no white space around it. `park` is a suffix: each value replaced
    /// or removed is kept as a member named `name` and the suffix, or the
    /// first of `name`, the suffix, `_2`, `_3` and so on that the record and
    /// the edit don't hold. With `if_changed` a value equal to the new one is
    /// dropped instead.
    ///
    /// Raises `ValueError` for `raw` text that isn't one JSON value, and for
    /// `if_changed` with no `park`.
    #[staticmethod]
    #[pyo3(signature = (name, value, *, raw=false, park=None, if_changed=false))]
    fn set(
        name: String,
        value: String,
        raw: bool,
        park: Option<String>,
        if_changed: bool,
    ) -> PyResult<Self> {
        guarded(|| {
            if park.is_none() && if_changed {
                return Err(PyValueError::new_err("if_changed needs a park suffix"));
            }
            if raw {
                Text::json(&value).map_err(|e| key_error(&e))?;
            }
            Ok(Self {
                name,
                op: Op::Set {
                    value,
                    raw,
                    park: park.map(|suffix| (suffix, if_changed)),
                },
            })
        })
    }

    /// The decoded name of the members this edit changes.
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    fn __repr__(&self) -> String {
        match &self.op {
            Op::Strip => format!("Edit.strip({:?})", self.name),
            Op::Set { value, .. } => format!("Edit.set({:?}, {value:?})", self.name),
        }
    }
}

impl Edit {
    /// The edit as grippo takes it.
    fn rust(&self) -> Result<RustEdit<'_>, KeyError> {
        Ok(match &self.op {
            Op::Strip => RustEdit::strip(&self.name),
            Op::Set { value, raw, park } => {
                let text = if *raw {
                    Text::json(value)?
                } else {
                    Text::string(value)
                };
                let park = match park {
                    None => Park::Never,
                    Some((suffix, false)) => Park::Always(suffix),
                    Some((suffix, true)) => Park::IfChanged(suffix),
                };
                RustEdit::set(&self.name, text, park)
            }
        })
    }
}

/// The record with `edits` made to its top-level members, on its bytes with no
/// parse, as a `bytes` or `str` of the type it came in.
///
/// Every member no edit names keeps its bytes, in order, and the white space
/// around them. A stripped member goes with the comma before it, or after it
/// when it was first. Edits that change nothing give `record` itself.
///
/// Raises `ValueError` for a record that isn't an object or is malformed where
/// it was read, and for two edits that name one key, and `TypeError` for an
/// edit that isn't an `Edit`.
#[pyfunction]
fn json_edit_keys<'py>(
    record: &Bound<'py, PyAny>,
    edits: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let py = record.py();
        let held = read_each(items_of(edits)?, |edit| {
            edit.cast_into::<Edit>()
                .map_err(|_| PyTypeError::new_err("edits is an iterable of grippo.json.Edit"))
        })?;
        let edits: Vec<&Edit> = held.iter().map(Bound::get).collect();
        let bytes = json_bytes(record)?;
        let spliced =
            detached_over(py, bytes.len(), || splice(&bytes, &edits)).map_err(|e| key_error(&e))?;
        reply(record, spliced)
    })
}

/// `record`, or the bytes written when an edit changed it, as the type it came in.
fn reply<'py>(record: &Bound<'py, PyAny>, written: Option<Vec<u8>>) -> PyResult<Bound<'py, PyAny>> {
    let py = record.py();
    let Some(out) = written else {
        return Ok(record.clone());
    };
    if record.is_instance_of::<PyString>() {
        let text = std::str::from_utf8(&out).map_err(|e| PyValueError::new_err(e.to_string()))?;
        return Ok(PyString::new(py, text).into_any());
    }
    Ok(PyBytes::new(py, &out).into_any())
}

/// The record with each string that holds a JSON object or array written as
/// that value, on its bytes with no parse, as a `bytes` or `str` of the type it
/// came in.
///
/// `depth` counts the containers a string may sit in. Every other byte is
/// copied as it came, so a number keeps its digits. A record with no such
/// string gives `record` itself.
///
/// Raises `ValueError` for a record that isn't JSON where it was read.
#[pyfunction]
fn json_unwrap_strings<'py>(
    record: &Bound<'py, PyAny>,
    depth: usize,
) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let bytes = json_bytes(record)?;
        let written = detached_over(record.py(), bytes.len(), || unwrapped(&bytes, depth))
            .map_err(|e| key_error(&e))?;
        reply(record, written)
    })
}

/// The bytes of `record` with its strings that hold JSON unwrapped, `None` when none does.
fn unwrapped(record: &[u8], depth: usize) -> Result<Option<Vec<u8>>, KeyError> {
    let mut out: Vec<u8> = Vec::new();
    let changed = !matches!(
        unwrap_strings(record, depth, &mut out)?,
        Spliced::Unchanged(_)
    );
    Ok(changed.then_some(out))
}

/// The bytes of `record` with `edits` made, `None` when they change nothing.
fn splice(record: &[u8], edits: &[&Edit]) -> Result<Option<Vec<u8>>, KeyError> {
    let rust = edits
        .iter()
        .map(|edit| edit.rust())
        .collect::<Result<Vec<RustEdit<'_>>, KeyError>>()?;
    let mut out: Vec<u8> = Vec::new();
    let changed = read_keys(record, |mut members| {
        members
            .splice(&rust, &mut out)
            .map(|spliced| !matches!(spliced, Spliced::Unchanged(_)))
    })??;
    Ok(changed.then_some(out))
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Edit>() <= 16);
