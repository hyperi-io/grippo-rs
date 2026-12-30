// Project:   grippo
// File:      grippo-py/src/paths.rs
// Purpose:   The value at a field path of a JSON record, as text or a marker, and a number's printed text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `read_path` and `normalised_number`: the value at a path of keys in a JSON
//! record, read by grippo's `Json` record, and a number's text as
//! `serde_json` prints it.

use std::borrow::Cow;

use grippo::__private::Brief;
use grippo::json::{MAX_DEPTH, Raw, depth_within, number_form, read_keys};
use grippo::record::{Json, Kind, Miss, Record};
use memchr::{memchr, memmem};
use pyo3::exceptions::PyValueError;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyAnyMethods, PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, Py, PyAny, PyResult, Python, pyfunction, wrap_pyfunction};

use crate::arguments::{each, once, read_each};
use crate::errors::guarded;
use crate::expr::json_bytes;
use crate::fields::readable;
use crate::gil::detached_over;

/// Add `read_path` and `normalised_number` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(read_path, m)?)?;
    m.add_function(wrap_pyfunction!(normalised_number, m)?)
}

/// What a read of one path found.
pub(crate) enum Read {
    Missing,
    Null,
    Composite,
    /// A string decoded, or `true` or `false`.
    Text(String),
    /// A number, as `serde_json` prints it.
    Number(String),
}

/// Why a record can't be read at a path.
pub(crate) enum Fault {
    TooDeep,
    Malformed,
    Kind,
    /// The dotted path to a key its object holds more than once, and the key.
    Repeated(String, String),
}

impl Fault {
    pub(crate) fn message(&self) -> Cow<'static, str> {
        match self {
            Self::TooDeep => Cow::Owned(format!("the record nests deeper than {MAX_DEPTH} levels")),
            Self::Malformed => Cow::Borrowed("the record is malformed where the path was read"),
            Self::Kind => Cow::Borrowed("the value is of a kind this binding can't read"),
            Self::Repeated(path, key) => {
                let mut named = Brief(path).to_string();
                // A cut path has lost the key at its end.
                if named != *path && path != key {
                    named = format!("{} on the path {named}", Brief(key));
                }
                Cow::Owned(format!(
                    "the key {named} repeats in its object, so a reader may take either value"
                ))
            }
        }
    }
}

/// Whether the object text `level` may hold `key` twice.
///
/// Two members repeat a key when their spellings decode alike. With no backslash in the text
/// and none needed to spell the key, each spelling is the quoted key's own bytes, so the
/// quoted key found at most once rules a repeat out. Anything else may repeat.
fn may_repeat(level: &[u8], key: &str) -> bool {
    memchr(b'\\', level).is_some() || spelled_twice(level, key)
}

/// `key` in quotes, or `None` where it needs an escape to spell.
pub(crate) fn quoted(key: &str) -> Option<Vec<u8>> {
    let needs_escape = |byte: u8| byte == b'"' || byte == b'\\' || byte < 0x20;
    if key.bytes().any(needs_escape) {
        return None;
    }
    let mut quoted = Vec::with_capacity(key.len() + 2);
    quoted.push(b'"');
    quoted.extend_from_slice(key.as_bytes());
    quoted.push(b'"');
    Some(quoted)
}

/// Whether `key` needs an escape to spell, or its quoted spelling is in `text` twice.
fn spelled_twice(text: &[u8], key: &str) -> bool {
    quoted(key).is_none_or(|key| memmem::find_iter(text, &key).nth(1).is_some())
}

/// The index in `segments` of the first key its object holds more than once, among the
/// levels the path reaches.
///
/// A level that [`may_repeat`] is read by grippo's `KeyIndex`, and a key repeats where it
/// counts more than one. A level the path doesn't reach, a value that is no object or an
/// object that doesn't read is left to the read of the path, which says what it finds.
fn repeated<'a>(json: Json<'a>, bytes: &'a [u8], segments: &[String]) -> Option<usize> {
    // A record nests no deeper, so it holds none of the keys past here.
    let segments = &segments[..segments.len().min(MAX_DEPTH)];
    // A level's text is part of the record's, so a key spelled once in the record with no
    // backslash anywhere repeats at no level, and none is read.
    if memchr(b'\\', bytes).is_none() && !segments.iter().any(|key| spelled_twice(bytes, key)) {
        return None;
    }
    let mut level = bytes;
    let mut below: Option<&'a str> = None;
    for (i, key) in segments.iter().enumerate() {
        if may_repeat(level, key) {
            match read_keys(level, |members| members.count(key)) {
                Ok(count) if count > 1 => return Some(i),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
        if i + 1 == segments.len() {
            break;
        }
        let step = &segments[i..=i];
        let found = match below {
            None => json.find(step),
            Some(parent) => json.find_below(parent, step),
        };
        let at = found.ok()?;
        below = Some(at);
        level = at.as_bytes();
    }
    None
}

/// The value of `bytes` at `segments`, one key a step, into objects only.
fn read(bytes: &[u8], segments: &[String]) -> Result<Read, Fault> {
    // A lazy read recurses into nested values, so a hostile record is refused first.
    if !depth_within(bytes, MAX_DEPTH) {
        return Err(Fault::TooDeep);
    }
    let json = Json::new(bytes);
    // grippo takes the first of a repeated key and `json.loads` the last, so neither is read.
    if let Some(i) = repeated(json, bytes, segments) {
        return Err(Fault::Repeated(
            segments[..=i].join("."),
            segments[i].clone(),
        ));
    }
    read_at(json, segments)
}

/// What `record` holds at `segments`, one key a step, into objects only.
pub(crate) fn read_at<'a, R: Record<'a>>(record: R, segments: &[String]) -> Result<Read, Fault> {
    let at = match record.find(segments) {
        Ok(at) => at,
        Err(Miss::MissingRoot | Miss::MissingField | Miss::WrongParentType) => {
            return Ok(Read::Missing);
        }
        Err(_) => return Err(Fault::Malformed),
    };
    let text = || record.text(at).map_err(|_| Fault::Malformed);
    match record.kind(at).map_err(|_| Fault::Malformed)? {
        Kind::Null => Ok(Read::Null),
        Kind::List | Kind::Map => Ok(Read::Composite),
        Kind::Str | Kind::Bool => Ok(Read::Text(text()?.into_owned())),
        Kind::Number => Ok(Read::Number(number_form(&text()?).into_owned())),
        _ => Err(Fault::Kind),
    }
}

/// The markers and the number class of `grippo._paths`, fetched once.
pub(crate) struct Found {
    pub(crate) missing: Py<PyAny>,
    pub(crate) null: Py<PyAny>,
    pub(crate) composite: Py<PyAny>,
    pub(crate) number_text: Py<PyAny>,
}

static FOUND: PyOnceLock<Found> = PyOnceLock::new();

pub(crate) fn found(py: Python<'_>) -> PyResult<&'static Found> {
    once(&FOUND, py, || {
        let module = py.import("grippo._paths")?;
        let get = |name: &str| module.getattr(name).map(Bound::unbind);
        Ok(Found {
            missing: get("MISSING")?,
            null: get("NULL")?,
            composite: get("COMPOSITE")?,
            number_text: get("NumberText")?,
        })
    })
}

/// What the raw value `raw` reads as: text, a number's text, or a marker.
pub(crate) fn read_raw(raw: Raw<'_>) -> Result<Read, Fault> {
    match raw.kind() {
        Kind::Null => Ok(Read::Null),
        Kind::List | Kind::Map => Ok(Read::Composite),
        Kind::Str => raw
            .to_str()
            .map(|text| Read::Text(text.into_owned()))
            .ok_or(Fault::Malformed),
        Kind::Bool => Ok(Read::Text(raw.text().to_owned())),
        Kind::Number => Ok(Read::Number(number_form(raw.text()).into_owned())),
        _ => Err(Fault::Kind),
    }
}

/// The keys of `segments`, a sequence of `str`.
pub(crate) fn keys(segments: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let segments = each(segments, "segments is a sequence of str, not one str")?;
    let keys = read_each(segments, |key| {
        Ok(readable(key.cast::<PyString>()?)?.into_owned())
    })?;
    if keys.is_empty() {
        return Err(PyValueError::new_err("a path has at least one segment"));
    }
    Ok(keys)
}

/// What the JSON record `record` holds at the path `segments`: its text, or
/// `MISSING`, `NULL` or `COMPOSITE`. A step reads into objects only, never an
/// array. A string is its decoded text, a bool `true` or `false`, and a number
/// a `NumberText` as `serde_json` prints it.
#[pyfunction]
fn read_path<'py>(
    record: &Bound<'py, PyAny>,
    segments: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let py = record.py();
        let bytes = json_bytes(record)?;
        let keys = keys(segments)?;
        let outcome = detached_over(py, bytes.len(), || read(&bytes, &keys))
            .map_err(|fault| PyValueError::new_err(fault.message().into_owned()))?;
        into_found(py, outcome)
    })
}

/// `read` as what Python holds: the text, a `NumberText`, or a marker.
pub(crate) fn into_found<'py>(py: Python<'py>, read: Read) -> PyResult<Bound<'py, PyAny>> {
    let classes = found(py)?;
    Ok(match read {
        Read::Missing => classes.missing.bind(py).clone(),
        Read::Null => classes.null.bind(py).clone(),
        Read::Composite => classes.composite.bind(py).clone(),
        Read::Text(text) => PyString::new(py, &text).into_any(),
        Read::Number(text) => classes.number_text.bind(py).call1((text,))?,
    })
}

/// JSON number text as `serde_json` prints it: `1.50` is `1.5`, `1e2` is
/// `100.0`, `-0` is `-0.0`, and a whole number that fits 64 bits is as
/// written. Text that is no JSON number, or reads past an `f64`, comes back
/// unchanged.
#[pyfunction]
fn normalised_number(text: &Bound<'_, PyString>) -> PyResult<String> {
    guarded(|| Ok(number_form(&readable(text)?).into_owned()))
}
