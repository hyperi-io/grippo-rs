// Project:   grippo
// File:      grippo-py/src/records/layers.rs
// Purpose:   A text line as a record, and a chain of layers read as one record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.record`: `Line`, a text line read as the record `{"message": line}`,
//! and `LayerPlan`, the layers a chain names read as one record.

use grippo::json::number_form;
use grippo::record::{
    Kind, LayerCache, LayerPlan as RustPlan, Line as RustLine, MAX_LAYERS, Miss, Record,
};
use pyo3::exceptions::PyValueError;
use pyo3::types::{PyAnyMethods, PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyAny, PyResult, pyclass, pymethods};

use crate::errors::guarded;
use crate::expr::json_bytes;
use crate::formats::{Formats, with_formats};
use crate::gil::detached_over;
use crate::paths::{Fault, Read, into_found, keys};

/// Add `Line` and `LayerPlan` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Line>()?;
    m.add_class::<LayerPlan>()?;
    m.add("RECORD_MAX_LAYERS", MAX_LAYERS)
}

/// What the record `record` holds at the path `segments`, one key a step.
fn read_at<'a, R: Record<'a>>(record: R, segments: &[String]) -> Result<Read, Fault> {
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

fn unreadable(fault: &Fault) -> pyo3::PyErr {
    PyValueError::new_err(fault.message().into_owned())
}

/// A text line, read as the record with one string field.
#[pyclass(frozen, module = "grippo.record")]
pub struct Line {
    text: Vec<u8>,
    name: String,
}

impl Line {
    /// The line as grippo reads it.
    pub(crate) fn record(&self) -> RustLine<'_> {
        RustLine::named(&self.text, &self.name)
    }
}

#[pymethods]
impl Line {
    /// The line `text`, as the record `{name: text}`.
    ///
    /// Raises `TypeError` for a `text` that is neither `bytes` nor `str`.
    #[new]
    #[pyo3(signature = (text, name="message"))]
    fn new(text: &Bound<'_, PyAny>, name: &str) -> PyResult<Self> {
        guarded(|| {
            Ok(Self {
                text: json_bytes(text)?.into_owned(),
                name: name.to_owned(),
            })
        })
    }

    /// The name of the line's one field.
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    /// The line as `str`.
    ///
    /// Raises `ValueError` for a line that isn't UTF-8.
    #[getter]
    fn text(&self) -> PyResult<&str> {
        std::str::from_utf8(&self.text).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// What the line holds at the path `segments`, a sequence of keys: its
    /// text at `[name]`, and `MISSING` at any other path. As `read_path` reads
    /// a record.
    ///
    /// Raises `ValueError` for a line that isn't UTF-8.
    fn read<'py>(&self, segments: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        guarded(|| {
            let keys = keys(segments)?;
            let found = read_at(self.record(), &keys).map_err(|f| unreadable(&f))?;
            into_found(segments.py(), found)
        })
    }

    fn __repr__(&self) -> String {
        format!("Line(name={:?}, {} bytes)", self.name, self.text.len())
    }
}

/// The layers a chain names, compiled once and shared across records.
#[pyclass(frozen, module = "grippo.record")]
pub struct LayerPlan {
    pub(crate) inner: RustPlan,
    chain: String,
}

impl LayerPlan {
    /// Each of `paths` read from `bytes`, the layers opened once.
    fn read_paths(
        &self,
        bytes: &[u8],
        paths: &[Vec<String>],
        checked: bool,
    ) -> Result<Vec<Read>, Fault> {
        let cache = if checked {
            LayerCache::checked()
        } else {
            LayerCache::new()
        };
        let layered = self
            .inner
            .open(bytes, &cache)
            .map_err(|_| Fault::Malformed)?;
        paths.iter().map(|path| read_at(layered, path)).collect()
    }
}

#[pymethods]
impl LayerPlan {
    /// The layers `chain` names, as a parse chain does: `ndjson > field("doc"):ndjson`
    /// reads the record as JSON and its field `doc` as JSON, so `doc.a` is the
    /// key `a` of that document. A hop with no selector reads the body the
    /// parser before it handed on. `formats` is the registry the names resolve
    /// in, the stock formats of the features the build has by default.
    ///
    /// Raises `ValueError` for a chain that doesn't read, a format the build
    /// lacks, or a hop that a record can't be read through.
    #[new]
    #[pyo3(signature = (chain, *, formats=None))]
    fn new(chain: &str, formats: Option<&Bound<'_, Formats>>) -> PyResult<Self> {
        guarded(|| {
            let inner = with_formats(formats, |formats| RustPlan::from_chain(chain, formats))
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok(Self {
                inner,
                chain: chain.to_owned(),
            })
        })
    }

    /// The chain as given.
    #[getter]
    fn chain(&self) -> &str {
        &self.chain
    }

    /// How many layers there are, the record's own included.
    fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// What the record `record` holds at the path `segments`, a sequence of
    /// keys that runs through its layers, as `read_path` reads a record: text,
    /// a `NumberText`, `NULL`, `COMPOSITE` or `MISSING`. A layer opens when a
    /// path reaches into it, and a value that isn't the layer's format reads
    /// as the plain value it is.
    ///
    /// With `checked` each JSON layer must also be one whole document, which
    /// costs a scan of it when it opens.
    ///
    /// Raises `TypeError` for a record that is neither `bytes` nor `str`, and
    /// `ValueError` for one the first layer's format can't read, or that is
    /// malformed where the path was read.
    #[pyo3(signature = (record, segments, *, checked=false))]
    fn read<'py>(
        &self,
        record: &Bound<'py, PyAny>,
        segments: &Bound<'py, PyAny>,
        checked: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        guarded(|| {
            let py = record.py();
            let bytes = json_bytes(record)?;
            let paths = vec![keys(segments)?];
            let mut found =
                detached_over(py, bytes.len(), || self.read_paths(&bytes, &paths, checked))
                    .map_err(|f| unreadable(&f))?;
            let one = found
                .pop()
                .ok_or_else(|| PyValueError::new_err("no path"))?;
            into_found(py, one)
        })
    }

    /// What the record holds at each of `paths`, each a sequence of keys, as
    /// `read` returns it, with the layers opened once for all of them.
    #[pyo3(signature = (record, paths, *, checked=false))]
    fn read_many<'py>(
        &self,
        record: &Bound<'py, PyAny>,
        paths: &Bound<'py, PyAny>,
        checked: bool,
    ) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| {
            let py = record.py();
            // One `str` would read as its characters, each a path.
            if paths.is_instance_of::<PyString>() {
                return Err(pyo3::exceptions::PyTypeError::new_err(
                    "paths is a sequence of key sequences, not one str",
                ));
            }
            let bytes = json_bytes(record)?;
            let mut held: Vec<Vec<String>> = Vec::new();
            for path in paths.try_iter()? {
                held.push(keys(&path?)?);
            }
            let found = detached_over(py, bytes.len(), || self.read_paths(&bytes, &held, checked))
                .map_err(|f| unreadable(&f))?;
            found.into_iter().map(|read| into_found(py, read)).collect()
        })
    }

    fn __repr__(&self) -> String {
        format!("LayerPlan({:?})", self.chain)
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Line>() <= 16);
const _: () = assert!(std::mem::align_of::<LayerPlan>() <= 16);
