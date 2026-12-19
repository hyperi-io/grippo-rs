// Project:   grippo
// File:      grippo-py/src/xml.rs
// Purpose:   XML to JSON records, a stream of them, and many XML paths read in one pass
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.xml`: `to_json`, `to_records`, `XmlRecords`, `XmlConfig` and
//! `XmlPathSet`. A failure raises `XmlError`, or `SoapFault` for a SOAP
//! fault document.

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use grippo::xml::{
    Paths, Slot, Slots, XmlConfig as RustConfig, XmlError as RustError, XmlKind, XmlPath,
    XmlRecords as RustRecords, is_xml_media_type as rust_is_xml_media_type, to_json, to_records,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBytes, PyDict, PyDictMethods, PyList, PyModule, PyModuleMethods, PyString,
};
use pyo3::{
    Bound, PyAny, PyErr, PyResult, Python, pyclass, pyfunction, pymethods, wrap_pyfunction,
};

use crate::errors::{guarded, set_class};
use crate::expr::json_bytes;
use crate::fields::readable;
use crate::gil::{DETACH_MIN, detached, detached_over};
use crate::mapping::mapping_json;
use crate::paths::{Read, into_found};

/// Add the XML classes and functions to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<XmlConfig>()?;
    m.add_class::<XmlRecords>()?;
    m.add_class::<XmlPathSet>()?;
    m.add_function(wrap_pyfunction!(xml_to_json, m)?)?;
    m.add_function(wrap_pyfunction!(xml_to_records, m)?)?;
    m.add_function(wrap_pyfunction!(is_xml_media_type, m)?)
}

/// `error` as `grippo.xml.XmlError`, or `SoapFault` for a fault document.
fn xml_error(py: Python<'_>, error: &RustError) -> PyErr {
    let raised = (|| -> PyResult<PyErr> {
        let module = py.import("grippo.xml")?;
        let kind = error.kind();
        let message = error.to_string();
        let plain = |offset: Option<u64>, limit: Option<usize>, label: Option<&str>| {
            module
                .getattr("XmlError")?
                .call1((kind, message.as_str(), offset, limit, label))
        };
        let instance = match error {
            RustError::SoapFault(fault) => module.getattr("SoapFault")?.call1((
                fault.version.as_str(),
                fault.code.as_str(),
                fault.subcode.as_deref(),
                fault.reason.as_str(),
                fault.node.as_deref(),
                fault.role.as_deref(),
                fault.detail.as_deref(),
                PyBytes::new(py, &fault.to_json()),
                message.as_str(),
            ))?,
            RustError::Malformed { offset, .. } => plain(Some(*offset), None, None)?,
            RustError::TooDeep { max }
            | RustError::RecordTooLarge { max }
            | RustError::TooManyAttributes { max } => plain(None, Some(*max), None)?,
            RustError::Encoding { label } => plain(None, None, Some(label.as_str()))?,
            _ => plain(None, None, None)?,
        };
        set_class(&instance, error)?;
        Ok(PyErr::from_value(instance))
    })();
    raised.unwrap_or_else(|e| e)
}

/// How a document becomes records: what `XmlConfig::default()` says, with
/// each key of the mapping given set. A key the config has no field for, a
/// value of the wrong type or a setting `check` rejects is a `ValueError`.
#[pyclass(frozen, module = "grippo.xml")]
struct XmlConfig {
    inner: Arc<RustConfig>,
}

impl XmlConfig {
    /// The config `config` gives: this class, a `Mapping`, or the default for `None`.
    fn resolve(config: Option<&Bound<'_, PyAny>>) -> PyResult<Arc<RustConfig>> {
        let Some(config) = config.filter(|c| !c.is_none()) else {
            return Ok(Arc::new(RustConfig::default()));
        };
        if let Ok(built) = config.cast::<Self>() {
            return Ok(Arc::clone(&built.get().inner));
        }
        let json = mapping_json(config).map_err(|e| {
            if e.is_instance_of::<PyTypeError>(config.py()) {
                PyTypeError::new_err("config is an XmlConfig, a Mapping or None")
            } else {
                e
            }
        })?;
        let built: RustConfig =
            serde_json::from_slice(&json).map_err(|e| PyValueError::new_err(e.to_string()))?;
        built
            .check()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Arc::new(built))
    }
}

#[pymethods]
impl XmlConfig {
    #[new]
    #[pyo3(signature = (config=None))]
    fn new(config: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        guarded(|| {
            Ok(Self {
                inner: Self::resolve(config)?,
            })
        })
    }

    fn __repr__(&self) -> String {
        format!("XmlConfig(record={:?})", self.inner.record)
    }
}

/// `data` as bytes: `bytes` as given, a `str` as UTF-8.
fn document<'a>(data: &'a Bound<'_, PyAny>) -> PyResult<Cow<'a, [u8]>> {
    json_bytes(data).map_err(|_| PyTypeError::new_err("a document is bytes or str"))
}

/// One element or fragment as one JSON object, never split, as `bytes`.
///
/// Raises `XmlError` when the fragment isn't one well-formed element or
/// breaks a cap, and `SoapFault` for a SOAP fault.
#[pyfunction]
#[pyo3(signature = (fragment, config=None))]
fn xml_to_json<'py>(
    py: Python<'py>,
    fragment: &Bound<'py, PyAny>,
    config: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    guarded(|| {
        let bytes = document(fragment)?;
        let config = XmlConfig::resolve(config)?;
        let out = detached_over(py, bytes.len(), || to_json(&bytes, &config))
            .map_err(|e| xml_error(py, &e))?;
        Ok(PyBytes::new(py, &out))
    })
}

/// One whole document's records, each a JSON object as `bytes`.
///
/// Raises as `to_json` does.
#[pyfunction]
#[pyo3(signature = (doc, config=None))]
fn xml_to_records<'py>(
    py: Python<'py>,
    doc: &Bound<'py, PyAny>,
    config: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyList>> {
    guarded(|| {
        let bytes = document(doc)?;
        let config = XmlConfig::resolve(config)?;
        let records = detached_over(py, bytes.len(), || to_records(&bytes, &config))
            .map_err(|e| xml_error(py, &e))?;
        PyList::new(py, records.iter().map(|r| PyBytes::new(py, r)))
    })
}

/// `True` for `application/xml`, `text/xml` and any `+xml` type, parameters ignored.
#[pyfunction]
fn is_xml_media_type(content_type: &Bound<'_, PyString>) -> PyResult<bool> {
    guarded(|| Ok(rust_is_xml_media_type(&readable(content_type)?)))
}

/// A document fed in chunks, its records taken out as JSON.
#[pyclass(frozen, module = "grippo.xml")]
struct XmlRecords {
    stream: Mutex<Stream>,
}

/// The reader, and the error that ended it: it is unusable after one.
struct Stream {
    reader: RustRecords,
    failed: Option<RustError>,
}

impl XmlRecords {
    /// Runs `step` on the reader and returns the records it completed. A
    /// thread never waits for the lock with the GIL held, because the thread
    /// holding the lock may be running with the GIL released and need it back
    /// to finish.
    fn run<'py>(
        &self,
        py: Python<'py>,
        len: usize,
        step: impl FnOnce(&mut RustRecords, &mut Vec<Vec<u8>>) -> Result<(), RustError> + Send,
    ) -> PyResult<Bound<'py, PyList>> {
        let work = |mut guard: MutexGuard<'_, Stream>| {
            let stream = &mut *guard;
            let mut out = Vec::new();
            let result = match &stream.failed {
                Some(error) => Err(error.clone()),
                None => step(&mut stream.reader, &mut out),
            };
            if let Err(error) = &result {
                stream.failed = Some(error.clone());
            }
            (out, result)
        };
        let lock = || self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        let free = match self.stream.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        let (out, result) = match free {
            Some(guard) if len < DETACH_MIN => work(guard),
            held => {
                // Let go of the lock first: it is taken again with the GIL released.
                drop(held);
                detached(py, || work(lock()))
            }
        };
        result.map_err(|e| xml_error(py, &e))?;
        PyList::new(py, out.iter().map(|r| PyBytes::new(py, r)))
    }
}

#[pymethods]
impl XmlRecords {
    #[new]
    #[pyo3(signature = (config=None))]
    fn new(config: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        guarded(|| {
            let config = XmlConfig::resolve(config)?;
            Ok(Self {
                stream: Mutex::new(Stream {
                    reader: RustRecords::new(config),
                    failed: None,
                }),
            })
        })
    }

    /// Read `chunk` and return each record it completes, as `bytes`.
    fn feed<'py>(
        &self,
        py: Python<'py>,
        chunk: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let bytes = document(chunk)?;
            self.run(py, bytes.len(), |reader, out| reader.feed(&bytes, out))
        })
    }

    /// The document has ended: return the records still held.
    fn finish<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        guarded(|| self.run(py, 0, |reader, out| reader.finish(out)))
    }
}

thread_local! {
    /// The scratch one thread's reads share.
    static SLOTS: RefCell<Slots> = const { RefCell::new(Slots::new()) };
}

/// Many paths of an XML document, parsed once and read in one pass.
#[pyclass(frozen, module = "grippo.xml")]
struct XmlPathSet {
    paths: Paths,
}

#[pymethods]
impl XmlPathSet {
    #[new]
    #[pyo3(signature = (paths, *, prefixes=None, check_names=false))]
    fn new(
        paths: &Bound<'_, PyAny>,
        prefixes: Option<&Bound<'_, PyDict>>,
        check_names: bool,
    ) -> PyResult<Self> {
        guarded(|| {
            // One `str` would read as its characters, each a path.
            if paths.is_instance_of::<PyString>() {
                return Err(PyTypeError::new_err(
                    "paths is an iterable of str, not one str",
                ));
            }
            let mut bound: Vec<(String, String)> = Vec::new();
            for (prefix, uri) in prefixes.into_iter().flat_map(|d| d.iter()) {
                bound.push((prefix.extract()?, uri.extract()?));
            }
            let bound: Vec<(&str, &str)> = bound
                .iter()
                .map(|(prefix, uri)| (prefix.as_str(), uri.as_str()))
                .collect();
            let mut parsed = Vec::new();
            for path in paths.try_iter()? {
                let path = path?;
                let text = readable(path.cast::<PyString>()?)?;
                parsed.push(
                    XmlPath::parse_prefixed(&text, &bound)
                        .map_err(|e| PyValueError::new_err(e.to_string()))?,
                );
            }
            let set = Paths::new(parsed);
            Ok(Self {
                paths: if check_names {
                    set.checking_names()
                } else {
                    set
                },
            })
        })
    }

    fn __len__(&self) -> usize {
        self.paths.len()
    }

    /// What the document holds at each path: its text, `COMPOSITE` for an
    /// element with child elements, `MISSING` where nothing is.
    fn read<'py>(
        &self,
        py: Python<'py>,
        xml: &Bound<'py, PyAny>,
    ) -> PyResult<Vec<Bound<'py, PyAny>>> {
        guarded(|| {
            let bytes = document(xml)?;
            let reads: Result<Vec<Read>, ()> = detached_over(py, bytes.len(), || {
                SLOTS.with_borrow_mut(|slots| {
                    self.paths
                        .read_with(&bytes, slots)
                        .iter()
                        .map(|slot| match slot {
                            Slot::Found(raw) if raw.kind() == XmlKind::Element => {
                                Ok(Read::Composite)
                            }
                            Slot::Found(raw) => raw
                                .to_str()
                                .map(|text| Read::Text(text.into_owned()))
                                .ok_or(()),
                            Slot::Malformed => Err(()),
                            _ => Ok(Read::Missing),
                        })
                        .collect()
                })
            });
            let reads = reads.map_err(|()| {
                let error = RustError::Malformed {
                    offset: 0,
                    reason: "the document is malformed where a path was read".to_owned(),
                };
                xml_error(py, &error)
            })?;
            reads.into_iter().map(|read| into_found(py, read)).collect()
        })
    }

    fn __repr__(&self) -> String {
        format!("XmlPathSet(len={})", self.paths.len())
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<XmlConfig>() <= 16);
const _: () = assert!(std::mem::align_of::<XmlRecords>() <= 16);
const _: () = assert!(std::mem::align_of::<XmlPathSet>() <= 16);
