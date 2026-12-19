// Project:   grippo
// File:      grippo-py/src/charset.rs
// Purpose:   WHATWG charsets and the chunk-safe transcoder
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.charset`: UTF-16 and legacy code pages read as UTF-8, a chunk at a time.

use std::hash::{Hash, Hasher};
use std::sync::Mutex;

use grippo::charset::{
    Charset as RustCharset, OnMalformed, TranscodeError as RustTranscodeError,
    Transcoder as RustTranscoder,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{PyAnyMethods, PyModule, PyModuleMethods, PyString, PyStringMethods};
use pyo3::{Bound, PyAny, PyErr, PyResult, Python, pyclass, pymethods};

use crate::errors::{classed, guarded};
use crate::framing::{bytes_of, locked};
use crate::gil::detached_over;

pyo3::import_exception!(grippo._framing_types, TranscodeError);

/// Add `Charset` and `Transcoder` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Charset>()?;
    m.add_class::<Transcoder>()
}

/// An encoding text can be read in, by the WHATWG Encoding Standard's name.
#[pyclass(frozen, eq, module = "grippo.charset")]
#[derive(PartialEq, Eq)]
struct Charset(RustCharset);

impl Hash for Charset {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.name().hash(state);
    }
}

#[pymethods]
impl Charset {
    /// UTF-8.
    #[classattr]
    const UTF_8: Self = Self(RustCharset::UTF_8);
    /// UTF-16, little endian, as a PowerShell 5.1 `>` redirect writes it.
    #[classattr]
    const UTF_16LE: Self = Self(RustCharset::UTF_16LE);
    /// UTF-16, big endian.
    #[classattr]
    const UTF_16BE: Self = Self(RustCharset::UTF_16BE);

    /// The charset the standard gives `label`, ignoring case and surrounding ASCII
    /// whitespace, or `None` for a label it doesn't list.
    #[staticmethod]
    fn for_label(label: &str) -> Option<Self> {
        RustCharset::for_label(label).map(Self)
    }

    /// The charset a byte order mark at the start of `data` names and the bytes it takes, or `None`.
    #[staticmethod]
    fn for_bom(data: &Bound<'_, PyAny>) -> PyResult<Option<(Self, usize)>> {
        let bytes = bytes_of(data)?;
        Ok(RustCharset::for_bom(&bytes).map(|(charset, len)| (Self(charset), len)))
    }

    /// The standard's name for it, such as `windows-1252` or `UTF-16LE`.
    #[getter]
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn __hash__(&self) -> u64 {
        let mut hasher = std::hash::DefaultHasher::new();
        self.hash(&mut hasher);
        hasher.finish()
    }

    fn __repr__(&self) -> String {
        format!("Charset({:?})", self.0.name())
    }

    fn __str__(&self) -> &'static str {
        self.0.name()
    }
}

/// The error for a chunk that didn't decode, holding the text decoded before it.
fn transcode_error(e: &RustTranscodeError, partial: String) -> PyErr {
    let (kind, charset, offset) = match *e {
        RustTranscodeError::Malformed { charset, offset } => {
            ("malformed", Some(charset), Some(offset))
        }
        RustTranscodeError::TooLarge => ("too_large", None, None),
        RustTranscodeError::Finished => ("finished", None, None),
        _ => ("other", None, None),
    };
    classed(
        TranscodeError::new_err((e.to_string(), kind, charset, offset, partial)),
        e,
    )
}

/// A decoder fed one chunk at a time.
#[pyclass(frozen, module = "grippo.charset")]
struct Transcoder {
    inner: Mutex<RustTranscoder>,
}

fn on_malformed(name: &str) -> PyResult<OnMalformed> {
    match name {
        "replace" => Ok(OnMalformed::Replace),
        "reject" => Ok(OnMalformed::Reject),
        other => Err(PyValueError::new_err(format!(
            "on_malformed is replace or reject, not {other:?}"
        ))),
    }
}

#[pymethods]
impl Transcoder {
    /// A transcoder for `charset`, a `Charset` or a label such as `"windows-1252"`.
    #[new]
    #[pyo3(signature = (charset, *, on_malformed="replace"))]
    fn new(charset: &Bound<'_, PyAny>, on_malformed: &str) -> PyResult<Self> {
        let charset = if let Ok(c) = charset.extract::<pyo3::PyRef<'_, Charset>>() {
            c.0
        } else if let Ok(label) = charset.cast::<PyString>() {
            let label = label.to_str()?;
            RustCharset::for_label(label)
                .ok_or_else(|| PyValueError::new_err(format!("no charset labelled {label:?}")))?
        } else {
            return Err(PyTypeError::new_err("charset is a Charset or a label"));
        };
        let malformed = self::on_malformed(on_malformed)?;
        Ok(Self {
            inner: Mutex::new(RustTranscoder::new(charset, malformed)),
        })
    }

    /// A transcoder that reads UTF-8, or the charset a byte order mark at the start names.
    #[staticmethod]
    #[pyo3(signature = (*, on_malformed="replace"))]
    fn sniffing(on_malformed: &str) -> PyResult<Self> {
        let malformed = self::on_malformed(on_malformed)?;
        Ok(Self {
            inner: Mutex::new(RustTranscoder::sniffing(malformed)),
        })
    }

    /// The charset in use, which a sniffing transcoder changes when it reads a mark.
    #[getter]
    fn charset(&self) -> Charset {
        Charset(locked(&self.inner).charset())
    }

    /// `chunk` decoded to text. `last` marks the final chunk, so a character still held is malformed.
    ///
    /// Raises `TranscodeError` under `on_malformed="reject"`, with the text before the bad bytes
    /// on its `partial`.
    #[pyo3(signature = (chunk, last=false))]
    fn push<'py>(
        &self,
        py: Python<'py>,
        chunk: &Bound<'py, PyAny>,
        last: bool,
    ) -> PyResult<Bound<'py, PyString>> {
        guarded(|| {
            let data = bytes_of(chunk)?;
            let mut out = Vec::new();
            let pushed = detached_over(py, data.len(), || {
                locked(&self.inner).push(&data, last, &mut out)
            });
            let text = String::from_utf8_lossy(&out);
            match pushed {
                Ok(()) => Ok(PyString::new(py, &text)),
                Err(e) => Err(transcode_error(&e, text.into_owned())),
            }
        })
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Charset>() <= 16);
const _: () = assert!(std::mem::align_of::<Transcoder>() <= 16);
