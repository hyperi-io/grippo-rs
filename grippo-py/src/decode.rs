// Project:   grippo
// File:      grippo-py/src/decode.rs
// Purpose:   Decoding layers: base64, hex, gzip, zlib, snappy, UTF-16 and code pages, rsyslog escapes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.decode`: a codec's bytes decoded, bounded by `max_bytes`.

use grippo::decode::{Decoder as RustDecoder, DecoderConfig, Escaped, stock};
use grippo::parse::{ParseError, Parser};
use pyo3::exceptions::PyValueError;
use pyo3::types::{PyAnyMethods, PyBytes, PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyAny, PyErr, PyResult, Python, pyclass, pymethods};

use crate::errors::{classed, guarded};
use crate::framing::bytes_of;
use crate::gil::detached;

pyo3::import_exception!(grippo._framing_types, DecodeError);

/// Add `Decoder` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Decoder>()
}

/// The error for input a decoder couldn't take.
fn decode_error(e: &ParseError) -> PyErr {
    let (kind, offset, reason) = match e {
        ParseError::Malformed { offset, reason } => ("malformed", Some(*offset), Some(*reason)),
        ParseError::Limit { what } => ("limit", None, Some(*what)),
        _ => ("other", None, None),
    };
    classed(
        DecodeError::new_err((e.to_string(), kind, offset, reason)),
        e,
    )
}

/// A decoding layer, built once and shared.
#[pyclass(frozen, module = "grippo.decode")]
struct Decoder {
    inner: RustDecoder,
}

#[pymethods]
impl Decoder {
    /// The decoder `name` registers: `base64`, `base64url`, `hex`, `gzip`, `zlib`, `snappy`,
    /// `snappy_raw`, `utf8`, `utf16le`, `utf16be`, `rsyslog`, or `charset:<label>` such as
    /// `charset:windows-1252`. A name after a colon, such as `gzip:big`, only labels it.
    ///
    /// The keywords apply to one codec each: `skip_whitespace` to base64, `charset` to `charset`,
    /// `prefix` and `escaped` (`controls` or `controls_and_high`) to rsyslog.
    #[new]
    #[pyo3(signature = (name, *, max_bytes=None, skip_whitespace=None, charset=None, prefix=None, escaped=None))]
    fn new(
        name: &str,
        max_bytes: Option<usize>,
        skip_whitespace: Option<bool>,
        charset: Option<String>,
        prefix: Option<&str>,
        escaped: Option<&str>,
    ) -> PyResult<Self> {
        guarded(|| {
            let mut config = DecoderConfig::default();
            if let Some(n) = max_bytes {
                config.max_bytes = n;
            }
            config.skip_whitespace = skip_whitespace;
            config.charset = charset;
            if let Some(p) = prefix {
                let mut chars = p.chars();
                config.prefix = match (chars.next(), chars.next()) {
                    (Some(c), None) => Some(c),
                    _ => return Err(PyValueError::new_err("prefix is one character")),
                };
            }
            config.escaped = match escaped {
                None => None,
                Some("controls") => Some(Escaped::Controls),
                Some("controls_and_high") => Some(Escaped::ControlsAndHigh),
                Some(other) => {
                    return Err(PyValueError::new_err(format!(
                        "escaped is controls or controls_and_high, not {other:?}"
                    )));
                }
            };
            RustDecoder::from_config(name, &config)
                .map(|inner| Self { inner })
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    /// One decoder for every codec this build has, under its stock name.
    #[staticmethod]
    fn stock() -> Vec<Self> {
        stock().into_iter().map(|inner| Self { inner }).collect()
    }

    /// `data` decoded.
    ///
    /// Raises `DecodeError` for bytes that aren't the codec's, or that decode to more than `max_bytes`.
    fn decode<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| {
            let input = bytes_of(data)?;
            let mut out = Vec::new();
            let decoded = detached(py, || self.inner.decode(&input, &mut out));
            decoded.map_err(|e| decode_error(&e))?;
            Ok(PyBytes::new(py, &out))
        })
    }

    /// The name the decoder is registered under.
    #[getter]
    fn name(&self) -> String {
        Parser::name(&self.inner).to_owned()
    }

    /// The codec it reads, by its stock name: `charset` for a code page with no stock name.
    #[getter]
    fn codec(&self) -> &'static str {
        self.inner.codec().name()
    }

    /// The most bytes it writes for one input.
    #[getter]
    const fn max_bytes(&self) -> usize {
        self.inner.max_bytes()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let name = PyString::new(py, Parser::name(&self.inner)).repr()?;
        Ok(format!("Decoder({name})"))
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Decoder>() <= 16);
