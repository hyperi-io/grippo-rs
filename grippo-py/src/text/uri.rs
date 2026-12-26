// Project:   grippo
// File:      grippo-py/src/text/uri.rs
// Purpose:   URI references split, percent-decoded and read as java.net.URI and the WHATWG URL Standard read them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.uri`: RFC 3986's split, percent-decoding, the Java reading and the
//! WHATWG reading.

use grippo::uri::java::{self, JavaParts, Reading};
use grippo::uri::percent::{self, BadEscape, Mode, PercentError as RustPercentError, Plus, Utf8};
use grippo::uri::whatwg::WhatwgUri as RustWhatwg;
use grippo::uri::{self, UriRef};
use pyo3::types::{PyAnyMethods, PyModule, PyModuleMethods, PyString};
use pyo3::{
    Bound, PyAny, PyErr, PyResult, Python, pyclass, pyfunction, pymethods, wrap_pyfunction,
};

use super::PercentError;
use super::line::or_same;
use crate::arguments::{Row, named};
use crate::errors::{classed, guarded};
use crate::fields::readable;
use crate::gil::detached_over;
use crate::indices::Indices;

/// Add the URI functions and `WhatwgUri` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(split, m)?)?;
    m.add_function(wrap_pyfunction!(extension, m)?)?;
    m.add_function(wrap_pyfunction!(percent_decode, m)?)?;
    m.add_function(wrap_pyfunction!(java_parts, m)?)?;
    m.add_function(wrap_pyfunction!(whatwg_parse, m)?)?;
    m.add_class::<WhatwgUri>()
}

/// `uri` split into its parts per RFC 3986's generic syntax: a
/// `UriRef(scheme, user_info, host, port, path, query, fragment)`. Any text splits, and nothing
/// is checked or normalised.
#[pyfunction(name = "uri_split")]
fn split<'py>(py: Python<'py>, uri: &Bound<'py, PyString>) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let text = readable(uri)?;
        let UriRef {
            scheme,
            user_info,
            host,
            port,
            path,
            query,
            fragment,
            ..
        } = uri::split(&text);
        static URI_REF: Row = Row::new("grippo._text_types", "UriRef");
        let fields = (scheme, user_info, host, port, path, query, fragment);
        URI_REF.of(py, fields)
    })
}

/// The extension of `path`: the text after the last `.` that follows its last `/`, or `None`
/// where there is no `/`, no `.` after it or nothing after the `.`.
#[pyfunction(name = "uri_extension")]
fn extension<'py>(path: &Bound<'py, PyString>) -> PyResult<Option<String>> {
    guarded(|| Ok(uri::extension(&readable(path)?).map(str::to_owned)))
}

/// The decode of `text`'s `%XX` escapes. `mode` starts from `form` (`+` is a space, a bad escape
/// raises), `uri` (`+` stays, a bad escape raises) or `lenient` (nothing raises), and `plus`
/// (`space` or `literal`), `bad_escape` (`error` or `keep`) and `utf8` (`error` or `replace`)
/// each override one part.
#[pyfunction(name = "uri_percent_decode")]
#[pyo3(signature = (text, mode="lenient", *, plus=None, bad_escape=None, utf8=None))]
fn percent_decode<'py>(
    py: Python<'py>,
    text: &Bound<'py, PyString>,
    mode: &str,
    plus: Option<&str>,
    bad_escape: Option<&str>,
    utf8: Option<&str>,
) -> PyResult<Bound<'py, PyString>> {
    guarded(|| {
        let modes = [
            ("form", Mode::FORM),
            ("uri", Mode::URI),
            ("lenient", Mode::LENIENT),
        ];
        let mut rules = named(&modes, "mode", mode)?;
        if let Some(word) = plus {
            let words = [("space", Plus::Space), ("literal", Plus::Literal)];
            rules.plus = named(&words, "plus", word)?;
        }
        if let Some(word) = bad_escape {
            let words = [("error", BadEscape::Error), ("keep", BadEscape::Keep)];
            rules.bad_escape = named(&words, "bad_escape", word)?;
        }
        if let Some(word) = utf8 {
            let words = [("error", Utf8::Error), ("replace", Utf8::Replace)];
            rules.utf8 = named(&words, "utf8", word)?;
        }
        let hay = readable(text)?;
        match detached_over(py, hay.len(), || percent::decode(&hay, rules)) {
            Ok(decoded) => Ok(or_same(text, &hay, &decoded)),
            Err(error) => Err(percent_error(&hay, &error)),
        }
    })
}

/// The `PercentError(message, kind, offset, valid_up_to)` for `error`, `offset` in `str` indices.
fn percent_error(text: &str, error: &RustPercentError) -> PyErr {
    classed(percent_raised(text, error), error)
}

fn percent_raised(text: &str, error: &RustPercentError) -> PyErr {
    match *error {
        RustPercentError::BadEscape { offset } => {
            let at = Indices::new(text.as_bytes()).of(offset);
            let message = format!("a % at index {at} has no two hex digits after it");
            PercentError::new_err((message, "bad_escape", Some(at), None::<usize>))
        }
        RustPercentError::Utf8 { valid_up_to } => {
            PercentError::new_err((error.to_string(), "utf8", None::<usize>, Some(valid_up_to)))
        }
        _ => PercentError::new_err((error.to_string(), "other", None::<usize>, None::<usize>)),
    }
}

/// `text`'s parts as `java.net.URI` reads them, or as `java.net.URL` does where `URI` throws,
/// or `None` where both throw or the text is empty. A `JavaParts(reading, scheme, user_info,
/// host, port, path, query, fragment, decoded_path, decoded_query)`.
#[pyfunction(name = "uri_java_parts")]
fn java_parts<'py>(
    py: Python<'py>,
    text: &Bound<'py, PyString>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    guarded(|| {
        let hay = readable(text)?;
        let Some(parts) = java::parts(&hay) else {
            return Ok(None);
        };
        let JavaParts {
            reading,
            scheme,
            user_info,
            host,
            port,
            path,
            query,
            fragment,
            ..
        } = parts;
        let reading = match reading {
            Reading::Uri => "uri",
            Reading::Opaque => "opaque",
            _ => "url",
        };
        let (path_decoded, query_decoded) = (parts.decoded_path(), parts.decoded_query());
        static JAVA_PARTS: Row = Row::new("grippo._text_types", "JavaParts");
        let fields = (
            reading,
            scheme,
            user_info,
            host,
            port,
            path,
            query,
            fragment,
            path_decoded.as_deref(),
            query_decoded.as_deref(),
        );
        JAVA_PARTS.of(py, fields).map(Some)
    })
}

/// An absolute URL parsed and normalised as the WHATWG URL Standard reads it.
#[pyclass(frozen, eq, hash, module = "grippo.uri.whatwg")]
#[derive(PartialEq, Eq, Hash)]
struct WhatwgUri {
    inner: RustWhatwg,
}

#[pymethods]
impl WhatwgUri {
    /// The normalised URL, the standard's `href`.
    #[getter]
    fn href(&self) -> &str {
        self.inner.as_str()
    }

    /// The scheme, lower-cased, without its `:`.
    #[getter]
    fn scheme(&self) -> &str {
        self.inner.scheme()
    }

    /// The username, still percent-encoded, empty where there's none.
    #[getter]
    fn username(&self) -> &str {
        self.inner.username()
    }

    /// The password, still percent-encoded, empty where there's none.
    #[getter]
    fn password(&self) -> &str {
        self.inner.password()
    }

    /// The host as serialised: a domain in ASCII, an IPv4 address in dotted decimal, an IPv6
    /// address in brackets. `None` where the URL has none.
    #[getter]
    fn host(&self) -> Option<&str> {
        self.inner.host()
    }

    /// The written port, `None` where it was omitted or is the scheme's default.
    #[getter]
    fn port(&self) -> Option<u16> {
        self.inner.port()
    }

    /// The written port, else the default of a scheme the standard knows one for.
    #[getter]
    fn port_or_known(&self) -> Option<u16> {
        self.inner.port_or_known()
    }

    /// The path, still percent-encoded.
    #[getter]
    fn path(&self) -> &str {
        self.inner.path()
    }

    /// The text after the `?`, still percent-encoded.
    #[getter]
    fn query(&self) -> Option<&str> {
        self.inner.query()
    }

    /// The text after the `#`, still percent-encoded.
    #[getter]
    fn fragment(&self) -> Option<&str> {
        self.inner.fragment()
    }

    /// The query as `application/x-www-form-urlencoded` pairs, decoded, in written order with
    /// repeated names kept.
    fn query_pairs(&self) -> Vec<(String, String)> {
        self.inner
            .query_pairs()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect()
    }

    fn __str__(&self) -> &str {
        self.inner.as_str()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let href = PyString::new(py, self.inner.as_str()).repr()?;
        Ok(format!("WhatwgUri({href})"))
    }
}

/// `text` parsed as an absolute URL per the WHATWG URL Standard, or `None` where the standard
/// fails it, a relative reference included.
#[pyfunction(name = "uri_whatwg_parse")]
fn whatwg_parse(text: &Bound<'_, PyString>) -> PyResult<Option<WhatwgUri>> {
    guarded(|| Ok(RustWhatwg::parse(&readable(text)?).map(|inner| WhatwgUri { inner })))
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<WhatwgUri>() <= 16);
