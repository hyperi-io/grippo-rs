// Project:   grippo
// File:      grippo-py/src/text/ua.rs
// Purpose:   User agent strings read with a uap-core style rule table
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.ua`: `UaParser`, built from a `regexes.yaml` table already loaded as a `dict` or
//! given as JSON text.

use grippo::__private::brief_message;
use grippo::ua::{
    Client, Device, Domain, Os, Rules, UaError as RustError, UaParser as RustParser, UserAgent,
};
use pyo3::exceptions::PyValueError;
use pyo3::types::{PyDict, PyDictMethods, PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyAny, PyResult, Python, pyclass, pymethods};

use super::UaError;
use crate::arguments::{Row, named, text};
use crate::errors::{classed, guarded};
use crate::fields::readable;
use crate::gil::{detached, detached_over};
use crate::mapping::mapping_json;

/// Add `UaParser` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<UaParser>()
}

/// A rule table built once, safe to share between threads.
#[pyclass(frozen, module = "grippo.ua")]
struct UaParser {
    // The parser holds 32-byte aligned scanners, past the 16 bytes Python gives an object.
    inner: Box<RustParser>,
}

/// The rules `table` holds: JSON text as `str` or `bytes`, or a `Mapping` laid out as
/// `regexes.yaml` is.
fn rules_of(table: &Bound<'_, PyAny>) -> PyResult<Rules> {
    let json = match text(table)? {
        Some(json) => json,
        None => mapping_json(table)?,
    };
    // serde fills a struct from an array too, field by field.
    if json.trim_ascii_start().starts_with(b"[") {
        return Err(PyValueError::new_err(
            "not a rule table: an array, not an object",
        ));
    }
    serde_json::from_slice(&json)
        .map_err(|e| PyValueError::new_err(format!("not a rule table: {}", brief_message(e))))
}

/// A `UserAgent(family, major, minor, patch, patch_minor)` row.
fn user_agent_row<'py>(py: Python<'py>, ua: &UserAgent<'_>) -> PyResult<Bound<'py, PyAny>> {
    static USER_AGENT: Row = Row::new("grippo._text_types", "UserAgent");
    let fields = (&*ua.family, ua.major, ua.minor, ua.patch, ua.patch_minor);
    USER_AGENT.of(py, fields)
}

/// An `Os(family, major, minor, patch, patch_minor)` row.
fn os_row<'py>(py: Python<'py>, os: &Os<'_>) -> PyResult<Bound<'py, PyAny>> {
    static OS: Row = Row::new("grippo._text_types", "Os");
    let fields = (
        &*os.family,
        os.major.as_deref(),
        os.minor.as_deref(),
        os.patch.as_deref(),
        os.patch_minor.as_deref(),
    );
    OS.of(py, fields)
}

/// A `Device(family, brand, model)` row.
fn device_row<'py>(py: Python<'py>, device: &Device<'_>) -> PyResult<Bound<'py, PyAny>> {
    static DEVICE: Row = Row::new("grippo._text_types", "Device");
    let fields = (
        &*device.family,
        device.brand.as_deref(),
        device.model.as_deref(),
    );
    DEVICE.of(py, fields)
}

#[pymethods]
impl UaParser {
    /// Build every rule of `rules`: a `dict` laid out as uap-core's `regexes.yaml`
    /// (`user_agent_parsers`, `os_parsers`, `device_parsers`), or its JSON text.
    #[new]
    fn new(py: Python<'_>, rules: &Bound<'_, PyAny>) -> PyResult<Self> {
        guarded(|| {
            let rules = rules_of(rules)?;
            detached(py, || RustParser::new(&rules))
                .map(|inner| Self {
                    inner: Box::new(inner),
                })
                .map_err(|e: RustError| classed(UaError::new_err(e.to_string()), &e))
        })
    }

    /// The browser, operating system and device `ua` names: a
    /// `Client(user_agent, os, device)`, each `None` where no rule matched.
    fn parse<'py>(
        &self,
        py: Python<'py>,
        ua: &Bound<'py, PyString>,
    ) -> PyResult<Bound<'py, PyAny>> {
        guarded(|| {
            let hay = readable(ua)?;
            let found: Client<'_> = detached_over(py, hay.len(), || self.inner.parse(&hay));
            let user_agent = found
                .user_agent
                .as_ref()
                .map(|u| user_agent_row(py, u))
                .transpose()?;
            let os = found.os.as_ref().map(|o| os_row(py, o)).transpose()?;
            let device = found
                .device
                .as_ref()
                .map(|d| device_row(py, d))
                .transpose()?;
            static CLIENT: Row = Row::new("grippo._text_types", "Client");
            CLIENT.of(py, (user_agent, os, device))
        })
    }

    /// The browser `ua` names, or `None` where no rule matches.
    fn user_agent<'py>(
        &self,
        py: Python<'py>,
        ua: &Bound<'py, PyString>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        guarded(|| {
            let hay = readable(ua)?;
            detached_over(py, hay.len(), || self.inner.user_agent(&hay))
                .map(|u| user_agent_row(py, &u))
                .transpose()
        })
    }

    /// The operating system `ua` names, or `None` where no rule matches.
    fn os<'py>(
        &self,
        py: Python<'py>,
        ua: &Bound<'py, PyString>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        guarded(|| {
            let hay = readable(ua)?;
            detached_over(py, hay.len(), || self.inner.os(&hay))
                .map(|o| os_row(py, &o))
                .transpose()
        })
    }

    /// The device `ua` names, or `None` where no rule matches.
    fn device<'py>(
        &self,
        py: Python<'py>,
        ua: &Bound<'py, PyString>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        guarded(|| {
            let hay = readable(ua)?;
            detached_over(py, hay.len(), || self.inner.device(&hay))
                .map(|d| device_row(py, &d))
                .transpose()
        })
    }

    /// How many of a rule list's rules run on each tier, as `{tier: count}`: `domain` is
    /// `user_agent`, `os` or `device`.
    fn tier_counts<'py>(&self, py: Python<'py>, domain: &str) -> PyResult<Bound<'py, PyDict>> {
        guarded(|| {
            let words = [
                ("user_agent", Domain::UserAgent),
                ("os", Domain::Os),
                ("device", Domain::Device),
            ];
            let domain = named(&words, "domain", domain)?;
            let counts = PyDict::new(py);
            for (tier, count) in self.inner.tier_counts(domain).iter() {
                counts.set_item(tier.to_string(), count)?;
            }
            Ok(counts)
        })
    }

    fn __repr__(&self) -> &'static str {
        "UaParser(...)"
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<UaParser>() <= 16);
