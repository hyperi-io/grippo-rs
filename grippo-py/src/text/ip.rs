// Project:   grippo
// File:      grippo-py/src/text/ip.rs
// Purpose:   IP networks in CIDR notation, and sets of networks and range names
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.ip`: `IpNetwork` and `IpSet`.

use std::net::IpAddr;

use grippo::ip::{
    Families, IpNetwork as RustNetwork, IpNetworkError as RustNetworkError, IpSet as RustSet,
    IpSetError as RustSetError,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyModule, PyModuleMethods, PyString, PyStringMethods,
    PyType, PyTypeMethods,
};
use pyo3::{Bound, Py, PyAny, PyErr, PyResult, Python, pyclass, pymethods};

use super::{IpNetworkError, IpSetError, choice};
use crate::errors::{classed, guarded};
use crate::gil::detached;

/// Add `IpNetwork` and `IpSet` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<IpNetwork>()?;
    m.add_class::<IpSet>()
}

/// Whether `value` is an `ipaddress.IPv4Address` or `ipaddress.IPv6Address`.
fn is_address_object(value: &Bound<'_, PyAny>) -> PyResult<bool> {
    static V4: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    static V6: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    let py = value.py();
    Ok(
        value.is_instance(V4.import(py, "ipaddress", "IPv4Address")?)?
            || value.is_instance(V6.import(py, "ipaddress", "IPv6Address")?)?,
    )
}

/// `value`, a `str` or an `ipaddress` address, as an address.
fn address(value: &Bound<'_, PyAny>) -> PyResult<IpAddr> {
    let text: String = if let Ok(text) = value.cast::<PyString>() {
        text.to_str()?.to_owned()
    } else if is_address_object(value)? {
        value.str()?.to_str()?.to_owned()
    } else {
        return Err(PyTypeError::new_err(format!(
            "an address is a str or an ipaddress address, not {}",
            value.get_type().name()?
        )));
    };
    text.parse()
        .map_err(|_| PyValueError::new_err(format!("{text:?} is not an IP address")))
}

/// The exception for a network that didn't build.
fn network_error(error: &RustNetworkError) -> PyErr {
    classed(IpNetworkError::new_err(error.to_string()), error)
}

/// An IPv4 or IPv6 network: an address and a prefix length.
#[pyclass(frozen, eq, hash, module = "grippo.ip")]
#[derive(PartialEq, Eq, Hash)]
struct IpNetwork {
    inner: RustNetwork,
}

#[pymethods]
impl IpNetwork {
    /// The network of `addr` and its first `prefix_len` bits. The address keeps its host bits.
    #[new]
    fn new(addr: &Bound<'_, PyAny>, prefix_len: i64) -> PyResult<Self> {
        guarded(|| {
            let prefix = u8::try_from(prefix_len)
                .map_err(|_| PyValueError::new_err("prefix_len is 0 to 255"))?;
            RustNetwork::new(address(addr)?, prefix)
                .map(|inner| Self { inner })
                .map_err(|e| network_error(&e))
        })
    }

    /// The network `text` writes: an address, a `/` and a prefix length, in `str` or `bytes`.
    #[staticmethod]
    fn parse(text: &Bound<'_, PyAny>) -> PyResult<Self> {
        guarded(|| {
            let parsed = if let Ok(text) = text.cast::<PyBytes>() {
                RustNetwork::parse(text.as_bytes())
            } else if let Ok(text) = text.cast::<PyString>() {
                RustNetwork::parse(text.to_str()?.as_bytes())
            } else {
                return Err(PyTypeError::new_err(format!(
                    "a network is a str or bytes, not {}",
                    text.get_type().name()?
                )));
            };
            parsed
                .map(|inner| Self { inner })
                .map_err(|e| network_error(&e))
        })
    }

    /// The address as written, host bits and all.
    #[getter]
    fn addr(&self) -> String {
        self.inner.addr().to_string()
    }

    /// The prefix length.
    #[getter]
    fn prefix_len(&self) -> u8 {
        self.inner.prefix_len()
    }

    /// The network with its host bits cleared.
    fn masked(&self) -> Self {
        Self {
            inner: self.inner.masked(),
        }
    }

    /// Whether `ip` is in the network. An address of the other family never is, an IPv4-mapped
    /// IPv6 address against an IPv4 network included.
    fn contains(&self, ip: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| Ok(self.inner.contains(address(ip)?)))
    }

    /// Whether every address of `other` is in this network.
    fn contains_network(&self, other: &Self) -> bool {
        self.inner.contains_network(&other.inner)
    }

    fn __contains__(&self, ip: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.contains(ip)
    }

    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    fn __repr__(&self) -> String {
        format!("IpNetwork('{}')", self.inner)
    }
}

/// The addresses a list of networks, addresses and range names holds, compiled once.
#[pyclass(frozen, module = "grippo.ip")]
struct IpSet {
    inner: RustSet,
}

#[pymethods]
impl IpSet {
    /// The set `entries` hold: each a range name (`loopback`, `private`, `public` and the rest
    /// of the table in the docs), an address, or a network in CIDR notation with its host bits
    /// ignored. `families` is `mapped` where an IPv4 address and its IPv4-mapped IPv6 form are
    /// one address, or `apart` where the two families are separate address spaces.
    #[new]
    #[pyo3(signature = (entries, *, families="mapped"))]
    fn new(py: Python<'_>, entries: &Bound<'_, PyAny>, families: &str) -> PyResult<Self> {
        guarded(|| {
            let families = match choice("families", families, &["mapped", "apart"])? {
                0 => Families::Mapped,
                _ => Families::Apart,
            };
            if entries.is_instance_of::<PyString>() {
                return Err(PyTypeError::new_err(
                    "entries is an iterable of str, not one str",
                ));
            }
            let mut all: Vec<String> = Vec::new();
            for entry in entries.try_iter()? {
                all.push(entry?.extract()?);
            }
            detached(py, || RustSet::with_families(&all, families))
                .map(|inner| Self { inner })
                .map_err(|e| set_error(&e))
        })
    }

    /// Whether any entry holds `ip`, a `str` or an `ipaddress` address.
    fn contains(&self, ip: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| Ok(self.inner.contains(address(ip)?)))
    }

    fn __contains__(&self, ip: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.contains(ip)
    }

    fn __repr__(&self) -> &'static str {
        "IpSet(...)"
    }
}

/// The exception for a set that didn't build: its message and the entry's place.
fn set_error(error: &RustSetError) -> PyErr {
    let index = match *error {
        RustSetError::Entry { index, .. } | RustSetError::MappedPrefix { index } => Some(index),
        _ => None,
    };
    classed(IpSetError::new_err((error.to_string(), index)), error)
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<IpNetwork>() <= 16);
const _: () = assert!(std::mem::align_of::<IpSet>() <= 16);
