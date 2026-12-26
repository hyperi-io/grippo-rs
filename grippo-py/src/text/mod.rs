// Project:   grippo
// File:      grippo-py/src/text/mod.rs
// Purpose:   The text modules: conversions, domains, HTML, URIs, Windows command lines, user agents, IP sets and log-line escapes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One file for each text module of grippo. Each is registered flat on
//! `grippo._grippo` under a prefixed name, and `grippo.<module>` re-exports it
//! under the module's own name.

mod convert;
mod domain;
mod html;
mod ip;
mod line;
mod ua;
mod uri;
mod windows;

use pyo3::types::PyModule;
use pyo3::{Bound, PyResult};

pyo3::import_exception!(grippo._text_types, ConvertError);
pyo3::import_exception!(grippo._text_types, IpNetworkError);
pyo3::import_exception!(grippo._text_types, IpSetError);
pyo3::import_exception!(grippo._text_types, PercentError);
pyo3::import_exception!(grippo._text_types, UaError);

/// Add every text module to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    convert::register(m)?;
    domain::register(m)?;
    html::register(m)?;
    ip::register(m)?;
    line::register(m)?;
    ua::register(m)?;
    uri::register(m)?;
    windows::register(m)
}
