// Project:   grippo
// File:      crates/grippo/src/sub/record/mod.rs
// Purpose:   Module root of the records read by field path
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record read by field path: raw JSON, a raw line, parser fields, raw
//! XML and layers.

#![forbid(unsafe_code)]

use crate::sub::core::{number, path};
#[allow(
    unused_imports,
    reason = "the record reads the json module at its old path"
)]
use crate::sub::json::json;
#[cfg(feature = "parse")]
use crate::sub::parser::parse;
#[cfg(feature = "xml")]
use crate::sub::xml::xml;

#[cfg(feature = "parse")]
mod classify;
pub mod record;
