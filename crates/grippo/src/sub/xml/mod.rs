// Project:   grippo
// File:      crates/grippo/src/sub/xml/mod.rs
// Purpose:   Module root of the XML records and paths
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! XML documents to JSON records, and many element paths read in one
//! pass.

#![forbid(unsafe_code)]

use crate::sub::core::path;
use crate::sub::text::charset;

mod classify;
pub mod xml;
