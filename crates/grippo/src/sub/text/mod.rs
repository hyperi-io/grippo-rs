// Project:   grippo
// File:      crates/grippo/src/sub/text/mod.rs
// Purpose:   Module root of the text primitives
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Text primitives that need no other grippo module, one feature each:
//! charsets, conversions, HTML text, URIs, domains and Windows command lines.

#![forbid(unsafe_code)]

#[cfg(feature = "charset")]
pub mod charset;
mod classify;
#[cfg(feature = "convert")]
pub mod convert;
#[cfg(feature = "domain")]
pub mod domain;
#[cfg(feature = "html")]
pub mod html;
#[cfg(feature = "uri")]
pub mod uri;
#[cfg(feature = "windows")]
pub mod windows;

#[cfg(test)]
#[allow(unused_imports, reason = "a feature set whose tests read none of it")]
use grippo_testkit as shared_tests;
