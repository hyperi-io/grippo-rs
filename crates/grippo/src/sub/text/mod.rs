// Project:   grippo
// File:      crates/grippo/src/sub/text/mod.rs
// Purpose:   Module root of the text primitives
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Text primitives that need no other grippo module: charsets, conversions, HTML text, URIs,
//! domains and Windows command lines, one feature each, and the log-line escape, white space,
//! code names and
//! `${NAME}` references, which need none.

#![forbid(unsafe_code)]

#[cfg(feature = "charset")]
pub mod charset;
#[cfg(any(
    feature = "charset",
    feature = "convert",
    feature = "domain",
    feature = "html",
    feature = "uri",
    feature = "windows"
))]
mod classify;
#[cfg(feature = "convert")]
pub mod convert;
#[cfg(feature = "domain")]
pub mod domain;
#[cfg(any(feature = "html", feature = "scrub"))]
pub mod html;
pub mod line;
pub mod names;
pub mod space;
#[cfg(any(feature = "scrub", feature = "uri"))]
pub mod uri;
pub mod vars;
#[cfg(feature = "windows")]
pub mod windows;

#[cfg(test)]
#[allow(unused_imports, reason = "a feature set whose tests read none of it")]
use grippo_testkit as shared_tests;
