// Project:   grippo
// File:      crates/grippo/src/sub/mod.rs
// Purpose:   The modules grippo is built from, each behind the features that need it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

// I'd love these as nested crates but cargo can't publish them yet (rust-lang/rfcs#3452).
// When it can I'll split them back out.

//! The modules grippo is built from. The crate root re-exports the public
//! surface, and a path only this tree holds can change in any release.

pub mod core;
#[cfg(feature = "expr")]
pub mod expr;
#[cfg(any(feature = "field", feature = "format-cri", feature = "format-syslog"))]
pub mod field;
#[cfg(feature = "parse")]
pub mod formats;
#[cfg(feature = "parse")]
pub mod framing;
#[cfg(feature = "grok")]
pub mod grok;
#[cfg(feature = "grok")]
pub mod grok_patterns;
#[cfg(any(
    feature = "format-ndjson",
    feature = "framing",
    feature = "json",
    feature = "record"
))]
pub mod json;
#[cfg(any(
    feature = "field",
    feature = "json",
    feature = "record",
    feature = "strmatch",
    feature = "xml"
))]
pub mod kernel;
#[cfg(feature = "parse")]
pub mod parser;
#[cfg(feature = "parse")]
pub mod plan;
#[cfg(feature = "record")]
pub mod record;
#[cfg(feature = "parse")]
pub mod registry;
#[cfg(feature = "scrub")]
pub mod scrub;
#[cfg(feature = "strmatch")]
pub mod signature;
#[cfg(feature = "strmatch")]
pub mod strmatch;
#[cfg(any(
    feature = "charset",
    feature = "convert",
    feature = "domain",
    feature = "html",
    feature = "uri",
    feature = "windows"
))]
pub mod text;
#[cfg(any(feature = "time", feature = "expr-cel"))]
pub(crate) mod tzdb;
#[cfg(feature = "ua")]
pub mod ua;
#[cfg(feature = "xml")]
pub mod xml;
