// Project:   grippo
// File:      crates/grippo/src/up_tests.rs
// Purpose:   Tests of a lower crate that read a higher one, run against the umbrella
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A crate's own tests can't name a crate above it without a dev-dependency
//! cycle, so a test that crosses upward lives here and reads every crate
//! through the umbrella's paths.

#[cfg(all(
    feature = "format-syslog",
    feature = "format-kv",
    feature = "format-cef",
    feature = "format-leef"
))]
mod config_build;
#[cfg(target_arch = "x86_64")]
mod cost;
#[cfg(all(feature = "decode-text", feature = "decode-base64", feature = "scrub"))]
mod decode_scrub;
#[cfg(all(
    feature = "format-syslog",
    feature = "format-cef",
    feature = "format-ndjson",
    feature = "format-kv"
))]
mod detect_body;
#[cfg(feature = "parse")]
mod feature_names;
#[cfg(feature = "framing")]
mod framer;
#[cfg(feature = "grok")]
mod grok;
#[cfg(all(feature = "format-ndjson", feature = "format-yaml"))]
mod native_numbers;
#[cfg(all(feature = "convert", feature = "parse", feature = "record"))]
mod number_table;
#[cfg(feature = "format-otlp")]
mod otlp;
#[cfg(all(feature = "record", feature = "format-ndjson"))]
mod record;
#[cfg(all(feature = "record", feature = "parse"))]
mod record_nested;
#[cfg(all(
    feature = "record",
    feature = "xml",
    any(feature = "expr", feature = "scrub")
))]
mod record_xml;
#[cfg(all(
    feature = "record",
    feature = "format-ndjson",
    feature = "format-yaml",
    feature = "format-msgpack",
    feature = "format-toml"
))]
mod shapes;
#[cfg(all(feature = "windows", any(feature = "scrub", feature = "expr")))]
mod windows;
#[cfg(feature = "scrub")]
mod wire;
