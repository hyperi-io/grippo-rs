// Project:   grippo
// File:      crates/grippo/src/sub/formats/mod.rs
// Purpose:   Module root of the stock format parsers and decoders
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The stock format parsers and decoders, one feature each.

#![forbid(unsafe_code)]

mod classify;
#[cfg(any(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
pub mod decode;
pub mod format;
