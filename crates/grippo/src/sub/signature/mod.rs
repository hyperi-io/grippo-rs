// Project:   grippo
// File:      crates/grippo/src/sub/signature/mod.rs
// Purpose:   Module root of the literal signatures
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Literal signatures: which of many patterns or parsers can match a
//! haystack, read with memchr and aho-corasick and no regex engine.

#![forbid(unsafe_code)]

use crate::sub::core::cost;

mod classify;
pub mod signature;
