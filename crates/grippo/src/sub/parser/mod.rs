// Project:   grippo
// File:      crates/grippo/src/sub/parser/mod.rs
// Purpose:   Module root of the parser protocol
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The protocol a grippo parser keeps, with no engine: the `Parser`
//! trait, the field sink it writes into, its results and errors, and
//! parser lookup.

#![forbid(unsafe_code)]

use crate::sub::core::{number, path};

mod classify;
pub mod parse;
