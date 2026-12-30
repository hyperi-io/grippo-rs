// Project:   grippo
// File:      crates/grippo/src/sub/grok/mod.rs
// Purpose:   Module root of grok and compose
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Grok patterns lowered to native steps, the stock pattern library, and
//! typed primitives composed into a parser.

#![forbid(unsafe_code)]

#[allow(
    unused_imports,
    reason = "grok reads the lower modules at their old paths"
)]
use crate::sub::core::{Dialect, cost, number, path, tier};
use crate::sub::field::field;
#[cfg(feature = "time")]
use crate::sub::field::time;
use crate::sub::kernel::kernel;
use crate::sub::parser::parse;
use crate::sub::strmatch::strmatch;

mod classify;
pub mod compose;
pub mod grok;
pub mod grok_crate;

/// What the code `grok!` writes names, under one path the crate root re-exports.
#[doc(hidden)]
pub mod __private {
    pub use crate::sub::field::field::{FIELDS, Scan};
    pub use crate::sub::grok::grok::spec::{
        Class, Compiled, Op, Steps, UNSET, Walk, find, memchr, memmem, ops, pair, pay_read, scan,
        settle,
    };
    #[cfg(feature = "grok-meter")]
    pub use crate::sub::grok::grok::spec::{meter_matched, meter_read, meter_reset};
}

#[cfg(test)]
use grippo_testkit as shared_tests;
