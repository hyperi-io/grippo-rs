// Project:   grippo
// File:      crates/grippo/src/sub/framing/mod.rs
// Purpose:   Module root of the framing: one input to many records and back
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One input to many records, and records back into a stream: the framing
//! config and the [`FramingPlan`] built from it, the scanner and writer
//! that do no I/O, and helpers over `BufRead`, `Write` and tokio.

#![forbid(unsafe_code)]

use crate::sub::strmatch::strmatch;

mod classify;
#[doc(hidden)]
pub mod frame;
#[cfg(feature = "framing")]
pub mod io;

#[cfg(feature = "framing")]
pub use frame::{
    CarriageReturns, ContainerConfig, ContainerFormat, JsonPointer, JsonPointerConfig,
    PointerError, StreamConfig, StreamEncoding, StreamSplit,
};
pub use frame::{
    Frame, FrameContext, FrameError, FrameState, FramingConfig, FramingConfigError, FramingPlan,
    MultiLineConfig, Shared,
};

#[cfg(test)]
#[allow(unused_imports, reason = "a feature set whose tests read none of it")]
use grippo_testkit as shared_tests;
