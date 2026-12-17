// Project:   grippo
// File:      crates/grippo/src/parse/mod.rs
// Purpose:   The Parser trait, its output contract and parser lookup
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One [`Parser`] trait for every format, and a driver that runs a chain of
//! them: `syslog > cef > field("msg"):xml`.
//!
//! A parser reads bytes and writes fields into a caller-owned [`FieldSink`]
//! as borrowed spans. It returns [`Parsed::Body`] when it read an envelope
//! and the rest is another parser's input, so syslog hands its message to a
//! CEF parser without a copy.

#![forbid(unsafe_code)]

#[cfg(feature = "parse-both-paths")]
pub use crate::sub::plan::plan::both_paths;

pub use crate::sub::core::Tier;
pub use crate::sub::parser::parse::{
    DECODE_MAX_BYTES, Decoded, EditSink, FieldBuffers, FieldEdits, FieldSink, FieldValue, Fields,
    Hint, ParseError, Parsed, Parser, ParserCounts, Parsers, PrefixStack, Resolve, ResolveError,
    Scope, SinkMark, valid_parser_name,
};
#[cfg(test)]
#[allow(
    unused_imports,
    reason = "its test sits behind the stock parser features"
)]
pub(crate) use crate::sub::plan::plan::gate_pays;
pub use crate::sub::plan::plan::{
    Batch, Chain, ChainError, FallbackConfig, FormatChoice, HopConfig, ParseConfig, ParseOutcome,
    ParsePlan, ParseStatus, PlanError, ScanScratch, Settings, Trace, TraceEvent, TraceFailure,
    TraceInput, TraceStep,
};
