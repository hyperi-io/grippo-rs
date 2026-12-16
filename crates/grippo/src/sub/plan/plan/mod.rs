// Project:   grippo
// File:      crates/grippo/src/sub/plan/plan/mod.rs
// Purpose:   The plan driver that runs a chain of parsers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A driver that runs a chain of parsers, `syslog > cef > field("msg"):xml`,
//! from a config or a chain string, with framing, detection and tracing.

mod capture;
mod chain;
mod config;
mod driver;
mod trace;

#[cfg(feature = "parse-both-paths")]
pub mod both_paths;

pub use chain::ChainError;
pub use config::{Chain, FallbackConfig, FormatChoice, HopConfig, ParseConfig, Settings};
#[doc(hidden)]
pub use driver::gate_pays;
pub use driver::{Batch, ParseOutcome, ParsePlan, ParseStatus, PlanError, ScanScratch};
pub use trace::{Trace, TraceEvent, TraceFailure, TraceInput, TraceStep};

#[cfg(test)]
mod tests;
