// Project:   grippo
// File:      crates/grippo/src/sub/plan/plan/trace.rs
// Purpose:   What each hop did with one record, for a caller working out why
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::parser::parse::{FrameError, ParseError};

/// Where a step's input came from.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceInput {
    /// The record.
    Record,
    /// The body its parent handed on.
    Body,
    /// A value its parent wrote, by the name the parent's parser gave it.
    Field(String),
}

/// A parser error, without its payload.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceFailure {
    /// [`ParseError::Malformed`].
    Malformed {
        /// Byte offset into the parser's input.
        offset: usize,
        /// What is wrong there.
        reason: &'static str,
    },
    /// [`ParseError::Incomplete`].
    Incomplete {
        /// The input's length.
        len: usize,
    },
    /// [`ParseError::Limit`].
    Limit {
        /// Which bound.
        what: &'static str,
    },
    /// Any other error, with the class its parser gave it.
    Other {
        /// What kind of failure it is.
        class: ErrorClass,
    },
}

/// What one step came to.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceEvent {
    /// The parser took the input.
    Parsed,
    /// The hop's fallback parser took the input.
    FallbackParsed,
    /// The parser returned an error and its fields were dropped.
    Error(TraceFailure),
    /// The hop had to parse its input, nothing did, and it was left raw.
    Unparsed,
    /// The hop had to parse its input, nothing did, and the record was rejected.
    Rejected,
    /// The hop reads a body and its parent handed none on.
    NoBody,
    /// The hop reads a field its parent didn't write.
    NoField,
    /// A bound stopped the work here.
    Truncated,
    /// `auto*` stopped at `max_depth` with this input still detectable.
    DepthLimit,
    /// Body detection ran out of its calls or bytes, and what it read was
    /// dropped. The record's status is unchanged.
    DetectionDropped,
}

/// One entry of a [`Trace`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceStep {
    /// The hop, counted from 0.
    pub hop: usize,
    /// The step whose parser produced this input: an index into the trace.
    pub parent: Option<usize>,
    /// Where the input came from.
    pub input: TraceInput,
    /// The parser, for a step that ran one.
    pub parser: Option<String>,
    /// What it came to.
    pub event: TraceEvent,
    /// Whether fields this step wrote are in the sink: `true` for a parser
    /// that took its input, until a reject drops the record.
    pub kept: bool,
}

/// What each hop did with one record, for working out why a chain parsed the
/// way it did.
///
/// Steps are in the order they ran: a parser's body, then its values in
/// write order. A parser that returned `NoMatch` leaves no step. Tracing
/// allocates, and [`super::ParsePlan::parse`] doesn't.
#[derive(Debug, Clone, Default)]
pub struct Trace {
    pub(super) steps: Vec<TraceStep>,
}

impl Trace {
    /// An empty trace.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The steps of the last record traced.
    #[must_use]
    pub fn steps(&self) -> &[TraceStep] {
        &self.steps
    }
}

impl Classify for TraceFailure {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Malformed { .. } | Self::Incomplete { .. } => ErrorClass::Malformed,
            Self::Limit { .. } => ErrorClass::Limit,
            Self::Other { class } => *class,
        }
    }
}

impl TraceFailure {
    pub(super) fn of(error: &ParseError) -> Self {
        match error {
            ParseError::Malformed { offset, reason }
            | ParseError::Frame(FrameError::Malformed { offset, reason }) => Self::Malformed {
                offset: *offset,
                reason,
            },
            ParseError::Incomplete { len } => Self::Incomplete { len: *len },
            ParseError::Limit { what } => Self::Limit { what },
            ParseError::Frame(FrameError::TooLong { .. }) => Self::Limit {
                what: "framing.max_bytes",
            },
            ParseError::Other { class, .. } => Self::Other { class: *class },
            // `ParseError` and `FrameError` are `non_exhaustive`, so a variant
            // added there traces as `Other` with its class until it has a row
            // here and in `each_parse_error_traces_as_its_kind`.
            error => Self::Other {
                class: error.class(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::ErrorClass;
    use crate::sub::parser::parse::{FrameError, ParseError};

    use super::TraceFailure;

    /// One row for each `ParseError` and `FrameError` variant.
    #[test]
    fn each_parse_error_traces_as_its_kind() {
        let rows = [
            (
                ParseError::Malformed {
                    offset: 4,
                    reason: "r",
                },
                TraceFailure::Malformed {
                    offset: 4,
                    reason: "r",
                },
            ),
            (
                ParseError::Incomplete { len: 9 },
                TraceFailure::Incomplete { len: 9 },
            ),
            (
                ParseError::Limit { what: "w" },
                TraceFailure::Limit { what: "w" },
            ),
            (
                ParseError::Frame(FrameError::Malformed {
                    offset: 2,
                    reason: "f",
                }),
                TraceFailure::Malformed {
                    offset: 2,
                    reason: "f",
                },
            ),
            (
                ParseError::Frame(FrameError::TooLong { len: 9, max: 8 }),
                TraceFailure::Limit {
                    what: "framing.max_bytes",
                },
            ),
            (
                ParseError::Other {
                    class: ErrorClass::State,
                    source: Box::new(std::io::Error::other("x")),
                },
                TraceFailure::Other {
                    class: ErrorClass::State,
                },
            ),
        ];
        for (error, want) in rows {
            assert_eq!(TraceFailure::of(&error), want, "{error}");
        }
    }
}
