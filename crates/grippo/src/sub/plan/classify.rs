// Project:   grippo
// File:      crates/grippo/src/sub/plan/classify.rs
// Purpose:   The error class of each plan failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::plan::plan::{ChainError, PlanError};

impl Classify for ChainError {
    fn class(&self) -> ErrorClass {
        ErrorClass::Malformed
    }
}

impl Classify for PlanError {
    /// [`ErrorClass::Missing`] for settings or candidates nothing uses,
    /// [`ErrorClass::Refused`] for a candidate `auto` can't detect, and
    /// [`ErrorClass::Range`] for a limit set to 0, a framing bound included.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Chain(e) => e.class(),
            Self::Resolve(e) => e.class(),
            Self::Signature(e) => e.class(),
            Self::Framing(e) => e.class(),
            Self::StraySettings { .. } | Self::StrayCandidates => ErrorClass::Missing,
            Self::ZeroLimit { .. } | Self::OverLimit { .. } => ErrorClass::Range,
            Self::TooManyHops { .. } => ErrorClass::Limit,
            Self::Undetectable { .. } => ErrorClass::Refused,
            Self::EmptyChain
            | Self::EmptyList { .. }
            | Self::FirstSelector
            | Self::FieldAndEach { .. }
            | Self::FieldsAndSelector { .. }
            | Self::EachFallback { .. }
            | Self::NoBody { .. }
            | Self::NoFields { .. }
            | Self::AfterAutoStar { .. } => ErrorClass::Malformed,
        }
    }
}

#[cfg(feature = "parse-both-paths")]
impl Classify for crate::sub::plan::plan::both_paths::CheckError {
    /// `regex_error_class` for the engine's error.
    fn class(&self) -> ErrorClass {
        std::error::Error::source(self).map_or(ErrorClass::Malformed, |source| {
            crate::sub::strmatch::regex_error_class(source)
        })
    }
}

#[cfg(feature = "parse-both-paths")]
impl Classify for crate::sub::plan::plan::both_paths::DisagreementError {
    /// The parser's fields aren't the regex's: its output is malformed.
    fn class(&self) -> ErrorClass {
        ErrorClass::Malformed
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};
    use crate::sub::framing::frame::FramingConfigError;
    use crate::sub::parser::parse::ResolveError;
    use crate::sub::signature::signature::SignatureError;

    use crate::sub::plan::plan::{ChainError, PlanError, TraceFailure};

    #[test]
    fn each_plan_failure_has_its_class() {
        let chain = || ChainError {
            offset: 0,
            reason: "x",
        };
        let rows: Vec<(PlanError, ErrorClass)> = vec![
            (PlanError::Chain(chain()), ErrorClass::Malformed),
            (
                PlanError::Resolve(ResolveError::Unknown("x".into())),
                ErrorClass::Missing,
            ),
            (
                PlanError::Signature(SignatureError::EmptyLiteral),
                ErrorClass::Malformed,
            ),
            (
                PlanError::Framing(FramingConfigError::Start(
                    crate::sub::strmatch::strmatch::BuildError::Empty,
                )),
                ErrorClass::Malformed,
            ),
            (
                PlanError::Framing(FramingConfigError::ZeroLimit { key: "x" }),
                ErrorClass::Range,
            ),
            (
                PlanError::StraySettings { key: "x".into() },
                ErrorClass::Missing,
            ),
            (
                PlanError::Undetectable { name: "x".into() },
                ErrorClass::Refused,
            ),
            (PlanError::StrayCandidates, ErrorClass::Missing),
            (PlanError::EmptyChain, ErrorClass::Malformed),
            (PlanError::EmptyList { hop: 0 }, ErrorClass::Malformed),
            (PlanError::ZeroLimit { key: "x" }, ErrorClass::Range),
            (PlanError::OverLimit { key: "x", max: 1 }, ErrorClass::Range),
            (PlanError::NoBody { hop: 1 }, ErrorClass::Malformed),
            (PlanError::NoFields { hop: 1 }, ErrorClass::Malformed),
            (PlanError::FirstSelector, ErrorClass::Malformed),
            (PlanError::FieldAndEach { hop: 1 }, ErrorClass::Malformed),
            (
                PlanError::FieldsAndSelector { hop: 1 },
                ErrorClass::Malformed,
            ),
            (PlanError::EachFallback { hop: 1 }, ErrorClass::Malformed),
            (PlanError::AfterAutoStar { hop: 1 }, ErrorClass::Malformed),
            (
                PlanError::TooManyHops { hops: 9, max: 8 },
                ErrorClass::Limit,
            ),
        ];
        for (error, class) in &rows {
            assert_eq!(error.class(), *class, "{error}");
        }
        assert_eq!(chain().class(), ErrorClass::Malformed);
        let traced = [
            (
                TraceFailure::Malformed {
                    offset: 0,
                    reason: "x",
                },
                ErrorClass::Malformed,
            ),
            (TraceFailure::Incomplete { len: 3 }, ErrorClass::Malformed),
            (TraceFailure::Limit { what: "x" }, ErrorClass::Limit),
            (
                TraceFailure::Other {
                    class: ErrorClass::External,
                },
                ErrorClass::External,
            ),
        ];
        for (failure, class) in traced {
            assert_eq!(failure.class(), class);
        }
    }
}
