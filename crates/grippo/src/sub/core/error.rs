// Project:   grippo
// File:      crates/grippo/src/sub/core/error.rs
// Purpose:   One classification every grippo error, miss and refusal reports
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`ErrorClass`] and [`Classify`]: a consumer matches one enum, whichever
//! grippo type the failure came from, and uses [`ErrorClass::as_str`] as its
//! dead-letter reason or metric label.

/// What kind of failure an error is.
///
/// The class describes what the operation that failed was asked to do, which
/// is not always what was wrong with the data. A `Miss::WrongParentType`
/// is [`Self::Type`] to a record read, where a step met a value of the wrong
/// type, and missing to a cel expression, which sees no key there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorClass {
    /// The input or the config text doesn't parse as what it claims to be.
    Malformed,
    /// Something named isn't there: a field, a key, a parser, a rule.
    Missing,
    /// A size, depth, count or budget bound was reached.
    Limit,
    /// A value is of a type the operation doesn't take.
    Type,
    /// A value is of the right type and out of its range.
    Range,
    /// The input is well formed and grippo declines it: a form outside what
    /// it runs, a feature this build left out, or a policy that says no.
    Refused,
    /// The operation isn't valid in the state it was called in, such as a
    /// chunk pushed after the last one.
    State,
    /// The failure came from upstream of grippo, such as a SOAP fault the
    /// document carries.
    External,
}

impl ErrorClass {
    /// Every class, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::Malformed,
        Self::Missing,
        Self::Limit,
        Self::Type,
        Self::Range,
        Self::Refused,
        Self::State,
        Self::External,
    ];

    /// The class as a lower-case word, stable across releases: a dead-letter
    /// reason or a metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Missing => "missing",
            Self::Limit => "limit",
            Self::Type => "type",
            Self::Range => "range",
            Self::Refused => "refused",
            Self::State => "state",
            Self::External => "external",
        }
    }
}

impl std::fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failure that reports its [`ErrorClass`].
pub trait Classify {
    /// The class of this failure.
    fn class(&self) -> ErrorClass;
}

impl Classify for crate::sub::core::Miss {
    /// [`ErrorClass::Type`] for a step into a value that isn't an object.
    fn class(&self) -> ErrorClass {
        match self {
            Self::MissingRoot | Self::MissingField => ErrorClass::Missing,
            Self::WrongParentType => ErrorClass::Type,
            Self::Malformed => ErrorClass::Malformed,
            Self::Refused => ErrorClass::Refused,
        }
    }
}

impl Classify for crate::sub::core::path::PathError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Empty | Self::Syntax { .. } => ErrorClass::Malformed,
            Self::TooManyParts { .. } => ErrorClass::Limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Classify, ErrorClass};
    use crate::sub::core::Miss;
    use crate::sub::core::path::PathError;

    #[test]
    fn every_class_has_its_own_word() {
        let words: Vec<&str> = ErrorClass::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            words,
            [
                "malformed",
                "missing",
                "limit",
                "type",
                "range",
                "refused",
                "state",
                "external"
            ]
        );
        assert_eq!(ErrorClass::Limit.to_string(), "limit");
    }

    #[test]
    fn each_core_failure_has_its_class() {
        let rows: [(&dyn Classify, ErrorClass); 8] = [
            (&Miss::MissingRoot, ErrorClass::Missing),
            (&Miss::MissingField, ErrorClass::Missing),
            (&Miss::WrongParentType, ErrorClass::Type),
            (&Miss::Malformed, ErrorClass::Malformed),
            (&Miss::Refused, ErrorClass::Refused),
            (&PathError::Empty, ErrorClass::Malformed),
            (
                &PathError::Syntax {
                    offset: 0,
                    reason: "x",
                },
                ErrorClass::Malformed,
            ),
            (&PathError::TooManyParts { parts: 99 }, ErrorClass::Limit),
        ];
        for (failure, class) in rows {
            assert_eq!(failure.class(), class);
        }
    }
}
