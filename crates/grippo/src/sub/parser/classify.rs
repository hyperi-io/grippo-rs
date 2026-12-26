// Project:   grippo
// File:      crates/grippo/src/sub/parser/classify.rs
// Purpose:   The error class of each parse and lookup failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::parser::parse::{FrameError, ParseError, ResolveError};

impl Classify for ParseError {
    /// The class its parser gave [`ParseError::Other`].
    fn class(&self) -> ErrorClass {
        match self {
            Self::Malformed { .. } | Self::Incomplete { .. } => ErrorClass::Malformed,
            Self::Limit { .. } => ErrorClass::Limit,
            Self::Frame(e) => e.class(),
            Self::Other { class, .. } => *class,
        }
    }
}

impl Classify for FrameError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Malformed { .. } | Self::Truncated { .. } => ErrorClass::Malformed,
            Self::TooLong { .. } | Self::TooMany { .. } | Self::TooManyGroups { .. } => {
                ErrorClass::Limit
            }
        }
    }
}

impl Classify for ResolveError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Unknown(_) | Self::NotRegistered(_) => ErrorClass::Missing,
            Self::FeatureOff { .. } | Self::Undetectable(_) => ErrorClass::Refused,
            Self::BadName(_) | Self::DottedInstance(_) | Self::Settings { .. } => {
                ErrorClass::Malformed
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fmt;

    use crate::sub::core::{Classify, ErrorClass};

    use crate::sub::parser::parse::{FrameError, ParseError, ResolveError};

    /// A parser's own error with a cause of its own below it.
    #[derive(Debug)]
    struct Own(std::io::Error);

    impl fmt::Display for Own {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("own")
        }
    }

    impl Error for Own {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn each_parse_failure_has_its_class() {
        let rows = [
            (
                ParseError::Malformed {
                    offset: 0,
                    reason: "x",
                },
                ErrorClass::Malformed,
            ),
            (ParseError::Incomplete { len: 3 }, ErrorClass::Malformed),
            (ParseError::Limit { what: "x" }, ErrorClass::Limit),
            (
                ParseError::Frame(FrameError::Truncated { len: 3 }),
                ErrorClass::Malformed,
            ),
            (
                ParseError::Frame(FrameError::TooLong { len: 9, max: 8 }),
                ErrorClass::Limit,
            ),
            (
                ParseError::Frame(FrameError::TooMany { max: 8 }),
                ErrorClass::Limit,
            ),
            (
                ParseError::Frame(FrameError::TooManyGroups { max: 8 }),
                ErrorClass::Limit,
            ),
            (
                ParseError::Frame(FrameError::Malformed {
                    offset: 0,
                    reason: "x",
                }),
                ErrorClass::Malformed,
            ),
            (
                ParseError::Other {
                    class: ErrorClass::State,
                    source: Box::new(Own(std::io::Error::other("below"))),
                },
                ErrorClass::State,
            ),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
        let lookups = [
            (ResolveError::Unknown("x".into()), ErrorClass::Missing),
            (ResolveError::NotRegistered("x".into()), ErrorClass::Missing),
            (
                ResolveError::FeatureOff {
                    name: "x".into(),
                    feature: "format-x",
                },
                ErrorClass::Refused,
            ),
            (ResolveError::Undetectable("x".into()), ErrorClass::Refused),
            (ResolveError::BadName("X".into()), ErrorClass::Malformed),
            (
                ResolveError::DottedInstance("x:a.b".into()),
                ErrorClass::Malformed,
            ),
            (
                ResolveError::Settings {
                    name: "x".into(),
                    reason: "y".into(),
                },
                ErrorClass::Malformed,
            ),
        ];
        for (error, class) in lookups {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    /// `Other`'s source is the parser's own error, not the error below it.
    #[test]
    fn other_gives_the_parsers_own_error_as_its_source() {
        let error = ParseError::Other {
            class: ErrorClass::External,
            source: Box::new(Own(std::io::Error::other("below"))),
        };
        assert_eq!(error.to_string(), "own");
        let source = error.source().expect("the parser's error");
        assert!(source.is::<Own>(), "{source}");
        let below = source.source().expect("the cause below it");
        assert_eq!(below.to_string(), "below");
    }
}
