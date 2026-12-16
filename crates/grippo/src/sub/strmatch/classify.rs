// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/classify.rs
// Purpose:   The error class of each matcher build and replace failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::error::Error;

use crate::sub::core::{Classify, ErrorClass};
use regex_automata::meta;

use crate::sub::strmatch::strmatch::{BacktrackLimitError, BuildError, ReplaceError};

impl Classify for BuildError {
    /// `regex_error_class` for an engine's error, [`ErrorClass::Limit`]
    /// for an automaton over its capacity, and [`ErrorClass::Refused`] for a
    /// dialect or a tier the builder won't take.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Syntax { source, .. } | Self::Compile { source, .. } => {
                regex_error_class(source.as_ref())
            }
            Self::Empty | Self::Groups { .. } => ErrorClass::Malformed,
            #[cfg(feature = "glob")]
            Self::Glob { source, .. } => regex_error_class(source.as_ref()),
            #[cfg(feature = "glob")]
            Self::GlobSyntax { .. } => ErrorClass::Malformed,
            Self::Automaton { .. } => ErrorClass::Limit,
            Self::Dialect { .. } | Self::TierTooLow { .. } => ErrorClass::Refused,
        }
    }
}

/// [`ErrorClass::Limit`] for a regex engine's error that reports a size or
/// nesting limit, anywhere in its source chain, else
/// [`ErrorClass::Malformed`].
#[doc(hidden)]
#[must_use]
pub fn regex_error_class(error: &(dyn Error + 'static)) -> ErrorClass {
    let mut at = Some(error);
    while let Some(e) = at {
        if over_limit(e) {
            return ErrorClass::Limit;
        }
        at = e.source();
    }
    ErrorClass::Malformed
}

/// `error` itself reports a limit.
fn over_limit(error: &(dyn Error + 'static)) -> bool {
    if let Some(e) = error.downcast_ref::<meta::BuildError>() {
        return e.size_limit().is_some() || e.syntax_error().is_some_and(nested_too_deep);
    }
    if let Some(e) = error.downcast_ref::<regex_automata::nfa::thompson::BuildError>() {
        return e.size_limit().is_some();
    }
    if let Some(e) = error.downcast_ref::<regex_syntax::Error>() {
        return nested_too_deep(e);
    }
    #[cfg(feature = "glob")]
    if let Some(e) = error.downcast_ref::<globset::Error>() {
        return matches!(e.kind(), globset::ErrorKind::TooManyNestedAlternates);
    }
    false
}

fn nested_too_deep(error: &regex_syntax::Error) -> bool {
    matches!(
        error,
        regex_syntax::Error::Parse(e)
            if matches!(e.kind(), regex_syntax::ast::ErrorKind::NestLimitExceeded(_))
    )
}

impl Classify for BacktrackLimitError {
    /// [`ErrorClass::Limit`]: the search ran past its step budget.
    fn class(&self) -> ErrorClass {
        ErrorClass::Limit
    }
}

impl Classify for ReplaceError {
    /// [`ErrorClass::Missing`] for a reference to a group the pattern
    /// doesn't have.
    fn class(&self) -> ErrorClass {
        match self {
            Self::NoGroup { .. }
            | Self::NoGroupNamed { .. }
            | Self::GroupRef { .. }
            | Self::UnknownName { .. } => ErrorClass::Missing,
            Self::MissingGroup { .. }
            | Self::IllegalReference { .. }
            | Self::BadName { .. }
            | Self::TrailingBackslash { .. }
            | Self::BadReference { .. }
            | Self::BadEscape { .. } => ErrorClass::Malformed,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass, Tier};

    use crate::sub::strmatch::strmatch::{BuildError, ReplaceError};

    fn source() -> Box<dyn std::error::Error + Send + Sync> {
        "x".into()
    }

    #[test]
    #[cfg_attr(
        not(feature = "glob"),
        allow(unused_mut, reason = "the glob rows need the glob feature")
    )]
    fn each_build_failure_has_its_class() {
        let pattern = || "a".to_owned();
        let mut rows = vec![
            (BuildError::Empty, ErrorClass::Malformed),
            (
                BuildError::Automaton {
                    source: source(),
                    hint: "",
                },
                ErrorClass::Limit,
            ),
            (
                BuildError::Dialect {
                    pattern: pattern(),
                    hint: "",
                },
                ErrorClass::Refused,
            ),
            (
                BuildError::Groups {
                    pattern: pattern(),
                    source: source(),
                    hint: "",
                },
                ErrorClass::Malformed,
            ),
            (
                BuildError::TierTooLow {
                    pattern: pattern(),
                    wanted: Tier::Literal,
                    got: Tier::Regex,
                    reason: "",
                    hint: "",
                },
                ErrorClass::Refused,
            ),
        ];
        #[cfg(feature = "glob")]
        rows.extend([(
            BuildError::GlobSyntax {
                pattern: pattern(),
                offset: 0,
                hint: "",
            },
            ErrorClass::Malformed,
        )]);
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    /// A pattern over the engine's size or nesting limit is a limit, and one
    /// that doesn't parse is malformed, with the engine's error below each.
    #[test]
    fn a_regex_build_failure_is_malformed_or_over_a_limit() {
        use std::error::Error;

        use crate::sub::strmatch::strmatch::StrMatcher;

        let nested = format!("{}a{}", "(".repeat(300), ")".repeat(300));
        for (pattern, class) in [
            ("(", ErrorClass::Malformed),
            ("a{2,1}", ErrorClass::Malformed),
            (r"\w{5000}", ErrorClass::Limit),
            (nested.as_str(), ErrorClass::Limit),
        ] {
            let error = StrMatcher::new(pattern).expect_err(pattern);
            assert!(
                matches!(
                    error,
                    BuildError::Syntax { .. } | BuildError::Compile { .. }
                ),
                "{error:?}"
            );
            assert_eq!(error.class(), class, "{pattern}: {error}");
            let source = error.source().expect("the engine's error");
            assert!(
                source.is::<regex_syntax::Error>()
                    || source.is::<regex_automata::meta::BuildError>(),
                "{source}"
            );
        }
        #[cfg(feature = "glob")]
        {
            let deep = format!("{}a{}", "{".repeat(101), "}".repeat(101));
            for (glob, class) in [
                ("[a", ErrorClass::Malformed),
                (deep.as_str(), ErrorClass::Limit),
            ] {
                let error = crate::sub::strmatch::strmatch::GlobMatcher::new(glob).expect_err(glob);
                assert!(matches!(error, BuildError::Glob { .. }), "{error:?}");
                assert_eq!(error.class(), class, "{glob}: {error}");
                let source = error.source().expect("globset's error");
                assert!(source.is::<globset::Error>(), "{source}");
            }
        }
    }

    #[test]
    fn each_replace_failure_has_its_class() {
        let name = || "n".to_owned();
        let rows = [
            (
                ReplaceError::MissingGroup { offset: 0 },
                ErrorClass::Malformed,
            ),
            (
                ReplaceError::IllegalReference { offset: 0 },
                ErrorClass::Malformed,
            ),
            (
                ReplaceError::NoGroup {
                    number: 3,
                    offset: 0,
                },
                ErrorClass::Missing,
            ),
            (ReplaceError::BadName { offset: 0 }, ErrorClass::Malformed),
            (
                ReplaceError::NoGroupNamed {
                    name: name(),
                    offset: 0,
                },
                ErrorClass::Missing,
            ),
            (
                ReplaceError::TrailingBackslash { offset: 0 },
                ErrorClass::Malformed,
            ),
            (
                ReplaceError::GroupRef {
                    number: 3,
                    offset: 0,
                },
                ErrorClass::Missing,
            ),
            (
                ReplaceError::UnknownName {
                    name: name(),
                    offset: 0,
                },
                ErrorClass::Missing,
            ),
            (
                ReplaceError::BadReference { offset: 0 },
                ErrorClass::Malformed,
            ),
            (ReplaceError::BadEscape { offset: 0 }, ErrorClass::Malformed),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }
}
