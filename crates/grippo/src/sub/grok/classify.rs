// Project:   grippo
// File:      crates/grippo/src/sub/grok/classify.rs
// Purpose:   The error class of each grok and compose failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::error::Error;

use crate::sub::core::{Classify, ErrorClass};
use crate::sub::strmatch::regex_error_class;

use crate::sub::grok::compose::ComposeError;
use crate::sub::grok::grok::{GrokBuildError, GrokError};

impl Classify for GrokError {
    /// [`ErrorClass::Missing`] for a pattern name no definition has, and
    /// [`ErrorClass::Refused`] for a dialect or a backreference grok doesn't
    /// read, or a field name that's defined already.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Unknown(_) => ErrorClass::Missing,
            Self::TooDeep(_) | Self::TooLarge(_) => ErrorClass::Limit,
            Self::Dialect(_) | Self::Taken(_) | Self::Backreference(_) => ErrorClass::Refused,
            Self::Cycle(_)
            | Self::Malformed(_)
            | Self::Date(_)
            | Self::Json(_)
            | Self::CodePoints(_) => ErrorClass::Malformed,
        }
    }
}

impl Classify for GrokBuildError {
    /// [`ErrorClass::Refused`] for a pattern a setting keeps off the regex
    /// or off a greedy reading, the expansion's own class for a pattern that
    /// didn't expand, and `regex_error_class` for an engine's error.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Expand { source, .. } => source.class(),
            Self::Regex(source) => engine_error_class(source.as_ref()),
            #[cfg(feature = "backtracking")]
            Self::Backtracking(source) => engine_error_class(source.as_ref()),
            Self::Empty => ErrorClass::Malformed,
            Self::Atomic { .. } | Self::NotNative { .. } | Self::Possessive { .. } => {
                ErrorClass::Refused
            }
        }
    }
}

/// [`regex_error_class`], with fancy-regex's own limits read too: grok
/// runs fancy-regex with or without the `backtracking` feature.
pub fn engine_error_class(error: &(dyn Error + 'static)) -> ErrorClass {
    let Some(e) = error.downcast_ref::<fancy_regex::Error>() else {
        return regex_error_class(error);
    };
    match e {
        fancy_regex::Error::ParseError(_, fancy_regex::ParseError::RecursionExceeded)
        | fancy_regex::Error::RuntimeError(_) => ErrorClass::Limit,
        fancy_regex::Error::CompileError(c) => match c.as_ref() {
            fancy_regex::CompileError::InnerError(inner) => regex_error_class(inner),
            fancy_regex::CompileError::PatternTooComplex => ErrorClass::Limit,
            _ => ErrorClass::Malformed,
        },
        _ => ErrorClass::Malformed,
    }
}

impl Classify for ComposeError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::UnknownField(_) => ErrorClass::Missing,
            Self::Name(_) | Self::Shape(_) => ErrorClass::Malformed,
            Self::Build(e) => e.class(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, Dialect, ErrorClass};

    use crate::sub::grok::compose::ComposeError;
    use crate::sub::grok::grok::{GrokBuildError, GrokError};

    #[test]
    fn each_grok_failure_has_its_class() {
        let name = || "X".to_owned();
        let rows = [
            (GrokError::Unknown(name()), ErrorClass::Missing),
            (GrokError::Cycle(name()), ErrorClass::Malformed),
            (GrokError::TooDeep(name()), ErrorClass::Limit),
            (GrokError::TooLarge(name()), ErrorClass::Limit),
            (GrokError::Malformed(name()), ErrorClass::Malformed),
            (GrokError::Date(name()), ErrorClass::Malformed),
            (GrokError::Json(name()), ErrorClass::Malformed),
            (GrokError::CodePoints(name()), ErrorClass::Malformed),
            (GrokError::Dialect(Dialect::Pcre), ErrorClass::Refused),
            (GrokError::Backreference(name()), ErrorClass::Refused),
            (GrokError::Taken(name()), ErrorClass::Refused),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[test]
    #[cfg_attr(
        not(feature = "backtracking"),
        allow(unused_mut, reason = "the backtracking row needs the feature")
    )]
    fn each_build_failure_has_its_class() {
        let mut rows = vec![
            (
                GrokBuildError::Expand {
                    index: 0,
                    source: GrokError::Unknown("X".into()),
                },
                ErrorClass::Missing,
            ),
            (GrokBuildError::Regex("x".into()), ErrorClass::Malformed),
            (
                GrokBuildError::Atomic {
                    index: 0,
                    reason: "x",
                },
                ErrorClass::Refused,
            ),
            (GrokBuildError::Empty, ErrorClass::Malformed),
            (
                GrokBuildError::NotNative {
                    index: 0,
                    reason: "x",
                    hint: "y",
                },
                ErrorClass::Refused,
            ),
            (
                GrokBuildError::Possessive {
                    index: 0,
                    reason: "x",
                },
                ErrorClass::Refused,
            ),
        ];
        #[cfg(feature = "backtracking")]
        rows.push((
            GrokBuildError::Backtracking("x".into()),
            ErrorClass::Malformed,
        ));
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
        let composed = [
            (ComposeError::UnknownField("X".into()), ErrorClass::Missing),
            (ComposeError::Name("a b".into()), ErrorClass::Malformed),
            (ComposeError::Shape("x"), ErrorClass::Malformed),
            (
                ComposeError::Build(GrokBuildError::Empty),
                ErrorClass::Malformed,
            ),
        ];
        for (error, class) in composed {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    /// A lookaround check fancy-regex can't build fails the build, with
    /// fancy-regex's class with or without the `backtracking` feature: 70
    /// groups pass the linear engine's nesting limit of 250 and not
    /// fancy-regex's 64.
    #[test]
    #[allow(
        clippy::literal_string_with_formatting_args,
        reason = "grok's %{NAME:field} reads as a format argument"
    )]
    fn a_lookaround_check_past_fancy_regexs_limit_is_a_limit() {
        use crate::sub::grok::grok::Grok;

        let nested = format!("{}%{{NUMBER:n}}{}", "(?:".repeat(70), ")".repeat(70));
        let error = Grok::builder("grok:deep")
            .pattern(nested)
            .build()
            .expect_err("the check can't build");
        assert!(matches!(error, GrokBuildError::Regex(_)), "{error:?}");
        assert_eq!(error.class(), ErrorClass::Limit, "{error}");
    }

    /// Each engine's own error is the source, as its type.
    #[test]
    #[allow(
        clippy::literal_string_with_formatting_args,
        reason = "grok's %{NAME:field} reads as a format argument"
    )]
    fn a_build_failure_gives_the_engines_error_as_its_source() {
        use std::error::Error;

        use crate::sub::grok::grok::Grok;

        let lookbehind = Grok::builder("grok:b")
            .pattern("(?<=id=)%{WORD:id}")
            .build()
            .expect_err("the linear engine has no lookbehind");
        let source = lookbehind.source().expect("the engine's error");
        assert!(source.is::<regex_automata::meta::BuildError>(), "{source}");
        assert_eq!(lookbehind.class(), ErrorClass::Malformed);
        let oversized = Grok::builder("grok:b")
            .pattern(r"%{WORD:w} \w{5000}")
            .build()
            .expect_err("over the engine's size limit");
        assert!(
            matches!(oversized, GrokBuildError::Regex(_)),
            "{oversized:?}"
        );
        assert_eq!(oversized.class(), ErrorClass::Limit, "{oversized}");
        let source = oversized.source().expect("the engine's error");
        assert!(source.is::<regex_automata::meta::BuildError>(), "{source}");
        #[cfg(feature = "backtracking")]
        {
            let missing = Grok::builder("grok:b")
                .backtracking_pattern(r"(?<q>a)%{WORD:w}\k<nope>")
                .build()
                .expect_err("no group named nope");
            assert!(
                matches!(missing, GrokBuildError::Backtracking(_)),
                "{missing:?}"
            );
            let source = missing.source().expect("fancy-regex's error");
            assert!(source.is::<fancy_regex::Error>(), "{source}");
            assert_eq!(missing.class(), ErrorClass::Malformed);
            let nested = format!("(?<=x){}a{}", "(".repeat(300), ")".repeat(300));
            let deep = Grok::builder("grok:b")
                .backtracking_pattern(nested)
                .build()
                .expect_err("past fancy-regex's nesting limit");
            assert!(matches!(deep, GrokBuildError::Backtracking(_)), "{deep:?}");
            assert_eq!(deep.class(), ErrorClass::Limit, "{deep}");
        }
    }
}
