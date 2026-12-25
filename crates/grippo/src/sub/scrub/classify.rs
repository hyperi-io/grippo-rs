// Project:   grippo
// File:      crates/grippo/src/sub/scrub/classify.rs
// Purpose:   The error class of each scrubber build failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::scrub::scrub::{ScrubError, SkipReason, UnknownLogFp};

impl Classify for ScrubError {
    /// [`ErrorClass::Missing`] for a rule id or a layer the build doesn't
    /// hold and for an id to replace that nothing has, and
    /// [`ErrorClass::Refused`] for a rule strict mode won't leave out, an
    /// allowlist the field rule doesn't take or an id to add that's taken.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Config(_) | Self::CredentialTerm { .. } | Self::Check(..) => {
                ErrorClass::Malformed
            }
            Self::Allowlist { class, .. } => *class,
            Self::TooManyPiiChecks { .. } => ErrorClass::Limit,
            Self::Builtin { source } => crate::sub::strmatch::regex_error_class(source.as_ref()),
            Self::UnknownRules { .. }
            | Self::UnknownRegion { .. }
            | Self::Missing(_)
            | Self::LayersNotCompiled { .. } => ErrorClass::Missing,
            Self::Skipped { .. } | Self::FieldRuleAllowlist | Self::Taken(_) => ErrorClass::Refused,
            Self::Keywords(e) => e.class(),
        }
    }
}

impl Classify for UnknownLogFp {
    /// [`ErrorClass::Missing`]: no `LogFp` member has the name.
    fn class(&self) -> ErrorClass {
        ErrorClass::Missing
    }
}

impl Classify for SkipReason {
    /// [`ErrorClass::Refused`] for a rule on a file path, which text has
    /// none of.
    fn class(&self) -> ErrorClass {
        match self {
            Self::PathGated => ErrorClass::Refused,
            Self::NoRegex => ErrorClass::Missing,
            Self::BadRegex(_)
            | Self::BadCommand(_)
            | Self::BadFieldPath
            | Self::NoSecretGroup { .. } => ErrorClass::Malformed,
            Self::TooLarge(_) => ErrorClass::Limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};

    use crate::sub::scrub::scrub::{Layers, ScrubError, SkipReason, SkipTarget, UnknownLogFp};
    use crate::sub::scrub::strmatch::SignatureError;

    #[test]
    fn each_scrub_failure_has_its_class() {
        let toml_error = crate::sub::scrub::scrub::RuleConfig::from_toml("=").unwrap_err();
        let source = std::error::Error::source(&toml_error).expect("toml's error");
        assert!(source.is::<toml::de::Error>(), "{source}");
        let regex_error = regex_automata::meta::Regex::new("(").unwrap_err();
        let rows = [
            (toml_error, ErrorClass::Malformed),
            (
                ScrubError::Skipped {
                    target: SkipTarget::Rule("r".into()),
                    reason: SkipReason::NoRegex,
                },
                ErrorClass::Refused,
            ),
            (
                ScrubError::UnknownRules {
                    unknown: Vec::new(),
                },
                ErrorClass::Missing,
            ),
            (
                ScrubError::UnknownRegion {
                    region: "xx".into(),
                    known: "au".into(),
                },
                ErrorClass::Missing,
            ),
            (
                ScrubError::TooManyPiiChecks {
                    checks: 33,
                    most: 32,
                },
                ErrorClass::Limit,
            ),
            (
                ScrubError::CredentialTerm { term: "-".into() },
                ErrorClass::Malformed,
            ),
            (ScrubError::FieldRuleAllowlist, ErrorClass::Refused),
            (ScrubError::Taken("x".into()), ErrorClass::Refused),
            (ScrubError::Missing("x".into()), ErrorClass::Missing),
            (ScrubError::Check("x".into(), ""), ErrorClass::Malformed),
            (
                ScrubError::LayersNotCompiled {
                    asked: Layers::ALL,
                    compiled: Layers::SECRET,
                },
                ErrorClass::Missing,
            ),
            (
                ScrubError::Builtin {
                    source: Box::new(regex_error),
                },
                ErrorClass::Malformed,
            ),
            (
                ScrubError::Builtin {
                    source: Box::new(regex_automata::meta::Regex::new(r"\w{5000}").unwrap_err()),
                },
                ErrorClass::Limit,
            ),
            (
                ScrubError::Keywords(SignatureError::EmptyLiteral),
                ErrorClass::Malformed,
            ),
            (
                ScrubError::Keywords(SignatureError::TooMany { max: 8 }),
                ErrorClass::Limit,
            ),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
        let reasons = [
            (SkipReason::PathGated, ErrorClass::Refused),
            (SkipReason::NoRegex, ErrorClass::Missing),
            (SkipReason::BadRegex("(".into()), ErrorClass::Malformed),
            (SkipReason::BadCommand("x".into()), ErrorClass::Malformed),
            (SkipReason::TooLarge("x".into()), ErrorClass::Limit),
            (SkipReason::BadFieldPath, ErrorClass::Malformed),
            (
                SkipReason::NoSecretGroup {
                    group: 3,
                    groups: 2,
                },
                ErrorClass::Malformed,
            ),
        ];
        assert_eq!(UnknownLogFp("x".into()).class(), ErrorClass::Missing);
        for (reason, class) in reasons {
            assert_eq!(reason.class(), class, "{reason}");
        }
    }

    /// A config regex over the engine's size limit is a limit, and one that
    /// doesn't parse is malformed, in a rule and in the global allowlist.
    #[test]
    fn a_config_regex_is_malformed_or_over_a_limit() {
        use crate::sub::scrub::scrub::{RuleConfig, ScrubRules, Strictness};

        for (regex, class) in [
            ("(", ErrorClass::Malformed),
            (r"(?:\w{1000}){1000}", ErrorClass::Limit),
        ] {
            let rule = RuleConfig::from_toml(&format!(
                "[[rules]]\nid = \"r\"\nregex = '''{regex}'''\nkeywords = [\"a\"]\n"
            ))
            .unwrap();
            let rules = ScrubRules::builder()
                .layers(Layers::SECRET)
                .strictness(Strictness::Lenient)
                .build(&rule)
                .unwrap();
            let [skipped] = rules.skipped() else {
                panic!("{regex}: {:?}", rules.skipped());
            };
            assert_eq!(
                skipped.reason.class(),
                class,
                "rule {regex}: {}",
                skipped.reason
            );
            let global =
                RuleConfig::from_toml(&format!("[allowlist]\nregexes = ['''{regex}''']\n"))
                    .unwrap();
            let error = ScrubRules::builder()
                .layers(Layers::SECRET)
                .build(&global)
                .expect_err(regex);
            assert!(matches!(error, ScrubError::Allowlist { .. }), "{error:?}");
            assert_eq!(error.class(), class, "allowlist {regex}: {error}");
        }
    }
}
