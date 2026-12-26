// Project:   grippo
// File:      crates/grippo/src/sub/signature/classify.rs
// Purpose:   The error class of each signature failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::signature::signature::SignatureError;

impl Classify for SignatureError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::EmptyLiteral | Self::VerifyWithoutLiteral | Self::CheckedWithLiteral => {
                ErrorClass::Malformed
            }
            Self::TooManyAllOf { .. } | Self::TooMany { .. } | Self::Automaton { .. } => {
                ErrorClass::Limit
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};

    use crate::sub::signature::signature::SignatureError;

    #[test]
    fn each_signature_failure_has_its_class() {
        // A literal set past the automaton's state limit is too big to build here.
        let automaton = SignatureError::Automaton {
            source: Box::new(std::io::Error::other("state limit")),
        };
        let source = std::error::Error::source(&automaton).map(ToString::to_string);
        assert_eq!(source.as_deref(), Some("state limit"));
        let rows = [
            (automaton, ErrorClass::Limit),
            (SignatureError::EmptyLiteral, ErrorClass::Malformed),
            (SignatureError::VerifyWithoutLiteral, ErrorClass::Malformed),
            (SignatureError::CheckedWithLiteral, ErrorClass::Malformed),
            (
                SignatureError::TooManyAllOf { got: 9, max: 8 },
                ErrorClass::Limit,
            ),
            (SignatureError::TooMany { max: 8 }, ErrorClass::Limit),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }
}
