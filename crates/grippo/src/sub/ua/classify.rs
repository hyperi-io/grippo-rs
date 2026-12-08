// Project:   grippo
// File:      crates/grippo/src/sub/ua/classify.rs
// Purpose:   The error class of each user agent rule table failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::ua::ua::UaError;

impl Classify for UaError {
    /// A rule's pattern or the set's literals give the class their own
    /// error has.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Pattern { source, .. } => source.class(),
            Self::MissingGroup { .. } => ErrorClass::Malformed,
            Self::Signatures { source, .. } => source.class(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};
    use crate::sub::ua::strmatch::{BuildError, SignatureError};
    use crate::sub::ua::ua::{Domain, UaError};

    #[test]
    fn each_ua_failure_has_its_class() {
        let rows = [
            (
                UaError::Pattern {
                    domain: Domain::Os,
                    index: 0,
                    source: Box::new(BuildError::Empty),
                },
                ErrorClass::Malformed,
            ),
            (UaError::MissingGroup { index: 0 }, ErrorClass::Malformed),
            (
                UaError::Signatures {
                    domain: Domain::Device,
                    source: SignatureError::TooMany { max: 1 },
                },
                ErrorClass::Limit,
            ),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
        assert_eq!(Domain::ALL, [Domain::UserAgent, Domain::Os, Domain::Device]);
    }
}
