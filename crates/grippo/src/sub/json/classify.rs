// Project:   grippo
// File:      crates/grippo/src/sub/json/classify.rs
// Purpose:   The error class of each top-level key failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::json::json::KeyError;

impl Classify for KeyError {
    /// [`ErrorClass::State`] for a splice of a tail read, which holds only
    /// the last members.
    fn class(&self) -> ErrorClass {
        match self {
            Self::NotAnObject(_) => ErrorClass::Type,
            Self::Malformed { .. } | Self::SameKey { .. } => ErrorClass::Malformed,
            Self::Tail => ErrorClass::State,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};

    use crate::sub::json::json::{KeyError, Kind};

    #[test]
    fn each_key_failure_has_its_class() {
        let rows = [
            (KeyError::NotAnObject(Kind::List), ErrorClass::Type),
            (KeyError::Malformed { offset: 0 }, ErrorClass::Malformed),
            (
                KeyError::SameKey {
                    first: 0,
                    second: 1,
                },
                ErrorClass::Malformed,
            ),
            (KeyError::Tail, ErrorClass::State),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }
}
