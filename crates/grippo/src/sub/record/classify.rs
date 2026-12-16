// Project:   grippo
// File:      crates/grippo/src/sub/record/classify.rs
// Purpose:   The error class of each layer plan failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::record::record::{FieldsJsonError, LayerError};

impl Classify for FieldsJsonError {
    /// [`ErrorClass::Limit`] for names or JSON values nested too deep,
    /// [`ErrorClass::Refused`] for names that can't share a key, and
    /// [`ErrorClass::Malformed`] for a field that isn't JSON or UTF-8. A read
    /// failure keeps the read's own class.
    fn class(&self) -> ErrorClass {
        match self {
            Self::TooDeep => ErrorClass::Limit,
            Self::Clash { .. } => ErrorClass::Refused,
            Self::RawJson { .. } | Self::NotUtf8 { .. } => ErrorClass::Malformed,
            Self::Read(miss) => miss.class(),
        }
    }
}

impl Classify for LayerError {
    /// [`ErrorClass::Refused`] for a hop a layer plan doesn't run.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Chain(e) => e.class(),
            Self::Resolve(e) => e.class(),
            Self::Unsupported { .. } => ErrorClass::Refused,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};
    use crate::sub::parser::parse::ResolveError;
    use crate::sub::plan::plan::ChainError;

    use crate::sub::core::Miss;
    use crate::sub::record::record::{FieldsJsonError, LayerError};

    #[test]
    fn each_layer_failure_has_its_class() {
        let rows = [
            (
                LayerError::Chain(ChainError {
                    offset: 0,
                    reason: "x",
                }),
                ErrorClass::Malformed,
            ),
            (
                LayerError::Resolve(ResolveError::Unknown("x".into())),
                ErrorClass::Missing,
            ),
            (
                LayerError::Unsupported {
                    hop: 1,
                    reason: "x",
                },
                ErrorClass::Refused,
            ),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[test]
    fn each_fields_json_failure_has_its_class() {
        let rows = [
            (FieldsJsonError::TooDeep, ErrorClass::Limit),
            (FieldsJsonError::Clash { field: 0 }, ErrorClass::Refused),
            (FieldsJsonError::RawJson { field: 0 }, ErrorClass::Malformed),
            (FieldsJsonError::NotUtf8 { field: 0 }, ErrorClass::Malformed),
            (
                FieldsJsonError::Read(Miss::MissingField),
                ErrorClass::Missing,
            ),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }
}
