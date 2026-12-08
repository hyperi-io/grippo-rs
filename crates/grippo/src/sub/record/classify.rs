// Project:   grippo
// File:      crates/grippo/src/sub/record/classify.rs
// Purpose:   The error class of each layer plan failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::record::record::LayerError;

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

    use crate::sub::record::record::LayerError;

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
}
