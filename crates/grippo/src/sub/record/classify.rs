// Project:   grippo
// File:      crates/grippo/src/sub/record/classify.rs
// Purpose:   The error class of each layer plan failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::record::record::{FieldsJsonError, LIMITS, LayerError};

impl Classify for FieldsJsonError {
    /// [`ErrorClass::Limit`] for names nested too deep,
    /// [`ErrorClass::Refused`] for names that can't share a key, and
    /// [`ErrorClass::Malformed`] for a field that isn't UTF-8 or JSON that
    /// `serde_json` reads. A read failure keeps the read's own class.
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
    /// [`ErrorClass::Limit`] for too many hops or keys in a hop's field, and
    /// [`ErrorClass::Refused`] for any other hop a layer plan doesn't run.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Chain(e) => e.class(),
            Self::Resolve(e) => e.class(),
            Self::Unsupported { reason, .. } if LIMITS.contains(reason) => ErrorClass::Limit,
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
    use crate::sub::record::record::{FieldsJsonError, LayerError, LayerPlan, MAX_LAYERS};

    #[test]
    fn each_layer_failure_has_its_class() {
        let refused = |chain: &str| {
            let stock = crate::format::Formats::stock();
            LayerPlan::from_chain(chain, &stock).err().unwrap()
        };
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
            (
                refused(&["ndjson"; MAX_LAYERS + 1].join(r#" > field("a"):"#)),
                ErrorClass::Limit,
            ),
            (
                refused(&format!(
                    r#"ndjson > field("{}k"):ndjson"#,
                    "k.".repeat(300)
                )),
                ErrorClass::Limit,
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
