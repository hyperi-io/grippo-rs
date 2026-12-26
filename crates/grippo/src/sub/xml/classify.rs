// Project:   grippo
// File:      crates/grippo/src/sub/xml/classify.rs
// Purpose:   The error class of each XML failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::xml::xml::{EnvelopeError, XmlError, XmlPathError};

impl Classify for XmlError {
    /// [`ErrorClass::External`] for a SOAP fault, which reports a failure
    /// at the sender, [`ErrorClass::Refused`] for a DOCTYPE or an encoding
    /// grippo doesn't read, and [`ErrorClass::State`] for a chunk after the end.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Malformed { .. } => ErrorClass::Malformed,
            Self::TooDeep { .. } | Self::RecordTooLarge { .. } | Self::TooManyAttributes { .. } => {
                ErrorClass::Limit
            }
            Self::Doctype | Self::Encoding { .. } => ErrorClass::Refused,
            Self::SoapFault(_) => ErrorClass::External,
            Self::Finished => ErrorClass::State,
        }
    }
}

impl Classify for XmlPathError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Empty | Self::Syntax { .. } => ErrorClass::Malformed,
            Self::UnboundPrefix { .. } => ErrorClass::Missing,
        }
    }
}

impl Classify for EnvelopeError {
    /// [`ErrorClass::Malformed`]: the config is wrong as written.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Duplicate { .. }
            | Self::BadPath(_)
            | Self::EmptyAttrPrefix
            | Self::CarryOverlap { .. }
            | Self::NotAPath { .. } => ErrorClass::Malformed,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};

    use crate::sub::xml::xml::{EnvelopeError, SoapFault, XmlError, XmlPathError};

    #[test]
    fn each_xml_failure_has_its_class() {
        let fault = SoapFault {
            version: "1.1".into(),
            code: "Server".into(),
            subcode: None,
            reason: "down".into(),
            node: None,
            role: None,
            detail: None,
        };
        let rows = [
            (
                XmlError::Malformed {
                    offset: 0,
                    reason: "x".into(),
                },
                ErrorClass::Malformed,
            ),
            (XmlError::TooDeep { max: 1 }, ErrorClass::Limit),
            (XmlError::RecordTooLarge { max: 1 }, ErrorClass::Limit),
            (XmlError::TooManyAttributes { max: 1 }, ErrorClass::Limit),
            (XmlError::Doctype, ErrorClass::Refused),
            (
                XmlError::Encoding {
                    label: "latin1".into(),
                },
                ErrorClass::Refused,
            ),
            (XmlError::SoapFault(Box::new(fault)), ErrorClass::External),
            (XmlError::Finished, ErrorClass::State),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
        let paths = [
            (XmlPathError::Empty, ErrorClass::Malformed),
            (
                XmlPathError::Syntax {
                    offset: 0,
                    reason: "x",
                },
                ErrorClass::Malformed,
            ),
            (
                XmlPathError::UnboundPrefix { prefix: "p".into() },
                ErrorClass::Missing,
            ),
        ];
        for (error, class) in paths {
            assert_eq!(error.class(), class, "{error}");
        }
        let envelopes = [
            (
                EnvelopeError::Duplicate {
                    namespace: "urn:x".into(),
                    element: "Envelope".into(),
                },
                ErrorClass::Malformed,
            ),
            (EnvelopeError::BadPath("soap".into()), ErrorClass::Malformed),
            (EnvelopeError::EmptyAttrPrefix, ErrorClass::Malformed),
            (
                EnvelopeError::CarryOverlap {
                    key: "k".into(),
                    path: "/doc/head".into(),
                },
                ErrorClass::Malformed,
            ),
            (
                EnvelopeError::NotAPath {
                    setting: "record".into(),
                    path: "/doc//head".into(),
                },
                ErrorClass::Malformed,
            ),
        ];
        for (error, class) in envelopes {
            assert_eq!(error.class(), class, "{error}");
        }
    }
}
