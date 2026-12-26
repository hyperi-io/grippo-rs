// Project:   grippo
// File:      crates/grippo/src/sub/text/classify.rs
// Purpose:   The error class of each text conversion failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#[cfg(any(
    feature = "charset",
    feature = "convert",
    feature = "scrub",
    feature = "uri"
))]
use crate::sub::core::{Classify, ErrorClass};

#[cfg(feature = "charset")]
impl Classify for crate::sub::text::charset::TranscodeError {
    /// [`ErrorClass::State`] for a chunk pushed after the last one.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Malformed { .. } => ErrorClass::Malformed,
            Self::TooLarge => ErrorClass::Limit,
            Self::Finished => ErrorClass::State,
        }
    }
}

#[cfg(feature = "convert")]
impl Classify for crate::sub::text::convert::ConvertError {
    /// Text that isn't the type asked for is malformed, and a number past
    /// 64 bits is [`ErrorClass::Range`].
    fn class(&self) -> ErrorClass {
        match self {
            Self::OutOfRange => ErrorClass::Range,
            Self::NotInteger | Self::NotFloat | Self::NotBoolean | Self::NotIp => {
                ErrorClass::Malformed
            }
        }
    }
}

#[cfg(any(feature = "scrub", feature = "uri"))]
impl Classify for crate::sub::text::uri::percent::PercentError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::BadEscape { .. } | Self::Utf8 { .. } => ErrorClass::Malformed,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(
        feature = "charset",
        feature = "convert",
        feature = "scrub",
        feature = "uri"
    ))]
    use crate::sub::core::{Classify, ErrorClass};

    #[cfg(feature = "charset")]
    #[test]
    fn each_transcode_failure_has_its_class() {
        use crate::sub::text::charset::TranscodeError;
        let rows = [
            (
                TranscodeError::Malformed {
                    charset: "UTF-16LE",
                    offset: 0,
                },
                ErrorClass::Malformed,
            ),
            (TranscodeError::TooLarge, ErrorClass::Limit),
            (TranscodeError::Finished, ErrorClass::State),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[cfg(feature = "convert")]
    #[test]
    fn each_convert_failure_has_its_class() {
        use crate::sub::text::convert::ConvertError;
        let rows = [
            (ConvertError::NotInteger, ErrorClass::Malformed),
            (ConvertError::OutOfRange, ErrorClass::Range),
            (ConvertError::NotFloat, ErrorClass::Malformed),
            (ConvertError::NotBoolean, ErrorClass::Malformed),
            (ConvertError::NotIp, ErrorClass::Malformed),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[cfg(any(feature = "scrub", feature = "uri"))]
    #[test]
    fn each_percent_failure_has_its_class() {
        use crate::sub::text::uri::percent::PercentError;
        let rows = [
            (PercentError::BadEscape { offset: 0 }, ErrorClass::Malformed),
            (PercentError::Utf8 { valid_up_to: 0 }, ErrorClass::Malformed),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }
}
