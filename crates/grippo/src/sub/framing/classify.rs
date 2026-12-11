// Project:   grippo
// File:      crates/grippo/src/sub/framing/classify.rs
// Purpose:   The error class of each framing failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::framing::frame::FramingConfigError;
#[cfg(feature = "framing")]
use crate::sub::framing::frame::PointerError;
#[cfg(feature = "framing")]
use crate::sub::framing::io::WriteRefused;

impl Classify for FramingConfigError {
    /// The regex engine's class for a `start` that doesn't build,
    /// [`ErrorClass::Range`] for a bound set to 0 and
    /// [`ErrorClass::Refused`] for octet counting or `MessagePack` over a
    /// decoded stream.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Start(e) => e.class(),
            Self::ZeroLimit { .. } => ErrorClass::Range,
            #[cfg(feature = "framing")]
            Self::OctetCountedEncoding => ErrorClass::Refused,
            #[cfg(all(feature = "framing", feature = "format-msgpack"))]
            Self::MsgpackEncoding => ErrorClass::Refused,
        }
    }
}

#[cfg(feature = "framing")]
impl Classify for PointerError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::NoSlash(_) | Self::Tilde { .. } => ErrorClass::Malformed,
        }
    }
}

#[cfg(feature = "framing")]
impl Classify for WriteRefused {
    /// [`ErrorClass::Refused`] for a record a scanner with the same config
    /// wouldn't read back as itself, and [`ErrorClass::Limit`] for one over
    /// `max_bytes`.
    fn class(&self) -> ErrorClass {
        match self {
            Self::TooLong { .. } => ErrorClass::Limit,
            Self::Empty
            | Self::Delimiter
            | Self::CarriageReturn
            | Self::NotCounted
            | Self::NotOneValue
            | Self::ByteOrderMark => ErrorClass::Refused,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};
    use crate::sub::strmatch::strmatch::BuildError;

    use crate::sub::framing::frame::FramingConfigError;
    #[cfg(feature = "framing")]
    use crate::sub::framing::frame::PointerError;
    #[cfg(feature = "framing")]
    use crate::sub::framing::io::WriteRefused;

    #[test]
    fn each_framing_failure_has_its_class() {
        let configs = [
            (
                FramingConfigError::Start(BuildError::Empty),
                ErrorClass::Malformed,
            ),
            (
                FramingConfigError::ZeroLimit { key: "x" },
                ErrorClass::Range,
            ),
        ];
        for (error, class) in configs {
            assert_eq!(error.class(), class, "{error}");
        }
        #[cfg(feature = "framing")]
        {
            assert_eq!(
                FramingConfigError::OctetCountedEncoding.class(),
                ErrorClass::Refused
            );
            #[cfg(feature = "format-msgpack")]
            assert_eq!(
                FramingConfigError::MsgpackEncoding.class(),
                ErrorClass::Refused
            );
            let pointers = [
                (PointerError::NoSlash("a".into()), ErrorClass::Malformed),
                (PointerError::Tilde { at: 1 }, ErrorClass::Malformed),
            ];
            for (error, class) in pointers {
                assert_eq!(error.class(), class, "{error}");
            }
            let writes = [
                (WriteRefused::Empty, ErrorClass::Refused),
                (WriteRefused::Delimiter, ErrorClass::Refused),
                (WriteRefused::CarriageReturn, ErrorClass::Refused),
                (WriteRefused::NotCounted, ErrorClass::Refused),
                (WriteRefused::NotOneValue, ErrorClass::Refused),
                (WriteRefused::ByteOrderMark, ErrorClass::Refused),
                (WriteRefused::TooLong { len: 9, max: 8 }, ErrorClass::Limit),
            ];
            for (error, class) in writes {
                assert_eq!(error.class(), class, "{error}");
            }
        }
    }
}
