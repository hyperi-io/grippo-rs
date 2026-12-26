// Project:   grippo
// File:      crates/grippo/src/sub/formats/classify.rs
// Purpose:   The error class of each format's config and read failures
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#[cfg(any(
    feature = "format-kv",
    feature = "format-csv",
    feature = "format-cloud",
    feature = "format-dissect",
    feature = "format-w3c",
    feature = "format-xml",
    feature = "format-protobuf",
    feature = "format-syslog",
    feature = "format-ini",
    feature = "format-http",
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
use crate::sub::core::{Classify, ErrorClass};

#[cfg(feature = "format-ini")]
impl Classify for crate::sub::formats::format::ini::IniConfigError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Name(_) => ErrorClass::Malformed,
        }
    }
}

#[cfg(feature = "format-http")]
impl Classify for crate::sub::formats::format::http::HttpConfigError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Name(_) => ErrorClass::Malformed,
        }
    }
}

#[cfg(any(
    feature = "decode-base64",
    feature = "decode-hex",
    feature = "decode-gzip",
    feature = "decode-zlib",
    feature = "decode-zstd",
    feature = "decode-snappy",
    feature = "decode-text",
    feature = "decode-rsyslog"
))]
impl Classify for crate::sub::formats::decode::DecoderConfigError {
    /// [`ErrorClass::Missing`] for a charset label no code page has, and
    /// [`ErrorClass::Range`] for a prefix that isn't one ASCII character or
    /// a `max_bytes` of 0.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Name(_) | Self::NotFor { .. } => ErrorClass::Malformed,
            Self::Charset(_) => ErrorClass::Missing,
            Self::Prefix(_) | Self::MaxBytes => ErrorClass::Range,
        }
    }
}

#[cfg(feature = "format-kv")]
impl Classify for crate::sub::formats::format::kv::KvConfigError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Separators | Self::EmptyMatch { .. } => ErrorClass::Malformed,
            #[cfg(feature = "format-kv-patterns")]
            Self::Pattern { .. } => ErrorClass::Malformed,
            Self::PatternReading
            | Self::EscapesReading
            | Self::PatternsOff
            | Self::Backtracking { .. }
            | Self::NextKey { .. }
            | Self::StripBracketsReading
            | Self::ElasticsearchReading { .. }
            | Self::ElasticsearchPattern { .. } => ErrorClass::Refused,
            Self::WhitespaceReading => ErrorClass::Refused,
        }
    }
}

#[cfg(feature = "format-kv")]
impl Classify for crate::sub::formats::format::kv::KvWriteError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Unreadable { .. } => ErrorClass::Malformed,
        }
    }
}

#[cfg(feature = "format-csv")]
impl Classify for crate::sub::formats::format::csv::CsvConfigError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Separators
            | Self::HeaderRow
            | Self::Ragged
            | Self::StripNul
            | Self::SpaceQuote
            | Self::Dialect => ErrorClass::Malformed,
            Self::MaxBytes => ErrorClass::Range,
        }
    }
}

#[cfg(feature = "format-csv")]
impl Classify for crate::sub::formats::format::csv::CsvError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Unclosed { .. } | Self::AfterQuote { .. } | Self::Columns { .. } => {
                ErrorClass::Malformed
            }
        }
    }
}

#[cfg(feature = "format-cloud")]
impl Classify for crate::sub::formats::format::cloud::CloudLogError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Empty | Self::Word(_) | Self::Name(_) | Self::Format(_) => ErrorClass::Malformed,
        }
    }
}

#[cfg(feature = "format-dissect")]
impl Classify for crate::sub::formats::format::dissect::DissectError {
    /// [`ErrorClass::Refused`] for a modifier dissect doesn't run and text it can't write.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Modifier(_) | Self::Literal(_) => ErrorClass::Refused,
            Self::Unclosed(_) | Self::Adjacent(_) | Self::NoKey | Self::Unpaired(_) => {
                ErrorClass::Malformed
            }
        }
    }
}

#[cfg(feature = "format-access")]
impl Classify for crate::sub::formats::format::access::AccessError {
    /// [`ErrorClass::Refused`] for an Apache directive this doesn't translate,
    /// and the dissect error's own class for a pattern that didn't build.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Directive(_) => ErrorClass::Refused,
            Self::Dissect(e) => e.class(),
        }
    }
}

#[cfg(feature = "format-w3c")]
impl Classify for crate::sub::formats::format::w3c::W3cError {
    /// [`ErrorClass::Missing`] for a record before any `#Fields:` line.
    fn class(&self) -> ErrorClass {
        match self {
            Self::NoFields => ErrorClass::Missing,
            Self::Columns { .. } => ErrorClass::Malformed,
        }
    }
}

#[cfg(feature = "format-xml")]
impl Classify for crate::sub::formats::format::xml::XmlConfigError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Empty { .. } | Self::Twice(_) | Self::Name(_) => ErrorClass::Malformed,
        }
    }
}

#[cfg(feature = "format-protobuf")]
impl Classify for crate::sub::formats::format::protobuf::ProtobufError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Descriptor(_) | Self::Name(_) | Self::BuiltIn(_) => ErrorClass::Malformed,
            Self::NoMessage(_) => ErrorClass::Missing,
        }
    }
}

#[cfg(feature = "format-syslog")]
impl Classify for crate::sub::formats::format::syslog::PriError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Pri(_) | Self::Facility(_) | Self::Severity(_) => ErrorClass::Range,
        }
    }
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports, reason = "a feature set whose tests read none of it")]
    use crate::sub::core::{Classify, ErrorClass};

    #[cfg(feature = "format-kv")]
    #[test]
    fn kv_config_failure_has_its_class() {
        use crate::sub::formats::format::kv::KvConfigError;
        assert_eq!(KvConfigError::Separators.class(), ErrorClass::Malformed);
        let empty = KvConfigError::EmptyMatch {
            which: "pair_pattern",
        };
        assert_eq!(empty.class(), ErrorClass::Malformed);
        assert_eq!(KvConfigError::PatternReading.class(), ErrorClass::Refused);
        assert_eq!(KvConfigError::EscapesReading.class(), ErrorClass::Refused);
        assert_eq!(KvConfigError::PatternsOff.class(), ErrorClass::Refused);
        let backtracking = KvConfigError::Backtracking {
            which: "pair_pattern",
        };
        assert_eq!(backtracking.class(), ErrorClass::Refused);
        let next_key = KvConfigError::NextKey {
            which: "pair_pattern",
        };
        assert_eq!(next_key.class(), ErrorClass::Refused);
        assert_eq!(
            KvConfigError::WhitespaceReading.class(),
            ErrorClass::Refused
        );
    }

    /// Without its feature a delimiter pattern is refused when the parser
    /// builds, never read as a literal.
    #[cfg(all(feature = "format-kv", not(feature = "format-kv-patterns")))]
    #[test]
    fn a_kv_pattern_needs_its_feature() {
        use crate::sub::formats::format::kv::{Kv, KvConfig, KvConfigError};
        let config = KvConfig {
            pair_pattern: Some(",\\s*".to_owned()),
            ..KvConfig::default()
        };
        assert!(matches!(
            Kv::from_config(&config),
            Err(KvConfigError::PatternsOff)
        ));
        let next_key = KvConfig {
            next_key: true,
            ..KvConfig::default()
        };
        assert!(matches!(
            Kv::from_config(&next_key),
            Err(KvConfigError::PatternsOff)
        ));
    }

    #[cfg(feature = "format-csv")]
    #[test]
    fn each_csv_failure_has_its_class() {
        use crate::sub::formats::format::csv::{CsvConfigError, CsvError};
        let config = [
            (CsvConfigError::Separators, ErrorClass::Malformed),
            (CsvConfigError::HeaderRow, ErrorClass::Malformed),
            (CsvConfigError::MaxBytes, ErrorClass::Range),
            (CsvConfigError::Ragged, ErrorClass::Malformed),
            (CsvConfigError::StripNul, ErrorClass::Malformed),
            (CsvConfigError::SpaceQuote, ErrorClass::Malformed),
            (CsvConfigError::Dialect, ErrorClass::Malformed),
        ];
        for (error, class) in config {
            assert_eq!(error.class(), class, "{error}");
        }
        let read = [
            (CsvError::Unclosed { offset: 0 }, ErrorClass::Malformed),
            (CsvError::AfterQuote { offset: 0 }, ErrorClass::Malformed),
            (
                CsvError::Columns {
                    expected: 2,
                    got: 3,
                },
                ErrorClass::Malformed,
            ),
        ];
        for (error, class) in read {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[cfg(feature = "format-cloud")]
    #[test]
    fn each_cloud_failure_has_its_class() {
        use crate::sub::formats::format::cloud::CloudLogError;
        for error in [
            CloudLogError::Empty,
            CloudLogError::Word("x".into()),
            CloudLogError::Name("x".into()),
            CloudLogError::Format("aws_alb".into()),
        ] {
            assert_eq!(error.class(), ErrorClass::Malformed, "{error}");
        }
    }

    #[cfg(all(feature = "format-ini", feature = "format-http"))]
    #[test]
    fn an_ini_or_http_name_failure_is_malformed() {
        use crate::sub::formats::format::http::HttpConfigError;
        use crate::sub::formats::format::ini::IniConfigError;
        assert_eq!(
            IniConfigError::Name("x".into()).class(),
            ErrorClass::Malformed
        );
        assert_eq!(
            HttpConfigError::Name("x".into()).class(),
            ErrorClass::Malformed
        );
    }

    #[cfg(feature = "decode-gzip")]
    #[test]
    fn each_decoder_config_failure_has_its_class() {
        use crate::sub::formats::decode::DecoderConfigError;
        let rows = [
            (DecoderConfigError::Name("x".into()), ErrorClass::Malformed),
            (
                DecoderConfigError::NotFor {
                    key: "charset",
                    name: "gzip".into(),
                },
                ErrorClass::Malformed,
            ),
            (DecoderConfigError::Charset("x".into()), ErrorClass::Missing),
            (DecoderConfigError::Prefix('\u{e9}'), ErrorClass::Range),
            (DecoderConfigError::MaxBytes, ErrorClass::Range),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[cfg(feature = "format-dissect")]
    #[test]
    fn each_dissect_failure_has_its_class() {
        use crate::sub::formats::format::dissect::DissectError;
        let rows = [
            (DissectError::Unclosed(0), ErrorClass::Malformed),
            (DissectError::Adjacent(0), ErrorClass::Malformed),
            (DissectError::Modifier("->".into()), ErrorClass::Refused),
            (DissectError::Literal(0), ErrorClass::Refused),
            (DissectError::NoKey, ErrorClass::Malformed),
            (DissectError::Unpaired("k".into()), ErrorClass::Malformed),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[cfg(feature = "format-access")]
    #[test]
    fn each_access_failure_has_its_class() {
        use crate::sub::formats::format::access::AccessError;
        use crate::sub::formats::format::dissect::DissectError;
        let rows = [
            (AccessError::Directive("%Z".into()), ErrorClass::Refused),
            (
                AccessError::Dissect(DissectError::NoKey),
                ErrorClass::Malformed,
            ),
            (
                AccessError::Dissect(DissectError::Modifier("->".into())),
                ErrorClass::Refused,
            ),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[cfg(feature = "format-w3c")]
    #[test]
    fn each_w3c_failure_has_its_class() {
        use crate::sub::formats::format::w3c::W3cError;
        assert_eq!(W3cError::NoFields.class(), ErrorClass::Missing);
        assert_eq!(
            W3cError::Columns {
                expected: 2,
                got: 3
            }
            .class(),
            ErrorClass::Malformed
        );
    }

    #[cfg(feature = "format-xml")]
    #[test]
    fn each_xml_config_failure_has_its_class() {
        use crate::sub::formats::format::xml::XmlConfigError;
        let rows = [
            (
                XmlConfigError::Empty {
                    path: String::new(),
                    attribute: "id".into(),
                },
                ErrorClass::Malformed,
            ),
            (XmlConfigError::Twice("a.b".into()), ErrorClass::Malformed),
            (XmlConfigError::Name("x".into()), ErrorClass::Malformed),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[cfg(feature = "format-protobuf")]
    #[test]
    fn each_protobuf_failure_has_its_class() {
        use crate::sub::formats::format::protobuf::ProtobufError;
        let rows = [
            (ProtobufError::Descriptor("x".into()), ErrorClass::Malformed),
            (ProtobufError::NoMessage("x".into()), ErrorClass::Missing),
            (ProtobufError::Name("x".into()), ErrorClass::Malformed),
            (ProtobufError::BuiltIn("otlp".into()), ErrorClass::Malformed),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
    }

    #[cfg(feature = "format-syslog")]
    #[test]
    fn each_pri_failure_has_its_class() {
        use crate::sub::formats::format::syslog::PriError;
        for error in [
            PriError::Pri(192),
            PriError::Facility(24),
            PriError::Severity(8),
        ] {
            assert_eq!(error.class(), ErrorClass::Range, "{error}");
        }
    }
}
