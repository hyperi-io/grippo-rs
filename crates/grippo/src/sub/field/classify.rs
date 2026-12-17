// Project:   grippo
// File:      crates/grippo/src/sub/field/classify.rs
// Purpose:   The error class of each timestamp and network failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::field::ip::{IpNetworkError, IpSetError};
#[cfg(feature = "time")]
use crate::sub::field::time::{FormatError, RangeError, TimeError, ZoneError};

#[cfg(feature = "time")]
impl Classify for FormatError {
    /// [`ErrorClass::Malformed`]: a format that doesn't build is the writer's error.
    fn class(&self) -> ErrorClass {
        ErrorClass::Malformed
    }
}

#[cfg(feature = "time")]
impl Classify for TimeError {
    /// [`ErrorClass::Missing`] for a year neither the text nor the defaults
    /// give, [`ErrorClass::Range`] for parts that make no instant, and
    /// [`ErrorClass::Refused`] for a local time the daylight saving rule won't place or
    /// an ambiguous zone name. A zone name that names none is [`ErrorClass::Malformed`].
    fn class(&self) -> ErrorClass {
        match self {
            Self::NoYear => ErrorClass::Missing,
            Self::Range(_) | Self::Never | Self::UnitNeeded => ErrorClass::Range,
            Self::Dst(_) => ErrorClass::Refused,
            Self::Zone(zone) => zone.class(),
            Self::Shape(_) | Self::Syntax(_) => ErrorClass::Malformed,
        }
    }
}

#[cfg(feature = "time")]
impl Classify for RangeError {
    /// [`ErrorClass::Range`]: every variant is a value outside what its field holds.
    fn class(&self) -> ErrorClass {
        ErrorClass::Range
    }
}

#[cfg(feature = "time")]
impl Classify for ZoneError {
    /// [`ErrorClass::Refused`] for an abbreviation that names more than one
    /// zone, and [`ErrorClass::Malformed`] for a name that names none or a
    /// host with no system zone.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Ambiguous { .. } => ErrorClass::Refused,
            Self::Unknown | Self::NoSystemZone => ErrorClass::Malformed,
        }
    }
}

impl Classify for IpNetworkError {
    /// [`ErrorClass::Malformed`] for text that isn't CIDR, and
    /// [`ErrorClass::Range`] for a prefix length past the family's width.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Shape => ErrorClass::Malformed,
            Self::Prefix { .. } => ErrorClass::Range,
        }
    }
}

impl Classify for IpSetError {
    /// The entry's own class, or [`ErrorClass::Refused`] for a prefix length
    /// on an IPv4-mapped IPv6 address, which grippo declines as Elasticsearch does.
    fn class(&self) -> ErrorClass {
        match self {
            Self::Entry { cause, .. } => cause.class(),
            Self::MappedPrefix { .. } => ErrorClass::Refused,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};

    use crate::sub::field::ip::{IpNetwork, IpNetworkError, IpSet, IpSetError};
    #[cfg(feature = "time")]
    use crate::sub::field::time::{FormatError, RangeError, TimeError, ZoneError};

    #[cfg(feature = "time")]
    #[test]
    fn each_time_failure_has_its_class() {
        let rows = [
            (TimeError::Shape("ISO 8601"), ErrorClass::Malformed),
            (TimeError::NoYear, ErrorClass::Missing),
            (TimeError::Syntax("no date"), ErrorClass::Malformed),
            (TimeError::Range(RangeError::Day), ErrorClass::Range),
            (TimeError::Never, ErrorClass::Range),
            (TimeError::UnitNeeded, ErrorClass::Range),
            (
                TimeError::Dst(crate::sub::field::time::Resolution::Gap),
                ErrorClass::Refused,
            ),
            (TimeError::Zone(ZoneError::Unknown), ErrorClass::Malformed),
            (
                TimeError::Zone(ZoneError::NoSystemZone),
                ErrorClass::Malformed,
            ),
            (
                TimeError::Zone(ZoneError::Ambiguous {
                    name: "IST",
                    meanings: &["Asia/Kolkata +05:30"],
                }),
                ErrorClass::Refused,
            ),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class, "{error}");
        }
        let builds = [
            FormatError::Directive("%Q".into()),
            FormatError::Pattern {
                pattern: "QQ".into(),
                part: "letter QQ".into(),
            },
        ];
        for error in builds {
            assert_eq!(error.class(), ErrorClass::Malformed, "{error}");
        }
    }

    /// The zone and range errors a caller sees bare, apart from `TimeError`.
    #[cfg(feature = "time")]
    #[test]
    fn a_zone_or_range_failure_has_its_class() {
        let rows: [(&dyn Classify, ErrorClass); 4] = [
            (&ZoneError::Unknown, ErrorClass::Malformed),
            (&ZoneError::NoSystemZone, ErrorClass::Malformed),
            (
                &ZoneError::Ambiguous {
                    name: "IST",
                    meanings: &["Asia/Kolkata +05:30"],
                },
                ErrorClass::Refused,
            ),
            (&RangeError::Month, ErrorClass::Range),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class);
        }
    }

    #[test]
    fn a_network_failure_has_its_class() {
        let rows: [(&dyn Classify, ErrorClass); 3] = [
            (&IpNetworkError::Shape, ErrorClass::Malformed),
            (
                &IpNetworkError::Prefix { len: 40, max: 32 },
                ErrorClass::Range,
            ),
            (&IpSetError::MappedPrefix { index: 0 }, ErrorClass::Refused),
        ];
        for (error, class) in rows {
            assert_eq!(error.class(), class);
        }
        let net = IpNetwork::parse(b"10.0.0.0/33").unwrap_err();
        assert_eq!(net.class(), ErrorClass::Range);
        let set = IpSet::new(["10.0.0.0/8", "nope"]).unwrap_err();
        assert!(matches!(set, IpSetError::Entry { index: 1, .. }), "{set}");
        assert_eq!(set.class(), ErrorClass::Malformed);
    }

    /// Text jiff can't read is malformed and a date or time that can't be is out of range.
    #[cfg(feature = "time")]
    #[test]
    fn a_jiff_failure_is_malformed_or_out_of_range() {
        use crate::sub::field::time::{StrptimeDialect, TimeDefaults, TimeFormat, parse};

        let defaults = TimeDefaults::default();
        let rfc = TimeFormat::Rfc2822;
        let iso_ish = TimeFormat::strptime(StrptimeDialect::Jiff, "%Y-%m-%d %H:%M:%S").unwrap();
        let rows = [
            (&rfc, "no date here", ErrorClass::Malformed),
            (
                &rfc,
                "Tue, 1 Jul 2003 10:52:37 +0200 trailing",
                ErrorClass::Malformed,
            ),
            (
                &rfc,
                "Tue, 1 Jul 2003 10:52:37 +0200junk",
                ErrorClass::Malformed,
            ),
            (
                &rfc,
                "Tue, 1 Foo 2003 10:52:37 +0200",
                ErrorClass::Malformed,
            ),
            (&rfc, "Sun, 31 Jun 2003 10:52:37 +0200", ErrorClass::Range),
            (&rfc, "Tue, 1 Jul 2003 25:52:37 +0200", ErrorClass::Range),
            (&iso_ish, "not a timestamp", ErrorClass::Malformed),
            (&iso_ish, "2026/11/30 10:00:00", ErrorClass::Malformed),
            (
                &iso_ish,
                "2026-11-30 10:00:00 trailing",
                ErrorClass::Malformed,
            ),
            (&iso_ish, "2026-02-30 10:00:00", ErrorClass::Range),
            (&iso_ish, "2026-11-31 10:00:00", ErrorClass::Range),
            (&iso_ish, "2026-11-30 24:00:00", ErrorClass::Range),
        ];
        for (format, text, class) in rows {
            let error = parse(format, text.as_bytes(), &defaults).expect_err(text);
            assert_eq!(error.class(), class, "{text}: {error}");
        }
    }

    /// The Java and chrono readers class their text failures the same way.
    #[cfg(feature = "time")]
    #[test]
    fn a_java_or_chrono_failure_is_malformed_or_out_of_range() {
        use crate::sub::field::time::{StrptimeDialect, TimeDefaults, TimeFormat, parse};

        let defaults = TimeDefaults::default();
        let java = TimeFormat::strptime(StrptimeDialect::Java, "yyyy-MM-dd HH:mm:ss").unwrap();
        let zoned =
            TimeFormat::strptime(StrptimeDialect::Java, "yyyy-MM-dd'T'HH:mm:ssXXX").unwrap();
        let chrono = TimeFormat::strptime(StrptimeDialect::Chrono, "%Y-%m-%d %H:%M:%S").unwrap();
        for format in [&java, &chrono] {
            for (text, class) in [
                ("no date here", ErrorClass::Malformed),
                ("2026/11/30 10:00:00", ErrorClass::Malformed),
                ("2026-11-30 10:00:00 trailing", ErrorClass::Malformed),
                ("2026-02-30 10:00:00", ErrorClass::Range),
                ("2026-11-31 10:00:00", ErrorClass::Range),
                ("2026-13-01 10:00:00", ErrorClass::Range),
                ("2026-11-30 25:00:00", ErrorClass::Range),
                ("2026-11-30 10:61:00", ErrorClass::Range),
            ] {
                let error = parse(format, text.as_bytes(), &defaults).expect_err(text);
                assert_eq!(error.class(), class, "{format:?} {text}: {error}");
            }
        }
        for (text, class) in [
            ("2026-11-30T10:00:00+25:00", ErrorClass::Malformed),
            ("2026-11-30T10:00:00+10:0x", ErrorClass::Malformed),
            ("2026-02-29T10:00:00+10:00", ErrorClass::Range),
        ] {
            let error = parse(&zoned, text.as_bytes(), &defaults).expect_err(text);
            assert_eq!(error.class(), class, "{text}: {error}");
        }
        // A zone id jiff's database doesn't hold is text it can't read.
        #[cfg(feature = "time-tz")]
        {
            let named = TimeFormat::strptime(StrptimeDialect::Java, "yyyy-MM-dd HH:mm VV").unwrap();
            let error = parse(&named, b"2026-11-30 10:00 Mars/Olympus_Mons", &defaults)
                .expect_err("no such zone");
            assert_eq!(error.class(), ErrorClass::Malformed, "{error}");
        }
    }

    /// A strftime directive jiff can't write is malformed, and fails when the
    /// format is built.
    #[cfg(feature = "time")]
    #[test]
    fn a_bad_render_directive_is_malformed() {
        use jiff::Timestamp;
        use jiff::tz::{Offset, TimeZone};

        use crate::sub::field::time::{RenderFormat, StrptimeDialect, render};

        for format in ["%Y-%m-%d %K", "%Y-%m-%d %", "%Y %.Q"] {
            let error = RenderFormat::strftime(StrptimeDialect::Jiff, format).expect_err(format);
            assert_eq!(error.class(), ErrorClass::Malformed, "{format}: {error}");
        }
        // jiff's printer has no range error: an instant at its bounds, in the
        // widest offset, still writes.
        let widest = TimeZone::fixed(Offset::from_seconds(93_599).unwrap());
        let format = RenderFormat::strftime(StrptimeDialect::Jiff, "%Y-%m-%d %:z").unwrap();
        for ts in [Timestamp::MIN, Timestamp::MAX] {
            let written = render(ts, &format, &widest);
            assert!(written.is_ok(), "{ts}: {written:?}");
        }
    }
}
