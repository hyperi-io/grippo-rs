// Project:   grippo
// File:      crates/grippo/src/sub/field/classify.rs
// Purpose:   The error class of each timestamp failure
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::field::time::{TimeError, ZoneError};

impl Classify for TimeError {
    /// [`ErrorClass::Missing`] for a year neither the text nor the defaults
    /// give, [`ErrorClass::Range`] for parts that make no instant, and
    /// [`ErrorClass::Refused`] for a local time the daylight saving rule won't place or
    /// an ambiguous zone name. A zone name that names none is [`ErrorClass::Malformed`].
    fn class(&self) -> ErrorClass {
        match self {
            Self::Shape(_) | Self::Syntax(_) | Self::Directive(_) | Self::Pattern { .. } => {
                ErrorClass::Malformed
            }
            Self::NoYear => ErrorClass::Missing,
            Self::Range(_) | Self::Never | Self::UnitNeeded => ErrorClass::Range,
            Self::Dst(_) | Self::Zone(ZoneError::Ambiguous { .. }) => ErrorClass::Refused,
            Self::Zone(_) => ErrorClass::Malformed,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sub::core::{Classify, ErrorClass};

    use crate::sub::field::time::{TimeError, ZoneError};

    #[test]
    fn each_time_failure_has_its_class() {
        let range = jiff::civil::Date::new(2026, 2, 30).unwrap_err();
        let rows = [
            (TimeError::Shape("ISO 8601"), ErrorClass::Malformed),
            (TimeError::NoYear, ErrorClass::Missing),
            (TimeError::Directive("%Q".into()), ErrorClass::Malformed),
            (
                TimeError::Pattern {
                    pattern: "QQ".into(),
                    part: "letter QQ".into(),
                },
                ErrorClass::Malformed,
            ),
            (
                TimeError::Syntax(Box::new(jiff::fmt::rfc2822::parse("no date").unwrap_err())),
                ErrorClass::Malformed,
            ),
            (TimeError::Range(Box::new(range)), ErrorClass::Range),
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
        let range = TimeError::Range(Box::new(jiff::civil::Date::new(2026, 2, 30).unwrap_err()));
        let source = std::error::Error::source(&range).expect("the date's error");
        assert!(source.is::<jiff::Error>(), "{source}");
    }

    /// Text jiff can't read is malformed, with jiff's error below it, and a
    /// date or time that can't be is out of range.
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
            let source = std::error::Error::source(&error).expect(text);
            if class == ErrorClass::Malformed {
                assert!(source.is::<jiff::Error>(), "{text}: {source}");
            }
        }
    }

    /// The Java and chrono readers class their text failures the same way.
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
