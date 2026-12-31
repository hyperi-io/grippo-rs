// Project:   grippo
// File:      crates/grippo/src/sub/field/time/tests.rs
// Purpose:   Timestamps to instants, each against an independent UTC reading
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::*;

/// [`parse`]'s instant alone.
fn parse_time(
    format: &TimeFormat,
    input: &[u8],
    defaults: &TimeDefaults,
) -> Result<Timestamp, TimeError> {
    parse(format, input, defaults).map(|stamp| stamp.timestamp)
}

/// [`parse_any`]'s instant alone.
fn parse_time_any(
    formats: &[TimeFormat],
    input: &[u8],
    defaults: &TimeDefaults,
) -> Result<Timestamp, TimeError> {
    parse_any(formats, input, defaults).map(|stamp| stamp.timestamp)
}

fn utc(s: &str) -> Timestamp {
    s.parse().unwrap()
}

/// `format` in jiff's own strptime dialect.
fn strptime_jiff(format: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::Jiff, format).unwrap_or_else(|e| panic!("{format}: {e}"))
}

/// `format` in jiff's own strftime dialect.
fn strftime_jiff(format: &str) -> RenderFormat {
    RenderFormat::strftime(StrptimeDialect::Jiff, format)
        .unwrap_or_else(|e| panic!("{format}: {e}"))
}

fn plus_ten() -> TimeDefaults {
    TimeDefaults {
        zone: TimeZone::fixed(Offset::from_hours(10).unwrap()),
        year: Some(2026),
        now: None,
        ..TimeDefaults::default()
    }
}

/// A typed value converts as the text it prints, and a string as itself.
#[test]
fn a_typed_value_reads_as_its_text_does() {
    let defaults = TimeDefaults::default();
    let epoch = TimeFormat::Epoch(EpochUnit::Seconds);
    let rows: &[(&TimeFormat, Value<'_>, &str)] = &[
        (&epoch, Value::Int(1_700_000_000), "2023-11-14T22:13:20Z"),
        (&epoch, Value::UInt(1_700_000_000), "2023-11-14T22:13:20Z"),
        (&epoch, Value::Int(-1), "1969-12-31T23:59:59Z"),
        (
            &epoch,
            Value::Float(1_700_000_000.5),
            "2023-11-14T22:13:20.5Z",
        ),
        (
            &epoch,
            Value::Str("1700000000".into()),
            "2023-11-14T22:13:20Z",
        ),
        (
            &TimeFormat::Iso(IsoProfile::GROK),
            Value::Str("2026-11-30T10:00:00Z".into()),
            "2026-11-30T10:00:00Z",
        ),
    ];
    for (format, value, want) in rows {
        let got = parse_value(format, value, &defaults).map(|stamp| stamp.timestamp);
        assert_eq!(got.ok(), Some(utc(want)), "{value:?}");
        if let Value::Str(text) = value {
            assert_eq!(
                parse_value(format, value, &defaults).ok(),
                parse(format, text.as_bytes(), &defaults).ok()
            );
        }
    }
    for value in [
        Value::Bool(true),
        Value::Null,
        Value::List("[1]".into()),
        Value::Float(f64::NAN),
    ] {
        assert!(
            matches!(
                parse_value(&epoch, &value, &defaults),
                Err(TimeError::Shape(_))
            ),
            "{value:?}"
        );
    }
    // A number under a pattern that wants a date reads as its digits, so the pattern refuses it.
    assert!(
        parse_value(
            &TimeFormat::Iso(IsoProfile::GROK),
            &Value::Int(1_700_000_000),
            &defaults
        )
        .is_err()
    );
    // A float that prints past the buffer is refused, not cut.
    assert!(matches!(
        parse_value(&epoch, &Value::Float(1e300), &defaults),
        Err(TimeError::Shape(_))
    ));
}

#[test]
fn each_format_reads_to_the_right_instant() {
    let rows: &[(TimeFormat, &str, &str)] = &[
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-26T11:22:33.456+11:00",
            "2026-11-26T00:22:33.456Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-26 11:22:33,5Z",
            "2026-11-26T11:22:33.5Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-26T11:22+1100",
            "2026-11-26T00:22:00Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-26T11:22:33",
            "2026-11-26T01:22:33Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-26T11:22:33-05:30",
            "2026-11-26T16:52:33Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-26t11:22:33.5z",
            "2026-11-26T11:22:33.5Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-26T11:22:33+11",
            "2026-11-26T00:22:33Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-26 11:22:33.1234567891234-01",
            "2026-11-26T12:22:33.123456789Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-30 10:00:00 +1000",
            "2026-11-30T00:00:00Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-30 10:00:00 -10:30",
            "2026-11-30T20:30:00Z",
        ),
        // A leap second reads as the second before it, in every format.
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-12-31T23:59:60Z",
            "2026-12-31T23:59:59Z",
        ),
        (
            TimeFormat::HttpDate,
            "30/Jun/2026:23:59:60 +0000",
            "2026-06-30T23:59:59Z",
        ),
        (
            TimeFormat::Syslog,
            "Jun 30 23:59:60",
            "2026-06-30T13:59:59Z",
        ),
        (
            TimeFormat::HttpDate,
            "26/Nov/2026:11:22:33 +1100",
            "2026-11-26T00:22:33Z",
        ),
        (
            TimeFormat::HttpDate,
            "6/June/2026:01:02:03 -0000",
            "2026-06-06T01:02:03Z",
        ),
        (
            TimeFormat::Syslog,
            "Nov  6 08:01:02",
            "2026-11-05T22:01:02Z",
        ),
        (
            TimeFormat::Syslog,
            "Jan 15 23:59:59.25",
            "2026-01-15T13:59:59.25Z",
        ),
        (
            TimeFormat::Epoch(EpochUnit::Seconds),
            "1764116553",
            "2025-11-26T00:22:33Z",
        ),
        (
            TimeFormat::Epoch(EpochUnit::Seconds),
            "1764116553.5",
            "2025-11-26T00:22:33.5Z",
        ),
        (
            TimeFormat::Epoch(EpochUnit::Millis),
            "1764116553123",
            "2025-11-26T00:22:33.123Z",
        ),
        (
            TimeFormat::Epoch(EpochUnit::Micros),
            "-1000000",
            "1969-12-31T23:59:59Z",
        ),
        (
            TimeFormat::Epoch(EpochUnit::Nanos),
            "1",
            "1970-01-01T00:00:00.000000001Z",
        ),
        (
            TimeFormat::Rfc2822,
            "Thu, 26 Nov 2026 11:22:33 +1100",
            "2026-11-26T00:22:33Z",
        ),
        (
            strptime_jiff("%d/%b/%Y:%H:%M:%S %z"),
            "26/Nov/2026:11:22:33 +1100",
            "2026-11-26T00:22:33Z",
        ),
        (
            strptime_jiff("%Y%m%d %H%M%S"),
            "20261126 112233",
            "2026-11-26T01:22:33Z",
        ),
    ];
    for (format, input, want) in rows {
        let got = parse_time(format, input.as_bytes(), &plus_ten()).unwrap();
        assert_eq!(got, utc(want), "{format:?} {input:?}");
    }
}

/// Each format's stamp as RFC 3339 in the offset its text named, and whether
/// it named one. A zone-less text is placed by the defaults' +10:00 and
/// written in UTC.
#[test]
fn a_stamp_keeps_the_offset_its_text_named() {
    let rows: &[(TimeFormat, &str, Option<i32>, &str)] = &[
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-30T10:00:00+10:00",
            Some(36_000),
            "2026-11-30T10:00:00+10:00",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-30T10:00:00",
            None,
            "2026-11-30T00:00:00Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-30t10:00:00.25z",
            Some(0),
            "2026-11-30T10:00:00.25Z",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-30 10:00-0530",
            Some(-19_800),
            "2026-11-30T10:00:00-05:30",
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-11-30T10:00:00-00",
            Some(0),
            "2026-11-30T10:00:00Z",
        ),
        (
            TimeFormat::HttpDate,
            "30/Nov/2026:10:00:00 +1100",
            Some(39_600),
            "2026-11-30T10:00:00+11:00",
        ),
        (
            TimeFormat::Syslog,
            "Nov 30 10:00:00",
            None,
            "2026-11-30T00:00:00Z",
        ),
        (
            TimeFormat::Rfc2822,
            "Mon, 30 Nov 2026 10:00:00 -0800",
            Some(-28_800),
            "2026-11-30T10:00:00-08:00",
        ),
        (
            strptime_jiff("%Y-%m-%d %H:%M %z"),
            "2026-11-30 10:00 +0930",
            Some(34_200),
            "2026-11-30T10:00:00+09:30",
        ),
        (
            strptime_jiff("%Y-%m-%d %H:%M"),
            "2026-11-30 10:00",
            None,
            "2026-11-30T00:00:00Z",
        ),
        (
            strptime_jiff("%s"),
            "1796032800",
            Some(0),
            "2026-11-30T10:00:00Z",
        ),
        (
            TimeFormat::Epoch(EpochUnit::Auto),
            "1796032800000",
            Some(0),
            "2026-11-30T10:00:00Z",
        ),
        (
            TimeFormat::Tai64n,
            "@400000006b0d492a00000000",
            Some(0),
            "2026-11-30T10:00:00Z",
        ),
        (
            java("yyyy-MM-dd HH:mm z"),
            "2026-11-30 10:00 AEDT",
            Some(39_600),
            "2026-11-30T10:00:00+11:00",
        ),
        (
            java("yyyy-MM-dd HH:mm[ XXX]"),
            "2026-11-30 10:00",
            None,
            "2026-11-30T00:00:00Z",
        ),
        (
            java("yyyy-MM-dd HH:mm[ XXX]"),
            "2026-11-30 10:00 Z",
            Some(0),
            "2026-11-30T10:00:00Z",
        ),
    ];
    let written = RenderFormat::Rfc3339(Fraction::Trimmed(0));
    let failed: Vec<String> = rows
        .iter()
        .filter_map(|(format, input, secs, text)| {
            let got = parse(format, input.as_bytes(), &plus_ten());
            let want_offset = secs.map(|s| Offset::from_seconds(s).unwrap());
            let ok = got.as_ref().is_ok_and(|stamp| {
                stamp.offset == want_offset
                    && render(stamp.timestamp, &written, &stamp.zone_or(&TimeZone::UTC))
                        .ok()
                        .as_deref()
                        == Some(*text)
            });
            (!ok).then(|| format!("{format:?} {input:?}: {got:?}, want {secs:?} {text}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    let listed = [
        TimeFormat::Epoch(EpochUnit::Seconds),
        TimeFormat::Iso(IsoProfile::GROK),
    ];
    let got = parse_any(&listed, b"2026-11-30T10:00:00", &plus_ten()).unwrap();
    assert_eq!(
        (got.offset, got.timestamp),
        (None, utc("2026-11-30T00:00:00Z"))
    );
}

/// A consumer's ISO 8601 reader: every zone form one instant, zone-less text
/// placed by the defaults, and the forms it refuses refused.
#[test]
fn iso8601_reads_and_refuses_as_the_loader_does() {
    let d = TimeDefaults::default();
    let zoned = [
        "2026-04-07T17:03:00.123456789+10:00",
        "2026-04-07T17:03:00.123456789+1000",
        "2026-04-07T17:03:00.123456789+10",
        "2026-04-07T01:33:00.123456789-05:30",
        "2026-04-07 07:03:00.123456789Z",
        "2026-04-07t07:03:00.123456789z",
        "2026-04-07T07:03:00.123456789+00:00",
        "2026-04-07T07:03:00.123456789-00:00",
    ];
    for text in zoned {
        let got = parse(&TimeFormat::Iso(IsoProfile::GROK), text.as_bytes(), &d).unwrap();
        assert_eq!(
            got.timestamp,
            utc("2026-04-07T07:03:00.123456789Z"),
            "{text}"
        );
        assert!(got.offset.is_some(), "{text}");
    }
    for text in ["2026-04-07 07:03:00", "2026-04-07T07:03:00"] {
        let got = parse(&TimeFormat::Iso(IsoProfile::GROK), text.as_bytes(), &d).unwrap();
        assert_eq!(
            (got.timestamp, got.offset),
            (utc("2026-04-07T07:03:00Z"), None)
        );
    }
    let refused: &[(&str, &str)] = &[
        ("", "Shape"),
        ("2026-04-07", "Shape"),
        ("2026-04-07X07:03:00", "Shape"),
        ("2026-04-07T", "Shape"),
        ("2026-04-07T07", "Shape"),
        ("2026-13-07 07:03:00", "Range"),
        ("2026-02-29 07:03:00", "Range"),
        ("2026-04-31 07:03:00", "Range"),
        ("2026-04-07 24:00:00", "Range"),
        ("2026-04-07 07:03:61", "Shape"),
        ("2026-04-07 07:03:", "Shape"),
        ("2026-04-07 07:03:00.", "Shape"),
        ("2026-04-07 07:03:00+24:00", "Shape"),
        ("2026-04-07 07:03:00+10:60", "Shape"),
        ("2026-04-07 07:03:00+1", "Shape"),
        ("2026-04-07 07:03:00+10:", "Shape"),
        ("2026-04-07 07:03:00+10:00 ", "Shape"),
        ("2026-04-07 07:03:00Zz", "Shape"),
        ("2026-04-07 07:03:00 UTC", "Shape"),
        ("2026-1\u{e9}-7 07:03:00", "Shape"),
        (
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            "Shape",
        ),
    ];
    for &(text, want) in refused {
        let kind = match parse(&TimeFormat::Iso(IsoProfile::GROK), text.as_bytes(), &d) {
            Err(TimeError::Shape(_)) => "Shape",
            Err(TimeError::Range(_)) => "Range",
            other => panic!("{text:?}: {other:?}"),
        };
        assert_eq!(kind, want, "{text:?}");
    }
    assert!(
        parse_time(
            &TimeFormat::Iso(IsoProfile::GROK),
            b"2024-02-29 07:03:00",
            &d
        )
        .is_ok()
    );
}

/// Free-form timestamps from dateparser 0.3.1, each read with a declared format.
#[test]
fn common_shapes_read_with_a_declared_format() {
    let d = TimeDefaults {
        zone: TimeZone::UTC,
        year: Some(2026),
        now: None,
        ..TimeDefaults::default()
    };
    let rows: &[(&str, &str, &str)] = &[
        // `%:::z` reads an offset of hours alone, as PostgreSQL writes it.
        (
            "%Y-%m-%d %H:%M:%S%:::z",
            "2019-11-29 08:08:05-08",
            "2019-11-29T16:08:05Z",
        ),
        (
            "%Y-%m-%d %H:%M%:::z",
            "2019-11-29 08:08-08",
            "2019-11-29T16:08:00Z",
        ),
        (
            "%Y-%m-%d %H:%M:%S%.f%:::z",
            "2021-05-02 23:31:36.0741-07",
            "2021-05-03T06:31:36.0741Z",
        ),
        (
            "%Y-%m-%d %H:%M:%S%:::z",
            "2021-05-02 23:31:36+05:30",
            "2021-05-02T18:01:36Z",
        ),
        (
            "%Y-%m-%d %I:%M:%S %p",
            "2014-04-26 05:24:37 PM",
            "2014-04-26T17:24:37Z",
        ),
        (
            "%Y-%m-%d %H:%M:%S %:z",
            "2014-04-26 13:13:44 +09:00",
            "2014-04-26T04:13:44Z",
        ),
        (
            "%Y-%m-%d %H:%M:%S %z",
            "2014-04-26 13:13:43 +0800",
            "2014-04-26T05:13:43Z",
        ),
        (
            "%Y-%m-%d %H:%M:%S%.f %z",
            "2012-08-03 18:31:59.257000000 +0000",
            "2012-08-03T18:31:59.257Z",
        ),
        // A zone abbreviation is a literal: CST names three zones, so `%Z` reads none.
        (
            "%Y-%m-%d %H:%M:%S UTC",
            "2014-12-16 06:20:00 UTC",
            "2014-12-16T06:20:00Z",
        ),
        ("%Y-%m-%d", "2021-02-21", "2021-02-21T00:00:00Z"),
        (
            "%B %d, %Y %I:%M:%S %p",
            "May 8, 2009 5:57:51 PM",
            "2009-05-08T17:57:51Z",
        ),
        (
            "%B %d, %Y %I:%M%p",
            "September 17, 2012 10:09am",
            "2012-09-17T10:09:00Z",
        ),
        (
            "%B %d, %Y, %H:%M:%S",
            "September 17, 2012, 10:10:09",
            "2012-09-17T10:10:09Z",
        ),
        ("%b %d, %Y", "oct 7, 1970", "1970-10-07T00:00:00Z"),
        ("%b. %d, %y", "oct. 7, 70", "1970-10-07T00:00:00Z"),
        ("%Y-%b-%d", "2021-Feb-21", "2021-02-21T00:00:00Z"),
        (
            "%d %b %Y %H:%M:%S%.f",
            "14 May 2019 19:11:40.164",
            "2019-05-14T19:11:40.164Z",
        ),
        (
            "%d %b %Y, %H:%M",
            "12 Feb 2006, 19:17",
            "2006-02-12T19:17:00Z",
        ),
        ("%d %B %Y", "03 February 2013", "2013-02-03T00:00:00Z"),
        ("%m/%d/%y %H:%M", "4/8/14 22:05", "2014-04-08T22:05:00Z"),
        (
            "%m/%d/%Y %I:%M:%S %p",
            "8/8/1965 12:00:00 AM",
            "1965-08-08T00:00:00Z",
        ),
        (
            "%m/%d/%Y %H:%M:%S%.f",
            "03/19/2012 10:11:59.3186369",
            "2012-03-19T10:11:59.3186369Z",
        ),
        (
            "%Y/%m/%d %H:%M:%S",
            "2014/4/02 03:00:51",
            "2014-04-02T03:00:51Z",
        ),
        ("%m.%d.%y", "08.21.71", "1971-08-21T00:00:00Z"),
        ("%b %d %H:%M:%S", "May 27 02:45:27", "2026-05-27T02:45:27Z"),
    ];
    let failed: Vec<String> = rows
        .iter()
        .filter_map(|(fmt, input, want)| {
            let got = parse_time(&strptime_jiff(fmt), input.as_bytes(), &d);
            (got.as_ref().ok() != Some(&utc(want))).then(|| format!("{fmt:?} {input:?}: {got:?}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn other_tools_formats_translate_to_the_right_instant() {
    use StrptimeDialect::{Ctime, Jiff, PercentL, PercentN};
    let d = TimeDefaults {
        zone: TimeZone::UTC,
        year: Some(2026),
        now: None,
        ..TimeDefaults::default()
    };
    let rows: &[(StrptimeDialect, &str, &str, &str)] = &[
        (
            PercentL,
            "%Y-%m-%dT%H:%M:%S.%L%z",
            "2026-11-26T11:22:33.456+1100",
            "2026-11-26T00:22:33.456Z",
        ),
        (
            Ctime,
            "%Y-%m-%d %H:%M:%S.%L %j",
            "2026-11-26 11:22:33.5 +11:00",
            "2026-11-26T00:22:33.5Z",
        ),
        (
            Ctime,
            "%q/%g/%Y %l:%M %p",
            "11/6/2026 3:04 PM",
            "2026-11-06T15:04:00Z",
        ),
        (
            Ctime,
            "%o/%d/%Y %H:%M:%S %i",
            " 1/02/2026 10:00:00 -05",
            "2026-01-02T15:00:00Z",
        ),
        (
            Ctime,
            "%D %T %w",
            "01/02/2026 10:00:00 +053000",
            "2026-01-02T04:30:00Z",
        ),
        (
            Ctime,
            "%c",
            "Mon Jan 05 15:04:05 2026",
            "2026-01-05T15:04:05Z",
        ),
        (
            PercentN,
            "%Y-%m-%d %H:%M:%S.%3N %z",
            "2026-11-26 11:22:33.123 -0500",
            "2026-11-26T16:22:33.123Z",
        ),
        (
            PercentN,
            "%d/%m/%Y %H:%M:%S.%Q",
            "26/11/2026 11:22:33.250",
            "2026-11-26T11:22:33.25Z",
        ),
        (
            PercentN,
            "%s.%6N",
            "1764116553.123456",
            "2025-11-26T00:22:33.123456Z",
        ),
        // jiff's `%j` is the day of the year, where Ctime's is an offset.
        (Jiff, "%Y %j", "2026 060", "2026-03-01T00:00:00Z"),
        (Jiff, "%s.%f", "-1.5", "1969-12-31T23:59:58.5Z"),
        (Jiff, "%s.%f", "-0.5", "1969-12-31T23:59:59.5Z"),
        (Jiff, "%s.%f", "0.5", "1970-01-01T00:00:00.5Z"),
        (Jiff, "ts=%s.%f", "ts=-0.5", "1969-12-31T23:59:59.5Z"),
        // The defaults' year is a day of the year's too.
        (Jiff, "%j %H:%M", "060 12:00", "2026-03-01T12:00:00Z"),
    ];
    let failed: Vec<String> = rows
        .iter()
        .filter_map(|&(dialect, fmt, input, want)| {
            let got = TimeFormat::strptime(dialect, fmt)
                .map_err(|e| e.to_string())
                .and_then(|f| parse_time(&f, input.as_bytes(), &d).map_err(|e| e.to_string()));
            (got.as_ref().ok() != Some(&utc(want)))
                .then(|| format!("{dialect:?} {fmt:?} {input:?}: {got:?}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");

    let refused = |dialect, fmt| match TimeFormat::strptime(dialect, fmt) {
        Err(FormatError::Directive(spec)) => spec,
        other => panic!("{fmt}: {other:?}"),
    };
    assert_eq!(refused(PercentN, "%Y %Z"), "%Z");
    assert_eq!(refused(PercentN, "%s %Ez"), "%E");
    assert_eq!(refused(PercentN, "%c"), "%c");
    assert_eq!(refused(PercentL, "%H:%M %"), "%");
}

/// A directive jiff can't read fails the build, in jiff's own dialect as in
/// the others, and a render format still writes what jiff writes.
#[test]
fn a_strptime_format_jiff_cannot_read_fails_at_build() {
    use StrptimeDialect::{Ctime, Jiff, PercentL};
    for (dialect, format, spec) in [
        (Jiff, "%?", "%?"),
        (Jiff, "%Y-%m-%d %Z", "%Z"),
        (Jiff, "%H:%M %c", "%c"),
        (Jiff, "%Y %Ez", "%E"),
        (Jiff, "%Y %", "%"),
        (PercentL, "%H %+", "%+"),
        (Ctime, "%Y-%m-%d %k %!", "%!"),
    ] {
        assert!(
            matches!(
                TimeFormat::strptime(dialect, format),
                Err(FormatError::Directive(ref got)) if got == spec
            ),
            "{dialect:?} {format}"
        );
    }
    for format in [
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%d/%b/%Y:%H:%M:%S %z",
        "%s.%f",
        "100%% at %Y %Q",
        "no directives",
    ] {
        assert!(TimeFormat::strptime(Jiff, format).is_ok(), "{format}");
    }
    assert!(RenderFormat::strftime(Jiff, "%c %Z").is_ok());
}

#[test]
fn bad_timestamps_say_why() {
    let d = plus_ten();
    let shape = |f: TimeFormat, s: &str| {
        matches!(parse_time(&f, s.as_bytes(), &d), Err(TimeError::Shape(_)))
    };
    // A label reads as "not" and the label.
    for (format, text, said) in [
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "x",
            "not an ISO 8601 timestamp",
        ),
        (TimeFormat::Syslog, "x", "not a syslog timestamp"),
        (TimeFormat::HttpDate, "x", "not an HTTP date"),
    ] {
        let error = parse_time(&format, text.as_bytes(), &d).unwrap_err();
        assert_eq!(error.to_string(), said);
    }
    assert!(shape(
        TimeFormat::Iso(IsoProfile::GROK),
        "2026-11-26T11:22:33 trailing"
    ));
    assert!(shape(TimeFormat::HttpDate, "26/Nov/2026:11:22:33 +11"));
    assert!(shape(TimeFormat::Epoch(EpochUnit::Seconds), "12a"));
    assert!(shape(TimeFormat::Epoch(EpochUnit::Seconds), ""));
    assert!(matches!(
        parse_time(
            &TimeFormat::Iso(IsoProfile::GROK),
            b"2026-11-31T00:00:00Z",
            &d
        ),
        Err(TimeError::Range(_))
    ));
    assert!(matches!(
        parse_time(
            &TimeFormat::Syslog,
            b"Nov  6 08:01:02",
            &TimeDefaults::default()
        ),
        Err(TimeError::NoYear)
    ));
    assert!(matches!(
        parse_time(
            &strptime_jiff("%b %d %H:%M:%S"),
            b"May 27 02:45:27",
            &TimeDefaults::default()
        ),
        Err(TimeError::NoYear)
    ));
}

#[cfg(feature = "time-tz")]
#[test]
fn a_named_zone_follows_its_daylight_saving() {
    let sydney = TimeDefaults {
        zone: TimeZone::get("Australia/Sydney").unwrap(),
        year: Some(2026),
        now: None,
        ..TimeDefaults::default()
    };
    let at = |format: &TimeFormat, text: &str| {
        parse_time(format, text.as_bytes(), &sydney)
            .unwrap()
            .to_string()
    };
    // AEDT, +11, in January, and AEST, +10, in July.
    assert_eq!(
        at(&TimeFormat::Iso(IsoProfile::GROK), "2026-01-15 10:00:00"),
        "2026-01-14T23:00:00Z"
    );
    assert_eq!(
        at(&TimeFormat::Iso(IsoProfile::GROK), "2026-07-15 10:00:00"),
        "2026-07-15T00:00:00Z"
    );
    assert_eq!(
        at(&TimeFormat::Syslog, "Jul 15 10:00:00"),
        "2026-07-15T00:00:00Z"
    );
    // An offset in the text wins over the zone.
    assert_eq!(
        at(&TimeFormat::Iso(IsoProfile::GROK), "2026-01-15T10:00:00Z"),
        "2026-01-15T10:00:00Z"
    );
    // A zone named in the text wins over the default.
    let utc = strptime_jiff("%Y-%m-%d %H:%M %Q");
    assert_eq!(
        parse_time(
            &utc,
            b"2026-01-15 10:00 Asia/Tokyo",
            &TimeDefaults::default()
        )
        .unwrap()
        .to_string(),
        "2026-01-15T01:00:00Z"
    );
    // An unknown zone outranks a bad date.
    let both_bad = parse_time(
        &strptime_jiff("%F %T %Q"),
        b"2025-02-29 12:00:00 Nowhere/Atlantis",
        &TimeDefaults::default(),
    );
    assert!(
        matches!(both_bad, Err(TimeError::Zone(ZoneError::Unknown))),
        "{both_bad:?}"
    );
}

/// With no year set, a year-less timestamp takes the year nearest the time
/// it was read: across New Year a December line is last year's.
#[test]
fn a_timestamp_with_no_year_takes_the_nearest_year() {
    let read_at = |now: &str| TimeDefaults {
        zone: TimeZone::UTC,
        year: None,
        now: Some(utc(now)),
        ..TimeDefaults::default()
    };
    let rows = [
        (
            "Dec 31 23:59:58",
            "2027-01-01T00:00:03Z",
            "2026-12-31T23:59:58Z",
        ),
        (
            "Jan  1 00:00:02",
            "2026-12-31T23:59:59Z",
            "2027-01-01T00:00:02Z",
        ),
        (
            "Nov 27 13:55:36",
            "2026-11-27T14:00:00Z",
            "2026-11-27T13:55:36Z",
        ),
        (
            "Jun 15 12:00:00",
            "2026-11-27T14:00:00Z",
            "2026-06-15T12:00:00Z",
        ),
        // A November line read in March is 91 days from last year's and 274 from this year's.
        (
            "Nov 30 10:00:00",
            "2026-03-01T00:00:00Z",
            "2025-11-30T10:00:00Z",
        ),
        // 15 March is 266 days behind 6 December and 99 ahead: a backfill needs `year`.
        (
            "Mar 15 08:00:01",
            "2026-12-06T00:00:00Z",
            "2027-03-15T08:00:01Z",
        ),
        // December 31 is 182 days before July 1 and 183 after it. Comparing
        // the 28th instead puts it 1 day nearer the next one.
        (
            "Dec 31 00:00:00",
            "2026-07-01T00:00:00Z",
            "2025-12-31T00:00:00Z",
        ),
        (
            "Dec 28 00:00:00",
            "2026-06-28T00:00:00Z",
            "2025-12-28T00:00:00Z",
        ),
        // No common year has a February 29: the nearest leap year does.
        (
            "Feb 29 12:00:00",
            "2026-03-01T00:00:00Z",
            "2028-02-29T12:00:00Z",
        ),
        (
            "Feb 29 12:00:00",
            "2027-12-01T00:00:00Z",
            "2028-02-29T12:00:00Z",
        ),
        // 1900 and 2100 are common years, so the leap years round them are 8 years apart.
        (
            "Feb 29 12:00:00",
            "1900-01-01T00:00:00Z",
            "1896-02-29T12:00:00Z",
        ),
        (
            "Feb 29 12:00:00",
            "1900-12-31T00:00:00Z",
            "1904-02-29T12:00:00Z",
        ),
        (
            "Feb 29 12:00:00",
            "2100-02-28T00:00:00Z",
            "2096-02-29T12:00:00Z",
        ),
        (
            "Feb 29 12:00:00",
            "2100-03-01T00:00:00Z",
            "2104-02-29T12:00:00Z",
        ),
    ];
    for (text, now, want) in rows {
        let got = parse_time(&TimeFormat::Syslog, text.as_bytes(), &read_at(now)).unwrap();
        assert_eq!(got, utc(want), "{text} read at {now}");
    }
    let got = parse_time(
        &strptime_jiff("%b %d %H:%M:%S"),
        b"Dec 31 23:59:58",
        &read_at("2027-01-01T00:00:03Z"),
    )
    .unwrap();
    assert_eq!(got, utc("2026-12-31T23:59:58Z"));
    // A set year wins, and with neither it's an error, as before.
    let both = TimeDefaults {
        year: Some(2020),
        ..read_at("2027-01-01T00:00:03Z")
    };
    assert_eq!(
        parse_time(&TimeFormat::Syslog, b"Dec 31 23:59:58", &both).unwrap(),
        utc("2020-12-31T23:59:58Z")
    );
    assert!(matches!(
        parse_time(
            &TimeFormat::Syslog,
            b"Dec 31 23:59:58",
            &TimeDefaults::default()
        ),
        Err(TimeError::NoYear)
    ));
}

fn at_hours(hours: i8, year: i16) -> TimeDefaults {
    TimeDefaults {
        zone: TimeZone::fixed(Offset::from_hours(hours).unwrap()),
        year: Some(year),
        now: None,
        ..TimeDefaults::default()
    }
}

fn java(pattern: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::Java, pattern).unwrap()
}

/// `yy` reads 2000 to 2099 as java.time's base 2000 does, and an offset's
/// minutes and seconds stop at 59.
#[test]
fn java_two_digit_years_and_offset_parts_read_as_java_time_does() {
    let d = TimeDefaults::default();
    for (pattern, input, want) in [
        ("dd/MM/yy", "31/12/99", Some("2099-12-31T00:00:00Z")),
        ("dd/MM/yy", "01/01/00", Some("2000-01-01T00:00:00Z")),
        ("dd/MM/yy", "15/06/69", Some("2069-06-15T00:00:00Z")),
        (
            "yy-MM-dd HH:mmXXX",
            "24-01-01 10:00+01:59",
            Some("2024-01-01T08:01:00Z"),
        ),
        ("yy-MM-dd HH:mmXXX", "24-01-01 10:00+01:99", None),
        ("yy-MM-dd HH:mmXX", "24-01-01 10:00+0160", None),
        (
            "yy-MM-dd HH:mmXXXXX",
            "24-01-01 10:00+01:00:59",
            Some("2024-01-01T08:59:01Z"),
        ),
        ("yy-MM-dd HH:mmXXXXX", "24-01-01 10:00+01:00:60", None),
    ] {
        let got = parse_time(&java(pattern), input.as_bytes(), &d).ok();
        assert_eq!(got, want.map(utc), "{pattern} {input}");
    }
}

/// `yyyy` needs four digits of its own, and an hour of the day takes no `a` on the other side of
/// noon, as java.time reads them.
#[test]
fn v4_java_wide_year_needs_its_own_four_digits() {
    let d = TimeDefaults::default();
    let fraction = "yyyy-MM-dd HH:mm:ss.SSSS";
    let meridiem = "yyyy-MM-dd HH:mm:ss a";
    // the pattern, the text and its instant, none for a refusal
    let rows: &[(&str, &str, Option<&str>)] = &[
        (
            fraction,
            "0023-01-01 00:00:00.0000",
            Some("0023-01-01T00:00:00Z"),
        ),
        (fraction, "23-01-01 00:00:00.0000", None),
        (fraction, "23-01-01 00:00:00.0023", None),
        (fraction, "-23-01-01 00:00:00.0023", None),
        (fraction, "-023-01-01 00:00:00.0023", None),
        ("yyyy G", "0023 BC", Some("-000022-01-01T00:00:00Z")),
        ("yyyy G", "23 BC", None),
        (meridiem, "2026-01-01 14:30:00 AM", None),
        (meridiem, "2026-01-01 02:30:00 PM", None),
        (meridiem, "2026-01-01 12:30:00 AM", None),
        (
            meridiem,
            "2026-01-01 14:30:00 PM",
            Some("2026-01-01T14:30:00Z"),
        ),
        (
            meridiem,
            "2026-01-01 02:30:00 am",
            Some("2026-01-01T02:30:00Z"),
        ),
        (
            "yyyy-MM-dd a kk:mm",
            "2026-01-01 AM 24:30",
            Some("2026-01-01T00:30:00Z"),
        ),
        ("yyyy-MM-dd a kk:mm", "2026-01-01 PM 24:30", None),
        (
            "yyyy-MM-dd hh:mm:ss a",
            "2026-01-01 02:30:00 PM",
            Some("2026-01-01T14:30:00Z"),
        ),
    ];
    for &(pattern, input, want) in rows {
        let got = parse_time(&java(pattern), input.as_bytes(), &d);
        assert_eq!(got.ok(), want.map(utc), "{pattern} {input}: {got:?}");
    }
}

/// A region id that names no zone, or isn't spelled as the database spells it, stops a list, with
/// a year in the stamp or none and with an offset beside the id or none.
#[cfg(feature = "time-tz")]
#[test]
fn v4_java_unknown_zone_is_a_zone_error() {
    let d = TimeDefaults {
        now: Some(utc("2026-06-01T00:00:00Z")),
        ..TimeDefaults::default()
    };
    for (pattern, input, reads) in [
        (
            "MMM dd HH:mm:ss VV",
            "Jan 01 00:00:00 Mars/Olympus_Mons",
            "MMM dd HH:mm:ss 'Mars/Olympus_Mons'",
        ),
        (
            "MMM dd HH:mm:ss VV",
            "Jan 01 00:00:00 australia/sydney",
            "MMM dd HH:mm:ss 'australia/sydney'",
        ),
        (
            "yyyy-MM-dd VV XXX",
            "2026-01-02 Mars/Olympus_Mons +00:00",
            "yyyy-MM-dd 'Mars/Olympus_Mons +00:00'",
        ),
        (
            "yyyy-MM-dd[ VV][ XXX]",
            "2026-01-02 Mars/Olympus_Mons +00:00",
            "yyyy-MM-dd 'Mars/Olympus_Mons +00:00'",
        ),
        (
            "yyyy-MM-dd XXX VV",
            "2026-01-02 +00:00 Mars/Olympus_Mons",
            "yyyy-MM-dd '+00:00 Mars/Olympus_Mons'",
        ),
    ] {
        let (named, literal) = (java(pattern), java(reads));
        assert!(parse(&literal, input.as_bytes(), &d).is_ok(), "{reads}");
        let got = parse(&named, input.as_bytes(), &d);
        let unknown = Err(TimeError::Zone(ZoneError::Unknown));
        assert_eq!(got, unknown, "{pattern} {input}");
        let got = parse_any(&[named, literal], input.as_bytes(), &d);
        assert_eq!(got, unknown, "{pattern} {input}");
    }
    // A pattern the text doesn't fit says nothing of the name in it.
    let formats = [
        java("yyyy-MM-dd VV XXX 'end'"),
        java("yyyy-MM-dd 'Mars/Olympus_Mons +00:00'"),
    ];
    let input = b"2026-01-02 Mars/Olympus_Mons +00:00";
    let got = parse_any(&formats, input, &d);
    assert_eq!(got, parse(&formats[1], input, &d));
    assert!(got.is_ok(), "{got:?}");
    let named = java("MMM dd HH:mm:ss VV");
    let got = parse_time(&named, b"Jan 01 00:00:00 Australia/Sydney", &d);
    assert_eq!(got, Ok(utc("2025-12-31T13:00:00Z")));
}

const FRACTIONS: &str =
    "dd-MM-yyyy HH:mm:ss[.SSSSSSSSS][.SSSSSSSS][.SSSSSSS][.SSSSSS][.SSSSS][.SSSS][.SSS][.SS][.S]X";
const OPTIONAL_PARTS: &str = "[EEE, ]MMM [ ]d[, yyyy] HH:mm:ss[.SSS][ z]";

/// Java-style patterns and inputs from a consumer's date processor tests, each
/// to its UTC instant. `None` is a miss. The zone is the default for a text
/// with none, in hours east.
const JAVA_ROWS: &[(&str, &str, i8, Option<&str>)] = &[
    ("yyyy-MM-dd", "2024-12-15", 0, Some("2024-12-15T00:00:00Z")),
    ("yyyy-MM-dd", "not a date", 0, None),
    ("yyyy-MM-dd", "2024-12-15 extra", 0, None),
    ("yyyy-MM-dd", "", 0, None),
    ("yyyy-MM-dd", "2024-13-01", 0, None),
    ("yyyy-MM-dd", "2024-11-31", 0, None),
    (
        "yyyy-MM-dd HH:mm:ss",
        "2024-12-15 09:30:00",
        0,
        Some("2024-12-15T09:30:00Z"),
    ),
    // A time with no date is 1 January of the default year.
    (
        "HH:mm:ss.SSS",
        "18:32:29.495",
        0,
        Some("2026-01-01T18:32:29.495Z"),
    ),
    ("HH:mm:ss", "09:30:00", 0, Some("2026-01-01T09:30:00Z")),
    ("HH:mm:ss", "09:30:00", 11, Some("2025-12-31T22:30:00Z")),
    // `G` reads the era, and a `BC` year counts back from year 0.
    ("yyyy G", "0044 BC", 0, Some("-000043-01-01T00:00:00Z")),
    ("G yyyy", "BC 0001", 0, Some("0000-01-01T00:00:00Z")),
    ("yyyy G", "0044 AD", 0, Some("0044-01-01T00:00:00Z")),
    ("yyyy G", "0044 CE", 0, None),
    // `k` is the clock hour, 1 to 24, and the 24th is hour 0 of the same date.
    (
        "kk:mm yyyy-MM-dd",
        "24:30 2026-11-30",
        0,
        Some("2026-11-30T00:30:00Z"),
    ),
    (
        "kk:mm yyyy-MM-dd",
        "01:30 2026-11-30",
        0,
        Some("2026-11-30T01:30:00Z"),
    ),
    ("kk:mm yyyy-MM-dd", "00:30 2026-11-30", 0, None),
    ("kk:mm yyyy-MM-dd", "25:00 2026-11-30", 0, None),
    ("k:mm", "24:00", 0, Some("2026-01-01T00:00:00Z")),
    ("HH:mm:ss", "not a time", 0, None),
    // `h` with no `a` resolves no hour, so the time is midnight at the offset.
    (
        "yyyy-MM-dd'T'hh:mm:ssXXX",
        "2022-08-23T04:26:41-07:00",
        0,
        Some("2022-08-23T07:00:00Z"),
    ),
    (
        "yyyy-MM-dd'T'hh:mm:ssXXX",
        "2022-09-14T07:33:52-07:00",
        0,
        Some("2022-09-14T07:00:00Z"),
    ),
    (
        "yyyy-MM-dd'T'hh:mm:ss aXXX",
        "2022-08-23T04:26:41 PM-07:00",
        0,
        Some("2022-08-23T23:26:41Z"),
    ),
    (
        "MMM d HH:mm:ss",
        "Jun 11 09:30:00",
        0,
        Some("2026-06-11T09:30:00Z"),
    ),
    (
        "MMM dd yyyy HH:mm:ss",
        "Nov 30 2026 10:00:01",
        0,
        Some("2026-11-30T10:00:01Z"),
    ),
    (
        FRACTIONS,
        "29-02-2024 10:17:36-0700",
        0,
        Some("2024-02-29T17:17:36Z"),
    ),
    (
        FRACTIONS,
        "29-02-2024 10:17:36.125-0700",
        0,
        Some("2024-02-29T17:17:36.125Z"),
    ),
    (
        "yyyy-MM-dd' 'HH:mm:ss' 'v",
        "2022-10-07 10:24:39 +00:00",
        0,
        Some("2022-10-07T10:24:39Z"),
    ),
    // The week-based year names no month or day: the Sunday before 1 January.
    (
        "YYYY-dd-MM HH:mm:ss",
        "2020-01-16 08:00:31",
        0,
        Some("2019-12-29T08:00:31Z"),
    ),
    ("YYYY-dd-MM HH:mm:ss", "2020-1-16 08:00:31", 0, None),
    // Joda's `YYYY` was the year. Here every record gets the Sunday before 1 January.
    (
        "YYYY-MM-dd HH:mm:ss",
        "2026-11-30 10:00:00",
        0,
        Some("2025-12-28T10:00:00Z"),
    ),
    // A fraction with no second resolves no time.
    (
        "yyyy-MM-dd:HH:mm.SSSz",
        "2019-01-01:01:01.000Z",
        0,
        Some("2019-01-01T00:00:00Z"),
    ),
    (
        "yyyy-MM-dd:HH:mm:ss.SSSz",
        "2019-01-01:01:01:02.000Z",
        0,
        Some("2019-01-01T01:01:02Z"),
    ),
    (
        OPTIONAL_PARTS,
        "Jul  9 04:05:06",
        0,
        Some("2026-07-09T04:05:06Z"),
    ),
    (
        OPTIONAL_PARTS,
        "Mar 14, 2021 09:26:53",
        0,
        Some("2021-03-14T09:26:53Z"),
    ),
    (
        OPTIONAL_PARTS,
        "Sun, Mar 14, 2021 19:26:53.5 AEST",
        0,
        Some("2021-03-14T09:26:53.5Z"),
    ),
    // `X` reads zero as `Z`, and only where the pattern names an offset.
    (
        "yyyy-MM-dd'T'HH:mm:ss.SSSX",
        "2024-06-12T21:37:44.254Z",
        0,
        Some("2024-06-12T21:37:44.254Z"),
    ),
    (
        "yyyy-MM-dd'T'HH:mm:ssX",
        "2024-06-12T21:37:44Z",
        0,
        Some("2024-06-12T21:37:44Z"),
    ),
    (
        "yyyy-MM-dd'T'HH:mm:ssXXX",
        "2024-06-12T21:37:44Z",
        0,
        Some("2024-06-12T21:37:44Z"),
    ),
    (
        "yyyy-MM-dd'T'HH:mm:ssXXX",
        "2024-06-12T21:37:44+05:30",
        0,
        Some("2024-06-12T16:07:44Z"),
    ),
    ("yyyy-MM-dd'T'HH:mm:ss", "2024-06-12T21:37:44Z", 0, None),
    ("yyyy-MM-dd'T'HH:mm:ssxxx", "2024-06-12T21:37:44Z", 0, None),
    (
        "yyyy-MM-dd'T'HH:mm:ssXXX",
        "2024-06-12T21:37:44+25:00",
        0,
        None,
    ),
    (
        "yyyy MMM d HH:mm:ss zzz",
        "2023 Aug  9 12:41:27 UTC",
        0,
        Some("2023-08-09T12:41:27Z"),
    ),
    (
        "yyyy MMM d HH:mm:ss",
        "2023 Apr  7 09:36:56",
        0,
        Some("2023-04-07T09:36:56Z"),
    ),
    (
        "yyyy MMM d HH:mm:ss",
        "2023 Aug 9 12:41:27",
        10,
        Some("2023-08-09T02:41:27Z"),
    ),
    ("yyyy MMM d HH:mm:ss", "not a date", 0, None),
    // An offset in the text wins over the default zone.
    (
        "yyyy-MM-dd HH:mm:ss Z",
        "2023-08-09 12:41:27 -0500",
        10,
        Some("2023-08-09T17:41:27Z"),
    ),
    (
        "yyyy-MM-dd HH:mm:ss z",
        "2023-09-18 18:44:29\u{a0}AEST",
        0,
        Some("2023-09-18T08:44:29Z"),
    ),
    (
        "yyyy-MM-dd HH:mm:ss z",
        "2023-09-18 18:44:29 \u{e9}AEST",
        0,
        None,
    ),
    ("yyyy-MM-dd HH:mm:ss z", "2023-09-18 18:44:29 XYZ", 0, None),
    (
        "yyyy-MM-dd HH:mm:ss z",
        "2013-07-01 11:27:23 PST",
        0,
        Some("2013-07-01T19:27:23Z"),
    ),
    (
        "'abcdefghi\u{3a9}'yyyy-MM-dd HH:mm:ss",
        "abcdefghi\u{3a9}2024-12-15 09:30:00",
        10,
        Some("2024-12-14T23:30:00Z"),
    ),
    (
        "yyyy-MM-dd'%H'HH:mm:ss",
        "2024-12-15%H09:30:00",
        0,
        Some("2024-12-15T09:30:00Z"),
    ),
    // `n` is a count of nanoseconds, not a fraction.
    (
        "yyyy-MM-dd HH:mm:ss.n Z z",
        "2025-08-21 05:47:13.8315207 +0000 UTC",
        0,
        Some("2025-08-21T05:47:13.008315207Z"),
    ),
    ("yyyy-MM-dd HH:mm:ss.n", "2025-08-21 05:47:13.", 0, None),
    // `N` is the nanosecond of the day, which any clock beside it has to agree with.
    (
        "yyyy-MM-dd N",
        "2026-12-09 3600000000005",
        0,
        Some("2026-12-09T01:00:00.000000005Z"),
    ),
    ("yyyy-MM-dd N", "2026-12-09 86400000000000", 0, None),
    ("yyyy-MM-dd HH N", "2026-12-09 02 3600000000005", 0, None),
    // The order makes no odds.
    ("yyyy-MM-dd N HH", "2026-12-09 3600000000005 05", 0, None),
    (
        "yyyy-MM-dd N HH",
        "2026-12-09 3600000000005 01",
        0,
        Some("2026-12-09T01:00:00.000000005Z"),
    ),
    ("yyyy-MM-dd N.SSS", "2026-12-09 3600000000005.123", 0, None),
    (
        "yyyy-MM-dd N.SSS",
        "2026-12-09 3600123000000.123",
        0,
        Some("2026-12-09T01:00:00.123Z"),
    ),
    ("yyyy-MM-dd N ss", "2026-12-09 3600000000000 01", 0, None),
    // `hh` with an `a` is the hour of the day, and with none the 12-hour
    // clock's, which the time `N` gave is kept beside.
    (
        "yyyy-MM-dd hh N a",
        "2026-12-09 01 46800000000000 PM",
        0,
        Some("2026-12-09T13:00:00Z"),
    ),
    (
        "yyyy-MM-dd hh N a",
        "2026-12-09 01 46800000000000 AM",
        0,
        None,
    ),
    ("yyyy-MM-dd N a", "2026-12-09 3600000000000 PM", 0, None),
    (
        "yyyy-MM-dd hh N",
        "2026-12-09 01 3600000000000",
        0,
        Some("2026-12-09T01:00:00Z"),
    ),
    (
        "yyyy-MM-dd hh N",
        "2026-12-09 01 46800000000000",
        0,
        Some("2026-12-09T13:00:00Z"),
    ),
    (
        "yyyy-MM-dd hh N",
        "2026-12-09 12 43200000000000",
        0,
        Some("2026-12-09T12:00:00Z"),
    ),
    ("yyyy-MM-dd hh N", "2026-12-09 02 3600000000000", 0, None),
    (
        "yyyy-MM-dd hh HH N",
        "2026-12-09 01 13 3600000000000",
        0,
        None,
    ),
    // Four letters need four digits of their own, and a year agrees with its year of era.
    ("y yyyy", "23 0023", 0, Some("0023-01-01T00:00:00Z")),
    ("yyyy y", "0023 23", 0, Some("0023-01-01T00:00:00Z")),
    (
        "y yyy yyyy-MM-dd",
        "23 023 0023-05-01",
        0,
        Some("0023-05-01T00:00:00Z"),
    ),
    ("y yyyy", "23 23", 0, None),
    (
        "uuuu yyyy G",
        "0000 0001 BC",
        0,
        Some("0000-01-01T00:00:00Z"),
    ),
    ("uuuu yyyy G", "0000 0002 BC", 0, None),
    ("uuuu yyyy G", "0000 0001 AD", 0, None),
    (
        "yyyy uuuu G",
        "0001 0000 BC",
        0,
        Some("0000-01-01T00:00:00Z"),
    ),
    ("uuuu yyyy", "0000 0001", 0, Some("0000-01-01T00:00:00Z")),
    ("yyyy uuuu", "0001 0000", 0, Some("0000-01-01T00:00:00Z")),
    (
        "uuuu yyyy",
        "-2025 2026",
        0,
        Some("-002025-01-01T00:00:00Z"),
    ),
    ("yyyy yyyy", "0000 0001", 0, None),
    ("uuuu uuuu", "0000 0001", 0, None),
    ("yyyy yy", "-2025 26", 0, None),
    // An `h` past 12 is an hour of the day, and one `h` has to equal another.
    ("yyyy-MM-dd hh HH", "2026-12-09 13 01", 0, None),
    ("yyyy-MM-dd HH hh", "2026-12-09 01 13", 0, None),
    (
        "yyyy-MM-dd HH hh",
        "2026-12-09 13 13",
        0,
        Some("2026-12-09T13:00:00Z"),
    ),
    (
        "yyyy-MM-dd HH hh",
        "2026-12-09 00 12",
        0,
        Some("2026-12-09T00:00:00Z"),
    ),
    ("yyyy-MM-dd hh h HH", "2026-12-09 01 13 13", 0, None),
    ("yyyy-MM-dd hh N", "2026-12-09 13 3600000000000", 0, None),
    (
        "yyyy-MM-dd DDD",
        "2026-01-02 002",
        0,
        Some("2026-01-02T00:00:00Z"),
    ),
    ("yyyy-MM-dd DDD", "2026-01-02 003", 0, None),
    ("DDD yyyy-MM-dd", "061 2024-03-02", 0, None),
    ("yyyy-MM DDD", "2026-02 001", 0, None),
    (
        "yyyy-MM DDD",
        "2026-02 032",
        0,
        Some("2026-02-01T00:00:00Z"),
    ),
    ("yyyy-dd DDD", "2026-02 001", 0, None),
    // An offset places the time beside a zone, whichever is first.
    (
        "yyyy-MM-dd HH:mm XXX VV",
        "2026-12-09 12:00 +01:00 UTC",
        0,
        Some("2026-12-09T11:00:00Z"),
    ),
    (
        "yyyy-MM-dd HH:mm VV XXX",
        "2026-12-09 12:00 UTC +01:00",
        0,
        Some("2026-12-09T11:00:00Z"),
    ),
    // A field read twice has to read the same, and the 12-hour clock's hour agrees with either half.
    (
        "yyyy-MM-dd yyyy",
        "2026-01-02 2026",
        0,
        Some("2026-01-02T00:00:00Z"),
    ),
    ("yyyy-MM-dd yyyy", "23-01-01 2024", 0, None),
    ("yyyy-MM-dd yyyy", "23-01-01 0023", 0, None),
    ("yyyy-MM-dd yy", "2026-01-02 25", 0, None),
    (
        "yyyy-MM-dd MMM",
        "2026-01-02 Jan",
        0,
        Some("2026-01-02T00:00:00Z"),
    ),
    ("yyyy-MM-dd MMM", "2026-01-02 Feb", 0, None),
    ("yyyy-MM-dd d", "2026-01-02 3", 0, None),
    ("yyyy D DDD", "2026 32 033", 0, None),
    ("yyyy G G", "2026 BC AD", 0, None),
    (
        "yyyy-MM-dd HH kk",
        "2026-12-09 00 24",
        0,
        Some("2026-12-09T00:00:00Z"),
    ),
    ("yyyy-MM-dd HH H", "2026-12-09 01 13", 0, None),
    (
        "yyyy-MM-dd HH hh a",
        "2026-12-09 13 01 PM",
        0,
        Some("2026-12-09T13:00:00Z"),
    ),
    (
        "yyyy-MM-dd hh a HH",
        "2026-12-09 01 PM 13",
        0,
        Some("2026-12-09T13:00:00Z"),
    ),
    ("yyyy-MM-dd HH hh a", "2026-12-09 13 02 PM", 0, None),
    (
        "yyyy-MM-dd HH hh",
        "2026-12-09 13 01",
        0,
        Some("2026-12-09T13:00:00Z"),
    ),
    (
        "yyyy-MM-dd hh kk:mm",
        "2026-12-09 01 13:45",
        0,
        Some("2026-12-09T13:45:00Z"),
    ),
    ("yyyy-MM-dd hh a HH", "2026-12-09 01 PM 14", 0, None),
    ("yyyy-MM-dd hh h a", "2026-12-09 01 2 PM", 0, None),
    ("yyyy-MM-dd hh a a", "2026-12-09 01 AM PM", 0, None),
    (
        "yyyy-MM-dd HH hh N",
        "2026-12-09 13 01 3600000000000",
        0,
        None,
    ),
    ("yyyy-MM-dd HH:mm m", "2026-12-09 12:30 31", 0, None),
    ("yyyy-MM-dd HH:mm:ss s", "2026-12-09 12:30:15 16", 0, None),
    (
        "yyyy-MM-dd HH:mm:ss.SSS n",
        "2026-12-09 12:30:15.001 1000000",
        0,
        Some("2026-12-09T12:30:15.001Z"),
    ),
    (
        "yyyy-MM-dd HH:mm:ss.SSS n",
        "2026-12-09 12:30:15.001 1",
        0,
        None,
    ),
    (
        "yyyy-MM-dd HH:mm XXX Z",
        "2026-12-09 12:00 +01:00 +0100",
        0,
        Some("2026-12-09T11:00:00Z"),
    ),
    (
        "yyyy-MM-dd HH:mm XXX Z",
        "2026-12-09 12:00 +01:00 +0200",
        0,
        None,
    ),
    (
        "yyyy-MM-dd HH:mm XXX VV Z",
        "2026-12-09 12:00 +01:00 UTC +0200",
        0,
        None,
    ),
    (
        "yyyy-MM-dd HH:mm:ss VV XXX",
        "2026-12-09 12:00:00 Mars/Olympus_Mons +00:00",
        0,
        None,
    ),
    // A `-` that starts no offset is left after the `UTC`.
    (
        "yyyy-MM-dd HH:mm z-'x'",
        "2026-12-09 12:00 UTC-x",
        0,
        Some("2026-12-09T12:00:00Z"),
    ),
    (
        "yyyy-MM-dd HH:mm:ss",
        "2023-09-18 18:44:29",
        -5,
        Some("2023-09-18T23:44:29Z"),
    ),
    ("yyyyMMdd", "20250116", 0, Some("2025-01-16T00:00:00Z")),
    (
        "dd/MMM/yyyy:HH:mm:ss Z",
        "26/Nov/2026:11:22:33 +1100",
        0,
        Some("2026-11-26T00:22:33Z"),
    ),
    // A day name is read and ignored, as Java resolves from the numbers.
    (
        "EEE, d MMM yyyy HH:mm:ss Z",
        "Tue, 30 Nov 2026 10:00:01 +0000",
        0,
        Some("2026-11-30T10:00:01Z"),
    ),
    (
        "EEEE, MMMM d, yyyy",
        "Monday, November 30, 2026",
        0,
        Some("2026-11-30T00:00:00Z"),
    ),
    (
        "yyyy-MM-dd HH 'o''clock'",
        "2026-11-30 10 o'clock",
        0,
        Some("2026-11-30T10:00:00Z"),
    ),
    (
        "yyyy-MM-dd''HH",
        "2026-11-30'10",
        0,
        Some("2026-11-30T10:00:00Z"),
    ),
    (
        "yyyy-MM-dd G",
        "2026-11-30 AD",
        0,
        Some("2026-11-30T00:00:00Z"),
    ),
    ("yyyy DDD", "2026 060", 0, Some("2026-03-01T00:00:00Z")),
    (
        "yyyy-MM-dd HH:mm VV",
        "2026-01-15 10:00 +09:00",
        0,
        Some("2026-01-15T01:00:00Z"),
    ),
    (
        "yyyy-MM-dd HH:mm VV",
        "2026-01-15 10:00 UTC",
        5,
        Some("2026-01-15T10:00:00Z"),
    ),
    (
        "yyyy-MM-dd HH:mm ZZZZ",
        "2026-01-15 10:00 GMT+08:00",
        0,
        Some("2026-01-15T02:00:00Z"),
    ),
    (
        "yyyy-MM-dd HH:mm ZZZZZ",
        "2026-01-15 10:00 Z",
        3,
        Some("2026-01-15T10:00:00Z"),
    ),
    ("yyyy-MM-dd HH:mm Z", "2026-01-15 10:00 Z", 3, None),
    // Nested sections, and one left open, which closes at the end.
    (
        "yyyy-MM-dd[[ HH]:mm]",
        "2026-01-15 10:30",
        0,
        Some("2026-01-15T10:30:00Z"),
    ),
    (
        "yyyy-MM-dd[[ HH]:mm]",
        "2026-01-15",
        0,
        Some("2026-01-15T00:00:00Z"),
    ),
    (
        "yyyy-MM-dd[ HH",
        "2026-01-15 10",
        0,
        Some("2026-01-15T10:00:00Z"),
    ),
    // An optional `a` decides how `h` reads, wherever it sits.
    (
        "yyyy-MM-dd hh:mm[ a]",
        "2026-11-30 04:12 PM",
        0,
        Some("2026-11-30T16:12:00Z"),
    ),
    (
        "yyyy-MM-dd hh:mm[ a]",
        "2026-11-30 04:12",
        0,
        Some("2026-11-30T00:00:00Z"),
    ),
    ("yyyy-MM-dd hh:mm[ a]", "2026-11-30 13:12 PM", 0, None),
    ("[a ]hh:mm", "PM 04:12", 0, Some("2026-01-01T16:12:00Z")),
    ("[a ]hh:mm", "04:12", 0, Some("2026-01-01T00:00:00Z")),
    // An optional `Y` decides whether the month and day are read or dropped.
    (
        "[YYYY-]MM-dd HH:mm",
        "2020-01-16 08:00",
        0,
        Some("2019-12-29T08:00:00Z"),
    ),
    (
        "[YYYY-]MM-dd HH:mm",
        "01-16 08:00",
        0,
        Some("2026-01-16T08:00:00Z"),
    ),
    (
        "MM-dd[ YYYY] HH:mm",
        "01-16 2020 08:00",
        0,
        Some("2019-12-29T08:00:00Z"),
    ),
    (
        "MM-dd[ YYYY] HH:mm",
        "01-16 08:00",
        0,
        Some("2026-01-16T08:00:00Z"),
    ),
    // `ZonedDateTime.parse` reads `ISO_ZONED_DATE_TIME`, written here as the pattern
    // `ISO_ZONED`: the offset is required, the seconds, the fraction and `[zone]` are not.
    (
        ISO_ZONED,
        "2011-12-03T10:15:30+01:00",
        5,
        Some("2011-12-03T09:15:30Z"),
    ),
    (
        ISO_ZONED,
        "2011-12-03T10:15:30Z",
        5,
        Some("2011-12-03T10:15:30Z"),
    ),
    (
        ISO_ZONED,
        "2011-12-03T10:15:30.123456789-05:30",
        0,
        Some("2011-12-03T15:45:30.123456789Z"),
    ),
    (
        ISO_ZONED,
        "2011-12-03T10:15+01:00",
        0,
        Some("2011-12-03T09:15:00Z"),
    ),
    (
        ISO_ZONED,
        "2011-12-03T10:15:30+01:00:30",
        0,
        Some("2011-12-03T09:15:00Z"),
    ),
    (
        ISO_ZONED,
        "2011-12-03T10:15:30Z[UTC]",
        5,
        Some("2011-12-03T10:15:30Z"),
    ),
    (ISO_ZONED, "2011-12-03T10:15:30", 0, None),
    (ISO_ZONED, "2011-12-03 10:15:30+01:00", 0, None),
    (ISO_ZONED, "2011-12-03T10:15:30+01:00[", 0, None),
    (ISO_ZONED, "2011-12-03T10:15:30+01:00 ", 0, None),
    (ISO_ZONED, "2011-12-03T25:15:30+01:00", 0, None),
    // `LocalDateTime.parse` reads `ISO_LOCAL_DATE_TIME`, which has no offset, so the default
    // zone places it.
    (
        ISO_LOCAL,
        "2011-12-03T10:15:30",
        5,
        Some("2011-12-03T05:15:30Z"),
    ),
    (
        ISO_LOCAL,
        "2011-12-03T10:15",
        0,
        Some("2011-12-03T10:15:00Z"),
    ),
    (
        ISO_LOCAL,
        "2011-12-03T10:15:30.5",
        0,
        Some("2011-12-03T10:15:30.5Z"),
    ),
    (
        ISO_LOCAL,
        "2011-12-03T10:15:30.123456789",
        0,
        Some("2011-12-03T10:15:30.123456789Z"),
    ),
    (ISO_LOCAL, "2011-12-03T10:15:30+01:00", 0, None),
    (ISO_LOCAL, "2011-12-03T24:00:00", 0, None),
    (ISO_LOCAL, "2011-02-30T10:15:30", 0, None),
    (ISO_LOCAL, "2011-12-03", 0, None),
];

/// `DateTimeFormatter.ISO_ZONED_DATE_TIME` as a pattern: the offset as `appendOffsetId` writes
/// it, and an optional zone id after it.
const ISO_ZONED: &str = "yyyy-MM-dd'T'HH:mm[:ss[.SSSSSSSSS]]XXXXX['['VV']']";

/// `DateTimeFormatter.ISO_LOCAL_DATE_TIME` as a pattern.
const ISO_LOCAL: &str = "yyyy-MM-dd'T'HH:mm[:ss[.SSSSSSSSS]]";

#[test]
fn java_patterns_read_to_the_right_instant() {
    let failed: Vec<String> = JAVA_ROWS
        .iter()
        .filter_map(|&(pattern, input, hours, want)| {
            let got = parse_time(&java(pattern), input.as_bytes(), &at_hours(hours, 2026));
            (got.as_ref().ok() != want.map(utc).as_ref())
                .then(|| format!("{pattern:?} {input:?}: {got:?}, want {want:?}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The same rows through every reading of the pattern tried in turn.
#[test]
fn java_rows_read_as_trying_every_reading_does() {
    for &(pattern, input, hours, _) in JAVA_ROWS {
        let d = at_hours(hours, 2026);
        let readings = java::reference::build(pattern).unwrap();
        let want = java::reference::parse(&readings, input.as_bytes(), &d).ok();
        let got = parse(&java(pattern), input.as_bytes(), &d).ok();
        assert_eq!(got, want, "{pattern:?} {input:?}");
    }
}

/// Format lists from the same tests, the first that reads the text winning.
#[test]
fn a_format_list_takes_the_first_that_reads() {
    let offsets_or_names = [
        java("yyyy-MM-dd HH:mm:ss.SSSSSSz"),
        java("yyyy-MM-dd HH:mm:ssz"),
        java("yyyy-MM-dd'T'HH:mm:ss.SSSSSSz"),
        java("yyyy-MM-dd'T'HH:mm:ssz"),
    ];
    let fractions = [
        java("yyyy-MM-dd HH:mm:ss.SSS"),
        java("yyyy-MM-dd HH:mm:ss.SS"),
        java("yyyy-MM-dd HH:mm:ss.S"),
    ];
    let years = [java("dd/MM/yyyy H:mm:ss"), java("dd/MM/yy H:mm:ss")];
    let epochs = [
        TimeFormat::Epoch(EpochUnit::Seconds),
        TimeFormat::Epoch(EpochUnit::Millis),
    ];
    let zone_names = [java("dd-MMM-yyyy HH:mm:ss"), java("M/d/yy, h:m:s a z")];
    let nexus = [java("yyyy MMM d HH:mm:ss zzz"), java("yyyy MMM d HH:mm:ss")];
    let loader = [
        TimeFormat::Iso(IsoProfile::GROK),
        strptime_jiff("%Y-%m-%d %H:%M:%S%.f"),
        strptime_jiff("%Y-%m-%d %H:%M:%S"),
    ];
    let rows: &[(&[TimeFormat], &str, i8, Option<&str>)] = &[
        (
            &offsets_or_names,
            "2023-09-18 18:44:29.613000+00:00",
            0,
            Some("2023-09-18T18:44:29.613Z"),
        ),
        (
            &offsets_or_names,
            "2023-09-18 18:44:29+00:00",
            0,
            Some("2023-09-18T18:44:29Z"),
        ),
        (
            &offsets_or_names,
            "2023-06-08T12:00:29.962000+05:30",
            0,
            Some("2023-06-08T06:30:29.962Z"),
        ),
        (
            &offsets_or_names,
            "2023-09-18 18:44:29 AEST",
            0,
            Some("2023-09-18T08:44:29Z"),
        ),
        // A mandatory zone with nothing to read is a miss, as Java's is.
        (&offsets_or_names, "2023-09-18 18:44:29", 0, None),
        (
            &fractions,
            "2023-07-16 09:23:51.25",
            0,
            Some("2023-07-16T09:23:51.25Z"),
        ),
        (
            &fractions,
            "2023-07-16 09:23:51.477",
            0,
            Some("2023-07-16T09:23:51.477Z"),
        ),
        // `yyyy` needs four digits, so `23` falls through to `yy`.
        (&years, "17/10/23 7:46:52", -7, Some("2023-10-17T14:46:52Z")),
        (
            &years,
            "17/10/2023 7:46:52",
            0,
            Some("2023-10-17T07:46:52Z"),
        ),
        (&years, "17/10/023 7:46:52", 0, None),
        (&epochs, "1587230269", 0, Some("2020-04-18T17:17:49Z")),
        (&epochs, "1739528417", 0, Some("2025-02-14T10:20:17Z")),
        (
            &epochs[1..],
            "1739528417000",
            0,
            Some("2025-02-14T10:20:17Z"),
        ),
        (
            &epochs,
            "1749503217.306",
            0,
            Some("2025-06-09T21:06:57.306Z"),
        ),
        (
            &epochs,
            "1750291468.517",
            0,
            Some("2025-06-19T00:04:28.517Z"),
        ),
        (
            &epochs,
            "1642137892.764",
            0,
            Some("2022-01-14T05:24:52.764Z"),
        ),
        (
            &epochs,
            "1749503218.094",
            0,
            Some("2025-06-09T21:06:58.094Z"),
        ),
        (&epochs, "0", 0, Some("1970-01-01T00:00:00Z")),
        (&epochs, "-86400", 0, Some("1969-12-31T00:00:00Z")),
        (&epochs, "12a", 0, None),
        (
            &zone_names,
            "2/20/25, 4:27:59 PM UTC+01:00",
            0,
            Some("2025-02-20T15:27:59Z"),
        ),
        (
            &nexus,
            "2023 Aug  9 12:41:27 UTC",
            0,
            Some("2023-08-09T12:41:27Z"),
        ),
        (
            &nexus,
            "2023 Aug  9 12:41:27",
            0,
            Some("2023-08-09T12:41:27Z"),
        ),
        (
            &loader,
            "2024-01-15T10:30:00.123Z",
            0,
            Some("2024-01-15T10:30:00.123Z"),
        ),
        (
            &loader,
            "2024-01-15 10:30:00.123",
            0,
            Some("2024-01-15T10:30:00.123Z"),
        ),
        (&loader, "15/01/2024", 0, None),
        (&[], "2024-01-15", 0, None),
    ];
    let failed: Vec<String> = rows
        .iter()
        .filter_map(|&(formats, input, hours, want)| {
            let got = parse_time_any(formats, input.as_bytes(), &at_hours(hours, 2026));
            (got.as_ref().ok() != want.map(utc).as_ref())
                .then(|| format!("{formats:?} {input:?}: {got:?}, want {want:?}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    assert!(matches!(
        parse_time_any(&[], b"0", &TimeDefaults::default()),
        Err(TimeError::Shape(_))
    ));
}

/// The most nested sections a pattern holds builds, and one more doesn't.
#[test]
fn a_java_pattern_nests_1_023_sections_and_no_more() {
    let nested = |n: usize| format!("yyyy{}'x'{}", "[".repeat(n), "]".repeat(n));
    let built = |n| TimeFormat::strptime(StrptimeDialect::Java, &nested(n));
    assert!(built(1_023).is_ok());
    assert!(built(1_024).is_err());
}

/// The year of a `%j` with none is the defaults', else the one `year_rule`
/// gives, and a text that writes an ISO week year never takes either.
#[test]
fn a_day_of_the_year_takes_no_year_over_the_texts_own() {
    let at = |year| TimeDefaults {
        year,
        now: Some(utc("2026-12-09T00:00:00Z")),
        ..TimeDefaults::default()
    };
    let read = |format, text: &str, d: &TimeDefaults| {
        parse_time(&strptime_jiff(format), text.as_bytes(), d)
    };
    // Day 100 is 10 April, and day 60 of the leap year 2024 is 29 February.
    let got = read("%j %H:%M", "100 01:02", &at(None));
    assert_eq!(got.unwrap(), utc("2027-04-10T01:02:00Z"));
    let this = TimeDefaults {
        year_rule: YearRule::ThisYear,
        ..at(None)
    };
    let got = read("%j %H:%M", "100 01:02", &this);
    assert_eq!(got.unwrap(), utc("2026-04-10T01:02:00Z"));
    // The day nearest `now`, in whichever year has it.
    for (now, text, want) in [
        ("2027-01-01T00:00:03Z", "365 23:59", "2026-12-31T23:59:00Z"),
        ("2025-01-02T00:00:00Z", "366 23:59", "2024-12-31T23:59:00Z"),
        // From New Year's Day 2027 day 366 is 730 days ahead in 2028, and 731 back in 2024.
        ("2026-12-31T00:00:00Z", "366 23:59", "2024-12-31T23:59:00Z"),
        ("2027-01-01T00:00:00Z", "366 23:59", "2028-12-31T23:59:00Z"),
        ("2100-06-01T00:00:00Z", "366 23:59", "2096-12-31T23:59:00Z"),
        ("1901-06-01T00:00:00Z", "366 23:59", "1904-12-31T23:59:00Z"),
    ] {
        let d = TimeDefaults {
            now: Some(utc(now)),
            ..at(None)
        };
        let got = read("%j %H:%M", text, &d);
        assert_eq!(got.unwrap(), utc(want), "{text} at {now}");
    }
    let got = read("%j %H:%M", "060 01:02", &at(Some(2024)));
    assert_eq!(got.unwrap(), utc("2024-02-29T01:02:00Z"));
    let none = TimeDefaults::default();
    let got = read("%j %H:%M", "100 01:02", &none);
    assert!(matches!(got, Err(TimeError::NoYear)), "{got:?}");
    // A count of seconds needs no year.
    let got = read("%s %j", "86400 100", &none);
    assert_eq!(got.unwrap(), utc("1970-01-02T00:00:00Z"));
    for (format, text) in [
        ("%G %j", "2020 060"),
        ("%g %j", "20 060"),
        ("%G %m-%d", "2020 03-01"),
    ] {
        let got = read(format, text, &at(Some(2026)));
        assert!(got.is_err(), "{format}: {got:?}");
    }
}

#[test]
fn a_java_pattern_that_cant_be_read_fails_at_build() {
    let eleven = "yyyy".to_owned() + &"[d]".repeat(11);
    let deep = "[".repeat(100_000);
    let run = "Q".repeat(100_000);
    let whole = format!("letter {run}");
    let beside = format!("YYYY{}", "E".repeat(65));
    let week = format!("letter {} beside Y", &beside[4..]);
    let rows: &[(&str, &str)] = &[
        // A formatter constant is not a pattern: `I` is no pattern letter.
        ("ISO_INSTANT", "letter I"),
        ("yyyy-MM-dd QQ", "letter QQ"),
        ("yyyy-MM-dd K:mm", "letter K"),
        ("yyyy-MM-dd ddd", "letter ddd"),
        ("YYYY-MM-dd yyyy", "letter Y beside y or u"),
        ("YYYY-MM-dd E", "letter E beside Y"),
        ("yyyy 'T", "an unclosed quote"),
        ("yyyy]", "a ] with no ["),
        (&eleven, "more than 1024 optional readings"),
        (&deep, "more than 1024 optional readings"),
        (&run, &whole),
        (&beside, &week),
        // Without the optional `Y`, `ww` has no meaning.
        ("[YYYY ]ww", "letter ww"),
        ("[YYYY-]MM-dd MMMMM", "letter MMMMM"),
    ];
    for &(pattern, want) in rows {
        match TimeFormat::strptime(StrptimeDialect::Java, pattern) {
            Err(FormatError::Pattern { pattern: p, part }) => {
                assert_eq!((p.as_str(), part.as_str()), (pattern, want));
            }
            other => panic!("{pattern}: {other:?}"),
        }
    }
    // Nine fraction sections read the same nine ways, so ten readings are kept.
    let nine = "dd-MM-yyyy HH:mm:ss[.SSSSSSSSS][.SSSSSSSS][.SSSSSSS][.SSSSSS][.SSSSS][.SSSS][.SSS][.SS][.S]X";
    let TimeFormat::Java(built) = java(nine) else {
        panic!("not a Java pattern");
    };
    assert_eq!((built.pattern(), built.readings_len()), (nine, 10));
}

/// Text that isn't in the pattern is a `Shape`, a number out of its range or a
/// date that doesn't exist a `Range`, and a month with no year to put it in
/// `NoYear`.
#[test]
fn a_java_miss_says_why() {
    let rows: &[(&str, &str, &str)] = &[
        ("yyyy-MM-dd", "not a date", "Shape"),
        ("yyyy-MM-dd", "2024-12-15 extra", "Shape"),
        ("[EEE ]MMM d HH:mm", "Nov 30 10-00", "Shape"),
        ("yyyy-MM-dd", "2024-13-01", "Range"),
        ("yyyy-MM-dd HH:mm", "2024-12-15 24:00", "Range"),
        ("yyyy-MM-dd", "2024-11-31", "Range"),
        ("MMM d HH:mm:ss", "May 27 02:45:27", "NoYear"),
    ];
    for &(pattern, input, want) in rows {
        let got = parse_time(&java(pattern), input.as_bytes(), &TimeDefaults::default());
        let kind = match got {
            Err(TimeError::Shape(_)) => "Shape",
            Err(TimeError::Range(_)) => "Range",
            Err(TimeError::NoYear) => "NoYear",
            _ => "other",
        };
        assert_eq!(kind, want, "{pattern} {input}: {got:?}");
    }
}

#[cfg(feature = "time-tz")]
#[test]
fn a_java_zone_name_follows_its_zone() {
    let in_zone = |name: &str| TimeDefaults {
        zone: TimeZone::get(name).unwrap(),
        year: Some(2026),
        now: None,
        ..TimeDefaults::default()
    };
    let rows: &[(&str, &str, &str, &str)] = &[
        (
            "yyyy-MM-dd",
            "2024-12-15",
            "Australia/Sydney",
            "2024-12-14T13:00:00Z",
        ),
        (
            "HH:mm:ss",
            "09:30:00",
            "Australia/Sydney",
            "2025-12-31T22:30:00Z",
        ),
        (
            "yyyy-MM-dd HH:mm:ss",
            "2023-06-15 12:00:00",
            "Europe/Paris",
            "2023-06-15T10:00:00Z",
        ),
        (
            "yyyy-MM-dd HH:mm:ss.SSS",
            "2023-09-14 16:47:03.418",
            "America/Denver",
            "2023-09-14T22:47:03.418Z",
        ),
        (
            "yyyy-MM-dd HH:mm:ss.SSS",
            "2023-07-04 12:00:00.000",
            "America/Denver",
            "2023-07-04T18:00:00Z",
        ),
        (
            "yyyy-MM-dd HH:mm:ss.SSS",
            "2023-01-04 12:00:00.000",
            "America/Denver",
            "2023-01-04T19:00:00Z",
        ),
        // `CST` is a zone with daylight saving: -06:00 in January, -05:00 in July.
        (
            "EEE., MMM d, HH:mm:ss z yyyy",
            "Sat., Feb 9, 11:43:18 CST 2013",
            "UTC",
            "2013-02-09T17:43:18Z",
        ),
        (
            "EEE., MMM d, HH:mm:ss z yyyy",
            "Mon., Jul 1, 11:43:18 CST 2013",
            "UTC",
            "2013-07-01T16:43:18Z",
        ),
        (
            "yyyy-MM-dd HH:mm VV",
            "2026-01-15 10:00 Asia/Tokyo",
            "UTC",
            "2026-01-15T01:00:00Z",
        ),
        (
            "yyyy-MM-dd HH:mm z",
            "2026-01-15 10:00 America/Port-au-Prince",
            "UTC",
            "2026-01-15T15:00:00Z",
        ),
        (
            "yyyy-MM-dd HH:mm VV",
            "2026-01-15 10:00 EST5EDT",
            "UTC",
            "2026-01-15T15:00:00Z",
        ),
        (
            "yyyy-MM-dd HH:mm VV",
            "2026-07-15 10:00 EST5EDT",
            "UTC",
            "2026-07-15T14:00:00Z",
        ),
        (
            "yyyy-MM-dd VVHHmm",
            "2026-01-15 UTC1200",
            "UTC",
            "2026-01-15T12:00:00Z",
        ),
        (
            "yyyy-MM-dd VVH",
            "2026-01-15 GMT0",
            "Australia/Sydney",
            "2026-01-15T00:00:00Z",
        ),
        (
            "yyyy-MM-dd VVHHmm",
            "2026-01-15 EST5EDT1200",
            "UTC",
            "2026-01-15T17:00:00Z",
        ),
        (
            "yyyy-MM-dd HH:mm VV",
            "2026-07-15 10:00 US/Eastern",
            "UTC",
            "2026-07-15T14:00:00Z",
        ),
        (
            "yyyy-MM-dd HH:mm VV",
            "2026-01-15 10:00 Etc/GMT+5",
            "UTC",
            "2026-01-15T15:00:00Z",
        ),
    ];
    for &(pattern, input, zone, want) in rows {
        let got = parse_time(&java(pattern), input.as_bytes(), &in_zone(zone)).unwrap();
        assert_eq!(got, utc(want), "{pattern} {input} in {zone}");
    }
    // Java reads zone ids case-sensitively.
    let id = java("yyyy-MM-dd HH:mm VV");
    for input in [
        "2026-01-15 10:00 cet",
        "2026-01-15 10:00 japan",
        "2026-01-15 10:00 america/new_york",
    ] {
        assert!(
            parse_time(&id, input.as_bytes(), &in_zone("UTC")).is_err(),
            "{input}"
        );
    }
    let got = parse_time(&id, b"2026-01-15 10:00 CET", &in_zone("UTC")).unwrap();
    assert_eq!(got, utc("2026-01-15T09:00:00Z"));
    let years = [java("dd/MM/yyyy H:mm:ss"), java("dd/MM/yy H:mm:ss")];
    let got = parse_time_any(&years, b"17/10/23 7:46:52", &in_zone("America/Los_Angeles"));
    assert_eq!(got.unwrap(), utc("2023-10-17T14:46:52Z"));
    // A zone name's offset is the one in force at the instant.
    let named = java("EEE., MMM d, HH:mm:ss z yyyy");
    for (input, text) in [
        (
            "Sat., Feb 9, 11:43:18 CST 2013",
            "2013-02-09T11:43:18-06:00",
        ),
        (
            "Mon., Jul 1, 11:43:18 CST 2013",
            "2013-07-01T11:43:18-05:00",
        ),
    ] {
        let got = parse(&named, input.as_bytes(), &in_zone("UTC")).unwrap();
        let written = RenderFormat::Rfc3339(Fraction::Digits(0));
        let zone = got.zone_or(&TimeZone::UTC);
        assert_eq!(
            render(got.timestamp, &written, &zone).unwrap(),
            text,
            "{input}"
        );
    }
}

#[test]
fn tai64n_reads_to_the_right_instant() {
    let rows: &[(&str, Option<&str>)] = &[
        ("@40000000692b890a1dcd6500", Some("2025-11-30T00:00:00.5Z")),
        ("40000000692b890a1dcd6500", Some("2025-11-30T00:00:00.5Z")),
        ("@40000000692B890A1DCD6500", Some("2025-11-30T00:00:00.5Z")),
        ("@400000000000000a00000000", Some("1970-01-01T00:00:00Z")),
        (
            "@40000000000000093b9ac9ff",
            Some("1969-12-31T23:59:59.999999999Z"),
        ),
        // Nanoseconds past 999,999,999, a short or long label, a byte that isn't hex.
        ("@40000000692b890a3b9aca00", None),
        ("@40000000692b890a1dcd650", None),
        ("@40000000692b890a1dcd65000", None),
        ("@40000000692b890g1dcd6500", None),
        ("@", None),
        ("", None),
    ];
    for &(input, want) in rows {
        let got = parse_time(
            &TimeFormat::Tai64n,
            input.as_bytes(),
            &TimeDefaults::default(),
        );
        assert_eq!(
            got.as_ref().ok(),
            want.map(utc).as_ref(),
            "{input}: {got:?}"
        );
    }
}

/// Each unit's boundary: 10^12 is seconds and one more is milliseconds.
#[test]
fn an_epoch_picks_its_unit_by_size() {
    let rows: &[(&str, Option<&str>)] = &[
        ("0", Some("1970-01-01T00:00:00Z")),
        ("1764460800", Some("2025-11-30T00:00:00Z")),
        ("253402207200", Some("9999-12-30T22:00:00Z")),
        ("253402207201", None),
        // 10^12 seconds is past year 9999.
        ("1000000000000", None),
        ("1000000000001", Some("2001-09-09T01:46:40.001Z")),
        ("1764460800000", Some("2025-11-30T00:00:00Z")),
        ("1000000000000000", None),
        ("1000000000000001", Some("2001-09-09T01:46:40.000001Z")),
        ("1764460800123456", Some("2025-11-30T00:00:00.123456Z")),
        ("1764460800000000", Some("2025-11-30T00:00:00Z")),
        ("1000000000000000000", None),
        (
            "1000000000000000001",
            Some("2001-09-09T01:46:40.000000001Z"),
        ),
        (
            "1764460800123456789",
            Some("2025-11-30T00:00:00.123456789Z"),
        ),
        ("-86400", Some("1969-12-31T00:00:00Z")),
        ("-1000000000001", Some("1938-04-24T22:13:19.999Z")),
        ("-1.5", Some("1969-12-31T23:59:58.5Z")),
        ("1764460800.5", Some("2025-11-30T00:00:00.5Z")),
        ("1764460800000.25", Some("2025-11-30T00:00:00.00025Z")),
        ("1764460800123456.7", Some("2025-11-30T00:00:00.1234567Z")),
        (
            "1764460800123456789.9",
            Some("2025-11-30T00:00:00.123456789Z"),
        ),
        ("1.2.3", None),
        ("-", None),
        ("", None),
    ];
    let auto = TimeFormat::Epoch(EpochUnit::Auto);
    for &(input, want) in rows {
        let got = parse_time(&auto, input.as_bytes(), &TimeDefaults::default());
        assert_eq!(
            got.as_ref().ok(),
            want.map(utc).as_ref(),
            "{input}: {got:?}"
        );
    }
}

/// A FILETIME and a .NET tick count of one instant, with the ISO text .NET
/// wrote for it, as read from a Windows 11 and a Windows Server 2025 VM
/// running PowerShell 5.1 (`win_time.csv`). The last row is one tick past
/// 1601-01-01.
const WINDOWS_COUNTS: &[(&str, &str, &str)] = &[
    (
        "134406505845670000",
        "639317737845670000",
        "2026-12-02T02:03:04.5670000Z",
    ),
    (
        "134060905845670000",
        "638972137845670000",
        "2025-10-28T02:03:04.5670000Z",
    ),
    ("1", "504911232000000001", "1601-01-01T00:00:00.0000001Z"),
];

fn read(format: &TimeFormat, text: &str) -> Result<Timestamp, TimeError> {
    parse_time(format, text.as_bytes(), &TimeDefaults::default())
}

#[test]
fn windows_tick_counts_read_to_the_instant_dotnet_wrote() {
    let filetime = TimeFormat::Epoch(EpochUnit::FileTime);
    let ticks = TimeFormat::Epoch(EpochUnit::DotNetTicks);
    for &(ft, dotnet, iso) in WINDOWS_COUNTS {
        assert_eq!(read(&filetime, ft).unwrap(), utc(iso), "FILETIME {ft}");
        assert_eq!(read(&ticks, dotnet).unwrap(), utc(iso), "ticks {dotnet}");
    }
    // A FILETIME is UTC. A tick count is a wall clock the zone places, and
    // it names no offset.
    let defaults = TimeDefaults::default();
    let stamp = parse(&filetime, b"134406505845670000", &defaults).unwrap();
    assert_eq!(stamp.offset, Some(Offset::UTC));
    let local = parse(&ticks, b"639317737845670000", &plus_ten()).unwrap();
    assert_eq!(local.offset, None);
    assert_eq!(local.timestamp, utc("2026-12-01T16:03:04.567Z"));
    // The Unix epoch in each, and an instant before it.
    assert_eq!(
        read(&filetime, "116444736000000000").unwrap(),
        utc("1970-01-01T00:00:00Z")
    );
    assert_eq!(
        read(&ticks, "621355968000000000").unwrap(),
        utc("1970-01-01T00:00:00Z")
    );
    assert_eq!(
        read(&filetime, "116444735999999999").unwrap(),
        utc("1969-12-31T23:59:59.9999999Z")
    );
}

#[test]
fn a_windows_tick_count_that_is_not_a_time_is_an_error() {
    let rows: &[(&str, fn(&TimeError) -> bool)] = &[
        // What Windows writes for never: 0 and the largest signed count.
        ("0", |e| matches!(e, TimeError::Never)),
        ("0000", |e| matches!(e, TimeError::Never)),
        ("9223372036854775807", |e| matches!(e, TimeError::Never)),
        // A sign, a fraction, text, spaces, nothing, and more than a u64.
        ("-1", |e| matches!(e, TimeError::Shape(_))),
        ("1.5", |e| matches!(e, TimeError::Shape(_))),
        ("1.", |e| matches!(e, TimeError::Shape(_))),
        ("12a", |e| matches!(e, TimeError::Shape(_))),
        (" 1", |e| matches!(e, TimeError::Shape(_))),
        ("", |e| matches!(e, TimeError::Shape(_))),
        ("18446744073709551616", |e| matches!(e, TimeError::Shape(_))),
        ("123456789012345678901", |e| {
            matches!(e, TimeError::Shape(_))
        }),
        // A count that is a number and no instant: past year 9999.
        ("18446744073709551615", |e| matches!(e, TimeError::Range(_))),
        ("9223372036854775806", |e| matches!(e, TimeError::Range(_))),
    ];
    for unit in [EpochUnit::FileTime, EpochUnit::DotNetTicks] {
        let format = TimeFormat::Epoch(unit);
        for &(text, is_expected) in rows {
            let got = read(&format, text);
            assert!(
                got.as_ref().is_err_and(is_expected),
                "{unit:?} {text:?}: {got:?}"
            );
        }
    }
    // One tick is year 1 as .NET counts, and 1601 as FILETIME counts.
    assert!(read(&TimeFormat::Epoch(EpochUnit::DotNetTicks), "1").is_ok());
    assert!(read(&TimeFormat::Epoch(EpochUnit::FileTime), "1").is_ok());
}

/// What a test says of one reading's result.
type Kind = fn(&Result<Timestamp, TimeError>) -> bool;

#[test]
fn auto_refuses_the_size_of_a_windows_count_and_never_picks_a_windows_unit() {
    let auto = TimeFormat::Epoch(EpochUnit::Auto);
    for &(ft, dotnet, _) in &WINDOWS_COUNTS[..2] {
        for text in [ft, dotnet] {
            let got = read(&auto, text);
            assert!(matches!(got, Err(TimeError::UnitNeeded)), "{text}: {got:?}");
        }
    }
    // Naming the unit still reads a FILETIME as microseconds, in year 6229.
    let micros = read(&TimeFormat::Epoch(EpochUnit::Micros), WINDOWS_COUNTS[0].0);
    assert_eq!(micros.unwrap(), utc("6229-03-04T20:30:45.67Z"));
    // (text, what Auto makes of it): 18 digits from 10^17 up, however padded,
    // but not 17, not 19, and not a negative one.
    let ok: Kind = |r| r.is_ok();
    let unit: Kind = |r| matches!(r, Err(TimeError::UnitNeeded));
    let range: Kind = |r| matches!(r, Err(TimeError::Range(_)));
    let rows: &[(&str, Kind)] = &[
        ("100000000000000000", unit),
        ("999999999999999999", unit),
        ("000134406505845670000", unit),
        ("99999999999999999", ok),
        // 10^18 is the last microsecond count, and year 33658.
        ("1000000000000000000", range),
        ("1764460800123456789", ok),
        ("-134406505845670000", ok),
    ];
    for &(text, expected) in rows {
        let got = read(&auto, text);
        assert!(expected(&got), "{text}: {got:?}");
    }
}

#[test]
fn a_powershell_json_date_reads_with_or_without_its_backslashes() {
    let json = TimeFormat::MsJsonDate;
    let when = utc("2026-12-02T02:03:04.567Z");
    for text in [
        r"\/Date(1796176984567)\/",
        "/Date(1796176984567)/",
        r"\/Date(1796176984567)/",
        r"/Date(1796176984567)\/",
    ] {
        assert_eq!(read(&json, text).unwrap(), when, "{text}");
    }
    // The offset the writer was in moves no instant.
    let defaults = TimeDefaults::default();
    for (text, hours) in [
        (r"\/Date(1796176984567+1000)\/", 10),
        (r"\/Date(1796176984567-0700)\/", -7),
        (r"\/Date(1796176984567+0000)\/", 0),
    ] {
        let stamp = parse(&json, text.as_bytes(), &defaults).unwrap();
        assert_eq!(stamp.timestamp, when, "{text}");
        assert_eq!(
            stamp.offset,
            Some(Offset::from_hours(hours).unwrap()),
            "{text}"
        );
    }
    // Zero is 1970, not never, and a count before 1970 is negative.
    assert_eq!(
        read(&json, "/Date(0)/").unwrap(),
        utc("1970-01-01T00:00:00Z")
    );
    assert_eq!(
        read(&json, r"\/Date(-62135596800000)\/").unwrap(),
        utc("0001-01-01T00:00:00Z")
    );
    for text in [
        "",
        "Date(1)",
        "/Date(1)",
        "Date(1)/",
        "/Date()/",
        "/Date(-)/",
        "/date(1)/",
        "/Date(1.5)/",
        "/Date(1e3)/",
        "/Date(1)/ ",
        " /Date(1)/",
        "/Date(1+10)/",
        "/Date(1+10000)/",
        "/Date(1+2460)/",
        "/Date(1+2400)/",
        "/Date(1 +1000)/",
        "/Date(1)+1000/",
        "//Date(1)//",
        // Past 9999-12-30T22:00:00Z, jiff's last instant.
        "/Date(253402207201000)/",
        "/Date(99999999999999999999)/",
        "/Date(123456789012345678901)/",
    ] {
        assert!(read(&json, text).is_err(), "{text:?}");
    }
}

#[test]
fn the_lab_vms_windows_times_read_as_each_other_and_as_their_own_iso_text() {
    use crate::sub::field::shared_tests::windows_text::lab;
    let filetime = TimeFormat::Epoch(EpochUnit::FileTime);
    let ticks = TimeFormat::Epoch(EpochUnit::DotNetTicks);
    for (image, bytes) in lab("win_time.csv") {
        let text = String::from_utf8(bytes).unwrap();
        let rows: Vec<Vec<&str>> = text
            .lines()
            .skip(1)
            .map(|l| l.split(',').collect())
            .collect();
        assert!(!rows.is_empty(), "{image}");
        for row in rows {
            let &[ft, dotnet, iso] = row.as_slice() else {
                panic!("{image}: {row:?}")
            };
            assert_eq!(read(&filetime, ft).unwrap(), utc(iso), "{image} {ft}");
            assert_eq!(read(&ticks, dotnet).unwrap(), utc(iso), "{image} {dotnet}");
        }
    }
    // `when` is a JSON date and `lastLogon` a FILETIME, written for one instant.
    for (image, bytes) in lab("ps_date.json") {
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let when = doc["when"].as_str().unwrap();
        let logon = doc["lastLogon"].as_i64().unwrap();
        assert!(
            when.starts_with("/Date("),
            "the parsed string has no backslashes: {when}"
        );
        assert_eq!(
            read(&TimeFormat::MsJsonDate, when).unwrap(),
            read(&filetime, &logon.to_string()).unwrap(),
            "{image}"
        );
    }
    // Every start time of Get-Process, with the backslashes as the file has them.
    for (image, bytes) in lab("ps_process.json") {
        let text = String::from_utf8(bytes).unwrap();
        let dates: Vec<&str> = text
            .split('"')
            .filter(|s| s.starts_with(r"\/Date("))
            .collect();
        assert!(dates.len() >= 5, "{image}: {dates:?}");
        for date in dates {
            let ms: i64 = date[7..date.len() - 3].parse().unwrap();
            let want = Timestamp::from_millisecond(ms).unwrap();
            assert_eq!(
                read(&TimeFormat::MsJsonDate, date).unwrap(),
                want,
                "{image} {date}"
            );
        }
    }
}

proptest::proptest! {
    /// No text makes a Windows reader panic.
    #[test]
    fn the_windows_readers_never_panic(
        text in proptest::prop_oneof!["\\PC{0,40}", "/?Date\\([-+0-9]{0,24}\\)/?", "[0-9]{0,24}"],
    ) {
        for format in [
            TimeFormat::Epoch(EpochUnit::FileTime),
            TimeFormat::Epoch(EpochUnit::DotNetTicks),
            TimeFormat::MsJsonDate,
            TimeFormat::Epoch(EpochUnit::Auto),
        ] {
            let _ = read(&format, &text);
        }
    }

    /// A FILETIME and a tick count of an instant read back to it.
    #[test]
    fn an_instant_written_as_a_windows_count_reads_back(
        secs in -11_644_473_599_i64..253_402_207_200,
        hundred_ns in 0_i64..10_000_000,
    ) {
        let unix_ticks = i128::from(secs) * 10_000_000 + i128::from(hundred_ns);
        let instant = Timestamp::from_nanosecond(unix_ticks * 100).unwrap();
        let filetime = (unix_ticks + 116_444_736_000_000_000).to_string();
        proptest::prop_assert_eq!(read(&TimeFormat::Epoch(EpochUnit::FileTime), &filetime).unwrap(), instant);
        let dotnet = (unix_ticks + 621_355_968_000_000_000).to_string();
        proptest::prop_assert_eq!(read(&TimeFormat::Epoch(EpochUnit::DotNetTicks), &dotnet).unwrap(), instant);
        let millis = i128::from(secs) * 1000 + i128::from(hundred_ns / 10_000);
        let json = format!("/Date({millis})/");
        let whole_ms = Timestamp::from_nanosecond(millis * 1_000_000).unwrap();
        proptest::prop_assert_eq!(read(&TimeFormat::MsJsonDate, &json).unwrap(), whole_ms);
    }
}

/// Java-style patterns, the jiff format that writes the same text, and the
/// digits of a second each keeps.
const ROUND_TRIPS: &[(&str, &str, u32)] = &[
    (
        "yyyy-MM-dd'T'HH:mm:ss.SSSSSSSSSXXX",
        "%Y-%m-%dT%H:%M:%S.%9f%:z",
        9,
    ),
    ("yyyy-MM-dd HH:mm:ss.SSS Z", "%Y-%m-%d %H:%M:%S.%3f %z", 3),
    ("dd/MMM/yyyy:HH:mm:ss Z", "%d/%b/%Y:%H:%M:%S %z", 0),
    ("EEE, d MMM yyyy HH:mm:ss X", "%a, %-d %b %Y %H:%M:%S %z", 0),
    ("MMM dd yyyy HH:mm:ss", "%b %d %Y %H:%M:%S", 0),
    (
        "EEEE, MMMM d, yyyy h:mm:ss a VV",
        "%A, %B %-d, %Y %-I:%M:%S %p %:z",
        0,
    ),
    ("yyyyMMddHHmmssSSS", "%Y%m%d%H%M%S%3f", 3),
    (
        "yyyy-MM-dd'T'HH:mm:ss[.SSSSSS]x",
        "%Y-%m-%dT%H:%M:%S.%6f%z",
        6,
    ),
    ("yyyy-MM-dd'T'HH:mm:ss[.SSSSSS]x", "%Y-%m-%dT%H:%M:%S%z", 0),
    ("yyyy DDD HH:mm:ss z", "%Y %j %H:%M:%S %:z", 0),
];

proptest::proptest! {
    #[test]
    fn a_java_pattern_reads_back_what_jiff_wrote(
        secs in -30_610_224_000_i64..=253_402_207_200,
        nanos in 0_i32..1_000_000_000,
        quarter_hours in -48_i32..=56,
        row in 0..ROUND_TRIPS.len(),
    ) {
        let (pattern, written, digits) = ROUND_TRIPS[row];
        let ns = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        let ts = Timestamp::from_nanosecond(ns).unwrap();
        let offset = Offset::from_seconds(quarter_hours * 900).unwrap();
        let zoned = ts.to_zoned_datetime(TimeZone::fixed(offset));
        let text = jiff::fmt::strtime::format(written, &zoned).unwrap();
        let d = TimeDefaults { zone: TimeZone::fixed(offset), year: None, now: None, ..TimeDefaults::default() };
        let step = 10_i128.pow(9 - digits);
        let want = Timestamp::from_nanosecond(ns - ns.rem_euclid(step)).unwrap();
        let got = parse_time(&java(pattern), text.as_bytes(), &d);
        proptest::prop_assert_eq!(got.ok(), Some(want), "{} {}", pattern, text);
    }

    /// Whatever grok's `TIMESTAMP_ISO8601` matches whole, `IsoProfile::GROK` reads,
    /// but for an offset past 23:59, and the stamp names an offset where the
    /// text has one.
    #[test]
    fn iso8601_reads_all_the_grok_field_matches(
        date in (1970_u16..2100, 1_u8..=12, 1_u8..=28, 0_u8..24, 0_u8..60),
        tail in "(:?[0-9]{1,2}([:.,][0-9]{1,4})?)?",
        sep in "[Tt ]",
        zone in "([Zz]|[+-][0-2][0-9](:?[0-6][0-9])?| [+-][0-2][0-9]:?[0-6][0-9])?",
    ) {
        let (y, mo, d, h, mi) = date;
        let text = format!("{y:04}-{mo:02}-{d:02}{sep}{h:02}:{mi:02}{tail}{zone}");
        let grok = text.replacen('t', "T", 1).replace('z', "Z");
        let scanned = matches!(
            crate::sub::field::field::field("TIMESTAMP_ISO8601").map(|f| (f.scan)(grok.as_bytes(), 0)),
            Some(crate::sub::field::field::Scan::Match(end)) if end == grok.len()
        );
        let got = parse(&TimeFormat::Iso(IsoProfile::GROK), text.as_bytes(), &TimeDefaults::default());
        let digits = zone.replace([':', ' '], "");
        let part = |r: std::ops::Range<usize>| digits.get(r).map_or(0, |d| d.parse::<u8>().unwrap_or(0));
        let (hh, mm) = (part(1..3), part(3..5));
        if scanned && hh <= 23 && mm <= 59 {
            proptest::prop_assert!(got.is_ok(), "{} {:?}", text, got);
        }
        if let Ok(stamp) = got {
            proptest::prop_assert_eq!(stamp.offset.is_some(), !zone.is_empty(), "{}", text);
        }
    }
}

/// `ThisYear` takes the year `now` is in, where `Nearest` would move a
/// December line read in January back a year.
#[test]
fn this_year_takes_the_year_now_is_in() {
    let read_at = |now: &str, year_rule| TimeDefaults {
        now: Some(utc(now)),
        year_rule,
        ..TimeDefaults::default()
    };
    let rows: &[(TimeFormat, &str, &str, YearRule, &str)] = &[
        (
            TimeFormat::Syslog,
            "Dec 31 23:59:58",
            "2027-01-01T00:00:03Z",
            YearRule::ThisYear,
            "2027-12-31T23:59:58Z",
        ),
        (
            TimeFormat::Syslog,
            "Dec 31 23:59:58",
            "2027-01-01T00:00:03Z",
            YearRule::Nearest,
            "2026-12-31T23:59:58Z",
        ),
        (
            java("MMM d HH:mm:ss"),
            "Jun 11 09:30:00",
            "2026-11-30T00:00:00Z",
            YearRule::ThisYear,
            "2026-06-11T09:30:00Z",
        ),
        (
            java("HH:mm:ss.SSS"),
            "18:32:29.495",
            "2026-08-15T00:00:00Z",
            YearRule::ThisYear,
            "2026-01-01T18:32:29.495Z",
        ),
        (
            strptime_jiff("%b %d %H:%M:%S"),
            "Nov 30 10:00:00",
            "2026-03-01T00:00:00Z",
            YearRule::ThisYear,
            "2026-11-30T10:00:00Z",
        ),
    ];
    for (format, text, now, rule, want) in rows {
        let got = parse_time(format, text.as_bytes(), &read_at(now, *rule)).unwrap();
        assert_eq!(
            got,
            utc(want),
            "{format:?} {text} read at {now} by {rule:?}"
        );
    }
}

fn zone_at(secs: i32) -> TimeZone {
    TimeZone::fixed(Offset::from_seconds(secs).unwrap())
}

/// A Java-style pattern to print with.
fn printer(pattern: &str) -> RenderFormat {
    match java(pattern) {
        TimeFormat::Java(built) => RenderFormat::Java(built),
        other => panic!("{other:?}"),
    }
}

/// Each output form of one instant in a zone, in seconds east.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of 30 cases")]
fn each_render_format_writes_the_instant() {
    let rows: &[(RenderFormat, &str, i32, &str)] = &[
        (
            RenderFormat::Rfc3339(Fraction::Digits(3)),
            "2024-12-14T13:00:00Z",
            39_600,
            "2024-12-15T00:00:00.000+11:00",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Digits(3)),
            "2021-05-26T16:26:47.123456789Z",
            0,
            "2021-05-26T16:26:47.123Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Digits(0)),
            "2021-05-26T16:26:47.123456789Z",
            0,
            "2021-05-26T16:26:47Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Digits(12)),
            "2021-05-26T16:26:47.1Z",
            -19_800,
            "2021-05-26T10:56:47.100000000-05:30",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Trimmed(3)),
            "2025-10-08T03:24:57.6283147Z",
            0,
            "2025-10-08T03:24:57.6283147Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Trimmed(3)),
            "2025-10-07T07:41:16.90417Z",
            0,
            "2025-10-07T07:41:16.90417Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Trimmed(3)),
            "2025-10-08T03:24:57Z",
            0,
            "2025-10-08T03:24:57.000Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Trimmed(0)),
            "2025-10-08T03:24:57Z",
            0,
            "2025-10-08T03:24:57Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Groups(3)),
            "2026-04-07T07:03:00.12Z",
            0,
            "2026-04-07T07:03:00.120Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Groups(3)),
            "2026-04-07T07:03:00.1234Z",
            0,
            "2026-04-07T07:03:00.123400Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Groups(0)),
            "2026-04-07T07:03:00Z",
            0,
            "2026-04-07T07:03:00Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Groups(0)),
            "2026-04-07T07:03:00.000000001Z",
            0,
            "2026-04-07T07:03:00.000000001Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Digits(3)),
            "-000001-01-01T00:00:00Z",
            0,
            "-0001-01-01T00:00:00.000Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Digits(3)),
            "2017-03-27T08:23:35Z",
            19_800,
            "2017-03-27T13:53:35.000+05:30",
        ),
        // An offset's seconds are cut, and the time is the one at the cut offset.
        (
            RenderFormat::Rfc3339(Fraction::Digits(0)),
            "1970-01-01T00:00:00Z",
            30,
            "1970-01-01T00:00:00Z",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Digits(0)),
            "1970-01-01T00:00:00Z",
            3_630,
            "1970-01-01T01:00:00+01:00",
        ),
        (
            RenderFormat::Rfc3339(Fraction::Digits(0)),
            "1970-01-01T00:00:00Z",
            -3_630,
            "1969-12-31T23:00:00-01:00",
        ),
        // RFC 3339 has no offset of a day or more.
        (
            RenderFormat::Rfc3339(Fraction::Digits(0)),
            "1970-01-01T00:00:00Z",
            90_000,
            "1970-01-01T00:00:00Z",
        ),
        (
            RenderFormat::EpochMillis,
            "2024-09-03T10:19:57.463Z",
            36_000,
            "1725358797463",
        ),
        (
            RenderFormat::EpochSeconds,
            "2024-09-03T10:19:57Z",
            0,
            "1725358797",
        ),
        (
            RenderFormat::EpochSeconds,
            "1969-12-31T23:59:59.500Z",
            0,
            "-0.5",
        ),
        (
            RenderFormat::EpochSeconds,
            "1969-12-31T23:59:58.250Z",
            0,
            "-1.75",
        ),
        (RenderFormat::EpochSeconds, "1969-12-31T23:59:59Z", 0, "-1"),
        (
            RenderFormat::EpochSeconds,
            "1970-01-01T00:00:00.500Z",
            0,
            "0.5",
        ),
        (RenderFormat::EpochSeconds, "1970-01-01T00:00:01Z", 0, "1"),
        (
            RenderFormat::EpochMillis,
            "1969-12-31T23:59:59.9995Z",
            0,
            "-1",
        ),
        (
            RenderFormat::EpochMicros,
            "2025-11-30T00:00:00.123456789Z",
            0,
            "1764460800123456",
        ),
        (
            RenderFormat::EpochNanos,
            "2025-11-30T00:00:00.123456789Z",
            0,
            "1764460800123456789",
        ),
        (RenderFormat::EpochNanos, "1970-01-01T00:00:00Z", 0, "0"),
        (RenderFormat::Date, "2025-01-16T04:05:06Z", 0, "2025-01-16"),
        (
            RenderFormat::Date,
            "2025-01-16T20:05:06Z",
            36_000,
            "2025-01-17",
        ),
        (
            strftime_jiff("%Y-%m-%d %H:%M:%S%.f %:z"),
            "2026-11-30T00:00:01.5Z",
            36_000,
            "2026-11-30 10:00:01.5 +10:00",
        ),
        (
            strftime_jiff("%b %d %Y %H:%M:%S.%3f"),
            "2026-11-30T00:00:01.5Z",
            0,
            "Nov 30 2026 00:00:01.500",
        ),
        (
            printer("yyyy-MM-dd HH:mm:ss"),
            "2024-09-03T10:19:57.463Z",
            0,
            "2024-09-03 10:19:57",
        ),
    ];
    let failed: Vec<String> = rows
        .iter()
        .filter_map(|(format, at, secs, want)| {
            let got = render(utc(at), format, &zone_at(*secs));
            (got.as_deref().ok() != Some(*want))
                .then(|| format!("{format:?} {at} at {secs}: {got:?}, want {want}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    let mut out = String::from("at ");
    let day = utc("2026-11-30T00:00:00Z");
    render_into(day, &RenderFormat::Date, &TimeZone::UTC, &mut out).unwrap();
    assert_eq!(out, "at 2026-11-30");
}

/// Java-style patterns printed as Java prints each letter at each width,
/// the instant in UTC and the zone in seconds east.
const JAVA_PRINTS: &[(&str, &str, i32, &str)] = &[
    (
        "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
        "2026-11-30T00:00:01.123Z",
        39_600,
        "2026-11-30T11:00:01.123+11:00",
    ),
    (
        "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
        "2026-11-30T00:00:01.123Z",
        0,
        "2026-11-30T00:00:01.123Z",
    ),
    (
        "yyyy-MM-dd'T'HH:mm:ss.SSSxxx",
        "2026-11-30T00:00:01.123Z",
        0,
        "2026-11-30T00:00:01.123+00:00",
    ),
    (
        "dd/MMM/yyyy:HH:mm:ss Z",
        "2026-11-30T00:00:01Z",
        39_600,
        "30/Nov/2026:11:00:01 +1100",
    ),
    (
        "dd/MMM/yyyy:HH:mm:ss Z",
        "2026-11-30T00:00:01Z",
        0,
        "30/Nov/2026:00:00:01 +0000",
    ),
    (
        "EEE, d MMM yyyy HH:mm:ss X",
        "2026-11-30T04:30:01Z",
        19_800,
        "Mon, 30 Nov 2026 10:00:01 +0530",
    ),
    (
        "X XX XXX",
        "2026-11-30T00:00:00Z",
        36_000,
        "+10 +1000 +10:00",
    ),
    ("XXXX XXXXX", "2026-11-30T00:00:00Z", -9_000, "-0230 -02:30"),
    (
        "XXXX XXXXX",
        "2026-11-30T00:00:00Z",
        36_005,
        "+100005 +10:00:05",
    ),
    ("x xx xxx", "2026-11-30T00:00:00Z", 0, "+00 +0000 +00:00"),
    ("X Z ZZZZZ", "2026-11-30T00:00:00Z", 0, "Z +0000 Z"),
    ("ZZZZ", "2026-11-30T00:00:00Z", 36_000, "GMT+10:00"),
    ("ZZZZ", "2026-11-30T00:00:00Z", 0, "GMT"),
    ("ZZZZZ", "2026-11-30T00:00:00Z", 36_000, "+10:00"),
    (
        "EEEE, MMMM d, yyyy h:mm:ss a",
        "2026-11-30T22:05:00Z",
        0,
        "Monday, November 30, 2026 10:05:00 PM",
    ),
    ("hh:mm a", "2026-11-30T00:05:00Z", 0, "12:05 AM"),
    ("hh:mm a", "2026-11-30T12:05:00Z", 0, "12:05 PM"),
    ("k:mm H:mm HH", "2026-11-30T00:30:00Z", 0, "24:30 0:30 00"),
    (
        "y yy yyyy u-M-d",
        "2026-11-30T00:00:00Z",
        0,
        "2026 26 2026 2026-11-30",
    ),
    (
        "y yyy yyyy-MM-dd",
        "0023-05-01T00:00:00Z",
        0,
        "23 023 0023-05-01",
    ),
    ("D DD DDD", "2026-03-01T00:00:00Z", 0, "60 60 060"),
    ("D DDD", "2026-01-05T00:00:00Z", 0, "5 005"),
    // The week-based year starts on the Sunday on or before 1 January.
    ("YYYY", "2019-12-29T00:00:00Z", 0, "2020"),
    ("YYYY", "2019-12-28T00:00:00Z", 0, "2019"),
    ("YYYY-ww", "2020-01-04T00:00:00Z", 0, "2020-01"),
    ("YYYY-ww", "2020-01-05T00:00:00Z", 0, "2020-02"),
    ("YY-w W F", "2026-11-30T00:00:00Z", 0, "26-49 5 5"),
    (
        "YYYY-dd-MM HH:mm:ss",
        "2019-12-29T08:00:31Z",
        0,
        "2020-29-12 08:00:31",
    ),
    ("ss.n", "2025-08-21T05:47:13.008315207Z", 0, "13.8315207"),
    ("N", "2026-11-30T00:00:01.000000005Z", 0, "1000000005"),
    (
        "S SSS SSSSSS",
        "2026-11-30T10:00:01.123456789Z",
        0,
        "1 123 123456",
    ),
    ("G yyyy", "2026-11-30T10:00:00Z", 0, "AD 2026"),
    (
        "yyyy-MM-dd'T'HH 'o''clock' ''",
        "2026-11-30T10:00:00Z",
        0,
        "2026-11-30T10 o'clock '",
    ),
    (
        "[EEE ]MMM d[ yyyy] HH:mm:ss[.SSS][ z]",
        "2026-11-30T10:00:00Z",
        36_000,
        "Mon Nov 30 2026 20:00:00.000 +10:00",
    ),
    ("VV", "2026-11-30T10:00:00Z", 36_000, "+10:00"),
    ("hh", "2026-11-30T22:00:00Z", 0, "10"),
];

#[test]
fn java_patterns_print_as_java_does() {
    let failed: Vec<String> = JAVA_PRINTS
        .iter()
        .filter_map(|&(pattern, at, secs, want)| {
            let got = render(utc(at), &printer(pattern), &zone_at(secs));
            (got.as_deref().ok() != Some(want))
                .then(|| format!("{pattern:?} {at} at {secs}: {got:?}, want {want:?}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    let at = utc("2026-11-30T10:00:00Z");
    assert_eq!(
        render(at, &printer("z VV"), &TimeZone::UTC).unwrap(),
        "UTC UTC"
    );
}

proptest::proptest! {
    /// A pattern reads back what it printed, cut to the digits of a second
    /// it keeps, at any instant and offset.
    #[test]
    fn a_java_pattern_reads_back_what_it_printed(
        secs in -30_610_224_000_i64..=253_402_207_200,
        nanos in 0_i32..1_000_000_000,
        quarter_hours in -48_i32..=56,
        row in 0..ROUND_TRIPS.len(),
    ) {
        let pattern = ROUND_TRIPS[row].0;
        // Every section prints, so the fraction kept is the pattern's longest.
        let digits = u32::try_from(pattern.split(|c| c != 'S').map(str::len).max().unwrap_or(0)).unwrap();
        let ns = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        let ts = Timestamp::from_nanosecond(ns).unwrap();
        let zone = zone_at(quarter_hours * 900);
        let text = render(ts, &printer(pattern), &zone).unwrap();
        let d = TimeDefaults { zone, ..TimeDefaults::default() };
        let step = 10_i128.pow(9 - digits);
        let want = Timestamp::from_nanosecond(ns - ns.rem_euclid(step)).unwrap();
        let got = parse_time(&java(pattern), text.as_bytes(), &d);
        proptest::prop_assert_eq!(got.ok(), Some(want), "{} {}", pattern, text);
    }
}

#[cfg(feature = "time-tz")]
#[test]
fn a_java_zone_letter_prints_the_named_zone() {
    let sydney = TimeZone::get("Australia/Sydney").unwrap();
    let at = |pattern: &str, ts: &str| render(utc(ts), &printer(pattern), &sydney).unwrap();
    assert_eq!(
        at("HH:mm z VV XXX", "2026-11-30T00:00:00Z"),
        "11:00 AEDT Australia/Sydney +11:00"
    );
    assert_eq!(
        at("HH:mm z XXX", "2026-07-01T00:00:00Z"),
        "10:00 AEST +10:00"
    );
    let millis = RenderFormat::Rfc3339(Fraction::Digits(3));
    assert_eq!(
        render(utc("2024-12-14T13:00:00Z"), &millis, &sydney).unwrap(),
        "2024-12-15T00:00:00.000+11:00"
    );
}

/// The consumer's date step built from grippo's parts: the first format that
/// reads, the configured zone for a text with none, and RFC 3339 with
/// milliseconds in that zone, else in UTC or by the output format.
fn consumer_date(
    input: &str,
    formats: &[TimeFormat],
    zone: Option<&TimeZone>,
    output: Option<&RenderFormat>,
) -> Option<String> {
    let d = TimeDefaults {
        zone: zone.cloned().unwrap_or(TimeZone::UTC),
        now: Some(utc("2026-08-15T00:00:00Z")),
        year_rule: YearRule::ThisYear,
        ..TimeDefaults::default()
    };
    let stamp = parse_any(formats, input.trim().as_bytes(), &d).ok()?;
    let millis = RenderFormat::Rfc3339(Fraction::Digits(3));
    let (format, out_zone) = match (output, zone) {
        (Some(format), _) => (format, TimeZone::UTC),
        (None, Some(zone)) if stamp.offset.is_none() => (&millis, zone.clone()),
        (None, _) => (&millis, TimeZone::UTC),
    };
    render(stamp.timestamp, format, &out_zone).ok()
}

type ConsumerRow = (
    &'static str,
    Vec<TimeFormat>,
    Option<i32>,
    Option<RenderFormat>,
    Option<&'static str>,
);

/// The consumer's date tests, each row its input, formats, configured zone
/// in seconds east, output format and expected text. A year the text lacks
/// is the year it is read in, 2026.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of 35 cases")]
fn the_consumer_date_tests_read_and_write_the_same() {
    let iso = || vec![TimeFormat::Iso(IsoProfile::GROK), java("yyyy-MM-dd")];
    let seconds = TimeFormat::Epoch(EpochUnit::Seconds);
    let millis = TimeFormat::Epoch(EpochUnit::Millis);
    let fractions = || {
        vec![
            java("yyyy-MM-dd HH:mm:ss.SSS"),
            java("yyyy-MM-dd HH:mm:ss.SS"),
            java("yyyy-MM-dd HH:mm:ss.S"),
        ]
    };
    let rows: Vec<ConsumerRow> = vec![
        (
            "2024-12-15",
            vec![java("yyyy-MM-dd")],
            Some(0),
            None,
            Some("2024-12-15T00:00:00.000Z"),
        ),
        (
            "2024-12-15",
            vec![java("yyyy-MM-dd")],
            Some(39_600),
            None,
            Some("2024-12-15T00:00:00.000+11:00"),
        ),
        ("not a date", vec![java("yyyy-MM-dd")], None, None, None),
        (
            "18:32:29.495",
            vec![java("HH:mm:ss.SSS")],
            None,
            None,
            Some("2026-01-01T18:32:29.495Z"),
        ),
        (
            "09:30:00",
            vec![java("HH:mm:ss")],
            Some(39_600),
            None,
            Some("2026-01-01T09:30:00.000+11:00"),
        ),
        (
            "2022-08-23T04:26:41-07:00",
            vec![java("yyyy-MM-dd'T'hh:mm:ssXXX")],
            None,
            None,
            Some("2022-08-23T07:00:00.000Z"),
        ),
        (
            "Jun 11 09:30:00",
            vec![java("MMM d HH:mm:ss")],
            None,
            None,
            Some("2026-06-11T09:30:00.000Z"),
        ),
        (
            "29-02-2024 10:17:36-0700",
            vec![java(FRACTIONS)],
            None,
            None,
            Some("2024-02-29T17:17:36.000Z"),
        ),
        (
            "2020-01-16 08:00:31",
            vec![java("YYYY-dd-MM HH:mm:ss")],
            Some(0),
            None,
            Some("2019-12-29T08:00:31.000Z"),
        ),
        (
            "2019-01-01:01:01.000Z",
            vec![java("yyyy-MM-dd:HH:mm.SSSz")],
            None,
            None,
            Some("2019-01-01T00:00:00.000Z"),
        ),
        (
            "Mar 14, 2021 09:26:53",
            [iso(), vec![java(OPTIONAL_PARTS)]].concat(),
            Some(0),
            None,
            Some("2021-03-14T09:26:53.000Z"),
        ),
        (
            "Jul  9 04:05:06",
            [iso(), vec![java(OPTIONAL_PARTS)]].concat(),
            Some(0),
            None,
            Some("2026-07-09T04:05:06.000Z"),
        ),
        (
            "20250116",
            vec![java("yyyyMMdd")],
            None,
            None,
            Some("2025-01-16T00:00:00.000Z"),
        ),
        (
            "2025-01-16T04:05:06Z",
            iso(),
            None,
            Some(RenderFormat::Date),
            Some("2025-01-16"),
        ),
        (
            "2023-07-16 09:23:51.25",
            fractions(),
            Some(0),
            None,
            Some("2023-07-16T09:23:51.250Z"),
        ),
        (
            "1587230269",
            vec![seconds.clone(), millis.clone()],
            None,
            None,
            Some("2020-04-18T17:17:49.000Z"),
        ),
        (
            "1739528417000",
            vec![millis.clone()],
            None,
            None,
            Some("2025-02-14T10:20:17.000Z"),
        ),
        (
            "1749503217.306",
            vec![seconds.clone()],
            None,
            None,
            Some("2025-06-09T21:06:57.306Z"),
        ),
        (
            "0",
            vec![millis],
            None,
            None,
            Some("1970-01-01T00:00:00.000Z"),
        ),
        (
            "-86400",
            vec![seconds],
            None,
            None,
            Some("1969-12-31T00:00:00.000Z"),
        ),
        (
            "2023 Aug 9 12:41:27",
            vec![java("yyyy MMM d HH:mm:ss")],
            Some(36_000),
            None,
            Some("2023-08-09T12:41:27.000+10:00"),
        ),
        (
            "2023 Aug 9 12:41:27",
            vec![java("yyyy MMM d HH:mm:ss")],
            Some(0),
            None,
            Some("2023-08-09T12:41:27.000Z"),
        ),
        (
            "2023-08-09 12:41:27 -0500",
            vec![java("yyyy-MM-dd HH:mm:ss Z")],
            Some(36_000),
            None,
            Some("2023-08-09T17:41:27.000Z"),
        ),
        (
            "2021-05-26T16:26:47.123456789Z",
            iso(),
            None,
            None,
            Some("2021-05-26T16:26:47.123Z"),
        ),
        (
            "2025-03-01",
            iso(),
            None,
            None,
            Some("2025-03-01T00:00:00.000Z"),
        ),
        (
            "2024-09-03T10:19:57.463Z",
            iso(),
            None,
            Some(RenderFormat::EpochMillis),
            Some("1725358797463"),
        ),
        (
            "2025-10-08T03:24:57.6283147Z",
            iso(),
            None,
            Some(RenderFormat::Rfc3339(Fraction::Trimmed(3))),
            Some("2025-10-08T03:24:57.6283147Z"),
        ),
        (
            "2024-09-03T10:19:57.463Z",
            iso(),
            None,
            Some(printer("yyyy-MM-dd HH:mm:ss")),
            Some("2024-09-03 10:19:57"),
        ),
        (
            "abcdefghi\u{3a9}2024-12-15 09:30:00",
            vec![java("'abcdefghi\u{3a9}'yyyy-MM-dd HH:mm:ss")],
            Some(36_000),
            None,
            Some("2024-12-15T09:30:00.000+10:00"),
        ),
        (
            "1969-12-31T23:59:58.250Z",
            iso(),
            None,
            Some(RenderFormat::EpochSeconds),
            Some("-1.75"),
        ),
        (
            "2024-09-26T12:51:08,637",
            iso(),
            None,
            None,
            Some("2024-09-26T12:51:08.637Z"),
        ),
        ("2024-09-26,12:51:08", iso(), None, None, None),
        (
            "17/10/23 7:46:52",
            vec![java("dd/MM/yyyy H:mm:ss"), java("dd/MM/yy H:mm:ss")],
            Some(-25_200),
            None,
            Some("2023-10-17T07:46:52.000-07:00"),
        ),
        (
            "2025-08-21 05:47:13.8315207 +0000 UTC",
            vec![java("yyyy-MM-dd HH:mm:ss.n Z z")],
            None,
            None,
            Some("2025-08-21T05:47:13.008Z"),
        ),
        (
            "2013-07-01 11:27:23 PST",
            vec![java("yyyy-MM-dd HH:mm:ss z")],
            None,
            None,
            Some("2013-07-01T19:27:23.000Z"),
        ),
    ];
    let failed: Vec<String> = rows
        .iter()
        .filter_map(|(input, formats, secs, output, want)| {
            let zone = secs.map(zone_at);
            let got = consumer_date(input, formats, zone.as_ref(), output.as_ref());
            (got.as_deref() != *want).then(|| format!("{input:?} {secs:?}: {got:?}, want {want:?}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// 2016-12-31T23:59:59Z, the second before the leap second that ended that year.
const BEFORE_LEAP: i64 = 1_483_228_799;

/// A leap second is the last second of a minute with a count of a second or more past it.
#[test]
fn render_parts_writes_a_leap_second_as_second_60() {
    use Fraction::{Digits, Groups, Trimmed};
    use RangeError::{Instant, Second};
    let rfc = RenderFormat::Rfc3339;
    let rows: &[(i64, u32, RenderFormat, i32, Result<&str, RangeError>)] = &[
        (
            BEFORE_LEAP,
            1_000_000_000,
            rfc(Digits(0)),
            0,
            Ok("2016-12-31T23:59:60Z"),
        ),
        (
            BEFORE_LEAP,
            1_500_000_000,
            rfc(Digits(3)),
            0,
            Ok("2016-12-31T23:59:60.500Z"),
        ),
        (
            BEFORE_LEAP,
            1_999_999_999,
            rfc(Digits(9)),
            0,
            Ok("2016-12-31T23:59:60.999999999Z"),
        ),
        (
            BEFORE_LEAP,
            1_500_000_000,
            rfc(Trimmed(0)),
            39_600,
            Ok("2017-01-01T10:59:60.5+11:00"),
        ),
        (
            BEFORE_LEAP,
            1_500_000_000,
            rfc(Groups(0)),
            -19_800,
            Ok("2016-12-31T18:29:60.500-05:30"),
        ),
        // The offset's seconds are cut, as for any instant.
        (
            BEFORE_LEAP,
            1_000_000_000,
            rfc(Digits(0)),
            30,
            Ok("2016-12-31T23:59:60Z"),
        ),
        // Before 1970 the last second of a minute is still second 59.
        (
            -1,
            1_250_000_000,
            rfc(Digits(2)),
            0,
            Ok("1969-12-31T23:59:60.25Z"),
        ),
        // Under a second it is an instant like any other.
        (
            BEFORE_LEAP,
            999_999_999,
            rfc(Digits(3)),
            0,
            Ok("2016-12-31T23:59:59.999Z"),
        ),
        (
            BEFORE_LEAP + 1,
            0,
            rfc(Digits(0)),
            0,
            Ok("2017-01-01T00:00:00Z"),
        ),
        // Not a leap second: another second of the minute, two seconds or more, a form with no second 60.
        (
            BEFORE_LEAP - 1,
            1_000_000_000,
            rfc(Digits(0)),
            0,
            Err(Second),
        ),
        (BEFORE_LEAP, 2_000_000_000, rfc(Digits(0)), 0, Err(Second)),
        (BEFORE_LEAP, u32::MAX, rfc(Digits(0)), 0, Err(Second)),
        (
            BEFORE_LEAP,
            1_000_000_000,
            RenderFormat::EpochSeconds,
            0,
            Err(Second),
        ),
        (
            BEFORE_LEAP,
            1_000_000_000,
            RenderFormat::Date,
            0,
            Err(Second),
        ),
        (i64::MAX, 0, rfc(Digits(0)), 0, Err(Instant)),
        (i64::MIN, 0, rfc(Digits(0)), 0, Err(Instant)),
    ];
    for (secs, nanos, format, offset, want) in rows {
        let zone = zone_at(*offset);
        let want = (*want).map(str::to_owned).map_err(TimeError::Range);
        assert_eq!(
            render_parts(*secs, *nanos, format, &zone),
            want,
            "{secs} + {nanos} ns in {format:?} at {offset}"
        );
    }
}

#[test]
fn a_render_format_built_from_text_fails_at_build() {
    use StrptimeDialect::{Java, Jiff, PercentL};
    let built = RenderFormat::strftime;
    assert_eq!(built(Jiff, "%Y-%m-%d").unwrap(), strftime_jiff("%Y-%m-%d"));
    assert_eq!(
        built(PercentL, "%H:%M:%S.%L").unwrap(),
        strftime_jiff("%H:%M:%S.%f")
    );
    assert!(matches!(
        built(Java, "yyyy-MM-dd").unwrap(),
        RenderFormat::Java(_)
    ));
    for (dialect, text) in [(Jiff, "%+"), (Jiff, "%Y %"), (PercentL, "%Z")] {
        assert!(
            matches!(built(dialect, text), Err(FormatError::Directive(_))),
            "{dialect:?} {text}"
        );
    }
    assert!(matches!(
        built(Java, "yyyy QQ"),
        Err(FormatError::Pattern { .. })
    ));
}

#[test]
fn a_format_cache_builds_each_text_once() {
    use StrptimeDialect::{Java, Jiff};
    use std::sync::Arc;
    let cache = FormatCache::new(2);
    assert!(cache.is_empty());
    let first = cache.time_format(Java, "yyyy-MM-dd").unwrap();
    let again = cache.time_format(Java, "yyyy-MM-dd").unwrap();
    assert!(Arc::ptr_eq(&first, &again));
    let other = cache.time_format(Jiff, "yyyy-MM-dd").unwrap();
    assert!(!Arc::ptr_eq(&first, &other));
    assert_eq!(*other, strptime_jiff("yyyy-MM-dd"));
    assert!(cache.time_format(Java, "yyyy QQ").is_err());
    assert!(cache.time_format(Jiff, "%Y %?").is_err());
    assert_eq!(cache.len(), (1, 0));
    let year = cache.render_format(Jiff, "%Y").unwrap();
    assert!(Arc::ptr_eq(
        &year,
        &cache.render_format(Jiff, "%Y").unwrap()
    ));
    // Past the limit a text is built each time and not kept.
    cache.time_format(Jiff, "%H").unwrap();
    let past = cache.time_format(Jiff, "%M").unwrap();
    assert!(!Arc::ptr_eq(&past, &cache.time_format(Jiff, "%M").unwrap()));
    assert_eq!((cache.len(), cache.limit()), ((2, 1), 2));
    assert_eq!(FormatCache::default().limit(), FormatCache::DEFAULT_LIMIT);
    let shared = FormatCache::default();
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for i in 0..50 {
                    let text = format!("%Y {}", i % 10);
                    assert!(shared.time_format(Jiff, &text).is_ok());
                }
            });
        }
    });
    assert_eq!(shared.len(), (10, 0));
}

/// `ZonedDateTime.parse` with a region id after an offset, which places the time.
#[cfg(feature = "time-tz")]
#[test]
fn a_java_pattern_reads_a_zone_id_after_the_offset() {
    let d = TimeDefaults::default();
    let readings = java::reference::build(ISO_ZONED).unwrap();
    for (input, want) in [
        // A time the clock shows twice.
        (
            "2026-11-01T01:30:00-05:00[America/New_York]",
            Some("2026-11-01T06:30:00Z"),
        ),
        (
            "2026-11-01T01:30:00-04:00[America/New_York]",
            Some("2026-11-01T05:30:00Z"),
        ),
        // An offset the zone doesn't have then.
        (
            "2011-07-03T10:15:30+01:00[Europe/Paris]",
            Some("2011-07-03T09:15:30Z"),
        ),
        (
            "2011-12-03T10:15:30+01:00[Europe/Paris]",
            Some("2011-12-03T09:15:30Z"),
        ),
        (
            "2011-07-03T10:15:30+02:00[Europe/Paris]",
            Some("2011-07-03T08:15:30Z"),
        ),
        ("2011-12-03T10:15:30Z[UTC]", Some("2011-12-03T10:15:30Z")),
        ("2011-12-03T10:15:30+01:00[Mars/Olympus_Mons]", None),
        ("2011-12-03T10:15:30+01:00[europe/paris]", None),
        ("2011-12-03T10:15:30+01:00[]", None),
    ] {
        let got = parse_time(&java(ISO_ZONED), input.as_bytes(), &d);
        assert_eq!(got.ok(), want.map(utc), "{input}");
        let tried = java::reference::parse(&readings, input.as_bytes(), &d);
        assert_eq!(tried.ok().map(|s| s.timestamp), want.map(utc), "{input}");
    }
}

/// A pattern that arrives with each document is built once and kept up to the limit, and a stream
/// of patterns seen once can't grow the cache past it.
#[test]
fn a_format_cache_bounds_the_patterns_a_stream_of_documents_brings() {
    use std::sync::Arc;
    const LIMIT: usize = 8;
    let cache = FormatCache::new(LIMIT);
    let d = TimeDefaults::default();
    let mut kept: Vec<Arc<TimeFormat>> = Vec::new();
    for i in 0..400_u32 {
        let (pattern, input, want) = match i % 4 {
            0 => (
                ISO_ZONED.to_owned(),
                "2011-12-03T10:15:30+01:00".to_owned(),
                "2011-12-03T09:15:30Z",
            ),
            1 => (
                ISO_LOCAL.to_owned(),
                "2011-12-03T10:15:30".to_owned(),
                "2011-12-03T10:15:30Z",
            ),
            2 => (
                "dd/MM/yyyy".to_owned(),
                "03/12/2011".to_owned(),
                "2011-12-03T00:00:00Z",
            ),
            _ => (
                format!("yyyy-MM-dd'x{i}'"),
                format!("2011-12-03x{i}"),
                "2011-12-03T00:00:00Z",
            ),
        };
        let format = cache.time_format(StrptimeDialect::Java, &pattern).unwrap();
        assert_eq!(
            parse_time(&format, input.as_bytes(), &d),
            Ok(utc(want)),
            "{pattern}"
        );
        if i < 3 {
            kept.push(format);
        } else if i % 4 != 3 {
            assert!(
                Arc::ptr_eq(&format, &kept[usize::try_from(i % 4).unwrap()]),
                "{pattern}"
            );
        }
        assert!(cache.len().0 <= LIMIT, "{} patterns held", cache.len().0);
    }
    assert_eq!(cache.len(), (LIMIT, 0));
}

/// Formats from a consumer's corpus, one per line before a tab, in the file
/// the environment variable `var` names. `None` when it isn't set: the corpus
/// stays out of this repository.
fn date_corpus(var: &str) -> Option<Vec<String>> {
    let path = std::env::var_os(var)?;
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{var}: {e}"));
    let formats: Vec<String> = text
        .lines()
        .filter_map(|l| l.split('\t').next())
        .filter(|f| !f.is_empty())
        .map(str::to_owned)
        .collect();
    assert!(!formats.is_empty(), "{var} names a file with no formats");
    Some(formats)
}

/// Every Java-style pattern in the corpus builds, prints an instant, and
/// reads back what it printed, but for the named words that aren't patterns.
#[test]
fn the_java_date_corpus_builds_and_prints() {
    let Some(formats) = date_corpus("GRIPPO_JAVA_DATE_FORMATS") else {
        return;
    };
    let ts = utc("2026-11-30T10:00:01.123Z");
    let d = TimeDefaults {
        now: Some(ts),
        ..TimeDefaults::default()
    };
    let mut refused = Vec::new();
    let mut unread = Vec::new();
    for text in &formats {
        let Ok(format) = TimeFormat::strptime(StrptimeDialect::Java, text) else {
            refused.push(text.as_str());
            continue;
        };
        let printed = render(ts, &printer(text), &TimeZone::UTC).unwrap();
        if let Err(e) = parse(&format, printed.as_bytes(), &d) {
            unread.push(format!("{text} printed {printed:?}: {e}"));
        }
    }
    assert!(unread.is_empty(), "{unread:#?}");
    let named = |t: &&&str| t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let odd: Vec<&&str> = refused.iter().filter(|t| !named(t)).collect();
    assert!(odd.is_empty(), "{odd:?}");
}

/// Every strftime format in the corpus builds to write, but for `%+`,
/// which jiff doesn't define.
#[test]
fn the_strftime_date_corpus_builds() {
    let Some(formats) = date_corpus("GRIPPO_STRFTIME_DATE_FORMATS") else {
        return;
    };
    let failed: Vec<&String> = formats
        .iter()
        .filter(|text| !text.contains("%+"))
        .filter(|text| RenderFormat::strftime(StrptimeDialect::Jiff, text).is_err())
        .collect();
    assert!(failed.is_empty(), "{failed:?}");
}

/// The Java reference's `ISO8601` and a java.time `SSS`, run on the same
/// rows: upper-case `T` and `Z` only, and exactly three fraction digits.
#[test]
fn strict_readings_refuse_what_the_java_reference_refuses() {
    let d = TimeDefaults::default();
    let iso = |format: &TimeFormat, text: &str| parse_time(format, text.as_bytes(), &d).is_ok();
    for (text, strict) in [
        ("2026-11-30T10:00:00", true),
        ("2026-11-30T10:00:00,5Z", true),
        ("2026-11-30T10:00:00+1000", true),
        ("2026-11-30T10:00:00+10", true),
        ("2026-11-30T10:00Z", true),
        ("2026-11-30t10:00:00z", false),
        ("2026-11-30T10:00:00z", false),
        ("2026-11-30t10:00:00Z", false),
        ("2026-11-30 10:00:00Z", false),
        ("2026-12-31T23:59:60Z", false),
    ] {
        assert_eq!(
            iso(&TimeFormat::Iso(IsoProfile::JAVA_STRICT), text),
            strict,
            "{text}"
        );
        assert!(
            iso(&TimeFormat::Iso(IsoProfile::GROK), text),
            "{text}, the default"
        );
    }

    let pattern = "yyyy-MM-dd HH:mm:ss.SSS";
    let strict = TimeFormat::strptime(StrptimeDialect::JavaStrict, pattern).unwrap();
    let loose = TimeFormat::strptime(StrptimeDialect::Java, pattern).unwrap();
    for (text, reads) in [
        ("2024-12-15 09:30:40.250", true),
        ("2024-12-15 09:30:40.25", false),
        ("2024-12-15 09:30:40.2", false),
        ("2024-12-15 09:30:40.2500", false),
    ] {
        assert_eq!(iso(&strict, text), reads, "{text}");
        assert!(iso(&loose, text), "{text}, Java reads any count");
    }
    assert_eq!(
        parse_time(&strict, b"2024-12-15 09:30:40.250", &d).ok(),
        parse_time(&loose, b"2024-12-15 09:30:40.250", &d).ok()
    );
}

/// What an ISO profile makes of a text with a date alone, a date joined to a time by `T`, `t` and a
/// space, and a text that is neither: the instant or the error's text. The texts are 9, 10 and 11
/// bytes, a date the month lacks, and bytes that are no date.
#[test]
fn an_iso_text_with_a_date_alone_or_no_time_is_read_or_refused_by_profile() {
    const NOT_ISO: &str = "not an ISO 8601 timestamp";
    const DAY: &str = "day past the end of its month";
    const MONTH: &str = "month out of range 1..=12";
    let (grok, java, strict) = (
        IsoProfile::GROK,
        IsoProfile::JAVA_STRICT,
        IsoProfile::STRICT,
    );
    let rows: [(IsoProfile, &[u8], Result<&str, &str>); 26] = [
        (java, b"2026-11-30", Ok("2026-11-30T00:00:00Z")),
        (grok, b"2026-11-30", Err(NOT_ISO)),
        (strict, b"2026-11-30", Err(NOT_ISO)),
        (java, b"2026-02-30", Err(DAY)),
        (java, b"2026-02-29", Err(DAY)),
        (java, b"2024-02-29", Ok("2024-02-29T00:00:00Z")),
        (java, b"2026-13-01", Err(MONTH)),
        (java, b"2026-00-01", Err(MONTH)),
        (java, b"2026-12-00", Err(DAY)),
        (java, b"2026-11-3", Err(NOT_ISO)),
        (java, b"2026-11-300", Err(NOT_ISO)),
        (java, b"2026-11-30t", Err(NOT_ISO)),
        (java, b"2026-11-30 ", Err(NOT_ISO)),
        (java, b"2026-11-30T", Err(NOT_ISO)),
        (grok, b"2026-11-30T", Err(NOT_ISO)),
        (java, b"2026-11-30t10:00:00", Err(NOT_ISO)),
        (java, b"2026-11-30 10:00:00", Err(NOT_ISO)),
        (grok, b"2026-11-30t10:00:00", Ok("2026-11-30T10:00:00Z")),
        (grok, b"2026-11-30 10:00:00", Ok("2026-11-30T10:00:00Z")),
        (java, b"2026-11-30T10:00:00", Ok("2026-11-30T10:00:00Z")),
        (java, b"2026/11/30", Err(NOT_ISO)),
        (java, b"2026113000", Err(NOT_ISO)),
        (java, b"abcd-ef-gh", Err(NOT_ISO)),
        (
            java,
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
            Err(NOT_ISO),
        ),
        (java, b"", Err(NOT_ISO)),
        (grok, b"2026-11-3", Err(NOT_ISO)),
    ];
    let defaults = TimeDefaults::default();
    for (profile, text, want) in rows {
        let got = parse(&TimeFormat::Iso(profile), text, &defaults)
            .map(|stamp| stamp.timestamp.to_string())
            .map_err(|e| e.to_string());
        assert_eq!(
            got.as_deref().map_err(String::as_str),
            want,
            "{profile:?} on {:?}",
            String::from_utf8_lossy(text)
        );
    }
}

proptest::proptest! {
    /// The kernels give the general reader's answer, errors included, and it's the instant the
    /// digits spell in nanoseconds.
    #[test]
    fn short_epochs_read_as_the_general_reader_does(
        whole in "[0-9]{1,25}",
        frac in "[0-9]{0,12}",
        sign in proptest::sample::select(vec!["", "-", "+"]),
        unit in proptest::sample::select(vec![
            EpochUnit::Seconds,
            EpochUnit::Millis,
            EpochUnit::Micros,
            EpochUnit::Nanos,
            EpochUnit::Auto,
        ]),
    ) {
        let neg = sign == "-";
        let text = if frac.is_empty() { format!("{sign}{whole}") } else { format!("{sign}{whole}.{frac}") };
        let short = parse(&TimeFormat::Epoch(unit), text.as_bytes(), &TimeDefaults::default())
            .map(|stamp| stamp.timestamp);
        let wide = super::epoch::linear(text.as_bytes(), unit);
        proptest::prop_assert_eq!(&short, &wide, "{} {:?}", text, unit);

        let count: i128 = whole.parse().unwrap();
        let places = match unit {
            EpochUnit::Seconds => 9,
            EpochUnit::Millis => 6,
            EpochUnit::Micros => 3,
            EpochUnit::Auto if count <= 1_000_000_000_000 => 9,
            EpochUnit::Auto if count <= 1_000_000_000_000_000 => 6,
            EpochUnit::Auto if !neg && whole.trim_start_matches('0').len() == 18 => {
                proptest::prop_assert_eq!(wide, Err(TimeError::UnitNeeded));
                return Ok(());
            }
            EpochUnit::Auto if count <= 1_000_000_000_000_000_000 => 3,
            _ => 0,
        };
        let spelled: i128 = format!("{whole}{frac:0<places$.places$}").parse().unwrap();
        let want = Timestamp::from_nanosecond(if neg { -spelled } else { spelled });
        proptest::prop_assert_eq!(wide, want.map_err(TimeError::instant), "{} {:?}", text, unit);
    }

    /// A typed integer reads as its printed digits do, errors included.
    #[test]
    fn typed_counts_read_as_their_digits_do(
        n in proptest::prop_oneof![
            proptest::num::i64::ANY,
            -100_000_000_000_000_000_i64..1_000_000_000_000_000_000,
        ],
        unit in proptest::sample::select(vec![
            EpochUnit::Seconds,
            EpochUnit::Millis,
            EpochUnit::Micros,
            EpochUnit::Nanos,
            EpochUnit::Auto,
            EpochUnit::FileTime,
            EpochUnit::DotNetTicks,
        ]),
    ) {
        let format = TimeFormat::Epoch(unit);
        let kind = |r: Result<Stamp, TimeError>| r.map_err(|e| std::mem::discriminant(&e));
        let defaults = TimeDefaults::default();
        let typed = kind(parse_value(&format, &Value::Int(n), &defaults));
        let text = kind(parse(&format, n.to_string().as_bytes(), &defaults));
        proptest::prop_assert_eq!(typed, text, "{} {:?}", n, unit);
    }
}

/// The units a count kernel reads, which is every one but the Windows tick counts.
const PLAIN_UNITS: [EpochUnit; 5] = [
    EpochUnit::Seconds,
    EpochUnit::Millis,
    EpochUnit::Micros,
    EpochUnit::Nanos,
    EpochUnit::Auto,
];

/// A reading as the text a caller sees: the stamp, or the error's variant and message.
fn shown(read: &Result<Stamp, TimeError>) -> String {
    match read {
        Ok(stamp) => format!("{stamp:?}"),
        Err(e) => format!("{e:?}: {e}"),
    }
}

/// [`parse_value`] of `value` in `unit` is what the general reader makes of it, error text and
/// kind included. Whether the count kernel settled it.
fn count_reads_as_general_does(unit: EpochUnit, value: &Value<'_>) -> bool {
    let format = TimeFormat::Epoch(unit);
    let defaults = TimeDefaults::default();
    let read = parse_value(&format, value, &defaults);
    let general = kernel::probe::without_kernels(|| {
        shown(&value_general(&format, value, &defaults, |text| {
            parse(&format, text, &defaults)
        }))
    });
    assert_eq!(shown(&read), general, "{unit:?} {value:?}");
    assert_eq!(
        kernel::probe::without_kernels(|| shown(&parse_value(&format, value, &defaults))),
        general,
        "kernels off, {unit:?} {value:?}"
    );
    kernel::count_value(unit, value).is_some()
}

/// A deterministic stream of 64-bit words, `SplitMix64`.
fn splitmix(mut state: u64) -> impl FnMut() -> u64 {
    move || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Floats near each band's edge, the sizes that matter to `Auto`, and the ones that never read.
fn float_cases() -> Vec<f64> {
    let mut cases = vec![
        1_700_000_000.0,
        1_700_000_000.5,
        1_700_000_000.123,
        1_700_000_000.123_456,
        1_700_000_000.123_456_7,
        1_700_000_000.999_999,
        1_700_000_000.999_999_9,
        1_700_000_000_000.0,
        1_700_000_000_000.123,
        1_700_000_000_000.123_4,
        1_700_000_000_000.5,
        1_700_000_000_000_000.0,
        1_700_000_000_000_000.5,
        1_700_000_000_000_001.0,
        1_000_000_000_000.0,
        1_000_000_000_001.0,
        1_000_000_000_000_000.0,
        1_000_000_000_000_000.5,
        // Either side of the instant range's ends, in the band of 3 places.
        253_402_207_200.999,
        253_402_207_201.0,
        377_705_023_201.0,
        377_705_023_201.001,
        377_705_023_200.999,
        0.0,
        0.5,
        0.123_456,
        0.123_456_7,
        0.000_001,
        0.000_000_1,
        1e-9,
        12_345.123_456_789,
        1.123_456_7,
        0.123_456_789,
        0.1 + 0.2,
        f64::from_bits(1),
        f64::MIN_POSITIVE,
        f64::EPSILON,
        1e16,
        1e17,
        1e18,
        1e19,
        1e22,
        1e23,
        1e300,
        1.844_674_407_370_955_2e19,
        9.223_372_036_854_776e18,
        f64::MAX,
        f64::NAN,
        f64::INFINITY,
    ];
    for edge in [
        8_589_934_592.0_f64,
        8_796_093_022_208.0,
        9_007_199_254_740_992.0,
    ] {
        cases.extend([
            edge.next_down(),
            edge,
            edge.next_up(),
            edge + 0.5,
            edge - 0.5,
            edge + 0.001,
        ]);
    }
    let negatives: Vec<f64> = cases.iter().map(|f| -f).collect();
    cases.extend(negatives);
    cases
}

/// A float reads as the digits it prints do: stamp, error text and kind, on every plain unit.
#[test]
fn a_float_count_reads_as_its_printed_digits_do() {
    let defaults = TimeDefaults::default();
    let mut taken = 0;
    for f in float_cases() {
        for unit in PLAIN_UNITS {
            taken += usize::from(count_reads_as_general_does(unit, &Value::Float(f)));
        }
        // The general reader gets a float through its text, so the two agree outright.
        let text = format!("{f}");
        if text.len() <= 32 {
            let value = Value::Float(f);
            let format = TimeFormat::Epoch(EpochUnit::Auto);
            assert_eq!(
                shown(&parse_value(&format, &value, &defaults)),
                shown(&parse(&format, text.as_bytes(), &defaults)),
                "{text}"
            );
        }
    }
    assert!(taken > 150, "the kernel took {taken} readings");

    // The decimals a record holds, and every bit pattern the generator reaches.
    let mut next = splitmix(0x5EED_0001);
    let mut decimals = 0;
    for _ in 0..100_000 {
        let places = usize::try_from(next() % 10).unwrap_or(0);
        let whole_digits = u32::try_from(next() % 16 + 1).unwrap_or(1);
        let whole = next() % 10_u64.pow(whole_digits);
        let frac = next() % 10_u64.pow(u32::try_from(places).unwrap_or(0));
        let sign = if next().is_multiple_of(4) { "-" } else { "" };
        let text = if places == 0 {
            format!("{sign}{whole}")
        } else {
            format!("{sign}{whole}.{frac:0places$}")
        };
        let f: f64 = text.parse().unwrap_or(0.0);
        for unit in PLAIN_UNITS {
            decimals += usize::from(count_reads_as_general_does(unit, &Value::Float(f)));
        }
    }
    assert!(decimals > 100_000, "the kernel took {decimals} decimals");
    for _ in 0..100_000 {
        let f = f64::from_bits(next());
        for unit in PLAIN_UNITS {
            count_reads_as_general_does(unit, &Value::Float(f));
        }
    }
}

/// The floats the kernel takes and the ones it leaves to the general reader.
#[test]
fn the_count_kernel_takes_short_decimals_only() {
    // `Auto` reads each size as the unit it is, so every value here is an instant in range.
    let auto = EpochUnit::Auto;
    for f in [
        1_700_000_000.0,
        1_700_000_000.123_456,
        -1_700_000_000.5,
        1_700_000_000_000.123,
        1_700_000_000_000_000.0,
        0.0,
        -0.0,
        8_589_934_592.0,
        8_796_093_022_208.0,
        9_007_199_254_740_992.0 - 2.0,
    ] {
        assert!(kernel::count_value(auto, &Value::Float(f)).is_some(), "{f}");
    }
    for f in [
        1_700_000_000.123_456_7,
        1_700_000_000_000.123_4,
        1_700_000_000_000_000.5,
        0.1 + 0.2,
        1e-7,
        9_007_199_254_740_992.0,
        1e300,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        assert!(kernel::count_value(auto, &Value::Float(f)).is_none(), "{f}");
    }
    // A string, a bool and the Windows units are the general reader's.
    for (unit, value) in [
        (auto, Value::Str("1700000000".into())),
        (auto, Value::Bool(true)),
        (auto, Value::Null),
        (EpochUnit::FileTime, Value::Int(132_000_000_000_000_000)),
        (EpochUnit::DotNetTicks, Value::UInt(638_000_000_000_000_000)),
        (EpochUnit::FileTime, Value::Float(1.5)),
    ] {
        assert!(
            kernel::count_value(unit, &value).is_none(),
            "{unit:?} {value:?}"
        );
    }
    let read = |f: f64| {
        parse_value(
            &TimeFormat::Epoch(auto),
            &Value::Float(f),
            &TimeDefaults::default(),
        )
    };
    assert_eq!(
        read(-0.0).map(|s| s.timestamp).ok(),
        Some(Timestamp::UNIX_EPOCH)
    );
    assert_eq!(
        read(-1.5).map(|s| s.timestamp).ok(),
        Some(utc("1969-12-31T23:59:58.5Z"))
    );
}

/// A count reads as the general reader reads it at every size that matters: zero, the units'
/// range ends, `Auto`'s sizes, and the limits of both integer types.
#[test]
fn an_integer_count_reads_as_general_does() {
    let mut counts = vec![0_i64, 1, -1, i64::MIN, i64::MAX];
    let (min, max) = (Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
    for places in [0_u32, 3, 6, 9] {
        let unit = 10_i64.pow(places);
        // Nanoseconds reach past `i64` at the instant range's ends, so those ends have no count.
        for (end, step) in [(max, 1), (max, unit), (min, -1), (min, -unit)] {
            if let Some(n) = end.checked_mul(unit).and_then(|n| n.checked_add(step)) {
                counts.extend([n, n - step.signum()]);
            }
        }
    }
    for edge in [
        1_000_000_000_000_i64,
        1_000_000_000_000_000,
        100_000_000_000_000_000,
        1_000_000_000_000_000_000,
        // The windows the seconds, milliseconds and microseconds kernels test first.
        1 << 37,
        1 << 47,
        1 << 57,
    ] {
        counts.extend([edge - 1, edge, edge + 1, -edge, 1 - edge, -edge - 1]);
    }
    let mut taken = 0;
    for n in counts {
        for unit in PLAIN_UNITS {
            taken += usize::from(count_reads_as_general_does(unit, &Value::Int(n)));
            if let Ok(u) = u64::try_from(n) {
                taken += usize::from(count_reads_as_general_does(unit, &Value::UInt(u)));
            }
        }
    }
    for n in [u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) - 1] {
        for unit in PLAIN_UNITS {
            count_reads_as_general_does(unit, &Value::UInt(n));
        }
    }
    assert!(taken > 100, "the kernel took {taken} counts");
}

/// The text of a count reads as the general reader reads it, error text and kind included, and
/// whether the count kernel settled it.
fn count_text_reads_as_general_does(unit: EpochUnit, text: &[u8]) -> bool {
    let format = TimeFormat::Epoch(unit);
    let defaults = TimeDefaults::default();
    let read = parse(&format, text, &defaults);
    let general = kernel::probe::without_kernels(|| parse(&format, text, &defaults));
    assert_eq!(
        shown(&read),
        shown(&general),
        "{unit:?} {:?}",
        String::from_utf8_lossy(text)
    );
    kernel::head_lanes(text).is_some_and(|head| kernel::count_text(head, text, unit).is_some())
}

/// A count's text reads as the general reader reads it at every length from 1 to 20, with leading
/// zeros, behind a minus sign, which the kernel leaves to the general reader, and with any byte
/// value at any position of a count.
#[test]
fn a_count_text_reads_as_general_does() {
    let mut taken = 0;
    for unit in PLAIN_UNITS {
        for len in 1..=20 {
            let digits = &b"17000000001234567890"[..len];
            let zeros = vec![b'0'; len];
            for text in [digits, zeros.as_slice()] {
                taken += usize::from(count_text_reads_as_general_does(unit, text));
                let minus = [b"-", text].concat();
                assert!(!count_text_reads_as_general_does(unit, &minus), "{minus:?}");
            }
        }
        // Every byte value at each position of the shortest, a usual and the longest count.
        for count in [&b"17000000"[..], b"1700000000123", b"1700000000123456"] {
            for at in 0..count.len() {
                for byte in 0..=u8::MAX {
                    let mut text = count.to_vec();
                    text[at] = byte;
                    count_text_reads_as_general_does(unit, &text);
                }
            }
        }
        for text in [
            &b"+1700000000"[..],
            b"1700000000.5",
            b"-1700000000.123456",
            b"1700000000 ",
            b" 1700000000",
            b"1700000000\n",
            b"--1700000000",
            b"-",
            b"",
        ] {
            assert!(!count_text_reads_as_general_does(unit, text), "{text:?}");
        }
    }
    assert!(taken > 40, "the kernel took {taken} counts");
}

/// A text with more than one field out of range reports the first, in the order month, day, hour,
/// minute, second, and a leap second is a valid 59.
#[test]
fn a_text_with_two_bad_fields_reports_the_first() {
    let defaults = TimeDefaults::default();
    let formats = [
        strptime_jiff("%Y-%m-%d %H:%M:%S"),
        TimeFormat::strptime(StrptimeDialect::Java, "yyyy-MM-dd HH:mm:ss").unwrap(),
    ];
    let rows: [(&str, Option<&str>); 11] = [
        ("2026-13-01 25:00:00", Some("month out of range 1..=12")),
        ("2026-13-32 25:61:61", Some("month out of range 1..=12")),
        ("2026-02-30 25:61:61", Some("day past the end of its month")),
        ("2026-02-29 25:61:61", Some("day past the end of its month")),
        ("2026-04-31 10:30:00", Some("day past the end of its month")),
        ("2024-02-29 25:61:61", Some("hour out of range")),
        ("2026-01-31 24:61:61", Some("hour out of range")),
        ("2026-01-31 10:60:61", Some("minute out of range 0..=59")),
        ("2026-01-31 10:30:61", Some("second out of range 0..=59")),
        ("2026-01-31 10:30:60", None),
        ("2024-02-29 10:30:59", None),
    ];
    for format in &formats {
        for (text, refused) in rows {
            let read = parse(format, text.as_bytes(), &defaults);
            match (read, refused) {
                (Ok(_), None) => {}
                (Err(TimeError::Range(e)), Some(message)) => {
                    assert_eq!(e.to_string(), message, "{text}");
                }
                (read, _) => panic!("{text}: {read:?}"),
            }
        }
    }
    let iso = TimeFormat::Iso(IsoProfile::GROK);
    for (text, message) in [
        ("2026-13-01T25:00:00", "month out of range 1..=12"),
        ("2026-02-30T25:61:61", "day past the end of its month"),
    ] {
        let Err(TimeError::Range(e)) = parse(&iso, text.as_bytes(), &defaults) else {
            panic!("{text}");
        };
        assert_eq!(e.to_string(), message, "{text}");
    }
}

/// What chrono makes of `input` in `format`: nanoseconds since the
/// epoch, and the offset the text named. Text with no offset is placed `tz`
/// seconds east, as `Parsed::to_datetime_with_timezone` places it.
fn chrono_reads(format: &str, input: &str, tz: i32) -> Option<(i128, Option<i32>)> {
    use chrono::FixedOffset;
    use chrono::format::{Parsed, StrftimeItems, parse};
    let total = |secs: i64, nanos: u32| i128::from(secs) * 1_000_000_000 + i128::from(nanos);
    let mut parsed = Parsed::new();
    parse(&mut parsed, input, StrftimeItems::new(format)).ok()?;
    if let Some(offset) = parsed.offset() {
        let at = parsed.to_datetime().ok()?;
        Some((
            total(at.timestamp(), at.timestamp_subsec_nanos()),
            Some(offset),
        ))
    } else {
        let at = parsed
            .to_datetime_with_timezone(&FixedOffset::east_opt(tz)?)
            .ok()?;
        Some((total(at.timestamp(), at.timestamp_subsec_nanos()), None))
    }
}

/// What `StrptimeDialect::Chrono` makes of `input` in `format`, the same way.
fn chrono_dialect_reads(format: &str, input: &str, tz: i32) -> Option<(i128, Option<i32>)> {
    let format = TimeFormat::strptime(StrptimeDialect::Chrono, format).ok()?;
    let defaults = TimeDefaults {
        zone: TimeZone::fixed(Offset::from_seconds(tz).ok()?),
        ..TimeDefaults::default()
    };
    let stamp = parse(&format, input.as_bytes(), &defaults).ok()?;
    Some((
        stamp.timestamp.as_nanosecond(),
        stamp.offset.map(Offset::seconds),
    ))
}

/// How the chrono dialect and chrono read `input` apart, if they do. Text
/// chrono reads in a year past jiff's is left out, as no instant here holds it.
fn disagreement(format: &str, input: &str, tz: i32) -> Option<String> {
    let theirs = chrono_reads(format, input, tz);
    if theirs.is_some_and(|(ns, _)| Timestamp::from_nanosecond(ns).is_err()) {
        return None;
    }
    let ours = chrono_dialect_reads(format, input, tz);
    (ours != theirs).then(|| format!("{format:?} {input:?}: grippo {ours:?}, chrono {theirs:?}"))
}

/// Rows from chrono 0.4.45's own tests: `Ok(dt)` and `is_err` in
/// src/datetime/tests.rs:1159-1300, where `dt` is 2013-08-09T23:54:35-09:00.
/// Each is `(format, input, chrono reads it)`.
const ZONE_ROWS: &[(&str, &str, bool)] = &[
    ("%b %d %Y %H:%M:%S %z", "Aug 09 2013 23:54:35 -0900", true),
    ("%b %d %Y %H:%M:%S %z", "Aug 09 2013 23:54:35 -09 00", true),
    ("%b %d %Y %H:%M:%S %z", "Aug 09 2013 23:54:35 -09:00", true),
    (
        "%b %d %Y %H:%M:%S %z",
        "Aug 09 2013 23:54:35 -09 : 00",
        true,
    ),
    ("%b %d %Y %H:%M:%S -%z", "Aug 09 2013 23:54:35 --0900", true),
    ("%b %d %Y %H:%M:%S +%z", "Aug 09 2013 23:54:35 +-0900", true),
    (
        "%b %d %Y %H:%M:%S %z ",
        "Aug 09 2013 23:54:35 -09:00 ",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %z",
        "Aug 09 2013 23:54:35 -09:00\n",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %z ",
        "Aug 09 2013 23:54:35 -09:00\n",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %z",
        "Aug 09 2013 23:54:35 -09:00:",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %z ",
        "Aug 09 2013 23:54:35 -09:00: ",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %z ",
        "Aug 09 2013 23:54:35 -09:00:",
        false,
    ),
    ("%b %d %Y %H:%M:%S %z", "Aug 09 2013 23:54:35 -09", false),
    ("%b %d %Y %H:%M:%S %z", "Aug 09 2013 23:54:35 -09::00", true),
    (
        "%b %d %Y %H:%M:%S %z::",
        "Aug 09 2013 23:54:35 -0900::",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %z:00",
        "Aug 09 2013 23:54:35 -09:00:00",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %z:00 ",
        "Aug 09 2013 23:54:35 -09:00:00 ",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S  %:z",
        "Aug 09 2013 23:54:35  -09:00",
        true,
    ),
    ("%b %d %Y %H:%M:%S %:z", "Aug 09 2013 23:54:35 -0900", true),
    ("%b %d %Y %H:%M:%S %:z", "Aug 09 2013 23:54:35 -09 00", true),
    (
        "%b %d %Y %H:%M:%S %:z",
        "Aug 09 2013 23:54:35 -09 : 00",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %:z:",
        "Aug 09 2013 23:54:35 -09 : 00:",
        true,
    ),
    ("%b %d %Y %H:%M:%S %:z", "Aug 09 2013 23:54:35 -09", false),
    (
        "%b %d %Y %H:%M:%S %:z",
        "Aug 09 2013 23:54:35 -09::00",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %:z",
        "Aug 09 2013 23:54:35 -09:00:",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %:z",
        "Aug 09 2013 23:54:35 -09:00::",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %:z::",
        "Aug 09 2013 23:54:35 -09:00::",
        true,
    ),
    ("%b %d %Y %H:%M:%S %::z", "Aug 09 2013 23:54:35 -0900", true),
    (
        "%b %d %Y %H:%M:%S %::z",
        "Aug 09 2013 23:54:35 -09:00",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %::z",
        "Aug 09 2013 23:54:35 -09 : 00",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %::z",
        "Aug 09 2013 23:54:35 -09:00:00",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %::z",
        "Aug 09 2013 23:54:35 -09::00",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %:z",
        "Aug 09 2013 23:54:35 -09::00",
        true,
    ),
    ("%b %d %Y %H:%M:%S %::z", "Aug 09 2013 23:54:35 -09", false),
    (
        "%b %d %Y %H:%M:%S %::z1234",
        "Aug 09 2013 23:54:35 -09001234",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %::z1234",
        "Aug 09 2013 23:54:35 -09:001234",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %::z ",
        "Aug 09 2013 23:54:35 -0900 ",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %::z\t\n",
        "Aug 09 2013 23:54:35 -0900\t\n",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %::z:",
        "Aug 09 2013 23:54:35 -0900:",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S :%::z:0",
        "Aug 09 2013 23:54:35 :-0900:0",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S :%::z::",
        "Aug 09 2013 23:54:35 :-0900: ",
        false,
    ),
    (
        "%b %d %Y %::z: %H:%M:%S",
        "Aug 09 2013 -0900: 23:54:35",
        true,
    ),
    (
        "%b %d %Y :%::z:0 %H:%M:%S",
        "Aug 09 2013 :-0900:0 23:54:35",
        true,
    ),
    (
        "%b %d %Y :%::z  %H:%M:%S",
        "Aug 09 2013 :-0900: 23:54:35",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %::z ",
        "Aug 09 2013 23:54:35 -09:00:00 ",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %:::z",
        "Aug 09 2013 23:54:35 -09:00",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %:::z",
        "Aug 09 2013 23:54:35 -0900",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S %:::z  ",
        "Aug 09 2013 23:54:35 -0900  ",
        true,
    ),
    ("%b %d %Y %H:%M:%S %:::z", "Aug 09 2013 23:54:35 -09", false),
    (
        "%b %d %Y %H:%M:%S %::::z",
        "Aug 09 2013 23:54:35 -0900",
        false,
    ),
    (
        "%b %d %Y %H:%M:%S %::::z",
        "Aug 09 2013 23:54:35 -09:00",
        false,
    ),
    ("%b %d %Y %H:%M:%S %#z", "Aug 09 2013 23:54:35 -09:00", true),
    ("%b %d %Y %H:%M:%S %#z", "Aug 09 2013 23:54:35 -0900", true),
    (
        "%b %d %Y %H:%M:%S  %#z  ",
        "Aug 09 2013 23:54:35  -09:00  ",
        true,
    ),
    (
        "%b %d %Y %H:%M:%S  %#z  ",
        "Aug 09 2013 23:54:35  -0900  ",
        true,
    ),
    ("%b %d %Y %H:%M:%S %#z", "Aug 09 2013 23:54:35 -09", true),
    ("%b %d %Y %H:%M:%S %#z", "Aug 09 2013 23:54:35 -09:", true),
    ("%b %d %Y %H:%M:%S %#z ", "Aug 09 2013 23:54:35 -09: ", true),
    ("%b %d %Y %H:%M:%S+%#z", "Aug 09 2013 23:54:35+-09", true),
    ("%b %d %Y %H:%M:%S-%#z", "Aug 09 2013 23:54:35--09", true),
    ("%b %d %Y %#z%H:%M:%S", "Aug 09 2013 -09:00 23:54:35", true),
    ("%b %d %Y %#z%H:%M:%S", "Aug 09 2013 -0900 23:54:35", true),
    ("%b %d %Y %#z%H:%M:%S", "Aug 09 2013 -090023:54:35", true),
    ("%b %d %Y %#z%H:%M:%S", "Aug 09 2013 -09:0023:54:35", true),
    (
        "%b %d %Y %H:%M:%S %#z",
        "Aug 09 2013 23:54:35 -09:00:00",
        false,
    ),
    ("%b %d %Y %H:%M:%S %#z", "Aug 09 2013 23:54:35 -090", false),
    (
        "%b %d %Y %H:%M:%S %#z ",
        "Aug 09 2013 23:54:35 -090 ",
        false,
    ),
    ("%b %d %Y %#z %H:%M:%S", "Aug 09 2013 -090 23:54:35", false),
    (
        "%b %d %Y %#z %H:%M:%S",
        "Aug 09 2013 -09:00:00 23:54:35",
        false,
    ),
    ("%b %d %Y %#z%H:%M:%S", "Aug 09 2013 -09:00:23:54:35", false),
];

/// Rows from src/naive/datetime/tests.rs:228-262, the white space a format
/// and its text may differ by, where `dt` is 2013-08-09T23:54:35.
const SPACE_ROWS: &[(&str, &str, bool)] = &[
    (" %b %d %Y %H:%M:%S", " Aug 09 2013 23:54:35", true),
    ("%b %d %Y %H:%M:%S ", "Aug 09 2013 23:54:35 ", true),
    (" %b %d %Y  %H:%M:%S ", " Aug 09 2013  23:54:35 ", true),
    ("  %b %d %Y %H:%M:%S", "  Aug 09 2013 23:54:35", true),
    ("   %b %d %Y %H:%M:%S", "   Aug 09 2013 23:54:35", true),
    (
        "\n\t%b %d %Y %H:%M:%S  ",
        "\n\tAug 09 2013 23:54:35  ",
        true,
    ),
    ("\t%b %d %Y %H:%M:%S\t", "\tAug 09 2013 23:54:35\t", true),
    ("%b  %d %Y %H:%M:%S", "Aug  09 2013 23:54:35", true),
    ("%b    %d %Y %H:%M:%S", "Aug    09 2013 23:54:35", true),
    ("%b  %d %Y\t%H:%M:%S", "Aug  09 2013\t23:54:35", true),
    ("%b  %d %Y\t\t%H:%M:%S", "Aug  09 2013\t\t23:54:35", true),
    ("%b %d %Y %H:%M:%S\n", "Aug 09 2013 23:54:35 ", true),
    ("%b %d %Y\t%H:%M:%S", "Aug 09 2013 23:54:35", true),
    ("%b %d %Y %H:%M:%S ", "Aug 09 2013 23:54:35", true),
    (" %b %d %Y %H:%M:%S", "Aug 09 2013 23:54:35", true),
    ("%b %d %Y %H:%M:%S\n", "Aug 09 2013 23:54:35", true),
    ("%b %d %Y %H:%M:%S", " Aug 09 2013 23:54:35", false),
    ("%b %d %Y %H:%M:%S", "Aug 09 2013 23:54:35 ", false),
    ("%b %d %Y %H:%M:%S", "Aug 09 2013 23:54:35\t", false),
    ("%b %d %Y %H:%M:%S\n", "\nAug 09 2013 23:54:35", false),
    ("%b %d %Y %H:%M:%S ", "Aug 09 2013 23:54:35 !!!", false),
];

/// Rows from `test_parse_datetime_utc` in src/datetime/tests.rs:1016 and
/// `test_datetime_from_str` in src/naive/datetime/tests.rs, read through `%+`
/// and the formats those readers are built from.
const RFC3339_ROWS: &[(&str, &str, bool)] = &[
    ("%+", "2001-02-03T04:05:06Z", true),
    ("%+", "2001-02-03T04:05:06+0000", true),
    ("%+", "2001-02-03T04:05:06-00:00", true),
    ("%+", "2001-02-03T04:05:06-01:00", true),
    ("%+", "2012-12-12 12:12:12Z", true),
    ("%+", "2012-12-12t12:12:12Z", true),
    ("%+", "2012 -12-12T12:12:12Z", true),
    ("%+", "2012  -12-12T12:12:12Z", true),
    ("%+", "2012- 12-12T12:12:12Z", true),
    ("%+", "2012-  12-12T12:12:12Z", true),
    ("%+", "2012-12-12T 12:12:12Z", true),
    ("%+", "2012-12-12T12 :12:12Z", true),
    ("%+", "2012-12-12T12  :12:12Z", true),
    ("%+", "2012-12-12T12: 12:12Z", true),
    ("%+", "2012-12-12T12:  12:12Z", true),
    ("%+", "2012-12-12T12 : 12:12Z", true),
    ("%+", " 2012-12-12T12:12:12Z", true),
    ("%+", "2015-02-18T23:16:09.153Z", true),
    ("%+", "2015-2-18T23:16:09.153Z", true),
    ("%+", "+2015-2-18T23:16:09.153Z", true),
    ("%+", "-77-02-18T23:16:09Z", true),
    ("%+", "2012-12-12T12:12:12Z ", false),
    ("%+", "", false),
    ("%+", "Z", false),
    ("%+", "15Z", false),
    ("%+", "15:8:9Z", false),
    ("%+", "15-8-9Z", false),
    ("%+", "Fri, 09 Aug 2013 23:54:35 GMT", false),
    ("%+", "1441497364.649", false),
    ("%+", "+1441497364Z", false),
    ("%+", "2014/02/03 04:05:06Z", false),
    ("%+", "2001-02-03T04:05:0600:00", false),
    ("%+", "2015-15-15T15:15:15Z", false),
    ("%+", "2012-12-12T12:12:12x", false),
    ("%+", "2012-123-12T12:12:12Z", false),
    ("%+", "2012-12-77T12:12:12Z", false),
    ("%+", "2012-12-12T26:12:12Z", false),
    ("%+", "2012-12-12T12:61:12Z", false),
    ("%+", "2012-12-12T12:12:62Z", false),
    ("%+", "2012-12-12 T12:12:12Z", false),
    ("%+", "2012-12-12T12:12:12ZZ", false),
    ("%+", "+ 2012-12-12T12:12:12Z", false),
    ("%FT%T", "2012-12-12T12:12:12", true),
    ("%FT%T", "2015-15-15T15:15:15", false),
    ("%FT%T", "2012-12-12t12:12:12", false),
    ("%FT%T", "2012-12-12 12:12:12", false),
    ("%FT%T", "2012-12-12T12:12:12Z", false),
    ("%FT%T", "2012-12-12T12:12:12+00:00", false),
    ("%FT%T", "+ 82701-123-12T12:12:12", false),
    ("%FT%T", "+802701-123-12T12:12:12", false),
    ("%FT%T", "Sat Jun 30 23:59:60 2012", false),
    ("%FT%T", "2014/02/03 04:05:06", false),
];

/// Rows with the instant each reads as, from chrono's tests and from the
/// quirks the dialect carries.
const INSTANT_ROWS: &[(&str, &str, Option<&str>)] = &[
    // src/naive/datetime/tests.rs:181-225 and src/format/strftime.rs:56-64.
    (
        "%Y-%m-%dT%H:%M:%S%z",
        "2014-5-7T12:34:56+09:30",
        Some("2014-05-07T03:04:56Z"),
    ),
    (
        "%G-W%V-%u%H%M%S",
        "2015-W06-1 000000",
        Some("2015-02-02T00:00:00Z"),
    ),
    (
        "%a, %d %b %Y %H:%M:%S GMT",
        "Fri, 09 Aug 2013 23:54:35 GMT",
        Some("2013-08-09T23:54:35Z"),
    ),
    (
        "%a, %d %b %Y %H:%M:%S GMT",
        "Sat, 09 Aug 2013 23:54:35 GMT",
        None,
    ),
    ("%Y-%m-%d Q%q %H:%M:%S", "2014-5-7 Q2 12:3456", None),
    ("%H:%M:%S", "12:34:56", None),
    ("%s", "1441497364", Some("2015-09-05T23:56:04Z")),
    (
        "%s.%f",
        "1283929614.1234",
        Some("2010-09-08T07:06:54.000001234Z"),
    ),
    ("%s%.3f", "1441497364.649", Some("2015-09-05T23:56:04.649Z")),
    (
        "%s%.6f",
        "1497854303.087654",
        Some("2017-06-19T06:38:23.087654Z"),
    ),
    (
        "%s%.9f",
        "1437742189.918273645",
        Some("2015-07-24T12:49:49.918273645Z"),
    ),
    ("%s%.3f", "1441497364.6495", None),
    ("%s%.9f", "1437742189.918273", None),
    // `%f` is a count of nanoseconds, `%.f` a fraction.
    (
        "%Y-%m-%d %H:%M:%S.%f",
        "2026-11-30 10:00:01.5",
        Some("2026-11-30T10:00:01.000000005Z"),
    ),
    (
        "%Y-%m-%d %H:%M:%S%.f",
        "2026-11-30 10:00:01.5",
        Some("2026-11-30T10:00:01.5Z"),
    ),
    (
        "%Y-%m-%d %H:%M:%S%.f",
        "2026-11-30 10:00:01.1234567891",
        Some("2026-11-30T10:00:01.123456789Z"),
    ),
    // `%3f`, `%6f` and `%9f` read exactly that many digits.
    (
        "%Y-%m-%dT%H:%M:%S.%3fZ",
        "2024-03-15T08:00:15.500Z",
        Some("2024-03-15T08:00:15.5Z"),
    ),
    (
        "%Y-%m-%dT%H:%M:%S.%3fZ",
        "2024-01-15T09:00:01.000000000Z",
        None,
    ),
    ("%Y-%m-%dT%H:%M:%S.%9fZ", "2024-03-15T08:00:15.500Z", None),
    (
        "%Y-%m-%dT%H:%M:%S%.3f%:z",
        "2024-01-15T09:00:01+00:00",
        Some("2024-01-15T09:00:01Z"),
    ),
    (
        "%Y-%m-%dT%H:%M:%S%.3f%:z",
        "2024-01-15T09:00:01.123456+00:00",
        None,
    ),
    // `%:z` reads no seconds, and `%z` takes a colon, a space or neither.
    (
        "%Y-%m-%d %H:%M:%S %:z",
        "2026-11-30 10:00:00 -03:15:20",
        None,
    ),
    ("%m-%d %H:%M %:z%Y", "11-30 10:00 -03:15:2059", None),
    (
        "%Y-%m-%d %H:%M:%S %z",
        "2026-11-30 10:00:00 +09 30",
        Some("2026-11-30T00:30:00Z"),
    ),
    // `%Y` takes a sign and then digits, and `%s` no sign.
    (
        "%Y-%m-%d %H:%M",
        "+2127-01-01 00:00",
        Some("2127-01-01T00:00:00Z"),
    ),
    ("%Y-%m-%d %H:%M", "+ 2127-01-01 00:00", None),
    ("%Y-%m-%d", "2127-01-01", None),
    ("%F %T", "-  2127-01-01 00:00:00", None),
    ("%s", "-86400", None),
    ("%s", "+86400", None),
    ("%s", " 86400", Some("1970-01-02T00:00:00Z")),
    // A time zone name sets nothing, and a leap second runs into the next minute.
    (
        "%b %d %Y %H:%M:%S %Z",
        "Aug 09 2013 23:54:35 PST",
        Some("2013-08-09T23:54:35Z"),
    ),
    (
        "%Y-%m-%d %H:%M:%S",
        "2016-12-31 23:59:60",
        Some("2017-01-01T00:00:00Z"),
    ),
    (
        "%Y-%m-%d %H:%M:%S%.f%z",
        "2016-12-31 23:59:60.5+0000",
        Some("2017-01-01T00:00:00.5Z"),
    ),
    // A date that doesn't exist, a year with no century, and a clock with no meridiem.
    ("%Y-%m-%d", "2026-02-30", None),
    (
        "%y-%m-%d %H:%M",
        "69-12-31 00:00",
        Some("2069-12-31T00:00:00Z"),
    ),
    (
        "%y-%m-%d %H:%M",
        "70-01-01 00:00",
        Some("1970-01-01T00:00:00Z"),
    ),
    ("%I:%M %Y-%m-%d", "10:30 2026-11-30", None),
    (
        "%I:%M %p %Y-%m-%d",
        "12:30 AM 2026-11-30",
        Some("2026-11-30T00:30:00Z"),
    ),
    // No year is an error, where the jiff dialect takes one from the defaults.
    ("%b %e %H:%M:%S", "Nov 30 10:00:00", None),
];

/// Text chrono reads in a year jiff has no instant for.
const BEYOND_JIFF: &[(&str, &str)] = &[
    ("%+", "+82701-05-6T15:9:60.898989898989Z"),
    ("%Y-%m-%d %H:%M", "+262142-12-31 00:00"),
    ("%Y-%m-%d %H:%M", "-262143-01-01 00:00"),
    ("%Y-%m-%d %H:%M", "+10000-01-01 00:00"),
];

/// Text at the edges of chrono's years, of `i64` seconds and of offsets,
/// through a date and time, a timestamp, and both.
const EDGE_ROWS: &[(&str, &str)] = &[
    ("%Y-%m-%d %H:%M:%S %z", "+262142-12-31 23:59:59 -2359"),
    ("%Y-%m-%d %H:%M:%S %z", "-262143-01-01 00:00:00 +2359"),
    ("%Y-%m-%d %H:%M:%S %z", "+262143-01-01 00:00:00 +0000"),
    ("%Y-%m-%d %H:%M:%S %z", "-262144-12-31 23:59:59 +0000"),
    ("%s", "9223372036854775807"),
    ("%s", "9223372036854775808"),
    ("%s %z", "9223372036854775807 +2359"),
    ("%s %z", "9223372036854775807 -2359"),
    ("%Y %s", "262142 9223372036854775807"),
    ("%Y-%m-%d %H:%M:%S %z %s", "+262142-12-31 23:59:59 -2359 0"),
    (
        "%Y-%m-%d %H:%M:%S %z %s",
        "-262143-01-01 00:00:00 +2359 9223372036854775807",
    ),
    (
        "%Y-%m-%d %H %z %s",
        "+262142-12-31 23 -2359 9223372036854775807",
    ),
];

#[test]
fn the_chrono_dialect_reads_chrono_own_test_rows_as_chrono_does() {
    let at = |text| utc(text).as_nanosecond();
    let mut failed = Vec::new();
    for (rows, instant) in [
        (ZONE_ROWS, Some("2013-08-10T08:54:35Z")),
        (SPACE_ROWS, Some("2013-08-09T23:54:35Z")),
        (RFC3339_ROWS, None),
    ] {
        for &(format, input, reads) in rows {
            let theirs = chrono_reads(format, input, 0);
            if theirs.is_some() != reads {
                failed.push(format!(
                    "{format:?} {input:?}: chrono read {theirs:?}, its test says {reads}"
                ));
            }
            failed.extend(disagreement(format, input, 0));
            if let (Some(want), true) = (instant, reads) {
                let got = chrono_dialect_reads(format, input, 0).map(|(ns, _)| ns);
                if got != Some(at(want)) {
                    failed.push(format!("{format:?} {input:?}: grippo {got:?}, want {want}"));
                }
            }
        }
    }
    for &(format, input, want) in INSTANT_ROWS {
        let (ours, theirs) = (
            chrono_dialect_reads(format, input, 0),
            chrono_reads(format, input, 0),
        );
        let want = want.map(at);
        if ours.map(|(ns, _)| ns) != want || theirs.map(|(ns, _)| ns) != want {
            failed.push(format!(
                "{format:?} {input:?}: grippo {ours:?}, chrono {theirs:?}, want {want:?}"
            ));
        }
    }
    for &(format, input) in BEYOND_JIFF {
        if chrono_reads(format, input, 0).is_none()
            || chrono_dialect_reads(format, input, 0).is_some()
        {
            failed.push(format!("{format:?} {input:?}: beyond jiff's years"));
        }
    }
    for &(format, input) in EDGE_ROWS {
        failed.extend(disagreement(format, input, 0));
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn the_chrono_dialect_refuses_a_format_chrono_has_no_item_for() {
    for format in [
        "%Q", "%E", "%5Y", "%-3f", "%#Y", "%-b", "%-D", "%.4f", "%.", "%3", "%:", "%::::z", "%",
        "%Y-%", "%-%", "%_n", "%0+", "%#", "%3x", "%.3", "%6g", "%-", "%\u{e9}",
    ] {
        assert!(
            matches!(
                TimeFormat::strptime(StrptimeDialect::Chrono, format),
                Err(FormatError::Directive(_))
            ),
            "{format:?} built"
        );
        assert!(
            chrono_reads(format, "2026-11-30 10:00:00", 0).is_none(),
            "chrono read {format:?}"
        );
    }
    let built = TimeFormat::strptime(StrptimeDialect::Chrono, "%Q");
    assert!(matches!(built, Err(FormatError::Directive(d)) if d == "%Q"));
    // The dialect reads and doesn't write.
    assert!(matches!(
        RenderFormat::strftime(StrptimeDialect::Chrono, "%Y-%m-%d"),
        Err(FormatError::Directive(_))
    ));
}

/// Formats that between them use every item chrono's `StrftimeItems` makes,
/// each one chrono can also write.
const CHRONO_FORMATS: &[&str] = &[
    "%Y-%m-%d",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S%.f",
    "%Y-%m-%dT%H:%M:%S%.3f%:z",
    "%Y-%m-%dT%H:%M:%S%.6f%z",
    "%Y-%m-%d %H:%M:%S.%3f",
    "%Y-%m-%d %H:%M:%S.%6f %#z",
    "%Y-%m-%d %H:%M:%S.%9f",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y%m%d%H%M%S",
    "%F %T",
    "%FT%T%::z",
    "%FT%T%:::z",
    "%a, %d %b %Y %H:%M:%S %z",
    "%A, %B %d, %Y %R",
    "%a %b %e %T %Y",
    "%c",
    "%x %X",
    "%D %r",
    "%v %T",
    "%d/%b/%Y:%H:%M:%S %z",
    "%s",
    "%s%.f",
    "%s %z",
    "%y%m%d %H",
    "%C%y-%j %H",
    "%Y-%j %H:%M",
    "%G-W%V-%u %H:%M:%S",
    "%Y %U %w %H:%M",
    "%Y %W %u %H:%M",
    "%I:%M:%S %p %Y-%m-%d",
    "%l:%M %P %Y-%m-%d",
    "%k:%M %Y-%m-%d",
    "%Y-%m-%d %H:%M:%S%.f %Z",
    "%+",
    "%g %V %u %H:%M",
    "%Y-%m-%d %H:%M %q",
    "%h %e %Y %H:%M",
    "%y/%m/%d%t%H:%M%n:%S",
    "%Y-%m-%d%%%H",
];

proptest::proptest! {
    /// Text chrono wrote, and the same text with one character changed, reads
    /// as chrono reads it in any zone.
    #[test]
    fn the_chrono_dialect_reads_what_chrono_writes_and_its_mutations_alike(
        row in 0..CHRONO_FORMATS.len(),
        secs in -30_000_000_000_i64..250_000_000_000,
        nanos in 0_u32..1_000_000_000,
        offset_minutes in -1439_i32..=1439,
        zone_minutes in -720_i32..=720,
        at in 0_usize..64,
        op in 0_u8..4,
        ch in proptest::sample::select(vec![
            '0', '1', '9', '-', '+', ':', ' ', '.', 'Z', 'T', '/', 'x', 'a', 'P', '%', '\u{2212}', '\n',
        ]),
    ) {
        use chrono::{DateTime, FixedOffset};
        let format = CHRONO_FORMATS[row];
        // chrono reads `%#z` but doesn't write it.
        let written = DateTime::from_timestamp(secs, nanos)
            .unwrap()
            .with_timezone(&FixedOffset::east_opt(offset_minutes * 60).unwrap())
            .format(&format.replace("%#z", "%z"))
            .to_string();
        let mut chars: Vec<char> = written.chars().collect();
        let place = at % (chars.len() + 1);
        match op {
            0 => chars.insert(place, ch),
            1 if place < chars.len() => {
                chars.remove(place);
            }
            2 if place < chars.len() => chars[place] = ch,
            3 if place < chars.len() => chars.insert(place, chars[place]),
            _ => {}
        }
        let mutated: String = chars.into_iter().collect();
        for text in [&written, &mutated] {
            proptest::prop_assert_eq!(disagreement(format, text, zone_minutes * 60), None);
        }
    }
}

/// Every date-like text in the real-world corpus, in each format chrono has
/// for it, read by chrono and by the dialect the same way.
#[test]
fn the_chrono_dialect_reads_the_corpus_as_chrono_does() {
    use crate::sub::field::shared_tests::corpus::{Tally, for_each_record_of};
    const FORMATS: &[&str] = &[
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.3f",
        "%Y-%m-%dT%H:%M:%S.%3f",
        "%Y-%m-%dT%H:%M:%S.%6fZ",
        "%Y-%m-%dT%H:%M:%S.%9fZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%:z",
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%.fZ",
        "%Y-%m-%d %H:%M:%S%.f %#z",
        "%+",
        "%d/%b/%Y:%H:%M:%S %z",
        "%b %e %H:%M:%S",
        "%b %e %H:%M:%S %Y",
        "%a, %d %b %Y %H:%M:%S %z",
        "%a, %d %b %Y %T GMT",
        "%a %b %e %T %Y",
        "%s",
        "%s%.f",
        "%Y-%m-%d",
        "%m/%d/%Y",
        "%m/%d/%y",
        "%d/%m/%Y %H:%M",
        "%FT%T",
        "%c",
        "%x",
        "%v %T",
        "%A, %B %d, %Y",
        "%B %d, %Y",
        "%d %B %Y",
        "%Y%m%d",
        "%Y%m%d%H%M%S",
        "%I:%M %p",
    ];
    let stamps = regex::Regex::new(concat!(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?",
        r"|[0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}",
        r"|[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}",
        r"|[A-Z][a-z]{2}, [0-9]{1,2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} [A-Z+0-9-]+",
        r"|\b[0-9]{9,10}(?:\.[0-9]+)?\b",
        r"|[0-9]{4}-[0-9]{2}-[0-9]{2}",
        r"|[0-9]{1,2}/[0-9]{1,2}/[0-9]{2,4}",
    ))
    .unwrap();
    let mut tally = Tally::default();
    for_each_record_of(
        &[
            "time",
            "access",
            "syslog",
            "w3c",
            "cri",
            "cef",
            "cloud-alb",
            "cloud-s3",
            "cloud-vpc",
        ],
        |r| {
            let Ok(line) = std::str::from_utf8(r.bytes) else {
                tally.count("chrono-dialect", r, false);
                return;
            };
            let mut texts = vec![line];
            texts.extend(stamps.find_iter(line).take(6).map(|m| m.as_str()));
            let mut read = false;
            for text in texts {
                for format in FORMATS {
                    for tz in [0, 36_000] {
                        let Some(seen) = tally.caught("chrono-dialect", r, || {
                            (
                                chrono_reads(format, text, tz),
                                disagreement(format, text, tz),
                            )
                        }) else {
                            continue;
                        };
                        read |= seen.0.is_some();
                        if let Some(detail) = seen.1 {
                            tally.problem("chrono-dialect", r, &detail);
                        }
                    }
                }
            }
            tally.count("chrono-dialect", r, read);
        },
    );
    tally.finish("chrono-dialect");
}

/// A directive jiff reads and won't write still builds a strptime format,
/// and still fails to build a strftime one.
#[test]
fn a_directive_jiff_reads_but_wont_write_builds_for_reading() {
    let text = "%Y-%m-%dT%H:%M:%S.%00f%z";
    let format = strptime_jiff(text);
    let got = parse_time(&format, b"2026-11-30T10:00:00.123+1000", &plus_ten()).unwrap();
    assert_eq!(got, utc("2026-11-30T00:00:00.123Z"));
    assert!(matches!(
        RenderFormat::strftime(StrptimeDialect::Jiff, text),
        Err(FormatError::Directive(_))
    ));
}

/// A strptime or strftime format holds the text it was built from, after
/// translation, and is built only through its checked constructor.
#[test]
fn a_built_format_holds_its_text() {
    use StrptimeDialect::{Jiff, PercentL, PercentN};
    for (dialect, text, held) in [
        (Jiff, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"),
        (PercentL, "%H:%M:%S.%L", "%H:%M:%S.%f"),
        (PercentN, "%H:%M:%S.%3N", "%H:%M:%S.%3f"),
    ] {
        let TimeFormat::Strptime(format) = TimeFormat::strptime(dialect, text).unwrap() else {
            panic!("{dialect:?} {text} is a strptime format");
        };
        assert_eq!(format.as_str(), held);
        assert_eq!(format.to_string(), held);
        let RenderFormat::Strftime(format) = RenderFormat::strftime(dialect, text).unwrap() else {
            panic!("{dialect:?} {text} is a strftime format");
        };
        assert_eq!(format.as_str(), held);
    }
}

#[test]
fn the_strict_iso_profile_reads_what_it_names() {
    let d = TimeDefaults::default();
    let format = TimeFormat::Iso(IsoProfile::STRICT);
    // Its public fields build it from another preset.
    let mut built = IsoProfile::JAVA_STRICT;
    built.loose_separator = true;
    built.lower_z = true;
    built.seconds_optional = false;
    built.any_fraction_mark = false;
    built.time_optional = false;
    assert_eq!(built, IsoProfile::STRICT);
    for (text, want) in [
        ("2026-11-30T10:00:00", "2026-11-30T10:00:00Z"),
        ("2026-11-30t10:00:00", "2026-11-30T10:00:00Z"),
        ("2026-11-30 10:00:59", "2026-11-30T10:00:59Z"),
        ("2026-11-30T10:00:00.1Z", "2026-11-30T10:00:00.1Z"),
        (
            "2026-11-30T10:00:00.123456789123z",
            "2026-11-30T10:00:00.123456789Z",
        ),
        ("2026-11-30T10:00:00+10", "2026-11-30T00:00:00Z"),
        ("2026-11-30T10:00:00+1030", "2026-11-29T23:30:00Z"),
        ("2026-11-30T10:00:00-23:59", "2026-12-01T09:59:00Z"),
    ] {
        assert_eq!(
            parse_time(&format, text.as_bytes(), &d).ok(),
            Some(utc(want)),
            "{text}"
        );
    }
    for text in [
        "2026-11-30T10:00",
        "2026-11-30T10:00Z",
        "2026-11-30T10:0000",
        "2026-11-30T10:00:5",
        "2026-11-30T10:00:60",
        "2026-11-30T10:00:00,5",
        "2026-11-30T10:00:00:5",
        "2026-11-30T10:00:00.",
        "2026-11-30T10:00:00.Z",
        "2026-11-30T10:00:00+24",
        "2026-11-30T10:00:00+10:60",
        "2026-11-30T10:00:00+10:0",
        "2026-11-30T10:00:00+1",
        "2026-11-30 10:00:00 +1000",
        "2026-11-30x10:00:00",
        "2026-11-30T10:00:00Z ",
    ] {
        assert!(
            matches!(
                parse(&format, text.as_bytes(), &d),
                Err(TimeError::Shape(_))
            ),
            "{text}: {:?}",
            parse(&format, text.as_bytes(), &d)
        );
    }
}

/// The three presets, each on its own, on rows that tell them apart.
#[test]
fn each_iso_preset_reads_apart_from_the_others() {
    let d = TimeDefaults::default();
    let presets = [
        IsoProfile::GROK,
        IsoProfile::JAVA_STRICT,
        IsoProfile::STRICT,
    ];
    for (text, want) in [
        ("2026-11-30T10:00:00Z", [true, true, true]),
        ("2026-11-30T10:00", [true, true, false]),
        ("2026-11-30T10:0000Z", [true, true, false]),
        ("2026-11-30T10:00:60Z", [true, false, false]),
        ("2026-11-30 10:00:00 +1000", [true, false, false]),
        ("2026-11-30T10:00:00,5Z", [true, true, false]),
        ("2026-11-30T10:00:00:5Z", [true, true, false]),
        ("2026-11-30t10:00:00z", [true, false, true]),
        ("2026-11-30 10:00:00.5", [true, false, true]),
        ("2026-11-30T10:00:00.5+10", [true, true, true]),
        // One digit of seconds is grok's alone, with or without the colon.
        ("2026-11-30T10:00:5Z", [true, false, false]),
        ("2026-11-30T10:005Z", [true, false, false]),
        ("2026-11-30T10:00:5", [true, false, false]),
        ("2026-11-30T10:00:05Z", [true, true, true]),
        // A date alone is the Java reading's, and only all ten bytes of it.
        ("2026-11-30", [false, true, false]),
        ("2026-11-30T", [false, false, false]),
        ("2026-11-30Z", [false, false, false]),
        ("2026-11-3", [false, false, false]),
        ("2026-02-30", [false, false, false]),
        // A join at byte 10 with too little after it, or a byte there that is none.
        ("2026-11-30t", [false, false, false]),
        ("2026-11-30 ", [false, false, false]),
        ("2026-11-30T1", [false, false, false]),
        ("2026-11-30T10:0", [false, false, false]),
        ("2026-11-30X10:00:00Z", [false, false, false]),
        ("2026-13-30T10:00:00Z", [false, false, false]),
        ("2026-11-31T10:00:00Z", [false, false, false]),
    ] {
        for (preset, want) in presets.iter().zip(want) {
            let got = parse(&TimeFormat::Iso(*preset), text.as_bytes(), &d).is_ok();
            assert_eq!(got, want, "{text} under {preset:?}");
        }
    }
}

#[test]
fn a_date_alone_is_midnight_in_the_default_zone() {
    let format = TimeFormat::Iso(IsoProfile::JAVA_STRICT);
    for (d, want) in [
        (TimeDefaults::default(), "2025-03-01T00:00:00Z"),
        (plus_ten(), "2025-02-28T14:00:00Z"),
    ] {
        let got = parse(&format, b"2025-03-01", &d).unwrap();
        assert_eq!(got.timestamp, utc(want));
        assert_eq!(got.offset, None);
    }
}

#[test]
fn grok_reads_one_digit_seconds_with_no_colon() {
    // TIMESTAMP_ISO8601's `:?(?:[0-5]?[0-9]|60)` (field/mod.rs) matches `10:005`.
    let d = TimeDefaults::default();
    let got = parse(
        &TimeFormat::Iso(IsoProfile::GROK),
        b"2026-11-30T10:005Z",
        &d,
    );
    assert_eq!(
        got.ok().map(|s| s.timestamp),
        Some(utc("2026-11-30T10:00:05Z"))
    );
}

/// The profile with switch `i` of eight taken from bit `i` of `bits`.
fn profile_of(bits: u8) -> IsoProfile {
    let on = |i: u8| bits & (1 << i) != 0;
    IsoProfile {
        loose_separator: on(0),
        seconds_optional: on(1),
        leap_second: on(2),
        any_fraction_mark: on(3),
        lower_z: on(4),
        spaced_offset: on(5),
        one_digit_second: on(6),
        time_optional: on(7),
    }
}

/// Over all 256 profiles, flipping one switch changes whether a text reads
/// only for the texts that switch is about, and each of those texts reads
/// apart under some setting of the other seven.
#[test]
fn each_iso_switch_changes_only_its_own_texts() {
    let about: [&[&str]; 8] = [
        &["2026-11-30t10:00:00Z", "2026-11-30 10:00:00Z"],
        &[
            "2026-11-30T10:00Z",
            "2026-11-30T10:00",
            "2026-11-30T10:0000Z",
            "2026-11-30T10:005Z",
        ],
        &["2026-11-30T10:00:60Z"],
        &["2026-11-30T10:00:00,5Z", "2026-11-30T10:00:00:5Z"],
        &["2026-11-30T10:00:00z"],
        &["2026-11-30T10:00:00 +1000", "2026-11-30T10:00:00 -05:30"],
        &[
            "2026-11-30T10:00:5Z",
            "2026-11-30T10:00:5",
            "2026-11-30T10:005Z",
        ],
        &["2026-11-30"],
    ];
    let neutral = [
        "2026-11-30T10:00:00Z",
        "2026-11-30T10:00:00.5+10:00",
        "2026-11-30T10:00:05",
        "2026-11-30T10:00:00+24",
        "2026-11-30T10:00:",
        "2026-11-30T10:00:00.",
        "2026-11-30T",
        "2026-11-30Z",
        "not a time",
    ];
    let d = TimeDefaults::default();
    let reads = |bits: u8, text: &str| {
        parse(&TimeFormat::Iso(profile_of(bits)), text.as_bytes(), &d).is_ok()
    };
    let texts: Vec<&str> = about
        .iter()
        .flat_map(|t| t.iter().copied())
        .chain(neutral)
        .collect();
    for (switch, own) in about.iter().enumerate() {
        let flip = 1_u8 << switch;
        for text in &texts {
            let changes = (0..=u8::MAX)
                .filter(|bits| bits & flip == 0)
                .filter(|&bits| reads(bits, text) != reads(bits | flip, text))
                .count();
            if own.contains(text) {
                assert!(changes > 0, "switch {switch} never changes {text:?}");
            } else {
                assert_eq!(changes, 0, "switch {switch} changes {text:?}");
            }
        }
    }
    // Strict with one-digit seconds on reads them, colon and all.
    let mut one_digit = IsoProfile::STRICT;
    one_digit.one_digit_second = true;
    let got = parse(&TimeFormat::Iso(one_digit), b"2026-11-30T10:00:5Z", &d);
    assert_eq!(
        got.ok().map(|s| s.timestamp),
        Some(utc("2026-11-30T10:00:05Z"))
    );
}

/// Every ISO-like timestamp in the corpus reads under the strict profile
/// exactly where a regex of its rules matches, and to the instant and offset
/// the grok profile reads.
#[test]
fn an_iso_profile_reads_the_corpus_as_its_rules_say() {
    use crate::sub::field::shared_tests::corpus::for_each_record_of;
    let candidates = regex::Regex::new(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}[0-9:.,]*(?:[Zz]|[+-][0-9:]+| [+-][0-9:]+)?",
    )
    .unwrap();
    let rules = regex::Regex::new(concat!(
        r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-5][0-9](?:\.[0-9]+)?",
        r"(?:[Zz]|[+-](?:[01][0-9]|2[0-3])(?::?[0-5][0-9])?)?$",
    ))
    .unwrap();
    let d = TimeDefaults::default();
    let (strict, grok) = (
        TimeFormat::Iso(IsoProfile::STRICT),
        TimeFormat::Iso(IsoProfile::GROK),
    );
    let (mut seen, mut read) = (0_usize, 0_usize);
    let mut problems = Vec::new();
    for_each_record_of(
        &[
            "time",
            "access",
            "syslog",
            "w3c",
            "cri",
            "cef",
            "cloud-alb",
            "cloud-s3",
        ],
        |r| {
            let line = String::from_utf8_lossy(r.bytes);
            for text in candidates.find_iter(&line).map(|m| m.as_str()) {
                seen += 1;
                let got = parse(&strict, text.as_bytes(), &d);
                let agrees = matches!(
                    (&got, rules.is_match(text)),
                    (Ok(_) | Err(TimeError::Range(_)), true) | (Err(_), false)
                );
                if !agrees {
                    problems.push(format!("{}: {text:?} gave {got:?}", r.at()));
                }
                if let Ok(stamp) = got {
                    read += 1;
                    let by_grok = parse(&grok, text.as_bytes(), &d).ok();
                    if by_grok != Some(stamp) {
                        problems.push(format!("{}: {text:?} grok gave {by_grok:?}", r.at()));
                    }
                }
            }
        },
    );
    println!("{seen} ISO-like texts, {read} read by the strict profile");
    assert!(problems.is_empty(), "{problems:#?}");
    assert!(read > 500 && seen > read, "{seen} seen, {read} read");
}

#[cfg(feature = "time-tz")]
#[test]
fn place_keeps_the_offset_its_zone_source_gives() {
    let sydney = TimeDefaults {
        zone: TimeZone::get("Australia/Sydney").unwrap(),
        ..TimeDefaults::default()
    };
    let off = |h: i32, m: i32| Offset::from_seconds(h * 3600 + m * 60).unwrap();
    let (sydney_zone, lord_howe) = (
        TimeZone::get("Australia/Sydney").unwrap(),
        TimeZone::get("Australia/Lord_Howe").unwrap(),
    );
    let named = |tz| Some(TextZone::Named(tz));
    // A fold (April) and a gap (October) resolve as jiff's compatible rule
    // does, and a named zone's offset is the one at the resolved instant.
    let cases = [
        (
            "2026-04-05T02:30:00",
            Some(TextZone::Fixed(Offset::UTC)),
            "2026-04-05T02:30:00Z",
            Some(Offset::UTC),
        ),
        (
            "2026-04-05T02:30:00",
            Some(TextZone::Fixed(off(5, 30))),
            "2026-04-04T21:00:00Z",
            Some(off(5, 30)),
        ),
        ("2026-04-05T02:30:00", None, "2026-04-04T15:30:00Z", None),
        (
            "2026-04-05T02:30:00",
            named(&sydney_zone),
            "2026-04-04T15:30:00Z",
            Some(off(11, 0)),
        ),
        ("2026-10-04T02:30:00", None, "2026-10-03T16:30:00Z", None),
        (
            "2026-10-04T02:30:00",
            named(&sydney_zone),
            "2026-10-03T16:30:00Z",
            Some(off(11, 0)),
        ),
        (
            "2026-10-04T02:15:00",
            named(&lord_howe),
            "2026-10-03T15:45:00Z",
            Some(off(11, 0)),
        ),
        (
            "1969-12-31T23:59:59.5",
            Some(TextZone::Fixed(off(-5, 0))),
            "1970-01-01T04:59:59.5Z",
            Some(off(-5, 0)),
        ),
    ];
    for (civil, zone, instant, offset) in cases {
        let dt: DateTime = civil.parse().unwrap();
        let stamp = place(dt, zone, &sydney).unwrap();
        assert_eq!(
            (stamp.timestamp, stamp.offset),
            (utc(instant), offset),
            "{civil} {zone:?}"
        );
    }
    assert!(matches!(
        resolve_named("Nowhere/Atlantis", Spelling::Exact),
        Err(TimeError::Zone(ZoneError::Unknown))
    ));
}

/// `zone`'s offset in seconds at `at`.
fn offset_at(zone: &TimeZone, at: &str) -> i32 {
    zone.to_offset(utc(at)).seconds()
}

const JANUARY: &str = "2026-01-15T00:00:00Z";
const JULY: &str = "2026-07-15T00:00:00Z";

#[test]
fn zone_reads_each_setting_form_and_refuses_the_rest() {
    let names = ZoneNames::new();
    let read: &[(&str, i32)] = &[
        ("Z", 0),
        ("UTC", 0),
        ("GMT", 0),
        ("UT", 0),
        ("+1", 3600),
        ("+01", 3600),
        ("-0530", -19_800),
        ("+01:30", 5400),
        ("+013015", 5415),
        ("+01:30:15", 5415),
        ("UTC+01:00", 3600),
        ("GMT-3", -10_800),
        ("UT+0530", 19_800),
        ("+18:00", 64_800),
        ("-18:00", -64_800),
    ];
    for &(text, secs) in read {
        let zone = names
            .zone(text.as_bytes())
            .unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(
            (offset_at(&zone, JANUARY), offset_at(&zone, JULY)),
            (secs, secs),
            "{text}"
        );
    }
    // A POSIX rule after the offset is still read.
    for text in ["GMT+5EDT,M3.2.0,M11.1.0", "gmt+5edt,M3.2.0,M11.1.0"] {
        let zone = names.zone(text.as_bytes()).expect(text);
        assert_eq!(
            (offset_at(&zone, JANUARY), offset_at(&zone, JULY)),
            (-5 * 3600, -4 * 3600),
            "{text}"
        );
    }
    let long = "x".repeat(65);
    for text in [
        "",
        "+",
        "+1:30",
        "+01:99",
        "+01:30:60",
        "+18:01",
        "+19",
        "+001",
        "01:00",
        "UTC+",
        "UTC+19",
        "GMT-19",
        "UTC+18:01",
        "utc+19",
        "Gmt+19",
        "utc+01:00",
        "UTX",
        "utc",
        "z",
        "EDT",
        "PST",
        "AEST",
        "IST",
        "Nowhere/Atlantis",
        &long,
    ] {
        assert_eq!(
            names.zone(text.as_bytes()),
            Err(ZoneError::Unknown),
            "{text:?}"
        );
    }
    assert_eq!(names.zone(&[0xff, 0xfe]), Err(ZoneError::Unknown));
}

#[test]
fn abbreviation_reads_the_table_then_the_offset_forms() {
    let names = ZoneNames::new();
    let read: &[(&str, i32)] = &[
        ("CET", 3600),
        ("cet", 3600),
        ("AEDT", 39_600),
        ("NZDT", 46_800),
        ("SAST", 7200),
        ("WAT", 3600),
        ("PKT", 18_000),
        ("WET", 0),
        ("EST", -18_000),
        ("EDT", -14_400),
        ("CST", -21_600),
        ("CDT", -18_000),
        ("PST", -28_800),
        ("gmt", 0),
        ("Z", 0),
        ("+0530", 19_800),
        ("utc+01:00", 3600),
    ];
    for &(text, secs) in read {
        let zone = names
            .abbreviation(text.as_bytes())
            .unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(
            (offset_at(&zone, JANUARY), offset_at(&zone, JULY)),
            (secs, secs),
            "{text}"
        );
    }
    for text in ["QQQ", "A", "", "+01:99"] {
        assert_eq!(
            names.abbreviation(text.as_bytes()),
            Err(ZoneError::Unknown),
            "{text:?}"
        );
    }
    for (text, name, count, naming) in [
        ("ist", "IST", 3, "Asia/Kolkata +05:30"),
        ("Ast", "AST", 2, "America/Halifax -04:00"),
    ] {
        let err = names.abbreviation(text.as_bytes()).unwrap_err();
        assert!(
            matches!(err, ZoneError::Ambiguous { name: n, meanings } if n == name && meanings.len() == count),
            "{err:?}"
        );
        assert!(err.to_string().contains(naming), "{err}");
    }
}

#[test]
fn an_alias_wins_in_both_lookups_whatever_its_case() {
    fn is_send_sync<T: Send + Sync>() {}

    let fixed = |hours: i8| TimeZone::fixed(Offset::from_hours(hours).unwrap());
    let names = ZoneNames::new()
        .alias("zz", fixed(5))
        .alias("Aa", fixed(1))
        .alias("mm", fixed(2))
        .alias("CET", fixed(3))
        .alias("pst", fixed(-8))
        .alias("MM", fixed(4));
    for (text, secs) in [
        ("ZZ", 5 * 3600),
        ("aa", 3600),
        ("Mm", 4 * 3600),
        ("cet", 3 * 3600),
        ("PST", -8 * 3600),
    ] {
        for lookup in [ZoneNames::zone, ZoneNames::abbreviation] {
            let zone = lookup(&names, text.as_bytes()).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(offset_at(&zone, JULY), secs, "{text}");
        }
    }
    // An alias settles an ambiguous name, and a name no alias holds reads as before.
    let base = ZoneNames::new().alias("IST", fixed(5));
    let settled = base.clone();
    for names in [&base, &settled] {
        assert_eq!(
            offset_at(&names.abbreviation(b"IST").unwrap(), JULY),
            5 * 3600
        );
    }
    assert_eq!(
        offset_at(&ZoneNames::new().abbreviation(b"AEST").unwrap(), JULY),
        10 * 3600
    );
    is_send_sync::<ZoneNames>();
}

/// The table is sorted for binary search, upper case, and each row reads back.
#[test]
fn the_abbreviation_table_is_sorted_and_every_row_reads() {
    use zone::{ABBREVIATIONS, Meaning};

    assert!(ABBREVIATIONS.windows(2).all(|w| w[0].0 < w[1].0));
    let longest = ABBREVIATIONS.iter().map(|(name, _)| name.len()).max();
    assert_eq!(longest, Some(zone::LONGEST_ABBREVIATION));
    assert!(zone::KEYS.windows(2).all(|w| w[0] < w[1]));
    let names = ZoneNames::new();
    for (name, meaning) in ABBREVIATIONS {
        assert_eq!(*name, name.to_ascii_uppercase());
        match meaning {
            Meaning::Fixed(minutes) | Meaning::Us(minutes) => {
                let zone = names.abbreviation(name.as_bytes()).unwrap();
                assert_eq!(offset_at(&zone, JULY), minutes * 60, "{name}");
            }
            Meaning::Ambiguous(meanings) => {
                assert!(meanings.len() >= 2, "{name}");
                assert!(matches!(
                    names.abbreviation(name.as_bytes()),
                    Err(ZoneError::Ambiguous { .. })
                ));
            }
        }
    }
}

/// An offset's parts each stop at 59 and the whole at the dialect's own bound.
#[test]
fn a_checked_offset_stops_each_part_and_the_whole() {
    use zone::{JAVA_OFFSET_LIMIT, checked_offset};

    let rows: &[(bool, i64, i64, i64, i64, Option<i32>)] = &[
        (false, 17, 59, 59, JAVA_OFFSET_LIMIT, Some(64_799)),
        (false, 1, 60, 0, JAVA_OFFSET_LIMIT, None),
        (false, 1, 0, 60, JAVA_OFFSET_LIMIT, None),
        (true, 18, 0, 0, JAVA_OFFSET_LIMIT, Some(-64_800)),
        (false, 18, 0, 1, JAVA_OFFSET_LIMIT, None),
        (false, 0, 0, 0, JAVA_OFFSET_LIMIT, Some(0)),
    ];
    for &(negative, h, m, s, limit, want) in rows {
        let got = checked_offset(negative, h, m, s, limit).map(Offset::seconds);
        assert_eq!(got, want, "{negative} {h}:{m}:{s} within {limit}");
    }
}

/// A zone name closing an RFC 2822 stamp reads through the abbreviation table.
#[test]
fn rfc2822_reads_a_zone_name_through_the_abbreviation_table() {
    const DEC9: &str = "Wed, 09 Dec 2026 12:00:00";
    let rows: &[(&str, Option<(&str, i32)>)] = &[
        (" CET", Some(("11:00:00Z", 3600))),
        (" cet", Some(("11:00:00Z", 3600))),
        (" AEDT", Some(("01:00:00Z", 39_600))),
        (" WEST\r\n", Some(("11:00:00Z", 3600))),
        (" SAST", Some(("10:00:00Z", 7200))),
        (" WAT", Some(("11:00:00Z", 3600))),
        (" PKT", Some(("07:00:00Z", 18_000))),
        (" CET (Central European Time)", Some(("11:00:00Z", 3600))),
        (" CET (a (nested) note)", Some(("11:00:00Z", 3600))),
        // Names jiff reads itself keep their readings.
        (" EST", Some(("17:00:00Z", -18_000))),
        (" pdt", Some(("19:00:00Z", -25_200))),
        (" GMT", Some(("12:00:00Z", 0))),
        (" UT", Some(("12:00:00Z", 0))),
        (" A", Some(("12:00:00Z", 0))),
        (" +1100 (Sydney)", Some(("01:00:00Z", 39_600))),
        (" +0000 (UTC)", Some(("12:00:00Z", 0))),
        (" -0000", Some(("12:00:00Z", 0))),
        // A name the table lacks is RFC 5322's "-0000", and an ambiguous one is refused.
        (" QQQ", Some(("12:00:00Z", 0))),
        (" QQQ\t", Some(("12:00:00Z", 0))),
        (" CET\n", Some(("11:00:00Z", 3600))),
        (" gmt", Some(("12:00:00Z", 0))),
        (" UTC", Some(("12:00:00Z", 0))),
        (" utc", Some(("12:00:00Z", 0))),
        (" IST", None),
        (" AST", None),
        (" IST (India)", None),
    ];
    for &(zone, want) in rows {
        let input = format!("{DEC9}{zone}");
        let got = parse(
            &TimeFormat::Rfc2822,
            input.as_bytes(),
            &TimeDefaults::default(),
        );
        match (got, want) {
            (Ok(stamp), Some((clock, secs))) => {
                assert_eq!(
                    stamp.timestamp,
                    utc(&format!("2026-12-09T{clock}")),
                    "{input:?}"
                );
                assert_eq!(stamp.offset.map(Offset::seconds), Some(secs), "{input:?}");
            }
            (Err(TimeError::Zone(e @ ZoneError::Ambiguous { .. })), None) => {
                assert!(e.to_string().contains("ambiguous"), "{input:?}: {e}");
            }
            (got, want) => panic!("{input:?}: {got:?}, wanted {want:?}"),
        }
    }
    // The clock may leave out its seconds, and a name can move the day.
    let got = parse(
        &TimeFormat::Rfc2822,
        b"Wed, 09 Dec 2026 12:00 NZDT",
        &TimeDefaults::default(),
    )
    .unwrap();
    assert_eq!(got.timestamp, utc("2026-12-08T23:00:00Z"));
    // The text must be UTF-8, a comment's included.
    let got = parse(
        &TimeFormat::Rfc2822,
        b"Wed, 09 Dec 2026 12:00:00 +0000 (\xff)",
        &TimeDefaults::default(),
    );
    assert!(matches!(got, Err(TimeError::Shape(_))), "{got:?}");
}

/// A Java pattern's `z` reads each abbreviation the table has at its offset, and the short ids
/// that name a zone ahead of the table.
#[test]
fn a_java_zone_abbreviation_reads_as_the_table_does() {
    use zone::{ABBREVIATIONS, Meaning};

    let pattern = java("yyyy-MM-dd HH:mm z");
    for (name, meaning) in ABBREVIATIONS {
        let input = format!("2026-07-15 12:00 {name}");
        let got = parse(&pattern, input.as_bytes(), &TimeDefaults::default());
        match meaning {
            Meaning::Fixed(minutes) | Meaning::Us(minutes) if *name != "CST" => {
                let offset = got.unwrap_or_else(|e| panic!("{input}: {e}")).offset;
                assert_eq!(offset.map(Offset::seconds), Some(minutes * 60), "{input}");
            }
            // The short ids name Chicago and Kolkata, which need the database.
            _ => assert_eq!(got.is_ok(), cfg!(feature = "time-tz"), "{input}: {got:?}"),
        }
    }
    assert!(parse(&pattern, b"2026-07-15 12:00 cet", &TimeDefaults::default()).is_err());
}

#[cfg(feature = "time-tz")]
#[test]
fn a_java_short_id_that_names_a_zone_beats_the_table() {
    let pattern = java("yyyy-MM-dd HH:mm z");
    for (input, secs) in [
        ("2026-01-15 12:00 CST", -21_600),
        ("2026-07-15 12:00 CST", -18_000),
        ("2026-07-15 12:00 IST", 19_800),
    ] {
        let got = parse(&pattern, input.as_bytes(), &TimeDefaults::default()).unwrap();
        assert_eq!(got.offset.map(Offset::seconds), Some(secs), "{input}");
    }
}

#[cfg(feature = "time-tz")]
#[test]
fn zone_reads_tz_database_ids_by_exact_spelling_and_posix_strings() {
    let names = ZoneNames::new();
    // text, offset in January, offset in July
    let read: &[(&str, i32, i32)] = &[
        ("CET", 3600, 7200),
        ("EST", -18_000, -18_000),
        ("EST5EDT", -18_000, -14_400),
        ("US/Eastern", -18_000, -14_400),
        ("America/New_York", -18_000, -14_400),
        ("Australia/Sydney", 39_600, 36_000),
        ("Etc/GMT+5", -18_000, -18_000),
        ("EST5EDT,M3.2.0,M11.1.0", -18_000, -14_400),
        ("PST8", -28_800, -28_800),
    ];
    for &(text, jan, jul) in read {
        let zone = names
            .zone(text.as_bytes())
            .unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(
            (offset_at(&zone, JANUARY), offset_at(&zone, JULY)),
            (jan, jul),
            "{text}"
        );
    }
    for text in ["cet", "europe/paris", "Etc/Unknown", "Europe/Atlantis"] {
        assert_eq!(
            names.zone(text.as_bytes()),
            Err(ZoneError::Unknown),
            "{text}"
        );
    }
    let empty = ZoneNames::with_database(jiff::tz::TimeZoneDatabase::none());
    assert_eq!(empty.zone(b"CET"), Err(ZoneError::Unknown));
    assert_eq!(empty.zone(b"+01:00").map(|z| offset_at(&z, JULY)), Ok(3600));
}

#[cfg(feature = "time-tz")]
#[test]
fn cet_is_the_zone_in_a_setting_and_the_fixed_offset_in_a_stamp() {
    let names = ZoneNames::new();
    let setting = names.zone(b"CET").unwrap();
    let stamp = names.abbreviation(b"CET").unwrap();
    assert_eq!(
        (offset_at(&setting, JANUARY), offset_at(&setting, JULY)),
        (3600, 7200)
    );
    assert_eq!(
        (offset_at(&stamp, JANUARY), offset_at(&stamp, JULY)),
        (3600, 3600)
    );
    // An id is read as a stamp's zone text too, and by exact spelling.
    assert_eq!(
        offset_at(&names.abbreviation(b"Japan").unwrap(), JULY),
        32_400
    );
    assert_eq!(names.abbreviation(b"japan"), Err(ZoneError::Unknown));
}

/// The table's rows, read against every zone the bundled tz database has in force 2020 to 2030.
/// A fixed row a zone uses at another offset fails, unless it is one of RFC 5322's US names.
#[cfg(feature = "time-tz")]
#[test]
fn the_abbreviation_table_agrees_with_the_bundled_tz_database() {
    use std::collections::{BTreeMap, BTreeSet};

    use jiff::tz::TimeZoneDatabase;
    use zone::{ABBREVIATIONS, Meaning};

    let db = TimeZoneDatabase::bundled();
    let (from, to) = (utc("2020-01-01T00:00:00Z"), utc("2030-12-31T23:59:59Z"));
    let mut seen: BTreeMap<String, BTreeSet<i32>> = BTreeMap::new();
    for id in db.available() {
        let zone = db.get(id.as_str()).unwrap();
        let first = zone.to_offset_info(from);
        seen.entry(first.abbreviation().to_owned())
            .or_default()
            .insert(first.offset().seconds());
        for change in zone.following(from).take_while(|t| t.timestamp() <= to) {
            seen.entry(change.abbreviation().to_owned())
                .or_default()
                .insert(change.offset().seconds());
        }
    }
    let rfc5322 = [
        ("EST", -300),
        ("EDT", -240),
        ("CST", -360),
        ("CDT", -300),
        ("MST", -420),
        ("MDT", -360),
        ("PST", -480),
        ("PDT", -420),
    ];
    let mut wrong = Vec::new();
    for (name, meaning) in ABBREVIATIONS {
        let offsets = seen.get(*name);
        match meaning {
            Meaning::Fixed(minutes) => {
                if let Some(o) = offsets.filter(|o| o.iter().any(|&s| s != minutes * 60)) {
                    wrong.push(format!("{name} fixed at {minutes} minutes, tzdb has {o:?}"));
                }
            }
            Meaning::Us(minutes) => {
                if !rfc5322.contains(&(*name, *minutes)) {
                    wrong.push(format!("{name} at {minutes} minutes is no RFC 5322 name"));
                }
            }
            Meaning::Ambiguous(meanings) => {
                let shown = |secs: i32| {
                    let sign = if secs < 0 { '-' } else { '+' };
                    let (h, m) = (secs.abs() / 3600, secs.abs() % 3600 / 60);
                    format!("{sign}{h:02}:{m:02}")
                };
                for secs in offsets.into_iter().flatten() {
                    if !meanings.iter().any(|m| m.ends_with(&shown(*secs))) {
                        wrong.push(format!(
                            "{name} is used at {}, which no meaning lists",
                            shown(*secs)
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let us = ABBREVIATIONS
        .iter()
        .filter(|(_, m)| matches!(m, Meaning::Us(_)))
        .count();
    assert_eq!(us, rfc5322.len());
}

#[cfg(feature = "time-tz")]
#[test]
fn rfc2822_reads_a_tz_database_id_it_has_room_for() {
    let got = parse(
        &TimeFormat::Rfc2822,
        b"Wed, 09 Dec 2026 12:00:00 Japan",
        &TimeDefaults::default(),
    )
    .unwrap();
    assert_eq!(
        (got.timestamp, got.offset.map(Offset::seconds)),
        (utc("2026-12-09T03:00:00Z"), Some(32_400))
    );
}

/// The zone fields cost 8 bytes over the offset and instant alone.
#[test]
fn a_stamp_is_32_bytes() {
    assert_eq!(size_of::<(Timestamp, Option<Offset>)>(), 24);
    assert_eq!(size_of::<Stamp>(), 32);
}

#[cfg(feature = "time-tz")]
fn sydney_defaults() -> TimeDefaults {
    TimeDefaults {
        zone: TimeZone::get("Australia/Sydney").unwrap(),
        year: Some(2026),
        ..TimeDefaults::default()
    }
}

/// Each reader's `effective`, `from` and `resolution`, beside the text's own `offset`.
#[cfg(feature = "time-tz")]
#[test]
#[allow(clippy::too_many_lines, reason = "one table, a row a reader")]
fn a_stamp_says_which_zone_placed_it() {
    use Resolution::{Fold, Gap, Unique};
    use ZoneFrom::{Format, Reader, Text};
    let sydney = sydney_defaults();
    let utc_defaults = TimeDefaults::default();
    #[allow(clippy::type_complexity, reason = "one row a reader")]
    let rows: Vec<(
        TimeFormat,
        &str,
        &TimeDefaults,
        Option<i32>,
        i32,
        ZoneFrom,
        Resolution,
    )> = vec![
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-07-15T10:00:00+05:30",
            &sydney,
            Some(19_800),
            19_800,
            Text,
            Unique,
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-07-15T10:00:00Z",
            &sydney,
            Some(0),
            0,
            Text,
            Unique,
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-07-15T10:00:00",
            &utc_defaults,
            None,
            0,
            Reader,
            Unique,
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-07-15T10:00:00",
            &sydney,
            None,
            36_000,
            Reader,
            Unique,
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-01-15T10:00:00",
            &sydney,
            None,
            39_600,
            Reader,
            Unique,
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-04-05T02:30:00",
            &sydney,
            None,
            39_600,
            Reader,
            Fold,
        ),
        (
            TimeFormat::Iso(IsoProfile::GROK),
            "2026-10-04T02:30:00",
            &sydney,
            None,
            39_600,
            Reader,
            Gap,
        ),
        (
            TimeFormat::Epoch(EpochUnit::Seconds),
            "1764116553",
            &sydney,
            Some(0),
            0,
            Format,
            Unique,
        ),
        (
            TimeFormat::Epoch(EpochUnit::FileTime),
            "133800000000000000",
            &sydney,
            Some(0),
            0,
            Format,
            Unique,
        ),
        (
            TimeFormat::Tai64n,
            "@400000006b0d492a00000000",
            &sydney,
            Some(0),
            0,
            Format,
            Unique,
        ),
        (
            TimeFormat::Epoch(EpochUnit::DotNetTicks),
            "638700000000000000",
            &sydney,
            None,
            39_600,
            Reader,
            Unique,
        ),
        (
            TimeFormat::MsJsonDate,
            "/Date(1764116553000)/",
            &sydney,
            Some(0),
            0,
            Format,
            Unique,
        ),
        (
            TimeFormat::MsJsonDate,
            "/Date(1764116553000+1000)/",
            &sydney,
            Some(36_000),
            36_000,
            Text,
            Unique,
        ),
        (
            TimeFormat::HttpDate,
            "26/Nov/2026:11:22:33 +1100",
            &utc_defaults,
            Some(39_600),
            39_600,
            Text,
            Unique,
        ),
        (
            TimeFormat::Syslog,
            "Nov 26 11:22:33",
            &sydney,
            None,
            39_600,
            Reader,
            Unique,
        ),
        (
            TimeFormat::Rfc2822,
            "Thu, 26 Nov 2026 11:22:33 CET",
            &sydney,
            Some(3600),
            3600,
            Text,
            Unique,
        ),
        (
            strptime_jiff("%s"),
            "1796032800",
            &sydney,
            Some(0),
            0,
            Format,
            Unique,
        ),
        (
            strptime_jiff("%Y-%m-%d %H:%M"),
            "2026-10-04 02:30",
            &sydney,
            None,
            39_600,
            Reader,
            Gap,
        ),
        (
            strptime_jiff("%Y-%m-%d %H:%M %z"),
            "2026-10-04 02:30 +0930",
            &sydney,
            Some(34_200),
            34_200,
            Text,
            Unique,
        ),
        (
            java("yyyy-MM-dd HH:mm VV"),
            "2026-04-05 02:30 Australia/Sydney",
            &utc_defaults,
            Some(39_600),
            39_600,
            Text,
            Fold,
        ),
        (
            java("yyyy-MM-dd HH:mm VV"),
            "2026-11-01 01:30 America/New_York",
            &utc_defaults,
            Some(-14_400),
            -14_400,
            Text,
            Fold,
        ),
        (
            java("yyyy-MM-dd HH:mm VV"),
            "2026-03-08 02:30 America/New_York",
            &utc_defaults,
            Some(-14_400),
            -14_400,
            Text,
            Gap,
        ),
        (
            java("yyyy-MM-dd HH:mm z"),
            "2026-07-15 12:00 AEST",
            &sydney,
            Some(36_000),
            36_000,
            Text,
            Unique,
        ),
        (
            java("yyyy-MM-dd HH:mm"),
            "2026-07-15 12:00",
            &sydney,
            None,
            36_000,
            Reader,
            Unique,
        ),
    ];
    for (format, input, defaults, offset, effective, from, resolution) in rows {
        let got = parse(&format, input.as_bytes(), defaults)
            .unwrap_or_else(|e| panic!("{format:?} {input}: {e}"));
        assert_eq!(
            (
                got.offset.map(Offset::seconds),
                got.effective.seconds(),
                got.from,
                got.resolution
            ),
            (offset, effective, from, resolution),
            "{format:?} {input}"
        );
    }
}

/// Each rule's instant and offset for a local time the clock showed twice or skipped.
#[cfg(feature = "time-tz")]
#[test]
fn a_gap_or_fold_resolves_under_each_rule() {
    use DstRule::{Compatible, Earlier, Later, Reject};
    // zone, local time, then each rule's instant and effective offset, and the resolution
    #[allow(clippy::type_complexity, reason = "one row a zone and change")]
    let rows: &[(&str, &str, Resolution, [Option<(&str, i32)>; 4])] = &[
        // Sydney goes back at 03:00 AEDT on 2026-04-05, so 02:30 is shown twice.
        (
            "Australia/Sydney",
            "2026-04-05T02:30:00",
            Resolution::Fold,
            [
                Some(("2026-04-04T15:30:00Z", 39_600)),
                Some(("2026-04-04T15:30:00Z", 39_600)),
                Some(("2026-04-04T16:30:00Z", 36_000)),
                None,
            ],
        ),
        // It goes forward at 02:00 AEST on 2026-10-04, so 02:30 is skipped.
        (
            "Australia/Sydney",
            "2026-10-04T02:30:00",
            Resolution::Gap,
            [
                Some(("2026-10-03T16:30:00Z", 39_600)),
                Some(("2026-10-03T15:30:00Z", 36_000)),
                Some(("2026-10-03T16:30:00Z", 39_600)),
                None,
            ],
        ),
        (
            "America/New_York",
            "2026-11-01T01:30:00",
            Resolution::Fold,
            [
                Some(("2026-11-01T05:30:00Z", -14_400)),
                Some(("2026-11-01T05:30:00Z", -14_400)),
                Some(("2026-11-01T06:30:00Z", -18_000)),
                None,
            ],
        ),
        (
            "America/New_York",
            "2026-03-08T02:30:00",
            Resolution::Gap,
            [
                Some(("2026-03-08T07:30:00Z", -14_400)),
                Some(("2026-03-08T06:30:00Z", -18_000)),
                Some(("2026-03-08T07:30:00Z", -14_400)),
                None,
            ],
        ),
        (
            "Australia/Sydney",
            "2026-07-15T02:30:00",
            Resolution::Unique,
            [
                Some(("2026-07-14T16:30:00Z", 36_000)),
                Some(("2026-07-14T16:30:00Z", 36_000)),
                Some(("2026-07-14T16:30:00Z", 36_000)),
                Some(("2026-07-14T16:30:00Z", 36_000)),
            ],
        ),
        // Lord Howe shifts 30 minutes, so its gap is half an hour.
        (
            "Australia/Lord_Howe",
            "2026-10-04T02:15:00",
            Resolution::Gap,
            [
                Some(("2026-10-03T15:45:00Z", 39_600)),
                Some(("2026-10-03T15:15:00Z", 37_800)),
                Some(("2026-10-03T15:45:00Z", 39_600)),
                None,
            ],
        ),
    ];
    for &(zone, local, resolution, wants) in rows {
        let dt: DateTime = local.parse().unwrap();
        let tz = TimeZone::get(zone).unwrap();
        let defaults = TimeDefaults {
            zone: tz,
            ..TimeDefaults::default()
        };
        for (rule, want) in [Compatible, Earlier, Later, Reject].into_iter().zip(wants) {
            for text_zone in [None, Some(TextZone::Named(&defaults.zone))] {
                let got = place_with(dt, text_zone, &defaults, Some(rule));
                match want {
                    Some((instant, effective)) => {
                        let stamp = got.unwrap_or_else(|e| panic!("{zone} {local} {rule:?}: {e}"));
                        assert_eq!(
                            (stamp.timestamp, stamp.effective.seconds(), stamp.resolution),
                            (utc(instant), effective, resolution),
                            "{zone} {local} {rule:?} {text_zone:?}"
                        );
                        assert_eq!(
                            stamp.offset.map(Offset::seconds),
                            text_zone.map(|_| effective),
                            "{zone} {local} {rule:?} {text_zone:?}"
                        );
                    }
                    None => assert!(
                        matches!(got, Err(TimeError::Dst(r)) if r == resolution),
                        "{zone} {local} {rule:?} {text_zone:?}: {got:?}"
                    ),
                }
            }
        }
    }
}

/// A fixed zone and a fixed text offset have no gap or fold, whatever the rule.
#[test]
fn a_fixed_offset_resolves_uniquely_under_every_rule() {
    use DstRule::{Compatible, Earlier, Later, Reject};
    let dt: DateTime = "2026-04-05T02:30:00".parse().unwrap();
    let plus_ten = TimeDefaults {
        zone: TimeZone::fixed(Offset::from_hours(10).unwrap()),
        ..TimeDefaults::default()
    };
    for rule in [Compatible, Earlier, Later, Reject] {
        let zone_less = place_with(dt, None, &plus_ten, Some(rule)).unwrap();
        let text = place_with(
            dt,
            Some(TextZone::Fixed(Offset::from_hours(1).unwrap())),
            &plus_ten,
            Some(rule),
        )
        .unwrap();
        assert_eq!(zone_less.timestamp, utc("2026-04-04T16:30:00Z"));
        assert_eq!(text.timestamp, utc("2026-04-05T01:30:00Z"));
        for stamp in [zone_less, text] {
            assert_eq!(stamp.resolution, Resolution::Unique);
        }
    }
}

/// The chrono dialect keeps refusing a time the clock showed twice or skipped.
#[cfg(feature = "time-tz")]
#[test]
fn the_chrono_dialect_still_refuses_a_gap_and_a_fold() {
    let format = TimeFormat::strptime(StrptimeDialect::Chrono, "%Y-%m-%d %H:%M:%S").unwrap();
    let sydney = sydney_defaults();
    for input in ["2026-04-05 02:30:00", "2026-10-04 02:30:00"] {
        assert!(
            parse(&format, input.as_bytes(), &sydney).is_err(),
            "{input}"
        );
    }
    let got = parse(&format, b"2026-07-15 02:30:00", &sydney).unwrap();
    assert_eq!(
        (got.effective.seconds(), got.from, got.resolution),
        (36_000, ZoneFrom::Reader, Resolution::Unique)
    );
}

/// A timestamp with no year takes it from `now` in the zone that places it, which the text can
/// name: at 18:00 UTC on 31 December it is already 2027 at +11:00 and still 2026 at -05:00.
#[test]
fn a_year_comes_from_now_in_the_zone_the_text_names() {
    let now = utc("2026-12-31T18:00:00Z");
    let this_year = TimeDefaults {
        now: Some(now),
        year_rule: YearRule::ThisYear,
        ..TimeDefaults::default()
    };
    let nearest = TimeDefaults {
        now: Some(now),
        ..TimeDefaults::default()
    };
    #[allow(clippy::type_complexity, reason = "one row a reader")]
    let rows: Vec<(TimeFormat, &str, &TimeDefaults, &str)> = vec![
        (
            strptime_jiff("%b %d %H:%M:%S %z"),
            "Jan 01 00:30:00 +1100",
            &this_year,
            "2026-12-31T13:30:00Z",
        ),
        (
            strptime_jiff("%b %d %H:%M:%S %z"),
            "Dec 31 23:00:00 -0500",
            &this_year,
            "2027-01-01T04:00:00Z",
        ),
        (
            strptime_jiff("%b %d %H:%M:%S %z"),
            "Jan 01 00:30:00 +1100",
            &nearest,
            "2026-12-31T13:30:00Z",
        ),
        (
            java("MMM dd HH:mm:ss XX"),
            "Jan 01 00:30:00 +1100",
            &this_year,
            "2026-12-31T13:30:00Z",
        ),
        (
            java("MMM dd HH:mm:ss XX"),
            "Dec 31 23:00:00 -0500",
            &this_year,
            "2027-01-01T04:00:00Z",
        ),
        (
            java("HH:mm XX"),
            "00:30 +1100",
            &this_year,
            "2026-12-31T13:30:00Z",
        ),
        // No zone in the text: the defaults' zone, as before.
        (
            strptime_jiff("%b %d %H:%M:%S"),
            "Jan 01 00:30:00",
            &this_year,
            "2026-01-01T00:30:00Z",
        ),
        (
            java("MMM dd HH:mm:ss"),
            "Jan 01 00:30:00",
            &this_year,
            "2026-01-01T00:30:00Z",
        ),
    ];
    for (format, input, defaults, want) in rows {
        let got = parse_time(&format, input.as_bytes(), defaults)
            .unwrap_or_else(|e| panic!("{format:?} {input}: {e}"));
        assert_eq!(got, utc(want), "{format:?} {input}");
    }
}

#[cfg(feature = "time-tz")]
#[test]
fn a_year_comes_from_now_in_a_named_text_zone() {
    // 2026-12-31T12:30Z is 2027-01-01T01:30 in Auckland and 2026-12-31T07:30 in New York.
    let this_year = TimeDefaults {
        now: Some(utc("2026-12-31T12:30:00Z")),
        year_rule: YearRule::ThisYear,
        ..TimeDefaults::default()
    };
    let format = java("MMM dd HH:mm:ss VV");
    for (input, want) in [
        ("Jan 01 00:30:00 Pacific/Auckland", "2026-12-31T11:30:00Z"),
        ("Jan 01 00:30:00 America/New_York", "2026-01-01T05:30:00Z"),
    ] {
        let got = parse_time(&format, input.as_bytes(), &this_year).unwrap();
        assert_eq!(got, utc(want), "{input}");
    }
}
