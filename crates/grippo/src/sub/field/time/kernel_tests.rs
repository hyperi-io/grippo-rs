// Project:   grippo
// File:      crates/grippo/src/sub/field/time/kernel_tests.rs
// Purpose:   The timestamp kernels held to the general readers: answers, the kernel a format takes, and the hits
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Three checks. Every kernel's answer on corpus stamps, their byte mutations and the edge dates
//! is the general reader's. Each format takes the kernel its whole reading matches and no other.
//! Every corpus stamp a kernel covers takes its `Hit`, so a kernel that always misses can't pass.

#![cfg(feature = "time-tz")]

use std::collections::BTreeSet;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::{Offset, TimeZone};
use proptest::prelude::*;

use super::answers::{kind, samples};
use super::kernel::probe::{self, Id};
use super::kernel::{
    Count, Digits, Kernel, Refusal, Tail, Wall, Zone, count_float, count_fraction, count_int,
    count_uint, day_of, gate_float, gate_int, gate_uint, head_lanes, instant, iso_head, stamp_of,
    whole_float, whole_int, whole_uint,
};
use super::{
    EpochUnit, IsoProfile, Stamp, StrptimeDialect, TimeDefaults, TimeError, TimeFormat, YearRule,
    date_fits, parse, time_fits,
};

fn java(pattern: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::Java, pattern).unwrap()
}

fn java_strict(pattern: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::JavaStrict, pattern).unwrap()
}

fn strptime(dialect: StrptimeDialect, format: &str) -> TimeFormat {
    TimeFormat::strptime(dialect, format).unwrap()
}

/// UTC, a named zone across both of its changes, a fixed offset, and a year taken from `now` by
/// each rule or from the settings.
fn defaults() -> Vec<TimeDefaults> {
    let now: Timestamp = "2026-12-09T00:00:00Z".parse().unwrap();
    let sydney = TimeZone::get("Australia/Sydney").unwrap();
    vec![
        TimeDefaults::default(),
        TimeDefaults {
            zone: sydney.clone(),
            year: Some(2026),
            ..TimeDefaults::default()
        },
        TimeDefaults {
            zone: sydney,
            now: Some(now),
            ..TimeDefaults::default()
        },
        TimeDefaults {
            now: Some(now),
            year_rule: YearRule::ThisYear,
            ..TimeDefaults::default()
        },
        TimeDefaults {
            zone: TimeZone::fixed(Offset::from_hours(10).unwrap()),
            year: Some(2024),
            ..TimeDefaults::default()
        },
    ]
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Year, month, day, hour, minute and second at the edges of what a reader checks: month and day
/// lengths with 1900, 2000, 2024, 2026 and 2100, a leap second and the ranges' first miss, the
/// ends of jiff's range, and the instants either side of a Sydney change.
const EDGES: &[[i64; 6]] = &[
    [2026, 12, 9, 12, 0, 0],
    [2026, 11, 31, 0, 0, 0],
    [2026, 2, 29, 0, 0, 0],
    [2024, 2, 29, 12, 0, 0],
    [2026, 12, 9, 25, 61, 61],
    [2026, 12, 0, 0, 0, 0],
    [2026, 13, 9, 0, 0, 0],
    [2026, 0, 9, 0, 0, 0],
    [2026, 12, 9, 23, 59, 60],
    [2026, 12, 9, 23, 59, 61],
    [2026, 12, 9, 24, 0, 0],
    [2026, 12, 9, 0, 60, 0],
    [1900, 2, 29, 0, 0, 0],
    [2100, 2, 29, 0, 0, 0],
    [2000, 2, 29, 0, 0, 0],
    [0, 1, 1, 0, 0, 0],
    [999, 12, 31, 0, 0, 0],
    [9999, 12, 31, 23, 59, 59],
    [9999, 12, 30, 22, 0, 0],
    [9999, 12, 31, 0, 0, 0],
    [1969, 12, 31, 23, 59, 59],
    [1970, 1, 1, 0, 0, 0],
    [2026, 4, 5, 2, 30, 0],
    [2026, 10, 4, 2, 30, 0],
    [2026, 2, 30, 12, 0, 99],
    [2026, 13, 32, 25, 61, 61],
];

const FRACTION: &str = "1234567890123";

/// ISO and `yyyy-MM-dd HH:mm:ss` texts: each edge with each date mark and split, then with
/// fractions of 0, 1, 3, 6, 9 and 10 digits under three marks, and zones.
fn ymd_texts() -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    for [y, mo, d, h, mi, s] in EDGES {
        let clock = format!("{h:02}:{mi:02}:{s:02}");
        for (mark, split) in [('-', ' '), ('-', 'T'), ('/', ' '), ('.', ' '), ('-', 't')] {
            out.insert(format!("{y:04}{mark}{mo:02}{mark}{d:02}{split}{clock}").into_bytes());
        }
        for split in [' ', 'T'] {
            for digits in [0, 1, 3, 6, 9, 10] {
                for mark in ['.', ',', ':'] {
                    for zone in ["", "Z", "z", "+1100", "+11:00", "-0000", "+01:99", " +1100"] {
                        let frac = if digits == 0 {
                            String::new()
                        } else {
                            format!("{mark}{}", &FRACTION[..digits])
                        };
                        out.insert(
                            format!("{y:04}-{mo:02}-{d:02}{split}{clock}{frac}{zone}").into_bytes(),
                        );
                    }
                }
            }
        }
    }
    out
}

/// Each edge date with zone names that are one offset, ones that need the zone database, ones that
/// are none and numeric offsets, after `yyyy-MM-dd HH:mm:ss`.
fn zone_texts() -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    for [y, mo, d, h, mi, s] in EDGES {
        for zone in [
            "UTC",
            "GMT",
            "UT",
            "Z",
            "Zulu",
            "AEST",
            "AEDT",
            "CEST",
            "EST",
            "WET",
            "AET",
            "IST",
            "Australia/Sydney",
            "utc",
            "Utc",
            "UTCX",
            "UTC+1",
            "UTC+01:00",
            "+1100",
            "",
            "A",
            "ABCDE",
            "UTC ",
            " UTC",
        ] {
            for split in [' ', 'T'] {
                out.insert(
                    format!("{y:04}-{mo:02}-{d:02}{split}{h:02}:{mi:02}:{s:02} {zone}")
                        .into_bytes(),
                );
            }
        }
    }
    out
}

fn month_name(mo: i64) -> &'static str {
    usize::try_from(mo - 1)
        .ok()
        .and_then(|i| MONTHS.get(i))
        .copied()
        .unwrap_or("Xyz")
}

fn syslog_texts() -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    for mo in 1..=12 {
        for d in [0, 1, 9, 10, 28, 29, 30, 31, 32, 99] {
            let m = month_name(mo);
            out.insert(format!("{m} {d:>2} 12:00:00").into_bytes());
            out.insert(format!("{m} {d:02} 12:00:00").into_bytes());
            out.insert(format!("{m} {d} 12:00:00").into_bytes());
        }
    }
    for [_, mo, d, h, mi, s] in EDGES {
        out.insert(format!("{} {d:>2} {h:02}:{mi:02}:{s:02}", month_name(*mo)).into_bytes());
    }
    out
}

fn clf_texts() -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    for [y, mo, d, h, mi, s] in EDGES {
        for zone in [
            "+0000", "-0000", "+1100", "-0700", "+0199", "+2359", "+2400", "+2559", "+2600",
            "+1860", "+11:00", "1100", " +1100",
        ] {
            out.insert(
                format!(
                    "{d:02}/{}/{y:04}:{h:02}:{mi:02}:{s:02} {zone}",
                    month_name(*mo)
                )
                .into_bytes(),
            );
        }
    }
    out
}

/// Sunday = 0, of a date, or Monday where it has none.
fn weekday(y: i64, mo: i64, d: i64) -> usize {
    let date = (|| {
        jiff::civil::Date::new(
            i16::try_from(y).ok()?,
            i8::try_from(mo).ok()?,
            i8::try_from(d).ok()?,
        )
        .ok()
    })();
    date.and_then(|date| usize::try_from(date.weekday().to_sunday_zero_offset()).ok())
        .unwrap_or(1)
}

fn rfc2822_texts() -> BTreeSet<Vec<u8>> {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let mut out = BTreeSet::new();
    for [y, mo, d, h, mi, s] in EDGES {
        let right = weekday(*y, *mo, *d);
        for name in [DAYS[right], DAYS[(right + 1) % 7]] {
            for zone in [
                "GMT", "+0000", "-0000", "+1100", "+0199", "+2359", "+2400", "EST", "EDT", "CST",
                "CDT", "MST", "MDT", "PST", "PDT", "A", "I", "J", "K", "Z", "CET", "AEDT", "UT",
                "UTC", "gmt", "ut", "est", "GMT ",
            ] {
                out.insert(
                    format!(
                        "{name}, {d:02} {} {y:04} {h:02}:{mi:02}:{s:02} {zone}",
                        month_name(*mo)
                    )
                    .into_bytes(),
                );
            }
        }
    }
    out
}

/// ISO stamps ending in each form of tail, the usual ones and the ones the tail reader leaves to
/// the general reader: seconds, fraction and zone, each right and wrong, over dates good and bad.
fn iso_tail_texts() -> BTreeSet<Vec<u8>> {
    const SECONDS: [&str; 11] = [
        "", ":00", ":59", ":60", ":61", ":5", ":05", "05", ":123", ":", ":ab",
    ];
    const FRACTIONS: [&str; 12] = [
        "",
        ".",
        ",",
        ":",
        ".5",
        ",5",
        ":5",
        ".123456789",
        ".1234567890123",
        ",000000001",
        ".x",
        ".5x",
    ];
    const ZONES: [&str; 23] = [
        "", "Z", "z", "ZZ", "Z ", "+10", "-10", "+1030", "-10:30", "+10:", "+10:3", "+10:300",
        "+24", "+2400", "+23:59", "+23:60", "+10 30", " +10:30", " +1030", "+1", "+", "-00:00",
        "+00",
    ];
    let mut out = BTreeSet::new();
    for head in [
        "2026-12-09T12:34",
        "2026-12-09 12:34",
        "2026-12-09t12:34",
        "2024-02-29T23:59",
        "2026-02-30T12:34",
        "2026-12-09T24:00",
    ] {
        for seconds in SECONDS {
            for fraction in FRACTIONS {
                for zone in ZONES {
                    out.insert(format!("{head}{seconds}{fraction}{zone}").into_bytes());
                }
            }
        }
    }
    out
}

/// How many kernels took a text: the hits, less the ISO tail read counted beside its head.
fn kernels_taken(hits: [u32; probe::IDS]) -> u32 {
    hits.iter().sum::<u32>() - hits[Id::IsoTail as usize]
}

fn with(bytes: &[u8], at: usize, b: u8) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v[at] = b;
    v
}

/// Each digit as every other digit, each other byte as its neighbours, one byte dropped, one
/// added as a copy and as a `0`, and `0` after the end.
fn mutations(sample: &str) -> Vec<Vec<u8>> {
    let b = sample.as_bytes();
    let mut out = Vec::new();
    for at in 0..b.len() {
        if b[at].is_ascii_digit() {
            out.extend(
                (b'0'..=b'9')
                    .filter(|&d| d != b[at])
                    .map(|d| with(b, at, d)),
            );
        } else {
            out.push(with(b, at, b[at].wrapping_sub(1)));
            out.push(with(b, at, b[at].wrapping_add(1)));
        }
        let mut dropped = b.to_vec();
        dropped.remove(at);
        out.push(dropped);
        for added in [b[at], b'0'] {
            let mut v = b.to_vec();
            v.insert(at, added);
            out.push(v);
        }
    }
    out.push([b, b"0"].concat());
    out
}

/// Two digits of a stamp each raised to 9: several errors in one stamp.
fn pairs(sample: &str) -> Vec<Vec<u8>> {
    let b = sample.as_bytes();
    let digits: Vec<usize> = (0..b.len()).filter(|&i| b[i].is_ascii_digit()).collect();
    let mut out = Vec::new();
    for (n, &i) in digits.iter().enumerate() {
        for &j in &digits[n + 1..] {
            out.push(with(&with(b, i, b'9'), j, b'9'));
        }
    }
    out
}

/// A family of formats and the texts every one of them reads: the samples, their mutations, the
/// edge texts, and one stamp of each other family.
struct Family {
    name: &'static str,
    formats: Vec<TimeFormat>,
    texts: Vec<Vec<u8>>,
}

fn family(
    name: &'static str,
    formats: Vec<TimeFormat>,
    sets: &[&[&str]],
    edges: BTreeSet<Vec<u8>>,
) -> Family {
    let mut texts = edges;
    for set in sets {
        for (i, sample) in set.iter().enumerate() {
            texts.insert(sample.as_bytes().to_vec());
            texts.extend(mutations(sample));
            if i < 3 {
                texts.extend(pairs(sample));
            }
        }
    }
    for other in [
        samples::ISO_OFFSET,
        samples::YMD_HMS,
        samples::SYSLOG,
        samples::CLF,
        samples::HTTP_DATE,
        samples::EPOCH_S,
    ] {
        texts.insert(other[0].as_bytes().to_vec());
    }
    texts.extend([Vec::new(), b"x".to_vec(), vec![0xff; 20], vec![b'0'; 40]]);
    Family {
        name,
        formats,
        texts: texts.into_iter().collect(),
    }
}

fn families() -> Vec<Family> {
    use StrptimeDialect::{Ctime, Jiff, PercentL, PercentN};
    vec![
        family(
            "iso",
            vec![
                TimeFormat::Iso(IsoProfile::GROK),
                TimeFormat::Iso(IsoProfile::JAVA_STRICT),
                TimeFormat::Iso(IsoProfile::STRICT),
            ],
            &[samples::ISO_OFFSET, samples::ISO_Z, samples::SPLUNK_N],
            ymd_texts().union(&iso_tail_texts()).cloned().collect(),
        ),
        family(
            "ymd",
            vec![
                java("yyyy-MM-dd HH:mm:ss"),
                java("yyyy-MM-dd'T'HH:mm:ss"),
                java("yyyy/MM/dd HH:mm:ss"),
                java("yyyy.MM.dd HH:mm:ss"),
                java("y-M-d H:m:s"),
                java("yyyy-MM-dd HH:mm:ss.SSS"),
                java("yyyy-MM-dd HH:mm:ss,SSS"),
                java("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"),
                java_strict("yyyy-MM-dd HH:mm:ss.SSS"),
                java_strict("yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z'"),
                strptime(Jiff, "%Y-%m-%d %H:%M:%S"),
                strptime(Jiff, "%F %T"),
                strptime(Jiff, "%FT%T"),
                strptime(Jiff, "%Y/%m/%d %H:%M:%S"),
                strptime(Jiff, "%Y-%m-%d %H:%M:%S.%f"),
                strptime(Jiff, "%Y-%m-%dT%H:%M:%S.%fZ"),
                strptime(PercentN, "%Y-%m-%dT%H:%M:%S.%3NZ"),
                strptime(PercentL, "%Y-%m-%d %H:%M:%S,%L"),
                strptime(Ctime, "%Y-%m-%d %H:%M:%S.%L"),
                java("yyyy-MM-dd HH:mm:ss z"),
                java("yyyy-MM-dd kk:mm:ss"),
                java("yyyy-MM-dd hh:mm:ss"),
                java("yyyyMMdd HH:mm:ss"),
                java("yyyy-MM-dd[ HH:mm:ss]"),
            ],
            &[samples::YMD_HMS, samples::SPLUNK_N, samples::ISO_Z],
            ymd_texts(),
        ),
        family(
            "ymd zone",
            vec![
                java("yyyy-MM-dd HH:mm:ss z"),
                java("yyyy/MM/dd HH:mm:ss z"),
                java("yyyy-MM-dd'T'HH:mm:ss z"),
            ],
            &[samples::JAVA_Z],
            zone_texts(),
        ),
        family(
            "syslog",
            vec![
                TimeFormat::Syslog,
                java("MMM [ ]d HH:mm:ss"),
                java("MMM d HH:mm:ss"),
                java("MMM dd HH:mm:ss"),
                strptime(Jiff, "%b %e %H:%M:%S"),
                strptime(Jiff, "%b %d %H:%M:%S"),
            ],
            &[samples::SYSLOG],
            syslog_texts(),
        ),
        family(
            "clf",
            vec![
                TimeFormat::HttpDate,
                java("dd/MMM/yyyy:HH:mm:ss Z"),
                strptime(Jiff, "%d/%b/%Y:%H:%M:%S %z"),
            ],
            &[samples::CLF],
            clf_texts(),
        ),
        family(
            "rfc2822",
            vec![TimeFormat::Rfc2822, java("EEE, dd MMM yyyy HH:mm:ss 'GMT'")],
            &[samples::HTTP_DATE],
            rfc2822_texts(),
        ),
    ]
}

/// A kernel's answer is the general reader's. The one difference: an ISO head holds the date to
/// its range ahead of a tail it can't read, so text with both faults is `Range`, not `Shape`.
fn agree(
    format: &TimeFormat,
    general: &Result<Stamp, TimeError>,
    kernel: &Result<Stamp, TimeError>,
) -> bool {
    match (general, kernel) {
        (Ok(a), Ok(b)) => a == b,
        (Err(a), Err(b)) => {
            kind(a) == kind(b)
                || (matches!(format, TimeFormat::Iso(_))
                    && kind(a) == "Shape"
                    && kind(b) == "Range")
        }
        _ => false,
    }
}

#[test]
fn a_kernel_answers_as_the_general_reader_does() {
    let defaults = defaults();
    let (mut checked, mut shifted) = (0_usize, 0_usize);
    let mut differ = Vec::new();
    for family in families() {
        for format in &family.formats {
            for d in &defaults {
                for text in &family.texts {
                    let general = probe::without_kernels(|| parse(format, text, d));
                    let kernel = parse(format, text, d);
                    checked += 1;
                    shifted += usize::from(
                        matches!(format, TimeFormat::Iso(_))
                            && matches!(&general, Err(e) if kind(e) == "Shape")
                            && matches!(&kernel, Err(e) if kind(e) == "Range"),
                    );
                    if !agree(format, &general, &kernel) && differ.len() < 25 {
                        differ.push(format!(
                            "{} {format:?} on {:?}: general {general:?}, kernel {kernel:?}",
                            family.name,
                            String::from_utf8_lossy(text)
                        ));
                    }
                }
            }
        }
    }
    println!("{checked} readings compared, {shifted} ISO texts Range where they were Shape");
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    assert!(shifted > 0, "the listed ISO difference is never exercised");
}

/// A field a kernel refuses is the range error of that field, with the message of that field, and
/// of two bad fields the first in the order month, day, hour, minute, second.
#[test]
fn a_kernel_refuses_a_field_with_the_range_error_of_that_field() {
    const MONTH: &str = "month out of range 1..=12";
    const DAY: &str = "day past the end of its month";
    const HOUR: &str = "hour out of range";
    const MINUTE: &str = "minute out of range 0..=59";
    const SECOND: &str = "second out of range 0..=59";
    let d = TimeDefaults {
        year: Some(2026),
        ..TimeDefaults::default()
    };
    let iso = TimeFormat::Iso(IsoProfile::GROK);
    let ymd = java("yyyy-MM-dd HH:mm:ss");
    let ymd_fraction = java("yyyy-MM-dd HH:mm:ss.SSS");
    let jiff_ymd = strptime(StrptimeDialect::Jiff, "%Y-%m-%d %H:%M:%S");
    let rows: [(&TimeFormat, &str, &str); 27] = [
        (&iso, "2026-13-09T12:00:00Z", MONTH),
        (&iso, "2026-00-09T12:00:00Z", MONTH),
        (&iso, "2026-02-30T12:00:00Z", DAY),
        (&iso, "2026-12-00T12:00:00Z", DAY),
        (&iso, "2026-12-09T24:00:00Z", HOUR),
        (&iso, "2026-12-09T12:60:00Z", MINUTE),
        (&iso, "2026-13-32T25:61:00Z", MONTH),
        (&ymd, "2026-13-09 12:00:00", MONTH),
        (&ymd, "2026-02-30 12:00:00", DAY),
        (&ymd, "2026-12-09 24:00:00", HOUR),
        (&ymd, "2026-12-09 12:60:00", MINUTE),
        (&ymd, "2026-12-09 12:00:61", SECOND),
        (&ymd, "2026-13-32 25:61:61", MONTH),
        (&ymd, "2026-12-32 25:61:61", DAY),
        (&ymd, "2026-12-09 25:61:61", HOUR),
        (&ymd, "2026-12-09 12:61:61", MINUTE),
        (&ymd_fraction, "2026-02-29 12:00:00.123", DAY),
        (&ymd_fraction, "2026-12-09 12:00:61.123", SECOND),
        (&jiff_ymd, "2026-02-30 12:00:00", DAY),
        (&jiff_ymd, "2026-12-09 12:00:61", SECOND),
        (&TimeFormat::HttpDate, "09/Dec/2026:24:00:00 +1100", HOUR),
        (&TimeFormat::HttpDate, "31/Nov/2026:12:00:00 +1100", DAY),
        (&TimeFormat::HttpDate, "09/Dec/2026:12:00:61 +1100", SECOND),
        (&TimeFormat::Rfc2822, "Wed, 09 Dec 2026 24:00:00 GMT", HOUR),
        (&TimeFormat::Rfc2822, "Mon, 31 Nov 2026 12:00:00 GMT", DAY),
        (&TimeFormat::Syslog, "Nov 31 12:00:00", DAY),
        (&TimeFormat::Syslog, "Dec  9 12:60:00", MINUTE),
    ];
    for (format, text, want) in rows {
        let got = parse(format, text.as_bytes(), &d).map_err(|e| e.to_string());
        assert_eq!(
            got.map(|_| ()).as_ref().map_err(String::as_str),
            Err(want),
            "{format:?} on {text:?}"
        );
    }
}

/// An ISO head read a field at a time: four or two ASCII digits between the literals, with byte
/// 10 left to the caller.
fn head_by_bytes(h: &[u8]) -> Option<(i64, i64, i64, i64, i64)> {
    let b: &[u8; 16] = h.first_chunk()?;
    if b[4] != b'-' || b[7] != b'-' || b[13] != b':' {
        return None;
    }
    let field = |s: &[u8]| {
        s.iter()
            .all(u8::is_ascii_digit)
            .then(|| s.iter().fold(0_i64, |v, &d| v * 10 + i64::from(d - b'0')))
    };
    Some((
        field(&b[0..4])?,
        field(&b[5..7])?,
        field(&b[8..10])?,
        field(&b[11..13])?,
        field(&b[14..16])?,
    ))
}

/// The head read as two words is the head read a field at a time, with each byte in turn at every
/// value and each pair of bytes at the values that sit next to a digit or a literal.
#[test]
fn an_iso_head_read_as_words_is_the_head_read_as_bytes() {
    let bases: [&[u8]; 5] = [
        b"2026-12-09T12:34",
        b"0000-00-00t00:00",
        b"9999-99-99 99:99",
        b"1999-01-31T23:59:59Z",
        b"2026-12-09T12:3",
    ];
    let near: [u8; 14] = [
        0x00, b' ', b'-', b'/', b'0', b'5', b'9', b':', b';', b'T', b't', b'~', 0x80, 0xff,
    ];
    let mut checked = 0_usize;
    for base in bases {
        let same = |text: &[u8]| {
            assert_eq!(
                iso_head(text),
                head_by_bytes(text),
                "{:?}",
                String::from_utf8_lossy(text)
            );
        };
        same(base);
        for at in 0..base.len().min(16) {
            for b in 0..=u8::MAX {
                same(&with(base, at, b));
                checked += 1;
            }
            for other in at + 1..base.len().min(16) {
                for (x, y) in near.iter().flat_map(|&x| near.iter().map(move |&y| (x, y))) {
                    same(&with(&with(base, at, x), other, y));
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 100_000, "{checked}");
}

/// Each byte of one stamp in each fixed layout the kernels read, at every value, over the defaults
/// that read it: the three date marks of `yyyy-MM-dd HH:mm:ss`, its fractions, syslog, CLF and
/// RFC 2822 with each zone form. Every read is the general reader's.
#[test]
fn a_fixed_stamp_is_read_as_the_general_reader_reads_each_byte() {
    use StrptimeDialect::{Jiff, PercentN};
    let defaults = defaults();
    let stamps: Vec<(TimeFormat, &str)> = vec![
        (java("yyyy-MM-dd HH:mm:ss"), "2026-12-09 12:34:56"),
        (java("yyyy/MM/dd HH:mm:ss"), "2026/12/09 12:34:56"),
        (java("yyyy.MM.dd'T'HH:mm:ss"), "2026.12.09T12:34:56"),
        (java("yyyy-MM-dd HH:mm:ss.SSS"), "2026-12-09 12:34:56.789"),
        (
            java("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"),
            "2026-12-09T12:34:56.789Z",
        ),
        (
            strptime(PercentN, "%Y-%m-%dT%H:%M:%S.%3NZ"),
            "2026-12-09T12:34:56.789Z",
        ),
        (java("yyyy-MM-dd HH:mm:ss,SSS"), "2026-12-09 12:34:56,789"),
        (TimeFormat::Syslog, "Dec  9 12:34:56"),
        (TimeFormat::Syslog, "Dec 19 12:34:56"),
        (TimeFormat::HttpDate, "10/Oct/2000:13:55:36 -0700"),
        (TimeFormat::HttpDate, "31/Dec/2026:23:59:59 +1030"),
        (java("MMM [ ]d HH:mm:ss"), "Dec  9 12:34:56"),
        (java("MMM [ ]d HH:mm:ss"), "Dec 19 12:34:56"),
        (strptime(Jiff, "%b %e %H:%M:%S"), "Dec  9 12:34:56"),
        (strptime(Jiff, "%b %e %H:%M:%S"), "Feb 29 23:59:60"),
        (
            strptime(Jiff, "%d/%b/%Y:%H:%M:%S %z"),
            "10/Oct/2000:13:55:36 -0700",
        ),
        (
            strptime(Jiff, "%d/%b/%Y:%H:%M:%S %z"),
            "31/Dec/2026:23:59:59 +1030",
        ),
        (TimeFormat::Rfc2822, "Tue, 10 Oct 2000 13:55:36 GMT"),
        (TimeFormat::Rfc2822, "Wed, 09 Dec 2026 12:34:56 +1030"),
        (TimeFormat::Rfc2822, "Wed, 09 Dec 2026 12:34:56 -0530"),
        (TimeFormat::Rfc2822, "Wed, 09 Dec 2026 12:34:56 EST"),
        (TimeFormat::Rfc2822, "Wed, 09 Dec 2026 12:34:56 PDT"),
        (TimeFormat::Rfc2822, "Wed, 09 Dec 2026 12:34:56 UT"),
        (TimeFormat::Rfc2822, "Wed, 09 Dec 2026 12:34:56 A"),
        (java("yyyy-MM-dd HH:mm:ss z"), "2026-12-09 12:34:56 UTC"),
        (java("yyyy-MM-dd HH:mm:ss z"), "2026-12-09 12:34:56 AEST"),
        (java("yyyy-MM-dd HH:mm:ss z"), "2026-12-09 12:34:56 CEST"),
        (java("yyyy-MM-dd HH:mm:ss z"), "2026-12-09 12:34:56 Z"),
    ];
    for (format, sample) in &stamps {
        for (at, d) in (0..sample.len()).flat_map(|at| defaults.iter().map(move |d| (at, d))) {
            for b in 0..=u8::MAX {
                let text = with(sample.as_bytes(), at, b);
                let general = probe::without_kernels(|| parse(format, &text, d));
                let kernel = parse(format, &text, d);
                assert!(
                    agree(format, &general, &kernel),
                    "{format:?} on {:?}: general {general:?}, kernel {kernel:?}",
                    String::from_utf8_lossy(&text)
                );
            }
        }
    }
}

/// Each byte of an ISO tail at every value, over fractions of 0, 1, 7, 8, 9 and 12 digits and the
/// zones the tail reader takes, is read as the general reader reads it.
#[test]
fn an_iso_tail_is_read_as_the_general_reader_reads_each_byte() {
    let defaults = [defaults().remove(0), defaults().remove(1)];
    let samples = [
        "2026-12-09T12:34:56.123456789+10:30",
        "2026-12-09T12:34:56,5-0530",
        "2026-12-09T12:34:56.1Z",
        "2026-12-09 12:34:56.12345678z",
        "2026-12-09T12:34:56.1234567+11",
        "2026-12-09T12:34:56Z",
        "2026-12-09T12:34:56+0000",
        "2026-12-09T12:34:56.123456789012-23:59",
        "2026-12-09T12:34:56.",
        "2026-12-09T23:59:60Z",
        "2026-02-28T23:59:59Z",
        "2026-12-09T12:34",
        "2026-12-09T",
        "2026-12-09 ",
        "2026-12-09",
        "2026-02-28",
    ];
    for profile in [
        IsoProfile::GROK,
        IsoProfile::JAVA_STRICT,
        IsoProfile::STRICT,
    ] {
        let format = TimeFormat::Iso(profile);
        for sample in samples {
            for (at, d) in (0..sample.len()).flat_map(|at| defaults.iter().map(move |d| (at, d))) {
                for b in 0..=u8::MAX {
                    let text = with(sample.as_bytes(), at, b);
                    let general = probe::without_kernels(|| parse(&format, &text, d));
                    let kernel = parse(&format, &text, d);
                    assert!(
                        agree(&format, &general, &kernel),
                        "{profile:?} on {:?}: general {general:?}, kernel {kernel:?}",
                        String::from_utf8_lossy(&text)
                    );
                }
            }
        }
    }
}

/// A clock of `hour`, `minute` and `second` in each layout the field scanners check, over a
/// date the layout reads.
type Clocked = fn(i64, i64, i64) -> String;

/// The layouts whose general reader runs a grok field scanner first, the scanner's name, and
/// the layout of `hour`, `minute` and `second`. RFC 2822 has no scanner: jiff reads it.
fn clocked() -> Vec<(&'static str, TimeFormat, Option<&'static str>, Clocked)> {
    vec![
        (
            "syslog",
            TimeFormat::Syslog,
            Some("SYSLOGTIMESTAMP"),
            |h, m, s| format!("Jan  2 {h:02}:{m:02}:{s:02}"),
        ),
        ("clf", TimeFormat::HttpDate, Some("HTTPDATE"), |h, m, s| {
            format!("10/Oct/2000:{h:02}:{m:02}:{s:02} -0700")
        }),
        ("rfc 2822", TimeFormat::Rfc2822, None, |h, m, s| {
            format!("Tue, 10 Oct 2000 {h:02}:{m:02}:{s:02} GMT")
        }),
        ("java syslog", java("MMM [ ]d HH:mm:ss"), None, |h, m, s| {
            format!("Jan  2 {h:02}:{m:02}:{s:02}")
        }),
        (
            "jiff clf",
            strptime(StrptimeDialect::Jiff, "%d/%b/%Y:%H:%M:%S %z"),
            None,
            |h, m, s| format!("10/Oct/2000:{h:02}:{m:02}:{s:02} -0700"),
        ),
    ]
}

/// Whether the grok field `name` matches the whole of `text`.
fn scanned_whole(name: &str, text: &[u8]) -> bool {
    use crate::sub::field::field::{Scan, field};
    field(name).is_some_and(|f| matches!((f.scan)(text, 0), Scan::Match(end) if end == text.len()))
}

/// Every hour, minute and second from 00 to 99, each alone over a valid stamp and together at
/// their range ends, read by the kernel and by the general reader that runs the field scanner
/// first. A kernel that took a clock the scanner refuses, or refused one it takes, differs.
#[test]
fn a_kernel_reads_every_clock_value_as_the_scanner_and_general_reader_do() {
    let defaults = [defaults().remove(1), defaults().remove(4)];
    let ends = [0, 23, 24, 25, 59, 60, 61, 99];
    for (label, format, scanner, build) in clocked() {
        let mut clocks: Vec<(i64, i64, i64)> = Vec::new();
        for v in 0..100 {
            clocks.extend([(v, 4, 5), (3, v, 5), (3, 4, v)]);
        }
        for &h in &ends {
            for &m in &ends {
                clocks.extend(ends.iter().map(|&s| (h, m, s)));
            }
        }
        let (mut scanned, mut hits, mut leap) = (0_usize, 0_usize, 0_usize);
        for &(h, m, s) in &clocks {
            let text = build(h, m, s);
            for d in &defaults {
                let general = probe::without_kernels(|| parse(&format, text.as_bytes(), d));
                probe::reset();
                let kernel = parse(&format, text.as_bytes(), d);
                assert!(
                    agree(&format, &general, &kernel),
                    "{label} {text:?}: general {general:?}, kernel {kernel:?}"
                );
                if let Some(name) = scanner
                    && !scanned_whole(name, text.as_bytes())
                {
                    assert!(
                        probe::hits().iter().sum::<u32>() == 0 && kernel.is_err(),
                        "{label} {text:?}: the scanner refuses it and the kernel read it"
                    );
                } else {
                    scanned += 1;
                }
                hits += usize::from(probe::hits().iter().sum::<u32>() > 0);
                leap += usize::from(s == 60 && h < 24 && m < 60 && kernel.is_ok());
            }
        }
        // Second 60 reads as 59 in the general reader, so it is a stamp, as the kernel gives.
        assert!(leap > 0, "{label}: no second 60 was read");
        println!(
            "{label}: {} stamps, the scanner took {scanned}, the kernel read {hits}, {leap} leap seconds read",
            clocks.len() * defaults.len()
        );
    }
}

/// The two stamps a review named: second 60 reads as the second 59 in the general reader, and
/// the kernel gives that stamp.
#[test]
fn second_60_reads_as_59_in_the_kernel_and_the_general_reader() {
    let d = TimeDefaults {
        year: Some(2026),
        ..TimeDefaults::default()
    };
    for (format, at, as_59) in [
        (TimeFormat::Syslog, "Jan  2 03:04:60", "Jan  2 03:04:59"),
        (
            TimeFormat::HttpDate,
            "10/Oct/2000:13:55:60 -0700",
            "10/Oct/2000:13:55:59 -0700",
        ),
        (
            TimeFormat::Rfc2822,
            "Tue, 10 Oct 2000 13:55:60 GMT",
            "Tue, 10 Oct 2000 13:55:59 GMT",
        ),
    ] {
        let general = probe::without_kernels(|| parse(&format, at.as_bytes(), &d));
        let kernel = parse(&format, at.as_bytes(), &d);
        let want = parse(&format, as_59.as_bytes(), &d).expect(as_59);
        assert_eq!(general.as_ref().ok(), Some(&want), "{at}: {general:?}");
        assert_eq!(kernel.as_ref().ok(), Some(&want), "{at}: {kernel:?}");
    }
}

/// A zone the kernel reads is `GMT`, a signed four digits, a North American zone, `UT` or a
/// military letter, and any other zone is the general reader's.
#[test]
fn an_rfc2822_zone_is_read_by_the_kernel_or_left_to_the_general_reader() {
    let d = TimeDefaults::default();
    let at = "Wed, 09 Dec 2026 12:00:00";
    for (zone, taken) in [
        ("GMT", true),
        ("+1100", true),
        ("-0000", true),
        ("EST", true),
        ("EDT", true),
        ("CST", true),
        ("CDT", true),
        ("MST", true),
        ("MDT", true),
        ("PST", true),
        ("PDT", true),
        ("UT", true),
        ("A", true),
        ("I", true),
        ("K", true),
        ("Z", true),
        ("J", false),
        ("CET", false),
        ("AEDT", false),
        ("gmt", false),
        ("est", false),
        ("+0199", false),
        ("+2400", false),
        ("+11:00", false),
        ("+110x", false),
        ("1100", false),
        ("", false),
    ] {
        let text = format!("{at} {zone}");
        probe::reset();
        let read = parse(&TimeFormat::Rfc2822, text.as_bytes(), &d);
        let hits = probe::hits();
        let general = probe::without_kernels(|| parse(&TimeFormat::Rfc2822, text.as_bytes(), &d));
        assert!(
            agree(&TimeFormat::Rfc2822, &general, &read),
            "{text}: {general:?} {read:?}"
        );
        assert_eq!(kernels_taken(hits), u32::from(taken), "{text}: {hits:?}");
    }
}

/// A text with a usual tail takes the tail reader, whatever its profile reads, and any other tail
/// is left to the general reader.
#[test]
fn an_iso_tail_takes_the_tail_reader_in_its_usual_forms() {
    const GROK: IsoProfile = IsoProfile::GROK;
    let d = TimeDefaults::default();
    let at = "2026-12-09T12:34";
    for (profile, tail, fast) in [
        (GROK, ":00", true),
        (GROK, ":59Z", true),
        (GROK, ":59z", true),
        (GROK, ":59.5Z", true),
        (GROK, ":59,5Z", true),
        (GROK, ":59.123456789012Z", true),
        (GROK, ":59.000+00:00", true),
        (GROK, ":59-05:30", true),
        (GROK, ":59+1030", true),
        (GROK, ":59+10", true),
        (GROK, ":59.5-0000", true),
        (IsoProfile::STRICT, ":59.5z", true),
        (IsoProfile::STRICT, ":59,5Z", false),
        (IsoProfile::JAVA_STRICT, ":59,5Z", true),
        (IsoProfile::JAVA_STRICT, ":59z", false),
        (GROK, "", false),
        (GROK, ":60Z", false),
        (GROK, ":5Z", false),
        (GROK, "05Z", false),
        (GROK, ":59:5Z", false),
        (GROK, ":59.Z", false),
        (GROK, ":59 +10:30", false),
        (GROK, ":59+24:00", false),
        (GROK, ":59+10:60", false),
        (GROK, ":59+10:3", false),
        (GROK, ":59+10:300", false),
        (GROK, ":59ZZ", false),
        (GROK, ":59.5x", false),
    ] {
        let text = format!("{at}{tail}");
        probe::reset();
        let read = parse(&TimeFormat::Iso(profile), text.as_bytes(), &d);
        assert_eq!(
            probe::hits()[Id::IsoTail as usize],
            u32::from(fast),
            "{text} as {profile:?}: {read:?}"
        );
    }
}

/// The kernel a format reads by.
fn kernel_of(format: &TimeFormat) -> Option<Kernel> {
    match format {
        TimeFormat::Java(pattern) => pattern.kernel(),
        TimeFormat::Strptime(format) => format.kernel(),
        TimeFormat::HttpDate => Some(Kernel::Clf26),
        TimeFormat::Syslog => Some(Kernel::Syslog15),
        TimeFormat::Rfc2822 => Some(Kernel::Rfc2822Fixed),
        _ => None,
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table, a row a format")]
fn a_format_takes_the_kernel_its_whole_reading_matches() {
    use StrptimeDialect::{Ctime, Jiff, PercentL, PercentN};
    #[allow(clippy::unnecessary_wraps, reason = "a row holds an optional kernel")]
    const fn ymd(date: u8, split: u8) -> Option<Kernel> {
        Some(Kernel::YmdHms { date, split })
    }
    #[allow(clippy::unnecessary_wraps, reason = "a row holds an optional kernel")]
    const fn zone(date: u8, split: u8) -> Option<Kernel> {
        Some(Kernel::YmdHmsZone { date, split })
    }
    #[allow(clippy::unnecessary_wraps, reason = "a row holds an optional kernel")]
    const fn fraction(split: u8, mark: u8, digits: Digits, tail: Tail) -> Option<Kernel> {
        Some(Kernel::YmdHmsFraction {
            date: b'-',
            split,
            mark,
            digits,
            tail,
        })
    }
    let rows: Vec<(TimeFormat, Option<Kernel>)> = vec![
        // The layouts a kernel reads.
        (java("yyyy-MM-dd HH:mm:ss"), ymd(b'-', b' ')),
        (java("yyyy-MM-dd'T'HH:mm:ss"), ymd(b'-', b'T')),
        (java("yyyy/MM/dd HH:mm:ss"), ymd(b'/', b' ')),
        (java("yyyy.MM.dd HH:mm:ss"), ymd(b'.', b' ')),
        (java("y-M-d H:m:s"), ymd(b'-', b' ')),
        (
            java("yyyy-MM-dd HH:mm:ss.SSS"),
            fraction(b' ', b'.', Digits::Any, Tail::End),
        ),
        (
            java("yyyy-MM-dd HH:mm:ss,SSS"),
            fraction(b' ', b',', Digits::Any, Tail::End),
        ),
        (
            java("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"),
            fraction(b'T', b'.', Digits::Any, Tail::Zulu),
        ),
        (
            java_strict("yyyy-MM-dd HH:mm:ss.SSS"),
            fraction(b' ', b'.', Digits::Exact(3), Tail::End),
        ),
        (strptime(Jiff, "%Y-%m-%d %H:%M:%S"), ymd(b'-', b' ')),
        (strptime(Jiff, "%F %T"), ymd(b'-', b' ')),
        (strptime(Jiff, "%FT%T"), ymd(b'-', b'T')),
        (
            strptime(Jiff, "%Y-%m-%d %H:%M:%S.%f"),
            fraction(b' ', b'.', Digits::Any, Tail::End),
        ),
        (
            strptime(PercentN, "%Y-%m-%dT%H:%M:%S.%3NZ"),
            fraction(b'T', b'.', Digits::Any, Tail::Zulu),
        ),
        (
            strptime(PercentL, "%Y-%m-%d %H:%M:%S,%L"),
            fraction(b' ', b',', Digits::Any, Tail::End),
        ),
        (
            strptime(Ctime, "%Y-%m-%d %H:%M:%S.%L"),
            fraction(b' ', b'.', Digits::Any, Tail::End),
        ),
        (TimeFormat::HttpDate, Some(Kernel::Clf26)),
        (TimeFormat::Syslog, Some(Kernel::Syslog15)),
        (TimeFormat::Rfc2822, Some(Kernel::Rfc2822Fixed)),
        (strptime(Jiff, "%d/%b/%Y:%H:%M:%S %z"), Some(Kernel::Clf26)),
        (strptime(Jiff, "%d/%h/%Y:%H:%M:%S\t%z"), Some(Kernel::Clf26)),
        (java("MMM [ ]d HH:mm:ss"), Some(Kernel::Syslog15)),
        (java("MMM d HH:mm:ss"), Some(Kernel::Syslog15)),
        (strptime(Jiff, "%b %e %H:%M:%S"), Some(Kernel::Syslog15)),
        (strptime(Jiff, "%b %d %H:%M:%S"), Some(Kernel::Syslog15)),
        // A reading that isn't the whole layout: fields missing or repeated.
        (java("yyyy-MM-dd HH:mm"), None),
        (java("yyyy-MM-dd"), None),
        (java("HH:mm:ss"), None),
        (java("yyyy-MM-dd HH:mm:ss yyyy"), None),
        (java("yyyy-MM-dd HH:mm:ss HH"), None),
        (java("yyyy-MM-dd HH:mm:ss.SSS "), None),
        (java("yyyy-MM-dd'T'HH:mm:ss'Z'"), None),
        // Digit literals and fields with no separator, where a greedy read stops elsewhere.
        (java("yyyyMMdd HH:mm:ss"), None),
        (java("yyyy-MM-ddHH:mm:ss"), None),
        (java("yyyy-MM-dd'0'HH:mm:ss"), None),
        (java("yyyy-MM-dd HHmmss"), None),
        // Literal white space beside a field, and two marks that differ.
        (java("yyyy-MM-dd  HH:mm:ss"), None),
        (java("yyyy-MM/dd HH:mm:ss"), None),
        // Letters that read another way: k, h, a, E, week years, two-digit years, zones, sections.
        (java("yyyy-MM-dd kk:mm:ss"), None),
        (java("yyyy-MM-dd hh:mm:ss"), None),
        (java("yyyy-MM-dd hh:mm:ss a"), None),
        (java("EEE yyyy-MM-dd HH:mm:ss"), None),
        (java("YYYY-MM-dd HH:mm:ss"), None),
        (java("yy-MM-dd HH:mm:ss"), None),
        (java("yyyy-MM-dd HH:mm:ss z"), zone(b'-', b' ')),
        (java("yyyy/MM/dd HH:mm:ss z"), zone(b'/', b' ')),
        (java("yyyy-MM-dd'T'HH:mm:ss z"), zone(b'-', b'T')),
        (java("yyyy-MM-dd HH:mm:ss  z"), None),
        (java("yyyy-MM-dd HH:mm:ssz"), None),
        (java("yyyy-MM-dd HH:mm:ss.SSS z"), None),
        (java("yyyy-MM-dd HH:mm:ss Z"), None),
        (java("yyyy-MM-dd HH:mm:ss.SSSXXX"), None),
        (java("yyyy-MM-dd[ HH:mm:ss]"), None),
        (java("dd/MMM/yyyy:HH:mm:ss Z"), None),
        (java("EEE, dd MMM yyyy HH:mm:ss 'GMT'"), None),
        // The syslog and CLF layouts with a field, a section or a directive that reads another way.
        (java("MMM [ ]d HH:mm"), None),
        (java("MMM [ ]d HH:mm:ss yyyy"), None),
        (java("MMM [ ]d[ yyyy] HH:mm:ss"), None),
        (java("MMM[ ]d HH:mm:ss"), None),
        (java("MMMM d HH:mm:ss"), None),
        (java("MMM [ ]d hh:mm:ss"), None),
        (java("yyyy MMM [ ]d HH:mm:ss"), None),
        (strptime(Jiff, "%b %e %H:%M"), None),
        (strptime(Jiff, "%B %e %H:%M:%S"), None),
        (strptime(Jiff, "%b %e %H:%M:%S %Y"), None),
        (strptime(Jiff, "%b %e%H:%M:%S"), None),
        (strptime(Jiff, "%d/%b/%Y:%H:%M:%S %:z"), None),
        (strptime(Jiff, "%d/%b/%Y:%H:%M:%S%z"), None),
        (java("MMM  dd HH:mm:ss"), None),
        (strptime(Jiff, "%d/%B/%Y:%H:%M:%S %z"), None),
        (strptime(Jiff, "%d/%b/%y:%H:%M:%S %z"), None),
        (strptime(Jiff, "%d-%b-%Y:%H:%M:%S %z"), None),
        (strptime(Jiff, "%Y-%m-%d %H:%M"), None),
        (strptime(Jiff, "%Y-%m-%d%H:%M:%S"), None),
        (strptime(Jiff, "%Y-%m-%d %H:%M:%S %z"), None),
        (strptime(Jiff, "%Y-%m-%d %H:%M:%S%.f"), None),
        (strptime(Jiff, "%y-%m-%d %H:%M:%S"), None),
        (strptime(Jiff, "%Y-%m-%d %I:%M:%S"), None),
        (strptime(Jiff, "%Y-%m-%d %-H:%M:%S"), None),
        (strptime(Jiff, "%Y-%m-%d %H:%M:%S %Y"), None),
        (strptime(Jiff, "%s"), None),
        (TimeFormat::Iso(IsoProfile::GROK), None),
    ];
    let wrong: Vec<String> = rows
        .iter()
        .filter(|(format, want)| kernel_of(format) != *want)
        .map(|(format, want)| format!("{format:?}: took {:?}, want {want:?}", kernel_of(format)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// One covered layout: a format, a pattern for the stamps in that layout, and the kernel that
/// takes them.
struct Covered {
    label: &'static str,
    format: TimeFormat,
    layout: &'static str,
    id: Id,
    seeds: &'static [&'static str],
}

const ISO_LAYOUT: &str = r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?";
const ISO_TAIL_LAYOUT: &str = r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-5][0-9](?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}(?::?[0-9]{2})?)?";
const YMD_SPACE: &str = r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}";
const YMD_T: &str = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}";
const FRACTION_SPACE: &str = r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,9}";
const FRACTION_Z: &str = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z";
const YMD_ZONE: &str =
    r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} (?:UTC|GMT|UT|Z|AEST|CEST|EST)";
const SYSLOG_LAYOUT: &str =
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}";
const CLF_LAYOUT: &str = r"[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}";
const RFC_LAYOUT: &str = r"[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} (?:GMT|[+-][0-9]{4}|UT|[ECMP][SD]T)";

#[allow(clippy::too_many_lines, reason = "one table, a row a covered layout")]
fn covered() -> Vec<Covered> {
    use StrptimeDialect::{Jiff, PercentN};
    let iso: &'static [&'static str] = [samples::ISO_OFFSET, samples::ISO_Z].concat().leak();
    let case = |label, format, layout, id, seeds| Covered {
        label,
        format,
        layout,
        id,
        seeds,
    };
    vec![
        case(
            "iso grok",
            TimeFormat::Iso(IsoProfile::GROK),
            ISO_LAYOUT,
            Id::IsoHead,
            iso,
        ),
        case(
            "iso java strict",
            TimeFormat::Iso(IsoProfile::JAVA_STRICT),
            ISO_LAYOUT,
            Id::IsoHead,
            iso,
        ),
        case(
            "iso strict",
            TimeFormat::Iso(IsoProfile::STRICT),
            ISO_LAYOUT,
            Id::IsoHead,
            iso,
        ),
        case(
            "iso grok tail",
            TimeFormat::Iso(IsoProfile::GROK),
            ISO_TAIL_LAYOUT,
            Id::IsoTail,
            iso,
        ),
        case(
            "java ymd",
            java("yyyy-MM-dd HH:mm:ss"),
            YMD_SPACE,
            Id::YmdHms,
            samples::YMD_HMS,
        ),
        case(
            "java ymd T",
            java("yyyy-MM-dd'T'HH:mm:ss"),
            YMD_T,
            Id::YmdHms,
            &[],
        ),
        case(
            "jiff ymd",
            strptime(Jiff, "%Y-%m-%d %H:%M:%S"),
            YMD_SPACE,
            Id::YmdHms,
            samples::YMD_HMS,
        ),
        case(
            "jiff ymd T",
            strptime(Jiff, "%FT%T"),
            YMD_T,
            Id::YmdHms,
            &[],
        ),
        case(
            "java fraction",
            java("yyyy-MM-dd HH:mm:ss.SSS"),
            FRACTION_SPACE,
            Id::YmdHmsFraction,
            &["2023-07-19 13:42:08.361", "2024-01-15 14:30:03.000000000"],
        ),
        case(
            "java fraction Z",
            java_strict("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"),
            FRACTION_Z,
            Id::YmdHmsFraction,
            samples::SPLUNK_N,
        ),
        case(
            "percent n",
            strptime(PercentN, "%Y-%m-%dT%H:%M:%S.%3NZ"),
            FRACTION_Z,
            Id::YmdHmsFraction,
            samples::SPLUNK_N,
        ),
        case(
            "java zone",
            java("yyyy-MM-dd HH:mm:ss z"),
            YMD_ZONE,
            Id::YmdHmsZone,
            samples::JAVA_Z,
        ),
        case(
            "syslog",
            TimeFormat::Syslog,
            SYSLOG_LAYOUT,
            Id::Syslog15,
            samples::SYSLOG,
        ),
        case(
            "clf",
            TimeFormat::HttpDate,
            CLF_LAYOUT,
            Id::Clf26,
            samples::CLF,
        ),
        case(
            "jiff clf",
            strptime(Jiff, "%d/%b/%Y:%H:%M:%S %z"),
            CLF_LAYOUT,
            Id::Clf26,
            samples::CLF,
        ),
        case(
            "java syslog",
            java("MMM [ ]d HH:mm:ss"),
            SYSLOG_LAYOUT,
            Id::Syslog15,
            samples::SYSLOG,
        ),
        case(
            "jiff syslog",
            strptime(Jiff, "%b %e %H:%M:%S"),
            SYSLOG_LAYOUT,
            Id::Syslog15,
            samples::SYSLOG,
        ),
        case(
            "rfc 2822",
            TimeFormat::Rfc2822,
            RFC_LAYOUT,
            Id::Rfc2822Fixed,
            samples::HTTP_DATE,
        ),
    ]
}

/// The stamps the real-world corpus holds in each case's layout.
fn harvest(cases: &[Covered]) -> Vec<BTreeSet<String>> {
    use crate::sub::field::shared_tests::corpus::for_each_record_of;
    let layouts: Vec<regex::Regex> = cases
        .iter()
        .map(|c| regex::Regex::new(c.layout).unwrap())
        .collect();
    let mut found = vec![BTreeSet::new(); cases.len()];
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
                return;
            };
            for (layout, set) in layouts.iter().zip(&mut found) {
                set.extend(
                    layout
                        .find_iter(line)
                        .take(8)
                        .map(|m| m.as_str().to_owned()),
                );
            }
        },
    );
    found
}

#[test]
fn every_covered_corpus_stamp_takes_its_kernels_hit() {
    let cases = covered();
    let found = harvest(&cases);
    let d = TimeDefaults {
        year: Some(2026),
        ..TimeDefaults::default()
    };
    for (case, corpus) in cases.iter().zip(found) {
        let texts: BTreeSet<&str> = case
            .seeds
            .iter()
            .copied()
            .chain(corpus.iter().map(String::as_str))
            .collect();
        let (mut hit, mut read) = (0_usize, 0_usize);
        for text in texts {
            let general = probe::without_kernels(|| parse(&case.format, text.as_bytes(), &d));
            if general.is_err() {
                continue;
            }
            read += 1;
            probe::reset();
            let kernel = parse(&case.format, text.as_bytes(), &d);
            assert_eq!(kernel.ok(), general.ok(), "{} on {text}", case.label);
            let hits = probe::hits();
            assert!(
                hits[case.id as usize] == 1 && kernels_taken(hits) == 1,
                "{} on {text}: hits {hits:?}, want one {:?}",
                case.label,
                case.id
            );
            hit += 1;
        }
        println!(
            "{}: {hit} of {read} corpus stamps took {:?}",
            case.label, case.id
        );
        assert!(read >= 3, "{} read {read} stamps", case.label);
    }
}

/// The days a date is from 1970-01-01 as jiff counts them, or none for a date jiff refuses.
fn days_by_jiff(year: i64, month: i64, day: i64) -> Option<i64> {
    let date = jiff_core::civil::Date::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
    )
    .ok()?;
    Some(i64::from(date.to_unix_epoch_day().day()))
}

/// The instant of `w` at `off` as jiff places it, or none where jiff refuses a field or the instant.
fn instant_by_jiff(w: Wall, off: Offset) -> Option<Timestamp> {
    let second = if w.second == 60 { 59 } else { w.second };
    let dt = DateTime::new(
        i16::try_from(w.year).ok()?,
        i8::try_from(w.month).ok()?,
        i8::try_from(w.day).ok()?,
        i8::try_from(w.hour).ok()?,
        i8::try_from(w.minute).ok()?,
        i8::try_from(second).ok()?,
        w.nanos,
    )
    .ok()?;
    off.to_timestamp(dt).ok()
}

/// Every year jiff holds and one either side, every month from 0 to 13 and the days either side
/// of each month's length: the epoch day is jiff's, and the dates jiff refuses are refused.
#[test]
fn the_epoch_day_is_jiffs_for_every_month_of_every_year() {
    let mut dates = 0_usize;
    for year in -10_000..=10_000 {
        for month in 0..=13 {
            for day in [0, 1, 27, 28, 29, 30, 31, 32] {
                assert_eq!(
                    day_of(year, month, day).ok(),
                    days_by_jiff(year, month, day),
                    "{year:04}-{month:02}-{day:02}"
                );
                dates += 1;
            }
        }
    }
    assert!(dates > 2_000_000, "{dates}");
    // The fields a parser reads are a few digits, and any `i64` is a refusal, not a panic.
    let ends = [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];
    for year in ends {
        for month in ends {
            for day in ends {
                let got = day_of(year, month, day);
                let fits = (1..=12).contains(&month) && (1..=31).contains(&day);
                assert!(got.is_err() || fits, "{year} {month} {day}");
            }
        }
    }
    assert_eq!(day_of(i64::MAX, 1, 1), Err(Refusal::Other));
    assert_eq!(day_of(i64::MIN, 1, 1), Err(Refusal::Other));
}

/// The refusal `instant` gives for fields it can't place, in the order the readers rank them: a
/// date the year lacks, then a year jiff can't hold, then a clock the day lacks, then the rest.
fn refusal_by_rule(w: Wall, placed: Option<Timestamp>) -> Option<Refusal> {
    let second = if w.second == 60 { 59 } else { w.second };
    if !date_fits(w.year, w.month, w.day) {
        Some(Refusal::Date)
    } else if !(-9_999..=9_999).contains(&w.year) {
        Some(Refusal::Other)
    } else if !time_fits(w.hour, w.minute, second) {
        Some(Refusal::Time)
    } else if placed.is_none() {
        Some(Refusal::Other)
    } else {
        None
    }
}

/// A bad month, a day the month lacks, a bad hour, minute and second, both a bad date and a bad
/// clock, a year jiff can't hold alone and with a bad date or clock, a leap second and the years
/// either side of 1900, 2000 and 2100: each is refused for the reason the rule gives.
#[test]
fn an_instant_is_refused_for_the_reason_the_readers_rank_first() {
    let off = Offset::from_hours(10).unwrap();
    let mut refused = [0_usize; 3];
    for year in [
        -10_000, -9_999, 0, 1900, 2000, 2024, 2026, 2100, 9_999, 10_000, 40_000,
    ] {
        for month in [-1, 0, 1, 2, 4, 12, 13] {
            for day in [-1, 0, 1, 28, 29, 30, 31, 32] {
                for (hour, minute, second) in [
                    (0, 0, 0),
                    (23, 59, 59),
                    (23, 59, 60),
                    (24, 0, 0),
                    (-1, 0, 0),
                    (0, 60, 0),
                    (0, -1, 0),
                    (0, 0, 61),
                    (0, 0, -1),
                    (25, 61, 61),
                ] {
                    let w = Wall {
                        year,
                        month,
                        day,
                        hour,
                        minute,
                        second,
                        nanos: 0,
                    };
                    let got = instant(w, Zone::Text(off));
                    let want = refusal_by_rule(w, instant_by_jiff(w, off));
                    assert_eq!(got.err(), want, "{w:?}");
                    if let Some(r) = want {
                        refused[r as usize] += 1;
                    }
                }
            }
        }
    }
    assert!(refused.iter().all(|&n| n > 100), "{refused:?}");
}

/// A syslog stamp whose defaults hold a year jiff can't, with a clock the day lacks, a good clock
/// and a date the month lacks, reads as the general reader reads it, error text included.
#[test]
fn a_year_jiff_cannot_hold_reads_as_the_general_reader_reads_it() {
    let text = |read: Result<Stamp, TimeError>| read.map_err(|e| format!("{e:?}: {e}"));
    for year in [10_000, 12_345, -10_000, i16::MAX, i16::MIN] {
        let d = TimeDefaults {
            year: Some(year),
            ..TimeDefaults::default()
        };
        for stamp in [
            "Dec  9 12:00:00",
            "Dec  9 25:00:00",
            "Dec  9 12:60:00",
            "Dec  9 12:00:61",
            "Nov 31 12:00:00",
            "Nov 31 25:00:00",
            "Feb 29 12:00:00",
        ] {
            let kernel = text(parse(&TimeFormat::Syslog, stamp.as_bytes(), &d));
            let general =
                probe::without_kernels(|| text(parse(&TimeFormat::Syslog, stamp.as_bytes(), &d)));
            assert_eq!(kernel, general, "{year} {stamp}");
        }
    }
}

/// `stamp_of` holds the bounds of jiff's `Timestamp`, and gives the instant `Timestamp::new` gives
/// for every second and nanosecond either side of them.
#[test]
fn stamp_of_is_jiffs_timestamp_new() {
    assert_eq!(
        stamp_of(Timestamp::MIN.as_second(), 0),
        Some(Timestamp::MIN)
    );
    assert_eq!(
        stamp_of(Timestamp::MAX.as_second(), 999_999_999),
        Some(Timestamp::MAX)
    );
    assert_eq!(stamp_of(Timestamp::MIN.as_second() - 1, 0), None);
    assert_eq!(stamp_of(Timestamp::MAX.as_second() + 1, 0), None);
    let (min, max) = (Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
    for second in [
        i64::MIN,
        min - 1,
        min,
        min + 1,
        -1,
        0,
        1,
        max - 1,
        max,
        max + 1,
        i64::MAX,
    ] {
        for nanos in [0, 1, 500_000_000, 999_999_999] {
            assert_eq!(
                stamp_of(second, nanos),
                Timestamp::new(second, nanos).ok(),
                "{second} {nanos}"
            );
        }
        for nanos in [-1, 1_000_000_000, i32::MIN, i32::MAX] {
            assert_eq!(stamp_of(second, nanos), None, "{second} {nanos}");
        }
    }
}

/// The units `whole_int` and `whole_uint` read.
const WHOLE: [EpochUnit; 5] = [
    EpochUnit::Seconds,
    EpochUnit::Millis,
    EpochUnit::Micros,
    EpochUnit::Nanos,
    EpochUnit::Auto,
];

/// The counts at the ends of jiff's range in each unit, either side, and the limits of the
/// integer types.
fn bound_counts() -> Vec<i64> {
    let (min, max) = (Timestamp::MIN, Timestamp::MAX);
    let mut counts = vec![0, 1, -1, i64::MIN, i64::MAX, i64::MIN + 1, i64::MAX - 1];
    for end in [
        min.as_second(),
        max.as_second(),
        min.as_millisecond(),
        max.as_millisecond(),
        min.as_microsecond(),
        max.as_microsecond(),
    ] {
        counts.extend([end - 2, end - 1, end, end + 1, end + 2]);
    }
    counts
}

/// A count in seconds, milliseconds, microseconds, nanoseconds or `Auto` is read to the instant the
/// count kernel gives, at the ends of jiff's range in each unit and past them, and a negative
/// nanosecond count and an unsigned one past `i64` are left to the kernel. A count in any other unit
/// is the kernel's alone.
#[test]
fn a_whole_count_is_the_count_kernels() {
    for n in bound_counts() {
        for unit in WHOLE {
            let want = if left_to_the_kernel(unit, n) {
                None
            } else {
                count_int(unit, n)
            };
            assert_eq!(whole_int(unit, n), want, "{unit:?} {n}");
            if let Ok(u) = u64::try_from(n) {
                assert_eq!(whole_uint(unit, u), count_uint(unit, u), "{unit:?} {u}");
            }
        }
        for unit in [EpochUnit::FileTime, EpochUnit::DotNetTicks] {
            assert_eq!(whole_int(unit, n), None, "{unit:?} {n}");
        }
    }
    for u in [u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) - 1] {
        for unit in WHOLE {
            let want = i64::try_from(u).ok().and_then(|_| count_uint(unit, u));
            assert_eq!(whole_uint(unit, u), want, "{unit:?} {u}");
        }
        for unit in [EpochUnit::FileTime, EpochUnit::DotNetTicks] {
            assert_eq!(whole_uint(unit, u), None, "{unit:?} {u}");
        }
    }
    for unit in [EpochUnit::Nanos, EpochUnit::Auto] {
        assert_eq!(whole_int(unit, 0), Some(Timestamp::UNIX_EPOCH), "{unit:?}");
    }
    assert_eq!(whole_int(EpochUnit::Nanos, -1), None);
}

/// The nanosecond and `Auto` arms of a gate, row by row: the count of a unit by its size, a negative
/// nanosecond count left to the kernel, and the 18-digit `Auto` count left to be named.
#[test]
fn a_nanosecond_count_has_its_rows() {
    let at = |second, nanos| Timestamp::new(second, nanos).ok();
    let rows: [(EpochUnit, i64, Option<Timestamp>, Option<Timestamp>); 8] = [
        (
            EpochUnit::Nanos,
            1_700_000_000_123_456_789,
            at(1_700_000_000, 123_456_789),
            at(1_700_000_000, 123_456_789),
        ),
        (EpochUnit::Nanos, 0, at(0, 0), at(0, 0)),
        (EpochUnit::Nanos, -1, None, at(0, -1)),
        (
            EpochUnit::Auto,
            1_700_000_000,
            at(1_700_000_000, 0),
            at(1_700_000_000, 0),
        ),
        (
            EpochUnit::Auto,
            1_700_000_000_123,
            at(1_700_000_000, 123_000_000),
            at(1_700_000_000, 123_000_000),
        ),
        (
            EpochUnit::Auto,
            1_700_000_000_123_456,
            at(1_700_000_000, 123_456_000),
            at(1_700_000_000, 123_456_000),
        ),
        (
            EpochUnit::Auto,
            1_700_000_000_123_456_789,
            at(1_700_000_000, 123_456_789),
            at(1_700_000_000, 123_456_789),
        ),
        (
            EpochUnit::Auto,
            -1_700_000_000_123_456_789,
            None,
            at(-1_700_000_000, -123_456_789),
        ),
    ];
    for (unit, n, whole, kernel) in rows {
        assert_eq!(gate_int(Count::of(unit), n), whole, "gate {unit:?} {n}");
        assert_eq!(count_int(unit, n), kernel, "count {unit:?} {n}");
    }
    assert_eq!(gate_uint(Count::Nanos, u64::MAX), None);
    assert!(count_uint(EpochUnit::Nanos, u64::MAX).is_some());
    assert_eq!(gate_int(Count::Auto, 100_000_000_000_000_000), None);
    assert_eq!(count_int(EpochUnit::Auto, 100_000_000_000_000_000), None);
}

/// Floats at the ends of the bands and of jiff's range, either sign, and the doubles that are no
/// short decimal.
fn edge_floats() -> Vec<f64> {
    let mut floats = vec![
        0.0,
        -0.0,
        1.5,
        -1.5,
        1_700_000_000.123_456,
        -1_700_000_000.123_456,
        1_700_000_000_000.123,
        -1_700_000_000.123,
        1_700_000_000.0,
        -1_700_000_000.0,
        1_700_000_000.123_456_7,
        0.1 + 0.2,
        253_402_207_200.999,
        253_402_207_201.0,
        -377_705_023_201.0,
        -377_705_023_201.001,
        -377_705_023_200.999,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::MAX,
        f64::MIN_POSITIVE,
    ];
    for edge in [
        8_589_934_592.0_f64,
        8_796_093_022_208.0,
        9_007_199_254_740_992.0,
    ] {
        for f in [
            edge.next_down(),
            edge,
            edge.next_up(),
            edge + 0.5,
            edge - 0.5,
        ] {
            floats.extend([f, -f]);
        }
    }
    floats
}

/// A float of seconds below 2^33 is read by the constructor for microseconds to the instant the count
/// kernel gives, positive and negative, and from 2^33 up it is left to the kernel. A float of
/// milliseconds is taken at three places where the count kernel takes six, and any other unit is
/// left to the kernel.
#[test]
fn a_float_gate_is_the_count_kernels() {
    for f in edge_floats() {
        let seconds = gate_float(Count::Seconds, f);
        if f.abs() < 8_589_934_592.0 {
            assert_eq!(seconds, count_float(EpochUnit::Seconds, f), "{f}");
        } else {
            assert_eq!(seconds, None, "{f}");
        }
        let millis = gate_float(Count::Millis, f);
        assert!(
            millis.is_none() || millis == count_float(EpochUnit::Millis, f),
            "Millis {f}"
        );
        for count in [Count::None, Count::Micros, Count::Nanos, Count::Auto] {
            assert_eq!(gate_float(count, f), None, "{count:?} {f}");
        }
        for unit in [
            EpochUnit::Seconds,
            EpochUnit::Millis,
            EpochUnit::Micros,
            EpochUnit::Nanos,
            EpochUnit::Auto,
            EpochUnit::FileTime,
        ] {
            assert_eq!(
                whole_float(unit, f),
                gate_float(Count::of(unit), f),
                "{unit:?} {f}"
            );
        }
    }
    let settled = [
        (Count::Seconds, 1_700_000_000.123_456, true),
        (Count::Seconds, -1_700_000_000.5, true),
        (Count::Seconds, 8_589_934_592.5, false),
        (Count::Seconds, 0.1 + 0.2, false),
        (Count::Seconds, f64::NAN, false),
        (Count::Millis, 1_700_000_000_123.456, true),
        (Count::Millis, 1_700_000_000_123.456_7, false),
        (Count::Millis, f64::INFINITY, false),
    ];
    for (count, f, some) in settled {
        assert_eq!(gate_float(count, f).is_some(), some, "{count:?} {f}");
    }
}

/// What a gate leaves to the count kernel under a nanosecond count: a negative one, which the
/// kernel reads from its magnitude.
fn left_to_the_kernel(unit: EpochUnit, n: i64) -> bool {
    match unit {
        EpochUnit::Nanos => n < 0,
        EpochUnit::Auto => n < -1_000_000_000_000_000_000,
        _ => false,
    }
}

/// A gate gives the instant the count kernel gives, for the count a reader holds in every unit, at
/// the ends of jiff's range and past them, and leaves to the kernel a negative nanosecond count and
/// an unsigned one past `i64`.
#[test]
fn a_gate_reads_as_the_count_kernel() {
    for unit in WHOLE {
        let count = Count::of(unit);
        for n in bound_counts() {
            let want = if left_to_the_kernel(unit, n) {
                None
            } else {
                count_int(unit, n)
            };
            assert_eq!(gate_int(count, n), want, "{unit:?} {n}");
            assert_eq!(whole_int(unit, n), want, "whole {unit:?} {n}");
            if let Ok(u) = u64::try_from(n) {
                assert_eq!(gate_uint(count, u), count_uint(unit, u), "{unit:?} {u}");
            }
        }
        for u in [u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) - 1] {
            let want = i64::try_from(u).ok().and_then(|_| count_uint(unit, u));
            assert_eq!(gate_uint(count, u), want, "{unit:?} {u}");
        }
        for f in edge_floats() {
            if let Some(at) = gate_float(count, f) {
                assert_eq!(Some(at), count_float(unit, f), "{unit:?} {f}");
            }
        }
    }
    for unit in [
        EpochUnit::FileTime,
        EpochUnit::DotNetTicks,
        EpochUnit::WebKit,
    ] {
        assert_eq!(Count::of(unit), Count::None, "{unit:?}");
    }
    assert_eq!(gate_int(Count::None, 0), None);
    assert_eq!(gate_uint(Count::None, 0), None);
    assert_eq!(gate_float(Count::None, 0.0), None);
}

/// The fraction kernel settles a count of 8 to 15 whole digits and a fraction to the end of the
/// text, and leaves a shorter whole part, a longer one, a sign and every other text.
#[test]
fn the_fraction_kernel_settles_the_common_counts() {
    let read = |text: &str, unit| {
        let head = head_lanes(text.as_bytes())?;
        count_fraction(head, text.as_bytes(), unit)
    };
    let at = |second, nanos| Timestamp::new(second, nanos).ok();
    let settled = [
        (
            "1742300286.262",
            EpochUnit::Seconds,
            at(1_742_300_286, 262_000_000),
        ),
        (
            "17423002.5",
            EpochUnit::Seconds,
            at(17_423_002, 500_000_000),
        ),
        (
            "174230028612345.6789",
            EpochUnit::Auto,
            at(174_230_028_612, 345_678_900),
        ),
        (
            "1742300286262.5",
            EpochUnit::Millis,
            at(1_742_300_286, 262_500_000),
        ),
        (
            "174230028626212.9",
            EpochUnit::Micros,
            at(174_230_028, 626_212_900),
        ),
        (
            "1742300286.123456789123",
            EpochUnit::Seconds,
            at(1_742_300_286, 123_456_789),
        ),
    ];
    for (text, unit, want) in settled {
        assert_eq!(read(text, unit), want, "{unit:?} {text}");
    }
    for text in [
        "1742300.5",
        "1742300286262123.5",
        "1742300286262123.9",
        "1742300286.",
        "1742300286.5x",
        "1742300286.5.5",
        "-1742300286.5",
        "+1742300286.5",
        "1742300286",
    ] {
        assert_eq!(read(text, EpochUnit::Seconds), None, "{text}");
    }
    assert_eq!(read("1742300286.5", EpochUnit::FileTime), None);
}

/// An epoch count with a fraction is read by the fraction kernel as the general reader reads it,
/// in every unit and for each way a count goes wrong.
#[test]
fn an_epoch_fraction_is_read_as_the_general_reader_reads_it() {
    let d = TimeDefaults::default();
    let listed = [
        "1700000000.5",
        "1700000000.123456789",
        "1700000000.1234567891234",
        "1742300286.262",
        "-1742300286.262",
        "0.5",
        "-0.5",
        "-0.000000001",
        "00001.5",
        "1700000000.000",
        "1700000000123.456",
        "1700000000123456.789",
        "1700000000123456789.5",
        "1700000000123456789.123456789123",
        "999999999999999999.999",
        "9999999999999999999.9",
        "253402207200.999999999",
        "253402207201.0",
        "-377705023201.0",
        "1700000000.",
        ".5",
        "-.5",
        "-",
        ".",
        "1.5.5",
        "1.5x",
        "1,5",
        "+1.5",
        "1.5e3",
        "--1.5",
        "1700000000. 5",
        "17000000001.5.",
        "0.9999999999",
    ];
    let mut texts: Vec<Vec<u8>> = listed.iter().map(|t| t.as_bytes().to_vec()).collect();
    // Every whole length with every fraction length, signed and not.
    for whole in 1..=19 {
        for places in 0..=12 {
            for sign in ["", "-"] {
                let text = format!(
                    "{sign}{}.{}",
                    &"1742300286123456789"[..whole],
                    &"987654321098"[..places]
                );
                texts.push(text.into_bytes());
            }
        }
    }
    // Each byte of three counts replaced by each byte a count can go wrong on.
    for base in ["1742300286.262", "17423002.5", "174230028612345.6789"] {
        for at in 0..base.len() {
            for byte in [b'.', b'-', b'+', b'e', b' ', b'0', b'9', 0xFF, 0] {
                let mut text = base.as_bytes().to_vec();
                text[at] = byte;
                texts.push(text);
            }
        }
    }
    for unit in [
        EpochUnit::Seconds,
        EpochUnit::Millis,
        EpochUnit::Micros,
        EpochUnit::Nanos,
        EpochUnit::Auto,
    ] {
        let format = TimeFormat::Epoch(unit);
        for text in &texts {
            let general = probe::without_kernels(|| parse(&format, text, &d));
            let kernel = parse(&format, text, &d);
            assert_eq!(
                format!("{kernel:?}"),
                format!("{general:?}"),
                "{unit:?} {:?}",
                String::from_utf8_lossy(text)
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    /// The same for any whole part and fraction of up to 14 places, in every unit.
    #[test]
    fn a_fraction_of_any_length_is_read_as_the_general_reader_reads_it(
        sign in prop_oneof![Just(""), Just("-")],
        whole in "[0-9]{1,19}",
        fraction in "[0-9]{1,14}",
        unit in prop_oneof![
            Just(EpochUnit::Seconds),
            Just(EpochUnit::Millis),
            Just(EpochUnit::Micros),
            Just(EpochUnit::Nanos),
            Just(EpochUnit::Auto),
        ],
    ) {
        let d = TimeDefaults::default();
        let format = TimeFormat::Epoch(unit);
        let text = format!("{sign}{whole}.{fraction}");
        let general = probe::without_kernels(|| parse(&format, text.as_bytes(), &d));
        let kernel = parse(&format, text.as_bytes(), &d);
        prop_assert_eq!(format!("{kernel:?}"), format!("{general:?}"), "{:?} {}", unit, text);
    }

    /// A float of seconds with up to 6 places, either sign, is read as the count kernel reads it,
    /// and so is any double near one.
    #[test]
    fn a_short_decimal_float_is_the_count_kernels(
        whole in 0_i64..8_589_934_592,
        frac in 0_i64..1_000_000,
        places in 0_usize..=6,
        negative in any::<bool>(),
        step in -2_i32..=2,
    ) {
        let digits = format!("{frac:06}");
        let text = format!("{}{whole}.{}", if negative { "-" } else { "" }, &digits[..places]);
        let mut f: f64 = text.parse().unwrap();
        for _ in 0..step.abs() {
            f = if step < 0 { f.next_down() } else { f.next_up() };
        }
        // From 2^33 up the gate leaves the float to the count kernel.
        prop_assume!(f.abs() < 8_589_934_592.0);
        prop_assert_eq!(
            gate_float(Count::Seconds, f),
            count_float(EpochUnit::Seconds, f),
            "{}", f
        );
    }

    /// Fields over jiff's whole year range and past each field's range, at any offset an ISO text
    /// can name, are placed at the instant jiff gives or refused where jiff refuses.
    #[test]
    fn an_instant_is_the_one_jiff_places(
        year in -40_000_i64..=40_000,
        month in -1_i64..=14,
        day in -1_i64..=33,
        hour in -1_i64..=25,
        minute in -1_i64..=61,
        second in -1_i64..=61,
        nanos in 0_i32..=999_999_999,
        off_seconds in -86_340_i32..=86_340,
    ) {
        let w = Wall { year, month, day, hour, minute, second, nanos };
        let off = Offset::from_seconds(off_seconds).unwrap();
        let got = instant(w, Zone::Text(off)).ok();
        prop_assert_eq!(got.map(|s| s.timestamp), instant_by_jiff(w, off));
        prop_assert!(got.is_none_or(|s| s.stamp().offset == Some(off)));
    }

    /// The same over the years where jiff's range ends, whose instants sit at the edge of
    /// `Timestamp` once an offset moves them.
    #[test]
    fn an_instant_at_the_end_of_jiffs_range_is_the_one_jiff_places(
        year in prop_oneof![Just(-9_999_i64), Just(-9_998), Just(9_998), Just(9_999)],
        month in prop_oneof![Just(1_i64), Just(2), Just(11), Just(12)],
        day in 1_i64..=31,
        hour in 0_i64..=23,
        off_seconds in -86_340_i32..=86_340,
    ) {
        let w = Wall { year, month, day, hour, minute: 59, second: 59, nanos: 999_999_999 };
        let off = Offset::from_seconds(off_seconds).unwrap();
        prop_assert_eq!(
            instant(w, Zone::Text(off)).ok().map(|s| s.timestamp),
            instant_by_jiff(w, off)
        );
    }
}
