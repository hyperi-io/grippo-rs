// Project:   grippo
// File:      crates/grippo/src/sub/field/time/answers.rs
// Purpose:   Every time reader's answers, held to a checked-in table
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every reader's answer on the time bench's corpus stamps, their byte mutations and edge rows,
//! held to `tests/fixtures/time/answers.tsv`. A change to any reader must leave each answer as it
//! is. `GRIPPO_TIME_BLESS=1` rewrites the table and fails, so a second run checks it.

#![cfg(feature = "time-tz")]

use std::fmt::Write as _;
use std::path::PathBuf;

use jiff::Timestamp;
use jiff::tz::TimeZone;

use super::{
    EpochUnit, IsoProfile, Stamp, StrptimeDialect, TimeDefaults, TimeError, TimeFormat, YearRule,
    parse_any, parse_value,
};
use crate::sub::core::Value;

#[path = "../../../../benches/common/time_samples.rs"]
pub(super) mod samples;

/// Samples of each set that get byte mutations. The rest are read as they are.
const MUTATED: usize = 3;

fn table() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/time/answers.tsv")
}

fn java(pattern: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::Java, pattern).unwrap()
}

fn strptime(dialect: StrptimeDialect, format: &str) -> TimeFormat {
    TimeFormat::strptime(dialect, format).unwrap()
}

/// UTC with no year, then the zone and year rules a zone-less stamp reads through.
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
    ]
}

/// A reader under test: one format, or `parse_any` over several.
struct Reader {
    label: &'static str,
    formats: Vec<TimeFormat>,
    /// Whether the answer can depend on the defaults: a stamp with no offset or no year.
    zone_less: bool,
    inputs: Vec<String>,
}

fn reader(
    label: &'static str,
    formats: Vec<TimeFormat>,
    zone_less: bool,
    sets: &[&[&str]],
    edges: &[&str],
) -> Reader {
    let mut inputs = Vec::new();
    for set in sets {
        for (i, sample) in set.iter().enumerate() {
            inputs.push((*sample).to_owned());
            if i < MUTATED {
                inputs.extend(mutations(sample));
            }
        }
    }
    inputs.extend(edges.iter().map(|s| (*s).to_owned()));
    inputs.dedup();
    Reader {
        label,
        formats,
        zone_less,
        inputs,
    }
}

/// Each digit raised by one and set to 9, each other byte moved to its next printable one, and
/// each byte dropped and doubled.
fn mutations(sample: &str) -> Vec<String> {
    let bytes = sample.as_bytes();
    let mut out = Vec::new();
    let mut with = |at: usize, b: u8| {
        let mut m = bytes.to_vec();
        m[at] = b;
        out.push(String::from_utf8(m).unwrap());
    };
    for (at, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            with(at, b'0' + (b - b'0' + 1) % 10);
            if b != b'9' {
                with(at, b'9');
            }
        } else if (0x21..0x7e).contains(&b) {
            with(at, b + 1);
        }
    }
    for at in 0..bytes.len() {
        let mut dropped = bytes.to_vec();
        dropped.remove(at);
        out.push(String::from_utf8(dropped).unwrap());
        let mut doubled = bytes.to_vec();
        doubled.insert(at, bytes[at]);
        out.push(String::from_utf8(doubled).unwrap());
    }
    out
}

const ISO_EDGES: &[&str] = &[
    "2026-11-31T00:00:00Z",
    "2026-02-29T00:00:00Z",
    "2024-02-29T00:00:00Z",
    "2026-12-09T25:61:61Z",
    "2026-13-09T00:00:00Z",
    "2026-12-00T00:00:00Z",
    "2026-12-09T23:59:60Z",
    "2026-12-09T12:00:00+01:99",
    "2026-12-09T12:00:00+1100",
    "2026-12-09T12:00:00+11",
    "2026-12-09T12:00:00,5Z",
    "2026-12-09T12:00Z",
    "2026-12-09T12:00:00.1234567891Z",
    "2026-02-30T12:00:99Z",
    "2026-12-09",
    "1969-12-31T23:59:59.5Z",
];

const YMD_EDGES: &[&str] = &[
    "2026-11-31 00:00:00",
    "2026-02-29 00:00:00",
    "2024-02-29 12:00:00",
    "2026-12-09 25:61:61",
    "2026-12-09 23:59:60",
    "2026-04-05 02:30:00",
    "2026-10-04 02:30:00",
    "2026-1-9 1:02:03",
    "2026-12-09  12:00:00",
    "2026-12-0912:00:00",
];

const SYSLOG_EDGES: &[&str] = &[
    "Nov 31 12:00:00",
    "Feb 29 12:00:00",
    "Dec  9 23:59:60",
    "Jan  1 00:30:00",
    "Dec 31 23:30:00",
    "December  9 12:00:00",
    "Dec 9 12:00:00",
];

const CLF_EDGES: &[&str] = &[
    "31/Nov/2026:00:00:00 +0000",
    "29/Feb/2024:00:00:00 +1100",
    "29/Feb/2026:00:00:00 +1100",
    "09/Dec/2026:12:00:00 +0199",
    "9/Dec/2026:12:00:00 +0000",
];

const RFC2822_EDGES: &[&str] = &[
    "Wed, 09 Dec 2026 12:00:00 EST",
    "Wed, 09 Dec 2026 12:00:00 A",
    "Wed, 09 Dec 2026 12:00:00 +1100 (Sydney)",
    "Wed, 09 Dec 2026 12:00:00 CET",
    "Thu, 09 Dec 2026 12:00:00 GMT",
    "Mon, 31 Nov 2026 12:00:00 GMT",
    "09 Dec 2026 12:00 +0000",
    "Wed, 09 Dec 2026 12:00:00 SAST",
    "Wed, 09 Dec 2026 12:00:00 WAT",
    "Wed, 09 Dec 2026 12:00:00 PKT",
    "Wed, 09 Dec 2026 12:00:00 AST",
];

const EPOCH_EDGES: &[&str] = &[
    "0",
    "-1",
    "1700000000.5",
    "-1700000000.25",
    "+1700000000",
    "1.7e9",
    "999999999999",
    "1000000000000",
    "1000000000001",
    "999999999999999",
    "1000000000000000",
    "99999999999999999",
    "100000000000000000",
    "1000000000000000000",
    "-100000000000000000",
    "123456789012345678901234567890",
    "",
];

const TICK_EDGES: &[&str] = &[
    "0",
    "1",
    "-1",
    "1.5",
    "638700000000000000",
    "133800000000000000",
    "9223372036854775807",
    "18446744073709551615",
    "18446744073709551616",
];

#[allow(clippy::too_many_lines, reason = "one table, a row a reader")]
fn readers() -> Vec<Reader> {
    use StrptimeDialect::{Jiff, PercentN};
    let iso: &[&[&str]] = &[samples::ISO_OFFSET, samples::ISO_Z];
    let ymd: &[&[&str]] = &[samples::YMD_HMS];
    let syslog: &[&[&str]] = &[samples::SYSLOG];
    let clf: &[&[&str]] = &[samples::CLF];
    let epoch: &[&[&str]] = &[samples::EPOCH_S, samples::EPOCH_MS];
    let ymd_hms = "%Y-%m-%d %H:%M:%S";
    vec![
        reader(
            "iso_grok",
            vec![TimeFormat::Iso(IsoProfile::GROK)],
            false,
            iso,
            ISO_EDGES,
        ),
        reader(
            "iso_java_strict",
            vec![TimeFormat::Iso(IsoProfile::JAVA_STRICT)],
            true,
            iso,
            ISO_EDGES,
        ),
        reader(
            "iso_strict",
            vec![TimeFormat::Iso(IsoProfile::STRICT)],
            false,
            iso,
            ISO_EDGES,
        ),
        reader(
            "ymd_jiff",
            vec![strptime(Jiff, ymd_hms)],
            true,
            ymd,
            YMD_EDGES,
        ),
        reader(
            "ymd_java",
            vec![java("yyyy-MM-dd HH:mm:ss")],
            true,
            ymd,
            YMD_EDGES,
        ),
        reader(
            "syslog",
            vec![TimeFormat::Syslog],
            true,
            syslog,
            SYSLOG_EDGES,
        ),
        reader(
            "syslog_java",
            vec![java("MMM [ ]d HH:mm:ss")],
            true,
            syslog,
            SYSLOG_EDGES,
        ),
        reader(
            "syslog_jiff",
            vec![strptime(Jiff, "%b %e %H:%M:%S")],
            true,
            syslog,
            SYSLOG_EDGES,
        ),
        reader("clf", vec![TimeFormat::HttpDate], false, clf, CLF_EDGES),
        reader(
            "clf_jiff",
            vec![strptime(Jiff, "%d/%b/%Y:%H:%M:%S %z")],
            false,
            clf,
            CLF_EDGES,
        ),
        reader(
            "rfc2822",
            vec![TimeFormat::Rfc2822],
            false,
            &[samples::HTTP_DATE],
            RFC2822_EDGES,
        ),
        reader(
            "splunk_n",
            vec![strptime(PercentN, "%Y-%m-%dT%H:%M:%S.%3NZ")],
            false,
            &[samples::SPLUNK_N],
            &[],
        ),
        reader(
            "java_z",
            vec![java("yyyy-MM-dd HH:mm:ss z")],
            false,
            &[samples::JAVA_Z],
            &[],
        ),
        reader(
            "any_4",
            [
                "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
                "dd/MMM/yyyy:HH:mm:ss Z",
                "EEE, dd MMM yyyy HH:mm:ss 'GMT'",
                "yyyy-MM-dd HH:mm:ss",
            ]
            .into_iter()
            .map(java)
            .collect(),
            true,
            ymd,
            YMD_EDGES,
        ),
        reader(
            "epoch_s",
            vec![TimeFormat::Epoch(EpochUnit::Seconds)],
            false,
            epoch,
            EPOCH_EDGES,
        ),
        reader(
            "epoch_ms",
            vec![TimeFormat::Epoch(EpochUnit::Millis)],
            false,
            epoch,
            EPOCH_EDGES,
        ),
        reader(
            "epoch_us",
            vec![TimeFormat::Epoch(EpochUnit::Micros)],
            false,
            epoch,
            EPOCH_EDGES,
        ),
        reader(
            "epoch_ns",
            vec![TimeFormat::Epoch(EpochUnit::Nanos)],
            false,
            epoch,
            EPOCH_EDGES,
        ),
        reader(
            "epoch_auto",
            vec![TimeFormat::Epoch(EpochUnit::Auto)],
            false,
            epoch,
            EPOCH_EDGES,
        ),
        reader(
            "filetime",
            vec![TimeFormat::Epoch(EpochUnit::FileTime)],
            false,
            &[],
            TICK_EDGES,
        ),
        reader(
            "dotnet",
            vec![TimeFormat::Epoch(EpochUnit::DotNetTicks)],
            true,
            &[],
            TICK_EDGES,
        ),
    ]
}

/// `seconds.nanoseconds offset`, or `!` and the error's kind.
fn answer(read: Result<Stamp, TimeError>) -> String {
    match read {
        Ok(stamp) => {
            let ts = stamp.timestamp;
            let offset = stamp
                .offset
                .map_or_else(|| "-".to_owned(), |o| o.seconds().to_string());
            format!("{}.{:09} {offset}", ts.as_second(), ts.subsec_nanosecond())
        }
        Err(e) => format!("!{}", kind(&e)),
    }
}

pub(super) const fn kind(e: &TimeError) -> &'static str {
    match e {
        TimeError::Shape(_) => "Shape",
        TimeError::NoYear => "NoYear",
        TimeError::Directive(_) => "Directive",
        TimeError::Pattern { .. } => "Pattern",
        TimeError::Syntax(_) => "Syntax",
        TimeError::Range(_) => "Range",
        TimeError::Never => "Never",
        TimeError::UnitNeeded => "UnitNeeded",
        TimeError::Dst(_) => "Dst",
        TimeError::Zone(_) => "Zone",
    }
}

/// One line a reading: the reader, the input, and its answer under each defaults set, or under
/// the first alone where the defaults can't change it.
fn rows() -> String {
    let defaults = defaults();
    let mut out = String::new();
    for r in readers() {
        let sets = if r.zone_less {
            &defaults[..]
        } else {
            &defaults[..1]
        };
        for input in &r.inputs {
            assert!(!input.contains(['\t', '\n']), "{input:?}");
            let answers: Vec<String> = sets
                .iter()
                .map(|d| answer(parse_any(&r.formats, input.as_bytes(), d)))
                .collect();
            let _ = writeln!(out, "{}\t{input}\t{}", r.label, answers.join(" | "));
        }
    }
    typed_rows(&defaults[0], &mut out);
    out
}

/// `parse_value` on numbers, each unit on each value.
fn typed_rows(d: &TimeDefaults, out: &mut String) {
    let units = [
        ("s", EpochUnit::Seconds),
        ("ms", EpochUnit::Millis),
        ("us", EpochUnit::Micros),
        ("ns", EpochUnit::Nanos),
        ("auto", EpochUnit::Auto),
        ("filetime", EpochUnit::FileTime),
        ("dotnet", EpochUnit::DotNetTicks),
    ];
    let mut values: Vec<(String, Value<'static>)> = Vec::new();
    for n in [
        0,
        -1,
        1,
        i64::MIN,
        i64::MAX,
        1_700_000_000,
        1_700_000_000_123,
        -1_700_000_000,
    ] {
        values.push((format!("int {n}"), Value::Int(n)));
    }
    for s in samples::EPOCH_S.iter().chain(samples::EPOCH_MS).take(8) {
        let n: i64 = s.parse().unwrap();
        values.push((format!("int {n}"), Value::Int(n)));
    }
    for n in [0, 1, u64::MAX, 1_700_000_000, 638_700_000_000_000_000] {
        values.push((format!("uint {n}"), Value::UInt(n)));
    }
    let floats = [
        0.0,
        -0.0,
        1.5,
        -1.5,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        1_700_000_000.123,
        1_700_000_000.123_456_7,
        f64::MIN_POSITIVE / 2.0,
        9_007_199_254_740_993.0,
        1e300,
    ];
    for f in floats {
        values.push((format!("float {f:?}"), Value::Float(f)));
    }
    for (unit_label, unit) in units {
        let format = TimeFormat::Epoch(unit);
        for (value_label, value) in &values {
            let _ = writeln!(
                out,
                "value_{unit_label}\t{value_label}\t{}",
                answer(parse_value(&format, value, d))
            );
        }
    }
}

/// The rows an ISO reader answers `Range` where it answered `Shape`: its head holds the date to
/// its range before it reads a tail it can't read, and these texts have both faults.
const RANGE_AHEAD_OF_SHAPE: &[&str] = &["2026-02-30T12:00:99Z"];

/// `was`, a held row, against `is`, the same row now. `kernels` lets the listed difference by.
fn moved(was: &str, is: &str, kernels: bool) -> bool {
    was != is
        && !(kernels
            && was.starts_with("iso_")
            && was.ends_with("!Shape")
            && is.ends_with("!Range")
            && RANGE_AHEAD_OF_SHAPE
                .iter()
                .any(|text| was.contains(&format!("\t{text}\t"))))
}

/// The rows of `now` that differ from `held`, and a count that differs.
fn changes(held: &str, now: &str, kernels: bool) -> Vec<String> {
    let mut changed: Vec<String> = held
        .lines()
        .zip(now.lines())
        .filter(|(was, is)| moved(was, is, kernels))
        .take(20)
        .map(|(was, is)| format!("was {was}\n is {is}"))
        .collect();
    if held.lines().count() != now.lines().count() {
        changed.push("row count changed".to_owned());
    }
    changed
}

#[test]
fn every_reader_keeps_its_answers() {
    let now = rows();
    let path = table();
    if std::env::var_os("GRIPPO_TIME_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &now).unwrap();
        panic!(
            "wrote {}: rerun without GRIPPO_TIME_BLESS to check it",
            path.display()
        );
    }
    let held = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let changed = changes(&held, &now, true);
    assert!(
        changed.is_empty(),
        "answers changed:\n{}",
        changed.join("\n")
    );
    // The general readers alone, with no kernel, give the held answers as they are.
    let general = super::kernel::probe::without_kernels(rows);
    let changed = changes(&held, &general, false);
    assert!(
        changed.is_empty(),
        "general answers changed:\n{}",
        changed.join("\n")
    );
}
