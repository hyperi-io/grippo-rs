// Project:   grippo
// File:      crates/grippo/src/sub/field/time/strptime_reference.rs
// Purpose:   The strptime reader as it was before its formats compiled to steps, kept to hold the steps to it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A frozen copy of the two things the compiled steps replaced: the probe that decided whether
//! jiff reads a directive, and the strptime branch of `parse` that handed the format text to jiff
//! on every call. The tests compare the steps with both.

#![cfg(feature = "time-tz")]

use jiff::Timestamp;
use jiff::fmt::strtime::BrokenDownTime;
use jiff::tz::{Offset, TimeZone};

use super::answers::kind;
use super::kernel::probe;
use super::{
    FormatError, Stamp, StrptimeDialect, TextZone, TimeDefaults, TimeError, TimeFormat, YearRule,
    ZoneError, parse as parse_with, resolve_named, year_for, year_for_day,
};
use crate::sub::field::steps;
use crate::sub::tzdb::Spelling;

/// Each directive of `format`, `%` through its letter, cut as the build cut it.
pub(super) fn specs(format: &str) -> Result<Vec<&str>, FormatError> {
    let mut out = Vec::new();
    let mut rest = format;
    while let Some(at) = rest.find('%') {
        let tail = &rest[at + 1..];
        let len = tail
            .char_indices()
            .find(|&(_, c)| c.is_ascii_alphabetic() || matches!(c, '%' | '+'))
            .map(|(i, c)| i + c.len_utf8())
            .ok_or_else(|| FormatError::Directive(rest[at..].to_owned()))?;
        out.push(&rest[at..=at + len]);
        rest = &tail[len..];
    }
    Ok(out)
}

/// Text for a directive jiff reads and won't write, such as `%00f`.
const READABLE: &[&str] = &[
    "0",
    "12",
    "123",
    "123456789",
    "2026",
    "1764000000",
    "Jan",
    "January",
    "Mon",
    "Monday",
    "AM",
    "+00",
    "+0000",
    "+00:00",
    "+00:00:00",
    "Z",
    " ",
    "%",
];

/// Whether jiff reads `spec`, one directive: the text jiff writes with it, or one of [`READABLE`].
pub(super) fn jiff_reads(spec: &str) -> bool {
    let Ok(at) = jiff::Timestamp::new(1_764_000_000, 123_456_789) else {
        return false;
    };
    let zoned = at.to_zoned_datetime(TimeZone::UTC);
    let mut text = String::new();
    let written = BrokenDownTime::from(&zoned)
        .format(spec.as_bytes(), &mut text)
        .is_ok();
    (written && jiff::fmt::strtime::parse(spec, &text).is_ok())
        || READABLE
            .iter()
            .any(|sample| jiff::fmt::strtime::parse(spec, sample).is_ok())
}

/// The strptime branch of `parse`, on a format in jiff's dialect.
pub(super) fn parse(fmt: &str, input: &[u8], defaults: &TimeDefaults) -> Result<Stamp, TimeError> {
    let mut tm = jiff::fmt::strtime::parse(fmt.as_bytes(), input).map_err(|e| {
        // jiff looks `%Q` names up while it parses: an unknown one is a zone error in grippo.
        if e.to_string().contains("failed to find time zone") {
            TimeError::Zone(ZoneError::Unknown)
        } else {
            TimeError::read(e)
        }
    })?;
    let undated = tm.year().is_none() && tm.iso_week_year().is_none();
    let days = tm.day_of_year().is_some() && tm.timestamp().is_none();
    if undated && (tm.month().is_some() || days) {
        let named;
        let zone = match (tm.offset(), tm.iana_time_zone()) {
            (Some(off), _) => Some(TextZone::Fixed(off)),
            (None, Some(name)) => {
                named = resolve_named(name, Spelling::AnyCase)?;
                Some(TextZone::Named(&named))
            }
            (None, None) => None,
        };
        let year = match tm.month() {
            Some(month) => year_for(defaults, zone, month, tm.day().unwrap_or(1))?,
            None => year_for_day(defaults, zone, tm.day_of_year().unwrap_or(1))?,
        };
        tm.set_year(Some(year)).map_err(TimeError::read)?;
    }
    if let Some(ts) = tm.timestamp() {
        let ns = i64::from(tm.subsec_nanosecond().unwrap_or(0));
        let before = fmt.split("%s").next().unwrap_or_default();
        let (_, at) = BrokenDownTime::parse_prefix(before, input).map_err(TimeError::read)?;
        let ns = if input[at..].trim_ascii_start().starts_with(b"-") {
            -ns
        } else {
            ns
        };
        let ts = ts
            .checked_add(jiff::SignedDuration::from_nanos(ns))
            .map_err(TimeError::read)?;
        Ok(Stamp::counted(ts))
    } else {
        if let (None, Some(name)) = (tm.offset(), tm.iana_time_zone()) {
            let tz = TimeZone::get(name).map_err(|_| TimeError::Zone(ZoneError::Unknown))?;
            return super::in_zone(tm.to_datetime().map_err(TimeError::read)?, &tz);
        }
        let zone = tm.offset().map(TextZone::Fixed);
        super::place(tm.to_datetime().map_err(TimeError::read)?, zone, defaults)
    }
}

/// Every spec of one flag, width, colons and dot shape, and one letter.
pub(super) fn spec_matrix() -> Vec<String> {
    let flags = ["", "_", "0", "-", "^", "#"];
    let widths = ["", "0", "1", "3", "9", "10", "255", "256"];
    let colons = ["", ":", "::", ":::", "::::"];
    let mut out = Vec::new();
    for letter in ('a'..='z').chain('A'..='Z').chain(['%', '+']) {
        for flag in flags {
            for width in widths {
                for colon in colons {
                    out.push(format!("%{flag}{width}{colon}{letter}"));
                }
                if letter == 'f' {
                    for dot_width in ["", "3", "9", "10", "256"] {
                        out.push(format!("%{flag}{width}.{dot_width}{letter}"));
                    }
                }
            }
        }
    }
    out.extend([
        "%.f".to_owned(),
        "%.3S".to_owned(),
        "%-".to_owned(),
        "%:".to_owned(),
    ]);
    out
}

/// Formats in jiff's dialect that the steps read, one directive or one quirk a line.
const FORMATS: &[&str] = &[
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S%.f%:z",
    "%Y-%m-%dT%H:%M:%S%.fZ",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S,%3f",
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%B/%Y:%H:%M:%S %z",
    "%a, %d %b %Y %H:%M:%S %z",
    "%A, %B %d, %Y %I:%M:%S %p",
    "%A, %B %d, %Y %l:%M %P",
    "%b %e %H:%M:%S",
    "%b %e %Y %k:%M",
    "%h %d",
    "%F %T",
    "%FT%T%::z",
    "%D %R",
    "%m/%d/%y %H:%M",
    "%y%m%d%H%M%S",
    "%Y%m%d%H%M%S",
    "%Y%m%d",
    "%H:%M",
    "%H",
    "%s",
    "%s.%f",
    "ts=%s.%f",
    "%s %z",
    "%j %Y",
    "%j %H:%M",
    "%Y-%j",
    "%Y-%j %m-%d",
    "%Y-%m-%d %j",
    "%C%y-%m-%d",
    "%y%C-%m-%d",
    "%C",
    "%y",
    "%Y %U %w",
    "%Y %W %u",
    "%G-W%V-%u",
    "%g-W%V-%u %H",
    "%Y %U %W %V",
    "%Y-%m-%d %H:%M:%S %::z",
    "%Y-%m-%d %H:%M:%S %:::z",
    "%Y-%m-%d %H:%M:%S %:z",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S %Q",
    "%Y-%m-%d %H:%M:%S %:Q",
    "%Y-%m-%d%n%H:%M",
    "%Y-%m-%d%t%H:%M",
    "%Y-%m-%d  %H:%M:%S",
    "%Y%%%m",
    "%-d/%-m/%Y",
    "%_d/%_m/%Y",
    "%0d/%0m/%Y",
    "%5Y-%m-%d",
    "%02d%02m%04Y",
    "%^b %d",
    "%#b %d",
    "%10Y",
    "%-5d",
    "%I:%M %p",
    "%I %p",
    "%H %p",
    "%p %I",
    "%P",
    "%b",
    "%a",
    "%a %d",
    "%A",
    "%f",
    "%N",
    "%.f",
    "%H%.f",
    "%S%.f",
    "%5.f",
    "%3.f",
    "%M:%S.%f",
    "%d %b %Y at %H:%M",
    "[%d/%b/%Y]",
    "caf\u{e9} %Y",
    "%Y %",
    "%y-%m-%d",
    "%s %Y-%m-%d",
    "%Y-%m-%d %s",
    "%H:%M:%S.%f",
    "%H:%M:%S%.f",
    "%H:%M:%S%.3f",
    "%H:%M:%S.%9f",
];

/// Texts the formats read or nearly read, with no format behind them.
const TEXTS: &[&str] = &[
    "",
    " ",
    "x",
    "0",
    "2026",
    "26",
    "2026-12-09",
    "2026-12-09 12:34:56",
    "2026-12-09T12:34:56Z",
    "2026-12-09T12:34:56.789Z",
    "2026-12-09T12:34:56.789+11:00",
    "2026-12-09T12:34:56.+11:00",
    "2026-12-09T12:34:56.1234567890123Z",
    "2026-12-09 12:34:56 +1100",
    "2026-12-09 12:34:56 +11:00:30",
    "2026-12-09 12:34:56 +11",
    "2026-12-09 12:34:56 +25:00",
    "2026-12-09 12:34:56 UTC",
    "2026-12-09 12:34:56 Australia/Sydney",
    "2026-12-09 12:34:56 Mars/Olympus",
    "2026-12-09 12:34:60",
    "2026-12-09 12:34:61",
    "2026-12-09 24:00:00",
    "2026-02-30 00:00:00",
    "2026-13-01 00:00:00",
    "2026-12-09 12:34:56 trailing",
    "09/Dec/2026:12:34:56 +1100",
    "9/dec/2026:1:2:3 -0530",
    "Wed, 09 Dec 2026 12:34:56 +1100",
    "Thu, 09 Dec 2026 12:34:56 +1100",
    "Wednesday, December 09, 2026 12:34:56 PM",
    "Wednesday, December 09, 2026  1:34 pm",
    "Dec  9 12:34:56",
    "Dec 9 2026 12:34",
    "Dec 09",
    "1764000000",
    "-1764000000",
    "+1764000000",
    "1764000000.5",
    "1764000000 +0100",
    "-0",
    "-0.5",
    "12/09/26 12:34",
    "12/09/26 12:34 AM",
    "20261209123456",
    "20261209",
    "2026 343",
    "2026-343",
    "2026-343 12-09",
    "2026-12-09 343",
    "2026 49 3",
    "2026 49 7",
    "2026 54 3",
    "2026 00 0",
    "2026 49 0",
    "2026-W49-3",
    "26-W49-3 12",
    "2026-W53-7",
    "2026-W54-1",
    "2026-W00-1",
    "19-12-09",
    "99-12-09",
    "68-12-09",
    "69-12-09",
    "00-12-09",
    "-1900-12-09 12:34:56",
    "+2026-12-09 12:34:56",
    "-0001-12-09 12:34:56",
    "10000-12-09 12:34:56",
    "12:34",
    "12",
    "12 pm",
    "00 pm",
    "13 pm",
    "12:34 PM",
    "pm 12",
    "am",
    "AM",
    "xm",
    "123",
    "123456789",
    "1234567890",
    "123456789012345678901",
    ".5",
    ".",
    "12.5",
    "12:34.5",
    "12:34:56.5",
    "12:34:56.",
    "12:34:56,5",
    "2026\t12\n09",
    "2026 12  09",
    "2026-12-09\n12:34",
    "\u{e9}",
    "caf\u{e9} 2026",
    "caf\u{c3} 2026",
    "[09/Dec/2026]",
    "09/Dec/2026",
    "100% 12",
    "2026-12-09 12:34:56 -00:00",
    "2026-12-09 12:34:56-0000",
    "2026-12-09 12:34:56+0000",
    "2026-12-09 12:34:56 +0000 x",
    "2026-12-09 12:34:56 +2559",
    "2026-12-09 12:34:56 +2600",
    "2026-12-09 12:34:56 +25:59",
    "2026-12-09 12:34:56 +0060",
    "2026-12-09 12:34:56 +1160",
    "2026-12-09 12:34:56 +11000",
    "2026-12-09 12:34:56 +110030",
    "2026-12-09 12:34:56 +11:0030",
    "2026-12-09 12:34:56 +11:00:",
    "2026-12-09 12:34:56 +11:00:30.5",
    "2026-12-09 12:34:56 +1",
    "2026-12-09 12:34:56 +",
    "2026-12-09 12:34:56 -1100",
    "2026-12-09 12:34:56 -11:00",
    "2026-12-09 12:34:56 +1100x",
    "2026-12-09 12:34:56 Z",
    "2026-12-09 12:34:56 z",
    "2026-12-09 12:34:56  +1100",
    "2026-12-09 12:34:56+11:00",
    "2026-12-09 12:34:56+1100",
    "2026-12-09 12:34:56-0000",
    "12:34:56.1",
    "12:34:56.123456789",
    "12:34:56.1234567890",
    "12:34:56.000000000",
    "1764000000 2026-12-09",
    "2026-12-09 1764000000",
    "-1764000000 2026-12-09",
];

/// jiff's own writing of a few instants in `format`, and every mutation of it.
fn written(fmt: &str) -> Vec<String> {
    let mut out = Vec::new();
    for k in 0..24_i64 {
        let second = -2_208_988_800 + k * 168_001_237;
        let nanos = i32::try_from((k * 7_919_123) % 1_000_000_000).unwrap_or(0);
        let offset = i32::try_from(((k * 37) % 105 - 48) * 15 * 60).unwrap_or(0);
        let Ok(offset) = Offset::from_seconds(offset) else {
            continue;
        };
        let Ok(at) = Timestamp::new(second, nanos) else {
            continue;
        };
        let mut tm = BrokenDownTime::from(offset.to_datetime(at));
        tm.set_offset(Some(offset));
        tm.set_timestamp(Some(at));
        let Ok(text) = tm.to_string(fmt) else {
            continue;
        };
        if k < 4 {
            out.extend(mutations(&text));
        }
        out.push(text);
    }
    out
}

/// Each digit raised by one, each other byte moved to its neighbours, each byte dropped and doubled.
fn mutations(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for at in 0..bytes.len() {
        let mut with = |b: u8| {
            let mut m = bytes.to_vec();
            m[at] = b;
            out.push(String::from_utf8_lossy(&m).into_owned());
        };
        if bytes[at].is_ascii_digit() {
            with(b'0' + (bytes[at] - b'0' + 1) % 10);
            with(b'9');
        } else {
            with(bytes[at].wrapping_add(1));
            with(bytes[at].wrapping_sub(1));
        }
        let mut dropped = bytes.to_vec();
        dropped.remove(at);
        out.push(String::from_utf8_lossy(&dropped).into_owned());
        let mut doubled = bytes.to_vec();
        doubled.insert(at, bytes[at]);
        out.push(String::from_utf8_lossy(&doubled).into_owned());
    }
    out
}

/// The defaults a stamp with no zone or year reads through.
fn defaults() -> Vec<TimeDefaults> {
    let now: Timestamp = "2026-12-09T00:00:00Z"
        .parse()
        .unwrap_or(Timestamp::UNIX_EPOCH);
    let sydney = TimeZone::get("Australia/Sydney").unwrap_or(TimeZone::UTC);
    vec![
        TimeDefaults::default(),
        TimeDefaults {
            zone: sydney,
            year: Some(2026),
            ..TimeDefaults::default()
        },
        TimeDefaults {
            now: Some(now),
            year_rule: YearRule::ThisYear,
            ..TimeDefaults::default()
        },
    ]
}

#[test]
fn a_directive_is_read_by_the_steps_when_jiff_reads_it() {
    let mut specs: Vec<String> = spec_matrix();
    specs.extend(
        [
            "%é", "%--d", "%-0d", "%5-d", "%:H", "%.3f", "%1.f", "%:.f", "%_5.9f", "%é-d",
        ]
        .map(str::to_owned),
    );
    let wrong: Vec<String> = specs
        .iter()
        .filter(|spec| steps::compile(spec).is_some() != jiff_reads(spec))
        .map(|spec| format!("{spec}: jiff reads it {}", jiff_reads(spec)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_steps_read_every_text_as_jiff_reads_it() {
    let defaults = defaults();
    let (mut compared, mut native, mut hits) = (0_usize, 0_usize, 0_usize);
    let mut differ = Vec::new();
    for fmt in FORMATS {
        let format = TimeFormat::strptime(StrptimeDialect::Jiff, fmt);
        let old_reads = specs(fmt).is_ok_and(|all| all.iter().all(|s| jiff_reads(s)));
        assert_eq!(
            format.is_ok(),
            old_reads,
            "{fmt}: the build and the probe differ"
        );
        let Ok(format) = format else {
            continue;
        };
        native += usize::from(matches!(&format, TimeFormat::Strptime(f) if f.steps().is_some()));
        let mut texts: Vec<String> = TEXTS.iter().map(|t| (*t).to_owned()).collect();
        texts.extend(written(fmt));
        for text in &texts {
            for d in &defaults {
                let old = parse(fmt, text.as_bytes(), d);
                let new = probe::without_kernels(|| parse_with(&format, text.as_bytes(), d));
                compared += 1;
                hits += usize::from(old.is_ok());
                let same = match (&old, &new) {
                    (Ok(a), Ok(b)) => a == b,
                    (Err(a), Err(b)) => kind(a) == kind(b),
                    _ => false,
                };
                if !same && differ.len() < 30 {
                    differ.push(format!("{fmt:?} on {text:?}: was {old:?}, now {new:?}"));
                }
            }
        }
    }
    println!("{compared} readings compared, {hits} read, {native} formats compiled to steps");
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    assert!(
        native >= FORMATS.len() - 12,
        "only {native} formats compiled to steps"
    );
}
