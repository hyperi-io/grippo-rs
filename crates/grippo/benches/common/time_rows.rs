// Project:   grippo
// File:      crates/grippo/benches/common/time_rows.rs
// Purpose:   The rows of the time bench and the arms that read each: grippo and the crates a developer would use
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One shared sample slice a row, and every arm of the row reads those same bytes. An arm is
//! built once, so a format, a parsed format description or a zone is resolved before any call is
//! timed. `Row::reference` is jiff's answer for each sample, and `assert_row` holds every arm of
//! the row to it before anything is timed: an arm that gives a different instant is a bug in
//! the bench, not a number.
//!
//! `examples/instr_time.rs` counts instructions a call and `benches/time_vs_crates.rs` times
//! it, over these rows.

#![allow(
    dead_code,
    reason = "the instruction example and the Criterion bench each use their own part"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a row that fails to build is a bench bug"
)]
#![allow(
    clippy::needless_pass_by_value,
    reason = "the arms pass these to `Option::map` by value"
)]

use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use chrono::format::{Item, Parsed, StrftimeItems, parse as chrono_parse};
use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone as _};
use chrono_tz::Tz;
use grippo::Value;
use grippo::number::Number;
use grippo::time::{
    BatchContext, EpochUnit, IsoProfile, ReadOptions, RecordContext, Stamp, StrptimeDialect,
    TimeDefaults, TimeError, TimeFormat, TimeReader, parse, parse_any, parse_value,
};
use jiff::Timestamp;
use jiff::fmt::rfc2822::DateTimeParser;
use jiff::fmt::strtime;
use jiff::tz::{Offset, TimeZone};
use speedate::{
    DateTime as SpeedDate, DateTimeConfig, MicrosecondsPrecisionOverflowBehavior, TimeConfig,
};
use time03::format_description::parse_borrowed;
use time03::format_description::well_known::{Rfc2822, Rfc3339};
use time03::{OffsetDateTime, PrimitiveDateTime};

#[path = "time_samples.rs"]
mod samples;

// The consumer's reader: delete time_hand.rs, this `mod` and the loop in `rows` to take it out.
#[path = "time_hand.rs"]
mod hand;

/// The record zones the zone rows rotate through, a named zone, an offset and another named zone.
pub const ZONES: [&str; 3] = ["Australia/Sydney", "+11:00", "America/New_York"];

/// The row names.
pub mod name {
    pub const ISO_OFFSET: &str = "iso_offset";
    pub const ISO_Z: &str = "iso_z";
    pub const YMD_HMS_UTC: &str = "ymd_hms_utc";
    pub const YMD_HMS_SYDNEY: &str = "ymd_hms_sydney";
    pub const SYSLOG: &str = "syslog_noyear";
    pub const CLF: &str = "clf";
    pub const HTTP_DATE: &str = "http_date";
    pub const EPOCH_S: &str = "epoch_s";
    pub const EPOCH_MS: &str = "epoch_ms";
    pub const EPOCH_INT: &str = "epoch_int";
    pub const EPOCH_FLOAT: &str = "epoch_float";
    pub const EPOCH_S_FRAC: &str = "epoch_s_frac";
    pub const SPLUNK_N: &str = "splunk_n";
    pub const JAVA_Z: &str = "java_z";
    pub const ZONE_ROTATING: &str = "zone_rotating";
    pub const ZONE_IGNORED: &str = "zone_ignored";
    pub const INVALID_ISO: &str = "invalid_iso";
    pub const INVALID_YMD_HMS: &str = "invalid_ymd_hms";
    pub const INVALID_SYSLOG: &str = "invalid_syslog";
    pub const INVALID_CLF: &str = "invalid_clf";
    pub const INVALID_HTTP_DATE: &str = "invalid_http_date";
    pub const ANY_AFTER_3: &str = "any_after_3";
    pub const ANY_FIRST: &str = "any_first";
    pub const ISO_GROK_TAIL: &str = "iso_grok_tail";
    pub const RFC2822_NAMED: &str = "rfc2822_named";
    pub const ZONE_NAMED_TEXT: &str = "zone_named_text";
    pub const ZONE_ROTATING_WIDE: &str = "zone_rotating_wide";
    pub const SYSLOG_NEAREST: &str = "syslog_noyear_nearest";
    pub const INVALID_FORM_ISO: &str = "invalid_form_iso";
    pub const EPOCH_INT_MS: &str = "epoch_int_ms";
    pub const EPOCH_INT_US: &str = "epoch_int_us";
    pub const EPOCH_INT_NS: &str = "epoch_int_ns";
    pub const EPOCH_INT_AUTO: &str = "epoch_int_auto";
    pub const EPOCH_UINT_S: &str = "epoch_uint_s";
    pub const EPOCH_UINT_MS: &str = "epoch_uint_ms";
    pub const EPOCH_FLOAT_MS: &str = "epoch_float_ms";
    pub const EPOCH_FLOAT_NEG: &str = "epoch_float_neg";
    pub const VALUE_ISO: &str = "value_iso";
    pub const VALUE_EPOCH: &str = "value_epoch";
    pub const HELD_INT: &str = "held_int";
    pub const HELD_INT_MS: &str = "held_int_ms";
    pub const HELD_INT_US: &str = "held_int_us";
    pub const HELD_INT_NS: &str = "held_int_ns";
    pub const HELD_INT_AUTO: &str = "held_int_auto";
    pub const HELD_FLOAT: &str = "held_float";
    pub const HELD_MIXED: &str = "held_mixed";
    pub const EPOCH_TEXT_AUTO: &str = "epoch_text_auto";
}

/// What an arm gives for a sample.
pub enum Out {
    /// An instant: seconds since 1970 and the nanoseconds after them.
    At(i64, i32),
    /// The instant as RFC 3339 text, from a reader that writes it as it reads it.
    Text(String),
}

/// The finest unit an arm's reading holds, the unit the check compares in.
#[derive(Clone, Copy)]
pub enum Prec {
    Nanos,
    Micros,
    Millis,
}

impl Prec {
    const fn unit(self) -> i128 {
        match self {
            Self::Nanos => 1,
            Self::Micros => 1_000,
            Self::Millis => 1_000_000,
        }
    }
}

/// A row's reference: jiff's instant for a sample and its place in the row.
type RefFn = fn(&str, usize) -> Option<Timestamp>;

/// One call of an arm: a sample and its place in the row, which picks a record zone.
pub type Call = Box<dyn FnMut(&str, usize) -> Option<Out>>;

/// An arm's name and its setup, which builds what it reuses between calls.
pub struct ArmDef {
    pub name: String,
    pub prec: Prec,
    make: Box<dyn Fn() -> Call>,
}

impl ArmDef {
    pub fn new(name: String, prec: Prec, make: impl Fn() -> Call + 'static) -> Self {
        Self {
            name,
            prec,
            make: Box::new(make),
        }
    }

    pub fn make(&self) -> Call {
        (self.make)()
    }
}

/// A row: the samples every arm reads, the grippo reader that reads them, and the arms.
pub struct Row {
    pub name: &'static str,
    /// The grippo reader the row runs, for the table.
    pub reader: &'static str,
    pub samples: &'static [&'static str],
    /// A sample no reader takes: its text is shaped like a stamp and names a day that isn't.
    pub rejects: bool,
    reference: RefFn,
    pub arms: Vec<ArmDef>,
}

// ---- Versions, from the lockfile this build was made with.

const LOCK: &str = include_str!("../../../../Cargo.lock");

fn locked(krate: &str) -> &'static str {
    let mut found = Vec::new();
    let mut lines = LOCK.lines();
    while let Some(line) = lines.next() {
        if line
            .strip_prefix("name = \"")
            .and_then(|n| n.strip_suffix('"'))
            == Some(krate)
        {
            found.extend(
                lines
                    .next()
                    .and_then(|v| v.strip_prefix("version = \""))
                    .and_then(|v| v.strip_suffix('"')),
            );
        }
    }
    assert_eq!(
        found.len(),
        1,
        "{krate} is locked at {found:?}, not one version"
    );
    found[0]
}

/// An arm's name: the crate, the version it is locked at and the call it makes.
fn named(krate: &str, call: &str) -> String {
    let version = locked(krate);
    if call.is_empty() {
        format!("{krate}-{version}")
    } else {
        format!("{krate}-{version}-{call}")
    }
}

// ---- Helpers.

/// The year of a stamp with none: this one, as the consumer's reader takes it.
fn year() -> i16 {
    static YEAR: OnceLock<i16> = OnceLock::new();
    *YEAR.get_or_init(|| Timestamp::now().to_zoned_datetime(TimeZone::UTC).year())
}

fn call(mut f: impl FnMut(&str) -> Option<Out> + 'static) -> Call {
    Box::new(move |text, _| f(text))
}

fn at(ts: Timestamp) -> Out {
    Out::At(ts.as_second(), ts.subsec_nanosecond())
}

fn chrono_at<Z: chrono::TimeZone>(d: DateTime<Z>) -> Out {
    Out::At(d.timestamp(), d.timestamp_subsec_nanos().cast_signed())
}

fn naive_at(n: NaiveDateTime) -> Out {
    chrono_at(n.and_utc())
}

const fn time_at(d: OffsetDateTime) -> Out {
    Out::At(d.unix_timestamp(), d.nanosecond().cast_signed())
}

fn speedate_at(d: &SpeedDate) -> Out {
    Out::At(d.timestamp_tz(), (d.time.microsecond * 1_000).cast_signed())
}

/// A zone from a record's text: `+hh:mm` as a fixed offset, else a name from the zone database.
fn jiff_zone(text: &str) -> Option<TimeZone> {
    let b = text.as_bytes();
    if matches!(b.first(), Some(b'+' | b'-')) {
        let digit = |i: usize| {
            b.get(i)
                .filter(|d| d.is_ascii_digit())
                .map(|d| i32::from(d - b'0'))
        };
        let seconds = (digit(1)? * 10 + digit(2)?) * 3600 + (digit(4)? * 10 + digit(5)?) * 60;
        let sign = if b[0] == b'-' { -1 } else { 1 };
        Offset::from_seconds(sign * seconds)
            .ok()
            .map(TimeZone::fixed)
    } else {
        TimeZone::get(text).ok()
    }
}

/// A chrono zone: a fixed offset or a chrono-tz zone, as the consumer's reader holds one.
enum Zone {
    Fixed(FixedOffset),
    Named(Tz),
}

impl Zone {
    fn of(text: &str) -> Option<Self> {
        if text.starts_with(['+', '-']) {
            text.parse().ok().map(Self::Fixed)
        } else {
            text.parse().ok().map(Self::Named)
        }
    }

    /// `naive` as a local time in the zone: the earlier reading of a fold, none for a gap.
    fn place(&self, naive: &NaiveDateTime) -> Option<Out> {
        match self {
            Self::Fixed(offset) => offset.from_local_datetime(naive).earliest().map(chrono_at),
            Self::Named(tz) => tz.from_local_datetime(naive).earliest().map(chrono_at),
        }
    }
}

fn chrono_items(format: &'static str) -> Box<[Item<'static>]> {
    StrftimeItems::new(format)
        .parse()
        .unwrap()
        .into_boxed_slice()
}

fn java(pattern: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::Java, pattern).unwrap()
}

fn strptime(format: &str) -> TimeFormat {
    TimeFormat::strptime(StrptimeDialect::Jiff, format).unwrap()
}

/// The civil date and time of `text` read as `format`, which names no zone.
fn civil(format: &str, text: &str) -> Option<jiff::civil::DateTime> {
    strtime::parse(format, text).ok()?.to_datetime().ok()
}

// ---- grippo's arms.

fn grippo(name: &str, format: TimeFormat, defaults: TimeDefaults) -> ArmDef {
    ArmDef::new(name.to_owned(), Prec::Nanos, move || {
        let (format, defaults) = (format.clone(), defaults.clone());
        call(move |text| {
            parse(&format, text.as_bytes(), &defaults)
                .ok()
                .map(|stamp| at(stamp.timestamp))
        })
    })
}

/// A `TimeDefaults` built for each record from its zone text, as a caller with a zone a record
/// does.
fn grippo_zoned(name: &str, format: TimeFormat) -> ArmDef {
    ArmDef::new(name.to_owned(), Prec::Nanos, move || -> Call {
        let format = format.clone();
        let mut defaults = TimeDefaults::default();
        Box::new(move |text, i| {
            defaults.zone = jiff_zone(ZONES[i % ZONES.len()])?;
            parse(&format, text.as_bytes(), &defaults)
                .ok()
                .map(|stamp| at(stamp.timestamp))
        })
    })
}

/// A batch reader that takes each record's zone, the last word of the text, as its zone field.
fn grippo_record_zone() -> ArmDef {
    ArmDef::new("grippo-reader".to_owned(), Prec::Nanos, || -> Call {
        let reader = Box::leak(Box::new(
            TimeReader::new([java("yyyy-MM-dd HH:mm:ss")], ReadOptions::default()).unwrap(),
        ));
        let batch = reader.batch(&BatchContext::default());
        Box::new(move |text, _| {
            let (local, zone) = text.rsplit_once(' ')?;
            let record = RecordContext::default().with_zone(zone.as_bytes());
            batch
                .read(local.as_bytes(), &record)
                .ok()
                .map(|stamp| at(stamp.timestamp))
        })
    })
}

fn grippo_year(name: &str, format: TimeFormat) -> ArmDef {
    let defaults = TimeDefaults::default().with_year(year());
    grippo(name, format, defaults)
}

fn grippo_in(name: &str, format: TimeFormat, zone: &'static str) -> ArmDef {
    let defaults = TimeDefaults::default().with_zone(TimeZone::get(zone).unwrap());
    grippo(name, format, defaults)
}

// ---- jiff's arms.

fn jiff_timestamp() -> ArmDef {
    ArmDef::new(named("jiff", "timestamp"), Prec::Nanos, || {
        call(|text| text.parse::<Timestamp>().ok().map(at))
    })
}

/// strtime on a format with no zone, placed in `zone` (UTC for none).
fn jiff_strtime(format: &'static str, zone: Option<&'static str>) -> ArmDef {
    ArmDef::new(named("jiff", "strtime"), Prec::Nanos, move || {
        let zone = zone.map_or(TimeZone::UTC, |name| TimeZone::get(name).unwrap());
        call(move |text| {
            let dt = civil(format, text)?;
            zone.to_timestamp(dt).ok().map(at)
        })
    })
}

/// strtime on a format that reads an offset.
fn jiff_strtime_offset(format: &'static str) -> ArmDef {
    ArmDef::new(named("jiff", "strtime"), Prec::Nanos, move || {
        call(move |text| {
            strtime::parse(format, text)
                .ok()?
                .to_timestamp()
                .ok()
                .map(at)
        })
    })
}

fn jiff_syslog() -> ArmDef {
    ArmDef::new(named("jiff", "strtime"), Prec::Nanos, || {
        call(|text| {
            let mut tm = strtime::parse("%b %e %H:%M:%S", text).ok()?;
            tm.set_year(Some(year())).ok()?;
            TimeZone::UTC
                .to_timestamp(tm.to_datetime().ok()?)
                .ok()
                .map(at)
        })
    })
}

fn jiff_rfc2822() -> ArmDef {
    ArmDef::new(named("jiff", "rfc2822"), Prec::Nanos, || {
        const PARSER: DateTimeParser = DateTimeParser::new();
        call(|text| PARSER.parse_timestamp(text).ok().map(at))
    })
}

fn jiff_epoch(millis: bool) -> ArmDef {
    ArmDef::new(named("jiff", "epoch"), Prec::Nanos, move || {
        call(move |text| {
            let n: i64 = text.parse().ok()?;
            let ts = if millis {
                Timestamp::from_millisecond(n)
            } else {
                Timestamp::from_second(n)
            };
            ts.ok().map(at)
        })
    })
}

/// A record zone resolved for each record, then a civil reading placed in it.
fn jiff_rotating() -> ArmDef {
    ArmDef::new(named("jiff", "strtime"), Prec::Nanos, || -> Call {
        Box::new(|text, i| {
            let zone = jiff_zone(ZONES[i % ZONES.len()])?;
            zone.to_timestamp(civil("%Y-%m-%d %H:%M:%S", text)?)
                .ok()
                .map(at)
        })
    })
}

/// A zone resolved for each record that the text, which names an offset, never uses.
fn jiff_ignored() -> ArmDef {
    ArmDef::new(named("jiff", "timestamp"), Prec::Nanos, || -> Call {
        Box::new(|text, i| {
            let zone = jiff_zone(ZONES[i % ZONES.len()])?;
            black_box(&zone);
            text.parse::<Timestamp>().ok().map(at)
        })
    })
}

// ---- chrono's arms.

fn chrono_rfc3339() -> ArmDef {
    ArmDef::new(named("chrono", "rfc3339"), Prec::Nanos, || {
        call(|text| DateTime::parse_from_rfc3339(text).ok().map(chrono_at))
    })
}

fn chrono_rfc2822() -> ArmDef {
    ArmDef::new(named("chrono", "rfc2822"), Prec::Nanos, || {
        call(|text| DateTime::parse_from_rfc2822(text).ok().map(chrono_at))
    })
}

/// `parse_from_str` on a format with no zone, placed in `zone` (UTC for none).
fn chrono_naive(format: &'static str, zone: Option<&'static str>) -> ArmDef {
    let call_name = if zone.is_some() {
        format!("parse_from_str+{}", named("chrono-tz", ""))
    } else {
        "parse_from_str".to_owned()
    };
    ArmDef::new(named("chrono", &call_name), Prec::Nanos, move || {
        let zone = zone.map(|name| Zone::of(name).unwrap());
        call(move |text| {
            let naive = NaiveDateTime::parse_from_str(text, format).ok()?;
            zone.as_ref()
                .map_or_else(|| Some(naive_at(naive)), |zone| zone.place(&naive))
        })
    })
}

/// `parse_from_str` on a format that reads an offset.
fn chrono_offset(format: &'static str) -> ArmDef {
    ArmDef::new(named("chrono", "parse_from_str"), Prec::Nanos, move || {
        call(move |text| DateTime::parse_from_str(text, format).ok().map(chrono_at))
    })
}

/// The format's items built once, then each text read into a `Parsed`, with `zone` for none.
fn chrono_pre_parsed(format: &'static str, zone: Option<&'static str>) -> ArmDef {
    let call_name = if zone.is_some() {
        format!("items+{}", named("chrono-tz", ""))
    } else {
        "items".to_owned()
    };
    ArmDef::new(named("chrono", &call_name), Prec::Nanos, move || {
        let items = chrono_items(format);
        let zone = zone.map(|name| Zone::of(name).unwrap());
        call(move |text| {
            let mut parsed = Parsed::new();
            chrono_parse(&mut parsed, text, items.iter()).ok()?;
            let naive = parsed.to_naive_datetime_with_offset(0).ok()?;
            zone.as_ref()
                .map_or_else(|| Some(naive_at(naive)), |zone| zone.place(&naive))
        })
    })
}

fn chrono_pre_parsed_offset(format: &'static str) -> ArmDef {
    ArmDef::new(named("chrono", "items"), Prec::Nanos, move || {
        let items = chrono_items(format);
        call(move |text| {
            let mut parsed = Parsed::new();
            chrono_parse(&mut parsed, text, items.iter()).ok()?;
            parsed.to_datetime().ok().map(chrono_at)
        })
    })
}

fn chrono_syslog() -> ArmDef {
    ArmDef::new(named("chrono", "items"), Prec::Nanos, || {
        let items = chrono_items("%b %e %H:%M:%S");
        call(move |text| {
            let mut parsed = Parsed::new();
            chrono_parse(&mut parsed, text, items.iter()).ok()?;
            parsed.set_year(i64::from(year())).ok()?;
            parsed.to_naive_datetime_with_offset(0).ok().map(naive_at)
        })
    })
}

fn chrono_epoch(millis: bool) -> ArmDef {
    ArmDef::new(named("chrono", "from_timestamp"), Prec::Nanos, move || {
        call(move |text| {
            let n: i64 = text.parse().ok()?;
            let dt = if millis {
                DateTime::from_timestamp_millis(n)
            } else {
                DateTime::from_timestamp(n, 0)
            };
            dt.map(chrono_at)
        })
    })
}

fn chrono_rotating() -> ArmDef {
    let call_name = format!("parse_from_str+{}", named("chrono-tz", ""));
    ArmDef::new(named("chrono", &call_name), Prec::Nanos, || -> Call {
        Box::new(|text, i| {
            let zone = Zone::of(ZONES[i % ZONES.len()])?;
            let naive = NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").ok()?;
            zone.place(&naive)
        })
    })
}

fn chrono_ignored() -> ArmDef {
    let call_name = format!("rfc3339+{}", named("chrono-tz", ""));
    ArmDef::new(named("chrono", &call_name), Prec::Nanos, || -> Call {
        Box::new(|text, i| {
            let zone = Zone::of(ZONES[i % ZONES.len()])?;
            black_box(&zone);
            DateTime::parse_from_rfc3339(text).ok().map(chrono_at)
        })
    })
}

// ---- time 0.3's arms.

fn time_rfc3339() -> ArmDef {
    ArmDef::new(named("time", "rfc3339"), Prec::Nanos, || {
        call(|text| OffsetDateTime::parse(text, &Rfc3339).ok().map(time_at))
    })
}

fn time_rfc2822() -> ArmDef {
    ArmDef::new(named("time", "rfc2822"), Prec::Nanos, || {
        call(|text| OffsetDateTime::parse(text, &Rfc2822).ok().map(time_at))
    })
}

/// A format description built once, on a format with no zone, read as UTC.
fn time_description(format: &'static str) -> ArmDef {
    ArmDef::new(named("time", "description"), Prec::Nanos, move || {
        let items = parse_borrowed::<2>(format).unwrap();
        call(move |text| {
            PrimitiveDateTime::parse(text, &items[..])
                .ok()
                .map(|p| time_at(p.assume_utc()))
        })
    })
}

/// A format description built once, on a format that reads an offset.
fn time_description_offset(format: &'static str) -> ArmDef {
    ArmDef::new(named("time", "description"), Prec::Nanos, move || {
        let items = parse_borrowed::<2>(format).unwrap();
        call(move |text| OffsetDateTime::parse(text, &items[..]).ok().map(time_at))
    })
}

fn time_epoch(millis: bool) -> ArmDef {
    ArmDef::new(named("time", "epoch"), Prec::Nanos, move || {
        call(move |text| {
            let n: i64 = text.parse().ok()?;
            let dt = if millis {
                OffsetDateTime::from_unix_timestamp_nanos(i128::from(n) * 1_000_000)
            } else {
                OffsetDateTime::from_unix_timestamp(n)
            };
            dt.ok().map(time_at)
        })
    })
}

// ---- speedate's and httpdate's arms.

/// Reads a fraction past 6 digits by dropping the rest, which its default refuses.
fn speedate_config() -> DateTimeConfig {
    let time = TimeConfig::builder()
        .microseconds_precision_overflow_behavior(MicrosecondsPrecisionOverflowBehavior::Truncate)
        .build();
    DateTimeConfig::builder().time_config(time).build()
}

fn speedate() -> ArmDef {
    ArmDef::new(named("speedate", ""), Prec::Micros, || {
        let config = speedate_config();
        call(move |text| {
            SpeedDate::parse_str_with_config(text, &config)
                .ok()
                .as_ref()
                .map(speedate_at)
        })
    })
}

fn httpdate() -> ArmDef {
    ArmDef::new(named("httpdate", ""), Prec::Nanos, || {
        call(|text| {
            let since = httpdate::parse_http_date(text)
                .ok()?
                .duration_since(UNIX_EPOCH)
                .ok()?;
            Some(Out::At(
                since.as_secs().cast_signed(),
                since.subsec_nanos().cast_signed(),
            ))
        })
    })
}

// ---- The typed epoch rows: a number the record already holds, with no digits to read.

/// An epoch in seconds as milliseconds, the finest unit the samples hold.
#[allow(
    clippy::cast_possible_truncation,
    reason = "a corpus epoch is far inside i64 milliseconds"
)]
fn millis_of(seconds: f64) -> i64 {
    (seconds * 1000.0).round() as i64
}

/// A float count of `unit` as whole microseconds, as a developer reading a float to the
/// microsecond writes it. The units are tested in the order grippo's gate tests them.
#[allow(
    clippy::cast_possible_truncation,
    clippy::inline_always,
    reason = "a corpus epoch is far inside i64 microseconds, and a developer writes the match in the loop"
)]
#[inline(always)]
fn micros_of(unit: EpochUnit, count: f64) -> i64 {
    match unit {
        EpochUnit::Seconds => (count * 1e6).round() as i64,
        EpochUnit::Millis => (count * 1e3).round() as i64,
        EpochUnit::Micros => count.round() as i64,
        _ => (count / 1e3).round() as i64,
    }
}

/// The unit `Auto` picks for a count by its size, as grippo's `Auto` does and as a developer
/// reading counts of any unit writes it. Only an `AUTO` row pays for the test, and it tests the
/// unit the arm holds, as grippo's reader does.
#[allow(
    clippy::inline_always,
    reason = "a fixed test on a count, and a call costs more"
)]
#[inline(always)]
fn picked<const AUTO: bool>(unit: EpochUnit, n: i64) -> EpochUnit {
    if !AUTO || !matches!(unit, EpochUnit::Auto) {
        return unit;
    }
    match n.unsigned_abs() {
        0..=1_000_000_000_000 => EpochUnit::Seconds,
        1_000_000_000_001..=1_000_000_000_000_000 => EpochUnit::Millis,
        1_000_000_000_000_001..=1_000_000_000_000_000_000 => EpochUnit::Micros,
        _ => EpochUnit::Nanos,
    }
}

fn leak<T>(values: Vec<T>) -> &'static [T] {
    Box::leak(values.into_boxed_slice())
}

/// The epoch unit a typed arm reads in. Grippo's holds it in its `TimeFormat` and the others hold
/// it as a value of their own, so no arm has the unit as a constant a compiler could fold.
const fn held(unit: EpochUnit) -> EpochUnit {
    black_box(unit)
}

/// An arm that reads a count by `read` in `unit`.
fn by_count<T: Copy + 'static>(
    unit: EpochUnit,
    counts: &'static [T],
    prec: Prec,
    name: String,
    read: impl Fn(EpochUnit, T) -> Option<Out> + Copy + 'static,
) -> ArmDef {
    ArmDef::new(name, prec, move || -> Call {
        let unit = held(unit);
        Box::new(move |_, k| read(unit, counts[k]))
    })
}

/// The name of grippo's arm `base`, with `-abort` where the arm reads as a `panic = "abort"` build
/// does.
fn arm_name<const ABORT: bool>(base: &str) -> String {
    if ABORT {
        format!("{base}-abort")
    } else {
        base.to_owned()
    }
}

/// `parse_value` reading the count in `unit` as the value `make` builds from it. Where `ABORT` is on,
/// the value is never dropped, so the call has no cleanup to run if it unwinds. That is the code a
/// build with `panic = "abort"` has, which four of the DFE apps ship.
fn count_arm<const ABORT: bool, T: Copy + 'static>(
    unit: EpochUnit,
    counts: &'static [T],
    prec: Prec,
    make: impl Fn(T) -> Value<'static> + Copy + 'static,
) -> ArmDef {
    ArmDef::new(arm_name::<ABORT>("grippo-parse_value"), prec, move || {
        let format = TimeFormat::Epoch(unit);
        let defaults = TimeDefaults::default();
        let call: Call = Box::new(move |_, k| {
            let stamp = if ABORT {
                parse_value(&format, &ManuallyDrop::new(make(counts[k])), &defaults)
            } else {
                parse_value(&format, &make(counts[k]), &defaults)
            };
            stamp.ok().map(|stamp| at(stamp.timestamp))
        });
        call
    })
}

/// A [`TimeReader`] of the one format `Epoch(unit)` reading the count in `unit` as the value `make`
/// builds from it: the format is held by a reader built once, as a pipeline holds one from its
/// configuration.
fn reader_arm<const ABORT: bool, T: Copy + 'static>(
    unit: EpochUnit,
    counts: &'static [T],
    prec: Prec,
    make: impl Fn(T) -> Value<'static> + Copy + 'static,
) -> ArmDef {
    ArmDef::new(arm_name::<ABORT>("grippo-reader_value"), prec, move || {
        let reader = TimeReader::new([TimeFormat::Epoch(unit)], ReadOptions::default()).unwrap();
        let record = RecordContext::default();
        let call: Call = Box::new(move |_, k| {
            let stamp = if ABORT {
                reader.read_value(&ManuallyDrop::new(make(counts[k])), &record)
            } else {
                reader.read_value(&make(counts[k]), &record)
            };
            stamp.ok().map(|stamp| at(stamp.timestamp))
        });
        call
    })
}

/// A [`TimeReader`] of the one format `Epoch(unit)` reading the count by its typed entry `read`,
/// which takes the number itself, so no value is built.
fn typed_arm<T: Copy + 'static>(
    unit: EpochUnit,
    counts: &'static [T],
    prec: Prec,
    read: impl Fn(&TimeReader, T, &RecordContext<'_>) -> Result<Stamp, TimeError> + Copy + 'static,
) -> ArmDef {
    ArmDef::new("grippo-reader_typed".to_owned(), prec, move || {
        let reader = TimeReader::new([TimeFormat::Epoch(unit)], ReadOptions::default()).unwrap();
        let record = RecordContext::default();
        let call: Call = Box::new(move |_, k| {
            read(&reader, counts[k], &record)
                .ok()
                .map(|stamp| at(stamp.timestamp))
        });
        call
    })
}

/// The five arms of grippo's reading of a number: `parse_value` and a reader of the value `make`
/// builds, the same two where the value is never dropped, and the reader's typed entry `read`.
fn count_arms<T: Copy + 'static>(
    unit: EpochUnit,
    counts: &'static [T],
    prec: Prec,
    make: impl Fn(T) -> Value<'static> + Copy + 'static,
    read: impl Fn(&TimeReader, T, &RecordContext<'_>) -> Result<Stamp, TimeError> + Copy + 'static,
) -> Vec<ArmDef> {
    vec![
        count_arm::<false, T>(unit, counts, prec, make),
        reader_arm::<false, T>(unit, counts, prec, make),
        count_arm::<true, T>(unit, counts, prec, make),
        reader_arm::<true, T>(unit, counts, prec, make),
        typed_arm(unit, counts, prec, read),
    ]
}

/// `parse_value` reading the text of a sample as a `Value::Str`, by `format`.
fn text_arm(name: &str, format: TimeFormat) -> ArmDef {
    ArmDef::new(name.to_owned(), Prec::Nanos, move || {
        let (format, defaults) = (format.clone(), TimeDefaults::default());
        call(move |text| {
            parse_value(&format, &Value::Str(text.into()), &defaults)
                .ok()
                .map(|stamp| at(stamp.timestamp))
        })
    })
}

/// A [`TimeReader`] of the one format `format` reading the text of a sample, as a pipeline holds one.
fn reader_read_arm(format: TimeFormat) -> ArmDef {
    ArmDef::new("grippo-reader".to_owned(), Prec::Nanos, move || {
        let reader = TimeReader::new([format.clone()], ReadOptions::default()).unwrap();
        let record = RecordContext::default();
        call(move |text| {
            reader
                .read(text.as_bytes(), &record)
                .ok()
                .map(|stamp| at(stamp.timestamp))
        })
    })
}

/// A [`TimeReader`] of the one format `format` reading the text of a sample as a `Value::Str`.
fn reader_text_arm(format: TimeFormat) -> ArmDef {
    ArmDef::new("grippo-reader_value".to_owned(), Prec::Nanos, move || {
        let reader = TimeReader::new([format.clone()], ReadOptions::default()).unwrap();
        let record = RecordContext::default();
        call(move |text| {
            reader
                .read_value(&Value::Str(text.into()), &record)
                .ok()
                .map(|stamp| at(stamp.timestamp))
        })
    })
}

/// The alternatives to grippo's integer arms. They test the units in grippo's order, and an `AUTO`
/// row sizes each count as grippo's `Auto` does. `int` reads the count out of what `counts` holds
/// for a sample, which is the count itself, the `Value` a record holds or the digits of the count.
fn alternatives<const AUTO: bool, T: Copy + 'static>(
    counts: &'static [T],
    unit: EpochUnit,
    int: impl Fn(T) -> Option<i64> + Copy + 'static,
) -> [ArmDef; 4] {
    [
        by_count(
            unit,
            counts,
            Prec::Nanos,
            named("jiff", "epoch"),
            move |unit, c| {
                let n = int(c)?;
                match picked::<AUTO>(unit, n) {
                    EpochUnit::Seconds => Timestamp::from_second(n),
                    EpochUnit::Millis => Timestamp::from_millisecond(n),
                    EpochUnit::Micros => Timestamp::from_microsecond(n),
                    _ => Timestamp::from_nanosecond(i128::from(n)),
                }
                .ok()
                .map(at)
            },
        ),
        by_count(
            unit,
            counts,
            Prec::Nanos,
            named("chrono", "from_timestamp"),
            move |unit, c| {
                let n = int(c)?;
                match picked::<AUTO>(unit, n) {
                    EpochUnit::Seconds => DateTime::from_timestamp(n, 0),
                    EpochUnit::Millis => DateTime::from_timestamp_millis(n),
                    EpochUnit::Micros => DateTime::from_timestamp_micros(n),
                    _ => Some(DateTime::from_timestamp_nanos(n)),
                }
                .map(chrono_at)
            },
        ),
        by_count(
            unit,
            counts,
            Prec::Nanos,
            named("time", "epoch"),
            move |unit, c| {
                let n = int(c)?;
                match picked::<AUTO>(unit, n) {
                    EpochUnit::Seconds => OffsetDateTime::from_unix_timestamp(n),
                    EpochUnit::Millis => {
                        OffsetDateTime::from_unix_timestamp_nanos(i128::from(n) * 1_000_000)
                    }
                    EpochUnit::Micros => {
                        OffsetDateTime::from_unix_timestamp_nanos(i128::from(n) * 1_000)
                    }
                    _ => OffsetDateTime::from_unix_timestamp_nanos(i128::from(n)),
                }
                .ok()
                .map(time_at)
            },
        ),
        by_count(
            unit,
            counts,
            Prec::Nanos,
            named("speedate", ""),
            move |unit, c| {
                let n = int(c)?;
                let (second, micros) = match picked::<AUTO>(unit, n) {
                    EpochUnit::Seconds => (n, 0),
                    EpochUnit::Millis => (n.div_euclid(1_000), n.rem_euclid(1_000) * 1_000),
                    EpochUnit::Micros => (n.div_euclid(1_000_000), n.rem_euclid(1_000_000)),
                    _ => (
                        n.div_euclid(1_000_000_000),
                        n.rem_euclid(1_000_000_000) / 1_000,
                    ),
                };
                SpeedDate::from_timestamp(second, u32::try_from(micros).ok()?)
                    .ok()
                    .as_ref()
                    .map(speedate_at)
            },
        ),
    ]
}

// Each crate's reading of a count in a unit and of a count of microseconds, for `held_mixed`.

#[allow(
    clippy::inline_always,
    reason = "an arm's body, so the arm makes no call for it"
)]
#[inline(always)]
fn jiff_count(unit: EpochUnit, n: i64) -> Option<Out> {
    match unit {
        EpochUnit::Seconds => Timestamp::from_second(n),
        EpochUnit::Millis => Timestamp::from_millisecond(n),
        EpochUnit::Micros => Timestamp::from_microsecond(n),
        _ => Timestamp::from_nanosecond(i128::from(n)),
    }
    .ok()
    .map(at)
}

#[allow(
    clippy::inline_always,
    reason = "an arm's body, so the arm makes no call for it"
)]
#[inline(always)]
fn chrono_count(unit: EpochUnit, n: i64) -> Option<Out> {
    match unit {
        EpochUnit::Seconds => DateTime::from_timestamp(n, 0),
        EpochUnit::Millis => DateTime::from_timestamp_millis(n),
        EpochUnit::Micros => DateTime::from_timestamp_micros(n),
        _ => Some(DateTime::from_timestamp_nanos(n)),
    }
    .map(chrono_at)
}

#[allow(
    clippy::inline_always,
    reason = "an arm's body, so the arm makes no call for it"
)]
#[inline(always)]
fn time_count(unit: EpochUnit, n: i64) -> Option<Out> {
    match unit {
        EpochUnit::Seconds => OffsetDateTime::from_unix_timestamp(n),
        EpochUnit::Millis => OffsetDateTime::from_unix_timestamp_nanos(i128::from(n) * 1_000_000),
        EpochUnit::Micros => OffsetDateTime::from_unix_timestamp_nanos(i128::from(n) * 1_000),
        _ => OffsetDateTime::from_unix_timestamp_nanos(i128::from(n)),
    }
    .ok()
    .map(time_at)
}

#[allow(
    clippy::inline_always,
    reason = "an arm's body, so the arm makes no call for it"
)]
#[inline(always)]
fn speedate_count(unit: EpochUnit, n: i64) -> Option<Out> {
    let (second, micros) = match unit {
        EpochUnit::Seconds => (n, 0),
        EpochUnit::Millis => (n.div_euclid(1_000), n.rem_euclid(1_000) * 1_000),
        EpochUnit::Micros => (n.div_euclid(1_000_000), n.rem_euclid(1_000_000)),
        _ => (
            n.div_euclid(1_000_000_000),
            n.rem_euclid(1_000_000_000) / 1_000,
        ),
    };
    SpeedDate::from_timestamp(second, u32::try_from(micros).ok()?)
        .ok()
        .as_ref()
        .map(speedate_at)
}

#[allow(
    clippy::inline_always,
    reason = "an arm's body, so the arm makes no call for it"
)]
#[inline(always)]
fn jiff_micros(m: i64) -> Option<Out> {
    Timestamp::from_microsecond(m).ok().map(at)
}

#[allow(
    clippy::inline_always,
    reason = "an arm's body, so the arm makes no call for it"
)]
#[inline(always)]
fn chrono_micros(m: i64) -> Option<Out> {
    DateTime::from_timestamp_micros(m).map(chrono_at)
}

#[allow(
    clippy::inline_always,
    reason = "an arm's body, so the arm makes no call for it"
)]
#[inline(always)]
fn time_micros(m: i64) -> Option<Out> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(m) * 1_000)
        .ok()
        .map(time_at)
}

#[allow(
    clippy::inline_always,
    reason = "an arm's body, so the arm makes no call for it"
)]
#[inline(always)]
fn speedate_micros(m: i64) -> Option<Out> {
    SpeedDate::from_timestamp(
        m.div_euclid(1_000_000),
        u32::try_from(m.rem_euclid(1_000_000)).ok()?,
    )
    .ok()
    .as_ref()
    .map(speedate_at)
}

/// [`alternatives`] for the unit of a row: only an `Auto` row sizes its counts.
fn alternatives_of<T: Copy + 'static>(
    counts: &'static [T],
    unit: EpochUnit,
    int: impl Fn(T) -> Option<i64> + Copy + 'static,
) -> [ArmDef; 4] {
    if matches!(unit, EpochUnit::Auto) {
        alternatives::<true, T>(counts, unit, int)
    } else {
        alternatives::<false, T>(counts, unit, int)
    }
}

/// The count a `Value` holds, where it is an integer.
const fn int_of(value: &'static Value<'static>) -> Option<i64> {
    match *value {
        Value::Int(n) => Some(n),
        _ => None,
    }
}

/// The count the digits of a sample spell.
fn digits_of(text: &'static str) -> Option<i64> {
    text.parse().ok()
}

fn int_arms(nums: &'static [i64], unit: EpochUnit, unsigned: bool) -> Vec<ArmDef> {
    let mut arms = if unsigned {
        count_arms(
            unit,
            nums,
            Prec::Nanos,
            |n: i64| Value::UInt(n.cast_unsigned()),
            |reader, n: i64, record| reader.read_number(Number::UInt(n.cast_unsigned()), record),
        )
    } else {
        count_arms(unit, nums, Prec::Nanos, Value::Int, |reader, n, record| {
            reader.read_number(Number::Int(n), record)
        })
    };
    arms.extend(alternatives_of(nums, unit, Some));
    arms
}

/// The values a record holds, each by reference, as every held arm reads them.
fn held_values(values: Vec<Value<'static>>) -> &'static [&'static Value<'static>] {
    let values: &'static [Value<'static>] = leak(values);
    leak(values.iter().collect())
}

/// grippo's `parse_value` and reader of the `Value` a record holds, so the kind of the value isn't
/// known where the call is made.
fn held_grippo(
    held: &'static [&'static Value<'static>],
    unit: EpochUnit,
    prec: Prec,
) -> [ArmDef; 2] {
    [
        ArmDef::new("grippo-parse_value".to_owned(), prec, move || {
            let format = TimeFormat::Epoch(unit);
            let defaults = TimeDefaults::default();
            let call: Call = Box::new(move |_, k| {
                parse_value(&format, held[k], &defaults)
                    .ok()
                    .map(|stamp| at(stamp.timestamp))
            });
            call
        }),
        ArmDef::new("grippo-reader_value".to_owned(), prec, move || {
            let reader =
                TimeReader::new([TimeFormat::Epoch(unit)], ReadOptions::default()).unwrap();
            let record = RecordContext::default();
            let call: Call = Box::new(move |_, k| {
                reader
                    .read_value(held[k], &record)
                    .ok()
                    .map(|stamp| at(stamp.timestamp))
            });
            call
        }),
    ]
}

/// The arms that read an integer a record holds: grippo's, and each alternative given the count
/// the same value holds.
fn held_arms(nums: &'static [i64], unit: EpochUnit) -> Vec<ArmDef> {
    let held = held_values(nums.iter().map(|&n| Value::Int(n)).collect());
    let mut arms = Vec::from(held_grippo(held, unit, Prec::Nanos));
    arms.extend(alternatives_of(held, unit, int_of));
    arms
}

/// The float a `Value` holds.
const fn float_of(value: &'static Value<'static>) -> Option<f64> {
    match *value {
        Value::Float(f) => Some(f),
        _ => None,
    }
}

/// The arms that read a float of seconds a record holds.
fn held_float_arms(floats: &'static [f64]) -> Vec<ArmDef> {
    let held = held_values(floats.iter().map(|&f| Value::Float(f)).collect());
    let mut arms = Vec::from(held_grippo(held, EpochUnit::Seconds, Prec::Micros));
    arms.extend(float_alternatives(held, EpochUnit::Seconds, float_of));
    arms
}

/// The arms that read a column of seconds whose values change kind, an integer then a float in
/// turn. Each alternative reads an integer as its integer arms do, testing the unit, and a float
/// as its float arms do, as a developer reading such a column writes it.
fn held_mixed_arms(values: Vec<Value<'static>>) -> Vec<ArmDef> {
    let held = held_values(values);
    let unit = EpochUnit::Seconds;
    let mut arms = Vec::from(held_grippo(held, unit, Prec::Micros));
    arms.extend([
        mixed_arm(held, named("jiff", "epoch"), jiff_count, jiff_micros),
        mixed_arm(
            held,
            named("chrono", "from_timestamp"),
            chrono_count,
            chrono_micros,
        ),
        mixed_arm(held, named("time", "epoch"), time_count, time_micros),
        mixed_arm(held, named("speedate", ""), speedate_count, speedate_micros),
    ]);
    arms
}

/// One crate's arm of [`held_mixed_arms`]: `count` reads an integer and `micros` a float's count of
/// microseconds. Each is a function of its own type, so the arm calls it directly.
fn mixed_arm(
    held: &'static [&'static Value<'static>],
    name: String,
    count: impl Fn(EpochUnit, i64) -> Option<Out> + Copy + 'static,
    micros: impl Fn(i64) -> Option<Out> + Copy + 'static,
) -> ArmDef {
    by_count(
        EpochUnit::Seconds,
        held,
        Prec::Micros,
        name,
        move |unit, value| match *value {
            Value::Int(n) => count(unit, n),
            Value::Float(f) => micros(micros_of(unit, f)),
            _ => None,
        },
    )
}

/// The arms that read the digits of a count of milliseconds as text under `Auto`, as a consumer's
/// `parse` does, and the alternatives that parse the digits and size the count by the unit they hold.
fn text_auto_arms(texts: &'static [&'static str]) -> Vec<ArmDef> {
    let mut arms = vec![grippo(
        "grippo-parse",
        TimeFormat::Epoch(EpochUnit::Auto),
        TimeDefaults::default(),
    )];
    arms.extend(alternatives::<true, &'static str>(
        texts,
        EpochUnit::Auto,
        digits_of,
    ));
    arms
}

/// The microseconds of the seconds `text` writes, by the float a developer parses it into.
fn text_micros(text: &str) -> Option<i64> {
    Some(micros_of(EpochUnit::Seconds, text.parse().ok()?))
}

/// Epoch seconds with a fraction as text: grippo's reader of the text, and the crates given the
/// float the text parses to.
fn frac_arms() -> Vec<ArmDef> {
    vec![
        grippo(
            "grippo-epoch",
            TimeFormat::Epoch(EpochUnit::Seconds),
            TimeDefaults::default(),
        ),
        ArmDef::new(named("jiff", "epoch"), Prec::Micros, || {
            call(|text| Timestamp::from_microsecond(text_micros(text)?).ok().map(at))
        }),
        ArmDef::new(named("chrono", "from_timestamp"), Prec::Micros, || {
            call(|text| DateTime::from_timestamp_micros(text_micros(text)?).map(chrono_at))
        }),
        ArmDef::new(named("time", "epoch"), Prec::Micros, || {
            call(|text| {
                OffsetDateTime::from_unix_timestamp_nanos(i128::from(text_micros(text)?) * 1_000)
                    .ok()
                    .map(time_at)
            })
        }),
    ]
}

fn float_arms(floats: &'static [f64], unit: EpochUnit) -> Vec<ArmDef> {
    let mut arms = count_arms(
        unit,
        floats,
        Prec::Micros,
        Value::Float,
        |reader, f, record| reader.read_number(Number::Float(f), record),
    );
    arms.extend(float_alternatives(floats, unit, Some));
    arms
}

/// The alternatives to grippo's float arms. `float` reads the float out of what `counts` holds for
/// a sample, which is the float itself or the `Value` a record holds.
fn float_alternatives<T: Copy + 'static>(
    counts: &'static [T],
    unit: EpochUnit,
    float: impl Fn(T) -> Option<f64> + Copy + 'static,
) -> [ArmDef; 4] {
    [
        by_count(
            unit,
            counts,
            Prec::Micros,
            named("jiff", "epoch"),
            move |unit, c| {
                Timestamp::from_microsecond(micros_of(unit, float(c)?))
                    .ok()
                    .map(at)
            },
        ),
        by_count(
            unit,
            counts,
            Prec::Micros,
            named("chrono", "from_timestamp"),
            move |unit, c| {
                DateTime::from_timestamp_micros(micros_of(unit, float(c)?)).map(chrono_at)
            },
        ),
        by_count(
            unit,
            counts,
            Prec::Micros,
            named("time", "epoch"),
            move |unit, c| {
                let nanos = i128::from(micros_of(unit, float(c)?)) * 1_000;
                OffsetDateTime::from_unix_timestamp_nanos(nanos)
                    .ok()
                    .map(time_at)
            },
        ),
        by_count(
            unit,
            counts,
            Prec::Micros,
            named("speedate", ""),
            move |unit, c| {
                let micros = micros_of(unit, float(c)?);
                SpeedDate::from_timestamp(
                    micros.div_euclid(1_000_000),
                    u32::try_from(micros.rem_euclid(1_000_000)).ok()?,
                )
                .ok()
                .as_ref()
                .map(speedate_at)
            },
        ),
    ]
}

// ---- The references: jiff's answer for each sample.

fn ref_iso(text: &str, _: usize) -> Option<Timestamp> {
    text.parse().ok()
}

fn ref_ymd(text: &str, _: usize) -> Option<Timestamp> {
    TimeZone::UTC
        .to_timestamp(civil("%Y-%m-%d %H:%M:%S", text)?)
        .ok()
}

fn ref_sydney(text: &str, _: usize) -> Option<Timestamp> {
    TimeZone::get("Australia/Sydney")
        .ok()?
        .to_timestamp(civil("%Y-%m-%d %H:%M:%S", text)?)
        .ok()
}

fn ref_syslog(text: &str, _: usize) -> Option<Timestamp> {
    let mut tm = strtime::parse("%b %e %H:%M:%S", text).ok()?;
    tm.set_year(Some(year())).ok()?;
    TimeZone::UTC.to_timestamp(tm.to_datetime().ok()?).ok()
}

fn ref_clf(text: &str, _: usize) -> Option<Timestamp> {
    strtime::parse("%d/%b/%Y:%H:%M:%S %z", text)
        .ok()?
        .to_timestamp()
        .ok()
}

fn ref_rfc2822(text: &str, _: usize) -> Option<Timestamp> {
    jiff::fmt::rfc2822::parse(text).ok().map(|z| z.timestamp())
}

fn ref_epoch_s(text: &str, _: usize) -> Option<Timestamp> {
    Timestamp::from_second(text.parse().ok()?).ok()
}

fn ref_epoch_float(text: &str, _: usize) -> Option<Timestamp> {
    Timestamp::from_millisecond(millis_of(text.parse().ok()?)).ok()
}

fn ref_epoch_ms(text: &str, _: usize) -> Option<Timestamp> {
    Timestamp::from_millisecond(text.parse().ok()?).ok()
}

fn ref_epoch_us(text: &str, _: usize) -> Option<Timestamp> {
    Timestamp::from_microsecond(text.parse().ok()?).ok()
}

fn ref_epoch_ns(text: &str, _: usize) -> Option<Timestamp> {
    Timestamp::from_nanosecond(text.parse().ok()?).ok()
}

/// A float count of milliseconds, to the microsecond.
#[allow(
    clippy::cast_possible_truncation,
    reason = "a corpus epoch is far inside i64 microseconds"
)]
fn ref_epoch_float_ms(text: &str, _: usize) -> Option<Timestamp> {
    Timestamp::from_microsecond((text.parse::<f64>().ok()? * 1e3).round() as i64).ok()
}

fn ref_splunk(text: &str, _: usize) -> Option<Timestamp> {
    TimeZone::UTC
        .to_timestamp(civil("%Y-%m-%dT%H:%M:%S.%3fZ", text)?)
        .ok()
}

/// A zone abbreviation as the stamps carry it: a fixed offset each.
fn ref_java_z(text: &str, _: usize) -> Option<Timestamp> {
    let (local, abbreviation) = text.rsplit_once(' ')?;
    let hours = match abbreviation {
        "UTC" | "GMT" => 0,
        "CEST" => 2,
        "AEST" => 10,
        _ => return None,
    };
    TimeZone::fixed(Offset::from_hours(hours).ok()?)
        .to_timestamp(civil("%Y-%m-%d %H:%M:%S", text.get(..local.len())?)?)
        .ok()
}

fn ref_rotating(text: &str, i: usize) -> Option<Timestamp> {
    jiff_zone(ZONES[i % ZONES.len()])?
        .to_timestamp(civil("%Y-%m-%d %H:%M:%S", text)?)
        .ok()
}

const fn ref_none(_: &str, _: usize) -> Option<Timestamp> {
    None
}

// ---- The rows.

fn row(
    name: &'static str,
    reader: &'static str,
    samples: &'static [&'static str],
    reference: fn(&str, usize) -> Option<Timestamp>,
    arms: Vec<ArmDef>,
) -> Row {
    Row {
        name,
        reader,
        samples,
        rejects: false,
        reference,
        arms,
    }
}

fn rejecting(
    name: &'static str,
    reader: &'static str,
    samples: &'static [&'static str],
    arms: Vec<ArmDef>,
) -> Row {
    Row {
        rejects: true,
        ..row(name, reader, samples, ref_none, arms)
    }
}

/// Samples as a shared slice, built before any timing: `make` turns sample `k` of `from` into
/// the text to read.
fn derived(from: &[&str], make: impl Fn(usize, &str) -> String) -> &'static [&'static str] {
    let texts: Vec<&'static str> = from
        .iter()
        .enumerate()
        .map(|(k, s)| &*Box::leak(make(k, s).into_boxed_str()))
        .collect();
    Box::leak(texts.into_boxed_slice())
}

/// Days that no month has in 2026, in the order the invalid rows take them.
const ABSENT_DAYS: [(&str, &str, &str); 6] = [
    ("02", "Feb", "29"),
    ("11", "Nov", "31"),
    ("04", "Apr", "31"),
    ("02", "Feb", "30"),
    ("06", "Jun", "31"),
    ("09", "Sep", "31"),
];

fn iso_arms() -> Vec<ArmDef> {
    vec![
        grippo(
            "grippo-iso-grok",
            TimeFormat::Iso(IsoProfile::GROK),
            TimeDefaults::default(),
        ),
        jiff_timestamp(),
        chrono_rfc3339(),
        time_rfc3339(),
        speedate(),
    ]
}

fn ymd_arms(zone: Option<&'static str>) -> Vec<ArmDef> {
    const PATTERN: &str = "yyyy-MM-dd HH:mm:ss";
    const STRTIME: &str = "%Y-%m-%d %H:%M:%S";
    let Some(zone) = zone else {
        return vec![
            grippo("grippo-java", java(PATTERN), TimeDefaults::default()),
            grippo(
                "grippo-strptime-jiff",
                strptime(STRTIME),
                TimeDefaults::default(),
            ),
            jiff_strtime(STRTIME, None),
            chrono_naive(STRTIME, None),
            chrono_pre_parsed(STRTIME, None),
            time_description("[year]-[month]-[day] [hour]:[minute]:[second]"),
            speedate(),
        ];
    };
    vec![
        grippo_in("grippo-java", java(PATTERN), zone),
        grippo_in("grippo-strptime-jiff", strptime(STRTIME), zone),
        jiff_strtime(STRTIME, Some(zone)),
        chrono_naive(STRTIME, Some(zone)),
        chrono_pre_parsed(STRTIME, Some(zone)),
    ]
}

fn syslog_arms() -> Vec<ArmDef> {
    vec![
        grippo_year("grippo-syslog", TimeFormat::Syslog),
        grippo_year("grippo-java", java("MMM [ ]d HH:mm:ss")),
        jiff_syslog(),
        chrono_syslog(),
    ]
}

fn clf_arms() -> Vec<ArmDef> {
    const STRTIME: &str = "%d/%b/%Y:%H:%M:%S %z";
    vec![
        grippo("grippo-clf", TimeFormat::HttpDate, TimeDefaults::default()),
        grippo(
            "grippo-strptime-jiff",
            strptime(STRTIME),
            TimeDefaults::default(),
        ),
        jiff_strtime_offset(STRTIME),
        chrono_offset(STRTIME),
        chrono_pre_parsed_offset(STRTIME),
        time_description_offset(
            "[day]/[month repr:short]/[year]:[hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]",
        ),
    ]
}

fn rfc2822_arms(with_httpdate: bool) -> Vec<ArmDef> {
    let mut arms = vec![
        grippo(
            "grippo-rfc2822",
            TimeFormat::Rfc2822,
            TimeDefaults::default(),
        ),
        reader_read_arm(TimeFormat::Rfc2822),
        jiff_rfc2822(),
        chrono_rfc2822(),
        time_rfc2822(),
    ];
    if with_httpdate {
        arms.push(httpdate());
    }
    arms
}

fn epoch_arms(millis: bool) -> Vec<ArmDef> {
    let unit = if millis {
        EpochUnit::Millis
    } else {
        EpochUnit::Seconds
    };
    vec![
        grippo(
            "grippo-epoch",
            TimeFormat::Epoch(unit),
            TimeDefaults::default(),
        ),
        jiff_epoch(millis),
        chrono_epoch(millis),
        time_epoch(millis),
        speedate(),
    ]
}

fn any_arms() -> Vec<ArmDef> {
    let formats: Vec<TimeFormat> = [
        "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
        "dd/MMM/yyyy:HH:mm:ss Z",
        "EEE, dd MMM yyyy HH:mm:ss 'GMT'",
        "yyyy-MM-dd HH:mm:ss",
    ]
    .iter()
    .map(|p| java(p))
    .collect();
    let any = ArmDef::new("grippo-parse_any".to_owned(), Prec::Nanos, move || {
        let (formats, defaults) = (formats.clone(), TimeDefaults::default());
        call(move |text| {
            parse_any(&formats, text.as_bytes(), &defaults)
                .ok()
                .map(|stamp| at(stamp.timestamp))
        })
    });
    let jiff = ArmDef::new(named("jiff", "strtime"), Prec::Nanos, || {
        let offset =
            |format: &str, text: &str| strtime::parse(format, text).ok()?.to_timestamp().ok();
        call(move |text| {
            offset("%Y-%m-%dT%H:%M:%S%.f%:z", text)
                .or_else(|| offset("%d/%b/%Y:%H:%M:%S %z", text))
                .or_else(|| {
                    TimeZone::UTC
                        .to_timestamp(civil("%a, %d %b %Y %H:%M:%S GMT", text)?)
                        .ok()
                })
                .or_else(|| ref_ymd(text, 0))
                .map(at)
        })
    });
    let chrono = ArmDef::new(named("chrono", "parse_from_str"), Prec::Nanos, || {
        call(|text| {
            let offset = |format: &str| DateTime::parse_from_str(text, format).ok();
            let naive = |format: &str| NaiveDateTime::parse_from_str(text, format).ok();
            offset("%Y-%m-%dT%H:%M:%S%.3f%:z")
                .map(chrono_at)
                .or_else(|| offset("%d/%b/%Y:%H:%M:%S %z").map(chrono_at))
                .or_else(|| naive("%a, %d %b %Y %H:%M:%S GMT").map(naive_at))
                .or_else(|| naive("%Y-%m-%d %H:%M:%S").map(naive_at))
        })
    });
    let time = ArmDef::new(named("time", "description"), Prec::Nanos, || {
        let iso = parse_borrowed::<2>(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3][offset_hour sign:mandatory]:[offset_minute]",
        )
        .unwrap();
        let clf = parse_borrowed::<2>(
            "[day]/[month repr:short]/[year]:[hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]",
        )
        .unwrap();
        let http = parse_borrowed::<2>(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT",
        )
        .unwrap();
        let ymd = parse_borrowed::<2>("[year]-[month]-[day] [hour]:[minute]:[second]").unwrap();
        call(move |text| {
            let naive = |items: &[_]| {
                PrimitiveDateTime::parse(text, items)
                    .ok()
                    .map(|p| time_at(p.assume_utc()))
            };
            OffsetDateTime::parse(text, &iso[..])
                .ok()
                .map(time_at)
                .or_else(|| OffsetDateTime::parse(text, &clf[..]).ok().map(time_at))
                .or_else(|| naive(&http))
                .or_else(|| naive(&ymd))
        })
    });
    vec![any, jiff, chrono, time]
}

/// The rows whose stamps every reader takes.
fn valid_rows(want: Want, rows: &mut Vec<Row>) {
    use name::{
        CLF, EPOCH_MS, EPOCH_S, HTTP_DATE, ISO_OFFSET, ISO_Z, SPLUNK_N, SYSLOG, YMD_HMS_SYDNEY,
        YMD_HMS_UTC,
    };
    if want.has(ISO_OFFSET) {
        rows.push(row(
            ISO_OFFSET,
            "Iso(IsoProfile::GROK)",
            samples::ISO_OFFSET,
            ref_iso,
            iso_arms(),
        ));
    }
    if want.has(ISO_Z) {
        rows.push(row(
            ISO_Z,
            "Iso(IsoProfile::GROK)",
            samples::ISO_Z,
            ref_iso,
            iso_arms(),
        ));
    }
    if want.has(YMD_HMS_UTC) {
        rows.push(row(
            YMD_HMS_UTC,
            "Java pattern, and the strptime Jiff dialect",
            samples::YMD_HMS,
            ref_ymd,
            ymd_arms(None),
        ));
    }
    if want.has(YMD_HMS_SYDNEY) {
        rows.push(row(
            YMD_HMS_SYDNEY,
            "Java pattern with TimeDefaults.zone Australia/Sydney, and the strptime Jiff dialect",
            samples::YMD_HMS,
            ref_sydney,
            ymd_arms(Some("Australia/Sydney")),
        ));
    }
    if want.has(SYSLOG) {
        rows.push(row(
            SYSLOG,
            "TimeFormat::Syslog, and the Java pattern `MMM [ ]d HH:mm:ss`, with TimeDefaults.year",
            samples::SYSLOG,
            ref_syslog,
            syslog_arms(),
        ));
    }
    if want.has(CLF) {
        rows.push(row(
            CLF,
            "TimeFormat::HttpDate, and the strptime Jiff dialect",
            samples::CLF,
            ref_clf,
            clf_arms(),
        ));
    }
    if want.has(HTTP_DATE) {
        rows.push(row(
            HTTP_DATE,
            "TimeFormat::Rfc2822, on the IMF-fixdate text an HTTP header carries",
            samples::HTTP_DATE,
            ref_rfc2822,
            rfc2822_arms(true),
        ));
    }
    if want.has(EPOCH_S) {
        rows.push(row(
            EPOCH_S,
            "TimeFormat::Epoch(EpochUnit::Seconds)",
            samples::EPOCH_S,
            ref_epoch_s,
            epoch_arms(false),
        ));
    }
    if want.has(EPOCH_MS) {
        rows.push(row(
            EPOCH_MS,
            "TimeFormat::Epoch(EpochUnit::Millis)",
            samples::EPOCH_MS,
            ref_epoch_ms,
            epoch_arms(true),
        ));
    }
    if want.has(SPLUNK_N) {
        rows.push(row(
            SPLUNK_N,
            "strptime PercentN dialect, `%Y-%m-%dT%H:%M:%S.%3NZ`",
            samples::SPLUNK_N,
            ref_splunk,
            vec![
                grippo(
                    "grippo-percent-n",
                    TimeFormat::strptime(StrptimeDialect::PercentN, "%Y-%m-%dT%H:%M:%S.%3NZ")
                        .unwrap(),
                    TimeDefaults::default(),
                ),
                jiff_strtime("%Y-%m-%dT%H:%M:%S.%3fZ", None),
                chrono_naive("%Y-%m-%dT%H:%M:%S%.3fZ", None),
                chrono_pre_parsed("%Y-%m-%dT%H:%M:%S%.3fZ", None),
                time_description(
                    "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z",
                ),
                speedate(),
            ],
        ));
    }
}

/// The valid rows that name a zone, or try several patterns.
fn zone_rows(want: Want, rows: &mut Vec<Row>) {
    use name::{ANY_AFTER_3, JAVA_Z, ZONE_IGNORED, ZONE_ROTATING};
    if want.has(JAVA_Z) {
        rows.push(row(
            JAVA_Z,
            "Java pattern `yyyy-MM-dd HH:mm:ss z`",
            samples::JAVA_Z,
            ref_java_z,
            vec![grippo(
                "grippo-java",
                java("yyyy-MM-dd HH:mm:ss z"),
                TimeDefaults::default(),
            )],
        ));
    }
    if want.has(ZONE_ROTATING) {
        rows.push(row(
            ZONE_ROTATING,
            "Java pattern, a TimeDefaults.zone built for each record from TimeZone::get or TimeZone::fixed",
            samples::YMD_HMS,
            ref_rotating,
            vec![
                grippo_zoned("grippo-java", java("yyyy-MM-dd HH:mm:ss")),
                jiff_rotating(),
                chrono_rotating(),
            ],
        ));
    }
    if want.has(ZONE_IGNORED) {
        rows.push(row(
            ZONE_IGNORED,
            "Iso(IsoProfile::GROK), a TimeDefaults.zone built for each record that the offset in the text overrides",
            samples::ISO_OFFSET,
            ref_iso,
            vec![
                grippo_zoned("grippo-iso-grok", TimeFormat::Iso(IsoProfile::GROK)),
                jiff_ignored(),
                chrono_ignored(),
            ],
        ));
    }
    if want.has(ANY_AFTER_3) {
        rows.push(row(
            ANY_AFTER_3,
            "parse_any over four Java patterns, the fourth reads the text",
            samples::YMD_HMS,
            ref_ymd,
            any_arms(),
        ));
    }
}

/// The rows that read a number a record holds, as `parse_value` reads it. The samples are the
/// epoch rows' own, as numbers, and the text a reader that takes text is given is the digits the
/// number prints.
fn typed_rows(want: Want, rows: &mut Vec<Row>) {
    use name::{EPOCH_FLOAT, EPOCH_INT, EPOCH_S_FRAC};
    let seconds = |ms: &str| ms.parse::<f64>().map_or(0.0, |ms| ms / 1000.0);
    if want.has(EPOCH_INT) {
        let (texts, counts) = unit_counts(EpochUnit::Seconds);
        rows.push(row(
            EPOCH_INT,
            "parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Int",
            texts,
            ref_epoch_s,
            int_arms(counts, EpochUnit::Seconds, false),
        ));
    }
    if want.has(EPOCH_FLOAT) {
        let floats = leak(samples::EPOCH_MS.iter().map(|s| seconds(s)).collect());
        let float_text = derived(samples::EPOCH_MS, |_, s| format!("{}", seconds(s)));
        rows.push(row(
            EPOCH_FLOAT,
            "parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Float",
            float_text,
            ref_epoch_float,
            float_arms(floats, EpochUnit::Seconds),
        ));
    }
    if want.has(EPOCH_S_FRAC) {
        let texts = derived(samples::EPOCH_MS, |_, s| format!("{}", seconds(s)));
        rows.push(row(
            EPOCH_S_FRAC,
            "parse, TimeFormat::Epoch(EpochUnit::Seconds) on the text of a count with a fraction",
            texts,
            ref_epoch_float,
            frac_arms(),
        ));
    }
}

/// Epoch milliseconds as the count in `unit`'s own size: the texts a reader that takes text is
/// given and the counts a reader that takes a number is given.
fn counts_of(unit: EpochUnit) -> (&'static [&'static str], &'static [i64]) {
    let pad = match unit {
        EpochUnit::Micros => "000",
        EpochUnit::Nanos => "000000",
        _ => "",
    };
    let texts = derived(samples::EPOCH_MS, |_, s| format!("{s}{pad}"));
    let counts = leak(
        texts
            .iter()
            .map(|t| t.parse().unwrap_or_default())
            .collect(),
    );
    (texts, counts)
}

/// The counts of the epoch rows of `unit` and the digits they print as: seconds as the corpus
/// holds them, and the other units in their own size, with `Auto` in milliseconds.
fn unit_counts(unit: EpochUnit) -> (&'static [&'static str], &'static [i64]) {
    match unit {
        EpochUnit::Seconds => (
            samples::EPOCH_S,
            leak(
                samples::EPOCH_S
                    .iter()
                    .map(|s| s.parse().unwrap_or_default())
                    .collect(),
            ),
        ),
        EpochUnit::Auto => counts_of(EpochUnit::Millis),
        _ => counts_of(unit),
    }
}

/// The fraction of a millisecond each float count of `epoch_float_ms` carries, in turn.
const FRACTIONS: [f64; 4] = [0.0, 0.25, 0.5, 0.75];

/// The rows that read a number under each unit and kind of value a record holds, and the text
/// of a string value: the paths `parse_value` takes besides seconds. The counts are the epoch
/// rows' own, in each unit's size.
fn unit_rows(want: Want, rows: &mut Vec<Row>) {
    use name::{
        EPOCH_FLOAT_MS, EPOCH_FLOAT_NEG, EPOCH_INT_AUTO, EPOCH_INT_MS, EPOCH_INT_NS, EPOCH_INT_US,
        EPOCH_UINT_MS, EPOCH_UINT_S, VALUE_EPOCH, VALUE_ISO,
    };
    let int_rows = [
        (
            EPOCH_INT_MS,
            EpochUnit::Millis,
            "parse_value, TimeFormat::Epoch(EpochUnit::Millis) on a Value::Int",
            ref_epoch_ms as RefFn,
        ),
        (
            EPOCH_INT_US,
            EpochUnit::Micros,
            "parse_value, TimeFormat::Epoch(EpochUnit::Micros) on a Value::Int",
            ref_epoch_us,
        ),
        (
            EPOCH_INT_NS,
            EpochUnit::Nanos,
            "parse_value, TimeFormat::Epoch(EpochUnit::Nanos) on a Value::Int",
            ref_epoch_ns,
        ),
        (
            EPOCH_INT_AUTO,
            EpochUnit::Auto,
            "parse_value, TimeFormat::Epoch(EpochUnit::Auto) on a Value::Int of milliseconds",
            ref_epoch_ms,
        ),
    ];
    for (name, unit, reader, reference) in int_rows {
        if want.has(name) {
            let (texts, counts) = unit_counts(unit);
            rows.push(row(
                name,
                reader,
                texts,
                reference,
                int_arms(counts, unit, false),
            ));
        }
    }
    if want.has(EPOCH_UINT_S) {
        let (texts, counts) = unit_counts(EpochUnit::Seconds);
        rows.push(row(
            EPOCH_UINT_S,
            "parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::UInt",
            texts,
            ref_epoch_s,
            int_arms(counts, EpochUnit::Seconds, true),
        ));
    }
    if want.has(EPOCH_UINT_MS) {
        let (texts, counts) = counts_of(EpochUnit::Millis);
        rows.push(row(
            EPOCH_UINT_MS,
            "parse_value, TimeFormat::Epoch(EpochUnit::Millis) on a Value::UInt",
            texts,
            ref_epoch_ms,
            int_arms(counts, EpochUnit::Millis, true),
        ));
    }
    if want.has(EPOCH_FLOAT_MS) {
        // A fraction of a millisecond on three of every four, as a float count carries it.
        let floats = leak(
            samples::EPOCH_MS
                .iter()
                .enumerate()
                .map(|(k, s)| {
                    s.parse::<f64>()
                        .map_or(0.0, |ms| ms + FRACTIONS[k % FRACTIONS.len()])
                })
                .collect(),
        );
        let texts = derived(samples::EPOCH_MS, |k, s| {
            format!(
                "{}",
                s.parse::<f64>()
                    .map_or(0.0, |ms| ms + FRACTIONS[k % FRACTIONS.len()])
            )
        });
        rows.push(row(
            EPOCH_FLOAT_MS,
            "parse_value, TimeFormat::Epoch(EpochUnit::Millis) on a Value::Float",
            texts,
            ref_epoch_float_ms,
            float_arms(floats, EpochUnit::Millis),
        ));
    }
    if want.has(EPOCH_FLOAT_NEG) {
        let floats = leak(
            samples::EPOCH_MS
                .iter()
                .map(|s| s.parse::<f64>().map_or(0.0, |ms| -ms / 1000.0))
                .collect(),
        );
        let texts = derived(samples::EPOCH_MS, |_, s| {
            format!("{}", s.parse::<f64>().map_or(0.0, |ms| -ms / 1000.0))
        });
        rows.push(row(
            EPOCH_FLOAT_NEG,
            "parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a negative Value::Float",
            texts,
            ref_epoch_float,
            float_arms(floats, EpochUnit::Seconds),
        ));
    }
    if want.has(VALUE_ISO) {
        let mut arms = iso_arms();
        arms[0] = text_arm("grippo-parse_value", TimeFormat::Iso(IsoProfile::GROK));
        rows.push(row(
            VALUE_ISO,
            "parse_value, Iso(IsoProfile::GROK) on a Value::Str",
            samples::ISO_OFFSET,
            ref_iso,
            arms,
        ));
    }
    if want.has(VALUE_EPOCH) {
        let mut arms = epoch_arms(false);
        arms[0] = text_arm("grippo-parse_value", TimeFormat::Epoch(EpochUnit::Seconds));
        arms.insert(1, reader_text_arm(TimeFormat::Epoch(EpochUnit::Seconds)));
        rows.push(row(
            VALUE_EPOCH,
            "parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Str of digits",
            samples::EPOCH_S,
            ref_epoch_s,
            arms,
        ));
    }
}

/// The rows that read the same counts as a `Value` a record holds in a slice, so the call can't see
/// its kind, and the digits of a count as text under `Auto`.
fn held_rows(want: Want, rows: &mut Vec<Row>) {
    use name::{
        EPOCH_TEXT_AUTO, HELD_FLOAT, HELD_INT, HELD_INT_AUTO, HELD_INT_MS, HELD_INT_NS,
        HELD_INT_US, HELD_MIXED,
    };
    let held = [
        (
            HELD_INT,
            EpochUnit::Seconds,
            "parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Int a record holds",
            ref_epoch_s as RefFn,
        ),
        (
            HELD_INT_MS,
            EpochUnit::Millis,
            "parse_value, TimeFormat::Epoch(EpochUnit::Millis) on a Value::Int a record holds",
            ref_epoch_ms,
        ),
        (
            HELD_INT_US,
            EpochUnit::Micros,
            "parse_value, TimeFormat::Epoch(EpochUnit::Micros) on a Value::Int a record holds",
            ref_epoch_us,
        ),
        (
            HELD_INT_NS,
            EpochUnit::Nanos,
            "parse_value, TimeFormat::Epoch(EpochUnit::Nanos) on a Value::Int a record holds",
            ref_epoch_ns,
        ),
        (
            HELD_INT_AUTO,
            EpochUnit::Auto,
            "parse_value, TimeFormat::Epoch(EpochUnit::Auto) on a Value::Int of milliseconds a record holds",
            ref_epoch_ms,
        ),
    ];
    for (name, unit, reader, reference) in held {
        if want.has(name) {
            let (texts, counts) = unit_counts(unit);
            rows.push(row(name, reader, texts, reference, held_arms(counts, unit)));
        }
    }
    let seconds = |ms: &str| ms.parse::<f64>().map_or(0.0, |ms| ms / 1000.0);
    if want.has(HELD_FLOAT) {
        let floats = leak(samples::EPOCH_MS.iter().map(|s| seconds(s)).collect());
        rows.push(row(
            HELD_FLOAT,
            "parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Float a record holds",
            derived(samples::EPOCH_MS, |_, s| format!("{}", seconds(s))),
            ref_epoch_float,
            held_float_arms(floats),
        ));
    }
    if want.has(HELD_MIXED) {
        // Whole seconds as an integer and seconds with a fraction as a float, in turn.
        let value = |k: usize, s: &str| {
            let ms = s.parse::<i64>().unwrap_or_default();
            if k.is_multiple_of(2) {
                Value::Int(ms.div_euclid(1000))
            } else {
                Value::Float(seconds(s))
            }
        };
        let values = samples::EPOCH_MS
            .iter()
            .enumerate()
            .map(|(k, s)| value(k, s))
            .collect();
        let texts = derived(samples::EPOCH_MS, |k, s| match value(k, s) {
            Value::Int(n) => format!("{n}"),
            Value::Float(f) => format!("{f}"),
            _ => String::new(),
        });
        rows.push(row(
            HELD_MIXED,
            "parse_value, TimeFormat::Epoch(EpochUnit::Seconds) on a Value::Int and a Value::Float in turn a record holds",
            texts,
            ref_epoch_float,
            held_mixed_arms(values),
        ));
    }
    if want.has(EPOCH_TEXT_AUTO) {
        let (texts, _) = unit_counts(EpochUnit::Auto);
        rows.push(row(
            EPOCH_TEXT_AUTO,
            "parse, TimeFormat::Epoch(EpochUnit::Auto) on the digits of a count of milliseconds",
            texts,
            ref_epoch_ms,
            text_auto_arms(texts),
        ));
    }
}

/// The rows whose stamps are shaped like a real one and name a day no month has, which every
/// reader refuses.
fn invalid_rows(want: Want, rows: &mut Vec<Row>) {
    use name::{INVALID_CLF, INVALID_HTTP_DATE, INVALID_ISO, INVALID_SYSLOG, INVALID_YMD_HMS};
    let absent = |k: usize| ABSENT_DAYS[k % ABSENT_DAYS.len()];
    if want.has(INVALID_ISO) {
        let iso = derived(
            &[&samples::ISO_OFFSET[..12], &samples::ISO_Z[..12]].concat(),
            |k, s| format!("2026-{}-{}{}", absent(k).0, absent(k).2, &s[10..]),
        );
        rows.push(rejecting(
            INVALID_ISO,
            "Iso(IsoProfile::GROK)",
            iso,
            iso_arms(),
        ));
    }
    if want.has(INVALID_YMD_HMS) {
        let ymd = derived(samples::YMD_HMS, |k, s| {
            format!("2026-{}-{}{}", absent(k).0, absent(k).2, &s[10..])
        });
        rows.push(rejecting(
            INVALID_YMD_HMS,
            "Java pattern",
            ymd,
            ymd_arms(None),
        ));
    }
    if want.has(INVALID_SYSLOG) {
        // Feb 29 is left out of the yearless stamps, where a leap year can supply it.
        let syslog = derived(samples::SYSLOG, |k, s| {
            let (_, month, day) = absent(k % 5 + 1);
            format!("{month} {day}{}", &s[6..])
        });
        rows.push(rejecting(
            INVALID_SYSLOG,
            "TimeFormat::Syslog, and the Java pattern",
            syslog,
            syslog_arms(),
        ));
    }
    if want.has(INVALID_CLF) {
        let clf = derived(samples::CLF, |k, s| {
            let (_, month, day) = absent(k);
            format!("{day}/{month}/2026{}", &s[11..])
        });
        rows.push(rejecting(
            INVALID_CLF,
            "TimeFormat::HttpDate",
            clf,
            clf_arms(),
        ));
    }
    if want.has(INVALID_HTTP_DATE) {
        let http_date = derived(samples::HTTP_DATE, |k, s| {
            let (_, month, day) = absent(k);
            format!("{}{day} {month} 2026{}", &s[..5], &s[16..])
        });
        rows.push(rejecting(
            INVALID_HTTP_DATE,
            "TimeFormat::Rfc2822",
            http_date,
            rfc2822_arms(true),
        ));
    }
}

/// The rows a process builds: all of them, or the one an instruction count runs.
#[derive(Clone, Copy)]
pub enum Want<'a> {
    All,
    Row(&'a str),
}

impl Want<'_> {
    fn has(self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Row(row) => row == name,
        }
    }
}

/// The zone names the `zone_named_text` stamps carry, in turn.
const TEXT_ZONES: [&str; 3] = ["Australia/Sydney", "America/New_York", "Europe/Berlin"];

/// The zone names the `zone_rotating_wide` stamps carry, in turn: more than a reader's recent
/// zones hold.
const WIDE_ZONES: [&str; 40] = [
    "Africa/Cairo",
    "Africa/Johannesburg",
    "Africa/Lagos",
    "Africa/Nairobi",
    "America/Anchorage",
    "America/Bogota",
    "America/Caracas",
    "America/Chicago",
    "America/Denver",
    "America/Halifax",
    "America/Los_Angeles",
    "America/Mexico_City",
    "America/New_York",
    "America/Phoenix",
    "America/Santiago",
    "America/Sao_Paulo",
    "America/Toronto",
    "Asia/Bangkok",
    "Asia/Dubai",
    "Asia/Hong_Kong",
    "Asia/Jakarta",
    "Asia/Karachi",
    "Asia/Kolkata",
    "Asia/Manila",
    "Asia/Seoul",
    "Asia/Shanghai",
    "Asia/Singapore",
    "Asia/Tehran",
    "Asia/Tokyo",
    "Atlantic/Reykjavik",
    "Australia/Adelaide",
    "Australia/Brisbane",
    "Australia/Perth",
    "Australia/Sydney",
    "Europe/Berlin",
    "Europe/Istanbul",
    "Europe/London",
    "Europe/Moscow",
    "Europe/Paris",
    "Pacific/Auckland",
];

/// The zones the `rfc2822_named` stamps carry in place of `GMT`: two obsolete names, `UT` and
/// two military letters, which RFC 2822 reads as UTC.
const RFC2822_ZONES: [&str; 5] = ["EST", "PDT", "UT", "Z", "A"];

/// `now` for the `Nearest` year rule: mid-year, so every month and day is nearest in 2026.
fn mid_2026() -> Timestamp {
    "2026-07-01T00:00:00Z".parse().unwrap()
}

fn ref_zone_named(text: &str, _: usize) -> Option<Timestamp> {
    let (local, zone) = text.rsplit_once(' ')?;
    TimeZone::get(zone)
        .ok()?
        .to_timestamp(civil("%Y-%m-%d %H:%M:%S", local)?)
        .ok()
}

fn ref_syslog_2026(text: &str, _: usize) -> Option<Timestamp> {
    let mut tm = strtime::parse("%b %e %H:%M:%S", text).ok()?;
    tm.set_year(Some(2026)).ok()?;
    TimeZone::UTC.to_timestamp(tm.to_datetime().ok()?).ok()
}

/// Rows for the readers' less travelled paths: a zone named in the text, the `Nearest` year
/// rule, the first of a `parse_any` list reading, and text in another format altogether.
fn path_rows(want: Want, rows: &mut Vec<Row>) {
    use name::{
        ANY_FIRST, INVALID_FORM_ISO, ISO_GROK_TAIL, RFC2822_NAMED, SYSLOG_NEAREST, ZONE_NAMED_TEXT,
        ZONE_ROTATING_WIDE,
    };
    if want.has(ISO_GROK_TAIL) {
        // A comma fraction, an offset with no colon, and a stamp with no seconds, in turn.
        let tail = derived(samples::ISO_OFFSET, |k, s| {
            let (head, offset) = s.split_at(s.len() - 6);
            let civil = &head[..19];
            match k % 3 {
                0 => format!("{civil},5{offset}"),
                1 => format!("{civil}{}", offset.replace(':', "")),
                _ => format!("{}{offset}", &civil[..16]),
            }
        });
        rows.push(row(
            ISO_GROK_TAIL,
            "Iso(IsoProfile::GROK) on a comma fraction, a `+hhmm` offset and no seconds",
            tail,
            ref_iso,
            vec![
                grippo(
                    "grippo-iso-grok",
                    TimeFormat::Iso(IsoProfile::GROK),
                    TimeDefaults::default(),
                ),
                jiff_timestamp(),
            ],
        ));
    }
    if want.has(RFC2822_NAMED) {
        let obsolete = derived(samples::HTTP_DATE, |k, s| {
            format!(
                "{} {}",
                &s[..s.len() - 4],
                RFC2822_ZONES[k % RFC2822_ZONES.len()]
            )
        });
        rows.push(row(
            RFC2822_NAMED,
            "TimeFormat::Rfc2822 on an obsolete zone name or a military letter",
            obsolete,
            ref_rfc2822,
            vec![
                grippo(
                    "grippo-rfc2822",
                    TimeFormat::Rfc2822,
                    TimeDefaults::default(),
                ),
                jiff_rfc2822(),
            ],
        ));
    }
    if want.has(ZONE_NAMED_TEXT) {
        let zoned = derived(samples::YMD_HMS, |k, s| {
            format!("{s} {}", TEXT_ZONES[k % TEXT_ZONES.len()])
        });
        rows.push(row(
            ZONE_NAMED_TEXT,
            "Java pattern `yyyy-MM-dd HH:mm:ss VV`, an IANA zone in the text",
            zoned,
            ref_zone_named,
            vec![
                grippo(
                    "grippo-java",
                    java("yyyy-MM-dd HH:mm:ss VV"),
                    TimeDefaults::default(),
                ),
                ArmDef::new(named("jiff", "strtime"), Prec::Nanos, || {
                    call(|text| {
                        let tm = strtime::parse("%Y-%m-%d %H:%M:%S %Q", text).ok()?;
                        tm.to_zoned_datetime().ok().map(|z| at(z.timestamp()))
                    })
                }),
            ],
        ));
    }
    if want.has(ZONE_ROTATING_WIDE) {
        let zoned = derived(samples::YMD_HMS, |k, s| {
            format!("{s} {}", WIDE_ZONES[k % WIDE_ZONES.len()])
        });
        rows.push(row(
            ZONE_ROTATING_WIDE,
            "Java pattern `yyyy-MM-dd HH:mm:ss VV` with 40 IANA zones in the text in turn, and a TimeReader batch reading the same zones as the record's zone",
            zoned,
            ref_zone_named,
            vec![
                grippo(
                    "grippo-java",
                    java("yyyy-MM-dd HH:mm:ss VV"),
                    TimeDefaults::default(),
                ),
                grippo_record_zone(),
                ArmDef::new(named("jiff", "strtime"), Prec::Nanos, || {
                    call(|text| {
                        let tm = strtime::parse("%Y-%m-%d %H:%M:%S %Q", text).ok()?;
                        tm.to_zoned_datetime().ok().map(|z| at(z.timestamp()))
                    })
                }),
            ],
        ));
    }
    if want.has(SYSLOG_NEAREST) {
        let nearest = TimeDefaults::default().with_now(mid_2026());
        rows.push(row(
            SYSLOG_NEAREST,
            "TimeFormat::Syslog, no TimeDefaults.year, YearRule::Nearest from a TimeDefaults.now of 2026-07-01",
            samples::SYSLOG,
            ref_syslog_2026,
            vec![grippo("grippo-syslog", TimeFormat::Syslog, nearest)],
        ));
    }
    if want.has(ANY_FIRST) {
        let first: Vec<TimeFormat> = [
            "yyyy-MM-dd HH:mm:ss",
            "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
            "dd/MMM/yyyy:HH:mm:ss Z",
        ]
        .iter()
        .map(|p| java(p))
        .collect();
        rows.push(row(
            ANY_FIRST,
            "parse_any over three Java patterns, the first reads the text",
            samples::YMD_HMS,
            ref_ymd,
            vec![ArmDef::new(
                "grippo-parse_any".to_owned(),
                Prec::Nanos,
                move || {
                    let (formats, defaults) = (first.clone(), TimeDefaults::default());
                    call(move |text| {
                        parse_any(&formats, text.as_bytes(), &defaults)
                            .ok()
                            .map(|stamp| at(stamp.timestamp))
                    })
                },
            )],
        ));
    }
    if want.has(INVALID_FORM_ISO) {
        rows.push(rejecting(
            INVALID_FORM_ISO,
            "Iso(IsoProfile::GROK) on CLF stamps",
            samples::CLF,
            iso_arms(),
        ));
    }
}

/// Every row, with its arms and, where the consumer's reader takes the text, its `hand` arm.
pub fn rows() -> Vec<Row> {
    rows_for(Want::All)
}

/// The rows `want` names. A row left out builds nothing, so it leaves nothing on the heap.
pub fn rows_for(want: Want) -> Vec<Row> {
    let mut rows = Vec::new();
    valid_rows(want, &mut rows);
    zone_rows(want, &mut rows);
    typed_rows(want, &mut rows);
    unit_rows(want, &mut rows);
    held_rows(want, &mut rows);
    invalid_rows(want, &mut rows);
    path_rows(want, &mut rows);
    for row in &mut rows {
        if let Some(arm) = hand::arm_for(row.name) {
            row.arms.push(arm);
        }
    }
    rows
}

// ---- The agreement check.

/// An arm's answer as an instant in nanoseconds, or none.
fn instant(out: Option<Out>) -> Option<i128> {
    match out? {
        Out::At(seconds, nanos) => Some(i128::from(seconds) * 1_000_000_000 + i128::from(nanos)),
        Out::Text(text) => text.parse::<Timestamp>().ok().map(Timestamp::as_nanosecond),
    }
}

/// An arm's answer folded to a number, so a counted call can't be dropped.
pub fn digest(out: Option<Out>) -> u64 {
    match out {
        Some(Out::At(seconds, nanos)) => seconds.cast_unsigned() ^ u64::from(nanos.cast_unsigned()),
        Some(Out::Text(text)) => text.len() as u64,
        None => 0,
    }
}

/// An arm that gave a different answer than the reference, and the first samples it differed on.
pub struct Disagreement {
    pub arm: String,
    pub count: usize,
    pub first: Vec<String>,
}

/// Each arm of `row` against jiff, on every sample, in the unit the arm holds. The reference
/// itself has to read every sample of a row, and none of a rejecting one.
pub fn disagreements(row: &Row) -> Vec<Disagreement> {
    let mut found: Vec<Disagreement> = Vec::new();
    let mut calls: Vec<(Call, Prec, Disagreement)> = row
        .arms
        .iter()
        .map(|arm| {
            let blank = Disagreement {
                arm: arm.name.clone(),
                count: 0,
                first: Vec::new(),
            };
            (arm.make(), arm.prec, blank)
        })
        .collect();
    let mut reference = Disagreement {
        arm: "the jiff reference".to_owned(),
        count: 0,
        first: Vec::new(),
    };
    for (i, sample) in row.samples.iter().enumerate() {
        let want = (row.reference)(sample, i).map(Timestamp::as_nanosecond);
        if want.is_some() == row.rejects {
            reference.count += 1;
            reference.first.push(format!("{sample:?} gave {want:?}"));
        }
        for (call, prec, bad) in &mut calls {
            let got = instant(call(sample, i));
            let unit = prec.unit();
            if want.map(|n| n.div_euclid(unit)) != got.map(|n| n.div_euclid(unit)) {
                bad.count += 1;
                if bad.first.len() < 2 {
                    bad.first
                        .push(format!("{sample:?} want {want:?} got {got:?}"));
                }
            }
        }
    }
    found.extend(Some(reference).filter(|d| d.count > 0));
    found.extend(
        calls
            .into_iter()
            .map(|(_, _, bad)| bad)
            .filter(|d| d.count > 0),
    );
    found
}

/// Holds every arm of `row` to the reference before anything is timed.
pub fn assert_row(row: &Row) {
    let bad: Vec<String> = disagreements(row)
        .iter()
        .map(|d| {
            format!(
                "{} disagrees on {} of {} samples, such as {:?}",
                d.arm,
                d.count,
                row.samples.len(),
                d.first
            )
        })
        .collect();
    assert!(bad.is_empty(), "row {}: {}", row.name, bad.join(" and "));
}

/// Prints each row, its reader and each arm's agreement, and returns whether every arm agreed.
pub fn report(rows: &[Row]) -> bool {
    let mut clean = true;
    for row in rows {
        println!(
            "{}\t{} samples\t{}",
            row.name,
            row.samples.len(),
            row.reader
        );
        let bad = disagreements(row);
        for arm in &row.arms {
            match bad.iter().find(|d| d.arm == arm.name) {
                Some(d) => println!("\t{}\tDISAGREES on {}\t{:?}", arm.name, d.count, d.first),
                None => println!("\t{}\tagrees", arm.name),
            }
        }
        if let Some(d) = bad.iter().find(|d| d.arm == "the jiff reference") {
            println!("\tthe jiff reference\tFAILS on {}\t{:?}", d.count, d.first);
        }
        clean &= bad.is_empty();
    }
    clean
}
