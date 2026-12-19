// Project:   grippo
// File:      crates/grippo/src/sub/field/time/mod.rs
// Purpose:   Timestamps to instants and back: grok forms, epoch, TAI64N, RFC 2822, strptime, Java
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Turn a matched timestamp into an instant, and write an instant out.
//!
//! `HTTPDATE` and `SYSLOGTIMESTAMP` are checked by their grok field scanner
//! first, so they accept exactly what the grok pattern matched. ISO 8601
//! reads what `TIMESTAMP_ISO8601` matches, comma fractions and `+1100`
//! offsets included, and RFC 3339's lowercase forms. A text with no offset
//! takes the caller's default.

#![allow(
    clippy::many_single_char_names,
    reason = "byte splitting reads h[i] at positions the way the field scanners do"
)]

use std::cell::Cell;

use crate::sub::core::Value;
use crate::sub::core::hex;
use crate::sub::core::number::{Number as CoreNumber, NumberText};
use crate::sub::tzdb::{self, Spelling};
use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use jiff::tz::{AmbiguousOffset, Offset, TimeZone};

use crate::sub::field::field::{Scan, field};
use crate::sub::field::steps::decimal;
use kernel::Kernel;

#[cfg(test)]
mod answers;
mod cache;
mod chrono_format;
mod dialect;
mod epoch;
mod error;
mod iso;
mod java;
mod kernel;
mod layout;
mod reader;
mod render;
mod strptime;
mod windows_zones;
mod zone;
pub use cache::FormatCache;
pub use chrono_format::ChronoFormat;
#[doc(hidden)]
pub use chrono_format::{Item, Name, Number, Zone};
pub use dialect::StrptimeDialect;
pub use error::{FormatError, RangeError, TimeError};
pub use iso::IsoProfile;
pub use java::JavaPattern;
pub use layout::{StrftimeFormat, StrptimeFormat};
pub use reader::{BatchContext, BatchReader, ReadOptions, RecordContext, TimeReader, ZoneFallback};
pub use render::{Fraction, RenderFormat, render, render_into, render_parts, render_parts_into};
pub use zone::{ZoneError, ZoneNames};

/// How a timestamp is written.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
// A byte tag: a match on the format is a byte load and a compare, where a niche in a pointer-sized
// field costs a `movabs` as well.
#[repr(u8)]
pub enum TimeFormat {
    /// An ISO 8601 date and time, read as the profile says.
    /// [`IsoProfile::GROK`] reads what grok's `TIMESTAMP_ISO8601` matches,
    /// [`IsoProfile::JAVA_STRICT`] what the Java reference's `ISO8601` date
    /// format reads, and [`IsoProfile::STRICT`] seconds and a `.` fraction only.
    Iso(IsoProfile),
    /// What grok's `HTTPDATE` matches: `26/Nov/2026:11:22:33 +1100`.
    HttpDate,
    /// What grok's `SYSLOGTIMESTAMP` matches. The year comes from the defaults.
    Syslog,
    /// A number since 1970-01-01 UTC, with an optional fraction, or a
    /// Windows count of 100 ns ticks, which takes none:
    /// [`EpochUnit::FileTime`] and [`EpochUnit::DotNetTicks`].
    Epoch(EpochUnit),
    /// The JSON date of .NET's `JavaScriptSerializer` and Windows PowerShell
    /// 5.1's `ConvertTo-Json`: `/Date(ms)/` or `/Date(ms+hhmm)/`, with or
    /// without a `\` before each `/`. The milliseconds since 1970-01-01 UTC
    /// may be negative and take no fraction. The offset, `+hhmm` or `-hhmm`,
    /// is the zone the writer was in, and moves no instant.
    MsJsonDate,
    /// RFC 2822, as mail and HTTP headers write it. A zone name is read through
    /// [`ZoneNames::abbreviation`]: `CET` is +01:00 and an ambiguous name such as `IST`
    /// is [`TimeError::Zone`]. A name the table lacks reads as UTC, as RFC 5322
    /// section 4.3 says of a zone whose meaning isn't known.
    Rfc2822,
    /// A strptime-style format in jiff's dialect, such as
    /// `%d/%b/%Y:%H:%M:%S %z`, from [`TimeFormat::strptime`], which
    /// translates another tool's.
    Strptime(StrptimeFormat),
    /// A Java-style date pattern, such as `yyyy-MM-dd'T'HH:mm:ss.SSSXXX`,
    /// from [`TimeFormat::strptime`] with [`StrptimeDialect::Java`].
    Java(JavaPattern),
    /// A strptime format read exactly as chrono 0.4.45 reads it, from
    /// [`TimeFormat::strptime`] with [`StrptimeDialect::Chrono`].
    Chrono(ChronoFormat),
    /// A TAI64N label, `@` and 24 hex digits, as daemontools and runit write
    /// it. The label counts from 2^62 plus the 10 seconds TAI was ahead of UTC
    /// in 1970, and later leap seconds aren't in it.
    Tai64n,
}

/// The unit of an epoch number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EpochUnit {
    /// Seconds.
    Seconds,
    /// Milliseconds.
    Millis,
    /// Microseconds.
    Micros,
    /// Nanoseconds.
    Nanos,
    /// The unit the number's size implies, sign aside: seconds up to 10^12,
    /// milliseconds up to 10^15, microseconds up to 10^18, nanoseconds above.
    /// Seconds cover 1970 to year 9999. The finer units start at 2001-09-09,
    /// and a finer count from before then reads one unit too coarse.
    ///
    /// A positive count of 18 digits is [`TimeError::UnitNeeded`]. Read as
    /// microseconds it lands in year 5138 or later, and it is the size of a
    /// Windows FILETIME or .NET tick count, which `Auto` never picks: name
    /// [`EpochUnit::FileTime`], [`EpochUnit::DotNetTicks`] or the unit.
    Auto,
    /// A Windows FILETIME: whole 100 ns ticks since 1601-01-01 UTC, as Active
    /// Directory's `lastLogonTimestamp`, `pwdLastSet` and `accountExpires` and
    /// `DateTime.ToFileTime()` write it. A sign or a fraction is
    /// [`TimeError::Shape`], and 0 and `i64::MAX`, which Windows writes for
    /// "never", are [`TimeError::Never`].
    FileTime,
    /// A .NET `DateTime.Ticks`: whole 100 ns ticks since 0001-01-01 on the
    /// clock the value was written from. A `Utc` value is UTC and a `Local`
    /// one is local time, which the count doesn't say, so [`TimeDefaults::zone`]
    /// places it and [`Stamp::offset`] is `None`. A sign or a fraction is
    /// [`TimeError::Shape`], and 0 (`DateTime.MinValue`) and `i64::MAX` are
    /// [`TimeError::Never`].
    DotNetTicks,
    /// Microseconds since 1601-01-01 UTC, as Chrome and other `WebKit` browsers write their
    /// visit and cookie times. A fraction is [`TimeError::Shape`].
    WebKit,
    /// Seconds since 2001-01-01 UTC with a fraction, as Cocoa's `NSDate` and Core Data
    /// write them.
    Cocoa,
    /// Whole seconds since 1904-01-01 UTC, as HFS+ and the classic Mac OS write them. A
    /// fraction is [`TimeError::Shape`].
    HfsPlus,
    /// Days since 1904-01-01 with the time of day as a fraction, as Excel's 1904 date
    /// system writes it. A negative serial is [`TimeError::Shape`].
    Excel1904,
    /// Days since -4713-11-24T12:00 UTC (Julian day 0) with a fraction of a day.
    JulianDay,
    /// Days since 1858-11-17 UTC with a fraction of a day: the Julian day less 2400000.5.
    ModifiedJulianDay,
    /// An OLE Automation date, which Excel's 1900 date system also writes from serial 61
    /// on: days since 1899-12-30, whose digits after the point are the time of day
    /// whatever the sign, so `-1.25` is 1899-12-29T06:00. Excel counts a 1900-02-29 that
    /// never was, so its serials below 61 read one day early.
    OleDate,
}

/// What a timestamp leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimeDefaults {
    /// The zone for a timestamp that names no offset. UTC by default.
    /// `TimeZone::fixed` gives a fixed offset. A named zone, such as
    /// `TimeZone::get("Australia/Sydney")`, follows its daylight saving rules
    /// and needs the `time-tz` feature to look the name up.
    pub zone: TimeZone,
    /// The year for a timestamp that names none, such as BSD syslog's or a
    /// strptime format with a month and no year.
    pub year: Option<i16>,
    /// When the record was read, for a timestamp with no year when `year`
    /// is `None`: `year_rule` picks the year from this.
    pub now: Option<Timestamp>,
    /// How `now` gives the year of a timestamp with none.
    pub year_rule: YearRule,
}

impl Default for TimeDefaults {
    fn default() -> Self {
        Self {
            zone: TimeZone::UTC,
            year: None,
            now: None,
            year_rule: YearRule::Nearest,
        }
    }
}

impl TimeDefaults {
    /// These defaults with `zone` for a timestamp that names no offset.
    #[must_use]
    pub fn with_zone(mut self, zone: TimeZone) -> Self {
        self.zone = zone;
        self
    }

    /// These defaults with `year` for a timestamp that names none.
    #[must_use]
    pub const fn with_year(mut self, year: i16) -> Self {
        self.year = Some(year);
        self
    }

    /// These defaults with `now` for a timestamp with no year.
    #[must_use]
    pub const fn with_now(mut self, now: Timestamp) -> Self {
        self.now = Some(now);
        self
    }

    /// These defaults with `rule` for the year of a timestamp with none.
    #[must_use]
    pub const fn with_year_rule(mut self, rule: YearRule) -> Self {
        self.year_rule = rule;
        self
    }
}

/// How a timestamp with no year takes one from [`TimeDefaults::now`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum YearRule {
    /// The year that puts the month and day nearest `now`, so a December
    /// line read in early January lands in the year before.
    #[default]
    Nearest,
    /// The year `now` is in, in the zone that places the timestamp: the one its text
    /// names, else [`TimeDefaults::zone`]. Elasticsearch takes the year in UTC, so the two
    /// differ in the hours either side of new year where the zone and UTC disagree.
    ThisYear,
}

/// An instant read from a timestamp, the offset its text named, and the offset that placed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stamp {
    /// The instant.
    pub timestamp: Timestamp,
    /// The offset the text gave: a numeric offset or `Z`, a zone name's
    /// offset at that instant, or UTC for an epoch count or a TAI64N label.
    /// `None` when the text named none and [`TimeDefaults::zone`] placed it.
    pub offset: Option<Offset>,
    /// The offset in force at the instant, whichever zone placed it: the text's, or
    /// [`TimeDefaults::zone`]'s at that instant. [`render`] in `TimeZone::fixed` of it writes
    /// the local time the stamp was read as.
    pub effective: Offset,
    /// Where the zone that placed the instant came from.
    pub from: ZoneFrom,
    /// How a local time in a daylight saving gap or fold resolved.
    pub resolution: Resolution,
}

/// Where the zone that placed a [`Stamp`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ZoneFrom {
    /// The text named an offset or a zone.
    Text,
    /// The format fixes it: an epoch count, a TAI64N label and a FILETIME are UTC.
    Format,
    /// The record's own zone, [`RecordContext::zone`].
    Record,
    /// The batch's zone, [`BatchContext::zone`].
    Batch,
    /// The reader's zone: [`ReadOptions::zone`], or [`TimeDefaults::zone`] for the stateless
    /// [`parse`].
    Reader,
    /// [`ReadOptions::fallback`], where no scope named a zone.
    Fallback,
}

/// How a local time read in a zone with daylight saving resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Resolution {
    /// One instant has that local time, as in a fixed zone and almost always elsewhere.
    Unique,
    /// The clock showed that time twice, as it goes back. The instant is the earlier one.
    Fold,
    /// The clock skipped that time, as it goes forward. The instant is as if the clock hadn't.
    Gap,
}

impl std::fmt::Display for Resolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unique => "unique",
            Self::Fold => "fold",
            Self::Gap => "gap",
        })
    }
}

/// The three fields every constructor fills beside the instant, in one place.
impl Stamp {
    /// An offset the text gave.
    const fn zoned(timestamp: Timestamp, offset: Offset) -> Self {
        Self {
            timestamp,
            offset: Some(offset),
            effective: offset,
            from: ZoneFrom::Text,
            resolution: Resolution::Unique,
        }
    }

    /// A count whose zone is UTC by definition.
    const fn counted(timestamp: Timestamp) -> Self {
        Self {
            timestamp,
            offset: Some(Offset::UTC),
            effective: Offset::UTC,
            from: ZoneFrom::Format,
            resolution: Resolution::Unique,
        }
    }

    /// A local time [`TimeDefaults::zone`] placed, at `effective`.
    const fn zone_less(timestamp: Timestamp, effective: Offset) -> Self {
        Self {
            timestamp,
            offset: None,
            effective,
            from: ZoneFrom::Reader,
            resolution: Resolution::Unique,
        }
    }

    /// The zone to write the stamp in its text's own offset: that offset as
    /// a fixed zone, or `zone` for a text that named none. [`render`] in it
    /// writes `2026-11-30T10:00:00+10:00` back as it came. [`Stamp::effective`]
    /// is the offset whichever zone placed the stamp.
    #[must_use]
    pub fn zone_or(&self, zone: &TimeZone) -> TimeZone {
        self.offset.map_or_else(|| zone.clone(), TimeZone::fixed)
    }
}

/// Convert `input`, written in `format`, to an instant and the offset the
/// text named, or `None` where the defaults' zone placed it.
///
/// # Errors
///
/// [`TimeError::Shape`] when the text isn't in the format, or
/// [`TimeError::Syntax`] when jiff can't read it, [`TimeError::NoYear`] for
/// a timestamp with no year and none in the defaults, and
/// [`TimeError::Range`] when the parts don't make a real instant.
#[allow(
    clippy::inline_always,
    reason = "the entry is a test of the format and a jump to its reader, and a call that stays costs more"
)]
#[inline(always)]
pub fn parse(
    format: &TimeFormat,
    input: &[u8],
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    match format {
        // ISO and a count are the common formats, so `parse` reads them and the rest is a jump
        // from there.
        TimeFormat::Iso(profile) => iso::parse(input, defaults, *profile),
        TimeFormat::Epoch(
            unit @ (EpochUnit::Seconds
            | EpochUnit::Millis
            | EpochUnit::Micros
            | EpochUnit::Nanos
            | EpochUnit::Auto),
        ) => read_epoch(input, *unit, defaults),
        _ => parse_other(format, input, defaults),
    }
}

/// [`parse`] as a call for a caller that reads text as one step of something longer: ISO and then
/// a jump, with no frame of its own.
#[inline(never)]
fn parse_at(
    format: &TimeFormat,
    input: &[u8],
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    match format {
        TimeFormat::Iso(profile) => iso::parse(input, defaults, *profile),
        _ => parse_other(format, input, defaults),
    }
}

// Each format's reader is a function of its own or a call to a kernel, so this is a jump to
// one of them and the registers a reader saves are saved by that reader.
#[inline(never)]
fn parse_other(
    format: &TimeFormat,
    input: &[u8],
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    match format {
        TimeFormat::Iso(_) => unreachable!("invariant: parse reads ISO itself"),
        TimeFormat::HttpDate => Kernel::Clf26.read(format, input, defaults),
        TimeFormat::Syslog => Kernel::Syslog15.read(format, input, defaults),
        TimeFormat::Epoch(EpochUnit::FileTime) => read_filetime(input),
        TimeFormat::Epoch(EpochUnit::DotNetTicks) => dotnet_ticks(input, defaults),
        TimeFormat::Epoch(
            unit @ (EpochUnit::Seconds
            | EpochUnit::Millis
            | EpochUnit::Micros
            | EpochUnit::Nanos
            | EpochUnit::Auto),
        ) => read_epoch(input, *unit, defaults),
        TimeFormat::Epoch(unit) => read_linear(input, *unit),
        TimeFormat::MsJsonDate => ms_json_date(input),
        TimeFormat::Tai64n => read_tai64n(input),
        TimeFormat::Java(pattern) => pattern.kernel().map_or_else(
            || pattern.general(input, defaults),
            |kernel| kernel.read(format, input, defaults),
        ),
        TimeFormat::Chrono(format) => format.parse(input, defaults),
        TimeFormat::Rfc2822 => Kernel::Rfc2822Fixed.read(format, input, defaults),
        TimeFormat::Strptime(fmt) => fmt.kernel().map_or_else(
            || strptime::general(fmt, input, defaults),
            |kernel| kernel.read(format, input, defaults),
        ),
    }
}

/// The general reader of a format that has a kernel, for a text the kernel leaves.
#[cold]
#[inline(never)]
fn general(format: &TimeFormat, input: &[u8], defaults: &TimeDefaults) -> Result<Stamp, TimeError> {
    #[cfg(test)]
    kernel::probe::miss();
    match format {
        TimeFormat::HttpDate => httpdate(input, defaults),
        TimeFormat::Syslog => syslog(input, defaults),
        TimeFormat::Rfc2822 => rfc2822(input),
        TimeFormat::Strptime(fmt) => strptime::general(fmt, input, defaults),
        TimeFormat::Java(pattern) => pattern.general(input, defaults),
        _ => unreachable!("invariant: a kernel misses to the general reader of its own format"),
    }
}

#[inline(never)]
fn read_filetime(input: &[u8]) -> Result<Stamp, TimeError> {
    Ok(Stamp::counted(filetime(input)?))
}

#[inline(never)]
fn read_epoch(input: &[u8], unit: EpochUnit, defaults: &TimeDefaults) -> Result<Stamp, TimeError> {
    let Some(head) = kernel::head_lanes(input) else {
        return epoch_general(input, unit, defaults);
    };
    if let Some(at) = kernel::count_text(head, input, unit) {
        return Ok(Stamp::counted(at));
    }
    epoch_fraction(head, input, unit, defaults)
}

/// [`read_epoch`] for a count of 8 digits or more that isn't 8 to 16 digits to the end: a fraction,
/// which the fraction kernel reads from the head word [`read_epoch`] has checked, and every other
/// text, which [`epoch_general`] reads.
#[inline(never)]
fn epoch_fraction(
    head: u64,
    input: &[u8],
    unit: EpochUnit,
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    if let Some(at) = kernel::count_fraction(head, input, unit) {
        return Ok(Stamp::counted(at));
    }
    epoch_general(input, unit, defaults)
}

/// [`read_epoch`] for the text the count kernel leaves: a fraction of a shape the fraction kernel
/// leaves, a `+`, an exponent, a count of other lengths and every error. It is a call of its own so
/// the kernel's path keeps no registers for it.
#[inline(never)]
fn epoch_general(
    input: &[u8],
    unit: EpochUnit,
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    if let Some(at) = kernel::count_text_fraction(input, unit) {
        return Ok(Stamp::counted(at));
    }
    match epoch(input, unit) {
        Ok(at) => Ok(Stamp::counted(at)),
        Err(err @ TimeError::Shape(_)) => {
            epoch_text(&TimeFormat::Epoch(unit), input, defaults, err)
        }
        Err(err) => Err(err),
    }
}

#[inline(never)]
fn read_linear(input: &[u8], unit: EpochUnit) -> Result<Stamp, TimeError> {
    Ok(Stamp::counted(epoch::linear(input, unit)?))
}

#[inline(never)]
fn read_tai64n(input: &[u8]) -> Result<Stamp, TimeError> {
    Ok(Stamp::counted(tai64n(input)?))
}

/// Convert `value` in `format`, as [`parse`] converts text.
///
/// A [`Value::Str`] is read as its text, and a number as the digits it
/// prints: `1700000000` under [`EpochUnit::Seconds`] is the instant that text
/// is, and under a pattern that wants a date it is [`TimeError::Shape`].
///
/// # Errors
///
/// As [`parse`], and [`TimeError::Shape`] for a bool, a null, a list or a map,
/// and for a float too long to print in 32 bytes.
#[inline]
pub fn parse_value(
    format: &TimeFormat,
    value: &Value<'_>,
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    read_value(format, value, defaults, |text| {
        parse_at(format, text, defaults)
    })
}

/// [`parse_value`], where `read` reads the text a value is read as. An integer is tested for first,
/// and a number under an epoch format is read here by a test and jiff's constructor where its unit
/// is one of three (seconds, milliseconds or microseconds for a count, seconds or milliseconds for
/// a float). Every other number leaves by a call that takes the number itself, so a caller that
/// built the value for this call keeps none of it in memory.
#[allow(
    clippy::inline_always,
    reason = "a count is a test and a constructor, and a call that stays costs more than both"
)]
#[inline(always)]
fn read_value(
    format: &TimeFormat,
    value: &Value<'_>,
    defaults: &TimeDefaults,
    read: impl FnOnce(&[u8]) -> Result<Stamp, TimeError>,
) -> Result<Stamp, TimeError> {
    if let Value::Int(n) = *value {
        if let TimeFormat::Epoch(unit) = format {
            if let Some(at) = kernel::whole_int(*unit, n) {
                return Ok(Stamp::counted(at));
            }
            return int_slow(*unit, n, defaults);
        }
        return int_general(format, n, defaults, read);
    }
    // Without the hint the kinds become one jump table, which costs an integer eight instructions.
    std::hint::cold_path();
    match *value {
        Value::UInt(n) => {
            if let TimeFormat::Epoch(unit) = format {
                if let Some(at) = kernel::whole_uint(*unit, n) {
                    return Ok(Stamp::counted(at));
                }
                return uint_slow(*unit, n, defaults);
            }
            uint_general(format, n, defaults, read)
        }
        Value::Float(f) => {
            if let TimeFormat::Epoch(unit) = format
                && let Some(at) = kernel::whole_float(*unit, f)
            {
                return Ok(Stamp::counted(at));
            }
            float_miss(format, f, defaults, read)
        }
        Value::Str(ref text) => {
            if let TimeFormat::Epoch(unit) = format
                && let Some(at) = gate_text(*unit, text.as_bytes())
            {
                return Ok(Stamp::counted(at));
            }
            value_general(format, value, defaults, read)
        }
        _ => value_general(format, value, defaults, read),
    }
}

/// [`read_value`] of a float its kernel leaves, under any format: one call site where two would
/// each set up their own arguments.
#[inline(never)]
fn float_miss(
    format: &TimeFormat,
    f: f64,
    defaults: &TimeDefaults,
    read: impl FnOnce(&[u8]) -> Result<Stamp, TimeError>,
) -> Result<Stamp, TimeError> {
    if matches!(format, TimeFormat::Epoch(_)) {
        return float_slow(format, f, defaults);
    }
    float_general(format, f, defaults, read)
}

/// [`value_general`] of an integer under a format that isn't a count.
#[inline(never)]
fn int_general(
    format: &TimeFormat,
    n: i64,
    defaults: &TimeDefaults,
    read: impl FnOnce(&[u8]) -> Result<Stamp, TimeError>,
) -> Result<Stamp, TimeError> {
    value_general(format, &Value::Int(n), defaults, read)
}

/// [`int_general`] for an unsigned integer.
#[inline(never)]
fn uint_general(
    format: &TimeFormat,
    n: u64,
    defaults: &TimeDefaults,
    read: impl FnOnce(&[u8]) -> Result<Stamp, TimeError>,
) -> Result<Stamp, TimeError> {
    value_general(format, &Value::UInt(n), defaults, read)
}

/// [`int_general`] for a float.
#[inline(never)]
fn float_general(
    format: &TimeFormat,
    f: f64,
    defaults: &TimeDefaults,
    read: impl FnOnce(&[u8]) -> Result<Stamp, TimeError>,
) -> Result<Stamp, TimeError> {
    value_general(format, &Value::Float(f), defaults, read)
}

/// The instant of the digits `input` of a count under `unit`: the number they spell, read by a call
/// that returns in two registers, then the test and constructor of a number of that unit. A unit
/// the typed count has no arm for is left, with no digits read, to the reader of its text.
#[allow(
    clippy::inline_always,
    reason = "a call and the test of a typed count, and a call that stays costs more than both"
)]
#[inline(always)]
fn gate_text(unit: EpochUnit, input: &[u8]) -> Option<Timestamp> {
    match unit {
        EpochUnit::Seconds => kernel::whole_uint(EpochUnit::Seconds, count_of(input)?),
        EpochUnit::Millis => {
            std::hint::cold_path();
            kernel::whole_uint(EpochUnit::Millis, count_of(input)?)
        }
        EpochUnit::Micros => {
            std::hint::cold_path();
            kernel::whole_uint(EpochUnit::Micros, count_of(input)?)
        }
        _ => {
            std::hint::cold_path();
            None
        }
    }
}

/// The number `input` spells where it is 8 to 16 digits. A call of its own that returns in two
/// registers, so every reader of text shares one copy of the digit kernel.
#[inline(never)]
pub(super) fn count_of(input: &[u8]) -> Option<u64> {
    kernel::digits_8_16(kernel::head_lanes(input)?, input)
}

/// The count kernel's answer for a number under an epoch unit, or [`value_general`]'s where it
/// leaves the number. The three readers below are calls of their own so each is a jump from
/// [`read_value`] and none pays for the registers another saves.
#[allow(
    clippy::inline_always,
    reason = "a call that stays costs more than the test it wraps, and each caller is a jump"
)]
#[inline(always)]
fn counted_or_general(
    at: Option<Timestamp>,
    format: &TimeFormat,
    value: &Value<'_>,
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    let Some(at) = at else {
        return value_text(format, value, defaults);
    };
    Ok(Stamp::counted(at))
}

/// [`value_general`] reading the text with [`parse`]. Three arguments and a result slot, so the
/// readers above leave to it by a jump and hold no frame.
#[inline(never)]
fn value_text(
    format: &TimeFormat,
    value: &Value<'_>,
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    value_general(format, value, defaults, |text| {
        parse_at(format, text, defaults)
    })
}

/// The unit of an epoch format, for a reader [`read_value`] reaches under one alone.
fn unit_of(format: &TimeFormat) -> EpochUnit {
    let TimeFormat::Epoch(unit) = format else {
        unreachable!("invariant: read_value leaves a number here under an epoch format alone");
    };
    *unit
}

// Each takes the number itself, so a caller whose inline test settles the number keeps no value in
// memory for a call it doesn't make.
#[inline(never)]
fn int_slow(unit: EpochUnit, n: i64, defaults: &TimeDefaults) -> Result<Stamp, TimeError> {
    kernel::count_int(unit, n).map_or_else(
        || epoch_count(n < 0, n.unsigned_abs(), unit, defaults),
        |at| Ok(Stamp::counted(at)),
    )
}

#[inline(never)]
fn uint_slow(unit: EpochUnit, n: u64, defaults: &TimeDefaults) -> Result<Stamp, TimeError> {
    kernel::count_uint(unit, n).map_or_else(
        || epoch_count(false, n, unit, defaults),
        |at| Ok(Stamp::counted(at)),
    )
}

#[inline(never)]
fn float_slow(format: &TimeFormat, f: f64, defaults: &TimeDefaults) -> Result<Stamp, TimeError> {
    let at = kernel::count_float(unit_of(format), f);
    counted_or_general(at, format, &Value::Float(f), defaults)
}

/// [`read_value`] where the count kernel leaves the value to this: any other format, a Windows
/// unit, a float that isn't a short decimal, a string, and every error.
#[inline(never)]
fn value_general(
    format: &TimeFormat,
    value: &Value<'_>,
    defaults: &TimeDefaults,
    read: impl FnOnce(&[u8]) -> Result<Stamp, TimeError>,
) -> Result<Stamp, TimeError> {
    use std::io::Write as _;

    match (format, value) {
        (TimeFormat::Epoch(unit), Value::Int(n)) => {
            return epoch_count(*n < 0, n.unsigned_abs(), *unit, defaults);
        }
        (TimeFormat::Epoch(unit), Value::UInt(n)) => {
            return epoch_count(false, *n, *unit, defaults);
        }
        (_, Value::Str(text)) => return read(text.as_bytes()),
        _ => {}
    }
    let mut whole = NumberText::new();
    let mut float = [0_u8; 32];
    let digits: &[u8] = match value {
        Value::Int(n) => whole.write(CoreNumber::Int(*n)),
        Value::UInt(n) => whole.write(CoreNumber::UInt(*n)),
        Value::Float(n) => {
            let mut cursor = std::io::Cursor::new(&mut float[..]);
            let printed = write!(cursor, "{n}");
            let end = usize::try_from(cursor.position()).unwrap_or(0);
            printed.map_err(|_| TimeError::Shape("a number that prints in 32 bytes"))?;
            &float[..end]
        }
        _ => return Err(TimeError::Shape("a string or a number")),
    };
    read(digits)
}

/// Convert `input` with the first of `formats` that reads it, as a list of
/// accepted forms is tried in order.
///
/// # Errors
///
/// The error of the first format whose text fit and a zone, daylight saving or year rule
/// then rejected it: [`TimeError::Zone`], [`TimeError::Dst`] or [`TimeError::NoYear`].
/// Otherwise the last format's error when none reads it, and [`TimeError::Shape`] for an
/// empty list. A format the text doesn't fit, or whose field is out of range, passes to the
/// next.
#[inline]
pub fn parse_any(
    formats: &[TimeFormat],
    input: &[u8],
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    first_reading(formats, |format| parse_at(format, input, defaults))
}

/// The stamp of the first of `formats` that `read` reads, stopping at a context error. The last
/// format's error is the answer where none reads.
#[inline]
fn first_reading(
    formats: &[TimeFormat],
    mut read: impl FnMut(&TimeFormat) -> Result<Stamp, TimeError>,
) -> Result<Stamp, TimeError> {
    let Some((last, earlier)) = formats.split_last() else {
        return Err(TimeError::Shape("in any listed format"));
    };
    for format in earlier {
        match read(format) {
            Ok(stamp) => return Ok(stamp),
            Err(e) if e.is_context() => return Err(e),
            Err(_) => {}
        }
    }
    read(last)
}

/// RFC 2822, with a zone name jiff reads as UTC read through [`ZoneNames::abbreviation`]
/// instead. RFC 5322 section 4.3 reads an alphabetic zone as -0000, which is UTC, unless
/// something outside the text says what it means, and the table is that. A name it lacks
/// stays UTC.
fn rfc2822(input: &[u8]) -> Result<Stamp, TimeError> {
    rfc2822_with(input, None)
}

/// [`rfc2822`], where `names` reads the zone names: the bundled database's where none. An alias
/// wins over the offset jiff gives a name, `EST` and `GMT` included.
#[inline]
fn rfc2822_with(input: &[u8], names: Option<&ZoneNames>) -> Result<Stamp, TimeError> {
    static PARSER: jiff::fmt::rfc2822::DateTimeParser = jiff::fmt::rfc2822::DateTimeParser::new();
    let parsed = PARSER.parse_zoned_datetime(input);
    if !input.is_ascii() && std::str::from_utf8(input).is_err() {
        return Err(TimeError::Shape("an RFC 2822 timestamp"));
    }
    let zoned = parsed.map_err(TimeError::read)?;
    if let Some(names) = names.filter(|names| names.has_aliases())
        && let Some(zone) = rfc2822_alias(input, names)
    {
        return in_zone(zoned.datetime(), &zone);
    }
    if zoned.offset() == Offset::UTC && zone::may_end_in_zone_name(input) {
        return rfc2822_named(
            &zoned,
            input,
            names.unwrap_or_else(|| zone::default_names()),
        );
    }
    Ok(Stamp::zoned(zoned.timestamp(), zoned.offset()))
}

/// The zone an alias in `names` gives the word that closes the RFC 2822 stamp `input`.
#[inline(never)]
fn rfc2822_alias(input: &[u8], names: &ZoneNames) -> Option<TimeZone> {
    let word = zone::rfc2822_zone_word(std::str::from_utf8(input).ok()?)?;
    names.alias_of(word.as_bytes())
}

/// `zoned`, which jiff read as UTC from the text `input`, in the zone `input` names, if it names one.
#[inline(never)]
fn rfc2822_named(
    zoned: &jiff::ZonedDateTime,
    input: &[u8],
    names: &ZoneNames,
) -> Result<Stamp, TimeError> {
    let s = std::str::from_utf8(input).map_err(|_| TimeError::Shape("an RFC 2822 timestamp"))?;
    let Some(name) = zone::rfc2822_zone_name(s) else {
        return Ok(Stamp::zoned(zoned.timestamp(), Offset::UTC));
    };
    match names.abbreviation(name.as_bytes()) {
        Ok(zone) => in_zone(zoned.datetime(), &zone),
        Err(ZoneError::Unknown | ZoneError::NoSystemZone) => {
            Ok(Stamp::zoned(zoned.timestamp(), Offset::UTC))
        }
        Err(error) => Err(TimeError::Zone(error)),
    }
}

/// `input` is the whole of what the grok field `name` matches.
fn whole(name: &'static str, label: &'static str, input: &[u8]) -> Result<(), TimeError> {
    match field(name).map(|f| (f.scan)(input, 0)) {
        Some(Scan::Match(end)) if end == input.len() => Ok(()),
        _ => Err(TimeError::Shape(label)),
    }
}

/// ASCII digits as a number. The caller has checked they are digits.
fn num(digits: &[u8]) -> i64 {
    decimal(digits)
}

fn run(h: &[u8], i: usize) -> usize {
    h.get(i..)
        .map_or(0, |r| r.iter().take_while(|b| b.is_ascii_digit()).count())
}

/// Up to nine fraction digits as nanoseconds. The caller has checked they are digits.
#[allow(
    clippy::inline_always,
    reason = "the kernels call it per stamp, and a call that stays costs more than its few instructions"
)]
#[inline(always)]
fn nanos(digits: &[u8]) -> i32 {
    let kept = &digits[..digits.len().min(9)];
    let value = kept
        .iter()
        .fold(0_u64, |v, &b| v * 10 + u64::from(b - b'0'));
    let scaled = value * POW10[9 - kept.len()];
    i32::try_from(scaled).unwrap_or(0)
}

fn narrow<T: TryFrom<i64>>(n: i64) -> Result<T, TimeError> {
    T::try_from(n).map_err(|_| TimeError::Range(RangeError::Field))
}

/// `H:MM[:SS[.f]]` from `i`, as matched: hour, minute, second, nanos, end.
fn hms(h: &[u8], i: usize, seps: &[u8]) -> (i64, i64, i64, i32, usize) {
    let hd = run(h, i).min(2);
    let hour = num(&h[i..i + hd]);
    let m = i + hd + 1;
    let minute = num(&h[m..m + 2]);
    let mut e = m + 2;
    let mut second = 0;
    let mut frac = 0;
    if h.get(e) == Some(&b':') && run(h, e + 1) >= 2 {
        second = num(&h[e + 1..e + 3]);
        e += 3;
        if h.get(e).is_some_and(|b| seps.contains(b)) && run(h, e + 1) > 0 {
            let n = run(h, e + 1);
            frac = nanos(&h[e + 1..e + 1 + n]);
            e += 1 + n;
        }
    }
    (hour, minute, second, frac, e)
}

/// The civil time of a reading. A leap second, 60, reads as 59, as strtime
/// and the Java patterns read it, so a record keeps its place in the stream.
fn civil(y: i64, mo: i64, d: i64, hms: (i64, i64, i64, i32)) -> Result<DateTime, TimeError> {
    let (h, mi, s, ns) = hms;
    let s = if s == 60 { 59 } else { s };
    let usual = (1..=12).contains(&mo)
        & (1..=28).contains(&d)
        & (0..24).contains(&h)
        & (0..60).contains(&mi)
        & (0..60).contains(&s);
    if !usual {
        check_fields(y, mo, d, (h, mi, s))?;
    }
    DateTime::new(
        narrow(y)?,
        narrow(mo)?,
        narrow(d)?,
        narrow(h)?,
        narrow(mi)?,
        narrow(s)?,
        ns,
    )
    .map_err(TimeError::read)
}

/// [`check_date`], then the hour, minute and second.
#[cold]
fn check_fields(y: i64, mo: i64, d: i64, hms: (i64, i64, i64)) -> Result<(), TimeError> {
    let (h, mi, s) = hms;
    check_date(y, mo, d)?;
    check_time(h, mi, s)
}

/// A month and day that `y` has. A year jiff can't hold is left to jiff.
#[inline]
fn check_date(y: i64, mo: i64, d: i64) -> Result<(), TimeError> {
    if date_fits(y, mo, d) {
        return Ok(());
    }
    date_range(mo)
}

/// An hour, minute and second a clock has.
#[inline]
fn check_time(h: i64, mi: i64, s: i64) -> Result<(), TimeError> {
    if time_fits(h, mi, s) {
        return Ok(());
    }
    time_range(h, mi)
}

/// Whether year `y` has month `mo` and day `d`.
#[allow(
    clippy::inline_always,
    reason = "a few compares, and a call that stays costs more than they do"
)]
#[inline(always)]
fn date_fits(y: i64, mo: i64, d: i64) -> bool {
    // A day up to 28 is in every month, so the usual date skips the month's length.
    (1..=12).contains(&mo) && d >= 1 && (d <= 28 || d <= last_day(y, mo))
}

/// Whether a clock has hour `h`, minute `mi` and second `s`.
#[allow(
    clippy::inline_always,
    reason = "a few compares, and a call that stays costs more than they do"
)]
#[inline(always)]
fn time_fits(h: i64, mi: i64, s: i64) -> bool {
    (0..24).contains(&h) & (0..60).contains(&mi) & (0..60).contains(&s)
}

/// The last day of month `mo` (1..=12) in year `y`.
#[inline]
const fn last_day(y: i64, mo: i64) -> i64 {
    match mo {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

// Out of line and only ever returned, so the inlined caller keeps no value live across it, and
// generic so a reader of any result returns it as its own.
#[cold]
#[inline(never)]
fn date_range<T>(mo: i64) -> Result<T, TimeError> {
    if (1..=12).contains(&mo) {
        Err(TimeError::Range(RangeError::Day))
    } else {
        Err(TimeError::Range(RangeError::Month))
    }
}

/// [`date_range`] for a clock: the hour if it is out, else the minute, else the second.
#[cold]
#[inline(never)]
fn time_range<T>(h: i64, mi: i64) -> Result<T, TimeError> {
    if !(0..24).contains(&h) {
        Err(TimeError::Range(RangeError::Hour))
    } else if !(0..60).contains(&mi) {
        Err(TimeError::Range(RangeError::Minute))
    } else {
        Err(TimeError::Range(RangeError::Second))
    }
}

/// What the text said about its zone. A reader never resolves a zone.
#[derive(Debug, Clone, Copy)]
enum ZoneRead<'i> {
    Fixed(Offset),
    Named(&'i str),
}

/// The zone a stamp's text placed it in, a name looked up once by its dialect.
#[derive(Debug, Clone, Copy)]
enum TextZone<'z> {
    Fixed(Offset),
    Named(&'z TimeZone),
}

/// The zone `name` spells as `spelling` allows, where an unknown one stops a list of formats.
#[inline]
fn resolve_named(name: &str, spelling: Spelling) -> Result<TimeZone, TimeError> {
    tzdb::named_zone(name, spelling).map_err(|_| TimeError::Zone(ZoneError::Unknown))
}

/// How a local time in a daylight saving gap or fold picks its instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DstRule {
    /// The earlier instant in a fold, and the clock run on past a gap, as java.time resolves.
    #[default]
    Compatible,
    /// The earlier instant of the two a fold or gap allows.
    Earlier,
    /// The later instant of the two a fold or gap allows.
    Later,
    /// A gap or fold is [`TimeError::Dst`].
    Reject,
}

impl DstRule {
    /// The rule of the read in progress on this thread.
    fn scoped() -> Self {
        scope().rule
    }
}

/// What a [`TimeReader`] sets for one read, beside the defaults every reader takes: the rule
/// for a gap or fold and the date a time with no date takes. Held for the duration of the
/// read, so readers need no parameter for what only a gap, a fold or a time of day alone
/// reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Scope {
    rule: DstRule,
    date: Option<Date>,
}

impl Scope {
    const DEFAULT: Self = Self {
        rule: DstRule::Compatible,
        date: None,
    };
}

thread_local! {
    static SCOPE: Cell<Scope> = const { Cell::new(Scope::DEFAULT) };
}

fn scope() -> Scope {
    SCOPE.get()
}

/// The scope of one read, put back as it was when this drops.
struct ScopeGuard(Option<Scope>);

impl ScopeGuard {
    /// The default scope is what a thread starts in, so it costs nothing to leave in place.
    fn enter(scope: Scope) -> Self {
        Self((scope != Scope::DEFAULT).then(|| SCOPE.replace(scope)))
    }
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        if let Some(previous) = self.0 {
            SCOPE.set(previous);
        }
    }
}

/// `dt` in the zone the text named, else in `d`'s zone. A named zone's
/// [`Stamp::offset`] is its offset at the resolved instant.
#[allow(
    clippy::inline_always,
    reason = "with #[inline] alone an ISO read took 12 more instructions"
)]
#[inline(always)]
fn place(dt: DateTime, zone: Option<TextZone<'_>>, d: &TimeDefaults) -> Result<Stamp, TimeError> {
    place_with(dt, zone, d, None)
}

/// [`place`], where `rule` picks the instant of a local time in a gap or fold, and `None`
/// takes the scope's.
#[allow(
    clippy::inline_always,
    reason = "with #[inline] alone an ISO read took 12 more instructions"
)]
#[inline(always)]
fn place_with(
    dt: DateTime,
    zone: Option<TextZone<'_>>,
    d: &TimeDefaults,
    rule: Option<DstRule>,
) -> Result<Stamp, TimeError> {
    Ok(match zone {
        Some(TextZone::Fixed(off)) => {
            Stamp::zoned(off.to_timestamp(dt).map_err(TimeError::instant)?, off)
        }
        Some(TextZone::Named(tz)) => in_named(dt, tz, rule)?,
        None => match d.zone.to_ambiguous_timestamp(dt).offset() {
            AmbiguousOffset::Unambiguous { offset } => {
                Stamp::zone_less(offset.to_timestamp(dt).map_err(TimeError::instant)?, offset)
            }
            ambiguous => in_default_zone(dt, ambiguous, rule)?,
        },
    })
}

/// `dt` in the zone the text named. Kept apart so [`place`] stays small enough to inline.
#[inline(never)]
fn in_named(dt: DateTime, tz: &TimeZone, rule: Option<DstRule>) -> Result<Stamp, TimeError> {
    in_zone_with(dt, tz, rule.unwrap_or_else(DstRule::scoped))
}

/// `dt` in `d`'s zone, where it falls in a gap or fold of the zone's clock.
#[cold]
fn in_default_zone(
    dt: DateTime,
    ambiguous: AmbiguousOffset,
    rule: Option<DstRule>,
) -> Result<Stamp, TimeError> {
    let (timestamp, effective, resolution) =
        resolve(dt, ambiguous, rule.unwrap_or_else(DstRule::scoped))?;
    Ok(Stamp {
        resolution,
        ..Stamp::zone_less(timestamp, effective)
    })
}

/// `dt` in `tz`, with the offset `tz` has at that instant.
fn in_zone(dt: DateTime, tz: &TimeZone) -> Result<Stamp, TimeError> {
    in_zone_with(dt, tz, DstRule::scoped())
}

fn in_zone_with(dt: DateTime, tz: &TimeZone, rule: DstRule) -> Result<Stamp, TimeError> {
    let offset = tz.to_ambiguous_timestamp(dt).offset();
    if let AmbiguousOffset::Unambiguous { offset } = offset {
        let timestamp = offset.to_timestamp(dt).map_err(TimeError::instant)?;
        return Ok(Stamp::zoned(timestamp, offset));
    }
    let (timestamp, effective, resolution) = resolve(dt, offset, rule)?;
    Ok(Stamp {
        resolution,
        ..Stamp::zoned(timestamp, effective)
    })
}

/// The instant `dt` is in a zone whose offset there is `offset`, the offset the instant has,
/// and how a gap or fold resolved. A local time with one offset never reaches it.
#[cold]
fn resolve(
    dt: DateTime,
    offset: AmbiguousOffset,
    rule: DstRule,
) -> Result<(Timestamp, Offset, Resolution), TimeError> {
    let (applied, effective, resolution) = match offset {
        AmbiguousOffset::Unambiguous { offset } => (offset, offset, Resolution::Unique),
        AmbiguousOffset::Gap { before, after } => match rule {
            // The clock skipped `dt`, so the offset applied isn't the one the instant has.
            DstRule::Compatible | DstRule::Later => (before, after, Resolution::Gap),
            DstRule::Earlier => (after, before, Resolution::Gap),
            DstRule::Reject => return Err(TimeError::Dst(Resolution::Gap)),
        },
        AmbiguousOffset::Fold { before, after } => match rule {
            DstRule::Compatible | DstRule::Earlier => (before, before, Resolution::Fold),
            DstRule::Later => (after, after, Resolution::Fold),
            DstRule::Reject => return Err(TimeError::Dst(Resolution::Fold)),
        },
    };
    let timestamp = applied.to_timestamp(dt).map_err(TimeError::instant)?;
    Ok((timestamp, effective, resolution))
}

/// `+HH` or `-HH`, then `MM` or `:MM` where `minutes` holds the byte they start at, as
/// an offset up to 23:59.
fn offset(h: &[u8], i: usize, minutes: Option<usize>) -> Result<Offset, TimeError> {
    let neg = h[i] == b'-';
    let hh = num(&h[i + 1..i + 3]);
    let mm = minutes.map_or(0, |at| num(&h[at..at + 2]));
    if hh > 23 || mm > 59 {
        return Err(TimeError::Shape("an offset up to 23:59"));
    }
    let secs = narrow::<i32>((hh * 60 + mm) * 60)?;
    Offset::from_seconds(if neg { -secs } else { secs }).map_err(TimeError::offset)
}

/// `n` ASCII digits at `i`.
fn digits_at(h: &[u8], i: usize, n: usize) -> bool {
    h.get(i..i + n)
        .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
}

/// January = 1, from a name `MONTH` matched.
fn month_num(h: &[u8]) -> Option<i64> {
    let head = h.get(..3)?;
    crate::sub::field::field::MONTHS
        .iter()
        .position(|name| crate::sub::field::field::abbreviation(name).as_bytes() == head)
        .and_then(|p| i64::try_from(p + 1).ok())
}

fn httpdate(h: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
    whole("HTTPDATE", "an HTTP date", h)?;
    let dd = run(h, 0);
    let day = num(&h[..dd]);
    let mo = month_num(&h[dd + 1..]).ok_or(TimeError::Shape("an HTTP date"))?;
    let slash = dd + 1 + h[dd + 1..].iter().position(|&b| b == b'/').unwrap_or(0);
    let y = num(&h[slash + 1..slash + 5]);
    let (hour, minute, second, frac, e) = hms(h, slash + 6, b".,");
    let dt = civil(y, mo, day, (hour, minute, second, frac))?;
    let z = e + 1;
    let digits_at = if matches!(h.get(z), Some(b'+' | b'-')) {
        z + 1
    } else {
        z
    };
    if run(h, digits_at) != 4 {
        return Err(TimeError::Shape("an HTTP date with a 4-digit offset"));
    }
    let mut with_sign = [b'+', 0, 0, 0, 0];
    with_sign[0] = if h.get(z) == Some(&b'-') { b'-' } else { b'+' };
    with_sign[1..].copy_from_slice(&h[digits_at..digits_at + 4]);
    let off = offset(&with_sign, 0, Some(3))?;
    place(dt, Some(TextZone::Fixed(off)), d)
}

fn syslog(h: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
    whole("SYSLOGTIMESTAMP", "a syslog timestamp", h)?;
    let mo = month_num(h).ok_or(TimeError::Shape("a syslog timestamp"))?;
    let after_name = h.iter().position(|&b| b == b' ').unwrap_or(0);
    let p = after_name + h[after_name..].iter().take_while(|&&b| b == b' ').count();
    let dd = run(h, p);
    let day = num(&h[p..p + dd]);
    let year = year_for(d, None, narrow(mo)?, narrow(day)?)?;
    let (hour, minute, second, frac, _) = hms(h, p + dd + 1, b".,");
    place(
        civil(i64::from(year), mo, day, (hour, minute, second, frac))?,
        None,
        d,
    )
}

/// The year for a date with none: the configured one, else the one
/// `d.year_rule` takes from `now`.
#[inline]
fn year_for(
    d: &TimeDefaults,
    zone: Option<TextZone<'_>>,
    month: i8,
    day: i8,
) -> Result<i16, TimeError> {
    d.year
        .map_or_else(|| year_from_now(d, zone, month, day), Ok)
}

/// [`year_for`] where the defaults hold no year, kept out of line so a read with one stays short.
#[inline(never)]
fn year_from_now(
    d: &TimeDefaults,
    zone: Option<TextZone<'_>>,
    month: i8,
    day: i8,
) -> Result<i16, TimeError> {
    let now = today(d, zone, d.now.ok_or(TimeError::NoYear)?);
    match d.year_rule {
        YearRule::Nearest => Ok(nearest_year(now, month, day)),
        YearRule::ThisYear => Ok(now.year()),
    }
}

/// The date `now` is in the zone that places the timestamp: the one its text names, else
/// `d`'s.
fn today(d: &TimeDefaults, zone: Option<TextZone<'_>>, now: Timestamp) -> jiff::civil::Date {
    match zone {
        None => d.zone.to_datetime(now).date(),
        Some(TextZone::Fixed(offset)) => offset.to_datetime(now).date(),
        Some(TextZone::Named(tz)) => tz.to_datetime(now).date(),
    }
}

/// The year that puts month and day nearest `now`, the earlier of two
/// equally near. A date a year lacks, February 29 in a common one, is not a
/// candidate, so the search reaches the leap years either side.
fn nearest_year(now: jiff::civil::Date, month: i8, day: i8) -> i16 {
    let here = now.year();
    (here - 8..=here + 8)
        .filter_map(|year| {
            let date = jiff::civil::Date::new(year, month, day).ok()?;
            let days = now.until(date).ok()?.get_days();
            Some((i64::from(days).abs(), year))
        })
        .min()
        .map_or(here, |(_, year)| year)
}

fn epoch(h: &[u8], unit: EpochUnit) -> Result<Timestamp, TimeError> {
    let neg = h.first() == Some(&b'-');
    let s = usize::from(neg);
    let mut mag = 0_u64;
    let mut e = s;
    while let Some(&b) = h.get(e)
        && b.is_ascii_digit()
        && e - s < 19
    {
        mag = mag * 10 + u64::from(b - b'0');
        e += 1;
    }
    let whole_digits = e - s + run(h, e);
    e = s + whole_digits;
    let mut frac_digits: &[u8] = &[];
    if h.get(e) == Some(&b'.') {
        let f = run(h, e + 1);
        frac_digits = &h[e + 1..e + 1 + f];
        e += 1 + f;
    }
    if whole_digits == 0 || e != h.len() || whole_digits > 30 {
        return Err(TimeError::Shape("an epoch timestamp"));
    }
    if whole_digits > 19 {
        return epoch_wide(&h[s..s + whole_digits], frac_digits, unit, neg);
    }
    let scale = scale(unit, neg, mag)?;
    let kept = &frac_digits[..frac_digits.len().min(9 - scale)];
    let frac = num(kept).unsigned_abs() * POW10[9 - scale - kept.len()];
    unix(neg, mag, scale, frac)
}

/// A count written with a leading `+` or an exponent, read as the plain decimal it stands for.
/// `err` is what the text read as before the rewrite.
#[cold]
#[inline(never)]
fn epoch_text(
    format: &TimeFormat,
    h: &[u8],
    d: &TimeDefaults,
    err: TimeError,
) -> Result<Stamp, TimeError> {
    let mut buf = [0; epoch::PLAIN_MAX];
    match epoch::plain(h, &mut buf) {
        Some(plain) if plain != h => parse_at(format, plain, d),
        _ => Err(err),
    }
}

/// The typed form of [`epoch`] and the Windows units: an integer count,
/// its sign apart, read as its printed digits read.
fn epoch_count(neg: bool, mag: u64, unit: EpochUnit, d: &TimeDefaults) -> Result<Stamp, TimeError> {
    let ticks = |label| {
        if neg {
            Err(TimeError::Shape(label))
        } else {
            ticks(i128::from(mag))
        }
    };
    match unit {
        EpochUnit::FileTime => Ok(Stamp::counted(filetime_at(ticks(
            "a FILETIME tick count",
        )?)?)),
        EpochUnit::DotNetTicks => dotnet_at(ticks("a .NET tick count")?, d),
        EpochUnit::Seconds
        | EpochUnit::Millis
        | EpochUnit::Micros
        | EpochUnit::Nanos
        | EpochUnit::Auto => Ok(Stamp::counted(unix(neg, mag, scale(unit, neg, mag)?, 0)?)),
        _ => Ok(Stamp::counted(epoch::linear_count(neg, mag, unit)?)),
    }
}

/// Powers of ten up to a second's nanoseconds.
const POW10: [u64; 10] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
];

/// The digits of a second a count of `mag` in `unit` is: 0 for seconds, 3,
/// 6 or 9 for the finer units, with [`EpochUnit::Auto`] sized by `mag`.
fn scale(unit: EpochUnit, neg: bool, mag: u64) -> Result<usize, TimeError> {
    if !matches!(
        unit,
        EpochUnit::Seconds
            | EpochUnit::Millis
            | EpochUnit::Micros
            | EpochUnit::Nanos
            | EpochUnit::Auto
    ) {
        unreachable!("invariant: parse reads the other units apart");
    }
    kernel::second_digits(unit, neg, mag).ok_or(TimeError::UnitNeeded)
}

/// `mag` units of `scale` digits and `frac` nanoseconds, negated when `neg`.
fn unix(neg: bool, mag: u64, scale: usize, frac: u64) -> Result<Timestamp, TimeError> {
    let (second, sub) = match scale {
        0 => (mag, 0),
        3 => (mag / 1_000, mag % 1_000 * 1_000_000),
        6 => (mag / 1_000_000, mag % 1_000_000 * 1_000),
        _ => (mag / 1_000_000_000, mag % 1_000_000_000),
    };
    // Past i64 is past jiff's range, so the saturated value fails as it would.
    let second = i64::try_from(second).unwrap_or(i64::MAX);
    let nanos = i32::try_from(sub + frac).unwrap_or(i32::MAX);
    let (second, nanos) = if neg {
        (-second, -nanos)
    } else {
        (second, nanos)
    };
    Timestamp::new(second, nanos).map_err(TimeError::instant)
}

/// [`epoch`] in 128-bit nanoseconds, for any count of whole digits.
fn epoch_wide(
    digits: &[u8],
    frac_digits: &[u8],
    unit: EpochUnit,
    neg: bool,
) -> Result<Timestamp, TimeError> {
    let whole = num_wide(digits);
    let scale: u32 = match unit {
        EpochUnit::Seconds => 9,
        EpochUnit::Millis => 6,
        EpochUnit::Micros => 3,
        EpochUnit::Auto if whole <= 1_000_000_000_000 => 9,
        EpochUnit::Auto if whole <= 1_000_000_000_000_000 => 6,
        EpochUnit::Auto
            if !neg
                && (i128::from(EIGHTEEN_DIGITS)..1_000_000_000_000_000_000).contains(&whole) =>
        {
            return Err(TimeError::UnitNeeded);
        }
        EpochUnit::Auto if whole <= 1_000_000_000_000_000_000 => 3,
        EpochUnit::Nanos | EpochUnit::Auto => 0,
        EpochUnit::FileTime
        | EpochUnit::DotNetTicks
        | EpochUnit::WebKit
        | EpochUnit::Cocoa
        | EpochUnit::HfsPlus
        | EpochUnit::Excel1904
        | EpochUnit::JulianDay
        | EpochUnit::ModifiedJulianDay
        | EpochUnit::OleDate => unreachable!("invariant: parse reads the other units apart"),
    };
    let mut ns = whole.saturating_mul(10_i128.pow(scale));
    let kept = &frac_digits[..frac_digits.len().min(scale as usize)];
    let frac = num_wide(kept);
    let pad = scale - u32::try_from(kept.len()).unwrap_or(scale);
    ns = ns.saturating_add(frac * 10_i128.pow(pad));
    Timestamp::from_nanosecond(if neg { -ns } else { ns }).map_err(TimeError::instant)
}

/// The smallest 18-digit count. Under [`EpochUnit::Auto`] it reads as
/// microseconds and lands in year 5138, the size a Windows tick count has.
const EIGHTEEN_DIGITS: u64 = 100_000_000_000_000_000;

/// 100 ns ticks from 1601-01-01 to 1970-01-01.
const FILETIME_TO_UNIX: i128 = 116_444_736_000_000_000;

/// 100 ns ticks from 0001-01-01 to 1970-01-01.
const DOTNET_TICKS_TO_UNIX: i128 = 621_355_968_000_000_000;

/// Whole ASCII digits as a Windows 100 ns tick count: no sign, no fraction,
/// at most `u64::MAX`. `label` names the format in the error.
fn windows_ticks(h: &[u8], label: &'static str) -> Result<i128, TimeError> {
    if h.is_empty() || h.len() > 20 || !h.iter().all(u8::is_ascii_digit) {
        return Err(TimeError::Shape(label));
    }
    let count = num_wide(h);
    if count > i128::from(u64::MAX) {
        return Err(TimeError::Shape(label));
    }
    ticks(count)
}

/// A tick count up to `u64::MAX`, with 0 and `i64::MAX` as [`TimeError::Never`].
fn ticks(count: i128) -> Result<i128, TimeError> {
    if count == 0 || count == i128::from(i64::MAX) {
        return Err(TimeError::Never);
    }
    Ok(count)
}

/// A FILETIME: ticks since 1601-01-01 UTC.
fn filetime(h: &[u8]) -> Result<Timestamp, TimeError> {
    filetime_at(windows_ticks(h, "a FILETIME tick count")?)
}

fn filetime_at(ticks: i128) -> Result<Timestamp, TimeError> {
    Timestamp::from_nanosecond((ticks - FILETIME_TO_UNIX) * 100).map_err(TimeError::instant)
}

/// .NET ticks: the wall clock since 0001-01-01, placed in `d`'s zone.
#[inline(never)]
fn dotnet_ticks(h: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
    dotnet_at(windows_ticks(h, "a .NET tick count")?, d)
}

fn dotnet_at(ticks: i128, d: &TimeDefaults) -> Result<Stamp, TimeError> {
    let as_utc = Timestamp::from_nanosecond((ticks - DOTNET_TICKS_TO_UNIX) * 100)
        .map_err(TimeError::instant)?;
    place(TimeZone::UTC.to_datetime(as_utc), None, d)
}

/// `/Date(ms)/` or `/Date(ms+hhmm)/`, each `/` with or without its `\`.
#[inline(never)]
fn ms_json_date(h: &[u8]) -> Result<Stamp, TimeError> {
    let shape = || TimeError::Shape("a JSON /Date()/ timestamp");
    let inner = h
        .strip_prefix(b"\\/")
        .or_else(|| h.strip_prefix(b"/"))
        .and_then(|t| t.strip_prefix(b"Date("))
        .and_then(|t| t.strip_suffix(b")\\/").or_else(|| t.strip_suffix(b")/")))
        .ok_or_else(shape)?;
    let neg = inner.first() == Some(&b'-');
    let digits = run(inner, usize::from(neg));
    let at = usize::from(neg) + digits;
    if digits == 0 || digits > 20 {
        return Err(shape());
    }
    let ms = num_wide(&inner[usize::from(neg)..at]);
    let off = match &inner[at..] {
        [] => None,
        zone @ [b'+' | b'-', _, _, _, _] if digits_at(zone, 1, 4) => {
            Some(offset(zone, 0, Some(3))?)
        }
        _ => return Err(shape()),
    };
    let ns = (if neg { -ms } else { ms }) * 1_000_000;
    let at = Timestamp::from_nanosecond(ns).map_err(TimeError::instant)?;
    Ok(off.map_or_else(|| Stamp::counted(at), |off| Stamp::zoned(at, off)))
}

/// ASCII digits as a number, in 128 bits for up to 20 of them. The caller
/// has checked they are digits.
fn num_wide(digits: &[u8]) -> i128 {
    decimal(digits)
}

/// The TAI64 label of 1970-01-01T00:00:00Z.
const TAI64_UNIX: i128 = (1 << 62) + 10;

fn tai64n(h: &[u8]) -> Result<Timestamp, TimeError> {
    let stamp = h.trim_prefix(b"@");
    let value = |digits: &[u8]| hex::value(digits).map(i128::from);
    let (secs, nanos) = match (stamp.len(), stamp.split_at_checked(16)) {
        (24, Some((secs, nanos))) => (value(secs), value(nanos)),
        _ => (None, None),
    };
    match (secs, nanos) {
        (Some(secs), Some(nanos)) if nanos < 1_000_000_000 => Ok(Timestamp::from_nanosecond(
            (secs - TAI64_UNIX) * 1_000_000_000 + nanos,
        )
        .map_err(TimeError::instant)?),
        _ => Err(TimeError::Shape("a TAI64N timestamp")),
    }
}

#[cfg(test)]
mod kernel_tests;
#[cfg(test)]
mod strptime_reference;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod epoch_tests;
#[cfg(test)]
mod reader_tests;
