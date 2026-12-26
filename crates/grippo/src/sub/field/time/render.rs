// Project:   grippo
// File:      crates/grippo/src/sub/field/time/render.rs
// Purpose:   Instants written out: RFC 3339, epoch numbers, a date, strftime, Java-style patterns
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt::NumBuffer;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::fmt::strtime::BrokenDownTime;
use jiff::tz::{Offset, TimeZone};

use super::{
    FormatError, JavaPattern, RangeError, StrftimeFormat, StrptimeDialect, TimeError, TimeFormat,
};

/// How many fraction digits [`RenderFormat::Rfc3339`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fraction {
    /// Exactly this many, cut rather than rounded: 0 writes none and 3
    /// milliseconds. Past 9 writes 9.
    Digits(u8),
    /// Trailing zeros dropped, keeping at least this many: with 3, `.000`,
    /// `.120` and `.123456`.
    Trimmed(u8),
    /// The fewest of 0, 3, 6 or 9 digits that hold the fraction, and at least
    /// this many: with 3, `.000`, `.120` and `.123456`, with 0 none for a
    /// whole second.
    Groups(u8),
}

/// How [`render`] writes an instant.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenderFormat {
    /// RFC 3339 in the zone's offset, with `Z` where it is zero:
    /// `2026-11-30T10:00:00.000+10:00`. RFC 3339 has no seconds in an offset,
    /// so an offset of `+01:00:30` is written as `+01:00`, with the time at
    /// that offset: the text is the instant.
    Rfc3339(Fraction),
    /// Seconds since 1970-01-01 UTC, with the fraction the instant has and no
    /// trailing zeros: `1764496800`, `1764496800.25`, and `-0.5` half a
    /// second before 1970.
    EpochSeconds,
    /// Whole milliseconds since 1970, rounded down.
    EpochMillis,
    /// Whole microseconds since 1970, rounded down.
    EpochMicros,
    /// Nanoseconds since 1970.
    EpochNanos,
    /// The date in the zone: `2026-11-30`.
    Date,
    /// A strftime format in jiff's dialect, such as `%Y-%m-%d %H:%M:%S%.f %:z`,
    /// from [`RenderFormat::strftime`].
    Strftime(StrftimeFormat),
    /// A Java-style date pattern, printed as Java prints it.
    Java(JavaPattern),
}

impl RenderFormat {
    /// A [`RenderFormat::Strftime`] from `format` written in `dialect`,
    /// translated as [`TimeFormat::strptime`] translates it, or a
    /// [`RenderFormat::Java`] for [`StrptimeDialect::Java`]. The format writes
    /// one instant here, so a directive that can't be written fails now and
    /// not per record.
    ///
    /// # Errors
    ///
    /// [`FormatError::Directive`] for a directive jiff can't write, and for any
    /// format in [`StrptimeDialect::Chrono`], which only reads, and
    /// [`FormatError::Pattern`] for a Java-style pattern that doesn't build.
    pub fn strftime(dialect: StrptimeDialect, format: &str) -> Result<Self, FormatError> {
        let built = match TimeFormat::translate(dialect, format)? {
            TimeFormat::Java(pattern) => return Ok(Self::Java(pattern)),
            TimeFormat::Strptime(translated) => translated,
            _ => return Err(FormatError::Directive(format.to_owned())),
        };
        let mut out = String::new();
        BrokenDownTime::from(&Timestamp::UNIX_EPOCH.to_zoned_datetime(TimeZone::UTC))
            .format(built.as_str().as_bytes(), &mut out)
            .map_err(|_| FormatError::Directive(format.to_owned()))?;
        Ok(Self::Strftime(StrftimeFormat::new(
            built.as_str().to_owned(),
        )))
    }
}

/// Write `ts` in `zone` as `format` writes it.
///
/// # Errors
///
/// [`TimeError::Syntax`] or [`TimeError::Range`] when jiff can't write a
/// [`RenderFormat::Strftime`] directive for this instant.
pub fn render(ts: Timestamp, format: &RenderFormat, zone: &TimeZone) -> Result<String, TimeError> {
    let mut out = String::with_capacity(32);
    render_into(ts, format, zone, &mut out)?;
    Ok(out)
}

/// [`render`], appending to `out`.
///
/// # Errors
///
/// As [`render`].
pub fn render_into(
    ts: Timestamp,
    format: &RenderFormat,
    zone: &TimeZone,
    out: &mut String,
) -> Result<(), TimeError> {
    let ns = ts.as_nanosecond();
    match format {
        RenderFormat::Rfc3339(fraction) => rfc3339(ts, zone.to_offset(ts), *fraction, None, out),
        RenderFormat::EpochSeconds => epoch_seconds(ns, out),
        RenderFormat::EpochMillis => number(out, ns.div_euclid(1_000_000), 0),
        RenderFormat::EpochMicros => number(out, ns.div_euclid(1_000), 0),
        RenderFormat::EpochNanos => number(out, ns, 0),
        RenderFormat::Date => date(zone.to_offset(ts).to_datetime(ts).date(), out),
        RenderFormat::Strftime(fmt) => {
            BrokenDownTime::from(&ts.to_zoned_datetime(zone.clone()))
                .format(fmt.as_str().as_bytes(), out)
                .map_err(TimeError::write)?;
        }
        RenderFormat::Java(pattern) => pattern.print(ts, zone, out),
    }
    Ok(())
}

/// Nanoseconds in a second.
const SECOND: u32 = 1_000_000_000;

/// The instant `secs` seconds and `nanos` nanoseconds after 1970-01-01 UTC, written as
/// [`render`] writes an instant.
///
/// A `nanos` of a second to under two is a leap second, as a protobuf `Timestamp` from a
/// leap-aware clock holds one: `secs` is the last second of a minute and the count past
/// the second is the fraction of second 60. [`RenderFormat::Rfc3339`] writes it as
/// `23:59:60.5Z` where [`render`] has no instant for it.
///
/// # Errors
///
/// [`TimeError::Range`] for `secs` outside the instants jiff holds, and for a `nanos` of a
/// second or more that isn't a leap second in `RenderFormat::Rfc3339`: any other format,
/// a `secs` that isn't the last second of a minute, or two seconds or more.
/// Otherwise as [`render`].
pub fn render_parts(
    secs: i64,
    nanos: u32,
    format: &RenderFormat,
    zone: &TimeZone,
) -> Result<String, TimeError> {
    let mut out = String::with_capacity(32);
    render_parts_into(secs, nanos, format, zone, &mut out)?;
    Ok(out)
}

/// [`render_parts`], appending to `out`.
///
/// # Errors
///
/// As [`render_parts`].
pub fn render_parts_into(
    secs: i64,
    nanos: u32,
    format: &RenderFormat,
    zone: &TimeZone,
    out: &mut String,
) -> Result<(), TimeError> {
    let instant = |nanos: u32| {
        let nanos = i32::try_from(nanos).map_err(|_| TimeError::Range(RangeError::Field))?;
        Timestamp::new(secs, nanos).map_err(|_| TimeError::Range(RangeError::Instant))
    };
    if nanos < SECOND {
        return render_into(instant(nanos)?, format, zone, out);
    }
    let (RenderFormat::Rfc3339(fraction), true) = (format, secs.rem_euclid(60) == 59) else {
        return Err(TimeError::Range(RangeError::Second));
    };
    let into_leap = nanos - SECOND;
    if into_leap >= SECOND {
        return Err(TimeError::Range(RangeError::Second));
    }
    let ts = instant(0)?;
    let leap = i32::try_from(into_leap).ok();
    rfc3339(ts, zone.to_offset(ts), *fraction, leap, out);
    Ok(())
}

/// `value` with its sign, zero-padded to `width` digits.
pub(super) fn number(out: &mut String, value: i128, width: usize) {
    if value < 0 {
        out.push('-');
    }
    let mut buf = NumBuffer::new();
    let digits = value.unsigned_abs().format_into(&mut buf);
    for _ in digits.len()..width {
        out.push('0');
    }
    out.push_str(digits);
}

/// `YYYY-MM-DD`, with a `-` before the four digits of a year before 0.
fn date(d: Date, out: &mut String) {
    number(out, d.year().into(), 4);
    out.push('-');
    number(out, d.month().into(), 2);
    out.push('-');
    number(out, d.day().into(), 2);
}

/// RFC 3339 has no seconds in an offset, so the offset is cut to whole minutes
/// toward zero first and the civil time is the one at that offset: the text
/// reads back as the same instant. Its hours stop at 23, so an offset of a day or more is
/// written in UTC. `leap` is the nanoseconds into a leap second
/// that `ts`, the second before it, is followed by.
fn rfc3339(ts: Timestamp, offset: Offset, fraction: Fraction, leap: Option<i32>, out: &mut String) {
    let offset = Offset::from_seconds(offset.seconds() / 60 * 60)
        .ok()
        .filter(|offset| offset.seconds().abs() < 86_400)
        .unwrap_or(Offset::UTC);
    let dt = offset.to_datetime(ts);
    date(dt.date(), out);
    out.push('T');
    let t = dt.time();
    number(out, t.hour().into(), 2);
    out.push(':');
    number(out, t.minute().into(), 2);
    out.push(':');
    if let Some(nanos) = leap {
        out.push_str("60");
        write_fraction(nanos, fraction, out);
    } else {
        number(out, t.second().into(), 2);
        write_fraction(t.subsec_nanosecond(), fraction, out);
    }
    if offset == Offset::UTC {
        out.push('Z');
        return;
    }
    let secs = offset.seconds();
    out.push(if secs < 0 { '-' } else { '+' });
    let minutes = i128::from(secs.unsigned_abs() / 60);
    number(out, minutes / 60, 2);
    out.push(':');
    number(out, minutes % 60, 2);
}

/// The digits of `nanos` the rule keeps, after a `.`, or nothing.
fn write_fraction(nanos: i32, rule: Fraction, out: &mut String) {
    let mut digits = [b'0'; 9];
    let mut v = nanos.unsigned_abs();
    for slot in digits.iter_mut().rev() {
        *slot = b'0' + u8::try_from(v % 10).unwrap_or(0);
        v /= 10;
    }
    let significant = 9 - digits.iter().rev().take_while(|&&d| d == b'0').count();
    let len = match rule {
        Fraction::Digits(n) => usize::from(n.min(9)),
        Fraction::Trimmed(min) => significant.max(usize::from(min.min(9))),
        Fraction::Groups(min) => significant.max(usize::from(min.min(9))).next_multiple_of(3),
    };
    if len > 0 {
        out.push('.');
        out.extend(digits[..len].iter().map(|&d| char::from(d)));
    }
}

/// Whole seconds and the fraction's significant digits, the sign on the
/// whole instant, so half a second before 1970 is `-0.5`.
fn epoch_seconds(ns: i128, out: &mut String) {
    if ns < 0 {
        out.push('-');
    }
    let abs = ns.unsigned_abs();
    number(out, i128::try_from(abs / 1_000_000_000).unwrap_or(0), 0);
    let nanos = i32::try_from(abs % 1_000_000_000).unwrap_or(0);
    write_fraction(nanos, Fraction::Trimmed(0), out);
}
