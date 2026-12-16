// Project:   grippo
// File:      crates/grippo/src/sub/field/time/iso.rs
// Purpose:   ISO 8601 date and time readings, each a profile of one reader
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use jiff::tz::Offset;

use super::kernel::{self, Refusal, Wall, Zone, instant};
use super::{
    Stamp, TextZone, TimeDefaults, TimeError, check_fields, civil, date_fits, date_range,
    digits_at, nanos, num, offset, place, run, time_range,
};

/// What a [`TimeFormat::Iso`](super::TimeFormat::Iso) reading takes past
/// `YYYY-MM-DDTHH:MM`, a `.` fraction and a `Z`, `+HH`, `+HHMM` or `+HH:MM`
/// offset, which every profile reads.
///
/// A fraction keeps 9 digits and drops the rest, and needs one digit after
/// its mark. An offset is held to 23:59. A text with no offset takes
/// [`TimeDefaults::zone`], UTC unless set.
///
/// Take a preset, or start from one and set fields:
///
/// ```
/// use grippo::time::{IsoProfile, TimeDefaults, TimeFormat, parse};
///
/// let d = TimeDefaults::default();
/// let strict = TimeFormat::Iso(IsoProfile::STRICT);
/// assert!(parse(&strict, b"2026-11-30 10:00:00.5z", &d).is_ok());
/// assert!(parse(&strict, b"2026-11-30 10:00", &d).is_err());
/// assert!(parse(&strict, b"2026-11-30 10:00:00,5Z", &d).is_err());
///
/// let mut hours_only = IsoProfile::STRICT;
/// hours_only.seconds_optional = true;
/// let format = TimeFormat::Iso(hours_only);
/// assert!(parse(&format, b"2026-11-30 10:00", &d).is_ok());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches, each one rule of the reading"
)]
pub struct IsoProfile {
    /// A lower-case `t` or a space between the date and the time, as well as `T`.
    pub loose_separator: bool,
    /// Seconds can be left out, `HH:MM`, and the colon before seconds can be
    /// missing, `HH:MMSS`, whatever their digit count. Off, the colon and
    /// seconds are required.
    pub seconds_optional: bool,
    /// Second 60, a leap second, reads as 59. Off, it is refused.
    pub leap_second: bool,
    /// `,` and `:` mark a fraction as well as `.`.
    pub any_fraction_mark: bool,
    /// A lower-case `z` for UTC.
    pub lower_z: bool,
    /// An offset after a space, as Ruby's `Time#to_s` writes it:
    /// `2026-11-30 10:00:00 +1000`.
    pub spaced_offset: bool,
    /// Seconds can be one digit, with or without the colon before them:
    /// `10:00:5`, and `10:005` where `seconds_optional` lets the colon go, as
    /// grok's `TIMESTAMP_ISO8601` matches them. Off, seconds that are there
    /// are two digits.
    pub one_digit_second: bool,
    /// A date alone, `YYYY-MM-DD`, reads as midnight in
    /// [`TimeDefaults::zone`]. A `T` with nothing after it is still refused.
    pub time_optional: bool,
}

impl IsoProfile {
    /// What grok's `TIMESTAMP_ISO8601` matches, and RFC 3339's lower-case `t`
    /// and `z`, and an offset of hours alone or after a space.
    pub const GROK: Self = Self {
        loose_separator: true,
        seconds_optional: true,
        leap_second: true,
        any_fraction_mark: true,
        lower_z: true,
        spaced_offset: true,
        one_digit_second: true,
        time_optional: false,
    };

    /// [`IsoProfile::GROK`] with `T` between the date and time, `Z` for UTC,
    /// both upper case, no second 60 and two-digit seconds, as the Java
    /// reference's `ISO8601` date format reads it. It keeps the optional
    /// seconds and the `,` and `:` fraction marks, and reads a date alone.
    pub const JAVA_STRICT: Self = Self {
        loose_separator: false,
        leap_second: false,
        lower_z: false,
        spaced_offset: false,
        one_digit_second: false,
        time_optional: true,
        ..Self::GROK
    };

    /// `T`, `t` or a space between the date and time, `:SS` required and up
    /// to 59, a `.` fraction only, and no offset, `Z`, `z`, `+HH`, `+HHMM` or
    /// `+HH:MM`.
    pub const STRICT: Self = Self {
        loose_separator: true,
        seconds_optional: false,
        leap_second: false,
        any_fraction_mark: false,
        lower_z: true,
        spaced_offset: false,
        one_digit_second: false,
        time_optional: false,
    };
}

/// Read `h` as `p` says. A text that is neither a date and time joined at byte 10 nor a date
/// alone is [`not_iso`], which the caller's frame holds, so it pays for no call.
#[allow(
    clippy::inline_always,
    reason = "the entry is a byte test and a jump, and a call that stays costs more than it does"
)]
#[inline(always)]
pub(super) fn parse(h: &[u8], d: &TimeDefaults, p: IsoProfile) -> Result<Stamp, TimeError> {
    match h.get(10) {
        Some(b'T') => timed(h, d, p),
        Some(b't' | b' ') if p.loose_separator => timed(h, d, p),
        None if p.time_optional && h.len() == 10 => date_only(h, d),
        _ => not_iso(),
    }
}

/// The refusal of a text that is neither a date and time joined at byte 10 nor a date alone.
#[allow(
    clippy::inline_always,
    reason = "the refusal is a store of a constant, and a call that stays costs more"
)]
#[inline(always)]
const fn not_iso() -> Result<Stamp, TimeError> {
    Err(TimeError::Shape("an ISO 8601 timestamp"))
}

/// [`parse`] for a text whose byte 10 joins a date and a time.
#[inline(never)]
fn timed(h: &[u8], d: &TimeDefaults, p: IsoProfile) -> Result<Stamp, TimeError> {
    let shape = || TimeError::Shape("an ISO 8601 timestamp");
    let Some((y, mo, day, hour, minute)) = kernel::iso_head(h) else {
        return Err(shape());
    };
    if kernel::on() {
        if !date_fits(y, mo, day) {
            return date_range(mo);
        }
        if let Some((second, nanos, zone)) = tail(h, p) {
            #[cfg(test)]
            kernel::probe::count(kernel::probe::Id::IsoTail);
            let wall = Wall {
                year: y,
                month: mo,
                day,
                hour,
                minute,
                second,
                nanos,
            };
            return finish(wall, zone, d);
        }
    }
    let mut i = 16;
    let (mut second, mut frac) = (0, 0);
    let colon = h.get(i) == Some(&b':');
    // Seconds must be there, and `one_digit_second` decides how many digits.
    if !(p.seconds_optional || (colon && digits_at(h, i + 1, 1))) {
        return Err(shape());
    }
    let sec_at = if colon { i + 1 } else { i };
    let n = run(h, sec_at).min(2);
    if n == 1 && !p.one_digit_second {
        return Err(shape());
    }
    if n > 0 {
        second = num(&h[sec_at..sec_at + n]);
        if second > 60 || !p.leap_second && second == 60 {
            return Err(shape());
        }
        i = sec_at + n;
        let mark = h
            .get(i)
            .is_some_and(|&b| b == b'.' || p.any_fraction_mark && matches!(b, b':' | b','));
        if mark && run(h, i + 1) > 0 {
            let f = run(h, i + 1);
            frac = nanos(&h[i + 1..i + 1 + f]);
            i += 1 + f;
        }
    } else if sec_at != i {
        return Err(shape());
    }
    let wall = Wall {
        year: y,
        month: mo,
        day,
        hour,
        minute,
        second,
        nanos: frac,
    };
    match zone_tail(h, i, p) {
        Ok(zone) => finish(wall, zone, d),
        // A field out of range is reported ahead of a zone that can't be read.
        Err(e) => {
            check_fields(
                y,
                mo,
                day,
                (hour, minute, if second == 60 { 59 } else { second }),
            )?;
            Err(e)
        }
    }
}

/// The seconds, fraction and zone of the usual tail: `:SS` to 59, then a `.` fraction, then `Z`,
/// `+hh`, `+hhmm` or `+hh:mm`, each after the first optional, and nothing after. None for any other
/// tail, which [`parse`] reads on.
#[inline]
fn tail(h: &[u8], p: IsoProfile) -> Option<(i64, i32, Option<Offset>)> {
    let [b':', s0, s1, rest @ ..] = h.get(16..)? else {
        return None;
    };
    let second = kernel::two(*s0, *s1).filter(|&s| s < 60)?;
    let (nanos, rest) = match rest {
        [b'.', ..] => fraction(h)?,
        [b',', ..] if p.any_fraction_mark => fraction(h)?,
        _ => (0, rest),
    };
    let zone = match rest {
        [] => None,
        [b'Z'] => Some(Offset::UTC),
        [b'z'] if p.lower_z => Some(Offset::UTC),
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => Some(kernel::offset_colon(*sign, h)?),
        [sign @ (b'+' | b'-'), h0, h1, minutes @ ..] => {
            let minutes = match minutes {
                [] => *b"00",
                [b':', m0, m1] | [m0, m1] => [*m0, *m1],
                _ => return None,
            };
            Some(kernel::offset_hhmm(*sign, [*h0, *h1], minutes)?)
        }
        _ => return None,
    };
    Some((second, nanos, zone))
}

/// The nanoseconds of the fraction after the mark at 19 and the text after its digits, or none
/// with no digit.
#[allow(
    clippy::inline_always,
    reason = "out of line it cost 57 instructions a call, more than its body"
)]
#[inline(always)]
fn fraction(h: &[u8]) -> Option<(i32, &[u8])> {
    let (nanos, digits) = kernel::fraction(h, kernel::FRACTION_AT)?;
    Some((nanos, &h[kernel::FRACTION_AT + digits..]))
}

/// A date alone, the 10 bytes [`parse`] found, as midnight in the defaults' zone.
#[inline(never)]
fn date_only(h: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
    let date = digits_at(h, 0, 4)
        && h[4] == b'-'
        && digits_at(h, 5, 2)
        && h[7] == b'-'
        && digits_at(h, 8, 2);
    if !date {
        return not_iso();
    }
    let wall = Wall {
        year: num(&h[0..4]),
        month: num(&h[5..7]),
        day: num(&h[8..10]),
        hour: 0,
        minute: 0,
        second: 0,
        nanos: 0,
    };
    match instant(wall, Zone::Default(d)) {
        Ok(placed) => Ok(placed.stamp()),
        Err(Refusal::Date) => date_range(wall.month),
        // Midnight has no clock to refuse, so what is left is the zone's or the year's.
        Err(Refusal::Time | Refusal::Other) => general(
            wall.year,
            wall.month,
            wall.day,
            wall.hour,
            wall.minute,
            wall.second,
            wall.nanos,
            None,
            d,
        ),
    }
}

/// The offset after the clock, if the text has one, and the text's end there.
fn zone_tail(h: &[u8], i: usize, p: IsoProfile) -> Result<Option<Offset>, TimeError> {
    let shape = || TimeError::Shape("an ISO 8601 timestamp");
    let (off, end) = match h.get(i) {
        None => return Ok(None),
        Some(b'Z') => (Offset::UTC, i + 1),
        Some(b'z') if p.lower_z => (Offset::UTC, i + 1),
        Some(b'+' | b'-') if digits_at(h, i + 1, 2) => {
            let colon = usize::from(h.get(i + 3) == Some(&b':'));
            let at = i + 3 + colon;
            if digits_at(h, at, 2) {
                (offset(h, i, Some(at))?, at + 2)
            } else {
                (offset(h, i, None)?, i + 3)
            }
        }
        Some(b' ')
            if p.spaced_offset
                && matches!(h.get(i + 1), Some(b'+' | b'-'))
                && digits_at(h, i + 2, 2) =>
        {
            let at = i + 4 + usize::from(h.get(i + 4) == Some(&b':'));
            if !digits_at(h, at, 2) {
                return Err(shape());
            }
            (offset(h, i + 1, Some(at))?, at + 2)
        }
        Some(_) => return Err(shape()),
    };
    if end != h.len() {
        return Err(shape());
    }
    Ok(Some(off))
}

/// `wall` in the text's zone, else the defaults'.
#[allow(
    clippy::inline_always,
    reason = "the arithmetic placement is a few instructions at each of its callers"
)]
#[inline(always)]
fn finish(wall: Wall, zone: Option<Offset>, d: &TimeDefaults) -> Result<Stamp, TimeError> {
    let at = zone.map_or(Zone::Default(d), Zone::Text);
    match instant(wall, at) {
        Ok(placed) => {
            #[cfg(test)]
            {
                if kernel::on() {
                    kernel::probe::count(kernel::probe::Id::IsoHead);
                }
            }
            Ok(placed.stamp())
        }
        Err(Refusal::Date) => date_range(wall.month),
        Err(Refusal::Time) => time_range(wall.hour, wall.minute),
        Err(Refusal::Other) => general(
            wall.year,
            wall.month,
            wall.day,
            wall.hour,
            wall.minute,
            wall.second,
            wall.nanos,
            zone,
            d,
        ),
    }
}

/// The fields [`instant`] refused for a reason other than a field out of range, read as the general
/// reader reads them: jiff's error for an instant out of its range, and the zone's rule for a gap
/// or fold.
#[cold]
#[inline(never)]
#[allow(
    clippy::too_many_arguments,
    reason = "the fields as scalars keep the caller's Wall out of memory"
)]
fn general(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    nanos: i32,
    zone: Option<Offset>,
    d: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    let dt = civil(year, month, day, (hour, minute, second, nanos))?;
    place(dt, zone.map(TextZone::Fixed), d)
}
