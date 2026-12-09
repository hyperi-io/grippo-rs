// Project:   grippo
// File:      crates/grippo/src/sub/field/time/iso.rs
// Purpose:   ISO 8601 date and time readings, each a profile of one reader
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use jiff::civil::DateTime;
use jiff::tz::Offset;

use super::{Stamp, TimeDefaults, TimeError, civil, digits_at, nanos, num, offset, run};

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

/// Read `h` as `p` says.
pub(super) fn parse(h: &[u8], d: &TimeDefaults, p: IsoProfile) -> Result<Stamp, TimeError> {
    let shape = || TimeError::Shape("an ISO 8601 timestamp");
    let zone_less = |dt: DateTime| {
        d.zone
            .to_timestamp(dt)
            .map(Stamp::zone_less)
            .map_err(TimeError::read)
    };
    let date = digits_at(h, 0, 4)
        && h.get(4) == Some(&b'-')
        && digits_at(h, 5, 2)
        && h.get(7) == Some(&b'-')
        && digits_at(h, 8, 2);
    if !date {
        return Err(shape());
    }
    let (y, mo, day) = (num(&h[0..4]), num(&h[5..7]), num(&h[8..10]));
    if p.time_optional && h.len() == 10 {
        return zone_less(civil(y, mo, day, (0, 0, 0, 0))?);
    }
    let separator = match h.get(10) {
        Some(b'T') => true,
        Some(b't' | b' ') => p.loose_separator,
        _ => false,
    };
    let time = separator && digits_at(h, 11, 2) && h.get(13) == Some(&b':') && digits_at(h, 14, 2);
    if !time {
        return Err(shape());
    }
    let (hour, minute) = (num(&h[11..13]), num(&h[14..16]));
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
    let dt = civil(y, mo, day, (hour, minute, second, frac))?;
    let (off, end) = match h.get(i) {
        None => return zone_less(dt),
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
    Ok(Stamp::zoned(
        off.to_timestamp(dt).map_err(TimeError::read)?,
        off,
    ))
}
