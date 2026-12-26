// Project:   grippo
// File:      crates/grippo/src/sub/field/time/kernel.rs
// Purpose:   Straight-line readers for the common timestamp layouts, tried ahead of a format's general reader
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A kernel reads one fixed layout from bytes at fixed positions and places it by integer
//! arithmetic. It returns the stamp the general reader gives, or the range error the general
//! reader gives for a field out of range. A text it doesn't recognise it hands to the format's
//! general reader untouched, as a tail call, so the answer is written once, into the caller's
//! return slot.

#![allow(
    clippy::inline_always,
    reason = "each helper is a few instructions, and a call that stays costs more than the helper"
)]
#![allow(
    clippy::needless_bitwise_bool,
    reason = "one test of all the landmark bytes, with no branch for each"
)]

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::{AmbiguousOffset, Offset, TimeZone};

use super::{
    EIGHTEEN_DIGITS, EpochUnit, POW10, Stamp, TimeDefaults, TimeError, TimeFormat, date_range,
    general, time_range, year_for,
};
use crate::sub::core::Value;
use crate::sub::kernel::kernel::digits::{self, PAIR};
use crate::sub::kernel::kernel::float;

/// The instant a kernel placed, in 24 bytes where a [`Stamp`] takes 32. It becomes a stamp where
/// the answer ends, so the stamp's other fields are written once.
#[derive(Clone, Copy)]
pub(super) struct Placed {
    pub(super) timestamp: Timestamp,
    /// The offset in force at the instant.
    effective: Offset,
    /// Whether the text named that offset.
    text: bool,
}

impl Placed {
    #[inline(always)]
    pub(super) const fn stamp(self) -> Stamp {
        if self.text {
            Stamp::zoned(self.timestamp, self.effective)
        } else {
            Stamp::zone_less(self.timestamp, self.effective)
        }
    }
}

/// Whether the kernels run, which is always, but for a test reading the general readers alone.
#[cfg(test)]
pub(super) fn on() -> bool {
    probe::enabled()
}

#[cfg(not(test))]
#[inline(always)]
pub(super) const fn on() -> bool {
    true
}

/// The digits of a fraction, as the format writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Digits {
    /// One to nine.
    Any,
    /// Exactly this many.
    Exact(u8),
}

/// What follows a fraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Tail {
    End,
    /// A literal `Z`, which names no zone.
    Zulu,
}

/// A fixed layout a format is read as, with the few literal bytes it checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub(super) enum Kernel {
    /// `yyyy-MM-dd HH:mm:ss`: `date` between the date's fields and `split` before the time.
    YmdHms { date: u8, split: u8 },
    /// [`Kernel::YmdHms`], a `mark` and a fraction, then `tail`.
    YmdHmsFraction {
        date: u8,
        split: u8,
        mark: u8,
        digits: Digits,
        tail: Tail,
    },
    /// [`Kernel::YmdHms`], a space and a zone name that is one offset.
    YmdHmsZone { date: u8, split: u8 },
    /// `Mmm dd HH:mm:ss`, the day padded with a space.
    Syslog15,
    /// `dd/Mmm/yyyy:HH:mm:ss +hhmm`.
    Clf26,
    /// `Www, dd Mmm yyyy HH:mm:ss GMT` and the same with `+hhmm`.
    Rfc2822Fixed,
}

impl Kernel {
    /// Read `input` as this layout, or as `format`'s general reader for a text the layout doesn't
    /// take. Each layout is a function of its own that writes the result once, so this is a jump.
    #[cfg(not(test))]
    #[inline(always)]
    pub(super) fn read(
        self,
        format: &TimeFormat,
        input: &[u8],
        d: &TimeDefaults,
    ) -> Result<Stamp, TimeError> {
        self.dispatch(format, input, d)
    }

    #[cfg(test)]
    pub(super) fn read(
        self,
        format: &TimeFormat,
        input: &[u8],
        d: &TimeDefaults,
    ) -> Result<Stamp, TimeError> {
        if !probe::enabled() {
            return general(format, input, d);
        }
        probe::forget_miss();
        let result = self.dispatch(format, input, d);
        if result.is_ok() && !probe::missed() {
            probe::count(self.id());
        }
        result
    }

    #[inline(always)]
    fn dispatch(
        self,
        format: &TimeFormat,
        input: &[u8],
        d: &TimeDefaults,
    ) -> Result<Stamp, TimeError> {
        match self {
            Self::YmdHms { .. } => ymd_hms(format, input, self, d),
            Self::YmdHmsFraction { .. } => ymd_hms_fraction(format, input, self, d),
            Self::YmdHmsZone { .. } => ymd_hms_zone(format, input, self, d),
            Self::Syslog15 => syslog15(format, input, d),
            Self::Clf26 => clf26(format, input, d),
            Self::Rfc2822Fixed => rfc2822_fixed(format, input, d),
        }
    }

    #[cfg(test)]
    pub(super) const fn id(self) -> probe::Id {
        match self {
            Self::YmdHms { .. } => probe::Id::YmdHms,
            Self::YmdHmsFraction { .. } => probe::Id::YmdHmsFraction,
            Self::YmdHmsZone { .. } => probe::Id::YmdHmsZone,
            Self::Syslog15 => probe::Id::Syslog15,
            Self::Clf26 => probe::Id::Clf26,
            Self::Rfc2822Fixed => probe::Id::Rfc2822Fixed,
        }
    }
}

/// One element of a format, as the recognisers see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Elem {
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    /// Literal white space, which a reader takes any run of.
    Space,
    Lit(u8),
    Fraction(Digits),
    /// A month's three-letter name, `%b` or `MMM`.
    MonthName,
    /// `%z` as jiff reads it: a sign and four digits.
    Offset,
    /// A zone's name, as a Java pattern's `z` reads it.
    ZoneName,
}

/// The layouts with a kernel of their own, as the elements a format compiles to. Where the
/// layout is the same for every format that reads it, the kernel's answer is theirs.
const LAYOUTS: &[(&[Elem], Kernel)] = &[
    (
        &[
            Elem::MonthName,
            Elem::Space,
            Elem::Day,
            Elem::Space,
            Elem::Hour,
            Elem::Lit(b':'),
            Elem::Minute,
            Elem::Lit(b':'),
            Elem::Second,
        ],
        Kernel::Syslog15,
    ),
    (
        &[
            Elem::Day,
            Elem::Lit(b'/'),
            Elem::MonthName,
            Elem::Lit(b'/'),
            Elem::Year,
            Elem::Lit(b':'),
            Elem::Hour,
            Elem::Lit(b':'),
            Elem::Minute,
            Elem::Lit(b':'),
            Elem::Second,
            Elem::Space,
            Elem::Offset,
        ],
        Kernel::Clf26,
    ),
];

impl Kernel {
    /// The kernel for a format that is exactly `elems`, or none: a layout of [`LAYOUTS`], or a
    /// date's fields joined by one of `-`, `/` and `.`, `T` or a space, then `HH:mm:ss`, and at
    /// most a fraction and a `Z`.
    pub(super) fn for_elems(elems: &[Elem]) -> Option<Self> {
        use Elem::{Day, Fraction, Hour, Lit, Minute, Month, Second, Space, Year};
        if let Some(&(_, kernel)) = LAYOUTS.iter().find(|(layout, _)| *layout == elems) {
            return Some(kernel);
        }
        let [
            Year,
            Lit(first),
            Month,
            Lit(second),
            Day,
            split,
            Hour,
            Lit(b':'),
            Minute,
            Lit(b':'),
            Second,
            rest @ ..,
        ] = elems
        else {
            return None;
        };
        if first != second || !matches!(first, b'-' | b'/' | b'.') {
            return None;
        }
        let date = *first;
        let split = match split {
            Space => b' ',
            Lit(b'T') => b'T',
            _ => return None,
        };
        let fraction = |mark: u8, digits, tail| Self::YmdHmsFraction {
            date,
            split,
            mark,
            digits,
            tail,
        };
        match rest {
            [] => Some(Self::YmdHms { date, split }),
            [Lit(mark @ (b'.' | b',')), Fraction(digits)] => {
                Some(fraction(*mark, *digits, Tail::End))
            }
            [Lit(mark @ (b'.' | b',')), Fraction(digits), Lit(b'Z')] => {
                Some(fraction(*mark, *digits, Tail::Zulu))
            }
            [Space, Elem::ZoneName] => Some(Self::YmdHmsZone { date, split }),
            _ => None,
        }
    }

    /// The kernel for a strptime format in jiff's dialect: plain `%Y %m %d %e %b %H %M %S %z`,
    /// `%F`, `%T`, `%f` with or without a width, and literal bytes.
    pub(super) fn for_strptime(text: &str) -> Option<Self> {
        let mut elems = Vec::new();
        let mut bytes = text.bytes();
        while let Some(b) = bytes.next() {
            if b != b'%' {
                elems.push(if b.is_ascii_whitespace() {
                    Elem::Space
                } else {
                    Elem::Lit(b)
                });
                continue;
            }
            match bytes.next()? {
                b'Y' => elems.push(Elem::Year),
                b'm' => elems.push(Elem::Month),
                b'd' | b'e' => elems.push(Elem::Day),
                b'b' | b'h' => elems.push(Elem::MonthName),
                b'z' => elems.push(Elem::Offset),
                b'H' => elems.push(Elem::Hour),
                b'M' => elems.push(Elem::Minute),
                b'S' => elems.push(Elem::Second),
                b'F' => elems.extend([
                    Elem::Year,
                    Elem::Lit(b'-'),
                    Elem::Month,
                    Elem::Lit(b'-'),
                    Elem::Day,
                ]),
                b'T' => elems.extend([
                    Elem::Hour,
                    Elem::Lit(b':'),
                    Elem::Minute,
                    Elem::Lit(b':'),
                    Elem::Second,
                ]),
                b'f' => elems.push(Elem::Fraction(Digits::Any)),
                b'1'..=b'9' if bytes.next()? == b'f' => elems.push(Elem::Fraction(Digits::Any)),
                _ => return None,
            }
        }
        Self::for_elems(&elems)
    }
}

#[inline(always)]
pub(super) fn two(a: u8, b: u8) -> Option<i64> {
    let (a, b) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'));
    (a < 10 && b < 10).then(|| i64::from(a) * 10 + i64::from(b))
}

/// Four ASCII digits, read as one word the way `head16` reads a head.
#[inline(always)]
fn four(b: [u8; 4]) -> Option<i64> {
    let word = u32::from_le_bytes(b) ^ 0x3030_3030;
    if (word.wrapping_add(0x0606_0606) | word) & 0xF0F0_F0F0 != 0 {
        return None;
    }
    let pairs = word.wrapping_mul(0x0A01);
    Some(i64::from((pairs >> 8) & 0xFF) * 100 + i64::from(pairs >> 24))
}

/// A name's three bytes as one word.
const fn name(a: u8, b: u8, c: u8) -> u32 {
    u32::from_le_bytes([a, b, c, 0])
}

/// January = 1, from a capitalised three-letter name.
#[inline(always)]
const fn month_of(a: u8, b: u8, c: u8) -> Option<i64> {
    const JAN: u32 = name(b'J', b'a', b'n');
    const FEB: u32 = name(b'F', b'e', b'b');
    const MAR: u32 = name(b'M', b'a', b'r');
    const APR: u32 = name(b'A', b'p', b'r');
    const MAY: u32 = name(b'M', b'a', b'y');
    const JUN: u32 = name(b'J', b'u', b'n');
    const JUL: u32 = name(b'J', b'u', b'l');
    const AUG: u32 = name(b'A', b'u', b'g');
    const SEP: u32 = name(b'S', b'e', b'p');
    const OCT: u32 = name(b'O', b'c', b't');
    const NOV: u32 = name(b'N', b'o', b'v');
    const DEC: u32 = name(b'D', b'e', b'c');
    Some(match name(a, b, c) {
        JAN => 1,
        FEB => 2,
        MAR => 3,
        APR => 4,
        MAY => 5,
        JUN => 6,
        JUL => 7,
        AUG => 8,
        SEP => 9,
        OCT => 10,
        NOV => 11,
        DEC => 12,
        _ => return None,
    })
}

/// Sunday = 0, from a capitalised three-letter name.
#[inline(always)]
const fn weekday_of(a: u8, b: u8, c: u8) -> Option<i64> {
    const SUN: u32 = name(b'S', b'u', b'n');
    const MON: u32 = name(b'M', b'o', b'n');
    const TUE: u32 = name(b'T', b'u', b'e');
    const WED: u32 = name(b'W', b'e', b'd');
    const THU: u32 = name(b'T', b'h', b'u');
    const FRI: u32 = name(b'F', b'r', b'i');
    const SAT: u32 = name(b'S', b'a', b't');
    Some(match name(a, b, c) {
        SUN => 0,
        MON => 1,
        TUE => 2,
        WED => 3,
        THU => 4,
        FRI => 5,
        SAT => 6,
        _ => return None,
    })
}

/// The fields of a stamp a reader has read, not yet range-checked.
#[derive(Debug, Clone, Copy)]
pub(super) struct Wall {
    pub(super) year: i64,
    pub(super) month: i64,
    pub(super) day: i64,
    pub(super) hour: i64,
    pub(super) minute: i64,
    pub(super) second: i64,
    pub(super) nanos: i32,
}

/// Where the stamp is: the zone its text named, or the defaults'.
#[derive(Clone, Copy)]
pub(super) enum Zone<'d> {
    Text(Offset),
    Default(&'d TimeDefaults),
}

/// Why [`instant`] placed no instant, known where the test failed so the caller returns the
/// error as a tail call, with no second pass to work out the cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// A month the year lacks or a day the month lacks: [`date_range`].
    Date,
    /// An hour, minute or second a clock lacks: [`time_range`].
    Time,
    /// A year or an instant outside jiff's range, a named zone jiff can't place, or a local time
    /// in a gap or fold: the general reader gives the error or applies its rule.
    Other,
}

/// The instant of `w` in `zone`, by integer arithmetic where the zone is fixed, or why there is
/// none. The date is tested first, then the clock, and the zone last, so each refusal is the
/// error the general reader gives first.
#[inline(always)]
pub(super) fn instant(w: Wall, zone: Zone<'_>) -> Result<Placed, Refusal> {
    let day = day_of(w.year, w.month, w.day)?;
    // A leap second reads as 59, as the general readers read it.
    let second = if w.second == 60 { 59 } else { w.second };
    if !((0..24).contains(&w.hour) & (0..60).contains(&w.minute) & (0..60).contains(&second)) {
        return Err(Refusal::Time);
    }
    let local = day * 86_400 + w.hour * 3_600 + w.minute * 60 + second;
    let (off, text) = match zone {
        Zone::Text(off) => (off, true),
        Zone::Default(d) => (
            match fixed(&d.zone) {
                Some(off) => off,
                None => match in_named(
                    &d.zone, w.year, w.month, w.day, w.hour, w.minute, second, w.nanos,
                ) {
                    Some(off) => off,
                    None => return Err(Refusal::Other),
                },
            },
            false,
        ),
    };
    let Some(timestamp) = at(local, w.nanos, off) else {
        return Err(Refusal::Other);
    };
    Ok(Placed {
        timestamp,
        effective: off,
        text,
    })
}

/// The instant `local` seconds and `nanos` are at offset `off`.
#[inline(always)]
fn at(local: i64, nanos: i32, off: Offset) -> Option<Timestamp> {
    stamp_of(local - i64::from(off.seconds()), nanos)
}

/// `second` and `nanos` (0 to 999,999,999) as a timestamp, or none outside jiff's range. The bounds
/// are `Timestamp`'s own, so they can't drift from the constructor. The range is tested here, so the
/// constructor's own test folds away and the path holds no call: the two-part constructors stay
/// calls of 25 to 35 instructions where their caller is large.
#[inline(always)]
pub(super) fn stamp_of(second: i64, nanos: i32) -> Option<Timestamp> {
    let (min, max) = (Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
    if !(min..=max).contains(&second) || !(0..=999_999_999).contains(&nanos) {
        return None;
    }
    Some(Timestamp::constant(second, nanos))
}

/// Days from 1970-01-01 to a date, or why there is none: [`Refusal::Date`] for a month outside 1
/// to 12 or a day the month lacks, and [`Refusal::Other`] for a year outside jiff's -9999 to 9999.
///
/// Howard Hinnant's `days_from_civil` (<https://howardhinnant.github.io/date_algorithms.html>): the
/// year runs from 1 March so the leap day ends it, and a table gives each month's start. The year
/// is moved up 10,000, whole 400-year eras, so the divisions are of an unsigned number and the
/// era split folds into three divisions of the year. The three offsets wrap at the ends of `i64`
/// into a number the range test refuses.
#[inline(always)]
pub(super) fn day_of(year: i64, month: i64, day: i64) -> Result<i64, Refusal> {
    /// Days from 1 March to the first of each month, January and February in the year before.
    const MONTH_START: [u32; 12] = [306, 337, 0, 31, 61, 92, 122, 153, 184, 214, 245, 275];
    /// Days from 0000-03-01 to 1970-01-01 and to the 10,000 years the year is moved up.
    const SHIFTED_EPOCH: u32 = 719_468 + 25 * 146_097;
    let Some(m) = usize::try_from(month.wrapping_sub(1))
        .ok()
        .filter(|&m| m < 12)
    else {
        return Err(Refusal::Date);
    };
    let Some(d) = u32::try_from(day.wrapping_sub(1)).ok().filter(|&d| d < 31) else {
        return Err(Refusal::Date);
    };
    if d >= 28 && day > super::last_day(year, month) {
        return Err(Refusal::Date);
    }
    let Some(y) = u32::try_from(year.wrapping_add(9_999))
        .ok()
        .filter(|&y| y <= 19_998)
    else {
        return Err(Refusal::Other);
    };
    let y = y + 1 - u32::from(m < 2);
    let days = 365 * y + y / 4 - y / 100 + y / 400 + MONTH_START[m] + d;
    Ok(i64::from(days) - i64::from(SHIFTED_EPOCH))
}

/// The offset of a zone that has one: UTC and a fixed offset.
#[inline(always)]
fn fixed(zone: &TimeZone) -> Option<Offset> {
    if *zone == TimeZone::UTC {
        return Some(Offset::UTC);
    }
    if zone.iana_name().is_some() {
        return None;
    }
    zone.to_fixed_offset().ok()
}

/// The offset a named zone has at the fields, which jiff finds by the zone's rules, or none where the
/// local time is in a gap or fold. Kept apart so the arithmetic path holds one copy of civil
/// construction, and it takes the fields as numbers so the caller keeps them in registers.
#[inline(never)]
#[allow(
    clippy::too_many_arguments,
    reason = "the fields as scalars keep the caller's Wall out of memory"
)]
fn in_named(
    zone: &TimeZone,
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    nanos: i32,
) -> Option<Offset> {
    let dt = DateTime::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
        i8::try_from(hour).ok()?,
        i8::try_from(minute).ok()?,
        i8::try_from(second).ok()?,
        nanos,
    )
    .ok()?;
    match zone.to_ambiguous_timestamp(dt).offset() {
        AmbiguousOffset::Unambiguous { offset } => Some(offset),
        _ => None,
    }
}

/// The stamp `instant` placed, or the error of the field it refused: each is a tail call, so the
/// error is written straight into the caller's return slot.
#[inline(always)]
fn conclude(
    format: &TimeFormat,
    input: &[u8],
    d: &TimeDefaults,
    w: Wall,
    zone: Zone<'_>,
) -> Result<Stamp, TimeError> {
    match instant(w, zone) {
        Ok(placed) => Ok(placed.stamp()),
        Err(Refusal::Date) => date_range(w.month),
        Err(Refusal::Time) => time_range(w.hour, w.minute),
        Err(Refusal::Other) => general(format, input, d),
    }
}

/// `YYYY-MM-DD`, `HH:MM` and `:SS`, with `date` and `split` between them, as fields.
#[inline(always)]
fn head19(b: &[u8; 19], date: u8, split: u8) -> Option<Wall> {
    let (head, [colon, s0, s1]) = b.split_first_chunk::<16>()? else {
        return None;
    };
    if (head[10] != split) | (*colon != b':') {
        return None;
    }
    let (year, month, day, hour, minute) = head16(head, date)?;
    Some(Wall {
        year,
        month,
        day,
        hour,
        minute,
        second: two(*s0, *s1)?,
        nanos: 0,
    })
}

/// The byte of `word` that starts at bit `at`.
#[inline(always)]
fn byte(word: u64, at: u32) -> i64 {
    i64::try_from((word >> at) & 0xFF).unwrap_or_default()
}

/// `HH:MM:SS` as hour, minute and second, read as one word the way `head16` reads a head.
#[inline(always)]
fn clock(b: &[u8; 8]) -> Option<(i64, i64, i64)> {
    let word = u64::from_le_bytes(*b) ^ 0x3030_3A30_303A_3030;
    let bad = (word.wrapping_add(0x0606_0006_0600_0606) | word) & 0xF0F0_FFF0_F0FF_F0F0;
    if bad != 0 {
        std::hint::cold_path();
        return None;
    }
    let pairs = word.wrapping_mul(PAIR);
    Some((byte(pairs, 8), byte(pairs, 32), byte(pairs, 56)))
}

/// The year, month, day, hour and minute of `YYYY?MM?DD_HH:MM`, with `date` at the two `?` and a
/// colon after the hour, and the byte at 10 (`_`) left unread. Each half is one word: XOR with the
/// layout turns a digit into 0 to 9 and a literal into 0, one add and an OR find a byte that is
/// neither, and a multiply by 10 * 256 + 1 leaves each digit pair's value in its second byte.
#[inline(always)]
fn head16(b: &[u8; 16], date: u8) -> Option<(i64, i64, i64, i64, i64)> {
    let (lo, rest) = b.split_first_chunk::<8>()?;
    let hi = rest.first_chunk::<8>()?;
    let lo = u64::from_le_bytes(*lo)
        ^ (0x0030_3000_3030_3030 | (u64::from(date) * 0x0100_0001_0000_0000));
    let hi = u64::from_le_bytes(*hi) ^ 0x3030_3A30_3000_3030;
    // A digit lane may hold at most 9, and a literal lane 0.
    let bad = ((lo.wrapping_add(0x0006_0600_0606_0606) | lo) & 0xFFF0_F0FF_F0F0_F0F0)
        | ((hi.wrapping_add(0x0606_0006_0600_0606) | hi) & 0xF0F0_FFF0_F000_F0F0);
    if bad != 0 {
        std::hint::cold_path();
        return None;
    }
    // The byte at 10 is left out of the product, or its value carries into the hour.
    let (lo, hi) = (
        lo.wrapping_mul(PAIR),
        (hi & 0xFFFF_FFFF_FF00_FFFF).wrapping_mul(PAIR),
    );
    Some((
        byte(lo, 8) * 100 + byte(lo, 24),
        byte(lo, 48),
        byte(hi, 8),
        byte(hi, 32),
        byte(hi, 56),
    ))
}

/// Where the digits of a fraction start in a text whose seconds end at 19, after the mark.
pub(super) const FRACTION_AT: usize = 20;

/// The nanoseconds of the fraction digits at `at`, the first nine, and how many digits there are, or
/// none with no digit.
///
/// The first eight digits are one word read there, or the last eight bytes of `h` shifted down
/// where fewer remain. The first lane that isn't a digit ends them, and the shift fills with
/// zeros, which aren't digits.
#[inline(always)]
pub(super) fn fraction(h: &[u8], at: usize) -> Option<(i32, usize)> {
    if h.len() <= at {
        return None;
    }
    let from = at.min(h.len().checked_sub(8)?);
    let word = u64::from_le_bytes(*h[from..].first_chunk::<8>()?) >> (8 * (at - from));
    let lanes = word ^ digits::ZEROS;
    let n = digits::not_digits(lanes).trailing_zeros() / 8;
    if n == 0 {
        return None;
    }
    // Lanes past the digits are cleared, so a short fraction reads as one padded with zeros.
    let kept = lanes & (u64::MAX >> (64 - 8 * n));
    let value = i32::try_from(digits::value(kept)).unwrap_or_default() * 10;
    let n = usize::try_from(n).ok()?;
    if n < 8 {
        return Some((value, n));
    }
    // A ninth digit counts and the digits after it are dropped.
    let more = &h[at + 8..];
    let extra = more.iter().take_while(|b| b.is_ascii_digit()).count();
    let ninth = more
        .first()
        .filter(|_| extra > 0)
        .map_or(0, |&b| i32::from(b - b'0'));
    Some((value + ninth, 8 + extra))
}

/// Eight ASCII digits as digit values, one to a byte, or none where a byte is not a digit.
#[inline(always)]
const fn digit_lanes(b: &[u8; 8]) -> Option<u64> {
    let lanes = u64::from_le_bytes(*b) ^ digits::ZEROS;
    if digits::not_digits(lanes) != 0 {
        std::hint::cold_path();
        return None;
    }
    Some(lanes)
}

/// The digits of a second a count of `mag` in `unit` has: 0 for seconds, 3, 6 or 9 for the finer
/// units, with [`EpochUnit::Auto`] sized by `mag`. None for the Windows units and for the 18-digit
/// count `Auto` leaves to be named.
#[inline(always)]
pub(super) fn second_digits(unit: EpochUnit, neg: bool, mag: u64) -> Option<usize> {
    Some(match unit {
        EpochUnit::Seconds => 0,
        EpochUnit::Millis => 3,
        EpochUnit::Micros => 6,
        EpochUnit::Auto if mag <= 1_000_000_000_000 => 0,
        EpochUnit::Auto if mag <= 1_000_000_000_000_000 => 3,
        EpochUnit::Auto if !neg && (EIGHTEEN_DIGITS..1_000_000_000_000_000_000).contains(&mag) => {
            return None;
        }
        EpochUnit::Auto if mag <= 1_000_000_000_000_000_000 => 6,
        EpochUnit::Nanos | EpochUnit::Auto => 9,
        EpochUnit::FileTime
        | EpochUnit::DotNetTicks
        | EpochUnit::WebKit
        | EpochUnit::Cocoa
        | EpochUnit::HfsPlus
        | EpochUnit::Excel1904
        | EpochUnit::JulianDay
        | EpochUnit::ModifiedJulianDay
        | EpochUnit::OleDate => return None,
    })
}

/// `mag` units of `digits` second digits and `frac` nanoseconds past them, negated when `neg`, as
/// the general reader places them. None where that has an error to give.
#[inline(always)]
fn at_scale(neg: bool, mag: u64, digits: usize, frac: u64) -> Option<Timestamp> {
    let (second, sub) = match digits {
        0 => (mag, 0),
        3 => (mag / 1_000, mag % 1_000 * 1_000_000),
        6 => (mag / 1_000_000, mag % 1_000_000 * 1_000),
        _ => (mag / 1_000_000_000, mag % 1_000_000_000),
    };
    let second = i64::try_from(second).ok()?;
    let nanos = i32::try_from(sub + frac).ok()?;
    if neg {
        Timestamp::new(-second, -nanos).ok()
    } else {
        Timestamp::new(second, nanos).ok()
    }
}

/// `n` whole units of one size, built by the constructor `from` for that unit. `range` is the
/// constructor's own bounds and is tested first, so the call builds no error and a read that fails
/// here keeps no registers live across one.
#[inline(always)]
fn whole(
    n: i64,
    range: (i64, i64),
    from: fn(i64) -> Result<Timestamp, jiff::Error>,
) -> Option<Timestamp> {
    if n < range.0 || n > range.1 {
        return None;
    }
    from(n).ok()
}

/// Whether `n` is inside `-2^K..2^K`, by an add and a shift where a range test takes two constants.
#[inline(always)]
const fn within<const K: u32>(n: i64) -> bool {
    n.cast_unsigned().wrapping_add(1 << K) >> (K + 1) == 0
}

/// Whether `-2^K..2^K` lies inside `range`.
const fn window_inside<const K: u32>(range: (i64, i64)) -> bool {
    range.0 <= -(1 << K) && (1 << K) <= range.1
}

/// `n` in a unit whose range holds `-2^K..2^K`: a count inside that window by its constructor
/// alone, and any other by [`whole`]'s exact test of `range`.
#[inline(always)]
fn windowed<const K: u32>(
    n: i64,
    range: (i64, i64),
    from: fn(i64) -> Result<Timestamp, jiff::Error>,
) -> Option<Timestamp> {
    debug_assert!(window_inside::<K>(range));
    if within::<K>(n) {
        return from(n).ok();
    }
    std::hint::cold_path();
    whole(n, range, from)
}

/// jiff's range in seconds, milliseconds and microseconds.
#[inline(always)]
fn second_range() -> (i64, i64) {
    (Timestamp::MIN.as_second(), Timestamp::MAX.as_second())
}

#[inline(always)]
fn milli_range() -> (i64, i64) {
    (
        Timestamp::MIN.as_millisecond(),
        Timestamp::MAX.as_millisecond(),
    )
}

#[inline(always)]
fn micro_range() -> (i64, i64) {
    (
        Timestamp::MIN.as_microsecond(),
        Timestamp::MAX.as_microsecond(),
    )
}

/// `n` seconds, milliseconds or microseconds since 1970-01-01, by jiff's constructor for the unit.
/// Each needs none of `Timestamp::new`'s balancing of the signs of its two parts.
#[inline(always)]
fn seconds(n: i64) -> Option<Timestamp> {
    windowed::<37>(n, second_range(), Timestamp::from_second)
}

#[inline(always)]
fn millis(n: i64) -> Option<Timestamp> {
    windowed::<47>(n, milli_range(), Timestamp::from_millisecond)
}

#[inline(always)]
fn micros(n: i64) -> Option<Timestamp> {
    windowed::<57>(n, micro_range(), Timestamp::from_microsecond)
}

/// [`at_scale`] for a positive `mag` of units with no fraction, by jiff's constructor for the unit
/// where it has one. `mag` is never negative, so the exact range test is one compare already.
#[inline(always)]
fn at_whole(mag: u64, digits: usize) -> Option<Timestamp> {
    match digits {
        0 => whole(
            i64::try_from(mag).ok()?,
            second_range(),
            Timestamp::from_second,
        ),
        3 => whole(
            i64::try_from(mag).ok()?,
            milli_range(),
            Timestamp::from_millisecond,
        ),
        6 => whole(
            i64::try_from(mag).ok()?,
            micro_range(),
            Timestamp::from_microsecond,
        ),
        _ => at_scale(false, mag, digits, 0),
    }
}

/// `f` as sign, whole part, fraction and the places the fraction has, where the text `{}` prints
/// for it is that decimal. None for NaN, an infinity, a double with more places than its band
/// keeps and a double from 2^53 up, which the general reader takes.
///
/// A band keeps 6 places below 2^33, 3 below 2^43 and none below 2^53. In each, doubles are
/// closer together than the last place, so at most one count reads back as `f`.
#[inline(always)]
fn decimal_of(f: f64) -> Option<(bool, u64, u64, usize)> {
    let a = f.abs();
    let (count, pow, places) = if let Some(m) = float::micros(a) {
        (m, 1_000_000, 6)
    } else if let Some(m) = float::thousandths(a) {
        (m, 1_000, 3)
    } else {
        (float::whole(a)?, 1, 0)
    };
    let count = u64::try_from(count).ok()?;
    Some((f.is_sign_negative(), count / pow, count % pow, places))
}

/// An integer a record holds, as the instant [`parse_value`](super::parse_value) reads from its
/// printed digits, where this settles it. None leaves the value to the general reader, errors
/// included: a Windows unit, `Auto`'s 18-digit count and an instant out of jiff's range.
#[inline(always)]
pub(super) fn count_int(unit: EpochUnit, n: i64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    let (neg, mag) = (n < 0, n.unsigned_abs());
    at_scale(neg, mag, second_digits(unit, neg, mag)?, 0)
}

/// [`count_int`] for an unsigned integer.
#[inline(always)]
pub(super) fn count_uint(unit: EpochUnit, n: u64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    at_scale(false, n, second_digits(unit, false, n)?, 0)
}

/// [`count_int`] for a float, which the kernel takes where it is a short decimal. Any other float
/// is the general reader's.
#[inline(always)]
pub(super) fn count_float(unit: EpochUnit, f: f64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    let (neg, whole, frac, places) = decimal_of(f)?;
    let digits = second_digits(unit, neg, whole)?;
    // The unit keeps `9 - digits` places of the fraction, as the text reader does.
    let kept = 9 - digits;
    let frac = if kept >= places {
        frac * POW10[kept - places]
    } else {
        frac / POW10[places - kept]
    };
    at_scale(neg, whole, digits, frac)
}

/// [`count_int`] for a count a caller holds with its unit: seconds, milliseconds and microseconds by
/// jiff's constructor for the unit, and nanoseconds and `Auto` behind a bit test. None for any other
/// unit, for a count past jiff's range, for a negative nanosecond count and for the 18-digit `Auto`
/// count, which [`count_int`] and the general reader name.
///
/// The hints put the seconds test first and keep the range test of each unit behind its own unit
/// test, so a count in another unit pays for none of them. Nanoseconds and `Auto` aren't arms of
/// the match, because a fourth and fifth arm make the compiler turn the tests into a jump table
/// that costs the milliseconds and microseconds counts five instructions.
#[inline(always)]
pub(super) fn whole_int(unit: EpochUnit, n: i64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    match unit {
        EpochUnit::Seconds => seconds(n),
        EpochUnit::Millis => {
            std::hint::cold_path();
            millis(n)
        }
        EpochUnit::Micros => {
            std::hint::cold_path();
            micros(n)
        }
        _ => {
            std::hint::cold_path();
            rest_int(unit, n)
        }
    }
}

/// [`whole_int`] for an unsigned integer, by [`at_whole`]'s one compare. The conversion to a signed
/// count follows the unit test, so a count in another unit doesn't pay for it.
#[inline(always)]
pub(super) fn whole_uint(unit: EpochUnit, n: u64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    match unit {
        EpochUnit::Seconds => at_whole(n, 0),
        EpochUnit::Millis => {
            std::hint::cold_path();
            at_whole(n, 3)
        }
        EpochUnit::Micros => {
            std::hint::cold_path();
            at_whole(n, 6)
        }
        _ => {
            std::hint::cold_path();
            rest_int(unit, i64::try_from(n).ok()?)
        }
    }
}

/// The units [`whole_int`] reads past its three arms, as the bits of a mask.
const REST: u32 = (1 << EpochUnit::Nanos as u32) | (1 << EpochUnit::Auto as u32);

/// The instant of a count in nanoseconds or sized by `Auto`, and none for any other unit.
#[inline(always)]
fn rest_int(unit: EpochUnit, n: i64) -> Option<Timestamp> {
    if (1_u32 << (unit as u32)) & REST == 0 {
        return None;
    }
    if matches!(unit, EpochUnit::Nanos) {
        nanos_whole(n)
    } else {
        sized(n)
    }
}

/// `n` nanoseconds since 1970-01-01, where `n` isn't negative: every such count is inside jiff's
/// range. None for a negative count, which [`count_int`] reads.
#[inline(always)]
fn nanos_whole(n: i64) -> Option<Timestamp> {
    if n < 0 {
        std::hint::cold_path();
        return None;
    }
    stamp_of(n / 1_000_000_000, i32::try_from(n % 1_000_000_000).ok()?)
}

/// A count under [`EpochUnit::Auto`]: the unit its size implies, read by that unit's constructor.
#[inline(always)]
fn sized(n: i64) -> Option<Timestamp> {
    match second_digits(EpochUnit::Auto, n < 0, n.unsigned_abs())? {
        0 => seconds(n),
        3 => millis(n),
        6 => micros(n),
        _ => nanos_whole(n),
    }
}

/// [`gate_float`] by a unit, for a caller that has no reader to hold the count: seconds first, then
/// milliseconds, and any other unit is left to [`count_float`]. The unit is tested as two compares
/// where the gate jumps on a count.
#[inline(always)]
pub(super) fn whole_float(unit: EpochUnit, f: f64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    match unit {
        EpochUnit::Seconds => float_seconds(f),
        EpochUnit::Millis => {
            std::hint::cold_path();
            float_millis(f)
        }
        _ => {
            std::hint::cold_path();
            None
        }
    }
}

/// A float of seconds below 2^33 with six places or fewer, as the count of microseconds it is.
#[inline(always)]
fn float_seconds(f: f64) -> Option<Timestamp> {
    Timestamp::from_microsecond(float::micros(f)?).ok()
}

/// A float of milliseconds with three places or fewer, as the count of microseconds it is.
#[inline(always)]
fn float_millis(f: f64) -> Option<Timestamp> {
    Timestamp::from_microsecond(float::thousandths(f)?).ok()
}

/// The number the digits `h` spell, read with no call so its caller saves no registers for one.
#[inline(always)]
fn spelt(h: &[u8]) -> Option<u64> {
    digits_8_16(head_lanes(h)?, h)
}

/// [`whole_int`], [`whole_uint`] or [`whole_float`] of a value, an integer tested for first, and
/// digits as text read as the number they spell.
#[inline(always)]
pub(super) fn whole_value(unit: EpochUnit, value: &Value<'_>) -> Option<Timestamp> {
    if let Value::Int(n) = *value {
        return whole_int(unit, n);
    }
    // Without the hint the kinds become one jump table, which costs an integer eight instructions.
    std::hint::cold_path();
    match *value {
        Value::UInt(n) => whole_uint(unit, n),
        Value::Float(f) => whole_float(unit, f),
        Value::Str(ref text) => whole_uint(unit, spelt(text.as_bytes())?),
        _ => None,
    }
}

/// [`whole_value`] by a reader's `count`, of a value that isn't a [`Value::Int`].
#[inline(always)]
pub(super) fn gate_other(count: Count, value: &Value<'_>) -> Option<Timestamp> {
    match *value {
        Value::UInt(n) => gate_uint(count, n),
        Value::Float(f) => gate_float(count, f),
        Value::Str(ref text) if !matches!(count, Count::None) => {
            gate_uint(count, spelt(text.as_bytes())?)
        }
        _ => None,
    }
}

/// What a reader whose first format is a count reads a number by, worked out when the reader is
/// built. Every variant has an arm in [`gate_int`] and [`gate_uint`], so the jump on it tests no
/// range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Count {
    None,
    Seconds,
    Millis,
    Micros,
    Nanos,
    Auto,
}

impl Count {
    pub(super) const fn of(unit: EpochUnit) -> Self {
        match unit {
            EpochUnit::Seconds => Self::Seconds,
            EpochUnit::Millis => Self::Millis,
            EpochUnit::Micros => Self::Micros,
            EpochUnit::Nanos => Self::Nanos,
            EpochUnit::Auto => Self::Auto,
            _ => Self::None,
        }
    }
}

/// An integer a reader holds under `count`, as the instant [`count_int`] reads. None leaves it to
/// the reader's walk.
///
/// A jump on `count` costs every count five instructions. A chain of tests with seconds first saves
/// seconds two and costs nanoseconds and `Auto` six to ten more.
#[inline(always)]
pub(super) fn gate_int(count: Count, n: i64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    match count {
        Count::None => None,
        Count::Seconds => seconds(n),
        Count::Millis => millis(n),
        Count::Micros => micros(n),
        Count::Nanos => nanos_whole(n),
        Count::Auto => sized(n),
    }
}

/// [`gate_int`] for an unsigned integer, by [`at_whole`]'s one compare.
#[inline(always)]
pub(super) fn gate_uint(count: Count, n: u64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    match count {
        Count::None => None,
        Count::Seconds => at_whole(n, 0),
        Count::Millis => at_whole(n, 3),
        Count::Micros => at_whole(n, 6),
        Count::Nanos => nanos_whole(i64::try_from(n).ok()?),
        Count::Auto => sized(i64::try_from(n).ok()?),
    }
}

/// [`gate_int`] for a float, which the gate takes where it is a short decimal of seconds below
/// 2^33 or of milliseconds below 2^43. Seconds are tested first, as a float of seconds is the
/// commoner count.
#[inline(always)]
pub(super) fn gate_float(count: Count, f: f64) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    match count {
        Count::Seconds => float_seconds(f),
        Count::Millis => {
            std::hint::cold_path();
            float_millis(f)
        }
        _ => {
            std::hint::cold_path();
            None
        }
    }
}

/// [`count_int`], [`count_uint`] and [`count_float`] for a value of any kind: none for anything
/// that isn't a number.
pub(super) fn count_value(unit: EpochUnit, value: &Value<'_>) -> Option<Timestamp> {
    match *value {
        Value::Int(n) => count_int(unit, n),
        Value::UInt(n) => count_uint(unit, n),
        Value::Float(f) => count_float(unit, f),
        _ => None,
    }
}

/// The first eight digits of `h` as digit values, one to a byte, or none where `h` is shorter or a
/// byte isn't a digit.
#[inline(always)]
pub(super) fn head_lanes(h: &[u8]) -> Option<u64> {
    digit_lanes(h.first_chunk::<8>()?)
}

/// The number `h` spells, where it is 8 to 16 digits to the end of the text and `head` is
/// [`head_lanes`] of it: the first eight bytes and the last eight, which overlap where there are
/// fewer than sixteen. None leaves any other text to the general reader: a sign, a fraction or a
/// count of another length.
#[inline(always)]
pub(super) fn digits_8_16(head: u64, h: &[u8]) -> Option<u64> {
    if !on() {
        return None;
    }
    let len = h.len();
    if !(8..=16).contains(&len) {
        return None;
    }
    // The last word's first `16 - len` lanes are the head's last, so they are cleared.
    let tail = digit_lanes(h.last_chunk::<8>()?)?
        & u64::MAX
            .checked_shl(u32::try_from(8 * (16 - len)).ok()?)
            .unwrap_or(0);
    Some(digits::value(head) * POW10[len - 8] + digits::value(tail))
}

/// The instant of the epoch count `h` that [`digits_8_16`] reads.
#[allow(
    clippy::inline_always,
    reason = "a second caller made the compiler keep it out of line, which cost `read_epoch` 32 instructions"
)]
#[inline(always)]
pub(super) fn count_text(head: u64, h: &[u8], unit: EpochUnit) -> Option<Timestamp> {
    let whole = digits_8_16(head, h)?;
    at_whole(whole, second_digits(unit, false, whole)?)
}

/// The instant of the epoch count `h` with a fraction, where `head` is [`head_lanes`] of it and the
/// whole part is 8 to 15 digits with no sign: the first eight digits are `head`, the next word holds
/// the rest of them and the point, and the digits after it are in that word too where the text is
/// 16 bytes or fewer, or are read by [`fraction`]. A unit keeps the places of the fraction that are
/// finer than itself, to the nanosecond, as the general reader does. None leaves any other text to
/// [`count_decimal`] and the general reader.
#[allow(
    clippy::inline_always,
    reason = "`epoch_fraction` is its one caller, and a call between them copies the instant through memory"
)]
#[inline(always)]
pub(super) fn count_fraction(head: u64, h: &[u8], unit: EpochUnit) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    let len = h.len();
    // Eight digits, a point and a digit at the least.
    if len < 10 {
        return None;
    }
    // The bytes from 8 on, eight of them or the last eight shifted down where fewer remain. The
    // shift fills with zeros, which aren't digits.
    let word = if len <= 16 {
        u64::from_le_bytes(*h.last_chunk::<8>()?) >> (8 * (16 - len))
    } else {
        u64::from_le_bytes(*h[8..].first_chunk::<8>()?)
    };
    let lanes = word ^ digits::ZEROS;
    let more = digits::not_digits(lanes).trailing_zeros() / 8;
    if more >= 8 || (lanes >> (8 * more)) & 0xFF != u64::from(b'.' ^ b'0') {
        return None;
    }
    // The digits before the point as the last of a word, with zeros ahead of them.
    let kept = lanes & !(u64::MAX << (8 * more));
    let tail = kept.checked_shl(8 * (8 - more)).unwrap_or(0);
    let shift = 8 * more;
    let more = usize::try_from(more).ok()?;
    let whole = digits::value(head) * POW10[more] + digits::value(tail);
    let at = 8 + more + 1;
    let (frac, places) = if len <= 16 {
        let rest = ((word >> shift) >> 8) ^ digits::ZEROS;
        let n = digits::not_digits(rest).trailing_zeros() / 8;
        if n == 0 {
            return None;
        }
        (
            digits::value(rest & (u64::MAX >> (64 - 8 * n))) * 10,
            usize::try_from(n).ok()?,
        )
    } else {
        let (frac, places) = fraction(h, at)?;
        (u64::try_from(frac).ok()?, places)
    };
    if at + places != len {
        return None;
    }
    let (second, nanos) = match second_digits(unit, false, whole)? {
        0 => (whole, frac),
        3 => (whole / 1_000, whole % 1_000 * 1_000_000 + frac / 1_000),
        6 => (
            whole / 1_000_000,
            whole % 1_000_000 * 1_000 + frac / 1_000_000,
        ),
        _ => (whole / 1_000_000_000, whole % 1_000_000_000),
    };
    stamp_of(i64::try_from(second).ok()?, i32::try_from(nanos).ok()?)
}

/// The instant of the epoch count `h`: an optional sign, up to 19 whole digits, and a point and the
/// digits of a fraction where it has one, to the end of the text. A unit keeps the places of the
/// fraction that are finer than itself, to the nanosecond, and drops the rest as the general reader
/// does. None leaves any other text to it: an exponent, a point with no digit after it and every
/// error.
#[inline(never)]
pub(super) fn count_decimal(h: &[u8], unit: EpochUnit) -> Option<Timestamp> {
    if !on() {
        return None;
    }
    let (neg, text) = match h {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, h),
    };
    let point = text.iter().position(|&b| b == b'.').unwrap_or(text.len());
    let mag = digits::read(&text[..point])?;
    let places = second_digits(unit, neg, mag)?;
    let fraction = text.get(point + 1..).unwrap_or_default();
    let (kept, dropped) = fraction.split_at(fraction.len().min(9 - places));
    let frac = if kept.is_empty() {
        0
    } else {
        digits::read(kept)?
    };
    if text.ends_with(b".") || !dropped.iter().all(u8::is_ascii_digit) {
        return None;
    }
    at_scale(neg, mag, places, frac * POW10[9 - places - kept.len()])
}

#[inline(never)]
fn ymd_hms(
    format: &TimeFormat,
    input: &[u8],
    kernel: Kernel,
    d: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    let Kernel::YmdHms { date, split } = kernel else {
        return general(format, input, d);
    };
    let Some(w) = <&[u8; 19]>::try_from(input)
        .ok()
        .and_then(|b| head19(b, date, split))
    else {
        return general(format, input, d);
    };
    conclude(format, input, d, w, Zone::Default(d))
}

#[inline(never)]
fn ymd_hms_fraction(
    format: &TimeFormat,
    input: &[u8],
    kernel: Kernel,
    d: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    let Kernel::YmdHmsFraction {
        date,
        split,
        mark,
        digits,
        tail,
    } = kernel
    else {
        return general(format, input, d);
    };
    let Some((head, [first, ..])) = input.split_first_chunk::<19>() else {
        return general(format, input, d);
    };
    let Some(mut w) = head19(head, date, split) else {
        return general(format, input, d);
    };
    let Some((nanos, n)) = fraction(input, FRACTION_AT) else {
        return general(format, input, d);
    };
    let fits = match digits {
        Digits::Any => n <= 9,
        Digits::Exact(k) => n == usize::from(k),
    };
    let after = &input[FRACTION_AT + n..];
    let ended = match tail {
        Tail::End => after.is_empty(),
        Tail::Zulu => after == b"Z",
    };
    if *first != mark || !fits || !ended {
        return general(format, input, d);
    }
    w.nanos = nanos;
    conclude(format, input, d, w, Zone::Default(d))
}

#[inline(never)]
fn ymd_hms_zone(
    format: &TimeFormat,
    input: &[u8],
    kernel: Kernel,
    d: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    let Kernel::YmdHmsZone { date, split } = kernel else {
        return general(format, input, d);
    };
    let Some((head, [b' ', name @ ..])) = input.split_first_chunk::<19>() else {
        return general(format, input, d);
    };
    // No zone that is one offset is longer than four letters, so a longer name skips the lookup.
    if name.len() > 4 {
        return general(format, input, d);
    }
    let (Some(w), Some(off)) = (head19(head, date, split), super::java::fixed_zone(name)) else {
        return general(format, input, d);
    };
    conclude(format, input, d, w, Zone::Text(off))
}

/// With a field out of range, the formats that read this layout disagree on whether that error or
/// a missing year comes first, so their general readers answer.
#[cold]
#[inline(never)]
fn no_year(
    format: &TimeFormat,
    input: &[u8],
    d: &TimeDefaults,
    e: TimeError,
    day: i64,
    (hour, minute, second): (i64, i64, i64),
) -> Result<Stamp, TimeError> {
    if (1..=31).contains(&day) & (hour < 24) & (minute < 60) & (second <= 60) {
        Err(e)
    } else {
        general(format, input, d)
    }
}

#[inline(never)]
fn syslog15(format: &TimeFormat, input: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
    let Ok(b) = <&[u8; 15]>::try_from(input) else {
        return general(format, input, d);
    };
    if (b[3] != b' ') | (b[6] != b' ') {
        return general(format, input, d);
    }
    let day = if b[4] == b' ' {
        two(b'0', b[5])
    } else {
        two(b[4], b[5])
    };
    let (Some(month), Some(day), Some((hour, minute, second))) = (
        month_of(b[0], b[1], b[2]),
        day,
        b[7..].first_chunk::<8>().and_then(clock),
    ) else {
        return general(format, input, d);
    };
    let (Ok(m), Ok(dd)) = (i8::try_from(month), i8::try_from(day)) else {
        return general(format, input, d);
    };
    // The year comes first, so a stamp with none to take is `NoYear` whatever else is wrong.
    let year = match year_for(d, None, m, dd) {
        Ok(year) => i64::from(year),
        Err(e) => return no_year(format, input, d, e, day, (hour, minute, second)),
    };
    let w = Wall {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos: 0,
    };
    conclude(format, input, d, w, Zone::Default(d))
}

/// The offset of `hh` hours and `mm` minutes, negative for a `-` sign, up to 23:59.
#[inline(always)]
fn offset_of(sign: u8, hh: i64, mm: i64) -> Option<Offset> {
    if hh > 23 || mm > 59 {
        return None;
    }
    let secs = i32::try_from((hh * 60 + mm) * 60).ok()?;
    Offset::from_seconds(if sign == b'-' { -secs } else { secs }).ok()
}

/// A `+hh:mm` or `-hh:mm` offset up to 23:59 that ends `h`, read as the last word of it: after the
/// sign byte, four digit lanes and a colon lane, laid out as `head16` lays out a head.
#[inline(always)]
pub(super) fn offset_colon(sign: u8, h: &[u8]) -> Option<Offset> {
    let word = u64::from_le_bytes(*h.last_chunk::<8>()?) ^ 0x3030_3A30_3000_0000;
    let bad = (word.wrapping_add(0x0606_0006_0600_0000) | word) & 0xF0F0_FFF0_F000_0000;
    if bad != 0 {
        std::hint::cold_path();
        return None;
    }
    let pairs = (word & 0xFFFF_FFFF_FF00_0000).wrapping_mul(PAIR);
    offset_of(sign, byte(pairs, 32), byte(pairs, 56))
}

/// A `+hhmm` or `-hhmm` offset up to 23:59 that ends `h`, read as the last word of it.
#[inline(always)]
fn offset_plain(sign: u8, h: &[u8]) -> Option<Offset> {
    let word = u64::from_le_bytes(*h.last_chunk::<8>()?) ^ 0x3030_3030_0000_0000;
    let bad = (word.wrapping_add(0x0606_0606_0000_0000) | word) & 0xF0F0_F0F0_0000_0000;
    if bad != 0 {
        std::hint::cold_path();
        return None;
    }
    let pairs = (word & 0xFFFF_FFFF_0000_0000).wrapping_mul(PAIR);
    offset_of(sign, byte(pairs, 40), byte(pairs, 56))
}

/// A `+hhmm` or `-hhmm` offset up to 23:59.
#[inline(always)]
pub(super) fn offset_hhmm(sign: u8, hh: [u8; 2], mm: [u8; 2]) -> Option<Offset> {
    offset_of(sign, two(hh[0], hh[1])?, two(mm[0], mm[1])?)
}

#[inline(never)]
fn clf26(format: &TimeFormat, input: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
    let Ok(b) = <&[u8; 26]>::try_from(input) else {
        return general(format, input, d);
    };
    if (b[2] != b'/')
        | (b[6] != b'/')
        | (b[11] != b':')
        | (b[20] != b' ')
        | !matches!(b[21], b'+' | b'-')
    {
        return general(format, input, d);
    }
    let (Some(day), Some(month), Some(year), Some((hour, minute, second))) = (
        two(b[0], b[1]),
        month_of(b[3], b[4], b[5]),
        four([b[7], b[8], b[9], b[10]]),
        b[12..].first_chunk::<8>().and_then(clock),
    ) else {
        return general(format, input, d);
    };
    let w = Wall {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos: 0,
    };
    // The formats that read this layout rank a bad offset and a bad date differently, so a bad offset
    // goes to the general reader.
    let Some(off) = offset_plain(b[21], input) else {
        return general(format, input, d);
    };
    conclude(format, input, d, w, Zone::Text(off))
}

/// The offset of an obsolete zone name in the upper case: `UT`, `GMT`, the North American zones
/// and a military letter, which RFC 2822 reads as UTC.
const fn obsolete_zone(zone: &[u8]) -> Option<Offset> {
    let hours = match zone {
        b"UT" | b"GMT" | [b'A'..=b'I' | b'K'..=b'Z'] => 0,
        b"EDT" => -4,
        b"EST" | b"CDT" => -5,
        b"CST" | b"MDT" => -6,
        b"MST" | b"PDT" => -7,
        b"PST" => -8,
        _ => return None,
    };
    Some(Offset::constant(hours))
}

#[inline(never)]
fn rfc2822_fixed(format: &TimeFormat, input: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
    let Some((b, zone)) = input.split_first_chunk::<26>() else {
        return general(format, input, d);
    };
    let numeric = match *zone {
        [sign @ (b'+' | b'-'), _, _, _, m1] if m1.is_ascii_digit() => Some(sign),
        _ => None,
    };
    if (b[3] != b',')
        | (b[4] != b' ')
        | (b[7] != b' ')
        | (b[11] != b' ')
        | (b[16] != b' ')
        | (b[25] != b' ')
    {
        return general(format, input, d);
    }
    let off = numeric.map_or_else(|| obsolete_zone(zone), |sign| offset_plain(sign, input));
    let (
        Some(off),
        Some(weekday),
        Some(day),
        Some(month),
        Some(year),
        Some((hour, minute, second)),
    ) = (
        off,
        weekday_of(b[0], b[1], b[2]),
        two(b[5], b[6]),
        month_of(b[8], b[9], b[10]),
        four([b[12], b[13], b[14], b[15]]),
        b[17..].first_chunk::<8>().and_then(clock),
    )
    else {
        return general(format, input, d);
    };
    let w = Wall {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos: 0,
    };
    let placed = match instant(w, Zone::Text(off)) {
        Ok(placed) => placed,
        Err(Refusal::Date) => return date_range(w.month),
        Err(Refusal::Time) => return time_range(w.hour, w.minute),
        Err(Refusal::Other) => return general(format, input, d),
    };
    // 1970-01-01 was a Thursday. A weekday the date doesn't have is left to the general reader.
    let local = placed.timestamp.as_second() + i64::from(off.seconds());
    if (local.div_euclid(86_400) + 4).rem_euclid(7) == weekday {
        Ok(placed.stamp())
    } else {
        general(format, input, d)
    }
}

/// The head of an ISO text, `YYYY-MM-DD`, a join at byte 10 the caller has tested, then `HH:MM`,
/// as year, month, day, hour and minute.
#[inline(always)]
pub(super) fn iso_head(h: &[u8]) -> Option<(i64, i64, i64, i64, i64)> {
    head16(h.first_chunk::<16>()?, b'-')
}

/// A test's view of the kernels: a switch that leaves the general readers alone, and a count of
/// the texts each kernel took.
#[cfg(test)]
pub(super) mod probe {
    use std::cell::Cell;

    /// What a read went through. A text whose tail the ISO reader takes without a loop counts
    /// `IsoTail` as well as `IsoHead`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in crate::sub::field::time) enum Id {
        IsoHead,
        YmdHms,
        YmdHmsFraction,
        YmdHmsZone,
        Syslog15,
        Clf26,
        Rfc2822Fixed,
        IsoTail,
    }

    /// How many [`Id`]s there are.
    pub(in crate::sub::field::time) const IDS: usize = 8;

    thread_local! {
        static OFF: Cell<bool> = const { Cell::new(false) };
        static HITS: Cell<[u32; IDS]> = const { Cell::new([0; IDS]) };
        static MISSED: Cell<bool> = const { Cell::new(false) };
    }

    pub(in crate::sub::field::time) fn miss() {
        MISSED.set(true);
    }

    pub(in crate::sub::field::time) fn forget_miss() {
        MISSED.set(false);
    }

    pub(in crate::sub::field::time) fn missed() -> bool {
        MISSED.get()
    }

    pub(in crate::sub::field::time) fn enabled() -> bool {
        !OFF.get()
    }

    pub(in crate::sub::field::time) fn count(id: Id) {
        let mut hits = HITS.get();
        hits[id as usize] += 1;
        HITS.set(hits);
    }

    pub(in crate::sub::field::time) fn hits() -> [u32; IDS] {
        HITS.get()
    }

    pub(in crate::sub::field::time) fn reset() {
        HITS.set([0; IDS]);
    }

    pub(in crate::sub::field::time) fn without_kernels<T>(f: impl FnOnce() -> T) -> T {
        let was = OFF.replace(true);
        let out = f();
        OFF.set(was);
        out
    }
}
