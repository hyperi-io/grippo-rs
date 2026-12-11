// Project:   grippo
// File:      crates/grippo/src/sub/field/time/kernel.rs
// Purpose:   Straight-line readers for the common timestamp layouts, tried ahead of a format's general reader
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A kernel reads one fixed layout from bytes at fixed positions and places it by integer
//! arithmetic. It answers [`Read::Hit`] with the stamp the general reader gives, [`Read::Miss`]
//! for any text it doesn't recognise, which the format's general reader then reads untouched, or
//! [`Read::ProvenReject`] for a field out of range, where the general reader refuses in the same
//! category.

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
use jiff::tz::{Offset, TimeZone};
use jiff_core::civil::Date;

use super::{POW10, Stamp, TimeDefaults, TimeError, check_fields, year_for};

/// What a kernel made of a text.
pub(super) enum Read {
    Hit(Stamp),
    Miss,
    ProvenReject(TimeError),
}

impl Read {
    /// The kernel's answer, or none where the general reader has to read the text.
    #[inline(always)]
    pub(super) fn answer(self) -> Option<Result<Stamp, TimeError>> {
        match self {
            Self::Hit(stamp) => Some(Ok(stamp)),
            Self::ProvenReject(e) => Some(Err(e)),
            Self::Miss => None,
        }
    }

    /// The kernel's answer, or `general`'s where the kernel missed.
    #[inline(always)]
    pub(super) fn or_else(
        self,
        general: impl FnOnce() -> Result<Stamp, TimeError>,
    ) -> Result<Stamp, TimeError> {
        match self {
            Self::Hit(stamp) => Ok(stamp),
            Self::ProvenReject(e) => Err(e),
            Self::Miss => general(),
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
    /// `Mmm dd HH:mm:ss`, the day padded with a space.
    Syslog15,
    /// `dd/Mmm/yyyy:HH:mm:ss +hhmm`.
    Clf26,
    /// `Www, dd Mmm yyyy HH:mm:ss GMT` and the same with `+hhmm`.
    Rfc2822Fixed,
}

impl Kernel {
    /// Read `input` as this layout.
    #[inline]
    pub(super) fn read(self, input: &[u8], d: &TimeDefaults) -> Read {
        #[cfg(test)]
        {
            if !probe::enabled() {
                return Read::Miss;
            }
        }
        let read = match self {
            Self::YmdHms { date, split } => ymd_hms(input, date, split, d),
            Self::YmdHmsFraction {
                date,
                split,
                mark,
                digits,
                tail,
            } => ymd_hms_fraction(input, (date, split, mark), digits, tail, d),
            Self::Syslog15 => syslog15(input, d),
            Self::Clf26 => clf26(input),
            Self::Rfc2822Fixed => rfc2822_fixed(input),
        };
        #[cfg(test)]
        {
            if matches!(read, Read::Hit(_)) {
                probe::count(self.id());
            }
        }
        read
    }

    #[cfg(test)]
    pub(super) const fn id(self) -> probe::Id {
        match self {
            Self::YmdHms { .. } => probe::Id::YmdHms,
            Self::YmdHmsFraction { .. } => probe::Id::YmdHmsFraction,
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
}

impl Kernel {
    /// The kernel for a format that is exactly `elems`, or none: a date's fields joined by one of
    /// `-`, `/` and `.`, `T` or a space, then `HH:mm:ss`, and at most a fraction and a `Z`.
    pub(super) fn for_elems(elems: &[Elem]) -> Option<Self> {
        use Elem::{Day, Fraction, Hour, Lit, Minute, Month, Second, Space, Year};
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
            _ => None,
        }
    }

    /// The kernel for a strptime format in jiff's dialect: plain `%Y %m %d %H %M %S`, `%F`, `%T`,
    /// `%f` with or without a width, and literal bytes.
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
                b'd' => elems.push(Elem::Day),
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

/// Two ASCII digits.
#[inline(always)]
fn two(a: u8, b: u8) -> Option<i64> {
    let (a, b) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'));
    (a < 10 && b < 10).then(|| i64::from(a) * 10 + i64::from(b))
}

/// Four ASCII digits.
#[inline(always)]
fn four(b: [u8; 4]) -> Option<i64> {
    Some(two(b[0], b[1])? * 100 + two(b[2], b[3])?)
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

/// The instant of `w` in `zone`, by integer arithmetic where the zone is fixed. `None` for a field
/// out of range, an instant out of jiff's range and a named zone jiff can't place, so the caller
/// has the general reader give the error.
#[inline(always)]
pub(super) fn instant(w: Wall, zone: Zone<'_>) -> Option<Stamp> {
    // A leap second reads as 59, as the general readers read it.
    let second = if w.second == 60 { 59 } else { w.second };
    if !((0..24).contains(&w.hour) & (0..60).contains(&w.minute) & (0..60).contains(&second)) {
        return None;
    }
    let date = Date::new(
        i16::try_from(w.year).ok()?,
        i8::try_from(w.month).ok()?,
        i8::try_from(w.day).ok()?,
    )
    .ok()?;
    let local = i64::from(date.to_unix_epoch_day().day()) * 86_400
        + w.hour * 3_600
        + w.minute * 60
        + second;
    let at = |off: Offset| Timestamp::new(local - i64::from(off.seconds()), w.nanos).ok();
    match zone {
        Zone::Text(off) => Some(Stamp::zoned(at(off)?, off)),
        Zone::Default(d) => match fixed(&d.zone) {
            Some(off) => Some(Stamp::zone_less(at(off)?)),
            None => in_named(&d.zone, w, second),
        },
    }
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

/// `w` in a named zone, which jiff places by the zone's rules. Kept apart so the arithmetic path
/// holds one copy of civil construction.
#[inline(never)]
fn in_named(zone: &TimeZone, w: Wall, second: i64) -> Option<Stamp> {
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
    zone.to_timestamp(dt).ok().map(Stamp::zone_less)
}

/// What a kernel makes of fields `instant` refused: a field out of range is the error the general
/// reader's range check gives, and anything else is left to it.
#[cold]
#[inline(never)]
fn refuse(w: Wall) -> Read {
    let second = if w.second == 60 { 59 } else { w.second };
    match check_fields(w.year, w.month, w.day, (w.hour, w.minute, second)) {
        Err(e) => Read::ProvenReject(e),
        Ok(()) => Read::Miss,
    }
}

#[inline(always)]
fn conclude(w: Wall, zone: Zone<'_>) -> Read {
    instant(w, zone).map_or_else(|| refuse(w), Read::Hit)
}

/// `YYYY-MM-DD`, `HH:MM` and `:SS`, with `date` and `split` between them, as fields.
#[inline(always)]
fn head19(b: &[u8; 19], date: u8, split: u8) -> Option<Wall> {
    if (b[4] != date) | (b[7] != date) | (b[10] != split) | (b[13] != b':') | (b[16] != b':') {
        return None;
    }
    Some(Wall {
        year: four([b[0], b[1], b[2], b[3]])?,
        month: two(b[5], b[6])?,
        day: two(b[8], b[9])?,
        hour: two(b[11], b[12])?,
        minute: two(b[14], b[15])?,
        second: two(b[17], b[18])?,
        nanos: 0,
    })
}

fn ymd_hms(input: &[u8], date: u8, split: u8, d: &TimeDefaults) -> Read {
    let Ok(b) = <&[u8; 19]>::try_from(input) else {
        return Read::Miss;
    };
    head19(b, date, split).map_or(Read::Miss, |w| conclude(w, Zone::Default(d)))
}

fn ymd_hms_fraction(
    input: &[u8],
    (date, split, mark): (u8, u8, u8),
    digits: Digits,
    tail: Tail,
    d: &TimeDefaults,
) -> Read {
    let Some((head, [first, rest @ ..])) = input.split_first_chunk::<19>() else {
        return Read::Miss;
    };
    let Some(mut w) = head19(head, date, split) else {
        return Read::Miss;
    };
    let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let fits = match digits {
        Digits::Any => (1..=9).contains(&n),
        Digits::Exact(k) => n == usize::from(k),
    };
    let after = &rest[n..];
    let ended = match tail {
        Tail::End => after.is_empty(),
        Tail::Zulu => after == b"Z",
    };
    if *first != mark || !fits || !ended {
        return Read::Miss;
    }
    w.nanos = fraction(&rest[..n]);
    conclude(w, Zone::Default(d))
}

/// Up to nine fraction digits as nanoseconds. The caller has checked they are digits.
#[inline(always)]
fn fraction(digits: &[u8]) -> i32 {
    let n = digits.len().min(9);
    let scaled = digits[..n]
        .iter()
        .fold(0_u64, |v, &b| v * 10 + u64::from(b - b'0'))
        * POW10[9 - n];
    i32::try_from(scaled).unwrap_or(0)
}

fn syslog15(input: &[u8], d: &TimeDefaults) -> Read {
    let Ok(b) = <&[u8; 15]>::try_from(input) else {
        return Read::Miss;
    };
    if (b[3] != b' ') | (b[6] != b' ') | (b[9] != b':') | (b[12] != b':') {
        return Read::Miss;
    }
    let day = if b[4] == b' ' {
        two(b'0', b[5])
    } else {
        two(b[4], b[5])
    };
    let (Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        month_of(b[0], b[1], b[2]),
        day,
        two(b[7], b[8]),
        two(b[10], b[11]),
        two(b[13], b[14]),
    ) else {
        return Read::Miss;
    };
    let (Ok(m), Ok(dd)) = (i8::try_from(month), i8::try_from(day)) else {
        return Read::Miss;
    };
    // The year comes first, so a stamp with none to take is `NoYear` whatever else is wrong.
    let year = match year_for(d, m, dd) {
        Ok(year) => i64::from(year),
        Err(e) => return Read::ProvenReject(e),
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
    conclude(w, Zone::Default(d))
}

/// A `+hhmm` or `-hhmm` offset up to 23:59.
#[inline(always)]
fn offset_hhmm(sign: u8, hh: [u8; 2], mm: [u8; 2]) -> Option<Offset> {
    let (hh, mm) = (two(hh[0], hh[1])?, two(mm[0], mm[1])?);
    if hh > 23 || mm > 59 {
        return None;
    }
    let secs = i32::try_from((hh * 60 + mm) * 60).ok()?;
    Offset::from_seconds(if sign == b'-' { -secs } else { secs }).ok()
}

fn clf26(input: &[u8]) -> Read {
    let Ok(b) = <&[u8; 26]>::try_from(input) else {
        return Read::Miss;
    };
    if (b[2] != b'/')
        | (b[6] != b'/')
        | (b[11] != b':')
        | (b[14] != b':')
        | (b[17] != b':')
        | (b[20] != b' ')
        | !matches!(b[21], b'+' | b'-')
    {
        return Read::Miss;
    }
    let (Some(day), Some(month), Some(year), Some(hour), Some(minute), Some(second)) = (
        two(b[0], b[1]),
        month_of(b[3], b[4], b[5]),
        four([b[7], b[8], b[9], b[10]]),
        two(b[12], b[13]),
        two(b[15], b[16]),
        two(b[18], b[19]),
    ) else {
        return Read::Miss;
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
    // The date and clock are held to their ranges before the offset, as the general reader does.
    let Some(off) = offset_hhmm(b[21], [b[22], b[23]], [b[24], b[25]]) else {
        return refuse(w);
    };
    conclude(w, Zone::Text(off))
}

/// Whether `input` ends in a zone [`Kernel::Rfc2822Fixed`] reads: exactly `GMT`, or a sign and four
/// digits. A zone name or a military letter fails this on its length and last bytes, so the text
/// goes to the general reader with no kernel call.
#[inline(always)]
pub(super) fn imf_zone_fits(input: &[u8]) -> bool {
    match input.len() {
        29 => input.ends_with(b"GMT"),
        31 => matches!(input[26], b'+' | b'-') && input[30].is_ascii_digit(),
        _ => false,
    }
}

fn rfc2822_fixed(input: &[u8]) -> Read {
    let Some((b, zone)) = input.split_first_chunk::<26>() else {
        return Read::Miss;
    };
    let numeric = match *zone {
        [b'G', b'M', b'T'] => None,
        [sign @ (b'+' | b'-'), h0, h1, m0, m1] if m1.is_ascii_digit() => {
            Some((sign, [h0, h1], [m0, m1]))
        }
        _ => return Read::Miss,
    };
    if (b[3] != b',')
        | (b[4] != b' ')
        | (b[7] != b' ')
        | (b[11] != b' ')
        | (b[16] != b' ')
        | (b[19] != b':')
        | (b[22] != b':')
        | (b[25] != b' ')
    {
        return Read::Miss;
    }
    let off = match numeric {
        None => Offset::UTC,
        Some((sign, hh, mm)) => {
            let Some(off) = offset_hhmm(sign, hh, mm) else {
                return Read::Miss;
            };
            off
        }
    };
    let (Some(weekday), Some(day), Some(month), Some(year), Some(hour), Some(minute), Some(second)) = (
        weekday_of(b[0], b[1], b[2]),
        two(b[5], b[6]),
        month_of(b[8], b[9], b[10]),
        four([b[12], b[13], b[14], b[15]]),
        two(b[17], b[18]),
        two(b[20], b[21]),
        two(b[23], b[24]),
    ) else {
        return Read::Miss;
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
    let Some(stamp) = instant(w, Zone::Text(off)) else {
        return refuse(w);
    };
    // 1970-01-01 was a Thursday. A weekday the date doesn't have is left to the general reader.
    let local = stamp.timestamp.as_second() + i64::from(off.seconds());
    if (local.div_euclid(86_400) + 4).rem_euclid(7) == weekday {
        Read::Hit(stamp)
    } else {
        Read::Miss
    }
}

/// The head of an ISO text, `YYYY-MM-DD`, then `T` (or `t` or a space where `loose`), then
/// `HH:MM`, as year, month, day, hour and minute.
#[inline(always)]
pub(super) fn iso_head(h: &[u8], loose: bool) -> Option<(i64, i64, i64, i64, i64)> {
    let b = h.first_chunk::<16>()?;
    let joined = b[10] == b'T' || (loose && matches!(b[10], b't' | b' '));
    if (b[4] != b'-') | (b[7] != b'-') | (b[13] != b':') | !joined {
        return None;
    }
    Some((
        four([b[0], b[1], b[2], b[3]])?,
        two(b[5], b[6])?,
        two(b[8], b[9])?,
        two(b[11], b[12])?,
        two(b[14], b[15])?,
    ))
}

/// A test's view of the kernels: a switch that leaves the general readers alone, and a count of
/// the texts each kernel took.
#[cfg(test)]
pub(super) mod probe {
    use std::cell::Cell;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in crate::sub::field::time) enum Id {
        IsoHead,
        YmdHms,
        YmdHmsFraction,
        Syslog15,
        Clf26,
        Rfc2822Fixed,
    }

    thread_local! {
        static OFF: Cell<bool> = const { Cell::new(false) };
        static HITS: Cell<[u32; 6]> = const { Cell::new([0; 6]) };
    }

    pub(in crate::sub::field::time) fn enabled() -> bool {
        !OFF.get()
    }

    pub(in crate::sub::field::time) fn count(id: Id) {
        let mut hits = HITS.get();
        hits[id as usize] += 1;
        HITS.set(hits);
    }

    /// The hits so far, by `Id`'s order.
    pub(in crate::sub::field::time) fn hits() -> [u32; 6] {
        HITS.get()
    }

    pub(in crate::sub::field::time) fn reset() {
        HITS.set([0; 6]);
    }

    /// Run `f` with the kernels off.
    pub(in crate::sub::field::time) fn without_kernels<T>(f: impl FnOnce() -> T) -> T {
        let was = OFF.replace(true);
        let out = f();
        OFF.set(was);
        out
    }
}
