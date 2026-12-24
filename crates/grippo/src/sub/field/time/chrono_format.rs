// Project:   grippo
// File:      crates/grippo/src/sub/field/time/chrono_format.rs
// Purpose:   Strptime formats read exactly as chrono 0.4.45 reads them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED
//
// Ported from chrono 0.4.45, src/format/strftime.rs, parse.rs, scan.rs and parsed.rs, which are
// MIT OR Apache-2.0, Copyright (c) 2014 Kang Seonghoon and contributors, with portions
// Copyright (c) 2015 John Nagle. The MIT notice is in LICENSES/chrono-MIT.txt.

//! The format grammar, the reader and the date and time rules of chrono's
//! `format::parse` with `StrftimeItems`, on jiff's types.
//!
//! A format is cut into items once, as `StrftimeItems` cuts it. Reading runs
//! the items over the text into a [`Parsed`] of optional fields, each set
//! with chrono's range and conflict checks, and the fields then make a date
//! and a time as `Parsed::to_naive_datetime_with_offset` makes them. Text
//! that names an offset is `Parsed::to_datetime`, and text that names none is
//! `Parsed::to_datetime_with_timezone` in the defaults' zone, which is how
//! VRL's `parse_timestamp` reads a format.
//!
//! Dates here are proleptic Gregorian over chrono's years, -262143 to 262142.
//! An instant has to be one jiff holds, years -9999 to 9999, so a year
//! beyond that reads in chrono and is out of range here.

use std::ops::RangeInclusive;

use jiff::civil::DateTime;
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::{SignedDuration, Timestamp};

use super::{FormatError, RangeError, Stamp, TimeDefaults, TimeError, nanos};
use crate::sub::field::field::{MONTHS, WEEKDAYS, abbreviation, ending};

type Res<T> = Result<T, Fail>;

/// Why a read failed, as chrono's `ParseErrorKind` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    OutOfRange,
    Impossible,
    NotEnough,
    Invalid,
    TooShort,
    TooLong,
}

impl From<Fail> for TimeError {
    fn from(fail: Fail) -> Self {
        match fail {
            Fail::Invalid | Fail::TooShort | Fail::TooLong => {
                Self::Shape("a timestamp chrono's strptime reads")
            }
            Fail::OutOfRange => Self::Range(RangeError::Field),
            Fail::Impossible => Self::Range(RangeError::Impossible),
            Fail::NotEnough => Self::Range(RangeError::Incomplete),
        }
    }
}

/// A format as `StrftimeItems` cuts it, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChronoFormat {
    format: String,
    items: Vec<Item>,
}

impl ChronoFormat {
    /// The format as written.
    #[must_use]
    pub fn format(&self) -> &str {
        &self.format
    }

    /// The items the format was cut into.
    #[doc(hidden)]
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    pub(super) fn build(format: &str) -> Result<Self, FormatError> {
        Ok(Self {
            format: format.to_owned(),
            items: cut(format)?,
        })
    }

    #[inline(never)]
    pub(super) fn parse(&self, input: &[u8], defaults: &TimeDefaults) -> Result<Stamp, TimeError> {
        let text = std::str::from_utf8(input)
            .map_err(|_| TimeError::Shape("a timestamp chrono's strptime reads"))?;
        let mut parsed = Parsed::default();
        if !read(&mut parsed, text, &self.items)?.is_empty() {
            return Err(Fail::TooLong.into());
        }
        Ok(parsed.stamp(&defaults.zone)?)
    }
}

/// One piece of a format. The grok date matcher lowers these to a regex.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum Item {
    Literal(String),
    /// Any run of white space, whatever the format held.
    Space,
    Number(Number),
    Name(Name),
    /// `%p` and `%P`, which read alike.
    Meridiem,
    /// `%3f`, `%6f` and `%9f`: exactly that many digits and no dot.
    Fraction(usize),
    /// `%.f`, `%.3f`, `%.6f` and `%.9f`: an optional dot, then all the digits
    /// up to nine, or exactly that many.
    DotFraction(Option<usize>),
    /// `%Z`: skips what isn't white space and sets nothing.
    ZoneName,
    Zone(Zone),
    /// The `T`, `t` or space `%+` takes between date and time.
    DateTimeSeparator,
    /// The `UTC` or offset that ends `%+`.
    RfcZone,
}

/// A numeric field and the setter it feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Number {
    Year,
    YearDiv100,
    YearMod100,
    IsoYear,
    IsoYearMod100,
    Quarter,
    Month,
    Day,
    WeekFromSun,
    WeekFromMon,
    IsoWeek,
    DaysFromSun,
    WeekdayFromMon,
    Ordinal,
    Hour,
    Hour12,
    Minute,
    Second,
    /// `%f`: a count of nanoseconds, not a fraction.
    Nanosecond,
    Timestamp,
}

impl Number {
    /// The most digits it reads, and whether it takes a sign.
    const fn shape(self) -> (usize, bool) {
        match self {
            Self::Year | Self::IsoYear => (4, true),
            Self::Quarter | Self::DaysFromSun | Self::WeekdayFromMon => (1, false),
            Self::Ordinal => (3, false),
            Self::Nanosecond => (9, false),
            Self::Timestamp => (usize::MAX, false),
            _ => (2, false),
        }
    }

    /// Sets its field of `p`, held to chrono's range for it.
    fn set(self, p: &mut Parsed, v: i64) -> Res<()> {
        const ANY: RangeInclusive<i64> = i64::MIN..=i64::MAX;
        match self {
            Self::Year => set(&mut p.year, v, ANY),
            Self::YearDiv100 => set(&mut p.year_div_100, v, 0..=i64::MAX),
            Self::YearMod100 => set(&mut p.year_mod_100, v, 0..=99),
            Self::IsoYear => set(&mut p.isoyear, v, ANY),
            Self::IsoYearMod100 => set(&mut p.isoyear_mod_100, v, 0..=99),
            Self::Quarter => set(&mut p.quarter, v, 1..=4),
            Self::Month => set(&mut p.month, v, 1..=12),
            Self::Day => set(&mut p.day, v, 1..=31),
            Self::WeekFromSun => set(&mut p.week_from_sun, v, 0..=53),
            Self::WeekFromMon => set(&mut p.week_from_mon, v, 0..=53),
            Self::IsoWeek => set(&mut p.isoweek, v, 1..=53),
            Self::DaysFromSun if v == 0 => set(&mut p.weekday, 6, ANY),
            Self::DaysFromSun => set(&mut p.weekday, v - 1, 0..=5),
            Self::WeekdayFromMon => set(&mut p.weekday, v - 1, 0..=6),
            Self::Ordinal => set(&mut p.ordinal, v, 1..=366),
            Self::Hour => {
                set(&mut p.hour_div_12, v.div_euclid(12), 0..=1)?;
                set(&mut p.hour_mod_12, v.rem_euclid(12), ANY)
            }
            Self::Hour12 if v == 12 => set(&mut p.hour_mod_12, 0, ANY),
            Self::Hour12 => set(&mut p.hour_mod_12, v, 1..=11),
            Self::Minute => set(&mut p.minute, v, 0..=59),
            // 60 is a leap second.
            Self::Second => set(&mut p.second, v, 0..=60),
            Self::Nanosecond => set(&mut p.nanosecond, v, 0..=999_999_999),
            Self::Timestamp => set(&mut p.timestamp, v, ANY),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Name {
    ShortMonth,
    LongMonth,
    ShortWeekday,
    LongWeekday,
}

/// How an offset reads: `%z`, `%:z`, `%::z` and `%:::z` all read one way, and
/// `%#z` also takes `Z` and hours alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Zone {
    Numeric,
    Permissive,
}

const fn num(number: Number) -> Item {
    Item::Number(number)
}

/// The digits a `%3f`, `%6f` or `%9f` reads, from its `3`, `6` or `9`.
const fn digits_of(width: char) -> usize {
    match width {
        '3' => 3,
        '6' => 6,
        _ => 9,
    }
}

/// The next character of `rest`, taken off it.
fn take(rest: &mut &str) -> Option<char> {
    let c = rest.chars().next()?;
    *rest = &rest[c.len_utf8()..];
    Some(c)
}

/// `format` cut into items, or the first specifier chrono has no item for.
fn cut(format: &str) -> Result<Vec<Item>, FormatError> {
    let mut items = Vec::new();
    let mut rest = format;
    while let Some(c) = rest.chars().next() {
        let cut = if c == '%' {
            let (added, after) = specifier(rest)?;
            items.extend(added);
            rest.len() - after.len()
        } else if c.is_whitespace() {
            items.push(Item::Space);
            rest.find(|c: char| !c.is_whitespace())
                .unwrap_or(rest.len())
        } else {
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '%')
                .unwrap_or(rest.len());
            items.push(Item::Literal(rest[..end].to_owned()));
            end
        };
        rest = &rest[cut..];
    }
    Ok(items)
}

/// The items of the specifier that opens `original`, and the text after it.
fn specifier(original: &str) -> Result<(Vec<Item>, &str), FormatError> {
    let bad =
        |rest: &str| FormatError::Directive(original[..original.len() - rest.len()].to_owned());
    let mut rest = &original[1..];
    let first = take(&mut rest).ok_or_else(|| bad(rest))?;
    let pad = matches!(first, '-' | '0' | '_');
    let alternate = first == '#';
    let spec = if pad || alternate {
        take(&mut rest).ok_or_else(|| bad(rest))?
    } else {
        first
    };
    if alternate && spec != 'z' {
        return Err(bad(rest));
    }
    let items = match spec {
        'A' => vec![Item::Name(Name::LongWeekday)],
        'B' => vec![Item::Name(Name::LongMonth)],
        'C' => vec![num(Number::YearDiv100)],
        'D' | 'x' => cut("%m/%d/%y")?,
        'F' => cut("%Y-%m-%d")?,
        'G' => vec![num(Number::IsoYear)],
        'H' | 'k' => vec![num(Number::Hour)],
        'I' | 'l' => vec![num(Number::Hour12)],
        'M' => vec![num(Number::Minute)],
        'P' | 'p' => vec![Item::Meridiem],
        'R' => cut("%H:%M")?,
        'S' => vec![num(Number::Second)],
        'T' | 'X' => cut("%H:%M:%S")?,
        'U' => vec![num(Number::WeekFromSun)],
        'V' => vec![num(Number::IsoWeek)],
        'W' => vec![num(Number::WeekFromMon)],
        'Y' => vec![num(Number::Year)],
        'Z' => vec![Item::ZoneName],
        'a' => vec![Item::Name(Name::ShortWeekday)],
        'b' | 'h' => vec![Item::Name(Name::ShortMonth)],
        'c' => cut("%a %b %d %T %Y")?,
        'd' | 'e' => vec![num(Number::Day)],
        'f' => vec![num(Number::Nanosecond)],
        'g' => vec![num(Number::IsoYearMod100)],
        'j' => vec![num(Number::Ordinal)],
        'm' => vec![num(Number::Month)],
        'n' | 't' => vec![Item::Space],
        'q' => vec![num(Number::Quarter)],
        'r' => cut("%I:%M:%S %p")?,
        's' => vec![num(Number::Timestamp)],
        'u' => vec![num(Number::WeekdayFromMon)],
        'v' => cut("%d-%b-%Y")?,
        'w' => vec![num(Number::DaysFromSun)],
        'y' => vec![num(Number::YearMod100)],
        'z' => vec![Item::Zone(if alternate {
            Zone::Permissive
        } else {
            Zone::Numeric
        })],
        '+' => {
            let mut items = cut("%Y -%m -%d")?;
            items.push(Item::DateTimeSeparator);
            items.extend(cut("%H :%M :%S%.f ")?);
            items.push(Item::RfcZone);
            items
        }
        ':' => {
            let tail = ["::z", ":z", "z"]
                .iter()
                .find(|tail| rest.starts_with(**tail))
                .map(|tail| tail.len())
                .ok_or_else(|| bad(rest))?;
            rest = &rest[tail..];
            vec![Item::Zone(Zone::Numeric)]
        }
        '.' => match take(&mut rest) {
            Some('f') => vec![Item::DotFraction(None)],
            Some(d @ ('3' | '6' | '9')) if take(&mut rest) == Some('f') => {
                vec![Item::DotFraction(Some(digits_of(d)))]
            }
            _ => return Err(bad(rest)),
        },
        d @ ('3' | '6' | '9') => {
            if take(&mut rest) != Some('f') {
                return Err(bad(rest));
            }
            vec![Item::Fraction(digits_of(d))]
        }
        '%' => vec![Item::Literal("%".to_owned())],
        _ => return Err(bad(rest)),
    };
    // A padding flag fits only a single numeric item.
    if pad && !matches!(items.as_slice(), [Item::Number(_)]) {
        return Err(bad(rest));
    }
    Ok((items, rest))
}

/// `items` read from `s` into `p`, and what is left of `s`.
fn read<'s>(p: &mut Parsed, mut s: &'s str, items: &[Item]) -> Res<&'s str> {
    for item in items {
        match item {
            Item::Literal(text) => {
                if s.len() < text.len() {
                    return Err(Fail::TooShort);
                }
                s = s.strip_prefix(text.as_str()).ok_or(Fail::Invalid)?;
            }
            Item::Space => s = s.trim_start(),
            Item::Number(number) => {
                let (width, signed) = number.shape();
                s = s.trim_start();
                let (rest, v) = match (signed, s.strip_prefix('-'), s.strip_prefix('+')) {
                    (true, Some(digits), _) => {
                        let (rest, v) = scan_number(digits, 1, usize::MAX)?;
                        (rest, 0_i64.checked_sub(v).ok_or(Fail::OutOfRange)?)
                    }
                    (true, None, Some(digits)) => scan_number(digits, 1, usize::MAX)?,
                    _ => scan_number(s, 1, width)?,
                };
                s = rest;
                number.set(p, v)?;
            }
            Item::Name(name) => {
                let long = matches!(name, Name::LongMonth | Name::LongWeekday);
                let (rest, at) = match name {
                    Name::ShortMonth | Name::LongMonth => named(s, &MONTHS, long)?,
                    Name::ShortWeekday | Name::LongWeekday => named(s, &WEEKDAYS, long)?,
                };
                s = rest;
                match name {
                    Name::ShortMonth | Name::LongMonth => Number::Month.set(p, at + 1)?,
                    Name::ShortWeekday | Name::LongWeekday => Number::DaysFromSun.set(p, at)?,
                }
            }
            Item::Meridiem => {
                let [a, m, ..] = s.as_bytes() else {
                    return Err(Fail::TooShort);
                };
                let pm = match (a | 32, m | 32) {
                    (b'a', b'm') => false,
                    (b'p', b'm') => true,
                    _ => return Err(Fail::Invalid),
                };
                set(&mut p.hour_div_12, i64::from(pm), 0..=1)?;
                s = &s[2..];
            }
            Item::Fraction(digits) => {
                let (rest, nanos) = nanosecond_fixed(s, *digits)?;
                Number::Nanosecond.set(p, nanos)?;
                s = rest;
            }
            Item::DotFraction(digits) => {
                if let Some(after) = s.strip_prefix('.') {
                    let (rest, nanos) = match digits {
                        Some(n) => nanosecond_fixed(after, *n)?,
                        None => nanosecond(after)?,
                    };
                    Number::Nanosecond.set(p, nanos)?;
                    s = rest;
                }
            }
            Item::ZoneName => s = s.trim_start_matches(|c: char| !c.is_whitespace()),
            Item::Zone(zone) => {
                let permissive = matches!(zone, Zone::Permissive);
                let (rest, offset) = timezone_offset(s.trim_start(), permissive, permissive)?;
                set(&mut p.offset, offset, i64::MIN..=i64::MAX)?;
                s = rest;
            }
            Item::DateTimeSeparator => {
                s = match s.as_bytes().first() {
                    Some(b't' | b'T' | b' ') => &s[1..],
                    Some(_) => return Err(Fail::Invalid),
                    None => return Err(Fail::TooShort),
                };
            }
            Item::RfcZone => {
                s = s.trim_start();
                let (rest, offset) =
                    if s.len() >= 3 && s.as_bytes()[..3].eq_ignore_ascii_case(b"UTC") {
                        (&s[3..], 0)
                    } else {
                        timezone_offset(s, true, false)?
                    };
                set(&mut p.offset, offset, i64::MIN..=i64::MAX)?;
                s = rest;
            }
        }
    }
    Ok(s)
}

/// At least `min` and at most `max` digits as a number, and the text after them.
fn scan_number(s: &str, min: usize, max: usize) -> Res<(&str, i64)> {
    let bytes = s.as_bytes();
    if bytes.len() < min {
        return Err(Fail::TooShort);
    }
    let mut n = 0_i64;
    for (i, &c) in bytes.iter().take(max).enumerate() {
        if !c.is_ascii_digit() {
            return if i < min {
                Err(Fail::Invalid)
            } else {
                Ok((&s[i..], n))
            };
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(i64::from(c - b'0')))
            .ok_or(Fail::OutOfRange)?;
    }
    Ok((&s[max.min(bytes.len())..], n))
}

/// One to nine digits as a fraction of a second, in nanoseconds. Digits past
/// the ninth are skipped.
fn nanosecond(s: &str) -> Res<(&str, i64)> {
    let (rest, _) = scan_number(s, 1, 9)?;
    let read = &s.as_bytes()[..s.len() - rest.len()];
    Ok((
        rest.trim_start_matches(|c: char| c.is_ascii_digit()),
        nanos(read).into(),
    ))
}

/// Exactly `digits` digits as a fraction of a second, in nanoseconds.
fn nanosecond_fixed(s: &str, digits: usize) -> Res<(&str, i64)> {
    let (rest, _) = scan_number(s, digits, digits)?;
    Ok((rest, nanos(&s.as_bytes()[..digits]).into()))
}

/// The place in `names` of the one the first three letters of `s` spell, in any case, and what
/// follows it in `s`: past the whole name when `long` and it's there in full.
fn named<'s>(s: &'s str, names: &[&str], long: bool) -> Res<(&'s str, i64)> {
    let head = s.as_bytes().get(..3).ok_or(Fail::TooShort)?;
    let (at, name) = (0..)
        .zip(names)
        .find(|(_, name)| head.eq_ignore_ascii_case(abbreviation(name).as_bytes()))
        .ok_or(Fail::Invalid)?;
    let rest = &s[3..];
    Ok((
        if long {
            without(rest, ending(name))
        } else {
            rest
        },
        at,
    ))
}

/// `s` without `end` at its start, in any case, when it has it.
fn without<'s>(s: &'s str, end: &str) -> &'s str {
    match s.as_bytes().get(..end.len()) {
        Some(head) if head.eq_ignore_ascii_case(end.as_bytes()) => &s[end.len()..],
        _ => s,
    }
}

/// A numeric offset in seconds: a sign (`-` also as U+2212), two digits of hours up to 99, any
/// colons and white space, and two digits of minutes up to 59. `Z` reads too with `zulu`, and
/// hours alone with `missing_minutes`. Seconds never do.
fn timezone_offset(s: &str, zulu: bool, missing_minutes: bool) -> Res<(&str, i64)> {
    if zulu && matches!(s.as_bytes().first(), Some(b'Z' | b'z')) {
        return Ok((&s[1..], 0));
    }
    let sign = s.chars().next().ok_or(Fail::TooShort)?;
    if !matches!(sign, '+' | '-' | '\u{2212}') {
        return Err(Fail::Invalid);
    }
    let (s, hours) = scan_number(&s[sign.len_utf8()..], 2, 2)?;
    let s = s.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
    let (s, minutes) = if s.is_empty() && missing_minutes {
        (s, 0)
    } else {
        scan_number(s, 2, 2)?
    };
    if minutes > 59 {
        return Err(Fail::OutOfRange);
    }
    let seconds = hours * 3600 + minutes * 60;
    Ok((s, if sign == '+' { seconds } else { -seconds }))
}

/// Sets `field` to `v`, refused outside `range` or where the field holds another value.
fn set<T: TryFrom<i64> + PartialEq>(
    field: &mut Option<T>,
    v: i64,
    range: RangeInclusive<i64>,
) -> Res<()> {
    let new = Some(v)
        .filter(|v| range.contains(v))
        .and_then(|v| T::try_from(v).ok())
        .ok_or(Fail::OutOfRange)?;
    if field.as_ref().is_some_and(|old| *old != new) {
        return Err(Fail::Impossible);
    }
    *field = Some(new);
    Ok(())
}

#[derive(Debug, Clone, Default)]
struct Parsed {
    year: Option<i32>,
    year_div_100: Option<i32>,
    year_mod_100: Option<i32>,
    isoyear: Option<i32>,
    isoyear_mod_100: Option<i32>,
    quarter: Option<u32>,
    month: Option<u32>,
    week_from_sun: Option<u32>,
    week_from_mon: Option<u32>,
    isoweek: Option<u32>,
    /// From Monday at 0.
    weekday: Option<u32>,
    ordinal: Option<u32>,
    day: Option<u32>,
    hour_div_12: Option<u32>,
    hour_mod_12: Option<u32>,
    minute: Option<u32>,
    second: Option<u32>,
    nanosecond: Option<u32>,
    timestamp: Option<i64>,
    offset: Option<i32>,
}

impl Parsed {
    /// The date the fields give, as days since 1970-01-01, with every date
    /// field checked against it.
    fn to_naive_date(&self) -> Res<i64> {
        let given_year = resolve_year(self.year, self.year_div_100, self.year_mod_100)?;
        let given_isoyear = resolve_year(self.isoyear, None, self.isoyear_mod_100)?;
        let days = if let (Some(year), Some(month), Some(day)) = (given_year, self.month, self.day)
        {
            from_ymd(year, month, day)
        } else if let (Some(year), Some(ordinal)) = (given_year, self.ordinal) {
            from_yo(year, ordinal)
        } else if let (Some(year), Some(weekday), Some(week)) =
            (given_year, self.weekday, self.week_from_sun)
        {
            Some(resolve_week_date(year, week, weekday, SUNDAY)?)
        } else if let (Some(year), Some(weekday), Some(week)) =
            (given_year, self.weekday, self.week_from_mon)
        {
            Some(resolve_week_date(year, week, weekday, MONDAY)?)
        } else if let (Some(isoyear), Some(week), Some(weekday)) =
            (given_isoyear, self.isoweek, self.weekday)
        {
            from_isoywd(isoyear, week, weekday)
        } else {
            return Err(Fail::NotEnough);
        };
        let days = days.ok_or(Fail::OutOfRange)?;
        let d = ymd(days);
        let same_ymd = {
            let (div, rem) = if d.year >= 0 {
                (Some(d.year / 100), Some(d.year % 100))
            } else {
                (None, None)
            };
            self.year.unwrap_or(d.year) == d.year
                && self.year_div_100.or(div) == div
                && self.year_mod_100.or(rem) == rem
                && self.month.unwrap_or(d.month) == d.month
                && self.day.unwrap_or(d.day) == d.day
        };
        let same_isoweek = {
            let (isoyear, isoweek) = d.iso_week();
            let rem = (isoyear >= 0).then_some(isoyear % 100);
            self.isoyear.unwrap_or(isoyear) == isoyear
                && self.isoyear_mod_100.or(rem) == rem
                && self.isoweek.unwrap_or(isoweek) == isoweek
                && self.weekday.unwrap_or(d.weekday) == d.weekday
        };
        let same_ordinal = {
            let from_sun = d.weeks_from(SUNDAY);
            let from_mon = d.weeks_from(MONDAY);
            self.ordinal.unwrap_or(d.ordinal) == d.ordinal
                && self.week_from_sun.unwrap_or(from_sun) == from_sun
                && self.week_from_mon.unwrap_or(from_mon) == from_mon
        };
        let same_quarter = self.quarter.is_none_or(|q| q == d.quarter());
        if !(same_ymd && same_isoweek && same_ordinal && same_quarter) {
            return Err(Fail::Impossible);
        }
        Ok(days)
    }

    /// The time of day the fields give, as seconds into the day and
    /// nanoseconds. A leap second is the last second and a billion more
    /// nanoseconds.
    fn to_naive_time(&self) -> Res<(u32, u32)> {
        let hour = self.hour_div_12.ok_or(Fail::NotEnough)? * 12
            + self.hour_mod_12.ok_or(Fail::NotEnough)?;
        let minute = self.minute.ok_or(Fail::NotEnough)?;
        let (second, mut nano) = match self.second.unwrap_or(0) {
            v @ 0..=59 => (v, 0),
            60 => (59, 1_000_000_000),
            _ => return Err(Fail::OutOfRange),
        };
        nano += match self.nanosecond {
            Some(v) if self.second.is_some() => v,
            Some(_) => return Err(Fail::NotEnough),
            None => 0,
        };
        Ok((hour * 3600 + minute * 60 + second, nano))
    }

    /// The date and time the fields give, with `offset` taken as the
    /// timestamp's. Without a date or a time, a timestamp fills them in.
    fn to_naive_datetime_with_offset(&self, offset: i32) -> Res<Naive> {
        let date = self.to_naive_date();
        let time = self.to_naive_time();
        let (date, time) = match (date, time) {
            (Ok(days), Ok((second_of_day, nano))) => {
                let secs = days * 86_400 + i64::from(second_of_day);
                if let Some(given) = self.timestamp {
                    let timestamp = secs - i64::from(offset);
                    if given != timestamp && !(nano >= 1_000_000_000 && given == timestamp + 1) {
                        return Err(Fail::Impossible);
                    }
                }
                return Ok(Naive { secs, nano });
            }
            other => other,
        };
        let Some(timestamp) = self.timestamp else {
            return Err(date.err().or_else(|| time.err()).unwrap_or(Fail::NotEnough));
        };
        match (date, time) {
            (Err(Fail::OutOfRange), _) | (_, Err(Fail::OutOfRange)) => {
                return Err(Fail::OutOfRange);
            }
            (Err(Fail::Impossible), _) | (_, Err(Fail::Impossible)) => {
                return Err(Fail::Impossible);
            }
            _ => {}
        }
        let mut secs = timestamp
            .checked_add(i64::from(offset))
            .ok_or(Fail::OutOfRange)?;
        if !in_range(secs.div_euclid(86_400)) {
            return Err(Fail::OutOfRange);
        }
        let mut parsed = self.clone();
        if parsed.second == Some(60) {
            match secs.rem_euclid(60) {
                59 => {}
                0 => secs -= 1,
                _ => return Err(Fail::Impossible),
            }
        } else {
            Number::Second.set(&mut parsed, secs.rem_euclid(60))?;
        }
        let day = ymd(secs.div_euclid(86_400));
        let into_day = secs.rem_euclid(86_400);
        Number::Year.set(&mut parsed, i64::from(day.year))?;
        Number::Ordinal.set(&mut parsed, i64::from(day.ordinal))?;
        Number::Hour.set(&mut parsed, into_day / 3600)?;
        Number::Minute.set(&mut parsed, into_day % 3600 / 60)?;
        let days = parsed.to_naive_date()?;
        let (second_of_day, nano) = parsed.to_naive_time()?;
        Ok(Naive {
            secs: days * 86_400 + i64::from(second_of_day),
            nano,
        })
    }

    /// The instant the fields give. Fields with an offset are
    /// `Parsed::to_datetime`, and fields with none are placed in `zone` as
    /// `Parsed::to_datetime_with_timezone` places them.
    fn stamp(&self, zone: &TimeZone) -> Res<Stamp> {
        if let Some(offset) = self.offset {
            let naive = self.to_naive_datetime_with_offset(offset)?;
            if offset.unsigned_abs() >= 86_400 {
                return Err(Fail::OutOfRange);
            }
            let utc = naive.secs - i64::from(offset);
            let at = Timestamp::from_nanosecond(
                i128::from(utc) * 1_000_000_000 + i128::from(naive.nano),
            )
            .map_err(|_| Fail::OutOfRange)?;
            let named = jiff::tz::Offset::from_seconds(offset).map_err(|_| Fail::OutOfRange)?;
            return Ok(Stamp::zoned(at, named));
        }
        let guessed = match self.timestamp {
            Some(timestamp) => {
                let nano =
                    i32::try_from(self.nanosecond.unwrap_or(0)).map_err(|_| Fail::OutOfRange)?;
                let at = Timestamp::new(timestamp, nano).map_err(|_| Fail::OutOfRange)?;
                zone.to_offset(at).seconds()
            }
            None => 0,
        };
        let naive = self.to_naive_datetime_with_offset(guessed)?;
        let local = naive.civil().ok_or(Fail::OutOfRange)?;
        let placed = zone.to_ambiguous_timestamp(local);
        match placed.offset() {
            AmbiguousOffset::Unambiguous { offset } => placed
                .unambiguous()
                .map(|at| Stamp::zone_less(at, offset))
                .map_err(|_| Fail::OutOfRange),
            AmbiguousOffset::Fold { .. } => Err(Fail::NotEnough),
            AmbiguousOffset::Gap { .. } => Err(Fail::Impossible),
        }
    }
}

/// A year from a full year and a century and a year of it, as chrono reads
/// them, or from a two-digit year alone, which 70 to 99 put in the 1900s.
fn resolve_year(y: Option<i32>, q: Option<i32>, r: Option<i32>) -> Res<Option<i32>> {
    match (y, q, r) {
        (y, None, None) => Ok(y),
        (Some(y), q, r @ (Some(0..=99) | None)) => {
            if y < 0 {
                return Err(Fail::Impossible);
            }
            let (q_, r_) = (y / 100, y % 100);
            if q.unwrap_or(q_) == q_ && r.unwrap_or(r_) == r_ {
                Ok(Some(y))
            } else {
                Err(Fail::Impossible)
            }
        }
        (None, Some(q), Some(r @ 0..=99)) => {
            if q < 0 {
                return Err(Fail::Impossible);
            }
            let y = q.checked_mul(100).and_then(|v| v.checked_add(r));
            Ok(Some(y.ok_or(Fail::OutOfRange)?))
        }
        (None, None, Some(r @ 0..=99)) => Ok(Some(r + if r < 70 { 2000 } else { 1900 })),
        (None, Some(_), None) => Err(Fail::NotEnough),
        (_, _, Some(_)) => Err(Fail::OutOfRange),
    }
}

/// The date of a weekday in a numbered week of a year, a week starting on
/// `week_start`.
fn resolve_week_date(year: i32, week: u32, weekday: u32, week_start: u32) -> Res<i64> {
    if week > 53 {
        return Err(Fail::OutOfRange);
    }
    let first = from_yo(year, 1).ok_or(Fail::OutOfRange)?;
    let first_week_start = 1 + i64::from(days_since(week_start, ymd(first).weekday));
    let into_week = i64::from(days_since(weekday, week_start));
    let ordinal = first_week_start + (i64::from(week) - 1) * 7 + into_week;
    if ordinal <= 0 {
        return Err(Fail::Impossible);
    }
    let ordinal = u32::try_from(ordinal).map_err(|_| Fail::Impossible)?;
    if ordinal > days_in_year(year) {
        return Err(Fail::Impossible);
    }
    Ok(first + i64::from(ordinal) - 1)
}

/// A date and time with no offset: whole seconds since 1970-01-01 as written,
/// and nanoseconds, which a leap second takes past a billion.
#[derive(Debug, Clone, Copy)]
struct Naive {
    secs: i64,
    nano: u32,
}

impl Naive {
    /// As a civil date and time, which jiff holds from year -9999 to 9999.
    fn civil(self) -> Option<DateTime> {
        let day = ymd(self.secs.div_euclid(86_400));
        let into_day = self.secs.rem_euclid(86_400);
        let at = DateTime::new(
            i16::try_from(day.year).ok()?,
            i8::try_from(day.month).ok()?,
            i8::try_from(day.day).ok()?,
            i8::try_from(into_day / 3600).ok()?,
            i8::try_from(into_day % 3600 / 60).ok()?,
            i8::try_from(into_day % 60).ok()?,
            0,
        )
        .ok()?;
        at.checked_add(SignedDuration::from_nanos(i64::from(self.nano)))
            .ok()
    }
}

const MONDAY: u32 = 0;
const SUNDAY: u32 = 6;

/// Days from `start` to `day`, both counted from Monday at 0.
const fn days_since(day: u32, start: u32) -> u32 {
    (day + 7 - start) % 7
}

/// The years chrono's `NaiveDate` holds.
const MIN_YEAR: i32 = -262_143;
const MAX_YEAR: i32 = 262_142;

const fn is_leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

const fn days_in_year(year: i32) -> u32 {
    if is_leap(year) { 366 } else { 365 }
}

const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (i64::from(month) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

fn in_range(days: i64) -> bool {
    (i64::from(MIN_YEAR)..=i64::from(MAX_YEAR)).contains(&civil_from_days(days).0)
}

fn from_ymd(year: i32, month: u32, day: u32) -> Option<i64> {
    let valid = (MIN_YEAR..=MAX_YEAR).contains(&year)
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day);
    valid.then(|| days_from_civil(i64::from(year), month, day))
}

fn from_yo(year: i32, ordinal: u32) -> Option<i64> {
    let valid =
        (MIN_YEAR..=MAX_YEAR).contains(&year) && (1..=days_in_year(year)).contains(&ordinal);
    valid.then(|| days_from_civil(i64::from(year), 1, 1) + i64::from(ordinal) - 1)
}

/// The weekday of a count of days, from Monday at 0.
fn weekday_of(days: i64) -> u32 {
    u32::try_from((days + 3).rem_euclid(7)).unwrap_or(0)
}

/// How many weeks an ISO year has: 53 when it starts on a Thursday, or on a
/// Wednesday in a leap year.
fn iso_weeks(year: i32) -> u32 {
    let first = weekday_of(days_from_civil(i64::from(year), 1, 1));
    if first == 3 || (is_leap(year) && first == 2) {
        53
    } else {
        52
    }
}

fn from_isoywd(isoyear: i32, week: u32, weekday: u32) -> Option<i64> {
    if week == 0 || week > iso_weeks(isoyear) {
        return None;
    }
    let fourth = days_from_civil(i64::from(isoyear), 1, 4);
    let days =
        fourth - i64::from(weekday_of(fourth)) + (i64::from(week) - 1) * 7 + i64::from(weekday);
    in_range(days).then_some(days)
}

#[derive(Debug, Clone, Copy)]
struct Ymd {
    year: i32,
    month: u32,
    day: u32,
    ordinal: u32,
    weekday: u32,
}

fn ymd(days: i64) -> Ymd {
    let (year, month, day) = civil_from_days(days);
    Ymd {
        year: i32::try_from(year).unwrap_or(i32::MAX),
        month,
        day,
        ordinal: u32::try_from(days - days_from_civil(year, 1, 1) + 1).unwrap_or(1),
        weekday: weekday_of(days),
    }
}

impl Ymd {
    const fn quarter(&self) -> u32 {
        (self.month - 1) / 3 + 1
    }

    fn iso_week(&self) -> (i32, u32) {
        let week = (i64::from(self.ordinal) - i64::from(self.weekday) - 1 + 10) / 7;
        if week < 1 {
            (self.year - 1, iso_weeks(self.year - 1))
        } else if week > i64::from(iso_weeks(self.year)) {
            (self.year + 1, 1)
        } else {
            (self.year, u32::try_from(week).unwrap_or(1))
        }
    }

    /// The week number counting weeks from the first `start` day of the year.
    const fn weeks_from(&self, start: u32) -> u32 {
        (self.ordinal + 6 - days_since(self.weekday, start)) / 7
    }
}
