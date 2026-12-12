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

use jiff::civil::DateTime;
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::{SignedDuration, Timestamp};

use super::{Stamp, TimeDefaults, TimeError};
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
        let why = match fail {
            Fail::Invalid | Fail::TooShort | Fail::TooLong => {
                return Self::Shape("a timestamp chrono's strptime reads");
            }
            Fail::OutOfRange => "a field is out of range or the date doesn't exist",
            Fail::Impossible => "no date and time fit every field",
            Fail::NotEnough => "the fields don't make a whole date and time",
        };
        Self::range(jiff::Error::from_args(format_args!("{why}")))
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

    /// `format` cut into items, or the first specifier chrono has no item for.
    pub(super) fn build(format: &str) -> Result<Self, TimeError> {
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
        Ok(Self {
            format: format.to_owned(),
            items,
        })
    }

    /// `input` read in this format.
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

    fn set(self, p: &mut Parsed, v: i64) -> Res<()> {
        match self {
            Self::Year => p.set_year(v),
            Self::YearDiv100 => p.set_year_div_100(v),
            Self::YearMod100 => p.set_year_mod_100(v),
            Self::IsoYear => p.set_isoyear(v),
            Self::IsoYearMod100 => p.set_isoyear_mod_100(v),
            Self::Quarter => p.set_quarter(v),
            Self::Month => p.set_month(v),
            Self::Day => p.set_day(v),
            Self::WeekFromSun => p.set_week_from_sun(v),
            Self::WeekFromMon => p.set_week_from_mon(v),
            Self::IsoWeek => p.set_isoweek(v),
            Self::DaysFromSun => match v {
                0..=6 => p.set_weekday(u32::try_from((v + 6) % 7).map_err(|_| Fail::OutOfRange)?),
                _ => Err(Fail::OutOfRange),
            },
            Self::WeekdayFromMon => match v {
                1..=7 => p.set_weekday(u32::try_from(v - 1).map_err(|_| Fail::OutOfRange)?),
                _ => Err(Fail::OutOfRange),
            },
            Self::Ordinal => p.set_ordinal(v),
            Self::Hour => p.set_hour(v),
            Self::Hour12 => p.set_hour12(v),
            Self::Minute => p.set_minute(v),
            Self::Second => p.set_second(v),
            Self::Nanosecond => p.set_nanosecond(v),
            Self::Timestamp => p.set_timestamp(v),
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

fn lit(text: &str) -> Item {
    Item::Literal(text.to_owned())
}

const fn num(number: Number) -> Item {
    Item::Number(number)
}

fn clock(with_seconds: bool) -> Vec<Item> {
    let mut items = vec![num(Number::Hour), lit(":"), num(Number::Minute)];
    if with_seconds {
        items.extend([lit(":"), num(Number::Second)]);
    }
    items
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

/// The items of the specifier that opens `original`, and the text after it.
fn specifier(original: &str) -> Result<(Vec<Item>, &str), TimeError> {
    let bad = |rest: &str| TimeError::Directive(original[..original.len() - rest.len()].to_owned());
    let mut rest = &original[1..];
    let Some(first) = take(&mut rest) else {
        return Err(bad(rest));
    };
    let pad = matches!(first, '-' | '0' | '_');
    let alternate = first == '#';
    let spec = if pad || alternate {
        let Some(c) = take(&mut rest) else {
            return Err(bad(rest));
        };
        c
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
        'D' | 'x' => vec![
            num(Number::Month),
            lit("/"),
            num(Number::Day),
            lit("/"),
            num(Number::YearMod100),
        ],
        'F' => vec![
            num(Number::Year),
            lit("-"),
            num(Number::Month),
            lit("-"),
            num(Number::Day),
        ],
        'G' => vec![num(Number::IsoYear)],
        'H' | 'k' => vec![num(Number::Hour)],
        'I' | 'l' => vec![num(Number::Hour12)],
        'M' => vec![num(Number::Minute)],
        'P' | 'p' => vec![Item::Meridiem],
        'R' => clock(false),
        'S' => vec![num(Number::Second)],
        'T' | 'X' => clock(true),
        'U' => vec![num(Number::WeekFromSun)],
        'V' => vec![num(Number::IsoWeek)],
        'W' => vec![num(Number::WeekFromMon)],
        'Y' => vec![num(Number::Year)],
        'Z' => vec![Item::ZoneName],
        'a' => vec![Item::Name(Name::ShortWeekday)],
        'b' | 'h' => vec![Item::Name(Name::ShortMonth)],
        'c' => vec![
            Item::Name(Name::ShortWeekday),
            Item::Space,
            Item::Name(Name::ShortMonth),
            Item::Space,
            num(Number::Day),
            Item::Space,
            num(Number::Hour),
            lit(":"),
            num(Number::Minute),
            lit(":"),
            num(Number::Second),
            Item::Space,
            num(Number::Year),
        ],
        'd' | 'e' => vec![num(Number::Day)],
        'f' => vec![num(Number::Nanosecond)],
        'g' => vec![num(Number::IsoYearMod100)],
        'j' => vec![num(Number::Ordinal)],
        'm' => vec![num(Number::Month)],
        'n' | 't' => vec![Item::Space],
        'q' => vec![num(Number::Quarter)],
        'r' => vec![
            num(Number::Hour12),
            lit(":"),
            num(Number::Minute),
            lit(":"),
            num(Number::Second),
            Item::Space,
            Item::Meridiem,
        ],
        's' => vec![num(Number::Timestamp)],
        'u' => vec![num(Number::WeekdayFromMon)],
        'v' => vec![
            num(Number::Day),
            lit("-"),
            Item::Name(Name::ShortMonth),
            lit("-"),
            num(Number::Year),
        ],
        'w' => vec![num(Number::DaysFromSun)],
        'y' => vec![num(Number::YearMod100)],
        'z' => vec![Item::Zone(if alternate {
            Zone::Permissive
        } else {
            Zone::Numeric
        })],
        '+' => vec![
            num(Number::Year),
            Item::Space,
            lit("-"),
            num(Number::Month),
            Item::Space,
            lit("-"),
            num(Number::Day),
            Item::DateTimeSeparator,
            num(Number::Hour),
            Item::Space,
            lit(":"),
            num(Number::Minute),
            Item::Space,
            lit(":"),
            num(Number::Second),
            Item::DotFraction(None),
            Item::Space,
            Item::RfcZone,
        ],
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
        '%' => vec![lit("%")],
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
                s = match name {
                    Name::ShortMonth => {
                        let (rest, month0) = month(s, false)?;
                        p.set_month(i64::from(month0) + 1)?;
                        rest
                    }
                    Name::LongMonth => {
                        let (rest, month0) = month(s, true)?;
                        p.set_month(i64::from(month0) + 1)?;
                        rest
                    }
                    Name::ShortWeekday => {
                        let (rest, weekday) = weekday(s, false)?;
                        p.set_weekday(weekday)?;
                        rest
                    }
                    Name::LongWeekday => {
                        let (rest, weekday) = weekday(s, true)?;
                        p.set_weekday(weekday)?;
                        rest
                    }
                };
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
                p.set_ampm(pm)?;
                s = &s[2..];
            }
            Item::Fraction(digits) => {
                if s.len() < *digits {
                    return Err(Fail::TooShort);
                }
                let (rest, nanos) = nanosecond_fixed(s, *digits)?;
                p.set_nanosecond(nanos)?;
                s = rest;
            }
            Item::DotFraction(digits) => {
                if let Some(after) = s.strip_prefix('.') {
                    let (rest, nanos) = match digits {
                        Some(n) => nanosecond_fixed(after, *n)?,
                        None => nanosecond(after)?,
                    };
                    p.set_nanosecond(nanos)?;
                    s = rest;
                }
            }
            Item::ZoneName => s = s.trim_start_matches(|c: char| !c.is_whitespace()),
            Item::Zone(zone) => {
                let permissive = matches!(zone, Zone::Permissive);
                let (rest, offset) = timezone_offset(s.trim_start(), permissive, permissive)?;
                p.set_offset(i64::from(offset))?;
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
                p.set_offset(i64::from(offset))?;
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

/// Nanoseconds in one digit of a fraction, by how many digits it has.
const SCALE: [u32; 10] = [
    0,
    100_000_000,
    10_000_000,
    1_000_000,
    100_000,
    10_000,
    1_000,
    100,
    10,
    1,
];

/// One to nine digits as a fraction of a second, in nanoseconds. Digits past
/// the ninth are skipped.
fn nanosecond(s: &str) -> Res<(&str, i64)> {
    let (rest, v) = scan_number(s, 1, 9)?;
    let scale = SCALE.get(s.len() - rest.len()).ok_or(Fail::OutOfRange)?;
    let nanos = u32::try_from(v)
        .ok()
        .and_then(|v| v.checked_mul(*scale))
        .ok_or(Fail::OutOfRange)?;
    Ok((
        rest.trim_start_matches(|c: char| c.is_ascii_digit()),
        i64::from(nanos),
    ))
}

/// Exactly `digits` digits as a fraction of a second, in nanoseconds.
fn nanosecond_fixed(s: &str, digits: usize) -> Res<(&str, i64)> {
    let (rest, v) = scan_number(s, digits, digits)?;
    let scale = SCALE.get(digits).ok_or(Fail::OutOfRange)?;
    let nanos = u32::try_from(v)
        .ok()
        .and_then(|v| v.checked_mul(*scale))
        .ok_or(Fail::OutOfRange)?;
    Ok((rest, i64::from(nanos)))
}

/// Which of `names` the first three letters of `s` spell, in any case, and
/// what follows them in `s`.
fn name<'s>(s: &'s str, names: &[&str]) -> Res<(&'s str, usize)> {
    let Some(head) = s.as_bytes().get(..3) else {
        return Err(Fail::TooShort);
    };
    let at = names
        .iter()
        .position(|n| head.eq_ignore_ascii_case(abbreviation(n).as_bytes()))
        .ok_or(Fail::Invalid)?;
    Ok((&s[3..], at))
}

/// `s` without `end` at its start, in any case, when it has it.
fn without<'s>(s: &'s str, end: &str) -> &'s str {
    match s.as_bytes().get(..end.len()) {
        Some(head) if head.eq_ignore_ascii_case(end.as_bytes()) => &s[end.len()..],
        _ => s,
    }
}

/// A month's name, abbreviated or in full when `long`, as its number from 0.
fn month(s: &str, long: bool) -> Res<(&str, u32)> {
    let (rest, at) = name(s, &MONTHS)?;
    let rest = if long {
        without(rest, ending(MONTHS.get(at).copied().unwrap_or_default()))
    } else {
        rest
    };
    Ok((rest, u32::try_from(at).map_err(|_| Fail::OutOfRange)?))
}

/// A weekday's name, abbreviated or in full when `long`, as its number from Monday at 0.
fn weekday(s: &str, long: bool) -> Res<(&str, u32)> {
    let (rest, at) = name(s, &WEEKDAYS)?;
    let rest = if long {
        without(rest, ending(WEEKDAYS.get(at).copied().unwrap_or_default()))
    } else {
        rest
    };
    // The table starts at Sunday.
    Ok((
        rest,
        u32::try_from((at + 6) % 7).map_err(|_| Fail::OutOfRange)?,
    ))
}

/// A numeric offset in seconds: a sign (`-` also as U+2212), two digits of
/// hours up to 99, any colons and white space, and two digits of minutes up to
/// 59. With `permissive`, `Z` and hours alone read too. Seconds never do.
fn timezone_offset(mut s: &str, zulu: bool, missing_minutes: bool) -> Res<(&str, i32)> {
    if zulu && matches!(s.as_bytes().first(), Some(b'Z' | b'z')) {
        return Ok((&s[1..], 0));
    }
    let negative = match s.chars().next() {
        Some('+') => {
            s = &s[1..];
            false
        }
        Some('-') => {
            s = &s[1..];
            true
        }
        Some('\u{2212}') => {
            s = &s['\u{2212}'.len_utf8()..];
            true
        }
        Some(_) => return Err(Fail::Invalid),
        None => return Err(Fail::TooShort),
    };
    let hours = match two_bytes(s)? {
        (h1 @ b'0'..=b'9', h2 @ b'0'..=b'9') => i32::from((h1 - b'0') * 10 + (h2 - b'0')),
        _ => return Err(Fail::Invalid),
    };
    s = &s[2..];
    s = s.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
    let minutes = if let Ok(pair) = two_bytes(s) {
        match pair {
            (m1 @ b'0'..=b'5', m2 @ b'0'..=b'9') => i32::from((m1 - b'0') * 10 + (m2 - b'0')),
            (b'6'..=b'9', b'0'..=b'9') => return Err(Fail::OutOfRange),
            _ => return Err(Fail::Invalid),
        }
    } else if missing_minutes {
        0
    } else {
        return Err(Fail::TooShort);
    };
    s = match s.len() {
        len if len >= 2 => &s[2..],
        0 => s,
        _ => return Err(Fail::TooShort),
    };
    let seconds = hours * 3600 + minutes * 60;
    Ok((s, if negative { -seconds } else { seconds }))
}

const fn two_bytes(s: &str) -> Res<(u8, u8)> {
    match s.as_bytes() {
        [a, b, ..] => Ok((*a, *b)),
        _ => Err(Fail::TooShort),
    }
}

/// Checks `old` is empty or holds `new`, and sets it.
fn set_if_consistent<T: PartialEq>(old: &mut Option<T>, new: T) -> Res<()> {
    match old {
        Some(old) if *old != new => Err(Fail::Impossible),
        _ => {
            *old = Some(new);
            Ok(())
        }
    }
}

/// `value` in `lo..=hi` as the type a field holds.
fn within<T: TryFrom<i64>>(value: i64, lo: i64, hi: i64) -> Res<T> {
    if (lo..=hi).contains(&value) {
        T::try_from(value).map_err(|_| Fail::OutOfRange)
    } else {
        Err(Fail::OutOfRange)
    }
}

/// The fields a read has set so far.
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
    fn set_year(&mut self, v: i64) -> Res<()> {
        set_if_consistent(
            &mut self.year,
            i32::try_from(v).map_err(|_| Fail::OutOfRange)?,
        )
    }

    fn set_year_div_100(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.year_div_100, within(v, 0, i64::from(i32::MAX))?)
    }

    fn set_year_mod_100(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.year_mod_100, within(v, 0, 99)?)
    }

    fn set_isoyear(&mut self, v: i64) -> Res<()> {
        set_if_consistent(
            &mut self.isoyear,
            i32::try_from(v).map_err(|_| Fail::OutOfRange)?,
        )
    }

    fn set_isoyear_mod_100(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.isoyear_mod_100, within(v, 0, 99)?)
    }

    fn set_quarter(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.quarter, within(v, 1, 4)?)
    }

    fn set_month(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.month, within(v, 1, 12)?)
    }

    fn set_week_from_sun(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.week_from_sun, within(v, 0, 53)?)
    }

    fn set_week_from_mon(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.week_from_mon, within(v, 0, 53)?)
    }

    fn set_isoweek(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.isoweek, within(v, 1, 53)?)
    }

    fn set_weekday(&mut self, v: u32) -> Res<()> {
        set_if_consistent(&mut self.weekday, v)
    }

    fn set_ordinal(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.ordinal, within(v, 1, 366)?)
    }

    fn set_day(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.day, within(v, 1, 31)?)
    }

    fn set_ampm(&mut self, pm: bool) -> Res<()> {
        set_if_consistent(&mut self.hour_div_12, u32::from(pm))
    }

    /// `v` on a 12-hour clock, 1 to 12, held as 0 to 11.
    fn set_hour12(&mut self, v: i64) -> Res<()> {
        let hour: u32 = within(v, 1, 12)?;
        set_if_consistent(&mut self.hour_mod_12, hour % 12)
    }

    /// `v` on a 24-hour clock, as a half of the day and an hour of it.
    fn set_hour(&mut self, v: i64) -> Res<()> {
        let hour: u32 = within(v, 0, 23)?;
        set_if_consistent(&mut self.hour_div_12, hour / 12)?;
        set_if_consistent(&mut self.hour_mod_12, hour % 12)
    }

    fn set_minute(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.minute, within(v, 0, 59)?)
    }

    /// 60 is a leap second.
    fn set_second(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.second, within(v, 0, 60)?)
    }

    fn set_nanosecond(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.nanosecond, within(v, 0, 999_999_999)?)
    }

    fn set_timestamp(&mut self, v: i64) -> Res<()> {
        set_if_consistent(&mut self.timestamp, v)
    }

    fn set_offset(&mut self, v: i64) -> Res<()> {
        set_if_consistent(
            &mut self.offset,
            i32::try_from(v).map_err(|_| Fail::OutOfRange)?,
        )
    }

    /// The date the fields give, as days since 1970-01-01, with every date
    /// field checked against it.
    fn to_naive_date(&self) -> Res<i64> {
        let given_year = resolve_year(self.year, self.year_div_100, self.year_mod_100)?;
        let given_isoyear = resolve_year(self.isoyear, None, self.isoyear_mod_100)?;
        let verify_ymd = |d: &Ymd| {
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
        let verify_isoweekdate = |d: &Ymd| {
            let (isoyear, isoweek) = d.iso_week();
            let rem = (isoyear >= 0).then_some(isoyear % 100);
            self.isoyear.unwrap_or(isoyear) == isoyear
                && self.isoyear_mod_100.or(rem) == rem
                && self.isoweek.unwrap_or(isoweek) == isoweek
                && self.weekday.unwrap_or(d.weekday) == d.weekday
        };
        let verify_ordinal = |d: &Ymd| {
            let from_sun = d.weeks_from(SUNDAY);
            let from_mon = d.weeks_from(MONDAY);
            self.ordinal.unwrap_or(d.ordinal) == d.ordinal
                && self.week_from_sun.unwrap_or(from_sun) == from_sun
                && self.week_from_mon.unwrap_or(from_mon) == from_mon
        };
        let (verified, days) = match (given_year, given_isoyear, self) {
            (
                Some(year),
                _,
                &Self {
                    month: Some(month),
                    day: Some(day),
                    ..
                },
            ) => {
                let days = from_ymd(year, month, day).ok_or(Fail::OutOfRange)?;
                let d = ymd(days);
                (verify_isoweekdate(&d) && verify_ordinal(&d), days)
            }
            (
                Some(year),
                _,
                &Self {
                    ordinal: Some(ordinal),
                    ..
                },
            ) => {
                let days = from_yo(year, ordinal).ok_or(Fail::OutOfRange)?;
                let d = ymd(days);
                (
                    verify_ymd(&d) && verify_isoweekdate(&d) && verify_ordinal(&d),
                    days,
                )
            }
            (
                Some(year),
                _,
                &Self {
                    week_from_sun: Some(week),
                    weekday: Some(weekday),
                    ..
                },
            ) => {
                let days = resolve_week_date(year, week, weekday, SUNDAY)?;
                let d = ymd(days);
                (
                    verify_ymd(&d) && verify_isoweekdate(&d) && verify_ordinal(&d),
                    days,
                )
            }
            (
                Some(year),
                _,
                &Self {
                    week_from_mon: Some(week),
                    weekday: Some(weekday),
                    ..
                },
            ) => {
                let days = resolve_week_date(year, week, weekday, MONDAY)?;
                let d = ymd(days);
                (
                    verify_ymd(&d) && verify_isoweekdate(&d) && verify_ordinal(&d),
                    days,
                )
            }
            (
                _,
                Some(isoyear),
                &Self {
                    isoweek: Some(isoweek),
                    weekday: Some(weekday),
                    ..
                },
            ) => {
                let days = from_isoywd(isoyear, isoweek, weekday).ok_or(Fail::OutOfRange)?;
                let d = ymd(days);
                (verify_ymd(&d) && verify_ordinal(&d), days)
            }
            _ => return Err(Fail::NotEnough),
        };
        if !verified || self.quarter.is_some_and(|q| q != ymd(days).quarter()) {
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
            parsed.set_second(secs.rem_euclid(60))?;
        }
        let day = ymd(secs.div_euclid(86_400));
        let into_day = secs.rem_euclid(86_400);
        parsed.set_year(i64::from(day.year))?;
        parsed.set_ordinal(i64::from(day.ordinal))?;
        parsed.set_hour(into_day / 3600)?;
        parsed.set_minute(into_day % 3600 / 60)?;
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

/// The year, month and day of a count of days since 1970-01-01.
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

/// Whether the date is in the years `NaiveDate` holds.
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

/// The parts of a date.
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

    /// The ISO week year and week.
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
