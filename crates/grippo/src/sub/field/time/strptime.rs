// Project:   grippo
// File:      crates/grippo/src/sub/field/time/strptime.rs
// Purpose:   The strptime family read by compiled steps into jiff's broken-down time
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A strptime format compiles once, at its build, into [`Step`]s. This walks them over a text and
//! fills a [`BrokenDownTime`] as jiff's strptime fills it from the format text, so the resolution
//! after it, jiff's and grippo's, is the one it always was. Numbers, names, fractions, literals and
//! white space are read here. The few directives that need jiff's own reading (offsets, weeks,
//! `%s`, `%Q`, `%C`) are handed back to it one at a time.

use jiff::civil::Weekday;
use jiff::fmt::strtime::{BrokenDownTime, Meridiem};
use jiff::tz::Offset;

use super::{
    RangeError, Stamp, StrptimeFormat, TextZone, TimeDefaults, TimeError, in_zone, nanos, place,
    resolve_named, scope, year_for,
};
use crate::sub::field::steps::{
    Field, Hand, HandKind, Names, Number, NumberError, Step, read_number, word,
};
use crate::sub::tzdb::Spelling;

const fn syntax(why: &'static str) -> TimeError {
    TimeError::Syntax(why)
}

const fn range(field: Field) -> TimeError {
    TimeError::Range(RangeError::of(field))
}

/// White space, as jiff's strptime reads it: any run of ASCII white space, none included.
fn blanks(rest: &[u8]) -> &[u8] {
    let n = rest.iter().take_while(|b| b.is_ascii_whitespace()).count();
    &rest[n..]
}

/// `rest` after the literal `c`, or none where it doesn't start with it.
#[inline]
fn literal(c: char, rest: &[u8]) -> Option<&[u8]> {
    if c.is_ascii() {
        return rest
            .split_first()
            .filter(|(b, _)| char::from(**b) == c)
            .map(|(_, tail)| tail);
    }
    rest.strip_prefix(c.encode_utf8(&mut [0; 4]).as_bytes())
}

/// The compiled steps, or jiff's strptime for a format they don't cover, then the year, the zone
/// and the instant.
#[inline(never)]
pub(super) fn general(
    fmt: &StrptimeFormat,
    input: &[u8],
    defaults: &TimeDefaults,
) -> Result<Stamp, TimeError> {
    let compiled = fmt.steps();
    let fmt = fmt.as_str();
    let mut tm = match compiled {
        Some(steps) => read(steps, input)?,
        None => jiff::fmt::strtime::parse(fmt.as_bytes(), input).map_err(TimeError::read)?,
    };
    // A zone name is looked up once, for the year and for the instant.
    let mut named = None;
    if tm.year().is_none() && tm.month().is_some() {
        let month = tm.month().unwrap_or(1);
        let day = tm.day().unwrap_or(1);
        let zone = match (tm.offset(), tm.iana_time_zone()) {
            (Some(off), _) => Some(TextZone::Fixed(off)),
            (None, Some(name)) => Some(TextZone::Named(
                named.insert(resolve_named(name, Spelling::AnyCase)?),
            )),
            (None, None) => None,
        };
        let year = year_for(defaults, zone, month, day)?;
        tm.set_year(Some(year)).map_err(TimeError::read)?;
    } else if tm.hour().is_some()
        && tm.year().is_none()
        && tm.day().is_none()
        && tm.day_of_year().is_none()
        && let Some(date) = scope().date
    {
        tm.set_year(Some(date.year())).map_err(TimeError::read)?;
        tm.set_month(Some(date.month())).map_err(TimeError::read)?;
        tm.set_day(Some(date.day())).map_err(TimeError::read)?;
    }
    if let Some(ts) = tm.timestamp() {
        // jiff drops a fraction parsed beside `%s`, as in `%s.%6f`. The
        // fraction takes the seconds' sign, and `-0` has none to read,
        // so it is the text's leading `-` when `%s` opens the format.
        let ns = i64::from(tm.subsec_nanosecond().unwrap_or(0));
        let minus_zero =
            ts.as_second() == 0 && fmt.starts_with("%s") && input.first() == Some(&b'-');
        let ns = if ts.as_second() < 0 || minus_zero {
            -ns
        } else {
            ns
        };
        let ts = ts
            .checked_add(jiff::SignedDuration::from_nanos(ns))
            .map_err(TimeError::read)?;
        Ok(Stamp::counted(ts))
    } else {
        // An unknown zone name outranks a bad date, as jiff ranks them.
        if let (None, Some(name)) = (tm.offset(), tm.iana_time_zone()) {
            let tz = match named {
                Some(tz) => tz,
                None => resolve_named(name, Spelling::AnyCase)?,
            };
            return in_zone(tm.to_datetime().map_err(TimeError::read)?, &tz);
        }
        let zone = tm.offset().map(TextZone::Fixed);
        place(tm.to_datetime().map_err(TimeError::read)?, zone, defaults)
    }
}

/// `text` read by `steps`, all of it.
pub(super) fn read(steps: &[Step], text: &[u8]) -> Result<BrokenDownTime, TimeError> {
    let mut tm = BrokenDownTime::default();
    let mut rest = text;
    for step in steps {
        rest = match step {
            Step::Lit(c) => {
                literal(*c, rest).ok_or_else(|| syntax("the text doesn't match the format"))?
            }
            Step::Break if rest.is_empty() => return Err(syntax("the text ended early")),
            Step::Space | Step::Break => blanks(rest),
            Step::Number(number) => number_step(&mut tm, *number, rest)?,
            Step::Name(names) => name(&mut tm, *names, rest)?,
            Step::Fraction => fraction(&mut tm, rest)?,
            // Only a bare `%.f` may stand at the end of the text.
            Step::DotFraction { bare: true } if rest.is_empty() => rest,
            Step::DotFraction { bare: false } if rest.is_empty() => {
                return Err(syntax("the text ended early"));
            }
            Step::DotFraction { .. } => match rest.strip_prefix(b".") {
                Some(digits) => fraction(&mut tm, digits)?,
                None => rest,
            },
            Step::Hand(hand) => handed_back(&mut tm, hand, rest)?,
        };
    }
    if rest.is_empty() {
        Ok(tm)
    } else {
        Err(syntax("the text goes on past the format"))
    }
}

/// A number, set where its field says.
fn number_step<'i>(
    tm: &mut BrokenDownTime,
    number: Number,
    rest: &'i [u8],
) -> Result<&'i [u8], TimeError> {
    let field = number.field;
    // A year may be signed, and jiff looks for the sign before the white space.
    let (negative, body) = match rest.first() {
        Some(b'-') if field == Field::Year => (true, &rest[1..]),
        Some(b'+') if field == Field::Year => (false, &rest[1..]),
        _ => (false, rest),
    };
    let (n, used) = read_number(body, usize::from(number.digits)).map_err(|e| match e {
        NumberError::Missing => syntax("expected a number"),
        NumberError::TooBig => syntax("a number too big to read"),
    })?;
    let n = if negative { -n } else { n };
    let out_of_range = || range(field);
    match field {
        Field::Year => {
            let year: i16 = field.check(n.abs()).ok_or_else(out_of_range)?;
            tm.set_year(Some(if negative { -year } else { year }))
        }
        Field::Year2 => {
            let year: i16 = field.check(n).ok_or_else(out_of_range)?;
            tm.set_year(Some(year + if year <= 68 { 2000 } else { 1900 }))
        }
        Field::Month => tm.set_month(Some(field.check(n).ok_or_else(out_of_range)?)),
        Field::Day => tm.set_day(Some(field.check(n).ok_or_else(out_of_range)?)),
        Field::DayOfYear => tm.set_day_of_year(Some(field.check(n).ok_or_else(out_of_range)?)),
        Field::Hour | Field::Hour12 => tm.set_hour(Some(field.check(n).ok_or_else(out_of_range)?)),
        Field::Minute => tm.set_minute(Some(field.check(n).ok_or_else(out_of_range)?)),
        Field::Second => {
            let second: i8 = field.check(n).ok_or_else(out_of_range)?;
            // Leap seconds read as the second before.
            tm.set_second(Some(second.min(59)))
        }
        _ => unreachable!("invariant: only the numbers read here become number steps"),
    }
    .map_err(TimeError::read)?;
    Ok(&body[used..])
}

fn name<'i>(tm: &mut BrokenDownTime, names: Names, rest: &'i [u8]) -> Result<&'i [u8], TimeError> {
    let missing = || syntax("expected a name");
    let (used, set) = match names {
        Names::Meridiem => {
            let (half, _) = rest.split_first_chunk::<2>().ok_or_else(missing)?;
            let meridiem = match [half[0].to_ascii_lowercase(), half[1].to_ascii_lowercase()] {
                [b'a', b'm'] => Meridiem::AM,
                [b'p', b'm'] => Meridiem::PM,
                _ => return Err(missing()),
            };
            tm.set_meridiem(Some(meridiem));
            return Ok(&rest[2..]);
        }
        Names::Month { .. } => {
            let (i, used) = word(rest, names).ok_or_else(missing)?;
            (used, tm.set_month(i8::try_from(i + 1).ok()))
        }
        Names::Weekday { .. } => {
            let (i, used) = word(rest, names).ok_or_else(missing)?;
            tm.set_weekday(
                i8::try_from(i)
                    .ok()
                    .and_then(|i| Weekday::from_sunday_zero_offset(i).ok()),
            );
            (used, Ok(()))
        }
    };
    set.map_err(TimeError::read)?;
    Ok(&rest[used..])
}

/// Up to nine digits as nanoseconds.
fn fraction<'i>(tm: &mut BrokenDownTime, rest: &'i [u8]) -> Result<&'i [u8], TimeError> {
    let len = rest
        .iter()
        .take(9)
        .take_while(|b| b.is_ascii_digit())
        .count();
    if len == 0 {
        return Err(syntax("expected a fraction"));
    }
    tm.set_subsec_nanosecond(Some(nanos(&rest[..len])))
        .map_err(TimeError::read)?;
    Ok(&rest[len..])
}

/// `+hhmm` or `+hh:mm` at the head of `rest`, when nothing after it could extend it, as an offset
/// and its length. jiff reads seconds after the minutes, and words the error of an offset out of
/// range, so those go back to it.
fn plain_offset(rest: &[u8], colon: bool) -> Option<(Offset, usize)> {
    let (len, minutes_at) = if colon { (6, 4) } else { (5, 3) };
    let head = rest.get(..len)?;
    if colon && head[3] != b':' {
        return None;
    }
    let two = |at: usize| match (head[at], head[at + 1]) {
        (a @ b'0'..=b'9', b @ b'0'..=b'9') => Some(i32::from(a - b'0') * 10 + i32::from(b - b'0')),
        _ => None,
    };
    let (hours, minutes) = (two(1)?, two(minutes_at)?);
    let after = &rest[len..];
    let seconds_follow = after.first() == Some(&b':')
        || (!colon
            && after
                .get(..2)
                .is_some_and(|d| d.iter().all(u8::is_ascii_digit)));
    if seconds_follow || hours > 25 || minutes > 59 {
        return None;
    }
    let seconds = hours * 3600 + minutes * 60;
    let seconds = match head[0] {
        b'+' => seconds,
        b'-' => -seconds,
        _ => return None,
    };
    Offset::from_seconds(seconds)
        .ok()
        .map(|offset| (offset, len))
}

/// A directive read by jiff, and the fields it set copied in.
fn handed_back<'i>(
    tm: &mut BrokenDownTime,
    hand: &Hand,
    rest: &'i [u8],
) -> Result<&'i [u8], TimeError> {
    if let HandKind::Offset(colons @ (0 | 1)) = hand.kind
        && let Some((offset, used)) = plain_offset(rest, colons == 1)
    {
        tm.set_offset(Some(offset));
        return Ok(&rest[used..]);
    }
    let (piece, used) =
        BrokenDownTime::parse_prefix(hand.text.as_bytes(), rest).map_err(TimeError::read)?;
    if let Some(year) = piece.year() {
        tm.set_year(Some(year)).map_err(TimeError::read)?;
    }
    if let Some(year) = piece.iso_week_year() {
        tm.set_iso_week_year(Some(year)).map_err(TimeError::read)?;
    }
    if let Some(week) = piece.iso_week() {
        tm.set_iso_week(Some(week)).map_err(TimeError::read)?;
    }
    if let Some(week) = piece.sunday_based_week() {
        tm.set_sunday_based_week(Some(week))
            .map_err(TimeError::read)?;
    }
    if let Some(week) = piece.monday_based_week() {
        tm.set_monday_based_week(Some(week))
            .map_err(TimeError::read)?;
    }
    if let Some(weekday) = piece.weekday() {
        tm.set_weekday(Some(weekday));
    }
    if let Some(at) = piece.timestamp() {
        tm.set_timestamp(Some(at));
    }
    if let Some(offset) = piece.offset() {
        tm.set_offset(Some(offset));
    }
    if let Some(zone) = piece.iana_time_zone() {
        tm.set_iana_time_zone(Some(zone.to_owned()));
    }
    Ok(&rest[used..])
}
