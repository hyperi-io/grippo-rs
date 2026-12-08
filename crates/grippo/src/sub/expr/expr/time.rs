// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/time.rs
// Purpose:   CEL timestamps and durations for the fallback, with jiff for the calendar
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! cel's `google.protobuf.Timestamp` and `google.protobuf.Duration`, their
//! functions and their operators, registered on the fallback's environment in
//! place of cel's chrono feature.
//!
//! A timestamp is seconds and nanoseconds from the epoch over CEL's whole
//! range, 0001-01-01T00:00:00Z to 9999-12-31T23:59:59.999999999Z, and an
//! accessor with no zone reads it in UTC. A duration is seconds and
//! nanoseconds of one sign. jiff reads calendar fields and zone offsets, and
//! zone names come from the tz database jiff-tzdb bundles, so every host
//! reads a name the same way.
//! `docs/cel-fallback.md` lists where the answers differ from cel's chrono
//! feature.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::HashMap;

use cel::common::functions::Function;
use cel::common::traits::{Adder, Comparer, Subtractor, Zeroer};
use cel::common::types::{
    CelInt, CelString, DURATION_TYPE, INT_TYPE, STRING_TYPE, TIMESTAMP_TYPE, Type,
};
use cel::common::value::{CowVal, StaticVal, Val};
use cel::{DeclarationError, Env, ExecutionError, Value};
use jiff::tz::TimeZone;
use jiff_core::civil::{Date, UnixEpochDay};

const NANOS: i128 = 1_000_000_000;
/// 0001-01-01T00:00:00Z, the first second CEL holds.
const MIN_SECOND: i64 = -62_135_596_800;
/// 9999-12-31T23:59:59Z, the last second CEL holds.
const MAX_SECOND: i64 = 253_402_300_799;
/// 315576000000.999999999s, the longest duration either way, in nanoseconds.
const MAX_DURATION: i128 = 315_576_000_000_999_999_999;
/// The longest sum cel's duration text reads, `i64::MAX` milliseconds in
/// nanoseconds: a component past CEL's range counts as it.
const PARSE_LIMIT: i128 = i64::MAX as i128 * 1_000_000;
/// The Gregorian calendar repeats every 400 years, 146097 days, weekdays
/// included. A day past jiff's last date, 9999-12-31, is read that much earlier.
const CYCLE_YEARS: i64 = 400;
const CYCLE_DAYS: i64 = 146_097;
const SECONDS_PER_DAY: i64 = 86_400;

/// A CEL timestamp: an instant, as seconds from the epoch and the
/// nanoseconds past them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Timestamp {
    second: i64,
    nano: u32,
}

impl Timestamp {
    fn nanos(self) -> i128 {
        i128::from(self.second) * NANOS + i128::from(self.nano)
    }

    /// The instant `nanos` from the epoch, or `None` past CEL's range.
    fn at(nanos: i128) -> Option<Self> {
        let second = i64::try_from(nanos.div_euclid(NANOS)).ok()?;
        let nano = u32::try_from(nanos.rem_euclid(NANOS)).ok()?;
        (MIN_SECOND..=MAX_SECOND)
            .contains(&second)
            .then_some(Self { second, nano })
    }

    /// `self` moved by `by` nanoseconds, the overflow error of `op` past
    /// CEL's range.
    fn moved(self, by: i128, op: &'static str) -> Result<Self, ExecutionError> {
        Self::at(self.nanos() + by).ok_or_else(|| overflow(op))
    }
}

/// A CEL duration, its nanoseconds of the same sign as its seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Duration {
    second: i64,
    nano: i32,
}

impl Duration {
    fn nanos(self) -> i128 {
        i128::from(self.second) * NANOS + i128::from(self.nano)
    }

    /// `nanos` as a duration, or `None` past CEL's range.
    fn of(nanos: i128) -> Option<Self> {
        if nanos.abs() > MAX_DURATION {
            return None;
        }
        Some(Self {
            second: i64::try_from(nanos / NANOS).ok()?,
            nano: i32::try_from(nanos % NANOS).ok()?,
        })
    }
}

/// The error cel raises for an arithmetic result past CEL's range.
const fn overflow(op: &'static str) -> ExecutionError {
    ExecutionError::Overflow(op, Value::Null, Value::Null)
}

/// The error cel raises for an operand an operator doesn't take.
const fn unsupported(op: &'static str) -> ExecutionError {
    ExecutionError::UnsupportedBinaryOperator(op, Value::Null, Value::Null)
}

fn function_error(function: &str, message: &str) -> ExecutionError {
    ExecutionError::function_error(function, message)
}

impl Val for Timestamp {
    fn get_type(&self) -> &Type {
        <Self as Val>::cel_type()
    }

    fn cel_type() -> &'static Type {
        &TIMESTAMP_TYPE
    }

    fn as_adder<'b, 'v>(&'b self) -> Option<&'b (dyn Adder + 'v)>
    where
        Self: 'v,
    {
        Some(self)
    }

    fn as_comparer(&self) -> Option<&dyn Comparer> {
        Some(self)
    }

    fn as_subtractor<'b, 'v>(&'b self) -> Option<&'b (dyn Subtractor + 'v)>
    where
        Self: 'v,
    {
        Some(self)
    }

    fn as_zeroer(&self) -> Option<&dyn Zeroer> {
        Some(self)
    }

    fn equals(&self, other: &dyn Val) -> bool {
        other.downcast_ref::<Self>().is_some_and(|o| o == self)
    }

    fn clone_as_boxed<'v>(&self) -> Box<dyn Val + 'v>
    where
        Self: 'v,
    {
        Box::new(*self)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

impl StaticVal for Timestamp {}

impl Adder for Timestamp {
    fn add<'b, 'v>(&'b self, rhs: &(dyn Val + 'v)) -> Result<CowVal<'b, 'v>, ExecutionError>
    where
        Self: 'v,
    {
        let by = rhs.downcast_ref::<Duration>().ok_or(unsupported("add"))?;
        self.moved(by.nanos(), "add").map(CowVal::owned)
    }
}

impl Subtractor for Timestamp {
    fn sub<'b, 'v>(&'b self, rhs: &(dyn Val + 'v)) -> Result<CowVal<'b, 'v>, ExecutionError>
    where
        Self: 'v,
    {
        if let Some(by) = rhs.downcast_ref::<Duration>() {
            return self.moved(-by.nanos(), "sub").map(CowVal::owned);
        }
        let other = rhs.downcast_ref::<Self>().ok_or(unsupported("sub"))?;
        Duration::of(self.nanos() - other.nanos())
            .map(CowVal::owned)
            .ok_or(overflow("sub"))
    }
}

impl Comparer for Timestamp {
    fn compare(&self, rhs: &dyn Val) -> Result<Ordering, ExecutionError> {
        rhs.downcast_ref::<Self>()
            .map(|other| self.nanos().cmp(&other.nanos()))
            .ok_or(ExecutionError::ValuesNotComparable(
                Value::Null,
                Value::Null,
            ))
    }
}

impl Zeroer for Timestamp {
    fn is_zero_value(&self) -> bool {
        self.nanos() == 0
    }
}

impl Val for Duration {
    fn get_type(&self) -> &Type {
        <Self as Val>::cel_type()
    }

    fn cel_type() -> &'static Type {
        &DURATION_TYPE
    }

    fn as_adder<'b, 'v>(&'b self) -> Option<&'b (dyn Adder + 'v)>
    where
        Self: 'v,
    {
        Some(self)
    }

    fn as_comparer(&self) -> Option<&dyn Comparer> {
        Some(self)
    }

    fn as_subtractor<'b, 'v>(&'b self) -> Option<&'b (dyn Subtractor + 'v)>
    where
        Self: 'v,
    {
        Some(self)
    }

    fn as_zeroer(&self) -> Option<&dyn Zeroer> {
        Some(self)
    }

    fn equals(&self, other: &dyn Val) -> bool {
        other.downcast_ref::<Self>().is_some_and(|o| o == self)
    }

    fn clone_as_boxed<'v>(&self) -> Box<dyn Val + 'v>
    where
        Self: 'v,
    {
        Box::new(*self)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

impl StaticVal for Duration {}

impl Adder for Duration {
    fn add<'b, 'v>(&'b self, rhs: &(dyn Val + 'v)) -> Result<CowVal<'b, 'v>, ExecutionError>
    where
        Self: 'v,
    {
        if let Some(at) = rhs.downcast_ref::<Timestamp>() {
            return at.moved(self.nanos(), "add").map(CowVal::owned);
        }
        let other = rhs.downcast_ref::<Self>().ok_or(unsupported("add"))?;
        Self::of(self.nanos() + other.nanos())
            .map(CowVal::owned)
            .ok_or(overflow("add"))
    }
}

impl Subtractor for Duration {
    fn sub<'b, 'v>(&'b self, rhs: &(dyn Val + 'v)) -> Result<CowVal<'b, 'v>, ExecutionError>
    where
        Self: 'v,
    {
        let other = rhs.downcast_ref::<Self>().ok_or(unsupported("sub"))?;
        Self::of(self.nanos() - other.nanos())
            .map(CowVal::owned)
            .ok_or(overflow("sub"))
    }
}

impl Comparer for Duration {
    fn compare(&self, rhs: &dyn Val) -> Result<Ordering, ExecutionError> {
        rhs.downcast_ref::<Self>()
            .map(|other| self.nanos().cmp(&other.nanos()))
            .ok_or(ExecutionError::ValuesNotComparable(
                Value::Null,
                Value::Null,
            ))
    }
}

impl Zeroer for Duration {
    fn is_zero_value(&self) -> bool {
        self.nanos() == 0
    }
}

/// Declares the two types, the functions that make and read them, and
/// `int()` and `string()` of them, on `env`.
///
/// # Errors
///
/// A [`DeclarationError`] when `env` already declares one of them.
pub(super) fn register(env: &mut Env) -> Result<(), DeclarationError> {
    env.add_type(TIMESTAMP_TYPE)?;
    env.add_type(DURATION_TYPE)?;
    let globals: [(&str, &str, Type, Function); 8] = [
        (
            "timestamp",
            "string_to_timestamp",
            STRING_TYPE,
            timestamp_from_string,
        ),
        ("timestamp", "timestamp_to_timestamp", TIMESTAMP_TYPE, same),
        (
            "timestamp",
            "int64_to_timestamp",
            INT_TYPE,
            timestamp_from_int,
        ),
        (
            "int",
            "timestamp_to_int64",
            TIMESTAMP_TYPE,
            int_from_timestamp,
        ),
        (
            "string",
            "timestamp_to_string",
            TIMESTAMP_TYPE,
            string_from_timestamp,
        ),
        (
            "duration",
            "string_to_duration",
            STRING_TYPE,
            duration_from_string,
        ),
        ("duration", "duration_to_duration", DURATION_TYPE, same),
        (
            "string",
            "duration_to_string",
            DURATION_TYPE,
            string_from_duration,
        ),
    ];
    for (name, id, arg, op) in globals {
        env.add_overload(name, id, vec![arg], op)?;
    }
    let fields: [(&str, &str, Function); 10] = [
        (
            "getFullYear",
            "timestamp_to_year",
            timestamp_field::<FULL_YEAR>,
        ),
        ("getMonth", "timestamp_to_month", timestamp_field::<MONTH>),
        (
            "getDayOfYear",
            "timestamp_to_day_of_year",
            timestamp_field::<DAY_OF_YEAR>,
        ),
        (
            "getDayOfMonth",
            "timestamp_to_day_of_month",
            timestamp_field::<DAY_OF_MONTH>,
        ),
        (
            "getDate",
            "timestamp_to_day_of_month_1_based",
            timestamp_field::<DATE>,
        ),
        (
            "getDayOfWeek",
            "timestamp_to_day_of_week",
            timestamp_field::<DAY_OF_WEEK>,
        ),
        ("getHours", "timestamp_to_hours", timestamp_field::<HOURS>),
        (
            "getMinutes",
            "timestamp_to_minutes",
            timestamp_field::<MINUTES>,
        ),
        (
            "getSeconds",
            "timestamp_to_seconds",
            timestamp_field::<SECONDS>,
        ),
        (
            "getMilliseconds",
            "timestamp_to_milliseconds",
            timestamp_field::<MILLISECONDS>,
        ),
    ];
    for (name, id, op) in fields {
        env.add_member_overload(name, id, TIMESTAMP_TYPE, Vec::<Type>::new(), op)?;
        let zoned = format!("{id}_with_tz");
        env.add_member_overload(name, &zoned, TIMESTAMP_TYPE, vec![STRING_TYPE], op)?;
    }
    let units: [(&str, &str, Function); 4] = [
        ("getHours", "duration_to_hours", duration_field::<HOURS>),
        (
            "getMinutes",
            "duration_to_minutes",
            duration_field::<MINUTES>,
        ),
        (
            "getSeconds",
            "duration_to_seconds",
            duration_field::<SECONDS>,
        ),
        (
            "getMilliseconds",
            "duration_to_milliseconds",
            duration_field::<MILLISECONDS>,
        ),
    ];
    for (name, id, op) in units {
        env.add_member_overload(name, id, DURATION_TYPE, Vec::<Type>::new(), op)?;
    }
    Ok(())
}

/// The timestamp argument at `at`.
fn timestamp_arg(args: &[CowVal<'_, '_>], at: usize) -> Result<Timestamp, ExecutionError> {
    args.get(at)
        .and_then(|a| a.downcast_ref::<Timestamp>().copied())
        .ok_or(ExecutionError::MissingArgumentOrTarget)
}

/// The duration argument at `at`.
fn duration_arg(args: &[CowVal<'_, '_>], at: usize) -> Result<Duration, ExecutionError> {
    args.get(at)
        .and_then(|a| a.downcast_ref::<Duration>().copied())
        .ok_or(ExecutionError::MissingArgumentOrTarget)
}

/// The string argument at `at`.
fn str_arg<'a>(args: &'a [CowVal<'_, '_>], at: usize) -> Result<&'a str, ExecutionError> {
    args.get(at)
        .and_then(|a| a.downcast_ref::<CelString>())
        .map(CelString::inner)
        .ok_or(ExecutionError::MissingArgumentOrTarget)
}

/// `timestamp(t)` and `duration(d)`: the argument itself.
fn same<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    args.into_iter()
        .next()
        .ok_or(ExecutionError::MissingArgumentOrTarget)
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "cel calls an overload with its arguments by value"
)]
fn timestamp_from_string<'b, 'v>(
    args: Vec<CowVal<'b, 'v>>,
) -> Result<CowVal<'b, 'v>, ExecutionError> {
    let text = str_arg(&args, 0)?;
    let (second, nano) =
        rfc3339(text).ok_or_else(|| function_error("timestamp", "not an RFC 3339 timestamp"))?;
    if !(MIN_SECOND..=MAX_SECOND).contains(&second) {
        return Err(function_error("timestamp", "range error parsing timestamp"));
    }
    Ok(CowVal::owned(Timestamp { second, nano }))
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "cel calls an overload with its arguments by value"
)]
fn timestamp_from_int<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    let second = args
        .first()
        .and_then(|a| a.downcast_ref::<CelInt>())
        .map(|n| *n.inner())
        .ok_or(ExecutionError::MissingArgumentOrTarget)?;
    Timestamp::at(i128::from(second) * NANOS)
        .map(CowVal::owned)
        .ok_or_else(|| function_error("timestamp", "timestamp out of range"))
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "cel calls an overload with its arguments by value"
)]
fn int_from_timestamp<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    Ok(CowVal::owned(CelInt::from(timestamp_arg(&args, 0)?.second)))
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "cel calls an overload with its arguments by value"
)]
fn string_from_timestamp<'b, 'v>(
    args: Vec<CowVal<'b, 'v>>,
) -> Result<CowVal<'b, 'v>, ExecutionError> {
    let at = timestamp_arg(&args, 0)?;
    let (date, year) = civil_date(at.second)?;
    let of_day = at.second.rem_euclid(SECONDS_PER_DAY);
    let mut out = format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        date.month(),
        date.day(),
        of_day / 3_600,
        of_day / 60 % 60,
        of_day % 60,
    );
    push_fraction(&mut out, at.nano);
    out.push('Z');
    Ok(CowVal::owned(CelString::from(out)))
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "cel calls an overload with its arguments by value"
)]
fn duration_from_string<'b, 'v>(
    args: Vec<CowVal<'b, 'v>>,
) -> Result<CowVal<'b, 'v>, ExecutionError> {
    let text = str_arg(&args, 0)?;
    let nanos = duration_nanos(text).ok_or_else(|| function_error("duration", "not a duration"))?;
    Duration::of(nanos)
        .map(CowVal::owned)
        .ok_or_else(|| function_error("duration", "range error parsing duration"))
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "cel calls an overload with its arguments by value"
)]
fn string_from_duration<'b, 'v>(
    args: Vec<CowVal<'b, 'v>>,
) -> Result<CowVal<'b, 'v>, ExecutionError> {
    let d = duration_arg(&args, 0)?;
    let sign = if d.second < 0 || d.nano < 0 { "-" } else { "" };
    let mut out = format!("{sign}{}", d.second.unsigned_abs());
    push_fraction(&mut out, d.nano.unsigned_abs());
    out.push('s');
    Ok(CowVal::owned(CelString::from(out)))
}

/// `.` and `nano` as nine digits, trailing zeros dropped, when it's not 0.
fn push_fraction(out: &mut String, nano: u32) {
    if nano != 0 {
        let digits = format!("{nano:09}");
        out.push('.');
        out.push_str(digits.trim_end_matches('0'));
    }
}

const FULL_YEAR: u8 = 0;
const MONTH: u8 = 1;
const DAY_OF_YEAR: u8 = 2;
const DAY_OF_MONTH: u8 = 3;
const DATE: u8 = 4;
const DAY_OF_WEEK: u8 = 5;
const HOURS: u8 = 6;
const MINUTES: u8 = 7;
const SECONDS: u8 = 8;
const MILLISECONDS: u8 = 9;

/// The field `F` of a timestamp, in the zone its second argument names, else
/// in UTC, as cel-spec has it. Months and days of the year and of the month
/// count from 0, and days of the week from Sunday as 0.
#[allow(
    clippy::needless_pass_by_value,
    reason = "cel calls an overload with its arguments by value"
)]
fn timestamp_field<'b, 'v, const F: u8>(
    args: Vec<CowVal<'b, 'v>>,
) -> Result<CowVal<'b, 'v>, ExecutionError> {
    let at = timestamp_arg(&args, 0)?;
    let offset = match args.get(1) {
        None => 0,
        Some(_) => zone_offset(at, str_arg(&args, 1)?)?,
    };
    if F == MILLISECONDS {
        return Ok(CowVal::owned(CelInt::from(i64::from(at.nano / 1_000_000))));
    }
    let local = at.second + i64::from(offset);
    let of_day = local.rem_euclid(SECONDS_PER_DAY);
    let n = match F {
        HOURS => of_day / 3_600,
        MINUTES => of_day / 60 % 60,
        SECONDS => of_day % 60,
        DAY_OF_WEEK => i64::from(epoch_day(local)?.0.weekday().to_sunday_zero_offset()),
        _ => {
            let (date, year) = civil_date(local)?;
            match F {
                FULL_YEAR => year,
                MONTH => i64::from(date.month()) - 1,
                DAY_OF_YEAR => i64::from(date.day_of_year()) - 1,
                DAY_OF_MONTH => i64::from(date.day()) - 1,
                _ => i64::from(date.day()),
            }
        }
    };
    Ok(CowVal::owned(CelInt::from(n)))
}

/// The duration in whole units `F`, truncated toward zero. Milliseconds are
/// the part below a second, as cel-spec has it.
#[allow(
    clippy::needless_pass_by_value,
    reason = "cel calls an overload with its arguments by value"
)]
fn duration_field<'b, 'v, const F: u8>(
    args: Vec<CowVal<'b, 'v>>,
) -> Result<CowVal<'b, 'v>, ExecutionError> {
    let d = duration_arg(&args, 0)?;
    let n = match F {
        HOURS => d.second / 3_600,
        MINUTES => d.second / 60,
        SECONDS => d.second,
        _ => i64::from(d.nano / 1_000_000),
    };
    Ok(CowVal::owned(CelInt::from(n)))
}

/// The day `second` seconds from the epoch falls on, 400 years early for a
/// day past 9999-12-31, and the years to add back to its year.
fn epoch_day(second: i64) -> Result<(UnixEpochDay, i64), ExecutionError> {
    let days = second.div_euclid(SECONDS_PER_DAY);
    let (days, years) = if days > i64::from(UnixEpochDay::MAX.day()) {
        (days - CYCLE_DAYS, CYCLE_YEARS)
    } else {
        (days, 0)
    };
    let day = i32::try_from(days)
        .ok()
        .and_then(|d| UnixEpochDay::new(d).ok())
        .ok_or_else(|| function_error("timestamp", "past the calendar's range"))?;
    Ok((day, years))
}

/// The date `second` seconds from the epoch falls on, and its year.
fn civil_date(second: i64) -> Result<(Date, i64), ExecutionError> {
    let (day, years) = epoch_day(second)?;
    let date = day.to_date();
    Ok((date, i64::from(date.year()) + years))
}

/// The offset east of UTC, in seconds, of the zone `zone` names at `at`,
/// read as cel 0.16 reads it: with a `:`, a fixed `[+-]HH:MM` offset, else
/// a tz database name, and the empty string UTC.
fn zone_offset(at: Timestamp, zone: &str) -> Result<i32, ExecutionError> {
    if let Some((hours, minutes)) = zone.split_once(':') {
        return fixed_offset(hours, minutes);
    }
    if zone.is_empty() {
        return Ok(0);
    }
    // No zone moves its clocks between jiff's last instant and CEL's.
    let second = at.second.min(jiff::Timestamp::MAX.as_second());
    let instant = jiff::Timestamp::from_second(second)
        .map_err(|e| function_error("timezone", &e.to_string()))?;
    named_offset(zone, instant)
        .ok_or_else(|| function_error("timezone", &format!("unknown time zone {zone}")))
}

/// `[+-]HH:MM`, its hours and minutes each read as an integer: hours from
/// -23 to 23 and minutes from 0 to 59, a `-` before the hours making the
/// whole offset west of UTC.
fn fixed_offset(hours: &str, minutes: &str) -> Result<i32, ExecutionError> {
    let error = |message: &str| function_error("timezone", message);
    let h: i32 = hours
        .parse()
        .map_err(|_| error("offset hours not a number"))?;
    let m: i32 = minutes
        .parse()
        .map_err(|_| error("offset minutes not a number"))?;
    if !(-23..=23).contains(&h) {
        return Err(error("timezone offset hours out of range [-23, 23]"));
    }
    if !(0..=59).contains(&m) {
        return Err(error("timezone offset minutes out of range [0, 59]"));
    }
    let minutes = if hours.starts_with('-') {
        h * 60 - m
    } else {
        h * 60 + m
    };
    Ok(minutes * 60)
}

/// A zone, and the last span of seconds it was read in, from `start` up to
/// `end`, where its offset is `offset`.
struct Zone {
    tz: TimeZone,
    span: Cell<(i64, i64, i32)>,
}

thread_local! {
    /// The zones this thread has read, by name: at most the tz database's.
    static ZONES: RefCell<HashMap<Box<str>, Zone>> = RefCell::new(HashMap::new());
}

/// The offset in seconds at `at` of the zone the tz database names `name`,
/// spelled with its exact case, or `None` when it names none. Each zone keeps
/// the span between transitions it last read in, so a second record in that
/// span costs a compare.
fn named_offset(name: &str, at: jiff::Timestamp) -> Option<i32> {
    ZONES.with(|zones| {
        if let Some(zone) = zones.borrow().get(name) {
            return Some(zone.offset(at));
        }
        let zone = Zone {
            tz: zone(name)?,
            span: Cell::new((0, 0, 0)),
        };
        let offset = zone.offset(at);
        zones.borrow_mut().insert(name.into(), zone);
        Some(offset)
    })
}

impl Zone {
    fn offset(&self, at: jiff::Timestamp) -> i32 {
        let second = at.as_second();
        let (start, end, offset) = self.span.get();
        if (start..end).contains(&second) {
            return offset;
        }
        let offset = self.tz.to_offset(at).seconds();
        // Transitions fall on whole seconds, so those before the next second
        // are those at or before `at`. Where jiff holds no next second, the
        // span is `at` alone.
        let start = jiff::Timestamp::from_second(second + 1).map_or(second, |next| {
            self.tz
                .preceding(next)
                .next()
                .map_or(i64::MIN, |t| t.timestamp().as_second())
        });
        let end = self
            .tz
            .following(at)
            .next()
            .map_or(i64::MAX, |t| t.timestamp().as_second());
        self.span.set((start, end, offset));
        offset
    }
}

/// The zone the tz database names `name`, spelled with its exact case.
/// `Factory`, which stands for no zone, is left out, as chrono-tz leaves it.
fn zone(name: &str) -> Option<TimeZone> {
    let (canonical, tzif) = jiff_tzdb::get(name)?;
    if canonical != name || name == "Factory" {
        return None;
    }
    TimeZone::tzif(canonical, tzif).ok()
}

/// RFC 3339 text read as cel 0.16 reads it, through chrono: the UTC second
/// and the nanoseconds. `T`, `t` or a space between date and time, `Z` or
/// `z` for UTC, U+2212 as well as `-` before an offset, and any number of
/// fraction digits, those past the ninth dropped. A leap second, `:60`, is
/// `None`, as it is in cel-spec.
fn rfc3339(text: &str) -> Option<(i64, u32)> {
    let b = text.as_bytes().first_chunk::<19>()?;
    let digit = |at: usize| b[at].wrapping_sub(b'0');
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    // One test of all 19 bytes, with no branch a byte.
    let bad = digits
        .iter()
        .fold(0_u8, |bad, &at| bad | u8::from(digit(at) > 9))
        | u8::from(b[4] != b'-')
        | u8::from(b[7] != b'-')
        | u8::from(b[13] != b':')
        | u8::from(b[16] != b':')
        | u8::from(!matches!(b[10], b'T' | b't' | b' '));
    if bad != 0 {
        return None;
    }
    #[allow(clippy::cast_possible_wrap, reason = "two digits fit an i8")]
    let two = |at: usize| (digit(at) * 10 + digit(at + 1)) as i8;
    let year = i16::from(two(0)) * 100 + i16::from(two(2));
    let (month, day, hour, minute, second) = (two(5), two(8), two(11), two(14), two(17));
    // Bytes 0 to 18 are ASCII, so 19 starts a character.
    let mut rest = &text[19..];
    let mut nano = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        for (i, c) in fraction.bytes().take(9).enumerate() {
            if i < digits {
                nano = nano * 10 + u32::from(c - b'0');
            }
        }
        nano *= 10_u32.pow(u32::try_from(9_usize.saturating_sub(digits)).ok()?);
        rest = &fraction[digits..];
    }
    let offset = utc_offset(rest)?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = Date::new(year, month, day).ok()?.to_unix_epoch_day().day();
    let local = i64::from(days) * SECONDS_PER_DAY
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second);
    Some((local - i64::from(offset), nano))
}

/// The whole of `rest` as `Z`, `z` or `[+-]HH:MM`, in seconds east of UTC:
/// hours 00 to 23 and minutes 00 to 59.
fn utc_offset(rest: &str) -> Option<i32> {
    if rest == "Z" || rest == "z" {
        return Some(0);
    }
    let (west, hhmm) = match rest.strip_prefix('+') {
        Some(r) => (false, r),
        None => (
            true,
            rest.strip_prefix('-')
                .or_else(|| rest.strip_prefix('\u{2212}'))?,
        ),
    };
    let &[h1, h2, b':', m1, m2] = hhmm.as_bytes() else {
        return None;
    };
    if ![h1, h2, m2].iter().all(u8::is_ascii_digit) || !(b'0'..=b'5').contains(&m1) {
        return None;
    }
    let hours = i32::from(h1 - b'0') * 10 + i32::from(h2 - b'0');
    let minutes = i32::from(m1 - b'0') * 10 + i32::from(m2 - b'0');
    let seconds = hours * 3_600 + minutes * 60;
    (seconds < 86_400).then_some(if west { -seconds } else { seconds })
}

/// Duration text read as cel 0.16 reads it, in nanoseconds: one optional
/// `-`, then `0` alone or numbers each with a unit, `h`, `m`, `s`, `ms`, `us`
/// or `ns`, summed. A number is any float text, its own sign and an exponent
/// included, or `inf`, and is read exactly. Text after the last unit is
/// ignored. A component past CEL's range counts as `i64::MAX` milliseconds,
/// and a sum past that fails, so a range error follows.
fn duration_nanos(text: &str) -> Option<i128> {
    let (negative, mut rest) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    if rest == "0" {
        return Some(0);
    }
    let mut sum: i128 = 0;
    let mut read = false;
    loop {
        match component(rest) {
            Ok((nanos, after)) => {
                sum = sum.checked_add(nanos).filter(|s| s.abs() <= PARSE_LIMIT)?;
                rest = after;
                read = true;
            }
            Err(Miss::Stop) if read => break,
            Err(_) => return None,
        }
    }
    Some(if negative { -sum } else { sum })
}

/// Why a duration component didn't read: `Stop` ends the components, after
/// the first, and `Fail` fails the text.
enum Miss {
    Stop,
    Fail,
}

/// One number and its unit at the start of `text`, in nanoseconds, and the
/// text after it.
fn component(text: &str) -> Result<(i128, &str), Miss> {
    let (number, rest) = float_text(text)?;
    let units: [(&str, u8, i64); 6] = [
        ("ms", 1, 6),
        ("us", 1, 3),
        ("ns", 1, 0),
        ("h", 36, 11),
        ("m", 6, 10),
        ("s", 1, 9),
    ];
    let (unit, factor, power) = units
        .into_iter()
        .find(|(u, ..)| rest.starts_with(u))
        .ok_or(Miss::Stop)?;
    let nanos = unit_nanos(number, factor, power).ok_or(Miss::Fail)?;
    Ok((nanos, &rest[unit.len()..]))
}

/// The float text at the start of `text`: a sign, digits with an optional
/// fraction or a fraction alone, and an optional exponent, which must have
/// digits once its `e` is there. Else `nan` or `inf`, any case.
fn float_text(text: &str) -> Result<(&str, &str), Miss> {
    let b = text.as_bytes();
    let digits = |from: usize| {
        b.get(from..)
            .map_or(0, |s| s.iter().take_while(|c| c.is_ascii_digit()).count())
    };
    let mut at = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    let whole = digits(at);
    if whole > 0 {
        at += whole;
        if b.get(at) == Some(&b'.') {
            at += 1 + digits(at + 1);
        }
    } else if b.get(at) == Some(&b'.') && digits(at + 1) > 0 {
        at += 1 + digits(at + 1);
    } else {
        let word = ["nan", "inf"].into_iter().find(|w| {
            b.get(..3)
                .is_some_and(|s| s.eq_ignore_ascii_case(w.as_bytes()))
        });
        return word.map(|_| text.split_at(3)).ok_or(Miss::Stop);
    }
    if matches!(b.get(at), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(b.get(at + 1), Some(b'+' | b'-')));
        let exponent = digits(at + 1 + sign);
        if exponent == 0 {
            return Err(Miss::Fail);
        }
        at += 1 + sign + exponent;
    }
    Ok(text.split_at(at))
}

/// `number` of a unit `factor` times ten to `power` nanoseconds, truncated
/// toward zero: past CEL's range, `inf` included, it's `i64::MAX`
/// milliseconds of its sign, and `nan` is `None`.
fn unit_nanos(number: &str, factor: u8, power: i64) -> Option<i128> {
    let (negative, magnitude) = match number.as_bytes().first() {
        Some(b'-') => (true, &number[1..]),
        Some(b'+') => (false, &number[1..]),
        _ => (false, number),
    };
    if magnitude.eq_ignore_ascii_case("nan") {
        return None;
    }
    let past = if negative { -PARSE_LIMIT } else { PARSE_LIMIT };
    let nanos = if magnitude.eq_ignore_ascii_case("inf") {
        None
    } else {
        whole_nanos(magnitude, factor, power)
    };
    Some(match nanos {
        Some(n) if n <= MAX_DURATION => {
            if negative {
                -n
            } else {
                n
            }
        }
        _ => past,
    })
}

/// The whole nanoseconds in the unsigned decimal `magnitude`, with an
/// optional fraction and exponent, of a unit `factor` times ten to `power`
/// nanoseconds, truncated toward zero. `None` past what an `i128` holds.
fn whole_nanos(magnitude: &str, factor: u8, power: i64) -> Option<i128> {
    let (mantissa, exponent) = magnitude.split_once(['e', 'E']).unwrap_or((magnitude, ""));
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut digits: Vec<u8> = integer
        .bytes()
        .chain(fraction.bytes())
        .map(|c| c - b'0')
        .collect();
    if digits.iter().all(|&d| d == 0) {
        return Some(0);
    }
    let exponent = match exponent.parse::<i64>() {
        Ok(exponent) => exponent,
        Err(_) if exponent.is_empty() => 0,
        // Too many digits for an i64: far below a nanosecond, or far past any range.
        Err(_) if exponent.starts_with('-') => return Some(0),
        Err(_) => return None,
    };
    let mut carry = 0_u32;
    for d in digits.iter_mut().rev() {
        let product = u32::from(*d) * u32::from(factor) + carry;
        *d = u8::try_from(product % 10).ok()?;
        carry = product / 10;
    }
    while carry > 0 {
        digits.insert(0, u8::try_from(carry % 10).ok()?);
        carry /= 10;
    }
    let fraction_len = i64::try_from(fraction.len()).ok()?;
    let shift = exponent.saturating_add(power).saturating_sub(fraction_len);
    let whole = i64::try_from(digits.len())
        .ok()?
        .saturating_add(shift)
        .max(0);
    let mut nanos = 0_i128;
    let padded = digits.into_iter().chain(std::iter::repeat(0));
    for d in padded.take(usize::try_from(whole).unwrap_or(usize::MAX)) {
        nanos = nanos.checked_mul(10)?.checked_add(i128::from(d))?;
    }
    Some(nanos)
}

#[cfg(test)]
mod tests;
