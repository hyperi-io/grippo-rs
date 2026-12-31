// Project:   grippo
// File:      crates/grippo/src/sub/field/time/error.rs
// Purpose:   Why a timestamp didn't read and why a format didn't build
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use thiserror::Error;

use super::{Resolution, ZoneError};
use crate::sub::core::{Brief, brief_message};
use crate::sub::field::steps::Field;

/// Why a timestamp didn't convert.
///
/// Every variant is `Copy` and holds no allocation, so a refused read has nothing to drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TimeError {
    /// The text isn't in the format, which reads as "not " and the label:
    /// "an ISO 8601 timestamp".
    #[error("not {0}")]
    Shape(&'static str),
    /// A timestamp with no year, such as BSD syslog's, and none in the defaults.
    #[error("a timestamp with no year needs one in the defaults")]
    NoYear,
    /// Text the format's reader doesn't read: no date, a field that isn't one, text after
    /// the timestamp, or a zone id its database doesn't hold. The reason is a fixed phrase.
    /// In [`render`], a strftime directive jiff can't write.
    ///
    /// [`render`]: fn@super::render
    #[error("{0}")]
    Syntax(&'static str),
    /// The parts don't make a real instant: day 31 of November, hour 24.
    #[error("{0}")]
    Range(RangeError),
    /// 0 or `i64::MAX` as a Windows tick count: what Windows writes for a
    /// time that never was or never will be, such as an account that doesn't
    /// expire.
    #[error("a Windows tick count of 0 or 9223372036854775807, which mean never")]
    Never,
    /// An 18-digit count under [`EpochUnit::Auto`], which would read in year
    /// 5138 or later.
    ///
    /// [`EpochUnit::Auto`]: super::EpochUnit::Auto
    #[error("an 18-digit count reads past year 5138 as Auto sizes it: name its unit")]
    UnitNeeded,
    /// A local time that falls in a daylight saving gap or fold, where the rule in
    /// force refuses to pick an instant.
    #[error("a local time that falls in a daylight saving {0}")]
    Dst(Resolution),
    /// Zone text that names no zone or an ambiguous one, in a stamp or in a record's zone.
    #[error(transparent)]
    Zone(#[from] ZoneError),
}

/// What a [`TimeError::Range`] found out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RangeError {
    /// A year outside -9999 to 9999.
    #[error("year out of range -9999..=9999")]
    Year,
    /// A month that isn't 1 to 12.
    #[error("month out of range 1..=12")]
    Month,
    /// A day the month doesn't have.
    #[error("day past the end of its month")]
    Day,
    /// An hour that isn't 0 to 23, or on a clock that counts from 1, 1 to 12 or 1 to 24.
    #[error("hour out of range")]
    Hour,
    /// A minute that isn't 0 to 59.
    #[error("minute out of range 0..=59")]
    Minute,
    /// A second that isn't 0 to 59, where 60 reads as a leap second.
    #[error("second out of range 0..=59")]
    Second,
    /// An offset beyond 25:59:59 either side of UTC.
    #[error("offset out of range")]
    Offset,
    /// A date and time, or a count, whose instant lies outside years -9999 to 9999.
    #[error("instant out of range")]
    Instant,
    /// Any other field, such as a week or a weekday, or a field the date doesn't have.
    #[error("a field out of range")]
    Field,
    /// Fields that no date and time fit together, as chrono's `Parsed` finds them, or a Java
    /// pattern's hour of the day and `a` on different sides of noon.
    #[error("no date and time fit every field")]
    Impossible,
    /// Fields that don't make a whole date and time, as chrono's `Parsed` finds them.
    #[error("the fields don't make a whole date and time")]
    Incomplete,
}

impl RangeError {
    /// The range error for a number outside the values of `field`.
    pub(super) const fn of(field: Field) -> Self {
        match field {
            Field::Year | Field::Year2 => Self::Year,
            Field::Month => Self::Month,
            Field::Day => Self::Day,
            Field::Hour | Field::ClockHour | Field::Hour12 => Self::Hour,
            Field::Minute => Self::Minute,
            Field::Second => Self::Second,
            _ => Self::Field,
        }
    }
}

/// Why a format didn't build.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum FormatError {
    /// A strptime directive with no jiff equivalent, such as `%Z`.
    #[error("strptime directive {} can't be parsed", Brief(.0))]
    Directive(String),
    /// A Java-style date pattern that doesn't build: a letter grippo doesn't
    /// read, such as `I` or `Q`, an unclosed quote, or a `]` with no `[`.
    #[error("Java-style date pattern {:?} has {}", Brief(.pattern), brief_message(.part))]
    Pattern {
        /// The pattern as written.
        pattern: String,
        /// What can't be read, such as `letter QQ`.
        part: String,
    },
}

/// The reason of a [`TimeError::Syntax`] for text that one of jiff's parsers refused.
const UNREAD: &str = "the text isn't one the format reads";

/// The reason of a [`TimeError::Syntax`] for an instant that jiff's printer refused to write.
const UNWRITTEN: &str = "the format can't write the instant";

impl TimeError {
    /// Whether the text fit its format and a zone, daylight saving or year rule then
    /// rejected it. Reading another format wouldn't change that, so [`parse_any`] and a
    /// reader stop on it. Any other error says the text isn't this format, or a field is out
    /// of range, and the next format may read it.
    ///
    /// [`parse_any`]: super::parse_any
    pub(crate) const fn is_context(&self) -> bool {
        matches!(self, Self::Zone(_) | Self::Dst(_) | Self::NoYear)
    }

    /// [`TimeError::Range`] of `range` for a jiff error out of range, else [`TimeError::Syntax`] of
    /// `reason`.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "`map_err` hands the error over by value"
    )]
    fn from_jiff(error: jiff::Error, range: RangeError, reason: &'static str) -> Self {
        if error.is_range() {
            Self::Range(range)
        } else {
            Self::Syntax(reason)
        }
    }

    /// [`TimeError::Range`] for a jiff error out of range in a field, else
    /// [`TimeError::Syntax`].
    pub(crate) fn read(error: jiff::Error) -> Self {
        Self::from_jiff(error, RangeError::Field, UNREAD)
    }

    /// [`TimeError::read`] for a jiff error from making an instant, where the range is
    /// [`RangeError::Instant`].
    pub(crate) fn instant(error: jiff::Error) -> Self {
        Self::from_jiff(error, RangeError::Instant, UNREAD)
    }

    /// [`TimeError::read`] for a jiff error from making an offset, where the range is
    /// [`RangeError::Offset`].
    pub(crate) fn offset(error: jiff::Error) -> Self {
        Self::from_jiff(error, RangeError::Offset, UNREAD)
    }

    /// [`TimeError::Range`] of [`RangeError::Instant`] for a jiff error out of range while writing an
    /// instant, else [`TimeError::Syntax`] saying the format can't write it.
    pub(crate) fn write(error: jiff::Error) -> Self {
        Self::from_jiff(error, RangeError::Instant, UNWRITTEN)
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use jiff::tz::Offset;

    use super::{RangeError, TimeError, UNREAD, UNWRITTEN};
    use crate::sub::field::steps::Field;
    use crate::sub::field::time::{FormatError, Stamp, ZoneError};

    /// A refused read is `Copy` with no destructor, so returning one runs no drop glue.
    #[test]
    fn a_refused_read_has_nothing_to_drop() {
        fn copy<T: Copy>() {}
        copy::<TimeError>();
        copy::<RangeError>();
        copy::<ZoneError>();
        const { assert!(!std::mem::needs_drop::<TimeError>()) };
        const { assert!(!std::mem::needs_drop::<Result<Stamp, TimeError>>()) };
        const { assert!(std::mem::needs_drop::<FormatError>()) };
    }

    /// Each field a reader refuses is the range error of its own name.
    #[test]
    fn a_refused_field_is_its_own_range_error() {
        let rows = [
            (Field::Year, RangeError::Year),
            (Field::Year2, RangeError::Year),
            (Field::Month, RangeError::Month),
            (Field::Day, RangeError::Day),
            (Field::Hour, RangeError::Hour),
            (Field::ClockHour, RangeError::Hour),
            (Field::Hour12, RangeError::Hour),
            (Field::Minute, RangeError::Minute),
            (Field::Second, RangeError::Second),
            (Field::DayOfYear, RangeError::Field),
            (Field::Week, RangeError::Field),
            (Field::IsoWeek, RangeError::Field),
            (Field::WeekdayMon, RangeError::Field),
            (Field::Century, RangeError::Field),
        ];
        for (field, range) in rows {
            assert_eq!(RangeError::of(field), range, "{range}");
        }
    }

    /// The text of each range error names what was out of range.
    #[test]
    fn a_range_error_says_what_was_out_of_range() {
        let rows = [
            (RangeError::Year, "year out of range -9999..=9999"),
            (RangeError::Month, "month out of range 1..=12"),
            (RangeError::Day, "day past the end of its month"),
            (RangeError::Hour, "hour out of range"),
            (RangeError::Minute, "minute out of range 0..=59"),
            (RangeError::Second, "second out of range 0..=59"),
            (RangeError::Offset, "offset out of range"),
            (RangeError::Instant, "instant out of range"),
            (RangeError::Field, "a field out of range"),
            (RangeError::Impossible, "no date and time fit every field"),
            (
                RangeError::Incomplete,
                "the fields don't make a whole date and time",
            ),
        ];
        for (range, said) in rows {
            assert_eq!(range.to_string(), said);
        }
    }

    /// A jiff error out of range is the range error of the call that built it, and any other
    /// jiff error is a syntax error with one fixed reason.
    #[test]
    fn a_jiff_error_is_a_range_or_a_syntax_error() {
        let field = jiff::civil::Date::new(2026, 2, 30).unwrap_err();
        let instant = Timestamp::from_second(i64::MAX).unwrap_err();
        let offset = Offset::from_seconds(i32::MAX).unwrap_err();
        let syntax = jiff::fmt::rfc2822::parse("no date").unwrap_err();
        assert_eq!(TimeError::read(field), TimeError::Range(RangeError::Field));
        assert_eq!(
            TimeError::instant(instant),
            TimeError::Range(RangeError::Instant)
        );
        assert_eq!(
            TimeError::offset(offset),
            TimeError::Range(RangeError::Offset)
        );
        assert_eq!(TimeError::read(syntax), TimeError::Syntax(UNREAD));
    }

    /// An instant jiff can't write is a range error where it is out of range, else a syntax error
    /// that says the format can't write it.
    #[test]
    fn a_write_failure_says_the_format_can_not_write() {
        let instant = Timestamp::from_second(i64::MAX).unwrap_err();
        let syntax = jiff::fmt::rfc2822::parse("no date").unwrap_err();
        assert_eq!(
            TimeError::write(instant),
            TimeError::Range(RangeError::Instant)
        );
        assert_eq!(TimeError::write(syntax), TimeError::Syntax(UNWRITTEN));
        assert_ne!(UNWRITTEN, UNREAD);
    }
}
