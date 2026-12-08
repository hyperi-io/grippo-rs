// Project:   grippo
// File:      crates/grippo/src/sub/field/time/dialect.rs
// Purpose:   Strptime formats from other log tools, translated to jiff's
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::borrow::Cow;

use jiff::fmt::strtime::BrokenDownTime;

use super::{ChronoFormat, JavaPattern, StrptimeFormat, TimeError, TimeFormat};

/// The strptime dialect a format string is written in. Each reads a few
/// directives differently from jiff, such as `%L`, or `%j` as an offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StrptimeDialect {
    /// jiff's own strtime: no translation.
    Jiff,
    /// C strptime plus `%L` for fractional seconds.
    PercentL,
    /// ctime-style letters: `%L` fractions, `%o` `%q` `%g` `%l` unpadded
    /// fields, `%w` `%i` `%j` `%k` offsets.
    Ctime,
    /// `%N` and `%Q` for subsecond digits, as in `%3N`.
    PercentN,
    /// Java-style date patterns, as in `yyyy-MM-dd'T'HH:mm:ss.SSSXXX`: pattern
    /// letters, `'quoted'` literals and `[optional]` sections. Builds a
    /// [`TimeFormat::Java`].
    Java,
    /// [`StrptimeDialect::Java`], with each `S` run reading exactly that many
    /// digits as java.time's `DateTimeFormatter.ofPattern` does, so `SSS`
    /// refuses `.25` and `.2500`. `Java` reads 1 to 9 digits for any run.
    JavaStrict,
    /// strftime formats as chrono 0.4.45 reads them, quirks included: `%f` is
    /// a count of nanoseconds, `%3f` takes exactly three digits and `%s` no
    /// sign, `%z` and its colon forms read `+0930`, `+09 30` and `+09::30`,
    /// and `%Y` takes no space after its sign. Builds a
    /// [`TimeFormat::Chrono`]. A text with no offset is placed in
    /// [`TimeDefaults::zone`](super::TimeDefaults::zone), and one with no year
    /// is an error.
    Chrono,
}

impl TimeFormat {
    /// A [`TimeFormat::Strptime`] from `format` written in `dialect`, a
    /// [`TimeFormat::Java`] for [`StrptimeDialect::Java`], or a
    /// [`TimeFormat::Chrono`] for [`StrptimeDialect::Chrono`].
    ///
    /// # Errors
    ///
    /// [`TimeError::Directive`] for a directive jiff can't parse: one it has
    /// no letter for such as `%?`, a zone abbreviation (`%Z`), a locale form
    /// (`%c`, `%x`) or `%Ez`. In the chrono dialect it is a specifier chrono
    /// has no item for, such as `%Q`.
    /// [`TimeError::Pattern`] for a Java-style pattern letter grippo doesn't
    /// read, an unclosed quote or a stray `]`.
    pub fn strptime(dialect: StrptimeDialect, format: &str) -> Result<Self, TimeError> {
        let built = Self::translate(dialect, format)?;
        if let Self::Strptime(text) = &built {
            for spec in specs(text.as_str())? {
                if !jiff_reads(spec) {
                    return Err(TimeError::Directive(spec.to_owned()));
                }
            }
        }
        Ok(built)
    }

    /// `format` in `dialect` as the format that reads it, with no check that
    /// jiff reads each directive: [`RenderFormat::strftime`] writes it, and
    /// jiff writes directives it can't read, such as `%c`.
    ///
    /// [`RenderFormat::strftime`]: super::RenderFormat::strftime
    pub(super) fn translate(dialect: StrptimeDialect, format: &str) -> Result<Self, TimeError> {
        match dialect {
            StrptimeDialect::Chrono => return ChronoFormat::build(format).map(Self::Chrono),
            StrptimeDialect::Java => return JavaPattern::build(format, false).map(Self::Java),
            StrptimeDialect::JavaStrict => {
                return JavaPattern::build(format, true).map(Self::Java);
            }
            StrptimeDialect::Jiff => {
                return Ok(Self::Strptime(StrptimeFormat::new(format.to_owned())));
            }
            _ => {}
        }
        let mut out = String::with_capacity(format.len() + 8);
        let mut rest = format;
        while let Some(at) = rest.find('%') {
            out.push_str(&rest[..at]);
            let tail = &rest[at + 1..];
            let len = spec_len(tail, &rest[at..])?;
            out.push_str(&directive(dialect, &rest[at..=at + len])?);
            rest = &tail[len..];
        }
        out.push_str(rest);
        Ok(Self::Strptime(StrptimeFormat::new(out)))
    }
}

/// How many bytes of `tail`, the text after a `%`, the directive takes: up to
/// and with its letter, or `%` or `+`. `from` is the text from the `%`.
fn spec_len(tail: &str, from: &str) -> Result<usize, TimeError> {
    tail.char_indices()
        .find(|&(_, c)| c.is_ascii_alphabetic() || matches!(c, '%' | '+'))
        .map(|(i, c)| i + c.len_utf8())
        .ok_or_else(|| TimeError::Directive(from.to_owned()))
}

/// Each directive of `format`, `%` through its letter.
fn specs(format: &str) -> Result<Vec<&str>, TimeError> {
    let mut out = Vec::new();
    let mut rest = format;
    while let Some(at) = rest.find('%') {
        let tail = &rest[at + 1..];
        let len = spec_len(tail, &rest[at..])?;
        out.push(&rest[at..=at + len]);
        rest = &tail[len..];
    }
    Ok(out)
}

/// Whether jiff reads `spec`, one directive in its dialect: the text jiff
/// writes with it, or one of [`READABLE`]. A directive it writes and doesn't
/// read, such as `%Z`, or one it doesn't know, fails here and not on the
/// first record.
fn jiff_reads(spec: &str) -> bool {
    let Ok(at) = jiff::Timestamp::new(1_764_000_000, 123_456_789) else {
        return false;
    };
    let zoned = at.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let mut text = String::new();
    let written = BrokenDownTime::from(&zoned)
        .format(spec.as_bytes(), &mut text)
        .is_ok();
    (written && jiff::fmt::strtime::parse(spec, &text).is_ok())
        || READABLE
            .iter()
            .any(|sample| jiff::fmt::strtime::parse(spec, sample).is_ok())
}

/// Text for a directive jiff reads and won't write, such as `%00f`: digits,
/// names, offsets and white space.
const READABLE: &[&str] = &[
    "0",
    "12",
    "123",
    "123456789",
    "2026",
    "1764000000",
    "Jan",
    "January",
    "Mon",
    "Monday",
    "AM",
    "+00",
    "+0000",
    "+00:00",
    "+00:00:00",
    "Z",
    " ",
    "%",
];

/// One directive, `%` through its letter, in jiff's dialect.
fn directive(dialect: StrptimeDialect, spec: &str) -> Result<Cow<'_, str>, TimeError> {
    let refuse = || Err(TimeError::Directive(spec.to_owned()));
    let mapped = match (dialect, spec) {
        (_, "%Z") | (StrptimeDialect::PercentN, "%c" | "%+" | "%x" | "%X" | "%E") => {
            return refuse();
        }
        (StrptimeDialect::PercentL | StrptimeDialect::Ctime, "%L") => "%f",
        (StrptimeDialect::Ctime, "%o") => "%_m",
        (StrptimeDialect::Ctime, "%q") => "%-m",
        (StrptimeDialect::Ctime, "%g") => "%-d",
        (StrptimeDialect::Ctime, "%l") => "%-I",
        (StrptimeDialect::Ctime, "%w") => "%z",
        (StrptimeDialect::Ctime, "%i") => "%:::z",
        (StrptimeDialect::Ctime, "%j") => "%:z",
        (StrptimeDialect::Ctime, "%k") => "%::z",
        (StrptimeDialect::Ctime, "%D" | "%x") => "%m/%d/%Y",
        (StrptimeDialect::Ctime, "%T" | "%X") => "%H:%M:%S",
        (StrptimeDialect::Ctime, "%r") => "%I:%M:%S %P",
        (StrptimeDialect::Ctime, "%c") => "%a %b %d %H:%M:%S %Y",
        (StrptimeDialect::PercentN, _) if spec.ends_with(['N', 'Q']) => {
            return Ok(Cow::Owned(format!("{}f", &spec[..spec.len() - 1])));
        }
        _ => spec,
    };
    Ok(Cow::Borrowed(mapped))
}
