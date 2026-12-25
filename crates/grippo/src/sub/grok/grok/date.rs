// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/date.rs
// Purpose:   A grok matcher built from a strptime format
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A regex for the timestamps a strptime format reads.
//!
//! jiff's strptime reads a number greedily, up to its width, and never gives
//! a digit back. So a number with a digit after it is matched at its full
//! width, and a directive with no fixed width is refused there. The regex of
//! each number is written from the field table of
//! [`steps`].

use super::GrokError;
use crate::sub::field::steps::{self, Step, Token};

/// A byte of white space, as jiff's strptime reads one: any of the five ASCII
/// ones. A white space byte in the format matches any count of them, none
/// included.
const SPACE: &str = r"[ \t\n\x0C\r]";

/// A regex matching the text jiff's strptime reads for `format`, in jiff's
/// dialect (`TimeFormat::strptime` translates others). Numbers are held to
/// their ranges, a month to 1-12, so `99/99` doesn't match `%m/%d`.
///
/// A blank jiff would skip before a number matches only where the format has
/// one, and a `%s` has 11 digits at most after any leading zeros.
///
/// # Errors
///
/// [`GrokError::Date`] for a directive with no matcher: the locale forms
/// (`%c`, `%x`, `%X`, `%r`), a zone name (`%Z`, `%Q`), a width on anything
/// but a fraction, `%s`, `%f` or `%z` with a digit straight after, `%:::z`
/// before the end, `%n`, `%t` or a modified `%.f` that can end the text, and
/// modifiers jiff doesn't read.
pub fn date_pattern(format: &str) -> Result<String, GrokError> {
    let items = items(format)?;
    let empty = |s: &&Step| matches!(s, Step::Space | Step::Break) || s.can_be_empty();
    let mut end = items.iter().rev().take_while(empty);
    if end.any(|s| matches!(s, Step::Break | Step::DotFraction { bare: false })) {
        return Err(fail(
            format,
            "%n, %t or a modified %.f with nothing after it",
        ));
    }
    let mut out = String::with_capacity(format.len() * 16);
    let mut skip = 0;
    for (i, item) in items.iter().enumerate() {
        if skip > 0 {
            skip -= 1;
            continue;
        }
        match item {
            Step::Lit(c) => regex_syntax::escape_into(c.encode_utf8(&mut [0; 4]), &mut out),
            Step::Space | Step::Break => {
                out.push_str(SPACE);
                out.push('*');
            }
            Step::Name(names) => {
                // jiff folds only ASCII case, so `(?i)` would let `\u{17f}`
                // stand for `s`.
                out.push_str("(?:");
                for (n, name) in names.words().into_iter().enumerate() {
                    if n > 0 {
                        out.push('|');
                    }
                    for b in name.bytes().map(char::from) {
                        out.extend(['[', b.to_ascii_uppercase(), b.to_ascii_lowercase(), ']']);
                    }
                }
                out.push(')');
            }
            _ => {
                let (free, fixed) = item
                    .regexes()
                    .ok_or_else(|| fail(format, "a directive with no matcher"))?;
                if item.ends_text() && i + 1 < items.len() {
                    return Err(fail(format, "%:::z has to end the format"));
                }
                let digit_error = || fail(format, "a digit straight after %s, %f or %z");
                match follow(&items[i + 1..]) {
                    Follow::Clear => {
                        out.push_str("(?:");
                        out.push_str(&free);
                        out.push(')');
                    }
                    Follow::Digit | Follow::Spaced(1..) => {
                        out.push_str("(?:");
                        out.push_str(&fixed.ok_or_else(digit_error)?);
                        out.push(')');
                    }
                    // White space that matches nothing leaves the number a
                    // digit to run into, so the number takes any count of
                    // digits only before white space that is there. An
                    // absent `%.f` has no digit to run, so its white space
                    // may match nothing.
                    Follow::Spaced(0) => {
                        out.push_str("(?:(?:");
                        out.push_str(&free);
                        out.push(')');
                        out.push_str(SPACE);
                        out.push('+');
                        if let Some(fixed) = fixed.or_else(|| item.can_be_empty().then(String::new))
                        {
                            out.push_str("|(?:");
                            out.push_str(&fixed);
                            out.push(')');
                            out.push_str(SPACE);
                            out.push('*');
                        }
                        out.push(')');
                        skip = items[i + 1..]
                            .iter()
                            .take_while(|item| matches!(item, Step::Space | Step::Break))
                            .count();
                    }
                }
            }
        }
    }
    Ok(out)
}

fn fail(format: &str, why: &str) -> GrokError {
    GrokError::Date(format!("{format:?}: {why}"))
}

/// What can come straight after a number.
#[derive(Clone, Copy)]
enum Follow {
    /// No digit can.
    Clear,
    /// A digit can.
    Digit,
    /// White space that may be empty, after this many items that match
    /// nothing, and then a digit.
    Spaced(usize),
}

/// What the next item that can't match nothing makes of a digit after a
/// number. White space can match nothing, so a digit after it can follow.
fn follow(rest: &[Step]) -> Follow {
    for (k, item) in rest.iter().enumerate() {
        match item {
            Step::Lit(c) if c.is_ascii_digit() => return Follow::Digit,
            Step::Space | Step::Break if starts_with_digit(&rest[k..]) => {
                return Follow::Spaced(k);
            }
            item if item.can_be_empty() => {}
            item if item.digit_first() => return Follow::Digit,
            _ => return Follow::Clear,
        }
    }
    Follow::Clear
}

/// Whether the first item of `rest` that can't match nothing can start with
/// a digit.
fn starts_with_digit(rest: &[Step]) -> bool {
    for item in rest {
        match item {
            Step::Lit(c) => return c.is_ascii_digit(),
            Step::Name(_) => return false,
            Step::Space | Step::Break => {}
            item if item.can_be_empty() => {}
            item => return item.digit_first(),
        }
    }
    false
}

/// `format` as steps, with `%D`, `%F`, `%R` and `%T` spelled out.
fn items(format: &str) -> Result<Vec<Step>, GrokError> {
    let tokens = steps::tokens(format).ok_or_else(|| fail(format, "a % at the end"))?;
    let mut items = Vec::new();
    for token in tokens {
        match token {
            Token::Lit(c) => items.push(Step::Lit(c)),
            Token::Space => items.push(Step::Space),
            Token::Dir(ext, letter) => {
                if !ext.strict {
                    return Err(fail(format, "modifiers jiff doesn't read"));
                }
                // A flag changes only how jiff writes a number, never what it reads.
                match (letter, ext.colons, ext.dot) {
                    ('f', 0, true) | ('f' | 'N', 0, false) => {}
                    (_, _, true) => return Err(fail(format, "only %.f takes a dot")),
                    (_, _, false) if ext.jiff_width.is_some() => {
                        return Err(fail(format, "a width on a number"));
                    }
                    ('z', 0..=3, _) => {}
                    (_, 1.., _) => {
                        return Err(fail(format, "colons on a directive other than %z"));
                    }
                    _ => {}
                }
                steps::directive(ext, letter, &mut items)
                    .ok_or_else(|| fail(format, &format!("%{letter} has no matcher")))?;
            }
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Formats held against jiff, with lines that hit and lines that miss.
    const FORMATS: &[(&str, &[&str], &[&str])] = &[
        (
            "%Y-%m-%dT%H:%M:%S%.f%:z",
            &["2026-11-27T18:30:00.123456+11:00", "2026-1-7T8:3:0-05:00"],
            &["2026-13-27T18:30:00+11:00", "2026-11-27T18:30:00+1100"],
        ),
        (
            "%d/%b/%Y:%H:%M:%S %z",
            &["27/Nov/2026:18:30:00 +1100", "27/nov/2026:18:30:00  -0530"],
            &["27/Nov/2026:18:30:00 +11:00", "32/Nov/2026:18:30:00 +1100"],
        ),
        (
            "%b %e %H:%M:%S",
            &["Nov  7 08:03:00", "Nov 27 18:30:60"],
            &["Nov 7 08:61:00"],
        ),
        (
            "%a, %d %b %Y %T %z",
            &["Fri, 27 Nov 2026 18:30:00 +1100"],
            &["Fry, 27 Nov 2026 18:30:00 +1100"],
        ),
        (
            "%Y%m%d%H%M%S",
            &["20261127183000"],
            &["20261127186000", "20261327183000"],
        ),
        (
            "%m/%d/%y %I:%M:%S %p",
            &["11/27/26 06:30:00 PM", "1/7/26 6:30:00 am"],
            &["11/27/26 13:30:00 PM"],
        ),
        (
            "%A, %B %d, %Y %l:%M %P",
            &["Friday, November 27, 2026  6:30 pm"],
            &["Friday, Nov 27, 2026 6:30 pm"],
        ),
        ("%s", &["1795768200", "-86400"], &["1795768200.5"]),
        ("%s.%f", &["1795768200.123"], &["1795768200."]),
        (
            "%F %T%.f",
            &["2026-11-27 18:30:00", "2026-11-27 18:30:00.5"],
            &["2026-11-27 18:30:00."],
        ),
        ("%D %R", &["11/27/26 18:30"], &["11/27/2026 18:30"]),
        ("%k:%M:%S", &[" 8:30:00", "18:30:00"], &["24:30:00"]),
        (
            "%C%y-%j",
            &["2026-331", "2026-001", "2026-366"],
            &["2026-367", "2026-000"],
        ),
        ("%G-W%V-%u", &["2026-W48-5"], &["2026-W54-5", "2026-W48-8"]),
        ("%Y %U %W %w", &["2026 47 48 5"], &["2026 54 48 5"]),
        ("%H%M%S%.f", &["183000", "183000.25"], &["186000"]),
        (
            "%Y-%m-%d %H:%M:%S%::z",
            &["2026-11-27 18:30:00+11:00:00"],
            &["2026-11-27 18:30:00+11:00"],
        ),
        (
            "%Y-%m-%dT%H:%M%:::z",
            &["2026-11-27T18:30+11", "2026-11-27T18:30+05:30"],
            &["2026-11-27T18:30+1100"],
        ),
        (
            "%Y-%m-%d %H:%M:%S",
            &[
                "2026-12-06 12:30:00",
                "2026-12-06\n12:30:00",
                "2026-12-06\t\r\n \x0C12:30:00",
                "2026-12-0612:30:00",
                "2026-12-6 8:3:0",
            ],
            &["2026-12-612:30:00", "2026-12-06\x0B12:30:00"],
        ),
        ("%d%m%Y", &["27112026"], &["27132026"]),
        ("100%% at %Y", &["100% at 2026"], &["100 at 2026"]),
    ];

    fn whole(format: &str) -> regex::Regex {
        let re = date_pattern(format).unwrap();
        regex::Regex::new(&format!("^(?:{re})$")).unwrap()
    }

    /// An absent `%.f` before white space and a digit leaves the white space
    /// free to match nothing, as jiff reads it.
    #[test]
    fn an_absent_fraction_leaves_its_white_space_optional() {
        let format = "%T%.f %Y";
        let re = whole(format);
        for (text, hit) in [
            ("18:30:00 2026", true),
            ("18:30:002026", true),
            ("18:30:00.5 2026", true),
            ("18:30:00.52026", false),
        ] {
            assert_eq!(re.is_match(text), hit, "{text}");
            let read = jiff::fmt::strtime::parse(format, text).is_ok();
            assert_eq!(read, hit, "jiff on {text}");
        }
    }

    #[test]
    fn a_format_matches_its_hits_and_none_of_its_misses() {
        for (format, hits, misses) in FORMATS {
            let re = whole(format);
            for hit in *hits {
                assert!(re.is_match(hit), "{format} should match {hit:?}");
            }
            for miss in *misses {
                assert!(!re.is_match(miss), "{format} matched {miss:?}");
            }
        }
    }

    /// Each field's regexes match the digit strings of its values and no others: up to its digits
    /// where none follows, all of them where a digit can.
    #[test]
    fn a_field_regex_matches_the_digit_strings_of_its_values() {
        use steps::Field::{
            Century, ClockHour, Day, DayOfYear, Hour, Hour12, IsoWeek, Minute, Month, Second, Week,
            WeekdayMon, WeekdaySun, Year, Year2,
        };
        let anchored = |re: &str| regex::Regex::new(&format!("^(?:{re})$")).unwrap();
        for field in [
            Year, Year2, Month, Day, DayOfYear, Hour, ClockHour, Hour12, Minute, Second, Week,
            IsoWeek, WeekdayMon, WeekdaySun, Century,
        ] {
            let spec = field.spec();
            let signed = matches!(field, Year | Century);
            let digits = usize::from(spec.digits);
            let (free, fixed) = (anchored(spec.free), anchored(spec.fixed.unwrap()));
            for len in 0..=(digits + 1).min(4) {
                for n in 0..10_i64.pow(u32::try_from(len).unwrap()) {
                    let value = if len == 0 {
                        String::new()
                    } else {
                        format!("{n:0len$}")
                    };
                    for lead in ["", "+", "-", " "] {
                        let text = format!("{lead}{value}");
                        let sign = lead.is_empty() || (signed && lead != " ");
                        let valued = len > 0 && (spec.lo..=spec.hi).contains(&n);
                        assert_eq!(
                            free.is_match(&text),
                            sign && valued && len <= digits,
                            "{field:?} free on {text:?}"
                        );
                        assert_eq!(
                            fixed.is_match(&text),
                            sign && valued && len == digits,
                            "{field:?} fixed on {text:?}"
                        );
                    }
                }
            }
        }
        for (field, text, matches) in [
            (steps::Field::Epoch, "-12345678901", true),
            (steps::Field::Epoch, "123456789012", false),
            (steps::Field::Fraction, "123456789", true),
            (steps::Field::Fraction, "1234567890", false),
        ] {
            let re = anchored(field.spec().regex(false));
            assert_eq!(re.is_match(text), matches, "{field:?} on {text:?}");
        }
    }

    #[test]
    fn a_directive_with_no_matcher_is_refused() {
        for format in [
            "%Z", "%c", "%x", "%X", "%r", "%Q", "%s%H", "%f%M", "%z%H", "%.f%S", "%:::z %H", "%5Y",
            "%Y%", "%:H", "%.3S", "%E", "%--Y", "%-0Y", "%999f", "%.999f", "%Y%n", "%Y%t ",
            "%S%-.f", "%S%3.f ",
        ] {
            assert!(
                matches!(date_pattern(format), Err(GrokError::Date(_))),
                "{format} built"
            );
        }
        for format in ["%-Y", "%Y%n%m", "%S%-.f %Y", "%3f", "%S%.3f"] {
            assert!(date_pattern(format).is_ok(), "{format}");
        }
    }

    #[cfg(feature = "time")]
    mod held_to_jiff {
        use super::*;
        use jiff::Timestamp;
        use jiff::fmt::strtime::{self, BrokenDownTime};
        use jiff::tz::Offset;
        use proptest::prelude::*;
        use proptest::string::string_regex;

        /// Every text the regex matches, jiff reads.
        #[test]
        fn jiff_reads_every_match() {
            for (format, _, _) in FORMATS {
                let re = date_pattern(format).unwrap();
                proptest!(ProptestConfig::with_cases(256), |(text in string_regex(&re).unwrap())| {
                    prop_assert!(
                        strtime::parse(format, &text).is_ok(),
                        "{} matched {:?}, which jiff refuses", format, text
                    );
                });
            }
        }

        /// Every instant jiff writes in the format, the regex matches.
        #[test]
        fn the_regex_matches_what_jiff_writes() {
            for (format, _, _) in FORMATS {
                let re = whole(format);
                for k in 0..500_i64 {
                    let second = -2_208_988_800 + k * 12_623_401;
                    let nanos = i32::try_from((k * 7_919_123) % 1_000_000_000).unwrap();
                    let offset = i32::try_from(((k * 37) % 105 - 48) * 15 * 60).unwrap();
                    let offset = Offset::from_seconds(offset).unwrap();
                    let at = Timestamp::new(second, nanos).unwrap();
                    let mut tm = BrokenDownTime::from(offset.to_datetime(at));
                    tm.set_offset(Some(offset));
                    tm.set_timestamp(Some(at));
                    let text = tm.to_string(format).unwrap();
                    assert!(re.is_match(&text), "{format} missed {text:?}");
                }
            }
        }
    }
}
