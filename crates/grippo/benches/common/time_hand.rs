// Project:   grippo
// File:      crates/grippo/benches/common/time_hand.rs
// Purpose:   The consumer's hand-written date reader, as the `hand` arm of the time bench
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A production log pipeline's hand-written date reader: `parse_date` and what it calls.
//! Only imports and the lint allowance differ. Its figure includes rendering, as `parse_date`
//! writes the instant as text. Delete this file and the `hand` lines of `time_rows.rs` to take
//! the arm out.

#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the consumer's code, kept as it stands"
)]

use std::borrow::Cow;

use chrono::{
    DateTime, Datelike, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, Offset, TimeZone, Utc,
};
use chrono_tz::Tz;

/// The output shape: ISO 8601 with milliseconds, ending in `Z`.
///
/// Everything is converted to UTC before it is formatted, and Elastic writes
/// that zone as `Z` rather than `+00:00`.
const ISO_OUT: &str = "%Y-%m-%dT%H:%M:%S%.3fZ";

/// The same shape in a zone that is not UTC, which prints its offset.
const OFFSET_OUT: &str = "%Y-%m-%dT%H:%M:%S%.3f%:z";

/// Zero offset, the fallback when no zone is named anywhere.
const UTC_OFFSET: FixedOffset = match FixedOffset::east_opt(0) {
    Some(offset) => offset,
    None => panic!("zero is a valid offset"),
};

/// Parse `input` against each format in turn, returning the first success.
///
/// `timezone` is the processor's own `timezone` setting, applied only when the
/// format itself carries no zone -- an offset in the text always wins.
#[must_use]
pub fn parse_date(input: &str, formats: &[&str], timezone: Option<&str>) -> Option<String> {
    parse_date_out(input, formats, timezone, None)
}

/// As [`parse_date`], with the processor's `output_format` applied.
///
/// A pipeline that reformats a timestamp and feeds it to the NEXT date
/// processor depends on this: without it the second parse sees the ISO form
/// its own format list does not describe, and the field stops being set.
#[must_use]
pub fn parse_date_out(
    input: &str,
    formats: &[&str],
    timezone: Option<&str>,
    output_format: Option<&str>,
) -> Option<String> {
    let input = input.trim();

    // `ZoneId.of` throws BEFORE any parsing, so a processor configured with a
    // zone Java does not know fails outright and runs its `on_failure` --
    // which for cisco/ftd removes `event.timezone` and re-parses as UTC.
    // Falling back to UTC here instead kept a field Elasticsearch had deleted.
    if let Some(zone) = timezone.filter(|zone| !zone.trim().is_empty())
        && resolve_zone(zone).is_none()
    {
        return None;
    }

    let parsed = formats
        .iter()
        .find_map(|format| parse_one(input, format, timezone))?;

    // The processor's OWN `timezone` is the output zone too, not just the
    // parsing one: Elasticsearch formats the instant in it, so a pipeline's
    // `timezone: '{{{event.timezone}}}'` writes `+03:30` where rendering in
    // UTC writes `Z` an offset out. A zone the text named rather than the
    // processor still renders in UTC, which is what the corpus carries, and a
    // configured zone that IS UTC renders `Z` rather than `+00:00`.
    let configured = timezone
        .and_then(resolve_zone)
        .map(|zone| zone.offset_at(parsed.to_utc()))
        .filter(|offset| {
            offset.local_minus_utc() != 0 && output_format.is_none() && !offset_in_text(input)
        });

    if let Some(zone) = configured {
        return Some(parsed.with_timezone(&zone).format(OFFSET_OUT).to_string());
    }
    // The reserved words are reserved on the OUTPUT side too, and none of them
    // is a Java pattern.
    if let Some(named) = output_format.and_then(|name| named_output(name, &parsed)) {
        return Some(named);
    }
    let out = output_format.map_or(Cow::Borrowed(ISO_OUT), java_to_chrono);
    Some(parsed.with_timezone(&Utc).format(&out).to_string())
}

/// An `output_format` naming one of Elasticsearch's own formats rather than
/// spelling a Java pattern, rendered the way Elasticsearch renders it.
///
/// `None` for anything else, which leaves a real Java pattern to
/// [`java_to_chrono`]. That translator reads EVERY letter of its input as a
/// pattern letter, so a reserved word reaching it comes back as arithmetic on
/// the wrong fields: `epoch_millis` resolves to `%-I_%-M%-S`, which turned
/// endace's epoch into `10_4839` and threw in the `convert` after it, taking
/// the whole pipeline down its `on_failure` path.
fn named_output(name: &str, parsed: &DateTime<FixedOffset>) -> Option<String> {
    let utc = parsed.with_timezone(&Utc);
    Some(match name {
        "UNIX_MS" | "epoch_millis" => utc.timestamp_millis().to_string(),
        "UNIX" | "epoch_second" => {
            let seconds = utc.timestamp();
            let nanos = utc.timestamp_subsec_nanos();
            if nanos == 0 {
                seconds.to_string()
            } else if seconds < 0 {
                // A pre-1970 instant FLOORS its seconds, so half a second
                // before the epoch is second -1 plus 500 ms and printing the
                // pair as they stand gives -1.5 rather than -0.5.
                let whole = -(seconds + 1);
                let fraction = format!("{:09}", 1_000_000_000 - u64::from(nanos));
                format!("-{whole}.{}", fraction.trim_end_matches('0'))
            } else {
                let fraction = format!("{nanos:09}");
                format!("{seconds}.{}", fraction.trim_end_matches('0'))
            }
        }
        // Elasticsearch's nanosecond printer takes between three and nine
        // fraction digits, dropping trailing zeros above the third.
        "strict_date_optional_time_nanos" => {
            let nanos = utc.format("%9f").to_string();
            let trimmed = nanos.trim_end_matches('0');
            let fraction = if trimmed.len() < 3 {
                &nanos[..3]
            } else {
                trimmed
            };
            format!("{}.{fraction}Z", utc.format("%Y-%m-%dT%H:%M:%S"))
        }
        "date_time_no_millis" | "strict_date_time_no_millis" => {
            utc.format("%Y-%m-%dT%H:%M:%SZ").to_string()
        }
        "strict_date" | "date" => utc.format("%Y-%m-%d").to_string(),
        "basic_date" => utc.format("%Y%m%d").to_string(),
        "ISO8601"
        | "strict_date_optional_time"
        | "date_optional_time"
        | "date_time"
        | "strict_date_time" => utc.format(ISO_OUT).to_string(),
        // A Java pattern, or `TAI64N`, which the parse side declines too.
        _ => return None,
    })
}

/// Whether the TEXT carried a zone of its own, which beats the processor's.
fn offset_in_text(input: &str) -> bool {
    // Only past the date, so `2023-10-16` is not read as carrying one. `get`
    // rather than a slice, because byte 10 lands mid-character on a text whose
    // date is spelled with anything multi-byte and the slice panics there.
    let Some(past_date) = input.get(10..).filter(|rest| !rest.is_empty()) else {
        return false;
    };
    input.ends_with('Z') || past_date.contains('+') || past_date.rfind('-').is_some_and(|at| at > 2)
}

fn parse_one(input: &str, format: &str, timezone: Option<&str>) -> Option<DateTime<FixedOffset>> {
    match format {
        // Elastic scales the WHOLE double to milliseconds and truncates
        // (`Instant.ofEpochMilli((long) (Double.parseDouble(date) * 1000.0))`),
        // so its resolution stops at the millisecond. Taking the fraction off
        // first instead loses precision the integer seconds have already eaten:
        // `1742799479.852 - 1742799479.0` is 0.851999998, which renders .851
        // where Elastic renders .852.
        // Zero is a TIMESTAMP, not a missing value: Elastic renders it
        // 1970-01-01T00:00:00.000Z, and ti_misp ships events whose
        // `publish_timestamp` is exactly that. Rejecting it sent 28 of its 59
        // events down the on_failure path with the epoch left as the string
        // "0". A negative is pre-1970 and equally real.
        // `epoch_second` and `epoch_millis` are the same two formats under
        // Elasticsearch's own names. A pipeline written against the ingest
        // node spells them that way and never says UNIX, so recognising only
        // the Beats spelling sent every such date down its on_failure path --
        // one stream failed all 10 of its events on one `epoch_second`
        // field. 73 uses across 19 pipelines, one stream alone holding 30.
        "UNIX" | "epoch_second" => {
            let seconds = input.parse::<f64>().ok()?;
            #[allow(clippy::cast_possible_truncation)]
            DateTime::from_timestamp_millis((seconds * 1000.0) as i64).map(Into::into)
        }
        "UNIX_MS" | "epoch_millis" => {
            let millis = input.parse::<i64>().ok()?;
            DateTime::from_timestamp_millis(millis).map(Into::into)
        }
        // TAI64N labels are hex, and the leap-second table they need to become
        // UTC is not carried here. Falling through is honest; guessing is not.
        "TAI64N" => None,
        // Elasticsearch's own named formats, not Java patterns; every one of
        // them is ISO 8601 with a different optionality, and nanosecond
        // precision renders back at Elastic's milliseconds.
        // `iso8601` is the only one of them with a COMMA branch of its own --
        // its builder appends the fraction twice, once behind a `.` and once
        // behind a `,` -- so a keycloak line stamped `2024-07-17T12:05:32,104`
        // parses there and nowhere else.
        "ISO8601" => parse_iso8601(input).or_else(|| parse_iso8601(&comma_fraction_as_dot(input)?)),
        "strict_date_optional_time_nanos"
        | "strict_date_optional_time"
        | "date_optional_time"
        | "date_time"
        | "date_time_no_millis"
        | "strict_date_time"
        | "strict_date_time_no_millis" => parse_iso8601(input),
        // Two more of Elasticsearch's own names, and DATE-ONLY: `strict_date`
        // is `yyyy-MM-dd` and `basic_date` the same without separators, both
        // resolved to a `LocalDate` and stored at midnight UTC. Unnamed they
        // reach the Java translator, which reads every letter of `strict_date`
        // as a pattern letter and matches nothing -- which cost one pipeline's
        // vulnerability stream its disclosure and solution dates and every
        // processor behind them.
        "strict_date" | "date" => parse_java(input, "yyyy-MM-dd", timezone),
        "basic_date" => parse_java(input, "yyyyMMdd", timezone),
        java => parse_java(input, java, timezone),
    }
}

/// The same text with a fraction-separating comma respelt as a dot, or `None`
/// where there is no comma to respell.
///
/// Allocates only for a text that carries one, which is the rare case -- and
/// only the SECONDS separator is rewritten, so a comma anywhere else leaves the
/// text alone and the parse declines the way it did.
fn comma_fraction_as_dot(input: &str) -> Option<String> {
    let at = input.find(',')?;
    let bytes = input.as_bytes();
    let before = bytes[..at].last()?;
    let after = bytes.get(at + 1)?;
    if !before.is_ascii_digit() || !after.is_ascii_digit() {
        return None;
    }
    let mut out = String::with_capacity(input.len());
    out.push_str(&input[..at]);
    out.push('.');
    out.push_str(&input[at + 1..]);
    Some(out)
}

fn parse_iso8601(input: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(input)
        .or_else(|_| DateTime::parse_from_str(input, "%Y-%m-%dT%H:%M:%S%.f%:z"))
        .or_else(|_| DateTime::parse_from_str(input, "%Y-%m-%dT%H:%M:%S%z"))
        .ok()
        .or_else(|| {
            NaiveDateTime::parse_from_str(input, "%Y-%m-%dT%H:%M:%S%.f")
                .ok()
                .and_then(|naive| Utc.from_utc_datetime(&naive).fixed_offset().into())
        })
        // "optional_time": the time is optional, so a bare date is still valid
        // ISO 8601 and Elasticsearch reads it as midnight UTC.
        .or_else(|| {
            NaiveDate::parse_from_str(input, "%Y-%m-%d")
                .ok()
                .and_then(|date| date.and_hms_opt(0, 0, 0))
                .and_then(|naive| Utc.from_utc_datetime(&naive).fixed_offset().into())
        })
}

/// Parse against a Java pattern, expanding its optional sections first.
///
/// `[EEE, ]MMM [ ]d[, yyyy] HH:mm:ss[.SSS][ z]` is one pattern to Java and
/// thirty-two to chrono, which has no optional syntax -- so the brackets used
/// to reach the format string as literal characters and the pattern matched
/// nothing at all.
/// A yearless date fell back to whatever `@timestamp` already held,
/// which the comparison skips, so only `event.start` and `event.end` showed it.
fn parse_java(input: &str, java: &str, timezone: Option<&str>) -> Option<DateTime<FixedOffset>> {
    // Almost every vendor pattern carries no optional section at all, and
    // building a one-element `Vec` for it is an allocation per format per
    // event.
    if !java.contains('[') {
        return parse_java_exact(input, java, timezone);
    }
    let sections = optional_sections(java);
    if sections.is_empty() {
        return parse_java_exact(input, java, timezone);
    }
    let readings = 1u32 << sections.len().min(READING_BITS);
    for mask in 0..readings {
        let candidate = reading(java, &sections, mask);
        if let Some(parsed) = parse_java_exact(input, &candidate, timezone) {
            return Some(parsed);
        }
    }
    // The readings are capped, and the ALL-ABSENT one is the last of them --
    // so it is exactly what a truncation loses. Java reaches it by taking no
    // optional section at all, which is the reading a pattern of nine
    // fractional-second alternatives needs for a text carrying none.
    if sections.len() > READING_BITS {
        return parse_java_exact(input, &reading(java, &sections, u32::MAX), timezone);
    }
    None
}

/// How many optional sections are expanded exhaustively.
///
/// Ten is 1,024 readings, above the nine that `amazon_security_lake`'s
/// fractional-second pattern spells and far above every other pattern in the
/// tree. The bound is on the WORK a text that matches nothing can ask for.
const READING_BITS: usize = 10;

/// The top-level `[...]` sections of a pattern, as byte ranges.
///
/// A nested bracket stays inside its parent's body and reaches the translator
/// verbatim, which is how this has always read them.
fn optional_sections(java: &str) -> Vec<(usize, usize)> {
    let mut sections = Vec::new();
    let mut depth = 0usize;
    let mut open = 0usize;
    for (index, c) in java.char_indices() {
        match c {
            '[' => {
                if depth == 0 {
                    open = index;
                }
                depth += 1;
            }
            ']' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    sections.push((open, index));
                }
            }
            _ => {}
        }
    }
    sections
}

/// One reading of a pattern, with each optional section kept or dropped.
///
/// Bit `n - 1 - k` of `mask` drops section `k`, so counting up from zero walks
/// the readings fullest-first: Java takes an optional section when it can, and
/// `[ yyyy]` present must be tried before `[ yyyy]` absent or a date carrying a
/// year parses without it and the year is silently replaced by this one.
///
/// Built one at a time rather than collected. A nine-section pattern has 512
/// readings, and materialising them allocated dozens of strings for a date that
/// matches on the first.
///
/// A section past [`READING_BITS`] is kept, because the counting has no bit
/// left for it; `u32::MAX` still drops every one, which is the all-absent
/// reading the caller falls back to.
fn reading(java: &str, sections: &[(usize, usize)], mask: u32) -> String {
    let counted = sections.len().min(READING_BITS);
    let mut out = String::with_capacity(java.len());
    let mut at = 0usize;
    for (index, (open, close)) in sections.iter().enumerate() {
        out.push_str(&java[at..*open]);
        let drop = match counted.checked_sub(index + 1) {
            Some(shift) => mask >> shift & 1 == 1,
            None => mask == u32::MAX,
        };
        if !drop {
            out.push_str(&java[*open + 1..*close]);
        }
        at = *close + 1;
    }
    out.push_str(&java[at..]);
    out
}

/// The DATE alone, from a pattern whose time Java refuses to resolve.
///
/// chrono cannot hold a fraction without a second either, so `NaiveDateTime`
/// is no use here: the fields go into a `Parsed` and only the date comes back
/// out of it. The trailing zone is split off by hand for the same reason
/// [`parse_naive`] does it -- chrono's `%Z` consumes far more than a name.
fn parse_date_only(
    input: &str,
    chrono: &str,
    timezone: Option<&str>,
) -> Option<DateTime<FixedOffset>> {
    use chrono::format::{Parsed, StrftimeItems, parse};

    let mut named = None;
    let (text, pattern) = match chrono.strip_suffix("%Z") {
        Some(stem) => {
            let trimmed = input.trim_end();
            // Counted from the END: the character before the abbreviation may
            // be multi-byte, and one past its first byte is not a boundary.
            let start = trimmed.len()
                - trimmed
                    .chars()
                    .rev()
                    .take_while(char::is_ascii_alphabetic)
                    .count();
            let (head, zone) = trimmed.split_at(start);
            if zone.is_empty() {
                return None;
            }
            named = Some(zone);
            (head.trim_end(), stem.trim_end())
        }
        None => (input, chrono),
    };

    let mut parsed = Parsed::new();
    parse(&mut parsed, text, StrftimeItems::new(pattern)).ok()?;
    let naive = parsed.to_naive_date().ok()?.and_time(NaiveTime::MIN);

    parsed
        .to_fixed_offset()
        .ok()
        .map(ProcessorZone::Fixed)
        .or_else(|| named.and_then(text_zone))
        .or_else(|| timezone.and_then(resolve_zone))
        .unwrap_or(ProcessorZone::Fixed(UTC_OFFSET))
        .read_local(&naive)
}

/// Whether a chrono pattern names a field under either of its two spellings.
///
/// chrono writes the zero-padded and the unpadded directive differently, and a
/// Java run of one letter translates to the second of them.
fn names_both(chrono: &str, padded: &str, bare: &str) -> bool {
    chrono.contains(padded) || chrono.contains(bare)
}

/// Which of hour, minute, second and fraction a chrono pattern names.
///
/// Walked rather than searched for substrings: the fraction is spelled `%.f`
/// and `%1f` through `%9f`, and a directive's modifiers sit between the `%`
/// and the letter that names the field.
fn time_parts(chrono: &str) -> (bool, bool, bool, bool) {
    let (mut hour, mut minute, mut second, mut fraction) = (false, false, false, false);
    let mut chars = chrono.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        let mut letter = chars.next();
        while letter.is_some_and(|c| matches!(c, '-' | '.' | ':' | '#' | '0'..='9')) {
            letter = chars.next();
        }
        match letter {
            Some('H' | 'I' | 'k' | 'l') => hour = true,
            Some('M') => minute = true,
            Some('S') => second = true,
            Some('f') => fraction = true,
            _ => {}
        }
    }
    (hour, minute, second, fraction)
}

/// A pattern spelling Java's week-based year `Y`, read the way Java reads it.
///
/// `Y` is `WeekFields.weekBasedYear()`, which is NOT `ChronoField.YEAR` -- so a
/// month and a day beside it have no year to build a date with and Java
/// resolves the date from the week fields alone. With no week and no day of
/// the week in the text that is the first day of the year's first week.
///
/// `symantec_endpoint`'s pipeline spells `YYYY-dd-MM HH:mm:ss` where it means
/// `yyyy-MM-dd HH:mm:ss`, so `2020-01-16 08:00:31` arrives as week-based year
/// 2020, day-of-month 1 and month 16. Elasticsearch reads it faithfully and
/// writes `2019-12-29T08:00:31.000Z`; the vendor's spelling is the bug, and
/// matching what the other engine does with it is the parity. Failing the
/// parse instead raised out of the date processor and cost the whole event.
///
/// Returns `None` for any pattern letter this does not read, and for one that
/// also names a real year -- both fall back to the ordinary reading.
fn parse_week_based_year(
    input: &str,
    java: &str,
    timezone: Option<&str>,
) -> Option<DateTime<FixedOffset>> {
    let mut rest = input;
    let mut week_year: Option<i32> = None;
    let (mut hour, mut minute, mut second, mut nanos) = (0u32, 0u32, 0u32, 0u32);
    let mut chars = java.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\'' {
            // Java quotes a literal run, and doubles the quote for one of its
            // own. An empty pair `''` is the quote character itself.
            if chars.peek() == Some(&'\'') {
                chars.next();
                rest = rest.strip_prefix('\'')?;
                continue;
            }
            for quoted in chars.by_ref() {
                if quoted == '\'' {
                    break;
                }
                rest = rest.strip_prefix(quoted)?;
            }
            continue;
        }
        if !c.is_ascii_alphabetic() {
            rest = rest.strip_prefix(c)?;
            continue;
        }
        let mut run = 1usize;
        while chars.peek() == Some(&c) {
            chars.next();
            run += 1;
        }
        let (value, tail) = take_digits(rest, run)?;
        rest = tail;
        match c {
            'Y' => week_year = Some(i32::try_from(value).ok()?),
            // A field whose digits are read only to consume them: without a
            // year Java builds no date out of them.
            'M' | 'L' | 'd' | 'D' | 'w' | 'W' | 'F' => {}
            'H' | 'k' => hour = value,
            'm' => minute = value,
            's' => second = value,
            'S' => nanos = value * 10u32.pow(u32::try_from(9 - run.min(9)).ok()?),
            // A real year, a zone, a half of the day, a name -- each of them
            // changes the reading, so the pattern goes back to the ordinary path.
            _ => return None,
        }
    }
    if !rest.is_empty() {
        return None;
    }

    let naive =
        first_day_of_week_year(week_year?)?.and_hms_nano_opt(hour, minute, second, nanos)?;
    timezone
        .and_then(resolve_zone)
        .unwrap_or(ProcessorZone::Fixed(UTC_OFFSET))
        .read_local(&naive)
}

/// Digits off the front of `text`: exactly `width` of them, or the whole run
/// where the pattern letter stood alone and Java parses greedily.
fn take_digits(text: &str, width: usize) -> Option<(u32, &str)> {
    let digits = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len())
        .min(if width > 1 { width } else { text.len() });
    if digits == 0 || (width > 1 && digits < width) {
        return None;
    }
    Some((text[..digits].parse().ok()?, &text[digits..]))
}

/// The first day of the first week of a week-based year.
///
/// `WeekFields.of(Locale.ROOT)` starts its week on SUNDAY and needs one day in
/// the first week, so week one is the week holding January 1 and its first day
/// is the Sunday on or before it.
fn first_day_of_week_year(year: i32) -> Option<NaiveDate> {
    let first = NaiveDate::from_ymd_opt(year, 1, 1)?;
    first.checked_sub_days(chrono::Days::new(u64::from(
        first.weekday().num_days_from_sunday(),
    )))
}

/// Parse against one fully-resolved pattern, zoned first, then local.
///
/// A `yyyy` sets a MINIMUM width of four on the text, which chrono's `%Y` does
/// not: `dd/MM/yyyy H:mm:ss` over servicenow's `24/10/23 7:07:31` read a year
/// of 23, and the zone that then applied was `America/Los_Angeles`'s local mean
/// time at -07:53. Java declines that reading and falls through to the `dd/MM/yy`
/// format the same list carries.
fn parse_java_exact(
    input: &str,
    java: &str,
    timezone: Option<&str>,
) -> Option<DateTime<FixedOffset>> {
    let parsed = parse_java_exact_any(input, java, timezone)?;
    let year = parsed.year();
    if (0..1000).contains(&year) && wide_year(java) && !input.contains(&format!("{year:04}")) {
        return None;
    }
    Some(parsed)
}

/// Whether a Java pattern spells its year four letters or more, outside quotes.
fn wide_year(java: &str) -> bool {
    let mut chars = java.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            // A quoted run is a literal, and `''` is a literal quote.
            if chars.peek() == Some(&'\'') {
                chars.next();
                continue;
            }
            for lit in chars.by_ref() {
                if lit == '\'' {
                    break;
                }
            }
            continue;
        }
        if !matches!(c, 'y' | 'u') {
            continue;
        }
        let mut run = 1usize;
        while chars.peek() == Some(&c) {
            chars.next();
            run += 1;
        }
        if run >= 4 {
            return true;
        }
    }
    false
}

/// [`parse_java_exact`] without the year-width check, so every reading it holds
/// answers through one place.
fn parse_java_exact_any(
    input: &str,
    java: &str,
    timezone: Option<&str>,
) -> Option<DateTime<FixedOffset>> {
    // A WEEK-BASED year names no year, so the month and day beside it build no
    // date and Java resolves one from the week fields alone. Declines to the
    // ordinary reading below for a pattern it cannot walk.
    if java.contains('Y')
        && let Some(parsed) = parse_week_based_year(input, java, timezone)
    {
        return Some(parsed);
    }
    // `h` with no `a` names no half of the day, so Java resolves no hour and
    // drops the whole time group, keeping the date and the offset. The hour is
    // read as 24-hour so the text is still consumed, and the time discarded.
    let chrono = java_to_chrono(java);
    if chrono.contains("%I") && !chrono.contains("%p") {
        let readable = Cow::Owned(chrono.replace("%I", "%H"));
        return parse_java_exact_chrono(input, readable, timezone)?
            .with_time(NaiveTime::MIN)
            .single();
    }
    // Java's `resolveTimeLenient` will not invent a SECOND between a minute it
    // was given and a fraction it was given, nor a minute between an hour and a
    // second, so it resolves no time at all and the date processor stores the
    // date at midnight. f5_bigip's `yyyy-MM-dd:HH:mm.SSSz` is exactly that:
    // Elasticsearch reads `2019-01-01:01:01.000Z` as `2019-01-01T00:00:00.000Z`.
    //
    // Only a pattern MISSING one of the two can have such a gap, and a
    // two-byte search answers that far more cheaply than the walk does -- which
    // matters because this runs per format per event.
    if !names_both(&chrono, "%M", "%-M") || !names_both(&chrono, "%S", "%-S") {
        let (hour, minute, second, fraction) = time_parts(&chrono);
        let no_minute_below_one = !minute && (second || fraction);
        let no_second_below_a_fraction = minute && !second && fraction;
        if hour && (no_minute_below_one || no_second_below_a_fraction) {
            return parse_date_only(input, &chrono, timezone);
        }
    }
    parse_java_exact_chrono(input, chrono, timezone)
}

/// [`parse_java_exact`] once its pattern is settled, so the clock-hour case can
/// rewrite the pattern and still reach the whole parse ladder.
fn parse_java_exact_chrono(
    input: &str,
    mut chrono: Cow<'_, str>,
    timezone: Option<&str>,
) -> Option<DateTime<FixedOffset>> {
    // The date processor resolves the date from its numeric fields and
    // IGNORES a day name that disagrees -- one pipeline's fixtures carry a "Tue"
    // on a Wednesday and Elasticsearch parses them. chrono cross-checks and
    // rejects, so a LEADING day name is dropped from both sides; the
    // separators that follow it sit in both and keep the parse aligned.
    let input = if let Some(rest) = chrono
        .strip_prefix("%a")
        .or_else(|| chrono.strip_prefix("%A"))
    {
        let rest = rest.to_string();
        chrono = Cow::Owned(rest);
        Cow::Owned(
            input
                .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                .to_string(),
        )
    } else {
        Cow::Borrowed(input)
    };

    // Java resolves a partial date against `Instant.EPOCH` with the ingesting
    // node's year written over it, so a missing year is the current one and a
    // missing month and day are January 1 rather than today's date. The text is
    // prefixed rather than the parse failing.
    let (has_year, has_month_or_day) = date_parts(&chrono);
    let input = match (has_year, has_month_or_day) {
        // Complete, or a year with no month and day -- which no vendor pattern
        // spells, so it is left to parse as it stands.
        (true, _) => input,
        // A BSD syslog date: the month and day are in the text, the year is not.
        (false, true) => {
            chrono = Cow::Owned(format!("%Y {chrono}"));
            Cow::Owned(format!("{} {input}", Utc::now().year()))
        }
        // No date at all, which is sentinel_one's `HH:mm:ss.SSS`.
        (false, false) => {
            chrono = Cow::Owned(format!("%Y-%m-%d {chrono}"));
            Cow::Owned(format!("{}-01-01 {input}", Utc::now().year()))
        }
    };

    if let Ok(dt) = DateTime::parse_from_str(&input, &chrono) {
        return Some(dt);
    }

    // Java's `X` spells a zero offset as the single letter `Z`, and chrono's
    // `%z` family takes only the numeric forms.
    if let Some(dt) = parse_zulu_offset(&input, &chrono) {
        return Some(dt);
    }

    // Java's `z` takes a zone NAME or a numeric OFFSET, and chrono's `%Z` takes
    // only the name.
    if let Some(dt) = parse_offset_for_zone_name(&input, &chrono) {
        return Some(dt);
    }

    // A zone NAME cannot be resolved to an offset by chrono, so the text is
    // re-parsed without it and the trailing abbreviation is read separately.
    let (naive, named) = parse_naive(&input, &chrono)?;
    named
        .and_then(|zone| text_zone(&zone))
        .or_else(|| timezone.and_then(resolve_zone))
        .unwrap_or(ProcessorZone::Fixed(UTC_OFFSET))
        .read_local(&naive)
}

/// The zone a `z` in the TEXT names, by either reading.
fn text_zone(zone: &str) -> Option<ProcessorZone> {
    zone_offset(zone)
        .map(ProcessorZone::Fixed)
        .or_else(|| java_short_zone(zone))
}

/// The same text read with Java's `Z` spelling of a zero offset.
///
/// `OffsetIdPrinterParser` prints and parses UTC as the single letter `Z` for
/// every width of `X`, and chrono's `%z`, `%:z` and `%#z` all demand digits --
/// so an ISO-8601 date ending in `Z` matched no pattern that spells its zone
/// with `X`. gitlab's production stream reads `yyyy-MM-dd'T'HH:mm:ss.SSSX`
/// against `2024-04-03T21:02:19.168Z` and threw on all 18 of its events,
/// aborting before the eleven processors that build the ECS fields.
///
/// Only a TRAILING offset directive is rewritten, and only against a text that
/// ends in `Z`, so this can turn a failed parse into a match and never a
/// matched one into something else.
fn parse_zulu_offset(input: &str, chrono: &str) -> Option<DateTime<FixedOffset>> {
    let head = input.strip_suffix('Z')?;
    let stem = ["%:z", "%z", "%#z"]
        .into_iter()
        .find_map(|offset| chrono.strip_suffix(offset))?;
    [("%:z", "+00:00"), ("%z", "+0000"), ("%#z", "+00")]
        .iter()
        .find_map(|(offset, zero)| {
            DateTime::parse_from_str(&format!("{head}{zero}"), &format!("{stem}{offset}")).ok()
        })
}

/// Whether a chrono pattern names a year, and whether it names a month or day.
///
/// `%j` is the day of the year, which resolves both at once.
fn date_parts(chrono: &str) -> (bool, bool) {
    const MONTH_OR_DAY: [&str; 7] = ["%m", "%-m", "%b", "%B", "%d", "%-d", "%j"];

    let year = chrono.contains("%Y") || chrono.contains("%y");
    let month_or_day = MONTH_OR_DAY.iter().any(|part| chrono.contains(part));
    (year, month_or_day)
}

/// The same text read with the pattern's trailing `%Z` taken as an offset.
///
/// `ZoneTextPrinterParser` falls back to a zone id, so `+00:00`, `+0000` and
/// `Z` all satisfy a Java `z`. Only the TRAILING `%Z` is rewritten, because a
/// zone in the middle of a pattern is followed by text that decides where it
/// ends.
fn parse_offset_for_zone_name(input: &str, chrono: &str) -> Option<DateTime<FixedOffset>> {
    let stem = chrono.strip_suffix("%Z")?;
    ["%:z", "%z", "%#z"]
        .iter()
        .find_map(|offset| DateTime::parse_from_str(input, &format!("{stem}{offset}")).ok())
}

/// Where a trailing `UTC+01:00` zone id begins, for the texts that carry one.
///
/// `ZoneIdPrinterParser` reads `UTC`, `GMT` and `UT` followed by an offset as a
/// zone, and a Java `z` falls back to it -- so `eset_protect`'s
/// `2/20/25, 4:27:59 PM UTC+01:00` names a zone the trailing-alphabetic split
/// cannot see, because the offset digits come after the letters.
fn prefixed_zone_start(text: &str) -> Option<usize> {
    ["UTC", "GMT", "UT"].into_iter().find_map(|prefix| {
        let at = text.rfind(prefix)?;
        let rest = &text[at + prefix.len()..];
        (rest.starts_with(['+', '-']) && zone_offset(rest).is_some()).then_some(at)
    })
}

/// A naive datetime plus the zone name the pattern asked for, if any.
///
/// chrono's `%Z` parse consumes far more than a zone name -- digits and
/// punctuation included -- so `HH:mm` + `%Z` swallowed `:26.653Z` whole and
/// a minute-precision format beat the full one, truncating every mimecast
/// indicator timestamp. A pattern ending in `%Z` is split by hand instead:
/// the zone is the TRAILING ALPHABETIC run, abutting or space-separated, and
/// the rest must parse EXACTLY. A `%Z` pattern with no zone tail does not
/// match at all, which is Java's own reading of a mandatory `z`.
fn parse_naive(input: &str, chrono: &str) -> Option<(NaiveDateTime, Option<String>)> {
    if let Some(stripped) = chrono
        .strip_suffix(" %Z")
        .or_else(|| chrono.strip_suffix("%Z"))
    {
        let trimmed = input.trim_end();
        // Counted from the END rather than found from the front: the character
        // before the abbreviation may be multi-byte -- an accented letter, a
        // no-break space -- and one past its FIRST byte is not a character
        // boundary, which is a panic on the per-event path.
        let zone_start = prefixed_zone_start(trimmed).unwrap_or_else(|| {
            trimmed.len()
                - trimmed
                    .chars()
                    .rev()
                    .take_while(char::is_ascii_alphabetic)
                    .count()
        });
        let (head, zone) = trimmed.split_at(zone_start);
        if !zone.is_empty()
            && let Ok(naive) = NaiveDateTime::parse_from_str(head.trim_end(), stripped.trim_end())
        {
            return Some((naive, Some(zone.to_string())));
        }
        return None;
    }
    if let Some((naive, zone)) = parse_inner_zone(input, chrono) {
        return Some((naive, Some(zone)));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(input, chrono) {
        return Some((naive, None));
    }

    // A DATE-ONLY pattern. `NaiveDateTime` demands a time component, so
    // `yyyy-MM-dd` against `2024-12-15` failed here and took the whole
    // processor down its `on_failure` path -- which then removed the field the
    // following `rename` wanted, so one unparsed date cost two processors.
    // Java resolves that pattern to a `LocalDate` and the date processor reads
    // it at midnight, which is what Elasticsearch stores.
    NaiveDate::parse_from_str(input, chrono)
        .ok()
        .map(|date| (date.into(), None))
}

/// A naive datetime plus the zone name a `%Z` the pattern does NOT end on sits
/// over.
///
/// chrono's `%Z` matches a zone name and DISCARDS it, so a pattern carrying one
/// mid-way parsed cleanly and answered with no zone at all -- watchguard's
/// `EEE., MMM d, HH:mm:ss z yyyy` reads `CST` there and was stamped as UTC. The
/// zone is the alphabetic run where the pattern says it is, so the text either
/// side of it is parsed as written and nothing is guessed.
fn parse_inner_zone(input: &str, chrono: &str) -> Option<(NaiveDateTime, String)> {
    use chrono::format::{Parsed, StrftimeItems, parse, parse_and_remainder};

    let at = chrono.find("%Z")?;
    let (head, tail) = (&chrono[..at], &chrono[at + "%Z".len()..]);
    let mut parsed = Parsed::new();
    let rest = parse_and_remainder(&mut parsed, input, StrftimeItems::new(head)).ok()?;
    let width = rest.chars().take_while(char::is_ascii_alphabetic).count();
    if width == 0 {
        return None;
    }
    let (zone, after) = rest.split_at(width);
    parse(&mut parsed, after, StrftimeItems::new(tail)).ok()?;
    // No offset is in play yet -- the zone name is what resolves it, and the
    // caller does that once it has the local time.
    let naive = parsed.to_naive_datetime_with_offset(0).ok()?;
    Some((naive, zone.to_string()))
}

/// Zone abbreviations with one unambiguous offset, in minutes east.
///
/// Deliberately partial. `CST` and `IST` each name several zones, so an
/// entry for them would silently pick one; they are left out and
/// [`JAVA_SHORT_ZONE_IDS`] below says which one Java picks, for a `z` reading a
/// zone out of the TEXT.
const ZONE_ABBREVIATIONS: &[(&str, i32)] = &[
    ("ACDT", 630),
    ("ACST", 570),
    ("AEDT", 660),
    ("AEST", 600),
    ("AKDT", -480),
    ("AKST", -540),
    ("AWST", 480),
    ("BST", 60),
    ("CDT", -300),
    ("CEST", 120),
    ("CET", 60),
    ("EDT", -240),
    ("EEST", 180),
    ("EET", 120),
    ("EST", -300),
    ("HKT", 480),
    ("HST", -600),
    ("JST", 540),
    ("KST", 540),
    ("MDT", -360),
    ("MSK", 180),
    ("MST", -420),
    ("NZDT", 780),
    ("NZST", 720),
    ("PDT", -420),
    ("PST", -480),
    ("SGT", 480),
    ("WEST", 60),
    ("WET", 0),
];

/// `java.time.ZoneId.SHORT_IDS`, verbatim: the abbreviation and the zone it
/// stands for.
///
/// It answers two different questions. `ZoneId.of` does NOT consult it, so a
/// processor configured with `EDT` FAILS its date and runs its `on_failure` --
/// which for cisco/ftd removes `event.timezone` and re-parses as UTC, and
/// reading it as an offset kept a field Elasticsearch had deleted. A `z` in a
/// FORMAT is the other question: `ZoneTextPrinterParser` builds its tree from
/// this map, so `CST` in the TEXT resolves to `America/Chicago` and carries
/// that zone's summer-time rules with it.
const JAVA_SHORT_ZONE_IDS: [(&str, &str); 28] = [
    ("ACT", "Australia/Darwin"),
    ("AET", "Australia/Sydney"),
    ("AGT", "America/Argentina/Buenos_Aires"),
    ("ART", "Africa/Cairo"),
    ("AST", "America/Anchorage"),
    ("BET", "America/Sao_Paulo"),
    ("BST", "Asia/Dhaka"),
    ("CAT", "Africa/Harare"),
    ("CNT", "America/St_Johns"),
    ("CST", "America/Chicago"),
    ("CTT", "Asia/Shanghai"),
    ("EAT", "Africa/Addis_Ababa"),
    ("ECT", "Europe/Paris"),
    ("EST", "-05:00"),
    ("HST", "-10:00"),
    ("IET", "America/Indiana/Indianapolis"),
    ("IST", "Asia/Kolkata"),
    ("JST", "Asia/Tokyo"),
    ("MIT", "Pacific/Apia"),
    ("MST", "-07:00"),
    ("NET", "Asia/Yerevan"),
    ("NST", "Pacific/Auckland"),
    ("PLT", "Asia/Karachi"),
    ("PNT", "America/Phoenix"),
    ("PRT", "America/Puerto_Rico"),
    ("PST", "America/Los_Angeles"),
    ("SST", "Pacific/Guadalcanal"),
    ("VST", "Asia/Ho_Chi_Minh"),
];

/// The zone a `z` in the TEXT names, for an abbreviation that carries no single
/// offset of its own.
///
/// [`ZONE_ABBREVIATIONS`] answers first and keeps its reading where it has one:
/// `PST` in a log means Pacific STANDARD time at -08:00, and Java's map sends
/// it to `America/Los_Angeles`, which is -07:00 for half the year. What is left
/// are the abbreviations that table deliberately omits -- `CST` above all, and
/// watchguard's `Sat., Jan 5, 11:27:23 CST 2013` was read as UTC and stamped
/// six hours early.
fn java_short_zone(zone: &str) -> Option<ProcessorZone> {
    let (_, id) = JAVA_SHORT_ZONE_IDS.iter().find(|(name, _)| *name == zone)?;
    match id.strip_prefix(['+', '-']) {
        Some(_) => zone_offset(id).map(ProcessorZone::Fixed),
        None => id.parse::<Tz>().ok().map(ProcessorZone::Named),
    }
}

/// A zone a PROCESSOR's `timezone` setting names, resolved as far as it can be
/// without an instant.
///
/// An IANA region zone has no single offset -- `America/Denver` is -07:00 in
/// January and -06:00 in July -- so it stays a zone until an instant picks the
/// offset. Everything else reduces to a fixed one at resolve time.
#[derive(Clone, Copy)]
enum ProcessorZone {
    Fixed(FixedOffset),
    Named(Tz),
}

impl ProcessorZone {
    /// The offset this zone is at `instant`.
    fn offset_at(self, instant: DateTime<Utc>) -> FixedOffset {
        match self {
            Self::Fixed(offset) => offset,
            Self::Named(tz) => instant.with_timezone(&tz).offset().fix(),
        }
    }

    /// Read `naive` as a local time IN this zone.
    fn read_local(self, naive: &NaiveDateTime) -> Option<DateTime<FixedOffset>> {
        match self {
            Self::Fixed(offset) => offset.from_local_datetime(naive).earliest(),
            Self::Named(tz) => tz.from_local_datetime(naive).earliest().map(|dt| {
                // A local time inside a spring-forward gap does not exist and
                // `earliest` is None there, which is Java's own behaviour too.
                dt.fixed_offset()
            }),
        }
    }
}

/// The zone a PROCESSOR's `timezone` setting names, or `None` if `ZoneId.of`
/// would throw on it.
///
/// Stricter than [`zone_offset`] for the bare abbreviations, because this is
/// `ZoneId.of` rather than a format's zone-name parse. Wider for region ids,
/// because `ZoneId.of` accepts every IANA name and reading one as unknown
/// failed the date and ran the processor's `on_failure` -- which for arista
/// removes `event.timezone` and re-parses as UTC, losing the field
/// Elasticsearch keeps.
fn resolve_zone(zone: &str) -> Option<ProcessorZone> {
    let trimmed = zone.trim();
    if trimmed.contains('/') {
        return trimmed.parse::<Tz>().ok().map(ProcessorZone::Named);
    }
    let alphabetic = trimmed.chars().all(|c| c.is_ascii_alphabetic());
    if alphabetic
        && !matches!(trimmed, "UTC" | "GMT" | "Z" | "UT" | "Zulu")
        && !JAVA_SHORT_ZONE_IDS.iter().any(|(name, _)| *name == trimmed)
    {
        // `ZoneId.of` takes every zone tzdb ships, and CET, EET, MET and WET
        // are zones in their own right rather than `SHORT_IDS` aliases -- so
        // `ZoneId.of("CET")` succeeds where reading it as unknown failed the
        // date and ran the pipeline's `on_failure`. Each carries summer-time rules,
        // so it stays a zone until an instant picks the offset.
        return trimmed.parse::<Tz>().ok().map(ProcessorZone::Named);
    }
    zone_offset(trimmed).map(ProcessorZone::Fixed)
}

/// The offset a zone spelling names, for the spellings that carry one.
fn zone_offset(zone: &str) -> Option<FixedOffset> {
    let zone = zone.trim();
    if matches!(zone, "UTC" | "GMT" | "Z" | "UT" | "Zulu") {
        return FixedOffset::east_opt(0);
    }
    // `GMT+03:30` and `UTC-05:00` are Java zone ids, and one pipeline's tunnel
    // events carry the first of them in `event.timezone`.
    for prefix in ["GMT", "UTC", "UT"] {
        if let Some(rest) = zone.strip_prefix(prefix)
            && rest.starts_with(['+', '-'])
        {
            return zone_offset(rest);
        }
    }
    if let Some((_, minutes)) = ZONE_ABBREVIATIONS.iter().find(|(name, _)| *name == zone) {
        return FixedOffset::east_opt(minutes * 60);
    }

    let digits = zone.strip_prefix(['+', '-'])?;
    let sign = if zone.starts_with('-') { -1 } else { 1 };
    let digits: String = digits.chars().filter(char::is_ascii_digit).collect();
    let (hours, minutes) = match digits.len() {
        2 => (digits.parse::<i32>().ok()?, 0),
        4 => (
            digits[..2].parse::<i32>().ok()?,
            digits[2..].parse::<i32>().ok()?,
        ),
        _ => return None,
    };
    FixedOffset::east_opt(sign * (hours * 3600 + minutes * 60))
}

/// Translate a Java `DateTimeFormatter` pattern into a chrono one.
///
/// Only the tokens the pipelines actually use are translated; an unknown
/// letter is passed through, which makes the parse fail rather than match
/// something it should not.
#[must_use]
pub fn java_to_chrono(java: &str) -> Cow<'_, str> {
    if !java.chars().any(|c| c.is_ascii_alphabetic()) {
        return Cow::Borrowed(java);
    }

    let mut out = String::with_capacity(java.len() * 2);
    let mut chars = java.chars().peekable();

    while let Some(c) = chars.next() {
        // A quoted run is a literal, and '' is a literal quote.
        if c == '\'' {
            if chars.peek() == Some(&'\'') {
                chars.next();
                out.push('\'');
                continue;
            }
            for lit in chars.by_ref() {
                if lit == '\'' {
                    break;
                }
                // A quoted `%` is text, so it is doubled the same way a bare
                // one is -- passing it through made chrono read the character
                // after it as a directive.
                if lit == '%' {
                    out.push('%');
                }
                out.push(lit);
            }
            continue;
        }

        if !c.is_ascii_alphabetic() {
            if c == '%' {
                out.push('%');
            }
            out.push(c);
            continue;
        }

        let mut run = 1usize;
        while chars.peek() == Some(&c) {
            chars.next();
            run += 1;
        }

        // chrono's fixed-width fraction exists at 3, 6 and 9 digits only, so a
        // shorter run has to take the literal dot back and use the
        // variable-width directive instead.
        if c == 'S' && !matches!(run, 3 | 6 | 9) && out.ends_with('.') {
            out.pop();
            out.push_str("%.f");
            continue;
        }
        out.push_str(&token(c, run));
    }

    Cow::Owned(out)
}

/// One Java pattern letter, repeated `run` times, as chrono directives.
fn token(letter: char, run: usize) -> String {
    match (letter, run) {
        ('y' | 'u', 2) => "%y",
        ('y' | 'u', _) => "%Y",
        ('M' | 'L', 1) => "%-m",
        ('M' | 'L', 2) => "%m",
        ('M' | 'L', 3) => "%b",
        ('M' | 'L', _) => "%B",
        ('d', 1) => "%-d",
        ('d', _) => "%d",
        ('D', _) => "%j",
        ('E', 4) => "%A",
        ('E', _) => "%a",
        ('H', 1) => "%-H",
        ('H', _) => "%H",
        ('h', 1) => "%-I",
        ('h', _) => "%I",
        ('m', 1) => "%-M",
        ('m', _) => "%M",
        ('s', 1) => "%-S",
        ('s', _) => "%S",
        // Java writes the fraction WITHOUT a separator, so the dot in the
        // pattern is a literal the chrono directive must not repeat.
        // chrono has only `%3f`, `%6f` and `%9f`, so a run of any other width
        // with no dot ahead of it emits a directive chrono rejects and the
        // whole format declines; no vendor pattern in the tree spells one, and
        // it is what declines Java's `ISO_INSTANT` constant.
        ('S', n) => return format!("%{}f", n.min(9)),
        // `n` is the nano-of-second as a VALUE, where `S` is a FRACTION of one:
        // Java appends it with `appendValue`, so `.9196243` is 9,196,243
        // nanoseconds and renders back as `.009`, not `.919`. chrono's `%f`
        // reads a digit run as that same plain count, and the `%9f` this used
        // to emit demands nine digits -- so `yyyy-MM-dd HH:mm:ss.n Z z` matched
        // nothing and system's `ClientCreationTime` took its `on_failure`.
        ('n' | 'N', _) => "%f",
        ('a', _) => "%p",
        ('X', 1) | ('Z', 1..=3) => "%z",
        ('X' | 'x' | 'Z', _) => "%:z",
        // `v` is the GENERIC zone name, printed and parsed by the same
        // `ZoneTextPrinterParser` as `z` and falling back to a zone id the same
        // way -- so `+00:00` satisfies it, which is what tanium's
        // `yyyy-MM-dd' 'HH:mm:ss' 'v` reads.
        ('z' | 'V' | 'v', _) => "%Z",
        ('G', _) => "AD",
        _ => "",
    }
    .to_string()
}

// The arms the consumer's reader takes in the time bench.

use super::{ArmDef, Call, Out, Prec, ZONES, name};

/// Every `parse_date` call is one format list and an optional zone, as a pipeline configures it.
fn arm(formats: &'static [&'static str], zone: Option<&'static str>) -> ArmDef {
    ArmDef::new("hand".to_owned(), Prec::Millis, move || -> Call {
        Box::new(move |text, _| parse_date(text, formats, zone).map(Out::Text))
    })
}

/// A zone for each record, rotating as the `zone_rotating` row does.
fn arm_zoned(formats: &'static [&'static str]) -> ArmDef {
    ArmDef::new("hand".to_owned(), Prec::Millis, move || -> Call {
        Box::new(move |text, i| {
            parse_date(text, formats, Some(ZONES[i % ZONES.len()])).map(Out::Text)
        })
    })
}

/// The `hand` arm of `row`, or none where the consumer's code reads no such text. It has no
/// `epoch_float` arm: its `UNIX` reader gives `1084964178.399` as `.398`.
pub fn arm_for(row: &str) -> Option<ArmDef> {
    const YMD: &[&str] = &["yyyy-MM-dd HH:mm:ss"];
    Some(match row {
        name::ISO_OFFSET | name::ISO_Z | name::INVALID_ISO => arm(&["ISO8601"], None),
        name::YMD_HMS_UTC | name::INVALID_YMD_HMS => arm(YMD, None),
        name::YMD_HMS_SYDNEY => arm(YMD, Some("Australia/Sydney")),
        name::SYSLOG | name::INVALID_SYSLOG => arm(&["MMM  d HH:mm:ss", "MMM dd HH:mm:ss"], None),
        name::CLF | name::INVALID_CLF => arm(&["dd/MMM/yyyy:HH:mm:ss Z"], None),
        name::HTTP_DATE | name::INVALID_HTTP_DATE => {
            arm(&["EEE, dd MMM yyyy HH:mm:ss 'GMT'"], None)
        }
        name::EPOCH_S | name::EPOCH_INT => arm(&["UNIX"], None),
        name::EPOCH_MS => arm(&["UNIX_MS"], None),
        name::SPLUNK_N => arm(&["yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"], None),
        name::JAVA_Z => arm(&["yyyy-MM-dd HH:mm:ss z"], None),
        name::ZONE_ROTATING => arm_zoned(YMD),
        name::ZONE_IGNORED => arm_zoned(&["ISO8601"]),
        name::ANY_AFTER_3 => arm(
            &[
                "yyyy-MM-dd'T'HH:mm:ss.SSSXXX",
                "dd/MMM/yyyy:HH:mm:ss Z",
                "EEE, dd MMM yyyy HH:mm:ss 'GMT'",
                "yyyy-MM-dd HH:mm:ss",
            ],
            None,
        ),
        _ => return None,
    })
}
